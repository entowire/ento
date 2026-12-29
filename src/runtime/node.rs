use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{self, Read, Write};
use std::net::Ipv6Addr;
use std::time::{Duration, Instant};

use rustls::ServerConnection;
use smoltcp::iface::SocketHandle;

use crate::sys::LocalStream;
use crate::crypto::Hash;
use crate::direct::{gather_local_candidates, handle_node_reflex_probe, is_probe_or_pong};
use crate::fabric::{
    FabricFrame, FrameReader, PeerIdentity, build_auth, build_synced_frame,
    verify_peer_auth_on_node,
};
use crate::ledger::State;
use crate::limits::{RELAY_PACKET_DROP_QUEUE_BYTES, SESSION_MAX_QUEUED_TX_BYTES};
use crate::paxos::{PaxosError, PaxosMessage, SwitchResult};
use crate::psk::PskManager;
use crate::store::DiskStore;
use crate::tls::{export_auth_binding, export_reflex};
use crate::types::{Block, Certificate, Change, Entry, ErrorCode, HostPort, IpPort, RecordId};
use crate::wg::{
    ControlNet, WG_DATA_MTU, WgEngine, WgEvent, control_any_node_ip, control_device_ip,
    control_joiner_ip,
};

use super::other_nodes::relay_node;
use crate::sys::{NodeUdp, UdpPath};
use super::{
    ClientControlSession, CtlResponse, Daemon, OutboundAction, flush_tls_to_sock,
    handle_inbound_data_wg, handle_peer_payload, reconcile_data_peers, reconcile_os_routes,
    send_peer_payload, send_relay_wg, write_ctl_response,
};

pub(super) struct NodeServerSession {
    pub(super) sock: SocketHandle,
    is_any_ip: bool,
    pub(super) tls: ServerConnection,
    pub(super) tls_tx_buf: Vec<u8>,
    pub(super) tls_tx_off: usize,
    reader: FrameReader,
    pub(super) peer: Option<PeerIdentity>,
    pub(super) auth_sent: bool,
    write_failed: bool,
    reflex_tag: Option<[u8; 8]>,
    pending_sync: Option<(u32, u64, Instant)>, // (req, from, deadline)
    /// It asked to wait for news, so this is the main session of its device: what is for the device goes
    /// here. Without it, the device only asks something, or relays.
    follows: bool,
    accepted_at: Option<Instant>,
    last_activity: Instant,
    close_after: Option<Instant>,
}

/// A device asks again after at most 10 s and a margin. One that lost its network says no goodbye, and may be
/// connected to another node by now, where only we can pass on what comes for it.
const MAIN_SILENT: Duration = Duration::from_secs(20);
const OTHER_SILENT: Duration = Duration::from_secs(45);
const TARGET_FREE_LISTENERS: usize = 4;
const MAX_UNAUTHED_SESSIONS: usize = 64;
const MAX_JOINER_SESSIONS: usize = 64;

fn spawn_node_listener(
    cnet: &mut ControlNet,
    listen_ip: Ipv6Addr,
    is_any_ip: bool,
    tls_srv_cfg: &std::sync::Arc<rustls::ServerConfig>,
) -> NodeServerSession {
    let sock = cnet.add_tcp_listener(listen_ip);
    let mut tls = ServerConnection::new(tls_srv_cfg.clone()).unwrap();
    tls.set_buffer_limit(Some(SESSION_MAX_QUEUED_TX_BYTES));
    NodeServerSession {
        sock,
        is_any_ip,
        tls,
        tls_tx_buf: Vec::new(),
        tls_tx_off: 0,
        reader: FrameReader::default(),
        peer: None,
        auth_sent: false,
        write_failed: false,
        reflex_tag: None,
        pending_sync: None,
        follows: false,
        accepted_at: None,
        last_activity: Instant::now(),
        close_after: None,
    }
}

impl NodeServerSession {
    fn queued_tx_bytes(&self) -> usize {
        self.tls_tx_buf.len().saturating_sub(self.tls_tx_off)
    }

    pub(super) fn write_frame(&mut self, frame: &FabricFrame) {
        if self.write_failed {
            return;
        }
        match frame.to_wire() {
            Ok(w) => {
                if self.queued_tx_bytes().saturating_add(w.len()) > SESSION_MAX_QUEUED_TX_BYTES {
                    self.write_failed = true;
                    return;
                }
                if self.tls.writer().write_all(&w).is_err() {
                    self.write_failed = true;
                    return;
                }
                while self.tls.wants_write() {
                    match self.tls.write_tls(&mut self.tls_tx_buf) {
                        Ok(0) => break,
                        Ok(_) => {
                            if self.queued_tx_bytes() > SESSION_MAX_QUEUED_TX_BYTES {
                                self.write_failed = true;
                                return;
                            }
                        }
                        Err(_) => {
                            self.write_failed = true;
                            return;
                        }
                    }
                }
            }
            Err(_) => self.write_failed = true,
        }
    }

    /// Queue a relayed WireGuard datagram (`FabricFrame::Relay`).
    /// Drops the packet silently if at least `RELAY_PACKET_DROP_QUEUE_BYTES` is already
    /// queued (including the smoltcp socket send queue), without closing the session.
    pub(super) fn write_relay_frame(&mut self, frame: &FabricFrame, sock_send_queue: usize) {
        if self.write_failed {
            return;
        }
        if self.queued_tx_bytes().saturating_add(sock_send_queue) >= RELAY_PACKET_DROP_QUEUE_BYTES {
            return;
        }
        if let Ok(w) = frame.to_wire() {
            if self.tls.writer().write_all(&w).is_err() {
                self.write_failed = true;
                return;
            }
            while self.tls.wants_write() {
                match self.tls.write_tls(&mut self.tls_tx_buf) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(_) => {
                        self.write_failed = true;
                        return;
                    }
                }
            }
        }
    }
}

/// Outbound control session from this node to another node in `Root.nodes`.
pub(super) struct PeerNodeConn {
    pub(super) sess: ClientControlSession,
    connected_at: Instant,
    sync_inflight: Option<(u32, Instant)>,
}

pub(super) enum SubmitReplyTarget {
    CtlStream(LocalStream),
    FabricSession { sock: SocketHandle, req: u32 },
    Takeover,
}

pub(super) struct QueuedSubmit {
    pub(super) entry: Entry,
    pub(super) consumed_grant: Option<(Hash, [u8; 32])>,
    pub(super) target: SubmitReplyTarget,
}

pub(super) struct PendingProposal {
    entry: Option<Entry>,
    entry_hash: Option<Hash>,
    consumed_grant: Option<(Hash, [u8; 32])>,
    target: SubmitReplyTarget,
    started_at: Instant,
    last_attempt: Instant,
    next_retry_ms: u64,
}

pub(super) fn paxos_msg_to_frame(msg: PaxosMessage) -> FabricFrame {
    match msg {
        PaxosMessage::Prepare(p) => FabricFrame::Prepare(p),
        PaxosMessage::Promise(p) => FabricFrame::Promise(p),
        PaxosMessage::Accept(a) => FabricFrame::Accept(a),
        PaxosMessage::Vote(v) => FabricFrame::Vote(v),
        PaxosMessage::Nack(n) => FabricFrame::Nack(n),
        PaxosMessage::Commit(c) => FabricFrame::Commit(c),
        PaxosMessage::Error(code) => FabricFrame::error(0, code, format!("{code:?}")),
    }
}

fn frame_to_paxos_msg(frame: &FabricFrame) -> Option<PaxosMessage> {
    match frame {
        FabricFrame::Prepare(p) => Some(PaxosMessage::Prepare(p.clone())),
        FabricFrame::Promise(p) => Some(PaxosMessage::Promise(p.clone())),
        FabricFrame::Accept(a) => Some(PaxosMessage::Accept(a.clone())),
        FabricFrame::Vote(v) => Some(PaxosMessage::Vote(v.clone())),
        FabricFrame::Nack(n) => Some(PaxosMessage::Nack(n.clone())),
        FabricFrame::Commit(c) => Some(PaxosMessage::Commit(c.clone())),
        _ => None,
    }
}

fn finish_submit_ok(
    target: SubmitReplyTarget,
    height: u64,
    block_id: Hash,
    cert: Option<&Certificate>,
    node_sessions: &mut [NodeServerSession],
) {
    match target {
        SubmitReplyTarget::CtlStream(stream) => {
            write_ctl_response(
                stream,
                &CtlResponse::Ok {
                    msg: format!("committed at height {height}"),
                },
            );
        }
        SubmitReplyTarget::FabricSession { sock, req } => {
            if let Some(cert) = cert {
                for s in node_sessions {
                    if s.sock == sock {
                        s.write_frame(&FabricFrame::Submitted {
                            req,
                            height,
                            block: block_id,
                            cert: cert.clone(),
                        });
                        break;
                    }
                }
            }
        }
        SubmitReplyTarget::Takeover => {}
    }
}

fn finish_submit_err(
    target: SubmitReplyTarget,
    code: ErrorCode,
    msg: String,
    node_sessions: &mut [NodeServerSession],
) {
    match target {
        SubmitReplyTarget::CtlStream(stream) => {
            write_ctl_response(stream, &CtlResponse::Err { msg });
        }
        SubmitReplyTarget::FabricSession { sock, req } => {
            for s in node_sessions {
                if s.sock == sock {
                    s.write_frame(&FabricFrame::error(req, code, msg));
                    break;
                }
            }
        }
        SubmitReplyTarget::Takeover => {}
    }
}

/// The main session of a device: the one that waits for news.
pub(super) fn main_session_of(
    sessions: &mut [NodeServerSession],
    to: u32,
) -> Option<&mut NodeServerSession> {
    sessions.iter_mut().find(|s| {
        s.follows && matches!(s.peer, Some(PeerIdentity::Device { device, .. }) if device == to)
    })
}

/// Any session of a device, also one opened only to relay: the one we heard from last.
pub(super) fn session_of(
    sessions: &mut [NodeServerSession],
    to: u32,
) -> Option<&mut NodeServerSession> {
    (sessions.iter_mut())
        .filter(|s| matches!(s.peer, Some(PeerIdentity::Device { device, .. }) if device == to))
        .max_by_key(|s| s.last_activity)
}

pub(super) fn send_to_peer_node(
    to_node: u32,
    frame: &FabricFrame,
    node_sessions: &mut [NodeServerSession],
    peer_node_conns: &mut BTreeMap<u32, PeerNodeConn>,
) {
    if let Some(conn) = peer_node_conns.get_mut(&to_node) {
        if conn.sess.is_ready() {
            let _ = conn.sess.send_frame(frame);
            conn.sess.flush_tx();
            return;
        }
    }
    for s in node_sessions {
        if matches!(s.peer, Some(PeerIdentity::Device { device, is_node: true }) if device == to_node) {
            s.write_frame(frame);
            break;
        }
    }
}

fn send_relay_to_peer_node(
    to_node: u32,
    frame: &FabricFrame,
    node_sessions: &mut [NodeServerSession],
    peer_node_conns: &mut BTreeMap<u32, PeerNodeConn>,
    cnet: &mut ControlNet,
) {
    if let Some(conn) = peer_node_conns.get_mut(&to_node) {
        if conn.sess.is_ready() {
            conn.sess.send_relay_frame(frame);
            conn.sess.flush_tx();
            return;
        }
    }
    for s in node_sessions {
        if matches!(s.peer, Some(PeerIdentity::Device { device, is_node: true }) if device == to_node) {
            let sq = cnet.socket_mut(s.sock).send_queue();
            s.write_relay_frame(frame, sq);
            break;
        }
    }
}

pub(super) fn consumed_grant_of(state: &State, entry: &Entry) -> Option<(Hash, [u8; 32])> {
    if entry.body.changes.len() == 2 {
        if let Change::Delete { id: RecordId::Grant(gid), .. } = entry.body.changes[1] {
            return state.grants.get(&gid).map(|g| (gid, g.wireguard));
        }
    }
    None
}

fn random_retry_ms(base: u64) -> u64 {
    base + (rand::random::<u64>() % 350)
}

/// Each new ballot ends the one before, so nodes far apart need more time from one try to the next.
fn longer_retry_ms(last: u64) -> u64 {
    random_retry_ms((last * 2).min(4000))
}

fn sync_node_ctrl_peers(
    state: &State,
    self_id: u32,
    cwg: &mut WgEngine,
    cnet: &mut ControlNet,
    node_peer_udp: &mut BTreeMap<[u8; 32], UdpPath>,
    node_sessions: &mut [NodeServerSession],
    grace_grants: &BTreeMap<Hash, ([u8; 32], Instant)>,
) {
    let mut desired: BTreeSet<[u8; 32]> = BTreeSet::new();
    for (&num, dev) in &state.devices {
        if num == self_id {
            continue;
        }
        desired.insert(dev.wireguard);
        if !cwg.has_peer(&dev.wireguard) {
            cwg.add_peer(dev.wireguard, None, None);
            cnet.allow_peer(dev.wireguard, control_device_ip(num));
        }
    }
    for (gid, g) in &state.grants {
        desired.insert(g.wireguard);
        if !cwg.has_peer(&g.wireguard) {
            cwg.add_peer(g.wireguard, None, None);
            cnet.allow_peer(g.wireguard, control_joiner_ip(gid));
        }
    }
    for &(gwg, _) in grace_grants.values() {
        desired.insert(gwg);
    }

    // Remove revoked devices & expired grants from control WG and ControlNet
    for pk in cwg.peer_keys() {
        if !desired.contains(&pk) {
            cwg.remove_peer(&pk);
            cnet.remove_peer(&pk);
            node_peer_udp.remove(&pk);
        }
    }

    // Abort any live control sessions belonging to revoked devices or expired grants
    for s in node_sessions {
        let kill = match &s.peer {
            Some(PeerIdentity::Device { device, .. }) => !state.devices.contains_key(device),
            Some(PeerIdentity::Joiner { grant_id, .. }) => {
                !state.grants.contains_key(grant_id) && !grace_grants.contains_key(grant_id)
            }
            None => false,
        };
        if kill {
            cnet.socket_mut(s.sock).abort();
            s.peer = None;
        }
    }
}

/// Called when a device has a new main session (e.g. after restart):
/// mark its data-plane session as not yet working so the next PSK reply immediately triggers
/// a WireGuard handshake (protocol section 5 step 7), and enqueue a PSK offer if not already queued.
fn queue_reauthed_peer_psk(
    dev_id: u32,
    psk_mgr: &mut PskManager<DiskStore>,
    psk_needed: &mut VecDeque<u32>,
) {
    psk_mgr.set_working_session(dev_id, false);
    if !psk_needed.contains(&dev_id) {
        psk_needed.push_back(dev_id);
    }
}

#[derive(Default)]
struct NodeTick {
    deliver_queue: Vec<(u32, u32, bool, Vec<u8>, Option<(SocketHandle, u32)>)>,
    relay_queue: Vec<(u32, u32, Vec<u8>)>,
    paxos_inbox: Vec<(u32, PaxosMessage)>,
    need_sync_from: Vec<u32>,
    need_full_sync_from: Vec<u32>,
    block_committed: bool,
}

impl Daemon {
    // Dynamically initialize or tear down the node UDP server if Root.nodes membership changes
    pub(super) fn sync_node_role(&mut self, is_node: bool) -> Result<(), String> {
        let nodes = &self.paxos.state.root.nodes;
        let port = nodes.iter().find(|n| n.device == self.device_id).map(|n| n.address.port());
        // Also when an admin gave this node another port.
        if let Some(port) = port
            && self.node_ctrl_udp.as_ref().is_none_or(|u| u.port != port)
        {
            let udp = NodeUdp::bind(port).map_err(|e| format!("open UDP port {port}: {e}"))?;
            println!("control UDP listening on port {port} (zero public TCP ports)");
            self.node_ctrl_udp = Some(udp);
        }
        if is_node && self.node_ctrl_wg.is_none() {
            self.client_sess = None;
            self.client_sync_inflight = None;
            let mut cwg = WgEngine::new(self.wg_priv, WG_DATA_MTU);
            let my_ctrl_ip = control_device_ip(self.device_id);
            let any_ip = control_any_node_ip();
            let mut cnet = ControlNet::new(&[my_ctrl_ip, any_ip]);
            sync_node_ctrl_peers(
                &self.paxos.state,
                self.device_id,
                &mut cwg,
                &mut cnet,
                &mut self.node_peer_udp,
                &mut self.node_sessions,
                &self.grace_grants,
            );
            for _ in 0..TARGET_FREE_LISTENERS {
                self.node_sessions.push(spawn_node_listener(
                    &mut cnet,
                    my_ctrl_ip,
                    false,
                    &self.tls_srv_cfg,
                ));
                self.node_sessions.push(spawn_node_listener(
                    &mut cnet,
                    any_ip,
                    true,
                    &self.tls_srv_cfg,
                ));
            }
            self.node_ctrl_wg = Some(cwg);
            self.node_ctrl_net = Some(cnet);
        } else if !is_node && self.node_ctrl_udp.is_some() {
            self.node_ctrl_udp = None;
            self.node_ctrl_wg = None;
            self.node_ctrl_net = None;
            self.node_peer_udp.clear();
            self.node_peer_relay.clear();
            self.node_reflex.clear();
            self.node_sessions.clear();
            self.peer_node_conns.clear();
            if let Some(p) = self.pending_proposal.take() {
                finish_submit_err(
                    p.target,
                    ErrorCode::NotNode,
                    "no longer a node".into(),
                    &mut self.node_sessions,
                );
            }
            while let Some(q) = self.submit_queue.pop_front() {
                finish_submit_err(
                    q.target,
                    ErrorCode::NotNode,
                    "no longer a node".into(),
                    &mut self.node_sessions,
                );
            }
        }
        Ok(())
    }

    // B. If node: pump control UDP, peer-node sessions, Paxos, and server sessions
    pub(super) fn pump_node_control(
        &mut self,
        now: i64,
        now_ms: i64,
        my_blind: &Option<HostPort>,
        did_work: &mut bool,
    ) {
        let height_before_tick = self.paxos.state.height;

        // Node counts itself towards freshness (section 2.3); flush to disk at most every 30 s
        if self.freshness.record_reply(
            self.device_id,
            now,
            self.paxos.state.height,
            self.paxos.state.head,
            self.paxos.is_busy(),
            &self.paxos.chain,
            &self.paxos.state,
        ) && self.freshness.last_current - self.last_current_flushed >= 30
        {
            let _ = self.paxos.store.set_last_current(self.freshness.last_current);
            self.last_current_flushed = self.freshness.last_current;
        }

        self.maintain_peer_node_conns();
        self.pump_node_ctrl_udp_rx(did_work);

        let mut tick = NodeTick::default();
        self.pump_peer_node_conns(now, &mut tick, did_work);
        self.pump_node_server_sessions(now, &mut tick, did_work);
        self.process_node_paxos(now, height_before_tick, &mut tick);
        self.dispatch_node_deliver_and_relay(now, my_blind, &mut tick);
        if tick.block_committed {
            self.on_node_block_committed(now);
        }
        self.flush_node_ctrl_tx(now_ms);
    }

    // Maintain outbound control sessions to every other node in Root.nodes
    fn maintain_peer_node_conns(&mut self) {
        let want_peer_nodes: BTreeSet<u32> = self
            .paxos
            .state
            .root
            .nodes
            .iter()
            .map(|n| n.device)
            .filter(|&d| d != self.device_id)
            .collect();
        self.peer_node_conns
            .retain(|nid, _| want_peer_nodes.contains(nid));
        for ne in &self.paxos.state.root.nodes {
            if ne.device == self.device_id || self.peer_node_conns.contains_key(&ne.device) {
                continue;
            }
            if self
                .peer_node_retry_at
                .get(&ne.device)
                .is_some_and(|t| Instant::now() < *t)
            {
                continue;
            }
            if let Some(ndev) = self.paxos.state.devices.get(&ne.device) {
                if let Some(addr) = self.resolver.resolve(&ne.address) {
                    if let Ok(sess) = ClientControlSession::connect(
                        self.wg_priv,
                        control_device_ip(self.device_id),
                        control_device_ip(ne.device),
                        addr,
                        ndev.wireguard,
                        false,
                    ) {
                        self.peer_node_conns.insert(
                            ne.device,
                            PeerNodeConn {
                                sess,
                                connected_at: Instant::now(),
                                sync_inflight: None,
                            },
                        );
                    } else {
                        self.resolver.note_connect_failed(&ne.address);
                        self.peer_node_retry_at
                            .insert(ne.device, Instant::now() + Duration::from_millis(500));
                    }
                }
            }
        }
    }

    // Expire 10 s grace Grants and drain the node control UDP socket
    fn pump_node_ctrl_udp_rx(&mut self, did_work: &mut bool) {
        let udp = self.node_ctrl_udp.as_ref().unwrap();
        let cwg = self.node_ctrl_wg.as_mut().unwrap();
        let cnet = self.node_ctrl_net.as_mut().unwrap();

        // Expire 10 s grace Grants
        let before_g = self.grace_grants.len();
        self.grace_grants.retain(|_, (_, exp)| *exp > Instant::now());
        if self.grace_grants.len() != before_g {
            sync_node_ctrl_peers(
                &self.paxos.state,
                self.device_id,
                cwg,
                cnet,
                &mut self.node_peer_udp,
                &mut self.node_sessions,
                &self.grace_grants,
            );
        }

        loop {
            match udp.recv(&mut self.udp_buf) {
                Ok((n, path)) => {
                    *did_work = true;
                    // Address-query Probe (37 B, 0xE7) on the node's UDP port beside WireGuard (section 4.1)
                    if is_probe_or_pong(&self.udp_buf[..n]) {
                        if let Some(pong) =
                            handle_node_reflex_probe(&self.udp_buf[..n], path.remote, &self.node_reflex)
                        {
                            let _ = udp.send(&pong, &path);
                        }
                        continue;
                    }
                    for ev in cwg.decapsulate_from(path.remote, &self.udp_buf[..n]) {
                        match ev {
                            WgEvent::Decrypted { peer_pub, ip_packet } => {
                                self.node_peer_udp.insert(peer_pub, path);
                                cnet.inject_from_peer(&peer_pub, ip_packet);
                            }
                            WgEvent::Transmit { peer_pub, wg_packet } => {
                                self.node_peer_udp.insert(peer_pub, path);
                                let _ = udp.send(&wg_packet, &path);
                            }
                            WgEvent::CookieReply { wg_packet } => {
                                // Unauthenticated cookie reply: never update node_peer_udp!
                                let _ = udp.send(&wg_packet, &path);
                            }
                        }
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
    }

    // Pump outbound peer-node connections
    fn pump_peer_node_conns(&mut self, now: i64, tick: &mut NodeTick, did_work: &mut bool) {
        let mut drop_peer_nodes: Vec<u32> = Vec::new();
        let peer_nids: Vec<u32> = self.peer_node_conns.keys().copied().collect();
        for peer_nid in peer_nids {
            let Some(conn) = self.peer_node_conns.get_mut(&peer_nid) else {
                continue;
            };
            let mut drop_this = false;
            let peer_node_pump_res = if !conn.sess.is_ready()
                && conn.connected_at.elapsed() >= Duration::from_millis(1200)
            {
                let b_opt = self.blind_conns.values_mut().find(|rc| rc.is_confirmed());
                conn.sess
                    .pump_via(self.paxos.state.network, self.device_id, &self.dev_sk, b_opt)
            } else {
                conn.sess
                    .pump(self.paxos.state.network, self.device_id, &self.dev_sk)
            };
            match peer_node_pump_res {
                Ok(frames) => {
                    if !frames.is_empty() {
                        *did_work = true;
                    }
                    if conn.sess.peer_auth.is_some() {
                        if conn.sess.verify_node_auth(peer_nid, &self.paxos.state).is_err() {
                            drop_this = true;
                        }
                        if !drop_this && conn.sync_inflight.is_none() {
                            let req = conn.sess.alloc_req();
                            let _ = conn.sess.send_frame(&FabricFrame::Sync {
                                req,
                                from: self.paxos.state.height + 1,
                                wait: 3,
                            });
                            conn.sess.flush_tx();
                            conn.sync_inflight =
                                Some((req, Instant::now() + conn.sess.sync_timeout(3)));
                        }
                    } else if conn.sess.connect_timed_out(conn.connected_at) {
                        drop_this = true;
                    }

                    if !drop_this && conn.sess.peer_auth.is_some() {
                        for f in frames {
                            if let Some(pm) = frame_to_paxos_msg(&f) {
                                tick.paxos_inbox.push((peer_nid, pm));
                                continue;
                            }
                            match f {
                                FabricFrame::Synced { req, height, head, blocks, .. } => {
                                    self.silent_nodes.remove(&peer_nid);
                                    if conn.sync_inflight.is_some_and(|(r, _)| r == req) {
                                        conn.sync_inflight = None;
                                    }
                                    if !blocks.is_empty() && blocks[0].block.header.height == 0 {
                                        let candidate: Vec<(Block, Option<Certificate>)> =
                                            blocks.into_iter().map(|cb| (cb.block, cb.cert)).collect();
                                        if let Ok(SwitchResult::Switched { .. }) =
                                            self.paxos.compare_and_switch(&candidate)
                                        {
                                            self.freshness.clear_acks();
                                            tick.block_committed = true;
                                        }
                                    } else {
                                        for cb in blocks {
                                            let prev_h = self.paxos.state.height;
                                            match self.paxos.handle_commit(crate::types::Commit {
                                                block: cb.block,
                                                cert: cb.cert,
                                            }) {
                                                Ok(_) => {
                                                    if self.paxos.state.height > prev_h {
                                                        tick.block_committed = true;
                                                    }
                                                }
                                                Err(PaxosError::BranchMismatch) => {
                                                    tick.need_full_sync_from.push(peer_nid);
                                                    break;
                                                }
                                                Err(_) => break,
                                            }
                                        }
                                    }
                                    if self.freshness.record_reply(
                                        peer_nid,
                                        now,
                                        height,
                                        head,
                                        false,
                                        &self.paxos.chain,
                                        &self.paxos.state,
                                    ) && self.freshness.last_current - self.last_current_flushed >= 30
                                    {
                                        let _ = self
                                            .paxos
                                            .store
                                            .set_last_current(self.freshness.last_current);
                                        self.last_current_flushed = self.freshness.last_current;
                                    }
                                }
                                FabricFrame::Error { req: 0, code, .. }
                                    if code == ErrorCode::Committed as u16 =>
                                {
                                    tick.need_sync_from.push(peer_nid);
                                }
                                FabricFrame::Send { to, from, payload, .. } => {
                                    let eff_from = if from != 0 { from } else { peer_nid };
                                    tick.deliver_queue.push((to, eff_from, from != 0, payload, None));
                                }
                                FabricFrame::Deliver { from, payload } => {
                                    tick.deliver_queue.push((self.device_id, from, true, payload, None));
                                }
                                FabricFrame::Relay { peer: from, packet } => {
                                    tick.relay_queue.push((self.device_id, from, packet));
                                }
                                _ => {}
                            }
                        }
                    }

                    if conn.sync_inflight.is_some_and(|(_, dl)| Instant::now() > dl) {
                        drop_this = true;
                    }
                }
                Err(_) => drop_this = true,
            }
            if drop_this {
                drop_peer_nodes.push(peer_nid);
            }
        }
        for nid in drop_peer_nodes {
            self.peer_node_conns.remove(&nid);
            self.silent_nodes.insert(nid);
            if let Some(ne) = self.paxos.state.root.nodes.iter().find(|n| n.device == nid) {
                self.resolver.note_connect_failed(&ne.address);
            }
            self.peer_node_retry_at
                .insert(nid, Instant::now() + Duration::from_millis(500));
        }
    }

    // Pump smoltcp <-> TLS across all inbound server sessions, reap closed, deduplicate, replenish pool
    fn pump_node_server_sessions(&mut self, now: i64, tick: &mut NodeTick, did_work: &mut bool) {
        let cnet = self.node_ctrl_net.as_mut().unwrap();
        let mut newly_following: Vec<(usize, u32)> = Vec::new();
        let my_ctrl_ip = control_device_ip(self.device_id);
        let any_ip = control_any_node_ip();
        let now_inst = Instant::now();

        for i in 0..self.node_sessions.len() {
            let s = &mut self.node_sessions[i];
            let tcp_state = cnet.socket_mut(s.sock).state();
            if tcp_state != smoltcp::socket::tcp::State::Listen
                && tcp_state != smoltcp::socket::tcp::State::Closed
                && s.accepted_at.is_none()
            {
                s.accepted_at = Some(now_inst);
                s.last_activity = now_inst;
            }
            let mut tls_failed = false;
            loop {
                let sock_ref = cnet.socket_mut(s.sock);
                if !sock_ref.can_recv() {
                    break;
                }
                let mut tmp = [0u8; 8192];
                let Ok(n) = sock_ref.recv_slice(&mut tmp) else {
                    break;
                };
                if n == 0 {
                    break;
                }
                *did_work = true;
                s.last_activity = now_inst;
                let mut slice = &tmp[..n];
                while !slice.is_empty() {
                    match s.tls.read_tls(&mut slice) {
                        Ok(0) => break,
                        Ok(_) => {
                            if s.tls.process_new_packets().is_err() {
                                tls_failed = true;
                                break;
                            }
                            if !s.tls.is_handshaking() {
                                let mut app = [0u8; 16384];
                                loop {
                                    match s.tls.reader().read(&mut app) {
                                        Ok(0) => break,
                                        Ok(m) => s.reader.push(&app[..m]),
                                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                                        Err(_) => break,
                                    }
                                }
                            }
                        }
                        Err(_) => {
                            tls_failed = true;
                            break;
                        }
                    }
                }
                if tls_failed {
                    break;
                }
            }
            if tls_failed {
                cnet.socket_mut(s.sock).abort();
                continue;
            }
            if !s.tls.is_handshaking()
                && s.reflex_tag.is_none()
                && cnet.socket_mut(s.sock).is_active()
            {
                if let Ok((rtag, rkey)) = export_reflex(&s.tls, &self.paxos.state.network) {
                    self.node_reflex.insert(rtag, rkey);
                    s.reflex_tag = Some(rtag);
                }
            }
            if !s.tls.is_handshaking() && !s.auth_sent && cnet.socket_mut(s.sock).is_active() {
                if let Ok(binding) = export_auth_binding(&s.tls) {
                    if let Ok(auth) =
                        build_auth(self.paxos.state.network, self.device_id, &self.dev_sk, binding)
                    {
                        s.write_frame(&FabricFrame::Auth(auth));
                        s.auth_sent = true;
                    }
                }
            }

            // Read frames
            let mut incoming = Vec::new();
            if !s.tls.is_handshaking() {
                let mut app = [0u8; 16384];
                loop {
                    match s.tls.reader().read(&mut app) {
                        Ok(0) => break,
                        Ok(n) => {
                            *did_work = true;
                            s.reader.push(&app[..n]);
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(_) => break,
                    }
                }
                loop {
                    match s.reader.next_body() {
                        Ok(Some(body)) => match FabricFrame::from_body(&body) {
                            Ok(f) => incoming.push(f),
                            Err(_) => {
                                s.write_failed = true;
                                break;
                            }
                        },
                        Ok(None) => break,
                        Err(_) => {
                            s.write_failed = true;
                            break;
                        }
                    }
                }
            }

            if !s.write_failed {
                for frame in incoming {
                    if s.peer.is_none() {
                        if let FabricFrame::Auth(a) = frame {
                            match export_auth_binding(&s.tls) {
                                Ok(binding) => {
                                    match verify_peer_auth_on_node(
                                        &a,
                                        &binding,
                                        &self.paxos.state,
                                        now,
                                    ) {
                                        Ok(id) => {
                                            s.peer = Some(id);
                                        }
                                        Err(e) => {
                                            s.write_frame(&FabricFrame::error(
                                                0,
                                                ErrorCode::Unauthorized,
                                                e.to_string(),
                                            ));
                                            cnet.socket_mut(s.sock).close();
                                            break;
                                        }
                                    }
                                }
                                Err(_) => {
                                    s.write_failed = true;
                                    break;
                                }
                            }
                        }
                        continue;
                    }

                    let peer_id = s.peer.clone().unwrap();
                    if let Some(pm) = frame_to_paxos_msg(&frame) {
                        if let PeerIdentity::Device { device: from_node, is_node: true } = peer_id {
                            tick.paxos_inbox.push((from_node, pm));
                        }
                        continue;
                    }
                    match frame {
                        FabricFrame::Sync { req, from, wait } => {
                            if let PeerIdentity::Device { device, .. } = peer_id
                                && wait > 0
                                && !s.follows
                            {
                                s.follows = true;
                                newly_following.push((i, device));
                            }
                            if from <= self.paxos.state.height {
                                let reply = build_synced_frame(req, from, &self.paxos.chain, now);
                                s.write_frame(&reply);
                            } else if self.paxos.is_busy() {
                                s.write_frame(&FabricFrame::error(req, ErrorCode::Busy, "busy"));
                            } else if wait == 0 {
                                let reply = build_synced_frame(req, from, &self.paxos.chain, now);
                                s.write_frame(&reply);
                            } else {
                                let w_secs = wait.min(10) as u64;
                                s.pending_sync =
                                    Some((req, from, Instant::now() + Duration::from_secs(w_secs)));
                            }
                        }
                        FabricFrame::Submit { req, entry } => {
                            let consumed = consumed_grant_of(&self.paxos.state, &entry);
                            if self.submit_queue.len() >= 16 {
                                s.write_frame(&FabricFrame::error(
                                    req,
                                    ErrorCode::Busy,
                                    "submit queue full",
                                ));
                            } else {
                                if matches!(peer_id, PeerIdentity::Joiner { .. }) {
                                    // Free finished joiner slot soon after Submit+final Sync if client doesn't send FIN
                                    s.close_after = Some(now_inst + Duration::from_secs(12));
                                }
                                self.submit_queue.push_back(QueuedSubmit {
                                    entry,
                                    consumed_grant: consumed,
                                    target: SubmitReplyTarget::FabricSession { sock: s.sock, req },
                                });
                            }
                        }
                        FabricFrame::Send { req, to, from, payload } => {
                            if let PeerIdentity::Device {
                                device: from_dev,
                                is_node: sender_is_node,
                            } = peer_id
                            {
                                let (eff_from, forwarded) = if sender_is_node && from != 0 {
                                    (from, true)
                                } else {
                                    (from_dev, false)
                                };
                                let reply_to = (req != 0).then_some((s.sock, req));
                                tick.deliver_queue.push((to, eff_from, forwarded, payload, reply_to));
                            }
                        }
                        FabricFrame::Relay { peer: to, packet } => {
                            if let PeerIdentity::Device { device: from_dev, .. } = peer_id {
                                tick.relay_queue.push((to, from_dev, packet));
                            }
                        }
                        FabricFrame::Error { req: 0, code, .. }
                            if code == ErrorCode::Committed as u16 =>
                        {
                            if let PeerIdentity::Device {
                                device: from_node,
                                is_node: true,
                            } = peer_id
                            {
                                tick.need_sync_from.push(from_node);
                            }
                        }
                        _ => {}
                    }
                }
            }

            // Flush pending Sync if new blocks arrived or wait expired
            if !s.write_failed {
                if let Some((req, from, dl)) = s.pending_sync {
                    if from <= self.paxos.state.height || Instant::now() >= dl {
                        let reply = build_synced_frame(req, from, &self.paxos.chain, now);
                        s.write_frame(&reply);
                        s.pending_sync = None;
                    }
                }
            }

            if s.write_failed
                || !flush_tls_to_sock(
                    |buf| s.tls.write_tls(buf),
                    &mut s.tls_tx_buf,
                    &mut s.tls_tx_off,
                    cnet.socket_mut(s.sock),
                )
            {
                s.write_failed = true;
                cnet.socket_mut(s.sock).abort();
            }

            // Complete graceful close if client sent TCP FIN and all TLS output has flushed
            let st_after = cnet.socket_mut(s.sock).state();
            if st_after == smoltcp::socket::tcp::State::CloseWait
                && s.tls_tx_off >= s.tls_tx_buf.len()
                && !s.tls.wants_write()
            {
                cnet.socket_mut(s.sock).close();
                // It may not be there any more to confirm this, and comes back with another session or on another node.
                s.peer = None;
            }

            // Enforce session timeouts so vanished clients or stuck joiners never leak slots
            if st_after != smoltcp::socket::tcp::State::Listen
                && st_after != smoltcp::socket::tcp::State::Closed
            {
                let expired = match &s.peer {
                    None => s
                        .accepted_at
                        .is_some_and(|t| now_inst.duration_since(t) >= Duration::from_secs(15)),
                    Some(PeerIdentity::Joiner { .. }) => {
                        now_inst.duration_since(s.last_activity) >= Duration::from_secs(20)
                            || s.close_after.is_some_and(|dl| now_inst >= dl)
                    }
                    Some(PeerIdentity::Device { .. }) => {
                        let limit = if s.follows { MAIN_SILENT } else { OTHER_SILENT };
                        now_inst.duration_since(s.last_activity) >= limit
                    }
                };
                if expired {
                    cnet.socket_mut(s.sock).abort();
                }
            }
        }

        // Reap all closed sessions (freeing their smoltcp sockets and reflex entries)
        let mut kept_sessions = Vec::with_capacity(self.node_sessions.len());
        let mut idx_map: Vec<Option<usize>> = vec![None; self.node_sessions.len()];
        for (old_idx, mut s) in self.node_sessions.drain(..).enumerate() {
            if matches!(cnet.socket_mut(s.sock).state(), smoltcp::socket::tcp::State::Closed) {
                if let Some(rtag) = s.reflex_tag.take() {
                    self.node_reflex.remove(&rtag);
                }
                cnet.remove_socket(s.sock);
            } else {
                idx_map[old_idx] = Some(kept_sessions.len());
                kept_sessions.push(s);
            }
        }
        self.node_sessions = kept_sessions;

        // A new main session replaces the older sessions of that device. Kick off PSK if needed
        for (old_new_idx, dev_id) in newly_following {
            let Some(new_idx) = idx_map.get(old_new_idx).copied().flatten() else {
                continue;
            };
            for (j, s) in self.node_sessions.iter_mut().enumerate() {
                if j != new_idx
                    && matches!(s.peer, Some(PeerIdentity::Device { device, .. }) if device == dev_id)
                {
                    cnet.socket_mut(s.sock).abort();
                    s.peer = None;
                }
            }
            if self.peer_wg_by_id.contains_key(&dev_id) {
                queue_reauthed_peer_psk(dev_id, &mut self.psk_mgr, &mut self.psk_needed);
            }
        }

        // Replenish dynamic listener pool: always keep TARGET_FREE_LISTENERS waiting on both
        // my_ctrl_ip (no cap on authenticated ledger devices!) and any_ip (joiners capped).
        let mut free_dev = 0usize;
        let mut free_any = 0usize;
        let mut unauthed_active = 0usize;
        let mut active_joiners = 0usize;
        for s in &self.node_sessions {
            let st = cnet.socket_mut(s.sock).state();
            if st == smoltcp::socket::tcp::State::Listen {
                if s.is_any_ip {
                    free_any += 1;
                } else {
                    free_dev += 1;
                }
            } else {
                match s.peer {
                    None => unauthed_active += 1,
                    Some(PeerIdentity::Joiner { .. }) => active_joiners += 1,
                    Some(PeerIdentity::Device { .. }) => {}
                }
            }
        }
        while free_dev < TARGET_FREE_LISTENERS && unauthed_active < MAX_UNAUTHED_SESSIONS {
            self.node_sessions.push(spawn_node_listener(
                cnet,
                my_ctrl_ip,
                false,
                &self.tls_srv_cfg,
            ));
            free_dev += 1;
        }
        while free_any < TARGET_FREE_LISTENERS
            && active_joiners < MAX_JOINER_SESSIONS
            && unauthed_active < MAX_UNAUTHED_SESSIONS
        {
            self.node_sessions.push(spawn_node_listener(
                cnet,
                any_ip,
                true,
                &self.tls_srv_cfg,
            ));
            free_any += 1;
        }
    }

    // Process incoming Paxos messages, trigger catch-up Sync, and advance proposals/takeover
    fn process_node_paxos(&mut self, now: i64, height_before_tick: u64, tick: &mut NodeTick) {
        for (from_node, pmsg) in std::mem::take(&mut tick.paxos_inbox) {
            let prev_h = self.paxos.state.height;
            match self.paxos.handle_message(from_node, pmsg, now) {
                Ok(outs) => {
                    for out in outs {
                        if matches!(out.msg, PaxosMessage::Error(ErrorCode::Behind)) {
                            tick.need_sync_from.push(from_node);
                        }
                        let f = paxos_msg_to_frame(out.msg);
                        send_to_peer_node(
                            out.to,
                            &f,
                            &mut self.node_sessions,
                            &mut self.peer_node_conns,
                        );
                    }
                    if self.paxos.state.height > prev_h {
                        tick.block_committed = true;
                    }
                }
                Err(PaxosError::Protocol(ErrorCode::Behind)) => {
                    tick.need_sync_from.push(from_node);
                }
                Err(PaxosError::BranchMismatch) => {
                    tick.need_full_sync_from.push(from_node);
                }
                Err(_) => {}
            }
        }

        // Trigger immediate Sync from any peer node that is ahead or on another branch
        for peer_nid in std::mem::take(&mut tick.need_sync_from) {
            if let Some(conn) = self.peer_node_conns.get_mut(&peer_nid) {
                if conn.sess.is_ready() {
                    let req = conn.sess.alloc_req();
                    let _ = conn.sess.send_frame(&FabricFrame::Sync {
                        req,
                        from: self.paxos.state.height + 1,
                        wait: 0,
                    });
                    conn.sess.flush_tx();
                }
            }
        }
        for peer_nid in std::mem::take(&mut tick.need_full_sync_from) {
            if let Some(conn) = self.peer_node_conns.get_mut(&peer_nid) {
                if conn.sess.is_ready() {
                    let req = conn.sess.alloc_req();
                    let _ = conn.sess.send_frame(&FabricFrame::Sync { req, from: 0, wait: 0 });
                    conn.sess.flush_tx();
                }
            }
        }

        // Advance active PendingProposal / start queued submissions / 10 s unfinished-block takeover
        if let Some(mut pend) = self.pending_proposal.take() {
            let mut matched_height = None;
            if self.paxos.state.height > height_before_tick {
                if let Some(eh) = pend.entry_hash {
                    for h in (height_before_tick + 1)..=self.paxos.state.height {
                        if let Some((blk, _)) = self.paxos.chain.get(h as usize) {
                            if blk.entry.entry_hash() == eh {
                                matched_height = Some(h);
                                break;
                            }
                        }
                    }
                }
            }

            if let Some(h) = matched_height {
                if let Some((gid, gwg)) = pend.consumed_grant {
                    self.grace_grants
                        .insert(gid, (gwg, Instant::now() + Duration::from_secs(10)));
                }
                let (blk, cert_opt) = &self.paxos.chain[h as usize];
                finish_submit_ok(
                    pend.target,
                    h,
                    blk.id(),
                    cert_opt.as_ref(),
                    &mut self.node_sessions,
                );
            } else if self.paxos.state.height > height_before_tick && pend.entry.is_none() {
                // Takeover height was committed by someone (or us)
            } else if pend.started_at.elapsed() >= Duration::from_secs(10) {
                finish_submit_err(
                    pend.target,
                    ErrorCode::Busy,
                    "consensus timed out".into(),
                    &mut self.node_sessions,
                );
            } else {
                let retry_due = (self.paxos.state.height > height_before_tick)
                    || (!self.paxos.has_active_proposal()
                        && pend.last_attempt.elapsed() >= Duration::from_millis(pend.next_retry_ms / 4))
                    || pend.last_attempt.elapsed() >= Duration::from_millis(pend.next_retry_ms);
                if retry_due {
                    let prev_h = self.paxos.state.height;
                    match self.paxos.start_proposal(pend.entry.clone(), now) {
                        Ok(outs) => {
                            for out in outs {
                                let f = paxos_msg_to_frame(out.msg);
                                send_to_peer_node(
                                    out.to,
                                    &f,
                                    &mut self.node_sessions,
                                    &mut self.peer_node_conns,
                                );
                            }
                            if self.paxos.state.height > prev_h {
                                tick.block_committed = true;
                                if let Some((gid, gwg)) = pend.consumed_grant {
                                    self.grace_grants
                                        .insert(gid, (gwg, Instant::now() + Duration::from_secs(10)));
                                }
                                let (blk, cert_opt) = self.paxos.chain.last().unwrap();
                                finish_submit_ok(
                                    pend.target,
                                    blk.header.height,
                                    blk.id(),
                                    cert_opt.as_ref(),
                                    &mut self.node_sessions,
                                );
                            } else {
                                pend.last_attempt = Instant::now();
                                pend.next_retry_ms = if self.paxos.state.height > height_before_tick {
                                    random_retry_ms(600)
                                } else {
                                    longer_retry_ms(pend.next_retry_ms)
                                };
                                self.pending_proposal = Some(pend);
                            }
                        }
                        Err(e) => {
                            finish_submit_err(
                                pend.target,
                                ErrorCode::Invalid,
                                e.to_string(),
                                &mut self.node_sessions,
                            );
                        }
                    }
                } else {
                    self.pending_proposal = Some(pend);
                }
            }
        }

        if self.pending_proposal.is_none() {
            if let Some(q) = self.submit_queue.pop_front() {
                let eh = q.entry.entry_hash();
                let prev_h = self.paxos.state.height;
                match self.paxos.start_proposal(Some(q.entry.clone()), now) {
                    Ok(outs) => {
                        for out in outs {
                            let f = paxos_msg_to_frame(out.msg);
                            send_to_peer_node(
                                out.to,
                                &f,
                                &mut self.node_sessions,
                                &mut self.peer_node_conns,
                            );
                        }
                        if self.paxos.state.height > prev_h {
                            tick.block_committed = true;
                            if let Some((gid, gwg)) = q.consumed_grant {
                                self.grace_grants
                                    .insert(gid, (gwg, Instant::now() + Duration::from_secs(10)));
                            }
                            let (blk, cert_opt) = self.paxos.chain.last().unwrap();
                            finish_submit_ok(
                                q.target,
                                blk.header.height,
                                blk.id(),
                                cert_opt.as_ref(),
                                &mut self.node_sessions,
                            );
                        } else {
                            self.pending_proposal = Some(PendingProposal {
                                entry: Some(q.entry),
                                entry_hash: Some(eh),
                                consumed_grant: q.consumed_grant,
                                target: q.target,
                                started_at: Instant::now(),
                                last_attempt: Instant::now(),
                                next_retry_ms: random_retry_ms(600),
                            });
                        }
                    }
                    Err(e) => {
                        finish_submit_err(
                            q.target,
                            ErrorCode::Invalid,
                            e.to_string(),
                            &mut self.node_sessions,
                        );
                    }
                }
            } else if self.paxos.unfinished_takeover_due(now) {
                let prev_h = self.paxos.state.height;
                if let Ok(outs) = self.paxos.start_proposal(None, now) {
                    for out in outs {
                        let f = paxos_msg_to_frame(out.msg);
                        send_to_peer_node(
                            out.to,
                            &f,
                            &mut self.node_sessions,
                            &mut self.peer_node_conns,
                        );
                    }
                    if self.paxos.state.height > prev_h {
                        tick.block_committed = true;
                    } else if self.paxos.has_active_proposal() {
                        self.pending_proposal = Some(PendingProposal {
                            entry: None,
                            entry_hash: None,
                            consumed_grant: None,
                            target: SubmitReplyTarget::Takeover,
                            started_at: Instant::now(),
                            last_attempt: Instant::now(),
                            next_retry_ms: random_retry_ms(600),
                        });
                    }
                }
            }
        }
    }

    // Deliver Send/Deliver & Relay frames (including to self and across peer nodes!)
    fn dispatch_node_deliver_and_relay(
        &mut self,
        now: i64,
        my_blind: &Option<HostPort>,
        tick: &mut NodeTick,
    ) {
        if tick.deliver_queue.is_empty() && tick.relay_queue.is_empty() {
            return;
        }
        let cnet = self.node_ctrl_net.as_mut().unwrap();
        let mut node_outbox: Vec<OutboundAction> = Vec::new();
        let mut my_cands_node: Option<Vec<IpPort>> = None;
        for (to, from_dev, forwarded, payload, reply_to) in std::mem::take(&mut tick.deliver_queue) {
            let mut delivered_or_forwarded = false;
            if to == self.device_id {
                delivered_or_forwarded = true;
                let cands = my_cands_node.get_or_insert_with(|| {
                    gather_local_candidates(
                        self.data_udp_port,
                        self.direct_mgr.reflex_addr.as_ref(),
                        &self.tun.name,
                    )
                });
                handle_peer_payload(
                    from_dev,
                    &payload,
                    &self.paxos.state,
                    &mut self.psk_mgr,
                    &mut self.psk_needed,
                    &mut self.data_wg,
                    &mut self.direct_mgr,
                    cands,
                    &self.peer_wg_by_id,
                    &mut self.peer_via,
                    self.device_id,
                    my_blind.clone(),
                    now,
                    &mut node_outbox,
                );
            } else {
                if let Some(s) = main_session_of(&mut self.node_sessions, to) {
                    s.write_frame(&FabricFrame::Deliver {
                        from: from_dev,
                        payload: payload.clone(),
                    });
                    delivered_or_forwarded = true;
                }
                if !delivered_or_forwarded && !forwarded && !self.peer_node_conns.is_empty() {
                    // Forward once to peer nodes (section 4 Send routing)
                    let fwd = FabricFrame::Send {
                        req: 0,
                        to,
                        from: from_dev,
                        payload,
                    };
                    let peer_nids: Vec<u32> = self.peer_node_conns.keys().copied().collect();
                    for pn in peer_nids {
                        send_to_peer_node(
                            pn,
                            &fwd,
                            &mut self.node_sessions,
                            &mut self.peer_node_conns,
                        );
                    }
                    delivered_or_forwarded = true;
                }
            }
            if let Some((rsock, rreq)) = reply_to {
                for s in &mut self.node_sessions {
                    if s.sock == rsock {
                        if delivered_or_forwarded {
                            s.write_frame(&FabricFrame::Ok { req: rreq });
                        } else {
                            s.write_frame(&FabricFrame::error(
                                rreq,
                                ErrorCode::Offline,
                                "peer offline",
                            ));
                        }
                        break;
                    }
                }
            }
        }
        for (to, from_dev, packet) in std::mem::take(&mut tick.relay_queue) {
            if to == self.device_id {
                handle_inbound_data_wg(
                    from_dev,
                    &packet,
                    &mut self.data_wg,
                    &mut self.filter,
                    &mut self.tun,
                    &self.peer_id_by_wg,
                    &mut self.psk_mgr,
                    now,
                    &mut node_outbox,
                );
            } else {
                let mut forwarded_local = false;
                if let Some(s) = session_of(&mut self.node_sessions, to) {
                    let sq = cnet.socket_mut(s.sock).send_queue();
                    s.write_relay_frame(
                        &FabricFrame::Relay {
                            peer: from_dev,
                            packet: packet.clone(),
                        },
                        sq,
                    );
                    forwarded_local = true;
                }
                if !forwarded_local && self.peer_node_conns.contains_key(&to) {
                    send_relay_to_peer_node(
                        to,
                        &FabricFrame::Relay { peer: from_dev, packet },
                        &mut self.node_sessions,
                        &mut self.peer_node_conns,
                        cnet,
                    );
                }
            }
        }
        for act in node_outbox {
            match act {
                OutboundAction::SendPeer { to, payload } => {
                    send_peer_payload(
                        to,
                        &payload,
                        true,
                        self.device_id,
                        &mut self.node_sessions,
                        &mut self.peer_node_conns,
                        &mut self.client_sess,
                    );
                }
                OutboundAction::SendRelay { to, packet } => {
                    send_relay_wg(
                        to,
                        packet,
                        true,
                        self.device_id,
                        relay_node(self.device_id, to, true, &self.peer_via),
                        &mut self.node_sessions,
                        &mut self.peer_node_conns,
                        &mut self.client_sess,
                        &mut self.other_nodes,
                        Some(cnet),
                    );
                }
            }
        }
    }

    // Flush any pending Sync replies immediately when a block commits
    fn on_node_block_committed(&mut self, now: i64) {
        let cwg = self.node_ctrl_wg.as_mut().unwrap();
        let cnet = self.node_ctrl_net.as_mut().unwrap();
        println!("block {} committed", self.paxos.state.height);
        for s in &mut self.node_sessions {
            if let Some((req, from, _)) = s.pending_sync {
                if from <= self.paxos.state.height {
                    let reply = build_synced_frame(req, from, &self.paxos.chain, now);
                    s.write_frame(&reply);
                    s.pending_sync = None;
                }
            }
        }
        reconcile_data_peers(
            self.device_id,
            &self.paxos.state,
            &mut self.data_wg,
            &mut self.psk_mgr,
            &mut self.filter,
            &mut self.direct_mgr,
            &mut self.peer_wg_by_id,
            &mut self.peer_id_by_wg,
            &mut self.psk_needed,
        );
        reconcile_os_routes(
            &mut self.tun,
            &self.paxos.state,
            &self.peer_wg_by_id,
            &mut self.installed_routes,
            &mut self.warned_routes,
        );
        sync_node_ctrl_peers(
            &self.paxos.state,
            self.device_id,
            cwg,
            cnet,
            &mut self.node_peer_udp,
            &mut self.node_sessions,
            &self.grace_grants,
        );
    }

    // Flush newly queued TLS writes on node sessions, poll smoltcp, and run 250 ms WG timers
    fn flush_node_ctrl_tx(&mut self, now_ms: i64) {
        let udp = self.node_ctrl_udp.as_ref().unwrap();
        let cwg = self.node_ctrl_wg.as_mut().unwrap();
        let cnet = self.node_ctrl_net.as_mut().unwrap();
        for s in &mut self.node_sessions {
            if s.write_failed {
                cnet.socket_mut(s.sock).abort();
            } else {
                flush_tls_to_sock(
                    |buf| s.tls.write_tls(buf),
                    &mut s.tls_tx_buf,
                    &mut s.tls_tx_off,
                    cnet.socket_mut(s.sock),
                );
            }
        }

        for (peer, ip_pkt) in cnet.poll(now_ms) {
            if let Some(wg_pkt) = cwg.encapsulate(&peer, &ip_pkt) {
                if let Some(path) = self.node_peer_udp.get(&peer) {
                    let _ = udp.send(&wg_pkt, path);
                } else if let Some(hp) = self.node_peer_relay.get(&peer) {
                    if let Some(rc) = self.blind_conns.get_mut(hp) {
                        if rc.is_confirmed() {
                            let _ = rc.send_packet(1, peer, wg_pkt);
                        }
                    }
                }
            }
        }
        if self.last_node_wg_timers.elapsed() >= Duration::from_millis(250) {
            self.last_node_wg_timers = Instant::now();
            for ev in cwg.update_timers() {
                if let WgEvent::Transmit { peer_pub, wg_packet } = ev {
                    if let Some(path) = self.node_peer_udp.get(&peer_pub) {
                        let _ = udp.send(&wg_packet, path);
                    } else if let Some(hp) = self.node_peer_relay.get(&peer_pub) {
                        if let Some(rc) = self.blind_conns.get_mut(hp) {
                            if rc.is_confirmed() {
                                let _ = rc.send_packet(1, peer_pub, wg_packet);
                            }
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{SigningKey, generate_x25519};
    use crate::types::Via;
    use super::super::tests::make_two_device_state;

    #[test]
    fn test_reauthed_device_resets_working_session_and_triggers_handshake() {
        let sk1 = SigningKey::from_seed(b"rt-reauth-1");
        let sk2 = SigningKey::from_seed(b"rt-reauth-2");
        let (_, wg1) = generate_x25519();
        let (_, wg2) = generate_x25519();
        let state = make_two_device_state(&sk1, wg1, &sk2, wg2);
        let d1 = std::env::temp_dir().join(format!("ento-reauth-1-{}", std::process::id()));
        let d2 = std::env::temp_dir().join(format!("ento-reauth-2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d1);
        let _ = std::fs::remove_dir_all(&d2);
        let s1 = DiskStore::open(&d1).unwrap();
        let s2 = DiskStore::open(&d2).unwrap();

        let mut psk1 = PskManager::new(state.network, 1, sk1.clone(), s1);
        let mut psk2 = PskManager::new(state.network, 2, sk2.clone(), s2);
        psk1.add_peer(2, sk2.public_key().clone());
        psk2.add_peer(1, sk1.public_key().clone());

        // Node #1 previously had a working data session with device #2.
        psk1.set_working_session(2, true);

        // Device #2 restarts and re-authenticates on node #1.
        let mut psk_needed = VecDeque::new();
        queue_reauthed_peer_psk(2, &mut psk1, &mut psk_needed);
        assert_eq!(psk_needed.front().copied(), Some(2));

        let now = 1_700_000_100i64;
        let via = Via {
            node: 1,
            blind: None,
        };
        let offer = psk1.start_offer(2, via.clone(), now, false).unwrap();
        let outcome = psk2.handle_offer(&offer, via, now).unwrap();
        let install = psk1.handle_reply(2, &outcome.reply).unwrap();
        assert!(
            install.trigger_handshake,
            "node must trigger immediate WireGuard handshake after restarted peer re-authenticates"
        );

        let _ = std::fs::remove_dir_all(&d1);
        let _ = std::fs::remove_dir_all(&d2);
    }
}
