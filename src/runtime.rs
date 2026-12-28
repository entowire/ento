mod client;
mod ctl;
mod join;
mod names;
mod node;
mod node_udp;
mod other_nodes;
mod relay;
mod tunnel_dns;

pub use ctl::{CtlRequest, CtlResponse, DeviceStatus, Status, ctl_call, status};
pub use join::{run_join, run_node_use};
pub use names::DnsOptions;
pub use relay::{RelayConnLimits, run_blind_relay};

use other_nodes::OtherNode;
use client::{PendingNodeUse, start_node_use_session};
use ctl::{parse_ctl_request, write_ctl_response};
use node::{
    NodeServerSession, PeerNodeConn, PendingProposal, QueuedSubmit, SubmitReplyTarget,
    consumed_grant_of, paxos_msg_to_frame, send_to_peer_node,
};
use names::{DnsRuntime, setup_dns};
use tunnel_dns::{TunnelDns, dns_address};

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustls::pki_types::ServerName;
use rustls::ClientConnection;
use smoltcp::iface::SocketHandle;

use crate::blind_relay::BlindRelayClient;
use crate::codec::{Decode, Encode};
use crate::crypto::{Hash, SigningKey, ula_ipv6};
use crate::direct::{
    OPENER_TTL,
    DirectManager, DirectUdpOutcome, behind_nat, gather_local_candidates, gather_local_prefixes,
    is_probe_or_pong, is_valid_via,
};
use crate::fabric::{
    FabricFrame, FrameReader, build_auth, verify_node_auth_on_client,
};
use crate::filter::{PacketFilter, clamp_tcp_mss, compute_peers, ip_in_prefix, packet_dst_ip};
use crate::keys::{DeviceKeyBackend, DiskDeviceKeyBackend, KeyProtection};
use crate::host::Host;
use crate::ledger::State;
use crate::limits::{RELAY_PACKET_DROP_QUEUE_BYTES, SESSION_MAX_QUEUED_TX_BYTES};
use crate::paxos::{FreshnessTracker, PaxosNode};
use crate::psk::PskManager;
use crate::store::DiskStore;
use crate::tls::{build_client_config, build_server_config, export_auth_binding, export_reflex};
use crate::tun::{
    TunDevice, TunRequest, bind_udp, cleanup_exit_policy_routing, iface_exists, warn_ipv4_overlap,
};
use crate::types::{
    Auth, Entry, EntryBody, HostPort, KeySignature, PeerPayload, Prefix, Via,
};
use crate::wg::{ControlNet, WG_DATA_MTU, WgEngine, WgEvent};

/// Where the daemon's tunnel comes from.
enum TunSource<'a> {
    /// ento creates and configures an interface, with this name or the first free one.
    Kernel(Option<&'a str>),
    /// The system creates it, for the app that ento runs inside. With a name for the network, its
    /// devices have DNS names.
    Provided { host: Arc<dyn Host>, name_as: Option<&'a str> },
}

static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);
static NETWORK_CHANGED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_stop_signal(_: libc::c_int) {
    STOP_REQUESTED.store(true, Ordering::SeqCst);
}

fn install_stop_handlers() {
    STOP_REQUESTED.store(false, Ordering::SeqCst);
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handle_stop_signal as *const () as usize;
        libc::sigemptyset(&mut sa.sa_mask);
        sa.sa_flags = 0; // no SA_RESTART so poll() returns EINTR immediately on SIGTERM/SIGINT
        libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
    }
}

pub(super) fn poll_events(fds: &[(i32, i16)], timeout_ms: i32) {
    let mut pfds: Vec<libc::pollfd> = fds
        .iter()
        .map(|&(fd, events)| libc::pollfd {
            fd,
            events,
            revents: 0,
        })
        .collect();
    if pfds.is_empty() {
        std::thread::sleep(Duration::from_millis(timeout_ms.max(1) as u64));
        return;
    }
    unsafe {
        libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, timeout_ms);
    }
}

const RESOLVER_TTL_SECS: u64 = 60;
const RESOLVER_MIN_REFRESH_SECS: u64 = 5;

/// Non-blocking hostname resolver backed by a single helper thread.
/// IP literals return immediately; hostnames resolve in the background, refresh
/// every 60 s or after a failed connection (at most once every 5 s), and retain
/// the last good address if a later refresh fails.
struct AsyncResolver {
    req_tx: std::sync::mpsc::SyncSender<HostPort>,
    res_rx: std::sync::mpsc::Receiver<(HostPort, Option<SocketAddr>)>,
    cache: BTreeMap<HostPort, (SocketAddr, Instant)>,
    inflight: BTreeSet<HostPort>,
    last_attempt: BTreeMap<HostPort, Instant>,
    wake_rx: Option<std::os::fd::OwnedFd>,
}

impl AsyncResolver {
    fn new() -> Self {
        use std::os::fd::FromRawFd;
        let (req_tx, req_rx) = std::sync::mpsc::sync_channel::<HostPort>(64);
        let (res_tx, res_rx) = std::sync::mpsc::channel::<(HostPort, Option<SocketAddr>)>();
        let mut pipe_fds = [-1i32; 2];
        let (wake_rx, wake_tx) = if unsafe {
            libc::pipe2(pipe_fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC)
        } == 0
        {
            unsafe {
                (
                    Some(std::os::fd::OwnedFd::from_raw_fd(pipe_fds[0])),
                    Some(std::os::fd::OwnedFd::from_raw_fd(pipe_fds[1])),
                )
            }
        } else {
            (None, None)
        };
        let _ = std::thread::Builder::new()
            .name("ento-dns-lookup".into())
            .spawn(move || {
                while let Ok(hp) = req_rx.recv() {
                    let res = resolve_host_port(&hp).ok();
                    if res_tx.send((hp, res)).is_err() {
                        break;
                    }
                    if let Some(ref wfd) = wake_tx {
                        let b: u8 = 1;
                        let _ = unsafe {
                            libc::write(wfd.as_raw_fd(), (&b as *const u8).cast(), 1)
                        };
                    }
                }
            });
        Self {
            req_tx,
            res_rx,
            cache: BTreeMap::new(),
            inflight: BTreeSet::new(),
            last_attempt: BTreeMap::new(),
            wake_rx,
        }
    }

    fn wake_fd(&self) -> Option<i32> {
        self.wake_rx.as_ref().map(|f| f.as_raw_fd())
    }

    fn is_inflight(&self, hp: &HostPort) -> bool {
        self.inflight.contains(hp)
    }

    fn trigger_lookup(&mut self, hp: &HostPort, now: Instant) {
        if !matches!(hp, HostPort::Name { .. }) || self.inflight.contains(hp) {
            return;
        }
        if self
            .last_attempt
            .get(hp)
            .is_some_and(|t| now.duration_since(*t) < Duration::from_secs(RESOLVER_MIN_REFRESH_SECS))
        {
            return;
        }
        if self.req_tx.try_send(hp.clone()).is_ok() {
            self.inflight.insert(hp.clone());
            self.last_attempt.insert(hp.clone(), now);
        }
    }

    /// Request a background DNS refresh after a connection failure (rate-limited to once per 5 s),
    /// while keeping the last known address cached until a new one arrives.
    fn note_connect_failed(&mut self, hp: &HostPort) {
        self.trigger_lookup(hp, Instant::now());
    }

    fn poll_results(&mut self) -> bool {
        if let Some(ref rfd) = self.wake_rx {
            let mut drain = [0u8; 64];
            loop {
                let n = unsafe {
                    libc::read(
                        rfd.as_raw_fd(),
                        drain.as_mut_ptr().cast(),
                        drain.len(),
                    )
                };
                if n <= 0 {
                    break;
                }
            }
        }
        let mut changed = false;
        while let Ok((hp, res)) = self.res_rx.try_recv() {
            self.inflight.remove(&hp);
            if let Some(addr) = res {
                self.cache.insert(hp, (addr, Instant::now()));
            }
            changed = true;
        }
        changed
    }

    fn resolve(&mut self, hp: &HostPort) -> Option<SocketAddr> {
        match hp {
            HostPort::Ipv4 { ip, port } => {
                return Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(*ip)), *port));
            }
            HostPort::Ipv6 { ip, port } => {
                return Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(*ip)), *port));
            }
            HostPort::Name { .. } => {}
        }
        let now = Instant::now();
        let cached = self.cache.get(hp).copied();
        let needs_lookup = match cached {
            None => true,
            Some((_, at)) => now.duration_since(at) >= Duration::from_secs(RESOLVER_TTL_SECS),
        };
        if needs_lookup {
            self.trigger_lookup(hp, now);
        }
        cached.map(|(addr, _)| addr)
    }
}

fn schedule_blind_retry(retry: &mut BTreeMap<HostPort, (Instant, u64)>, hp: HostPort) {
    let prev = retry.get(&hp).map(|(_, secs)| *secs).unwrap_or(0);
    let next = if prev == 0 { 2 } else { (prev * 2).min(60) };
    retry.insert(hp, (Instant::now() + Duration::from_secs(next), next));
}

pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

pub fn resolve_host_port(hp: &HostPort) -> io::Result<SocketAddr> {
    match hp {
        HostPort::Ipv4 { ip, port } => Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(*ip)), *port)),
        HostPort::Ipv6 { ip, port } => Ok(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(*ip)), *port)),
        HostPort::Name { name, port } => format!("{name}:{port}")
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| io::Error::other(format!("DNS resolution failed for {name}:{port}"))),
    }
}

pub fn sign_entry_ordered(body: EntryBody, signers: &[&SigningKey]) -> Result<Entry, String> {
    let body_bytes = body.to_bytes();
    let mut sigs: Vec<KeySignature> = Vec::with_capacity(signers.len());
    for sk in signers {
        let sig = sk
            .sign("body", &body_bytes)
            .map_err(|e| format!("sign failed: {e}"))?;
        sigs.push(KeySignature {
            key_hash: sk.public_key().key_hash(),
            sig,
        });
    }
    sigs.sort_by_key(|ks| ks.key_hash);
    Ok(Entry {
        body,
        signatures: sigs,
    })
}

/// Buffered TLS ciphertext writer into a smoltcp TCP socket (never drops partial writes).
/// Returns `false` if queued output exceeds `SESSION_MAX_QUEUED_TX_BYTES`.
fn flush_tls_to_sock(
    mut tls_write: impl FnMut(&mut Vec<u8>) -> io::Result<usize>,
    tx_buf: &mut Vec<u8>,
    tx_off: &mut usize,
    sock: &mut smoltcp::socket::tcp::Socket<'static>,
) -> bool {
    loop {
        match tls_write(tx_buf) {
            Ok(0) => break,
            Ok(_) => {
                if tx_buf.len().saturating_sub(*tx_off) > SESSION_MAX_QUEUED_TX_BYTES {
                    return false;
                }
            }
            Err(_) => return false,
        }
    }
    if *tx_off < tx_buf.len() && sock.may_send() {
        if let Ok(sent) = sock.send_slice(&tx_buf[*tx_off..]) {
            *tx_off += sent;
        }
        if *tx_off >= tx_buf.len() {
            tx_buf.clear();
            *tx_off = 0;
        } else if *tx_off > 16384 {
            tx_buf.drain(..*tx_off);
            *tx_off = 0;
        }
    }
    tx_buf.len().saturating_sub(*tx_off) <= SESSION_MAX_QUEUED_TX_BYTES
}

/// Outbound actions produced while handling peer payloads or inbound data-WG packets.
enum OutboundAction {
    SendPeer { to: u32, payload: PeerPayload },
    SendRelay { to: u32, packet: Vec<u8> },
}

/// Synchronous in-process client control connection over UDP WireGuard (or blind relay tunnel=1) + smoltcp + TLS 1.3 PQ.
struct ClientControlSession {
    udp: UdpSocket,
    remote_udp: SocketAddr,
    node_wg: [u8; 32],
    wg: WgEngine,
    net: ControlNet,
    sock: SocketHandle,
    tls: ClientConnection,
    tls_tx_buf: Vec<u8>,
    tls_tx_off: usize,
    reader: FrameReader,
    peer_auth: Option<Auth>,
    verified_node_state: Option<(Hash, Hash)>,
    cached_reflex: Option<([u8; 8], [u8; 32])>,
    auth_sent: bool,
    using_blind: bool,
    start: Instant,
    last_wg_timers: Instant,
    last_wg_kick: Instant,
    wg_retry_secs: u64,
    udp_rx_count: u64,
    rtt_ms: u64,
    rx_bytes: usize,
    next_req: u32,
}

impl ClientControlSession {
    fn connect(
        local_wg_priv: [u8; 32],
        local_ctrl_ip: Ipv6Addr,
        remote_ctrl_ip: Ipv6Addr,
        remote_udp: SocketAddr,
        node_wg: [u8; 32],
        is_any_node: bool,
    ) -> Result<Self, String> {
        let bind_addr: SocketAddr = match remote_udp {
            SocketAddr::V4(_) => "0.0.0.0:0".parse().unwrap(),
            SocketAddr::V6(_) => "[::]:0".parse().unwrap(),
        };
        let udp = bind_udp(bind_addr, false).map_err(|e| format!("bind udp: {e}"))?;
        let mut wg = WgEngine::new(local_wg_priv, WG_DATA_MTU);
        wg.add_peer(node_wg, None, Some(20));

        let mut net = ControlNet::new(&[local_ctrl_ip]);
        if is_any_node {
            net.set_any_node_peer(node_wg);
        } else {
            net.allow_peer(node_wg, remote_ctrl_ip);
        }
        let local_port: u16 = 30000 + (rand::random::<u16>() % 30000);
        let sock = net.connect_tcp(remote_ctrl_ip, local_port);

        let tls_cfg = build_client_config().map_err(|e| format!("tls cfg: {e}"))?;
        let mut tls = ClientConnection::new(tls_cfg, ServerName::try_from("ento").unwrap())
            .map_err(|e| format!("tls conn: {e}"))?;
        tls.set_buffer_limit(None);

        Ok(Self {
            udp,
            remote_udp,
            node_wg,
            wg,
            net,
            sock,
            tls,
            tls_tx_buf: Vec::new(),
            tls_tx_off: 0,
            reader: FrameReader::default(),
            peer_auth: None,
            verified_node_state: None,
            cached_reflex: None,
            auth_sent: false,
            using_blind: false,
            start: Instant::now(),
            last_wg_timers: Instant::now(),
            last_wg_kick: Instant::now(),
            wg_retry_secs: 1,
            udp_rx_count: 0,
            rtt_ms: 0,
            rx_bytes: 0,
            next_req: 1,
        })
    }

    /// True if connection setup timed out: 3 s if nothing has arrived from the node (dead node),
    /// or 15 s if packets are arriving and the handshake is progressing on a slow link.
    fn connect_timed_out(&self, connected_at: Instant) -> bool {
        let limit = if self.udp_rx_count == 0 {
            Duration::from_secs(3)
        } else {
            Duration::from_secs(15)
        };
        connected_at.elapsed() >= limit
    }

    /// Adaptive `Sync` deadline: `wait + margin`, where margin is 1.5 s on normal links
    /// and scales up to 6 s on high-latency satellite links.
    fn sync_timeout(&self, wait_secs: u64) -> Duration {
        let margin_ms = (self.rtt_ms.saturating_mul(2) + 500).clamp(1500, 6000);
        Duration::from_millis(wait_secs * 1000 + margin_ms)
    }

    fn record_rx_packet(&mut self) {
        if self.udp_rx_count == 0 {
            self.rtt_ms = self.last_wg_kick.elapsed().as_millis() as u64;
        }
        self.udp_rx_count = self.udp_rx_count.saturating_add(1);
    }

    fn raw_fd(&self) -> i32 {
        self.udp.as_raw_fd()
    }

    /// Milliseconds until this session's TCP timers next need a pump.
    fn next_poll_ms(&mut self) -> Option<u64> {
        self.net.next_poll_ms(self.start.elapsed().as_millis() as i64)
    }

    fn needs_fast_poll(&self) -> bool {
        self.tls.is_handshaking()
            || self.tls.wants_write()
            || self.tls_tx_off < self.tls_tx_buf.len()
            || !self.auth_sent
            || self.peer_auth.is_none()
    }

    fn is_ready(&self) -> bool {
        !self.tls.is_handshaking() && self.auth_sent && self.peer_auth.is_some()
    }

    fn alloc_req(&mut self) -> u32 {
        let r = self.next_req;
        self.next_req = self.next_req.wrapping_add(1).max(1);
        r
    }

    fn send_frame(&mut self, frame: &FabricFrame) -> Result<(), String> {
        let wire = frame.to_wire().map_err(|e| format!("frame encode: {e}"))?;
        self.tls
            .writer()
            .write_all(&wire)
            .map_err(|e| format!("tls write: {e}"))?;
        Ok(())
    }

    fn queued_tx_bytes(&mut self) -> usize {
        self.tls_tx_buf
            .len()
            .saturating_sub(self.tls_tx_off)
            .saturating_add(self.net.socket_mut(self.sock).send_queue())
    }

    /// Queue a relayed WireGuard packet, dropping it silently if at least
    /// `RELAY_PACKET_DROP_QUEUE_BYTES` is already queued on this session.
    fn send_relay_frame(&mut self, frame: &FabricFrame) {
        if self.queued_tx_bytes() >= RELAY_PACKET_DROP_QUEUE_BYTES {
            return;
        }
        if let Ok(wire) = frame.to_wire() {
            if self.tls.writer().write_all(&wire).is_ok() {
                while self.tls.wants_write() {
                    match self.tls.write_tls(&mut self.tls_tx_buf) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
            }
        }
    }

    /// Feed a control-tunnel WireGuard packet received over a blind relay (`tunnel = 1`).
    fn inject_blind_control_wg(
        &mut self,
        wg_bytes: &[u8],
        blind: &mut BlindRelayClient,
    ) {
        self.record_rx_packet();
        for ev in self.wg.decapsulate(wg_bytes) {
            match ev {
                WgEvent::Decrypted { peer_pub, ip_packet } => {
                    self.net.inject_from_peer(&peer_pub, ip_packet);
                }
                WgEvent::Transmit { wg_packet, .. } => {
                    let _ = blind.send_packet(1, self.node_wg, wg_packet);
                }
                WgEvent::CookieReply { .. } => {}
            }
        }
    }

    fn send_wg_pkt(&self, wg_pkt: Vec<u8>, blind: &mut Option<&mut BlindRelayClient>) {
        if let Some(rc) = blind.as_deref_mut() {
            if rc.is_confirmed() {
                let _ = rc.send_packet(1, self.node_wg, wg_pkt);
                return;
            }
        }
        let _ = self.udp.send_to(&wg_pkt, self.remote_udp);
    }

    fn flush_tx(&mut self) {
        if !self.using_blind {
            self.flush_tx_via(None);
        }
    }

    fn flush_tx_via(&mut self, mut blind: Option<&mut BlindRelayClient>) {
        if blind.as_ref().is_some_and(|rc| rc.is_confirmed()) {
            self.using_blind = true;
        }
        let now_ms = self.start.elapsed().as_millis() as i64;
        flush_tls_to_sock(
            |buf| self.tls.write_tls(buf),
            &mut self.tls_tx_buf,
            &mut self.tls_tx_off,
            self.net.socket_mut(self.sock),
        );
        for (peer, ip_pkt) in self.net.poll(now_ms) {
            if let Some(wg_pkt) = self.wg.encapsulate(&peer, &ip_pkt) {
                self.send_wg_pkt(wg_pkt, &mut blind);
            }
        }
    }

    /// Pump UDP (or optional blind relay) <-> WG <-> smoltcp <-> TLS and return any received fabric frames.
    fn pump(
        &mut self,
        my_network: Hash,
        my_device: u32,
        my_sk: &SigningKey,
    ) -> Result<Vec<FabricFrame>, String> {
        self.pump_via(my_network, my_device, my_sk, None)
    }

    fn pump_via(
        &mut self,
        my_network: Hash,
        my_device: u32,
        my_sk: &SigningKey,
        mut blind: Option<&mut BlindRelayClient>,
    ) -> Result<Vec<FabricFrame>, String> {
        let now_ms = self.start.elapsed().as_millis() as i64;

        // 1. Read UDP packets from node -> WG -> smoltcp
        if blind.as_ref().is_some_and(|rc| rc.is_confirmed()) {
            self.using_blind = true;
        }
        let mut buf = [0u8; 2048];
        loop {
            match self.udp.recv_from(&mut buf) {
                Ok((n, src)) => {
                    self.record_rx_packet();
                    for ev in self.wg.decapsulate_from(src, &buf[..n]) {
                        match ev {
                            WgEvent::Decrypted { peer_pub, ip_packet } => {
                                self.net.inject_from_peer(&peer_pub, ip_packet);
                            }
                            WgEvent::Transmit { wg_packet, .. } => {
                                let _ = self.udp.send_to(&wg_packet, self.remote_udp);
                            }
                            WgEvent::CookieReply { wg_packet } => {
                                let _ = self.udp.send_to(&wg_packet, src);
                            }
                        }
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }

        // 2. Pump smoltcp -> WG -> UDP or blind relay
        for (peer, ip_pkt) in self.net.poll(now_ms) {
            if let Some(wg_pkt) = self.wg.encapsulate(&peer, &ip_pkt) {
                self.send_wg_pkt(wg_pkt, &mut blind);
            }
        }
        if self.last_wg_timers.elapsed() >= Duration::from_millis(250) {
            self.last_wg_timers = Instant::now();
            for ev in self.wg.update_timers() {
                if let WgEvent::Transmit { wg_packet, .. } = ev {
                    self.send_wg_pkt(wg_packet, &mut blind);
                }
            }
        }
        // Exponential-backoff WireGuard handshake retry (1 s, 3 s, 5 s) while nothing has arrived
        // from the node yet — fast on lossy links without clobbering high-RTT handshakes.
        if self.udp_rx_count == 0
            && matches!(
                self.net.socket_mut(self.sock).state(),
                smoltcp::socket::tcp::State::SynSent
            )
            && self.last_wg_kick.elapsed() >= Duration::from_secs(self.wg_retry_secs)
        {
            self.last_wg_kick = Instant::now();
            self.wg_retry_secs = match self.wg_retry_secs {
                1 => 3,
                3 => 5,
                _ => 5,
            };
            if let Some(init) = self.wg.initiate_handshake(&self.node_wg) {
                self.send_wg_pkt(init, &mut blind);
            }
        }

        // 3. Pump TCP <-> TLS (drain full recv buffer and consume all TLS records in each slice)
        flush_tls_to_sock(
            |buf| self.tls.write_tls(buf),
            &mut self.tls_tx_buf,
            &mut self.tls_tx_off,
            self.net.socket_mut(self.sock),
        );
        loop {
            if !self.net.socket_mut(self.sock).can_recv() {
                break;
            }
            let mut tmp = [0u8; 8192];
            let Ok(n) = self.net.socket_mut(self.sock).recv_slice(&mut tmp) else {
                break;
            };
            if n == 0 {
                break;
            }
            self.rx_bytes = self.rx_bytes.saturating_add(n);
            let mut slice = &tmp[..n];
            while !slice.is_empty() {
                match self.tls.read_tls(&mut slice) {
                    Ok(0) => break,
                    Ok(_) => {
                        self.tls
                            .process_new_packets()
                            .map_err(|e| format!("tls process: {e}"))?;
                        // Drain decrypted plaintext immediately so rustls's 64 KiB plaintext buffer never fills
                        if !self.tls.is_handshaking() {
                            let mut app = [0u8; 16384];
                            loop {
                                match self.tls.reader().read(&mut app) {
                                    Ok(0) => break,
                                    Ok(m) => self.reader.push(&app[..m]),
                                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                                    Err(_) => break,
                                }
                            }
                        }
                    }
                    Err(e) => return Err(format!("tls read: {e}")),
                }
            }
        }

        // 4. Once TLS handshake completes, send Auth automatically
        if !self.tls.is_handshaking() && !self.auth_sent {
            let binding = export_auth_binding(&self.tls).map_err(|e| format!("exporter: {e}"))?;
            let auth = build_auth(my_network, my_device, my_sk, binding)
                .map_err(|e| format!("build auth: {e}"))?;
            self.send_frame(&FabricFrame::Auth(auth))?;
            self.auth_sent = true;
        }

        // Flush TLS writes again only when there is pending outbound TLS data (e.g. Auth/handshake)
        if self.tls.wants_write() || self.tls_tx_off < self.tls_tx_buf.len() {
            self.flush_tx_via(blind);
        }

        // 5. Read decrypted TLS plaintext -> frames
        let mut frames = Vec::new();
        if !self.tls.is_handshaking() {
            let mut app = [0u8; 16384];
            loop {
                match self.tls.reader().read(&mut app) {
                    Ok(0) => break,
                    Ok(n) => self.reader.push(&app[..n]),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => break,
                }
            }
            while let Some(body) = self.reader.next_body().map_err(|e| format!("frame: {e}"))? {
                let f = FabricFrame::from_body(&body).map_err(|e| format!("decode frame: {e}"))?;
                if let FabricFrame::Auth(a) = f {
                    self.peer_auth = Some(a);
                    self.verified_node_state = None;
                } else {
                    frames.push(f);
                }
            }
        }
        Ok(frames)
    }

    fn binding(&self) -> Result<[u8; 32], String> {
        export_auth_binding(&self.tls).map_err(|e| format!("exporter: {e}"))
    }

    /// Verify the connected node's `Auth` cryptographically once per session (ML-DSA-65 + Ed25519
    /// + TLS exporter binding), then on subsequent ticks re-check membership and key identity only
    /// when `state.head` advances.
    fn verify_node_auth(&mut self, expected_node: u32, state: &State) -> Result<(), String> {
        let Some(ref auth) = self.peer_auth else {
            return Err("missing node Auth".into());
        };
        if let Some((verified_head, expected_kh)) = self.verified_node_state {
            if state.head == verified_head {
                return Ok(());
            }
            verify_cached_node_membership(expected_node, expected_kh, state)?;
            self.verified_node_state = Some((state.head, expected_kh));
            return Ok(());
        }
        let binding = self.binding()?;
        verify_node_auth_on_client(auth, &binding, &state.network, expected_node, state)
            .map_err(|e| e.to_string())?;
        let kh = state
            .devices
            .get(&expected_node)
            .ok_or("node device missing")?
            .key
            .key_hash();
        self.verified_node_state = Some((state.head, kh));
        Ok(())
    }

    fn reflex_key(&mut self, network: &Hash) -> Result<([u8; 8], [u8; 32]), String> {
        if let Some(rk) = self.cached_reflex {
            return Ok(rk);
        }
        let rk = export_reflex(&self.tls, network).map_err(|e| format!("reflex exporter: {e}"))?;
        self.cached_reflex = Some(rk);
        Ok(rk)
    }

    /// Say goodbye without waiting. If that gets lost, the node drops the session after a while.
    fn close_quickly(&mut self) {
        self.tls.send_close_notify();
        self.flush_tx_via(None);
        self.net.socket_mut(self.sock).close();
        self.flush_tx_via(None);
    }

    /// Send TLS close_notify + TCP FIN and flush briefly so the node frees the session right away.
    fn close_clean(&mut self, blind: &mut Option<BlindRelayClient>) {
        self.tls.send_close_notify();
        {
            let b_opt = blind.as_mut().filter(|r| r.is_confirmed());
            self.flush_tx_via(b_opt);
        }
        self.net.socket_mut(self.sock).close();
        for _ in 0..4 {
            {
                let b_opt = blind.as_mut().filter(|r| r.is_confirmed());
                self.flush_tx_via(b_opt);
            }
            if let Some(rc) = blind.as_mut() {
                let _ = rc.pump();
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}


struct Daemon {
    device_id: u32,
    dev_sk: SigningKey,
    wg_priv: [u8; 32],
    wg_pub: [u8; 32],
    v4: Ipv4Addr,
    active_exit: Option<u32>,
    ctl_path: PathBuf,
    ctl_listener: UnixListener,
    tun: TunDevice,
    paxos: PaxosNode<DiskStore>,
    data_wg: WgEngine,
    data_udp: UdpSocket,
    data_udp_port: u16,
    direct_mgr: DirectManager,
    resolver: AsyncResolver,
    blind_conns: BTreeMap<HostPort, BlindRelayClient>,
    blind_retry: BTreeMap<HostPort, (Instant, u64)>,
    node_peer_relay: BTreeMap<[u8; 32], HostPort>,
    client_blind_hp: Option<HostPort>,
    last_blind_advertised: Option<HostPort>,
    psk_mgr: PskManager<DiskStore>,
    filter: PacketFilter,
    installed_routes: BTreeSet<(String, bool)>,
    warned_routes: BTreeSet<(String, bool)>,
    freshness: FreshnessTracker,
    last_current_flushed: i64,
    peer_wg_by_id: BTreeMap<u32, [u8; 32]>,
    peer_id_by_wg: BTreeMap<[u8; 32], u32>,
    peer_via: BTreeMap<u32, Via>,
    psk_needed: VecDeque<u32>,
    inflight_offer_reqs: BTreeMap<u32, u32>,
    pending_client_submits: BTreeMap<u32, (UnixStream, Instant)>,
    waiting_sync_submits: Vec<(UnixStream, u64, Instant)>,
    pending_node_use: Option<PendingNodeUse>,
    node_ctrl_udp: Option<node_udp::NodeUdp>,
    node_ctrl_wg: Option<WgEngine>,
    node_ctrl_net: Option<ControlNet>,
    node_peer_udp: BTreeMap<[u8; 32], node_udp::UdpPath>,
    node_reflex: BTreeMap<[u8; 8], [u8; 32]>,
    node_sessions: Vec<NodeServerSession>,
    peer_node_conns: BTreeMap<u32, PeerNodeConn>,
    peer_node_retry_at: BTreeMap<u32, Instant>,
    pending_proposal: Option<PendingProposal>,
    submit_queue: VecDeque<QueuedSubmit>,
    grace_grants: BTreeMap<Hash, ([u8; 32], Instant)>,
    tls_srv_cfg: std::sync::Arc<rustls::ServerConfig>,
    start: Instant,
    client_sess: Option<(u32, ClientControlSession, Instant)>,
    client_sync_inflight: Option<(u32, Instant)>,
    client_node_idx: usize,
    other_nodes: BTreeMap<u32, OtherNode>,
    other_node_retry: BTreeMap<u32, Instant>,
    /// Nodes that did not answer when we last tried.
    silent_nodes: BTreeSet<u32>,
    last_psk_poll: Instant,
    last_direct_poll: Instant,
    last_timer_tick: Instant,
    last_node_wg_timers: Instant,
    last_net_check: Instant,
    last_local_cands: Vec<crate::types::IpPort>,
    dns: Option<DnsRuntime>,
    tunnel_dns: Option<TunnelDns>,
    last_tun_packet: Instant,
    suspended: Duration,
    tun_buf: [u8; 2048],
    udp_buf: [u8; 2048],
    // Dropped last so the TUN interface and sockets close before the state lock is released.
    _lock_file: std::fs::File,
}

impl Daemon {
    fn start(
        dir: &Path,
        tun_source: TunSource,
        active_exit: Option<u32>,
        tpm_device: Option<&Path>,
        dns_opts: Option<DnsOptions>,
    ) -> Result<Self, String> {

        match std::fs::metadata(dir.join("identity.json")) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(format!(
                    "no network configured in {} (run 'ento init' or 'ento join' first)",
                    dir.display()
                ));
            }
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                return Err(format!(
                    "permission denied accessing {} (run as root)",
                    dir.display()
                ));
            }
            _ => {}
        }

        // Prevent two daemons from running against the same state directory
        let lock_path = dir.join(".lock");
        let _lock_file = {
            let f = std::fs::OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .open(&lock_path)
                .map_err(|e| {
                    if e.kind() == io::ErrorKind::PermissionDenied {
                        format!("permission denied accessing {} (run as root)", dir.display())
                    } else {
                        format!("open {}: {e}", lock_path.display())
                    }
                })?;
            let rc = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc != 0 {
                return Err(format!(
                    "ento is already running for {} (stop it first or pass --dir)",
                    dir.display()
                ));
            }
            f
        };

        let store = DiskStore::open(dir).map_err(|e| format!("open store: {e}"))?;
        store.cleanup_stale_tmp_files();
        let protection = match &tun_source {
            TunSource::Kernel(_) => KeyProtection::None { tpm_device },
            TunSource::Provided { host, .. } => KeyProtection::App(host.clone()),
        };
        let (device_id, dev_sk, wg_priv) =
            DiskDeviceKeyBackend::with_protection(store.clone(), &protection)
                .load_device_keys()
                .map_err(|e| {
                    if e.contains("Permission denied") {
                        format!("permission denied reading {} (run as root)", dir.display())
                    } else {
                        e
                    }
                })?;
        let last_cur = store.last_current();

        let paxos = PaxosNode::restart(device_id, dev_sk.clone(), store.clone())
            .map_err(|e| format!("load ledger: {e}"))?;
        if paxos.halted_fork {
            return Err("node is halted due to a ledger fork; manual recovery required".into());
        }

        let is_node = paxos.is_node();
        let v4 = paxos.state.root.ipv4.ip_for_device(device_id);
        let v6 = ula_ipv6(&paxos.state.network, device_id);

        let mut warned_routes: BTreeSet<(String, bool)> = BTreeSet::new();
        let mut tunnel_dns = None;
        let mut tun = match tun_source {
            TunSource::Kernel(iface) => {
                open_kernel_tun(iface, v4, paxos.state.root.ipv4, v6, active_exit.is_some())?
            }
            TunSource::Provided { host, name_as } => {
                tunnel_dns = name_as
                    .map(|label| TunnelDns::new(label, &paxos.state, host.clone()))
                    .transpose()?;
                let peers = compute_peers(&paxos.state, device_id);
                let request = TunRequest {
                    v4,
                    v4_prefix: paxos.state.root.ipv4.len,
                    v6,
                    v6_prefix: 48,
                    mtu: WG_DATA_MTU,
                    routes: wanted_routes(&paxos.state, peers.iter(), "", &mut warned_routes),
                    default_route: active_exit.is_some(),
                    dns: tunnel_dns.as_ref().map(|_| dns_address(&paxos.state.network)),
                };
                TunDevice::from_host(request, host)
                    .map_err(|e| format!("tunnel not created: {e}"))?
            }
        };
        println!(
            "{} is up: {}{} (device #{}, height {}, {})",
            tun.name,
            v4,
            if tun.has_ipv6() { format!(" {v6}") } else { String::new() },
            device_id,
            paxos.state.height,
            if is_node { "node" } else { "device" }
        );

        // Bind local UNIX control socket with strict 0600 permissions regardless of umask
        let ctl_path = dir.join("ctl.sock");
        let _ = std::fs::remove_file(&ctl_path);
        let ctl_listener = UnixListener::bind(&ctl_path).map_err(|e| format!("bind ctl.sock: {e}"))?;
        std::fs::set_permissions(&ctl_path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod ctl.sock 0600: {e}"))?;
        ctl_listener
            .set_nonblocking(true)
            .map_err(|e| format!("nonblock ctl.sock: {e}"))?;

        // Data plane: userspace WireGuard + PSK manager + stateful receiver filter + direct-path UDP (DF=1)
        let mut data_wg = WgEngine::new(wg_priv, WG_DATA_MTU);
        let wg_pub = data_wg.public_key();
        let data_udp = bind_udp("0.0.0.0:0".parse().unwrap(), true)
            .map_err(|e| format!("bind data UDP: {e}"))?;
        let data_udp_port = data_udp.local_addr().map(|a| a.port()).unwrap_or(0);
        let mut direct_mgr = DirectManager::new(paxos.state.network, device_id, dev_sk.clone());
        let resolver = AsyncResolver::new();
        let mut psk_mgr = PskManager::new(
            paxos.state.network,
            device_id,
            dev_sk.clone(),
            store.clone(),
        );
        let exit_local_excludes = gather_local_prefixes(&tun.name);
        let mut filter = PacketFilter::new(device_id, paxos.state.clone(), exit_local_excludes);
        filter.set_active_exit(active_exit);
        let mut installed_routes: BTreeSet<(String, bool)> = BTreeSet::new();
        let freshness = FreshnessTracker::from_stored(last_cur);
        let mut peer_wg_by_id: BTreeMap<u32, [u8; 32]> = BTreeMap::new();
        let mut peer_id_by_wg: BTreeMap<[u8; 32], u32> = BTreeMap::new();
        let mut psk_needed: VecDeque<u32> = VecDeque::new();

        // Sync initial peers & OS routes from ledger
        reconcile_data_peers(
            device_id,
            &paxos.state,
            &mut data_wg,
            &mut psk_mgr,
            &mut filter,
            &mut direct_mgr,
            &mut peer_wg_by_id,
            &mut peer_id_by_wg,
            &mut psk_needed,
        );
        reconcile_os_routes(
            &mut tun,
            &paxos.state,
            &peer_wg_by_id,
            &mut installed_routes,
            &mut warned_routes,
        );

        let tls_srv_cfg = build_server_config().map_err(|e| format!("tls server cfg: {e}"))?;
        let start = Instant::now();
        let last_local_cands = gather_local_candidates(data_udp_port, None, &tun.name);

        let dns = match dns_opts {
            Some(opts) => match setup_dns(opts, &tun.name, v4, tun.has_ipv6(), &paxos.state) {
                Ok(runtime) => Some(runtime),
                Err(e) => {
                    eprintln!("DNS setup failed ({e}); continuing without names");
                    None
                }
            },
            None => None,
        };

        Ok(Self {
            device_id,
            dev_sk,
            wg_priv,
            wg_pub,
            v4,
            active_exit,
            ctl_path,
            ctl_listener,
            tun,
            paxos,
            data_wg,
            data_udp,
            data_udp_port,
            direct_mgr,
            resolver,
            blind_conns: BTreeMap::new(),
            blind_retry: BTreeMap::new(),
            node_peer_relay: BTreeMap::new(),
            client_blind_hp: None,
            last_blind_advertised: None,
            psk_mgr,
            filter,
            installed_routes,
            warned_routes,
            freshness,
            last_current_flushed: last_cur,
            peer_wg_by_id,
            peer_id_by_wg,
            peer_via: BTreeMap::new(),
            psk_needed,
            inflight_offer_reqs: BTreeMap::new(),
            pending_client_submits: BTreeMap::new(),
            waiting_sync_submits: Vec::new(),
            pending_node_use: None,
            node_ctrl_udp: None,
            node_ctrl_wg: None,
            node_ctrl_net: None,
            node_peer_udp: BTreeMap::new(),
            node_reflex: BTreeMap::new(),
            node_sessions: Vec::new(),
            peer_node_conns: BTreeMap::new(),
            peer_node_retry_at: BTreeMap::new(),
            pending_proposal: None,
            submit_queue: VecDeque::new(),
            grace_grants: BTreeMap::new(),
            tls_srv_cfg,
            start,
            client_sess: None,
            client_sync_inflight: None,
            client_node_idx: 0,
            other_nodes: BTreeMap::new(),
            other_node_retry: BTreeMap::new(),
            silent_nodes: BTreeSet::new(),
            last_psk_poll: Instant::now(),
            last_direct_poll: Instant::now(),
            last_timer_tick: Instant::now(),
            last_node_wg_timers: Instant::now(),
            last_net_check: Instant::now(),
            last_local_cands,
            dns,
            tunnel_dns,
            last_tun_packet: Instant::now(),
            suspended: time_suspended(),
            tun_buf: [0u8; 2048],
            udp_buf: [0u8; 2048],
            _lock_file,
        })
    }

    fn run(&mut self) -> Result<(), String> {
        while !STOP_REQUESTED.load(Ordering::SeqCst) {
            let now = now_unix();
            let now_ms = self.start.elapsed().as_millis() as i64;
            let mut did_work = self.resolver.poll_results();
            let is_node = self.paxos.is_node();

            if let Some(ref mut dns_runtime) = self.dns {
                if dns_runtime.poll(&self.paxos.state, self.v4) {
                    did_work = true;
                }
            }

            self.sync_node_role(is_node)?;
            self.handle_ctl_socket(is_node, now, &mut did_work);
            self.pump_pending_node_use(&mut did_work);
            let my_blind = self.pump_blind_relays(is_node, now, &mut did_work);

            if is_node {
                self.other_nodes.clear();
                self.pump_node_control(now, now_ms, &my_blind, &mut did_work);
            } else {
                self.pump_client_control(now, &my_blind, &mut did_work);
                self.pump_other_nodes(now, &my_blind, &mut did_work);
            }

            self.pump_client_submit_waiters();
            self.pump_direct_udp(now, &mut did_work);
            self.pump_direct_and_psk(is_node, now, &my_blind);
            self.pump_tun_outbound(is_node, now, &my_blind, &mut did_work);
            self.pump_data_wg_timers(is_node, now, &my_blind);

            if !did_work {
                self.wait_for_events();
            }
        }
        Ok(())
    }

    fn status(&self, is_node: bool, now: i64) -> Status {
        let state = &self.paxos.state;
        let devices = state.devices.iter().map(|(&number, dev)| DeviceStatus {
            number,
            name: dev.name.as_str().to_string(),
            ipv4: state.root.ipv4.ip_for_device(number),
            ipv6: (number != self.device_id || self.tun.has_ipv6())
                .then(|| ula_ipv6(&state.network, number)),
            tags: dev.tags.iter().map(|t| t.as_str().to_string()).collect(),
            node: state.root.nodes.iter().any(|n| n.device == number),
            answers: if self.silent_nodes.contains(&number) {
                Some(false)
            } else {
                self.freshness.answered(number).map(|_| true)
            },
            allowed: number == self.device_id || self.peer_wg_by_id.contains_key(&number),
            direct: self.direct_mgr.direct_endpoint(number),
            routes: dev.routes.iter().map(|r| format_prefix(r).0).collect(),
        });
        Status {
            network: hex::encode(&state.network[..8]),
            height: state.height,
            device: self.device_id,
            connected: is_node
                || self.client_sess.as_ref().is_some_and(|(_, s, _)| s.is_ready()),
            stale: self.freshness.is_stale(now, state.root.max_stale),
            confirmed: now - self.freshness.last_current,
            max_stale: state.root.max_stale.into(),
            grants: state.grants.len(),
            blind_relays: (self.blind_conns.iter())
                .filter(|(_, rc)| rc.is_confirmed())
                .map(|(hp, _)| hp.format_uri())
                .collect(),
            devices: devices.collect(),
        }
    }

    // A. Local UNIX control socket (invite / policy / allow / revoke / add-node / status)
    fn handle_ctl_socket(&mut self, is_node: bool, now: i64, did_work: &mut bool) {
        if let Ok((mut stream, _)) = self.ctl_listener.accept() {
            *did_work = true;
            match parse_ctl_request(&mut stream) {
                Ok(CtlRequest::Status) => {
                    let resp = match serde_json::to_string(&self.status(is_node, now)) {
                        Ok(msg) => CtlResponse::Ok { msg },
                        Err(e) => CtlResponse::Err { msg: e.to_string() },
                    };
                    write_ctl_response(stream, &resp);
                }
                Ok(CtlRequest::SubmitEntry { entry_hex }) => {
                    let entry_res = hex::decode(&entry_hex)
                        .map_err(|_| "bad hex".to_string())
                        .and_then(|eb| {
                            Entry::from_bytes(&eb).map_err(|_| "bad entry encoding".to_string())
                        });
                    match entry_res {
                        Err(msg) => write_ctl_response(stream, &CtlResponse::Err { msg }),
                        Ok(entry) if is_node => {
                            let consumed = consumed_grant_of(&self.paxos.state, &entry);
                            if self.submit_queue.len() >= 16 {
                                write_ctl_response(
                                    stream,
                                    &CtlResponse::Err { msg: "busy".into() },
                                );
                            } else {
                                self.submit_queue.push_back(QueuedSubmit {
                                    entry,
                                    consumed_grant: consumed,
                                    target: SubmitReplyTarget::CtlStream(stream),
                                });
                            }
                        }
                        Ok(entry) => {
                            if let Some((_, sess, _)) = self.client_sess.as_mut() {
                                if sess.is_ready() {
                                    let r = sess.alloc_req();
                                    match sess.send_frame(&FabricFrame::Submit { req: r, entry }) {
                                        Ok(()) => {
                                            let b_opt = self
                                                .client_blind_hp
                                                .as_ref()
                                                .and_then(|hp| self.blind_conns.get_mut(hp))
                                                .filter(|rc| rc.is_confirmed());
                                            sess.flush_tx_via(b_opt);
                                            self.pending_client_submits.insert(
                                                r,
                                                (stream, Instant::now() + Duration::from_secs(20)),
                                            );
                                        }
                                        Err(e) => {
                                            write_ctl_response(stream, &CtlResponse::Err { msg: e })
                                        }
                                    }
                                } else {
                                    write_ctl_response(
                                        stream,
                                        &CtlResponse::Err {
                                            msg: "node session still connecting".into(),
                                        },
                                    );
                                }
                            } else {
                                write_ctl_response(
                                    stream,
                                    &CtlResponse::Err {
                                        msg: "not connected to any node".into(),
                                    },
                                );
                            }
                        }
                    }
                }
                Ok(CtlRequest::ApplyRecover { entry_hex }) => {
                    let entry_res = hex::decode(&entry_hex)
                        .map_err(|_| "bad hex".to_string())
                        .and_then(|eb| {
                            Entry::from_bytes(&eb).map_err(|_| "bad entry encoding".to_string())
                        });
                    match entry_res {
                        Err(msg) => write_ctl_response(stream, &CtlResponse::Err { msg }),
                        Ok(entry) => match self.paxos.apply_local_recover(entry, now) {
                            Ok(outbounds) => {
                                for ob in outbounds {
                                    let frame = paxos_msg_to_frame(ob.msg);
                                    send_to_peer_node(
                                        ob.to,
                                        &frame,
                                        &mut self.node_sessions,
                                        &mut self.peer_node_conns,
                                    );
                                }
                                // Do not force freshness.last_current here; let majority-of-nodes freshness update it (protocol 2.3).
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
                                println!("recovery block {} committed", self.paxos.state.height);
                                write_ctl_response(
                                    stream,
                                    &CtlResponse::Ok {
                                        msg: format!(
                                            "recovery committed at height {}",
                                            self.paxos.state.height
                                        ),
                                    },
                                );
                            }
                            Err(e) => {
                                write_ctl_response(stream, &CtlResponse::Err { msg: e.to_string() })
                            }
                        },
                    }
                }
                Ok(CtlRequest::UseNode {
                    address_uri,
                    node_wg_hex,
                }) => {
                    let parsed = HostPort::parse_uri(&address_uri)
                        .map_err(|e| format!("invalid node address: {e}"))
                        .and_then(|hp| {
                            let bytes = hex::decode(&node_wg_hex)
                                .map_err(|_| "invalid WireGuard key hex".to_string())?;
                            let wg: [u8; 32] = bytes
                                .try_into()
                                .map_err(|_| "WireGuard key must be 32 bytes".to_string())?;
                            Ok((hp, wg))
                        });
                    match parsed {
                        Err(msg) => write_ctl_response(stream, &CtlResponse::Err { msg }),
                        Ok((_, target_wg)) if is_node && target_wg == self.wg_pub => {
                            write_ctl_response(
                                stream,
                                &CtlResponse::Ok {
                                    msg: format!(
                                        "this device is already that node (height {})",
                                        self.paxos.state.height
                                    ),
                                },
                            );
                        }
                        Ok((_, target_wg))
                            if self.client_sess.as_ref().is_some_and(|(_, s, _)| {
                                s.is_ready() && s.node_wg == target_wg
                            }) =>
                        {
                            // Already connected to this exact node — no disconnect or duplicate WG tunnel!
                            write_ctl_response(
                                stream,
                                &CtlResponse::Ok {
                                    msg: format!(
                                        "already connected to this node (height {})",
                                        self.paxos.state.height
                                    ),
                                },
                            );
                        }
                        Ok((target_hp, target_wg)) => {
                            if let Some(old) = self.pending_node_use.take() {
                                if let Some(mut sess) = old.sess {
                                    let mut no_relay = None;
                                    sess.close_clean(&mut no_relay);
                                }
                                write_ctl_response(
                                    old.stream,
                                    &CtlResponse::Err {
                                        msg: "superseded by newer node use request".into(),
                                    },
                                );
                            }
                            let initial_sess = start_node_use_session(
                                &target_hp,
                                target_wg,
                                self.wg_priv,
                                self.device_id,
                                &mut self.resolver,
                                &mut self.client_sess,
                                &mut self.client_sync_inflight,
                                &mut self.direct_mgr,
                            );
                            match initial_sess {
                                Ok(sess) => {
                                    self.pending_node_use = Some(PendingNodeUse {
                                        stream,
                                        target_hp,
                                        node_wg: target_wg,
                                        sess,
                                        sync_req: None,
                                        chain: Vec::new(),
                                        deadline: Instant::now() + Duration::from_secs(18),
                                    });
                                }
                                Err(msg) => write_ctl_response(stream, &CtlResponse::Err { msg }),
                            }
                        }
                    }
                }
                Err(msg) => write_ctl_response(stream, &CtlResponse::Err { msg }),
            }
        }
    }

    // A2. Blind relay client management (section 4.1):
    //     - Nodes attach to every relay in Root.relays.
    //     - Non-nodes attach when UDP to their node is blocked (>1.2s) or a peer advertises Via.blind.
    fn pump_blind_relays(
        &mut self,
        is_node: bool,
        now: i64,
        did_work: &mut bool,
    ) -> Option<HostPort> {
        let mut desired_relays: BTreeSet<HostPort> = BTreeSet::new();
        if is_node {
            for r in &self.paxos.state.root.relays {
                desired_relays.insert(r.clone());
            }
        } else {
            if self
                .client_blind_hp
                .as_ref()
                .is_some_and(|hp| !self.paxos.state.root.relays.contains(hp))
            {
                self.client_blind_hp = None;
            }
            if self.client_blind_hp.is_none()
                && !self.paxos.state.root.relays.is_empty()
                && self
                    .client_sess
                    .as_ref()
                    .is_some_and(|(_, s, t)| !s.is_ready() && t.elapsed() >= Duration::from_millis(1200))
            {
                self.client_blind_hp = Some(self.paxos.state.root.relays[0].clone());
            }
            if let Some(ref hp) = self.client_blind_hp {
                desired_relays.insert(hp.clone());
            }
            for (&pid, via) in &self.peer_via {
                if self.direct_mgr.direct_endpoint(pid).is_none() {
                    if let Some(ref b) = via.blind {
                        if self.paxos.state.root.relays.contains(b) {
                            desired_relays.insert(b.clone());
                        }
                    }
                }
            }
        }

        self.blind_conns.retain(|hp, _| desired_relays.contains(hp));
        self.blind_retry.retain(|hp, _| desired_relays.contains(hp));
        for hp in &desired_relays {
            if self.blind_conns.contains_key(hp) {
                continue;
            }
            if self
                .blind_retry
                .get(hp)
                .is_some_and(|(t, _)| Instant::now() < *t)
            {
                continue;
            }
            if let Some(addr) = self.resolver.resolve(hp) {
                match BlindRelayClient::connect_nonblocking(
                    hp.clone(),
                    addr,
                    self.wg_priv,
                    self.wg_pub,
                ) {
                    Ok(rc) => {
                        self.blind_conns.insert(hp.clone(), rc);
                    }
                    Err(_) => {
                        self.resolver.note_connect_failed(hp);
                        schedule_blind_retry(&mut self.blind_retry, hp.clone());
                    }
                }
            } else if !self.resolver.is_inflight(hp) {
                schedule_blind_retry(&mut self.blind_retry, hp.clone());
            }
        }

        let mut dead_relays: Vec<HostPort> = Vec::new();
        let hps: Vec<HostPort> = self.blind_conns.keys().cloned().collect();
        for hp in hps {
            let Some(rc) = self.blind_conns.get_mut(&hp) else {
                continue;
            };
            match rc.pump() {
                Ok(pkts) => {
                    if rc.is_confirmed() {
                        self.blind_retry.remove(&hp);
                    }
                    if !pkts.is_empty() {
                        *did_work = true;
                    }
                    for rp in pkts {
                        match rp.tunnel {
                            1 => {
                                // Control tunnel WG packet over blind relay
                                if is_node {
                                    let mut routed_to_peer_node = false;
                                    for conn in self.peer_node_conns.values_mut() {
                                        if conn.sess.node_wg == rp.peer {
                                            conn.sess.inject_blind_control_wg(&rp.packet, rc);
                                            routed_to_peer_node = true;
                                            break;
                                        }
                                    }
                                    if !routed_to_peer_node {
                                        if let (Some(cwg), Some(cnet)) =
                                            (&mut self.node_ctrl_wg, &mut self.node_ctrl_net)
                                        {
                                            // Answer the way the last valid packet came (section 4.1)
                                            for ev in cwg.decapsulate(&rp.packet) {
                                                match ev {
                                                    WgEvent::Decrypted { peer_pub, ip_packet } => {
                                                        self.node_peer_relay
                                                            .insert(peer_pub, hp.clone());
                                                        self.node_peer_udp.remove(&peer_pub);
                                                        cnet.inject_from_peer(&peer_pub, ip_packet);
                                                    }
                                                    WgEvent::Transmit { peer_pub, wg_packet } => {
                                                        self.node_peer_relay
                                                            .insert(peer_pub, hp.clone());
                                                        self.node_peer_udp.remove(&peer_pub);
                                                        let _ =
                                                            rc.send_packet(1, peer_pub, wg_packet);
                                                    }
                                                    WgEvent::CookieReply { .. } => {}
                                                }
                                            }
                                        }
                                    }
                                } else if let Some((_, sess, _)) = self.client_sess.as_mut() {
                                    if sess.node_wg == rp.peer {
                                        sess.inject_blind_control_wg(&rp.packet, rc);
                                    } else if let Some(o) = (self.other_nodes.values_mut())
                                        .find(|o| o.sess.node_wg == rp.peer)
                                    {
                                        o.sess.inject_blind_control_wg(&rp.packet, rc);
                                    }
                                }
                            }
                            2 => {
                                // Data tunnel WG packet over blind relay
                                for ev in self.data_wg.decapsulate(&rp.packet) {
                                    match ev {
                                        WgEvent::Decrypted { peer_pub, ip_packet } => {
                                            if let Some(&pid) = self.peer_id_by_wg.get(&peer_pub) {
                                                self.psk_mgr.set_working_session(pid, true);
                                                for mut out_pkt in self
                                                    .filter
                                                    .filter_inbound(pid, ip_packet, now)
                                                {
                                                    clamp_tcp_mss(&mut out_pkt);
                                                    let _ = self.tun.write_packet(&out_pkt);
                                                }
                                            }
                                        }
                                        WgEvent::Transmit { peer_pub, wg_packet } => {
                                            let _ = rc.send_packet(2, peer_pub, wg_packet);
                                        }
                                        WgEvent::CookieReply { .. } => {}
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
                Err(_) => dead_relays.push(hp),
            }
        }
        for hp in dead_relays {
            self.blind_conns.remove(&hp);
            self.resolver.note_connect_failed(&hp);
            schedule_blind_retry(&mut self.blind_retry, hp);
        }

        // Advertise Via.blind ONLY once self-echo liveness ping returned (section 4.1)
        let my_blind = if is_node {
            None
        } else {
            self.client_blind_hp
                .clone()
                .filter(|hp| self.blind_conns.get(hp).is_some_and(|rc| rc.is_confirmed()))
        };
        if my_blind != self.last_blind_advertised {
            self.last_blind_advertised = my_blind.clone();
            if let Some(ref b) = my_blind {
                println!("attached to blind relay {}", b.format_uri());
            }
            self.direct_mgr.mark_all_peers_need_punch();
        }
        my_blind
    }

    // C2. Direct data-plane UDP socket: receive Probe/Pong and direct WireGuard packets
    fn pump_direct_udp(&mut self, now: i64, did_work: &mut bool) {
        loop {
            match self.data_udp.recv_from(&mut self.udp_buf) {
                Ok((n, src)) => {
                    *did_work = true;
                    if is_probe_or_pong(&self.udp_buf[..n]) {
                        match self.direct_mgr.handle_udp_probe_or_pong(&self.udp_buf[..n], src) {
                            DirectUdpOutcome::Ignored => {}
                            DirectUdpOutcome::ReflexUpdated(obs) => {
                                println!("reflexive UDP address: {obs:?}");
                                // Send updated Punch to peers on this tick without waiting 100 ms.
                                self.last_direct_poll = Instant::now() - Duration::from_secs(1);
                            }
                            DirectUdpOutcome::SendPackets(pkts) => {
                                for (dst, pkt) in pkts {
                                    let _ = self.data_udp.send_to(&pkt, dst);
                                }
                            }
                            DirectUdpOutcome::DirectConfirmed {
                                peer_id,
                                endpoint,
                                is_new,
                            } => {
                                if is_new {
                                    println!("direct path to #{peer_id} via {endpoint}");
                                }
                            }
                        }
                    } else {
                        for ev in self.data_wg.decapsulate_from(src, &self.udp_buf[..n]) {
                            match ev {
                                WgEvent::Decrypted { peer_pub, ip_packet } => {
                                    if let Some(&pid) = self.peer_id_by_wg.get(&peer_pub) {
                                        self.psk_mgr.set_working_session(pid, true);
                                        if let Some((dst, probe_pkt)) =
                                            self.direct_mgr.record_direct_wg_rx(pid, src)
                                        {
                                            let _ = self.data_udp.send_to(&probe_pkt, dst);
                                        }
                                        for mut out_pkt in
                                            self.filter.filter_inbound(pid, ip_packet, now)
                                        {
                                            clamp_tcp_mss(&mut out_pkt);
                                            let _ = self.tun.write_packet(&out_pkt);
                                        }
                                    }
                                }
                                WgEvent::Transmit { wg_packet, .. } => {
                                    // Answer the way the last valid packet came (section 4.1)
                                    let _ = self.data_udp.send_to(&wg_packet, src);
                                }
                                WgEvent::CookieReply { wg_packet } => {
                                    // Unauthenticated cookie reply: never update direct endpoints!
                                    let _ = self.data_udp.send_to(&wg_packet, src);
                                }
                            }
                        }
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
    }

    // D. Trigger direct-path probes (immediately when due), watch network changes, and PSK offers
    fn pump_direct_and_psk(&mut self, is_node: bool, now: i64, my_blind: &Option<HostPort>) {
        // `Instant` stands still while the machine sleeps, but the other side's clocks do not.
        let suspended = time_suspended();
        let slept = suspended.saturating_sub(self.suspended) >= Duration::from_secs(10);
        self.suspended = suspended;
        // An app tells us about changes; asking for the addresses every second costs battery.
        let check_every = Duration::from_secs(if self.tun.is_provided() { 30 } else { 1 });
        let changed = NETWORK_CHANGED.swap(false, Ordering::SeqCst);
        if slept || changed || self.last_net_check.elapsed() >= check_every {
            self.last_net_check = Instant::now();
            let cur_local_cands =
                gather_local_candidates(self.data_udp_port, None, &self.tun.name);
            if slept || cur_local_cands != self.last_local_cands {
                self.last_local_cands = cur_local_cands;
                self.direct_mgr.on_network_change();
                reconcile_os_routes(
                    &mut self.tun,
                    &self.paxos.state,
                    &self.peer_wg_by_id,
                    &mut self.installed_routes,
                    &mut self.warned_routes,
                );
                if let Some((_, dl)) = self.client_sync_inflight.as_mut() {
                    let soon = Instant::now() + Duration::from_millis(1500);
                    if *dl > soon {
                        *dl = soon;
                    }
                }
            }
        }
        let ctrl_ready =
            is_node || self.client_sess.as_ref().is_some_and(|(_, s, _)| s.is_ready());
        if ctrl_ready {
            // Send any due direct hole-punch probes immediately (no 100 ms skew on Punch arrival!)
            let (probes, lost_direct) = self.direct_mgr.poll_probes();
            for (dst, pkt) in probes {
                let _ = self.data_udp.send_to(&pkt, dst);
            }
            let openers = self.direct_mgr.take_openers();
            if !openers.is_empty()
                && behind_nat(
                    self.direct_mgr.reflex_addr.as_ref(),
                    &gather_local_candidates(self.data_udp_port, None, &self.tun.name),
                    is_node,
                )
                && let Ok(ttl) = self.data_udp.ttl()
                && self.data_udp.set_ttl(OPENER_TTL).is_ok()
            {
                for (dst, pkt) in openers {
                    let _ = self.data_udp.send_to(&pkt, dst);
                }
                let _ = self.data_udp.set_ttl(ttl);
            }
            for pid in lost_direct {
                self.direct_mgr.requery_reflex();
                println!("direct path to #{pid} lost, falling back to relay");
                // If direct path to our connected node just died, check control session immediately!
                if let Some((nid, _, _)) = self.client_sess.as_ref() {
                    if *nid == pid {
                        if let Some((_, dl)) = self.client_sync_inflight.as_mut() {
                            let soon = Instant::now() + Duration::from_millis(800);
                            if *dl > soon {
                                *dl = soon;
                            }
                        }
                    }
                }
            }
            if self.direct_mgr.take_rebind_due() && !is_node {
                if let Ok(new_udp) = bind_udp("0.0.0.0:0".parse().unwrap(), true) {
                    let new_port = new_udp.local_addr().map(|a| a.port()).unwrap_or(0);
                    self.data_udp = new_udp;
                    self.data_udp_port = new_port;
                    self.last_local_cands =
                        gather_local_candidates(self.data_udp_port, None, &self.tun.name);
                    self.direct_mgr.on_network_change();
                    self.client_sess = None;
                    self.client_sync_inflight = None;
                    self.other_nodes.clear();
                    self.direct_mgr.clear_reflex_session();
                    for (_, (stream, _)) in std::mem::take(&mut self.pending_client_submits) {
                        write_ctl_response(
                            stream,
                            &CtlResponse::Err {
                                msg: "reconnecting to node after network path change".into(),
                            },
                        );
                    }
                    println!("network path changed: using a new local UDP port");
                }
            }
        }
        if ctrl_ready
            && (self.direct_mgr.has_unsent_punch()
                || self.last_direct_poll.elapsed() >= Duration::from_millis(100))
        {
            self.last_direct_poll = Instant::now();
            // If node with peer nodes, configure reflex session from first ready peer node if unset
            if is_node {
                if let Some(conn) = self.peer_node_conns.values_mut().find(|c| c.sess.is_ready()) {
                    if let Ok((rtag, rkey)) = conn.sess.reflex_key(&self.paxos.state.network) {
                        self.direct_mgr
                            .set_reflex_session(conn.sess.remote_udp, rtag, rkey);
                    }
                }
            }
            if let Some((node_udp, probe)) = self.direct_mgr.poll_reflex_probe() {
                let _ = self.data_udp.send_to(&probe, node_udp);
            }
            let need_punch = self.direct_mgr.peers_needing_punch();
            if !need_punch.is_empty() {
                let my_node_id = if is_node {
                    self.device_id
                } else {
                    self.client_sess.as_ref().map(|(nid, _, _)| *nid).unwrap_or(0)
                };
                let my_via = Via {
                    node: my_node_id,
                    blind: my_blind.clone(),
                };
                let my_cands = gather_local_candidates(
                    self.data_udp_port,
                    self.direct_mgr.reflex_addr.as_ref(),
                    &self.tun.name,
                );
                for pid in need_punch {
                    if let Some(punch) =
                        self.direct_mgr
                            .build_punch(pid, my_via.clone(), my_cands.clone(), now)
                    {
                        send_peer_payload(
                            pid,
                            &PeerPayload::Punch(punch),
                            is_node,
                            self.device_id,
                            &mut self.node_sessions,
                            &mut self.peer_node_conns,
                            &mut self.client_sess,
                        );
                    }
                }
            }
        }
        let psk_retry_due = self.last_psk_poll.elapsed() >= Duration::from_millis(250);
        if ctrl_ready && (!self.psk_needed.is_empty() || psk_retry_due) {
            let my_node_id = if is_node {
                self.device_id
            } else {
                self.client_sess.as_ref().map(|(nid, _, _)| *nid).unwrap_or(0)
            };
            let my_via = Via {
                node: my_node_id,
                blind: my_blind.clone(),
            };
            while let Some(pid) = self.psk_needed.pop_front() {
                if let Some(offer) = self.psk_mgr.start_offer(pid, my_via.clone(), now, false) {
                    match send_peer_payload(
                        pid,
                        &PeerPayload::KeyOffer(offer),
                        is_node,
                        self.device_id,
                        &mut self.node_sessions,
                        &mut self.peer_node_conns,
                        &mut self.client_sess,
                    ) {
                        SendPeerResult::Offline => self.psk_mgr.cancel_pending_offer(pid, now),
                        SendPeerResult::SentClientReq(req) => {
                            if self.inflight_offer_reqs.len() > 256 {
                                self.inflight_offer_reqs.clear();
                            }
                            self.inflight_offer_reqs.insert(req, pid);
                        }
                        SendPeerResult::Sent => {}
                    }
                }
            }
            if psk_retry_due {
                self.last_psk_poll = Instant::now();
                let pids: Vec<u32> = self.peer_wg_by_id.keys().copied().collect();
                for pid in pids {
                    if let Some(retry) = self.psk_mgr.poll_retry(pid, my_via.clone(), now) {
                        match send_peer_payload(
                            pid,
                            &PeerPayload::KeyOffer(retry),
                            is_node,
                            self.device_id,
                            &mut self.node_sessions,
                            &mut self.peer_node_conns,
                            &mut self.client_sess,
                        ) {
                            SendPeerResult::Offline => self.psk_mgr.cancel_pending_offer(pid, now),
                            SendPeerResult::SentClientReq(req) => {
                                if self.inflight_offer_reqs.len() > 256 {
                                    self.inflight_offer_reqs.clear();
                                }
                                self.inflight_offer_reqs.insert(req, pid);
                            }
                            SendPeerResult::Sent => {}
                        }
                    }
                }
            }
        }
    }

    // E. Data plane: read TUN -> filter.record_outbound -> data_wg.encapsulate -> direct UDP or Relay frame
    fn pump_tun_outbound(
        &mut self,
        is_node: bool,
        now: i64,
        my_blind: &Option<HostPort>,
        did_work: &mut bool,
    ) {
        let stale = self.freshness.is_stale(now, self.paxos.state.root.max_stale);
        if let Some(dns) = self.tunnel_dns.as_mut() {
            for reply in dns.take_replies() {
                *did_work = true;
                let _ = self.tun.write_packet(&reply);
            }
        }
        while let Ok(Some(n)) = self.tun.read_packet(&mut self.tun_buf) {
            *did_work = true;
            self.last_tun_packet = Instant::now();
            if let Some(dns) = self.tunnel_dns.as_mut() {
                if dns.is_for_us(&self.tun_buf[..n]) {
                    if let Some(reply) = dns.handle(&self.tun_buf[..n], &self.paxos.state) {
                        let _ = self.tun.write_packet(&reply);
                    }
                    continue;
                }
            }
            if stale {
                continue;
            }
            clamp_tcp_mss(&mut self.tun_buf[..n]);
            if let Some(dst_ip) = packet_dst_ip(&self.tun_buf[..n]) {
                if let Some(dst_peer) = find_dst_peer(
                    dst_ip,
                    &self.paxos.state,
                    &self.peer_wg_by_id,
                    self.active_exit,
                ) {
                    self.filter.record_outbound(dst_peer, &self.tun_buf[..n], now);
                    if let Some(&wg_pub) = self.peer_wg_by_id.get(&dst_peer) {
                        if let Some(wg_pkt) =
                            self.data_wg.encapsulate(&wg_pub, &self.tun_buf[..n])
                        {
                            if let Some(ep) = self.direct_mgr.direct_endpoint(dst_peer) {
                                self.direct_mgr.record_direct_wg_tx(dst_peer);
                                let _ = self.data_udp.send_to(&wg_pkt, ep);
                            } else {
                                let sent_blind = choose_blind_relay(
                                    self.device_id,
                                    dst_peer,
                                    my_blind.as_ref(),
                                    self.peer_via.get(&dst_peer).and_then(|v| v.blind.as_ref()),
                                )
                                .and_then(|hp| self.blind_conns.get_mut(&hp))
                                .filter(|rc| rc.is_confirmed())
                                .is_some_and(|rc| {
                                    rc.send_packet(2, wg_pub, wg_pkt.clone()).is_ok()
                                });
                                if !sent_blind {
                                    self.relay_wg(dst_peer, wg_pkt, is_node);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // F. Periodic WireGuard timers & flow GC
    fn pump_data_wg_timers(&mut self, is_node: bool, now: i64, my_blind: &Option<HostPort>) {
        if self.last_timer_tick.elapsed() >= Duration::from_millis(250) {
            self.last_timer_tick = Instant::now();
            self.filter.gc_flows(now);
            for peer_pub in self.data_wg.take_stalled() {
                if let Some(&pid) = self.peer_id_by_wg.get(&peer_pub)
                    && !self.psk_needed.contains(&pid)
                    && self.psk_mgr.handshake_stalled(pid)
                {
                    self.psk_needed.push_back(pid);
                }
            }
            for ev in self.data_wg.update_timers() {
                if let WgEvent::Transmit { peer_pub, wg_packet } = ev {
                    if let Some(&pid) = self.peer_id_by_wg.get(&peer_pub) {
                        if let Some(ep) = self.direct_mgr.direct_endpoint(pid) {
                            let _ = self.data_udp.send_to(&wg_packet, ep);
                        } else {
                            let sent_blind = choose_blind_relay(
                                self.device_id,
                                pid,
                                my_blind.as_ref(),
                                self.peer_via.get(&pid).and_then(|v| v.blind.as_ref()),
                            )
                            .and_then(|hp| self.blind_conns.get_mut(&hp))
                            .filter(|rc| rc.is_confirmed())
                            .is_some_and(|rc| {
                                rc.send_packet(2, peer_pub, wg_packet.clone()).is_ok()
                            });
                            if !sent_blind {
                                self.relay_wg(pid, wg_packet, is_node);
                            }
                        }
                    }
                }
            }
        }
    }

    /// How long the idle loop may sleep: until the next control-connection TCP timer, at most 250 ms
    /// (the WireGuard timer cadence) and at least 1 ms.
    /// How long a node may hold our `Sync` when it has nothing new. On a phone that sends nothing,
    /// fewer packets matter more than noticing a dead node at once.
    fn sync_wait_secs(&self) -> u16 {
        let quiet = self.last_tun_packet.elapsed() >= Duration::from_secs(30);
        if self.tun.is_provided() && quiet { 10 } else { 2 }
    }

    /// Longest wait for an event: a phone's processor should wake up rarely.
    fn idle_wait_ms(&mut self) -> i32 {
        let node_now_ms = self.start.elapsed().as_millis() as i64;
        let node = self
            .node_ctrl_net
            .as_mut()
            .and_then(|n| n.next_poll_ms(node_now_ms));
        self.client_sess
            .iter_mut()
            .map(|(_, s, _)| s)
            .chain(self.peer_node_conns.values_mut().map(|c| &mut c.sess))
            .chain(self.other_nodes.values_mut().map(|o| &mut o.sess))
            .filter_map(|s| s.next_poll_ms())
            .chain(node)
            .fold(if self.tun.is_provided() { 1000 } else { 250 }, u64::min)
            .max(1) as i32
    }

    fn wait_for_events(&mut self) {
        let mut pfds =
            Vec::with_capacity(9 + self.peer_node_conns.len() + self.blind_conns.len());
        pfds.push((self.tun.raw_fd(), libc::POLLIN));
        pfds.push((self.data_udp.as_raw_fd(), libc::POLLIN));
        pfds.push((self.ctl_listener.as_raw_fd(), libc::POLLIN));
        if let Some(fd) = self.resolver.wake_fd() {
            pfds.push((fd, libc::POLLIN));
        }
        if let Some(fd) = self.dns.as_ref().and_then(|d| d.fd()) {
            pfds.push((fd, libc::POLLIN));
        }
        if let Some(ref dns) = self.tunnel_dns {
            pfds.push((dns.fd(), libc::POLLIN));
        }
        if let Some(ref u) = self.node_ctrl_udp {
            pfds.push((u.as_raw_fd(), libc::POLLIN));
        }
        if let Some((_, ref s, _)) = self.client_sess {
            pfds.push((s.raw_fd(), libc::POLLIN));
        }
        if let Some(fd) = self
            .pending_node_use
            .as_ref()
            .and_then(|pnu| pnu.sess.as_ref())
            .map(|s| s.raw_fd())
        {
            pfds.push((fd, libc::POLLIN));
        }
        for c in self.peer_node_conns.values() {
            pfds.push((c.sess.raw_fd(), libc::POLLIN));
        }
        for o in self.other_nodes.values() {
            pfds.push((o.sess.raw_fd(), libc::POLLIN));
        }
        for rc in self.blind_conns.values() {
            let mut ev = libc::POLLIN;
            if rc.wants_write() {
                ev |= libc::POLLOUT;
            }
            pfds.push((rc.raw_fd(), ev));
        }

        let ctrl_ready = self.paxos.is_node()
            || self.client_sess.as_ref().is_some_and(|(_, s, _)| s.is_ready());
        let fast = self.pending_proposal.is_some()
            || self
                .pending_node_use
                .as_ref()
                .is_some_and(|pnu| pnu.sess.is_some())
            || !self.submit_queue.is_empty()
            || (ctrl_ready && !self.psk_needed.is_empty())
            || (ctrl_ready && self.direct_mgr.needs_fast_poll())
            || self
                .client_sess
                .as_ref()
                .is_some_and(|(_, s, _)| s.needs_fast_poll())
            || self
                .peer_node_conns
                .values()
                .any(|c| c.sess.needs_fast_poll())
            // Not while the node is silent: it may stay so.
            || (self.other_nodes.values())
                .any(|o| o.sess.udp_rx_count > 0 && o.sess.needs_fast_poll())
            || self.node_sessions.iter().any(|s| {
                s.tls.wants_write()
                    || s.tls_tx_off < s.tls_tx_buf.len()
                    || (s.auth_sent && s.peer.is_none())
            });
        let timeout_ms = if fast { 5 } else { self.idle_wait_ms() };
        poll_events(&pfds, timeout_ms);
    }

    // Clean shutdown on SIGTERM / SIGINT: remove exit policy rules, installed subnet routes, and ctl.sock
    fn shutdown(self) {
        if self.active_exit.is_some() && !self.tun.is_provided() {
            cleanup_exit_policy_routing();
        }
        for (cidr, is_v6) in &self.installed_routes {
            let _ = self.tun.del_route(cidr, *is_v6);
        }
        let _ = std::fs::remove_file(&self.ctl_path);
        if let Some(ref dns_runtime) = self.dns {
            dns_runtime.cleanup(&self.tun.name);
        }
    }
}

fn verify_cached_node_membership(
    expected_node: u32,
    expected_key_hash: Hash,
    state: &State,
) -> Result<(), String> {
    if !state.root.nodes.iter().any(|n| n.device == expected_node) {
        return Err("peer not in Root.nodes".into());
    }
    let dev = state
        .devices
        .get(&expected_node)
        .ok_or("node device missing")?;
    if dev.key.key_hash() != expected_key_hash {
        return Err("node key mismatch".into());
    }
    Ok(())
}

/// Open and configure ento's own TUN interface (MTU 1280) via pure NETLINK_ROUTE.
fn open_kernel_tun(
    iface_opt: Option<&str>,
    v4: Ipv4Addr,
    net_v4: crate::types::Prefix4,
    v6: Ipv6Addr,
    use_exit: bool,
) -> Result<TunDevice, String> {
    // Choose interface name: explicit --iface, or auto-pick first free ento0, ento1, ...
    let chosen_iface = match iface_opt {
        Some(name) => name.to_string(),
        None => {
            let mut found = None;
            for n in 0u32..16 {
                let cand = format!("ento{n}");
                if !iface_exists(&cand) {
                    if n > 0 {
                        println!("ento0 already exists; using {cand}");
                    }
                    found = Some(cand);
                    break;
                }
            }
            found.ok_or_else(|| {
                "ento0..ento15 are all already in use; specify a free name with --iface NAME"
                    .to_string()
            })?
        }
    };

    // Warn if this network's IPv4 range overlaps any existing interface address or route
    warn_ipv4_overlap(net_v4, Some(&chosen_iface));

    let mut tun = TunDevice::open(&chosen_iface).map_err(|e| {
        if e.raw_os_error() == Some(libc::EBUSY) {
            format!(
                "interface '{chosen_iface}' is already in use; pick another name with --iface NAME"
            )
        } else if e.raw_os_error() == Some(libc::EINVAL) && iface_exists(&chosen_iface) {
            format!(
                "interface '{chosen_iface}' already exists (not a TUN device); pick another name with --iface NAME"
            )
        } else if e.kind() == io::ErrorKind::PermissionDenied
            || e.raw_os_error() == Some(libc::EPERM)
        {
            "permission denied opening /dev/net/tun (run as root or with CAP_NET_ADMIN)".into()
        } else {
            format!("open TUN {chosen_iface}: {e}")
        }
    })?;
    tun.configure(v4, net_v4.len, v6, WG_DATA_MTU)
        .map_err(|e| format!("configure TUN {chosen_iface}: {e}"))?;
    if use_exit {
        tun.install_exit_policy_routing()
            .map_err(|e| format!("install exit policy routing: {e}"))?;
    }
    Ok(tun)
}

/// Run the live ento daemon (`ento up [--dir DIR] [--iface NAME] [--exit N]`).
pub fn run_up(
    dir: &Path,
    iface_opt: Option<&str>,
    active_exit: Option<u32>,
    tpm_device: Option<&Path>,
    dns_opts: Option<DnsOptions>,
) -> Result<(), String> {
    install_stop_handlers();
    cleanup_exit_policy_routing();
    let mut daemon = Daemon::start(
        dir,
        TunSource::Kernel(iface_opt),
        active_exit,
        tpm_device,
        dns_opts,
    )?;
    let res = daemon.run();
    daemon.shutdown();
    res
}

/// Run ento inside an app, on a tunnel that the system creates through `host`.
/// Returns after `request_stop`. Only one network can run in a process.
pub fn run_provided(
    dir: &Path,
    active_exit: Option<u32>,
    name_as: Option<&str>,
    host: Arc<dyn Host>,
) -> Result<(), String> {
    STOP_REQUESTED.store(false, Ordering::SeqCst);
    let source = TunSource::Provided { host, name_as };
    let mut daemon = Daemon::start(dir, source, active_exit, None, None)?;
    let res = daemon.run();
    daemon.shutdown();
    res
}

/// Make the running `run_up` or `run_provided` return; it notices within a second.
pub fn request_stop() {
    STOP_REQUESTED.store(true, Ordering::SeqCst);
}

/// Tell the running `run_provided` that the system moved to another network or address.
pub fn network_changed() {
    NETWORK_CHANGED.store(true, Ordering::SeqCst);
}

/// How long this machine has slept since it started.
fn time_suspended() -> Duration {
    let read = |clock| {
        let mut t: libc::timespec = unsafe { std::mem::zeroed() };
        unsafe { libc::clock_gettime(clock, &mut t) };
        Duration::new(t.tv_sec as u64, t.tv_nsec as u32)
    };
    let awake = read(libc::CLOCK_MONOTONIC);
    read(libc::CLOCK_BOOTTIME).saturating_sub(awake)
}

fn find_dst_peer(
    dst: IpAddr,
    state: &State,
    peers: &BTreeMap<u32, [u8; 32]>,
    active_exit: Option<u32>,
) -> Option<u32> {
    // 1. Exact mesh overlay IP match
    for &pid in peers.keys() {
        let v4 = IpAddr::V4(state.root.ipv4.ip_for_device(pid));
        let v6 = IpAddr::V6(ula_ipv6(&state.network, pid));
        if dst == v4 || dst == v6 {
            return Some(pid);
        }
    }
    // 2. Longest-prefix match among peers' non-default advertised routes
    let mut best: Option<(u8, u32)> = None;
    for &pid in peers.keys() {
        if let Some(dev) = state.devices.get(&pid) {
            for r in &dev.routes {
                if !r.is_default() && ip_in_prefix(dst, r) {
                    let plen = match r {
                        Prefix::V4(p) => p.len,
                        Prefix::V6(p) => p.len,
                    };
                    if best.is_none_or(|(bl, _)| plen > bl) {
                        best = Some((plen, pid));
                    }
                }
            }
        }
    }
    if let Some((_, pid)) = best {
        return Some(pid);
    }
    // 3. Active exit default route (section 5)
    if let Some(exit_id) = active_exit {
        if peers.contains_key(&exit_id) {
            if let Some(dev) = state.devices.get(&exit_id) {
                let has_default = match dst {
                    IpAddr::V4(_) => dev.routes.iter().any(|r| matches!(r, Prefix::V4(p) if p.is_default())),
                    IpAddr::V6(_) => dev.routes.iter().any(|r| matches!(r, Prefix::V6(p) if p.is_default())),
                };
                if has_default {
                    return Some(exit_id);
                }
            }
        }
    }
    None
}

fn format_prefix(p: &Prefix) -> (String, bool) {
    match p {
        Prefix::V4(p4) => (format!("{}/{}", Ipv4Addr::from(p4.addr), p4.len), false),
        Prefix::V6(p6) => (format!("{}/{}", Ipv6Addr::from(p6.addr), p6.len), true),
    }
}

fn prefixes_overlap(a: &Prefix, b: &Prefix) -> bool {
    match (a, b) {
        (Prefix::V4(pa), Prefix::V4(pb)) => {
            let min_len = pa.len.min(pb.len);
            if min_len == 0 {
                return true;
            }
            let mask = !0u32 << (32 - min_len);
            (u32::from_be_bytes(pa.addr) & mask) == (u32::from_be_bytes(pb.addr) & mask)
        }
        (Prefix::V6(pa), Prefix::V6(pb)) => {
            let min_len = pa.len.min(pb.len);
            if min_len == 0 {
                return true;
            }
            let mask = !0u128 << (128 - min_len);
            (u128::from_be_bytes(pa.addr) & mask) == (u128::from_be_bytes(pb.addr) & mask)
        }
        _ => false,
    }
}

/// Routes of other devices that belong in the tunnel, without those that overlap this network or a
/// local interface.
fn wanted_routes<'a>(
    state: &State,
    peers: impl Iterator<Item = &'a u32>,
    own_iface: &str,
    warned: &mut BTreeSet<(String, bool)>,
) -> BTreeSet<(String, bool)> {
    let local_prefixes = gather_local_prefixes(own_iface);
    let mesh_v4 = Prefix::V4(state.root.ipv4);
    let mut wanted = BTreeSet::new();
    for pid in peers {
        let Some(dev) = state.devices.get(pid) else {
            continue;
        };
        for r in dev.routes.iter().filter(|r| !r.is_default()) {
            let key = format_prefix(r);
            if prefixes_overlap(r, &mesh_v4)
                || local_prefixes.iter().any(|lp| prefixes_overlap(r, lp))
            {
                if warned.insert(key.clone()) {
                    eprintln!(
                        "skipping peer #{pid} route {}: overlaps local interface subnet",
                        key.0
                    );
                }
                continue;
            }
            wanted.insert(key);
        }
    }
    wanted
}

fn reconcile_os_routes(
    tun: &mut TunDevice,
    state: &State,
    peers: &BTreeMap<u32, [u8; 32]>,
    installed: &mut BTreeSet<(String, bool)>,
    warned: &mut BTreeSet<(String, bool)>,
) {
    let desired = wanted_routes(state, peers.keys(), &tun.name, warned);
    if tun.is_provided() {
        if let Err(e) = tun.replace_provided_routes(&desired) {
            eprintln!("tunnel not replaced after a route change: {e}");
        }
        return;
    }

    // Remove routes no longer desired
    let to_del: Vec<(String, bool)> = installed.difference(&desired).cloned().collect();
    for (cidr, is_v6) in to_del {
        let _ = tun.del_route(&cidr, is_v6);
        installed.remove(&(cidr, is_v6));
    }
    // Add newly desired routes with NLM_F_EXCL so existing kernel/LAN routes are never overwritten
    for (cidr, is_v6) in desired {
        if !installed.contains(&(cidr.clone(), is_v6)) {
            if tun.add_route_excl(&cidr, is_v6).is_ok() {
                installed.insert((cidr, is_v6));
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn reconcile_data_peers(
    self_id: u32,
    state: &State,
    data_wg: &mut WgEngine,
    psk_mgr: &mut PskManager<DiskStore>,
    filter: &mut PacketFilter,
    direct_mgr: &mut DirectManager,
    peer_wg_by_id: &mut BTreeMap<u32, [u8; 32]>,
    peer_id_by_wg: &mut BTreeMap<[u8; 32], u32>,
    psk_needed: &mut VecDeque<u32>,
) {
    let want = compute_peers(state, self_id);
    // 1. Remove gone peers first (section 5 Revocation)
    let existing: Vec<u32> = peer_wg_by_id.keys().copied().collect();
    for pid in existing {
        if !want.contains(&pid) || !state.devices.contains_key(&pid) {
            if let Some(wg_pub) = peer_wg_by_id.remove(&pid) {
                peer_id_by_wg.remove(&wg_pub);
                data_wg.remove_peer(&wg_pub);
            }
            psk_mgr.remove_peer(pid);
            direct_mgr.remove_peer(pid);
        }
    }
    // 2. Drop disallowed tracked flows
    filter.update_state(state.clone());
    // 3. Add new peers with random local PSK
    for pid in want {
        if !peer_wg_by_id.contains_key(&pid) {
            if let Some(dev) = state.devices.get(&pid) {
                let rand_psk = psk_mgr.add_peer(pid, dev.key.clone());
                data_wg.add_peer(dev.wireguard, Some(rand_psk), Some(25));
                direct_mgr.ensure_peer(pid);
                peer_wg_by_id.insert(pid, dev.wireguard);
                peer_id_by_wg.insert(dev.wireguard, pid);
                psk_needed.push_back(pid);
            }
        }
    }
}

enum SendPeerResult {
    Offline,
    Sent,
    SentClientReq(u32),
}

fn send_peer_payload(
    to: u32,
    payload: &PeerPayload,
    is_node: bool,
    from_id: u32,
    node_sessions: &mut [NodeServerSession],
    peer_node_conns: &mut BTreeMap<u32, PeerNodeConn>,
    client_sess: &mut Option<(u32, ClientControlSession, Instant)>,
) -> SendPeerResult {
    let bytes = payload.to_bytes();
    if is_node {
        if let Some(s) = node::main_session_of(node_sessions, to) {
            s.write_frame(&FabricFrame::Deliver { from: from_id, payload: bytes.clone() });
            return SendPeerResult::Sent;
        }
        if let Some(conn) = peer_node_conns.get_mut(&to) {
            if conn.sess.is_ready() {
                let _ = conn.sess.send_frame(&FabricFrame::Deliver {
                    from: from_id,
                    payload: bytes,
                });
                conn.sess.flush_tx();
                return SendPeerResult::Sent;
            }
        }
        if peer_node_conns.is_empty() {
            return SendPeerResult::Offline;
        }
        // Forward to peer nodes in case `to` is connected to another node
        let fwd = FabricFrame::Send {
            req: 0,
            to,
            from: from_id,
            payload: bytes,
        };
        let nids: Vec<u32> = peer_node_conns.keys().copied().collect();
        for pn in nids {
            send_to_peer_node(pn, &fwd, node_sessions, peer_node_conns);
        }
        SendPeerResult::Sent
    } else if let Some((_, sess, _)) = client_sess {
        if sess.is_ready() {
            let req = sess.alloc_req();
            let _ = sess.send_frame(&FabricFrame::Send {
                req,
                to,
                from: 0,
                payload: bytes,
            });
            sess.flush_tx();
            return SendPeerResult::SentClientReq(req);
        }
        SendPeerResult::Offline
    } else {
        SendPeerResult::Offline
    }
}

/// `relay_node`: the node to go through, if it is not the one we are connected to.
#[allow(clippy::too_many_arguments)]
fn send_relay_wg(
    to: u32,
    packet: Vec<u8>,
    is_node: bool,
    from_id: u32,
    relay_node: Option<u32>,
    node_sessions: &mut [NodeServerSession],
    peer_node_conns: &mut BTreeMap<u32, PeerNodeConn>,
    client_sess: &mut Option<(u32, ClientControlSession, Instant)>,
    other_nodes: &mut BTreeMap<u32, OtherNode>,
    cnet: Option<&mut ControlNet>,
) {
    let sess = if is_node {
        if let Some(s) = node::session_of(node_sessions, to) {
            let sq = cnet.map(|c| c.socket_mut(s.sock).send_queue()).unwrap_or(0);
            s.write_relay_frame(&FabricFrame::Relay { peer: from_id, packet }, sq);
            return;
        }
        // A frame on a session that we opened names the device it is for.
        let through = if peer_node_conns.contains_key(&to) { Some(to) } else { relay_node };
        through.and_then(|n| peer_node_conns.get_mut(&n)).map(|c| &mut c.sess)
    } else {
        let other = relay_node.and_then(|n| other_nodes.get_mut(&n)).map(|o| &mut o.sess);
        (other.filter(|s| s.is_ready())).or(client_sess.as_mut().map(|(_, s, _)| s))
    };
    if let Some(sess) = sess.filter(|s| s.is_ready()) {
        sess.send_relay_frame(&FabricFrame::Relay { peer: to, packet });
        sess.flush_tx();
    }
}

/// Select the shared blind relay for a pair per section 4.1 rule 1:
/// if either device is attached to a blind relay use it; if both are on different ones,
/// use the higher-numbered device's blind relay.
fn choose_blind_relay(
    self_id: u32,
    peer_id: u32,
    my_blind: Option<&HostPort>,
    peer_blind: Option<&HostPort>,
) -> Option<HostPort> {
    match (my_blind, peer_blind) {
        (Some(a), Some(b)) => Some(if self_id > peer_id { a.clone() } else { b.clone() }),
        (Some(a), None) => Some(a.clone()),
        (None, Some(b)) => Some(b.clone()),
        (None, None) => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_peer_payload(
    from: u32,
    raw: &[u8],
    state: &State,
    psk_mgr: &mut PskManager<DiskStore>,
    psk_needed: &mut VecDeque<u32>,
    data_wg: &mut WgEngine,
    direct_mgr: &mut DirectManager,
    my_candidates: &[crate::types::IpPort],
    peer_wg_by_id: &BTreeMap<u32, [u8; 32]>,
    peer_via: &mut BTreeMap<u32, Via>,
    my_node_id: u32,
    my_blind: Option<HostPort>,
    now: i64,
    outbox: &mut Vec<OutboundAction>,
) {
    let Ok(pp) = PeerPayload::from_bytes(raw) else {
        return;
    };
    let my_via = Via {
        node: my_node_id,
        blind: my_blind,
    };
    match pp {
        PeerPayload::KeyOffer(offer) => {
            if let Some(out) = psk_mgr.handle_offer(&offer, my_via, now) {
                psk_needed.retain(|&p| p != from);
                if is_valid_via(&out.install.peer_via, state) {
                    peer_via.insert(from, out.install.peer_via);
                }
                if let Some(&wg_pub) = peer_wg_by_id.get(&from) {
                    data_wg.set_preshared_key(&wg_pub, Some(out.install.psk));
                    outbox.push(OutboundAction::SendPeer {
                        to: from,
                        payload: PeerPayload::KeyReply(out.reply),
                    });
                }
            }
        }
        PeerPayload::KeyReply(reply) => {
            if let Some(inst) = psk_mgr.handle_reply(from, &reply) {
                psk_needed.retain(|&p| p != from);
                if is_valid_via(&inst.peer_via, state) {
                    peer_via.insert(from, inst.peer_via);
                }
                if let Some(&wg_pub) = peer_wg_by_id.get(&from) {
                    data_wg.set_preshared_key(&wg_pub, Some(inst.psk));
                    if inst.trigger_handshake {
                        if let Some(init) = data_wg.initiate_handshake(&wg_pub) {
                            outbox.push(OutboundAction::SendRelay {
                                to: from,
                                packet: init,
                            });
                        }
                    }
                }
            }
        }
        PeerPayload::Punch(p) => {
            if let Ok(need_reply) = direct_mgr.handle_punch(from, &p, state, now) {
                if is_valid_via(&p.via, state) {
                    peer_via.insert(from, p.via);
                }
                if need_reply {
                    if let Some(reply_punch) =
                        direct_mgr.build_punch(from, my_via, my_candidates.to_vec(), now)
                    {
                        outbox.push(OutboundAction::SendPeer {
                            to: from,
                            payload: PeerPayload::Punch(reply_punch),
                        });
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_inbound_data_wg(
    from: u32,
    wg_bytes: &[u8],
    data_wg: &mut WgEngine,
    filter: &mut PacketFilter,
    tun: &mut TunDevice,
    peer_id_by_wg: &BTreeMap<[u8; 32], u32>,
    psk_mgr: &mut PskManager<DiskStore>,
    now: i64,
    outbox: &mut Vec<OutboundAction>,
) {
    for ev in data_wg.decapsulate(wg_bytes) {
        match ev {
            WgEvent::Decrypted { peer_pub, ip_packet } => {
                if let Some(&pid) = peer_id_by_wg.get(&peer_pub) {
                    psk_mgr.set_working_session(pid, true);
                    for mut out_pkt in filter.filter_inbound(pid, ip_packet, now) {
                        clamp_tcp_mss(&mut out_pkt);
                        let _ = tun.write_packet(&out_pkt);
                    }
                }
            }
            WgEvent::Transmit { peer_pub, wg_packet } => {
                let target = peer_id_by_wg.get(&peer_pub).copied().unwrap_or(from);
                outbox.push(OutboundAction::SendRelay {
                    to: target,
                    packet: wg_packet,
                });
            }
            WgEvent::CookieReply { .. } => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::generate_x25519;
    use crate::types::{
        Block, Change, Device, Header, Label, NodeEntry, PROTOCOL_VERSION, Policy, Prefix4, Record,
        RecordId, Root,
    };

    #[test]
    fn test_async_resolver_literals_and_keeps_last_good_address() {
        let mut r = AsyncResolver::new();
        let v4 = HostPort::Ipv4 {
            ip: [192, 0, 2, 10],
            port: 7443,
        };
        assert_eq!(
            r.resolve(&v4),
            Some("192.0.2.10:7443".parse::<SocketAddr>().unwrap())
        );
        assert!(!r.is_inflight(&v4));

        // Seed a cached address for an unresolvable hostname with an expired timestamp,
        // trigger a background refresh, and verify the old good address is kept on failure.
        let bad = HostPort::Name {
            name: "nonexistent.invalid".into(),
            port: 7777,
        };
        let last_good: SocketAddr = "198.51.100.5:7777".parse().unwrap();
        r.cache
            .insert(bad.clone(), (last_good, Instant::now() - Duration::from_secs(120)));
        assert_eq!(r.resolve(&bad), Some(last_good));
        assert!(r.is_inflight(&bad));

        let deadline = Instant::now() + Duration::from_secs(5);
        while r.is_inflight(&bad) && Instant::now() < deadline {
            r.poll_results();
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!r.is_inflight(&bad));
        assert_eq!(r.resolve(&bad), Some(last_good));
    }

    #[test]
    fn test_blind_retry_exponential_backoff_caps_at_60s() {
        let mut retry = BTreeMap::new();
        let hp = HostPort::Ipv4 {
            ip: [198, 51, 100, 9],
            port: 7443,
        };
        let expected = [2u64, 4, 8, 16, 32, 60, 60];
        for exp in expected {
            schedule_blind_retry(&mut retry, hp.clone());
            assert_eq!(retry.get(&hp).unwrap().1, exp);
        }
    }

    #[test]
    fn test_async_resolver_refreshes_on_connect_failure_rate_limited_to_5s() {
        let mut r = AsyncResolver::new();
        let hp = HostPort::Name {
            name: "refresh-test.invalid".into(),
            port: 7777,
        };
        let last_good: SocketAddr = "198.51.100.7:7777".parse().unwrap();
        let now = Instant::now();
        // Fresh cache entry (only 10 s old, well under 60 s TTL) and last attempt 10 s ago
        r.cache
            .insert(hp.clone(), (last_good, now - Duration::from_secs(10)));
        r.last_attempt
            .insert(hp.clone(), now - Duration::from_secs(10));

        // Normal resolve() does not refresh before the 60 s TTL
        assert_eq!(r.resolve(&hp), Some(last_good));
        assert!(!r.is_inflight(&hp));

        // After a failed connection, note_connect_failed() immediately triggers a refresh
        // while retaining the cached address.
        r.note_connect_failed(&hp);
        assert!(r.is_inflight(&hp));
        assert_eq!(r.resolve(&hp), Some(last_good));

        let deadline = Instant::now() + Duration::from_secs(5);
        while r.is_inflight(&hp) && Instant::now() < deadline {
            r.poll_results();
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!r.is_inflight(&hp));
        assert_eq!(r.resolve(&hp), Some(last_good));

        // A second failure right away (< 5 s) is rate-limited and does not re-trigger DNS
        r.note_connect_failed(&hp);
        assert!(!r.is_inflight(&hp));
    }

    pub(super) fn make_two_device_state(
        sk1: &SigningKey,
        wg1: [u8; 32],
        sk2: &SigningKey,
        wg2: [u8; 32],
    ) -> State {
        let admin_sk = SigningKey::from_seed(b"rt-psk-admin");
        let rec_sk = SigningKey::from_seed(b"rt-psk-rec");
        let t0 = 1_700_000_000i64;
        let root = Root {
            protocol: PROTOCOL_VERSION,
            admins: vec![admin_sk.public_key().clone()],
            threshold: 1,
            nodes: vec![NodeEntry {
                device: 1,
                address: HostPort::Ipv4 {
                    ip: [127, 0, 0, 1],
                    port: 7777,
                },
            }],
            recovery: rec_sk.public_key().clone(),
            ipv4: Prefix4::new([100, 111, 0, 0], 24).unwrap(),
            max_stale: 3600,
            relays: vec![],
        };
        let dev1 = Device {
            key: sk1.public_key().clone(),
            wireguard: wg1,
            name: Label::new("node-1").unwrap(),
            tags: vec![],
            routes: vec![],
        };
        let dev2 = Device {
            key: sk2.public_key().clone(),
            wireguard: wg2,
            name: Label::new("dev-2").unwrap(),
            tags: vec![],
            routes: vec![],
        };
        let body = EntryBody {
            network: [0u8; 48],
            time: t0,
            expires: t0 + 3600,
            changes: vec![
                Change::Put {
                    id: RecordId::Root,
                    was: None,
                    record: Record::Root(root),
                },
                Change::Put {
                    id: RecordId::Policy,
                    was: None,
                    record: Record::Policy(Policy { rules: vec![] }),
                },
                Change::Put {
                    id: RecordId::Device(0),
                    was: None,
                    record: Record::Device(dev1),
                },
                Change::Put {
                    id: RecordId::Device(0),
                    was: None,
                    record: Record::Device(dev2),
                },
            ],
        };
        let entry = sign_entry_ordered(body, &[&admin_sk, &rec_sk, sk1, sk2]).unwrap();
        let genesis = Block {
            header: Header {
                height: 0,
                prev: [0u8; 48],
                entry: entry.entry_hash(),
                time: t0,
            },
            entry,
        };
        State::from_genesis(&genesis).unwrap()
    }

    #[test]
    fn test_handle_offer_removes_peer_from_psk_needed() {
        let sk1 = SigningKey::from_seed(b"rt-offer-1");
        let sk2 = SigningKey::from_seed(b"rt-offer-2");
        let (wg1_priv, wg1_pub) = generate_x25519();
        let (_, wg2_pub) = generate_x25519();
        let state = make_two_device_state(&sk1, wg1_pub, &sk2, wg2_pub);
        let d1 = std::env::temp_dir().join(format!("ento-offer-1-{}", std::process::id()));
        let d2 = std::env::temp_dir().join(format!("ento-offer-2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d1);
        let _ = std::fs::remove_dir_all(&d2);
        let s1 = DiskStore::open(&d1).unwrap();
        let s2 = DiskStore::open(&d2).unwrap();

        let mut psk1 = PskManager::new(state.network, 1, sk1.clone(), s1);
        let mut psk2 = PskManager::new(state.network, 2, sk2.clone(), s2);
        psk1.add_peer(2, sk2.public_key().clone());
        psk2.add_peer(1, sk1.public_key().clone());

        let mut data_wg = WgEngine::new(wg1_priv, WG_DATA_MTU);
        data_wg.add_peer(wg2_pub, None, None);
        let mut direct_mgr = DirectManager::new(state.network, 1, sk1);
        let mut peer_wg_by_id = BTreeMap::new();
        peer_wg_by_id.insert(2, wg2_pub);
        let mut peer_via = BTreeMap::new();
        let mut outbox = Vec::new();
        let mut psk_needed = VecDeque::new();
        psk_needed.push_back(2);

        let now = 1_700_000_100i64;
        let via = Via {
            node: 1,
            blind: None,
        };
        let offer = psk2.start_offer(1, via, now, false).unwrap();

        // First, a bad offer (wrong timestamp beyond clock skew) must NOT clear psk_needed.
        let mut bad_offer = offer.clone();
        bad_offer.generation = (now + 1000) as u64;
        handle_peer_payload(
            2,
            &PeerPayload::KeyOffer(bad_offer).to_bytes(),
            &state,
            &mut psk1,
            &mut psk_needed,
            &mut data_wg,
            &mut direct_mgr,
            &[],
            &peer_wg_by_id,
            &mut peer_via,
            1,
            None,
            now,
            &mut outbox,
        );
        assert!(psk_needed.contains(&2));
        assert!(outbox.is_empty());

        // Valid offer from device #2 succeeds, sends KeyReply, and removes #2 from psk_needed
        // so node #1 does not later send a second colliding offer.
        handle_peer_payload(
            2,
            &PeerPayload::KeyOffer(offer).to_bytes(),
            &state,
            &mut psk1,
            &mut psk_needed,
            &mut data_wg,
            &mut direct_mgr,
            &[],
            &peer_wg_by_id,
            &mut peer_via,
            1,
            None,
            now,
            &mut outbox,
        );
        assert!(
            !psk_needed.contains(&2),
            "successful handle_offer must clear queued psk_needed entry for that peer"
        );
        assert_eq!(outbox.len(), 1);
        assert!(matches!(
            &outbox[0],
            OutboundAction::SendPeer {
                to: 2,
                payload: PeerPayload::KeyReply(_)
            }
        ));

        let _ = std::fs::remove_dir_all(&d1);
        let _ = std::fs::remove_dir_all(&d2);
    }

    #[test]
    fn test_cached_node_membership_checks_root_devices_and_key_hash() {
        let sk1 = SigningKey::from_seed(b"rt-auth-cache-1");
        let sk2 = SigningKey::from_seed(b"rt-auth-cache-2");
        let (_, wg1_pub) = generate_x25519();
        let (_, wg2_pub) = generate_x25519();
        let mut state = make_two_device_state(&sk1, wg1_pub, &sk2, wg2_pub);
        let kh1 = sk1.public_key().key_hash();

        assert!(verify_cached_node_membership(1, kh1, &state).is_ok());
        // Wrong key hash fails
        assert!(verify_cached_node_membership(1, sk2.public_key().key_hash(), &state).is_err());
        // Node removed from Root.nodes fails
        let mut no_root = state.clone();
        no_root.root.nodes.clear();
        assert!(verify_cached_node_membership(1, kh1, &no_root).is_err());
        // Node removed from devices fails
        state.devices.remove(&1);
        assert!(verify_cached_node_membership(1, kh1, &state).is_err());
    }
}

