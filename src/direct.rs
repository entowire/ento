use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use crate::sys;
use crate::crypto::{Hash, SigningKey, derive_punch_key};
use crate::ledger::State;
use crate::types::{
    IpPort, MAX_PUNCH_CANDIDATES, PONG_TAG, PROBE_MIN_LEN, PROBE_PADDED_LEN, PROBE_TAG, Prefix,
    Prefix4, Prefix6, Punch, Via, decode_pong, decode_probe, encode_pong, encode_probe,
};

const PUNCH_TIME_WINDOW_SECS: i64 = 300;
const PROBE_INTERVAL_MS: u64 = 400;
/// Without a direct path, both sides probe for this long and are then quiet until the next round.
///
/// Many routers accept a packet that nobody behind them asked for, only to refuse it themselves. It
/// still occupies its port there: what the device behind sends to that address leaves from another
/// port, where nobody expects it, for as long as such packets come and 30 s more. So a round starts
/// with openers: probes that get through the own router and end before the other one (`OPENER_TTL`).
/// The probes follow when the other side had time for its openers too. After a round, both are quiet
/// until occupied ports are free, and then the other side starts: if the two routers are so near that
/// openers arrive, it depends on who is first.
const ROUND_SECS: u64 = 10;
const ROUND_OPENING_MS: u64 = 800;
const ROUND_QUIET_SECS: u64 = 35;
/// The side that started the last round lets the other one start the next.
const ROUND_TURN_SECS: u64 = 10;
const ROUND_MAX_BACKOFF: u32 = 3;
/// Enough for the NAT of a container or virtual machine and that of the router.
pub const OPENER_TTL: u32 = 3;
/// A pair that exchanged nothing for this long keeps no direct path: it would cost both sides packets all day, and
/// a phone its battery. The next packet goes through a relay and starts the search for a new path.
pub const UNUSED_SECS: u64 = 120;
/// What tunnels put in front of a packet, all together, is shorter.
const TUNNEL_HEADERS_MAX: usize = 256;
const DIRECT_KEEPALIVE_SECS: u64 = 3;
const DIRECT_TIMEOUT_SECS: u64 = 12;
const DIRECT_ACTIVE_TX_WINDOW_MS: u64 = 3000;
const DIRECT_ACTIVE_SILENT_MS: u64 = 300;
const DIRECT_FAST_PROBE_MS: u64 = 150;
const DIRECT_FAST_MISSED_MAX: u8 = 4;
const DIRECT_RECONFIRM_STREAK: u8 = 2;
const NONCE_EXPIRY_SECS: u64 = 10;
const MAX_PENDING_NONCES: usize = 32;
const MAX_REFLEX_PENDING: usize = 8;
const MAX_EXTRA_CANDIDATES: usize = 4;
const MAX_OTHER_ADDRESSES: usize = 2;
const ROAM_SILENT_MS: u64 = 150;
const ROAM_PROBE_COOLDOWN_MS: u64 = 100;
const REFLEX_REFRESH_SECS: u64 = 25;
const REBIND_BACKOFF_INIT_SECS: u64 = 2;
const REBIND_BACKOFF_MAX_SECS: u64 = 30;
const ACTIVE_LOSS_REBIND_WINDOW_SECS: u64 = 2;

pub fn ip_port_from_socket_addr(addr: SocketAddr) -> Option<IpPort> {
    if addr.port() == 0 {
        return None;
    }
    match addr {
        SocketAddr::V4(v4) => Some(IpPort::Ipv4 {
            ip: v4.ip().octets(),
            port: v4.port(),
        }),
        SocketAddr::V6(v6) => Some(IpPort::Ipv6 {
            ip: v6.ip().octets(),
            port: v6.port(),
        }),
    }
}

pub fn socket_addr_from_ip_port(ip_port: &IpPort) -> SocketAddr {
    match ip_port {
        IpPort::Ipv4 { ip, port } => SocketAddr::new(IpAddr::V4(Ipv4Addr::from(*ip)), *port),
        IpPort::Ipv6 { ip, port } => SocketAddr::new(IpAddr::V6(Ipv6Addr::from(*ip)), *port),
    }
}

/// Validate `Via` against `Root` (section 4.1): ignore any `Via` naming a node or blind relay not in `Root`.
pub fn is_valid_via(via: &Via, state: &State) -> bool {
    if !state.root.nodes.iter().any(|n| n.device == via.node) {
        return false;
    }
    if let Some(ref b) = via.blind {
        if !state.root.relays.contains(b) {
            return false;
        }
    }
    true
}

/// Whether our packets go through a router that translates addresses. Only then openers are of use, and
/// only then they are safe: one that reaches the other router before its device sent anything occupies the
/// port there, and that device gets another one, towards everybody.
/// `seen` is our address as a node sees it; a node that nobody told is where its address says.
pub fn behind_nat(seen: Option<&IpPort>, own: &[IpPort], is_node: bool) -> bool {
    match seen {
        Some(s) => {
            let ip = socket_addr_from_ip_port(s).ip();
            !own.iter().any(|o| socket_addr_from_ip_port(o).ip() == ip)
        }
        None => !is_node,
    }
}

/// Enumerate local non-loopback, non-link-local IPv4 addresses on non-tunnel interfaces other than `exclude_iface`.
pub fn gather_local_candidates(
    data_port: u16,
    reflex: Option<&IpPort>,
    exclude_iface: &str,
) -> Vec<IpPort> {
    let mut out: Vec<IpPort> = Vec::new();
    if let Some(r) = reflex {
        out.push(r.clone());
    }
    if data_port == 0 {
        return out;
    }
    for a in sys::interface_addresses() {
        let IpAddr::V4(ip) = a.ip else { continue };
        if !a.up || a.interface == exclude_iface || a.tunnel {
            continue;
        }
        if !ip.is_loopback() && !ip.is_link_local() && !ip.is_unspecified() && !ip.is_multicast() {
            let cand = IpPort::Ipv4 { ip: ip.octets(), port: data_port };
            if !out.contains(&cand) {
                out.push(cand);
            }
        }
    }
    out.truncate(MAX_PUNCH_CANDIDATES);
    out
}

/// The MTU that direct paths need: `Probe` and `Pong` are as long as the longest packet, plus IPv4 and UDP headers.
pub const DIRECT_MTU: u32 = PROBE_PADDED_LEN as u32 + 28;

/// The interface through which we send, and its MTU, if that is too small for direct paths.
/// `node` is where our node is; without one, the default route counts.
pub fn too_small_mtu(node: Option<SocketAddr>, exclude_iface: &str) -> Option<(String, u32)> {
    let to = node.filter(SocketAddr::is_ipv4).unwrap_or(SocketAddr::from(([192, 0, 2, 1], 9)));
    // This sends nothing, it only makes the system choose the address to send from.
    let socket = sys::bind_udp(SocketAddr::from(([0, 0, 0, 0], 0)), true).ok()?;
    socket.connect(to).ok()?;
    let own = socket.local_addr().ok()?.ip();
    let used = sys::interface_addresses().into_iter().find(|a| a.ip == own && a.interface != exclude_iface)?;
    let mtu = used.mtu.filter(|&m| m < DIRECT_MTU)?;
    Some((used.interface, mtu))
}

/// Gather local non-loopback interface CIDR prefixes (excluding `exclude_iface`), used by exits
/// as `exit_local_excludes` per section 5 ("what the exit reaches other than by its default route").
pub fn gather_local_prefixes(exclude_iface: &str) -> Vec<Prefix> {
    let mut out = Vec::new();
    for a in sys::interface_addresses() {
        let Some(len) = a.prefix_len.filter(|&len| a.up && len > 0 && a.interface != exclude_iface) else {
            continue;
        };
        let prefix = match a.ip {
            IpAddr::V4(ip) => {
                let net = u32::from(ip) & (u32::MAX << (32 - len));
                Prefix4::new(net.to_be_bytes(), len).map(Prefix::V4)
            }
            IpAddr::V6(ip) => {
                let net = u128::from(ip) & (u128::MAX << (128 - len));
                Prefix6::new(net.to_be_bytes(), len).map(Prefix::V6)
            }
        };
        if let Ok(p) = prefix
            && !out.contains(&p)
        {
            out.push(p);
        }
    }
    out
}

#[derive(Debug, Clone)]
pub struct PeerDirectState {
    pub peer_id: u32,
    pub last_punch_time: Option<i64>,
    pub last_sent_punch_time: i64,
    pub local_token: [u8; 16],
    pub remote_token: Option<[u8; 16]>,
    pub punch_tag: Option<[u8; 8]>,
    pub punch_key: Option<[u8; 32]>,
    pub remote_candidates: Vec<SocketAddr>,
    pub extra_candidates: Vec<SocketAddr>,
    pub pending_nonces: VecDeque<([u8; 12], SocketAddr, Instant)>,
    pub direct_endpoint: Option<SocketAddr>,
    /// Our address as the peer sees it on the direct path.
    seen_as: Option<IpPort>,
    /// When we last exchanged data with this peer, or met it.
    last_use: Option<Instant>,
    pub last_direct_rx: Option<Instant>,
    pub last_direct_tx: Option<Instant>,
    pub rtt_ms: u64,
    pub missed_active_probes: u8,
    pub was_lost: bool,
    pub reprobe_all_now: bool,
    pub candidate_streak: BTreeMap<SocketAddr, u8>,
    pub last_probe_sent: Option<Instant>,
    /// When the probes of this round start, or started.
    pub probe_started_at: Option<Instant>,
    pub opener_due: bool,
    pub rounds: u32,
    pub started_round: bool,
    pub punch_sent: bool,
    pub punch_attempts: u32,
    pub last_punch_sent_at: Option<Instant>,
}

impl PeerDirectState {
    fn new(peer_id: u32) -> Self {
        let mut local_token = [0u8; 16];
        rand::fill(&mut local_token);
        Self {
            peer_id,
            last_punch_time: None,
            last_sent_punch_time: 0,
            local_token,
            remote_token: None,
            punch_tag: None,
            punch_key: None,
            remote_candidates: Vec::new(),
            extra_candidates: Vec::new(),
            pending_nonces: VecDeque::new(),
            direct_endpoint: None,
            seen_as: None,
            last_use: Some(Instant::now()),
            last_direct_rx: None,
            last_direct_tx: None,
            rtt_ms: 0,
            missed_active_probes: 0,
            was_lost: false,
            reprobe_all_now: false,
            candidate_streak: BTreeMap::new(),
            last_probe_sent: None,
            probe_started_at: None,
            opener_due: false,
            rounds: 0,
            started_round: false,
            punch_sent: false,
            punch_attempts: 0,
            last_punch_sent_at: None,
        }
    }

    fn in_use(&self) -> bool {
        self.last_use.is_some_and(|t| t.elapsed() < Duration::from_secs(UNUSED_SECS))
    }

    /// Without a word to the peer: it does the same, or notices.
    fn drop_path(&mut self) {
        self.direct_endpoint = None;
        self.last_direct_rx = None;
        self.last_direct_tx = None;
        self.missed_active_probes = 0;
        self.was_lost = false;
        self.reprobe_all_now = false;
        self.candidate_streak.clear();
        self.last_probe_sent = None;
        self.probe_started_at = None;
        self.opener_due = false;
    }

    fn start_round(&mut self, now_inst: Instant, ourselves: bool) {
        self.opener_due = true;
        self.started_round = ourselves;
        self.last_probe_sent = None;
        self.probe_started_at = Some(now_inst + Duration::from_millis(ROUND_OPENING_MS));
    }

    fn in_round(&self, now_inst: Instant) -> bool {
        self.probe_started_at
            .is_some_and(|t| now_inst < t + Duration::from_secs(ROUND_SECS))
    }

    /// How long after the start of the last round we start the next, unless the other side does.
    fn next_round_after(&self) -> Duration {
        // Longer and longer, but not before each side had its turn.
        let quiet = ROUND_QUIET_SECS << (self.rounds / 2).min(ROUND_MAX_BACKOFF);
        let turn = if self.started_round { ROUND_TURN_SECS } else { 0 };
        Duration::from_secs(ROUND_SECS + quiet + turn)
    }

    fn new_probe(&mut self, self_id: u32, to: SocketAddr, now_inst: Instant) -> Option<(SocketAddr, Vec<u8>)> {
        let (tag, key) = (self.punch_tag?, self.punch_key?);
        let mut nonce = [0u8; 12];
        rand::fill(&mut nonce);
        if self.pending_nonces.len() >= MAX_PENDING_NONCES {
            self.pending_nonces.pop_front();
        }
        self.pending_nonces.push_back((nonce, to, now_inst));
        let send_dir = if self_id < self.peer_id { 0 } else { 1 };
        Some((to, encode_probe(&tag, &nonce, true, &key, send_dir)))
    }

    fn probe_all(&mut self, self_id: u32, now_inst: Instant) -> Vec<(SocketAddr, Vec<u8>)> {
        let to: Vec<_> = self.remote_candidates.iter().chain(&self.extra_candidates).copied().collect();
        to.into_iter().filter_map(|c| self.new_probe(self_id, c, now_inst)).collect()
    }

    fn record_extra_candidate(&mut self, src: SocketAddr) {
        if self.remote_candidates.contains(&src) {
            return;
        }
        if let Some(pos) = self.extra_candidates.iter().position(|&c| c == src) {
            self.extra_candidates.remove(pos);
        } else if self.extra_candidates.len() >= MAX_EXTRA_CANDIDATES {
            self.extra_candidates.remove(0);
        }
        self.extra_candidates.push(src);
    }

    fn current_path_is_quiet(&self, now_inst: Instant) -> bool {
        self.direct_endpoint.is_none()
            || self
                .last_direct_rx
                .is_none_or(|t| now_inst.duration_since(t) >= Duration::from_millis(ROAM_SILENT_MS))
    }

    fn maybe_probe_moved_addr(
        &mut self,
        self_id: u32,
        peer_id: u32,
        src: SocketAddr,
        now_inst: Instant,
    ) -> Option<(SocketAddr, Vec<u8>)> {
        if self.direct_endpoint == Some(src) || !self.current_path_is_quiet(now_inst) {
            return None;
        }
        let (tag, key) = (self.punch_tag?, self.punch_key?);
        self.pending_nonces.retain(|(_, _, t)| {
            now_inst.duration_since(*t) < Duration::from_secs(NONCE_EXPIRY_SECS)
        });
        if self.pending_nonces.iter().any(|(_, cand, sent)| {
            *cand == src && now_inst.duration_since(*sent) < Duration::from_millis(ROAM_PROBE_COOLDOWN_MS)
        }) {
            return None;
        }
        let mut nonce = [0u8; 12];
        rand::fill(&mut nonce);
        if self.pending_nonces.len() >= MAX_PENDING_NONCES {
            self.pending_nonces.pop_front();
        }
        self.pending_nonces.push_back((nonce, src, now_inst));
        let send_dir = if self_id < peer_id { 0 } else { 1 };
        Some((src, encode_probe(&tag, &nonce, true, &key, send_dir)))
    }
}

/// Result of handling an incoming packet on `data_udp` with first byte `0xE7` or `0xE8`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirectUdpOutcome {
    Ignored,
    /// Reflex address learned/updated from node's address-query Pong.
    ReflexUpdated(IpPort),
    /// Reply packets to send over `data_udp`: `(dst, bytes)`.
    SendPackets(Vec<(SocketAddr, Vec<u8>)>),
    /// Confirmed direct path to `peer_id` at `endpoint` (plus optional immediate replies).
    DirectConfirmed {
        peer_id: u32,
        endpoint: SocketAddr,
        is_new: bool,
    },
}

/// Manages address queries (`reflex`), `Punch` exchanges, and 1312-byte `DF=1` `Probe`/`Pong` hole punching.
pub struct DirectManager {
    network: Hash,
    self_id: u32,
    signing_key: SigningKey,
    peers: BTreeMap<u32, PeerDirectState>,
    tag_to_peer: BTreeMap<[u8; 8], u32>,

    // Reflexive address-query state against our connected node
    reflex_node_udp: Option<SocketAddr>,
    reflex_tag: Option<[u8; 8]>,
    reflex_key: Option<[u8; 32]>,
    reflex_pending: VecDeque<([u8; 12], Instant)>,
    reflex_last_sent: Option<Instant>,
    reflex_last_ok: Option<Instant>,
    reflex_fast_missed: u8,
    recent_active_loss_at: Option<Instant>,
    /// The last `other_addresses`.
    told_addresses: Vec<IpPort>,
    rebind_due: bool,
    last_rebind_at: Option<Instant>,
    rebind_backoff_secs: u64,
    pub reflex_addr: Option<IpPort>,
}

impl DirectManager {
    pub fn new(network: Hash, self_id: u32, signing_key: SigningKey) -> Self {
        Self {
            network,
            self_id,
            signing_key,
            peers: BTreeMap::new(),
            tag_to_peer: BTreeMap::new(),
            reflex_node_udp: None,
            reflex_tag: None,
            reflex_key: None,
            reflex_pending: VecDeque::new(),
            reflex_last_sent: None,
            reflex_last_ok: None,
            reflex_fast_missed: 0,
            recent_active_loss_at: None,
            told_addresses: Vec::new(),
            rebind_due: false,
            last_rebind_at: None,
            rebind_backoff_secs: REBIND_BACKOFF_INIT_SECS,
            reflex_addr: None,
        }
    }

    pub fn ensure_peer(&mut self, peer_id: u32) {
        self.peers
            .entry(peer_id)
            .or_insert_with(|| PeerDirectState::new(peer_id));
    }

    pub fn remove_peer(&mut self, peer_id: u32) {
        if let Some(p) = self.peers.remove(&peer_id) {
            if let Some(tag) = p.punch_tag {
                self.tag_to_peer.remove(&tag);
            }
        }
    }

    pub fn direct_endpoint(&self, peer_id: u32) -> Option<SocketAddr> {
        self.peers.get(&peer_id).and_then(|p| p.direct_endpoint)
    }

    /// The echo time of the direct path, in ms.
    pub fn direct_rtt_ms(&self, peer_id: u32) -> Option<u64> {
        self.peers.get(&peer_id).filter(|p| p.direct_endpoint.is_some()).map(|p| p.rtt_ms)
    }

    /// Whether a direct path to this peer is worth its packets.
    pub fn in_use(&self, peer_id: u32) -> bool {
        self.peers.get(&peer_id).is_some_and(|p| p.in_use())
    }

    /// We exchanged data with this peer. After a pause, that starts the search for a direct path on both sides.
    pub fn note_use(&mut self, peer_id: u32) {
        let Some(p) = self.peers.get_mut(&peer_id) else { return };
        let paused = !p.in_use();
        p.last_use = Some(Instant::now());
        if paused && p.direct_endpoint.is_none() {
            p.rounds = 0;
            p.punch_sent = false; // tells the other side
            p.punch_attempts = 0;
            if p.punch_key.is_some() {
                p.start_round(Instant::now(), true);
            }
        }
    }

    /// From now on nothing is in use, until `note_use`.
    pub fn sleep(&mut self) {
        for p in self.peers.values_mut() {
            p.drop_path();
            p.last_use = None;
        }
        self.recent_active_loss_at = None;
        self.rebind_due = false;
        self.clear_reflex_session();
    }

    /// Whether a packet from the tunnel interface carries one of our own probes. Then a tunnel through ento, such as
    /// one that joins two LANs, leads to the peer's address, and a direct path there would lead through itself.
    /// Without this probe, nobody ever takes it.
    pub fn is_probe_in_tunnel(&self, packet: &[u8]) -> bool {
        packet.windows(9).take(TUNNEL_HEADERS_MAX).any(|w| {
            matches!(w[0], PROBE_TAG | PONG_TAG) && w[1..].try_into().is_ok_and(|tag: [u8; 8]| self.tag_to_peer.contains_key(&tag))
        })
    }

    pub fn any_direct(&self) -> bool {
        self.peers.values().any(|p| p.direct_endpoint.is_some())
    }

    /// Configure the active reflex exporter `(tag, key)` for the currently connected node.
    /// Returns `true` when a new control session is installed (and schedules fresh `Punch`es
    /// to all peers so nothing sent over a dead prior control session is lost).
    pub fn set_reflex_session(&mut self, node_udp: SocketAddr, tag: [u8; 8], key: [u8; 32]) -> bool {
        let changed = self.reflex_node_udp != Some(node_udp) || self.reflex_tag != Some(tag);
        if changed {
            self.reflex_node_udp = Some(node_udp);
            self.reflex_tag = Some(tag);
            self.reflex_key = Some(key);
            self.reflex_pending.clear();
            self.reflex_last_sent = None;
            self.reflex_last_ok = None;
            self.reflex_fast_missed = 0;
            self.mark_all_peers_need_punch();
        }
        changed
    }

    pub fn clear_reflex_session(&mut self) {
        self.reflex_node_udp = None;
        self.reflex_tag = None;
        self.reflex_key = None;
        self.reflex_pending.clear();
        self.reflex_last_sent = None;
        self.reflex_last_ok = None;
        self.reflex_fast_missed = 0;
    }

    pub fn requery_reflex(&mut self) {
        self.reflex_last_ok = None;
    }

    /// Take the pending UDP port rebind flag (set when all active direct paths and
    /// node address queries fail together, rate-limited with 2 s..30 s backoff).
    pub fn take_rebind_due(&mut self) -> bool {
        std::mem::take(&mut self.rebind_due)
    }

    /// Whether any peer still needs its initial Punch sent.
    pub fn has_unsent_punch(&self) -> bool {
        self.peers.values().any(|p| !p.punch_sent && p.in_use())
    }

    /// Whether the main loop should use a short poll timeout for active fast probing or Punch dispatch.
    pub fn needs_fast_poll(&self) -> bool {
        let now_inst = Instant::now();
        if self.recent_active_loss_at.is_some() {
            return true;
        }
        self.peers.values().any(|p| {
            if !p.in_use() {
                return false;
            }
            if !p.punch_sent {
                return true;
            }
            let Some(_) = p.direct_endpoint else {
                return false;
            };
            let rx_age = p
                .last_direct_rx
                .map(|t| now_inst.duration_since(t))
                .unwrap_or_default();
            let silent_thresh_ms = DIRECT_ACTIVE_SILENT_MS.max(p.rtt_ms.saturating_mul(3));
            let tx_win_ms = DIRECT_ACTIVE_TX_WINDOW_MS.max(silent_thresh_ms + 1000);
            p.last_direct_tx
                .is_some_and(|tx| now_inst.duration_since(tx) <= Duration::from_millis(tx_win_ms))
                && rx_age >= Duration::from_millis(silent_thresh_ms)
        })
    }

    fn emit_reflex_probe(&mut self, now_inst: Instant) -> Option<(SocketAddr, Vec<u8>)> {
        let (node_udp, tag, key) = (self.reflex_node_udp?, self.reflex_tag?, self.reflex_key?);
        let mut nonce = [0u8; 12];
        rand::fill(&mut nonce);
        self.reflex_pending
            .retain(|(_, t)| now_inst.duration_since(*t) < Duration::from_secs(NONCE_EXPIRY_SECS));
        if self.reflex_pending.len() >= MAX_REFLEX_PENDING {
            self.reflex_pending.pop_front();
        }
        self.reflex_pending.push_back((nonce, now_inst));
        self.reflex_last_sent = Some(now_inst);
        let pkt = encode_probe(&tag, &nonce, false, &key, 0);
        Some((node_udp, pkt))
    }

    /// Poll whether we should send a 37-byte unpadded address-query `Probe` to our node.
    pub fn poll_reflex_probe(&mut self) -> Option<(SocketAddr, Vec<u8>)> {
        let _ = (self.reflex_node_udp?, self.reflex_tag?, self.reflex_key?);
        let due = match (self.reflex_last_ok, self.reflex_last_sent) {
            (Some(ok), _) => ok.elapsed() >= Duration::from_secs(REFLEX_REFRESH_SECS)
                && self
                    .reflex_last_sent
                    .is_none_or(|s| s.elapsed() >= Duration::from_secs(1)),
            (None, None) => true,
            (None, Some(s)) => s.elapsed() >= Duration::from_secs(1),
        };
        if !due {
            return None;
        }
        self.emit_reflex_probe(Instant::now())
    }

    /// Addresses at which peers on a direct path see us, other than the one that our node sees.
    ///
    /// When a router had to give one connection another port than ours, because ours was occupied there, many give
    /// the same other port to every new connection from then on, for as long as that one lasts. Our node still sees
    /// the old one, but whoever is to reach us now needs the other.
    fn other_addresses(&self) -> Vec<IpPort> {
        let mut count: BTreeMap<SocketAddr, usize> = BTreeMap::new();
        for seen in self.peers.values().filter(|p| p.direct_endpoint.is_some()).filter_map(|p| p.seen_as.as_ref()) {
            if Some(seen) != self.reflex_addr.as_ref() {
                *count.entry(socket_addr_from_ip_port(seen)).or_default() += 1;
            }
        }
        let mut out: Vec<_> = count.into_iter().collect();
        out.sort_by_key(|&(addr, n)| (std::cmp::Reverse(n), addr));
        out.into_iter().filter_map(|(a, _)| ip_port_from_socket_addr(a)).collect()
    }

    /// Tells peers without a direct path when there is a new one of these addresses.
    fn tell_other_addresses(&mut self) {
        let now = self.other_addresses();
        if now.iter().any(|a| !self.told_addresses.contains(a)) {
            for p in self.peers.values_mut().filter(|p| p.direct_endpoint.is_none()) {
                p.punch_sent = false;
            }
        }
        self.told_addresses = now;
    }

    /// Build a signed `Punch` payload for `peer_id`.
    pub fn build_punch(
        &mut self,
        peer_id: u32,
        my_via: Via,
        mut candidates: Vec<IpPort>,
        now: i64,
    ) -> Option<Punch> {
        // Before the local ones, of which there may be too many.
        let at = candidates.iter().take_while(|c| Some(*c) == self.reflex_addr.as_ref()).count();
        let mut others = self.other_addresses();
        others.retain(|o| !candidates.contains(o));
        others.truncate(MAX_OTHER_ADDRESSES);
        candidates.splice(at..at, others);
        let p = self
            .peers
            .entry(peer_id)
            .or_insert_with(|| PeerDirectState::new(peer_id));
        let t = now.max(p.last_sent_punch_time + 1);
        if t - now > PUNCH_TIME_WINDOW_SECS {
            return None;
        }
        p.last_sent_punch_time = t;
        p.punch_sent = true;
        p.punch_attempts = p.punch_attempts.saturating_add(1);
        p.last_punch_sent_at = Some(Instant::now());

        let mut punch = Punch {
            network: self.network,
            from: self.self_id,
            to: peer_id,
            time: t,
            via: my_via,
            token: p.local_token,
            candidates: candidates.into_iter().take(MAX_PUNCH_CANDIDATES).collect(),
            sig: crate::crypto::Signature {
                ed25519: [0u8; 64],
                mldsa: [0u8; 3309],
            },
        };
        let sig = self.signing_key.sign("punch", &punch.body_bytes()).ok()?;
        punch.sig = sig;
        Some(punch)
    }

    /// Trigger fresh `Punch` messages to all peers (e.g. when our reflex address changed).
    pub fn mark_all_peers_need_punch(&mut self) {
        for p in self.peers.values_mut() {
            p.punch_sent = false;
        }
    }

    /// React immediately to a local IP/interface/route change: re-query reflex address,
    /// re-send `Punch` to every peer, and probe all candidates right away.
    pub fn reflex_node(&self) -> Option<SocketAddr> {
        self.reflex_node_udp
    }

    pub fn on_network_change(&mut self) {
        self.reflex_pending.clear();
        self.reflex_last_ok = None;
        self.reflex_last_sent = None;
        self.reflex_fast_missed = 0;
        self.recent_active_loss_at = None;
        for p in self.peers.values_mut() {
            p.punch_sent = false;
            p.reprobe_all_now = true;
            // At once: we have a new address, so nothing can have come to it before.
            p.probe_started_at = None;
            p.last_probe_sent = None;
            p.rounds = 0;
        }
    }

    /// Record that we just sent a data-plane WG packet over `peer_id`'s direct path.
    pub fn record_direct_wg_tx(&mut self, peer_id: u32) {
        if let Some(p) = self.peers.get_mut(&peer_id) {
            if p.direct_endpoint.is_some() {
                p.last_direct_tx = Some(Instant::now());
            }
        }
    }

    /// Return peer IDs that need a `Punch` sent now.
    pub fn peers_needing_punch(&self) -> Vec<u32> {
        let mut out = Vec::new();
        for (&pid, p) in self.peers.iter().filter(|(_, p)| p.in_use()) {
            if !p.punch_sent {
                out.push(pid);
            } else if p.direct_endpoint.is_none()
                && p.remote_token.is_none()
                && p.punch_attempts < 3
                && p.last_punch_sent_at
                    .is_some_and(|t| t.elapsed() >= Duration::from_secs(3))
            {
                out.push(pid);
            }
        }
        out
    }

    /// Validate and apply an incoming `Punch` from `from` (section 4 & 4.1).
    /// Returns `Ok(need_reply_punch)` if valid, or `Err` if rejected.
    pub fn handle_punch(
        &mut self,
        from: u32,
        punch: &Punch,
        state: &State,
        now: i64,
    ) -> Result<bool, &'static str> {
        if punch.network != self.network {
            return Err("punch network mismatch");
        }
        if punch.from != from || punch.to != self.self_id {
            return Err("punch from/to mismatch");
        }
        if (punch.time - now).abs() > PUNCH_TIME_WINDOW_SECS {
            return Err("punch time outside 300s window");
        }
        let peer_dev = state.devices.get(&from).ok_or("unknown peer")?;
        peer_dev
            .key
            .verify("punch", &punch.body_bytes(), &punch.sig)
            .map_err(|_| "invalid punch signature")?;

        let now_inst = Instant::now();
        let old_tag = self.peers.get(&from).and_then(|p| p.punch_tag);
        let p = self
            .peers
            .entry(from)
            .or_insert_with(|| PeerDirectState::new(from));
        if let Some(last_t) = p.last_punch_time {
            if punch.time <= last_t {
                return Err("punch time not strictly increasing");
            }
        }
        p.last_punch_time = Some(punch.time);

        // Nobody started the first round, both only learned about each other.
        let lower_is_next = self.self_id > from;
        let token_changed = p.remote_token != Some(punch.token);
        let new_cands: Vec<SocketAddr> = punch
            .candidates
            .iter()
            .map(socket_addr_from_ip_port)
            .collect();
        let cands_changed = p.remote_candidates != new_cands;
        p.remote_token = Some(punch.token);
        p.remote_candidates = new_cands;
        if token_changed {
            p.extra_candidates.clear();
            p.pending_nonces.clear();
            p.direct_endpoint = None;
            p.last_direct_rx = None;
            p.last_direct_tx = None;
            p.missed_active_probes = 0;
            p.was_lost = false;
            p.reprobe_all_now = false;
            p.candidate_streak.clear();
            p.rounds = 0;
            p.start_round(now_inst, lower_is_next);
        } else if p.direct_endpoint.is_none()
            && (!p.in_round(now_inst) || (cands_changed && !p.was_lost))
        {
            if cands_changed {
                p.start_round(now_inst, lower_is_next);
            } else {
                p.rounds = p.rounds.saturating_add(1);
                p.start_round(now_inst, false);
            }
        } else if cands_changed {
            // Probe newly learned/roamed candidates immediately!
            p.last_probe_sent = None;
            p.probe_started_at = None;
            if let Some(ep) = p.direct_endpoint {
                if !p.remote_candidates.contains(&ep) {
                    p.reprobe_all_now = true;
                }
            }
        }

        let (tok_low, tok_high) = if self.self_id < from {
            (&p.local_token, &punch.token)
        } else {
            (&punch.token, &p.local_token)
        };
        let (tag, key) = derive_punch_key(&self.network, tok_low, tok_high);
        if let Some(ot) = old_tag {
            if ot != tag {
                self.tag_to_peer.remove(&ot);
            }
        }
        p.punch_tag = Some(tag);
        p.punch_key = Some(key);
        self.tag_to_peer.insert(tag, from);

        // If we haven't sent our own Punch yet (or peer restarted with a new token), reply with ours!
        let need_reply = !p.punch_sent || token_changed;
        Ok(need_reply)
    }

    /// Record valid decrypted data-plane WG traffic from `peer_id` over `data_udp`.
    /// Never overwrite an active probed endpoint with an unprobed source IP (avoids flapping
    /// when a peer talks over a different interface/NAT path). When the current path has been
    /// quiet for >= 150 ms, return an immediate padded `Probe` for `src` so a valid `Pong`
    /// switches to the moved peer right away.
    pub fn record_direct_wg_rx(
        &mut self,
        peer_id: u32,
        src: SocketAddr,
    ) -> Option<(SocketAddr, Vec<u8>)> {
        let now_inst = Instant::now();
        let self_id = self.self_id;
        let p = self.peers.get_mut(&peer_id)?;
        if p.direct_endpoint == Some(src) {
            p.last_direct_rx = Some(now_inst);
            p.missed_active_probes = 0;
            return None;
        }
        p.record_extra_candidate(src);
        p.maybe_probe_moved_addr(self_id, peer_id, src, now_inst)
    }

    /// Handle an incoming `0xE7` (`Probe`) or `0xE8` (`Pong`) packet on `data_udp`.
    pub fn handle_udp_probe_or_pong(&mut self, pkt: &[u8], src: SocketAddr) -> DirectUdpOutcome {
        if pkt.len() < PROBE_MIN_LEN {
            return DirectUdpOutcome::Ignored;
        }
        match pkt[0] {
            PONG_TAG => {
                // 1. Check if this is an address-query Pong from our node
                if let (Some(rtag), Some(rkey)) = (self.reflex_tag, self.reflex_key) {
                    if let Some((nonce, observed)) = decode_pong(pkt, &rtag, &rkey, 1) {
                        let now_inst = Instant::now();
                        self.reflex_pending.retain(|(_, t)| {
                            now_inst.duration_since(*t) < Duration::from_secs(NONCE_EXPIRY_SECS)
                        });
                        if self.reflex_pending.iter().any(|(n, _)| *n == nonce) {
                            self.reflex_last_ok = Some(now_inst);
                            self.reflex_fast_missed = 0;
                            self.recent_active_loss_at = None;
                            self.rebind_backoff_secs = REBIND_BACKOFF_INIT_SECS;
                            let changed = self.reflex_addr.as_ref() != Some(&observed);
                            self.reflex_addr = Some(observed.clone());
                            if changed {
                                self.mark_all_peers_need_punch();
                                return DirectUdpOutcome::ReflexUpdated(observed);
                            }
                            return DirectUdpOutcome::Ignored;
                        }
                    }
                }

                // 2. Otherwise check peer-to-peer hole-punch Pong (must be 1312 B padded!)
                if pkt.len() != PROBE_PADDED_LEN {
                    return DirectUdpOutcome::Ignored;
                }
                let tag: [u8; 8] = pkt[1..9].try_into().unwrap();
                let Some(&peer_id) = self.tag_to_peer.get(&tag) else {
                    return DirectUdpOutcome::Ignored;
                };
                let Some(p) = self.peers.get_mut(&peer_id) else {
                    return DirectUdpOutcome::Ignored;
                };
                let Some(key) = p.punch_key else {
                    return DirectUdpOutcome::Ignored;
                };
                let recv_dir = if self.self_id < peer_id { 1 } else { 0 };
                let Some((nonce, observed)) = decode_pong(pkt, &tag, &key, recv_dir) else {
                    return DirectUdpOutcome::Ignored;
                };
                // Must match an outstanding Probe nonce we sent
                let now_inst = Instant::now();
                p.pending_nonces
                    .retain(|(_, _, t)| now_inst.duration_since(*t) < Duration::from_secs(NONCE_EXPIRY_SECS));
                let Some(&(_, _, sent_at)) = p.pending_nonces.iter().find(|(n, _, _)| *n == nonce)
                else {
                    return DirectUdpOutcome::Ignored;
                };
                let sample_rtt = now_inst.duration_since(sent_at).as_millis() as u64;
                p.rtt_ms = if p.rtt_ms == 0 {
                    sample_rtt
                } else {
                    (p.rtt_ms * 3 + sample_rtt) / 4
                };
                if p.direct_endpoint == Some(src) {
                    p.last_direct_rx = Some(now_inst);
                    p.missed_active_probes = 0;
                    p.reprobe_all_now = false;
                    if p.seen_as.as_ref() != Some(&observed) {
                        p.seen_as = Some(observed);
                        self.tell_other_addresses();
                    }
                    return DirectUdpOutcome::DirectConfirmed {
                        peer_id,
                        endpoint: src,
                        is_new: false,
                    };
                }
                // If the current direct path is still actively receiving, stay on it instead of flapping.
                if p.direct_endpoint.is_some()
                    && !p.reprobe_all_now
                    && !p.current_path_is_quiet(now_inst)
                {
                    return DirectUdpOutcome::Ignored;
                }
                // After a path loss, require DIRECT_RECONFIRM_STREAK consecutive good Pongs
                // from the same candidate before returning to direct (prevents flapping).
                if p.was_lost && p.direct_endpoint.is_none() {
                    let count = p.candidate_streak.entry(src).or_insert(0);
                    *count = count.saturating_add(1);
                    if *count < DIRECT_RECONFIRM_STREAK {
                        return DirectUdpOutcome::Ignored;
                    }
                }
                let is_new = p.direct_endpoint != Some(src);
                p.direct_endpoint = Some(src);
                p.last_direct_rx = Some(now_inst);
                p.missed_active_probes = 0;
                p.was_lost = false;
                p.reprobe_all_now = false;
                p.candidate_streak.clear();
                p.probe_started_at = None;
                p.opener_due = false;
                p.rounds = 0;
                p.seen_as = Some(observed);
                self.tell_other_addresses();
                self.recent_active_loss_at = None;
                self.rebind_backoff_secs = REBIND_BACKOFF_INIT_SECS;
                DirectUdpOutcome::DirectConfirmed {
                    peer_id,
                    endpoint: src,
                    is_new,
                }
            }
            PROBE_TAG => {
                // Peer-to-peer hole-punch Probe must be 1312 B zero-padded (section 4.1)
                if pkt.len() != PROBE_PADDED_LEN {
                    return DirectUdpOutcome::Ignored;
                }
                let tag: [u8; 8] = pkt[1..9].try_into().unwrap();
                let Some(&peer_id) = self.tag_to_peer.get(&tag) else {
                    return DirectUdpOutcome::Ignored;
                };
                let Some(p) = self.peers.get_mut(&peer_id) else {
                    return DirectUdpOutcome::Ignored;
                };
                let Some(key) = p.punch_key else {
                    return DirectUdpOutcome::Ignored;
                };
                let send_dir = if self.self_id < peer_id { 0 } else { 1 };
                let recv_dir = 1 - send_dir;
                let Some(nonce) = decode_probe(pkt, &tag, &key, recv_dir) else {
                    return DirectUdpOutcome::Ignored;
                };
                let Some(observed) = ip_port_from_socket_addr(src) else {
                    return DirectUdpOutcome::Ignored;
                };
                let mut replies = Vec::new();
                // Always answer valid Probe with a 1312-byte padded Pong
                let pong = encode_pong(&tag, &nonce, &observed, true, &key, send_dir);
                replies.push((src, pong));

                // Remember observed peer NAT address (replacing oldest when full) and,
                // if our current path has been quiet for >= 150 ms, probe `src` immediately.
                let now_inst = Instant::now();
                p.record_extra_candidate(src);
                if let Some(probe) = p.maybe_probe_moved_addr(self.self_id, peer_id, src, now_inst) {
                    replies.push(probe);
                }
                DirectUdpOutcome::SendPackets(replies)
            }
            _ => DirectUdpOutcome::Ignored,
        }
    }

    /// The probes to send now with `OPENER_TTL`.
    pub fn take_openers(&mut self) -> Vec<(SocketAddr, Vec<u8>)> {
        let now_inst = Instant::now();
        let mut out = Vec::new();
        for p in self.peers.values_mut().filter(|p| p.opener_due && p.punch_key.is_some()) {
            p.opener_due = false;
            if p.direct_endpoint.is_none() {
                out.extend(p.probe_all(self.self_id, now_inst));
            }
        }
        out
    }

    /// Periodic tick: emit 1312 B hole-punch `Probe`s, fast node address queries when
    /// an active path goes silent, and expire dead direct paths (falling back to relay).
    /// Returns `(udp_packets_to_send, peer_ids_that_lost_direct)`.
    pub fn poll_probes(&mut self) -> (Vec<(SocketAddr, Vec<u8>)>, Vec<u32>) {
        let mut to_send = Vec::new();
        let mut lost = Vec::new();
        let now_inst = Instant::now();
        let mut any_active_silent = false;
        let mut any_active_expired = false;
        let mut fast_reflex_interval_ms = DIRECT_FAST_PROBE_MS;

        for (&peer_id, p) in &mut self.peers {
            p.pending_nonces
                .retain(|(_, _, t)| now_inst.duration_since(*t) < Duration::from_secs(NONCE_EXPIRY_SECS));

            if !p.in_use() {
                // The peer may still use the path, and then keeps it.
                let silent = p.last_direct_rx.is_none_or(|t| now_inst.duration_since(t) >= Duration::from_secs(DIRECT_TIMEOUT_SECS));
                if p.direct_endpoint.is_some() && silent {
                    p.drop_path();
                }
                // Nor do we start rounds, but we take part in those of the peer.
                if p.direct_endpoint.is_some() || !p.in_round(now_inst) {
                    continue;
                }
            }

            // 1. Currently on a direct path:
            //    - Active traffic silent for >= max(300 ms, 3*RTT) -> fast-probe every max(150 ms, RTT);
            //      after 4 missed probes, fall back to relay and probe all candidates.
            //    - Idle path -> gentle 3 s keepalive, 12 s timeout.
            if let Some(ep) = p.direct_endpoint {
                let rx_age = p
                    .last_direct_rx
                    .map(|t| now_inst.duration_since(t))
                    .unwrap_or_default();
                let silent_thresh_ms = DIRECT_ACTIVE_SILENT_MS.max(p.rtt_ms.saturating_mul(3));
                let fast_probe_ms = DIRECT_FAST_PROBE_MS.max(p.rtt_ms);
                let tx_win_ms = DIRECT_ACTIVE_TX_WINDOW_MS.max(silent_thresh_ms + 1000);
                let active_silent = p
                    .last_direct_tx
                    .is_some_and(|tx| now_inst.duration_since(tx) <= Duration::from_millis(tx_win_ms))
                    && rx_age >= Duration::from_millis(silent_thresh_ms);

                let idle_timeout_secs = DIRECT_TIMEOUT_SECS.max((p.rtt_ms * 3 / 1000) + 6);
                let idle_expired = rx_age >= Duration::from_secs(idle_timeout_secs);
                let last_probe_aged = p
                    .last_probe_sent
                    .is_some_and(|t| now_inst.duration_since(t) >= Duration::from_millis(fast_probe_ms));
                let active_expired = active_silent
                    && p.missed_active_probes >= DIRECT_FAST_MISSED_MAX
                    && last_probe_aged;

                if idle_expired || active_expired {
                    if active_expired {
                        any_active_expired = true;
                        fast_reflex_interval_ms = fast_reflex_interval_ms.max(fast_probe_ms);
                    }
                    p.direct_endpoint = None;
                    p.last_direct_rx = None;
                    p.missed_active_probes = 0;
                    p.was_lost = true;
                    p.reprobe_all_now = false;
                    p.candidate_streak.clear();
                    p.last_probe_sent = None;
                    p.probe_started_at = None;
                    lost.push(peer_id);
                    // Fall through immediately to section 2 so all candidates are probed on this tick!
                } else {
                    if active_silent {
                        any_active_silent = true;
                        fast_reflex_interval_ms = fast_reflex_interval_ms.max(fast_probe_ms);
                    }
                    if let (Some(tag), Some(key)) = (p.punch_tag, p.punch_key) {
                        let send_dir = if self.self_id < peer_id { 0 } else { 1 };
                        if p.reprobe_all_now {
                            p.reprobe_all_now = false;
                            p.last_probe_sent = Some(now_inst);
                            let mut seen = Vec::new();
                            for &cand in std::iter::once(&ep)
                                .chain(p.remote_candidates.iter())
                                .chain(p.extra_candidates.iter())
                            {
                                if seen.contains(&cand) {
                                    continue;
                                }
                                seen.push(cand);
                                let mut nonce = [0u8; 12];
                                rand::fill(&mut nonce);
                                if p.pending_nonces.len() >= MAX_PENDING_NONCES {
                                    p.pending_nonces.pop_front();
                                }
                                p.pending_nonces.push_back((nonce, cand, now_inst));
                                to_send.push((cand, encode_probe(&tag, &nonce, true, &key, send_dir)));
                            }
                            continue;
                        }
                        let ka_interval = if active_silent {
                            Duration::from_millis(fast_probe_ms)
                        } else {
                            Duration::from_secs(DIRECT_KEEPALIVE_SECS)
                        };
                        let need_ka = p
                            .last_probe_sent
                            .is_none_or(|t| now_inst.duration_since(t) >= ka_interval);
                        if need_ka {
                            let mut nonce = [0u8; 12];
                            rand::fill(&mut nonce);
                            if p.pending_nonces.len() >= MAX_PENDING_NONCES {
                                p.pending_nonces.pop_front();
                            }
                            p.pending_nonces.push_back((nonce, ep, now_inst));
                            p.last_probe_sent = Some(now_inst);
                            if active_silent {
                                p.missed_active_probes = p.missed_active_probes.saturating_add(1);
                            }
                            to_send.push((ep, encode_probe(&tag, &nonce, true, &key, send_dir)));
                        }
                    }
                    continue;
                }
            }

            // 2. Not yet direct: padded 1312 B probes in rounds, once we have punch keys and candidates
            if p.punch_key.is_none() || (p.remote_candidates.is_empty() && p.extra_candidates.is_empty()) {
                continue;
            }
            let started = *p.probe_started_at.get_or_insert(now_inst);
            if !p.in_round(now_inst) {
                if now_inst >= started + p.next_round_after() {
                    p.rounds = p.rounds.saturating_add(1);
                    p.start_round(now_inst, true);
                    p.punch_sent = false; // tells the other side
                }
                continue;
            }
            let due = now_inst >= started
                && p.last_probe_sent.is_none_or(|t| {
                    now_inst.duration_since(t) >= Duration::from_millis(PROBE_INTERVAL_MS)
                });
            if due {
                p.last_probe_sent = Some(now_inst);
                to_send.extend(p.probe_all(self.self_id, now_inst));
            }
        }

        // Track recent active direct loss so port rebind can still fire if the 4th reflex
        // probe finishes right after the peer path expired.
        if any_active_expired {
            self.recent_active_loss_at = Some(now_inst);
        }
        if self.any_direct()
            || self.recent_active_loss_at.is_some_and(|t| {
                now_inst.duration_since(t) > Duration::from_secs(ACTIVE_LOSS_REBIND_WINDOW_SECS)
            })
        {
            self.recent_active_loss_at = None;
        }

        // Fast node address query while an active path is silent (or just expired with no direct paths).
        let fast_reflex_active = any_active_silent || self.recent_active_loss_at.is_some();
        if self.reflex_node_udp.is_some() {
            if fast_reflex_active {
                let reflex_aged = self.reflex_last_sent.is_none_or(|t| {
                    now_inst.duration_since(t) >= Duration::from_millis(fast_reflex_interval_ms)
                });
                if self.recent_active_loss_at.is_some()
                    && !self.any_direct()
                    && self.reflex_fast_missed >= DIRECT_FAST_MISSED_MAX
                    && reflex_aged
                {
                    let backoff_ok = self.last_rebind_at.is_none_or(|t| {
                        now_inst.duration_since(t) >= Duration::from_secs(self.rebind_backoff_secs)
                    });
                    if backoff_ok {
                        self.rebind_due = true;
                        self.last_rebind_at = Some(now_inst);
                        self.rebind_backoff_secs =
                            (self.rebind_backoff_secs * 2).min(REBIND_BACKOFF_MAX_SECS);
                        self.reflex_fast_missed = 0;
                        self.recent_active_loss_at = None;
                    }
                } else if reflex_aged {
                    if let Some(pkt) = self.emit_reflex_probe(now_inst) {
                        self.reflex_fast_missed = self.reflex_fast_missed.saturating_add(1);
                        to_send.push(pkt);
                    }
                }
            } else {
                self.reflex_fast_missed = 0;
            }
        }

        (to_send, lost)
    }
}

/// Handle a 37-byte address-query `Probe` arriving on a node's control UDP port (section 4.1).
pub fn handle_node_reflex_probe(
    pkt: &[u8],
    src: SocketAddr,
    reflex_table: &BTreeMap<[u8; 8], [u8; 32]>,
) -> Option<Vec<u8>> {
    if pkt.len() != PROBE_MIN_LEN || pkt[0] != PROBE_TAG {
        return None;
    }
    let tag: [u8; 8] = pkt[1..9].try_into().ok()?;
    let key = reflex_table.get(&tag)?;
    let nonce = decode_probe(pkt, &tag, key, 0)?;
    let observed = ip_port_from_socket_addr(src)?;
    Some(encode_pong(&tag, &nonce, &observed, false, key, 1))
}

pub fn is_probe_or_pong(pkt: &[u8]) -> bool {
    matches!(pkt.first().copied(), Some(PROBE_TAG | PONG_TAG))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_direct_mgr_with_peer(
        old_ep: SocketAddr,
        last_rx_ago_ms: u64,
    ) -> (DirectManager, [u8; 8], [u8; 32]) {
        let sk = SigningKey::from_seed(b"direct-test-key");
        let net = [0x11u8; 48];
        let mut mgr = DirectManager::new(net, 1, sk);
        let mut p = PeerDirectState::new(2);
        let remote_tok = [0x22u8; 16];
        let (tag, key) = derive_punch_key(&net, &p.local_token, &remote_tok);
        p.remote_token = Some(remote_tok);
        p.remote_candidates = vec![old_ep];
        p.punch_tag = Some(tag);
        p.punch_key = Some(key);
        p.direct_endpoint = Some(old_ep);
        p.last_direct_rx = Some(Instant::now() - Duration::from_millis(last_rx_ago_ms));
        mgr.peers.insert(2, p);
        mgr.tag_to_peer.insert(tag, 2);
        (mgr, tag, key)
    }

    #[test]
    fn test_dead_path_reflex_and_rebind_backoff() {
        let old_ep: SocketAddr = "198.51.100.10:4000".parse().unwrap();
        let node_udp: SocketAddr = "198.51.100.1:7777".parse().unwrap();
        let (mut mgr, _, _) = test_direct_mgr_with_peer(old_ep, 400);
        let rtag = [0xAAu8; 8];
        let rkey = [0xBBu8; 32];
        mgr.set_reflex_session(node_udp, rtag, rkey);
        mgr.peers.get_mut(&2).unwrap().last_direct_tx = Some(Instant::now());

        // 1. Silent for 400ms (> 300ms): first poll emits peer probe + node reflex probe
        let (pkts, lost) = mgr.poll_probes();
        assert!(lost.is_empty());
        assert_eq!(pkts.len(), 2);
        assert_eq!(pkts[0].0, old_ep);
        assert_eq!(pkts[0].1.len(), PROBE_PADDED_LEN);
        assert_eq!(pkts[1].0, node_udp);
        assert_eq!(pkts[1].1.len(), PROBE_MIN_LEN);
        assert!(!mgr.take_rebind_due());

        // 2. If node answers with the same address -> reflex_fast_missed resets; peer loss does NOT rebind
        let mut rtable = BTreeMap::new();
        rtable.insert(rtag, rkey);
        let same_client: SocketAddr = "203.0.113.5:30000".parse().unwrap();
        let pong = handle_node_reflex_probe(&pkts[1].1, same_client, &rtable).unwrap();
        assert!(matches!(
            mgr.handle_udp_probe_or_pong(&pong, node_udp),
            DirectUdpOutcome::ReflexUpdated(_)
        ));
        assert_eq!(mgr.reflex_fast_missed, 0);

        // 3. Now simulate 4 unanswered probes on BOTH peer and node -> peer expires AND rebind fires
        let ago = Instant::now() - Duration::from_millis(200);
        let p = mgr.peers.get_mut(&2).unwrap();
        p.missed_active_probes = DIRECT_FAST_MISSED_MAX;
        p.last_probe_sent = Some(ago);
        mgr.reflex_fast_missed = DIRECT_FAST_MISSED_MAX;
        mgr.reflex_last_sent = Some(ago);

        let (_, lost2) = mgr.poll_probes();
        assert_eq!(lost2, vec![2]);
        assert!(mgr.take_rebind_due());
        // Backoff doubled from 2s to 4s
        assert_eq!(mgr.rebind_backoff_secs, 4);

        // Immediate repeat loss within 4s backoff must NOT rebind again
        let p2 = mgr.peers.get_mut(&2).unwrap();
        p2.direct_endpoint = Some(old_ep);
        p2.last_direct_rx = Some(Instant::now() - Duration::from_millis(400));
        p2.last_direct_tx = Some(Instant::now());
        p2.missed_active_probes = DIRECT_FAST_MISSED_MAX;
        p2.last_probe_sent = Some(ago);
        mgr.reflex_fast_missed = DIRECT_FAST_MISSED_MAX;
        mgr.reflex_last_sent = Some(ago);
        let (_, lost3) = mgr.poll_probes();
        assert_eq!(lost3, vec![2]);
        assert!(!mgr.take_rebind_due());

        // Successful reflex Pong resets backoff back to 2s
        let (_, rprobe) = mgr.emit_reflex_probe(Instant::now()).unwrap();
        let rpong = handle_node_reflex_probe(&rprobe, same_client, &rtable).unwrap();
        let _ = mgr.handle_udp_probe_or_pong(&rpong, node_udp);
        assert_eq!(mgr.rebind_backoff_secs, REBIND_BACKOFF_INIT_SECS);
    }

    #[test]
    fn test_punch_resent_after_control_session_reconnect() {
        let old_ep: SocketAddr = "198.51.100.10:4000".parse().unwrap();
        let node_udp: SocketAddr = "198.51.100.1:7777".parse().unwrap();
        let (mut mgr, _, _) = test_direct_mgr_with_peer(old_ep, 20);
        assert!(mgr.set_reflex_session(node_udp, [0x11; 8], [0x22; 32]));
        assert_eq!(mgr.peers_needing_punch(), vec![2]);

        let via = Via {
            node: 1,
            blind: None,
        };
        let cands = vec![IpPort::Ipv4 {
            ip: [203, 0, 113, 5],
            port: 40001,
        }];
        let p1 = mgr.build_punch(2, via.clone(), cands.clone(), 1_700_000_000).unwrap();
        assert!(mgr.peers_needing_punch().is_empty());

        // Control session drops and reconnects with a new TLS exporter tag
        mgr.clear_reflex_session();
        assert!(mgr.set_reflex_session(node_udp, [0x33; 8], [0x44; 32]));
        assert_eq!(mgr.peers_needing_punch(), vec![2]);

        let p2 = mgr.build_punch(2, via, cands, 1_700_000_000).unwrap();
        assert!(p2.time > p1.time);
        assert!(mgr.peers_needing_punch().is_empty());
    }

    #[test]
    fn test_own_probe_in_tunnel() {
        let (mgr, tag, key) = test_direct_mgr_with_peer("198.51.100.10:4000".parse().unwrap(), 20);
        let wrapped = |inner: Vec<u8>, headers| [vec![PROBE_TAG; headers], inner].concat();
        let probe = |tag| encode_probe(tag, &[7; 12], true, &key, 0);
        // GRETAP over IPv4, VXLAN over IPv6
        for headers in [66, 98] {
            assert!(mgr.is_probe_in_tunnel(&wrapped(probe(&tag), headers)[..1276]));
            assert!(!mgr.is_probe_in_tunnel(&wrapped(probe(&[9; 8]), headers)), "of another pair");
        }
        assert!(!mgr.is_probe_in_tunnel(&[PROBE_TAG]));
    }

    #[test]
    fn test_extra_candidates_evict_oldest() {
        let mut p = PeerDirectState::new(2);
        let rem: SocketAddr = "198.51.100.1:5000".parse().unwrap();
        p.remote_candidates.push(rem);

        let a1: SocketAddr = "203.0.113.1:5001".parse().unwrap();
        let a2: SocketAddr = "203.0.113.2:5002".parse().unwrap();
        let a3: SocketAddr = "203.0.113.3:5003".parse().unwrap();
        let a4: SocketAddr = "203.0.113.4:5004".parse().unwrap();
        let a5: SocketAddr = "203.0.113.5:5005".parse().unwrap();
        let a6: SocketAddr = "203.0.113.6:5006".parse().unwrap();

        p.record_extra_candidate(rem);
        assert!(p.extra_candidates.is_empty());

        for a in [a1, a2, a3, a4] {
            p.record_extra_candidate(a);
        }
        assert_eq!(p.extra_candidates, vec![a1, a2, a3, a4]);

        // 5th address evicts oldest (a1)
        p.record_extra_candidate(a5);
        assert_eq!(p.extra_candidates, vec![a2, a3, a4, a5]);

        // Re-seeing a2 refreshes its recency, so a6 evicts a3 next
        p.record_extra_candidate(a2);
        p.record_extra_candidate(a6);
        assert_eq!(p.extra_candidates, vec![a4, a5, a2, a6]);
    }

    #[test]
    fn test_follow_moved_peer_on_wg_rx_requires_quiet_and_pong() {
        let old_ep: SocketAddr = "198.51.100.10:4000".parse().unwrap();
        let new_ep: SocketAddr = "203.0.113.20:4001".parse().unwrap();

        // Active current path (< 150 ms) -> do not probe or switch
        let (mut mgr_active, _, _) = test_direct_mgr_with_peer(old_ep, 20);
        assert!(mgr_active.record_direct_wg_rx(2, new_ep).is_none());
        assert_eq!(mgr_active.direct_endpoint(2), Some(old_ep));
        assert_eq!(mgr_active.peers[&2].extra_candidates, vec![new_ep]);

        // Quiet current path (>= 150 ms) -> immediate probe, switch only after valid Pong
        let (mut mgr, tag, key) = test_direct_mgr_with_peer(old_ep, 200);
        let (dst, probe_pkt) = mgr
            .record_direct_wg_rx(2, new_ep)
            .expect("expected immediate probe");
        assert_eq!(dst, new_ep);
        assert_eq!(probe_pkt.len(), PROBE_PADDED_LEN);
        assert_eq!(probe_pkt[0], PROBE_TAG);
        // Must not switch before Pong arrives
        assert_eq!(mgr.direct_endpoint(2), Some(old_ep));
        // Second WG packet right away is rate-limited
        assert!(mgr.record_direct_wg_rx(2, new_ep).is_none());

        // Peer replies with a valid padded Pong (peer_id=2 > self_id=1 -> dir 1)
        let nonce = decode_probe(&probe_pkt, &tag, &key, 0).expect("valid probe");
        let obs = ip_port_from_socket_addr(old_ep).unwrap();
        let pong = encode_pong(&tag, &nonce, &obs, true, &key, 1);
        let outcome = mgr.handle_udp_probe_or_pong(&pong, new_ep);
        assert_eq!(
            outcome,
            DirectUdpOutcome::DirectConfirmed {
                peer_id: 2,
                endpoint: new_ep,
                is_new: true,
            }
        );
        assert_eq!(mgr.direct_endpoint(2), Some(new_ep));
    }

    #[test]
    fn test_follow_moved_peer_on_incoming_probe() {
        let old_ep: SocketAddr = "198.51.100.10:4000".parse().unwrap();
        let new_ep: SocketAddr = "203.0.113.20:4002".parse().unwrap();
        let peer_nonce = [0x77u8; 12];

        // Active path -> Pong only (no immediate probe)
        let (mut mgr_active, tag, key) = test_direct_mgr_with_peer(old_ep, 20);
        let incoming = encode_probe(&tag, &peer_nonce, true, &key, 1);
        match mgr_active.handle_udp_probe_or_pong(&incoming, new_ep) {
            DirectUdpOutcome::SendPackets(pkts) => {
                assert_eq!(pkts.len(), 1);
                assert_eq!(pkts[0].0, new_ep);
                assert_eq!(pkts[0].1[0], PONG_TAG);
            }
            other => panic!("unexpected outcome: {other:?}"),
        }

        // Quiet path -> Pong + immediate Probe to new_ep
        let (mut mgr_quiet, tag2, key2) = test_direct_mgr_with_peer(old_ep, 200);
        let incoming2 = encode_probe(&tag2, &peer_nonce, true, &key2, 1);
        match mgr_quiet.handle_udp_probe_or_pong(&incoming2, new_ep) {
            DirectUdpOutcome::SendPackets(pkts) => {
                assert_eq!(pkts.len(), 2);
                assert_eq!(pkts[0].1[0], PONG_TAG);
                assert_eq!(pkts[1].0, new_ep);
                assert_eq!(pkts[1].1[0], PROBE_TAG);
                assert_eq!(pkts[1].1.len(), PROBE_PADDED_LEN);
            }
            other => panic!("unexpected outcome: {other:?}"),
        }
        assert_eq!(mgr_quiet.direct_endpoint(2), Some(old_ep));
    }
}
