use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use gotatun_crypto::x25519;
use gotatun_noise::handshake::parse_handshake_anon;
use gotatun_noise::index_table::IndexTable;
use gotatun_noise::rate_limiter::RateLimiter;
use gotatun_noise::{PresharedKey, Tunn, TunnResult};
use gotatun_packet::{Packet, WgKind};
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device as PhyDevice, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, Socket as TcpSocket};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv6Address, Ipv6Cidr};

use crate::crypto::Hash;
use crate::limits::WG_MAX_INDEXES_PER_PEER;

pub const WG_DATA_MTU: u16 = 1280;
/// 40 B IPv6 + 20 B TCP + 1140 B MSS = 1200 B inner MTU -> <= 1260 B outer WG UDP packet (fits 1280 MTU).
pub const CONTROL_INNER_MTU: usize = 1200;
pub const CONTROL_TCP_PORT: u16 = 1;

/// Compute a device's control-tunnel IPv6 address: `fd00:0:0:1::number` (section 4).
pub fn control_device_ip(device_number: u32) -> Ipv6Addr {
    let mut b = [0u8; 16];
    b[0] = 0xfd;
    b[7] = 0x01;
    b[12..16].copy_from_slice(&device_number.to_be_bytes());
    Ipv6Addr::from(b)
}

/// Compute a joiner's control-tunnel IPv6 address: `fd00:0:0:2:` + first 8 bytes of Grant's id (section 4).
pub fn control_joiner_ip(grant_id: &Hash) -> Ipv6Addr {
    let mut b = [0u8; 16];
    b[0] = 0xfd;
    b[7] = 0x02;
    b[8..16].copy_from_slice(&grant_id[..8]);
    Ipv6Addr::from(b)
}

/// Any-node control-tunnel IPv6 address answered by every node: `fd00:0:0:3::` (section 4).
pub fn control_any_node_ip() -> Ipv6Addr {
    let mut b = [0u8; 16];
    b[0] = 0xfd;
    b[7] = 0x03;
    Ipv6Addr::from(b)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WgEvent {
    /// Decrypted inner IP packet from `peer_pub`.
    Decrypted {
        peer_pub: [u8; 32],
        ip_packet: Vec<u8>,
    },
    /// WireGuard UDP packet to transmit to `peer_pub`.
    Transmit {
        peer_pub: [u8; 32],
        wg_packet: Vec<u8>,
    },
    /// Unauthenticated rate-limiter cookie reply to send back to `src` WITHOUT updating peer endpoints.
    CookieReply {
        wg_packet: Vec<u8>,
    },
}

/// WireGuard repeats an unanswered handshake every 5 s, so this is after about 10 s.
const WG_STALLED_AFTER: u32 = 3;

/// Multi-peer userspace WireGuard engine built on `gotatun-noise` (Noise IKpsk2, `aws-lc-rs`).
pub struct WgEngine {
    static_private: x25519::StaticSecret,
    static_public: x25519::PublicKey,
    index_table: IndexTable,
    rate_limiter: Arc<RateLimiter>,
    peers: BTreeMap<[u8; 32], Tunn>,
    /// Maps our local 32-bit WireGuard receiver index to the owning peer public key.
    idx_to_peer: HashMap<u32, [u8; 32]>,
    /// Bounded FIFO of local receiver indexes per peer so `idx_to_peer` never grows without bound.
    peer_indexes: BTreeMap<[u8; 32], VecDeque<u32>>,
    /// Handshakes started with each peer since the last sign of a session that works in both directions.
    unanswered: BTreeMap<[u8; 32], u32>,
    /// Peers that we exchanged packets with since the last `take_used`.
    used: BTreeSet<[u8; 32]>,
    mtu: u16,
}

impl WgEngine {
    pub fn new(private_key: [u8; 32], mtu: u16) -> Self {
        let static_private = x25519::StaticSecret::from(private_key);
        let static_public = x25519::PublicKey::from(&static_private);
        let rate_limiter = Arc::new(RateLimiter::new(&static_public, 1000));
        Self {
            static_private,
            static_public,
            index_table: IndexTable::from_os_rng(),
            rate_limiter,
            peers: BTreeMap::new(),
            idx_to_peer: HashMap::new(),
            peer_indexes: BTreeMap::new(),
            unanswered: BTreeMap::new(),
            used: BTreeSet::new(),
            mtu,
        }
    }

    pub fn public_key(&self) -> [u8; 32] {
        *self.static_public.as_bytes()
    }

    pub fn add_peer(
        &mut self,
        peer_pub: [u8; 32],
        psk: Option<[u8; 32]>,
        keepalive_secs: Option<u16>,
    ) {
        let tunn = Tunn::new(
            self.static_private.clone(),
            x25519::PublicKey::from(peer_pub),
            psk.map(PresharedKey::from),
            keepalive_secs,
            self.index_table.clone(),
            self.rate_limiter.clone(),
        );
        self.peers.insert(peer_pub, tunn);
        self.unanswered.remove(&peer_pub);
    }

    pub fn remove_peer(&mut self, peer_pub: &[u8; 32]) {
        self.peers.remove(peer_pub);
        self.unanswered.remove(peer_pub);
        if let Some(idxs) = self.peer_indexes.remove(peer_pub) {
            for idx in idxs {
                if self.idx_to_peer.get(&idx) == Some(peer_pub) {
                    self.idx_to_peer.remove(&idx);
                }
            }
        }
        self.idx_to_peer.retain(|_, pk| pk != peer_pub);
    }

    pub fn index_count(&self) -> usize {
        self.idx_to_peer.len()
    }

    pub fn has_peer(&self, peer_pub: &[u8; 32]) -> bool {
        self.peers.contains_key(peer_pub)
    }

    pub fn peer_keys(&self) -> Vec<[u8; 32]> {
        self.peers.keys().copied().collect()
    }

    /// Update a peer's PSK in place without disturbing any active transport session (section 5 step 7).
    pub fn set_preshared_key(&mut self, peer_pub: &[u8; 32], psk: Option<[u8; 32]>) -> bool {
        let Some(tunn) = self.peers.get_mut(peer_pub) else {
            return false;
        };
        tunn.set_preshared_key(psk.map(PresharedKey::from));
        true
    }

    /// Force an immediate handshake initiation (used on bringup/reboot/stalled handshake, NOT scheduled rotation).
    pub fn initiate_handshake(&mut self, peer_pub: &[u8; 32]) -> Option<Vec<u8>> {
        let tunn = self.peers.get_mut(peer_pub)?;
        let init = tunn.format_handshake_initiation(true)?;
        let wg = WgKind::HandshakeInit(init);
        self.record_outbound_idx(peer_pub, &wg);
        Some(Packet::from(wg).to_vec())
    }

    /// The peers with which `WG_STALLED_AFTER` handshakes in a row led to nothing. Each is named once, and
    /// again after as many more.
    pub fn take_stalled(&mut self) -> Vec<[u8; 32]> {
        let stalled: Vec<_> =
            self.unanswered.iter().filter(|(_, n)| **n >= WG_STALLED_AFTER).map(|(p, _)| *p).collect();
        for peer in &stalled {
            self.unanswered.remove(peer);
        }
        stalled
    }

    /// Encapsulate an outbound inner IP packet destined for `peer_pub`.
    pub fn encapsulate(&mut self, peer_pub: &[u8; 32], ip_packet: &[u8]) -> Option<Vec<u8>> {
        let tunn = self.peers.get_mut(peer_pub)?;
        let pkt = Packet::from_bytes(ip_packet.into());
        let mtu = self.mtu;
        self.used.insert(*peer_pub);
        let wg = tunn.handle_outgoing_packet(pkt, || mtu)?;
        self.record_outbound_idx(peer_pub, &wg);
        Some(Packet::from(wg).to_vec())
    }

    /// The peers with which we exchanged packets of the network since the last call.
    pub fn take_used(&mut self) -> BTreeSet<[u8; 32]> {
        std::mem::take(&mut self.used)
    }

    /// Process an incoming WireGuard datagram without a direct UDP source address (e.g. relayed).
    /// Still verifies handshake MAC1 before running Noise ECDH.
    pub fn decapsulate(&mut self, raw_wg: &[u8]) -> Vec<WgEvent> {
        let unspecified = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0);
        self.decapsulate_from(unspecified, raw_wg)
    }

    /// Process an incoming WireGuard UDP datagram from `src`: verifies handshake MAC1 and
    /// applies WireGuard's cookie rate limiter before any asymmetric handshake work.
    pub fn decapsulate_from(&mut self, src: SocketAddr, raw_wg: &[u8]) -> Vec<WgEvent> {
        let mut events = Vec::new();
        let pkt = Packet::from_bytes(raw_wg.into());
        let wg = match self.rate_limiter.verify_packet(src, pkt) {
            Ok(wg) => wg,
            Err(TunnResult::WriteToNetwork(cookie_reply)) => {
                events.push(WgEvent::CookieReply {
                    wg_packet: Packet::from(cookie_reply).to_vec(),
                });
                return events;
            }
            Err(_) => return events,
        };

        let peer_pub = match &wg {
            WgKind::HandshakeInit(init) => {
                let Ok(half) = parse_handshake_anon(&self.static_private, &self.static_public, init)
                else {
                    return events;
                };
                if !self.peers.contains_key(&half.peer_static_public) {
                    return events; // Silent drop for unknown keys!
                }
                half.peer_static_public
            }
            WgKind::HandshakeResp(resp) => {
                let Some(&pk) = self.idx_to_peer.get(&resp.receiver_idx.get()) else {
                    return events;
                };
                pk
            }
            WgKind::CookieReply(cookie) => {
                let Some(&pk) = self.idx_to_peer.get(&cookie.receiver_idx.get()) else {
                    return events;
                };
                pk
            }
            WgKind::Data(data) => {
                let Some(&pk) = self.idx_to_peer.get(&data.header.receiver_idx.get()) else {
                    return events;
                };
                pk
            }
        };

        let Some(tunn) = self.peers.get_mut(&peer_pub) else {
            return events;
        };

        let res = tunn.handle_incoming_packet(wg);
        match res {
            TunnResult::WriteToNetwork(reply) => {
                // Our answer to an initiation does not confirm the new session: only the next packet does.
                let confirmed = matches!(reply, WgKind::Data(_));
                self.record_outbound_idx(&peer_pub, &reply);
                events.push(WgEvent::Transmit {
                    peer_pub,
                    wg_packet: Packet::from(reply).to_vec(),
                });
                if confirmed {
                    self.unanswered.remove(&peer_pub);
                    self.send_queued(peer_pub, &mut events);
                }
            }
            TunnResult::WriteToTunnel(inner) => {
                self.unanswered.remove(&peer_pub);
                if !inner.is_empty() {
                    let mut ip_packet = inner.to_vec();
                    // Trim WireGuard 16-byte padding to exact IPv4/IPv6 packet length.
                    if let Some(exact_len) = ip_packet_exact_len(&ip_packet) {
                        if exact_len <= ip_packet.len() {
                            ip_packet.truncate(exact_len);
                        }
                    }
                    self.used.insert(peer_pub);
                    events.push(WgEvent::Decrypted {
                        peer_pub,
                        ip_packet,
                    });
                }
                self.send_queued(peer_pub, &mut events);
            }
            TunnResult::Done | TunnResult::Err(_) => {}
        }

        events
    }

    /// Sends what waited for a session. Only to be called when there is a confirmed one: without it, this
    /// would start another handshake and give up the one in progress. If both sides did that at once, they
    /// could end up with sessions that the other does not have, and lose everything for 15 s.
    fn send_queued(&mut self, peer_pub: [u8; 32], events: &mut Vec<WgEvent>) {
        let mtu = self.mtu;
        let Some(tunn) = self.peers.get_mut(&peer_pub) else {
            return;
        };
        let queued: Vec<WgKind> = tunn.get_queued_packets(|| mtu).collect();
        for out in queued {
            self.record_outbound_idx(&peer_pub, &out);
            events.push(WgEvent::Transmit {
                peer_pub,
                wg_packet: Packet::from(out).to_vec(),
            });
        }
    }

    /// Tick timers on all peers (keepalives, handshake retries, rekeys).
    pub fn update_timers(&mut self) -> Vec<WgEvent> {
        let mut events = Vec::new();
        let keys: Vec<[u8; 32]> = self.peers.keys().copied().collect();
        for peer_pub in keys {
            let mut outbound = Vec::new();
            if let Some(tunn) = self.peers.get_mut(&peer_pub) {
                if let Ok(Some(wg)) = tunn.update_timers() {
                    outbound.push(wg);
                }
            }
            for wg in outbound {
                self.record_outbound_idx(&peer_pub, &wg);
                events.push(WgEvent::Transmit {
                    peer_pub,
                    wg_packet: Packet::from(wg).to_vec(),
                });
            }
        }
        events
    }

    fn insert_local_idx(&mut self, peer_pub: [u8; 32], idx: u32) {
        let queue = self.peer_indexes.entry(peer_pub).or_default();
        if let Some(pos) = queue.iter().position(|&x| x == idx) {
            queue.remove(pos);
        }
        queue.push_back(idx);
        self.idx_to_peer.insert(idx, peer_pub);
        while queue.len() > WG_MAX_INDEXES_PER_PEER {
            if let Some(old_idx) = queue.pop_front() {
                if self.idx_to_peer.get(&old_idx) == Some(&peer_pub) {
                    self.idx_to_peer.remove(&old_idx);
                }
            }
        }
    }

    fn record_outbound_idx(&mut self, peer_pub: &[u8; 32], wg: &WgKind) {
        match wg {
            WgKind::HandshakeInit(init) => {
                *self.unanswered.entry(*peer_pub).or_default() += 1;
                self.insert_local_idx(*peer_pub, init.sender_idx.get());
            }
            WgKind::HandshakeResp(resp) => {
                self.insert_local_idx(*peer_pub, resp.sender_idx.get());
            }
            _ => {}
        }
    }
}

fn ip_packet_exact_len(pkt: &[u8]) -> Option<usize> {
    match pkt.first()? >> 4 {
        4 if pkt.len() >= 20 => Some(u16::from_be_bytes([pkt[2], pkt[3]]) as usize),
        6 if pkt.len() >= 40 => Some(40 + u16::from_be_bytes([pkt[4], pkt[5]]) as usize),
        _ => None,
    }
}

// --- In-process IPv6 + TCP port 1 stack for the control tunnel (section 4) ---

struct MemIpDevice {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
    mtu: usize,
}

struct MemRxToken(Vec<u8>);
impl RxToken for MemRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct MemTxToken<'a>(&'a mut VecDeque<Vec<u8>>);
impl<'a> TxToken for MemTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        self.0.push_back(buf);
        r
    }
}

impl PhyDevice for MemIpDevice {
    type RxToken<'a> = MemRxToken;
    type TxToken<'a> = MemTxToken<'a>;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx.pop_front()?;
        Some((MemRxToken(pkt), MemTxToken(&mut self.tx)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(MemTxToken(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

/// In-process IPv6 + TCP:1 control tunnel stack (`smoltcp`), ending strictly inside the program
/// (no OS interface, MSS = 1140 inside 1200 B inner MTU, strict per-key source-IP enforcement).
pub struct ControlNet {
    dev: MemIpDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    /// Allowed peer WG public key -> exact allowed inner IPv6 address (section 4).
    allowed_peer_ips: BTreeMap<[u8; 32], Ipv6Addr>,
    ip_to_peer: BTreeMap<Ipv6Addr, [u8; 32]>,
    any_node_peer: Option<[u8; 32]>,
}

impl ControlNet {
    pub fn new(local_ips: &[Ipv6Addr]) -> Self {
        let mut dev = MemIpDevice {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
            mtu: CONTROL_INNER_MTU,
        };
        let mut cfg = IfaceConfig::new(HardwareAddress::Ip);
        cfg.random_seed = rand::random();
        let mut iface = Interface::new(cfg, &mut dev, SmolInstant::from_millis(0));
        iface.update_ip_addrs(|addrs| {
            for &ip in local_ips {
                let s = Ipv6Address::from(ip);
                addrs.push(IpCidr::Ipv6(Ipv6Cidr::new(s, 0))).ok();
            }
        });
        Self {
            dev,
            iface,
            sockets: SocketSet::new(vec![]),
            allowed_peer_ips: BTreeMap::new(),
            ip_to_peer: BTreeMap::new(),
            any_node_peer: None,
        }
    }

    pub fn allow_peer(&mut self, peer_pub: [u8; 32], ip: Ipv6Addr) {
        self.allowed_peer_ips.insert(peer_pub, ip);
        self.ip_to_peer.insert(ip, peer_pub);
    }

    pub fn set_any_node_peer(&mut self, peer_pub: [u8; 32]) {
        self.any_node_peer = Some(peer_pub);
    }

    pub fn remove_peer(&mut self, peer_pub: &[u8; 32]) {
        if let Some(ip) = self.allowed_peer_ips.remove(peer_pub) {
            self.ip_to_peer.remove(&ip);
        }
        if self.any_node_peer.as_ref() == Some(peer_pub) {
            self.any_node_peer = None;
        }
    }

    pub fn add_tcp_listener(&mut self, listen_ip: Ipv6Addr) -> SocketHandle {
        let rx_buf = tcp::SocketBuffer::new(vec![0u8; 32 * 1024]);
        let tx_buf = tcp::SocketBuffer::new(vec![0u8; 32 * 1024]);
        let mut sock = TcpSocket::new(rx_buf, tx_buf);
        sock.set_nagle_enabled(false);
        sock.set_ack_delay(None);
        sock.set_keep_alive(Some(smoltcp::time::Duration::from_secs(15)));
        sock.set_timeout(Some(smoltcp::time::Duration::from_secs(30)));
        sock.listen((IpAddress::Ipv6(Ipv6Address::from(listen_ip)), CONTROL_TCP_PORT))
            .expect("listen TCP port 1");
        self.sockets.add(sock)
    }

    pub fn remove_socket(&mut self, h: SocketHandle) {
        self.sockets.remove(h);
    }

    pub fn connect_tcp(&mut self, remote_ip: Ipv6Addr, local_port: u16) -> SocketHandle {
        let rx_buf = tcp::SocketBuffer::new(vec![0u8; 32 * 1024]);
        let tx_buf = tcp::SocketBuffer::new(vec![0u8; 32 * 1024]);
        let mut sock = TcpSocket::new(rx_buf, tx_buf);
        sock.set_nagle_enabled(false);
        sock.set_ack_delay(None);
        sock.set_keep_alive(Some(smoltcp::time::Duration::from_secs(15)));
        sock.set_timeout(Some(smoltcp::time::Duration::from_secs(30)));
        let cx = self.iface.context();
        sock.connect(
            cx,
            (IpAddress::Ipv6(Ipv6Address::from(remote_ip)), CONTROL_TCP_PORT),
            local_port,
        )
        .expect("connect TCP port 1");
        self.sockets.add(sock)
    }

    pub fn socket_mut(&mut self, h: SocketHandle) -> &mut TcpSocket<'static> {
        self.sockets.get_mut::<TcpSocket>(h)
    }

    /// Feed a decrypted inner IPv6 packet from `peer_pub`, enforcing section 4's
    /// "Each key may use only its own address" and TCP port 1 only.
    pub fn inject_from_peer(&mut self, peer_pub: &[u8; 32], ip_packet: Vec<u8>) -> bool {
        if ip_packet.len() < 40 || (ip_packet[0] >> 4) != 6 || ip_packet[6] != 6 {
            return false; // IPv6 TCP only
        }
        let src_b: [u8; 16] = ip_packet[8..24].try_into().unwrap();
        let src = Ipv6Addr::from(src_b);
        let expected_ok = self.allowed_peer_ips.get(peer_pub) == Some(&src)
            || (self.any_node_peer.as_ref() == Some(peer_pub) && src == control_any_node_ip());
        if !expected_ok {
            return false; // Spoofed inner source IP refused!
        }
        self.dev.rx.push_back(ip_packet);
        true
    }

    /// Milliseconds until the TCP state machine next needs `poll` (retransmit, keepalive, timeout);
    /// `None` if it only waits for packets.
    pub fn next_poll_ms(&mut self, now_ms: i64) -> Option<u64> {
        self.iface
            .poll_delay(SmolInstant::from_millis(now_ms), &self.sockets)
            .map(|d| d.total_millis())
    }

    /// Poll TCP/IP state machine and return outbound `(peer_pub, inner_ipv6_packet)` pairs.
    pub fn poll(&mut self, now_ms: i64) -> Vec<([u8; 32], Vec<u8>)> {
        self.iface
            .poll(SmolInstant::from_millis(now_ms), &mut self.dev, &mut self.sockets);
        let mut out = Vec::new();
        while let Some(pkt) = self.dev.tx.pop_front() {
            if pkt.len() >= 40 && (pkt[0] >> 4) == 6 {
                let dst_b: [u8; 16] = pkt[24..40].try_into().unwrap();
                let dst = Ipv6Addr::from(dst_b);
                if let Some(&peer_pub) = self.ip_to_peer.get(&dst) {
                    out.push((peer_pub, pkt));
                } else if dst == control_any_node_ip() {
                    if let Some(peer_pub) = self.any_node_peer {
                        out.push((peer_pub, pkt));
                    }
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Delivers packets until none is left; returns how many initiations there were and what each side got.
    fn deliver(engines: &mut [WgEngine; 2], mut wire: VecDeque<(usize, Vec<u8>)>) -> (usize, [usize; 2]) {
        let (mut initiations, mut received) = (0, [0, 0]);
        while let Some((to, packet)) = wire.pop_front() {
            initiations += (packet[0] == 1) as usize;
            assert!(initiations <= 2, "answering a handshake started another one");
            for event in engines[to].decapsulate(&packet) {
                match event {
                    WgEvent::Transmit { wg_packet, .. } => wire.push_back((1 - to, wg_packet)),
                    WgEvent::Decrypted { .. } => received[to] += 1,
                    WgEvent::CookieReply { .. } => panic!("unexpected cookie"),
                }
            }
        }
        (initiations, received)
    }

    /// Idle devices renew their session at the same moment, because their keepalives run in step. Each must
    /// only answer the other's handshake: starting another one left them with sessions the other did not have.
    #[test]
    fn simultaneous_handshakes_end_with_sessions_that_both_have() {
        let mut engines = [[7u8; 32], [9u8; 32]].map(|k| WgEngine::new(k, 1280));
        let peer = [engines[1].public_key(), engines[0].public_key()];
        for (engine, peer) in engines.iter_mut().zip(peer) {
            engine.add_peer(peer, Some([1; 32]), Some(25));
        }
        let mut ip = vec![0u8; 32];
        (ip[0], ip[3]) = (0x45, 32);
        let first = engines[0].encapsulate(&peer[0], &ip).expect("a handshake");
        assert_eq!(deliver(&mut engines, [(1, first)].into()), (1, [0, 1]));

        // The session expires on both sides, and both have something to send.
        let mut wire = VecDeque::new();
        for i in [0, 1] {
            engines[i].peers.get_mut(&peer[i]).unwrap().reset();
            wire.push_back((1 - i, engines[i].encapsulate(&peer[i], &ip).expect("a handshake")));
        }
        assert_eq!(deliver(&mut engines, wire), (2, [1, 1]), "what waited arrives, once");
        for i in [0, 1] {
            let packet = engines[i].encapsulate(&peer[i], &ip).expect("a session");
            assert_eq!(packet[0], 4);
            let mut expected = [0, 0];
            expected[1 - i] = 1;
            assert_eq!(deliver(&mut engines, [(1 - i, packet)].into()), (0, expected));
        }
    }
}
