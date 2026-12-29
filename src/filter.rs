use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::crypto::{Hash, ula_ipv6};
use crate::ledger::State;
use crate::limits::MAX_FLOWS_PER_PEER;
use crate::types::{Ports, Prefix, Prefix4, Prefix6, Selector};

pub const MTU: u16 = 1280;
pub const MSS_V4: u16 = MTU - 40; // 1240
pub const MSS_V6: u16 = MTU - 60; // 1220
pub const TCP_FLOW_IDLE_SECS: i64 = 3600;
pub const OTHER_FLOW_IDLE_SECS: i64 = 120;
pub const FRAG_TIMEOUT_SECS: i64 = 1;
pub const MAX_FRAG_BYTES_PER_PEER: usize = 1024 * 1024;
pub const MAX_FRAG_ENTRIES_PER_PEER: usize = 256;

/// Extract destination IP from any valid IPv4 or IPv6 packet (including fragments) for outbound routing.
pub fn packet_dst_ip(pkt: &[u8]) -> Option<IpAddr> {
    if pkt.is_empty() {
        return None;
    }
    match pkt[0] >> 4 {
        4 if pkt.len() >= 20 => Some(IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]))),
        6 if pkt.len() >= 40 => {
            let dst_b: [u8; 16] = pkt[24..40].try_into().ok()?;
            Some(IpAddr::V6(Ipv6Addr::from(dst_b)))
        }
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct FragKey {
    peer: u32,
    src: IpAddr,
    dst: IpAddr,
    proto: u8, // IPv4 proto; 0 for IPv6 (RFC 8200 keys on src, dst, id)
    id: u32,
}

#[derive(Debug, Clone)]
struct FragEntry {
    seq: u64,
    created_at: i64,
    is_v6: bool,
    l4_proto: Option<u8>,
    final_len: Option<usize>,
    received_bytes: usize,
    buffered_bytes: usize,
    pieces: BTreeMap<usize, Vec<u8>>,    // payload_offset -> payload slice
    raw_frags: BTreeMap<usize, Vec<u8>>, // payload_offset -> original wire fragment
}

struct ParsedFragment<'a> {
    src: IpAddr,
    dst: IpAddr,
    is_v6: bool,
    key_proto: u8,
    id: u32,
    offset: usize,
    more_frags: bool,
    l4_proto: u8,
    payload: &'a [u8],
}

/// Detect and validate an IPv4 or IPv6 fragment.
/// Returns `Ok(None)` if not fragmented, `Ok(Some(frag))` if valid fragment, `Err(())` if malformed.
fn inspect_fragment(pkt: &[u8]) -> Result<Option<ParsedFragment<'_>>, ()> {
    if pkt.is_empty() {
        return Err(());
    }
    match pkt[0] >> 4 {
        4 => {
            if pkt.len() < 20 {
                return Err(());
            }
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            if ihl < 20 || pkt.len() < ihl {
                return Err(());
            }
            let flags_frag = u16::from_be_bytes([pkt[6], pkt[7]]);
            if (flags_frag & 0x3fff) == 0 {
                return Ok(None);
            }
            let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
            if total_len < ihl || total_len > pkt.len() {
                return Err(());
            }
            let payload = &pkt[ihl..total_len];
            let more_frags = (flags_frag & 0x2000) != 0;
            let offset = ((flags_frag & 0x1fff) as usize) * 8;
            if payload.is_empty() || (more_frags && payload.len() % 8 != 0) {
                return Err(());
            }
            if offset.saturating_add(payload.len()) > 65535 - ihl {
                return Err(());
            }
            let src = IpAddr::V4(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]));
            let dst = IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]));
            let proto = pkt[9];
            let id = u16::from_be_bytes([pkt[4], pkt[5]]) as u32;
            Ok(Some(ParsedFragment {
                src,
                dst,
                is_v6: false,
                key_proto: proto,
                id,
                offset,
                more_frags,
                l4_proto: proto,
                payload,
            }))
        }
        6 => {
            if pkt.len() < 40 {
                return Err(());
            }
            let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
            let end = 40usize.checked_add(payload_len).ok_or(())?;
            if end > pkt.len() {
                return Err(());
            }
            let mut next_hdr = pkt[6];
            let mut pos = 40usize;
            for _ in 0..8 {
                if next_hdr == 44 {
                    if pos + 8 > end {
                        return Err(());
                    }
                    let frag_next = pkt[pos];
                    let off_m = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
                    let offset = (off_m & 0xfff8) as usize;
                    let more_frags = (off_m & 0x0001) != 0;
                    let id = u32::from_be_bytes([
                        pkt[pos + 4],
                        pkt[pos + 5],
                        pkt[pos + 6],
                        pkt[pos + 7],
                    ]);
                    let payload = &pkt[pos + 8..end];
                    if payload.is_empty() || (more_frags && payload.len() % 8 != 0) {
                        return Err(());
                    }
                    if offset.saturating_add(payload.len()) > 65535 {
                        return Err(());
                    }
                    let src_b: [u8; 16] = pkt[8..24].try_into().unwrap();
                    let dst_b: [u8; 16] = pkt[24..40].try_into().unwrap();
                    return Ok(Some(ParsedFragment {
                        src: IpAddr::V6(Ipv6Addr::from(src_b)),
                        dst: IpAddr::V6(Ipv6Addr::from(dst_b)),
                        is_v6: true,
                        key_proto: 0,
                        id,
                        offset,
                        more_frags,
                        l4_proto: frag_next,
                        payload,
                    }));
                }
                // Walk standard IPv6 unfragmentable extension headers (Hop-by-Hop, Routing, DestOpts)
                if matches!(next_hdr, 0 | 43 | 60) {
                    if pos + 2 > end {
                        return Err(());
                    }
                    let hdr_len = (pkt[pos + 1] as usize + 1) * 8;
                    if pos + hdr_len > end {
                        return Err(());
                    }
                    next_hdr = pkt[pos];
                    pos += hdr_len;
                } else {
                    break;
                }
            }
            Ok(None)
        }
        _ => Err(()),
    }
}

/// Skip any IPv6 extension headers inside a reassembled fragmentable payload to locate the L4 protocol & payload.
fn unwrap_v6_frag_l4(mut next_hdr: u8, payload: &[u8]) -> (u8, &[u8]) {
    let mut pos = 0usize;
    for _ in 0..8 {
        if matches!(next_hdr, 0 | 43 | 60) {
            if pos + 2 > payload.len() {
                break;
            }
            let hdr_len = (payload[pos + 1] as usize + 1) * 8;
            if pos + hdr_len > payload.len() {
                break;
            }
            next_hdr = payload[pos];
            pos += hdr_len;
        } else {
            break;
        }
    }
    (next_hdr, &payload[pos..])
}

fn flow_idle_secs(proto: L4Proto) -> i64 {
    match proto {
        L4Proto::Tcp => TCP_FLOW_IDLE_SECS,
        _ => OTHER_FLOW_IDLE_SECS,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum L4Proto {
    Tcp,
    Udp,
    Icmp,
    Other(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PacketMeta {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub proto: L4Proto,
    pub src_port: u16,
    pub dst_port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
struct FlowKey {
    proto: L4Proto,
    init_src: IpAddr,
    init_dst: IpAddr,
    init_sport: u16,
    init_dport: u16,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
struct TrackedFlow {
    peer: u32,
    outbound: bool, // true if initiated by local side
    via_exit_default: bool,
    last_seen: i64,
    seq: u64,
}

/// Parse IPv4 or IPv6 packet metadata needed for filtering. Drops IP fragments.
pub fn parse_packet(pkt: &[u8]) -> Option<PacketMeta> {
    if pkt.is_empty() {
        return None;
    }
    match pkt[0] >> 4 {
        4 => {
            if pkt.len() < 20 {
                return None;
            }
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            if ihl < 20 || pkt.len() < ihl {
                return None;
            }
            // Drop any IPv4 fragment (MF flag 0x2000 or non-zero fragment offset 0x1fff).
            let flags_frag = u16::from_be_bytes([pkt[6], pkt[7]]);
            if (flags_frag & 0x3fff) != 0 {
                return None;
            }
            let src = IpAddr::V4(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]));
            let dst = IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]));
            let p = pkt[9];
            let l4 = &pkt[ihl..];
            let (proto, sport, dport) = parse_l4(p, l4, false);
            Some(PacketMeta {
                src,
                dst,
                proto,
                src_port: sport,
                dst_port: dport,
            })
        }
        6 => {
            if pkt.len() < 40 {
                return None;
            }
            let next_hdr = pkt[6];
            // Drop IPv6 Fragment header (44).
            if next_hdr == 44 {
                return None;
            }
            let src_b: [u8; 16] = pkt[8..24].try_into().unwrap();
            let dst_b: [u8; 16] = pkt[24..40].try_into().unwrap();
            let src = IpAddr::V6(Ipv6Addr::from(src_b));
            let dst = IpAddr::V6(Ipv6Addr::from(dst_b));
            let l4 = &pkt[40..];
            let (proto, sport, dport) = parse_l4(next_hdr, l4, true);
            Some(PacketMeta {
                src,
                dst,
                proto,
                src_port: sport,
                dst_port: dport,
            })
        }
        _ => None,
    }
}

fn parse_l4(proto_num: u8, l4: &[u8], is_v6: bool) -> (L4Proto, u16, u16) {
    match proto_num {
        6 => {
            if l4.len() >= 4 {
                (
                    L4Proto::Tcp,
                    u16::from_be_bytes([l4[0], l4[1]]),
                    u16::from_be_bytes([l4[2], l4[3]]),
                )
            } else {
                (L4Proto::Tcp, 0, 0)
            }
        }
        17 => {
            if l4.len() >= 4 {
                (
                    L4Proto::Udp,
                    u16::from_be_bytes([l4[0], l4[1]]),
                    u16::from_be_bytes([l4[2], l4[3]]),
                )
            } else {
                (L4Proto::Udp, 0, 0)
            }
        }
        1 if !is_v6 => (L4Proto::Icmp, 0, 0),
        58 if is_v6 => (L4Proto::Icmp, 0, 0),
        other => (L4Proto::Other(other), 0, 0),
    }
}

fn ip_in_prefix4(ip: Ipv4Addr, p: &Prefix4) -> bool {
    if p.len == 0 {
        return true;
    }
    let mask = !0u32 << (32 - p.len);
    (u32::from(ip) & mask) == (u32::from_be_bytes(p.addr) & mask)
}

fn ip_in_prefix6(ip: Ipv6Addr, p: &Prefix6) -> bool {
    if p.len == 0 {
        return true;
    }
    let mask = !0u128 << (128 - p.len);
    (u128::from(ip) & mask) == (u128::from_be_bytes(p.addr) & mask)
}

pub fn ip_in_prefix(ip: IpAddr, p: &Prefix) -> bool {
    match (ip, p) {
        (IpAddr::V4(v4), Prefix::V4(p4)) => ip_in_prefix4(v4, p4),
        (IpAddr::V6(v6), Prefix::V6(p6)) => ip_in_prefix6(v6, p6),
        _ => false,
    }
}

fn ula_prefix6(network: &Hash) -> Prefix6 {
    let ip = ula_ipv6(network, 0).octets();
    let mut addr = [0u8; 16];
    addr[..6].copy_from_slice(&ip[..6]);
    Prefix6 { addr, len: 48 }
}

/// Exact `Internet` definition from section 5.
pub fn is_internet(ip: IpAddr, state: &State, exit_local_excludes: &[Prefix]) -> bool {
    // Exclude network's own addresses
    match ip {
        IpAddr::V4(v4) => {
            if ip_in_prefix4(v4, &state.root.ipv4) {
                return false;
            }
            const EXCL_V4: [([u8; 4], u8); 10] = [
                ([0, 0, 0, 0], 8),
                ([10, 0, 0, 0], 8),
                ([100, 64, 0, 0], 10),
                ([127, 0, 0, 0], 8),
                ([169, 254, 0, 0], 16),
                ([172, 16, 0, 0], 12),
                ([192, 0, 0, 0], 24),
                ([192, 168, 0, 0], 16),
                ([198, 18, 0, 0], 15),
                ([224, 0, 0, 0], 3),
            ];
            for (addr, len) in EXCL_V4 {
                if ip_in_prefix4(v4, &Prefix4 { addr, len }) {
                    return false;
                }
            }
        }
        IpAddr::V6(v6) => {
            if ip_in_prefix6(v6, &ula_prefix6(&state.network)) {
                return false;
            }
            const EXCL_V6: [([u8; 16], u8); 7] = [
                ([0; 16], 128),
                ([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 128),
                ([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 0], 96),
                ([0x00, 0x64, 0xff, 0x9b, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 48),
                ([0xfc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 7),
                ([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 10),
                ([0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 8),
            ];
            for (addr, len) in EXCL_V6 {
                if ip_in_prefix6(v6, &Prefix6 { addr, len }) {
                    return false;
                }
            }
        }
    }

    // Exclude every non-default route advertised in the ledger
    for dev in state.devices.values() {
        for r in &dev.routes {
            if !r.is_default() && ip_in_prefix(ip, r) {
                return false;
            }
        }
    }

    // Exclude what the exit reaches other than by its default route
    for ex in exit_local_excludes {
        if ip_in_prefix(ip, ex) {
            return false;
        }
    }

    true
}

/// Find the device owning `ip` as its own mesh address (IPv4 or ULA IPv6).
fn device_for_mesh_ip(ip: IpAddr, state: &State) -> Option<u32> {
    match ip {
        IpAddr::V4(v4) => {
            if !ip_in_prefix4(v4, &state.root.ipv4) {
                return None;
            }
            let base = u32::from_be_bytes(state.root.ipv4.addr);
            let num = u32::from(v4).checked_sub(base)?;
            if state.devices.contains_key(&num) {
                Some(num)
            } else {
                None
            }
        }
        IpAddr::V6(v6) => {
            if !ip_in_prefix6(v6, &ula_prefix6(&state.network)) {
                return None;
            }
            let b = v6.octets();
            if b[6] != 0 || b[7] != 0 {
                return None;
            }
            let num64 = u64::from_be_bytes(b[8..16].try_into().unwrap());
            let num = u32::try_from(num64).ok()?;
            if state.devices.contains_key(&num) {
                Some(num)
            } else {
                None
            }
        }
    }
}

/// Find the device owning `ip` via a currently advertised non-default route.
fn device_for_non_default_route(ip: IpAddr, state: &State) -> Option<u32> {
    for (&num, dev) in &state.devices {
        for r in &dev.routes {
            if !r.is_default() && ip_in_prefix(ip, r) {
                return Some(num);
            }
        }
    }
    None
}

fn selector_matches_ip(
    sel: &Selector,
    ip: IpAddr,
    state: &State,
    exit_local_excludes: &[Prefix],
) -> bool {
    match sel {
        Selector::Any => device_for_mesh_ip(ip, state).is_some(),
        Selector::Device(n) => device_for_mesh_ip(ip, state) == Some(*n),
        Selector::Tag(t) => device_for_mesh_ip(ip, state)
            .and_then(|n| state.devices.get(&n))
            .is_some_and(|d| d.tags.iter().any(|dt| dt == t)),
        Selector::Prefix(p) => {
            if !ip_in_prefix(ip, p) {
                return false;
            }
            // Section 5: Prefix matches devices' own addresses and non-default routes devices have now.
            device_for_mesh_ip(ip, state).is_some()
                || device_for_non_default_route(ip, state).is_some()
        }
        Selector::Internet => is_internet(ip, state, exit_local_excludes),
    }
}

fn ports_match(ports: &[Ports], proto: L4Proto, dst_port: u16) -> bool {
    for p in ports {
        match (p, proto) {
            (Ports::All, _) => return true,
            (Ports::Tcp { low, high }, L4Proto::Tcp) if dst_port >= *low && dst_port <= *high => {
                return true;
            }
            (Ports::Udp { low, high }, L4Proto::Udp) if dst_port >= *low && dst_port <= *high => {
                return true;
            }
            (Ports::Icmp, L4Proto::Icmp) => return true,
            _ => {}
        }
    }
    false
}

/// Evaluate whether `Policy` allows a new packet `meta` to be accepted at the receiver.
pub fn policy_allows(
    meta: &PacketMeta,
    state: &State,
    exit_local_excludes: &[Prefix],
) -> bool {
    for rule in &state.policy.rules {
        if !ports_match(&rule.ports, meta.proto, meta.dst_port) {
            continue;
        }
        let from_ok = rule
            .from
            .iter()
            .any(|s| selector_matches_ip(s, meta.src, state, exit_local_excludes));
        if !from_ok {
            continue;
        }
        let to_ok = rule
            .to
            .iter()
            .any(|s| selector_matches_ip(s, meta.dst, state, exit_local_excludes));
        if to_ok {
            return true;
        }
    }
    false
}

/// Compute which other devices need a data tunnel with `self_id` (section 5 "Who has a tunnel").
pub fn compute_peers(state: &State, self_id: u32) -> BTreeSet<u32> {
    let mut peers = BTreeSet::new();
    if !state.devices.contains_key(&self_id) {
        return peers;
    }

    let selector_devices = |sel: &Selector, is_to: bool| -> BTreeSet<u32> {
        let mut set = BTreeSet::new();
        match sel {
            Selector::Any => {
                set.extend(state.devices.keys().copied());
            }
            Selector::Device(n) => {
                if state.devices.contains_key(n) {
                    set.insert(*n);
                }
            }
            Selector::Tag(t) => {
                for (&n, d) in &state.devices {
                    if d.tags.iter().any(|dt| dt == t) {
                        set.insert(n);
                    }
                }
            }
            Selector::Prefix(p) => {
                for (&n, d) in &state.devices {
                    let v4 = IpAddr::V4(state.root.ipv4.ip_for_device(n));
                    let v6 = IpAddr::V6(ula_ipv6(&state.network, n));
                    if ip_in_prefix(v4, p)
                        || ip_in_prefix(v6, p)
                        || d.routes.iter().any(|r| !r.is_default() && r.overlaps(p))
                    {
                        set.insert(n);
                    }
                }
            }
            Selector::Internet if is_to => {
                for (&n, d) in &state.devices {
                    if d.routes.iter().any(|r| r.is_default()) {
                        set.insert(n);
                    }
                }
            }
            Selector::Internet => {}
        }
        set
    };

    for rule in &state.policy.rules {
        let mut from_devs = BTreeSet::new();
        for s in &rule.from {
            from_devs.extend(selector_devices(s, false));
        }
        let mut to_devs = BTreeSet::new();
        for s in &rule.to {
            to_devs.extend(selector_devices(s, true));
        }
        if from_devs.contains(&self_id) {
            peers.extend(to_devs.iter().copied());
        }
        if to_devs.contains(&self_id) {
            peers.extend(from_devs.iter().copied());
        }
    }
    peers.remove(&self_id);
    peers
}

/// In-process stateful receiver filter per section 5 (with bounded IPv4/IPv6 fragment reassembly).
#[derive(Debug, Clone)]
pub struct PacketFilter {
    self_id: u32,
    state: State,
    exit_local_excludes: Vec<Prefix>,
    active_exit: Option<u32>,
    flows: BTreeMap<FlowKey, TrackedFlow>,
    flow_seq: u64,
    peer_flow_order: BTreeMap<u32, BTreeMap<u64, FlowKey>>,
    frags: BTreeMap<FragKey, FragEntry>,
    frag_seq: u64,
    peer_frag_bytes: BTreeMap<u32, usize>,
    peer_frag_entries: BTreeMap<u32, usize>,
    peer_frag_order: BTreeMap<u32, BTreeMap<u64, FragKey>>,
}

impl PacketFilter {
    pub fn new(self_id: u32, state: State, exit_local_excludes: Vec<Prefix>) -> Self {
        Self {
            self_id,
            state,
            exit_local_excludes,
            active_exit: None,
            flows: BTreeMap::new(),
            flow_seq: 0,
            peer_flow_order: BTreeMap::new(),
            frags: BTreeMap::new(),
            frag_seq: 0,
            peer_frag_bytes: BTreeMap::new(),
            peer_frag_entries: BTreeMap::new(),
            peer_frag_order: BTreeMap::new(),
        }
    }

    pub fn set_active_exit(&mut self, exit_device: Option<u32>) {
        self.active_exit = exit_device;
    }

    /// Update ledger state and immediately drop tracked flows the new rules no longer allow (section 5 Revocation).
    pub fn update_state(&mut self, new_state: State) {
        self.state = new_state;
        let peers = compute_peers(&self.state, self.self_id);
        let state = &self.state;
        let excl = &self.exit_local_excludes;
        let active_exit = self.active_exit;
        self.flows.retain(|k, f| {
            let meta = PacketMeta {
                src: k.init_src,
                dst: k.init_dst,
                proto: k.proto,
                src_port: k.init_sport,
                dst_port: k.init_dport,
            };
            if f.via_exit_default {
                // Keep outbound exit flow only if active exit still exists and is a peer.
                return active_exit.is_some_and(|e| peers.contains(&e))
                    && policy_allows(&meta, state, excl);
            }
            // Check peer still exists & policy still allows this flow.
            let remote_ip = if f.outbound { k.init_dst } else { k.init_src };
            let remote_dev = device_for_mesh_ip(remote_ip, state)
                .or_else(|| device_for_non_default_route(remote_ip, state));
            remote_dev.is_some_and(|d| peers.contains(&d)) && policy_allows(&meta, state, excl)
        });
        self.rebuild_flow_order();
    }

    fn rebuild_flow_order(&mut self) {
        self.peer_flow_order.clear();
        for (&key, flow) in &self.flows {
            self.peer_flow_order
                .entry(flow.peer)
                .or_default()
                .insert(flow.seq, key);
        }
    }

    fn remove_flow(&mut self, key: &FlowKey) {
        if let Some(old) = self.flows.remove(key) {
            if let Some(order) = self.peer_flow_order.get_mut(&old.peer) {
                order.remove(&old.seq);
                if order.is_empty() {
                    self.peer_flow_order.remove(&old.peer);
                }
            }
        }
    }

    fn touch_flow(&mut self, key: &FlowKey, peer: u32, now: i64) {
        if let Some(f) = self.flows.get_mut(key) {
            let old_seq = f.seq;
            self.flow_seq = self.flow_seq.wrapping_add(1);
            let new_seq = self.flow_seq;
            f.last_seen = now;
            f.seq = new_seq;
            let order = self.peer_flow_order.entry(peer).or_default();
            order.remove(&old_seq);
            order.insert(new_seq, *key);
        }
    }

    fn insert_flow(&mut self, key: FlowKey, peer: u32, outbound: bool, via_exit_default: bool, now: i64) {
        self.remove_flow(&key);
        self.flow_seq = self.flow_seq.wrapping_add(1);
        let seq = self.flow_seq;
        self.flows.insert(
            key,
            TrackedFlow {
                peer,
                outbound,
                via_exit_default,
                last_seen: now,
                seq,
            },
        );
        let order = self.peer_flow_order.entry(peer).or_default();
        order.insert(seq, key);
        while order.len() > MAX_FLOWS_PER_PEER {
            let Some((&oldest_seq, &oldest_key)) = order.iter().next() else {
                break;
            };
            order.remove(&oldest_seq);
            self.flows.remove(&oldest_key);
        }
    }

    pub fn flow_count_for_peer(&self, peer: u32) -> usize {
        self.peer_flow_order.get(&peer).map(|m| m.len()).unwrap_or(0)
    }

    /// Record an outbound packet leaving this device toward `to_peer` (so replies from `to_peer` can return).
    /// Supports both complete packets and fragment-0 of outbound fragmented datagrams.
    pub fn record_outbound(&mut self, to_peer: u32, pkt: &[u8], now: i64) -> bool {
        let meta = match parse_packet(pkt) {
            Some(m) => m,
            None => match inspect_fragment(pkt) {
                Ok(Some(f)) if f.offset == 0 => {
                    let (pnum, l4) = if f.is_v6 {
                        unwrap_v6_frag_l4(f.l4_proto, f.payload)
                    } else {
                        (f.l4_proto, f.payload)
                    };
                    let (proto, sport, dport) = parse_l4(pnum, l4, f.is_v6);
                    PacketMeta {
                        src: f.src,
                        dst: f.dst,
                        proto,
                        src_port: sport,
                        dst_port: dport,
                    }
                }
                _ => return false,
            },
        };
        let rev_key = FlowKey {
            proto: meta.proto,
            init_src: meta.dst,
            init_dst: meta.src,
            init_sport: meta.dst_port,
            init_dport: meta.src_port,
        };
        if self.flows.get(&rev_key).is_some_and(|f| f.peer == to_peer) {
            self.touch_flow(&rev_key, to_peer, now);
            return true;
        }
        let via_exit_default = device_for_mesh_ip(meta.dst, &self.state).is_none()
            && device_for_non_default_route(meta.dst, &self.state).is_none();
        let key = FlowKey {
            proto: meta.proto,
            init_src: meta.src,
            init_dst: meta.dst,
            init_sport: meta.src_port,
            init_dport: meta.dst_port,
        };
        self.insert_flow(key, to_peer, true, via_exit_default, now);
        true
    }

    /// Check whether `dst` is addressed to this device (own IP, own non-default route, or Internet if exit).
    fn dst_belongs_to_self(&self, dst: IpAddr) -> bool {
        if device_for_mesh_ip(dst, &self.state) == Some(self.self_id) {
            return true;
        }
        if device_for_non_default_route(dst, &self.state) == Some(self.self_id) {
            return true;
        }
        let self_is_exit = self
            .state
            .devices
            .get(&self.self_id)
            .is_some_and(|d| match dst {
                IpAddr::V4(_) => d.routes.iter().any(|r| matches!(r, Prefix::V4(p) if p.is_default())),
                IpAddr::V6(_) => d.routes.iter().any(|r| matches!(r, Prefix::V6(p) if p.is_default())),
            });
        self_is_exit && is_internet(dst, &self.state, &self.exit_local_excludes)
    }

    fn remove_frag_entry(&mut self, key: &FragKey) -> Option<FragEntry> {
        let entry = self.frags.remove(key)?;
        if let Some(order) = self.peer_frag_order.get_mut(&key.peer) {
            order.remove(&entry.seq);
            if order.is_empty() {
                self.peer_frag_order.remove(&key.peer);
            }
        }
        if let Some(b) = self.peer_frag_bytes.get_mut(&key.peer) {
            *b = b.saturating_sub(entry.buffered_bytes);
            if *b == 0 {
                self.peer_frag_bytes.remove(&key.peer);
            }
        }
        if let Some(c) = self.peer_frag_entries.get_mut(&key.peer) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                self.peer_frag_entries.remove(&key.peer);
            }
        }
        Some(entry)
    }

    fn evict_oldest_frag_for_peer(&mut self, peer: u32, keep: &FragKey) -> bool {
        let oldest = self
            .peer_frag_order
            .get(&peer)
            .and_then(|order| order.values().find(|k| *k != keep).copied());
        if let Some(k) = oldest {
            self.remove_frag_entry(&k);
            true
        } else {
            false
        }
    }

    fn gc_frags(&mut self, now: i64) {
        let expired: Vec<FragKey> = self
            .frags
            .iter()
            .filter(|(_, e)| now - e.created_at > FRAG_TIMEOUT_SECS)
            .map(|(k, _)| *k)
            .collect();
        for k in expired {
            self.remove_frag_entry(&k);
        }
    }

    /// Evaluate all 5 receiver filter steps on parsed `PacketMeta`.
    fn allow_meta(&mut self, from_peer: u32, meta: PacketMeta, now: i64) -> bool {
        let idle = flow_idle_secs(meta.proto);

        // 1. Check if this is a reply to an existing outbound tracked flow FROM THE SAME PEER.
        let rev_key = FlowKey {
            proto: meta.proto,
            init_src: meta.dst,
            init_dst: meta.src,
            init_sport: meta.dst_port,
            init_dport: meta.src_port,
        };
        if let Some(last_seen) = self
            .flows
            .get(&rev_key)
            .filter(|f| f.peer == from_peer)
            .map(|f| f.last_seen)
        {
            if now - last_seen <= idle {
                self.touch_flow(&rev_key, from_peer, now);
                return true;
            }
            self.remove_flow(&rev_key);
        }

        // 2. Check if this packet is a continuation of an already-allowed inbound flow FROM THE SAME PEER.
        let fwd_key = FlowKey {
            proto: meta.proto,
            init_src: meta.src,
            init_dst: meta.dst,
            init_sport: meta.src_port,
            init_dport: meta.dst_port,
        };
        if let Some(last_seen) = self
            .flows
            .get(&fwd_key)
            .filter(|f| f.peer == from_peer)
            .map(|f| f.last_seen)
        {
            if now - last_seen <= idle {
                self.touch_flow(&fwd_key, from_peer, now);
                return true;
            }
            self.remove_flow(&fwd_key);
        }

        // 3. Enforce destination ownership: only accept packets for self, self's routes, or Internet if exit.
        if !self.dst_belongs_to_self(meta.dst) {
            return false;
        }

        // 4. Enforce section 5 exit rule: if `src` is NOT a known mesh IP or non-default route
        //    owned by `from_peer` (i.e. came from behind an exit's default route), ONLY replies are accepted!
        let src_owner = device_for_mesh_ip(meta.src, &self.state)
            .or_else(|| device_for_non_default_route(meta.src, &self.state));
        if src_owner != Some(from_peer) {
            return false;
        }

        // 5. Default-deny receiver policy check.
        if !policy_allows(&meta, &self.state, &self.exit_local_excludes) {
            return false;
        }

        self.insert_flow(fwd_key, from_peer, false, false, now);
        true
    }

    /// Filter an inbound non-fragmented packet received from `from_peer` over WireGuard.
    pub fn allow_inbound(&mut self, from_peer: u32, pkt: &[u8], now: i64) -> bool {
        let Some(meta) = parse_packet(pkt) else {
            return false;
        };
        self.allow_meta(from_peer, meta, now)
    }

    /// Filter an inbound packet (including IPv4/IPv6 fragments).
    /// Fragments are reassembled per-peer (rejecting overlaps, bounded to 1 MiB / 5 s) BEFORE
    /// running ACL/flow checks on the full reassembled L4 header, then the original wire fragments
    /// are returned in offset order for delivery to the TUN.
    pub fn filter_inbound(&mut self, from_peer: u32, pkt: Vec<u8>, now: i64) -> Vec<Vec<u8>> {
        let frag = match inspect_fragment(&pkt) {
            Ok(None) => {
                return if self.allow_inbound(from_peer, &pkt, now) {
                    vec![pkt]
                } else {
                    Vec::new()
                };
            }
            Err(()) => return Vec::new(),
            Ok(Some(f)) => f,
        };

        // Atomic IPv6 fragment (offset == 0 && !more_frags): evaluate directly without buffering
        if frag.offset == 0 && !frag.more_frags {
            let (pnum, l4) = if frag.is_v6 {
                unwrap_v6_frag_l4(frag.l4_proto, frag.payload)
            } else {
                (frag.l4_proto, frag.payload)
            };
            let (proto, sport, dport) = parse_l4(pnum, l4, frag.is_v6);
            let meta = PacketMeta {
                src: frag.src,
                dst: frag.dst,
                proto,
                src_port: sport,
                dst_port: dport,
            };
            return if self.allow_meta(from_peer, meta, now) {
                vec![pkt]
            } else {
                Vec::new()
            };
        }

        let key = FragKey {
            peer: from_peer,
            src: frag.src,
            dst: frag.dst,
            proto: frag.key_proto,
            id: frag.id,
        };
        let frag_offset = frag.offset;
        let frag_more = frag.more_frags;
        let frag_l4_proto = frag.l4_proto;
        let frag_is_v6 = frag.is_v6;
        let frag_payload = frag.payload.to_vec();
        let frag_end = frag_offset + frag_payload.len();
        let added_bytes = frag_payload.len() + pkt.len();

        // Expire stale reassembly buffers for this key, then enforce per-peer caps by evicting
        // that peer's oldest incomplete entries so lost fragments never block new traffic.
        if self
            .frags
            .get(&key)
            .is_some_and(|e| now - e.created_at > FRAG_TIMEOUT_SECS)
        {
            self.remove_frag_entry(&key);
        }
        let over_budget = |slf: &Self| {
            let cur_bytes = slf.peer_frag_bytes.get(&from_peer).copied().unwrap_or(0);
            let cur_entries = slf.peer_frag_entries.get(&from_peer).copied().unwrap_or(0);
            cur_bytes.saturating_add(added_bytes) > MAX_FRAG_BYTES_PER_PEER
                || (!slf.frags.contains_key(&key) && cur_entries >= MAX_FRAG_ENTRIES_PER_PEER)
        };
        if over_budget(self) {
            self.gc_frags(now);
            while over_budget(self) {
                if !self.evict_oldest_frag_for_peer(from_peer, &key) {
                    return Vec::new();
                }
            }
        }

        let is_new = !self.frags.contains_key(&key);
        if is_new {
            self.frag_seq = self.frag_seq.wrapping_add(1);
            let seq = self.frag_seq;
            self.frags.insert(
                key,
                FragEntry {
                    seq,
                    created_at: now,
                    is_v6: frag_is_v6,
                    l4_proto: None,
                    final_len: None,
                    received_bytes: 0,
                    buffered_bytes: 0,
                    pieces: BTreeMap::new(),
                    raw_frags: BTreeMap::new(),
                },
            );
            *self.peer_frag_entries.entry(from_peer).or_insert(0) += 1;
            self.peer_frag_order
                .entry(from_peer)
                .or_default()
                .insert(seq, key);
        }

        // Strict overlap & length consistency check (RFC 5722 / RFC 1858): any overlap drops the whole datagram!
        let mut invalid = false;
        let mut complete = false;
        if let Some(entry) = self.frags.get_mut(&key) {
            if let Some(fl) = entry.final_len {
                if !frag_more || frag_end > fl {
                    invalid = true;
                }
            }
            if !invalid && !frag_more {
                // Verify no already-buffered piece extends past this final_len
                if entry
                    .pieces
                    .iter()
                    .any(|(&off, p)| off + p.len() > frag_end)
                {
                    invalid = true;
                }
            }
            if !invalid {
                // Check overlap with immediate predecessor and successor in BTreeMap
                if let Some((&prev_off, prev_p)) = entry.pieces.range(..=frag_offset).next_back() {
                    if prev_off + prev_p.len() > frag_offset {
                        invalid = true;
                    }
                }
                if let Some((&next_off, _)) = entry.pieces.range(frag_offset..).next() {
                    if frag_end > next_off {
                        invalid = true;
                    }
                }
            }
            if !invalid {
                if frag_offset == 0 {
                    entry.l4_proto = Some(frag_l4_proto);
                }
                if !frag_more {
                    entry.final_len = Some(frag_end);
                }
                entry.received_bytes += frag_payload.len();
                entry.buffered_bytes += added_bytes;
                entry.pieces.insert(frag_offset, frag_payload);
                entry.raw_frags.insert(frag_offset, pkt);
                *self.peer_frag_bytes.entry(from_peer).or_insert(0) += added_bytes;

                if let Some(fl) = entry.final_len {
                    if entry.received_bytes == fl {
                        complete = true;
                    }
                }
            }
        }

        if invalid {
            self.remove_frag_entry(&key);
            return Vec::new();
        }
        if !complete {
            return Vec::new();
        }

        let Some(entry) = self.remove_frag_entry(&key) else {
            return Vec::new();
        };
        let Some(total_len) = entry.final_len else {
            return Vec::new();
        };
        let Some(l4_proto_raw) = entry.l4_proto else {
            return Vec::new();
        };

        // Reassemble contiguous payload and verify full 0..total_len coverage before checking ACLs
        let mut reassembled = Vec::with_capacity(total_len);
        let mut cursor = 0usize;
        for (off, piece) in &entry.pieces {
            if *off != cursor {
                return Vec::new();
            }
            reassembled.extend_from_slice(piece);
            cursor += piece.len();
        }
        if cursor != total_len {
            return Vec::new();
        }

        let (pnum, l4) = if entry.is_v6 {
            unwrap_v6_frag_l4(l4_proto_raw, &reassembled)
        } else {
            (l4_proto_raw, reassembled.as_slice())
        };
        let (proto, sport, dport) = parse_l4(pnum, l4, entry.is_v6);
        let meta = PacketMeta {
            src: key.src,
            dst: key.dst,
            proto,
            src_port: sport,
            dst_port: dport,
        };
        if self.allow_meta(from_peer, meta, now) {
            entry.raw_frags.into_values().collect()
        } else {
            Vec::new()
        }
    }

    /// The tracked flows, for the next start.
    pub fn save_flows(&self) -> Vec<u8> {
        serde_json::to_vec(&self.flows.iter().collect::<Vec<_>>()).unwrap_or_default()
    }

    /// Takes over what `save_flows` gave, as far as it is recent and the rules still allow it. Otherwise a reply
    /// that was under way during a restart would be refused, and its connection hang.
    pub fn restore_flows(&mut self, saved: &[u8], now: i64) {
        let Ok(mut flows) = serde_json::from_slice::<Vec<(FlowKey, TrackedFlow)>>(saved) else {
            return;
        };
        flows.sort_by_key(|(_, f)| f.seq);
        for (key, f) in flows {
            if f.last_seen <= now {
                self.insert_flow(key, f.peer, f.outbound, f.via_exit_default, f.last_seen);
            }
        }
        self.gc_flows(now);
        self.update_state(self.state.clone());
    }

    pub fn gc_flows(&mut self, now: i64) {
        let before = self.flows.len();
        self.flows
            .retain(|k, f| now - f.last_seen <= flow_idle_secs(k.proto));
        if self.flows.len() != before {
            self.rebuild_flow_order();
        }
        self.gc_frags(now);
    }
}

/// Clamp TCP SYN MSS option in place (section 5: MTU 1280, MSS clamping on routers and exits).
pub fn clamp_tcp_mss(pkt: &mut [u8]) {
    if pkt.is_empty() {
        return;
    }
    let (tcp_off, max_mss) = match pkt[0] >> 4 {
        4 => {
            if pkt.len() < 40 || pkt[9] != 6 {
                return;
            }
            // Never touch IPv4 fragments
            if (u16::from_be_bytes([pkt[6], pkt[7]]) & 0x3fff) != 0 {
                return;
            }
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            if ihl < 20 || pkt.len() < ihl + 20 {
                return;
            }
            (ihl, MSS_V4)
        }
        6 => {
            if pkt.len() < 60 || pkt[6] != 6 {
                return;
            }
            (40, MSS_V6)
        }
        _ => return,
    };

    let tcp = &mut pkt[tcp_off..];
    // Only clamp SYN packets (flag 0x02)
    if (tcp[13] & 0x02) == 0 {
        return;
    }
    let data_off = ((tcp[12] >> 4) as usize) * 4;
    if data_off <= 20 || tcp.len() < data_off {
        return;
    }

    let mut i = 20;
    while i < data_off {
        let kind = tcp[i];
        if kind == 0 {
            break;
        }
        if kind == 1 {
            i += 1;
            continue;
        }
        if i + 1 >= data_off {
            break;
        }
        let len = tcp[i + 1] as usize;
        if len < 2 || i + len > data_off {
            break;
        }
        if kind == 2 && len == 4 {
            let old_mss = u16::from_be_bytes([tcp[i + 2], tcp[i + 3]]);
            if old_mss > max_mss {
                tcp[i + 2..i + 4].copy_from_slice(&max_mss.to_be_bytes());
                // RFC 1624 incremental checksum update for TCP checksum at bytes 16..18
                let old_ck = u16::from_be_bytes([tcp[16], tcp[17]]);
                let mut sum = (!old_ck as u32) + (!old_mss as u16 as u32) + (max_mss as u32);
                while (sum >> 16) != 0 {
                    sum = (sum & 0xffff) + (sum >> 16);
                }
                let new_ck = !(sum as u16);
                tcp[16..18].copy_from_slice(&new_ck.to_be_bytes());
            }
            break;
        }
        i += len;
    }
}
