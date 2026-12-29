use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ento::codec::Encode;
use ento::crypto::{SigningKey, x25519_public};
use ento::filter::{
    MSS_V4, PacketFilter, clamp_tcp_mss, compute_peers, is_internet,
};
use ento::ledger::State;
use ento::types::{
    Block, Change, Device, Entry, EntryBody, Header, HostPort, KeySignature, Label, NodeEntry,
    PROTOCOL_VERSION, Policy, Ports, Prefix, Prefix4, Record, RecordId, Root, Rule, Selector,
};

fn sign_entry(body: EntryBody, signers: &[&SigningKey]) -> Entry {
    let body_bytes = body.to_bytes();
    let mut sigs: Vec<KeySignature> = signers
        .iter()
        .map(|sk| KeySignature {
            key_hash: sk.public_key().key_hash(),
            sig: sk.sign_deterministic("body", &body_bytes).unwrap(),
        })
        .collect();
    sigs.sort_by_key(|ks| ks.key_hash);
    Entry {
        body,
        signatures: sigs,
    }
}

fn wg_key(tag: u8) -> [u8; 32] {
    let mut k = [0u8; 32];
    k[0] = tag;
    k[31] = tag;
    x25519_public(&k)
}

fn build_v4_tcp_pkt(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16, syn_mss: Option<u16>) -> Vec<u8> {
    let tcp_len = if syn_mss.is_some() { 24 } else { 20 };
    let total = 20 + tcp_len;
    let mut pkt = vec![0u8; total];
    pkt[0] = 0x45; // v4, ihl=5
    pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    pkt[9] = 6; // TCP
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    pkt[20..22].copy_from_slice(&sport.to_be_bytes());
    pkt[22..24].copy_from_slice(&dport.to_be_bytes());
    pkt[32] = ((tcp_len / 4) as u8) << 4;
    if let Some(mss) = syn_mss {
        pkt[33] = 0x02; // SYN
        pkt[40] = 2;
        pkt[41] = 4;
        pkt[42..44].copy_from_slice(&mss.to_be_bytes());
    }
    // Compute valid TCP checksum over pseudo-header + TCP segment
    let csum = tcp_checksum_v4(src, dst, &pkt[20..]);
    pkt[36..38].copy_from_slice(&csum.to_be_bytes());
    pkt
}

fn tcp_checksum_v4(src: Ipv4Addr, dst: Ipv4Addr, tcp: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for chunk in src.octets().chunks(2) {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    for chunk in dst.octets().chunks(2) {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    sum += 6u32;
    sum += tcp.len() as u32;
    let mut i = 0;
    while i + 1 < tcp.len() {
        if i != 16 {
            sum += u16::from_be_bytes([tcp[i], tcp[i + 1]]) as u32;
        }
        i += 2;
    }
    if i < tcp.len() {
        sum += (tcp[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[test]
fn test_filter_selectors_exits_revocation_and_mss() {
    let admin = SigningKey::from_seed(b"flt-admin");
    let rec = SigningKey::from_seed(b"flt-rec");
    let d1 = SigningKey::from_seed(b"flt-d1-node");
    let d2 = SigningKey::from_seed(b"flt-d2-exit");
    let d3 = SigningKey::from_seed(b"flt-d3-laptop");
    let d4 = SigningKey::from_seed(b"flt-d4-router");
    let t0 = 1_770_000_000i64;

    let root = Root {
        protocol: PROTOCOL_VERSION,
        admins: vec![admin.public_key().clone()],
        threshold: 1,
        nodes: vec![NodeEntry {
            device: 1,
            address: HostPort::Ipv4 { ip: [198, 51, 100, 1], port: 7777 },
        }],
        recovery: rec.public_key().clone(),
        ipv4: Prefix4::new([100, 111, 0, 0], 24).unwrap(),
        max_stale: 3600,
        relays: vec![],
    };
    let policy = Policy {
        rules: vec![
            // Laptop (3) -> Exit (2) Internet + Laptop -> Router's subnet 10.20.0.0/16:443
            // Plus a dangling Prefix 10.99.0.0/16 -> Laptop:22 (must NEVER be spoofable via Exit!)
            Rule {
                from: vec![Selector::Device(3)],
                to: vec![Selector::Internet],
                ports: vec![Ports::All],
            },
            Rule {
                from: vec![Selector::Prefix(Prefix::V4(Prefix4::new([10, 99, 0, 0], 16).unwrap()))],
                to: vec![Selector::Device(3)],
                ports: vec![Ports::Tcp { low: 22, high: 22 }],
            },
            Rule {
                from: vec![Selector::Device(2)],
                to: vec![Selector::Device(3)],
                ports: vec![Ports::Tcp { low: 8080, high: 8080 }],
            },
            Rule {
                from: vec![Selector::Device(3)],
                to: vec![Selector::Prefix(Prefix::V4(Prefix4::new([10, 20, 0, 0], 16).unwrap()))],
                ports: vec![Ports::Tcp { low: 443, high: 443 }],
            },
        ],
    };

    let body = EntryBody {
        network: [0u8; 48],
        time: t0,
        expires: t0 + 3600,
        changes: vec![
            Change::Put { id: RecordId::Root, was: None, record: Record::Root(root) },
            Change::Put { id: RecordId::Policy, was: None, record: Record::Policy(policy) },
            Change::Put {
                id: RecordId::Device(0),
                was: None,
                record: Record::Device(Device {
                    key: d1.public_key().clone(),
                    wireguard: wg_key(1),
                    name: Label::new("node-1").unwrap(),
                    tags: vec![],
                    routes: vec![],
                }),
            },
            Change::Put {
                id: RecordId::Device(0),
                was: None,
                record: Record::Device(Device {
                    key: d2.public_key().clone(),
                    wireguard: wg_key(2),
                    name: Label::new("exit-2").unwrap(),
                    tags: vec![],
                    routes: vec![Prefix::V4(Prefix4::new([0, 0, 0, 0], 0).unwrap())],
                }),
            },
            Change::Put {
                id: RecordId::Device(0),
                was: None,
                record: Record::Device(Device {
                    key: d3.public_key().clone(),
                    wireguard: wg_key(3),
                    name: Label::new("laptop-3").unwrap(),
                    tags: vec![Label::new("staff").unwrap()],
                    routes: vec![],
                }),
            },
            Change::Put {
                id: RecordId::Device(0),
                was: None,
                record: Record::Device(Device {
                    key: d4.public_key().clone(),
                    wireguard: wg_key(4),
                    name: Label::new("router-4").unwrap(),
                    tags: vec![],
                    routes: vec![Prefix::V4(Prefix4::new([10, 20, 0, 0], 16).unwrap())],
                }),
            },
        ],
    };
    let entry = sign_entry(body, &[&admin, &rec, &d1, &d2, &d3, &d4]);
    let genesis = Block {
        header: Header { height: 0, prev: [0u8; 48], time: t0, entry: entry.entry_hash() },
        entry,
    };
    let st = State::from_genesis(&genesis).unwrap();

    // 1. Peer computation: node 1 has NO data peers! Laptop 3 peers with exit 2 and router 4 only.
    assert!(compute_peers(&st, 1).is_empty());
    let peers3 = compute_peers(&st, 3);
    assert!(peers3.contains(&2));
    assert!(peers3.contains(&4));
    assert!(!peers3.contains(&1));

    // 2. Internet exclusions
    let exit_local = vec![Prefix::V4(Prefix4::new([203, 0, 113, 0], 24).unwrap())];
    assert!(is_internet(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), &st, &exit_local));
    assert!(!is_internet(IpAddr::V4(Ipv4Addr::new(100, 111, 0, 3)), &st, &exit_local)); // mesh
    assert!(!is_internet(IpAddr::V4(Ipv4Addr::new(10, 20, 1, 1)), &st, &exit_local));   // non-default route
    assert!(!is_internet(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)), &st, &exit_local)); // exit local
    assert!(!is_internet(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)), &st, &exit_local)); // RFC1918
    assert!(!is_internet(IpAddr::V6(Ipv6Addr::LOCALHOST), &st, &exit_local));
    assert!(is_internet(IpAddr::V6("2606:4700:4700::1111".parse().unwrap()), &st, &exit_local));

    // 3. Laptop 3 filter:
    let mut flt = PacketFilter::new(3, st.clone(), vec![]);
    flt.set_active_exit(Some(2));
    let ip2 = Ipv4Addr::new(100, 111, 0, 2);
    let ip3 = Ipv4Addr::new(100, 111, 0, 3);

    // Compromised Exit (2) tries to spoof dangling Prefix 10.99.1.1 -> Laptop:22 -> MUST DROP!
    let spoof = build_v4_tcp_pkt(Ipv4Addr::new(10, 99, 1, 1), ip3, 55555, 22, None);
    assert!(!flt.allow_inbound(2, &spoof, t0 + 1));

    // Unsolicited inbound from Internet 1.1.1.1 via Exit (2) -> MUST DROP!
    let unsol = build_v4_tcp_pkt(Ipv4Addr::new(1, 1, 1, 1), ip3, 443, 50000, None);
    assert!(!flt.allow_inbound(2, &unsol, t0 + 1));

    // Laptop sends outbound to 1.1.1.1:443 via Exit (2) -> reply from 1.1.1.1 via Exit (2) -> ALLOWED!
    let out_inet = build_v4_tcp_pkt(ip3, Ipv4Addr::new(1, 1, 1, 1), 50000, 443, None);
    assert!(flt.record_outbound(2, &out_inet, t0 + 2));
    assert!(flt.allow_inbound(2, &unsol, t0 + 3));
    // Wrong peer (Router 4) MUST NOT be allowed to inject a reply into Exit 2's tracked flow!
    assert!(!flt.allow_inbound(4, &unsol, t0 + 3));
    // Quiet TCP flow stays alive past 121 s (e.g. +600 s SSH session)
    assert!(flt.allow_inbound(2, &unsol, t0 + 600));

    // IPv4 fragment (non-zero fragment offset or MF bit) MUST be dropped!
    let mut frag = build_v4_tcp_pkt(ip2, ip3, 40000, 8080, None);
    frag[6] = 0x20; // MF flag
    assert!(!flt.allow_inbound(2, &frag, t0 + 601));
    let mut frag2 = build_v4_tcp_pkt(ip2, ip3, 40000, 8080, None);
    frag2[7] = 0x08; // non-zero fragment offset
    assert!(!flt.allow_inbound(2, &frag2, t0 + 601));

    // Destination check: Router 4 (no default route!) MUST NOT accept Laptop 3 -> 1.1.1.1!
    let mut flt4 = PacketFilter::new(4, st.clone(), vec![]);
    assert!(!flt4.allow_inbound(3, &out_inet, t0 + 4));
    // Router 4 DOES accept Laptop 3 -> its own route 10.20.1.5:443!
    let to_subnet = build_v4_tcp_pkt(ip3, Ipv4Addr::new(10, 20, 1, 5), 50001, 443, None);
    assert!(flt4.allow_inbound(3, &to_subnet, t0 + 4));

    // Exit's OWN allowed traffic (ip2 -> ip3:8080) -> ALLOWED (not blocked by exit reply-only rule)!
    let exit_own = build_v4_tcp_pkt(ip2, ip3, 40000, 8080, None);
    assert!(flt.allow_inbound(2, &exit_own, t0 + 4));

    // 4. Policy tightening drops active flow immediately!
    let pol_was = Record::Policy(st.policy.clone()).record_hash(RecordId::Policy);
    let clear_body = EntryBody {
        network: st.network,
        time: t0 + 10,
        expires: t0 + 100,
        changes: vec![Change::Put {
            id: RecordId::Policy,
            was: Some(pol_was),
            record: Record::Policy(Policy { rules: vec![] }),
        }],
    };
    let clear_entry = sign_entry(clear_body, &[&admin]);
    let b1 = Block {
        header: Header { height: 1, prev: st.head, time: t0 + 11, entry: clear_entry.entry_hash() },
        entry: clear_entry,
    };
    let st1 = st.apply_block(&b1).unwrap();

    // After a restart, the tracked connections go on, unless they are too old, the clock went back, or the rules changed.
    let saved = flt.save_flows();
    let restarted = |state: &State, exit, data: &[u8], now| {
        let mut f = PacketFilter::new(3, state.clone(), vec![]);
        f.set_active_exit(exit);
        f.restore_flows(data, now);
        f
    };
    assert!(!restarted(&st, Some(2), b"", t0 + 605).allow_inbound(2, &unsol, t0 + 605));
    assert!(!restarted(&st, Some(2), b"{damaged", t0 + 605).allow_inbound(2, &unsol, t0 + 605));
    let mut again = restarted(&st, Some(2), &saved, t0 + 605);
    assert!(!again.allow_inbound(4, &unsol, t0 + 605), "only from the same peer");
    assert!(again.allow_inbound(2, &unsol, t0 + 605));
    assert!(!restarted(&st, None, &saved, t0 + 605).allow_inbound(2, &unsol, t0 + 605), "the exit is not used now");
    assert!(!restarted(&st, Some(2), &saved, t0 + 5000).allow_inbound(2, &unsol, t0 + 5000), "too old");
    assert!(!restarted(&st, Some(2), &saved, t0 + 20).allow_inbound(2, &unsol, t0 + 20), "from the future");
    assert!(!restarted(&st1, Some(2), &saved, t0 + 605).allow_inbound(2, &unsol, t0 + 605), "revoked");

    flt.update_state(st1);
    assert!(!flt.allow_inbound(2, &exit_own, t0 + 12), "revoked flow must be dropped immediately");
    assert!(!flt.allow_inbound(2, &unsol, t0 + 12), "revoked exit flow must be dropped immediately");

    // 5. MSS clamping on TCP SYN (1460 -> 1240) preserves valid TCP checksum!
    let mut syn = build_v4_tcp_pkt(ip3, Ipv4Addr::new(1, 1, 1, 1), 50000, 443, Some(1460));
    clamp_tcp_mss(&mut syn);
    assert_eq!(u16::from_be_bytes([syn[42], syn[43]]), MSS_V4);
    assert_eq!(
        u16::from_be_bytes([syn[36], syn[37]]),
        tcp_checksum_v4(ip3, Ipv4Addr::new(1, 1, 1, 1), &syn[20..])
    );
}

fn build_v4_frag(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    proto: u8,
    id: u16,
    offset_bytes: usize,
    more_frags: bool,
    payload: &[u8],
) -> Vec<u8> {
    assert_eq!(offset_bytes % 8, 0);
    let total = 20 + payload.len();
    let mut pkt = vec![0u8; total];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    pkt[4..6].copy_from_slice(&id.to_be_bytes());
    let mut ff = ((offset_bytes / 8) as u16) & 0x1fff;
    if more_frags {
        ff |= 0x2000;
    }
    pkt[6..8].copy_from_slice(&ff.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = proto;
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    pkt[20..].copy_from_slice(payload);
    pkt
}

fn build_v6_frag(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    frag_next_hdr: u8,
    id: u32,
    offset_bytes: usize,
    more_frags: bool,
    payload: &[u8],
) -> Vec<u8> {
    assert_eq!(offset_bytes % 8, 0);
    let payload_len = 8 + payload.len();
    let mut pkt = vec![0u8; 40 + payload_len];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&(payload_len as u16).to_be_bytes());
    pkt[6] = 44; // Fragment header
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&src.octets());
    pkt[24..40].copy_from_slice(&dst.octets());
    pkt[40] = frag_next_hdr;
    let off_m = ((offset_bytes as u16) & 0xfff8) | if more_frags { 1 } else { 0 };
    pkt[42..44].copy_from_slice(&off_m.to_be_bytes());
    pkt[44..48].copy_from_slice(&id.to_be_bytes());
    pkt[48..].copy_from_slice(payload);
    pkt
}

fn udp_datagram(sport: u16, dport: u16, body_len: usize) -> Vec<u8> {
    let mut u = vec![0xabu8; 8 + body_len];
    u[0..2].copy_from_slice(&sport.to_be_bytes());
    u[2..4].copy_from_slice(&dport.to_be_bytes());
    u[4..6].copy_from_slice(&((8 + body_len) as u16).to_be_bytes());
    u[6..8].copy_from_slice(&[0, 0]);
    u
}

#[test]
fn test_filter_fragment_reassembly_ipv4_ipv6_overlap_timeout_and_quota() {
    use ento::crypto::ula_ipv6;
    use ento::filter::{FRAG_TIMEOUT_SECS, MAX_FRAG_BYTES_PER_PEER};

    let admin = SigningKey::from_seed(b"frag-admin");
    let rec = SigningKey::from_seed(b"frag-rec");
    let d1 = SigningKey::from_seed(b"frag-d1");
    let d2 = SigningKey::from_seed(b"frag-d2");
    let d3 = SigningKey::from_seed(b"frag-d3");
    let t0 = 1_770_000_000i64;

    let root = Root {
        protocol: PROTOCOL_VERSION,
        admins: vec![admin.public_key().clone()],
        threshold: 1,
        nodes: vec![NodeEntry {
            device: 1,
            address: HostPort::Ipv4 { ip: [198, 51, 100, 1], port: 7777 },
        }],
        recovery: rec.public_key().clone(),
        ipv4: Prefix4::new([100, 111, 0, 0], 24).unwrap(),
        max_stale: 3600,
        relays: vec![],
    };
    let policy = Policy {
        rules: vec![
            // Only UDP 5555 allowed from device 2 or 3 to device 1
            Rule {
                from: vec![Selector::Device(2), Selector::Device(3)],
                to: vec![Selector::Device(1)],
                ports: vec![Ports::Udp { low: 5555, high: 5555 }],
            },
        ],
    };
    let body = EntryBody {
        network: [0u8; 48],
        time: t0,
        expires: t0 + 3600,
        changes: vec![
            Change::Put { id: RecordId::Root, was: None, record: Record::Root(root) },
            Change::Put { id: RecordId::Policy, was: None, record: Record::Policy(policy) },
            Change::Put {
                id: RecordId::Device(0),
                was: None,
                record: Record::Device(Device {
                    key: d1.public_key().clone(),
                    wireguard: wg_key(11),
                    name: Label::new("dev-1").unwrap(),
                    tags: vec![],
                    routes: vec![],
                }),
            },
            Change::Put {
                id: RecordId::Device(0),
                was: None,
                record: Record::Device(Device {
                    key: d2.public_key().clone(),
                    wireguard: wg_key(12),
                    name: Label::new("dev-2").unwrap(),
                    tags: vec![],
                    routes: vec![],
                }),
            },
            Change::Put {
                id: RecordId::Device(0),
                was: None,
                record: Record::Device(Device {
                    key: d3.public_key().clone(),
                    wireguard: wg_key(13),
                    name: Label::new("dev-3").unwrap(),
                    tags: vec![],
                    routes: vec![],
                }),
            },
        ],
    };
    let entry = sign_entry(body, &[&admin, &rec, &d1, &d2, &d3]);
    let genesis = Block {
        header: Header { height: 0, prev: [0u8; 48], time: t0, entry: entry.entry_hash() },
        entry,
    };
    let st = State::from_genesis(&genesis).unwrap();
    let mut flt = PacketFilter::new(1, st.clone(), vec![]);

    let ip1 = Ipv4Addr::new(100, 111, 0, 1);
    let ip2 = Ipv4Addr::new(100, 111, 0, 2);
    let ip3 = Ipv4Addr::new(100, 111, 0, 3);
    let ip6_1 = ula_ipv6(&st.network, 1);
    let ip6_2 = ula_ipv6(&st.network, 2);

    // 1. IPv4 2-fragment UDP to allowed port 5555, arriving OUT OF ORDER (frag 1 then frag 0)
    let udp_ok = udp_datagram(40000, 5555, 1500);
    let f0 = build_v4_frag(ip2, ip1, 17, 100, 0, true, &udp_ok[..1256]);
    let f1 = build_v4_frag(ip2, ip1, 17, 100, 1256, false, &udp_ok[1256..]);
    assert!(flt.filter_inbound(2, f1.clone(), t0 + 1).is_empty());
    let out = flt.filter_inbound(2, f0.clone(), t0 + 1);
    assert_eq!(out.len(), 2, "allowed fragmented datagram must emit both fragments in order");
    assert_eq!(out[0], f0);
    assert_eq!(out[1], f1);

    // 2. IPv4 2-fragment UDP to BLOCKED port 6666 -> MUST drop both fragments
    let udp_bad = udp_datagram(40000, 6666, 1500);
    let b0 = build_v4_frag(ip2, ip1, 17, 101, 0, true, &udp_bad[..1256]);
    let b1 = build_v4_frag(ip2, ip1, 17, 101, 1256, false, &udp_bad[1256..]);
    assert!(flt.filter_inbound(2, b0, t0 + 2).is_empty());
    assert!(flt.filter_inbound(2, b1, t0 + 2).is_empty());

    // 3. IPv6 2-fragment UDP where an 8-byte DestOpts header inside frag 0 pushes the UDP header into frag 1!
    let mut v6_frag_payload = vec![0u8; 8 + udp_bad.len()];
    v6_frag_payload[0] = 17; // Next Header = UDP
    v6_frag_payload[1] = 0;  // DestOpts hdr len = (0+1)*8 = 8 bytes
    v6_frag_payload[8..].copy_from_slice(&udp_bad);
    let v6_b0 = build_v6_frag(ip6_2, ip6_1, 60, 200, 0, true, &v6_frag_payload[..8]);
    let v6_b1 = build_v6_frag(ip6_2, ip6_1, 60, 200, 8, false, &v6_frag_payload[8..]);
    assert!(flt.filter_inbound(2, v6_b0, t0 + 3).is_empty());
    assert!(flt.filter_inbound(2, v6_b1, t0 + 3).is_empty(), "IPv6 split L4 header to blocked port must drop");

    // Same split-header IPv6 packet to allowed port 5555 -> MUST pass!
    let mut v6_ok_payload = vec![0u8; 8 + udp_ok.len()];
    v6_ok_payload[0] = 17;
    v6_ok_payload[1] = 0;
    v6_ok_payload[8..].copy_from_slice(&udp_ok);
    let v6_o0 = build_v6_frag(ip6_2, ip6_1, 60, 201, 0, true, &v6_ok_payload[..8]);
    let v6_o1 = build_v6_frag(ip6_2, ip6_1, 60, 201, 8, false, &v6_ok_payload[8..]);
    assert!(flt.filter_inbound(2, v6_o0.clone(), t0 + 3).is_empty());
    let out_v6 = flt.filter_inbound(2, v6_o1.clone(), t0 + 3);
    assert_eq!(out_v6.len(), 2);
    assert_eq!(out_v6[0], v6_o0);
    assert_eq!(out_v6[1], v6_o1);

    // IPv6 atomic fragment (offset == 0, M == 0)
    let atomic_ok = build_v6_frag(ip6_2, ip6_1, 17, 202, 0, false, &udp_ok[..64]);
    assert_eq!(flt.filter_inbound(2, atomic_ok, t0 + 3).len(), 1);
    let atomic_bad = build_v6_frag(ip6_2, ip6_1, 17, 203, 0, false, &udp_bad[..64]);
    assert!(flt.filter_inbound(2, atomic_bad, t0 + 3).is_empty());

    // 4. Overlapping fragments (RFC 5722 / RFC 1858) MUST drop entire datagram immediately
    let ov0 = build_v4_frag(ip2, ip1, 17, 300, 0, true, &udp_ok[..16]);
    let ov_bad = build_v4_frag(ip2, ip1, 17, 300, 8, true, &udp_ok[8..24]); // overlaps 8..16!
    let ov_tail = build_v4_frag(ip2, ip1, 17, 300, 16, false, &udp_ok[16..32]);
    assert!(flt.filter_inbound(2, ov0, t0 + 4).is_empty());
    assert!(flt.filter_inbound(2, ov_bad, t0 + 4).is_empty()); // triggers full purge
    assert!(flt.filter_inbound(2, ov_tail, t0 + 4).is_empty()); // orphaned tail cannot complete

    // 5. Timeout expiration (> FRAG_TIMEOUT_SECS) discards stale incomplete fragments
    let to0 = build_v4_frag(ip2, ip1, 17, 400, 0, true, &udp_ok[..1256]);
    let to1 = build_v4_frag(ip2, ip1, 17, 400, 1256, false, &udp_ok[1256..]);
    assert!(flt.filter_inbound(2, to0, t0 + 10).is_empty());
    assert!(
        flt.filter_inbound(2, to1, t0 + 10 + FRAG_TIMEOUT_SECS + 1).is_empty(),
        "stale fragment must expire after FRAG_TIMEOUT_SECS"
    );

    // 6. Per-peer 1 MiB / 256-entry FIFO eviction:
    //    Peer 3 buffers a partial fragment BEFORE peer 2 floods 500 incomplete fragments.
    //    Peer 2's oldest incomplete entries are evicted so new complete packets from peer 2
    //    STILL pass, while peer 3's buffered fragment is untouched!
    let t_flood = t0 + 100;
    let p3_0 = build_v4_frag(ip3, ip1, 17, 500, 0, true, &udp_ok[..1256]);
    let p3_1 = build_v4_frag(ip3, ip1, 17, 500, 1256, false, &udp_ok[1256..]);
    assert!(flt.filter_inbound(3, p3_0, t_flood).is_empty());

    let big_chunk = vec![0x55u8; 1200];
    let mut id_seq = 1000u16;
    while (id_seq as usize - 1000) < 500 || (id_seq as usize - 1000) * 2440 <= MAX_FRAG_BYTES_PER_PEER + 10_000 {
        let f = build_v4_frag(ip2, ip1, 17, id_seq, 0, true, &big_chunk);
        assert!(flt.filter_inbound(2, f, t_flood).is_empty());
        id_seq += 1;
    }
    // The very oldest flooded ID (1000) was evicted, so completing it now must fail:
    let stale_old_tail = build_v4_frag(ip2, ip1, 17, 1000, 1200, false, &big_chunk[..64]);
    assert!(
        flt.filter_inbound(2, stale_old_tail, t_flood).is_empty(),
        "oldest incomplete fragment should have been evicted"
    );
    // Meanwhile, a NEW complete fragmented packet from peer 2 STILL passes immediately!
    let p2_0 = build_v4_frag(ip2, ip1, 17, 9999, 0, true, &udp_ok[..1256]);
    let p2_1 = build_v4_frag(ip2, ip1, 17, 9999, 1256, false, &udp_ok[1256..]);
    assert!(flt.filter_inbound(2, p2_0, t_flood).is_empty());
    assert_eq!(
        flt.filter_inbound(2, p2_1, t_flood).len(),
        2,
        "new complete packet from peer 2 must evict oldest incomplete entry and pass"
    );

    // Peer 3's earlier buffered partial fragment was completely unaffected by peer 2's flood!
    assert_eq!(
        flt.filter_inbound(3, p3_1, t_flood).len(),
        2,
        "peer 3 must not be affected by peer 2 flood"
    );

    // Timeout GC frees all remaining expired incomplete entries cleanly
    let t_after = t_flood + FRAG_TIMEOUT_SECS + 1;
    flt.gc_flows(t_after);
    let p2_r0 = build_v4_frag(ip2, ip1, 17, 9998, 0, true, &udp_ok[..1256]);
    let p2_r1 = build_v4_frag(ip2, ip1, 17, 9998, 1256, false, &udp_ok[1256..]);
    assert!(flt.filter_inbound(2, p2_r0, t_after).is_empty());
    assert_eq!(flt.filter_inbound(2, p2_r1, t_after).len(), 2, "peer 2 must work cleanly after timeout GC");

    // 7. Outbound fragmented reply tracking (frag 0 outbound allows fragmented reply on non-rule port 7777)
    let out_req = udp_datagram(55555, 7777, 1500);
    let out_f0 = build_v4_frag(ip1, ip2, 17, 600, 0, true, &out_req[..1256]);
    assert!(flt.record_outbound(2, &out_f0, t_after));
    let rep_udp = udp_datagram(7777, 55555, 1500);
    let rep_f0 = build_v4_frag(ip2, ip1, 17, 601, 0, true, &rep_udp[..1256]);
    let rep_f1 = build_v4_frag(ip2, ip1, 17, 601, 1256, false, &rep_udp[1256..]);
    assert!(flt.filter_inbound(2, rep_f0, t_after + 1).is_empty());
    assert_eq!(flt.filter_inbound(2, rep_f1, t_after + 1).len(), 2, "fragmented reply to outbound fragmented request must pass");
}
