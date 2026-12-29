use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;

use ento::blind_relay::BlindRelayClient;
use ento::crypto::{SigningKey, generate_x25519};
use ento::fabric::FrameReader;
use ento::filter::PacketFilter;
use ento::ledger::State;
use ento::limits::{
    MAX_FLOWS_PER_PEER, RELAY_MAX_CONNECTIONS, RELAY_MAX_CONNECTIONS_PER_IP,
    RELAY_MAX_FRAME_BYTES, WG_MAX_INDEXES_PER_PEER,
};
use ento::paxos::{PaxosNode, PaxosStore};
use ento::psk::GenStore;
use ento::runtime::{RelayConnLimits, sign_entry_ordered};
use ento::store::{DiskStore, atomic_write};
use ento::types::{
    Block, Change, Device, EntryBody, Header, HostPort, Label, NodeEntry, PROTOCOL_VERSION, Policy,
    Prefix4, Record, RecordId, Root,
};
use ento::wg::{WG_DATA_MTU, WgEngine};

fn dir(n: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("ento-sec-{n}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    d
}

fn make_genesis(node_sk: &SigningKey) -> Block {
    let admin_sk = SigningKey::from_seed(b"sec-test-admin");
    let rec_sk = SigningKey::from_seed(b"sec-test-rec");
    let (_, wg_pub) = generate_x25519();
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
    let dev = Device {
        key: node_sk.public_key().clone(),
        wireguard: wg_pub,
        name: Label::new("node-1").unwrap(),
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
                record: Record::Device(dev),
            },
        ],
    };
    let entry = sign_entry_ordered(body, &[&admin_sk, &rec_sk, node_sk]).unwrap();
    Block {
        header: Header {
            height: 0,
            prev: [0u8; 48],
            entry: entry.entry_hash(),
            time: t0,
        },
        entry,
    }
}

#[test]
fn shared_state_file_keeps_all_fields() {
    let d = dir("aux");
    let store = DiskStore::open(&d).unwrap();
    let mut paxos_copy = store.clone();
    let mut psk_copy = store.clone();
    psk_copy.set_last_gen([7u8; 48], 500).unwrap();
    paxos_copy.set_last_current(1000).unwrap();
    let gen_after = DiskStore::open(&d).unwrap().get_last_gen(&[7u8; 48]);
    paxos_copy.save_halted_fork(true).unwrap();
    psk_copy.set_last_gen([7u8; 48], 501).unwrap();
    let r = DiskStore::open(&d).unwrap();
    assert_eq!(gen_after, 500);
    assert!(r.load_halted_fork());
    assert_eq!(r.last_current(), 1000);
    assert_eq!(r.get_last_gen(&[7u8; 48]), 501);
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn unreadable_acceptor_proposer_and_chain_stop_node() {
    let d = dir("acc");
    let node_sk = SigningKey::from_seed(b"sec-test-node");
    let genesis = make_genesis(&node_sk);
    let store = DiskStore::open(&d).unwrap();
    let _node = PaxosNode::from_genesis(1, node_sk.clone(), store.clone(), genesis).unwrap();

    // Missing acceptor/proposer files cleanly load as Ok(None)
    assert!(store.load_acceptor().unwrap().is_none());
    assert!(store.load_proposer().unwrap().is_none());

    // Damaged acceptor file must fail load_acceptor AND refuse PaxosNode::restart
    fs::write(d.join("paxos_acceptor.bin"), b"damaged").unwrap();
    assert!(store.load_acceptor().is_err());
    let restart_err = PaxosNode::restart(1, node_sk.clone(), DiskStore::open(&d).unwrap())
        .err()
        .expect("damaged acceptor must stop restart");
    assert!(restart_err.to_string().contains("paxos_acceptor.bin"));
    fs::remove_file(d.join("paxos_acceptor.bin")).unwrap();

    // Damaged proposer file must fail load_proposer AND refuse PaxosNode::restart
    fs::write(d.join("paxos_proposer.bin"), b"damaged").unwrap();
    assert!(store.load_proposer().is_err());
    let restart_err2 = PaxosNode::restart(1, node_sk.clone(), DiskStore::open(&d).unwrap())
        .err()
        .expect("damaged proposer must stop restart");
    assert!(restart_err2.to_string().contains("paxos_proposer.bin"));
    fs::remove_file(d.join("paxos_proposer.bin")).unwrap();

    // Damaged chain file must fail load_chain AND refuse PaxosNode::restart
    fs::write(d.join("chain.bin"), b"damaged").unwrap();
    assert!(store.load_chain().is_err());
    assert!(PaxosNode::restart(1, node_sk, DiskStore::open(&d).unwrap()).is_err());
    fs::remove_file(d.join("chain.bin")).unwrap();

    // The error message about a damaged file names it
    fs::write(d.join(ento::sys::AUX_FILE), b"{bad json").unwrap();
    let aux_err = DiskStore::open(&d).unwrap_err().to_string();
    assert!(
        aux_err.contains(ento::sys::AUX_FILE),
        "expected the path in the error, got: {aux_err}"
    );

    let _ = fs::remove_dir_all(&d);
}

#[test]
fn atomic_write_does_not_overwrite_unrelated_tmp_file_and_cleans_own_stale_tmps() {
    let d = dir("tmp");
    fs::create_dir_all(&d).unwrap();
    let unrelated_tmp = d.join("test.tmp");
    fs::write(&unrelated_tmp, b"keep-me").unwrap();

    let target = d.join("test.key");
    atomic_write(&target, b"key-material").unwrap();

    assert_eq!(fs::read(&unrelated_tmp).unwrap(), b"keep-me");
    assert_eq!(fs::read(&target).unwrap(), b"key-material");

    // Stale temp files for own state files are removed; unrelated temp files stay intact.
    let stale_own = d.join(format!(".{}.ento-tmp-99999-0123456789abcdef", ento::sys::AUX_FILE));
    let stale_other = d.join(".other.key.ento-tmp-99999-0123456789abcdef");
    fs::write(&stale_own, b"stale").unwrap();
    fs::write(&stale_other, b"keep-other").unwrap();
    let store = DiskStore::open(&d).unwrap();
    store.cleanup_stale_tmp_files();
    assert!(!stale_own.exists());
    assert!(stale_other.exists());
    assert!(unrelated_tmp.exists());

    let _ = fs::remove_dir_all(&d);
}

#[test]
fn bad_length_stops_buffering() {
    let mut r = FrameReader::default();
    r.push(&[0xff; 4]);
    for _ in 0..1000 {
        r.push(&[0u8; 8192]);
        while let Ok(Some(_)) = r.next_body() {}
    }
    assert!(r.buffered_len() < 5_000_000);
    assert_eq!(r.buffered_len(), 0);
    assert!(r.next_body().is_err());
}

#[test]
fn relay_frame_reader_enforces_4k_cap() {
    let mut r = FrameReader::with_max_len(RELAY_MAX_FRAME_BYTES);
    // Valid frame right at the 4 KiB cap succeeds
    let mut ok_wire = Vec::new();
    ok_wire.extend((RELAY_MAX_FRAME_BYTES as u32).to_be_bytes());
    ok_wire.extend(vec![0xab; RELAY_MAX_FRAME_BYTES]);
    r.push(&ok_wire);
    let body = r.next_body().unwrap().unwrap();
    assert_eq!(body.len(), RELAY_MAX_FRAME_BYTES);

    // One byte over the 4 KiB cap fails immediately and drops buffered bytes
    let too_big = (RELAY_MAX_FRAME_BYTES + 1) as u32;
    r.push(&too_big.to_be_bytes());
    r.push(&vec![0u8; 8192]);
    assert_eq!(r.buffered_len(), 0);
    assert!(r.next_body().is_err());
}

#[test]
fn relay_connection_limits_group_ipv6_by_64_and_respect_custom_cap() {
    let mut limits = RelayConnLimits::new(200, RELAY_MAX_CONNECTIONS_PER_IP);
    assert_eq!(limits.max_total(), 200);

    // 64 distinct IPv6 hosts in the same /64 share one bucket
    for host in 1..=(RELAY_MAX_CONNECTIONS_PER_IP as u16) {
        let ip = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x1111, 0x2222, 0, 0, 0, host));
        assert!(limits.try_admit(ip));
    }
    let blocked = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x1111, 0x2222, 0xaaaa, 0, 0, 1));
    assert!(!limits.try_admit(blocked));
    assert_eq!(limits.count_for_ip(blocked), RELAY_MAX_CONNECTIONS_PER_IP);

    // A different /64 is admitted independently
    let other_net = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x1111, 0x2223, 0, 0, 0, 1));
    assert!(limits.try_admit(other_net));
    assert_eq!(limits.count_for_ip(other_net), 1);

    // IPv4-mapped IPv6 addresses count per IPv4 address, not collapsed into ::/64
    let v4_a = IpAddr::V6(Ipv4Addr::new(203, 0, 113, 1).to_ipv6_mapped());
    let v4_b = IpAddr::V6(Ipv4Addr::new(203, 0, 113, 2).to_ipv6_mapped());
    for _ in 0..RELAY_MAX_CONNECTIONS_PER_IP {
        assert!(limits.try_admit(v4_a));
    }
    assert!(!limits.try_admit(v4_a));
    assert!(limits.try_admit(v4_b));
}

#[test]
fn relay_connection_limits_enforce_per_ip_and_total_caps() {
    let mut limits = RelayConnLimits::default();
    let ip1 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    for _ in 0..RELAY_MAX_CONNECTIONS_PER_IP {
        assert!(limits.try_admit(ip1));
    }
    assert!(!limits.try_admit(ip1));
    assert_eq!(limits.count_for_ip(ip1), RELAY_MAX_CONNECTIONS_PER_IP);

    // Release one slot on ip1 -> admitted again
    limits.release(ip1);
    assert!(limits.try_admit(ip1));

    // Fill up to RELAY_MAX_CONNECTIONS across distinct IPs
    let mut host = 2u32;
    while limits.total() < RELAY_MAX_CONNECTIONS {
        let ip = IpAddr::V4(Ipv4Addr::from(0x0a00_0000u32 + host));
        assert!(limits.try_admit(ip));
        if limits.count_for_ip(ip) >= RELAY_MAX_CONNECTIONS_PER_IP {
            host += 1;
        }
    }
    let extra_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99));
    assert!(!limits.try_admit(extra_ip));
    limits.release(ip1);
    assert!(limits.try_admit(extra_ip));
}

#[test]
fn wg_verify_packet_rejects_bad_mac1_and_prunes_indexes() {
    let (priv_a, pub_a) = generate_x25519();
    let (priv_b, pub_b) = generate_x25519();
    let mut wg_a = WgEngine::new(priv_a, WG_DATA_MTU);
    let mut wg_b = WgEngine::new(priv_b, WG_DATA_MTU);
    wg_a.add_peer(pub_b, None, None);
    wg_b.add_peer(pub_a, None, None);

    // Repeated handshakes prune old indexes so index_count stays bounded
    for _ in 0..(WG_MAX_INDEXES_PER_PEER * 3) {
        let _ = wg_a.initiate_handshake(&pub_b).unwrap();
    }
    assert!(wg_a.index_count() <= WG_MAX_INDEXES_PER_PEER);

    // Corrupting MAC1 on a HandshakeInit is rejected by verify_packet before Noise ECDH
    let mut init = wg_a.initiate_handshake(&pub_b).unwrap();
    let len = init.len();
    init[len - 20] ^= 0xff; // flip a byte inside mac1 (bytes [len-32..len-16])
    let src: SocketAddr = "198.51.100.10:51820".parse().unwrap();
    assert!(wg_b.decapsulate_from(src, &init).is_empty());
}

#[test]
fn filter_caps_tracked_flows_per_peer_and_evicts_oldest() {
    let node_sk = SigningKey::from_seed(b"sec-filter-node");
    let genesis = make_genesis(&node_sk);
    let state = State::from_genesis(&genesis).unwrap();
    let mut filter = PacketFilter::new(1, state, vec![]);

    let build_udp = |src_port: u16, dst_port: u16| -> Vec<u8> {
        let mut p = vec![0u8; 28];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&28u16.to_be_bytes());
        p[8] = 64;
        p[9] = 17; // UDP
        p[12..16].copy_from_slice(&[100, 111, 0, 1]);
        p[16..20].copy_from_slice(&[100, 111, 0, 2]);
        p[20..22].copy_from_slice(&src_port.to_be_bytes());
        p[22..24].copy_from_slice(&dst_port.to_be_bytes());
        p[24..26].copy_from_slice(&8u16.to_be_bytes());
        p
    };

    let now = 1_700_000_000i64;
    let total = MAX_FLOWS_PER_PEER + 50;
    for i in 0..total {
        let sport = 1024 + (i % 60_000) as u16;
        let dport = 10000 + (i / 60_000) as u16;
        assert!(filter.record_outbound(2, &build_udp(sport, dport), now));
    }
    assert_eq!(filter.flow_count_for_peer(2), MAX_FLOWS_PER_PEER);

    // Oldest flow (i=0: sport=1024, dport=10000) was evicted, so an unsolicited reply to it is blocked
    let mut oldest_reply = build_udp(10000, 1024);
    oldest_reply[12..16].copy_from_slice(&[100, 111, 0, 2]);
    oldest_reply[16..20].copy_from_slice(&[100, 111, 0, 1]);
    assert!(!filter.allow_inbound(2, &oldest_reply, now));

    // Newest flow (i=total-1) is still tracked, so its reply is accepted
    let last_i = total - 1;
    let last_sport = 1024 + (last_i % 60_000) as u16;
    let last_dport = 10000 + (last_i / 60_000) as u16;
    let mut newest_reply = build_udp(last_dport, last_sport);
    newest_reply[12..16].copy_from_slice(&[100, 111, 0, 2]);
    newest_reply[16..20].copy_from_slice(&[100, 111, 0, 1]);
    assert!(filter.allow_inbound(2, &newest_reply, now));
}

#[test]
fn blind_relay_connect_nonblocking_returns_immediately() {
    // Bind and immediately drop a loopback TCP listener to get an unused closed port.
    let tmp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let closed_addr = tmp.local_addr().unwrap();
    drop(tmp);

    let (wg_priv, wg_pub) = generate_x25519();
    let hp = HostPort::Ipv4 {
        ip: [127, 0, 0, 1],
        port: closed_addr.port(),
    };
    let t0 = std::time::Instant::now();
    let res = BlindRelayClient::connect_nonblocking(hp, closed_addr, wg_priv, wg_pub);
    assert!(
        t0.elapsed() < std::time::Duration::from_millis(200),
        "connect_nonblocking must not block"
    );
    if let Ok(mut client) = res {
        // Windows tries a closed port for about 2 s.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut saw_err = false;
        while std::time::Instant::now() < deadline {
            if client.pump().is_err() {
                saw_err = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(saw_err, "closed port must eventually fail in pump()");
    }
}
