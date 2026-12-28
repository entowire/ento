use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use ento::crypto::{SigningKey, generate_x25519};
use ento::direct::{
    DirectManager, DirectUdpOutcome, behind_nat, handle_node_reflex_probe, is_valid_via,
};
use ento::ledger::State;
use ento::types::{
    Block, Change, Device, Entry, EntryBody, Header, HostPort, IpPort, KeySignature, Label,
    NodeEntry, PONG_TAG, PROBE_TAG, PROTOCOL_VERSION, Policy, Prefix4, Record, RecordId, Root,
    Via,
};

fn make_two_device_state() -> (State, SigningKey, SigningKey) {
    let admin_sk = SigningKey::from_seed(&[1u8; 16]);
    let rec_sk = SigningKey::from_seed(&[2u8; 16]);
    let dev1_sk = SigningKey::from_seed(&[3u8; 16]);
    let dev2_sk = SigningKey::from_seed(&[4u8; 16]);
    let (_, wg1) = generate_x25519();
    let (_, wg2) = generate_x25519();

    let t0 = 1_700_000_000i64;
    let root = Root {
        protocol: PROTOCOL_VERSION,
        admins: vec![admin_sk.public_key().clone()],
        threshold: 1,
        nodes: vec![NodeEntry {
            device: 1,
            address: HostPort::Ipv4 {
                ip: [192, 0, 2, 1],
                port: 7777,
            },
        }],
        recovery: rec_sk.public_key().clone(),
        ipv4: Prefix4::new([100, 111, 0, 0], 24).unwrap(),
        max_stale: 1800,
        relays: vec![],
    };
    let dev1 = Device {
        key: dev1_sk.public_key().clone(),
        wireguard: wg1,
        name: Label::new("node-1").unwrap(),
        tags: vec![],
        routes: vec![],
    };
    let dev2 = Device {
        key: dev2_sk.public_key().clone(),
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
        ],
    };
    let bb = ento::codec::Encode::to_bytes(&body);
    let mut sigs = vec![
        KeySignature {
            key_hash: admin_sk.public_key().key_hash(),
            sig: admin_sk.sign("body", &bb).unwrap(),
        },
        KeySignature {
            key_hash: rec_sk.public_key().key_hash(),
            sig: rec_sk.sign("body", &bb).unwrap(),
        },
        KeySignature {
            key_hash: dev1_sk.public_key().key_hash(),
            sig: dev1_sk.sign("body", &bb).unwrap(),
        },
    ];
    sigs.sort_by_key(|s| s.key_hash);
    let entry = Entry {
        body,
        signatures: sigs,
    };
    let genesis = Block {
        header: Header {
            height: 0,
            prev: [0u8; 48],
            time: t0,
            entry: entry.entry_hash(),
        },
        entry,
    };
    let mut state = State::from_genesis(&genesis).unwrap();
    state.devices.insert(2, dev2);
    (state, dev1_sk, dev2_sk)
}

#[test]
fn test_reflex_and_punch_probe_pong_lifecycle() {
    let (state, sk1, sk2) = make_two_device_state();
    let now = 1_700_000_100i64;

    let mut d1 = DirectManager::new(state.network, 1, sk1);
    let mut d2 = DirectManager::new(state.network, 2, sk2);
    d1.ensure_peer(2);
    d2.ensure_peer(1);

    // 1. Address query (reflex): 37-byte unpadded Probe -> node Pong
    let node_udp: SocketAddr = "192.0.2.1:7777".parse().unwrap();
    let rtag = [0x11u8; 8];
    let rkey = [0x22u8; 32];
    d2.set_reflex_session(node_udp, rtag, rkey);
    let (dst, probe_pkt) = d2.poll_reflex_probe().expect("reflex probe");
    assert_eq!(dst, node_udp);
    assert_eq!(probe_pkt.len(), 37);

    let mut reflex_table = BTreeMap::new();
    reflex_table.insert(rtag, rkey);
    let d2_ext: SocketAddr = "198.51.100.2:41234".parse().unwrap();
    let pong_pkt = handle_node_reflex_probe(&probe_pkt, d2_ext, &reflex_table)
        .expect("node answers valid reflex probe");
    // Unpadded IPv4 Pong is 44 bytes
    assert_eq!(pong_pkt.len(), 44);

    match d2.handle_udp_probe_or_pong(&pong_pkt, node_udp) {
        DirectUdpOutcome::ReflexUpdated(IpPort::Ipv4 { ip, port }) => {
            assert_eq!(ip, [198, 51, 100, 2]);
            assert_eq!(port, 41234);
        }
        other => panic!("unexpected reflex outcome: {other:?}"),
    }

    // 2. Via validation rejects unknown node or unknown blind relay
    assert!(is_valid_via(&Via { node: 1, blind: None }, &state));
    assert!(!is_valid_via(&Via { node: 99, blind: None }, &state));
    assert!(!is_valid_via(
        &Via {
            node: 1,
            blind: Some(HostPort::Ipv4 {
                ip: [203, 0, 113, 9],
                port: 443,
            }),
        },
        &state
    ));

    // 3. Punch exchange + replay protection
    let c1 = vec![IpPort::Ipv4 {
        ip: [192, 0, 2, 1],
        port: 40001,
    }];
    let c2 = vec![IpPort::Ipv4 {
        ip: [198, 51, 100, 2],
        port: 41234,
    }];
    let via1 = Via { node: 1, blind: None };
    let p1 = d1.build_punch(2, via1.clone(), c1.clone(), now).unwrap();
    assert!(d2.handle_punch(1, &p1, &state, now).unwrap());
    // Replay of same Punch (same time) MUST be rejected!
    assert!(d2.handle_punch(1, &p1, &state, now).is_err());
    // Out-of-window Punch (> 300s) MUST be rejected!
    let mut stale_p = p1.clone();
    stale_p.time = now + 400;
    assert!(d2.handle_punch(1, &stale_p, &state, now).is_err());

    let p2 = d2.build_punch(1, via1, c2.clone(), now).unwrap();
    d1.handle_punch(2, &p2, &state, now).unwrap();

    // 4. 1312-byte padded Probe -> 1312-byte padded Pong -> bidirectional direct path confirmed!
    // First one that ends before the other router, once; the real ones when the other side had time for its own.
    let openers = d1.take_openers();
    assert_eq!((openers.len(), openers[0].0, openers[0].1.len()), (1, d2_ext, 1312));
    assert!(d1.take_openers().is_empty());
    assert!(d1.poll_probes().0.is_empty());
    std::thread::sleep(std::time::Duration::from_millis(850));
    let (probes1, _) = d1.poll_probes();
    assert_eq!(probes1.len(), 1);
    assert_eq!(probes1[0].1.len(), 1312);

    let d1_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 40001);
    let replies2 = match d2.handle_udp_probe_or_pong(&probes1[0].1, d1_addr) {
        DirectUdpOutcome::SendPackets(v) => v,
        other => panic!("expected Pong + Probe replies, got {other:?}"),
    };
    assert_eq!(replies2.len(), 2);
    assert_eq!(replies2[0].0, d1_addr);
    assert_eq!(replies2[0].1.len(), 1312);
    assert_eq!(replies2[0].1[0], PONG_TAG);
    assert_eq!(replies2[1].0, d1_addr);
    assert_eq!(replies2[1].1.len(), 1312);
    assert_eq!(replies2[1].1[0], PROBE_TAG);

    // Unpadded 37-byte probe must be refused for peer-to-peer hole punching!
    let short_probe = &probes1[0].1[..37];
    assert_eq!(
        d2.handle_udp_probe_or_pong(short_probe, d1_addr),
        DirectUdpOutcome::Ignored
    );

    match d1.handle_udp_probe_or_pong(&replies2[0].1, d2_ext) {
        DirectUdpOutcome::DirectConfirmed {
            peer_id,
            endpoint,
            is_new,
        } => {
            assert_eq!(peer_id, 2);
            assert_eq!(endpoint, d2_ext);
            assert!(is_new);
        }
        other => panic!("expected DirectConfirmed, got {other:?}"),
    }
    assert_eq!(d1.direct_endpoint(2), Some(d2_ext));

    // d1 answers d2's immediate reverse Probe with a Pong, confirming d2's direct path too!
    let replies1 = match d1.handle_udp_probe_or_pong(&replies2[1].1, d2_ext) {
        DirectUdpOutcome::SendPackets(v) => v,
        other => panic!("expected Pong reply from d1, got {other:?}"),
    };
    assert_eq!(replies1.len(), 1);
    assert_eq!(replies1[0].1[0], PONG_TAG);
    assert!(matches!(
        d2.handle_udp_probe_or_pong(&replies1[0].1, d1_addr),
        DirectUdpOutcome::DirectConfirmed { peer_id: 1, endpoint, is_new: true } if endpoint == d1_addr
    ));
    assert_eq!(d2.direct_endpoint(1), Some(d1_addr));
}

#[test]
fn only_devices_behind_a_nat_send_openers() {
    let at = |ip: [u8; 4], port| IpPort::Ipv4 { ip, port };
    let own = [at([10, 0, 0, 2], 40001), at([198, 51, 100, 7], 40001)];
    assert!(!behind_nat(Some(&at([198, 51, 100, 7], 40001)), &own, false));
    assert!(behind_nat(Some(&at([203, 0, 113, 2], 40001)), &own, false));
    assert!(behind_nat(Some(&at([203, 0, 113, 2], 40001)), &own, true));
    // Not known yet: only a node is sure to be reachable at its own address.
    assert!(behind_nat(None, &own, false));
    assert!(!behind_nat(None, &own, true));
}
