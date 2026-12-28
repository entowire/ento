use ento::blind_relay::{
    BlindRelayHub, RELAY_IDLE_DROP_SECS, RelayError, RelayFrame, client_build_attach,
    server_new_challenge, server_verify_attach,
};
use ento::codec::Encode;
use ento::crypto::{SigningKey, derive_join_pin, derive_join_wg, generate_x25519};
use ento::fabric::{
    FabricFrame, FrameReader, PeerIdentity, build_auth, build_synced_frame,
    verify_deferred_node_auth, verify_node_auth_on_client, verify_peer_auth_on_node,
};
use ento::ledger::State;
use ento::types::{
    Block, Change, Device, Entry, EntryBody, Grant, Header, HostPort, KeySignature, Label,
    NodeEntry, PROTOCOL_VERSION, Policy, Ports, Prefix4, Record, RecordId, RelayPacket, Root, Rule,
    Selector,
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

#[test]
fn test_fabric_framing_auth_sync_and_blind_relay() {
    let admin = SigningKey::from_seed(b"fab-admin");
    let rec = SigningKey::from_seed(b"fab-rec");
    let node1 = SigningKey::from_seed(b"fab-node1");
    let (_, node1_wg) = generate_x25519();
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
        relays: vec![HostPort::Ipv4 { ip: [203, 0, 113, 10], port: 443 }],
    };
    let policy = Policy {
        rules: vec![Rule {
            from: vec![Selector::Any],
            to: vec![Selector::Any],
            ports: vec![Ports::All],
        }],
    };
    let dev1 = Device {
        key: node1.public_key().clone(),
        wireguard: node1_wg,
        name: Label::new("node-1").unwrap(),
        tags: vec![],
        routes: vec![],
    };
    let body0 = EntryBody {
        network: [0u8; 48],
        time: t0,
        expires: t0 + 3600,
        changes: vec![
            Change::Put { id: RecordId::Root, was: None, record: Record::Root(root) },
            Change::Put { id: RecordId::Policy, was: None, record: Record::Policy(policy) },
            Change::Put { id: RecordId::Device(0), was: None, record: Record::Device(dev1) },
        ],
    };
    let e0 = sign_entry(body0, &[&admin, &rec, &node1]);
    let b0 = Block {
        header: Header { height: 0, prev: [0u8; 48], time: t0, entry: e0.entry_hash() },
        entry: e0,
    };
    let st0 = State::from_genesis(&b0).unwrap();

    // Open a Grant in block 1
    let seed = *b"fab-join-seed-01";
    let grant_sk = SigningKey::from_seed(&seed);
    let (_, grant_wg) = derive_join_wg(&seed);
    let pin = derive_join_pin(&seed, &st0.root_block);
    let grant = Grant {
        key: grant_sk.public_key().clone(),
        wireguard: grant_wg,
        pin,
        tags: vec![],
        expires: t0 + 500,
    };
    let gid = grant.key.key_hash();
    let body1 = EntryBody {
        network: st0.network,
        time: t0 + 10,
        expires: t0 + 100,
        changes: vec![Change::Put {
            id: RecordId::Grant(gid),
            was: None,
            record: Record::Grant(grant),
        }],
    };
    let e1 = sign_entry(body1, &[&admin, &grant_sk]);
    let b1 = Block {
        header: Header { height: 1, prev: st0.head, time: t0 + 11, entry: e1.entry_hash() },
        entry: e1,
    };
    let st1 = st0.apply_block(&b1).unwrap();

    // 1. Auth verification for node, joiner, wrong binding, and deferred joiner check
    let binding = [0xEEu8; 32];
    let join_auth = build_auth([0u8; 48], 0, &grant_sk, binding).unwrap();
    let node_auth = build_auth(st1.network, 1, &node1, binding).unwrap();

    // Stream framing roundtrip
    let mut reader = FrameReader::default();
    let wire_a = FabricFrame::Auth(join_auth.clone()).to_wire().unwrap();
    let wire_b = build_synced_frame(7, 0, &[(b0.clone(), None)], t0 + 20)
        .to_wire()
        .unwrap();
    reader.push(&wire_a[..10]);
    assert!(reader.next_body().unwrap().is_none());
    reader.push(&wire_a[10..]);
    reader.push(&wire_b);
    let f1 = FabricFrame::from_body(&reader.next_body().unwrap().unwrap()).unwrap();
    let f2 = FabricFrame::from_body(&reader.next_body().unwrap().unwrap()).unwrap();
    assert_eq!(f1, FabricFrame::Auth(join_auth.clone()));
    assert!(matches!(f2, FabricFrame::Synced { req: 7, height: 0, .. }));

    // Node verifies joiner Auth
    assert_eq!(
        verify_peer_auth_on_node(&join_auth, &binding, &st1, t0 + 20).unwrap(),
        PeerIdentity::Joiner {
            grant_id: gid,
            grant_key: grant_sk.public_key().clone(),
        }
    );
    // Expired grant refused on Auth
    assert!(verify_peer_auth_on_node(&join_auth, &binding, &st1, t0 + 501).is_err());
    // Wrong TLS binding refused (MITM relay attack)
    assert!(verify_peer_auth_on_node(&join_auth, &[0x11u8; 32], &st1, t0 + 20).is_err());

    // Client verifies node Auth directly & deferred (joiner)
    verify_node_auth_on_client(&node_auth, &binding, &st1.network, 1, &st1).unwrap();
    assert_eq!(
        verify_deferred_node_auth(&node_auth, &binding, &node1_wg, &st1).unwrap(),
        1
    );
    // Wrong invite WG key refused!
    assert!(verify_deferred_node_auth(&node_auth, &binding, &grant_wg, &st1).is_err());

    // 2. Blind third-party relay: Hello -> Attach -> self-Packet echo -> peer forwarding -> 60 s idle drop
    let (ch_priv, hello) = server_new_challenge();
    let (cli_a_priv, cli_a_pub) = generate_x25519();
    let (cli_b_priv, cli_b_pub) = generate_x25519();
    let exp_a = [0x11u8; 32];
    let exp_b = [0x22u8; 32];

    let attach_a = client_build_attach(&hello, &cli_a_priv, &cli_a_pub, &exp_a).unwrap();
    let attach_b = client_build_attach(&hello, &cli_b_priv, &cli_b_pub, &exp_b).unwrap();

    // Wire roundtrip for RelayFrame
    let w = RelayFrame::Attach(attach_a.clone()).to_wire().unwrap();
    assert_eq!(
        RelayFrame::from_body(&w[4..]).unwrap(),
        RelayFrame::Attach(attach_a.clone())
    );

    // Server verifies Attach; wrong exporter (cross-relay forwarding) refused!
    assert_eq!(
        server_verify_attach(&ch_priv, &hello.challenge, &attach_a, &exp_a).unwrap(),
        cli_a_pub
    );
    assert!(matches!(
        server_verify_attach(&ch_priv, &hello.challenge, &attach_a, &exp_b),
        Err(RelayError::BadAttachMac)
    ));
    assert_eq!(
        server_verify_attach(&ch_priv, &hello.challenge, &attach_b, &exp_b).unwrap(),
        cli_b_pub
    );

    let mut hub = BlindRelayHub::default();
    assert_eq!(hub.attach(cli_a_pub, 100, t0), None);
    assert_eq!(hub.attach(cli_b_pub, 200, t0), None);

    // Self-Packet echo (empty packet comes straight back to session 100)
    let (dest, echoed) = hub
        .route(
            cli_a_pub,
            100,
            RelayPacket { tunnel: 1, peer: cli_a_pub, packet: vec![] },
            t0 + 1,
        )
        .unwrap();
    assert_eq!(dest, 100);
    assert_eq!(echoed.peer, cli_a_pub);
    assert!(echoed.packet.is_empty());

    // Forward data packet A -> B (peer rewritten to A)
    let (dest, fwd) = hub
        .route(
            cli_a_pub,
            100,
            RelayPacket { tunnel: 2, peer: cli_b_pub, packet: vec![4, 1, 2, 3] },
            t0 + 2,
        )
        .unwrap();
    assert_eq!(dest, 200);
    assert_eq!(fwd.peer, cli_a_pub);
    assert_eq!(fwd.packet, vec![4, 1, 2, 3]);

    // Idle > 60 s drops B (last seen at t0), keeps A (last seen at t0 + 2)
    let dropped = hub.expire_idle(t0 + RELAY_IDLE_DROP_SECS + 1);
    assert_eq!(dropped, vec![200]);
}
