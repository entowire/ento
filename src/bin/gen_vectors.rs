use std::fs;
use std::path::Path;

use ento::codec::Encode;
use ento::crypto::{
    SigningKey, derive_join_pin, derive_join_wg, derive_psk, derive_punch_key,
    kem_encapsulate, kem_generate, relay_attach_mac, ula_ipv6, x25519_dh,
    x25519_public,
};
use ento::ledger::{State, verify_join_pin};
use ento::types::{
    Auth, AuthBody, Ballot, Block, Certificate, Change, Device, Entry, EntryBody, Grant, Header,
    HostPort, Invite, IpPort, KeyOffer, KeyReply, KeySignature, Label, NodeEntry, NodeVote,
    PROTOCOL_VERSION, PeerPayload, Policy, Ports, Prefix, Prefix4, Punch, Record, RecordId,
    RelayAttach, RelayHello, RelayPacket, Root, Rule, Selector, Via, encode_pong, encode_probe,
    encode_vote_value,
};
use serde_json::json;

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

fn certify_block(
    prev_state: &State,
    block: &Block,
    ballot: Ballot,
    voters: &[(u32, &SigningKey)],
) -> Certificate {
    let bid = block.id();
    let mut votes: Vec<NodeVote> = voters
        .iter()
        .map(|&(node, sk)| {
            let val = encode_vote_value(&prev_state.network, block.header.height, ballot, &bid, node);
            NodeVote {
                node,
                sig: sk.sign_deterministic("vote", &val).unwrap(),
            }
        })
        .collect();
    votes.sort_by_key(|v| v.node);
    Certificate { ballot, votes }
}

fn wg_from_tag(tag: u8) -> ([u8; 32], [u8; 32]) {
    let mut priv_k = [0u8; 32];
    priv_k[0] = tag;
    priv_k[31] = tag;
    (priv_k, x25519_public(&priv_k))
}

fn main() {
    let admin1 = SigningKey::from_seed(b"ento-vector-admin-1");
    let admin2 = SigningKey::from_seed(b"ento-vector-admin-2");
    let recovery1 = SigningKey::from_seed(b"ento-vector-recovery-1");
    let recovery2 = SigningKey::from_seed(b"ento-vector-recovery-2");
    let node1_sk = SigningKey::from_seed(b"ento-vector-node-1");
    let node2_sk = SigningKey::from_seed(b"ento-vector-node-2");
    let node4_sk = SigningKey::from_seed(b"ento-vector-node-4");
    let laptop_sk = SigningKey::from_seed(b"ento-vector-laptop");

    let (_, node1_wg) = wg_from_tag(0x11);
    let (_, node2_wg) = wg_from_tag(0x22);
    let (_, node4_wg) = wg_from_tag(0x44);
    let (laptop_wg_priv, laptop_wg) = wg_from_tag(0x33);

    let invite_seed: [u8; 16] = *b"ento-invite-0001";
    let grant1_sk = SigningKey::from_seed(&invite_seed);
    let (_, grant1_wg) = derive_join_wg(&invite_seed);

    let invite2_seed: [u8; 16] = *b"ento-invite-0002";
    let grant2_sk = SigningKey::from_seed(&invite2_seed);
    let (_, grant2_wg) = derive_join_wg(&invite2_seed);

    let relay_addr = HostPort::Name {
        name: "relay1.example.com".to_string(),
        port: 443,
    };

    let root0 = Root {
        protocol: PROTOCOL_VERSION,
        admins: vec![admin1.public_key().clone(), admin2.public_key().clone()],
        threshold: 1,
        nodes: vec![
            NodeEntry {
                device: 1,
                address: HostPort::Ipv4 {
                    ip: [198, 51, 100, 1],
                    port: 7777,
                },
            },
            NodeEntry {
                device: 2,
                address: HostPort::Ipv4 {
                    ip: [198, 51, 100, 2],
                    port: 7777,
                },
            },
        ],
        recovery: recovery1.public_key().clone(),
        ipv4: Prefix4::new([100, 111, 0, 0], 24).unwrap(),
        max_stale: 3600,
        relays: vec![relay_addr.clone()],
    };

    let policy0 = Policy {
        rules: vec![Rule {
            from: vec![Selector::Any],
            to: vec![Selector::Any],
            ports: vec![Ports::All],
        }],
    };

    let dev1 = Device {
        key: node1_sk.public_key().clone(),
        wireguard: node1_wg,
        name: Label::new("node-1").unwrap(),
        tags: vec![Label::new("infra").unwrap()],
        routes: vec![],
    };
    let dev2 = Device {
        key: node2_sk.public_key().clone(),
        wireguard: node2_wg,
        name: Label::new("node-2").unwrap(),
        tags: vec![Label::new("infra").unwrap()],
        routes: vec![],
    };

    // Block 0: Genesis
    let t0 = 1_770_000_000i64;
    let body0 = EntryBody {
        network: [0u8; 48],
        time: t0,
        expires: t0 + 3600,
        changes: vec![
            Change::Put {
                id: RecordId::Root,
                was: None,
                record: Record::Root(root0.clone()),
            },
            Change::Put {
                id: RecordId::Policy,
                was: None,
                record: Record::Policy(policy0.clone()),
            },
            Change::Put {
                id: RecordId::Device(0),
                was: None,
                record: Record::Device(dev1.clone()),
            },
            Change::Put {
                id: RecordId::Device(0),
                was: None,
                record: Record::Device(dev2.clone()),
            },
        ],
    };
    let entry0 = sign_entry(body0, &[&admin1, &admin2, &recovery1, &node1_sk, &node2_sk]);
    let block0 = Block {
        header: Header {
            height: 0,
            prev: [0u8; 48],
            time: t0,
            entry: entry0.entry_hash(),
        },
        entry: entry0,
    };
    let st0 = State::from_genesis(&block0).expect("genesis valid");
    let net = st0.network;

    // Block 1: Open two Grants (grant1 for laptop join, grant2 to test admin-removal drop in block 4)
    let pin1 = derive_join_pin(&invite_seed, &st0.root_block);
    let grant1 = Grant {
        key: grant1_sk.public_key().clone(),
        wireguard: grant1_wg,
        pin: pin1,
        tags: vec![Label::new("staff").unwrap()],
        expires: t0 + 86_400,
    };
    let grant1_id = grant1.key.key_hash();

    let pin2 = derive_join_pin(&invite2_seed, &st0.root_block);
    let grant2 = Grant {
        key: grant2_sk.public_key().clone(),
        wireguard: grant2_wg,
        pin: pin2,
        tags: vec![Label::new("temp").unwrap()],
        expires: t0 + 86_400,
    };
    let grant2_id = grant2.key.key_hash();

    let body1 = EntryBody {
        network: net,
        time: t0 + 10,
        expires: t0 + 3610,
        changes: vec![
            Change::Put {
                id: RecordId::Grant(grant1_id),
                was: None,
                record: Record::Grant(grant1.clone()),
            },
            Change::Put {
                id: RecordId::Grant(grant2_id),
                was: None,
                record: Record::Grant(grant2.clone()),
            },
        ],
    };
    let entry1 = sign_entry(body1, &[&admin1, &grant1_sk, &grant2_sk]);
    let block1 = Block {
        header: Header {
            height: 1,
            prev: st0.head,
            time: t0 + 12,
            entry: entry1.entry_hash(),
        },
        entry: entry1,
    };
    let cert1 = certify_block(
        &st0,
        &block1,
        Ballot { round: 1, node: 1 },
        &[(1, &node1_sk), (2, &node2_sk)],
    );
    st0.verify_certificate(&block1, Some(&cert1)).unwrap();
    let st1 = st0.apply_block(&block1).expect("block1 valid");

    // Block 2: Join laptop (device 3)
    let dev3 = Device {
        key: laptop_sk.public_key().clone(),
        wireguard: laptop_wg,
        name: Label::new("laptop").unwrap(),
        tags: vec![Label::new("staff").unwrap()],
        routes: vec![],
    };
    let grant1_was = Record::Grant(grant1.clone()).record_hash(RecordId::Grant(grant1_id));
    let body2 = EntryBody {
        network: net,
        time: t0 + 20,
        expires: t0 + 3620,
        changes: vec![
            Change::Put {
                id: RecordId::Device(0),
                was: None,
                record: Record::Device(dev3.clone()),
            },
            Change::Delete {
                id: RecordId::Grant(grant1_id),
                was: grant1_was,
            },
        ],
    };
    let entry2 = sign_entry(body2, &[&grant1_sk, &laptop_sk]);
    let block2 = Block {
        header: Header {
            height: 2,
            prev: st1.head,
            time: t0 + 21,
            entry: entry2.entry_hash(),
        },
        entry: entry2,
    };
    let cert2 = certify_block(
        &st1,
        &block2,
        Ballot { round: 1, node: 2 },
        &[(1, &node1_sk), (2, &node2_sk)],
    );
    st1.verify_certificate(&block2, Some(&cert2)).unwrap();
    let st2 = st1.apply_block(&block2).expect("block2 valid");

    // Block 3: Add route on laptop + richer Policy
    let mut dev3_routed = dev3.clone();
    dev3_routed.routes = vec![Prefix::V4(Prefix4::new([10, 20, 0, 0], 16).unwrap())];
    let dev3_was = Record::Device(dev3.clone()).record_hash(RecordId::Device(3));
    let policy1 = Policy {
        rules: vec![
            Rule {
                from: vec![Selector::Tag(Label::new("staff").unwrap())],
                to: vec![
                    Selector::Device(1),
                    Selector::Prefix(Prefix::V4(Prefix4::new([10, 20, 0, 0], 16).unwrap())),
                ],
                ports: vec![
                    Ports::Tcp { low: 22, high: 22 },
                    Ports::Udp { low: 53, high: 53 },
                    Ports::Icmp,
                ],
            },
            Rule {
                from: vec![Selector::Device(3)],
                to: vec![Selector::Internet],
                ports: vec![Ports::All],
            },
        ],
    };
    let pol0_was = Record::Policy(st2.policy.clone()).record_hash(RecordId::Policy);
    let body3 = EntryBody {
        network: net,
        time: t0 + 30,
        expires: t0 + 3630,
        changes: vec![
            Change::Put {
                id: RecordId::Device(3),
                was: Some(dev3_was),
                record: Record::Device(dev3_routed),
            },
            Change::Put {
                id: RecordId::Policy,
                was: Some(pol0_was),
                record: Record::Policy(policy1),
            },
        ],
    };
    let entry3 = sign_entry(body3, &[&admin1]);
    let block3 = Block {
        header: Header {
            height: 3,
            prev: st2.head,
            time: t0 + 31,
            entry: entry3.entry_hash(),
        },
        entry: entry3,
    };
    let cert3 = certify_block(
        &st2,
        &block3,
        Ballot { round: 2, node: 1 },
        &[(1, &node1_sk), (2, &node2_sk)],
    );
    st2.verify_certificate(&block3, Some(&cert3)).unwrap();
    let st3 = st2.apply_block(&block3).expect("block3 valid");

    // Block 4: Put(Root) removing admin2 -> automatically drops open grant2!
    let mut root1 = st3.root.clone();
    root1.admins = vec![admin1.public_key().clone()];
    let root0_was = Record::Root(st3.root.clone()).record_hash(RecordId::Root);
    let body4 = EntryBody {
        network: net,
        time: t0 + 40,
        expires: t0 + 3640,
        changes: vec![Change::Put {
            id: RecordId::Root,
            was: Some(root0_was),
            record: Record::Root(root1),
        }],
    };
    let entry4 = sign_entry(body4, &[&admin1]);
    let block4 = Block {
        header: Header {
            height: 4,
            prev: st3.head,
            time: t0 + 41,
            entry: entry4.entry_hash(),
        },
        entry: entry4,
    };
    let cert4 = certify_block(
        &st3,
        &block4,
        Ballot { round: 1, node: 1 },
        &[(1, &node1_sk), (2, &node2_sk)],
    );
    st3.verify_certificate(&block4, Some(&cert4)).unwrap();
    let st4 = st3.apply_block(&block4).expect("block4 valid");
    assert!(st4.grants.is_empty(), "removing admin2 must drop grant2");

    // Block 5: Recover adding new node 4 and rotating recovery key (no certificate)
    let dev4 = Device {
        key: node4_sk.public_key().clone(),
        wireguard: node4_wg,
        name: Label::new("node-4").unwrap(),
        tags: vec![],
        routes: vec![],
    };
    let mut root_rec = st4.root.clone();
    root_rec.nodes = vec![NodeEntry {
        device: 4,
        address: HostPort::Ipv4 {
            ip: [198, 51, 100, 4],
            port: 7777,
        },
    }];
    root_rec.recovery = recovery2.public_key().clone();
    let body5 = EntryBody {
        network: net,
        time: t0 + 50,
        expires: t0 + 3650,
        changes: vec![
            Change::Put {
                id: RecordId::Device(0),
                was: None,
                record: Record::Device(dev4),
            },
            Change::Recover {
                after: st4.head,
                root: root_rec,
            },
        ],
    };
    let entry5 = sign_entry(body5, &[&recovery1, &node4_sk, &recovery2]);
    let block5 = Block {
        header: Header {
            height: 5,
            prev: st4.head,
            time: t0 + 50,
            entry: entry5.entry_hash(),
        },
        entry: entry5,
    };
    st4.verify_certificate(&block5, None).unwrap();
    let st5 = st4.apply_block(&block5).expect("block5 Recover valid");

    let chain = vec![
        block0.clone(),
        block1.clone(),
        block2.clone(),
        block3.clone(),
        block4.clone(),
        block5.clone(),
    ];
    assert!(verify_join_pin(&invite_seed, &pin1, &chain));

    // Invite URL vector
    let invite = Invite {
        node: HostPort::Ipv4 {
            ip: [198, 51, 100, 1],
            port: 7777,
        },
        seed: invite_seed,
        node_wg: node1_wg,
        relays: vec![relay_addr.clone()],
    };
    let invite_url = invite.to_url();
    assert_eq!(Invite::from_url(&invite_url).unwrap(), invite);

    // Auth, KeyOffer, KeyReply, Punch, PSK vectors
    let binding = [0xABu8; 32];
    let auth_body = AuthBody {
        version: PROTOCOL_VERSION,
        network: net,
        device: 3,
        grant: None,
        binding,
    };
    let auth = Auth {
        sig: laptop_sk
            .sign_deterministic("auth", &auth_body.to_bytes())
            .unwrap(),
        body: auth_body,
    };

    let (dk, ek_bytes) = kem_generate();
    let via_laptop = Via {
        node: 1,
        blind: Some(relay_addr.clone()),
    };
    let via_node = Via {
        node: 1,
        blind: None,
    };
    let mut offer = KeyOffer {
        network: net,
        from: 1,
        to: 3,
        generation: (t0 + 100) as u64,
        via: via_node.clone(),
        kem: ek_bytes,
        sig: laptop_sk.sign_deterministic("offer", b"placeholder").unwrap(),
    };
    offer.sig = node1_sk
        .sign_deterministic("offer", &offer.body_bytes())
        .unwrap();
    let offer_hash = offer.offer_hash();
    let (ct_bytes, ss_enc) = kem_encapsulate(&offer.kem).unwrap();
    let ss_dec = ento::crypto::kem_decapsulate(&dk, &ct_bytes);
    assert_eq!(ss_enc, ss_dec);

    let mut reply = KeyReply {
        network: net,
        offer: offer_hash,
        via: via_laptop.clone(),
        ct: ct_bytes,
        sig: laptop_sk.sign_deterministic("reply", b"placeholder").unwrap(),
    };
    reply.sig = laptop_sk
        .sign_deterministic("reply", &reply.body_bytes())
        .unwrap();
    let reply_hash = reply.reply_hash();
    let psk = derive_psk(&net, &ss_enc, &offer_hash, &reply_hash);

    let mut punch = Punch {
        network: net,
        from: 1,
        to: 3,
        time: t0 + 101,
        via: via_node,
        token: [0x55u8; 16],
        candidates: vec![IpPort::Ipv4 {
            ip: [198, 51, 100, 1],
            port: 51820,
        }],
        sig: node1_sk.sign_deterministic("punch", b"placeholder").unwrap(),
    };
    punch.sig = node1_sk
        .sign_deterministic("punch", &punch.body_bytes())
        .unwrap();

    // Probe / Pong vectors
    let (punch_tag, punch_key) = derive_punch_key(&net, &[0x55u8; 16], &[0x66u8; 16]);
    let nonce = [0x77u8; 12];
    let probe_unpadded = encode_probe(&punch_tag, &nonce, false, &punch_key, 0);
    let probe_padded = encode_probe(&punch_tag, &nonce, true, &punch_key, 0);
    let pong_padded = encode_pong(
        &punch_tag,
        &nonce,
        &IpPort::Ipv4 {
            ip: [203, 0, 113, 9],
            port: 40000,
        },
        true,
        &punch_key,
        1,
    );

    // Blind relay Attach vector
    let (challenge_priv, challenge_pub) = wg_from_tag(0x99);
    let relay_exp = [0xCDu8; 32];
    let shared_c = x25519_dh(&laptop_wg_priv, &challenge_pub).unwrap();
    let shared_r = x25519_dh(&challenge_priv, &laptop_wg).unwrap();
    assert_eq!(shared_c, shared_r);
    let attach_mac = relay_attach_mac(&shared_c, &laptop_wg, &challenge_pub, &relay_exp);
    let relay_hello = RelayHello {
        version: 1,
        challenge: challenge_pub,
    };
    let relay_attach = RelayAttach {
        key: laptop_wg,
        mac: attach_mac,
    };
    let relay_pkt = RelayPacket {
        tunnel: 2,
        peer: node1_wg,
        packet: vec![1, 2, 3, 4],
    };

    let doc = json!({
        "spec_sha256": "3a047a7b50967d75d5f489076851bce5cb007cc0b3dfd2bf807f9b72753fdbbd",
        "network": hex::encode(net),
        "ula_dev1": ula_ipv6(&net, 1).to_string(),
        "ula_dev3": ula_ipv6(&net, 3).to_string(),
        "invite": {
            "seed": hex::encode(invite_seed),
            "node_wg": hex::encode(node1_wg),
            "grant_wg": hex::encode(grant1_wg),
            "grant_pin": hex::encode(pin1),
            "url": invite_url,
        },
        "blocks": [
            {
                "height": 0,
                "desc": "Genesis: 2 admins (threshold 1), 2 nodes, 1 blind relay, default Allow-All policy",
                "block_id": hex::encode(block0.id()),
                "entry_id": hex::encode(block0.entry.body.id()),
                "entry_hash": hex::encode(block0.entry.entry_hash()),
                "block_hex": hex::encode(block0.to_bytes()),
                "cert_hex": null,
                "next_device": st0.next_device,
                "root_block": hex::encode(st0.root_block),
            },
            {
                "height": 1,
                "desc": "Open two Grants (grant1 for laptop join, grant2 to verify admin-removal drop)",
                "block_id": hex::encode(block1.id()),
                "entry_id": hex::encode(block1.entry.body.id()),
                "entry_hash": hex::encode(block1.entry.entry_hash()),
                "block_hex": hex::encode(block1.to_bytes()),
                "cert_hex": hex::encode(cert1.to_bytes()),
                "next_device": st1.next_device,
                "root_block": hex::encode(st1.root_block),
            },
            {
                "height": 2,
                "desc": "Join laptop as device 3 (Put Device{0} + Delete Grant)",
                "block_id": hex::encode(block2.id()),
                "entry_id": hex::encode(block2.entry.body.id()),
                "entry_hash": hex::encode(block2.entry.entry_hash()),
                "block_hex": hex::encode(block2.to_bytes()),
                "cert_hex": hex::encode(cert2.to_bytes()),
                "next_device": st2.next_device,
                "root_block": hex::encode(st2.root_block),
            },
            {
                "height": 3,
                "desc": "Add subnet route 10.20.0.0/16 on laptop + update Policy (Tag/Device/Prefix/Internet/Tcp/Udp/Icmp)",
                "block_id": hex::encode(block3.id()),
                "entry_id": hex::encode(block3.entry.body.id()),
                "entry_hash": hex::encode(block3.entry.entry_hash()),
                "block_hex": hex::encode(block3.to_bytes()),
                "cert_hex": hex::encode(cert3.to_bytes()),
                "next_device": st3.next_device,
                "root_block": hex::encode(st3.root_block),
            },
            {
                "height": 4,
                "desc": "Put Root removing admin2 (drops open grant2)",
                "block_id": hex::encode(block4.id()),
                "entry_id": hex::encode(block4.entry.body.id()),
                "entry_hash": hex::encode(block4.entry.entry_hash()),
                "block_hex": hex::encode(block4.to_bytes()),
                "cert_hex": hex::encode(cert4.to_bytes()),
                "next_device": st4.next_device,
                "root_block": hex::encode(st4.root_block),
            },
            {
                "height": 5,
                "desc": "Recover onto new node 4 (Put Device{0} + Recover rotating recovery key, no cert)",
                "block_id": hex::encode(block5.id()),
                "entry_id": hex::encode(block5.entry.body.id()),
                "entry_hash": hex::encode(block5.entry.entry_hash()),
                "block_hex": hex::encode(block5.to_bytes()),
                "cert_hex": null,
                "next_device": st5.next_device,
                "root_block": hex::encode(st5.root_block),
            },
        ],
        "fabric": {
            "auth_hex": hex::encode(auth.to_bytes()),
            "key_offer_hex": hex::encode(PeerPayload::KeyOffer(offer).to_bytes()),
            "offer_hash": hex::encode(offer_hash),
            "key_reply_hex": hex::encode(PeerPayload::KeyReply(reply).to_bytes()),
            "reply_hash": hex::encode(reply_hash),
            "kem_ss": hex::encode(ss_enc),
            "psk": hex::encode(psk),
            "punch_hex": hex::encode(PeerPayload::Punch(punch).to_bytes()),
        },
        "direct": {
            "token_low": hex::encode([0x55u8; 16]),
            "token_high": hex::encode([0x66u8; 16]),
            "tag": hex::encode(punch_tag),
            "key": hex::encode(punch_key),
            "nonce": hex::encode(nonce),
            "probe_unpadded_hex": hex::encode(probe_unpadded),
            "probe_padded_hex": hex::encode(probe_padded),
            "pong_padded_hex": hex::encode(pong_padded),
        },
        "blind_relay": {
            "hello_hex": hex::encode(relay_hello.to_bytes()),
            "attach_hex": hex::encode(relay_attach.to_bytes()),
            "packet_hex": hex::encode(relay_pkt.to_bytes()),
            "tls_exporter": hex::encode(relay_exp),
            "shared_secret": hex::encode(shared_c),
        },
    });

    let out_dir = Path::new("vectors");
    fs::create_dir_all(out_dir).unwrap();
    let out_path = out_dir.join("vectors.json");
    fs::write(&out_path, serde_json::to_string_pretty(&doc).unwrap()).unwrap();
    println!("Wrote {} (network={})", out_path.display(), hex::encode(&net[..8]));
}
