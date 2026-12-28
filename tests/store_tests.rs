use std::fs;

use ento::codec::Encode;
use ento::crypto::{SigningKey, generate_x25519, hash_labeled};
use ento::paxos::{AcceptorRecord, PaxosNode, PaxosStore, ProposerRecord};
use ento::psk::GenStore;
use ento::store::{DiskStore, NodeIdentity};
use ento::types::{
    Ballot, Block, Change, Device, Entry, EntryBody, Header, HostPort, KeySignature, Label,
    NodeEntry, PROTOCOL_VERSION, Policy, Ports, Prefix4, Record, RecordId, Root, Rule, Selector,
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
fn test_disk_store_crash_safe_roundtrip() {
    let dir = std::env::temp_dir().join(format!("ento-store-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);

    let admin = SigningKey::from_seed(b"disk-admin");
    let rec = SigningKey::from_seed(b"disk-rec");
    let node1 = SigningKey::from_seed(b"disk-node1");
    let (wg_priv, wg_pub) = generate_x25519();
    let t0 = 1_770_000_000i64;

    let root = Root {
        protocol: PROTOCOL_VERSION,
        admins: vec![admin.public_key().clone()],
        threshold: 1,
        nodes: vec![NodeEntry {
            device: 1,
            address: HostPort::Ipv4 { ip: [127, 0, 0, 1], port: 7777 },
        }],
        recovery: rec.public_key().clone(),
        ipv4: Prefix4::new([100, 111, 0, 0], 24).unwrap(),
        max_stale: 3600,
        relays: vec![],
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
            Change::Put { id: RecordId::Root, was: None, record: Record::Root(root) },
            Change::Put { id: RecordId::Policy, was: None, record: Record::Policy(policy) },
            Change::Put { id: RecordId::Device(0), was: None, record: Record::Device(dev1) },
        ],
    };
    let entry = sign_entry(body, &[&admin, &rec, &node1]);
    let genesis = Block {
        header: Header { height: 0, prev: [0u8; 48], time: t0, entry: entry.entry_hash() },
        entry,
    };

    {
        let mut store = DiskStore::open(&dir).unwrap();
        let ident = NodeIdentity::plain(1, &node1, &wg_priv);
        store.save_identity(&ident).unwrap();
        store.set_last_current(t0 + 42).unwrap();
        let kh = hash_labeled("key", b"peer-x");
        store.set_last_gen(kh, 12345).unwrap();
        store.save_acceptor(&AcceptorRecord {
            height: 1,
            head: genesis.id(),
            promised: Some(Ballot { round: 2, node: 1 }),
            accepted: None,
            accepted_at: None,
        }).unwrap();
        store.save_proposer(&ProposerRecord {
            height: 1,
            head: genesis.id(),
            round: 2,
            sent_accept: Some((Ballot { round: 2, node: 1 }, [0xAA; 48])),
        }).unwrap();
        let _node = PaxosNode::from_genesis(1, node1.clone(), store, genesis.clone()).unwrap();
    }

    // Reopen from disk after simulated restart
    let store2 = DiskStore::open(&dir).unwrap();
    let ident2 = store2.load_identity().unwrap();
    assert_eq!(ident2.device_id, 1);
    assert_eq!(ident2.wg_priv().unwrap(), wg_priv);
    assert_eq!(ident2.wg_pub().unwrap(), wg_pub);
    assert_eq!(store2.last_current(), t0 + 42);
    assert_eq!(store2.get_last_gen(&hash_labeled("key", b"peer-x")), 12345);
    assert_eq!(store2.load_acceptor().unwrap().unwrap().promised, Some(Ballot { round: 2, node: 1 }));
    assert_eq!(store2.load_proposer().unwrap().unwrap().round, 2);
    let node2 = PaxosNode::restart(1, ident2.device_key.as_ref().unwrap().to_signing_key().unwrap(), store2).unwrap();
    assert_eq!(node2.state.head, genesis.id());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_load_identity_rejects_unknown_fields_without_modifying_file() {
    let dir = std::env::temp_dir().join(format!(
        "ento-unknown-ident-field-test-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let node1 = SigningKey::generate();
    let (_, wg_priv) = generate_x25519();
    let base = NodeIdentity::plain(1, &node1, &wg_priv);

    let mut val = serde_json::to_value(&base).unwrap();
    val.as_object_mut()
        .unwrap()
        .insert("extra_key".into(), serde_json::json!("unexpected"));
    let original = serde_json::to_vec_pretty(&val).unwrap();
    let id_path = dir.join("identity.json");
    fs::write(&id_path, &original).unwrap();

    let store = DiskStore::open(&dir).unwrap();
    let err = store.load_identity().unwrap_err().to_string();
    assert!(
        err.contains("unknown field `extra_key`"),
        "unexpected error: {err}"
    );
    let after = fs::read(&id_path).unwrap();
    assert_eq!(after, original, "identity.json must stay byte-for-byte unchanged");

    let _ = fs::remove_dir_all(&dir);
}
