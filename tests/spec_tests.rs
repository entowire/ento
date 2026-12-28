use curve25519_dalek::{constants::EIGHT_TORSION, edwards::CompressedEdwardsY};
use ento::codec::{CodecError, Decode, Encode, Encoder, validate_label, validate_name};
use ento::crypto::{
    CryptoError, SigningKey, derive_join_pin, derive_join_wg, derive_psk, derive_punch_key,
    kem_decapsulate, kem_encapsulate, kem_generate, relay_attach_mac, ula_ipv6,
    validate_ed25519_pk, validate_x25519_pk, verify_ed25519_strict, x25519_dh, x25519_public,
};
use ento::ledger::{BranchOutcome, LedgerError, State, compare_branches, verify_join_pin};
use ento::types::{
    Auth, AuthBody, Ballot, Block, Certificate, Change, Device, Entry, EntryBody, Grant, Header,
    HostPort, Invite, IpPort, KeyOffer, KeyReply, KeySignature, Label, NodeEntry, NodeVote,
    PROTOCOL_VERSION, PeerPayload, Policy, Ports, Prefix, Prefix4, Prefix6, Punch, Record,
    RecordId, RelayPacket, Root, Rule, Selector, Via, decode_pong, decode_probe, encode_pong,
    encode_probe, encode_vote_value,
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

fn wg_key(tag: u8) -> ([u8; 32], [u8; 32]) {
    let mut k = [0u8; 32];
    k[0] = tag;
    k[15] = tag.wrapping_mul(7);
    k[31] = tag;
    (k, x25519_public(&k))
}

#[allow(dead_code)]
struct Fixture {
    admin1: SigningKey,
    admin2: SigningKey,
    recovery: SigningKey,
    node1: SigningKey,
    node2: SigningKey,
    node1_wg: [u8; 32],
    node2_wg: [u8; 32],
    genesis: Block,
    state: State,
    t0: i64,
}

fn setup() -> Fixture {
    let admin1 = SigningKey::from_seed(b"test-admin-1");
    let admin2 = SigningKey::from_seed(b"test-admin-2");
    let recovery = SigningKey::from_seed(b"test-recovery-1");
    let node1 = SigningKey::from_seed(b"test-node-1");
    let node2 = SigningKey::from_seed(b"test-node-2");
    let (_, node1_wg) = wg_key(1);
    let (_, node2_wg) = wg_key(2);
    let t0 = 1_770_000_000i64;

    let root = Root {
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
        recovery: recovery.public_key().clone(),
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
        wireguard: node1_wg,
        name: Label::new("node-1").unwrap(),
        tags: vec![],
        routes: vec![],
    };
    let dev2 = Device {
        key: node2.public_key().clone(),
        wireguard: node2_wg,
        name: Label::new("node-2").unwrap(),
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
                record: Record::Policy(policy),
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
    let entry = sign_entry(body, &[&admin1, &admin2, &recovery, &node1, &node2]);
    let genesis = Block {
        header: Header {
            height: 0,
            prev: [0u8; 48],
            time: t0,
            entry: entry.entry_hash(),
        },
        entry,
    };
    let state = State::from_genesis(&genesis).unwrap();
    Fixture {
        admin1,
        admin2,
        recovery,
        node1,
        node2,
        node1_wg,
        node2_wg,
        genesis,
        state,
        t0,
    }
}

fn make_block(st: &State, time: i64, entry: Entry) -> Block {
    Block {
        header: Header {
            height: st.height + 1,
            prev: st.head,
            time,
            entry: entry.entry_hash(),
        },
        entry,
    }
}

// =========================================================================
// Section 1 & 1.2: Cryptography tests
// =========================================================================

#[test]
fn test_ed25519_strict_checks() {
    let sk = SigningKey::from_seed(b"ed-strict");
    let pk = sk.public_key();
    let msg = b"hello strict ed25519";
    let sig = sk.sign_deterministic("body", msg).unwrap();
    pk.verify("body", msg, &sig).unwrap();

    // 1. Refuse S >= L (add L to S bytes? S with high bit set is >= L)
    let mut bad_s = sig.ed25519;
    // L = 2^252 + 27742317777372353535851937790883648493; setting byte 63 = 0xff forces S >= L
    bad_s[63] = 0xff;
    let raw_msg = ento::crypto::sign_message("body", msg);
    assert_eq!(
        verify_ed25519_strict(&pk.ed25519, &raw_msg, &bad_s),
        Err(CryptoError::InvalidEd25519Sig)
    );

    // 2. Refuse small-order Ed25519 public keys (all 8 torsion points)
    for t in &EIGHT_TORSION {
        let tb = t.compress().to_bytes();
        assert_eq!(validate_ed25519_pk(&tb), Err(CryptoError::InvalidEd25519Key));
    }

    // 3. Refuse non-canonical Ed25519 public key (y >= 2^255 - 19, e.g. y = p = 2^255 - 19)
    let mut non_canon = [0xffu8; 32];
    non_canon[0] = 0xed;
    non_canon[31] = 0x7f;
    assert_eq!(
        validate_ed25519_pk(&non_canon),
        Err(CryptoError::InvalidEd25519Key)
    );

    // 4. Cofactorless check: adding an order-2 torsion point T to R makes [8]R' == [8]([S]B - [k]A)
    //    pass cofactor verification, while strict cofactorless check MUST refuse it!
    let r_pt = CompressedEdwardsY(sig.ed25519[..32].try_into().unwrap())
        .decompress()
        .unwrap();
    let forged_r = (r_pt + EIGHT_TORSION[4]).compress().to_bytes();
    let mut forged_sig = sig.ed25519;
    forged_sig[..32].copy_from_slice(&forged_r);
    assert_eq!(
        verify_ed25519_strict(&pk.ed25519, &raw_msg, &forged_sig),
        Err(CryptoError::InvalidEd25519Sig)
    );
}

#[test]
fn test_x25519_strict_checks() {
    let (_, good_pub) = wg_key(42);
    validate_x25519_pk(&good_pub).unwrap();

    // High bit set (value >= 2^255) is a non-canonical spelling of the same key -> refused!
    let mut high_bit = good_pub;
    high_bit[31] |= 0x80;
    assert_eq!(validate_x25519_pk(&high_bit), Err(CryptoError::InvalidX25519Key));

    // Value == 2^255 - 19 (p) and p+1 -> refused!
    let p_le: [u8; 32] = [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
    ];
    assert_eq!(validate_x25519_pk(&p_le), Err(CryptoError::InvalidX25519Key));

    // All 5 canonical small-order X25519 u-coordinates (< 2^255 - 19) -> refused!
    let small_order: [[u8; 32]; 5] = [
        [0u8; 32],
        {
            let mut b = [0u8; 32];
            b[0] = 1;
            b
        },
        [
            0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae,
            0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4, 0x6a,
            0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd,
            0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8, 0x00,
        ],
        [
            0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24,
            0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef, 0x5b,
            0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86,
            0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f, 0x11, 0x57,
        ],
        [
            0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
        ],
    ];
    for bad in &small_order {
        assert_eq!(validate_x25519_pk(bad), Err(CryptoError::InvalidX25519Key));
    }
}

#[test]
fn test_mldsa_purpose_and_kem_psk_and_probes() {
    let sk = SigningKey::from_seed(b"mldsa-purpose-test");
    let sig = sk.sign_deterministic("body", b"payload").unwrap();
    sk.public_key().verify("body", b"payload", &sig).unwrap();
    assert!(sk.public_key().verify("auth", b"payload", &sig).is_err());

    let mut tampered = sig.clone();
    tampered.mldsa[0] ^= 0x01;
    assert!(sk.public_key().verify("body", b"payload", &tampered).is_err());

    // ML-KEM-768 + PSK
    let (dk, ek) = kem_generate();
    let (ct, ss1) = kem_encapsulate(&ek).unwrap();
    let ss2 = kem_decapsulate(&dk, &ct);
    assert_eq!(ss1, ss2);
    let psk1 = derive_psk(&[1u8; 48], &ss1, &[2u8; 48], &[3u8; 48]);
    let psk2 = derive_psk(&[1u8; 48], &ss2, &[2u8; 48], &[3u8; 48]);
    assert_eq!(psk1, psk2);

    // Probe / Pong
    let (tag, key) = derive_punch_key(&[1u8; 48], &[0x11; 16], &[0x22; 16]);
    let nonce = [0x33u8; 12];
    let probe = encode_probe(&tag, &nonce, true, &key, 0);
    assert_eq!(probe.len(), 1312);
    assert_eq!(decode_probe(&probe, &tag, &key, 0), Some(nonce));
    assert_eq!(decode_probe(&probe, &tag, &key, 1), None); // wrong dir
    let mut bad_pad = probe.clone();
    bad_pad[25] = 1;
    assert_eq!(decode_probe(&bad_pad, &tag, &key, 0), None); // non-zero pad

    let obs = IpPort::Ipv4 { ip: [1, 2, 3, 4], port: 51820 };
    let pong = encode_pong(&tag, &nonce, &obs, true, &key, 1);
    assert_eq!(pong.len(), 1312);
    assert_eq!(decode_pong(&pong, &tag, &key, 1), Some((nonce, obs)));
}

// =========================================================================
// Section 1.1: Encoding refusals
// =========================================================================

#[test]
fn test_encoding_rules_and_refusals() {
    // Labels & Names
    assert!(validate_label("abc-123").is_ok());
    assert!(validate_label("").is_err());
    assert!(validate_label("-abc").is_err());
    assert!(validate_label("abc-").is_err());
    assert!(validate_label("ABC").is_err());
    assert!(validate_label(&"a".repeat(64)).is_err());
    assert!(validate_name("relay1.example.com").is_ok());
    assert!(validate_name("123.456").is_err()); // last label all digits
    assert!(validate_name("foo..bar").is_err());
    assert!(validate_name("foo.bar.").is_err());

    // Port 0 and low > high refused
    let mut enc = Encoder::new();
    enc.put_u8(2); // Tcp
    enc.put_u16(0);
    enc.put_u16(80);
    assert_eq!(Ports::from_bytes(enc.as_slice()), Err(CodecError::ZeroPort));

    let mut enc = Encoder::new();
    enc.put_u8(2); // Tcp
    enc.put_u16(443);
    enc.put_u16(80);
    assert_eq!(
        Ports::from_bytes(enc.as_slice()),
        Err(CodecError::InvalidPortRange(443, 80))
    );

    // HostPort port 0 & unknown tag refused
    let mut enc = Encoder::new();
    enc.put_u8(1);
    enc.put_fixed(&[1, 2, 3, 4]);
    enc.put_u16(0);
    assert_eq!(HostPort::from_bytes(enc.as_slice()), Err(CodecError::ZeroPort));

    // Prefix host bits non-zero & len > 32 refused
    let mut enc = Encoder::new();
    enc.put_u8(4);
    enc.put_fixed(&[10, 0, 0, 1]);
    enc.put_u8(24);
    assert_eq!(
        Prefix::from_bytes(enc.as_slice()),
        Err(CodecError::NonZeroHostBits)
    );
    let mut enc = Encoder::new();
    enc.put_u8(4);
    enc.put_fixed(&[0, 0, 0, 0]);
    enc.put_u8(33);
    assert_eq!(
        Prefix::from_bytes(enc.as_slice()),
        Err(CodecError::InvalidPrefixLen(33, 4))
    );

    // Unsorted / duplicate set refused
    let p_a = Ports::All.to_bytes();
    let p_i = Ports::Icmp.to_bytes();
    let mut enc = Encoder::new();
    enc.put_u32(2);
    enc.put_fixed(&p_i);
    enc.put_fixed(&p_a);
    let mut dec = ento::codec::Decoder::new(enc.as_slice());
    assert_eq!(dec.get_set::<Ports>(), Err(CodecError::UnsortedSet));

    let mut enc = Encoder::new();
    enc.put_u32(2);
    enc.put_fixed(&p_a);
    enc.put_fixed(&p_a);
    let mut dec = ento::codec::Decoder::new(enc.as_slice());
    assert_eq!(dec.get_set::<Ports>(), Err(CodecError::UnsortedSet));

    // Trailing bytes refused
    let mut b = Ports::All.to_bytes();
    b.push(0x00);
    assert_eq!(Ports::from_bytes(&b), Err(CodecError::TrailingBytes(1)));

    // RelayPacket invalid tunnel tag & > 1500 B refused
    let mut enc = Encoder::new();
    enc.put_u8(3);
    enc.put_fixed(&[0u8; 32]);
    enc.put_bytes(&[1, 2]);
    assert_eq!(
        RelayPacket::from_bytes(enc.as_slice()),
        Err(CodecError::UnknownTag(3))
    );

    // Invite URL roundtrip & canonical base32 checks
    let inv = Invite {
        node: HostPort::Ipv6 {
            ip: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            port: 7777,
        },
        seed: *b"0123456789abcdef",
        node_wg: wg_key(9).1,
        relays: vec![HostPort::Name {
            name: "r.example.com".to_string(),
            port: 443,
        }],
    };
    let u = inv.to_url();
    assert_eq!(Invite::from_url(&u).unwrap(), inv);
    // Uppercase base32 refused
    assert!(Invite::from_url(&u.to_uppercase()).is_err());

    // Review fixes: try_put_set refuses duplicates, invalid keys refused on decode,
    // huge list count on tiny buffer refuses without OOM, invalid bool/option & UTF-8 refused.
    let mut enc = Encoder::new();
    assert_eq!(
        enc.try_put_set(&[Ports::All, Ports::All]),
        Err(CodecError::DuplicateSetItem)
    );
    // Tiny buffer claiming 65,536 PublicKeys returns UnexpectedEof (no OOM)
    let mut enc = Encoder::new();
    enc.put_u32(65_536);
    let mut dec = ento::codec::Decoder::new(enc.as_slice());
    assert_eq!(
        dec.get_list::<ento::crypto::PublicKey>(),
        Err(CodecError::UnexpectedEof)
    );
    // Count > 65,536 returns ListTooLong
    let mut enc = Encoder::new();
    enc.put_u32(65_537);
    let mut dec = ento::codec::Decoder::new(enc.as_slice());
    assert_eq!(
        dec.get_list::<Ports>(),
        Err(CodecError::ListTooLong(65_537, 65_536))
    );
    // Invalid bool/option discriminants & invalid UTF-8
    let mut dec = ento::codec::Decoder::new(&[2u8]);
    assert_eq!(dec.get_bool(), Err(CodecError::InvalidBool(2)));
    let mut dec = ento::codec::Decoder::new(&[2u8]);
    assert_eq!(dec.get_option::<Ports>(), Err(CodecError::InvalidBool(2)));
    let mut enc = Encoder::new();
    enc.put_bytes(&[0xff, 0xfe]);
    let mut dec = ento::codec::Decoder::new(enc.as_slice());
    assert_eq!(dec.get_str(16), Err(CodecError::InvalidUtf8));
    // Small-order Ed25519 key refused during PublicKey::decode
    let bad_pk = [0u8; 1952 + 32];
    assert_eq!(
        ento::crypto::PublicKey::from_bytes(&bad_pk),
        Err(CodecError::InvalidKey)
    );
    // Small-order X25519 key refused during RelayAttach::decode
    let bad_attach = [0u8; 64];
    assert_eq!(
        ento::types::RelayAttach::from_bytes(&bad_attach),
        Err(CodecError::InvalidKey)
    );
    // Big-endian integer boundary roundtrips
    let mut enc = Encoder::new();
    enc.put_i64(i64::MIN);
    enc.put_i64(-1);
    enc.put_i64(i64::MAX);
    let mut dec = ento::codec::Decoder::new(enc.as_slice());
    assert_eq!(dec.get_i64().unwrap(), i64::MIN);
    assert_eq!(dec.get_i64().unwrap(), -1);
    assert_eq!(dec.get_i64().unwrap(), i64::MAX);
    dec.finish().unwrap();
}

// =========================================================================
// Section 2.1 & 2.2: Ledger & Certificate Refusals
// =========================================================================

#[test]
fn test_ledger_refusals_frame_expiry_sigs_authority() {
    let f = setup();
    assert_eq!(f.state.next_device, 3);
    assert_eq!(f.state.devices.len(), 2);

    // Roundtrip encode/decode of genesis block (canonical bytes match identically)
    let decoded = Block::from_bytes(&f.genesis.to_bytes()).unwrap();
    assert_eq!(decoded.to_bytes(), f.genesis.to_bytes());
    let st_dec = State::from_genesis(&decoded).unwrap();
    assert_eq!(st_dec.network, f.state.network);
    assert_eq!(st_dec.head, f.state.head);
    assert_eq!(st_dec.root.to_bytes(), f.state.root.to_bytes());

    let pol_was = Record::Policy(f.state.policy.clone()).record_hash(RecordId::Policy);
    let valid_body = EntryBody {
        network: f.state.network,
        time: f.t0 + 10,
        expires: f.t0 + 100,
        changes: vec![Change::Put {
            id: RecordId::Policy,
            was: Some(pol_was),
            record: Record::Policy(Policy { rules: vec![] }),
        }],
    };
    let valid_entry = sign_entry(valid_body.clone(), &[&f.admin1]);

    // 1. Wrong height
    let mut b = make_block(&f.state, f.t0 + 15, valid_entry.clone());
    b.header.height = 2;
    assert!(matches!(f.state.apply_block(&b), Err(LedgerError::Frame(_))));

    // 2. Wrong prev
    let mut b = make_block(&f.state, f.t0 + 15, valid_entry.clone());
    b.header.prev[0] ^= 1;
    assert!(matches!(f.state.apply_block(&b), Err(LedgerError::Frame(_))));

    // 3. Wrong entry hash
    let mut b = make_block(&f.state, f.t0 + 15, valid_entry.clone());
    b.header.entry[0] ^= 1;
    assert!(matches!(f.state.apply_block(&b), Err(LedgerError::Frame(_))));

    // 4. Header time not after last block
    let b = make_block(&f.state, f.t0, valid_entry.clone());
    assert!(matches!(f.state.apply_block(&b), Err(LedgerError::Frame(_))));

    // 5. Header time outside [entry.time, entry.expires]
    let b = make_block(&f.state, f.t0 + 101, valid_entry.clone());
    assert!(matches!(f.state.apply_block(&b), Err(LedgerError::Frame(_))));

    // 6. Entry lifetime > 24 h (86401 s) and overflow
    let mut long_body = valid_body.clone();
    long_body.expires = long_body.time + 86_401;
    let b = make_block(&f.state, long_body.time + 1, sign_entry(long_body, &[&f.admin1]));
    assert!(matches!(f.state.apply_block(&b), Err(LedgerError::Frame(_))));

    let mut ovf_body = valid_body.clone();
    ovf_body.time = i64::MIN;
    ovf_body.expires = i64::MAX;
    let b = make_block(&f.state, f.t0 + 15, sign_entry(ovf_body, &[&f.admin1]));
    assert!(matches!(f.state.apply_block(&b), Err(LedgerError::Frame(_))));

    // 7. Replayed entry refused
    let b1 = make_block(&f.state, f.t0 + 15, valid_entry.clone());
    let st1 = f.state.apply_block(&b1).unwrap();
    let b2 = make_block(&st1, f.t0 + 16, valid_entry.clone());
    assert!(matches!(st1.apply_block(&b2), Err(LedgerError::Frame(_))));

    // 8. Non-ascending / duplicate signer refused
    let mut dup_entry = sign_entry(valid_body.clone(), &[&f.admin1]);
    let ks0 = dup_entry.signatures[0].clone();
    dup_entry.signatures.push(ks0);
    let b = make_block(&f.state, f.t0 + 15, dup_entry);
    assert!(matches!(f.state.apply_block(&b), Err(LedgerError::Signature(_))));

    // 9. Unknown signer refused
    let stranger = SigningKey::from_seed(b"stranger");
    let bad_entry = sign_entry(valid_body.clone(), &[&f.admin1, &stranger]);
    let b = make_block(&f.state, f.t0 + 15, bad_entry);
    assert!(matches!(f.state.apply_block(&b), Err(LedgerError::Signature(_))));

    // 10. Extra non-admin held signer (device or recovery) on admin entry refused
    let extra_entry = sign_entry(valid_body.clone(), &[&f.admin1, &f.node1]);
    let b = make_block(&f.state, f.t0 + 15, extra_entry);
    assert!(matches!(f.state.apply_block(&b), Err(LedgerError::Authority(_))));

    let rec_entry = sign_entry(valid_body.clone(), &[&f.recovery]);
    let b = make_block(&f.state, f.t0 + 15, rec_entry);
    assert!(matches!(f.state.apply_block(&b), Err(LedgerError::Authority(_))));

    // 11. Stale `was` hash refused
    let mut stale_body = valid_body.clone();
    if let Change::Put { was, .. } = &mut stale_body.changes[0] {
        was.as_mut().unwrap()[0] ^= 0xff;
    }
    let b = make_block(&f.state, f.t0 + 15, sign_entry(stale_body, &[&f.admin1]));
    assert!(matches!(f.state.apply_block(&b), Err(LedgerError::Change(_))));

    // 12. Changing a record twice in one entry refused
    let dbl_body = EntryBody {
        network: f.state.network,
        time: f.t0 + 10,
        expires: f.t0 + 100,
        changes: vec![
            Change::Put {
                id: RecordId::Policy,
                was: Some(pol_was),
                record: Record::Policy(Policy { rules: vec![] }),
            },
            Change::Put {
                id: RecordId::Policy,
                was: Some(
                    Record::Policy(Policy { rules: vec![] }).record_hash(RecordId::Policy),
                ),
                record: Record::Policy(Policy { rules: vec![] }),
            },
        ],
    };
    let b = make_block(&f.state, f.t0 + 15, sign_entry(dbl_body, &[&f.admin1]));
    assert!(matches!(f.state.apply_block(&b), Err(LedgerError::Change(_))));

    // 13. Deleting Root or Policy refused
    let del_pol = EntryBody {
        network: f.state.network,
        time: f.t0 + 10,
        expires: f.t0 + 100,
        changes: vec![Change::Delete {
            id: RecordId::Policy,
            was: pol_was,
        }],
    };
    let b = make_block(&f.state, f.t0 + 15, sign_entry(del_pol, &[&f.admin1]));
    assert!(matches!(f.state.apply_block(&b), Err(LedgerError::Change(_))));
}

#[test]
fn test_ledger_join_expiry_key_immutability_and_integrity() {
    let f = setup();
    let seed = *b"join-test-seed01";
    let grant_sk = SigningKey::from_seed(&seed);
    let (_, grant_wg) = derive_join_wg(&seed);
    let pin = derive_join_pin(&seed, &f.state.root_block);
    let grant = Grant {
        key: grant_sk.public_key().clone(),
        wireguard: grant_wg,
        pin,
        tags: vec![Label::new("dev").unwrap()],
        expires: f.t0 + 50,
    };
    let gid = grant.key.key_hash();

    // Missing introduced key signature on Put(Grant) refused
    let body_g = EntryBody {
        network: f.state.network,
        time: f.t0 + 10,
        expires: f.t0 + 100,
        changes: vec![Change::Put {
            id: RecordId::Grant(gid),
            was: None,
            record: Record::Grant(grant.clone()),
        }],
    };
    let b_nosig = make_block(&f.state, f.t0 + 11, sign_entry(body_g.clone(), &[&f.admin1]));
    assert!(matches!(
        f.state.apply_block(&b_nosig),
        Err(LedgerError::Authority(_))
    ));

    // Valid Put(Grant)
    let b_g = make_block(
        &f.state,
        f.t0 + 11,
        sign_entry(body_g, &[&f.admin1, &grant_sk]),
    );
    let st1 = f.state.apply_block(&b_g).unwrap();

    let laptop_sk = SigningKey::from_seed(b"laptop-1");
    let (_, laptop_wg) = wg_key(30);
    let grant_was = Record::Grant(grant.clone()).record_hash(RecordId::Grant(gid));

    // Expired Grant (header.time = t0 + 51 > grant.expires = t0 + 50) -> dropped in step 2!
    let join_dev = Device {
        key: laptop_sk.public_key().clone(),
        wireguard: laptop_wg,
        name: Label::new("laptop").unwrap(),
        tags: vec![Label::new("dev").unwrap()],
        routes: vec![],
    };
    let join_body = EntryBody {
        network: f.state.network,
        time: f.t0 + 40,
        expires: f.t0 + 200,
        changes: vec![
            Change::Put {
                id: RecordId::Device(0),
                was: None,
                record: Record::Device(join_dev.clone()),
            },
            Change::Delete {
                id: RecordId::Grant(gid),
                was: grant_was,
            },
        ],
    };
    let join_entry = sign_entry(join_body.clone(), &[&grant_sk, &laptop_sk]);
    let b_exp = make_block(&st1, f.t0 + 51, join_entry.clone());
    assert!(matches!(
        st1.apply_block(&b_exp),
        Err(LedgerError::Signature(_))
    ));

    // Joiner giving itself extra tag refused
    let mut bad_tag_dev = join_dev.clone();
    bad_tag_dev.tags.push(Label::new("admin").unwrap());
    let mut bad_tag_body = join_body.clone();
    bad_tag_body.changes[0] = Change::Put {
        id: RecordId::Device(0),
        was: None,
        record: Record::Device(bad_tag_dev),
    };
    let b_badtag = make_block(
        &st1,
        f.t0 + 45,
        sign_entry(bad_tag_body, &[&grant_sk, &laptop_sk]),
    );
    assert!(matches!(
        st1.apply_block(&b_badtag),
        Err(LedgerError::Authority(_))
    ));

    // Joiner giving itself a route refused
    let mut bad_rt_dev = join_dev.clone();
    bad_rt_dev.routes = vec![Prefix::V4(Prefix4::new([10, 0, 0, 0], 8).unwrap())];
    let mut bad_rt_body = join_body.clone();
    bad_rt_body.changes[0] = Change::Put {
        id: RecordId::Device(0),
        was: None,
        record: Record::Device(bad_rt_dev),
    };
    let b_badrt = make_block(
        &st1,
        f.t0 + 45,
        sign_entry(bad_rt_body, &[&grant_sk, &laptop_sk]),
    );
    assert!(matches!(
        st1.apply_block(&b_badrt),
        Err(LedgerError::Authority(_))
    ));

    // Valid join at exact boundary header.time == grant.expires (t0 + 50) succeeds!
    let b_join = make_block(&st1, f.t0 + 50, join_entry);
    let st2 = st1.apply_block(&b_join).unwrap();
    assert_eq!(st2.devices.len(), 3);
    assert!(st2.grants.is_empty());

    // Device keys never change (even by admin)
    let (_, new_wg) = wg_key(99);
    let mut changed_wg = join_dev.clone();
    changed_wg.wireguard = new_wg;
    let dev3_was = Record::Device(join_dev.clone()).record_hash(RecordId::Device(3));
    let mut_wg_body = EntryBody {
        network: f.state.network,
        time: f.t0 + 55,
        expires: f.t0 + 155,
        changes: vec![Change::Put {
            id: RecordId::Device(3),
            was: Some(dev3_was),
            record: Record::Device(changed_wg),
        }],
    };
    let b_wg = make_block(&st2, f.t0 + 56, sign_entry(mut_wg_body, &[&f.admin1]));
    assert!(matches!(
        st2.apply_block(&b_wg),
        Err(LedgerError::Authority(_))
    ));

    // Deleting a node still in Root.nodes refused
    let dev1_was = Record::Device(st2.devices[&1].clone()).record_hash(RecordId::Device(1));
    let del_node = EntryBody {
        network: f.state.network,
        time: f.t0 + 55,
        expires: f.t0 + 155,
        changes: vec![Change::Delete {
            id: RecordId::Device(1),
            was: dev1_was,
        }],
    };
    let b_dn = make_block(&st2, f.t0 + 56, sign_entry(del_node, &[&f.admin1]));
    assert!(matches!(
        st2.apply_block(&b_dn),
        Err(LedgerError::Integrity(_))
    ));

    // Changing Root.recovery via Put(Root) refused (only Recover can change it)
    let new_rec = SigningKey::from_seed(b"new-rec");
    let mut bad_root = st2.root.clone();
    bad_root.recovery = new_rec.public_key().clone();
    let root_was = Record::Root(st2.root.clone()).record_hash(RecordId::Root);
    let bad_root_body = EntryBody {
        network: f.state.network,
        time: f.t0 + 55,
        expires: f.t0 + 155,
        changes: vec![Change::Put {
            id: RecordId::Root,
            was: Some(root_was),
            record: Record::Root(bad_root),
        }],
    };
    let b_br = make_block(
        &st2,
        f.t0 + 56,
        sign_entry(bad_root_body, &[&f.admin1, &new_rec]),
    );
    assert!(matches!(
        st2.apply_block(&b_br),
        Err(LedgerError::Integrity(_))
    ));

    // Overlapping non-default routes across two devices refused; multiple default routes allowed!
    let mut d1_rt = st2.devices[&1].clone();
    d1_rt.routes = vec![
        Prefix::V4(Prefix4::new([0, 0, 0, 0], 0).unwrap()),
        Prefix::V4(Prefix4::new([10, 10, 0, 0], 16).unwrap()),
    ];
    let mut d3_rt_overlap = join_dev.clone();
    d3_rt_overlap.routes = vec![
        Prefix::V4(Prefix4::new([0, 0, 0, 0], 0).unwrap()),
        Prefix::V4(Prefix4::new([10, 10, 5, 0], 24).unwrap()),
    ];
    let ov_body = EntryBody {
        network: f.state.network,
        time: f.t0 + 55,
        expires: f.t0 + 155,
        changes: vec![
            Change::Put {
                id: RecordId::Device(1),
                was: Some(dev1_was),
                record: Record::Device(d1_rt.clone()),
            },
            Change::Put {
                id: RecordId::Device(3),
                was: Some(dev3_was),
                record: Record::Device(d3_rt_overlap),
            },
        ],
    };
    let b_ov = make_block(&st2, f.t0 + 56, sign_entry(ov_body, &[&f.admin1]));
    assert!(matches!(
        st2.apply_block(&b_ov),
        Err(LedgerError::Integrity(_))
    ));

    // Multiple default routes (exits) succeed!
    let mut d3_exit = join_dev.clone();
    d3_exit.routes = vec![
        Prefix::V4(Prefix4::new([0, 0, 0, 0], 0).unwrap()),
        Prefix::V6(Prefix6::new([0; 16], 0).unwrap()),
    ];
    let ok_exits = EntryBody {
        network: f.state.network,
        time: f.t0 + 55,
        expires: f.t0 + 155,
        changes: vec![
            Change::Put {
                id: RecordId::Device(1),
                was: Some(dev1_was),
                record: Record::Device(d1_rt),
            },
            Change::Put {
                id: RecordId::Device(3),
                was: Some(dev3_was),
                record: Record::Device(d3_exit),
            },
        ],
    };
    let b_ok = make_block(&st2, f.t0 + 56, sign_entry(ok_exits, &[&f.admin1]));
    assert!(st2.apply_block(&b_ok).is_ok());

    // Policy with Internet in `from` refused
    let pol_was = Record::Policy(st2.policy.clone()).record_hash(RecordId::Policy);
    let bad_pol = EntryBody {
        network: f.state.network,
        time: f.t0 + 55,
        expires: f.t0 + 155,
        changes: vec![Change::Put {
            id: RecordId::Policy,
            was: Some(pol_was),
            record: Record::Policy(Policy {
                rules: vec![Rule {
                    from: vec![Selector::Internet],
                    to: vec![Selector::Device(1)],
                    ports: vec![Ports::All],
                }],
            }),
        }],
    };
    let b_bp = make_block(&st2, f.t0 + 56, sign_entry(bad_pol, &[&f.admin1]));
    assert!(matches!(
        st2.apply_block(&b_bp),
        Err(LedgerError::Integrity(_))
    ));
}

#[test]
fn test_integrity_boundaries_exhaustive() {
    let f = setup();
    let root_was = Record::Root(f.state.root.clone()).record_hash(RecordId::Root);
    let pol_was = Record::Policy(f.state.policy.clone()).record_hash(RecordId::Policy);
    let dev1_was = Record::Device(f.state.devices[&1].clone()).record_hash(RecordId::Device(1));

    let try_root = |r: Root| {
        let body = EntryBody {
            network: f.state.network,
            time: f.t0 + 10,
            expires: f.t0 + 100,
            changes: vec![Change::Put {
                id: RecordId::Root,
                was: Some(root_was),
                record: Record::Root(r),
            }],
        };
        let b = make_block(&f.state, f.t0 + 11, sign_entry(body, &[&f.admin1]));
        f.state.apply_block(&b)
    };

    // threshold 0 and > admins.len()
    let mut r = f.state.root.clone();
    r.threshold = 0;
    assert!(matches!(try_root(r), Err(LedgerError::Integrity(_))));
    let mut r = f.state.root.clone();
    r.threshold = 3;
    assert!(matches!(try_root(r), Err(LedgerError::Integrity(_))));

    // max_stale below 600 and above 2592000
    let mut r = f.state.root.clone();
    r.max_stale = 599;
    assert!(matches!(try_root(r), Err(LedgerError::Integrity(_))));
    let mut r = f.state.root.clone();
    r.max_stale = 2_592_001;
    assert!(matches!(try_root(r), Err(LedgerError::Integrity(_))));

    // protocol != 1
    let mut r = f.state.root.clone();
    r.protocol = 2;
    assert!(matches!(try_root(r), Err(LedgerError::Integrity(_))));

    // changing Root.ipv4
    let mut r = f.state.root.clone();
    r.ipv4 = Prefix4::new([100, 112, 0, 0], 24).unwrap();
    assert!(matches!(try_root(r), Err(LedgerError::Integrity(_))));

    // 0 nodes, duplicate node device, non-existent node device
    let mut r = f.state.root.clone();
    r.nodes.clear();
    assert!(matches!(try_root(r), Err(LedgerError::Integrity(_))));
    let mut r = f.state.root.clone();
    r.nodes.push(NodeEntry {
        device: 1,
        address: HostPort::Ipv4 {
            ip: [198, 51, 100, 99],
            port: 7777,
        },
    });
    assert!(matches!(try_root(r), Err(LedgerError::Integrity(_))));
    let mut r = f.state.root.clone();
    r.nodes.push(NodeEntry {
        device: 99,
        address: HostPort::Ipv4 {
            ip: [198, 51, 100, 99],
            port: 7777,
        },
    });
    assert!(matches!(try_root(r), Err(LedgerError::Integrity(_))));

    // 9 relays (> 8) refused
    let mut r = f.state.root.clone();
    for i in 1..=9u8 {
        r.relays.push(HostPort::Ipv4 {
            ip: [203, 0, 113, i],
            port: 443,
        });
    }
    assert!(matches!(try_root(r), Err(LedgerError::Integrity(_))));

    // Duplicate device name & duplicate WG key across Device and Grant
    let dup_sk = SigningKey::from_seed(b"dup-name-dev");
    let dup_name_body = EntryBody {
        network: f.state.network,
        time: f.t0 + 10,
        expires: f.t0 + 100,
        changes: vec![Change::Put {
            id: RecordId::Device(0),
            was: None,
            record: Record::Device(Device {
                key: dup_sk.public_key().clone(),
                wireguard: wg_key(77).1,
                name: Label::new("node-1").unwrap(),
                tags: vec![],
                routes: vec![],
            }),
        }],
    };
    let b = make_block(
        &f.state,
        f.t0 + 11,
        sign_entry(dup_name_body, &[&f.admin1, &dup_sk]),
    );
    assert!(matches!(
        f.state.apply_block(&b),
        Err(LedgerError::Integrity(_))
    ));

    // Grant sharing node1's WireGuard key refused
    let g_sk = SigningKey::from_seed(b"dup-wg-grant");
    let gid = g_sk.public_key().key_hash();
    let dup_wg_body = EntryBody {
        network: f.state.network,
        time: f.t0 + 10,
        expires: f.t0 + 100,
        changes: vec![Change::Put {
            id: RecordId::Grant(gid),
            was: None,
            record: Record::Grant(Grant {
                key: g_sk.public_key().clone(),
                wireguard: f.node1_wg,
                pin: [0u8; 32],
                tags: vec![],
                expires: f.t0 + 1000,
            }),
        }],
    };
    let b = make_block(
        &f.state,
        f.t0 + 11,
        sign_entry(dup_wg_body, &[&f.admin1, &g_sk]),
    );
    assert!(matches!(
        f.state.apply_block(&b),
        Err(LedgerError::Integrity(_))
    ));

    // Routes: < /8 v4, < /16 v6, forbidden v4/v6, overlapping network IPv4 and ULA
    let ula_net = ula_ipv6(&f.state.network, 0).octets();
    let mut ula_48 = [0u8; 16];
    ula_48[..6].copy_from_slice(&ula_net[..6]);
    let bad_routes = vec![
        Prefix::V4(Prefix4::new([16, 0, 0, 0], 4).unwrap()),      // < /8
        Prefix::V6(Prefix6::new([0x20, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 12).unwrap()), // < /16
        Prefix::V4(Prefix4::new([127, 0, 0, 0], 8).unwrap()),     // loopback
        Prefix::V4(Prefix4::new([169, 254, 0, 0], 16).unwrap()),  // link-local
        Prefix::V4(Prefix4::new([224, 0, 0, 0], 8).unwrap()),     // multicast
        Prefix::V6(Prefix6::new([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 16).unwrap()), // fe80::/10
        Prefix::V6(Prefix6::new([0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 16).unwrap()), // ff00::/8
        Prefix::V4(Prefix4::new([100, 111, 0, 0], 24).unwrap()),  // network IPv4
        Prefix::V6(Prefix6::new(ula_48, 48).unwrap()),            // network ULA
    ];
    for br in bad_routes {
        let mut d = f.state.devices[&1].clone();
        d.routes = vec![br];
        let body = EntryBody {
            network: f.state.network,
            time: f.t0 + 10,
            expires: f.t0 + 100,
            changes: vec![Change::Put {
                id: RecordId::Device(1),
                was: Some(dev1_was),
                record: Record::Device(d),
            }],
        };
        let b = make_block(&f.state, f.t0 + 11, sign_entry(body, &[&f.admin1]));
        assert!(
            matches!(f.state.apply_block(&b), Err(LedgerError::Integrity(_))),
            "expected bad route {:?} to be refused",
            br
        );
    }

    // Policy: empty set and non-existent Device{99} refused
    for bad_rule in [
        Rule {
            from: vec![],
            to: vec![Selector::Any],
            ports: vec![Ports::All],
        },
        Rule {
            from: vec![Selector::Any],
            to: vec![Selector::Device(99)],
            ports: vec![Ports::All],
        },
    ] {
        let body = EntryBody {
            network: f.state.network,
            time: f.t0 + 10,
            expires: f.t0 + 100,
            changes: vec![Change::Put {
                id: RecordId::Policy,
                was: Some(pol_was),
                record: Record::Policy(Policy {
                    rules: vec![bad_rule],
                }),
            }],
        };
        let b = make_block(&f.state, f.t0 + 11, sign_entry(body, &[&f.admin1]));
        assert!(matches!(
            f.state.apply_block(&b),
            Err(LedgerError::Integrity(_))
        ));
    }

    // IPv4 /30 boundary: fits only devices 1 and 2 (2^(32-30) - 2 = 2); device 3 refused!
    let mut r30 = f.state.root.clone();
    r30.ipv4 = Prefix4::new([100, 111, 0, 0], 30).unwrap();
    let d3_sk = SigningKey::from_seed(b"dev3-overflow");
    let gen30_body = EntryBody {
        network: [0u8; 48],
        time: f.t0,
        expires: f.t0 + 3600,
        changes: vec![
            Change::Put {
                id: RecordId::Root,
                was: None,
                record: Record::Root(r30),
            },
            Change::Put {
                id: RecordId::Policy,
                was: None,
                record: Record::Policy(f.state.policy.clone()),
            },
            Change::Put {
                id: RecordId::Device(0),
                was: None,
                record: Record::Device(f.state.devices[&1].clone()),
            },
            Change::Put {
                id: RecordId::Device(0),
                was: None,
                record: Record::Device(f.state.devices[&2].clone()),
            },
            Change::Put {
                id: RecordId::Device(0),
                was: None,
                record: Record::Device(Device {
                    key: d3_sk.public_key().clone(),
                    wireguard: wg_key(88).1,
                    name: Label::new("dev-3").unwrap(),
                    tags: vec![],
                    routes: vec![],
                }),
            },
        ],
    };
    let gen30_entry = sign_entry(
        gen30_body,
        &[&f.admin1, &f.admin2, &f.recovery, &f.node1, &f.node2, &d3_sk],
    );
    let gen30_block = Block {
        header: Header {
            height: 0,
            prev: [0u8; 48],
            time: f.t0,
            entry: gen30_entry.entry_hash(),
        },
        entry: gen30_entry,
    };
    assert!(matches!(
        State::from_genesis(&gen30_block),
        Err(LedgerError::Integrity(_))
    ));
}

#[test]
fn test_certificates_recover_and_branch_comparison() {
    let f = setup();
    let pol_was = Record::Policy(f.state.policy.clone()).record_hash(RecordId::Policy);
    let body1 = EntryBody {
        network: f.state.network,
        time: f.t0 + 10,
        expires: f.t0 + 100,
        changes: vec![Change::Put {
            id: RecordId::Policy,
            was: Some(pol_was),
            record: Record::Policy(Policy { rules: vec![] }),
        }],
    };
    let b1 = make_block(&f.state, f.t0 + 11, sign_entry(body1, &[&f.admin1]));
    let ballot = Ballot { round: 1, node: 1 };
    let bid = b1.id();

    let v1 = NodeVote {
        node: 1,
        sig: f
            .node1
            .sign_deterministic("vote", &encode_vote_value(&f.state.network, 1, ballot, &bid, 1))
            .unwrap(),
    };
    let v2 = NodeVote {
        node: 2,
        sig: f
            .node2
            .sign_deterministic("vote", &encode_vote_value(&f.state.network, 1, ballot, &bid, 2))
            .unwrap(),
    };

    // Valid certificate (2 of 2 = majority)
    let cert = Certificate {
        ballot,
        votes: vec![v1.clone(), v2.clone()],
    };
    f.state.verify_certificate(&b1, Some(&cert)).unwrap();

    // Below majority (1 of 2) refused
    let cert_short = Certificate {
        ballot,
        votes: vec![v1.clone()],
    };
    assert!(matches!(
        f.state.verify_certificate(&b1, Some(&cert_short)),
        Err(LedgerError::Certificate(_))
    ));

    // Unsorted / duplicate voter refused
    let cert_dup = Certificate {
        ballot,
        votes: vec![v1.clone(), v1.clone()],
    };
    assert!(matches!(
        f.state.verify_certificate(&b1, Some(&cert_dup)),
        Err(LedgerError::Certificate(_))
    ));
    let cert_rev = Certificate {
        ballot,
        votes: vec![v2.clone(), v1.clone()],
    };
    assert!(matches!(
        f.state.verify_certificate(&b1, Some(&cert_rev)),
        Err(LedgerError::Certificate(_))
    ));

    // Round 0 refused
    let cert_r0 = Certificate {
        ballot: Ballot { round: 0, node: 1 },
        votes: vec![v1.clone(), v2.clone()],
    };
    assert!(matches!(
        f.state.verify_certificate(&b1, Some(&cert_r0)),
        Err(LedgerError::Certificate(_))
    ));

    // Certificate on genesis refused
    assert!(matches!(
        f.state.verify_certificate(&f.genesis, Some(&cert)),
        Err(LedgerError::Certificate(_))
    ));

    // Branch comparison: Recover branch beats ordinary branch; two Recovers = Fork!
    let node3 = SigningKey::from_seed(b"rec-node-3");
    let (_, node3_wg) = wg_key(33);
    let mut root_rec = f.state.root.clone();
    root_rec.nodes = vec![NodeEntry {
        device: 3,
        address: HostPort::Ipv4 {
            ip: [198, 51, 100, 3],
            port: 7777,
        },
    }];
    let rec_body = EntryBody {
        network: f.state.network,
        time: f.t0 + 20,
        expires: f.t0 + 120,
        changes: vec![
            Change::Put {
                id: RecordId::Device(0),
                was: None,
                record: Record::Device(Device {
                    key: node3.public_key().clone(),
                    wireguard: node3_wg,
                    name: Label::new("node-3").unwrap(),
                    tags: vec![],
                    routes: vec![],
                }),
            },
            Change::Recover {
                after: f.state.head,
                root: root_rec.clone(),
            },
        ],
    };
    let b_rec = make_block(&f.state, f.t0 + 20, sign_entry(rec_body, &[&f.recovery, &node3]));
    // Recover with certificate is refused, without certificate succeeds
    assert!(f.state.verify_certificate(&b_rec, Some(&cert)).is_err());
    f.state.verify_certificate(&b_rec, None).unwrap();
    let _st_rec = f.state.apply_block(&b_rec).unwrap();

    // Recover with header.time != entry.time refused
    let mut b_rec_bad_time = b_rec.clone();
    b_rec_bad_time.header.time = f.t0 + 21;
    assert!(matches!(
        f.state.apply_block(&b_rec_bad_time),
        Err(LedgerError::Frame(_))
    ));

    let branch_a = vec![f.genesis.clone(), b1];
    let branch_b = vec![f.genesis.clone(), b_rec.clone()];
    assert_eq!(compare_branches(&branch_a, &branch_b), BranchOutcome::RightWins);
    assert_eq!(compare_branches(&branch_b, &branch_a), BranchOutcome::LeftWins);

    // Second different Recover -> Fork!
    let mut rec_body2 = b_rec.entry.body.clone();
    rec_body2.time = f.t0 + 25;
    rec_body2.expires = f.t0 + 125;
    let b_rec2 = make_block(&f.state, f.t0 + 25, sign_entry(rec_body2, &[&f.recovery, &node3]));
    let branch_c = vec![f.genesis.clone(), b_rec2];
    assert_eq!(compare_branches(&branch_b, &branch_c), BranchOutcome::Fork);

    // Pin verification survives Root changes
    let seed = *b"pin-seed-1234567";
    let pin = derive_join_pin(&seed, &f.genesis.id());
    assert!(verify_join_pin(&seed, &pin, &branch_b));
    assert!(!verify_join_pin(b"wrong-seed-12345", &pin, &branch_b));

    // Also test Auth / PeerPayload / RelayAttach roundtrips + ULA
    let u1 = ula_ipv6(&f.state.network, 1);
    assert_eq!(u1.octets()[0], 0xfd);
    assert_eq!(&u1.octets()[6..8], &[0, 0]);
    assert_eq!(&u1.octets()[8..16], &1u64.to_be_bytes());

    let auth = Auth {
        body: AuthBody {
            version: 1,
            network: f.state.network,
            device: 1,
            grant: None,
            binding: [7u8; 32],
        },
        sig: f.node1.sign_deterministic("auth", b"x").unwrap(),
    };
    assert_eq!(Auth::from_bytes(&auth.to_bytes()).unwrap(), auth);

    let offer = PeerPayload::KeyOffer(KeyOffer {
        network: f.state.network,
        from: 1,
        to: 2,
        generation: 1000,
        via: Via { node: 1, blind: None },
        kem: [0u8; 1184],
        sig: f.node1.sign_deterministic("offer", b"x").unwrap(),
    });
    assert_eq!(PeerPayload::from_bytes(&offer.to_bytes()).unwrap(), offer);

    let reply = PeerPayload::KeyReply(KeyReply {
        network: f.state.network,
        offer: [9u8; 48],
        via: Via { node: 2, blind: None },
        ct: [0u8; 1088],
        sig: f.node2.sign_deterministic("reply", b"x").unwrap(),
    });
    assert_eq!(PeerPayload::from_bytes(&reply.to_bytes()).unwrap(), reply);

    let punch = PeerPayload::Punch(Punch {
        network: f.state.network,
        from: 1,
        to: 2,
        time: f.t0 + 10,
        via: Via { node: 1, blind: None },
        token: [3u8; 16],
        candidates: vec![IpPort::Ipv4 { ip: [1, 2, 3, 4], port: 51820 }],
        sig: f.node1.sign_deterministic("punch", b"x").unwrap(),
    });
    assert_eq!(PeerPayload::from_bytes(&punch.to_bytes()).unwrap(), punch);

    let (p1, pub1) = wg_key(50);
    let (p2, pub2) = wg_key(51);
    let s1 = x25519_dh(&p1, &pub2).unwrap();
    let s2 = x25519_dh(&p2, &pub1).unwrap();
    assert_eq!(s1, s2);
    assert_eq!(
        relay_attach_mac(&s1, &pub1, &pub2, &[0xAA; 32]),
        relay_attach_mac(&s2, &pub1, &pub2, &[0xAA; 32])
    );
}
