use ento::crypto::SigningKey;
use ento::psk::{GenStore, MemoryGenStore, PskManager};
use ento::types::Via;

fn via(node: u32) -> Via {
    Via { node, blind: None }
}

#[test]
fn test_psk_bringup_rotation_simultaneous_skew_and_restart() {
    let net = [0x11u8; 48];
    let sk_a = SigningKey::from_seed(b"psk-dev-a");
    let sk_b = SigningKey::from_seed(b"psk-dev-b");

    let mut mgr_a = PskManager::new(net, 2, sk_a.clone(), MemoryGenStore::default());
    let mut mgr_b = PskManager::new(net, 5, sk_b.clone(), MemoryGenStore::default());

    let init_a = mgr_a.add_peer(5, sk_b.public_key().clone());
    let init_b = mgr_b.add_peer(2, sk_a.public_key().clone());
    assert_ne!(init_a, init_b, "initial local PSKs must be random and distinct");

    let t0 = 1_770_000_000i64;

    // 1. Simultaneous offers: forged offer from A must NOT cancel B's in-flight offer!
    let offer_a = mgr_a.start_offer(5, via(1), t0, false).unwrap();
    let offer_b = mgr_b.start_offer(2, via(1), t0, false).unwrap();
    let mut forged_a = offer_a.clone();
    forged_a.sig.ed25519[0] ^= 0xff;
    assert!(mgr_b.handle_offer(&forged_a, via(1), t0).is_none());
    // Valid offer from A (lower=2) now causes B (higher=5) to drop its own and accept A's!
    assert!(mgr_a.handle_offer(&offer_b, via(1), t0).is_none());
    let out_b = mgr_b.handle_offer(&offer_a, via(1), t0).unwrap();
    assert!(out_b.install.trigger_handshake, "bringup must trigger handshake");

    let inst_a = mgr_a.handle_reply(5, &out_b.reply).unwrap();
    assert!(inst_a.trigger_handshake);
    assert_eq!(inst_a.psk, out_b.install.psk);
    assert_eq!(mgr_a.current_psk(5), mgr_b.current_psk(2));

    // Replay of offer_a refused (gen <= last_gen)
    assert!(mgr_b.handle_offer(&offer_a, via(1), t0 + 1).is_none());

    // 2. Scheduled rotation on working session: higher (5) does NOT initiate; lower (2) initiates with trigger_handshake=false!
    mgr_a.set_working_session(5, true);
    mgr_b.set_working_session(2, true);
    assert!(mgr_b.start_offer(2, via(1), t0 + 100, true).is_none());

    // 3. Lost KeyReply under 250 s clock skew (B ahead of A):
    //    B previously stored gen = t0 + 250, A's clock is t0 + 0, A's last_gen is t0 + 250.
    let skew_gen = (t0 + 250) as u64;
    mgr_a.store.set_last_gen(sk_b.public_key().key_hash(), skew_gen).unwrap();
    mgr_b.store.set_last_gen(sk_a.public_key().key_hash(), skew_gen).unwrap();

    let rot1 = mgr_a.start_offer(5, via(1), t0 + 1, true).unwrap();
    assert_eq!(rot1.generation, skew_gen + 1);
    let lost_reply = mgr_b.handle_offer(&rot1, via(1), t0 + 251).unwrap();
    assert!(!lost_reply.install.trigger_handshake, "scheduled rotation must not force handshake");
    // Drop lost_reply! 5 s later A retries -> MUST send skew_gen + 2 (not skew_gen + 1 again!)
    assert!(mgr_a.poll_retry(5, via(1), t0 + 5).is_none());
    let rot2 = mgr_a.poll_retry(5, via(1), t0 + 6).unwrap();
    assert_eq!(rot2.generation, skew_gen + 2);
    let out_b2 = mgr_b.handle_offer(&rot2, via(1), t0 + 256).unwrap();
    let inst_a2 = mgr_a.handle_reply(5, &out_b2.reply).unwrap();
    assert!(!inst_a2.trigger_handshake);
    assert_eq!(inst_a2.psk, out_b2.install.psk);

    // 4. Clock skew > 300 s refused
    let too_far = mgr_a.start_offer(5, via(1), t0 + 1000, false).unwrap();
    assert!(mgr_b.handle_offer(&too_far, via(1), t0 + 500).is_none());

    // 5. Restart responder between steps 3 and 4: new manager keeps persisted `last_gen`, fresh random PSK, recovers via step 7!
    let persisted_b = mgr_b.store.clone();
    let mut mgr_b_restarted = PskManager::new(net, 5, sk_b.clone(), persisted_b);
    mgr_b_restarted.add_peer(2, sk_a.public_key().clone());
    // Clear A's in-flight from too_far and simulate B (no working session) initiating after restart
    let mut mgr_a_clean = PskManager::new(net, 2, sk_a.clone(), mgr_a.store.clone());
    mgr_a_clean.add_peer(5, sk_b.public_key().clone());
    let rec_offer = mgr_b_restarted.start_offer(2, via(1), t0 + 300, false).unwrap();
    let out_a = mgr_a_clean.handle_offer(&rec_offer, via(1), t0 + 300).unwrap();
    let inst_b = mgr_b_restarted.handle_reply(2, &out_a.reply).unwrap();
    assert_eq!(out_a.install.psk, inst_b.psk);

    // 6. Branch switch reusing device number 5 for a brand-new key C: `last_gen` is keyed by signing key hash, so C starts fresh at 0!
    let sk_c = SigningKey::from_seed(b"psk-dev-c-new-branch");
    mgr_a_clean.remove_peer(5);
    mgr_a_clean.add_peer(5, sk_c.public_key().clone());
    assert_eq!(mgr_a_clean.store.get_last_gen(&sk_c.public_key().key_hash()), 0);
}
