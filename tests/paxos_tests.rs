use std::collections::{BTreeMap, VecDeque};

use ento::codec::Encode;
use ento::crypto::{SigningKey, x25519_public};
use ento::ledger::State;
use ento::paxos::{
    FreshnessTracker, MemoryStore, Outbound, PaxosError, PaxosMessage, PaxosNode, SwitchResult,
    UNFINISHED_TAKEOVER_SECS,
};
use ento::types::{
    Block, Change, Device, Entry, EntryBody, Header, HostPort, KeySignature, Label, NodeEntry,
    PROTOCOL_VERSION, Policy, Ports, Prefix4, Record, RecordId, Root, Rule, Selector,
};
use rand::{RngExt, SeedableRng, rngs::StdRng};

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

fn make_genesis(node_count: usize, t0: i64) -> (SigningKey, SigningKey, Vec<SigningKey>, Block) {
    let admin = SigningKey::from_seed(b"sim-admin");
    let recovery = SigningKey::from_seed(b"sim-recovery");
    let mut node_sks = Vec::new();
    let mut nodes = Vec::new();
    let mut changes = Vec::new();

    for i in 1..=node_count {
        let sk = SigningKey::from_seed(format!("sim-node-{i}").as_bytes());
        nodes.push(NodeEntry {
            device: i as u32,
            address: HostPort::Ipv4 {
                ip: [198, 51, 100, i as u8],
                port: 7777,
            },
        });
        node_sks.push(sk);
    }

    let root = Root {
        protocol: PROTOCOL_VERSION,
        admins: vec![admin.public_key().clone()],
        threshold: 1,
        nodes,
        recovery: recovery.public_key().clone(),
        ipv4: Prefix4::new([100, 111, 0, 0], 24).unwrap(),
        max_stale: 600,
        relays: vec![],
    };
    let policy = Policy {
        rules: vec![Rule {
            from: vec![Selector::Any],
            to: vec![Selector::Any],
            ports: vec![Ports::All],
        }],
    };
    changes.push(Change::Put {
        id: RecordId::Root,
        was: None,
        record: Record::Root(root),
    });
    changes.push(Change::Put {
        id: RecordId::Policy,
        was: None,
        record: Record::Policy(policy),
    });
    for (idx, sk) in node_sks.iter().enumerate() {
        changes.push(Change::Put {
            id: RecordId::Device(0),
            was: None,
            record: Record::Device(Device {
                key: sk.public_key().clone(),
                wireguard: wg_key((idx + 1) as u8),
                name: Label::new(format!("node-{}", idx + 1)).unwrap(),
                tags: vec![],
                routes: vec![],
            }),
        });
    }

    let body = EntryBody {
        network: [0u8; 48],
        time: t0,
        expires: t0 + 3600,
        changes,
    };
    let mut all_signers: Vec<&SigningKey> = vec![&admin, &recovery];
    for sk in &node_sks {
        all_signers.push(sk);
    }
    let entry = sign_entry(body, &all_signers);
    let genesis = Block {
        header: Header {
            height: 0,
            prev: [0u8; 48],
            time: t0,
            entry: entry.entry_hash(),
        },
        entry,
    };
    (admin, recovery, node_sks, genesis)
}

fn make_policy_entry(st: &State, admin: &SigningKey, t: i64, tag_name: &str) -> Entry {
    let pol_was = Record::Policy(st.policy.clone()).record_hash(RecordId::Policy);
    let body = EntryBody {
        network: st.network,
        time: t,
        expires: t + 3600,
        changes: vec![Change::Put {
            id: RecordId::Policy,
            was: Some(pol_was),
            record: Record::Policy(Policy {
                rules: vec![Rule {
                    from: vec![Selector::Tag(Label::new(tag_name).unwrap())],
                    to: vec![Selector::Any],
                    ports: vec![Ports::All],
                }],
            }),
        }],
    };
    sign_entry(body, &[admin])
}

/// Assert the fundamental Paxos safety invariant: no two nodes ever commit different blocks at the same height.
fn assert_no_fork(nodes: &BTreeMap<u32, PaxosNode<MemoryStore>>) {
    let mut by_height: BTreeMap<u64, [u8; 48]> = BTreeMap::new();
    for node in nodes.values() {
        for (h, (blk, _)) in node.chain.iter().enumerate() {
            let h = h as u64;
            if let Some(&prev_id) = by_height.get(&h) {
                assert_eq!(prev_id, blk.id(), "FORK DETECTED at height {h}!");
            } else {
                by_height.insert(h, blk.id());
            }
        }
    }
}

#[test]
fn test_single_node_decides_without_network() {
    let t0 = 1_770_000_000;
    let (admin, _, node_sks, genesis) = make_genesis(1, t0);
    let mut n1 = PaxosNode::from_genesis(1, node_sks[0].clone(), MemoryStore::default(), genesis).unwrap();
    let e1 = make_policy_entry(&n1.state, &admin, t0 + 5, "alpha");
    let out = n1.start_proposal(Some(e1), t0 + 6).unwrap();
    assert!(out.is_empty(), "single node needs zero outbound messages");
    assert_eq!(n1.state.height, 1);
}

#[test]
fn test_three_nodes_competing_lossy_and_restarts() {
    let t0 = 1_770_000_000;
    let (admin, _, node_sks, genesis) = make_genesis(3, t0);
    let mut nodes: BTreeMap<u32, PaxosNode<MemoryStore>> = BTreeMap::new();
    for (i, sk) in node_sks.iter().enumerate() {
        let id = (i + 1) as u32;
        nodes.insert(
            id,
            PaxosNode::from_genesis(id, sk.clone(), MemoryStore::default(), genesis.clone()).unwrap(),
        );
    }

    let mut rng = StdRng::seed_from_u64(0xE470_5101);
    let mut now = t0 + 10;

    // Decide 6 consecutive heights under competing proposers, 25% message loss, reordering, duplication, and crashes.
    for target_h in 1..=6u64 {
        let mut queue: VecDeque<(u32, Outbound)> = VecDeque::new();
        let mut attempts = 0;

        while nodes.values().all(|n| n.state.height < target_h) {
            attempts += 1;
            assert!(attempts < 200, "failed to decide height {target_h}");
            now += 2;

            // Two nodes concurrently propose different entries!
            for &proposer in &[1u32, 2u32] {
                if nodes[&proposer].state.height == target_h - 1 {
                    let e = make_policy_entry(
                        &nodes[&proposer].state,
                        &admin,
                        now,
                        &format!("h{target_h}-p{proposer}-a{attempts}"),
                    );
                    if let Ok(outs) = nodes.get_mut(&proposer).unwrap().start_proposal(Some(e), now) {
                        for o in outs {
                            queue.push_back((proposer, o));
                        }
                    }
                }
            }

            // Deliver with loss (25%), duplication (15%), and random reordering.
            let mut steps = 0;
            while !queue.is_empty() && steps < 60 {
                steps += 1;
                let idx = rng.random_range(0..queue.len());
                let (from, out) = queue.remove(idx).unwrap();
                // 25% drop
                if rng.random_range(0..4) == 0 {
                    continue;
                }
                // 15% duplicate
                if rng.random_range(0..7) == 0 {
                    queue.push_back((from, out.clone()));
                }
                if let Some(target) = nodes.get_mut(&out.to) {
                    if let Ok(replies) = target.handle_message(from, out.msg, now) {
                        for r in replies {
                            queue.push_back((out.to, r));
                        }
                    }
                }
                assert_no_fork(&nodes);
            }

            // Randomly crash & restart a node from persisted store!
            let victim = rng.random_range(1..=3u32);
            let persisted = nodes[&victim].store.clone();
            let restarted = PaxosNode::restart(victim, node_sks[(victim - 1) as usize].clone(), persisted).unwrap();
            nodes.insert(victim, restarted);
            assert_no_fork(&nodes);
        }

        // Sync lagging nodes to the decided height before next round.
        let best_chain = nodes
            .values()
            .max_by_key(|n| n.state.height)
            .unwrap()
            .chain
            .clone();
        for node in nodes.values_mut() {
            let res = node.compare_and_switch(&best_chain).unwrap();
            assert_ne!(res, SwitchResult::Fork);
            assert_eq!(node.state.height, target_h);
        }
        assert_no_fork(&nodes);
    }
}

#[test]
fn test_unfinished_height_takeover_and_persisted_vote_survives_restart() {
    let t0 = 1_770_000_000;
    let (admin, _, node_sks, genesis) = make_genesis(3, t0);
    let mut n1 = PaxosNode::from_genesis(1, node_sks[0].clone(), MemoryStore::default(), genesis.clone()).unwrap();
    let mut n2 = PaxosNode::from_genesis(2, node_sks[1].clone(), MemoryStore::default(), genesis.clone()).unwrap();
    let mut n3 = PaxosNode::from_genesis(3, node_sks[2].clone(), MemoryStore::default(), genesis).unwrap();

    // Node 1 proposes entry A, gets Promises from 1 & 2, sends Accept to 2 (so 1 & 2 accept block A), then CRASHES before committing!
    let now = t0 + 10;
    let e_a = make_policy_entry(&n1.state, &admin, now, "entry-a");
    let outs = n1.start_proposal(Some(e_a), now).unwrap();
    let mut accepts = Vec::new();
    for o in outs {
        if o.to == 2 {
            let replies = n2.handle_message(1, o.msg, now).unwrap();
            for r in replies {
                accepts.extend(n1.handle_message(2, r.msg, now).unwrap());
            }
        }
    }
    // Deliver Accept ONLY to node 2 (not 3), and drop node 2's Vote so block A is accepted on 1 & 2 but uncommitted!
    let mut accepted_block_id = None;
    for a in accepts {
        if let PaxosMessage::Accept(ref acc) = a.msg {
            accepted_block_id = Some(acc.block.id());
        }
        if a.to == 2 {
            let _dropped_vote = n2.handle_message(1, a.msg, now).unwrap();
        }
    }
    let accepted_block_id = accepted_block_id.expect("Accept should have been generated");
    assert!(n2.is_busy(), "node 2 holds an accepted uncommitted block");
    assert!(!n2.unfinished_takeover_due(now + 5));
    assert!(n2.unfinished_takeover_due(now + UNFINISHED_TAKEOVER_SECS));

    // Crash & restart node 2 from disk: it MUST still remember the accepted block A!
    let n2_store = n2.store.clone();
    let mut n2 = PaxosNode::restart(2, node_sks[1].clone(), n2_store).unwrap();
    assert!(n2.is_busy());

    // Now node 3 proposes competing entry B (with higher round) talking to restarted node 2 and node 3.
    // Because node 2 persisted its accepted block A, node 3 MUST adopt and commit block A, NOT entry B!
    let t_takeover = now + 15;
    let e_b = make_policy_entry(&n3.state, &admin, t_takeover, "entry-b");
    let mut queue: VecDeque<(u32, Outbound)> = n3
        .start_proposal(Some(e_b), t_takeover)
        .unwrap()
        .into_iter()
        .map(|o| (3, o))
        .collect();
    while let Some((from, out)) = queue.pop_front() {
        // Node 1 is dead; only 2 and 3 talk.
        let replies = match out.to {
            2 => n2.handle_message(from, out.msg, t_takeover).unwrap(),
            3 => n3.handle_message(from, out.msg, t_takeover).unwrap(),
            _ => continue,
        };
        for r in replies {
            queue.push_back((out.to, r));
        }
    }

    assert_eq!(n2.state.height, 1);
    assert_eq!(n3.state.height, 1);
    assert_eq!(n2.state.head, accepted_block_id, "must finish accepted block A, never overwrite with B");
    assert_eq!(n3.state.head, accepted_block_id);
}

#[test]
fn test_recover_branch_switch_and_stale_acceptor_isolation() {
    let t0 = 1_770_000_000;
    let (admin, recovery, node_sks, genesis) = make_genesis(3, t0);
    let mut n1 = PaxosNode::from_genesis(1, node_sks[0].clone(), MemoryStore::default(), genesis.clone()).unwrap();
    let mut n2 = PaxosNode::from_genesis(2, node_sks[1].clone(), MemoryStore::default(), genesis.clone()).unwrap();
    let mut n3 = PaxosNode::from_genesis(3, node_sks[2].clone(), MemoryStore::default(), genesis.clone()).unwrap();

    // Old branch commits block 1 (height 1) on nodes 1 & 2, while node 3 also accepts an uncommitted height-2 block!
    let now = t0 + 10;
    let e1 = make_policy_entry(&n1.state, &admin, now, "old-branch");
    let mut q: VecDeque<(u32, Outbound)> = n1
        .start_proposal(Some(e1), now)
        .unwrap()
        .into_iter()
        .map(|o| (1, o))
        .collect();
    while let Some((from, out)) = q.pop_front() {
        let replies = match out.to {
            1 => n1.handle_message(from, out.msg, now).unwrap(),
            2 => n2.handle_message(from, out.msg, now).unwrap(),
            3 => n3.handle_message(from, out.msg, now).unwrap(),
            _ => continue,
        };
        for r in replies {
            q.push_back((out.to, r));
        }
    }
    assert_eq!(n1.state.height, 1);
    assert_eq!(n2.state.height, 1);
    assert_eq!(n3.state.height, 1);

    // Operator performs Recover after genesis (height 0) on a fresh node 4 (keeping node 1 too to test overlapping node!).
    let node4_sk = SigningKey::from_seed(b"sim-node-4");
    let mut n4 = PaxosNode::from_genesis(4, node4_sk.clone(), MemoryStore::default(), genesis.clone()).unwrap();
    let mut root_rec = n4.state.root.clone();
    root_rec.nodes = vec![
        NodeEntry {
            device: 1,
            address: HostPort::Ipv4 { ip: [198, 51, 100, 1], port: 7777 },
        },
        NodeEntry {
            device: 4,
            address: HostPort::Ipv4 { ip: [198, 51, 100, 4], port: 7777 },
        },
    ];
    let rec_body = EntryBody {
        network: n4.state.network,
        time: now + 5,
        expires: now + 3605,
        changes: vec![
            Change::Put {
                id: RecordId::Device(0),
                was: None,
                record: Record::Device(Device {
                    key: node4_sk.public_key().clone(),
                    wireguard: wg_key(4),
                    name: Label::new("node-4").unwrap(),
                    tags: vec![],
                    routes: vec![],
                }),
            },
            Change::Recover {
                after: n4.state.head,
                root: root_rec,
            },
        ],
    };
    let rec_entry = sign_entry(rec_body, &[&recovery, &node4_sk]);
    let rec_outs = n4.apply_local_recover(rec_entry, now + 5).unwrap();
    assert_eq!(n4.state.height, 1);

    // Node 1 receives Commit from Recover at height 1 -> detects BranchMismatch!
    for o in rec_outs {
        if o.to == 1 {
            assert_eq!(
                n1.handle_message(4, o.msg, now + 5),
                Err(PaxosError::BranchMismatch)
            );
        }
    }

    // Node 1 compares chains -> Recover branch (n4) wins! Node 1 switches cleanly.
    assert_eq!(
        n1.compare_and_switch(&n4.chain).unwrap(),
        SwitchResult::Switched { removed_self: false }
    );
    assert_eq!(n1.state.head, n4.state.head);
    assert!(!n1.is_busy(), "acceptor record from old head must count as empty");

    // Node 1 and Node 4 now vote on height 2 on the recovered branch!
    let e2 = make_policy_entry(&n4.state, &admin, now + 10, "new-branch");
    let mut q: VecDeque<(u32, Outbound)> = n4
        .start_proposal(Some(e2), now + 10)
        .unwrap()
        .into_iter()
        .map(|o| (4, o))
        .collect();
    while let Some((from, out)) = q.pop_front() {
        let replies = match out.to {
            1 => n1.handle_message(from, out.msg, now + 10).unwrap(),
            4 => n4.handle_message(from, out.msg, now + 10).unwrap(),
            _ => continue,
        };
        for r in replies {
            q.push_back((out.to, r));
        }
    }
    assert_eq!(n1.state.height, 2);
    assert_eq!(n4.state.height, 2);
    assert_eq!(n1.state.head, n4.state.head);
}

#[test]
fn test_freshness_majority_busy_and_clock_backwards() {
    let t0 = 1_770_000_000;
    let (_, _, node_sks, genesis) = make_genesis(3, t0);
    let n1 = PaxosNode::from_genesis(1, node_sks[0].clone(), MemoryStore::default(), genesis).unwrap();
    let mut f = FreshnessTracker::from_stored(0);
    // Fresh unconfirmed tracker (last_current=0) starts stale until majority confirms!
    assert!(f.is_stale(t0, 600));

    // 1 node isn't a majority of 3
    assert!(!f.record_reply(1, t0 + 100, 0, n1.state.head, false, &n1.chain, &n1.state));
    assert_eq!(f.last_current, 0);

    // Busy reply from node 2 doesn't count!
    assert!(!f.record_reply(2, t0 + 105, 0, n1.state.head, true, &n1.chain, &n1.state));
    assert_eq!(f.last_current, 0);

    // Non-busy reply from node 2 completes majority (1 and 2) -> current as of min(100, 110) = t0 + 100!
    assert!(f.record_reply(2, t0 + 110, 0, n1.state.head, false, &n1.chain, &n1.state));
    assert_eq!(f.last_current, t0 + 100);

    // Not stale within max_stale (600 s); stale past 600 s; stale if clock jumps backwards!
    assert!(!f.is_stale(t0 + 700, 600));
    assert!(f.is_stale(t0 + 701, 600));
    assert!(f.is_stale(t0 + 99, 600));

    // Clearing acks on branch switch forces a fresh majority before updating last_current.
    f.clear_acks();
    assert!(!f.record_reply(1, t0 + 50, 0, n1.state.head, false, &n1.chain, &n1.state));
    assert!(f.record_reply(2, t0 + 55, 0, n1.state.head, false, &n1.chain, &n1.state));
    assert_eq!(f.last_current, t0 + 50);
    assert!(!f.is_stale(t0 + 60, 600));

    // Disk failure must prevent voting/promising, and halted_fork must persist across restart!
    let mut store = MemoryStore::default();
    let (_, _, node_sks2, genesis2) = make_genesis(3, t0);
    let mut n_disk = PaxosNode::from_genesis(1, node_sks2[0].clone(), store.clone(), genesis2).unwrap();
    n_disk.store.fail_writes = true;
    assert!(matches!(
        n_disk.start_proposal(None, t0 + 10),
        Err(PaxosError::Storage(_))
    ));
    n_disk.store.fail_writes = false;
    store = n_disk.store.clone();
    store.halted_fork = true;
    let n_restarted = PaxosNode::restart(1, node_sks2[0].clone(), store).unwrap();
    assert!(n_restarted.halted_fork, "restart must preserve halted_fork");
}

#[test]
fn test_acceptor_cache_not_updated_on_failed_write() {
    let t0 = 1_770_000_000;
    let (admin, _, node_sks, genesis) = make_genesis(3, t0);
    let mut n1 =
        PaxosNode::from_genesis(1, node_sks[0].clone(), MemoryStore::default(), genesis.clone())
            .unwrap();
    let mut n2 =
        PaxosNode::from_genesis(2, node_sks[1].clone(), MemoryStore::default(), genesis.clone())
            .unwrap();

    // Prepare with failing disk write must NOT update in-memory promised ballot.
    n2.store.fail_writes = true;
    let prep_r2 = PaxosMessage::Prepare(ento::types::Prepare {
        height: 1,
        prev: n2.state.head,
        ballot: ento::types::Ballot { round: 2, node: 1 },
    });
    assert!(matches!(
        n2.handle_message(1, prep_r2, t0 + 10),
        Err(PaxosError::Storage(_))
    ));
    assert!(!n2.is_busy());

    // After disk recovers, a LOWER ballot (round 1) must still be promised because round 2
    // was never persisted and must not have leaked into the in-memory acceptor cache.
    n2.store.fail_writes = false;
    let prep_r1 = PaxosMessage::Prepare(ento::types::Prepare {
        height: 1,
        prev: n2.state.head,
        ballot: ento::types::Ballot { round: 1, node: 1 },
    });
    let replies = n2.handle_message(1, prep_r1, t0 + 11).unwrap();
    assert_eq!(replies.len(), 1);
    assert!(matches!(
        replies[0].msg,
        PaxosMessage::Promise(ento::types::Promise {
            ballot: ento::types::Ballot { round: 1, node: 1 },
            accepted: None,
            ..
        })
    ));

    // Accept with failing disk write must NOT set in-memory accepted / is_busy / takeover_due.
    let entry = make_policy_entry(&n1.state, &admin, t0 + 12, "disk-fail-accept");
    let block = Block {
        header: Header {
            height: 1,
            prev: n1.state.head,
            time: t0 + 12,
            entry: entry.entry_hash(),
        },
        entry,
    };
    n2.store.fail_writes = true;
    let acc_msg = PaxosMessage::Accept(ento::types::Accept {
        ballot: ento::types::Ballot { round: 1, node: 1 },
        block: block.clone(),
        fresh: true,
    });
    assert!(matches!(
        n2.handle_message(1, acc_msg.clone(), t0 + 12),
        Err(PaxosError::Storage(_))
    ));
    assert!(!n2.is_busy(), "failed Accept write must not mark node busy");
    assert!(
        !n2.unfinished_takeover_due(t0 + 100),
        "failed Accept write must not trigger unfinished takeover"
    );

    // Once disk recovers, Accept succeeds and updates in-memory acceptor cache.
    n2.store.fail_writes = false;
    let replies = n2.handle_message(1, acc_msg, t0 + 13).unwrap();
    assert!(matches!(replies.first().map(|r| &r.msg), Some(PaxosMessage::Vote(_))));
    assert!(n2.is_busy());
    assert!(n2.unfinished_takeover_due(t0 + 30));

    // Also verify n1 can still start a proposal without touching disk for acceptor.
    let _ = n1.start_proposal(None, t0 + 14).unwrap();
}
