use std::collections::{BTreeMap, BTreeSet};

use thiserror::Error;

use crate::crypto::{Hash, SigningKey};
use crate::ledger::{BranchOutcome, LedgerError, State, compare_branches};
use crate::types::{
    Accept, AcceptedBlock, Ballot, Block, Certificate, Change, Commit, Entry, ErrorCode, Header,
    Nack, NodeVote, Prepare, Promise, Vote, encode_vote_value,
};

pub const CLOCK_SKEW_SECS: i64 = 300;
pub const UNFINISHED_TAKEOVER_SECS: i64 = 10;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PaxosError {
    #[error("ledger error: {0}")]
    Ledger(#[from] LedgerError),
    #[error("node halted due to fork")]
    Forked,
    #[error("not a node in current Root")]
    NotNode,
    #[error("branch mismatch; compare branches via Sync")]
    BranchMismatch,
    #[error("protocol error: {0:?}")]
    Protocol(ErrorCode),
    #[error("clock check failed: {0}")]
    Clock(&'static str),
    #[error("invalid message: {0}")]
    Invalid(&'static str),
    #[error("storage error: {0}")]
    Storage(String),
}

/// Persisted acceptor state for the height above `head`.
/// Any record whose `head` differs from the node's current `head` counts as empty (section 2.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptorRecord {
    pub height: u64,
    pub head: Hash,
    pub promised: Option<Ballot>,
    pub accepted: Option<AcceptedBlock>,
    pub accepted_at: Option<i64>,
}

/// Persisted proposer state so rounds never reuse a ballot or send two different Accepts across restarts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposerRecord {
    pub height: u64,
    pub head: Hash,
    pub round: u32,
    pub sent_accept: Option<(Ballot, Hash)>,
}

/// Crash-safe persistence abstraction (atomic write-fsync-rename in production, in-memory in simulator).
/// All mutating methods return `Result`: a node must never reply after a failed disk write.
pub trait PaxosStore {
    fn save_acceptor(&mut self, rec: &AcceptorRecord) -> Result<(), String>;
    fn load_acceptor(&self) -> Result<Option<AcceptorRecord>, String>;
    fn save_proposer(&mut self, rec: &ProposerRecord) -> Result<(), String>;
    fn load_proposer(&self) -> Result<Option<ProposerRecord>, String>;
    fn save_chain(&mut self, chain: &[(Block, Option<Certificate>)]) -> Result<(), String>;
    fn load_chain(&self) -> Result<Vec<(Block, Option<Certificate>)>, String>;
    fn save_halted_fork(&mut self, halted: bool) -> Result<(), String>;
    fn load_halted_fork(&self) -> bool;
}

#[derive(Debug, Clone, Default)]
pub struct MemoryStore {
    pub acceptor: Option<AcceptorRecord>,
    pub proposer: Option<ProposerRecord>,
    pub chain: Vec<(Block, Option<Certificate>)>,
    pub halted_fork: bool,
    pub fail_writes: bool,
}

impl PaxosStore for MemoryStore {
    fn save_acceptor(&mut self, rec: &AcceptorRecord) -> Result<(), String> {
        if self.fail_writes {
            return Err("simulated disk failure".into());
        }
        self.acceptor = Some(rec.clone());
        Ok(())
    }

    fn load_acceptor(&self) -> Result<Option<AcceptorRecord>, String> {
        Ok(self.acceptor.clone())
    }

    fn save_proposer(&mut self, rec: &ProposerRecord) -> Result<(), String> {
        if self.fail_writes {
            return Err("simulated disk failure".into());
        }
        self.proposer = Some(rec.clone());
        Ok(())
    }

    fn load_proposer(&self) -> Result<Option<ProposerRecord>, String> {
        Ok(self.proposer.clone())
    }

    fn save_chain(&mut self, chain: &[(Block, Option<Certificate>)]) -> Result<(), String> {
        if self.fail_writes {
            return Err("simulated disk failure".into());
        }
        self.chain = chain.to_vec();
        Ok(())
    }

    fn load_chain(&self) -> Result<Vec<(Block, Option<Certificate>)>, String> {
        Ok(self.chain.clone())
    }

    fn save_halted_fork(&mut self, halted: bool) -> Result<(), String> {
        if self.fail_writes {
            return Err("simulated disk failure".into());
        }
        self.halted_fork = halted;
        Ok(())
    }

    fn load_halted_fork(&self) -> bool {
        self.halted_fork
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PaxosMessage {
    Prepare(Prepare),
    Promise(Promise),
    Accept(Accept),
    Vote(Vote),
    Nack(Nack),
    Commit(Commit),
    Error(ErrorCode),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outbound {
    pub to: u32,
    pub msg: PaxosMessage,
}

#[derive(Debug, Clone)]
struct ActiveProposal {
    height: u64,
    head: Hash,
    ballot: Ballot,
    entry: Option<Entry>,
    promises: BTreeMap<u32, Option<AcceptedBlock>>,
    accept_block: Option<Block>,
    votes: BTreeMap<u32, NodeVote>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwitchResult {
    KeptOurs,
    Switched { removed_self: bool },
    Fork,
}

/// Consensus engine for one node (section 2.2).
pub struct PaxosNode<S: PaxosStore> {
    pub device_id: u32,
    key: SigningKey,
    pub store: S,
    pub state: State,
    pub chain: Vec<(Block, Option<Certificate>)>,
    pub halted_fork: bool,
    acceptor: Option<AcceptorRecord>,
    active: Option<ActiveProposal>,
}

impl<S: PaxosStore> PaxosNode<S> {
    pub fn from_genesis(
        device_id: u32,
        key: SigningKey,
        mut store: S,
        genesis: Block,
    ) -> Result<Self, PaxosError> {
        let state = State::from_genesis(&genesis)?;
        let chain = vec![(genesis, None)];
        store.save_chain(&chain).map_err(PaxosError::Storage)?;
        Ok(Self {
            device_id,
            key,
            store,
            state,
            chain,
            halted_fork: false,
            acceptor: None,
            active: None,
        })
    }

    /// Reconstruct a node after a restart purely from persisted `store`, preserving `halted_fork`
    /// and refusing to start if any persisted Paxos or chain state file is damaged or unreadable.
    pub fn restart(device_id: u32, key: SigningKey, store: S) -> Result<Self, PaxosError> {
        let chain = store.load_chain().map_err(PaxosError::Storage)?;
        let state = replay_chain(&chain)?;
        let acceptor = store.load_acceptor().map_err(PaxosError::Storage)?;
        let _ = store.load_proposer().map_err(PaxosError::Storage)?;
        let halted_fork = store.load_halted_fork();
        Ok(Self {
            device_id,
            key,
            store,
            state,
            chain,
            halted_fork,
            acceptor,
            active: None,
        })
    }

    pub fn is_node(&self) -> bool {
        self.state
            .root
            .nodes
            .iter()
            .any(|n| n.device == self.device_id)
    }

    pub fn majority(&self) -> usize {
        (self.state.root.nodes.len() / 2) + 1
    }

    fn node_ids(&self) -> Vec<u32> {
        self.state.root.nodes.iter().map(|n| n.device).collect()
    }

    fn effective_acceptor(&self) -> AcceptorRecord {
        let target_h = self.state.height + 1;
        match self.acceptor {
            Some(ref rec) if rec.height == target_h && rec.head == self.state.head => rec.clone(),
            _ => AcceptorRecord {
                height: target_h,
                head: self.state.head,
                promised: None,
                accepted: None,
                accepted_at: None,
            },
        }
    }

    /// Returns true if this node holds an accepted, uncommitted block for `height + 1` (section 2.3 `Busy`).
    pub fn is_busy(&self) -> bool {
        self.effective_acceptor().accepted.is_some()
    }

    /// Returns true if this node currently has an active Paxos proposal round in flight.
    pub fn has_active_proposal(&self) -> bool {
        self.active.is_some()
    }

    /// Returns true if this node has held an accepted block for >= 10 s and should propose it (section 2.2).
    pub fn unfinished_takeover_due(&self, now: i64) -> bool {
        let rec = self.effective_acceptor();
        match (rec.accepted, rec.accepted_at) {
            (Some(_), Some(at)) => now.saturating_sub(at) >= UNFINISHED_TAKEOVER_SECS,
            _ => false,
        }
    }

    /// Start a new Paxos round for `state.height + 1`, optionally carrying a submitted `entry`.
    /// Persists the new round before returning `Prepare` messages.
    pub fn start_proposal(&mut self, entry: Option<Entry>, now: i64) -> Result<Vec<Outbound>, PaxosError> {
        if self.halted_fork {
            return Err(PaxosError::Forked);
        }
        if !self.is_node() {
            return Err(PaxosError::NotNode);
        }
        if let Some(ref e) = entry {
            if e.body
                .changes
                .iter()
                .any(|c| matches!(c, Change::Recover { .. }))
            {
                return Err(PaxosError::Invalid("Recover never comes by Submit"));
            }
        }

        let target_h = self.state.height + 1;
        let prev_round = match self.store.load_proposer().map_err(PaxosError::Storage)? {
            Some(p) if p.height == target_h && p.head == self.state.head => p.round,
            _ => 0,
        };
        let acc_round = self
            .effective_acceptor()
            .promised
            .map(|b| b.round)
            .unwrap_or(0);
        let new_round = prev_round
            .max(acc_round)
            .checked_add(1)
            .ok_or(PaxosError::Invalid("round overflow"))?;

        let ballot = Ballot {
            round: new_round,
            node: self.device_id,
        };
        self.store
            .save_proposer(&ProposerRecord {
                height: target_h,
                head: self.state.head,
                round: new_round,
                sent_accept: None,
            })
            .map_err(PaxosError::Storage)?;

        self.active = Some(ActiveProposal {
            height: target_h,
            head: self.state.head,
            ballot,
            entry,
            promises: BTreeMap::new(),
            accept_block: None,
            votes: BTreeMap::new(),
        });

        let prep = Prepare {
            height: target_h,
            prev: self.state.head,
            ballot,
        };
        let mut out = Vec::new();
        for nid in self.node_ids() {
            if nid == self.device_id {
                // Process locally immediately (single-node networks need zero network round trips).
                if let Some(reply) = self.handle_prepare(self.device_id, prep.clone(), now)? {
                    match reply {
                        PaxosMessage::Promise(p) => {
                            out.extend(self.handle_promise(self.device_id, p, now)?);
                        }
                        PaxosMessage::Nack(_) => {
                            self.active = None;
                            return Ok(Vec::new());
                        }
                        _ => {}
                    }
                }
            } else {
                out.push(Outbound {
                    to: nid,
                    msg: PaxosMessage::Prepare(prep.clone()),
                });
            }
        }
        Ok(out)
    }

    /// Dispatch an incoming Paxos message from `from_node`.
    pub fn handle_message(
        &mut self,
        from_node: u32,
        msg: PaxosMessage,
        now: i64,
    ) -> Result<Vec<Outbound>, PaxosError> {
        if self.halted_fork {
            return Err(PaxosError::Forked);
        }
        match msg {
            PaxosMessage::Prepare(p) => {
                if let Some(reply) = self.handle_prepare(from_node, p, now)? {
                    Ok(vec![Outbound {
                        to: from_node,
                        msg: reply,
                    }])
                } else {
                    Ok(Vec::new())
                }
            }
            PaxosMessage::Promise(p) => self.handle_promise(from_node, p, now),
            PaxosMessage::Accept(a) => {
                if let Some(reply) = self.handle_accept(from_node, a, now)? {
                    Ok(vec![Outbound {
                        to: from_node,
                        msg: reply,
                    }])
                } else {
                    Ok(Vec::new())
                }
            }
            PaxosMessage::Vote(v) => self.handle_vote(from_node, v),
            PaxosMessage::Nack(n) => {
                self.handle_nack(from_node, n);
                Ok(Vec::new())
            }
            PaxosMessage::Commit(c) => {
                self.handle_commit(c)?;
                Ok(Vec::new())
            }
            PaxosMessage::Error(_) => Ok(Vec::new()),
        }
    }

    fn handle_prepare(
        &mut self,
        from_node: u32,
        p: Prepare,
        _now: i64,
    ) -> Result<Option<PaxosMessage>, PaxosError> {
        if !self.is_node() {
            return Ok(Some(PaxosMessage::Error(ErrorCode::NotNode)));
        }
        let valid_sender = self.state.root.nodes.iter().any(|n| n.device == from_node);
        if !valid_sender || p.ballot.node != from_node || p.ballot.round < 1 {
            return Ok(None);
        }
        let target_h = self.state.height + 1;
        if p.height <= self.state.height {
            return Ok(Some(PaxosMessage::Error(ErrorCode::Committed)));
        }
        if p.height > target_h {
            return Ok(Some(PaxosMessage::Error(ErrorCode::Behind)));
        }
        if p.prev != self.state.head {
            return Err(PaxosError::BranchMismatch);
        }

        let mut rec = self.effective_acceptor();
        if let Some(promised) = rec.promised {
            if p.ballot <= promised {
                return Ok(Some(PaxosMessage::Nack(Nack {
                    height: target_h,
                    promised,
                })));
            }
        }

        rec.promised = Some(p.ballot);
        self.store
            .save_acceptor(&rec)
            .map_err(PaxosError::Storage)?;
        let accepted = rec.accepted.clone();
        self.acceptor = Some(rec);
        Ok(Some(PaxosMessage::Promise(Promise {
            height: target_h,
            ballot: p.ballot,
            accepted,
        })))
    }

    fn handle_promise(
        &mut self,
        from_node: u32,
        p: Promise,
        now: i64,
    ) -> Result<Vec<Outbound>, PaxosError> {
        if !self.state.root.nodes.iter().any(|n| n.device == from_node) {
            return Ok(Vec::new());
        }
        let maj = self.majority();
        let Some(act) = self.active.as_mut() else {
            return Ok(Vec::new());
        };
        if p.height != act.height || p.ballot != act.ballot || act.head != self.state.head {
            return Ok(Vec::new());
        }
        if act.accept_block.is_some() {
            return Ok(Vec::new());
        }

        // Ignore any promised accepted block that does not follow our head (section 2.2).
        let filtered = p
            .accepted
            .filter(|ab| ab.block.header.prev == self.state.head && ab.block.header.height == act.height);
        act.promises.insert(from_node, filtered);

        if act.promises.len() < maj {
            return Ok(Vec::new());
        }

        // Choose highest-ballot accepted block if any, else build a fresh block from submitted entry.
        let highest_accepted = act
            .promises
            .values()
            .filter_map(|v| v.as_ref())
            .max_by_key(|ab| ab.ballot)
            .cloned();

        let (block, fresh) = if let Some(ab) = highest_accepted {
            (ab.block, false)
        } else if let Some(entry) = act.entry.clone() {
            let block_time = now.max(entry.body.time).max(self.state.time + 1);
            let block = Block {
                header: Header {
                    height: act.height,
                    prev: self.state.head,
                    time: block_time,
                    entry: entry.entry_hash(),
                },
                entry,
            };
            // Verify locally before proposing.
            self.state.apply_block(&block)?;
            (block, true)
        } else {
            // Takeover probe found no accepted block.
            self.active = None;
            return Ok(Vec::new());
        };

        let ballot = act.ballot;
        let bid = block.id();

        // Guard: never send two different Accepts for the same ballot even across restarts.
        if let Some(prev_prop) = self.store.load_proposer().map_err(PaxosError::Storage)? {
            if prev_prop.height == act.height && prev_prop.head == act.head {
                if let Some((b, h)) = prev_prop.sent_accept {
                    if b == ballot && h != bid {
                        return Err(PaxosError::Invalid("refusing duplicate Accept for same ballot"));
                    }
                }
            }
        }
        self.store
            .save_proposer(&ProposerRecord {
                height: act.height,
                head: act.head,
                round: ballot.round,
                sent_accept: Some((ballot, bid)),
            })
            .map_err(PaxosError::Storage)?;

        act.accept_block = Some(block.clone());
        let accept_msg = Accept {
            ballot,
            block,
            fresh,
        };

        let mut out = Vec::new();
        for nid in self.node_ids() {
            if nid == self.device_id {
                if let Some(reply) = self.handle_accept(self.device_id, accept_msg.clone(), now)? {
                    if let PaxosMessage::Vote(v) = reply {
                        out.extend(self.handle_vote(self.device_id, v)?);
                    }
                }
            } else {
                out.push(Outbound {
                    to: nid,
                    msg: PaxosMessage::Accept(accept_msg.clone()),
                });
            }
        }
        Ok(out)
    }

    fn handle_accept(
        &mut self,
        from_node: u32,
        a: Accept,
        now: i64,
    ) -> Result<Option<PaxosMessage>, PaxosError> {
        if !self.is_node() {
            return Ok(Some(PaxosMessage::Error(ErrorCode::NotNode)));
        }
        let valid_sender = self.state.root.nodes.iter().any(|n| n.device == from_node);
        if !valid_sender || a.ballot.node != from_node || a.ballot.round < 1 {
            return Ok(None);
        }
        // Recover is never voted on.
        if a.block
            .entry
            .body
            .changes
            .iter()
            .any(|c| matches!(c, Change::Recover { .. }))
        {
            return Ok(None);
        }
        let target_h = self.state.height + 1;
        if a.block.header.height <= self.state.height {
            return Ok(Some(PaxosMessage::Error(ErrorCode::Committed)));
        }
        if a.block.header.height > target_h {
            return Ok(Some(PaxosMessage::Error(ErrorCode::Behind)));
        }
        if a.block.header.prev != self.state.head {
            return Err(PaxosError::BranchMismatch);
        }

        // Clock checks (section 2.2)
        if a.block.header.time > now.saturating_add(CLOCK_SKEW_SECS) {
            return Ok(None);
        }
        if a.fresh && a.block.header.time < now.saturating_sub(CLOCK_SKEW_SECS) {
            return Ok(None);
        }

        let mut rec = self.effective_acceptor();
        if let Some(promised) = rec.promised {
            if a.ballot < promised {
                return Ok(Some(PaxosMessage::Nack(Nack {
                    height: target_h,
                    promised,
                })));
            }
        }

        // Must apply cleanly against current state.
        if self.state.apply_block(&a.block).is_err() {
            return Ok(None);
        }

        rec.promised = Some(a.ballot);
        rec.accepted = Some(AcceptedBlock {
            ballot: a.ballot,
            block: a.block.clone(),
        });
        rec.accepted_at = Some(now);
        self.store
            .save_acceptor(&rec)
            .map_err(PaxosError::Storage)?;
        self.acceptor = Some(rec);

        let bid = a.block.id();
        let vote_val = encode_vote_value(
            &self.state.network,
            target_h,
            a.ballot,
            &bid,
            self.device_id,
        );
        let sig = self
            .key
            .sign_deterministic("vote", &vote_val)
            .map_err(|e| PaxosError::Ledger(LedgerError::Crypto(e)))?;

        Ok(Some(PaxosMessage::Vote(Vote {
            ballot: a.ballot,
            sig,
        })))
    }

    fn handle_vote(&mut self, from_node: u32, v: Vote) -> Result<Vec<Outbound>, PaxosError> {
        if !self.state.root.nodes.iter().any(|n| n.device == from_node) {
            return Ok(Vec::new());
        }
        let maj = self.majority();
        let (block, ballot, reached) = {
            let Some(act) = self.active.as_mut() else {
                return Ok(Vec::new());
            };
            if v.ballot != act.ballot || act.head != self.state.head {
                return Ok(Vec::new());
            }
            let Some(ref block) = act.accept_block else {
                return Ok(Vec::new());
            };
            let Some(dev) = self.state.devices.get(&from_node) else {
                return Ok(Vec::new());
            };
            let bid = block.id();
            let vote_val = encode_vote_value(
                &self.state.network,
                block.header.height,
                v.ballot,
                &bid,
                from_node,
            );
            if dev.key.verify("vote", &vote_val, &v.sig).is_err() {
                return Ok(Vec::new());
            }
            act.votes.insert(
                from_node,
                NodeVote {
                    node: from_node,
                    sig: v.sig,
                },
            );
            (block.clone(), act.ballot, act.votes.len() >= maj)
        };

        if !reached {
            return Ok(Vec::new());
        }

        let votes: Vec<NodeVote> = self
            .active
            .take()
            .unwrap()
            .votes
            .into_values()
            .collect();
        let cert = Certificate { ballot, votes };
        let commit = Commit {
            block: block.clone(),
            cert: Some(cert),
        };
        let old_nodes = self.node_ids();
        self.handle_commit(commit.clone())?;

        // Notify both old and new Root nodes.
        let mut recipients: BTreeSet<u32> = old_nodes.into_iter().collect();
        recipients.extend(self.node_ids());
        recipients.remove(&self.device_id);
        Ok(recipients
            .into_iter()
            .map(|to| Outbound {
                to,
                msg: PaxosMessage::Commit(commit.clone()),
            })
            .collect())
    }

    fn handle_nack(&mut self, from_node: u32, n: Nack) {
        if !self.state.root.nodes.iter().any(|n| n.device == from_node) {
            return;
        }
        if let Some(ref act) = self.active {
            if n.height == act.height && n.promised >= act.ballot {
                // Bump persisted round hint so next attempt exceeds n.promised.round.
                let next_base = n.promised.round;
                let _ = self.store.save_proposer(&ProposerRecord {
                    height: act.height,
                    head: act.head,
                    round: next_base,
                    sent_accept: None,
                });
                self.active = None;
            }
        }
    }

    pub fn handle_commit(&mut self, c: Commit) -> Result<(), PaxosError> {
        if self.halted_fork {
            return Err(PaxosError::Forked);
        }
        let h = c.block.header.height;
        if h <= self.state.height {
            if let Some((existing, _)) = self.chain.get(h as usize) {
                if existing.id() == c.block.id() {
                    return Ok(());
                }
            }
            return Err(PaxosError::BranchMismatch);
        }
        if h > self.state.height + 1 {
            return Err(PaxosError::Protocol(ErrorCode::Behind));
        }
        if c.block.header.prev != self.state.head {
            return Err(PaxosError::BranchMismatch);
        }
        self.state.verify_certificate(&c.block, c.cert.as_ref())?;
        let new_state = self.state.apply_block(&c.block)?;
        let mut new_chain = self.chain.clone();
        new_chain.push((c.block, c.cert));
        self.store
            .save_chain(&new_chain)
            .map_err(PaxosError::Storage)?;
        self.state = new_state;
        self.chain = new_chain;
        self.active = None;
        Ok(())
    }

    /// Operator applies a `Recover` entry locally on one node of the new Root (section 2.2).
    pub fn apply_local_recover(
        &mut self,
        entry: Entry,
        now: i64,
    ) -> Result<Vec<Outbound>, PaxosError> {
        if self.halted_fork {
            return Err(PaxosError::Forked);
        }
        if !entry
            .body
            .changes
            .iter()
            .any(|c| matches!(c, Change::Recover { .. }))
        {
            return Err(PaxosError::Invalid("not a Recover entry"));
        }
        if entry.body.time > now.saturating_add(CLOCK_SKEW_SECS) {
            return Err(PaxosError::Clock("Recover time > 300 s ahead of clock"));
        }
        let block = Block {
            header: Header {
                height: self.state.height + 1,
                prev: self.state.head,
                time: entry.body.time,
                entry: entry.entry_hash(),
            },
            entry,
        };
        let commit = Commit { block, cert: None };
        let old_nodes = self.node_ids();
        self.handle_commit(commit.clone())?;
        let mut recipients: BTreeSet<u32> = old_nodes.into_iter().collect();
        recipients.extend(self.node_ids());
        recipients.remove(&self.device_id);
        Ok(recipients
            .into_iter()
            .map(|to| Outbound {
                to,
                msg: PaxosMessage::Commit(commit.clone()),
            })
            .collect())
    }

    /// Sync and compare a peer's full chain from genesis (section 2.3 Changing branch).
    pub fn compare_and_switch(
        &mut self,
        peer_chain: &[(Block, Option<Certificate>)],
    ) -> Result<SwitchResult, PaxosError> {
        let peer_state = replay_chain(peer_chain)?;
        let our_blocks: Vec<Block> = self.chain.iter().map(|(b, _)| b.clone()).collect();
        let peer_blocks: Vec<Block> = peer_chain.iter().map(|(b, _)| b.clone()).collect();
        match compare_branches(&our_blocks, &peer_blocks) {
            BranchOutcome::Equal | BranchOutcome::LeftWins => Ok(SwitchResult::KeptOurs),
            BranchOutcome::RightWins => {
                // The winner ends a fork. If saving it fails, the fork is found again.
                if self.halted_fork {
                    self.store.save_halted_fork(false).map_err(PaxosError::Storage)?;
                    self.halted_fork = false;
                }
                self.store
                    .save_chain(peer_chain)
                    .map_err(PaxosError::Storage)?;
                self.chain = peer_chain.to_vec();
                self.state = peer_state;
                self.active = None;
                let removed_self = !self.state.devices.contains_key(&self.device_id);
                Ok(SwitchResult::Switched { removed_self })
            }
            BranchOutcome::Fork => {
                self.halted_fork = true;
                self.active = None;
                let _ = self.store.save_halted_fork(true);
                Ok(SwitchResult::Fork)
            }
        }
    }
}

/// Replay and verify a full chain (genesis + blocks + certificates) from height 0.
pub fn replay_chain(chain: &[(Block, Option<Certificate>)]) -> Result<State, PaxosError> {
    if chain.is_empty() {
        return Err(PaxosError::Invalid("empty chain"));
    }
    let (genesis, gen_cert) = &chain[0];
    if gen_cert.is_some() {
        return Err(PaxosError::Ledger(LedgerError::Certificate(
            "certificate on genesis refused",
        )));
    }
    let mut state = State::from_genesis(genesis)?;
    for (block, cert) in &chain[1..] {
        state.verify_certificate(block, cert.as_ref())?;
        state = state.apply_block(block)?;
    }
    Ok(state)
}

/// Freshness tracker per section 2.3 (revocation deadline).
#[derive(Debug, Clone)]
pub struct FreshnessTracker {
    pub last_current: i64,
    acks: BTreeMap<u32, i64>,
}

impl FreshnessTracker {
    /// Initialize from a persisted `last_current` timestamp (0 = unconfirmed / stale until majority answers).
    pub fn from_stored(last_current: i64) -> Self {
        Self {
            last_current,
            acks: BTreeMap::new(),
        }
    }

    /// Clear cached node acks (must be called whenever changing branches).
    pub fn clear_acks(&mut self) {
        self.acks.clear();
    }

    /// When we asked `node` for the last time that it confirmed our state.
    pub fn answered(&self, node: u32) -> Option<i64> {
        self.acks.get(&node).copied()
    }

    /// Record a node's reply (or self-check for a node).
    /// Returns `true` if a majority confirmed freshness and `last_current` was updated.
    pub fn record_reply(
        &mut self,
        node: u32,
        asked_at: i64,
        peer_height: u64,
        peer_head: Hash,
        busy: bool,
        my_chain: &[(Block, Option<Certificate>)],
        state: &State,
    ) -> bool {
        if busy {
            return false;
        }
        if !state.root.nodes.iter().any(|n| n.device == node) {
            return false;
        }
        if peer_height > state.height {
            return false;
        }
        let Some((my_block, _)) = my_chain.get(peer_height as usize) else {
            return false;
        };
        if my_block.id() != peer_head {
            return false;
        }

        self.acks.insert(node, asked_at);
        let maj = (state.root.nodes.len() / 2) + 1;
        let mut valid_times: Vec<i64> = state
            .root
            .nodes
            .iter()
            .filter_map(|n| self.acks.get(&n.device).copied())
            .collect();
        if valid_times.len() >= maj {
            // The oldest of the newest majority is the moment as of which a majority confirmed current.
            valid_times.sort_unstable();
            let majority_time = valid_times[valid_times.len() - maj];
            self.last_current = majority_time;
            true
        } else {
            false
        }
    }

    /// True if `max_stale` has passed OR local clock moved backwards before `last_current`.
    pub fn is_stale(&self, now: i64, max_stale: u32) -> bool {
        if now < self.last_current {
            return true;
        }
        (now - self.last_current) > (max_stale as i64)
    }
}
