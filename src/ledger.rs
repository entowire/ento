use std::collections::{BTreeMap, BTreeSet};

use thiserror::Error;

use crate::codec::Encode;
use crate::crypto::{
    CryptoError, Hash, PublicKey, derive_join_pin, hash_labeled, ula_ipv6, validate_x25519_pk,
};
use crate::types::{
    Block, Certificate, Change, Device, Grant, PROTOCOL_VERSION, Policy, Prefix, Prefix4,
    Prefix6, Record, RecordId, Root, Selector, encode_vote_value,
};

pub const MAX_ENTRY_LIFETIME_SECS: i64 = 86_400;
pub const MIN_MAX_STALE_SECS: u32 = 600;
pub const MAX_MAX_STALE_SECS: u32 = 2_592_000;
pub const MAX_NODES: usize = 7;
pub const MAX_RELAYS: usize = 8;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum LedgerError {
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("frame error: {0}")]
    Frame(&'static str),
    #[error("signature error: {0}")]
    Signature(&'static str),
    #[error("authority error: {0}")]
    Authority(&'static str),
    #[error("change error: {0}")]
    Change(&'static str),
    #[error("integrity error: {0}")]
    Integrity(&'static str),
    #[error("certificate error: {0}")]
    Certificate(&'static str),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct State {
    pub network: Hash,
    pub root: Root,
    pub root_block: Hash,
    pub grants: BTreeMap<Hash, Grant>,
    pub devices: BTreeMap<u32, Device>,
    pub policy: Policy,
    pub next_device: u32,
    pub recent: BTreeMap<Hash, i64>,
    pub height: u64,
    pub head: Hash,
    pub time: i64,
}

impl State {
    /// Apply genesis (block 0) to produce the initial State.
    pub fn from_genesis(block: &Block) -> Result<Self, LedgerError> {
        let h = &block.header;
        let entry = &block.entry;
        let body = &entry.body;

        // Step 1: Frame
        if h.height != 0 {
            return Err(LedgerError::Frame("genesis height must be 0"));
        }
        if h.prev != [0u8; 48] {
            return Err(LedgerError::Frame("genesis prev must be zeros"));
        }
        if body.network != [0u8; 48] {
            return Err(LedgerError::Frame("genesis network must be zeros"));
        }
        if h.entry != entry.entry_hash() {
            return Err(LedgerError::Frame("entry hash mismatch"));
        }
        if h.time != body.time {
            return Err(LedgerError::Frame("genesis header time must equal entry time"));
        }
        let span = (body.expires as i128) - (body.time as i128);
        if span < 0 || span > (MAX_ENTRY_LIFETIME_SECS as i128) {
            return Err(LedgerError::Frame("invalid entry lifetime"));
        }
        if body.changes.is_empty() || body.changes.len() > 64 {
            return Err(LedgerError::Frame("invalid change count"));
        }

        // Genesis must contain exactly one Root, one Policy, and first devices (Put Device{0}), nothing else.
        let mut root_opt: Option<Root> = None;
        let mut policy_opt: Option<Policy> = None;
        let mut devices: BTreeMap<u32, Device> = BTreeMap::new();
        let mut next_device: u32 = 1;
        let mut required_keys: BTreeMap<Hash, PublicKey> = BTreeMap::new();

        for ch in &body.changes {
            match ch {
                Change::Put {
                    id: RecordId::Root,
                    was: None,
                    record: Record::Root(r),
                } => {
                    if root_opt.is_some() {
                        return Err(LedgerError::Change("duplicate Root in genesis"));
                    }
                    for k in &r.admins {
                        k.validate()?;
                        insert_unique_key(&mut required_keys, k)?;
                    }
                    r.recovery.validate()?;
                    insert_unique_key(&mut required_keys, &r.recovery)?;
                    root_opt = Some(r.clone());
                }
                Change::Put {
                    id: RecordId::Policy,
                    was: None,
                    record: Record::Policy(p),
                } => {
                    if policy_opt.is_some() {
                        return Err(LedgerError::Change("duplicate Policy in genesis"));
                    }
                    policy_opt = Some(p.clone());
                }
                Change::Put {
                    id: RecordId::Device(0),
                    was: None,
                    record: Record::Device(d),
                } => {
                    d.key.validate()?;
                    validate_x25519_pk(&d.wireguard)?;
                    insert_unique_key(&mut required_keys, &d.key)?;
                    let num = next_device;
                    next_device = next_device
                        .checked_add(1)
                        .ok_or(LedgerError::Integrity("device number overflow"))?;
                    devices.insert(num, d.clone());
                }
                _ => {
                    return Err(LedgerError::Authority(
                        "genesis may only hold one Root, one Policy, and initial Device{0} puts",
                    ));
                }
            }
        }

        let root = root_opt.ok_or(LedgerError::Authority("genesis missing Root"))?;
        let policy = policy_opt.ok_or(LedgerError::Authority("genesis missing Policy"))?;

        // Step 3 & 4: Every key in genesis must sign, strictly ascending key hashes, no others.
        let body_bytes = body.to_bytes();
        let mut seen_signers: BTreeSet<Hash> = BTreeSet::new();
        let mut prev_kh: Option<Hash> = None;
        for ks in &entry.signatures {
            if let Some(prev) = prev_kh {
                if ks.key_hash <= prev {
                    return Err(LedgerError::Signature("signatures not strictly ascending"));
                }
            }
            prev_kh = Some(ks.key_hash);
            let pk = required_keys
                .get(&ks.key_hash)
                .ok_or(LedgerError::Signature("unknown signer in genesis"))?;
            pk.verify("body", &body_bytes, &ks.sig)?;
            seen_signers.insert(ks.key_hash);
        }
        if seen_signers.len() != required_keys.len() {
            return Err(LedgerError::Authority("not every key in genesis signed"));
        }

        let network = hash_labeled("body", &body_bytes);
        let block_id = h.id();
        let mut recent = BTreeMap::new();
        recent.insert(network, body.expires);

        let st = State {
            network,
            root,
            root_block: block_id,
            grants: BTreeMap::new(),
            devices,
            policy,
            next_device,
            recent,
            height: 0,
            head: block_id,
            time: h.time,
        };
        check_integrity(&st, None, false)?;
        Ok(st)
    }

    /// Apply a non-genesis block according to section 2.1. Atomic: on error `self` is untouched.
    pub fn apply_block(&self, block: &Block) -> Result<Self, LedgerError> {
        let h = &block.header;
        let entry = &block.entry;
        let body = &entry.body;

        let is_recover = body
            .changes
            .iter()
            .any(|c| matches!(c, Change::Recover { .. }));

        // Step 1: Frame
        let expected_height = self
            .height
            .checked_add(1)
            .ok_or(LedgerError::Frame("height overflow"))?;
        if h.height != expected_height {
            return Err(LedgerError::Frame("wrong height"));
        }
        if h.prev != self.head {
            return Err(LedgerError::Frame("prev does not match head"));
        }
        if h.entry != entry.entry_hash() {
            return Err(LedgerError::Frame("entry hash mismatch"));
        }
        if h.time <= self.time {
            return Err(LedgerError::Frame("header time not after last block"));
        }
        let span = (body.expires as i128) - (body.time as i128);
        if span < 0 || span > (MAX_ENTRY_LIFETIME_SECS as i128) {
            return Err(LedgerError::Frame("entry lifetime invalid"));
        }
        if h.time < body.time || h.time > body.expires {
            return Err(LedgerError::Frame("header time outside entry window"));
        }
        if is_recover && h.time != body.time {
            return Err(LedgerError::Frame("Recover header time must equal entry time"));
        }
        if body.network != self.network {
            return Err(LedgerError::Frame("network mismatch"));
        }
        if body.changes.is_empty() || body.changes.len() > 64 {
            return Err(LedgerError::Frame("invalid change count"));
        }
        let body_bytes = body.to_bytes();
        let entry_id = hash_labeled("body", &body_bytes);
        if self.recent.contains_key(&entry_id) {
            return Err(LedgerError::Frame("replayed entry"));
        }

        // Work on a clone so errors leave `self` untouched.
        let mut next = self.clone();

        // Step 2: Expiry (drop Grants and recent ids with expires < header.time).
        next.grants.retain(|_, g| g.expires >= h.time);
        next.recent.retain(|_, exp| *exp >= h.time);

        // Build map of held keys from state before entry (after step 2 expiry).
        let mut held_keys: BTreeMap<Hash, PublicKey> = BTreeMap::new();
        for k in &next.root.admins {
            held_keys.insert(k.key_hash(), k.clone());
        }
        held_keys.insert(next.root.recovery.key_hash(), next.root.recovery.clone());
        for d in next.devices.values() {
            held_keys.insert(d.key.key_hash(), d.key.clone());
        }
        for g in next.grants.values() {
            held_keys.insert(g.key.key_hash(), g.key.clone());
        }

        // Collect introduced keys: Device/Grant key, Root admins/recovery not in held_keys.
        let mut introduced_keys: BTreeMap<Hash, PublicKey> = BTreeMap::new();
        for ch in &body.changes {
            match ch {
                Change::Put {
                    record: Record::Device(d),
                    ..
                } => {
                    d.key.validate()?;
                    validate_x25519_pk(&d.wireguard)?;
                    let kh = d.key.key_hash();
                    if !held_keys.contains_key(&kh) {
                        introduced_keys.insert(kh, d.key.clone());
                    }
                }
                Change::Put {
                    record: Record::Grant(g),
                    ..
                } => {
                    g.key.validate()?;
                    validate_x25519_pk(&g.wireguard)?;
                    let kh = g.key.key_hash();
                    if !held_keys.contains_key(&kh) {
                        introduced_keys.insert(kh, g.key.clone());
                    }
                }
                Change::Put {
                    record: Record::Root(r),
                    ..
                }
                | Change::Recover { root: r, .. } => {
                    for k in &r.admins {
                        k.validate()?;
                        let kh = k.key_hash();
                        if !held_keys.contains_key(&kh) {
                            introduced_keys.insert(kh, k.clone());
                        }
                    }
                    r.recovery.validate()?;
                    let rkh = r.recovery.key_hash();
                    if !held_keys.contains_key(&rkh) {
                        introduced_keys.insert(rkh, r.recovery.clone());
                    }
                }
                _ => {}
            }
        }

        // Step 3: Signatures (strictly ascending, verify every signer, refuse unknown).
        let mut signer_set: BTreeSet<Hash> = BTreeSet::new();
        let mut prev_kh: Option<Hash> = None;
        for ks in &entry.signatures {
            if let Some(prev) = prev_kh {
                if ks.key_hash <= prev {
                    return Err(LedgerError::Signature("signatures not strictly ascending"));
                }
            }
            prev_kh = Some(ks.key_hash);
            let pk = held_keys
                .get(&ks.key_hash)
                .or_else(|| introduced_keys.get(&ks.key_hash))
                .ok_or(LedgerError::Signature("signer neither held nor introduced"))?;
            pk.verify("body", &body_bytes, &ks.sig)?;
            signer_set.insert(ks.key_hash);
        }

        // Every introduced key must sign.
        for ikh in introduced_keys.keys() {
            if !signer_set.contains(ikh) {
                return Err(LedgerError::Authority("introduced key did not sign"));
            }
        }

        // Step 4: Authority
        let recovery_kh = next.root.recovery.key_hash();
        let admin_khs: BTreeSet<Hash> = next.root.admins.iter().map(|k| k.key_hash()).collect();

        if is_recover {
            // Recover must be last; only Put(Device{0}) without tags/routes for nodes listed in new Root before it.
            let last_idx = body.changes.len() - 1;
            let new_root = match &body.changes[last_idx] {
                Change::Recover { after, root } => {
                    if *after != next.head {
                        return Err(LedgerError::Change("Recover.after does not match head"));
                    }
                    root
                }
                _ => return Err(LedgerError::Authority("Recover must be last in entry")),
            };
            let new_node_ids: BTreeSet<u32> = new_root.nodes.iter().map(|n| n.device).collect();
            let mut sim_next_dev = next.next_device;
            for ch in &body.changes[..last_idx] {
                match ch {
                    Change::Put {
                        id: RecordId::Device(0),
                        was: None,
                        record: Record::Device(d),
                    } => {
                        if !d.tags.is_empty() || !d.routes.is_empty() {
                            return Err(LedgerError::Authority(
                                "Recover node device must have no tags or routes",
                            ));
                        }
                        if !new_node_ids.contains(&sim_next_dev) {
                            return Err(LedgerError::Authority(
                                "Recover Put(Device{0}) not listed in new Root.nodes",
                            ));
                        }
                        sim_next_dev = sim_next_dev
                            .checked_add(1)
                            .ok_or(LedgerError::Integrity("device number overflow"))?;
                    }
                    _ => {
                        return Err(LedgerError::Authority(
                            "only Put(Device{0}) for new nodes may precede Recover",
                        ));
                    }
                }
            }
            // Signers must be recovery key + introduced keys, and no other.
            let mut expected: BTreeSet<Hash> = introduced_keys.keys().copied().collect();
            expected.insert(recovery_kh);
            if signer_set != expected {
                return Err(LedgerError::Authority(
                    "Recover must be signed by recovery key and introduced keys only",
                ));
            }
        } else if let Some(join_check) = detect_join(&body.changes) {
            // Check whether this is a join (signed by Grant key + new device key) vs an admin entry.
            let (dev, grant_id) = join_check;
            let grant = next
                .grants
                .get(&grant_id)
                .ok_or(LedgerError::Change("Grant not found"))?;
            let dev_kh = dev.key.key_hash();
            let mut join_expected = BTreeSet::new();
            join_expected.insert(grant_id);
            join_expected.insert(dev_kh);

            if signer_set == join_expected {
                // Authorized as join: enforce join-specific rules.
                let dev_tags: BTreeSet<_> = dev.tags.iter().collect();
                let grant_tags: BTreeSet<_> = grant.tags.iter().collect();
                if dev_tags != grant_tags || !dev.routes.is_empty() {
                    return Err(LedgerError::Authority(
                        "join tags must equal Grant tags and routes must be empty",
                    ));
                }
                if held_keys.contains_key(&dev_kh) {
                    return Err(LedgerError::Authority("join device key already held"));
                }
            } else {
                // Otherwise must satisfy standard admin threshold (and no extra signers).
                check_admin_authority(&signer_set, &admin_khs, next.root.threshold, &introduced_keys)?;
            }
        } else {
            check_admin_authority(&signer_set, &admin_khs, next.root.threshold, &introduced_keys)?;
        }

        // Step 5: Changes, in order.
        let block_id = h.id();
        let old_root_before_entry = next.root.clone();
        let mut changed_ids: BTreeSet<RecordId> = BTreeSet::new();

        for ch in &body.changes {
            match ch {
                Change::Put { id, was, record } => match (id, record) {
                    (RecordId::Root, Record::Root(new_root)) => {
                        if !changed_ids.insert(RecordId::Root) {
                            return Err(LedgerError::Change("Root changed more than once"));
                        }
                        let expected_was = Record::Root(next.root.clone()).record_hash(RecordId::Root);
                        if *was != Some(expected_was) {
                            return Err(LedgerError::Change("Root was hash mismatch"));
                        }
                        if admin_was_removed(&next.root, new_root) {
                            next.grants.clear();
                        }
                        next.root = new_root.clone();
                        next.root_block = block_id;
                    }
                    (RecordId::Policy, Record::Policy(new_policy)) => {
                        if !changed_ids.insert(RecordId::Policy) {
                            return Err(LedgerError::Change("Policy changed more than once"));
                        }
                        let expected_was =
                            Record::Policy(next.policy.clone()).record_hash(RecordId::Policy);
                        if *was != Some(expected_was) {
                            return Err(LedgerError::Change("Policy was hash mismatch"));
                        }
                        next.policy = new_policy.clone();
                    }
                    (RecordId::Grant(gid), Record::Grant(new_grant)) => {
                        if *gid != new_grant.key.key_hash() {
                            return Err(LedgerError::Change("Grant id must equal its key hash"));
                        }
                        if !changed_ids.insert(RecordId::Grant(*gid)) {
                            return Err(LedgerError::Change("Grant changed more than once"));
                        }
                        match next.grants.get(gid) {
                            Some(old_grant) => {
                                let expected_was = Record::Grant(old_grant.clone())
                                    .record_hash(RecordId::Grant(*gid));
                                if *was != Some(expected_was) {
                                    return Err(LedgerError::Change("Grant was hash mismatch"));
                                }
                            }
                            None => {
                                if was.is_some() {
                                    return Err(LedgerError::Change("Grant was given for new Grant"));
                                }
                            }
                        }
                        next.grants.insert(*gid, new_grant.clone());
                    }
                    (RecordId::Device(0), Record::Device(new_dev)) => {
                        if was.is_some() {
                            return Err(LedgerError::Change("new Device{0} must have no was"));
                        }
                        let assigned = next.next_device;
                        next.next_device = next
                            .next_device
                            .checked_add(1)
                            .ok_or(LedgerError::Integrity("device number overflow"))?;
                        if !changed_ids.insert(RecordId::Device(assigned)) {
                            return Err(LedgerError::Change("Device changed more than once"));
                        }
                        next.devices.insert(assigned, new_dev.clone());
                    }
                    (RecordId::Device(num), Record::Device(new_dev)) => {
                        if !changed_ids.insert(RecordId::Device(*num)) {
                            return Err(LedgerError::Change("Device changed more than once"));
                        }
                        let old_dev = next
                            .devices
                            .get(num)
                            .ok_or(LedgerError::Change("Put on non-existent Device (use Device{0} for new)"))?;
                        let expected_was =
                            Record::Device(old_dev.clone()).record_hash(RecordId::Device(*num));
                        if *was != Some(expected_was) {
                            return Err(LedgerError::Change("Device was hash mismatch"));
                        }
                        // Keys never change.
                        if new_dev.key != old_dev.key || new_dev.wireguard != old_dev.wireguard {
                            return Err(LedgerError::Authority(
                                "device key and wireguard may not change",
                            ));
                        }
                        next.devices.insert(*num, new_dev.clone());
                    }
                    _ => return Err(LedgerError::Change("record type does not match RecordId")),
                },
                Change::Delete { id, was } => match id {
                    RecordId::Grant(gid) => {
                        if !changed_ids.insert(RecordId::Grant(*gid)) {
                            return Err(LedgerError::Change("Grant changed more than once"));
                        }
                        let old_grant = next
                            .grants
                            .get(gid)
                            .ok_or(LedgerError::Change("Delete non-existent Grant"))?;
                        let expected_was =
                            Record::Grant(old_grant.clone()).record_hash(RecordId::Grant(*gid));
                        if *was != expected_was {
                            return Err(LedgerError::Change("Grant delete was hash mismatch"));
                        }
                        next.grants.remove(gid);
                    }
                    RecordId::Device(num) => {
                        if !changed_ids.insert(RecordId::Device(*num)) {
                            return Err(LedgerError::Change("Device changed more than once"));
                        }
                        let old_dev = next
                            .devices
                            .get(num)
                            .ok_or(LedgerError::Change("Delete non-existent Device"))?;
                        let expected_was =
                            Record::Device(old_dev.clone()).record_hash(RecordId::Device(*num));
                        if *was != expected_was {
                            return Err(LedgerError::Change("Device delete was hash mismatch"));
                        }
                        next.devices.remove(num);
                    }
                    RecordId::Root | RecordId::Policy => {
                        return Err(LedgerError::Change("only Grants and Devices can be deleted"));
                    }
                },
                Change::Recover { after, root } => {
                    if *after != next.head {
                        return Err(LedgerError::Change("Recover.after does not match head"));
                    }
                    if !changed_ids.insert(RecordId::Root) {
                        return Err(LedgerError::Change("Root changed more than once"));
                    }
                    if admin_was_removed(&next.root, root) {
                        next.grants.clear();
                    }
                    next.root = root.clone();
                    next.root_block = block_id;
                }
            }
        }

        next.recent.insert(entry_id, body.expires);
        next.height = h.height;
        next.head = block_id;
        next.time = h.time;

        // Step 6: Integrity of the result
        check_integrity(&next, Some(&old_root_before_entry), is_recover)?;
        Ok(next)
    }

    /// Verify a Certificate for `block` against the Root of this state (`h - 1`) per section 2.2.
    pub fn verify_certificate(
        &self,
        block: &Block,
        cert: Option<&Certificate>,
    ) -> Result<(), LedgerError> {
        let is_recover = block
            .entry
            .body
            .changes
            .iter()
            .any(|c| matches!(c, Change::Recover { .. }));
        let is_genesis = block.header.height == 0;

        if is_genesis || is_recover {
            if cert.is_some() {
                return Err(LedgerError::Certificate(
                    "certificate on genesis or Recover is refused",
                ));
            }
            return Ok(());
        }

        let cert = cert.ok_or(LedgerError::Certificate("missing certificate"))?;
        let node_ids: BTreeSet<u32> = self.root.nodes.iter().map(|n| n.device).collect();
        if cert.ballot.round < 1 || !node_ids.contains(&cert.ballot.node) {
            return Err(LedgerError::Certificate("invalid ballot"));
        }
        let majority = (node_ids.len() / 2) + 1;
        if cert.votes.len() < majority {
            return Err(LedgerError::Certificate("fewer than a majority of votes"));
        }
        let block_id = block.id();
        let mut prev_node: Option<u32> = None;
        for v in &cert.votes {
            if let Some(prev) = prev_node {
                if v.node <= prev {
                    return Err(LedgerError::Certificate("votes not strictly ascending"));
                }
            }
            prev_node = Some(v.node);
            if !node_ids.contains(&v.node) {
                return Err(LedgerError::Certificate("voter not in Root.nodes"));
            }
            let dev = self
                .devices
                .get(&v.node)
                .ok_or(LedgerError::Certificate("voter device missing"))?;
            let vote_val = encode_vote_value(
                &self.network,
                block.header.height,
                cert.ballot,
                &block_id,
                v.node,
            );
            dev.key
                .verify("vote", &vote_val, &v.sig)
                .map_err(|_| LedgerError::Certificate("invalid vote signature"))?;
        }
        Ok(())
    }
}

/// Compare two verified chains starting from genesis (section 2: Two branches).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BranchOutcome {
    Equal,
    LeftWins,
    RightWins,
    Fork,
}

pub fn compare_branches(left: &[Block], right: &[Block]) -> BranchOutcome {
    let mut common = 0usize;
    while common < left.len() && common < right.len() && left[common].id() == right[common].id() {
        common += 1;
    }
    if common == left.len() && common == right.len() {
        return BranchOutcome::Equal;
    }
    if common == left.len() {
        return BranchOutcome::RightWins;
    }
    if common == right.len() {
        return BranchOutcome::LeftWins;
    }
    let left_has_recover = left[common..]
        .iter()
        .any(|b| b.entry.body.changes.iter().any(|c| matches!(c, Change::Recover { .. })));
    let right_has_recover = right[common..]
        .iter()
        .any(|b| b.entry.body.changes.iter().any(|c| matches!(c, Change::Recover { .. })));
    match (left_has_recover, right_has_recover) {
        (true, false) => BranchOutcome::LeftWins,
        (false, true) => BranchOutcome::RightWins,
        _ => BranchOutcome::Fork,
    }
}

/// Verify a joiner's `Grant.pin` against any Root block in the verified chain (section 3).
pub fn verify_join_pin(seed: &[u8; 16], grant_pin: &[u8; 32], chain: &[Block]) -> bool {
    for b in chain {
        let sets_root = b.entry.body.changes.iter().any(|c| {
            matches!(
                c,
                Change::Put {
                    id: RecordId::Root,
                    ..
                } | Change::Recover { .. }
            )
        });
        if sets_root {
            let expected = derive_join_pin(seed, &b.id());
            if crate::crypto::ct_eq(&expected, grant_pin) {
                return true;
            }
        }
    }
    false
}

fn insert_unique_key(map: &mut BTreeMap<Hash, PublicKey>, pk: &PublicKey) -> Result<(), LedgerError> {
    let kh = pk.key_hash();
    if map.insert(kh, pk.clone()).is_some() {
        return Err(LedgerError::Integrity("signing key has two holders"));
    }
    Ok(())
}

fn detect_join(changes: &[Change]) -> Option<(&Device, Hash)> {
    if changes.len() != 2 {
        return None;
    }
    match (&changes[0], &changes[1]) {
        (
            Change::Put {
                id: RecordId::Device(0),
                was: None,
                record: Record::Device(d),
            },
            Change::Delete {
                id: RecordId::Grant(gid),
                ..
            },
        ) => Some((d, *gid)),
        _ => None,
    }
}

fn check_admin_authority(
    signer_set: &BTreeSet<Hash>,
    admin_khs: &BTreeSet<Hash>,
    threshold: u8,
    introduced_keys: &BTreeMap<Hash, PublicKey>,
) -> Result<(), LedgerError> {
    let mut admin_count = 0usize;
    for s in signer_set {
        let is_admin = admin_khs.contains(s);
        let is_intro = introduced_keys.contains_key(s);
        if is_admin {
            admin_count += 1;
        }
        if !is_admin && !is_intro {
            return Err(LedgerError::Authority("non-admin, non-introduced signer"));
        }
    }
    if admin_count < (threshold as usize) {
        return Err(LedgerError::Authority("below admin threshold"));
    }
    Ok(())
}

fn admin_was_removed(old_root: &Root, new_root: &Root) -> bool {
    let new_set: BTreeSet<Hash> = new_root.admins.iter().map(|k| k.key_hash()).collect();
    old_root.admins.iter().any(|k| !new_set.contains(&k.key_hash()))
}

fn forbidden_v4_ranges() -> [Prefix4; 4] {
    [
        Prefix4 { addr: [0, 0, 0, 0], len: 8 },
        Prefix4 { addr: [127, 0, 0, 0], len: 8 },
        Prefix4 { addr: [169, 254, 0, 0], len: 16 },
        Prefix4 { addr: [224, 0, 0, 0], len: 3 },
    ]
}

fn forbidden_v6_ranges() -> [Prefix6; 3] {
    [
        Prefix6 { addr: [0; 16], len: 80 },
        Prefix6 {
            addr: [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            len: 10,
        },
        Prefix6 {
            addr: [0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            len: 8,
        },
    ]
}

fn ula_prefix6(network: &Hash) -> Prefix6 {
    let ip = ula_ipv6(network, 0).octets();
    let mut addr = [0u8; 16];
    addr[..6].copy_from_slice(&ip[..6]);
    Prefix6 { addr, len: 48 }
}

fn check_integrity(
    st: &State,
    prev_root: Option<&Root>,
    is_recover: bool,
) -> Result<(), LedgerError> {
    let r = &st.root;

    if r.admins.is_empty() || r.threshold < 1 || (r.threshold as usize) > r.admins.len() {
        return Err(LedgerError::Integrity("invalid admin threshold"));
    }
    if r.nodes.is_empty() || r.nodes.len() > MAX_NODES {
        return Err(LedgerError::Integrity("invalid node count"));
    }
    if r.relays.len() > MAX_RELAYS {
        return Err(LedgerError::Integrity("too many relays"));
    }
    if r.max_stale < MIN_MAX_STALE_SECS || r.max_stale > MAX_MAX_STALE_SECS {
        return Err(LedgerError::Integrity("max_stale out of range"));
    }
    if r.protocol != PROTOCOL_VERSION {
        return Err(LedgerError::Integrity("protocol version must be 1"));
    }
    if r.ipv4.len < 8 || r.ipv4.len > 30 {
        return Err(LedgerError::Integrity("Root.ipv4 length must be /8 to /30"));
    }
    for bad in &forbidden_v4_ranges() {
        if r.ipv4.overlaps(bad) {
            return Err(LedgerError::Integrity("Root.ipv4 overlaps forbidden range"));
        }
    }

    if let Some(old) = prev_root {
        if r.ipv4 != old.ipv4 {
            return Err(LedgerError::Integrity("Root.ipv4 cannot change"));
        }
        if r.protocol < old.protocol {
            return Err(LedgerError::Integrity("Root.protocol cannot decrease"));
        }
        if !is_recover && r.recovery != old.recovery {
            return Err(LedgerError::Integrity("only Recover can change Root.recovery"));
        }
    }

    // Nodes exist as devices, no device listed twice.
    let mut seen_nodes: BTreeSet<u32> = BTreeSet::new();
    for n in &r.nodes {
        if !st.devices.contains_key(&n.device) {
            return Err(LedgerError::Integrity("node device does not exist"));
        }
        if !seen_nodes.insert(n.device) {
            return Err(LedgerError::Integrity("node device listed twice"));
        }
    }

    // No signing key has two holders; unique device names; unique WireGuard keys across Devices and Grants.
    let mut key_holders: BTreeSet<Hash> = BTreeSet::new();
    for k in &r.admins {
        k.validate()?;
        if !key_holders.insert(k.key_hash()) {
            return Err(LedgerError::Integrity("duplicate signing key holder"));
        }
    }
    r.recovery.validate()?;
    if !key_holders.insert(r.recovery.key_hash()) {
        return Err(LedgerError::Integrity("duplicate signing key holder"));
    }

    let mut names: BTreeSet<&str> = BTreeSet::new();
    let mut wg_keys: BTreeSet<[u8; 32]> = BTreeSet::new();
    let max_num = r.ipv4.max_device_number();
    let net_v4 = Prefix::V4(r.ipv4);
    let net_v6 = Prefix::V6(ula_prefix6(&st.network));

    // Collect non-default routes per device for cross-device overlap check.
    let mut device_routes: Vec<(u32, Prefix)> = Vec::new();

    for (&num, d) in &st.devices {
        if num == 0 || (num as u64) > max_num {
            return Err(LedgerError::Integrity("device number exceeds IPv4 prefix"));
        }
        d.key.validate()?;
        if !key_holders.insert(d.key.key_hash()) {
            return Err(LedgerError::Integrity("duplicate signing key holder"));
        }
        validate_x25519_pk(&d.wireguard)?;
        if !wg_keys.insert(d.wireguard) {
            return Err(LedgerError::Integrity("duplicate WireGuard key"));
        }
        if !names.insert(d.name.as_str()) {
            return Err(LedgerError::Integrity("duplicate device name"));
        }
        for &route in &d.routes {
            if route.is_default() {
                continue;
            }
            match route {
                Prefix::V4(p4) => {
                    if p4.len < 8 {
                        return Err(LedgerError::Integrity("IPv4 route shorter than /8"));
                    }
                    for bad in &forbidden_v4_ranges() {
                        if p4.overlaps(bad) {
                            return Err(LedgerError::Integrity("IPv4 route in forbidden range"));
                        }
                    }
                }
                Prefix::V6(p6) => {
                    if p6.len < 16 {
                        return Err(LedgerError::Integrity("IPv6 route shorter than /16"));
                    }
                    for bad in &forbidden_v6_ranges() {
                        if p6.overlaps(bad) {
                            return Err(LedgerError::Integrity("IPv6 route in forbidden range"));
                        }
                    }
                }
            }
            if route.overlaps(&net_v4) || route.overlaps(&net_v6) {
                return Err(LedgerError::Integrity("route overlaps network addresses"));
            }
            for &(other_dev, other_route) in &device_routes {
                if other_dev != num && route.overlaps(&other_route) {
                    return Err(LedgerError::Integrity("route overlaps another device's route"));
                }
            }
            device_routes.push((num, route));
        }
    }

    for g in st.grants.values() {
        g.key.validate()?;
        if !key_holders.insert(g.key.key_hash()) {
            return Err(LedgerError::Integrity("duplicate signing key holder"));
        }
        validate_x25519_pk(&g.wireguard)?;
        if !wg_keys.insert(g.wireguard) {
            return Err(LedgerError::Integrity("duplicate WireGuard key"));
        }
    }

    // Policy rules: no empty sets, no Internet in `from`, every named Device exists.
    for rule in &st.policy.rules {
        if rule.from.is_empty() || rule.to.is_empty() || rule.ports.is_empty() {
            return Err(LedgerError::Integrity("policy rule has empty set"));
        }
        for sel in &rule.from {
            match sel {
                Selector::Internet => {
                    return Err(LedgerError::Integrity("Internet not allowed in from"));
                }
                Selector::Device(n) if !st.devices.contains_key(n) => {
                    return Err(LedgerError::Integrity("rule names non-existent device"));
                }
                _ => {}
            }
        }
        for sel in &rule.to {
            if let Selector::Device(n) = sel {
                if !st.devices.contains_key(n) {
                    return Err(LedgerError::Integrity("rule names non-existent device"));
                }
            }
        }
    }

    Ok(())
}
