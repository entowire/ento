use std::collections::BTreeMap;

use ml_kem::DecapsulationKey768;

use crate::crypto::{
    Hash, PublicKey, SigningKey, derive_psk, kem_decapsulate, kem_encapsulate, kem_generate,
};
use crate::types::{KeyOffer, KeyReply, Via};

pub const PSK_CLOCK_SKEW_SECS: i64 = 300;
pub const PSK_RETRY_SECS: i64 = 5;

/// Persisted generation counter store, keyed by peer signing key hash (`H("key", peer.key)`).
pub trait GenStore {
    fn get_last_gen(&self, peer_key_hash: &Hash) -> u64;
    fn set_last_gen(&mut self, peer_key_hash: Hash, generation: u64) -> Result<(), String>;
}

#[derive(Debug, Clone, Default)]
pub struct MemoryGenStore {
    pub gens: BTreeMap<Hash, u64>,
}

impl GenStore for MemoryGenStore {
    fn get_last_gen(&self, peer_key_hash: &Hash) -> u64 {
        self.gens.get(peer_key_hash).copied().unwrap_or(0)
    }

    fn set_last_gen(&mut self, peer_key_hash: Hash, generation: u64) -> Result<(), String> {
        self.gens.insert(peer_key_hash, generation);
        Ok(())
    }
}

struct InFlightOffer {
    generation: u64,
    sent_at: i64,
    offer_hash: Hash,
    dk: DecapsulationKey768,
}

struct PeerPskState {
    peer_id: u32,
    peer_key: PublicKey,
    peer_key_hash: Hash,
    current_psk: [u8; 32],
    has_working_session: bool,
    /// Handshakes go unanswered: the next key also starts one.
    stalled: bool,
    last_offered: u64,
    in_flight: Option<InFlightOffer>,
    retry_after: Option<i64>,
    /// Its clock was wrong before, and we said so.
    clock_warned: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PskInstall {
    pub peer_id: u32,
    pub psk: [u8; 32],
    /// Section 5 step 7: true on bringup/reboot/stalled handshake, false on scheduled rotation.
    pub trigger_handshake: bool,
    pub peer_via: Via,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfferOutcome {
    pub install: PskInstall,
    pub reply: KeyReply,
}

/// Section 5 ML-KEM-768 Preshared Key agreement engine.
pub struct PskManager<S: GenStore> {
    pub network: Hash,
    pub self_id: u32,
    self_key: SigningKey,
    pub store: S,
    peers: BTreeMap<u32, PeerPskState>,
}

impl<S: GenStore> PskManager<S> {
    pub fn new(network: Hash, self_id: u32, self_key: SigningKey, store: S) -> Self {
        Self {
            network,
            self_id,
            self_key,
            store,
            peers: BTreeMap::new(),
        }
    }

    /// Add a new peer with a random local PSK so no handshake can complete before agreement (step 1).
    pub fn add_peer(&mut self, peer_id: u32, peer_key: PublicKey) -> [u8; 32] {
        let mut psk = [0u8; 32];
        rand::fill(&mut psk);
        let peer_key_hash = peer_key.key_hash();
        self.peers.insert(
            peer_id,
            PeerPskState {
                peer_id,
                peer_key,
                peer_key_hash,
                current_psk: psk,
                has_working_session: false,
                stalled: false,
                last_offered: 0,
                in_flight: None,
                retry_after: None,
                clock_warned: false,
            },
        );
        psk
    }

    pub fn remove_peer(&mut self, peer_id: u32) {
        self.peers.remove(&peer_id);
    }

    pub fn set_working_session(&mut self, peer_id: u32, working: bool) {
        if let Some(p) = self.peers.get_mut(&peer_id) {
            p.has_working_session = working;
        }
    }

    /// Handshakes with this peer go unanswered, perhaps because the two hold different keys. Returns whether
    /// to offer a new one now: not if an offer is out, or will be repeated anyway.
    pub fn handshake_stalled(&mut self, peer_id: u32) -> bool {
        match self.peers.get_mut(&peer_id) {
            Some(p) if p.in_flight.is_none() && p.retry_after.is_none() => {
                p.stalled = true;
                true
            }
            _ => false,
        }
    }

    pub fn current_psk(&self, peer_id: u32) -> Option<[u8; 32]> {
        self.peers.get(&peer_id).map(|p| p.current_psk)
    }

    /// Clear an in-flight offer when the node reports the peer is offline, so we immediately
    /// accept the peer's own offer when it comes online instead of ignoring it for 5 s,
    /// while still retrying after `PSK_RETRY_SECS` if the peer never initiates.
    pub fn cancel_pending_offer(&mut self, peer_id: u32, now: i64) {
        if let Some(peer) = self.peers.get_mut(&peer_id) {
            peer.in_flight = None;
            if !peer.has_working_session {
                peer.retry_after = Some(now.saturating_add(PSK_RETRY_SECS));
            }
        }
    }

    /// Initiate a `KeyOffer` (step 2 / step 5 / step 7).
    /// Returns `None` if this is a scheduled rotation on a working session and `self_id > peer_id`.
    pub fn start_offer(
        &mut self,
        peer_id: u32,
        my_via: Via,
        now: i64,
        scheduled_rotation: bool,
    ) -> Option<KeyOffer> {
        let peer = self.peers.get_mut(&peer_id)?;
        if scheduled_rotation && peer.has_working_session && self.self_id > peer_id {
            // Section 5 step 7: only the lower device number initiates scheduled rotations.
            return None;
        }
        let stored = self.store.get_last_gen(&peer.peer_key_hash);
        let now_u = now.max(0) as u64;
        let next_gen = now_u
            .max(stored.saturating_add(1))
            .max(peer.last_offered.saturating_add(1));

        let (dk, ek_bytes) = kem_generate();
        let mut offer = KeyOffer {
            network: self.network,
            from: self.self_id,
            to: peer_id,
            generation: next_gen,
            via: my_via,
            kem: ek_bytes,
            sig: crate::crypto::Signature {
                mldsa: [0u8; crate::crypto::MLDSA_SIG_LEN],
                ed25519: [0u8; crate::crypto::ED25519_SIG_LEN],
            },
        };
        offer.sig = self.self_key.sign("offer", &offer.body_bytes()).ok()?;
        let offer_hash = offer.offer_hash();

        peer.last_offered = next_gen;
        peer.retry_after = None;
        peer.in_flight = Some(InFlightOffer {
            generation: next_gen,
            sent_at: now,
            offer_hash,
            dk,
        });
        Some(offer)
    }

    /// Check if an in-flight offer has timed out (>= 5 s without reply) or a cancelled offer
    /// is due for retry, and return a fresh retry offer (step 5).
    pub fn poll_retry(&mut self, peer_id: u32, my_via: Via, now: i64) -> Option<KeyOffer> {
        let should_retry = self.peers.get(&peer_id).is_some_and(|p| {
            p.in_flight
                .as_ref()
                .is_some_and(|inf| now.saturating_sub(inf.sent_at) >= PSK_RETRY_SECS)
                || (p.in_flight.is_none()
                    && !p.has_working_session
                    && p.retry_after.is_some_and(|t| now >= t))
        });
        if should_retry {
            self.start_offer(peer_id, my_via, now, false)
        } else {
            None
        }
    }

    /// Handle an incoming `KeyOffer` (steps 2, 3, 5).
    pub fn handle_offer(
        &mut self,
        offer: &KeyOffer,
        my_via: Via,
        now: i64,
    ) -> Option<OfferOutcome> {
        if offer.network != self.network || offer.to != self.self_id {
            return None;
        }
        let peer = self.peers.get_mut(&offer.from)?;

        // Verify signature before accepting generation or dropping own offer.
        if peer
            .peer_key
            .verify("offer", &offer.body_bytes(), &offer.sig)
            .is_err()
        {
            return None;
        }

        // Step 2: gen > last_gen and |gen - now| <= 300 s
        let last_gen = self.store.get_last_gen(&peer.peer_key_hash);
        if offer.generation <= last_gen {
            return None;
        }
        let diff = (offer.generation as i128) - (now as i128);
        if diff.abs() > (PSK_CLOCK_SKEW_SECS as i128) {
            if !std::mem::replace(&mut peer.clock_warned, true) {
                eprintln!(
                    "warning: no traffic with device #{}: its clock and ours are {} min apart (at most {} are allowed)",
                    offer.from,
                    diff.unsigned_abs() / 60,
                    PSK_CLOCK_SKEW_SECS / 60
                );
            }
            return None;
        }

        // Step 5 tie-break: lower number ignores peer's offer while its own offer is out, but remembers it.
        // Otherwise the same bytes could come again later, when the peer no longer has the key for them.
        // Higher number only drops its own offer AFTER validating signature, gen, time, and KEM.
        if peer.in_flight.is_some() && self.self_id < peer.peer_id {
            let _ = self.store.set_last_gen(peer.peer_key_hash, offer.generation);
            return None;
        }

        // Step 3: encapsulate, build reply, derive PSK, persist gen BEFORE installing/replying.
        let (ct, ss) = kem_encapsulate(&offer.kem).ok()?;
        let offer_hash = offer.offer_hash();
        let mut reply = KeyReply {
            network: self.network,
            offer: offer_hash,
            via: my_via,
            ct,
            sig: crate::crypto::Signature {
                mldsa: [0u8; crate::crypto::MLDSA_SIG_LEN],
                ed25519: [0u8; crate::crypto::ED25519_SIG_LEN],
            },
        };
        reply.sig = self.self_key.sign("reply", &reply.body_bytes()).ok()?;
        let reply_hash = reply.reply_hash();
        let psk = derive_psk(&self.network, &ss, &offer_hash, &reply_hash);

        if self
            .store
            .set_last_gen(peer.peer_key_hash, offer.generation)
            .is_err()
        {
            return None;
        }
        // Only now drop our own in-flight offer (higher-numbered device).
        peer.in_flight = None;
        peer.retry_after = None;
        peer.current_psk = psk;
        let trigger_handshake = std::mem::take(&mut peer.stalled) || !peer.has_working_session;

        Some(OfferOutcome {
            install: PskInstall {
                peer_id: peer.peer_id,
                psk,
                trigger_handshake,
                peer_via: offer.via.clone(),
            },
            reply,
        })
    }

    /// Handle an incoming `KeyReply` from `from_peer` (step 4).
    pub fn handle_reply(&mut self, from_peer: u32, reply: &KeyReply) -> Option<PskInstall> {
        if reply.network != self.network {
            return None;
        }
        let peer = self.peers.get_mut(&from_peer)?;
        let inf = peer.in_flight.as_ref()?;
        if reply.offer != inf.offer_hash {
            return None;
        }
        if peer
            .peer_key
            .verify("reply", &reply.body_bytes(), &reply.sig)
            .is_err()
        {
            return None;
        }

        let inf = peer.in_flight.take().unwrap();
        let ss = kem_decapsulate(&inf.dk, &reply.ct);
        let reply_hash = reply.reply_hash();
        let psk = derive_psk(&self.network, &ss, &inf.offer_hash, &reply_hash);

        // An offer of the peer that we ignored meanwhile may have a higher generation.
        let last_gen = self.store.get_last_gen(&peer.peer_key_hash).max(inf.generation);
        if self
            .store
            .set_last_gen(peer.peer_key_hash, last_gen)
            .is_err()
        {
            return None;
        }
        peer.retry_after = None;
        peer.current_psk = psk;
        let trigger_handshake = std::mem::take(&mut peer.stalled) || !peer.has_working_session;

        Some(PskInstall {
            peer_id: from_peer,
            psk,
            trigger_handshake,
            peer_via: reply.via.clone(),
        })
    }
}
