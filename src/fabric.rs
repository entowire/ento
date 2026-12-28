use std::collections::VecDeque;

use thiserror::Error;

use crate::codec::{CodecError, Decode, Decoder, Encode, Encoder, MAX_FRAME_BYTES};
use crate::crypto::{CryptoError, Hash, PublicKey, SigningKey};
use crate::ledger::State;
use crate::types::{
    Accept, Auth, AuthBody, Certificate, CertifiedBlock, Commit, Entry, ErrorCode, FRAME_ACCEPT,
    FRAME_AUTH, FRAME_COMMIT, FRAME_DELIVER, FRAME_ERROR, FRAME_NACK, FRAME_OK, FRAME_PREPARE,
    FRAME_PROMISE, FRAME_RELAY, FRAME_SEND, FRAME_SUBMIT, FRAME_SUBMITTED, FRAME_SYNC,
    FRAME_SYNCED, FRAME_VOTE, MAX_RELAY_PACKET, MAX_SEND_PAYLOAD, Nack, PROTOCOL_VERSION, Prepare,
    Promise, Vote,
};

#[derive(Debug, Error)]
pub enum FabricError {
    #[error("codec error: {0}")]
    Codec(#[from] CodecError),
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("frame length {0} out of bounds")]
    InvalidFrameLen(usize),
    #[error("unknown frame type: 0x{0:04x}")]
    UnknownFrameType(u16),
    #[error("auth error: {0}")]
    Auth(&'static str),
}

/// Every fabric frame defined in section 4 (plus Paxos 0x10-0x15).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FabricFrame {
    Ok {
        req: u32,
    },
    Error {
        req: u32,
        code: u16,
        msg: String,
    },
    Sync {
        req: u32,
        from: u64,
        wait: u16,
    },
    Synced {
        req: u32,
        height: u64,
        head: Hash,
        time: i64,
        blocks: Vec<CertifiedBlock>,
    },
    Submit {
        req: u32,
        entry: Entry,
    },
    Submitted {
        req: u32,
        height: u64,
        block: Hash,
        cert: Certificate,
    },
    Send {
        req: u32,
        to: u32,
        from: u32,
        payload: Vec<u8>,
    },
    Deliver {
        from: u32,
        payload: Vec<u8>,
    },
    Relay {
        peer: u32,
        packet: Vec<u8>,
    },
    Auth(Auth),
    Prepare(Prepare),
    Promise(Promise),
    Accept(Accept),
    Vote(Vote),
    Nack(Nack),
    Commit(Commit),
}

impl FabricFrame {
    /// Encode as `len: u32 || type: u16 || payload` where `len = 2 + payload.len()`.
    pub fn to_wire(&self) -> Result<Vec<u8>, FabricError> {
        let mut payload = Encoder::new();
        let ftype: u16 = match self {
            FabricFrame::Ok { req } => {
                payload.put_u32(*req);
                FRAME_OK
            }
            FabricFrame::Error { req, code, msg } => {
                payload.put_u32(*req);
                payload.put_u16(*code);
                payload.put_str(msg);
                FRAME_ERROR
            }
            FabricFrame::Sync { req, from, wait } => {
                payload.put_u32(*req);
                payload.put_u64(*from);
                payload.put_u16(*wait);
                FRAME_SYNC
            }
            FabricFrame::Synced {
                req,
                height,
                head,
                time,
                blocks,
            } => {
                payload.put_u32(*req);
                payload.put_u64(*height);
                payload.put_fixed(head);
                payload.put_i64(*time);
                payload.put_list(blocks);
                FRAME_SYNCED
            }
            FabricFrame::Submit { req, entry } => {
                payload.put_u32(*req);
                entry.encode(&mut payload);
                FRAME_SUBMIT
            }
            FabricFrame::Submitted {
                req,
                height,
                block,
                cert,
            } => {
                payload.put_u32(*req);
                payload.put_u64(*height);
                payload.put_fixed(block);
                cert.encode(&mut payload);
                FRAME_SUBMITTED
            }
            FabricFrame::Send {
                req,
                to,
                from,
                payload: p,
            } => {
                payload.put_u32(*req);
                payload.put_u32(*to);
                payload.put_u32(*from);
                payload.put_bytes(p);
                FRAME_SEND
            }
            FabricFrame::Deliver { from, payload: p } => {
                payload.put_u32(*from);
                payload.put_bytes(p);
                FRAME_DELIVER
            }
            FabricFrame::Relay { peer, packet } => {
                payload.put_u32(*peer);
                payload.put_bytes(packet);
                FRAME_RELAY
            }
            FabricFrame::Auth(a) => {
                a.encode(&mut payload);
                FRAME_AUTH
            }
            FabricFrame::Prepare(p) => {
                p.encode(&mut payload);
                FRAME_PREPARE
            }
            FabricFrame::Promise(p) => {
                p.encode(&mut payload);
                FRAME_PROMISE
            }
            FabricFrame::Accept(a) => {
                a.encode(&mut payload);
                FRAME_ACCEPT
            }
            FabricFrame::Vote(v) => {
                v.encode(&mut payload);
                FRAME_VOTE
            }
            FabricFrame::Nack(n) => {
                n.encode(&mut payload);
                FRAME_NACK
            }
            FabricFrame::Commit(c) => {
                c.encode(&mut payload);
                FRAME_COMMIT
            }
        };

        let pbytes = payload.into_bytes();
        let len = 2 + pbytes.len();
        if len > MAX_FRAME_BYTES {
            return Err(FabricError::InvalidFrameLen(len));
        }
        let mut out = Vec::with_capacity(4 + len);
        out.extend_from_slice(&(len as u32).to_be_bytes());
        out.extend_from_slice(&ftype.to_be_bytes());
        out.extend_from_slice(&pbytes);
        Ok(out)
    }

    /// Decode a frame body (the `len` bytes: `type: u16 || payload`).
    pub fn from_body(body: &[u8]) -> Result<Self, FabricError> {
        if body.len() < 2 || body.len() > MAX_FRAME_BYTES {
            return Err(FabricError::InvalidFrameLen(body.len()));
        }
        let ftype = u16::from_be_bytes([body[0], body[1]]);
        let mut dec = Decoder::new(&body[2..]);
        let frame = match ftype {
            FRAME_OK => FabricFrame::Ok {
                req: dec.get_u32()?,
            },
            FRAME_ERROR => FabricFrame::Error {
                req: dec.get_u32()?,
                code: dec.get_u16()?,
                msg: dec.get_str(4096)?,
            },
            FRAME_SYNC => FabricFrame::Sync {
                req: dec.get_u32()?,
                from: dec.get_u64()?,
                wait: dec.get_u16()?,
            },
            FRAME_SYNCED => FabricFrame::Synced {
                req: dec.get_u32()?,
                height: dec.get_u64()?,
                head: dec.get_fixed::<48>()?,
                time: dec.get_i64()?,
                blocks: dec.get_list()?,
            },
            FRAME_SUBMIT => FabricFrame::Submit {
                req: dec.get_u32()?,
                entry: Entry::decode(&mut dec)?,
            },
            FRAME_SUBMITTED => FabricFrame::Submitted {
                req: dec.get_u32()?,
                height: dec.get_u64()?,
                block: dec.get_fixed::<48>()?,
                cert: Certificate::decode(&mut dec)?,
            },
            FRAME_SEND => FabricFrame::Send {
                req: dec.get_u32()?,
                to: dec.get_u32()?,
                from: dec.get_u32()?,
                payload: dec.get_bytes(MAX_SEND_PAYLOAD)?,
            },
            FRAME_DELIVER => FabricFrame::Deliver {
                from: dec.get_u32()?,
                payload: dec.get_bytes(MAX_SEND_PAYLOAD)?,
            },
            FRAME_RELAY => FabricFrame::Relay {
                peer: dec.get_u32()?,
                packet: dec.get_bytes(MAX_RELAY_PACKET)?,
            },
            FRAME_AUTH => FabricFrame::Auth(Auth::decode(&mut dec)?),
            FRAME_PREPARE => FabricFrame::Prepare(Prepare::decode(&mut dec)?),
            FRAME_PROMISE => FabricFrame::Promise(Promise::decode(&mut dec)?),
            FRAME_ACCEPT => FabricFrame::Accept(Accept::decode(&mut dec)?),
            FRAME_VOTE => FabricFrame::Vote(Vote::decode(&mut dec)?),
            FRAME_NACK => FabricFrame::Nack(Nack::decode(&mut dec)?),
            FRAME_COMMIT => FabricFrame::Commit(Commit::decode(&mut dec)?),
            _ => return Err(FabricError::UnknownFrameType(ftype)),
        };
        dec.finish()?;
        Ok(frame)
    }

    pub fn error(req: u32, code: ErrorCode, msg: impl Into<String>) -> Self {
        FabricFrame::Error {
            req,
            code: code as u16,
            msg: msg.into(),
        }
    }
}

/// Incremental stream deframer for `len: u32 || type: u16 || payload` frames (works for both fabric & blind relay).
#[derive(Debug)]
pub struct FrameReader {
    buf: VecDeque<u8>,
    max_frame_bytes: usize,
    failed_len: Option<usize>,
}

impl Default for FrameReader {
    fn default() -> Self {
        Self::with_max_len(MAX_FRAME_BYTES)
    }
}

impl FrameReader {
    pub fn with_max_len(max_frame_bytes: usize) -> Self {
        Self {
            buf: VecDeque::new(),
            max_frame_bytes,
            failed_len: None,
        }
    }

    pub fn push(&mut self, data: &[u8]) {
        if self.failed_len.is_some() {
            return;
        }
        self.buf.extend(data);
        if let Some(len) = self.expected_frame_len() {
            if !(2..=self.max_frame_bytes).contains(&len) {
                self.failed_len = Some(len);
                self.buf.clear();
            }
        }
    }

    pub fn buffered_len(&self) -> usize {
        self.buf.len()
    }

    pub fn expected_frame_len(&self) -> Option<usize> {
        if self.buf.len() < 4 {
            return None;
        }
        Some(u32::from_be_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]) as usize)
    }

    /// Pop the next complete raw frame body (`type || payload`), enforcing `2 <= len <= max_frame_bytes`.
    pub fn next_body(&mut self) -> Result<Option<Vec<u8>>, FabricError> {
        if let Some(bad_len) = self.failed_len {
            return Err(FabricError::InvalidFrameLen(bad_len));
        }
        if self.buf.len() < 4 {
            return Ok(None);
        }
        let len = u32::from_be_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]) as usize;
        if !(2..=self.max_frame_bytes).contains(&len) {
            self.failed_len = Some(len);
            self.buf.clear();
            return Err(FabricError::InvalidFrameLen(len));
        }
        if self.buf.len() < 4 + len {
            return Ok(None);
        }
        self.buf.drain(..4);
        let body: Vec<u8> = self.buf.drain(..len).collect();
        Ok(Some(body))
    }
}

/// Build a signed `Auth` frame for a device/node (`device > 0`) or a joiner (`device == 0`).
pub fn build_auth(
    network: Hash,
    device: u32,
    signing_key: &SigningKey,
    binding: [u8; 32],
) -> Result<Auth, FabricError> {
    let (net, grant) = if device == 0 {
        ([0u8; 48], Some(signing_key.public_key().clone()))
    } else {
        (network, None)
    };
    let body = AuthBody {
        version: PROTOCOL_VERSION,
        network: net,
        device,
        grant,
        binding,
    };
    let sig = signing_key.sign("auth", &body.to_bytes())?;
    Ok(Auth { body, sig })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerIdentity {
    Device { device: u32, is_node: bool },
    Joiner { grant_id: Hash, grant_key: PublicKey },
}

/// Verify an incoming `Auth` on a server (node) against the current ledger `state` (section 4).
pub fn verify_peer_auth_on_node(
    auth: &Auth,
    expected_binding: &[u8; 32],
    state: &State,
    now: i64,
) -> Result<PeerIdentity, FabricError> {
    if auth.body.version != PROTOCOL_VERSION {
        return Err(FabricError::Auth("wrong protocol version"));
    }
    if !crate::crypto::ct_eq(&auth.body.binding, expected_binding) {
        return Err(FabricError::Auth("TLS binding mismatch"));
    }
    let body_bytes = auth.body.to_bytes();

    if auth.body.device == 0 {
        // Joiner
        if auth.body.network != [0u8; 48] {
            return Err(FabricError::Auth("joiner network must be zeros"));
        }
        let gk = auth
            .body
            .grant
            .as_ref()
            .ok_or(FabricError::Auth("joiner missing grant key"))?;
        let gid = gk.key_hash();
        let grant = state
            .grants
            .get(&gid)
            .ok_or(FabricError::Auth("unknown grant"))?;
        if grant.expires < now {
            return Err(FabricError::Auth("grant expired"));
        }
        if &grant.key != gk {
            return Err(FabricError::Auth("grant key mismatch"));
        }
        gk.verify("auth", &body_bytes, &auth.sig)?;
        Ok(PeerIdentity::Joiner {
            grant_id: gid,
            grant_key: gk.clone(),
        })
    } else {
        // Member device or peer node
        if auth.body.grant.is_some() {
            return Err(FabricError::Auth("non-joiner must not carry grant"));
        }
        if auth.body.network != state.network {
            return Err(FabricError::Auth("wrong network"));
        }
        let dev = state
            .devices
            .get(&auth.body.device)
            .ok_or(FabricError::Auth("unknown device"))?;
        dev.key.verify("auth", &body_bytes, &auth.sig)?;
        let is_node = state
            .root
            .nodes
            .iter()
            .any(|n| n.device == auth.body.device);
        Ok(PeerIdentity::Device {
            device: auth.body.device,
            is_node,
        })
    }
}

/// Verify a node's `Auth` on the dialling client side (section 4: Checking `Auth`).
/// If `expected_device` is `Some(n)`, checks `auth.body.device == n` and verifies immediately against `state`.
/// For joiners / hand-given nodes, call `verify_deferred_node_auth` once `Sync` completes!
pub fn verify_node_auth_on_client(
    auth: &Auth,
    expected_binding: &[u8; 32],
    expected_network: &Hash,
    expected_device: u32,
    state: &State,
) -> Result<(), FabricError> {
    if auth.body.version != PROTOCOL_VERSION {
        return Err(FabricError::Auth("wrong protocol version"));
    }
    if !crate::crypto::ct_eq(&auth.body.binding, expected_binding) {
        return Err(FabricError::Auth("TLS binding mismatch"));
    }
    if auth.body.grant.is_some() {
        return Err(FabricError::Auth("node must not send grant"));
    }
    if auth.body.network != *expected_network {
        return Err(FabricError::Auth("network mismatch"));
    }
    if auth.body.device != expected_device {
        return Err(FabricError::Auth("unexpected node device number"));
    }
    if !state.root.nodes.iter().any(|n| n.device == expected_device) {
        return Err(FabricError::Auth("peer not in Root.nodes"));
    }
    let dev = state
        .devices
        .get(&expected_device)
        .ok_or(FabricError::Auth("node device missing"))?;
    dev.key.verify("auth", &auth.body.to_bytes(), &auth.sig)?;
    Ok(())
}

/// Verify a deferred node `Auth` after `Sync` (for joiners and devices given a node by hand, section 3 & 4).
pub fn verify_deferred_node_auth(
    auth: &Auth,
    expected_binding: &[u8; 32],
    expected_node_wg: &[u8; 32],
    synced_state: &State,
) -> Result<u32, FabricError> {
    if auth.body.version != PROTOCOL_VERSION {
        return Err(FabricError::Auth("wrong protocol version"));
    }
    if !crate::crypto::ct_eq(&auth.body.binding, expected_binding) {
        return Err(FabricError::Auth("TLS binding mismatch"));
    }
    if auth.body.grant.is_some() {
        return Err(FabricError::Auth("node must not send grant"));
    }
    if auth.body.network != synced_state.network {
        return Err(FabricError::Auth("synced network does not match node Auth"));
    }
    let node_id = auth.body.device;
    if !synced_state.root.nodes.iter().any(|n| n.device == node_id) {
        return Err(FabricError::Auth("answering peer not in resulting Root.nodes"));
    }
    let dev = synced_state
        .devices
        .get(&node_id)
        .ok_or(FabricError::Auth("node device missing"))?;
    if &dev.wireguard != expected_node_wg {
        return Err(FabricError::Auth("node WireGuard key does not match invite"));
    }
    dev.key.verify("auth", &auth.body.to_bytes(), &auth.sig)?;
    Ok(node_id)
}

/// Pack as many blocks from `from` as fit within one 4 MiB `Synced` frame (section 4).
pub fn build_synced_frame(
    req: u32,
    from: u64,
    chain: &[(crate::types::Block, Option<Certificate>)],
    now: i64,
) -> FabricFrame {
    let height = chain.last().map(|(b, _)| b.header.height).unwrap_or(0);
    let head = chain.last().map(|(b, _)| b.id()).unwrap_or([0u8; 48]);
    let mut blocks = Vec::new();
    // Reserve ~128 bytes for frame header + Synced fixed fields
    let mut approx_size = 128usize;
    let start = from as usize;
    if start < chain.len() {
        for (blk, cert) in &chain[start..] {
            let cb = CertifiedBlock {
                block: blk.clone(),
                cert: cert.clone(),
            };
            let sz = cb.to_bytes().len();
            if approx_size + sz > MAX_FRAME_BYTES - 64 && !blocks.is_empty() {
                break;
            }
            approx_size += sz;
            blocks.push(cb);
        }
    }
    FabricFrame::Synced {
        req,
        height,
        head,
        time: now,
        blocks,
    }
}
