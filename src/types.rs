use std::net::{Ipv4Addr, Ipv6Addr};

use crate::codec::{
    CodecError, Decode, Decoder, Encode, Encoder, MAX_ENTRY_BYTES, check_host_bits_zero,
    validate_label, validate_name,
};
use crate::crypto::{
    ED25519_PK_LEN, ED25519_SIG_LEN, Hash, KEM_CT_LEN, KEM_PK_LEN, MLDSA_PK_LEN, MLDSA_SIG_LEN,
    PublicKey, Signature, WG_KEY_LEN, hash_labeled, probe_mac, validate_x25519_pk,
};

pub const PROTOCOL_VERSION: u16 = 1;
pub const MAX_CHANGES_PER_ENTRY: usize = 64;
pub const MAX_SEND_PAYLOAD: usize = 16 * 1024;
pub const MAX_RELAY_PACKET: usize = 1500;
pub const MAX_PUNCH_CANDIDATES: usize = 8;
pub const MAX_INVITE_RELAYS: usize = 8;

pub const FRAME_OK: u16 = 0x00;
pub const FRAME_SYNC: u16 = 0x01;
pub const FRAME_SYNCED: u16 = 0x02;
pub const FRAME_SUBMIT: u16 = 0x03;
pub const FRAME_SUBMITTED: u16 = 0x04;
pub const FRAME_SEND: u16 = 0x05;
pub const FRAME_DELIVER: u16 = 0x06;
pub const FRAME_RELAY: u16 = 0x07;
pub const FRAME_AUTH: u16 = 0x08;
pub const FRAME_PREPARE: u16 = 0x10;
pub const FRAME_PROMISE: u16 = 0x11;
pub const FRAME_ACCEPT: u16 = 0x12;
pub const FRAME_VOTE: u16 = 0x13;
pub const FRAME_NACK: u16 = 0x14;
pub const FRAME_COMMIT: u16 = 0x15;
pub const FRAME_RELAY_HELLO: u16 = 0x30;
pub const FRAME_RELAY_ATTACH: u16 = 0x31;
pub const FRAME_RELAY_PACKET: u16 = 0x32;
pub const FRAME_ERROR: u16 = 0xFF;

#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    Malformed = 1,
    Unauthorized = 2,
    Invalid = 3,
    Expired = 4,
    NotNode = 5,
    Offline = 6,
    Busy = 7,
    Behind = 8,
    Committed = 9,
}

impl Encode for PublicKey {
    fn encode(&self, enc: &mut Encoder) {
        enc.put_fixed(&self.mldsa);
        enc.put_fixed(&self.ed25519);
    }
}

impl Decode for PublicKey {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        let mldsa = dec.get_fixed::<MLDSA_PK_LEN>()?;
        let ed25519 = dec.get_fixed::<ED25519_PK_LEN>()?;
        let pk = Self { mldsa, ed25519 };
        pk.validate().map_err(|_| CodecError::InvalidKey)?;
        Ok(pk)
    }
}

impl Encode for Signature {
    fn encode(&self, enc: &mut Encoder) {
        enc.put_fixed(&self.mldsa);
        enc.put_fixed(&self.ed25519);
    }
}

impl Decode for Signature {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        let mldsa = dec.get_fixed::<MLDSA_SIG_LEN>()?;
        let ed25519 = dec.get_fixed::<ED25519_SIG_LEN>()?;
        Ok(Self { mldsa, ed25519 })
    }
}

impl Encode for Hash {
    fn encode(&self, enc: &mut Encoder) {
        enc.put_fixed(self);
    }
}

impl Decode for Hash {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        dec.get_fixed::<48>()
    }
}

/// Validated `label` (1..=63 of `[a-z0-9-]`, not starting or ending with `-`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Label(pub String);

impl Label {
    pub fn new(s: impl Into<String>) -> Result<Self, CodecError> {
        let s = s.into();
        validate_label(&s)?;
        Ok(Self(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Encode for Label {
    fn encode(&self, enc: &mut Encoder) {
        enc.put_str(&self.0);
    }
}

impl Decode for Label {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        let s = dec.get_str(63)?;
        validate_label(&s)?;
        Ok(Self(s))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HostPort {
    Ipv4 { ip: [u8; 4], port: u16 },
    Ipv6 { ip: [u8; 16], port: u16 },
    Name { name: String, port: u16 },
}

impl HostPort {
    pub fn port(&self) -> u16 {
        match self {
            HostPort::Ipv4 { port, .. }
            | HostPort::Ipv6 { port, .. }
            | HostPort::Name { port, .. } => *port,
        }
    }

    pub fn format_uri(&self) -> String {
        match self {
            HostPort::Ipv4 { ip, port } => format!("{}:{}", Ipv4Addr::from(*ip), port),
            HostPort::Ipv6 { ip, port } => format!("[{}]:{}", Ipv6Addr::from(*ip), port),
            HostPort::Name { name, port } => format!("{}:{}", name, port),
        }
    }

    pub fn parse_uri(s: &str) -> Result<Self, CodecError> {
        let (host, port_str) = if let Some(rest) = s.strip_prefix('[') {
            let (ip_str, after) = rest
                .split_once("]:")
                .ok_or_else(|| CodecError::InvalidName(s.to_string()))?;
            let ip: Ipv6Addr = ip_str
                .parse()
                .map_err(|_| CodecError::InvalidName(s.to_string()))?;
            let port: u16 = after
                .parse()
                .map_err(|_| CodecError::InvalidName(s.to_string()))?;
            if port == 0 {
                return Err(CodecError::ZeroPort);
            }
            return Ok(HostPort::Ipv6 {
                ip: ip.octets(),
                port,
            });
        } else {
            s.rsplit_once(':')
                .ok_or_else(|| CodecError::InvalidName(s.to_string()))?
        };
        let port: u16 = port_str
            .parse()
            .map_err(|_| CodecError::InvalidName(s.to_string()))?;
        if port == 0 {
            return Err(CodecError::ZeroPort);
        }
        if let Ok(ip) = host.parse::<Ipv4Addr>() {
            return Ok(HostPort::Ipv4 {
                ip: ip.octets(),
                port,
            });
        }
        validate_name(host)?;
        Ok(HostPort::Name {
            name: host.to_string(),
            port,
        })
    }
}

impl Encode for HostPort {
    fn encode(&self, enc: &mut Encoder) {
        match self {
            HostPort::Ipv4 { ip, port } => {
                enc.put_u8(1);
                enc.put_fixed(ip);
                enc.put_u16(*port);
            }
            HostPort::Ipv6 { ip, port } => {
                enc.put_u8(2);
                enc.put_fixed(ip);
                enc.put_u16(*port);
            }
            HostPort::Name { name, port } => {
                enc.put_u8(3);
                enc.put_str(name);
                enc.put_u16(*port);
            }
        }
    }
}

impl Decode for HostPort {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        let tag = dec.get_u8()?;
        let hp = match tag {
            1 => {
                let ip = dec.get_fixed::<4>()?;
                let port = dec.get_u16()?;
                HostPort::Ipv4 { ip, port }
            }
            2 => {
                let ip = dec.get_fixed::<16>()?;
                let port = dec.get_u16()?;
                HostPort::Ipv6 { ip, port }
            }
            3 => {
                let name = dec.get_str(253)?;
                validate_name(&name)?;
                let port = dec.get_u16()?;
                HostPort::Name { name, port }
            }
            _ => return Err(CodecError::UnknownTag(tag)),
        };
        if hp.port() == 0 {
            return Err(CodecError::ZeroPort);
        }
        Ok(hp)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum IpPort {
    Ipv4 { ip: [u8; 4], port: u16 },
    Ipv6 { ip: [u8; 16], port: u16 },
}

impl Encode for IpPort {
    fn encode(&self, enc: &mut Encoder) {
        match self {
            IpPort::Ipv4 { ip, port } => {
                enc.put_u8(1);
                enc.put_fixed(ip);
                enc.put_u16(*port);
            }
            IpPort::Ipv6 { ip, port } => {
                enc.put_u8(2);
                enc.put_fixed(ip);
                enc.put_u16(*port);
            }
        }
    }
}

impl Decode for IpPort {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        let tag = dec.get_u8()?;
        let (ip_port, port) = match tag {
            1 => {
                let ip = dec.get_fixed::<4>()?;
                let port = dec.get_u16()?;
                (IpPort::Ipv4 { ip, port }, port)
            }
            2 => {
                let ip = dec.get_fixed::<16>()?;
                let port = dec.get_u16()?;
                (IpPort::Ipv6 { ip, port }, port)
            }
            _ => return Err(CodecError::UnknownTag(tag)),
        };
        if port == 0 {
            return Err(CodecError::ZeroPort);
        }
        Ok(ip_port)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Prefix4 {
    pub addr: [u8; 4],
    pub len: u8,
}

impl Prefix4 {
    pub fn new(addr: [u8; 4], len: u8) -> Result<Self, CodecError> {
        check_host_bits_zero(&addr, len)?;
        Ok(Self { addr, len })
    }

    pub fn is_default(&self) -> bool {
        self.len == 0 && self.addr == [0; 4]
    }

    pub fn overlaps(&self, other: &Prefix4) -> bool {
        let min_len = self.len.min(other.len);
        if min_len == 0 {
            return true;
        }
        let mask = !0u32 << (32 - min_len);
        (u32::from_be_bytes(self.addr) & mask) == (u32::from_be_bytes(other.addr) & mask)
    }

    pub fn ip_for_device(&self, number: u32) -> Ipv4Addr {
        let base = u32::from_be_bytes(self.addr);
        Ipv4Addr::from(base.wrapping_add(number))
    }

    pub fn max_device_number(&self) -> u64 {
        if self.len >= 31 {
            0
        } else {
            (1u64 << (32 - self.len)) - 2
        }
    }
}

impl Encode for Prefix4 {
    fn encode(&self, enc: &mut Encoder) {
        enc.put_u8(4);
        enc.put_fixed(&self.addr);
        enc.put_u8(self.len);
    }
}

impl Decode for Prefix4 {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        let tag = dec.get_u8()?;
        if tag != 4 {
            return Err(CodecError::UnknownTag(tag));
        }
        let addr = dec.get_fixed::<4>()?;
        let len = dec.get_u8()?;
        check_host_bits_zero(&addr, len)?;
        Ok(Self { addr, len })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Prefix6 {
    pub addr: [u8; 16],
    pub len: u8,
}

impl Prefix6 {
    pub fn new(addr: [u8; 16], len: u8) -> Result<Self, CodecError> {
        check_host_bits_zero(&addr, len)?;
        Ok(Self { addr, len })
    }

    pub fn is_default(&self) -> bool {
        self.len == 0 && self.addr == [0; 16]
    }

    pub fn overlaps(&self, other: &Prefix6) -> bool {
        let min_len = self.len.min(other.len);
        if min_len == 0 {
            return true;
        }
        let mask = !0u128 << (128 - min_len);
        (u128::from_be_bytes(self.addr) & mask) == (u128::from_be_bytes(other.addr) & mask)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Prefix {
    V4(Prefix4),
    V6(Prefix6),
}

impl Prefix {
    pub fn is_default(&self) -> bool {
        match self {
            Prefix::V4(p) => p.is_default(),
            Prefix::V6(p) => p.is_default(),
        }
    }

    pub fn overlaps(&self, other: &Prefix) -> bool {
        match (self, other) {
            (Prefix::V4(a), Prefix::V4(b)) => a.overlaps(b),
            (Prefix::V6(a), Prefix::V6(b)) => a.overlaps(b),
            _ => false,
        }
    }
}

impl Encode for Prefix {
    fn encode(&self, enc: &mut Encoder) {
        match self {
            Prefix::V4(p) => p.encode(enc),
            Prefix::V6(p) => {
                enc.put_u8(6);
                enc.put_fixed(&p.addr);
                enc.put_u8(p.len);
            }
        }
    }
}

impl Decode for Prefix {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        let tag = dec.get_u8()?;
        match tag {
            4 => {
                let addr = dec.get_fixed::<4>()?;
                let len = dec.get_u8()?;
                check_host_bits_zero(&addr, len)?;
                Ok(Prefix::V4(Prefix4 { addr, len }))
            }
            6 => {
                let addr = dec.get_fixed::<16>()?;
                let len = dec.get_u8()?;
                check_host_bits_zero(&addr, len)?;
                Ok(Prefix::V6(Prefix6 { addr, len }))
            }
            _ => Err(CodecError::UnknownTag(tag)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Ports {
    All,
    Tcp { low: u16, high: u16 },
    Udp { low: u16, high: u16 },
    Icmp,
}

impl Encode for Ports {
    fn encode(&self, enc: &mut Encoder) {
        match self {
            Ports::All => enc.put_u8(1),
            Ports::Tcp { low, high } => {
                enc.put_u8(2);
                enc.put_u16(*low);
                enc.put_u16(*high);
            }
            Ports::Udp { low, high } => {
                enc.put_u8(3);
                enc.put_u16(*low);
                enc.put_u16(*high);
            }
            Ports::Icmp => enc.put_u8(4),
        }
    }
}

impl Decode for Ports {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        let tag = dec.get_u8()?;
        match tag {
            1 => Ok(Ports::All),
            2 => {
                let low = dec.get_u16()?;
                let high = dec.get_u16()?;
                if low == 0 || high == 0 {
                    return Err(CodecError::ZeroPort);
                }
                if low > high {
                    return Err(CodecError::InvalidPortRange(low, high));
                }
                Ok(Ports::Tcp { low, high })
            }
            3 => {
                let low = dec.get_u16()?;
                let high = dec.get_u16()?;
                if low == 0 || high == 0 {
                    return Err(CodecError::ZeroPort);
                }
                if low > high {
                    return Err(CodecError::InvalidPortRange(low, high));
                }
                Ok(Ports::Udp { low, high })
            }
            4 => Ok(Ports::Icmp),
            _ => Err(CodecError::UnknownTag(tag)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Selector {
    Any,
    Device(u32),
    Tag(Label),
    Prefix(Prefix),
    Internet,
}

impl Encode for Selector {
    fn encode(&self, enc: &mut Encoder) {
        match self {
            Selector::Any => enc.put_u8(1),
            Selector::Device(n) => {
                enc.put_u8(2);
                enc.put_u32(*n);
            }
            Selector::Tag(t) => {
                enc.put_u8(3);
                t.encode(enc);
            }
            Selector::Prefix(p) => {
                enc.put_u8(4);
                p.encode(enc);
            }
            Selector::Internet => enc.put_u8(5),
        }
    }
}

impl Decode for Selector {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        let tag = dec.get_u8()?;
        match tag {
            1 => Ok(Selector::Any),
            2 => Ok(Selector::Device(dec.get_u32()?)),
            3 => Ok(Selector::Tag(Label::decode(dec)?)),
            4 => Ok(Selector::Prefix(Prefix::decode(dec)?)),
            5 => Ok(Selector::Internet),
            _ => Err(CodecError::UnknownTag(tag)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct NodeEntry {
    pub device: u32,
    pub address: HostPort,
}

impl Encode for NodeEntry {
    fn encode(&self, enc: &mut Encoder) {
        enc.put_u32(self.device);
        self.address.encode(enc);
    }
}

impl Decode for NodeEntry {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            device: dec.get_u32()?,
            address: HostPort::decode(dec)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Root {
    pub protocol: u16,
    pub admins: Vec<PublicKey>,
    pub threshold: u8,
    pub nodes: Vec<NodeEntry>,
    pub recovery: PublicKey,
    pub ipv4: Prefix4,
    pub max_stale: u32,
    pub relays: Vec<HostPort>,
}

impl Encode for Root {
    fn encode(&self, enc: &mut Encoder) {
        enc.put_u16(self.protocol);
        enc.put_set(&self.admins);
        enc.put_u8(self.threshold);
        enc.put_set(&self.nodes);
        self.recovery.encode(enc);
        self.ipv4.encode(enc);
        enc.put_u32(self.max_stale);
        enc.put_set(&self.relays);
    }
}

impl Decode for Root {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            protocol: dec.get_u16()?,
            admins: dec.get_set()?,
            threshold: dec.get_u8()?,
            nodes: dec.get_set()?,
            recovery: PublicKey::decode(dec)?,
            ipv4: Prefix4::decode(dec)?,
            max_stale: dec.get_u32()?,
            relays: dec.get_set()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub key: PublicKey,
    pub wireguard: [u8; WG_KEY_LEN],
    pub pin: [u8; 32],
    pub tags: Vec<Label>,
    pub expires: i64,
}

impl Encode for Grant {
    fn encode(&self, enc: &mut Encoder) {
        self.key.encode(enc);
        enc.put_fixed(&self.wireguard);
        enc.put_fixed(&self.pin);
        enc.put_set(&self.tags);
        enc.put_i64(self.expires);
    }
}

impl Decode for Grant {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        let key = PublicKey::decode(dec)?;
        let wireguard = dec.get_fixed::<WG_KEY_LEN>()?;
        validate_x25519_pk(&wireguard).map_err(|_| CodecError::InvalidKey)?;
        Ok(Self {
            key,
            wireguard,
            pin: dec.get_fixed::<32>()?,
            tags: dec.get_set()?,
            expires: dec.get_i64()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    pub key: PublicKey,
    pub wireguard: [u8; WG_KEY_LEN],
    pub name: Label,
    pub tags: Vec<Label>,
    pub routes: Vec<Prefix>,
}

impl Encode for Device {
    fn encode(&self, enc: &mut Encoder) {
        self.key.encode(enc);
        enc.put_fixed(&self.wireguard);
        self.name.encode(enc);
        enc.put_set(&self.tags);
        enc.put_set(&self.routes);
    }
}

impl Decode for Device {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        let key = PublicKey::decode(dec)?;
        let wireguard = dec.get_fixed::<WG_KEY_LEN>()?;
        validate_x25519_pk(&wireguard).map_err(|_| CodecError::InvalidKey)?;
        Ok(Self {
            key,
            wireguard,
            name: Label::decode(dec)?,
            tags: dec.get_set()?,
            routes: dec.get_set()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub from: Vec<Selector>,
    pub to: Vec<Selector>,
    pub ports: Vec<Ports>,
}

impl Encode for Rule {
    fn encode(&self, enc: &mut Encoder) {
        enc.put_set(&self.from);
        enc.put_set(&self.to);
        enc.put_set(&self.ports);
    }
}

impl Decode for Rule {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            from: dec.get_set()?,
            to: dec.get_set()?,
            ports: dec.get_set()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    pub rules: Vec<Rule>,
}

impl Encode for Policy {
    fn encode(&self, enc: &mut Encoder) {
        enc.put_set(&self.rules);
    }
}

impl Decode for Policy {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            rules: dec.get_set()?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RecordId {
    Root,
    Policy,
    Grant(Hash),
    Device(u32),
}

impl Encode for RecordId {
    fn encode(&self, enc: &mut Encoder) {
        match self {
            RecordId::Root => enc.put_u8(1),
            RecordId::Policy => enc.put_u8(2),
            RecordId::Grant(h) => {
                enc.put_u8(3);
                enc.put_fixed(h);
            }
            RecordId::Device(n) => {
                enc.put_u8(4);
                enc.put_u32(*n);
            }
        }
    }
}

impl Decode for RecordId {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        let tag = dec.get_u8()?;
        match tag {
            1 => Ok(RecordId::Root),
            2 => Ok(RecordId::Policy),
            3 => Ok(RecordId::Grant(dec.get_fixed::<48>()?)),
            4 => Ok(RecordId::Device(dec.get_u32()?)),
            _ => Err(CodecError::UnknownTag(tag)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Record {
    Root(Root),
    Policy(Policy),
    Grant(Grant),
    Device(Device),
}

impl Record {
    pub fn record_hash(&self, id: RecordId) -> Hash {
        let mut enc = Encoder::new();
        id.encode(&mut enc);
        self.encode_untagged(&mut enc);
        hash_labeled("record", enc.as_slice())
    }

    pub fn encode_untagged(&self, enc: &mut Encoder) {
        match self {
            Record::Root(r) => r.encode(enc),
            Record::Policy(p) => p.encode(enc),
            Record::Grant(g) => g.encode(enc),
            Record::Device(d) => d.encode(enc),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    Put {
        id: RecordId,
        was: Option<Hash>,
        record: Record,
    },
    Delete {
        id: RecordId,
        was: Hash,
    },
    Recover {
        after: Hash,
        root: Root,
    },
}

impl Encode for Change {
    fn encode(&self, enc: &mut Encoder) {
        match self {
            Change::Put { id, was, record } => {
                enc.put_u8(1);
                id.encode(enc);
                enc.put_option(was);
                record.encode_untagged(enc);
            }
            Change::Delete { id, was } => {
                enc.put_u8(2);
                id.encode(enc);
                enc.put_fixed(was);
            }
            Change::Recover { after, root } => {
                enc.put_u8(3);
                enc.put_fixed(after);
                root.encode(enc);
            }
        }
    }
}

impl Decode for Change {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        let tag = dec.get_u8()?;
        match tag {
            1 => {
                let id = RecordId::decode(dec)?;
                let was = dec.get_option::<Hash>()?;
                let record = match id {
                    RecordId::Root => Record::Root(Root::decode(dec)?),
                    RecordId::Policy => Record::Policy(Policy::decode(dec)?),
                    RecordId::Grant(_) => Record::Grant(Grant::decode(dec)?),
                    RecordId::Device(_) => Record::Device(Device::decode(dec)?),
                };
                Ok(Change::Put { id, was, record })
            }
            2 => {
                let id = RecordId::decode(dec)?;
                let was = dec.get_fixed::<48>()?;
                Ok(Change::Delete { id, was })
            }
            3 => {
                let after = dec.get_fixed::<48>()?;
                let root = Root::decode(dec)?;
                Ok(Change::Recover { after, root })
            }
            _ => Err(CodecError::UnknownTag(tag)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryBody {
    pub network: Hash,
    pub time: i64,
    pub expires: i64,
    pub changes: Vec<Change>,
}

impl EntryBody {
    pub fn id(&self) -> Hash {
        hash_labeled("body", &self.to_bytes())
    }
}

impl Encode for EntryBody {
    fn encode(&self, enc: &mut Encoder) {
        enc.put_fixed(&self.network);
        enc.put_i64(self.time);
        enc.put_i64(self.expires);
        enc.put_list(&self.changes);
    }
}

impl Decode for EntryBody {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        let network = dec.get_fixed::<48>()?;
        let time = dec.get_i64()?;
        let expires = dec.get_i64()?;
        let changes = dec.get_list_max::<Change>(MAX_CHANGES_PER_ENTRY)?;
        if changes.is_empty() {
            return Err(CodecError::OverLimit(0, MAX_CHANGES_PER_ENTRY));
        }
        Ok(Self {
            network,
            time,
            expires,
            changes,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeySignature {
    pub key_hash: Hash,
    pub sig: Signature,
}

impl Encode for KeySignature {
    fn encode(&self, enc: &mut Encoder) {
        enc.put_fixed(&self.key_hash);
        self.sig.encode(enc);
    }
}

impl Decode for KeySignature {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            key_hash: dec.get_fixed::<48>()?,
            sig: Signature::decode(dec)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub body: EntryBody,
    pub signatures: Vec<KeySignature>,
}

impl Entry {
    pub fn entry_hash(&self) -> Hash {
        hash_labeled("entry", &self.to_bytes())
    }
}

impl Encode for Entry {
    fn encode(&self, enc: &mut Encoder) {
        self.body.encode(enc);
        enc.put_list(&self.signatures);
    }
}

impl Decode for Entry {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        let start = dec.pos();
        let body = EntryBody::decode(dec)?;
        let signatures = dec.get_list()?;
        let size = dec.pos() - start;
        if size > MAX_ENTRY_BYTES {
            return Err(CodecError::OverLimit(size, MAX_ENTRY_BYTES));
        }
        Ok(Self { body, signatures })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub height: u64,
    pub prev: Hash,
    pub time: i64,
    pub entry: Hash,
}

impl Header {
    pub fn id(&self) -> Hash {
        hash_labeled("block", &self.to_bytes())
    }
}

impl Encode for Header {
    fn encode(&self, enc: &mut Encoder) {
        enc.put_u64(self.height);
        enc.put_fixed(&self.prev);
        enc.put_i64(self.time);
        enc.put_fixed(&self.entry);
    }
}

impl Decode for Header {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            height: dec.get_u64()?,
            prev: dec.get_fixed::<48>()?,
            time: dec.get_i64()?,
            entry: dec.get_fixed::<48>()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    pub header: Header,
    pub entry: Entry,
}

impl Block {
    pub fn id(&self) -> Hash {
        self.header.id()
    }
}

impl Encode for Block {
    fn encode(&self, enc: &mut Encoder) {
        self.header.encode(enc);
        self.entry.encode(enc);
    }
}

impl Decode for Block {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            header: Header::decode(dec)?,
            entry: Entry::decode(dec)?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ballot {
    pub round: u32,
    pub node: u32,
}

impl Encode for Ballot {
    fn encode(&self, enc: &mut Encoder) {
        enc.put_u32(self.round);
        enc.put_u32(self.node);
    }
}

impl Decode for Ballot {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            round: dec.get_u32()?,
            node: dec.get_u32()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeVote {
    pub node: u32,
    pub sig: Signature,
}

impl Encode for NodeVote {
    fn encode(&self, enc: &mut Encoder) {
        enc.put_u32(self.node);
        self.sig.encode(enc);
    }
}

impl Decode for NodeVote {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            node: dec.get_u32()?,
            sig: Signature::decode(dec)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Certificate {
    pub ballot: Ballot,
    pub votes: Vec<NodeVote>,
}

impl Encode for Certificate {
    fn encode(&self, enc: &mut Encoder) {
        self.ballot.encode(enc);
        enc.put_list(&self.votes);
    }
}

impl Decode for Certificate {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            ballot: Ballot::decode(dec)?,
            votes: dec.get_list()?,
        })
    }
}

/// Payload signed with purpose `"vote"`.
pub fn encode_vote_value(
    network: &Hash,
    height: u64,
    ballot: Ballot,
    block_id: &Hash,
    node: u32,
) -> Vec<u8> {
    let mut enc = Encoder::with_capacity(48 + 8 + 8 + 48 + 4);
    enc.put_fixed(network);
    enc.put_u64(height);
    ballot.encode(&mut enc);
    enc.put_fixed(block_id);
    enc.put_u32(node);
    enc.into_bytes()
}

// --- Paxos messages (0x10-0x15) ---

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prepare {
    pub height: u64,
    pub prev: Hash,
    pub ballot: Ballot,
}

impl Encode for Prepare {
    fn encode(&self, enc: &mut Encoder) {
        enc.put_u64(self.height);
        enc.put_fixed(&self.prev);
        self.ballot.encode(enc);
    }
}

impl Decode for Prepare {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            height: dec.get_u64()?,
            prev: dec.get_fixed::<48>()?,
            ballot: Ballot::decode(dec)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptedBlock {
    pub ballot: Ballot,
    pub block: Block,
}

impl Encode for AcceptedBlock {
    fn encode(&self, enc: &mut Encoder) {
        self.ballot.encode(enc);
        self.block.encode(enc);
    }
}

impl Decode for AcceptedBlock {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            ballot: Ballot::decode(dec)?,
            block: Block::decode(dec)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Promise {
    pub height: u64,
    pub ballot: Ballot,
    pub accepted: Option<AcceptedBlock>,
}

impl Encode for Promise {
    fn encode(&self, enc: &mut Encoder) {
        enc.put_u64(self.height);
        self.ballot.encode(enc);
        enc.put_option(&self.accepted);
    }
}

impl Decode for Promise {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            height: dec.get_u64()?,
            ballot: Ballot::decode(dec)?,
            accepted: dec.get_option()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Accept {
    pub ballot: Ballot,
    pub block: Block,
    pub fresh: bool,
}

impl Encode for Accept {
    fn encode(&self, enc: &mut Encoder) {
        self.ballot.encode(enc);
        self.block.encode(enc);
        enc.put_bool(self.fresh);
    }
}

impl Decode for Accept {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            ballot: Ballot::decode(dec)?,
            block: Block::decode(dec)?,
            fresh: dec.get_bool()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vote {
    pub ballot: Ballot,
    pub sig: Signature,
}

impl Encode for Vote {
    fn encode(&self, enc: &mut Encoder) {
        self.ballot.encode(enc);
        self.sig.encode(enc);
    }
}

impl Decode for Vote {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            ballot: Ballot::decode(dec)?,
            sig: Signature::decode(dec)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nack {
    pub height: u64,
    pub promised: Ballot,
}

impl Encode for Nack {
    fn encode(&self, enc: &mut Encoder) {
        enc.put_u64(self.height);
        self.promised.encode(enc);
    }
}

impl Decode for Nack {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            height: dec.get_u64()?,
            promised: Ballot::decode(dec)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Commit {
    pub block: Block,
    pub cert: Option<Certificate>,
}

impl Encode for Commit {
    fn encode(&self, enc: &mut Encoder) {
        self.block.encode(enc);
        enc.put_option(&self.cert);
    }
}

impl Decode for Commit {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            block: Block::decode(dec)?,
            cert: dec.get_option()?,
        })
    }
}

// --- Fabric messages (section 4) ---

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthBody {
    pub version: u16,
    pub network: Hash,
    pub device: u32,
    pub grant: Option<PublicKey>,
    pub binding: [u8; 32],
}

impl Encode for AuthBody {
    fn encode(&self, enc: &mut Encoder) {
        enc.put_u16(self.version);
        enc.put_fixed(&self.network);
        enc.put_u32(self.device);
        enc.put_option(&self.grant);
        enc.put_fixed(&self.binding);
    }
}

impl Decode for AuthBody {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            version: dec.get_u16()?,
            network: dec.get_fixed::<48>()?,
            device: dec.get_u32()?,
            grant: dec.get_option()?,
            binding: dec.get_fixed::<32>()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Auth {
    pub body: AuthBody,
    pub sig: Signature,
}

impl Encode for Auth {
    fn encode(&self, enc: &mut Encoder) {
        self.body.encode(enc);
        self.sig.encode(enc);
    }
}

impl Decode for Auth {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            body: AuthBody::decode(dec)?,
            sig: Signature::decode(dec)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertifiedBlock {
    pub block: Block,
    pub cert: Option<Certificate>,
}

impl Encode for CertifiedBlock {
    fn encode(&self, enc: &mut Encoder) {
        self.block.encode(enc);
        enc.put_option(&self.cert);
    }
}

impl Decode for CertifiedBlock {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            block: Block::decode(dec)?,
            cert: dec.get_option()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Via {
    pub node: u32,
    pub blind: Option<HostPort>,
}

impl Encode for Via {
    fn encode(&self, enc: &mut Encoder) {
        enc.put_u32(self.node);
        enc.put_option(&self.blind);
    }
}

impl Decode for Via {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            node: dec.get_u32()?,
            blind: dec.get_option()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyOffer {
    pub network: Hash,
    pub from: u32,
    pub to: u32,
    pub generation: u64,
    pub via: Via,
    pub kem: [u8; KEM_PK_LEN],
    pub sig: Signature,
}

impl KeyOffer {
    pub fn body_bytes(&self) -> Vec<u8> {
        let mut enc = Encoder::with_capacity(48 + 4 + 4 + 8 + 16 + KEM_PK_LEN);
        enc.put_fixed(&self.network);
        enc.put_u32(self.from);
        enc.put_u32(self.to);
        enc.put_u64(self.generation);
        self.via.encode(&mut enc);
        enc.put_fixed(&self.kem);
        enc.into_bytes()
    }

    pub fn offer_hash(&self) -> Hash {
        hash_labeled("offer", &self.body_bytes())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyReply {
    pub network: Hash,
    pub offer: Hash,
    pub via: Via,
    pub ct: [u8; KEM_CT_LEN],
    pub sig: Signature,
}

impl KeyReply {
    pub fn body_bytes(&self) -> Vec<u8> {
        let mut enc = Encoder::with_capacity(48 + 48 + 16 + KEM_CT_LEN);
        enc.put_fixed(&self.network);
        enc.put_fixed(&self.offer);
        self.via.encode(&mut enc);
        enc.put_fixed(&self.ct);
        enc.into_bytes()
    }

    pub fn reply_hash(&self) -> Hash {
        hash_labeled("reply", &self.body_bytes())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Punch {
    pub network: Hash,
    pub from: u32,
    pub to: u32,
    pub time: i64,
    pub via: Via,
    pub token: [u8; 16],
    pub candidates: Vec<IpPort>,
    pub sig: Signature,
}

impl Punch {
    pub fn body_bytes(&self) -> Vec<u8> {
        let mut enc = Encoder::new();
        enc.put_fixed(&self.network);
        enc.put_u32(self.from);
        enc.put_u32(self.to);
        enc.put_i64(self.time);
        self.via.encode(&mut enc);
        enc.put_fixed(&self.token);
        enc.put_list(&self.candidates);
        enc.into_bytes()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerPayload {
    KeyOffer(KeyOffer),
    KeyReply(KeyReply),
    Punch(Punch),
}

impl Encode for PeerPayload {
    fn encode(&self, enc: &mut Encoder) {
        match self {
            PeerPayload::KeyOffer(o) => {
                enc.put_u8(1);
                enc.put_fixed(&o.body_bytes());
                o.sig.encode(enc);
            }
            PeerPayload::KeyReply(r) => {
                enc.put_u8(2);
                enc.put_fixed(&r.body_bytes());
                r.sig.encode(enc);
            }
            PeerPayload::Punch(p) => {
                enc.put_u8(3);
                enc.put_fixed(&p.body_bytes());
                p.sig.encode(enc);
            }
        }
    }
}

impl Decode for PeerPayload {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        let tag = dec.get_u8()?;
        match tag {
            1 => Ok(PeerPayload::KeyOffer(KeyOffer {
                network: dec.get_fixed::<48>()?,
                from: dec.get_u32()?,
                to: dec.get_u32()?,
                generation: dec.get_u64()?,
                via: Via::decode(dec)?,
                kem: dec.get_fixed::<KEM_PK_LEN>()?,
                sig: Signature::decode(dec)?,
            })),
            2 => Ok(PeerPayload::KeyReply(KeyReply {
                network: dec.get_fixed::<48>()?,
                offer: dec.get_fixed::<48>()?,
                via: Via::decode(dec)?,
                ct: dec.get_fixed::<KEM_CT_LEN>()?,
                sig: Signature::decode(dec)?,
            })),
            3 => Ok(PeerPayload::Punch(Punch {
                network: dec.get_fixed::<48>()?,
                from: dec.get_u32()?,
                to: dec.get_u32()?,
                time: dec.get_i64()?,
                via: Via::decode(dec)?,
                token: dec.get_fixed::<16>()?,
                candidates: dec.get_list_max::<IpPort>(MAX_PUNCH_CANDIDATES)?,
                sig: Signature::decode(dec)?,
            })),
            _ => Err(CodecError::UnknownTag(tag)),
        }
    }
}

// --- Blind relay frames (0x30-0x32) ---

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayHello {
    pub version: u16,
    pub challenge: [u8; 32],
}

impl Encode for RelayHello {
    fn encode(&self, enc: &mut Encoder) {
        enc.put_u16(self.version);
        enc.put_fixed(&self.challenge);
    }
}

impl Decode for RelayHello {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        let version = dec.get_u16()?;
        let challenge = dec.get_fixed::<32>()?;
        validate_x25519_pk(&challenge).map_err(|_| CodecError::InvalidKey)?;
        Ok(Self { version, challenge })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayAttach {
    pub key: [u8; 32],
    pub mac: [u8; 32],
}

impl Encode for RelayAttach {
    fn encode(&self, enc: &mut Encoder) {
        enc.put_fixed(&self.key);
        enc.put_fixed(&self.mac);
    }
}

impl Decode for RelayAttach {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        let key = dec.get_fixed::<32>()?;
        validate_x25519_pk(&key).map_err(|_| CodecError::InvalidKey)?;
        Ok(Self {
            key,
            mac: dec.get_fixed::<32>()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayPacket {
    pub tunnel: u8,
    pub peer: [u8; 32],
    pub packet: Vec<u8>,
}

impl Encode for RelayPacket {
    fn encode(&self, enc: &mut Encoder) {
        enc.put_u8(self.tunnel);
        enc.put_fixed(&self.peer);
        enc.put_bytes(&self.packet);
    }
}

impl Decode for RelayPacket {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        let tunnel = dec.get_u8()?;
        if tunnel != 1 && tunnel != 2 {
            return Err(CodecError::UnknownTag(tunnel));
        }
        let peer = dec.get_fixed::<32>()?;
        validate_x25519_pk(&peer).map_err(|_| CodecError::InvalidKey)?;
        let packet = dec.get_bytes(MAX_RELAY_PACKET)?;
        Ok(Self {
            tunnel,
            peer,
            packet,
        })
    }
}

// --- Direct-path Probe/Pong (section 4.1) ---

pub const PROBE_TAG: u8 = 0xE7;
pub const PONG_TAG: u8 = 0xE8;
pub const PROBE_MIN_LEN: usize = 37;
pub const PROBE_PADDED_LEN: usize = 1312;

pub fn encode_probe(tag: &[u8; 8], nonce: &[u8; 12], padded: bool, key: &[u8; 32], dir: u8) -> Vec<u8> {
    let total = if padded { PROBE_PADDED_LEN } else { PROBE_MIN_LEN };
    let mut out = vec![0u8; total];
    out[0] = PROBE_TAG;
    out[1..9].copy_from_slice(tag);
    out[9..21].copy_from_slice(nonce);
    let mac = probe_mac(key, dir, &out[..total - 16]);
    out[total - 16..].copy_from_slice(&mac);
    out
}

pub fn decode_probe<'a>(
    pkt: &'a [u8],
    expected_tag: &[u8; 8],
    key: &[u8; 32],
    dir: u8,
) -> Option<[u8; 12]> {
    if pkt.len() < PROBE_MIN_LEN || pkt.len() > PROBE_PADDED_LEN || pkt[0] != PROBE_TAG {
        return None;
    }
    if &pkt[1..9] != expected_tag {
        return None;
    }
    let pad = &pkt[21..pkt.len() - 16];
    if pad.iter().any(|&b| b != 0) {
        return None;
    }
    let expected = probe_mac(key, dir, &pkt[..pkt.len() - 16]);
    if !crate::crypto::ct_eq(&pkt[pkt.len() - 16..], &expected) {
        return None;
    }
    Some(pkt[9..21].try_into().unwrap())
}

pub fn encode_pong(
    tag: &[u8; 8],
    nonce: &[u8; 12],
    observed: &IpPort,
    padded: bool,
    key: &[u8; 32],
    dir: u8,
) -> Vec<u8> {
    let hdr_len = match observed {
        IpPort::Ipv4 { .. } => 1 + 8 + 12 + 1 + 4 + 2,
        IpPort::Ipv6 { .. } => 1 + 8 + 12 + 1 + 16 + 2,
    };
    let total = if padded { PROBE_PADDED_LEN } else { hdr_len + 16 };
    let mut out = vec![0u8; total];
    out[0] = PONG_TAG;
    out[1..9].copy_from_slice(tag);
    out[9..21].copy_from_slice(nonce);
    match observed {
        IpPort::Ipv4 { ip, port } => {
            out[21] = 4;
            out[22..26].copy_from_slice(ip);
            out[26..28].copy_from_slice(&port.to_be_bytes());
        }
        IpPort::Ipv6 { ip, port } => {
            out[21] = 6;
            out[22..38].copy_from_slice(ip);
            out[38..40].copy_from_slice(&port.to_be_bytes());
        }
    }
    let mac = probe_mac(key, dir, &out[..total - 16]);
    out[total - 16..].copy_from_slice(&mac);
    out
}

pub fn decode_pong(
    pkt: &[u8],
    expected_tag: &[u8; 8],
    key: &[u8; 32],
    dir: u8,
) -> Option<([u8; 12], IpPort)> {
    if pkt.len() < 44 || pkt.len() > PROBE_PADDED_LEN || pkt[0] != PONG_TAG {
        return None;
    }
    if &pkt[1..9] != expected_tag {
        return None;
    }
    let (hdr_len, observed) = match pkt[21] {
        4 => {
            let ip: [u8; 4] = pkt[22..26].try_into().ok()?;
            let port = u16::from_be_bytes([pkt[26], pkt[27]]);
            if port == 0 {
                return None;
            }
            (28, IpPort::Ipv4 { ip, port })
        }
        6 => {
            if pkt.len() < 56 {
                return None;
            }
            let ip: [u8; 16] = pkt[22..38].try_into().ok()?;
            let port = u16::from_be_bytes([pkt[38], pkt[39]]);
            if port == 0 {
                return None;
            }
            (40, IpPort::Ipv6 { ip, port })
        }
        _ => return None,
    };
    let pad = &pkt[hdr_len..pkt.len() - 16];
    if pad.iter().any(|&b| b != 0) {
        return None;
    }
    let expected = probe_mac(key, dir, &pkt[..pkt.len() - 16]);
    if !crate::crypto::ct_eq(&pkt[pkt.len() - 16..], &expected) {
        return None;
    }
    let nonce: [u8; 12] = pkt[9..21].try_into().unwrap();
    Some((nonce, observed))
}

// --- Invite URL (section 3) ---

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invite {
    pub node: HostPort,
    pub seed: [u8; 16],
    pub node_wg: [u8; 32],
    pub relays: Vec<HostPort>,
}

const B32_ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

pub fn base32_encode_lower_nopad(input: &[u8]) -> String {
    let mut out = String::with_capacity((input.len() * 8 + 4) / 5);
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for &b in input {
        buf = (buf << 8) | (b as u32);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(B32_ALPHABET[((buf >> bits) & 0x1f) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(B32_ALPHABET[((buf << (5 - bits)) & 0x1f) as usize] as char);
    }
    out
}

pub fn base32_decode_lower_nopad(s: &str) -> Result<Vec<u8>, CodecError> {
    let mut out = Vec::with_capacity((s.len() * 5) / 8);
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for b in s.bytes() {
        let v = match b {
            b'a'..=b'z' => b - b'a',
            b'2'..=b'7' => (b - b'2') + 26,
            _ => return Err(CodecError::InvalidName(s.to_string())),
        };
        buf = (buf << 5) | (v as u32);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    // Non-zero trailing padding bits must be refused for canonical decoding.
    if bits > 0 && (buf & ((1u32 << bits) - 1)) != 0 {
        return Err(CodecError::InvalidName(s.to_string()));
    }
    Ok(out)
}

impl Invite {
    pub fn to_url(&self) -> String {
        let mut raw = [0u8; 48];
        raw[..16].copy_from_slice(&self.seed);
        raw[16..48].copy_from_slice(&self.node_wg);
        let payload = base32_encode_lower_nopad(&raw);
        let mut url = format!("ento://{}/{}", self.node.format_uri(), payload);
        for (i, r) in self.relays.iter().enumerate() {
            url.push(if i == 0 { '?' } else { '&' });
            url.push_str("relay=");
            url.push_str(&r.format_uri());
        }
        url
    }

    pub fn from_url(url: &str) -> Result<Self, CodecError> {
        let rest = url
            .strip_prefix("ento://")
            .ok_or_else(|| CodecError::InvalidInvite("must start with ento://".into()))?;
        let (host_str, path_and_query) = rest
            .split_once('/')
            .ok_or_else(|| CodecError::InvalidInvite("missing /<token> after host:port".into()))?;
        let node = HostPort::parse_uri(host_str)?;
        let (payload_str, query_opt) = match path_and_query.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (path_and_query, None),
        };
        if payload_str.len() != 77 {
            return Err(CodecError::InvalidInvite(format!(
                "token must be 77 lower-case base32 characters (got {})",
                payload_str.len()
            )));
        }
        let raw = base32_decode_lower_nopad(payload_str)
            .map_err(|_| CodecError::InvalidInvite("token is not valid lower-case base32".into()))?;
        if raw.len() != 48 {
            return Err(CodecError::OverLimit(raw.len(), 48));
        }
        let seed: [u8; 16] = raw[..16].try_into().unwrap();
        let node_wg: [u8; 32] = raw[16..48].try_into().unwrap();
        validate_x25519_pk(&node_wg).map_err(|_| CodecError::InvalidKey)?;
        let mut relays = Vec::new();
        if let Some(q) = query_opt {
            for part in q.split('&') {
                let r_str = part
                    .strip_prefix("relay=")
                    .ok_or_else(|| CodecError::InvalidName(part.to_string()))?;
                relays.push(HostPort::parse_uri(r_str)?);
                if relays.len() > MAX_INVITE_RELAYS {
                    return Err(CodecError::OverLimit(relays.len(), MAX_INVITE_RELAYS));
                }
            }
        }
        Ok(Self {
            node,
            seed,
            node_wg,
            relays,
        })
    }
}
