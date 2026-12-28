use thiserror::Error;

pub const MAX_LIST_LEN: usize = 65_536;
pub const MAX_ENTRY_BYTES: usize = 1024 * 1024;
pub const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_NAME_LEN: usize = 253;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CodecError {
    #[error("unexpected end of input")]
    UnexpectedEof,
    #[error("trailing bytes ({0} left over)")]
    TrailingBytes(usize),
    #[error("invalid bool/option discriminant: {0}")]
    InvalidBool(u8),
    #[error("unknown variant tag: {0}")]
    UnknownTag(u8),
    #[error("invalid UTF-8 string")]
    InvalidUtf8,
    #[error("list length {0} exceeds limit {1}")]
    ListTooLong(usize, usize),
    #[error("set items not in strictly ascending encoded order")]
    UnsortedSet,
    #[error("invalid label: {0}")]
    InvalidLabel(String),
    #[error("invalid host name: {0}")]
    InvalidName(String),
    #[error("port must not be 0")]
    ZeroPort,
    #[error("port range low ({0}) > high ({1})")]
    InvalidPortRange(u16, u16),
    #[error("invalid prefix length {0} for IPv{1}")]
    InvalidPrefixLen(u8, u8),
    #[error("prefix has non-zero host bits")]
    NonZeroHostBits,
    #[error("length {0} exceeds maximum {1}")]
    OverLimit(usize, usize),
    #[error("duplicate item in set")]
    DuplicateSetItem,
    #[error("invalid public key")]
    InvalidKey,
    #[error("{0}")]
    InvalidInvite(String),
}

pub trait Encode {
    fn encode(&self, enc: &mut Encoder);

    fn to_bytes(&self) -> Vec<u8> {
        let mut enc = Encoder::new();
        self.encode(&mut enc);
        enc.into_bytes()
    }
}

pub trait Decode: Sized {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError>;

    fn from_bytes(bytes: &[u8]) -> Result<Self, CodecError> {
        let mut dec = Decoder::new(bytes);
        let val = Self::decode(&mut dec)?;
        dec.finish()?;
        Ok(val)
    }
}

pub struct Encoder {
    buf: Vec<u8>,
}

impl Encoder {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
        }
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    pub fn put_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn put_u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn put_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn put_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn put_i64(&mut self, v: i64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn put_bool(&mut self, v: bool) {
        self.buf.push(if v { 1 } else { 0 });
    }

    pub fn put_fixed(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    pub fn put_bytes(&mut self, bytes: &[u8]) {
        self.put_u32(bytes.len() as u32);
        self.buf.extend_from_slice(bytes);
    }

    pub fn put_str(&mut self, s: &str) {
        self.put_bytes(s.as_bytes());
    }

    pub fn put_option<T: Encode>(&mut self, opt: &Option<T>) {
        match opt {
            None => self.put_u8(0),
            Some(v) => {
                self.put_u8(1);
                v.encode(self);
            }
        }
    }

    pub fn put_list<T: Encode>(&mut self, items: &[T]) {
        self.put_u32(items.len() as u32);
        for item in items {
            item.encode(self);
        }
    }

    /// Encode a canonical `set<T>`: items sorted in strictly ascending order of their encodings.
    /// Returns an error if duplicate items are present.
    pub fn try_put_set<T: Encode>(&mut self, items: &[T]) -> Result<(), CodecError> {
        let mut encoded: Vec<Vec<u8>> = items.iter().map(|i| i.to_bytes()).collect();
        encoded.sort();
        for w in encoded.windows(2) {
            if w[0] == w[1] {
                return Err(CodecError::DuplicateSetItem);
            }
        }
        self.put_u32(encoded.len() as u32);
        for b in encoded {
            self.buf.extend_from_slice(&b);
        }
        Ok(())
    }

    /// Encode a canonical `set<T>`, panicking if caller passed duplicate items (never silently drops).
    pub fn put_set<T: Encode>(&mut self, items: &[T]) {
        self.try_put_set(items)
            .expect("caller passed duplicate item to canonical set");
    }
}

impl Default for Encoder {
    fn default() -> Self {
        Self::new()
    }
}

pub struct Decoder<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Decoder<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub fn pos(&self) -> usize {
        self.pos
    }

    pub fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    pub fn finish(self) -> Result<(), CodecError> {
        let rem = self.remaining();
        if rem != 0 {
            Err(CodecError::TrailingBytes(rem))
        } else {
            Ok(())
        }
    }

    pub fn take(&mut self, n: usize) -> Result<&'a [u8], CodecError> {
        if self.remaining() < n {
            return Err(CodecError::UnexpectedEof);
        }
        let s = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    pub fn get_u8(&mut self) -> Result<u8, CodecError> {
        Ok(self.take(1)?[0])
    }

    pub fn get_u16(&mut self) -> Result<u16, CodecError> {
        let b: [u8; 2] = self.take(2)?.try_into().unwrap();
        Ok(u16::from_be_bytes(b))
    }

    pub fn get_u32(&mut self) -> Result<u32, CodecError> {
        let b: [u8; 4] = self.take(4)?.try_into().unwrap();
        Ok(u32::from_be_bytes(b))
    }

    pub fn get_u64(&mut self) -> Result<u64, CodecError> {
        let b: [u8; 8] = self.take(8)?.try_into().unwrap();
        Ok(u64::from_be_bytes(b))
    }

    pub fn get_i64(&mut self) -> Result<i64, CodecError> {
        let b: [u8; 8] = self.take(8)?.try_into().unwrap();
        Ok(i64::from_be_bytes(b))
    }

    pub fn get_bool(&mut self) -> Result<bool, CodecError> {
        match self.get_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            b => Err(CodecError::InvalidBool(b)),
        }
    }

    pub fn get_fixed<const N: usize>(&mut self) -> Result<[u8; N], CodecError> {
        let s = self.take(N)?;
        Ok(s.try_into().unwrap())
    }

    pub fn get_bytes(&mut self, max_len: usize) -> Result<Vec<u8>, CodecError> {
        let len = self.get_u32()? as usize;
        if len > max_len {
            return Err(CodecError::OverLimit(len, max_len));
        }
        Ok(self.take(len)?.to_vec())
    }

    pub fn get_str(&mut self, max_len: usize) -> Result<String, CodecError> {
        let b = self.get_bytes(max_len)?;
        String::from_utf8(b).map_err(|_| CodecError::InvalidUtf8)
    }

    pub fn get_option<T: Decode>(&mut self) -> Result<Option<T>, CodecError> {
        match self.get_u8()? {
            0 => Ok(None),
            1 => Ok(Some(T::decode(self)?)),
            b => Err(CodecError::InvalidBool(b)),
        }
    }

    pub fn get_list<T: Decode>(&mut self) -> Result<Vec<T>, CodecError> {
        self.get_list_max(MAX_LIST_LEN)
    }

    pub fn get_list_max<T: Decode>(&mut self, max_count: usize) -> Result<Vec<T>, CodecError> {
        let count = self.get_u32()? as usize;
        let cap_limit = max_count.min(MAX_LIST_LEN);
        if count > cap_limit {
            return Err(CodecError::ListTooLong(count, cap_limit));
        }
        // Cap initial reservation so a small frame claiming 65,536 large items cannot OOM.
        let mut out = Vec::with_capacity(count.min(1024));
        for _ in 0..count {
            out.push(T::decode(self)?);
        }
        Ok(out)
    }

    /// Decode `set<T>` verifying strictly ascending encoded byte order.
    pub fn get_set<T: Decode>(&mut self) -> Result<Vec<T>, CodecError> {
        self.get_set_max(MAX_LIST_LEN)
    }

    pub fn get_set_max<T: Decode>(&mut self, max_count: usize) -> Result<Vec<T>, CodecError> {
        let count = self.get_u32()? as usize;
        let cap_limit = max_count.min(MAX_LIST_LEN);
        if count > cap_limit {
            return Err(CodecError::ListTooLong(count, cap_limit));
        }
        let mut out = Vec::with_capacity(count.min(1024));
        let mut prev_slice: Option<&'a [u8]> = None;
        for _ in 0..count {
            let start = self.pos;
            let item = T::decode(self)?;
            let cur_slice = &self.data[start..self.pos];
            if let Some(prev) = prev_slice {
                if cur_slice <= prev {
                    return Err(CodecError::UnsortedSet);
                }
            }
            prev_slice = Some(cur_slice);
            out.push(item);
        }
        Ok(out)
    }
}

/// Validate a `label`: 1..=63 of `[a-z0-9-]`, not starting or ending with `-`.
pub fn validate_label(s: &str) -> Result<(), CodecError> {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 63 {
        return Err(CodecError::InvalidLabel(s.to_string()));
    }
    if b[0] == b'-' || b[b.len() - 1] == b'-' {
        return Err(CodecError::InvalidLabel(s.to_string()));
    }
    if !b
        .iter()
        .all(|&c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'-'))
    {
        return Err(CodecError::InvalidLabel(s.to_string()));
    }
    Ok(())
}

/// Validate a `Name`: labels joined by `.`, at most 253 bytes, last label not all digits.
pub fn validate_name(s: &str) -> Result<(), CodecError> {
    if s.is_empty() || s.len() > MAX_NAME_LEN {
        return Err(CodecError::InvalidName(s.to_string()));
    }
    let mut last = "";
    for part in s.split('.') {
        validate_label(part).map_err(|_| CodecError::InvalidName(s.to_string()))?;
        last = part;
    }
    if last.bytes().all(|c| c.is_ascii_digit()) {
        return Err(CodecError::InvalidName(s.to_string()));
    }
    Ok(())
}

/// Check that all host bits after `prefix_len` are zero.
pub fn check_host_bits_zero(addr: &[u8], prefix_len: u8) -> Result<(), CodecError> {
    let max_bits = (addr.len() * 8) as u8;
    if prefix_len > max_bits {
        return Err(CodecError::InvalidPrefixLen(
            prefix_len,
            if addr.len() == 4 { 4 } else { 6 },
        ));
    }
    let full_bytes = (prefix_len / 8) as usize;
    let rem_bits = prefix_len % 8;
    if rem_bits != 0 {
        let mask = !((0xffu8) << (8 - rem_bits));
        if (addr[full_bytes] & mask) != 0 {
            return Err(CodecError::NonZeroHostBits);
        }
        for &b in &addr[full_bytes + 1..] {
            if b != 0 {
                return Err(CodecError::NonZeroHostBits);
            }
        }
    } else {
        for &b in &addr[full_bytes..] {
            if b != 0 {
                return Err(CodecError::NonZeroHostBits);
            }
        }
    }
    Ok(())
}
