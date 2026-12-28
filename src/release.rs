//! Signed releases: a manifest that names every file of a release by its SHA-256, checked against the
//! release keys pinned here. Nothing of this is in the protocol.
//!
//! A release key is a pair of keys on one hardware security key, and a release counts only if both
//! halves of one pair signed it:
//! - an ECDSA P-521 key, which carries the strength;
//! - a FIDO2 key (`sk-ssh-ed25519@openssh.com`), whose signature says that a person touched the key.
//!
//! Two pairs are pinned, one in use and one kept apart; either is enough. The signatures come from SSH
//! agents. The file is `MAGIC`, then the manifest as bytes and a list of signatures, in the protocol's
//! encoding; a signature covers SHA-384 of `LABEL`, a zero byte and the manifest.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use aws_lc_rs::signature::{ECDSA_P521_SHA512_FIXED, ED25519, UnparsedPublicKey};
use sha2::{Digest, Sha256, Sha384};

use crate::codec::{CodecError, Decode, Decoder, Encode, Encoder};

const MAGIC: &[u8] = b"ento release 1\n";
const LABEL: &[u8] = b"ento release";
const P521: &str = "ecdsa-sha2-nistp521";
const TOUCH: &str = "sk-ssh-ed25519@openssh.com";
const MAX_FIELD: usize = 1 << 20;

/// A release key: its P-521 key and its FIDO2 key, as SSH public key blobs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pair {
    pub p521: Vec<u8>,
    pub touch: Vec<u8>,
}

/// Names of the pinned pairs, in their order.
pub const PAIR_NAMES: [&str; 2] = ["main", "backup"];

#[rustfmt::skip]
const PINNED: [[&str; 2]; 2] = [
    // main: P-521 SHA256:UjcQHhIa+lM6SQ+dbkJxF51rhFBgUFqMU1qfBZr64VA
    //       FIDO2 SHA256:bl/A4cqv8ReV5XSZURm1EAdjNl35qM95ueJz//LRpzk
    [
        "0000001365636473612d736861322d6e69737470353231000000086e6973747035323100000085040122a92b86a7e1c8\
         e9f0a7b728ec91da5bffd3bbe65c96bbab65e8c3b7b8eb154244bee97d35999026fb191c69a7864f036ae79364b99927\
         2dc4b8e4c3b78fbcf96801919b539f22a47179d7515dff6c24966317baa5d401d20561ef8657518d133e207aa356ca4b\
         1591ec4405841259d803d099cad643c420b8be9ea5b3faa7344e016a",
        "0000001a736b2d7373682d65643235353139406f70656e7373682e636f6d0000002002f1db235f422c52c871f69f1163\
         fb8cdb89f295e532e14ec4857547a3528a44000000147373683a656e746f776972652d72656c65617365",
    ],
    // backup: P-521 SHA256:A1BgNJ0+xrxzpUEuBworiMOiavtI86AD8OGZZw5gAL4
    //         FIDO2 SHA256:FotytToy7iZFukimYsI9squ60hDrpYYMGctvrSqo2Fo
    [
        "0000001365636473612d736861322d6e69737470353231000000086e697374703532310000008504000a788c88ab6901\
         ec832911127b8d06a0e35540cfe24fd57bf6cae82c5466d0ab7a2236d0b3b0d7fd82f8fb022be7e588c19849e8e9a232\
         2fea1520add98bc5c0620073137af2fbf2b25848e690d0166b964a94fa26f4fee95bfacbed729f89f201c2b72c4edd2e\
         e02206cd5c0a78315582244c8287274ef0ac23eb714b9133ffff82e0",
        "0000001a736b2d7373682d65643235353139406f70656e7373682e636f6d000000208e0b80cf797a012586f3d873d640\
         a5042ca948c5a8ad3d197dba303b3e6cf9e1000000107373683a656e746f2d72656c65617365",
    ],
];

/// The release keys that this program trusts.
pub fn pinned() -> Vec<Pair> {
    let key = |h| hex::decode(h).expect("pinned release key");
    PINNED.iter().map(|[p, t]| Pair { p521: key(p), touch: key(t) }).collect()
}

/// One file of a release.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct File {
    pub name: String,
    pub sha256: [u8; 32],
    pub size: u64,
}

impl File {
    pub fn new(name: &str, content: &[u8]) -> Self {
        File { name: name.into(), sha256: Sha256::digest(content).into(), size: content.len() as u64 }
    }
}

/// What a release is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub version: String,
    /// Unix seconds.
    pub made: i64,
    /// In strictly ascending order of their names.
    pub files: Vec<File>,
    /// The release keys that this release's own programs pin.
    pub pins: Vec<Pair>,
}

impl Encode for File {
    fn encode(&self, enc: &mut Encoder) {
        enc.put_str(&self.name);
        enc.put_fixed(&self.sha256);
        enc.put_u64(self.size);
    }
}

impl Decode for File {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        Ok(File { name: dec.get_str(255)?, sha256: dec.get_fixed()?, size: dec.get_u64()? })
    }
}

impl Encode for Pair {
    fn encode(&self, enc: &mut Encoder) {
        enc.put_bytes(&self.p521);
        enc.put_bytes(&self.touch);
    }
}

impl Decode for Pair {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        Ok(Pair { p521: dec.get_bytes(1024)?, touch: dec.get_bytes(1024)? })
    }
}

impl Encode for Manifest {
    fn encode(&self, enc: &mut Encoder) {
        enc.put_str(&self.version);
        enc.put_i64(self.made);
        enc.put_list(&self.files);
        enc.put_list(&self.pins);
    }
}

impl Decode for Manifest {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, CodecError> {
        Ok(Manifest {
            version: dec.get_str(32)?,
            made: dec.get_i64()?,
            files: dec.get_list_max(1024)?,
            pins: dec.get_list_max(16)?,
        })
    }
}

/// A version as three numbers, which compare in order.
pub fn parse_version(v: &str) -> Option<[u32; 3]> {
    let n: Vec<u32> = v
        .split('.')
        .map(|p| if p.bytes().all(|c| c.is_ascii_digit()) { p.parse().ok() } else { None })
        .collect::<Option<_>>()?;
    n.try_into().ok()
}

fn signing_data(manifest: &[u8]) -> Vec<u8> {
    let mut h = Sha384::new();
    h.update(LABEL);
    h.update([0]);
    h.update(manifest);
    h.finalize().to_vec()
}

/// Whether `sig`, an SSH signature blob, is `key`'s signature of `data`. SSH strings have the same
/// form as this crate's `bytes`.
fn verify_ssh(key: &[u8], sig: &[u8], data: &[u8]) -> bool {
    let check = || -> Result<bool, CodecError> {
        let (mut k, mut s) = (Decoder::new(key), Decoder::new(sig));
        let kind = k.get_str(64)?;
        if s.get_str(64)? != kind {
            return Ok(false);
        }
        let blob = s.get_bytes(1024)?;
        if kind == P521 {
            let _curve = k.get_str(64)?;
            let point = k.get_bytes(1024)?;
            k.finish()?;
            s.finish()?;
            let mut rs = Decoder::new(&blob);
            let mut fixed = [0u8; 132];
            for half in fixed.chunks_mut(66) {
                let n = rs.get_bytes(128)?;
                let n = &n[n.iter().take_while(|b| **b == 0).count()..];
                if n.len() > 66 {
                    return Ok(false);
                }
                half[66 - n.len()..].copy_from_slice(n);
            }
            rs.finish()?;
            Ok(UnparsedPublicKey::new(&ECDSA_P521_SHA512_FIXED, point).verify(data, &fixed).is_ok())
        } else if kind == TOUCH {
            let point = k.get_bytes(32)?;
            let application = k.get_bytes(1024)?;
            k.finish()?;
            let (flags, counter) = (s.get_u8()?, s.get_u32()?);
            s.finish()?;
            let mut signed = Sha256::digest(&application).to_vec();
            signed.push(flags);
            signed.extend(counter.to_be_bytes());
            signed.extend(Sha256::digest(data));
            // Flag 1: a person was present, that is, touched the key.
            Ok(flags & 1 == 1 && UnparsedPublicKey::new(&ED25519, point).verify(&signed, &blob).is_ok())
        } else {
            Ok(false)
        }
    };
    check().unwrap_or(false)
}

/// Checks a release file against `pins`: both halves of a pair signed it, and the keys it brings may
/// follow these. Returns the manifest and the index of the pair that signed.
pub fn verify(release: &[u8], pins: &[Pair]) -> Result<(Manifest, usize), String> {
    let body = release.strip_prefix(MAGIC).ok_or("not an ento release file")?;
    let damaged = |e: CodecError| format!("damaged release file: {e}");
    let mut d = Decoder::new(body);
    let manifest = d.get_bytes(MAX_FIELD).map_err(damaged)?;
    let mut sigs = Vec::new();
    for _ in 0..d.get_u32().map_err(damaged)?.min(16) {
        sigs.push(d.get_bytes(2048).map_err(damaged)?);
    }
    d.finish().map_err(damaged)?;

    let data = signing_data(&manifest);
    let signed = |key: &[u8]| sigs.iter().any(|s| verify_ssh(key, s, &data));
    let signers: Vec<usize> =
        (0..pins.len()).filter(|&i| signed(&pins[i].p521) && signed(&pins[i].touch)).collect();
    let &by = signers.first().ok_or(
        "no release key that this program trusts signed it (it takes a P-521 key and, with a touch, the FIDO2 key beside it)",
    )?;

    let mut d = Decoder::new(&manifest);
    let m = Manifest::decode(&mut d).map_err(damaged)?;
    d.finish().map_err(damaged)?;
    if parse_version(&m.version).is_none() {
        return Err(format!("the release has an invalid version, {:?}", m.version));
    }
    if !m.files.windows(2).all(|w| w[0].name < w[1].name) {
        return Err("the release's files are not in order".into());
    }
    // A release may replace the other pair, never the one that signed it.
    if m.pins.len() != pins.len() {
        return Err(format!("the release brings {} release keys instead of {}", m.pins.len(), pins.len()));
    }
    if !signers.iter().any(|&i| m.pins.contains(&pins[i])) {
        return Err("the release replaces the release key that signed it".into());
    }
    Ok((m, by))
}

/// A connection to an SSH agent.
struct Agent(UnixStream);

impl Agent {
    fn call(&mut self, request: &[u8]) -> Result<Vec<u8>, String> {
        let io = |e: std::io::Error| format!("SSH agent: {e}");
        let mut msg = (request.len() as u32).to_be_bytes().to_vec();
        msg.extend(request);
        self.0.write_all(&msg).map_err(io)?;
        let mut len = [0u8; 4];
        self.0.read_exact(&mut len).map_err(io)?;
        let len = u32::from_be_bytes(len) as usize;
        if len == 0 || len > MAX_FIELD {
            return Err("SSH agent: unexpected answer".into());
        }
        let mut answer = vec![0u8; len];
        self.0.read_exact(&mut answer).map_err(io)?;
        Ok(answer)
    }

    fn keys(&mut self) -> Result<Vec<Vec<u8>>, String> {
        let answer = self.call(&[11])?;
        let mut d = Decoder::new(&answer);
        let bad = |e: CodecError| format!("SSH agent: {e}");
        if d.get_u8().map_err(bad)? != 12 {
            return Err("SSH agent: it does not list its keys".into());
        }
        let mut keys = Vec::new();
        for _ in 0..d.get_u32().map_err(bad)? {
            keys.push(d.get_bytes(MAX_FIELD).map_err(bad)?);
            d.get_bytes(MAX_FIELD).map_err(bad)?; // comment
        }
        Ok(keys)
    }

    fn sign(&mut self, key: &[u8], data: &[u8]) -> Result<Vec<u8>, String> {
        let mut e = Encoder::new();
        e.put_u8(13);
        e.put_bytes(key);
        e.put_bytes(data);
        e.put_u32(0);
        let answer = self.call(&e.into_bytes())?;
        let mut d = Decoder::new(&answer);
        match d.get_u8() {
            Ok(14) => d.get_bytes(2048).map_err(|e| format!("SSH agent: {e}")),
            _ => Err("the SSH agent did not sign (no PIN, no touch, or the key is gone)".into()),
        }
    }
}

/// Signs a manifest with every pair of its pins that the SSH agents hold whole, and returns the
/// release file. `say` tells the person what to do.
pub fn make(manifest: &Manifest, sockets: &[String], say: &dyn Fn(&str)) -> Result<Vec<u8>, String> {
    let mut held: Vec<(Agent, Vec<Vec<u8>>)> = Vec::new();
    for path in sockets {
        let s = UnixStream::connect(path).map_err(|e| format!("SSH agent {path}: {e}"))?;
        s.set_read_timeout(Some(Duration::from_secs(120))).map_err(|e| e.to_string())?;
        let mut agent = Agent(s);
        let keys = agent.keys()?;
        held.push((agent, keys));
    }
    let mut enc = Encoder::new();
    manifest.encode(&mut enc);
    let body = enc.into_bytes();
    let data = signing_data(&body);
    let mut sigs = Vec::new();
    for (i, pair) in manifest.pins.iter().enumerate() {
        let find = |key: &Vec<u8>| held.iter().position(|(_, keys)| keys.contains(key));
        let name = PAIR_NAMES.get(i).unwrap_or(&"other");
        match (find(&pair.p521), find(&pair.touch)) {
            (Some(p), Some(t)) => {
                say(&format!("Signing with the {name} P-521 key (enter its PIN if asked)"));
                let first = held[p].0.sign(&pair.p521, &data)?;
                say(&format!("Signing with the {name} FIDO2 key: touch it now"));
                match held[t].0.sign(&pair.touch, &data) {
                    Ok(second) => sigs.extend([first, second]),
                    // The agents may list keys whose security key is not plugged in.
                    Err(e) => say(&format!("The {name} pair is not used: {e}")),
                }
            }
            (None, None) => {}
            _ => say(&format!("The {name} pair is not used: the SSH agents hold only one of its two keys")),
        }
    }
    let mut out = Encoder::new();
    out.put_fixed(MAGIC);
    out.put_bytes(&body);
    out.put_u32(sigs.len() as u32);
    for s in &sigs {
        out.put_bytes(s);
    }
    let out = out.into_bytes();
    if sigs.is_empty() {
        return Err("no release key signed: both keys of one pair must be in the SSH agents".into());
    }
    verify(&out, &manifest.pins)?;
    Ok(out)
}
