use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::codec::{Decode, Decoder, Encode, Encoder};
use crate::crypto::{Hash, SigningKey, x25519_public};
use crate::host::Host;
use crate::paxos::{AcceptorRecord, PaxosStore, ProposerRecord};
use crate::psk::GenStore;
use crate::tpm::TpmSealedDeviceKeys;
use crate::types::{AcceptedBlock, Ballot, Block, Certificate, CertifiedBlock};

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("codec error: {0}")]
    Codec(#[from] crate::codec::CodecError),
    #[error("hex error: {0}")]
    Hex(#[from] hex::FromHexError),
    #[error("invalid key material: {0}")]
    InvalidKey(&'static str),
    #[error("{0}")]
    DamagedState(String),
}

/// Atomic write + fsync + rename with mode 0600 using a unique `create_new` sibling temp file
/// so secrets and Paxos state are crash-safe and never overwrite unrelated `*.tmp` files.
pub fn atomic_write(path: &Path, data: &[u8]) -> Result<(), io::Error> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => {
            fs::create_dir_all(p)?;
            p
        }
        _ => Path::new("."),
    };
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let pid = std::process::id();

    let mut tmp_and_file = None;
    for _ in 0..16 {
        let nonce: u64 = rand::random();
        let cand = parent.join(format!(".{fname}.ento-tmp-{pid}-{nonce:016x}"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&cand)
        {
            Ok(f) => {
                tmp_and_file = Some((cand, f));
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    let (tmp, mut f) = tmp_and_file
        .ok_or_else(|| io::Error::new(io::ErrorKind::AlreadyExists, "could not create unique temp file"))?;

    let write_res = (|| -> Result<(), io::Error> {
        f.write_all(data)?;
        f.sync_all()?;
        Ok(())
    })();
    drop(f);
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyPairSeed {
    pub mldsa_seed_hex: String,
    pub ed25519_seed_hex: String,
}

impl KeyPairSeed {
    pub fn from_signing_key(sk: &SigningKey) -> Self {
        Self {
            mldsa_seed_hex: hex::encode(sk.mldsa_seed()),
            ed25519_seed_hex: hex::encode(sk.ed25519_seed()),
        }
    }

    pub fn to_signing_key(&self) -> Result<SigningKey, StoreError> {
        let m: [u8; 32] = hex::decode(&self.mldsa_seed_hex)?
            .try_into()
            .map_err(|_| StoreError::InvalidKey("mldsa seed must be 32 bytes"))?;
        let e: [u8; 32] = hex::decode(&self.ed25519_seed_hex)?
            .try_into()
            .map_err(|_| StoreError::InvalidKey("ed25519 seed must be 32 bytes"))?;
        Ok(SigningKey::from_raw_seeds(m, e))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeIdentity {
    pub device_id: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_key: Option<KeyPairSeed>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wg_priv_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tpm_sealed: Option<TpmSealedDeviceKeys>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_sealed: Option<AppSealedDeviceKeys>,
}

/// Device keys that the app around ento encrypted with the device's own key storage.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppSealedDeviceKeys {
    pub key_hash_hex: String,
    pub wg_pub_hex: String,
    pub sealed_hex: String,
}

impl AppSealedDeviceKeys {
    pub fn seal(host: &dyn Host, dev_sk: &SigningKey, wg_priv: &[u8; 32]) -> Result<Self, String> {
        let sealed = Self {
            key_hash_hex: hex::encode(dev_sk.public_key().key_hash()),
            wg_pub_hex: hex::encode(x25519_public(wg_priv)),
            sealed_hex: hex::encode(host.seal(&pack_device_keys(dev_sk, wg_priv))?),
        };
        // Never store keys that cannot be read again.
        sealed.unseal(host)?;
        Ok(sealed)
    }

    pub fn unseal(&self, host: &dyn Host) -> Result<(SigningKey, [u8; 32]), String> {
        let blob = hex::decode(&self.sealed_hex).map_err(|_| "corrupted sealed_hex")?;
        let plain = Zeroizing::new(host.unseal(&blob)?);
        unpack_device_keys(&plain, &self.key_hash_hex, &self.wg_pub_hex)
    }
}

/// The device's private keys as the bytes that get sealed.
pub fn pack_device_keys(dev_sk: &SigningKey, wg_priv: &[u8; 32]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(96));
    out.extend_from_slice(dev_sk.mldsa_seed());
    out.extend_from_slice(dev_sk.ed25519_seed());
    out.extend_from_slice(wg_priv);
    out
}

/// The reverse of `pack_device_keys`; fails unless the keys match the stored public fingerprints.
pub fn unpack_device_keys(
    plain: &[u8],
    key_hash_hex: &str,
    wg_pub_hex: &str,
) -> Result<(SigningKey, [u8; 32]), String> {
    if plain.len() != 96 {
        return Err("unsealed device key payload has unexpected length".into());
    }
    let part = |i: usize| -> Zeroizing<[u8; 32]> {
        Zeroizing::new(plain[i * 32..(i + 1) * 32].try_into().expect("32 bytes"))
    };
    let sk = SigningKey::from_raw_seeds(*part(0), *part(1));
    let wg_priv = part(2);
    if hex::encode(sk.public_key().key_hash()) != key_hash_hex
        || hex::encode(x25519_public(&wg_priv)) != wg_pub_hex
    {
        return Err("unsealed device keys do not match stored public fingerprints".into());
    }
    Ok((sk, *wg_priv))
}

impl NodeIdentity {
    pub fn plain(device_id: u32, dev_sk: &SigningKey, wg_priv: &[u8; 32]) -> Self {
        Self {
            device_id,
            device_key: Some(KeyPairSeed::from_signing_key(dev_sk)),
            wg_priv_hex: Some(hex::encode(wg_priv)),
            tpm_sealed: None,
            app_sealed: None,
        }
    }

    pub fn sealed(device_id: u32, sealed: TpmSealedDeviceKeys) -> Self {
        Self {
            device_id,
            device_key: None,
            wg_priv_hex: None,
            tpm_sealed: Some(sealed),
            app_sealed: None,
        }
    }

    pub fn app_sealed(device_id: u32, sealed: AppSealedDeviceKeys) -> Self {
        Self {
            device_id,
            device_key: None,
            wg_priv_hex: None,
            tpm_sealed: None,
            app_sealed: Some(sealed),
        }
    }

    /// Whether the private keys are encrypted for this machine.
    pub fn is_sealed(&self) -> bool {
        self.tpm_sealed.is_some() || self.app_sealed.is_some()
    }

    pub fn wg_priv(&self) -> Result<[u8; 32], StoreError> {
        let hex_s = self
            .wg_priv_hex
            .as_deref()
            .ok_or(StoreError::InvalidKey("wg_priv is sealed (unseal first)"))?;
        hex::decode(hex_s)?
            .try_into()
            .map_err(|_| StoreError::InvalidKey("wg_priv must be 32 bytes"))
    }

    pub fn wg_pub(&self) -> Result<[u8; 32], StoreError> {
        let sealed = (self.tpm_sealed.as_ref().map(|s| &s.wg_pub_hex))
            .or(self.app_sealed.as_ref().map(|s| &s.wg_pub_hex));
        if let Some(wg_pub_hex) = sealed {
            return hex::decode(wg_pub_hex)?
                .try_into()
                .map_err(|_| StoreError::InvalidKey("wg_pub must be 32 bytes"));
        }
        Ok(x25519_public(&self.wg_priv()?))
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct AuxState {
    last_current: i64,
    #[serde(default)]
    halted_fork: bool,
    gens: BTreeMap<String, u64>,
}

/// Crash-safe on-disk state directory for one ento device/node.
/// Clones share one in-memory `AuxState` behind a mutex so updates to `aux.json`
/// (`halted_fork`, `last_current`, `gens`) never overwrite one another.
#[derive(Debug, Clone)]
pub struct DiskStore {
    dir: PathBuf,
    aux: Arc<Mutex<AuxState>>,
}

impl DiskStore {
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, StoreError> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;
        let aux_path = dir.join("aux.json");
        let aux = match fs::read_to_string(&aux_path) {
            Ok(raw) => serde_json::from_str(&raw).map_err(|e| {
                StoreError::DamagedState(format!(
                    "damaged state file {}: {e}",
                    aux_path.display()
                ))
            })?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => AuxState::default(),
            Err(e) => {
                return Err(StoreError::DamagedState(format!(
                    "cannot read state file {}: {e}",
                    aux_path.display()
                )));
            }
        };
        Ok(Self {
            dir,
            aux: Arc::new(Mutex::new(aux)),
        })
    }

    /// Delete leftover `.ento-tmp-*` files for this store's own state files after a crash.
    /// Only call while the state directory `.lock` is held so no other daemon is writing here.
    pub fn cleanup_stale_tmp_files(&self) {
        const OWN_PREFIXES: [&str; 5] = [
            ".identity.json.ento-tmp-",
            ".aux.json.ento-tmp-",
            ".chain.bin.ento-tmp-",
            ".paxos_acceptor.bin.ento-tmp-",
            ".paxos_proposer.bin.ento-tmp-",
        ];
        let Ok(entries) = fs::read_dir(&self.dir) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if OWN_PREFIXES.iter().any(|p| name_str.starts_with(p)) {
                let _ = fs::remove_file(entry.path());
            }
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn save_identity(&self, id: &NodeIdentity) -> Result<(), StoreError> {
        let bytes = serde_json::to_vec_pretty(id)?;
        atomic_write(&self.dir.join("identity.json"), &bytes)?;
        Ok(())
    }

    pub fn load_identity(&self) -> Result<NodeIdentity, StoreError> {
        let raw = fs::read_to_string(self.dir.join("identity.json"))?;
        Ok(serde_json::from_str(&raw)?)
    }

    pub fn last_current(&self) -> i64 {
        self.aux.lock().unwrap_or_else(|e| e.into_inner()).last_current
    }

    pub fn set_last_current(&mut self, ts: i64) -> Result<(), StoreError> {
        let mut aux = self.aux.lock().unwrap_or_else(|e| e.into_inner());
        aux.last_current = ts;
        self.flush_aux_locked(&aux)
    }

    fn flush_aux_locked(&self, aux: &AuxState) -> Result<(), StoreError> {
        let bytes = serde_json::to_vec_pretty(aux)?;
        atomic_write(&self.dir.join("aux.json"), &bytes)?;
        Ok(())
    }

    fn acceptor_path(&self) -> PathBuf {
        self.dir.join("paxos_acceptor.bin")
    }

    fn proposer_path(&self) -> PathBuf {
        self.dir.join("paxos_proposer.bin")
    }

    fn chain_path(&self) -> PathBuf {
        self.dir.join("chain.bin")
    }
}

impl GenStore for DiskStore {
    fn get_last_gen(&self, peer_key_hash: &Hash) -> u64 {
        self.aux
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .gens
            .get(&hex::encode(peer_key_hash))
            .copied()
            .unwrap_or(0)
    }

    fn set_last_gen(&mut self, peer_key_hash: Hash, generation: u64) -> Result<(), String> {
        let mut aux = self.aux.lock().unwrap_or_else(|e| e.into_inner());
        aux.gens.insert(hex::encode(peer_key_hash), generation);
        self.flush_aux_locked(&aux).map_err(|e| e.to_string())
    }
}

impl PaxosStore for DiskStore {
    fn save_acceptor(&mut self, rec: &AcceptorRecord) -> Result<(), String> {
        let mut enc = Encoder::new();
        enc.put_u64(rec.height);
        enc.put_fixed(&rec.head);
        enc.put_option(&rec.promised);
        enc.put_option(&rec.accepted);
        match rec.accepted_at {
            None => enc.put_u8(0),
            Some(ts) => {
                enc.put_u8(1);
                enc.put_i64(ts);
            }
        }
        atomic_write(&self.acceptor_path(), enc.as_slice()).map_err(|e| e.to_string())
    }

    fn load_acceptor(&self) -> Result<Option<AcceptorRecord>, String> {
        let path = self.acceptor_path();
        let raw = match fs::read(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(format!(
                    "cannot read Paxos acceptor state {}: {e}",
                    path.display()
                ));
            }
        };
        let decode_err = |e: &str| {
            format!(
                "damaged Paxos acceptor state {} ({e}); refusing to start without persisted promises",
                path.display()
            )
        };
        let mut dec = Decoder::new(&raw);
        let height = dec.get_u64().map_err(|e| decode_err(&e.to_string()))?;
        let head = dec.get_fixed::<48>().map_err(|e| decode_err(&e.to_string()))?;
        let promised = dec
            .get_option::<Ballot>()
            .map_err(|e| decode_err(&e.to_string()))?;
        let accepted = dec
            .get_option::<AcceptedBlock>()
            .map_err(|e| decode_err(&e.to_string()))?;
        let accepted_at = match dec.get_u8().map_err(|e| decode_err(&e.to_string()))? {
            0 => None,
            1 => Some(dec.get_i64().map_err(|e| decode_err(&e.to_string()))?),
            other => return Err(decode_err(&format!("invalid accepted_at tag {other}"))),
        };
        dec.finish().map_err(|e| decode_err(&e.to_string()))?;
        Ok(Some(AcceptorRecord {
            height,
            head,
            promised,
            accepted,
            accepted_at,
        }))
    }

    fn save_proposer(&mut self, rec: &ProposerRecord) -> Result<(), String> {
        let mut enc = Encoder::new();
        enc.put_u64(rec.height);
        enc.put_fixed(&rec.head);
        enc.put_u32(rec.round);
        match rec.sent_accept {
            None => enc.put_u8(0),
            Some((b, h)) => {
                enc.put_u8(1);
                b.encode(&mut enc);
                enc.put_fixed(&h);
            }
        }
        atomic_write(&self.proposer_path(), enc.as_slice()).map_err(|e| e.to_string())
    }

    fn load_proposer(&self) -> Result<Option<ProposerRecord>, String> {
        let path = self.proposer_path();
        let raw = match fs::read(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(format!(
                    "cannot read Paxos proposer state {}: {e}",
                    path.display()
                ));
            }
        };
        let decode_err = |e: &str| {
            format!(
                "damaged Paxos proposer state {} ({e}); refusing to start without persisted ballots",
                path.display()
            )
        };
        let mut dec = Decoder::new(&raw);
        let height = dec.get_u64().map_err(|e| decode_err(&e.to_string()))?;
        let head = dec.get_fixed::<48>().map_err(|e| decode_err(&e.to_string()))?;
        let round = dec.get_u32().map_err(|e| decode_err(&e.to_string()))?;
        let sent_accept = match dec.get_u8().map_err(|e| decode_err(&e.to_string()))? {
            0 => None,
            1 => {
                let b = Ballot::decode(&mut dec).map_err(|e| decode_err(&e.to_string()))?;
                let h = dec.get_fixed::<48>().map_err(|e| decode_err(&e.to_string()))?;
                Some((b, h))
            }
            other => return Err(decode_err(&format!("invalid sent_accept tag {other}"))),
        };
        dec.finish().map_err(|e| decode_err(&e.to_string()))?;
        Ok(Some(ProposerRecord {
            height,
            head,
            round,
            sent_accept,
        }))
    }

    fn save_chain(&mut self, chain: &[(Block, Option<Certificate>)]) -> Result<(), String> {
        let mut enc = Encoder::new();
        enc.put_u32(chain.len() as u32);
        for (block, cert) in chain {
            let cb = CertifiedBlock {
                block: block.clone(),
                cert: cert.clone(),
            };
            cb.encode(&mut enc);
        }
        atomic_write(&self.chain_path(), enc.as_slice()).map_err(|e| e.to_string())
    }

    fn save_halted_fork(&mut self, halted: bool) -> Result<(), String> {
        let mut aux = self.aux.lock().unwrap_or_else(|e| e.into_inner());
        aux.halted_fork = halted;
        self.flush_aux_locked(&aux).map_err(|e| e.to_string())
    }

    fn load_halted_fork(&self) -> bool {
        self.aux.lock().unwrap_or_else(|e| e.into_inner()).halted_fork
    }

    fn load_chain(&self) -> Result<Vec<(Block, Option<Certificate>)>, String> {
        let path = self.chain_path();
        let raw = match fs::read(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => {
                return Err(format!("cannot read ledger chain {}: {e}", path.display()));
            }
        };
        let decode_err = |e: &str| format!("damaged ledger chain {} ({e})", path.display());
        let mut dec = Decoder::new(&raw);
        let count = dec.get_u32().map_err(|e| decode_err(&e.to_string()))?;
        let mut out = Vec::with_capacity((count as usize).min(1024));
        for _ in 0..count {
            let cb = CertifiedBlock::decode(&mut dec).map_err(|e| decode_err(&e.to_string()))?;
            out.push((cb.block, cb.cert));
        }
        dec.finish().map_err(|e| decode_err(&e.to_string()))?;
        Ok(out)
    }
}
