use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicI32, Ordering};

use argon2::{Algorithm, Argon2, Params, Version};
use aws_lc_rs::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::codec::{Decode, Encode};
use crate::crypto::{Hash, PublicKey, Signature, SigningKey};
use crate::fido2::{Fido2KeyMeta, enroll_hmac_secret, unlock_hmac_secret};
use crate::ledger::State;
use crate::host::Host;
use crate::store::{AppSealedDeviceKeys, DiskStore, NodeIdentity, atomic_write};
use crate::tpm::{Tpm2, resolve_tpm_device, seal_device_keys, unseal_device_keys};
use crate::types::{
    Change, Entry, EntryBody, KeySignature, Policy, Ports, Prefix, Record, RecordId, Root,
    Selector,
};

pub const KEY_FILE_VERSION: u32 = 1;
pub const BACKEND_PASSPHRASE: &str = "passphrase";
/// The admin key as it is, for machines that must use it with nobody present.
pub const BACKEND_NONE: &str = "none";
pub const BACKEND_FIDO2_HMAC: &str = "fido2-hmac-secret";

// Argon2id defaults (OWASP recommended: 64 MiB, 3 iterations, 1 lane) and safe bounds when reading files.
pub const DEFAULT_ARGON2_M_COST: u32 = 65_536;
pub const DEFAULT_ARGON2_T_COST: u32 = 3;
pub const DEFAULT_ARGON2_P_COST: u32 = 1;
pub const MIN_ARGON2_M_COST: u32 = 8_192;
pub const MAX_ARGON2_M_COST: u32 = 524_288;
pub const MIN_ARGON2_T_COST: u32 = 1;
pub const MAX_ARGON2_T_COST: u32 = 20;
pub const MIN_ARGON2_P_COST: u32 = 1;
pub const MAX_ARGON2_P_COST: u32 = 8;

/// Small backend-agnostic signing interface.
/// Passphrase-encrypted key files implement this today; FIDO2 and PIV/OpenPGP backends plug in here
/// without changing any CLI command.
pub trait KeySigner {
    fn public_key(&self) -> &PublicKey;
    fn sign(&self, purpose: &str, msg: &[u8]) -> Result<Signature, String>;
    fn key_hash(&self) -> Hash {
        self.public_key().key_hash()
    }
}

/// Software key signer holding an unlocked ML-DSA-65 + Ed25519 `SigningKey`.
pub struct SoftwareSigner {
    sk: SigningKey,
}

impl SoftwareSigner {
    pub fn new(sk: SigningKey) -> Self {
        Self { sk }
    }
}

impl KeySigner for SoftwareSigner {
    fn public_key(&self) -> &PublicKey {
        self.sk.public_key()
    }

    fn sign(&self, purpose: &str, msg: &[u8]) -> Result<Signature, String> {
        self.sk.sign(purpose, msg).map_err(|e| e.to_string())
    }
}

impl KeySigner for SigningKey {
    fn public_key(&self) -> &PublicKey {
        SigningKey::public_key(self)
    }

    fn sign(&self, purpose: &str, msg: &[u8]) -> Result<Signature, String> {
        SigningKey::sign(self, purpose, msg).map_err(|e| e.to_string())
    }
}

/// Backend-agnostic loader for unattended device + WireGuard keys (plain file today; TPM in step 2).
pub trait DeviceKeyBackend {
    fn load_device_keys(&self) -> Result<(u32, SigningKey, [u8; 32]), String>;
}

/// Default on-disk device key loader (handles both plaintext and TPM-sealed `identity.json`).
pub struct DiskDeviceKeyBackend {
    store: DiskStore,
    tpm_device: Option<std::path::PathBuf>,
    host: Option<Arc<dyn Host>>,
}

/// How the private keys of a new device are stored.
pub enum KeyProtection<'a> {
    /// As they are, in a file that only root can read. The TPM device is only for keys that an
    /// earlier, unfinished join sealed.
    None { tpm_device: Option<&'a Path> },
    /// Sealed to this machine's TPM 2.0, optionally bound to PCR values.
    Tpm { device: Option<&'a Path>, pcrs: &'a [u8] },
    /// Encrypted by the app that ento runs inside.
    App(Arc<dyn Host>),
}

impl KeyProtection<'_> {
    /// Fails if this protection is not available here.
    pub fn check(&self) -> Result<(), String> {
        if let Self::Tpm { device, .. } = self {
            Tpm2::open(&resolve_tpm_device(*device))?;
        }
        Ok(())
    }

    pub fn identity(
        &self,
        device_id: u32,
        dev_sk: &SigningKey,
        wg_priv: &[u8; 32],
    ) -> Result<NodeIdentity, String> {
        Ok(match self {
            Self::None { .. } => NodeIdentity::plain(device_id, dev_sk, wg_priv),
            Self::Tpm { device, pcrs } => {
                NodeIdentity::sealed(device_id, seal_device_keys(*device, pcrs, dev_sk, wg_priv)?)
            }
            Self::App(host) => NodeIdentity::app_sealed(
                device_id,
                AppSealedDeviceKeys::seal(host.as_ref(), dev_sk, wg_priv)?,
            ),
        })
    }
}

impl DiskDeviceKeyBackend {
    pub fn new(store: DiskStore) -> Self {
        Self {
            store,
            tpm_device: None,
            host: None,
        }
    }

    pub fn with_tpm_device(store: DiskStore, tpm_device: Option<std::path::PathBuf>) -> Self {
        Self { store, tpm_device, host: None }
    }

    /// Reads keys that were stored with this protection.
    pub fn with_protection(store: DiskStore, protection: &KeyProtection) -> Self {
        let (tpm_device, host) = match protection {
            KeyProtection::None { tpm_device } => (*tpm_device, None),
            KeyProtection::Tpm { device, .. } => (*device, None),
            KeyProtection::App(host) => (None, Some(host.clone())),
        };
        Self { store, tpm_device: tpm_device.map(Path::to_path_buf), host }
    }
}

impl DeviceKeyBackend for DiskDeviceKeyBackend {
    fn load_device_keys(&self) -> Result<(u32, SigningKey, [u8; 32]), String> {
        let ident = self.store.load_identity().map_err(|e| match e {
            crate::store::StoreError::Io(ref ioe) if ioe.kind() == std::io::ErrorKind::NotFound => {
                format!(
                    "no network initialized in {} (run 'ento init' or 'ento join' first): {e}",
                    self.store.dir().display()
                )
            }
            other => other.to_string(),
        })?;
        if let Some(ref sealed) = ident.tpm_sealed {
            let (dev_sk, wg_priv) = unseal_device_keys(self.tpm_device.as_deref(), sealed)?;
            return Ok((ident.device_id, dev_sk, wg_priv));
        }
        if let Some(ref sealed) = ident.app_sealed {
            let host = self.host.as_deref().ok_or("only the app that created these device keys can use them")?;
            let (dev_sk, wg_priv) = sealed.unseal(host)?;
            return Ok((ident.device_id, dev_sk, wg_priv));
        }
        let dev_sk = ident
            .device_key
            .as_ref()
            .ok_or("identity.json missing device_key")?
            .to_signing_key()
            .map_err(|e| format!("load device key: {e}"))?;
        let wg_priv = ident.wg_priv().map_err(|e| format!("load wg key: {e}"))?;
        Ok((ident.device_id, dev_sk, wg_priv))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyRole {
    Admin,
    Recovery,
}

impl KeyRole {
    pub fn as_str(&self) -> &'static str {
        match self {
            KeyRole::Admin => "admin",
            KeyRole::Recovery => "recovery",
        }
    }
}

/// Standalone key file (mode 0600) for admin and recovery keys. Only an admin key may be unencrypted.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptedKeyFile {
    pub version: u32,
    pub role: String,
    pub backend: String,
    pub public_key_hex: String,
    pub key_hash_hex: String,
    pub kdf: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub m_cost: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub t_cost: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p_cost: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fido2: Option<Fido2KeyMeta>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub salt_hex: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub nonce_hex: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ciphertext_hex: String,
    /// The key itself, in a file without a passphrase.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_hex: Option<String>,
}

fn derive_kek_argon2id(
    passphrase: &str,
    salt: &[u8],
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<[u8; 32], String> {
    if !(MIN_ARGON2_M_COST..=MAX_ARGON2_M_COST).contains(&m_cost) {
        return Err(format!(
            "argon2id m_cost {m_cost} outside allowed range {MIN_ARGON2_M_COST}..={MAX_ARGON2_M_COST} KiB"
        ));
    }
    if !(MIN_ARGON2_T_COST..=MAX_ARGON2_T_COST).contains(&t_cost) {
        return Err(format!(
            "argon2id t_cost {t_cost} outside allowed range {MIN_ARGON2_T_COST}..={MAX_ARGON2_T_COST}"
        ));
    }
    if !(MIN_ARGON2_P_COST..=MAX_ARGON2_P_COST).contains(&p_cost) {
        return Err(format!(
            "argon2id p_cost {p_cost} outside allowed range {MIN_ARGON2_P_COST}..={MAX_ARGON2_P_COST}"
        ));
    }
    if salt.len() < 16 || salt.len() > 64 {
        return Err("salt length must be 16..=64 bytes".into());
    }
    let params = Params::new(m_cost, t_cost, p_cost, Some(32))
        .map_err(|e| format!("invalid argon2id params: {e}"))?;
    let a2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut kek = [0u8; 32];
    a2.hash_password_into(passphrase.as_bytes(), salt, &mut kek)
        .map_err(|e| format!("argon2id KDF failed: {e}"))?;
    Ok(kek)
}

fn key_file_aad(role: &str, key_hash_hex: &str) -> String {
    format!("ento-key-v1:{role}:{key_hash_hex}")
}

impl EncryptedKeyFile {
    pub fn encrypt(role: KeyRole, sk: &SigningKey, passphrase: &str) -> Result<Self, String> {
        Self::encrypt_argon2id(
            role,
            sk,
            passphrase,
            DEFAULT_ARGON2_M_COST,
            DEFAULT_ARGON2_T_COST,
            DEFAULT_ARGON2_P_COST,
        )
    }

    pub fn encrypt_argon2id(
        role: KeyRole,
        sk: &SigningKey,
        passphrase: &str,
        m_cost: u32,
        t_cost: u32,
        p_cost: u32,
    ) -> Result<Self, String> {
        if passphrase.is_empty() {
            return Err("passphrase must not be empty".into());
        }
        let pk = sk.public_key();
        let public_key_hex = hex::encode(pk.to_bytes());
        let key_hash_hex = hex::encode(pk.key_hash());

        let mut salt = [0u8; 16];
        let mut nonce_bytes = [0u8; 12];
        rand::fill(&mut salt);
        rand::fill(&mut nonce_bytes);

        let mut kek = derive_kek_argon2id(passphrase, &salt, m_cost, t_cost, p_cost)?;
        let unbound =
            UnboundKey::new(&CHACHA20_POLY1305, &kek).map_err(|_| "failed to init AEAD key")?;
        kek.zeroize();
        let aead_key = LessSafeKey::new(unbound);

        let mut plaintext = Vec::with_capacity(64 + 16);
        plaintext.extend_from_slice(sk.mldsa_seed());
        plaintext.extend_from_slice(sk.ed25519_seed());

        let aad = key_file_aad(role.as_str(), &key_hash_hex);
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        aead_key
            .seal_in_place_append_tag(nonce, Aad::from(aad.as_bytes()), &mut plaintext)
            .map_err(|_| "AEAD encryption failed")?;

        Ok(Self {
            version: KEY_FILE_VERSION,
            role: role.as_str().to_string(),
            backend: BACKEND_PASSPHRASE.to_string(),
            public_key_hex,
            key_hash_hex,
            kdf: "argon2id".to_string(),
            m_cost: Some(m_cost),
            t_cost: Some(t_cost),
            p_cost: Some(p_cost),
            fido2: None,
            salt_hex: hex::encode(salt),
            nonce_hex: hex::encode(nonce_bytes),
            ciphertext_hex: hex::encode(plaintext),
            secret_hex: None,
        })
    }

    /// An admin key file without a passphrase.
    pub fn unencrypted(role: KeyRole, sk: &SigningKey) -> Result<Self, String> {
        if role != KeyRole::Admin {
            return Err("only an admin key may have no passphrase".into());
        }
        let pk = sk.public_key();
        Ok(Self {
            version: KEY_FILE_VERSION,
            role: role.as_str().to_string(),
            backend: BACKEND_NONE.to_string(),
            public_key_hex: hex::encode(pk.to_bytes()),
            key_hash_hex: hex::encode(pk.key_hash()),
            kdf: "none".to_string(),
            m_cost: None,
            t_cost: None,
            p_cost: None,
            fido2: None,
            salt_hex: String::new(),
            nonce_hex: String::new(),
            ciphertext_hex: String::new(),
            secret_hex: Some(hex::encode([&sk.mldsa_seed()[..], &sk.ed25519_seed()[..]].concat())),
        })
    }

    fn read_unencrypted(&self) -> Result<SigningKey, String> {
        if self.role != KeyRole::Admin.as_str() {
            return Err("only an admin key may have no passphrase".into());
        }
        let hex_text = self.secret_hex.as_deref().ok_or("key file has no secret_hex")?;
        let seeds: [u8; 64] = hex::decode(hex_text)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or("bad secret_hex")?;
        let (mldsa, ed25519) = seeds.split_at(32);
        let sk = SigningKey::from_raw_seeds(mldsa.try_into().unwrap(), ed25519.try_into().unwrap());
        if hex::encode(sk.public_key().key_hash()) != self.key_hash_hex {
            return Err("the key does not match the key_hash in its file".into());
        }
        Ok(sk)
    }

    pub fn has_passphrase(&self) -> bool {
        self.backend == BACKEND_PASSPHRASE
    }

    pub fn is_unencrypted(&self) -> bool {
        self.backend == BACKEND_NONE
    }

    pub fn encrypt_fido2(
        role: KeyRole,
        sk: &SigningKey,
        fido2_device: Option<&Path>,
    ) -> Result<Self, String> {
        let (meta, salt, kek) = enroll_hmac_secret(fido2_device, role.as_str(), |prompt| {
            obtain_fido2_pin(prompt)
        })?;

        Self::encrypt_with_fido2_kek(role, sk, meta, salt, kek)
    }

    fn encrypt_with_fido2_kek(
        role: KeyRole,
        sk: &SigningKey,
        meta: Fido2KeyMeta,
        salt: [u8; 32],
        mut kek: [u8; 32],
    ) -> Result<Self, String> {
        let pk = sk.public_key();
        let public_key_hex = hex::encode(pk.to_bytes());
        let key_hash_hex = hex::encode(pk.key_hash());

        let mut nonce_bytes = [0u8; 12];
        rand::fill(&mut nonce_bytes);

        let unbound =
            UnboundKey::new(&CHACHA20_POLY1305, &kek).map_err(|_| "failed to init AEAD key")?;
        kek.zeroize();
        let aead_key = LessSafeKey::new(unbound);

        let mut plaintext = Vec::with_capacity(64 + 16);
        plaintext.extend_from_slice(sk.mldsa_seed());
        plaintext.extend_from_slice(sk.ed25519_seed());

        let aad = key_file_aad(role.as_str(), &key_hash_hex);
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        aead_key
            .seal_in_place_append_tag(nonce, Aad::from(aad.as_bytes()), &mut plaintext)
            .map_err(|_| "AEAD encryption failed")?;

        Ok(Self {
            version: KEY_FILE_VERSION,
            role: role.as_str().to_string(),
            backend: BACKEND_FIDO2_HMAC.to_string(),
            public_key_hex,
            key_hash_hex,
            kdf: BACKEND_FIDO2_HMAC.to_string(),
            m_cost: None,
            t_cost: None,
            p_cost: None,
            fido2: Some(meta),
            salt_hex: hex::encode(salt),
            nonce_hex: hex::encode(nonce_bytes),
            ciphertext_hex: hex::encode(plaintext),
            secret_hex: None,
        })
    }

    pub fn save_new(&self, path: &Path) -> Result<(), String> {
        if path.exists() {
            return Err(format!(
                "refusing to overwrite existing key file {}",
                path.display()
            ));
        }
        self.save(path)
    }

    /// Writes the file, in place of the one that is there.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        atomic_write(path, &bytes).map_err(|e| format!("write key file {}: {e}", path.display()))
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("read key file {}: {e}", path.display()))?;
        let kf: Self = serde_json::from_str(&raw)
            .map_err(|e| format!("parse key file {}: {e}", path.display()))?;
        if kf.version != KEY_FILE_VERSION {
            return Err(format!(
                "unsupported key file version {} in {}",
                kf.version,
                path.display()
            ));
        }
        Ok(kf)
    }

    pub fn public_key(&self) -> Result<PublicKey, String> {
        let bytes = hex::decode(&self.public_key_hex)
            .map_err(|e| format!("bad public_key_hex: {e}"))?;
        let pk = PublicKey::from_bytes(&bytes).map_err(|e| format!("bad public key: {e}"))?;
        if hex::encode(pk.key_hash()) != self.key_hash_hex {
            return Err("key file key_hash does not match public_key".into());
        }
        Ok(pk)
    }

    pub fn key_hash(&self) -> Result<Hash, String> {
        let pk = self.public_key()?;
        Ok(pk.key_hash())
    }

    pub fn decrypt_with_kek(&self, kek: &mut [u8; 32]) -> Result<SigningKey, String> {
        let nonce_vec = hex::decode(&self.nonce_hex).map_err(|_| "bad nonce_hex")?;
        let nonce_bytes: [u8; 12] = nonce_vec
            .try_into()
            .map_err(|_| "nonce must be 12 bytes")?;
        let mut buf = hex::decode(&self.ciphertext_hex).map_err(|_| "bad ciphertext_hex")?;

        let unbound =
            UnboundKey::new(&CHACHA20_POLY1305, kek).map_err(|_| "failed to init AEAD key")?;
        kek.zeroize();
        let aead_key = LessSafeKey::new(unbound);

        let aad = key_file_aad(&self.role, &self.key_hash_hex);
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        let plain = aead_key
            .open_in_place(nonce, Aad::from(aad.as_bytes()), &mut buf)
            .map_err(|_| "wrong passphrase/security key or corrupted key file".to_string())?;
        if plain.len() != 64 {
            buf.zeroize();
            return Err("decrypted key payload has unexpected length".into());
        }
        let mut mldsa = [0u8; 32];
        let mut ed25519 = [0u8; 32];
        mldsa.copy_from_slice(&plain[..32]);
        ed25519.copy_from_slice(&plain[32..64]);
        buf.zeroize();

        let sk = SigningKey::from_raw_seeds(mldsa, ed25519);
        mldsa.zeroize();
        ed25519.zeroize();

        if hex::encode(sk.public_key().key_hash()) != self.key_hash_hex {
            return Err("decrypted key does not match stored key_hash".into());
        }
        Ok(sk)
    }

    pub fn decrypt(&self, passphrase: &str) -> Result<SigningKey, String> {
        if self.backend != BACKEND_PASSPHRASE {
            return Err(format!(
                "key uses backend '{}', not passphrase",
                self.backend
            ));
        }
        let salt = hex::decode(&self.salt_hex).map_err(|_| "bad salt_hex")?;
        let mut kek = match self.kdf.as_str() {
            "argon2id" => {
                let m = self.m_cost.ok_or("missing argon2id m_cost")?;
                let t = self.t_cost.ok_or("missing argon2id t_cost")?;
                let p = self.p_cost.ok_or("missing argon2id p_cost")?;
                derive_kek_argon2id(passphrase, &salt, m, t, p)?
            }
            other => return Err(format!("unsupported KDF '{other}'")),
        };
        self.decrypt_with_kek(&mut kek)
    }

    pub fn unlock_signer(&self, passphrase: &str) -> Result<Box<dyn KeySigner>, String> {
        let sk = self.decrypt(passphrase)?;
        Ok(Box::new(SoftwareSigner::new(sk)))
    }
}

/// Parse a public key from either an encrypted key file path or a raw hex string (or `.pub` file).
pub fn load_public_key_arg(arg: &str) -> Result<PublicKey, String> {
    let p = Path::new(arg);
    if p.exists() {
        let raw = fs::read_to_string(p).map_err(|e| format!("read {}: {e}", p.display()))?;
        let trimmed = raw.trim();
        if trimmed.starts_with('{') {
            let kf: EncryptedKeyFile = serde_json::from_str(trimmed)
                .map_err(|e| format!("parse key file {}: {e}", p.display()))?;
            return kf.public_key();
        }
        let bytes = hex::decode(trimmed)
            .map_err(|e| format!("invalid public key hex in {}: {e}", p.display()))?;
        return PublicKey::from_bytes(&bytes).map_err(|e| format!("invalid public key: {e}"));
    }
    let bytes = hex::decode(arg.trim())
        .map_err(|_| format!("'{arg}' is neither an existing key file nor valid public key hex"))?;
    PublicKey::from_bytes(&bytes).map_err(|e| format!("invalid public key: {e}"))
}

// Signal-safe TTY echo restoration on Ctrl-C (SIGINT) / SIGTERM during passphrase entry.
static TTY_ECHO_FD: AtomicI32 = AtomicI32::new(-1);
static mut TTY_ORIG_TERMIOS: libc::termios = unsafe { std::mem::zeroed() };

extern "C" fn restore_tty_on_signal(sig: libc::c_int) {
    let fd = TTY_ECHO_FD.swap(-1, Ordering::SeqCst);
    if fd >= 0 {
        unsafe {
            let orig_ptr = std::ptr::addr_of!(TTY_ORIG_TERMIOS);
            libc::tcsetattr(fd, libc::TCSANOW, orig_ptr);
            let nl = b"\n";
            let _ = libc::write(fd, nl.as_ptr().cast(), 1);
        }
    }
    // Restore default handler and re-raise so the process terminates with the right signal status.
    unsafe {
        libc::signal(sig, libc::SIG_DFL);
        libc::raise(sig);
    }
}

struct TtyEchoGuard {
    fd: i32,
    orig: libc::termios,
    old_sigint: Option<libc::sigaction>,
    old_sigterm: Option<libc::sigaction>,
}

impl Drop for TtyEchoGuard {
    fn drop(&mut self) {
        TTY_ECHO_FD.store(-1, Ordering::SeqCst);
        unsafe {
            libc::tcsetattr(self.fd, libc::TCSANOW, &self.orig);
            if let Some(old) = self.old_sigint {
                libc::sigaction(libc::SIGINT, &old, std::ptr::null_mut());
            }
            if let Some(old) = self.old_sigterm {
                libc::sigaction(libc::SIGTERM, &old, std::ptr::null_mut());
            }
        }
    }
}

/// Read a line from `/dev/tty` with terminal echo disabled, restoring echo even on Ctrl-C.
fn read_tty_secret(prompt: &str) -> io::Result<String> {
    let mut tty = OpenOptions::new().read(true).write(true).open("/dev/tty")?;
    tty.write_all(prompt.as_bytes())?;
    tty.flush()?;

    let fd = tty.as_raw_fd();
    let mut orig: libc::termios = unsafe { std::mem::zeroed() };
    let _guard = if unsafe { libc::tcgetattr(fd, &mut orig) } == 0 {
        unsafe {
            TTY_ORIG_TERMIOS = orig;
        }
        TTY_ECHO_FD.store(fd, Ordering::SeqCst);

        let mut sa: libc::sigaction = unsafe { std::mem::zeroed() };
        sa.sa_sigaction = restore_tty_on_signal as *const () as usize;
        sa.sa_flags = 0; // no SA_RESTART so read() returns EINTR immediately
        let mut old_int: libc::sigaction = unsafe { std::mem::zeroed() };
        let mut old_term: libc::sigaction = unsafe { std::mem::zeroed() };
        let got_int = unsafe { libc::sigaction(libc::SIGINT, &sa, &mut old_int) } == 0;
        let got_term = unsafe { libc::sigaction(libc::SIGTERM, &sa, &mut old_term) } == 0;

        let mut noecho = orig;
        noecho.c_lflag &= !libc::ECHO;
        let _ = unsafe { libc::tcsetattr(fd, libc::TCSANOW, &noecho) };

        Some(TtyEchoGuard {
            fd,
            orig,
            old_sigint: got_int.then_some(old_int),
            old_sigterm: got_term.then_some(old_term),
        })
    } else {
        None
    };

    let mut line = String::new();
    let mut reader = BufReader::new(&tty);
    let read_res = reader.read_line(&mut line);

    drop(_guard);
    let _ = tty.write_all(b"\n");
    let _ = tty.flush();

    read_res?;
    while line.ends_with('\n') || line.ends_with('\r') {
        line.pop();
    }
    Ok(line)
}

/// Obtain a FIDO2 PIN without ever falling back to another key's passphrase or stdin.
fn obtain_fido2_pin(prompt: &str) -> Result<String, String> {
    obtain_fido2_pin_with(
        |name| env::var(name).ok(),
        || read_tty_secret(&format!("{prompt}: ")).ok(),
    )
}

fn obtain_fido2_pin_with<E, T>(mut env_value: E, tty_value: T) -> Result<String, String>
where
    E: FnMut(&str) -> Option<String>,
    T: FnOnce() -> Option<String>,
{
    if let Some(pin) = env_value("ENTO_FIDO2_PIN") {
        if !pin.is_empty() {
            return Ok(pin);
        }
    }
    match tty_value() {
        Some(pin) if !pin.is_empty() => Ok(pin),
        Some(_) => Err("FIDO2 PIN must not be empty".into()),
        None => Err("no FIDO2 PIN: set ENTO_FIDO2_PIN or run from a terminal".into()),
    }
}

/// Obtain a passphrase for creating or unlocking an encrypted key file.
pub fn obtain_passphrase(
    prompt_label: &str,
    role_env: Option<&str>,
    passphrase_file: Option<&Path>,
    confirm: bool,
) -> Result<String, String> {
    if let Some(pf) = passphrase_file {
        let raw = fs::read_to_string(pf)
            .map_err(|e| format!("read passphrase file {}: {e}", pf.display()))?;
        let pass = raw
            .lines()
            .next()
            .unwrap_or("")
            .trim_end_matches('\r')
            .to_string();
        if pass.is_empty() {
            return Err(format!("passphrase file {} is empty", pf.display()));
        }
        return Ok(pass);
    }
    if let Ok(pf) = env::var("ENTO_PASSPHRASE_FILE") {
        if !pf.is_empty() {
            return obtain_passphrase(prompt_label, role_env, Some(Path::new(&pf)), confirm);
        }
    }
    if let Some(var) = role_env {
        if let Ok(val) = env::var(var) {
            if !val.is_empty() {
                return Ok(val);
            }
        }
    }
    if let Ok(val) = env::var("ENTO_PASSPHRASE") {
        if !val.is_empty() {
            return Ok(val);
        }
    }

    // Try interactive /dev/tty
    if let Ok(p1) = read_tty_secret(&format!("{prompt_label}: ")) {
        if p1.is_empty() {
            return Err("passphrase must not be empty".into());
        }
        if confirm {
            let p2 = read_tty_secret(&format!("Confirm {prompt_label}: "))
                .map_err(|e| format!("read passphrase confirmation: {e}"))?;
            if p1 != p2 {
                return Err("passphrases do not match".into());
            }
        }
        return Ok(p1);
    }

    // Fallback: piped stdin (one line)
    let is_tty = unsafe { libc::isatty(libc::STDIN_FILENO) } != 0;
    if !is_tty {
        let mut line = String::new();
        if io::stdin().read_line(&mut line).is_ok() {
            let pass = line.trim_end_matches(&['\r', '\n'][..]).to_string();
            if !pass.is_empty() {
                return Ok(pass);
            }
        }
    }

    Err(format!(
        "cannot read passphrase for {prompt_label} (no TTY; set ENTO_PASSPHRASE or pass --passphrase-file FILE)"
    ))
}

/// Load a key file and unlock it (passphrase, FIDO2 `hmac-secret`, or none).
pub fn unlock_key(
    path: &Path,
    passphrase_file: Option<&Path>,
    fido2_device: Option<&Path>,
) -> Result<(EncryptedKeyFile, SigningKey), String> {
    let kf = EncryptedKeyFile::load(path)?;
    match kf.backend.as_str() {
        BACKEND_PASSPHRASE => {
            let role_env = match kf.role.as_str() {
                "admin" => Some("ENTO_ADMIN_PASSPHRASE"),
                "recovery" => Some("ENTO_RECOVERY_PASSPHRASE"),
                _ => None,
            };
            let mut pass = obtain_passphrase(
                &format!("Passphrase for {} ({})", path.display(), kf.role),
                role_env,
                passphrase_file,
                false,
            )?;
            let sk = kf.decrypt(&pass);
            pass.zeroize();
            Ok((kf, sk?))
        }
        BACKEND_FIDO2_HMAC => {
            let meta = kf
                .fido2
                .as_ref()
                .ok_or("FIDO2 key file missing 'fido2' metadata")?;
            let salt_vec = hex::decode(&kf.salt_hex).map_err(|_| "bad salt_hex")?;
            let salt: [u8; 32] = salt_vec
                .try_into()
                .map_err(|_| "FIDO2 salt must be 32 bytes")?;
            let mut kek = unlock_hmac_secret(fido2_device, meta, &salt, |prompt| {
                obtain_fido2_pin(prompt)
            })?;
            let sk = kf.decrypt_with_kek(&mut kek)?;
            Ok((kf, sk))
        }
        BACKEND_NONE => {
            let mode = fs::metadata(path).map(|m| m.permissions().mode()).unwrap_or(0);
            if mode & 0o077 != 0 {
                eprintln!(
                    "warning: {} has no passphrase and other users can read it (mode {:03o}); use 'chmod 600'",
                    path.display(),
                    mode & 0o777
                );
            }
            let sk = kf.read_unencrypted()?;
            Ok((kf, sk))
        }
        other => Err(format!("unsupported key backend '{other}' in this build")),
    }
}

/// Load and unlock a key file into a `KeySigner`.
pub fn unlock_key_file(
    path: &Path,
    passphrase_file: Option<&Path>,
    fido2_device: Option<&Path>,
) -> Result<(EncryptedKeyFile, Box<dyn KeySigner>), String> {
    let (kf, sk) = unlock_key(path, passphrase_file, fido2_device)?;
    Ok((kf, Box::new(SoftwareSigner::new(sk))))
}

/// The new passphrase of a key that may already have one, which is why the variables and the file
/// of the present passphrase are not used for it.
pub fn obtain_changed_passphrase(file: Option<&Path>) -> Result<String, String> {
    if let Some(f) = file {
        return obtain_passphrase("New passphrase", None, Some(f), true);
    }
    if let Some(p) = env::var("ENTO_NEW_PASSPHRASE").ok().filter(|p| !p.is_empty()) {
        return Ok(p);
    }
    let read = |prompt: &str| {
        read_tty_secret(prompt).map_err(|_| {
            "cannot read the new passphrase (no terminal; set ENTO_NEW_PASSPHRASE or pass --new-passphrase-file FILE)"
                .to_string()
        })
    };
    let first = read("New passphrase: ")?;
    if first.is_empty() {
        return Err("passphrase must not be empty (--no-passphrase removes it from an admin key)".into());
    }
    if first != read("Confirm new passphrase: ")? {
        return Err("passphrases do not match".into());
    }
    Ok(first)
}

/// Sign an `EntryBody` using backend-agnostic signers, ordering signatures strictly ascending by `key_hash`.
pub fn sign_entry_signers(body: EntryBody, signers: &[&dyn KeySigner]) -> Result<Entry, String> {
    let mut entry = Entry {
        body,
        signatures: Vec::new(),
    };
    add_entry_signatures(&mut entry, signers)?;
    Ok(entry)
}

/// Add signatures from `signers` to an existing `Entry` (deduplicating by `key_hash` and keeping ascending order).
/// Returns the number of newly added signatures.
pub fn add_entry_signatures(entry: &mut Entry, signers: &[&dyn KeySigner]) -> Result<usize, String> {
    let body_bytes = entry.body.to_bytes();
    let mut sig_map: BTreeMap<Hash, Signature> = entry
        .signatures
        .iter()
        .map(|ks| (ks.key_hash, ks.sig.clone()))
        .collect();
    let before = sig_map.len();
    for s in signers {
        let kh = s.key_hash();
        if !sig_map.contains_key(&kh) {
            let sig = s.sign("body", &body_bytes)?;
            sig_map.insert(kh, sig);
        }
    }
    entry.signatures = sig_map
        .into_iter()
        .map(|(key_hash, sig)| KeySignature { key_hash, sig })
        .collect();
    Ok(entry.signatures.len() - before)
}

/// Collect all public keys explicitly carried inside `entry.body.changes` (used both for
/// offline signature verification and for identifying introduced keys).
pub fn entry_embedded_keys(entry: &Entry) -> BTreeMap<Hash, PublicKey> {
    let mut map = BTreeMap::new();
    for ch in &entry.body.changes {
        match ch {
            Change::Put {
                record: Record::Device(d),
                ..
            } => {
                map.insert(d.key.key_hash(), d.key.clone());
            }
            Change::Put {
                record: Record::Grant(g),
                ..
            } => {
                map.insert(g.key.key_hash(), g.key.clone());
            }
            Change::Put {
                record: Record::Root(r),
                ..
            }
            | Change::Recover { root: r, .. } => {
                for k in &r.admins {
                    map.insert(k.key_hash(), k.clone());
                }
                map.insert(r.recovery.key_hash(), r.recovery.clone());
            }
            _ => {}
        }
    }
    map
}

/// Compute the set of allowed signers for `entry` when `state` is known, and verify every existing
/// signature on `entry`. Refuses tampered signatures, non-ascending signatures, or unauthorized signers.
pub fn verify_proposal_before_sign(
    entry: &Entry,
    state: Option<&State>,
    new_signer_hashes: &[Hash],
) -> Result<(), String> {
    let body_bytes = entry.body.to_bytes();
    let embedded = entry_embedded_keys(entry);
    let is_recover = entry
        .body
        .changes
        .iter()
        .any(|c| matches!(c, Change::Recover { .. }));

    // Check strictly ascending order of existing signatures
    let mut prev: Option<Hash> = None;
    for ks in &entry.signatures {
        if let Some(p) = prev {
            if ks.key_hash <= p {
                return Err("proposal signatures are not strictly ascending or contain duplicates".into());
            }
        }
        prev = Some(ks.key_hash);
    }

    if let Some(st) = state {
        if st.network != entry.body.network {
            return Err(format!(
                "proposal is for network {}, but local ledger is {}",
                hex::encode(&entry.body.network[..8]),
                hex::encode(&st.network[..8])
            ));
        }
        let mut held: BTreeMap<Hash, PublicKey> = BTreeMap::new();
        for k in &st.root.admins {
            held.insert(k.key_hash(), k.clone());
        }
        held.insert(st.root.recovery.key_hash(), st.root.recovery.clone());
        for d in st.devices.values() {
            held.insert(d.key.key_hash(), d.key.clone());
        }
        for g in st.grants.values() {
            held.insert(g.key.key_hash(), g.key.clone());
        }

        let mut allowed: BTreeMap<Hash, PublicKey> = BTreeMap::new();
        for (kh, pk) in &embedded {
            if !held.contains_key(kh) {
                allowed.insert(*kh, pk.clone());
            }
        }
        if is_recover {
            allowed.insert(st.root.recovery.key_hash(), st.root.recovery.clone());
        } else {
            for k in &st.root.admins {
                allowed.insert(k.key_hash(), k.clone());
            }
        }

        for ks in &entry.signatures {
            let pk = allowed.get(&ks.key_hash).ok_or_else(|| {
                format!(
                    "proposal contains an unauthorized or unneeded signature from {}",
                    hex::encode(&ks.key_hash[..8])
                )
            })?;
            pk.verify("body", &body_bytes, &ks.sig).map_err(|_| {
                format!(
                    "proposal has a broken signature from {} (proposal may be tampered)",
                    hex::encode(&ks.key_hash[..8])
                )
            })?;
        }

        for kh in new_signer_hashes {
            if !allowed.contains_key(kh) {
                let role_hint = if is_recover {
                    "the current recovery key or an introduced key"
                } else {
                    "a current admin key or an introduced key"
                };
                return Err(format!(
                    "key {} is not {role_hint} for this proposal (adding it would spoil the proposal)",
                    hex::encode(&kh[..8])
                ));
            }
        }
    } else {
        // Offline without ledger state: still verify any existing signature whose key is embedded in the entry
        for ks in &entry.signatures {
            if let Some(pk) = embedded.get(&ks.key_hash) {
                pk.verify("body", &body_bytes, &ks.sig).map_err(|_| {
                    format!(
                        "proposal has a broken signature from {} (proposal may be tampered)",
                        hex::encode(&ks.key_hash[..8])
                    )
                })?;
            }
        }
    }
    Ok(())
}

/// Format a Unix timestamp in seconds as `YYYY-MM-DD HH:MM:SS UTC` (no external crate needed).
pub fn format_utc(ts: i64) -> String {
    let days = ts.div_euclid(86_400);
    let secs = ts.rem_euclid(86_400);
    let hour = secs / 3600;
    let min = (secs % 3600) / 60;
    let sec = secs % 60;
    // Howard Hinnant's civil_from_days algorithm (exact proleptic Gregorian)
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02} {hour:02}:{min:02}:{sec:02} UTC")
}

fn fmt_prefix(p: &Prefix) -> String {
    match p {
        Prefix::V4(p4) => format!("{}/{}", std::net::Ipv4Addr::from(p4.addr), p4.len),
        Prefix::V6(p6) => format!("{}/{}", std::net::Ipv6Addr::from(p6.addr), p6.len),
    }
}

fn fmt_selector(s: &Selector, state: Option<&State>) -> String {
    match s {
        Selector::Any => "any".into(),
        Selector::Internet => "internet".into(),
        Selector::Device(n) => match state.and_then(|s| s.devices.get(n)) {
            // A name of digits only would look like a number.
            Some(d) if d.name.as_str().parse::<u32>().is_err() => format!("device:{}", d.name.as_str()),
            _ => format!("device:{n}"),
        },
        Selector::Tag(t) => format!("tag:{}", t.as_str()),
        Selector::Prefix(p) => format!("prefix:{}", fmt_prefix(p)),
    }
}

fn fmt_ports(p: &Ports) -> String {
    match p {
        Ports::All => "all".into(),
        Ports::Icmp => "icmp".into(),
        Ports::Tcp { low, high } if low == high => format!("tcp:{low}"),
        Ports::Tcp { low, high } => format!("tcp:{low}-{high}"),
        Ports::Udp { low, high } if low == high => format!("udp:{low}"),
        Ports::Udp { low, high } => format!("udp:{low}-{high}"),
    }
}

/// With a `state`, devices have their names from there; without, the numbers that are signed.
pub fn fmt_rule(r: &crate::types::Rule, state: Option<&State>) -> String {
    let f: Vec<String> = r.from.iter().map(|s| fmt_selector(s, state)).collect();
    let t: Vec<String> = r.to.iter().map(|s| fmt_selector(s, state)).collect();
    let p: Vec<String> = r.ports.iter().map(fmt_ports).collect();
    format!("{} -> {} [{}]", f.join(","), t.join(","), p.join(","))
}

fn fmt_root_diff(old: Option<&Root>, new: &Root, out: &mut Vec<String>) {
    match old {
        Some(o) if o.threshold != new.threshold => {
            out.push(format!("    threshold: {} -> {}", o.threshold, new.threshold));
        }
        _ => out.push(format!("    threshold: {}", new.threshold)),
    }
    let old_admins: BTreeSet<String> = old
        .map(|o| o.admins.iter().map(|k| hex::encode(&k.key_hash()[..8])).collect())
        .unwrap_or_default();
    let new_admins: BTreeSet<String> = new
        .admins
        .iter()
        .map(|k| hex::encode(&k.key_hash()[..8]))
        .collect();
    out.push(format!("    admins ({}):", new.admins.len()));
    for a in &new_admins {
        let mark = if old.is_some() && !old_admins.contains(a) {
            "+ "
        } else {
            "  "
        };
        out.push(format!("      {mark}{a}"));
    }
    for a in &old_admins {
        if !new_admins.contains(a) {
            out.push(format!("      - {a} (removed)"));
        }
    }

    let old_nodes: BTreeMap<u32, String> = old
        .map(|o| {
            o.nodes
                .iter()
                .map(|n| (n.device, n.address.format_uri()))
                .collect()
        })
        .unwrap_or_default();
    let new_nodes: BTreeMap<u32, String> = new
        .nodes
        .iter()
        .map(|n| (n.device, n.address.format_uri()))
        .collect();
    out.push(format!("    nodes ({}):", new.nodes.len()));
    for (id, addr) in &new_nodes {
        match old_nodes.get(id) {
            Some(prev) if prev == addr => out.push(format!("        #{id} {addr}")),
            Some(prev) => out.push(format!("      ~ #{id} {prev} -> {addr}")),
            None if old.is_some() => out.push(format!("      + #{id} {addr}")),
            None => out.push(format!("        #{id} {addr}")),
        }
    }
    for (id, addr) in &old_nodes {
        if !new_nodes.contains_key(id) {
            out.push(format!("      - #{id} {addr} (removed)"));
        }
    }

    let new_rec = hex::encode(&new.recovery.key_hash()[..8]);
    match old {
        Some(o) if o.recovery.key_hash() != new.recovery.key_hash() => {
            out.push(format!(
                "    recovery: {} -> {new_rec}",
                hex::encode(&o.recovery.key_hash()[..8])
            ));
        }
        _ => out.push(format!("    recovery: {new_rec}")),
    }
    let relays: Vec<String> = new.relays.iter().map(|r| r.format_uri()).collect();
    if !relays.is_empty() || old.is_some_and(|o| !o.relays.is_empty()) {
        out.push(format!("    relays: [{}]", relays.join(", ")));
    }
}

fn fmt_policy_diff(old: Option<&Policy>, new: &Policy, out: &mut Vec<String>) {
    let old_set: Vec<String> = old
        .map(|p| p.rules.iter().map(|r| fmt_rule(r, None)).collect())
        .unwrap_or_default();
    let new_set: Vec<String> = new.rules.iter().map(|r| fmt_rule(r, None)).collect();
    if new_set.is_empty() {
        out.push("    rules: (empty — default deny)".into());
    }
    for r in &new_set {
        let mark = if old.is_some() && !old_set.contains(r) {
            "+ "
        } else {
            "  "
        };
        out.push(format!("    {mark}{r}"));
    }
    if old.is_some() {
        for r in &old_set {
            if !new_set.contains(r) {
                out.push(format!("    - {r} (removed)"));
            }
        }
    }
}

/// Produce a detailed, authoritative summary (and before/after diff when `state` is available)
/// strictly from the signed `EntryBody`.
pub fn summarize_entry_detailed(entry: &Entry, state: Option<&State>) -> String {
    let mut lines = Vec::new();
    let sig_list: Vec<String> = entry
        .signatures
        .iter()
        .map(|s| hex::encode(&s.key_hash[..8]))
        .collect();
    lines.push(format!(
        "Signed entry: network={}\n  created:    {}\n  expires:    {}\n  signatures: {} [{}]",
        hex::encode(&entry.body.network[..8]),
        format_utc(entry.body.time),
        format_utc(entry.body.expires),
        entry.signatures.len(),
        sig_list.join(", "),
    ));
    let st = state.filter(|s| s.network == entry.body.network);
    for (idx, ch) in entry.body.changes.iter().enumerate() {
        match ch {
            Change::Put { id, record, .. } => match (id, record) {
                (RecordId::Root, Record::Root(r)) => {
                    lines.push(format!("  [{idx}] Update Root:"));
                    fmt_root_diff(st.map(|s| &s.root), r, &mut lines);
                }
                (RecordId::Policy, Record::Policy(p)) => {
                    lines.push(format!("  [{idx}] Update Policy ({} rule(s)):", p.rules.len()));
                    fmt_policy_diff(st.map(|s| &s.policy), p, &mut lines);
                }
                (RecordId::Device(n), Record::Device(d)) => {
                    let new_tags: Vec<&str> = d.tags.iter().map(|t| t.as_str()).collect();
                    let new_routes: Vec<String> = d.routes.iter().map(fmt_prefix).collect();
                    if let Some(old_d) = st.and_then(|s| s.devices.get(n)) {
                        let old_tags: Vec<&str> = old_d.tags.iter().map(|t| t.as_str()).collect();
                        let old_routes: Vec<String> = old_d.routes.iter().map(fmt_prefix).collect();
                        lines.push(format!("  [{idx}] Update Device #{n}:"));
                        if old_d.name != d.name {
                            lines.push(format!(
                                "    name:   {} -> {}",
                                old_d.name.as_str(),
                                d.name.as_str()
                            ));
                        } else {
                            lines.push(format!("    name:   {}", d.name.as_str()));
                        }
                        if old_tags != new_tags {
                            lines.push(format!(
                                "    tags:   [{}] -> [{}]",
                                old_tags.join(", "),
                                new_tags.join(", ")
                            ));
                        } else {
                            lines.push(format!("    tags:   [{}]", new_tags.join(", ")));
                        }
                        if old_routes != new_routes {
                            lines.push(format!(
                                "    routes: [{}] -> [{}]",
                                old_routes.join(", "),
                                new_routes.join(", ")
                            ));
                        } else {
                            lines.push(format!("    routes: [{}]", new_routes.join(", ")));
                        }
                    } else {
                        lines.push(format!("  [{idx}] Add Device #{n} ({}):", d.name.as_str()));
                        lines.push(format!("    key:    {}", hex::encode(&d.key.key_hash()[..8])));
                        lines.push(format!("    wg:     {}", hex::encode(&d.wireguard[..8])));
                        lines.push(format!("    tags:   [{}]", new_tags.join(", ")));
                        lines.push(format!("    routes: [{}]", new_routes.join(", ")));
                    }
                }
                (RecordId::Grant(gid), Record::Grant(g)) => {
                    let tags: Vec<&str> = g.tags.iter().map(|t| t.as_str()).collect();
                    lines.push(format!(
                        "  [{idx}] Add Invite Grant {}: tags=[{}] expires={}",
                        hex::encode(&gid[..8]),
                        tags.join(", "),
                        format_utc(g.expires),
                    ));
                }
                _ => lines.push(format!("  [{idx}] Put({id:?})")),
            },
            Change::Delete { id, .. } => match id {
                RecordId::Device(n) => {
                    if let Some(old_d) = st.and_then(|s| s.devices.get(n)) {
                        let old_routes: Vec<String> = old_d.routes.iter().map(fmt_prefix).collect();
                        lines.push(format!(
                            "  [{idx}] Revoke Device #{n} ({}, routes=[{}])",
                            old_d.name.as_str(),
                            old_routes.join(", ")
                        ));
                    } else {
                        lines.push(format!("  [{idx}] Revoke Device #{n}"));
                    }
                }
                RecordId::Grant(gid) => {
                    lines.push(format!("  [{idx}] Delete Grant {}", hex::encode(&gid[..8])));
                }
                _ => lines.push(format!("  [{idx}] Delete({id:?})")),
            },
            Change::Recover { after, root } => {
                lines.push(format!(
                    "  [{idx}] RECOVER (after {}):",
                    hex::encode(&after[..8])
                ));
                fmt_root_diff(st.map(|s| &s.root), root, &mut lines);
            }
        }
    }
    lines.join("\n")
}

/// Portable proposal file for collecting multi-admin or recovery signatures across machines.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProposalFile {
    pub version: u32,
    pub kind: String, // "entry" | "invite" | "recover"
    pub description: String,
    pub entry_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invite_url: Option<String>,
}

impl ProposalFile {
    pub fn new(kind: &str, description: String, entry: &Entry, invite_url: Option<String>) -> Self {
        Self {
            version: 1,
            kind: kind.to_string(),
            description,
            entry_hex: hex::encode(entry.to_bytes()),
            invite_url,
        }
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("read proposal {}: {e}", path.display()))?;
        let p: Self = serde_json::from_str(&raw)
            .map_err(|e| format!("parse proposal {}: {e}", path.display()))?;
        if p.version != 1 {
            return Err(format!("unsupported proposal version {}", p.version));
        }
        Ok(p)
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        atomic_write(path, &bytes).map_err(|e| format!("write proposal {}: {e}", path.display()))
    }

    pub fn decode_entry(&self) -> Result<Entry, String> {
        let raw = hex::decode(&self.entry_hex).map_err(|e| format!("bad entry_hex: {e}"))?;
        Entry::from_bytes(&raw).map_err(|e| format!("bad entry encoding: {e}"))
    }

    pub fn set_entry(&mut self, entry: &Entry) {
        self.entry_hex = hex::encode(entry.to_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encrypted_key_file_argon2id_and_bounds() {
        let sk = SigningKey::from_seed(b"key-enc-test");
        let kf = EncryptedKeyFile::encrypt_argon2id(KeyRole::Admin, &sk, "s3cr3t!", 8_192, 1, 1)
            .unwrap();
        assert_eq!(kf.kdf, "argon2id");
        assert_eq!(kf.role, "admin");
        assert_eq!(kf.public_key().unwrap(), *sk.public_key());
        assert_eq!(kf.key_hash().unwrap(), sk.public_key().key_hash());

        let dec = kf.decrypt("s3cr3t!").unwrap();
        assert_eq!(dec.public_key(), sk.public_key());
        assert_eq!(dec.mldsa_seed(), sk.mldsa_seed());
        assert_eq!(dec.ed25519_seed(), sk.ed25519_seed());

        assert!(kf.decrypt("wrong-pass").is_err());

        // Tampering with role (AAD) must fail decryption
        let mut tampered = kf.clone();
        tampered.role = "recovery".into();
        assert!(tampered.decrypt("s3cr3t!").is_err());

        // Out-of-bounds KDF parameters must be refused before allocating
        let mut huge_mem = kf.clone();
        huge_mem.m_cost = Some(10_000_000);
        assert!(huge_mem.decrypt("s3cr3t!").is_err());
        let mut huge_time = kf.clone();
        huge_time.t_cost = Some(100);
        assert!(huge_time.decrypt("s3cr3t!").is_err());

        // Unknown KDF must return a clear error
        let mut unknown_kdf = kf.clone();
        unknown_kdf.kdf = "unknown-kdf".into();
        let err = unknown_kdf.decrypt("s3cr3t!").err().expect("unknown KDF must fail");
        assert!(err.contains("unsupported KDF 'unknown-kdf'"), "got: {err}");

        // Unknown JSON field in key file must be rejected
        let mut val = serde_json::to_value(&kf).unwrap();
        val.as_object_mut()
            .unwrap()
            .insert("unexpected_field".into(), serde_json::json!(123));
        let err = serde_json::from_value::<EncryptedKeyFile>(val)
            .unwrap_err()
            .to_string();
        assert!(err.contains("unknown field `unexpected_field`"), "got: {err}");

        // Empty passphrase refused
        assert!(EncryptedKeyFile::encrypt_argon2id(KeyRole::Admin, &sk, "", 8_192, 1, 1).is_err());

        // UTC formatter sanity check (2026-12-27 00:00:00 UTC = 1798329600)
        assert_eq!(format_utc(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(format_utc(1_798_329_600), "2026-12-27 00:00:00 UTC");
    }

    #[test]
    fn test_encrypted_key_file_fido2_kek_and_aad() {
        let sk = SigningKey::from_seed(b"fido2-key-enc-test");
        let meta = crate::fido2::Fido2KeyMeta {
            rp_id: crate::fido2::DEFAULT_RP_ID.to_string(),
            credential_id_hex: "deadbeef".to_string(),
            aaguid_hex: "00112233445566778899aabbccddeeff".to_string(),
            device_name: "Nitrokey 3".to_string(),
            uv: true,
        };
        let salt = [0x5Au8; 32];
        let kek_orig = [0xA5u8; 32];
        let kf = EncryptedKeyFile::encrypt_with_fido2_kek(KeyRole::Admin, &sk, meta, salt, kek_orig).unwrap();
        assert_eq!(kf.backend, BACKEND_FIDO2_HMAC);
        assert_eq!(kf.kdf, BACKEND_FIDO2_HMAC);
        assert!(kf.fido2.is_some());

        let mut kek = kek_orig;
        let dec = kf.decrypt_with_kek(&mut kek).unwrap();
        assert_eq!(kek, [0u8; 32]); // zeroized
        assert_eq!(dec.mldsa_seed(), sk.mldsa_seed());
        assert_eq!(dec.ed25519_seed(), sk.ed25519_seed());

        let mut wrong_kek = [0x55u8; 32];
        assert!(kf.decrypt_with_kek(&mut wrong_kek).is_err());

        let mut tampered_role = kf.clone();
        tampered_role.role = "recovery".into();
        let mut kek2 = kek_orig;
        assert!(tampered_role.decrypt_with_kek(&mut kek2).is_err());
    }

    #[test]
    fn test_ento_passphrase_alone_is_not_a_fido2_pin() {
        let mut requested = Vec::new();
        let result = obtain_fido2_pin_with(
            |name| {
                requested.push(name.to_string());
                if name == "ENTO_PASSPHRASE" {
                    Some("wrong-passphrase".to_string())
                } else {
                    None
                }
            },
            || None,
        );
        assert_eq!(
            result.unwrap_err(),
            "no FIDO2 PIN: set ENTO_FIDO2_PIN or run from a terminal"
        );
        assert_eq!(requested, vec!["ENTO_FIDO2_PIN".to_string()]);
    }
}
