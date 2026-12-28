use std::net::Ipv6Addr;

use curve25519_dalek::{
    constants::ED25519_BASEPOINT_TABLE,
    edwards::CompressedEdwardsY,
    montgomery::MontgomeryPoint,
    scalar::Scalar,
};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit as HmacKeyInit, Mac};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, Seed as MlDsaSeed, VerifyingKey};
use ml_kem::{
    Ciphertext, DecapsulationKey768, EncapsulationKey768, MlKem768,
    kem::{Decapsulate, Encapsulate, Kem, KeyExport},
};
use sha2::{Digest, Sha384, Sha512};
use thiserror::Error;
use x25519_dalek::{PublicKey as X25519Pub, StaticSecret as X25519Secret};
use zeroize::Zeroize;

pub const MLDSA_PK_LEN: usize = 1952;
pub const ED25519_PK_LEN: usize = 32;
pub const MLDSA_SIG_LEN: usize = 3309;
pub const ED25519_SIG_LEN: usize = 64;
pub const HASH_LEN: usize = 48;
pub const WG_KEY_LEN: usize = 32;
pub const KEM_PK_LEN: usize = 1184;
pub const KEM_CT_LEN: usize = 1088;

pub const MLDSA_CONTEXT: &[u8] = b"ento";

pub type Hash = [u8; HASH_LEN];

type HmacSha384 = Hmac<Sha384>;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CryptoError {
    #[error("invalid Ed25519 public key")]
    InvalidEd25519Key,
    #[error("invalid Ed25519 signature")]
    InvalidEd25519Sig,
    #[error("invalid ML-DSA-65 signature")]
    InvalidMlDsaSig,
    #[error("invalid X25519 public key")]
    InvalidX25519Key,
    #[error("invalid ML-KEM-768 encapsulation key")]
    InvalidKemKey,
    #[error("invalid ML-KEM-768 ciphertext")]
    InvalidKemCiphertext,
    #[error("ML-DSA signing failed")]
    MlDsaSignFailed,
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub struct PublicKey {
    pub mldsa: [u8; MLDSA_PK_LEN],
    pub ed25519: [u8; ED25519_PK_LEN],
}

impl std::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "PublicKey(ed={}, mldsa={}..)",
            hex::encode(&self.ed25519[..4]),
            hex::encode(&self.mldsa[..4])
        )
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Signature {
    pub mldsa: [u8; MLDSA_SIG_LEN],
    pub ed25519: [u8; ED25519_SIG_LEN],
}

impl std::fmt::Debug for Signature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Signature(ed={}, mldsa={}..)",
            hex::encode(&self.ed25519[..4]),
            hex::encode(&self.mldsa[..4])
        )
    }
}

/// Hybrid ML-DSA-65 + Ed25519 signing key.
#[derive(Clone)]
pub struct SigningKey {
    mldsa_seed: [u8; 32],
    ed25519_seed: [u8; 32],
    public: PublicKey,
}

impl Drop for SigningKey {
    fn drop(&mut self) {
        self.mldsa_seed.zeroize();
        self.ed25519_seed.zeroize();
    }
}

impl SigningKey {
    /// Derive a hybrid signing key from a seed `z` per section 1.2.
    pub fn from_seed(z: &[u8]) -> Self {
        let mldsa_seed = hkdf_sha384_32(b"", z, b"ento mldsa");
        let ed25519_seed = hkdf_sha384_32(b"", z, b"ento ed25519");
        Self::from_raw_seeds(mldsa_seed, ed25519_seed)
    }

    pub fn from_raw_seeds(mldsa_seed: [u8; 32], ed25519_seed: [u8; 32]) -> Self {
        let ml_seed = MlDsaSeed::from(mldsa_seed);
        let ml_sk = ml_dsa::SigningKey::<MlDsa65>::from_seed(&ml_seed);
        let ml_vk_bytes: [u8; MLDSA_PK_LEN] = ml_sk.expanded_key().verifying_key().encode().into();

        let ed_pk_bytes = ed25519_public_from_seed(&ed25519_seed);
        Self {
            mldsa_seed,
            ed25519_seed,
            public: PublicKey {
                mldsa: ml_vk_bytes,
                ed25519: ed_pk_bytes,
            },
        }
    }

    pub fn generate() -> Self {
        let mut z = [0u8; 32];
        rand::fill(&mut z);
        let sk = Self::from_seed(&z);
        z.zeroize();
        sk
    }

    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }

    pub fn mldsa_seed(&self) -> &[u8; 32] {
        &self.mldsa_seed
    }

    pub fn ed25519_seed(&self) -> &[u8; 32] {
        &self.ed25519_seed
    }

    /// Sign with purpose `P` over encoded value `encoded_value`, using deterministic ML-DSA-65.
    pub fn sign_deterministic(&self, purpose: &str, encoded_value: &[u8]) -> Result<Signature, CryptoError> {
        let msg = sign_message(purpose, encoded_value);
        let ml_seed = MlDsaSeed::from(self.mldsa_seed);
        let ml_sk = ml_dsa::SigningKey::<MlDsa65>::from_seed(&ml_seed);
        let ml_sig = ml_sk
            .expanded_key()
            .sign_deterministic(&msg, MLDSA_CONTEXT)
            .map_err(|_| CryptoError::MlDsaSignFailed)?;
        let ml_sig_bytes: [u8; MLDSA_SIG_LEN] = ml_sig.encode().into();
        let ed_sig_bytes = ed25519_sign(&self.ed25519_seed, &msg);
        Ok(Signature {
            mldsa: ml_sig_bytes,
            ed25519: ed_sig_bytes,
        })
    }

    /// Sign with purpose `P` over encoded value `encoded_value`, using randomized ML-DSA-65.
    pub fn sign(&self, purpose: &str, encoded_value: &[u8]) -> Result<Signature, CryptoError> {
        let msg = sign_message(purpose, encoded_value);
        let ml_seed = MlDsaSeed::from(self.mldsa_seed);
        let ml_sk = ml_dsa::SigningKey::<MlDsa65>::from_seed(&ml_seed);
        let mut rng = rand::rng();
        let ml_sig = ml_sk
            .expanded_key()
            .sign_randomized(&msg, MLDSA_CONTEXT, &mut rng)
            .map_err(|_| CryptoError::MlDsaSignFailed)?;
        let ml_sig_bytes: [u8; MLDSA_SIG_LEN] = ml_sig.encode().into();
        let ed_sig_bytes = ed25519_sign(&self.ed25519_seed, &msg);
        Ok(Signature {
            mldsa: ml_sig_bytes,
            ed25519: ed_sig_bytes,
        })
    }
}

impl PublicKey {
    /// Validate Ed25519 public key per section 1: canonical encoding and not small-order.
    pub fn validate(&self) -> Result<(), CryptoError> {
        validate_ed25519_pk(&self.ed25519)?;
        Ok(())
    }

    /// Verify a dual signature with purpose `P` over `encoded_value` per sections 1 and 1.2.
    pub fn verify(&self, purpose: &str, encoded_value: &[u8], sig: &Signature) -> Result<(), CryptoError> {
        let msg = sign_message(purpose, encoded_value);
        verify_ed25519_strict(&self.ed25519, &msg, &sig.ed25519)?;
        verify_mldsa65(&self.mldsa, &msg, &sig.mldsa)?;
        Ok(())
    }

    /// Key hash: `H("key", encode(self))`.
    pub fn key_hash(&self) -> Hash {
        let mut buf = Vec::with_capacity(MLDSA_PK_LEN + ED25519_PK_LEN);
        buf.extend_from_slice(&self.mldsa);
        buf.extend_from_slice(&self.ed25519);
        hash_labeled("key", &buf)
    }
}

/// `H(label, x) = SHA-384("ento " || label || 0x00 || encode(x))`
pub fn hash_labeled(label: &str, encoded: &[u8]) -> Hash {
    let mut h = Sha384::new();
    h.update(b"ento ");
    h.update(label.as_bytes());
    h.update([0u8]);
    h.update(encoded);
    h.finalize().into()
}

/// `"ento sign " || P || 0x00 || H(P, x)`
pub fn sign_message(purpose: &str, encoded: &[u8]) -> Vec<u8> {
    let digest = hash_labeled(purpose, encoded);
    let mut msg = Vec::with_capacity(10 + purpose.len() + 1 + HASH_LEN);
    msg.extend_from_slice(b"ento sign ");
    msg.extend_from_slice(purpose.as_bytes());
    msg.push(0u8);
    msg.extend_from_slice(&digest);
    msg
}

pub fn hkdf_sha384<const N: usize>(salt: &[u8], ikm: &[u8], info: &[u8]) -> [u8; N] {
    let hk = Hkdf::<Sha384>::new(Some(salt), ikm);
    let mut out = [0u8; N];
    hk.expand(info, &mut out)
        .expect("HKDF-SHA-384 output length within bounds");
    out
}

pub fn hkdf_sha384_32(salt: &[u8], ikm: &[u8], info: &[u8]) -> [u8; 32] {
    hkdf_sha384::<32>(salt, ikm, info)
}

pub fn hmac_sha384(key: &[u8], data: &[u8]) -> [u8; 48] {
    let mut mac = <HmacSha384 as HmacKeyInit>::new_from_slice(key)
        .expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// Constant-time 16-byte equality.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Validate Ed25519 public key: canonical encoding (y < p and exact roundtrip) and non-small-order.
pub fn validate_ed25519_pk(pk: &[u8; 32]) -> Result<curve25519_dalek::edwards::EdwardsPoint, CryptoError> {
    // Reject non-canonical y >= 2^255 - 19 (note top bit of byte 31 is sign bit).
    let mut y = *pk;
    y[31] &= 0x7f;
    if !is_below_field_prime(&y) {
        return Err(CryptoError::InvalidEd25519Key);
    }
    let compressed = CompressedEdwardsY(*pk);
    let point = compressed
        .decompress()
        .ok_or(CryptoError::InvalidEd25519Key)?;
    if compressed.to_bytes() != point.compress().to_bytes() {
        return Err(CryptoError::InvalidEd25519Key);
    }
    if point.is_small_order() {
        return Err(CryptoError::InvalidEd25519Key);
    }
    Ok(point)
}

/// Strict cofactorless Ed25519 verification per section 1:
/// - Refuse `S` not below the group order `L`.
/// - Refuse public key that is not canonical or has small order.
/// - Recompute `R = [S]B - [k]A` without cofactor and compare its compressed bytes with `sig[..32]`.
pub fn verify_ed25519_strict(
    pk: &[u8; 32],
    msg: &[u8],
    sig: &[u8; 64],
) -> Result<(), CryptoError> {
    let a_point = validate_ed25519_pk(pk)?;
    let r_bytes: [u8; 32] = sig[..32].try_into().unwrap();
    let s_bytes: [u8; 32] = sig[32..].try_into().unwrap();

    // Refuse S >= L via canonical scalar check.
    let s_opt = Scalar::from_canonical_bytes(s_bytes);
    if bool::from(s_opt.is_none()) {
        return Err(CryptoError::InvalidEd25519Sig);
    }
    let s = s_opt.unwrap();

    // k = SHA-512(R || A || M) mod L
    let mut h = Sha512::new();
    h.update(r_bytes);
    h.update(pk);
    h.update(msg);
    let digest: [u8; 64] = h.finalize().into();
    let k = Scalar::from_bytes_mod_order_wide(&digest);

    // Recompute R' = [S]B - [k]A without cofactor.
    let r_check = (&s * ED25519_BASEPOINT_TABLE) - (k * a_point);
    if !ct_eq(&r_check.compress().to_bytes(), &r_bytes) {
        return Err(CryptoError::InvalidEd25519Sig);
    }
    Ok(())
}

/// RFC 8032 Ed25519 public key derivation from 32-byte seed.
pub fn ed25519_public_from_seed(seed: &[u8; 32]) -> [u8; 32] {
    let digest: [u8; 64] = Sha512::digest(seed).into();
    let mut a_bytes = [0u8; 32];
    a_bytes.copy_from_slice(&digest[..32]);
    let a = Scalar::from_bytes_mod_order(clamp_ed25519(a_bytes));
    let point = &a * ED25519_BASEPOINT_TABLE;
    point.compress().to_bytes()
}

/// RFC 8032 deterministic Ed25519 signing (derives public key internally so mismatched pk is impossible).
pub(crate) fn ed25519_sign(seed: &[u8; 32], msg: &[u8]) -> [u8; 64] {
    let digest: [u8; 64] = Sha512::digest(seed).into();
    let mut a_bytes = [0u8; 32];
    a_bytes.copy_from_slice(&digest[..32]);
    let a = Scalar::from_bytes_mod_order(clamp_ed25519(a_bytes));
    let pk = (&a * ED25519_BASEPOINT_TABLE).compress().to_bytes();
    let prefix = &digest[32..64];

    // r = SHA-512(prefix || msg) mod L
    let mut rh = Sha512::new();
    rh.update(prefix);
    rh.update(msg);
    let r_digest: [u8; 64] = rh.finalize().into();
    let r = Scalar::from_bytes_mod_order_wide(&r_digest);
    let big_r = (&r * ED25519_BASEPOINT_TABLE).compress().to_bytes();

    // k = SHA-512(R || A || msg) mod L
    let mut kh = Sha512::new();
    kh.update(big_r);
    kh.update(pk);
    kh.update(msg);
    let k_digest: [u8; 64] = kh.finalize().into();
    let k = Scalar::from_bytes_mod_order_wide(&k_digest);

    let s = r + k * a;
    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&big_r);
    sig[32..].copy_from_slice(&s.to_bytes());
    sig
}

fn clamp_ed25519(mut b: [u8; 32]) -> [u8; 32] {
    b[0] &= 248;
    b[31] &= 63;
    b[31] |= 64;
    b
}

pub fn verify_mldsa65(
    pk: &[u8; MLDSA_PK_LEN],
    msg: &[u8],
    sig: &[u8; MLDSA_SIG_LEN],
) -> Result<(), CryptoError> {
    let enc_vk = EncodedVerifyingKey::<MlDsa65>::from(*pk);
    let vk = VerifyingKey::<MlDsa65>::decode(&enc_vk);
    let enc_sig = EncodedSignature::<MlDsa65>::from(*sig);
    let decoded_sig = ml_dsa::Signature::<MlDsa65>::decode(&enc_sig)
        .ok_or(CryptoError::InvalidMlDsaSig)?;
    if vk.verify_with_context(msg, MLDSA_CONTEXT, &decoded_sig) {
        Ok(())
    } else {
        Err(CryptoError::InvalidMlDsaSig)
    }
}

/// Returns true iff little-endian 256-bit integer `v < 2^255 - 19`.
pub fn is_below_field_prime(v: &[u8; 32]) -> bool {
    // p = 2^255 - 19:
    // byte 31 = 0x7f, bytes 1..=30 = 0xff, byte 0 = 0xed.
    const P_LE: [u8; 32] = [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
    ];
    for i in (0..32).rev() {
        if v[i] < P_LE[i] {
            return true;
        }
        if v[i] > P_LE[i] {
            return false;
        }
    }
    false // equal to p
}

/// Strict X25519 public key validation per section 1:
/// - Little-endian value must be strictly below `2^255 - 19`.
/// - Must not be a small-order point on Curve25519 or its quadratic twist.
pub fn validate_x25519_pk(pk: &[u8; 32]) -> Result<(), CryptoError> {
    if !is_below_field_prime(pk) {
        return Err(CryptoError::InvalidX25519Key);
    }
    // Every small-order point on Curve25519 (order dividing 8) or its twist (order dividing 4)
    // maps to the point at infinity (u = 0) when multiplied by 8.
    let prod = MontgomeryPoint(*pk) * Scalar::from(8u8);
    if prod.to_bytes() == [0u8; 32] {
        return Err(CryptoError::InvalidX25519Key);
    }
    Ok(())
}

/// Generate a fresh X25519 keypair (private bytes, canonical public bytes).
pub fn generate_x25519() -> ([u8; 32], [u8; 32]) {
    let mut priv_bytes = [0u8; 32];
    rand::fill(&mut priv_bytes);
    let secret = X25519Secret::from(priv_bytes);
    let pub_bytes = X25519Pub::from(&secret).to_bytes();
    (priv_bytes, pub_bytes)
}

/// Compute X25519 public key from 32-byte private key (RFC 7748 clamped).
pub fn x25519_public(priv_bytes: &[u8; 32]) -> [u8; 32] {
    let secret = X25519Secret::from(*priv_bytes);
    X25519Pub::from(&secret).to_bytes()
}

/// Compute X25519 Diffie-Hellman shared secret after validating the peer public key per section 1.
pub fn x25519_dh(priv_bytes: &[u8; 32], peer_pub: &[u8; 32]) -> Result<[u8; 32], CryptoError> {
    validate_x25519_pk(peer_pub)?;
    let secret = X25519Secret::from(*priv_bytes);
    let shared = secret.diffie_hellman(&X25519Pub::from(*peer_pub));
    if !shared.was_contributory() {
        return Err(CryptoError::InvalidX25519Key);
    }
    Ok(*shared.as_bytes())
}

/// Derive join WireGuard private + public key from 16-byte invite seed (section 3).
pub fn derive_join_wg(seed: &[u8; 16]) -> ([u8; 32], [u8; 32]) {
    let priv_bytes = hkdf_sha384_32(b"", seed, b"ento join wireguard");
    let pub_bytes = x25519_public(&priv_bytes);
    (priv_bytes, pub_bytes)
}

/// Derive Grant.pin from 16-byte invite seed and `root_block` hash (section 3).
pub fn derive_join_pin(seed: &[u8; 16], root_block: &Hash) -> [u8; 32] {
    let key = hkdf_sha384_32(b"", seed, b"ento join pin");
    let full = hmac_sha384(&key, root_block);
    full[..32].try_into().unwrap()
}

/// Derive a device's ULA IPv6 address (section 2):
/// `fd` || SHA-384("ento ula" || network)[0..5] || 0x0000 || (number as u64 big-endian)
pub fn ula_ipv6(network: &Hash, device_number: u32) -> Ipv6Addr {
    let mut h = Sha384::new();
    h.update(b"ento ula");
    h.update(network);
    let digest = h.finalize();
    let mut b = [0u8; 16];
    b[0] = 0xfd;
    b[1..6].copy_from_slice(&digest[..5]);
    b[6] = 0;
    b[7] = 0;
    b[8..16].copy_from_slice(&(device_number as u64).to_be_bytes());
    Ipv6Addr::from(b)
}

/// Derive PSK from ML-KEM-768 shared secret (section 1.2).
pub fn derive_psk(network: &Hash, ss: &[u8; 32], offer_hash: &Hash, reply_hash: &Hash) -> [u8; 32] {
    let mut info = Vec::with_capacity(9 + HASH_LEN + HASH_LEN);
    info.extend_from_slice(b"ento psk");
    info.push(0u8);
    info.extend_from_slice(offer_hash);
    info.extend_from_slice(reply_hash);
    hkdf_sha384_32(network, ss, &info)
}

/// ML-KEM-768 keypair generation.
pub fn kem_generate() -> (DecapsulationKey768, [u8; KEM_PK_LEN]) {
    let (dk, ek) = MlKem768::generate_keypair();
    let ek_bytes: [u8; KEM_PK_LEN] = ek.to_bytes().into();
    (dk, ek_bytes)
}

/// ML-KEM-768 encapsulate to peer's encoded encapsulation key (with FIPS 203 validation).
pub fn kem_encapsulate(ek_bytes: &[u8; KEM_PK_LEN]) -> Result<([u8; KEM_CT_LEN], [u8; 32]), CryptoError> {
    let ek_arr = (*ek_bytes).into();
    let ek = EncapsulationKey768::new(&ek_arr).map_err(|_| CryptoError::InvalidKemKey)?;
    let (ct, ss) = ek.encapsulate();
    let ct_bytes: [u8; KEM_CT_LEN] = ct.into();
    let ss_bytes: [u8; 32] = ss.into();
    Ok((ct_bytes, ss_bytes))
}

/// ML-KEM-768 decapsulate ciphertext.
pub fn kem_decapsulate(dk: &DecapsulationKey768, ct_bytes: &[u8; KEM_CT_LEN]) -> [u8; 32] {
    let ct: Ciphertext<MlKem768> = (*ct_bytes).into();
    let ss = dk.decapsulate(&ct);
    ss.into()
}

/// Derive hole-punch (tag, key) from `network`, `token_low`, `token_high` (section 4.1).
pub fn derive_punch_key(network: &Hash, token_low: &[u8; 16], token_high: &[u8; 16]) -> ([u8; 8], [u8; 32]) {
    let mut ikm = [0u8; 32];
    ikm[..16].copy_from_slice(token_low);
    ikm[16..].copy_from_slice(token_high);
    let out = hkdf_sha384::<40>(network, &ikm, b"ento punch");
    let tag: [u8; 8] = out[..8].try_into().unwrap();
    let key: [u8; 32] = out[8..40].try_into().unwrap();
    (tag, key)
}

/// Compute 16-byte Probe/Pong MAC (section 4.1): `HMAC-SHA-384(key, dir || all_preceding_bytes)[:16]`.
pub fn probe_mac(key: &[u8; 32], dir: u8, preceding: &[u8]) -> [u8; 16] {
    let mut mac = <HmacSha384 as HmacKeyInit>::new_from_slice(key).unwrap();
    mac.update(&[dir]);
    mac.update(preceding);
    let out: [u8; 48] = mac.finalize().into_bytes().into();
    out[..16].try_into().unwrap()
}

/// Compute 32-byte blind relay Attach MAC (section 4.1).
pub fn relay_attach_mac(
    shared_secret: &[u8; 32],
    client_wg_pub: &[u8; 32],
    challenge: &[u8; 32],
    tls_exporter: &[u8; 32],
) -> [u8; 32] {
    let mut mac = <HmacSha384 as HmacKeyInit>::new_from_slice(shared_secret).unwrap();
    mac.update(b"ento relay");
    mac.update(&[0u8]);
    mac.update(client_wg_pub);
    mac.update(challenge);
    mac.update(tls_exporter);
    let out: [u8; 48] = mac.finalize().into_bytes().into();
    out[..32].try_into().unwrap()
}
