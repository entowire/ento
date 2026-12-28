use std::env;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use aws_lc_rs::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::crypto::{SigningKey, x25519_public};

pub const DEFAULT_TPM_DEVICE: &str = "/dev/tpmrm0";

const TPM_ST_NO_SESSIONS: u16 = 0x8001;
const TPM_ST_SESSIONS: u16 = 0x8002;
const TPM_RH_OWNER: u32 = 0x4000_0001;
const TPM_RH_NULL: u32 = 0x4000_0007;
const TPM_RS_PW: u32 = 0x4000_0009;

const TPM_CC_CREATE_PRIMARY: u32 = 0x0000_0131;
const TPM_CC_CREATE: u32 = 0x0000_0153;
const TPM_CC_LOAD: u32 = 0x0000_0157;
const TPM_CC_UNSEAL: u32 = 0x0000_015E;
const TPM_CC_FLUSH_CONTEXT: u32 = 0x0000_0165;
const TPM_CC_START_AUTH_SESSION: u32 = 0x0000_0176;
const TPM_CC_PCR_READ: u32 = 0x0000_017E;
const TPM_CC_POLICY_PCR: u32 = 0x0000_017F;

const TPM_ALG_AES: u16 = 0x0006;
const TPM_ALG_KEYEDHASH: u16 = 0x0008;
const TPM_ALG_SHA256: u16 = 0x000B;
const TPM_ALG_NULL: u16 = 0x0010;
const TPM_ALG_ECC: u16 = 0x0023;
const TPM_ALG_CFB: u16 = 0x0043;
const TPM_ECC_NIST_P256: u16 = 0x0003;
const TPM_SE_POLICY: u8 = 0x01;
const TPM_RC_RETRY: u32 = 0x0000_0922;
const TPM_RETRY_MAX_ATTEMPTS: usize = 8;

// TPMA_OBJECT flags
const OBJ_FIXED_TPM: u32 = 1 << 1;
const OBJ_FIXED_PARENT: u32 = 1 << 4;
const OBJ_SENSITIVE_DATA_ORIGIN: u32 = 1 << 5;
const OBJ_USER_WITH_AUTH: u32 = 1 << 6;
const OBJ_ADMIN_WITH_POLICY: u32 = 1 << 7;
const OBJ_NO_DA: u32 = 1 << 10;
const OBJ_RESTRICTED: u32 = 1 << 16;
const OBJ_DECRYPT: u32 = 1 << 17;

/// TPM 2.0 sealed device + WireGuard keys stored inside `identity.json`.
/// Never writes any persistent handle or NV index to the TPM (transient SRK sealing only).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TpmSealedDeviceKeys {
    pub version: u32,
    pub srk_alg: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pcrs: Vec<u8>,
    pub key_hash_hex: String,
    pub wg_pub_hex: String,
    pub tpm_private_hex: String,
    pub tpm_public_hex: String,
    pub nonce_hex: String,
    pub ciphertext_hex: String,
}

pub fn resolve_tpm_device(explicit: Option<&Path>) -> String {
    if let Some(p) = explicit {
        return p.to_string_lossy().into_owned();
    }
    if let Ok(v) = env::var("ENTO_TPM_DEVICE") {
        if !v.is_empty() {
            return v;
        }
    }
    DEFAULT_TPM_DEVICE.to_string()
}

pub fn parse_pcr_list(s: &str) -> Result<Vec<u8>, String> {
    let mut pcrs = Vec::new();
    for part in s.split(',').filter(|x| !x.trim().is_empty()) {
        let p: u8 = part
            .trim()
            .parse()
            .map_err(|_| format!("invalid PCR index '{}'", part.trim()))?;
        if p > 23 {
            return Err(format!("PCR index {p} out of range (0..=23)"));
        }
        if !pcrs.contains(&p) {
            pcrs.push(p);
        }
    }
    if pcrs.is_empty() {
        return Err(
            "--tpm-pcrs requires at least one PCR index (0..=23), e.g. --tpm-pcrs 0,7; omit --tpm-pcrs for no PCR binding"
                .into(),
        );
    }
    pcrs.sort_unstable();
    Ok(pcrs)
}

enum TpmTransport {
    CharDev(File),
    UnixSock(UnixStream),
}

pub struct Tpm2 {
    transport: TpmTransport,
}

impl Tpm2 {
    pub fn open(path: &str) -> Result<Self, String> {
        let meta = std::fs::metadata(path).map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                format!("TPM device {path} not found (no TPM 2.0 present, or pass --tpm-device PATH)")
            } else if e.kind() == io::ErrorKind::PermissionDenied {
                format!(
                    "permission denied opening TPM device {path} (run as root or add user to the 'tss' group)"
                )
            } else {
                format!("stat TPM device {path}: {e}")
            }
        })?;
        if meta.file_type().is_socket() {
            let sock = UnixStream::connect(path)
                .map_err(|e| format!("connect TPM socket {path}: {e}"))?;
            Ok(Self {
                transport: TpmTransport::UnixSock(sock),
            })
        } else {
            let file = OpenOptions::new().read(true).write(true).open(path).map_err(|e| {
                if e.kind() == io::ErrorKind::PermissionDenied {
                    format!(
                        "permission denied opening TPM device {path} (run as root or add user to the 'tss' group)"
                    )
                } else {
                    format!("open TPM device {path}: {e}")
                }
            })?;
            Ok(Self {
                transport: TpmTransport::CharDev(file),
            })
        }
    }

    fn exchange_once(&mut self, cmd: &[u8]) -> Result<Vec<u8>, String> {
        match &mut self.transport {
            TpmTransport::CharDev(f) => {
                f.write_all(cmd)
                    .map_err(|e| format!("TPM write failed: {e}"))?;
                let mut buf = vec![0u8; 4096];
                let n = f
                    .read(&mut buf)
                    .map_err(|e| format!("TPM read failed: {e}"))?;
                if n < 10 {
                    return Err(format!("short TPM response ({n} bytes)"));
                }
                let size = u32::from_be_bytes([buf[2], buf[3], buf[4], buf[5]]) as usize;
                if size < 10 || size > n {
                    return Err(format!("truncated TPM response ({n} < {size})"));
                }
                buf.truncate(size);
                Ok(buf)
            }
            TpmTransport::UnixSock(s) => {
                s.write_all(cmd)
                    .map_err(|e| format!("TPM socket write failed: {e}"))?;
                let mut hdr = [0u8; 10];
                s.read_exact(&mut hdr)
                    .map_err(|e| format!("TPM socket read header failed: {e}"))?;
                let size = u32::from_be_bytes([hdr[2], hdr[3], hdr[4], hdr[5]]) as usize;
                if !(10..=8192).contains(&size) {
                    return Err(format!("invalid TPM response size {size}"));
                }
                let mut buf = vec![0u8; size];
                buf[..10].copy_from_slice(&hdr);
                if size > 10 {
                    s.read_exact(&mut buf[10..])
                        .map_err(|e| format!("TPM socket read body failed: {e}"))?;
                }
                Ok(buf)
            }
        }
    }

    fn exchange(&mut self, cmd: &mut Vec<u8>) -> Result<Vec<u8>, String> {
        let len = cmd.len() as u32;
        cmd[2..6].copy_from_slice(&len.to_be_bytes());
        for attempt in 0..TPM_RETRY_MAX_ATTEMPTS {
            let buf = self.exchange_once(cmd)?;
            let rc = u32::from_be_bytes([buf[6], buf[7], buf[8], buf[9]]);
            if rc == TPM_RC_RETRY && attempt + 1 < TPM_RETRY_MAX_ATTEMPTS {
                let backoff_ms = (20u64 << attempt.min(3)).min(250);
                std::thread::sleep(Duration::from_millis(backoff_ms));
                continue;
            }
            check_tpm_rc(&buf)?;
            return Ok(buf);
        }
        Err("TPM retry needed (rc=0x00000922)".into())
    }

    fn create_srk(&mut self) -> Result<u32, String> {
        let mut cmd = Vec::with_capacity(128);
        push_hdr(&mut cmd, TPM_ST_SESSIONS, TPM_CC_CREATE_PRIMARY);
        cmd.extend_from_slice(&TPM_RH_OWNER.to_be_bytes());
        push_pwap_auth(&mut cmd);
        // inSensitive: empty userAuth + empty data
        cmd.extend_from_slice(&4u16.to_be_bytes());
        cmd.extend_from_slice(&0u16.to_be_bytes());
        cmd.extend_from_slice(&0u16.to_be_bytes());

        // inPublic: standard TCG ECC NIST P-256 Storage Root Key template
        let mut pub_area = Vec::with_capacity(64);
        pub_area.extend_from_slice(&TPM_ALG_ECC.to_be_bytes());
        pub_area.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
        let attrs = OBJ_FIXED_TPM
            | OBJ_FIXED_PARENT
            | OBJ_SENSITIVE_DATA_ORIGIN
            | OBJ_USER_WITH_AUTH
            | OBJ_NO_DA
            | OBJ_RESTRICTED
            | OBJ_DECRYPT;
        pub_area.extend_from_slice(&attrs.to_be_bytes());
        pub_area.extend_from_slice(&0u16.to_be_bytes()); // authPolicy
        // TPMS_ECC_PARMS: AES-128-CFB symmetric, NULL scheme, NIST P256, NULL KDF
        pub_area.extend_from_slice(&TPM_ALG_AES.to_be_bytes());
        pub_area.extend_from_slice(&128u16.to_be_bytes());
        pub_area.extend_from_slice(&TPM_ALG_CFB.to_be_bytes());
        pub_area.extend_from_slice(&TPM_ALG_NULL.to_be_bytes());
        pub_area.extend_from_slice(&TPM_ECC_NIST_P256.to_be_bytes());
        pub_area.extend_from_slice(&TPM_ALG_NULL.to_be_bytes());
        // unique TPMS_ECC_POINT: empty x, empty y
        pub_area.extend_from_slice(&0u16.to_be_bytes());
        pub_area.extend_from_slice(&0u16.to_be_bytes());

        push_tpm2b(&mut cmd, &pub_area);
        cmd.extend_from_slice(&0u16.to_be_bytes()); // outsideInfo
        cmd.extend_from_slice(&0u32.to_be_bytes()); // creationPCR count = 0

        let resp = self.exchange(&mut cmd)?;
        if resp.len() < 14 {
            return Err("short CreatePrimary response".into());
        }
        Ok(u32::from_be_bytes([resp[10], resp[11], resp[12], resp[13]]))
    }

    fn read_pcrs_sha256(&mut self, pcrs: &[u8]) -> Result<Vec<[u8; 32]>, String> {
        let mut sorted = pcrs.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        let mut digests = Vec::with_capacity(sorted.len());
        // TPM2_PCR_Read returns at most 8 PCRs per call; read in chunks of 8.
        for chunk in sorted.chunks(8) {
            let mut cmd = Vec::with_capacity(32);
            push_hdr(&mut cmd, TPM_ST_NO_SESSIONS, TPM_CC_PCR_READ);
            push_pcr_selection(&mut cmd, chunk);
            let resp = self.exchange(&mut cmd)?;
            // Response: hdr(10) + pcrUpdateCounter(4) + pcrSelectionOut(TPML) + pcrValues(TPML_DIGEST)
            let mut pos = 14usize;
            if pos + 4 > resp.len() {
                return Err("short PCR_Read response".into());
            }
            let sel_cnt = u32::from_be_bytes([resp[pos], resp[pos + 1], resp[pos + 2], resp[pos + 3]]) as usize;
            pos += 4;
            for _ in 0..sel_cnt {
                if pos + 3 > resp.len() {
                    return Err("truncated PCR selection in PCR_Read".into());
                }
                let sz = resp[pos + 2] as usize;
                pos += 3 + sz;
            }
            if pos + 4 > resp.len() {
                return Err("truncated digest list in PCR_Read".into());
            }
            let dig_cnt = u32::from_be_bytes([resp[pos], resp[pos + 1], resp[pos + 2], resp[pos + 3]]) as usize;
            pos += 4;
            if dig_cnt != chunk.len() {
                return Err(format!(
                    "TPM returned {dig_cnt} SHA-256 PCR values, expected {}",
                    chunk.len()
                ));
            }
            for _ in 0..dig_cnt {
                if pos + 2 > resp.len() {
                    return Err("truncated PCR digest len".into());
                }
                let dlen = u16::from_be_bytes([resp[pos], resp[pos + 1]]) as usize;
                pos += 2;
                if dlen != 32 || pos + 32 > resp.len() {
                    return Err(format!("unexpected SHA-256 PCR digest length {dlen}"));
                }
                let mut d = [0u8; 32];
                d.copy_from_slice(&resp[pos..pos + 32]);
                digests.push(d);
                pos += 32;
            }
        }
        Ok(digests)
    }

    fn compute_pcr_policy(&mut self, pcrs: &[u8]) -> Result<[u8; 32], String> {
        let digests = self.read_pcrs_sha256(pcrs)?;
        let mut pcr_hasher = Sha256::new();
        for d in &digests {
            pcr_hasher.update(d);
        }
        let pcr_digest = pcr_hasher.finalize();

        let mut sel = Vec::new();
        push_pcr_selection(&mut sel, pcrs);

        // TCG PolicyPCR digest formula: SHA-256(0^32 || CC_PolicyPCR || TPML_PCR_SELECTION || pcrDigest)
        let mut pol = Sha256::new();
        pol.update([0u8; 32]);
        pol.update(TPM_CC_POLICY_PCR.to_be_bytes());
        pol.update(&sel);
        pol.update(pcr_digest);
        Ok(pol.finalize().into())
    }

    fn start_policy_session(&mut self) -> Result<u32, String> {
        let mut nonce = [0u8; 16];
        rand::fill(&mut nonce);
        let mut cmd = Vec::with_capacity(64);
        push_hdr(&mut cmd, TPM_ST_NO_SESSIONS, TPM_CC_START_AUTH_SESSION);
        cmd.extend_from_slice(&TPM_RH_NULL.to_be_bytes()); // tpmKey
        cmd.extend_from_slice(&TPM_RH_NULL.to_be_bytes()); // bind
        push_tpm2b(&mut cmd, &nonce); // nonceCaller
        cmd.extend_from_slice(&0u16.to_be_bytes()); // encryptedSalt
        cmd.push(TPM_SE_POLICY);
        cmd.extend_from_slice(&TPM_ALG_NULL.to_be_bytes()); // symmetric
        cmd.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes()); // authHash
        let resp = self.exchange(&mut cmd)?;
        if resp.len() < 14 {
            return Err("short StartAuthSession response".into());
        }
        Ok(u32::from_be_bytes([resp[10], resp[11], resp[12], resp[13]]))
    }

    fn policy_pcr(&mut self, session: u32, pcrs: &[u8]) -> Result<(), String> {
        let mut cmd = Vec::with_capacity(32);
        push_hdr(&mut cmd, TPM_ST_NO_SESSIONS, TPM_CC_POLICY_PCR);
        cmd.extend_from_slice(&session.to_be_bytes());
        cmd.extend_from_slice(&0u16.to_be_bytes()); // empty pcrDigest -> TPM hashes live PCRs
        push_pcr_selection(&mut cmd, pcrs);
        let _ = self.exchange(&mut cmd)?;
        Ok(())
    }

    fn create_sealed_object(
        &mut self,
        parent: u32,
        secret: &[u8],
        policy_digest: Option<&[u8; 32]>,
    ) -> Result<(Vec<u8>, Vec<u8>), String> {
        let mut cmd = Vec::with_capacity(256);
        push_hdr(&mut cmd, TPM_ST_SESSIONS, TPM_CC_CREATE);
        cmd.extend_from_slice(&parent.to_be_bytes());
        push_pwap_auth(&mut cmd);

        // inSensitive: userAuth(0) + data(secret)
        let mut sens = Vec::with_capacity(4 + secret.len());
        sens.extend_from_slice(&0u16.to_be_bytes());
        push_tpm2b(&mut sens, secret);
        push_tpm2b(&mut cmd, &sens);
        sens.zeroize();

        // inPublic: TPM_ALG_KEYEDHASH sealed data object
        let mut pub_area = Vec::with_capacity(64);
        pub_area.extend_from_slice(&TPM_ALG_KEYEDHASH.to_be_bytes());
        pub_area.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
        let attrs = if policy_digest.is_some() {
            OBJ_FIXED_TPM | OBJ_FIXED_PARENT | OBJ_ADMIN_WITH_POLICY | OBJ_NO_DA
        } else {
            OBJ_FIXED_TPM | OBJ_FIXED_PARENT | OBJ_USER_WITH_AUTH | OBJ_NO_DA
        };
        pub_area.extend_from_slice(&attrs.to_be_bytes());
        if let Some(pol) = policy_digest {
            push_tpm2b(&mut pub_area, pol);
        } else {
            pub_area.extend_from_slice(&0u16.to_be_bytes());
        }
        pub_area.extend_from_slice(&TPM_ALG_NULL.to_be_bytes()); // keyedhash scheme = NULL (sealed data)
        pub_area.extend_from_slice(&0u16.to_be_bytes()); // unique
        push_tpm2b(&mut cmd, &pub_area);

        cmd.extend_from_slice(&0u16.to_be_bytes()); // outsideInfo
        cmd.extend_from_slice(&0u32.to_be_bytes()); // creationPCR

        let resp = self.exchange(&mut cmd)?;
        cmd.zeroize();
        // Response: hdr(10) + paramSize(4) + outPrivate(TPM2B) + outPublic(TPM2B)
        let mut pos = 14usize;
        let out_priv = read_tpm2b(&resp, &mut pos)?;
        let out_pub = read_tpm2b(&resp, &mut pos)?;
        Ok((out_priv, out_pub))
    }

    fn load_object(&mut self, parent: u32, priv_blob: &[u8], pub_blob: &[u8]) -> Result<u32, String> {
        let mut cmd = Vec::with_capacity(64 + priv_blob.len() + pub_blob.len());
        push_hdr(&mut cmd, TPM_ST_SESSIONS, TPM_CC_LOAD);
        cmd.extend_from_slice(&parent.to_be_bytes());
        push_pwap_auth(&mut cmd);
        push_tpm2b(&mut cmd, priv_blob);
        push_tpm2b(&mut cmd, pub_blob);
        let resp = self.exchange(&mut cmd)?;
        if resp.len() < 14 {
            return Err("short Load response".into());
        }
        Ok(u32::from_be_bytes([resp[10], resp[11], resp[12], resp[13]]))
    }

    fn unseal_object(&mut self, obj: u32, policy_session: Option<u32>) -> Result<Vec<u8>, String> {
        let mut cmd = Vec::with_capacity(32);
        push_hdr(&mut cmd, TPM_ST_SESSIONS, TPM_CC_UNSEAL);
        cmd.extend_from_slice(&obj.to_be_bytes());
        match policy_session {
            Some(sess) => push_session_auth(&mut cmd, sess),
            None => push_pwap_auth(&mut cmd),
        }
        let mut resp = self.exchange(&mut cmd)?;
        let mut pos = 14usize;
        let out = read_tpm2b(&resp, &mut pos);
        resp.zeroize();
        out
    }

    fn flush_context(&mut self, handle: u32) {
        let mut cmd = Vec::with_capacity(14);
        push_hdr(&mut cmd, TPM_ST_NO_SESSIONS, TPM_CC_FLUSH_CONTEXT);
        cmd.extend_from_slice(&handle.to_be_bytes());
        let _ = self.exchange(&mut cmd);
    }

    /// Seal a 32-byte secret under this TPM's deterministic ECC P-256 SRK (no persistent state).
    pub fn seal_secret(&mut self, secret: &[u8; 32], pcrs: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
        let policy = if pcrs.is_empty() {
            None
        } else {
            Some(self.compute_pcr_policy(pcrs)?)
        };
        let srk = self.create_srk()?;
        let res = self.create_sealed_object(srk, secret, policy.as_ref());
        self.flush_context(srk);
        res
    }

    /// Unseal a 32-byte secret previously sealed on this TPM.
    pub fn unseal_secret(
        &mut self,
        priv_blob: &[u8],
        pub_blob: &[u8],
        pcrs: &[u8],
    ) -> Result<[u8; 32], String> {
        let srk = self.create_srk()?;
        let obj = match self.load_object(srk, priv_blob, pub_blob) {
            Ok(h) => h,
            Err(e) => {
                self.flush_context(srk);
                return Err(format!(
                    "TPM could not load sealed key (wrong machine/TPM or corrupted blob): {e}"
                ));
            }
        };

        let mut policy_sess = None;
        if !pcrs.is_empty() {
            match self.start_policy_session() {
                Ok(s) => {
                    if let Err(e) = self.policy_pcr(s, pcrs) {
                        self.flush_context(s);
                        self.flush_context(obj);
                        self.flush_context(srk);
                        return Err(format!("TPM PCR policy setup failed: {e}"));
                    }
                    policy_sess = Some(s);
                }
                Err(e) => {
                    self.flush_context(obj);
                    self.flush_context(srk);
                    return Err(format!("TPM StartAuthSession failed: {e}"));
                }
            }
        }

        let res = self.unseal_object(obj, policy_sess);
        if let Some(s) = policy_sess {
            // If Unseal failed, the session was not auto-flushed; flush defensively.
            if res.is_err() {
                self.flush_context(s);
            }
        }
        self.flush_context(obj);
        self.flush_context(srk);

        let mut raw = res.map_err(|e| {
            if !pcrs.is_empty() {
                format!("TPM unseal refused (PCR state changed): {e}")
            } else {
                format!("TPM unseal refused: {e}")
            }
        })?;
        if raw.len() != 32 {
            raw.zeroize();
            return Err(format!("TPM unsealed {} bytes, expected 32", raw.len()));
        }
        let mut kek = [0u8; 32];
        kek.copy_from_slice(&raw);
        raw.zeroize();
        Ok(kek)
    }
}

fn push_hdr(buf: &mut Vec<u8>, tag: u16, cc: u32) {
    buf.extend_from_slice(&tag.to_be_bytes());
    buf.extend_from_slice(&0u32.to_be_bytes()); // size patched in exchange()
    buf.extend_from_slice(&cc.to_be_bytes());
}

fn push_pwap_auth(buf: &mut Vec<u8>) {
    push_session_auth(buf, TPM_RS_PW);
}

fn push_session_auth(buf: &mut Vec<u8>, handle: u32) {
    buf.extend_from_slice(&9u32.to_be_bytes()); // authSize = 9
    buf.extend_from_slice(&handle.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes()); // nonceCaller
    buf.push(0); // sessionAttributes (flush policy session on use)
    buf.extend_from_slice(&0u16.to_be_bytes()); // hmac/password
}

fn push_tpm2b(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u16).to_be_bytes());
    buf.extend_from_slice(data);
}

fn read_tpm2b(resp: &[u8], pos: &mut usize) -> Result<Vec<u8>, String> {
    if *pos + 2 > resp.len() {
        return Err("truncated TPM2B length".into());
    }
    let len = u16::from_be_bytes([resp[*pos], resp[*pos + 1]]) as usize;
    *pos += 2;
    if *pos + len > resp.len() {
        return Err("truncated TPM2B payload".into());
    }
    let out = resp[*pos..*pos + len].to_vec();
    *pos += len;
    Ok(out)
}

fn push_pcr_selection(buf: &mut Vec<u8>, pcrs: &[u8]) {
    let mut bitmap = [0u8; 3];
    for &p in pcrs {
        if p < 24 {
            bitmap[(p / 8) as usize] |= 1u8 << (p % 8);
        }
    }
    buf.extend_from_slice(&1u32.to_be_bytes()); // count = 1 bank (SHA-256)
    buf.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    buf.push(3); // sizeofSelect = 3 bytes (PCR 0..23)
    buf.extend_from_slice(&bitmap);
}

fn check_tpm_rc(resp: &[u8]) -> Result<(), String> {
    let rc = u32::from_be_bytes([resp[6], resp[7], resp[8], resp[9]]);
    if rc == 0 {
        return Ok(());
    }
    let detail = match rc {
        0x0000_099D => "policy check failed (PCR values do not match)",
        0x0000_01DF => "integrity check failed (corrupted blob or wrong TPM)",
        0x0000_09A2 | 0x0000_098E | 0x0000_012F => {
            "TPM authentication failed (the TPM owner hierarchy may have a password set; ento requires an empty TPM owner password)"
        }
        0x0000_0922 => "TPM retry needed",
        _ => "TPM error",
    };
    Err(format!("{detail} (rc=0x{rc:08x})"))
}

fn sealed_aad(key_hash_hex: &str, wg_pub_hex: &str, pcrs: &[u8]) -> String {
    let pstr: Vec<String> = pcrs.iter().map(|p| p.to_string()).collect();
    format!("ento-tpm-v1:{key_hash_hex}:{wg_pub_hex}:{}", pstr.join(","))
}

/// Seal a device's ML-DSA-65 + Ed25519 + WireGuard private keys to the local TPM 2.0.
pub fn seal_device_keys(
    tpm_device: Option<&Path>,
    pcrs: &[u8],
    dev_sk: &SigningKey,
    wg_priv: &[u8; 32],
) -> Result<TpmSealedDeviceKeys, String> {
    let mut sorted_pcrs = pcrs.to_vec();
    sorted_pcrs.sort_unstable();
    sorted_pcrs.dedup();
    for &p in &sorted_pcrs {
        if p > 23 {
            return Err(format!("PCR index {p} out of range (0..=23)"));
        }
    }

    let path = resolve_tpm_device(tpm_device);
    let mut tpm = Tpm2::open(&path)?;

    let mut kek = [0u8; 32];
    let mut nonce_bytes = [0u8; 12];
    rand::fill(&mut kek);
    rand::fill(&mut nonce_bytes);

    let (tpm_priv, tpm_pub) = tpm.seal_secret(&kek, &sorted_pcrs)?;

    let key_hash_hex = hex::encode(dev_sk.public_key().key_hash());
    let wg_pub_hex = hex::encode(x25519_public(wg_priv));

    let unbound =
        UnboundKey::new(&CHACHA20_POLY1305, &kek).map_err(|_| "failed to init AEAD key")?;
    kek.zeroize();
    let aead_key = LessSafeKey::new(unbound);

    let mut plaintext = Vec::with_capacity(96 + 16);
    plaintext.extend_from_slice(dev_sk.mldsa_seed());
    plaintext.extend_from_slice(dev_sk.ed25519_seed());
    plaintext.extend_from_slice(wg_priv);

    let aad = sealed_aad(&key_hash_hex, &wg_pub_hex, &sorted_pcrs);
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    aead_key
        .seal_in_place_append_tag(nonce, Aad::from(aad.as_bytes()), &mut plaintext)
        .map_err(|_| "AEAD seal failed")?;

    let sealed = TpmSealedDeviceKeys {
        version: 1,
        srk_alg: "ecc-p256".to_string(),
        pcrs: sorted_pcrs,
        key_hash_hex,
        wg_pub_hex,
        tpm_private_hex: hex::encode(tpm_priv),
        tpm_public_hex: hex::encode(tpm_pub),
        nonce_hex: hex::encode(nonce_bytes),
        ciphertext_hex: hex::encode(plaintext),
    };

    // Verify the TPM can unseal and reproduce the exact keys BEFORE returning (so callers never
    // delete plaintext keys or commit a block/invite if unsealing would fail). Reuse the already-open
    // TPM channel so single-client software TPM sockets do not block on a second connection.
    let (check_sk, mut check_wg) = unseal_device_keys_with_tpm(&mut tpm, &sealed)
        .map_err(|e| format!("TPM seal verification failed (plaintext keys were NOT removed): {e}"))?;
    let matches = check_sk.mldsa_seed() == dev_sk.mldsa_seed()
        && check_sk.ed25519_seed() == dev_sk.ed25519_seed()
        && check_wg == *wg_priv;
    check_wg.zeroize();
    if !matches {
        return Err("TPM seal round-trip verification mismatch (plaintext keys were NOT removed)".into());
    }

    Ok(sealed)
}

const TPM_OTHER_MACHINE_HINT: &str = "these device keys are sealed to the TPM of the machine that created them; run 'keys unseal' there and copy identity.json again";

fn should_show_other_machine_hint(err: &str) -> bool {
    err.contains(" not found (no TPM 2.0 present")
        || (err.contains("TPM could not load sealed key")
            && (err.contains("rc=0x000001df") || err.contains("rc=0x0000009f")))
}

fn attach_other_machine_hint(err: String) -> String {
    if should_show_other_machine_hint(&err) {
        format!("{err}\n{TPM_OTHER_MACHINE_HINT}")
    } else {
        err
    }
}

/// Unseal a device's ML-DSA-65 + Ed25519 + WireGuard private keys from the local TPM 2.0.
pub fn unseal_device_keys(
    tpm_device: Option<&Path>,
    sealed: &TpmSealedDeviceKeys,
) -> Result<(SigningKey, [u8; 32]), String> {
    let path = resolve_tpm_device(tpm_device);
    let mut tpm = Tpm2::open(&path).map_err(attach_other_machine_hint)?;
    unseal_device_keys_with_tpm(&mut tpm, sealed).map_err(attach_other_machine_hint)
}

fn unseal_device_keys_with_tpm(
    tpm: &mut Tpm2,
    sealed: &TpmSealedDeviceKeys,
) -> Result<(SigningKey, [u8; 32]), String> {
    if sealed.version != 1 || sealed.srk_alg != "ecc-p256" {
        return Err(format!(
            "unsupported TPM sealed blob (version={}, srk_alg={})",
            sealed.version, sealed.srk_alg
        ));
    }
    let priv_blob =
        hex::decode(&sealed.tpm_private_hex).map_err(|_| "corrupted tpm_private_hex")?;
    let pub_blob = hex::decode(&sealed.tpm_public_hex).map_err(|_| "corrupted tpm_public_hex")?;
    let nonce_vec = hex::decode(&sealed.nonce_hex).map_err(|_| "corrupted nonce_hex")?;
    let nonce_bytes: [u8; 12] = nonce_vec
        .try_into()
        .map_err(|_| "TPM sealed nonce must be 12 bytes")?;
    let mut buf = hex::decode(&sealed.ciphertext_hex).map_err(|_| "corrupted ciphertext_hex")?;

    let mut kek = tpm.unseal_secret(&priv_blob, &pub_blob, &sealed.pcrs)?;

    let unbound =
        UnboundKey::new(&CHACHA20_POLY1305, &kek).map_err(|_| "failed to init AEAD key")?;
    kek.zeroize();
    let aead_key = LessSafeKey::new(unbound);

    let aad = sealed_aad(&sealed.key_hash_hex, &sealed.wg_pub_hex, &sealed.pcrs);
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    let plain = aead_key
        .open_in_place(nonce, Aad::from(aad.as_bytes()), &mut buf)
        .map_err(|_| "TPM unsealed key failed AEAD verification (corrupted identity.json)")?;
    if plain.len() != 96 {
        buf.zeroize();
        return Err("unsealed device key payload has unexpected length".into());
    }
    let mut mldsa = [0u8; 32];
    let mut ed25519 = [0u8; 32];
    let mut wg_priv = [0u8; 32];
    mldsa.copy_from_slice(&plain[..32]);
    ed25519.copy_from_slice(&plain[32..64]);
    wg_priv.copy_from_slice(&plain[64..96]);
    buf.zeroize();

    let sk = SigningKey::from_raw_seeds(mldsa, ed25519);
    mldsa.zeroize();
    ed25519.zeroize();

    if hex::encode(sk.public_key().key_hash()) != sealed.key_hash_hex
        || hex::encode(x25519_public(&wg_priv)) != sealed.wg_pub_hex
    {
        wg_priv.zeroize();
        return Err("unsealed device keys do not match stored public fingerprints".into());
    }
    Ok((sk, wg_priv))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    #[test]
    fn test_tpm_exchange_retries_on_tpm_rc_retry() {
        let sock_path = std::env::temp_dir().join(format!(
            "ento-tpm-retry-{}-{}.sock",
            std::process::id(),
            rand::random::<u32>()
        ));
        let _ = std::fs::remove_file(&sock_path);
        let listener = UnixListener::bind(&sock_path).unwrap();
        let srv = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut attempts = 0usize;
            for rc in [TPM_RC_RETRY, TPM_RC_RETRY, 0u32] {
                let mut hdr = [0u8; 10];
                conn.read_exact(&mut hdr).unwrap();
                let sz = u32::from_be_bytes([hdr[2], hdr[3], hdr[4], hdr[5]]) as usize;
                if sz > 10 {
                    let mut rest = vec![0u8; sz - 10];
                    conn.read_exact(&mut rest).unwrap();
                }
                attempts += 1;
                let mut resp = [0u8; 10];
                resp[0..2].copy_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
                resp[2..6].copy_from_slice(&10u32.to_be_bytes());
                resp[6..10].copy_from_slice(&rc.to_be_bytes());
                conn.write_all(&resp).unwrap();
            }
            attempts
        });

        let mut tpm = Tpm2::open(sock_path.to_str().unwrap()).unwrap();
        let mut cmd = Vec::new();
        push_hdr(&mut cmd, TPM_ST_NO_SESSIONS, TPM_CC_FLUSH_CONTEXT);
        let resp = tpm.exchange(&mut cmd).unwrap();
        assert_eq!(u32::from_be_bytes([resp[6], resp[7], resp[8], resp[9]]), 0);
        assert_eq!(srv.join().unwrap(), 3);
        let _ = std::fs::remove_file(&sock_path);
    }

    #[test]
    fn test_tpm_other_machine_hint_gating() {
        // Missing TPM device -> show hint
        assert!(should_show_other_machine_hint(
            "TPM device /dev/tpmrm0 not found (no TPM 2.0 present, or pass --tpm-device PATH)"
        ));
        // Wrong TPM / SRK mismatch on TPM2_Load (TPM_RC_INTEGRITY) -> show hint
        assert!(should_show_other_machine_hint(
            "TPM could not load sealed key (wrong machine/TPM or corrupted blob): integrity check failed (corrupted blob or wrong TPM) (rc=0x000001df)"
        ));
        // Changed PCR values -> do NOT show hint
        assert!(!should_show_other_machine_hint(
            "TPM unseal refused (PCR state changed): policy check failed (PCR values do not match) (rc=0x0000099d)"
        ));
        // Damaged file / corrupted hex / AEAD failure -> do NOT show hint
        assert!(!should_show_other_machine_hint("corrupted tpm_private_hex"));
        assert!(!should_show_other_machine_hint(
            "TPM unsealed key failed AEAD verification (corrupted identity.json)"
        ));
        assert!(!should_show_other_machine_hint(
            "unsupported TPM sealed blob (version=2, srk_alg=ecc-p256)"
        ));
        // Permission denied opening TPM -> do NOT show hint
        assert!(!should_show_other_machine_hint(
            "permission denied opening TPM device /dev/tpmrm0 (run as root or add user to the 'tss' group)"
        ));
        // End-to-end missing TPM path attaches hint
        let dummy = TpmSealedDeviceKeys {
            version: 1,
            srk_alg: "ecc-p256".into(),
            pcrs: vec![],
            key_hash_hex: String::new(),
            wg_pub_hex: String::new(),
            tpm_private_hex: String::new(),
            tpm_public_hex: String::new(),
            nonce_hex: String::new(),
            ciphertext_hex: String::new(),
        };
        let err = unseal_device_keys(Some(Path::new("/nonexistent/tpmrm-ento-test")), &dummy)
            .err()
            .expect("missing TPM path must error");
        assert!(err.contains(TPM_OTHER_MACHINE_HINT), "got: {err}");
    }
}
