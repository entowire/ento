use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::time::{Duration, Instant};

use aws_lc_rs::agreement::{self, ECDH_P256, EphemeralPrivateKey, UnparsedPublicKey};
use aws_lc_rs::cipher::{
    AES_256, DecryptingKey, DecryptionContext, EncryptingKey, EncryptionContext, UnboundCipherKey,
};
use aws_lc_rs::hmac as lc_hmac;
use aws_lc_rs::iv::FixedLength;
use aws_lc_rs::rand::SystemRandom;
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

pub const DEFAULT_RP_ID: &str = "ento.internal";

const CTAPHID_INIT: u8 = 0x86;
const CTAPHID_CBOR: u8 = 0x90;
const CTAPHID_ERROR: u8 = 0xBF;
const CTAPHID_KEEPALIVE: u8 = 0xBB;
const KEEPALIVE_UPNEEDED: u8 = 0x02;

const CTAP2_MAKE_CREDENTIAL: u8 = 0x01;
const CTAP2_GET_ASSERTION: u8 = 0x02;
const CTAP2_GET_INFO: u8 = 0x04;
const CTAP2_CLIENT_PIN: u8 = 0x06;

const CTAP2_OK: u8 = 0x00;
const CTAP2_ERR_NO_CREDENTIALS: u8 = 0x2E;
const CTAP2_ERR_PIN_INVALID: u8 = 0x31;
const CTAP2_ERR_PIN_BLOCKED: u8 = 0x32;
const CTAP2_ERR_PIN_AUTH_INVALID: u8 = 0x33;
const CTAP2_ERR_PIN_AUTH_BLOCKED: u8 = 0x34;
const CTAP2_ERR_PIN_NOT_SET: u8 = 0x35;
const CTAP2_ERR_PIN_REQUIRED: u8 = 0x36;

/// Metadata persisted inside a FIDO2-backed `EncryptedKeyFile`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Fido2KeyMeta {
    pub rp_id: String,
    pub credential_id_hex: String,
    pub aaguid_hex: String,
    pub device_name: String,
    pub uv: bool,
}

#[derive(Debug, Clone)]
pub struct Fido2DeviceEntry {
    pub path: String,
    pub name: String,
}

#[derive(Debug, Clone)]
pub struct Fido2Info {
    pub path: String,
    pub name: String,
    pub fw_version: (u8, u8, u8),
    pub versions: Vec<String>,
    pub extensions: Vec<String>,
    pub aaguid: [u8; 16],
    pub options: BTreeMap<String, bool>,
    pub pin_protocols: Vec<u64>,
    pub max_msg_size: Option<u64>,
}

impl Fido2Info {
    pub fn has_hmac_secret(&self) -> bool {
        self.extensions.iter().any(|e| e == "hmac-secret")
    }

    pub fn client_pin_set(&self) -> bool {
        self.options.get("clientPin").copied().unwrap_or(false)
    }

    pub fn always_uv(&self) -> bool {
        self.options.get("alwaysUv").copied().unwrap_or(false)
    }

    pub fn preferred_pin_protocol(&self) -> u64 {
        if self.pin_protocols.contains(&2) {
            2
        } else {
            1
        }
    }
}

/// Scan `/sys/class/hidraw/hidraw*` for FIDO2/CTAPHID devices (Usage Page `0xF1D0`), zero `libudev`.
pub fn discover_fido2_devices() -> Vec<Fido2DeviceEntry> {
    let mut found = Vec::new();
    let Ok(entries) = fs::read_dir("/sys/class/hidraw") else {
        return found;
    };
    let mut names: Vec<String> = entries
        .filter_map(|e| e.ok())
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    names.sort();

    for hidraw in names {
        let sys_dev = format!("/sys/class/hidraw/{hidraw}/device");
        let desc_path = format!("{sys_dev}/report_descriptor");
        let Ok(desc) = fs::read(&desc_path) else {
            continue;
        };
        if !is_fido_report_descriptor(&desc) {
            continue;
        }
        let mut prod_name = hidraw.clone();
        if let Ok(uevent) = fs::read_to_string(format!("{sys_dev}/uevent")) {
            for line in uevent.lines() {
                if let Some(v) = line.strip_prefix("HID_NAME=") {
                    if !v.trim().is_empty() {
                        prod_name = v.trim().to_string();
                    }
                }
            }
        }
        found.push(Fido2DeviceEntry {
            path: format!("/dev/{hidraw}"),
            name: prod_name,
        });
    }
    found
}

/// Check whether a HID Report Descriptor declares the FIDO Alliance Usage Page `0xF1D0`
/// (item tag `0x06`, little-endian `0xD0, 0xF1`).
fn is_fido_report_descriptor(desc: &[u8]) -> bool {
    desc.windows(3).any(|w| w == [0x06, 0xD0, 0xF1])
}

struct CtapHidChannel {
    file: File,
    cid: [u8; 4],
    fw_version: (u8, u8, u8),
}

impl CtapHidChannel {
    fn open(path: &str) -> Result<Self, String> {
        let file = OpenOptions::new().read(true).write(true).open(path).map_err(|e| {
            if e.kind() == io::ErrorKind::PermissionDenied {
                format!(
                    "permission denied opening {path} (install FIDO2 udev rules / plugdev group, or run with sudo)"
                )
            } else {
                format!("open FIDO2 device {path}: {e}")
            }
        })?;
        let mut ch = Self {
            file,
            cid: [0xFF, 0xFF, 0xFF, 0xFF],
            fw_version: (0, 0, 0),
        };
        ch.init_channel()?;
        Ok(ch)
    }

    fn write_packet(&mut self, pkt: &[u8; 64]) -> Result<(), String> {
        let mut out = [0u8; 65];
        out[0] = 0x00; // Linux hidraw report ID 0
        out[1..].copy_from_slice(pkt);
        self.file
            .write_all(&out)
            .map_err(|e| format!("HID write failed: {e}"))
    }

    fn read_packet(&mut self, timeout_ms: i32) -> Result<Option<[u8; 64]>, String> {
        let mut pfd = libc::pollfd {
            fd: self.file.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let pr = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if pr == 0 {
            return Ok(None);
        }
        if pr < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                return Ok(None);
            }
            return Err(format!("HID poll error: {err}"));
        }
        let mut buf = [0u8; 64];
        let n = self
            .file
            .read(&mut buf)
            .map_err(|e| format!("HID read failed: {e}"))?;
        if n < 7 {
            return Err(format!("short HID packet ({n} bytes)"));
        }
        Ok(Some(buf))
    }

    fn send_msg(&mut self, cmd: u8, payload: &[u8]) -> Result<(), String> {
        if payload.len() > 7609 {
            return Err("CTAPHID message too large".into());
        }
        let mut pkt = [0u8; 64];
        pkt[0..4].copy_from_slice(&self.cid);
        pkt[4] = cmd;
        pkt[5..7].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        let first = payload.len().min(57);
        pkt[7..7 + first].copy_from_slice(&payload[..first]);
        self.write_packet(&pkt)?;

        let mut off = first;
        let mut seq = 0u8;
        while off < payload.len() {
            let mut cont = [0u8; 64];
            cont[0..4].copy_from_slice(&self.cid);
            cont[4] = seq;
            let take = (payload.len() - off).min(59);
            cont[5..5 + take].copy_from_slice(&payload[off..off + take]);
            self.write_packet(&cont)?;
            off += take;
            seq = seq.wrapping_add(1);
        }
        Ok(())
    }

    fn recv_msg(&mut self, expected_cmd: u8, timeout_secs: u64) -> Result<Vec<u8>, String> {
        let deadline = Instant::now() + Duration::from_secs(timeout_secs);
        let mut touch_prompted = false;
        loop {
            let rem = deadline
                .saturating_duration_since(Instant::now())
                .as_millis() as i32;
            if rem <= 0 {
                return Err("timed out waiting for FIDO2 security key (did you touch it?)".into());
            }
            let Some(pkt) = self.read_packet(rem.min(1000))? else {
                continue;
            };
            if pkt[0..4] != self.cid {
                continue;
            }
            let cmd = pkt[4];
            if cmd == CTAPHID_KEEPALIVE {
                let status = pkt[7];
                if status == KEEPALIVE_UPNEEDED && !touch_prompted {
                    touch_prompted = true;
                    eprintln!("Touch your security key now...");
                }
                continue;
            }
            if cmd == CTAPHID_ERROR {
                return Err(format!("CTAPHID transport error 0x{:02x}", pkt[7]));
            }
            if cmd != expected_cmd {
                continue;
            }
            let total_len = u16::from_be_bytes([pkt[5], pkt[6]]) as usize;
            let mut out = Vec::with_capacity(total_len);
            let first = total_len.min(57);
            out.extend_from_slice(&pkt[7..7 + first]);

            let mut expected_seq = 0u8;
            while out.len() < total_len {
                let rem = deadline
                    .saturating_duration_since(Instant::now())
                    .as_millis() as i32;
                if rem <= 0 {
                    return Err("timed out receiving CTAPHID continuation packet".into());
                }
                let Some(cont) = self.read_packet(rem.min(1000))? else {
                    continue;
                };
                if cont[0..4] != self.cid {
                    continue;
                }
                if cont[4] == CTAPHID_KEEPALIVE {
                    continue;
                }
                if cont[4] != expected_seq {
                    return Err(format!(
                        "CTAPHID out-of-order sequence {} (expected {expected_seq})",
                        cont[4]
                    ));
                }
                let take = (total_len - out.len()).min(59);
                out.extend_from_slice(&cont[5..5 + take]);
                expected_seq = expected_seq.wrapping_add(1);
            }
            return Ok(out);
        }
    }

    fn init_channel(&mut self) -> Result<(), String> {
        let mut nonce = [0u8; 8];
        rand::fill(&mut nonce);
        self.cid = [0xFF, 0xFF, 0xFF, 0xFF];
        self.send_msg(CTAPHID_INIT, &nonce)?;
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let rem = deadline
                .saturating_duration_since(Instant::now())
                .as_millis() as i32;
            if rem <= 0 {
                return Err("CTAPHID_INIT timed out".into());
            }
            let Some(pkt) = self.read_packet(rem.min(500))? else {
                continue;
            };
            if pkt[0..4] != [0xFF, 0xFF, 0xFF, 0xFF] || pkt[4] != CTAPHID_INIT {
                continue;
            }
            let len = u16::from_be_bytes([pkt[5], pkt[6]]) as usize;
            if len < 17 || pkt[7..15] != nonce {
                continue;
            }
            self.cid.copy_from_slice(&pkt[15..19]);
            self.fw_version = (pkt[20], pkt[21], pkt[22]);
            let caps = pkt[23];
            if (caps & 0x04) == 0 {
                return Err("security key does not support CTAP2 (FIDO2 CBOR)".into());
            }
            return Ok(());
        }
    }

    fn ctap2(&mut self, cmd: u8, cbor_payload: &[u8], timeout_secs: u64) -> Result<(u8, Vec<u8>), String> {
        let mut req = Vec::with_capacity(1 + cbor_payload.len());
        req.push(cmd);
        req.extend_from_slice(cbor_payload);
        self.send_msg(CTAPHID_CBOR, &req)?;
        let resp = self.recv_msg(CTAPHID_CBOR, timeout_secs)?;
        if resp.is_empty() {
            return Err("empty CTAP2 response".into());
        }
        Ok((resp[0], resp[1..].to_vec()))
    }
}

fn ctap2_err_text(code: u8) -> String {
    let name = match code {
        0x01 => "INVALID_COMMAND",
        0x02 => "INVALID_PARAMETER",
        0x11 => "CBOR_UNEXPECTED_TYPE",
        0x12 => "INVALID_CBOR",
        0x14 => "MISSING_PARAMETER",
        0x19 => "CREDENTIAL_EXCLUDED",
        0x27 => "OPERATION_DENIED (touch rejected or cancelled)",
        CTAP2_ERR_NO_CREDENTIALS => "NO_CREDENTIALS (wrong security key for this key file)",
        0x2F => "USER_ACTION_TIMEOUT (touch timed out)",
        CTAP2_ERR_PIN_INVALID => "PIN_INVALID (wrong FIDO2 PIN)",
        CTAP2_ERR_PIN_BLOCKED => "PIN_BLOCKED (FIDO2 PIN blocked)",
        CTAP2_ERR_PIN_AUTH_INVALID => "PIN_AUTH_INVALID",
        CTAP2_ERR_PIN_AUTH_BLOCKED => "PIN_AUTH_BLOCKED (replug security key and retry)",
        CTAP2_ERR_PIN_NOT_SET => "PIN_NOT_SET",
        CTAP2_ERR_PIN_REQUIRED => "PIN_REQUIRED (FIDO2 PIN required)",
        0x38 => "PIN_POLICY_VIOLATION",
        _ => "CTAP2_ERROR",
    };
    format!("{name} (0x{code:02x})")
}

/// Read-only query (`authenticatorGetInfo`) on one FIDO2 device. Changes NOTHING on the key.
pub fn get_device_info(dev: &Fido2DeviceEntry) -> Result<Fido2Info, String> {
    let mut ch = CtapHidChannel::open(&dev.path)?;
    let (status, body) = ch.ctap2(CTAP2_GET_INFO, &[], 5)?;
    if status != CTAP2_OK {
        return Err(format!("GetInfo failed: {}", ctap2_err_text(status)));
    }
    parse_get_info(&dev.path, &dev.name, ch.fw_version, &body)
}

fn parse_get_info(
    path: &str,
    name: &str,
    fw_version: (u8, u8, u8),
    body: &[u8],
) -> Result<Fido2Info, String> {
    let val = cbor_decode(body)?;
    let map = val.as_map().ok_or("GetInfo response is not a CBOR map")?;

    let versions = map_get_int(map, 1)
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_text().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();

    let extensions = map_get_int(map, 2)
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_text().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();

    let mut aaguid = [0u8; 16];
    if let Some(b) = map_get_int(map, 3).and_then(|v| v.as_bytes()) {
        if b.len() == 16 {
            aaguid.copy_from_slice(b);
        }
    }

    let mut options = BTreeMap::new();
    if let Some(om) = map_get_int(map, 4).and_then(|v| v.as_map()) {
        for (k, v) in om {
            if let (Some(ks), Some(bv)) = (k.as_text(), v.as_bool()) {
                options.insert(ks.to_string(), bv);
            }
        }
    }

    let max_msg_size = map_get_int(map, 5).and_then(|v| v.as_uint());
    let pin_protocols = map_get_int(map, 6)
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().filter_map(|x| x.as_uint()).collect())
        .unwrap_or_else(|| vec![1]);

    Ok(Fido2Info {
        path: path.to_string(),
        name: name.to_string(),
        fw_version,
        versions,
        extensions,
        aaguid,
        options,
        pin_protocols,
        max_msg_size,
    })
}

/// CTAP2 PIN/UV Auth Protocol 1 & 2 shared-secret state.
struct PinSharedSecret {
    protocol: u64,
    host_cose_key: CborVal,
    hmac_key: [u8; 32],
    aes_key: [u8; 32],
}

impl Drop for PinSharedSecret {
    fn drop(&mut self) {
        self.hmac_key.zeroize();
        self.aes_key.zeroize();
    }
}

impl PinSharedSecret {
    fn negotiate(ch: &mut CtapHidChannel, protocol: u64) -> Result<Self, String> {
        let req = cbor_encode(&CborVal::Map(vec![
            (CborVal::Uint(1), CborVal::Uint(protocol)),
            (CborVal::Uint(2), CborVal::Uint(2)), // subCommand 0x02 = getKeyAgreement
        ]));
        let (status, body) = ch.ctap2(CTAP2_CLIENT_PIN, &req, 5)?;
        if status != CTAP2_OK {
            return Err(format!("getKeyAgreement failed: {}", ctap2_err_text(status)));
        }
        let resp = cbor_decode(&body)?;
        let resp_map = resp.as_map().ok_or("getKeyAgreement response not map")?;
        let auth_cose = map_get_int(resp_map, 1)
            .and_then(|v| v.as_map())
            .ok_or("missing keyAgreement COSE key")?;
        let ax = map_get_int(auth_cose, -2)
            .and_then(|v| v.as_bytes())
            .ok_or("missing authenticator P-256 x")?;
        let ay = map_get_int(auth_cose, -3)
            .and_then(|v| v.as_bytes())
            .ok_or("missing authenticator P-256 y")?;
        if ax.len() != 32 || ay.len() != 32 {
            return Err("invalid authenticator P-256 coordinate length".into());
        }
        let mut peer_sec1 = [0u8; 65];
        peer_sec1[0] = 0x04;
        peer_sec1[1..33].copy_from_slice(ax);
        peer_sec1[33..65].copy_from_slice(ay);

        let rng = SystemRandom::new();
        let host_priv = EphemeralPrivateKey::generate(&ECDH_P256, &rng)
            .map_err(|_| "P-256 key generation failed")?;
        let host_pub = host_priv
            .compute_public_key()
            .map_err(|_| "P-256 pubkey failed")?;
        let pub_bytes = host_pub.as_ref();
        if pub_bytes.len() != 65 || pub_bytes[0] != 0x04 {
            return Err("unexpected P-256 public key format".into());
        }
        let host_cose_key = CborVal::Map(vec![
            (CborVal::Uint(1), CborVal::Uint(2)),   // kty = EC2
            (CborVal::Uint(3), CborVal::Neg(-25)),  // alg = ECDH-ES+HKDF-256
            (CborVal::Neg(-1), CborVal::Uint(1)),   // crv = P-256
            (CborVal::Neg(-2), CborVal::Bytes(pub_bytes[1..33].to_vec())),
            (CborVal::Neg(-3), CborVal::Bytes(pub_bytes[33..65].to_vec())),
        ]);

        let peer_pk = UnparsedPublicKey::new(&ECDH_P256, &peer_sec1);
        let z: Vec<u8> = agreement::agree_ephemeral(
            host_priv,
            peer_pk,
            "ECDH P-256 failed",
            |secret| Ok(secret.to_vec()),
        )?;

        let (hmac_key, aes_key) = if protocol == 2 {
            let hk = Hkdf::<Sha256>::new(Some(&[0u8; 32]), &z);
            let mut hk_out = [0u8; 32];
            let mut ak_out = [0u8; 32];
            hk.expand(b"CTAP2 HMAC key", &mut hk_out)
                .map_err(|_| "CTAP2 HKDF hmac key failed")?;
            hk.expand(b"CTAP2 AES key", &mut ak_out)
                .map_err(|_| "CTAP2 HKDF aes key failed")?;
            (hk_out, ak_out)
        } else {
            let mut d = Sha256::new();
            d.update(&z);
            let k: [u8; 32] = d.finalize().into();
            (k, k)
        };
        let mut z_mut = z;
        z_mut.zeroize();

        Ok(Self {
            protocol,
            host_cose_key,
            hmac_key,
            aes_key,
        })
    }

    fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>, String> {
        if plaintext.len() % 16 != 0 {
            return Err("CTAP2 AES-CBC plaintext must be a multiple of 16 bytes".into());
        }
        let uk = UnboundCipherKey::new(&AES_256, &self.aes_key)
            .map_err(|_| "AES-256 key init failed")?;
        let enc = EncryptingKey::cbc(uk).map_err(|_| "AES-256-CBC init failed")?;
        let mut iv = [0u8; 16];
        if self.protocol == 2 {
            rand::fill(&mut iv);
        }
        let mut ct = plaintext.to_vec();
        enc.less_safe_encrypt(&mut ct, EncryptionContext::Iv128(FixedLength::from(iv)))
            .map_err(|_| "AES-256-CBC encrypt failed")?;
        if self.protocol == 2 {
            let mut out = Vec::with_capacity(16 + ct.len());
            out.extend_from_slice(&iv);
            out.extend_from_slice(&ct);
            Ok(out)
        } else {
            Ok(ct)
        }
    }

    fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>, String> {
        let (iv, mut buf) = if self.protocol == 2 {
            if ciphertext.len() < 32 || (ciphertext.len() - 16) % 16 != 0 {
                return Err("invalid CTAP2 proto-2 ciphertext length".into());
            }
            let mut iv = [0u8; 16];
            iv.copy_from_slice(&ciphertext[..16]);
            (iv, ciphertext[16..].to_vec())
        } else {
            if ciphertext.is_empty() || ciphertext.len() % 16 != 0 {
                return Err("invalid CTAP2 proto-1 ciphertext length".into());
            }
            ([0u8; 16], ciphertext.to_vec())
        };
        let uk = UnboundCipherKey::new(&AES_256, &self.aes_key)
            .map_err(|_| "AES-256 key init failed")?;
        let dec = DecryptingKey::cbc(uk).map_err(|_| "AES-256-CBC init failed")?;
        dec.decrypt(&mut buf, DecryptionContext::Iv128(FixedLength::from(iv)))
            .map_err(|_| "AES-256-CBC decrypt failed")?;
        Ok(buf)
    }

    fn authenticate(&self, msg: &[u8]) -> Vec<u8> {
        let key = lc_hmac::Key::new(lc_hmac::HMAC_SHA256, &self.hmac_key);
        let tag = lc_hmac::sign(&key, msg);
        if self.protocol == 2 {
            tag.as_ref().to_vec()
        } else {
            tag.as_ref()[..16].to_vec()
        }
    }
}

fn pin_token_authenticate(protocol: u64, pin_token: &[u8], msg: &[u8]) -> Vec<u8> {
    let key = lc_hmac::Key::new(lc_hmac::HMAC_SHA256, pin_token);
    let tag = lc_hmac::sign(&key, msg);
    if protocol == 2 {
        tag.as_ref().to_vec()
    } else {
        tag.as_ref()[..16].to_vec()
    }
}

fn get_pin_token(
    ch: &mut CtapHidChannel,
    info: &Fido2Info,
    pin: &str,
    permissions: u64,
    rp_id: &str,
) -> Result<(u64, Vec<u8>), String> {
    let proto = info.preferred_pin_protocol();
    let ss = PinSharedSecret::negotiate(ch, proto)?;
    let mut pin_hash = Sha256::digest(pin.as_bytes());
    let pin_hash_enc = ss.encrypt(&pin_hash[..16])?;
    pin_hash.zeroize();

    // Prefer CTAP 2.1 getPinUvAuthTokenUsingPinWithPermissions (0x09) if supported;
    // otherwise fall back to CTAP 2.0 getPinToken (0x05) for security keys that only support FIDO 2.0.
    let supports_21 = info.options.get("pinUvAuthToken").copied().unwrap_or(false)
        || info.versions.iter().any(|v| v == "FIDO_2_1" || v == "FIDO_2_3");
    let (mut status, mut body) = if supports_21 {
        let req = cbor_encode(&CborVal::Map(vec![
            (CborVal::Uint(1), CborVal::Uint(proto)),
            (CborVal::Uint(2), CborVal::Uint(9)), // getPinUvAuthTokenUsingPinWithPermissions
            (CborVal::Uint(3), ss.host_cose_key.clone()),
            (CborVal::Uint(6), CborVal::Bytes(pin_hash_enc.clone())),
            (CborVal::Uint(9), CborVal::Uint(permissions)),
            (CborVal::Uint(10), CborVal::Text(rp_id.to_string())),
        ]));
        ch.ctap2(CTAP2_CLIENT_PIN, &req, 10)?
    } else {
        (0x01, Vec::new())
    };
    if !supports_21 || status == 0x01 || status == 0x02 {
        let req = cbor_encode(&CborVal::Map(vec![
            (CborVal::Uint(1), CborVal::Uint(proto)),
            (CborVal::Uint(2), CborVal::Uint(5)), // getPinToken
            (CborVal::Uint(3), ss.host_cose_key.clone()),
            (CborVal::Uint(6), CborVal::Bytes(pin_hash_enc)),
        ]));
        let r = ch.ctap2(CTAP2_CLIENT_PIN, &req, 10)?;
        status = r.0;
        body = r.1;
    }
    if status != CTAP2_OK {
        return Err(format!("PIN authentication failed: {}", ctap2_err_text(status)));
    }
    let resp = cbor_decode(&body)?;
    let map = resp.as_map().ok_or("ClientPIN response not a CBOR map")?;
    let enc_tok = map_get_int(map, 2)
        .and_then(|v| v.as_bytes())
        .ok_or("missing encrypted pinToken")?;
    let token = ss.decrypt(enc_tok)?;
    Ok((proto, token))
}

fn parse_make_cred_authdata(auth_data: &[u8]) -> Result<([u8; 16], Vec<u8>, bool), String> {
    if auth_data.len() < 37 {
        return Err("MakeCredential authData too short".into());
    }
    let flags = auth_data[32];
    if (flags & 0x40) == 0 {
        return Err("MakeCredential authData missing AT (attestedCredentialData) flag".into());
    }
    if auth_data.len() < 55 {
        return Err("MakeCredential authData truncated in attestedCredentialData".into());
    }
    let mut aaguid = [0u8; 16];
    aaguid.copy_from_slice(&auth_data[37..53]);
    let cred_len = u16::from_be_bytes([auth_data[53], auth_data[54]]) as usize;
    let cred_end = 55 + cred_len;
    if cred_end > auth_data.len() {
        return Err("MakeCredential credentialId truncated".into());
    }
    let cred_id = auth_data[55..cred_end].to_vec();

    let mut hmac_ok = false;
    if (flags & 0x80) != 0 {
        // Skip credentialPublicKey CBOR item, then decode extensions CBOR map
        let mut pos = cred_end;
        let _ = cbor_decode_at(auth_data, &mut pos, 0)?;
        if pos < auth_data.len() {
            let ext = cbor_decode_at(auth_data, &mut pos, 0)?;
            if let Some(em) = ext.as_map() {
                for (k, v) in em {
                    if k.as_text() == Some("hmac-secret") && v.as_bool() == Some(true) {
                        hmac_ok = true;
                    }
                }
            }
        }
    }
    Ok((aaguid, cred_id, hmac_ok))
}

fn select_device(explicit: Option<&Path>) -> Result<Fido2DeviceEntry, String> {
    if let Some(p) = explicit {
        let s = p.to_string_lossy().into_owned();
        return Ok(Fido2DeviceEntry {
            path: s.clone(),
            name: s,
        });
    }
    let devs = discover_fido2_devices();
    match devs.len() {
        0 => Err("no FIDO2 security key found under /dev/hidraw* (plug in your Nitrokey/YubiKey and check permissions)".into()),
        1 => Ok(devs.into_iter().next().unwrap()),
        n => {
            let list: Vec<String> = devs.iter().map(|d| format!("{} ({})", d.path, d.name)).collect();
            Err(format!(
                "found {n} FIDO2 keys ({}); unplug the others or pass --fido2-device PATH",
                list.join(", ")
            ))
        }
    }
}

const NO_PIN_NOW_REQUIRED_ERROR: &str = "this key file was made without a PIN, but the security key now always requires one; turn that setting off to use this file";

/// Return whether unlock must send a PIN. A file created without a PIN cannot be used
/// after the authenticator starts requiring UV.
fn unlock_uses_pin(meta_uv: bool, always_uv: bool) -> Result<bool, String> {
    if !meta_uv && always_uv {
        Err(NO_PIN_NOW_REQUIRED_ERROR.into())
    } else {
        Ok(meta_uv)
    }
}

/// Check the UV bit in CTAP2 authData against the mode recorded in the key file.
fn check_uv_flag(flags: u8, expected_uv: bool) -> Result<(), String> {
    let actual_uv = flags & 0x04 != 0;
    if actual_uv != expected_uv {
        return Err(format!(
            "FIDO2 authData UV flag mismatch (expected uv={expected_uv}, got uv={actual_uv})"
        ));
    }
    Ok(())
}

/// Enroll a non-resident (`rk: false`, zero slots used) FIDO2 `hmac-secret` credential on the
/// connected security key, then immediately exercise `hmac-secret` once to derive the 32-byte KEK.
pub fn enroll_hmac_secret<F>(
    explicit_dev: Option<&Path>,
    role_label: &str,
    mut prompt_pin: F,
) -> Result<(Fido2KeyMeta, [u8; 32], [u8; 32]), String>
where
    F: FnMut(&str) -> Result<String, String>,
{
    let dev = select_device(explicit_dev)?;
    let info = get_device_info(&dev)?;
    if !info.has_hmac_secret() {
        return Err(format!(
            "FIDO2 key {} ({}) does not support the 'hmac-secret' extension",
            info.name, info.path
        ));
    }
    if !info.client_pin_set() {
        eprintln!("This security key has no PIN: anyone holding both the key and this file can sign. Consider setting a PIN first.");
    }

    let mut ch = CtapHidChannel::open(&dev.path)?;
    let mut client_data_hash = [0u8; 32];
    rand::fill(&mut client_data_hash);

    let mut pin_val: Option<String> = None;
    let make_cred_once = |ch: &mut CtapHidChannel, pin_opt: Option<&str>| -> Result<(u8, Vec<u8>), String> {
        let mut user_id = [0u8; 16];
        rand::fill(&mut user_id);
        let mut entries = vec![
            (CborVal::Uint(1), CborVal::Bytes(client_data_hash.to_vec())),
            (
                CborVal::Uint(2),
                CborVal::Map(vec![
                    (CborVal::Text("id".into()), CborVal::Text(DEFAULT_RP_ID.into())),
                    (CborVal::Text("name".into()), CborVal::Text("ento".into())),
                ]),
            ),
            (
                CborVal::Uint(3),
                CborVal::Map(vec![
                    (CborVal::Text("id".into()), CborVal::Bytes(user_id.to_vec())),
                    (CborVal::Text("name".into()), CborVal::Text(role_label.into())),
                ]),
            ),
            (
                CborVal::Uint(4),
                CborVal::Array(vec![
                    CborVal::Map(vec![
                        (CborVal::Text("alg".into()), CborVal::Neg(-7)),
                        (CborVal::Text("type".into()), CborVal::Text("public-key".into())),
                    ]),
                    CborVal::Map(vec![
                        (CborVal::Text("alg".into()), CborVal::Neg(-8)),
                        (CborVal::Text("type".into()), CborVal::Text("public-key".into())),
                    ]),
                ]),
            ),
            (
                CborVal::Uint(6),
                CborVal::Map(vec![(CborVal::Text("hmac-secret".into()), CborVal::Bool(true))]),
            ),
            (
                CborVal::Uint(7),
                CborVal::Map(vec![(CborVal::Text("rk".into()), CborVal::Bool(false))]),
            ),
        ];
        if let Some(pin) = pin_opt {
            // Permission 0x01 = mc (MakeCredential)
            let (proto, mut tok) = get_pin_token(ch, &info, pin, 0x01, DEFAULT_RP_ID)?;
            let param = pin_token_authenticate(proto, &tok, &client_data_hash);
            tok.zeroize();
            entries.push((CborVal::Uint(8), CborVal::Bytes(param)));
            entries.push((CborVal::Uint(9), CborVal::Uint(proto)));
        }
        let req = cbor_encode(&CborVal::Map(entries));
        eprintln!("Creating non-resident FIDO2 credential on {} (no passkey slots used)...", info.name);
        ch.ctap2(CTAP2_MAKE_CREDENTIAL, &req, 30)
    };

    let (mut status, mut body) = if info.client_pin_set() || info.always_uv() {
        let pin = prompt_pin(&format!("FIDO2 PIN for {}", info.name))?;
        let r = make_cred_once(&mut ch, Some(&pin))?;
        pin_val = Some(pin);
        r
    } else {
        make_cred_once(&mut ch, None)?
    };

    if status == CTAP2_ERR_PIN_REQUIRED || status == CTAP2_ERR_PIN_AUTH_INVALID {
        let pin = prompt_pin(&format!("FIDO2 PIN for {}", info.name))?;
        let r = make_cred_once(&mut ch, Some(&pin))?;
        pin_val = Some(pin);
        status = r.0;
        body = r.1;
    }
    if status != CTAP2_OK {
        if let Some(mut p) = pin_val {
            p.zeroize();
        }
        return Err(format!("MakeCredential failed: {}", ctap2_err_text(status)));
    }

    let resp = cbor_decode(&body)?;
    let rmap = resp.as_map().ok_or("MakeCredential response not map")?;
    let auth_data = map_get_int(rmap, 2)
        .and_then(|v| v.as_bytes())
        .ok_or("MakeCredential missing authData")?;
    let uv = pin_val.is_some();
    let (aaguid, cred_id, hmac_ok) = parse_make_cred_authdata(auth_data)?;
    if let Err(e) = check_uv_flag(auth_data[32], uv) {
        if let Some(mut p) = pin_val {
            p.zeroize();
        }
        return Err(e);
    }
    if !hmac_ok {
        if let Some(mut p) = pin_val {
            p.zeroize();
        }
        return Err("security key did not enable hmac-secret on the new credential".into());
    }

    let meta = Fido2KeyMeta {
        rp_id: DEFAULT_RP_ID.to_string(),
        credential_id_hex: hex::encode(&cred_id),
        aaguid_hex: hex::encode(aaguid),
        device_name: info.name.clone(),
        uv,
    };
    let mut salt = [0u8; 32];
    rand::fill(&mut salt);

    // Close the MakeCredential HID channel before opening the confirmation GetAssertion channel.
    drop(ch);

    eprintln!("Confirming FIDO2 hmac-secret unlock on {}...", info.name);
    let kek = unlock_hmac_secret_on_device(&dev, &meta, &salt, |prompt| {
        if let Some(ref p) = pin_val {
            Ok(p.clone())
        } else {
            prompt_pin(prompt)
        }
    });
    if let Some(mut p) = pin_val {
        p.zeroize();
    }
    Ok((meta, salt, kek?))
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum KeyProbe {
    Match,
    NoMatch,
    Unsure,
}

fn choose_key(probes: &[KeyProbe]) -> Result<usize, String> {
    if let Some((index, _)) = probes
        .iter()
        .enumerate()
        .find(|(_, probe)| **probe == KeyProbe::Match)
    {
        return Ok(index);
    }
    if probes.len() == 1 && probes[0] == KeyProbe::Unsure {
        return Ok(0);
    }
    if probes.contains(&KeyProbe::Unsure) {
        return Err("can't tell which security key made this file; unplug the others or pass --fido2-device PATH".into());
    }
    Err("none of the connected security keys made this file".into())
}

/// Identify a credential without a PIN, extensions, or user presence.
fn probe_key(dev: &Fido2DeviceEntry, meta: &Fido2KeyMeta) -> KeyProbe {
    let cred_id = match hex::decode(&meta.credential_id_hex) {
        Ok(id) => id,
        Err(_) => return KeyProbe::Unsure,
    };
    let mut ch = match CtapHidChannel::open(&dev.path) {
        Ok(ch) => ch,
        Err(_) => return KeyProbe::Unsure,
    };
    let mut client_data_hash = [0u8; 32];
    rand::fill(&mut client_data_hash);
    let req = cbor_encode(&CborVal::Map(vec![
        (CborVal::Uint(1), CborVal::Text(meta.rp_id.clone())),
        (CborVal::Uint(2), CborVal::Bytes(client_data_hash.to_vec())),
        (
            CborVal::Uint(3),
            CborVal::Array(vec![CborVal::Map(vec![
                (CborVal::Text("id".into()), CborVal::Bytes(cred_id)),
                (CborVal::Text("type".into()), CborVal::Text("public-key".into())),
            ])]),
        ),
        (
            CborVal::Uint(5),
            CborVal::Map(vec![(CborVal::Text("up".into()), CborVal::Bool(false))]),
        ),
    ]));
    let (status, _) = match ch.ctap2(CTAP2_GET_ASSERTION, &req, 5) {
        Ok(response) => response,
        Err(_) => return KeyProbe::Unsure,
    };
    match status {
        CTAP2_OK => KeyProbe::Match,
        CTAP2_ERR_NO_CREDENTIALS => KeyProbe::NoMatch,
        _ => KeyProbe::Unsure,
    }
}

/// Unlock a FIDO2 `hmac-secret` key file by requesting a touch on the matching security key.
pub fn unlock_hmac_secret<F>(
    explicit_dev: Option<&Path>,
    meta: &Fido2KeyMeta,
    salt: &[u8; 32],
    prompt_pin: F,
) -> Result<[u8; 32], String>
where
    F: FnMut(&str) -> Result<String, String>,
{
    let candidates = if let Some(p) = explicit_dev {
        vec![Fido2DeviceEntry {
            path: p.to_string_lossy().into_owned(),
            name: p.to_string_lossy().into_owned(),
        }]
    } else {
        let devs = discover_fido2_devices();
        if devs.is_empty() {
            return Err("no FIDO2 security key found under /dev/hidraw* (plug in your security key)".into());
        }
        devs
    };

    let probes: Vec<KeyProbe> = candidates.iter().map(|dev| probe_key(dev, meta)).collect();
    let selected = choose_key(&probes)?;
    unlock_hmac_secret_on_device(&candidates[selected], meta, salt, prompt_pin)
}

fn unlock_hmac_secret_on_device<F>(
    dev: &Fido2DeviceEntry,
    meta: &Fido2KeyMeta,
    salt: &[u8; 32],
    mut prompt_pin: F,
) -> Result<[u8; 32], String>
where
    F: FnMut(&str) -> Result<String, String>,
{
    let cred_id = hex::decode(&meta.credential_id_hex)
        .map_err(|_| "corrupted fido2 credential_id_hex")?;
    let info = get_device_info(dev)?;
    if !info.has_hmac_secret() {
        return Err(format!("FIDO2 key {} does not support hmac-secret", info.name));
    }
    let proto = info.preferred_pin_protocol();

    let mut ch = CtapHidChannel::open(&dev.path)?;
    let mut client_data_hash = [0u8; 32];
    rand::fill(&mut client_data_hash);

    let do_assert = |ch: &mut CtapHidChannel, pin_opt: Option<&str>| -> Result<(u8, Vec<u8>, PinSharedSecret), String> {
        // Negotiate PIN token first so authenticators that rotate their keyAgreement key
        // after getPinUvAuthToken keep the hmac-secret shared secret valid for GetAssertion.
        let pin_auth = if let Some(pin) = pin_opt {
            // Permission 0x02 = ga (GetAssertion)
            let (p_proto, mut tok) = get_pin_token(ch, &info, pin, 0x02, &meta.rp_id)?;
            let param = pin_token_authenticate(p_proto, &tok, &client_data_hash);
            tok.zeroize();
            Some((param, p_proto))
        } else {
            None
        };

        let ss = PinSharedSecret::negotiate(ch, proto)?;
        let salt_enc = ss.encrypt(salt)?;
        let salt_auth = ss.authenticate(&salt_enc);

        let mut hs_map = vec![
            (CborVal::Uint(1), ss.host_cose_key.clone()),
            (CborVal::Uint(2), CborVal::Bytes(salt_enc)),
            (CborVal::Uint(3), CborVal::Bytes(salt_auth)),
        ];
        if proto == 2 {
            hs_map.push((CborVal::Uint(4), CborVal::Uint(2)));
        }

        let mut entries = vec![
            (CborVal::Uint(1), CborVal::Text(meta.rp_id.clone())),
            (CborVal::Uint(2), CborVal::Bytes(client_data_hash.to_vec())),
            (
                CborVal::Uint(3),
                CborVal::Array(vec![CborVal::Map(vec![
                    (CborVal::Text("id".into()), CborVal::Bytes(cred_id.clone())),
                    (CborVal::Text("type".into()), CborVal::Text("public-key".into())),
                ])]),
            ),
            (
                CborVal::Uint(4),
                CborVal::Map(vec![(
                    CborVal::Text("hmac-secret".into()),
                    CborVal::Map(hs_map),
                )]),
            ),
            (
                CborVal::Uint(5),
                CborVal::Map(vec![(CborVal::Text("up".into()), CborVal::Bool(true))]),
            ),
        ];

        if let Some((param, p_proto)) = pin_auth {
            entries.push((CborVal::Uint(6), CborVal::Bytes(param)));
            entries.push((CborVal::Uint(7), CborVal::Uint(p_proto)));
        }

        let req = cbor_encode(&CborVal::Map(entries));
        let (st, body) = ch.ctap2(CTAP2_GET_ASSERTION, &req, 30)?;
        Ok((st, body, ss))
    };

    let use_pin = unlock_uses_pin(meta.uv, info.always_uv())?;
    let assertion = if use_pin {
        let mut pin = prompt_pin(&format!("FIDO2 PIN for {}", info.name))?;
        let r = do_assert(&mut ch, Some(&pin));
        pin.zeroize();
        r
    } else {
        do_assert(&mut ch, None)
    };
    let (status, body, ss) = match assertion {
        Ok(v) => v,
        Err(e) if !meta.uv && e.contains("PIN_REQUIRED") => {
            return Err(NO_PIN_NOW_REQUIRED_ERROR.into());
        }
        Err(e) => return Err(e),
    };

    if status == CTAP2_ERR_PIN_REQUIRED && !meta.uv {
        return Err(NO_PIN_NOW_REQUIRED_ERROR.into());
    }
    if status != CTAP2_OK {
        let hint = if status == 0x02 {
            " (the security key may be out of memory; unplug it, plug it back in and try again)"
        } else {
            ""
        };
        return Err(format!(
            "FIDO2 GetAssertion failed: {}{hint}",
            ctap2_err_text(status)
        ));
    }

    let resp = cbor_decode(&body)?;
    let rmap = resp.as_map().ok_or("GetAssertion response not map")?;
    let auth_data = map_get_int(rmap, 2)
        .and_then(|v| v.as_bytes())
        .ok_or("GetAssertion missing authData")?;
    if auth_data.len() < 37 {
        return Err("GetAssertion authData too short".into());
    }
    let flags = auth_data[32];
    check_uv_flag(flags, meta.uv)?;
    if (flags & 0x01) == 0 {
        return Err("FIDO2 authenticator did not confirm user presence (UP=0)".into());
    }
    if (flags & 0x80) == 0 {
        return Err("FIDO2 authenticator did not return hmac-secret extension data".into());
    }

    let ext = cbor_decode(&auth_data[37..])?;
    let em = ext.as_map().ok_or("GetAssertion extensions not a CBOR map")?;
    let enc_out = em
        .iter()
        .find(|(k, _)| k.as_text() == Some("hmac-secret"))
        .and_then(|(_, v)| v.as_bytes())
        .ok_or("GetAssertion extensions missing hmac-secret output")?;

    let mut raw_secret = ss.decrypt(enc_out)?;
    if raw_secret.len() < 32 {
        raw_secret.zeroize();
        return Err("hmac-secret output shorter than 32 bytes".into());
    }

    let hk = Hkdf::<Sha256>::new(Some(salt), &raw_secret[..32]);
    raw_secret.zeroize();
    let mut kek = [0u8; 32];
    hk.expand(b"ento-fido2-hmac-v1", &mut kek)
        .map_err(|_| "HKDF expansion failed")?;
    Ok(kek)
}

// ---------- Minimal Canonical CBOR Encoder & Decoder (CTAP2 subset) ----------

#[derive(Debug, Clone, PartialEq, Eq)]
enum CborVal {
    Uint(u64),
    Neg(i64), // negative integer, e.g. -7
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<CborVal>),
    Map(Vec<(CborVal, CborVal)>),
    Bool(bool),
    Null,
}

impl CborVal {
    fn as_uint(&self) -> Option<u64> {
        match self {
            CborVal::Uint(n) => Some(*n),
            _ => None,
        }
    }
    fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            CborVal::Bytes(b) => Some(b),
            _ => None,
        }
    }
    fn as_text(&self) -> Option<&str> {
        match self {
            CborVal::Text(s) => Some(s),
            _ => None,
        }
    }
    fn as_bool(&self) -> Option<bool> {
        match self {
            CborVal::Bool(b) => Some(*b),
            _ => None,
        }
    }
    fn as_array(&self) -> Option<&[CborVal]> {
        match self {
            CborVal::Array(a) => Some(a),
            _ => None,
        }
    }
    fn as_map(&self) -> Option<&[(CborVal, CborVal)]> {
        match self {
            CborVal::Map(m) => Some(m),
            _ => None,
        }
    }
}

fn map_get_int(map: &[(CborVal, CborVal)], key: i64) -> Option<&CborVal> {
    let target = if key >= 0 {
        CborVal::Uint(key as u64)
    } else {
        CborVal::Neg(key)
    };
    map.iter().find(|(k, _)| *k == target).map(|(_, v)| v)
}

fn cbor_put_head(out: &mut Vec<u8>, major: u8, val: u64) {
    let m = major << 5;
    if val < 24 {
        out.push(m | (val as u8));
    } else if val <= 0xFF {
        out.push(m | 24);
        out.push(val as u8);
    } else if val <= 0xFFFF {
        out.push(m | 25);
        out.extend_from_slice(&(val as u16).to_be_bytes());
    } else if val <= 0xFFFF_FFFF {
        out.push(m | 26);
        out.extend_from_slice(&(val as u32).to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend_from_slice(&val.to_be_bytes());
    }
}

fn cbor_encode(val: &CborVal) -> Vec<u8> {
    let mut out = Vec::new();
    cbor_encode_into(val, &mut out);
    out
}

fn cbor_encode_into(val: &CborVal, out: &mut Vec<u8>) {
    match val {
        CborVal::Uint(n) => cbor_put_head(out, 0, *n),
        CborVal::Neg(n) => cbor_put_head(out, 1, (-1 - *n) as u64),
        CborVal::Bytes(b) => {
            cbor_put_head(out, 2, b.len() as u64);
            out.extend_from_slice(b);
        }
        CborVal::Text(s) => {
            cbor_put_head(out, 3, s.len() as u64);
            out.extend_from_slice(s.as_bytes());
        }
        CborVal::Array(a) => {
            cbor_put_head(out, 4, a.len() as u64);
            for item in a {
                cbor_encode_into(item, out);
            }
        }
        CborVal::Map(entries) => {
            // CTAP2 §6 canonical CBOR sorts map keys by shorter encoded byte length first,
            // then bytewise lexicographically (RFC 7049 §3.9).
            let mut enc_entries: Vec<(Vec<u8>, Vec<u8>)> = entries
                .iter()
                .map(|(k, v)| (cbor_encode(k), cbor_encode(v)))
                .collect();
            enc_entries.sort_by(|(ka, _), (kb, _)| ka.len().cmp(&kb.len()).then_with(|| ka.cmp(kb)));
            cbor_put_head(out, 5, enc_entries.len() as u64);
            for (k, v) in enc_entries {
                out.extend_from_slice(&k);
                out.extend_from_slice(&v);
            }
        }
        CborVal::Bool(false) => out.push(0xF4),
        CborVal::Bool(true) => out.push(0xF5),
        CborVal::Null => out.push(0xF6),
    }
}

const CBOR_MAX_DEPTH: usize = 8;

fn cbor_decode(data: &[u8]) -> Result<CborVal, String> {
    let mut pos = 0;
    cbor_decode_at(data, &mut pos, 0)
}

fn cbor_read_arg(data: &[u8], pos: &mut usize, addl: u8) -> Result<u64, String> {
    match addl {
        0..=23 => Ok(addl as u64),
        24 => {
            let end = pos.checked_add(1).filter(|&e| e <= data.len()).ok_or("CBOR EOF")?;
            let v = data[*pos] as u64;
            *pos = end;
            Ok(v)
        }
        25 => {
            let end = pos.checked_add(2).filter(|&e| e <= data.len()).ok_or("CBOR EOF")?;
            let v = u16::from_be_bytes([data[*pos], data[*pos + 1]]) as u64;
            *pos = end;
            Ok(v)
        }
        26 => {
            let end = pos.checked_add(4).filter(|&e| e <= data.len()).ok_or("CBOR EOF")?;
            let v = u32::from_be_bytes([data[*pos], data[*pos + 1], data[*pos + 2], data[*pos + 3]])
                as u64;
            *pos = end;
            Ok(v)
        }
        27 => {
            let end = pos.checked_add(8).filter(|&e| e <= data.len()).ok_or("CBOR EOF")?;
            let v = u64::from_be_bytes(data[*pos..end].try_into().unwrap());
            *pos = end;
            Ok(v)
        }
        _ => Err(format!("unsupported CBOR additional info {addl}")),
    }
}

fn cbor_decode_at(data: &[u8], pos: &mut usize, depth: usize) -> Result<CborVal, String> {
    if depth > CBOR_MAX_DEPTH {
        return Err("CBOR nesting limit exceeded".into());
    }
    if *pos >= data.len() {
        return Err("unexpected CBOR EOF".into());
    }
    let b = data[*pos];
    *pos += 1;
    let major = b >> 5;
    let addl = b & 0x1F;
    match major {
        0 => Ok(CborVal::Uint(cbor_read_arg(data, pos, addl)?)),
        1 => {
            let n = cbor_read_arg(data, pos, addl)?;
            let neg = i64::try_from(n)
                .ok()
                .and_then(|v| (-1i64).checked_sub(v))
                .ok_or_else(|| "CBOR negative integer overflow".to_string())?;
            Ok(CborVal::Neg(neg))
        }
        2 => {
            let len = usize::try_from(cbor_read_arg(data, pos, addl)?)
                .map_err(|_| "CBOR bytes length overflow")?;
            let end = pos
                .checked_add(len)
                .filter(|&e| e <= data.len())
                .ok_or("CBOR bytes EOF")?;
            let out = data[*pos..end].to_vec();
            *pos = end;
            Ok(CborVal::Bytes(out))
        }
        3 => {
            let len = usize::try_from(cbor_read_arg(data, pos, addl)?)
                .map_err(|_| "CBOR text length overflow")?;
            let end = pos
                .checked_add(len)
                .filter(|&e| e <= data.len())
                .ok_or("CBOR text EOF")?;
            let s = std::str::from_utf8(&data[*pos..end])
                .map_err(|_| "CBOR invalid UTF-8")?
                .to_string();
            *pos = end;
            Ok(CborVal::Text(s))
        }
        4 => {
            let len = usize::try_from(cbor_read_arg(data, pos, addl)?)
                .map_err(|_| "CBOR array length overflow")?;
            let rem = data.len().saturating_sub(*pos);
            if len > rem {
                return Err("CBOR array EOF".into());
            }
            let mut arr = Vec::with_capacity(len.min(256));
            for _ in 0..len {
                arr.push(cbor_decode_at(data, pos, depth + 1)?);
            }
            Ok(CborVal::Array(arr))
        }
        5 => {
            let len = usize::try_from(cbor_read_arg(data, pos, addl)?)
                .map_err(|_| "CBOR map length overflow")?;
            let rem = data.len().saturating_sub(*pos);
            if len > rem / 2 {
                return Err("CBOR map EOF".into());
            }
            let mut map = Vec::with_capacity(len.min(256));
            for _ in 0..len {
                let k = cbor_decode_at(data, pos, depth + 1)?;
                let v = cbor_decode_at(data, pos, depth + 1)?;
                map.push((k, v));
            }
            Ok(CborVal::Map(map))
        }
        6 => {
            // Skip CBOR semantic tag and decode inner value
            let _ = cbor_read_arg(data, pos, addl)?;
            cbor_decode_at(data, pos, depth + 1)
        }
        7 => match addl {
            20 => Ok(CborVal::Bool(false)),
            21 => Ok(CborVal::Bool(true)),
            22 | 23 => Ok(CborVal::Null),
            _ => Err(format!("unsupported CBOR simple value {addl}")),
        },
        _ => Err("invalid CBOR major type".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cbor_rejects_excessive_nesting_and_overflow_lengths() {
        // Depth 9 array exceeds CBOR_MAX_DEPTH (8)
        let mut deep_arr = vec![0x81u8; CBOR_MAX_DEPTH + 1];
        deep_arr.push(0x00);
        assert!(cbor_decode(&deep_arr).is_err());

        // Depth 9 semantic tags also exceed CBOR_MAX_DEPTH
        let mut deep_tags = vec![0xC0u8; CBOR_MAX_DEPTH + 1];
        deep_tags.push(0x00);
        assert!(cbor_decode(&deep_tags).is_err());

        // Depth 8 array is still accepted
        let mut ok_arr = vec![0x81u8; CBOR_MAX_DEPTH];
        ok_arr.push(0x00);
        assert!(cbor_decode(&ok_arr).is_ok());

        // Byte string / text string / array / map with length = u64::MAX must fail cleanly (no overflow/panic)
        for prefix in [0x5Bu8, 0x7Bu8, 0x9Bu8, 0xBBu8] {
            let mut bad = vec![prefix];
            bad.extend_from_slice(&u64::MAX.to_be_bytes());
            assert!(cbor_decode(&bad).is_err());
        }

        // Negative integer u64::MAX overflows i64 -> must fail cleanly
        let mut bad_neg = vec![0x3Bu8];
        bad_neg.extend_from_slice(&u64::MAX.to_be_bytes());
        assert!(cbor_decode(&bad_neg).is_err());
    }

    #[test]
    fn test_cbor_canonical_roundtrip_and_getinfo_parse() {
        // Test canonical key ordering (1, 3, -1, -2, -3 as in COSE P-256 key)
        let cose = CborVal::Map(vec![
            (CborVal::Neg(-3), CborVal::Bytes(vec![3u8; 32])),
            (CborVal::Uint(3), CborVal::Neg(-25)),
            (CborVal::Neg(-1), CborVal::Uint(1)),
            (CborVal::Uint(1), CborVal::Uint(2)),
            (CborVal::Neg(-2), CborVal::Bytes(vec![2u8; 32])),
        ]);
        let enc = cbor_encode(&cose);
        let dec = cbor_decode(&enc).unwrap();
        let dm = dec.as_map().unwrap();
        // Canonical order: Uint(1), Uint(3), Neg(-1), Neg(-2), Neg(-3)
        assert_eq!(dm[0].0, CborVal::Uint(1));
        assert_eq!(dm[1].0, CborVal::Uint(3));
        assert_eq!(dm[2].0, CborVal::Neg(-1));
        assert_eq!(dm[3].0, CborVal::Neg(-2));
        assert_eq!(dm[4].0, CborVal::Neg(-3));

        // Synthetic authenticatorGetInfo CBOR response (Nitrokey 3 style)
        let info_cbor = cbor_encode(&CborVal::Map(vec![
            (
                CborVal::Uint(1),
                CborVal::Array(vec![
                    CborVal::Text("FIDO_2_0".into()),
                    CborVal::Text("FIDO_2_1".into()),
                ]),
            ),
            (
                CborVal::Uint(2),
                CborVal::Array(vec![CborVal::Text("hmac-secret".into())]),
            ),
            (CborVal::Uint(3), CborVal::Bytes(vec![0xAB; 16])),
            (
                CborVal::Uint(4),
                CborVal::Map(vec![
                    (CborVal::Text("rk".into()), CborVal::Bool(true)),
                    (CborVal::Text("up".into()), CborVal::Bool(true)),
                    (CborVal::Text("clientPin".into()), CborVal::Bool(true)),
                ]),
            ),
            (CborVal::Uint(5), CborVal::Uint(2048)),
            (
                CborVal::Uint(6),
                CborVal::Array(vec![CborVal::Uint(2), CborVal::Uint(1)]),
            ),
        ]));
        let parsed = parse_get_info("/dev/hidraw0", "Nitrokey 3", (2, 0, 0), &info_cbor).unwrap();
        assert!(parsed.has_hmac_secret());
        assert!(parsed.client_pin_set());
        assert_eq!(parsed.preferred_pin_protocol(), 2);
        assert_eq!(parsed.aaguid, [0xAB; 16]);
        assert_eq!(parsed.max_msg_size, Some(2048));
    }

    #[test]
    fn test_fido_report_descriptor_detection() {
        let nk3_desc = [0x06, 0xD0, 0xF1, 0x09, 0x01, 0xA1, 0x01];
        assert!(is_fido_report_descriptor(&nk3_desc));
        let mouse_desc = [0x05, 0x01, 0x09, 0x02, 0xA1, 0x01];
        assert!(!is_fido_report_descriptor(&mouse_desc));
    }

    #[test]
    fn test_pin_shared_secret_proto1_and_proto2_crypto() {
        let salt = [0x42u8; 32];
        // Protocol 1: 0-IV AES-256-CBC (no IV prefix) + 16-byte HMAC-SHA256 tag
        let ss1 = PinSharedSecret {
            protocol: 1,
            host_cose_key: CborVal::Null,
            hmac_key: [0x11u8; 32],
            aes_key: [0x11u8; 32],
        };
        let ct1 = ss1.encrypt(&salt).unwrap();
        assert_eq!(ct1.len(), 32);
        assert_eq!(ss1.decrypt(&ct1).unwrap(), salt);
        assert_eq!(ss1.authenticate(&ct1).len(), 16);
        assert_eq!(pin_token_authenticate(1, &[0x99u8; 32], &salt).len(), 16);

        // Protocol 2: random 16-byte IV prepended + 32-byte HMAC-SHA256 tag
        let ss2 = PinSharedSecret {
            protocol: 2,
            host_cose_key: CborVal::Null,
            hmac_key: [0x22u8; 32],
            aes_key: [0x33u8; 32],
        };
        let ct2a = ss2.encrypt(&salt).unwrap();
        let ct2b = ss2.encrypt(&salt).unwrap();
        assert_eq!(ct2a.len(), 48); // 16-byte IV + 32-byte ciphertext
        assert_ne!(ct2a[..16], ct2b[..16]); // fresh random IV
        assert_eq!(ss2.decrypt(&ct2a).unwrap(), salt);
        assert_eq!(ss2.decrypt(&ct2b).unwrap(), salt);
        assert_eq!(ss2.authenticate(&ct2a).len(), 32);
        assert_eq!(pin_token_authenticate(2, &[0x99u8; 32], &salt).len(), 32);

        // Non-block-aligned plaintext must be rejected
        assert!(ss1.encrypt(&[1u8; 15]).is_err());
        assert!(ss2.decrypt(&[0u8; 16]).is_err());
    }

    #[test]
    fn test_parse_make_cred_authdata_variants() {
        let build_authdata = |flags: u8, hmac_val: Option<bool>| -> Vec<u8> {
            let mut ad = vec![0u8; 37];
            ad[32] = flags;
            ad.extend_from_slice(&[0xEE; 16]); // AAGUID
            let cred_id = b"cred-id-0123456789";
            ad.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
            ad.extend_from_slice(cred_id);
            // Dummy credentialPublicKey CBOR map
            ad.extend_from_slice(&cbor_encode(&CborVal::Map(vec![
                (CborVal::Uint(1), CborVal::Uint(2)),
                (CborVal::Uint(3), CborVal::Neg(-7)),
            ])));
            if let Some(h) = hmac_val {
                ad.extend_from_slice(&cbor_encode(&CborVal::Map(vec![(
                    CborVal::Text("hmac-secret".into()),
                    CborVal::Bool(h),
                )])));
            }
            ad
        };

        // AT (0x40) | ED (0x80) | UP (0x01) with hmac-secret: true
        let ok_ad = build_authdata(0xC1, Some(true));
        let (aaguid, cid, hmac_ok) = parse_make_cred_authdata(&ok_ad).unwrap();
        assert_eq!(aaguid, [0xEE; 16]);
        assert_eq!(cid, b"cred-id-0123456789");
        assert!(hmac_ok);

        // hmac-secret: false -> hmac_ok == false
        let false_ad = build_authdata(0xC1, Some(false));
        let (_, _, hmac_ok2) = parse_make_cred_authdata(&false_ad).unwrap();
        assert!(!hmac_ok2);

        // Missing AT flag -> error
        let no_at = build_authdata(0x01, None);
        assert!(parse_make_cred_authdata(&no_at).is_err());
    }

    #[test]
    fn test_unlock_pin_mode_decisions() {
        assert!(unlock_uses_pin(true, false).unwrap());
        assert!(unlock_uses_pin(true, true).unwrap());
        assert!(!unlock_uses_pin(false, false).unwrap());
        assert_eq!(
            unlock_uses_pin(false, true).unwrap_err(),
            NO_PIN_NOW_REQUIRED_ERROR
        );
    }

    #[test]
    fn test_uv_flag_match_and_mismatch() {
        assert!(check_uv_flag(0x04, true).is_ok());
        assert!(check_uv_flag(0x00, true).is_err());
        assert!(check_uv_flag(0x04, false).is_err());
        assert!(check_uv_flag(0x00, false).is_ok());
    }

    #[test]
    fn test_choose_key() {
        assert_eq!(
            choose_key(&[KeyProbe::NoMatch, KeyProbe::Match]).unwrap(),
            1
        );
        assert_eq!(
            choose_key(&[KeyProbe::Match, KeyProbe::Match]).unwrap(),
            0
        );
        assert_eq!(choose_key(&[KeyProbe::Unsure]).unwrap(), 0);
        assert_eq!(
            choose_key(&[KeyProbe::Unsure, KeyProbe::NoMatch]).unwrap_err(),
            "can't tell which security key made this file; unplug the others or pass --fido2-device PATH"
        );
        assert_eq!(
            choose_key(&[KeyProbe::NoMatch, KeyProbe::NoMatch]).unwrap_err(),
            "none of the connected security keys made this file"
        );
    }
}
