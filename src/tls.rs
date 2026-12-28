use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, aws_lc_rs, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as TlsError, ServerConfig, SignatureScheme, version};

use crate::crypto::{Hash, ed25519_public_from_seed, ed25519_sign};

/// Build a rustls CryptoProvider locked strictly to `X25519MLKEM768` (section 4 & 4.1).
pub fn pq_only_provider() -> Arc<CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
    Arc::new(provider)
}

/// Throwaway cert verifier: accepts any certificate chain because peer identity is verified via
/// `Auth` over `TLS-Exporter("ento auth", ...)` (section 4) or X25519 `Attach` (section 4.1).
/// Still verifies the TLS 1.3 handshake signature over the transcript.
#[derive(Debug)]
struct ThrowawayCertVerifier {
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for ThrowawayCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Build a TLS 1.3 `X25519MLKEM768`-only ClientConfig with no 0-RTT and throwaway cert acceptance.
pub fn build_client_config() -> Result<Arc<ClientConfig>, TlsError> {
    let provider = pq_only_provider();
    let mut cfg = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(ThrowawayCertVerifier { provider }))
        .with_no_client_auth();
    cfg.enable_early_data = false;
    Ok(Arc::new(cfg))
}

/// Build a TLS 1.3 `X25519MLKEM768`-only ServerConfig with no 0-RTT and a fresh throwaway Ed25519 cert.
pub fn build_server_config() -> Result<Arc<ServerConfig>, TlsError> {
    let (cert_der, key_der) = generate_throwaway_ed25519_cert();
    let provider = pq_only_provider();
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)?;
    cfg.max_early_data_size = 0;
    Ok(Arc::new(cfg))
}

/// Export 32-byte `TLS-Exporter("ento auth", empty, 32)` (section 4).
pub fn export_auth_binding(conn: &rustls::ConnectionCommon<impl rustls::SideData>) -> Result<[u8; 32], TlsError> {
    let mut out = [0u8; 32];
    conn.export_keying_material(&mut out, b"ento auth", Some(b""))?;
    Ok(out)
}

/// Export 32-byte `TLS-Exporter("ento relay", empty, 32)` (section 4.1).
pub fn export_relay_binding(conn: &rustls::ConnectionCommon<impl rustls::SideData>) -> Result<[u8; 32], TlsError> {
    let mut out = [0u8; 32];
    conn.export_keying_material(&mut out, b"ento relay", Some(b""))?;
    Ok(out)
}

/// Export `(tag[8], key[32])` from `TLS-Exporter("ento reflex", network, 40)` (section 4.1).
pub fn export_reflex(
    conn: &rustls::ConnectionCommon<impl rustls::SideData>,
    network: &Hash,
) -> Result<([u8; 8], [u8; 32]), TlsError> {
    let mut out = [0u8; 40];
    conn.export_keying_material(&mut out, b"ento reflex", Some(network))?;
    let tag: [u8; 8] = out[..8].try_into().unwrap();
    let key: [u8; 32] = out[8..40].try_into().unwrap();
    Ok((tag, key))
}

// --- Minimal DER generator for a throwaway self-signed Ed25519 X.509 v3 certificate ---

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + 4 + content.len());
    out.push(tag);
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xff) as u8);
    }
    out.extend_from_slice(content);
    out
}

fn der_seq(parts: &[&[u8]]) -> Vec<u8> {
    let mut inner = Vec::new();
    for p in parts {
        inner.extend_from_slice(p);
    }
    der_tlv(0x30, &inner)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut inner = Vec::with_capacity(1 + bytes.len());
    inner.push(0x00); // 0 unused bits
    inner.extend_from_slice(bytes);
    der_tlv(0x03, &inner)
}

/// Generate a fresh throwaway self-signed Ed25519 X.509 v3 certificate and PKCS#8 private key.
pub fn generate_throwaway_ed25519_cert() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let mut seed = [0u8; 32];
    rand::fill(&mut seed);
    let pub_key = ed25519_public_from_seed(&seed);

    // AlgorithmIdentifier for Ed25519: SEQUENCE { OID 1.3.101.112 }
    let oid_ed25519 = [0x06, 0x03, 0x2b, 0x65, 0x70];
    let alg_id = der_seq(&[&oid_ed25519]);

    // Version v3: [0] EXPLICIT INTEGER 2
    let version_v3 = der_tlv(0xa0, &der_tlv(0x02, &[0x02]));
    // Serial number: positive 8-byte integer
    let mut serial_bytes = [0u8; 8];
    rand::fill(&mut serial_bytes);
    serial_bytes[0] = (serial_bytes[0] & 0x7f) | 0x01;
    let serial = der_tlv(0x02, &serial_bytes);

    // Name: SEQUENCE { SET { SEQUENCE { OID 2.5.4.3 (CN), UTF8String "ento" } } }
    let oid_cn = [0x06, 0x03, 0x55, 0x04, 0x03];
    let cn_val = der_tlv(0x0c, b"ento");
    let atv = der_seq(&[&oid_cn, &cn_val]);
    let rdn = der_tlv(0x31, &atv);
    let name = der_seq(&[&rdn]);

    // Validity: 2020-01-01 to 2099-01-01 (GeneralizedTime)
    let not_before = der_tlv(0x18, b"20200101000000Z");
    let not_after = der_tlv(0x18, b"20990101000000Z");
    let validity = der_seq(&[&not_before, &not_after]);

    // SubjectPublicKeyInfo: SEQUENCE { alg_id, BIT STRING pub_key }
    let spki = der_seq(&[&alg_id, &der_bit_string(&pub_key)]);

    // TBSCertificate
    let tbs = der_seq(&[
        &version_v3,
        &serial,
        &alg_id,
        &name,
        &validity,
        &name,
        &spki,
    ]);

    let sig = ed25519_sign(&seed, &tbs);
    let cert_bytes = der_seq(&[&tbs, &alg_id, &der_bit_string(&sig)]);

    // PKCS#8 v1 PrivateKeyInfo: SEQUENCE { INTEGER 0, alg_id, OCTET STRING { OCTET STRING seed } }
    let pkcs8_ver = der_tlv(0x02, &[0x00]);
    let inner_seed = der_tlv(0x04, &seed);
    let priv_octet = der_tlv(0x04, &inner_seed);
    let pkcs8_bytes = der_seq(&[&pkcs8_ver, &alg_id, &priv_octet]);

    (
        CertificateDer::from(cert_bytes),
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8_bytes)),
    )
}
