use std::io::{Read, Write};
use std::sync::Arc;

use ento::tls::{
    build_client_config, build_server_config, export_auth_binding, export_reflex,
    export_relay_binding,
};
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, NamedGroup, ServerConnection, version};

fn drive_handshake(client: &mut ClientConnection, server: &mut ServerConnection) -> Result<(), rustls::Error> {
    let mut c2s = Vec::new();
    let mut s2c = Vec::new();
    for _ in 0..32 {
        c2s.clear();
        client.write_tls(&mut c2s).unwrap();
        if !c2s.is_empty() {
            let mut slice = c2s.as_slice();
            server.read_tls(&mut slice).unwrap();
            server.process_new_packets()?;
        }

        s2c.clear();
        server.write_tls(&mut s2c).unwrap();
        if !s2c.is_empty() {
            let mut slice = s2c.as_slice();
            client.read_tls(&mut slice).unwrap();
            client.process_new_packets()?;
        }

        if !client.is_handshaking() && !server.is_handshaking() {
            return Ok(());
        }
    }
    panic!("TLS handshake did not complete");
}

#[test]
fn test_tls13_x25519mlkem768_only_and_exporters() {
    let client_cfg = build_client_config().unwrap();
    let server_cfg = build_server_config().unwrap();

    let sni = ServerName::try_from("ento").unwrap();
    let mut client = ClientConnection::new(client_cfg, sni).unwrap();
    let mut server = ServerConnection::new(server_cfg.clone()).unwrap();

    drive_handshake(&mut client, &mut server).unwrap();

    // Confirm negotiated key exchange is strictly X25519MLKEM768.
    assert_eq!(
        client.negotiated_key_exchange_group().unwrap().name(),
        NamedGroup::X25519MLKEM768
    );
    assert_eq!(
        server.negotiated_key_exchange_group().unwrap().name(),
        NamedGroup::X25519MLKEM768
    );

    // Confirm TLS-Exporters match identically on both ends and differ across labels/contexts.
    let c_auth = export_auth_binding(&client).unwrap();
    let s_auth = export_auth_binding(&server).unwrap();
    assert_eq!(c_auth, s_auth);

    let c_relay = export_relay_binding(&client).unwrap();
    let s_relay = export_relay_binding(&server).unwrap();
    assert_eq!(c_relay, s_relay);
    assert_ne!(c_auth, c_relay);

    let net = [0x42u8; 48];
    let c_ref = export_reflex(&client, &net).unwrap();
    let s_ref = export_reflex(&server, &net).unwrap();
    assert_eq!(c_ref, s_ref);

    // Confirm application bytes cross cleanly.
    client.writer().write_all(b"ping-ento").unwrap();
    let mut wire = Vec::new();
    client.write_tls(&mut wire).unwrap();
    server.read_tls(&mut wire.as_slice()).unwrap();
    server.process_new_packets().unwrap();
    let mut got = [0u8; 9];
    server.reader().read_exact(&mut got).unwrap();
    assert_eq!(&got, b"ping-ento");

    // Confirm a plain-X25519-only client is REFUSED by our X25519MLKEM768-only server!
    let mut x25519_provider = aws_lc_rs::default_provider();
    x25519_provider.kx_groups = vec![aws_lc_rs::kx_group::X25519];
    let x25519_provider = Arc::new(x25519_provider);
    let plain_client_cfg = ClientConfig::builder_with_provider(x25519_provider)
        .with_protocol_versions(&[&version::TLS13])
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    let mut plain_client = ClientConnection::new(
        Arc::new(plain_client_cfg),
        ServerName::try_from("ento").unwrap(),
    )
    .unwrap();
    let mut server2 = ServerConnection::new(server_cfg).unwrap();
    assert!(
        drive_handshake(&mut plain_client, &mut server2).is_err(),
        "plain X25519 client must be refused by X25519MLKEM768-only server"
    );
}
