use std::io::{Read, Write};

use ento::crypto::{generate_x25519, hash_labeled};
use ento::tls::{build_client_config, build_server_config, export_auth_binding};
use ento::wg::{
    ControlNet, WG_DATA_MTU, WgEngine, WgEvent, control_any_node_ip, control_device_ip,
    control_joiner_ip,
};
use rustls::pki_types::ServerName;
use rustls::{ClientConnection, NamedGroup, ServerConnection};

fn dummy_v4_pkt(payload: &[u8]) -> Vec<u8> {
    let total = 20 + payload.len();
    let mut pkt = vec![0u8; total];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    pkt[12..16].copy_from_slice(&[100, 111, 0, 1]);
    pkt[16..20].copy_from_slice(&[100, 111, 0, 2]);
    pkt[20..].copy_from_slice(payload);
    pkt
}

#[test]
fn test_wg_psk_mismatch_live_rotation_and_silent_unknown_drop() {
    let (priv_a, pub_a) = generate_x25519();
    let (priv_b, pub_b) = generate_x25519();
    let (priv_stranger, _pub_stranger) = generate_x25519();

    let mut a = WgEngine::new(priv_a, WG_DATA_MTU);
    let mut b = WgEngine::new(priv_b, WG_DATA_MTU);
    let mut stranger = WgEngine::new(priv_stranger, WG_DATA_MTU);

    // 1. Unknown peer gets ZERO response (silent drop)
    stranger.add_peer(pub_b, None, None);
    let s_init = stranger.initiate_handshake(&pub_b).unwrap();
    assert!(b.decapsulate(&s_init).is_empty(), "unknown key must get no reply");

    // 2. Different random PSKs -> handshake fails, zero traffic passes!
    a.add_peer(pub_b, Some([0x11u8; 32]), None);
    b.add_peer(pub_a, Some([0x22u8; 32]), None);
    let init = a.initiate_handshake(&pub_b).unwrap();
    let resp_events = b.decapsulate(&init);
    // Responder sends handshake response (Noise IKpsk2 mixes PSK in msg 2!), then initiator rejects msg 2!
    let mut decrypted_by_b = Vec::new();
    for ev in resp_events {
        if let WgEvent::Transmit { wg_packet, .. } = ev {
            let a_ev = a.decapsulate(&wg_packet);
            assert!(a_ev.is_empty(), "mismatched PSK must fail handshake response");
        }
    }
    assert!(decrypted_by_b.is_empty());

    // 3. Install matching PSK on both -> handshake succeeds & packets cross!
    let psk1 = [0xAAu8; 32];
    assert!(a.set_preshared_key(&pub_b, Some(psk1)));
    assert!(b.set_preshared_key(&pub_a, Some(psk1)));
    let init = a.initiate_handshake(&pub_b).unwrap();
    for ev in b.decapsulate(&init) {
        if let WgEvent::Transmit { wg_packet, .. } = ev {
            for ev2 in a.decapsulate(&wg_packet) {
                if let WgEvent::Transmit { wg_packet: ka, .. } = ev2 {
                    b.decapsulate(&ka);
                }
            }
        }
    }

    let wire1 = a.encapsulate(&pub_b, &dummy_v4_pkt(b"hello-wg")).unwrap();
    for ev in b.decapsulate(&wire1) {
        if let WgEvent::Decrypted { ip_packet, .. } = ev {
            decrypted_by_b.push(ip_packet);
        }
    }
    assert_eq!(decrypted_by_b.len(), 1);
    assert_eq!(&decrypted_by_b[0][20..], b"hello-wg");

    // 4. Live PSK rotation on A ONLY (section 5 step 7: never tears down existing session!)
    let psk2 = [0xBBu8; 32];
    assert!(a.set_preshared_key(&pub_b, Some(psk2)));
    let wire2 = a.encapsulate(&pub_b, &dummy_v4_pkt(b"still-alive")).unwrap();
    let mut got2 = Vec::new();
    for ev in b.decapsulate(&wire2) {
        if let WgEvent::Decrypted { ip_packet, .. } = ev {
            got2.push(ip_packet);
        }
    }
    assert_eq!(got2.len(), 1, "active session must keep carrying traffic during PSK mismatch");
    assert_eq!(&got2[0][20..], b"still-alive");

    // 5. Install psk2 on B and rekey -> new session passes traffic cleanly!
    assert!(b.set_preshared_key(&pub_a, Some(psk2)));
    let rekey = a.initiate_handshake(&pub_b).unwrap();
    for ev in b.decapsulate(&rekey) {
        if let WgEvent::Transmit { wg_packet, .. } = ev {
            for ev2 in a.decapsulate(&wg_packet) {
                if let WgEvent::Transmit { wg_packet: ka, .. } = ev2 {
                    b.decapsulate(&ka);
                }
            }
        }
    }
    let wire3 = a.encapsulate(&pub_b, &dummy_v4_pkt(b"after-rekey")).unwrap();
    let mut got3 = Vec::new();
    for ev in b.decapsulate(&wire3) {
        if let WgEvent::Decrypted { ip_packet, .. } = ev {
            got3.push(ip_packet);
        }
    }
    assert_eq!(got3.len(), 1);
    assert_eq!(&got3[0][20..], b"after-rekey");
}

#[test]
fn test_in_process_control_tunnel_tls13_pq_and_mtu_1280() {
    // Full section 4 stack: Joiner (fd00:0:0:2:<grant_id[:8]>) -> Node (fd00:0:0:3::)
    // over in-process WireGuard + smoltcp IPv6 TCP:1 + rustls TLS 1.3 (X25519MLKEM768)
    let (node_priv, node_pub) = generate_x25519();
    let (join_priv, join_pub) = generate_x25519();
    let grant_id = hash_labeled("key", b"test-grant-key");

    let node_ip = control_device_ip(1);
    let any_ip = control_any_node_ip();
    let join_ip = control_joiner_ip(&grant_id);

    let mut node_wg = WgEngine::new(node_priv, WG_DATA_MTU);
    let mut join_wg = WgEngine::new(join_priv, WG_DATA_MTU);
    node_wg.add_peer(join_pub, None, None);
    join_wg.add_peer(node_pub, None, None);

    let mut node_net = ControlNet::new(&[node_ip, any_ip]);
    node_net.allow_peer(join_pub, join_ip);
    let srv_sock = node_net.add_tcp_listener(any_ip);

    let mut join_net = ControlNet::new(&[join_ip]);
    join_net.set_any_node_peer(node_pub);
    let cli_sock = join_net.connect_tcp(any_ip, 40001);

    // Spoofed inner source IP from joiner must be refused!
    let mut spoof_v6 = vec![0u8; 60];
    spoof_v6[0] = 0x60; // IPv6
    spoof_v6[6] = 6; // TCP
    spoof_v6[8..24].copy_from_slice(&control_device_ip(99).octets());
    spoof_v6[24..40].copy_from_slice(&any_ip.octets());
    assert!(!node_net.inject_from_peer(&join_pub, spoof_v6));

    let mut tls_cli = ClientConnection::new(
        build_client_config().unwrap(),
        ServerName::try_from("ento").unwrap(),
    )
    .unwrap();
    let mut tls_srv = ServerConnection::new(build_server_config().unwrap()).unwrap();

    let mut max_wg_packet_len = 0usize;
    let mut now_ms = 0i64;
    let mut sent_app = false;
    let mut got_app = Vec::new();

    for _ in 0..80 {
        now_ms += 10;

        // Pump TLS <-> smoltcp TCP sockets
        if join_net.socket_mut(cli_sock).may_send() {
            let mut tmp = Vec::new();
            tls_cli.write_tls(&mut tmp).unwrap();
            if !tmp.is_empty() {
                join_net.socket_mut(cli_sock).send_slice(&tmp).unwrap();
            }
        }
        if node_net.socket_mut(srv_sock).may_recv() {
            let mut buf = [0u8; 4096];
            if let Ok(n) = node_net.socket_mut(srv_sock).recv_slice(&mut buf) {
                if n > 0 {
                    tls_srv.read_tls(&mut &buf[..n]).unwrap();
                    tls_srv.process_new_packets().unwrap();
                }
            }
        }
        if node_net.socket_mut(srv_sock).may_send() {
            let mut tmp = Vec::new();
            tls_srv.write_tls(&mut tmp).unwrap();
            if !tmp.is_empty() {
                node_net.socket_mut(srv_sock).send_slice(&tmp).unwrap();
            }
        }
        if join_net.socket_mut(cli_sock).may_recv() {
            let mut buf = [0u8; 4096];
            if let Ok(n) = join_net.socket_mut(cli_sock).recv_slice(&mut buf) {
                if n > 0 {
                    tls_cli.read_tls(&mut &buf[..n]).unwrap();
                    tls_cli.process_new_packets().unwrap();
                }
            }
        }

        // Once TLS handshake finishes, send application data across the control tunnel!
        if !tls_cli.is_handshaking() && !tls_srv.is_handshaking() {
            if !sent_app {
                tls_cli.writer().write_all(b"ento-control-ok").unwrap();
                sent_app = true;
            }
            let mut app = [0u8; 64];
            if let Ok(n) = tls_srv.reader().read(&mut app) {
                got_app.extend_from_slice(&app[..n]);
            }
        }

        // Pump smoltcp -> WireGuard -> WireGuard -> smoltcp (checking every WG packet fits 1280 MTU!)
        let mut to_node_wg: Vec<Vec<u8>> = Vec::new();
        for (peer, ip_pkt) in join_net.poll(now_ms) {
            if let Some(wg_pkt) = join_wg.encapsulate(&peer, &ip_pkt) {
                max_wg_packet_len = max_wg_packet_len.max(wg_pkt.len());
                to_node_wg.push(wg_pkt);
            }
        }
        let mut to_join_wg: Vec<Vec<u8>> = Vec::new();
        for wg_pkt in to_node_wg {
            for ev in node_wg.decapsulate(&wg_pkt) {
                match ev {
                    WgEvent::Decrypted { peer_pub, ip_packet } => {
                        assert!(node_net.inject_from_peer(&peer_pub, ip_packet));
                    }
                    WgEvent::Transmit { wg_packet, .. } => {
                        max_wg_packet_len = max_wg_packet_len.max(wg_packet.len());
                        to_join_wg.push(wg_packet);
                    }
                    WgEvent::CookieReply { .. } => {}
                }
            }
        }
        for (peer, ip_pkt) in node_net.poll(now_ms) {
            if let Some(wg_pkt) = node_wg.encapsulate(&peer, &ip_pkt) {
                max_wg_packet_len = max_wg_packet_len.max(wg_pkt.len());
                to_join_wg.push(wg_pkt);
            }
        }
        for wg_pkt in to_join_wg {
            for ev in join_wg.decapsulate(&wg_pkt) {
                match ev {
                    WgEvent::Decrypted { peer_pub, ip_packet } => {
                        assert!(join_net.inject_from_peer(&peer_pub, ip_packet));
                    }
                    WgEvent::Transmit { wg_packet, .. } => {
                        // Deliver keepalive/queued packets right back to node_wg
                        for ev2 in node_wg.decapsulate(&wg_packet) {
                            if let WgEvent::Decrypted { peer_pub, ip_packet } = ev2 {
                                assert!(node_net.inject_from_peer(&peer_pub, ip_packet));
                            }
                        }
                    }
                    WgEvent::CookieReply { .. } => {}
                }
            }
        }

        if got_app == b"ento-control-ok" {
            break;
        }
    }

    assert_eq!(got_app, b"ento-control-ok");
    assert_eq!(
        tls_cli.negotiated_key_exchange_group().unwrap().name(),
        NamedGroup::X25519MLKEM768
    );
    assert_eq!(
        export_auth_binding(&tls_cli).unwrap(),
        export_auth_binding(&tls_srv).unwrap()
    );
    // Max outer WireGuard UDP payload + 28 B IPv4/UDP header must fit 1280 B MTU!
    assert!(
        max_wg_packet_len + 28 <= 1280,
        "WG UDP packet ({max_wg_packet_len} + 28) exceeded 1280 MTU!"
    );
}

#[test]
fn test_control_net_reports_next_tcp_timer() {
    let (_, node_pub) = generate_x25519();
    let mut net = ControlNet::new(&[control_device_ip(2)]);
    net.set_any_node_peer(node_pub);
    assert_eq!(net.next_poll_ms(0), None, "no sockets: nothing to wake up for");

    net.connect_tcp(control_any_node_ip(), 40001);
    assert_eq!(net.next_poll_ms(0), Some(0), "SYN is due right away");
    assert_eq!(net.poll(0).len(), 1);

    // The SYN gets no answer: waking exactly when told must be enough to send it again.
    let wait = net.next_poll_ms(0).expect("retransmit timer");
    assert!(wait > 0, "a sent SYN must not keep the loop spinning");
    assert!(net.poll(wait as i64 - 1).is_empty());
    assert_eq!(net.poll(wait as i64).len(), 1);
}
