use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

use rustls::ClientConnection;
use rustls::pki_types::ServerName;
use thiserror::Error;

use crate::codec::{CodecError, Decode, Decoder, Encode, Encoder, MAX_FRAME_BYTES};
use crate::crypto::{
    CryptoError, ct_eq, generate_x25519, relay_attach_mac, validate_x25519_pk, x25519_dh,
};
use crate::fabric::FrameReader;
use crate::limits::RELAY_MAX_FRAME_BYTES;
use crate::tls::{build_client_config, export_relay_binding};
use crate::types::{
    FRAME_RELAY_ATTACH, FRAME_RELAY_HELLO, FRAME_RELAY_PACKET, HostPort, RelayAttach, RelayHello,
    RelayPacket,
};

pub const RELAY_VERSION: u16 = 1;
pub const RELAY_CONNECT_TIMEOUT_SECS: u64 = 5;
pub const RELAY_KEEPALIVE_SECS: i64 = 10;
pub const RELAY_DEAD_SECS: i64 = 16;
pub const RELAY_IDLE_DROP_SECS: i64 = 60;

#[derive(Debug, Error)]
pub enum RelayError {
    #[error("codec error: {0}")]
    Codec(#[from] CodecError),
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("invalid relay frame length {0}")]
    InvalidFrameLen(usize),
    #[error("unknown relay frame type 0x{0:04x}")]
    UnknownFrameType(u16),
    #[error("unsupported relay version {0}")]
    UnsupportedVersion(u16),
    #[error("invalid Attach MAC")]
    BadAttachMac,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayFrame {
    Hello(RelayHello),
    Attach(RelayAttach),
    Packet(RelayPacket),
}

impl RelayFrame {
    pub fn to_wire(&self) -> Result<Vec<u8>, RelayError> {
        let mut payload = Encoder::new();
        let ftype = match self {
            RelayFrame::Hello(h) => {
                h.encode(&mut payload);
                FRAME_RELAY_HELLO
            }
            RelayFrame::Attach(a) => {
                a.encode(&mut payload);
                FRAME_RELAY_ATTACH
            }
            RelayFrame::Packet(p) => {
                p.encode(&mut payload);
                FRAME_RELAY_PACKET
            }
        };
        let pbytes = payload.into_bytes();
        let len = 2 + pbytes.len();
        if len > MAX_FRAME_BYTES {
            return Err(RelayError::InvalidFrameLen(len));
        }
        let mut out = Vec::with_capacity(4 + len);
        out.extend_from_slice(&(len as u32).to_be_bytes());
        out.extend_from_slice(&ftype.to_be_bytes());
        out.extend_from_slice(&pbytes);
        Ok(out)
    }

    pub fn from_body(body: &[u8]) -> Result<Self, RelayError> {
        if body.len() < 2 || body.len() > MAX_FRAME_BYTES {
            return Err(RelayError::InvalidFrameLen(body.len()));
        }
        let ftype = u16::from_be_bytes([body[0], body[1]]);
        let mut dec = Decoder::new(&body[2..]);
        let frame = match ftype {
            FRAME_RELAY_HELLO => RelayFrame::Hello(RelayHello::decode(&mut dec)?),
            FRAME_RELAY_ATTACH => RelayFrame::Attach(RelayAttach::decode(&mut dec)?),
            FRAME_RELAY_PACKET => RelayFrame::Packet(RelayPacket::decode(&mut dec)?),
            _ => return Err(RelayError::UnknownFrameType(ftype)),
        };
        dec.finish()?;
        Ok(frame)
    }
}

/// Client-side helper: verify `Hello` and construct `Attach` frame (section 4.1).
pub fn client_build_attach(
    hello: &RelayHello,
    client_wg_priv: &[u8; 32],
    client_wg_pub: &[u8; 32],
    tls_exporter: &[u8; 32],
) -> Result<RelayAttach, RelayError> {
    if hello.version != RELAY_VERSION {
        return Err(RelayError::UnsupportedVersion(hello.version));
    }
    validate_x25519_pk(&hello.challenge)?;
    let shared = x25519_dh(client_wg_priv, &hello.challenge)?;
    let mac = relay_attach_mac(&shared, client_wg_pub, &hello.challenge, tls_exporter);
    Ok(RelayAttach {
        key: *client_wg_pub,
        mac,
    })
}

/// Server-side helper: create a fresh `Hello` challenge keypair.
pub fn server_new_challenge() -> ([u8; 32], RelayHello) {
    let (priv_k, pub_k) = generate_x25519();
    (
        priv_k,
        RelayHello {
            version: RELAY_VERSION,
            challenge: pub_k,
        },
    )
}

/// Server-side helper: verify client's `Attach` MAC (section 4.1).
pub fn server_verify_attach(
    challenge_priv: &[u8; 32],
    challenge_pub: &[u8; 32],
    attach: &RelayAttach,
    tls_exporter: &[u8; 32],
) -> Result<[u8; 32], RelayError> {
    validate_x25519_pk(&attach.key)?;
    let shared = x25519_dh(challenge_priv, &attach.key)?;
    let expected = relay_attach_mac(&shared, &attach.key, challenge_pub, tls_exporter);
    if !ct_eq(&attach.mac, &expected) {
        return Err(RelayError::BadAttachMac);
    }
    Ok(attach.key)
}

/// Stateless in-memory forwarding table for a third-party blind relay (section 4.1).
/// Holds zero ledger state, zero signing keys, and no Device records.
#[derive(Debug, Default)]
pub struct BlindRelayHub {
    /// Attached WireGuard public key -> (session_id, last_rx_time).
    attached: BTreeMap<[u8; 32], (u64, i64)>,
}

impl BlindRelayHub {
    pub fn attach(&mut self, key: [u8; 32], session_id: u64, now: i64) -> Option<u64> {
        // A new Attach replaces the old one (returning displaced session_id if any).
        self.attached.insert(key, (session_id, now)).map(|(old, _)| old)
    }

    pub fn detach(&mut self, key: &[u8; 32], session_id: u64) {
        if self.attached.get(key).is_some_and(|&(sid, _)| sid == session_id) {
            self.attached.remove(key);
        }
    }

    /// Route an incoming `Packet` from `sender_key` (session `sender_sid`).
    /// Returns `Some((dest_session_id, outbound_packet))` with `peer` rewritten to `sender_key`.
    /// A `Packet` to one's own key comes straight back (section 4.1 liveness ping!).
    pub fn route(
        &mut self,
        sender_key: [u8; 32],
        sender_sid: u64,
        pkt: RelayPacket,
        now: i64,
    ) -> Option<(u64, RelayPacket)> {
        if let Some(entry) = self.attached.get_mut(&sender_key) {
            if entry.0 != sender_sid {
                return None;
            }
            entry.1 = now;
        } else {
            return None;
        }
        let &(dest_sid, _) = self.attached.get(&pkt.peer)?;
        Some((
            dest_sid,
            RelayPacket {
                tunnel: pkt.tunnel,
                peer: sender_key,
                packet: pkt.packet,
            },
        ))
    }

    /// Drop clients that have sent nothing for > 60 s (section 4.1). Returns dropped session IDs.
    pub fn expire_idle(&mut self, now: i64) -> Vec<u64> {
        let mut dropped = Vec::new();
        self.attached.retain(|_, &mut (sid, last)| {
            if now - last > RELAY_IDLE_DROP_SECS {
                dropped.push(sid);
                false
            } else {
                true
            }
        });
        dropped
    }
}

/// Request TCP_MAXSEG <= 1200 on a socket (section 4.1: first TLS message fits smaller MTU paths).
pub fn set_tcp_maxseg_1200(fd: i32) {
    let mss: libc::c_int = 1200;
    unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_MAXSEG,
            (&mss as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
}

/// Non-blocking client session to a third-party blind TCP/TLS 1.3 relay (section 4.1).
pub struct BlindRelayClient {
    pub host_port: HostPort,
    stream: TcpStream,
    tcp_connected: bool,
    connect_started: Instant,
    tls: ClientConnection,
    reader: FrameReader,
    wg_priv: [u8; 32],
    wg_pub: [u8; 32],
    attached_sent: bool,
    confirmed: bool,
    last_rx: Instant,
    last_ping_sent: Option<Instant>,
}

impl BlindRelayClient {
    fn from_stream(
        host_port: HostPort,
        stream: TcpStream,
        tcp_connected: bool,
        wg_priv: [u8; 32],
        wg_pub: [u8; 32],
    ) -> Result<Self, String> {
        let tls_cfg = build_client_config().map_err(|e| format!("tls cfg: {e}"))?;
        let mut tls = ClientConnection::new(tls_cfg, ServerName::try_from("ento-relay").unwrap())
            .map_err(|e| format!("tls conn: {e}"))?;
        tls.set_buffer_limit(None);

        let now = Instant::now();
        Ok(Self {
            host_port,
            stream,
            tcp_connected,
            connect_started: now,
            tls,
            reader: FrameReader::with_max_len(RELAY_MAX_FRAME_BYTES),
            wg_priv,
            wg_pub,
            attached_sent: false,
            confirmed: false,
            last_rx: now,
            last_ping_sent: None,
        })
    }

    pub fn connect(
        host_port: HostPort,
        addr: SocketAddr,
        wg_priv: [u8; 32],
        wg_pub: [u8; 32],
    ) -> Result<Self, String> {
        let stream = crate::tun::connect_tcp_marked(addr, 2000)
            .map_err(|e| format!("connect blind relay {addr}: {e}"))?;
        Self::from_stream(host_port, stream, true, wg_priv, wg_pub)
    }

    /// Initiate a blind relay connection without blocking the caller; `pump()` completes
    /// the TCP connect (with a 5 s timeout), TLS handshake, `Attach`, and self-ping.
    pub fn connect_nonblocking(
        host_port: HostPort,
        addr: SocketAddr,
        wg_priv: [u8; 32],
        wg_pub: [u8; 32],
    ) -> Result<Self, String> {
        let (stream, tcp_connected) = crate::tun::connect_tcp_marked_nonblocking(addr)
            .map_err(|e| format!("connect blind relay {addr}: {e}"))?;
        Self::from_stream(host_port, stream, tcp_connected, wg_priv, wg_pub)
    }

    /// True once our `Attach` succeeded AND our self-addressed empty liveness `Packet` echoed back.
    pub fn is_confirmed(&self) -> bool {
        self.confirmed
    }

    /// True when the event loop should watch this socket for `POLLOUT`
    /// (TCP connect still in progress or TLS has ciphertext waiting to write).
    pub fn wants_write(&self) -> bool {
        !self.tcp_connected || self.tls.wants_write()
    }

    pub fn source(&self) -> crate::sys::Source {
        crate::sys::source_of(&self.stream)
    }

    /// Send a `Packet` frame (`tunnel = 1` control or `2` data) to `peer_wg`.
    pub fn send_packet(&mut self, tunnel: u8, peer_wg: [u8; 32], packet: Vec<u8>) -> Result<(), String> {
        if !self.tcp_connected || !self.attached_sent {
            return Err("relay not yet attached".into());
        }
        let wire = RelayFrame::Packet(RelayPacket {
            tunnel,
            peer: peer_wg,
            packet,
        })
        .to_wire()
        .map_err(|e| format!("encode relay packet: {e}"))?;
        self.tls
            .writer()
            .write_all(&wire)
            .map_err(|e| format!("relay tls write: {e}"))?;
        self.flush_tls()
    }

    fn flush_tls(&mut self) -> Result<(), String> {
        loop {
            match self.tls.write_tls(&mut self.stream) {
                Ok(0) => break,
                Ok(_) => {
                    if !self.tls.wants_write() {
                        break;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(format!("relay tcp write: {e}")),
            }
        }
        Ok(())
    }

    /// Pump TCP <-> TLS, handle `Hello`/`Attach`/self-ping/keepalive/dead-timeout,
    /// and return received non-empty `RelayPacket`s.
    pub fn pump(&mut self) -> Result<Vec<RelayPacket>, String> {
        if !self.tcp_connected {
            if self.connect_started.elapsed() >= Duration::from_secs(RELAY_CONNECT_TIMEOUT_SECS) {
                return Err("blind relay tcp connect timed out".into());
            }
            match crate::tun::check_tcp_connect_ready(self.stream.as_raw_fd()) {
                Ok(false) => return Ok(Vec::new()),
                Ok(true) => {
                    self.tcp_connected = true;
                    self.last_rx = Instant::now();
                }
                Err(e) => return Err(format!("blind relay tcp connect failed: {e}")),
            }
        }
        if self.last_rx.elapsed() >= Duration::from_secs(RELAY_DEAD_SECS as u64) {
            return Err("blind relay timed out (16 s without frame)".into());
        }

        // Flush any queued TLS handshake / application bytes
        self.flush_tls()?;

        // Read incoming TCP bytes into TLS and drain plaintext immediately
        loop {
            match self.tls.read_tls(&mut self.stream) {
                Ok(0) => return Err("blind relay closed connection".into()),
                Ok(_) => {
                    self.tls
                        .process_new_packets()
                        .map_err(|e| format!("relay tls process: {e}"))?;
                    if !self.tls.is_handshaking() {
                        let mut app = [0u8; 16384];
                        loop {
                            match self.tls.reader().read(&mut app) {
                                Ok(0) => break,
                                Ok(n) => self.reader.push(&app[..n]),
                                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                                Err(e) => return Err(format!("relay plaintext read: {e}")),
                            }
                        }
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(format!("relay tcp read: {e}")),
            }
        }

        let mut packets = Vec::new();
        while let Some(body) = self
            .reader
            .next_body()
            .map_err(|e| format!("relay frame: {e}"))?
        {
            self.last_rx = Instant::now();
            let rf = RelayFrame::from_body(&body).map_err(|e| format!("relay decode: {e}"))?;
            match rf {
                RelayFrame::Hello(hello) => {
                    if self.attached_sent {
                        return Err("unexpected duplicate Hello".into());
                    }
                    let exp = export_relay_binding(&self.tls)
                        .map_err(|e| format!("relay exporter: {e}"))?;
                    let attach = client_build_attach(&hello, &self.wg_priv, &self.wg_pub, &exp)
                        .map_err(|e| format!("build attach: {e}"))?;
                    let wire = RelayFrame::Attach(attach)
                        .to_wire()
                        .map_err(|e| format!("encode attach: {e}"))?;
                    self.tls
                        .writer()
                        .write_all(&wire)
                        .map_err(|e| format!("write attach: {e}"))?;
                    self.attached_sent = true;

                    // Send empty self-Packet immediately to confirm attachment (section 4.1)
                    let ping = RelayFrame::Packet(RelayPacket {
                        tunnel: 1,
                        peer: self.wg_pub,
                        packet: Vec::new(),
                    })
                    .to_wire()
                    .map_err(|e| format!("encode self-ping: {e}"))?;
                    self.tls
                        .writer()
                        .write_all(&ping)
                        .map_err(|e| format!("write self-ping: {e}"))?;
                    self.last_ping_sent = Some(Instant::now());
                }
                RelayFrame::Packet(pkt) => {
                    if pkt.packet.is_empty() {
                        if pkt.peer == self.wg_pub {
                            self.confirmed = true;
                        }
                        // Empty packets never go to WireGuard (section 4.1)
                    } else {
                        packets.push(pkt);
                    }
                }
                RelayFrame::Attach(_) => {
                    return Err("unexpected Attach from relay server".into());
                }
            }
        }

        // Send liveness self-Packet after 10 s without a frame (section 4.1)
        if self.attached_sent
            && self.last_rx.elapsed() >= Duration::from_secs(RELAY_KEEPALIVE_SECS as u64)
            && self
                .last_ping_sent
                .is_none_or(|t| t.elapsed() >= Duration::from_secs(2))
        {
            let ping = RelayFrame::Packet(RelayPacket {
                tunnel: 1,
                peer: self.wg_pub,
                packet: Vec::new(),
            })
            .to_wire()
            .map_err(|e| format!("encode keepalive: {e}"))?;
            self.tls
                .writer()
                .write_all(&ping)
                .map_err(|e| format!("write keepalive: {e}"))?;
            self.last_ping_sent = Some(Instant::now());
        }

        self.flush_tls()?;
        Ok(packets)
    }
}
