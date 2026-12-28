use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv6Addr, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use rustls::ServerConnection;

use crate::blind_relay::{
    BlindRelayHub, RelayFrame, server_new_challenge, server_verify_attach, set_tcp_maxseg_1200,
};
use crate::fabric::FrameReader;
use crate::limits::{
    RELAY_LOGIN_TIMEOUT_SECS, RELAY_MAX_CONNECTIONS, RELAY_MAX_CONNECTIONS_PER_IP,
    RELAY_MAX_FRAME_BYTES, RELAY_PACKET_DROP_QUEUE_BYTES, SESSION_MAX_QUEUED_TX_BYTES,
};
use crate::tls::{build_server_config, export_relay_binding};

use super::{STOP_REQUESTED, install_stop_handlers, now_unix, poll_events};

/// Normalize a client IP for per-source rate limiting:
/// - IPv4 (and IPv4-mapped IPv6 `::ffff:a.b.c.d`) are counted per IPv4 address.
/// - Native IPv6 addresses are counted per `/64` prefix.
fn rate_limit_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                IpAddr::V4(v4)
            } else {
                let mut octets = v6.octets();
                octets[8..].fill(0);
                IpAddr::V6(Ipv6Addr::from(octets))
            }
        }
    }
}

/// Raise the process soft `RLIMIT_NOFILE` up to the hard limit and return the
/// effective maximum relay connection count that fits with FD headroom.
fn raise_nofile_and_compute_cap() -> usize {
    let mut rl = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) } != 0 {
        return RELAY_MAX_CONNECTIONS;
    }
    if rl.rlim_cur < rl.rlim_max {
        let raised = libc::rlimit {
            rlim_cur: rl.rlim_max,
            rlim_max: rl.rlim_max,
        };
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raised) } == 0 {
            rl.rlim_cur = rl.rlim_max;
        }
    }
    if rl.rlim_cur == libc::RLIM_INFINITY {
        return RELAY_MAX_CONNECTIONS;
    }
    let soft = usize::try_from(rl.rlim_cur).unwrap_or(usize::MAX);
    let headroom = if soft >= 128 { 64 } else { 16 };
    RELAY_MAX_CONNECTIONS.min(soft.saturating_sub(headroom).max(1))
}

/// Enforces blind-relay total and per-IP (or IPv6 `/64`) concurrent connection caps.
#[derive(Debug)]
pub struct RelayConnLimits {
    max_total: usize,
    max_per_ip: usize,
    total: usize,
    per_ip: BTreeMap<IpAddr, usize>,
}

impl Default for RelayConnLimits {
    fn default() -> Self {
        Self::new(RELAY_MAX_CONNECTIONS, RELAY_MAX_CONNECTIONS_PER_IP)
    }
}

impl RelayConnLimits {
    pub fn new(max_total: usize, max_per_ip: usize) -> Self {
        Self {
            max_total,
            max_per_ip,
            total: 0,
            per_ip: BTreeMap::new(),
        }
    }

    pub fn max_total(&self) -> usize {
        self.max_total
    }

    pub fn try_admit(&mut self, ip: IpAddr) -> bool {
        if self.total >= self.max_total {
            return false;
        }
        let key = rate_limit_key(ip);
        let count = self.per_ip.get(&key).copied().unwrap_or(0);
        if count >= self.max_per_ip {
            return false;
        }
        self.total += 1;
        *self.per_ip.entry(key).or_insert(0) += 1;
        true
    }

    pub fn release(&mut self, ip: IpAddr) {
        let key = rate_limit_key(ip);
        self.total = self.total.saturating_sub(1);
        if let Some(c) = self.per_ip.get_mut(&key) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                self.per_ip.remove(&key);
            }
        }
    }

    pub fn total(&self) -> usize {
        self.total
    }

    pub fn count_for_ip(&self, ip: IpAddr) -> usize {
        let key = rate_limit_key(ip);
        self.per_ip.get(&key).copied().unwrap_or(0)
    }
}

struct RelayClient {
    sid: u64,
    peer_ip: IpAddr,
    connected_at: Instant,
    stream: TcpStream,
    tls: ServerConnection,
    tx_buf: Vec<u8>,
    tx_off: usize,
    reader: FrameReader,
    challenge_priv: [u8; 32],
    challenge_pub: [u8; 32],
    hello_sent: bool,
    attached_key: Option<[u8; 32]>,
}

impl RelayClient {
    fn queued_tx_bytes(&self) -> usize {
        self.tx_buf.len().saturating_sub(self.tx_off)
    }

    /// Queue TLS plaintext, drain TLS ciphertext into `tx_buf`, and enforce `SESSION_MAX_QUEUED_TX_BYTES`.
    /// Returns `false` if the client must be closed (write error or output queue limit exceeded).
    fn queue_wire(&mut self, wire: &[u8]) -> bool {
        if self.queued_tx_bytes().saturating_add(wire.len()) > SESSION_MAX_QUEUED_TX_BYTES {
            return false;
        }
        if self.tls.writer().write_all(wire).is_err() {
            return false;
        }
        self.flush_tx()
    }

    /// Queue a relayed datagram packet. If at least `RELAY_PACKET_DROP_QUEUE_BYTES` is already
    /// queued for this client, drop the packet silently without disconnecting the session.
    /// Returns `false` only on an actual I/O or TLS error.
    fn queue_relayed_packet(&mut self, wire: &[u8]) -> bool {
        if self.queued_tx_bytes() >= RELAY_PACKET_DROP_QUEUE_BYTES {
            return self.flush_tx();
        }
        if self.tls.writer().write_all(wire).is_err() {
            return false;
        }
        self.flush_tx()
    }

    /// Drain TLS records into `tx_buf` and write non-blockingly to the TCP stream.
    /// Returns `false` if the client hit an error or exceeded `SESSION_MAX_QUEUED_TX_BYTES`.
    fn flush_tx(&mut self) -> bool {
        while self.tls.wants_write() {
            if self.tls.write_tls(&mut self.tx_buf).is_err() {
                return false;
            }
            if self.queued_tx_bytes() > SESSION_MAX_QUEUED_TX_BYTES {
                return false;
            }
        }
        while self.tx_off < self.tx_buf.len() {
            match self.stream.write(&self.tx_buf[self.tx_off..]) {
                Ok(0) => return false,
                Ok(n) => self.tx_off += n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => return false,
            }
        }
        if self.tx_off >= self.tx_buf.len() {
            self.tx_buf.clear();
            self.tx_off = 0;
        } else if self.tx_off > 65536 {
            self.tx_buf.drain(..self.tx_off);
            self.tx_off = 0;
        }
        self.queued_tx_bytes() <= SESSION_MAX_QUEUED_TX_BYTES
    }
}

/// Run a standalone stateless third-party blind TCP/TLS 1.3 relay (section 4.1).
pub fn run_blind_relay(listen_addr: &str) -> Result<(), String> {
    install_stop_handlers();
    let max_conns = raise_nofile_and_compute_cap();
    let listener = TcpListener::bind(listen_addr).map_err(|e| format!("bind {listen_addr}: {e}"))?;
    set_tcp_maxseg_1200(listener.as_raw_fd());
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    let tls_cfg = build_server_config().map_err(|e| format!("tls cfg: {e}"))?;
    println!("blind relay (TLS 1.3 X25519MLKEM768) listening on {listen_addr}");

    let mut hub = BlindRelayHub::default();
    let mut limits = RelayConnLimits::new(max_conns, RELAY_MAX_CONNECTIONS_PER_IP);
    let mut clients: BTreeMap<u64, RelayClient> = BTreeMap::new();
    let mut next_sid = 1u64;
    let mut last_gc = Instant::now();
    let mut accept_paused_until: Option<Instant> = None;

    while !STOP_REQUESTED.load(Ordering::SeqCst) {
        let now = now_unix();
        let now_inst = Instant::now();
        let mut did_work = false;

        if accept_paused_until.is_none_or(|until| now_inst >= until) {
            accept_paused_until = None;
            loop {
                match listener.accept() {
                    Ok((stream, peer_addr)) => {
                        did_work = true;
                        let peer_ip = peer_addr.ip();
                        if !limits.try_admit(peer_ip) {
                            drop(stream);
                            continue;
                        }
                        set_tcp_maxseg_1200(stream.as_raw_fd());
                        let _ = stream.set_nonblocking(true);
                        let _ = stream.set_nodelay(true);
                        let (ch_priv, hello) = server_new_challenge();
                        let sid = next_sid;
                        next_sid += 1;
                        let mut tls = ServerConnection::new(tls_cfg.clone()).unwrap();
                        tls.set_buffer_limit(Some(SESSION_MAX_QUEUED_TX_BYTES));
                        clients.insert(
                            sid,
                            RelayClient {
                                sid,
                                peer_ip,
                                connected_at: now_inst,
                                stream,
                                tls,
                                tx_buf: Vec::new(),
                                tx_off: 0,
                                reader: FrameReader::with_max_len(RELAY_MAX_FRAME_BYTES),
                                challenge_priv: ch_priv,
                                challenge_pub: hello.challenge,
                                hello_sent: false,
                                attached_key: None,
                            },
                        );
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if matches!(e.raw_os_error(), Some(libc::EMFILE | libc::ENFILE)) => {
                        accept_paused_until = Some(now_inst + Duration::from_secs(1));
                        break;
                    }
                    Err(_) => break,
                }
            }
        }

        let mut to_close: Vec<u64> = Vec::new();
        let mut routed: Vec<(u64, bool, Vec<u8>)> = Vec::new();
        let sids: Vec<u64> = clients.keys().copied().collect();

        for sid in sids {
            let c = clients.get_mut(&sid).unwrap();
            if c.attached_key.is_none()
                && now_inst.duration_since(c.connected_at)
                    >= Duration::from_secs(RELAY_LOGIN_TIMEOUT_SECS)
            {
                to_close.push(sid);
                continue;
            }

            match c.tls.read_tls(&mut c.stream) {
                Ok(0) => {
                    to_close.push(sid);
                    continue;
                }
                Ok(_) => {
                    did_work = true;
                    if c.tls.process_new_packets().is_err() {
                        to_close.push(sid);
                        continue;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(_) => {
                    to_close.push(sid);
                    continue;
                }
            }

            if !c.tls.is_handshaking() && !c.hello_sent {
                let hello = crate::types::RelayHello {
                    version: 1,
                    challenge: c.challenge_pub,
                };
                if let Ok(w) = RelayFrame::Hello(hello).to_wire() {
                    if !c.queue_wire(&w) {
                        to_close.push(sid);
                        continue;
                    }
                    c.hello_sent = true;
                }
            }

            let mut frame_failed = false;
            if !c.tls.is_handshaking() {
                let mut app = [0u8; 8192];
                loop {
                    match c.tls.reader().read(&mut app) {
                        Ok(0) => break,
                        Ok(n) => {
                            did_work = true;
                            c.reader.push(&app[..n]);
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(_) => {
                            frame_failed = true;
                            break;
                        }
                    }
                }
                if !frame_failed {
                    loop {
                        let body = match c.reader.next_body() {
                            Ok(Some(b)) => b,
                            Ok(None) => break,
                            Err(_) => {
                                frame_failed = true;
                                break;
                            }
                        };
                        let Ok(rf) = RelayFrame::from_body(&body) else {
                            frame_failed = true;
                            break;
                        };
                        match rf {
                            RelayFrame::Attach(att) => {
                                let Ok(exp) = export_relay_binding(&c.tls) else {
                                    frame_failed = true;
                                    break;
                                };
                                match server_verify_attach(
                                    &c.challenge_priv,
                                    &c.challenge_pub,
                                    &att,
                                    &exp,
                                ) {
                                    Ok(key) => {
                                        c.attached_key = Some(key);
                                        if let Some(old_sid) = hub.attach(key, c.sid, now) {
                                            if old_sid != c.sid {
                                                to_close.push(old_sid);
                                            }
                                        }
                                    }
                                    Err(_) => {
                                        frame_failed = true;
                                        break;
                                    }
                                }
                            }
                            RelayFrame::Packet(pkt) => {
                                if let Some(key) = c.attached_key {
                                    if let Some((dest_sid, out_pkt)) =
                                        hub.route(key, c.sid, pkt, now)
                                    {
                                        let is_keepalive = out_pkt.packet.is_empty();
                                        if let Ok(w) = RelayFrame::Packet(out_pkt).to_wire() {
                                            routed.push((dest_sid, is_keepalive, w));
                                        }
                                    }
                                } else {
                                    frame_failed = true;
                                    break;
                                }
                            }
                            RelayFrame::Hello(_) => {
                                frame_failed = true;
                                break;
                            }
                        }
                    }
                }
            }
            if frame_failed || !c.flush_tx() {
                to_close.push(sid);
            }
        }

        for (dest_sid, is_keepalive, wire) in routed {
            if let Some(dest) = clients.get_mut(&dest_sid) {
                let ok = if is_keepalive {
                    dest.queue_wire(&wire)
                } else {
                    dest.queue_relayed_packet(&wire)
                };
                if !ok {
                    to_close.push(dest_sid);
                }
            }
        }

        if last_gc.elapsed() >= Duration::from_secs(5) {
            last_gc = Instant::now();
            to_close.extend(hub.expire_idle(now));
        }

        for sid in to_close {
            if let Some(c) = clients.remove(&sid) {
                limits.release(c.peer_ip);
                if let Some(k) = c.attached_key {
                    hub.detach(&k, sid);
                }
            }
        }

        if !did_work {
            let mut pfds = Vec::with_capacity(1 + clients.len());
            if accept_paused_until.is_none_or(|until| Instant::now() >= until) {
                pfds.push((listener.as_raw_fd(), libc::POLLIN));
            }
            for c in clients.values() {
                let mut ev = libc::POLLIN;
                if c.tls.wants_write() || c.queued_tx_bytes() > 0 {
                    ev |= libc::POLLOUT;
                }
                pfds.push((c.stream.as_raw_fd(), ev));
            }
            poll_events(&pfds, 100);
        }
    }
    Ok(())
}
