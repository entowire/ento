//! DNS inside a tunnel that an app provides: the system sends every question into the tunnel, to an
//! address of our network that no device has. ento answers names of the network, and asks the
//! system's own DNS servers about the others.

use std::io::{self, Read, Write};
use std::net::{Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::Duration;

use crate::crypto::{Hash, ula_ipv6};
use crate::dns::{NameTable, domain_for_net, handle_dns_query};
use crate::host::Host;
use crate::ledger::State;

const MAX_FORWARDED: usize = 64;
const SERVERS_TRIED: usize = 3;
const SERVER_TIMEOUT: Duration = Duration::from_secs(2);
const RCODE_REFUSED: u8 = 5;

/// `fd..:..:..:1::53`: inside the network's /48, but outside the /64 of its devices.
pub(super) fn dns_address(network: &Hash) -> Ipv6Addr {
    let mut s = ula_ipv6(network, 0x53).segments();
    s[3] = 1;
    s.into()
}

pub(super) struct TunnelDns {
    address: Ipv6Addr,
    domain: String,
    table: NameTable,
    head: Hash,
    host: Arc<dyn Host>,
    forwarded: Arc<AtomicUsize>,
    replies: Receiver<Vec<u8>>,
    reply_tx: Sender<Vec<u8>>,
    wake_rx: OwnedFd,
    wake_tx: Arc<OwnedFd>,
}

impl TunnelDns {
    pub(super) fn new(label: &str, state: &State, host: Arc<dyn Host>) -> Result<Self, String> {
        let domain = domain_for_net(label)?;
        let mut fds = [-1i32; 2];
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) } != 0 {
            return Err(format!("DNS pipe: {}", io::Error::last_os_error()));
        }
        let (wake_rx, wake_tx) =
            unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
        let (reply_tx, replies) = channel();
        Ok(Self {
            address: dns_address(&state.network),
            table: NameTable::from_state(state, &domain),
            domain,
            head: state.head,
            host,
            forwarded: Arc::new(AtomicUsize::new(0)),
            replies,
            reply_tx,
            wake_rx,
            wake_tx: Arc::new(wake_tx),
        })
    }

    pub(super) fn fd(&self) -> i32 {
        self.wake_rx.as_raw_fd()
    }

    /// Whether a packet from the tunnel is for this server, so for no device.
    pub(super) fn is_for_us(&self, packet: &[u8]) -> bool {
        packet.len() >= 40 && packet[0] >> 4 == 6 && packet[24..40] == self.address.octets()
    }

    /// Handles a packet for this server and returns the answer, if it is known already.
    pub(super) fn handle(&mut self, packet: &[u8], state: &State) -> Option<Vec<u8>> {
        if self.head != state.head {
            self.table = NameTable::from_state(state, &self.domain);
            self.head = state.head;
        }
        let (client, query) = parse_query(packet)?;
        let reply = handle_dns_query(&self.table, query)?;
        if reply.get(3).is_some_and(|b| b & 0x0f == RCODE_REFUSED) {
            self.forward(client, query.to_vec());
            return None;
        }
        Some(build_answer(self.address, client, &reply))
    }

    /// Answers of other servers that arrived, as packets for the tunnel.
    pub(super) fn take_replies(&mut self) -> Vec<Vec<u8>> {
        let mut drain = [0u8; 64];
        while unsafe { libc::read(self.fd(), drain.as_mut_ptr().cast(), drain.len()) } > 0 {}
        self.replies.try_iter().collect()
    }

    fn forward(&self, client: (Ipv6Addr, u16), query: Vec<u8>) {
        // Over the limit the question is dropped, and the system asks again.
        if self.forwarded.fetch_add(1, Ordering::SeqCst) >= MAX_FORWARDED {
            self.forwarded.fetch_sub(1, Ordering::SeqCst);
            return;
        }
        let (host, tx, wake) = (self.host.clone(), self.reply_tx.clone(), self.wake_tx.clone());
        let (address, forwarded) = (self.address, self.forwarded.clone());
        let spawned = std::thread::Builder::new().name("ento-dns".into()).spawn(move || {
            let reply = host
                .dns_servers()
                .into_iter()
                .take(SERVERS_TRIED)
                .find_map(|server| ask(server, &query).ok());
            if let Some(reply) = reply {
                let _ = tx.send(build_answer(address, client, &reply));
                let one = 1u8;
                unsafe { libc::write(wake.as_raw_fd(), (&one as *const u8).cast(), 1) };
            }
            forwarded.fetch_sub(1, Ordering::SeqCst);
        });
        if spawned.is_err() {
            self.forwarded.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

/// Asks one server: over UDP, and over TCP if the answer is too long for that.
fn ask(server: SocketAddr, query: &[u8]) -> io::Result<Vec<u8>> {
    let any: SocketAddr = if server.is_ipv4() {
        "0.0.0.0:0".parse().expect("address")
    } else {
        "[::]:0".parse().expect("address")
    };
    // A socket of its own, so a random port, for every question; connected, so only the server answers.
    let udp = UdpSocket::bind(any)?;
    udp.connect(server)?;
    udp.set_read_timeout(Some(SERVER_TIMEOUT))?;
    udp.send(query)?;
    let mut buf = vec![0u8; 65535];
    let mut n = udp.recv(&mut buf)?;
    // The ID must match; the reply of another question cannot arrive on this socket.
    if n < 12 || buf[..2] != query[..2] || buf[2] & 0x80 == 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let truncated = buf[2] & 0x02 != 0;
    if truncated {
        if let Ok(full) = ask_tcp(server, query) {
            n = full.len();
            buf[..n].copy_from_slice(&full);
        }
    }
    buf.truncate(n);
    Ok(buf)
}

fn ask_tcp(server: SocketAddr, query: &[u8]) -> io::Result<Vec<u8>> {
    let mut tcp = TcpStream::connect_timeout(&server, SERVER_TIMEOUT)?;
    tcp.set_read_timeout(Some(SERVER_TIMEOUT))?;
    let mut framed = (query.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(query);
    tcp.write_all(&framed)?;
    let mut len = [0u8; 2];
    tcp.read_exact(&mut len)?;
    let mut reply = vec![0u8; u16::from_be_bytes(len) as usize];
    tcp.read_exact(&mut reply)?;
    // It must fit into one IPv6 packet inside the tunnel.
    if reply.len() < 12 || reply.len() > 65535 - 48 || reply[..2] != query[..2] {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(reply)
}

/// The sender and the DNS message of an IPv6 UDP packet for port 53.
fn parse_query(packet: &[u8]) -> Option<((Ipv6Addr, u16), &[u8])> {
    let payload = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let udp = packet.get(40..40 + payload)?;
    if packet[6] != 17 || udp.len() < 8 || udp[2..4] != 53u16.to_be_bytes() {
        return None;
    }
    let len = u16::from_be_bytes([udp[4], udp[5]]) as usize;
    let source: [u8; 16] = packet[8..24].try_into().ok()?;
    Some((
        (source.into(), u16::from_be_bytes([udp[0], udp[1]])),
        udp.get(8..len)?,
    ))
}

/// The answer as an IPv6 UDP packet from port 53 of `address`.
fn build_answer(address: Ipv6Addr, (client, port): (Ipv6Addr, u16), message: &[u8]) -> Vec<u8> {
    let len = (8 + message.len()) as u16;
    let mut p = Vec::with_capacity(48 + message.len());
    p.extend_from_slice(&[0x60, 0, 0, 0]);
    p.extend_from_slice(&len.to_be_bytes());
    p.extend_from_slice(&[17, 64]);
    p.extend_from_slice(&address.octets());
    p.extend_from_slice(&client.octets());
    p.extend_from_slice(&53u16.to_be_bytes());
    p.extend_from_slice(&port.to_be_bytes());
    p.extend_from_slice(&len.to_be_bytes());
    p.extend_from_slice(&[0, 0]);
    p.extend_from_slice(message);
    // Pseudo-header (addresses, length, protocol) and the UDP part.
    let mut sum: u32 = 17 + len as u32;
    for pair in p[8..].chunks(2) {
        sum += u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]) as u32;
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let checksum = match !(sum as u16) {
        0 => 0xffff,
        c => c,
    };
    p[46..48].copy_from_slice(&checksum.to_be_bytes());
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answer_goes_back_to_the_asker_with_a_valid_checksum() {
        let (us, client) = ("fd00::".parse().unwrap(), "fd00::7".parse().unwrap());
        for message in [&b"0123456789ab"[..], b"0123456789abc"] {
            let p = build_answer(us, (client, 40000), message);
            assert_eq!(p.len(), 48 + message.len());
            assert_eq!(&p[24..40], &client.octets());
            assert_eq!(&p[42..44], &40000u16.to_be_bytes());
            let mut sum = 17 + (p.len() as u32 - 40);
            for pair in p[8..].chunks(2) {
                sum += u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]) as u32;
            }
            assert_eq!((sum & 0xffff) + (sum >> 16), 0xffff);
        }
    }

    #[test]
    fn only_whole_dns_questions_are_read() {
        let (a, b): (Ipv6Addr, Ipv6Addr) = ("fd00::1".parse().unwrap(), "fd00::".parse().unwrap());
        // A question looks like an answer with the ports exchanged.
        let mut q = build_answer(a, (b, 53), b"question");
        q[40..42].copy_from_slice(&1234u16.to_be_bytes());
        assert_eq!(parse_query(&q), Some(((a, 1234), &b"question"[..])));
        assert_eq!(parse_query(&q[..50]), None);
        q[43] = 54; // another port
        assert_eq!(parse_query(&q), None);
        q[43] = 53;
        q[45] = 3; // a UDP length below its own header
        assert_eq!(parse_query(&q), None);
        q[6] = 6; // TCP
        assert_eq!(parse_query(&q), None);
    }
}
