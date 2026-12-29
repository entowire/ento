//! What ento needs from the operating system. Each system has one file here with the same functions, so
//! that everything else is the same everywhere.

use std::net::IpAddr;

#[cfg(any(target_os = "linux", target_os = "android"))]
#[path = "linux/mod.rs"]
mod imp;
#[cfg(windows)]
#[path = "windows/mod.rs"]
mod imp;

pub use imp::*;

/// An address of a network interface that is not a loopback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceAddress {
    pub interface: String,
    pub up: bool,
    /// A tunnel such as ours, without a link of its own.
    pub tunnel: bool,
    pub ip: IpAddr,
    /// Length of the network prefix, if the system tells.
    pub prefix_len: Option<u8>,
    /// The largest packet that the interface sends, if the system tells.
    pub mtu: Option<u32>,
}

/// What to wait for on a `Source`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Interest {
    Read,
    ReadWrite,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::UdpSocket;
    use std::time::{Duration, Instant};

    #[test]
    fn a_wake_up_ends_the_wait() {
        let (waker, wake_up) = wake_pair().unwrap();
        let start = Instant::now();
        wait(&[(wake_up.source(), Interest::Read)], 50);
        assert!(start.elapsed() >= Duration::from_millis(45), "nothing woke it up");

        let other = waker.clone();
        let thread = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            other.wake();
            other.wake();
        });
        let start = Instant::now();
        wait(&[(wake_up.source(), Interest::Read)], 20_000);
        assert!(start.elapsed() < Duration::from_secs(10));
        thread.join().unwrap();

        wake_up.clear();
        let start = Instant::now();
        wait(&[(wake_up.source(), Interest::Read)], 50);
        assert!(start.elapsed() >= Duration::from_millis(45), "both were cleared");
    }

    /// Windows receives on all of 127.0.0.0/8, but sends only from its first address.
    const OTHER_LOOPBACK: &str = if cfg!(windows) { "127.0.0.1" } else { "127.0.0.2" };

    /// A connected client only accepts an answer from the address that it asked.
    fn answers_from(node: &NodeUdp, client: &str, asked: &str) {
        let c = UdpSocket::bind((client, 0)).unwrap();
        c.connect((asked, node.port)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        c.send(b"question").unwrap();
        let mut buf = [0u8; 100];
        let (n, path) = (0..200)
            .find_map(|_| {
                std::thread::sleep(Duration::from_millis(5));
                node.recv(&mut buf).ok()
            })
            .expect("the question arrives");
        assert_eq!(&buf[..n], b"question");
        assert_eq!(path.remote, c.local_addr().unwrap());
        assert_eq!(path.local, Some(asked.parse().unwrap()));
        node.send(b"answer", &path).unwrap();
        let n = c.recv(&mut buf).expect("the answer arrives");
        assert_eq!(&buf[..n], b"answer");
    }

    #[test]
    fn answers_leave_from_the_address_that_was_asked() {
        let node = NodeUdp::bind(0).unwrap();
        answers_from(&node, "127.0.0.1", "127.0.0.1");
        answers_from(&node, "127.0.0.1", OTHER_LOOPBACK);
        if node.v6 && UdpSocket::bind("[::1]:0").is_ok() {
            answers_from(&node, "::1", "::1");
        }
    }

    #[test]
    fn works_without_ipv6() {
        let node = NodeUdp::bind_v4(0).unwrap();
        answers_from(&node, "127.0.0.1", OTHER_LOOPBACK);
    }
}
