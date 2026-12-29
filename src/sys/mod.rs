//! What ento needs from the operating system. Each system has one file here with the same functions, so
//! that everything else is the same everywhere.

use std::net::IpAddr;

#[cfg(any(target_os = "linux", target_os = "android"))]
#[path = "linux/mod.rs"]
mod imp;

pub use imp::*;

/// An address of a network interface that is not a loopback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceAddress {
    pub interface: String,
    pub up: bool,
    pub ip: IpAddr,
    /// Length of the network prefix, if the system tells.
    pub prefix_len: Option<u8>,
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

    #[test]
    fn a_locked_file_cannot_be_locked_again() {
        let path = std::env::temp_dir().join(format!("ento-lock-{}", std::process::id()));
        let first = std::fs::File::create(&path).unwrap();
        let second = std::fs::File::open(&path).unwrap();
        assert!(try_lock(&first).unwrap());
        assert!(!try_lock(&second).unwrap());
        drop(first);
        assert!(try_lock(&second).unwrap());
        std::fs::remove_file(path).unwrap();
    }
}
