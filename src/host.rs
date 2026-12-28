//! What ento needs from an app that it runs inside, such as the Android app.

use std::io;
use std::net::SocketAddr;
use std::os::fd::OwnedFd;

use crate::tun::TunRequest;

pub trait Host: Send + Sync {
    /// Creates a tunnel that matches the request and returns its packet file descriptor. Called
    /// again, for a replacement, when the routes change.
    fn create_tunnel(&self, request: &TunRequest) -> io::Result<OwnedFd>;

    /// Encrypts a secret with a key that only this device has.
    fn seal(&self, secret: &[u8]) -> Result<Vec<u8>, String>;

    /// Decrypts what `seal` returned.
    fn unseal(&self, sealed: &[u8]) -> Result<Vec<u8>, String>;

    /// The DNS servers of the network that the device uses now, best first.
    fn dns_servers(&self) -> Vec<SocketAddr>;
}
