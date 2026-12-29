//! Linux, and Android as far as an app may use it.

use std::fs::{File, OpenOptions, Permissions};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use super::{Interest, InterfaceAddress};

mod node_udp;
mod socket;
mod terminal;
mod tunnel;

pub use node_udp::{NodeUdp, UdpPath};
pub use socket::*;
pub use terminal::read_hidden_line;
pub use tunnel::{TunDevice, cleanup_exit_policy_routing, iface_exists, ipv4_routes};

/// A tunnel that an app hands over, as the system gives it to the app.
pub type ProvidedTunnel = OwnedFd;

/// The connection between the running ento and its commands, on this machine only.
pub use std::os::unix::net::{UnixListener as LocalListener, UnixStream as LocalStream};

/// Something that `wait` can wait for.
pub type Source = RawFd;

pub fn source_of(s: &impl AsRawFd) -> Source {
    s.as_raw_fd()
}

/// Waits until one of the sources is ready, a signal arrives or the time is up.
pub fn wait(sources: &[(Source, Interest)], timeout_ms: i32) {
    if sources.is_empty() {
        std::thread::sleep(Duration::from_millis(timeout_ms.max(1) as u64));
        return;
    }
    let mut fds: Vec<libc::pollfd> = sources
        .iter()
        .map(|&(fd, interest)| libc::pollfd {
            fd,
            events: match interest {
                Interest::Read => libc::POLLIN,
                Interest::ReadWrite => libc::POLLIN | libc::POLLOUT,
            },
            revents: 0,
        })
        .collect();
    unsafe {
        libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout_ms);
    }
}

/// Ends a `wait` from another thread.
#[derive(Clone)]
pub struct Waker(Arc<OwnedFd>);

/// The side that waits.
pub struct WakeUp(OwnedFd);

pub fn wake_pair() -> io::Result<(Waker, WakeUp)> {
    let mut fds = [-1; 2];
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let (rx, tx) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    Ok((Waker(Arc::new(tx)), WakeUp(rx)))
}

impl Waker {
    pub fn wake(&self) {
        let one = 1u8;
        // If the pipe is full, the other side wakes up anyway.
        let _ = unsafe { libc::write(self.0.as_raw_fd(), (&raw const one).cast(), 1) };
    }
}

impl WakeUp {
    pub fn source(&self) -> Source {
        self.0.as_raw_fd()
    }

    /// Forgets the wake-ups until now.
    pub fn clear(&self) {
        let mut buf = [0u8; 64];
        while unsafe { libc::read(self.0.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) } > 0 {}
    }
}

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_stop_signal(_: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}

/// From now on SIGTERM and SIGINT only end the current `wait` and make `stop_requested` true.
pub fn catch_stop_signals() {
    set_stop(false);
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = on_stop_signal as *const () as usize;
        libc::sigemptyset(&mut sa.sa_mask);
        sa.sa_flags = 0; // no SA_RESTART, so that poll() returns at once
        libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
    }
}

pub fn set_stop(stop: bool) {
    STOP.store(stop, Ordering::SeqCst);
}

pub fn stop_requested() -> bool {
    STOP.load(Ordering::SeqCst)
}

/// How long this machine has slept since it started.
pub fn time_suspended() -> Duration {
    let read = |clock| {
        let mut t: libc::timespec = unsafe { std::mem::zeroed() };
        unsafe { libc::clock_gettime(clock, &mut t) };
        Duration::new(t.tv_sec as u64, t.tv_nsec as u32)
    };
    let awake = read(libc::CLOCK_MONOTONIC);
    read(libc::CLOCK_BOOTTIME).saturating_sub(awake)
}

/// Waits until nobody else holds the lock. It ends when the file is closed.
pub fn lock(file: &File) -> io::Result<()> {
    match unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

/// `false` if somebody else holds the lock.
pub fn try_lock(file: &File) -> io::Result<bool> {
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        return Ok(true);
    }
    match io::Error::last_os_error() {
        e if e.kind() == io::ErrorKind::WouldBlock => Ok(false),
        e => Err(e),
    }
}

pub fn interface_addresses() -> Vec<InterfaceAddress> {
    let mut out = Vec::new();
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return out;
    }
    let mut next = list;
    while let Some(a) = unsafe { next.as_ref() } {
        next = a.ifa_next;
        let flags = a.ifa_flags as i32;
        if flags & libc::IFF_LOOPBACK != 0 || a.ifa_name.is_null() || a.ifa_addr.is_null() {
            continue;
        }
        let mask = (!a.ifa_netmask.is_null()).then_some(a.ifa_netmask);
        let (ip, prefix_len) = match unsafe { i32::from((*a.ifa_addr).sa_family) } {
            libc::AF_INET => {
                let bits = |s: *mut libc::sockaddr| {
                    u32::from_be(unsafe { (*s.cast::<libc::sockaddr_in>()).sin_addr.s_addr })
                };
                let len = mask.map(|m| bits(m).leading_ones() as u8);
                (Ipv4Addr::from(bits(a.ifa_addr)).into(), len)
            }
            libc::AF_INET6 => {
                let bits = |s: *mut libc::sockaddr| {
                    u128::from_be_bytes(unsafe { (*s.cast::<libc::sockaddr_in6>()).sin6_addr.s6_addr })
                };
                let len = mask.map(|m| bits(m).leading_ones() as u8);
                (Ipv6Addr::from(bits(a.ifa_addr)).into(), len)
            }
            _ => continue,
        };
        let interface = unsafe { std::ffi::CStr::from_ptr(a.ifa_name) };
        out.push(InterfaceAddress {
            interface: interface.to_string_lossy().into_owned(),
            up: flags & libc::IFF_UP != 0,
            ip,
            prefix_len,
        });
    }
    unsafe { libc::freeifaddrs(list) };
    out
}

/// Whether the interface is a tunnel such as ours, without a link of its own.
pub fn is_tunnel(interface: &str) -> bool {
    const ARPHRD_NONE: &str = "65534";
    std::fs::read_to_string(format!("/sys/class/net/{interface}/type"))
        .is_ok_and(|kind| kind.trim() == ARPHRD_NONE)
}

/// Listens where only this user can connect. What an ento that ended left there is replaced.
pub fn listen_locally(path: &Path) -> io::Result<LocalListener> {
    let _ = std::fs::remove_file(path);
    let listener = LocalListener::bind(path)?;
    std::fs::set_permissions(path, Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

/// Creates a new file that only this user can read.
pub fn create_private(path: &Path) -> io::Result<File> {
    OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)
}

/// If other users can read the file, says so and what to do.
pub fn readable_by_others(path: &Path) -> Option<String> {
    let mode = std::fs::metadata(path).ok()?.permissions().mode() & 0o777;
    (mode & 0o077 != 0)
        .then(|| format!("other users can read it (mode {mode:03o}); use 'chmod 600'"))
}

/// Gives a file that was replaced back to the owner that `before` tells.
pub fn keep_owner(path: &Path, before: &std::fs::Metadata) -> io::Result<()> {
    std::os::unix::fs::chown(path, Some(before.uid()), Some(before.gid()))
}

/// Whether there is something to read within this time.
pub fn readable_within(source: Source, timeout_ms: i32) -> io::Result<bool> {
    let mut fd = libc::pollfd { fd: source, events: libc::POLLIN, revents: 0 };
    match unsafe { libc::poll(&mut fd, 1, timeout_ms) } {
        0 => Ok(false),
        1.. => Ok(true),
        _ => match io::Error::last_os_error() {
            e if e.kind() == io::ErrorKind::Interrupted => Ok(false),
            e => Err(e),
        },
    }
}

pub fn is_socket(file: &std::fs::Metadata) -> bool {
    file.file_type().is_socket()
}
