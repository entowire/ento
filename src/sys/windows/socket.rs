//! Sockets for ento's own traffic, outside the tunnel.

use std::io;
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::os::windows::io::{AsRawSocket, FromRawSocket, OwnedSocket};
use std::ptr::{null, null_mut};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, FD_SET, FIONBIO, INVALID_SOCKET, IP_DONTFRAGMENT, IP_UNICAST_IF, IPPROTO_IP,
    IPPROTO_IPV6, IPPROTO_TCP, IPV6_UNICAST_IF, SIO_UDP_CONNRESET, SIO_UDP_NETRESET, SO_ERROR, SO_RCVBUF, SO_SNDBUF,
    SOCK_STREAM, SOCKADDR_INET, SOCKET, SOL_SOCKET, TCP_MAXSEG, TIMEVAL, WSA_FLAG_NO_HANDLE_INHERIT,
    WSA_FLAG_OVERLAPPED, WSAEINPROGRESS, WSAEMFILE, WSAEWOULDBLOCK, WSAIoctl, WSASocketW, connect,
    getsockname, getsockopt, ioctlsocket, select, setsockopt,
};

use super::tunnel::default_interface;
use super::{Interest, Source, ip_of};

pub(super) fn set_option<T>(s: SOCKET, level: i32, option: i32, value: &T) -> io::Result<()> {
    let len = size_of::<T>() as i32;
    match unsafe { setsockopt(s, level, option, std::ptr::from_ref(value).cast(), len) } {
        0 => Ok(()),
        _ => Err(last_error()),
    }
}

pub(super) fn last_error() -> io::Error {
    // For sockets this is the same as WSAGetLastError.
    io::Error::last_os_error()
}

/// The standard library starts Winsock when it makes its first socket.
pub(super) fn start_winsock() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| drop(UdpSocket::bind("127.0.0.1:0")));
}

pub(super) fn new_socket(family: u16, kind: i32, protocol: i32) -> io::Result<OwnedSocket> {
    start_winsock();
    let flags = WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT;
    let s = unsafe { WSASocketW(family.into(), kind, protocol, null(), 0, flags) };
    if s == INVALID_SOCKET {
        return Err(last_error());
    }
    Ok(unsafe { OwnedSocket::from_raw_socket(s as _) })
}

pub(super) fn set_nonblocking(s: SOCKET, on: bool) -> io::Result<()> {
    let mut on = u32::from(on);
    match unsafe { ioctlsocket(s, FIONBIO, &mut on) } {
        0 => Ok(()),
        _ => Err(last_error()),
    }
}

/// The address in the form that Windows wants, and its length.
pub(super) fn to_sockaddr(addr: SocketAddr) -> (SOCKADDR_INET, i32) {
    let mut out: SOCKADDR_INET = unsafe { std::mem::zeroed() };
    match addr {
        SocketAddr::V4(a) => {
            out.Ipv4.sin_family = AF_INET;
            out.Ipv4.sin_port = a.port().to_be();
            out.Ipv4.sin_addr.S_un.S_addr = u32::from(*a.ip()).to_be();
            (out, 16)
        }
        SocketAddr::V6(a) => {
            out.Ipv6.sin6_family = AF_INET6;
            out.Ipv6.sin6_port = a.port().to_be();
            out.Ipv6.sin6_addr.u.Byte = a.ip().octets();
            out.Ipv6.Anonymous.sin6_scope_id = a.scope_id();
            (out, 28)
        }
    }
}

/// While an exit is in use, its default routes take everything, so ento's own sockets are tied to the
/// interface that leads to the Internet without it.
static EXIT_IN_USE: AtomicBool = AtomicBool::new(false);
/// That interface for IPv4 and IPv6, and when we looked.
static OUTSIDE: Mutex<Option<([u32; 2], Instant)>> = Mutex::new(None);

pub(super) fn set_exit_in_use(on: bool) {
    EXIT_IN_USE.store(on, Ordering::SeqCst);
    *OUTSIDE.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

/// The interfaces, and whether they changed. While offline, keeps the last non-zero interface so
/// sockets stay tied outside the tunnel instead of looping back into it.
fn outside() -> ([u32; 2], bool) {
    let mut known = OUTSIDE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((interfaces, at)) = *known
        && at.elapsed() < Duration::from_secs(1)
    {
        return (interfaces, false);
    }
    let prev = known.map(|(before, _)| before).unwrap_or([0, 0]);
    let now = [
        default_interface(AF_INET).unwrap_or(prev[0]),
        default_interface(AF_INET6).unwrap_or(prev[1]),
    ];
    let changed = known.is_none_or(|(before, _)| before != now);
    *known = Some((now, Instant::now()));
    (now, changed)
}

/// Ties a socket to the outside interface(s). Never resets to 0 while an exit is active.
fn tie(s: SOCKET, interfaces: [u32; 2]) {
    // The IPv4 option wants the number in network byte order, the IPv6 one does not.
    if interfaces[0] != 0 {
        let _ = set_option(s, IPPROTO_IP, IP_UNICAST_IF, &interfaces[0].to_be());
    }
    if interfaces[1] != 0 {
        let _ = set_option(s, IPPROTO_IPV6, IPV6_UNICAST_IF, &interfaces[1]);
    }
}

fn start_outside_tunnel(s: SOCKET) {
    if EXIT_IN_USE.load(Ordering::SeqCst) {
        // Another call may see the change, so this one must not hide it.
        let prev = OUTSIDE.lock().unwrap_or_else(|e| e.into_inner()).map(|(b, _)| b).unwrap_or([0, 0]);
        let interfaces = [
            default_interface(AF_INET).unwrap_or(prev[0]),
            default_interface(AF_INET6).unwrap_or(prev[1]),
        ];
        tie(s, interfaces);
    }
}

/// Ties the sockets to another interface when the way to the Internet changed.
pub(super) fn stay_outside_tunnel(sources: &[(Source, Interest)]) {
    if !EXIT_IN_USE.load(Ordering::SeqCst) {
        return;
    }
    let (interfaces, true) = outside() else { return };
    for (source, _) in sources {
        if let Source::Socket(s) = *source
            && sends_from_any_address(s)
        {
            tie(s, interfaces);
        }
    }
}

/// Our DNS server's socket has an address inside the tunnel and stays there.
fn sends_from_any_address(s: SOCKET) -> bool {
    let mut name: SOCKADDR_INET = unsafe { std::mem::zeroed() };
    let mut len = size_of::<SOCKADDR_INET>() as i32;
    let known = unsafe { getsockname(s, (&raw mut name).cast(), &mut len) } == 0;
    known && ip_of(&name).is_some_and(|ip| ip.is_unspecified())
}

/// TCP segments of at most 1200 bytes, so that the first TLS message fits smaller MTU paths (section 4.1).
pub fn limit_segments(socket: &impl AsRawSocket) {
    let _ = set_option(socket.as_raw_socket() as SOCKET, IPPROTO_TCP, TCP_MAXSEG, &1200i32);
}

/// Windows has no such limit.
pub fn raise_open_files_limit() -> Option<usize> {
    None
}

pub fn too_many_open_files(e: &io::Error) -> bool {
    e.raw_os_error() == Some(WSAEMFILE)
}

/// Start a non-blocking TCP connection. Returns `(stream, connected_immediately)`.
pub fn start_connect_tcp(addr: SocketAddr) -> io::Result<(TcpStream, bool)> {
    let family = if addr.is_ipv4() { AF_INET } else { AF_INET6 };
    let stream = TcpStream::from(new_socket(family, SOCK_STREAM, IPPROTO_TCP)?);
    let s = stream.as_raw_socket() as SOCKET;
    start_outside_tunnel(s);
    limit_segments(&stream);
    stream.set_nodelay(true)?;
    set_nonblocking(s, true)?;
    let (name, len) = to_sockaddr(addr);
    if unsafe { connect(s, (&raw const name).cast(), len) } == 0 {
        return Ok((stream, true));
    }
    match last_error() {
        e if matches!(e.raw_os_error(), Some(WSAEWOULDBLOCK | WSAEINPROGRESS)) => Ok((stream, false)),
        e => Err(e),
    }
}

/// Non-blocking check whether the connection that `start_connect_tcp` began exists.
/// Returns `Ok(false)` while still connecting, `Ok(true)` when connected, or `Err` on connect failure.
pub fn tcp_connected(stream: &TcpStream) -> io::Result<bool> {
    connected_within(stream, Duration::ZERO)
}

fn connected_within(stream: &TcpStream, time: Duration) -> io::Result<bool> {
    let s = stream.as_raw_socket() as SOCKET;
    let one = || {
        let mut set: FD_SET = unsafe { std::mem::zeroed() };
        set.fd_count = 1;
        set.fd_array[0] = s;
        set
    };
    let (mut writable, mut failed) = (one(), one());
    let time = TIMEVAL { tv_sec: time.as_secs() as i32, tv_usec: time.subsec_micros() as i32 };
    match unsafe { select(0, null_mut(), &mut writable, &mut failed, &time) } {
        0 => return Ok(false),
        n if n < 0 => return Err(last_error()),
        _ => {}
    }
    let mut error = 0i32;
    let mut len = size_of::<i32>() as i32;
    if unsafe { getsockopt(s, SOL_SOCKET, SO_ERROR, (&raw mut error).cast(), &mut len) } != 0 {
        return Err(last_error());
    }
    match error {
        0 if writable.fd_count > 0 => Ok(true),
        0 => Err(io::ErrorKind::ConnectionRefused.into()),
        e => Err(io::Error::from_raw_os_error(e)),
    }
}

/// Connect a TCP socket within this time; it stays non-blocking.
pub fn connect_tcp(addr: SocketAddr, timeout_ms: i32) -> io::Result<TcpStream> {
    let (stream, connected) = start_connect_tcp(addr)?;
    if !connected && !connected_within(&stream, Duration::from_millis(timeout_ms.max(0) as u64))? {
        return Err(io::Error::new(io::ErrorKind::TimedOut, "tcp connect timed out"));
    }
    Ok(stream)
}

/// Bind a non-blocking UDP socket, optionally setting DF=1.
pub fn bind_udp(addr: SocketAddr, set_df: bool) -> io::Result<UdpSocket> {
    let sock = UdpSocket::bind(addr)?;
    prepare_udp(&sock)?;
    if set_df {
        let s = sock.as_raw_socket() as SOCKET;
        // IPV6_DONTFRAG has the same number.
        let level = if addr.is_ipv4() { IPPROTO_IP } else { IPPROTO_IPV6 };
        let _ = set_option(s, level, IP_DONTFRAGMENT, &1u32);
    }
    Ok(sock)
}

pub(super) fn prepare_udp(sock: &UdpSocket) -> io::Result<()> {
    sock.set_nonblocking(true)?;
    let s = sock.as_raw_socket() as SOCKET;
    // Otherwise receiving fails after a packet to a port that nobody listens on.
    for option in [SIO_UDP_CONNRESET, SIO_UDP_NETRESET] {
        let (off, mut n) = (0u32, 0u32);
        unsafe {
            WSAIoctl(s, option, (&raw const off).cast(), 4, null_mut(), 0, &mut n, null_mut(), None)
        };
    }
    // The default of 64 KiB overflows between two reads of a fast connection.
    for option in [SO_RCVBUF, SO_SNDBUF] {
        let _ = set_option(s, SOL_SOCKET, option, &(2i32 << 20));
    }
    start_outside_tunnel(s);
    Ok(())
}
