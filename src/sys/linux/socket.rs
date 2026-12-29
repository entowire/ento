//! Sockets for ento's own traffic, outside the tunnel.

use std::io;
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd};

/// Firewall mark (`"ENTO"`) set on all outer control/data/relay sockets so they bypass our exit table.
pub const ENTO_FWMARK: u32 = 0x454e_544f;

/// TCP segments of at most 1200 bytes, so that the first TLS message fits smaller MTU paths (section 4.1).
pub fn limit_segments(socket: &impl AsRawFd) {
    set_max_segment(socket.as_raw_fd());
}

fn set_max_segment(fd: i32) {
    let mss: libc::c_int = 1200;
    unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_MAXSEG,
            (&raw const mss).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
}

/// Raises the limit of open files as far as allowed and returns it; `None` if there is none.
pub fn raise_open_files_limit() -> Option<usize> {
    let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
        return None;
    }
    let raised = libc::rlimit { rlim_cur: limit.rlim_max, ..limit };
    if limit.rlim_cur < limit.rlim_max
        && unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raised) } == 0
    {
        limit = raised;
    }
    if limit.rlim_cur == libc::RLIM_INFINITY {
        return None;
    }
    Some(usize::try_from(limit.rlim_cur).unwrap_or(usize::MAX))
}

pub fn too_many_open_files(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::EMFILE | libc::ENFILE))
}

/// Set `SO_MARK` on a socket (requires CAP_NET_ADMIN; ignored if unprivileged).
fn set_socket_mark(fd: i32, mark: u32) {
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_MARK,
            (&mark as *const u32).cast(),
            std::mem::size_of::<u32>() as libc::socklen_t,
        );
    }
}

/// Start a non-blocking TCP connection with `SO_MARK = ENTO_FWMARK` and `TCP_MAXSEG = 1200`
/// set BEFORE `connect()`. Returns `(stream, connected_immediately)`.
pub fn start_connect_tcp(addr: SocketAddr) -> io::Result<(TcpStream, bool)> {
    let domain = match addr {
        SocketAddr::V4(_) => libc::AF_INET,
        SocketAddr::V6(_) => libc::AF_INET6,
    };
    let fd = unsafe {
        libc::socket(
            domain,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    set_socket_mark(fd, ENTO_FWMARK);
    set_max_segment(fd);

    let ret = match addr {
        SocketAddr::V4(v4) => {
            let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            sa.sin_family = libc::AF_INET as libc::sa_family_t;
            sa.sin_port = v4.port().to_be();
            sa.sin_addr = libc::in_addr {
                s_addr: u32::from_ne_bytes(v4.ip().octets()),
            };
            unsafe {
                libc::connect(
                    fd,
                    (&sa as *const libc::sockaddr_in).cast(),
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            }
        }
        SocketAddr::V6(v6) => {
            let mut sa: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
            sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sa.sin6_port = v6.port().to_be();
            sa.sin6_addr = libc::in6_addr {
                s6_addr: v6.ip().octets(),
            };
            unsafe {
                libc::connect(
                    fd,
                    (&sa as *const libc::sockaddr_in6).cast(),
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            }
        }
    };

    let connected = if ret < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EINPROGRESS) {
            unsafe { libc::close(fd) };
            return Err(err);
        }
        false
    } else {
        true
    };

    let stream = unsafe { TcpStream::from_raw_fd(fd) };
    let _ = stream.set_nodelay(true);
    Ok((stream, connected))
}

/// Non-blocking check whether the connection that `start_connect_tcp` began exists.
/// Returns `Ok(false)` while still connecting, `Ok(true)` when connected, or `Err` on connect failure.
pub fn tcp_connected(stream: &TcpStream) -> io::Result<bool> {
    let fd = stream.as_raw_fd();
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLOUT,
        revents: 0,
    };
    let pr = unsafe { libc::poll(&mut pfd, 1, 0) };
    if pr < 0 {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            return Ok(false);
        }
        return Err(err);
    }
    if pr == 0 {
        return Ok(false);
    }
    let mut so_err: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    let r = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ERROR,
            (&mut so_err as *mut libc::c_int).cast(),
            &mut len,
        )
    };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    if so_err != 0 {
        return Err(io::Error::from_raw_os_error(so_err));
    }
    Ok(true)
}

/// Connect a TCP socket with `SO_MARK = ENTO_FWMARK` and `TCP_MAXSEG = 1200` set BEFORE `connect()`,
/// so even the initial SYN bypasses `--exit` policy routing and advertises MSS 1200.
pub fn connect_tcp(addr: SocketAddr, timeout_ms: i32) -> io::Result<TcpStream> {
    let (stream, connected) = start_connect_tcp(addr)?;
    if !connected {
        let fd = stream.as_raw_fd();
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        let pr = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if pr <= 0 {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "tcp connect timed out"));
        }
        let mut so_err: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                (&mut so_err as *mut libc::c_int).cast(),
                &mut len,
            );
        }
        if so_err != 0 {
            return Err(io::Error::from_raw_os_error(so_err));
        }
    }
    Ok(stream)
}

/// Bind a non-blocking UDP socket with `SO_MARK = ENTO_FWMARK`, optionally setting DF=1.
pub fn bind_udp(addr: SocketAddr, set_df: bool) -> io::Result<UdpSocket> {
    let sock = UdpSocket::bind(addr)?;
    sock.set_nonblocking(true)?;
    let fd = sock.as_raw_fd();
    set_socket_mark(fd, ENTO_FWMARK);
    if set_df {
        let val: libc::c_int = match addr {
            SocketAddr::V4(_) => libc::IP_PMTUDISC_DO,
            SocketAddr::V6(_) => libc::IPV6_PMTUDISC_DO,
        };
        let (level, opt) = match addr {
            SocketAddr::V4(_) => (libc::IPPROTO_IP, libc::IP_MTU_DISCOVER),
            SocketAddr::V6(_) => (libc::IPPROTO_IPV6, libc::IPV6_MTU_DISCOVER),
        };
        unsafe {
            libc::setsockopt(
                fd,
                level,
                opt,
                (&val as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
    Ok(sock)
}
