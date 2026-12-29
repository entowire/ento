//! The connection between the running ento and its commands: a Unix socket, which Windows has too. Who may
//! write to its file may connect.

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::os::windows::io::{AsRawSocket, FromRawSocket, OwnedSocket, RawSocket};
use std::path::Path;
use std::ptr::null_mut;
use std::time::Duration;

use windows_sys::Win32::Networking::WinSock::{
    AF_UNIX, INVALID_SOCKET, SOCK_STREAM, SOCKADDR_UN, SOCKET, WSAEventSelect, accept, bind, connect,
    listen,
};

use super::files::protect;
use super::socket::{last_error, new_socket, set_nonblocking};

/// A stream socket behaves the same whatever its addresses are.
pub struct LocalStream(TcpStream);

pub struct LocalListener(OwnedSocket);

fn address(path: &Path) -> io::Result<SOCKADDR_UN> {
    let mut out: SOCKADDR_UN = unsafe { std::mem::zeroed() };
    out.sun_family = AF_UNIX;
    let path = path.to_str().filter(|p| p.len() < out.sun_path.len()).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "the path of the state directory is too long")
    })?;
    for (to, from) in out.sun_path.iter_mut().zip(path.bytes()) {
        *to = from as _;
    }
    Ok(out)
}

const ADDRESS_LEN: i32 = size_of::<SOCKADDR_UN>() as i32;

impl LocalStream {
    pub fn connect(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref();
        // Says "not found" or "no permission", which the connection itself does not.
        path.symlink_metadata()?;
        let name = address(path)?;
        let sock = new_socket(AF_UNIX, SOCK_STREAM, 0)?;
        match unsafe { connect(sock.as_raw_socket() as SOCKET, (&raw const name).cast(), ADDRESS_LEN) } {
            0 => Ok(Self(sock.into())),
            _ => Err(last_error()),
        }
    }

    pub fn set_read_timeout(&self, time: Option<Duration>) -> io::Result<()> {
        self.0.set_read_timeout(time)
    }
}

impl Read for LocalStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

impl Write for LocalStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

impl LocalListener {
    pub fn accept(&self) -> io::Result<(LocalStream, ())> {
        let s = unsafe { accept(self.0.as_raw_socket() as SOCKET, null_mut(), null_mut()) };
        if s == INVALID_SOCKET {
            return Err(last_error());
        }
        let stream = LocalStream(unsafe { TcpStream::from_raw_socket(s as RawSocket) });
        // The new socket inherits what `wait` asked for, and that it does not block.
        unsafe { WSAEventSelect(s, 0, 0) };
        set_nonblocking(s, false)?;
        Ok((stream, ()))
    }
}

impl AsRawSocket for LocalListener {
    fn as_raw_socket(&self) -> RawSocket {
        self.0.as_raw_socket()
    }
}

/// Listens where only administrators and this user can connect. What an ento that ended left there is
/// replaced.
pub fn listen_locally(path: &Path) -> io::Result<LocalListener> {
    let _ = std::fs::remove_file(path);
    let name = address(path)?;
    let sock = new_socket(AF_UNIX, SOCK_STREAM, 0)?;
    let s = sock.as_raw_socket() as SOCKET;
    if unsafe { bind(s, (&raw const name).cast(), ADDRESS_LEN) } != 0 {
        return Err(last_error());
    }
    // Nobody can connect before `listen`.
    protect(path, false)?;
    if unsafe { listen(s, 16) } != 0 {
        return Err(last_error());
    }
    set_nonblocking(s, true)?;
    Ok(LocalListener(sock))
}
