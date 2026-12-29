//! A node's UDP port, open on every address of the machine, so that it also works behind a port
//! forward. An answer leaves from the address that the question came to: a client, a NAT or a
//! firewall in between drops it otherwise.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6, UdpSocket};
use std::os::windows::io::AsRawSocket;
use std::ptr::null_mut;

use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, CMSGHDR, IN_PKTINFO, IN6_PKTINFO, IP_PKTINFO, IPPROTO_IP, IPPROTO_IPV6, IPPROTO_UDP,
    IPV6_PKTINFO, IPV6_V6ONLY, LPFN_WSARECVMSG, SIO_GET_EXTENSION_FUNCTION_POINTER, SO_EXCLUSIVEADDRUSE,
    SOCK_DGRAM, SOCKADDR_INET, SOCKET, SOL_SOCKET, WSABUF, WSAEAFNOSUPPORT, WSAID_WSARECVMSG, WSAIoctl,
    WSAMSG, WSASendMsg, bind,
};

use super::socket::{last_error, new_socket, prepare_udp, set_option, to_sockaddr};
use super::{Source, source_of};

/// Where a packet came from, and the own address that it came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UdpPath {
    pub remote: SocketAddr,
    pub(crate) local: Option<IpAddr>,
}

pub struct NodeUdp {
    sock: UdpSocket,
    receive: LPFN_WSARECVMSG,
    /// One IPv6 socket takes both families; a system without IPv6 gets an IPv4 one.
    pub(crate) v6: bool,
    pub port: u16,
}

/// Room for one packet-info control message: its header, then the data.
#[repr(C, align(8))]
struct Control([u8; 64]);

const HEADER: usize = size_of::<CMSGHDR>();

fn buffer(data: *mut u8, len: usize) -> WSABUF {
    WSABUF { len: len as u32, buf: data }
}

impl NodeUdp {
    pub fn bind(port: u16) -> io::Result<Self> {
        match Self::open(SocketAddr::from((Ipv6Addr::UNSPECIFIED, port))) {
            Err(e) if e.raw_os_error() == Some(WSAEAFNOSUPPORT) => Self::bind_v4(port),
            sock => sock,
        }
    }

    pub(crate) fn bind_v4(port: u16) -> io::Result<Self> {
        Self::open(SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)))
    }

    fn open(addr: SocketAddr) -> io::Result<Self> {
        let v6 = addr.is_ipv6();
        let sock = UdpSocket::from(new_socket(if v6 { AF_INET6 } else { AF_INET }, SOCK_DGRAM, IPPROTO_UDP)?);
        let s = sock.as_raw_socket() as SOCKET;
        if v6 {
            set_option(s, IPPROTO_IPV6, IPV6_V6ONLY, &0u32)?;
            set_option(s, IPPROTO_IPV6, IPV6_PKTINFO, &1u32)?;
        }
        set_option(s, IPPROTO_IP, IP_PKTINFO, &1u32)?;
        // Without this another program could take over the port.
        set_option(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, &1u32)?;
        let (name, len) = to_sockaddr(addr);
        if unsafe { bind(s, (&raw const name).cast(), len) } != 0 {
            return Err(last_error());
        }
        prepare_udp(&sock)?;
        let mut receive: LPFN_WSARECVMSG = None;
        let mut n = 0;
        let wanted = WSAID_WSARECVMSG;
        let r = unsafe {
            WSAIoctl(
                s,
                SIO_GET_EXTENSION_FUNCTION_POINTER,
                (&raw const wanted).cast(),
                size_of_val(&wanted) as u32,
                (&raw mut receive).cast(),
                size_of::<LPFN_WSARECVMSG>() as u32,
                &mut n,
                null_mut(),
                None,
            )
        };
        if r != 0 {
            return Err(last_error());
        }
        let port = sock.local_addr()?.port();
        Ok(Self { sock, receive, v6, port })
    }

    pub fn source(&self) -> Source {
        source_of(&self.sock)
    }

    pub fn recv(&self, buf: &mut [u8]) -> io::Result<(usize, UdpPath)> {
        let receive = self.receive.ok_or(io::ErrorKind::Unsupported)?;
        let mut name: SOCKADDR_INET = unsafe { std::mem::zeroed() };
        let mut control = Control([0; 64]);
        let mut data = buffer(buf.as_mut_ptr(), buf.len());
        let mut msg = WSAMSG {
            name: (&raw mut name).cast(),
            namelen: size_of_val(&name) as i32,
            lpBuffers: &mut data,
            dwBufferCount: 1,
            Control: buffer(control.0.as_mut_ptr(), control.0.len()),
            dwFlags: 0,
        };
        let mut n = 0;
        let s = self.sock.as_raw_socket() as SOCKET;
        if unsafe { receive(s, &mut msg, &mut n, null_mut(), None) } != 0 {
            return Err(last_error());
        }
        let remote = match unsafe { name.si_family } {
            AF_INET6 => {
                let a = unsafe { name.Ipv6 };
                let port = u16::from_be(a.sin6_port);
                match Ipv6Addr::from(unsafe { a.sin6_addr.u.Byte }).to_canonical() {
                    IpAddr::V4(ip) => SocketAddr::from((ip, port)),
                    // The scope is the interface of a link-local address; an answer needs it.
                    IpAddr::V6(ip) => {
                        SocketAddrV6::new(ip, port, 0, unsafe { a.Anonymous.sin6_scope_id }).into()
                    }
                }
            }
            _ => {
                let a = unsafe { name.Ipv4 };
                let ip = Ipv4Addr::from(u32::from_be(unsafe { a.sin_addr.S_un.S_addr }));
                SocketAddr::from((ip, u16::from_be(a.sin_port)))
            }
        };
        Ok((n as usize, UdpPath { remote, local: own_address(&control.0[..msg.Control.len as usize]) }))
    }

    pub fn send(&self, packet: &[u8], path: &UdpPath) -> io::Result<()> {
        let remote = match path.remote {
            SocketAddr::V4(a) if self.v6 => {
                SocketAddr::from((a.ip().to_ipv6_mapped(), a.port()))
            }
            SocketAddr::V6(_) if !self.v6 => return Err(io::ErrorKind::Unsupported.into()),
            a => a,
        };
        let (mut name, namelen) = to_sockaddr(remote);
        let mut data = buffer(packet.as_ptr().cast_mut(), packet.len());
        let mut control = Control([0; 64]);
        // The interface stays 0, so that routing picks it for this source address.
        let len = match path.local {
            Some(IpAddr::V4(ip)) => {
                let mut info: IN_PKTINFO = unsafe { std::mem::zeroed() };
                info.ipi_addr.S_un.S_addr = u32::from(ip).to_be();
                put_control(&mut control, IPPROTO_IP, IP_PKTINFO, info)
            }
            Some(IpAddr::V6(ip)) => {
                let mut info: IN6_PKTINFO = unsafe { std::mem::zeroed() };
                info.ipi6_addr.u.Byte = ip.octets();
                put_control(&mut control, IPPROTO_IPV6, IPV6_PKTINFO, info)
            }
            None => 0,
        };
        let msg = WSAMSG {
            name: (&raw mut name).cast(),
            namelen,
            lpBuffers: &mut data,
            dwBufferCount: 1,
            Control: if len == 0 { buffer(null_mut(), 0) } else { buffer(control.0.as_mut_ptr(), len) },
            dwFlags: 0,
        };
        let mut n = 0;
        let s = self.sock.as_raw_socket() as SOCKET;
        match unsafe { WSASendMsg(s, &msg, 0, &mut n, null_mut(), None) } {
            0 => Ok(()),
            _ => Err(last_error()),
        }
    }
}

/// The address in the first packet-info message.
fn own_address(mut control: &[u8]) -> Option<IpAddr> {
    while control.len() >= HEADER {
        let h: CMSGHDR = unsafe { control.as_ptr().cast::<CMSGHDR>().read_unaligned() };
        let data = control.get(HEADER..h.cmsg_len)?;
        match (h.cmsg_level, h.cmsg_type) {
            (IPPROTO_IPV6, IPV6_PKTINFO) => {
                let ip: [u8; 16] = data.get(..16)?.try_into().ok()?;
                return Some(Ipv6Addr::from(ip).to_canonical());
            }
            (IPPROTO_IP, IP_PKTINFO) => {
                let ip: [u8; 4] = data.get(..4)?.try_into().ok()?;
                return Some(Ipv4Addr::from(ip).into());
            }
            _ => control = control.get(h.cmsg_len.next_multiple_of(8)..)?,
        }
    }
    None
}

/// Writes one message and returns how many bytes it takes.
fn put_control<T>(control: &mut Control, level: i32, kind: i32, value: T) -> usize {
    let len = HEADER + size_of::<T>();
    let space = len.next_multiple_of(8);
    assert!(space <= control.0.len());
    let header = CMSGHDR { cmsg_len: len, cmsg_level: level, cmsg_type: kind };
    unsafe {
        control.0.as_mut_ptr().cast::<CMSGHDR>().write(header);
        control.0.as_mut_ptr().add(HEADER).cast::<T>().write_unaligned(value);
    }
    space
}
