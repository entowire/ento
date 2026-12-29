//! A node's UDP port, open on every address of the machine, so that it also works behind a port
//! forward. An answer leaves from the address that the question came to: a client, a NAT or a
//! firewall in between drops it otherwise.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::AsRawFd;

use crate::sys::{Source, source_of};
use crate::tun::bind_udp;

/// Where a packet came from, and the own address that it came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct UdpPath {
    pub(super) remote: SocketAddr,
    local: Option<IpAddr>,
}

pub(super) struct NodeUdp {
    sock: std::net::UdpSocket,
    /// One IPv6 socket takes both families; a kernel without IPv6 gets an IPv4 one.
    v6: bool,
    pub(super) port: u16,
}

/// Room for one packet-info control message, aligned as `cmsghdr` needs it.
#[repr(C, align(8))]
struct Control([u8; 64]);

impl NodeUdp {
    pub(super) fn bind(port: u16) -> io::Result<Self> {
        match bind_udp(SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)), false) {
            Err(e) if e.raw_os_error() == Some(libc::EAFNOSUPPORT) => Self::bind_v4(port),
            sock => Self::with_packet_info(sock?, true),
        }
    }

    fn bind_v4(port: u16) -> io::Result<Self> {
        let sock = bind_udp(SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)), false)?;
        Self::with_packet_info(sock, false)
    }

    fn with_packet_info(sock: std::net::UdpSocket, v6: bool) -> io::Result<Self> {
        let (level, option) = if v6 {
            (libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO)
        } else {
            (libc::IPPROTO_IP, libc::IP_PKTINFO)
        };
        let on: libc::c_int = 1;
        let r = unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                level,
                option,
                (&on as *const libc::c_int).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if r != 0 {
            return Err(io::Error::last_os_error());
        }
        let port = sock.local_addr()?.port();
        Ok(Self { sock, v6, port })
    }

    pub(super) fn source(&self) -> Source {
        source_of(&self.sock)
    }

    pub(super) fn recv(&self, buf: &mut [u8]) -> io::Result<(usize, UdpPath)> {
        let mut name: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut control = Control([0; 64]);
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_name = (&raw mut name).cast();
        msg.msg_namelen = size_of_val(&name) as libc::socklen_t;
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.0.as_mut_ptr().cast();
        msg.msg_controllen = control.0.len() as _;
        let n = unsafe { libc::recvmsg(self.sock.as_raw_fd(), &raw mut msg, 0) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let remote = if i32::from(name.ss_family) == libc::AF_INET6 {
            let a = unsafe { &*(&raw const name).cast::<libc::sockaddr_in6>() };
            let port = u16::from_be(a.sin6_port);
            match Ipv6Addr::from(a.sin6_addr.s6_addr).to_canonical() {
                IpAddr::V4(ip) => SocketAddr::from((ip, port)),
                // The scope is the interface of a link-local address; an answer needs it.
                IpAddr::V6(ip) => std::net::SocketAddrV6::new(ip, port, 0, a.sin6_scope_id).into(),
            }
        } else {
            let a = unsafe { &*(&raw const name).cast::<libc::sockaddr_in>() };
            let ip = Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr));
            SocketAddr::from((ip, u16::from_be(a.sin_port)))
        };
        let mut local = None;
        let mut c = unsafe { libc::CMSG_FIRSTHDR(&raw const msg) };
        while !c.is_null() {
            let (level, kind) = unsafe { ((*c).cmsg_level, (*c).cmsg_type) };
            let data = unsafe { libc::CMSG_DATA(c) };
            if (level, kind) == (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO) {
                let info = unsafe { data.cast::<libc::in6_pktinfo>().read_unaligned() };
                local = Some(Ipv6Addr::from(info.ipi6_addr.s6_addr).to_canonical());
            } else if (level, kind) == (libc::IPPROTO_IP, libc::IP_PKTINFO) {
                let info = unsafe { data.cast::<libc::in_pktinfo>().read_unaligned() };
                local = Some(Ipv4Addr::from(u32::from_be(info.ipi_addr.s_addr)).into());
            }
            c = unsafe { libc::CMSG_NXTHDR(&raw const msg, c) };
        }
        Ok((n as usize, UdpPath { remote, local }))
    }

    pub(super) fn send(&self, packet: &[u8], path: &UdpPath) -> io::Result<()> {
        let mut name: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let name_len = if self.v6 {
            let a = unsafe { &mut *(&raw mut name).cast::<libc::sockaddr_in6>() };
            a.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            a.sin6_port = path.remote.port().to_be();
            a.sin6_addr.s6_addr = mapped(path.remote.ip()).octets();
            if let SocketAddr::V6(r) = path.remote {
                a.sin6_scope_id = r.scope_id();
            }
            size_of::<libc::sockaddr_in6>()
        } else {
            let IpAddr::V4(ip) = path.remote.ip() else {
                return Err(io::ErrorKind::Unsupported.into());
            };
            let a = unsafe { &mut *(&raw mut name).cast::<libc::sockaddr_in>() };
            a.sin_family = libc::AF_INET as libc::sa_family_t;
            a.sin_port = path.remote.port().to_be();
            a.sin_addr.s_addr = u32::from(ip).to_be();
            size_of::<libc::sockaddr_in>()
        };
        let mut iov = libc::iovec {
            iov_base: packet.as_ptr().cast_mut().cast(),
            iov_len: packet.len(),
        };
        let mut control = Control([0; 64]);
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_name = (&raw mut name).cast();
        msg.msg_namelen = name_len as libc::socklen_t;
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        // The interface stays 0, so that routing picks it for this source address.
        match path.local {
            Some(ip) if self.v6 => {
                let mut info: libc::in6_pktinfo = unsafe { std::mem::zeroed() };
                info.ipi6_addr.s6_addr = mapped(ip).octets();
                put_control(
                    &mut msg,
                    &mut control,
                    libc::IPPROTO_IPV6,
                    libc::IPV6_PKTINFO,
                    info,
                );
            }
            Some(IpAddr::V4(ip)) => {
                let mut info: libc::in_pktinfo = unsafe { std::mem::zeroed() };
                info.ipi_spec_dst.s_addr = u32::from(ip).to_be();
                put_control(
                    &mut msg,
                    &mut control,
                    libc::IPPROTO_IP,
                    libc::IP_PKTINFO,
                    info,
                );
            }
            _ => {}
        }
        if unsafe { libc::sendmsg(self.sock.as_raw_fd(), &raw const msg, 0) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

fn mapped(ip: IpAddr) -> Ipv6Addr {
    match ip {
        IpAddr::V4(ip) => ip.to_ipv6_mapped(),
        IpAddr::V6(ip) => ip,
    }
}

fn put_control<T>(msg: &mut libc::msghdr, control: &mut Control, level: i32, kind: i32, value: T) {
    let len = size_of::<T>() as u32;
    unsafe {
        assert!(libc::CMSG_SPACE(len) as usize <= control.0.len());
        msg.msg_control = control.0.as_mut_ptr().cast();
        msg.msg_controllen = libc::CMSG_SPACE(len) as _;
        let c = libc::CMSG_FIRSTHDR(msg);
        (*c).cmsg_level = level;
        (*c).cmsg_type = kind;
        (*c).cmsg_len = libc::CMSG_LEN(len) as _;
        libc::CMSG_DATA(c).cast::<T>().write_unaligned(value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::UdpSocket;
    use std::time::Duration;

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
        answers_from(&node, "127.0.0.1", "127.0.0.2");
        if node.v6 && UdpSocket::bind("[::1]:0").is_ok() {
            answers_from(&node, "::1", "::1");
        }
    }

    #[test]
    fn works_without_ipv6() {
        let node = NodeUdp::bind_v4(0).unwrap();
        answers_from(&node, "127.0.0.1", "127.0.0.2");
    }
}
