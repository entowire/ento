use std::collections::{BTreeSet, VecDeque};
use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::Arc;

use crate::host::Host;
use crate::types::{Prefix, Prefix4};

const IFF_TUN: libc::c_short = 0x0001;
const IFF_NO_PI: libc::c_short = 0x1000;
const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
const TUNGETIFF: libc::c_ulong = 0x8004_54d2;

/// Firewall mark (`"ENTO"`) set on all outer control/data/relay sockets so they bypass our exit table.
pub const ENTO_FWMARK: u32 = 0x454e_544f;
/// Dedicated Linux routing table for `--exit` default routes (separate from `wg-quick`'s 51820).
pub const ENTO_ROUTE_TABLE: u32 = 51890;
const ENTO_RULE_PRIO_SUPPRESS: u32 = 9999;
const ENTO_RULE_PRIO_EXIT: u32 = 10000;

// Linux NETLINK_ROUTE constants (stable kernel ABI across all Linux distros)
const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_ACK: u16 = 0x0004;
const NLM_F_DUMP: u16 = 0x0300;
const NLM_F_EXCL: u16 = 0x0200;
const NLM_F_REPLACE: u16 = 0x0100;
const NLM_F_CREATE: u16 = 0x0400;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;

const RTM_SETLINK: u16 = 19;
const RTM_NEWADDR: u16 = 20;
const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;
const RTM_GETROUTE: u16 = 26;
const RTM_NEWRULE: u16 = 32;
const RTM_DELRULE: u16 = 33;

const IFLA_MTU: u16 = 4;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RTA_TABLE: u16 = 15;

const FRA_PRIORITY: u16 = 6;
const FRA_FWMARK: u16 = 10;
const FRA_SUPPRESS_PREFIXLEN: u16 = 14;
const FRA_TABLE: u16 = 15;
const FRA_FWMASK: u16 = 16;
const FR_ACT_TO_TBL: u8 = 1;
const FIB_RULE_INVERT: u32 = 0x0000_0002;

const RT_TABLE_MAIN: u8 = 254;
const RT_TABLE_LOCAL: u32 = 255;
const RTPROT_BOOT: u8 = 3;
const RT_SCOPE_UNIVERSE: u8 = 0;
const RT_SCOPE_LINK: u8 = 253;
const RTN_UNICAST: u8 = 1;
const RTN_BLACKHOLE: u8 = 6;
const RTN_UNREACHABLE: u8 = 7;
const RTN_PROHIBIT: u8 = 8;

#[repr(C)]
struct IfReq {
    ifr_name: [u8; libc::IFNAMSIZ],
    ifr_flags: libc::c_short,
    _pad: [u8; 22],
}

/// The tunnel ento needs from a system that creates it itself, such as Android's `VpnService`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunRequest {
    pub v4: Ipv4Addr,
    pub v4_prefix: u8,
    pub v6: Ipv6Addr,
    pub v6_prefix: u8,
    pub mtu: u16,
    /// Routes of other devices as `(CIDR, is_v6)`, without the network's own prefixes.
    pub routes: BTreeSet<(String, bool)>,
    /// All other traffic goes into the tunnel too, because an exit is in use.
    pub default_route: bool,
    /// The DNS server for all names, an address inside the tunnel. Without it the system keeps its own.
    pub dns: Option<Ipv6Addr>,
}

struct Provided {
    request: TunRequest,
    host: Arc<dyn Host>,
}

/// Userspace Linux TUN device (`/dev/net/tun`, `IFF_TUN | IFF_NO_PI`, non-blocking),
/// configured directly via Linux `NETLINK_ROUTE` with zero external binary dependencies.
pub struct TunDevice {
    pub name: String,
    file: File,
    provided: Option<Provided>,
    ipv6: bool,
    /// Refusals of IPv6 connections, read as if the system had sent them. Only used without IPv6.
    refusals: VecDeque<Vec<u8>>,
}

impl IfReq {
    fn name(&self) -> String {
        let end = self
            .ifr_name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(libc::IFNAMSIZ);
        String::from_utf8_lossy(&self.ifr_name[..end]).into_owned()
    }
}

/// Set O_NONBLOCK so our event loop never stalls on TUN reads.
fn set_nonblocking(file: &File) -> io::Result<()> {
    let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    if flags < 0
        || unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn accept_provided_fd(fd: OwnedFd) -> io::Result<(String, File)> {
    let file = File::from(fd);
    set_nonblocking(&file)?;
    let mut req = IfReq {
        ifr_name: [0u8; libc::IFNAMSIZ],
        ifr_flags: 0,
        _pad: [0u8; 22],
    };
    if unsafe { libc::ioctl(file.as_raw_fd(), TUNGETIFF as _, &mut req) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((req.name(), file))
}

impl TunDevice {
    pub fn open(name: &str) -> io::Result<Self> {
        if name.is_empty() || name.len() >= libc::IFNAMSIZ {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid TUN interface name",
            ));
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/net/tun")?;

        let mut req = IfReq {
            ifr_name: [0u8; libc::IFNAMSIZ],
            ifr_flags: IFF_TUN | IFF_NO_PI,
            _pad: [0u8; 22],
        };
        let cname = CString::new(name)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in iface name"))?;
        let bytes = cname.as_bytes_with_nul();
        req.ifr_name[..bytes.len()].copy_from_slice(bytes);

        let ret = unsafe { libc::ioctl(file.as_raw_fd(), TUNSETIFF as _, &mut req) };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }

        set_nonblocking(&file)?;
        let actual_name = req.name();
        Ok(Self {
            name: actual_name,
            file,
            provided: None,
            ipv6: true,
            refusals: VecDeque::new(),
        })
    }

    /// Use a tunnel created and configured by the system instead of opening and configuring one.
    pub fn from_host(request: TunRequest, host: Arc<dyn Host>) -> io::Result<Self> {
        let (name, file) = accept_provided_fd(host.create_tunnel(&request)?)?;
        Ok(Self {
            name,
            file,
            provided: Some(Provided { request, host }),
            ipv6: true,
            refusals: VecDeque::new(),
        })
    }

    pub fn has_ipv6(&self) -> bool {
        self.ipv6
    }

    pub fn is_provided(&self) -> bool {
        self.provided.is_some()
    }

    /// Ask the system for a tunnel with these routes, if they changed. The current tunnel stays in
    /// use until its replacement exists, and also if there is none.
    pub fn replace_provided_routes(&mut self, routes: &BTreeSet<(String, bool)>) -> io::Result<()> {
        let Some(p) = self.provided.as_mut().filter(|p| p.request.routes != *routes) else {
            return Ok(());
        };
        let request = TunRequest {
            routes: routes.clone(),
            ..p.request.clone()
        };
        let (name, file) = accept_provided_fd(p.host.create_tunnel(&request)?)?;
        p.request = request;
        self.name = name;
        self.file = file;
        Ok(())
    }

    pub fn configure(
        &mut self,
        v4: Ipv4Addr,
        v4_prefix: u8,
        v6: Ipv6Addr,
        mtu: u16,
    ) -> io::Result<()> {
        let idx = if_index(&self.name)?;
        // Many servers turn IPv6 off for new interfaces, to keep their network cards without it. ento's own
        // interface needs it. Off for `all` means that nobody wants it on this machine: then it stays off.
        let conf = |name: &str| format!("/proc/sys/net/ipv6/conf/{name}/disable_ipv6");
        let is_off = |name: &str| std::fs::read_to_string(conf(name)).is_ok_and(|v| v.trim() != "0");
        if is_off(&self.name) && !is_off("all") && std::fs::write(conf(&self.name), "0").is_ok() {
            println!(
                "IPv6 is off for new interfaces on this system; turned it on for {} only",
                self.name
            );
        }
        nl_set_link_up_mtu(idx, mtu as u32)?;
        nl_add_addr(idx, IpAddr::V4(v4), v4_prefix)?;
        // Without IPv6 (a kernel without it, or a container that may not turn it on) IPv4 still works.
        if let Err(e) = nl_add_addr(idx, IpAddr::V6(v6), 48) {
            if !matches!(
                e.raw_os_error(),
                Some(libc::EAFNOSUPPORT | libc::EOPNOTSUPP | libc::EACCES)
            ) {
                return Err(e);
            }
            self.ipv6 = false;
            eprintln!(
                "warning: IPv6 is off on this system, so {} has only an IPv4 address ({e})",
                self.name
            );
        }
        Ok(())
    }

    /// Add a non-default subnet route in `main` using `NLM_F_CREATE | NLM_F_EXCL`
    /// so we NEVER overwrite an existing kernel/LAN route.
    pub fn add_route_excl(&self, cidr: &str, is_v6: bool) -> io::Result<()> {
        let idx = if_index(&self.name)?;
        let (ip, len) = parse_cidr(cidr, is_v6)?;
        nl_route(true, true, RT_TABLE_MAIN as u32, ip, len, idx, None)
    }

    pub fn del_route(&self, cidr: &str, is_v6: bool) -> io::Result<()> {
        let idx = if_index(&self.name)?;
        let (ip, len) = parse_cidr(cidr, is_v6)?;
        match nl_route(false, false, RT_TABLE_MAIN as u32, ip, len, idx, None) {
            Err(e) if e.raw_os_error() == Some(libc::ESRCH) => Ok(()),
            other => other,
        }
    }

    /// Install `--exit` policy routing (table 51820 + fwmark bypass + `suppress_prefixlength 0`)
    /// for BOTH IPv4 and IPv6 so unmarked default traffic never leaks directly even if the exit
    /// lacks IPv6 or is revoked.
    pub fn install_exit_policy_routing(&self) -> io::Result<()> {
        let idx = if_index(&self.name)?;
        // Default routes inside dedicated table 51890 (v4 + v6), NLM_F_EXCL so we never overwrite another program's route
        nl_route(
            true,
            true,
            ENTO_ROUTE_TABLE,
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            0,
            idx,
            None,
        )?;
        let _ = nl_route(
            true,
            true,
            ENTO_ROUTE_TABLE,
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            0,
            idx,
            None,
        );

        // Clean any stale rules first so we never duplicate priorities
        cleanup_exit_policy_routing();

        // Priority 9999: lookup main suppress_prefixlength 0 (local LANs & non-default routes win)
        nl_rule(
            true,
            libc::AF_INET as u8,
            ENTO_RULE_PRIO_SUPPRESS,
            RT_TABLE_MAIN as u32,
            None,
            Some(0),
            false,
        )?;
        let _ = nl_rule(
            true,
            libc::AF_INET6 as u8,
            ENTO_RULE_PRIO_SUPPRESS,
            RT_TABLE_MAIN as u32,
            None,
            Some(0),
            false,
        );

        // Priority 10000: not fwmark ENTO_FWMARK lookup 51820 (our marked outer sockets bypass exit!)
        nl_rule(
            true,
            libc::AF_INET as u8,
            ENTO_RULE_PRIO_EXIT,
            ENTO_ROUTE_TABLE,
            Some(ENTO_FWMARK),
            None,
            true,
        )?;
        let _ = nl_rule(
            true,
            libc::AF_INET6 as u8,
            ENTO_RULE_PRIO_EXIT,
            ENTO_ROUTE_TABLE,
            Some(ENTO_FWMARK),
            None,
            true,
        );
        Ok(())
    }

    pub fn read_packet(&mut self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        if let Some(refusal) = self.refusals.pop_front() {
            buf[..refusal.len()].copy_from_slice(&refusal);
            return Ok(Some(refusal.len()));
        }
        match self.file.read(buf) {
            Ok(n) => Ok(Some(n)),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub fn write_packet(&mut self, pkt: &[u8]) -> io::Result<usize> {
        // The other devices know an IPv6 address for this one. The system drops what arrives there, and
        // a program would wait for seconds before it tries IPv4. A refusal makes it do so at once.
        if !self.ipv6
            && self.refusals.len() < 64
            && let Some(refusal) = refuse_ipv6_connection(pkt)
        {
            self.refusals.push_back(refusal);
            return Ok(pkt.len());
        }
        self.file.write(pkt)
    }

    pub fn raw_fd(&self) -> i32 {
        self.file.as_raw_fd()
    }
}

/// The reset that answers a new TCP connection over IPv6 (RFC 9293, 3.5.2); nothing for other packets.
fn refuse_ipv6_connection(pkt: &[u8]) -> Option<Vec<u8>> {
    const SYN: u8 = 0x02;
    const RST: u8 = 0x04;
    const ACK: u8 = 0x10;
    let tcp = pkt.get(40..60)?;
    if pkt[0] >> 4 != 6 || pkt[6] != 6 || tcp[13] & (SYN | RST | ACK) != SYN {
        return None;
    }
    let mut out = vec![0u8; 60];
    out[0] = 0x60;
    out[5] = 20; // payload length
    out[6] = 6; // TCP
    out[7] = 64; // hop limit
    out[8..24].copy_from_slice(&pkt[24..40]);
    out[24..40].copy_from_slice(&pkt[8..24]);
    out[40..42].copy_from_slice(&tcp[2..4]);
    out[42..44].copy_from_slice(&tcp[0..2]);
    let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
    // The SYN counts as one byte, and data in it is acknowledged too.
    let payload = usize::from(u16::from_be_bytes([pkt[4], pkt[5]]));
    let data = payload.saturating_sub(usize::from(tcp[12] >> 4) * 4) as u32;
    out[48..52].copy_from_slice(&seq.wrapping_add(1).wrapping_add(data).to_be_bytes());
    out[52] = 5 << 4; // header length in words
    out[53] = RST | ACK;
    // Checksum over the addresses, the length, the protocol and the TCP header.
    let mut sum = 20u32 + 6;
    for w in out[8..60].chunks(2) {
        sum += u32::from(u16::from_be_bytes([w[0], w[1]]));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    out[56..58].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    Some(out)
}

/// Remove any ento exit policy-routing rules (called on clean shutdown AND at startup to clear leftovers).
pub fn cleanup_exit_policy_routing() {
    for &fam in &[libc::AF_INET as u8, libc::AF_INET6 as u8] {
        // Loop a few times in case duplicates existed from an older run
        for _ in 0..4 {
            if nl_rule(
                false,
                fam,
                ENTO_RULE_PRIO_EXIT,
                ENTO_ROUTE_TABLE,
                Some(ENTO_FWMARK),
                None,
                true,
            )
            .is_err()
            {
                break;
            }
        }
        for _ in 0..4 {
            if nl_rule(
                false,
                fam,
                ENTO_RULE_PRIO_SUPPRESS,
                RT_TABLE_MAIN as u32,
                None,
                Some(0),
                false,
            )
            .is_err()
            {
                break;
            }
        }
    }
}

fn parse_cidr(cidr: &str, is_v6: bool) -> io::Result<(IpAddr, u8)> {
    let (ip_s, len_s) = cidr
        .split_once('/')
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid CIDR"))?;
    let len: u8 = len_s
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid prefix len"))?;
    if is_v6 {
        let ip: Ipv6Addr = ip_s
            .parse()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid IPv6"))?;
        Ok((IpAddr::V6(ip), len))
    } else {
        let ip: Ipv4Addr = ip_s
            .parse()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid IPv4"))?;
        Ok((IpAddr::V4(ip), len))
    }
}

pub fn iface_exists(name: &str) -> bool {
    CString::new(name)
        .ok()
        .is_some_and(|c| unsafe { libc::if_nametoindex(c.as_ptr()) } != 0)
}

fn if_index(name: &str) -> io::Result<u32> {
    let cname = CString::new(name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in iface name"))?;
    let idx = unsafe { libc::if_nametoindex(cname.as_ptr()) };
    if idx == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(idx)
}

fn nl_push_hdr(buf: &mut Vec<u8>, msg_type: u16, flags: u16) {
    buf.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_len (patched before send)
    buf.extend_from_slice(&msg_type.to_ne_bytes());
    buf.extend_from_slice(&flags.to_ne_bytes());
    buf.extend_from_slice(&1u32.to_ne_bytes()); // nlmsg_seq
    buf.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_pid
}

fn nl_push_attr(buf: &mut Vec<u8>, rta_type: u16, data: &[u8]) {
    let len = (4 + data.len()) as u16;
    buf.extend_from_slice(&len.to_ne_bytes());
    buf.extend_from_slice(&rta_type.to_ne_bytes());
    buf.extend_from_slice(data);
    while buf.len() % 4 != 0 {
        buf.push(0);
    }
}

fn nl_exchange(msg: &mut Vec<u8>) -> io::Result<()> {
    let len = msg.len() as u32;
    msg[0..4].copy_from_slice(&len.to_ne_bytes());

    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }

    let mut sa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    sa.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    let sent = unsafe {
        libc::sendto(
            fd,
            msg.as_ptr().cast(),
            msg.len(),
            0,
            (&sa as *const libc::sockaddr_nl).cast(),
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if sent < 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(err);
    }

    let mut resp = [0u8; 4096];
    let n = unsafe { libc::recv(fd, resp.as_mut_ptr().cast(), resp.len(), 0) };
    let recv_err = if n < 0 {
        Some(io::Error::last_os_error())
    } else {
        None
    };
    unsafe { libc::close(fd) };
    if let Some(e) = recv_err {
        return Err(e);
    }
    let n = n as usize;
    if n < 20 {
        return Err(io::Error::other("short netlink ack"));
    }
    let rtype = u16::from_ne_bytes([resp[4], resp[5]]);
    if rtype == NLMSG_ERROR {
        let code = i32::from_ne_bytes([resp[16], resp[17], resp[18], resp[19]]);
        if code != 0 {
            return Err(io::Error::from_raw_os_error(-code));
        }
    }
    Ok(())
}

fn nl_set_link_up_mtu(ifindex: u32, mtu: u32) -> io::Result<()> {
    let mut msg = Vec::with_capacity(64);
    nl_push_hdr(&mut msg, RTM_SETLINK, NLM_F_REQUEST | NLM_F_ACK);
    msg.push(0); // ifi_family = AF_UNSPEC
    msg.push(0); // _pad
    msg.extend_from_slice(&0u16.to_ne_bytes()); // ifi_type
    msg.extend_from_slice(&(ifindex as i32).to_ne_bytes());
    msg.extend_from_slice(&(libc::IFF_UP as u32).to_ne_bytes());
    msg.extend_from_slice(&(libc::IFF_UP as u32).to_ne_bytes());
    nl_push_attr(&mut msg, IFLA_MTU, &mtu.to_ne_bytes());
    nl_exchange(&mut msg)
}

fn nl_add_addr(ifindex: u32, ip: IpAddr, prefix_len: u8) -> io::Result<()> {
    let mut msg = Vec::with_capacity(64);
    nl_push_hdr(
        &mut msg,
        RTM_NEWADDR,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
    );
    let family = match ip {
        IpAddr::V4(_) => libc::AF_INET as u8,
        IpAddr::V6(_) => libc::AF_INET6 as u8,
    };
    msg.push(family);
    msg.push(prefix_len);
    msg.push(0); // ifa_flags
    msg.push(0); // ifa_scope
    msg.extend_from_slice(&ifindex.to_ne_bytes());
    match ip {
        IpAddr::V4(v4) => {
            nl_push_attr(&mut msg, IFA_LOCAL, &v4.octets());
            nl_push_attr(&mut msg, IFA_ADDRESS, &v4.octets());
        }
        IpAddr::V6(v6) => {
            nl_push_attr(&mut msg, IFA_LOCAL, &v6.octets());
            nl_push_attr(&mut msg, IFA_ADDRESS, &v6.octets());
        }
    }
    nl_exchange(&mut msg)
}

fn nl_route(
    add: bool,
    excl: bool,
    table: u32,
    dst: IpAddr,
    prefix_len: u8,
    oif: u32,
    gw: Option<IpAddr>,
) -> io::Result<()> {
    let mut msg = Vec::with_capacity(112);
    let (rtype, flags) = if add {
        let mode = if excl { NLM_F_EXCL } else { NLM_F_REPLACE };
        (RTM_NEWROUTE, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | mode)
    } else {
        (RTM_DELROUTE, NLM_F_REQUEST | NLM_F_ACK)
    };
    nl_push_hdr(&mut msg, rtype, flags);
    let family = match dst {
        IpAddr::V4(_) => libc::AF_INET as u8,
        IpAddr::V6(_) => libc::AF_INET6 as u8,
    };
    let scope = if !add || gw.is_some() || dst.is_ipv6() {
        RT_SCOPE_UNIVERSE
    } else {
        RT_SCOPE_LINK
    };
    let tbl_u8 = if table <= 255 { table as u8 } else { 0 };
    // struct rtmsg (12 bytes)
    msg.push(family);
    msg.push(prefix_len);
    msg.push(0); // rtm_src_len
    msg.push(0); // rtm_tos
    msg.push(tbl_u8);
    msg.push(if add { RTPROT_BOOT } else { 0 });
    msg.push(scope);
    msg.push(RTN_UNICAST);
    msg.extend_from_slice(&0u32.to_ne_bytes()); // rtm_flags

    if table > 255 {
        nl_push_attr(&mut msg, RTA_TABLE, &table.to_ne_bytes());
    }
    if prefix_len > 0 {
        match dst {
            IpAddr::V4(v4) => nl_push_attr(&mut msg, RTA_DST, &v4.octets()),
            IpAddr::V6(v6) => nl_push_attr(&mut msg, RTA_DST, &v6.octets()),
        }
    }
    nl_push_attr(&mut msg, RTA_OIF, &oif.to_ne_bytes());
    if let Some(g) = gw {
        match g {
            IpAddr::V4(v4) => nl_push_attr(&mut msg, RTA_GATEWAY, &v4.octets()),
            IpAddr::V6(v6) => nl_push_attr(&mut msg, RTA_GATEWAY, &v6.octets()),
        }
    }
    nl_exchange(&mut msg)
}

fn nl_rule(
    add: bool,
    family: u8,
    priority: u32,
    table: u32,
    fwmark: Option<u32>,
    suppress_prefixlen: Option<u32>,
    invert: bool,
) -> io::Result<()> {
    let mut msg = Vec::with_capacity(96);
    let (rtype, flags) = if add {
        (RTM_NEWRULE, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL)
    } else {
        (RTM_DELRULE, NLM_F_REQUEST | NLM_F_ACK)
    };
    nl_push_hdr(&mut msg, rtype, flags);
    let tbl_u8 = if table <= 255 { table as u8 } else { 0 };
    let rule_flags: u32 = if invert { FIB_RULE_INVERT } else { 0 };
    // struct fib_rule_hdr (12 bytes)
    msg.push(family);
    msg.push(0); // dst_len
    msg.push(0); // src_len
    msg.push(0); // tos
    msg.push(tbl_u8);
    msg.push(0); // res1
    msg.push(0); // res2
    msg.push(FR_ACT_TO_TBL);
    msg.extend_from_slice(&rule_flags.to_ne_bytes());

    nl_push_attr(&mut msg, FRA_PRIORITY, &priority.to_ne_bytes());
    if table > 255 {
        nl_push_attr(&mut msg, FRA_TABLE, &table.to_ne_bytes());
    }
    if let Some(m) = fwmark {
        nl_push_attr(&mut msg, FRA_FWMARK, &m.to_ne_bytes());
        nl_push_attr(&mut msg, FRA_FWMASK, &0xffff_ffffu32.to_ne_bytes());
    }
    if let Some(sp) = suppress_prefixlen {
        nl_push_attr(&mut msg, FRA_SUPPRESS_PREFIXLEN, &sp.to_ne_bytes());
    }
    nl_exchange(&mut msg)
}

/// Set `SO_MARK` on a socket (requires CAP_NET_ADMIN; ignored if unprivileged).
pub fn set_socket_mark(fd: i32, mark: u32) {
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
pub fn connect_tcp_marked_nonblocking(addr: SocketAddr) -> io::Result<(TcpStream, bool)> {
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
    let mss: libc::c_int = 1200;
    unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_MAXSEG,
            (&mss as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }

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

/// Non-blocking check whether an in-progress `connect()` on `fd` has finished.
/// Returns `Ok(false)` while still connecting, `Ok(true)` when connected, or `Err` on connect failure.
pub fn check_tcp_connect_ready(fd: i32) -> io::Result<bool> {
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
pub fn connect_tcp_marked(addr: SocketAddr, timeout_ms: i32) -> io::Result<TcpStream> {
    let (stream, connected) = connect_tcp_marked_nonblocking(addr)?;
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

pub fn format_prefix4(p: Prefix4) -> String {
    format!("{}/{}", Ipv4Addr::from(p.addr), p.len)
}

fn mask_v4_prefix(addr: [u8; 4], len: u8) -> Option<Prefix4> {
    if len == 0 || len > 32 {
        return None;
    }
    let mask = !0u32 << (32 - len);
    let masked = (u32::from_be_bytes(addr) & mask).to_be_bytes();
    Prefix4::new(masked, len).ok()
}

fn if_name_from_index(idx: u32) -> Option<String> {
    if idx == 0 {
        return None;
    }
    let mut buf = [0 as libc::c_char; libc::IFNAMSIZ];
    let ptr = unsafe { libc::if_indextoname(idx, buf.as_mut_ptr()) };
    if ptr.is_null() {
        return None;
    }
    let s = unsafe { std::ffi::CStr::from_ptr(ptr) }
        .to_string_lossy()
        .into_owned();
    Some(s)
}

/// Dump all non-default IPv4 routes (excluding loopback and `RT_TABLE_LOCAL`) via `NETLINK_ROUTE`.
fn nl_dump_ipv4_routes(exclude_iface: Option<&str>) -> Vec<(Prefix4, String)> {
    let mut out = Vec::new();
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if fd < 0 {
        return out;
    }

    let mut req = Vec::with_capacity(32);
    nl_push_hdr(&mut req, RTM_GETROUTE, NLM_F_REQUEST | NLM_F_DUMP);
    // struct rtmsg (12 bytes): family = AF_INET, rest 0
    req.push(libc::AF_INET as u8);
    req.extend_from_slice(&[0u8; 11]);
    let req_len = req.len() as u32;
    req[0..4].copy_from_slice(&req_len.to_ne_bytes());

    let mut sa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    sa.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    let sent = unsafe {
        libc::sendto(
            fd,
            req.as_ptr().cast(),
            req.len(),
            0,
            (&sa as *const libc::sockaddr_nl).cast(),
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if sent < 0 {
        unsafe { libc::close(fd) };
        return out;
    }

    let mut buf = vec![0u8; 32768];
    let mut done = false;
    while !done {
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n <= 0 {
            break;
        }
        let n = n as usize;
        let mut pos = 0usize;
        while pos + 16 <= n {
            let nlmsg_len = u32::from_ne_bytes([buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]]) as usize;
            let nlmsg_type = u16::from_ne_bytes([buf[pos + 4], buf[pos + 5]]);
            if nlmsg_len < 16 || pos + nlmsg_len > n {
                done = true;
                break;
            }
            if nlmsg_type == NLMSG_DONE || nlmsg_type == NLMSG_ERROR {
                done = true;
                break;
            }
            if nlmsg_type == RTM_NEWROUTE && nlmsg_len >= 28 {
                let rtm = &buf[pos + 16..pos + 28];
                let family = rtm[0];
                let dst_len = rtm[1];
                let rtm_table = rtm[4] as u32;
                let rtm_type = rtm[7];
                if family == libc::AF_INET as u8
                    && (1..=32).contains(&dst_len)
                    && matches!(
                        rtm_type,
                        RTN_UNICAST | RTN_BLACKHOLE | RTN_UNREACHABLE | RTN_PROHIBIT
                    )
                {
                    let mut table = rtm_table;
                    let mut dst: Option<[u8; 4]> = None;
                    let mut oif: Option<u32> = None;
                    let mut apos = pos + 28;
                    let aend = pos + nlmsg_len;
                    while apos + 4 <= aend {
                        let rta_len = u16::from_ne_bytes([buf[apos], buf[apos + 1]]) as usize;
                        let rta_type = u16::from_ne_bytes([buf[apos + 2], buf[apos + 3]]);
                        if rta_len < 4 || apos + rta_len > aend {
                            break;
                        }
                        let val = &buf[apos + 4..apos + rta_len];
                        match rta_type {
                            RTA_DST if val.len() >= 4 => {
                                dst = Some([val[0], val[1], val[2], val[3]]);
                            }
                            RTA_OIF if val.len() >= 4 => {
                                oif = Some(u32::from_ne_bytes([val[0], val[1], val[2], val[3]]));
                            }
                            RTA_TABLE if val.len() >= 4 => {
                                table = u32::from_ne_bytes([val[0], val[1], val[2], val[3]]);
                            }
                            _ => {}
                        }
                        apos += (rta_len + 3) & !3;
                    }
                    if table != RT_TABLE_LOCAL {
                        if let Some(d) = dst {
                            if let Some(pref) = mask_v4_prefix(d, dst_len) {
                                let iface = oif
                                    .and_then(if_name_from_index)
                                    .unwrap_or_else(|| "routing table".to_string());
                                if iface != "lo" && exclude_iface != Some(iface.as_str()) {
                                    out.push((pref, iface));
                                }
                            }
                        }
                    }
                }
            }
            pos += (nlmsg_len + 3) & !3;
        }
    }
    unsafe { libc::close(fd) };
    out
}

/// Gather all non-loopback IPv4 interface addresses and non-default kernel routes on this machine,
/// paired with the interface name (excluding `exclude_iface` when provided).
pub fn gather_machine_ipv4_prefixes(exclude_iface: Option<&str>) -> Vec<(Prefix4, String)> {
    let mut out: Vec<(Prefix4, String)> = Vec::new();
    let mut push_unique = |p: Prefix4, iface: String| {
        if !out.iter().any(|(ep, ei)| *ep == p && *ei == iface) {
            out.push((p, iface));
        }
    };

    // 1. Interface IPv4 addresses (including DOWN interfaces) via getifaddrs
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut ifap) } == 0 {
        let mut cur = ifap;
        while !cur.is_null() {
            let ifa = unsafe { &*cur };
            cur = ifa.ifa_next;
            let flags = ifa.ifa_flags as i32;
            if (flags & libc::IFF_LOOPBACK) != 0 {
                continue;
            }
            if ifa.ifa_name.is_null() || ifa.ifa_addr.is_null() || ifa.ifa_netmask.is_null() {
                continue;
            }
            let name = unsafe { std::ffi::CStr::from_ptr(ifa.ifa_name) }
                .to_string_lossy()
                .into_owned();
            if name == "lo" || exclude_iface == Some(name.as_str()) {
                continue;
            }
            let fam = unsafe { (*ifa.ifa_addr).sa_family } as i32;
            if fam == libc::AF_INET {
                let sa = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                let nm = unsafe { &*(ifa.ifa_netmask as *const libc::sockaddr_in) };
                let ip = Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr));
                let mask = u32::from_be(nm.sin_addr.s_addr);
                let len = mask.leading_ones() as u8;
                if let Some(pref) = mask_v4_prefix(ip.octets(), len) {
                    push_unique(pref, name);
                }
            }
        }
        unsafe { libc::freeifaddrs(ifap) };
    }

    // 2. Non-default IPv4 kernel routes via NETLINK_ROUTE
    for (pref, iface) in nl_dump_ipv4_routes(exclude_iface) {
        push_unique(pref, iface);
    }

    out
}

/// Pick a random `/20` inside `100.64.0.0/10` that does not overlap any existing IPv4 prefix in `existing`.
pub fn pick_random_cgnat_20(existing: &[(Prefix4, String)]) -> Result<Prefix4, String> {
    let mut free = Vec::with_capacity(1024);
    for k in 0u32..1024 {
        let ip = (0x6440_0000u32 | (k << 12)).to_be_bytes();
        let cand = Prefix4 { addr: ip, len: 20 };
        let cand_p = Prefix::V4(cand);
        if !existing.iter().any(|(p, _)| cand_p.overlaps(&Prefix::V4(*p))) {
            free.push(cand);
        }
    }
    if free.is_empty() {
        return Err(
            "no free /20 subnet left in 100.64.0.0/10 on this machine; specify one with --ipv4 CIDR"
                .into(),
        );
    }
    let idx = (rand::random::<u64>() as usize) % free.len();
    Ok(free[idx])
}

/// Find any IPv4 addresses or non-default routes on this machine that overlap `net`.
pub fn find_ipv4_overlaps(net: Prefix4, exclude_iface: Option<&str>) -> Vec<(Prefix4, String)> {
    let net_p = Prefix::V4(net);
    gather_machine_ipv4_prefixes(exclude_iface)
        .into_iter()
        .filter(|(p, _)| net_p.overlaps(&Prefix::V4(*p)))
        .collect()
}

/// Print a warning to stderr if `net` overlaps any IPv4 address or route on this machine.
pub fn warn_ipv4_overlap(net: Prefix4, exclude_iface: Option<&str>) {
    for (existing, iface) in find_ipv4_overlaps(net, exclude_iface) {
        eprintln!(
            "warning: network IPv4 range {} overlaps {} on {} (IPv4 may clash; IPv6 still works)",
            format_prefix4(net),
            format_prefix4(existing),
            iface,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pick_random_cgnat_20_avoids_overlaps() {
        let cgnat = Prefix::V4(Prefix4::new([100, 64, 0, 0], 10).unwrap());
        // Block 100.64.0.0/11 (first half) and 100.96.0.0/12 + 100.112.0.0/13 + 100.120.0.0/14 + 100.124.0.0/15 + 100.126.0.0/16 + 100.127.0.0/17 + 100.127.128.0/18 + 100.127.192.0/19 + 100.127.224.0/20
        // leaving ONLY 100.127.240.0/20 free!
        let occupied = vec![
            (Prefix4::new([100, 64, 0, 0], 11).unwrap(), "eth0".into()),
            (Prefix4::new([100, 96, 0, 0], 12).unwrap(), "eth0".into()),
            (Prefix4::new([100, 112, 0, 0], 13).unwrap(), "eth0".into()),
            (Prefix4::new([100, 120, 0, 0], 14).unwrap(), "eth0".into()),
            (Prefix4::new([100, 124, 0, 0], 15).unwrap(), "eth0".into()),
            (Prefix4::new([100, 126, 0, 0], 16).unwrap(), "eth0".into()),
            (Prefix4::new([100, 127, 0, 0], 17).unwrap(), "eth0".into()),
            (Prefix4::new([100, 127, 128, 0], 18).unwrap(), "eth0".into()),
            (Prefix4::new([100, 127, 192, 0], 19).unwrap(), "eth0".into()),
            (Prefix4::new([100, 127, 224, 0], 20).unwrap(), "eth0".into()),
        ];
        let picked = pick_random_cgnat_20(&occupied).unwrap();
        assert_eq!(picked, Prefix4::new([100, 127, 240, 0], 20).unwrap());
        assert!(cgnat.overlaps(&Prefix::V4(picked)));

        // Adding a smaller /24 inside that last /20 must exhaust all free /20s
        let mut full = occupied;
        full.push((Prefix4::new([100, 127, 245, 0], 24).unwrap(), "ento0".into()));
        assert!(pick_random_cgnat_20(&full).is_err());
    }
}
