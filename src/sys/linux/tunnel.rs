//! The tunnel interface (`/dev/net/tun`) and routing, set up with netlink and without other programs.

use std::collections::{BTreeSet, VecDeque};
use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::Arc;

use super::{ENTO_FWMARK, Source};
use crate::host::Host;
use crate::tun::{TunRequest, mask_v4_prefix, parse_cidr, refuse_ipv6_connection};
use crate::types::Prefix4;

const IFF_TUN: libc::c_short = 0x0001;
const IFF_NO_PI: libc::c_short = 0x1000;
const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
const TUNGETIFF: libc::c_ulong = 0x8004_54d2;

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
    /// Creates the interface; the error says what to do.
    pub fn open(name: &str) -> Result<Self, String> {
        Self::create(name).map_err(|e| match e.raw_os_error() {
            Some(libc::EBUSY) => {
                format!("interface '{name}' is already in use; pick another name with --iface NAME")
            }
            Some(libc::EINVAL) if iface_exists(name) => format!(
                "interface '{name}' already exists (not a TUN device); pick another name with --iface NAME"
            ),
            Some(libc::EPERM | libc::EACCES) => {
                "permission denied opening /dev/net/tun (run as root or with CAP_NET_ADMIN)".into()
            }
            _ => format!("open TUN {name}: {e}"),
        })
    }

    fn create(name: &str) -> io::Result<Self> {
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

    pub fn source(&self) -> Source {
        self.file.as_raw_fd()
    }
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
pub fn ipv4_routes(exclude_iface: Option<&str>) -> Vec<(Prefix4, String)> {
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
