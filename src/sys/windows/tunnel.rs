//! The tunnel interface, made by the Wintun driver, and its routes. All of it is gone when ento ends.

use std::collections::{BTreeSet, VecDeque};
use std::ffi::c_void;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use sha2::{Digest, Sha256};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_BUFFER_OVERFLOW, ERROR_MOD_NOT_FOUND, ERROR_NO_MORE_ITEMS, ERROR_NOT_FOUND,
    ERROR_OBJECT_ALREADY_EXISTS, GetLastError, HANDLE,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceLuidToAlias, CreateIpForwardEntry2,
    CreateUnicastIpAddressEntry, DeleteIpForwardEntry2, FreeMibTable, GetIpForwardTable2,
    GetIpInterfaceEntry, InitializeIpForwardEntry, InitializeIpInterfaceEntry,
    InitializeUnicastIpAddressEntry, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, SetIpInterfaceEntry,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{
    ADDRESS_FAMILY, AF_INET, AF_INET6, IpDadStatePreferred, RouterDiscoveryDisabled,
};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows_sys::Win32::System::Threading::SetEvent;
use windows_sys::core::GUID;

use super::socket::{set_exit_in_use, to_sockaddr};
use super::{Source, check, from_wide, interface_addresses, ip_of, wide};
use crate::host::Host;
use crate::tun::{TunRequest, mask_v4_prefix, parse_cidr, refuse_ipv6_connection};
use crate::types::Prefix4;

/// Bytes for packets on their way from the system to ento, and as many for the other way.
const RING_BYTES: u32 = 8 << 20;

type Adapter = *mut c_void;
type Session = *mut c_void;

/// The functions of `wintun.dll`.
struct Wintun {
    create_adapter: unsafe extern "system" fn(*const u16, *const u16, *const GUID) -> Adapter,
    close_adapter: unsafe extern "system" fn(Adapter),
    adapter_luid: unsafe extern "system" fn(Adapter, *mut NET_LUID_LH),
    start_session: unsafe extern "system" fn(Adapter, u32) -> Session,
    end_session: unsafe extern "system" fn(Session),
    read_event: unsafe extern "system" fn(Session) -> HANDLE,
    receive: unsafe extern "system" fn(Session, *mut u32) -> *mut u8,
    release: unsafe extern "system" fn(Session, *const u8),
    allocate: unsafe extern "system" fn(Session, u32) -> *mut u8,
    send: unsafe extern "system" fn(Session, *const u8),
}

/// The library next to our program; one from anywhere else is not used.
fn wintun() -> Result<&'static Wintun, String> {
    static LIB: OnceLock<Result<Wintun, String>> = OnceLock::new();
    LIB.get_or_init(load_wintun).as_ref().map_err(Clone::clone)
}

fn load_wintun() -> Result<Wintun, String> {
    let program = std::env::current_exe().map_err(|e| format!("find our own program: {e}"))?;
    let path = program.parent().unwrap_or(Path::new(r"C:\")).join("wintun.dll");
    let lib = unsafe { LoadLibraryExW(wide(&path).as_ptr(), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
    if lib.is_null() {
        let e = io::Error::last_os_error();
        return Err(if e.raw_os_error() == Some(ERROR_MOD_NOT_FOUND as i32) {
            format!("{} is missing; it comes with ento", path.display())
        } else {
            format!("load {}: {e}", path.display())
        });
    }
    macro_rules! function {
        ($name:literal) => {{
            let f = unsafe { GetProcAddress(lib, concat!($name, "\0").as_ptr()) };
            let f = f.ok_or_else(|| format!("{} has no {}", path.display(), $name))?;
            // SAFETY: the types above are those of Wintun's own header, wintun.h.
            unsafe { std::mem::transmute(f) }
        }};
    }
    Ok(Wintun {
        create_adapter: function!("WintunCreateAdapter"),
        close_adapter: function!("WintunCloseAdapter"),
        adapter_luid: function!("WintunGetAdapterLUID"),
        start_session: function!("WintunStartSession"),
        end_session: function!("WintunEndSession"),
        read_event: function!("WintunGetReadWaitEvent"),
        receive: function!("WintunReceivePacket"),
        release: function!("WintunReleaseReceivePacket"),
        allocate: function!("WintunAllocateSendPacket"),
        send: function!("WintunSendPacket"),
    })
}

/// Our own interface, so that looking for the way to the Internet skips it.
static OWN_LUID: AtomicU64 = AtomicU64::new(0);

pub struct TunDevice {
    pub name: String,
    lib: &'static Wintun,
    adapter: Adapter,
    session: Session,
    luid: NET_LUID_LH,
    ipv6: bool,
    /// Refusals of IPv6 connections, read as if the system had sent them. Only used without IPv6.
    refusals: VecDeque<Vec<u8>>,
}

impl Drop for TunDevice {
    fn drop(&mut self) {
        set_exit_in_use(false);
        OWN_LUID.store(0, Ordering::SeqCst);
        unsafe {
            (self.lib.end_session)(self.session);
            (self.lib.close_adapter)(self.adapter);
        }
    }
}

/// Always the same for a name: Windows keeps settings for every new identity it sees.
fn identity(name: &str) -> GUID {
    let hash = Sha256::digest(format!("ento interface {name}"));
    GUID::from_u128(u128::from_be_bytes(hash[..16].try_into().expect("16 bytes")))
}

impl TunDevice {
    /// Creates the interface; the error says what to do.
    pub fn open(name: &str) -> Result<Self, String> {
        if name.is_empty() || name.encode_utf16().count() > 127 {
            return Err("invalid interface name".into());
        }
        let lib = wintun()?;
        let id = identity(name);
        let adapter = unsafe { (lib.create_adapter)(wide(name).as_ptr(), wide("ento").as_ptr(), &id) };
        if adapter.is_null() {
            let e = io::Error::last_os_error();
            return Err(if e.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) {
                "permission denied creating the network interface (run ento as administrator)".into()
            } else {
                format!("create the network interface {name}: {e}")
            });
        }
        let session = unsafe { (lib.start_session)(adapter, RING_BYTES) };
        if session.is_null() {
            let e = io::Error::last_os_error();
            unsafe { (lib.close_adapter)(adapter) };
            return Err(format!("start the network interface {name}: {e}"));
        }
        let mut luid = NET_LUID_LH { Value: 0 };
        unsafe { (lib.adapter_luid)(adapter, &mut luid) };
        OWN_LUID.store(unsafe { luid.Value }, Ordering::SeqCst);
        Ok(Self {
            name: name.to_string(),
            lib,
            adapter,
            session,
            luid,
            ipv6: true,
            refusals: VecDeque::new(),
        })
    }

    pub fn from_host(_: TunRequest, _: Arc<dyn Host>) -> io::Result<Self> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub fn has_ipv6(&self) -> bool {
        self.ipv6
    }

    pub fn is_provided(&self) -> bool {
        false
    }

    pub fn replace_provided_routes(&mut self, _: &BTreeSet<(String, bool)>) -> io::Result<()> {
        Ok(())
    }

    pub fn configure(&mut self, v4: Ipv4Addr, v4_prefix: u8, v6: Ipv6Addr, mtu: u16) -> io::Result<()> {
        self.set_up_family(AF_INET, mtu)?;
        self.add_address(v4.into(), v4_prefix)?;
        // Without IPv6 in Windows, IPv4 still works.
        if let Err(e) = self.set_up_family(AF_INET6, mtu).and_then(|()| self.add_address(v6.into(), 48)) {
            self.ipv6 = false;
            eprintln!(
                "warning: IPv6 is off on this system, so {} has only an IPv4 address ({e})",
                self.name
            );
        }
        Ok(())
    }

    fn set_up_family(&self, family: ADDRESS_FAMILY, mtu: u16) -> io::Result<()> {
        // A new interface gets its IPv4 and IPv6 a moment after it appears.
        let mut tries = 0;
        let mut row = loop {
            match interface(self.luid, family) {
                Err(e) if e.raw_os_error() == Some(ERROR_NOT_FOUND as i32) && tries < 20 => {
                    tries += 1;
                    std::thread::sleep(Duration::from_millis(50));
                }
                row => break row?,
            }
        };
        row.NlMtu = mtu.into();
        row.UseAutomaticMetric = 0;
        row.Metric = 0;
        row.DadTransmits = 0;
        row.RouterDiscoveryBehavior = RouterDiscoveryDisabled;
        // Windows refuses for IPv4 the value that it has just returned.
        row.SitePrefixLength = 0;
        check(unsafe { SetIpInterfaceEntry(&mut row) })
    }

    fn add_address(&self, ip: IpAddr, prefix: u8) -> io::Result<()> {
        let mut row = unsafe { std::mem::zeroed() };
        unsafe { InitializeUnicastIpAddressEntry(&mut row) };
        row.InterfaceLuid = self.luid;
        row.Address = to_sockaddr(SocketAddr::new(ip, 0)).0;
        row.OnLinkPrefixLength = prefix;
        // Nobody else has it, so there is nothing to wait for.
        row.DadState = IpDadStatePreferred;
        match unsafe { CreateUnicastIpAddressEntry(&row) } {
            ERROR_OBJECT_ALREADY_EXISTS => Ok(()),
            e => check(e),
        }
    }

    fn route(&self, ip: IpAddr, len: u8) -> MIB_IPFORWARD_ROW2 {
        let mut row = unsafe { std::mem::zeroed() };
        unsafe { InitializeIpForwardEntry(&mut row) };
        row.InterfaceLuid = self.luid;
        row.DestinationPrefix.Prefix = to_sockaddr(SocketAddr::new(ip, 0)).0;
        row.DestinationPrefix.PrefixLength = len;
        let none: IpAddr =
            if ip.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
        row.NextHop = to_sockaddr(SocketAddr::new(none, 0)).0;
        row.Metric = 0;
        row
    }

    /// Adds a route, but never one that the system already has on another interface: ours would win.
    pub fn add_route_excl(&self, cidr: &str, is_v6: bool) -> io::Result<()> {
        let (ip, len) = parse_cidr(cidr, is_v6)?;
        let ours = unsafe { self.luid.Value };
        let taken = routes(if is_v6 { AF_INET6 } else { AF_INET }).iter().any(|r| {
            let other = unsafe { r.InterfaceLuid.Value } != ours;
            other
                && r.DestinationPrefix.PrefixLength == len
                && ip_of(&r.DestinationPrefix.Prefix) == Some(ip)
        });
        if taken {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        check(unsafe { CreateIpForwardEntry2(&self.route(ip, len)) })
    }

    pub fn del_route(&self, cidr: &str, is_v6: bool) -> io::Result<()> {
        let (ip, len) = parse_cidr(cidr, is_v6)?;
        match unsafe { DeleteIpForwardEntry2(&self.route(ip, len)) } {
            ERROR_NOT_FOUND => Ok(()),
            e => check(e),
        }
    }

    /// Sends everything without a more specific route into the tunnel, IPv6 too, so that nothing goes
    /// around it. ento's own sockets are tied to the interface that leads outside.
    pub fn install_exit_policy_routing(&self) -> io::Result<()> {
        set_exit_in_use(true);
        for ip in [IpAddr::from(Ipv4Addr::UNSPECIFIED), Ipv6Addr::UNSPECIFIED.into()] {
            if ip.is_ipv4() || self.ipv6 {
                match unsafe { CreateIpForwardEntry2(&self.route(ip, 0)) } {
                    ERROR_OBJECT_ALREADY_EXISTS => {}
                    e => check(e)?,
                }
            }
        }
        Ok(())
    }

    pub fn read_packet(&mut self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        if let Some(refusal) = self.refusals.pop_front() {
            buf[..refusal.len()].copy_from_slice(&refusal);
            return Ok(Some(refusal.len()));
        }
        loop {
            let mut len = 0;
            let packet = unsafe { (self.lib.receive)(self.session, &mut len) };
            if packet.is_null() {
                return match unsafe { GetLastError() } {
                    ERROR_NO_MORE_ITEMS => Ok(None),
                    e => Err(io::Error::from_raw_os_error(e as i32)),
                };
            }
            let len = len as usize;
            let fits = len <= buf.len();
            if fits {
                unsafe { std::ptr::copy_nonoverlapping(packet, buf.as_mut_ptr(), len) };
            }
            unsafe { (self.lib.release)(self.session, packet) };
            if fits {
                return Ok(Some(len));
            }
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
            unsafe { SetEvent((self.lib.read_event)(self.session)) };
            return Ok(pkt.len());
        }
        let to = unsafe { (self.lib.allocate)(self.session, pkt.len() as u32) };
        if to.is_null() {
            return match unsafe { GetLastError() } {
                ERROR_BUFFER_OVERFLOW => Err(io::ErrorKind::WouldBlock.into()),
                e => Err(io::Error::from_raw_os_error(e as i32)),
            };
        }
        unsafe {
            std::ptr::copy_nonoverlapping(pkt.as_ptr(), to, pkt.len());
            (self.lib.send)(self.session, to);
        }
        Ok(pkt.len())
    }

    pub fn source(&self) -> Source {
        Source::Event(unsafe { (self.lib.read_event)(self.session) })
    }
}

/// The routes go away with the interface; what stays is where our sockets go.
pub fn cleanup_exit_policy_routing() {
    set_exit_in_use(false);
}

/// Whether an interface with this name is in use. Windows takes a moment to remove the one of an ento that
/// just ended, and knows its name for longer.
pub fn iface_exists(name: &str) -> bool {
    for _ in 0..20 {
        if !interface_addresses().iter().any(|a| a.interface == name) {
            return false;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    true
}

pub(super) fn interface(luid: NET_LUID_LH, family: ADDRESS_FAMILY) -> io::Result<MIB_IPINTERFACE_ROW> {
    let mut row = unsafe { std::mem::zeroed() };
    unsafe { InitializeIpInterfaceEntry(&mut row) };
    row.InterfaceLuid = luid;
    row.Family = family;
    check(unsafe { GetIpInterfaceEntry(&mut row) })?;
    Ok(row)
}

fn routes(family: ADDRESS_FAMILY) -> Vec<MIB_IPFORWARD_ROW2> {
    let mut table = null_mut();
    if unsafe { GetIpForwardTable2(family, &mut table) } != 0 {
        return Vec::new();
    }
    unsafe {
        let first = (&raw const (*table).Table).cast::<MIB_IPFORWARD_ROW2>();
        let rows = std::slice::from_raw_parts(first, (*table).NumEntries as usize).to_vec();
        FreeMibTable(table.cast());
        rows
    }
}

/// The interface with the best default route, without our own.
pub(super) fn default_interface(family: ADDRESS_FAMILY) -> Option<u32> {
    let ours = OWN_LUID.load(Ordering::SeqCst);
    routes(family)
        .iter()
        .filter(|r| r.DestinationPrefix.PrefixLength == 0 && unsafe { r.InterfaceLuid.Value } != ours)
        .filter_map(|r| {
            let i = interface(r.InterfaceLuid, family).ok().filter(|i| i.Connected != 0)?;
            Some((r.Metric.saturating_add(i.Metric), r.InterfaceIndex))
        })
        .min()
        .map(|(_, index)| index)
}

/// The IPv4 routes other than default ones, with the name of their interface.
pub fn ipv4_routes(exclude_iface: Option<&str>) -> Vec<(Prefix4, String)> {
    let mut out = Vec::new();
    for r in routes(AF_INET) {
        let Some(IpAddr::V4(ip)) = ip_of(&r.DestinationPrefix.Prefix) else { continue };
        // Windows has routes for multicast and broadcast on every interface.
        if r.Loopback != 0 || ip.is_loopback() || ip.is_multicast() || ip.is_broadcast() {
            continue;
        }
        let mut name = [0u16; 257];
        if unsafe { ConvertInterfaceLuidToAlias(&r.InterfaceLuid, name.as_mut_ptr(), name.len()) } != 0 {
            continue;
        }
        let name = from_wide(&name);
        if exclude_iface == Some(name.as_str()) {
            continue;
        }
        if let Some(prefix) = mask_v4_prefix(ip.octets(), r.DestinationPrefix.PrefixLength) {
            out.push((prefix, name));
        }
    }
    out
}
