//! Windows 10 (version 1803) or later.

use std::cell::RefCell;
use std::fs::File;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::windows::io::{AsRawHandle, AsRawSocket, FromRawHandle, OwnedHandle};
use std::ptr::null;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use windows_sys::Win32::Foundation::{HANDLE, TRUE};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST, GetAdaptersAddresses,
    IF_TYPE_PROP_VIRTUAL, IF_TYPE_SOFTWARE_LOOPBACK, IF_TYPE_TUNNEL, IP_ADAPTER_ADDRESSES_LH,
};
use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, FD_ACCEPT, FD_CLOSE, FD_CONNECT, FD_READ, FD_WRITE, SOCKADDR_INET,
    SOCKET, WSAEventSelect,
};
use windows_sys::Win32::System::Console::{
    CTRL_BREAK_EVENT, CTRL_C_EVENT, CTRL_CLOSE_EVENT, CTRL_SHUTDOWN_EVENT, SetConsoleCtrlHandler,
};
use windows_sys::Win32::System::Threading::{
    CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, CreateEventW, CreateWaitableTimerExW, ResetEvent,
    SetEvent, SetWaitableTimer, TIMER_ALL_ACCESS, WaitForMultipleObjects,
};
use windows_sys::Win32::System::WindowsProgramming::{
    QueryInterruptTime, QueryUnbiasedInterruptTime,
};

use super::{Interest, InterfaceAddress};

mod files;
mod local;
mod names;
mod node_udp;
mod service;
mod socket;
mod terminal;
mod tunnel;

pub use files::*;
pub use local::{LocalListener, LocalStream, listen_locally};
pub use names::*;
pub use node_udp::{NodeUdp, UdpPath};
pub use service::{install_service, run_service, uninstall_service};
pub use socket::*;
pub use terminal::read_hidden_line;
pub use tunnel::{TunDevice, cleanup_exit_policy_routing, iface_exists, ipv4_routes};

pub const DEFAULT_DIR: &str = r"C:\ProgramData\ento";
/// The file in the state directory with what is not in the ledger. Windows reserves the name "aux".
pub const AUX_FILE: &str = "device.json";
/// How a person gets the rights that ento needs.
pub const WITH_RIGHTS: &str = "as administrator";
/// Part of an error's text if the person has too few rights.
pub const NO_PERMISSION: &str = "(os error 5)";

/// Whether security keys and the TPM can be used on this system.
pub fn hardware_keys() -> Result<(), String> {
    Err("security keys and the TPM cannot be used on Windows yet".into())
}

/// No app hands over a tunnel on Windows.
pub enum ProvidedTunnel {}

/// Something that `wait` can wait for.
#[derive(Clone, Copy)]
pub enum Source {
    Socket(SOCKET),
    Event(HANDLE),
}

pub fn source_of(s: &impl AsRawSocket) -> Source {
    Source::Socket(s.as_raw_socket() as SOCKET)
}

/// A text for Windows, which wants UTF-16 with a zero at the end.
pub(super) fn wide(text: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    text.as_ref().encode_wide().chain([0]).collect()
}

/// The text up to its zero.
pub(super) fn from_wide(text: &[u16]) -> String {
    let end = text.iter().position(|&c| c == 0).unwrap_or(text.len());
    String::from_utf16_lossy(&text[..end])
}

/// Normalizes a Windows path for case-insensitive comparison.
pub(super) fn normalize_path(path: &std::path::Path) -> String {
    let mut s = path.to_string_lossy().replace('/', "\\");
    if let Some(stripped) = s.strip_prefix(r"\\?\") {
        s = stripped.to_string();
    }
    while s.len() > 3 && s.ends_with('\\') {
        s.pop();
    }
    s.to_lowercase()
}

/// The result of a function that returns an error number.
pub(super) fn check(error: u32) -> io::Result<()> {
    match error {
        0 => Ok(()),
        e => Err(io::Error::from_raw_os_error(e as i32)),
    }
}

/// The result of a function that returns 0 if it failed.
pub(super) fn check_bool(result: i32) -> io::Result<()> {
    if result == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

pub(super) fn new_event() -> io::Result<OwnedHandle> {
    let event = unsafe { CreateEventW(null(), TRUE, 0, null()) };
    if event.is_null() {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedHandle::from_raw_handle(event) })
}

/// What a thread needs to wait.
struct Waiter {
    /// Signals for all sockets of the current `wait`.
    sockets: OwnedHandle,
    /// Counts milliseconds, where the timeout of a wait is only good to 16 ms.
    timer: Option<OwnedHandle>,
}

impl Waiter {
    fn new() -> io::Result<Self> {
        let timer = unsafe {
            CreateWaitableTimerExW(
                null(),
                null(),
                CREATE_WAITABLE_TIMER_HIGH_RESOLUTION,
                TIMER_ALL_ACCESS,
            )
        };
        Ok(Self {
            sockets: new_event()?,
            timer: (!timer.is_null()).then(|| unsafe { OwnedHandle::from_raw_handle(timer) }),
        })
    }

    fn wait(&self, sources: &[(Source, Interest)], timeout_ms: i32) {
        let event = self.sockets.as_raw_handle();
        unsafe { ResetEvent(event) };
        let mut handles = vec![stop_event(), event];
        for &(source, interest) in sources {
            match source {
                Source::Socket(s) => {
                    let mut wanted = FD_READ | FD_ACCEPT | FD_CLOSE;
                    if interest == Interest::ReadWrite {
                        wanted |= FD_WRITE | FD_CONNECT;
                    }
                    // Asking again signals at once for what is already there.
                    unsafe { WSAEventSelect(s, event as _, wanted as i32) };
                }
                Source::Event(e) => handles.push(e),
            }
        }
        if let Some(timer) = &self.timer {
            // In units of 100 ns; negative means from now.
            let due = -i64::from(timeout_ms) * 10_000;
            let timer = timer.as_raw_handle();
            if unsafe { SetWaitableTimer(timer, &due, 0, None, null(), 0) } != 0 {
                handles.push(timer);
            }
        }
        unsafe {
            WaitForMultipleObjects(handles.len() as u32, handles.as_ptr(), 0, timeout_ms as u32);
        }
    }
}

/// Waits until one of the sources is ready, ento shall stop or the time is up. It leaves the sockets
/// non-blocking.
pub fn wait(sources: &[(Source, Interest)], timeout_ms: i32) {
    thread_local!(static WAITER: RefCell<Option<Waiter>> = const { RefCell::new(None) });
    let timeout_ms = timeout_ms.max(0);
    socket::stay_outside_tunnel(sources);
    WAITER.with_borrow_mut(|waiter| {
        if waiter.is_none() {
            *waiter = Waiter::new().ok();
        }
        match waiter {
            Some(w) => w.wait(sources, timeout_ms),
            None => std::thread::sleep(Duration::from_millis(timeout_ms.min(10) as u64)),
        }
    });
}

/// Ends a `wait` from another thread.
#[derive(Clone)]
pub struct Waker(Arc<OwnedHandle>);

/// The side that waits.
pub struct WakeUp(Arc<OwnedHandle>);

pub fn wake_pair() -> io::Result<(Waker, WakeUp)> {
    let event = Arc::new(new_event()?);
    Ok((Waker(event.clone()), WakeUp(event)))
}

impl Waker {
    pub fn wake(&self) {
        unsafe { SetEvent(self.0.as_raw_handle()) };
    }
}

impl WakeUp {
    pub fn source(&self) -> Source {
        Source::Event(self.0.as_raw_handle())
    }

    /// Forgets the wake-ups until now.
    pub fn clear(&self) {
        unsafe { ResetEvent(self.0.as_raw_handle()) };
    }
}

static STOP: AtomicBool = AtomicBool::new(false);
static IN_SERVICE: AtomicBool = AtomicBool::new(false);

pub(super) fn set_in_service(in_service: bool) {
    IN_SERVICE.store(in_service, Ordering::SeqCst);
}

/// Signaled while ento shall stop; every `wait` includes it.
fn stop_event() -> HANDLE {
    static EVENT: OnceLock<OwnedHandle> = OnceLock::new();
    EVENT.get_or_init(|| new_event().expect("Windows gives an event")).as_raw_handle()
}

unsafe extern "system" fn on_console_event(event: u32) -> i32 {
    match event {
        CTRL_C_EVENT | CTRL_BREAK_EVENT => set_stop(true),
        CTRL_CLOSE_EVENT | CTRL_SHUTDOWN_EVENT => {
            set_stop(true);
            // Windows ends the process when this returns; the clean-up takes less.
            std::thread::sleep(Duration::from_secs(4));
        }
        _ => return 0,
    }
    TRUE
}

/// From now on Ctrl-C and closing the window only end the current `wait` and make `stop_requested` true.
pub fn catch_stop_signals() {
    if IN_SERVICE.load(Ordering::SeqCst) {
        return;
    }
    set_stop(false);
    unsafe { SetConsoleCtrlHandler(Some(on_console_event), TRUE) };
}

pub fn set_stop(stop: bool) {
    STOP.store(stop, Ordering::SeqCst);
    unsafe { if stop { SetEvent(stop_event()) } else { ResetEvent(stop_event()) } };
}

pub fn stop_requested() -> bool {
    STOP.load(Ordering::SeqCst)
}

/// How long this machine has slept since it started.
pub fn time_suspended() -> Duration {
    let (mut all, mut awake) = (0u64, 0u64);
    unsafe {
        QueryInterruptTime(&mut all);
        QueryUnbiasedInterruptTime(&mut awake);
    }
    Duration::from_nanos(all.saturating_sub(awake) * 100)
}

/// The IP address of a socket address.
pub(super) fn ip_of(a: &SOCKADDR_INET) -> Option<IpAddr> {
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
    unsafe {
        match a.si_family {
            AF_INET => Some(Ipv4Addr::from(u32::from_be(a.Ipv4.sin_addr.S_un.S_addr)).into()),
            AF_INET6 => Some(Ipv6Addr::from(a.Ipv6.sin6_addr.u.Byte).into()),
            _ => None,
        }
    }
}

pub fn interface_addresses() -> Vec<InterfaceAddress> {
    let mut out = Vec::new();
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut size = 32 * 1024u32;
    // Units of 8 bytes, because the structures must be aligned.
    let mut buf: Vec<u64>;
    let mut tries = 0;
    loop {
        buf = vec![0; (size as usize).div_ceil(8)];
        let first = buf.as_mut_ptr().cast();
        match unsafe { GetAdaptersAddresses(AF_UNSPEC.into(), flags, null(), first, &mut size) } {
            0 => break,
            // Too small; `size` says how much it needs.
            111 if tries < 5 => tries += 1,
            _ => return out,
        }
    }
    let mut next: *const IP_ADAPTER_ADDRESSES_LH = buf.as_ptr().cast();
    while let Some(adapter) = unsafe { next.as_ref() } {
        next = adapter.Next;
        if adapter.IfType == IF_TYPE_SOFTWARE_LOOPBACK {
            continue;
        }
        let mut name = Vec::new();
        let mut c = adapter.FriendlyName.cast_const();
        while !c.is_null() && unsafe { *c } != 0 {
            name.push(unsafe { *c });
            c = unsafe { c.add(1) };
        }
        let interface = String::from_utf16_lossy(&name);
        // `adapter.Mtu` is what the link can do, not what is set for IP.
        let mtu = tunnel::interface(adapter.Luid, AF_INET)
            .or_else(|_| tunnel::interface(adapter.Luid, AF_INET6))
            .ok()
            .map(|row| row.NlMtu);
        let mut address = adapter.FirstUnicastAddress.cast_const();
        while let Some(a) = unsafe { address.as_ref() } {
            address = a.Next;
            let mut full: SOCKADDR_INET = unsafe { std::mem::zeroed() };
            let len = (a.Address.iSockaddrLength as usize).min(size_of::<SOCKADDR_INET>());
            if a.Address.lpSockaddr.is_null() {
                continue;
            }
            unsafe {
                std::ptr::copy_nonoverlapping(
                    a.Address.lpSockaddr.cast::<u8>(),
                    (&raw mut full).cast(),
                    len,
                )
            };
            let Some(ip) = ip_of(&full) else { continue };
            out.push(InterfaceAddress {
                interface: interface.clone(),
                up: adapter.OperStatus == IfOperStatusUp,
                tunnel: matches!(adapter.IfType, IF_TYPE_PROP_VIRTUAL | IF_TYPE_TUNNEL),
                ip,
                prefix_len: Some(a.OnLinkPrefixLength),
                mtu,
            });
        }
    }
    out
}

/// Only security keys are read as files that one can wait for, and those cannot be used here yet.
pub fn readable_within(_: &File, _timeout_ms: i32) -> io::Result<bool> {
    Err(io::ErrorKind::Unsupported.into())
}
