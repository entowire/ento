//! Runs ento on a tunnel that it did not create, as inside an Android app. Used for lab tests.
//!
//! Usage: provided_tun STATE_DIR join NAME INVITE   (joins, with keys that this program encrypts)
//!        provided_tun STATE_DIR [NETWORK_NAME [DNS_SERVER [EXIT_DEVICE_NUM]]]
//! Needs root, Linux and the `ip` command.

use std::fs::OpenOptions;
use std::io;
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use ento::host::Host;
use ento::keys::KeyProtection;
use ento::runtime::{run_join, run_provided};
use ento::tun::TunRequest;

const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
const IFF_TUN_NO_PI: libc::c_short = 0x1001;

fn ip(args: &str) -> io::Result<()> {
    match Command::new("ip").args(args.split(' ')).status()?.success() {
        true => Ok(()),
        false => Err(io::Error::other(format!("ip {args} failed"))),
    }
}

/// Like Android's `VpnService`: every call creates a new, completely configured interface.
fn create(name: &str, req: &TunRequest) -> io::Result<OwnedFd> {
    println!("system creates {name}: {req:?}");
    let file = OpenOptions::new().read(true).write(true).open("/dev/net/tun")?;
    let mut ifreq = [0u8; 40];
    ifreq[..name.len()].copy_from_slice(name.as_bytes());
    ifreq[16..18].copy_from_slice(&IFF_TUN_NO_PI.to_ne_bytes());
    if unsafe { libc::ioctl(file.as_raw_fd(), TUNSETIFF as _, ifreq.as_mut_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    ip(&format!("link set {name} up mtu {}", req.mtu))?;
    ip(&format!("addr add {}/{} dev {name}", req.v4, req.v4_prefix))?;
    ip(&format!("addr add {}/{} dev {name}", req.v6, req.v6_prefix))?;
    for (cidr, is_v6) in &req.routes {
        ip(&format!("-{} route replace {cidr} dev {name}", if *is_v6 { 6 } else { 4 }))?;
    }
    Ok(file.into())
}

struct System {
    tunnels: AtomicU32,
    dns: Vec<SocketAddr>,
}

impl Host for System {
    fn create_tunnel(&self, req: &TunRequest) -> io::Result<OwnedFd> {
        create(&format!("sys{}", self.tunnels.fetch_add(1, Ordering::SeqCst) + 1), req)
    }

    /// Stands for real encryption: enough to see that these bytes are stored, and read again.
    fn seal(&self, secret: &[u8]) -> Result<Vec<u8>, String> {
        Ok(secret.iter().map(|b| b ^ 0x55).collect())
    }

    fn unseal(&self, sealed: &[u8]) -> Result<Vec<u8>, String> {
        self.seal(sealed)
    }

    fn dns_servers(&self) -> Vec<SocketAddr> {
        self.dns.clone()
    }

    /// As long as the file named by $ENTO_POWER exists.
    fn external_power(&self) -> bool {
        std::env::var_os("ENTO_POWER").is_some_and(|f| Path::new(&f).exists())
    }
}

fn main() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let system = |dns: Option<&&str>| -> Result<Arc<dyn Host>, String> {
        let dns = dns.map(|s| s.parse().map_err(|_| "invalid DNS server")).transpose()?;
        Ok(Arc::new(System { tunnels: AtomicU32::new(0), dns: dns.into_iter().collect() }))
    };
    match args[..] {
        [dir, "join", name, invite] => {
            run_join(Path::new(dir), name, invite, &KeyProtection::App(system(None)?))
        }
        [dir, ref rest @ ..] => {
            let exit = rest.get(2).map(|n| n.parse().map_err(|_| "invalid device number"));
            run_provided(Path::new(dir), exit.transpose()?, rest.first().copied(), system(rest.get(1))?)
        }
        [] => Err("usage: provided_tun STATE_DIR ...".into()),
    }
}
