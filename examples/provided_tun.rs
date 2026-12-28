//! Runs ento on a tunnel that it did not create, as inside an Android app. Used for lab tests.
//!
//! Usage: provided_tun STATE_DIR [EXIT_DEVICE_NUM]   (root, Linux, needs the `ip` command)

use std::fs::OpenOptions;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::Path;
use std::process::Command;

use ento::runtime::run_provided;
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

fn main() -> Result<(), String> {
    let args: Vec<String> = std::env::args().collect();
    let dir = args.get(1).ok_or("usage: provided_tun STATE_DIR [EXIT_DEVICE_NUM]")?;
    let exit = args
        .get(2)
        .map(|n| n.parse().map_err(|_| "invalid device number"))
        .transpose()?;
    let mut count = 0;
    run_provided(
        Path::new(dir),
        exit,
        Box::new(move |req| {
            count += 1;
            create(&format!("sys{count}"), req)
        }),
    )
}
