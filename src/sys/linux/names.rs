//! Sending the system's questions about one domain to ento's DNS server, with systemd-resolved.

use std::net::Ipv4Addr;
use std::process::Command;

/// What answers names on this system.
pub const NAME_SERVICE: &str = "systemd-resolved";
pub const HOSTS_FILE: &str = "/etc/hosts";
pub const HOSTS_LOCK: &str = "/run/ento-hosts.lock";

fn run_resolvectl(args: &[&str]) -> Result<(), String> {
    let output = Command::new("resolvectl")
        .args(args)
        .output()
        .map_err(|e| format!("cannot run resolvectl {}: {e}", args.join(" ")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stderr = stderr.trim();
        return Err(if stderr.is_empty() {
            format!("resolvectl {} exited with {}", args.join(" "), output.status)
        } else {
            format!("resolvectl {} failed: {stderr}", args.join(" "))
        });
    }
    Ok(())
}

/// Configure systemd-resolved to use ento's DNS server for one domain.
pub fn route_domain(iface: &str, local_v4: Ipv4Addr, domain: &str) -> Result<(), String> {
    let address = local_v4.to_string();
    run_resolvectl(&["dns", iface, &address])?;
    let route_domain = format!("~{domain}");
    if let Err(e) = run_resolvectl(&["domain", iface, &route_domain]) {
        unroute_domain(iface, domain);
        return Err(e);
    }
    // This setting is optional; the two required settings above determine
    // whether resolved configuration succeeded.
    let _ = Command::new("resolvectl")
        .args(["default-route", iface, "no"])
        .output();
    let _ = Command::new("resolvectl")
        .args(["dnssec", iface, "no"])
        .output();
    let _ = Command::new("resolvectl")
        .args(["dnsovertls", iface, "no"])
        .output();
    Ok(())
}

/// Best-effort removal of resolved settings for an interface.
pub fn unroute_domain(iface: &str, _domain: &str) {
    let _ = Command::new("resolvectl")
        .args(["revert", iface])
        .output();
}
