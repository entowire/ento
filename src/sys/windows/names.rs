//! Sending the system's questions about one domain to ento's DNS server, with a rule in Windows' Name
//! Resolution Policy Table.

use std::io;
use std::net::Ipv4Addr;
use std::ptr::{null, null_mut};

use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE, REG_DWORD, REG_MULTI_SZ, REG_OPTION_VOLATILE, REG_SZ,
    RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegOpenKeyExW, RegQueryInfoKeyW, RegSetValueExW,
};
use windows_sys::Win32::System::Services::SERVICE_CONTROL_PARAMCHANGE;

use super::{check, service, wide};

/// What answers names on this system.
pub const NAME_SERVICE: &str = "Windows' name rules";
pub const HOSTS_FILE: &str = r"C:\Windows\System32\drivers\etc\hosts";
pub const HOSTS_LOCK: &str = r"C:\Windows\System32\drivers\etc\ento-hosts.lock";

const RULES: &str = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";
const POLICY_RULES: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig";

struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        unsafe { RegCloseKey(self.0) };
    }
}

impl Key {
    /// It goes away when Windows restarts, so that a rule never outlives an ento that crashed for long.
    fn create(path: &str) -> io::Result<Self> {
        let mut key = null_mut();
        check(unsafe {
            RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                wide(path).as_ptr(),
                0,
                null(),
                REG_OPTION_VOLATILE,
                KEY_WRITE,
                null(),
                &mut key,
                null_mut(),
            )
        })?;
        Ok(Self(key))
    }

    fn set(&self, name: &str, kind: u32, value: &[u8]) -> io::Result<()> {
        let len = value.len() as u32;
        check(unsafe { RegSetValueExW(self.0, wide(name).as_ptr(), 0, kind, value.as_ptr(), len) })
    }

    fn set_text(&self, name: &str, kind: u32, value: &str) -> io::Result<()> {
        let mut text = wide(value);
        if kind == REG_MULTI_SZ {
            text.push(0);
        }
        let bytes: Vec<u8> = text.iter().flat_map(|c| c.to_le_bytes()).collect();
        self.set(name, kind, &bytes)
    }
}

/// Windows ignores rules like ours when an organisation's policy has some.
fn organisation_has_rules() -> bool {
    let mut key = null_mut();
    let path = wide(POLICY_RULES);
    if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.as_ptr(), 0, KEY_READ, &mut key) } != 0 {
        return false;
    }
    let (key, mut rules) = (Key(key), 0);
    let none32 = null_mut::<u32>();
    let r = unsafe {
        RegQueryInfoKeyW(
            key.0, null_mut(), none32, null(), &mut rules, none32, none32, none32, none32, none32, none32,
            null_mut(),
        )
    };
    r == 0 && rules > 0
}

fn rule_path(domain: &str) -> String {
    format!(r"{RULES}\ento-{domain}")
}

/// Configure Windows to use ento's DNS server for one domain.
pub fn route_domain(_iface: &str, server: Ipv4Addr, domain: &str) -> Result<(), String> {
    if organisation_has_rules() {
        return Err("this computer's organisation manages them".into());
    }
    let write = || {
        let rule = Key::create(&rule_path(domain))?;
        rule.set("Version", REG_DWORD, &2u32.to_le_bytes())?;
        rule.set_text("Name", REG_MULTI_SZ, &format!(".{domain}"))?;
        rule.set_text("GenericDNSServers", REG_SZ, &server.to_string())?;
        // Only the servers above are set, nothing of DNSSEC or DirectAccess.
        rule.set("ConfigOptions", REG_DWORD, &8u32.to_le_bytes())
    };
    write().map_err(|e: io::Error| e.to_string())?;
    reload();
    Ok(())
}

/// Best-effort removal of the rule for a domain.
pub fn unroute_domain(_iface: &str, domain: &str) {
    unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, wide(rule_path(domain)).as_ptr()) };
    reload();
}

/// Makes Windows' DNS client read its settings again.
fn reload() {
    let _ = service::control("Dnscache", SERVICE_CONTROL_PARAMCHANGE);
}
