use std::collections::BTreeSet;
use std::env;
use std::io::{self, IsTerminal};
use std::path::{Path, PathBuf};
use std::process;

use zeroize::Zeroize;

use qrcodegen::{QrCode, QrCodeEcc};
use ento::codec::{Decode, Encode};
use ento::crypto::{
    Hash, PublicKey, SigningKey, derive_join_pin, derive_join_wg, generate_x25519, ula_ipv6,
};
use ento::dns::domain_for_net;
use ento::fido2::{Fido2DeviceEntry, discover_fido2_devices, get_device_info};
use ento::keys::{
    DeviceKeyBackend, DiskDeviceKeyBackend, EncryptedKeyFile, KeyProtection, KeyRole, KeySigner, ProposalFile,
    add_entry_signatures, fmt_rule, format_utc, load_public_key_arg, obtain_changed_passphrase, obtain_passphrase,
    sign_entry_signers, summarize_entry_detailed, unlock_key, unlock_key_file, verify_proposal_before_sign,
};
use ento::ledger::State;
use ento::paxos::{PaxosNode, PaxosStore, replay_chain};
use ento::runtime::{
    CtlRequest, DnsOptions, ctl_call, now_unix, run_blind_relay, run_join, run_node_use, run_up, status,
    sign_entry_ordered,
};
use ento::store::{DiskStore, NodeIdentity};
use ento::tpm::{Tpm2, parse_pcr_list, resolve_tpm_device, seal_device_keys, unseal_device_keys};
use ento::tun::{format_prefix4, gather_machine_ipv4_prefixes, pick_random_cgnat_20};
use ento::types::{
    Block, Certificate, Change, Device, Entry, EntryBody, Grant, Header, HostPort, Invite, Label,
    NodeEntry, PROTOCOL_VERSION, Policy, Ports, Prefix, Prefix4, Prefix6, Record, RecordId, Root,
    Rule, Selector,
};

const BIN_NAME: &str = env!("CARGO_BIN_NAME");
const PKG_VERSION: &str = env!("CARGO_PKG_VERSION");
use ento::sys::{DEFAULT_DIR, HOSTS_FILE, NAME_SERVICE};
const ENTRY_LIFETIME_SECS: i64 = 86_400; // 24 hours (maximum allowed by protocol)

#[cfg(windows)]
const UP_NOTE: &str = "";
#[cfg(not(windows))]
const UP_NOTE: &str = "\nNote: if terminated hard (SIGKILL) while --exit is active, two policy rules\n\
(table 51890) remain until the next 'ento up' removes them, and traffic\n\
falls back to the main routing table once the TUN closes.";

/// Commands that only one system has.
#[cfg(windows)]
const SYSTEM_COMMANDS: &str = "\n  service    Run ento as a Windows service";
#[cfg(not(windows))]
const SYSTEM_COMMANDS: &str = "";
#[cfg(unix)]
const HARDWARE_COMMANDS: &str = "  keys       Seal or unseal on-disk device keys in TPM 2.0
  fido2      Inspect FIDO2 security keys (read-only check for Nitrokey/YubiKey)
";
#[cfg(unix)]
const HARDWARE_OPTIONS: &str = "  --tpm-device PATH        TPM 2.0 device or swtpm socket (default: /dev/tpmrm0, env: ENTO_TPM_DEVICE)
  --fido2-device PATH      FIDO2 /dev/hidrawN path (auto-detected if omitted, env: ENTO_FIDO2_DEVICE)
";
// TPM and FIDO2 keys cannot be used on Windows.
#[cfg(windows)]
const HARDWARE_COMMANDS: &str = "";
#[cfg(windows)]
const HARDWARE_OPTIONS: &str = "";

fn print_main_help() {
    println!(
        "\
ento — peer-to-peer post-quantum WireGuard mesh

Usage:
  ento [options] <command> [args]

Setup & daemon:
  init       Create a new network and make this machine its first node
  join       Join an existing network using an invite link
  up         Start the tunnel and stay in the foreground
  status     Show network state, peers, and direct/relayed paths

Devices & nodes:
  invite     Create a one-time invite link for a new device
  revoke     Remove a device from the network
  node       Manage consensus nodes (add, remove)
  route      Set or clear subnet / exit routes for a device
  tag        Set or clear the tags of a device

Access control:
  policy     Show access rules, remove one, or clear all
  allow      Add an access rule between devices, tags, or prefixes

Admins, keys & recovery:
  admin      Manage admins and threshold (keygen, list, add, remove, threshold)
  sign       Add a signature to a multi-admin or recovery proposal file
  submit     Submit a signed proposal file through the running daemon
  recover    Recover a network onto new/existing nodes using the recovery key
{HARDWARE_COMMANDS}
Infrastructure:
  relay      Run a stateless third-party blind TCP relay
  release    Verify a signed release, or make one{SYSTEM_COMMANDS}

Global options:
  -d, --dir DIR            State directory (default: {DEFAULT_DIR}, env: ENTO_DIR)
  -k, --key FILE           Encrypted admin/recovery key file (repeatable, env: ENTO_KEY)
  --passphrase-file FILE   Read key passphrase from FILE (env: ENTO_PASSPHRASE)
{HARDWARE_OPTIONS}  -V, --version            Show version
  -h, --help               Show help (use 'ento <command> --help' for details)"
    );
}

fn print_cmd_help(cmd: &str) -> bool {
    let text = match cmd {
        "init" => "\
Create a new network and make this machine its first node.

Usage:
  ento init --address HOST:PORT [options]

Options:
  --address HOST:PORT    Public UDP endpoint for this node (required)
  --name NAME            Device label (default: node-1)
  --ipv4 CIDR            Overlay IPv4 range (default: random /20 from 100.64.0.0/10)
  --relay HOST:PORT      Blind TCP relay address (repeatable, max 8)
  --default-deny         Start with an empty policy (deny all until allowed)
  --admin-key FILE       Admin key: the one in FILE, or a new one saved there if there is no
                         such file (default: a new one in DIR/admin.key)
  --recovery-key FILE    Recovery key, likewise (default: a new one in DIR/recovery.key)
  --no-passphrase        Do not encrypt the new admin key, for automated deployments
  --fido2                Protect the new admin key with a FIDO2 security key (hmac-secret touch)
  --tpm                  Seal device and WireGuard keys in the local TPM 2.0
  --tpm-pcrs LIST        Optional SHA-256 PCRs to bind TPM sealing to (e.g. 0,7; none by default)

Note: --tpm requires a TPM 2.0 with an empty owner hierarchy password.
With --tpm, the device keys work only on this machine.
The admin and recovery keys are never written to identity.json. The recovery key always has a
passphrase. Whoever can read an admin key without one controls the network; 'ento admin
passphrase FILE' adds one at any time.
Passphrases are asked for, or taken from ENTO_ADMIN_PASSPHRASE and ENTO_RECOVERY_PASSPHRASE, or
from ENTO_PASSPHRASE or --passphrase-file for both.
Neither key file is needed by a running node: keep the admin key only where you
run admin commands, and store the recovery key offline.

Example:
  ento init --address 203.0.113.10:7777 --name hub-1",
        "join" => "\
Join an existing network using a one-time invite link.

Usage:
  ento join --name NAME <INVITE_URL>

Options:
  --name NAME            Device label in this network (required)
  --tpm                  Seal device and WireGuard keys in the local TPM 2.0
  --tpm-pcrs LIST        Optional SHA-256 PCRs to bind TPM sealing to (e.g. 0,7; none by default)

Note: --tpm requires a TPM 2.0 with an empty owner hierarchy password.
With --tpm, the device keys work only on this machine.

Example:
  ento join --name laptop 'ento://203.0.113.10:7777/...'",
        "up" => "\
Start the WireGuard tunnel and control plane in the foreground.
Never needs or loads admin or recovery keys.

Usage:
  ento up [options]

Options:
  --iface NAME           TUN interface name (default: ento0, or next free entoN)
  --exit DEVICE          Route Internet traffic through this exit device (its name or number)
  --name-as LABEL        Publish device names under LABEL.internal
  --hosts                Use {HOSTS_FILE} instead of {NAME_SERVICE} (requires --name-as)
{UP_NOTE}",
        "status" => "\
Show network height, devices, nodes, and active direct endpoints.

Usage:
  ento status [--json]

Options:
  --json    Print everything as JSON, for scripts",
        "invite" => "\
Create a one-time invite link for a new device (works from any joined device).
A terminal also shows it as a QR code, for the phone app.

Usage:
  ento invite --key ADMIN.KEY [options]

Options:
  --tags t1,t2           Comma-separated tags assigned to the joining device
  --hours N              Invite lifetime in hours (default: 24)
  --out FILE             Save partially signed proposal to FILE for multi-admin signing",
        "revoke" => "\
Remove a device from the network and immediately cut its access.

Usage:
  ento revoke --key ADMIN.KEY [--out FILE] <DEVICE>

DEVICE is a name or number from 'ento status'.

Example:
  ento revoke --key admin.key old-laptop",
        "node" | "add-node" | "remove-node" => "\
Manage consensus nodes in Root, or point a stranded device at a recovered node.

Usage:
  ento node add --key ADMIN.KEY [--out FILE] <DEVICE> <HOST:PORT>
  ento node remove --key ADMIN.KEY [--out FILE] <DEVICE>
  ento node use <HOST:PORT/WG_KEY_HEX>

DEVICE is a name or number from 'ento status'.

Examples:
  ento node add --key admin.key server-2 203.0.113.11:7777
  ento node use 203.0.113.11:7777/0123456789abcdef...",
        "route" => "\
Set or clear advertised subnet or exit routes for a device.

Usage:
  ento route set --key ADMIN.KEY [--out FILE] <DEVICE> <CIDR[,CIDR...]>
  ento route clear --key ADMIN.KEY [--out FILE] <DEVICE>

DEVICE is a name or number from 'ento status'.

Examples:
  ento route set --key admin.key server 0.0.0.0/0
  ento route set --key admin.key office 10.20.0.0/24,fd12::/64",
        "tag" => "\
Set or clear the tags of a device. Access rules can name a tag instead of single devices.

Usage:
  ento tag set --key ADMIN.KEY [--out FILE] <DEVICE> <TAG[,TAG...]>
  ento tag clear --key ADMIN.KEY [--out FILE] <DEVICE>

'set' replaces all tags the device has. DEVICE is a name or number from 'ento status'.

Example:
  ento tag set --key admin.key laptop staff,printers",
        "policy" => "\
Show current access rules with their numbers, remove one, or clear all (deny all).

Usage:
  ento policy
  ento policy remove --key ADMIN.KEY [--out FILE] <RULE_NUM>
  ento policy clear --key ADMIN.KEY [--out FILE]

Rules are kept sorted, so their numbers can change whenever one is added or removed: look at them
again before removing another.",
        "allow" => "\
Add an access rule to the network policy.

Usage:
  ento allow --key ADMIN.KEY [--out FILE] --from SEL --to SEL --ports PORTS

Selectors:
  any | internet | device:NAME | device:NUMBER | tag:NAME | prefix:CIDR

Ports (comma-separated):
  all | icmp | tcp:PORT[-PORT] | udp:PORT[-PORT]

Example:
  ento allow --key admin.key --from tag:staff --to device:server --ports tcp:22,icmp",
        "admin" => "\
Manage network admins and approval threshold.

Usage:
  ento admin keygen <FILE> [--role admin|recovery] [--fido2 | --no-passphrase]
  ento admin passphrase <FILE> [--new-passphrase-file FILE | --no-passphrase]
  ento admin list
  ento admin add --key ADMIN.KEY [--threshold N] [--out FILE] <KEY_FILE_OR_PUBKEY>
  ento admin remove --key ADMIN.KEY [--threshold N] [--out FILE] <KEY_HASH_OR_FILE>
  ento admin threshold --key ADMIN.KEY [--out FILE] <N>

'passphrase' adds, changes or (--no-passphrase, admin keys only) removes the passphrase of a key
file. The key stays the same, so the network needs no change. The new passphrase is asked for, or
taken from ENTO_NEW_PASSPHRASE.

Multi-admin workflow (when threshold > 1 or adding a remote admin's key):
  1. Admin 1 creates a proposal:  ento ... --key a1.key --out change.prop
  2. Other signers add sigs:      ento sign change.prop --key a2.key
  3. Anyone submits when ready:   ento submit change.prop",
        "sign" => "\
Inspect and add one or more signatures to a proposal file.

Usage:
  ento sign --key KEY_FILE [--key KEY2 ...] <PROPOSAL_FILE>",
        "submit" => "\
Submit a fully signed proposal file through the running daemon.

Usage:
  ento submit <PROPOSAL_FILE>",
        "recover" => "\
Recover a network onto existing or replacement nodes using the recovery key.

Usage:
  # Recover onto existing device(s) in the ledger (works while 'up' is running or stopped):
  ento recover --key RECOVERY.KEY --node <DEVICE=HOST:PORT> [--node ...]
                    [--admin KEY_OR_PUBKEY ...] [--threshold N]
                    [--new-recovery KEY_OR_PUBKEY] [--out FILE]

  # Recover onto a brand-new server from a backup copy of chain.bin:
  ento -d /var/lib/ento-new recover --key RECOVERY.KEY --chain /backup/chain.bin
                    --new-node <NAME=HOST:PORT> [--admin ...] [--threshold N]

  # Apply a multi-signed recovery proposal:
  ento recover --apply <PROPOSAL_FILE>",
        "keys" => "\
Seal or unseal on-disk device keys in TPM 2.0.

Usage:
  ento keys seal [--tpm-pcrs LIST]
  ento keys unseal

Examples:
  ento keys seal               # seal device & WireGuard keys into /dev/tpmrm0 (no PCR lock)
  ento keys seal --tpm-pcrs 0,7
  ento keys unseal             # unseal device & WireGuard keys back to plaintext

Note: TPM sealing requires a TPM 2.0 with an empty owner hierarchy password.",
        "fido2" => "\
Inspect connected FIDO2 security keys (read-only; changes nothing on the key).

Usage:
  ento fido2 check [--fido2-device /dev/hidrawN]",
        "relay" => "\
Run a standalone stateless third-party blind TCP/TLS 1.3 relay.

Usage:
  ento relay [--listen HOST:PORT]

Options:
  --listen HOST:PORT     TCP listen address (default: 0.0.0.0:443)",
        "release" => "\
Verify that a release and its files are signed by an ento release key, or make a signed release.

Usage:
  ento release verify [--version VERSION] RELEASE_FILE [FILE...]
  ento release make --version VERSION --out RELEASE_FILE FILE...

This program trusts two release keys, and either is enough. Each is a P-521 key and a FIDO2 key on
one security key. 'make' takes them from the SSH agents in ENTO_RELEASE_AGENTS (colon-separated
socket paths, default: SSH_AUTH_SOCK), and the FIDO2 key asks for a touch.

Options:
  --version VERSION      verify: refuse a release of another version; make: the release's version

Example:
  ento release verify ento-0.41.0.release ento_0.41.0-1_amd64.deb",
        #[cfg(windows)]
        "service" => "\
Run ento as a Windows service, which starts with Windows.

Usage:
  ento service install [options of 'ento up']
  ento service uninstall

'install' also starts it again with other options; without options it uses none.
Its output is in ento.log in the state directory.

Example:
  ento service install --name-as home",
        _ => return false,
    };
    // The texts are the same on every system but for these names.
    println!("{}", text.replace("{HOSTS_FILE}", HOSTS_FILE).replace("{NAME_SERVICE}", NAME_SERVICE)
        .replace("{UP_NOTE}", UP_NOTE));
    true
}

fn default_dir() -> PathBuf {
    env::var("ENTO_DIR")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_DIR))
}

fn parse_prefix4(s: &str) -> Result<Prefix4, String> {
    let (ip_s, len_s) = s
        .split_once('/')
        .ok_or("expected CIDR like 100.111.0.0/24")?;
    let ip: std::net::Ipv4Addr = ip_s.parse().map_err(|_| "invalid IPv4")?;
    let len: u8 = len_s.parse().map_err(|_| "invalid prefix length")?;
    Prefix4::new(ip.octets(), len).map_err(|e| e.to_string())
}

fn parse_prefix(s: &str) -> Result<Prefix, String> {
    let (ip_s, len_s) = s
        .split_once('/')
        .ok_or("expected CIDR like 10.20.0.0/24 or 0.0.0.0/0")?;
    let len: u8 = len_s.parse().map_err(|_| "invalid prefix length")?;
    if let Ok(v4) = ip_s.parse::<std::net::Ipv4Addr>() {
        return Ok(Prefix::V4(
            Prefix4::new(v4.octets(), len).map_err(|e| e.to_string())?,
        ));
    }
    if let Ok(v6) = ip_s.parse::<std::net::Ipv6Addr>() {
        return Ok(Prefix::V6(
            Prefix6::new(v6.octets(), len).map_err(|e| e.to_string())?,
        ));
    }
    Err(format!("invalid IP in CIDR '{s}'"))
}

/// The number of the device that a person names by its number or its name. A number always means the number.
fn find_device(state: &State, s: &str) -> Result<u32, String> {
    let found = match s.parse::<u32>() {
        Ok(num) => state.devices.contains_key(&num).then_some(num),
        Err(_) => state.devices.iter().find(|(_, d)| d.name.as_str() == s).map(|(&num, _)| num),
    };
    found.ok_or_else(|| format!("no device '{s}' in the network (see 'ento status')"))
}

/// `#3 (laptop)`, to say which one was found.
fn device_text(state: &State, num: u32) -> String {
    match state.devices.get(&num) {
        Some(d) => format!("#{num} ({})", d.name.as_str()),
        None => format!("#{num}"),
    }
}

fn parse_selector(state: &State, s: &str) -> Result<Selector, String> {
    if s == "any" {
        return Ok(Selector::Any);
    }
    if s == "internet" {
        return Ok(Selector::Internet);
    }
    if let Some(rest) = s.strip_prefix("device:") {
        return Ok(Selector::Device(find_device(state, rest)?));
    }
    if let Some(rest) = s.strip_prefix("tag:") {
        return Ok(Selector::Tag(Label::new(rest).map_err(|e| e.to_string())?));
    }
    if let Some(rest) = s.strip_prefix("prefix:") {
        return Ok(Selector::Prefix(parse_prefix(rest)?));
    }
    Err(format!(
        "invalid selector '{s}' (use any, internet, device:NAME, tag:NAME, prefix:CIDR)"
    ))
}

fn parse_ports(s: &str) -> Result<Vec<Ports>, String> {
    let mut out = Vec::new();
    for part in s.split(',') {
        let p = part.trim();
        if p == "all" {
            out.push(Ports::All);
        } else if p == "icmp" {
            out.push(Ports::Icmp);
        } else if let Some(r) = p.strip_prefix("tcp:") {
            let (l, h) = parse_port_range(r)?;
            out.push(Ports::Tcp { low: l, high: h });
        } else if let Some(r) = p.strip_prefix("udp:") {
            let (l, h) = parse_port_range(r)?;
            out.push(Ports::Udp { low: l, high: h });
        } else {
            return Err(format!(
                "invalid port spec '{p}' (use all, icmp, tcp:22, udp:53-54)"
            ));
        }
    }
    let mut seen = Vec::new(); // a set must not name anything twice
    out.retain(|p| !seen.contains(p) && { seen.push(p.clone()); true });
    Ok(out)
}

fn parse_port_range(s: &str) -> Result<(u16, u16), String> {
    if let Some((a, b)) = s.split_once('-') {
        let l: u16 = a.parse().map_err(|_| "bad low port")?;
        let h: u16 = b.parse().map_err(|_| "bad high port")?;
        Ok((l, h))
    } else {
        let p: u16 = s.parse().map_err(|_| "bad port")?;
        Ok((p, p))
    }
}

struct GlobalOpts {
    dir: PathBuf,
    keys: Vec<PathBuf>,
    passphrase_file: Option<PathBuf>,
    tpm_device: Option<PathBuf>,
    fido2_device: Option<PathBuf>,
    help: bool,
    rest: Vec<String>,
}

fn extract_global_opts(
    args: &[String],
    base_dir: PathBuf,
    mut keys: Vec<PathBuf>,
    mut passphrase_file: Option<PathBuf>,
    mut tpm_device: Option<PathBuf>,
    mut fido2_device: Option<PathBuf>,
) -> Result<GlobalOpts, String> {
    let mut dir = base_dir;
    let mut help = false;
    let mut rest = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-d" | "--dir" | "-dir" => {
                i += 1;
                dir = PathBuf::from(args.get(i).ok_or("missing value for --dir")?);
            }
            "-k" | "--key" | "-key" => {
                i += 1;
                keys.push(PathBuf::from(args.get(i).ok_or("missing value for --key")?));
            }
            "--passphrase-file" => {
                i += 1;
                passphrase_file = Some(PathBuf::from(
                    args.get(i).ok_or("missing value for --passphrase-file")?,
                ));
            }
            "--tpm-device" => {
                i += 1;
                tpm_device = Some(PathBuf::from(
                    args.get(i).ok_or("missing value for --tpm-device")?,
                ));
            }
            "--fido2-device" => {
                i += 1;
                fido2_device = Some(PathBuf::from(
                    args.get(i).ok_or("missing value for --fido2-device")?,
                ));
            }
            "-h" | "--help" => {
                help = true;
            }
            _ => rest.push(args[i].clone()),
        }
        i += 1;
    }
    if fido2_device.is_none() {
        if let Ok(v) = env::var("ENTO_FIDO2_DEVICE") {
            if !v.is_empty() {
                fido2_device = Some(PathBuf::from(v));
            }
        }
    }
    Ok(GlobalOpts {
        dir,
        keys,
        passphrase_file,
        tpm_device,
        fido2_device,
        help,
        rest,
    })
}

fn resolve_key_paths(keys: &[PathBuf]) -> Vec<PathBuf> {
    if !keys.is_empty() {
        return keys.to_vec();
    }
    if let Ok(env_k) = env::var("ENTO_KEY") {
        if !env_k.is_empty() {
            return vec![PathBuf::from(env_k)];
        }
    }
    Vec::new()
}

fn unlock_signers(
    key_paths: &[PathBuf],
    passphrase_file: Option<&Path>,
    fido2_device: Option<&Path>,
) -> Result<Vec<Box<dyn KeySigner>>, String> {
    let mut signers = Vec::with_capacity(key_paths.len());
    for kp in key_paths {
        let (_, signer) = unlock_key_file(kp, passphrase_file, fido2_device)?;
        signers.push(signer);
    }
    Ok(signers)
}

fn load_state(dir: &Path) -> Result<State, String> {
    let store = DiskStore::open(dir).map_err(|e| format!("open store: {e}"))?;
    let chain = store.load_chain()?;
    if chain.is_empty() {
        return Err(format!(
            "no ledger found in {} (run 'ento init' or 'ento join' first)",
            dir.display()
        ));
    }
    replay_chain(&chain).map_err(|e| format!("replay ledger: {e}"))
}

/// Collect keys introduced by `changes` that are not already held in `state`.
fn introduced_key_hashes(state: &State, changes: &[Change]) -> BTreeSet<Hash> {
    let mut held: BTreeSet<Hash> = BTreeSet::new();
    for k in &state.root.admins {
        held.insert(k.key_hash());
    }
    held.insert(state.root.recovery.key_hash());
    for d in state.devices.values() {
        held.insert(d.key.key_hash());
    }
    for g in state.grants.values() {
        held.insert(g.key.key_hash());
    }
    let mut intro = BTreeSet::new();
    for ch in changes {
        match ch {
            Change::Put {
                record: Record::Device(d),
                ..
            } => {
                let kh = d.key.key_hash();
                if !held.contains(&kh) {
                    intro.insert(kh);
                }
            }
            Change::Put {
                record: Record::Grant(g),
                ..
            } => {
                let kh = g.key.key_hash();
                if !held.contains(&kh) {
                    intro.insert(kh);
                }
            }
            Change::Put {
                record: Record::Root(r),
                ..
            }
            | Change::Recover { root: r, .. } => {
                for k in &r.admins {
                    let kh = k.key_hash();
                    if !held.contains(&kh) {
                        intro.insert(kh);
                    }
                }
                let rkh = r.recovery.key_hash();
                if !held.contains(&rkh) {
                    intro.insert(rkh);
                }
            }
            _ => {}
        }
    }
    intro
}

/// Sign an admin entry with provided `--key` file(s) + any `extra_signers` (e.g. Grant key or
/// newly introduced local key), and either write a multi-sig `ProposalFile` (`--out`) or submit
/// directly through the running daemon (`ctl.sock`).
#[allow(clippy::too_many_arguments)]
fn finalize_admin_entry(
    dir: &Path,
    state: &State,
    body: EntryBody,
    extra_signers: &[&dyn KeySigner],
    opts: &GlobalOpts,
    out_file: Option<&Path>,
    kind: &str,
    description: String,
    invite_url: Option<String>,
) -> Result<(), String> {
    let key_paths = resolve_key_paths(&opts.keys);
    if key_paths.is_empty() && out_file.is_none() {
        return Err(
            "missing --key FILE (admin keys are stored in encrypted key files, not identity.json)"
                .into(),
        );
    }

    let unlocked = unlock_signers(
        &key_paths,
        opts.passphrase_file.as_deref(),
        opts.fido2_device.as_deref(),
    )?;
    let mut all_signers: Vec<&dyn KeySigner> = unlocked.iter().map(|s| s.as_ref()).collect();
    all_signers.extend_from_slice(extra_signers);

    let intro = introduced_key_hashes(state, &body.changes);
    let entry = sign_entry_signers(body, &all_signers)?;

    let admin_khs: BTreeSet<Hash> = state.root.admins.iter().map(|k| k.key_hash()).collect();
    let signed_khs: BTreeSet<Hash> = entry.signatures.iter().map(|s| s.key_hash).collect();
    let admin_sig_count = signed_khs.intersection(&admin_khs).count();
    let missing_intro: Vec<Hash> = intro.difference(&signed_khs).copied().collect();

    if let Some(out_path) = out_file {
        let prop = ProposalFile::new(kind, description, &entry, invite_url);
        prop.save(out_path)?;
        println!("Saved proposal to {}", out_path.display());
        println!("Expires: {}", format_utc(entry.body.expires));
        println!(
            "Admin signatures: {admin_sig_count} / {} required (total signatures: {})",
            state.root.threshold,
            entry.signatures.len()
        );
        if !missing_intro.is_empty() {
            let list: Vec<String> = missing_intro
                .iter()
                .map(|h| hex::encode(&h[..8]))
                .collect();
            println!("Still needs proof-of-possession signature from introduced key(s): {}", list.join(", "));
        }
        if admin_sig_count < state.root.threshold as usize || !missing_intro.is_empty() {
            println!(
                "Next: have remaining signer(s) run 'ento sign {} --key KEY.key', then run 'ento submit {}'.",
                out_path.display(),
                out_path.display()
            );
        } else {
            println!(
                "Proposal has all required signatures. Submit with 'ento submit {}'.",
                out_path.display()
            );
        }
        return Ok(());
    }

    if admin_sig_count < state.root.threshold as usize {
        return Err(format!(
            "entry needs {} admin signature(s), only have {admin_sig_count}; pass --key multiple times or use --out FILE with 'ento sign' and 'ento submit'",
            state.root.threshold
        ));
    }
    if !missing_intro.is_empty() {
        let list: Vec<String> = missing_intro
            .iter()
            .map(|h| hex::encode(&h[..8]))
            .collect();
        return Err(format!(
            "introduced key(s) {} must also sign this entry; pass their --key FILE or use --out FILE with 'ento sign' and 'ento submit'",
            list.join(", ")
        ));
    }

    let msg = ctl_call(
        dir,
        &CtlRequest::SubmitEntry {
            entry_hex: hex::encode(entry.to_bytes()),
        },
    )?;
    if let Some(url) = invite_url {
        print_invite(&url);
    } else {
        println!("{description}: {msg}");
    }
    Ok(())
}

/// Prints an invite link, and in a terminal also its QR code for the phone app.
fn print_invite(url: &str) {
    println!("{url}");
    if !io::stdout().is_terminal() {
        return;
    }
    let Ok(code) = QrCode::encode_text(url, QrCodeEcc::Low) else {
        return;
    };
    // Two rows of the code fit into one line; a border of 2 is enough for cameras.
    let (from, to) = (-2, code.size() + 2);
    for y in (from..to).step_by(2) {
        let line: String = (from..to)
            .map(|x| match (code.get_module(x, y), code.get_module(x, y + 1)) {
                (true, true) => '█',
                (true, false) => '▀',
                (false, true) => '▄',
                (false, false) => ' ',
            })
            .collect();
        println!("\x1b[38;5;16;48;5;231m{line}\x1b[0m"); // black on white in every color scheme
    }
}

/// Output cut short by its reader (`ento status | head -1`) ends the program quietly.
fn exit_quietly_on_closed_output() {
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let text = info.payload().downcast_ref::<String>();
        if text.is_some_and(|t| t.starts_with("failed printing to stdout: Broken pipe")) {
            process::exit(141);
        }
        default(info);
    }));
}

fn main() {
    let args: Vec<String> = env::args().collect();
    exit_quietly_on_closed_output();
    let mut dir = default_dir();
    let mut leading_keys = Vec::new();
    let mut leading_pass_file = None;
    let mut leading_tpm_dev = None;
    let mut leading_fido2_dev = None;
    let mut idx = 1usize;

    // Parse leading global flags before the subcommand
    while idx < args.len() {
        match args[idx].as_str() {
            "-h" | "--help" => {
                print_main_help();
                return;
            }
            "-V" | "--version" => {
                println!("{BIN_NAME} {PKG_VERSION}");
                return;
            }
            "-d" | "--dir" | "-dir" => {
                idx += 1;
                if idx >= args.len() {
                    eprintln!("ento: missing value for --dir");
                    process::exit(2);
                }
                dir = PathBuf::from(&args[idx]);
                idx += 1;
            }
            "-k" | "--key" | "-key" => {
                idx += 1;
                if idx >= args.len() {
                    eprintln!("ento: missing value for --key");
                    process::exit(2);
                }
                leading_keys.push(PathBuf::from(&args[idx]));
                idx += 1;
            }
            "--passphrase-file" => {
                idx += 1;
                if idx >= args.len() {
                    eprintln!("ento: missing value for --passphrase-file");
                    process::exit(2);
                }
                leading_pass_file = Some(PathBuf::from(&args[idx]));
                idx += 1;
            }
            "--tpm-device" => {
                idx += 1;
                if idx >= args.len() {
                    eprintln!("ento: missing value for --tpm-device");
                    process::exit(2);
                }
                leading_tpm_dev = Some(PathBuf::from(&args[idx]));
                idx += 1;
            }
            "--fido2-device" => {
                idx += 1;
                if idx >= args.len() {
                    eprintln!("ento: missing value for --fido2-device");
                    process::exit(2);
                }
                leading_fido2_dev = Some(PathBuf::from(&args[idx]));
                idx += 1;
            }
            _ => break,
        }
    }

    if idx >= args.len() {
        print_main_help();
        return;
    }

    let cmd = args[idx].as_str();
    if cmd == "help" {
        if let Some(sub) = args.get(idx + 1) {
            if !print_cmd_help(sub) {
                eprintln!("ento: unknown command '{sub}'");
                process::exit(2);
            }
        } else {
            print_main_help();
        }
        return;
    }

    let opts = match extract_global_opts(
        &args[idx + 1..],
        dir,
        leading_keys,
        leading_pass_file,
        leading_tpm_dev,
        leading_fido2_dev,
    ) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("ento: {e}");
            process::exit(2);
        }
    };

    if opts.help {
        if print_cmd_help(cmd) {
            return;
        }
        print_main_help();
        return;
    }

    let res = match cmd {
        "init" => cmd_init(&opts),
        "up" => cmd_up(&opts),
        "invite" => cmd_invite(&opts),
        "join" => cmd_join(&opts),
        "status" => cmd_status(&opts.dir, &opts.rest),
        "policy" => cmd_policy(&opts),
        "allow" => cmd_allow(&opts),
        "revoke" => cmd_revoke(&opts),
        "node" => cmd_node(&opts),
        "route" => cmd_route(&opts),
        "tag" => cmd_tag(&opts),
        "add-node" => cmd_add_node(&opts, &opts.rest),
        "remove-node" => cmd_remove_node(&opts, &opts.rest),
        "admin" => cmd_admin(&opts),
        "sign" => cmd_sign(&opts),
        "submit" => cmd_submit(&opts),
        "recover" => cmd_recover(&opts),
        "keys" => cmd_keys(&opts),
        "fido2" => cmd_fido2(&opts),
        "relay" => cmd_relay(&opts.rest),
        #[cfg(windows)]
        "service" => cmd_service(opts),
        "release" => cmd_release(&opts.rest),
        other => {
            eprintln!("ento: unknown command '{other}'\nRun 'ento --help' for usage.");
            process::exit(2);
        }
    };
    if let Err(e) = res {
        eprintln!("ento: {e}");
        process::exit(1);
    }
}

fn print_no_passphrase_note(path: &Path) {
    println!(
        "The admin key has no passphrase: whoever can read {0} controls the network.\n\
         Add one with 'ento admin passphrase {0}'.",
        path.display()
    );
}

/// Unlocks the key in an existing file, which must be of that role.
fn use_key_file(opts: &GlobalOpts, path: &Path, role: KeyRole) -> Result<SigningKey, String> {
    let kf = EncryptedKeyFile::load(path)?;
    if kf.role != role.as_str() {
        return Err(format!("{} holds a key for the role '{}', not '{}'", path.display(), kf.role, role.as_str()));
    }
    let (_, sk) = unlock_key(path, opts.passphrase_file.as_deref(), opts.fido2_device.as_deref())?;
    Ok(sk)
}

/// Makes a key and its file, which is not saved yet.
fn new_key(
    opts: &GlobalOpts,
    role: KeyRole,
    fido2: bool,
    no_passphrase: bool,
) -> Result<(SigningKey, EncryptedKeyFile), String> {
    let sk = SigningKey::generate();
    let kf = if fido2 {
        EncryptedKeyFile::encrypt_fido2(role, &sk, opts.fido2_device.as_deref())?
    } else if no_passphrase {
        EncryptedKeyFile::unencrypted(role, &sk)?
    } else {
        let role_env = match role {
            KeyRole::Admin => "ENTO_ADMIN_PASSPHRASE",
            KeyRole::Recovery => "ENTO_RECOVERY_PASSPHRASE",
        };
        let mut pass = obtain_passphrase(
            &format!("New passphrase for {} key", role.as_str()),
            Some(role_env),
            opts.passphrase_file.as_deref(),
            true,
        )?;
        let kf = EncryptedKeyFile::encrypt(role, &sk, &pass)?;
        pass.zeroize();
        kf
    };
    Ok((sk, kf))
}

fn cmd_init(opts: &GlobalOpts) -> Result<(), String> {
    let dir = &opts.dir;
    let args = &opts.rest;
    let mut name = "node-1".to_string();
    let mut address: Option<String> = None;
    let mut ipv4: Option<String> = None;
    let mut relays: Vec<HostPort> = Vec::new();
    let mut default_deny = false;
    let mut admin_key_path: Option<PathBuf> = None;
    let mut recovery_key_path: Option<PathBuf> = None;
    let mut use_fido2 = false;
    let mut no_passphrase = false;
    let mut use_tpm = false;
    let mut tpm_pcrs: Vec<u8> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--name" | "-name" => {
                i += 1;
                name = args.get(i).ok_or("missing --name")?.clone();
            }
            "--address" | "-address" => {
                i += 1;
                address = Some(args.get(i).ok_or("missing --address")?.clone());
            }
            "--ipv4" | "-ipv4" => {
                i += 1;
                ipv4 = Some(args.get(i).ok_or("missing --ipv4")?.clone());
            }
            "--relay" | "-relay" => {
                i += 1;
                let r = args.get(i).ok_or("missing --relay")?;
                relays.push(HostPort::parse_uri(r).map_err(|e| e.to_string())?);
            }
            "--default-deny" | "-default-deny" => {
                default_deny = true;
            }
            "--admin-key" => {
                i += 1;
                admin_key_path = Some(PathBuf::from(args.get(i).ok_or("missing --admin-key")?));
            }
            "--recovery-key" => {
                i += 1;
                recovery_key_path = Some(PathBuf::from(
                    args.get(i).ok_or("missing --recovery-key")?,
                ));
            }
            "--fido2" => {
                use_fido2 = true;
            }
            "--no-passphrase" => {
                no_passphrase = true;
            }
            "--tpm" => {
                use_tpm = true;
            }
            "--tpm-pcrs" => {
                i += 1;
                let s = args.get(i).ok_or("missing --tpm-pcrs")?;
                tpm_pcrs = parse_pcr_list(s)?;
                use_tpm = true;
            }
            other => return Err(format!("unknown flag: {other} (run 'ento init --help')")),
        }
        i += 1;
    }

    if use_tpm {
        // Verify TPM is accessible before prompting for passphrases or writing any files.
        let _ = Tpm2::open(&resolve_tpm_device(opts.tpm_device.as_deref()))?;
    }

    if dir.join("identity.json").exists() || dir.join("chain.bin").exists() {
        return Err(format!(
            "state directory {} is already initialized (remove it first or pass --dir)",
            dir.display()
        ));
    }

    // A key file named on the command line may exist already: then it is the key to use.
    let use_admin = admin_key_path.as_ref().is_some_and(|p| p.exists());
    let use_recovery = recovery_key_path.as_ref().is_some_and(|p| p.exists());
    let admin_path = admin_key_path.unwrap_or_else(|| dir.join("admin.key"));
    let recovery_path = recovery_key_path.unwrap_or_else(|| dir.join("recovery.key"));
    if admin_path == recovery_path {
        return Err("--admin-key and --recovery-key must be two separate files".into());
    }
    for (flag, path, used) in [
        ("--admin-key", &admin_path, use_admin),
        ("--recovery-key", &recovery_path, use_recovery),
    ] {
        if !used && path.exists() {
            return Err(format!(
                "{} already exists (pass {flag} {} to use the key in it)",
                path.display(),
                path.display()
            ));
        }
    }
    if use_fido2 && no_passphrase {
        return Err("--fido2 and --no-passphrase exclude each other".into());
    }
    if use_admin && (use_fido2 || no_passphrase) {
        return Err(format!(
            "--fido2 and --no-passphrase are for a new admin key, but {} exists (see 'ento admin passphrase')",
            admin_path.display()
        ));
    }

    let addr_str = address.ok_or("init requires --address HOST:PORT")?;
    let node_addr =
        HostPort::parse_uri(&addr_str).map_err(|e| format!("invalid --address: {e}"))?;
    let ipv4_p = match ipv4 {
        Some(s) => parse_prefix4(&s)?,
        None => {
            let existing = gather_machine_ipv4_prefixes(None);
            pick_random_cgnat_20(&existing)?
        }
    };
    let label = Label::new(&name).map_err(|e| format!("invalid --name: {e}"))?;

    let dev_sk = SigningKey::generate();
    let (wg_priv, wg_pub) = generate_x25519();
    let (admin_sk, admin_kf) = if use_admin {
        (use_key_file(opts, &admin_path, KeyRole::Admin)?, None)
    } else {
        let (sk, kf) = new_key(opts, KeyRole::Admin, use_fido2, no_passphrase)?;
        (sk, Some(kf))
    };
    let (rec_sk, rec_kf) = if use_recovery {
        (use_key_file(opts, &recovery_path, KeyRole::Recovery)?, None)
    } else {
        let (sk, kf) = new_key(opts, KeyRole::Recovery, false, false)?;
        (sk, Some(kf))
    };

    let root = Root {
        protocol: PROTOCOL_VERSION,
        admins: vec![admin_sk.public_key().clone()],
        threshold: 1,
        nodes: vec![NodeEntry {
            device: 1,
            address: node_addr,
        }],
        recovery: rec_sk.public_key().clone(),
        ipv4: ipv4_p,
        max_stale: 3600,
        relays,
    };
    let policy = Policy {
        rules: if default_deny {
            vec![]
        } else {
            vec![Rule {
                from: vec![Selector::Any],
                to: vec![Selector::Any],
                ports: vec![Ports::All],
            }]
        },
    };
    let dev1 = Device {
        key: dev_sk.public_key().clone(),
        wireguard: wg_pub,
        name: label,
        tags: vec![],
        routes: vec![],
    };

    let t0 = now_unix();
    let body = EntryBody {
        network: [0u8; 48],
        time: t0,
        expires: t0 + 3600,
        changes: vec![
            Change::Put {
                id: RecordId::Root,
                was: None,
                record: Record::Root(root),
            },
            Change::Put {
                id: RecordId::Policy,
                was: None,
                record: Record::Policy(policy),
            },
            Change::Put {
                id: RecordId::Device(0),
                was: None,
                record: Record::Device(dev1),
            },
        ],
    };
    let entry = sign_entry_ordered(body, &[&admin_sk, &rec_sk, &dev_sk])?;
    let genesis = Block {
        header: Header {
            height: 0,
            prev: [0u8; 48],
            time: t0,
            entry: entry.entry_hash(),
        },
        entry,
    };

    let store = DiskStore::open(dir).map_err(|e| format!("open store: {e}"))?;
    // identity.json holds ONLY the device and WireGuard keys — NEVER admin or recovery keys.
    let ident = if use_tpm {
        let sealed = seal_device_keys(opts.tpm_device.as_deref(), &tpm_pcrs, &dev_sk, &wg_priv)?;
        NodeIdentity::sealed(1, sealed)
    } else {
        NodeIdentity::plain(1, &dev_sk, &wg_priv)
    };
    if let Some(kf) = &admin_kf {
        kf.save_new(&admin_path)?;
    }
    if let Some(kf) = &rec_kf {
        kf.save_new(&recovery_path)?;
    }
    store.save_identity(&ident).map_err(|e| e.to_string())?;
    let node = PaxosNode::from_genesis(1, dev_sk, store, genesis).map_err(|e| e.to_string())?;
    let v4 = node.state.root.ipv4.ip_for_device(1);
    let v6 = ula_ipv6(&node.state.network, 1);
    let tpm_note = if use_tpm {
        "The device keys now work only on this machine.\n"
    } else {
        ""
    };
    let origin = |new: bool| if new { "" } else { " (existing)" };
    println!(
        "Initialized network {} in {}\n\
         IPv4 range: {}\n\
         Node #1 ({name}): {v4} / {v6}\n\
         {tpm_note}\
         Admin key:    {}{}\n\
         Recovery key: {}{}\n\
         Neither key file is needed by a running node: keep the admin key only where\n\
         you run admin commands (--key FILE), and store the recovery key offline.\n\
         Next: start the node with 'ento up', then create an invite with 'ento invite --key {}'.",
        hex::encode(&node.state.network[..8]),
        dir.display(),
        format_prefix4(node.state.root.ipv4),
        admin_path.display(),
        origin(admin_kf.is_some()),
        recovery_path.display(),
        origin(rec_kf.is_some()),
        admin_path.display(),
    );
    if no_passphrase {
        print_no_passphrase_note(&admin_path);
    }
    Ok(())
}

/// ento as a Windows service. What `up` gets is kept in the state directory, one option on each line.
#[cfg(windows)]
fn cmd_service(opts: GlobalOpts) -> Result<(), String> {
    use ento::sys;
    let file = opts.dir.join("service-options");
    match opts.rest.split_first().map(|(sub, rest)| (sub.as_str(), rest)) {
        Some(("install", up)) => {
            if opts.dir != Path::new(DEFAULT_DIR) {
                return Err(format!("the service uses {DEFAULT_DIR}; --dir is not possible"));
            }
            read_up_options(&opts.dir, up)?;
            ento::store::atomic_write(&file, up.join("\n").as_bytes())
                .map_err(|e| format!("write {}: {e} (run it {})", file.display(), sys::WITH_RIGHTS))?;
            sys::install_service()?;
            if opts.dir.join("identity.json").exists() {
                println!("The ento service is running and starts with Windows.");
            } else {
                println!("The ento service is installed. Join a network, then start it with 'net start ento'.");
            }
            Ok(())
        }
        Some(("uninstall", [])) => {
            sys::uninstall_service()?;
            println!("The ento service is removed; {} stays.", opts.dir.display());
            Ok(())
        }
        Some(("run", [])) => sys::run_service(
            &opts.dir.join("ento.log"),
            Box::new(move || {
                if !opts.dir.join("identity.json").exists() {
                    println!("This computer has not joined a network yet.");
                    return Ok(());
                }
                let saved = match std::fs::read_to_string(&file) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
                    r => r.map_err(|e| format!("read {}: {e}", file.display()))?,
                };
                up(&opts, &saved.lines().map(String::from).collect::<Vec<_>>())
            }),
        ),
        _ => Err("usage: ento service install [options of 'up'] | uninstall".into()),
    }
}

fn cmd_up(opts: &GlobalOpts) -> Result<(), String> {
    up(opts, &opts.rest)
}

/// What `ento up` was asked for.
struct UpOptions {
    iface: Option<String>,
    active_exit: Option<u32>,
    dns: Option<DnsOptions>,
}

fn up(opts: &GlobalOpts, args: &[String]) -> Result<(), String> {
    let up = read_up_options(&opts.dir, args)?;
    run_up(&opts.dir, up.iface.as_deref(), up.active_exit, opts.tpm_device.as_deref(), up.dns)
}

fn read_up_options(dir: &Path, args: &[String]) -> Result<UpOptions, String> {
    let mut iface: Option<String> = None;
    let mut active_exit: Option<u32> = None;
    let mut name_as: Option<String> = None;
    let mut force_hosts = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--iface" | "-iface" => {
                i += 1;
                iface = Some(args.get(i).ok_or("missing --iface")?.clone());
            }
            "--exit" | "-exit" => {
                i += 1;
                let s = args.get(i).ok_or("missing --exit")?;
                // A number may be of a device that is not there yet.
                active_exit = Some(match s.parse() {
                    Ok(num) => num,
                    Err(_) => find_device(&load_state(dir)?, s)?,
                });
            }
            "--name-as" | "-name-as" => {
                i += 1;
                let label = args.get(i).ok_or("missing --name-as")?.clone();
                domain_for_net(&label)?;
                name_as = Some(label);
            }
            "--hosts" | "-hosts" => force_hosts = true,
            other => return Err(format!("unknown flag: {other} (run 'ento up --help')")),
        }
        i += 1;
    }
    let dns = match name_as {
        Some(net_label) => Some(DnsOptions {
            net_label,
            force_hosts,
        }),
        None if force_hosts => return Err("--hosts requires --name-as".into()),
        None => None,
    };
    Ok(UpOptions { iface, active_exit, dns })
}

fn cmd_invite(opts: &GlobalOpts) -> Result<(), String> {
    let dir = &opts.dir;
    let args = &opts.rest;
    let mut tags: Vec<Label> = Vec::new();
    let mut hours: i64 = 24;
    let mut out_file: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--tags" | "-tags" => {
                i += 1;
                let s = args.get(i).ok_or("missing --tags")?;
                tags = parse_tags(s)?;
            }
            "--hours" | "-hours" => {
                i += 1;
                hours = args
                    .get(i)
                    .ok_or("missing --hours")?
                    .parse()
                    .map_err(|_| "bad --hours")?;
            }
            "--out" => {
                i += 1;
                out_file = Some(PathBuf::from(args.get(i).ok_or("missing --out")?));
            }
            other => return Err(format!("unknown flag: {other} (run 'ento invite --help')")),
        }
        i += 1;
    }

    let store = DiskStore::open(dir).map_err(|e| e.to_string())?;
    let ident = store.load_identity().map_err(|e| e.to_string())?;
    let state = load_state(dir)?;
    let node_entry = state
        .root
        .nodes
        .iter()
        .find(|n| n.device == ident.device_id)
        .or_else(|| state.root.nodes.first())
        .ok_or("no nodes in Root")?;
    let node_dev = state
        .devices
        .get(&node_entry.device)
        .ok_or("node device missing")?;

    let mut seed = [0u8; 16];
    rand::fill(&mut seed);
    let grant_sk = SigningKey::from_seed(&seed);
    let (_, grant_wg) = derive_join_wg(&seed);
    let pin = derive_join_pin(&seed, &state.root_block);
    let now = now_unix();
    let grant = Grant {
        key: grant_sk.public_key().clone(),
        wireguard: grant_wg,
        pin,
        tags,
        expires: now + hours * 3600,
    };
    let gid = grant.key.key_hash();
    let body = EntryBody {
        network: state.network,
        time: now,
        expires: now + ENTRY_LIFETIME_SECS,
        changes: vec![Change::Put {
            id: RecordId::Grant(gid),
            was: None,
            record: Record::Grant(grant),
        }],
    };
    let inv = Invite {
        node: node_entry.address.clone(),
        seed,
        node_wg: node_dev.wireguard,
        relays: state.root.relays.clone(),
    };
    finalize_admin_entry(
        dir,
        &state,
        body,
        &[&grant_sk],
        opts,
        out_file.as_deref(),
        "invite",
        format!("Create one-time invite (valid {hours}h)"),
        Some(inv.to_url()),
    )
}

fn cmd_join(opts: &GlobalOpts) -> Result<(), String> {
    let dir = &opts.dir;
    let args = &opts.rest;
    let mut name: Option<String> = None;
    let mut url: Option<String> = None;
    let mut use_tpm = false;
    let mut tpm_pcrs: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--name" | "-name" => {
                i += 1;
                name = Some(args.get(i).ok_or("missing --name")?.clone());
            }
            "--tpm" => {
                use_tpm = true;
            }
            "--tpm-pcrs" => {
                i += 1;
                let s = args.get(i).ok_or("missing --tpm-pcrs")?;
                tpm_pcrs = parse_pcr_list(s)?;
                use_tpm = true;
            }
            s if s.starts_with("ento://") => {
                url = Some(s.to_string());
            }
            other => return Err(format!("unknown arg: {other} (run 'ento join --help')")),
        }
        i += 1;
    }
    let name = name.ok_or("join requires --name NAME")?;
    let url = url.ok_or("join requires ento://... invite URL")?;
    let tpm_device = opts.tpm_device.as_deref();
    let protection = match use_tpm {
        true => KeyProtection::Tpm { device: tpm_device, pcrs: &tpm_pcrs },
        false => KeyProtection::None { tpm_device },
    };
    run_join(dir, &name, &url, &protection)
}

fn cmd_status(dir: &Path, args: &[String]) -> Result<(), String> {
    let json = args.first().is_some_and(|a| a == "--json");
    if let Some(other) = args.get(json as usize) {
        return Err(format!("unknown arg: {other} (run 'ento status --help')"));
    }
    let status = status(dir)?;
    match json {
        true => println!("{}", serde_json::to_string_pretty(&status).map_err(|e| e.to_string())?),
        false => println!("{status}"),
    }
    Ok(())
}

fn parse_tags(s: &str) -> Result<Vec<Label>, String> {
    let tags: Result<BTreeSet<Label>, _> =
        s.split(',').map(str::trim).filter(|t| !t.is_empty()).map(Label::new).collect();
    Ok(tags.map_err(|e| e.to_string())?.into_iter().collect())
}

fn cmd_policy(opts: &GlobalOpts) -> Result<(), String> {
    let dir = &opts.dir;
    let args = &opts.rest;
    let mut pos: Vec<&str> = Vec::new();
    let mut out_file: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => {
                i += 1;
                out_file = Some(PathBuf::from(args.get(i).ok_or("missing --out")?));
            }
            s => pos.push(s),
        }
        i += 1;
    }
    let state = load_state(dir)?;
    let mut rules = state.policy.rules.clone();
    let desc = match pos[..] {
        [] => {
            println!("Policy ({} rules):", rules.len());
            for (idx, r) in rules.iter().enumerate() {
                println!("  [{idx}] {}", fmt_rule(r, Some(&state)));
            }
            return Ok(());
        }
        ["clear"] => {
            rules.clear();
            "Clear all policy rules (default deny)".to_string()
        }
        ["remove", num] => {
            let idx: usize = num.parse().map_err(|_| "invalid RULE_NUM")?;
            if idx >= rules.len() {
                return Err(format!("no rule {idx} (run 'ento policy' for the numbers)"));
            }
            format!("Remove policy rule [{idx}] {}", fmt_rule(&rules.remove(idx), Some(&state)))
        }
        ["remove", ..] => return Err("policy remove requires <RULE_NUM>".into()),
        [other, ..] => return Err(format!("unknown arg: {other} (run 'ento policy --help')")),
    };
    let was = Record::Policy(state.policy.clone()).record_hash(RecordId::Policy);
    let now = now_unix();
    let body = EntryBody {
        network: state.network,
        time: now,
        expires: now + ENTRY_LIFETIME_SECS,
        changes: vec![Change::Put {
            id: RecordId::Policy,
            was: Some(was),
            record: Record::Policy(Policy { rules }),
        }],
    };
    finalize_admin_entry(
        dir,
        &state,
        body,
        &[],
        opts,
        out_file.as_deref(),
        "entry",
        desc,
        None,
    )
}

fn cmd_allow(opts: &GlobalOpts) -> Result<(), String> {
    let dir = &opts.dir;
    let args = &opts.rest;
    let mut from_s = None;
    let mut to_s = None;
    let mut ports_s = None;
    let mut out_file: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--from" | "-from" => {
                i += 1;
                from_s = Some(args.get(i).ok_or("missing --from")?.clone());
            }
            "--to" | "-to" => {
                i += 1;
                to_s = Some(args.get(i).ok_or("missing --to")?.clone());
            }
            "--ports" | "-ports" => {
                i += 1;
                ports_s = Some(args.get(i).ok_or("missing --ports")?.clone());
            }
            "--out" => {
                i += 1;
                out_file = Some(PathBuf::from(args.get(i).ok_or("missing --out")?));
            }
            other => return Err(format!("unknown arg: {other} (run 'ento allow --help')")),
        }
        i += 1;
    }
    let from_raw = from_s.ok_or("allow requires --from")?;
    let to_raw = to_s.ok_or("allow requires --to")?;
    let ports_raw = ports_s.ok_or("allow requires --ports")?;
    let state = load_state(dir)?;
    let from = parse_selector(&state, &from_raw)?;
    let to = parse_selector(&state, &to_raw)?;
    let ports = parse_ports(&ports_raw)?;

    let was = Record::Policy(state.policy.clone()).record_hash(RecordId::Policy);
    let mut new_pol = state.policy.clone();
    let rule = Rule { from: vec![from], to: vec![to], ports };
    if new_pol.rules.contains(&rule) {
        return Err("this rule exists already".into());
    }
    let desc = format!("Allow {}", fmt_rule(&rule, Some(&state)));
    new_pol.rules.push(rule);
    let now = now_unix();
    let body = EntryBody {
        network: state.network,
        time: now,
        expires: now + ENTRY_LIFETIME_SECS,
        changes: vec![Change::Put {
            id: RecordId::Policy,
            was: Some(was),
            record: Record::Policy(new_pol),
        }],
    };
    finalize_admin_entry(
        dir,
        &state,
        body,
        &[],
        opts,
        out_file.as_deref(),
        "entry",
        desc,
        None,
    )
}

fn cmd_revoke(opts: &GlobalOpts) -> Result<(), String> {
    let dir = &opts.dir;
    let args = &opts.rest;
    let mut out_file: Option<PathBuf> = None;
    let mut pos: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => {
                i += 1;
                out_file = Some(PathBuf::from(args.get(i).ok_or("missing --out")?));
            }
            s => pos.push(s),
        }
        i += 1;
    }
    if pos.len() != 1 {
        return Err("revoke requires <DEVICE> (run 'ento revoke --help')".into());
    }
    let state = load_state(dir)?;
    let num = find_device(&state, pos[0])?;
    let dev = state.devices.get(&num).ok_or("device not found")?;
    let was = Record::Device(dev.clone()).record_hash(RecordId::Device(num));
    let now = now_unix();
    let body = EntryBody {
        network: state.network,
        time: now,
        expires: now + ENTRY_LIFETIME_SECS,
        changes: vec![Change::Delete {
            id: RecordId::Device(num),
            was,
        }],
    };
    finalize_admin_entry(
        dir,
        &state,
        body,
        &[],
        opts,
        out_file.as_deref(),
        "entry",
        format!("Revoke device #{num} ({})", dev.name.as_str()),
        None,
    )
}

fn cmd_node(opts: &GlobalOpts) -> Result<(), String> {
    match opts.rest.first().map(|s| s.as_str()) {
        Some("add") => cmd_add_node(opts, &opts.rest[1..]),
        Some("remove") => cmd_remove_node(opts, &opts.rest[1..]),
        Some("use") => cmd_node_use(opts, &opts.rest[1..]),
        _ => Err(
            "node requires 'add <DEVICE> <HOST:PORT>', 'remove <DEVICE>', or 'use <HOST:PORT/WG_KEY>'"
                .into(),
        ),
    }
}

fn cmd_node_use(opts: &GlobalOpts, args: &[String]) -> Result<(), String> {
    let (addr_s, wg_s) = match args.len() {
        1 => args[0]
            .rsplit_once('/')
            .ok_or("node use expects <HOST:PORT/WG_KEY_HEX>")?,
        2 => (args[0].as_str(), args[1].as_str()),
        _ => return Err("node use expects <HOST:PORT/WG_KEY_HEX>".into()),
    };
    let hp = HostPort::parse_uri(addr_s).map_err(|e| format!("invalid node address: {e}"))?;
    let wg_bytes = hex::decode(wg_s.trim()).map_err(|e| format!("invalid WireGuard key hex: {e}"))?;
    let node_wg: [u8; 32] = wg_bytes
        .try_into()
        .map_err(|_| "WireGuard public key must be 32 bytes (64 hex chars)")?;
    run_node_use(&opts.dir, &hp, node_wg, opts.tpm_device.as_deref())
}

fn cmd_route(opts: &GlobalOpts) -> Result<(), String> {
    let dir = &opts.dir;
    let args = &opts.rest;
    let mut out_file: Option<PathBuf> = None;
    let mut pos: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => {
                i += 1;
                out_file = Some(PathBuf::from(args.get(i).ok_or("missing --out")?));
            }
            s => pos.push(s),
        }
        i += 1;
    }

    let state = load_state(dir)?;
    let (num, routes, desc) = match pos.first().copied() {
        Some("set") => {
            if pos.len() != 3 {
                return Err("route set requires <DEVICE> <CIDR[,CIDR...]>".into());
            }
            let num = find_device(&state, pos[1])?;
            let mut routes = Vec::new();
            for part in pos[2].split(',').filter(|x| !x.is_empty()) {
                routes.push(parse_prefix(part.trim())?);
            }
            (num, routes, format!("Set routes of device {} to {}", device_text(&state, num), pos[2]))
        }
        Some("clear") => {
            if pos.len() != 2 {
                return Err("route clear requires <DEVICE>".into());
            }
            let num = find_device(&state, pos[1])?;
            (num, Vec::new(), format!("Clear routes of device {}", device_text(&state, num)))
        }
        _ => {
            return Err(
                "route requires 'set <DEVICE> <CIDR,...>' or 'clear <DEVICE>'".into(),
            );
        }
    };

    let old_dev = state
        .devices
        .get(&num)
        .ok_or_else(|| format!("device #{num} not found in ledger"))?;
    let was = Record::Device(old_dev.clone()).record_hash(RecordId::Device(num));
    let mut new_dev = old_dev.clone();
    new_dev.routes = routes;

    let now = now_unix();
    let body = EntryBody {
        network: state.network,
        time: now,
        expires: now + ENTRY_LIFETIME_SECS,
        changes: vec![Change::Put {
            id: RecordId::Device(num),
            was: Some(was),
            record: Record::Device(new_dev),
        }],
    };
    finalize_admin_entry(
        dir,
        &state,
        body,
        &[],
        opts,
        out_file.as_deref(),
        "entry",
        desc,
        None,
    )
}

fn cmd_tag(opts: &GlobalOpts) -> Result<(), String> {
    let dir = &opts.dir;
    let args = &opts.rest;
    let mut out_file: Option<PathBuf> = None;
    let mut pos: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => {
                i += 1;
                out_file = Some(PathBuf::from(args.get(i).ok_or("missing --out")?));
            }
            s => pos.push(s),
        }
        i += 1;
    }

    let (num, tags) = match pos[..] {
        ["set", num, tags] => (num, parse_tags(tags)?),
        ["clear", num] => (num, Vec::new()),
        _ => return Err("tag requires 'set <DEVICE> <TAG,...>' or 'clear <DEVICE>'".into()),
    };
    if pos[0] == "set" && tags.is_empty() {
        return Err("no tags given (use 'ento tag clear' to remove all)".into());
    }
    let state = load_state(dir)?;
    let num = find_device(&state, num)?;
    let device = device_text(&state, num);
    let names: Vec<&str> = tags.iter().map(|t| t.as_str()).collect();
    let desc = match names[..] {
        [] => format!("Clear tags of device {device}"),
        _ => format!("Set tags of device {device} to {}", names.join(",")),
    };

    let old_dev = state
        .devices
        .get(&num)
        .ok_or_else(|| format!("device #{num} not found in ledger"))?;
    let was = Record::Device(old_dev.clone()).record_hash(RecordId::Device(num));
    let mut new_dev = old_dev.clone();
    new_dev.tags = tags;

    let now = now_unix();
    let body = EntryBody {
        network: state.network,
        time: now,
        expires: now + ENTRY_LIFETIME_SECS,
        changes: vec![Change::Put {
            id: RecordId::Device(num),
            was: Some(was),
            record: Record::Device(new_dev),
        }],
    };
    finalize_admin_entry(
        dir,
        &state,
        body,
        &[],
        opts,
        out_file.as_deref(),
        "entry",
        desc,
        None,
    )
}

fn cmd_add_node(opts: &GlobalOpts, args: &[String]) -> Result<(), String> {
    let mut out_file: Option<PathBuf> = None;
    let mut pos: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => {
                i += 1;
                out_file = Some(PathBuf::from(args.get(i).ok_or("missing --out")?));
            }
            s => pos.push(s),
        }
        i += 1;
    }
    if pos.len() != 2 {
        return Err("node add requires <DEVICE> <HOST:PORT>".into());
    }
    let addr = HostPort::parse_uri(pos[1]).map_err(|e| format!("invalid address: {e}"))?;

    let state = load_state(&opts.dir)?;
    let num = find_device(&state, pos[0])?;
    let was = Record::Root(state.root.clone()).record_hash(RecordId::Root);
    let mut new_root = state.root.clone();
    new_root.nodes.retain(|n| n.device != num);
    new_root.nodes.push(NodeEntry {
        device: num,
        address: addr,
    });
    new_root.nodes.sort_by_key(|n| n.device);

    let now = now_unix();
    let body = EntryBody {
        network: state.network,
        time: now,
        expires: now + ENTRY_LIFETIME_SECS,
        changes: vec![Change::Put {
            id: RecordId::Root,
            was: Some(was),
            record: Record::Root(new_root),
        }],
    };
    finalize_admin_entry(
        &opts.dir,
        &state,
        body,
        &[],
        opts,
        out_file.as_deref(),
        "entry",
        format!("Add consensus node {} at {}", device_text(&state, num), pos[1]),
        None,
    )?;
    if out_file.is_none() {
        check_new_node(&opts.dir, num, pos[1]);
    }
    Ok(())
}

/// A node that nobody reaches counts in every majority, but never answers. Say so at once.
fn check_new_node(dir: &Path, num: u32, address: &str) {
    let end = std::time::Instant::now() + std::time::Duration::from_secs(15);
    let mut is_node = false;
    while std::time::Instant::now() < end {
        std::thread::sleep(std::time::Duration::from_millis(500));
        let Ok(status) = ento::runtime::status(dir) else { return };
        if status.device == num {
            return;
        }
        let Some(node) = status.devices.iter().find(|d| d.number == num && d.node) else { continue };
        if node.answers == Some(true) {
            println!("The new node answers at {address}");
            return;
        }
        is_node = true;
    }
    if is_node {
        eprintln!(
            "Warning: the new node does not answer at {address}. Let UDP to that port through its firewall and \
             router, or take it out again: ento node remove {num}"
        );
    }
}

fn cmd_remove_node(opts: &GlobalOpts, args: &[String]) -> Result<(), String> {
    let mut out_file: Option<PathBuf> = None;
    let mut pos: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => {
                i += 1;
                out_file = Some(PathBuf::from(args.get(i).ok_or("missing --out")?));
            }
            s => pos.push(s),
        }
        i += 1;
    }
    if pos.len() != 1 {
        return Err("node remove requires <DEVICE>".into());
    }
    let state = load_state(&opts.dir)?;
    let num = find_device(&state, pos[0])?;
    let was = Record::Root(state.root.clone()).record_hash(RecordId::Root);
    let mut new_root = state.root.clone();
    new_root.nodes.retain(|n| n.device != num);
    if new_root.nodes.is_empty() {
        return Err("cannot remove the last node from Root".into());
    }

    let now = now_unix();
    let body = EntryBody {
        network: state.network,
        time: now,
        expires: now + ENTRY_LIFETIME_SECS,
        changes: vec![Change::Put {
            id: RecordId::Root,
            was: Some(was),
            record: Record::Root(new_root),
        }],
    };
    finalize_admin_entry(
        &opts.dir,
        &state,
        body,
        &[],
        opts,
        out_file.as_deref(),
        "entry",
        format!("Remove consensus node {}", device_text(&state, num)),
        None,
    )
}

fn cmd_admin(opts: &GlobalOpts) -> Result<(), String> {
    match opts.rest.first().map(|s| s.as_str()) {
        Some("keygen") => cmd_admin_keygen(opts, &opts.rest[1..]),
        Some("passphrase") => cmd_admin_passphrase(opts, &opts.rest[1..]),
        Some("list") => cmd_admin_list(opts, &opts.rest[1..]),
        Some("add") => cmd_admin_add(opts, &opts.rest[1..]),
        Some("remove") => cmd_admin_remove(opts, &opts.rest[1..]),
        Some("threshold") => cmd_admin_threshold(opts, &opts.rest[1..]),
        _ => Err(
            "admin requires 'keygen', 'passphrase', 'list', 'add', 'remove', or 'threshold' (run 'ento admin --help')"
                .into(),
        ),
    }
}

fn cmd_admin_keygen(opts: &GlobalOpts, args: &[String]) -> Result<(), String> {
    let mut out_path: Option<PathBuf> = None;
    let mut role = KeyRole::Admin;
    let mut use_fido2 = false;
    let mut no_passphrase = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" | "-o" => {
                i += 1;
                out_path = Some(PathBuf::from(args.get(i).ok_or("missing --out")?));
            }
            "--role" => {
                i += 1;
                role = match args.get(i).map(|s| s.as_str()) {
                    Some("admin") => KeyRole::Admin,
                    Some("recovery") => KeyRole::Recovery,
                    _ => return Err("--role must be 'admin' or 'recovery'".into()),
                };
            }
            "--fido2" => {
                use_fido2 = true;
            }
            "--no-passphrase" => {
                no_passphrase = true;
            }
            s if !s.starts_with('-') && out_path.is_none() => {
                out_path = Some(PathBuf::from(s));
            }
            other => return Err(format!("unknown arg: {other} (run 'ento admin --help')")),
        }
        i += 1;
    }
    let out_path = out_path.ok_or("admin keygen requires an output file path")?;
    if out_path.exists() {
        return Err(format!(
            "refusing to overwrite existing key file {}",
            out_path.display()
        ));
    }

    if use_fido2 && no_passphrase {
        return Err("--fido2 and --no-passphrase exclude each other".into());
    }
    let (_, kf) = new_key(opts, role, use_fido2, no_passphrase)?;
    kf.save_new(&out_path)?;
    println!(
        "Generated {} key ({}) in {}\nKey hash:   {}\nPublic key: {}",
        role.as_str(),
        kf.backend,
        out_path.display(),
        kf.key_hash_hex,
        kf.public_key_hex,
    );
    if no_passphrase {
        print_no_passphrase_note(&out_path);
    }
    Ok(())
}

fn cmd_admin_passphrase(opts: &GlobalOpts, args: &[String]) -> Result<(), String> {
    let (mut path, mut new_file, mut remove) = (None, None, false);
    let mut rest = args.iter();
    while let Some(a) = rest.next() {
        match a.as_str() {
            "--new-passphrase-file" => {
                new_file = Some(PathBuf::from(rest.next().ok_or("missing --new-passphrase-file")?));
            }
            "--no-passphrase" => remove = true,
            s if !s.starts_with('-') && path.is_none() => path = Some(PathBuf::from(s)),
            other => return Err(format!("unknown arg: {other} (run 'ento admin --help')")),
        }
    }
    let path = path.ok_or("admin passphrase requires a key FILE")?;
    if remove && new_file.is_some() {
        return Err("--no-passphrase and --new-passphrase-file exclude each other".into());
    }
    // A link stays a link: the file it names is replaced.
    let file = std::fs::canonicalize(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let owner = ento::sys::owner_of(&file).map_err(|e| e.to_string())?;
    let save = |kf: &EncryptedKeyFile| {
        kf.save(&file)?;
        // sudo must not take the file from its owner.
        ento::sys::set_owner(&file, &owner)
            .map_err(|e| format!("{}: changed, but its owner was not kept: {e}", file.display()))
    };
    let old = EncryptedKeyFile::load(&file)?;
    let role = match old.role.as_str() {
        "admin" => KeyRole::Admin,
        "recovery" => KeyRole::Recovery,
        other => return Err(format!("{} holds a key for the unknown role '{other}'", path.display())),
    };
    if !old.has_passphrase() && !old.is_unencrypted() {
        return Err(format!("{} is protected by a security key, not by a passphrase", path.display()));
    }
    if remove && role != KeyRole::Admin {
        return Err("only an admin key may have no passphrase".into());
    }
    if remove && old.is_unencrypted() {
        println!("{} already has no passphrase.", path.display());
        return Ok(());
    }
    let (_, sk) = unlock_key(&file, opts.passphrase_file.as_deref(), None)?;
    if remove {
        save(&EncryptedKeyFile::unencrypted(role, &sk)?)?;
        println!("Removed the passphrase of {}.", path.display());
        print_no_passphrase_note(&path);
        return Ok(());
    }
    let mut pass = obtain_changed_passphrase(new_file.as_deref())?;
    let new = EncryptedKeyFile::encrypt(role, &sk, &pass)?;
    // The key must open again before the old file goes.
    let opens = new.decrypt(&pass);
    pass.zeroize();
    opens?;
    save(&new)?;
    if old.is_unencrypted() {
        println!(
            "{} now has a passphrase. Copies and backups made before do not: delete them, or replace the\n\
             key with 'ento admin add' and 'ento admin remove' if someone else may have read one.",
            path.display()
        );
    } else {
        println!("Changed the passphrase of {}. Older copies still open with the old one.", path.display());
    }
    Ok(())
}

fn cmd_admin_list(opts: &GlobalOpts, args: &[String]) -> Result<(), String> {
    if let Some(other) = args.first() {
        return Err(format!("unknown arg: {other}"));
    }
    let state = load_state(&opts.dir)?;
    println!(
        "Admins (threshold: {} of {}):",
        state.root.threshold,
        state.root.admins.len()
    );
    for (idx, pk) in state.root.admins.iter().enumerate() {
        let kh = hex::encode(pk.key_hash());
        println!("  [{}] {}  ({})", idx + 1, &kh[..16], kh);
    }
    let rkh = hex::encode(state.root.recovery.key_hash());
    println!("Recovery key: {}  ({})", &rkh[..16], rkh);
    Ok(())
}

fn cmd_admin_add(opts: &GlobalOpts, args: &[String]) -> Result<(), String> {
    let mut threshold: Option<u8> = None;
    let mut out_file: Option<PathBuf> = None;
    let mut target: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--threshold" => {
                i += 1;
                threshold = Some(
                    args.get(i)
                        .ok_or("missing --threshold")?
                        .parse()
                        .map_err(|_| "invalid --threshold")?,
                );
            }
            "--out" => {
                i += 1;
                out_file = Some(PathBuf::from(args.get(i).ok_or("missing --out")?));
            }
            s if !s.starts_with('-') && target.is_none() => {
                target = Some(s.to_string());
            }
            other => return Err(format!("unknown arg: {other} (run 'ento admin --help')")),
        }
        i += 1;
    }
    let target = target.ok_or("admin add requires <KEY_FILE_OR_PUBKEY>")?;
    let new_pk = load_public_key_arg(&target)?;
    let new_kh = new_pk.key_hash();

    let state = load_state(&opts.dir)?;
    if state.root.admins.iter().any(|k| k.key_hash() == new_kh) {
        return Err("key is already an admin in Root".into());
    }

    let was = Record::Root(state.root.clone()).record_hash(RecordId::Root);
    let mut new_root = state.root.clone();
    new_root.admins.push(new_pk);
    new_root.admins.sort_by_key(|k| k.to_bytes());
    if let Some(t) = threshold {
        if t == 0 || (t as usize) > new_root.admins.len() {
            return Err(format!(
                "threshold {t} must be between 1 and {}",
                new_root.admins.len()
            ));
        }
        new_root.threshold = t;
    }

    // If submitting immediately (no --out) and `target` is a local encrypted key file not already
    // passed via --key, unlock it automatically for its required proof-of-possession signature.
    let mut extra_holder: Vec<Box<dyn KeySigner>> = Vec::new();
    let key_paths = resolve_key_paths(&opts.keys);
    let target_path = Path::new(&target);
    if out_file.is_none() && target_path.exists() {
        if let Ok(kf) = EncryptedKeyFile::load(target_path) {
            let already_in_keys = key_paths.iter().any(|kp| {
                EncryptedKeyFile::load(kp)
                    .ok()
                    .and_then(|k| k.key_hash().ok())
                    == Some(new_kh)
            });
            if !already_in_keys && kf.key_hash().ok() == Some(new_kh) {
                let (_, signer) = unlock_key_file(
                    target_path,
                    opts.passphrase_file.as_deref(),
                    opts.fido2_device.as_deref(),
                )?;
                extra_holder.push(signer);
            }
        }
    }
    let extra_refs: Vec<&dyn KeySigner> = extra_holder.iter().map(|s| s.as_ref()).collect();

    let now = now_unix();
    let body = EntryBody {
        network: state.network,
        time: now,
        expires: now + ENTRY_LIFETIME_SECS,
        changes: vec![Change::Put {
            id: RecordId::Root,
            was: Some(was),
            record: Record::Root(new_root.clone()),
        }],
    };
    finalize_admin_entry(
        &opts.dir,
        &state,
        body,
        &extra_refs,
        opts,
        out_file.as_deref(),
        "entry",
        format!(
            "Add admin {} (threshold {} of {})",
            hex::encode(&new_kh[..8]),
            new_root.threshold,
            new_root.admins.len()
        ),
        None,
    )
}

fn match_admin_in_root(admins: &[PublicKey], query: &str) -> Result<Hash, String> {
    let p = Path::new(query);
    if p.exists() {
        let pk = load_public_key_arg(query)?;
        let kh = pk.key_hash();
        if admins.iter().any(|k| k.key_hash() == kh) {
            return Ok(kh);
        }
        return Err(format!(
            "key {} from {} is not in Root.admins",
            hex::encode(&kh[..8]),
            p.display()
        ));
    }
    let q = query.trim().to_ascii_lowercase();
    let matches: Vec<Hash> = admins
        .iter()
        .map(|k| k.key_hash())
        .filter(|kh| hex::encode(kh).starts_with(&q))
        .collect();
    match matches.len() {
        0 => Err(format!("no admin key matching '{query}' found in Root")),
        1 => Ok(matches[0]),
        n => Err(format!(
            "prefix '{query}' is ambiguous ({n} admin keys match); provide more hex digits"
        )),
    }
}

fn cmd_admin_remove(opts: &GlobalOpts, args: &[String]) -> Result<(), String> {
    let mut threshold: Option<u8> = None;
    let mut out_file: Option<PathBuf> = None;
    let mut target: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--threshold" => {
                i += 1;
                threshold = Some(
                    args.get(i)
                        .ok_or("missing --threshold")?
                        .parse()
                        .map_err(|_| "invalid --threshold")?,
                );
            }
            "--out" => {
                i += 1;
                out_file = Some(PathBuf::from(args.get(i).ok_or("missing --out")?));
            }
            s if !s.starts_with('-') && target.is_none() => {
                target = Some(s.to_string());
            }
            other => return Err(format!("unknown arg: {other} (run 'ento admin --help')")),
        }
        i += 1;
    }
    let target = target.ok_or("admin remove requires <KEY_HASH_OR_FILE>")?;
    let state = load_state(&opts.dir)?;
    let remove_kh = match_admin_in_root(&state.root.admins, &target)?;

    let was = Record::Root(state.root.clone()).record_hash(RecordId::Root);
    let mut new_root = state.root.clone();
    new_root.admins.retain(|k| k.key_hash() != remove_kh);
    if new_root.admins.is_empty() {
        return Err("cannot remove the last admin from Root".into());
    }
    if let Some(t) = threshold {
        new_root.threshold = t;
    }
    if new_root.threshold == 0 || (new_root.threshold as usize) > new_root.admins.len() {
        return Err(format!(
            "threshold {} would exceed remaining {} admin(s); pass --threshold N",
            new_root.threshold,
            new_root.admins.len()
        ));
    }

    let now = now_unix();
    let body = EntryBody {
        network: state.network,
        time: now,
        expires: now + ENTRY_LIFETIME_SECS,
        changes: vec![Change::Put {
            id: RecordId::Root,
            was: Some(was),
            record: Record::Root(new_root.clone()),
        }],
    };
    finalize_admin_entry(
        &opts.dir,
        &state,
        body,
        &[],
        opts,
        out_file.as_deref(),
        "entry",
        format!(
            "Remove admin {} (threshold {} of {})",
            hex::encode(&remove_kh[..8]),
            new_root.threshold,
            new_root.admins.len()
        ),
        None,
    )
}

fn cmd_admin_threshold(opts: &GlobalOpts, args: &[String]) -> Result<(), String> {
    let mut out_file: Option<PathBuf> = None;
    let mut pos: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => {
                i += 1;
                out_file = Some(PathBuf::from(args.get(i).ok_or("missing --out")?));
            }
            s => pos.push(s),
        }
        i += 1;
    }
    if pos.len() != 1 {
        return Err("admin threshold requires <N>".into());
    }
    let t: u8 = pos[0].parse().map_err(|_| "invalid threshold number")?;
    let state = load_state(&opts.dir)?;
    if t == 0 || (t as usize) > state.root.admins.len() {
        return Err(format!(
            "threshold {t} must be between 1 and {} (current number of admins)",
            state.root.admins.len()
        ));
    }
    let was = Record::Root(state.root.clone()).record_hash(RecordId::Root);
    let mut new_root = state.root.clone();
    new_root.threshold = t;

    let now = now_unix();
    let body = EntryBody {
        network: state.network,
        time: now,
        expires: now + ENTRY_LIFETIME_SECS,
        changes: vec![Change::Put {
            id: RecordId::Root,
            was: Some(was),
            record: Record::Root(new_root.clone()),
        }],
    };
    finalize_admin_entry(
        &opts.dir,
        &state,
        body,
        &[],
        opts,
        out_file.as_deref(),
        "entry",
        format!("Set admin threshold to {t} of {}", new_root.admins.len()),
        None,
    )
}

fn cmd_sign(opts: &GlobalOpts) -> Result<(), String> {
    if opts.rest.len() != 1 {
        return Err("sign requires <PROPOSAL_FILE> --key KEY_FILE".into());
    }
    let key_paths = resolve_key_paths(&opts.keys);
    if key_paths.is_empty() {
        return Err("sign requires at least one --key FILE".into());
    }
    let prop_path = Path::new(&opts.rest[0]);
    let mut prop = ProposalFile::load(prop_path)?;
    let mut entry = prop.decode_entry()?;

    let local_state = load_state(&opts.dir)
        .ok()
        .filter(|s| s.network == entry.body.network);

    println!(
        "Description (UNVERIFIED — not signed): {}",
        prop.description
    );
    println!("{}", summarize_entry_detailed(&entry, local_state.as_ref()));

    let unlocked = unlock_signers(
        &key_paths,
        opts.passphrase_file.as_deref(),
        opts.fido2_device.as_deref(),
    )?;
    let new_khs: Vec<Hash> = unlocked.iter().map(|s| s.key_hash()).collect();
    verify_proposal_before_sign(&entry, local_state.as_ref(), &new_khs)?;

    let refs: Vec<&dyn KeySigner> = unlocked.iter().map(|s| s.as_ref()).collect();
    let added = add_entry_signatures(&mut entry, &refs)?;
    prop.set_entry(&entry);
    prop.save(prop_path)?;
    println!(
        "Added {added} signature(s); {} now has {} signature(s).",
        prop_path.display(),
        entry.signatures.len()
    );
    Ok(())
}

fn cmd_submit(opts: &GlobalOpts) -> Result<(), String> {
    if opts.rest.len() != 1 {
        return Err("submit requires <PROPOSAL_FILE>".into());
    }
    let prop_path = Path::new(&opts.rest[0]);
    let prop = ProposalFile::load(prop_path)?;
    let entry = prop.decode_entry()?;
    if prop.kind == "recover"
        || entry
            .body
            .changes
            .iter()
            .any(|c| matches!(c, Change::Recover { .. }))
    {
        return Err(format!(
            "Recover proposals are applied locally, not submitted; run 'ento recover --apply {}'",
            prop_path.display()
        ));
    }
    let msg = ctl_call(
        &opts.dir,
        &CtlRequest::SubmitEntry {
            entry_hex: hex::encode(entry.to_bytes()),
        },
    )?;
    if let Some(url) = prop.invite_url {
        print_invite(&url);
    } else {
        println!("{msg}");
    }
    Ok(())
}

fn load_chain_file(path: &Path) -> Result<Vec<(Block, Option<Certificate>)>, String> {
    let raw = std::fs::read(path).map_err(|e| format!("read chain {}: {e}", path.display()))?;
    let mut dec = ento::codec::Decoder::new(&raw);
    let count = dec
        .get_u32()
        .map_err(|e| format!("decode chain count: {e}"))?;
    let mut out = Vec::with_capacity((count as usize).min(4096));
    for _ in 0..count {
        let cb = ento::types::CertifiedBlock::decode(&mut dec)
            .map_err(|e| format!("decode chain block: {e}"))?;
        out.push((cb.block, cb.cert));
    }
    dec.finish()
        .map_err(|e| format!("trailing bytes in chain file: {e}"))?;
    Ok(out)
}

fn print_node_use_hints(dir: &Path) {
    if let Ok(st) = load_state(dir) {
        let mut hints = Vec::new();
        for ne in &st.root.nodes {
            if let Some(dev) = st.devices.get(&ne.device) {
                hints.push(format!(
                    "  ento node use {}/{}",
                    ne.address.format_uri(),
                    hex::encode(dev.wireguard)
                ));
            }
        }
        if !hints.is_empty() {
            println!("If other devices lost touch with the old nodes, point them here with:");
            for h in hints {
                println!("{h}");
            }
        }
    }
}

fn apply_recover_entry(dir: &Path, entry: Entry, tpm_device: Option<&Path>) -> Result<(), String> {
    // Prefer live running daemon if ctl.sock is active; otherwise apply offline directly to dir/chain.bin.
    if dir.join("ctl.sock").symlink_metadata().is_ok() {
        match ctl_call(
            dir,
            &CtlRequest::ApplyRecover {
                entry_hex: hex::encode(entry.to_bytes()),
            },
        ) {
            Ok(msg) => {
                println!("{msg}");
                print_node_use_hints(dir);
                return Ok(());
            }
            Err(e) if e.contains("isn't running") => {
                // Stale socket; fall through to offline application
            }
            Err(e) => return Err(e),
        }
    }

    let store = DiskStore::open(dir).map_err(|e| format!("open store: {e}"))?;
    let (dev_id, dev_sk, _) =
        DiskDeviceKeyBackend::with_tpm_device(store.clone(), tpm_device.map(Path::to_path_buf))
            .load_device_keys()?;
    let mut paxos = PaxosNode::restart(dev_id, dev_sk, store)
        .map_err(|e| format!("load ledger: {e}"))?;
    paxos
        .apply_local_recover(entry, now_unix())
        .map_err(|e| format!("apply Recover: {e}"))?;
    println!(
        "Recovery block committed offline at height {} in {}.\nStart this node with 'ento -d {} up'.",
        paxos.state.height,
        dir.display(),
        dir.display()
    );
    print_node_use_hints(dir);
    Ok(())
}

fn cmd_recover(opts: &GlobalOpts) -> Result<(), String> {
    let dir = &opts.dir;
    let args = &opts.rest;
    let mut nodes: Vec<(String, HostPort)> = Vec::new();
    let mut new_nodes: Vec<(Label, HostPort)> = Vec::new();
    let mut new_admins_args: Vec<String> = Vec::new();
    let mut new_threshold: Option<u8> = None;
    let mut new_recovery_arg: Option<String> = None;
    let mut chain_backup: Option<PathBuf> = None;
    let mut out_file: Option<PathBuf> = None;
    let mut apply_file: Option<PathBuf> = None;
    let mut use_tpm = false;
    let mut tpm_pcrs: Vec<u8> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--apply" => {
                i += 1;
                apply_file = Some(PathBuf::from(args.get(i).ok_or("missing --apply")?));
            }
            "--node" => {
                i += 1;
                let s = args.get(i).ok_or("missing --node")?;
                let (num_s, addr_s) = s
                    .split_once('=')
                    .ok_or("--node expects DEVICE=HOST:PORT")?;
                let hp = HostPort::parse_uri(addr_s)
                    .map_err(|e| format!("invalid address in --node: {e}"))?;
                nodes.push((num_s.to_string(), hp));
            }
            "--new-node" => {
                i += 1;
                let s = args.get(i).ok_or("missing --new-node")?;
                let (name_s, addr_s) = s
                    .split_once('=')
                    .ok_or("--new-node expects NAME=HOST:PORT")?;
                let lbl = Label::new(name_s).map_err(|e| format!("invalid --new-node name: {e}"))?;
                let hp = HostPort::parse_uri(addr_s)
                    .map_err(|e| format!("invalid address in --new-node: {e}"))?;
                new_nodes.push((lbl, hp));
            }
            "--admin" => {
                i += 1;
                new_admins_args.push(args.get(i).ok_or("missing --admin")?.clone());
            }
            "--threshold" => {
                i += 1;
                new_threshold = Some(
                    args.get(i)
                        .ok_or("missing --threshold")?
                        .parse()
                        .map_err(|_| "invalid --threshold")?,
                );
            }
            "--new-recovery" => {
                i += 1;
                new_recovery_arg = Some(args.get(i).ok_or("missing --new-recovery")?.clone());
            }
            "--chain" => {
                i += 1;
                chain_backup = Some(PathBuf::from(args.get(i).ok_or("missing --chain")?));
            }
            "--out" => {
                i += 1;
                out_file = Some(PathBuf::from(args.get(i).ok_or("missing --out")?));
            }
            "--tpm" => {
                use_tpm = true;
            }
            "--tpm-pcrs" => {
                i += 1;
                let s = args.get(i).ok_or("missing --tpm-pcrs")?;
                tpm_pcrs = parse_pcr_list(s)?;
                use_tpm = true;
            }
            other => return Err(format!("unknown arg: {other} (run 'ento recover --help')")),
        }
        i += 1;
    }

    if let Some(prop_path) = apply_file {
        let prop = ProposalFile::load(&prop_path)?;
        let entry = prop.decode_entry()?;
        return apply_recover_entry(dir, entry, opts.tpm_device.as_deref());
    }

    if nodes.is_empty() && new_nodes.is_empty() {
        return Err(
            "recover requires at least one --node DEV=HOST:PORT or --new-node NAME=HOST:PORT (or --apply FILE)"
                .into(),
        );
    }
    if new_nodes.len() > 1 {
        return Err(
            "at most one --new-node is allowed per recover (add extra nodes afterward with 'ento node add')"
                .into(),
        );
    }
    if !new_nodes.is_empty() && chain_backup.is_none() {
        return Err(
            "--new-node requires --chain BACKUP_CHAIN.bin and a fresh --dir (so the new server's keys are saved safely)"
                .into(),
        );
    }
    if chain_backup.is_some() && new_nodes.is_empty() {
        return Err("--chain on a fresh directory requires --new-node NAME=HOST:PORT".into());
    }

    // Load chain from backup file (fresh replacement server) or existing dir
    let (chain, state) = if let Some(cb) = chain_backup.as_deref() {
        if dir.join("identity.json").exists() || dir.join("chain.bin").exists() {
            return Err(format!(
                "refusing to overwrite existing state directory {} when using --chain",
                dir.display()
            ));
        }
        let ch = load_chain_file(cb)?;
        let st = replay_chain(&ch).map_err(|e| format!("invalid backup chain: {e}"))?;
        (ch, st)
    } else {
        let store = DiskStore::open(dir).map_err(|e| format!("open store: {e}"))?;
        let ch = store.load_chain()?;
        if ch.is_empty() {
            return Err(format!(
                "no ledger in {} (pass --chain BACKUP_CHAIN.bin for a fresh replacement server)",
                dir.display()
            ));
        }
        let st = replay_chain(&ch).map_err(|e| format!("invalid ledger: {e}"))?;
        (ch, st)
    };

    let mut changes: Vec<Change> = Vec::new();
    let mut new_root = state.root.clone();
    new_root.nodes.clear();
    for (device, addr) in &nodes {
        let num = find_device(&state, device)?;
        new_root.nodes.push(NodeEntry {
            device: num,
            address: addr.clone(),
        });
    }

    // Optional brand-new replacement node device(s) introduced directly in Recover
    let mut new_dev_keys: Vec<(u32, SigningKey, [u8; 32])> = Vec::new();
    let mut sim_next = state.next_device;
    for (lbl, addr) in &new_nodes {
        let sk = SigningKey::generate();
        let (wg_priv, wg_pub) = generate_x25519();
        let assigned_num = sim_next;
        sim_next = sim_next
            .checked_add(1)
            .ok_or("device number overflow")?;
        changes.push(Change::Put {
            id: RecordId::Device(0),
            was: None,
            record: Record::Device(Device {
                key: sk.public_key().clone(),
                wireguard: wg_pub,
                name: lbl.clone(),
                tags: vec![],
                routes: vec![],
            }),
        });
        new_root.nodes.push(NodeEntry {
            device: assigned_num,
            address: addr.clone(),
        });
        new_dev_keys.push((assigned_num, sk, wg_priv));
    }
    new_root.nodes.sort_by_key(|n| n.device);
    new_root.nodes.dedup_by_key(|n| n.device);

    // Optional replacement admins / threshold / recovery key
    let mut auto_sign_paths: Vec<PathBuf> = Vec::new();
    if !new_admins_args.is_empty() {
        let mut pks = Vec::new();
        for a in &new_admins_args {
            let pk = load_public_key_arg(a)?;
            if out_file.is_none() && Path::new(a).exists() && EncryptedKeyFile::load(Path::new(a)).is_ok() {
                auto_sign_paths.push(PathBuf::from(a));
            }
            pks.push(pk);
        }
        pks.sort_by_key(|k| k.to_bytes());
        new_root.admins = pks;
    }
    if let Some(t) = new_threshold {
        new_root.threshold = t;
    }
    if new_root.threshold == 0 || (new_root.threshold as usize) > new_root.admins.len() {
        return Err(format!(
            "threshold {} must be between 1 and {}",
            new_root.threshold,
            new_root.admins.len()
        ));
    }
    if let Some(ref nr) = new_recovery_arg {
        let pk = load_public_key_arg(nr)?;
        if out_file.is_none() && Path::new(nr).exists() && EncryptedKeyFile::load(Path::new(nr)).is_ok() {
            auto_sign_paths.push(PathBuf::from(nr));
        }
        new_root.recovery = pk;
    }

    changes.push(Change::Recover {
        after: state.head,
        root: new_root.clone(),
    });

    // Recover requires header.time == entry.body.time > state.time (section 2.1).
    let recover_time = now_unix().max(state.time + 1);
    let body = EntryBody {
        network: state.network,
        time: recover_time,
        expires: recover_time + ENTRY_LIFETIME_SECS,
        changes,
    };

    let key_paths = resolve_key_paths(&opts.keys);
    if key_paths.is_empty() && out_file.is_none() {
        return Err("recover requires --key RECOVERY_KEY_FILE".into());
    }
    let mut unlocked = unlock_signers(
        &key_paths,
        opts.passphrase_file.as_deref(),
        opts.fido2_device.as_deref(),
    )?;
    let mut seen_khs: BTreeSet<Hash> = unlocked.iter().map(|s| s.key_hash()).collect();
    // Unlock any newly introduced local key files (admins / new recovery) when applying directly
    for p in auto_sign_paths {
        if let Ok(kf) = EncryptedKeyFile::load(&p) {
            if let Ok(kh) = kf.key_hash() {
                let is_held = state.root.admins.iter().any(|k| k.key_hash() == kh)
                    || state.root.recovery.key_hash() == kh;
                if !is_held && seen_khs.insert(kh) {
                    let (_, signer) = unlock_key_file(
                        &p,
                        opts.passphrase_file.as_deref(),
                        opts.fido2_device.as_deref(),
                    )?;
                    unlocked.push(signer);
                }
            }
        }
    }

    let mut signer_refs: Vec<&dyn KeySigner> = unlocked.iter().map(|s| s.as_ref()).collect();
    for (_, sk, _) in &new_dev_keys {
        signer_refs.push(sk);
    }

    let intro = introduced_key_hashes(&state, &body.changes);
    let entry = sign_entry_signers(body, &signer_refs)?;
    let signed_khs: BTreeSet<Hash> = entry.signatures.iter().map(|s| s.key_hash).collect();

    if let Some(out_path) = out_file {
        // Persist newly generated replacement node keys + backup chain BEFORE writing the proposal,
        // so `recover --apply FILE` can apply it cleanly later without losing the new node's keys!
        if chain_backup.is_some() {
            let (my_num, my_sk, my_wg_priv) = new_dev_keys
                .first()
                .ok_or("--chain on a fresh directory requires --new-node NAME=HOST:PORT")?;
            let mut store = DiskStore::open(dir).map_err(|e| format!("open store: {e}"))?;
            let ident = if use_tpm {
                let sealed =
                    seal_device_keys(opts.tpm_device.as_deref(), &tpm_pcrs, my_sk, my_wg_priv)?;
                NodeIdentity::sealed(*my_num, sealed)
            } else {
                NodeIdentity::plain(*my_num, my_sk, my_wg_priv)
            };
            store.save_identity(&ident).map_err(|e| e.to_string())?;
            store.save_chain(&chain)?;
        }
        let prop = ProposalFile::new(
            "recover",
            format!(
                "Recover network onto {} node(s), {} admin(s) (threshold {})",
                new_root.nodes.len(),
                new_root.admins.len(),
                new_root.threshold
            ),
            &entry,
            None,
        );
        prop.save(&out_path)?;
        println!("Saved recovery proposal to {}", out_path.display());
        println!("Expires: {}", format_utc(entry.body.expires));
        println!(
            "Collect remaining signatures with 'ento sign {} --key KEY', then apply on a new node with 'ento -d {} recover --apply {}'.",
            out_path.display(),
            dir.display(),
            out_path.display()
        );
        return Ok(());
    }

    // Verify recovery key + all introduced keys signed before mutating disk
    let mut expected = intro;
    expected.insert(state.root.recovery.key_hash());
    if signed_khs != expected {
        let missing: Vec<String> = expected
            .difference(&signed_khs)
            .map(|h| hex::encode(&h[..8]))
            .collect();
        let extra: Vec<String> = signed_khs
            .difference(&expected)
            .map(|h| hex::encode(&h[..8]))
            .collect();
        return Err(format!(
            "Recover must be signed by the current recovery key and introduced keys only (missing: [{}], unexpected: [{}]); pass the right --key files or use --out FILE",
            missing.join(", "),
            extra.join(", ")
        ));
    }

    // If initializing a fresh replacement node dir from --chain + --new-node, create identity.json + chain.bin
    if chain_backup.is_some() {
        let (my_num, my_sk, my_wg_priv) = new_dev_keys
            .first()
            .ok_or("--chain on a fresh directory requires --new-node NAME=HOST:PORT")?;
        let mut store = DiskStore::open(dir).map_err(|e| format!("open store: {e}"))?;
        let ident = if use_tpm {
            let sealed =
                seal_device_keys(opts.tpm_device.as_deref(), &tpm_pcrs, my_sk, my_wg_priv)?;
            NodeIdentity::sealed(*my_num, sealed)
        } else {
            NodeIdentity::plain(*my_num, my_sk, my_wg_priv)
        };
        store.save_identity(&ident).map_err(|e| e.to_string())?;
        store.save_chain(&chain)?;
    }

    apply_recover_entry(dir, entry, opts.tpm_device.as_deref())
}

fn cmd_keys(opts: &GlobalOpts) -> Result<(), String> {
    match opts.rest.first().map(|s| s.as_str()) {
        Some("seal") => cmd_keys_seal(opts, &opts.rest[1..]),
        Some("unseal") => cmd_keys_unseal(opts, &opts.rest[1..]),
        _ => Err("keys requires 'seal' or 'unseal' (run 'ento keys --help')".into()),
    }
}

fn cmd_keys_seal(opts: &GlobalOpts, args: &[String]) -> Result<(), String> {
    let mut tpm_pcrs: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--tpm-pcrs" => {
                i += 1;
                let s = args.get(i).ok_or("missing --tpm-pcrs")?;
                tpm_pcrs = parse_pcr_list(s)?;
            }
            other => return Err(format!("unknown flag: {other} (run 'ento keys --help')")),
        }
        i += 1;
    }

    let store = DiskStore::open(&opts.dir).map_err(|e| format!("open store: {e}"))?;
    let mut ident = store
        .load_identity()
        .map_err(|e| format!("load identity: {e}"))?;
    if ident.tpm_sealed.is_some() {
        return Err(format!(
            "{}/identity.json is already sealed in TPM (run 'ento keys unseal' first to re-seal)",
            opts.dir.display()
        ));
    }
    let dev_sk = ident
        .device_key
        .as_ref()
        .ok_or("identity.json missing device_key")?
        .to_signing_key()
        .map_err(|e| format!("decode device key: {e}"))?;
    let mut wg_priv = ident.wg_priv().map_err(|e| format!("decode wg key: {e}"))?;

    let sealed = seal_device_keys(opts.tpm_device.as_deref(), &tpm_pcrs, &dev_sk, &wg_priv)?;
    wg_priv.zeroize();

    ident.device_key = None;
    ident.wg_priv_hex = None;
    ident.tpm_sealed = Some(sealed);
    store.save_identity(&ident).map_err(|e| e.to_string())?;
    let pcr_note = if tpm_pcrs.is_empty() {
        "no PCR binding (survives firmware/kernel updates)".to_string()
    } else {
        let ps: Vec<String> = tpm_pcrs.iter().map(|p| p.to_string()).collect();
        format!("bound to SHA-256 PCRs {}", ps.join(","))
    };
    println!(
        "Sealed device and WireGuard keys in {}/identity.json to TPM ({pcr_note}).\n\
         Note: old plaintext keys may still remain in backups, snapshots, or unused disk blocks.\n\
         For full protection from day one, join again with 'ento join --tpm'.",
        opts.dir.display()
    );
    Ok(())
}

fn cmd_fido2(opts: &GlobalOpts) -> Result<(), String> {
    match opts.rest.first().map(|s| s.as_str()) {
        Some("check") | None => cmd_fido2_check(opts),
        Some(other) => Err(format!("unknown fido2 subcommand '{other}' (use 'ento fido2 check')")),
    }
}

fn cmd_fido2_check(opts: &GlobalOpts) -> Result<(), String> {
    let devs = if let Some(ref p) = opts.fido2_device {
        let s = p.to_string_lossy().into_owned();
        vec![Fido2DeviceEntry {
            path: s.clone(),
            name: s,
        }]
    } else {
        discover_fido2_devices()
    };

    ento::sys::hardware_keys()?;
    if devs.is_empty() {
        return Err(
            "no FIDO2 security keys found under /dev/hidraw* (plug in your Nitrokey/YubiKey and verify hidraw permissions)"
                .into(),
        );
    }

    println!("Read-only FIDO2 check (changes nothing on any security key):");
    let mut any_ok = false;
    for dev in &devs {
        println!("\nDevice: {} ({})", dev.path, dev.name);
        match get_device_info(dev) {
            Ok(info) => {
                any_ok = true;
                let (maj, min, bld) = info.fw_version;
                println!("  CTAPHID ver:   {maj}.{min}.{bld}");
                println!("  AAGUID:        {}", hex::encode(info.aaguid));
                println!("  Versions:      {}", info.versions.join(", "));
                println!("  Extensions:    {}", info.extensions.join(", "));
                let opts_str: Vec<String> = info
                    .options
                    .iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect();
                println!("  Options:       {}", opts_str.join(", "));
                let protos: Vec<String> = info.pin_protocols.iter().map(|p| p.to_string()).collect();
                println!("  PIN protocols: {}", protos.join(", "));
                if let Some(m) = info.max_msg_size {
                    println!("  Max msg size:  {m} bytes");
                }
                if info.has_hmac_secret() {
                    println!("  hmac-secret:   YES (ready for ento FIDO2 admin/recovery keys; non-resident, uses 0 passkey slots)");
                } else {
                    println!("  hmac-secret:   NO (not usable for ento FIDO2 unlock)");
                }
            }
            Err(e) => {
                println!("  Error: {e}");
            }
        }
    }
    if !any_ok {
        return Err("could not query any FIDO2 security key".into());
    }
    Ok(())
}

fn cmd_keys_unseal(opts: &GlobalOpts, args: &[String]) -> Result<(), String> {
    if let Some(other) = args.first() {
        return Err(format!("unknown arg: {other} (run 'ento keys --help')"));
    }
    let store = DiskStore::open(&opts.dir).map_err(|e| format!("open store: {e}"))?;
    let mut ident = store
        .load_identity()
        .map_err(|e| format!("load identity: {e}"))?;
    let sealed = ident.tpm_sealed.as_ref().ok_or_else(|| {
        format!(
            "{}/identity.json is not sealed in TPM",
            opts.dir.display()
        )
    })?;
    let (dev_sk, mut wg_priv) = unseal_device_keys(opts.tpm_device.as_deref(), sealed)?;
    ident.device_key = Some(ento::store::KeyPairSeed::from_signing_key(&dev_sk));
    ident.wg_priv_hex = Some(hex::encode(wg_priv));
    wg_priv.zeroize();
    ident.tpm_sealed = None;
    store.save_identity(&ident).map_err(|e| e.to_string())?;
    println!(
        "Unsealed device and WireGuard keys back to plaintext in {}/identity.json.",
        opts.dir.display()
    );
    Ok(())
}

fn cmd_relay(args: &[String]) -> Result<(), String> {
    let mut listen = "0.0.0.0:443".to_string();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--listen" | "-listen" => {
                i += 1;
                listen = args.get(i).ok_or("missing --listen")?.clone();
            }
            other => return Err(format!("unknown flag: {other} (run 'ento relay --help')")),
        }
        i += 1;
    }
    run_blind_relay(&listen)
}

fn cmd_release(args: &[String]) -> Result<(), String> {
    use ento::release::{self, File, Manifest, PAIR_NAMES};
    let action = args.first().map(String::as_str).unwrap_or_default();
    if action != "verify" && action != "make" {
        return Err("release requires 'verify' or 'make' (run 'ento release --help')".into());
    }
    let (mut version, mut out, mut paths) = (None, None, Vec::new());
    let mut rest = args[1..].iter();
    while let Some(a) = rest.next() {
        match a.as_str() {
            "--version" => version = Some(rest.next().ok_or("missing --version")?),
            "--out" if action == "make" => out = Some(rest.next().ok_or("missing --out")?),
            f if f.starts_with('-') => return Err(format!("unknown flag: {f} (run 'ento release --help')")),
            f => paths.push(f),
        }
    }
    let read = |p: &str| std::fs::read(p).map_err(|e| format!("{p}: {e}"));
    let entry = |p: &str| -> Result<File, String> {
        let name = std::path::Path::new(p).file_name().and_then(|n| n.to_str()).ok_or(format!("{p}: no file name"))?;
        Ok(File::new(name, &read(p)?))
    };

    if action == "verify" {
        let (file, files) = paths.split_first().ok_or("release verify requires a RELEASE_FILE")?;
        let (m, by) = release::verify(&read(file)?, &release::pinned()).map_err(|e| format!("{file} refused: {e}"))?;
        if version.is_some_and(|v| *v != m.version) {
            return Err(format!("{file} refused: it is release {}, not {}", m.version, version.unwrap()));
        }
        for p in files {
            let f = entry(p)?;
            if !m.files.contains(&f) {
                return Err(format!("{p} refused: it is not this file of release {}", m.version));
            }
        }
        println!("Release {} is signed by the {} release key.", m.version, PAIR_NAMES[by]);
        for p in files {
            println!("{p}: OK");
        }
        return Ok(());
    }

    let version = version.ok_or("release make requires --version")?;
    let out = out.ok_or("release make requires --out")?;
    if release::parse_version(version).is_none() {
        return Err(format!("invalid version {version:?} (expected three numbers, like 1.2.3)"));
    }
    if paths.is_empty() {
        return Err("release make requires at least one FILE".into());
    }
    let mut files = paths.iter().map(|p| entry(p)).collect::<Result<Vec<_>, _>>()?;
    files.sort_by(|a, b| a.name.cmp(&b.name));
    let made = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs() as i64;
    let sockets = env::var("ENTO_RELEASE_AGENTS").or_else(|_| env::var("SSH_AUTH_SOCK")).unwrap_or_default();
    let sockets: Vec<String> = sockets.split(':').filter(|s| !s.is_empty()).map(String::from).collect();
    let manifest = Manifest { version: version.clone(), made, files, pins: release::pinned() };
    let signed = release::make(&manifest, &sockets, &|m| eprintln!("{m}"))?;
    std::fs::write(out, signed).map_err(|e| format!("{out}: {e}"))?;
    println!("{out}: release {version}, {} files.", manifest.files.len());
    Ok(())
}
