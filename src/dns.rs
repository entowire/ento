use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::process::Command;

use crate::crypto::ula_ipv6;
use crate::ledger::State;
use crate::types::Label;

const HEADER_LEN: usize = 12;
const TTL: u32 = 30;
const CLASS_IN: u16 = 1;
const CLASS_ANY: u16 = 255;
const TYPE_A: u16 = 1;
const TYPE_PTR: u16 = 12;
const TYPE_AAAA: u16 = 28;
const TYPE_ANY: u16 = 255;
const TYPE_OPT: u16 = 41;

const DNS_UDP_SIZE: usize = 512;
const EDNS_UDP_SIZE: usize = 1232;
const OPT_RR: [u8; 11] = [0x00, 0x00, 0x29, 0x04, 0xd0, 0, 0, 0, 0, 0, 0];

/// Return the DNS domain assigned to a network label.
pub fn domain_for_net(net_label: &str) -> Result<String, String> {
    let label = Label::new(net_label).map_err(|e| e.to_string())?;
    Ok(format!("{}.internal", label.as_str()))
}

/// Whether a DNS sender is local to this machine.
pub fn is_local_dns_client(src: IpAddr, local_v4: Ipv4Addr) -> bool {
    src.is_loopback() || src == IpAddr::V4(local_v4)
}

/// The names and addresses derived from one ledger state.
#[derive(Debug, Clone)]
pub struct NameTable {
    domain: String,
    forward: BTreeMap<String, (Vec<Ipv4Addr>, Vec<Ipv6Addr>)>,
    reverse: BTreeMap<String, String>,
    // Keep device-number order independently of the forward map's name order.
    hosts: Vec<(Ipv4Addr, Option<Ipv6Addr>, String)>,
}

impl NameTable {
    /// Build forward and reverse names in device-number order.
    pub fn from_state(state: &State, domain: &str) -> Self {
        let domain = domain.to_ascii_lowercase();
        let mut table = Self {
            domain: domain.clone(),
            forward: BTreeMap::new(),
            reverse: BTreeMap::new(),
            hosts: Vec::new(),
        };

        for (&number, device) in &state.devices {
            let ipv4 = state.root.ipv4.ip_for_device(number);
            let ipv6 = ula_ipv6(&state.network, number);
            let name = format!(
                "{}.{}",
                device.name.as_str().to_ascii_lowercase(),
                domain
            );
            let addresses = table.forward.entry(name.clone()).or_default();
            addresses.0.push(ipv4);
            addresses.1.push(ipv6);
            table.hosts.push((ipv4, Some(ipv6), name.clone()));
            table.reverse.insert(ipv4_arpa(ipv4), name.clone());
            table.reverse.insert(ipv6_arpa(ipv6), name);
        }
        table
    }

    /// For a machine where ento has no IPv6: its programs would try those addresses in vain.
    pub fn without_ipv6(mut self) -> Self {
        for (_, ipv6) in self.forward.values_mut() {
            ipv6.clear();
        }
        for (_, ipv6, _) in &mut self.hosts {
            *ipv6 = None;
        }
        self
    }

    /// Format hosts-file body lines in ledger device-number order.
    pub fn hosts_entries(&self) -> String {
        let mut body = String::new();
        for (ipv4, ipv6, name) in &self.hosts {
            body.push_str(&format!("{ipv4} {name}\n"));
            if let Some(ipv6) = ipv6 {
                body.push_str(&format!("{ipv6} {name}\n"));
            }
        }
        body
    }
}

fn line_content(line: &str) -> &str {
    let line = line.strip_suffix('\n').unwrap_or(line);
    line.strip_suffix('\r').unwrap_or(line)
}

/// Find a line and its inclusive byte range, preserving the original text.
fn find_line(
    existing: &str,
    from: usize,
    mut predicate: impl FnMut(&str) -> bool,
) -> Option<(usize, usize)> {
    let mut offset = from;
    for line in existing.get(from..)?.split_inclusive('\n') {
        let end = offset + line.len();
        if predicate(line_content(line)) {
            return Some((offset, end));
        }
        offset = end;
    }
    None
}

fn make_hosts_block(domain: &str, body: &str) -> String {
    let mut block = format!("# ento:start {domain}\n");
    block.push_str(body);
    if !body.is_empty() && !body.ends_with('\n') {
        block.push('\n');
    }
    block.push_str(&format!("# ento:end {domain}\n"));
    block
}

fn append_hosts_block(existing: &str, block: &str) -> String {
    let mut out = String::with_capacity(existing.len() + block.len() + 1);
    out.push_str(existing);
    if !existing.is_empty() && !existing.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(block);
    out
}

/// Add, replace, or remove one network's fenced hosts block.
pub fn apply_hosts_block(existing: &str, domain: &str, body: Option<&str>) -> String {
    let start_marker = format!("# ento:start {domain}");
    let end_marker = format!("# ento:end {domain}");
    let Some((start, after_start)) =
        find_line(existing, 0, |line| line == start_marker)
    else {
        return match body {
            Some(body) => append_hosts_block(existing, &make_hosts_block(domain, body)),
            None => existing.to_string(),
        };
    };

    let Some((end_start, end)) =
        find_line(existing, after_start, |line| line == end_marker)
    else {
        // Do not guess where an unclosed block ends.
        return existing.to_string();
    };

    // A nested start marker makes the block boundaries ambiguous. Keep the
    // original file rather than deleting another network's block.
    if let Some((nested_start, _)) =
        find_line(existing, after_start, |line| line.starts_with("# ento:start "))
    {
        if nested_start < end_start {
            return existing.to_string();
        }
    }

    let replacement = body.map(|body| make_hosts_block(domain, body));
    let mut out = String::new();
    out.push_str(&existing[..start]);
    if let Some(block) = replacement {
        out.push_str(&block);
    }
    out.push_str(&existing[end..]);
    out
}

struct HostsFileLock {
    file: fs::File,
}

impl HostsFileLock {
    fn acquire(path: &Path) -> Result<Self, String> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .open(path)
            .map_err(|e| format!("cannot open lock {}: {e}", path.display()))?;
        // SAFETY: `file` owns a valid descriptor for the duration of this call.
        let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if result != 0 {
            return Err(format!(
                "cannot lock {}: {}",
                path.display(),
                std::io::Error::last_os_error()
            ));
        }
        Ok(Self { file })
    }
}

impl Drop for HostsFileLock {
    fn drop(&mut self) {
        // SAFETY: the descriptor is still open while `Drop` runs.
        let _ = unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN) };
    }
}

/// Update a hosts file while holding an exclusive lock on a separate file.
pub fn update_hosts_file(
    hosts_path: &Path,
    lock_path: &Path,
    domain: &str,
    table: Option<&NameTable>,
) -> Result<(), String> {
    let _lock = HostsFileLock::acquire(lock_path)?;
    let existing = match fs::read_to_string(hosts_path) {
        Ok(content) => content,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("cannot read {}: {e}", hosts_path.display())),
    };
    let body = table.map(|table| table.hosts_entries());
    let updated = apply_hosts_block(&existing, domain, body.as_deref());
    if table.is_some() {
        let complete_block = make_hosts_block(domain, body.as_deref().unwrap_or_default());
        if !updated.contains(&complete_block) {
            return Err(format!(
                "the ento block for {domain} in {} is damaged; remove it by hand",
                hosts_path.display()
            ));
        }
    }
    if updated == existing {
        return Ok(());
    }

    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(hosts_path)
        .map_err(|e| format!("cannot open {} for writing: {e}", hosts_path.display()))?;
    file.write_all(updated.as_bytes())
        .map_err(|e| format!("cannot write {}: {e}", hosts_path.display()))?;
    file.sync_all()
        .map_err(|e| format!("cannot sync {}: {e}", hosts_path.display()))?;
    Ok(())
}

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
pub fn configure_resolved(iface: &str, local_v4: Ipv4Addr, domain: &str) -> Result<(), String> {
    let address = local_v4.to_string();
    run_resolvectl(&["dns", iface, &address])?;
    let route_domain = format!("~{domain}");
    if let Err(e) = run_resolvectl(&["domain", iface, &route_domain]) {
        revert_resolved(iface);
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
pub fn revert_resolved(iface: &str) {
    let _ = Command::new("resolvectl")
        .args(["revert", iface])
        .output();
}

fn ipv4_arpa(ip: Ipv4Addr) -> String {
    let [a, b, c, d] = ip.octets();
    format!("{d}.{c}.{b}.{a}.in-addr.arpa")
}

fn ipv6_arpa(ip: Ipv6Addr) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut labels = Vec::with_capacity(32);
    for &byte in ip.octets().iter().rev() {
        labels.push((HEX[(byte & 0x0f) as usize] as char).to_string());
        labels.push((HEX[(byte >> 4) as usize] as char).to_string());
    }
    format!("{}.ip6.arpa", labels.join("."))
}

struct Question<'a> {
    name: String,
    qtype: u16,
    qclass: u16,
    wire: &'a [u8],
    end: usize,
}

/// Decode a DNS name and return its lowercase form and the first byte after
/// the name in the original packet. Question parsing disables compression.
fn decode_qname(
    packet: &[u8],
    start: usize,
    allow_compression: bool,
) -> Option<(String, usize)> {
    let mut pos = start;
    let mut end = None;
    let mut labels = Vec::new();
    let mut visited = BTreeSet::new();
    // The initial byte accounts for the root label at the end of the name.
    let mut wire_len = 1usize;

    loop {
        if pos >= packet.len() || !visited.insert(pos) {
            return None;
        }
        let length = packet[pos];
        match length & 0xc0 {
            0xc0 => {
                if !allow_compression {
                    return None;
                }
                let second = *packet.get(pos.checked_add(1)?)?;
                let pointer =
                    (((length & 0x3f) as usize) << 8) | second as usize;
                if pointer >= packet.len() {
                    return None;
                }
                if end.is_none() {
                    end = Some(pos.checked_add(2)?);
                }
                pos = pointer;
            }
            0x00 => {
                if length == 0 {
                    if end.is_none() {
                        end = Some(pos.checked_add(1)?);
                    }
                    break;
                }
                let label_len = length as usize;
                let label_start = pos.checked_add(1)?;
                let label_end = label_start.checked_add(label_len)?;
                let label = std::str::from_utf8(packet.get(label_start..label_end)?).ok()?;
                // A dot in a label would make the presentation form ambiguous.
                if label.as_bytes().contains(&b'.') {
                    return None;
                }
                wire_len = wire_len.checked_add(label_len.checked_add(1)?)?;
                if wire_len > 255 {
                    return None;
                }
                labels.push(label.to_ascii_lowercase());
                pos = label_end;
            }
            _ => return None,
        }
    }

    Some((labels.join("."), end?))
}

fn parse_question(request: &[u8]) -> Option<Question<'_>> {
    let (name, name_end) = decode_qname(request, HEADER_LEN, false)?;
    let qtype_end = name_end.checked_add(2)?;
    let question_end = qtype_end.checked_add(2)?;
    if question_end > request.len() {
        return None;
    }
    let qtype = u16::from_be_bytes(request[name_end..qtype_end].try_into().ok()?);
    let qclass = u16::from_be_bytes(request[qtype_end..question_end].try_into().ok()?);
    Some(Question {
        name,
        qtype,
        qclass,
        wire: &request[HEADER_LEN..question_end],
        end: question_end,
    })
}

/// Return true when a bounded additional-section walk finds an OPT RR.
/// Queries with answer or authority records are not walked here.
fn has_edns0_opt(request: &[u8], question_end: usize) -> bool {
    if request.len() < HEADER_LEN || question_end > request.len() {
        return false;
    }
    let ancount = u16::from_be_bytes([request[6], request[7]]);
    let nscount = u16::from_be_bytes([request[8], request[9]]);
    let arcount = u16::from_be_bytes([request[10], request[11]]);
    if ancount != 0 || nscount != 0 || arcount == 0 {
        return false;
    }

    let mut pos = question_end;
    for _ in 0..arcount {
        let (name, name_end) = match decode_qname(request, pos, true) {
            Some(decoded) => decoded,
            None => return false,
        };
        let fixed_end = match name_end.checked_add(10) {
            Some(end) => end,
            None => return false,
        };
        if fixed_end > request.len() {
            return false;
        }
        let qtype = match read_u16(request, name_end) {
            Some(value) => value,
            None => return false,
        };
        let rdlength_offset = match name_end.checked_add(8) {
            Some(offset) => offset,
            None => return false,
        };
        let rdlength = match read_u16(request, rdlength_offset) {
            Some(value) => value as usize,
            None => return false,
        };
        let rdata_end = match fixed_end.checked_add(rdlength) {
            Some(end) => end,
            None => return false,
        };
        if rdata_end > request.len() {
            return false;
        }
        if name.is_empty() && qtype == TYPE_OPT {
            return true;
        }
        pos = rdata_end;
    }
    false
}

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    let raw: [u8; 2] = bytes.get(offset..end)?.try_into().ok()?;
    Some(u16::from_be_bytes(raw))
}

fn put_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn response_flags(request: &[u8], rcode: u16, truncated: bool) -> u16 {
    let request_flags = u16::from_be_bytes([request[2], request[3]]);
    // Preserve the opcode and RD, but never copy RA or any other request flag.
    0x8000 | 0x0400 | (request_flags & 0x7800) | (request_flags & 0x0100)
        | (rcode & 0x000f)
        | if truncated { 0x0200 } else { 0 }
}

fn minimal_error(request: &[u8], rcode: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN);
    out.extend_from_slice(&request[..2]);
    put_u16(&mut out, response_flags(request, rcode, false));
    // A minimal error has no question or resource records.
    put_u16(&mut out, 0);
    put_u16(&mut out, 0);
    put_u16(&mut out, 0);
    put_u16(&mut out, 0);
    out
}

enum Answer {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Ptr(String),
}

impl Answer {
    fn qtype(&self) -> u16 {
        match self {
            Self::A(_) => TYPE_A,
            Self::Aaaa(_) => TYPE_AAAA,
            Self::Ptr(_) => TYPE_PTR,
        }
    }

    fn rdata(&self) -> Option<Vec<u8>> {
        match self {
            Self::A(ip) => Some(ip.octets().to_vec()),
            Self::Aaaa(ip) => Some(ip.octets().to_vec()),
            Self::Ptr(name) => {
                let mut rdata = Vec::new();
                encode_name(name, &mut rdata)?;
                Some(rdata)
            }
        }
    }
}

fn encode_name(name: &str, out: &mut Vec<u8>) -> Option<()> {
    if name.is_empty() {
        out.push(0);
        return Some(());
    }
    let mut wire_len = 1usize;
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 || !label.is_ascii() {
            return None;
        }
        wire_len = wire_len.checked_add(label.len().checked_add(1)?)?;
        if wire_len > 255 {
            return None;
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    Some(())
}

fn build_reply(
    request: &[u8],
    question: &Question<'_>,
    rcode: u16,
    answers: &[Answer],
    edns: bool,
) -> Option<Vec<u8>> {
    let cap = if edns { EDNS_UDP_SIZE } else { DNS_UDP_SIZE };
    let opt_len = if edns { OPT_RR.len() } else { 0 };
    let base_len = HEADER_LEN
        .checked_add(question.wire.len())?
        .checked_add(opt_len)?;
    if base_len > cap {
        return None;
    }

    let mut body = Vec::with_capacity(question.wire.len());
    body.extend_from_slice(question.wire);
    let mut included = 0usize;
    let mut truncated = false;

    for answer in answers {
        let rdata = answer.rdata()?;
        let rdlength = u16::try_from(rdata.len()).ok()?;
        // Owner pointer, type, class, TTL, and RDLENGTH occupy 12 bytes.
        let answer_len = 12usize.checked_add(rdata.len())?;
        let used = HEADER_LEN
            .checked_add(body.len())?
            .checked_add(opt_len)?;
        let next = used.checked_add(answer_len)?;
        if next > cap {
            truncated = true;
            break;
        }

        // The question starts at byte 12, so this is a valid compression pointer.
        body.extend_from_slice(&[0xc0, 0x0c]);
        put_u16(&mut body, answer.qtype());
        put_u16(&mut body, CLASS_IN);
        put_u32(&mut body, TTL);
        put_u16(&mut body, rdlength);
        body.extend_from_slice(&rdata);
        included += 1;
    }

    let answer_count = u16::try_from(included).ok()?;
    let arcount = if edns { 1 } else { 0 };
    let mut out = Vec::with_capacity(HEADER_LEN + body.len() + opt_len);
    out.extend_from_slice(&request[..2]);
    put_u16(&mut out, response_flags(request, rcode, truncated));
    put_u16(&mut out, 1);
    put_u16(&mut out, answer_count);
    put_u16(&mut out, 0);
    put_u16(&mut out, arcount);
    out.extend_from_slice(&body);
    if edns {
        out.extend_from_slice(&OPT_RR);
    }
    Some(out)
}

fn in_domain(name: &str, domain: &str) -> bool {
    if domain.is_empty() {
        return false;
    }
    if name == domain {
        return true;
    }
    name.strip_suffix(domain).is_some_and(|prefix| prefix.ends_with('.'))
}

/// Answer one standard DNS query from the in-memory name table.
///
/// Malformed questions and response packets are ignored. Unsupported opcodes
/// and question counts receive minimal error responses.
pub fn handle_dns_query(table: &NameTable, request: &[u8]) -> Option<Vec<u8>> {
    if request.len() < HEADER_LEN || request[2] & 0x80 != 0 {
        return None;
    }

    let request_flags = u16::from_be_bytes([request[2], request[3]]);
    let opcode = (request_flags >> 11) & 0x0f;
    let qdcount = u16::from_be_bytes([request[4], request[5]]);
    if opcode != 0 {
        return Some(minimal_error(request, 4)); // NOTIMP
    }
    if qdcount != 1 {
        return Some(minimal_error(request, 1)); // FORMERR
    }

    let question = parse_question(request)?;
    let edns = has_edns0_opt(request, question.end);
    if question.qclass != CLASS_IN && question.qclass != CLASS_ANY {
        return build_reply(request, &question, 5, &[], edns); // REFUSED
    }

    let mut rcode = 0;
    let mut answers = Vec::new();
    if question.name == table.domain {
        // The apex exists, but we do not publish SOA/NS/DS or address records.
    } else if let Some((ipv4, ipv6)) = table.forward.get(&question.name) {
        match question.qtype {
            TYPE_A => answers.extend(ipv4.iter().copied().map(Answer::A)),
            TYPE_AAAA => answers.extend(ipv6.iter().copied().map(Answer::Aaaa)),
            TYPE_ANY => {
                answers.extend(ipv4.iter().copied().map(Answer::A));
                answers.extend(ipv6.iter().copied().map(Answer::Aaaa));
            }
            _ => {} // NODATA for an existing name.
        }
    } else if let Some(target) = table.reverse.get(&question.name) {
        if question.qtype == TYPE_PTR || question.qtype == TYPE_ANY {
            answers.push(Answer::Ptr(target.clone()));
        }
    } else if in_domain(&question.name, &table.domain) {
        rcode = 3; // NXDOMAIN for a missing subdomain.
    } else {
        rcode = 5; // REFUSED for names outside our zones.
    }

    build_reply(request, &question, rcode, &answers, edns)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::PublicKey;
    use crate::types::{Device, Policy, Prefix4, Root};
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempHosts {
        hosts: std::path::PathBuf,
        lock: std::path::PathBuf,
    }

    impl TempHosts {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let base = std::env::temp_dir().join(format!(
                "ento-dns-hosts-{}-{id}",
                std::process::id()
            ));
            let result = Self {
                hosts: base.with_extension("hosts"),
                lock: base.with_extension("lock"),
            };
            let _ = std::fs::remove_file(&result.hosts);
            let _ = std::fs::remove_file(&result.lock);
            result
        }
    }

    impl Drop for TempHosts {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.hosts);
            let _ = std::fs::remove_file(&self.lock);
        }
    }

    fn test_key() -> PublicKey {
        PublicKey {
            mldsa: [0; 1952],
            ed25519: [0; 32],
        }
    }

    fn test_state() -> State {
        let key = test_key();
        let device = |name: &str, fill: u8| Device {
            key: key.clone(),
            wireguard: [fill; 32],
            name: Label::new(name).unwrap(),
            tags: vec![],
            routes: vec![],
        };
        let root = Root {
            protocol: 1,
            admins: vec![],
            threshold: 1,
            nodes: vec![],
            recovery: key.clone(),
            ipv4: Prefix4::new([100, 111, 0, 0], 24).unwrap(),
            max_stale: 3600,
            relays: vec![],
        };
        State {
            network: [0x42; 48],
            root,
            root_block: [0x24; 48],
            grants: BTreeMap::new(),
            devices: BTreeMap::from([
                (1, device("laptop", 1)),
                (2, device("server", 2)),
            ]),
            policy: Policy { rules: vec![] },
            next_device: 3,
            recent: BTreeMap::new(),
            height: 0,
            head: [0x24; 48],
            time: 0,
        }
    }

    fn query(name: &str, qtype: u16, qclass: u16) -> Vec<u8> {
        let mut request = Vec::new();
        request.extend_from_slice(&0x1234u16.to_be_bytes());
        request.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
        request.extend_from_slice(&1u16.to_be_bytes());
        request.extend_from_slice(&0u16.to_be_bytes());
        request.extend_from_slice(&0u16.to_be_bytes());
        request.extend_from_slice(&0u16.to_be_bytes());
        encode_name(name, &mut request).unwrap();
        request.extend_from_slice(&qtype.to_be_bytes());
        request.extend_from_slice(&qclass.to_be_bytes());
        request
    }

    fn with_opt(mut request: Vec<u8>) -> Vec<u8> {
        request[10..12].copy_from_slice(&1u16.to_be_bytes());
        request.extend_from_slice(&OPT_RR);
        request
    }

    fn arcount(response: &[u8]) -> usize {
        u16::from_be_bytes([response[10], response[11]]) as usize
    }

    fn rcode(response: &[u8]) -> u16 {
        u16::from_be_bytes([response[2], response[3]]) & 0x0f
    }

    fn flags(response: &[u8]) -> u16 {
        u16::from_be_bytes([response[2], response[3]])
    }

    fn answer_count(response: &[u8]) -> usize {
        u16::from_be_bytes([response[6], response[7]]) as usize
    }

    // (type, TTL, RDATA), with the owner name omitted because it is a pointer.
    fn parse_answers(response: &[u8]) -> Vec<(u16, u32, Vec<u8>)> {
        let count = answer_count(response);
        let (_, name_end) = decode_qname(response, HEADER_LEN, true).unwrap();
        let mut pos = name_end + 4;
        let mut result = Vec::new();
        for _ in 0..count {
            let (_, next) = decode_qname(response, pos, true).unwrap();
            pos = next;
            let qtype = u16::from_be_bytes(response[pos..pos + 2].try_into().unwrap());
            let ttl = u32::from_be_bytes(response[pos + 4..pos + 8].try_into().unwrap());
            let rdlength =
                u16::from_be_bytes(response[pos + 8..pos + 10].try_into().unwrap()) as usize;
            let rdata_start = pos + 10;
            let rdata = response[rdata_start..rdata_start + rdlength].to_vec();
            result.push((qtype, ttl, rdata));
            pos = rdata_start + rdlength;
        }
        result
    }

    fn ptr_name(rdata: &[u8]) -> String {
        let (name, end) = decode_qname(rdata, 0, true).unwrap();
        assert_eq!(end, rdata.len());
        name
    }

    #[test]
    fn domain_validation() {
        assert_eq!(domain_for_net("home").unwrap(), "home.internal");
        for invalid in ["", "Home", "home.example", "-home"] {
            assert!(domain_for_net(invalid).is_err(), "accepted {invalid:?}");
        }
    }

    #[test]
    fn a_and_aaaa_lookups_are_case_insensitive() {
        let state = test_state();
        let table = NameTable::from_state(&state, "home.internal");
        for name in ["LAPTOP.HOME.INTERNAL", "LaPtOp.HoMe.InTeRnAl"] {
            let response = handle_dns_query(&table, &query(name, TYPE_A, CLASS_IN)).unwrap();
            assert_eq!(rcode(&response), 0);
            assert_ne!(flags(&response) & 0x0400, 0); // AA
            assert_eq!(flags(&response) & 0x0080, 0); // RA
            let answers = parse_answers(&response);
            assert_eq!(answers.len(), 1);
            assert_eq!(answers[0].0, TYPE_A);
            assert_eq!(answers[0].1, TTL);
            assert_eq!(answers[0].2, Ipv4Addr::new(100, 111, 0, 1).octets());
        }

        let response = handle_dns_query(
            &table,
            &query("laptop.home.internal", TYPE_AAAA, CLASS_IN),
        )
        .unwrap();
        let answers = parse_answers(&response);
        assert_eq!(answers.len(), 1);
        assert_eq!(answers[0].0, TYPE_AAAA);
        assert_eq!(answers[0].1, TTL);
        assert_eq!(
            answers[0].2,
            ula_ipv6(&state.network, 1).octets()
        );
    }

    #[test]
    fn without_ipv6_names_have_only_ipv4_addresses() {
        let table = NameTable::from_state(&test_state(), "home.internal");
        let v6_lines = |t: &NameTable| t.hosts_entries().lines().filter(|l| l.contains("::")).count();
        assert!(v6_lines(&table) > 0);
        let lines = table.hosts_entries().lines().count();
        let table = table.without_ipv6();
        assert_eq!(v6_lines(&table), 0);
        assert_eq!(table.hosts_entries().lines().count(), lines / 2);
        assert!(table.forward.values().all(|(v4, v6)| !v4.is_empty() && v6.is_empty()));
    }

    #[test]
    fn ipv4_and_ipv6_ptr_lookups() {
        let state = test_state();
        let table = NameTable::from_state(&state, "home.internal");
        let ipv4 = Ipv4Addr::new(100, 111, 0, 1);
        let response = handle_dns_query(
            &table,
            &query(&ipv4_arpa(ipv4), TYPE_PTR, CLASS_IN),
        )
        .unwrap();
        let answers = parse_answers(&response);
        assert_eq!(answers.len(), 1);
        assert_eq!(answers[0].0, TYPE_PTR);
        assert_eq!(answers[0].1, TTL);
        assert_eq!(ptr_name(&answers[0].2), "laptop.home.internal");

        let ipv6 = ula_ipv6(&state.network, 1);
        let response = handle_dns_query(
            &table,
            &query(&ipv6_arpa(ipv6), TYPE_PTR, CLASS_IN),
        )
        .unwrap();
        let answers = parse_answers(&response);
        assert_eq!(answers.len(), 1);
        assert_eq!(answers[0].0, TYPE_PTR);
        assert_eq!(ptr_name(&answers[0].2), "laptop.home.internal");
    }

    #[test]
    fn existing_name_with_txt_is_nodata() {
        let state = test_state();
        let table = NameTable::from_state(&state, "home.internal");
        let response = handle_dns_query(
            &table,
            &query("laptop.home.internal", 16, CLASS_IN),
        )
        .unwrap();
        assert_eq!(rcode(&response), 0);
        assert_eq!(answer_count(&response), 0);
    }

    #[test]
    fn missing_name_under_domain_is_nxdomain() {
        let state = test_state();
        let table = NameTable::from_state(&state, "home.internal");
        let response = handle_dns_query(
            &table,
            &query("missing.home.internal", TYPE_A, CLASS_IN),
        )
        .unwrap();
        assert_eq!(rcode(&response), 3);
        assert_eq!(answer_count(&response), 0);
    }

    #[test]
    fn unrelated_name_is_refused() {
        let state = test_state();
        let table = NameTable::from_state(&state, "home.internal");
        let response = handle_dns_query(&table, &query("example.com", TYPE_A, CLASS_IN)).unwrap();
        assert_eq!(rcode(&response), 5);
        assert_eq!(answer_count(&response), 0);
    }

    #[test]
    fn any_returns_both_address_families() {
        let state = test_state();
        let table = NameTable::from_state(&state, "home.internal");
        let response = handle_dns_query(
            &table,
            &query("laptop.home.internal", TYPE_ANY, CLASS_ANY),
        )
        .unwrap();
        let answers = parse_answers(&response);
        assert_eq!(answers.len(), 2);
        assert_eq!(answers[0].0, TYPE_A);
        assert_eq!(answers[1].0, TYPE_AAAA);
    }

    #[test]
    fn malformed_truncated_and_response_packets_are_ignored() {
        let state = test_state();
        let table = NameTable::from_state(&state, "home.internal");
        assert!(handle_dns_query(&table, &[]).is_none());
        assert!(handle_dns_query(&table, &[0; 11]).is_none());

        let mut truncated = query("laptop.home.internal", TYPE_A, CLASS_IN);
        truncated.pop();
        assert!(handle_dns_query(&table, &truncated).is_none());

        let mut response = query("laptop.home.internal", TYPE_A, CLASS_IN);
        response[2] |= 0x80;
        assert!(handle_dns_query(&table, &response).is_none());

        let mut looped = Vec::new();
        looped.extend_from_slice(&0x1234u16.to_be_bytes());
        looped.extend_from_slice(&0u16.to_be_bytes());
        looped.extend_from_slice(&1u16.to_be_bytes());
        looped.extend_from_slice(&0u16.to_be_bytes());
        looped.extend_from_slice(&0u16.to_be_bytes());
        looped.extend_from_slice(&0u16.to_be_bytes());
        looped.extend_from_slice(&[0xc0, 0x0c]);
        looped.extend_from_slice(&TYPE_A.to_be_bytes());
        looped.extend_from_slice(&CLASS_IN.to_be_bytes());
        assert!(handle_dns_query(&table, &looped).is_none());
    }

    #[test]
    fn opcode_question_count_and_class_errors() {
        let state = test_state();
        let table = NameTable::from_state(&state, "home.internal");

        let mut not_implemented = query("laptop.home.internal", TYPE_A, CLASS_IN);
        not_implemented[2] |= 0x08; // OPCODE = 1
        let response = handle_dns_query(&table, &not_implemented).unwrap();
        assert_eq!(rcode(&response), 4);
        assert_eq!(u16::from_be_bytes([response[4], response[5]]), 0);

        let mut no_questions = query("laptop.home.internal", TYPE_A, CLASS_IN);
        no_questions[4] = 0;
        no_questions[5] = 0;
        let response = handle_dns_query(&table, &no_questions).unwrap();
        assert_eq!(rcode(&response), 1);

        let response = handle_dns_query(
            &table,
            &query("laptop.home.internal", TYPE_A, 2),
        )
        .unwrap();
        assert_eq!(rcode(&response), 5);
        assert_eq!(answer_count(&response), 0);
    }

    #[test]
    fn zone_apex_is_nodata() {
        let state = test_state();
        let table = NameTable::from_state(&state, "home.internal");
        for qtype in [6, TYPE_A] {
            let response =
                handle_dns_query(&table, &query("home.internal", qtype, CLASS_IN)).unwrap();
            assert_eq!(rcode(&response), 0);
            assert_eq!(answer_count(&response), 0);
        }
    }

    #[test]
    fn edns0_opt_is_echoed() {
        let state = test_state();
        let table = NameTable::from_state(&state, "home.internal");
        let request = with_opt(query("laptop.home.internal", TYPE_A, CLASS_IN));
        let response = handle_dns_query(&table, &request).unwrap();
        assert_eq!(rcode(&response), 0);
        assert_eq!(arcount(&response), 1);
        assert!(response.ends_with(&OPT_RR));
        assert!(response.len() <= EDNS_UDP_SIZE);
    }

    #[test]
    fn truncated_opt_is_ignored_without_panicking() {
        let state = test_state();
        let table = NameTable::from_state(&state, "home.internal");
        let mut request = query("laptop.home.internal", TYPE_A, CLASS_IN);
        request[10..12].copy_from_slice(&1u16.to_be_bytes());
        request.extend_from_slice(&[0x00, 0x00, 0x29]);
        let response = handle_dns_query(&table, &request).unwrap();
        assert_eq!(arcount(&response), 0);
    }

    #[test]
    fn question_compression_is_rejected() {
        let state = test_state();
        let table = NameTable::from_state(&state, "home.internal");
        let mut request = Vec::new();
        request.extend_from_slice(&0x1234u16.to_be_bytes());
        request.extend_from_slice(&0u16.to_be_bytes());
        request.extend_from_slice(&1u16.to_be_bytes());
        request.extend_from_slice(&0u16.to_be_bytes());
        request.extend_from_slice(&0u16.to_be_bytes());
        request.extend_from_slice(&0u16.to_be_bytes());
        // The target name starts at byte 18, after this pointer and QTYPE/QCLASS.
        request.extend_from_slice(&[0xc0, 0x12]);
        request.extend_from_slice(&TYPE_A.to_be_bytes());
        request.extend_from_slice(&CLASS_IN.to_be_bytes());
        encode_name("laptop.home.internal", &mut request).unwrap();
        assert!(handle_dns_query(&table, &request).is_none());
    }

    #[test]
    fn oversized_answers_set_tc_within_512_bytes() {
        let state = test_state();
        let mut table = NameTable::from_state(&state, "home.internal");
        table.forward.get_mut("laptop.home.internal").unwrap().0 =
            (0u8..100).map(|i| Ipv4Addr::new(100, 111, 0, i)).collect();
        let response = handle_dns_query(
            &table,
            &query("laptop.home.internal", TYPE_A, CLASS_IN),
        )
        .unwrap();
        assert!(response.len() <= DNS_UDP_SIZE);
        assert_ne!(flags(&response) & 0x0200, 0);
        assert!(answer_count(&response) > 0);
        assert!(answer_count(&response) < 100);
        assert_eq!(parse_answers(&response).len(), answer_count(&response));
        assert_eq!(arcount(&response), 0);
    }

    #[test]
    fn edns_reply_reserves_opt_space_when_truncating() {
        let state = test_state();
        let mut table = NameTable::from_state(&state, "home.internal");
        table.forward.get_mut("laptop.home.internal").unwrap().0 =
            (0u8..100).map(|i| Ipv4Addr::new(100, 111, 0, i)).collect();
        let request = with_opt(query("laptop.home.internal", TYPE_A, CLASS_IN));
        let response = handle_dns_query(&table, &request).unwrap();
        assert!(response.len() <= EDNS_UDP_SIZE);
        assert_ne!(flags(&response) & 0x0200, 0);
        assert_eq!(arcount(&response), 1);
        assert!(response.ends_with(&OPT_RR));
    }

    #[test]
    fn local_dns_client_check() {
        let local = Ipv4Addr::new(100, 111, 0, 1);
        assert!(is_local_dns_client(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            local
        ));
        assert!(is_local_dns_client(
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            local
        ));
        assert!(is_local_dns_client(IpAddr::V4(local), local));
        assert!(!is_local_dns_client(
            IpAddr::V4(Ipv4Addr::new(100, 111, 0, 2)),
            local
        ));
        assert!(!is_local_dns_client(
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            local
        ));
        assert!(!is_local_dns_client("2001:db8::1".parse().unwrap(), local));
    }

    #[test]
    fn hosts_entries_follow_device_order() {
        let mut state = test_state();
        state.devices.get_mut(&1).unwrap().name = Label::new("zeta").unwrap();
        state.devices.get_mut(&2).unwrap().name = Label::new("alpha").unwrap();
        let table = NameTable::from_state(&state, "home.internal");
        let body = table.hosts_entries();
        let first = body
            .find("100.111.0.1 zeta.home.internal")
            .unwrap();
        let second = body
            .find("100.111.0.2 alpha.home.internal")
            .unwrap();
        assert!(first < second);
        assert_eq!(body.lines().count(), 4);
        assert!(!body.contains("# ento:"));
    }

    #[test]
    fn hosts_block_add_update_and_remove() {
        let body = "100.111.0.1 laptop.home.internal\n";
        let added = apply_hosts_block("127.0.0.1 localhost", "home.internal", Some(body));
        assert_eq!(
            added,
            "127.0.0.1 localhost\n# ento:start home.internal\n100.111.0.1 laptop.home.internal\n# ento:end home.internal\n"
        );

        let updated = apply_hosts_block(
            &added,
            "home.internal",
            Some("100.111.0.9 laptop.home.internal\n"),
        );
        assert!(updated.contains("100.111.0.9 laptop.home.internal"));
        assert!(!updated.contains("100.111.0.1 laptop.home.internal"));

        let removed = apply_hosts_block(&updated, "home.internal", None);
        assert_eq!(removed, "127.0.0.1 localhost\n");
    }

    #[test]
    fn hosts_blocks_for_two_networks_coexist() {
        let home = apply_hosts_block(
            "",
            "home.internal",
            Some("100.111.0.1 laptop.home.internal\n"),
        );
        let both = apply_hosts_block(
            &home,
            "work.internal",
            Some("100.111.0.2 server.work.internal\n"),
        );
        let work_block =
            "# ento:start work.internal\n100.111.0.2 server.work.internal\n# ento:end work.internal\n";
        assert!(both.contains(work_block));

        let updated = apply_hosts_block(
            &both,
            "home.internal",
            Some("100.111.0.9 laptop.home.internal\n"),
        );
        assert!(updated.contains(work_block));
        let removed = apply_hosts_block(&updated, "home.internal", None);
        assert!(!removed.contains("home.internal"));
        assert!(removed.contains(work_block));
    }

    #[test]
    fn unclosed_hosts_block_preserves_trailing_lines() {
        let existing = "# ento:start home.internal\nold\nkeep this line\n";
        let removed = apply_hosts_block(existing, "home.internal", None);
        assert!(removed.contains("keep this line"));
        let updated = apply_hosts_block(existing, "home.internal", Some("new\n"));
        assert!(updated.contains("keep this line"));
    }

    #[test]
    fn hosts_file_add_update_remove_roundtrip() {
        let temp = TempHosts::new();
        std::fs::write(&temp.hosts, "127.0.0.1 localhost").unwrap();
        let mut table = NameTable::from_state(&test_state(), "home.internal");

        update_hosts_file(&temp.hosts, &temp.lock, "home.internal", Some(&table)).unwrap();
        let added = std::fs::read_to_string(&temp.hosts).unwrap();
        assert!(added.contains("# ento:start home.internal"));
        assert!(added.contains("100.111.0.1 laptop.home.internal"));
        assert!(temp.lock.exists());

        table.hosts[0].0 = Ipv4Addr::new(100, 111, 0, 99);
        update_hosts_file(&temp.hosts, &temp.lock, "home.internal", Some(&table)).unwrap();
        let updated = std::fs::read_to_string(&temp.hosts).unwrap();
        assert!(updated.contains("100.111.0.99 laptop.home.internal"));
        assert!(!updated.contains("100.111.0.1 laptop.home.internal"));

        update_hosts_file(&temp.hosts, &temp.lock, "home.internal", None).unwrap();
        let removed = std::fs::read_to_string(&temp.hosts).unwrap();
        assert!(!removed.contains("# ento:start home.internal"));
        assert!(removed.contains("127.0.0.1 localhost"));
    }

    #[test]
    fn unchanged_hosts_file_is_not_rewritten() {
        let temp = TempHosts::new();
        let table = NameTable::from_state(&test_state(), "home.internal");
        update_hosts_file(&temp.hosts, &temp.lock, "home.internal", Some(&table)).unwrap();

        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(&temp.hosts)
            .unwrap();
        file.set_times(
            std::fs::FileTimes::new().set_modified(std::time::SystemTime::UNIX_EPOCH),
        )
        .unwrap();
        let before = std::fs::metadata(&temp.hosts).unwrap().modified().unwrap();

        update_hosts_file(&temp.hosts, &temp.lock, "home.internal", Some(&table)).unwrap();
        let after = std::fs::metadata(&temp.hosts).unwrap().modified().unwrap();
        assert_eq!(before, after);
    }

    #[test]
    fn damaged_hosts_block_is_reported() {
        let temp = TempHosts::new();
        let table = NameTable::from_state(&test_state(), "home.internal");
        let damaged_blocks = [
            "# ento:start home.internal\nold\nkeep this line\n",
            "# ento:start home.internal\n# ento:start work.internal\n# ento:end home.internal\n",
        ];
        for damaged in damaged_blocks {
            std::fs::write(&temp.hosts, damaged).unwrap();
            let error = update_hosts_file(
                &temp.hosts,
                &temp.lock,
                "home.internal",
                Some(&table),
            )
            .unwrap_err();
            assert_eq!(
                error,
                format!(
                    "the ento block for home.internal in {} is damaged; remove it by hand",
                    temp.hosts.display()
                )
            );
            assert_eq!(std::fs::read_to_string(&temp.hosts).unwrap(), damaged);
        }
    }
}
