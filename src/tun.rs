//! The tunnel's addresses and packets, as far as they are the same on every system.

use std::collections::BTreeSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::types::{Prefix, Prefix4};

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

/// The reset that answers a new TCP connection over IPv6 (RFC 9293, 3.5.2); nothing for other packets.
pub(crate) fn refuse_ipv6_connection(pkt: &[u8]) -> Option<Vec<u8>> {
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

pub(crate) fn parse_cidr(cidr: &str, is_v6: bool) -> io::Result<(IpAddr, u8)> {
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

pub fn format_prefix4(p: Prefix4) -> String {
    format!("{}/{}", Ipv4Addr::from(p.addr), p.len)
}

pub(crate) fn mask_v4_prefix(addr: [u8; 4], len: u8) -> Option<Prefix4> {
    if len == 0 || len > 32 {
        return None;
    }
    let mask = !0u32 << (32 - len);
    let masked = (u32::from_be_bytes(addr) & mask).to_be_bytes();
    Prefix4::new(masked, len).ok()
}

/// Gather all non-loopback IPv4 interface addresses and non-default routes on this machine,
/// paired with the interface name (excluding `exclude_iface` when provided).
pub fn gather_machine_ipv4_prefixes(exclude_iface: Option<&str>) -> Vec<(Prefix4, String)> {
    let mut out: Vec<(Prefix4, String)> = Vec::new();
    let mut push_unique = |p: Prefix4, iface: String| {
        if !out.iter().any(|(ep, ei)| *ep == p && *ei == iface) {
            out.push((p, iface));
        }
    };

    // 1. Interface IPv4 addresses, also of interfaces that are down
    for a in crate::sys::interface_addresses() {
        if a.interface == "lo" || exclude_iface == Some(a.interface.as_str()) {
            continue;
        }
        if let (IpAddr::V4(ip), Some(len)) = (a.ip, a.prefix_len)
            && let Some(prefix) = mask_v4_prefix(ip.octets(), len)
        {
            push_unique(prefix, a.interface);
        }
    }

    // 2. Routes other than the default ones
    for (pref, iface) in crate::sys::ipv4_routes(exclude_iface) {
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
