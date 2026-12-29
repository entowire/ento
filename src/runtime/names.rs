use std::io;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::path::PathBuf;

use crate::sys::{self, HOSTS_FILE, NAME_SERVICE};
use crate::crypto::Hash;
use crate::dns::{
    NameTable, domain_for_net, handle_dns_query, is_local_dns_client, update_hosts_file,
};
use crate::ledger::State;

#[derive(Clone, Copy, PartialEq, Eq)]
enum DnsMode {
    Resolved,
    Hosts,
}

pub struct DnsOptions {
    pub net_label: String,
    pub force_hosts: bool,
}

pub(super) struct DnsRuntime {
    mode: DnsMode,
    domain: String,
    table: NameTable,
    ipv6: bool,
    udp: Option<UdpSocket>,
    hosts_path: Option<PathBuf>,
    lock_path: Option<PathBuf>,
    last_height: u64,
    last_head: Hash,
}

impl DnsRuntime {
    fn update_hosts(&self) -> Result<(), String> {
        match (&self.hosts_path, &self.lock_path) {
            (Some(hosts), Some(lock)) => {
                update_hosts_file(hosts, lock, &self.domain, Some(&self.table))
            }
            _ => Ok(()),
        }
    }

    fn remove_hosts(&self) -> Result<(), String> {
        match (&self.hosts_path, &self.lock_path) {
            (Some(hosts), Some(lock)) => {
                update_hosts_file(hosts, lock, &self.domain, None)
            }
            _ => Ok(()),
        }
    }

    fn refresh(&mut self, state: &State) {
        self.table = name_table(state, &self.domain, self.ipv6);
        self.last_height = state.height;
        self.last_head = state.head;
        if self.mode == DnsMode::Hosts {
            if let Err(e) = self.update_hosts() {
                eprintln!("DNS hosts update failed: {e}");
            }
        }
    }

    pub(super) fn source(&self) -> Option<sys::Source> {
        self.udp.as_ref().map(sys::source_of)
    }

    pub(super) fn poll(&mut self, state: &State, v4: Ipv4Addr) -> bool {
        let mut did_work = false;
        if self.last_height != state.height || self.last_head != state.head {
            self.refresh(state);
        }
        if let Some(ref socket) = self.udp {
            let mut dns_buf = [0u8; 1500];
            loop {
                match socket.recv_from(&mut dns_buf) {
                    Ok((n, src)) => {
                        if !is_local_dns_client(src.ip(), v4) {
                            continue;
                        }
                        if let Some(reply) = handle_dns_query(&self.table, &dns_buf[..n]) {
                            let _ = socket.send_to(&reply, src);
                            did_work = true;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => break,
                }
            }
        }
        did_work
    }

    pub(super) fn cleanup(&self, iface: &str) {
        match self.mode {
            DnsMode::Resolved => sys::unroute_domain(iface, &self.domain),
            DnsMode::Hosts => {
                let _ = self.remove_hosts();
            }
        }
    }
}

fn name_table(state: &State, domain: &str, ipv6: bool) -> NameTable {
    let table = NameTable::from_state(state, domain);
    if ipv6 { table } else { table.without_ipv6() }
}

pub(super) fn setup_dns(
    opts: DnsOptions,
    iface: &str,
    v4: Ipv4Addr,
    ipv6: bool,
    state: &State,
) -> Result<DnsRuntime, String> {
    let domain = domain_for_net(&opts.net_label)?;
    let table = name_table(state, &domain, ipv6);
    let udp = UdpSocket::bind(SocketAddr::from((v4, 53))).and_then(|socket| {
        socket.set_nonblocking(true)?;
        Ok(socket)
    });

    let (mode, udp) = match udp {
        Ok(socket) if !opts.force_hosts => match sys::route_domain(iface, v4, &domain) {
            Ok(()) => {
                println!("DNS: *.{domain} via {NAME_SERVICE} ({v4}:53)");
                (DnsMode::Resolved, Some(socket))
            }
            Err(e) => {
                eprintln!("{NAME_SERVICE} unavailable ({e}); falling back to {HOSTS_FILE}");
                (DnsMode::Hosts, Some(socket))
            }
        },
        Ok(socket) => (DnsMode::Hosts, Some(socket)),
        Err(e) => {
            if opts.force_hosts {
                eprintln!("DNS UDP bind failed ({e}); continuing with {HOSTS_FILE} only");
            } else {
                eprintln!("DNS UDP bind failed ({e}); falling back to {HOSTS_FILE}");
            }
            (DnsMode::Hosts, None)
        }
    };

    let (hosts_path, lock_path) = if mode == DnsMode::Hosts {
        (
            Some(PathBuf::from(HOSTS_FILE)),
            Some(PathBuf::from(sys::HOSTS_LOCK)),
        )
    } else {
        (None, None)
    };
    let mut runtime = DnsRuntime {
        mode,
        domain,
        table,
        ipv6,
        udp,
        hosts_path,
        lock_path,
        last_height: state.height,
        last_head: state.head,
    };
    if mode == DnsMode::Hosts {
        match runtime.update_hosts() {
            Ok(()) => println!("DNS: *.{} via {HOSTS_FILE}", runtime.domain),
            Err(e) => {
                eprintln!("DNS hosts setup failed ({e}); continuing VPN without {HOSTS_FILE} names");
                runtime.hosts_path = None;
                runtime.lock_path = None;
            }
        }
    }
    Ok(runtime)
}

