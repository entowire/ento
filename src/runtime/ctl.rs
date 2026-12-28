use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;

use crate::blind_relay::BlindRelayClient;
use crate::crypto::ula_ipv6;
use crate::direct::DirectManager;
use crate::paxos::PaxosNode;
use crate::store::DiskStore;
use crate::types::HostPort;

use super::format_prefix;

/// Local control CLI IPC message over `DIR/ctl.sock`.
#[derive(serde::Serialize, serde::Deserialize)]
pub enum CtlRequest {
    Status,
    SubmitEntry { entry_hex: String },
    ApplyRecover { entry_hex: String },
    UseNode { address_uri: String, node_wg_hex: String },
}

#[derive(serde::Serialize, serde::Deserialize)]
pub enum CtlResponse {
    Ok { msg: String },
    Err { msg: String },
}

pub fn ctl_call(dir: &Path, req: &CtlRequest) -> Result<String, String> {
    let sock_path = dir.join("ctl.sock");
    let mut stream = UnixStream::connect(&sock_path).map_err(|e| {
        if matches!(
            e.kind(),
            io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
        ) {
            format!(
                "ento isn't running for {} (start it with 'ento up')",
                dir.display()
            )
        } else {
            format!("cannot connect to running daemon at {}: {e}", sock_path.display())
        }
    })?;
    let payload = serde_json::to_vec(req).map_err(|e| e.to_string())?;
    stream.write_all(&(payload.len() as u32).to_be_bytes()).map_err(|e| e.to_string())?;
    stream.write_all(&payload).map_err(|e| e.to_string())?;
    let mut len_b = [0u8; 4];
    stream.read_exact(&mut len_b).map_err(|e| e.to_string())?;
    let len = u32::from_be_bytes(len_b) as usize;
    let mut resp_b = vec![0u8; len];
    stream.read_exact(&mut resp_b).map_err(|e| e.to_string())?;
    match serde_json::from_slice::<CtlResponse>(&resp_b).map_err(|e| e.to_string())? {
        CtlResponse::Ok { msg } => Ok(msg),
        CtlResponse::Err { msg } => Err(msg),
    }
}


pub(super) fn write_ctl_response(mut stream: UnixStream, resp: &CtlResponse) {
    if let Ok(b) = serde_json::to_vec(resp) {
        let _ = stream.write_all(&(b.len() as u32).to_be_bytes());
        let _ = stream.write_all(&b);
    }
}


pub(super) fn parse_ctl_request(stream: &mut UnixStream) -> Result<CtlRequest, String> {
    let mut len_b = [0u8; 4];
    stream.read_exact(&mut len_b).map_err(|_| "short read".to_string())?;
    let len = u32::from_be_bytes(len_b) as usize;
    if len > 2 * 1024 * 1024 {
        return Err("request too large".into());
    }
    let mut buf = vec![0u8; len];
    stream
        .read_exact(&mut buf)
        .map_err(|_| "truncated read".to_string())?;
    serde_json::from_slice::<CtlRequest>(&buf).map_err(|_| "bad json".to_string())
}

pub(super) fn format_status_response(
    paxos: &PaxosNode<DiskStore>,
    direct_mgr: &DirectManager,
    blind_conns: &BTreeMap<HostPort, BlindRelayClient>,
) -> CtlResponse {
    let confirmed_relays: Vec<String> = blind_conns
        .iter()
        .filter(|(_, rc)| rc.is_confirmed())
        .map(|(hp, _)| hp.format_uri())
        .collect();
    let relay_hdr = if confirmed_relays.is_empty() {
        String::new()
    } else {
        format!(" blind_relays={}", confirmed_relays.join(","))
    };
    let mut lines = vec![format!(
        "network={} height={} devices={} grants={}{relay_hdr}",
        hex::encode(&paxos.state.network[..8]),
        paxos.state.height,
        paxos.state.devices.len(),
        paxos.state.grants.len()
    )];
    for (&num, dev) in &paxos.state.devices {
        let v4 = paxos.state.root.ipv4.ip_for_device(num);
        let v6 = ula_ipv6(&paxos.state.network, num);
        let is_n = paxos.state.root.nodes.iter().any(|n| n.device == num);
        let direct_str = match direct_mgr.direct_endpoint(num) {
            Some(ep) => format!(" [direct {ep}]"),
            None => String::new(),
        };
        let route_str = if dev.routes.is_empty() {
            String::new()
        } else {
            let rs: Vec<String> = dev.routes.iter().map(|r| format_prefix(r).0).collect();
            format!(" [routes {}]", rs.join(","))
        };
        lines.push(format!(
            "  #{num} {} {v4} {v6}{}{direct_str}{route_str}",
            dev.name.as_str(),
            if is_n { " [node]" } else { "" }
        ));
    }
    CtlResponse::Ok { msg: lines.join("\n") }
}

