use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;

use crate::sys::LocalStream;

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
    let mut stream = LocalStream::connect(&sock_path).map_err(|e| {
        if matches!(
            e.kind(),
            io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
        ) {
            format!(
                "ento isn't running for {} (start it with 'ento up')",
                dir.display()
            )
        } else if e.kind() == io::ErrorKind::PermissionDenied {
            format!("permission denied accessing {} (run it {})", dir.display(), crate::sys::WITH_RIGHTS)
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


pub(super) fn write_ctl_response(mut stream: LocalStream, resp: &CtlResponse) {
    if let Ok(b) = serde_json::to_vec(resp) {
        let _ = stream.write_all(&(b.len() as u32).to_be_bytes());
        let _ = stream.write_all(&b);
    }
}


pub(super) fn parse_ctl_request(stream: &mut LocalStream) -> Result<CtlRequest, String> {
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

/// The network as this device sees it, for people and for apps.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Status {
    pub network: String,
    pub height: u64,
    /// This device's number.
    pub device: u32,
    /// A node answers us, or this is a node.
    pub connected: bool,
    /// Nothing used the network for a while, so ento is silent until something does. Only in an app.
    #[serde(default)]
    pub asleep: bool,
    /// The ledger was too old for too long: no traffic until a majority of nodes answers.
    pub stale: bool,
    /// Seconds since more than half of the nodes confirmed the ledger, and how many are allowed.
    pub confirmed: i64,
    pub max_stale: i64,
    /// The network interface and its MTU, if that is too small for direct paths.
    pub small_mtu: Option<(String, u32)>,
    pub grants: usize,
    pub blind_relays: Vec<String>,
    pub devices: Vec<DeviceStatus>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DeviceStatus {
    pub number: u32,
    pub name: String,
    pub ipv4: Ipv4Addr,
    /// `None` if this device itself has no IPv6. That another one has none is not known here.
    pub ipv6: Option<Ipv6Addr>,
    pub tags: Vec<String>,
    pub node: bool,
    /// For a node: whether it answered us when we last asked, if we did.
    pub answers: Option<bool>,
    /// The policy lets us exchange something with it.
    pub allowed: bool,
    /// Where packets go to without a relay.
    pub direct: Option<SocketAddr>,
    /// The echo time of that path.
    pub rtt_ms: Option<u64>,
    /// No traffic with it for a while, so no direct path is kept.
    #[serde(default)]
    pub idle: bool,
    pub routes: Vec<String>,
}

pub(super) fn small_mtu_text((interface, mtu): &(String, u32)) -> String {
    format!(
        "Warning: {interface} has an MTU of {mtu}, but direct paths need {}. Traffic uses the relays.",
        crate::direct::DIRECT_MTU
    )
}

impl std::fmt::Display for Status {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self.devices.len();
        write!(
            f,
            "network={} height={} devices={count} grants={}",
            self.network, self.height, self.grants
        )?;
        if !self.blind_relays.is_empty() {
            write!(f, " blind_relays={}", self.blind_relays.join(","))?;
        }
        for d in &self.devices {
            write!(f, "\n  #{} {} {}", d.number, d.name, d.ipv4)?;
            if let Some(ipv6) = d.ipv6 {
                write!(f, " {ipv6}")?;
            }
            if d.node {
                let silent = d.answers == Some(false);
                write!(f, " [node{}]", if silent { ", no answer" } else { "" })?;
            }
            if let Some(endpoint) = d.direct {
                write!(f, " [direct {endpoint}")?;
                match d.rtt_ms {
                    Some(0) => write!(f, ", <1 ms]")?,
                    Some(ms) => write!(f, ", {ms} ms]")?,
                    None => write!(f, "]")?,
                }
            } else if d.idle {
                write!(f, " [idle]")?;
            }
            if !d.tags.is_empty() {
                write!(f, " [tags {}]", d.tags.join(","))?;
            }
            if !d.routes.is_empty() {
                write!(f, " [routes {}]", d.routes.join(","))?;
            }
        }
        if self.asleep {
            write!(f, "\nNothing uses the network: silent until something does.")?;
        }
        if let Some(small) = &self.small_mtu {
            write!(f, "\n{}", small_mtu_text(small))?;
        }
        if self.stale {
            write!(
                f,
                "\nNo traffic: more than half of the nodes have to confirm the ledger, and did not for {} min.",
                self.max_stale / 60
            )?;
        } else if self.confirmed > self.max_stale / 2 {
            write!(
                f,
                "\nWarning: too few nodes answer. Traffic stops in {} min.",
                (self.max_stale - self.confirmed) / 60
            )?;
        }
        Ok(())
    }
}

/// The status of the running daemon for this state directory.
pub fn status(dir: &Path) -> Result<Status, String> {
    serde_json::from_str(&ctl_call(dir, &CtlRequest::Status)?).map_err(|e| e.to_string())
}
