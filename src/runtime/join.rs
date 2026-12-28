use std::io;
use std::net::{Ipv6Addr, SocketAddr};
use std::path::Path;
use std::time::{Duration, Instant};

use crate::blind_relay::BlindRelayClient;
use crate::crypto::{Hash, SigningKey, derive_join_wg, generate_x25519, ula_ipv6};
use crate::fabric::{FabricFrame, verify_deferred_node_auth, verify_node_auth_on_client};
use crate::keys::{DeviceKeyBackend, DiskDeviceKeyBackend};
use crate::ledger::{State, verify_join_pin};
use crate::paxos::{PaxosNode, PaxosStore, SwitchResult, replay_chain};
use crate::store::{DiskStore, NodeIdentity};
use crate::tls::export_auth_binding;
use crate::tpm::{Tpm2, resolve_tpm_device, seal_device_keys};
use crate::tun::warn_ipv4_overlap;
use crate::types::{
    Block, Certificate, Change, Device, EntryBody, HostPort, Invite, Label, Record, RecordId,
};
use crate::wg::{control_any_node_ip, control_device_ip, control_joiner_ip};

use super::{
    ClientControlSession, CtlRequest, ctl_call, now_unix, resolve_host_port, sign_entry_ordered,
};

const JOIN_TOTAL_TIMEOUT_SECS: u64 = 90;

/// Tracks forward progress on a control session so lossy links making steady
/// progress are not cut off by a short fixed timer, while silent or stuck
/// connections (including ones receiving only WireGuard keepalives) time out promptly.
struct ProgressTracker {
    started_at: Instant,
    last_progress: Instant,
    saw_rx: bool,
    last_tcp_state: smoltcp::socket::tcp::State,
    last_rx_bytes: usize,
    last_send_queue: usize,
    no_rx_limit: Duration,
    progress_limit: Duration,
    total_deadline: Instant,
}

impl ProgressTracker {
    fn new(
        udp_rx: u64,
        tcp_state: smoltcp::socket::tcp::State,
        rx_bytes: usize,
        send_queue: usize,
        no_rx_secs: u64,
        progress_secs: u64,
        total_deadline: Instant,
    ) -> Self {
        let now = Instant::now();
        Self {
            started_at: now,
            last_progress: now,
            saw_rx: udp_rx > 0 || rx_bytes > 0,
            last_tcp_state: tcp_state,
            last_rx_bytes: rx_bytes,
            last_send_queue: send_queue,
            no_rx_limit: Duration::from_secs(no_rx_secs),
            progress_limit: Duration::from_secs(progress_secs),
            total_deadline,
        }
    }

    fn update_at(
        &mut self,
        now: Instant,
        udp_rx: u64,
        tcp_state: smoltcp::socket::tcp::State,
        rx_bytes: usize,
        send_queue: usize,
        got_frames: bool,
    ) {
        let first_udp = !self.saw_rx && udp_rx > 0;
        let tcp_changed = tcp_state != self.last_tcp_state;
        let rx_grew = rx_bytes > self.last_rx_bytes;
        let tx_drained = send_queue < self.last_send_queue;

        if first_udp || tcp_changed || rx_grew || tx_drained || got_frames {
            self.last_progress = now;
        }
        if first_udp || rx_grew || got_frames {
            self.saw_rx = true;
        }
        self.last_tcp_state = tcp_state;
        self.last_rx_bytes = rx_bytes;
        self.last_send_queue = send_queue;
    }

    fn timed_out_at(&self, now: Instant) -> bool {
        if now >= self.total_deadline {
            return true;
        }
        if !self.saw_rx {
            now.duration_since(self.started_at) >= self.no_rx_limit
        } else {
            now.duration_since(self.last_progress) >= self.progress_limit
        }
    }
}

enum ConnectErr {
    /// Zero packets ever arrived from the node (unreachable or bad/used invite).
    NoAnswer(String),
    /// The node responded at least once, then the handshake stalled or dropped.
    Stalled(String),
}

impl ConnectErr {
    fn into_msg(self) -> String {
        match self {
            ConnectErr::NoAnswer(s) | ConnectErr::Stalled(s) => s,
        }
    }
}

fn pump_join_session(
    sess: &mut ClientControlSession,
    join_relay: &mut Option<BlindRelayClient>,
    node_wg: [u8; 32],
    network: Hash,
    device_id: u32,
    sk: &SigningKey,
) -> Result<Vec<FabricFrame>, String> {
    if let Some(rc) = join_relay.as_mut() {
        let pkts = rc.pump()?;
        for rp in pkts {
            if rp.tunnel == 1 && rp.peer == node_wg {
                sess.inject_blind_control_wg(&rp.packet, rc);
            }
        }
        sess.pump_via(network, device_id, sk, Some(rc))
    } else {
        sess.pump(network, device_id, sk)
    }
}

#[allow(clippy::too_many_arguments)]
fn connect_join_session(
    local_wg_priv: [u8; 32],
    local_wg_pub: [u8; 32],
    local_ctrl_ip: Ipv6Addr,
    remote_ctrl_ip: Ipv6Addr,
    node_addr: SocketAddr,
    node_wg: [u8; 32],
    is_any_node: bool,
    relays: &[HostPort],
    network: Hash,
    device_id: u32,
    sk: &SigningKey,
    no_rx_secs: u64,
    progress_secs: u64,
    total_deadline: Instant,
) -> Result<(ClientControlSession, Option<BlindRelayClient>), ConnectErr> {
    let mut sess = ClientControlSession::connect(
        local_wg_priv,
        local_ctrl_ip,
        remote_ctrl_ip,
        node_addr,
        node_wg,
        is_any_node,
    )
    .map_err(ConnectErr::NoAnswer)?;
    let mut join_relay: Option<BlindRelayClient> = None;
    let mut relay_tried = false;
    let start = Instant::now();
    let (init_st, init_sq) = {
        let sock = sess.net.socket_mut(sess.sock);
        (sock.state(), sock.send_queue())
    };
    let mut progress = ProgressTracker::new(
        sess.udp_rx_count,
        init_st,
        sess.rx_bytes,
        init_sq,
        no_rx_secs,
        progress_secs,
        total_deadline,
    );

    while sess.peer_auth.is_none() {
        let now_inst = Instant::now();
        if progress.timed_out_at(now_inst) {
            let msg =
                "no answer: the node can't be reached, or the invite is invalid or already used"
                    .to_string();
            return Err(if progress.saw_rx {
                ConnectErr::Stalled(msg)
            } else {
                ConnectErr::NoAnswer(msg)
            });
        }
        if !relay_tried && !relays.is_empty() && start.elapsed() >= Duration::from_millis(1200) {
            relay_tried = true;
            for rhp in relays {
                if let Ok(raddr) = resolve_host_port(rhp) {
                    if let Ok(mut rc) =
                        BlindRelayClient::connect(rhp.clone(), raddr, local_wg_priv, local_wg_pub)
                    {
                        let rdl = Instant::now() + Duration::from_secs(2);
                        while !rc.is_confirmed() && Instant::now() < rdl {
                            if rc.pump().is_err() {
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        if rc.is_confirmed() {
                            if let Some(init) = sess.wg.initiate_handshake(&node_wg) {
                                let _ = rc.send_packet(1, node_wg, init);
                            }
                            join_relay = Some(rc);
                            break;
                        }
                    }
                }
            }
        }
        let frames =
            pump_join_session(&mut sess, &mut join_relay, node_wg, network, device_id, sk)
                .map_err(|e| {
                    if progress.saw_rx {
                        ConnectErr::Stalled(e)
                    } else {
                        ConnectErr::NoAnswer(e)
                    }
                })?;
        let (st, sq) = {
            let sock = sess.net.socket_mut(sess.sock);
            (sock.state(), sock.send_queue())
        };
        progress.update_at(
            Instant::now(),
            sess.udp_rx_count,
            st,
            sess.rx_bytes,
            sq,
            !frames.is_empty(),
        );
        if sess.peer_auth.is_none()
            && sess.auth_sent
            && matches!(
                st,
                smoltcp::socket::tcp::State::Closed | smoltcp::socket::tcp::State::CloseWait
            )
            && sess.reader.buffered_len() == 0
        {
            return Err(ConnectErr::NoAnswer(
                "no answer: the node can't be reached, or the invite is invalid or already used"
                    .into(),
            ));
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    Ok((sess, join_relay))
}

enum SyncStepErr {
    Stalled(String),
    Rejected(String),
}

/// Sync ledger blocks from `chain.len()` until caught up (and past `min_height` if given),
/// resetting the stall deadline whenever TCP bytes or frames arrive.
#[allow(clippy::too_many_arguments)]
fn sync_join_chain(
    sess: &mut ClientControlSession,
    join_relay: &mut Option<BlindRelayClient>,
    node_wg: [u8; 32],
    network: Hash,
    device_id: u32,
    sk: &SigningKey,
    chain: &mut Vec<(Block, Option<Certificate>)>,
    min_height: Option<u64>,
    stall_secs: u64,
    total_deadline: Instant,
) -> Result<i64, SyncStepErr> {
    let mut node_time = now_unix();
    loop {
        let from = chain.len() as u64;
        let wait = if min_height.is_some_and(|mh| from <= mh) { 2 } else { 0 };
        let req = sess.alloc_req();
        sess.send_frame(&FabricFrame::Sync { req, from, wait })
            .map_err(SyncStepErr::Stalled)?;

        let mut got_synced = false;
        let mut target_height = 0u64;
        let (init_st, init_sq) = {
            let sock = sess.net.socket_mut(sess.sock);
            (sock.state(), sock.send_queue())
        };
        let mut progress = ProgressTracker::new(
            sess.udp_rx_count,
            init_st,
            sess.rx_bytes,
            init_sq,
            stall_secs,
            stall_secs,
            total_deadline,
        );

        while !got_synced {
            let st = sess.net.socket_mut(sess.sock).state();
            if progress.timed_out_at(Instant::now()) {
                return Err(SyncStepErr::Stalled(format!(
                    "timed out syncing ledger during join (from={from}, buffered={}, expected={:?}, sock={:?})",
                    sess.reader.buffered_len(),
                    sess.reader.expected_frame_len(),
                    st,
                )));
            }
            if matches!(
                st,
                smoltcp::socket::tcp::State::Closed | smoltcp::socket::tcp::State::CloseWait
            ) && sess.reader.buffered_len() == 0
            {
                return Err(SyncStepErr::Stalled("control session closed during sync".into()));
            }
            let frames = pump_join_session(sess, join_relay, node_wg, network, device_id, sk)
                .map_err(SyncStepErr::Stalled)?;
            let (st_after, sq_after) = {
                let sock = sess.net.socket_mut(sess.sock);
                (sock.state(), sock.send_queue())
            };
            progress.update_at(
                Instant::now(),
                sess.udp_rx_count,
                st_after,
                sess.rx_bytes,
                sq_after,
                !frames.is_empty(),
            );
            for f in frames {
                match f {
                    FabricFrame::Synced {
                        req: r,
                        height,
                        time,
                        blocks,
                        ..
                    } if r == req => {
                        node_time = time;
                        target_height = height;
                        for cb in blocks {
                            chain.push((cb.block, cb.cert));
                        }
                        got_synced = true;
                    }
                    FabricFrame::Error { req: r, msg, .. } if r == req => {
                        return Err(SyncStepErr::Rejected(format!("node rejected Sync: {msg}")));
                    }
                    _ => {}
                }
            }
            std::thread::sleep(Duration::from_millis(5));
        }

        let caught_up = (chain.len() as u64) > target_height
            && min_height.is_none_or(|mh| (chain.len() as u64) > mh);
        if caught_up {
            return Ok(node_time);
        }
    }
}

/// Try to finish an already-committed join using the saved device keys (section 3 crash recovery).
#[allow(clippy::too_many_arguments)]
fn try_resume_committed_device(
    store: &mut DiskStore,
    ident: &mut NodeIdentity,
    dev_sk: &SigningKey,
    dev_wg_priv: [u8; 32],
    dev_wg_pub: [u8; 32],
    chain: &mut Vec<(Block, Option<Certificate>)>,
    invite: &Invite,
    node_addr: SocketAddr,
    total_deadline: Instant,
) -> Result<Option<(u32, State)>, String> {
    let saved_state = match replay_chain(chain) {
        Ok(s) => s,
        Err(_) => return Ok(None),
    };
    let my_kh = dev_sk.public_key().key_hash();
    // Already present in our saved chain?
    if let Some((&my_num, _)) = saved_state
        .devices
        .iter()
        .find(|(_, d)| d.key.key_hash() == my_kh)
    {
        ident.device_id = my_num;
        store
            .save_identity(ident)
            .map_err(|e| format!("save final identity: {e}"))?;
        store
            .save_chain(chain)
            .map_err(|e| format!("save final chain: {e}"))?;
        let _ = store.set_last_current(now_unix());
        return Ok(Some((my_num, saved_state)));
    }
    let node_id = match saved_state
        .devices
        .iter()
        .find(|(_, d)| d.wireguard == invite.node_wg)
    {
        Some((&nid, _)) => nid,
        None => return Ok(None),
    };
    let start_num = saved_state.next_device;
    for cand_num in start_num..start_num.saturating_add(4) {
        if Instant::now() >= total_deadline {
            break;
        }
        // Give the expected next device ID 5 s (covers 3 WG retries on lossy links) and
        // subsequent concurrent-join candidates 2 s when silent, while letting any
        // responding candidate finish with a 10 s progress timeout.
        let no_rx_secs = if cand_num == start_num { 5 } else { 2 };
        let Ok((mut sess, mut relay)) = connect_join_session(
            dev_wg_priv,
            dev_wg_pub,
            control_device_ip(cand_num),
            control_device_ip(node_id),
            node_addr,
            invite.node_wg,
            false,
            &invite.relays,
            saved_state.network,
            cand_num,
            dev_sk,
            no_rx_secs,
            10,
            total_deadline,
        ) else {
            continue;
        };
        let node_auth = sess.peer_auth.clone().unwrap();
        let binding = sess.binding()?;
        if verify_node_auth_on_client(&node_auth, &binding, &saved_state.network, node_id, &saved_state)
            .is_err()
        {
            sess.close_clean(&mut relay);
            continue;
        }
        if sync_join_chain(
            &mut sess,
            &mut relay,
            invite.node_wg,
            saved_state.network,
            cand_num,
            dev_sk,
            chain,
            None,
            8,
            total_deadline,
        )
        .is_err()
        {
            sess.close_clean(&mut relay);
            continue;
        }
        if let Ok(final_state) = replay_chain(chain) {
            if let Some((&my_num, _)) = final_state
                .devices
                .iter()
                .find(|(_, d)| d.key.key_hash() == my_kh)
            {
                sess.close_clean(&mut relay);
                ident.device_id = my_num;
                store
                    .save_identity(ident)
                    .map_err(|e| format!("save final identity: {e}"))?;
                store
                    .save_chain(chain)
                    .map_err(|e| format!("save final chain: {e}"))?;
                let _ = store.set_last_current(now_unix());
                return Ok(Some((my_num, final_state)));
            }
        }
    }
    Ok(None)
}

/// Check that `dir` is writable before touching the network (avoids failing after syncing).
fn check_dir_writable(dir: &Path) -> Result<(), String> {
    if !dir.exists() {
        std::fs::create_dir_all(dir).map_err(|e| {
            if e.kind() == io::ErrorKind::PermissionDenied {
                format!("permission denied creating {} (run with sudo or pass --dir)", dir.display())
            } else {
                format!("cannot create {}: {e}", dir.display())
            }
        })?;
    }
    let probe = dir.join(".ento-write-check");
    match std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&probe)
    {
        Ok(_) => {
            let _ = std::fs::remove_file(&probe);
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => Err(format!(
            "permission denied writing to {} (run with sudo or pass --dir)",
            dir.display()
        )),
        Err(e) => Err(format!("cannot write to {}: {e}", dir.display())),
    }
}

fn print_join_success(my_num: u32, name: &str, state: &State, tpm_sealed: bool) {
    let v4 = state.root.ipv4.ip_for_device(my_num);
    let v6 = ula_ipv6(&state.network, my_num);
    warn_ipv4_overlap(state.root.ipv4, None);
    println!("Joined network as device #{my_num} ({name}): {v4} / {v6}");
    if tpm_sealed {
        println!("The device keys now work only on this machine.");
    }
}

/// Join a network using an invite URL (`ento://HOST:PORT/...`), per section 3.
pub fn run_join(
    dir: &Path,
    name: &str,
    invite_url: &str,
    use_tpm: bool,
    tpm_pcrs: &[u8],
    tpm_device: Option<&Path>,
) -> Result<(), String> {
    let label = Label::new(name).map_err(|e| format!("invalid device name: {e}"))?;
    let invite = Invite::from_url(invite_url).map_err(|e| format!("invalid invite URL: {e}"))?;
    let node_addr = resolve_host_port(&invite.node).map_err(|e| format!("resolve node: {e}"))?;

    if use_tpm {
        // Verify TPM device is accessible BEFORE contacting the node or consuming an invite.
        let _ = Tpm2::open(&resolve_tpm_device(tpm_device))?;
    }

    let join_deadline = Instant::now() + Duration::from_secs(JOIN_TOTAL_TIMEOUT_SECS);

    // Check existing state & write permissions BEFORE contacting the node
    let mut resumed_keys: Option<(NodeIdentity, SigningKey, [u8; 32], [u8; 32])> = None;
    let id_path = dir.join("identity.json");
    if id_path.exists() {
        let mut store = DiskStore::open(dir).map_err(|e| format!("open store: {e}"))?;
        let mut ident = store.load_identity().map_err(|e| {
            if e.to_string().contains("Permission denied") {
                format!("permission denied reading {} (run with sudo or pass --dir)", dir.display())
            } else {
                format!("load identity: {e}")
            }
        })?;
        if ident.device_id != 0 {
            return Err(format!(
                "state directory {} is already initialized (remove it first or pass --dir)",
                dir.display()
            ));
        }
        // Unfinished join (device_id == 0): try resuming with our saved device keys first (section 3)!
        let (_, dev_sk, dev_wg_priv) = DiskDeviceKeyBackend::with_tpm_device(
            store.clone(),
            tpm_device.map(Path::to_path_buf),
        )
        .load_device_keys()?;
        let dev_wg_pub = *x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(dev_wg_priv)).as_bytes();
        let mut saved_chain = store.load_chain()?;
        if let Some((my_num, final_state)) = try_resume_committed_device(
            &mut store,
            &mut ident,
            &dev_sk,
            dev_wg_priv,
            dev_wg_pub,
            &mut saved_chain,
            &invite,
            node_addr,
            join_deadline,
        )? {
            print_join_success(my_num, name, &final_state, ident.tpm_sealed.is_some());
            return Ok(());
        }
        // Previous Submit wasn't committed yet: wait brief random jitter and retry with same keys
        let jitter_ms = 200 + (rand::random::<u64>() % 300);
        std::thread::sleep(Duration::from_millis(jitter_ms));
        resumed_keys = Some((ident, dev_sk, dev_wg_priv, dev_wg_pub));
    } else if dir.join("chain.bin").exists() {
        return Err(format!(
            "state directory {} is already initialized (remove it first or pass --dir)",
            dir.display()
        ));
    }
    check_dir_writable(dir)?;

    let grant_sk = SigningKey::from_seed(&invite.seed);
    let (grant_wg_priv, grant_wg_pub) = derive_join_wg(&invite.seed);
    let grant_id = grant_sk.public_key().key_hash();

    // Sync full chain from height 0, resetting stall timer on progress and reconnecting on stall
    let mut chain: Vec<(Block, Option<Certificate>)> = Vec::new();
    let mut sess;
    let mut join_relay;
    let mut node_auth;
    let mut binding;
    let node_time;
    let mut attempt = 0u32;
    let mut ever_reached_node = false;
    loop {
        let (s, r) = match connect_join_session(
            grant_wg_priv,
            grant_wg_pub,
            control_joiner_ip(&grant_id),
            control_any_node_ip(),
            node_addr,
            invite.node_wg,
            true,
            &invite.relays,
            [0u8; 48],
            0,
            &grant_sk,
            15,
            15,
            join_deadline,
        ) {
            Ok(pair) => {
                ever_reached_node = true;
                pair
            }
            Err(ConnectErr::NoAnswer(e)) if !ever_reached_node => return Err(e),
            Err(err) => {
                if matches!(err, ConnectErr::Stalled(_)) {
                    ever_reached_node = true;
                }
                attempt += 1;
                if attempt >= 3 || Instant::now() >= join_deadline {
                    return Err(err.into_msg());
                }
                continue;
            }
        };
        sess = s;
        join_relay = r;
        node_auth = sess.peer_auth.clone().unwrap();
        binding = sess.binding()?;
        match sync_join_chain(
            &mut sess,
            &mut join_relay,
            invite.node_wg,
            [0u8; 48],
            0,
            &grant_sk,
            &mut chain,
            None,
            8,
            join_deadline,
        ) {
            Ok(t) => {
                node_time = t;
                break;
            }
            Err(SyncStepErr::Rejected(e)) => return Err(e),
            Err(SyncStepErr::Stalled(e)) => {
                attempt += 1;
                if attempt >= 3 || Instant::now() >= join_deadline {
                    return Err(e);
                }
            }
        }
    }

    // Verify full chain, deferred node Auth, Grant presence, and Grant.pin (section 3)
    let state = replay_chain(&chain).map_err(|e| format!("invalid ledger from node: {e}"))?;
    verify_deferred_node_auth(&node_auth, &binding, &invite.node_wg, &state)
        .map_err(|e| format!("node Auth verification failed: {e}"))?;

    // If resuming and our saved key already made it into the ledger, finish immediately!
    if let Some((mut ident, dev_sk, _, _)) = resumed_keys.as_ref().map(|(i, s, p, u)| (i.clone(), s.clone(), *p, *u)) {
        let my_kh = dev_sk.public_key().key_hash();
        if let Some((&my_num, _)) = state.devices.iter().find(|(_, d)| d.key.key_hash() == my_kh) {
            let mut store = DiskStore::open(dir).map_err(|e| format!("open store: {e}"))?;
            ident.device_id = my_num;
            store
                .save_identity(&ident)
                .map_err(|e| format!("save final identity: {e}"))?;
            store
                .save_chain(&chain)
                .map_err(|e| format!("save final chain: {e}"))?;
            let _ = store.set_last_current(now_unix());
            print_join_success(my_num, name, &state, ident.tpm_sealed.is_some());
            return Ok(());
        }
    }

    let grant = state
        .grants
        .get(&grant_id)
        .ok_or("invite Grant not found in ledger (expired or already used)")?
        .clone();
    let raw_blocks: Vec<Block> = chain.iter().map(|(b, _)| b.clone()).collect();
    if !verify_join_pin(&invite.seed, &grant.pin, &raw_blocks) {
        return Err("Grant.pin mismatch! Node may be serving a fake ledger.".into());
    }

    // Reuse saved device keys (on resume) or generate fresh keys and write BEFORE Submit (section 3!)
    let (mut ident, dev_sk, dev_wg_priv, dev_wg_pub) = match resumed_keys {
        Some(k) => k,
        None => {
            let dev_sk = SigningKey::generate();
            let (dev_wg_priv, dev_wg_pub) = generate_x25519();
            let ident = if use_tpm {
                let sealed = seal_device_keys(tpm_device, tpm_pcrs, &dev_sk, &dev_wg_priv)?;
                NodeIdentity::sealed(0, sealed)
            } else {
                NodeIdentity::plain(0, &dev_sk, &dev_wg_priv)
            };
            (ident, dev_sk, dev_wg_priv, dev_wg_pub)
        }
    };
    let mut store = DiskStore::open(dir).map_err(|e| format!("open store: {e}"))?;
    store
        .save_chain(&chain)
        .map_err(|e| format!("save chain: {e}"))?;
    store
        .save_identity(&ident)
        .map_err(|e| format!("save identity: {e}"))?;

    // Build and submit join entry: [Put(Device{0}), Delete(Grant)] with Synced.time
    let new_dev = Device {
        key: dev_sk.public_key().clone(),
        wireguard: dev_wg_pub,
        name: label,
        tags: grant.tags.clone(),
        routes: vec![],
    };
    let grant_was = Record::Grant(grant).record_hash(RecordId::Grant(grant_id));
    let join_body = EntryBody {
        network: state.network,
        time: node_time,
        expires: node_time + 3600,
        changes: vec![
            Change::Put {
                id: RecordId::Device(0),
                was: None,
                record: Record::Device(new_dev),
            },
            Change::Delete {
                id: RecordId::Grant(grant_id),
                was: grant_was,
            },
        ],
    };
    let join_entry = sign_entry_ordered(join_body, &[&grant_sk, &dev_sk])?;

    let mut committed_height = None;
    for submit_attempt in 0u32..2 {
        if submit_attempt > 0 {
            if Instant::now() >= join_deadline {
                break;
            }
            let Ok((s, r)) = connect_join_session(
                grant_wg_priv,
                grant_wg_pub,
                control_joiner_ip(&grant_id),
                control_any_node_ip(),
                node_addr,
                invite.node_wg,
                true,
                &invite.relays,
                [0u8; 48],
                0,
                &grant_sk,
                15,
                15,
                join_deadline,
            ) else {
                if let Some((my_num, final_state)) = try_resume_committed_device(
                    &mut store,
                    &mut ident,
                    &dev_sk,
                    dev_wg_priv,
                    dev_wg_pub,
                    &mut chain,
                    &invite,
                    node_addr,
                    join_deadline,
                )? {
                    print_join_success(my_num, name, &final_state, ident.tpm_sealed.is_some());
                    return Ok(());
                }
                break;
            };
            sess = s;
            join_relay = r;
        }

        let sub_req = sess.alloc_req();
        if sess
            .send_frame(&FabricFrame::Submit {
                req: sub_req,
                entry: join_entry.clone(),
            })
            .is_err()
        {
            sess.close_clean(&mut join_relay);
            continue;
        }
        sess.flush_tx_via(join_relay.as_mut());

        let (init_st, init_sq) = {
            let sock = sess.net.socket_mut(sess.sock);
            (sock.state(), sock.send_queue())
        };
        let mut progress = ProgressTracker::new(
            sess.udp_rx_count,
            init_st,
            sess.rx_bytes,
            init_sq,
            15,
            15,
            join_deadline,
        );
        let mut rejected_msg: Option<String> = None;
        while committed_height.is_none() {
            let st_before = sess.net.socket_mut(sess.sock).state();
            if progress.timed_out_at(Instant::now()) {
                break;
            }
            if matches!(
                st_before,
                smoltcp::socket::tcp::State::Closed | smoltcp::socket::tcp::State::CloseWait
            ) && sess.reader.buffered_len() == 0
            {
                break;
            }
            let frames = match pump_join_session(
                &mut sess,
                &mut join_relay,
                invite.node_wg,
                [0u8; 48],
                0,
                &grant_sk,
            ) {
                Ok(f) => f,
                Err(_) => break,
            };
            let (st, sq) = {
                let sock = sess.net.socket_mut(sess.sock);
                (sock.state(), sock.send_queue())
            };
            progress.update_at(
                Instant::now(),
                sess.udp_rx_count,
                st,
                sess.rx_bytes,
                sq,
                !frames.is_empty(),
            );
            for f in frames {
                match f {
                    FabricFrame::Submitted { req: r, height, .. } if r == sub_req => {
                        committed_height = Some(height);
                    }
                    FabricFrame::Error { req: r, msg, .. } if r == sub_req => {
                        rejected_msg = Some(msg);
                        break;
                    }
                    _ => {}
                }
            }
            if rejected_msg.is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }

        if committed_height.is_some() {
            break;
        }

        if let Some(msg) = rejected_msg {
            sess.close_clean(&mut join_relay);
            if submit_attempt > 0 {
                // The first submit may have already committed and consumed the grant.
                if let Some((my_num, final_state)) = try_resume_committed_device(
                    &mut store,
                    &mut ident,
                    &dev_sk,
                    dev_wg_priv,
                    dev_wg_pub,
                    &mut chain,
                    &invite,
                    node_addr,
                    join_deadline,
                )? {
                    print_join_success(my_num, name, &final_state, ident.tpm_sealed.is_some());
                    return Ok(());
                }
            }
            return Err(format!("join rejected: {msg}"));
        }

        // Submit answer may have been lost after committing; check with our own device keys first!
        sess.close_clean(&mut join_relay);
        if let Some((my_num, final_state)) = try_resume_committed_device(
            &mut store,
            &mut ident,
            &dev_sk,
            dev_wg_priv,
            dev_wg_pub,
            &mut chain,
            &invite,
            node_addr,
            join_deadline,
        )? {
            print_join_success(my_num, name, &final_state, ident.tpm_sealed.is_some());
            return Ok(());
        }
    }

    if committed_height.is_none() {
        return Err("timed out waiting for Submitted (keys are saved on disk; re-run the same join command to resume)".into());
    }

    // Final Sync uses a progress-based stall timeout within the shared join deadline.
    // If the grant session closes/stalls during final Sync, recover via our own device keys!
    let final_ok = sync_join_chain(
        &mut sess,
        &mut join_relay,
        invite.node_wg,
        [0u8; 48],
        0,
        &grant_sk,
        &mut chain,
        committed_height,
        10,
        join_deadline,
    )
    .is_ok();

    let my_kh = dev_sk.public_key().key_hash();
    if final_ok {
        if let Ok(final_state) = replay_chain(&chain) {
            if let Some((&my_num, _)) = final_state
                .devices
                .iter()
                .find(|(_, d)| d.key.key_hash() == my_kh)
            {
                ident.device_id = my_num;
                store
                    .save_identity(&ident)
                    .map_err(|e| format!("save final identity: {e}"))?;
                store
                    .save_chain(&chain)
                    .map_err(|e| format!("save final chain: {e}"))?;
                let _ = store.set_last_current(now_unix());

                sess.close_clean(&mut join_relay);
                print_join_success(my_num, name, &final_state, ident.tpm_sealed.is_some());
                return Ok(());
            }
        }
    }

    // Fallback: reconnect using our own committed device WG key until synced or join_deadline.
    sess.close_clean(&mut join_relay);
    while Instant::now() < join_deadline {
        if let Some((my_num, final_state)) = try_resume_committed_device(
            &mut store,
            &mut ident,
            &dev_sk,
            dev_wg_priv,
            dev_wg_pub,
            &mut chain,
            &invite,
            node_addr,
            join_deadline,
        )? {
            print_join_success(my_num, name, &final_state, ident.tpm_sealed.is_some());
            return Ok(());
        }
        if Instant::now() >= join_deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }

    Err("the network accepted this device, but the final sync did not finish; run the same join command again".into())
}

/// Point a stranded device at a current node by hand (`ento node use HOST:PORT/WG_KEY`, section 2.3).
/// When `up` is running, delegates the fetch to the daemon so no duplicate WireGuard tunnel is opened.
/// When `up` is stopped, fetches and switches `chain.bin` offline directly.
pub fn run_node_use(
    dir: &Path,
    node_hp: &HostPort,
    node_wg: [u8; 32],
    tpm_device: Option<&Path>,
) -> Result<(), String> {
    // Prefer letting the live running daemon perform the fetch (zero duplicate WG tunnel!)
    if dir.join("ctl.sock").exists() {
        match ctl_call(
            dir,
            &CtlRequest::UseNode {
                address_uri: node_hp.format_uri(),
                node_wg_hex: hex::encode(node_wg),
            },
        ) {
            Ok(msg) => {
                println!("{msg}");
                return Ok(());
            }
            Err(e) if e.contains("isn't running") => {
                // Stale ctl.sock; fall through to offline switch
            }
            Err(e) => return Err(e),
        }
    }

    let store = DiskStore::open(dir).map_err(|e| format!("open store: {e}"))?;
    let (dev_id, dev_sk, wg_priv) =
        DiskDeviceKeyBackend::with_tpm_device(store.clone(), tpm_device.map(Path::to_path_buf))
            .load_device_keys()?;
    let wg_pub = crate::crypto::x25519_public(&wg_priv);
    let local_chain = store.load_chain()?;
    if local_chain.is_empty() {
        return Err(format!(
            "no ledger in {} (run 'ento init' or 'ento join' first)",
            dir.display()
        ));
    }
    let local_state =
        replay_chain(&local_chain).map_err(|e| format!("local ledger invalid: {e}"))?;
    let node_addr =
        resolve_host_port(node_hp).map_err(|e| format!("resolve node address: {e}"))?;

    let node_use_deadline = Instant::now() + Duration::from_secs(45);
    let (mut sess, mut relay) = connect_join_session(
        wg_priv,
        wg_pub,
        control_device_ip(dev_id),
        control_any_node_ip(),
        node_addr,
        node_wg,
        true,
        &local_state.root.relays,
        local_state.network,
        dev_id,
        &dev_sk,
        15,
        15,
        node_use_deadline,
    )
    .map_err(|_| {
        "no answer from node: check that the address and WireGuard key are right, or this device may not be in the recovered ledger (join again if needed)".to_string()
    })?;

    let mut peer_chain: Vec<(Block, Option<Certificate>)> = Vec::new();
    if let Err(e) = sync_join_chain(
        &mut sess,
        &mut relay,
        node_wg,
        local_state.network,
        dev_id,
        &dev_sk,
        &mut peer_chain,
        None,
        8,
        node_use_deadline,
    ) {
        sess.close_clean(&mut relay);
        let msg = match e {
            SyncStepErr::Stalled(s) | SyncStepErr::Rejected(s) => s,
        };
        return Err(format!("sync from {} failed: {msg}", node_hp.format_uri()));
    }

    let node_auth = sess
        .peer_auth
        .clone()
        .ok_or("missing node Auth during node use")?;
    let binding =
        export_auth_binding(&sess.tls).map_err(|e| format!("export auth binding: {e}"))?;
    sess.close_clean(&mut relay);

    let peer_state =
        replay_chain(&peer_chain).map_err(|e| format!("remote ledger invalid: {e}"))?;
    if peer_state.network != local_state.network {
        return Err("remote node belongs to a different network".into());
    }
    verify_deferred_node_auth(&node_auth, &binding, &node_wg, &peer_state)
        .map_err(|e| format!("remote node Auth verification failed: {e}"))?;

    // Offline switch directly on disk
    let mut paxos = PaxosNode::restart(dev_id, dev_sk, store)
        .map_err(|e| format!("load ledger: {e}"))?;
    match paxos
        .compare_and_switch(&peer_chain)
        .map_err(|e| format!("switch branch: {e}"))?
    {
        SwitchResult::Switched { .. } => {
            println!(
                "Switched to recovered chain at height {} from {}. Start with 'ento -d {} up'.",
                paxos.state.height,
                node_hp.format_uri(),
                dir.display()
            );
            Ok(())
        }
        SwitchResult::KeptOurs => {
            println!(
                "Local chain (height {}) is already current or ahead of {}.",
                paxos.state.height,
                node_hp.format_uri()
            );
            Ok(())
        }
        SwitchResult::Fork => Err(
            "ledger fork detected between local chain and remote node; manual recovery required"
                .into(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use smoltcp::socket::tcp::State as TcpState;

    #[test]
    fn test_progress_tracker_silent_vs_making_progress_and_total_cap() {
        let t0 = Instant::now();
        let total = t0 + Duration::from_secs(60);

        // Silent session (0 RX) times out at no_rx_limit (5 s), not progress_limit (15 s).
        let mut p = ProgressTracker {
            started_at: t0,
            last_progress: t0,
            saw_rx: false,
            last_tcp_state: TcpState::SynSent,
            last_rx_bytes: 0,
            last_send_queue: 0,
            no_rx_limit: Duration::from_secs(5),
            progress_limit: Duration::from_secs(15),
            total_deadline: total,
        };
        assert!(!p.timed_out_at(t0 + Duration::from_secs(4)));
        assert!(p.timed_out_at(t0 + Duration::from_secs(5)));

        // First UDP packet counts as progress (switches to 15 s progress_limit).
        p.update_at(t0 + Duration::from_secs(2), 1, TcpState::SynSent, 0, 1000, false);
        assert!(!p.timed_out_at(t0 + Duration::from_secs(16)));
        assert!(p.timed_out_at(t0 + Duration::from_secs(17)));

        // Extra raw UDP packets alone (e.g. WG keepalives) do NOT reset the progress timer.
        p.update_at(t0 + Duration::from_secs(10), 2, TcpState::SynSent, 0, 1000, false);
        p.update_at(t0 + Duration::from_secs(14), 5, TcpState::SynSent, 0, 1000, false);
        assert!(p.timed_out_at(t0 + Duration::from_secs(17)));

        // TCP state change DOES count as progress.
        p.update_at(t0 + Duration::from_secs(10), 5, TcpState::Established, 0, 1000, false);
        assert!(!p.timed_out_at(t0 + Duration::from_secs(24)));
        assert!(p.timed_out_at(t0 + Duration::from_secs(25)));

        // Growing send_queue is NOT progress; draining send_queue IS progress.
        p.update_at(t0 + Duration::from_secs(15), 5, TcpState::Established, 0, 2000, false);
        assert!(p.timed_out_at(t0 + Duration::from_secs(25)));
        p.update_at(t0 + Duration::from_secs(15), 5, TcpState::Established, 0, 500, false);
        assert!(!p.timed_out_at(t0 + Duration::from_secs(29)));

        // Growing rx_bytes DOES count as progress, and total_deadline still bounds the session.
        p.update_at(t0 + Duration::from_secs(55), 6, TcpState::Established, 128, 0, false);
        assert!(!p.timed_out_at(t0 + Duration::from_secs(59)));
        assert!(p.timed_out_at(t0 + Duration::from_secs(60)));
    }
}
