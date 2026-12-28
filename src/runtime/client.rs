use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use crate::codec::Encode;
use crate::direct::{DirectManager, gather_local_candidates};
use crate::fabric::{FabricFrame, verify_deferred_node_auth};
use crate::paxos::{SwitchResult, replay_chain};
use crate::tls::export_auth_binding;
use crate::types::{Block, Certificate, ErrorCode, HostPort};
use crate::wg::{control_any_node_ip, control_device_ip};

use super::{
    AsyncResolver, ClientControlSession, CtlResponse, Daemon, OutboundAction,
    handle_inbound_data_wg, handle_peer_payload, reconcile_data_peers, reconcile_os_routes,
    write_ctl_response,
};

pub(super) struct PendingNodeUse {
    pub(super) stream: UnixStream,
    pub(super) target_hp: HostPort,
    pub(super) node_wg: [u8; 32],
    pub(super) sess: Option<ClientControlSession>,
    pub(super) sync_req: Option<u32>,
    pub(super) chain: Vec<(Block, Option<Certificate>)>,
    pub(super) deadline: Instant,
}

/// Resolve `target_hp` via `resolver`. Keeps any existing `client_sess` alive while
/// DNS is in flight or if lookup fails, dropping it only right before opening the
/// replacement `ClientControlSession`.
#[allow(clippy::too_many_arguments)]
pub(super) fn start_node_use_session(
    target_hp: &HostPort,
    target_wg: [u8; 32],
    wg_priv: [u8; 32],
    device_id: u32,
    resolver: &mut AsyncResolver,
    client_sess: &mut Option<(u32, ClientControlSession, Instant)>,
    client_sync_inflight: &mut Option<(u32, Instant)>,
    direct_mgr: &mut DirectManager,
) -> Result<Option<ClientControlSession>, String> {
    if let Some(target_sa) = resolver.resolve(target_hp) {
        // Close any existing client_sess ONLY once the new address is known.
        *client_sess = None;
        *client_sync_inflight = None;
        direct_mgr.clear_reflex_session();
        match ClientControlSession::connect(
            wg_priv,
            control_device_ip(device_id),
            control_any_node_ip(),
            target_sa,
            target_wg,
            true,
        ) {
            Ok(sess) => Ok(Some(sess)),
            Err(msg) => {
                resolver.note_connect_failed(target_hp);
                Err(msg)
            }
        }
    } else if resolver.is_inflight(target_hp) {
        Ok(None)
    } else {
        Err(format!(
            "resolve node address {}: DNS resolution failed",
            target_hp.format_uri()
        ))
    }
}

impl Daemon {
    // A1b. Pump active daemon-side `node use` bootstrap sync (zero duplicate WG tunnel!)
    pub(super) fn pump_pending_node_use(&mut self, did_work: &mut bool) {
        let Some(mut pnu) = self.pending_node_use.take() else {
            return;
        };
        let mut finished: Option<CtlResponse> = None;
        if pnu.sess.is_none() {
            if Instant::now() >= pnu.deadline {
                finished = Some(CtlResponse::Err {
                    msg: format!(
                        "resolve node address {}: timed out",
                        pnu.target_hp.format_uri()
                    ),
                });
            } else {
                match start_node_use_session(
                    &pnu.target_hp,
                    pnu.node_wg,
                    self.wg_priv,
                    self.device_id,
                    &mut self.resolver,
                    &mut self.client_sess,
                    &mut self.client_sync_inflight,
                    &mut self.direct_mgr,
                ) {
                    Ok(Some(sess)) => {
                        *did_work = true;
                        pnu.sess = Some(sess);
                    }
                    Ok(None) => {}
                    Err(msg) => finished = Some(CtlResponse::Err { msg }),
                }
            }
        }
        if finished.is_none() {
            if let Some(ref mut sess) = pnu.sess {
                *did_work = true;
                if Instant::now() >= pnu.deadline {
                    self.resolver.note_connect_failed(&pnu.target_hp);
                    let msg = if sess.peer_auth.is_none() {
                        "no answer from node: check that the address and WireGuard key are right, or this device may not be in the recovered ledger (join again if needed)".to_string()
                    } else {
                        "timed out syncing ledger from node".to_string()
                    };
                    finished = Some(CtlResponse::Err { msg });
                } else {
                    match sess.pump(self.paxos.state.network, self.device_id, &self.dev_sk) {
                        Ok(frames) => {
                            if sess.is_ready() && pnu.sync_req.is_none() {
                                let from = pnu.chain.len() as u64;
                                let r = sess.alloc_req();
                                if sess
                                    .send_frame(&FabricFrame::Sync { req: r, from, wait: 0 })
                                    .is_ok()
                                {
                                    sess.flush_tx();
                                    pnu.sync_req = Some(r);
                                } else {
                                    finished = Some(CtlResponse::Err {
                                        msg: "failed to send Sync to node".into(),
                                    });
                                }
                            }
                            for f in frames {
                                match f {
                                    FabricFrame::Synced {
                                        req,
                                        height,
                                        blocks,
                                        ..
                                    } if Some(req) == pnu.sync_req => {
                                        pnu.sync_req = None;
                                        for cb in blocks {
                                            pnu.chain.push((cb.block, cb.cert));
                                        }
                                        if (pnu.chain.len() as u64) > height {
                                            let node_auth = sess.peer_auth.clone().unwrap();
                                            let binding = export_auth_binding(&sess.tls);
                                            let res = binding
                                                .map_err(|e| format!("export auth binding: {e}"))
                                                .and_then(|b| {
                                                    let peer_state = replay_chain(&pnu.chain)
                                                        .map_err(|e| {
                                                            format!("remote ledger invalid: {e}")
                                                        })?;
                                                    if peer_state.network
                                                        != self.paxos.state.network
                                                    {
                                                        return Err("remote node belongs to a different network".into());
                                                    }
                                                    verify_deferred_node_auth(
                                                        &node_auth,
                                                        &b,
                                                        &pnu.node_wg,
                                                        &peer_state,
                                                    )
                                                    .map_err(|e| {
                                                        format!(
                                                            "remote node Auth verification failed: {e}"
                                                        )
                                                    })?;
                                                    self.paxos
                                                        .compare_and_switch(&pnu.chain)
                                                        .map_err(|e| format!("switch branch: {e}"))
                                                });
                                            match res {
                                                Ok(SwitchResult::Switched { .. }) => {
                                                    // Do not force freshness.last_current here; let majority-of-nodes freshness update it (protocol 2.3).
                                                    reconcile_data_peers(
                                                        self.device_id,
                                                        &self.paxos.state,
                                                        &mut self.data_wg,
                                                        &mut self.psk_mgr,
                                                        &mut self.filter,
                                                        &mut self.direct_mgr,
                                                        &mut self.peer_wg_by_id,
                                                        &mut self.peer_id_by_wg,
                                                        &mut self.psk_needed,
                                                    );
                                                    reconcile_os_routes(
                                                        &mut self.tun,
                                                        &self.paxos.state,
                                                        &self.peer_wg_by_id,
                                                        &mut self.installed_routes,
                                                        &mut self.warned_routes,
                                                    );
                                                    println!(
                                                        "switched to recovered chain at height {}",
                                                        self.paxos.state.height
                                                    );
                                                    finished = Some(CtlResponse::Ok {
                                                        msg: format!(
                                                            "switched to recovered chain at height {}",
                                                            self.paxos.state.height
                                                        ),
                                                    });
                                                }
                                                Ok(SwitchResult::KeptOurs) => {
                                                    finished = Some(CtlResponse::Ok {
                                                        msg: format!(
                                                            "local chain (height {}) is already current",
                                                            self.paxos.state.height
                                                        ),
                                                    });
                                                }
                                                Ok(SwitchResult::Fork) => {
                                                    finished = Some(CtlResponse::Err {
                                                        msg: "ledger fork detected; manual recovery required"
                                                            .into(),
                                                    });
                                                }
                                                Err(msg) => {
                                                    finished = Some(CtlResponse::Err { msg });
                                                }
                                            }
                                            break;
                                        }
                                    }
                                    FabricFrame::Error { req, msg, .. }
                                        if Some(req) == pnu.sync_req || req == 0 =>
                                    {
                                        finished = Some(CtlResponse::Err {
                                            msg: format!("node rejected sync: {msg}"),
                                        });
                                        break;
                                    }
                                    _ => {}
                                }
                            }
                        }
                        Err(e) => {
                            self.resolver.note_connect_failed(&pnu.target_hp);
                            finished = Some(CtlResponse::Err {
                                msg: format!("node connection failed: {e}"),
                            });
                        }
                    }
                }
            }
        }
        if let Some(resp) = finished {
            if let Some(mut sess) = pnu.sess {
                let mut no_relay = None;
                sess.close_clean(&mut no_relay);
            }
            write_ctl_response(pnu.stream, &resp);
        } else {
            self.pending_node_use = Some(pnu);
        }
    }

    // C. Non-node device: maintain control tunnel session rotating across Root.nodes
    pub(super) fn pump_client_control(&mut self, now: i64, my_blind: &Option<HostPort>, did_work: &mut bool) {
        if self.client_sess.is_none()
            && !self
                .pending_node_use
                .as_ref()
                .is_some_and(|pnu| pnu.sess.is_some())
            && !self.paxos.state.root.nodes.is_empty()
        {
            let n = self.paxos.state.root.nodes.len();
            let node_entry = &self.paxos.state.root.nodes[self.client_node_idx % n];
            self.client_node_idx = self.client_node_idx.wrapping_add(1);
            if let Some(node_dev) = self.paxos.state.devices.get(&node_entry.device) {
                if let Some(addr) = self.resolver.resolve(&node_entry.address) {
                    if let Ok(sess) = ClientControlSession::connect(
                        self.wg_priv,
                        control_device_ip(self.device_id),
                        control_device_ip(node_entry.device),
                        addr,
                        node_dev.wireguard,
                        false,
                    ) {
                        self.client_sess = Some((node_entry.device, sess, Instant::now()));
                        self.client_sync_inflight = None;
                    } else {
                        self.resolver.note_connect_failed(&node_entry.address);
                    }
                }
            }
        }

        let wait = self.sync_wait_secs();
        let mut drop_sess = false;
        if let Some((node_id, sess, connected_at)) = self.client_sess.as_mut() {
            let node_id = *node_id;
            let connected_at = *connected_at;
            let client_pump_res = {
                let b_opt = self
                    .client_blind_hp
                    .as_ref()
                    .and_then(|hp| self.blind_conns.get_mut(hp))
                    .filter(|rc| rc.is_confirmed());
                sess.pump_via(self.paxos.state.network, self.device_id, &self.dev_sk, b_opt)
            };
            match client_pump_res {
                Ok(frames) => {
                    if !frames.is_empty() {
                        *did_work = true;
                    }
                    if sess.peer_auth.is_some() {
                        if sess.verify_node_auth(node_id, &self.paxos.state).is_err() {
                            drop_sess = true;
                        }
                        if !drop_sess && sess.is_ready() {
                            if let Ok((rtag, rkey)) = sess.reflex_key(&self.paxos.state.network) {
                                if self.direct_mgr.set_reflex_session(sess.remote_udp, rtag, rkey) {
                                    if let Some((node_udp, probe)) =
                                        self.direct_mgr.poll_reflex_probe()
                                    {
                                        let _ = self.data_udp.send_to(&probe, node_udp);
                                    }
                                    self.last_direct_poll =
                                        Instant::now() - Duration::from_secs(1);
                                }
                            }
                        }
                        if !drop_sess && self.client_sync_inflight.is_none() {
                            let req = sess.alloc_req();
                            let _ = sess.send_frame(&FabricFrame::Sync {
                                req,
                                from: self.paxos.state.height + 1,
                                wait,
                            });
                            sess.flush_tx();
                            self.client_sync_inflight =
                                Some((req, Instant::now() + sess.sync_timeout(wait as u64)));
                        }
                    } else if sess.connect_timed_out(connected_at) {
                        drop_sess = true;
                    }

                    let mut client_outbox: Vec<OutboundAction> = Vec::new();
                    if !drop_sess && sess.peer_auth.is_some() {
                        for f in frames {
                            match f {
                                FabricFrame::Synced { req, height, head, blocks, .. } => {
                                    if self.client_sync_inflight.is_some_and(|(r, _)| r == req) {
                                        self.client_sync_inflight = None;
                                    }
                                    let mut applied_any = false;
                                    let mut need_full_resync = false;
                                    if !blocks.is_empty() && blocks[0].block.header.height == 0 {
                                        let candidate: Vec<(Block, Option<Certificate>)> =
                                            blocks.into_iter().map(|cb| (cb.block, cb.cert)).collect();
                                        if let Ok(SwitchResult::Switched { .. }) =
                                            self.paxos.compare_and_switch(&candidate)
                                        {
                                            self.freshness.clear_acks();
                                            applied_any = true;
                                        }
                                    } else {
                                        for cb in blocks {
                                            match self.paxos.handle_commit(crate::types::Commit {
                                                block: cb.block,
                                                cert: cb.cert,
                                            }) {
                                                Ok(_) => applied_any = true,
                                                Err(_) => {
                                                    need_full_resync = true;
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                    if need_full_resync {
                                        let r = sess.alloc_req();
                                        let _ = sess.send_frame(&FabricFrame::Sync {
                                            req: r,
                                            from: 0,
                                            wait: 0,
                                        });
                                        self.client_sync_inflight =
                                            Some((r, Instant::now() + Duration::from_secs(10)));
                                    }
                                    if applied_any {
                                        println!("synced to block {}", self.paxos.state.height);
                                        reconcile_data_peers(
                                            self.device_id,
                                            &self.paxos.state,
                                            &mut self.data_wg,
                                            &mut self.psk_mgr,
                                            &mut self.filter,
                                            &mut self.direct_mgr,
                                            &mut self.peer_wg_by_id,
                                            &mut self.peer_id_by_wg,
                                            &mut self.psk_needed,
                                        );
                                        reconcile_os_routes(
                                            &mut self.tun,
                                            &self.paxos.state,
                                            &self.peer_wg_by_id,
                                            &mut self.installed_routes,
                                            &mut self.warned_routes,
                                        );
                                    }
                                    if self.freshness.record_reply(
                                        node_id,
                                        now,
                                        height,
                                        head,
                                        false,
                                        &self.paxos.chain,
                                        &self.paxos.state,
                                    ) && self.freshness.last_current - self.last_current_flushed >= 30
                                    {
                                        let _ = self
                                            .paxos
                                            .store
                                            .set_last_current(self.freshness.last_current);
                                        self.last_current_flushed = self.freshness.last_current;
                                    }
                                }
                                FabricFrame::Deliver { from, payload } => {
                                    let my_cands = gather_local_candidates(
                                        self.data_udp_port,
                                        self.direct_mgr.reflex_addr.as_ref(),
                                        &self.tun.name,
                                    );
                                    handle_peer_payload(
                                        from,
                                        &payload,
                                        &self.paxos.state,
                                        &mut self.psk_mgr,
                                        &mut self.psk_needed,
                                        &mut self.data_wg,
                                        &mut self.direct_mgr,
                                        &my_cands,
                                        &self.peer_wg_by_id,
                                        &mut self.peer_via,
                                        node_id,
                                        my_blind.clone(),
                                        now,
                                        &mut client_outbox,
                                    );
                                }
                                FabricFrame::Relay { peer: from, packet } => {
                                    handle_inbound_data_wg(
                                        from,
                                        &packet,
                                        &mut self.data_wg,
                                        &mut self.filter,
                                        &mut self.tun,
                                        &self.peer_id_by_wg,
                                        &mut self.psk_mgr,
                                        now,
                                        &mut client_outbox,
                                    );
                                }
                                FabricFrame::Submitted { req, height, .. } => {
                                    if let Some((stream, _)) =
                                        self.pending_client_submits.remove(&req)
                                    {
                                        if self.paxos.state.height >= height {
                                            write_ctl_response(
                                                stream,
                                                &CtlResponse::Ok {
                                                    msg: format!("committed at height {height}"),
                                                },
                                            );
                                        } else {
                                            self.waiting_sync_submits.push((
                                                stream,
                                                height,
                                                Instant::now() + Duration::from_secs(3),
                                            ));
                                        }
                                    }
                                }
                                FabricFrame::Ok { req } => {
                                    self.inflight_offer_reqs.remove(&req);
                                }
                                FabricFrame::Error { req, code, msg } => {
                                    if let Some((stream, _)) =
                                        self.pending_client_submits.remove(&req)
                                    {
                                        write_ctl_response(
                                            stream,
                                            &CtlResponse::Err {
                                                msg: format!("node refused entry ({code}): {msg}"),
                                            },
                                        );
                                    }
                                    if let Some(pid) = self.inflight_offer_reqs.remove(&req) {
                                        if code == ErrorCode::Offline as u16 {
                                            self.psk_mgr.cancel_pending_offer(pid, now);
                                        }
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                    // Flush all replies produced from Deliver / Relay directly on `sess`!
                    if !client_outbox.is_empty() {
                        for act in client_outbox {
                            match act {
                                OutboundAction::SendPeer { to, payload } => {
                                    let r = sess.alloc_req();
                                    let _ = sess.send_frame(&FabricFrame::Send {
                                        req: r,
                                        to,
                                        from: 0,
                                        payload: payload.to_bytes(),
                                    });
                                }
                                OutboundAction::SendRelay { to, packet } => {
                                    sess.send_relay_frame(&FabricFrame::Relay { peer: to, packet });
                                }
                            }
                        }
                        let b_opt = self
                            .client_blind_hp
                            .as_ref()
                            .and_then(|hp| self.blind_conns.get_mut(hp))
                            .filter(|rc| rc.is_confirmed());
                        sess.flush_tx_via(b_opt);
                    }
                    if self.client_sync_inflight.is_some_and(|(_, dl)| Instant::now() > dl) {
                        drop_sess = true;
                    }
                }
                Err(_) => drop_sess = true,
            }
        }
        if drop_sess {
            if let Some((dropped_nid, _, _)) = self.client_sess.take() {
                if let Some(ne) = self
                    .paxos
                    .state
                    .root
                    .nodes
                    .iter()
                    .find(|n| n.device == dropped_nid)
                {
                    self.resolver.note_connect_failed(&ne.address);
                }
            }
            self.client_sync_inflight = None;
            self.direct_mgr.clear_reflex_session();
            for (_, (stream, _)) in std::mem::take(&mut self.pending_client_submits) {
                write_ctl_response(
                    stream,
                    &CtlResponse::Err {
                        msg: "lost connection to node before commit".into(),
                    },
                );
            }
        }
    }

    // Complete client SubmitEntry requests waiting for Sync or timed out
    pub(super) fn pump_client_submit_waiters(&mut self) {
        if !self.pending_client_submits.is_empty() {
            let now_inst = Instant::now();
            let expired: Vec<u32> = self
                .pending_client_submits
                .iter()
                .filter(|(_, (_, dl))| now_inst >= *dl)
                .map(|(&r, _)| r)
                .collect();
            for r in expired {
                if let Some((stream, _)) = self.pending_client_submits.remove(&r) {
                    write_ctl_response(
                        stream,
                        &CtlResponse::Err {
                            msg: "timed out waiting for node to commit entry".into(),
                        },
                    );
                }
            }
        }
        if !self.waiting_sync_submits.is_empty() {
            let now_inst = Instant::now();
            let mut still = Vec::new();
            for (stream, height, dl) in std::mem::take(&mut self.waiting_sync_submits) {
                if self.paxos.state.height >= height || now_inst >= dl {
                    write_ctl_response(
                        stream,
                        &CtlResponse::Ok {
                            msg: format!("committed at height {height}"),
                        },
                    );
                } else {
                    still.push((stream, height, dl));
                }
            }
            self.waiting_sync_submits = still;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use crate::crypto::{SigningKey, generate_x25519};

    #[test]
    fn test_node_use_keeps_client_sess_until_dns_resolves() {
        let sk = SigningKey::from_seed(b"rt-nodeuse-dev");
        let (wg_priv, _) = generate_x25519();
        let (_, node1_wg) = generate_x25519();
        let (_, node2_wg) = generate_x25519();
        let existing_addr: SocketAddr = "127.0.0.1:7777".parse().unwrap();
        let existing_sess = ClientControlSession::connect(
            wg_priv,
            control_device_ip(2),
            control_device_ip(1),
            existing_addr,
            node1_wg,
            false,
        )
        .unwrap();
        let mut client_sess = Some((1u32, existing_sess, Instant::now()));
        let mut client_sync_inflight = Some((1u32, Instant::now() + Duration::from_secs(5)));
        let mut direct_mgr = DirectManager::new([0x42u8; 48], 2, sk);
        let mut resolver = AsyncResolver::new();

        // While DNS for an unknown name is in flight, existing client_sess stays untouched.
        let bad_hp = HostPort::Name {
            name: "node-use-missing.invalid".into(),
            port: 7777,
        };
        let r1 = start_node_use_session(
            &bad_hp,
            node2_wg,
            wg_priv,
            2,
            &mut resolver,
            &mut client_sess,
            &mut client_sync_inflight,
            &mut direct_mgr,
        );
        assert!(matches!(r1, Ok(None)));
        assert!(client_sess.is_some());
        assert!(client_sync_inflight.is_some());

        // Wait for the lookup to fail; failed lookup still leaves existing client_sess untouched.
        let deadline = Instant::now() + Duration::from_secs(5);
        while resolver.is_inflight(&bad_hp) && Instant::now() < deadline {
            resolver.poll_results();
            std::thread::sleep(Duration::from_millis(10));
        }
        let r2 = start_node_use_session(
            &bad_hp,
            node2_wg,
            wg_priv,
            2,
            &mut resolver,
            &mut client_sess,
            &mut client_sync_inflight,
            &mut direct_mgr,
        );
        assert!(r2.is_err());
        assert!(client_sess.is_some());
        assert!(client_sync_inflight.is_some());

        // Once the target address is known, existing client_sess is dropped right before connect.
        let known_hp = HostPort::Ipv4 {
            ip: [127, 0, 0, 1],
            port: 7778,
        };
        let r3 = start_node_use_session(
            &known_hp,
            node2_wg,
            wg_priv,
            2,
            &mut resolver,
            &mut client_sess,
            &mut client_sync_inflight,
            &mut direct_mgr,
        );
        assert!(matches!(r3, Ok(Some(_))));
        assert!(client_sess.is_none());
        assert!(client_sync_inflight.is_none());
    }
}
