//! A device is connected to one node. To the others it opens sessions of its own, for two things:
//! - to ask whether it is current, at least every third of `max_stale`, since only a majority can say so (2.3);
//! - to relay to a device with a higher number that is connected there, when there is no direct path (4.1).
//! Such a session never sends a waiting `Sync`, so it takes nothing over from the main one.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use crate::crypto::Hash;
use crate::direct::gather_local_candidates;
use crate::fabric::FabricFrame;
use crate::paxos::SwitchResult;
use crate::types::{Block, Certificate, CertifiedBlock, HostPort, Via};
use crate::wg::control_device_ip;

use super::{
    ClientControlSession, Daemon, OutboundAction, choose_blind_relay, handle_inbound_data_wg,
    handle_peer_payload, reconcile_data_peers, reconcile_os_routes, send_peer_payload, send_relay_wg,
};

/// A session that is kept for relaying asks this often. That also tells both ends that it still works.
const KEEPALIVE: Duration = Duration::from_secs(20);
/// After a failure: soon, if packets wait for this node or it may just be starting. Otherwise less often.
const RETRY_SOON: Duration = Duration::from_secs(5);
const RETRY: Duration = Duration::from_secs(30);

pub(super) struct OtherNode {
    pub(super) sess: ClientControlSession,
    connected_at: Instant,
    /// The `Sync` without an answer yet: its number, when we asked, and how long we wait.
    asked: Option<(u32, i64, Instant)>,
    last_asked: Option<Instant>,
}

/// The node through which packets for `to` go, if it is not the one we are connected to (4.1).
pub(super) fn relay_node(
    self_id: u32,
    to: u32,
    is_node: bool,
    peer_via: &BTreeMap<u32, Via>,
) -> Option<u32> {
    peer_via.get(&to).map(|v| v.node).filter(|_| is_node || to > self_id)
}

impl Daemon {
    /// Nodes that devices we may have to relay to are connected to.
    fn nodes_to_relay_through(&self, my_blind: &Option<HostPort>) -> BTreeSet<u32> {
        (self.peer_wg_by_id.keys())
            .filter(|&&pid| self.direct_mgr.direct_endpoint(pid).is_none() && self.direct_mgr.in_use(pid))
            .filter(|&&pid| {
                let theirs = self.peer_via.get(&pid).and_then(|v| v.blind.as_ref());
                choose_blind_relay(self.device_id, pid, my_blind.as_ref(), theirs).is_none()
            })
            .filter_map(|&pid| relay_node(self.device_id, pid, false, &self.peer_via))
            .collect()
    }

    pub(super) fn pump_other_nodes(&mut self, now: i64, my_blind: &Option<HostPort>, did_work: &mut bool) {
        // A command may be opening a session to any node, and one key can hold only one tunnel to it.
        if self.pending_node_use.is_some() {
            self.other_nodes.clear();
            return;
        }
        let main = self.client_sess.as_ref().map(|(nid, s, _)| (*nid, s.is_ready()));
        let ask_every = i64::from(self.paxos.state.root.max_stale / 3);
        let relay = self.nodes_to_relay_through(my_blind);
        let nodes: Vec<_> = (self.paxos.state.root.nodes.iter())
            .filter(|n| main.is_none_or(|(nid, _)| nid != n.device))
            .cloned()
            .collect();
        self.other_nodes.retain(|nid, _| nodes.iter().any(|n| n.device == *nid));

        for node in nodes {
            let nid = node.device;
            let due = self.silent_nodes.contains(&nid)
                || (self.freshness.answered(nid)).is_none_or(|t| now < t || now - t >= ask_every);
            let wanted = due || relay.contains(&nid);
            let Some(mut other) = self.other_nodes.remove(&nid) else {
                let wait = self.other_node_retry.get(&nid).is_some_and(|t| Instant::now() < *t);
                if wanted && !wait && main.is_some_and(|(_, ready)| ready) {
                    self.open_other_node(nid, &node.address);
                }
                continue;
            };
            if other.asked.is_none() && !wanted {
                other.sess.close_quickly();
                continue;
            }
            let mut outbox = Vec::new();
            let works = self.pump_other_node(nid, &mut other, due, now, my_blind, &mut outbox, did_work);
            if works {
                self.other_nodes.insert(nid, other);
            } else {
                self.resolver.note_connect_failed(&node.address);
                let first = self.silent_nodes.insert(nid);
                let wait = if first || relay.contains(&nid) { RETRY_SOON } else { RETRY };
                self.other_node_retry.insert(nid, Instant::now() + wait);
            }
            for act in outbox {
                match act {
                    OutboundAction::SendPeer { to, payload } => {
                        send_peer_payload(
                            to,
                            &payload,
                            false,
                            self.device_id,
                            &mut self.node_sessions,
                            &mut self.peer_node_conns,
                            &mut self.client_sess,
                        );
                    }
                    OutboundAction::SendRelay { to, packet } => self.relay_wg(to, packet, false),
                }
            }
        }
    }

    fn open_other_node(&mut self, nid: u32, address: &HostPort) {
        let Some(wg) = self.paxos.state.devices.get(&nid).map(|d| d.wireguard) else {
            return;
        };
        let Some(addr) = self.resolver.resolve(address) else {
            return;
        };
        let (own, its) = (control_device_ip(self.device_id), control_device_ip(nid));
        match ClientControlSession::connect(self.wg_priv, own, its, addr, wg, false) {
            Ok(sess) => {
                let connected_at = Instant::now();
                let other = OtherNode { sess, connected_at, asked: None, last_asked: None };
                self.other_nodes.insert(nid, other);
            }
            Err(_) => {
                self.other_node_retry.insert(nid, Instant::now() + RETRY);
            }
        }
    }

    /// Returns whether the session still works.
    #[allow(clippy::too_many_arguments)]
    fn pump_other_node(
        &mut self,
        nid: u32,
        other: &mut OtherNode,
        due: bool,
        now: i64,
        my_blind: &Option<HostPort>,
        outbox: &mut Vec<OutboundAction>,
        did_work: &mut bool,
    ) -> bool {
        let blind = (self.client_blind_hp.as_ref())
            .and_then(|hp| self.blind_conns.get_mut(hp))
            .filter(|rc| rc.is_confirmed());
        let network = self.paxos.state.network;
        let Ok(frames) = other.sess.pump_via(network, self.device_id, &self.dev_sk, blind) else {
            return false;
        };
        *did_work |= !frames.is_empty();
        if other.sess.peer_auth.is_none() {
            return !other.sess.connect_timed_out(other.connected_at);
        }
        if other.sess.verify_node_auth(nid, &self.paxos.state).is_err() {
            return false;
        }
        for f in frames {
            match f {
                FabricFrame::Synced { req, height, head, blocks, .. } => {
                    let Some((_, asked_at, _)) = other.asked.take_if(|(r, _, _)| *r == req) else {
                        continue;
                    };
                    if self.on_synced(nid, asked_at, height, head, blocks) {
                        self.ask_other_node(other, 0, now);
                    }
                }
                FabricFrame::Error { req, .. } => {
                    other.asked.take_if(|(r, _, _)| *r == req);
                }
                FabricFrame::Deliver { from, payload } => {
                    let cands = gather_local_candidates(
                        self.data_udp_port,
                        self.direct_mgr.reflex_addr.as_ref(),
                        &self.tun.name,
                    );
                    let main = self.client_sess.as_ref().map(|(nid, _, _)| *nid).unwrap_or(0);
                    handle_peer_payload(
                        from,
                        &payload,
                        &self.paxos.state,
                        &mut self.psk_mgr,
                        &mut self.psk_needed,
                        &mut self.data_wg,
                        &mut self.direct_mgr,
                        &cands,
                        &self.peer_wg_by_id,
                        &mut self.peer_via,
                        main,
                        my_blind.clone(),
                        now,
                        outbox,
                    );
                }
                FabricFrame::Relay { peer: from, packet } => handle_inbound_data_wg(
                    from,
                    &packet,
                    &mut self.data_wg,
                    &mut self.filter,
                    &mut self.tun,
                    &self.peer_id_by_wg,
                    &mut self.psk_mgr,
                    now,
                    outbox,
                ),
                _ => {}
            }
        }
        // `due` is from before these answers. A node that answers "busy" is asked again a little later.
        let pause = if due { Duration::from_secs(10) } else { KEEPALIVE };
        if other.sess.is_ready()
            && other.asked.is_none()
            && other.last_asked.is_none_or(|t| t.elapsed() >= pause)
        {
            self.ask_other_node(other, self.paxos.state.height + 1, now);
        }
        other.asked.is_none_or(|(_, _, until)| Instant::now() <= until)
    }

    fn ask_other_node(&mut self, other: &mut OtherNode, from: u64, now: i64) {
        let req = other.sess.alloc_req();
        let _ = other.sess.send_frame(&FabricFrame::Sync { req, from, wait: 0 });
        let blind = (self.client_blind_hp.as_ref())
            .and_then(|hp| self.blind_conns.get_mut(hp))
            .filter(|rc| rc.is_confirmed());
        other.sess.flush_tx_via(blind);
        let wait = other.sess.sync_timeout(if from == 0 { 10 } else { 0 });
        other.asked = Some((req, now, Instant::now() + wait));
        other.last_asked = Some(Instant::now());
    }

    /// Take over what a node answered to our `Sync`. Returns whether it is on another branch, so that all
    /// its blocks are needed to decide.
    pub(super) fn on_synced(
        &mut self,
        node: u32,
        asked_at: i64,
        height: u64,
        head: Hash,
        blocks: Vec<CertifiedBlock>,
    ) -> bool {
        self.silent_nodes.remove(&node);
        let mut applied_any = false;
        let mut need_all = false;
        if !blocks.is_empty() && blocks[0].block.header.height == 0 {
            let candidate: Vec<(Block, Option<Certificate>)> =
                blocks.into_iter().map(|cb| (cb.block, cb.cert)).collect();
            if let Ok(SwitchResult::Switched { .. }) = self.paxos.compare_and_switch(&candidate) {
                self.freshness.clear_acks();
                applied_any = true;
            }
        } else {
            for cb in blocks {
                let commit = crate::types::Commit { block: cb.block, cert: cb.cert };
                if self.paxos.handle_commit(commit).is_err() {
                    need_all = true;
                    break;
                }
                applied_any = true;
            }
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
        let (chain, state) = (&self.paxos.chain, &self.paxos.state);
        if self.freshness.record_reply(node, asked_at, height, head, false, chain, state)
            && self.freshness.last_current - self.last_current_flushed >= 30
        {
            let _ = self.paxos.store.set_last_current(self.freshness.last_current);
            self.last_current_flushed = self.freshness.last_current;
        }
        need_all
    }

    /// Send a WireGuard packet to `to` through a node.
    pub(super) fn relay_wg(&mut self, to: u32, packet: Vec<u8>, is_node: bool) {
        send_relay_wg(
            to,
            packet,
            is_node,
            self.device_id,
            relay_node(self.device_id, to, is_node, &self.peer_via),
            &mut self.node_sessions,
            &mut self.peer_node_conns,
            &mut self.client_sess,
            &mut self.other_nodes,
            self.node_ctrl_net.as_mut(),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_node_of_the_higher_numbered_device_relays() {
        let via = |node| Via { node, blind: None };
        let peer_via = BTreeMap::from([(3, via(1)), (7, via(2))]);
        assert_eq!(relay_node(5, 7, false, &peer_via), Some(2));
        assert_eq!(relay_node(5, 3, false, &peer_via), None, "through our own node, where #3 comes to");
        assert_eq!(relay_node(5, 9, false, &peer_via), None, "nothing known about #9 yet");
        // A node has a session to every other node anyway.
        assert_eq!(relay_node(5, 3, true, &peer_via), Some(1));
    }
}
