//! In an app on a phone, ento falls silent when nothing uses the network: every packet, also one that comes in,
//! wakes up the phone and its radio. It says goodbye to the nodes, so nobody can reach the phone then. The first
//! packet from one of the phone's apps connects it again, and waits for that.

use std::collections::VecDeque;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::direct::UNUSED_SECS;
use crate::host::Host;
use crate::sys::{self, Interest};

use super::{ClientControlSession, Daemon, NETWORK_CHANGED};

/// Packets that wait for the connection after a sleep, at most.
pub(super) const MAX_HELD: usize = 64;
/// They wait this long at most. Afterwards they go the usual way, which may lose them.
const HOLD: Duration = Duration::from_secs(8);

/// So long the sessions to nodes stay after the goodbye. Without the last answers, a node would try again and again,
/// for a minute and a half, to reach the phone.
const LEAVE: Duration = Duration::from_secs(12);

static WAKER: Mutex<Option<sys::Waker>> = Mutex::new(None);

/// Ends the wait of the running `run_provided`.
pub(super) fn wake() {
    if let Some(waker) = WAKER.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
        waker.wake();
    }
}

pub(super) struct PowerSaving {
    host: Arc<dyn Host>,
    pub(super) wake_up: sys::WakeUp,
    pub(super) asleep: bool,
    last_use: (Instant, Duration),
    hold_until: Option<Instant>,
    pub(super) held: VecDeque<Vec<u8>>,
    /// Sessions that end, and when we forget them.
    leaving: Vec<(ClientControlSession, Instant)>,
}

impl PowerSaving {
    pub(super) fn new(host: Arc<dyn Host>) -> Result<Self, String> {
        let (waker, wake_up) = sys::wake_pair().map_err(|e| format!("wake-up: {e}"))?;
        *WAKER.lock().unwrap_or_else(|e| e.into_inner()) = Some(waker);
        let last_use = (Instant::now(), sys::time_suspended());
        Ok(Self {
            host,
            wake_up,
            asleep: false,
            last_use,
            hold_until: None,
            held: VecDeque::new(),
            leaving: Vec::new(),
        })
    }

    pub(super) fn used(&mut self) {
        self.last_use = (Instant::now(), sys::time_suspended());
    }

    /// `Instant` stands still while the phone sleeps.
    pub(super) fn unused(&self) -> Duration {
        self.last_use.0.elapsed() + sys::time_suspended().saturating_sub(self.last_use.1)
    }

    /// Whether packets still have to wait after a sleep.
    pub(super) fn holds(&mut self, connected: bool) -> bool {
        if connected || self.hold_until.is_some_and(|t| Instant::now() >= t) {
            self.hold_until = None;
        }
        self.hold_until.is_some()
    }
}

impl Daemon {
    /// Falls asleep or wakes up if it is time to, and returns whether ento sleeps.
    pub(super) fn sleeps(&mut self, is_node: bool) -> bool {
        let busy = is_node
            || self.pending_node_use.is_some()
            || self.pending_proposal.is_some()
            || !self.submit_queue.is_empty()
            || !self.pending_client_submits.is_empty();
        let Some(power) = self.power.as_mut() else { return false };
        power.wake_up.clear();
        if !power.asleep {
            if busy || power.unused() < Duration::from_secs(UNUSED_SECS) {
                return false;
            }
            if power.host.external_power() {
                power.used();
                return false;
            }
            println!("nothing uses the network: silent until something does");
            power.asleep = true;
            let others = std::mem::take(&mut self.other_nodes).into_values().map(|o| o.sess);
            for mut sess in self.client_sess.take().map(|(_, sess, _)| sess).into_iter().chain(others) {
                sess.close_quickly();
                power.leaving.push((sess, Instant::now() + LEAVE));
            }
            self.client_sync_inflight = None;
            self.blind_conns.clear();
            self.direct_mgr.sleep();
            NETWORK_CHANGED.store(false, Ordering::SeqCst);
            return true;
        }
        power.leaving.retain(|(_, until)| Instant::now() < *until);
        for (sess, _) in &mut power.leaving {
            let _ = sess.pump(self.paxos.state.network, self.device_id, &self.dev_sk);
        }
        let plugged_in = NETWORK_CHANGED.swap(false, Ordering::SeqCst) && power.host.external_power();
        if !busy && !plugged_in && !self.packet_to_send() {
            return true;
        }
        if let Some(power) = self.power.as_mut() {
            power.asleep = false;
            power.leaving.clear();
            power.used();
            power.hold_until = Some(Instant::now() + HOLD);
        }
        println!("in use again");
        // Whatever came meanwhile is old.
        while self.data_udp.recv_from(&mut self.udp_buf).is_ok() {}
        self.other_node_retry.clear();
        self.suspended = sys::time_suspended();
        self.direct_mgr.on_network_change();
        false
    }

    /// Whether an app of the phone sent something to a device. Such packets are kept, and DNS is answered.
    fn packet_to_send(&mut self) -> bool {
        if let Some(power) = self.power.as_mut() {
            power.hold_until = Some(Instant::now() + HOLD);
        }
        let now = super::now_unix();
        self.pump_tun_outbound(false, now, &None, &mut false);
        self.power.as_ref().is_some_and(|p| !p.held.is_empty())
    }

    /// Only the phone's own apps, the ento app and DNS answers for them end this.
    pub(super) fn wait_asleep(&self) {
        let mut sources = vec![
            (self.tun.source(), Interest::Read),
            (sys::source_of(&self.ctl_listener), Interest::Read),
        ];
        sources.extend(self.power.iter().map(|p| (p.wake_up.source(), Interest::Read)));
        sources.extend(self.tunnel_dns.iter().map(|d| (d.source(), Interest::Read)));
        let leaving = self.power.iter().flat_map(|p| &p.leaving);
        sources.extend(leaving.map(|(sess, _)| (sess.source(), Interest::Read)));
        let busy = self.power.as_ref().is_some_and(|p| !p.leaving.is_empty());
        sys::wait(&sources, if busy { 250 } else { 60_000 });
    }
}
