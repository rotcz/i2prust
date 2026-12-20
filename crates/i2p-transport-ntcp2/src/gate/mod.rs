//! Admission control for inbound handshakes.
//!
//! Live86 and live87 measured roughly 660 inbound `SessionRequest`s per minute,
//! about 11 per second, arriving from a very wide set of peers: a public router
//! coming back from a restart absorbs the whole network's sweep, and every
//! stalled handshake keeps a socket, a task, and as much as a 3 s `e1` read
//! waiting (see `session::HANDSHAKE_E1_TIMEOUT`). Two modest limits bound that
//! phase without altering protocol behaviour:
//!
//! - at most [`MAX_CONCURRENT_HANDSHAKES`] inbound handshakes may be in flight,
//!   so a burst of stalled peers cannot exhaust the accept loop;
//! - at most [`IP_MAX_ATTEMPTS`] attempts may come from one source IP inside
//!   [`IP_ATTEMPT_WINDOW`], on top of the one-in-flight-per-IP rule that the
//!   wire convention already expects.
//!
//! A slot is taken in the accept loop and released the moment the session is
//! established, not at termination, so a peer may re-dial while an older
//! session from the same IP is still alive; dropping the slot on any handshake
//! error path releases it too, leaving no cleanup code in the caller.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The greatest number of inbound NTCP2 handshakes allowed in flight at once.
///
/// The figure was chosen against measured load: about 11 handshakes per second,
/// of which roughly 25 percent stall for the full 3 s `e1` window, holding
/// about 8 slots on average and about 25 at 100 per second. A ceiling of 128
/// leaves a 5x margin for a storm of re-dials while still bounding a flood.
pub(crate) const MAX_CONCURRENT_HANDSHAKES: usize = 128;

/// The number of handshake attempts one IP may make inside
/// [`IP_ATTEMPT_WINDOW`].
///
/// A healthy peer re-dials at most a few times in a minute, typically to
/// replace a session after a restart, whereas the noisiest source observed in
/// live86 made 14 attempts across five minutes.
pub(crate) const IP_MAX_ATTEMPTS: u32 = 6;

/// The sliding window over which [`IP_MAX_ATTEMPTS`] is counted.
pub(crate) const IP_ATTEMPT_WINDOW: Duration = Duration::from_secs(60);

/// The upper bound on tracked source IPs; once the table grows past this, it is
/// pruned on insert, since a sweep of unique addresses would otherwise grow it
/// without end.
const IP_TABLE_MAX: usize = 4096;

/// The reason the gate refused an inbound connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reject {
    /// The IP already has a handshake in flight, the one-in-flight-per-IP rule of
    /// the wire convention refusing a second.
    Duplicate,
    /// The ceiling of [`MAX_CONCURRENT_HANDSHAKES`] has been reached.
    Busy,
    /// More than [`IP_MAX_ATTEMPTS`] attempts have arrived from this IP inside
    /// [`IP_ATTEMPT_WINDOW`].
    IpThrottled,
}

struct IpEntry {
    /// Handshakes in flight from this IP, normally either 0 or 1.
    active: u32,
    /// Attempts begun inside the current window.
    attempts: u32,
    /// The instant at which the current window began.
    window_start: Instant,
}

struct GateState {
    active: usize,
    per_ip: HashMap<IpAddr, IpEntry>,
}

/// The admission gate for inbound handshakes, cheap to clone through [`Arc`];
/// one instance belongs to the accept loop of a listener.
pub(crate) struct InboundGate {
    state: Mutex<GateState>,
}

impl InboundGate {
    pub(crate) fn new() -> Self {
        Self {
            state: Mutex::new(GateState {
                active: 0,
                per_ip: HashMap::new(),
            }),
        }
    }

    /// Attempts to admit one inbound handshake from `ip`.
    ///
    /// On success the returned [`InboundSlot`] must be kept alive for the whole
    /// handshake; releasing it early when the session is established, or simply
    /// dropping it, is equivalent and idempotent.
    pub(crate) fn try_enter(self: &Arc<Self>, ip: IpAddr) -> Result<InboundSlot, Reject> {
        self.try_enter_at(ip, Instant::now())
    }

    /// [`Self::try_enter`] with an explicit clock, so unit tests may move time by hand.
    fn try_enter_at(self: &Arc<Self>, ip: IpAddr, now: Instant) -> Result<InboundSlot, Reject> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.active >= MAX_CONCURRENT_HANDSHAKES {
            return Err(Reject::Busy);
        }
        if state.per_ip.len() >= IP_TABLE_MAX {
            let window = IP_ATTEMPT_WINDOW;
            state
                .per_ip
                .retain(|_, e| e.active > 0 || now.duration_since(e.window_start) < window);
        }
        let entry = state.per_ip.entry(ip).or_insert(IpEntry {
            active: 0,
            attempts: 0,
            window_start: now,
        });
        if entry.active > 0 {
            return Err(Reject::Duplicate);
        }
        if now.duration_since(entry.window_start) >= IP_ATTEMPT_WINDOW {
            entry.window_start = now;
            entry.attempts = 0;
        }
        if entry.attempts >= IP_MAX_ATTEMPTS {
            return Err(Reject::IpThrottled);
        }
        entry.active += 1;
        entry.attempts += 1;
        state.active += 1;
        Ok(InboundSlot {
            gate: Arc::clone(self),
            ip,
            released: false,
        })
    }

    fn leave(&self, ip: IpAddr) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.active = state.active.saturating_sub(1);
        if let Some(entry) = state.per_ip.get_mut(&ip) {
            entry.active = entry.active.saturating_sub(1);
            // The entry and its attempt counter deliberately outlive the handshake, so
            // that a peer cannot wipe its budget clean simply by reconnecting; entries are
            // pruned on insert once their window has expired.
        }
    }

    /// The number of handshakes currently in flight, for diagnostics and tests.
    pub(crate) fn active(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .active
    }
}

/// One admitted inbound handshake, which releases its slot when dropped.
pub(crate) struct InboundSlot {
    gate: Arc<InboundGate>,
    ip: IpAddr,
    released: bool,
}

impl InboundSlot {
    /// Releases the slot early because the session is established and the peer may
    /// now re-dial; calling this more than once is harmless.
    pub(crate) fn release(&mut self) {
        if !self.released {
            self.released = true;
            self.gate.leave(self.ip);
        }
    }
}

impl Drop for InboundSlot {
    fn drop(&mut self) {
        self.release();
    }
}

impl std::fmt::Debug for InboundSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InboundSlot")
            .field("ip", &self.ip)
            .field("released", &self.released)
            .finish()
    }
}

#[cfg(test)]
mod tests;
