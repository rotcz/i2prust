//! The Router Context is the central and abiding state of the I2P router, the
//! shared place where every other mechanism keeps what it cannot afford to
//! forget.
//!
//! It manages the router keys (identity, signing and encryption), the router
//! state as it passes from starting through running and shutting down to
//! stopped, the uptime, a live reference to the configuration, the active
//! NTCP2 and SSU2 sessions, and the delivery and deduplication of inbound
//! messages.

use anyhow::Result;
use i2p_config::Config;
use i2p_core::identity::IdentityEx;
use i2p_core::router_info::Congestion;
use i2p_core::RouterInfo;
use i2p_crypto::keys::RouterKeys;
use i2p_i2np::msg::{now_ms, I2npEnvelope, I2npMessage};
use i2p_transport_ntcp2::I2npOutbound;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex as StdMutex;
use std::sync::RwLock as StdRwLock;
use std::{
    collections::{HashMap, HashSet, VecDeque},
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::sync::{broadcast, mpsc, Mutex};
use tracing::debug;

use crate::bandwidth::SendClass;
use crate::tunnel::PoolId;

/// Priority class for blocking crypto offload.
///
/// Separate semaphores guarantee that a burst of foreign transit build
/// decryptions (`Transit`) can never starve our own client garlic decryption
/// and encryption, our outbound multi-cell layering, or our own tunnel builds
/// (`Priority`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CryptoClass {
    Priority,
    Transit,
}

/// Maximum number of concurrent CPU-bound crypto offload jobs for
/// `CryptoClass::Priority`.
pub(crate) fn crypto_offload_concurrency() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(2, 16)
}

/// Maximum number of concurrent CPU-bound crypto offload jobs for
/// `CryptoClass::Transit`; the cap sits below `Priority`, so that a burst of
/// transit work leaves CPU headroom for client traffic and for the Tokio I/O
/// workers.
pub(crate) fn transit_crypto_offload_concurrency() -> usize {
    (crypto_offload_concurrency() / 2).max(1)
}

/// Runs a CPU-heavy cryptographic closure on Tokio's blocking pool under the
/// semaphore for `class`.
///
/// The owned permit is moved inside the `spawn_blocking` closure, so that
/// cancelling the caller future never releases the concurrency slot while the
/// blocking thread is still at work.
pub(crate) async fn run_crypto_blocking_class<F, R>(class: CryptoClass, f: F) -> R
where
    F: FnOnce() -> R + Send + 'static,
    R: Send + 'static,
{
    static PRIORITY_SEM: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> =
        std::sync::OnceLock::new();
    static TRANSIT_SEM: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> =
        std::sync::OnceLock::new();
    let sem = match class {
        CryptoClass::Priority => PRIORITY_SEM
            .get_or_init(|| Arc::new(tokio::sync::Semaphore::new(crypto_offload_concurrency()))),
        CryptoClass::Transit => TRANSIT_SEM.get_or_init(|| {
            Arc::new(tokio::sync::Semaphore::new(
                transit_crypto_offload_concurrency(),
            ))
        }),
    };
    let permit = Arc::clone(sem)
        .acquire_owned()
        .await
        .expect("crypto semaphore never closed");
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        f()
    })
    .await
    .expect("crypto offload task panicked")
}

/// Runs a priority cryptographic closure, belonging to client traffic or to our own
/// tunnel builds, on Tokio's blocking pool.
pub(crate) async fn run_crypto_blocking<F, R>(f: F) -> R
where
    F: FnOnce() -> R + Send + 'static,
    R: Send + 'static,
{
    run_crypto_blocking_class(CryptoClass::Priority, f).await
}

/// Shaper class of a message that had to wait for a dialed session.
///
/// The class is normally chosen by the sender, and a queued message does not carry
/// it. Only this router's own traffic ever enters the dial-on-demand queue --
/// transit cells are refused instead of being queued -- so the message type can
/// decide here: a build request that had to wait for its first hop keeps its
/// priority, and everything else is local.
fn queued_class_of(msg: &I2npOutbound) -> SendClass {
    let ty = match msg {
        I2npOutbound::Auto(m) => &m.msg_type,
        I2npOutbound::Forced { msg, .. } => &msg.msg_type,
    };
    match ty {
        i2p_i2np::msg::I2npMessageType::TunnelBuild
        | i2p_i2np::msg::I2npMessageType::VariableTunnelBuild
        | i2p_i2np::msg::I2npMessageType::ShortTunnelBuild
        | i2p_i2np::msg::I2npMessageType::TunnelBuildReply
        | i2p_i2np::msg::I2npMessageType::VariableTunnelBuildReply
        | i2p_i2np::msg::I2npMessageType::ShortTunnelBuildReply => SendClass::Build,
        _ => SendClass::Local,
    }
}

/// Maximum age of the cached, signed local RouterInfo before it is rebuilt
/// with a fresh timestamp. The NTCP2 m3p2 RouterInfo must carry a timestamp
/// within plus or minus 90 minutes for peers to accept it, and floodfills
/// expire stored RouterInfos, so the copy is regenerated regularly; the
/// reference behaviour republishes it at an interval of about 39 minutes.
const LOCAL_RI_MAX_AGE_MS: u64 = 30 * 60 * 1000;

/// The shortest interval allowed between RouterInfo rebuilds set off by a flapping
/// in-band SSU2 uplink measurement, so that a probe oscillating between two values
/// does not make us republish on every sample.
pub(crate) const PROBED_UPLINK_REPUBLISH_INTERVAL: std::time::Duration =
    std::time::Duration::from_secs(180);

/// Dial-on-demand: how long a queued I2NP message may wait for the session
/// being established, following the reference send-queue time-to-live.
pub const PENDING_SEND_TTL_MS: u64 = 30_000;

/// Outbound-message sink for each registered peer session, the transport's
/// own send queue.
type SessionSink = mpsc::Sender<I2npOutbound>;

/// A transport's own view of one session's send backlog.
///
/// The session channel is drained by the transport's pump into a queue of
/// its own (the SSU2 `send_queue`), so a channel with room in it says
/// nothing about a peer that stopped acknowledging; the transport publishes
/// that queue through this probe. The probe must be cheap and lock-free,
/// because it runs on every outbound-tunnel pick.
pub trait BacklogProbe: Send + Sync {
    fn is_backlogged(&self) -> bool;

    /// An optional event-driven notifier, signalled whenever the transport writer
    /// drains messages from the session channel.
    fn drained_notify(&self) -> Option<Arc<tokio::sync::Notify>> {
        None
    }

    /// Requests a single transport-level keepalive (used for idle NTCP2 sessions
    /// carrying active tunnels so they do not drop at the 120 s idle cliff).
    fn request_keepalive(&self) {}
}

impl BacklogProbe for i2p_transport_ssu2::transport::SendBacklog {
    fn is_backlogged(&self) -> bool {
        i2p_transport_ssu2::transport::SendBacklog::is_backlogged(self)
    }
}

impl BacklogProbe for i2p_transport_ntcp2::SessionBacklog {
    fn is_backlogged(&self) -> bool {
        i2p_transport_ntcp2::SessionBacklog::is_backlogged(self)
    }

    fn drained_notify(&self) -> Option<Arc<tokio::sync::Notify>> {
        Some(i2p_transport_ntcp2::SessionBacklog::drained_notify(self))
    }

    fn request_keepalive(&self) {
        i2p_transport_ntcp2::SessionBacklog::request_keepalive(self);
    }
}

/// Session-channel slots always kept free for [`SendClass::Local`] and
/// [`SendClass::Build`] traffic (B).
///
/// With `bandwidth_out_kbps = 0` the shaper never blocks, so a flood of
/// transit cells could otherwise fill every slot of the shared
/// `mpsc::channel<I2npOutbound>` and put the router's own data and build
/// requests behind it until `SESSION_SEND_TIMEOUT`. Transit stops reserving
/// once only these slots remain; the reserve is clamped to half the channel
/// for small test channels.
pub const TRANSIT_RESERVED_SLOTS: usize = 8;

/// Serializes the check for room above the reserve with the slot reservation for
/// one session, so concurrent transit senders cannot together spend the slots
/// reserved for Local and Build traffic. The gate is event-driven through
/// `space_freed`.
struct TransitGate {
    lock: tokio::sync::Mutex<()>,
    space_freed: Arc<tokio::sync::Notify>,
}

impl TransitGate {
    fn new() -> Self {
        Self {
            lock: tokio::sync::Mutex::new(()),
            space_freed: Arc::new(tokio::sync::Notify::new()),
        }
    }
}

/// Lock-free per-session activity counters embedded in [`SessionRoute`],
/// updated with relaxed atomics on outbound hand-offs, inbound frames, and
/// backlog drops so neither the hot packet path nor the unified session reaper
/// contends on `PeerProfiles::inner`. Deltas are harvested in one batch per
/// reaper tick via [`RouterContext::drain_session_traffic_deltas`].
struct SessionActivity {
    created_secs: u64,
    last_active_secs: AtomicU64,
    msg_count: AtomicU64,
    bytes_sent: AtomicU64,
    bytes_received: AtomicU64,
    backlogged_drops: AtomicU64,
    synced_sent: AtomicU64,
    synced_received: AtomicU64,
    synced_backlogged: AtomicU64,
    last_sync_secs: AtomicU64,
}

impl SessionActivity {
    fn new(now_secs: u64) -> Self {
        Self {
            created_secs: now_secs,
            last_active_secs: AtomicU64::new(now_secs),
            msg_count: AtomicU64::new(0),
            bytes_sent: AtomicU64::new(0),
            bytes_received: AtomicU64::new(0),
            backlogged_drops: AtomicU64::new(0),
            synced_sent: AtomicU64::new(0),
            synced_received: AtomicU64::new(0),
            synced_backlogged: AtomicU64::new(0),
            last_sync_secs: AtomicU64::new(now_secs),
        }
    }

    #[inline]
    fn touch_now(&self) {
        let now = now_ms() / 1000;
        if self.last_active_secs.load(Ordering::Relaxed) != now {
            self.last_active_secs.store(now, Ordering::Relaxed);
        }
    }

    #[inline]
    fn note_sent(&self, msgs: u64, bytes: u64) {
        self.msg_count.fetch_add(msgs, Ordering::Relaxed);
        self.bytes_sent.fetch_add(bytes, Ordering::Relaxed);
        self.touch_now();
    }

    #[inline]
    fn note_received(&self, msgs: u64, bytes: u64) {
        self.msg_count.fetch_add(msgs, Ordering::Relaxed);
        self.bytes_received.fetch_add(bytes, Ordering::Relaxed);
        self.touch_now();
    }

    #[inline]
    fn note_backlogged(&self) {
        self.backlogged_drops.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    fn bytes_total(&self) -> u64 {
        self.bytes_sent
            .load(Ordering::Relaxed)
            .saturating_add(self.bytes_received.load(Ordering::Relaxed))
    }

    fn drain_delta(&self, peer: [u8; 32], now_secs: u64) -> Option<crate::profiles::SessionTrafficDelta> {
        let cur_sent = self.bytes_sent.load(Ordering::Relaxed);
        let cur_recv = self.bytes_received.load(Ordering::Relaxed);
        let cur_bl = self.backlogged_drops.load(Ordering::Relaxed);
        let prev_sent = self.synced_sent.swap(cur_sent, Ordering::Relaxed);
        let prev_recv = self.synced_received.swap(cur_recv, Ordering::Relaxed);
        let prev_bl = self.synced_backlogged.swap(cur_bl, Ordering::Relaxed);
        let sent_bytes = cur_sent.saturating_sub(prev_sent);
        let received_bytes = cur_recv.saturating_sub(prev_recv);
        let backlogged_drops = cur_bl.saturating_sub(prev_bl).min(u32::MAX as u64) as u32;
        if sent_bytes == 0 && received_bytes == 0 && backlogged_drops == 0 {
            return None;
        }
        let prev_sync = self.last_sync_secs.swap(now_secs, Ordering::Relaxed);
        let elapsed_secs = now_secs.saturating_sub(prev_sync).max(1);
        Some(crate::profiles::SessionTrafficDelta {
            peer,
            sent_bytes,
            received_bytes,
            elapsed_secs,
            backlogged_drops,
        })
    }
}

/// Everything the send path needs to know about one live session in one place: the
/// sender, the transport's backlog probe, the per-session transit reservation
/// gate, and lock-free activity counters. The old layout kept the three in three
/// separate maps, so a transit send took `sessions.lock().await` and then
/// `transit_gates.lock()`, and `is_backlogged` took `sessions` and then
/// `backlog_probes`. One short `RwLock` read now serves both callers, and the
/// guard is never held across an `.await`.
struct SessionRoute {
    tx: SessionSink,
    probe: Option<Arc<dyn BacklogProbe>>,
    gate: Arc<TransitGate>,
    activity: Arc<SessionActivity>,
}

/// All live session routes, keyed by the peer's public key.
type SessionRoutes = HashMap<[u8; 32], SessionRoute>;
/// Read guard of [`SessionRoutes`]; poison recovery lives in
/// [`RouterContext::sessions_read`].
type SessionRoutesRead<'a> = std::sync::RwLockReadGuard<'a, SessionRoutes>;
/// Write guard of [`SessionRoutes`], paired with the read guard above.
type SessionRoutesWrite<'a> = std::sync::RwLockWriteGuard<'a, SessionRoutes>;

fn reserved_transit_slots(max_capacity: usize) -> usize {
    TRANSIT_RESERVED_SLOTS.min(max_capacity / 2)
}

/// Fallback poll interval used only by bare test channels that have no
/// transport pump to signal `drain_notify`. Live NTCP2 and SSU2 session
/// pumps wake their waiters immediately through a `Notify`.
const TRANSIT_GATE_FALLBACK_POLL: Duration = Duration::from_millis(10);

/// Reserves a session slot for a transit message without taking any of the last
/// `reserved_slots` slots; the reservation is serialized per session through `gate`
/// and woken event-driven through `drain_notify`.
async fn reserve_transit_slot_gated<'a>(
    tx: &'a mpsc::Sender<I2npOutbound>,
    gate: &TransitGate,
    drain_notify: &tokio::sync::Notify,
    reserved_slots: usize,
) -> anyhow::Result<mpsc::Permit<'a, I2npOutbound>> {
    // The FIFO gate mutex is held across the wait so that at most one transit
    // sender waits on capacity at a time, sparing the router a thundering herd
    // of polling waiters; Local and Build traffic never touches this gate.
    let _guard = gate.lock.lock().await;
    loop {
        if tx.is_closed() {
            anyhow::bail!("channel closed");
        }
        if tx.capacity() > reserved_slots {
            match tx.try_reserve() {
                Ok(permit) => return Ok(permit),
                Err(mpsc::error::TrySendError::Full(())) => {}
                Err(mpsc::error::TrySendError::Closed(())) => {
                    anyhow::bail!("channel closed");
                }
            }
        }
        let notified = drain_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        // The condition is re-checked after the waiter is registered, so that no
        // pump wakeup can slip past between the check and the wait.
        if tx.is_closed() {
            anyhow::bail!("channel closed");
        }
        if tx.capacity() > reserved_slots {
            continue;
        }
        tokio::select! {
            _ = &mut notified => {}
            _ = tx.closed() => anyhow::bail!("channel closed"),
            _ = tokio::time::sleep(TRANSIT_GATE_FALLBACK_POLL) => {}
        }
    }
}

/// Why the pre-send backlog check rejected a transit send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BacklogCause {
    /// The session's outbound channel has reached at least 50 percent occupancy.
    ChannelHalfFull,
    /// The transport's backlog probe has fired, reporting a stalled NTCP2 write
    /// or a swollen SSU2 send queue.
    TransportProbe,
}

/// The transport and establishment direction of a peer's session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionRouteKind {
    Ntcp2In,
    Ntcp2Out,
    Ssu2,
    Unknown,
}

/// The failure modes of [`RouterContext::send_i2np_owned_if_not_backlogged`], which
/// folds the backlog check, session existence and transport hand-off into a single
/// `sessions_read()` lookup.
#[derive(Debug)]
pub enum TransitSendError {
    /// The session exists, but its channel or the transport's send queue is
    /// backlogged.
    Backlogged(I2npOutbound, BacklogCause, SessionRouteKind),
    /// This peer has no live session.
    NoSession(I2npOutbound),
    /// The session existed, but the send timed out or its channel closed.
    Failed(I2npOutbound, anyhow::Error),
}

/// Reports whether detailed on-demand transit diagnostics are enabled at this
/// moment (backed by [`i2p_metrics::DiagGroup::Transit`]).
#[inline]
pub fn transit_diagnostics_enabled() -> bool {
    i2p_metrics::diag::is_enabled(i2p_metrics::DiagGroup::Transit)
}

/// Enables or disables detailed on-demand transit diagnostics at runtime
/// (backed by [`i2p_metrics::DiagGroup::Transit`], without auto-disable TTL).
#[allow(dead_code)]
pub fn set_transit_diagnostics_enabled(enabled: bool) {
    i2p_metrics::diag::set_enabled(i2p_metrics::DiagGroup::Transit, enabled);
}

/// Probe returning `(outbound_half_open_count, effective_half_open_limit)` from SSU2.
pub type Ssu2HalfOpenProbe = Arc<dyn Fn() -> (usize, usize) + Send + Sync>;

/// Messages waiting for a session that does not exist yet, keyed by the
/// peer's public key as `(expires_at_ms, message)`.
type PendingSends = StdMutex<HashMap<[u8; 32], Vec<(u64, I2npOutbound)>>>;

/// RAII rollback guard attached to an accepted transit `BuildRelay`.
///
/// Disarmed once the relay is handed to a transport session channel (`Ok(())`).
/// If the relay expires, is evicted, or is refused anywhere in `ForwardQueue`,
/// `pending_transit_sends`, or `flush_pending`, dropping the armed guard rolls
/// back the registered transit `(tunnel_id, generation)` and immediately frees
/// its Proposal 168 reserved bandwidth (`m`).
pub struct TransitRollback {
    on_drop: Option<Box<dyn FnOnce() + Send + Sync>>,
}

impl TransitRollback {
    pub fn new(f: impl FnOnce() + Send + Sync + 'static) -> Self {
        Self {
            on_drop: Some(Box::new(f)),
        }
    }

    pub fn disarm(&mut self) {
        self.on_drop = None;
    }
}

impl Drop for TransitRollback {
    fn drop(&mut self) {
        if let Some(f) = self.on_drop.take() {
            f();
        }
    }
}

type PendingTransitEntry = (u64, I2npOutbound, Option<TransitRollback>);
type PendingTransitSends = StdMutex<HashMap<[u8; 32], Vec<PendingTransitEntry>>>;

pub use crate::dial_controller::{
    DialBudget, DialClass, DialControllerStateSnapshot, DialDemandHub, DialEnd, DialPolicyConfig,
    DialRequest, DialTaskReport, DialTransport, PendingDeadlineBounds, SubmitOutcome,
    TransitQueueMode,
};

/// Result of attempting to insert a transit message into the isolated transit dial queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransitQueueInsert {
    Queued,
    RefusedExpired,
    RefusedPerPeerCap,
}

/// Soft transit dial backoff entry kept separate from `PeerProfiles`:
/// tracks repeated short-budget cancellations (`BudgetCancelled`) and peers
/// with no locally dialable address (`Skipped` / `plan.is_empty()`), so
/// blackholed or IPv6-only peers do not burn 2-second transit dial cycles
/// endlessly without falsely penalizing `PeerProfiles::connect_failures` or
/// blocking 30-second `Local` dials.
#[derive(Debug, Clone, Copy, Default)]
struct SoftBackoffEntry {
    budget_cancel_streak: u8,
    last_cancel_ms: u64,
    backoff_until_ms: u64,
}

const DIAL_SOFT_BACKOFF_CAP: usize = 4096;
const BUDGET_CANCEL_STREAK_THRESHOLD: u8 = 3;
const BUDGET_CANCEL_STREAK_WINDOW_MS: u64 = 120_000;
const BUDGET_CANCEL_BACKOFF_MS: u64 = 90_000;
const NO_CANDIDATE_BACKOFF_MS: u64 = 180_000;

/// Sink for dial-on-demand requests: production uses a bounded coalescing
/// [`DialDemandHub`], while unit tests may still install a raw channel.
enum ConnectSink {
    Hub(Arc<DialDemandHub>),
    Channel(mpsc::UnboundedSender<DialRequest>),
}

/// Aggregate lifecycle counters for the isolated transit dial-on-demand queue
/// (`pending_transit_sends`). The snapshot holds totals only, never peer
/// hashes or identifiers.
#[derive(Default)]
struct TransitPendingStats {
    /// Category 4: total transit messages needing a session counted *before*
    /// `is_unreachable` pre-filtering (common A/B denominator).
    demand_total: AtomicU64,
    /// Category 3: messages currently popped for flush and awaiting limiter/send.
    in_flush: AtomicUsize,
    queued: AtomicU64,
    refused_expired: AtomicU64,
    refused_per_peer_cap: AtomicU64,
    evicted_peers: AtomicU64,
    evicted_messages: AtomicU64,
    expired_on_prune: AtomicU64,
    expired_on_sweep: AtomicU64,
    late_session_flushed: AtomicU64,
    flushed_sent: AtomicU64,
    flushed_expired_before_limiter: AtomicU64,
    flushed_expired_in_limiter: AtomicU64,
    flushed_requeued: AtomicU64,
    flushed_requeue_dropped: AtomicU64,
    flushed_closed_dropped: AtomicU64,
    build_rollbacks: AtomicU64,
}

/// A point-in-time snapshot of the isolated transit dial-on-demand queue.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TransitPendingSnapshot {
    pub pending_peers: usize,
    pub pending_messages: usize,
    pub in_flush: usize,
    pub demand_total: u64,
    pub queued: u64,
    pub refused_expired: u64,
    pub refused_per_peer_cap: u64,
    pub evicted_peers: u64,
    pub evicted_messages: u64,
    pub expired_on_prune: u64,
    pub expired_on_sweep: u64,
    pub late_session_flushed: u64,
    pub flushed_sent: u64,
    pub flushed_expired_before_limiter: u64,
    pub flushed_expired_in_limiter: u64,
    pub flushed_requeued: u64,
    pub flushed_requeue_dropped: u64,
    pub flushed_closed_dropped: u64,
    pub build_rollbacks: u64,
}

/// On-demand diagnostics for the session dial-on-demand dispatcher, updated
/// strictly while [`transit_diagnostics_enabled`] is `true`.
#[derive(Default)]
struct DialDispatcherStats {
    demand_enqueued: AtomicU64,
    demand_deduped: AtomicU64,
    demand_dropped_backlog: AtomicU64,
    skipped_has_session: AtomicU64,
    skipped_in_flight: AtomicU64,
    skipped_unreachable: AtomicU64,
    skipped_soft_backoff: AtomicU64,
    skipped_already_connected: AtomicU64,
    skipped_no_candidate: AtomicU64,
    deferred_no_slot: AtomicU64,
    local_waited_in_flight: AtomicU64,
    dropped_expired_before_dial: AtomicU64,
    dropped_low_slack: AtomicU64,
    dial_started: AtomicU64,
    dial_succeeded: AtomicU64,
    dial_failed: AtomicU64,
    dial_timeout: AtomicU64,
    dial_budget_cancelled: AtomicU64,
    dial_half_open_limited: AtomicU64,
    half_open_hits: AtomicU64,
    dial_ok_rtt_count: AtomicU64,
    dial_ok_rtt_total_ms: AtomicU64,
    mode_switches_lifo: AtomicU64,
    concurrency_inc: AtomicU64,
    concurrency_dec: AtomicU64,
    fallback_ntcp2_to_ssu2_ok: AtomicU64,
    fallback_ssu2_to_ntcp2_ok: AtomicU64,
    demand_wait_count: AtomicU64,
    demand_wait_total_ms: AtomicU64,
    demand_wait_max_ms: AtomicU64,
    demand_wait_local_count: AtomicU64,
    demand_wait_local_total_ms: AtomicU64,
    demand_wait_local_max_ms: AtomicU64,
    demand_wait_transit_count: AtomicU64,
    demand_wait_transit_total_ms: AtomicU64,
    demand_wait_transit_max_ms: AtomicU64,
    dial_connect_count: AtomicU64,
    dial_connect_total_ms: AtomicU64,
    dial_connect_max_ms: AtomicU64,
    active_dials: AtomicUsize,
}

/// A point-in-time snapshot of the on-demand dial dispatcher diagnostics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DialDispatcherSnapshot {
    pub active_dials: usize,
    pub demand_enqueued: u64,
    pub demand_deduped: u64,
    pub demand_dropped_backlog: u64,
    pub skipped_has_session: u64,
    pub skipped_in_flight: u64,
    pub skipped_unreachable: u64,
    pub skipped_soft_backoff: u64,
    pub skipped_already_connected: u64,
    pub skipped_no_candidate: u64,
    pub deferred_no_slot: u64,
    pub local_waited_in_flight: u64,
    pub dropped_expired_before_dial: u64,
    pub dropped_low_slack: u64,
    pub dial_started: u64,
    pub dial_succeeded: u64,
    pub dial_failed: u64,
    pub dial_timeout: u64,
    pub dial_budget_cancelled: u64,
    pub dial_half_open_limited: u64,
    pub half_open_hits: u64,
    pub dial_ok_rtt_count: u64,
    pub dial_ok_rtt_mean_ms: u64,
    pub mode_switches_lifo: u64,
    pub concurrency_inc: u64,
    pub concurrency_dec: u64,
    pub fallback_ntcp2_to_ssu2_ok: u64,
    pub fallback_ssu2_to_ntcp2_ok: u64,
    pub demand_wait_count: u64,
    pub demand_wait_mean_ms: u64,
    pub demand_wait_max_ms: u64,
    pub demand_wait_local_count: u64,
    pub demand_wait_local_mean_ms: u64,
    pub demand_wait_local_max_ms: u64,
    pub demand_wait_transit_count: u64,
    pub demand_wait_transit_mean_ms: u64,
    pub demand_wait_transit_max_ms: u64,
    pub dial_connect_count: u64,
    pub dial_connect_mean_ms: u64,
    pub dial_connect_max_ms: u64,
}

/// Category 3 live pull-state snapshot for `GET /api/diagnostics?include_state=dial_dispatcher`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DialDispatcherStateSnapshot {
    pub target_concurrency: usize,
    pub active_dials: usize,
    pub active_ssu2_dials: usize,
    pub ssu2_quota_limit: usize,
    pub transit_queue_mode: &'static str,
    pub pending_demand_local: usize,
    pub pending_demand_transit: usize,
    pub pending_demand_warmup: usize,
    pub pending_demand_unique_peers: usize,
    pub pending_local_peers: usize,
    pub pending_local_messages: usize,
    pub pending_local_live_messages: usize,
    pub pending_transit_peers: usize,
    pub pending_transit_messages: usize,
    pub pending_transit_live_messages: usize,
    pub transit_in_flush: usize,
    pub ssu2_outbound_half_open: Option<usize>,
    pub ssu2_half_open_limit: Option<usize>,
}

/// One paced `DatabaseLookup` for a router hash, named either by a
/// `DatabaseSearchReply` or as the next hop of a transit cell the local NetDB does
/// not know yet.
#[derive(Debug, Clone, Copy)]
pub struct DiscoveredRequest {
    /// The RouterHash to fetch.
    pub target: [u8; 32],
    /// The floodfill, a transport peer, to ask.
    pub peer: [u8; 32],
}

/// How many items the paced discovered-router queue may hold at once.
pub const DISCOVERED_QUEUE: usize = 256;

/// Hand-off from the `DatabaseSearchReply` handler to the paced requester.
///
/// The handler used to sleep for 360 to 900 ms per discovered hash, up to
/// 14 s inside one inbound lane worker for a single reply, which froze a
/// quarter of the router's control traffic. It now only queues the pairs
/// here and returns; one background task sends them at the reference
/// discovered-request interval, outside the lanes.
#[derive(Default)]
struct DiscoveredPacer {
    /// The pacer channel, created together with the task on the first request.
    tx: Option<mpsc::Sender<DiscoveredRequest>>,
    /// Targets queued or in flight, so that a repeated reply does not take
    /// another slot for a request that is already on its way.
    queued: HashSet<[u8; 32]>,
}

/// Dial-on-demand: maximum number of queued messages per peer.
///
/// Three producers share this queue -- the RouterInfo publisher, the
/// exploratory lookups and the tunnel pool's first-hop build requests -- so
/// a small cap starves the last one: live82 logged `tunnel build failed ...
/// first hop unreachable: no session and queue full` at 13:22 and later,
/// and a dropped build costs a whole pool slot. The memory cost, 32
/// messages of about 1.6 KB per peer, is still negligible, and the 30 s TTL
/// keeps the queue from growing into a backlog.
pub const PENDING_SEND_MAX_PER_PEER: usize = 32;

/// Dial-on-demand: maximum number of peers holding a pending queue.
///
/// The per-peer cap alone does not bound the map: every dialed peer that never
/// answers keeps its own entry, so an unreachable session establisher or simple
/// peer churn grew `pending_sends` without limit. At 512 peers the worst case is
/// 512 x 32 x about 1.6 KB, some 26 MB, and the 30 s TTL keeps the steady state far
/// below it.
pub const MAX_PENDING_PEERS: usize = 512;

/// Dial-on-demand for forwarded transit traffic: how long a relayed build request
/// or reply, or an OBEP endpoint delivery, may wait for the session being
/// established. It is far shorter than the local queue's 30 s, because a transit
/// message is useless past the next hop's hold window.
pub const TRANSIT_PENDING_TTL_MS: u64 = 6_000;

/// Transit dial-on-demand: per-peer cap. The small budget is deliberate, since
/// transit must never be able to fill anything that serves local traffic, and a
/// flood of builds to one cold peer stays bounded.
pub const TRANSIT_PENDING_MAX_PER_PEER: usize = 8;

/// Transit dial-on-demand: maximum number of peers holding a queue. The worst case
/// is 128 x 8 x about 1.6 KB, roughly 1.6 MB, gone after the 6 s TTL.
pub const MAX_TRANSIT_PENDING_PEERS: usize = 128;

/// Upper bound on the wait for room in a session sink; the transports use
/// bounded mpsc channels of 64 or 128 slots. A stalled pump must never pin
/// the sender forever (live65: holding the session-map lock across this wait
/// deadlocked the whole outbound path -- see `send_i2np`).
/// Bounded wait when reserving a session sink slot for a regular outbound send.
pub const SESSION_SEND_TIMEOUT: Duration = Duration::from_secs(10);
/// Shorter bounded wait for best-effort control-plane replies (NetDB lookup
/// responses, DSRs, DeliveryStatus acks, next-hop RI requests) so a stalled
/// peer cannot head-of-line block an inbound Control-lane worker for 10 s.
pub const CONTROL_REPLY_SEND_TIMEOUT: Duration = Duration::from_millis(500);

/// Outbound call-rate probe (live18 post-mortem): under normal load
/// `send_i2np` runs at well under 100 calls per second, but the
/// phantom-bandwidth storm pumped it at about 1.5 million calls per second
/// for hours while the wire stayed quiet. The probe samples the rate every
/// 10 s or so on a counter cheap enough for the hot path and, when the rate
/// exceeds the threshold, captures the caller's backtrace once with a
/// cooldown, so that the offending loop is identifiable directly from the
/// log.
struct StormProbe {
    calls: AtomicU64,
    window_start_ms: AtomicU64,
    window_calls: AtomicU64,
    last_log_ms: AtomicU64,
}

impl StormProbe {
    const fn new() -> Self {
        Self {
            calls: AtomicU64::new(0),
            window_start_ms: AtomicU64::new(0),
            window_calls: AtomicU64::new(0),
            last_log_ms: AtomicU64::new(0),
        }
    }

    /// Sustained calls per second that mark a storm; normal traffic stays below
    /// 100 per second, while the observed anomaly exceeded 1,000,000 per second.
    const STORM_CALLS_PER_SEC: u64 = 50_000;
    const WINDOW_MS: u64 = 10_000;
    const COOLDOWN_MS: u64 = 300_000;

    fn tick(&self, label: &'static str) {
        use std::sync::atomic::Ordering::Relaxed;
        let n = self.calls.fetch_add(1, Relaxed) + 1;
        // Sample only every 4096th call, so the hot path never reads a clock.
        if !n.is_multiple_of(4096) {
            return;
        }
        let now = now_ms();
        let start = self.window_start_ms.load(Relaxed);
        if start == 0 {
            self.window_start_ms.store(now, Relaxed);
            self.window_calls.store(n, Relaxed);
            return;
        }
        let elapsed = now.saturating_sub(start);
        if elapsed < Self::WINDOW_MS {
            return;
        }
        let base = self.window_calls.swap(n, Relaxed);
        self.window_start_ms.store(now, Relaxed);
        let rate = (n - base).saturating_mul(1000) / elapsed.max(1);
        if rate >= Self::STORM_CALLS_PER_SEC
            && now.saturating_sub(self.last_log_ms.load(Relaxed)) >= Self::COOLDOWN_MS
        {
            self.last_log_ms.store(now, Relaxed);
            tracing::warn!(
                label,
                rate_per_sec = rate,
                total_calls = n,
                "send call storm detected — caller backtrace:\n{}",
                std::backtrace::Backtrace::force_capture()
            );
        }
    }
}

/// The call-rate probes that watch the two outbound accounting paths (see
/// [`StormProbe`]).
static SEND_STORM: StormProbe = StormProbe::new();
static FLUSH_STORM: StormProbe = StormProbe::new();

/// The reference request-cache lifetime, its base maximum request time plus
/// 40 s: how long a router-info request stays in the requested-destinations
/// map, whether in flight or completed, before the same hash may be
/// requested again.
pub const REQUEST_CACHE_TIME_MS: u64 = 49_500;

/// The reference attempt cap: a router hash is re-requested at most this many
/// times before it is given up on.
const MAX_ROUTER_REQUEST_ATTEMPTS: u32 = 5;

/// Lease-set lookup cycle lifetime: how long one walk of the floodfills
/// stays active before it is abandoned and the next request starts a fresh
/// walk. The references bound the walk by hop count and retry the whole
/// request on a new set of floodfills, with a total budget of three tries
/// of 15 s each; live interop runs showed a 12 s window abandoning the walk
/// before the `DatabaseSearchReply` round trips could chain past the second
/// hop, so the walk was restarted at the same closest three floodfills
/// forever. 45 s matches the reference total lease-set query budget of
/// 3 x 15 s.
pub const LS_REQUEST_MAX_AGE_MS: u64 = 45_000;
/// Floodfills tried per cycle. The reference asks 7 per request; with the
/// longer walk window the reference retry logic reaches further, since its
/// query walks the full closest set across the retries.
pub const LS_MAX_FLOODFILLS: usize = 12;
/// Floodfills asked in the first burst of a cycle: the three closest, which
/// is how the reference lease-set query opens.
pub const LS_INITIAL_BURST: usize = 3;
/// The reference lease-set request timeout of 1.6 s: the minimum spacing
/// between timeout-driven hops, while a `DatabaseSearchReply`-driven hop is
/// immediate.
pub const LS_MIN_HOP_INTERVAL_MS: u64 = 1_600;
/// Upper bound of the walk-state table, one entry per destination hash and
/// routing context. A walk normally ends inside [`LS_REQUEST_MAX_AGE_MS`];
/// the cap only protects the map from a client that resolves thousands of
/// destinations, and the oldest walk is evicted first.
pub const LS_LOOKUP_TRACKED: usize = 4_096;
/// Lifetime of a one-time lease-set reply key. The key only has to survive the
/// lookup round trip plus a tunnel hop; an answer that never arrives costs one slot
/// until this expires.
pub const LS_REPLY_KEY_TTL_MS: u64 = 10 * 60 * 1000;
/// Upper bound of the one-time reply-key table. A lookup cycle makes at most
/// [`LS_MAX_FLOODFILLS`] steps, so a busy client stays far below this cap.
pub const LS_REPLY_KEYS_TRACKED: usize = 512;
/// Background lease-set refresh jobs allowed at once across the router. Each job is
/// one walk for one destination and routing context; the per-session admission
/// already coalesces every sender of that destination, so this cap bounds how many
/// destinations are refreshed concurrently, with them, the tasks a client with many
/// peers can create.
pub const MAX_REFRESH_JOBS: usize = 32;

/// Background lease-set lookups driven for datagrams allowed at once across the
/// router. The per-destination semaphore caps one client session; this cap keeps a
/// farm of sessions from multiplying the task count. It has the same shape as
/// [`MAX_REFRESH_JOBS`] but a separate budget, because a datagram lookup is not a
/// proactive refresh and must not starve one.
pub const MAX_DG_LOOKUP_JOBS: usize = 64;

/// The number of plain lease-set misses a destination must accumulate before
/// it is marked as an ELS2 candidate
/// ([`RouterContext::note_plain_ls_miss`]).
pub const LS_MISS_THRESHOLD: u32 = 2;
/// Minimum spacing between two counted misses. The four parallel streams of one
/// page load all miss in the same tick; counting each of them marked plain sites as
/// blinded on the first visit, which sent every later lookup of a plain destination
/// down a route that could never succeed.
pub const LS_MISS_DEBOUNCE_MS: u64 = 5_000;
/// Upper bound of the miss table, so that a busy client cannot grow it
/// without limit; when the table is full, new destinations are simply not
/// tracked.
pub const LS_MISS_TRACKED: usize = 4_096;

/// Which kind of NetDB request a `requested_routers` entry tracks.
///
/// The reference implementation keeps the two flows in separate tables, one
/// for router-info requests and one for lease sets, and follows up
/// differently on a `DatabaseSearchReply`; a single registry with an
/// explicit kind gives the same dispatch without a second map that could
/// disagree with the first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestKind {
    /// A RouterInfo lookup.
    RouterInfo,
    /// A lease-set lookup.
    LeaseSet,
}

/// The routing context recorded with a one-time lease-set reply key.
type LeaseSetReplyKey = (PoolId, [u8; 8], [u8; 32], u64);

/// Outstanding request state: the attempts made, the time of the latest
/// attempt and the request kind.
#[derive(Debug, Clone)]
struct RouterRequestState {
    started_ms: u64,
    attempts: u32,
    kind: RequestKind,
    /// Routing context of the most recent lease-set step for this key, the walk
    /// a `DatabaseSearchReply` continues. It is `None` for router-info requests
    /// and for walks the router owns itself.
    ///
    /// The record is kept here because the reply carries only the key: it is what
    /// makes the continuation use the pool that asked, instead of silently
    /// switching every later hop to another routing policy.
    pool: Option<PoolId>,
    /// Floodfills the current lease-set step asked and that have not answered yet.
    /// A `DatabaseSearchReply` may move the walk only when its sender is in this
    /// set, and its slot is consumed along the way: a peer that merely knows the
    /// key used to drive, and drain, a walk it never answered, and every hop it
    /// forced named our router at a floodfill.
    asked: Vec<[u8; 32]>,
}

/// Routing context of one lease-set walk.
///
/// Unfinished lookups are merged per key, request kind and one routing
/// context. A client pool and the router's own exploratory pool are two
/// different contexts: they share neither the excluded set nor the reply
/// policy, so one client's walk can never move another's requests onto
/// tunnels it was not allowed to use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LookupRoute {
    /// The router's own lookups, which use the exploratory pool only.
    Router,
    /// A client destination's pool first, with the exploratory pool as the
    /// reserve and never a foreign client pool.
    Client(PoolId),
}

impl LookupRoute {
    /// The context of a caller that passes an optional client pool.
    pub fn of(client_pool: Option<&PoolId>) -> Self {
        match client_pool {
            Some(pool) => Self::Client(*pool),
            None => Self::Router,
        }
    }

    /// The client pool of this context, or `None` for the router's own.
    pub fn pool(self) -> Option<PoolId> {
        match self {
            Self::Router => None,
            Self::Client(pool) => Some(pool),
        }
    }
}

/// Outstanding lease-set lookup hop state: the floodfills already asked in
/// this cycle and the cycle timestamps.
#[derive(Debug, Clone)]
struct LeaseSetLookupState {
    started_ms: u64,
    last_hop_ms: u64,
    /// RouterHashes of the floodfills already asked, capped through
    /// [`LS_MAX_FLOODFILLS`]. A candidate joins this list before its request
    /// leaves, so a concurrent step cannot pick it again.
    excluded: Vec<[u8; 32]>,
}

/// Router-wide admission control for background lease-set refresh jobs.
#[derive(Default)]
struct RefreshJobs {
    active: AtomicUsize,
    started: AtomicU64,
    /// The count of jobs refused while [`MAX_REFRESH_JOBS`] jobs were already
    /// running.
    refused: AtomicU64,
}

/// The counters kept for background refresh jobs ([`RefreshJobStats`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RefreshJobStats {
    /// Jobs running at this moment.
    pub active: usize,
    /// The number of jobs admitted since startup.
    pub started: u64,
    /// Jobs refused for lack of a free slot.
    pub refused: u64,
}

/// One admitted background refresh job: dropping it returns the router-wide
/// slot, whatever ended the task (completion, deadline or a cancelled
/// session), so that a panic in a refresh cannot leak the budget.
pub struct RefreshTicket {
    ctx: RouterContext,
}

impl Drop for RefreshTicket {
    fn drop(&mut self) {
        self.ctx
            .inner
            .refresh_jobs
            .active
            .fetch_sub(1, Ordering::AcqRel);
    }
}

/// Router-wide admission control for datagram-driven lease-set lookups. The slot
/// returns to the budget when the ticket drops, whatever ended the task.
pub struct DgLookupTicket {
    ctx: RouterContext,
}

impl Drop for DgLookupTicket {
    fn drop(&mut self) {
        self.ctx
            .inner
            .dg_lookup_jobs
            .fetch_sub(1, Ordering::AcqRel);
    }
}

/// The published bandwidth class derived from the configured share limit in
/// KB/s. The low classes (`K`, `M` and `N`) all publish as `L`; `0`, our
/// unlimited setting, uses the reference default sharing class `L` rather
/// than advertising `X`, so that peers do not over-select us.
pub(crate) fn bandwidth_class(in_kbps: u32, out_kbps: u32) -> char {
    let limit = match (in_kbps, out_kbps) {
        (0, 0) => 0,
        (0, o) => o,
        (i, 0) => i,
        (i, o) => i.min(o),
    };
    if limit > 2048 {
        'X'
    } else if limit > 256 {
        'P'
    } else if limit > 128 {
        'O'
    } else {
        'L'
    }
}

/// Parses an explicit bandwidth class: `L`, `O`, `P` or `X`,
/// case-insensitively, with the low classes `K`, `M` and `N` folded into
/// `L`. An empty string and `"auto"` both return `None`, leaving the class
/// to be derived from the KB/s limits instead.
pub(crate) fn parse_bandwidth_class(s: &str) -> Option<char> {
    let t = s.trim();
    if t.is_empty() || t.eq_ignore_ascii_case("auto") {
        return None;
    }
    match t.chars().next().map(|c| c.to_ascii_uppercase()) {
        Some('X') => Some('X'),
        Some('P') => Some('P'),
        Some('O') => Some('O'),
        Some('L') | Some('K') | Some('M') | Some('N') => Some('L'),
        _ => None,
    }
}

/// The bandwidth class actually published in the RouterInfo `caps`: the
/// `bandwidth_class` override when it is set and valid, or else the class
/// derived from `bandwidth_in_kbps` and `bandwidth_out_kbps`, folded for
/// floodfills exactly as `RouterInfo::update_caps_property` does. RouterInfo
/// publishing and the web console share this value.
pub(crate) fn published_bandwidth_class(cfg: &Config) -> char {
    let base = cfg
        .bandwidth_class
        .as_deref()
        .and_then(parse_bandwidth_class)
        .unwrap_or_else(|| bandwidth_class(cfg.bandwidth_in_kbps, cfg.bandwidth_out_kbps));
    i2p_core::router_info::fold_bandwidth_class(base, cfg.is_floodfill)
}

/// Default ceiling in KBps advertised in Proposal 168 when the router has
/// `bandwidth_in/out_kbps = 0`, meaning unlimited, and publishes class `X`.
pub(crate) const PROP168_UNLIMITED_ESTIMATE_KBPS: u32 = 10_000;

/// Upper bound in KBps corresponding to a locally published bandwidth class.
///
/// The thresholds mirror [`bandwidth_class`] (`L <= 128`, `O <= 256`,
/// `P <= 2048`, `X` unbounded), so that Proposal 168 replies stay consistent
/// with the class published in `RouterInfo.caps`.
pub(crate) fn bandwidth_class_cap_kbps(class: char) -> Option<u32> {
    match class.to_ascii_uppercase() {
        'K' => Some(12),
        'M' => Some(64),
        'L' | 'N' => Some(128),
        'O' => Some(256),
        'P' => Some(2048),
        'X' => None,
        _ => Some(128),
    }
}

/// Conservative upper bound in KBps for a remote peer's advertised RouterInfo
/// bandwidth class (`K` through `X`).
///
/// The reference implementations fold `K`, `L`, `M` and `N` into `L`, which
/// is allowed up to 128 KBps, so `L` is given the 128 KBps upper bound to
/// avoid prematurely excluding capable peers, while `K` and `M` keep the
/// exact ceilings the published class table assigns to them. An unknown
/// class (`'\0'`) returns `u32::MAX`.
pub(crate) fn peer_bandwidth_class_max_kbps(class: char) -> u32 {
    match class.to_ascii_uppercase() {
        'K' => 12,
        'M' => 64,
        'L' | 'N' => 128,
        'O' => 256,
        'P' => 2048,
        'X' | '\0' => u32::MAX,
        _ => u32::MAX,
    }
}

/// Effective Proposal 168 share budget in KBps for this router, reconciling
/// the live rate-limiter limits (`ctx.bandwidth().limits_kbps()`) with the
/// published `bandwidth_class` (`RouterInfo.caps`).
///
/// When `config.bandwidth_class` is explicitly pinned, the effective share
/// never exceeds that class's ceiling (after floodfill folding) nor any
/// non-zero live KB/s limit. When `config.bandwidth_class` is `auto` or
/// `None`, non-zero live KB/s limits are used directly; when both are zero
/// and the router is unlimited, the ceiling of [`published_bandwidth_class`]
/// (`L` -> 128, floodfill `O` -> 256) is used instead of advertising
/// `X`-tier throughput while publishing `L` or `O`.
pub(crate) fn effective_prop168_share_kbps(ctx: &RouterContext) -> u32 {
    let cfg = ctx.config();
    let (in_lim, out_lim) = ctx.bandwidth().limits_kbps();
    let live_lim = match (in_lim, out_lim) {
        (0, 0) => 0,
        (a, 0) => a,
        (0, b) => b,
        (a, b) => a.min(b),
    };
    let explicit_class = cfg
        .bandwidth_class
        .as_deref()
        .and_then(parse_bandwidth_class)
        .map(|c| i2p_core::router_info::fold_bandwidth_class(c, cfg.is_floodfill));
    if let Some(pinned) = explicit_class {
        let cap = bandwidth_class_cap_kbps(pinned);
        return match (live_lim, cap) {
            (0, Some(c)) => c,
            (0, None) => PROP168_UNLIMITED_ESTIMATE_KBPS,
            (lim, Some(c)) => lim.min(c),
            (lim, None) => lim,
        };
    }
    if live_lim > 0 {
        return live_lim;
    }
    bandwidth_class_cap_kbps(published_bandwidth_class(&cfg))
        .unwrap_or(PROP168_UNLIMITED_ESTIMATE_KBPS)
}

/// The operational state of the router.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouterState {
    /// The router is starting up.
    Starting,
    /// The router is running normally.
    Running,
    /// The router is shutting down.
    ShuttingDown,
    /// The router has stopped.
    Stopped,
}

impl RouterState {
    #[allow(dead_code)] // A unit-test entry point.
    pub fn is_running(&self) -> bool {
        matches!(self, Self::Running)
    }

    #[allow(dead_code)] // A unit-test entry point.
    pub fn is_active(&self) -> bool {
        matches!(self, Self::Starting | Self::Running)
    }
}

/// An inbound I2NP message delivered to the router.
#[derive(Clone, Debug)]
pub struct Inbound {
    pub peer: [u8; 32],
    pub env: I2npEnvelope,
}

/// The Router Context, the central hub for all router operations.
#[derive(Clone)]
pub struct RouterContext {
    inner: Arc<Inner>,
}

/// A callback notified each time [`RouterContext::refresh_mtu_resolution`]
/// recomputes the effective `(mtu4, mtu6)` pair.
pub type MtuListener = Arc<dyn Fn(usize, usize) + Send + Sync>;

/// Uplink MTUs the SSU2 engine inferred in-band, per family, together with the
/// RouterInfo rebuild debounce.
#[derive(Debug, Clone, Default)]
struct ProbedUplink {
    v4: Option<usize>,
    v6: Option<usize>,
    /// The time at which the pair last changed and was published, or `None`
    /// before the first measurement settled.
    published_at: Option<std::time::Instant>,
}

/// Shards of the inbound dedup window. The 16 x 32 entries keep the same 512-entry
/// bound the single global window had.
const INBOUND_DEDUP_SHARDS: usize = 16;
const INBOUND_DEDUP_WINDOW_PER_SHARD: usize = 32;

struct Inner {
    // Sessions: the live peer routes.
    /// One route per peer, holding the sender, the backlog probe and the transit
    /// reservation gate together. The `RwLock` guard is never held across an
    /// `.await`.
    sessions: StdRwLock<SessionRoutes>,
    /// The transport and direction of each live session; the registry above carries
    /// no such detail.
    session_meta: StdMutex<HashMap<[u8; 32], SessionMeta>>,
    inbound_tx: broadcast::Sender<Inbound>,
    /// Sharded inbound dedup windows keyed by `(peer_key, msg_id)`: the 16 shards
    /// of 32 entries keep the same 512-entry bound the single global window had,
    /// while the per-peer keying stops one busy peer from evicting everyone else's
    /// message identifiers.
    dedup: [StdMutex<(VecDeque<u64>, HashSet<u64>)>; INBOUND_DEDUP_SHARDS],
    /// Per-instance keyed SipHash-1-3 seed for `dedup`: it mixes all 32 bytes of
    /// `peer_key` and `msg_id` with OS-seeded randomness, so that an external
    /// sender cannot predict or steer shard placement.
    dedup_hasher: std::collections::hash_map::RandomState,

    // Dial-on-demand: messages held for a session that is being established.
    /// I2NP messages waiting for a session that does not exist yet, keyed by
    /// the peer's public key as `(expires_at_ms, message)`. `register_session`
    /// flushes them when a session appears.
    pending_sends: PendingSends,
    /// Lock-mirrored counts for `pending_sends` so Category 2 `/api/status`
    /// never locks or walks the map.
    pending_local_peers: AtomicUsize,
    pending_local_messages: AtomicUsize,
    /// Forwarded transit messages, such as relayed build requests and replies or
    /// OBEP endpoint deliveries, waiting for a dialed session. They are kept apart
    /// from `pending_sends` on purpose: a transit message may never occupy a slot
    /// of the local dial queue, and its TTL is far shorter.
    pending_transit_sends: PendingTransitSends,
    /// Lock-mirrored counts for `pending_transit_sends`.
    pending_transit_peers: AtomicUsize,
    pending_transit_messages: AtomicUsize,
    transit_pending_stats: TransitPendingStats,
    dial_dispatcher_stats: DialDispatcherStats,
    /// Bounded soft backoff table for repeated transit `BudgetCancelled` and
    /// `no_candidate` peers, cleared immediately on session registration or
    /// fresh RouterInfo. Never blocks `Local` dials and never touches `PeerProfiles`.
    dial_soft_backoff: StdMutex<HashMap<[u8; 32], SoftBackoffEntry>>,
    /// Congestion feedback (`0..=95`) published by the unified session reaper
    /// when the protected working set approaches `session_max` or host resources
    /// tighten, throttling new transit builds instead of killing live tunnels.
    session_pool_congestion_pct: std::sync::atomic::AtomicU8,
    /// Sink for dial requests: production installs a bounded coalescing
    /// [`DialDemandHub`], while unit tests may install a raw channel.
    connect_req: StdMutex<Option<ConnectSink>>,
    /// Optional live probe returning `(outbound_half_open, effective_limit)` from SSU2.
    ssu2_half_open_probe: StdMutex<Option<Ssu2HalfOpenProbe>>,
    /// The queue of paced discovered-router requests.
    discovered: StdMutex<DiscoveredPacer>,

    // Router Identity and Keys.
    identity: IdentityEx,
    keys: RouterKeys,

    // Configuration.
    /// Live configuration: an `Arc` swap lets the web console update settings
    /// without a restart. Readers clone the `Arc`, while the reference
    /// implementation wraps its configuration in a mutex.
    config: StdMutex<Arc<Config>>,
    /// The path from which the configuration was loaded; the settings page saves
    /// here.
    config_path: StdMutex<Option<std::path::PathBuf>>,
    /// The families the NTCP2 listener actually bound, as `(v4, v6)`, initialized
    /// from [`bind_families`] before the listener reports.
    ntcp2_bound_families: StdMutex<(bool, bool)>,
    /// The families the SSU2 socket actually bound, as `(v4, v6)`.
    ssu2_bound_families: StdMutex<(bool, bool)>,
    /// Cached SSU2 path-MTU resolution. It is `None` until the first read and after
    /// a configuration change, and is rebuilt at most once per
    /// [`crate::mtu::MTU_CACHE_TTL_MS`], never on a packet or HTTP hot path.
    mtu_resolution: StdMutex<Option<(crate::mtu::MtuResolution, std::time::Instant)>>,
    /// Sink notified whenever [`RouterContext::refresh_mtu_resolution`]
    /// recomputes the effective `(mtu4, mtu6)`, keeping the SSU2 engine in step
    /// with RouterInfo across TTL refreshes and network changes.
    mtu_listener: StdMutex<Option<MtuListener>>,
    /// The uplink MTU the SSU2 engine proved in-band, per family, overlaid on
    /// `mtu_resolution` each time it is read.
    ssu2_probed_uplink: StdMutex<ProbedUplink>,
    /// Bumped on every change of `ssu2_probed_uplink`; it is stamped into the
    /// RouterInfo cache so that bytes built from an older pair never survive a
    /// build that was already in flight when the pair changed.
    probed_uplink_generation: AtomicU64,

    // Peer profiles registry, keyed by peer public key.
    profiles: crate::profiles::PeerProfiles,

    // Router families registry, used to check family claims against signing keys.
    families: crate::families::FamiliesManager,
    blocklist: Arc<crate::security::Blocklist>,
    sybil: Arc<crate::security::SybilDetector>,

    // Bandwidth limiter, covering the throughput and burst accounting.
    bandwidth: crate::bandwidth::BandwidthLimiter,

    // Router State.
    state: AtomicU64, // The `RouterState` value encoded as a `u64`.
    started_at_ms: AtomicU64,
    /// First moment a usable outbound or inbound tunnel appeared on this router
    /// instance (wall-clock ms, `0` meaning none yet). The reading belongs to
    /// the instance, so tests and multiple routers in one process do not share
    /// it.
    tunnel_first_usable_out_ms: AtomicU64,
    tunnel_first_usable_in_ms: AtomicU64,
    shutdown_requested: AtomicBool,
    /// Wall-clock ms when graceful shutdown was first requested (`0` means the
    /// router is running).
    shutdown_started_ms: AtomicU64,

    // NAT and the external address.
    /// External IPv4 address detected at startup through UPnP or public
    /// resolvers. A `StdMutex` guards it so that the synchronously built
    /// RouterInfo can read it.
    external_ip: StdMutex<Option<IpAddr>>,

    /// External IPv6 address detected at startup through public resolvers. It
    /// is published as a second NTCP2 address when `advertise_direct` is set.
    external_ip_v6: StdMutex<Option<std::net::Ipv6Addr>>,

    /// How the external IPv4 or IPv6 address was learned (UPnP, configuration or a
    /// peer report), as reported by `network_status()`.
    external_ip_source: StdMutex<crate::external_ip::Source>,
    external_ip_v6_source: StdMutex<crate::external_ip::Source>,

    /// The outcome of the last UPnP check; `None` until one has completed.
    upnp_status: StdMutex<Option<crate::external_ip::UpnpStatus>>,

    /// Published SSU2 introducers: router hash, relay tag and expiration in
    /// seconds since the epoch. Invalidating the cached RouterInfo makes the next
    /// build republish the address options.
    ssu2_introducers: StdMutex<Vec<([u8; 32], u32, u64)>>,

    /// An SSU2 endpoint we have proven reachable (peer test message 5 received,
    /// meaning an unsolicited datagram reached our claimed endpoint). When it is
    /// set, the published address switches from firewalled to direct, just as
    /// the reference publishes a direct address once its router status is
    /// healthy.
    ssu2_external_endpoint: StdMutex<Option<SocketAddr>>,

    /// The SSU2 endpoint most recently observed by a peer test (message 7
    /// Address block), used as the claimed endpoint of the next test. It is
    /// published only once message 5 proves that inbound datagrams actually
    /// arrive there.
    ssu2_last_observed: StdMutex<Option<SocketAddr>>,

    /// Congestion state published in the RouterInfo-level `caps` property and
    /// checked about every 11 minutes, as the reference does.
    congestion: StdMutex<Congestion>,

    /// Reply tokens of `DeliveryStatus` confirmations received: our RouterInfo
    /// publisher waits on the token it sent with the `DatabaseStore`.
    publish_acks: StdMutex<std::collections::HashSet<u32>>,

    /// In-flight or recently completed router-info requests keyed by router
    /// hash: a hash is not re-requested within [`REQUEST_CACHE_TIME_MS`], and at
    /// most [`MAX_ROUTER_REQUEST_ATTEMPTS`] attempts are made. Lease-set lookups
    /// share the map with [`RequestKind::LeaseSet`] so that a
    /// `DatabaseSearchReply` can route the follow-up correctly.
    requested_routers: StdMutex<std::collections::HashMap<[u8; 32], RouterRequestState>>,

    /// Lease-set lookup hop state: per destination hash and routing context, the
    /// floodfills already asked in the current lookup cycle (bounded by
    /// [`LS_MAX_FLOODFILLS`] and [`LS_REQUEST_MAX_AGE_MS`], with at most
    /// [`LS_LOOKUP_TRACKED`] entries).
    ls_lookups: StdMutex<std::collections::HashMap<([u8; 32], LookupRoute), LeaseSetLookupState>>,

    /// One-time ECIES reply keys of the lease-set lookups we sent, held as
    /// `(pool, tag)` mapping to `(reply key, created ms)`. The answer comes back as
    /// an `Existing Session` garlic inside a `TunnelGateway` for the pool's inbound
    /// tunnel, and nobody but the destination that owns the pool may open it. The
    /// table is bounded and time-limited, so an answer that never arrives costs
    /// only one slot.
    lease_set_reply_keys: StdMutex<std::collections::VecDeque<LeaseSetReplyKey>>,

    /// Background lease-set refresh jobs: the send path only admits one and moves,
    /// while the counter bounds how many may run across the router at the same
    /// time.
    refresh_jobs: RefreshJobs,

    /// Datagram-driven lease-set lookups running at this moment. Kept separate from
    /// [`Self::refresh_jobs`] so that neither budget starves the other; the
    /// per-destination semaphore already caps one session.
    dg_lookup_jobs: AtomicUsize,

    /// Destinations whose lease set was not found under their own hash. A
    /// destination that publishes an encrypted lease set has nothing there: its
    /// store lives at the daily blinded store hash. Marking the miss lets the
    /// name resolver try the b33 (blinded) route for exactly those destinations,
    /// instead of paying a stray lookup for every plain one (live151: `zzz.i2p`
    /// and `stats.i2p` never resolved, 0 of 60 each, while the plain-LS
    /// destination `i2p-projekt.i2p` resolved 53 percent of the time).
    blinded_candidates: StdMutex<std::collections::HashSet<[u8; 32]>>,

    /// Plain lease-set miss streak per destination: `(count, last miss ms)`. The
    /// ELS2 candidate mark above is set only after [`LS_MISS_THRESHOLD`] misses
    /// counted at least [`LS_MISS_DEBOUNCE_MS`] apart, because four parallel
    /// streams of one page load miss in the same tick and used to mark plain sites
    /// as blinded on the very first miss.
    ls_misses: StdMutex<std::collections::HashMap<[u8; 32], (u32, u64)>>,

    /// The b33 (blinded ELS2) resolver, registered once at startup; it needs a
    /// context itself, hence the late binding. The send paths use it to refresh a
    /// known ELS2 target through its daily blinded store hash instead of asking the
    /// floodfills for the inner hash in the open.
    b33_resolver: StdMutex<Option<Arc<crate::b33::B33Resolver>>>,

    /// Registry of the destinations this router hosts, registered once at startup;
    /// the store paths release streaming packets parked behind a missing lease set
    /// through it.
    hosted_destinations: StdMutex<Option<crate::dest::DestinationRegistry>>,

    /// NetDB sizes published by a floodfill in its RouterInfo.
    netdb_routers: AtomicU64,
    netdb_leasesets: AtomicU64,

    // Local RouterInfo cache.
    /// Cached signed RouterInfo bytes:
    /// `(built_at_ms, probe_generation, serialized RouterInfo)`. The generation
    /// makes bytes built from an older SSU2 uplink consensus unusable.
    local_ri: Mutex<Option<(u64, u64, Vec<u8>)>>,
    /// A synchronously lockable copy of the cache above for transport callbacks;
    /// the NTCP2 RouterInfo send cannot await.
    local_ri_sync: StdMutex<Option<(u64, u64, Vec<u8>)>>,

    /// Woken when the RouterInfo changed materially (introducers or external
    /// endpoint), so that the publisher floods it immediately instead of waiting
    /// for the next periodic republish, as the reference publishes straight
    /// away when the local RouterInfo is refreshed.
    ri_publish_notify: Arc<tokio::sync::Notify>,
    /// Set when the RouterInfo changed but the anti-debounce window
    /// ([`PROBED_UPLINK_REPUBLISH_INTERVAL`]) has not elapsed yet: the publisher
    /// owes a republish as soon as it does.
    ri_publish_pending: AtomicBool,
    /// Woken when a transport session is registered: the tunnel-pool startup gate
    /// needs one session before it can send a build request, and used to poll for
    /// it every 10 s.
    session_ready_notify: Arc<tokio::sync::Notify>,
}

/// Families a transport socket bound to `host` can serve: `(v4, v6)`.
///
/// Both listeners clear `IPV6_V6ONLY` for a wildcard `::` or empty bind, so
/// such a socket is dual-stack; a `0.0.0.0` bind is IPv4-only, and a
/// concrete literal serves its own family. A hostname is resolved by the OS
/// at bind time, and without knowing the result the historical IPv4
/// assumption is kept.
///
/// The RouterInfo builder publishes an address only for a family this
/// function returns `true` for. Publishing a family the socket cannot answer
/// makes every peer of that family dial a dead endpoint and mark us
/// unreachable, as an IPv6 SSU2 address would do on the default
/// `ssu2_bind_host = "0.0.0.0"`, which binds an IPv4-only socket.
pub(crate) fn bind_families(host: &str) -> (bool, bool) {
    let host = host.trim();
    if host.is_empty() || host == "::" || host == "[::]" {
        return (true, true);
    }
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(_)) => (true, false),
        Ok(std::net::IpAddr::V6(_)) => (false, true),
        Err(_) => (true, false),
    }
}

/// The external reachability verdict shown by the web console.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ssu2NatStatus {
    /// A peer test proved that inbound datagrams reach our endpoint.
    Ok,
    /// A peer has reported an endpoint, but no test has proven it yet.
    Testing,
    /// Neither a proven endpoint nor a peer-reported observation exists.
    Firewalled,
}

impl Ssu2NatStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Ssu2NatStatus::Ok => "OK",
            Ssu2NatStatus::Testing => "Testing",
            Ssu2NatStatus::Firewalled => "Firewalled",
        }
    }
}

/// A single published SSU2 introducer, in the form the console displays.
#[derive(Debug, Clone, Copy)]
pub struct IntroducerInfo {
    pub peer_hash: [u8; 32],
    pub relay_tag: u32,
    /// Seconds until the introducer entry expires, or 0 once it is stale.
    pub expires_in_secs: u64,
}

/// The external network view presented to the web console.
#[derive(Debug, Clone)]
pub struct NetworkStatus {
    pub external_ipv4: Option<IpAddr>,
    pub external_ipv4_source: crate::external_ip::Source,
    pub external_ipv6: Option<std::net::Ipv6Addr>,
    pub external_ipv6_source: crate::external_ip::Source,
    pub ssu2_status: Ssu2NatStatus,
    pub ssu2_external_endpoint: Option<SocketAddr>,
    pub ssu2_last_observed: Option<SocketAddr>,
    pub upnp_status: crate::external_ip::UpnpStatus,
    pub introducers: Vec<IntroducerInfo>,
}

/// The transport carrying a live session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionTransport {
    Ssu2,
    Ntcp2,
}

impl SessionTransport {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ssu2 => "SSU2",
            Self::Ntcp2 => "NTCP2",
        }
    }
}

/// The transport and direction of a live session, as the peers monitor reports
/// them. Since the session registry itself is keyed by peer alone, the transports
/// publish this record alongside [`RouterContext::register_session`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionMeta {
    pub transport: SessionTransport,
    /// True when we dialed this peer; `false` for a session the peer opened.
    pub outbound: bool,
    /// When the session was registered, in seconds since the epoch.
    pub since_secs: u64,
}

impl SessionMeta {
    pub fn new(transport: SessionTransport, outbound: bool) -> Self {
        Self {
            transport,
            outbound,
            since_secs: now_ms() / 1000,
        }
    }
}

impl RouterContext {
    /// Creates a new RouterContext with the given identity, keys and
    /// configuration.
    pub fn new(identity: IdentityEx, keys: RouterKeys, config: Config) -> Self {
        let (tx, _rx) = broadcast::channel(1024);
        let now = now_ms();
        let ntcp2_bound_families = bind_families(&config.ntcp2_bind_host);
        let ssu2_bound_families = bind_families(&config.ssu2_bind_host);
        Self {
            inner: Arc::new(Inner {
                sessions: StdRwLock::new(HashMap::new()),
                session_meta: StdMutex::new(HashMap::new()),
                inbound_tx: tx,
                dedup: std::array::from_fn(|_| {
                    StdMutex::new((
                        VecDeque::with_capacity(INBOUND_DEDUP_WINDOW_PER_SHARD),
                        HashSet::with_capacity(INBOUND_DEDUP_WINDOW_PER_SHARD),
                    ))
                }),
                dedup_hasher: std::collections::hash_map::RandomState::new(),
                pending_sends: StdMutex::new(HashMap::new()),
                pending_local_peers: AtomicUsize::new(0),
                pending_local_messages: AtomicUsize::new(0),
                pending_transit_sends: StdMutex::new(HashMap::new()),
                pending_transit_peers: AtomicUsize::new(0),
                pending_transit_messages: AtomicUsize::new(0),
                transit_pending_stats: TransitPendingStats::default(),
                dial_dispatcher_stats: DialDispatcherStats::default(),
                dial_soft_backoff: StdMutex::new(HashMap::new()),
                session_pool_congestion_pct: std::sync::atomic::AtomicU8::new(0),
                connect_req: StdMutex::new(None),
                ssu2_half_open_probe: StdMutex::new(None),
                discovered: StdMutex::new(DiscoveredPacer::default()),
                identity,
                keys,
                config: StdMutex::new(Arc::new(config)),
                config_path: StdMutex::new(None),
                ntcp2_bound_families: StdMutex::new(ntcp2_bound_families),
                ssu2_bound_families: StdMutex::new(ssu2_bound_families),
                mtu_resolution: StdMutex::new(None),
                mtu_listener: StdMutex::new(None),
                ssu2_probed_uplink: StdMutex::new(ProbedUplink::default()),
                probed_uplink_generation: AtomicU64::new(0),
                profiles: crate::profiles::PeerProfiles::default(),
                families: crate::families::FamiliesManager::new(),
                blocklist: Arc::new(crate::security::Blocklist::new()),
                sybil: Arc::new(crate::security::SybilDetector::new()),
                bandwidth: crate::bandwidth::BandwidthLimiter::default(),
                local_ri: Mutex::new(None),
                local_ri_sync: StdMutex::new(None),
                ri_publish_notify: Arc::new(tokio::sync::Notify::new()),
                ri_publish_pending: AtomicBool::new(false),
                session_ready_notify: Arc::new(tokio::sync::Notify::new()),
                state: AtomicU64::new(RouterState::Starting as u64),
                started_at_ms: AtomicU64::new(now),
                tunnel_first_usable_out_ms: AtomicU64::new(0),
                tunnel_first_usable_in_ms: AtomicU64::new(0),
                shutdown_requested: AtomicBool::new(false),
                shutdown_started_ms: AtomicU64::new(0),
                external_ip: StdMutex::new(None),
                external_ip_v6: StdMutex::new(None),
                external_ip_source: StdMutex::new(crate::external_ip::Source::Unknown),
                external_ip_v6_source: StdMutex::new(crate::external_ip::Source::Unknown),
                upnp_status: StdMutex::new(None),
                ssu2_introducers: StdMutex::new(Vec::new()),
                ssu2_external_endpoint: StdMutex::new(None),
                ssu2_last_observed: StdMutex::new(None),
                congestion: StdMutex::new(Congestion::Low),
                publish_acks: StdMutex::new(std::collections::HashSet::new()),
                requested_routers: StdMutex::new(std::collections::HashMap::new()),
                ls_lookups: StdMutex::new(std::collections::HashMap::new()),
                lease_set_reply_keys: StdMutex::new(std::collections::VecDeque::new()),
                refresh_jobs: RefreshJobs::default(),
                dg_lookup_jobs: AtomicUsize::new(0),
                blinded_candidates: StdMutex::new(std::collections::HashSet::new()),
                ls_misses: StdMutex::new(std::collections::HashMap::new()),
                b33_resolver: StdMutex::new(None),
                hosted_destinations: StdMutex::new(None),
                netdb_routers: AtomicU64::new(0),
                netdb_leasesets: AtomicU64::new(0),
            }),
        }
    }

    // Router Identity and Keys: the identity itself and the signing and
    // encryption keys that belong to it.

    /// Returns the router's identity.
    pub fn identity(&self) -> &IdentityEx {
        &self.inner.identity
    }

    /// Returns the router's keys.
    pub fn keys(&self) -> &RouterKeys {
        &self.inner.keys
    }

    /// Serialized, signed local RouterInfo, refreshed when older than
    /// [`LOCAL_RI_MAX_AGE_MS`].
    ///
    /// It serves NTCP2 SessionConfirmed (m3p2) and periodic floodfill
    /// publication, both of which require a fresh timestamp; peers reject m3p2
    /// RouterInfos older than 90 minutes.
    pub async fn local_routerinfo_bytes(&self) -> Vec<u8> {
        let mut guard = self.inner.local_ri.lock().await;
        let now = now_ms();
        // The generation is read before the build begins: a probe that lands while
        // the build is running then leaves the stamped bytes stale, so the next
        // reader rebuilds instead of serving the old `mtu=` or `pq` options.
        let generation = self.inner.probed_uplink_generation.load(Ordering::Acquire);
        let (stamp, bytes) = match guard.as_ref() {
            Some((built_ms, cached_gen, bytes))
                if now.saturating_sub(*built_ms) < LOCAL_RI_MAX_AGE_MS
                    && *cached_gen == generation =>
            {
                (generation, bytes.clone())
            }
            _ => {
                let (built_gen, bytes) = self.build_stable_routerinfo();
                // Stamp the bytes only if the uplink consensus has not moved past them.
                if self.inner.probed_uplink_generation.load(Ordering::Acquire) == built_gen {
                    *guard = Some((now, built_gen, bytes.clone()));
                }
                (built_gen, bytes)
            }
        };
        // Keep the synchronous copy used by transport callbacks in step.
        if let Ok(mut sync) = self.inner.local_ri_sync.lock() {
            *sync = Some((now, stamp, bytes.clone()));
        }
        bytes
    }

    /// Synchronous variant of [`Self::local_routerinfo_bytes`] for transport
    /// callbacks that cannot await. The NTCP2 responder sends its RouterInfo
    /// right after establishment, and both sides resend every 25 plus or minus
    /// 25 minutes.
    ///
    /// `local_ri_sync` is held only for the cache read and write: the build
    /// refreshes the path-MTU resolution, whose listener calls back into
    /// [`Self::note_ssu2_probed_uplink`], and that call invalidates this very
    /// cache. Holding the lock across the build deadlocked the NTCP2 callback.
    pub fn local_routerinfo_bytes_sync(&self) -> Vec<u8> {
        let now = now_ms();
        // A probed-uplink change may have landed during the build; the pre-build
        // generation only guards the cache hit.
        let generation = self.inner.probed_uplink_generation.load(Ordering::Acquire);
        {
            let guard = self
                .inner
                .local_ri_sync
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some((built_ms, cached_gen, bytes)) = guard.as_ref() {
                if now.saturating_sub(*built_ms) < LOCAL_RI_MAX_AGE_MS
                    && *cached_gen == generation
                {
                    return bytes.clone();
                }
            }
        }
        let built = self.build_stable_routerinfo();
        let latest = self.inner.probed_uplink_generation.load(Ordering::Acquire);
        let mut guard = self
            .inner
            .local_ri_sync
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // Do not stamp over a fresher entry that another thread cached while this
        // build was running, and never cache bytes the consensus has already moved
        // past.
        let cache_is_fresher = guard.as_ref().is_some_and(|(built_ms, cached_gen, _)| {
            now.saturating_sub(*built_ms) < LOCAL_RI_MAX_AGE_MS && *cached_gen == latest
        });
        if built.0 == latest && !cache_is_fresher {
            *guard = Some((now, built.0, built.1.clone()));
        }
        built.1
    }

    /// Builds and signs the RouterInfo, retrying once when the build itself
    /// changed the SSU2 uplink consensus, since the MTU refresh inside it fires
    /// the listener that bumps the generation. Returns the generation the bytes
    /// belong to.
    fn build_stable_routerinfo(&self) -> (u64, Vec<u8>) {
        let before = self.inner.probed_uplink_generation.load(Ordering::Acquire);
        let mut bytes = self.build_signed_routerinfo();
        let mut generation = self.inner.probed_uplink_generation.load(Ordering::Acquire);
        if generation != before {
            bytes = self.build_signed_routerinfo();
            generation = self.inner.probed_uplink_generation.load(Ordering::Acquire);
        }
        (generation, bytes)
    }

    /// Builds and signs our RouterInfo with a fresh timestamp, using the same
    /// construction as at startup: NTCP2 address, floodfill cap and Ed25519
    /// signature.
    ///
    /// The published NTCP2 address uses the detected external IP when known.
    /// Publishing the bind address instead would offer a wildcard that cannot be
    /// dialed, so we would never be selected as a tunnel hop, or would trigger
    /// the reference host/source-mismatch ban (NTCP2 termination reason 17).
    fn build_signed_routerinfo(&self) -> Vec<u8> {
        use i2p_crypto::sign;
        let cfg = self.config();
        let cfg = cfg.as_ref();
        let keys = &self.inner.keys;
        let ntcp2_pub_b64 = i2p_core::i2p_base64::encode(keys.x25519_public.to_bytes());
        let ntcp2_iv_b64 = i2p_core::i2p_base64::encode(keys.ntcp2_iv);
        let external = self.inner.external_ip.lock().ok().and_then(|g| *g);
        // Detected IPv6, globally routable only: published for NTCP2 and, with
        // `advertise_direct`, for SSU2 as well, since no NAT is involved on IPv6
        // and the host firewall only needs the port open.
        let external_v6 = self
            .inner
            .external_ip_v6
            .lock()
            .ok()
            .and_then(|g| *g)
            .filter(|v6| i2p_core::router_info::is_globally_routable_host(&v6.to_string()));
        // Only families the listeners actually bind may be published (this falls
        // back to `bind_families` until the listener reports its socket after a
        // wildcard fallback): a `0.0.0.0` bind cannot answer IPv4-mapped or native
        // IPv6 peers, and a v6-only bind cannot answer IPv4 ones.
        let (ntcp2_bind_v4, ntcp2_bind_v6) = self
            .inner
            .ntcp2_bound_families
            .lock()
            .map(|g| *g)
            .unwrap_or_else(|_| bind_families(&cfg.ntcp2_bind_host));
        let host = if cfg.advertise_direct {
            // The user has forwarded, or will forward, the TCP port, so advertise it.
            match external {
                Some(ip) if ntcp2_bind_v4 => ip.to_string(),
                Some(_) => {
                    tracing::warn!(
                        bind = %cfg.ntcp2_bind_host,
                        "advertise_direct with an IPv6-only NTCP2 bind: the detected IPv4 address cannot be published"
                    );
                    cfg.ntcp2_bind_host.clone()
                }
                None => {
                    tracing::warn!(
                        bind = %cfg.ntcp2_bind_host,
                        "advertise_direct is enabled but no external IP was detected; \
                         publishing an UNPUBLISHED NTCP2 address"
                    );
                    cfg.ntcp2_bind_host.clone()
                }
            }
        } else {
            // Firewalled, which is the reference NAT default: keep the NTCP2 address
            // unpublished. Advertising a dialable address without port forwarding makes
            // peers time out and mark us unreachable, which in turn gets our peer tests
            // rejected (code 70).
            cfg.ntcp2_bind_host.clone()
        };
        // The published hybrid variant keeps `v=2` and carries the ML-KEM variant
        // in the separate `pq` option, where 0 means classic.
        let pq_version = {
            let v = cfg.ntcp2_pq_version();
            if v >= 3 {
                v
            } else {
                0
            }
        };
        let mut ri = RouterInfo::with_ntcp2_version(
            self.inner.identity.clone(),
            host,
            cfg.ntcp2_bind_port,
            ntcp2_pub_b64.clone(),
            ntcp2_iv_b64.clone(),
            pq_version,
        );
        // IPv6: a second NTCP2 address when direct advertising is enabled and a
        // globally routable v6 address was detected, since the dual-stack listener
        // answers both families. As with IPv4, a v6 address we cannot actually
        // accept makes peers time out, hence the same gating and the listener's
        // own family, because a v4-only bind cannot answer v6.
        if cfg.advertise_direct {
            if let Some(v6) = external_v6 {
                if ntcp2_bind_v6 {
                    ri.add_ntcp2_address_version(
                        v6.to_string(),
                        cfg.ntcp2_bind_port,
                        &ntcp2_pub_b64,
                        &ntcp2_iv_b64,
                        pq_version,
                    );
                } else {
                    tracing::debug!(
                        bind = %cfg.ntcp2_bind_host,
                        %v6,
                        "IPv6 address detected but the NTCP2 bind serves IPv4 only; not published"
                    );
                }
            }
        }
        // SSU2 (UDP) addresses, at most one per family. The order of preference is
        // this: first, a proven endpoint, with peer test message 5 received, is
        // published; second, with `advertise_direct`, the detected external v4 and
        // v6 addresses are published, since the operator asserts UDP reachability
        // and on IPv6 only the host firewall stands in the way; third, the
        // firewalled-style unpublished bind address is used with introducer
        // options and the "4B" caps, meaning family plus peer-test capability.
        //
        // A family whose real path MTU is below 1280 is not published at all
        // (ssu2-hybrid forbids SSU2 there), while the other family and NTCP2 keep
        // working.
        let mtu_res = self.current_mtu_resolution();
        let ssu2_static_b64 = i2p_core::i2p_base64::encode(keys.ssu2_static_public().to_bytes());
        let ssu2_intro_b64 = i2p_core::i2p_base64::encode(keys.ssu2_intro_key());
        let introducers: Vec<([u8; 32], u32, u64)> = self
            .inner
            .ssu2_introducers
            .lock()
            .ok()
            .map(|g| g.clone())
            .unwrap_or_default();
        let proven = self
            .inner
            .ssu2_external_endpoint
            .lock()
            .ok()
            .and_then(|g| *g);
        let mut ssu2_v4: Option<(String, u16, bool)> = None; // The host, port and published flag of one SSU2 address.
        let mut ssu2_v6: Option<(String, u16, bool)> = None;
        // Only families the UDP socket actually serves may be published: the
        // default `ssu2_bind_host = "0.0.0.0"` is an IPv4-only socket, so a v6
        // entry there would be a black hole every v6 peer would dial, and a
        // wildcard `[::]` fallback reports v4-only. A family the OS reports below
        // the SSU2 floor is excluded in the same way.
        let (ssu2_bind_v4, ssu2_bind_v6) = self
            .inner
            .ssu2_bound_families
            .lock()
            .map(|g| *g)
            .unwrap_or_else(|_| bind_families(&cfg.ssu2_bind_host));
        let ssu2_bind_v4 = ssu2_bind_v4 && mtu_res.v4.usable;
        let ssu2_bind_v6 = ssu2_bind_v6 && mtu_res.v6.usable;
        if let Some(ep) = proven {
            let entry = (ep.ip().to_string(), ep.port(), true);
            let served = if ep.is_ipv6() {
                ssu2_bind_v6
            } else {
                ssu2_bind_v4
            };
            if served {
                if ep.is_ipv6() {
                    ssu2_v6 = Some(entry);
                } else {
                    ssu2_v4 = Some(entry);
                }
            } else {
                tracing::debug!(
                    bind = %cfg.ssu2_bind_host,
                    endpoint = %ep,
                    "proven endpoint excluded: the SSU2 bind does not serve its family"
                );
            }
        }
        if cfg.advertise_direct {
            if ssu2_v4.is_none() && ssu2_bind_v4 {
                if let Some(ip) = external {
                    ssu2_v4 = Some((ip.to_string(), cfg.ssu2_bind_port, true));
                }
            }
            if ssu2_v6.is_none() && ssu2_bind_v6 {
                if let Some(v6) = external_v6 {
                    ssu2_v6 = Some((v6.to_string(), cfg.ssu2_bind_port, true));
                }
            }
        }
        if ssu2_v4.is_none() && ssu2_v6.is_none() {
            // Unpublished, firewalled-style address: the reference publishes one entry
            // carrying both family flags on a wildcard bind, and a peer resolves it by
            // its own family, so a missing family makes it drop our SessionConfirmed
            // with "Address not found".
            //
            // A `[::]` bind here is dual-stack (`bind_udp` clears `IPV6_V6ONLY`), so
            // both entries are legitimate; publishing only the v6 one made every IPv4
            // peer drop us (live56: 4 dials, 1 SessionCreated, 0 established).
            let bind: Option<std::net::IpAddr> = cfg.ssu2_bind_host.parse().ok();
            let dual_stack = match bind {
                Some(std::net::IpAddr::V6(ip)) => ip.is_unspecified(),
                Some(std::net::IpAddr::V4(_)) => false,
                None => cfg.ssu2_bind_host.is_empty(),
            };
            let fallback_v4 = ("0.0.0.0".to_string(), cfg.ssu2_bind_port, false);
            let fallback_v6 = ("::".to_string(), cfg.ssu2_bind_port, false);
            match bind {
                Some(std::net::IpAddr::V6(_)) => {
                    if ssu2_bind_v6 {
                        ssu2_v6 = Some(fallback_v6);
                    }
                    if dual_stack && ssu2_bind_v4 {
                        ssu2_v4 = Some(fallback_v4);
                    }
                }
                Some(std::net::IpAddr::V4(_)) => {
                    if ssu2_bind_v4 {
                        ssu2_v4 = Some(fallback_v4);
                    }
                }
                None => {
                    // A hostname leaves the family unknown, so the historical v4 entry is kept.
                    if ssu2_bind_v4 {
                        ssu2_v4 = Some((cfg.ssu2_bind_host.clone(), cfg.ssu2_bind_port, false));
                    }
                }
            }
        }
        // Interface MTU for both published families, taken from the shared cache:
        // these are the same values the SSU2 engine was started with, and no
        // adapter enumeration runs for each RouterInfo build.
        for (slot, v6_family) in [(&ssu2_v4, false), (&ssu2_v6, true)] {
            let Some((host, port, published)) = slot else {
                continue;
            };
            let (host, port, published) = (host.clone(), *port, *published);
            let info = if v6_family { &mtu_res.v6 } else { &mtu_res.v4 };
            let mtu = info.advertised;
            // Introducers apply only to the firewalled, unpublished form.
            let intros: &[([u8; 32], u32, u64)] = if published { &[] } else { &introducers };
            ri.add_ssu2_address(
                host,
                port,
                ssu2_static_b64.clone(),
                ssu2_intro_b64.clone(),
                "B".to_string(),
                intros,
            );
            ri.set_ssu2_address_mtu(!v6_family, mtu);
            // PQ hybrid SSU2, following the ssu2-hybrid specification: `pq` is
            // published on a published address only, and only for a usable family.
            // `set_ssu2_address_pq` then picks `4,3` when the path fits ML-KEM-768
            // and the ML-KEM-512-only `3` below that, so a narrow uplink keeps PQ
            // instead of losing it entirely.
            ri.set_ssu2_address_pq(!v6_family, cfg.ssu2_pq && published && info.usable);
        }
        // RouterInfo-level caps carry the bandwidth class (with `K` through `X`
        // folded to `L`, `O`, `P` or `X`), the floodfill `f`, reachability `R` or
        // `U` and congestion `D`, `E` or `G`. Address-level caps, such as the
        // family and the `B` and `C` SSU2 flags, live on the SSU2 address itself.
        let bandwidth = published_bandwidth_class(cfg);
        let reachable = proven.is_some()
            || (cfg.advertise_direct && (external.is_some() || external_v6.is_some()));
        ri.update_caps_property(
            bandwidth,
            cfg.is_floodfill,
            Some(reachable),
            self.congestion(),
        );
        if cfg.is_floodfill {
            // Floodfills publish their NetDB sizes in their RouterInfo.
            let (routers, leasesets) = self.netdb_counts();
            ri.properties
                .insert("routers".to_string(), routers.to_string());
            ri.properties
                .insert("leasesets".to_string(), leasesets.to_string());
        }
        ri.timestamp = now_ms();
        let canon = ri.canonical_bytes_without_sig();
        ri.signature = sign::sign_bytes(&keys.ed25519_signing, &canon);
        ri.serialize()
    }

    /// The router's 32-byte X25519 encryption public key, kept for diagnostics
    /// only: the console and I2PControl report it as the crypto key. It is not an
    /// identity, since everything that addresses this router uses
    /// `identity().ident_hash()`.
    pub fn public_key(&self) -> &[u8; 32] {
        self.inner.identity.public_key()
    }

    // Configuration: the live settings and the paths and families they
    // determine.

    /// Returns the router configuration, a cheap `Arc` clone of the live config.
    pub fn config(&self) -> Arc<Config> {
        match self.inner.config.lock() {
            Ok(g) => Arc::clone(&g),
            Err(e) => Arc::clone(&e.into_inner()),
        }
    }

    /// Remembers the configuration file path, where the settings page persists
    /// changes.
    pub fn set_config_path(&self, path: std::path::PathBuf) {
        if let Ok(mut g) = self.inner.config_path.lock() {
            *g = Some(path);
        }
    }

    /// Records the address families the NTCP2 listener actually bound as
    /// `(v4, v6)`. A wildcard `[::]` listener that fell back to `0.0.0.0` reports
    /// `(true, false)`, which invalidates the cached RouterInfo and requests a
    /// republish so that IPv6 is no longer advertised.
    pub fn set_ntcp2_bound_families(&self, families: (bool, bool)) {
        let changed = match self.inner.ntcp2_bound_families.lock() {
            Ok(mut guard) if *guard != families => {
                *guard = families;
                true
            }
            _ => false,
        };
        if changed {
            self.invalidate_bound_family_routerinfo();
        }
    }

    /// Records the address families the SSU2 socket actually bound as `(v4, v6)`.
    /// See [`Self::set_ntcp2_bound_families`].
    pub fn set_ssu2_bound_families(&self, families: (bool, bool)) {
        let changed = match self.inner.ssu2_bound_families.lock() {
            Ok(mut guard) if *guard != families => {
                *guard = families;
                true
            }
            _ => false,
        };
        if changed {
            self.invalidate_bound_family_routerinfo();
        }
    }

    /// Makes cached RouterInfo bytes unusable and queues a republish after a
    /// listener-family correction. The generation bump also invalidates an
    /// asynchronous cache build that already holds the lock.
    fn invalidate_bound_family_routerinfo(&self) {
        self.inner
            .probed_uplink_generation
            .fetch_add(1, Ordering::AcqRel);
        if let Ok(mut sync) = self.inner.local_ri_sync.lock() {
            *sync = None;
        }
        if let Ok(mut guard) = self.inner.local_ri.try_lock() {
            *guard = None;
        }
        self.request_ri_republish();
    }

    // SSU2 path MTU.

    /// The cached SSU2 path-MTU resolution for both families, recomputed only when
    /// the cache is older than [`crate::mtu::MTU_CACHE_TTL_MS`] and with the SSU2
    /// engine's in-band uplink consensus overlaid.
    ///
    /// This is the entry point for every reader that must not enumerate the OS
    /// adapters itself: the RouterInfo build, the console and diagnostics.
    pub fn current_mtu_resolution(&self) -> crate::mtu::MtuResolution {
        let mut res = self.cached_mtu_resolution();
        self.overlay_probed_uplink(&mut res);
        res
    }

    /// The cached OS and configuration resolution only, the base the SSU2 engine
    /// was configured with, without the in-band uplink overlay.
    fn cached_mtu_resolution(&self) -> crate::mtu::MtuResolution {
        if let Ok(g) = self.inner.mtu_resolution.lock() {
            if let Some((res, at)) = g.as_ref() {
                if at.elapsed() < std::time::Duration::from_millis(crate::mtu::MTU_CACHE_TTL_MS)
                {
                    return res.clone();
                }
            }
        }
        self.refresh_mtu_resolution()
    }

    /// Narrows the resolution to what the SSU2 engine proved about our own uplink.
    /// The engine's samples sit behind the OS view, as when a PPPoE, 6in4, DS-Lite
    /// or WireGuard hop intervenes, so they get the last word, per family.
    fn overlay_probed_uplink(&self, res: &mut crate::mtu::MtuResolution) {
        let (v4, v6) = self
            .inner
            .ssu2_probed_uplink
            .lock()
            .map(|g| (g.v4, g.v6))
            .unwrap_or((None, None));
        crate::mtu::apply_probed_uplink(&mut res.v4, v4);
        crate::mtu::apply_probed_uplink(&mut res.v6, v6);
    }

    /// Records the uplink MTU the SSU2 engine inferred in-band, per family. Called
    /// from the engine's datagram and tick path, it takes only short `StdMutex`
    /// locks, never awaits and never calls back into the engine.
    ///
    /// A real change invalidates the cached RouterInfo: the next build publishes
    /// `mtu=<effective>` and withholds `pq` when the uplink cannot carry the
    /// ML-KEM-768 handshake. A flapping measurement, such as a re-probe that
    /// rises and the next scan that falls again, is republished at most once
    /// per [`PROBED_UPLINK_REPUBLISH_INTERVAL`].
    pub fn note_ssu2_probed_uplink(&self, v4: Option<usize>, v6: Option<usize>) {
        let republish = {
            let Ok(mut g) = self.inner.ssu2_probed_uplink.lock() else {
                return;
            };
            if g.v4 == v4 && g.v6 == v6 {
                return;
            }
            g.v4 = v4;
            g.v6 = v6;
            let due = g
                .published_at
                .is_none_or(|at| at.elapsed() >= PROBED_UPLINK_REPUBLISH_INTERVAL);
            if due {
                g.published_at = Some(std::time::Instant::now());
            }
            due
        };
        // Both caches may still carry the old `mtu=` and `pq` options; the
        // generation stamp is what actually makes them unusable if a build holds
        // the async lock at this moment.
        self.inner
            .probed_uplink_generation
            .fetch_add(1, Ordering::AcqRel);
        if let Ok(mut sync) = self.inner.local_ri_sync.lock() {
            *sync = None;
        }
        if let Ok(mut g) = self.inner.local_ri.try_lock() {
            *g = None;
        }
        // Inside the anti-debounce window the change still has to go out: the
        // publisher republishes as soon as the window elapses, but the 39 minute
        // periodic tick must not be the only reminder.
        self.inner.ri_publish_pending.store(true, Ordering::Release);
        if republish {
            self.inner.ri_publish_notify.notify_waiters();
        }
    }

    /// Registers a lock-free callback invoked whenever the resolved path MTU is
    /// refreshed, whether by TTL expiry, a configuration update or an external
    /// IP change, so that the SSU2 engine stays aligned with the published
    /// RouterInfo.
    pub fn set_mtu_listener(&self, listener: MtuListener) {
        if let Ok(mut g) = self.inner.mtu_listener.lock() {
            *g = Some(listener);
        }
    }

    /// Forces a fresh resolution (configuration change, settings hot-apply or
    /// network change), caches it, and pushes the effective pair to the SSU2
    /// engine when a listener is registered.
    pub fn refresh_mtu_resolution(&self) -> crate::mtu::MtuResolution {
        let res = crate::mtu::resolve(&self.config());
        if let Ok(mut g) = self.inner.mtu_resolution.lock() {
            *g = Some((res.clone(), std::time::Instant::now()));
        }
        let listener = self
            .inner
            .mtu_listener
            .lock()
            .ok()
            .and_then(|g| g.clone());
        if let Some(cb) = listener {
            cb(res.v4.effective, res.v6.effective);
        }
        res
    }

    /// Replaces the live configuration and persists it to disk. The cached
    /// RouterInfo is invalidated and a republish is requested, so that changes
    /// to addresses or capabilities (`is_floodfill`, `advertise_direct`,
    /// proven endpoints) take effect on the next handshake or publish.
    pub async fn update_config(&self, cfg: Config) -> Result<()> {
        // Save next to the file we were loaded from, the old `data_dir`.
        let path = self.inner.config_path.lock().ok().and_then(|g| g.clone());
        if let Some(p) = path {
            cfg.save(&p)?;
        }
        // Bandwidth limits are hot-appliable; the reference limiter also applies
        // its setters live.
        self.inner.bandwidth.set_limits_with_burst(
            cfg.bandwidth_in_kbps,
            cfg.bandwidth_in_burst_kbps,
            cfg.bandwidth_out_kbps,
            cfg.bandwidth_out_burst_kbps,
        );
        // A different socket or configured MTU makes the in-band uplink samples
        // meaningless, since they were measured against the old base; the engine
        // also drops them itself when `set_mtu` lands.
        let probes_stale = {
            let old = self.config();
            old.ssu2_bind_host != cfg.ssu2_bind_host
                || old.ssu2_mtu4 != cfg.ssu2_mtu4
                || old.ssu2_mtu6 != cfg.ssu2_mtu6
        };
        if let Ok(mut g) = self.inner.config.lock() {
            *g = Arc::new(cfg);
        }
        if probes_stale {
            self.clear_probed_uplink();
        }
        // The cached path-MTU resolution still belongs to the old configuration.
        if let Ok(mut g) = self.inner.mtu_resolution.lock() {
            *g = None;
        }
        *self.inner.local_ri.lock().await = None;
        // Either wakes the publisher now or leaves the marker raised for the first
        // tick after the 180 s anti-debounce window.
        self.request_ri_republish();
        Ok(())
    }

    /// Drops the accumulated uplink consensus and makes the cached RouterInfo
    /// unusable.
    fn clear_probed_uplink(&self) {
        let due = {
            let Ok(mut g) = self.inner.ssu2_probed_uplink.lock() else {
                return;
            };
            if g.v4.is_none() && g.v6.is_none() {
                return;
            }
            let due = g
                .published_at
                .is_none_or(|at| at.elapsed() >= PROBED_UPLINK_REPUBLISH_INTERVAL);
            *g = ProbedUplink::default();
            due
        };
        self.inner
            .probed_uplink_generation
            .fetch_add(1, Ordering::AcqRel);
        if let Ok(mut sync) = self.inner.local_ri_sync.lock() {
            *sync = None;
        }
        // The anti-debounce contract is the same as for `note_ssu2_probed_uplink`:
        // the RouterInfo must go out once the window allows it, not 39 minutes
        // later.
        self.inner.ri_publish_pending.store(true, Ordering::Release);
        if due {
            self.inner.ri_publish_notify.notify_waiters();
        }
    }

    // External IP and NAT: how the world sees this router.

    /// Stores the external IPv4 address and where it came from. The cached
    /// RouterInfo is invalidated so that the next build publishes the real
    /// address.
    pub async fn set_external_ip_from(
        &self,
        ip: Option<IpAddr>,
        source: crate::external_ip::Source,
    ) {
        if let Ok(mut g) = self.inner.external_ip.lock() {
            *g = ip;
        }
        if let Ok(mut g) = self.inner.external_ip_source.lock() {
            *g = source;
        }
        // A network change: the interface and egress MTU are re-evaluated on the
        // next build.
        if let Ok(mut g) = self.inner.mtu_resolution.lock() {
            *g = None;
        }
        // The next RouterInfo is rebuilt with the new address, for m3p2 and for
        // publication.
        *self.inner.local_ri.lock().await = None;
        // A late detection by the retry task must republish immediately.
        self.inner.ri_publish_notify.notify_waiters();
    }

    /// The external IPv4 address detected at startup, if any.
    pub async fn external_ip(&self) -> Option<IpAddr> {
        self.inner.external_ip.lock().ok().and_then(|g| *g)
    }

    /// Source of the currently stored external IPv4 address.
    pub fn external_ip_source(&self) -> crate::external_ip::Source {
        self.inner
            .external_ip_source
            .lock()
            .map(|g| *g)
            .unwrap_or_default()
    }

    /// Stores the external IPv6 address and where it came from. It is published
    /// as a second NTCP2 address when `advertise_direct` is set.
    pub async fn set_external_ip_v6_from(
        &self,
        ip: Option<std::net::Ipv6Addr>,
        source: crate::external_ip::Source,
    ) {
        if let Ok(mut g) = self.inner.external_ip_v6.lock() {
            *g = ip;
        }
        if let Ok(mut g) = self.inner.external_ip_v6_source.lock() {
            *g = source;
        }
        if let Ok(mut g) = self.inner.mtu_resolution.lock() {
            *g = None;
        }
        *self.inner.local_ri.lock().await = None;
        self.inner.ri_publish_notify.notify_waiters();
    }

    /// The external IPv6 address detected at startup, whether from a local
    /// interface, the configuration or a peer report, if any.
    pub async fn external_ip_v6(&self) -> Option<std::net::Ipv6Addr> {
        self.inner.external_ip_v6.lock().ok().and_then(|g| *g)
    }

    /// Source of the currently stored external IPv6 address.
    pub fn external_ip_v6_source(&self) -> crate::external_ip::Source {
        self.inner
            .external_ip_v6_source
            .lock()
            .map(|g| *g)
            .unwrap_or_default()
    }

    /// Records the outcome of the last UPnP check, whether from startup
    /// detection or from the 20 minute maintenance pass.
    pub fn set_upnp_status(&self, status: crate::external_ip::UpnpStatus) {
        if let Ok(mut g) = self.inner.upnp_status.lock() {
            *g = Some(status);
        }
    }

    /// External network view for the console: the detected addresses and their
    /// source, the SSU2 reachability verdict, the UPnP state and the currently
    /// published introducers.
    ///
    /// It uses pure `StdMutex` reads, apart from the configuration `Arc` swap,
    /// so it can be called from the one-second status snapshot without an async
    /// borrow of a network component.
    pub fn network_status(&self) -> NetworkStatus {
        let external_ipv4 = self.inner.external_ip.lock().ok().and_then(|g| *g);
        let external_ipv4_source = self
            .inner
            .external_ip_source
            .lock()
            .map(|g| *g)
            .unwrap_or_default();
        let external_ipv6 = self.inner.external_ip_v6.lock().ok().and_then(|g| *g);
        let external_ipv6_source = self
            .inner
            .external_ip_v6_source
            .lock()
            .map(|g| *g)
            .unwrap_or_default();
        let ssu2_external_endpoint = self
            .inner
            .ssu2_external_endpoint
            .lock()
            .ok()
            .and_then(|g| *g);
        let ssu2_last_observed = self.inner.ssu2_last_observed.lock().ok().and_then(|g| *g);
        // A proven endpoint is an external address even when the NTCP2 publication
        // path never adopted one, so it is surfaced here to let the operator see
        // what a peer test proved dialable.
        let (external_ipv4, external_ipv4_source) = match (external_ipv4, ssu2_external_endpoint) {
            (None, Some(SocketAddr::V4(ep))) => (
                Some(IpAddr::V4(*ep.ip())),
                crate::external_ip::Source::Peer,
            ),
            _ => (external_ipv4, external_ipv4_source),
        };
        let (external_ipv6, external_ipv6_source) = match (external_ipv6, ssu2_external_endpoint) {
            (None, Some(SocketAddr::V6(ep))) => {
                (Some(*ep.ip()), crate::external_ip::Source::Peer)
            }
            _ => (external_ipv6, external_ipv6_source),
        };
        let ssu2_status = match (ssu2_external_endpoint, ssu2_last_observed) {
            (Some(_), _) => Ssu2NatStatus::Ok,
            (None, Some(_)) => Ssu2NatStatus::Testing,
            (None, None) => Ssu2NatStatus::Firewalled,
        };
        // The live configuration decides whether UPnP is on, while the stored status
        // is the last check's result. An enabled option with no completed check yet
        // reads as enabled rather than as a bogus failure.
        let upnp_status = if !self.config().upnp_enabled {
            crate::external_ip::UpnpStatus::Disabled
        } else {
            self.inner
                .upnp_status
                .lock()
                .ok()
                .and_then(|g| *g)
                .unwrap_or(crate::external_ip::UpnpStatus::Enabled)
        };
        let now_secs = now_ms() / 1000;
        let introducers = self
            .inner
            .ssu2_introducers
            .lock()
            .map(|g| {
                g.iter()
                    .map(|(peer_hash, relay_tag, expires)| IntroducerInfo {
                        peer_hash: *peer_hash,
                        relay_tag: *relay_tag,
                        expires_in_secs: expires.saturating_sub(now_secs),
                    })
                    .collect()
            })
            .unwrap_or_default();
        NetworkStatus {
            external_ipv4,
            external_ipv4_source,
            external_ipv6,
            external_ipv6_source,
            ssu2_status,
            ssu2_external_endpoint,
            ssu2_last_observed,
            upnp_status,
            introducers,
        }
    }

    /// Updates the published SSU2 introducer list (router hash, relay tag and
    /// expiration in seconds). The cached RouterInfo is invalidated so that the
    /// next build republishes the address options.
    pub async fn set_ssu2_introducers(&self, list: Vec<([u8; 32], u32, u64)>) {
        if let Ok(mut g) = self.inner.ssu2_introducers.lock() {
            *g = list;
        }
        *self.inner.local_ri.lock().await = None;
        // Two tasks wait on this notifier, the floodfill publisher and the SSU2
        // RouterInfo refresher, so it wakes all of them, not just one.
        self.inner.ri_publish_notify.notify_waiters();
    }

    /// An SSU2 endpoint proven reachable by a peer test, with message 5 received.
    /// It switches the published SSU2 address to a directly reachable host and
    /// port, which is how the reference publishes its address once the router
    /// status is healthy.
    pub async fn set_ssu2_external_endpoint(&self, ep: Option<SocketAddr>) {
        if let Ok(mut g) = self.inner.ssu2_external_endpoint.lock() {
            *g = ep;
        }
        *self.inner.local_ri.lock().await = None;
        // A proven endpoint changes our published address, so republish now.
        self.inner.ri_publish_notify.notify_waiters();
    }

    /// Records a `DeliveryStatus` token, which the reference keeps for comparison
    /// against the token it published with.
    pub fn record_publish_ack(&self, token: u32) {
        if let Ok(mut g) = self.inner.publish_acks.lock() {
            // The set is bounded: tokens are single-use and confirmed immediately, so
            // stale entries are worthless.
            if g.len() >= 64 {
                g.clear();
            }
            g.insert(token);
        }
    }

    /// Takes a recorded publish confirmation token, returning `true` when one was
    /// present. The RouterInfo publisher uses it to stop retrying.
    pub fn take_publish_ack(&self, token: u32) -> bool {
        self.inner
            .publish_acks
            .lock()
            .map(|mut g| g.remove(&token))
            .unwrap_or(false)
    }

    /// Pending-request matching for router-info lookups: returns `true` when a
    /// request for `hash` may be started, and records or increments the
    /// attempt; returns `false` when one is already in flight or completed
    /// within [`REQUEST_CACHE_TIME_MS`], or when `hash` has already consumed
    /// [`MAX_ROUTER_REQUEST_ATTEMPTS`] attempts.
    pub fn begin_router_request(&self, hash: [u8; 32]) -> bool {
        self.begin_request(hash, RequestKind::RouterInfo, None)
    }

    /// The lease-set flavour of [`Self::begin_router_request`]: it keeps the
    /// pending-request window open for a destination lookup while its walk is
    /// active. The shared registry carries the request kind so that the reply
    /// handlers can dispatch, and there is no attempt cap, since the walk is
    /// bounded by its hop state instead. Returns `true` when the window had
    /// expired, so a fresh cycle may start.
    ///
    /// `pool` is the routing context of the step being sent: it is recorded with
    /// the request so that a `DatabaseSearchReply` continues that walk instead of
    /// restarting it without a client pool. The last step for a key owns its reply;
    /// a walk of another pool keeps its own hop state and its own next step.
    pub fn begin_lease_set_request(&self, hash: [u8; 32], pool: Option<PoolId>) -> bool {
        self.begin_request(hash, RequestKind::LeaseSet, pool)
    }

    /// Routing context of the walk that last stepped for `hash`, which is what a
    /// `DatabaseSearchReply` for this key must continue. It is `None` when the
    /// walk is the router's own or when no lease-set step is recorded.
    pub fn router_request_pool(&self, hash: &[u8; 32]) -> Option<PoolId> {
        self.inner
            .requested_routers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(hash)
            .filter(|st| st.kind == RequestKind::LeaseSet)
            .and_then(|st| st.pool)
    }

    /// Remembers the floodfills a lease-set step is about to ask: only their
    /// `DatabaseSearchReply` may advance the walk.
    ///
    /// It is called with the hashes the step reserved right before their
    /// requests leave, so that the answer of a fast floodfill finds its slot.
    /// The set is bounded: one cycle asks at most [`LS_MAX_FLOODFILLS`] peers,
    /// and an entry that never answers costs only a slot until the cycle is
    /// cleared.
    pub fn note_lease_set_step_asked(&self, hash: &[u8; 32], targets: &[[u8; 32]]) {
        let mut g = self
            .inner
            .requested_routers
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let Some(st) = g.get_mut(hash) else { return };
        if st.kind != RequestKind::LeaseSet {
            return;
        }
        const MAX_ASKED: usize = LS_MAX_FLOODFILLS + 4;
        for target in targets {
            if !st.asked.contains(target) {
                st.asked.push(*target);
            }
        }
        while st.asked.len() > MAX_ASKED {
            st.asked.remove(0);
        }
    }

    /// A fresh lookup cycle starts for `hash`, and the floodfills of the previous
    /// one must not move it: their late replies belong to a walk that is already
    /// over.
    pub fn clear_lease_set_asked(&self, hash: &[u8; 32]) {
        let mut g = self
            .inner
            .requested_routers
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(st) = g.get_mut(hash) {
            st.asked.clear();
        }
    }

    /// Consumes the reply slot of `from`, returning `true` only for the first
    /// `DatabaseSearchReply` from a floodfill the active walk actually asked. A
    /// duplicate from the same peer, or a reply from a peer that merely knows the
    /// key, cannot move the walk.
    pub fn take_lease_set_reply(&self, hash: &[u8; 32], from: &[u8; 32]) -> bool {
        let mut g = self
            .inner
            .requested_routers
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let Some(st) = g.get_mut(hash) else {
            return false;
        };
        if st.kind != RequestKind::LeaseSet {
            return false;
        }
        match st.asked.iter().position(|h| h == from) {
            Some(i) => {
                st.asked.swap_remove(i);
                true
            }
            None => false,
        }
    }

    /// Generates a one-time ECIES reply key for a lease-set lookup sent from `pool`
    /// and remembers it under a fresh 8-byte tag: the answer comes back as an
    /// `Existing Session` garlic inside the pool's inbound tunnel, and only that
    /// destination's pool may open it ([`Self::take_lease_set_reply_key`]).
    pub fn register_lease_set_reply_key(&self, pool: PoolId) -> ([u8; 32], [u8; 8]) {
        use rand::Rng;
        let mut key = [0u8; 32];
        let mut tag = [0u8; 8];
        let mut rng = rand::rng();
        rng.fill_bytes(&mut key);
        rng.fill_bytes(&mut tag);
        let now = now_ms();
        let mut g = self
            .inner
            .lease_set_reply_keys
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        g.retain(|(_, _, _, at)| now.saturating_sub(*at) < LS_REPLY_KEY_TTL_MS);
        while g.len() >= LS_REPLY_KEYS_TRACKED {
            g.pop_front();
        }
        g.push_back((pool, tag, key, now));
        (key, tag)
    }

    /// Takes the reply key registered under `tag` for `pool`, returning `Some` only
    /// for the first arrival of an answer we asked, through the pool that asked.
    pub fn take_lease_set_reply_key(&self, pool: &PoolId, tag: &[u8; 8]) -> Option<[u8; 32]> {
        let now = now_ms();
        let mut g = self
            .inner
            .lease_set_reply_keys
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        g.retain(|(_, _, _, at)| now.saturating_sub(*at) < LS_REPLY_KEY_TTL_MS);
        let idx = g.iter().position(|(p, t, _, _)| p == pool && t == tag)?;
        g.remove(idx).map(|(_, _, key, _)| key)
    }

    /// A non-consuming lookup of [`Self::take_lease_set_reply_key`]: it lets the
    /// caller authenticate the answer first and consume the slot only when the
    /// frame really opened, so that a bogus frame cannot burn a live reply.
    pub fn lease_set_reply_key(&self, pool: &PoolId, tag: &[u8; 8]) -> Option<[u8; 32]> {
        let now = now_ms();
        let g = self
            .inner
            .lease_set_reply_keys
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        g.iter()
            .find(|(p, t, _, at)| {
                p == pool && t == tag && now.saturating_sub(*at) < LS_REPLY_KEY_TTL_MS
            })
            .map(|(_, _, key, _)| *key)
    }
    fn begin_request(&self, hash: [u8; 32], kind: RequestKind, pool: Option<PoolId>) -> bool {
        let now = now_ms();
        let mut g = self
            .inner
            .requested_routers
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // Entries live while fresh, in flight or cached, and maxed-out entries are
        // kept as tombstones for a longer window, so that a late reply cannot
        // silently restart the retry cycle.
        const GIVE_UP_WINDOW_MS: u64 = REQUEST_CACHE_TIME_MS * 8;
        g.retain(|_, st| now.saturating_sub(st.started_ms) < GIVE_UP_WINDOW_MS);
        match g.get_mut(&hash) {
            Some(st) => {
                let within_window = now.saturating_sub(st.started_ms) < REQUEST_CACHE_TIME_MS;
                match kind {
                    RequestKind::LeaseSet => {
                        st.kind = kind;
                        st.pool = pool;
                        st.started_ms = now; // The reply window stays open through this branch.
                        if within_window {
                            return false;
                        }
                        st.attempts = st.attempts.saturating_add(1);
                        true
                    }
                    RequestKind::RouterInfo => {
                        if st.attempts >= MAX_ROUTER_REQUEST_ATTEMPTS || within_window {
                            return false;
                        }
                        st.kind = kind;
                        st.pool = None;
                        st.started_ms = now;
                        st.attempts += 1;
                        true
                    }
                }
            }
            None => {
                g.insert(
                    hash,
                    RouterRequestState {
                        started_ms: now,
                        attempts: 1,
                        kind,
                        pool,
                        asked: Vec::new(),
                    },
                );
                true
            }
        }
    }

    /// Whether a request for `hash` is outstanding, meaning it started within
    /// [`REQUEST_CACHE_TIME_MS`]: this is the gate for `DatabaseSearchReply`
    /// processing, since the reference ignores unsolicited or late replies.
    pub fn router_request_pending(&self, hash: &[u8; 32]) -> bool {
        let now = now_ms();
        self.inner
            .requested_routers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(hash)
            .map(|st| now.saturating_sub(st.started_ms) < REQUEST_CACHE_TIME_MS)
            .unwrap_or(false)
    }

    /// Age of the request record for `hash` in milliseconds, the reply window the
    /// lookup walk measures itself against; `None` when no request is recorded.
    /// The reply-path diagnostics use it: a `DatabaseSearchReply` that reaches
    /// us through a reply tunnel carries no sender, so its age is the only way
    /// to tell whether the tunnel path answered inside the window or after the
    /// direct fallback.
    pub fn request_age_ms(&self, hash: &[u8; 32]) -> Option<u64> {
        let now = now_ms();
        self.inner
            .requested_routers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(hash)
            .map(|st| now.saturating_sub(st.started_ms))
    }

    /// Attempts consumed for `hash`, or 0 when it is unknown.
    pub fn router_request_attempts(&self, hash: &[u8; 32]) -> u32 {
        self.inner
            .requested_routers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(hash)
            .map(|st| st.attempts)
            .unwrap_or(0)
    }

    /// The request for `hash` has completed, with the RouterInfo or LeaseSet
    /// arrived: the record is dropped so that later replies count as late.
    pub fn complete_router_request(&self, hash: &[u8; 32]) {
        self.inner
            .requested_routers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(hash);
    }

    /// The kind of request recorded for `hash`, if any. The
    /// `DatabaseSearchReply` handler routes lease-set lookups to the hop walk
    /// and router-info lookups to the discovered-router requests.
    pub fn router_request_kind(&self, hash: &[u8; 32]) -> Option<RequestKind> {
        self.inner
            .requested_routers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(hash)
            .map(|st| st.kind)
    }

    /// The next step of a lease-set lookup walk: `Some((excluded, initial))` when
    /// a lookup should be sent now, where `initial` marks a fresh cycle that
    /// sends the closest-floodfill burst and otherwise a single next hop is
    /// meant; `None` when nothing may be sent at this instant because of pacing
    /// or because the cycle is exhausted, either aged past
    /// [`LS_REQUEST_MAX_AGE_MS`] or past [`LS_MAX_FLOODFILLS`] hops. In the
    /// exhausted case the request record is dropped so that a later attempt
    /// starts a fresh cycle, exactly as the reference timeout handler completes
    /// a request with failure.
    ///
    /// `immediate` skips the [`LS_MIN_HOP_INTERVAL_MS`] pacing for
    /// `DatabaseSearchReply`-driven hops, since the reference retries right away
    /// on a reply.
    ///
    /// `restart_exhausted` is set only by a blocking send, a stream with a SYN
    /// to deliver, as in `request_lease_set_now`: when the previous cycle is
    /// dead, it hands out a fresh one instead of reporting a lookup sent to 0
    /// floodfills and burning the SYN resend budget. Background refresh traffic
    /// keeps the terminating behaviour, so the floodfill cap still bounds a
    /// passive walk.
    ///
    /// `route` selects the walk, one per destination hash and routing context, so a
    /// client pool's walk and the router's own share neither the excluded set nor
    /// the reply window.
    pub fn lease_set_lookup_step(
        &self,
        hash: &[u8; 32],
        route: LookupRoute,
        now: u64,
        immediate: bool,
        restart_exhausted: bool,
    ) -> Option<(Vec<[u8; 32]>, bool, u64)> {
        let key = (*hash, route);
        let mut expire = false;
        let result = {
            let mut g = self
                .inner
                .ls_lookups
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if !g.contains_key(&key) && g.len() >= LS_LOOKUP_TRACKED {
                // A client resolving thousands of destinations must not grow this table
                // without limit: the oldest walk makes room, since its remaining hops are
                // the ones furthest from expiring and the next request simply starts a
                // fresh cycle.
                if let Some(oldest) = g
                    .iter()
                    .min_by_key(|(_, st)| st.started_ms)
                    .map(|(key, _)| *key)
                {
                    g.remove(&oldest);
                }
            }
            match g.get_mut(&key) {
                None => {
                    g.insert(
                        key,
                        LeaseSetLookupState {
                            started_ms: now,
                            last_hop_ms: now,
                            excluded: Vec::new(),
                        },
                    );
                    Some((Vec::new(), true, now))
                }
                Some(st) => {
                    let aged = now.saturating_sub(st.started_ms) > LS_REQUEST_MAX_AGE_MS;
                    let maxed = st.excluded.len() >= LS_MAX_FLOODFILLS;
                    if aged || maxed {
                        if restart_exhausted {
                            // A blocking send owns this lookup, so it starts over.
                            *st = LeaseSetLookupState {
                                started_ms: now,
                                last_hop_ms: now,
                                excluded: Vec::new(),
                            };
                            Some((Vec::new(), true, now))
                        } else {
                            expire = true;
                            g.remove(&key);
                            None
                        }
                    } else if !immediate
                        && now.saturating_sub(st.last_hop_ms) < LS_MIN_HOP_INTERVAL_MS
                    {
                        None
                    } else {
                        Some((st.excluded.clone(), false, st.started_ms))
                    }
                }
            }
        };
        if expire {
            // The walk is over: a late `DatabaseStore` or `DatabaseSearchReply` for
            // this key must no longer look pending.
            self.complete_router_request(hash);
        }
        result
    }

    /// Reserves the floodfills a step is about to ask, before the requests leave.
    ///
    /// Returns only the hashes this caller may send: a hash already in the walk's
    /// excluded set, put there by an earlier step, a fast repeat call or the
    /// `DatabaseSearchReply` handler racing the same step, is dropped instead of
    /// being asked twice in one hop. The hop clock still advances, so the losing
    /// caller does not re-pick immediately.
    pub fn lease_set_lookup_reserve(
        &self,
        hash: &[u8; 32],
        route: LookupRoute,
        targets: &[[u8; 32]],
        now: u64,
    ) -> Vec<[u8; 32]> {
        let mut fresh = Vec::with_capacity(targets.len());
        let mut g = self
            .inner
            .ls_lookups
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let Some(st) = g.get_mut(&(*hash, route)) else {
            return fresh;
        };
        for target in targets {
            if !st.excluded.contains(target) {
                st.excluded.push(*target);
                fresh.push(*target);
            }
        }
        st.last_hop_ms = now;
        fresh
    }

    /// Drops every walk for `hash`, whether the lease set arrived or the walk was
    /// abandoned: the next request starts a fresh cycle, whatever routing
    /// context it comes from.
    pub fn lease_set_lookup_clear(&self, hash: &[u8; 32]) {
        self.inner
            .ls_lookups
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|(key, _), _| key != hash);
    }

    /// Remembers that `hash` had no lease set under its own key. A destination
    /// that publishes an encrypted lease set stores it at the daily blinded hash
    /// instead, so the name resolver uses this mark to try the b33 route for
    /// real candidates only (live151: `zzz.i2p` and `stats.i2p` never resolved,
    /// while `i2p-projekt.i2p` was fine).
    pub fn note_blinded_candidate(&self, hash: &[u8; 32]) {
        let mut g = self
            .inner
            .blinded_candidates
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // Bounded, so a misbehaving client cannot grow this table without limit.
        if g.len() < 4_096 {
            g.insert(*hash);
        }
    }

    /// Reports whether `hash` has previously missed its plain lease set (see
    /// [`Self::note_blinded_candidate`]).
    pub fn is_blinded_candidate(&self, hash: &[u8; 32]) -> bool {
        self.inner
            .blinded_candidates
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(hash)
    }

    /// Records a plain lease-set miss for `hash`; returns `true` when the
    /// destination now deserves the ELS2 candidate mark.
    ///
    /// A miss is counted at most once per [`LS_MISS_DEBOUNCE_MS`] and the mark
    /// needs [`LS_MISS_THRESHOLD`] counted misses. Marking on the very first miss
    /// turned every cold plain destination into a blinded candidate, because one
    /// page load fires several parallel streams that all miss in the same tick.
    pub fn note_plain_ls_miss(&self, hash: &[u8; 32]) -> bool {
        let now = now_ms();
        let mut misses = self
            .inner
            .ls_misses
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        match misses.get_mut(hash) {
            Some((count, last_ms)) => {
                if now.saturating_sub(*last_ms) < LS_MISS_DEBOUNCE_MS {
                    return false;
                }
                *count = count.saturating_add(1);
                *last_ms = now;
                *count >= LS_MISS_THRESHOLD
            }
            None => {
                if misses.len() < LS_MISS_TRACKED {
                    misses.insert(*hash, (1, now));
                }
                false
            }
        }
    }

    /// Forgets the mark, whether the plain lease set was stored after all or the
    /// blinded route resolved it.
    #[allow(dead_code)] // Retained.
    pub fn clear_blinded_candidate(&self, hash: &[u8; 32]) {
        self.inner
            .blinded_candidates
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(hash);
        // The plain set is here, so the miss streak that led to the mark is over as
        // well.
        self.inner
            .ls_misses
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(hash);
    }

    /// Registers the b33 (blinded ELS2) resolver. Called once at startup,
    /// because the resolver needs a context itself and so cannot be part of
    /// [`RouterContext::new`].
    pub fn set_b33_resolver(&self, resolver: Arc<crate::b33::B33Resolver>) {
        *self
            .inner
            .b33_resolver
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(resolver);
    }

    /// Refreshes `target` through its daily blinded store hash when it is a known
    /// ELS2 inner destination.
    ///
    /// Returns `true` when a refresh was started; the caller must then skip the
    /// plain lease-set lookup, which can never succeed for an inner hash and would
    /// tell the floodfills which hidden destination is being reached.
    pub fn refresh_blinded_target(&self, target: &[u8; 32]) -> bool {
        let resolver = self
            .inner
            .b33_resolver
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        resolver.is_some_and(|r| r.refresh_if_blinded(target))
    }

    /// Registers the hosted-destination registry. Called once at startup, since
    /// the registry is built after the context.
    pub fn set_hosted_destinations(&self, registry: crate::dest::DestinationRegistry) {
        *self
            .inner
            .hosted_destinations
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(registry);
    }

    /// Tells the hosted streaming endpoints that the lease set for `key` arrived,
    /// so that packets parked behind its lookup go out at once.
    pub fn notify_leaseset_arrived(&self, key: &[u8; 32]) {
        let registry = self
            .inner
            .hosted_destinations
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(registry) = registry {
            registry.notify_leaseset_arrived(key);
        }
    }

    /// Notifies hosted destinations that a verified `LeaseSet2` for `key` landed
    /// in NetDB, so that destinations already tracking `key` immediately adopt
    /// the refreshed leases and avoid stale-lease cutoffs during long proxy
    /// downloads.
    pub fn notify_leaseset_stored(&self, key: &[u8; 32], ls2_bytes: &[u8]) {
        let registry = self
            .inner
            .hosted_destinations
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(registry) = registry {
            registry.notify_leaseset_arrived_with_bytes(key, Some(ls2_bytes));
        }
    }

    /// The floodfills already asked in the current walks for `hash`, across
    /// routing contexts, for diagnostics and tests.
    #[allow(dead_code)] // Retained.
    pub fn lease_set_lookup_excluded(&self, hash: &[u8; 32]) -> Vec<[u8; 32]> {
        let mut out: Vec<[u8; 32]> = Vec::new();
        let g = self
            .inner
            .ls_lookups
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        for st in g
            .iter()
            .filter(|((key, _), _)| key == hash)
            .map(|(_, st)| st)
        {
            for asked in &st.excluded {
                if !out.contains(asked) {
                    out.push(*asked);
                }
            }
        }
        out
    }

    /// Admits one background lease-set refresh job inside the router-wide budget
    /// ([`MAX_REFRESH_JOBS`]).
    ///
    /// The returned ticket returns the slot on drop, so a job that ends early,
    /// by deadline, cancelled session or panic, cannot leak it. `None` means the
    /// budget is exhausted: the refresh is skipped rather than queued, since a
    /// queue of refreshes would only delay the ones already running.
    pub fn begin_refresh_job(&self) -> Option<RefreshTicket> {
        let jobs = &self.inner.refresh_jobs;
        let admitted = jobs
            .active
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                (current < MAX_REFRESH_JOBS).then_some(current + 1)
            })
            .is_ok();
        if !admitted {
            jobs.refused.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        jobs.started.fetch_add(1, Ordering::Relaxed);
        Some(RefreshTicket { ctx: self.clone() })
    }

    /// The counters of the background refresh jobs.
    pub fn refresh_job_stats(&self) -> RefreshJobStats {
        let jobs = &self.inner.refresh_jobs;
        RefreshJobStats {
            active: jobs.active.load(Ordering::Acquire),
            started: jobs.started.load(Ordering::Relaxed),
            refused: jobs.refused.load(Ordering::Relaxed),
        }
    }

    /// Admits one datagram-driven lease-set lookup inside the router-wide budget
    /// ([`MAX_DG_LOOKUP_JOBS`]). The ticket returns the slot on drop, and the
    /// per-destination semaphore bounds each session separately.
    pub fn begin_dg_lookup_job(&self) -> Option<DgLookupTicket> {
        let jobs = &self.inner.dg_lookup_jobs;
        let admitted = jobs
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                (current < MAX_DG_LOOKUP_JOBS).then_some(current + 1)
            })
            .is_ok();
        if !admitted {
            return None;
        }
        Some(DgLookupTicket { ctx: self.clone() })
    }

    /// Datagram-driven lease-set lookups running at this moment.
    pub fn dg_lookup_jobs(&self) -> usize {
        self.inner.dg_lookup_jobs.load(Ordering::Acquire)
    }

    /// NetDB sizes last recorded for floodfill statistics.
    pub fn netdb_counts(&self) -> (u64, u64) {
        (
            self.inner.netdb_routers.load(Ordering::Relaxed),
            self.inner.netdb_leasesets.load(Ordering::Relaxed),
        )
    }

    /// Records the current NetDB sizes and invalidates the cached RouterInfo so
    /// that the next build publishes fresh `routers` and `leasesets` properties.
    pub async fn set_netdb_counts(&self, routers: usize, leasesets: usize) {
        let r = routers as u64;
        let l = leasesets as u64;
        // Both swaps must happen unconditionally, with no short-circuiting.
        let prev_r = self.inner.netdb_routers.swap(r, Ordering::Relaxed);
        let prev_l = self.inner.netdb_leasesets.swap(l, Ordering::Relaxed);
        if prev_r != r || prev_l != l {
            *self.inner.local_ri.lock().await = None;
            self.inner.ri_publish_notify.notify_waiters();
        }
    }

    /// The SSU2 endpoint as observed by the last peer test, not yet proven.
    #[allow(dead_code)] // Retained.
    pub async fn ssu2_last_observed(&self) -> Option<SocketAddr> {
        self.inner.ssu2_last_observed.lock().ok().and_then(|g| *g)
    }

    /// Records the endpoint observed by a peer test (message 7 Address block).
    pub async fn set_ssu2_last_observed(&self, ep: Option<SocketAddr>) {
        if let Ok(mut g) = self.inner.ssu2_last_observed.lock() {
            *g = ep;
        }
    }

    /// The SSU2 endpoint proven reachable, if any.
    pub async fn ssu2_external_endpoint(&self) -> Option<SocketAddr> {
        self.inner
            .ssu2_external_endpoint
            .lock()
            .ok()
            .and_then(|g| *g)
    }

    /// The current published congestion state, as the RouterInfo-level caps
    /// letter.
    pub fn congestion(&self) -> Congestion {
        self.inner.congestion.lock().map(|g| *g).unwrap_or_default()
    }

    /// Updates the congestion state: when it changed, the cached RouterInfo is
    /// invalidated and the publisher woken so that the new caps letter goes out
    /// immediately. Returns `true` when the state changed.
    pub async fn set_congestion(&self, c: Congestion) -> bool {
        let changed = match self.inner.congestion.lock() {
            Ok(mut g) if *g != c => {
                *g = c;
                true
            }
            _ => false,
        };
        if changed {
            *self.inner.local_ri.lock().await = None;
            self.inner.ri_publish_notify.notify_waiters();
        }
        changed
    }

    /// Notifier woken when the RouterInfo changed materially; the publisher task
    /// selects on it in addition to its periodic ticker.
    pub fn ri_publish_notify(&self) -> Arc<tokio::sync::Notify> {
        self.inner.ri_publish_notify.clone()
    }

    /// Marks the RouterInfo as changed and wakes the publisher. If the
    /// anti-debounce window is still open, the publisher keeps the marker raised
    /// and republishes as soon as the window elapses.
    pub fn request_ri_republish(&self) {
        self.inner.ri_publish_pending.store(true, Ordering::Release);
        self.inner.ri_publish_notify.notify_waiters();
    }

    /// Whether a republish is owed from a change that landed inside the
    /// anti-debounce window; a read-only peek for the publisher loop.
    pub fn ri_republish_pending(&self) -> bool {
        self.inner.ri_publish_pending.load(Ordering::Acquire)
    }

    /// Consumes the pending-republish marker. The publisher calls this only once
    /// it actually starts publishing, so a change that lands during the publish
    /// cycle is still republished afterwards.
    pub fn take_ri_republish_pending(&self) -> bool {
        self.inner.ri_publish_pending.swap(false, Ordering::AcqRel)
    }

    /// Wakes when a transport session was registered.
    ///
    /// Like `NetDb::peer_notify`, the waiter must arm its
    /// [`tokio::sync::futures::Notified`] before reading the count it is waiting
    /// on; the startup gate keeps a periodic re-check as a fallback.
    pub fn session_ready_notify(&self) -> Arc<tokio::sync::Notify> {
        self.inner.session_ready_notify.clone()
    }

    // Router State Management: the transitions and readings of the router's
    // life.

    /// Returns the current router state.
    pub fn state(&self) -> RouterState {
        match self.inner.state.load(Ordering::Acquire) {
            0 => RouterState::Starting,
            1 => RouterState::Running,
            2 => RouterState::ShuttingDown,
            3 => RouterState::Stopped,
            _ => RouterState::Stopped,
        }
    }

    /// Sets the router state.
    pub fn set_state(&self, state: RouterState) {
        self.inner.state.store(state as u64, Ordering::Release);
    }

    /// Checks whether the router is running.
    #[allow(dead_code)] // A unit-test entry point.
    pub fn is_running(&self) -> bool {
        self.state().is_running()
    }

    /// Checks whether the router is active, that is starting or running.
    #[allow(dead_code)] // A unit-test entry point.
    pub fn is_active(&self) -> bool {
        self.state().is_active()
    }

    /// Requests a graceful shutdown.
    pub fn request_shutdown(&self) {
        self.inner.shutdown_requested.store(true, Ordering::Release);
        let _ = self.inner.shutdown_started_ms.compare_exchange(
            0,
            now_ms().max(1),
            Ordering::AcqRel,
            Ordering::Relaxed,
        );
        self.set_state(RouterState::ShuttingDown);
    }

    /// Checks whether shutdown has been requested.
    pub fn is_shutdown_requested(&self) -> bool {
        self.inner.shutdown_requested.load(Ordering::Acquire)
    }

    /// Wall-clock timestamp in ms when shutdown was first requested, if it is
    /// active.
    pub fn shutdown_started_ms(&self) -> Option<u64> {
        let ts = self.inner.shutdown_started_ms.load(Ordering::Acquire);
        (ts != 0).then_some(ts)
    }

    // Uptime: how long the router has been running.

    /// Returns the timestamp when the router was started, in ms since the epoch.
    pub fn started_at_ms(&self) -> u64 {
        self.inner.started_at_ms.load(Ordering::Acquire)
    }

    /// Returns the router uptime in milliseconds.
    pub fn uptime_ms(&self) -> u64 {
        now_ms().saturating_sub(self.started_at_ms())
    }

    /// Records the first moment a usable tunnel of the given `inbound` direction
    /// appeared on this router instance. The instance owns the reading, while
    /// the process-wide gauge is mirrored once for legacy readers. Returns
    /// `true` when this call set the stamp.
    pub fn note_first_usable_tunnel(&self, inbound: bool, at_ms: u64) -> bool {
        if at_ms == 0 {
            return false;
        }
        let slot = if inbound {
            &self.inner.tunnel_first_usable_in_ms
        } else {
            &self.inner.tunnel_first_usable_out_ms
        };
        if slot
            .compare_exchange(0, at_ms, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return false;
        }
        let gauge = if inbound {
            &i2p_metrics::METRICS.tunnel_first_usable_in_ms
        } else {
            &i2p_metrics::METRICS.tunnel_first_usable_out_ms
        };
        if gauge.get() == 0 {
            gauge.set(at_ms);
        }
        true
    }

    /// The first usable-tunnel stamp of this instance, in wall-clock ms, with
    /// `0` meaning none yet.
    pub fn tunnel_first_usable_ms(&self, inbound: bool) -> u64 {
        if inbound {
            self.inner
                .tunnel_first_usable_in_ms
                .load(Ordering::Acquire)
        } else {
            self.inner
                .tunnel_first_usable_out_ms
                .load(Ordering::Acquire)
        }
    }

    /// Returns the router uptime as a `Duration`.
    pub fn uptime(&self) -> Duration {
        Duration::from_millis(self.uptime_ms())
    }

    // Session Management: routes, metadata and the maintenance of live
    // sessions.

    /// Read guard of the session routes. Poison recovery is deliberate: the map
    /// stays structurally valid, and one panicking task must not take every send
    /// path down with it.
    fn sessions_read(&self) -> SessionRoutesRead<'_> {
        self.inner.sessions.read().unwrap_or_else(|e| e.into_inner())
    }

    /// Write guard of the session routes, with the same poison recovery as
    /// [`Self::sessions_read`].
    fn sessions_write(&self) -> SessionRoutesWrite<'_> {
        self.inner
            .sessions
            .write()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// Records the transport and direction of a session being registered.
    ///
    /// Transports call this next to [`Self::register_session`], which stays
    /// keyed by peer alone, since the send path must not care which transport
    /// carries a peer. The entry lives exactly as long as the session and is
    /// dropped by [`Self::remove_session_if`].
    pub fn note_session(&self, peer: [u8; 32], meta: SessionMeta) {
        if let Ok(mut g) = self.inner.session_meta.lock() {
            g.insert(peer, meta);
        }
    }

    /// Classifies a peer's active transport and direction from `session_meta`.
    /// Called only on the slow backlog-drop path, so the happy send path pays no
    /// extra lock traffic.
    pub fn session_route_kind(&self, peer: &[u8; 32]) -> SessionRouteKind {
        let Ok(g) = self.inner.session_meta.lock() else {
            return SessionRouteKind::Unknown;
        };
        match g.get(peer) {
            Some(meta) => match meta.transport {
                SessionTransport::Ntcp2 if meta.outbound => SessionRouteKind::Ntcp2Out,
                SessionTransport::Ntcp2 => SessionRouteKind::Ntcp2In,
                SessionTransport::Ssu2 => SessionRouteKind::Ssu2,
            },
            None => SessionRouteKind::Unknown,
        }
    }

    /// Registers a new session for a peer, returning the previous sender for
    /// this peer, if any. The caller should drop it so that the replaced session
    /// terminates, because the reference keeps at most one session per router.
    ///
    /// Messages queued while the session was being dialed, the dial-on-demand
    /// backlog, are flushed into the new session.
    pub async fn register_session(
        &self,
        peer: [u8; 32],
        tx: mpsc::Sender<I2npOutbound>,
    ) -> Option<mpsc::Sender<I2npOutbound>> {
        // The new session route is published BEFORE the pending queues are drained,
        // so that a concurrent sender which inserts into `pending_sends` or
        // `pending_transit_sends` and then re-checks `sessions_read()` observes the
        // live route, while any sender that inserted earlier is seen here. This
        // eliminates the `NoSession` to `register_session` to queue TOCTOU race.
        let previous = {
            let mut routes = self.sessions_write();
            // A re-registration of the very same channel, as during a
            // dial-on-demand flush, keeps its probe and its transit gate; a
            // replaced session starts with neither.
            let same = routes
                .get(&peer)
                .is_some_and(|route| route.tx.same_channel(&tx));
            let probe = if same {
                routes.get(&peer).and_then(|route| route.probe.clone())
            } else {
                None
            };
            let gate = if same {
                routes
                    .get(&peer)
                    .map(|route| Arc::clone(&route.gate))
                    .unwrap_or_else(|| Arc::new(TransitGate::new()))
            } else {
                Arc::new(TransitGate::new())
            };
            let activity = if same {
                routes
                    .get(&peer)
                    .map(|route| Arc::clone(&route.activity))
                    .unwrap_or_else(|| Arc::new(SessionActivity::new(now_ms() / 1000)))
            } else {
                Arc::new(SessionActivity::new(now_ms() / 1000))
            };
            routes
                .insert(
                    peer,
                    SessionRoute {
                        tx: tx.clone(),
                        probe,
                        gate,
                        activity,
                    },
                )
                .map(|route| route.tx)
        };
        // Any live session (inbound or outbound) proves the peer is reachable
        // right now, clearing any soft transit dial backoff immediately.
        self.clear_dial_soft_backoff(&peer);
        let pending: Vec<PendingTransitEntry> = self
            .take_pending_sends_with_deadlines(&peer)
            .into_iter()
            .map(|(dl, msg)| (dl, msg, None))
            .collect();
        let transit_pending = self.take_pending_transit_sends_with_deadlines(&peer);
        let queued = pending.len();
        let flushed = self
            .flush_pending(
                &peer,
                &tx,
                pending,
                false,
                queued_class_of,
                |p, m, deadline, _| self.queue_i2np_with_deadline(p, m, deadline),
            )
            .await;
        // The transit dial queue flushes strictly under `SendClass::Transit`: a
        // forwarded build or endpoint delivery booked to the local shaper class
        // would let foreign traffic skip the transit backlog rules.
        let transit_queued = transit_pending.len();
        let transit_flushed = self
            .flush_pending(
                &peer,
                &tx,
                transit_pending,
                true,
                |_| SendClass::Transit,
                |p, m, deadline, rb| self.queue_transit_i2np_requeue(p, m, deadline, rb),
            )
            .await;
        if queued > 0 {
            debug!(peer=?peer, queued, flushed, "dial-on-demand: flushed queued messages into new session");
        }
        if transit_queued > 0 {
            debug!(
                peer=?peer,
                queued = transit_queued,
                flushed = transit_flushed,
                "dial-on-demand: flushed queued transit messages into new session"
            );
        }
        // The pool startup gate waits for the first session, while a periodic
        // re-check stays as its fallback.
        self.inner.session_ready_notify.notify_waiters();
        previous
    }

    /// Flushes one dial-on-demand batch into the new session sink, paced by the
    /// outbound limiter, since flushed messages never passed through `send_i2np`.
    /// `class_of` picks the shaper class per message, so local messages keep their
    /// own [`queued_class_of`] while the transit batch is always
    /// [`SendClass::Transit`]; `requeue` puts a message the channel did not take
    /// back into its own queue while preserving its original deadline. Returns how
    /// many messages were accepted.
    async fn flush_pending(
        &self,
        peer: &[u8; 32],
        tx: &mpsc::Sender<I2npOutbound>,
        pending: Vec<PendingTransitEntry>,
        track_transit_diag: bool,
        class_of: impl Fn(&I2npOutbound) -> SendClass,
        requeue: impl Fn([u8; 32], I2npOutbound, u64, Option<TransitRollback>) -> bool,
    ) -> usize {
        struct InFlushGuard<'a> {
            counter: Option<&'a AtomicUsize>,
            remaining: usize,
        }
        impl<'a> InFlushGuard<'a> {
            fn new(counter: Option<&'a AtomicUsize>, count: usize) -> Self {
                if let Some(c) = counter {
                    if count > 0 {
                        c.fetch_add(count, Ordering::Relaxed);
                    }
                }
                Self {
                    counter,
                    remaining: count,
                }
            }
            fn dec(&mut self, n: usize) {
                let d = n.min(self.remaining);
                self.remaining -= d;
                if let Some(c) = self.counter {
                    if d > 0 {
                        let _ = c.try_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
                            Some(cur.saturating_sub(d))
                        });
                    }
                }
            }
        }
        impl Drop for InFlushGuard<'_> {
            fn drop(&mut self) {
                if self.remaining > 0 {
                    let d = self.remaining;
                    self.remaining = 0;
                    if let Some(c) = self.counter {
                        let _ = c.try_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
                            Some(cur.saturating_sub(d))
                        });
                    }
                }
            }
        }

        let mut flushed = 0usize;
        let total = pending.len();
        let mut in_flush_guard = InFlushGuard::new(
            track_transit_diag.then_some(&self.inner.transit_pending_stats.in_flush),
            total,
        );
        for (idx, (deadline_ms, msg, mut rollback)) in pending.into_iter().enumerate() {
            FLUSH_STORM.tick("register_session_flush");
            let now = now_ms();
            if now >= deadline_ms {
                if track_transit_diag && transit_diagnostics_enabled() {
                    self.inner
                        .transit_pending_stats
                        .flushed_expired_before_limiter
                        .fetch_add(1, Ordering::Relaxed);
                }
                in_flush_guard.dec(1);
                debug!(peer=?peer, "dial-on-demand: dropping expired queued message before pacing");
                continue;
            }
            // The reservation is committed only when the channel took the message:
            // a full or closed channel re-queues it with its original deadline,
            // never extending the TTL or the I2NP `exp`.
            let size = msg.approx_size() as u64;
            let class = class_of(&msg);
            let remaining = Duration::from_millis(deadline_ms.saturating_sub(now));
            let Ok(reserved) = tokio::time::timeout(
                remaining,
                self.inner.bandwidth.reserve_out(msg.approx_size(), class),
            )
            .await
            else {
                if track_transit_diag && transit_diagnostics_enabled() {
                    self.inner
                        .transit_pending_stats
                        .flushed_expired_in_limiter
                        .fetch_add(1, Ordering::Relaxed);
                }
                in_flush_guard.dec(1);
                debug!(peer=?peer, "dial-on-demand: queued message expired while waiting for limiter");
                continue;
            };
            // Re-check after awaiting the limiter, so that a message which crossed its
            // deadline during pacing is never handed to the session channel.
            if now_ms() >= deadline_ms {
                reserved.release();
                if track_transit_diag && transit_diagnostics_enabled() {
                    self.inner
                        .transit_pending_stats
                        .flushed_expired_in_limiter
                        .fetch_add(1, Ordering::Relaxed);
                }
                in_flush_guard.dec(1);
                debug!(peer=?peer, "dial-on-demand: dropping message that expired during limiter wait");
                continue;
            }
            match tx.try_send(msg) {
                Ok(()) => {
                    reserved.commit();
                    if let Some(rb) = rollback.as_mut() {
                        rb.disarm();
                    }
                    in_flush_guard.dec(1);
                    self.note_session_outbound(peer, 1, size);
                    flushed += 1;
                    if track_transit_diag && transit_diagnostics_enabled() {
                        self.inner
                            .transit_pending_stats
                            .flushed_sent
                            .fetch_add(1, Ordering::Relaxed);
                    }
                }
                Err(mpsc::error::TrySendError::Full(msg)) => {
                    reserved.release();
                    in_flush_guard.dec(1);
                    // The session channel is full, so keep the message queued under its
                    // original deadline, never refreshing the TTL or the I2NP `exp`.
                    if requeue(*peer, msg, deadline_ms, rollback) {
                        if track_transit_diag && transit_diagnostics_enabled() {
                            self.inner
                                .transit_pending_stats
                                .flushed_requeued
                                .fetch_add(1, Ordering::Relaxed);
                        }
                    } else {
                        if track_transit_diag && transit_diagnostics_enabled() {
                            self.inner
                                .transit_pending_stats
                                .flushed_requeue_dropped
                                .fetch_add(1, Ordering::Relaxed);
                        }
                        debug!(peer=?peer, "dial-on-demand: queue full or expired, dropping message");
                    }
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    reserved.release();
                    let dropped = total - idx;
                    in_flush_guard.dec(dropped);
                    if track_transit_diag && transit_diagnostics_enabled() {
                        self.inner
                            .transit_pending_stats
                            .flushed_closed_dropped
                            .fetch_add(dropped as u64, Ordering::Relaxed);
                    }
                    break;
                }
            }
        }
        flushed
    }

    /// Removes a session for a peer.
    #[allow(dead_code)] // Retained.
    pub async fn remove_session(&self, peer: &[u8; 32]) {
        // The route entry carries the probe and the transit gate, so removing the
        // entry drops all three.
        self.sessions_write().remove(peer);
        if let Ok(mut meta) = self.inner.session_meta.lock() {
            meta.remove(peer);
        }
    }

    /// Removes the session for `peer` only if it is still the given sender.
    ///
    /// This guards against a stale session watcher, an old connection that died
    /// after being replaced, removing the new live session.
    pub async fn remove_session_if(&self, peer: &[u8; 32], tx: &mpsc::Sender<I2npOutbound>) {
        let mut routes = self.sessions_write();
        if routes
            .get(peer)
            .map(|route| route.tx.same_channel(tx))
            .unwrap_or(false)
        {
            routes.remove(peer);
            // The route is gone, so the monitor must no longer report a transport for
            // this peer; a replacement notes its own transport in due course.
            if let Ok(mut meta) = self.inner.session_meta.lock() {
                meta.remove(peer);
            }
        }
    }

    /// The sender currently registered for `peer`, if any.
    ///
    /// This lets a transport tear its own route down without racing a concurrent
    /// replacement: close the connection, then call [`Self::remove_session_if`]
    /// with this sender, and a newer session's sender survives untouched.
    pub async fn session_sender(&self, peer: &[u8; 32]) -> Option<mpsc::Sender<I2npOutbound>> {
        self.sessions_read().get(peer).map(|route| route.tx.clone())
    }

    /// True when `tx` was the registered sender for `peer` but a different
    /// sender has replaced it, meaning a newer session took over the route.
    /// False when `tx` is still registered, or when nothing is registered at
    /// all, in which case the owner died without a successor and may register
    /// again for recovery.
    pub async fn session_superseded(
        &self,
        peer: &[u8; 32],
        tx: &mpsc::Sender<I2npOutbound>,
    ) -> bool {
        self.sessions_read()
            .get(peer)
            .map(|route| !route.tx.same_channel(tx))
            .unwrap_or(false)
    }

    /// True while `tx` is still the registered sender for `peer`, the session
    /// pump's own route. When this turns false, the pump's sender was replaced
    /// by a newer session or removed, and the pump winds down.
    pub async fn session_holds(&self, peer: &[u8; 32], tx: &mpsc::Sender<I2npOutbound>) -> bool {
        self.sessions_read()
            .get(peer)
            .map(|route| route.tx.same_channel(tx))
            .unwrap_or(false)
    }

    /// Sends an I2NP message to a peer.
    ///
    /// This is the single outbound choke point for sessions and tunnel data
    /// cells alike: outbound bandwidth is paced here, as the reference limiter
    /// requests allocation at the transport layer, and the peer's profile
    /// records the traffic, but only for a message that actually has a live
    /// route (see below).
    pub async fn send_i2np(&self, peer: &[u8; 32], msg: I2npOutbound) -> Result<()> {
        self.send_i2np_class(peer, msg, SendClass::Local).await
    }

    /// Best-effort control-plane send with a short [`CONTROL_REPLY_SEND_TIMEOUT`]
    /// cap on session-sink reservation so a single backlogged peer cannot stall
    /// an inbound Control-lane worker for `SESSION_SEND_TIMEOUT` (10 s).
    pub async fn send_i2np_best_effort(&self, peer: &[u8; 32], msg: I2npOutbound) -> Result<()> {
        match self
            .send_i2np_owned_with_timeout(
                peer,
                msg,
                SendClass::Local,
                Some(CONTROL_REPLY_SEND_TIMEOUT),
            )
            .await
        {
            Ok(()) => Ok(()),
            Err((_, e)) => Err(e),
        }
    }

    /// [`Self::send_i2np`] with an explicit shaper class.
    ///
    /// The caller decides the class. The message type alone no longer promotes
    /// anything to the queue-skipping build class: a build we forward, or answer
    /// for somebody else's tunnel, is transit traffic, so only the tunnel manager's
    /// own build requests are [`SendClass::Build`]. Everything else is `Local` for
    /// our own traffic or `Transit` for a forwarded cell or build.
    pub async fn send_i2np_class(
        &self,
        peer: &[u8; 32],
        msg: I2npOutbound,
        class: SendClass,
    ) -> Result<()> {
        match self.send_i2np_owned(peer, msg, class).await {
            Ok(()) => Ok(()),
            Err((_, e)) => Err(e),
        }
    }

    /// [`Self::send_i2np_class`] that hands the message back when it could not be
    /// handed to a transport.
    ///
    /// The forward queue's dial-on-demand fallback needs the message on failure,
    /// and cloning it per cell was the cost this avoids. Only a message that
    /// really reached a session sink is consumed.
    pub async fn send_i2np_owned(
        &self,
        peer: &[u8; 32],
        msg: I2npOutbound,
        class: SendClass,
    ) -> std::result::Result<(), (I2npOutbound, anyhow::Error)> {
        self.send_i2np_owned_with_timeout(peer, msg, class, Some(SESSION_SEND_TIMEOUT))
            .await
    }

    async fn send_i2np_owned_with_timeout(
        &self,
        peer: &[u8; 32],
        msg: I2npOutbound,
        class: SendClass,
        inner_timeout: Option<Duration>,
    ) -> std::result::Result<(), (I2npOutbound, anyhow::Error)> {
        SEND_STORM.tick("send_i2np");
        let size = msg.approx_size();
        // I2NP messages are bounded at about 64 KiB; anything larger means a
        // corrupted or duplicated buffer is being charged to the limiter, and
        // statistics balloon to terabytes while the wire stays quiet. The first
        // occurrence per process is logged only, since a hot loop must not flood
        // the log; the periodic statistics also carry the lifetime maximum.
        static OVERSIZED_WARNED: std::sync::atomic::AtomicBool =
            std::sync::atomic::AtomicBool::new(false);
        if size > 256 * 1024 && !OVERSIZED_WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
            let kind = match &msg {
                I2npOutbound::Auto(m) => &m.msg_type,
                I2npOutbound::Forced { msg, .. } => &msg.msg_type,
            };
            tracing::warn!(
                size,
                kind = ?kind,
                "send_i2np: oversized message charged to the outbound limiter"
            );
        }
        // The route lock must NOT be held across the hand-off: the sink is a
        // bounded mpsc channel, and under backpressure the send waits for the
        // session pump to drain the channel, while the pump itself needs the same
        // map for `session_holds` and `session_superseded` on every tick and for
        // `remove_session_if` on exit. Holding the lock here turns a full channel
        // into a cyclic deadlock (live65 post-mortem: one blocked send froze every
        // session operation, transit died within seconds, and the dial loop stalled
        // on `join_next` forever). Clone the sender and the transit gate out of one
        // route read and drop the guard first.
        let (tx, transit_gate, activity) = {
            let routes = self.sessions_read();
            let Some(route) = routes.get(peer) else {
                // The route is resolved before anything is charged: a message for a
                // peer with no live session is not delivered here, since
                // dial-on-demand queues it and `register_session` paces it on the
                // flush, so charging it now would debit the same bytes twice.
                return Err((msg, anyhow::anyhow!("no session for peer")));
            };
            let gate = (class == SendClass::Transit).then(|| {
                let notify = route
                    .probe
                    .as_ref()
                    .and_then(|p| p.drained_notify())
                    .unwrap_or_else(|| Arc::clone(&route.gate.space_freed));
                (Arc::clone(&route.gate), notify)
            });
            (route.tx.clone(), gate, Arc::clone(&route.activity))
        };
        self.send_to_route(peer, tx, transit_gate, activity, msg, size, class, inner_timeout)
            .await
    }

    /// Combined backlog check, session lookup and owned send under a single
    /// `sessions_read()` lock acquisition.
    ///
    /// `ForwardQueue::drain` uses it inside its own bounded `remaining <= 2 s`
    /// timeout, so this path skips registering a redundant inner 10 s timer on
    /// every forwarded transit cell.
    pub async fn send_i2np_owned_if_not_backlogged(
        &self,
        peer: &[u8; 32],
        msg: I2npOutbound,
        class: SendClass,
    ) -> std::result::Result<(), TransitSendError> {
        SEND_STORM.tick("send_i2np");
        let size = msg.approx_size();
        let (tx, transit_gate, activity) = {
            let routes = self.sessions_read();
            let Some(route) = routes.get(peer) else {
                return Err(TransitSendError::NoSession(msg));
            };
            let max = route.tx.max_capacity();
            let channel_half = max.saturating_sub(route.tx.capacity()) * 2 >= max;
            let probe_hit = !channel_half
                && route.probe.as_ref().is_some_and(|p| p.is_backlogged());
            if channel_half || probe_hit {
                route.activity.note_backlogged();
                let cause = if channel_half {
                    BacklogCause::ChannelHalfFull
                } else {
                    BacklogCause::TransportProbe
                };
                drop(routes);
                let kind = self.session_route_kind(peer);
                return Err(TransitSendError::Backlogged(msg, cause, kind));
            }
            let gate = (class == SendClass::Transit).then(|| {
                let notify = route
                    .probe
                    .as_ref()
                    .and_then(|p| p.drained_notify())
                    .unwrap_or_else(|| Arc::clone(&route.gate.space_freed));
                (Arc::clone(&route.gate), notify)
            });
            (route.tx.clone(), gate, Arc::clone(&route.activity))
        };
        self.send_to_route(peer, tx, transit_gate, activity, msg, size, class, None)
            .await
            .map_err(|(m, e)| TransitSendError::Failed(m, e))
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_to_route(
        &self,
        peer: &[u8; 32],
        tx: SessionSink,
        transit_gate: Option<(Arc<TransitGate>, Arc<tokio::sync::Notify>)>,
        activity: Arc<SessionActivity>,
        msg: I2npOutbound,
        size: usize,
        class: SendClass,
        inner_timeout: Option<Duration>,
    ) -> std::result::Result<(), (I2npOutbound, anyhow::Error)> {
        // Transit stops reserving once only the last `reserved_transit_slots` slots
        // remain, so `Local` and `Build` pass without waiting behind a transit
        // flood even when the shaper is unlimited (`bandwidth_out_kbps = 0`).
        //
        // The channel permit comes FIRST, and only a permit in hand charges the
        // global shaper. A slow or stuck hop that waits out its session quota, up
        // to `SESSION_SEND_TIMEOUT`, used to hold its bandwidth reservation for
        // that whole wait, starving the `Local` and `Build` bucket and every fast
        // transit hop. The wait now holds no shaper tokens at all.
        //
        // A permit instead of `send().await`: `reserve` is cancel-safe and leaves
        // the message on our side, so a timeout or a closed channel returns it to
        // the caller instead of dropping a copy made for exactly this case.
        let permit_result = if class == SendClass::Transit {
            let reserved_slots = reserved_transit_slots(tx.max_capacity());
            if reserved_slots > 0 {
                let (gate, drain_notify) =
                    transit_gate.as_ref().expect("transit route has a gate");
                if let Some(limit) = inner_timeout {
                    match tokio::time::timeout(
                        limit,
                        reserve_transit_slot_gated(&tx, gate, drain_notify, reserved_slots),
                    )
                    .await
                    {
                        Ok(Ok(permit)) => Ok(permit),
                        Ok(Err(e)) => Err((false, e.to_string())),
                        Err(_) => Err((true, String::new())),
                    }
                } else {
                    reserve_transit_slot_gated(&tx, gate, drain_notify, reserved_slots)
                        .await
                        .map_err(|e| (false, e.to_string()))
                }
            } else if let Some(limit) = inner_timeout {
                match tokio::time::timeout(limit, tx.reserve()).await {
                    Ok(Ok(permit)) => Ok(permit),
                    Ok(Err(e)) => Err((false, e.to_string())),
                    Err(_) => Err((true, String::new())),
                }
            } else {
                tx.reserve().await.map_err(|e| (false, e.to_string()))
            }
        } else if let Some(limit) = inner_timeout {
            match tokio::time::timeout(limit, tx.reserve()).await {
                Ok(Ok(permit)) => Ok(permit),
                Ok(Err(e)) => Err((false, e.to_string())),
                Err(_) => Err((true, String::new())),
            }
        } else {
            tx.reserve().await.map_err(|e| (false, e.to_string()))
        };
        let permit = match permit_result {
            Ok(permit) => permit,
            Err((true, _)) => {
                debug!(peer=?peer, "send_i2np: session sink timed out (pump stalled)");
                return Err((
                    msg,
                    anyhow::anyhow!("session send timed out (pump stalled)"),
                ));
            }
            Err((false, e)) => {
                return Err((msg, anyhow::anyhow!("send failed: {e}")));
            }
        };
        // Only a message the channel is committed to take keeps its debit: the
        // reservation happens after the permit, so there is nothing to refund on
        // this path.
        let reserved = self.inner.bandwidth.reserve_out(size, class).await;
        permit.send(msg);
        reserved.commit();
        activity.note_sent(1, size as u64);
        Ok(())
    }

    /// Atomically sends a batch of I2NP messages to `peer`, for example all cells
    /// of a fragmented tunnel message: either every message acquires a slot in the
    /// session sink and is sent, or none of them are sent and the entire batch is
    /// returned untouched.
    pub async fn send_i2np_batch_owned(
        &self,
        peer: &[u8; 32],
        msgs: Vec<I2npOutbound>,
        class: SendClass,
    ) -> std::result::Result<(), (Vec<I2npOutbound>, anyhow::Error)> {
        if msgs.is_empty() {
            return Ok(());
        }
        if msgs.len() == 1 {
            let mut it = msgs.into_iter();
            let single = it.next().expect("checked non-empty");
            return self
                .send_i2np_owned(peer, single, class)
                .await
                .map_err(|(m, e)| (vec![m], e));
        }
        SEND_STORM.tick("send_i2np");
        let total_size: usize = msgs.iter().map(|m| m.approx_size()).sum();
        let (tx, activity) = {
            let routes = self.sessions_read();
            let Some(route) = routes.get(peer) else {
                return Err((msgs, anyhow::anyhow!("no session for peer")));
            };
            (route.tx.clone(), Arc::clone(&route.activity))
        };
        let count = msgs.len();
        if count > tx.max_capacity() {
            return Err((
                msgs,
                anyhow::anyhow!(
                    "batch of {count} messages exceeds session channel capacity {}",
                    tx.max_capacity()
                ),
            ));
        }
        let permits = match tokio::time::timeout(SESSION_SEND_TIMEOUT, tx.reserve_many(count)).await
        {
            Ok(Ok(permits)) => permits,
            Ok(Err(e)) => {
                return Err((msgs, anyhow::anyhow!("send failed: {e}")));
            }
            Err(_) => {
                debug!(peer=?peer, count, "send_i2np_batch: session sink timed out (pump stalled)");
                return Err((
                    msgs,
                    anyhow::anyhow!("session send timed out (pump stalled)"),
                ));
            }
        };
        let reserved = self.inner.bandwidth.reserve_out(total_size, class).await;
        for (permit, msg) in permits.zip(msgs) {
            permit.send(msg);
        }
        reserved.commit();
        activity.note_sent(count as u64, total_size as u64);
        Ok(())
    }

    /// The router's bandwidth limiter, covering both directions.
    pub fn bandwidth(&self) -> &crate::bandwidth::BandwidthLimiter {
        &self.inner.bandwidth
    }

    /// Applies bandwidth limits in KBytes per second, where 0 means unlimited;
    /// called at startup from the configuration and hot-applied by
    /// `update_config`.
    #[allow(dead_code)] // Retained.
    pub fn set_bandwidth_limits(&self, in_kbps: u32, out_kbps: u32) {
        self.inner.bandwidth.set_limits(in_kbps, out_kbps);
    }

    /// Applies bandwidth base and burst limits in KBytes per second, where 0
    /// means unlimited; the burst rates follow the reference burst-rate
    /// semantics.
    pub fn set_bandwidth_limits_with_burst(
        &self,
        in_kbps: u32,
        in_burst_kbps: u32,
        out_kbps: u32,
        out_burst_kbps: u32,
    ) {
        self.inner.bandwidth.set_limits_with_burst(
            in_kbps,
            in_burst_kbps,
            out_kbps,
            out_burst_kbps,
        );
    }

    // Dial-on-demand: the queue of messages waiting while a session is
    // established.

    /// Computes the effective expiry deadline in ms for a dial-on-demand queued
    /// message, bounded by `now + cap_ttl_ms`, by any `explicit_deadline` and by
    /// any non-zero I2NP `Forced { exp, .. }` header expiration. Returns `None` if
    /// the message is already expired.
    fn effective_pending_deadline(
        now: u64,
        cap_ttl_ms: u64,
        msg: &I2npOutbound,
        explicit_deadline: Option<u64>,
    ) -> Option<u64> {
        let mut deadline = now.saturating_add(cap_ttl_ms);
        if let Some(d) = explicit_deadline {
            deadline = deadline.min(d);
        }
        if let I2npOutbound::Forced { exp, .. } = msg {
            if *exp != 0 {
                deadline = deadline.min(*exp);
            }
        }
        (deadline > now).then_some(deadline)
    }

    /// Queues an I2NP message for a peer that has no live session yet. It is
    /// flushed by `register_session` when the dialing session appears, dropped
    /// once older than [`PENDING_SEND_TTL_MS`] or its I2NP `exp`, and capped at
    /// [`PENDING_SEND_MAX_PER_PEER`] per peer and [`MAX_PENDING_PEERS`]
    /// overall. Returns `false` when the queue for this peer is full or the
    /// message is already expired.
    pub fn queue_i2np(&self, peer: [u8; 32], msg: I2npOutbound) -> bool {
        self.queue_i2np_inner(peer, msg, None)
    }

    /// Like [`Self::queue_i2np`], preserving an explicit `deadline_ms` ceiling,
    /// as used on requeue so that retries never extend the original TTL or
    /// `exp`.
    pub fn queue_i2np_with_deadline(
        &self,
        peer: [u8; 32],
        msg: I2npOutbound,
        deadline_ms: u64,
    ) -> bool {
        self.queue_i2np_inner(peer, msg, Some(deadline_ms))
    }

    #[inline]
    fn sync_local_pending_counts(&self, map: &HashMap<[u8; 32], Vec<(u64, I2npOutbound)>>) {
        let msgs: usize = map.values().map(Vec::len).sum();
        self.inner
            .pending_local_peers
            .store(map.len(), Ordering::Relaxed);
        self.inner
            .pending_local_messages
            .store(msgs, Ordering::Relaxed);
    }

    #[inline]
    fn sync_transit_pending_counts(&self, map: &HashMap<[u8; 32], Vec<PendingTransitEntry>>) {
        let msgs: usize = map.values().map(Vec::len).sum();
        self.inner
            .pending_transit_peers
            .store(map.len(), Ordering::Relaxed);
        self.inner
            .pending_transit_messages
            .store(msgs, Ordering::Relaxed);
    }

    fn queue_i2np_inner(
        &self,
        peer: [u8; 32],
        msg: I2npOutbound,
        explicit_deadline: Option<u64>,
    ) -> bool {
        let now = now_ms();
        let Some(expires) =
            Self::effective_pending_deadline(now, PENDING_SEND_TTL_MS, &msg, explicit_deadline)
        else {
            return false;
        };
        let mut map = self
            .inner
            .pending_sends
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !map.contains_key(&peer) && map.len() >= MAX_PENDING_PEERS {
            // The queue that has been waiting longest is evicted: its head expiry is
            // the smallest, since messages are appended in insertion order, and an
            // already-empty queue is the cheapest possible victim. Every entry is about
            // to expire with the TTL anyway.
            let victim = map
                .iter()
                .min_by_key(|(_, list)| list.first().map_or(0, |(expires, _)| *expires))
                .map(|(key, _)| *key);
            if let Some(victim) = victim {
                map.remove(&victim);
            }
        }
        let list = map.entry(peer).or_default();
        list.retain(|(expires, _)| *expires > now);
        if list.len() >= PENDING_SEND_MAX_PER_PEER {
            self.sync_local_pending_counts(&map);
            return false;
        }
        list.push((expires, msg));
        self.sync_local_pending_counts(&map);
        true
    }

    /// Atomically queues a batch of I2NP messages for a peer with no live session
    /// yet: either the entire batch fits within [`PENDING_SEND_MAX_PER_PEER`] and
    /// is appended in order, or none of the messages are queued and `false` is
    /// returned.
    pub fn queue_i2np_batch(&self, peer: [u8; 32], msgs: Vec<I2npOutbound>) -> bool {
        if msgs.is_empty() {
            return true;
        }
        if msgs.len() > PENDING_SEND_MAX_PER_PEER {
            return false;
        }
        let now = now_ms();
        let mut dated = Vec::with_capacity(msgs.len());
        for msg in msgs {
            let Some(expires) =
                Self::effective_pending_deadline(now, PENDING_SEND_TTL_MS, &msg, None)
            else {
                return false;
            };
            dated.push((expires, msg));
        }
        let mut map = self
            .inner
            .pending_sends
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !map.contains_key(&peer) && map.len() >= MAX_PENDING_PEERS {
            let victim = map
                .iter()
                .min_by_key(|(_, list)| list.first().map_or(0, |(expires, _)| *expires))
                .map(|(key, _)| *key);
            if let Some(victim) = victim {
                map.remove(&victim);
            }
        }
        let list = map.entry(peer).or_default();
        list.retain(|(expires, _)| *expires > now);
        if list.len() + dated.len() > PENDING_SEND_MAX_PER_PEER {
            self.sync_local_pending_counts(&map);
            return false;
        }
        list.extend(dated);
        self.sync_local_pending_counts(&map);
        true
    }

    /// Takes the non-expired queued messages for `peer`, together with their
    /// deadlines.
    fn take_pending_sends_with_deadlines(&self, peer: &[u8; 32]) -> Vec<(u64, I2npOutbound)> {
        let now = now_ms();
        let mut map = self
            .inner
            .pending_sends
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let taken = map
            .remove(peer)
            .map(|list| {
                list.into_iter()
                    .filter(|(expires, _)| *expires > now)
                    .collect()
            })
            .unwrap_or_default();
        self.sync_local_pending_counts(&map);
        taken
    }

    /// Takes the non-expired queued messages for `peer`, emptying the queue.
    pub fn take_pending_sends(&self, peer: &[u8; 32]) -> Vec<I2npOutbound> {
        self.take_pending_sends_with_deadlines(peer)
            .into_iter()
            .map(|(_, msg)| msg)
            .collect()
    }

    /// Re-checks whether a session for `peer` appeared while a local message
    /// was being queued, closing the `NoSession` to `register_session` to queue
    /// race symmetrically with [`Self::flush_transit_pending_if_session_ready`].
    pub async fn flush_pending_if_session_ready(&self, peer: &[u8; 32]) -> bool {
        let tx = {
            let routes = self.sessions_read();
            routes.get(peer).map(|r| r.tx.clone())
        };
        let Some(tx) = tx else {
            return false;
        };
        let pending: Vec<PendingTransitEntry> = self
            .take_pending_sends_with_deadlines(peer)
            .into_iter()
            .map(|(dl, msg)| (dl, msg, None))
            .collect();
        if pending.is_empty() {
            return true;
        }
        let _ = self
            .flush_pending(
                peer,
                &tx,
                pending,
                false,
                queued_class_of,
                |p, m, deadline, _| self.queue_i2np_with_deadline(p, m, deadline),
            )
            .await;
        true
    }

    /// Queues a forwarded transit message, either a relayed build request or reply
    /// or an OBEP endpoint delivery, for a peer that has no live session yet. It is
    /// kept strictly separate from [`Self::queue_i2np`]: transit never occupies
    /// local dial slots, its TTL is bounded by 6 s and by the message's own I2NP
    /// `exp`, and its caps are far smaller.
    pub fn queue_transit_i2np(&self, peer: [u8; 32], msg: I2npOutbound) -> bool {
        self.queue_transit_i2np_inner(peer, msg, None, false, None) == TransitQueueInsert::Queued
    }

    /// Like [`Self::queue_transit_i2np`], preserving the caller's remaining
    /// `deadline_ms` budget, whether from `ForwardQueue` or a previous flush
    /// requeue, so that dial-on-demand never extends the message's I2NP `exp` or
    /// local hold deadline.
    pub fn queue_transit_i2np_with_deadline(
        &self,
        peer: [u8; 32],
        msg: I2npOutbound,
        deadline_ms: u64,
    ) -> bool {
        self.queue_transit_i2np_with_deadline_reason(peer, msg, deadline_ms)
            == TransitQueueInsert::Queued
    }

    /// Like [`Self::queue_transit_i2np_with_deadline`], distinguishing an expired
    /// message from a per-peer cap refusal.
    pub fn queue_transit_i2np_with_deadline_reason(
        &self,
        peer: [u8; 32],
        msg: I2npOutbound,
        deadline_ms: u64,
    ) -> TransitQueueInsert {
        self.queue_transit_i2np_inner(peer, msg, Some(deadline_ms), false, None)
    }

    /// Like [`Self::queue_transit_i2np_with_deadline_reason`], attaching an
    /// optional [`TransitRollback`] guard that fires if this `BuildRelay`
    /// expires, is evicted, or fails before reaching a transport channel.
    pub fn queue_transit_i2np_with_deadline_and_rollback(
        &self,
        peer: [u8; 32],
        msg: I2npOutbound,
        deadline_ms: u64,
        rollback: Option<TransitRollback>,
    ) -> TransitQueueInsert {
        self.queue_transit_i2np_inner(peer, msg, Some(deadline_ms), false, rollback)
    }

    fn queue_transit_i2np_requeue(
        &self,
        peer: [u8; 32],
        msg: I2npOutbound,
        deadline_ms: u64,
        rollback: Option<TransitRollback>,
    ) -> bool {
        self.queue_transit_i2np_inner(peer, msg, Some(deadline_ms), true, rollback)
            == TransitQueueInsert::Queued
    }

    fn queue_transit_i2np_inner(
        &self,
        peer: [u8; 32],
        msg: I2npOutbound,
        explicit_deadline: Option<u64>,
        is_requeue: bool,
        rollback: Option<TransitRollback>,
    ) -> TransitQueueInsert {
        let diag = transit_diagnostics_enabled();
        let now = now_ms();
        let Some(expires) = Self::effective_pending_deadline(
            now,
            TRANSIT_PENDING_TTL_MS,
            &msg,
            explicit_deadline,
        ) else {
            if diag && !is_requeue {
                self.inner
                    .transit_pending_stats
                    .refused_expired
                    .fetch_add(1, Ordering::Relaxed);
            }
            drop(rollback);
            return TransitQueueInsert::RefusedExpired;
        };
        // Collect evicted/pruned entries and drop them *outside* the map lock so
        // `TransitRollback::drop` never runs under `pending_transit_sends`.
        let mut deferred_drops: Vec<PendingTransitEntry> = Vec::new();
        let outcome = {
            let mut map = self
                .inner
                .pending_transit_sends
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if !map.contains_key(&peer) && map.len() >= MAX_TRANSIT_PENDING_PEERS {
                // The eviction rule matches the local queue: the victim that has been
                // waiting longest is about to expire anyway.
                let victim = map
                    .iter()
                    .min_by_key(|(_, list)| list.first().map_or(0, |(expires, _, _)| *expires))
                    .map(|(key, _)| *key);
                if let Some(victim) = victim {
                    if let Some(removed) = map.remove(&victim) {
                        if diag {
                            self.inner
                                .transit_pending_stats
                                .evicted_peers
                                .fetch_add(1, Ordering::Relaxed);
                            self.inner
                                .transit_pending_stats
                                .evicted_messages
                                .fetch_add(removed.len() as u64, Ordering::Relaxed);
                        }
                        deferred_drops.extend(removed);
                    }
                }
            }
            let list = map.entry(peer).or_default();
            let before_retain = list.len();
            let mut live_list = Vec::with_capacity(list.len());
            for entry in list.drain(..) {
                if entry.0 > now {
                    live_list.push(entry);
                } else {
                    deferred_drops.push(entry);
                }
            }
            *list = live_list;
            if diag && list.len() < before_retain {
                self.inner
                    .transit_pending_stats
                    .expired_on_prune
                    .fetch_add((before_retain - list.len()) as u64, Ordering::Relaxed);
            }
            if list.len() >= TRANSIT_PENDING_MAX_PER_PEER {
                self.sync_transit_pending_counts(&map);
                if diag && !is_requeue {
                    self.inner
                        .transit_pending_stats
                        .refused_per_peer_cap
                        .fetch_add(1, Ordering::Relaxed);
                }
                TransitQueueInsert::RefusedPerPeerCap
            } else {
                list.push((expires, msg, rollback));
                self.sync_transit_pending_counts(&map);
                if diag && !is_requeue {
                    self.inner
                        .transit_pending_stats
                        .queued
                        .fetch_add(1, Ordering::Relaxed);
                }
                TransitQueueInsert::Queued
            }
        };
        drop(deferred_drops);
        outcome
    }

    /// Takes the non-expired queued transit messages for `peer`, together with
    /// their deadlines and optional build-rollback guards.
    fn take_pending_transit_sends_with_deadlines(
        &self,
        peer: &[u8; 32],
    ) -> Vec<PendingTransitEntry> {
        let diag = transit_diagnostics_enabled();
        let now = now_ms();
        let mut expired_drops: Vec<PendingTransitEntry> = Vec::new();
        let taken = {
            let mut map = self
                .inner
                .pending_transit_sends
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let taken = map
                .remove(peer)
                .map(|list| {
                    let total = list.len();
                    let mut live = Vec::with_capacity(total);
                    for entry in list {
                        if entry.0 > now {
                            live.push(entry);
                        } else {
                            expired_drops.push(entry);
                        }
                    }
                    if diag && live.len() < total {
                        self.inner
                            .transit_pending_stats
                            .expired_on_prune
                            .fetch_add((total - live.len()) as u64, Ordering::Relaxed);
                    }
                    live
                })
                .unwrap_or_default();
            self.sync_transit_pending_counts(&map);
            taken
        };
        drop(expired_drops);
        taken
    }

    /// Records a rolled-back transit tunnel whose `BuildRelay` dropped before
    /// reaching any transport channel.
    #[inline]
    pub fn note_transit_build_rollback(&self) {
        if let Some(_g) =
            i2p_metrics::diag::DiagWriteGuard::try_enter(i2p_metrics::DiagGroup::Transit)
        {
            self.inner
                .transit_pending_stats
                .build_rollbacks
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Records a transit message needing a session *before* `is_unreachable`
    /// pre-filtering so A/B delivery fractions share a common denominator.
    #[inline]
    pub fn note_transit_dial_demand(&self) {
        if transit_diagnostics_enabled() {
            self.inner
                .transit_pending_stats
                .demand_total
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Returns `(min_remaining_ms, max_remaining_ms)` across live buffered
    /// messages for `peer` in the queue matching `class`.
    pub fn pending_deadline_bounds(
        &self,
        peer: &[u8; 32],
        class: DialClass,
    ) -> Option<PendingDeadlineBounds> {
        let now = now_ms();
        let mut min_rem = u64::MAX;
        let mut max_rem = 0u64;
        let mut found = false;
        match class {
            DialClass::Local => {
                let map = self
                    .inner
                    .pending_sends
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let list = map.get(peer)?;
                for (expires, _) in list {
                    if *expires > now {
                        let rem = *expires - now;
                        min_rem = min_rem.min(rem);
                        max_rem = max_rem.max(rem);
                        found = true;
                    }
                }
            }
            DialClass::Transit => {
                let map = self
                    .inner
                    .pending_transit_sends
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let list = map.get(peer)?;
                for (expires, _, _) in list {
                    if *expires > now {
                        let rem = *expires - now;
                        min_rem = min_rem.min(rem);
                        max_rem = max_rem.max(rem);
                        found = true;
                    }
                }
            }
            DialClass::Warmup => return None,
        }
        found.then_some(PendingDeadlineBounds {
            min_remaining_ms: min_rem,
            max_remaining_ms: max_rem,
        })
    }

    /// Lock-free Category 2 gauge: sum of queued messages across local and
    /// transit dial buffers (mirrored on every mutation under the buffer lock).
    pub fn dial_queue_current(&self) -> usize {
        self.inner.pending_local_messages.load(Ordering::Relaxed)
            + self.inner.pending_transit_messages.load(Ordering::Relaxed)
    }

    /// Lock-free Category 2 gauge: unique peers currently waiting in the
    /// dial dispatcher's coalescing demand table (excluding active dials).
    pub fn dial_demand_depth(&self) -> usize {
        let sink = self
            .inner
            .connect_req
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        match sink.as_ref() {
            Some(ConnectSink::Hub(hub)) => hub.demand_depth(),
            _ => 0,
        }
    }

    /// Snapshot of the on-demand transit dial-on-demand queue diagnostics.
    pub fn transit_pending_stats(&self) -> TransitPendingSnapshot {
        let (pending_peers, pending_messages) = {
            let map = self
                .inner
                .pending_transit_sends
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let msgs = map.values().map(Vec::len).sum();
            (map.len(), msgs)
        };
        let s = &self.inner.transit_pending_stats;
        TransitPendingSnapshot {
            pending_peers,
            pending_messages,
            in_flush: s.in_flush.load(Ordering::Relaxed),
            demand_total: s.demand_total.load(Ordering::Relaxed),
            queued: s.queued.load(Ordering::Relaxed),
            refused_expired: s.refused_expired.load(Ordering::Relaxed),
            refused_per_peer_cap: s.refused_per_peer_cap.load(Ordering::Relaxed),
            evicted_peers: s.evicted_peers.load(Ordering::Relaxed),
            evicted_messages: s.evicted_messages.load(Ordering::Relaxed),
            expired_on_prune: s.expired_on_prune.load(Ordering::Relaxed),
            expired_on_sweep: s.expired_on_sweep.load(Ordering::Relaxed),
            late_session_flushed: s.late_session_flushed.load(Ordering::Relaxed),
            flushed_sent: s.flushed_sent.load(Ordering::Relaxed),
            flushed_expired_before_limiter: s
                .flushed_expired_before_limiter
                .load(Ordering::Relaxed),
            flushed_expired_in_limiter: s.flushed_expired_in_limiter.load(Ordering::Relaxed),
            flushed_requeued: s.flushed_requeued.load(Ordering::Relaxed),
            flushed_requeue_dropped: s.flushed_requeue_dropped.load(Ordering::Relaxed),
            flushed_closed_dropped: s.flushed_closed_dropped.load(Ordering::Relaxed),
            build_rollbacks: s.build_rollbacks.load(Ordering::Relaxed),
        }
    }

    /// Zeros all on-demand transit dial-queue counters for a fresh measurement
    /// window.
    pub fn reset_transit_pending_stats(&self) {
        let s = &self.inner.transit_pending_stats;
        s.demand_total.store(0, Ordering::Relaxed);
        s.queued.store(0, Ordering::Relaxed);
        s.refused_expired.store(0, Ordering::Relaxed);
        s.refused_per_peer_cap.store(0, Ordering::Relaxed);
        s.evicted_peers.store(0, Ordering::Relaxed);
        s.evicted_messages.store(0, Ordering::Relaxed);
        s.expired_on_prune.store(0, Ordering::Relaxed);
        s.expired_on_sweep.store(0, Ordering::Relaxed);
        s.late_session_flushed.store(0, Ordering::Relaxed);
        s.flushed_sent.store(0, Ordering::Relaxed);
        s.flushed_expired_before_limiter.store(0, Ordering::Relaxed);
        s.flushed_expired_in_limiter.store(0, Ordering::Relaxed);
        s.flushed_requeued.store(0, Ordering::Relaxed);
        s.flushed_requeue_dropped.store(0, Ordering::Relaxed);
        s.flushed_closed_dropped.store(0, Ordering::Relaxed);
        s.build_rollbacks.store(0, Ordering::Relaxed);
        self.reset_dial_dispatcher_stats();
    }

    /// Re-checks whether a session for `peer` appeared while a transit message
    /// was being queued, closing the `NoSession` to `register_session` to queue
    /// race.
    ///
    /// Because `register_session` publishes the route before taking pending
    /// sends, and this check runs after `queue_transit_i2np_with_deadline`
    /// inserts into `pending_transit_sends`, at least one side is guaranteed to
    /// observe and drain the message, while
    /// `take_pending_transit_sends_with_deadlines` ensures at most one side
    /// takes ownership, so there are no duplicates.
    ///
    /// Returns `true` if a live session already existed, whether or not this
    /// task or `register_session` won the drain, so callers can skip a redundant
    /// `request_connect`.
    pub async fn flush_transit_pending_if_session_ready(&self, peer: &[u8; 32]) -> bool {
        let tx = {
            let routes = self.sessions_read();
            routes.get(peer).map(|r| r.tx.clone())
        };
        let Some(tx) = tx else {
            return false;
        };
        let pending = self.take_pending_transit_sends_with_deadlines(peer);
        if pending.is_empty() {
            return true;
        }
        let flushed = self
            .flush_pending(
                peer,
                &tx,
                pending,
                true,
                |_| SendClass::Transit,
                |p, m, deadline, rb| self.queue_transit_i2np_requeue(p, m, deadline, rb),
            )
            .await;
        if flushed > 0 && transit_diagnostics_enabled() {
            self.inner
                .transit_pending_stats
                .late_session_flushed
                .fetch_add(flushed as u64, Ordering::Relaxed);
        }
        true
    }

    /// On-demand dial dispatcher counters, updated only when
    /// [`transit_diagnostics_enabled`] is `true`.
    #[inline]
    pub fn note_dial_demand_enqueued(&self) {
        if let Some(_g) =
            i2p_metrics::diag::DiagWriteGuard::try_enter(i2p_metrics::DiagGroup::Transit)
        {
            self.inner
                .dial_dispatcher_stats
                .demand_enqueued
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn note_dial_demand_deduped(&self) {
        if let Some(_g) =
            i2p_metrics::diag::DiagWriteGuard::try_enter(i2p_metrics::DiagGroup::Transit)
        {
            self.inner
                .dial_dispatcher_stats
                .demand_deduped
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn note_dial_demand_dropped_backlog(&self) {
        if let Some(_g) =
            i2p_metrics::diag::DiagWriteGuard::try_enter(i2p_metrics::DiagGroup::Transit)
        {
            self.inner
                .dial_dispatcher_stats
                .demand_dropped_backlog
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn note_dial_skipped_has_session(&self) {
        if let Some(_g) =
            i2p_metrics::diag::DiagWriteGuard::try_enter(i2p_metrics::DiagGroup::Transit)
        {
            self.inner
                .dial_dispatcher_stats
                .skipped_has_session
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn note_dial_skipped_in_flight(&self) {
        if let Some(_g) =
            i2p_metrics::diag::DiagWriteGuard::try_enter(i2p_metrics::DiagGroup::Transit)
        {
            self.inner
                .dial_dispatcher_stats
                .skipped_in_flight
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn note_dial_skipped_unreachable(&self) {
        if let Some(_g) =
            i2p_metrics::diag::DiagWriteGuard::try_enter(i2p_metrics::DiagGroup::Transit)
        {
            self.inner
                .dial_dispatcher_stats
                .skipped_unreachable
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn note_dial_skipped_soft_backoff(&self) {
        if let Some(_g) =
            i2p_metrics::diag::DiagWriteGuard::try_enter(i2p_metrics::DiagGroup::Transit)
        {
            self.inner
                .dial_dispatcher_stats
                .skipped_soft_backoff
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn note_dial_deferred_no_slot(&self) {
        if let Some(_g) =
            i2p_metrics::diag::DiagWriteGuard::try_enter(i2p_metrics::DiagGroup::Transit)
        {
            self.inner
                .dial_dispatcher_stats
                .deferred_no_slot
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn note_dial_local_waited_in_flight(&self, count: u64) {
        if count == 0 {
            return;
        }
        if let Some(_g) =
            i2p_metrics::diag::DiagWriteGuard::try_enter(i2p_metrics::DiagGroup::Transit)
        {
            self.inner
                .dial_dispatcher_stats
                .local_waited_in_flight
                .fetch_add(count, Ordering::Relaxed);
        }
    }

    /// Records a short-budget cancellation for `peer`. After
    /// [`BUDGET_CANCEL_STREAK_THRESHOLD`] consecutive cancellations within
    /// [`BUDGET_CANCEL_STREAK_WINDOW_MS`], places `peer` into a short
    /// [`BUDGET_CANCEL_BACKOFF_MS`] transit-only backoff without touching
    /// `PeerProfiles` or blocking `Local` dials.
    pub fn note_dial_budget_cancelled(&self, peer: &[u8; 32]) {
        let now = now_ms();
        let mut map = self
            .inner
            .dial_soft_backoff
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !map.contains_key(peer) && map.len() >= DIAL_SOFT_BACKOFF_CAP {
            map.retain(|_, e| {
                e.backoff_until_ms > now
                    || now.saturating_sub(e.last_cancel_ms) <= BUDGET_CANCEL_STREAK_WINDOW_MS
            });
            if map.len() >= DIAL_SOFT_BACKOFF_CAP {
                if let Some(victim) = map
                    .iter()
                    .min_by_key(|(_, e)| e.backoff_until_ms.max(e.last_cancel_ms))
                    .map(|(k, _)| *k)
                {
                    map.remove(&victim);
                }
            }
        }
        let e = map.entry(*peer).or_default();
        if e.last_cancel_ms != 0
            && now.saturating_sub(e.last_cancel_ms) > BUDGET_CANCEL_STREAK_WINDOW_MS
        {
            e.budget_cancel_streak = 0;
        }
        e.budget_cancel_streak = e.budget_cancel_streak.saturating_add(1);
        e.last_cancel_ms = now;
        if e.budget_cancel_streak >= BUDGET_CANCEL_STREAK_THRESHOLD {
            e.backoff_until_ms = e
                .backoff_until_ms
                .max(now.saturating_add(BUDGET_CANCEL_BACKOFF_MS));
            e.budget_cancel_streak = 0;
        }
    }

    /// Records that `peer` currently has no locally dialable address in NetDB
    /// (e.g., IPv6-only on an IPv4-only host, or firewalled without a direct
    /// address), placing it into a [`NO_CANDIDATE_BACKOFF_MS`] transit backoff
    /// without touching `PeerProfiles`.
    pub fn note_dial_no_candidate(&self, peer: &[u8; 32]) {
        let now = now_ms();
        let mut map = self
            .inner
            .dial_soft_backoff
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !map.contains_key(peer) && map.len() >= DIAL_SOFT_BACKOFF_CAP {
            map.retain(|_, e| {
                e.backoff_until_ms > now
                    || now.saturating_sub(e.last_cancel_ms) <= BUDGET_CANCEL_STREAK_WINDOW_MS
            });
            if map.len() >= DIAL_SOFT_BACKOFF_CAP {
                if let Some(victim) = map
                    .iter()
                    .min_by_key(|(_, e)| e.backoff_until_ms.max(e.last_cancel_ms))
                    .map(|(k, _)| *k)
                {
                    map.remove(&victim);
                }
            }
        }
        let e = map.entry(*peer).or_default();
        e.backoff_until_ms = e
            .backoff_until_ms
            .max(now.saturating_add(NO_CANDIDATE_BACKOFF_MS));
    }

    /// Clears any soft transit dial backoff for `peer` (called on session
    /// registration or when a fresh `RouterInfo` is stored).
    pub fn clear_dial_soft_backoff(&self, peer: &[u8; 32]) {
        let mut map = self
            .inner
            .dial_soft_backoff
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.remove(peer);
    }

    /// Synchronous O(1) check whether `peer` is currently in soft transit dial
    /// backoff (`BudgetCancelled` streak or `no_candidate`). Never blocks `Local`.
    pub fn is_transit_dial_backed_off(&self, peer: &[u8; 32]) -> bool {
        let now = now_ms();
        let map = self
            .inner
            .dial_soft_backoff
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.get(peer)
            .is_some_and(|e| e.backoff_until_ms > now)
    }

    /// Records outbound traffic against the live session's lock-free
    /// activity counters (batched into `PeerProfiles` by the reaper tick).
    #[inline]
    pub fn note_session_outbound(&self, peer: &[u8; 32], msgs: u64, bytes: u64) {
        let routes = self.sessions_read();
        if let Some(route) = routes.get(peer) {
            route.activity.note_sent(msgs, bytes);
        }
    }

    /// Records inbound traffic against the live session's lock-free
    /// activity counters (batched into `PeerProfiles` by the reaper tick).
    #[inline]
    pub fn note_session_activity(&self, peer: &[u8; 32], msgs: u64, bytes: u64) {
        let routes = self.sessions_read();
        if let Some(route) = routes.get(peer) {
            route.activity.note_received(msgs, bytes);
        }
    }

    /// Harvests lock-free traffic, goodput, and backlog-drop deltas from all
    /// live sessions for a single batched update into `PeerProfiles`.
    pub fn drain_session_traffic_deltas(
        &self,
        now_secs: u64,
    ) -> Vec<crate::profiles::SessionTrafficDelta> {
        let routes = self.sessions_read();
        let mut out = Vec::new();
        for (peer, route) in routes.iter() {
            if let Some(d) = route.activity.drain_delta(*peer, now_secs) {
                out.push(d);
            }
        }
        out
    }

    /// Publishes session-pool congestion pressure (`0..=95`) computed by the
    /// unified session reaper so transit build admission throttles smoothly
    /// when the active working set saturates `session_max` or host resources.
    #[inline]
    pub fn set_session_pool_congestion_pct(&self, pct: u8) {
        self.inner
            .session_pool_congestion_pct
            .store(pct, Ordering::Relaxed);
    }

    /// Reads the latest session-pool congestion pressure (`0..=95`).
    #[inline]
    pub fn session_pool_congestion_pct(&self) -> u8 {
        self.inner
            .session_pool_congestion_pct
            .load(Ordering::Relaxed)
    }

    /// Requests a single Padding-only keepalive on an idle NTCP2 session that
    /// still carries active tunnels so it does not drop at the 120 s idle cliff.
    #[inline]
    pub fn request_session_keepalive(&self, peer: &[u8; 32]) {
        let routes = self.sessions_read();
        if let Some(route) = routes.get(peer) {
            if let Some(probe) = &route.probe {
                probe.request_keepalive();
            }
        }
    }

    /// Closes an active NTCP2 session by removing its route entry; dropping the
    /// channel sender triggers the NTCP2 session task's standard `Termination`
    /// block and clean TCP close without touching SSU2 sessions.
    pub fn close_ntcp2_session(&self, peer: &[u8; 32]) -> bool {
        let is_ntcp2 = {
            let meta = self
                .inner
                .session_meta
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            meta.get(peer)
                .is_some_and(|m| m.transport == SessionTransport::Ntcp2)
        };
        if !is_ntcp2 {
            return false;
        }
        let removed = self.sessions_write().remove(peer).is_some();
        if removed {
            if let Ok(mut meta) = self.inner.session_meta.lock() {
                meta.remove(peer);
            }
        }
        removed
    }

    /// Builds a unified, transport-neutral snapshot of all live sessions for
    /// [`crate::session_reaper::plan_evictions`] using only short synchronous
    /// reads (never awaiting `PeerProfiles`).
    pub fn session_reaper_candidates(
        &self,
        pinned_peers: &HashSet<[u8; 32]>,
        transit_counts: &HashMap<[u8; 32], u32>,
    ) -> (Vec<crate::session_reaper::SessionCandidate>, usize) {
        let now = now_ms();
        let introducers: HashSet<[u8; 32]> = self
            .network_status()
            .introducers
            .into_iter()
            .map(|i| i.peer_hash)
            .collect();
        let routes = self.sessions_read();
        let meta = self
            .inner
            .session_meta
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let backoff = self
            .inner
            .dial_soft_backoff
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        let mut out = Vec::with_capacity(routes.len());
        let mut ntcp2_count = 0usize;
        for (peer, route) in routes.iter() {
            let (transport, outbound) = match meta.get(peer) {
                Some(m) => (m.transport, m.outbound),
                None => (SessionTransport::Ntcp2, false),
            };
            if transport == SessionTransport::Ntcp2 {
                ntcp2_count += 1;
            }
            let max_cap = route.tx.max_capacity();
            let is_backlogged = (max_cap > 0
                && max_cap.saturating_sub(route.tx.capacity()) * 2 >= max_cap)
                || route.probe.as_ref().is_some_and(|p| p.is_backlogged());
            let is_undialable = backoff
                .get(peer)
                .is_some_and(|e| e.backoff_until_ms > now);
            let is_pinned = pinned_peers.contains(peer) || introducers.contains(peer);
            let transit_tunnels = transit_counts.get(peer).copied().unwrap_or(0);

            out.push(crate::session_reaper::SessionCandidate {
                peer: *peer,
                transport,
                outbound,
                created_secs: route.activity.created_secs,
                last_active_secs: route.activity.last_active_secs.load(Ordering::Relaxed),
                msg_count: route.activity.msg_count.load(Ordering::Relaxed),
                bytes_total: route.activity.bytes_total(),
                is_backlogged,
                is_undialable,
                is_pinned,
                transit_tunnels,
            });
        }
        (out, ntcp2_count)
    }

    /// Returns peers currently backed by an active SSU2 session in one lock
    /// acquisition without awaiting.
    #[allow(dead_code)]
    pub fn active_ssu2_peers(&self) -> Vec<[u8; 32]> {
        let routes = self.sessions_read();
        let meta = self
            .inner
            .session_meta
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        routes
            .keys()
            .filter(|pk| {
                meta.get(*pk)
                    .is_some_and(|m| m.transport == SessionTransport::Ssu2)
            })
            .copied()
            .collect()
    }

    #[inline]
    pub fn note_dial_dropped_expired(&self, count: u64) {
        if count == 0 {
            return;
        }
        if let Some(_g) =
            i2p_metrics::diag::DiagWriteGuard::try_enter(i2p_metrics::DiagGroup::Transit)
        {
            self.inner
                .dial_dispatcher_stats
                .dropped_expired_before_dial
                .fetch_add(count, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn note_dial_dropped_low_slack(&self, count: u64) {
        if count == 0 {
            return;
        }
        if let Some(_g) =
            i2p_metrics::diag::DiagWriteGuard::try_enter(i2p_metrics::DiagGroup::Transit)
        {
            self.inner
                .dial_dispatcher_stats
                .dropped_low_slack
                .fetch_add(count, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn note_dial_controller_events(&self, events: crate::dial_controller::ControllerTickEvents) {
        if !events.mode_switched_to_lifo
            && !events.concurrency_increased
            && !events.concurrency_decreased
        {
            return;
        }
        if let Some(_g) =
            i2p_metrics::diag::DiagWriteGuard::try_enter(i2p_metrics::DiagGroup::Transit)
        {
            let s = &self.inner.dial_dispatcher_stats;
            if events.mode_switched_to_lifo {
                s.mode_switches_lifo.fetch_add(1, Ordering::Relaxed);
            }
            if events.concurrency_increased {
                s.concurrency_inc.fetch_add(1, Ordering::Relaxed);
            }
            if events.concurrency_decreased {
                s.concurrency_dec.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    #[inline]
    pub fn note_dial_started_classed(&self, class: DialClass, demand_wait_ms: Option<u64>) {
        self.inner
            .dial_dispatcher_stats
            .active_dials
            .fetch_add(1, Ordering::Relaxed);
        let Some(_g) =
            i2p_metrics::diag::DiagWriteGuard::try_enter(i2p_metrics::DiagGroup::Transit)
        else {
            return;
        };
        let s = &self.inner.dial_dispatcher_stats;
        s.dial_started.fetch_add(1, Ordering::Relaxed);
        if let Some(wait_ms) = demand_wait_ms {
            s.demand_wait_count.fetch_add(1, Ordering::Relaxed);
            s.demand_wait_total_ms.fetch_add(wait_ms, Ordering::Relaxed);
            if wait_ms > s.demand_wait_max_ms.load(Ordering::Relaxed) {
                s.demand_wait_max_ms.fetch_max(wait_ms, Ordering::Relaxed);
            }
            match class {
                DialClass::Local => {
                    s.demand_wait_local_count.fetch_add(1, Ordering::Relaxed);
                    s.demand_wait_local_total_ms
                        .fetch_add(wait_ms, Ordering::Relaxed);
                    if wait_ms > s.demand_wait_local_max_ms.load(Ordering::Relaxed) {
                        s.demand_wait_local_max_ms
                            .fetch_max(wait_ms, Ordering::Relaxed);
                    }
                }
                DialClass::Transit => {
                    s.demand_wait_transit_count.fetch_add(1, Ordering::Relaxed);
                    s.demand_wait_transit_total_ms
                        .fetch_add(wait_ms, Ordering::Relaxed);
                    if wait_ms > s.demand_wait_transit_max_ms.load(Ordering::Relaxed) {
                        s.demand_wait_transit_max_ms
                            .fetch_max(wait_ms, Ordering::Relaxed);
                    }
                }
                DialClass::Warmup => {}
            }
        }
    }

    #[inline]
    pub fn note_dial_finished_outcome(
        &self,
        start_epoch: Option<u64>,
        elapsed_ms: Option<u64>,
        outcome: DialEnd,
        half_open_hit: bool,
    ) {
        let _ = self.inner.dial_dispatcher_stats.active_dials.try_update(
            Ordering::Relaxed,
            Ordering::Relaxed,
            |cur| Some(cur.saturating_sub(1)),
        );
        let Some(_g) =
            i2p_metrics::diag::DiagWriteGuard::try_enter(i2p_metrics::DiagGroup::Transit)
        else {
            return;
        };
        let s = &self.inner.dial_dispatcher_stats;
        if half_open_hit {
            s.half_open_hits.fetch_add(1, Ordering::Relaxed);
        }
        let same_epoch = start_epoch.is_some_and(|e| {
            e == i2p_metrics::diag::active_epoch(i2p_metrics::DiagGroup::Transit)
        });
        match outcome {
            DialEnd::Succeeded {
                rtt_ms,
                transport,
                fallback_used,
                ..
            } => {
                s.dial_succeeded.fetch_add(1, Ordering::Relaxed);
                if fallback_used {
                    match transport {
                        DialTransport::Ssu2 => {
                            s.fallback_ntcp2_to_ssu2_ok.fetch_add(1, Ordering::Relaxed);
                        }
                        DialTransport::Ntcp2 => {
                            s.fallback_ssu2_to_ntcp2_ok.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                if same_epoch {
                    s.dial_ok_rtt_count.fetch_add(1, Ordering::Relaxed);
                    s.dial_ok_rtt_total_ms.fetch_add(rtt_ms, Ordering::Relaxed);
                }
            }
            DialEnd::AlreadyConnected => {
                s.skipped_already_connected.fetch_add(1, Ordering::Relaxed);
            }
            DialEnd::Skipped => {
                s.skipped_no_candidate.fetch_add(1, Ordering::Relaxed);
            }
            DialEnd::Failed => {
                s.dial_failed.fetch_add(1, Ordering::Relaxed);
            }
            DialEnd::BudgetCancelled => {
                s.dial_budget_cancelled.fetch_add(1, Ordering::Relaxed);
            }
            DialEnd::HalfOpenLimited => {
                s.dial_half_open_limited.fetch_add(1, Ordering::Relaxed);
            }
            DialEnd::TimedOut => {
                s.dial_timeout.fetch_add(1, Ordering::Relaxed);
            }
        }
        if same_epoch {
            if let Some(ms) = elapsed_ms {
                s.dial_connect_count.fetch_add(1, Ordering::Relaxed);
                s.dial_connect_total_ms.fetch_add(ms, Ordering::Relaxed);
                if ms > s.dial_connect_max_ms.load(Ordering::Relaxed) {
                    s.dial_connect_max_ms.fetch_max(ms, Ordering::Relaxed);
                }
            }
        }
    }

    /// Snapshot of the on-demand dial dispatcher diagnostics.
    pub fn dial_dispatcher_stats(&self) -> DialDispatcherSnapshot {
        let s = &self.inner.dial_dispatcher_stats;
        let wait_count = s.demand_wait_count.load(Ordering::Relaxed);
        let wait_total = s.demand_wait_total_ms.load(Ordering::Relaxed);
        let wait_local_count = s.demand_wait_local_count.load(Ordering::Relaxed);
        let wait_local_total = s.demand_wait_local_total_ms.load(Ordering::Relaxed);
        let wait_transit_count = s.demand_wait_transit_count.load(Ordering::Relaxed);
        let wait_transit_total = s.demand_wait_transit_total_ms.load(Ordering::Relaxed);
        let conn_count = s.dial_connect_count.load(Ordering::Relaxed);
        let conn_total = s.dial_connect_total_ms.load(Ordering::Relaxed);
        let ok_rtt_count = s.dial_ok_rtt_count.load(Ordering::Relaxed);
        let ok_rtt_total = s.dial_ok_rtt_total_ms.load(Ordering::Relaxed);
        DialDispatcherSnapshot {
            active_dials: s.active_dials.load(Ordering::Relaxed),
            demand_enqueued: s.demand_enqueued.load(Ordering::Relaxed),
            demand_deduped: s.demand_deduped.load(Ordering::Relaxed),
            demand_dropped_backlog: s.demand_dropped_backlog.load(Ordering::Relaxed),
            skipped_has_session: s.skipped_has_session.load(Ordering::Relaxed),
            skipped_in_flight: s.skipped_in_flight.load(Ordering::Relaxed),
            skipped_unreachable: s.skipped_unreachable.load(Ordering::Relaxed),
            skipped_soft_backoff: s.skipped_soft_backoff.load(Ordering::Relaxed),
            skipped_already_connected: s.skipped_already_connected.load(Ordering::Relaxed),
            skipped_no_candidate: s.skipped_no_candidate.load(Ordering::Relaxed),
            deferred_no_slot: s.deferred_no_slot.load(Ordering::Relaxed),
            local_waited_in_flight: s.local_waited_in_flight.load(Ordering::Relaxed),
            dropped_expired_before_dial: s.dropped_expired_before_dial.load(Ordering::Relaxed),
            dropped_low_slack: s.dropped_low_slack.load(Ordering::Relaxed),
            dial_started: s.dial_started.load(Ordering::Relaxed),
            dial_succeeded: s.dial_succeeded.load(Ordering::Relaxed),
            dial_failed: s.dial_failed.load(Ordering::Relaxed),
            dial_timeout: s.dial_timeout.load(Ordering::Relaxed),
            dial_budget_cancelled: s.dial_budget_cancelled.load(Ordering::Relaxed),
            dial_half_open_limited: s.dial_half_open_limited.load(Ordering::Relaxed),
            half_open_hits: s.half_open_hits.load(Ordering::Relaxed),
            dial_ok_rtt_count: ok_rtt_count,
            dial_ok_rtt_mean_ms: ok_rtt_total.checked_div(ok_rtt_count).unwrap_or(0),
            mode_switches_lifo: s.mode_switches_lifo.load(Ordering::Relaxed),
            concurrency_inc: s.concurrency_inc.load(Ordering::Relaxed),
            concurrency_dec: s.concurrency_dec.load(Ordering::Relaxed),
            fallback_ntcp2_to_ssu2_ok: s.fallback_ntcp2_to_ssu2_ok.load(Ordering::Relaxed),
            fallback_ssu2_to_ntcp2_ok: s.fallback_ssu2_to_ntcp2_ok.load(Ordering::Relaxed),
            demand_wait_count: wait_count,
            demand_wait_mean_ms: wait_total.checked_div(wait_count).unwrap_or(0),
            demand_wait_max_ms: s.demand_wait_max_ms.load(Ordering::Relaxed),
            demand_wait_local_count: wait_local_count,
            demand_wait_local_mean_ms: wait_local_total.checked_div(wait_local_count).unwrap_or(0),
            demand_wait_local_max_ms: s.demand_wait_local_max_ms.load(Ordering::Relaxed),
            demand_wait_transit_count: wait_transit_count,
            demand_wait_transit_mean_ms: wait_transit_total
                .checked_div(wait_transit_count)
                .unwrap_or(0),
            demand_wait_transit_max_ms: s.demand_wait_transit_max_ms.load(Ordering::Relaxed),
            dial_connect_count: conn_count,
            dial_connect_mean_ms: conn_total.checked_div(conn_count).unwrap_or(0),
            dial_connect_max_ms: s.dial_connect_max_ms.load(Ordering::Relaxed),
        }
    }

    pub fn reset_dial_dispatcher_stats(&self) {
        let s = &self.inner.dial_dispatcher_stats;
        s.demand_enqueued.store(0, Ordering::Relaxed);
        s.demand_deduped.store(0, Ordering::Relaxed);
        s.demand_dropped_backlog.store(0, Ordering::Relaxed);
        s.skipped_has_session.store(0, Ordering::Relaxed);
        s.skipped_in_flight.store(0, Ordering::Relaxed);
        s.skipped_unreachable.store(0, Ordering::Relaxed);
        s.skipped_soft_backoff.store(0, Ordering::Relaxed);
        s.skipped_already_connected.store(0, Ordering::Relaxed);
        s.skipped_no_candidate.store(0, Ordering::Relaxed);
        s.deferred_no_slot.store(0, Ordering::Relaxed);
        s.local_waited_in_flight.store(0, Ordering::Relaxed);
        s.dropped_expired_before_dial.store(0, Ordering::Relaxed);
        s.dropped_low_slack.store(0, Ordering::Relaxed);
        s.dial_started.store(0, Ordering::Relaxed);
        s.dial_succeeded.store(0, Ordering::Relaxed);
        s.dial_failed.store(0, Ordering::Relaxed);
        s.dial_timeout.store(0, Ordering::Relaxed);
        s.dial_budget_cancelled.store(0, Ordering::Relaxed);
        s.dial_half_open_limited.store(0, Ordering::Relaxed);
        s.half_open_hits.store(0, Ordering::Relaxed);
        s.dial_ok_rtt_count.store(0, Ordering::Relaxed);
        s.dial_ok_rtt_total_ms.store(0, Ordering::Relaxed);
        s.mode_switches_lifo.store(0, Ordering::Relaxed);
        s.concurrency_inc.store(0, Ordering::Relaxed);
        s.concurrency_dec.store(0, Ordering::Relaxed);
        s.fallback_ntcp2_to_ssu2_ok.store(0, Ordering::Relaxed);
        s.fallback_ssu2_to_ntcp2_ok.store(0, Ordering::Relaxed);
        s.demand_wait_count.store(0, Ordering::Relaxed);
        s.demand_wait_total_ms.store(0, Ordering::Relaxed);
        s.demand_wait_max_ms.store(0, Ordering::Relaxed);
        s.demand_wait_local_count.store(0, Ordering::Relaxed);
        s.demand_wait_local_total_ms.store(0, Ordering::Relaxed);
        s.demand_wait_local_max_ms.store(0, Ordering::Relaxed);
        s.demand_wait_transit_count.store(0, Ordering::Relaxed);
        s.demand_wait_transit_total_ms.store(0, Ordering::Relaxed);
        s.demand_wait_transit_max_ms.store(0, Ordering::Relaxed);
        s.dial_connect_count.store(0, Ordering::Relaxed);
        s.dial_connect_total_ms.store(0, Ordering::Relaxed);
        s.dial_connect_max_ms.store(0, Ordering::Relaxed);
    }

    /// Registers a live SSU2 half-open probe returning `(outbound_half_open, effective_limit)`.
    pub fn set_ssu2_half_open_probe(&self, probe: Ssu2HalfOpenProbe) {
        *self
            .inner
            .ssu2_half_open_probe
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(probe);
    }

    /// Category 3 live pull-state snapshot for `include_state=dial_dispatcher`.
    pub fn dial_dispatcher_state(&self) -> DialDispatcherStateSnapshot {
        let now = now_ms();
        let active_dials = self
            .inner
            .dial_dispatcher_stats
            .active_dials
            .load(Ordering::Relaxed);
        let ctrl_snap = {
            let sink = self
                .inner
                .connect_req
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            match sink.as_ref() {
                Some(ConnectSink::Hub(hub)) => hub.state_snapshot(active_dials),
                _ => DialControllerStateSnapshot {
                    active_dials,
                    ..DialControllerStateSnapshot::default()
                },
            }
        };
        let (pending_local_peers, pending_local_messages, pending_local_live_messages) = {
            let map = self
                .inner
                .pending_sends
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let total: usize = map.values().map(Vec::len).sum();
            let live: usize = map
                .values()
                .map(|l| l.iter().filter(|(exp, _)| *exp > now).count())
                .sum();
            (map.len(), total, live)
        };
        let (pending_transit_peers, pending_transit_messages, pending_transit_live_messages) = {
            let map = self
                .inner
                .pending_transit_sends
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let total: usize = map.values().map(Vec::len).sum();
            let live: usize = map
                .values()
                .map(|l| l.iter().filter(|(exp, _, _)| *exp > now).count())
                .sum();
            (map.len(), total, live)
        };
        let ssu2_probe = self
            .inner
            .ssu2_half_open_probe
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|f| f());
        DialDispatcherStateSnapshot {
            target_concurrency: ctrl_snap.target_concurrency,
            active_dials: ctrl_snap.active_dials,
            active_ssu2_dials: ctrl_snap.active_ssu2_dials,
            ssu2_quota_limit: ctrl_snap.ssu2_quota_limit,
            transit_queue_mode: TransitQueueMode::from_u8(ctrl_snap.transit_mode).as_str(),
            pending_demand_local: ctrl_snap.pending_local,
            pending_demand_transit: ctrl_snap.pending_transit,
            pending_demand_warmup: ctrl_snap.pending_warmup,
            pending_demand_unique_peers: ctrl_snap.pending_unique_peers,
            pending_local_peers,
            pending_local_messages,
            pending_local_live_messages,
            pending_transit_peers,
            pending_transit_messages,
            pending_transit_live_messages,
            transit_in_flush: self
                .inner
                .transit_pending_stats
                .in_flush
                .load(Ordering::Relaxed),
            ssu2_outbound_half_open: ssu2_probe.map(|(cur, _)| cur),
            ssu2_half_open_limit: ssu2_probe.map(|(_, lim)| lim),
        }
    }

    /// Takes the non-expired queued transit messages for `peer`, emptying the
    /// queue. Flushed by [`Self::register_session`] under
    /// [`SendClass::Transit`].
    pub fn take_pending_transit_sends(&self, peer: &[u8; 32]) -> Vec<I2npOutbound> {
        self.take_pending_transit_sends_with_deadlines(peer)
            .into_iter()
            .map(|(_, msg, _)| msg)
            .collect()
    }

    /// Whether the isolated transit dial queue can still take a message for `peer`:
    /// used to reject a transit build before it is registered when the peer has no
    /// live session.
    pub fn transit_pending_has_capacity(&self, peer: &[u8; 32]) -> bool {
        let now = now_ms();
        let map = self
            .inner
            .pending_transit_sends
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        match map.get(peer) {
            Some(list) => list.iter().filter(|(expires, _, _)| *expires > now).count()
                < TRANSIT_PENDING_MAX_PER_PEER,
            None => map.len() < MAX_TRANSIT_PENDING_PEERS,
        }
    }

    /// Number of forwarded transit messages currently waiting for a dialed
    /// session, for tests and diagnostics.
    #[allow(dead_code)] // Retained.
    pub fn transit_pending_count(&self) -> usize {
        self.inner
            .pending_transit_sends
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .map(|v| v.len())
            .sum()
    }

    /// Number of messages currently waiting for a dialed session, for tests and
    /// diagnostics.
    #[allow(dead_code)] // Retained.
    pub fn pending_send_count(&self) -> usize {
        self.inner
            .pending_sends
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .map(|v| v.len())
            .sum()
    }

    /// True when a message for `peer` is already waiting for a session.
    ///
    /// The check keeps retrying callers idempotent: the RouterInfo publisher
    /// ticks every 10 s until its store is confirmed, and without it each tick
    /// would queue another copy for the floodfill it is dialing.
    pub fn has_pending_sends(&self, peer: &[u8; 32]) -> bool {
        let now = now_ms();
        self.inner
            .pending_sends
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(peer)
            .map(|list| list.iter().any(|(expires, _)| *expires > now))
            .unwrap_or(false)
    }

    /// Drops expired dial-on-demand entries for every peer.
    ///
    /// The TTL is otherwise applied lazily, on the next `queue_i2np` for the same
    /// peer or on `take_pending_sends` when a session finally appears, so a peer
    /// that stays unreachable would keep its dead messages in the map forever. The
    /// session establisher calls this once per scan. It covers the local queue and
    /// the isolated transit queue, and returns the number of queued messages
    /// dropped.
    pub fn purge_expired_pending_sends(&self) -> usize {
        let now = now_ms();
        let mut dropped = 0usize;
        {
            let mut map = self
                .inner
                .pending_sends
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let before: usize = map.values().map(|v| v.len()).sum();
            map.retain(|_, list| {
                list.retain(|(expires, _)| *expires > now);
                !list.is_empty()
            });
            let after: usize = map.values().map(|v| v.len()).sum();
            self.sync_local_pending_counts(&map);
            dropped += before - after;
        }
        let mut swept_transit: Vec<PendingTransitEntry> = Vec::new();
        {
            let mut map = self
                .inner
                .pending_transit_sends
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let before: usize = map.values().map(|v| v.len()).sum();
            map.retain(|_, list| {
                let mut live = Vec::with_capacity(list.len());
                for entry in list.drain(..) {
                    if entry.0 > now {
                        live.push(entry);
                    } else {
                        swept_transit.push(entry);
                    }
                }
                *list = live;
                !list.is_empty()
            });
            let after: usize = map.values().map(|v| v.len()).sum();
            self.sync_transit_pending_counts(&map);
            let removed_transit = before - after;
            if removed_transit > 0 && transit_diagnostics_enabled() {
                self.inner
                    .transit_pending_stats
                    .expired_on_sweep
                    .fetch_add(removed_transit as u64, Ordering::Relaxed);
            }
            dropped += removed_transit;
        }
        // Drop swept entries after releasing `pending_transit_sends` so
        // `TransitRollback` never runs while the map mutex is held.
        drop(swept_transit);
        {
            let mut backoff = self
                .inner
                .dial_soft_backoff
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            backoff.retain(|_, e| {
                e.backoff_until_ms > now
                    || (e.last_cancel_ms != 0
                        && now.saturating_sub(e.last_cancel_ms) <= BUDGET_CANCEL_STREAK_WINDOW_MS)
            });
        }
        dropped
    }

    /// Installs the bounded coalescing dial-demand hub owned by the session
    /// establisher.
    pub fn set_connect_hub(&self, hub: Arc<DialDemandHub>) {
        *self
            .inner
            .connect_req
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(ConnectSink::Hub(hub));
    }

    /// Installs a raw dial-request channel (retained for unit tests that observe
    /// dial requests directly).
    #[allow(dead_code)]
    pub fn set_connect_requester(&self, tx: mpsc::UnboundedSender<DialRequest>) {
        *self
            .inner
            .connect_req
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(ConnectSink::Channel(tx));
    }

    /// Asks the session establisher to dial `peer` under priority `class`.
    /// Returns `false` when no requester is wired, the dispatcher closed, or
    /// the bounded demand table for `class` refused the request.
    pub fn request_connect_class(&self, peer: &[u8; 32], class: DialClass) -> bool {
        let sink = self
            .inner
            .connect_req
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        match sink.as_ref() {
            Some(ConnectSink::Hub(hub)) => match hub.submit(*peer, class) {
                SubmitOutcome::Enqueued => {
                    self.note_dial_demand_enqueued();
                    true
                }
                SubmitOutcome::DedupedOrPromoted => {
                    self.note_dial_demand_deduped();
                    true
                }
                SubmitOutcome::BacklogFull => {
                    self.note_dial_demand_dropped_backlog();
                    false
                }
                SubmitOutcome::Closed => false,
            },
            Some(ConnectSink::Channel(tx)) => tx.send(DialRequest { peer: *peer, class }).is_ok(),
            None => false,
        }
    }

    /// Asks the session establisher to dial `peer` now under [`DialClass::Local`].
    /// Returns `false` when no requester is wired or the requester went away.
    pub fn request_connect(&self, peer: &[u8; 32]) -> bool {
        self.request_connect_class(peer, DialClass::Local)
    }

    /// Hands a router `DatabaseLookup` to the paced requester and returns at once.
    ///
    /// The `DatabaseSearchReply` handler and the transit OBEP's "next router not in
    /// NetDB" path use it. The caller keeps the pending-request reservation
    /// (`begin_router_request`); this call only moves the send, and the reference
    /// discovered-request interval of 360 ms in front of it, off the inbound lane.
    /// Returns `false` when the bounded queue was full or the pacer is gone, in
    /// which case the caller has nothing queued and logs that fact.
    pub fn request_discovered_router(&self, target: [u8; 32], peer: [u8; 32]) -> bool {
        let tx = {
            let mut p = self
                .inner
                .discovered
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if !p.queued.insert(target) {
                // The request is already queued or in flight, and the request registry
                // would refuse a second one anyway.
                return true;
            }
            match &p.tx {
                Some(tx) => tx.clone(),
                None => {
                    let (tx, rx) = mpsc::channel::<DiscoveredRequest>(DISCOVERED_QUEUE);
                    self.spawn_discovered_pacer(rx);
                    p.tx = Some(tx.clone());
                    tx
                }
            }
        };
        if tx.try_send(DiscoveredRequest { target, peer }).is_ok() {
            return true;
        }
        self.inner
            .discovered
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .queued
            .remove(&target);
        false
    }

    /// Drains the discovered-router queue at the reference pace.
    ///
    /// The reference request path waits the discovered-request interval of
    /// 360 ms plus 0 to 540 ms of variance between requests; that wait now
    /// belongs to this task instead of the inbound lane that found the hashes.
    fn spawn_discovered_pacer(&self, mut rx: mpsc::Receiver<DiscoveredRequest>) {
        // The reference is weak: the pacer lives exactly as long as the context,
        // and a dropped context must not be kept alive by its own queue task.
        let weak = std::sync::Arc::downgrade(&self.inner);
        tokio::spawn(async move {
            let mut paced = false;
            while let Some(req) = rx.recv().await {
                if paced {
                    tokio::time::sleep(Duration::from_millis(
                        360 + rand::random::<u64>() % 540,
                    ))
                    .await;
                }
                paced = true;
                let Some(inner) = weak.upgrade() else {
                    return;
                };
                let ctx = RouterContext { inner };
                ctx.inner
                    .discovered
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .queued
                    .remove(&req.target);
                // Excludes the floodfill we are asking, by RouterHash, as the reference
                // inserts the request target into its excluded peers while building the
                // message.
                let lookup = I2npMessage {
                    msg_type: i2p_i2np::msg::I2npMessageType::DatabaseLookup,
                    payload: i2p_i2np::msg::DatabaseLookup {
                        key: req.target,
                        reply_ident: *ctx.identity().ident_hash(),
                        flags: 0,
                        excluded_peers: vec![req.peer],
                        ..Default::default()
                    }
                    .encode(),
                };
                if ctx
                    .send_i2np(&req.peer, I2npOutbound::Auto(lookup))
                    .await
                    .is_ok()
                {
                    tracing::info!(hash = %hex::encode(req.target), "netdb: requested discovered router");
                }
            }
        });
    }

    /// Subscribes to inbound I2NP messages.
    pub fn subscribe_inbound(&self) -> broadcast::Receiver<Inbound> {
        self.inner.inbound_tx.subscribe()
    }

    /// Returns the list of active peer sessions.
    pub async fn active_peers(&self) -> Vec<[u8; 32]> {
        self.sessions_read().keys().copied().collect()
    }

    /// Returns the set of active peer session keys for fast lookup.
    pub async fn active_peer_set(&self) -> std::collections::HashSet<[u8; 32]> {
        self.sessions_read().keys().copied().collect()
    }

    /// Returns the number of active sessions.
    pub async fn session_count(&self) -> usize {
        self.sessions_read().len()
    }

    /// Per-peer monitor snapshot for the console: the live session metadata merged
    /// with the profiling counters that tunnel selection uses. Every peer holding a
    /// session is listed, even before it has a profile.
    pub async fn peer_rows(&self) -> Vec<crate::profiles::PeerRow> {
        let active = self.active_peer_set().await;
        let meta = match self.inner.session_meta.lock() {
            Ok(g) => g.clone(),
            Err(e) => e.into_inner().clone(),
        };
        self.inner.profiles.peer_rows(&active, &meta).await
    }

    /// Whether this peer's transport send queue is backed up.
    ///
    /// The reference offers a similar backlog predicate and skips an outbound
    /// tunnel whose first hop is backlogged, because the message would queue
    /// there and the stream would time out before it moved. A tunnel test
    /// cannot see this: it measures a path that was fine when it was probed.
    ///
    /// Two signals suffice, either one alone being enough. The first is the session
    /// channel's occupancy: a channel at least half full is not accepting work at
    /// the rate we produce it. The second is the transport's own queue behind the
    /// channel, through the [`BacklogProbe`] the transport registered for this very
    /// session; an SSU2 `send_queue` that is half full or whose head is stuck
    /// counts, and without the probe a peer that stopped acknowledging would look
    /// idle even though the pump empties the channel into that queue.
    ///
    /// Both signals live in one [`SessionRoute`], so one short read serves the
    /// whole check. No session means not backlogged, since the missing session is
    /// reported by the send path itself.
    pub async fn is_backlogged(&self, peer: &[u8; 32]) -> bool {
        let (tx, probe) = {
            let routes = self.sessions_read();
            let Some(route) = routes.get(peer) else {
                return false;
            };
            (route.tx.clone(), route.probe.clone())
        };
        let max = tx.max_capacity();
        // Since `tx` is our own clone, it takes no slot and the capacity stays
        // unchanged.
        if max.saturating_sub(tx.capacity()) * 2 >= max {
            return true;
        }
        probe.is_some_and(|probe| probe.is_backlogged())
    }

    /// Returns the event-driven drain notifier of the session currently registered
    /// with `tx`, used by SSU2 session pumps to wake `TransitGate` immediately on
    /// `rx.recv()`.
    pub fn session_drain_notifier(
        &self,
        peer: &[u8; 32],
        tx: &mpsc::Sender<I2npOutbound>,
    ) -> Option<Arc<tokio::sync::Notify>> {
        let routes = self.sessions_read();
        routes
            .get(peer)
            .filter(|r| r.tx.same_channel(tx))
            .map(|r| Arc::clone(&r.gate.space_freed))
    }

    /// Attaches the transport's backlog probe to the session registered with `tx`,
    /// replacing any probe of an earlier session. A probe for a peer with no route,
    /// or for a replaced sender, is dropped, since it can only describe a channel
    /// nobody routes.
    pub fn set_backlog_probe(
        &self,
        peer: [u8; 32],
        tx: &mpsc::Sender<I2npOutbound>,
        probe: Arc<dyn BacklogProbe>,
    ) {
        let mut routes = self.sessions_write();
        if let Some(route) = routes.get_mut(&peer) {
            if route.tx.same_channel(tx) {
                route.probe = Some(probe);
            }
        }
    }

    /// Drops session entries whose channel has been closed.
    ///
    /// The registering watcher normally removes its entry on exit, but a missed
    /// path, such as a replaced pump or an engine-side idle teardown, would leak
    /// the entry forever: live45 held 17,285 sessions after 30.7 h against a
    /// `session_max` of 900. A closed channel can never deliver I2NP, so pruning
    /// it is always safe.
    pub async fn prune_closed_sessions(&self) -> usize {
        let mut routes = self.sessions_write();
        let before = routes.len();
        routes.retain(|_, route| !route.tx.is_closed());
        before - routes.len()
    }

    /// Checks whether a session exists for a peer.
    #[allow(dead_code)] // Retained.
    pub async fn has_session(&self, peer: &[u8; 32]) -> bool {
        self.sessions_read().contains_key(peer)
    }

    /// Peer profiles registry, keyed by peer public key. It is used for hop
    /// selection and connection bookkeeping.
    pub fn profiles(&self) -> &crate::profiles::PeerProfiles {
        &self.inner.profiles
    }

    /// Router-family registry: hop selection verifies `family.sig` claims against
    /// the registered signing keys.
    pub fn families(&self) -> &crate::families::FamiliesManager {
        &self.inner.families
    }

    /// Persistent and runtime blocklist of IP addresses, CIDR ranges and
    /// RouterHashes.
    pub fn blocklist(&self) -> &Arc<crate::security::Blocklist> {
        &self.inner.blocklist
    }

    /// Periodic detector for Sybil and Eclipse clusters.
    pub fn sybil(&self) -> &Arc<crate::security::SybilDetector> {
        &self.inner.sybil
    }

    // Inbound Message Delivery: the gate through which every received I2NP
    // message passes.

    /// Forwards an already-decoded inbound I2NP message to the optional inbound
    /// broadcast consumer, the trace logger.
    ///
    /// The router-level gates no longer live here: the expiration is checked in
    /// `Hooks::on_inbound` before the message enters a dispatch lane, and the
    /// `(peer_key, msg_id)` dedup runs at the top of `Hooks::dispatch_inbound`
    /// before any handler. This call clones the payload only when a subscriber
    /// exists.
    pub fn deliver_inbound(&self, peer: [u8; 32], msg_id: u32, exp: u64, msg: &I2npMessage) {
        // The broadcast has one optional consumer, the trace logger. With none, the
        // payload clone is skipped, since this runs for every inbound packet.
        if self.inner.inbound_tx.receiver_count() == 0 {
            return;
        }
        let _ = self.inner.inbound_tx.send(Inbound {
            peer,
            env: I2npEnvelope {
                msg: msg.clone(),
                msg_id,
                expiration: exp,
            },
        });
    }

    /// Checks and inserts a `(peer_key, msg_id)` pair into the sharded
    /// deduplication window.
    ///
    /// This is the router-level duplicate filter, which the reference stack
    /// implements as a decaying Bloom filter over the XOR-ed message id applied to
    /// every inbound transport, while another reference design keeps no
    /// router-level I2NP dedup at all. Our implementation uses fixed sliding
    /// windows instead of a decaying Bloom filter, the documented approximation,
    /// keyed by the peer so that one busy sender only ever crowds its own window.
    /// Per-session maps sit in front of it where the reference has one (SSU2, 5000
    /// entries); NTCP2 has none, matching the reference design without one.
    ///
    /// The hooks call this BEFORE any handler runs, for every I2NP type except
    /// `TunnelData`, which is filtered by the sharded IV-replay window in the
    /// tunnel manager.
    pub fn check_and_insert_dedup_peer(&self, peer: [u8; 32], msg_id: u32) -> bool {
        use std::hash::{BuildHasher, Hasher};
        // `msg_id == 0` marks synthetic transport events, namely SSU2 RouterInfo
        // blocks with `exp == 0`: they are never duplicates of a peer's regular
        // messages and must not occupy window slots.
        if msg_id == 0 {
            return true;
        }
        // A keyed SipHash-1-3 over all 32 bytes of `peer` and `msg_id`, with a
        // per-instance secret seed: the shard choice is unpredictable from outside
        // the router, so an external sender cannot craft `msg_id` values aimed at
        // one shard to evict other peers' entries.
        let mut h = self.inner.dedup_hasher.build_hasher();
        h.write(&peer);
        h.write_u32(msg_id);
        let key = h.finish();
        let shard = ((key >> 60) as usize) % INBOUND_DEDUP_SHARDS;
        let mut g = self.inner.dedup[shard].lock().expect("dedup lock");
        let (q, set) = &mut *g;
        if set.contains(&key) {
            return false;
        }
        q.push_back(key);
        set.insert(key);
        if q.len() > INBOUND_DEDUP_WINDOW_PER_SHARD {
            if let Some(old) = q.pop_front() {
                set.remove(&old);
            }
        }
        true
    }
}

#[cfg(test)]
mod tests;
