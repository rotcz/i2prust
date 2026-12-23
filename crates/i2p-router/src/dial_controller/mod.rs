//! Bounded coalescing demand queue and adaptive dial pool controller.
//!
//! All control signals live in Category 1 (`always-on`) and never read
//! `DIAG_FLAGS` or diagnostic counters, preserving strict behavioral neutrality
//! between enabled, disabled, and reset diagnostic windows.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use tokio::sync::Notify;

/// Priority class of an on-demand dial request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DialClass {
    /// Local traffic (tunnel builds, outbound tunnel data, NetDB stores/lookups).
    Local,
    /// Forwarded transit traffic (OBEP endpoint deliveries and BuildRelay).
    Transit,
    /// Opportunistic session warmup without a queued message.
    Warmup,
}

impl DialClass {
    #[inline]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Local => 3,
            Self::Transit => 2,
            Self::Warmup => 1,
        }
    }
}

/// Request sent by callers when a peer has no live session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DialRequest {
    pub peer: [u8; 32],
    pub class: DialClass,
}

/// Transport used for a dial attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DialTransport {
    Ssu2,
    Ntcp2,
}

/// Queue order used for `Transit` demand entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransitQueueMode {
    Fifo,
    Lifo,
}

impl TransitQueueMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fifo => "fifo",
            Self::Lifo => "lifo",
        }
    }

    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Fifo => 0,
            Self::Lifo => 1,
        }
    }

    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Lifo,
            _ => Self::Fifo,
        }
    }
}

/// Terminal outcome of one logical dial task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialEnd {
    /// Session established and registered.
    Succeeded {
        /// Network handshake duration (excluding registration/flush).
        rtt_ms: u64,
        transport: DialTransport,
        is_v6: bool,
        /// Whether the session succeeded on the secondary (fallback) transport.
        fallback_used: bool,
    },
    /// A route for the peer appeared concurrently before or during the dial.
    AlreadyConnected,
    /// Skipped without penalizing the peer (missing RI, no usable family, blocklisted).
    Skipped,
    /// All attempted candidates failed with real network/protocol errors or full transport timeouts.
    Failed,
    /// Local policy truncated wait time or candidate count without proving the peer unreachable.
    BudgetCancelled,
    /// Local SSU2 half-open limit prevented completing the dial without an NTCP2 fallback success.
    HalfOpenLimited,
    /// Outer safety fuse (`DIAL_TIMEOUT = 60 s`) fired.
    TimedOut,
}

/// Report returned by each completed dial task in `JoinSet<DialTaskReport>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DialTaskReport {
    pub peer: [u8; 32],
    pub generation: u64,
    pub class: DialClass,
    pub outcome: DialEnd,
    pub total_ms: u64,
    pub used_ssu2_quota: bool,
    /// True if SSU2 hit its local half-open cap during this attempt, even if NTCP2 subsequently succeeded.
    pub half_open_hit: bool,
    pub v6_ssu2_ok: u8,
    pub v6_ssu2_fail: u8,
    pub v6_ntcp2_ok: u8,
    pub v6_ntcp2_fail: u8,
}

/// Effective deadline bounds (remaining ms from `now`) for a peer's queued messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingDeadlineBounds {
    /// Earliest live message remaining lifetime in ms (urgency indicator).
    pub min_remaining_ms: u64,
    /// Latest live message remaining lifetime in ms (last moment a session is still useful).
    pub max_remaining_ms: u64,
}

/// Per-dial execution budget decided by the controller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DialBudget {
    /// Overall monotonic budget for the network handshake phase.
    pub total_timeout: Duration,
    /// Maximum duration for any single candidate attempt.
    pub candidate_timeout: Duration,
    /// Maximum number of candidates to try (capped under high transit load).
    pub max_candidates: usize,
    /// Whether this dial is permitted to use SSU2 outbound half-open quota.
    pub allow_ssu2: bool,
    /// When `total_timeout <= 3 s` and both transports are available, cap the first
    /// candidate so the second transport retains at least this much time.
    pub second_transport_reserve_ms: u64,
    /// Optional per-candidate cap for IPv6 SSU2 when IPv4 is also available.
    pub ipv6_ssu2_cap_ms: Option<u64>,
    /// Optional per-candidate cap for IPv6 NTCP2 when IPv4 is also available.
    pub ipv6_ntcp2_cap_ms: Option<u64>,
}

/// Policy configuration for [`AdaptiveDialController`], completely independent of diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DialPolicyConfig {
    pub adaptive_concurrency: bool,
    pub min_concurrency: usize,
    pub max_concurrency: usize,
    pub urgent_reserve: usize,
    pub local_burst_cap: usize,
    pub adaptive_budget: bool,
    pub adaptive_lifo: bool,
    /// Head wait age in ms to enter LIFO for Transit (aligned with 2 s `FORWARD_HOLD_MAX_MS`).
    pub lifo_enter_wait_ms: u64,
    /// Head wait age in ms to exit LIFO back to FIFO.
    pub lifo_exit_wait_ms: u64,
    /// When true, actually skips low-slack Transit dials under saturation; when false, only counts them.
    pub enable_low_slack_drop: bool,
    pub enable_ipv6_cap: bool,
    pub ipv6_cap_ms: u64,
    pub window_ms: u64,
    pub ssu2_enabled: bool,
    pub ssu2_half_open_limit: usize,
    pub local_cap: usize,
    pub transit_cap: usize,
    pub warmup_cap: usize,
    pub warmup_ttl_ms: u64,
}

impl Default for DialPolicyConfig {
    fn default() -> Self {
        Self {
            adaptive_concurrency: true,
            min_concurrency: 12,
            max_concurrency: 48,
            urgent_reserve: 6,
            local_burst_cap: 8,
            adaptive_budget: true,
            adaptive_lifo: true,
            lifo_enter_wait_ms: 800,
            lifo_exit_wait_ms: 400,
            enable_low_slack_drop: false,
            enable_ipv6_cap: true,
            ipv6_cap_ms: 2_500,
            window_ms: 4_000,
            ssu2_enabled: true,
            ssu2_half_open_limit: 64,
            local_cap: crate::context::MAX_PENDING_PEERS,
            transit_cap: crate::context::MAX_TRANSIT_PENDING_PEERS,
            warmup_cap: 64,
            warmup_ttl_ms: 12_000,
        }
    }
}

/// Outcome of submitting a dial request into the coalescing table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubmitOutcome {
    /// New peer entry inserted.
    Enqueued,
    /// Existing peer updated or promoted to a higher class.
    DedupedOrPromoted,
    /// Table for this class is full and no expired/lower-priority entry could be evicted.
    BacklogFull,
    /// Dispatcher has shut down.
    Closed,
}

/// Events emitted by [`AdaptiveDialController::pop_next`] or [`AdaptiveDialController::advance_time`]
/// so the caller can forward them to Category 4 diagnostics without coupling the controller to `DIAG_FLAGS`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ControllerTickEvents {
    pub mode_switched_to_lifo: bool,
    pub concurrency_increased: bool,
    pub concurrency_decreased: bool,
}

/// Result of attempting to pick the next dial to start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SelectedDial {
    pub peer: [u8; 32],
    pub class: DialClass,
    pub generation: u64,
    pub wait_ms: u64,
    pub budget: DialBudget,
    pub used_ssu2_quota: bool,
}

/// Counters of items skipped/dropped inside one `pop_next` call.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PopDiagnostics {
    pub dropped_expired: u64,
    pub dropped_low_slack: u64,
    pub local_waited_in_flight: u64,
    pub deferred_no_slot: bool,
}

/// Snapshot of live Category 3 state from the controller.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DialControllerStateSnapshot {
    pub target_concurrency: usize,
    pub active_dials: usize,
    pub active_ssu2_dials: usize,
    pub ssu2_quota_limit: usize,
    pub transit_mode: u8,
    pub pending_local: usize,
    pub pending_transit: usize,
    pub pending_warmup: usize,
    pub pending_unique_peers: usize,
}

#[derive(Debug, Clone, Copy)]
struct PeerInterest {
    local_since_ms: Option<u64>,
    transit_since_ms: Option<u64>,
    warmup_since_ms: Option<u64>,
    warmup_deadline_ms: Option<u64>,
    generation: u64,
}

impl PeerInterest {
    fn highest_class(&self) -> Option<DialClass> {
        if self.local_since_ms.is_some() {
            Some(DialClass::Local)
        } else if self.transit_since_ms.is_some() {
            Some(DialClass::Transit)
        } else if self.warmup_since_ms.is_some() {
            Some(DialClass::Warmup)
        } else {
            None
        }
    }

    fn clear_class(&mut self, class: DialClass) {
        match class {
            DialClass::Local => self.local_since_ms = None,
            DialClass::Transit => self.transit_since_ms = None,
            DialClass::Warmup => {
                self.warmup_since_ms = None;
                self.warmup_deadline_ms = None;
            }
        }
    }

    fn since_ms(&self, class: DialClass) -> Option<u64> {
        match class {
            DialClass::Local => self.local_since_ms,
            DialClass::Transit => self.transit_since_ms,
            DialClass::Warmup => self.warmup_since_ms,
        }
    }
}

/// Per `(transport, is_v6)` EWMA tracker for successful handshakes.
#[derive(Debug, Clone, Copy, Default)]
struct RttBucket {
    ewma_ms: f64,
    baseline_ms: f64,
    total_samples: u64,
    window_samples: u64,
    /// Number of consecutive completed windows that exceeded the congestion
    /// threshold; requiring two consecutive windows suppresses single-window
    /// jitter false positives on variable residential/VM links.
    congested_streak: u8,
}

impl RttBucket {
    fn record(&mut self, rtt_ms: u64) {
        let sample = (rtt_ms.max(1)) as f64;
        if self.total_samples == 0 {
            self.ewma_ms = sample;
            self.baseline_ms = sample;
        } else {
            self.ewma_ms = 0.2 * sample + 0.8 * self.ewma_ms;
            self.baseline_ms = self.baseline_ms.min(self.ewma_ms);
        }
        self.total_samples += 1;
        self.window_samples += 1;
    }

    fn window_is_congested(&self) -> bool {
        self.window_samples >= 8
            && self.baseline_ms > 0.0
            && self.ewma_ms > 3.0 * self.baseline_ms
    }

    /// True only on sustained RTT inflation (at least two consecutive windows
    /// with `>= 8` samples and `ewma > 3.0 * baseline`).
    fn is_congested(&self) -> bool {
        self.window_is_congested() && self.congested_streak >= 1
    }

    fn finish_window(&mut self) {
        if self.window_is_congested() {
            self.congested_streak = self.congested_streak.saturating_add(1);
        } else if self.window_samples > 0 {
            self.congested_streak = 0;
        }
        if self.window_samples > 0 && self.baseline_ms > 0.0 {
            // Up to 1% upward baseline drift per full window with fresh samples.
            let drifted = self.baseline_ms * 1.01;
            self.baseline_ms = drifted.min(self.ewma_ms);
        }
        self.window_samples = 0;
    }
}

/// Sliding window of the last 100 IPv6 outcomes for one transport.
#[derive(Debug, Clone)]
struct Ipv6Tracker {
    ring: VecDeque<bool>,
    ok_count: usize,
    probe_counter: u64,
}

impl Default for Ipv6Tracker {
    fn default() -> Self {
        Self {
            ring: VecDeque::with_capacity(100),
            ok_count: 0,
            probe_counter: 0,
        }
    }
}

impl Ipv6Tracker {
    fn record(&mut self, ok: bool) {
        if self.ring.len() >= 100 {
            if let Some(old) = self.ring.pop_front() {
                if old {
                    self.ok_count = self.ok_count.saturating_sub(1);
                }
            }
        }
        self.ring.push_back(ok);
        if ok {
            self.ok_count += 1;
        }
    }

    fn is_degraded(&self) -> bool {
        self.ring.len() >= 20 && (self.ok_count * 10) < self.ring.len()
    }

    /// Returns `Some(cap_ms)` when degraded and this attempt is not the 1-in-10 recovery probe.
    fn cap_for_attempt(&mut self, cap_ms: u64) -> Option<u64> {
        if !self.is_degraded() {
            return None;
        }
        self.probe_counter = self.probe_counter.wrapping_add(1);
        if self.probe_counter.is_multiple_of(10) {
            None
        } else {
            Some(cap_ms)
        }
    }
}

/// Pure, deterministic adaptive dial scheduler & concurrency controller.
pub struct AdaptiveDialController {
    cfg: DialPolicyConfig,
    interests: HashMap<[u8; 32], PeerInterest>,
    local_q: VecDeque<[u8; 32]>,
    transit_q: VecDeque<[u8; 32]>,
    warmup_q: VecDeque<[u8; 32]>,
    next_gen: u64,

    // Active pool accounting
    active_dials: usize,
    active_ssu2_dials: usize,
    in_flight: HashMap<[u8; 32], u64>,

    // Scheduling state
    target_concurrency: usize,
    ssu2_quota_current: usize,
    transit_mode: TransitQueueMode,
    local_burst: usize,
    lifo_streak: usize,

    // 4-second window accounting
    window_start_ms: u64,
    last_eval_ms: u64,
    saturated_ms: u64,
    peak_active: usize,
    max_head_wait_ms: u64,
    window_true_timeouts: u64,
    window_half_open_hits: u64,
    window_deferred_no_slot: u64,
    idle_windows: u32,

    // Per-(transport, is_v6) success latency EWMAs
    rtt_buckets: [RttBucket; 4], // [ssu2_v4, ssu2_v6, ntcp2_v4, ntcp2_v6]
    v6_ssu2: Ipv6Tracker,
    v6_ntcp2: Ipv6Tracker,
}

impl AdaptiveDialController {
    pub fn new(cfg: DialPolicyConfig, now_ms: u64) -> Self {
        let initial_c = cfg.min_concurrency.max(1);
        let ssu2_cap = Self::compute_ssu2_cap(initial_c, cfg.ssu2_enabled, cfg.ssu2_half_open_limit);
        Self {
            cfg,
            interests: HashMap::new(),
            local_q: VecDeque::new(),
            transit_q: VecDeque::new(),
            warmup_q: VecDeque::new(),
            next_gen: 1,
            active_dials: 0,
            active_ssu2_dials: 0,
            in_flight: HashMap::new(),
            target_concurrency: initial_c,
            ssu2_quota_current: ssu2_cap,
            transit_mode: TransitQueueMode::Fifo,
            local_burst: 0,
            lifo_streak: 0,
            window_start_ms: now_ms,
            last_eval_ms: now_ms,
            saturated_ms: 0,
            peak_active: 0,
            max_head_wait_ms: 0,
            window_true_timeouts: 0,
            window_half_open_hits: 0,
            window_deferred_no_slot: 0,
            idle_windows: 0,
            rtt_buckets: [RttBucket::default(); 4],
            v6_ssu2: Ipv6Tracker::default(),
            v6_ntcp2: Ipv6Tracker::default(),
        }
    }

    #[inline]
    fn bucket_idx(transport: DialTransport, is_v6: bool) -> usize {
        match (transport, is_v6) {
            (DialTransport::Ssu2, false) => 0,
            (DialTransport::Ssu2, true) => 1,
            (DialTransport::Ntcp2, false) => 2,
            (DialTransport::Ntcp2, true) => 3,
        }
    }

    #[inline]
    fn compute_ssu2_cap(c: usize, ssu2_enabled: bool, half_open_limit: usize) -> usize {
        if !ssu2_enabled {
            return 0;
        }
        let h_quota = ((half_open_limit * 3) / 4).max(1);
        c.min(h_quota)
    }

    /// Applies hot-reloaded `ssu2_half_open_limit` / `ssu2_enabled` without resetting windows.
    pub fn update_ssu2_limit(&mut self, ssu2_enabled: bool, half_open_limit: usize) {
        self.cfg.ssu2_enabled = ssu2_enabled;
        self.cfg.ssu2_half_open_limit = half_open_limit;
        let cap = Self::compute_ssu2_cap(
            self.target_concurrency,
            self.cfg.ssu2_enabled,
            self.cfg.ssu2_half_open_limit,
        );
        self.ssu2_quota_current = self.ssu2_quota_current.min(cap);
        if self.cfg.ssu2_enabled && self.ssu2_quota_current == 0 && cap > 0 {
            self.ssu2_quota_current = 1;
        }
    }

    pub fn target_concurrency(&self) -> usize {
        self.target_concurrency
    }

    pub fn active_dials(&self) -> usize {
        self.active_dials
    }

    pub fn transit_mode(&self) -> TransitQueueMode {
        self.transit_mode
    }

    pub fn ssu2_quota_limit(&self) -> usize {
        self.ssu2_quota_current
    }

    pub fn has_urgent_pending(&self) -> bool {
        !self.local_q.is_empty() || !self.transit_q.is_empty()
    }

    pub fn has_any_pending(&self) -> bool {
        !self.local_q.is_empty() || !self.transit_q.is_empty() || !self.warmup_q.is_empty()
    }

    pub fn is_in_flight(&self, peer: &[u8; 32]) -> bool {
        self.in_flight.contains_key(peer)
    }

    /// True if the periodic pre-emptive scan may take a slot (respecting urgent reserve).
    pub fn can_start_periodic_scan(&self) -> bool {
        !self.has_urgent_pending()
            && self.active_dials + self.cfg.urgent_reserve < self.target_concurrency
    }

    /// Accounts for a periodic-scan dial starting outside the demand queues.
    pub fn note_periodic_scan_started(&mut self, peer: [u8; 32], now_ms: u64) -> (u64, DialBudget, bool) {
        self.account_interval(now_ms);
        let gen = self.alloc_gen();
        self.active_dials += 1;
        self.peak_active = self.peak_active.max(self.active_dials);
        self.in_flight.insert(peer, gen);
        let allow_ssu2 = self.cfg.ssu2_enabled && self.active_ssu2_dials < self.ssu2_quota_current;
        if allow_ssu2 {
            self.active_ssu2_dials += 1;
        }
        let budget = DialBudget {
            total_timeout: Duration::from_millis(self.cfg.warmup_ttl_ms),
            candidate_timeout: Duration::from_millis(10_000),
            max_candidates: usize::MAX,
            allow_ssu2,
            second_transport_reserve_ms: 0,
            ipv6_ssu2_cap_ms: None,
            ipv6_ntcp2_cap_ms: None,
        };
        (gen, budget, allow_ssu2)
    }

    pub fn state_snapshot(&self) -> DialControllerStateSnapshot {
        DialControllerStateSnapshot {
            target_concurrency: self.target_concurrency,
            active_dials: self.active_dials,
            active_ssu2_dials: self.active_ssu2_dials,
            ssu2_quota_limit: self.ssu2_quota_current,
            transit_mode: self.transit_mode.as_u8(),
            pending_local: self.local_q.len(),
            pending_transit: self.transit_q.len(),
            pending_warmup: self.warmup_q.len(),
            pending_unique_peers: self.interests.len(),
        }
    }

    fn alloc_gen(&mut self) -> u64 {
        let g = self.next_gen;
        self.next_gen = self.next_gen.wrapping_add(1).max(1);
        g
    }

    /// Inserts or promotes a peer demand entry, enforcing per-class bounds and coalescing.
    pub fn submit(&mut self, peer: [u8; 32], class: DialClass, now_ms: u64) -> SubmitOutcome {
        self.account_interval(now_ms);

        // Already tracked: coalesce and promote if needed.
        if let Some(interest) = self.interests.get_mut(&peer) {
            let prev_highest = interest.highest_class();
            let already_has_class = interest.since_ms(class).is_some();
            match class {
                DialClass::Local => {
                    interest.local_since_ms.get_or_insert(now_ms);
                }
                DialClass::Transit => {
                    interest.transit_since_ms.get_or_insert(now_ms);
                }
                DialClass::Warmup => {
                    if interest.warmup_since_ms.is_none() {
                        interest.warmup_since_ms = Some(now_ms);
                        interest.warmup_deadline_ms = Some(now_ms.saturating_add(self.cfg.warmup_ttl_ms));
                    }
                }
            }
            let new_highest = interest.highest_class();
            if !already_has_class {
                interest.generation = self.next_gen;
                self.next_gen = self.next_gen.wrapping_add(1).max(1);
            }
            if prev_highest != new_highest {
                if let Some(old) = prev_highest {
                    self.remove_from_queue(old, &peer);
                }
                if let Some(new_c) = new_highest {
                    // Check target queue capacity on promotion; if full, prune expired warmup first.
                    if !self.ensure_capacity(new_c, now_ms) {
                        // Roll back the promoted class so invariant stays intact.
                        if let Some(entry) = self.interests.get_mut(&peer) {
                            entry.clear_class(class);
                            if let Some(old) = prev_highest {
                                self.push_to_queue(old, peer);
                            } else {
                                self.interests.remove(&peer);
                            }
                        }
                        return SubmitOutcome::BacklogFull;
                    }
                    self.push_to_queue(new_c, peer);
                }
            }
            return SubmitOutcome::DedupedOrPromoted;
        }

        // New peer entry: verify capacity for its class.
        if !self.ensure_capacity(class, now_ms) {
            return SubmitOutcome::BacklogFull;
        }

        let gen = self.alloc_gen();
        let interest = match class {
            DialClass::Local => PeerInterest {
                local_since_ms: Some(now_ms),
                transit_since_ms: None,
                warmup_since_ms: None,
                warmup_deadline_ms: None,
                generation: gen,
            },
            DialClass::Transit => PeerInterest {
                local_since_ms: None,
                transit_since_ms: Some(now_ms),
                warmup_since_ms: None,
                warmup_deadline_ms: None,
                generation: gen,
            },
            DialClass::Warmup => PeerInterest {
                local_since_ms: None,
                transit_since_ms: None,
                warmup_since_ms: Some(now_ms),
                warmup_deadline_ms: Some(now_ms.saturating_add(self.cfg.warmup_ttl_ms)),
                generation: gen,
            },
        };
        self.interests.insert(peer, interest);
        self.push_to_queue(class, peer);
        SubmitOutcome::Enqueued
    }

    fn ensure_capacity(&mut self, class: DialClass, now_ms: u64) -> bool {
        let (len, cap) = match class {
            DialClass::Local => (self.local_q.len(), self.cfg.local_cap),
            DialClass::Transit => (self.transit_q.len(), self.cfg.transit_cap),
            DialClass::Warmup => (self.warmup_q.len(), self.cfg.warmup_cap),
        };
        if len < cap {
            return true;
        }
        // First prune expired warmups.
        self.prune_expired_warmups(now_ms);
        let len_after = match class {
            DialClass::Local => self.local_q.len(),
            DialClass::Transit => self.transit_q.len(),
            DialClass::Warmup => self.warmup_q.len(),
        };
        len_after < cap
    }

    fn push_to_queue(&mut self, class: DialClass, peer: [u8; 32]) {
        match class {
            DialClass::Local => self.local_q.push_back(peer),
            DialClass::Transit => self.transit_q.push_back(peer),
            DialClass::Warmup => self.warmup_q.push_back(peer),
        }
    }

    fn remove_from_queue(&mut self, class: DialClass, peer: &[u8; 32]) {
        let q = match class {
            DialClass::Local => &mut self.local_q,
            DialClass::Transit => &mut self.transit_q,
            DialClass::Warmup => &mut self.warmup_q,
        };
        if let Some(pos) = q.iter().position(|p| p == peer) {
            q.remove(pos);
        }
    }

    /// Removes expired `Warmup` entries and drops entries whose buffer deadlines have all expired.
    pub fn prune_expired<F>(&mut self, now_ms: u64, mut lookup_deadline: F) -> u64
    where
        F: FnMut(&[u8; 32], DialClass) -> Option<PendingDeadlineBounds>,
    {
        self.account_interval(now_ms);
        let mut dropped = self.prune_expired_warmups(now_ms);

        // Prune Local and Transit entries that no longer have any live buffered messages.
        for class in [DialClass::Local, DialClass::Transit] {
            let mut survivors = VecDeque::new();
            let q = match class {
                DialClass::Local => std::mem::take(&mut self.local_q),
                DialClass::Transit => std::mem::take(&mut self.transit_q),
                DialClass::Warmup => unreachable!(),
            };
            let mut demotions: Vec<([u8; 32], DialClass)> = Vec::new();
            for peer in q {
                if lookup_deadline(&peer, class).is_some() {
                    survivors.push_back(peer);
                } else {
                    dropped += 1;
                    if let Some(interest) = self.interests.get_mut(&peer) {
                        interest.clear_class(class);
                        if let Some(next_c) = interest.highest_class() {
                            demotions.push((peer, next_c));
                        } else {
                            self.interests.remove(&peer);
                        }
                    }
                }
            }
            match class {
                DialClass::Local => self.local_q = survivors,
                DialClass::Transit => self.transit_q = survivors,
                DialClass::Warmup => unreachable!(),
            }
            for (peer, next_c) in demotions {
                self.push_to_queue(next_c, peer);
            }
        }
        dropped
    }

    fn prune_expired_warmups(&mut self, now_ms: u64) -> u64 {
        let mut dropped = 0u64;
        let mut survivors = VecDeque::with_capacity(self.warmup_q.len());
        while let Some(peer) = self.warmup_q.pop_front() {
            let alive = self
                .interests
                .get(&peer)
                .and_then(|i| i.warmup_deadline_ms)
                .is_some_and(|dl| dl > now_ms);
            if alive {
                survivors.push_back(peer);
            } else {
                dropped += 1;
                if let Some(interest) = self.interests.get_mut(&peer) {
                    interest.clear_class(DialClass::Warmup);
                    if interest.highest_class().is_none() {
                        self.interests.remove(&peer);
                    }
                }
            }
        }
        self.warmup_q = survivors;
        dropped
    }

    /// Returns the age in ms of the oldest entry in `transit_q`, if any.
    fn oldest_transit_wait_ms(&self, now_ms: u64) -> u64 {
        self.transit_q
            .front()
            .and_then(|p| self.interests.get(p))
            .and_then(|i| i.transit_since_ms)
            .map(|since| now_ms.saturating_sub(since))
            .unwrap_or(0)
    }

    fn oldest_urgent_wait_ms(&self, now_ms: u64) -> u64 {
        let local_w = self
            .local_q
            .front()
            .and_then(|p| self.interests.get(p))
            .and_then(|i| i.local_since_ms)
            .map(|since| now_ms.saturating_sub(since))
            .unwrap_or(0);
        local_w.max(self.oldest_transit_wait_ms(now_ms))
    }

    /// Evaluates FIFO/LIFO mode transition for Transit with hysteresis.
    fn update_transit_mode(&mut self, now_ms: u64) -> bool {
        if !self.cfg.adaptive_lifo {
            self.transit_mode = TransitQueueMode::Fifo;
            return false;
        }
        let head_wait = self.oldest_transit_wait_ms(now_ms);
        let depth = self.transit_q.len();
        match self.transit_mode {
            TransitQueueMode::Fifo => {
                if head_wait >= self.cfg.lifo_enter_wait_ms || depth > self.target_concurrency {
                    self.transit_mode = TransitQueueMode::Lifo;
                    self.lifo_streak = 0;
                    return true;
                }
            }
            TransitQueueMode::Lifo => {
                if head_wait <= self.cfg.lifo_exit_wait_ms && depth <= self.target_concurrency / 2 {
                    self.transit_mode = TransitQueueMode::Fifo;
                    self.lifo_streak = 0;
                }
            }
        }
        false
    }

    /// Returns the lowest valid EWMA across active transport buckets (used for slack & candidate cap).
    fn best_success_ewma_ms(&self) -> Option<f64> {
        self.rtt_buckets
            .iter()
            .filter(|b| b.total_samples > 0)
            .map(|b| b.ewma_ms)
            .reduce(f64::min)
    }

    /// Picks the next eligible dial to launch, skipping expired / already-in-flight items.
    ///
    /// Returns `(Option<SelectedDial>, PopDiagnostics, ControllerTickEvents)`.
    pub fn pop_next<F>(
        &mut self,
        now_ms: u64,
        mut lookup_deadline: F,
    ) -> (Option<SelectedDial>, PopDiagnostics, ControllerTickEvents)
    where
        F: FnMut(&[u8; 32], DialClass) -> Option<PendingDeadlineBounds>,
    {
        let mut events = self.advance_time(now_ms);
        let mut diag = PopDiagnostics::default();

        if self.active_dials >= self.target_concurrency {
            if self.has_urgent_pending() {
                diag.deferred_no_slot = true;
                self.window_deferred_no_slot = self.window_deferred_no_slot.saturating_add(1);
            }
            return (None, diag, events);
        }

        if self.update_transit_mode(now_ms) {
            events.mode_switched_to_lifo = true;
        }

        // Loop until we either pick a runnable peer or exhaust eligible entries.
        let mut deferred_in_flight: Vec<([u8; 32], DialClass)> = Vec::new();

        let selected = loop {
            // Choose next candidate class respecting WRR Local burst cap (8).
            let chosen_class = if !self.local_q.is_empty()
                && (self.local_burst < self.cfg.local_burst_cap || self.transit_q.is_empty())
            {
                Some(DialClass::Local)
            } else if !self.transit_q.is_empty() {
                Some(DialClass::Transit)
            } else if !self.local_q.is_empty() {
                // Transit turned out empty; serve Local.
                Some(DialClass::Local)
            } else if !self.warmup_q.is_empty()
                && self.active_dials + self.cfg.urgent_reserve < self.target_concurrency
            {
                Some(DialClass::Warmup)
            } else {
                None
            };

            let Some(class) = chosen_class else {
                break None;
            };

            let peer = match class {
                DialClass::Local => self.local_q.pop_front(),
                DialClass::Transit => match self.transit_mode {
                    TransitQueueMode::Fifo => self.transit_q.pop_front(),
                    TransitQueueMode::Lifo => {
                        // Every 4th Transit pop takes the oldest entry to prevent starvation.
                        if self.lifo_streak >= 3 {
                            self.lifo_streak = 0;
                            self.transit_q.pop_front()
                        } else {
                            self.lifo_streak += 1;
                            self.transit_q.pop_back()
                        }
                    }
                },
                DialClass::Warmup => self.warmup_q.pop_front(),
            };

            let Some(peer) = peer else {
                continue;
            };

            // If this peer already has a dial in flight, keep its interest queued for re-evaluation
            // after the active dial finishes (never lose a newly promoted Local request!).
            if self.in_flight.contains_key(&peer) {
                if class == DialClass::Local {
                    diag.local_waited_in_flight += 1;
                }
                deferred_in_flight.push((peer, class));
                continue;
            }

            let Some(interest_copy) = self.interests.get(&peer).copied() else {
                continue;
            };

            let (bounds, wait_ms) = match class {
                DialClass::Local | DialClass::Transit => {
                    let Some(b) = lookup_deadline(&peer, class) else {
                        diag.dropped_expired += 1;
                        self.demote_or_remove_peer(peer, class);
                        continue;
                    };
                    let since = interest_copy.since_ms(class).unwrap_or(now_ms);
                    (b, now_ms.saturating_sub(since))
                }
                DialClass::Warmup => {
                    let Some(dl) = interest_copy.warmup_deadline_ms else {
                        diag.dropped_expired += 1;
                        self.demote_or_remove_peer(peer, DialClass::Warmup);
                        continue;
                    };
                    if dl <= now_ms {
                        diag.dropped_expired += 1;
                        self.demote_or_remove_peer(peer, DialClass::Warmup);
                        continue;
                    }
                    let rem = dl - now_ms;
                    let since = interest_copy.warmup_since_ms.unwrap_or(now_ms);
                    (
                        PendingDeadlineBounds {
                            min_remaining_ms: rem,
                            max_remaining_ms: rem,
                        },
                        now_ms.saturating_sub(since),
                    )
                }
            };

            // Low-slack check for Transit under saturation with alternative live work available.
            if class == DialClass::Transit
                && self.active_dials >= self.target_concurrency.saturating_sub(2)
                && !self.transit_q.is_empty()
            {
                if let Some(ewma) = self.best_success_ewma_ms() {
                    let threshold = (0.8 * ewma) as u64;
                    if bounds.max_remaining_ms < threshold {
                        diag.dropped_low_slack += 1;
                        if self.cfg.enable_low_slack_drop {
                            // Do not delete message or touch profile; clear only the Transit demand
                            // entry (a new message or slot release can re-trigger if still live).
                            self.demote_or_remove_peer(peer, DialClass::Transit);
                            continue;
                        }
                    }
                }
            }

            // Compute budget and launch!
            let (budget, used_ssu2_quota) = self.compute_budget(class, bounds);
            let generation = interest_copy.generation;

            // Remove the served class (leaving any lower-priority interest intact only if needed;
            // on success both buffers flush, on failure lower untouched classes can still be re-evaluated).
            self.demote_or_remove_peer(peer, class);

            self.active_dials += 1;
            self.peak_active = self.peak_active.max(self.active_dials);
            if used_ssu2_quota {
                self.active_ssu2_dials += 1;
            }
            self.in_flight.insert(peer, generation);

            match class {
                DialClass::Local => self.local_burst = self.local_burst.saturating_add(1),
                DialClass::Transit => self.local_burst = 0,
                DialClass::Warmup => {}
            }

            break Some(SelectedDial {
                peer,
                class,
                generation,
                wait_ms,
                budget,
                used_ssu2_quota,
            });
        };

        // Restore any in-flight deferred peers back to the front of their queues.
        for (peer, class) in deferred_in_flight.into_iter().rev() {
            match class {
                DialClass::Local => self.local_q.push_front(peer),
                DialClass::Transit => self.transit_q.push_front(peer),
                DialClass::Warmup => self.warmup_q.push_front(peer),
            }
        }

        // Re-check mode after queue mutations.
        if self.update_transit_mode(now_ms) {
            events.mode_switched_to_lifo = true;
        }

        (selected, diag, events)
    }

    fn demote_or_remove_peer(&mut self, peer: [u8; 32], cleared: DialClass) {
        let mut next_queue = None;
        if let Some(interest) = self.interests.get_mut(&peer) {
            interest.clear_class(cleared);
            next_queue = interest.highest_class();
            if next_queue.is_none() {
                self.interests.remove(&peer);
            }
        }
        if let Some(next_c) = next_queue {
            self.push_to_queue(next_c, peer);
        }
    }

    /// Cancels a launch that was aborted before spawning (e.g., `has_session` or `is_unreachable`
    /// detected between `pop_next` and `spawn_dial`).
    pub fn abort_selected(&mut self, selected: &SelectedDial, now_ms: u64) {
        self.account_interval(now_ms);
        self.active_dials = self.active_dials.saturating_sub(1);
        if selected.used_ssu2_quota {
            self.active_ssu2_dials = self.active_ssu2_dials.saturating_sub(1);
        }
        if self.in_flight.get(&selected.peer) == Some(&selected.generation) {
            self.in_flight.remove(&selected.peer);
        }
    }

    /// Records the completion of a dial task and updates RTT / IPv6 / window metrics.
    pub fn on_dial_finished(&mut self, report: &DialTaskReport, now_ms: u64) -> ControllerTickEvents {
        self.account_interval(now_ms);
        self.active_dials = self.active_dials.saturating_sub(1);
        if report.used_ssu2_quota {
            self.active_ssu2_dials = self.active_ssu2_dials.saturating_sub(1);
        }
        // Only remove `in_flight` if generation matches (stale report cannot clear a newer dial).
        if self.in_flight.get(&report.peer) == Some(&report.generation) {
            self.in_flight.remove(&report.peer);
        }

        if report.half_open_hit || matches!(report.outcome, DialEnd::HalfOpenLimited) {
            self.window_half_open_hits += 1;
        }

        for _ in 0..report.v6_ssu2_ok {
            self.v6_ssu2.record(true);
        }
        for _ in 0..report.v6_ssu2_fail {
            self.v6_ssu2.record(false);
        }
        for _ in 0..report.v6_ntcp2_ok {
            self.v6_ntcp2.record(true);
        }
        for _ in 0..report.v6_ntcp2_fail {
            self.v6_ntcp2.record(false);
        }

        match report.outcome {
            DialEnd::Succeeded {
                rtt_ms,
                transport,
                is_v6,
                ..
            } => {
                let idx = Self::bucket_idx(transport, is_v6);
                self.rtt_buckets[idx].record(rtt_ms);
                // On success, both buffers are flushed by `register_session`; clear any stale
                // demand whose generation is <= this dial's generation.
                if let Some(interest) = self.interests.get(&report.peer) {
                    if interest.generation <= report.generation {
                        if let Some(c) = interest.highest_class() {
                            self.remove_from_queue(c, &report.peer);
                        }
                        self.interests.remove(&report.peer);
                    }
                }
            }
            DialEnd::TimedOut => {
                self.window_true_timeouts += 1;
            }
            DialEnd::AlreadyConnected
            | DialEnd::Skipped
            | DialEnd::Failed
            | DialEnd::BudgetCancelled
            | DialEnd::HalfOpenLimited => {}
        }

        self.advance_time(now_ms)
    }

    fn compute_budget(
        &mut self,
        class: DialClass,
        bounds: PendingDeadlineBounds,
    ) -> (DialBudget, bool) {
        let allow_ssu2 =
            self.cfg.ssu2_enabled && self.active_ssu2_dials < self.ssu2_quota_current;
        let used_ssu2_quota = allow_ssu2;

        if !self.cfg.adaptive_budget {
            let total_ms = match class {
                DialClass::Local => 60_000,
                DialClass::Transit => 60_000,
                DialClass::Warmup => self.cfg.warmup_ttl_ms,
            };
            return (
                DialBudget {
                    total_timeout: Duration::from_millis(total_ms),
                    candidate_timeout: Duration::from_secs(15),
                    max_candidates: usize::MAX,
                    allow_ssu2,
                    second_transport_reserve_ms: 0,
                    ipv6_ssu2_cap_ms: None,
                    ipv6_ntcp2_cap_ms: None,
                },
                used_ssu2_quota,
            );
        }

        let u = (self.active_dials as f64) / (self.target_concurrency.max(1) as f64);

        let low_cand_ms: f64 = 10_000.0;
        let high_cand_ms: f64 = match self.best_success_ewma_ms() {
            Some(ewma) => (2.5 * ewma).clamp(3_000.0, 7_000.0),
            None => 7_000.0,
        };
        let cand_ms = if u < 0.5 {
            low_cand_ms
        } else if u >= 0.7 {
            high_cand_ms
        } else {
            let t = (u - 0.5) / 0.2;
            low_cand_ms + t * (high_cand_ms - low_cand_ms)
        };

        let total_ms = match class {
            DialClass::Local => bounds.max_remaining_ms.clamp(1, 30_000),
            DialClass::Transit => bounds.max_remaining_ms.max(1),
            DialClass::Warmup => bounds.max_remaining_ms.clamp(1, self.cfg.warmup_ttl_ms),
        };

        let max_candidates = if class == DialClass::Transit && u >= 0.7 {
            2
        } else {
            usize::MAX
        };

        // When total budget <= 6 s (covering both 2 s FORWARD_HOLD_MAX_MS and
        // 6 s TRANSIT_PENDING_TTL_MS dials), reserve 40% for the secondary
        // transport so a silent primary transport cannot burn the entire budget.
        let second_transport_reserve_ms = if (1_100..=6_000).contains(&total_ms) {
            (total_ms * 40 / 100).clamp(400, 2_400)
        } else {
            0
        };

        // Apply IPv6 degradation cap across all utilization levels once the sliding
        // window proves IPv6 is broken (<10% over >=20 attempts), while preserving
        // 1-in-10 recovery probes and never capping IPv6-only peers (enforced in dial_peer_with_budget).
        let (ipv6_ssu2_cap_ms, ipv6_ntcp2_cap_ms) = if self.cfg.enable_ipv6_cap {
            (
                self.v6_ssu2.cap_for_attempt(self.cfg.ipv6_cap_ms),
                self.v6_ntcp2.cap_for_attempt(self.cfg.ipv6_cap_ms),
            )
        } else {
            (None, None)
        };

        (
            DialBudget {
                total_timeout: Duration::from_millis(total_ms),
                candidate_timeout: Duration::from_millis((cand_ms as u64).min(total_ms).max(1)),
                max_candidates,
                allow_ssu2,
                second_transport_reserve_ms,
                ipv6_ssu2_cap_ms,
                ipv6_ntcp2_cap_ms,
            },
            used_ssu2_quota,
        )
    }

    fn account_interval(&mut self, now_ms: u64) {
        if now_ms <= self.last_eval_ms {
            return;
        }
        let elapsed = now_ms - self.last_eval_ms;
        if self.active_dials >= self.target_concurrency && self.has_urgent_pending() {
            self.saturated_ms = self.saturated_ms.saturating_add(elapsed);
        }
        if self.active_dials >= self.target_concurrency {
            let head_w = self.oldest_urgent_wait_ms(now_ms);
            self.max_head_wait_ms = self.max_head_wait_ms.max(head_w);
        }
        self.peak_active = self.peak_active.max(self.active_dials);
        self.last_eval_ms = now_ms;
    }

    /// Advances time, splitting intervals cleanly across 4-second window boundaries and running
    /// the AIMD/Vegas concurrency decision at most once per window.
    pub fn advance_time(&mut self, now_ms: u64) -> ControllerTickEvents {
        let mut events = ControllerTickEvents::default();
        if now_ms <= self.last_eval_ms {
            return events;
        }
        let window_ms = self.cfg.window_ms.max(100);
        while now_ms.saturating_sub(self.window_start_ms) >= window_ms {
            let boundary = self.window_start_ms.saturating_add(window_ms);
            self.account_interval(boundary);
            let step = self.evaluate_window();
            events.concurrency_increased |= step.concurrency_increased;
            events.concurrency_decreased |= step.concurrency_decreased;
            self.window_start_ms = boundary;
        }
        self.account_interval(now_ms);
        if self.update_transit_mode(now_ms) {
            events.mode_switched_to_lifo = true;
        }
        events
    }

    fn evaluate_window(&mut self) -> ControllerTickEvents {
        let mut events = ControllerTickEvents::default();
        let half_open_hit = self.window_half_open_hits > 0;
        let rtt_congested = self.rtt_buckets.iter().any(RttBucket::is_congested);
        let timeout_stress = self.window_true_timeouts >= 2;

        // Always apply SSU2 quota backoff/recovery independently of general `C`.
        let ssu2_cap_now = Self::compute_ssu2_cap(
            self.target_concurrency,
            self.cfg.ssu2_enabled,
            self.cfg.ssu2_half_open_limit,
        );
        if half_open_hit {
            if self.cfg.ssu2_enabled {
                self.ssu2_quota_current = ((self.ssu2_quota_current * 3) / 4).max(1).min(ssu2_cap_now);
            }
        } else if self.cfg.ssu2_enabled && self.ssu2_quota_current < ssu2_cap_now {
            self.ssu2_quota_current = (self.ssu2_quota_current + 1).min(ssu2_cap_now);
        }

        if self.cfg.adaptive_concurrency {
            let old_c = self.target_concurrency;
            let c_min = self.cfg.min_concurrency.max(1);
            let c_max = self.cfg.max_concurrency.max(c_min);
            let sat_threshold = (self.cfg.window_ms * 40) / 100;

            if timeout_stress || rtt_congested {
                self.target_concurrency = ((old_c * 3) / 4).max(c_min);
                self.idle_windows = 0;
            } else if half_open_hit {
                // Local UDP half-open limit: stop general growth this window, do not shrink NTCP2 slots.
                self.idle_windows = 0;
            } else if self.saturated_ms >= sat_threshold
                || self.max_head_wait_ms >= 400
                || self.window_deferred_no_slot > 0
            {
                self.target_concurrency = (old_c + 3).min(c_max);
                self.idle_windows = 0;
            } else if self.peak_active < old_c / 2 && !self.has_urgent_pending() {
                self.idle_windows = self.idle_windows.saturating_add(1);
                if self.idle_windows >= 2 {
                    self.target_concurrency = old_c.saturating_sub(1).max(c_min);
                    self.idle_windows = 0;
                }
            } else {
                self.idle_windows = 0;
            }

            if self.target_concurrency > old_c {
                events.concurrency_increased = true;
                // Allow SSU2 quota to grow alongside C when not under half-open pressure.
                let new_cap = Self::compute_ssu2_cap(
                    self.target_concurrency,
                    self.cfg.ssu2_enabled,
                    self.cfg.ssu2_half_open_limit,
                );
                if !half_open_hit {
                    self.ssu2_quota_current = self.ssu2_quota_current.max(new_cap).min(new_cap);
                }
            } else if self.target_concurrency < old_c {
                events.concurrency_decreased = true;
                let new_cap = Self::compute_ssu2_cap(
                    self.target_concurrency,
                    self.cfg.ssu2_enabled,
                    self.cfg.ssu2_half_open_limit,
                );
                self.ssu2_quota_current = self.ssu2_quota_current.min(new_cap);
            }
        }

        // Advance RTT bucket windows and reset per-window accumulators.
        for b in &mut self.rtt_buckets {
            b.finish_window();
        }
        self.saturated_ms = 0;
        self.peak_active = self.active_dials;
        self.max_head_wait_ms = 0;
        self.window_true_timeouts = 0;
        self.window_half_open_hits = 0;
        self.window_deferred_no_slot = 0;

        events
    }
}

/// Bounded coalescing hand-off between callers (`request_connect_class`) and the
/// `spawn_session_establisher` task, replacing the old unbounded `mpsc` channel.
pub struct DialDemandHub {
    epoch: Instant,
    controller: StdMutex<AdaptiveDialController>,
    notify: Notify,
    closed: AtomicBool,
    // Lock-mirrored Category 2/3 gauges (zero map walks on `/api/status` or SSE).
    demand_depth: AtomicUsize,
    local_depth: AtomicUsize,
    transit_depth: AtomicUsize,
    warmup_depth: AtomicUsize,
    target_concurrency: AtomicUsize,
    ssu2_quota_limit: AtomicUsize,
    active_ssu2_dials: AtomicUsize,
    transit_mode: std::sync::atomic::AtomicU8,
}

impl DialDemandHub {
    pub fn new(cfg: DialPolicyConfig) -> Arc<Self> {
        let initial_c = cfg.min_concurrency.max(1);
        let initial_ssu2 =
            AdaptiveDialController::compute_ssu2_cap(initial_c, cfg.ssu2_enabled, cfg.ssu2_half_open_limit);
        Arc::new(Self {
            epoch: Instant::now(),
            controller: StdMutex::new(AdaptiveDialController::new(cfg, 0)),
            notify: Notify::new(),
            closed: AtomicBool::new(false),
            demand_depth: AtomicUsize::new(0),
            local_depth: AtomicUsize::new(0),
            transit_depth: AtomicUsize::new(0),
            warmup_depth: AtomicUsize::new(0),
            target_concurrency: AtomicUsize::new(initial_c),
            ssu2_quota_limit: AtomicUsize::new(initial_ssu2),
            active_ssu2_dials: AtomicUsize::new(0),
            transit_mode: std::sync::atomic::AtomicU8::new(TransitQueueMode::Fifo.as_u8()),
        })
    }

    #[inline]
    pub fn now_ms(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    fn mirror_gauges(&self, ctrl: &AdaptiveDialController) {
        let snap = ctrl.state_snapshot();
        self.demand_depth.store(snap.pending_unique_peers, Ordering::Relaxed);
        self.local_depth.store(snap.pending_local, Ordering::Relaxed);
        self.transit_depth.store(snap.pending_transit, Ordering::Relaxed);
        self.warmup_depth.store(snap.pending_warmup, Ordering::Relaxed);
        self.target_concurrency.store(snap.target_concurrency, Ordering::Relaxed);
        self.ssu2_quota_limit.store(snap.ssu2_quota_limit, Ordering::Relaxed);
        self.active_ssu2_dials.store(snap.active_ssu2_dials, Ordering::Relaxed);
        self.transit_mode.store(snap.transit_mode, Ordering::Relaxed);
    }

    /// Submits a dial request into the bounded coalescing table and notifies the dispatcher.
    pub fn submit(&self, peer: [u8; 32], class: DialClass) -> SubmitOutcome {
        if self.closed.load(Ordering::Acquire) {
            return SubmitOutcome::Closed;
        }
        let now = self.now_ms();
        let outcome = {
            let mut ctrl = self.controller.lock().unwrap_or_else(|e| e.into_inner());
            let out = ctrl.submit(peer, class, now);
            self.mirror_gauges(&ctrl);
            out
        };
        if matches!(outcome, SubmitOutcome::Enqueued | SubmitOutcome::DedupedOrPromoted) {
            self.notify.notify_one();
        }
        outcome
    }

    /// Runs a closure with exclusive access to the underlying [`AdaptiveDialController`] and
    /// immediately mirrors updated Category 2/3 gauges before releasing the lock.
    pub fn with_controller<R>(&self, f: impl FnOnce(&mut AdaptiveDialController, u64) -> R) -> R {
        let now = self.now_ms();
        let mut ctrl = self.controller.lock().unwrap_or_else(|e| e.into_inner());
        let res = f(&mut ctrl, now);
        self.mirror_gauges(&ctrl);
        res
    }

    /// Marks the dispatcher as closed so future `submit` calls return [`SubmitOutcome::Closed`].
    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub fn notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.notify.notified()
    }

    pub fn demand_depth(&self) -> usize {
        self.demand_depth.load(Ordering::Relaxed)
    }

    pub fn state_snapshot(&self, active_dials: usize) -> DialControllerStateSnapshot {
        DialControllerStateSnapshot {
            target_concurrency: self.target_concurrency.load(Ordering::Relaxed),
            active_dials,
            active_ssu2_dials: self.active_ssu2_dials.load(Ordering::Relaxed),
            ssu2_quota_limit: self.ssu2_quota_limit.load(Ordering::Relaxed),
            transit_mode: self.transit_mode.load(Ordering::Relaxed),
            pending_local: self.local_depth.load(Ordering::Relaxed),
            pending_transit: self.transit_depth.load(Ordering::Relaxed),
            pending_warmup: self.warmup_depth.load(Ordering::Relaxed),
            pending_unique_peers: self.demand_depth.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod tests;
