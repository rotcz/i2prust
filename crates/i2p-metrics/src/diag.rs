//! Process-wide on-demand diagnostic switches, per-group monotonic TTLs,
//! measurement-window generations, and parallel-safe test guards.
//!
//! All hot-path probes read a single relaxed `AtomicU64` bitmask (`DIAG_FLAGS`),
//! paying zero clock reads, zero locks, and zero atomic writes while a group is
//! disabled. TTL expiration is driven by a background maintenance tick (and on
//! every `/api/diagnostics` read/write), never on the hot path, and uses a
//! process-local monotonic `Instant` epoch so NTP steps cannot prematurely
//! expire or extend a window across Windows, FreeBSD, and Linux.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex, OnceLock};
use std::time::Instant;

/// Default auto-disable TTL (1 hour) applied when a group is enabled via
/// `POST /api/diagnostics` without an explicit `ttl_secs`.
pub const DEFAULT_TTL_SECS: u64 = 3_600;

/// Maximum permitted `ttl_secs` value (24 hours); `0` means no auto-disable.
pub const MAX_TTL_SECS: u64 = 86_400;

/// Independent on-demand profiling groups (Category 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum DiagGroup {
    Transit = 0,
    DispatchLatency = 1,
    Bandwidth = 2,
    Builds = 3,
    Transport = 4,
    Streaming = 5,
    ClientProxy = 6,
    Netdb = 7,
    Crypto = 8,
}

impl DiagGroup {
    pub const COUNT: usize = 9;

    pub const ALL: [DiagGroup; Self::COUNT] = [
        DiagGroup::Transit,
        DiagGroup::DispatchLatency,
        DiagGroup::Bandwidth,
        DiagGroup::Builds,
        DiagGroup::Transport,
        DiagGroup::Streaming,
        DiagGroup::ClientProxy,
        DiagGroup::Netdb,
        DiagGroup::Crypto,
    ];

    pub const ALL_MASK: u64 = (1u64 << Self::COUNT) - 1;

    #[inline]
    pub const fn index(self) -> usize {
        self as usize
    }

    #[inline]
    pub const fn bit(self) -> u64 {
        1u64 << (self as u32)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            DiagGroup::Transit => "transit",
            DiagGroup::DispatchLatency => "dispatch_latency",
            DiagGroup::Bandwidth => "bandwidth",
            DiagGroup::Builds => "builds",
            DiagGroup::Transport => "transport",
            DiagGroup::Streaming => "streaming",
            DiagGroup::ClientProxy => "client_proxy",
            DiagGroup::Netdb => "netdb",
            DiagGroup::Crypto => "crypto",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "transit" => Some(DiagGroup::Transit),
            "dispatch_latency" => Some(DiagGroup::DispatchLatency),
            "bandwidth" => Some(DiagGroup::Bandwidth),
            "builds" => Some(DiagGroup::Builds),
            "transport" => Some(DiagGroup::Transport),
            "streaming" => Some(DiagGroup::Streaming),
            "client_proxy" => Some(DiagGroup::ClientProxy),
            "netdb" => Some(DiagGroup::Netdb),
            "crypto" => Some(DiagGroup::Crypto),
            _ => None,
        }
    }
}

/// Snapshot of a single group's toggle state, remaining TTL, and measurement window.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GroupStatus {
    pub enabled: bool,
    pub ttl_remaining_secs: u64,
    pub generation: u64,
    pub window_started_ms: u64,
}

/// Effective hot-path bitmask (`DIAG_ENABLED_FLAGS & !DIAG_PAUSED_FLAGS`).
/// Hot-path probes (`is_enabled`, `any_enabled`, `DiagWriteGuard::try_enter`)
/// read ONLY this single atomic word, paying zero extra loads while paused
/// resets still block new writes cleanly without touching logical enabled state
/// or TTL deadlines.
static DIAG_FLAGS: AtomicU64 = AtomicU64::new(0);
/// Logical enabled bitmask (mutated only under `CONTROL_LOCK`).
static DIAG_ENABLED_FLAGS: AtomicU64 = AtomicU64::new(0);
/// Temporary reset-pause bitmask (mutated only under `CONTROL_LOCK`).
static DIAG_PAUSED_FLAGS: AtomicU64 = AtomicU64::new(0);
static MONO_EPOCH: OnceLock<Instant> = OnceLock::new();
/// Serializes all control-plane mutations (enable, disable, pause, TTL
/// expiration, reset, status snapshot) so flag bits, TTL deadlines, epochs,
/// and window generations always transition coherently. Hot-path readers
/// (`is_enabled`, `any_enabled`, `flags`, `generation`, `active_epoch`) never
/// acquire this lock.
static CONTROL_LOCK: Mutex<()> = Mutex::new(());
/// Per-group monotonic expiration deadline in ms since `MONO_EPOCH`; `0` means no TTL.
static DIAG_EXPIRES_MONO_MS: [AtomicU64; DiagGroup::COUNT] =
    [const { AtomicU64::new(0) }; DiagGroup::COUNT];
/// Per-group measurement window generation (incremented on reset, initialized to 1 on first enable).
static DIAG_GENERATION: [AtomicU64; DiagGroup::COUNT] =
    [const { AtomicU64::new(0) }; DiagGroup::COUNT];
/// Per-group continuous active-interval epoch (incremented on every disable,
/// TTL expiry, and reset). Long-running operations compare this epoch at
/// completion so waits crossing either a `reset` or a `disable -> enable`
/// boundary are excluded cleanly without changing public `generation`.
static DIAG_ACTIVE_EPOCH: [AtomicU64; DiagGroup::COUNT] =
    [const { AtomicU64::new(0) }; DiagGroup::COUNT];
/// Per-group wall-clock start timestamp (ms since Unix epoch) of the current window.
static DIAG_WINDOW_STARTED_MS: [AtomicU64; DiagGroup::COUNT] =
    [const { AtomicU64::new(0) }; DiagGroup::COUNT];

#[inline]
fn recompute_effective_flags_locked() {
    let eff = DIAG_ENABLED_FLAGS.load(Ordering::Relaxed)
        & !DIAG_PAUSED_FLAGS.load(Ordering::Relaxed)
        & DiagGroup::ALL_MASK;
    DIAG_FLAGS.store(eff, Ordering::SeqCst);
}

#[repr(align(64))]
struct AlignedAtomicUsize(AtomicUsize);

/// Cache-line-isolated count of short synchronous metric writes currently in
/// progress per group. Touched only while a group is enabled; when disabled,
/// hot paths execute only `DIAG_FLAGS.load(Ordering::Relaxed)`.
static DIAG_ACTIVE_WRITERS: [AlignedAtomicUsize; DiagGroup::COUNT] =
    [const { AlignedAtomicUsize(AtomicUsize::new(0)) }; DiagGroup::COUNT];

/// Short synchronous RAII guard pairing hot-path metric writes with
/// [`disable_mask`] / [`pause_mask`] + [`drain_active_writers`] via Dekker
/// `SeqCst` ordering.
///
/// Never hold this guard across an `.await` or a blocking lock: it is meant
/// solely around a handful of atomic increments so closing or resetting a
/// window waits for any in-flight writer to finish its linked counters.
pub struct DiagWriteGuard {
    idx: usize,
}

impl DiagWriteGuard {
    #[inline]
    pub fn try_enter(group: DiagGroup) -> Option<Self> {
        if !is_enabled(group) {
            return None;
        }
        let idx = group.index();
        DIAG_ACTIVE_WRITERS[idx].0.fetch_add(1, Ordering::SeqCst);
        if (DIAG_FLAGS.load(Ordering::SeqCst) & group.bit()) == 0 {
            DIAG_ACTIVE_WRITERS[idx].0.fetch_sub(1, Ordering::Release);
            return None;
        }
        Some(Self { idx })
    }
}

impl Drop for DiagWriteGuard {
    #[inline]
    fn drop(&mut self) {
        DIAG_ACTIVE_WRITERS[self.idx]
            .0
            .fetch_sub(1, Ordering::Release);
    }
}

/// RAII guard that pauses hot-path writers for `mask` without altering logical
/// enabled state or TTL deadlines, and automatically resumes them on `Drop`
/// (including when an async reset future is cancelled mid-`.await`).
pub struct DiagPauseGuard {
    mask: u64,
}

impl Drop for DiagPauseGuard {
    fn drop(&mut self) {
        if self.mask == 0 {
            return;
        }
        let _ctl = CONTROL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        DIAG_PAUSED_FLAGS.fetch_and(!self.mask, Ordering::Relaxed);
        recompute_effective_flags_locked();
    }
}

/// Pauses hot-path writers for every group in `mask` while preserving logical
/// enabled flags and TTL deadlines, then drains all currently active writers.
/// Only the caller holding the web console's transition lock should call this
/// (pause bits are non-reentrant per group).
pub fn pause_mask(mask: u64) -> DiagPauseGuard {
    let mask = mask & DiagGroup::ALL_MASK;
    if mask == 0 {
        return DiagPauseGuard { mask: 0 };
    }
    let newly_paused = {
        let _ctl = CONTROL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let prev = DIAG_PAUSED_FLAGS.fetch_or(mask, Ordering::Relaxed);
        recompute_effective_flags_locked();
        mask & !prev
    };
    drain_active_writers(newly_paused);
    DiagPauseGuard { mask: newly_paused }
}

/// Waits for all in-flight [`DiagWriteGuard`] holders on groups in `mask` to
/// finish. Call immediately after [`disable_mask`] or [`pause_mask`] so no
/// writer that saw the group active can still mutate its counters afterwards.
pub fn drain_active_writers(mask: u64) {
    let mask = mask & DiagGroup::ALL_MASK;
    if mask == 0 {
        return;
    }
    std::sync::atomic::fence(Ordering::SeqCst);
    for g in DiagGroup::ALL {
        if (mask & g.bit()) == 0 {
            continue;
        }
        let counter = &DIAG_ACTIVE_WRITERS[g.index()].0;
        let mut spins = 0u32;
        while counter.load(Ordering::Acquire) != 0 {
            if spins < 64 {
                std::hint::spin_loop();
            } else {
                std::thread::yield_now();
            }
            spins = spins.saturating_add(1);
        }
    }
}

#[inline]
fn monotonic_ms() -> u64 {
    let elapsed = MONO_EPOCH.get_or_init(Instant::now).elapsed().as_millis() as u64;
    // Reserve 0 as the "no deadline" sentinel.
    elapsed.saturating_add(1)
}

/// Returns whether `group` is currently accepting hot-path writes. Single relaxed load.
#[inline]
pub fn is_enabled(group: DiagGroup) -> bool {
    (DIAG_FLAGS.load(Ordering::Relaxed) & group.bit()) != 0
}

/// Returns whether any bit in `mask` is currently accepting hot-path writes.
#[inline]
pub fn any_enabled(mask: u64) -> bool {
    (DIAG_FLAGS.load(Ordering::Relaxed) & mask) != 0
}

/// Returns the effective hot-path group bitmask (`enabled & !paused`).
#[inline]
pub fn flags() -> u64 {
    DIAG_FLAGS.load(Ordering::Relaxed)
}

/// Returns the logical enabled group bitmask (unaffected by temporary reset pauses).
#[inline]
pub fn enabled_flags() -> u64 {
    DIAG_ENABLED_FLAGS.load(Ordering::Relaxed)
}

/// Returns the current measurement-window generation of `group` (lock-free).
#[inline]
pub fn generation(group: DiagGroup) -> u64 {
    DIAG_GENERATION[group.index()].load(Ordering::Relaxed)
}

/// Returns the current continuous active-interval epoch of `group` (lock-free).
/// Unlike [`generation`], this advances on every `disable` and TTL expiry as
/// well as on `reset`, so long-running operations that started before a close
/// are rejected even after an enable without reset.
#[inline]
pub fn active_epoch(group: DiagGroup) -> u64 {
    DIAG_ACTIVE_EPOCH[group.index()].load(Ordering::Relaxed)
}

/// Internal helper: expires overdue groups while `CONTROL_LOCK` is already held.
fn expire_due_locked(now_mono: u64) -> u64 {
    let active = DIAG_ENABLED_FLAGS.load(Ordering::Relaxed);
    if active == 0 {
        return 0;
    }
    let mut expired_mask = 0u64;
    for g in DiagGroup::ALL {
        if (active & g.bit()) == 0 {
            continue;
        }
        let deadline = DIAG_EXPIRES_MONO_MS[g.index()].load(Ordering::Relaxed);
        if deadline != 0 && now_mono >= deadline {
            expired_mask |= g.bit();
        }
    }
    if expired_mask != 0 {
        DIAG_ENABLED_FLAGS.fetch_and(!expired_mask, Ordering::Relaxed);
        recompute_effective_flags_locked();
        for g in DiagGroup::ALL {
            if (expired_mask & g.bit()) != 0 {
                let idx = g.index();
                DIAG_EXPIRES_MONO_MS[idx].store(0, Ordering::Relaxed);
                DIAG_ACTIVE_EPOCH[idx].fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    expired_mask
}

/// Enables every group in `mask`, assigning each of them an independent monotonic
/// TTL of `ttl_secs` (`0` = no auto-disable). Existing TTLs of unrelated groups
/// are left untouched.
pub fn enable_mask(mask: u64, ttl_secs: u64) {
    let mask = mask & DiagGroup::ALL_MASK;
    if mask == 0 {
        return;
    }
    let _ctl = CONTROL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let now_mono = monotonic_ms();
    let deadline = if ttl_secs == 0 {
        0
    } else {
        now_mono
            .saturating_add(ttl_secs.saturating_mul(1_000))
            .max(1)
    };
    let wall_now = crate::now_ms();
    for g in DiagGroup::ALL {
        if (mask & g.bit()) == 0 {
            continue;
        }
        let idx = g.index();
        DIAG_EXPIRES_MONO_MS[idx].store(deadline, Ordering::Relaxed);
        if DIAG_WINDOW_STARTED_MS[idx].load(Ordering::Relaxed) == 0 {
            DIAG_WINDOW_STARTED_MS[idx].store(wall_now, Ordering::Relaxed);
        }
        if DIAG_GENERATION[idx].load(Ordering::Relaxed) == 0 {
            DIAG_GENERATION[idx].store(1, Ordering::Relaxed);
        }
    }
    DIAG_ENABLED_FLAGS.fetch_or(mask, Ordering::Relaxed);
    recompute_effective_flags_locked();
}

/// Disables every group in `mask`, clears their TTL deadlines, and advances
/// their active-interval epoch without erasing accumulated counters or
/// `generation`, so the final window remains readable.
pub fn disable_mask(mask: u64) {
    let mask = mask & DiagGroup::ALL_MASK;
    if mask == 0 {
        return;
    }
    let _ctl = CONTROL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let prev = DIAG_ENABLED_FLAGS.fetch_and(!mask, Ordering::Relaxed);
    recompute_effective_flags_locked();
    for g in DiagGroup::ALL {
        if (mask & g.bit()) != 0 {
            let idx = g.index();
            DIAG_EXPIRES_MONO_MS[idx].store(0, Ordering::Relaxed);
            if (prev & g.bit()) != 0 {
                DIAG_ACTIVE_EPOCH[idx].fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

/// Convenience helper for toggling a single group without an auto-disable TTL.
pub fn set_enabled(group: DiagGroup, enabled: bool) {
    if enabled {
        enable_mask(group.bit(), 0);
    } else {
        disable_mask(group.bit());
    }
}

/// Records a measurement-window reset for every group in `mask`, advancing its
/// `generation` and `active_epoch` and stamping `window_started_ms`.
pub fn note_reset_mask(mask: u64) {
    let mask = mask & DiagGroup::ALL_MASK;
    if mask == 0 {
        return;
    }
    let _ctl = CONTROL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let wall_now = crate::now_ms();
    for g in DiagGroup::ALL {
        if (mask & g.bit()) != 0 {
            let idx = g.index();
            DIAG_GENERATION[idx].fetch_add(1, Ordering::Relaxed);
            DIAG_ACTIVE_EPOCH[idx].fetch_add(1, Ordering::Relaxed);
            DIAG_WINDOW_STARTED_MS[idx].store(wall_now, Ordering::Relaxed);
        }
    }
}

/// Returns the bitmask of currently-enabled groups whose monotonic TTL has
/// elapsed, without mutating `DIAG_ENABLED_FLAGS` or `DIAG_FLAGS`. Callers that
/// need to freeze a window snapshot before disabling (such as `WebConsole`)
/// check this first and then disable under their transition lock.
pub fn due_groups_mask() -> u64 {
    if DIAG_ENABLED_FLAGS.load(Ordering::Relaxed) == 0 {
        return 0;
    }
    let _ctl = CONTROL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let active = DIAG_ENABLED_FLAGS.load(Ordering::Relaxed);
    if active == 0 {
        return 0;
    }
    let now_mono = monotonic_ms();
    let mut due = 0u64;
    for g in DiagGroup::ALL {
        if (active & g.bit()) == 0 {
            continue;
        }
        let deadline = DIAG_EXPIRES_MONO_MS[g.index()].load(Ordering::Relaxed);
        if deadline != 0 && now_mono >= deadline {
            due |= g.bit();
        }
    }
    due
}

/// Checks all active groups against the monotonic clock and disables any whose
/// TTL has elapsed, preserving their accumulated counters and window metadata.
/// Returns the bitmask of groups disabled by this call.
pub fn expire_due_groups() -> u64 {
    if DIAG_ENABLED_FLAGS.load(Ordering::Relaxed) == 0 {
        return 0;
    }
    let _ctl = CONTROL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    expire_due_locked(monotonic_ms())
}

/// Returns the current status of `group` after expiring any overdue TTLs.
pub fn group_status(group: DiagGroup) -> GroupStatus {
    let _ctl = CONTROL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let now_mono = monotonic_ms();
    expire_due_locked(now_mono);
    group_status_at(group, now_mono)
}

/// Returns status snapshots for all groups under one consistent control-plane
/// lock and a single monotonic clock read, expiring overdue TTLs first.
pub fn all_group_statuses() -> [(DiagGroup, GroupStatus); DiagGroup::COUNT] {
    let _ctl = CONTROL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let now_mono = monotonic_ms();
    expire_due_locked(now_mono);
    let mut out = [(DiagGroup::Transit, GroupStatus::default()); DiagGroup::COUNT];
    for (slot, g) in out.iter_mut().zip(DiagGroup::ALL) {
        *slot = (g, group_status_at(g, now_mono));
    }
    out
}

/// Pure read-only status snapshot for all groups under `CONTROL_LOCK`: never
/// expires or clears any bit in `DIAG_ENABLED_FLAGS`. Used by `WebConsole`
/// after its own freeze-and-disable pass so a TTL expiry can never bypass
/// window freezing.
pub fn all_group_statuses_no_expire() -> [(DiagGroup, GroupStatus); DiagGroup::COUNT] {
    let _ctl = CONTROL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let now_mono = monotonic_ms();
    let mut out = [(DiagGroup::Transit, GroupStatus::default()); DiagGroup::COUNT];
    for (slot, g) in out.iter_mut().zip(DiagGroup::ALL) {
        *slot = (g, group_status_at(g, now_mono));
    }
    out
}

fn group_status_at(group: DiagGroup, now_mono: u64) -> GroupStatus {
    let idx = group.index();
    let enabled = (DIAG_ENABLED_FLAGS.load(Ordering::Relaxed) & group.bit()) != 0;
    let ttl_remaining_secs = if !enabled {
        0
    } else {
        let deadline = DIAG_EXPIRES_MONO_MS[idx].load(Ordering::Relaxed);
        if deadline == 0 {
            0
        } else {
            // Round up so a group with 200 ms left does not read as 0 s while still enabled.
            deadline.saturating_sub(now_mono).saturating_add(999) / 1_000
        }
    };
    GroupStatus {
        enabled,
        ttl_remaining_secs,
        generation: DIAG_GENERATION[idx].load(Ordering::Relaxed),
        window_started_ms: DIAG_WINDOW_STARTED_MS[idx].load(Ordering::Relaxed),
    }
}

/// Test-only helper to force a group's monotonic deadline relative to now.
pub fn set_group_ttl_ms_for_test(group: DiagGroup, ttl_ms: u64) {
    let _ctl = CONTROL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let idx = group.index();
    let deadline = if ttl_ms == 0 {
        0
    } else {
        monotonic_ms().saturating_add(ttl_ms).max(1)
    };
    DIAG_EXPIRES_MONO_MS[idx].store(deadline, Ordering::Relaxed);
}

/// Parallel-safe RAII guards for tests across workspace crates.
///
/// Unlike a plain `std::sync::RwLockGuard`, these guards are `Send + Sync` (they
/// never hold a `MutexGuard` across `.await`), so they work safely in both
/// single-threaded and multi-threaded `#[tokio::test]` functions.
pub mod test_support {
    use super::*;

    struct TestRwState {
        readers: usize,
        writer: bool,
    }

    struct TestRwLock {
        state: Mutex<TestRwState>,
        cvar: Condvar,
    }

    static TEST_LOCK: OnceLock<TestRwLock> = OnceLock::new();

    fn lock() -> &'static TestRwLock {
        TEST_LOCK.get_or_init(|| TestRwLock {
            state: Mutex::new(TestRwState {
                readers: 0,
                writer: false,
            }),
            cvar: Condvar::new(),
        })
    }

    fn acquire_read() {
        let l = lock();
        let mut s = l.state.lock().unwrap_or_else(|e| e.into_inner());
        while s.writer {
            s = l.cvar.wait(s).unwrap_or_else(|e| e.into_inner());
        }
        s.readers += 1;
    }

    fn release_read() {
        let l = lock();
        let mut s = l.state.lock().unwrap_or_else(|e| e.into_inner());
        s.readers = s.readers.saturating_sub(1);
        if s.readers == 0 {
            l.cvar.notify_all();
        }
    }

    fn acquire_write() {
        let l = lock();
        let mut s = l.state.lock().unwrap_or_else(|e| e.into_inner());
        while s.writer || s.readers > 0 {
            s = l.cvar.wait(s).unwrap_or_else(|e| e.into_inner());
        }
        s.writer = true;
    }

    fn release_write() {
        let l = lock();
        let mut s = l.state.lock().unwrap_or_else(|e| e.into_inner());
        s.writer = false;
        l.cvar.notify_all();
    }

    /// Exclusive RAII guard that saves the full diagnostic flag, pause, TTL,
    /// generation, active-epoch, and window-start state, sets the requested mask
    /// cleanly, and restores the prior state on `Drop`.
    pub struct DiagScopeGuard {
        prev_enabled: u64,
        prev_paused: u64,
        prev_deadlines: [u64; DiagGroup::COUNT],
        prev_generations: [u64; DiagGroup::COUNT],
        prev_epochs: [u64; DiagGroup::COUNT],
        prev_window_started: [u64; DiagGroup::COUNT],
    }

    impl DiagScopeGuard {
        /// Exclusively enables `mask` (with all other groups off).
        pub fn enable(mask: u64) -> Self {
            Self::with_exact_mask(mask)
        }

        /// Exclusively enables one group (all other groups disabled).
        pub fn enable_group(group: DiagGroup) -> Self {
            Self::with_exact_mask(group.bit())
        }

        /// Exclusively sets `DIAG_ENABLED_FLAGS` / `DIAG_FLAGS` to `exact_mask`
        /// (clearing any pause bits and TTLs, and isolating per-group
        /// `generation`/`active_epoch`/`window_started_ms`), restoring the
        /// previous state when dropped.
        pub fn with_exact_mask(exact_mask: u64) -> Self {
            acquire_write();
            let _ctl = CONTROL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let exact_mask = exact_mask & DiagGroup::ALL_MASK;
            let wall_now = crate::now_ms();
            let prev_enabled = DIAG_ENABLED_FLAGS.swap(exact_mask, Ordering::Relaxed);
            let prev_paused = DIAG_PAUSED_FLAGS.swap(0, Ordering::Relaxed);
            let mut prev_deadlines = [0u64; DiagGroup::COUNT];
            let mut prev_generations = [0u64; DiagGroup::COUNT];
            let mut prev_epochs = [0u64; DiagGroup::COUNT];
            let mut prev_window_started = [0u64; DiagGroup::COUNT];
            for g in DiagGroup::ALL {
                let idx = g.index();
                let on = (exact_mask & g.bit()) != 0;
                prev_deadlines[idx] = DIAG_EXPIRES_MONO_MS[idx].swap(0, Ordering::Relaxed);
                prev_generations[idx] =
                    DIAG_GENERATION[idx].swap(u64::from(on), Ordering::Relaxed);
                prev_epochs[idx] =
                    DIAG_ACTIVE_EPOCH[idx].swap(u64::from(on), Ordering::Relaxed);
                prev_window_started[idx] = DIAG_WINDOW_STARTED_MS[idx]
                    .swap(if on { wall_now } else { 0 }, Ordering::Relaxed);
            }
            recompute_effective_flags_locked();
            Self {
                prev_enabled,
                prev_paused,
                prev_deadlines,
                prev_generations,
                prev_epochs,
                prev_window_started,
            }
        }
    }

    impl Drop for DiagScopeGuard {
        fn drop(&mut self) {
            {
                let _ctl = CONTROL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
                for idx in 0..DiagGroup::COUNT {
                    DIAG_EXPIRES_MONO_MS[idx].store(self.prev_deadlines[idx], Ordering::Relaxed);
                    DIAG_GENERATION[idx].store(self.prev_generations[idx], Ordering::Relaxed);
                    DIAG_ACTIVE_EPOCH[idx].store(self.prev_epochs[idx], Ordering::Relaxed);
                    DIAG_WINDOW_STARTED_MS[idx]
                        .store(self.prev_window_started[idx], Ordering::Relaxed);
                }
                DIAG_ENABLED_FLAGS.store(self.prev_enabled, Ordering::Relaxed);
                DIAG_PAUSED_FLAGS.store(self.prev_paused, Ordering::Relaxed);
                recompute_effective_flags_locked();
            }
            release_write();
        }
    }

    /// Shared reader guard for tests asserting default-disabled behavior:
    /// multiple disabled-mode tests run in parallel while never overlapping
    /// with any [`DiagScopeGuard`] writer.
    pub struct DiagDisabledGuard {
        _private: (),
    }

    impl DiagDisabledGuard {
        pub fn new() -> Self {
            acquire_read();
            Self { _private: () }
        }
    }

    impl Default for DiagDisabledGuard {
        fn default() -> Self {
            Self::new()
        }
    }

    impl Drop for DiagDisabledGuard {
        fn drop(&mut self) {
            release_read();
        }
    }
}
