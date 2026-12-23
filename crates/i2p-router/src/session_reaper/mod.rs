//! Transport-neutral throughput-optimal session pool management (`2Q + Utility/Cost`).
//!
//! Treats SSU2 and NTCP2 as one unified session pool whose objective is maximizing
//! useful goodput under host resource constraints (session target, file descriptors,
//! and RAM) without hardcoded preference for either transport:
//!
//! 1. **Pinned (Critical Set):** local tunnel first hops, active SSU2 introducers,
//!    and transit tunnel peers carrying Proposal 168 reserved bandwidth (`m > 0`).
//!    Never evicted.
//! 2. **Probation (One-Shot Buffer):** ephemeral peers with `< 4` messages, `< 4 KiB`
//!    total traffic, and `0` live transit tunnels. Reaped first on idle (with jitter)
//!    across both transports, eliminating the 70–85% one-shot floodfill churn before
//!    any flow session is touched. When `session_max == 0` and the host has ample
//!    headroom, NTCP2 keeps its reference 120 s self-timeout while Probation SSU2
//!    matches that natural ~120 s idle lifetime so SSU2 cannot leak indefinitely.
//! 3. **Protected (Working Set):** flow-bearing sessions ranked uniformly across
//!    SSU2 and NTCP2 by `Utility / Cost`, where `Cost` uses dynamic Lagrange shadow
//!    prices (`w_fd`, `w_mem`) that remain `0` while resources are plentiful.
//! 4. **Congestion Feedback:** when `Pinned + active Protected` saturates `>= 85%`
//!    of `session_max` (or host resources are under pressure), publishes a smooth
//!    `session_pool_congestion_pct` signal to throttle *new* transit tunnel builds
//!    instead of killing live tunnels.

use crate::context::SessionTransport;

/// Minimum idle duration before a `Protected` flow session may be evicted.
pub const PROTECTED_IDLE_GUARD_SECS: u64 = 15;
/// Messages threshold below which a non-pinned, zero-transit session stays in `Probation`.
pub const PROBATION_MAX_MSGS: u64 = 4;
/// Byte threshold below which a non-pinned, zero-transit session stays in `Probation`.
pub const PROBATION_MAX_BYTES: u64 = 4_096;
/// Maximum `Probation` sessions evicted in one pass.
pub const PROBATION_MAX_EVICT_PER_TICK: usize = 512;
/// Maximum `Protected` sessions evicted in one pass.
pub const PROTECTED_MAX_EVICT_PER_TICK: usize = 256;
/// Natural idle lifetime for `Probation` SSU2 when `session_max == 0` (matches NTCP2 120 s).
pub const UNLIMITED_SSU2_PROBATION_IDLE_SECS: u64 = 120;
/// Normal reaper cadence when the pool is within budget and healthy.
pub const REAP_INTERVAL_NORMAL_SECS: u64 = 15;
/// Faster reaper cadence when the pool exceeds `session_max` or host resources
/// are under pressure, shrinking overshoot sawtooth on busy floodfills by ~3x.
pub const REAP_INTERVAL_ACTIVE_SECS: u64 = 5;

/// Snapshot of one live session evaluated by [`plan_evictions`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionCandidate {
    pub peer: [u8; 32],
    pub transport: SessionTransport,
    pub outbound: bool,
    pub created_secs: u64,
    pub last_active_secs: u64,
    pub msg_count: u64,
    pub bytes_total: u64,
    pub is_backlogged: bool,
    pub is_undialable: bool,
    pub is_pinned: bool,
    pub transit_tunnels: u32,
}

impl SessionCandidate {
    #[inline]
    pub fn idle_secs(&self, now_secs: u64) -> u64 {
        let last = if self.last_active_secs > 0 {
            self.last_active_secs
        } else {
            self.created_secs
        };
        if last == 0 {
            u64::MAX / 2
        } else {
            now_secs.saturating_sub(last)
        }
    }

    #[inline]
    pub fn is_probation(&self) -> bool {
        !self.is_pinned
            && self.transit_tunnels == 0
            && self.msg_count < PROBATION_MAX_MSGS
            && self.bytes_total < PROBATION_MAX_BYTES
    }
}

/// Host resource pressure readings used to compute Lagrange shadow prices and
/// the automatic resource-pressure guard when `session_max == 0`.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct ResourcePressure {
    /// `open_fds / soft_nofile` (0.0..=1.0+).
    pub fd_ratio: f64,
    /// Normalized memory pressure in `[0.0, 1.0]` (`0.0` when >= 20% RAM available and low swap).
    pub mem_pressure: f64,
}

impl ResourcePressure {
    /// True when the host is approaching FD exhaustion or memory/swap thrashing.
    #[inline]
    pub fn under_pressure(&self) -> bool {
        self.fd_ratio >= 0.75 || self.mem_pressure >= 0.60
    }

    /// Dynamic Lagrange shadow price on file descriptors (0 while `fd_ratio <= 0.50`).
    #[inline]
    pub fn fd_shadow_price(&self) -> f64 {
        if self.fd_ratio <= 0.50 {
            0.0
        } else {
            let x = ((self.fd_ratio - 0.50) / 0.40).min(1.5);
            x * x * 4.0
        }
    }

    /// Dynamic Lagrange shadow price on per-session memory overhead.
    #[inline]
    pub fn mem_shadow_price(&self) -> f64 {
        self.mem_pressure.clamp(0.0, 1.0) * 2.0
    }
}

/// One session chosen for eviction together with its transport and tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvictionTarget {
    pub peer: [u8; 32],
    pub transport: SessionTransport,
    pub from_probation: bool,
}

/// Output of one deterministic [`plan_evictions`] pass.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReapPlan {
    pub evictions: Vec<EvictionTarget>,
    /// Congestion level (`0..=95`) to feed back into transit build admission when
    /// the protected working set approaches `session_max` or host resources tighten.
    pub session_pool_congestion_pct: u8,
    pub pinned_count: usize,
    pub probation_count: usize,
    pub protected_count: usize,
}

/// Deterministic per-peer jitter in `0..=max_jitter` derived from the peer hash
/// and tick seed, avoiding fixed deterministic idle cutoffs on the wire.
#[inline]
fn peer_jitter(peer: &[u8; 32], seed: u64, max_jitter: u64) -> u64 {
    if max_jitter == 0 {
        return 0;
    }
    let head = u64::from_le_bytes([
        peer[0], peer[1], peer[2], peer[3], peer[4], peer[5], peer[6], peer[7],
    ]);
    let mixed = head.wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(seed);
    mixed % (max_jitter + 1)
}

/// Computes `Utility(i) / Cost(i)` for a `Protected` flow session.
pub fn session_utility_score(
    s: &SessionCandidate,
    now_secs: u64,
    pressure: &ResourcePressure,
) -> f64 {
    let idle = s.idle_secs(now_secs) as f64;
    let age = now_secs.saturating_sub(s.created_secs).clamp(1, 120) as f64;
    let rate_kbps = (s.bytes_total as f64 / 1024.0) / age;
    let transit_bonus = 8.0 * (s.transit_tunnels as f64);
    let undialable_bonus = if s.is_undialable { 4.0 } else { 0.0 };
    let decay = (-idle / 60.0).exp();
    let utility = (rate_kbps + transit_bonus + undialable_bonus + 0.05) * decay;

    let is_ntcp2 = s.transport == SessionTransport::Ntcp2;
    let w_fd = pressure.fd_shadow_price();
    let w_mem = pressure.mem_shadow_price();
    let mem_rel = if is_ntcp2 { 1.0 } else { 0.4 };
    let backlog_penalty = if s.is_backlogged { 0.5 } else { 0.0 };
    let cost = 1.0
        + if is_ntcp2 { w_fd } else { 0.0 }
        + w_mem * mem_rel
        + backlog_penalty;

    utility / cost.max(0.1)
}

/// Computes the next reaper sleep interval (`5 s` while above `session_max` or
/// under host resource pressure; `15 s` in steady state).
#[inline]
pub fn next_reap_interval_secs(
    total_sessions: usize,
    session_max: usize,
    pressure: &ResourcePressure,
) -> u64 {
    if pressure.under_pressure() || (session_max > 0 && total_sessions > session_max) {
        REAP_INTERVAL_ACTIVE_SECS
    } else {
        REAP_INTERVAL_NORMAL_SECS
    }
}

/// Pure, deterministic 4-tier (`Pinned` / `Tunnel Protected` / `Non-tunnel Protected` /
/// `Probation`) `Utility / Cost` eviction planner shared by production and unit tests.
///
/// Eviction strictly prefers non-tunnel sessions before touching any session carrying
/// live transit tunnels:
/// 1. Phase A: idle `Probation` sessions (`transit_tunnels == 0`, `< 4` msgs, `< 4 KiB`),
///    both NTCP2 and SSU2.
/// 2. Phase B1: `Protected` sessions with **zero** transit tunnels (`transit_tunnels == 0`),
///    ordered by ascending `Utility / Cost`.
/// 3. Phase B2: `Protected` sessions carrying transit tunnels (`transit_tunnels > 0`),
///    touched only if the pool is still over budget after exhausting all non-tunnel tiers.
/// 4. `Pinned` sessions (local first/last hops, SSU2 introducers, Proposal 168 reserved
///    bandwidth peers) are never evicted.
pub fn plan_evictions(
    sessions: &[SessionCandidate],
    session_max: usize,
    pressure: ResourcePressure,
    now_secs: u64,
    jitter_seed: u64,
) -> ReapPlan {
    let total = sessions.len();
    let mut pinned_count = 0usize;
    let mut probation_count = 0usize;
    let mut protected_count = 0usize;
    // Count only the genuine tunnel backbone (`Pinned` + sessions carrying live
    // transit tunnels) for `session_pool_congestion_pct`, so one-shot or non-tunnel
    // floodfill chatter never triggers false transit-build rejection.
    let mut tunnel_working_set = 0usize;

    for s in sessions {
        if s.is_pinned {
            pinned_count += 1;
            tunnel_working_set += 1;
        } else if s.is_probation() {
            probation_count += 1;
        } else {
            protected_count += 1;
            if s.transit_tunnels > 0 {
                tunnel_working_set += 1;
            }
        }
    }

    // Layer 4: smooth congestion feedback when the tunnel working set approaches
    // `session_max` (harmonizing `max_transit_tunnels` with `session_max` at runtime)
    // or when physical host resources (FD/RAM) genuinely tighten.
    let mut congestion_pct: u8 = 0;
    if let Some(fill_pct) = tunnel_working_set.saturating_mul(100).checked_div(session_max) {
        if fill_pct >= 80 {
            // Maps 80%..=100% tunnel working-set saturation smoothly to 65..=95 congestion.
            let extra = (fill_pct - 80).min(20) * 30 / 20;
            congestion_pct = congestion_pct.max((65 + extra).min(95) as u8);
        }
    }
    let p_fd = ((pressure.fd_ratio - 0.70) / 0.25).clamp(0.0, 1.0);
    let p_mem = ((pressure.mem_pressure - 0.50) / 0.45).clamp(0.0, 1.0);
    let p_res = p_fd.max(p_mem);
    if p_res > 0.0 {
        let p_level = (55.0 + p_res * 40.0).round().clamp(55.0, 95.0) as u8;
        congestion_pct = congestion_pct.max(p_level);
    }

    let mut evictions = Vec::new();

    // Case A: `session_max == 0` (unlimited) and host resources are healthy.
    // Never touch NTCP2 (keeps reference 120 s self-timeout) and never touch
    // Protected/Pinned sessions; only trim idle one-shot SSU2 Probation sessions
    // at ~120 s so SSU2 matches NTCP2's natural lifetime instead of leaking.
    if session_max == 0 && !pressure.under_pressure() {
        let mut ssu2_prob: Vec<(&SessionCandidate, u64)> = sessions
            .iter()
            .filter(|s| s.transport == SessionTransport::Ssu2 && s.is_probation())
            .filter_map(|s| {
                let idle = s.idle_secs(now_secs);
                let threshold = UNLIMITED_SSU2_PROBATION_IDLE_SECS
                    + peer_jitter(&s.peer, jitter_seed, 20);
                (idle >= threshold).then_some((s, idle))
            })
            .collect();
        ssu2_prob.sort_by_key(|a| std::cmp::Reverse(a.1));
        for (s, _) in ssu2_prob.into_iter().take(PROBATION_MAX_EVICT_PER_TICK) {
            evictions.push(EvictionTarget {
                peer: s.peer,
                transport: s.transport,
                from_probation: true,
            });
        }
        return ReapPlan {
            evictions,
            session_pool_congestion_pct: congestion_pct,
            pinned_count,
            probation_count,
            protected_count,
        };
    }

    // Determine effective pool target: user `session_max` when configured, or
    // 85% of current count (floored above pinned set) under emergency resource pressure.
    let pressure_target = (total.saturating_mul(85) / 100).max(pinned_count + 128);
    let effective_target = if session_max == 0 {
        pressure_target
    } else if pressure.under_pressure() {
        session_max.min(pressure_target)
    } else {
        session_max
    };

    if total <= effective_target {
        return ReapPlan {
            evictions,
            session_pool_congestion_pct: congestion_pct,
            pinned_count,
            probation_count,
            protected_count,
        };
    }

    let over = total - effective_target;
    let high_overshoot = over > effective_target / 2 || pressure.under_pressure();
    let (prob_base_idle, prob_jitter_max) = if high_overshoot {
        (15u64, 10u64)
    } else {
        (30u64, 15u64)
    };

    // Phase A: sweep idle `Probation` sessions across BOTH transports first.
    let mut prob_cands: Vec<(&SessionCandidate, u64)> = sessions
        .iter()
        .filter(|s| s.is_probation())
        .filter_map(|s| {
            let idle = s.idle_secs(now_secs);
            let threshold = prob_base_idle + peer_jitter(&s.peer, jitter_seed, prob_jitter_max);
            (idle >= threshold).then_some((s, idle))
        })
        .collect();
    prob_cands.sort_by_key(|a| std::cmp::Reverse(a.1));
    let prob_cap = over.min(PROBATION_MAX_EVICT_PER_TICK);
    for (s, _) in prob_cands.into_iter().take(prob_cap) {
        evictions.push(EvictionTarget {
            peer: s.peer,
            transport: s.transport,
            from_probation: true,
        });
    }

    // Phase B: if still above target, evict lowest `Utility / Cost` `Protected`
    // sessions across BOTH transports uniformly, strictly exhausting non-tunnel
    // sessions (`transit_tunnels == 0`) before touching any session carrying live
    // transit tunnels (`transit_tunnels > 0`).
    let mut remaining_over = over.saturating_sub(evictions.len());
    if remaining_over > 0 {
        let mut prot_cap = remaining_over.min(PROTECTED_MAX_EVICT_PER_TICK);
        let mut non_tunnel: Vec<(&SessionCandidate, f64, u64)> = Vec::new();
        let mut with_tunnel: Vec<(&SessionCandidate, f64, u64)> = Vec::new();
        for s in sessions {
            if s.is_pinned || s.is_probation() {
                continue;
            }
            let idle = s.idle_secs(now_secs);
            if idle < PROTECTED_IDLE_GUARD_SECS {
                continue;
            }
            let score = session_utility_score(s, now_secs, &pressure);
            if s.transit_tunnels == 0 {
                non_tunnel.push((s, score, idle));
            } else {
                with_tunnel.push((s, score, idle));
            }
        }
        // Phase B1: non-tunnel Protected sessions first.
        non_tunnel.sort_by(|a, b| a.1.total_cmp(&b.1).then_with(|| b.2.cmp(&a.2)));
        for (s, _, _) in non_tunnel.into_iter().take(prot_cap) {
            evictions.push(EvictionTarget {
                peer: s.peer,
                transport: s.transport,
                from_probation: false,
            });
            prot_cap = prot_cap.saturating_sub(1);
            remaining_over = remaining_over.saturating_sub(1);
        }
        // Phase B2: tunnel-bearing Protected sessions only if still over budget.
        if remaining_over > 0 && prot_cap > 0 {
            with_tunnel.sort_by(|a, b| a.1.total_cmp(&b.1).then_with(|| b.2.cmp(&a.2)));
            for (s, _, _) in with_tunnel.into_iter().take(prot_cap) {
                evictions.push(EvictionTarget {
                    peer: s.peer,
                    transport: s.transport,
                    from_probation: false,
                });
            }
        }
    }

    ReapPlan {
        evictions,
        session_pool_congestion_pct: congestion_pct,
        pinned_count,
        probation_count,
        protected_count,
    }
}

/// Discrepancy threshold between wall-clock delta (`SystemTime`) and monotonic
/// elapsed time (`Instant`) that signals host suspend/resume, VM pause/restore,
/// or a major clock step — safely below SSU2/NTCP2's 60 s clock-skew limit.
pub const CLOCK_JUMP_THRESHOLD_SECS: f64 = 45.0;

/// Returns `Some(drift_secs)` when wall-clock time diverged from monotonic time
/// by at least [`CLOCK_JUMP_THRESHOLD_SECS`] (either forward during VM/host
/// suspend or backward on snapshot restore / NTP step).
pub fn detect_clock_jump_secs(mono_elapsed_secs: f64, wall_delta_secs: f64) -> Option<f64> {
    if !mono_elapsed_secs.is_finite() || !wall_delta_secs.is_finite() {
        return None;
    }
    let drift = wall_delta_secs - mono_elapsed_secs;
    if drift.abs() >= CLOCK_JUMP_THRESHOLD_SECS {
        Some(drift)
    } else {
        None
    }
}

/// Samples current host FD and memory pressure cheaply (called once per 15 s
/// reaper tick, never on any packet hot path).
pub fn sample_resource_pressure(ntcp2_count: usize, soft_nofile: u64) -> ResourcePressure {
    #[cfg(target_os = "linux")]
    {
        let open_fds = std::fs::read_dir("/proc/self/fd")
            .map(|rd| rd.count())
            .unwrap_or(ntcp2_count);
        let fd_ratio = if soft_nofile > 0 {
            (open_fds as f64) / (soft_nofile as f64)
        } else {
            0.0
        };
        let mem_pressure = read_linux_mem_pressure();
        ResourcePressure {
            fd_ratio,
            mem_pressure,
        }
    }
    #[cfg(target_os = "freebsd")]
    {
        let fd_ratio = if soft_nofile > 0 {
            (ntcp2_count as f64) / (soft_nofile as f64)
        } else {
            0.0
        };
        let mem_pressure = read_freebsd_mem_pressure();
        ResourcePressure {
            fd_ratio,
            mem_pressure,
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
    {
        let fd_ratio = if soft_nofile > 0 {
            (ntcp2_count as f64) / (soft_nofile as f64)
        } else {
            0.0
        };
        ResourcePressure {
            fd_ratio,
            mem_pressure: 0.0,
        }
    }
}

/// Computes normalized host memory pressure in `[0.0, 1.0]` from host meminfo
/// and process swap readings.
///
/// Uses both relative (`12%` / `4%`) and absolute (`96 MiB` / `32 MiB`)
/// `MemAvailable` thresholds so ballooned VMs (e.g. Hyper-V `hv_balloon`
/// holding `~10–12%` / `~115 MiB` free RAM with negligible swap) do not trigger
/// false congestion spikes, while genuine RAM exhaustion or swap thrashing
/// ramps smoothly to `1.0`.
#[cfg(any(target_os = "linux", target_os = "freebsd", test))]
pub fn compute_mem_pressure(
    mem_total_kb: u64,
    mem_avail_kb: Option<u64>,
    swap_total_kb: u64,
    swap_free_kb: u64,
    proc_vm_swap_kb: u64,
) -> f64 {
    let mut pressure: f64 = if let Some(avail_kb) = mem_avail_kb.filter(|_| mem_total_kb > 0) {
        let low_kb = (mem_total_kb.saturating_mul(12) / 100).clamp(16 * 1024, 96 * 1024);
        let crit_kb = (mem_total_kb.saturating_mul(4) / 100)
            .min(32 * 1024)
            .min(low_kb.saturating_sub(1));
        if avail_kb >= low_kb {
            0.0
        } else {
            let span = (low_kb - crit_kb).max(1) as f64;
            ((low_kb.saturating_sub(avail_kb)) as f64 / span).clamp(0.0, 1.0)
        }
    } else {
        0.0
    };

    if swap_total_kb > 0 && swap_free_kb <= swap_total_kb {
        let swap_used_ratio = (swap_total_kb - swap_free_kb) as f64 / (swap_total_kb as f64);
        if swap_used_ratio > 0.50 {
            let sys_swap_p = ((swap_used_ratio - 0.50) / 0.40).clamp(0.0, 1.0);
            pressure = pressure.max(sys_swap_p);
        }
    }

    // Active process swap (>32 MiB) is a direct signal of memory pressure even if
    // `MemAvailable` momentarily flickers upward.
    if proc_vm_swap_kb > 32 * 1024 {
        let proc_swap_p =
            ((proc_vm_swap_kb as f64 - 32.0 * 1024.0) / (128.0 * 1024.0)).clamp(0.3, 1.0);
        pressure = pressure.max(proc_swap_p);
    }

    pressure
}

#[cfg(target_os = "linux")]
fn read_linux_mem_pressure() -> f64 {
    let Ok(meminfo) = std::fs::read_to_string("/proc/meminfo") else {
        return 0.0;
    };
    let mut mem_total_kb: u64 = 0;
    let mut mem_avail_kb: Option<u64> = None;
    let mut swap_total_kb: u64 = 0;
    let mut swap_free_kb: u64 = 0;
    for line in meminfo.lines() {
        let parse_kb = |rest: &str| {
            rest.split_whitespace()
                .next()
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0)
        };
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            mem_total_kb = parse_kb(rest);
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            mem_avail_kb = Some(parse_kb(rest));
        } else if let Some(rest) = line.strip_prefix("SwapTotal:") {
            swap_total_kb = parse_kb(rest);
        } else if let Some(rest) = line.strip_prefix("SwapFree:") {
            swap_free_kb = parse_kb(rest);
        }
    }

    let mut proc_vm_swap_kb: u64 = 0;
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmSwap:") {
                proc_vm_swap_kb = rest
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
                break;
            }
        }
    }

    compute_mem_pressure(
        mem_total_kb,
        mem_avail_kb,
        swap_total_kb,
        swap_free_kb,
        proc_vm_swap_kb,
    )
}

#[cfg(target_os = "freebsd")]
fn read_freebsd_mem_pressure() -> f64 {
    fn sysctl_u64(name: &[u8]) -> Option<u64> {
        let mut buf = [0u8; 8];
        let mut len = buf.len();
        // SAFETY: `name` is a NUL-terminated C string literal and `buf`/`len`
        // are valid writable buffers for the duration of `sysctlbyname`.
        let rc = unsafe {
            libc::sysctlbyname(
                name.as_ptr().cast(),
                buf.as_mut_ptr().cast(),
                &mut len,
                std::ptr::null(),
                0,
            )
        };
        if rc != 0 {
            return None;
        }
        match len {
            4 => Some(u32::from_ne_bytes(buf[..4].try_into().ok()?) as u64),
            8 => Some(u64::from_ne_bytes(buf)),
            _ => None,
        }
    }

    let page_size = sysctl_u64(b"hw.pagesize\0").unwrap_or(4096);
    let total_pages = sysctl_u64(b"vm.stats.vm.v_page_count\0").unwrap_or(0);
    if total_pages == 0 || page_size == 0 {
        return 0.0;
    }
    let free_pages = sysctl_u64(b"vm.stats.vm.v_free_count\0").unwrap_or(0);
    let inactive_pages = sysctl_u64(b"vm.stats.vm.v_inactive_count\0").unwrap_or(0);
    let laundry_pages = sysctl_u64(b"vm.stats.vm.v_laundry_count\0").unwrap_or(0);
    let avail_pages = free_pages
        .saturating_add(inactive_pages)
        .saturating_add(laundry_pages)
        .min(total_pages);

    let total_kb = total_pages.saturating_mul(page_size) / 1024;
    let avail_kb = avail_pages.saturating_mul(page_size) / 1024;
    compute_mem_pressure(total_kb, Some(avail_kb), 0, 0, 0)
}

#[cfg(test)]
mod tests;
