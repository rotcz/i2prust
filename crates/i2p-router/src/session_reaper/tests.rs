use super::*;

fn peer(id: u16) -> [u8; 32] {
    let mut p = [0u8; 32];
    p[..2].copy_from_slice(&id.to_be_bytes());
    p
}

fn mk_session(
    id: u16,
    transport: SessionTransport,
    idle_secs: u64,
    msg_count: u64,
    bytes_total: u64,
    now: u64,
) -> SessionCandidate {
    SessionCandidate {
        peer: peer(id),
        transport,
        outbound: false,
        created_secs: now.saturating_sub(idle_secs + 30),
        last_active_secs: now.saturating_sub(idle_secs),
        msg_count,
        bytes_total,
        is_backlogged: false,
        is_undialable: false,
        is_pinned: false,
        transit_tunnels: 0,
    }
}

#[test]
fn probation_ntcp2_and_ssu2_are_evicted_before_protected_flow_sessions() {
    let now = 10_000u64;
    let mut sessions = Vec::new();
    // 50 one-shot NTCP2 probation sessions (idle 50 s, 1 msg)
    for i in 1..=50 {
        sessions.push(mk_session(i, SessionTransport::Ntcp2, 50, 1, 512, now));
    }
    // 50 one-shot SSU2 probation sessions (idle 50 s, 1 msg)
    for i in 51..=100 {
        sessions.push(mk_session(i, SessionTransport::Ssu2, 50, 1, 512, now));
    }
    // 100 active protected flow sessions (50 SSU2 + 50 NTCP2, 50 msgs, 64 KiB)
    for i in 101..=150 {
        sessions.push(mk_session(i, SessionTransport::Ssu2, 20, 50, 65_536, now));
    }
    for i in 151..=200 {
        sessions.push(mk_session(i, SessionTransport::Ntcp2, 20, 50, 65_536, now));
    }

    // session_max = 100, total = 200 -> over = 100.
    // All 100 probation sessions (50 NTCP2 + 50 SSU2) must be evicted, and ZERO protected sessions touched!
    let plan = plan_evictions(&sessions, 100, ResourcePressure::default(), now, 42);
    assert_eq!(plan.evictions.len(), 100);
    assert!(plan.evictions.iter().all(|e| e.from_probation));
    let ntcp2_evicted = plan
        .evictions
        .iter()
        .filter(|e| e.transport == SessionTransport::Ntcp2)
        .count();
    let ssu2_evicted = plan
        .evictions
        .iter()
        .filter(|e| e.transport == SessionTransport::Ssu2)
        .count();
    assert_eq!(ntcp2_evicted, 50);
    assert_eq!(ssu2_evicted, 50);
}

#[test]
fn utility_cost_is_transport_neutral_without_resource_pressure_and_keeps_high_throughput() {
    let now = 10_000u64;
    let fast_ntcp2 = mk_session(1, SessionTransport::Ntcp2, 20, 200, 500_000, now);
    let slow_ssu2 = mk_session(2, SessionTransport::Ssu2, 20, 10, 8_192, now);
    let fast_ssu2 = mk_session(3, SessionTransport::Ssu2, 20, 200, 500_000, now);
    let slow_ntcp2 = mk_session(4, SessionTransport::Ntcp2, 20, 10, 8_192, now);

    let no_pressure = ResourcePressure {
        fd_ratio: 0.1,
        mem_pressure: 0.0,
    };
    let s_fast_n = session_utility_score(&fast_ntcp2, now, &no_pressure);
    let s_fast_s = session_utility_score(&fast_ssu2, now, &no_pressure);
    let s_slow_n = session_utility_score(&slow_ntcp2, now, &no_pressure);
    let s_slow_s = session_utility_score(&slow_ssu2, now, &no_pressure);

    assert!(
        (s_fast_n - s_fast_s).abs() < 1e-9,
        "equal flows must score identically across transports"
    );
    assert!(
        s_fast_n > s_slow_s * 10.0,
        "high-throughput NTCP2 must beat low-throughput SSU2"
    );
    assert!(
        s_fast_s > s_slow_n * 10.0,
        "high-throughput SSU2 must beat low-throughput NTCP2"
    );

    // Evicting 2 of 4 protected sessions removes the two slow ones regardless of transport.
    let plan = plan_evictions(
        &[fast_ntcp2, slow_ssu2, fast_ssu2, slow_ntcp2],
        2,
        no_pressure,
        now,
        7,
    );
    assert_eq!(plan.evictions.len(), 2);
    let evicted: Vec<[u8; 32]> = plan.evictions.iter().map(|e| e.peer).collect();
    assert!(evicted.contains(&peer(2)));
    assert!(evicted.contains(&peer(4)));
}

#[test]
fn fd_and_memory_shadow_prices_break_ties_against_heavier_sessions_without_killing_fast_ntcp2() {
    let now = 10_000u64;
    let equal_ntcp2 = mk_session(1, SessionTransport::Ntcp2, 30, 10, 16_384, now);
    let equal_ssu2 = mk_session(2, SessionTransport::Ssu2, 30, 10, 16_384, now);
    let heavy_fast_ntcp2 = mk_session(3, SessionTransport::Ntcp2, 20, 500, 2_000_000, now);

    let tight = ResourcePressure {
        fd_ratio: 0.85,
        mem_pressure: 0.8,
    };
    let s_eq_n = session_utility_score(&equal_ntcp2, now, &tight);
    let s_eq_s = session_utility_score(&equal_ssu2, now, &tight);
    let s_fast_n = session_utility_score(&heavy_fast_ntcp2, now, &tight);

    assert!(
        s_eq_n < s_eq_s,
        "under FD/RAM pressure, equal-utility NTCP2 costs more than SSU2"
    );
    assert!(
        s_fast_n > s_eq_s * 5.0,
        "fast NTCP2 still outranks slow SSU2 even under pressure"
    );
}

#[test]
fn pinned_and_prop168_or_transit_sessions_are_protected_and_drive_congestion_feedback() {
    let now = 10_000u64;
    let mut sessions = Vec::new();
    // 90 pinned sessions (e.g., local first hops / Prop168 reservations)
    for i in 1..=90 {
        let mut s = mk_session(i, SessionTransport::Ntcp2, 100, 1, 100, now);
        s.is_pinned = true;
        sessions.push(s);
    }
    // 10 active protected sessions (idle 10 s < 45 s) -> working set = 100 / 100 = 100%
    for i in 91..=100 {
        let mut s = mk_session(i, SessionTransport::Ssu2, 10, 20, 20_000, now);
        s.transit_tunnels = 2;
        sessions.push(s);
    }
    // 10 idle non-pinned protected sessions (idle 60 s)
    for i in 101..=110 {
        sessions.push(mk_session(i, SessionTransport::Ssu2, 60, 10, 10_000, now));
    }

    let plan = plan_evictions(&sessions, 100, ResourcePressure::default(), now, 1);
    assert_eq!(plan.pinned_count, 90);
    assert!(
        plan.session_pool_congestion_pct >= 90,
        "100% active working-set saturation must raise congestion feedback, got {}",
        plan.session_pool_congestion_pct
    );
    // Only the 10 idle non-pinned sessions may be evicted; never any pinned session.
    assert_eq!(plan.evictions.len(), 10);
    assert!(plan.evictions.iter().all(|e| {
        let id = u16::from_be_bytes([e.peer[0], e.peer[1]]);
        id >= 101
    }));
}

#[test]
fn unlimited_session_max_zero_only_trims_old_ssu2_probation_unless_resource_pressure_fires() {
    let now = 10_000u64;
    let old_ssu2_prob = mk_session(1, SessionTransport::Ssu2, 150, 1, 200, now);
    let fresh_ssu2_prob = mk_session(2, SessionTransport::Ssu2, 60, 1, 200, now);
    let old_ntcp2_prob = mk_session(3, SessionTransport::Ntcp2, 110, 1, 200, now);
    let old_ssu2_prot = mk_session(4, SessionTransport::Ssu2, 150, 20, 32_768, now);

    // Healthy host + session_max = 0: only old SSU2 probation (>=120..140 s) is trimmed;
    // NTCP2 is untouched and Protected SSU2 is untouched.
    let plan = plan_evictions(
        &[old_ssu2_prob, fresh_ssu2_prob, old_ntcp2_prob, old_ssu2_prot],
        0,
        ResourcePressure::default(),
        now,
        9,
    );
    assert_eq!(plan.evictions.len(), 1);
    assert_eq!(plan.evictions[0].peer, peer(1));
    assert_eq!(plan.session_pool_congestion_pct, 0);

    // Under severe memory/FD pressure even with session_max = 0: resource guard activates!
    let mut big = Vec::new();
    for i in 1..=300 {
        big.push(mk_session(i, SessionTransport::Ntcp2, 40, 1, 200, now));
    }
    let pressure = ResourcePressure {
        fd_ratio: 0.85,
        mem_pressure: 0.80,
    };
    let plan_p = plan_evictions(&big, 0, pressure, now, 9);
    assert!(
        !plan_p.evictions.is_empty(),
        "resource-pressure guard must trim sessions even when session_max == 0"
    );
    assert!(plan_p.session_pool_congestion_pct >= 80);
}

#[test]
fn non_tunnel_protected_sessions_are_evicted_before_any_tunnel_bearing_session() {
    let now = 10_000u64;
    // Heavy non-tunnel NetDB/floodfill session (high recent traffic, 0 transit tunnels).
    let mut heavy_non_tunnel = mk_session(1, SessionTransport::Ssu2, 20, 200, 500_000, now);
    heavy_non_tunnel.is_undialable = true;
    // Quiet 1-tunnel transit session (idle 90 s, 1 transit tunnel).
    let mut quiet_transit = mk_session(2, SessionTransport::Ntcp2, 90, 10, 8_192, now);
    quiet_transit.transit_tunnels = 1;
    // Active 2-tunnel transit session.
    let mut busy_transit = mk_session(3, SessionTransport::Ssu2, 20, 80, 100_000, now);
    busy_transit.transit_tunnels = 2;

    // Need to evict 1 of 3 (`session_max = 2`): must evict `heavy_non_tunnel` first,
    // NEVER `quiet_transit` while a non-tunnel session is available.
    let plan1 = plan_evictions(
        &[heavy_non_tunnel, quiet_transit, busy_transit],
        2,
        ResourcePressure::default(),
        now,
        3,
    );
    assert_eq!(plan1.evictions.len(), 1);
    assert_eq!(plan1.evictions[0].peer, peer(1));
    // Tunnel working set is 2 / 2 = 100% -> congestion feedback engages.
    assert!(plan1.session_pool_congestion_pct >= 90);

    // Need to evict 2 of 3 (`session_max = 1`): first `heavy_non_tunnel`, then `quiet_transit`.
    let plan2 = plan_evictions(
        &[heavy_non_tunnel, quiet_transit, busy_transit],
        1,
        ResourcePressure::default(),
        now,
        3,
    );
    assert_eq!(plan2.evictions.len(), 2);
    assert_eq!(plan2.evictions[0].peer, peer(1));
    assert_eq!(plan2.evictions[1].peer, peer(2));

    // Non-tunnel Protected sessions alone must NOT inflate `session_pool_congestion_pct`.
    let mut only_non_tunnel = Vec::new();
    for i in 1..=100 {
        only_non_tunnel.push(mk_session(i, SessionTransport::Ssu2, 5, 50, 50_000, now));
    }
    let plan_nt = plan_evictions(&only_non_tunnel, 100, ResourcePressure::default(), now, 3);
    assert_eq!(plan_nt.session_pool_congestion_pct, 0);
}

#[test]
fn compute_mem_pressure_tolerates_hv_balloon_headroom_and_catches_real_exhaustion() {
    // OpenSUSE hv_balloon host: 1118 MiB total, 113 MiB available (10.1%), 6% swap used, 1.6 MiB VmSwap.
    let balloon = compute_mem_pressure(1_144_688, Some(116_004), 2_098_152, 1_970_312, 1_648);
    assert_eq!(
        balloon, 0.0,
        "113 MiB available with negligible swap must not trip mem_pressure"
    );

    // Large 16 GiB host with 1 GiB available (6.25%) still has plenty of RAM.
    let large = compute_mem_pressure(16 * 1024 * 1024, Some(1024 * 1024), 0, 0, 0);
    assert_eq!(large, 0.0);

    // Genuine memory crunch on 1 GiB host (48 MiB available -> 75% pressure).
    let crunch = compute_mem_pressure(1_048_576, Some(48 * 1024), 0, 0, 0);
    assert!(crunch >= 0.70, "expected >= 0.70 pressure at 48 MiB avail, got {crunch}");

    // Process swapped heavily (>128 MiB VmSwap) triggers pressure even if MemAvailable flickered up.
    let swapped = compute_mem_pressure(1_048_576, Some(200 * 1024), 2_097_152, 1_900_000, 128 * 1024);
    assert!(swapped >= 0.70, "expected >= 0.70 pressure at 128 MiB VmSwap, got {swapped}");

    // Tiny 512 MiB VPS with 40 MiB available starts ramping before OOM.
    let tiny = compute_mem_pressure(512 * 1024, Some(40 * 1024), 0, 0, 0);
    assert!(tiny > 0.45 && tiny < 0.70, "unexpected tiny-VPS pressure: {tiny}");
}

#[test]
fn next_reap_interval_speeds_up_on_overshoot_or_pressure() {
    let calm = ResourcePressure::default();
    assert_eq!(next_reap_interval_secs(400, 500, &calm), REAP_INTERVAL_NORMAL_SECS);
    assert_eq!(next_reap_interval_secs(500, 500, &calm), REAP_INTERVAL_NORMAL_SECS);
    assert_eq!(next_reap_interval_secs(501, 500, &calm), REAP_INTERVAL_ACTIVE_SECS);
    assert_eq!(next_reap_interval_secs(2000, 0, &calm), REAP_INTERVAL_NORMAL_SECS);

    let tight = ResourcePressure {
        fd_ratio: 0.80,
        mem_pressure: 0.0,
    };
    assert_eq!(next_reap_interval_secs(200, 0, &tight), REAP_INTERVAL_ACTIVE_SECS);
}

#[test]
fn detect_clock_jump_catches_suspend_and_backward_step_without_false_positives() {
    // Normal reaper tick with minor NTP slew.
    assert_eq!(detect_clock_jump_secs(15.0, 15.2), None);
    assert_eq!(detect_clock_jump_secs(15.0, 14.5), None);
    // Just below threshold.
    assert_eq!(detect_clock_jump_secs(15.0, 59.0), None);
    // Host suspend / VM pause where monotonic froze while wall clock advanced by 120 s.
    let fwd = detect_clock_jump_secs(15.0, 135.0).expect("must detect forward jump");
    assert!((fwd - 120.0).abs() < 1e-6);
    // Backward clock jump / VM snapshot restore.
    let bwd = detect_clock_jump_secs(15.0, -60.0).expect("must detect backward jump");
    assert!((bwd - (-75.0)).abs() < 1e-6);
}
