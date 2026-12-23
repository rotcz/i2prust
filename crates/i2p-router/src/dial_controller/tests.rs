use super::*;

fn peer(id: u8) -> [u8; 32] {
    let mut p = [0u8; 32];
    p[0] = id;
    p
}

fn peer_u16(id: u16) -> [u8; 32] {
    let mut p = [0u8; 32];
    p[..2].copy_from_slice(&id.to_be_bytes());
    p
}

fn alive(rem_ms: u64) -> impl FnMut(&[u8; 32], DialClass) -> Option<PendingDeadlineBounds> {
    move |_, _| {
        Some(PendingDeadlineBounds {
            min_remaining_ms: rem_ms,
            max_remaining_ms: rem_ms,
        })
    }
}

#[test]
fn priority_local_over_transit_with_burst_cap_8_and_warmup_reserve() {
    let cfg = DialPolicyConfig {
        min_concurrency: 12,
        urgent_reserve: 6,
        local_burst_cap: 8,
        ..Default::default()
    };
    let mut ctrl = AdaptiveDialController::new(cfg, 0);

    for i in 1..=10 {
        assert_eq!(ctrl.submit(peer(i), DialClass::Local, 0), SubmitOutcome::Enqueued);
    }
    assert_eq!(ctrl.submit(peer(100), DialClass::Transit, 0), SubmitOutcome::Enqueued);
    assert_eq!(ctrl.submit(peer(200), DialClass::Warmup, 0), SubmitOutcome::Enqueued);

    // First 8 slots go to Local; 9th must go to Transit (WRR burst cap = 8).
    for i in 1..=8 {
        let (sel, _, _) = ctrl.pop_next(10, alive(2000));
        let s = sel.expect("local slot");
        assert_eq!(s.class, DialClass::Local);
        assert_eq!(s.peer, peer(i));
    }
    let (ninth, _, _) = ctrl.pop_next(10, alive(2000));
    let ninth = ninth.expect("9th slot must serve Transit");
    assert_eq!(ninth.class, DialClass::Transit);
    assert_eq!(ninth.peer, peer(100));

    // Next 2 slots finish Local; Warmup must NOT start because active >= C - 6 (11 >= 6).
    for _ in 0..2 {
        let (sel, _, _) = ctrl.pop_next(10, alive(2000));
        assert_eq!(sel.unwrap().class, DialClass::Local);
    }
    let (wu, _, _) = ctrl.pop_next(10, alive(2000));
    assert!(wu.is_none(), "warmup must respect urgent reserve");
}

#[test]
fn expired_local_entries_do_not_consume_burst_quota_and_demote_to_transit() {
    let mut ctrl = AdaptiveDialController::new(DialPolicyConfig::default(), 0);
    // Peer 1 has both Local and Transit interests.
    ctrl.submit(peer(1), DialClass::Transit, 0);
    ctrl.submit(peer(1), DialClass::Local, 0);

    // Local expired, Transit is still alive -> demotes cleanly to Transit and gets picked.
    let (sel, diag, _) = ctrl.pop_next(50, |_, class| match class {
        DialClass::Local => None,
        DialClass::Transit => Some(PendingDeadlineBounds {
            min_remaining_ms: 1500,
            max_remaining_ms: 1500,
        }),
        DialClass::Warmup => None,
    });
    assert_eq!(diag.dropped_expired, 1);
    let s = sel.expect("demoted transit must be served");
    assert_eq!(s.peer, peer(1));
    assert_eq!(s.class, DialClass::Transit);
}

#[test]
fn promotion_while_in_flight_is_preserved_after_stale_report() {
    let mut ctrl = AdaptiveDialController::new(DialPolicyConfig::default(), 0);
    ctrl.submit(peer(7), DialClass::Transit, 0);
    let (sel, _, _) = ctrl.pop_next(10, alive(1500));
    let s = sel.unwrap();
    assert_eq!(s.class, DialClass::Transit);

    // While Transit dial is in flight, a Local request arrives for the same peer.
    assert_eq!(ctrl.submit(peer(7), DialClass::Local, 20), SubmitOutcome::Enqueued);
    // Pop while in-flight must not start a duplicate dial, nor drop the Local demand,
    // and must count `local_waited_in_flight` for diagnostics.
    let (dup, pop_diag, _) = ctrl.pop_next(25, alive(5000));
    assert!(dup.is_none());
    assert_eq!(pop_diag.local_waited_in_flight, 1);
    assert_eq!(ctrl.state_snapshot().pending_local, 1);

    // Stale Transit attempt fails -> peer's new Local demand must now be runnable!
    ctrl.on_dial_finished(
        &DialTaskReport {
            peer: peer(7),
            generation: s.generation,
            class: DialClass::Transit,
            outcome: DialEnd::BudgetCancelled,
            total_ms: 100,
            used_ssu2_quota: s.used_ssu2_quota,
            half_open_hit: false,
            v6_ssu2_ok: 0,
            v6_ssu2_fail: 0,
            v6_ntcp2_ok: 0,
            v6_ntcp2_fail: 0,
        },
        120,
    );
    let (sel2, _, _) = ctrl.pop_next(125, alive(5000));
    let s2 = sel2.expect("promoted Local demand must run after Transit finishes");
    assert_eq!(s2.class, DialClass::Local);
    assert_eq!(s2.peer, peer(7));
}

#[test]
fn coalescing_repeated_submits_is_bounded_and_dedups() {
    let cfg = DialPolicyConfig {
        local_cap: 4,
        ..Default::default()
    };
    let mut ctrl = AdaptiveDialController::new(cfg, 0);
    for _ in 0..1000 {
        let out = ctrl.submit(peer(1), DialClass::Local, 10);
        assert!(matches!(
            out,
            SubmitOutcome::Enqueued | SubmitOutcome::DedupedOrPromoted
        ));
    }
    assert_eq!(ctrl.state_snapshot().pending_local, 1);
    for i in 2..=4 {
        assert_eq!(ctrl.submit(peer(i), DialClass::Local, 10), SubmitOutcome::Enqueued);
    }
    assert_eq!(ctrl.submit(peer(5), DialClass::Local, 10), SubmitOutcome::BacklogFull);
}

#[test]
fn aimd_growth_vegas_shrink_idle_decay_and_budget_cancelled_neutrality() {
    let cfg = DialPolicyConfig {
        min_concurrency: 12,
        max_concurrency: 48,
        window_ms: 4_000,
        ..Default::default()
    };
    let mut ctrl = AdaptiveDialController::new(cfg, 0);

    // Fill all 12 slots + 1 waiting urgent peer -> sustained saturation over 4 s window.
    let mut launched = Vec::new();
    for i in 1..=13 {
        ctrl.submit(peer(i), DialClass::Transit, 0);
    }
    for _ in 0..12 {
        launched.push(ctrl.pop_next(0, alive(2000)).0.unwrap());
    }
    // BudgetCancelled must NOT shrink C and must NOT count as TimedOut.
    let ev = ctrl.advance_time(4_000);
    assert!(ev.concurrency_increased, "saturated window should grow C");
    assert_eq!(ctrl.target_concurrency(), 15);

    // Complete all 12 with BudgetCancelled -> should not shrink C.
    for s in launched.drain(..) {
        ctrl.on_dial_finished(
            &DialTaskReport {
                peer: s.peer,
                generation: s.generation,
                class: s.class,
                outcome: DialEnd::BudgetCancelled,
                total_ms: 1500,
                used_ssu2_quota: s.used_ssu2_quota,
                half_open_hit: false,
                v6_ssu2_ok: 0,
                v6_ssu2_fail: 0,
                v6_ntcp2_ok: 0,
                v6_ntcp2_fail: 0,
            },
            4_100,
        );
    }
    // Drain remaining queued peer so queues are empty.
    let last = ctrl.pop_next(4_100, alive(2000)).0.unwrap();
    ctrl.on_dial_finished(
        &DialTaskReport {
            peer: last.peer,
            generation: last.generation,
            class: last.class,
            outcome: DialEnd::Succeeded {
                rtt_ms: 200,
                transport: DialTransport::Ssu2,
                is_v6: false,
                fallback_used: false,
            },
            total_ms: 200,
            used_ssu2_quota: last.used_ssu2_quota,
            half_open_hit: false,
            v6_ssu2_ok: 0,
            v6_ssu2_fail: 0,
            v6_ntcp2_ok: 0,
            v6_ntcp2_fail: 0,
        },
        4_300,
    );

    // Window [4000..8000] had peak_active=12 at t=4000, so it is not idle;
    // the next two fully idle windows ([8000..12000] and [12000..16000]) decay C by 1 (15 -> 14).
    assert!(!ctrl.advance_time(8_000).concurrency_decreased);
    assert!(!ctrl.advance_time(12_000).concurrency_decreased);
    let ev2 = ctrl.advance_time(16_000);
    assert!(ev2.concurrency_decreased);
    assert_eq!(ctrl.target_concurrency(), 14);

    // Two real TimedOut events -> multiplicative decrease (14 * 3 / 4 = 10 -> clamped to 12).
    for i in 20..=21 {
        ctrl.submit(peer(i), DialClass::Local, 16_100);
        let s = ctrl.pop_next(16_100, alive(10_000)).0.unwrap();
        ctrl.on_dial_finished(
            &DialTaskReport {
                peer: s.peer,
                generation: s.generation,
                class: s.class,
                outcome: DialEnd::TimedOut,
                total_ms: 60_000,
                used_ssu2_quota: s.used_ssu2_quota,
                half_open_hit: false,
                v6_ssu2_ok: 0,
                v6_ssu2_fail: 0,
                v6_ntcp2_ok: 0,
                v6_ntcp2_fail: 0,
            },
            16_500,
        );
    }
    let ev3 = ctrl.advance_time(20_000);
    assert!(ev3.concurrency_decreased);
    assert_eq!(ctrl.target_concurrency(), 12);
}

#[test]
fn ssu2_half_open_quota_respects_small_h_and_preserves_ntcp2_slots() {
    let cfg = DialPolicyConfig {
        min_concurrency: 12,
        ssu2_half_open_limit: 4, // 3/4 of 4 = 3
        ..Default::default()
    };
    let mut ctrl = AdaptiveDialController::new(cfg, 0);
    assert_eq!(ctrl.ssu2_quota_limit(), 3);

    let mut ssu2_allowed = 0;
    let mut ntcp2_only = 0;
    for i in 1..=6 {
        ctrl.submit(peer(i), DialClass::Local, 0);
        let s = ctrl.pop_next(0, alive(10_000)).0.unwrap();
        if s.budget.allow_ssu2 {
            ssu2_allowed += 1;
        } else {
            ntcp2_only += 1;
        }
    }
    assert_eq!(ssu2_allowed, 3, "H=4 must cap SSU2 quota at 3");
    assert_eq!(ntcp2_only, 3, "remaining pool slots stay usable for NTCP2");

    // Hot-reload H=8 -> cap becomes 6, and disabled SSU2 sets quota to 0.
    ctrl.update_ssu2_limit(true, 8);
    assert!(ctrl.ssu2_quota_limit() <= 6);
    ctrl.update_ssu2_limit(false, 8);
    assert_eq!(ctrl.ssu2_quota_limit(), 0);
}

#[test]
fn transit_lifo_hysteresis_and_oldest_every_fourth_pop() {
    let cfg = DialPolicyConfig {
        min_concurrency: 12,
        lifo_enter_wait_ms: 800,
        lifo_exit_wait_ms: 400,
        ..Default::default()
    };
    let mut ctrl = AdaptiveDialController::new(cfg, 0);

    for i in 1..=6 {
        ctrl.submit(peer(i), DialClass::Transit, (i as u64 - 1) * 100);
    }
    // At t=900 ms, oldest entry (peer 1, enqueued at 0) has wait = 900 >= 800 -> enters LIFO.
    let (s1, _, ev) = ctrl.pop_next(900, alive(2000));
    assert!(ev.mode_switched_to_lifo);
    assert_eq!(ctrl.transit_mode(), TransitQueueMode::Lifo);
    assert_eq!(s1.unwrap().peer, peer(6), "LIFO picks newest first");
    assert_eq!(ctrl.pop_next(900, alive(2000)).0.unwrap().peer, peer(5));
    assert_eq!(ctrl.pop_next(900, alive(2000)).0.unwrap().peer, peer(4));
    // 4th pop in LIFO must serve oldest (peer 1) for starvation protection.
    assert_eq!(ctrl.pop_next(900, alive(2000)).0.unwrap().peer, peer(1));

    // Drain the two older remaining entries (peer 3 and peer 2), then enqueue a fresh peer.
    assert_eq!(ctrl.pop_next(950, alive(2000)).0.unwrap().peer, peer(3));
    assert_eq!(ctrl.pop_next(950, alive(2000)).0.unwrap().peer, peer(2));
    // Now queue is empty (head_wait 0 <= 400 ms, depth 0 <= 6) -> mode flips back to FIFO.
    assert_eq!(ctrl.transit_mode(), TransitQueueMode::Fifo);
    ctrl.submit(peer(10), DialClass::Transit, 1_000);
    assert_eq!(ctrl.transit_mode(), TransitQueueMode::Fifo);
}

#[test]
fn budget_truncation_and_second_transport_reserve_without_forced_floors() {
    let mut ctrl = AdaptiveDialController::new(DialPolicyConfig::default(), 0);
    ctrl.submit(peer(1), DialClass::Transit, 0);
    // Remaining 1800 ms (typical 2 s FORWARD_HOLD_MAX_MS): no forced 12 s floor, reserve set.
    let s = ctrl.pop_next(0, alive(1800)).0.unwrap();
    assert_eq!(s.budget.total_timeout, Duration::from_millis(1800));
    assert!(
        s.budget.second_transport_reserve_ms >= 400,
        "2 s transit budget must reserve room for secondary transport"
    );
    // Local remaining 1500 ms: no forced 8 s floor.
    ctrl.submit(peer(2), DialClass::Local, 0);
    let s2 = ctrl.pop_next(0, alive(1500)).0.unwrap();
    assert_eq!(s2.budget.total_timeout, Duration::from_millis(1500));
}

#[test]
fn ipv6_degradation_cap_activates_with_one_in_ten_probe() {
    let cfg = DialPolicyConfig {
        min_concurrency: 10,
        ..Default::default()
    };
    let mut ctrl = AdaptiveDialController::new(cfg, 0);
    // Feed 20 failed IPv6 SSU2 outcomes (0% success < 10%).
    for i in 1..=20 {
        ctrl.submit(peer_u16(i), DialClass::Local, 0);
        let s = ctrl.pop_next(0, alive(10_000)).0.unwrap();
        ctrl.on_dial_finished(
            &DialTaskReport {
                peer: s.peer,
                generation: s.generation,
                class: DialClass::Local,
                outcome: DialEnd::Failed,
                total_ms: 5000,
                used_ssu2_quota: s.used_ssu2_quota,
                half_open_hit: false,
                v6_ssu2_ok: 0,
                v6_ssu2_fail: 1,
                v6_ntcp2_ok: 0,
                v6_ntcp2_fail: 0,
            },
            100,
        );
    }
    // Even at low utilization (active = 0), degraded IPv6 still receives the
    // 2500 ms cap on 9/10 attempts and full budget on 1/10 recovery probes.
    let mut capped = 0;
    let mut probed = 0;
    for i in 200..210 {
        ctrl.submit(peer_u16(i), DialClass::Local, 300);
        let s = ctrl.pop_next(300, alive(10_000)).0.unwrap();
        if s.budget.ipv6_ssu2_cap_ms == Some(2_500) {
            capped += 1;
        } else {
            probed += 1;
        }
        ctrl.abort_selected(&s, 300);
    }
    assert_eq!(capped, 9);
    assert_eq!(probed, 1, "every 10th IPv6 attempt must keep full budget as a recovery probe");
}

#[test]
fn demand_hub_closed_state_is_distinguishable() {
    let hub = DialDemandHub::new(DialPolicyConfig::default());
    assert_eq!(hub.submit(peer(1), DialClass::Local), SubmitOutcome::Enqueued);
    assert_eq!(hub.demand_depth(), 1);
    hub.close();
    assert_eq!(hub.submit(peer(2), DialClass::Local), SubmitOutcome::Closed);
}

#[test]
fn six_second_transit_budget_reserves_second_transport_and_rtt_congestion_needs_two_windows() {
    let cfg = DialPolicyConfig {
        min_concurrency: 12,
        max_concurrency: 48,
        window_ms: 4_000,
        ..Default::default()
    };
    let mut ctrl = AdaptiveDialController::new(cfg, 0);

    // 1. Fresh 6 s transit dial must reserve ~40% (2400 ms) for fallback transport.
    ctrl.submit(peer(1), DialClass::Transit, 0);
    let s6 = ctrl.pop_next(0, alive(6_000)).0.unwrap();
    assert_eq!(s6.budget.second_transport_reserve_ms, 2_400);
    ctrl.abort_selected(&s6, 0);

    // 2. Grow concurrency via `deferred_no_slot` even when saturation duration < 40%.
    for i in 1..=13 {
        ctrl.submit(peer(i), DialClass::Transit, 100);
    }
    let mut active = Vec::new();
    for _ in 0..12 {
        active.push(ctrl.pop_next(100, alive(6_000)).0.unwrap());
    }
    let (none, diag, _) = ctrl.pop_next(100, alive(6_000));
    assert!(none.is_none());
    assert!(diag.deferred_no_slot);
    // Complete all 12 quickly (only 200 ms elapsed -> saturated_ms << 1600 ms) with 100 ms baseline RTT.
    for s in active.drain(..) {
        ctrl.on_dial_finished(
            &DialTaskReport {
                peer: s.peer,
                generation: s.generation,
                class: s.class,
                outcome: DialEnd::Succeeded {
                    rtt_ms: 100,
                    transport: DialTransport::Ssu2,
                    is_v6: false,
                    fallback_used: false,
                },
                total_ms: 100,
                used_ssu2_quota: s.used_ssu2_quota,
                half_open_hit: false,
                v6_ssu2_ok: 0,
                v6_ssu2_fail: 0,
                v6_ntcp2_ok: 0,
                v6_ntcp2_fail: 0,
            },
            300,
        );
    }
    // Drain 13th peer.
    let s13 = ctrl.pop_next(300, alive(6_000)).0.unwrap();
    ctrl.abort_selected(&s13, 300);
    let ev_grow = ctrl.advance_time(4_000);
    assert!(ev_grow.concurrency_increased, "deferred_no_slot must grow C");
    assert_eq!(ctrl.target_concurrency(), 15);

    // 3. One congested window (8 samples >> 3.0x baseline) must NOT shrink C yet;
    // a second consecutive congested window MUST shrink C.
    let feed_slow_window = |ctrl: &mut AdaptiveDialController, base_t: u64, base_id: u16| {
        for k in 0..10u16 {
            let p = peer_u16(base_id + k);
            ctrl.submit(p, DialClass::Transit, base_t);
            let s = ctrl.pop_next(base_t, alive(6_000)).0.unwrap();
            ctrl.on_dial_finished(
                &DialTaskReport {
                    peer: s.peer,
                    generation: s.generation,
                    class: s.class,
                    outcome: DialEnd::Succeeded {
                        rtt_ms: 2_000,
                        transport: DialTransport::Ssu2,
                        is_v6: false,
                        fallback_used: false,
                    },
                    total_ms: 2_000,
                    used_ssu2_quota: s.used_ssu2_quota,
                    half_open_hit: false,
                    v6_ssu2_ok: 0,
                    v6_ssu2_fail: 0,
                    v6_ntcp2_ok: 0,
                    v6_ntcp2_fail: 0,
                },
                base_t + 100,
            );
        }
    };
    feed_slow_window(&mut ctrl, 4_100, 300);
    let ev_w1 = ctrl.advance_time(8_000);
    assert!(
        !ev_w1.concurrency_decreased,
        "single-window RTT spike must not shrink C"
    );
    assert_eq!(ctrl.target_concurrency(), 15);

    feed_slow_window(&mut ctrl, 8_100, 400);
    let ev_w2 = ctrl.advance_time(12_000);
    assert!(
        ev_w2.concurrency_decreased,
        "two consecutive congested windows must shrink C"
    );
    assert!(ctrl.target_concurrency() < 15);
}
