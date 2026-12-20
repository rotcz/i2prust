use super::*;

#[test]
fn queue_stat_tracks_depth_bytes_and_age() {
    let q = QueueStat::new();
    assert_eq!(q.snapshot(1_000).items, 0);
    q.push(100, 1_000);
    q.push(50, 1_000);
    let s = q.snapshot(1_500);
    assert_eq!(s.items, 2);
    assert_eq!(s.bytes, 150);
    assert_eq!(s.oldest_age_ms, 500);
    assert_eq!(s.max_items, 2);

    q.pop(100);
    let s = q.snapshot(1_600);
    assert_eq!(s.items, 1);
    assert_eq!(s.bytes, 50);
    // The oldest element remains the one that arrived at t=1000, whatever later arrivals have gathered behind it.
    assert_eq!(s.oldest_age_ms, 600);

    q.pop(50);
    let s = q.snapshot(1_700);
    assert_eq!(s.items, 0);
    assert_eq!(s.bytes, 0);
    assert_eq!(s.oldest_age_ms, 0);
    assert_eq!(s.max_items, 2, "high-water mark survives the drain");
}

#[test]
fn queue_stat_pop_never_underflows() {
    let q = QueueStat::new();
    q.pop(10);
    let s = q.snapshot(1);
    assert_eq!(s.items, 0);
    assert_eq!(s.bytes, 0);
}

#[test]
fn queue_stat_clear_resets_the_backlog_but_not_the_high_water_mark() {
    let q = QueueStat::new();
    q.push(10, 5);
    q.push(10, 5);
    q.clear();
    let s = q.snapshot(9);
    assert_eq!(s.items, 0);
    assert_eq!(s.bytes, 0);
    assert_eq!(s.oldest_age_ms, 0);
    assert_eq!(s.max_items, 2);
}

/// The head stamp must follow the element that is actually at the head. The old
/// code wrote it only on the `0 -> 1` transition, so a queue that stayed non-empty
/// aged from the first `push` of its lifetime, however many elements came and went.
#[test]
fn queue_stat_sliding_window_age() {
    let hour = 3_600_000u64;
    let t0 = 1_000_000u64;
    let q = QueueStat::new();
    q.push(10, t0);
    q.push(10, t0 + hour);
    q.push(10, t0 + 2 * hour);
    assert_eq!(q.snapshot(t0 + 2 * hour).oldest_age_ms, 2 * hour);

    // Here the caller reports the enqueue time of the successor along with the pop.
    q.pop_with_head(10, Some(t0), Some(t0 + hour));
    assert_eq!(q.snapshot(t0 + 2 * hour).oldest_age_ms, hour);

    // Or the caller advances the stamp afterwards, without a second pop.
    q.pop(10);
    q.update_head_timestamp(t0 + 2 * hour);
    assert_eq!(q.snapshot(t0 + 2 * hour + 500).oldest_age_ms, 500);

    // A stamp that would move the head backwards is quietly ignored, for time here is not allowed to run in reverse.
    q.update_head_timestamp(t0);
    assert_eq!(q.snapshot(t0 + 2 * hour + 500).oldest_age_ms, 500);

    // A drained queue begins its accounting afresh with the next arrival.
    q.pop(10);
    assert_eq!(q.snapshot(t0 + 3 * hour).oldest_age_ms, 0);
    q.push(10, t0 + 3 * hour);
    assert_eq!(q.snapshot(t0 + 3 * hour + 7).oldest_age_ms, 7);
}

/// A requeued element enters *in front of* the head, so the reported age has to
/// grow to its older stamp -- the opposite direction of
/// [`QueueStat::update_head_timestamp`], which only moves forward.
#[test]
fn queue_stat_push_front_moves_the_head_back() {
    let t0 = 2_000_000u64;
    let q = QueueStat::new();
    q.push(10, t0 + 5_000);
    q.push(10, t0 + 6_000);
    assert_eq!(q.snapshot(t0 + 6_000).oldest_age_ms, 1_000);

    // A packet that was drained 4 s ago returns ahead of both of them, older than either.
    q.push_front(10, t0 + 2_000);
    let s = q.snapshot(t0 + 6_000);
    assert_eq!(s.items, 3);
    assert_eq!(
        s.oldest_age_ms, 4_000,
        "the head is the requeued element, not the one that used to lead"
    );
    assert_eq!(s.max_items, 3);
    assert_eq!(s.bytes, 30);
}

/// The `0 -> 1` and `1 -> 0` transitions used to race (`store(now)` against
/// `store(0)` on separate atomics), leaving a queue that never stops moving with a
/// zero head stamp forever. With the depth and the stamp in one word, a non-empty
/// queue always has an age.
#[test]
fn queue_stat_concurrent_push_pop_never_drops_age() {
    use std::sync::atomic::AtomicBool;
    use std::sync::{Arc, Barrier};

    let q = Arc::new(QueueStat::new());
    let stop = Arc::new(AtomicBool::new(false));
    // Every element claims to have been queued a second ago, so any surviving stamp
    // yields an age well above zero; a lost stamp is the only way the sampler's
    // assertion can fire.
    let queued_at = now_ms().saturating_sub(1_000);

    // The barrier makes the pushers and the poppers hit the depth-1 transition
    // together on every round, instead of trusting the scheduler to interleave them.
    let barrier = Arc::new(Barrier::new(8));
    let workers: Vec<_> = (0..8)
        .map(|worker| {
            let q = Arc::clone(&q);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                for _ in 0..20_000u64 {
                    barrier.wait();
                    if worker % 2 == 0 {
                        q.push(8, queued_at);
                    } else {
                        q.pop(8);
                    }
                    barrier.wait();
                }
            })
        })
        .collect();

    let sampler = {
        let q = Arc::clone(&q);
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            let mut non_empty_samples = 0u64;
            let mut spins = 0u64;
            while !stop.load(Ordering::Relaxed) {
                let s = q.snapshot(now_ms());
                if s.items > 0 {
                    assert!(
                        s.oldest_age_ms > 0,
                        "a non-empty queue must always have a head age: {s:?}"
                    );
                    non_empty_samples += 1;
                }
                spins += 1;
                if spins.is_multiple_of(1_024) {
                    std::thread::yield_now();
                }
            }
            non_empty_samples
        })
    };

    for w in workers {
        w.join().expect("worker thread panicked");
    }
    stop.store(true, Ordering::Relaxed);
    let non_empty_samples = sampler.join().expect("sampler thread panicked");
    assert!(
        non_empty_samples > 0,
        "the race was never observed: the test proved nothing"
    );
}

#[test]
fn duration_stat_keeps_last_and_peak() {
    let d = DurationStat::new();
    assert_eq!(d.snapshot().mean_us(), 0);
    d.note_us(400);
    d.note_us(1_200);
    d.note_us(100);
    let s = d.snapshot();
    assert_eq!(s.count, 3);
    assert_eq!(s.total_us, 1_700);
    assert_eq!(s.last_us, 100);
    assert_eq!(s.max_us, 1_200);
    assert_eq!(s.mean_us(), 566);
    d.note_ms(2);
    assert_eq!(d.snapshot().last_us, 2_000);
}

#[test]
fn duration_stat_timed_records_the_elapsed_time() {
    let d = DurationStat::new();
    let out = d.timed(|| {
        std::thread::sleep(std::time::Duration::from_millis(2));
        7
    });
    assert_eq!(out, 7);
    let s = d.snapshot();
    assert_eq!(s.count, 1);
    assert!(s.last_us >= 1_000, "2 ms sleep measured in µs: {s:?}");
}

#[test]
fn build_cohort_derives_in_flight() {
    let c = BuildCohort {
        started: 10,
        accepted: 3,
        explicit_reject: 2,
        unwind_failed: 1,
        expired: 3,
    };
    assert_eq!(c.in_flight(), 1);
    // Counters that outrun `started` (a restart mid-build) clamp at zero, refusing to wrap into nonsense.
    let c = BuildCohort {
        started: 1,
        accepted: 5,
        ..Default::default()
    };
    assert_eq!(c.in_flight(), 0);
}

#[test]
fn global_store_is_writable() {
    // The static must be usable from any thread, and this smoke test keeps the const
    // constructor honest about it.
    METRICS.router_inbound_dropped.inc();
    METRICS.stream_outbox.push(1, now_ms());
    METRICS.stream_outbox.pop(1);
    assert!(METRICS.router_inbound_dropped.get() >= 1);
}

#[test]
fn hot_stats_are_cache_line_aligned() {
    assert!(std::mem::align_of::<WireCounter>() >= 64);
    assert!(std::mem::align_of::<DurationStat>() >= 64);
    assert!(std::mem::align_of::<LatencyHist>() >= 64);
}

/// The tail has to be readable per class, and an empty histogram must not pretend
/// that a percentile exists.
#[test]
fn latency_hist_reports_the_tail_by_bucket_bound() {
    let h = LatencyHist::new();
    let s = h.snapshot();
    assert_eq!(s.count, 0);
    assert_eq!(s.quantile_ms(0.95), 0, "no samples, no percentile");
    assert_eq!(s.max_ms, 0);
    assert_eq!(s.max_us, 0);

    // 96 fast samples (5 ms) and 4 slow ones (300 ms): p95 lands in a fast bucket,
    // while p99 has to reach into the slow tail.
    for _ in 0..96 {
        h.note_ms(5);
    }
    for _ in 0..4 {
        h.note_ms(300);
    }
    let s = h.snapshot();
    assert_eq!(s.count, 100);
    assert_eq!(s.quantile_ms(0.5), 5);
    assert_eq!(s.quantile_ms(0.95), 5);
    assert_eq!(
        s.quantile_ms(0.97),
        500,
        "the 97th sample falls into the 200..500 ms bucket"
    );
    assert_eq!(s.max_ms, 300, "max_ms is the observed sample, not the bound");
    assert_eq!(s.max_us, 300_000);
    assert_eq!(s.overflow, 0);
    assert!(!s.open_upper);
    assert_eq!(s.quantile_us(0.5), 5_000);
    // Sub-millisecond samples land in the first bucket, where the finest measure begins.
    let h = LatencyHist::new();
    h.note_us(120);
    assert_eq!(h.snapshot().quantile_ms(1.0), 1);
    // Everything above the last bound shares the open overflow bucket.
    let h = LatencyHist::new();
    h.note_ms(10 * 60 * 1000);
    let s = h.snapshot();
    assert_eq!(s.quantile_ms(0.5), 600_000);
    assert_eq!(s.max_ms, 600_000);
    assert_eq!(s.max_us, 600_000_000);
    assert_eq!(s.overflow, 1);
    assert!(s.open_upper);
    assert!(s.quantile_upper_open(0.5));
    assert_eq!(h.count(), 1);
}

/// Compare microseconds directly with the millisecond bounds, so sub-millisecond
/// fractions are not truncated down a bucket.
#[test]
fn latency_hist_uses_exact_microsecond_bounds() {
    let h = LatencyHist::new();
    h.note_us(1_999);
    let s = h.snapshot();
    assert_eq!(s.quantile_ms(1.0), 2, "1 999 us belongs to the 2 ms bucket");
    assert_eq!(s.max_us, 1_999);
    assert_eq!(s.max_ms, 2);

    let h = LatencyHist::new();
    h.note_us(1_000);
    assert_eq!(h.snapshot().quantile_ms(1.0), 1, "1 000 us is exactly 1 ms");

    let h = LatencyHist::new();
    h.note_us(1_001);
    assert_eq!(h.snapshot().quantile_ms(1.0), 2);
}

/// Overflow carries both the real observed maximum and an explicit open-bucket
/// marker, instead of pretending that 600 s is the sample.
#[test]
fn latency_hist_tracks_real_max_and_overflow() {
    for ms in [60_001u64, 700_000u64] {
        let h = LatencyHist::new();
        h.note_ms(ms);
        let s = h.snapshot();
        assert_eq!(s.count, 1);
        assert_eq!(s.max_ms, ms, "real maximum in ms");
        assert_eq!(s.max_us, ms * 1_000, "real maximum in us");
        assert_eq!(s.overflow, 1, "one sample in the open bucket");
        assert!(s.open_upper, "the top interval is open");
    }
}

#[test]
fn wire_counter_accumulates_bytes_and_packets() {
    let c = WireCounter::new();
    assert_eq!(c.snapshot(), (0, 0));

    c.add(1_200);
    c.add(300);
    assert_eq!(c.bytes(), 1_500);
    assert_eq!(c.packets(), 2);

    // Zero-byte writes are ignored entirely, packets included, as though the call had never been made.
    c.add(0);
    c.add_bytes_only(0);
    assert_eq!(c.snapshot(), (1_500, 2));

    // Partial reads add bytes without inventing a frame boundary.
    c.add_bytes_only(64);
    assert_eq!(c.snapshot(), (1_564, 2));
}

#[test]
fn wire_snapshot_sums_both_transports() {
    // A local store is used so the global `METRICS` stays untouched for the other
    // tests in this process.
    let m = Metrics::new();
    m.ssu2_wire_in.add(100);
    m.ssu2_wire_out.add(200);
    m.ntcp2_wire_in.add(30);
    m.ntcp2_wire_out.add_bytes_only(70);

    let snap = m.wire_snapshot();
    assert_eq!(snap.ssu2_in_bytes, 100);
    assert_eq!(snap.ssu2_out_bytes, 200);
    assert_eq!(snap.ssu2_in_packets, 1);
    assert_eq!(snap.ssu2_out_packets, 1);
    assert_eq!(snap.ntcp2_in_bytes, 30);
    assert_eq!(snap.ntcp2_out_bytes, 70);
    assert_eq!(snap.ntcp2_in_frames, 1);
    assert_eq!(snap.ntcp2_out_frames, 0);
    assert_eq!(snap.total_in_bytes(), 130);
    assert_eq!(snap.total_out_bytes(), 270);
    assert_eq!(m.wire_in_bytes(), 130);
    assert_eq!(m.wire_out_bytes(), 270);
}

#[test]
fn duration_stat_fast_path_keeps_last_and_peak() {
    let d = DurationStat::new();
    for us in [100, 50, 250, 120] {
        d.note_us(us);
    }
    let s = d.snapshot();
    assert_eq!(s.max_us, 250);
    assert_eq!(s.last_us, 120);
    assert_eq!(s.count, 4);
}

#[test]
fn diag_groups_independent_ttls_and_preserve_data_on_expiry() {
    let _guard = diag::test_support::DiagScopeGuard::with_exact_mask(0);
    assert_eq!(diag::flags(), 0);
    for g in DiagGroup::ALL {
        assert_eq!(DiagGroup::from_name(g.as_str()), Some(g));
        assert!(!diag::is_enabled(g));
    }
    assert_eq!(DiagGroup::from_name("unknown"), None);

    // Enable two groups with independent TTLs.
    diag::enable_mask(DiagGroup::Transit.bit(), 60);
    diag::enable_mask(DiagGroup::Crypto.bit(), 3600);
    assert!(diag::is_enabled(DiagGroup::Transit));
    assert!(diag::is_enabled(DiagGroup::Crypto));

    // Expire only Transit via short test TTL; Crypto must remain enabled.
    diag::set_group_ttl_ms_for_test(DiagGroup::Transit, 10);
    std::thread::sleep(std::time::Duration::from_millis(25));
    let expired = diag::expire_due_groups();
    assert_eq!(expired, DiagGroup::Transit.bit());
    assert!(!diag::is_enabled(DiagGroup::Transit));
    assert!(diag::is_enabled(DiagGroup::Crypto));

    let transit_st = diag::group_status(DiagGroup::Transit);
    assert!(!transit_st.enabled);
    assert_eq!(transit_st.ttl_remaining_secs, 0);
    assert!(
        transit_st.generation >= 1,
        "generation survives auto-disable so final window stays identifiable"
    );
    assert!(transit_st.window_started_ms > 0);

    // Resetting bumps generation without altering enabled flag.
    let gen_before = transit_st.generation;
    diag::note_reset_mask(DiagGroup::Transit.bit());
    let transit_after = diag::group_status(DiagGroup::Transit);
    assert_eq!(transit_after.generation, gen_before + 1);
    assert!(!transit_after.enabled);
}

#[test]
fn reset_group_clears_only_category4_and_preserves_stateful_gauges() {
    let m = Metrics::new();
    // Category 1/2 stateful gauges and error totals.
    m.app_rx.push(100, 1_000);
    m.app_rx_dropped.inc();
    m.app_rx_overflow.inc();
    m.stream_outbox.push(200, 1_000);
    m.stream_outbox_dropped.inc();
    m.http_requests_active.inc();
    m.http_requests_timeout.inc();
    m.http_requests_failed.inc();
    m.forward_dropped.inc();
    m.router_inbound_dropped.inc();

    // Category 4 profiling stats.
    m.forward_hold.note_ms(25);
    m.inbound_data_wait.note_us(500);
    m.limiter_wait_out_transit.note_ms(12);
    m.stream_tick.note_us(300);
    m.app_rx_wait.note_ms(15);
    m.http_first_byte.note_us(4_000);
    m.http_requests_started.inc();
    m.ecies_decrypt.note_us(900);

    for g in DiagGroup::ALL {
        m.reset_group(g);
    }

    // Category 4 stats are zeroed.
    assert_eq!(m.forward_hold.count(), 0);
    assert_eq!(m.inbound_data_wait.snapshot().count, 0);
    assert_eq!(m.limiter_wait_out_transit.count(), 0);
    assert_eq!(m.stream_tick.snapshot().count, 0);
    assert_eq!(m.app_rx_wait.count(), 0);
    assert_eq!(m.http_first_byte.snapshot().count, 0);
    assert_eq!(m.http_requests_started.get(), 0);
    assert_eq!(m.ecies_decrypt.snapshot().count, 0);

    // Stateful queues and Category 2 aggregate failure counters are untouched.
    assert_eq!(m.app_rx.depth(), 1);
    assert_eq!(m.app_rx.bytes(), 100);
    assert_eq!(m.app_rx_dropped.get(), 1);
    assert_eq!(m.app_rx_overflow.get(), 1);
    assert_eq!(m.stream_outbox.depth(), 1);
    assert_eq!(m.stream_outbox.bytes(), 200);
    assert_eq!(m.stream_outbox_dropped.get(), 1);
    assert_eq!(m.http_requests_active.get(), 1);
    assert_eq!(m.http_requests_timeout.get(), 1);
    assert_eq!(m.http_requests_failed.get(), 1);
    assert_eq!(m.forward_dropped.get(), 1);
    assert_eq!(m.router_inbound_dropped.get(), 1);
}

#[test]
fn concurrent_enable_disable_and_expire_never_lose_ttl() {
    use std::sync::{Arc, Barrier};

    let _guard = diag::test_support::DiagScopeGuard::with_exact_mask(0);
    let rounds = 20_000usize;
    let b1 = Arc::new(Barrier::new(3));
    let b2 = Arc::new(Barrier::new(3));

    let b1_a = b1.clone();
    let b2_a = b2.clone();
    let t_en = std::thread::spawn(move || {
        for _ in 0..rounds {
            b1_a.wait();
            diag::enable_mask(DiagGroup::Crypto.bit(), 600);
            b2_a.wait();
        }
    });

    let b1_b = b1.clone();
    let b2_b = b2.clone();
    let t_dis = std::thread::spawn(move || {
        for _ in 0..rounds {
            b1_b.wait();
            diag::disable_mask(DiagGroup::ALL_MASK);
            b2_b.wait();
        }
    });

    for round in 0..rounds {
        b1.wait();
        let _ = diag::expire_due_groups();
        b2.wait();
        let st = diag::group_status(DiagGroup::Crypto);
        if st.enabled {
            assert!(
                st.ttl_remaining_secs > 0,
                "round {round}: enabled group lost its TTL (ttl_remaining_secs == 0)"
            );
        }
    }

    t_en.join().unwrap();
    t_dis.join().unwrap();
}

#[test]
fn pause_guard_restores_effective_flag_and_preserves_ttl_on_drop() {
    let _guard = diag::test_support::DiagScopeGuard::with_exact_mask(0);
    let g = DiagGroup::Bandwidth;
    diag::enable_mask(g.bit(), 600);
    assert!(diag::is_enabled(g));
    assert_ne!(diag::enabled_flags() & g.bit(), 0);
    {
        let _pause = diag::pause_mask(g.bit());
        assert!(!diag::is_enabled(g), "effective flag must be paused");
        assert!(
            diag::DiagWriteGuard::try_enter(g).is_none(),
            "paused group must refuse new writers"
        );
        assert_ne!(
            diag::enabled_flags() & g.bit(),
            0,
            "logical enabled flag must stay set"
        );
        let st = diag::all_group_statuses_no_expire()[g.index()].1;
        assert!(st.enabled);
        assert!(st.ttl_remaining_secs > 0, "TTL deadline must be preserved");
    }
    assert!(
        diag::is_enabled(g),
        "dropping DiagPauseGuard must restore effective flag"
    );
}



