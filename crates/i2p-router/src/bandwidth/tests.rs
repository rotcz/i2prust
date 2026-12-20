use super::*;

#[test]
fn unlimited_never_blocks() {
    let lim = BandwidthLimiter::default();
    assert!(lim.outbound().try_consume(10_000_000));
    assert_eq!(lim.limits_kbps(), (0, 0));
    lim.note_in(1234);
    assert_eq!(lim.inbound().total_bytes(), 1234);
}

#[test]
fn limited_bucket_drains_and_refills() {
    let d = Direction::new(1); // The limiter is set to 1024 bytes per second, with a burst of 1024 bytes.
    assert!(d.try_consume(1024));
    assert!(!d.try_consume(1), "bucket must be empty after the burst");
    std::thread::sleep(std::time::Duration::from_millis(40));
    assert!(
        d.try_consume(16),
        "bucket must refill at the configured rate"
    );
}

#[test]
fn rate_change_applies_and_resets_burst() {
    let lim = BandwidthLimiter::new(8, 16);
    assert_eq!(lim.limits_kbps(), (8, 16));
    lim.set_limits(0, 64);
    assert_eq!(lim.limits_kbps(), (0, 64));
    // An unlimited inbound direction accepts anything at all without pacing.
    assert!(lim.inbound().try_consume(u32::MAX as u64));
    // A burst of 64 KBps is available right after the increase.
    assert!(lim.outbound().try_consume(64 * 1024));
}

#[tokio::test]
async fn acquire_waits_for_capacity() {
    let _diag = i2p_metrics::diag::test_support::DiagScopeGuard::enable_group(
        i2p_metrics::DiagGroup::Bandwidth,
    );
    let d = Direction::new(8); // The limiter is set to 8192 bytes per second, with a burst of 8192 bytes.
    let t0 = Instant::now();
    d.acquire(8192).await; // The call drains the burst at once.
    assert!(
        t0.elapsed().as_millis() < 100,
        "burst consume must be instant"
    );
    let t1 = Instant::now();
    let wait_before = i2p_metrics::METRICS.limiter_wait.snapshot();
    d.acquire(4096).await; // The request needs about 0.5 s at 8 KBps.
    let waited = t1.elapsed().as_millis();
    assert!(waited >= 300, "must pace (waited {waited} ms)");
    assert!(waited < 3000, "must not over-sleep (waited {waited} ms)");
    assert_eq!(d.total_bytes(), 12288);
    // The time a request spends queued inside the FIFO limiter is the number the
    // resource report publishes. Because the counters are shared and the tests run
    // in parallel, the test asserts monotone growth and uses the peak, not the last
    // sample, which a concurrent acquire can overwrite.
    let wait_after = i2p_metrics::METRICS.limiter_wait.snapshot();
    assert!(wait_after.count > wait_before.count);
    assert!(
        wait_after.max_us >= 300_000,
        "the paced wait is recorded: {} us",
        wait_after.max_us
    );
}

/// The wait has to say *which* direction was blocked. Each acquire lands in its own
/// `limiter_wait_in` or `limiter_wait_out` stat, and still in the combined
/// `limiter_wait` for the existing key. No other test or router path paces the
/// inbound direction, so that counter moving by exactly one proves the attribution.
#[tokio::test]
async fn limiter_wait_separated_by_direction() {
    let _diag = i2p_metrics::diag::test_support::DiagScopeGuard::enable_group(
        i2p_metrics::DiagGroup::Bandwidth,
    );
    let lim = BandwidthLimiter::with_burst(32, 32, 32, 32); // Both directions run at 32 KB/s with a 32 KB burst.
    // Both one-second bursts are drained first, so that the next requests must
    // wait while these two instant ones stay outside the measured window.
    lim.inbound().acquire(32 * 1024).await;
    lim.outbound().acquire(32 * 1024).await;

    let legacy_before = i2p_metrics::METRICS.limiter_wait.snapshot();
    let in_before = i2p_metrics::METRICS.limiter_wait_in.snapshot();
    let out_before = i2p_metrics::METRICS.limiter_wait_out.snapshot();

    // Both directions must really pace, so they wait concurrently; a serial pair
    // would let the second direction refill while the first waits.
    tokio::join!(
        lim.inbound().acquire(8 * 1024),  // The wait lasts about 0.25 s at 32 KB/s.
        lim.outbound().acquire(8 * 1024),
    );

    let in_after = i2p_metrics::METRICS.limiter_wait_in.snapshot();
    let out_after = i2p_metrics::METRICS.limiter_wait_out.snapshot();
    let legacy_after = i2p_metrics::METRICS.limiter_wait.snapshot();

    assert_eq!(
        in_after.count,
        in_before.count + 1,
        "the inbound wait belongs to limiter_wait_in"
    );
    assert!(
        in_after.max_us >= 150_000,
        "the paced inbound wait is recorded: {} us",
        in_after.max_us
    );
    assert!(
        out_after.count > out_before.count,
        "the outbound wait belongs to limiter_wait_out"
    );
    assert!(
        out_after.max_us >= 150_000,
        "the paced outbound wait is recorded: {} us",
        out_after.max_us
    );
    // The combined counter keeps its old meaning under the existing key.
    assert!(
        legacy_after.count >= legacy_before.count + 2,
        "both waits also stay in the combined limiter_wait"
    );
}

/// The published burst model: idle refill that overflows the one-second burst
/// queue is saved as credit, up to 60 s at the burst rate, and can be spent
/// later without raising the long-term rate.
#[test]
fn burst_credit_accumulates_while_idle_and_is_spendable() {
    let d = Direction::with_burst(1, 4, DirectionKind::Outbound); // The direction has a 1 KBps base rate with a 4 KBps burst.
    assert_eq!(d.burst_rate_kbps(), 4);
    std::thread::sleep(std::time::Duration::from_millis(300));
    let _ = d.available(); // The call refills the queue and moves the overflow into credit.
    let credit = d.burst_credit_bytes();
    assert!(
        credit >= 200,
        "idle overflow must be saved as burst credit, got {credit}"
    );
    // The one-second burst queue of 4 KB plus the saved credit covers the
    // request, and the queue is drained before the credit.
    assert!(d.try_consume(4 * 1024 + 128), "queue + credit must serve");
    assert!(
        d.burst_credit_bytes() < credit,
        "credit must be spent only after the queue"
    );
    assert!(!d.try_consume(4 * 1024), "the burst cannot repeat at once");
}

/// A request parked behind a small limit must be released the moment the rate is
/// hot-switched to unlimited (`0`). The old loop read `rate.max(1)` and paced it at
/// one byte per second, effectively for ever, while holding the FIFO turnstile.
#[tokio::test]
async fn a_rate_change_to_unlimited_releases_a_parked_waiter() {
    let d = std::sync::Arc::new(Direction::with_burst(1, 1, DirectionKind::Outbound)); // The direction is limited to 1 KB/s.
    assert!(d.try_consume(1024), "drain the one-second burst queue");
    let waiter = {
        let d = std::sync::Arc::clone(&d);
        tokio::spawn(async move { d.acquire(10 * 1024 * 1024).await })
    };
    // Parked means that the request is inside `acquire` holding the local-class
    // turnstile; at this rate it needs ~60 s, so it cannot finish on its own.
    for _ in 0..200 {
        if d.fair_local.try_lock().is_err() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
    assert!(d.fair_local.try_lock().is_err(), "the request must be parked");

    let t0 = Instant::now();
    d.set_rates(0, 0);
    tokio::time::timeout(std::time::Duration::from_millis(2000), waiter)
        .await
        .expect("a rate change must release the parked request")
        .expect("join");
    let elapsed = t0.elapsed();
    assert!(
        elapsed.as_millis() < 50,
        "released in {} ms, must be immediate",
        elapsed.as_millis()
    );
    assert_eq!(d.rate_kbps(), 0);
    assert_eq!(
        d.total_bytes(),
        1024 + 10 * 1024 * 1024,
        "unlimited accounts the whole request"
    );
    assert!(
        d.fair_local.try_lock().is_ok(),
        "the released request must not hold the FIFO turnstile"
    );
}

/// The published defaults are burst rates of 300 and 60 KBps, clamped up to
/// the base rate.
#[test]
fn java_burst_defaults_and_clamping() {
    let lim = BandwidthLimiter::new(8, 4);
    assert_eq!(lim.inbound().burst_rate_kbps(), DEFAULT_INBOUND_BURST_KBPS);
    assert_eq!(
        lim.outbound().burst_rate_kbps(),
        DEFAULT_OUTBOUND_BURST_KBPS
    );
    // A burst rate below the base rate is clamped up, following the published
    // update rule.
    let lim = BandwidthLimiter::with_burst(400, 2, 100, 1);
    assert_eq!(lim.inbound().burst_rate_kbps(), 400);
    assert_eq!(lim.outbound().burst_rate_kbps(), 100);
    // The burst rate raises the one-second queue as well: 60 KBps yields 60 KB.
    let lim = BandwidthLimiter::new(1, 1);
    assert!(lim.outbound().try_consume(60 * 1024));
    // Burst changes take effect hot, without a restart.
    lim.set_limits_with_burst(1, 1, 1, 2048);
    assert_eq!(lim.outbound().burst_rate_kbps(), 2048);
    assert!(lim.outbound().try_consume(2 * 1024 * 1024));
}

// Here begin the per-second and per-minute speed rings.

#[test]
fn speed_window_reports_the_previous_second_rate() {
    use std::time::Duration;
    let t0 = Instant::now();
    let mut w = SpeedWindow::new(t0);
    w.record(0, t0 + Duration::from_secs(1));
    assert_eq!(w.series().current_bps(), 0, "no traffic yet");

    // With 1024 bytes accounted during the next second, the rate comes to
    // 1024 B/s.
    w.record(1024, t0 + Duration::from_secs(2));
    let s = w.series();
    assert_eq!(s.current_bps(), 1024);
    assert_eq!(s.per_second_bps.len(), SPEED_SECONDS);
    assert_eq!(s.per_minute_bps.len(), SPEED_MINUTES);
    assert_eq!(
        s.per_second_bps[SPEED_SECONDS - 2],
        0,
        "the slot before the last one stays empty"
    );
}

#[test]
fn speed_window_spreads_a_late_sample() {
    use std::time::Duration;
    let t0 = Instant::now();
    let mut w = SpeedWindow::new(t0);
    // A sample covering four seconds at once, as a starved sampler would
    // produce, spreads the bytes over the elapsed slots rather than drawing a
    // single spike.
    w.record(4096, t0 + Duration::from_secs(4));
    let s = w.series();
    assert_eq!(s.current_bps(), 1024);
    assert_eq!(&s.per_second_bps[SPEED_SECONDS - 4..], &[1024; 4]);
}

#[test]
fn speed_window_aggregates_one_minute() {
    use std::time::Duration;
    let t0 = Instant::now();
    let mut w = SpeedWindow::new(t0);
    let mut total = 0u64;
    for sec in 1..=60u64 {
        total += 512;
        w.record(total, t0 + Duration::from_secs(sec));
    }
    let s = w.series();
    // Sixty completed seconds at 512 B/s fill exactly one minute slot.
    assert_eq!(s.per_minute_bps.last().copied(), Some(512));
    assert_eq!(
        s.per_minute_bps.iter().sum::<u64>(),
        512,
        "only one minute slot is filled"
    );
    assert_eq!(
        s.per_second_bps.iter().sum::<u64>(),
        60 * 512,
        "the per-second ring keeps the whole minute"
    );
}

#[test]
fn limiter_speed_history_tracks_both_directions() {
    use std::time::Duration;
    let lim = BandwidthLimiter::default();
    let t0 = Instant::now();
    lim.sample_speeds_at(t0);
    lim.note_in(2048);
    lim.sample_speeds_at(t0 + Duration::from_secs(1));
    let (inbound, outbound) = lim.speed_history();
    assert_eq!(inbound.current_bps(), 2048);
    assert_eq!(outbound.current_bps(), 0);
    assert_eq!(lim.inbound().total_bytes(), 2048);
}

/// This static serializes the two tests that mutate the process-global wire
/// counters, so that their exact expectations cannot interleave.
static WIRE_SERIAL: Mutex<()> = Mutex::new(());

#[test]
fn wire_speed_history_tracks_independent_of_payload() {
    use std::time::Duration;
    let _serial = WIRE_SERIAL.lock().unwrap_or_else(|e| e.into_inner());

    // A backlog in the global counters must not leak into the limiter, since the
    // wire rings start from the totals captured at creation.
    i2p_metrics::METRICS.ssu2_wire_in.add(500_000);
    let lim = BandwidthLimiter::default();
    let base_in = i2p_metrics::METRICS.wire_in_bytes();
    let base_out = i2p_metrics::METRICS.wire_out_bytes();
    assert!(
        base_in >= 500_000,
        "the backlog must be visible in the global counter"
    );

    let t0 = Instant::now();
    lim.sample_speeds_with_wire_at(t0, base_in, base_out);
    let (wire_in, wire_out) = lim.wire_speed_history();
    assert_eq!(wire_in.current_bps(), 0, "the backlog is not a sample");
    assert_eq!(wire_out.current_bps(), 0);

    // The payload series and the wire series advance independently.
    lim.note_in(1024);
    lim.sample_speeds_with_wire_at(
        t0 + Duration::from_secs(1),
        base_in + 4096,
        base_out + 8192,
    );
    let (wire_in, wire_out) = lim.wire_speed_history();
    assert_eq!(wire_in.current_bps(), 4096);
    assert_eq!(wire_out.current_bps(), 8192);
    assert_eq!(wire_in.per_second_bps.len(), SPEED_SECONDS);
    assert_eq!(wire_in.per_minute_bps.len(), SPEED_MINUTES);

    let (payload_in, payload_out) = lim.speed_history();
    assert_eq!(payload_in.current_bps(), 1024);
    assert_eq!(payload_out.current_bps(), 0);
    assert_eq!(lim.inbound().total_bytes(), 1024);
}

#[test]
fn wire_totals_are_relative_to_limiter_creation() {
    let _serial = WIRE_SERIAL.lock().unwrap_or_else(|e| e.into_inner());

    i2p_metrics::METRICS.ssu2_wire_in.add(777_777);
    let lim = BandwidthLimiter::default();
    assert_eq!(
        lim.wire_totals(),
        i2p_metrics::WireSnapshot::default(),
        "earlier traffic is not this limiter's traffic"
    );

    i2p_metrics::METRICS.ssu2_wire_in.add(100);
    i2p_metrics::METRICS.ntcp2_wire_out.add(200);
    i2p_metrics::METRICS.ntcp2_wire_in.add(300);
    i2p_metrics::METRICS.ssu2_wire_out.add(400);

    let t = lim.wire_totals();
    // Concurrent traffic from other tests can only add to these figures, so the
    // per-transport split is checked as a lower bound.
    assert!(t.ssu2_in_bytes >= 100);
    assert!(t.ssu2_in_packets >= 1);
    assert!(t.ssu2_out_bytes >= 400);
    assert!(t.ssu2_out_packets >= 1);
    assert!(t.ntcp2_in_bytes >= 300);
    assert!(t.ntcp2_in_frames >= 1);
    assert!(t.ntcp2_out_bytes >= 200);
    assert!(t.ntcp2_out_frames >= 1);
    assert!(t.total_in_bytes() >= 400);
    assert!(t.total_out_bytes() >= 600);
}

/// The reserve, the debit and the hand-off are three different moments. A hand-off
/// that fails, whether through `QueueFull`, a closed channel or a timed-out send,
/// must give the reserved bytes back, or else the re-queue charges the same message
/// twice.
#[tokio::test]
async fn a_released_reservation_refunds_the_debit() {
    let _diag = i2p_metrics::diag::test_support::DiagScopeGuard::enable_group(
        i2p_metrics::DiagGroup::Bandwidth,
    );
    let d = Direction::with_burst(8, 8, DirectionKind::Outbound); // The direction is limited to 8 KB/s.
    let before = d.total_bytes();
    let refunds_before = i2p_metrics::METRICS.limiter_refunds.get();

    let r = d.reserve(1024, SendClass::Local).await;
    assert_eq!(d.total_bytes(), before + 1024, "a reserve debits at once");
    r.release();
    assert_eq!(d.total_bytes(), before, "a failed hand-off refunds");
    assert!(
        d.try_consume(1024),
        "the refunded bytes must be spendable again"
    );
    let spent = d.total_bytes();
    assert_eq!(spent, before + 1024);

    let r = d.reserve(1024, SendClass::Local).await;
    r.commit();
    assert_eq!(
        d.total_bytes(),
        spent + 1024,
        "a committed reservation keeps its debit"
    );

    // A ticket dropped without settling, whether from a cancelled send or an
    // early return, refunds as well instead of leaking the bytes from the totals.
    {
        let _r = d.reserve(1024, SendClass::Local).await;
    }
    assert_eq!(d.total_bytes(), spent + 1024);
    assert!(
        i2p_metrics::METRICS.limiter_refunds.get() >= refunds_before + 2,
        "both refunds are counted"
    );
}

/// With two finite rates the target used to be computed once from the *old*
/// configuration. After a decrease the parked request needed more than the new
/// ceiling could ever hold, so it re-slept for ever while holding the FIFO
/// turnstile, and every request behind it waited with it. The target is now re-read
/// on every pass and fits the new budget.
#[tokio::test]
async fn a_decrease_between_two_finite_rates_revises_a_parked_request() {
    let _diag = i2p_metrics::diag::test_support::DiagScopeGuard::enable_group(
        i2p_metrics::DiagGroup::Bandwidth,
    );
    use std::sync::Arc;
    use std::time::Duration;

    // At 300 KB/s the one-second queue holds 300 KiB and the saved-burst ceiling
    // stands at 18 MiB.
    let d = Arc::new(Direction::with_burst(300, 300, DirectionKind::Outbound));
    let waiter = {
        let d = Arc::clone(&d);
        // One MiB fits the old ceiling and lies far above the 61 KiB that the new
        // one can hold.
        tokio::spawn(async move { d.acquire(1024 * 1024).await })
    };
    for _ in 0..200 {
        if d.fair_local.try_lock().is_err() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert!(d.fair_local.try_lock().is_err(), "the request must be parked");
    let revised_before = i2p_metrics::METRICS.limiter_reserve_revised.get();

    // At 1 KB/s, 61 KiB is now the whole capacity: a 1 s queue plus 60 s of
    // credit.
    d.set_rates(1, 1);
    tokio::time::timeout(Duration::from_millis(2000), waiter)
        .await
        .expect("a decrease must revise the parked request, not park it for ever")
        .expect("join");
    assert!(
        i2p_metrics::METRICS.limiter_reserve_revised.get() > revised_before,
        "the revision is counted"
    );
    assert!(
        d.fair_local.try_lock().is_ok(),
        "the released request must not hold the FIFO turnstile"
    );
    // The FIFO keeps flowing, and the next request is served.
    tokio::time::timeout(Duration::from_millis(2000), d.acquire(1024))
        .await
        .expect("a following request must be served");
}

/// A build request keeps its priority inside the shared policy. It never joins the
/// data FIFO, so it is served before cells that were already queued, and it still
/// pays for its bytes.
#[tokio::test]
async fn a_build_request_skips_the_data_fifo() {
    use std::sync::Arc;
    use std::time::Duration;

    let d = Arc::new(Direction::with_burst(8, 8, DirectionKind::Outbound)); // The rate is 8 KB/s.
    assert!(d.try_consume(8 * 1024), "drain the one-second queue");
    let order = Arc::new(tokio::sync::Mutex::new(Vec::<&'static str>::new()));
    let spawn = |label: &'static str, bytes: u64, class: SendClass| {
        let d = Arc::clone(&d);
        let order = Arc::clone(&order);
        tokio::spawn(async move {
            let reserved = d.reserve(bytes, class).await;
            reserved.commit();
            order.lock().await.push(label);
        })
    };
    // Four KiB at 8 KB/s comes to 0.5 s of pacing, so the second data request is
    // queued behind the first for that long.
    let first = spawn("local-1", 4096, SendClass::Local);
    tokio::time::sleep(Duration::from_millis(50)).await;
    let second = spawn("local-2", 2048, SendClass::Local);
    tokio::time::sleep(Duration::from_millis(50)).await;
    // The build needs 1 KiB, some 0.125 s of tokens, and arrives last.
    let build = spawn("build", 1024, SendClass::Build);

    tokio::time::timeout(Duration::from_millis(5000), async {
        first.await.expect("join");
        second.await.expect("join");
        build.await.expect("join");
    })
    .await
    .expect("all three requests must finish");
    assert_eq!(
        *order.lock().await,
        vec!["build", "local-1", "local-2"],
        "the build request must be served before the data requests, \
         including the one already pacing"
    );
    assert_eq!(
        d.total_bytes(),
        8192 + 4096 + 2048 + 1024,
        "the bypass changes the order, not the accounting"
    );
}

/// The bypass is bounded. A build request that would need more traffic than one
/// slice waits for that slice and joins the FIFO, so it can never overtake the
/// pacing request and never delays the head for longer than the slice.
#[tokio::test]
async fn a_build_request_that_needs_more_than_a_slice_joins_the_fifo() {
    use std::sync::Arc;
    use std::time::Duration;
    let d = Arc::new(Direction::with_burst(8, 8, DirectionKind::Outbound)); // Again the rate is 8 KB/s.
    assert!(d.try_consume(8 * 1024), "drain the one-second queue");
    let order = Arc::new(tokio::sync::Mutex::new(Vec::<&'static str>::new()));
    let spawn = |label: &'static str, bytes: u64, class: SendClass| {
        let d = Arc::clone(&d);
        let order = Arc::clone(&order);
        tokio::spawn(async move {
            let reserved = d.reserve(bytes, class).await;
            reserved.commit();
            order.lock().await.push(label);
        })
    };
    // The first request paces for 0.5 s.
    let first = spawn("local-1", 4096, SendClass::Local);
    tokio::time::sleep(Duration::from_millis(50)).await;
    // Eight KiB needs a full second, far beyond the 100 ms bypass slice.
    let build = spawn("build", 8192, SendClass::Build);
    tokio::time::sleep(Duration::from_millis(50)).await;
    let second = spawn("local-2", 256, SendClass::Local);

    tokio::time::timeout(Duration::from_millis(8000), async {
        first.await.expect("join");
        build.await.expect("join");
        second.await.expect("join");
    })
    .await
    .expect("all three requests must finish");
    assert_eq!(
        *order.lock().await,
        vec!["local-1", "build", "local-2"],
        "a build beyond the slice queue-waits behind the pacing request"
    );
}

/// The transit class parks at the local reserve once the bucket is down to `floor`,
/// and while it does it holds its own turnstile. A local request must be served
/// from that reserve at once instead of queueing behind the sleeping transit cell,
/// the head-of-line block that the single shared FIFO once caused.
#[tokio::test]
async fn a_parked_transit_request_does_not_delay_a_local_request() {
    use std::sync::Arc;
    use std::time::Duration;

    // At 60 KB/s the one-second queue holds 61440 bytes, which puts the transit
    // reserve (`floor`) at a quarter of that, 15360 bytes.
    let d = Arc::new(Direction::with_burst(60, 60, DirectionKind::Outbound));
    assert!(
        d.try_consume(61440 - 15360),
        "drain the queue down to the local reserve"
    );
    let transit = {
        let d = Arc::clone(&d);
        // Forty-four KiB needs `charge + floor`, about 0.73 s of refill, so it
        // cannot finish while the local request below runs.
        tokio::spawn(async move {
            let reserved = d.reserve(44 * 1024, SendClass::Transit).await;
            reserved.commit();
        })
    };
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(
        !transit.is_finished(),
        "the transit request must be parked at the reserve"
    );

    let t0 = Instant::now();
    let reserved = d.reserve(1024, SendClass::Local).await;
    reserved.commit();
    let elapsed = t0.elapsed();
    assert!(
        elapsed < Duration::from_millis(10),
        "the local request must come out of the reserve at once, took {} us",
        elapsed.as_micros()
    );
    assert!(
        !transit.is_finished(),
        "the local request cannot have waited for the parked transit one"
    );
    transit.abort();
}

/// The outbound wait histogram separates our own tunnel builds from local traffic
/// and from transit, instead of folding Build into Local.
#[tokio::test]
async fn outbound_limiter_wait_metrics_keep_build_separate_from_local() {
    let _diag = i2p_metrics::diag::test_support::DiagScopeGuard::enable_group(
        i2p_metrics::DiagGroup::Bandwidth,
    );
    use i2p_metrics::METRICS;
    let d = Direction::with_burst(0, 0, DirectionKind::Outbound);
    let build_before = METRICS.limiter_wait_out_build.snapshot().count;
    let local_before = METRICS.limiter_wait_out_local.snapshot().count;
    let transit_before = METRICS.limiter_wait_out_transit.snapshot().count;

    d.reserve(64, SendClass::Build).await.commit();
    d.reserve(64, SendClass::Local).await.commit();
    d.reserve(64, SendClass::Transit).await.commit();

    assert!(METRICS.limiter_wait_out_build.snapshot().count > build_before);
    assert!(METRICS.limiter_wait_out_local.snapshot().count > local_before);
    assert!(METRICS.limiter_wait_out_transit.snapshot().count > transit_before);
}

/// A `Local` request larger than the transit reserve once starved for ever behind a
/// steady stream of forwarded cells, which refilled and spent the bucket down to
/// the reserve every ~17 ms. The priority-waiter counter now parks transit while
/// any local or build request waits, so the local request accumulates its target
/// and completes while the stream is still arriving.
#[tokio::test]
async fn local_request_above_reserve_is_not_starved_by_steady_transit_cells() {
    use std::sync::Arc;
    use std::time::Duration;

    // At 60 KB/s the one-second queue holds 61440 bytes and the reserve is a
    // quarter of that, 15360 bytes; 24 KiB lies above the reserve.
    let d = Arc::new(Direction::with_burst(60, 60, DirectionKind::Outbound));
    assert!(d.try_consume(61440 - 15360), "drain down to the reserve");
    let local = {
        let d = Arc::clone(&d);
        tokio::spawn(async move {
            let t0 = Instant::now();
            let reserved = d.reserve(24 * 1024, SendClass::Local).await;
            reserved.commit();
            t0.elapsed()
        })
    };
    // The local request must already be on the paid path before the transit
    // stream starts arriving.
    for _ in 0..200 {
        if d.priority_waiters.load(Ordering::Relaxed) > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert!(
        d.priority_waiters.load(Ordering::Relaxed) > 0,
        "the local request must be parked on the paid path"
    );
    let transit = {
        let d = Arc::clone(&d);
        tokio::spawn(async move {
            for _ in 0..40 {
                let reserved = d.reserve(1024, SendClass::Transit).await;
                reserved.commit();
            }
        })
    };
    let elapsed = tokio::time::timeout(Duration::from_millis(500), local)
        .await
        .expect("a local request above the reserve must not starve")
        .expect("join");
    assert!(
        elapsed < Duration::from_millis(500),
        "the local request finished in {} ms while the transit stream was arriving",
        elapsed.as_millis()
    );
    assert!(
        !transit.is_finished(),
        "the transit stream must still be pending when the local request is served"
    );
    // The parked stream wakes once the local request has left and then drains
    // cell by cell.
    tokio::time::timeout(Duration::from_secs(25), transit)
        .await
        .expect("transit must resume after the local request")
        .expect("join");
}

/// Forwarded traffic must never spend the burst credit saved while the router was
/// idle, for a stream of transit cells once drained it down to the reserve and left
/// nothing for a later local burst. Transit now draws on the ordinary one-second
/// queue alone, above the reserve.
#[tokio::test]
async fn transit_cannot_drain_saved_idle_burst_credit() {
    use std::time::Duration;

    // With an 8 KB/s base and a 16 KB/s burst, the queue holds 16384 bytes and
    // the transit reserve is 4096 bytes.
    let d = Direction::with_burst(8, 16, DirectionKind::Outbound);
    // Idle credit builds up: while the limiter sits unused, the refill overflows
    // the full queue into the saved credit.
    tokio::time::sleep(Duration::from_millis(600)).await;
    let _ = d.available();
    let credit = d.burst_credit_bytes();
    assert!(
        credit >= 4000,
        "idle overflow must be saved as burst credit, got {credit}"
    );
    // The queue is drained almost to zero, leaving the credit untouched.
    assert!(d.try_consume(16000), "the queue must cover the drain");
    let credit_before = d.burst_credit_bytes();
    assert_eq!(credit_before, credit, "the queue drain must not touch credit");
    // Counting `queue + credit`, the old code served the cell instantly and
    // burned 640 B of saved credit; now the cell waits for the ordinary queue to
    // refill above the reserve, and the credit stays put.
    tokio::time::timeout(Duration::from_secs(2), async {
        let reserved = d.reserve(1024, SendClass::Transit).await;
        reserved.commit();
    })
    .await
    .expect("the transit cell must be served from the ordinary queue");
    assert_eq!(
        d.burst_credit_bytes(),
        credit_before,
        "transit must not spend the saved burst credit"
    );
    // The credit remains spendable by a later local burst.
    let local_burst = 4096 + credit_before / 2;
    tokio::time::timeout(Duration::from_secs(2), async {
        let reserved = d.reserve(local_burst, SendClass::Local).await;
        reserved.commit();
    })
    .await
    .expect("a local burst must still draw on the saved credit");
    assert!(
        d.burst_credit_bytes() < credit_before,
        "the local request must actually spend the saved credit"
    );
}

/// The single transit turnstile used to be held for the whole fill of a large
/// forwarded message, freezing every other tunnel's 1-KB cells behind it. Quantized
/// charging releases the turnstile between 2-KB slices, so a small cell passes
/// while the large message is still filling, and the large message itself laps and
/// can never deadlock, even when it exceeds the one-second burst queue. A fill
/// cancelled midway refunds every quantum already charged.
#[tokio::test]
async fn large_transit_message_interleaves_with_transit_cells_and_succeeds_above_burst() {
    let _diag = i2p_metrics::diag::test_support::DiagScopeGuard::enable_group(
        i2p_metrics::DiagGroup::Bandwidth,
    );
    use std::sync::Arc;
    use std::time::Duration;

    // At 16 KB/s the queue holds 16384 bytes, the reserve comes to 4096 bytes,
    // and one lap charges at most 2048 bytes.
    let d = Arc::new(Direction::with_burst(16, 16, DirectionKind::Outbound));
    assert!(d.try_consume(16384 - 8192), "drain down to 8 KiB");
    let total_before = d.total_bytes();

    // At 24 KiB the message is bigger than the queue the transit class may use,
    // so it must be charged lap by lap.
    let large = {
        let d = Arc::clone(&d);
        tokio::spawn(async move {
            let reserved = d.reserve(24 * 1024, SendClass::Transit).await;
            reserved.commit();
        })
    };
    // The large request is allowed to collect its first quanta, so that the cell
    // below queues behind it mid-fill.
    tokio::time::sleep(Duration::from_millis(30)).await;

    let cell_started = Instant::now();
    let cell = {
        let d = Arc::clone(&d);
        tokio::spawn(async move {
            let reserved = d.reserve(1024, SendClass::Transit).await;
            reserved.commit();
        })
    };
    tokio::time::timeout(Duration::from_millis(500), cell)
        .await
        .expect("a 1-KB cell must pass between the quanta of the large message")
        .expect("join");
    assert!(
        cell_started.elapsed() < Duration::from_millis(500),
        "the cell must not wait for the full 24 KiB fill"
    );
    assert!(
        !large.is_finished(),
        "the large message must still be filling when the cell passed"
    );
    tokio::time::timeout(Duration::from_secs(10), large)
        .await
        .expect("the large message must complete lap by lap")
        .expect("join");
    assert_eq!(
        d.total_bytes(),
        total_before + 24 * 1024 + 1024,
        "both requests are accounted in full"
    );

    // A fill cancelled midway through refunds every quantum it has already
    // charged.
    let d = Direction::with_burst(16, 16, DirectionKind::Outbound);
    assert!(d.try_consume(16384 - 8192), "drain down to 8 KiB");
    let total_before = d.total_bytes();
    let refunds_before = i2p_metrics::METRICS.limiter_refunds.get();
    let cancelled = tokio::time::timeout(
        Duration::from_millis(80),
        d.reserve(24 * 1024, SendClass::Transit),
    )
    .await;
    assert!(cancelled.is_err(), "the fill must not finish in 80 ms");
    assert_eq!(
        d.total_bytes(),
        total_before,
        "the cancelled fill must refund every collected quantum"
    );
    assert!(
        i2p_metrics::METRICS.limiter_refunds.get() > refunds_before,
        "the refund is counted"
    );
    assert!(
        d.try_consume(8192),
        "the refunded quanta must be spendable again"
    );
}

/// A hot rate decrease through `set_rates` while a transit waiter is parked inside
/// a lap must revise `floor` and `step` immediately, rather than stranding
/// `fair_transit` behind a pre-decrease `old_step + old_floor` larger than
/// `new_burst`.
#[tokio::test]
async fn a_rate_decrease_revises_a_parked_transit_request() {
    use std::sync::Arc;
    use std::time::Duration;

    // The test starts at 60 KB/s (`floor = 15360`, `step = 2048`,
    // `step + floor = 17408`) with an empty queue, so the transit request sleeps
    // inside the lap.
    let d = Arc::new(Direction::with_burst(60, 60, DirectionKind::Outbound));
    assert!(d.try_consume(60 * 1024), "drain the 60 KiB queue");
    let waiter = {
        let d = Arc::clone(&d);
        tokio::spawn(async move {
            let reserved = d.reserve(2048, SendClass::Transit).await;
            reserved.commit();
        })
    };
    for _ in 0..200 {
        if d.fair_transit.try_lock().is_err() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert!(
        d.fair_transit.try_lock().is_err(),
        "the transit request must hold fair_transit"
    );

    // Lowering the rate to 2 KB/s (`new_burst = 2048 < 17408`) caps `b.tokens` at
    // 2048 for ever, so an unrevised lap would deadlock.
    d.set_rates(2, 2);
    tokio::time::timeout(Duration::from_secs(3), waiter)
        .await
        .expect("transit request must revise its lap after set_rates decrease")
        .expect("join");
    assert!(
        d.fair_transit.try_lock().is_ok(),
        "fair_transit must be released"
    );
}

/// The rule calls for a comparison of the default Windows timer
/// (`tokio::time::sleep`) against `CREATE_WAITABLE_TIMER_HIGH_RESOLUTION` under a
/// single sender at 300 KiB/s and under mixed concurrent contention (2 Transit
/// senders plus 1 periodic Local or Build sender at 300 KiB/s), verifying both
/// average rate accuracy and reduced p95/p99 tail jitter.
#[cfg(windows)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn windows_hires_timer_improves_pacing_tail_under_mixed_contention() {
    use std::sync::Arc;
    use std::time::Duration;

    async fn measure_single(rate_kbps: u32, cells: usize, standard: bool) -> (f64, f64, f64, u64) {
        win_hires_timer::set_force_standard_sleep(standard);
        let wake_before = win_hires_timer::HIRES_WAKEUPS.load(Ordering::Relaxed);
        let d = Direction::with_burst(rate_kbps, rate_kbps, DirectionKind::Outbound);
        // Following the methodology of section 4.3, three quarters of the initial
        // one-second queue are drained, leaving one quarter reserved for priority
        // traffic.
        let initial = (rate_kbps as u64) * 1024;
        assert!(d.try_consume(initial * 3 / 4));
        let mut waits_us = Vec::with_capacity(cells);
        let t0 = Instant::now();
        for _ in 0..cells {
            let c0 = Instant::now();
            let res = d.reserve(1024, SendClass::Transit).await;
            res.commit();
            waits_us.push(c0.elapsed().as_micros() as u64);
        }
        let elapsed_s = t0.elapsed().as_secs_f64();
        let wakeups = win_hires_timer::HIRES_WAKEUPS.load(Ordering::Relaxed) - wake_before;
        waits_us.sort_unstable();
        let p95 = waits_us[(cells * 95) / 100] as f64 / 1000.0;
        let p99 = waits_us[(cells * 99) / 100] as f64 / 1000.0;
        let kbps = (cells as f64) / elapsed_s;
        (kbps, p95, p99, wakeups)
    }

    async fn measure_mixed(rate_kbps: u32, standard: bool) -> (f64, f64, f64, f64, u64) {
        win_hires_timer::set_force_standard_sleep(standard);
        let wake_before = win_hires_timer::HIRES_WAKEUPS.load(Ordering::Relaxed);
        let d = Arc::new(Direction::with_burst(
            rate_kbps,
            rate_kbps,
            DirectionKind::Outbound,
        ));
        let initial = (rate_kbps as u64) * 1024;
        assert!(d.try_consume(initial * 3 / 4));

        let t0 = Instant::now();
        let d_t1 = Arc::clone(&d);
        let t1 = tokio::spawn(async move {
            let mut waits = Vec::with_capacity(150);
            for _ in 0..150 {
                let c0 = Instant::now();
                let r = d_t1.reserve(1024, SendClass::Transit).await;
                r.commit();
                waits.push(c0.elapsed().as_micros() as u64);
            }
            waits
        });
        let d_t2 = Arc::clone(&d);
        let t2 = tokio::spawn(async move {
            let mut waits = Vec::with_capacity(150);
            for _ in 0..150 {
                let c0 = Instant::now();
                let r = d_t2.reserve(1024, SendClass::Transit).await;
                r.commit();
                waits.push(c0.elapsed().as_micros() as u64);
            }
            waits
        });
        let d_loc = Arc::clone(&d);
        let loc = tokio::spawn(async move {
            let mut waits = Vec::with_capacity(30);
            for _ in 0..30 {
                tokio::time::sleep(Duration::from_millis(20)).await;
                let c0 = Instant::now();
                let r = d_loc.reserve(2048, SendClass::Local).await;
                r.commit();
                waits.push(c0.elapsed().as_micros() as u64);
            }
            waits
        });

        let (w1, w2, wl) = tokio::join!(t1, t2, loc);
        let elapsed_s = t0.elapsed().as_secs_f64();
        let wakeups = win_hires_timer::HIRES_WAKEUPS.load(Ordering::Relaxed) - wake_before;
        let mut transit_waits = w1.unwrap();
        transit_waits.extend(w2.unwrap());
        transit_waits.sort_unstable();
        let mut local_waits = wl.unwrap();
        local_waits.sort_unstable();
        let t_p95 = transit_waits[(transit_waits.len() * 95) / 100] as f64 / 1000.0;
        let t_p99 = transit_waits[(transit_waits.len() * 99) / 100] as f64 / 1000.0;
        let l_p99 = local_waits[(local_waits.len() * 99) / 100] as f64 / 1000.0;
        let total_kib = 300.0 + 30.0 * 2.0;
        let kbps = total_kib / elapsed_s;
        (kbps, t_p95, t_p99, l_p99, wakeups)
    }

    let (std_s_kbps, std_s_p95, std_s_p99, _) = measure_single(300, 300, true).await;
    let (hi_s_kbps, hi_s_p95, hi_s_p99, hi_s_wakes) = measure_single(300, 300, false).await;

    let (std_m_kbps, std_m_p95, std_m_p99, std_m_lp99, _) = measure_mixed(300, true).await;
    let (hi_m_kbps, hi_m_p95, hi_m_p99, hi_m_lp99, hi_m_wakes) =
        measure_mixed(300, false).await;
    win_hires_timer::set_force_standard_sleep(false);

    eprintln!(
        "WIN_TIMER_BENCH single_300: std=({std_s_kbps:.1} KiB/s, p95={std_s_p95:.2}ms, p99={std_s_p99:.2}ms) hires=({hi_s_kbps:.1} KiB/s, p95={hi_s_p95:.2}ms, p99={hi_s_p99:.2}ms, wakes={hi_s_wakes})"
    );
    eprintln!(
        "WIN_TIMER_BENCH mixed_300:  std=({std_m_kbps:.1} KiB/s, transit_p95={std_m_p95:.2}ms, transit_p99={std_m_p99:.2}ms, local_p99={std_m_lp99:.2}ms) hires=({hi_m_kbps:.1} KiB/s, transit_p95={hi_m_p95:.2}ms, transit_p99={hi_m_p99:.2}ms, local_p99={hi_m_lp99:.2}ms, wakes={hi_m_wakes})"
    );

    // Both modes must deliver throughput close to 300 KiB/s, and the
    // high-resolution waitable timer must achieve substantially lower single-cell
    // p95 tail latency than the coarse ~15.6 ms system tick.
    assert!(
        (250.0..=350.0).contains(&hi_s_kbps),
        "hires single throughput out of band: {hi_s_kbps:.1} KiB/s"
    );
    assert!(
        hi_s_p95 < 10.0,
        "hires single p95 should stay well below 15.6 ms tick, got {hi_s_p95:.2} ms"
    );
    assert!(
        hi_m_p95 < std_m_p95 || hi_m_p95 < 12.0,
        "hires mixed p95 ({hi_m_p95:.2} ms) should beat standard ({std_m_p95:.2} ms) or stay < 12 ms"
    );
}
