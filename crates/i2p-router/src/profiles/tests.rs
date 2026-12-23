use super::*;

fn pk(seed: u8) -> [u8; 32] {
    [seed; 32]
}

/// `stats()` aggregates the same profile data that tunnel selection uses, and
/// the console's profiling tab reads those totals.
#[tokio::test]
async fn stats_aggregate_live_profiles() {
    let profs = PeerProfiles::default();
    let a = pk(1);
    let b = pk(2);
    profs.connected(&a).await;
    profs.connected(&b).await;
    profs.build_response(&a, 0).await; // This reply records an agreement.
    profs.build_response(&a, 30).await; // This reply records a decline.
    profs.build_response(&b, 0).await; // This reply also records an agreement.
    profs.record_dial_rtt(&a, 100).await;
    profs.record_dial_rtt(&b, 300).await;
    profs.non_replied(&b, 1).await; // A single-hop non-reply contributes a weighted failure of 1.0.
    // The connected count includes only peers with live sessions, not every
    // peer that ever connected.
    let empty = std::collections::HashSet::new();
    let s = profs.stats_with_active(&empty).await;
    assert_eq!(s.connected_peers, 0);
    let mut active = std::collections::HashSet::new();
    active.insert(a);
    active.insert(b);
    let s = profs.stats_with_active(&active).await;
    assert_eq!(s.total_peers, 2);
    assert_eq!(s.connected_peers, 2);
    assert_eq!(s.reliable_peers, 2);
    assert_eq!(s.tunnel_successes, 2);
    assert_eq!(s.tunnel_failures, 2); // The failures are one decline plus a non-reply weighted at 1.0.
    assert!((s.avg_rtt_ms - 200.0).abs() < 0.1);

    // A record of failed dials removes the peer from the reliable count.
    profs.connect_failure(&b).await;
    profs.connect_failure(&b).await;
    let s = profs.stats_with_active(&active).await;
    assert_eq!(s.reliable_peers, 1);
}

/// A peer with only agreements is never bad, while a peer that has declined
/// everything is bad at once. The test-failure penalty is charged against
/// recent behaviour, one point per ten minutes of quiet, so a single bad hour
/// cannot shadow a peer for the rest of the run; the reference implementation
/// does not charge peers for test timeouts at all.
#[test]
fn test_failure_penalty_decays_with_quiet_time() {
    let mut p = PeerProfile {
        tunnel_test_fails: 5,
        last_test_fail_secs: 1_000,
        ..Default::default()
    };
    decay_test_fails(&mut p, 1_000 + 600);
    assert_eq!(p.tunnel_test_fails, 4);
    decay_test_fails(&mut p, 1_000 + 600 * 10);
    assert_eq!(p.tunnel_test_fails, 0, "a quiet hour clears the penalty");
    // A fresh charge begins from one point rather than from a lifetime total.
    p.last_test_fail_secs = 9_000;
    decay_test_fails(&mut p, 9_000);
    p.tunnel_test_fails += 1;
    assert_eq!(p.tunnel_test_fails, 1);
    // A profile with no test failure on record carries no penalty.
    let mut fresh = PeerProfile::default();
    decay_test_fails(&mut fresh, 50_000);
    assert_eq!(fresh.tunnel_test_fails, 0);
}

#[test]
fn is_bad_probabilistic() {
    let mut p = PeerProfile {
        tunnels_agreed: 10,
        ..Default::default()
    };
    let now = 1000;
    for roll in 0..10 {
        assert!(!p.is_bad_roll(now, roll, 1000), "roll {roll}");
    }
    let mut p = PeerProfile {
        tunnels_agreed: 0,
        tunnels_declined: 4,
        last_decline_secs: 0, // The timestamp is zero, so the decline is not recent.
        ..Default::default()
    };
    assert!(!p.is_bad_roll(now, 0, 1000));
    assert!(p.is_bad_roll(now, 1, 1000)); // Here 0 is less than 1 modulo 4, which selects the peer.
                                          // The creation-rate rule makes a peer with
                                          // no build history bad when the global
                                          // success rate is low: in this case 50% is
                                          // below a 60% roll.
    let mut p = PeerProfile::default();
    assert!(p.clone().is_bad_roll(now, 60, 500), "50% rate < 60% roll");
    assert!(p.clone().is_bad_roll(now, 99, 500));
    assert!(!p.clone().is_bad_roll(now, 40, 500), "50% rate ≥ 40% roll");
    assert!(
        !p.is_bad_roll(now, 99, 1000),
        "100% rate never rejects unknowns"
    );
    // A duplicated peer is always considered bad, regardless of its build
    // history.
    let mut dup = PeerProfile {
        duplicated: true,
        tunnels_agreed: 100,
        ..Default::default()
    };
    assert!(dup.is_bad_roll(now, 0, 1000));
}

/// A recent decline marks the peer as bad, and that flag expires after 330
/// seconds.
#[tokio::test]
async fn declined_recently_expires() {
    let profs = PeerProfiles::default();
    let key = pk(1);
    profs.build_response(&key, 30).await;
    assert!(profs.is_bad(&key).await);
    // The timestamp is rewound beyond the interval to expire the flag.
    {
        let mut map = profs.inner.lock().await;
        let p = map.get_mut(&key).unwrap();
        p.last_decline_secs -= DECLINED_RECENTLY_INTERVAL + 10;
        p.tunnels_agreed = 5; // Otherwise the all-declined history would still select the peer probabilistically.
    }
    assert!(!profs.is_bad(&key).await);
}

/// Unreachable peers are bad, and the state expires after 480 seconds.
#[tokio::test]
async fn unreachable_expires() {
    let profs = PeerProfiles::default();
    let key = pk(2);
    profs.set_unreachable(&key, true).await;
    assert!(profs.is_unreachable(&key).await);
    {
        let mut map = profs.inner.lock().await;
        let p = map.get_mut(&key).unwrap();
        p.last_unreachable_secs -= UNREACHABLE_INTERVAL + 10;
    }
    assert!(!profs.is_unreachable(&key).await);
}

/// Two consecutive dial failures mark the peer unreachable, and a successful
/// connection clears both the marker and the failure count.
#[tokio::test]
async fn connect_failures_threshold() {
    let profs = PeerProfiles::default();
    let key = pk(3);
    profs.connect_failure(&key).await;
    assert!(!profs.is_unreachable(&key).await);
    profs.connect_failure(&key).await;
    assert!(profs.is_unreachable(&key).await);
    profs.connected(&key).await;
    assert!(!profs.is_unreachable(&key).await);
    assert!(profs.get(&key).await.has_connected);
}

/// Weighting of non-replies: four single-hop timeouts with no agreements flip
/// the peer to "declined recently" under the reference rule.
#[tokio::test]
async fn non_replied_accumulation() {
    let profs = PeerProfiles::default();
    let key = pk(4);
    for _ in 0..3 {
        profs.non_replied(&key, 1).await;
    }
    // Three is not yet greater than three, so no decline flip occurs yet;
    // because the bad-peer verdict itself becomes probabilistic once
    // `non_replied` reaches 1, the assertion examines the stored state
    // instead.
    let p = profs.get(&key).await;
    assert_eq!(p.tunnels_non_replied, 3.0);
    assert_eq!(p.last_decline_secs, 0);
    profs.non_replied(&key, 1).await;
    // Four is greater than three, flipping the decline timestamp and making
    // the peer deterministically bad.
    assert!(profs.is_bad(&key).await);
    // A two-hop tunnel weighs 0.5 for each non-reply.
    let key2 = pk(5);
    for _ in 0..8 {
        profs.non_replied(&key2, 2).await;
    }
    assert!(profs.get(&key2).await.tunnels_non_replied >= 4.0);
}

/// A hop that agrees to some builds while silently ignoring others must lose
/// its selection share: `TunnelNonReplied` weighs like a decline in
/// `is_bad_roll` (in live51, 35 022 outbound builds were pruned without an
/// answer).
#[test]
fn silent_build_timeouts_reduce_selection_share() {
    let now = 1_000_000u64;
    let mut slow = PeerProfile {
        tunnels_agreed: 3,
        tunnels_non_replied: 3.0,
        ..PeerProfile::default()
    };
    // The total is 3 agreements plus 3 non-replies, or 6, so rolls 4 and 5
    // modulo 6 skip the peer.
    assert!(!slow.is_bad_roll(now, 2, 1000));
    assert!(slow.is_bad_roll(now, 4, 1000));
    // A peer without silent timeouts accepts the same roll.
    let mut healthy = PeerProfile {
        tunnels_agreed: 6,
        ..PeerProfile::default()
    };
    assert!(!healthy.is_bad_roll(now, 4, 1000));
}

/// Bandwidth class ranks follow the advertised class ordering from `K`
/// through `X`.
#[test]
fn bw_class_ordering() {
    assert_eq!(bw_class_rank('\0'), 0);
    assert!(bw_class_rank('K') < bw_class_rank('O'));
    assert!(bw_class_rank('O') < bw_class_rank('P'));
    assert!(bw_class_rank('P') < bw_class_rank('X'));
}

/// `observe_caps` retains the highest bandwidth class and the floodfill flag,
/// while byte accounting contributes to the capacity value.
#[tokio::test]
async fn record_bytes_and_caps() {
    let profs = PeerProfiles::default();
    let key = pk(6);
    profs.observe_caps(&key, "PRf").await;
    let p = profs.get(&key).await;
    assert_eq!(p.bw_class, 'P');
    assert!(p.is_floodfill_peer);
    // A lower class never downgrades the stored class.
    profs.observe_caps(&key, "K").await;
    assert_eq!(profs.get(&key).await.bw_class, 'P');
    profs.record_bytes_sent(&key, 1000).await;
    profs.record_bytes_received_try(&key, 500);
    // The non-blocking path used by `send_i2np` accounts the bytes as well,
    // since the lock is never contended in this test.
    profs.record_bytes_sent_try(&key, 250);
    let p = profs.get(&key).await;
    assert_eq!(p.bytes_sent, 1250);
    assert_eq!(p.bytes_received, 500);
    assert!(p.last_send_success_secs > 0);
    assert!(p.last_heard_from_secs > 0);
    // With no build history the capacity begins at the `GROWTH_FACTOR`
    // baseline of 5, loses the new-profile penalty of 4 because the profile
    // has just been created, and gains the recent-send-success bonus of 2,
    // leaving 3.
    let cap = p.capacity_value(now_secs());
    assert!((cap - 3.0).abs() < 1.0, "Java capacity baseline, got {cap}");

    // A fresh RouterInfo that omits `G` clears the `rejected_all` congestion flag
    // that had been latched earlier.
    profs.observe_caps(&key, "PRG").await;
    assert!(profs.get(&key).await.rejected_all);
    profs.observe_caps(&key, "PR").await;
    assert!(
        !profs.get(&key).await.rejected_all,
        "fresh caps without G must clear stale rejected_all"
    );
}

/// The batched selection snapshot reproduces the results of the per-peer
/// queries it replaced and learns advertised caps in the same pass.
#[tokio::test]
async fn selection_snapshot_matches_per_peer_queries() {
    let profs = PeerProfiles::default();
    let good = pk(20);
    let quiet = pk(21);
    let high = pk(22);
    let dup = pk(23);
    // The good peer has a solid build history and traffic and is never bad.
    profs.record_bytes_sent(&good, 10_000).await;
    profs.connected(&good).await;
    for _ in 0..5 {
        profs.build_response(&good, 0).await;
    }
    // The high peer advertises class `O` (256 KBps) and is not bad either.
    for _ in 0..5 {
        profs.build_response(&high, 0).await;
    }
    // The duplicated peer presented a mismatched published address and is
    // therefore permanently bad.
    profs.mark_duplicated(&dup).await;
    // The refused peer declined one build and is temporarily bad only.
    let refused = pk(24);
    profs.build_response(&refused, 30).await;

    let batch: Vec<(&[u8; 32], &str)> = vec![
        (&good, "K"),
        (&quiet, "M"),
        (&high, "O"),
        (&dup, "X"),
        (&refused, "M"),
    ];
    let snap = profs.selection_snapshot(&batch).await;
    assert_eq!(snap.len(), 5);
    assert!(!snap[&good].bad);
    assert!(!snap[&quiet].bad, "no history is not bad at a 100 % build rate");
    assert!(snap[&dup].bad, "a duplicated peer is always bad");
    assert!(
        !snap[&dup].soft_bad,
        "a permanent verdict is never a last-resort candidate"
    );
    assert!(snap[&refused].bad, "a declined build marks the peer bad");
    assert!(
        snap[&refused].soft_bad,
        "the decline is temporary and usable as a last resort"
    );
    assert!(!snap[&good].soft_bad);
    assert!(
        snap[&dup].high_bandwidth,
        "caps are learned even for bad peers"
    );
    assert!(snap[&high].high_bandwidth);
    assert!(!snap[&good].high_bandwidth);
    // Caps are stored in the profiles exactly as `observe_caps` would store
    // them.
    assert_eq!(profs.get(&high).await.bw_class, 'O');
    assert_eq!(profs.get(&quiet).await.bw_class, 'M');
    // The per-peer queries then agree with the batched snapshot.
    assert_eq!(profs.is_bad(&dup).await, snap[&dup].bad);
    assert_eq!(profs.is_bad(&good).await, snap[&good].bad);
    assert_eq!(
        profs.get(&high).await.is_high_bandwidth_class(),
        snap[&high].high_bandwidth
    );
}

/// Dial RTT EWMA and the speed value derived from it.
#[tokio::test]
async fn dial_rtt_ewma() {
    let profs = PeerProfiles::default();
    let key = pk(7);
    profs.record_dial_rtt(&key, 100).await;
    assert_eq!(profs.get(&key).await.dial_rtt_ms, 100.0);
    profs.record_dial_rtt(&key, 200).await;
    let rtt = profs.get(&key).await.dial_rtt_ms;
    assert!(
        (rtt - 130.0).abs() < 0.01,
        "EWMA 0.7*100+0.3*200 = 130, got {rtt}"
    );
}

/// The tunnel-test share of the RTT is the forwarding signal, so it dominates
/// `speed_value`, raises the peer into the organizer's first tier, and survives a
/// profile snapshot round trip, while an old file lacking the field loads it as
/// unknown.
#[tokio::test]
async fn tunnel_hop_rtt_ranks_speed_and_persists() {
    let profs = PeerProfiles::default();
    let fast = pk(30);
    let slow = pk(31);
    for key in [fast, slow] {
        profs.connected(&key).await;
        profs.record_dial_rtt(&key, 120).await;
    }
    profs.record_tunnel_hop_rtt(&[fast], 80.0).await;
    profs.record_tunnel_hop_rtt(&[slow], 450.0).await;

    let f = profs.get(&fast).await;
    let s = profs.get(&slow).await;
    assert_eq!(f.tunnel_hop_rtt_ms, 80.0);
    // The effective RTT is 0.7 * 80 + 0.3 * 120, or 92 milliseconds.
    assert!(
        (f.speed_value() - 1000.0 / 92.0).abs() < 0.01,
        "weighted speed {}",
        f.speed_value()
    );
    assert!(f.speed_value() > s.speed_value());

    // A single call refreshes every hop along the tested path while holding
    // one lock.
    profs.record_tunnel_hop_rtt(&[fast, slow], 200.0).await;
    assert!((profs.get(&fast).await.tunnel_hop_rtt_ms - 110.0).abs() < 0.01);
    assert!((profs.get(&slow).await.tunnel_hop_rtt_ms - 387.5).abs() < 0.01);

    // The fast peer reaches Pass 1, the intersection of fast and
    // well-integrated peers.
    profs.organize().await;
    assert!(profs.is_fast(&fast).await);
    assert!(!profs.is_fast(&slow).await);
    let sel = profs.select_peers(&[slow, fast], 2).await;
    assert_eq!(sel.first(), Some(&fast), "fast peer first: {sel:?}");

    // The snapshot round trip preserves the new field, and an older snapshot
    // without it loads as unknown.
    let snap = ProfileSnapshot::from_profile(&profs.get(&fast).await);
    let json = serde_json::to_value(&snap).expect("serialize");
    assert_eq!(json["tunnel_hop_rtt_ms"], serde_json::json!(110.0));
    let back: ProfileSnapshot = serde_json::from_value(json.clone()).expect("round trip");
    assert_eq!(back.tunnel_hop_rtt_ms, 110.0);
    let mut legacy = json;
    legacy
        .as_object_mut()
        .expect("snapshot object")
        .remove("tunnel_hop_rtt_ms");
    let old: ProfileSnapshot = serde_json::from_value(legacy).expect("legacy snapshot");
    assert_eq!(old.tunnel_hop_rtt_ms, 0.0);
}

/// The organizer averages its thresholds over the profiles, and the tiered
/// selection chain prefers fast and well-integrated peers, then high-capacity
/// peers, then any peer that is not bad; recently declining peers are
/// excluded.
#[tokio::test]
async fn organizer_selects_by_tier() {
    let profs = PeerProfiles::default();
    let fast = pk(10);
    let high = pk(11);
    let meh = pk(12);
    let bad = pk(13);

    // The fast peer has a low dial RTT, traffic, and a connection that
    // supplies the integration bonus.
    profs.record_dial_rtt(&fast, 100).await;
    profs.record_bytes_sent(&fast, 100_000).await;
    profs.connected(&fast).await;
    // The high peer advertises class `P` at 512 KBps and has some traffic.
    profs.observe_caps(&high, "P").await;
    profs.record_bytes_sent(&high, 50_000).await;
    // The meh peer has no data at all.
    profs.record_bytes_sent(&meh, 0).await;
    // The bad peer recently declined a build request.
    profs.build_response(&bad, 30).await;

    let th = profs.organize().await;
    assert!(th.speed > 0.0);

    assert!(profs.is_fast(&fast).await);
    assert!(profs.is_high_capacity(&high).await);

    let sel = profs.select_peers(&[meh, bad, high, fast], 3).await;
    assert_eq!(sel.len(), 3);
    assert!(!sel.contains(&bad), "declining peer must be excluded");
    assert_eq!(sel[0], fast, "fast peer first: {sel:?}");
    assert!(sel.contains(&high) && sel.contains(&meh));

    // Asking for more peers than the candidate list contains yields only the
    // acceptable peers.
    let sel = profs.select_peers(&[bad], 2).await;
    assert!(sel.is_empty(), "only the bad peer was offered");
}

/// The capacity rate windows: accepts are stretched to an hourly estimate,
/// rejections attenuate accepts, failures dominate, and the `G` reject-all
/// cap zeroes the result.
#[tokio::test]
async fn java_capacity_calculator_windows() {
    let now = now_secs();

    // For an accepted-heavy peer with 20 accepts in the last minute and a
    // profile older than the 2-hour new-profile window, each window scales
    // its raw event count to the hour: `c10m = 20 * 6 + 5 = 125`, `c60m = 20 + 5 = 25`,
    // and `c1d = 20 / 24 + 5`, about 5.8, giving `0.4 * 125 + 0.5 * 25 + 0.1 * 5.8`,
    // about 63.1.
    let mut p = PeerProfile {
        first_seen_secs: now - 3 * 60 * 60,
        last_access_secs: now,
        ..Default::default()
    };
    for _ in 0..20 {
        p.build_events.push_back((now - 60, BuildOutcome::Accepted));
    }
    let cap = p.capacity_value(now);
    assert!((cap - 63.1).abs() < 1.0, "accepted-heavy capacity {cap}");

    // Rejections attenuate accepts as `A' = A * A/(A + 2R) = 10 * 10 / 30`;
    // then `c10m = 3.33 * 6 + 5`, about 25, `c60m = 3.33 + 5`, about 8.3, and
    // `c1d`, about 5.14, yield roughly 14.7.
    let mut q = PeerProfile {
        first_seen_secs: now - 3 * 60 * 60,
        last_access_secs: now,
        ..Default::default()
    };
    for _ in 0..10 {
        q.build_events.push_back((now - 60, BuildOutcome::Accepted));
    }
    for _ in 0..10 {
        q.build_events.push_back((now - 60, BuildOutcome::Rejected));
    }
    let cap_q = q.capacity_value(now);
    assert!((cap_q - 14.7).abs() < 1.0, "attenuated capacity {cap_q}");

    // Failures dominate the 10-minute estimate, because the `4 * F` penalty
    // plus the baseline is less than 0, and the result short-circuits the
    // blended value to zero.
    let mut r = PeerProfile {
        first_seen_secs: now - 3 * 60 * 60,
        last_access_secs: now,
        ..Default::default()
    };
    for _ in 0..4 {
        r.build_events.push_back((now - 60, BuildOutcome::Failed));
    }
    assert_eq!(
        r.capacity_value(now),
        0.0,
        "failed tunnels zero the estimate"
    );

    // The `G` cap, which rejects all traffic, zeroes the capacity regardless
    // of history.
    let mut g = PeerProfile {
        first_seen_secs: now - 3 * 60 * 60,
        last_access_secs: now,
        ..Default::default()
    };
    for _ in 0..20 {
        g.build_events.push_back((now - 60, BuildOutcome::Accepted));
    }
    g.rejected_all = true;
    assert_eq!(g.capacity_value(now), 0.0, "G cap zeroes the capacity");
}

/// Profiles idle for the persistence interval are dropped, while a recently
/// touched profile survives.
#[tokio::test]
async fn idle_profiles_are_pruned() {
    let profs = PeerProfiles::default();
    let stale = pk(20);
    let fresh = pk(21);
    profs.connected(&stale).await;
    profs.connected(&fresh).await;
    // Every timestamp of the stale profile is backdated beyond the prune
    // interval.
    {
        let mut map = profs.inner.lock().await;
        let p = map.get_mut(&stale).unwrap();
        let old = now_secs() - PROFILE_IDLE_PRUNE_SECS - 60;
        p.first_seen_secs = old;
        p.last_access_secs = old;
        p.last_heard_from_secs = old;
        p.last_send_success_secs = old;
        p.last_decline_secs = 0;
        p.last_unreachable_secs = 0;
    }
    assert_eq!(profs.prune_idle().await, 1);
    assert_eq!(profs.len().await, 1);
    assert_eq!(profs.prune_idle().await, 0, "fresh profile survives");
}

/// The floodfill selection asks for a live verdict on every candidate it may
/// return. An unseen peer must answer "not avoided" without being added, because
/// the old code created the profile, stamped its idle clock, and made `prune_idle`
/// keep it forever.
#[tokio::test]
async fn flood_avoid_now_does_not_create_a_profile() {
    let profs = PeerProfiles::default();
    let unseen = pk(22);
    assert!(!profs.flood_avoid_now(&unseen).await);
    assert_eq!(profs.len().await, 0, "no profile for an unseen peer");
    // A known peer that is unreachable is still reported as avoided.
    profs.set_unreachable(&unseen, true).await;
    assert!(profs.flood_avoid_now(&unseen).await);
    assert_eq!(profs.len().await, 1);
}

/// The profile store is versioned and keyed by RouterHash. A legacy version-1 file,
/// a bare map keyed by the encryption public key, must load as empty instead of
/// attaching someone else's history to a router that merely shares that public key,
/// while a round trip preserves what the current format wrote.
#[tokio::test]
async fn profile_store_is_versioned_and_round_trips() {
    let dir = std::env::temp_dir().join(format!(
        "i2p-profile-store-test-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("profiles.json");

    let profs = PeerProfiles::default();
    let hash = pk(0x5A);
    profs.connected(&hash).await;
    profs.build_response(&hash, 0).await;
    assert_eq!(profs.save_to(&path).await.unwrap(), 1);

    let raw = std::fs::read_to_string(&path).unwrap();
    assert!(
        raw.contains("\"version\":2"),
        "the store must announce its format version: {raw}"
    );

    let loaded = PeerProfiles::default();
    assert_eq!(loaded.load_from(&path).await.unwrap(), 1);
    assert_eq!(loaded.len().await, 1);
    let mut active = std::collections::HashSet::new();
    active.insert(hash);
    assert_eq!(loaded.stats_with_active(&active).await.tunnel_successes, 1);

    // A version-1 file is a bare `{hex: snapshot}` map without the envelope.
    let legacy = dir.join("legacy.json");
    std::fs::write(
        &legacy,
        format!(
            "{{\"{}\": {{\"tunnels_agreed\": 3, \"tunnels_declined\": 1}}}}",
            hex::encode(hash)
        ),
    )
    .unwrap();
    let from_legacy = PeerProfiles::default();
    assert_eq!(
        from_legacy.load_from(&legacy).await.unwrap(),
        0,
        "a public-key keyed store must be ignored"
    );
    assert_eq!(from_legacy.len().await, 0);

    // The next save replaces the legacy file in the current format.
    assert_eq!(from_legacy.save_to(&legacy).await.unwrap(), 0);
    assert!(std::fs::read_to_string(&legacy)
        .unwrap()
        .contains("\"version\":2"));

    std::fs::remove_dir_all(&dir).ok();
}

/// `save_to` must serialize and write outside the async worker, and the file it
/// produces must still load through the ordinary path.
#[test]
fn profile_store_save_runs_on_blocking_pool_and_round_trips() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .expect("test runtime");
    rt.block_on(async {
        let dir = std::env::temp_dir().join(format!(
            "i2p-profile-store-blocking-test-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("profiles.json");
        let profs = PeerProfiles::default();
        let hash = pk(0x5B);
        profs.connected(&hash).await;

        // Occupying the only blocking thread proves that a synchronous save
        // would otherwise execute on the async worker and complete
        // regardless.
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let blocker = tokio::task::spawn_blocking(move || {
            started_tx.send(()).expect("signal blocking thread");
            release_rx.recv().expect("wait for release");
        });
        started_rx.recv().expect("blocking thread started");

        let save_path = path.clone();
        let save_profs = profs.clone();
        let save = tokio::spawn(async move { save_profs.save_to(&save_path).await });
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(
            !save.is_finished(),
            "save_to must wait for a blocking-pool thread"
        );
        release_tx.send(()).expect("release blocking thread");
        blocker.await.expect("blocker completes");
        assert_eq!(save.await.expect("save task").expect("save"), 1);

        let loaded = PeerProfiles::default();
        assert_eq!(loaded.load_from(&path).await.unwrap(), 1);
        assert_eq!(loaded.len().await, 1);
        assert!(loaded.get(&hash).await.has_connected);
        std::fs::remove_dir_all(&dir).ok();
    });
}

/// Read-only lookups (`is_bad`, `is_unreachable`, `select_peers`, and empty-caps
/// `selection_snapshot`) must not insert empty stub profiles into the table.
#[tokio::test]
async fn read_only_profile_queries_do_not_bloat_table() {
    let profs = PeerProfiles::default();
    let unseen1 = pk(0xD1);
    let unseen2 = pk(0xD2);
    let unseen3 = pk(0xD3);

    assert!(!profs.is_unreachable(&unseen1).await);
    assert!(!profs.is_bad(&unseen1).await);
    let _ = profs.select_peers(&[unseen1, unseen2, unseen3], 2).await;
    let _ = profs.selection_snapshot(&[(&unseen1, ""), (&unseen2, "")]).await;
    assert_eq!(
        profs.len().await,
        0,
        "read-only queries must never create empty profiles"
    );
}

/// Batched traffic sync feeds `bytes_sent`, `bytes_received`, sustained
/// `goodput_kbps`, and `backlog_drops` into `PeerProfiles`, lifting fast
/// high-goodput peers above slow or backlogged peers, while `reliable_peers`
/// excludes `G` (reject-all) and chronically test-failing peers.
#[tokio::test]
async fn traffic_batch_sync_ranks_high_goodput_above_backlogged_and_refines_reliable() {
    let profs = PeerProfiles::default();
    let fast_high_gp = pk(0xE1);
    let slow_backlogged = pk(0xE2);
    let congested_g = pk(0xE3);
    let test_flaky = pk(0xE4);

    for p in [fast_high_gp, slow_backlogged, congested_g, test_flaky] {
        profs.connected(&p).await;
        profs.record_dial_rtt(&p, 100).await;
    }
    profs.observe_caps(&congested_g, "XG").await;
    for _ in 0..3 {
        profs.tunnel_test_failed(&test_flaky).await;
    }

    // Equal 100 ms RTT, but `fast_high_gp` moves 1.5 MiB in 10 s (150 KB/s, 0 backlog)
    // while `slow_backlogged` moves 10 KiB in 10 s with 6 backlog drops.
    profs
        .sync_session_traffic_batch(&[
            SessionTrafficDelta {
                peer: fast_high_gp,
                sent_bytes: 1_000_000,
                received_bytes: 536_000,
                elapsed_secs: 10,
                backlogged_drops: 0,
            },
            SessionTrafficDelta {
                peer: slow_backlogged,
                sent_bytes: 5_000,
                received_bytes: 5_000,
                elapsed_secs: 10,
                backlogged_drops: 6,
            },
        ])
        .await;

    let p_fast = profs.get(&fast_high_gp).await;
    let p_slow = profs.get(&slow_backlogged).await;
    assert_eq!(p_fast.bytes_sent, 1_000_000);
    assert_eq!(p_fast.bytes_received, 536_000);
    assert!(
        p_fast.speed_value() > p_slow.speed_value() * 3.0,
        "high-goodput peer ({}) must outscore backlogged peer ({})",
        p_fast.speed_value(),
        p_slow.speed_value()
    );

    let active: std::collections::HashSet<[u8; 32]> =
        [fast_high_gp, slow_backlogged, congested_g, test_flaky]
            .into_iter()
            .collect();
    let stats = profs.stats_with_active(&active).await;
    assert_eq!(stats.connected_peers, 4);
    assert_eq!(
        stats.reliable_peers, 2,
        "G-cap and 3x test-failing zero-agreed peers must not count as reliable"
    );
}
