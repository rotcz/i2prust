use super::*;

fn ctx() -> DestinationContext {
    DestinationContext::new(LocalDestination::generate())
}

/// A destination that never calls `publish_lease_set` must still attach its
/// **current** live leases to every New Session it sends, since a replaced inbound
/// tunnel has to be advertised on the next New Session rather than waiting for a
/// network database publication that may never come at all.
#[test]
fn new_session_attaches_the_current_live_leases() {
    let now = now_secs();
    let mut alice = ctx();
    let first = Lease2::new([0x11u8; 32], 11, (now + 600) as u32);
    assert!(alice.update_our_live_leases(&[first], now));
    assert!(alice.ensure_leaseset_for_attach(now));
    let attached = LeaseSet2::parse_and_verify(alice.current_lease_set().expect("attachable set"))
        .expect("signed set");
    assert_eq!(attached.leases, vec![first]);

    // The inbound tunnel behind that lease is replaced in silence; no
    // publication happens anywhere, so only the live set itself can carry the
    // news to the next attempt.
    let second = Lease2::new([0x22u8; 32], 22, (now + 600) as u32);
    assert!(alice.update_our_live_leases(&[second], now));

    // Bob, who plays the peer here, needs a lease set of his own before
    // Alice can address a single message to him.
    let mut bob = ctx();
    let bob_hash = *bob.ident_hash();
    assert!(bob.update_our_leases(
        &[Lease2::new([0x33u8; 32], 33, (now + 600) as u32)],
        now
    ));
    let bob_ls2 = bob.publish_lease_set(now).unwrap().expect("bob publishes");
    alice.update_remote_leaseset(&bob_ls2, now).expect("bob's set");

    // Alice's New Session to Bob carries an attached LeaseSet2 clove, and
    // that clove must already hold the replacement lease, as though the new
    // tunnel had existed all along.
    let plan = alice.plan_outgoing(&bob_hash, &[], now).expect("plan");
    let incoming = bob
        .handle_incoming(&plan.garlic_payload, now)
        .expect("bob decrypts the New Session");
    assert_eq!(incoming.kind, IncomingKind::NewSession);
    let clove = incoming
        .cloves
        .iter()
        .find(|c| c.msg_type == I2npMessageType::DatabaseStore as u8)
        .expect("lease set clove attached");
    let store = DatabaseStore::decode(&clove.payload).expect("store decodes");
    assert_eq!(store.store_type, STORE_TYPE_STANDARD_LEASESET2);
    let parsed = LeaseSet2::parse_and_verify(&store.value).expect("signed set");
    assert_eq!(
        parsed.leases,
        vec![second],
        "the New Session must advertise the live lease, not the first one"
    );
}

/// A destination that does not publish never calls `publish_lease_set`,
/// so the set kept ready for attachment must also be renewed before its
/// own expiry; otherwise every New Session sent after the first ten
/// minutes would carry an expired `LeaseSet2`.
#[test]
fn attachable_leaseset_rotates_before_expiry() {
    let now = now_secs();
    let mut dcx = ctx();
    let lease = Lease2::new([0x11u8; 32], 11, (now + 1200) as u32);
    assert!(dcx.update_our_live_leases(&[lease], now));
    assert!(dcx.ensure_leaseset_for_attach(now));
    let first = dcx.current_lease_set().expect("set built").to_vec();

    // Far from expiry, with its leases unchanged, the set needs nothing; the
    // cached bytes remain as they were signed and no fresh signature is
    // requested.
    assert!(dcx.ensure_leaseset_for_attach(now + 60));
    assert_eq!(dcx.current_lease_set().unwrap(), &first[..]);

    // Inside the publication window the same leases are signed anew, so the
    // rebuilt set carries a fresh timestamp while its tunnels stay the same.
    let lifetime = dcx.leases.lifetime_secs() as u64;
    let rotated_at = now + lifetime - 30;
    assert!(dcx.ensure_leaseset_for_attach(rotated_at));
    let rebuilt = dcx.current_lease_set().expect("set rebuilt").to_vec();
    assert_ne!(rebuilt, first);
    // The set is signed at an instant that lies in the future of this test's
    // wall clock, so it is verified at its own build time rather than at the
    // present moment.
    let parsed =
        LeaseSet2::parse_and_verify_at(&rebuilt, rotated_at).expect("signed set");
    assert_eq!(parsed.published_secs as u64, rotated_at);
    assert_eq!(parsed.leases, vec![lease]);
}

/// A lease that produced no SYN-ACK is passed over on the next pick, and
/// the marks fail open when every lease in the set looks dead. Without
/// this courtesy the picker would return to the same silent newest lease
/// for three RTOs, twenty-seven seconds at a reference RTO of nine
/// seconds, before exploring elsewhere; observations `live145` and
/// `live146` showed a fresh set with `valid>=2` and eleven SYNs that never
/// drew an answer.
#[test]
fn suspect_leases_are_skipped_but_fail_open() {
    use i2p_core::ls2::Lease2;
    let leases = vec![
        Lease2::new([1u8; 32], 0x1111, 1_000),
        Lease2::new([2u8; 32], 0x2222, 2_000),
    ];
    // With nothing marked suspect, both leases remain candidates, each as
    // eligible as the other.
    assert_eq!(selectable_leases(&leases, &[]).len(), 2);
    // With one lease marked suspect, only its untouched companion remains in
    // the candidate list.
    let left = selectable_leases(&leases, &[(0x2222, u64::MAX)]);
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].tunnel_id, 0x1111);
    // With every lease marked suspect the marks fail open, for a send that
    // refuses to choose would be worse than one that tries a doubtful tunnel.
    let all = selectable_leases(&leases, &[(0x1111, u64::MAX), (0x2222, u64::MAX)]);
    assert_eq!(all.len(), 2);
}

/// The outbound tunnel chosen for a `(from,to)` pair is kept in a cache
/// that survives lease-set refreshes, since the affinity concerns *our*
/// path to the peer and not the leases the peer happens to advertise.
/// Dropping it at every refresh, which arrives about every four minutes
/// for a hot destination, would quietly undo the whole mechanism.
#[test]
fn outbound_pin_survives_a_lease_set_refresh() {
    use i2p_core::ls2::Lease2;
    let local = LocalDestination::generate();
    let now = 1_800_000_000u64;
    let remote = LocalDestination::generate();
    let lease = Lease2::new([5u8; 32], 0x1234, (now + 300) as u32);
    let ls2 = remote.build_ls2(&[lease], now as u32, 600).unwrap();

    let mut dcx = DestinationContext::new(local);
    let hash = dcx.update_remote_leaseset(&ls2, now).unwrap();
    assert_eq!(dcx.pinned_out_tunnel(&hash), None);
    dcx.pin_out_tunnel(&hash, 0xABCD);
    assert_eq!(dcx.pinned_out_tunnel(&hash), Some(0xABCD));

    // A newer copy of the same set arrives at the cadence of a hot refresh,
    // with the same tunnels and a later timestamp.
    let lease = Lease2::new([6u8; 32], 0x5678, (now + 400) as u32);
    let fresher = remote.build_ls2(&[lease], (now + 60) as u32, 600).unwrap();
    let hash = dcx.update_remote_leaseset(&fresher, now + 60).unwrap();
    assert_eq!(
        dcx.pinned_out_tunnel(&hash),
        Some(0xABCD),
        "the pin belongs to our side of the path"
    );

    dcx.unpin_out_tunnel(&hash);
    assert_eq!(dcx.pinned_out_tunnel(&hash), None);
}

/// A stream that died without a SYN-ACK must rotate **both** legs of the
/// path, not the remote lease alone, because reusing the same outbound
/// tunnel is what kept a destination broken long after its pins had been
/// set.
#[test]
fn connect_failure_drops_the_outbound_pin() {
    use i2p_core::ls2::Lease2;
    let local = LocalDestination::generate();
    let now = 1_800_000_000u64;
    let remote = LocalDestination::generate();
    let lease = Lease2::new([7u8; 32], 0x4321, (now + 300) as u32);
    let ls2 = remote.build_ls2(&[lease], now as u32, 600).unwrap();

    let mut dcx = DestinationContext::new(local);
    let hash = dcx.update_remote_leaseset(&ls2, now).unwrap();
    dcx.pin_out_tunnel(&hash, 0xBEEF);
    assert_eq!(dcx.pinned_out_tunnel(&hash), Some(0xBEEF));

    // When no lease has been picked yet the pin still has to go, for the
    // outbound tunnel is the one leg of the path that no verification can
    // reach except by starting over.
    assert!(!dcx.note_connect_failure(&hash));
    assert_eq!(dcx.pinned_out_tunnel(&hash), None);

    // With a lease already picked, the failure also marks that lease
    // suspect, and the pin stays cleared so that neither half of the path is
    // trusted twice.
    dcx.pin_out_tunnel(&hash, 0xBEEF);
    {
        let remote = dcx.remote.get_mut(&hash).expect("remote entry");
        assert!(pick_lease(remote, now).is_some(), "a lease to mark");
        assert_eq!(remote.last_picked, Some(0x4321));
    }
    assert!(dcx.note_connect_failure(&hash));
    assert_eq!(dcx.pinned_out_tunnel(&hash), None);
}

/// Setting `I2P_LEASE_SUSPECT_SECS=0` disables only the memory of suspect leases;
/// the rotation of tunnels and pins, and the connect backoff, must still run, for
/// the early return used to switch the whole failure handling off.
#[test]
fn zero_suspect_window_keeps_rotation_and_backoff() {
    use i2p_core::ls2::Lease2;
    let local = LocalDestination::generate();
    let now = 1_800_000_000u64;
    let remote = LocalDestination::generate();
    let lease = Lease2::new([9u8; 32], 0x1111, (now + 300) as u32);
    let ls2 = remote.build_ls2(&[lease], now as u32, 600).unwrap();

    let mut dcx = DestinationContext::new(local);
    let hash = dcx.update_remote_leaseset(&ls2, now).unwrap();
    dcx.pin_out_tunnel(&hash, 0xBEEF);
    {
        let remote = dcx.remote.get_mut(&hash).expect("remote entry");
        assert!(pick_lease(remote, now).is_some(), "a lease to pin");
        assert_eq!(remote.pinned_lease, Some(0x1111));
    }

    assert!(
        !dcx.note_connect_failure_with_window(&hash, 0, now),
        "window 0 applies no lease mark"
    );
    assert_eq!(dcx.pinned_out_tunnel(&hash), None, "dead tunnel must go");
    let remote = dcx.remote.get(&hash).expect("remote entry");
    assert_eq!(remote.pinned_lease, None);
    assert_eq!(remote.connect_failures, 1);
    assert!(remote.blocked_until_secs > now, "backoff still applies");
    assert!(remote.suspect_until.is_empty(), "no lease mark at window 0");
}

/// The failure windows kept for each destination survive a restart,
/// persisted so that a long wait earned before the process ended is not
/// forgotten when the next one begins.
#[test]
fn throttle_snapshot_round_trips_through_restore() {
    use i2p_core::ls2::Lease2;
    let local = LocalDestination::generate();
    let remote = LocalDestination::generate();
    let now = now_secs();
    let lease = Lease2::new([8u8; 32], 0x9999, (now + 300) as u32);
    let ls2 = remote.build_ls2(&[lease], now as u32, 600).unwrap();

    let mut before = DestinationContext::new(LocalDestination::generate());
    let hash = before.update_remote_leaseset(&ls2, now).unwrap();
    before.note_connect_failure(&hash);
    let rows = before.throttle_snapshot();
    assert_eq!(rows.len(), 1, "one blocked destination");
    assert_eq!(rows[0].0, hex::encode(hash));

    // In a fresh process the destination has not yet entered the remote map,
    // so its row waits in `pending_backoff` until the lease set arrives and
    // the stored backoff can be applied.
    let mut after = DestinationContext::new(local);
    after.restore_throttle_snapshot(&rows);
    assert!(
        after.blocked_secs(&hash).is_none(),
        "unknown destination is not blocked yet"
    );
    let hash2 = after.update_remote_leaseset(&ls2, now).unwrap();
    assert_eq!(hash2, hash);
    assert!(
        after.blocked_secs(&hash).is_some(),
        "the restored window applies once the entry exists"
    );
}

#[test]
fn connect_failures_back_off_per_destination() {
    use i2p_core::ls2::Lease2;
    assert_eq!(DestinationContext::connect_backoff_secs(1), 5);
    assert_eq!(DestinationContext::connect_backoff_secs(2), 10);
    assert_eq!(DestinationContext::connect_backoff_secs(3), 20);
    assert_eq!(DestinationContext::connect_backoff_secs(4), 40);
    assert_eq!(DestinationContext::connect_backoff_secs(7), 300);
    assert_eq!(DestinationContext::connect_backoff_secs(99), 300);

    let local = LocalDestination::generate();
    let remote = LocalDestination::generate();
    let lease = Lease2::new([9u8; 32], 0x7777, (now_secs() + 300) as u32);
    let ls2 = remote.build_ls2(&[lease], now_secs() as u32, 600).unwrap();
    let mut dcx = DestinationContext::new(local);
    let hash = dcx.update_remote_leaseset(&ls2, now_secs()).unwrap();

    assert!(dcx.blocked_secs(&hash).is_none(), "fresh destination");
    dcx.note_connect_failure(&hash);
    let first = dcx.blocked_secs(&hash).expect("first window");
    assert!(
        (1..=5).contains(&first),
        "first failure blocks for at most 5 s, got {first}"
    );

    // A second failure inside the window doubles the wait, and the streak
    // keeps growing for as long as failures keep coming.
    dcx.note_connect_failure(&hash);
    let second = dcx.blocked_secs(&hash).expect("second window");
    assert!(second > first, "{second} must exceed {first}");

    // A failure arriving after the window has expired but still inside the
    // quiet grace continues to grow the wait; otherwise a destination that
    // fails every few minutes would sit at the minimum forever.
    {
        let remote = dcx.remote.get_mut(&hash).expect("remote entry");
        remote.blocked_until_secs = now_secs() - 1;
        let before = remote.connect_failures;
        assert!(before >= 2);
    }
    dcx.note_connect_failure(&hash);
    let third = dcx.blocked_secs(&hash).expect("third window");
    assert!(third >= second, "{third} must not shrink below {second}");
}

/// A full quiet window restarts the series, for the old `failures - 1`
/// decay was always undone by the increment that followed it, leaving a
/// destination that had been fine for hours stranded on the 300 s step
/// forever.
#[test]
fn a_quiet_window_restarts_the_backoff_series() {
    use i2p_core::ls2::Lease2;
    let remote = LocalDestination::generate();
    let now = now_secs();
    let lease = Lease2::new([7u8; 32], 0x5151, (now + 300) as u32);
    let ls2 = remote.build_ls2(&[lease], now as u32, 600).unwrap();
    let mut dcx = DestinationContext::new(LocalDestination::generate());
    let hash = dcx.update_remote_leaseset(&ls2, now).unwrap();
    {
        let remote = dcx.remote.get_mut(&hash).expect("remote entry");
        remote.connect_failures = 6;
        // The window has ended and a full quiet period has passed since the last
        // failure, so the series is entitled to begin again.
        remote.blocked_until_secs = now.saturating_sub(
            DestinationContext::CONNECT_BACKOFF_MAX_SECS + 60,
        );
    }
    dcx.note_connect_failure(&hash);
    assert_eq!(
        dcx.remote.get(&hash).expect("remote entry").connect_failures,
        1,
        "a quiet window starts the series over"
    );
    let blocked = dcx.blocked_secs(&hash).expect("one short window");
    assert!(
        blocked <= DestinationContext::CONNECT_BACKOFF_MIN_SECS,
        "not stuck on the 300 s step, got {blocked}"
    );
}

/// A stream that reached the peer clears the streak, for the destination
/// has shown itself reachable, and without this clearing the accumulated
/// wait survived the very recovery that should have ended it.
#[test]
fn a_successful_connect_clears_the_failure_streak() {
    use i2p_core::ls2::Lease2;
    let remote = LocalDestination::generate();
    let now = now_secs();
    let lease = Lease2::new([9u8; 32], 0x7777, (now + 300) as u32);
    let ls2 = remote.build_ls2(&[lease], now as u32, 600).unwrap();
    let mut dcx = DestinationContext::new(LocalDestination::generate());
    let hash = dcx.update_remote_leaseset(&ls2, now).unwrap();

    for _ in 0..3 {
        dcx.note_connect_failure(&hash);
    }
    let blocked = dcx.blocked_secs(&hash).expect("three failures block");
    assert!(blocked >= 15, "third window is 20 s, got {blocked}");
    assert_eq!(dcx.throttle_snapshot().len(), 1);

    dcx.note_connect_success(&hash);
    assert!(dcx.blocked_secs(&hash).is_none(), "the window is gone");
    assert!(
        dcx.throttle_snapshot().is_empty(),
        "a healed streak must not be saved across a restart"
    );

    // The next failure therefore starts a fresh series, with a short first
    // wait, instead of resuming at the top of the old one.
    dcx.note_connect_failure(&hash);
    let after = dcx.blocked_secs(&hash).expect("a fresh window");
    assert!(
        after <= DestinationContext::CONNECT_BACKOFF_MIN_SECS,
        "back to the minimum, got {after}"
    );
}

/// Returns a [`DestinationContext`] that holds one remote lease set,
/// together with that destination's hash and its remote identity, the
/// latter kept for a later refresh of the same destination.
fn ctx_with_remote(now: u64) -> (DestinationContext, [u8; 32], LocalDestination) {
    let remote = LocalDestination::generate();
    let lease = Lease2::new([8u8; 32], 0x8888, (now + 300) as u32);
    let ls2 = remote.build_ls2(&[lease], now as u32, 600).unwrap();
    let mut dcx = DestinationContext::new(LocalDestination::generate());
    let hash = dcx.update_remote_leaseset(&ls2, now).unwrap();
    (dcx, hash, remote)
}

/// Background lease-set walks are admitted separately for each sending context and
/// pool, so a burst of datagrams coalesces onto the walk already in flight while
/// another pool, which is another reply-tunnel context, or another client context
/// keeps an admission of its own.
#[test]
fn background_lookups_coalesce_per_context_and_pool() {
    const WINDOW: u64 = 45_000;
    const NOW: u64 = 1_800_000_000_000;
    let mut dcx = ctx();
    let target = [0x51u8; 32];
    let pool_a = [0xA1u8; 32];
    let pool_b = [0xB2u8; 32];

    assert!(dcx.begin_background_lookup(&target, &pool_a, NOW, WINDOW));
    assert!(
        !dcx.begin_background_lookup(&target, &pool_a, NOW + 100, WINDOW),
        "a second datagram must join the walk, not start one"
    );
    // Another pool is another routing context, since its reply tunnel
    // differs, and the admission follows the pool rather than the target
    // alone.
    assert!(dcx.begin_background_lookup(&target, &pool_b, NOW + 100, WINDOW));
    // Another target opens another walk, even when the pool and the context
    // are unchanged.
    let other = [0x52u8; 32];
    assert!(dcx.begin_background_lookup(&other, &pool_a, NOW + 100, WINDOW));

    // A second client context never shares the first one's admission, for
    // each context keeps its own table of walks.
    let mut other_ctx = ctx();
    assert!(other_ctx.begin_background_lookup(&target, &pool_a, NOW + 100, WINDOW));

    let stats = dcx.lookup_admission_stats();
    assert_eq!(stats.started, 3);
    assert_eq!(stats.coalesced, 1);
    assert_eq!(other_ctx.lookup_admission_stats().started, 1);

    // The walk window bounds the admission, so once that span has elapsed a
    // new step is due and the target is admitted again.
    assert!(dcx.begin_background_lookup(&target, &pool_a, NOW + WINDOW, WINDOW));
    // The store arriving frees the admission at once, so the next send to a
    // resolved destination is not turned away with the news that a walk is
    // already in flight.
    let remote = LocalDestination::generate();
    let ls2 = remote
        .build_ls2(&[Lease2::new([9u8; 32], 9, (NOW / 1000 + 300) as u32)], (NOW / 1000) as u32, 600)
        .unwrap();
    let hash = dcx.update_remote_leaseset(&ls2, NOW / 1000).unwrap();
    assert!(
        dcx.begin_background_lookup(&hash, &pool_a, NOW + 2, WINDOW),
        "a resolved destination can start a fresh walk"
    );

    // A step that reached no floodfill at all is treated as finished at
    // once, and its admission is released without waiting for the window to
    // close.
    let empty_target = [0x53u8; 32];
    assert!(dcx.begin_background_lookup(&empty_target, &pool_a, NOW + 3, WINDOW));
    dcx.end_background_lookup(&empty_target, &pool_a, 0);
    assert!(dcx.begin_background_lookup(&empty_target, &pool_a, NOW + 4, WINDOW));
    // A step that did reach the network keeps its admission for the full
    // window, remembering that somewhere out there a query may still be
    // finding its answer.
    dcx.end_background_lookup(&empty_target, &pool_a, 3);
    assert!(!dcx.begin_background_lookup(&empty_target, &pool_a, NOW + 5, WINDOW));
}

/// The admission table is bounded, so a client that sprays datagrams at unknown
/// destinations cannot grow it without limit. When the table is full of walks still
/// inside their window, a new admission is refused rather than evicting a record
/// whose task may still be running somewhere in the background.
#[test]
fn the_pending_lookup_table_is_bounded() {
    const WINDOW: u64 = 45_000;
    const NOW: u64 = 1_800_000_000_000;
    let mut dcx = ctx();
    let pool = [0xC3u8; 32];
    for i in 0..MAX_PENDING_LOOKUPS {
        let mut target = [0u8; 32];
        target[0] = i as u8;
        target[1] = (i >> 8) as u8;
        assert!(dcx.begin_background_lookup(&target, &pool, NOW + i as u64, WINDOW));
    }
    assert_eq!(dcx.pending_lookups_len(), MAX_PENDING_LOOKUPS);

    // Every admission is still inside its window, so the overflowing request
    // is refused; forgetting one could orphan a walk that may still be
    // running.
    let overflow = [0xEEu8; 32];
    assert!(!dcx.begin_background_lookup(
        &overflow,
        &pool,
        NOW + MAX_PENDING_LOOKUPS as u64,
        WINDOW
    ));
    assert_eq!(dcx.pending_lookups_len(), MAX_PENDING_LOOKUPS);

    // Once the windows have passed, the stale records are reclaimed without
    // ceremony, and the new target is admitted in the space they leave
    // behind.
    assert!(dcx.begin_background_lookup(
        &overflow,
        &pool,
        NOW + WINDOW + MAX_PENDING_LOOKUPS as u64,
        WINDOW
    ));
    assert_eq!(dcx.pending_lookups_len(), 1);
}

/// A destination that answered five seconds ago is plainly alive, and one failed
/// handshake beside it must not close the door on the rest of the page.
#[test]
fn a_recent_success_lifts_the_connect_refusal() {
    let now = now_secs();
    let (mut dcx, hash, _remote) = ctx_with_remote(now);
    {
        let entry = dcx.remote.get_mut(&hash).expect("remote entry");
        entry.connect_failures = 1;
        entry.blocked_until_secs = now + 5;
        entry.last_success_secs = now - 5;
    }
    assert_eq!(
        dcx.should_refuse_connect(&hash, now),
        None,
        "a page that is loading keeps its streams"
    );
}

/// A destination without a recent success, by contrast, keeps the hard
/// stop, the restraint that protects us from the remote site's per-source
/// ban.
#[test]
fn a_stale_success_leaves_the_connect_refusal_in_place() {
    let now = now_secs();
    let (mut dcx, hash, _remote) = ctx_with_remote(now);
    // A success sixty seconds in the past lies outside the grace, and zero
    // means that the destination has never succeeded at all.
    for last_success in [now - 60, 0] {
        let entry = dcx.remote.get_mut(&hash).expect("remote entry");
        entry.connect_failures = 1;
        entry.blocked_until_secs = now + 5;
        entry.last_success_secs = last_success;
        assert_eq!(
            dcx.should_refuse_connect(&hash, now),
            Some(5),
            "last_success={last_success} must not lift the refusal"
        );
    }
}

/// The whole sequence of a parallel page load unfolds here: one connect
/// succeeds, a parallel one fails, and the next resource is still dialled
/// without hesitation.
#[test]
fn a_failure_after_a_success_does_not_refuse_the_next_resource() {
    let (mut dcx, hash, _remote) = ctx_with_remote(now_secs());
    dcx.note_connect_success(&hash);
    dcx.note_connect_failure(&hash);
    // The window is widened here so that what the test exercises is the
    // grace itself and not the slow expiry of the failure record.
    {
        let entry = dcx.remote.get_mut(&hash).expect("remote entry");
        entry.blocked_until_secs = now_secs() + DestinationContext::CONNECT_BACKOFF_MAX_SECS;
    }
    let now = now_secs();
    assert_eq!(
        dcx.should_refuse_connect(&hash, now),
        None,
        "the failure must not cut the page"
    );
    assert!(
        dcx.blocked_secs(&hash).is_some(),
        "the window itself still exists, only the refusal is lifted"
    );
    let later = now + DestinationContext::RECENT_SUCCESS_GRACE_SECS;
    assert!(
        dcx.should_refuse_connect(&hash, later).is_some(),
        "once the success is old the window applies again"
    );
}

/// A lease-set refresh must keep the success grace intact, since the set
/// changes every few minutes and discarding the grace on each new copy
/// would cut a page in the middle of its load.
#[test]
fn a_lease_set_refresh_keeps_the_success_grace() {
    let now = now_secs();
    let (mut dcx, hash, remote) = ctx_with_remote(now);
    dcx.note_connect_success(&hash);
    let before = dcx
        .remote
        .get(&hash)
        .expect("remote entry")
        .last_success_secs;
    assert!(before > 0, "the success is remembered");

    let lease = Lease2::new([0x31u8; 32], 0x3131, (now + 300) as u32);
    let ls2 = remote.build_ls2(&[lease], now as u32, 600).unwrap();
    dcx.update_remote_leaseset(&ls2, now).unwrap();
    assert_eq!(
        dcx.remote.get(&hash).expect("remote entry").last_success_secs,
        before,
        "a refresh is not a connect and must not reset the grace"
    );
}

/// A lease-set refresh is not a use, and dropping `last_used_secs` removed
/// the destination from the proactive refresh set until the next request,
/// which is precisely the request the warm set exists to protect.
#[test]
fn a_lease_set_refresh_keeps_the_destination_hot() {
    let mut ctx = ctx();
    let remote = LocalDestination::generate();
    let now = 1_800_000_000u64;
    let leases = vec![Lease2::new([0x21u8; 32], 7, (now + 600) as u32)];
    let section = (
        remote.identity.crypto_key_type(),
        remote.encryption_public().to_vec(),
    );
    let build = |published: u64| {
        i2p_core::ls2::build_signed_ls2(
            &remote.identity,
            &remote.signing_key,
            published as u32,
            600,
            &leases,
            &[],
            std::slice::from_ref(&section),
        )
        .expect("build LS2")
    };
    let hash = ctx
        .update_remote_leaseset(&build(now), now)
        .expect("adopt");

    ctx.touch_remote(&hash, now + 10);
    assert_eq!(ctx.hot_refresh_due(now + 300, 240, 8), vec![hash]);
    // The refresh answer replaces the stored set with its newer copy, and
    // the destination's last use remains where it was, so the warmth it
    // earned is not undone by the very refresh sent to preserve it.
    let refreshed = ctx
        .update_remote_leaseset(&build(now + 300), now + 300)
        .expect("refresh");
    assert_eq!(refreshed, hash);
    assert_eq!(
        ctx.remote.get(&hash).map(|r| r.last_used_secs),
        Some(now + 10),
        "the refresh keeps the last use"
    );
    // With that last use preserved the destination stays warm, and the next
    // visit at `now + 600` finds the set due for refresh again instead of
    // cold.
    assert_eq!(ctx.hot_refresh_due(now + 600, 240, 8), vec![hash]);
}

/// A lease with only seconds left belongs to a tunnel its gateway has
/// almost certainly dropped already, so the SYN is discarded without a
/// trace; observation `live152` counted 13,129 picks whose minimum
/// remaining life lay between one and four seconds. The picker must
/// therefore prefer the longer-lived lease, and must still fail open when
/// the whole set is on the point of expiring.
#[test]
fn leases_that_are_about_to_expire_are_not_picked() {
    use i2p_core::ls2::Lease2;
    let dest = LocalDestination::generate();
    let now = 1_800_000_000u64;
    let dying = Lease2::new([1u8; 32], 0x1111, (now + 2) as u32);
    let living = Lease2::new([2u8; 32], 0x2222, (now + 300) as u32);
    let ls2 = dest.build_ls2(&[dying, living], now as u32, 600).unwrap();
    let mut remote = RemoteDestination {
        ls2: LeaseSet2::parse(&ls2).unwrap(),
        received_at_secs: now,
        lease_cursor: 0,
        last_picked: None,
        suspect_until: Vec::new(),
        pinned_lease: None,
        refresh_requested_secs: 0,
        confirmed_leases: Vec::new(),
        last_used_secs: 0,
        out_tunnel: None,
        connect_failures: 0,
        blocked_until_secs: 0,
        last_success_secs: 0,
        bound_static_keys: Vec::new(),
    };
    // Both leases are still valid at `now`, yet only one of them has enough
    // life left to be worth a packet.
    assert!(dying.is_valid_at(now));
    for _ in 0..4 {
        let picked = pick_lease(&mut remote, now).expect("a lease");
        assert_eq!(picked.tunnel_id, 0x2222, "the dying lease must not be used");
    }

    // When everything is about to expire the picker still returns a lease and
    // fails open, preferring a doubtful send to the report of no valid lease
    // while the refresh request is still in flight.
    let only_dying = Lease2::new([1u8; 32], 0x3333, (now + 2) as u32);
    let ls2 = dest
        .build_ls2(&[only_dying], now as u32, 600)
        .unwrap();
    let mut remote = RemoteDestination {
        ls2: LeaseSet2::parse(&ls2).unwrap(),
        received_at_secs: now,
        lease_cursor: 0,
        last_picked: None,
        suspect_until: Vec::new(),
        pinned_lease: None,
        refresh_requested_secs: 0,
        confirmed_leases: Vec::new(),
        last_used_secs: 0,
        out_tunnel: None,
        connect_failures: 0,
        blocked_until_secs: 0,
        last_success_secs: 0,
        bound_static_keys: Vec::new(),
    };
    let picked = pick_lease(&mut remote, now).expect("fail open");
    assert_eq!(picked.tunnel_id, 0x3333);
}

/// The knob itself is examined here: its default window, its explicit off
/// switch, and a misspelled value that must not disable anything at all.
#[test]
fn suspect_window_parsing_defaults_and_off_switch() {
    assert_eq!(DestinationContext::parse_suspect_window(None), 90);
    assert_eq!(DestinationContext::parse_suspect_window(Some("0")), 0);
    assert_eq!(DestinationContext::parse_suspect_window(Some("120")), 120);
    assert_eq!(DestinationContext::parse_suspect_window(Some(" 45 ")), 45);
    assert_eq!(
        DestinationContext::parse_suspect_window(Some("abc")),
        90,
        "an unparsable value must keep the default"
    );
}

/// Observation `live142` recorded a set with several valid leases
/// connecting one time in six, at an average of 82 s, while a single-lease
/// set connected on its first try in 815 ms; spreading messages over dead
/// tunnels is a lottery. The first pick must therefore settle on the lease
/// that lives longest, and the following picks must move on rather than
/// repeat it, for observation `live158` saw six valid leases and eleven
/// SYNs that all went to the same newest lease and never drew an answer.
#[test]
fn lease_pick_starts_with_the_newest_and_then_rotates() {
    use i2p_core::ls2::Lease2;
    let leases = vec![
        Lease2::new([1u8; 32], 0x1111, 1_000),
        Lease2::new([2u8; 32], 0x2222, 3_000),
        Lease2::new([3u8; 32], 0x3333, 2_000),
    ];
    // The first attempt lands on the longest-lived lease, whose tunnel seems
    // most likely to still be waiting at the far end.
    assert_eq!(choose_lease(&leases, 0).unwrap().tunnel_id, 0x2222);
    // Subsequent attempts move through every other usable lease in order from
    // newest to oldest, and only then wrap around to the beginning.
    assert_eq!(choose_lease(&leases, 1).unwrap().tunnel_id, 0x3333);
    assert_eq!(choose_lease(&leases, 2).unwrap().tunnel_id, 0x1111);
    assert_eq!(choose_lease(&leases, 3).unwrap().tunnel_id, 0x2222);
    // Leases tied on the same end date keep the order in which the set lists
    // them, so that a tie never collapses the choice onto a single tunnel.
    let tied = vec![
        Lease2::new([4u8; 32], 0x4444, 5_000),
        Lease2::new([5u8; 32], 0x5555, 5_000),
    ];
    assert_eq!(choose_lease(&tied, 0).unwrap().tunnel_id, 0x4444);
    assert_eq!(choose_lease(&tied, 1).unwrap().tunnel_id, 0x5555);
    // With no valid lease in the set there is nothing to pick, and the choice
    // returns none.
    assert!(choose_lease(&[], 0).is_none());
}

/// The client honors the key sections of an LS2, where a key carried by a section
/// wins over the identity key and the presence of an ML-KEM section marks the peer
/// as hybrid.
#[test]
fn ratchet_key_prefers_key_sections() {
    let dest = LocalDestination::generate();
    let section = (5u16, vec![0xBBu8; 32]); // The section identifier 5 marks an ML-KEM-512 hybrid key.
    let ls2_bytes = i2p_core::ls2::build_signed_ls2(
        &dest.identity,
        &dest.signing_key,
        1_800_000_000,
        600,
        &[],
        &[],
        std::slice::from_ref(&section),
    )
    .expect("build LS2");
    let ls2 = LeaseSet2::parse_and_verify_at(&ls2_bytes, 1_800_000_000).expect("verify LS2");
    let (key, pq) = remote_ratchet_key(&ls2).expect("key");
    assert_eq!(key, [0xBBu8; 32], "section key wins over the identity key");
    assert_eq!(
        pq,
        Some(RatchetPqVariant::MlKem512),
        "crypto type 5 selects ML-KEM-512"
    );

    // An LS2 built on a legacy-certificate identity and carrying no usable
    // sections has no ratchet key at all, for reference destinations advertise
    // their keys through sections and an identity of crypto type 0 is filler.
    // The builder now adds the encryption section by itself for X25519
    // identities of types 4 through 7, since the protocol rejects sets with a
    // zero key, so a legacy crypto type is the one remaining way to obtain a
    // set with no sections.
    let plain = LocalDestination::generate_with_crypto_type(0);
    let ls2_bytes = i2p_core::ls2::build_signed_ls2(
        &plain.identity,
        &plain.signing_key,
        1_800_000_000,
        600,
        &[],
        &[],
        &[],
    )
    .expect("build LS2");
    let ls2 = LeaseSet2::parse_and_verify_at(&ls2_bytes, 1_800_000_000).expect("verify LS2");
    assert!(remote_ratchet_key(&ls2).is_none());
}

/// A cached remote set whose leases have all expired is flushed from the
/// tables, so the resolution path can adopt a fresh copy and re-request
/// one when needed; in observation `live21` the set of a well-known site
/// expired at 06:40, and every send kept returning no valid lease until
/// the process was restarted.
#[test]
fn expired_remote_leaseset_is_dropped() {
    let mut ctx = ctx();
    let remote = LocalDestination::generate();
    let now = 1_800_000_000u64;
    let leases = vec![Lease2::new([0x11u8; 32], 7, (now + 600) as u32)];
    // As the reference behaviour requires, the ratchet key travels inside an
    // LS2 key section, where the resolution path can find it beside the
    // identity.
    let section = (
        remote.identity.crypto_key_type(),
        remote.encryption_public().to_vec(),
    );
    let ls2_bytes = i2p_core::ls2::build_signed_ls2(
        &remote.identity,
        &remote.signing_key,
        now as u32,
        600,
        &leases,
        &[],
        std::slice::from_ref(&section),
    )
    .expect("build LS2");
    let hash = ctx.update_remote_leaseset(&ls2_bytes, now).expect("adopt");
    let ls = ctx.remote_leaseset(&hash).expect("cached");
    assert!(ls.leases.iter().any(|l| l.is_valid_at(now + 500)));

    // When the set is flushed, the reverse mapping from its static key goes
    // away with it, leaving no stale address through which an old identity
    // might still be reached.
    let static_key = remote.encryption_public();
    assert_eq!(ctx.peer_destination(&static_key), Some(hash));

    assert!(ctx.drop_remote_leaseset(&hash));
    assert!(ctx.remote_leaseset(&hash).is_none());
    assert_eq!(ctx.peer_destination(&static_key), None);
    assert!(!ctx.drop_remote_leaseset(&hash), "second drop is a no-op");
}

/// A cached set that is still valid yet close to expiry must trigger a
/// refresh rather than being used until its last lease dies; observation
/// `live154` found the canary connecting at an `age_secs=592` out of
/// `expires=599`, a margin too thin to trust.
#[test]
fn cached_leaseset_asks_for_a_refresh_before_it_expires() {
    let mut ctx = ctx();
    let remote = LocalDestination::generate();
    let now = 1_800_000_000u64;
    let leases = vec![Lease2::new([0x11u8; 32], 7, (now + 600) as u32)];
    let section = (
        remote.identity.crypto_key_type(),
        remote.encryption_public().to_vec(),
    );
    let ls2_bytes = i2p_core::ls2::build_signed_ls2(
        &remote.identity,
        &remote.signing_key,
        now as u32,
        600,
        &leases,
        &[],
        std::slice::from_ref(&section),
    )
    .expect("build LS2");
    let hash = ctx.update_remote_leaseset(&ls2_bytes, now).expect("adopt");

    // A freshly adopted set asks for no refresh, for its leases have their
    // full span ahead of them.
    assert!(!ctx.remote_leaseset_needs_refresh(&hash, now));
    // One second past the margin, which lies at 510 because 600 - 90 = 510,
    // a refresh is due, and the set is still served while that refresh is
    // awaited.
    assert!(!ctx.remote_leaseset_needs_refresh(&hash, now + 509));
    assert!(ctx.remote_leaseset_needs_refresh(&hash, now + 511));
    assert!(ctx.remote_leaseset(&hash).is_some());
    // An unknown destination asks for nothing, having no cached set whose age
    // could be judged.
    assert!(!ctx.remote_leaseset_needs_refresh(&[9u8; 32], now));

    // The throttled request fires once and then stays quiet for a minute,
    // however often the send path asks, for a bulk transfer calls this for
    // every message it frames.
    assert!(!ctx.take_refresh_request(&hash, now + 509));
    assert!(ctx.take_refresh_request(&hash, now + 511));
    assert!(!ctx.take_refresh_request(&hash, now + 512));
    assert!(!ctx.take_refresh_request(&hash, now + 570));
    assert!(ctx.take_refresh_request(&hash, now + 572));
    assert!(!ctx.take_refresh_request(&[9u8; 32], now + 600));

    // A peer that keeps embedding the same near-expiry set must not recharge the
    // throttle; `update_remote_leaseset` used to zero `refresh_requested_secs`, so
    // that every inbound packet bought one more `DatabaseLookup`.
    ctx.update_remote_leaseset(&ls2_bytes, now + 573)
        .expect("re-adopt the pushed set");
    assert!(
        !ctx.take_refresh_request(&hash, now + 574),
        "a pushed set must not recharge the refresh throttle"
    );
    assert!(
        ctx.take_refresh_request(&hash, now + 640),
        "the next real window still fires"
    );
}

/// A destination that was used and then left alone must stay warm: while
/// it remains inside the hot window its set is requested again every
/// [`LEASESET_HOT_REFRESH_SECS`], so a browser coming back finds a set
/// already waiting instead of paying for a cold lookup, a difference
/// measured as a first request that failed and a refresh that came back at
/// once.
#[test]
fn hot_destinations_are_refreshed_before_they_go_stale() {
    let mut ctx = ctx();
    let remote = LocalDestination::generate();
    let now = 1_800_000_000u64;
    let leases = vec![Lease2::new([0x11u8; 32], 7, (now + 600) as u32)];
    let section = (
        remote.identity.crypto_key_type(),
        remote.encryption_public().to_vec(),
    );
    let ls2_bytes = i2p_core::ls2::build_signed_ls2(
        &remote.identity,
        &remote.signing_key,
        now as u32,
        600,
        &leases,
        &[],
        std::slice::from_ref(&section),
    )
    .expect("build LS2");
    let hash = ctx.update_remote_leaseset(&ls2_bytes, now).expect("adopt");

    // A destination never used asks for nothing, since there is no warmth to
    // keep.
    assert!(ctx.hot_refresh_due(now + 300, 240, 8).is_empty());

    ctx.touch_remote(&hash, now + 10);
    // Once used, a set younger than the refresh interval is still left alone,
    // for it has not yet earned a second request.
    assert!(ctx.hot_refresh_due(now + 100, 240, 8).is_empty());
    // Used recently and now 300 s old, the set has reached the interval and
    // is due for a refresh.
    assert_eq!(ctx.hot_refresh_due(now + 300, 240, 8), vec![hash]);
    // Marked as requested, the destination stays quiet on the next pass, for
    // one request is enough until the next interval.
    assert!(ctx.hot_refresh_due(now + 300, 240, 8).is_empty());
    // One retry interval later the set is due again, so a lost request does
    // not leave the destination cold forever.
    assert_eq!(ctx.hot_refresh_due(now + 361, 240, 8), vec![hash]);
    // Inside the expiry margin the send path itself owns the request, and the
    // background pass steps back so that the two do not ask twice.
    assert!(ctx.hot_refresh_due(now + 520, 240, 8).is_empty());
    // Outside the hot window nothing is kept warm any more, and the
    // destination is left to grow cold until someone visits it again.
    assert!(ctx.hot_refresh_due(now + 10 + 1_801, 240, 8).is_empty());
    // An unknown destination never matches, however recently it may have been
    // touched, since only a stored set has a place in the warm list.
    ctx.touch_remote(&[9u8; 32], now + 400);
    assert!(ctx.hot_refresh_due(now + 400, 240, 8).is_empty());
}

/// Live interop recorded on 2026-10-07 shows that legacy destinations
/// advertise several key sections, one observed destination carrying
/// `[(6,32),(4,32)]` on an ElGamal identity. The classic X25519 section
/// must win over the hybrid one, for every deployed implementation
/// decrypts a classic IK handshake while only PQ-enabled builds understand
/// the hybrid key; taking the first hybrid section produced total silence
/// from the site.
#[test]
fn classic_x25519_section_beats_hybrid_for_legacy_identity() {
    let dest = i2p_core::identity::IdentityEx::new(
        &[0x11u8; 256],
        &[0x22u8; 128],
        i2p_core::identity::SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519,
        i2p_core::identity::CRYPTO_KEY_TYPE_ELGAMAL,
    );
    let ls2 = LeaseSet2 {
        destination: dest,
        published_secs: 1_800_000_000,
        expires_secs: 600,
        flags: 0,
        offline: None,
        properties: Vec::new(),
        encryption_keys: vec![(6u16, vec![0xAA; 32]), (4u16, vec![0xBB; 32])],
        leases: Vec::new(),
        signature: Vec::new(),
    };
    let (key, pq) = remote_ratchet_key(&ls2).expect("key selected");
    assert_eq!(key, [0xBBu8; 32], "classic X25519 section wins");
    assert_eq!(pq, None, "the classic section is not a hybrid handshake");
}

/// `TickSchedule` marks a completely idle destination as `u64::MAX`, so
/// `spawn_destination_tick` can skip locking it every second, and the schedule
/// wakes at once on any session activity without losing a Ratchet timer along the
/// way.
#[test]
fn stage9_tick_schedule_skips_idle_and_wakes_on_session_activity() {
    let now = now_secs();
    let mut alice = ctx();
    let mut bob = ctx();
    let bob_sched = bob.tick_schedule();

    // Initially due at 0, the schedule is moved to `u64::MAX` by the first
    // tick of an idle destination, as though it had gone to sleep.
    assert!(bob_sched.is_due(now));
    assert!(bob.tick_and_due_responses(now).is_empty());
    assert_eq!(bob_sched.next_due_secs(), u64::MAX);
    assert!(!bob_sched.is_due(now + 3600));

    // Receiving a New Session wakes `bob_sched` at once, so the newly active
    // destination is asked for its next tick without waiting out the idle
    // interval.
    let bob_ls2 = publish(&mut bob, now, 0x99, 7);
    let alice_ls2 = publish(&mut alice, now, 0x66, 3);
    alice.update_remote_leaseset(&bob_ls2, now).unwrap();
    bob.update_remote_leaseset(&alice_ls2, now).unwrap();
    let out = alice
        .plan_outgoing(bob.ident_hash(), &[clove_block(b"wake-tick", now)], now)
        .unwrap();
    let _ = bob.handle_incoming(&out.garlic_payload, now).unwrap();
    assert!(
        bob_sched.is_due(now),
        "inbound New Session must wake the destination tick schedule"
    );
    // After a tick with an active pending reply or an established session,
    // `next_due` stays close at hand rather than retiring to `u64::MAX`.
    let due = bob.tick_and_due_responses(now);
    assert!(!due.is_empty(), "NSR reply must be emitted on due tick");
    assert!(
        bob_sched.next_due_secs() <= now + 1,
        "active session must keep ticking on schedule"
    );
}

fn clove_block(text: &[u8], now: u64) -> PayloadBlock {
    let body = build_ecies_clove_body(
        &EciesDelivery::Local,
        10, // Message type 10 is a DeliveryStatus clove whose payload stays opaque here.
        rand::random::<u32>(),
        (now + CLOVE_EXPIRATION_SECS as u64) as u32,
        text,
    );
    PayloadBlock::GarlicClove(body)
}

fn publish(ctx: &mut DestinationContext, now: u64, gw: u8, tid: u32) -> Vec<u8> {
    let lease = Lease2::new([gw; 32], tid, (now + 600) as u32);
    assert!(ctx.update_our_leases(&[lease], now));
    
    ctx
        .publish_lease_set(now)
        .unwrap()
        .expect("publication due")
}

/// The full offline flow from one destination to another: a New Session with its
/// lease sets attached is answered by a New Session Reply, and Existing Session
/// messages then travel both ways, all of it arranged through tunnel-message
/// preparation.
#[test]
fn end_to_end_destination_flow() {
    // Real time is used here because `plan_outgoing` hands its `now` to the
    // session layer through `wrap_at`, whose inactivity and expiry timestamps
    // come from the wall clock; a synthetic epoch would look like more than
    // 200 s of silence.
    let now = now_secs();
    let mut alice = ctx();
    let mut bob = ctx();

    // Both destinations publish a lease set on the tunnel identifiers that
    // stand in for their tunnels here.
    let bob_ls2 = publish(&mut bob, now, 0x99, 7);
    let alice_ls2 = publish(&mut alice, now, 0x66, 3);

    // Each destination then learns the other's lease set, so that neither has
    // to ask the network for an address it already holds.
    alice.update_remote_leaseset(&bob_ls2, now).unwrap();
    bob.update_remote_leaseset(&alice_ls2, now).unwrap();
    assert!(alice.remote_leaseset(bob.ident_hash()).is_some());

    // Alice sends a New Session to Bob, routed to his lease, and the message
    // carries a greeting clove together with Alice's own lease set so that
    // his reply has somewhere to go.
    let out = alice
        .plan_outgoing(bob.ident_hash(), &[clove_block(b"hello bob", now)], now)
        .unwrap();
    assert_eq!(out.gateway, [0x99u8; 32]);
    assert_eq!(out.tunnel_id, 7);

    // Bob receives a NewSession with the greeting clove inside it, and learns
    // Alice's lease set without being asked, the attached DatabaseStore
    // serving as her introduction.
    let inc = bob.handle_incoming(&out.garlic_payload, now).unwrap();
    assert_eq!(inc.kind, IncomingKind::NewSession);
    assert_eq!(inc.peer, Some(alice.local.encryption_public()));
    let greeting = inc
        .cloves
        .iter()
        .find(|c| c.msg_type == 10)
        .expect("greeting clove");
    assert_eq!(greeting.payload, b"hello bob");
    assert!(
        bob.remote_leaseset(alice.ident_hash()).is_some(),
        "Bob must learn Alice's lease set from the NS payload"
    );
    // The reverse index maps Alice's static key to her destination hash, and
    // this is how a reply knows which destination to address.
    assert_eq!(
        bob.peer_destination(&alice.local.encryption_public()),
        Some(*alice.ident_hash())
    );

    // Bob answers Alice within the paired session, so his message becomes the
    // New Session Reply and is routed back along Alice's lease.
    let out = bob
        .plan_outgoing(alice.ident_hash(), &[clove_block(b"hi alice", now)], now)
        .unwrap();
    assert_eq!(out.gateway, [0x66u8; 32]);
    assert_eq!(out.tunnel_id, 3);
    let inc = alice.handle_incoming(&out.garlic_payload, now).unwrap();
    assert_eq!(inc.kind, IncomingKind::NewSessionReply);
    assert!(inc.cloves.iter().any(|c| c.payload == b"hi alice"));

    // With the session established, both sides can send Existing Session
    // messages, and the handshake is behind them.
    assert!(alice
        .sessions
        .is_established(&bob.local.encryption_public()));
    assert!(bob
        .sessions
        .is_established(&alice.local.encryption_public()));

    let out = alice
        .plan_outgoing(bob.ident_hash(), &[clove_block(b"es 1", now)], now)
        .unwrap();
    let inc = bob.handle_incoming(&out.garlic_payload, now).unwrap();
    assert_eq!(inc.kind, IncomingKind::Existing);
    assert!(inc.cloves.iter().any(|c| c.payload == b"es 1"));

    let out = bob
        .plan_outgoing(alice.ident_hash(), &[clove_block(b"es 2", now)], now)
        .unwrap();
    let inc = alice.handle_incoming(&out.garlic_payload, now).unwrap();
    assert_eq!(inc.kind, IncomingKind::Existing);
    assert!(inc.cloves.iter().any(|c| c.payload == b"es 2"));
}

/// An outgoing New Session is prepared under a short lock, built outside it, and
/// committed under a second short lock. Two sends that both drafted before either
/// committed must converge on one handshake, since installing the second ephemeral
/// key would fork the session to which the peer's SYN-ACK binds, and that single
/// handshake must still complete through the normal New Session Reply.
#[test]
fn two_phase_new_session_converges_under_race() {
    let now = now_secs();
    let mut alice = ctx();
    let mut bob = ctx();
    let bob_ls2 = publish(&mut bob, now, 0x99, 7);
    let alice_ls2 = publish(&mut alice, now, 0x66, 3);
    alice.update_remote_leaseset(&bob_ls2, now).unwrap();
    bob.update_remote_leaseset(&alice_ls2, now).unwrap();

    // Both sends prepare their New Session while neither has yet committed, so the
    // two drafts stand side by side.
    let first = match alice
        .begin_outgoing(bob.ident_hash(), &[clove_block(b"syn", now)], now)
        .unwrap()
    {
        OutgoingPlan::Ready(_) => panic!("a fresh peer needs a New Session"),
        OutgoingPlan::NewSession(plan) => plan,
    };
    let second = match alice
        .begin_outgoing(bob.ident_hash(), &[clove_block(b"syn", now)], now)
        .unwrap()
    {
        OutgoingPlan::Ready(_) => panic!("nothing has been installed yet"),
        OutgoingPlan::NewSession(plan) => plan,
    };

    // The first commit installs its handshake as the pending one, and the
    // destination now waits for a reply to the message it chose.
    let installed = alice.finish_outgoing(second.build().unwrap(), now).unwrap();
    // The second draft, built concurrently, must then reuse that exact
    // message instead of replacing the pending handshake with its own
    // ephemeral key.
    let reused = alice.finish_outgoing(first.build().unwrap(), now).unwrap();
    assert_eq!(
        reused.garlic_payload, installed.garlic_payload,
        "the racing commit must return the installed handshake, not fork another one"
    );

    // The single handshake completes as any ordinary one would: Bob accepts
    // the New Session together with Alice's attached lease set, and his reply
    // establishes the paired session.
    let inc = bob.handle_incoming(&installed.garlic_payload, now).unwrap();
    assert_eq!(inc.kind, IncomingKind::NewSession);
    assert!(inc.cloves.iter().any(|c| c.payload == b"syn"));
    assert!(
        bob.remote_leaseset(alice.ident_hash()).is_some(),
        "the LS2 clove must be attached to an out-of-lock New Session"
    );
    let reply = bob
        .plan_outgoing(alice.ident_hash(), &[clove_block(b"synack", now)], now)
        .unwrap();
    let inc = alice.handle_incoming(&reply.garlic_payload, now).unwrap();
    assert_eq!(inc.kind, IncomingKind::NewSessionReply);
    assert!(alice
        .sessions
        .is_established(&bob.local.encryption_public()));
}

/// A session idle for 90 to 600 s is *inactive*, so wrap restarts it with a New
/// Session, yet it is not *expired*. `plan_outgoing` used to see
/// `is_established == true` and skip the lease-set clove, so the restarted New
/// Session went out bare and the peer had no way to answer until the ten-minute
/// expiry, which turned the site into a black hole for as long as the state lasted.
#[test]
fn restarted_new_session_after_inactivity_attaches_leaseset() {
    let now = now_secs();
    let mut alice = ctx();
    let mut bob = ctx();
    let bob_ls2 = publish(&mut bob, now, 0x99, 7);
    let alice_ls2 = publish(&mut alice, now, 0x66, 3);
    alice.update_remote_leaseset(&bob_ls2, now).unwrap();
    bob.update_remote_leaseset(&alice_ls2, now).unwrap();

    // The session is established first: a New Session carrying Alice's lease
    // set is answered by a New Session Reply, and both sides consider the
    // pair alive.
    let out = alice
        .plan_outgoing(bob.ident_hash(), &[clove_block(b"syn", now)], now)
        .unwrap();
    let inc = bob.handle_incoming(&out.garlic_payload, now).unwrap();
    assert_eq!(inc.kind, IncomingKind::NewSession);
    let out = bob
        .plan_outgoing(alice.ident_hash(), &[clove_block(b"ack", now)], now)
        .unwrap();
    let inc = alice.handle_incoming(&out.garlic_payload, now).unwrap();
    assert_eq!(inc.kind, IncomingKind::NewSessionReply);
    let peer = bob.local.encryption_public();
    assert!(alice.sessions.has_active_session(&peer, now));

    // After 200 s of silence the session is inactive, past 90 s and older
    // than the 120 s mark, yet not expired because it is still under 600 s,
    // so wrap restarts it with a fresh New Session.
    let later = now + 200;
    assert!(alice.sessions.is_established(&peer));
    assert!(!alice.sessions.has_active_session(&peer, later));
    let out = alice
        .plan_outgoing(bob.ident_hash(), &[clove_block(b"get", later)], later)
        .unwrap();

    // The restarted New Session is decrypted with Bob's keys but without his
    // session state, for an established peer ignores a fresh New Session
    // until the 120 s restart age has passed, and the observer never reaches
    // that age in real time.
    let mut observer = DestinationContext::new_external(
        LocalDestination::from_identity_external(
            bob.local.identity.clone(),
            bob.local.encryption_secret.clone(),
        ),
    );
    let inc = observer.handle_incoming(&out.garlic_payload, later).unwrap();
    assert_eq!(inc.kind, IncomingKind::NewSession);
    let store = inc
        .cloves
        .iter()
        .find(|c| c.msg_type == I2npMessageType::DatabaseStore as u8)
        .and_then(|c| DatabaseStore::decode(&c.payload).ok())
        .expect("the restarted New Session must carry a DatabaseStore clove");
    assert_eq!(store.key, *alice.ident_hash());
    assert_eq!(store.value, alice_ls2);
}

#[test]
fn plan_without_remote_leaseset_fails() {
    let mut alice = ctx();
    let unknown = [0x01u8; 32];
    assert!(alice
        .plan_outgoing(&unknown, &[clove_block(b"x", 0)], 1_800_000_000)
        .is_err());
}

#[test]
fn leases_rotation_controls_publication() {
    let now = 1_800_000_000u64;
    let mut bob = ctx();

    // With no leases at all there is nothing to publish, and the call returns
    // without producing a set.
    assert!(bob.publish_lease_set(now).unwrap().is_none());

    let ls2_a = publish(&mut bob, now, 0x11, 1);
    // A fresh set whose leases have not changed needs no second publication,
    // so the call stays silent.
    assert!(bob.publish_lease_set(now + 100).unwrap().is_none());

    // A new tunnel forces a republished lease set that carries both leases;
    // the end dates deliberately stay inside the 12-minute future threshold
    // at the verification clock, as `parse_and_verify_at` requires.
    let lease_b = Lease2::new([0x22u8; 32], 2, (now + 700) as u32);
    assert!(bob.update_our_leases(&[lease_b], now + 100));
    let ls2_b = bob
        .publish_lease_set(now + 100)
        .unwrap()
        .expect("change forces publish");
    assert_ne!(ls2_a, ls2_b);
    let parsed = LeaseSet2::parse_and_verify_at(&ls2_b, now + 100).unwrap();
    assert_eq!(parsed.leases.len(), 2);

    // Approaching expiry, the destination republishes even though nothing
    // else changed, and the lease that has already expired is pruned from the
    // new publication.
    let lifetime = bob.leases.lifetime_secs() as u64;
    let near_expiry = now + 100 + lifetime - 30;
    let republished = bob
        .publish_lease_set(near_expiry)
        .unwrap()
        .expect("expiry forces publish");
    let parsed = LeaseSet2::parse_and_verify_at(&republished, near_expiry).unwrap();
    assert_eq!(parsed.leases.len(), 1, "expired lease must be pruned");
    assert_eq!(parsed.leases[0].tunnel_id, 2);
}

/// I2CP client-identity hosting: an externally owned context requests a
/// fresh client-signed lease set only when the rotation policy fires, which
/// is at the first publication, at a change of the live set, or as expiry
/// approaches, and not on every maintenance tick.
#[test]
fn external_publish_gate_follows_rotation_policy() {
    let mut dcx = ctx();
    let now = 1_800_000_000u64;
    let lease_a = Lease2::new([0x11u8; 32], 7, (now + 1000) as u32);
    // The first request is due at once, for nothing has been published yet
    // and the client's signature is still owed.
    assert!(dcx.external_publish_request_due(&[lease_a], now));
    dcx.mark_external_published(now);
    // With the live set unchanged and still fresh, no new request is made,
    // and the client is spared a second signature.
    assert!(!dcx.external_publish_request_due(&[lease_a], now + 60));
    // A change in the live set triggers a request, since the tunnels the
    // clients advertise no longer match those they hold.
    let lease_b = Lease2::new([0x22u8; 32], 8, (now + 1000) as u32);
    assert!(dcx.external_publish_request_due(&[lease_a, lease_b], now + 120));
    dcx.mark_external_published(now + 120);
    // As expiry approaches, the next request becomes due, so the set is
    // renewed before its leases die.
    let near_expiry = now + 120 + 600 - 30;
    assert!(dcx.external_publish_request_due(&[lease_a, lease_b], near_expiry));
}

#[test]
fn adopt_own_leaseset_enables_self_addressing() {
    let mut ctx = ctx();
    let now = 1_800_000_000u64;
    // With nothing published yet there is nothing to adopt, and the call
    // reports that no set was taken up.
    assert!(!ctx.adopt_own_leaseset(now));
    assert!(ctx.remote_leaseset(ctx.ident_hash()).is_none());

    let ls2 = publish(&mut ctx, now, 0x42, 9);
    assert!(!ls2.is_empty());
    assert!(ctx.adopt_own_leaseset(now));
    assert!(ctx.remote_leaseset(ctx.ident_hash()).is_some());
    // Self-addressing resolves the peer index to our own hash, so a message
    // sent to one's own destination comes back like any other.
    let own_static = ctx.local.encryption_public();
    assert_eq!(ctx.peer_destination(&own_static), Some(*ctx.ident_hash()));
}

/// Re-adoption picks up the latest publication, for the adopted copy used
/// to be cached forever: once its leases expired, every self-addressed
/// send failed with no valid lease until the process was restarted, as
/// observed live on 2026-09-23 and recorded under `debug_tail1`.
#[test]
fn adopt_own_leaseset_refreshes_after_expiry() {
    let mut ctx = ctx();
    let now = 1_800_000_000u64;
    publish(&mut ctx, now, 0x42, 9);
    assert!(ctx.adopt_own_leaseset(now));
    let own = *ctx.ident_hash();
    assert!(ctx
        .plan_outgoing(&own, &[clove_block(b"x", now)], now)
        .is_ok());

    // Past the end date of its leases the adopted copy holds nothing usable,
    // and a send through it must fail.
    let expired = now + 601;
    assert!(ctx
        .plan_outgoing(&own, &[clove_block(b"y", expired)], expired)
        .is_err());

    // The rotation of leases publishes a fresh set, carrying a new inbound
    // tunnel under a later end date.
    let lease = Lease2::new([0x43u8; 32], 10, (expired + 600) as u32);
    assert!(ctx.update_our_leases(&[lease], expired));
    assert!(ctx.publish_lease_set(expired).unwrap().is_some());
    let parsed =
        LeaseSet2::parse_and_verify_at(ctx.published_lease_set().unwrap(), expired).unwrap();
    assert_eq!(parsed.leases.len(), 1);
    assert_eq!(parsed.leases[0].gateway, [0x43u8; 32]);

    // Re-adopting the fresh publication replaces the stale copy, and sends
    // through the destination work once more.
    assert!(ctx.adopt_own_leaseset(expired));
    assert!(ctx
        .plan_outgoing(&own, &[clove_block(b"z", expired)], expired)
        .is_ok());
}

/// The attach path must not wait for the first network database
/// publication: the live lease set is signed on demand, so a New Session
/// carries our leases immediately. Observation `live62` saw fifteen New
/// Sessions go out unattached while the 60 s maintenance tick had not yet
/// published, after which the fetch died; the reference behaviour attaches
/// the live set as soon as it exists.
#[test]
fn leaseset_built_on_demand_for_attach() {
    let mut ctx = ctx();
    let now = 1_800_000_000u64;
    assert!(ctx.update_our_leases(
        &[Lease2::new([0x66u8; 32], 31, (now + 600) as u32)],
        now
    ));
    assert!(
        ctx.published_lease_set().is_none(),
        "nothing published yet"
    );

    // A remote destination is prepared here with a usable lease set, giving
    // the outgoing path somewhere to send.
    let remote = LocalDestination::generate();
    let section = (
        remote.identity.crypto_key_type(),
        remote.encryption_public().to_vec(),
    );
    let remote_ls2 = i2p_core::ls2::build_signed_ls2(
        &remote.identity,
        &remote.signing_key,
        now as u32,
        600,
        &[Lease2::new([0x77u8; 32], 41, (now + 600) as u32)],
        &[],
        std::slice::from_ref(&section),
    )
    .expect("build remote LS2");
    ctx.update_remote_leaseset(&remote_ls2, now)
        .expect("adopt remote");

    // The outgoing New Session is prepared with a freshly signed set attached to
    // it, though nothing has been published yet.
    ctx.plan_outgoing(
        remote.identity.ident_hash(),
        &[clove_block(b"hi", now)],
        now,
    )
    .expect("plan");
    // The set is built on demand for that message alone, without touching the
    // publication state or announcing anything to the network.
    let built = ctx.current_ls2.as_deref().expect("set built on demand");
    assert!(ctx.published_lease_set().is_none());
    let parsed = LeaseSet2::parse_and_verify_at(built, now).expect("verify set");
    assert_eq!(parsed.leases.len(), 1);
    assert_eq!(parsed.leases[0].gateway, [0x66u8; 32]);
}

/// For an externally owned identity, as in I2CP client hosting, the
/// context adopts a lease set signed by its owner and never signs anything
/// itself, and the adopted set then behaves like one published locally.
#[test]
fn external_context_adopts_and_never_signs() {
    let now = 1_800_000_000u64;
    // The owner, which is the client, holds the real signing keys and signs
    // the lease set on its own side of the boundary.
    let owner = LocalDestination::generate();
    let owner_ls2 = owner
        .build_ls2(
            &[Lease2::new([0x44u8; 32], 21, (now + 600) as u32)],
            now as u32,
            600,
        )
        .unwrap();

    // The hosting side receives only the identity together with the
    // encryption secret, enough to decrypt and route but not to sign.
    let mut ctx = DestinationContext::new_external(LocalDestination::from_identity_external(
        owner.identity.clone(),
        owner.encryption_secret.clone(),
    ));
    assert!(ctx.is_external());
    assert_eq!(ctx.ident_hash(), owner.identity.ident_hash());
    assert_eq!(ctx.local.encryption_public(), owner.encryption_public());

    // No lease set exists yet, and signing is impossible by construction, for
    // the hosting side holds no signing key at all.
    assert!(ctx.published_lease_set().is_none());
    assert!(ctx.update_our_leases(
        &[Lease2::new([0x45u8; 32], 22, (now + 600) as u32)],
        now
    ));
    assert!(
        ctx.publish_lease_set(now).unwrap().is_none(),
        "external contexts must never sign"
    );

    // The set signed by the owner is adopted, after which it is visible in
    // the tables and usable for self-addressing.
    ctx.adopt_external_leaseset(owner_ls2.clone());
    assert_eq!(ctx.published_lease_set(), Some(owner_ls2.as_slice()));
    assert!(ctx.adopt_own_leaseset(now));
    assert!(ctx.remote_leaseset(ctx.ident_hash()).is_some());
    // Even after adoption the context still signs nothing, and its own
    // publication attempt returns empty.
    assert!(ctx.publish_lease_set(now).unwrap().is_none());
}

#[test]
fn tampered_garlic_is_rejected() {
    let now = 1_800_000_000u64;
    let mut alice = ctx();
    let mut bob = ctx();
    let bob_ls2 = publish(&mut bob, now, 0x99, 7);
    alice.update_remote_leaseset(&bob_ls2, now).unwrap();

    let out = alice
        .plan_outgoing(bob.ident_hash(), &[clove_block(b"secret", now)], now)
        .unwrap();
    let mut bad = out.garlic_payload.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert!(bob.handle_incoming(&bad, now).is_err());
    // The untampered message, by contrast, is still accepted, so the
    // rejection can be attributed to the alteration alone.
    assert!(bob.handle_incoming(&out.garlic_payload, now).is_ok());
}

/// Consecutive messages of one stream stay on the same remote lease. The
/// round-robin picker that this test used to assert sent them through different
/// tunnels, with different RTT and sometimes a dead one, while the stream's RTO and
/// window belong to the stream alone; only a rotation request, such as a duplicate
/// or a retransmission, moves the pin.
#[test]
fn remote_lease_is_pinned_between_messages() {
    let now = 1_800_000_000u64;
    // A single-lease publication gives the order little room to vary, so
    // every message naturally lands on the same lease.
    let mut alice = ctx();
    let mut bob = ctx();
    let bob_ls2 = publish(&mut bob, now, 0x99, 7);
    alice.update_remote_leaseset(&bob_ls2, now).unwrap();
    let p1 = alice
        .plan_outgoing(bob.ident_hash(), &[clove_block(b"a", now)], now)
        .unwrap();
    let p2 = alice
        .plan_outgoing(bob.ident_hash(), &[clove_block(b"b", now)], now)
        .unwrap();
    assert_eq!(p1.tunnel_id, p2.tunnel_id);

    // With several leases published, consecutive messages keep to the pinned
    // lease until a rotation request asks for another.
    let mut bob2 = ctx();
    let lease_a = Lease2::new([0x11; 32], 111, (now + 600) as u32);
    let lease_b = Lease2::new([0x22; 32], 222, (now + 500) as u32);
    bob2.update_our_leases(&[lease_a, lease_b], now);
    let ls2 = bob2.publish_lease_set(now).unwrap().unwrap();
    let mut alice2 = ctx();
    alice2.update_remote_leaseset(&ls2, now).unwrap();
    let q1 = alice2
        .plan_outgoing(bob2.ident_hash(), &[clove_block(b"a", now)], now)
        .unwrap();
    let q2 = alice2
        .plan_outgoing(bob2.ident_hash(), &[clove_block(b"b", now)], now)
        .unwrap();
    assert_eq!(q1.tunnel_id, q2.tunnel_id, "messages stay on one lease");
    assert_eq!(q1.gateway, q2.gateway);

    // An explicit rotation, asked for by a duplicate or a resend, moves the
    // pin to another lease and leaves the old one behind.
    alice2.rotate_remote_lease(bob2.ident_hash());
    let q3 = alice2
        .plan_outgoing(bob2.ident_hash(), &[clove_block(b"c", now)], now)
        .unwrap();
    assert_ne!(q1.tunnel_id, q3.tunnel_id);
    assert_ne!(q1.gateway, q3.gateway);
}

/// The local echo peer publishes the **hybrid** crypto type
/// (`ECIES_MLKEM768_X25519`, observation `live67`), and the responder
/// re-emits its New Session Reply for every outbound message until the
/// initiator answers. When the first replies are lost the initiator accepts
/// a later one, and because every reply carried a fresh ML-KEM
/// encapsulation, that later reply derived session keys different from
/// those of the responder's session, so every Existing Session message
/// failed (`chachapoly decrypt failed`, 987 drops in `live67`) and the
/// echo never carried a single byte. This test drives the real manager
/// path: a New Session, two replies dropped, a third reply, and a session
/// that works in both directions.
#[test]
fn hybrid_peer_lost_replies_still_establish_usably() {
    // Real time is used here because the session layer's timestamps come
    // from the wall clock through `wrap_at(.., now)`, so a synthetic epoch
    // would make the session look idle.
    let now = crate::destination::now_secs();
    let real = now;
    let mut alice = ctx();
    // The echo peer uses the hybrid ECIES-X25519 with ML-KEM-768 combination,
    // which appears on the wire as crypto type 6.
    let mut bob = DestinationContext::new(LocalDestination::generate_with_crypto_type(
        i2p_core::identity::CRYPTO_KEY_TYPE_ECIES_MLKEM768_X25519_AEAD,
    ));
    let bob_ls2 = publish(&mut bob, now, 0x99, 7);
    let alice_ls2 = publish(&mut alice, now, 0x66, 3);
    alice.update_remote_leaseset(&bob_ls2, now).unwrap();
    bob.update_remote_leaseset(&alice_ls2, now).unwrap();

    // The New Session is hybrid, named `IKhfselg2`, because Bob's ratchet key
    // is post-quantum.
    let out = alice
        .plan_outgoing(bob.ident_hash(), &[clove_block(b"hi", now)], now)
        .unwrap();
    let inc = bob.handle_incoming(&out.garlic_payload, now).unwrap();
    assert_eq!(inc.kind, crate::destination::IncomingKind::NewSession);

    // Bob answers: the first reply leaves from the reply queue, and each
    // further send re-emits the reply because the bridge calls
    // `plan_outgoing`, which runs the reply resender again. Of the first
    // three replies the first two are lost in the tunnels, and only the third
    // reaches Alice.
    let first = bob.due_session_responses(real + 4);
    assert_eq!(first.len(), 1, "first reply from the queue");
    let second = bob
        .plan_outgoing(alice.ident_hash(), &[clove_block(b"r2", now)], now)
        .expect("retransmitted reply");
    let third = bob
        .plan_outgoing(alice.ident_hash(), &[clove_block(b"r3", now)], now)
        .expect("retransmitted reply");
    drop(first);
    drop(second);

    // Alice sees only the third reply, the earlier two having vanished into
    // tunnels that did not carry them.
    let inc = alice
        .handle_incoming(&third.garlic_payload, real)
        .expect("third reply must classify");
    assert_eq!(
        inc.kind,
        crate::destination::IncomingKind::NewSessionReply
    );
    assert!(alice
        .sessions
        .is_established(&bob.local.encryption_public()));

    // The session must now be usable in the direction from Alice to Bob, so
    // the first Existing Session message proves that the keys agree.
    let out = alice
        .plan_outgoing(bob.ident_hash(), &[clove_block(b"ping", now)], now)
        .unwrap();
    let inc = bob
        .handle_incoming(&out.garlic_payload, now)
        .expect("existing session message");
    assert_eq!(inc.kind, crate::destination::IncomingKind::Existing);
}

/// A New Session is answered on the very next tick once the peer is
/// routable. The 3 s response window bought nothing for stream handshakes
/// and cost 3 s of extra latency in every round, as observation `live70`
/// showed with 28 s to the first echoed byte of a 256-byte request, so it
/// no longer delays a reply that can already be addressed.
#[test]
fn new_session_reply_is_immediate_once_routable() {
    let now = 1_800_000_000u64;
    let real = crate::destination::now_secs();
    let mut alice = ctx();
    let mut bob = ctx();
    let alice_ls2 = publish(&mut alice, now, 0x66, 3);
    let bob_ls2 = publish(&mut bob, now, 0x99, 7);
    alice.update_remote_leaseset(&bob_ls2, now).unwrap();
    bob.update_remote_leaseset(&alice_ls2, now).unwrap();

    // Alice sends a message, and Bob receives the New Session with a reply
    // now owed in return.
    let out = alice
        .plan_outgoing(bob.ident_hash(), &[clove_block(b"hi", now)], now)
        .unwrap();
    let inc = bob.handle_incoming(&out.garlic_payload, now).unwrap();
    assert_eq!(inc.kind, crate::destination::IncomingKind::NewSession);

    // The reply is due immediately, without the old 3 s window, and it is
    // queued only once.
    let due = bob.due_session_responses(real);
    assert_eq!(due.len(), 1, "reply is immediate when routable");
    assert!(bob.due_session_responses(real).is_empty(), "reply sent once");
    // When that reply reaches Alice it completes her handshake, and the
    // session stands established on both sides.
    let inc = alice.handle_incoming(&due[0].garlic_payload, real).unwrap();
    assert_eq!(
        inc.kind,
        crate::destination::IncomingKind::NewSessionReply
    );
    assert!(alice
        .sessions
        .is_established(&bob.local.encryption_public()));
}

/// Returns a [`RemoteDestination`] holding three leases, newest first, with
/// `0x2222` living longest, for the tests of the pin.
fn remote_with_three_leases(now: u64) -> RemoteDestination {
    let dest = LocalDestination::generate();
    let leases = vec![
        Lease2::new([1u8; 32], 0x1111, (now + 200) as u32),
        Lease2::new([2u8; 32], 0x2222, (now + 300) as u32),
        Lease2::new([3u8; 32], 0x3333, (now + 250) as u32),
    ];
    let ls2 = dest.build_ls2(&leases, now as u32, 600).unwrap();
    RemoteDestination {
        ls2: LeaseSet2::parse(&ls2).unwrap(),
        received_at_secs: now,
        lease_cursor: 0,
        last_picked: None,
        suspect_until: Vec::new(),
        pinned_lease: None,
        refresh_requested_secs: 0,
        confirmed_leases: Vec::new(),
        last_used_secs: 0,
        out_tunnel: None,
        connect_failures: 0,
        blocked_until_secs: 0,
        last_success_secs: 0,
        bound_static_keys: Vec::new(),
    }
}

/// A working remote lease is pinned, since the round-robin picker sent consecutive
/// messages of one stream through different tunnels, and through dead ones, while
/// the stream's RTO and window are its own. The pin moves only on expiry, on a
/// suspect mark, or on an explicit rotation, and `I2P_LEASE_PIN=0` restores the
/// rotating arm.
#[test]
fn remote_lease_pin_holds_until_released() {
    let now = 1_800_000_000u64;
    let mut remote = remote_with_three_leases(now);

    // On a fresh selection the pick falls to the longest-lived lease, which
    // is then pinned, and every following message stays on it.
    let first = pick_lease_with(&mut remote, now, true).expect("a lease");
    assert_eq!(first.tunnel_id, 0x2222);
    assert_eq!(remote.pinned_lease, Some(0x2222));
    for _ in 0..4 {
        let again = pick_lease_with(&mut remote, now, true).expect("a lease");
        assert_eq!(again.tunnel_id, 0x2222, "the pin must hold");
    }

    // An explicit rotation, prompted by a duplicate or a retransmission after
    // RTO, moves the pin to the next lease in the rotation order, leaving
    // behind the one that just lost packets.
    remote.pinned_lease = None;
    let rotated = pick_lease_with(&mut remote, now, true).expect("a lease");
    assert_eq!(rotated.tunnel_id, 0x3333);
    assert_eq!(remote.pinned_lease, Some(0x3333));

    // With expiry imminent under `LEASE_MIN_REMAINING_SECS`, the pinned
    // `0x3333` has only 25 s left at `now + 225`, so the pick moves on to the
    // lease that still has life enough to carry a message.
    let later = now + 225;
    let after_expiry = pick_lease_with(&mut remote, later, true).expect("a lease");
    assert_eq!(after_expiry.tunnel_id, 0x2222);
    assert_eq!(remote.pinned_lease, Some(0x2222));

    // A suspect mark set by `note_connect_failure` removes the pinned lease
    // from the candidates, so the next pick moves on by itself without being
    // told twice.
    let mut remote = remote_with_three_leases(now);
    assert_eq!(
        pick_lease_with(&mut remote, now, true)
            .expect("a lease")
            .tunnel_id,
        0x2222
    );
    remote.suspect_until.push((0x2222, now + 90));
    let after_suspect = pick_lease_with(&mut remote, now, true).expect("a lease");
    assert_ne!(after_suspect.tunnel_id, 0x2222);
    assert_eq!(remote.pinned_lease, Some(after_suspect.tunnel_id));

    // On the other side of the knob, with pinning switched off, every pick
    // rotates to the next lease as though no lease were ever confirmed.
    let mut unpinned = remote_with_three_leases(now);
    let picks: Vec<u32> = (0..3)
        .map(|_| {
            pick_lease_with(&mut unpinned, now, false)
                .expect("a lease")
                .tunnel_id
        })
        .collect();
    assert_eq!(picks, vec![0x2222, 0x3333, 0x1111], "round-robin order");
    assert_eq!(unpinned.pinned_lease, None, "the off arm never pins");
}

/// A lease that has already carried a SYN-ACK is preferred on a fresh selection for
/// as long as it has enough life left; a rotation forced by loss drops it from the
/// confirmed set, and the next lease gets its turn.
#[test]
fn confirmed_lease_is_preferred_and_dropped_on_rotation() {
    use i2p_core::ls2::Lease2;
    let now = 1_800_000_000u64;
    let local = LocalDestination::generate();
    let peer = LocalDestination::generate();
    let leases = vec![
        Lease2::new([1u8; 32], 0x1111, (now + 200) as u32),
        Lease2::new([2u8; 32], 0x2222, (now + 300) as u32),
        Lease2::new([3u8; 32], 0x3333, (now + 250) as u32),
    ];
    let ls2 = peer.build_ls2(&leases, now as u32, 600).unwrap();
    let mut dcx = DestinationContext::new(local);
    let dest = dcx.update_remote_leaseset(&ls2, now).unwrap();

    // The first send picks the newest lease, `0x2222`, and pins it, so the
    // destination has a known good path from the outset.
    dcx.plan_outgoing(&dest, &[], now).expect("a lease is picked");
    assert_eq!(dcx.pinned_remote_lease(&dest), Some(0x2222));
    // A SYN-ACK has come back, so the lease is marked confirmed and
    // remembered as one that once worked.
    dcx.note_connect_success(&dest);
    {
        let remote = dcx.remote.get(&dest).expect("remote entry");
        assert_eq!(remote.confirmed_leases, vec![0x2222]);
    }

    // When the pin lapses without any loss report, the confirmed lease is
    // still preferred over the rotation cursor, which by now points at
    // `0x3333`.
    {
        let remote = dcx.remote.get_mut(&dest).expect("remote entry");
        remote.pinned_lease = None;
        let picked = pick_lease_with(remote, now, true).expect("a lease");
        assert_eq!(
            picked.tunnel_id, 0x2222,
            "a confirmed lease is tried first"
        );
    }

    // A rotation caused by a duplicate or by RTO drops that lease from the
    // confirmed set, and the pick moves on through the rotation order
    // instead.
    dcx.rotate_remote_lease(&dest);
    assert_eq!(dcx.pinned_remote_lease(&dest), None);
    {
        let remote = dcx.remote.get_mut(&dest).expect("remote entry");
        assert!(
            remote.confirmed_leases.is_empty(),
            "the lease that lost packets is no longer confirmed"
        );
        let picked = pick_lease_with(remote, now, true).expect("a lease");
        assert_ne!(picked.tunnel_id, 0x2222);
    }

    // A confirmation whose lease lies too close to expiry is not preferred at
    // all, for a tunnel about to vanish is no better for having answered
    // once.
    assert_eq!(confirmed_candidate(&leases, &[0x1111], now), Some(leases[0]));
    assert!(
        confirmed_candidate(&leases, &[0x1111], now + 170).is_none(),
        "30 s of life left is under the handshake margin"
    );
}

/// The pin knob is examined here: it is on by default, switches off only
/// for an explicit `0`, `off`, or `false`, and a typo must not flip the
/// picker.
#[test]
fn lease_pin_parsing_default_and_off_switch() {
    assert!(DestinationContext::parse_lease_pin(None));
    assert!(!DestinationContext::parse_lease_pin(Some("0")));
    assert!(!DestinationContext::parse_lease_pin(Some("off")));
    assert!(!DestinationContext::parse_lease_pin(Some(" false ")));
    assert!(DestinationContext::parse_lease_pin(Some("1")));
    assert!(DestinationContext::parse_lease_pin(Some("abc")));
}

/// The pin must not outlive its tunnel, so a lease-set refresh keeps it
/// only while that tunnel still appears in the new set, and a failed
/// connect drops it without waiting for a refresh.
#[test]
fn remote_lease_pin_survives_refresh_but_not_a_failed_connect() {
    let local = LocalDestination::generate();
    let now = 1_800_000_000u64;
    let remote = LocalDestination::generate();
    let same = Lease2::new([9u8; 32], 0x7777, (now + 300) as u32);
    let ls2 = remote.build_ls2(&[same], now as u32, 600).unwrap();
    let mut dcx = DestinationContext::new(local);
    let hash = dcx.update_remote_leaseset(&ls2, now).unwrap();
    {
        let entry = dcx.remote.get_mut(&hash).expect("remote entry");
        assert_eq!(
            pick_lease_with(entry, now, true).expect("a lease").tunnel_id,
            0x7777
        );
    }
    assert_eq!(dcx.pinned_remote_lease(&hash), Some(0x7777));

    // A refresh whose new set still carries the same tunnel keeps the pin,
    // for the path it guards has not changed.
    let ls2 = remote.build_ls2(&[same], (now + 60) as u32, 600).unwrap();
    dcx.update_remote_leaseset(&ls2, now + 60).unwrap();
    assert_eq!(dcx.pinned_remote_lease(&hash), Some(0x7777));

    // A refresh that has replaced the tunnels drops the pin, since the lease
    // it named no longer exists to be used.
    let new_tunnel = Lease2::new([9u8; 32], 0x8888, (now + 400) as u32);
    let ls2 = remote
        .build_ls2(&[new_tunnel], (now + 120) as u32, 600)
        .unwrap();
    dcx.update_remote_leaseset(&ls2, now + 120).unwrap();
    assert_eq!(dcx.pinned_remote_lease(&hash), None);

    // A failed connect clears the pin as well, whether or not a refresh has
    // intervened.
    {
        let entry = dcx.remote.get_mut(&hash).expect("remote entry");
        assert_eq!(
            pick_lease_with(entry, now + 120, true)
                .expect("a lease")
                .tunnel_id,
            0x8888
        );
    }
    assert_eq!(dcx.pinned_remote_lease(&hash), Some(0x8888));
    dcx.note_connect_failure(&hash);
    assert_eq!(dcx.pinned_remote_lease(&hash), None);
}

/// A lease set pushed inside a garlic is accepted only when it advertises the
/// static key of the session that delivered it, as the protocol requires. Otherwise
/// any peer could rewrite the reverse key map and misattribute the real
/// destination's traffic to an identity of its choosing.
#[test]
fn a_pushed_lease_set_must_match_the_session_key() {
    let now = now_secs();
    let mut alice = ctx();
    let mut bob = ctx();
    let mut victim = ctx();

    let bob_ls2 = publish(&mut bob, now, 0x99, 7);
    alice
        .update_remote_leaseset(&bob_ls2, now)
        .expect("bob's set");
    let victim_ls2 = publish(&mut victim, now, 0x55, 5);
    let victim_hash = *victim.ident_hash();
    let victim_key = victim.local.encryption_public();

    let pushed = lease_set_clove(&victim_ls2, now).expect("clove");
    let out = alice
        .plan_outgoing(bob.ident_hash(), &[pushed], now)
        .expect("plan");
    let incoming = bob
        .handle_incoming(&out.garlic_payload, now)
        .expect("decrypt");
    assert_eq!(incoming.peer, Some(alice.local.encryption_public()));
    assert!(
        bob.remote_leaseset(&victim_hash).is_none(),
        "a lease set of an unrelated destination must not be adopted"
    );
    assert!(
        bob.peer_destination(&victim_key).is_none(),
        "the reverse static-key map must stay clean"
    );

    // The sender's own lease set still travels with the message and is
    // adopted, so the two destinations remain known to each other.
    let own_ls2 = publish(&mut alice, now, 0x66, 6);
    let own = lease_set_clove(&own_ls2, now).expect("clove");
    let out = alice
        .plan_outgoing(bob.ident_hash(), &[own], now)
        .expect("plan");
    bob.handle_incoming(&out.garlic_payload, now)
        .expect("decrypt");
    assert!(bob.remote_leaseset(alice.ident_hash()).is_some());
}

/// An older copy pushed over a newer one must not replace it, and the convention
/// for ordering lease sets decides which copy is newer. Without this check any peer
/// could reset the lease cursor, the suspect list, and the refresh throttle of a
/// third destination at will.
#[test]
fn an_older_remote_leaseset_does_not_replace_a_newer_one() {
    let now = 1_800_000_000u64;
    let mut dcx = ctx();
    let remote = LocalDestination::generate();
    let newer_lease = Lease2::new([1u8; 32], 0x1111, (now + 600) as u32);
    let newer = remote
        .build_ls2(&[newer_lease], (now + 60) as u32, 600)
        .unwrap();
    let hash = dcx.update_remote_leaseset(&newer, now + 60).unwrap();

    let older_lease = Lease2::new([2u8; 32], 0x2222, (now + 600) as u32);
    let older = remote.build_ls2(&[older_lease], now as u32, 600).unwrap();
    assert_eq!(
        dcx.update_remote_leaseset(&older, now + 61).unwrap(),
        hash,
        "an older copy is recognised, not rejected"
    );
    assert_eq!(
        dcx.remote_leaseset(&hash).unwrap().leases,
        vec![newer_lease],
        "the newer leases stay cached"
    );
}

/// The remote tables are bounded, and an expired set is removed from `remote`, from
/// `remote_by_static`, and from the shared identity map together, so that no table
/// keeps a name the others have forgotten.
#[test]
fn remote_leaseset_tables_are_capped_and_swept() {
    let mut dcx = ctx();
    let now = 1_800_000_000u64;
    for i in 0..5u8 {
        let remote = LocalDestination::generate();
        let lease = Lease2::new([i + 1; 32], u32::from(i) + 1, (now + 600) as u32);
        let ls2 = remote.build_ls2(&[lease], now as u32, 600).unwrap();
        dcx.update_remote_leaseset(&ls2, now).unwrap();
    }
    dcx.enforce_remote_leaseset_cap(3);
    assert_eq!(dcx.remote_count(), 3);
    assert_eq!(dcx.remote_by_static.len(), 3);
    assert_eq!(dcx.remote_ids.lock().expect("ids").len(), 3);

    // While the set is still valid there is nothing to sweep, and the pruning
    // pass returns zero.
    assert_eq!(dcx.prune_remote_leasesets(now + 1), 0);
    // Once the leases have run out every table is emptied together, and the
    // pruning pass reports the three entries it removed.
    assert_eq!(dcx.prune_remote_leasesets(now + 601), 3);
    assert_eq!(dcx.remote_count(), 0);
    assert!(dcx.remote_by_static.is_empty());
    assert!(dcx.remote_ids.lock().expect("ids").is_empty());
}

/// Cloves whose deadline has passed, and cloves addressed to a router, to a tunnel,
/// or to a foreign destination, are not delivered to the application.
#[test]
fn expired_and_nonlocal_cloves_are_dropped_on_receive() {
    let now = now_secs();
    let mut alice = ctx();
    let mut bob = ctx();
    let bob_ls2 = publish(&mut bob, now, 0x99, 7);
    alice
        .update_remote_leaseset(&bob_ls2, now)
        .expect("bob's set");

    let valid = PayloadBlock::GarlicClove(build_ecies_clove_body(
        &EciesDelivery::Local,
        10,
        0xCC,
        (now + 60) as u32,
        b"keep",
    ));
    let expired = PayloadBlock::GarlicClove(build_ecies_clove_body(
        &EciesDelivery::Local,
        10,
        0xAA,
        (now - 1) as u32,
        b"stale",
    ));
    let foreign = PayloadBlock::GarlicClove(build_ecies_clove_body(
        &EciesDelivery::Router([0x44u8; 32]),
        10,
        0xBB,
        (now + 60) as u32,
        b"route",
    ));
    let out = alice
        .plan_outgoing(bob.ident_hash(), &[valid, expired, foreign], now)
        .expect("plan");
    let incoming = bob
        .handle_incoming(&out.garlic_payload, now)
        .expect("decrypt");
    let ids: Vec<u32> = incoming.cloves.iter().map(|c| c.msg_id).collect();
    assert!(ids.contains(&0xCC), "the local live clove is delivered");
    assert!(!ids.contains(&0xAA), "the expired clove is dropped");
    assert!(!ids.contains(&0xBB), "the non-local clove is dropped");
}

/// The background-walk slots kept for each destination form a real budget, returned
/// by an RAII guard when the walk's scope ends.
#[test]
fn background_lookup_slots_are_bounded_and_returned() {
    let dcx = ctx();
    let mut permits = Vec::new();
    for _ in 0..MAX_CONCURRENT_DG_LOOKUPS {
        permits.push(dcx.try_acquire_lookup_slot().expect("a slot"));
    }
    assert!(dcx.try_acquire_lookup_slot().is_none());
    assert_eq!(dcx.active_lookup_slots(), MAX_CONCURRENT_DG_LOOKUPS);
    drop(permits);
    assert_eq!(dcx.active_lookup_slots(), 0);
    assert!(dcx.try_acquire_lookup_slot().is_some());
}

/// Held datagrams are bounded both for each target and in total, and each of them
/// expires with its TTL.
#[test]
fn held_datagrams_are_bounded_and_expire() {
    let mut dcx = ctx();
    let now = 1_800_000_000u64;
    let target = [0x77u8; 32];
    let block = clove_block(b"held", now);
    let cancel = SendCancel::new();
    for _ in 0..(MAX_PENDING_DATAGRAMS_PER_TARGET + 3) {
        dcx.queue_datagram(
            &target,
            &target,
            &[0x11u8; 32],
            std::slice::from_ref(&block),
            now,
            &cancel,
        );
    }
    assert_eq!(
        dcx.pending_datagram_count(),
        MAX_PENDING_DATAGRAMS_PER_TARGET,
        "the per-target bucket is capped"
    );
    let taken = dcx.take_pending_datagrams(&target, now + 1);
    assert_eq!(taken.len(), MAX_PENDING_DATAGRAMS_PER_TARGET);
    assert_eq!(dcx.pending_datagram_count(), 0);
    assert!(taken.iter().all(|held| held.pool == [0x11u8; 32]));

    // Nobody flushed the held datagram, so its TTL drops it quietly when the
    // next sweep comes.
    assert!(dcx.queue_datagram(
        &target,
        &target,
        &[0x11u8; 32],
        std::slice::from_ref(&block),
        now,
        &cancel
    ));
    assert!(dcx
        .take_pending_datagrams(&target, now + PENDING_DATAGRAM_TTL_SECS + 1)
        .is_empty());
    assert_eq!(dcx.pending_datagram_count(), 0);

    // The table of targets is capped as well, so a spray of distinct
    // destinations cannot grow the held set without bound.
    for i in 0..MAX_PENDING_DATAGRAM_TARGETS {
        let mut t = [0u8; 32];
        t[0] = i as u8;
        t[1] = (i >> 8) as u8;
        assert!(dcx.queue_datagram(
            &t,
            &t,
            &[0x11u8; 32],
            std::slice::from_ref(&block),
            now,
            &cancel
        ));
    }
    let overflow = [0xEEu8; 32];
    assert!(!dcx.queue_datagram(
        &overflow,
        &overflow,
        &[0x11u8; 32],
        std::slice::from_ref(&block),
        now,
        &cancel
    ));
}

/// Regression test for long proxy downloads under `dontPublishLeaseSet`:
/// once an Existing Session is established, rotating Alice's inbound
/// tunnel bumps `current_ls2_version`, pushes the updated LeaseSet2
/// in-band on the next Existing Session message together with an
/// `AckRequest`, updates Bob's cached remote leases immediately, and stops
/// re-attaching once Bob's ES `Ack` arrives.
#[test]
fn existing_session_pushes_updated_leaseset_and_stops_after_ack() {
    let now = now_secs();
    let mut alice = ctx();
    let mut bob = ctx();

    // Initial leases are laid out here, with Alice acting as a non-publishing
    // proxy and Bob as the server she calls.
    let alice_l1 = Lease2::new([0x11u8; 32], 1001, (now + 600) as u32);
    assert!(alice.update_our_live_leases(&[alice_l1], now));
    let bob_ls2 = publish(&mut bob, now, 0x22, 2001);
    alice.update_remote_leaseset(&bob_ls2, now).expect("bob ls2");

    // First, a New Session and its reply establish the Existing Session, and
    // Bob learns Alice's lease `1001` along the way.
    let ns = alice
        .plan_outgoing(bob.ident_hash(), &[clove_block(b"GET /big", now)], now)
        .expect("NS");
    let bob_inc = bob.handle_incoming(&ns.garlic_payload, now).expect("bob NS");
    assert_eq!(bob_inc.kind, IncomingKind::NewSession);
    assert_eq!(
        bob.remote_leaseset(alice.ident_hash())
            .expect("bob learned alice")
            .leases[0]
            .tunnel_id,
        1001
    );
    let nsr = bob
        .plan_outgoing(alice.ident_hash(), &[clove_block(b"200 OK", now)], now)
        .expect("NSR");
    let alice_inc = alice
        .handle_incoming(&nsr.garlic_payload, now)
        .expect("alice NSR");
    assert_eq!(alice_inc.kind, IncomingKind::NewSessionReply);

    // Second, an ordinary Existing Session message sent while Alice's leases
    // are unchanged carries no LeaseSet clove at all.
    let es1 = alice
        .plan_outgoing(bob.ident_hash(), &[clove_block(b"ACK1", now + 10)], now + 10)
        .expect("ES1");
    let inc1 = bob
        .handle_incoming(&es1.garlic_payload, now + 10)
        .expect("bob ES1");
    assert_eq!(inc1.kind, IncomingKind::Existing);
    assert!(
        !inc1
            .cloves
            .iter()
            .any(|c| c.msg_type == I2npMessageType::DatabaseStore as u8),
        "unchanged LeaseSet2 must not be re-attached on every ES"
    );

    // Third, Alice rotates her inbound tunnel to `1002` while the Existing
    // Session is still active, so the next Existing Session message must
    // attach the updated LeaseSet2 and request an ES Ack.
    let t_rot = now + 20;
    let alice_l2 = Lease2::new([0x33u8; 32], 1002, (t_rot + 600) as u32);
    assert!(alice.update_our_live_leases(&[alice_l2], t_rot));
    let es2 = alice
        .plan_outgoing(bob.ident_hash(), &[clove_block(b"ACK2", t_rot)], t_rot)
        .expect("ES2");
    let inc2 = bob
        .handle_incoming(&es2.garlic_payload, t_rot)
        .expect("bob ES2");
    assert_eq!(inc2.kind, IncomingKind::Existing);
    assert!(
        inc2.cloves
            .iter()
            .any(|c| c.msg_type == I2npMessageType::DatabaseStore as u8),
        "rotated LeaseSet2 must be pushed inside Existing Session"
    );
    assert!(
        inc2.blocks
            .iter()
            .any(|b| matches!(b, PayloadBlock::AckRequest(_))),
        "ES LeaseSet2 push must carry AckRequest for delivery confirmation"
    );
    assert_eq!(
        bob.remote_leaseset(alice.ident_hash())
            .expect("bob updated alice")
            .leases[0]
            .tunnel_id,
        1002,
        "Bob must immediately switch to Alice's rotated inbound tunnel"
    );

    // Fourth, before Bob's Ack returns, an immediate follow-up Existing
    // Session message does not repeat the attachment within
    // `ES_LEASESET_RESEND_SECS`; after Bob sends an Existing Session reply
    // carrying the Ack and Alice decrypts it, she no longer attaches the
    // confirmed version even once the resend interval has passed.
    let es3 = alice
        .plan_outgoing(
            bob.ident_hash(),
            &[clove_block(b"ACK3", t_rot + 1)],
            t_rot + 1,
        )
        .expect("ES3");
    let inc3 = bob
        .handle_incoming(&es3.garlic_payload, t_rot + 1)
        .expect("bob ES3");
    assert!(
        !inc3
            .cloves
            .iter()
            .any(|c| c.msg_type == I2npMessageType::DatabaseStore as u8),
        "resend throttle must prevent attaching LS2 on back-to-back ES frames"
    );

    // Bob replies, and his Existing Session reply carries the ratchet Ack
    // back to Alice.
    let bob_es = bob
        .plan_outgoing(
            alice.ident_hash(),
            &[clove_block(b"chunk", t_rot + 2)],
            t_rot + 2,
        )
        .expect("bob ES reply");
    let _ = alice
        .handle_incoming(&bob_es.garlic_payload, t_rot + 2)
        .expect("alice decrypts bob Ack");

    // Past the resend window the confirmed version is still not sent again,
    // for the Ack has already told Alice that Bob holds it.
    let es4 = alice
        .plan_outgoing(
            bob.ident_hash(),
            &[clove_block(b"ACK4", t_rot + ES_LEASESET_RESEND_SECS + 5)],
            t_rot + ES_LEASESET_RESEND_SECS + 5,
        )
        .expect("ES4");
    let inc4 = bob
        .handle_incoming(&es4.garlic_payload, t_rot + ES_LEASESET_RESEND_SECS + 5)
        .expect("bob ES4");
    assert!(
        !inc4
            .cloves
            .iter()
            .any(|c| c.msg_type == I2npMessageType::DatabaseStore as u8),
        "confirmed LeaseSet2 version must not be resent after ES Ack"
    );
}
