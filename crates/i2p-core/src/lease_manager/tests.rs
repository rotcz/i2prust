use super::*;

fn lease(gw: u8, tid: u32, end: u32) -> Lease2 {
    Lease2::new([gw; 32], tid, end)
}

#[test]
fn merge_keeps_valid_old_leases_and_dedups() {
    let mut lm = LeaseManager::new(600);
    assert!(!lm.should_publish(100)); // There is nothing to publish while the set is empty.

    assert!(lm.update(&[lease(1, 10, 700)], 100));
    assert!(lm.has_leases());
    assert_eq!(lm.leases().len(), 1);

    // Offering the same lease again changes nothing.
    assert!(!lm.update(&[lease(1, 10, 700)], 150));

    // A new tunnel is appended while the old lease, still valid, remains in place.
    assert!(lm.update(&[lease(2, 20, 800)], 150));
    assert_eq!(lm.leases().len(), 2);

    // An expired lease is dropped and the fresh one takes its place.
    assert!(lm.update(&[lease(3, 30, 900)], 750));
    let gws: Vec<u8> = lm.leases().iter().map(|l| l.gateway[0]).collect();
    assert_eq!(gws, vec![2, 3]);
}

/// A failed publication, for example when no sessions exist yet, must not
/// suppress the next attempt: `mark_unpublished` restores the due state.
#[test]
fn mark_unpublished_forces_republish() {
    let mut lm = LeaseManager::new(600);
    assert!(lm.update(&[lease(1, 10, 700)], 100));
    assert!(lm.should_publish(100));
    lm.mark_published(100);
    assert!(!lm.should_publish(101));
    lm.mark_unpublished();
    assert!(lm.should_publish(101));
}

/// The console's Services tab reports the publication time and must observe
/// the same reset that a failed delivery performs.
#[test]
fn published_secs_reports_mark_and_reset() {
    let mut lm = LeaseManager::new(600);
    lm.update(&[lease(1, 10, 700)], 100);
    assert_eq!(lm.published_secs(), None);
    lm.mark_published(123);
    assert_eq!(lm.published_secs(), Some(123));
    lm.mark_unpublished();
    assert_eq!(lm.published_secs(), None);
}

#[test]
fn cap_keeps_latest_expiring_leases() {
    let mut lm = LeaseManager::new(600);
    let candidates: Vec<Lease2> = (0..20u32)
        .map(|i| lease(i as u8, i, 600 + i))
        .collect();
    lm.update(&candidates, 100);
    assert_eq!(lm.leases().len(), MAX_LEASES);
    // The sixteen latest end dates survive, namely those of candidates 4 through 19.
    assert_eq!(lm.leases()[0].end_secs, 619);
    assert_eq!(lm.leases()[MAX_LEASES - 1].end_secs, 604);
}

#[test]
fn publish_when_changed_and_when_expiring() {
    let mut lm = LeaseManager::new(600);
    lm.update(&[lease(1, 10, 1700)], 100);

    // A set that has never been published is due at once.
    assert!(lm.should_publish(100));
    lm.mark_published(100);
    // A set that is still fresh and unchanged is not published again.
    assert!(!lm.should_publish(300));
    // When the clock reaches 640, sixty seconds before the 100 + 600 expiry,
    // publication becomes due.
    assert!(!lm.should_publish(639));
    assert!(lm.should_publish(640));

    // A change to the set forces a publication even while the previous set is
    // still fresh.
    assert!(lm.update(&[lease(2, 20, 1800)], 300));
    assert!(lm.should_publish(400));

    // Expired leases disappear, and with the set now empty there is nothing
    // left to publish.
    assert!(lm.update(&[], 2000));
    assert!(!lm.has_leases());
    assert!(!lm.should_publish(2000));
}

#[test]
fn invalid_candidates_are_ignored() {
    let mut lm = LeaseManager::new(600);
    assert!(!lm.update(&[lease(1, 10, 50)], 100)); // The candidate is already expired at the given time and is ignored.
    assert!(!lm.has_leases());
}

/// Liveness pruning drops the lease of a tunnel that has died immediately,
/// while a stable live set does not trigger a republication.
#[test]
fn update_live_prunes_dead_tunnels() {
    let mut lm = LeaseManager::new(600);
    assert!(lm.update_live(&[lease(1, 10, 700), lease(2, 20, 700)], 100));
    assert_eq!(lm.leases().len(), 2);
    // Tunnel 1 has failed, so its lease disappears now rather than at its end
    // date, exactly as the reference behaviour removes a failed tunnel from
    // the lease set.
    assert!(lm.update_live(&[lease(2, 20, 700)], 200));
    assert_eq!(lm.leases(), &[lease(2, 20, 700)]);
    // Offering the same live set again leaves it stable and does not trigger a
    // republication.
    assert!(!lm.update_live(&[lease(2, 20, 700)], 300));
    // When all tunnels are gone the set becomes empty, and there is nothing to
    // publish.
    assert!(lm.update_live(&[], 400));
    assert!(!lm.has_leases());
    // An already empty set remains empty without reporting a change.
    assert!(!lm.update_live(&[], 500));
}
