use super::*;

#[test]
fn accepted_and_rejected_connections_are_counted() {
    let activity = ListenerActivity::default();
    assert_eq!(activity.snapshot(), ListenerSnapshot::default());

    let first = activity.accepted();
    let second = activity.accepted();
    activity.rejected();
    assert_eq!(
        activity.snapshot(),
        ListenerSnapshot {
            active: 2,
            total: 2,
            rejected: 1,
        }
    );

    drop(first);
    assert_eq!(activity.snapshot().active, 1);
    drop(second);
    assert_eq!(
        activity.snapshot(),
        ListenerSnapshot {
            active: 0,
            total: 2,
            rejected: 1,
        },
        "closing a connection must not touch the totals"
    );
}

#[test]
fn request_stage_guard_tracks_oldest_and_clears_on_drop() {
    let _diag = i2p_metrics::diag::test_support::DiagScopeGuard::enable_group(
        i2p_metrics::DiagGroup::ClientProxy,
    );
    let activity = RequestActivity::default();
    assert_eq!(activity.snapshot(), RequestActivitySnapshot::default());

    let mut guard = activity.guard(RequestStage::Resolve);
    assert_eq!(activity.snapshot().resolve_active, 1);
    std::thread::sleep(std::time::Duration::from_millis(20));
    assert!(activity.snapshot().resolve_oldest_ms > 0);

    guard.enter(RequestStage::Gate);
    activity.note_gate_rejected();
    std::thread::sleep(std::time::Duration::from_millis(30));
    // A second waiter that has only just arrived must not reset
    // `gate_oldest_ms` to its own near-zero age; the snapshot keeps faith with
    // the oldest waiter still parked and reports its patient count.
    let newer = activity.guard(RequestStage::Gate);
    let snap = activity.snapshot();
    assert_eq!(snap.resolve_active, 0);
    assert_eq!(snap.resolve_oldest_ms, 0);
    assert_eq!(snap.gate_waiters, 2);
    assert!(
        snap.gate_oldest_ms >= 20,
        "newer arrival hid the older waiter's age: {snap:?}"
    );
    assert_eq!(snap.dial_active, 0);
    assert_eq!(snap.transfer_active, 0);
    assert_eq!(snap.gate_rejected, 1);

    drop(guard);
    let after_older = activity.snapshot();
    assert_eq!(after_older.gate_waiters, 1);
    assert!(
        after_older.gate_oldest_ms <= snap.gate_oldest_ms,
        "remaining waiter cannot be older than the dropped head"
    );

    drop(newer);
    let cleared = activity.snapshot();
    assert_eq!(cleared.gate_waiters, 0);
    assert_eq!(cleared.gate_oldest_ms, 0);
    assert_eq!(cleared.gate_rejected, 1, "cumulative counter survives");
}
