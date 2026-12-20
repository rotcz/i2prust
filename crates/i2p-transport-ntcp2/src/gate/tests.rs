use super::*;

fn ip(last: u8) -> IpAddr {
    IpAddr::from([10, 0, 0, last])
}

#[test]
fn second_handshake_from_the_same_ip_is_duplicate() {
    let gate = Arc::new(InboundGate::new());
    let slot = gate.try_enter(ip(1)).expect("first admitted");
    assert_eq!(gate.active(), 1);
    assert_eq!(gate.try_enter(ip(1)).unwrap_err(), Reject::Duplicate);
    drop(slot);
    assert_eq!(gate.active(), 0);
    // A retry made after the first handshake has ended is admitted, for the rule guards only concurrent attempts and not the peer's patience.
    assert!(gate.try_enter(ip(1)).is_ok());
}

#[test]
fn explicit_release_is_idempotent_and_frees_the_ip() {
    let gate = Arc::new(InboundGate::new());
    let mut slot = gate.try_enter(ip(2)).expect("admitted");
    slot.release();
    slot.release();
    assert_eq!(gate.active(), 0);
    // This is the establishment path: with the slot returned, the peer may re-dial at once.
    assert!(gate.try_enter(ip(2)).is_ok());
}

#[test]
fn per_ip_attempt_budget_is_enforced_and_resets_with_the_window() {
    let gate = Arc::new(InboundGate::new());
    let now = Instant::now();
    for _ in 0..IP_MAX_ATTEMPTS {
        let slot = gate.try_enter_at(ip(3), now).expect("within budget");
        drop(slot);
    }
    assert_eq!(
        gate.try_enter_at(ip(3), now).unwrap_err(),
        Reject::IpThrottled
    );
    // Another IP is untouched by the exhaustion of a neighbour's budget.
    assert!(gate.try_enter_at(ip(4), now).is_ok());
    // A new window gives the budget back, as though the past minute had been forgiven.
    let later = now + IP_ATTEMPT_WINDOW + Duration::from_millis(1);
    assert!(gate.try_enter_at(ip(3), later).is_ok());
}

#[test]
fn concurrency_limit_returns_busy() {
    let gate = Arc::new(InboundGate::new());
    let mut slots = Vec::new();
    for i in 0..MAX_CONCURRENT_HANDSHAKES {
        slots.push(
            gate.try_enter(IpAddr::from([10, 1, (i / 250) as u8, (i % 250) as u8 + 1]))
                .expect("within the limit"),
        );
    }
    assert_eq!(gate.active(), MAX_CONCURRENT_HANDSHAKES);
    assert_eq!(gate.try_enter(ip(9)).unwrap_err(), Reject::Busy);
    slots.clear();
    assert_eq!(gate.active(), 0);
    assert!(gate.try_enter(ip(9)).is_ok());
}
