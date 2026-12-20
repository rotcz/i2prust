use super::*;
use std::net::{Ipv4Addr, Ipv6Addr};

const T0: u64 = 1_000_000;

fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

fn v6(s: &str) -> IpAddr {
    IpAddr::V6(s.parse::<Ipv6Addr>().expect("test IPv6 literal"))
}

/// Four peers in four different /16s, every one of them capped at the PPPoE figure of
/// 1492.
#[test]
fn uplink_estimator_infers_pppoe_ceiling_from_four_subnets() {
    let mut e = UplinkMtuEstimator::new(SSU2_MAX_PACKET_SIZE);
    for subnet in 0..4u8 {
        e.observe(v4(10, subnet, 0, 1), 1492, T0);
    }
    assert_eq!(e.infer(T0), Some(1492));
    assert_eq!(e.sample_count(T0), 4);
}

/// Four hosts behind a single /16 cast only one vote between them and cannot impose a
/// cap on us.
#[test]
fn uplink_estimator_dedups_one_subnet() {
    let mut e = UplinkMtuEstimator::new(SSU2_MAX_PACKET_SIZE);
    for host in 1..=4u8 {
        e.observe(v4(203, 0, 17, host), 1420, T0);
    }
    assert_eq!(e.sample_count(T0), 1);
    assert_eq!(e.infer(T0), None);
}

/// The maximum rule in miniature: four narrow peers first infer a cap, and then a
/// single full-size peer prevails and removes it.
#[test]
fn uplink_estimator_max_rule_beats_narrow_samples() {
    let mut e = UplinkMtuEstimator::new(SSU2_MAX_PACKET_SIZE);
    for subnet in 0..4u8 {
        e.observe(v4(10, subnet, 0, 1), 1420, T0);
    }
    assert_eq!(e.infer(T0), Some(1420));
    e.observe(v4(10, 9, 0, 1), SSU2_MAX_PACKET_SIZE, T0);
    assert_eq!(e.infer(T0), None);
    // The narrow witnesses are still remembered, though they no longer win the
    // argument.
    assert_eq!(e.sample_count(T0), 5);
}

/// A successful re-probe once the interval has elapsed lifts the inferred cap.
#[test]
fn uplink_estimator_reprobe_lifts_the_inferred_ceiling() {
    let mut e = UplinkMtuEstimator::new(SSU2_MAX_PACKET_SIZE);
    for subnet in 0..4u8 {
        e.observe(v4(10, subnet, 0, 1), 1492, T0);
    }
    assert_eq!(e.infer(T0), Some(1492));
    // Only one full-range session is granted in each interval.
    assert!(e.allow_full_scan(T0));
    assert!(!e.allow_full_scan(T0 + 60_000));
    let later = T0 + UPLINK_REPROBE_INTERVAL_MS;
    assert!(e.allow_full_scan(later));
    // The re-probe that proves the base size lets the cap fall at once.
    e.observe(v4(10, 7, 0, 1), SSU2_MAX_PACKET_SIZE, later);
    assert_eq!(e.infer(later), None);
}

/// Samples expire quietly: without fresh witnesses the cap eventually goes away.
#[test]
fn uplink_estimator_forgets_expired_samples() {
    let mut e = UplinkMtuEstimator::new(SSU2_MAX_PACKET_SIZE);
    for subnet in 0..4u8 {
        e.observe(v4(10, subnet, 0, 1), 1420, T0);
    }
    assert_eq!(e.infer(T0), Some(1420));
    assert_eq!(e.infer(T0 + UPLINK_SAMPLE_TTL_MS), None);
    assert_eq!(e.sample_count(T0 + UPLINK_SAMPLE_TTL_MS), 0);
}

/// `peek` reports the same value as `infer` while leaving the window and the
/// callback-visible state untouched, whereas `reset` clears both the witnesses and
/// the re-probe ticket.
#[test]
fn uplink_estimator_peek_is_read_only_and_reset_drops_everything() {
    let mut e = UplinkMtuEstimator::new(SSU2_MAX_PACKET_SIZE);
    for subnet in 0..4u8 {
        e.observe(v4(10, subnet, 0, 1), 1492, T0);
    }
    assert_eq!(e.peek(T0), (Some(1492), 4));
    // Expired samples vanish from the view even though nobody has pruned them yet.
    assert_eq!(e.peek(T0 + UPLINK_SAMPLE_TTL_MS), (None, 0));
    assert_eq!(e.sample_count(T0), 4, "peek did not prune");
    assert_eq!(e.infer(T0), Some(1492), "peek did not change the result");
    // The full-scan ticket belonged to the old network, and reset quietly arms it
    // again.
    assert!(e.allow_full_scan(T0));
    assert!(!e.allow_full_scan(T0 + 1));
    e.reset();
    assert_eq!(e.peek(T0), (None, 0));
    assert_eq!(e.infer(T0), None);
    assert_eq!(e.last_reprobe_ms, 0, "the ticket restarts with the window");
    for subnet in 0..4u8 {
        e.observe(v4(10, subnet, 0, 1), 1492, T0);
    }
    assert!(e.allow_full_scan(T0), "a reset window is re-probed at once");
}

/// IPv6 deduplication is per /32, and three distinct /32s below the base begin to
/// suffice only when a fourth subnet joins them.
#[test]
fn uplink_estimator_dedups_ipv6_by_slash_32() {
    let mut e = UplinkMtuEstimator::new(SSU2_MAX_PACKET_SIZE);
    e.observe(v6("2001:db8:1::1"), 1480, T0);
    e.observe(v6("2001:db8:9::1"), 1480, T0);
    assert_eq!(e.sample_count(T0), 1);
    e.observe(v6("2001:db1:1::1"), 1480, T0);
    e.observe(v6("2001:db2:1::1"), 1480, T0);
    assert_eq!(e.infer(T0), None);
    e.observe(v6("2001:db3:1::1"), 1480, T0);
    assert_eq!(e.infer(T0), Some(1480));
}
