use super::*;

fn ip(last: u8) -> IpAddr {
    IpAddr::from([10, 9, 0, last])
}

fn throttle() -> LogThrottle {
    LogThrottle::new(Duration::from_secs(60), Duration::from_secs(60), 2)
}

#[test]
fn first_occurrence_emits_then_suppresses_until_the_window_ends() {
    let t = throttle();
    let now = Instant::now();
    assert_eq!(
        t.decide_at("a", ip(1), now),
        Decision::Emit { suppressed: 0 }
    );
    assert_eq!(t.decide_at("a", ip(1), now), Decision::Suppress);
    assert_eq!(
        t.decide_at("a", ip(1), now + Duration::from_secs(1)),
        Decision::Suppress
    );
    // A new window is an occasion to speak once more, and the line reports how many occurrences were kept back while the throttle remained quiet.
    assert_eq!(
        t.decide_at("a", ip(1), now + Duration::from_secs(61)),
        Decision::Emit { suppressed: 2 }
    );
}

#[test]
fn unique_ip_sweep_is_capped_by_the_class_budget() {
    let t = throttle();
    let now = Instant::now();
    // The budget is 2 per minute even though every IP is new, which is the live87 pattern of 2280 distinct addresses among 2479 connections.
    let mut emitted = 0;
    for i in 1..=10u8 {
        if let Decision::Emit { .. } = t.decide_at("sweep", ip(i), now) {
            emitted += 1;
        }
    }
    assert_eq!(emitted, 2, "class budget must cap a unique-IP sweep");
    // Another class keeps its own budget, untouched by the first class's exhaustion.
    assert_eq!(
        t.decide_at("other", ip(1), now),
        Decision::Emit { suppressed: 0 }
    );
    // When the next class window opens, the suppressed count is reported once, a small reckoning of the lines that were held back.
    assert_eq!(
        t.decide_at("sweep", ip(99), now + Duration::from_secs(61)),
        Decision::Emit { suppressed: 8 }
    );
}

#[test]
fn classes_and_ips_are_independent() {
    let t = throttle();
    let now = Instant::now();
    assert_eq!(
        t.decide_at("a", ip(1), now),
        Decision::Emit { suppressed: 0 }
    );
    assert_eq!(
        t.decide_at("b", ip(1), now),
        Decision::Emit { suppressed: 0 }
    );
    assert_eq!(
        t.decide_at("a", ip(2), now),
        Decision::Emit { suppressed: 0 }
    );
    assert_eq!(t.decide_at("a", ip(1), now), Decision::Suppress);
}

#[test]
fn handshake_errors_are_classified() {
    assert_eq!(
        classify_handshake_error("hybrid e1 read timeout (got 64 of 816 bytes)"),
        Some("e1-stall")
    );
    assert_eq!(
        classify_handshake_error("hybrid e1 closed after 32 of 816 bytes"),
        Some("e1-stall")
    );
    assert_eq!(
        classify_handshake_error("SessionRequest options AEAD failed: tag"),
        Some("options-aead")
    );
    assert_eq!(classify_handshake_error("early eof"), Some("early-eof"));
    assert_eq!(
        classify_handshake_error(
            "SessionConfirmed: published NTCP2 host mismatch (published 127.0.0.1, actual 203.0.113.7)"
        ),
        Some("sc-host")
    );
    assert_eq!(classify_handshake_error("SessionRequest too short"), None);
    assert_eq!(
        classify_handshake_error("SessionConfirmed part2 AEAD failed: tag"),
        None
    );
}
