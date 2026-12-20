use super::constant_time_eq;

#[test]
fn test_equal_secrets_match() {
    assert!(constant_time_eq(b"hunter2-token", b"hunter2-token"));
    assert!(constant_time_eq(b"", b""));
}

#[test]
fn test_different_secrets_do_not_match() {
    assert!(!constant_time_eq(b"hunter2-token", b"hunter3-token"));
    assert!(!constant_time_eq(b"aaaa", b"aaab"));
}

#[test]
fn test_different_lengths_do_not_match() {
    assert!(!constant_time_eq(b"secret", b"secret-longer"));
    assert!(!constant_time_eq(b"secret", b"secre"));
    assert!(!constant_time_eq(b"", b"x"));
}
