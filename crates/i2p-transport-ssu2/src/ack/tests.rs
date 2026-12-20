use super::*;

/// The window once moved its base only when the *contiguous* prefix advanced: with
/// the sequence 3, 1, 4, the shifted bits discarded the new 4 as a duplicate and
/// accepted the repeated 3 in its place.
#[test]
fn out_of_order_receives_advance_the_window() {
    let mut w = AckWindow256::new();
    assert!(w.on_receive(3));
    assert!(w.on_receive(1));
    assert!(w.on_receive(4));
    assert!(!w.on_receive(3), "duplicate inside the window is rejected");
    assert_eq!(w.highest_received, 4);
    assert!(w.contains(1) && w.contains(3) && w.contains(4));
    assert!(!w.contains(2), "packet 2 never arrived");
}

/// A permanently lost number must not freeze the window: SSU2 retransmits
/// always use a fresh packet number, so number 1 never arrives and everything
/// after it must still be accepted.
#[test]
fn permanent_hole_does_not_freeze_the_window() {
    let mut w = AckWindow256::new();
    for seq in 2..=600u64 {
        assert!(w.on_receive(seq), "packet {seq} accepted past the hole");
    }
    assert!(!w.contains(1), "the lost number is not claimed as received");
    assert_eq!(w.highest_received, 600);
}

/// Late datagrams are accepted once while they are still inside the window, and
/// rejected once they have fallen out of it.
#[test]
fn late_datagrams_inside_and_outside_the_window() {
    let mut w = AckWindow256::new();
    for seq in 1..=10u64 {
        if seq != 5 {
            assert!(w.on_receive(seq));
        }
    }
    assert!(w.on_receive(5), "late but still inside the window");
    assert!(!w.on_receive(5), "the second copy is a duplicate");
    assert!(w.on_receive(300), "a jump of >= 256 resets the window");
    assert!(!w.on_receive(44), "256 below the top is outside the window");
    assert!(w.on_receive(45), "255 below the top is still inside");
}
