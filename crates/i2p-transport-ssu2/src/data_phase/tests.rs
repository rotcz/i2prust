use super::*;

#[test]
fn clock_skew_helper() {
    assert!(!clock_skew_exceeded(1_789_123_457, 1_789_123_457));
    assert!(!clock_skew_exceeded(1_789_123_457 + 60, 1_789_123_457));
    assert!(clock_skew_exceeded(1_789_123_457 + 61, 1_789_123_457));
    assert!(clock_skew_exceeded(1_789_123_457 - 61, 1_789_123_457));
}

#[test]
fn send_process_roundtrip() {
    let send_keys = [0x11u8; 64];
    let intro = [0x22u8; 32];
    let plain = b"some data payload";
    let d = send_data(0x0102030405060708, 42, 0, &send_keys, &intro, plain);
    let p = process_data(0x0102030405060708, &send_keys, &d).unwrap();
    assert_eq!(p.packet_num, 42);
    assert_eq!(p.flags, 0);
    assert_eq!(p.plaintext, plain);
}

#[test]
fn process_data_rejects_bad_mac() {
    let send_keys = [0x11u8; 64];
    let intro = [0x22u8; 32];
    let plain = b"some data payload";
    let mut d = send_data(0x0102030405060708, 42, 0, &send_keys, &intro, plain);
    // A ciphertext byte outside the mask windows is corrupted here; the last
    // 12 bytes of the datagram feed the ll[1] mask, so the chosen byte lies
    // safely beyond their reach.
    let idx = d.len() - 20;
    d[idx] ^= 0x40;
    assert_eq!(
        process_data(0x0102030405060708, &send_keys, &d).unwrap_err(),
        DataPhaseError::BadAead
    );
}

#[test]
fn process_data_wrong_type() {
    let send_keys = [0x11u8; 64];
    let intro = [0x22u8; 32];
    let mut d = send_data(0x0102030405060708, 42, 0, &send_keys, &intro, b"payload 8");
    d[12] ^= 0x01; // Flipping the masked type bit makes the receiver read the type as 7.
    assert_eq!(
        process_data(0x0102030405060708, &send_keys, &d).unwrap_err(),
        DataPhaseError::WrongType { got: 7 }
    );
}

#[test]
fn ack_expansion_mirrors_i2pd() {
    let ack = Ack {
        ack_through: 10,
        acnt: 3,
        ranges: vec![(1, 2), (2, 1)],
    };
    // The first range is [10-3, 10]; then (1,2) skips one number below 7,
    // leaving last=5 and acking [4,5]; finally (2,1) skips two numbers below
    // 4, leaving last=1 and acking [1,1].
    assert_eq!(ack_packet_numbers(&ack), vec![7, 8, 9, 10, 4, 5, 1]);
    // With acnt == 0 the first range collapses to [ackThrough, ackThrough],
    // for firstPacketNum equals ackThrough minus zero.
    let ack = Ack {
        ack_through: 4,
        acnt: 0,
        ranges: vec![],
    };
    assert_eq!(ack_packet_numbers(&ack), vec![4]);
}

/// Golden byte vectors for the ack builder, hand-derived from the protocol's
/// ack-block encoding: `ackThrough` is the highest received packet, even
/// when it arrived out of sequence; `acnt` is the contiguous run below it;
/// and the remaining descending `(nacks, acks)` ranges follow. The live path
/// drives the bitmap rather than this struct.
#[test]
fn ack_from_window_matches_i2pd_create_ack_block_golden() {
    // Vector A covers packets 1..=10 together with out-of-sequence 12 and 14:
    // ackThrough=14, acnt=0, ranges=[(1,1),(1,11)], encoded as
    //   [0C][00 09][00 00 00 0E][00][01 01][01 0B]
    //   decode: ack {14}; (1,1) yields nack 13 and ack 12; (1,11) yields
    //   nack 11 and acks 0..=10.
    let mut w = AckWindow256::new();
    for seq in 1..=10u64 {
        assert!(w.on_receive(seq));
    }
    assert!(w.on_receive(12));
    assert!(w.on_receive(14));
    let ack = ack_from_window(&w, true);
    assert_eq!(
        ack,
        Ack {
            ack_through: 14,
            acnt: 0,
            ranges: vec![(1, 1), (1, 11)],
        }
    );
    assert_eq!(
        ack_block(&ack),
        vec![0x0C, 0x00, 0x09, 0x00, 0x00, 0x00, 0x0E, 0x00, 0x01, 0x01, 0x01, 0x0B]
    );
    assert_eq!(
        ack_packet_numbers(&ack),
        vec![14, 12, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10]
    );

    // Vector B covers the contiguous run 0..=255, with acnt reaching its cap
    // of SSU2_MAX_NUM_ACNT: ackThrough=255, acnt=255, and no ranges, encoded
    // as
    //   [0C][00 05][00 00 00 FF][FF]
    let mut w = AckWindow256::new();
    for seq in 1..=255u64 {
        assert!(w.on_receive(seq));
    }
    let ack = ack_from_window(&w, true);
    assert_eq!(
        ack,
        Ack {
            ack_through: 255,
            acnt: 255,
            ranges: vec![],
        }
    );
    assert_eq!(
        ack_block(&ack),
        vec![0x0C, 0x00, 0x05, 0x00, 0x00, 0x00, 0xFF, 0xFF]
    );

    // Vector C covers packets 1..=3 followed by 5, leaving a gap at 4:
    // ackThrough=5, acnt=0, ranges=[(1,4)], encoded as
    //   [0C][00 07][00 00 00 05][00][01 04]
    //   decode: ack {5}; (1,4) yields nack 4 and acks 0..=3.
    let mut w = AckWindow256::new();
    for seq in 1..=3u64 {
        assert!(w.on_receive(seq));
    }
    assert!(w.on_receive(5));
    let ack = ack_from_window(&w, true);
    assert_eq!(
        ack,
        Ack {
            ack_through: 5,
            acnt: 0,
            ranges: vec![(1, 4)],
        }
    );
    assert_eq!(
        ack_block(&ack),
        vec![0x0C, 0x00, 0x07, 0x00, 0x00, 0x00, 0x05, 0x00, 0x01, 0x04]
    );
    assert_eq!(ack_packet_numbers(&ack), vec![5, 0, 1, 2, 3]);

    // Vector D carries only packet 1, which folds into the contiguous
    // counter: ackThrough=1, acnt=1, with packet 0 covered exactly as the
    // reference rule `min(ackThrough, 255)` prescribes, encoded as
    //   [0C][00 05][00 00 00 01][01]
    let mut w = AckWindow256::new();
    assert!(w.on_receive(1));
    let ack = ack_from_window(&w, true);
    assert_eq!(
        ack,
        Ack {
            ack_through: 1,
            acnt: 1,
            ranges: vec![],
        }
    );
    assert_eq!(
        ack_block(&ack),
        vec![0x0C, 0x00, 0x05, 0x00, 0x00, 0x00, 0x01, 0x01]
    );
    assert_eq!(ack_packet_numbers(&ack), vec![0, 1]);

    // Vector E covers packets 1..=10 together with 12, 14, and 15, a
    // one-element run below the top: ackThrough=15, acnt=1,
    // ranges=[(1,1),(1,11)], encoded as
    //   [0C][00 09][00 00 00 0F][01][01 01][01 0B]
    //   decode: acks {14,15}; (1,1) yields nack 13 and ack 12; (1,11)
    //   yields nack 11 and acks 0..=10.
    let mut w = AckWindow256::new();
    for seq in 1..=10u64 {
        assert!(w.on_receive(seq));
    }
    assert!(w.on_receive(12));
    assert!(w.on_receive(14));
    assert!(w.on_receive(15));
    let ack = ack_from_window(&w, true);
    assert_eq!(
        ack,
        Ack {
            ack_through: 15,
            acnt: 1,
            ranges: vec![(1, 1), (1, 11)],
        }
    );
    assert_eq!(
        ack_block(&ack),
        vec![0x0C, 0x00, 0x09, 0x00, 0x00, 0x00, 0x0F, 0x01, 0x01, 0x01, 0x01, 0x0B]
    );
    assert_eq!(
        ack_packet_numbers(&ack),
        vec![14, 15, 12, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10]
    );
}

/// SSU2 retransmits always carry a fresh packet number, so a number that was lost
/// never arrives after all, and the window must go on accepting packets past that
/// permanent hole; the ack block must confirm the current packets without ever
/// claiming the lost one.
#[test]
fn ack_window_survives_a_permanent_hole() {
    let mut w = AckWindow256::new();
    for seq in 2..=600u64 {
        assert!(w.on_receive(seq), "packet {seq} accepted past the hole");
    }
    let ack = ack_from_window(&w, true);
    assert_eq!(ack.ack_through, 600);
    assert_eq!(ack.acnt, 255);
    let expanded = ack_packet_numbers(&ack);
    assert_eq!(expanded, (345..=600).collect::<Vec<_>>());
    assert!(!expanded.contains(&1), "the lost packet is never acked");
}

/// Round-trips `ack_from_window` into `ack_packet_numbers` for a series
/// with several holes: the expansion must equal the received set, together
/// with the implicitly acknowledged packet 0, and survive the wire encoding.
#[test]
fn ack_window_round_trips_with_multiple_holes() {
    let mut w = AckWindow256::new();
    let mut received: Vec<u32> = Vec::new();
    for seq in 1..=20u64 {
        if matches!(seq, 7 | 13 | 14) {
            continue;
        }
        assert!(w.on_receive(seq));
        received.push(seq as u32);
    }
    for seq in [25u64, 30, 31] {
        assert!(w.on_receive(seq));
        received.push(seq as u32);
    }
    received.push(0); // The builder always acknowledges packet 0 alongside the received set.

    let ack = ack_from_window(&w, true);
    let parsed =
        crate::wire::parse_ack_block(&ack_block(&ack)[3..]).expect("ack block roundtrip");
    assert_eq!(parsed, ack);

    let mut expanded = ack_packet_numbers(&parsed);
    expanded.sort_unstable();
    received.sort_unstable();
    assert_eq!(expanded, received);
}

/// A regression guard: when `acks == last + 1`, the expression
/// `first = last - acks + 1` used to underflow, panicking in debug builds
/// and wrapping in release builds to a poisoned range.
#[test]
fn ack_range_no_underflow() {
    let ack = Ack {
        ack_through: 4,
        acnt: 0,
        ranges: vec![(1, 3)],
    };
    // Here last = 4-1-1 = 2 and acks = 3, equal to last+1, so first = 0; the
    // wrapping semantics are preserved without the panic.
    assert_eq!(ack_packet_numbers(&ack), vec![4, 0, 1, 2]);
}

#[test]
fn fragment_reassembly_in_order() {
    let mut asm = FragmentAssembler::new();
    let first = b"\x04\xde\xad\xbe\xef\x00\x00\x00\x0aHEAD";
    assert_eq!(asm.on_first_fragment(first, 1000).unwrap(), None);
    assert_eq!(
        asm.on_follow_on_fragment(1, false, 0xdeadbeef, b"BODY", 1001)
            .unwrap(),
        None
    );
    let (msg_id, frame) = asm
        .on_follow_on_fragment(2, true, 0xdeadbeef, b"TAIL", 1002)
        .unwrap()
        .unwrap();
    assert_eq!(msg_id, 0xdeadbeef);
    assert_eq!(frame, b"\x04\xde\xad\xbe\xef\x00\x00\x00\x0aHEADBODYTAIL");
    assert!(asm.is_empty());
}

#[test]
fn fragment_reassembly_out_of_order() {
    let mut asm = FragmentAssembler::new();
    // The follow-on fragments arrive ahead of the first fragment.
    assert_eq!(
        asm.on_follow_on_fragment(2, true, 0x00c0ffee, b"TAIL", 1000)
            .unwrap(),
        None
    );
    assert_eq!(
        asm.on_follow_on_fragment(1, false, 0x00c0ffee, b"BODY", 1001)
            .unwrap(),
        None
    );
    // The short frame carries the message id in big-endian order: 0x00c0ffee.
    let first = b"\x04\x00\xc0\xff\xee\x00\x00\x00\x0aHEAD";
    let (msg_id, frame) = asm.on_first_fragment(first, 1002).unwrap().unwrap();
    assert_eq!(msg_id, 0x00c0ffee);
    assert_eq!(frame, b"\x04\x00\xc0\xff\xee\x00\x00\x00\x0aHEADBODYTAIL");
}

#[test]
fn fragment_duplicate_and_invalid() {
    let mut asm = FragmentAssembler::new();
    let first = b"\x04\xde\xad\xbe\xef\x00\x00\x00\x0aHEAD";
    asm.on_first_fragment(first, 1000).unwrap();
    asm.on_follow_on_fragment(1, false, 0xdeadbeef, b"BODY", 1001)
        .unwrap();
    // A duplicate of fragment 1 is ignored.
    assert_eq!(
        asm.on_follow_on_fragment(1, false, 0xdeadbeef, b"BODY", 1002)
            .unwrap(),
        None
    );
    // Fragments numbered 0 and 64 are both invalid.
    assert_eq!(
        asm.on_follow_on_fragment(0, false, 0xdeadbeef, b"x", 1003)
            .unwrap_err(),
        DataPhaseError::InvalidFragment { frag_num: 0 }
    );
    assert_eq!(
        asm.on_follow_on_fragment(64, false, 0xdeadbeef, b"x", 1003)
            .unwrap_err(),
        DataPhaseError::InvalidFragment { frag_num: 64 }
    );
}

/// A regression guard a peer could once flood the same future fragment numbers and
/// grow `out_of_sequence` without bound until the 30 s cleanup ran, whereas
/// duplicates are now dropped at insert.
#[test]
fn fragment_out_of_sequence_flood_is_deduped_and_capped() {
    let mut asm = FragmentAssembler::new();
    let last = SSU2_MAX_NUM_FRAGMENTS - 1;
    // Every follow-on number from 2 through 63 is flooded 500 times each, in
    // reverse order and before the first fragment arrives.
    for _ in 0..500 {
        for n in (2..=last).rev() {
            asm.on_follow_on_fragment(n, n == last, 0x22, b"x", 1000)
                .unwrap();
        }
    }
    // Only the 62 distinct numbers survive, every duplicate having been dropped.
    assert_eq!(asm.out_of_sequence_count(0x22), 62);
    // Reassembly still completes as soon as fragment 1 arrives.
    let first = b"\x04\x00\x00\x00\x22\x00\x00\x00\x0aHEAD";
    assert_eq!(asm.on_first_fragment(first, 1001).unwrap(), None);
    let (msg_id, frame) = asm
        .on_follow_on_fragment(1, false, 0x22, b"x", 1001)
        .unwrap()
        .unwrap();
    assert_eq!(msg_id, 0x22);
    assert_eq!(frame.len(), first.len() + 63); // The tail consists of fragments 1 through 63.
    assert!(frame[first.len()..].iter().all(|b| *b == b'x'));
    assert!(asm.is_empty());
}

/// Buffering an out-of-sequence fragment refreshes the cleanup timer, so an
/// assembly still receiving stragglers is granted a fresh span of time.
#[test]
fn fragment_out_of_sequence_refreshes_cleanup_timer() {
    let mut asm = FragmentAssembler::new();
    asm.on_follow_on_fragment(2, false, 0x33, b"x", 1000)
        .unwrap();
    asm.on_follow_on_fragment(3, true, 0x33, b"y", 5000)
        .unwrap();
    let timeout_ms = SSU2_INCOMPLETE_MESSAGES_CLEANUP_TIMEOUT_SECS * 1000;
    asm.cleanup(5000 + timeout_ms, timeout_ms);
    assert!(!asm.is_empty());
    asm.cleanup(5000 + timeout_ms + 1, timeout_ms);
    assert!(asm.is_empty());
}

#[test]
fn fragment_cleanup() {
    let mut asm = FragmentAssembler::new();
    let timeout_ms = SSU2_INCOMPLETE_MESSAGES_CLEANUP_TIMEOUT_SECS * 1000;
    asm.on_first_fragment(b"\x12\xde\xad\xbe\xef\x00\x00\x00\x0aHEAD", 1000)
        .unwrap();
    // At exactly the timeout the assembly is kept, since deletion occurs only
    // once the age is strictly greater than the timeout.
    asm.cleanup(1000 + timeout_ms, timeout_ms);
    assert!(!asm.is_empty());
    asm.cleanup(1000 + timeout_ms + 1, timeout_ms);
    assert!(asm.is_empty());
}

#[test]
fn payload_dispatch() {
    #[derive(Default)]
    struct Recorder {
        datetimes: Vec<u32>,
        msgs: Vec<(u32, Vec<u8>)>,
        acks: Vec<Ack>,
        terminations: Vec<(u64, u8)>,
    }
    impl PayloadHandler for Recorder {
        fn on_datetime(&mut self, secs: u32) {
            self.datetimes.push(secs);
        }
        fn on_i2np(&mut self, msg: I2npMessage, msg_id: u32, _exp: u32) {
            self.msgs.push((msg_id, msg.payload));
        }
        fn on_ack(&mut self, ack: Ack) {
            self.acks.push(ack);
        }
        fn on_termination(&mut self, num: u64, reason: u8) {
            self.terminations.push((num, reason));
        }
    }

    let mut payload = Vec::new();
    payload.extend_from_slice(&crate::wire::datetime_block(1789123456789));
    payload.extend_from_slice(&crate::wire::i2np_block(
        &[
            18, 0xde, 0xad, 0xbe, 0xef, 0x6a, 0xa3, 0xdd, 0x9f, b'h', b'i',
        ], // Type 18 identifies the payload as TunnelData.
    ));
    payload.extend_from_slice(&crate::wire::ack_block(&Ack {
        ack_through: 9,
        acnt: 2,
        ranges: vec![],
    }));
    payload.extend_from_slice(&crate::wire::termination_block(7, 1234));

    let mut rec = Recorder::default();
    process_payload(&payload, &mut rec).unwrap();
    assert_eq!(rec.datetimes, vec![0x6aa3db81]);
    assert_eq!(rec.msgs, vec![(0xdeadbeef, b"hi".to_vec())]);
    assert_eq!(
        rec.acks,
        vec![Ack {
            ack_through: 9,
            acnt: 2,
            ranges: vec![]
        }]
    );
    assert_eq!(rec.terminations, vec![(1234, 7)]);
}
