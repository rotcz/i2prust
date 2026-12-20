use super::*;

#[test]
fn test_packet_header_roundtrip() {
    let nacks = vec![100u32, 200, 300];
    let options = b"test_options";
    let p = Packet::new_header(
        0x12345678,
        0x9abcdef0,
        42,
        10,
        &nacks,
        PACKET_FLAG_SYNCHRONIZE | PACKET_FLAG_CLOSE,
        5000, // The resend delay is given in milliseconds but written as seconds, so 5000 becomes a single byte of five.
        options,
    );
    assert_eq!(p.send_stream_id(), 0x12345678);
    assert_eq!(p.recv_stream_id(), 0x9abcdef0);
    assert_eq!(p.seqn(), 42);
    assert_eq!(p.ack_through(), 10);
    assert_eq!(p.nack_count(), 3);
    assert_eq!(p.nack(0), 100);
    assert_eq!(p.nack(1), 200);
    assert_eq!(p.nack(2), 300);
    assert_eq!(p.resend_delay(), 5000);
    assert!(p.is_syn());
    assert!(p.is_close());
    assert!(!p.is_reset());
    assert_eq!(p.options(), options);
    assert_eq!(p.payload_len(), 0);
}

#[test]
fn test_packet_from_bytes() {
    let nacks = vec![1u32, 2];
    let options = b"opt";
    let mut p = Packet::new_header(1, 2, 3, 4, &nacks, PACKET_FLAG_NO_ACK, 100, options);
    p.append_payload(b"hello world");

    let bytes = p.buf.clone();
    let parsed = Packet::from_bytes(&bytes).unwrap();
    assert_eq!(parsed.send_stream_id(), 1);
    assert_eq!(parsed.recv_stream_id(), 2);
    assert_eq!(parsed.seqn(), 3);
    assert_eq!(parsed.ack_through(), 4);
    assert_eq!(parsed.nack_count(), 2);
    assert_eq!(parsed.nack(0), 1);
    assert_eq!(parsed.nack(1), 2);
    assert!(parsed.is_no_ack());
    assert_eq!(parsed.options(), options);
    assert_eq!(parsed.payload(), b"hello world");
}

#[test]
fn test_packet_too_short() {
    let result = Packet::from_bytes(&[0u8; 10]);
    assert!(result.is_err());
}

#[test]
fn test_packet_no_payload() {
    let p = Packet::new_header(1, 2, 3, 4, &[], 0, 0, &[]);
    assert_eq!(p.payload_len(), 0);
    assert!(p.payload().is_empty());
}

/// `nackCount` is one byte on the wire. Only an initial SYN uses exactly eight
/// words (the destination hash); an ACK must serialize its whole list instead of
/// silently truncating it.
#[test]
fn header_serializes_up_to_255_nacks() {
    let nacks: Vec<u32> = (1..=u8::MAX as u32).collect();
    let p = Packet::new_header(1, 2, 3, 255, &nacks, 0, 0, &[]);
    assert_eq!(p.nack_count(), u8::MAX);
    assert_eq!(p.nacks(), nacks);
    let parsed = Packet::from_bytes(&p.buf).unwrap();
    assert_eq!(parsed.nacks(), nacks);
}
