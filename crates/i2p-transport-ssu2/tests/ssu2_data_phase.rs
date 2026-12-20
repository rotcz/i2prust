//! Regression tests for the SSU2 data-phase wire format.
//!
//! Golden datagrams were generated independently by `gen_ssu2_data_vectors.py`, a
//! from-scratch Python implementation of ChaCha20, Poly1305 and AEAD checked
//! against RFC 8439, and are joined here by block-codec round-trips and a loopback
//! transfer under the keys derived by the handshake.

use i2p_transport_ssu2::data_phase::{
    ack_block, ack_from_window, ack_packet_numbers, clock_skew_exceeded, process_data,
    process_payload, send_data, AckWindow256, DataPhaseError, FragmentAssembler, PayloadHandler,
    PeerTestEvent, RelayEvent,
};
use i2p_transport_ssu2::wire::{
    ack_block as wire_ack_block, datetime_block, first_fragment_block, first_packet_number_block,
    follow_on_fragment_block, next_nonce_block, parse_ack_block, peer_test_block, relay_intro_block,
    relay_request_block, relay_response_block, relay_tag_block, relay_tag_request_block,
    termination_block, Ack, BlockParser, BlockType,
};

fn h(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

const SEND_KEYS: [u8; 64] = {
    let mut k = [0u8; 64];
    let mut i = 0;
    while i < 64 {
        k[i] = i as u8;
        i += 1;
    }
    k
};
const PEER_INTRO: [u8; 32] = [0x55; 32];
const DEST_CONN: u64 = 0x0102030405060708;

// The golden values below were produced by `gen_ssu2_data_vectors.py`.
const DATA_PLAIN: &str = "0000046aa3db8103001212deadbeef6aa3dd9f68656c6c6f206932700c0009123456780701020304fe000b0000000000000000000000";
const DATA_DATAGRAM: &str = "6a94314554d97b22f115e9772b38e30ee4576fc85dbf1ed6a755a756ab5b9731f11cea8baf10f0e3778c31a497607b9229463b115bf8370ffabc1b6378fc06f9c0a952be7cb59ed8611e21715514f85bfb0ff03af128";
const ACK_BLOCK: &str = "0c0009123456780701020304";
const FIRST_FRAGMENT: &str = "04001212deadbeef6aa3dd9f68656c6c6f20693270";
const FOLLOW_ON: &str = "05000e040badc0de667261672064617461";
const FOLLOW_ON_LAST: &str = "050009070badc0de7461696c";

#[test]
fn golden_data_datagram() {
    let plain = h(DATA_PLAIN);
    let datagram = send_data(DEST_CONN, 42, 0, &SEND_KEYS, &PEER_INTRO, &plain);
    assert_eq!(datagram, h(DATA_DATAGRAM), "Data datagram golden bytes");

    // On the receiver side the connection identifier arrives by way of server routing.
    let packet = process_data(DEST_CONN, &SEND_KEYS, &datagram).unwrap();
    assert_eq!(packet.packet_num, 42);
    assert_eq!(packet.flags, 0);
    assert_eq!(packet.plaintext, plain);
}

#[test]
fn golden_blocks() {
    // The Ack payload comprises ackThrough, acnt and 2 ranges.
    let ack = Ack {
        ack_through: 0x12345678,
        acnt: 7,
        ranges: vec![(1, 2), (3, 4)],
    };
    assert_eq!(wire_ack_block(&ack), h(ACK_BLOCK));
    let parsed = parse_ack_block(&h(ACK_BLOCK)[3..]).unwrap();
    assert_eq!(parsed, ack);
    assert_eq!(ack_block(&ack), h(ACK_BLOCK));

    // The fragment blocks are checked next.
    let frame = h("12deadbeef6aa3dd9f68656c6c6f20693270");
    assert_eq!(first_fragment_block(&frame), h(FIRST_FRAGMENT));
    assert_eq!(
        follow_on_fragment_block(2, false, 0x0badc0de, b"frag data"),
        h(FOLLOW_ON)
    );
    assert_eq!(
        follow_on_fragment_block(3, true, 0x0badc0de, b"tail"),
        h(FOLLOW_ON_LAST)
    );

    // The four blocks that follow are Termination, DateTime, FirstPacketNumber and
    // NextNonce.
    assert_eq!(
        termination_block(7, 0).as_slice(),
        h("060009000000000000000007").as_slice()
    );
    // Reason 22 stands for `eSSU2TerminationReasonReplacedByNewSession`, and the block
    // obeys the layout [06][size=9][recvPacketNum BE][reason] laid down by
    // `CreateTerminationBlock`.
    assert_eq!(
        termination_block(22, 0).as_slice(),
        h("060009000000000000000016").as_slice()
    );
    assert_eq!(datetime_block(1789123456789).as_slice(), h("0000046aa3db81").as_slice());
    assert_eq!(
        first_packet_number_block(0x11223344).as_slice(),
        h("14000411223344").as_slice()
    );
    assert_eq!(
        next_nonce_block(0x55667788).as_slice(),
        h("0b000455667788").as_slice()
    );
}

#[test]
fn payload_dispatch_golden() {
    #[derive(Default, Debug)]
    struct Rec {
        datetimes: Vec<u32>,
        msgs: Vec<(u32, u32, Vec<u8>)>, // Each tuple holds `msg_id`, `exp_secs` and the payload, in that order.
        acks: Vec<Ack>,
    }
    impl PayloadHandler for Rec {
        fn on_datetime(&mut self, secs: u32) {
            self.datetimes.push(secs);
        }
        fn on_i2np(&mut self, msg: i2p_i2np::msg::I2npMessage, msg_id: u32, exp: u32) {
            self.msgs.push((msg_id, exp, msg.payload));
        }
        fn on_ack(&mut self, ack: Ack) {
            self.acks.push(ack);
        }
    }
    let mut rec = Rec::default();
    process_payload(&h(DATA_PLAIN), &mut rec).unwrap();
    assert_eq!(rec.datetimes, vec![0x6aa3db81]);
    assert_eq!(rec.msgs, vec![(0xdeadbeef, 0x6aa3dd9f, b"hello i2p".to_vec())]);
    assert_eq!(
        rec.acks,
        vec![Ack {
            ack_through: 0x12345678,
            acnt: 7,
            ranges: vec![(1, 2), (3, 4)],
        }]
    );
}

#[test]
fn fragmented_i2np_loopback() {
    // An NTCP2 short frame is split into FirstFragment and FollowOnFragment blocks,
    // passed through the data phase, reassembled and finally decoded.
    let frame = i2p_i2np::msg::I2npMessage {
        msg_type: i2p_i2np::msg::I2npMessageType::DatabaseLookup,
        payload: b"fragmented lookup payload".to_vec(),
    }
    .encode_ntcp2(0x10203040, 0x6aa3dd9f);

    let split = 12;
    let follow = follow_on_fragment_block(1, true, 0x10203040, &frame[split..]);
    let mut payload = Vec::new();
    payload.extend_from_slice(&datetime_block(1789123456789));
    payload.extend_from_slice(&first_fragment_block(&frame[..split]));
    payload.extend_from_slice(&follow);

    let datagram = send_data(DEST_CONN, 7, 0, &SEND_KEYS, &PEER_INTRO, &payload);
    let packet = process_data(DEST_CONN, &SEND_KEYS, &datagram).unwrap();

    // `HandlePayload` and `FragmentAssembler` together reconstruct the original frame.
    #[derive(Default)]
    struct Asm {
        assembler: FragmentAssembler,
        msgs: Vec<(u32, Vec<u8>)>,
    }
    impl PayloadHandler for Asm {
        fn on_first_fragment(&mut self, frame: &[u8]) {
            if let Ok(Some((msg_id, full))) = self.assembler.on_first_fragment(frame, 1000) {
                self.msgs.push((msg_id, full));
            }
        }
        fn on_follow_on_fragment(&mut self, frag: u8, last: bool, msg_id: u32, data: &[u8]) {
            if let Ok(Some((msg_id, full))) =
                self.assembler.on_follow_on_fragment(frag, last, msg_id, data, 1000)
            {
                self.msgs.push((msg_id, full));
            }
        }
    }
    let mut asm = Asm::default();
    process_payload(&packet.plaintext, &mut asm).unwrap();
    assert_eq!(asm.msgs.len(), 1);
    let (msg_id, full) = &asm.msgs[0];
    assert_eq!(*msg_id, 0x10203040);
    let (msg, id, exp) = i2p_i2np::msg::I2npMessage::decode_ntcp2(full).unwrap();
    assert_eq!(id, 0x10203040);
    assert_eq!(exp, 0x6aa3dd9f);
    assert_eq!(msg.payload, b"fragmented lookup payload");
}

#[test]
fn ack_window_adapter() {
    let mut window = AckWindow256::new();
    for seq in 1..=5 {
        assert!(window.on_receive(seq));
    }
    assert!(window.on_receive(7));
    assert!(window.on_receive(9));

    // The `CreateAckBlock` rules hold here: ackThrough is the highest received number
    // (9, which arrived out of sequence), the gaps are encoded as descending (nacks,
    // acks) ranges, and the trailing range bridges down to the contiguous prefix
    // (0..=5); the expected bytes are golden.
    let ack = ack_from_window(&window, true);
    assert_eq!(ack.ack_through, 9);
    assert_eq!(ack.acnt, 0);
    assert_eq!(ack.ranges, vec![(1, 1), (1, 6)]);
    assert_eq!(
        ack_block(&ack),
        vec![0x0C, 0x00, 0x09, 0x00, 0x00, 0x00, 0x09, 0x00, 0x01, 0x01, 0x01, 0x06]
    );
    assert_eq!(ack_packet_numbers(&ack), vec![9, 7, 0, 1, 2, 3, 4, 5]);
}

#[test]
fn process_data_negatives() {
    let plain = h(DATA_PLAIN);
    let mut datagram = send_data(DEST_CONN, 42, 0, &SEND_KEYS, &PEER_INTRO, &plain);

    // The ciphertext is corrupted outside the mask windows: the last 12 bytes of the
    // datagram feed the second mask, while the type byte sits at offset 12.
    let idx = datagram.len() - 20;
    datagram[idx] ^= 0x40;
    assert_eq!(
        process_data(DEST_CONN, &SEND_KEYS, &datagram).unwrap_err(),
        DataPhaseError::BadAead
    );

    // With the wrong key the unmasked type byte becomes unpredictable, yet the outcome
    // is always one of the two errors named here.
    let datagram = send_data(DEST_CONN, 42, 0, &SEND_KEYS, &PEER_INTRO, &plain);
    let err = process_data(DEST_CONN, &[0x99u8; 64], &datagram).unwrap_err();
    assert!(
        matches!(err, DataPhaseError::WrongType { .. } | DataPhaseError::BadAead),
        "unexpected error {:?}",
        err
    );

    // A datagram below the minimum length is rejected.
    assert_eq!(
        process_data(DEST_CONN, &SEND_KEYS, &[0u8; 31]).unwrap_err(),
        DataPhaseError::TooShort
    );
}

#[test]
fn process_data_wrong_type_deterministic() {
    let plain = h(DATA_PLAIN);
    let mut datagram = send_data(DEST_CONN, 42, 0, &SEND_KEYS, &PEER_INTRO, &plain);
    datagram[12] ^= 0x01; // Flipping the masked type bit leaves the receiver seeing type 7.
    assert_eq!(
        process_data(DEST_CONN, &SEND_KEYS, &datagram).unwrap_err(),
        DataPhaseError::WrongType { got: 7 }
    );
}

#[test]
fn clock_skew_and_blocks_via_parser() {
    assert!(clock_skew_exceeded(0x6aa3db81, 0x6aa3db81 + 61));
    assert!(!clock_skew_exceeded(0x6aa3db81, 0x6aa3db81 + 60));

    // The `DATA_PLAIN` block sequence holds DateTime, I2NPMessage, Ack and Padding in
    // that order.
    let blocks: Vec<_> = BlockParser::new(&h(DATA_PLAIN))
        .map(|b| b.unwrap().block_type())
        .collect();
    assert_eq!(
        blocks,
        vec![
            Some(BlockType::DateTime),
            Some(BlockType::I2npMessage),
            Some(BlockType::Ack),
            Some(BlockType::Padding),
        ]
    );
}

#[test]
fn payload_peer_test_dispatch() {
    struct Sink {
        events: Vec<PeerTestEvent>,
    }
    impl PayloadHandler for Sink {
        fn on_peer_test(&mut self, e: &PeerTestEvent) {
            self.events.push(e.clone());
        }
    }
    // Message 1 carries no router hash while message 2 carries one, as `HandlePeerTest`
    // prescribes.
    let mut payload = peer_test_block(1, 0, None, &[0xDE, 0xAD]);
    payload.extend_from_slice(&peer_test_block(2, 1, Some(&[0xAB; 32]), &[0x99]));
    let mut sink = Sink { events: Vec::new() };
    process_payload(&payload, &mut sink).unwrap();
    assert_eq!(sink.events.len(), 2);
    assert_eq!(sink.events[0].msg, 1);
    assert_eq!(sink.events[0].code, 0);
    assert_eq!(sink.events[0].router_hash, None);
    assert_eq!(sink.events[0].data, vec![0xDE, 0xAD]);
    assert_eq!(sink.events[1].msg, 2);
    assert_eq!(sink.events[1].code, 1);
    assert_eq!(sink.events[1].router_hash, Some([0xAB; 32]));
    assert_eq!(sink.events[1].data, vec![0x99]);
}

#[test]
fn payload_relay_dispatch() {
    struct Sink {
        events: Vec<RelayEvent>,
    }
    impl PayloadHandler for Sink {
        fn on_relay(&mut self, e: &RelayEvent) {
            self.events.push(e.clone());
        }
    }
    let endpoint = [0x7f, 0x00, 0x00, 0x01];
    let mut payload = relay_request_block(0x01020304, 0x05060708, 0x090A0B0C, 2, &endpoint, &[0xEE]);
    payload.extend_from_slice(&relay_response_block(0, 0x01020304, 0x090A0B0C, 2, &endpoint, &[0xEF], Some(0x1122334455667788)));
    payload.extend_from_slice(&relay_intro_block(&[0xAB; 32], &[0x01, 0x02]));
    let mut sink = Sink { events: Vec::new() };
    process_payload(&payload, &mut sink).unwrap();
    assert_eq!(sink.events.len(), 3);
    match &sink.events[0] {
        RelayEvent::Request(r) => {
            assert_eq!(r.nonce, 0x01020304);
            assert_eq!(r.relay_tag, 0x05060708);
            assert_eq!(r.ts_secs, 0x090A0B0C);
            assert_eq!(r.endpoint, endpoint);
            assert_eq!(r.signature, vec![0xEE]);
        }
        _ => panic!("expected Request"),
    }
    match &sink.events[1] {
        RelayEvent::Response(r) => {
            assert_eq!(r.code, 0);
            assert_eq!(r.nonce, 0x01020304);
            assert_eq!(r.signature, vec![0xEF]);
            assert_eq!(r.token, Some(0x1122334455667788));
        }
        _ => panic!("expected Response"),
    }
    match &sink.events[2] {
        RelayEvent::Intro(i) => {
            assert_eq!(i.alice_hash, [0xAB; 32]);
            assert_eq!(i.data, vec![0x01, 0x02]);
        }
        _ => panic!("expected Intro"),
    }
}

#[test]
fn payload_relay_tag_dispatch() {
    struct Sink {
        requests: u32,
        tag: Option<u32>,
    }
    impl PayloadHandler for Sink {
        fn on_relay_tag_request(&mut self) {
            self.requests += 1;
        }
        fn on_relay_tag(&mut self, tag: u32) {
            self.tag = Some(tag);
        }
    }
    let mut payload = relay_tag_request_block().to_vec();
    payload.extend_from_slice(&relay_tag_block(0x01020304));
    let mut sink = Sink {
        requests: 0,
        tag: None,
    };
    process_payload(&payload, &mut sink).unwrap();
    assert_eq!(sink.requests, 1);
    assert_eq!(sink.tag, Some(0x01020304));
}
