use super::*;
use ed25519_dalek::SigningKey;
use i2p_crypto::sign::sign_bytes;
use std::net::{IpAddr, Ipv4Addr};

fn v4(port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), port)
}

#[test]
fn prefix_layout_golden() {
    // The prefix carries ver=2, the nonce, the timestamp, asz=6, and the
    // endpoint, which is laid out as the port in big-endian order followed by
    // the IP address.
    let p = peer_test_prefix(2, 0x01020304, 0x090A0B0C, &address_data(v4(0x1234)));
    assert_eq!(
        p,
        [2, 0x01, 0x02, 0x03, 0x04, 0x09, 0x0A, 0x0B, 0x0C, 6, 0x12, 0x34, 0x7f, 0, 0, 1]
    );
    let mut signed = p.clone();
    signed.extend_from_slice(&[0xEE; 64]);
    let parsed = parse_peer_test_signed(&signed).unwrap();
    assert_eq!(parsed.ver, 2);
    assert_eq!(parsed.nonce, 0x01020304);
    assert_eq!(parsed.ts_secs, 0x090A0B0C);
    assert_eq!(parsed.endpoint, &address_data(v4(0x1234)));
    assert_eq!(parsed.signature, &[0xEE; 64]);
    assert!(parse_peer_test_signed(&signed[..40]).is_none());
}

#[test]
fn out_of_session_message_roundtrip() {
    let alice_intro = [0x31; 32];
    let charlie_intro = [0x71; 32];
    let mut signed = peer_test_prefix(2, 0x11223344, 0x090A0B0C, &address_data(v4(0x1234)));
    signed.extend_from_slice(&[0xEE; 64]);

    let mut alice = PeerTestSession::new(0x11223344, alice_intro, charlie_intro, signed, true);
    alice.remote_endpoint = Some(v4(4001));
    let datagram = alice.build(6, 1789123456789, 256);

    let parsed = parse_peer_test_message(&charlie_intro, &datagram).unwrap();
    assert_eq!(parsed.source_conn, alice.source_conn);
    assert_eq!(parsed.event.msg, 6);
    assert_eq!(parsed.event.code, PEER_TEST_CODE_ACCEPT);
    assert_eq!(parsed.address, Some(v4(4001)));
    // A tampered ciphertext byte outside the header-mask windows produces an
    // AEAD failure.
    let mut bad = datagram.clone();
    bad[64] ^= 1;
    assert_eq!(
        parse_peer_test_message(&charlie_intro, &bad),
        Err(PeerTestError::BadAead)
    );
    // A wrong intro key cannot decode the datagram.
    assert!(parse_peer_test_message(&[0x44; 32], &datagram).is_err());
}

/// PeerTest messages 5 through 7 carry a small padding tail rather than filling the
/// configured MTU, since a full 1500-byte datagram is dropped with `EMSGSIZE` on
/// IPv6, PPPoE, and VPN paths; under the conservative 1280-byte budget, the whole
/// IP packet must remain well beneath it.
#[test]
fn out_of_session_peer_test_stays_within_the_protocol_minimum() {
    let intro = [0x31; 32];
    let mut signed = peer_test_prefix(2, 0x11223344, 0x090A0B0C, &address_data(v4(0x1234)));
    signed.extend_from_slice(&[0xEE; 64]);
    for (ipv6, ip_udp) in [(false, 28usize), (true, 48usize)] {
        let addr: SocketAddr = if ipv6 {
            "[2001:db8::1]:2082".parse().unwrap()
        } else {
            v4(2082)
        };
        let budget = crate::wire::out_of_session_payload_for_mtu(
            crate::wire::SSU2_MIN_PACKET_SIZE,
            ipv6,
        );
        // The out-of-session budget is exactly one headerX, or 16 bytes, tighter
        // than that of a Data packet, so a payload that fills it produces an IP
        // packet of 1280 bytes and not a byte more.
        assert_eq!(
            budget,
            crate::wire::data_payload_for_mtu(crate::wire::SSU2_MIN_PACKET_SIZE, ipv6) - 16
        );
        assert_eq!(
            budget + crate::wire::SSU2_DATA_OVERHEAD + 16 + ip_udp,
            crate::wire::SSU2_MIN_PACKET_SIZE
        );
        let datagram = build_peer_test_message(
            &intro,
            0x0102_0304_0506_0708,
            !0x0102_0304_0506_0708,
            0xAAAA_BBBB,
            1_700_000_000_000,
            6,
            Some(addr),
            &signed,
            budget,
        );
        let wire = datagram.len() + ip_udp;
        assert!(
            wire <= crate::wire::SSU2_MIN_PACKET_SIZE,
            "{}: PeerTest is {wire} bytes",
            if ipv6 { "IPv6" } else { "IPv4" }
        );
        assert!(
            wire < 600,
            "{}: the padding must not fill the budget ({wire} bytes)",
            if ipv6 { "IPv6" } else { "IPv4" }
        );
    }
}

#[test]
fn session_flow_567() {
    let alice_intro = [0x31; 32];
    let charlie_intro = [0x71; 32];
    let nonce = 0x11223344u32;
    let signed = {
        let mut s = peer_test_prefix(2, nonce, 0x090A0B0C, &address_data(v4(0x1234)));
        s.extend_from_slice(&[0xEE; 64]);
        s
    };
    let mut alice =
        PeerTestSession::new(nonce, alice_intro, charlie_intro, signed.clone(), true);
    let mut charlie = PeerTestSession::new(nonce, charlie_intro, alice_intro, signed, false);
    assert_eq!(alice.dest_conn, charlie.source_conn);
    assert_eq!(alice.source_conn, charlie.dest_conn);

    // Charlie sends message 5 to Alice, carrying no Address block.
    let msg5 = charlie.build(5, 1789123456789, 256);
    let parsed = parse_peer_test_message(&alice_intro, &msg5).unwrap();
    assert_eq!(parsed.address, None);
    assert_eq!(parsed.source_conn, charlie.source_conn);
    let reply = alice.handle(&msg5, v4(5001), 1789123456789, 256).unwrap();
    let msg6 = reply.expect("Alice replies msg 6");

    // Alice returns message 6 to Charlie, carrying her view of Charlie's endpoint.
    let parsed = parse_peer_test_message(&charlie_intro, &msg6).unwrap();
    assert_eq!(parsed.address, Some(v4(5001)));
    let reply = charlie.handle(&msg6, v4(6001), 1789123456789, 256).unwrap();
    let msg7 = reply.expect("Charlie replies msg 7");

    // Charlie sends message 7 to Alice, carrying his view of her endpoint.
    let parsed = parse_peer_test_message(&alice_intro, &msg7).unwrap();
    assert_eq!(parsed.address, Some(v4(6001)));
    let reply = alice.handle(&msg7, v4(5001), 1789123456789, 256).unwrap();
    assert!(reply.is_none());
    assert_eq!(alice.msg_received, 7);
    assert_eq!(charlie.msg_received, 6);
    // These are the endpoints each party observed in the Address blocks.
    assert_eq!(alice.our_endpoint, Some(v4(6001)));
    assert_eq!(charlie.our_endpoint, Some(v4(5001)));

    // A duplicate of message 5 is ignored.
    let reply = alice.handle(&msg5, v4(5001), 1789123456789, 256).unwrap();
    assert!(reply.is_none());
}

#[test]
fn msg1_to_4_decisions_with_signatures() {
    let bob_hash = [0x21; 32];
    let alice_hash = [0x11; 32];
    let charlie_hash = [0x71; 32];
    let alice_sk = SigningKey::from_bytes(&[0x11; 32]);
    let charlie_sk = SigningKey::from_bytes(&[0x71; 32]);
    let nonce = 0xAABBCCDDu32;
    let public_ep: SocketAddr = "93.184.216.7:4660".parse().unwrap();
    let endpoint = address_data(public_ep);

    // First, Alice builds message 1 with her nonce and endpoint.
    let prefix = peer_test_prefix(2, nonce, 0x090A0B0C, &endpoint);
    let sig = sign_bytes(&alice_sk, &peer_test_validate_data1(&bob_hash, &prefix));
    let mut signed = prefix.clone();
    signed.extend_from_slice(&sig);
    let ev1 = PeerTestEvent {
        msg: 1,
        code: PEER_TEST_CODE_ACCEPT,
        router_hash: None,
        data: signed.clone(),
    };

    // Second, Bob has no Charlie at hand and rejects the request with a message 4 whose hash field is zero.
    match bob_decide_msg1(&ev1, &alice_hash, false) {
        BobMsg1Outcome::Reject { msg4_block } => {
            assert_eq!(msg4_block[0], 10); // Byte 0 carries the PeerTest block type, 10.
            assert_eq!(msg4_block[3], 4); // Byte 3 carries the PeerTest message number, 4.
            assert_eq!(msg4_block[4], PEER_TEST_CODE_BOB_NO_CHARLIE_AVAILABLE);
            assert_eq!(&msg4_block[6..38], &[0u8; 32]);
            assert_eq!(&msg4_block[38..], &signed);
        }
        BobMsg1Outcome::Forward { .. } => panic!("expected reject"),
    }
    // With Charlie available, Bob forwards message 2 carrying Alice's hash.
    match bob_decide_msg1(&ev1, &alice_hash, true) {
        BobMsg1Outcome::Forward { msg2_block } => {
            assert_eq!(msg2_block[3], 2);
            assert_eq!(&msg2_block[6..38], &alice_hash);
        }
        BobMsg1Outcome::Reject { .. } => panic!("expected forward"),
    }

    // Third, Charlie decides how to answer message 2.
    let ev2 = PeerTestEvent {
        msg: 2,
        code: PEER_TEST_CODE_ACCEPT,
        router_hash: Some(alice_hash),
        data: signed.clone(),
    };
    let decision = charlie_decide_msg2(
        &ev2,
        &bob_hash,
        Some(&alice_sk.verifying_key().to_bytes()),
        true,
        false,
    );
    assert_eq!(decision.code, PEER_TEST_CODE_ACCEPT);
    assert_eq!(decision.nonce, nonce);
    assert_eq!(decision.endpoint, Some(public_ep));

    // Reserved/loopback/private/v4-mapped endpoints must be rejected by Charlie
    // with UnsupportedAddress to prevent blind UDP SSRF/reflection.
    for evil_ep in [
        "127.0.0.1:53",
        "192.168.1.1:1900",
        "10.0.0.1:2082",
        "[::1]:53",
        "[::ffff:127.0.0.1]:53",
    ] {
        let ep: SocketAddr = evil_ep.parse().unwrap();
        let ep_bytes = address_data(ep);
        let p = peer_test_prefix(2, nonce, 0x090A0B0C, &ep_bytes);
        let s = sign_bytes(&alice_sk, &peer_test_validate_data1(&bob_hash, &p));
        let mut d = p;
        d.extend_from_slice(&s);
        let ev_bad = PeerTestEvent {
            msg: 2,
            code: PEER_TEST_CODE_ACCEPT,
            router_hash: Some(alice_hash),
            data: d,
        };
        let dec = charlie_decide_msg2(
            &ev_bad,
            &bob_hash,
            Some(&alice_sk.verifying_key().to_bytes()),
            true,
            false,
        );
        assert_eq!(
            dec.code, PEER_TEST_CODE_CHARLIE_UNSUPPORTED_ADDRESS,
            "must reject non-routable PeerTest endpoint {evil_ep}"
        );
        assert!(dec.endpoint.is_none());
    }

    // A wrong Alice key yields a signature failure.
    let bad = charlie_decide_msg2(
        &ev2,
        &bob_hash,
        Some(&charlie_sk.verifying_key().to_bytes()),
        true,
        false,
    );
    assert_eq!(bad.code, PEER_TEST_CODE_CHARLIE_SIGNATURE_FAILURE);

    // Charlie signs message 3 over the coverage prologue || bhash || ahash || prefix.
    let sig3 = sign_bytes(
        &charlie_sk,
        &peer_test_validate_data34(&bob_hash, &alice_hash, &prefix),
    );
    let msg3 = charlie_msg3_block(&decision, &sig3);
    assert_eq!(msg3[3], 3);
    assert_eq!(msg3[4], PEER_TEST_CODE_ACCEPT);
    assert_eq!(msg3[5], 0); // Byte 5 is the flag byte, which stays zero here.
    let mut new_signed = prefix.clone();
    new_signed.extend_from_slice(&sig3);
    assert_eq!(&msg3[6..], &new_signed);

    // Fourth, Bob builds the message 4 block that forwards Charlie's reply.
    let ev3 = PeerTestEvent {
        msg: 3,
        code: PEER_TEST_CODE_ACCEPT,
        router_hash: None,
        data: new_signed.clone(),
    };
    let msg4 = bob_msg4_block(&ev3, &charlie_hash, true).expect("msg 4");
    assert_eq!(msg4[3], 4);
    assert_eq!(&msg4[6..38], &charlie_hash);
    assert_eq!(&msg4[38..], &new_signed);

    // Fifth, Alice verifies message 4 against Bob's and Charlie's hashes.
    let ev4 = PeerTestEvent {
        msg: 4,
        code: PEER_TEST_CODE_ACCEPT,
        router_hash: Some(charlie_hash),
        data: new_signed,
    };
    let d = alice_decide_msg4(
        &ev4,
        &bob_hash,
        &alice_hash,
        Some(&charlie_sk.verifying_key().to_bytes()),
    );
    assert_eq!(d.code, PEER_TEST_CODE_ACCEPT);
    assert_eq!(d.endpoint, Some(public_ep));

    // A wrong Bob hash yields a signature failure.
    let d = alice_decide_msg4(
        &ev4,
        &[0x99; 32],
        &alice_hash,
        Some(&charlie_sk.verifying_key().to_bytes()),
    );
    assert_eq!(d.code, PEER_TEST_CODE_CHARLIE_SIGNATURE_FAILURE);
}
