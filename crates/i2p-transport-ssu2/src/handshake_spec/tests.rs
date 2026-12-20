use super::*;
use crate::wire::{
    address_data, datetime_block, new_token_block, parse_address_data, router_info_block,
    termination_block,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[test]
fn datetime_block_golden() {
    // Rounding gives (1789123456789 + 500) / 1000 = 1789123457, which is 0x6AA3DB81.
    assert_eq!(
        datetime_block(1789123456789),
        [0x00, 0x00, 0x04, 0x6a, 0xa3, 0xdb, 0x81]
    );
}

#[test]
fn address_roundtrip() {
    let v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 41234);
    let d = address_data(v4);
    assert_eq!(d.len(), 6);
    assert_eq!(parse_address_data(&d), Some(v4));
    let v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 65535);
    let d6 = address_data(v6);
    assert_eq!(d6.len(), 18);
    assert_eq!(parse_address_data(&d6), Some(v6));
    assert_eq!(parse_address_data(&[0, 1, 2, 3, 4]), None);
}

#[test]
fn termination_block_golden() {
    assert_eq!(
        termination_block(7, 0),
        [0x06, 0x00, 0x09, 0, 0, 0, 0, 0, 0, 0, 0, 0x07]
    );
}

/// Seals a custom Retry payload with the module's own helpers, following the
/// same sealing steps as `build_retry`, so that malformed-block handling can
/// be tested directly.
fn seal_retry_payload(intro: &[u8; 32], payload: &[u8], packet_num: u32) -> Vec<u8> {
    let header = Header::new(9, packet_num, MessageType::Retry, [2, SSU2_NET_ID, 0]);
    let mut headerx = [0u8; 16];
    headerx[..8].copy_from_slice(&3u64.to_le_bytes());
    headerx[8..16].copy_from_slice(&0u64.to_le_bytes());
    let mut aad = Vec::with_capacity(32);
    aad.extend_from_slice(&header.encode());
    aad.extend_from_slice(&headerx);
    let enc = aead_seal(intro, &create_nonce(packet_num as u64), &aad, payload);
    let m0 = header_mask(
        intro,
        &enc[enc.len() - 24..enc.len() - 12].try_into().unwrap(),
    );
    let m1 = header_mask(intro, &enc[enc.len() - 12..].try_into().unwrap());
    let masked = header.masked(&m0, &m1);
    chacha20_xor(intro, &[0u8; 12], &mut headerx);
    let mut datagram = Vec::with_capacity(32 + enc.len());
    datagram.extend_from_slice(&masked.encode());
    datagram.extend_from_slice(&headerx);
    datagram.extend_from_slice(&enc);
    datagram
}

#[test]
fn retry_short_termination_block_is_ignored() {
    // A Termination block shorter than the 9 bytes the protocol requires must
    // be ignored, whereas reading `block.data[8]` used to panic on such a block
    // (batch J).
    let intro = [0x5Au8; 32];
    let mut payload = Vec::new();
    payload.extend_from_slice(&datetime_block(1_700_000_000_000));
    payload.push(BlockType::Termination as u8);
    payload.extend_from_slice(&1u16.to_be_bytes());
    payload.push(20);
    let datagram = seal_retry_payload(&intro, &payload, 5);
    let info = parse_retry(&intro, &datagram).expect("parse must not fail");
    assert_eq!(info.termination_reason, None);
    assert_eq!(info.now_secs, 1_700_000_000);

    // The full 9-byte form still parses without complaint.
    let mut payload = Vec::new();
    payload.extend_from_slice(&datetime_block(1_700_000_000_000));
    payload.extend_from_slice(&termination_block(7, 1));
    let datagram = seal_retry_payload(&intro, &payload, 6);
    assert_eq!(
        parse_retry(&intro, &datagram).unwrap().termination_reason,
        Some(7)
    );
}

#[test]
fn new_token_block_golden() {
    let b = new_token_block(0x6aa3dd9f, 0x6162636465666768);
    assert_eq!(&b[..3], &[0x11, 0x00, 0x0c],);
    assert_eq!(&b[3..7], &[0x6a, 0xa3, 0xdd, 0x9f]);
    assert_eq!(&b[7..], &[0x68, 0x67, 0x66, 0x65, 0x64, 0x63, 0x62, 0x61]);
}

#[test]
fn router_info_block_golden() {
    assert_eq!(
        router_info_block(b"abc"),
        vec![0x02, 0x00, 0x05, 0x00, 0x01, b'a', b'b', b'c']
    );
}

#[test]
fn relay_tag_handshake_blocks() {
    let alice_s = StaticSecret::from([0x11; 32]);
    let alice_pub = PublicKey::from(&alice_s);
    let bob_s = StaticSecret::from([0x21; 32]);
    let bob_pub = PublicKey::from(&bob_s);
    let bob_intro = [0x31; 32];

    let mut alice =
        InitiatorHandshake::new(alice_s.clone(), alice_pub, bob_pub, bob_intro, 0x1234);
    alice.set_relay_tag_request();
    let req = alice
        .build_session_request(alice_s.clone(), 0x5678, 1, 0, 1789123456789, 29)
        .unwrap();

    let mut bob = ResponderHandshake::new(bob_s, bob_pub, bob_intro, 0xABCD);
    let parsed = bob.process_session_request(&req, |_| true).unwrap();
    assert!(parsed.relay_tag_request);
    assert!(bob.peer_relay_tag_request());

    bob.set_relay_tag(0xCAFEBABE);
    let created = bob
        .build_session_created(
            StaticSecret::from([0x41; 32]),
            1,
            1789123456789,
            "127.0.0.1:41234".parse().unwrap(),
            61,
        )
        .unwrap();
    let sc = alice.process_session_created(&created).unwrap();
    assert_eq!(sc.relay_tag, Some(0xCAFEBABE));
    assert_eq!(alice.relay_tag(), Some(0xCAFEBABE));
}

/// A SessionRequest whose AEAD tag fails to verify is reported as `BadAead` even
/// when its token is stale, because the token check must never run, and so never
/// draw a Retry, for a forged packet.
#[test]
fn forged_session_request_fails_aead_not_token() {
    let alice_s = StaticSecret::from([0x11; 32]);
    let alice_pub = PublicKey::from(&alice_s);
    let bob_s = StaticSecret::from([0x21; 32]);
    let bob_pub = PublicKey::from(&bob_s);
    let bob_intro = [0x31; 32];

    let mut alice =
        InitiatorHandshake::new(alice_s.clone(), alice_pub, bob_pub, bob_intro, 0x1234);
    let mut req = alice
        .build_session_request(alice_s, 0x5678, 1, 0xDEAD, 1789123456789, 29)
        .unwrap();
    // A bit is flipped in the first 4 bytes of the Poly1305 tag, which lie
    // outside the header's second mask window, so the unmasked type and
    // version remain valid and only the AEAD open fails.
    let tag_start = req.len() - 16;
    req[tag_start] ^= 0x01;

    let mut bob = ResponderHandshake::new(bob_s, bob_pub, bob_intro, 0xABCD);
    assert!(matches!(
        bob.process_session_request(&req, |_| false),
        Err(HandshakeError::BadAead)
    ));
}

/// The reordering hides the verdict from unauthenticated packets alone:
/// once the AEAD tag verifies, a stale token still yields `TokenRejected`.
#[test]
fn valid_session_request_with_stale_token_is_rejected() {
    let alice_s = StaticSecret::from([0x11; 32]);
    let alice_pub = PublicKey::from(&alice_s);
    let bob_s = StaticSecret::from([0x21; 32]);
    let bob_pub = PublicKey::from(&bob_s);
    let bob_intro = [0x31; 32];

    let mut alice =
        InitiatorHandshake::new(alice_s.clone(), alice_pub, bob_pub, bob_intro, 0x1234);
    let req = alice
        .build_session_request(alice_s, 0x5678, 1, 0xDEAD, 1789123456789, 29)
        .unwrap();

    let mut bob = ResponderHandshake::new(bob_s, bob_pub, bob_intro, 0xABCD);
    assert_eq!(
        bob.process_session_request(&req, |_| false).unwrap_err(),
        HandshakeError::TokenRejected
    );
}
