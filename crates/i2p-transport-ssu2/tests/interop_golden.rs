//! Golden tests that steady the 16-byte SSU2 specification header parser
//! (`interop::parse_frame`) against fixed bytes.
use i2p_transport_ssu2::interop::parse_frame;
use i2p_transport_ssu2::wire::MessageType;

#[test]
fn parse_frame_data_header_golden() {
    // The 16-byte specification header places the connection identifier first,
    // little-endian, then the packet number big-endian, then the type and the flags.
    let conn_id = 0x0102030405060708u64;
    let mut hdr = [0u8; 16];
    hdr[0..8].copy_from_slice(&conn_id.to_le_bytes());
    hdr[8..12].copy_from_slice(&0x00001234u32.to_be_bytes());
    hdr[12] = MessageType::Data as u8;
    hdr[13..16].copy_from_slice(&[0xA5, 0, 0]);
    let info = parse_frame(&hdr).expect("parse");
    assert!(info.is_data());
    assert!(!info.is_ack()); // In specification SSU2 there is no standalone Ack packet.
    assert_eq!(info.conn_id, conn_id);
    assert_eq!(info.packet_num, 0x1234);
    assert_eq!(info.ty, MessageType::Data as u8);
    assert_eq!(info.flags, [0xA5, 0, 0]);
    assert_eq!(info.msg_type(), Some(MessageType::Data));
}

#[test]
fn parse_frame_session_request_header_golden() {
    let conn_id = 0xA1B2C3D4E5F60718u64;
    let mut hdr = [0u8; 16];
    hdr[0..8].copy_from_slice(&conn_id.to_le_bytes());
    hdr[8..12].copy_from_slice(&0x0BADCAFEu32.to_be_bytes());
    hdr[12] = MessageType::SessionRequest as u8;
    hdr[13..16].copy_from_slice(&[2, 2, 0]); // The version is 2 and the network identifier is 2.
    let info = parse_frame(&hdr).expect("parse");
    assert!(!info.is_data());
    assert_eq!(info.conn_id, conn_id);
    assert_eq!(info.packet_num, 0x0BADCAFE);
    assert_eq!(info.msg_type(), Some(MessageType::SessionRequest));
    assert_eq!(info.flags, [2, 2, 0]);
}

#[test]
fn parse_frame_too_short_rejected() {
    assert!(parse_frame(&[0u8; 15]).is_none());
}

#[test]
fn parse_frame_real_session_request_unmask_golden() {
    // End to end, a real wire SessionRequest is offered to the parser: `parse_frame`
    // reports the masked wire connection identifier, and the server-side unmask
    // recovers the destination connection identifier chosen by the initiator.
    use i2p_transport_ssu2::handshake_spec::InitiatorHandshake;
    use i2p_transport_ssu2::registry::unmask_conn_id;
    use x25519_dalek::StaticSecret;

    let bob_static = StaticSecret::from([0x21u8; 32]);
    let bob_pub = x25519_dalek::PublicKey::from(&bob_static);
    let bob_intro = [0x22u8; 32];
    let src_conn = 0x0102030405060708u64;
    let dest_conn = 0x1112131415161718u64;

    let alice_secret = StaticSecret::from([0x11u8; 32]);
    let alice_pub = x25519_dalek::PublicKey::from(&alice_secret);
    let mut hs = InitiatorHandshake::new(alice_secret, alice_pub, bob_pub, bob_intro, src_conn);
    let dg = hs
        .build_session_request(
            StaticSecret::from([0x33u8; 32]),
            dest_conn,
            0x12345678,
            0,
            1789123456789,
            29,
        )
        .unwrap();

    let info = parse_frame(&dg).expect("parse");
    // The wire connection identifier is masked, so it must differ from the plaintext
    // destination connection identifier.
    assert_ne!(info.conn_id, dest_conn);
    assert_eq!(
        info.conn_id,
        u64::from_le_bytes(dg[0..8].try_into().unwrap())
    );
    // Unmasking on the server side with Bob's introduction key recovers the destination
    // connection identifier.
    assert_eq!(unmask_conn_id(&bob_intro, &dg), Some(dest_conn));
}
