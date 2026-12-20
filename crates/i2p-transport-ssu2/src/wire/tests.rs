use super::*;

#[test]
fn gunzip_capped_enforces_the_cap_during_inflate() {
    use flate2::write::GzEncoder;
    use std::io::Write as _;

    let mut enc = GzEncoder::new(Vec::new(), flate2::Compression::best());
    enc.write_all(&vec![0u8; 65_536]).unwrap();
    let bomb = enc.finish().unwrap();
    assert!(bomb.len() < 1024); // Sixty-four kilobytes of zeros compress into a few hundred bytes, small enough to seem harmless.
                                // Past the cap the output is rejected, tiny though the
                                // input may be.
    assert!(matches!(
        gunzip_capped(&bomb, 4096),
        Err(GunzipError::TooLong)
    ));
    // At exactly the cap the output is accepted unchanged.
    assert_eq!(gunzip_capped(&bomb, 65_536).unwrap().len(), 65_536);
    // The remaining assertions cover a round-trip and an invalid input.
    let mut enc = GzEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(b"router info").unwrap();
    let ok = enc.finish().unwrap();
    assert_eq!(gunzip_capped(&ok, 1024).unwrap(), b"router info");
    assert!(matches!(
        gunzip_capped(b"not gzip", 4096),
        Err(GunzipError::Invalid)
    ));
}

#[test]
fn mtu_payload_math_and_clamps() {
    // With the 1500-byte default the payload is 1440 bytes for IPv4 and 1420 bytes for
    // IPv6.
    assert_eq!(data_payload_for_mtu(SSU2_MAX_PACKET_SIZE, false), 1440);
    assert_eq!(data_payload_for_mtu(SSU2_MAX_PACKET_SIZE, true), 1420);
    // A value of zero means "not configured" and resolves to the 1500-byte default.
    assert_eq!(clamp_mtu(0), 1500);
    // Values outside the accepted range are clamped to the SSU2 bounds.
    assert_eq!(clamp_mtu(64), 1280);
    assert_eq!(clamp_mtu(9000), 1500);
    assert_eq!(data_payload_for_mtu(1280, false), 1220);
    assert_eq!(data_payload_for_mtu(1280, true), 1200);
    assert_eq!(data_payload_for_mtu(1400, false), 1340);
    // Every clamped MTU must still leave a usable payload behind.
    for mtu in [0usize, 64, 1200, 1280, 1400, 1500, 9000] {
        assert!(data_payload_for_mtu(mtu, false) >= 1200);
        assert!(data_payload_for_mtu(mtu, true) >= 1180);
    }
}

#[test]
fn header_encode_golden() {
    let h = Header {
        conn_id: 0x0102030405060708,
        packet_num: 0x11223344,
        ty: MessageType::Data as u8,
        flags: [0xaa, 0xbb, 0xcc],
    };
    assert_eq!(
        h.encode(),
        [
            0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, // The connection identifier is little-endian.
            0x11, 0x22, 0x33, 0x44, // The packet number is big-endian.
            0x06, // The type byte denotes Data.
            0xaa, 0xbb, 0xcc, // These three bytes carry the flags.
        ]
    );
}

#[test]
fn header_roundtrip_and_decode_len() {
    let h = Header {
        conn_id: u64::MAX,
        packet_num: u32::MAX,
        ty: 0x7f,
        flags: [1, 2, 3],
    };
    let enc = h.encode();
    assert_eq!(Header::decode(&enc), Some(h));
    assert_eq!(Header::decode(&enc[..15]), None);
    assert_eq!(h.msg_type(), None);
}

#[test]
fn header_masks_involutive() {
    let h = Header::new(
        0xdead_beef_cafe_f00d,
        42,
        MessageType::SessionRequest,
        [2, 2, 0],
    );
    let m0 = [0x11u8; 8];
    let m1 = [0x99u8; 8];
    let masked = h.masked(&m0, &m1);
    assert_ne!(masked, h);
    assert_eq!(masked.masked(&m0, &m1), h);
    // A byte-level check confirms that the connection identifier receives the first
    // mask while the remaining bytes receive the second.
    let enc = h.encode();
    assert_eq!(
        masked.encode(),
        [
            enc[0] ^ 0x11,
            enc[1] ^ 0x11,
            enc[2] ^ 0x11,
            enc[3] ^ 0x11,
            enc[4] ^ 0x11,
            enc[5] ^ 0x11,
            enc[6] ^ 0x11,
            enc[7] ^ 0x11,
            enc[8] ^ 0x99,
            enc[9] ^ 0x99,
            enc[10] ^ 0x99,
            enc[11] ^ 0x99,
            enc[12] ^ 0x99,
            enc[13] ^ 0x99,
            enc[14] ^ 0x99,
            enc[15] ^ 0x99,
        ]
    );
}

#[test]
fn message_type_values_match_spec() {
    assert_eq!(MessageType::SessionRequest as u8, 0);
    assert_eq!(MessageType::SessionCreated as u8, 1);
    assert_eq!(MessageType::SessionConfirmed as u8, 2);
    assert_eq!(MessageType::Data as u8, 6);
    assert_eq!(MessageType::PeerTest as u8, 7);
    assert_eq!(MessageType::Retry as u8, 9);
    assert_eq!(MessageType::TokenRequest as u8, 10);
    assert_eq!(MessageType::HolePunch as u8, 11);
    assert_eq!(MessageType::from_u8(3), None);
}

#[test]
fn block_type_values_match_spec() {
    for (i, b) in [
        BlockType::DateTime,
        BlockType::Options,
        BlockType::RouterInfo,
        BlockType::I2npMessage,
        BlockType::FirstFragment,
        BlockType::FollowOnFragment,
        BlockType::Termination,
        BlockType::RelayRequest,
        BlockType::RelayResponse,
        BlockType::RelayIntro,
        BlockType::PeerTest,
        BlockType::NextNonce,
        BlockType::Ack,
        BlockType::Address,
        BlockType::IntroKey,
        BlockType::RelayTagRequest,
        BlockType::RelayTag,
        BlockType::NewToken,
        BlockType::PathChallenge,
        BlockType::PathResponse,
        BlockType::FirstPacketNumber,
    ]
    .iter()
    .enumerate()
    {
        assert_eq!(*b as u8, i as u8);
        assert_eq!(BlockType::from_u8(i as u8), Some(*b));
    }
    assert_eq!(BlockType::Padding as u8, 254);
    assert_eq!(BlockType::from_u8(254), Some(BlockType::Padding));
    assert_eq!(BlockType::from_u8(21), None);
}

#[test]
fn block_encode_golden() {
    let b = Block::new(BlockType::I2npMessage as u8, b"abc");
    assert_eq!(b.encode(), vec![0x03, 0x00, 0x03, b'a', b'b', b'c']);
}

#[test]
fn blocks_writer_golden() {
    let mut w = BlocksWriter::new();
    w.push_datetime(0x5a5a_5a5a);
    w.push(BlockType::Ack, &[0x01, 0x02]);
    w.push_padding(4);
    assert_eq!(
        w.into_inner(),
        vec![
            0x00, 0x00, 0x04, 0x5a, 0x5a, 0x5a, 0x5a, // These seven bytes form the DateTime block.
            0x0c, 0x00, 0x02, 0x01, 0x02, // These five bytes form the Ack block.
            0xfe, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, // The final seven bytes form the Padding block.
        ]
    );
}

#[test]
fn block_parser_roundtrip() {
    let mut w = BlocksWriter::new();
    w.push(BlockType::DateTime, &[1, 2, 3, 4]);
    w.push_raw(0x7f, b"x");
    w.push(BlockType::Padding, &[0; 16]);
    let buf = w.into_inner();

    let blocks: Vec<Block> = BlockParser::new(&buf).map(|r| r.unwrap()).collect();
    assert_eq!(blocks.len(), 3);
    assert_eq!(blocks[0].block_type(), Some(BlockType::DateTime));
    assert_eq!(blocks[0].data, &[1, 2, 3, 4]);
    assert_eq!(blocks[1].ty, 0x7f);
    assert_eq!(blocks[1].block_type(), None);
    assert_eq!(blocks[2].block_type(), Some(BlockType::Padding));

    // Re-encoding the parsed blocks reproduces the exact original bytes.
    let re: Vec<u8> = blocks.iter().flat_map(|b| b.encode()).collect();
    assert_eq!(re, buf);
}

#[test]
fn block_parser_errors() {
    // With only 2 bytes left, the block prefix itself is truncated.
    let err = BlockParser::new(&[0x00, 0x00]).next().unwrap();
    assert_eq!(err, Err(WireError::TruncatedPrefix { offset: 0 }));

    // The block declares 5 data bytes while only 3 remain, so its data is truncated.
    let err = BlockParser::new(&[0x03, 0x00, 0x05, 0xaa, 0xbb, 0xcc])
        .next()
        .unwrap();
    assert_eq!(
        err,
        Err(WireError::TruncatedData {
            offset: 0,
            ty: 3,
            size: 5,
            available: 3,
        })
    );

    // An empty buffer yields a clean end of stream.
    assert!(BlockParser::new(&[]).next().is_none());
}

#[test]
fn constants_sanity() {
    assert_eq!(SSU2_MAX_PACKET_SIZE, 1500);
    assert_eq!(SSU2_MIN_PACKET_SIZE, 1280);
    assert_eq!(SSU2_MIN_RECEIVED_PACKET_SIZE, 40);
    assert_eq!(SSU2_CLOCK_SKEW_SECS, 60);
    assert_eq!(SSU2_TOKEN_EXPIRATION_SECS, 9);
    assert_eq!(SSU2_HEADER_LEN, 16);
    assert_eq!(SSU2_HEADER_X_LEN, 48);
    assert_eq!(SSU2_PROTOCOL_VERSION, 2);
    assert_eq!(SSU2_FLAG_IMMEDIATE_ACK_REQUESTED, 0x01);
}
