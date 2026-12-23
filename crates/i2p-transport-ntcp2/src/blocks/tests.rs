#[allow(unused_imports)]
use super::*;

mod padding_tests {
    use super::*;

    #[test]
    fn padding_block_matches_i2pd_rule() {
        let mut p = PaddingSizes::new();
        // The data size is six percent of the length once that length has been raised
        // to a 256-byte floor, then chosen at random between zero and the allowance;
        // for so tiny a message the size stays within 0..=15, and a complete block
        // emerges every single time.
        for _ in 0..64 {
            let block = p.block(10, MAX_UNENCRYPTED_FRAME);
            assert!(block.len() >= 3);
            let size = u16::from_be_bytes([block[1], block[2]]) as usize;
            assert!(size <= 256 * MAX_PADDING_RATIO / 100, "size={size}");
            assert_eq!(block[0], BLOCK_PADDING);
            assert!(block[3..].iter().all(|b| *b == 0));
        }
        // With no room for even the three-byte header, no block is emitted at all.
        assert!(p.block(10, 2).is_empty());
        // A frame already near the global maximum has no space left for even an empty padding block, so nothing is returned.
        assert!(p.block(MAX_UNENCRYPTED_FRAME - 1, MAX_UNENCRYPTED_FRAME).is_empty());
        // The `room` cap bounds the data size too: on a termination frame, where 19 bytes remain, the payload never exceeds 16 bytes.
        for _ in 0..64 {
            let block = p.block(12, 19);
            let size = u16::from_be_bytes([block[1], block[2]]) as usize;
            assert!(size <= 16, "size={size}");
        }
    }
}

mod core_tests {
    use super::*;
    use i2p_i2np::msg::I2npMessageType;

    #[test]
    fn i2np_block_roundtrip() {
        let msg = I2npMessage {
            msg_type: I2npMessageType::DatabaseLookup,
            payload: vec![1, 2, 3],
        };
        let frame = build_i2np_block(&msg, 0xDEADBEEF, 1_700_000_000);
        let blocks = parse_blocks(&frame).unwrap();
        assert_eq!(blocks.len(), 1);
        match &blocks[0] {
            Block::I2np(body) => {
                let (decoded, msg_id, exp) = I2npMessage::decode_ntcp2(body).unwrap();
                assert!(matches!(decoded.msg_type, I2npMessageType::DatabaseLookup));
                assert_eq!(decoded.payload, vec![1, 2, 3]);
                assert_eq!(msg_id, 0xDEADBEEF);
                assert_eq!(exp, 1_700_000_000);
            }
            other => panic!("unexpected block: {:?}", other),
        }
    }

    /// `append_i2np_block` writes exactly the bytes that `build_i2np_block` would
    /// produce, directly into an existing buffer, and the appended block parses
    /// back through `parse_blocks`.
    #[test]
    fn appended_i2np_block_matches_build_and_parses() {
        let msg = I2npMessage {
            msg_type: I2npMessageType::TunnelData,
            payload: vec![0xA5; 1028],
        };
        let expected = build_i2np_block(&msg, 0x12345678, 3_000_000_000);
        let mut out = b"reused frame buffer".to_vec();
        let prefix_len = out.len();
        append_i2np_block(&mut out, &msg, 0x12345678, 3_000_000_000);
        assert_eq!(&out[prefix_len..], &expected[..], "byte-identical block");
        assert_eq!(&out[..prefix_len], b"reused frame buffer", "prefix untouched");

        let blocks = parse_blocks(&out[prefix_len..]).unwrap();
        assert_eq!(blocks.len(), 1);
        match &blocks[0] {
            Block::I2np(body) => {
                let (decoded, msg_id, exp) = I2npMessage::decode_ntcp2(body).unwrap();
                assert!(matches!(decoded.msg_type, I2npMessageType::TunnelData));
                assert_eq!(decoded.payload, vec![0xA5; 1028]);
                assert_eq!(msg_id, 0x12345678);
                assert_eq!(exp, 3_000_000_000);
            }
            other => panic!("unexpected block: {:?}", other),
        }
    }

    #[test]
    fn routerinfo_block_roundtrip() {
        let ri = b"fake-router-info-bytes";
        let frame = build_routerinfo_block(ri);
        assert_eq!(frame[0], BLOCK_ROUTERINFO);
        let size = u16::from_be_bytes([frame[1], frame[2]]) as usize;
        assert_eq!(size, ri.len() + 1);
        let blocks = parse_blocks(&frame).unwrap();
        match &blocks[0] {
            Block::RouterInfo { flag, router_info } => {
                assert_eq!(*flag, 0);
                assert_eq!(router_info, ri);
            }
            other => panic!("unexpected block: {:?}", other),
        }
    }

    #[test]
    fn multiple_blocks() {
        let mut frame = build_datetime_block(42);
        frame.extend_from_slice(&build_padding_block(5));
        let blocks = parse_blocks(&frame).unwrap();
        assert_eq!(blocks.len(), 2);
        assert_eq!(blocks[0], Block::DateTime(42));
        assert_eq!(blocks[1], Block::Padding(5));
    }

    #[test]
    fn unknown_block_ignored() {
        let mut frame = Vec::new();
        frame.push(99u8);
        frame.extend_from_slice(&3u16.to_be_bytes());
        frame.extend_from_slice(&[0xAA, 0xBB, 0xCC]);
        let blocks = parse_blocks(&frame).unwrap();
        assert!(matches!(blocks[0], Block::Unknown(99, _)));
    }

    #[test]
    fn overrun_rejected() {
        let frame = [BLOCK_I2NP, 0xFF, 0xFF, 1, 2, 3];
        assert!(parse_blocks(&frame).is_err());
    }

    /// A malformed block ends the reading while keeping every block that came
    /// before it: the unexpected length is reported, the remainder of the frame is
    /// abandoned, and the session survives.
    #[test]
    fn lenient_parse_keeps_prefix_before_malformed_block() {
        let mut frame = build_padding_block(4);
        frame.push(0x05); // An unknown block type begins the malformed tail.
        frame.extend_from_slice(&[0xFF, 0xFF]); // The size word promises 65535 bytes that never arrive.

        let (blocks, err) = parse_blocks_lenient(&frame);
        assert_eq!(blocks, vec![Block::Padding(4)]);
        assert!(err.is_some(), "the malformed block must be reported");
        // Strict callers are still shown the error, however forgiving the lenient path has been.
        assert!(parse_blocks(&frame).is_err());

        // Borrowed parser must agree 1-to-1 with `parse_blocks_lenient`.
        let (ref_blocks, ref_err) = parse_blocks_lenient_ref(&frame);
        assert_eq!(ref_blocks, vec![BlockRef::Padding(4)]);
        assert!(ref_err.is_some());
    }
}
