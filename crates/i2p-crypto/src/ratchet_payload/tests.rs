use super::*;

fn round_trip(block: PayloadBlock) {
    let encoded = block.encode().unwrap();
    let parsed = parse_blocks(&encoded).unwrap();
    assert_eq!(parsed, vec![block.clone()], "block {block:?}");
    // Encoding the parsed blocks again must reproduce the original bytes
    // exactly.
    assert_eq!(encode_blocks(&parsed).unwrap(), encoded);
}

#[test]
fn every_block_type_round_trips() {
    round_trip(PayloadBlock::DateTime(0x5F5E_1000));
    round_trip(PayloadBlock::SessionId(vec![1, 2, 3]));
    round_trip(PayloadBlock::Termination {
        reason: 0,
        extra: vec![],
    });
    round_trip(PayloadBlock::Termination {
        reason: 2,
        extra: vec![9, 8],
    });
    round_trip(PayloadBlock::Options(vec![0; 21]));
    round_trip(PayloadBlock::PrevMessageNumbers(65535));
    round_trip(PayloadBlock::NextKey(NextKey::forward(0, [7u8; 32], true)));
    round_trip(PayloadBlock::NextKey(NextKey::reverse(1, [8u8; 32])));
    round_trip(PayloadBlock::NextKey(NextKey::forward_old(32767)));
    round_trip(PayloadBlock::NextKey(NextKey::reverse_old(1)));
    round_trip(PayloadBlock::Ack(vec![(0, 0)]));
    round_trip(PayloadBlock::Ack(vec![(1, 2), (3, 65535)]));
    round_trip(PayloadBlock::AckRequest(0));
    round_trip(PayloadBlock::GarlicClove(vec![1, 33, 4, 5, 6]));
    round_trip(PayloadBlock::Padding(vec![0; 13]));
    round_trip(PayloadBlock::Unknown {
        block_type: 200,
        data: vec![0xAA, 0xBB],
    });
}

#[test]
fn wire_layout_kats() {
    // A DateTime block is encoded as type `00`, big-endian length `00 04`
    // and timestamp `00 00 00 2A`, giving `[00][00 04][00 00 00 2A]`.
    assert_eq!(
        PayloadBlock::DateTime(42).encode().unwrap(),
        vec![0, 0, 4, 0, 0, 0, 42]
    );
    // A Next Key block carrying a key is encoded as
    // `[07][00 23][01][00 00][key]`, a 35-byte body behind the three-byte
    // header.
    let nk = PayloadBlock::NextKey(NextKey::forward(0, [0xAB; 32], false));
    let enc = nk.encode().unwrap();
    assert_eq!(enc.len(), 38);
    assert_eq!(&enc[..6], &[7, 0, 35, 0x01, 0x00, 0x00]);
    // An Ack block naming tag set 1 and message number 2 encodes as
    // `[08][00 04][00 01][00 02]`.
    assert_eq!(
        PayloadBlock::Ack(vec![(1, 2)]).encode().unwrap(),
        vec![8, 0, 4, 0, 1, 0, 2]
    );
    // The headers of an Ack Request and a Padding block each consist of a
    // single type byte followed by its big-endian length.
    assert_eq!(
        PayloadBlock::AckRequest(0).encode().unwrap(),
        vec![9, 0, 1, 0]
    );
    assert_eq!(
        PayloadBlock::Padding(vec![]).encode().unwrap(),
        vec![254, 0, 0]
    );
}

#[test]
fn sequence_round_trip_with_padding() {
    let blocks = vec![
        PayloadBlock::DateTime(1234),
        PayloadBlock::GarlicClove(vec![1, 2, 3]),
        PayloadBlock::Padding(vec![0; 4]),
    ];
    let enc = encode_blocks(&blocks).unwrap();
    assert_eq!(parse_blocks(&enc).unwrap(), blocks);
    // An empty block sequence is valid and encodes to no bytes at all.
    assert_eq!(encode_blocks(&[]).unwrap(), Vec::<u8>::new());
    assert_eq!(parse_blocks(&[]).unwrap(), Vec::<PayloadBlock>::new());
}

#[test]
fn append_padding_block_matches_a_full_re_encode() {
    let blocks = vec![
        PayloadBlock::DateTime(1234),
        PayloadBlock::GarlicClove(vec![1, 2, 3]),
        PayloadBlock::Padding(vec![0; 7]),
    ];
    let mut incremental = encode_blocks(&blocks[..2]).unwrap();
    append_padding_block(&mut incremental, 7).unwrap();
    assert_eq!(incremental, encode_blocks(&blocks).unwrap());
    // Appending padding must enforce the same size limits as encoding a
    // complete block sequence.
    let mut full = vec![0u8; MAX_PAYLOAD];
    assert!(append_padding_block(&mut full, 1).is_err());
    assert!(append_padding_block(&mut Vec::new(), MAX_BLOCK_DATA + 1).is_err());
}

#[test]
fn ordering_rules_are_enforced() {
    // A Padding block that is not last is refused.
    let bad = vec![PayloadBlock::Padding(vec![0; 1]), PayloadBlock::DateTime(1)];
    assert!(encode_blocks(&bad).is_err());
    // More than one Padding block is refused.
    let bad = vec![
        PayloadBlock::Padding(vec![0; 1]),
        PayloadBlock::Padding(vec![0; 2]),
    ];
    assert!(encode_blocks(&bad).is_err());
    // A Termination block must be the last block before any Padding.
    let bad = vec![
        PayloadBlock::Termination {
            reason: 0,
            extra: vec![],
        },
        PayloadBlock::AckRequest(0),
    ];
    assert!(encode_blocks(&bad).is_err());
    // A Termination block followed by a single Padding block is accepted.
    let ok = vec![
        PayloadBlock::Termination {
            reason: 1,
            extra: vec![],
        },
        PayloadBlock::Padding(vec![0; 3]),
    ];
    assert!(encode_blocks(&ok).is_ok());
}

#[test]
fn malformed_input_is_rejected() {
    // A header cut short after two bytes is rejected.
    assert!(parse_blocks(&[7, 0]).is_err());
    // A declared body length that runs past the end of the buffer is
    // rejected.
    assert!(parse_blocks(&[7, 0, 35, 1, 2, 3]).is_err());
    // A Next Key block that claims a key but declares a 19-byte body,
    // short of the 35 bytes required, is rejected.
    let mut short_nk = vec![7, 0, 19, 0x01, 0, 0];
    short_nk.extend_from_slice(&[0u8; 16]);
    assert!(parse_blocks(&short_nk).is_err());
    // An Ack block whose body length is not a multiple of four is
    // rejected.
    assert!(parse_blocks(&[8, 0, 3, 0, 0, 0]).is_err());
    // A Termination block with an empty body is rejected.
    assert!(parse_blocks(&[4, 0, 0]).is_err());
    // A block whose data exceeds `MAX_BLOCK_DATA` is refused on encode.
    let big = PayloadBlock::Padding(vec![0; MAX_BLOCK_DATA + 1]);
    assert!(big.encode().is_err());
    // A sequence of maximum-sized blocks whose total exceeds `MAX_PAYLOAD`
    // is refused on encode.
    let blocks = vec![
        PayloadBlock::Unknown {
            block_type: 10,
            data: vec![0; MAX_BLOCK_DATA],
        },
        PayloadBlock::Unknown {
            block_type: 10,
            data: vec![0; MAX_BLOCK_DATA],
        },
    ];
    assert!(encode_blocks(&blocks).is_err());
}
