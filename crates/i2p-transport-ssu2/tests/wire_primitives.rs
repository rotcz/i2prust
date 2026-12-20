//! Golden tests for the SSU2 (+) wire format.
//!
//! The public `i2p_transport_ssu2::wire` API is exercised against vectors generated
//! independently with `gen_ssu2_vectors.py`, itself checked against RFC 8439 and RFC
//! 5869, together with the self-referential header-mask window arithmetic that the
//! protocol requires.

use i2p_transport_ssu2::wire::{
    chacha20_xor, create_nonce, header_mask, hkdf_sha256, xor_header_masks, Block, BlockParser,
    BlocksWriter, BlockType, Header, MessageType, SSU2_CLOCK_SKEW_SECS, SSU2_HEADER_LEN,
    SSU2_HEADER_X_LEN, SSU2_MAX_PACKET_SIZE, SSU2_MIN_PACKET_SIZE,
    SSU2_MIN_RECEIVED_PACKET_SIZE, SSU2_TOKEN_EXPIRATION_SECS,
};

fn hex(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

const KEY_00_1F: &[u8; 32] = b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\
    \x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f";

#[test]
fn header_encode_golden_via_public_api() {
    let h = Header::new(
        0x0102030405060708,
        0x11223344,
        MessageType::Data,
        [0xaa, 0xbb, 0xcc],
    );
    assert_eq!(
        h.encode(),
        [
            0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, 0x11, 0x22, 0x33, 0x44, 0x06, 0xaa,
            0xbb, 0xcc,
        ]
    );
    assert_eq!(Header::decode(&h.encode()), Some(h));
}

#[test]
fn crypto_golden_vectors_via_wire_reexports() {
    // The ChaCha20 keystream begins at counter 1, the layout the protocol expects.
    let mut buf = vec![0u8; 48];
    chacha20_xor(KEY_00_1F, &[0u8; 12], &mut buf);
    assert_eq!(
        buf,
        hex("18b84231ade6a6d113615c61af434e27f8b1f3f5e1ad5b5cecf8fc122a35755c7208086dd1ee3c5d9d815824640e003c")
    );

    // `CreateHeaderMask` is applied to a non-zero 12-byte window.
    let nonce: [u8; 12] = [
        0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b,
    ];
    assert_eq!(header_mask(KEY_00_1F, &nonce).to_vec(), hex("f8547c81724aee01"));

    // `CreateNonce` lays out [0;4] followed by LE64(seqn).
    let n = create_nonce(0x0102030405060708);
    assert_eq!(&n[..4], &[0, 0, 0, 0]);
    assert_eq!(&n[4..], &[0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01]);

    // The zero-length HKDF derivation computes kh2 = HKDF(ck, "", "SessCreateHeader",
    // 32).
    let mut kh2 = [0u8; 32];
    hkdf_sha256(KEY_00_1F, b"", b"SessCreateHeader", &mut kh2).unwrap();
    assert_eq!(
        kh2.to_vec(),
        hex("ed8cb976c5687e4ce1c491d4672828bb153a3aa438c8f3250603432e66188a82")
    );
}

/// SessionRequest-style self-referential masks, as in `SendSessionRequest`,
/// `ProcessSessionRequest` and `SSU2Server::ProcessNextPacket`:
///
/// - the sender masks ll[0] and ll[1] over windows inside the *encrypted payload* at
///   `payloadSize - 24` and `payloadSize - 12`;
/// - the server unmasks the connID with its own intro key at datagram offset
///   `len - 24`;
/// - the session unmasks ll[1] at datagram offset `len - 12`.
#[test]
fn session_request_header_masks_self_referential() {
    let intro: [u8; 32] = [0x5a; 32];

    // A stand-in "encrypted payload" of 48 bytes holds 32 ciphertext bytes and a
    // 16-byte MAC.
    let mut payload = vec![0u8; 48];
    for (i, b) in payload.iter_mut().enumerate() {
        *b = (i * 7 + 3) as u8;
    }
    let payload_size = payload.len();

    let header = Header::new(
        0x1122334455667788, // This value is the destination connection identifier.
        0x0badcafe,         // The packet number is chosen at random.
        MessageType::SessionRequest,
        [2, 2, 0], // These three bytes hold the version, the network identifier and the flags.
    );

    // The sender now applies its obfuscation masks.
    let m0 = header_mask(&intro, &payload[payload_size - 24..payload_size - 12].try_into().unwrap());
    let m1 = header_mask(&intro, &payload[payload_size - 12..].try_into().unwrap());
    let masked = header.masked(&m0, &m1);
    let mut datagram = Vec::with_capacity(SSU2_HEADER_LEN + SSU2_HEADER_X_LEN + payload_size);
    datagram.extend_from_slice(&masked.encode());
    datagram.extend_from_slice(&[0x77u8; SSU2_HEADER_X_LEN]); // `headerX` is filled with a placeholder.
    datagram.extend_from_slice(&payload);
    let len = datagram.len();

    // On the receiving side the server routes by unmasking the connection identifier at
    // len-24.
    let wire_conn_id =
        u64::from_le_bytes(datagram[0..8].try_into().unwrap());
    let server_mask = header_mask(
        &intro,
        datagram[len - 24..len - 12].try_into().unwrap(),
    );
    let conn_id = wire_conn_id ^ u64::from_le_bytes(server_mask);
    assert_eq!(conn_id, header.conn_id);

    // The receiver then unmasks ll[1] at len-12 and decodes the header once more.
    let mut wire_header: [u8; 16] = datagram[..16].try_into().unwrap();
    // The already-unmasked connection identifier replaces ll[0] in the header, as the
    // protocol expects.
    wire_header[0..8].copy_from_slice(&conn_id.to_le_bytes());
    let um1 = header_mask(&intro, datagram[len - 12..].try_into().unwrap());
    xor_header_masks(&mut wire_header, &[0u8; 8], &um1);
    let decoded = Header::decode(&wire_header).unwrap();
    assert_eq!(decoded.packet_num, header.packet_num);
    assert_eq!(decoded.msg_type(), Some(MessageType::SessionRequest));
    assert_eq!(decoded.flags, header.flags);
}

/// Data-phase mask windows, as in `SendData` and `ProcessData`: the sender's `ll[1]`
/// window is `payload + (len + 4)`, while the receiver unmasks at datagram offset
/// `len - 12`, which lands on the same bytes because
/// `16 + payloadSize - 12 == payloadSize + 4`.
#[test]
fn data_phase_mask_window_equivalence() {
    let plaintext_len = 24usize;
    let payload_size = plaintext_len + 16; // The 16-byte AEAD MAC is added here.
    let datagram_len = SSU2_HEADER_LEN + payload_size;

    // The sender's ll[1] window is payload-relative (`payload + (len + 4)`), whereas
    // the receiver unmasks at the datagram-absolute `buf + (len - 12)`; both address
    // the same bytes, since 16 + payloadSize - 12 == 16 + payloadSize + 4 - 16.
    assert_eq!(datagram_len - 12, SSU2_HEADER_LEN + plaintext_len + 4);

    // For ll[0] in the data phase the window is payload + (len - 8).
    let payload = vec![0xabu8; payload_size];
    let intro: [u8; 32] = [0x33; 32];
    let key_send: [u8; 64] = [0x44; 64];

    let m0 = header_mask(&intro, &payload[plaintext_len - 8..plaintext_len + 4].try_into().unwrap());
    let m1 = header_mask(&key_send[32..64].try_into().unwrap(), &payload[plaintext_len + 4..].try_into().unwrap());
    assert_eq!(m0.len(), 8);
    assert_eq!(m1.len(), 8);

    // The masks are drawn from different key material and must not coincide.
    assert_ne!(m0, m1);
}

#[test]
fn block_stream_golden_via_public_api() {
    let mut w = BlocksWriter::new();
    w.push_datetime(0x5a5a_5a5a);
    w.push(BlockType::I2npMessage, b"abc");
    w.push_padding(4);
    let buf = w.into_inner();
    assert_eq!(
        buf,
        vec![
            0x00, 0x00, 0x04, 0x5a, 0x5a, 0x5a, 0x5a, // These bytes form the DateTime block.
            0x03, 0x00, 0x03, b'a', b'b', b'c', // These bytes form the I2NPMessage block.
            0xfe, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, // These bytes form the Padding block.
        ]
    );

    let blocks: Vec<Block> = parse_blocks_ok(&buf);
    assert_eq!(blocks.len(), 3);
    assert_eq!(blocks[0].block_type(), Some(BlockType::DateTime));
    assert_eq!(blocks[1].block_type(), Some(BlockType::I2npMessage));
    assert_eq!(blocks[2].block_type(), Some(BlockType::Padding));
    assert_eq!(blocks[1].data, b"abc");
}

fn parse_blocks_ok(buf: &[u8]) -> Vec<Block<'_>> {
    BlockParser::new(buf).map(|r| r.expect("well-formed blocks")).collect()
}

#[test]
fn constants_match_plan() {
    assert_eq!(SSU2_MAX_PACKET_SIZE, 1500);
    assert_eq!(SSU2_MIN_PACKET_SIZE, 1280);
    assert_eq!(SSU2_MIN_RECEIVED_PACKET_SIZE, 40);
    assert_eq!(SSU2_CLOCK_SKEW_SECS, 60);
    assert_eq!(SSU2_TOKEN_EXPIRATION_SECS, 9);
    assert_eq!(SSU2_HEADER_LEN, 16);
    assert_eq!(SSU2_HEADER_X_LEN, 48);
}

#[test]
fn peer_test_block_golden() {
    use i2p_transport_ssu2::wire::peer_test_block;
    // Message 1 carries no router hash, so its size is 3 + len(signedData).
    let b = peer_test_block(1, 0, None, &[0x02, 0x11, 0x22, 0x33, 0x44]);
    assert_eq!(
        hex::encode(&b),
        "0a00080100000211223344"
    );
    // Message 2 carries a router hash, so its size is 3 + 32 + len(signedData).
    let b = peer_test_block(2, 1, Some(&[0xAB; 32]), &[0x99]);
    assert_eq!(b.len(), 3 + 3 + 32 + 1);
    assert_eq!(b[0], 0x0a);
    assert_eq!(u16::from_be_bytes([b[1], b[2]]), 36);
    assert_eq!(&b[3..6], &[2, 1, 0]);
    assert_eq!(&b[6..38], &[0xAB; 32]);
    assert_eq!(b[38], 0x99);
}

#[test]
fn relay_blocks_golden() {
    use i2p_transport_ssu2::wire::{
        relay_intro_block, relay_request_block, relay_request_signed_data, relay_response_block,
        relay_response_signed_data, RELAY_AGREEMENT_OK, RELAY_REQUEST_DATA,
    };
    let endpoint = [0x7f, 0x00, 0x00, 0x01, 0x12, 0x34];
    // The RelayRequest block follows
    // [7][size][flag][nonce][tag][ts][ver][asz][endpoint][sig].
    let b = relay_request_block(0x01020304, 0x05060708, 0x090A0B0C, 2, &endpoint, &[0xEE]);
    assert_eq!(
        hex::encode(&b),
        "070016000102030405060708090a0b0c02067f0000011234ee"
    );
    // The RelayIntro block follows [9][size][flag][hash 32][data].
    let b = relay_intro_block(&[0xAB; 32], &[0x01, 0x02]);
    assert_eq!(b.len(), 3 + 1 + 32 + 2);
    assert_eq!(u16::from_be_bytes([b[1], b[2]]), 35);
    assert_eq!(&b[4..36], &[0xAB; 32]);
    assert_eq!(&b[36..], &[0x01, 0x02]);
    // An accepting RelayResponse carries a token, giving
    // [8][size][flag][code][nonce][ts][ver][csz][endpoint][sig][token LE].
    let b = relay_response_block(
        0,
        0x01020304,
        0x090A0B0C,
        2,
        &[0x7f, 0x00, 0x00, 0x01],
        &[0xEE],
        Some(0x1122334455667788),
    );
    assert_eq!(
        hex::encode(&b),
        "080019000001020304090a0b0c02047f000001ee8877665544332211"
    );
    // A rejection with code 5 carries no token.
    let b = relay_response_block(5, 0x01020304, 0x090A0B0C, 2, &[0x7f, 0x00, 0x00, 0x01], &[0xEE], None);
    assert_eq!(
        hex::encode(&b),
        "080011000501020304090a0b0c02047f000001ee"
    );
    // The signed-data prologues are verified next.
    let d = relay_request_signed_data(&[0xAA; 32], &[0xBB; 32], 1, 2, 3, 2, &[0x7f, 0x00, 0x00, 0x01]);
    assert_eq!(&d[0..16], RELAY_REQUEST_DATA);
    assert_eq!(&d[16..48], &[0xAA; 32]);
    assert_eq!(&d[48..80], &[0xBB; 32]);
    let d = relay_response_signed_data(&[0xAA; 32], 1, 3, 2, &[0x7f, 0x00, 0x00, 0x01]);
    assert_eq!(&d[0..16], RELAY_AGREEMENT_OK);
    assert_eq!(&d[16..48], &[0xAA; 32]);
}

#[test]
fn relay_tag_blocks_golden() {
    use i2p_transport_ssu2::wire::{parse_blocks, relay_tag_block, relay_tag_request_block};
    // RelayTagRequest is a bare [15][size = 0] block.
    assert_eq!(relay_tag_request_block(), [0x0F, 0x00, 0x00]);
    // RelayTag is [16][size = 4][tag BE], as `SendSessionCreated` emits it.
    assert_eq!(
        relay_tag_block(0x01020304),
        [0x10, 0x00, 0x04, 0x01, 0x02, 0x03, 0x04]
    );
    // Both blocks parse back cleanly through the block walker.
    let req = relay_tag_request_block();
    let blocks = parse_blocks(&req).unwrap();
    assert_eq!(blocks.len(), 1);
    assert_eq!(blocks[0].block_type(), Some(BlockType::RelayTagRequest));
    assert!(blocks[0].data.is_empty());
    let tag = relay_tag_block(0x01020304);
    let blocks = parse_blocks(&tag).unwrap();
    assert_eq!(blocks.len(), 1);
    assert_eq!(blocks[0].block_type(), Some(BlockType::RelayTag));
    assert_eq!(blocks[0].data, [0x01, 0x02, 0x03, 0x04]);
}
