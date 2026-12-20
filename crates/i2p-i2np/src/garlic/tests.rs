use super::*;

#[test]
fn test_delivery_type_roundtrip() {
    for dt in &[
        GarlicDeliveryType::Local,
        GarlicDeliveryType::Destination,
        GarlicDeliveryType::Router,
        GarlicDeliveryType::Tunnel,
    ] {
        let flag = dt.to_flag_byte();
        let decoded = GarlicDeliveryType::from_flag(flag).unwrap();
        assert_eq!(*dt, decoded);
    }
}

#[test]
fn test_delivery_instructions_local_roundtrip() {
    let di = DeliveryInstructions::Local;
    let (flag, encoded) = di.encode();
    let (decoded, _) = DeliveryInstructions::decode(flag, &encoded).unwrap();
    assert_eq!(di, decoded);
}

#[test]
fn test_delivery_instructions_destination_roundtrip() {
    let hash = [0x42u8; 32];
    let di = DeliveryInstructions::Destination(hash);
    let (flag, encoded) = di.encode();
    let (decoded, _) = DeliveryInstructions::decode(flag, &encoded).unwrap();
    assert_eq!(di, decoded);
}

#[test]
fn test_delivery_instructions_router_roundtrip() {
    let hash = [0xABu8; 32];
    let di = DeliveryInstructions::Router(hash);
    let (flag, encoded) = di.encode();
    let (decoded, _) = DeliveryInstructions::decode(flag, &encoded).unwrap();
    assert_eq!(di, decoded);
}

#[test]
fn test_delivery_instructions_tunnel_roundtrip() {
    let gw_hash = [0xCDu8; 32];
    let gw_tunnel = 0x12345678;
    let di = DeliveryInstructions::Tunnel { gw_hash, gw_tunnel };
    let (flag, encoded) = di.encode();
    let (decoded, _) = DeliveryInstructions::decode(flag, &encoded).unwrap();
    assert_eq!(di, decoded);
}

#[test]
fn test_garlic_clove_local_roundtrip() {
    let msg = I2npMessage {
        msg_type: I2npMessageType::DatabaseStore,
        payload: vec![1, 2, 3, 4, 5],
    };
    let clove = GarlicClove::new(DeliveryInstructions::Local, msg);
    let encoded = clove.encode();
    let (decoded, _) = GarlicClove::decode(&encoded).unwrap();
    assert_eq!(decoded.delivery, clove.delivery);
    assert_eq!(decoded.message.msg_type, clove.message.msg_type);
    assert_eq!(decoded.message.payload, clove.message.payload);
    assert_eq!(decoded.clove_id, clove.clove_id);
    assert_eq!(decoded.expiration, clove.expiration);
}

#[test]
fn test_garlic_clove_destination_roundtrip() {
    let msg = I2npMessage {
        msg_type: I2npMessageType::Garlic,
        payload: vec![0xAA, 0xBB, 0xCC],
    };
    let hash = [0xDEu8; 32];
    let clove = GarlicClove::new(DeliveryInstructions::Destination(hash), msg);
    let encoded = clove.encode();
    let (decoded, _) = GarlicClove::decode(&encoded).unwrap();
    assert_eq!(decoded.delivery, clove.delivery);
    assert_eq!(decoded.message.msg_type, clove.message.msg_type);
    assert_eq!(decoded.message.payload, clove.message.payload);
}

#[test]
fn test_garlic_clove_tunnel_roundtrip() {
    let msg = I2npMessage {
        msg_type: I2npMessageType::TunnelData,
        payload: vec![0x00, 0x01, 0x02, 0x03],
    };
    let gw_hash = [0xEFu8; 32];
    let gw_tunnel = 0xDEADBEEF;
    let clove = GarlicClove::new(DeliveryInstructions::Tunnel { gw_hash, gw_tunnel }, msg);
    let encoded = clove.encode();
    let (decoded, _) = GarlicClove::decode(&encoded).unwrap();
    assert_eq!(decoded.delivery, clove.delivery);
    assert_eq!(decoded.message.msg_type, clove.message.msg_type);
    assert_eq!(decoded.message.payload, clove.message.payload);
}

#[test]
fn test_garlic_payload_roundtrip() {
    let msg1 = I2npMessage {
        msg_type: I2npMessageType::DatabaseStore,
        payload: vec![1, 2, 3],
    };
    let msg2 = I2npMessage {
        msg_type: I2npMessageType::DatabaseLookup,
        payload: vec![4, 5, 6],
    };
    let cloves = vec![
        GarlicClove::new(DeliveryInstructions::Local, msg1),
        GarlicClove::new(DeliveryInstructions::Destination([0x42u8; 32]), msg2),
    ];
    let payload = GarlicPayload::new(cloves);
    let encoded = payload.encode();
    let decoded = GarlicPayload::decode(&encoded).unwrap();
    assert_eq!(decoded.cloves.len(), payload.cloves.len());
    assert_eq!(decoded.msg_id, payload.msg_id);
    assert_eq!(decoded.expiration, payload.expiration);
    for (a, b) in decoded.cloves.iter().zip(payload.cloves.iter()) {
        assert_eq!(a.delivery, b.delivery);
        assert_eq!(a.message.msg_type, b.message.msg_type);
        assert_eq!(a.message.payload, b.message.payload);
    }
}

#[test]
fn test_aes_block_roundtrip() {
    let msg = I2npMessage {
        msg_type: I2npMessageType::DatabaseStore,
        payload: vec![0x01, 0x02, 0x03],
    };
    let cloves = vec![GarlicClove::new(DeliveryInstructions::Local, msg)];
    let payload = GarlicPayload::new(cloves);

    let mut key = [0u8; 32];
    rand::rng().fill_bytes(&mut key);
    let mut iv = [0u8; 16];
    rand::rng().fill_bytes(&mut iv);

    let new_tags = vec![[0xAAu8; 32], [0xBBu8; 32]];

    let encrypted =
        AesBlock::encrypt(payload.clone(), new_tags.clone(), None, &key, &iv).unwrap();
    let decrypted = AesBlock::decrypt(&encrypted, &key, &iv).unwrap();

    assert_eq!(decrypted.new_tags.len(), new_tags.len());
    assert_eq!(decrypted.payload.cloves.len(), payload.cloves.len());
    assert_eq!(decrypted.payload.msg_id, payload.msg_id);
}

#[test]
fn test_aes_block_wrong_key_fails() {
    let msg = I2npMessage {
        msg_type: I2npMessageType::DatabaseStore,
        payload: vec![0x01, 0x02, 0x03],
    };
    let cloves = vec![GarlicClove::new(DeliveryInstructions::Local, msg)];
    let payload = GarlicPayload::new(cloves);

    let mut key = [0u8; 32];
    rand::rng().fill_bytes(&mut key);
    let mut iv = [0u8; 16];
    rand::rng().fill_bytes(&mut iv);

    let encrypted = AesBlock::encrypt(payload, vec![], None, &key, &iv).unwrap();

    let mut wrong_key = [0u8; 32];
    rand::rng().fill_bytes(&mut wrong_key);
    assert!(AesBlock::decrypt(&encrypted, &wrong_key, &iv).is_err());
}

/// This test performs a round trip through the router garlic wrap, a Noise-N one-time
/// garlic, the shape used for short tunnel builds.
#[test]
fn test_router_garlic_roundtrip() {
    let sk = x25519_dalek::StaticSecret::random();
    let pk = *x25519_dalek::PublicKey::from(&sk).as_bytes();
    let payload = vec![1u8, 2, 3, 4, 5];
    let mut rng = rand::rng();
    let g = wrap_router_garlic(&pk, 25, 0x1122_3344, 1_789_498_000, &payload, &mut rng);
    let clove = unwrap_router_garlic(&sk, &g).expect("unwrap");
    assert_eq!(clove.msg_type, 25);
    assert_eq!(clove.msg_id, 0x1122_3344);
    assert_eq!(clove.expiration_secs, 1_789_498_000);
    assert_eq!(clove.payload, payload);
    // A different static key must leave the garlic sealed.
    let other = x25519_dalek::StaticSecret::random();
    assert!(unwrap_router_garlic(&other, &g).is_none());
}

/// Both clove blocks carried in one router garlic are parsed, because the payload
/// handler walks every block rather than stopping at the first.
#[test]
fn test_parse_multiple_garlic_cloves() {
    let mut garlic = Vec::new();
    garlic.push(ECIES_BLOCK_DATETIME);
    garlic.extend_from_slice(&4u16.to_be_bytes());
    garlic.extend_from_slice(&1_789_498_000u32.to_be_bytes());
    garlic.extend_from_slice(&garlic_clove_block(25, 1, 1_789_498_100, b"one"));
    garlic.extend_from_slice(&garlic_clove_block(25, 2, 1_789_498_100, b"two"));
    garlic.push(ECIES_BLOCK_PADDING);
    garlic.extend_from_slice(&0u16.to_be_bytes());
    let cloves = parse_garlic_cloves(&garlic);
    assert_eq!(cloves.len(), 2);
    assert_eq!(cloves[0].msg_id, 1);
    assert_eq!(cloves[0].payload, b"one");
    assert_eq!(cloves[1].msg_id, 2);
    assert_eq!(cloves[1].payload, b"two");
}

/// The padding rule appends a Padding block even when the payload is already oversized,
/// skips it only within 0..=3 bytes of the optimal size, and never overshoots the
/// optimum when clamping (`pad %= delta - 3`).
#[test]
fn garlic_padding_follows_i2pd_rule() {
    let mut rng = rand::rng();
    // An oversized payload still receives a block whose size is drawn from 0 through
    // 15.
    let mut big = vec![0u8; 1000];
    append_garlic_padding(&mut big, 956, &mut rng);
    assert_eq!(big[1000], ECIES_BLOCK_PADDING);
    let pad = u16::from_be_bytes([big[1001], big[1002]]) as usize;
    assert!(pad <= 15);
    assert_eq!(big.len(), 1003 + pad);
    // Within 3 bytes of the optimal size, no block is added at all.
    for len in [953usize, 954, 955, 956] {
        let mut near = vec![0u8; len];
        append_garlic_padding(&mut near, 956, &mut rng);
        assert_eq!(near.len(), len);
    }
    // Below the optimum, the clamped pad never pushes past it; a wide margin keeps the
    // pad at 15 or less, so no modulo is needed.
    let mut small = vec![0u8; 100];
    append_garlic_padding(&mut small, 956, &mut rng);
    assert!(small.len() <= 956);
    // A mid-range gap exercises the modulo clamp, and the result still stays within the
    // optimum.
    let mut mid = vec![0u8; 946];
    append_garlic_padding(&mut mid, 956, &mut rng);
    assert_eq!(mid[946], ECIES_BLOCK_PADDING);
    assert!(mid.len() <= 956);
}

/// A regression test for a remote panic in `unwrap_router_garlic`: the former guard
/// checked only the total payload length, so a short `len` field reached
/// `body[..32]` and panicked with "range end index 32 out of range".
#[test]
fn test_router_garlic_short_len_field_is_rejected() {
    let sk = x25519_dalek::StaticSecret::random();

    // A declared length of 16 with a 48-byte body, 52 bytes in all, slipped past both
    // earlier guards.
    let mut payload = Vec::new();
    payload.extend_from_slice(&16u32.to_be_bytes());
    payload.extend_from_slice(&[0xAB; 48]);
    assert_eq!(payload.len(), 52);
    assert!(unwrap_router_garlic(&sk, &payload).is_none());

    // These boundary values sit below the 32 + 16 minimum, with `u32::MAX` also
    // covering the 32-bit `4 + len` overflow path.
    for len in [u32::MAX, 0, 31, 32, 47] {
        let mut payload = Vec::new();
        payload.extend_from_slice(&len.to_be_bytes());
        payload.extend_from_slice(&[0xCD; 48]);
        assert!(unwrap_router_garlic(&sk, &payload).is_none(), "len = {len}");
    }

    // The minimum well-formed length with bogus contents is rejected by the AEAD check
    // without panicking.
    let mut payload = Vec::new();
    payload.extend_from_slice(&48u32.to_be_bytes());
    payload.extend_from_slice(&[0xEF; 48]);
    assert!(unwrap_router_garlic(&sk, &payload).is_none());
}

/// This test pins the layout and clove contents of a tag-based one-time garlic.
#[test]
fn test_tag_garlic_layout() {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload as AeadPayload};
    use chacha20poly1305::ChaCha20Poly1305;
    let key = [7u8; 32];
    let tag = [9u8; 8];
    let mut rng = rand::rng();
    let g = wrap_tag_garlic(26, 42, 100, b"hello", &key, &tag, &mut rng);
    assert_eq!(&g[4..12], &tag, "tag follows the 4-byte length");
    let len = u32::from_be_bytes(g[..4].try_into().unwrap()) as usize;
    assert_eq!(g.len(), 4 + len);
    let cipher = ChaCha20Poly1305::new((&key).into());
    let pt = cipher
        .decrypt(
            (&[0u8; 12]).into(),
            AeadPayload {
                msg: &g[12..],
                aad: &tag,
            },
        )
        .expect("decrypt");
    let clove = parse_garlic_clove(&pt).expect("clove");
    assert_eq!(clove.msg_type, 26);
    assert_eq!(clove.msg_id, 42);
    assert_eq!(clove.expiration_secs, 100);
    assert_eq!(clove.payload, b"hello".to_vec());
}

/// A round trip through the public unwrap: the recipient finds the tag in its registry
/// and authenticates the payload with the pre-shared key.
#[test]
fn test_tag_garlic_unwrap_roundtrip() {
    let key = [0x33u8; 32];
    let tag = [7u8, 8, 9, 10, 11, 12, 13, 14];
    let body = [0xAAu8; 64];
    let mut rng = rand::rng();
    let g = wrap_tag_garlic(26, 0x11223344, 600, &body, &key, &tag, &mut rng);

    let cloves = unwrap_tag_garlic(&g, &key).expect("unwrap");
    assert_eq!(cloves.len(), 1);
    assert_eq!(cloves[0].msg_type, 26);
    assert_eq!(cloves[0].msg_id, 0x11223344);
    assert_eq!(cloves[0].expiration_secs, 600);
    assert_eq!(cloves[0].payload, body.to_vec());

    // A wrong key or a truncated payload must fail authentication.
    assert!(unwrap_tag_garlic(&g, &[0x44u8; 32]).is_none());
    assert!(unwrap_tag_garlic(&g[..10], &key).is_none());
}

/// This test checks the wire layouts of the ECIES clove delivery instructions and their
/// round trip.
#[test]
fn test_ecies_clove_delivery_instructions() {
    let payload = [0xAA, 0xBB];

    // A local clove begins with block type 11, length 12, and a zero flag, followed by
    // a one-byte type, a four-byte id, a four-byte expiry, and the payload.
    let local = build_ecies_clove(&EciesDelivery::Local, 7, 1, 2, &payload);
    assert_eq!(&local[..3], &[11, 0, 12]);
    assert_eq!(local[3], 0);
    // A known-answer vector pins the empty-payload local clove byte for byte.
    let empty = build_ecies_clove(&EciesDelivery::Local, 7, 0x01020304, 0x05060708, &[]);
    assert_eq!(empty, vec![11, 0, 10, 0, 7, 1, 2, 3, 4, 5, 6, 7, 8]);

    // Destination delivery sets flag 0x20 and appends the 32-byte hash.
    let dest_hash = [0x11u8; 32];
    let dest = build_ecies_clove(&EciesDelivery::Destination(dest_hash), 7, 1, 2, &payload);
    assert_eq!(dest[3], 0x20);
    assert_eq!(&dest[4..36], &dest_hash);
    assert_eq!(&dest[..3], &[11, 0, 44]);

    // Router delivery sets flag 0x40 and appends the 32-byte hash.
    let router = build_ecies_clove(&EciesDelivery::Router([0x22u8; 32]), 7, 1, 2, &payload);
    assert_eq!(router[3], 0x40);
    assert_eq!(&router[..3], &[11, 0, 44]);

    // Tunnel delivery sets flag 0x60 and appends the gateway hash and big-endian tunnel
    // id.
    let gw = [0x33u8; 32];
    let tun = build_ecies_clove(
        &EciesDelivery::Tunnel {
            gateway: gw,
            tunnel_id: 0xCAFE_BABE,
        },
        7,
        1,
        2,
        &payload,
    );
    assert_eq!(tun[3], 0x60);
    assert_eq!(&tun[4..36], &gw);
    assert_eq!(&tun[36..40], &0xCAFE_BABEu32.to_be_bytes());
    assert_eq!(&tun[..3], &[11, 0, 48]);

    // Every layout parses back to the same instructions it was built from.
    for block in [&local, &dest, &router, &tun] {
        let clove = parse_ecies_clove(&block[3..]).unwrap();
        assert_eq!(clove.msg_type, 7);
        assert_eq!(clove.msg_id, 1);
        assert_eq!(clove.expiration_secs, 2);
        assert_eq!(clove.payload, payload.to_vec());
    }
    assert_eq!(
        parse_ecies_clove(&dest[3..]).unwrap().delivery,
        EciesDelivery::Destination(dest_hash)
    );
    assert_eq!(
        parse_ecies_clove(&tun[3..]).unwrap().delivery,
        EciesDelivery::Tunnel {
            gateway: gw,
            tunnel_id: 0xCAFE_BABE
        }
    );

    // Truncated bodies are rejected rather than half-read.
    assert!(parse_ecies_clove(&dest[3..30]).is_none());
    assert!(parse_ecies_clove(&[]).is_none());
}

/// A regression test: destination-delivery cloves, the shape sent when a session is
/// bound to a destination, must parse through the block walker and not be misread as
/// local.
#[test]
fn test_parse_garlic_clove_destination_delivery() {
    let clove = build_ecies_clove(&EciesDelivery::Destination([0x55u8; 32]), 25, 9, 10, b"xyz");
    let mut garlic = vec![ECIES_BLOCK_DATETIME, 0, 4];
    garlic.extend_from_slice(&1u32.to_be_bytes());
    garlic.extend_from_slice(&clove);
    let parsed = parse_garlic_clove(&garlic).expect("clove");
    assert_eq!(parsed.delivery, EciesDelivery::Destination([0x55u8; 32]));
    assert_eq!(parsed.msg_type, 25);
    assert_eq!(parsed.msg_id, 9);
    assert_eq!(parsed.expiration_secs, 10);
    assert_eq!(parsed.payload, b"xyz".to_vec());
}

/// A regression test: unknown ECIES TLV blocks before a clove must be skipped by their
/// declared length instead of aborting the parse.
#[test]
fn test_parse_garlic_cloves_skips_unknown_tlv_block() {
    let clove = build_ecies_clove(&EciesDelivery::Local, 1, 42, 100, b"payload");
    let mut garlic = vec![ECIES_BLOCK_DATETIME, 0, 4];
    garlic.extend_from_slice(&1u32.to_be_bytes());
    // An unfamiliar synthetic block type 0x05, such as Options, carries a three-byte
    // body.
    garlic.extend_from_slice(&[0x05, 0, 3, 0xDE, 0xAD, 0xBE]);
    garlic.extend_from_slice(&clove);
    let cloves = parse_garlic_cloves(&garlic);
    assert_eq!(cloves.len(), 1);
    assert_eq!(cloves[0].msg_type, 1);
    assert_eq!(cloves[0].msg_id, 42);
    assert_eq!(cloves[0].payload, b"payload");
}

/// The payload wrap places a four-byte big-endian size before the ratchet message
/// inside an I2NP Garlic message.
#[test]
fn test_ratchet_message_framing() {
    let message = [0xABu8; 96];
    let framed = wrap_ratchet_message(&message);
    assert_eq!(&framed[..4], &96u32.to_be_bytes());
    assert_eq!(framed.len(), 4 + 96);
    assert_eq!(unwrap_ratchet_message(&framed), Some(&message[..]));

    // Truncated, oversized, and empty inputs are all rejected.
    assert!(unwrap_ratchet_message(&[]).is_none());
    assert!(unwrap_ratchet_message(&[0, 0]).is_none());
    assert!(unwrap_ratchet_message(&framed[..50]).is_none());
    let mut trailing = framed.clone();
    trailing.push(0);
    assert!(unwrap_ratchet_message(&trailing).is_none());
}
