use super::*;

#[test]
fn delivery_status_roundtrip_and_java_i2pd_wire_layout() {
    let msg_id = 0x1234_5678u32;
    let ts_ms = 0x0000_019A_B1C2_D3E4u64;
    let ds = DeliveryStatusMsg::new(msg_id, ts_ms);
    let wire = ds.encode();
    assert_eq!(wire.len(), 12);
    assert_eq!(
        wire,
        vec![
            0x12, 0x34, 0x56, 0x78,
            0x00, 0x00, 0x01, 0x9A, 0xB1, 0xC2, 0xD3, 0xE4
        ]
    );
    let decoded = DeliveryStatusMsg::decode(&wire).expect("12-byte DeliveryStatus decodes");
    assert_eq!(decoded, ds);

    // The wire convention accepts a DeliveryStatus payload only at exactly 12 bytes.
    assert!(DeliveryStatusMsg::decode(&wire[..4]).is_err());
    assert!(DeliveryStatusMsg::decode(&wire[..11]).is_err());
    let mut too_long = wire.clone();
    too_long.push(0);
    assert!(DeliveryStatusMsg::decode(&too_long).is_err());
}

// The DatabaseLookup tests below exercise the flag bits, the excluded-peer list, and
// the reply-encryption trailer.

#[test]
fn database_lookup_roundtrip() {
    let key = [0xABu8; 32];
    let lookup = DatabaseLookup {
        key,
        reply_ident: [0xCDu8; 32],
        // A plain lookup sets no delivery flag, so no reply tunnel id appears on the
        // wire.
        flags: 0x00,
        ..Default::default()
    };
    let encoded = lookup.encode();
    assert_eq!(encoded.len(), 67, "no reply-tunnel trailer without the flag");
    let decoded = DatabaseLookup::decode(&encoded).unwrap();
    assert_eq!(lookup, decoded);
}

#[test]
fn database_lookup_delivery_flag_is_0x01() {
    // The delivery flag is 0x01, so a four-byte tunnel id follows a plain flag byte of
    // 0x01; `0x04` belongs to the LEASESET type bits instead.
    let mut data = vec![0u8; 65];
    data[64] = DATABASE_LOOKUP_FLAG_REPLY_TUNNEL;
    data.extend_from_slice(&0x0102_0304u32.to_be_bytes());
    data.extend_from_slice(&0u16.to_be_bytes());
    assert_eq!(
        DatabaseLookup::decode(&data).unwrap().reply_tunnel_id,
        0x0102_0304
    );

    // A LEASESET lookup that also requests a reply tunnel, flag 0x05, parses just as
    // well.
    let mut ls = vec![0u8; 65];
    ls[64] = 0x04 | DATABASE_LOOKUP_FLAG_REPLY_TUNNEL;
    ls.extend_from_slice(&7u32.to_be_bytes());
    ls.extend_from_slice(&0u16.to_be_bytes());
    assert_eq!(DatabaseLookup::decode(&ls).unwrap().reply_tunnel_id, 7);

    // By contrast, 0x04 alone names only the LEASESET type and carries no tunnel id.
    let mut plain_ls = vec![0u8; 65];
    plain_ls[64] = 0x04;
    plain_ls.extend_from_slice(&0u16.to_be_bytes());
    assert_eq!(
        DatabaseLookup::decode(&plain_ls).unwrap().reply_tunnel_id,
        0
    );
}

#[test]
fn database_lookup_excluded_peers_roundtrip() {
    // The excluded-peer list is written as `[num:2][hashes...]`, with the count capped
    // at 512 entries on send.
    let peers: Vec<[u8; 32]> = (0..3u8).map(|i| [i; 32]).collect();
    let lookup = DatabaseLookup {
        key: [0x11u8; 32],
        reply_ident: [0x22u8; 32],
        flags: 0,
        reply_tunnel_id: 0,
        excluded_peers: peers.clone(),
        reply: None,
    };
    let encoded = lookup.encode();
    assert_eq!(encoded.len(), 65 + 2 + 3 * 32);
    assert_eq!(&encoded[65..67], &3u16.to_be_bytes());
    let decoded = DatabaseLookup::decode(&encoded).unwrap();
    assert_eq!(decoded.excluded_peers, peers);
    assert_eq!(lookup, decoded);

    // The emitted excluded-peer list is capped at 512 entries.
    let many = DatabaseLookup {
        excluded_peers: (0..600u16)
            .map(|i| [(i & 0xff) as u8; 32])
            .collect(),
        ..lookup.clone()
    };
    let enc = many.encode();
    assert_eq!(u16::from_be_bytes([enc[65], enc[66]]), 512);
}

#[test]
fn database_lookup_reply_tunnel_roundtrip() {
    // The `from` field carries the reply tunnel's gateway hash, and the tunnel id
    // follows the delivery flag; the exploratory type 0x0C with delivery 0x01 gives
    // 0x0D.
    let lookup = DatabaseLookup {
        key: [0xABu8; 32],
        reply_ident: [0xEFu8; 32], // The reply ident is the gateway hash.
        flags: 0x0C | DATABASE_LOOKUP_FLAG_REPLY_TUNNEL,
        reply_tunnel_id: 0x1122_3344,
        excluded_peers: Vec::new(),
        reply: None,
    };
    let encoded = lookup.encode();
    assert_eq!(encoded.len(), 71);
    assert_eq!(encoded[64], 0x0D, "exploratory (0x0C) + delivery (0x01)");
    assert_eq!(&encoded[65..69], &0x1122_3344u32.to_be_bytes());
    let decoded = DatabaseLookup::decode(&encoded).unwrap();
    assert_eq!(decoded.reply_tunnel_id, 0x1122_3344);
    assert_eq!(lookup, decoded);
    // A trailing reply-encryption trailer is tolerated when no encryption flag is set.
    let mut with_trailer = encoded.clone();
    with_trailer.extend_from_slice(&[0xAAu8; 40]);
    assert_eq!(DatabaseLookup::decode(&with_trailer).unwrap(), lookup);
    // A truncated reply tunnel id is rejected rather than silently zeroed.
    assert!(DatabaseLookup::decode(&encoded[..68]).is_err());
}

#[test]
fn database_lookup_too_short() {
    let data = [0u8; 10];
    assert!(DatabaseLookup::decode(&data).is_err());
}

/// The reply-encryption trailer is `[reply_key:32]` followed by 8-byte ECIES tags
/// under flag `0x10` or 32-byte AES tags under flag `0x02`, as the lookup decoder
/// expects.
#[test]
fn database_lookup_reply_encryption_roundtrip() {
    let base = DatabaseLookup {
        key: [0x31u8; 32],
        reply_ident: [0x41u8; 32],
        flags: 0x04 | DATABASE_LOOKUP_FLAG_REPLY_TUNNEL,
        reply_tunnel_id: 0x5152_5354,
        excluded_peers: vec![[0x61u8; 32]],
        reply: None,
    };

    // The ECIES form carries a 32-byte reply key, a one-byte tag count of 1, and one
    // 8-byte ratchet tag.
    let ecies = DatabaseLookup {
        flags: base.flags | DATABASE_LOOKUP_FLAG_ECIES_REPLY,
        reply: Some(ReplyEncryption::Ecies {
            key: [0x71u8; 32],
            tags: vec![[0x81u8; 8]],
        }),
        ..base.clone()
    };
    let encoded = ecies.encode();
    let trailer = 65 + 4 + 2 + 32;
    assert_eq!(
        encoded[64],
        0x04 | DATABASE_LOOKUP_FLAG_REPLY_TUNNEL | DATABASE_LOOKUP_FLAG_ECIES_REPLY
    );
    assert_eq!(encoded.len(), trailer + 32 + 1 + 8);
    assert_eq!(&encoded[trailer..trailer + 32], &[0x71u8; 32]);
    assert_eq!(encoded[trailer + 32], 1, "ECIES tag count byte must follow reply_key");
    assert_eq!(&encoded[trailer + 33..trailer + 41], &[0x81u8; 8]);
    assert_eq!(DatabaseLookup::decode(&encoded).unwrap(), ecies);

    // The AES form carries a 32-byte reply key, a one-byte tag count of 2, and two
    // 32-byte tags.
    let aes = DatabaseLookup {
        flags: base.flags | DATABASE_LOOKUP_FLAG_ENCRYPTED_REPLY,
        reply: Some(ReplyEncryption::Aes {
            key: [0x72u8; 32],
            tags: vec![[0x82u8; 32], [0x83u8; 32]],
        }),
        ..base
    };
    let encoded_aes = aes.encode();
    assert_eq!(encoded_aes.len(), trailer + 32 + 1 + 64);
    assert_eq!(encoded_aes[trailer + 32], 2, "AES tag count byte must follow reply_key");
    assert_eq!(&encoded_aes[trailer + 33..trailer + 65], &[0x82u8; 32]);
    assert_eq!(&encoded_aes[trailer + 65..trailer + 97], &[0x83u8; 32]);
    assert_eq!(DatabaseLookup::decode(&encoded_aes).unwrap(), aes);

    // A flagged lookup whose reply key is cut short is rejected.
    let mut truncated = ecies.encode();
    truncated.truncate(trailer + 31);
    assert!(DatabaseLookup::decode(&truncated).is_err());

    // A reply key that ends before the tag count byte is rejected.
    let mut no_count = ecies.encode();
    no_count.truncate(trailer + 32);
    assert!(DatabaseLookup::decode(&no_count).is_err());

    // A tag count of zero is rejected.
    let mut zero_tags = ecies.encode();
    zero_tags[trailer + 32] = 0;
    assert!(DatabaseLookup::decode(&zero_tags).is_err());

    // A tag count above 32 is rejected.
    let mut too_many_tags = ecies.encode();
    too_many_tags[trailer + 32] = 33;
    assert!(DatabaseLookup::decode(&too_many_tags).is_err());

    // A truncated tag body, such as the legacy shape that omitted the count byte and
    // carried only 32 + 8 bytes, is rejected.
    let mut short_tag = ecies.encode();
    short_tag.pop();
    assert!(DatabaseLookup::decode(&short_tag).is_err());

    // Flags of 0x12, meaning the unsupported ECIES New Session reply, are rejected
    // instead of being silently downgraded to a plaintext reply.
    let mut ns_reply = ecies.encode();
    ns_reply[64] |= DATABASE_LOOKUP_FLAG_ENCRYPTED_REPLY;
    assert!(DatabaseLookup::decode(&ns_reply).is_err());
}

// The DatabaseStore tests below cover the store-type layouts and their size bounds.

#[test]
fn database_store_roundtrip() {
    let key = [0xCDu8; 32];
    let value = b"hello netdb";
    let store = DatabaseStore {
        key,
        store_type: STORE_TYPE_ROUTER_INFO,
        value: value.to_vec(),
        ..Default::default()
    };
    let encoded = store.encode();
    let decoded = DatabaseStore::decode(&encoded).unwrap();
    assert_eq!(store, decoded);
}

#[test]
fn database_store_leaseset_roundtrip() {
    let key = [0x11u8; 32];
    let store = DatabaseStore {
        key,
        store_type: STORE_TYPE_STANDARD_LEASESET2,
        value: vec![0xA5u8; 400],
        ..Default::default()
    };
    let encoded = store.encode();
    assert_eq!(encoded[32], STORE_TYPE_STANDARD_LEASESET2);
    let decoded = DatabaseStore::decode(&encoded).unwrap();
    assert_eq!(decoded.store_type, STORE_TYPE_STANDARD_LEASESET2);
    assert_eq!(decoded.value.len(), 400);
}

/// These golden wire vectors are built byte for byte from the published message layouts
/// of the I2NP specification.
#[test]
fn wire_golden_vectors_match_java_i2np() {
    // 1. A DatabaseLookup with a LeaseSet, a reply tunnel, and an ECIES 0x10
    //    reply carrying one tag:
    //    [key:32][from:32][flags:1][reply_tid:4][excl_count:2][excl:32*1]
    //    [reply_key:32][tags_count:1][tag:8]
    let mut raw_dl = Vec::new();
    raw_dl.extend_from_slice(&[0x11u8; 32]); // The 32-byte lookup key is written first.
    raw_dl.extend_from_slice(&[0x22u8; 32]); // The gateway hash serves as the reply ident.
    raw_dl.push(0x04 | 0x01 | 0x10); // The flag byte combines LS, TUNNEL, and ECIES_REPLY.
    raw_dl.extend_from_slice(&0x0102_0304u32.to_be_bytes()); // The big-endian reply tunnel id follows.
    raw_dl.extend_from_slice(&1u16.to_be_bytes()); // One excluded peer is declared.
    raw_dl.extend_from_slice(&[0x33u8; 32]); // The single excluded peer hash comes next.
    raw_dl.extend_from_slice(&[0x44u8; 32]); // The 32-byte reply key follows.
    raw_dl.push(1u8); // A single tag follows.
    raw_dl.extend_from_slice(&[0x55, 0x56, 0x57, 0x58, 0x59, 0x5A, 0x5B, 0x5C]); // The eight bytes of the first tag close the message.
    let dl = DatabaseLookup::decode(&raw_dl).expect("decode golden DatabaseLookup");
    assert_eq!(dl.encode(), raw_dl);
    assert_eq!(dl.reply_tunnel_id, 0x0102_0304);
    assert_eq!(
        dl.reply,
        Some(ReplyEncryption::Ecies {
            key: [0x44u8; 32],
            tags: vec![[0x55, 0x56, 0x57, 0x58, 0x59, 0x5A, 0x5B, 0x5C]],
        })
    );

    // 2. The second vector is a DatabaseStore carrying an LS2 with a non-zero reply token:
    //    [key:32][type:1=3][reply_token:4][reply_tid:4][reply_ident:32][raw_ls2]
    let mut raw_ds = Vec::new();
    raw_ds.extend_from_slice(&[0xAAu8; 32]);
    raw_ds.push(STORE_TYPE_STANDARD_LEASESET2);
    raw_ds.extend_from_slice(&0xDEAD_BEEFu32.to_be_bytes());
    raw_ds.extend_from_slice(&0x1122_3344u32.to_be_bytes());
    raw_ds.extend_from_slice(&[0xBBu8; 32]);
    raw_ds.extend_from_slice(&[0xDE, 0xAD, 0xC0, 0xDE]);
    let ds = DatabaseStore::decode(&raw_ds).expect("decode golden DatabaseStore");
    assert_eq!(ds.encode(), raw_ds);
    assert_eq!(ds.reply_token, 0xDEAD_BEEF);
    assert_eq!(ds.reply_tunnel_id, 0x1122_3344);
    assert_eq!(ds.reply_ident, [0xBBu8; 32]);
    assert_eq!(ds.value, vec![0xDE, 0xAD, 0xC0, 0xDE]);

    // 3. The third vector is a DatabaseSearchReply:
    //    [key:32][count:1=2][peer0:32][peer1:32][from:32]
    let mut raw_dsr = Vec::new();
    raw_dsr.extend_from_slice(&[0x01u8; 32]);
    raw_dsr.push(2u8);
    raw_dsr.extend_from_slice(&[0x02u8; 32]);
    raw_dsr.extend_from_slice(&[0x03u8; 32]);
    raw_dsr.extend_from_slice(&[0x04u8; 32]);
    let dsr = DatabaseSearchReply::decode(&raw_dsr).expect("decode golden DSR");
    assert_eq!(dsr.encode(), raw_dsr);
    assert_eq!(dsr.peers, vec![[0x02u8; 32], [0x03u8; 32]]);
    assert_eq!(dsr.from, [0x04u8; 32]);
}

/// An end-to-end check: a real signed LS2 from `i2p-core` survives the gzipped
/// DatabaseStore wire path byte for byte and still verifies.
#[test]
fn database_store_carries_real_ls2() {
    use i2p_core::destination::LocalDestination;
    use i2p_core::ls2::{Lease2, LeaseSet2};

    let dest = LocalDestination::generate();
    let leases = vec![Lease2::new([0x77u8; 32], 4242, 1_800_000_600)];
    let ls2 = dest.build_ls2(&leases, 1_800_000_000, 600).unwrap();

    let store = DatabaseStore {
        key: *dest.ident_hash(),
        store_type: STORE_TYPE_STANDARD_LEASESET2,
        value: ls2.clone(),
        ..Default::default()
    };
    let encoded = store.encode();
    let decoded = DatabaseStore::decode(&encoded).unwrap();
    assert_eq!(decoded.key, *dest.ident_hash());
    assert_eq!(decoded.value, ls2, "LS2 must survive gzip round-trip");

    let parsed = LeaseSet2::parse_and_verify_at(&decoded.value, 1_800_000_000).expect("verify");
    assert_eq!(parsed.destination.ident_hash(), dest.ident_hash());
    assert_eq!(parsed.leases, leases);
}

#[test]
fn database_store_empty_value() {
    // The store handler accepts only `0 < size < 3072`, so an empty RouterInfo store is
    // rejected.
    let key = [0xEFu8; 32];
    let store = DatabaseStore {
        key,
        store_type: STORE_TYPE_ROUTER_INFO,
        value: vec![],
        ..Default::default()
    };
    let encoded = store.encode();
    assert!(DatabaseStore::decode(&encoded).is_err());
}

#[test]
fn database_store_inflate_boundary_is_i2pd_strict() {
    // An uncompressed size below 3072 is required: 3071 bytes inflate fine, while
    // exactly 3072 is rejected.
    let store = |n: usize| DatabaseStore {
        key: [0x01u8; 32],
        store_type: STORE_TYPE_ROUTER_INFO,
        value: vec![0x5Au8; n],
        ..Default::default()
    };
    let ok = DatabaseStore::decode(&store(3071).encode()).unwrap();
    assert_eq!(ok.value.len(), 3071);
    assert!(DatabaseStore::decode(&store(3072).encode()).is_err());
}

#[test]
fn database_store_accepts_trailing_bytes() {
    // The decoder accepts a declared size no larger than the remaining bytes, so
    // trailing bytes after the declared gzip size are ignored.
    let store = DatabaseStore {
        key: [0x02u8; 32],
        store_type: STORE_TYPE_ROUTER_INFO,
        value: vec![0x11u8; 100],
        ..Default::default()
    };
    let mut encoded = store.encode();
    encoded.extend_from_slice(&[0xEEu8; 7]);
    assert_eq!(DatabaseStore::decode(&encoded).unwrap(), store);
}

#[test]
fn database_lookup_excluded_count_guard() {
    // Lookups with more than 512 excluded peers are dropped, as are truncated lists.
    let lookup = DatabaseLookup {
        key: [0x03u8; 32],
        reply_ident: [0x04u8; 32],
        flags: 0,
        ..Default::default()
    };
    let mut encoded = lookup.encode();
    // The excluded count is patched to 513 while no list is present.
    encoded[65..67].copy_from_slice(&513u16.to_be_bytes());
    assert!(DatabaseLookup::decode(&encoded).is_err());
    // A count of one with no following peer bytes is a truncated list.
    encoded[65..67].copy_from_slice(&1u16.to_be_bytes());
    assert!(DatabaseLookup::decode(&encoded).is_err());
    // A single present peer decodes, and trailing bytes after it are tolerated.
    let mut ok = lookup.encode();
    ok[65..67].copy_from_slice(&1u16.to_be_bytes());
    ok.extend_from_slice(&[0x05u8; 32]);
    ok.extend_from_slice(&[0x99u8; 4]);
    assert!(DatabaseLookup::decode(&ok).is_ok());
}

#[test]
fn decode_full_ignores_trailing_bytes() {
    let msg = I2npMessage {
        msg_type: I2npMessageType::DatabaseStore,
        payload: vec![0x42u8; 32],
    };
    let mut framed = msg.encode_full(7, 0x6AA3DD9F).to_vec();
    framed.extend_from_slice(&[0xAAu8; 9]);
    let (decoded, id, _exp) = I2npMessage::decode_full(&framed).unwrap();
    assert_eq!(id, 7);
    assert_eq!(decoded.msg_type, msg.msg_type);
    assert_eq!(decoded.payload, msg.payload);
}

#[test]
fn tunnel_gateway_trailing_bytes_and_empty_reject() {
    let gw = TunnelGatewayMsg {
        tunnel_id: 0x0102_0304,
        msg: vec![0xABu8; 10],
    };
    let mut encoded = gw.encode();
    encoded.extend_from_slice(&[0xCDu8; 5]); // Trailing bytes are ignored here.
    assert_eq!(TunnelGatewayMsg::decode(&encoded).unwrap(), gw);
    // An empty payload is rejected, since the declared length must exceed one.
    assert!(TunnelGatewayMsg::decode(&[0, 0, 0, 1, 0, 0]).is_err());
}

#[test]
fn database_store_too_short() {
    let data = [0u8; 33];
    assert!(DatabaseStore::decode(&data).is_err());
}

#[test]
fn database_store_length_mismatch() {
    let mut data = vec![0u8; 36];
    data[32] = 0;
    data[33] = 5; // The length field claims five bytes when only two are available.
    assert!(DatabaseStore::decode(&data).is_err());
}

// The DatabaseSearchReply tests check the peer list and the optional sender hash.

#[test]
fn database_search_reply_roundtrip() {
    let key = [0x01u8; 32];
    let peers = vec![[0x02u8; 32], [0x03u8; 32]];
    let reply = DatabaseSearchReply {
        key,
        peers,
        from: [0x44u8; 32],
    };
    let encoded = reply.encode();
    let decoded = DatabaseSearchReply::decode(&encoded).unwrap();
    assert_eq!(reply, decoded);
}

#[test]
fn database_search_reply_no_peers() {
    let key = [0xAAu8; 32];
    let reply = DatabaseSearchReply {
        key,
        peers: vec![],
        from: [0u8; 32],
    };
    let encoded = reply.encode();
    let decoded = DatabaseSearchReply::decode(&encoded).unwrap();
    assert_eq!(reply, decoded);
}

#[test]
fn database_search_reply_too_short() {
    let data = [0u8; 32];
    assert!(DatabaseSearchReply::decode(&data).is_err());
}

// The fixed TunnelBuild message tests follow.

#[test]
fn tunnel_build_msg_roundtrip() {
    let records: [TunnelBuildRecord; 8] = [
        TunnelBuildRecord([0u8; 528]),
        TunnelBuildRecord([1u8; 528]),
        TunnelBuildRecord([2u8; 528]),
        TunnelBuildRecord([3u8; 528]),
        TunnelBuildRecord([4u8; 528]),
        TunnelBuildRecord([5u8; 528]),
        TunnelBuildRecord([6u8; 528]),
        TunnelBuildRecord([7u8; 528]),
    ];
    let msg = TunnelBuildMsg { records };
    let encoded = msg.encode();
    let decoded = TunnelBuildMsg::decode(&encoded).unwrap();
    assert_eq!(msg, decoded);
}

#[test]
fn tunnel_build_msg_wrong_length() {
    let data = vec![0u8; 100];
    assert!(TunnelBuildMsg::decode(&data).is_err());
}

// The variable-record TunnelBuild message tests follow.

#[test]
fn variable_tunnel_build_msg_roundtrip() {
    let records = vec![
        TunnelBuildRecord([0xAAu8; 528]),
        TunnelBuildRecord([0xBBu8; 528]),
        TunnelBuildRecord([0xCCu8; 528]),
    ];
    let msg = VariableTunnelBuildMsg { records };
    let encoded = msg.encode();
    let decoded = VariableTunnelBuildMsg::decode(&encoded).unwrap();
    assert_eq!(msg, decoded);
}

#[test]
fn variable_tunnel_build_msg_single_record() {
    let records = vec![TunnelBuildRecord([0xFFu8; 528])];
    let msg = VariableTunnelBuildMsg { records };
    let encoded = msg.encode();
    let decoded = VariableTunnelBuildMsg::decode(&encoded).unwrap();
    assert_eq!(msg, decoded);
}

#[test]
fn variable_tunnel_build_msg_empty_fails() {
    let data = vec![0u8; 1]; // A count of zero is not a valid variable build.
    assert!(VariableTunnelBuildMsg::decode(&data).is_err());
}

#[test]
fn variable_tunnel_build_msg_too_many_fails() {
    let mut data = vec![9u8]; // A count of nine exceeds the eight-record maximum and is invalid.
    data.extend_from_slice(&[0u8; 9 * 528]);
    assert!(VariableTunnelBuildMsg::decode(&data).is_err());
}

// The fixed TunnelBuild reply tests follow.

#[test]
fn tunnel_build_reply_msg_roundtrip() {
    let records: [TunnelBuildRecord; 8] = [
        TunnelBuildRecord([0u8; 528]),
        TunnelBuildRecord([1u8; 528]),
        TunnelBuildRecord([2u8; 528]),
        TunnelBuildRecord([3u8; 528]),
        TunnelBuildRecord([4u8; 528]),
        TunnelBuildRecord([5u8; 528]),
        TunnelBuildRecord([6u8; 528]),
        TunnelBuildRecord([7u8; 528]),
    ];
    let msg = TunnelBuildReplyMsg { records };
    let encoded = msg.encode();
    assert_eq!(encoded.len(), 8 * 528);
    let decoded = TunnelBuildReplyMsg::decode(&encoded).unwrap();
    assert_eq!(msg, decoded);
}

#[test]
fn tunnel_build_reply_msg_wrong_length() {
    let data = vec![0u8; 7];
    assert!(TunnelBuildReplyMsg::decode(&data).is_err());
}

// The variable-record TunnelBuild reply tests follow.

#[test]
fn variable_tunnel_build_reply_msg_roundtrip() {
    let records = vec![
        TunnelBuildRecord([0x11u8; 528]),
        TunnelBuildRecord([0x22u8; 528]),
        TunnelBuildRecord([0x33u8; 528]),
    ];
    let msg = VariableTunnelBuildReplyMsg {
        records: records.clone(),
    };
    let encoded = msg.encode();
    // The standard wire layout is a one-byte count followed by the records.
    assert_eq!(encoded.len(), 1 + 3 * 528);
    assert_eq!(encoded[0], 3);
    let decoded = VariableTunnelBuildReplyMsg::decode(&encoded).unwrap();
    assert_eq!(msg, decoded);
}

#[test]
fn variable_tunnel_build_reply_msg_empty_fails() {
    let data = vec![];
    assert!(VariableTunnelBuildReplyMsg::decode(&data).is_err());
    // The old non-standard extended format must not parse.
    let old = vec![2u8, 1u8, 0u8, 1u8];
    assert!(VariableTunnelBuildReplyMsg::decode(&old).is_err());
}

// The TunnelGateway message tests follow.

#[test]
fn tunnel_gateway_msg_roundtrip() {
    let msg = TunnelGatewayMsg {
        tunnel_id: 0x11223344,
        msg: b"inner message".to_vec(),
    };
    let encoded = msg.encode();
    assert_eq!(&encoded[0..4], &0x11223344u32.to_be_bytes());
    assert_eq!(u16::from_be_bytes([encoded[4], encoded[5]]), 13);
    let decoded = TunnelGatewayMsg::decode(&encoded).unwrap();
    assert_eq!(msg, decoded);
}

#[test]
fn tunnel_gateway_msg_too_short() {
    assert!(TunnelGatewayMsg::decode(&[0u8; 5]).is_err());
}

// The TunnelData message tests follow.

#[test]
fn tunnel_data_msg_roundtrip() {
    let msg = TunnelDataMsg::new(
        0x12345678,
        vec![0xAB; i2p_crypto::tunnel_crypto::TUNNEL_DATA_BLOCK_SIZE],
    );
    assert_eq!(msg.tunnel_id(), 0x12345678);
    let encoded = msg.encode();
    assert_eq!(encoded.len(), TunnelDataMsg::WIRE_SIZE);
    assert_eq!(
        &encoded[0..4],
        &0x12345678u32.to_be_bytes(),
        "the id is the 4-byte prefix"
    );
    let decoded = TunnelDataMsg::decode(&encoded).unwrap();
    assert_eq!(msg, decoded);
}

#[test]
fn tunnel_data_msg_owned_payload_is_zero_copy() {
    let msg = TunnelDataMsg::new(
        0x9ABCDEF0,
        vec![0x7E; i2p_crypto::tunnel_crypto::TUNNEL_DATA_BLOCK_SIZE],
    );
    let encoded = msg.encode();
    assert_eq!(TunnelDataMsg::from_owned_payload(encoded).unwrap(), msg);
    // The buffer is adopted as-is, with no length normalization and no copy.
    assert_eq!(msg.into_payload().len(), TunnelDataMsg::WIRE_SIZE);
    assert!(TunnelDataMsg::from_owned_payload(vec![0u8; 4]).is_err());
    assert!(TunnelDataMsg::from_owned_payload(vec![0u8; TunnelDataMsg::WIRE_SIZE + 1]).is_err());
}

#[test]
fn tunnel_data_msg_wrong_size() {
    let data = [0u8; 4 + 5];
    assert!(TunnelDataMsg::decode(&data).is_err());
    let data = vec![0u8; TunnelDataMsg::WIRE_SIZE + 1];
    assert!(TunnelDataMsg::decode(&data).is_err());
}

#[test]
fn database_store_rejects_oversized_inflate() {
    // A gzip bomb: a highly compressible payload inflating far beyond the 3072-byte
    // RouterInfo bound must be rejected.
    let store = DatabaseStore {
        key: [0u8; 32],
        store_type: STORE_TYPE_ROUTER_INFO,
        value: vec![0x41u8; 10_000],
        ..Default::default()
    };
    let encoded = store.encode();
    assert!(DatabaseStore::decode(&encoded).is_err());
}

/// The wire formats differ by store type, as the published layout and the reference
/// behaviour agree: RouterInfo is `[size:2][gzip]`, while lease sets travel raw, with
/// no size prefix and no compression.
#[test]
fn database_store_lease_sets_are_sent_raw() {
    let ls2 = vec![0x03u8; 400]; // This stands in for an LS2 body.
    let store = DatabaseStore {
        key: [0x11u8; 32],
        store_type: STORE_TYPE_STANDARD_LEASESET2,
        value: ls2.clone(),
        ..Default::default()
    };
    let encoded = store.encode();
    assert_eq!(encoded.len(), 37 + ls2.len());
    assert_eq!(&encoded[37..], &ls2[..]);
    assert_eq!(&encoded[33..37], &[0, 0, 0, 0]); // The reply token is zero.
    assert_eq!(DatabaseStore::decode(&encoded).unwrap(), store);

    // A raw store received without a size prefix decodes directly.
    let mut wire = Vec::new();
    wire.extend_from_slice(&[0x22u8; 32]);
    wire.push(STORE_TYPE_ENCRYPTED_LEASESET2);
    wire.extend_from_slice(&0u32.to_be_bytes());
    wire.extend_from_slice(&[0x05u8; 300]);
    let decoded = DatabaseStore::decode(&wire).unwrap();
    assert_eq!(decoded.value.len(), 300);
    assert_eq!(decoded.store_type, STORE_TYPE_ENCRYPTED_LEASESET2);

    // RouterInfo keeps the compressed form, a length followed by the gzip magic.
    let ri = DatabaseStore {
        key: [0x33u8; 32],
        store_type: STORE_TYPE_ROUTER_INFO,
        value: vec![0x42u8; 500],
        ..Default::default()
    };
    let encoded = ri.encode();
    let size = u16::from_be_bytes([encoded[37], encoded[38]]) as usize;
    assert_eq!(encoded.len(), 39 + size);
    assert_eq!(&encoded[39..41], &[0x1f, 0x8b]); // The gzip magic bytes follow the store header.
    assert_eq!(DatabaseStore::decode(&encoded).unwrap(), ri);

    // Lease-set values are capped at 4096 bytes.
    let mut big = Vec::new();
    big.extend_from_slice(&[0x44u8; 32]);
    big.push(STORE_TYPE_STANDARD_LEASESET2);
    big.extend_from_slice(&0u32.to_be_bytes());
    big.extend_from_slice(&vec![0x00u8; MAX_LS_BUFFER_SIZE + 1]);
    assert!(DatabaseStore::decode(&big).is_err());
}

#[test]
fn dbsearchreply_sender_hash_roundtrip() {
    let reply = DatabaseSearchReply {
        key: [0x11u8; 32],
        peers: vec![[0x22u8; 32], [0x33u8; 32]],
        from: [0x44u8; 32],
    };
    let encoded = reply.encode();
    assert_eq!(encoded.len(), 33 + 64 + 32);
    assert_eq!(DatabaseSearchReply::decode(&encoded).unwrap(), reply);
    // A reply that omits the trailing sender hash still decodes.
    let decoded = DatabaseSearchReply::decode(&encoded[..encoded.len() - 32]).unwrap();
    assert_eq!(decoded.key, reply.key);
    assert_eq!(decoded.peers, reply.peers);
    assert_eq!(decoded.from, [0u8; 32]);
}

// The full-header I2npMessage encode and decode tests follow.

#[test]
fn i2np_message_full_roundtrip() {
    let msg = I2npMessage {
        msg_type: I2npMessageType::DatabaseStore,
        payload: vec![1, 2, 3, 4, 5],
    };
    let encoded = msg.encode_full(42, 1234567890);
    let (decoded, msg_id, exp) = I2npMessage::decode_full(&encoded).unwrap();
    assert_eq!(decoded.msg_type, msg.msg_type);
    assert_eq!(decoded.payload, msg.payload);
    assert_eq!(msg_id, 42);
    assert_eq!(exp, 1234567890);
}

#[test]
fn i2np_message_all_types_roundtrip() {
    let types = vec![
        I2npMessageType::DatabaseStore,
        I2npMessageType::DatabaseLookup,
        I2npMessageType::DatabaseSearchReply,
        I2npMessageType::DeliveryStatus,
        I2npMessageType::Garlic,
        I2npMessageType::DataMessage,
        I2npMessageType::TunnelData,
        I2npMessageType::TunnelGateway,
        I2npMessageType::TunnelBuild,
        I2npMessageType::TunnelBuildReply,
        I2npMessageType::VariableTunnelBuild,
        I2npMessageType::VariableTunnelBuildReply,
    ];
    for t in types {
        let msg = I2npMessage {
            msg_type: t.clone(),
            payload: vec![0xAB, 0xCD],
        };
        let encoded = msg.encode_full(1, 1000);
        let (decoded, _, _) = I2npMessage::decode_full(&encoded).unwrap();
        assert_eq!(decoded.msg_type, msg.msg_type);
        assert_eq!(decoded.payload, msg.payload);
        // The NTCP2 short-header round trip includes type 20, since delivery over NTCP2
        // must not drop a DataMessage.
        let ntcp2 = msg.encode_ntcp2(9, 1000);
        let (decoded, msg_id, exp) = I2npMessage::decode_ntcp2(&ntcp2).unwrap();
        assert_eq!(decoded.msg_type, msg.msg_type);
        assert_eq!(msg_id, 9);
        assert_eq!(exp, 1000);
    }
}

#[test]
fn i2np_message_short_header() {
    let data = [0u8; 10];
    assert!(I2npMessage::decode_full(&data).is_err());
}

#[test]
fn i2np_message_unknown_type() {
    let mut data = vec![0u8; 15];
    data[0] = 0xFF; // An unknown type byte is written here.
    assert!(I2npMessage::decode_full(&data).is_err());
}

#[test]
fn i2np_message_size_mismatch() {
    let mut data = vec![0u8; 20];
    data[0] = 0; // The DatabaseStore type byte is written here.
    data[13] = 0;
    data[14] = 10; // The length claims ten payload bytes where only five remain.
    assert!(I2npMessage::decode_full(&data).is_err());
}

// The I2npEnvelope tests follow.

#[test]
fn i2np_envelope_roundtrip() {
    let msg = I2npMessage {
        msg_type: I2npMessageType::Garlic,
        payload: b"garlic payload".to_vec(),
    };
    let encoded = msg.encode_full(99, 5000);
    let envelope = I2npEnvelope::decode(&encoded).unwrap();
    assert_eq!(envelope.msg.msg_type, msg.msg_type);
    assert_eq!(envelope.msg.payload, msg.payload);
    assert_eq!(envelope.msg_id, 99);
    assert_eq!(envelope.expiration, 5000);
}

// The message id generator tests follow.

/// Message ids come from a CSPRNG, so they are never zero, never sequential, and do
/// not collide in a short run.
#[test]
fn next_message_id_is_random_and_nonzero() {
    let mut seen = std::collections::HashSet::new();
    let mut previous = 0u32;
    let mut sequential_pairs = 0;
    for _ in 0..64 {
        let id = next_message_id();
        assert_ne!(id, 0, "0 is the reserved \"no id\" value");
        assert!(seen.insert(id), "duplicate message id {id}");
        if previous != 0 && id == previous + 1 {
            sequential_pairs += 1;
        }
        previous = id;
    }
    assert!(
        sequential_pairs < 2,
        "message ids look like a counter, not random"
    );
}

// The clock and default expiration tests follow.

#[test]
fn now_ms_is_positive() {
    let now = now_ms();
    assert!(now > 1_700_000_000_000u64); // The timestamp should place the clock well past 2023.
}

#[test]
fn default_expiration_is_in_future() {
    let now = now_ms();
    let exp = default_expiration();
    assert!(exp > now);
    assert!(exp - now >= 10_000);
}
