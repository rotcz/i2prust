use super::*;
use rand::Rng;

#[test]
fn layer_encrypt_decrypt_identity() {
    let mut rng = rand::rng();
    let mut layer_key = [0u8; 32];
    let mut iv_key = [0u8; 32];
    rng.fill_bytes(&mut layer_key);
    rng.fill_bytes(&mut iv_key);
    let mut data = [0u8; TUNNEL_DATA_BLOCK_SIZE];
    rng.fill_bytes(&mut data);

    // The creator applies the decrypting transform in reverse hop order,
    // while each hop applies the encrypting one.
    let layered = tunnel_layer_decrypt(&layer_key, &iv_key, &data).unwrap();
    assert_ne!(layered, data.to_vec());
    let recovered = tunnel_layer_encrypt(&layer_key, &iv_key, &layered).unwrap();
    assert_eq!(recovered, data.to_vec());
}

/// The in-place transform must yield exactly the bytes of the allocating
/// form, and the hop transform must still undo it.
#[test]
fn decrypt_blocks_matches_the_allocating_transform() {
    let mut rng = rand::rng();
    let mut layer_key = [0u8; 32];
    let mut iv_key = [0u8; 32];
    rng.fill_bytes(&mut layer_key);
    rng.fill_bytes(&mut iv_key);
    let cipher = LayerCipher::new(&layer_key, &iv_key);
    let mut data = [0u8; TUNNEL_DATA_BLOCK_SIZE];
    rng.fill_bytes(&mut data);

    let expected = cipher.decrypt(&data).unwrap();
    let mut in_place = data;
    cipher.decrypt_blocks(&mut in_place).unwrap();
    assert_eq!(in_place.to_vec(), expected);
    assert_eq!(cipher.encrypt(&in_place).unwrap(), data.to_vec());

    // The length contract matches that of the allocating form.
    let mut short = [0u8; 16];
    assert!(cipher.decrypt_blocks(&mut short).is_err());
}

/// The reference is the pre-pipeline per-block encrypt transform, one
/// `encrypt_block` call per block. The pipelined variants must reproduce it byte
/// for byte.
fn reference_encrypt(cipher: &LayerCipher, data: &[u8]) -> Result<Vec<u8>> {
    use aes::cipher::{Array, BlockCipherEncrypt};
    let mut iv_bytes = [0u8; 16];
    iv_bytes.copy_from_slice(&data[..16]);
    let mut iv = Array::from(iv_bytes);
    cipher.iv_enc.encrypt_block(&mut iv);
    let mut out_iv = iv;
    cipher.iv_enc.encrypt_block(&mut out_iv);
    let mut out = Vec::with_capacity(TUNNEL_DATA_BLOCK_SIZE);
    out.extend_from_slice(&out_iv);
    out.extend_from_slice(&data[16..]);
    let mut chain: [u8; 16] = iv.into();
    let (blocks, _) = out[16..].as_chunks_mut::<16>();
    for chunk in blocks {
        for (b, k) in chunk.iter_mut().zip(chain.iter()) {
            *b ^= *k;
        }
        let mut blk = Array::from(*chunk);
        cipher.cbc_enc.encrypt_block(&mut blk);
        chunk.copy_from_slice(&blk);
        chain.copy_from_slice(chunk);
    }
    Ok(out)
}

/// The reference for decryption is the pre-pipeline per-block in-place transform,
/// one `decrypt_block` call per block.
fn reference_decrypt(cipher: &LayerCipher, block: &mut [u8]) -> Result<()> {
    use aes::cipher::{Array, BlockCipherDecrypt};
    let mut iv_bytes = [0u8; 16];
    iv_bytes.copy_from_slice(&block[..16]);
    let mut iv = Array::from(iv_bytes);
    cipher.iv_dec.decrypt_block(&mut iv);
    let mut out_iv = iv;
    cipher.iv_dec.decrypt_block(&mut out_iv);
    block[..16].copy_from_slice(&out_iv);
    let mut chain: [u8; 16] = iv.into();
    let (blocks, _) = block[16..].as_chunks_mut::<16>();
    for chunk in blocks {
        let mut saved = [0u8; 16];
        saved.copy_from_slice(chunk);
        let mut blk = Array::from(*chunk);
        cipher.cbc_dec.decrypt_block(&mut blk);
        chunk.copy_from_slice(&blk);
        for (b, k) in chunk.iter_mut().zip(chain.iter()) {
            *b ^= *k;
        }
        chain = saved;
    }
    Ok(())
}

/// `encrypt`, `encrypt_prefixed`, `encrypt_in_place` and the pipelined
/// `decrypt_blocks` must be byte-identical to the per-block reference transform
/// across the whole 63-block region. Every vector covers all block indices,
/// including the 8-block pipeline boundaries 7/8 and 55/56 and the tail block 62,
/// each stamped with a distinct marker.
#[test]
fn pipelined_transforms_match_the_per_block_reference() {
    let mut rng = rand::rng();
    let mut layer_key = [0u8; 32];
    let mut iv_key = [0u8; 32];
    rng.fill_bytes(&mut layer_key);
    rng.fill_bytes(&mut iv_key);
    let cipher = LayerCipher::new(&layer_key, &iv_key);

    let mut vectors: Vec<[u8; TUNNEL_DATA_BLOCK_SIZE]> = Vec::new();
    vectors.push([0u8; TUNNEL_DATA_BLOCK_SIZE]);
    vectors.push([0xFFu8; TUNNEL_DATA_BLOCK_SIZE]);
    for round in 0..4u8 {
        let mut data = [0u8; TUNNEL_DATA_BLOCK_SIZE];
        rng.fill_bytes(&mut data);
        data[16 + 7 * 16..16 + 8 * 16].copy_from_slice(&[round + 1; 16]); // The 7/8 pipeline boundary is stamped here.
        data[16 + 55 * 16..16 + 56 * 16].copy_from_slice(&[round + 2; 16]); // The 55/56 pipeline boundary is stamped here.
        data[16 + 62 * 16..16 + 63 * 16].copy_from_slice(&[round + 3; 16]); // The tail block 62 is stamped here.
        vectors.push(data);
    }
    for data in vectors {
        let expected = reference_encrypt(&cipher, &data).unwrap();
        assert_eq!(cipher.encrypt(&data).unwrap(), expected, "encrypt");
        let mut prefixed_expected = b"\xAA\xBB\xCC\xDD".to_vec();
        prefixed_expected.extend_from_slice(&expected);
        assert_eq!(
            cipher.encrypt_prefixed(b"\xAA\xBB\xCC\xDD", &data).unwrap(),
            prefixed_expected,
            "encrypt_prefixed"
        );

        let mut fast = expected.clone();
        cipher.decrypt_blocks(&mut fast).unwrap();
        let mut reference = expected.clone();
        reference_decrypt(&cipher, &mut reference).unwrap();
        assert_eq!(fast, reference, "decrypt_blocks matches the reference");
        assert_eq!(fast, data.to_vec(), "decrypt_blocks undoes encrypt");

        let mut in_place = data;
        cipher.encrypt_in_place(&mut in_place).unwrap();
        assert_eq!(in_place.to_vec(), expected, "encrypt_in_place");
    }

    // The in-place entry points observe the same length contract.
    assert!(cipher.encrypt_in_place(&mut [0u8; 16]).is_err());
    assert!(cipher.encrypt_prefixed(b"", &[0u8; 16]).is_err());
}

#[test]
fn two_hop_onion() {
    let mut rng = rand::rng();
    let mut k1 = [0u8; 32];
    let mut k2 = [0u8; 32];
    let mut iv1 = [0u8; 32];
    let mut iv2 = [0u8; 32];
    rng.fill_bytes(&mut k1);
    rng.fill_bytes(&mut k2);
    rng.fill_bytes(&mut iv1);
    rng.fill_bytes(&mut iv2);
    let mut data = [0u8; TUNNEL_DATA_BLOCK_SIZE];
    rng.fill_bytes(&mut data);

    // On the creator side the endpoint layer is peeled first and the
    // gateway layer last.
    let l1 = tunnel_layer_decrypt(&k2, &iv2, &data).unwrap(); // This call peels the endpoint layer, the last hop.
    let l2 = tunnel_layer_decrypt(&k1, &iv1, &l1).unwrap(); // This call peels the gateway layer, the first hop.
                                                            // The hops encrypt in the opposite order: gateway first, then endpoint.
    let d1 = tunnel_layer_encrypt(&k1, &iv1, &l2).unwrap();
    let d2 = tunnel_layer_encrypt(&k2, &iv2, &d1).unwrap();
    assert_eq!(d2, data.to_vec());
}

#[test]
fn inner_payload_roundtrip() {
    let mut rng = rand::rng();
    let fragments = encode_local_fragment(b"hello tunnel");
    let region = build_tunnel_inner_payload(&fragments, &mut rng);
    let parsed = parse_tunnel_inner_payload(&region).unwrap();
    assert_eq!(parsed, fragments);
}

#[test]
fn inner_payload_rejects_tamper() {
    let mut rng = rand::rng();
    let fragments = encode_local_fragment(b"hello tunnel");
    let mut region = build_tunnel_inner_payload(&fragments, &mut rng);
    // One fragment byte is tampered with, and the checksum, which covers
    // fragments and iv, must notice.
    let last = region.len() - 1;
    region[last] ^= 0xFF;
    assert!(parse_tunnel_inner_payload(&region).is_none());
}

#[test]
fn layer_rejects_wrong_size() {
    let k = [0u8; 32];
    assert!(tunnel_layer_encrypt(&k, &k, &[0u8; 16]).is_err());
}

#[test]
fn delivery_fragment_roundtrip_tunnel() {
    let hash = [0xABu8; 32];
    let frag = encode_delivery_fragment(DELIVERY_TUNNEL, Some(hash), 0x11223344, b"payload");
    let parsed = parse_fragments(&frag);
    assert_eq!(parsed.len(), 1);
    let f = &parsed[0];
    assert_eq!(f.delivery_type, DELIVERY_TUNNEL);
    assert_eq!(f.dest_hash, Some(hash));
    assert_eq!(f.dest_tunnel_id, 0x11223344);
    assert_eq!(f.fragment_num, 0);
    assert!(f.is_last);
    assert_eq!(f.data, b"payload".to_vec());
}

#[test]
fn delivery_fragment_roundtrip_router_and_local() {
    let hash = [0x11u8; 32];
    let frag = encode_delivery_fragment(DELIVERY_ROUTER, Some(hash), 0, b"x");
    let f = &parse_fragments(&frag)[0];
    assert_eq!(f.delivery_type, DELIVERY_ROUTER);
    assert_eq!(f.dest_hash, Some(hash));
    assert_eq!(f.data, b"x".to_vec());

    let frag = encode_local_fragment(b"local");
    let f = &parse_fragments(&frag)[0];
    assert_eq!(f.delivery_type, DELIVERY_LOCAL);
    assert_eq!(f.data, b"local".to_vec());
}

#[test]
fn fragment_assembler_single_and_two_part() {
    // A single fragment is used here, one that fits without splitting.
    let frag = encode_local_fragment(b"hello");
    let mut asm = FragmentAssembler::new();
    let mut msgs = Vec::new();
    for f in parse_fragments(&frag) {
        if let Some(m) = asm.push(f) {
            msgs.push(m);
        }
    }
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].data, b"hello".to_vec());

    // A two-part fragmented message: the first fragment carries [msgID] and
    // one follow-on with the last flag set closes it.
    let mut stream = Vec::new();
    // The first fragment opens with flag 0x08, followed by msgID, size and
    // data.
    stream.push(0x08u8);
    stream.extend_from_slice(&7u32.to_be_bytes());
    stream.extend_from_slice(&(5u16).to_be_bytes());
    stream.extend_from_slice(b"01234");
    // The follow-on carries flag 0x80 | (1 << 1) | 1, the last-fragment bit
    // included.
    stream.push(0x80 | (1 << 1) | 1);
    stream.extend_from_slice(&7u32.to_be_bytes());
    stream.extend_from_slice(&(4u16).to_be_bytes());
    stream.extend_from_slice(b"5678");

    let mut asm = FragmentAssembler::new();
    let mut msgs = Vec::new();
    for f in parse_fragments(&stream) {
        if let Some(m) = asm.push(f) {
            msgs.push(m);
        }
    }
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].data, b"012345678".to_vec());
}

/// Interleaved messages: a stored incomplete message drains its buffered
/// follow-ons when the missing fragment finally arrives, a step that
/// applies to the incomplete branch just as it does to the current
/// message.
#[test]
fn interleaved_messages_drain_out_of_sequence() {
    let mut stream = Vec::new();
    // Message A opens with a first fragment carrying msgID 0x11 and no last
    // flag.
    stream.push(0x08u8);
    stream.extend_from_slice(&0x11u32.to_be_bytes());
    stream.extend_from_slice(&2u16.to_be_bytes());
    stream.extend_from_slice(b"aa");
    // The second follow-on of A, the last one, arrives early.
    stream.push(0x80 | (2 << 1) | 1);
    stream.extend_from_slice(&0x11u32.to_be_bytes());
    stream.extend_from_slice(&2u16.to_be_bytes());
    stream.extend_from_slice(b"cc");
    // The first fragment of message B arrives, preempting A, which moves to
    // incomplete.
    stream.push(0x08u8);
    stream.extend_from_slice(&0x22u32.to_be_bytes());
    stream.extend_from_slice(&2u16.to_be_bytes());
    stream.extend_from_slice(b"bb");
    // The first follow-on of A arrives without the last flag; with the
    // buffered second follow-on drained to meet it, A completes.
    stream.push(0x80 | (1 << 1));
    stream.extend_from_slice(&0x11u32.to_be_bytes());
    stream.extend_from_slice(&1u16.to_be_bytes());
    stream.extend_from_slice(b"b");

    let mut asm = FragmentAssembler::new();
    let mut done = Vec::new();
    for f in parse_fragments(&stream) {
        if let Some(m) = asm.push(f) {
            done.push(m);
        }
    }
    assert_eq!(done.len(), 1);
    assert_eq!(done[0].data, b"aabcc".to_vec());
}

/// A fragmented message is split across multiple regions by the gateway
/// buffer and reassembles across successive pushes.
#[test]
fn fragmented_message_multi_region_roundtrip() {
    let payload: Vec<u8> = (0..2500u32).map(|i| (i % 251) as u8).collect();
    let regions = encode_fragmented_message(DELIVERY_LOCAL, None, 0, 0xDEAD_BEEF, &payload);
    // One first region plus ceil((2500 - 996) / 996) = 2 follow-on regions
    // give 3 in all.
    assert_eq!(regions.len(), 3);
    assert!(regions
        .iter()
        .all(|r| r.len() <= TUNNEL_DATA_MAX_PAYLOAD_SIZE));
    // The first region carries the fragmented flag.
    assert_eq!(regions[0][0], 0x08);
    // The follow-ons are 0x80|1<<1, not last, then 0x80|2<<1|1, last.
    assert_eq!(regions[1][0], 0x80 | (1 << 1));
    assert_eq!(regions[2][0], 0x80 | (2 << 1) | 1);
    // Each region is parsed on its own, since each travels as a separate
    // tunnel message.
    let mut asm = FragmentAssembler::new();
    let mut done = None;
    for r in &regions {
        for f in parse_fragments(r) {
            if let Some(m) = asm.push(f) {
                done = Some(m);
            }
        }
    }
    let m = done.expect("message reassembled");
    assert_eq!(m.delivery_type, DELIVERY_LOCAL);
    assert_eq!(m.data, payload);
}

/// `cleanup` discards stale partial state.
#[test]
fn assembler_cleanup_expires_incomplete() {
    let mut asm = FragmentAssembler::new();
    // A first fragment stands alone and is never completed.
    let mut stream = Vec::new();
    stream.push(0x08u8);
    stream.extend_from_slice(&9u32.to_be_bytes());
    stream.extend_from_slice(&(3u16).to_be_bytes());
    stream.extend_from_slice(b"abc");
    for f in parse_fragments(&stream) {
        assert!(asm.push(f).is_none());
    }
    // A cleanup with a fresh timestamp must NOT drop it.
    asm.cleanup(FRAGMENT_EXPIRY_MS);
    // Expiring everything with max_age 0 leaves no partial state, so a
    // follow-on can no longer complete the message.
    asm.cleanup(0);
    let mut follow = Vec::new();
    follow.push(0x80 | (1 << 1) | 1);
    follow.extend_from_slice(&9u32.to_be_bytes());
    follow.extend_from_slice(&(3u16).to_be_bytes());
    follow.extend_from_slice(b"def");
    let mut completed = None;
    for f in parse_fragments(&follow) {
        if let Some(m) = asm.push(f) {
            completed = Some(m);
        }
    }
    assert!(completed.is_none());
}

/// A reassembled message is capped at `I2NP_MAX_MESSAGE_SIZE` (62708 bytes).
#[test]
fn assembler_drops_oversized_message() {
    let mut asm = FragmentAssembler::new();
    let big = vec![7u8; 40_000];
    let mut stream = Vec::new();
    stream.push(0x08u8);
    stream.extend_from_slice(&11u32.to_be_bytes());
    stream.extend_from_slice(&(big.len() as u16).to_be_bytes());
    stream.extend_from_slice(&big);
    for f in parse_fragments(&stream) {
        assert!(asm.push(f).is_none());
    }
    // The follow-on pushes the total past the cap, and the message is
    // dropped.
    let mut follow = Vec::new();
    follow.push(0x80 | (1 << 1) | 1);
    follow.extend_from_slice(&11u32.to_be_bytes());
    follow.extend_from_slice(&(big.len() as u16).to_be_bytes());
    follow.extend_from_slice(&big);
    let mut out = None;
    for f in parse_fragments(&follow) {
        out = asm.push(f);
    }
    assert!(out.is_none());
}

/// The shared `FragmentBudget` enforces a router-wide ceiling on `Vec::capacity()`
/// across `current`, `incomplete` and `out_of_sequence`, and returns every
/// accounted byte on completion, eviction, oversize drop, `cleanup` and `Drop`.
#[test]
fn sec07_fragment_budget_accounts_capacity_across_all_lifecycle_paths() {
    let first_frag = |msg_id: u32, len: usize| ParsedFragment {
        is_follow_on: false,
        delivery_type: DELIVERY_LOCAL,
        dest_hash: None,
        dest_tunnel_id: 0,
        msg_id: Some(msg_id),
        fragment_num: 0,
        is_last: false,
        data: vec![0xAAu8; len],
    };
    let follow_frag = |msg_id: u32, num: u8, is_last: bool, len: usize| ParsedFragment {
        is_follow_on: true,
        delivery_type: DELIVERY_LOCAL,
        dest_hash: None,
        dest_tunnel_id: 0,
        msg_id: Some(msg_id),
        fragment_num: num,
        is_last,
        data: vec![0xBBu8; len],
    };

    // 1) Completion releases every accounted byte, out-of-sequence buffers
    // included.
    let budget = FragmentBudget::new(4096);
    let mut asm = FragmentAssembler::with_budget_and_cap(budget.clone(), 4);
    assert!(asm.push(follow_frag(1, 1, true, 300)).is_none());
    assert_eq!(budget.used(), asm.buffered_capacity());
    assert!(budget.used() >= 300);
    let done = asm.push(first_frag(1, 300)).expect("completed from oos");
    assert_eq!(done.data.len(), 600);
    assert_eq!(budget.used(), 0, "completion must release all budgeted bytes");

    // 2) An eviction from `incomplete` releases the bytes held by the evicted
    // message.
    let budget = FragmentBudget::new(10_000);
    let mut asm = FragmentAssembler::with_budget_and_cap(budget.clone(), 2);
    for id in 10..=15 {
        assert!(asm.push(first_frag(id, 500)).is_none());
        assert_eq!(budget.used(), asm.buffered_capacity());
    }
    // At most one current message and two incomplete ones, three buffered
    // messages in all, may be held.
    assert!(budget.used() <= 3 * 1024);

    // 3) Dropping an oversize message returns its bytes to the budget.
    let budget = FragmentBudget::new(200_000);
    let mut asm = FragmentAssembler::with_budget_and_cap(budget.clone(), 4);
    assert!(asm.push(first_frag(20, 40_000)).is_none());
    assert!(budget.used() >= 40_000);
    assert!(asm.push(follow_frag(20, 1, true, 40_000)).is_none());
    assert_eq!(budget.used(), 0, "oversize drop must release all bytes");

    // 4) Cleanup releases the expired entries found in all three stores.
    let budget = FragmentBudget::new(8192);
    let mut asm = FragmentAssembler::with_budget_and_cap(budget.clone(), 4);
    assert!(asm.push(first_frag(30, 400)).is_none());
    assert!(asm.push(first_frag(31, 400)).is_none());
    assert!(asm.push(follow_frag(32, 2, false, 400)).is_none());
    assert_eq!(budget.used(), asm.buffered_capacity());
    assert!(budget.used() >= 1200);
    asm.cleanup(0);
    assert_eq!(budget.used(), 0, "cleanup must release all expired bytes");

    // 5) A shared budget cap spanning several endpoints refuses excess
    // storage, and dropping an endpoint returns its bytes to the pool.
    let budget = FragmentBudget::new(1500);
    let mut a = FragmentAssembler::with_budget_and_cap(budget.clone(), 4);
    let mut b = FragmentAssembler::with_budget_and_cap(budget.clone(), 4);
    assert!(a.push(first_frag(40, 800)).is_none());
    assert!(budget.used() >= 800 && budget.used() <= 1500);
    // The second endpoint, asking for 800 bytes, exceeds the 1500-byte limit
    // and is refused.
    assert!(b.push(first_frag(41, 800)).is_none());
    assert_eq!(b.buffered_capacity(), 0);
    assert!(budget.used() <= 1500);
    // Dropping `a` returns its share of the budget, so `b` can store again.
    drop(a);
    assert_eq!(budget.used(), 0, "Drop must release all accounted bytes");
    assert!(b.push(first_frag(41, 800)).is_none());
    assert!(b.buffered_capacity() >= 800);
    drop(b);
    assert_eq!(budget.used(), 0);
}

/// `parse_fragments` and `FragmentAssembler::push` reject follow-on fragments
/// numbered zero (`0x80` and `0x81`), unimplemented header extension bits (`0x10`
/// delay and `0x04` extended options) and the invalid `delivery_type == 3`, all
/// without corrupting an assembly already in progress.
#[test]
fn sec08_parse_fragments_and_assembler_reject_malformed_flags_and_zero_follow_on() {
    // 1) Follow-on fragments whose fragment_num is 0, with flags 0x80 and
    // 0x81, are rejected.
    for flag in [0x80u8, 0x81u8] {
        let mut raw = vec![flag];
        raw.extend_from_slice(&0x1122_3344u32.to_be_bytes());
        raw.extend_from_slice(&4u16.to_be_bytes());
        raw.extend_from_slice(b"evil");
        assert!(
            parse_fragments(&raw).is_empty(),
            "flag 0x{flag:02x} (follow-on fragment_num=0) must be rejected"
        );
    }

    // 2) First fragments carrying the unimplemented `0x10` delay or `0x04`
    // extended-options bit are rejected.
    for flag in [0x10u8, 0x04u8, 0x14u8, 0x20 | 0x10, 0x40 | 0x04] {
        let mut raw = vec![flag];
        raw.extend_from_slice(&[0u8; 40]);
        assert!(
            parse_fragments(&raw).is_empty(),
            "flag 0x{flag:02x} with unsupported extension bit must be rejected"
        );
    }

    // 3) First fragments whose delivery type is the invalid 3, encoded as
    // the 0x60 bits, are rejected.
    for flag in [0x60u8, 0x68u8] {
        let mut raw = vec![flag];
        raw.extend_from_slice(&0x5566_7788u32.to_be_bytes());
        raw.extend_from_slice(&3u16.to_be_bytes());
        raw.extend_from_slice(b"abc");
        assert!(
            parse_fragments(&raw).is_empty(),
            "flag 0x{flag:02x} with delivery_type == 3 must be rejected"
        );
    }

    // 4) The guard inside `FragmentAssembler::push` itself: a malformed
    // follow-on (`is_follow_on=true, fragment_num=0`) or `delivery_type=3`
    // must be ignored without stashing anything or corrupting `current`.
    let mut asm = FragmentAssembler::new();
    assert!(asm
        .push(ParsedFragment {
            is_follow_on: false,
            delivery_type: DELIVERY_LOCAL,
            dest_hash: None,
            dest_tunnel_id: 0,
            msg_id: Some(77),
            fragment_num: 0,
            is_last: false,
            data: b"hello ".to_vec(),
        })
        .is_none());

    assert!(asm
        .push(ParsedFragment {
            is_follow_on: true,
            delivery_type: DELIVERY_LOCAL,
            dest_hash: None,
            dest_tunnel_id: 0,
            msg_id: Some(77),
            fragment_num: 0,
            is_last: true,
            data: b"injected".to_vec(),
        })
        .is_none());

    assert!(asm
        .push(ParsedFragment {
            is_follow_on: false,
            delivery_type: 3,
            dest_hash: None,
            dest_tunnel_id: 0,
            msg_id: None,
            fragment_num: 0,
            is_last: true,
            data: b"bad-delivery".to_vec(),
        })
        .is_none());

    let done = asm
        .push(ParsedFragment {
            is_follow_on: true,
            delivery_type: DELIVERY_LOCAL,
            dest_hash: None,
            dest_tunnel_id: 0,
            msg_id: Some(77),
            fragment_num: 1,
            is_last: true,
            data: b"world".to_vec(),
        })
        .expect("valid follow-on should still complete current message");
    assert_eq!(done.data, b"hello world");
}

/// `TunnelGatewayBuffer` packs several small messages into a single 1003-byte
/// region, and packs a mix of small and fragmented messages into the fewest
/// possible cells, round-tripping cleanly through `build_tunnel_inner_payload`,
/// `parse_fragments` and `FragmentAssembler`.
#[test]
fn perf02_gateway_buffer_packs_small_and_fragmented_messages() {
    let mut rng = rand::rng();

    // 1) Ten 60-byte `DELIVERY_TUNNEL` messages, each 39 + 60 = 99 B, fit in
    // a single 990-byte cell instead of ten separate cells.
    let mut buf = TunnelGatewayBuffer::new();
    let dest = [0x33u8; 32];
    for i in 0u8..10 {
        let payload = vec![i; 60];
        buf.put_message(DELIVERY_TUNNEL, Some(dest), 100 + u32::from(i), u32::from(i), &payload);
    }
    assert_eq!(buf.ready_count(), 0);
    assert_eq!(buf.buffered_bytes(), 990);
    let regions = buf.flush();
    assert_eq!(regions.len(), 1, "10x60B tunnel messages must pack into 1 cell");

    let inner = build_tunnel_inner_payload(&regions[0], &mut rng);
    let unpacked = parse_tunnel_inner_payload(&inner).expect("valid checksum");
    let mut asm = FragmentAssembler::new();
    let mut recovered = Vec::new();
    for frag in parse_fragments(&unpacked) {
        if let Some(m) = asm.push(frag) {
            recovered.push(m);
        }
    }
    assert_eq!(recovered.len(), 10);
    for (i, m) in recovered.iter().enumerate() {
        assert_eq!(m.delivery_type, DELIVERY_TUNNEL);
        assert_eq!(m.dest_hash, Some(dest));
        assert_eq!(m.dest_tunnel_id, 100 + i as u32);
        assert_eq!(m.data, vec![i as u8; 60]);
    }

    // 2) A mixed stream, a 100 B small message, a 1500 B fragmented one and
    // another 100 B small message, packs into 2 cells instead of the 4 that
    // separate packing would need (1 + 2 + 1).
    let mut buf = TunnelGatewayBuffer::new();
    let m1 = vec![0x11u8; 100];
    let m2: Vec<u8> = (0..1500).map(|i| (i % 251) as u8).collect();
    let m3 = vec![0x33u8; 100];
    buf.put_local(1, &m1);
    buf.put_local(2, &m2);
    buf.put_local(3, &m3);
    let regions = buf.flush();
    assert_eq!(
        regions.len(),
        2,
        "100B + 1500B + 100B local stream must pack into 2 cells"
    );
    for r in &regions {
        assert!(r.len() <= TUNNEL_DATA_MAX_PAYLOAD_SIZE);
    }
    let mut asm = FragmentAssembler::new();
    let mut out = Vec::new();
    for r in &regions {
        let inner = build_tunnel_inner_payload(r, &mut rng);
        let unpacked = parse_tunnel_inner_payload(&inner).expect("valid checksum");
        for frag in parse_fragments(&unpacked) {
            if let Some(m) = asm.push(frag) {
                out.push(m.data);
            }
        }
    }
    assert_eq!(out, vec![m1, m2, m3]);
}

/// `LayerCipher` implements `ZeroizeOnDrop`, and `build_tunnel_inner_payload` fills
/// its non-zero padding uniformly over `1..=255`, without the old `0x00 -> 0x01`
/// doubling bias.
#[test]
fn sec10_sec11_layer_cipher_zeroize_and_uniform_nonzero_padding() {
    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<LayerCipher>();

    let mut rng = rand::rng();
    let mut counts = [0usize; 256];
    let frag = [0xAAu8; 3]; // With a 3-byte fragment, each cell holds 1000 padding bytes.
    for _ in 0..200 {
        let block = build_tunnel_inner_payload(&frag, &mut rng);
        let pad = &block[20..20 + (TUNNEL_DATA_ENCRYPTED_SIZE - 5 - frag.len())];
        for &b in pad {
            assert_ne!(b, 0, "padding must contain no zero bytes");
            counts[b as usize] += 1;
        }
    }
    // The expected count for each non-zero byte is 200_000 / 255, about 784;
    // with the old 2x bias on `0x01`, counts[1] would sit near 1568, more
    // than 1.5 times the average.
    let avg = (counts[1..].iter().sum::<usize>() as f64) / 255.0;
    let ratio_one = counts[1] as f64 / avg;
    assert!(
        ratio_one < 1.35 && ratio_one > 0.65,
        "byte 0x01 should not be biased (count={}, avg={avg:.1}, ratio={ratio_one:.2})",
        counts[1]
    );
}
