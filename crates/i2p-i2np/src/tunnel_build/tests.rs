use super::*;

/// Builds a sample hop together with the X25519 static secret that matches its
/// advertised public key.
fn sample_hop(
    seed: u8,
    idx: u32,
    is_gateway: bool,
    is_endpoint: bool,
) -> (BuildHop, StaticSecret) {
    let secret = StaticSecret::from([seed + 1; 32]);
    let hop = BuildHop {
        to_peer: [seed; 32],
        encryption_pub: PublicKey::from(&secret).to_bytes(),
        tunnel_id: 0x1000 + idx,
        next_tunnel_id: if is_endpoint { 0 } else { 0x1000 + idx + 1 },
        next_ident: [seed + 2; 32],
        is_gateway,
        is_endpoint,
    };
    (hop, secret)
}

#[test]
fn noise_n_initial_state_matches_i2pd() {
    // The chaining key begins as the protocol name plus its terminating NUL, while the
    // hash begins as SHA256 over the protocol hash and the public key.
    let state = init_noise_n(&[0x11; 32]);
    assert_eq!(&state.ck, NOISE_N_PROTOCOL);
    let mut hasher = Sha256::new();
    hasher.update(NOISE_N_HH);
    hasher.update([0x11; 32]);
    let expect: [u8; 32] = hasher.finalize().into();
    assert_eq!(state.h, expect);
}

#[test]
fn cleartext_layout_golden() {
    let c = BuildRequestCleartext {
        tunnel_id: 0x01020304,
        next_tunnel_id: 0x05060708,
        next_ident: [0x22; 32],
        layer_key: [0x33; 32],
        iv_key: [0x44; 32],
        reply_key: [0x55; 32],
        reply_iv: [0x66; 16],
        flags: 0xC0,
        request_time_minutes: 0x090A0B0C,
        request_expiration_secs: 600,
        send_msg_id: 0x11223344,
        bandwidth: TunnelBandwidthRequest::default(),
        options_invalid: false,
    };
    let b = c.encode();
    assert_eq!(b.len(), 464);
    assert_eq!(&b[0..4], &0x01020304u32.to_be_bytes());
    assert_eq!(&b[4..8], &0x05060708u32.to_be_bytes());
    assert_eq!(&b[8..40], &[0x22; 32]);
    assert_eq!(&b[40..72], &[0x33; 32]);
    assert_eq!(&b[72..104], &[0x44; 32]);
    assert_eq!(&b[104..136], &[0x55; 32]);
    assert_eq!(&b[136..152], &[0x66; 16]);
    assert_eq!(b[152], 0xC0);
    assert_eq!(b[153], 0);
    assert_eq!(&b[156..160], &0x090A0B0Cu32.to_be_bytes());
    assert_eq!(&b[160..164], &600u32.to_be_bytes());
    assert_eq!(&b[164..168], &0x11223344u32.to_be_bytes());
    assert!(b[168..].iter().all(|&x| x == 0));
    let d = BuildRequestCleartext::decode(&b).unwrap();
    assert_eq!(d, c);
    assert!(d.is_gateway());
    assert!(d.is_endpoint());
    assert!(BuildRequestCleartext::decode(&b[..463]).is_none());
}

#[test]
fn single_hop_request_response_roundtrip() {
    let (hop, hop_sk) = sample_hop(0x11, 0, true, true);
    let mut rng = rand::rng();
    let enc = encrypt_request_record(&hop, 0xABCDEF01, 12345, &mut rng);
    assert_eq!(&enc.record[..16], &[0x11; 16]);
    // The record is decrypted with the secret that matches the hop.
    let (clear, state) = decrypt_request_record(&enc.record, &hop_sk).unwrap();
    assert_eq!(clear.tunnel_id, 0x1000);
    assert_eq!(clear.send_msg_id, 0xABCDEF01);
    assert_eq!(clear.flags, 0xC0);
    assert_eq!(state, enc.state);

    // A key that belongs to another hop must fail.
    let wrong = StaticSecret::from([0x99; 32]);
    assert!(decrypt_request_record(&enc.record, &wrong).is_none());
    // A single flipped ciphertext bit must fail authentication.
    let mut bad = enc.record;
    bad[100] ^= 1;
    assert!(decrypt_request_record(&bad, &hop_sk).is_none());

    // The hop responds, and then the creator unwinds the reply.
    let mut records = [enc.record];
    create_build_response(
        &mut records,
        1,
        0,
        &state,
        &enc.reply_key,
        &enc.reply_iv,
        BUILD_RET_SUCCESS,
    );
    let rets = process_build_response(&mut records, 1, &[0], &[enc]).unwrap();
    assert_eq!(rets, vec![BUILD_RET_SUCCESS]);
}

#[test]
fn three_hop_onion_roundtrip() {
    let mut rng = rand::rng();
    let hops = vec![
        sample_hop(0x21, 0, true, false),
        sample_hop(0x31, 1, false, false),
        sample_hop(0x41, 2, false, true),
    ];
    let mut encrypted = Vec::with_capacity(3);
    for (h, _) in &hops {
        encrypted.push(encrypt_request_record(h, 0x55AA55AA, 999, &mut rng));
    }
    let mut records: Vec<[u8; 528]> = encrypted.iter().map(|e| e.record).collect();
    let record_hop_of: Vec<usize> = (0..3).collect();
    apply_request_onion(&mut records, 3, &record_hop_of, &encrypted);

    // Each hop is simulated in turn: it decrypts its record after the earlier hops have
    // re-encrypted the onion, creates its response, and forwards.
    let mut states = Vec::new();
    for k in 0..3 {
        let (clear, state) = decrypt_request_record(&records[k], &hops[k].1).unwrap();
        assert_eq!(clear.tunnel_id, hops[k].0.tunnel_id);
        if k < 2 {
            assert!(!clear.is_endpoint());
        } else {
            assert!(clear.is_endpoint());
        }
        states.push(state);
        create_build_response(
            &mut records,
            3,
            k,
            &states[k],
            &clear.reply_key,
            &clear.reply_iv,
            BUILD_RET_SUCCESS,
        );
    }
    // The creator unwinds the reply and finds every return code at zero.
    let rets = process_build_response(&mut records, 3, &record_hop_of, &encrypted).unwrap();
    assert_eq!(rets, vec![0, 0, 0]);
}

#[test]
fn reject_code_propagates() {
    let mut rng = rand::rng();
    let hops = vec![
        sample_hop(0x21, 0, true, false),
        sample_hop(0x41, 1, false, true),
    ];
    let mut encrypted = Vec::new();
    for (h, _) in &hops {
        encrypted.push(encrypt_request_record(h, 7, 1, &mut rng));
    }
    let mut records: Vec<[u8; 528]> = encrypted.iter().map(|e| e.record).collect();
    apply_request_onion(&mut records, 2, &[0, 1], &encrypted);
    // The first hop accepts while the second declines with code 30.
    let (clear0, state0) = decrypt_request_record(&records[0], &hops[0].1).unwrap();
    create_build_response(
        &mut records,
        2,
        0,
        &state0,
        &clear0.reply_key,
        &clear0.reply_iv,
        0,
    );
    let (clear1, state1) = decrypt_request_record(&records[1], &hops[1].1).unwrap();
    create_build_response(
        &mut records,
        2,
        1,
        &state1,
        &clear1.reply_key,
        &clear1.reply_iv,
        BUILD_RET_REJECTED,
    );
    let rets = process_build_response(&mut records, 2, &[0, 1], &encrypted).unwrap();
    assert_eq!(rets, vec![0, BUILD_RET_REJECTED]);
}

/// The short cleartext's layer-encryption byte at offset 43 survives encode and decode,
/// so the transit handler can reject any value other than AES as the protocol requires.
#[test]
fn short_request_layer_encryption_type_roundtrip() {
    let mut clear = ShortRequestCleartext {
        tunnel_id: 1,
        next_tunnel_id: 2,
        next_ident: [7u8; 32],
        flags: 0,
        layer_encryption_type: 0,
        request_time_minutes: 3,
        request_expiration_secs: 4,
        send_msg_id: 5,
        bandwidth: TunnelBandwidthRequest::default(),
        options_invalid: false,
    };
    assert_eq!(
        ShortRequestCleartext::decode(&clear.encode()).unwrap(),
        clear
    );
    clear.layer_encryption_type = 1; // A transit hop rejects every value except AES (0).
    let decoded = ShortRequestCleartext::decode(&clear.encode()).unwrap();
    assert_eq!(decoded.layer_encryption_type, 1);
}

/// Phony records carry our ident-hash prefix, a valid X25519 public key at the
/// encrypted offset, and a random tail.
#[test]
fn phony_records_match_i2pd_layout() {
    let mut rng = rand::rng();
    let own = [0x5Au8; 32];
    let long = create_phony_long_record(&own, &mut rng);
    assert_eq!(&long[..16], &own[..16]);
    assert_eq!(long.len(), TUNNEL_BUILD_RECORD_SIZE);
    let _pk = PublicKey::from(<[u8; 32]>::try_from(&long[16..48]).unwrap());
    let short = create_phony_short_record(&own, &mut rng);
    assert_eq!(&short[..16], &own[..16]);
    assert_eq!(short.len(), crate::msg::SHORT_TUNNEL_BUILD_RECORD_SIZE);
    let _pk = PublicKey::from(<[u8; 32]>::try_from(&short[16..48]).unwrap());
    let short2 = create_phony_short_record(&own, &mut rng);
    assert_ne!(&short[..], &short2[..]); // The tail is random rather than zero-filled.
}

/// The same bound holds for long 528-byte replies: a one-record message against a
/// two-record layout is rejected before any index can fall out of range.
#[test]
fn long_reply_record_count_shorter_than_layout_is_rejected() {
    let mut rng = rand::rng();
    let hops = vec![
        sample_hop(0x21, 0, true, false),
        sample_hop(0x41, 1, false, true),
    ];
    let mut encrypted = Vec::new();
    for (h, _) in &hops {
        encrypted.push(encrypt_request_record(h, 7, 1, &mut rng));
    }
    let mut one: Vec<[u8; 528]> = vec![encrypted[0].record];
    assert_eq!(
        process_build_response(&mut one, 1, &[0, 1], &encrypted),
        Err("reply record index out of range")
    );
}

#[test]
fn request_onion_lets_later_hops_decrypt() {
    // Without the onion, the second hop's record arrives scrambled by the first hop's
    // response encryption; with it, decryption succeeds, as the round-trip tests show.
    // Here the intermediate invariant is checked directly: after the first hop
    // responds, the second hop's record must still decrypt, which means the first hop's
    // CBC encryption cancelled the build-time CBC decryption.
    let mut rng = rand::rng();
    let hops = vec![
        sample_hop(0x21, 0, true, false),
        sample_hop(0x31, 1, false, true),
    ];
    let mut encrypted = Vec::new();
    for (h, _) in &hops {
        encrypted.push(encrypt_request_record(h, 7, 1, &mut rng));
    }
    let mut records: Vec<[u8; 528]> = encrypted.iter().map(|e| e.record).collect();
    apply_request_onion(&mut records, 2, &[0, 1], &encrypted);
    let (clear0, state0) = decrypt_request_record(&records[0], &hops[0].1).unwrap();
    create_build_response(
        &mut records,
        2,
        0,
        &state0,
        &clear0.reply_key,
        &clear0.reply_iv,
        0,
    );
    assert!(decrypt_request_record(&records[1], &hops[1].1).is_some());
}

/// This test exercises the 218-byte short transit record: creator and hop derive
/// identical layer and reply keys through the short-record HKDF chain.
#[test]
fn short_request_record_roundtrip_transit() {
    let mut rng = rand::rng();
    let (hop, hop_sk) = sample_hop(0x41, 0, true, false);
    let (record, ckeys) = encrypt_short_request_record(&hop, 0x0A0B_0C0D, 12345, &mut rng);
    assert_eq!(&record[..16], &hop.to_peer[..16]);
    assert_eq!(record.len(), crate::msg::SHORT_TUNNEL_BUILD_RECORD_SIZE);

    let (clear, dkeys) = decrypt_short_request_record(&record, &hop_sk).unwrap();
    assert_eq!(clear.tunnel_id, hop.tunnel_id);
    assert_eq!(clear.next_tunnel_id, hop.next_tunnel_id);
    assert_eq!(clear.next_ident, hop.next_ident);
    assert!(clear.is_gateway());
    assert!(!clear.is_endpoint());
    assert_eq!(clear.request_time_minutes, 12345);
    assert_eq!(clear.request_expiration_secs, REQUEST_EXPIRATION_SECS);
    assert_eq!(clear.send_msg_id, 0x0A0B_0C0D);
    assert_eq!(dkeys.h, ckeys.h);
    assert_eq!(dkeys.reply_key, ckeys.reply_key);
    assert_eq!(dkeys.layer_key, ckeys.layer_key);
    assert_eq!(dkeys.iv_key, ckeys.iv_key);

    // A static secret that does not match the record must fail to decrypt it.
    let other = StaticSecret::from([0x77u8; 32]);
    assert!(decrypt_short_request_record(&record, &other).is_none());
}

/// This test covers the short endpoint record: both sides derive the same garlic key
/// and tag that the ECIES garlic reply will use.
#[test]
fn short_request_record_endpoint_garlic_keys_agree() {
    let mut rng = rand::rng();
    let (hop, hop_sk) = sample_hop(0x51, 2, false, true);
    let (record, ckeys) = encrypt_short_request_record(&hop, 7, 1, &mut rng);
    let (clear, dkeys) = decrypt_short_request_record(&record, &hop_sk).unwrap();
    assert!(clear.is_endpoint());
    assert!(!clear.is_gateway());
    assert_eq!(dkeys.garlic_key, ckeys.garlic_key);
    assert_eq!(dkeys.garlic_tag, ckeys.garlic_tag);
    assert_ne!(dkeys.garlic_key, [0u8; 32]);
}

/// This test exercises the short reply transform: our own record becomes the AEAD
/// response with its return code at offset 201, while the others are ChaCha20-XORed and
/// cancel exactly on unwind.
#[test]
fn short_reply_transform_and_unwind() {
    let mut rng = rand::rng();
    let (_, hop_sk) = sample_hop(0x61, 0, false, false);
    // Keys are taken from a real encrypted record.
    let hop_pub = PublicKey::from(&hop_sk);
    let hop = BuildHop {
        to_peer: [0x61; 32],
        encryption_pub: hop_pub.to_bytes(),
        tunnel_id: 1,
        next_tunnel_id: 2,
        next_ident: [0x62; 32],
        is_gateway: false,
        is_endpoint: false,
    };
    let (_, keys) = encrypt_short_request_record(&hop, 7, 1, &mut rng);

    let mut records: Vec<[u8; crate::msg::SHORT_TUNNEL_BUILD_RECORD_SIZE]> = (0..4)
        .map(|_| {
            let mut r = [0u8; crate::msg::SHORT_TUNNEL_BUILD_RECORD_SIZE];
            rng.fill_bytes(&mut r);
            r
        })
        .collect();
    let original = records.clone();
    short_reply_transform(&mut records, 2, &keys, BUILD_RET_REJECTED);

    // The creator unwinds the responding hop's record.
    let mut nonce = [0u8; 12];
    nonce[4] = 2;
    let cipher = ChaCha20Poly1305::new((&keys.reply_key).into());
    let plain = cipher
        .decrypt(
            (&nonce).into(),
            Payload {
                msg: &records[2],
                aad: &keys.h,
            },
        )
        .expect("own record AEAD");
    assert_eq!(plain[SHORT_RESPONSE_RECORD_RET_OFFSET], BUILD_RET_REJECTED);
    assert_eq!(plain[SHORT_RESPONSE_RECORD_OPTIONS_OFFSET], 0);

    // The other records are XORed with ChaCha20 at counter 1, which is its own inverse.
    for idx in [0usize, 1, 3] {
        let mut nonce = [0u8; 12];
        nonce[4] = idx as u8;
        let mut rec = records[idx];
        i2p_crypto::ssu2::chacha20_xor(&keys.reply_key, &nonce, &mut rec);
        assert_eq!(rec, original[idx], "record {idx} unwinds");
    }
}

/// A reply carrying fewer records than our layout must be rejected rather than panic:
/// hop indexes are bounded by the received count, and before this guard a one-record
/// message indexed `records[1]`, a remote panic.
#[test]
fn short_reply_record_count_shorter_than_layout_is_rejected() {
    let mut rng = rand::rng();
    let hops: Vec<ShortHopKeys> = [0x71u8, 0x72]
        .iter()
        .enumerate()
        .map(|(i, seed)| {
            let (hop, _) = sample_hop(*seed, i as u32, i == 0, i == 1);
            encrypt_short_request_record(&hop, 7, 1, &mut rng).1
        })
        .collect();
    // The second hop sits at record index one, and a one-record message reaches past
    // it.
    let layout = [0usize, 1, usize::MAX, usize::MAX];
    let mut one = vec![[0u8; crate::msg::SHORT_TUNNEL_BUILD_RECORD_SIZE]];
    assert_eq!(
        process_short_build_response(&mut one, 1, &layout, &hops),
        Err("short reply record index out of range")
    );
}

/// A full short-build round trip: the creator walks three hops with one filler record,
/// and then unwinds the reply. The layered request onion is exercised so each hop's
/// prefix becomes readable exactly in time, and so is the per-hop reply chain, with a
/// reject code and hop-order agreement between the two derivations.
#[test]
fn short_build_full_roundtrip() {
    let mut rng = rand::rng();
    let mut secrets = Vec::new();
    let mut hops = Vec::new();
    for (i, seed) in [0x71u8, 0x72, 0x73].iter().enumerate() {
        let sk = StaticSecret::from([*seed; 32]);
        let hop = BuildHop {
            to_peer: [*seed; 32],
            encryption_pub: PublicKey::from(&sk).to_bytes(),
            tunnel_id: 0x100 + i as u32,
            next_tunnel_id: if i < 2 { 0x101 + i as u32 } else { 0xABC },
            next_ident: [*seed + 10; 32],
            is_gateway: i == 0,
            // In an inbound build the last hop clears the endpoint flag and forwards
            // the reply back to the creator.
            is_endpoint: false,
        };
        secrets.push(sk);
        hops.push(hop);
    }
    let n = hops.len();
    let num = 4usize; // Three real hops and one filler record are laid out here.
    let msg_id = 0xDEAD_BEEF;
    let mut onions = Vec::new();
    let mut keys = Vec::new();
    for (i, h) in hops.iter().enumerate() {
        let send_msg_id = if i + 1 == n {
            msg_id
        } else {
            0x1000 + i as u32
        };
        let (rec, k) = encrypt_short_request_record(h, send_msg_id, 100, &mut rng);
        onions.push(rec);
        keys.push(k);
    }
    // The records are shuffled around one filler slot, as a router does: three real
    // hops, with record 1 remaining filler.
    let placement = [2usize, 0, 3];
    let mut record_hop_of = vec![usize::MAX; num];
    let mut records: Vec<[u8; crate::msg::SHORT_TUNNEL_BUILD_RECORD_SIZE]> =
        vec![[0u8; crate::msg::SHORT_TUNNEL_BUILD_RECORD_SIZE]; num];
    for (hop_i, &rec_idx) in placement.iter().enumerate() {
        record_hop_of[rec_idx] = hop_i;
        records[rec_idx] = onions[hop_i];
    }
    for (j, slot) in records.iter_mut().enumerate() {
        if record_hop_of[j] == usize::MAX {
            rng.fill_bytes(slot);
        }
    }
    apply_short_request_onion(&mut records, num, &record_hop_of, &keys);

    // The tunnel is walked hop by hop: each hop finds its record by the 16-byte
    // cleartext prefix after earlier layers have been peeled, then applies its reply
    // layer. The second hop declines.
    let expect_ret = [0u8, 30, 0];
    for (i, h) in hops.iter().enumerate() {
        let pos = records
            .iter()
            .position(|r| r[..16] == h.to_peer[..16])
            .unwrap_or_else(|| panic!("hop {i}: prefix not readable"));
        let (clear, dk) = decrypt_short_request_record(&records[pos], &secrets[i]).unwrap();
        assert_eq!(clear.tunnel_id, h.tunnel_id);
        assert_eq!(
            clear.send_msg_id,
            if i + 1 == n {
                msg_id
            } else {
                0x1000 + i as u32
            }
        );
        // The transit-side and creator-side derivations must agree on every key.
        assert_eq!(dk.reply_key, keys[i].reply_key, "hop {i} reply key");
        assert_eq!(dk.layer_key, keys[i].layer_key, "hop {i} layer key");
        assert_eq!(dk.iv_key, keys[i].iv_key, "hop {i} iv key");
        short_reply_transform(&mut records, pos, &dk, expect_ret[i]);
    }

    // The creator unwinds the reply onion and checks each return code.
    let rets = process_short_build_response(&mut records, num, &record_hop_of, &keys).unwrap();
    for (hop_i, &rec_idx) in placement.iter().enumerate() {
        assert_eq!(rets[rec_idx], expect_ret[hop_i], "hop {hop_i} ret");
    }
    let filler_idx = record_hop_of.iter().position(|&h| h == usize::MAX).unwrap();
    assert_eq!(rets[filler_idx], 0xFF, "filler record untouched");
}

/// An inbound short build with a trailing phony record, over one through four real
/// hops, must seal the phony slot under every real hop including the last hop
/// `n - 1`; crossing from three to four real hops is where the record count moves
/// from four to eight. Before that last hop applies its reply transform,
/// `own_hash[..16]` must not appear in cleartext anywhere in the message;
/// immediately after the transform it must appear in the phony slot, and the
/// creator must still unwind every real hop.
#[test]
fn short_inbound_phony_sealed_until_after_last_hop() {
    let mut rng = rand::rng();
    let own_hash = [0xAAu8; 32];
    for n in 1usize..=4 {
        let num = if n < 4 { 4 } else { 8 };
        let mut secrets = Vec::with_capacity(n);
        let mut hops = Vec::with_capacity(n);
        for i in 0..n {
            let seed = 0x20u8 + (n as u8) * 10 + i as u8;
            let sk = StaticSecret::from([seed; 32]);
            let next_ident = if i + 1 == n {
                own_hash
            } else {
                [seed + 1; 32]
            };
            hops.push(BuildHop {
                to_peer: [seed; 32],
                encryption_pub: PublicKey::from(&sk).to_bytes(),
                tunnel_id: 0x1000 + i as u32,
                next_tunnel_id: if i + 1 == n { 0xCAFE } else { 0x1001 + i as u32 },
                next_ident,
                is_gateway: i == 0,
                is_endpoint: false,
            });
            secrets.push(sk);
        }
        let mut onions = Vec::with_capacity(n);
        let mut keys = Vec::with_capacity(n);
        for (i, h) in hops.iter().enumerate() {
            let (rec, k) = encrypt_short_request_record(h, 0x5000 + i as u32, 100, &mut rng);
            onions.push(rec);
            keys.push(k);
        }
        let mut record_hop_of = vec![usize::MAX; num];
        let mut records = vec![[0u8; crate::msg::SHORT_TUNNEL_BUILD_RECORD_SIZE]; num];
        // Real hops and the phony record are placed in non-trivial positions: a stride
        // of 3 is coprime to both 4 and 8, so every hop receives a distinct slot.
        for (i, &onion) in onions.iter().enumerate() {
            let slot = (i * 3 + 1) % num;
            assert_eq!(record_hop_of[slot], usize::MAX);
            record_hop_of[slot] = i;
            records[slot] = onion;
        }
        let phony_slot = record_hop_of
            .iter()
            .position(|&h| h == usize::MAX)
            .expect("free slot for phony");
        record_hop_of[phony_slot] = n;
        let phony_plain = create_phony_short_record(&own_hash, &mut rng);
        records[phony_slot] = phony_plain;
        for (j, slot) in records.iter_mut().enumerate() {
            if record_hop_of[j] == usize::MAX {
                rng.fill_bytes(slot);
            }
        }
        apply_short_request_onion(&mut records, num, &record_hop_of, &keys);

        for (i, h) in hops.iter().enumerate() {
            // Before hop `i` transforms the records, the phony slot must not expose the
            // creator's prefix, and this matters most at the last hop `n - 1`.
            assert_ne!(
                &records[phony_slot][..16],
                &own_hash[..16],
                "n={n}, hop={i}: creator prefix leaked in phony slot before hop transform"
            );
            let pos = records
                .iter()
                .position(|r| r[..16] == h.to_peer[..16])
                .unwrap_or_else(|| panic!("n={n}, hop={i}: hop prefix not readable"));
            let (clear, dk) = decrypt_short_request_record(&records[pos], &secrets[i])
                .unwrap_or_else(|| panic!("n={n}, hop={i}: decrypt failed"));
            assert_eq!(clear.tunnel_id, h.tunnel_id);
            short_reply_transform(&mut records, pos, &dk, BUILD_RET_SUCCESS);
        }

        // Once the last hop has transformed the records, the phony record must arrive
        // at the creator with `own_hash[..16]` in cleartext again, matching the
        // original phony record byte for byte.
        assert_eq!(
            records[phony_slot], phony_plain,
            "n={n}: phony slot did not cancel back to cleartext after last hop"
        );

        // The creator unwinds every real hop without error.
        let rets =
            process_short_build_response(&mut records, num, &record_hop_of, &keys).unwrap();
        for (slot, &hop_idx) in record_hop_of.iter().enumerate() {
            if hop_idx < n {
                assert_eq!(rets[slot], BUILD_RET_SUCCESS, "n={n}, hop={hop_idx}");
            } else {
                assert_eq!(rets[slot], 0xFF, "n={n}, non-real slot={slot}");
            }
        }
    }
}

/// Builds without a phony record, namely outbound builds of one through three hops
/// and eight-hop inbound builds, remain unchanged while `apply_short_request_onion`
/// covers `0..hops.len()`.
#[test]
fn short_build_without_phony_roundtrips() {
    let mut rng = rand::rng();
    for (n, num, is_endpoint_last) in [(1usize, 4usize, true), (3, 4, true), (8, 8, false)] {
        let mut secrets = Vec::with_capacity(n);
        let mut hops = Vec::with_capacity(n);
        for i in 0..n {
            let seed = 0x80u8 + i as u8;
            let sk = StaticSecret::from([seed; 32]);
            hops.push(BuildHop {
                to_peer: [seed; 32],
                encryption_pub: PublicKey::from(&sk).to_bytes(),
                tunnel_id: 0x2000 + i as u32,
                next_tunnel_id: if i + 1 == n { 0 } else { 0x2001 + i as u32 },
                next_ident: [seed + 1; 32],
                is_gateway: !is_endpoint_last && i == 0,
                is_endpoint: is_endpoint_last && i + 1 == n,
            });
            secrets.push(sk);
        }
        let mut record_hop_of = vec![usize::MAX; num];
        let mut records = vec![[0u8; crate::msg::SHORT_TUNNEL_BUILD_RECORD_SIZE]; num];
        let mut keys = Vec::with_capacity(n);
        for (i, h) in hops.iter().enumerate() {
            let (rec, k) = encrypt_short_request_record(h, 0x6000 + i as u32, 100, &mut rng);
            record_hop_of[i] = i;
            records[i] = rec;
            keys.push(k);
        }
        for record in &mut records[n..num] {
            rng.fill_bytes(record);
        }
        apply_short_request_onion(&mut records, num, &record_hop_of, &keys);

        for (i, h) in hops.iter().enumerate() {
            let pos = records
                .iter()
                .position(|r| r[..16] == h.to_peer[..16])
                .unwrap_or_else(|| panic!("n={n}, hop={i}: prefix not readable"));
            let (_, dk) = decrypt_short_request_record(&records[pos], &secrets[i]).unwrap();
            short_reply_transform(&mut records, pos, &dk, BUILD_RET_SUCCESS);
        }
        let rets =
            process_short_build_response(&mut records, num, &record_hop_of, &keys).unwrap();
        for &ret in &rets[..n] {
            assert_eq!(ret, BUILD_RET_SUCCESS);
        }
    }
}

/// The tunnel build key structs implement `ZeroizeOnDrop`, and both the long and
/// short build responses overwrite the incoming request bytes with fresh random
/// padding before AEAD encryption.
#[test]
fn sec10_sec11_zeroize_and_randomized_build_response_padding() {
    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<BuildRequestCleartext>();
    assert_zeroize_on_drop::<HopState>();
    assert_zeroize_on_drop::<EncryptedHop>();
    assert_zeroize_on_drop::<ShortHopKeys>();

    let mut rng = rand::rng();
    let sk = StaticSecret::from([0x44u8; 32]);
    let hop = BuildHop {
        to_peer: [0xABu8; 32],
        encryption_pub: PublicKey::from(&sk).to_bytes(),
        tunnel_id: 0x1111,
        next_tunnel_id: 0x2222,
        next_ident: [0xCDu8; 32],
        is_gateway: false,
        is_endpoint: false,
    };

    // First, long build response padding echoes neither the request prefix nor its
    // static key.
    let enc = encrypt_request_record(&hop, 0x3333, 100, &mut rng);
    let original_req = enc.record;
    let (clear, state) = decrypt_request_record(&original_req, &sk).unwrap();
    let mut recs = [original_req];
    create_build_response(
        &mut recs,
        1,
        0,
        &state,
        &clear.reply_key,
        &clear.reply_iv,
        BUILD_RET_SUCCESS,
    );
    let cipher = ChaCha20Poly1305::new((&enc.state.ck).into());
    let plain = cipher
        .decrypt(
            (&ZERO_NONCE).into(),
            Payload {
                msg: &recs[0],
                aad: &enc.state.h,
            },
        )
        .expect("decrypt long reply");
    assert_eq!(&plain[0..2], &[0, 0]);
    assert_eq!(plain[ECIES_BUILD_RESPONSE_RECORD_RET_OFFSET], BUILD_RET_SUCCESS);
    assert_ne!(
        &plain[2..48],
        &original_req[2..48],
        "long reply padding must not retain incoming request header/sepk"
    );

    // Second, short build response padding likewise echoes neither the request prefix
    // nor its static key.
    let (short_req, creator_keys) = encrypt_short_request_record(&hop, 0x4444, 100, &mut rng);
    let (_, hop_keys) = decrypt_short_request_record(&short_req, &sk).unwrap();
    let mut srecs = [short_req];
    short_reply_transform(&mut srecs, 0, &hop_keys, BUILD_RET_SUCCESS);
    let scipher = ChaCha20Poly1305::new((&creator_keys.reply_key).into());
    let nonce = [0u8; 12];
    let splain = scipher
        .decrypt(
            (&nonce).into(),
            Payload {
                msg: &srecs[0],
                aad: &creator_keys.h,
            },
        )
        .expect("decrypt short reply");
    assert_eq!(&splain[0..2], &[0, 0]);
    assert_eq!(splain[SHORT_RESPONSE_RECORD_RET_OFFSET], BUILD_RET_SUCCESS);
    assert_ne!(
        &splain[2..48],
        &short_req[2..48],
        "short reply padding must not retain incoming request header/sepk"
    );
}

/// Proposal 168: the `m`, `r`, and `l` (inbound gateway only) request options and the
/// `b` response option survive a round trip in both long (528-byte) and short
/// (218-byte) records; the code enforces `m <= r <= l` with positive integers, ignores
/// `l` on non-gateway hops, and omits `b` on rejected replies.
#[test]
fn prop168_long_and_short_bandwidth_options_roundtrip_and_validate() {
    // First, the tests check the ordering and positivity invariants.
    let ok_ibgw = TunnelBandwidthRequest {
        min_kbps: Some(20),
        req_kbps: Some(50),
        limit_kbps: Some(100),
    };
    assert!(ok_ibgw.validate(true).is_ok());

    // A minimum above the requested rate is rejected.
    assert!(TunnelBandwidthRequest {
        min_kbps: Some(60),
        req_kbps: Some(50),
        limit_kbps: None,
    }
    .validate(false)
    .is_err());
    // A requested rate above the limit is rejected on the inbound gateway.
    assert!(TunnelBandwidthRequest {
        min_kbps: Some(20),
        req_kbps: Some(80),
        limit_kbps: Some(60),
    }
    .validate(true)
    .is_err());
    // A minimum above the limit is rejected on the inbound gateway.
    assert!(TunnelBandwidthRequest {
        min_kbps: Some(70),
        req_kbps: None,
        limit_kbps: Some(60),
    }
    .validate(true)
    .is_err());
    // A zero value is rejected outright.
    assert!(TunnelBandwidthRequest {
        min_kbps: Some(0),
        req_kbps: None,
        limit_kbps: None,
    }
    .validate(false)
    .is_err());

    // The `l` option is neither written nor read on non-gateway hops.
    let encoded_non_gw = ok_ibgw.encode_mapping(false, 98).unwrap();
    let decoded_non_gw = TunnelBandwidthRequest::decode_mapping(&encoded_non_gw, false).unwrap();
    assert_eq!(decoded_non_gw.min_kbps, Some(20));
    assert_eq!(decoded_non_gw.req_kbps, Some(50));
    assert_eq!(decoded_non_gw.limit_kbps, None);

    // Even when a sender writes `l` in a non-gateway mapping, the decoder ignores it.
    let encoded_gw = ok_ibgw.encode_mapping(true, 98).unwrap();
    let decoded_as_non_gw = TunnelBandwidthRequest::decode_mapping(&encoded_gw, false).unwrap();
    assert_eq!(decoded_as_non_gw.limit_kbps, None);

    // A malformed mapping or a non-integer value fails to decode.
    let bad_val = encode_build_options_mapping(&[("m", "abc")], 64).unwrap();
    assert!(TunnelBandwidthRequest::decode_mapping(&bad_val, false).is_err());
    let truncated = [0x00u8, 0x20, 0x01, b'm'];
    assert!(TunnelBandwidthRequest::decode_mapping(&truncated, false).is_err());

    // Second, a full long-record (528-byte) encrypted round trip carries `m`, `r`, and
    // `l` and returns `b`.
    let mut rng = rand::rng();
    let (gw_hop, gw_sk) = sample_hop(0x21, 0, true, false);
    let enc_long =
        encrypt_request_record_with_options(&gw_hop, 0x5555, 200, ok_ibgw, &mut rng);
    let (clear_long, state_long) = decrypt_request_record(&enc_long.record, &gw_sk).unwrap();
    assert_eq!(clear_long.bandwidth_request().unwrap(), ok_ibgw);

    let mut long_recs = [enc_long.record];
    create_build_response_with_options(
        &mut long_recs,
        1,
        0,
        &state_long,
        &clear_long.reply_key,
        &clear_long.reply_iv,
        BUILD_RET_SUCCESS,
        Some(45),
    );
    let long_replies =
        process_build_response_with_options(&mut long_recs, 1, &[0], &[enc_long]).unwrap();
    assert_eq!(long_replies[0].ret, BUILD_RET_SUCCESS);
    assert_eq!(long_replies[0].avail_bw_kbps, Some(45));

    // Third, a full short-record (218-byte) encrypted round trip carries `m`, `r`, and
    // `l` and returns `b`.
    let (short_rec, creator_keys) =
        encrypt_short_request_record_with_options(&gw_hop, 0x6666, 200, ok_ibgw, &mut rng);
    let (clear_short, hop_keys) = decrypt_short_request_record(&short_rec, &gw_sk).unwrap();
    assert_eq!(clear_short.bandwidth_request().unwrap(), ok_ibgw);

    let mut short_recs = [short_rec];
    short_reply_transform_with_options(
        &mut short_recs,
        0,
        &hop_keys,
        BUILD_RET_SUCCESS,
        Some(40),
    );
    let short_replies =
        process_short_build_response_with_options(&mut short_recs, 1, &[0], &[creator_keys])
            .unwrap();
    assert_eq!(short_replies[0].ret, BUILD_RET_SUCCESS);
    assert_eq!(short_replies[0].avail_bw_kbps, Some(40));

    // Fourth, a rejected reply must not advertise `b`.
    let (short_rec2, creator_keys2) =
        encrypt_short_request_record_with_options(&gw_hop, 0x7777, 200, ok_ibgw, &mut rng);
    let (_, hop_keys2) = decrypt_short_request_record(&short_rec2, &gw_sk).unwrap();
    let mut short_recs2 = [short_rec2];
    short_reply_transform_with_options(
        &mut short_recs2,
        0,
        &hop_keys2,
        BUILD_RET_REJECTED,
        Some(40),
    );
    let short_replies2 =
        process_short_build_response_with_options(&mut short_recs2, 1, &[0], &[creator_keys2])
            .unwrap();
    assert_eq!(short_replies2[0].ret, BUILD_RET_REJECTED);
    assert_eq!(short_replies2[0].avail_bw_kbps, None);
}
