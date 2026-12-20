use super::*;

/// This is a small independent reconstruction of the KDF wiring, built
/// directly on the `hkdf` crate, so that the labels and the slicing of each
/// output can be checked against a second hand rather than against the code
/// under test alone.
fn hkdf_ref(salt: &[u8], ikm: &[u8], info: &[u8], n: usize) -> Vec<u8> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut out = vec![0u8; n];
    hk.expand(info, &mut out).unwrap();
    out
}

#[test]
fn dh_initialize_matches_spec_labels() {
    let root = [0x11u8; 32];
    let k = [0x22u8; 32];
    let r = dh_initialize(&root, &k);

    // The entire KDF chain is recomputed independently here, through to the first
    // tag and the first message key, so the values returned by the library can
    // be compared against a separate derivation.
    let kd = hkdf_ref(&root, &k, b"KDFDHRatchetStep", 64);
    assert_eq!(&r.next_root_key[..], &kd[..32]);
    let kd2 = hkdf_ref(&kd[32..], &[], b"TagAndKeyGenKeys", 64);

    let st = hkdf_ref(&kd2[..32], &[], b"STInitialization", 64);
    let tg = hkdf_ref(&st[..32], &st[32..], b"SessionTagKeyGen", 64);
    let kk = hkdf_ref(&kd2[32..], &[], b"SymmetricRatchet", 64);

    let mut s =
        OutboundSession::new(kd2[..32].try_into().unwrap(), kd2[32..].try_into().unwrap());
    let (tag, key, n) = s.next().unwrap();
    assert_eq!(n, 0);
    assert_eq!(tag, <[u8; 8]>::try_from(&tg[32..40]).unwrap());
    assert_eq!(key, <[u8; 32]>::try_from(&kk[32..64]).unwrap());

    // The chains carried by the result of `dh_initialize` are expected to emit
    // the same sequence as the freshly opened outbound session.
    let mut t2 = r.tag_chain.clone();
    assert_eq!(t2.next_tag().unwrap().0, tag);
}

#[test]
fn chains_are_deterministic() {
    let ck = [0x33u8; 32];
    let mut a = TagChain::new(ck);
    let mut b = TagChain::new(ck);
    for n in 0..16u32 {
        let (ta, na) = a.next_tag().unwrap();
        let (tb, nb) = b.next_tag().unwrap();
        assert_eq!(ta, tb);
        assert_eq!(na, nb);
        assert_eq!(na, n);
    }
    let mut ka = KeyChain::new(ck);
    let mut kb = KeyChain::new(ck);
    for _ in 0..16 {
        assert_eq!(ka.next_key().unwrap(), kb.next_key().unwrap());
    }
    // Two chains opened from different keys should not settle on the same first
    // tag, however quietly they begin.
    let (t1, _) = TagChain::new([0x34u8; 32]).next_tag().unwrap();
    let (t2, _) = TagChain::new([0x35u8; 32]).next_tag().unwrap();
    assert_ne!(t1, t2);
}

#[test]
fn es_round_trip_in_and_out_of_order() {
    let root = [0x44u8; 32];
    let k = [0x55u8; 32];
    let init = dh_initialize(&root, &k);
    let mut sender = init.outbound();
    let mut receiver = init.inbound(8);

    let msgs: Vec<Vec<u8>> = (0..5)
        .map(|i| format!("message {i}").into_bytes())
        .collect();
    let wire: Vec<Vec<u8>> = msgs.iter().map(|m| sender.encrypt_es(m).unwrap()).collect();

    // Delivery arrives out of order, in the sequence 3, 0, 4, 1, 2, to show
    // that each message still finds its own tag and key.
    for i in [3usize, 0, 4, 1, 2] {
        let pt = receiver.decrypt_es(&wire[i]).unwrap();
        assert_eq!(pt, msgs[i]);
    }
}

#[test]
fn tag_window_grows_with_the_authenticated_index() {
    let init = dh_initialize(&[0x88u8; 32], &[0x99u8; 32]);
    let mut sender = init.outbound();
    let mut receiver = init.inbound(8);
    assert_eq!(receiver.lookahead(), 8);

    // Four hundred messages are sealed in advance, while the receiver has opened
    // with only the eight tags of indices 0 through 7.
    let wire: Vec<Vec<u8>> = (0..400).map(|_| sender.encrypt_es(b"x").unwrap()).collect();
    // The window grows from the count of authenticated messages rather than from
    // where within the window they happen to land: `32 + 2 * received` tags, held
    // at the cap.
    receiver.decrypt_es(&wire[0]).unwrap();
    assert_eq!(receiver.lookahead(), 34);
    receiver.decrypt_es(&wire[1]).unwrap();
    assert_eq!(receiver.lookahead(), 36);
    for (i, w) in wire.iter().enumerate().take(160).skip(2) {
        assert_eq!(receiver.decrypt_es(w).unwrap(), b"x", "index {i}");
    }
    assert_eq!(receiver.lookahead(), MAX_LOOKAHEAD);
    // Once the cap has been reached, further traffic adds nothing to the window's
    // width.
    receiver.decrypt_es(&wire[200]).unwrap();
    assert_eq!(receiver.lookahead(), MAX_LOOKAHEAD);
}

/// A burst loss must not kill the receive direction. When the window was pinned at
/// 32 tags, losing 33 packets in a row left every later message answering "unknown
/// session tag" until the session had to be created anew.
#[test]
fn a_burst_loss_of_eighty_messages_does_not_kill_the_receive_window() {
    let init = dh_initialize(&[0xC1u8; 32], &[0xD2u8; 32]);
    let mut sender = init.outbound();
    let mut receiver = init.inbound(RECV_LOOKAHEAD_BASE);
    let payload = b"burst".to_vec();
    let wire: Vec<Vec<u8>> = (0..400)
        .map(|_| sender.encrypt_es(&payload).unwrap())
        .collect();

    // The first 150 messages arrive in order, long enough for the window to reach
    // its cap.
    for w in wire.iter().take(150) {
        assert_eq!(receiver.decrypt_es(w).unwrap(), payload);
    }
    assert_eq!(receiver.lookahead(), MAX_LOOKAHEAD);

    // Eighty consecutive messages, indices 150 through 229, are lost; the next
    // message in order is still decrypted on the same session, as though the gap
    // had merely been a pause.
    assert_eq!(receiver.decrypt_es(&wire[230]).unwrap(), payload);

    // The last of those lost messages, index 229, is still recoverable inside the
    // retained span, and the stream then continues in order as though nothing
    // had been missing.
    assert_eq!(receiver.decrypt_es(&wire[229]).unwrap(), payload);
    for w in wire.iter().take(260).skip(231) {
        assert_eq!(receiver.decrypt_es(w).unwrap(), payload);
    }
}

#[test]
fn es_rejects_unknown_tags_replays_and_tampering() {
    let init = dh_initialize(&[0x66u8; 32], &[0x77u8; 32]);
    let mut sender = init.outbound();
    let mut receiver = init.inbound(8);

    let mut wire = sender.encrypt_es(b"hello").unwrap();
    // Flipping a single bit in the ciphertext makes the AEAD check fail.
    let mut bad = wire.clone();
    *bad.last_mut().unwrap() ^= 0x01;
    assert!(receiver.decrypt_es(&bad).is_err());
    // The untouched message still decrypts, because the failed attempt did not
    // consume its tag.
    assert_eq!(receiver.decrypt_es(&wire).unwrap(), b"hello");
    // A second presentation of the same message is rejected: the tag was
    // consumed by the successful decryption.
    assert!(receiver.decrypt_es(&wire).is_err());
    // Altering the tag produces a tag the window has never held, and it is
    // rejected in turn.
    wire[0] ^= 0xAA;
    assert!(receiver.decrypt_es(&wire).is_err());
}

/// Gaps, out-of-order arrival, and duplicates are all asked of the same
/// session: the key ratchet moves only forward, and the keys skipped on the
/// way to a distant index wait in the cache until their messages arrive.
#[test]
fn es_keys_handle_gaps_reordering_and_duplicates() {
    let init = dh_initialize(&[0x1Au8; 32], &[0x2Bu8; 32]);
    let mut sender = init.outbound();
    let mut receiver = init.inbound(64);
    let msgs: Vec<Vec<u8>> = (0..40).map(|i| format!("m{i}").into_bytes()).collect();
    let wire: Vec<Vec<u8>> = msgs
        .iter()
        .map(|m| sender.encrypt_es(m).unwrap())
        .collect();

    // The indices first move forward with gaps, then turn back to gather the ones
    // that were skipped.
    for i in [0usize, 5, 6, 2, 3, 1, 4] {
        assert_eq!(receiver.decrypt_es(&wire[i]).unwrap(), msgs[i]);
    }
    // Presenting a tag a second time is rejected and leaves the state as it was.
    assert!(receiver.decrypt_es(&wire[3]).is_err());
    assert_eq!(receiver.decrypt_es(&wire[7]).unwrap(), msgs[7]);
    // The remaining tail is then delivered in reverse order, from index 39 down
    // to 8.
    for i in (8..40).rev() {
        assert_eq!(receiver.decrypt_es(&wire[i]).unwrap(), msgs[i]);
    }
    // Every tag has now been consumed exactly once, so nothing remains that could
    // be replayed.
    assert!(receiver.decrypt_es(&wire[39]).is_err());
}

/// A forged packet that happens to carry an in-window tag must consume neither
/// the tag nor the key already derived for it: the genuine packet beneath the
/// same tag, together with the keys passed over on the way to that index,
/// must all still decrypt.
#[test]
fn forged_packet_with_a_valid_tag_burns_no_keys() {
    let init = dh_initialize(&[0x3Cu8; 32], &[0x4Du8; 32]);
    let mut sender = init.outbound();
    let mut receiver = init.inbound(16);
    let msgs: Vec<Vec<u8>> = (0..12).map(|i| format!("m{i}").into_bytes()).collect();
    let wire: Vec<Vec<u8>> = msgs
        .iter()
        .map(|m| sender.encrypt_es(m).unwrap())
        .collect();

    // Index 9 arrives first and is corrupted; its tag is known and its key has
    // been derived, but the AEAD check fails, so neither the tag nor any key
    // derived along the way may be dropped.
    let mut bad = wire[9].clone();
    let last = bad.len() - 1;
    bad[last] ^= 0x01;
    assert!(receiver.decrypt_es(&bad).is_err());
    // The genuine message under that same tag still decrypts.
    assert_eq!(receiver.decrypt_es(&wire[9]).unwrap(), msgs[9]);
    // The keys that were derived while skipping ahead to index 9 likewise remain
    // intact for indices 0 through 8, 10, and 11, each decrypting under its own
    // tag.
    for i in [0usize, 1, 2, 3, 4, 5, 6, 7, 8, 10, 11] {
        assert_eq!(receiver.decrypt_es(&wire[i]).unwrap(), msgs[i]);
    }
}

/// This test guards a regression recorded tags skipped during a long lossy stretch
/// once filled the fixed-size window and starved every future tag, so that the
/// clean second half of the stream was rejected even after the losses had stopped.
/// The window must therefore follow the highest authenticated index, not the total
/// number of tags ever generated.
#[test]
fn sparse_losses_do_not_starve_the_tag_window() {
    const HALF: usize = 2048;
    let init = dh_initialize(&[0x7Au8; 32], &[0x8Bu8; 32]);
    let mut sender = init.outbound();
    let mut receiver = init.inbound(8);

    let msgs: Vec<Vec<u8>> = (0..HALF * 2)
        .map(|i| format!("msg-{i}").into_bytes())
        .collect();
    let wire: Vec<Vec<u8>> = msgs
        .iter()
        .map(|m| sender.encrypt_es(m).unwrap())
        .collect();

    // The first half carries 204 modelled losses, one in every tenth message, so
    // no single gap spans more than 10 tags.
    let mut lost = 0usize;
    for (i, w) in wire[..HALF].iter().enumerate() {
        if i % 10 == 9 {
            lost += 1;
            continue;
        }
        assert_eq!(receiver.decrypt_es(w).unwrap(), msgs[i]);
    }
    assert_eq!(lost, 204);
    assert_eq!(HALF - lost, 1844);

    // The second half is clean, and every one of its messages must be accepted on
    // the same tag set, with no need to recreate the session.
    for (i, w) in wire[HALF..].iter().enumerate() {
        let idx = HALF + i;
        assert_eq!(receiver.decrypt_es(w).unwrap(), msgs[idx]);
    }

    // Neither the sparse losses nor the long run may push the window or the key
    // cache past their fixed bounds.
    assert!(
        receiver.window_len() <= MAX_WINDOW_TAGS,
        "window grew to {}",
        receiver.window_len()
    );
    assert!(
        receiver.key_cache.len() <= MAX_WINDOW_TAGS,
        "key cache grew to {}",
        receiver.key_cache.len()
    );
}

/// Messages that arrive late but still lie within `MAX_TAGS_BEHIND` of the
/// frontier can be decrypted; anything older has faded beyond recognition,
/// and a replay is rejected whenever it is offered.
#[test]
fn late_messages_within_the_retained_window_decrypt_but_older_ones_do_not() {
    let init = dh_initialize(&[0x9Cu8; 32], &[0xADu8; 32]);
    let mut sender = init.outbound();
    let mut receiver = init.inbound(32);
    let payload = b"late".to_vec();
    let wire: Vec<Vec<u8>> = (0..600)
        .map(|_| sender.encrypt_es(&payload).unwrap())
        .collect();

    // The receiver advances to index 400 while the ten messages from 390 through
    // 399 are held back.
    for (i, w) in wire.iter().enumerate().take(400) {
        if i >= 390 {
            continue;
        }
        assert_eq!(receiver.decrypt_es(w).unwrap(), payload);
    }
    assert_eq!(receiver.decrypt_es(&wire[400]).unwrap(), payload);

    // Those held-back messages are still within the retained span, so each
    // decrypts when it finally arrives.
    for i in [390usize, 395, 399] {
        assert_eq!(receiver.decrypt_es(&wire[i]).unwrap(), payload);
    }

    // The stream then advances to index 599, with index 450 left behind as
    // another late arrival inside the window.
    for (i, w) in wire.iter().enumerate().take(600).skip(401) {
        if i == 450 {
            continue;
        }
        assert_eq!(receiver.decrypt_es(w).unwrap(), payload);
    }
    assert_eq!(receiver.decrypt_es(&wire[450]).unwrap(), payload);

    // A message that has already been consumed cannot be presented again.
    assert!(receiver.decrypt_es(&wire[500]).is_err());
    // Index 0 has fallen beyond the retained window, and its tag is no longer
    // recognized.
    assert!(receiver.decrypt_es(&wire[0]).is_err());
}

/// Forged ciphertexts that carry valid in-window tags must consume no tag and
/// evict no derived key, and even repeated attempts must not let the window
/// or the key cache grow without bound.
#[test]
fn forged_messages_do_not_grow_window_state() {
    let init = dh_initialize(&[0xBEu8; 32], &[0xCFu8; 32]);
    let mut sender = init.outbound();
    let mut receiver = init.inbound(16);
    let msgs: Vec<Vec<u8>> = (0..64)
        .map(|i| format!("forged-{i}").into_bytes())
        .collect();
    let wire: Vec<Vec<u8>> = msgs
        .iter()
        .map(|m| sender.encrypt_es(m).unwrap())
        .collect();

    for i in 0..10 {
        assert_eq!(receiver.decrypt_es(&wire[i]).unwrap(), msgs[i]);
    }

    // Repeated AEAD failures are attempted against a run of tags held by the
    // current window, enough to show that failure leaves no mark.
    for _ in 0..50 {
        for w in wire.iter().take(26).skip(10) {
            let mut bad = w.clone();
            let last = bad.len() - 1;
            bad[last] ^= 0x01;
            assert!(receiver.decrypt_es(&bad).is_err());
        }
    }
    assert!(receiver.window_len() <= MAX_WINDOW_TAGS);
    assert!(receiver.key_cache.len() <= MAX_WINDOW_TAGS);

    // The genuine messages beneath those same tags still decrypt, each one
    // untouched by the failures that came before.
    for i in 10..26 {
        assert_eq!(receiver.decrypt_es(&wire[i]).unwrap(), msgs[i]);
    }
}

/// The rule records that `key_at` once replayed the whole key chain for every
/// message, costing about 17 seconds for 8192 messages at `opt-level = 3`.
/// Derivation is monotonic now, so the per-message cost must not grow with the tag
/// index.
#[test]
fn sequential_es_decryption_cost_does_not_grow_with_the_index() {
    const N: usize = 8192;
    const BLOCK: usize = 256;
    let init = dh_initialize(&[0x5Eu8; 32], &[0x6Fu8; 32]);
    let mut sender = init.outbound();
    let mut receiver = init.inbound(8);
    let wire: Vec<Vec<u8>> = (0..N)
        .map(|_| sender.encrypt_es(b"payload").unwrap())
        .collect();

    let t0 = std::time::Instant::now();
    for w in &wire[..BLOCK] {
        receiver.decrypt_es(w).unwrap();
    }
    let early = t0.elapsed();
    for w in &wire[BLOCK..N - BLOCK] {
        receiver.decrypt_es(w).unwrap();
    }
    let t1 = std::time::Instant::now();
    for w in &wire[N - BLOCK..] {
        receiver.decrypt_es(w).unwrap();
    }
    let late = t1.elapsed();
    assert!(
        late < early * 4 + std::time::Duration::from_millis(50),
        "per-message cost must not grow with the tag index: \
         first {BLOCK} = {early:?}, last {BLOCK} = {late:?}"
    );
}

#[test]
fn tag_set_exhausts_at_65536() {
    // Generating 65536 tags fills the whole set, so the next request must fail.
    let mut chain = TagChain::new([0x88u8; 32]);
    for _ in 0..=MAX_TAG_INDEX {
        chain.next_tag().unwrap();
    }
    assert!(chain.next_tag().is_err());
}

#[test]
fn dh_ratchet_matches_manual_kdf() {
    let root = [0x21u8; 32];
    let shared = [0x42u8; 32];
    let r = dh_ratchet(&root, &shared);

    // The same rotation is computed here explicitly:
    // tagsetKey = HKDF(shared, ZEROLEN, "XDHRatchetTagSet", 32), followed by
    // newTagSet = DH_INITIALIZE(root, tagsetKey).
    let mut tagset_key = [0u8; 32];
    hkdf_out(&shared, &[], b"XDHRatchetTagSet", &mut tagset_key);
    let manual = dh_initialize(&root, &tagset_key);

    assert_eq!(r.next_root_key, manual.next_root_key);
    let mut a = r.outbound();
    let mut b = manual.outbound();
    assert_eq!(a.next().unwrap(), b.next().unwrap());

    // The tag set identifier helpers are exercised at their boundaries, including
    // the checked arithmetic noted.
    assert_eq!(receive_tag_set_id(0, true), Some(1));
    assert_eq!(receive_tag_set_id(1, false), Some(2));
    assert_eq!(receive_tag_set_id(1, true), Some(3));
    assert_eq!(receive_tag_set_id(2, false), Some(4));
    assert_eq!(receive_tag_set_id(32767, true), Some(65535));
    // The doubling of 32768 overflows `u16`, so the value is refused as out of
    // range rather than quietly truncated.
    assert_eq!(receive_tag_set_id(32768, false), None);
    assert_eq!(receive_tag_set_id(32768, true), None);
    assert_eq!(send_tag_set_id(0, 0), Some(1));
    assert_eq!(send_tag_set_id(1, 0), Some(2));
    assert_eq!(send_tag_set_id(1, 1), Some(3));
    assert_eq!(send_tag_set_id(2, 1), Some(4));
    assert_eq!(send_tag_set_id(32767, 32767), Some(65535));
    assert_eq!(send_tag_set_id(32767, 32768), None);
}

#[test]
fn send_ratchet_follows_spec_table() {
    // The tag set progression of the spec section 4a table runs through
    // 1 (0*,0*), 2 (1*,0), 3 (1,1*), 4 (2*,1), 5 (2,2*), 6 (3*,2), and onward.
    let mut send = SendRatchet::new();

    // Tag set 1 opens with a new key at identifier 0.
    assert!(send.prepare_next());
    assert_eq!((send.key_id, send.new_key), (0, true));
    assert!(send.matches_reverse(0));
    assert_eq!(send_tag_set_id(send.key_id, 0), Some(1));

    // Tag set 2 moves to a new key at identifier 1.
    assert!(send.prepare_next());
    assert_eq!((send.key_id, send.new_key), (1, true));
    assert!(send.matches_reverse(0)); // The reverse reply arrives bearing the previous key identifier.
    assert_eq!(send_tag_set_id(send.key_id, 0), Some(2));

    // Tag set 3 reuses key identifier 1, with the receiver generating a new key
    // for its side.
    assert!(!send.prepare_next());
    assert_eq!((send.key_id, send.new_key), (1, false));
    assert!(send.matches_reverse(1));
    assert_eq!(send_tag_set_id(send.key_id, 1), Some(3));

    // Tag set 4 advances to a new key at identifier 2.
    assert!(send.prepare_next());
    assert_eq!((send.key_id, send.new_key), (2, true));
    assert!(send.matches_reverse(1));
    assert_eq!(send_tag_set_id(send.key_id, 1), Some(4));

    // Tag set 5 reuses key identifier 2.
    assert!(!send.prepare_next());
    assert_eq!((send.key_id, send.new_key), (2, false));
    assert!(send.matches_reverse(2));
    assert_eq!(send_tag_set_id(send.key_id, 2), Some(5));

    // Tag set 6 advances to a new key at identifier 3.
    assert!(send.prepare_next());
    assert_eq!((send.key_id, send.new_key), (3, true));
    assert!(send.matches_reverse(2));
    assert_eq!(send_tag_set_id(send.key_id, 2), Some(6));

    // A reverse identifier that matches neither case is rejected.
    assert!(!send.matches_reverse(7));
}

#[test]
fn receive_ratchet_ids_and_duplicates() {
    let mut recv = ReceiveRatchet::new();
    // Tag set 1 receives a forward key at identifier 0 that requests a reverse
    // key in answer.
    assert_eq!(recv.apply_forward(0, true), ForwardKeyOutcome::Applied(1));
    // The same request offered a second time is recognized as a duplicate and
    // ignored.
    assert_eq!(recv.apply_forward(0, true), ForwardKeyOutcome::Duplicate);
    // Tag set 2 receives a forward key at identifier 1 and reuses the existing
    // key rather than generating another.
    assert_eq!(recv.apply_forward(1, false), ForwardKeyOutcome::Applied(2));
    // Tag set 3 receives a forward key that reuses identifier 1 and asks for a
    // reverse key.
    assert_eq!(recv.apply_forward(1, true), ForwardKeyOutcome::Applied(3));
    // Tag set 4 receives a forward key at identifier 2 and reuses the existing
    // key.
    assert_eq!(recv.apply_forward(2, false), ForwardKeyOutcome::Applied(4));
    // Tag set 5 receives a forward key that reuses identifier 2 and asks for a
    // reverse key.
    assert_eq!(recv.apply_forward(2, true), ForwardKeyOutcome::Applied(5));
    // A replayed older identifier and a skipped identifier are both rejected
    // without changing the stored state, the guard recorded.
    assert_eq!(recv.apply_forward(1, true), ForwardKeyOutcome::Rejected);
    assert_eq!(recv.apply_forward(4, true), ForwardKeyOutcome::Rejected);
    assert_eq!(recv.apply_forward(32768, true), ForwardKeyOutcome::Rejected);
    assert_eq!((recv.key_id, recv.new_key), (2, true));
    // The next identifier in the chain still applies after those refusals.
    assert_eq!(recv.apply_forward(3, true), ForwardKeyOutcome::Applied(7));
}
