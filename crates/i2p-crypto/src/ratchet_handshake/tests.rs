use super::*;
use crate::ratchet::OutboundSession;

/// These known-answer hashes are fixed by the published vectors and must
/// match the values computed by the state initialization exactly.
#[test]
fn protocol_name_hash_kats() {
    let h0 = sha256_two(PROTOCOL_NAME, &[]);
    assert_eq!(
        h0,
        [
            0x4c, 0xaf, 0x11, 0xef, 0x2c, 0x8e, 0x36, 0x56, 0x4c, 0x53, 0xe8, 0x88, 0x85, 0x06,
            0x4d, 0xba, 0xac, 0xbe, 0x00, 0x54, 0xad, 0x17, 0x8f, 0x80, 0x79, 0xa6, 0x46, 0x82,
            0x7e, 0x6e, 0xe4, 0x0c
        ]
    );
    let hh = sha256_two(&h0, &[]);
    assert_eq!(
        hh,
        [
            0x9c, 0xcf, 0x85, 0x2c, 0xc9, 0x3b, 0xb9, 0x50, 0x44, 0x41, 0xe9, 0x50, 0xe0, 0x1d,
            0x52, 0x32, 0x2e, 0x0d, 0x47, 0xad, 0xd1, 0xe9, 0xa5, 0x55, 0xf7, 0x55, 0xb5, 0x69,
            0xae, 0x18, 0x3b, 0x5c
        ]
    );
}

#[test]
fn bound_ns_nsr_es_round_trip() {
    let bob = StaticKeypair::generate();
    let alice = StaticKeypair::generate();
    let ns_payload = b"hello bob, this is alice".to_vec();

    // Alice creates the New Session message from Bob's public key.
    let (ns_msg, mut alice_state) =
        create_new_session(&bob.public, Some(&alice), &ns_payload).unwrap();
    assert_eq!(ns_msg.len(), NS_MIN_LEN + ns_payload.len());

    // Bob parses the New Session with his static secret.
    let parsed = parse_new_session(&bob.secret, &ns_msg).unwrap();
    assert_eq!(parsed.apk, Some(alice.public));
    assert_eq!(parsed.payload, ns_payload);

    // Bob answers with a New Session Reply carrying his own payload.
    let nsr_payload = b"hi alice!".to_vec();
    let reply = create_new_session_reply(&parsed, &nsr_payload).unwrap();
    assert_eq!(reply.message.len(), NSR_MIN_LEN + nsr_payload.len());

    // Alice processes the reply and receives the payload and ratchets.
    let (got, est) = handle_new_session_reply(&mut alice_state, &reply.message).unwrap();
    assert_eq!(got, nsr_payload);
    assert_eq!(
        alice_state.nsr_tags_remaining(),
        NSR_TAGSET_TAGS as usize - 1
    );
    alice_state.ensure_nsr_tags(NSR_TAGSET_TAGS as usize);
    assert_eq!(alice_state.nsr_tags_remaining(), NSR_TAGSET_TAGS as usize);

    // The established ratchets must agree in both directions. From Bob to
    // Alice, Bob's send side meets Alice's receive side.
    let mut bob_out = reply.send.outbound();
    let mut alice_in = est.recv.inbound(32);
    let es1 = bob_out.encrypt_es(b"es from bob").unwrap();
    assert_eq!(alice_in.decrypt_es(&es1).unwrap(), b"es from bob");

    // From Alice to Bob, Alice's send side meets Bob's receive side.
    let mut alice_out = est.send.outbound();
    let mut bob_in = reply.recv.inbound(32);
    let es2 = alice_out.encrypt_es(b"es from alice").unwrap();
    assert_eq!(bob_in.decrypt_es(&es2).unwrap(), b"es from alice");

    // Message numbering opens at index 0 on every new outbound session.
    assert_eq!(
        OutboundSession::new(est.send.tag_ck, est.send.key_ck).next_index(),
        0
    );
}

#[test]
fn unbound_ns_parses_without_static_key() {
    let bob = StaticKeypair::generate();
    let (ns_msg, _alice_state) =
        create_new_session(&bob.public, None, b"raw datagram").unwrap();
    assert_eq!(ns_msg.len(), NS_MIN_LEN + b"raw datagram".len());

    let parsed = parse_new_session(&bob.secret, &ns_msg).unwrap();
    assert!(parsed.apk.is_none());
    assert_eq!(parsed.payload, b"raw datagram");

    // Without Alice's static key no bound session exists, so no reply can be
    // created.
    assert!(create_new_session_reply(&parsed, b"x").is_err());
}

#[test]
fn rejects_tampered_messages() {
    let bob = StaticKeypair::generate();
    let alice = StaticKeypair::generate();
    let (ns_msg, mut alice_state) =
        create_new_session(&bob.public, Some(&alice), b"payload").unwrap();

    // A single flipped bit in the flags and static key section makes its AEAD
    // check fail.
    let mut bad = ns_msg.clone();
    bad[40] ^= 0x01;
    assert!(parse_new_session(&bob.secret, &bad).is_err());
    // A single flipped bit in the payload section likewise fails its AEAD
    // check.
    let mut bad = ns_msg.clone();
    *bad.last_mut().unwrap() ^= 0x01;
    assert!(parse_new_session(&bob.secret, &bad).is_err());
    // Truncating the New Session by one byte causes it to be rejected.
    assert!(parse_new_session(&bob.secret, &ns_msg[..NS_MIN_LEN - 1]).is_err());

    // The untouched message still parses, showing that the rejected attempts
    // left no poison behind.
    let parsed = parse_new_session(&bob.secret, &ns_msg).unwrap();
    let reply = create_new_session_reply(&parsed, b"ok").unwrap();

    // An unknown reply tag is refused, and the correct reply still succeeds
    // afterwards.
    let mut bad = reply.message.clone();
    bad[0] ^= 0xFF;
    assert!(handle_new_session_reply(&mut alice_state, &bad).is_err());
    let (got, _) = handle_new_session_reply(&mut alice_state, &reply.message).unwrap();
    assert_eq!(got, b"ok");

    // Presenting the same reply a second time is rejected, because its tag may
    // be spent only once.
    assert!(handle_new_session_reply(&mut alice_state, &reply.message).is_err());
}

/// A reply carrying a valid tag but a tampered body must not consume that tag: the
/// genuine reply still works, and only after it succeeds is the tag spent.
#[test]
fn nsr_tag_survives_aead_failure_until_success() {
    let bob = StaticKeypair::generate();
    let alice = StaticKeypair::generate();
    let (ns_msg, mut alice_state) =
        create_new_session(&bob.public, Some(&alice), b"payload").unwrap();
    let parsed = parse_new_session(&bob.secret, &ns_msg).unwrap();
    let reply = create_new_session_reply(&parsed, b"ok").unwrap();

    let remaining = alice_state.nsr_tags_remaining();
    let mut bad = reply.message.clone();
    *bad.last_mut().unwrap() ^= 0x01;
    assert!(handle_new_session_reply(&mut alice_state, &bad).is_err());
    assert_eq!(alice_state.nsr_tags_remaining(), remaining);
    assert_eq!(
        handle_new_session_reply(&mut alice_state, &reply.message)
            .unwrap()
            .0,
        b"ok"
    );
    assert_eq!(alice_state.nsr_tags_remaining(), remaining - 1);
    assert!(handle_new_session_reply(&mut alice_state, &reply.message).is_err());
}

#[test]
fn handshake_states_converge() {
    // After the New Session, Alice's state and Bob's parsed state must be
    // identical, sharing the same chain key and hash whether the session is
    // bound or unbound.
    for bound in [false, true] {
        let bob = StaticKeypair::generate();
        let alice = StaticKeypair::generate();
        let (ns_msg, alice_state) =
            create_new_session(&bob.public, if bound { Some(&alice) } else { None }, b"x")
                .unwrap();
        let parsed = parse_new_session(&bob.secret, &ns_msg).unwrap();
        assert_eq!(alice_state.state.ck, parsed.state.ck);
        assert_eq!(alice_state.state.h, parsed.state.h);
        assert_eq!(alice_state.state.key, parsed.state.key);
        assert_eq!(alice_state.state.n, parsed.state.n);
        assert_eq!(alice_state.aepk, parsed.aepk);
    }
}

/// The hybrid sizes follow the published constants: the ML-KEM-768 New
/// Session minimum is 1184 + 112 + 7 = 1303 bytes once a minimal 7-byte
/// DateTime payload is counted, which is 1296 bytes of framing plus that
/// payload, and the ML-KEM-768 New Session Reply minimum is
/// 1088 + 72 + 16 = 1176 bytes.
///
/// Bob re-emits the reply for every outbound message until Alice answers. A
/// fresh ML-KEM encapsulation for each retransmission would derive different
/// session keys, so an Alice who accepted a later reply, as the reply-tag
/// chain look-ahead does when the first reply is lost, would establish a
/// session that Bob does not share; every Existing Session message would
/// then fail with `chachapoly decrypt failed`, as a live run once showed
/// when the handshake was classified, no Existing Session messages arrived,
/// and the echo stalled. All replies must therefore derive the same ratchets
/// as the first.
#[test]
fn hybrid_nsr_retransmissions_keep_the_same_session() {
    let bob = StaticKeypair::generate();
    let alice = StaticKeypair::generate();
    let (ns_msg, mut alice_state) =
        create_new_session_hfs768(&bob.public, &alice, b"hello").unwrap();
    let parsed = parse_new_session_auto(&bob.secret, &ns_msg).unwrap();
    assert!(parsed.pq_ek.is_some(), "hybrid NS");

    let mut resender = NsrResender::new(&parsed).unwrap();
    let first = resender.next_message(b"one").unwrap();
    let second = resender.next_message(b"two").unwrap();
    let third = resender.next_message(b"three").unwrap();

    // Every reply must produce the same session ratchets: the reply tag changes
    // from one message to the next, but the session keys must not.
    assert_eq!(first.send.key_ck, second.send.key_ck);
    assert_eq!(first.send.tag_ck, second.send.tag_ck);
    assert_eq!(first.recv.key_ck, second.recv.key_ck);
    assert_eq!(first.recv.tag_ck, second.recv.tag_ck);
    assert_eq!(first.send.key_ck, third.send.key_ck);
    assert_eq!(first.recv.tag_ck, third.recv.tag_ck);

    // Alice accepts the third reply, as though the first two had been lost, and
    // must come away with a session on which Bob can speak.
    let (got, est) = handle_new_session_reply(&mut alice_state, &third.message).unwrap();
    assert_eq!(got, b"three");
    let mut bob_out = third.send.outbound();
    let mut alice_in = est.recv.inbound(32);
    let es = bob_out.encrypt_es(b"es from bob").unwrap();
    assert_eq!(alice_in.decrypt_es(&es).unwrap(), b"es from bob");
    let mut alice_out = est.send.outbound();
    let mut bob_in = third.recv.inbound(32);
    let es = alice_out.encrypt_es(b"es from alice").unwrap();
    assert_eq!(bob_in.decrypt_es(&es).unwrap(), b"es from alice");
}

#[test]
fn hfs768_size_constants_match_java() {
    assert_eq!(NS_HFS768_MIN_LEN, 1296);
    assert_eq!(NSR_HFS768_MIN_LEN, 1176);
    assert_eq!(
        PROTOCOL_NAME_HFS768,
        b"Noise_IKhfselg2_25519+MLKEM768_ChaChaPoly_SHA256"
    );
}

#[test]
fn hybrid_ns_nsr_es_round_trip() {
    let bob = StaticKeypair::generate();
    let alice = StaticKeypair::generate();
    let ns_payload = b"hybrid hello from alice".to_vec();

    // Alice sends the hybrid New Session.
    let (ns_msg, mut alice_state) =
        create_new_session_hfs768(&bob.public, &alice, &ns_payload).unwrap();
    assert_eq!(ns_msg.len(), NS_HFS768_MIN_LEN + ns_payload.len());

    // Bob's automatic parser recognizes the hybrid form and extracts the
    // encapsulation key.
    let parsed = parse_new_session_auto(&bob.secret, &ns_msg).unwrap();
    assert_eq!(parsed.apk, Some(alice.public));
    assert_eq!(parsed.payload, ns_payload);
    let (variant, ek) = parsed.pq_ek.as_ref().expect("hybrid EK recorded");
    assert_eq!(*variant, RatchetPqVariant::MlKem768);
    assert_eq!(ek.len(), pqc::MLKEM768_EK_SIZE);

    // Alice's state after the New Session matches Bob's state after parsing it.
    assert_eq!(alice_state.state.ck, parsed.state.ck);
    assert_eq!(alice_state.state.h, parsed.state.h);

    // Bob builds the hybrid New Session Reply.
    let nsr_payload = b"hybrid hi back".to_vec();
    let reply = create_new_session_reply(&parsed, &nsr_payload).unwrap();
    assert_eq!(reply.message.len(), NSR_HFS768_MIN_LEN + nsr_payload.len());

    // Alice processes the hybrid reply and recovers its payload and ratchets.
    let (got, est) = handle_new_session_reply(&mut alice_state, &reply.message).unwrap();
    assert_eq!(got, nsr_payload);

    // The established ratchets must agree in both directions, as before.
    let mut bob_out = reply.send.outbound();
    let mut alice_in = est.recv.inbound(32);
    let es1 = bob_out.encrypt_es(b"es from bob").unwrap();
    assert_eq!(alice_in.decrypt_es(&es1).unwrap(), b"es from bob");

    let mut alice_out = est.send.outbound();
    let mut bob_in = reply.recv.inbound(32);
    let es2 = alice_out.encrypt_es(b"es from alice").unwrap();
    assert_eq!(bob_in.decrypt_es(&es2).unwrap(), b"es from alice");
}

#[test]
fn auto_parse_handles_both_forms() {
    let bob = StaticKeypair::generate();
    let alice = StaticKeypair::generate();

    // A short classical New Session is parsed as classical.
    let (ns, _) = create_new_session(&bob.public, Some(&alice), b"classic").unwrap();
    let parsed = parse_new_session_auto(&bob.secret, &ns).unwrap();
    assert_eq!(parsed.payload, b"classic");
    assert!(parsed.pq_ek.is_none());

    // A long classical New Session, larger than the hybrid minimum, still parses
    // as classical: the hybrid attempt fails on the EK section MAC and the
    // parser falls back.
    let big = vec![0xAB; NS_HFS768_MIN_LEN];
    let (ns, _) = create_new_session(&bob.public, Some(&alice), &big).unwrap();
    assert!(ns.len() > NS_HFS768_MIN_LEN);
    let parsed = parse_new_session_auto(&bob.secret, &ns).unwrap();
    assert_eq!(parsed.payload, big);
    assert!(parsed.pq_ek.is_none());

    // A hybrid New Session is parsed in its hybrid form.
    let (ns, _) = create_new_session_hfs768(&bob.public, &alice, b"hybrid").unwrap();
    let parsed = parse_new_session_auto(&bob.secret, &ns).unwrap();
    assert_eq!(parsed.payload, b"hybrid");
    assert!(parsed.pq_ek.is_some());

    // The classical-only parser must refuse a hybrid New Session.
    assert!(parse_new_session(&bob.secret, &ns).is_err());

    // A tampered hybrid EK section fails authentication, and a truncated hybrid
    // message is rejected outright.
    let (ns, _) = create_new_session_hfs768(&bob.public, &alice, b"x").unwrap();
    let mut bad = ns.clone();
    bad[32] ^= 1;
    assert!(parse_new_session_hfs768(&bob.secret, &bad).is_err());
    assert!(parse_new_session_hfs768(&bob.secret, &ns[..NS_HFS768_MIN_LEN - 1]).is_err());
}

#[test]
fn handshake_state_zeroizes_and_rejects_exhausted_nonce() {
    let mut state = init_noise_ik_state(&[0x42; 32]);
    state.mix_key(&[0x55; 32]);
    state.n = u64::MAX;
    assert!(state.encrypt(b"msg").is_err());
    assert!(state.decrypt(&[0u8; 16]).is_err());

    state.zeroize();
    assert_eq!(state.ck, [0u8; 32]);
    assert_eq!(state.key, [0u8; 32]);
    assert_eq!(state.h, [0u8; 32]);
    assert_eq!(state.n, 0);
}

#[test]
fn proposal_169_all_mlkem_variants_handshake_and_auto_parse() {
    let bob = StaticKeypair::generate();
    let alice = StaticKeypair::generate();

    let cases = [
        (RatchetPqVariant::MlKem512, 5u16, 912usize, 856usize),
        (RatchetPqVariant::MlKem768, 6u16, 1296usize, 1176usize),
        (RatchetPqVariant::MlKem1024, 7u16, 1680usize, 1656usize),
    ];

    for (variant, code, expected_ns_min, expected_nsr_min) in cases {
        assert_eq!(variant.crypto_type(), code);
        assert_eq!(RatchetPqVariant::from_crypto_type(code), Some(variant));
        assert_eq!(variant.ns_min_len(), expected_ns_min);
        assert_eq!(variant.nsr_min_len(), expected_nsr_min);

        let ns_payload = b"hello-pq-ratchet";
        let (ns_msg, mut alice_state) =
            create_new_session_hfs(variant, &bob.public, &alice, ns_payload).unwrap();
        assert_eq!(ns_msg.len(), expected_ns_min + ns_payload.len());
        assert_eq!(alice_state.pq_variant(), Some(variant));
        assert_eq!(alice_state.min_reply_len(), expected_nsr_min);

        // Automatic parsing identifies the exact variant without ambiguity.
        let parsed = parse_new_session_auto(&bob.secret, &ns_msg).unwrap();
        assert_eq!(parsed.pq_variant(), Some(variant));
        assert_eq!(parsed.payload, ns_payload);
        assert_eq!(parsed.apk, Some(alice.public));

        // A parser for any other variant refuses the message.
        for other in [
            RatchetPqVariant::MlKem512,
            RatchetPqVariant::MlKem768,
            RatchetPqVariant::MlKem1024,
        ] {
            if other != variant {
                assert!(parse_new_session_hfs(other, &bob.secret, &ns_msg).is_err());
            }
        }

        // Bob emits an NSR and then a retransmission under the next reply tag; both
        // derive the same session keys when Alice accepts the second one.
        let mut resender = NsrResender::new(&parsed).unwrap();
        let nsr1 = resender.next_message(b"reply-1").unwrap();
        let nsr2 = resender.next_message(b"reply-2").unwrap();
        assert_eq!(nsr1.message.len(), expected_nsr_min + b"reply-1".len());
        assert_eq!(nsr2.message.len(), expected_nsr_min + b"reply-2".len());

        let (reply_pt, mut est) = handle_new_session_reply(&mut alice_state, &nsr2.message).unwrap();
        assert_eq!(reply_pt, b"reply-2");

        // The established ratchets line up in both directions: the Alice-to-Bob and
        // Bob-to-Alice tag chains produce the same next tag on each side.
        let mut bob_recv = nsr1.recv;
        let mut bob_send = nsr1.send;
        assert_eq!(
            est.send.tag_chain.next_tag().unwrap(),
            bob_recv.tag_chain.next_tag().unwrap()
        );
        assert_eq!(
            est.recv.tag_chain.next_tag().unwrap(),
            bob_send.tag_chain.next_tag().unwrap()
        );
    }
}
