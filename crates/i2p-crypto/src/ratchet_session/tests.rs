#[allow(unused_imports)]
use super::*;

mod core_tests {
    use super::*;
    use crate::ratchet_handshake::{
        create_new_session, create_new_session_reply, handle_new_session_reply, parse_new_session,
        StaticKeypair,
    };

    /// Completes the handshake and hands back both sides' sessions.
    fn handshake() -> (RatchetSession, RatchetSession) {
        let bob = StaticKeypair::generate();
        let alice = StaticKeypair::generate();
        let (ns_msg, mut alice_state) =
            create_new_session(&bob.public, Some(&alice), b"ns payload").unwrap();
        let parsed = parse_new_session(&bob.secret, &ns_msg).unwrap();
        let reply = create_new_session_reply(&parsed, b"nsr payload").unwrap();
        let (_nsr_payload, est) =
            handle_new_session_reply(&mut alice_state, &reply.message).unwrap();
        (
            RatchetSession::from_initiator(est),
            RatchetSession::from_responder(reply),
        )
    }

    /// Every decrypt is timed and placed in a bucket chosen by the ES index of the
    /// message, and a failed attempt is counted as a failure; the resource block
    /// needs both numbers to answer whether the walk along the chain shows up in
    /// the cost of an ordinary packet.
    #[test]
    fn decrypt_cost_is_recorded_per_index_bucket() {
        let _diag = i2p_metrics::diag::test_support::DiagScopeGuard::enable_group(
            i2p_metrics::DiagGroup::Crypto,
        );
        let m = &i2p_metrics::METRICS;
        let before = m.ecies_decrypt.snapshot();
        let before_bucket = m.ecies_by_index[0].snapshot().count;
        let (mut alice, mut bob) = handshake();
        let msg = alice.encrypt(&[PayloadBlock::DateTime(7)]).unwrap();
        bob.decrypt(&msg).unwrap();
        // Because the counters live for the whole process and cargo runs the
        // other tests alongside this one, the assertion asks only that the
        // totals never shrink: this sample promises at least one increment,
        // and a neighbour's increment merely adds to the evidence.
        let after = m.ecies_decrypt.snapshot();
        assert!(after.count > before.count, "the decrypt is counted");
        assert!(after.total_us > before.total_us, "the decrypt is timed");
        assert!(
            m.ecies_by_index[0].snapshot().count > before_bucket,
            "the first message lands in the lowest index bucket"
        );

        let failures_before = m.ecies_decrypt_failures.get();
        assert!(bob.decrypt(&[0u8; 64]).is_err());
        assert!(m.ecies_decrypt_failures.get() > failures_before);
    }

    #[test]
    fn existing_session_round_trip_with_blocks() {
        let (mut alice, mut bob) = handshake();
        assert_eq!(alice.send_tag_set_id(), 0);
        assert_eq!(bob.recv_tag_set_id(), 0);

        let msg = alice
            .encrypt(&[
                PayloadBlock::DateTime(1234),
                PayloadBlock::GarlicClove(vec![1, 2, 3]),
                random_padding(),
            ])
            .unwrap();
        let blocks = bob.decrypt(&msg).unwrap();
        assert!(matches!(blocks[0], PayloadBlock::DateTime(1234)));
        assert!(matches!(&blocks[1], PayloadBlock::GarlicClove(d) if d == &[1, 2, 3]));
        assert!(matches!(blocks[2], PayloadBlock::Padding(_)));

        // The same exchange is now tried in the opposite direction.
        let msg = bob
            .encrypt(&[PayloadBlock::Ack(vec![(0, 0)]), random_padding()])
            .unwrap();
        let blocks = alice.decrypt(&msg).unwrap();
        assert!(matches!(&blocks[0], PayloadBlock::Ack(a) if a == &[(0, 0)]));
    }

    #[test]
    fn ack_request_and_ack_round_trip() {
        let (mut alice, mut bob) = handshake();

        // A warm-up message goes first, because message ID 0 is reserved to
        // mean "none" in Ack tracking and therefore cannot carry an Ack
        // request.
        let msg = alice
            .encrypt(&[PayloadBlock::GarlicClove(vec![1])])
            .unwrap();
        let blocks = bob.decrypt(&msg).unwrap();
        assert!(!blocks
            .iter()
            .any(|b| matches!(b, PayloadBlock::AckRequest(_))));

        // The second message carries an Ack request; as the wire ordering
        // requires, that block is placed before the garlic clove.
        let msg = alice
            .encrypt(&[PayloadBlock::GarlicClove(vec![2])])
            .unwrap();
        let blocks = bob.decrypt(&msg).unwrap();
        let req_pos = blocks
            .iter()
            .position(|b| matches!(b, PayloadBlock::AckRequest(_)))
            .expect("ack request attached");
        let clove_pos = blocks
            .iter()
            .position(|b| matches!(b, PayloadBlock::GarlicClove(_)))
            .unwrap();
        assert!(req_pos < clove_pos, "ack request precedes the clove");
        // The message ID of Alice's second message is formed from tag set 0
        // and index 1: (tag set 0 << 16) | 1.
        assert_eq!(alice.ack_request_pending(), Some(1));

        // Bob's next message acknowledges exactly that message, with the Ack
        // pair placed after the clove, and Alice's request is confirmed.
        let reply = bob.encrypt(&[PayloadBlock::GarlicClove(vec![3])]).unwrap();
        let blocks = alice.decrypt(&reply).unwrap();
        let ack_pos = blocks
            .iter()
            .position(|b| matches!(b, PayloadBlock::Ack(_)))
            .expect("ack attached");
        let clove_pos = blocks
            .iter()
            .position(|b| matches!(b, PayloadBlock::GarlicClove(_)))
            .unwrap();
        assert!(ack_pos > clove_pos, "ack follows the clove");
        assert!(matches!(&blocks[ack_pos], PayloadBlock::Ack(pairs) if pairs == &[(0u16, 1u16)]));
        assert_eq!(alice.ack_request_pending(), None);
        assert_eq!(alice.last_confirmed_msg_id(), Some(1));

        // An Ack is one-shot: Bob's following message carries no Ack block.
        let follow_up = bob.encrypt(&[PayloadBlock::GarlicClove(vec![4])]).unwrap();
        let blocks = alice.decrypt(&follow_up).unwrap();
        assert!(!blocks.iter().any(|b| matches!(b, PayloadBlock::Ack(_))));
    }

    #[test]
    fn full_dh_ratchet_exchange() {
        let (mut alice, mut bob) = handshake();

        // Alice begins a ratchet, which in ordinary traffic would be
        // triggered as the tag set nears exhaustion.
        alice.start_ratchet();
        assert!(alice.ratcheting());

        // The forward key block now rides along with her next message.
        let msg = alice
            .encrypt(&[PayloadBlock::GarlicClove(vec![9])])
            .unwrap();
        let blocks = bob.decrypt(&msg).unwrap();
        assert!(blocks
            .iter()
            .any(|b| matches!(b, PayloadBlock::NextKey(nk) if !nk.reverse && nk.key.is_some())));
        assert_eq!(bob.recv_tag_set_id(), 1);
        assert!(bob.ratcheting()); // Bob now owes a reverse key.

        // Bob's next message carries the reverse key in reply.
        let msg = bob.encrypt(&[PayloadBlock::GarlicClove(vec![8])]).unwrap();
        let blocks = alice.decrypt(&msg).unwrap();
        assert!(blocks
            .iter()
            .any(|b| matches!(b, PayloadBlock::NextKey(nk) if nk.reverse && nk.key.is_some())));
        assert_eq!(alice.send_tag_set_id(), 1);
        assert!(!alice.ratcheting());

        // The new tag set from Alice to Bob, with ID 1, is now live on both
        // sides.
        let msg = alice.encrypt(&[PayloadBlock::DateTime(7)]).unwrap();
        let blocks = bob.decrypt(&msg).unwrap();
        assert!(matches!(blocks[0], PayloadBlock::DateTime(7)));
    }

    #[test]
    fn old_tag_set_still_accepted_after_rekey() {
        let (mut alice, mut bob) = handshake();

        alice.start_ratchet();
        let msg = alice.encrypt(&[PayloadBlock::DateTime(1)]).unwrap();
        bob.decrypt(&msg).unwrap();
        assert_eq!(bob.recv_tag_set_id(), 1);

        // Alice has not yet processed the reverse key, so she still sends on
        // tag set 0; Bob must accept both tag sets while the old one remains
        // active.
        let old_msg = alice.encrypt(&[PayloadBlock::DateTime(2)]).unwrap();
        let blocks = bob.decrypt(&old_msg).unwrap();
        assert!(matches!(blocks[0], PayloadBlock::DateTime(2)));

        // The exchange is finished, and the new tag set is checked once more.
        let msg = bob.encrypt(&[PayloadBlock::DateTime(3)]).unwrap();
        alice.decrypt(&msg).unwrap();
        assert_eq!(alice.send_tag_set_id(), 1);
        let msg = alice.encrypt(&[PayloadBlock::DateTime(4)]).unwrap();
        let blocks = bob.decrypt(&msg).unwrap();
        assert!(matches!(blocks[0], PayloadBlock::DateTime(4)));
    }

    /// The previous tag set must keep serving messages that arrive late. `decrypt`
    /// used to `swap_remove` the entire old set on the **first** late arrival, so
    /// every other packet still in flight on the old tag set became undecryptable.
    #[test]
    fn old_tag_set_keeps_serving_late_messages_after_the_rekey() {
        let (mut alice, mut bob) = handshake();

        alice.start_ratchet();
        let first = alice.encrypt(&[PayloadBlock::DateTime(1)]).unwrap();
        bob.decrypt(&first).unwrap();
        assert_eq!(bob.recv_tag_set_id(), 1);

        // Alice has not yet seen the reverse key, so both messages go out on
        // tag set 0.
        let late1 = alice.encrypt(&[PayloadBlock::DateTime(2)]).unwrap();
        let late2 = alice.encrypt(&[PayloadBlock::DateTime(3)]).unwrap();

        // The NextKey exchange is completed and a packet is delivered on the
        // new set.
        let reply = bob.encrypt(&[PayloadBlock::DateTime(4)]).unwrap();
        alice.decrypt(&reply).unwrap();
        assert_eq!(alice.send_tag_set_id(), 1);
        let fresh = alice.encrypt(&[PayloadBlock::DateTime(5)]).unwrap();
        bob.decrypt(&fresh).unwrap();

        // Both late messages still decrypt, because the old set has been
        // retained.
        assert!(matches!(bob.decrypt(&late1).unwrap()[0], PayloadBlock::DateTime(2)));
        assert!(matches!(bob.decrypt(&late2).unwrap()[0], PayloadBlock::DateTime(3)));

        // The old set is retired only by the tag-set timeout, never on first
        // use.
        assert!(!bob.old_recv.is_empty());
        bob.tick(now_secs() + PREVIOUS_TAGSET_EXPIRATION_SECS + 1);
        assert!(bob.old_recv.is_empty());
        assert!(bob.old_recv_since.is_none());
        // The current set has not been disturbed.
        let after = alice.encrypt(&[PayloadBlock::DateTime(6)]).unwrap();
        assert!(matches!(bob.decrypt(&after).unwrap()[0], PayloadBlock::DateTime(6)));
    }

    #[test]
    fn duplicate_forward_key_is_ignored() {
        let (_alice, mut bob) = handshake();
        let fwd = NextKey::forward(0, [0x11; 32], true);
        bob.handle_next_key(&fwd).unwrap();
        assert_eq!(bob.recv_tag_set_id(), 1);
        // The same request arrives again; it is a duplicate and changes no
        // state.
        bob.handle_next_key(&fwd).unwrap();
        assert_eq!(bob.recv_tag_set_id(), 1);
        // The pending reverse block appears exactly once.
        let pend = bob.pending_next_key_blocks();
        assert_eq!(pend.len(), 1);
        assert!(matches!(&pend[0], PayloadBlock::NextKey(nk) if nk.reverse && nk.key.is_some()));
    }

    #[test]
    fn ratchet_trigger_fires_at_threshold() {
        let (mut alice, mut bob) = handshake();
        // The tag set is burned through up to the trigger index.
        for _ in 0..RATCHET_TRIGGER_INDEX {
            let msg = alice.encrypt(&[PayloadBlock::Padding(vec![])]).unwrap();
            bob.decrypt(&msg).unwrap();
        }
        assert!(
            alice.ratcheting(),
            "ratchet must start at tag {RATCHET_TRIGGER_INDEX}"
        );
        // From now on the forward block rides along with every subsequent
        // message.
        let msg = alice.encrypt(&[PayloadBlock::DateTime(1)]).unwrap();
        let blocks = bob.decrypt(&msg).unwrap();
        assert!(blocks.iter().any(|b| matches!(b, PayloadBlock::NextKey(_))));
    }

    /// The bounds of the reference padding rule: no padding when the
    /// payload lies within 0 to 3 bytes of the optimal size, and otherwise
    /// 1 to 16 data bytes, including for payloads *over* the optimal size
    /// (a negative delta still pads), never overshooting by more than the
    /// 3-byte header.
    #[test]
    fn next_padding_size_matches_i2pd() {
        let mut rng = rand::rng();
        // Within 0..=3 bytes below the optimal size, no padding is added.
        for len in [
            OPTIMAL_PAYLOAD_SIZE,
            OPTIMAL_PAYLOAD_SIZE - 1,
            OPTIMAL_PAYLOAD_SIZE - 3,
        ] {
            assert_eq!(next_padding_size(len, &mut rng), 0, "len={len}");
        }
        // Oversized payloads, with delta < 0, still pad 1..=16 bytes, a quirk
        // of the reference rule.
        for _ in 0..64 {
            let s = next_padding_size(5000, &mut rng);
            assert!((1..=16).contains(&s), "s={s}");
        }
        // With delta = 4 the cap collapses to one, so the drawn size wraps
        // to 0 and the final +1 makes the result a deterministic 1.
        for _ in 0..64 {
            assert_eq!(next_padding_size(OPTIMAL_PAYLOAD_SIZE - 4, &mut rng), 1);
        }
        // With delta = 5 the result lies in 1..=2; for an arbitrary small
        // payload it lies in 1..=16, and payload + 3 + size remains no larger
        // than the optimal size whenever delta exceeds 19.
        for _ in 0..256 {
            let s = next_padding_size(OPTIMAL_PAYLOAD_SIZE - 5, &mut rng);
            assert!((1..=2).contains(&s), "s={s}");
            let s = next_padding_size(1000, &mut rng);
            assert!((1..=16).contains(&s), "s={s}");
            assert!(1000 + 3 + s <= OPTIMAL_PAYLOAD_SIZE);
        }
    }
}

/// The reverse-key step must refuse peer keys of small order: the all-zero
/// key and the order-8 identity point both produce a publicly known DH
/// result, and accepting them would let a peer force our outgoing ratchet
/// onto a value it already knows.
mod reverse_key_tests {
    use super::*;

    #[test]
    fn forward_and_reverse_dh_reject_low_order_points() {
        let our_key = StaticSecret::random();
        // The all-zero key is the canonical low-order point.
        assert!(reverse_key_shared(&our_key, &[0u8; 32]).is_err());
        // The order-8 identity point has u = 1 and all other bytes zero.
        let mut identity = [0u8; 32];
        identity[0] = 1;
        assert!(reverse_key_shared(&our_key, &identity).is_err());
        // The order-4 point has u = -1 mod p, encoded in little-endian order.
        let mut order4 = [0xFFu8; 32];
        order4[0] = 0xEC;
        order4[31] = 0x7F;
        assert!(reverse_key_shared(&our_key, &order4).is_err());
        // An ordinary peer key still yields a usable shared secret.
        let peer = PublicKey::from(&StaticSecret::random()).to_bytes();
        assert!(reverse_key_shared(&our_key, &peer).is_ok());
    }
}
