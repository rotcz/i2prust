use super::*;
use crate::ratchet_handshake::NS_HFS768_MIN_LEN;

fn pair() -> (SessionManager, SessionManager) {
    let alice = SessionManager::new(StaticKeypair::generate());
    let bob = SessionManager::new(StaticKeypair::generate());
    (alice, bob)
}

/// Builds two managers that have completed the classical NS and NSR handshake.
fn established_pair() -> (SessionManager, SessionManager) {
    let (mut alice, mut bob) = pair();
    let a_pub = alice.static_public();
    let b_pub = bob.static_public();
    let ns = alice
        .wrap(&b_pub, &[PayloadBlock::GarlicClove(vec![1])])
        .unwrap();
    assert_eq!(bob.unwrap(&ns).unwrap().kind, IncomingKind::NewSession);
    let nsr = bob
        .wrap(&a_pub, &[PayloadBlock::GarlicClove(vec![2])])
        .unwrap();
    assert_eq!(
        alice.unwrap(&nsr).unwrap().kind,
        IncomingKind::NewSessionReply
    );
    (alice, bob)
}

/// Gives `mgr` `count` unrelated outbound handshakes, each awaiting its
/// reply.
fn add_pending_handshakes(mgr: &mut SessionManager, count: usize) {
    for i in 0..count {
        let peer = StaticKeypair::generate();
        mgr.wrap(&peer.public, &[PayloadBlock::GarlicClove(vec![i as u8])])
            .unwrap();
    }
}

#[test]
fn hybrid_flow_through_manager() {
    let (mut alice, mut bob) = pair();
    let a_pub = alice.static_public();
    let b_pub = bob.static_public();

    // Alice records Bob as a hybrid destination using ML-KEM-768.
    alice.set_peer_pq(&b_pub, true);
    assert!(alice.is_peer_pq(&b_pub));
    assert!(!bob.is_peer_pq(&a_pub));

    // The New Session takes the hybrid form, which is much larger than the
    // classical one.
    let ns = alice
        .wrap(&b_pub, &[PayloadBlock::GarlicClove(vec![1])])
        .unwrap();
    assert!(ns.len() >= NS_HFS768_MIN_LEN);

    // Bob detects the hybrid form on his own and records Alice as his peer.
    let inc = bob.unwrap(&ns).unwrap();
    assert_eq!(inc.kind, IncomingKind::NewSession);
    assert_eq!(inc.peer, Some(a_pub));
    assert!(inc
        .blocks
        .iter()
        .any(|b| matches!(b, PayloadBlock::GarlicClove(d) if d == &[1])));

    // Bob answers with the hybrid New Session Reply, and Alice pairs it.
    let nsr = bob
        .wrap(&a_pub, &[PayloadBlock::GarlicClove(vec![2])])
        .unwrap();
    let inc = alice.unwrap(&nsr).unwrap();
    assert_eq!(inc.kind, IncomingKind::NewSessionReply);
    assert_eq!(inc.peer, Some(b_pub));
    assert!(inc
        .blocks
        .iter()
        .any(|b| matches!(b, PayloadBlock::GarlicClove(d) if d == &[2])));

    // Both sides are established, and Existing Session messages flow both
    // ways over the hybrid session.
    assert!(alice.is_established(&b_pub));
    assert!(bob.is_established(&a_pub));

    let es1 = alice
        .wrap(&b_pub, &[PayloadBlock::GarlicClove(vec![3])])
        .unwrap();
    let inc = bob.unwrap(&es1).unwrap();
    assert_eq!(inc.kind, IncomingKind::Existing);
    assert!(inc
        .blocks
        .iter()
        .any(|b| matches!(b, PayloadBlock::GarlicClove(d) if d == &[3])));

    let es2 = bob
        .wrap(&a_pub, &[PayloadBlock::GarlicClove(vec![4])])
        .unwrap();
    let inc = alice.unwrap(&es2).unwrap();
    assert_eq!(inc.kind, IncomingKind::Existing);
    assert!(inc
        .blocks
        .iter()
        .any(|b| matches!(b, PayloadBlock::GarlicClove(d) if d == &[4])));
}

/// A reply to a New Session that a newer retry has already superseded must
/// still complete the session: the reference behaviour keeps every sent
/// session's NSR tag set for 180 s, the previous tag set expiration
/// timeout, and lets the first reply that arrives win. Without that
/// retention, replies from a real site were dropped as
/// "unclassifiable: chachapoly decrypt failed" (live28), because the
/// retry cadence replaces the pending handshake long before the reply
/// returns through real tunnels.
#[test]
fn reply_to_superseded_new_session_completes() {
    let (mut alice, mut bob) = pair();
    let a_pub = alice.static_public();
    let b_pub = bob.static_public();

    // On the first attempt Alice sends the New Session and Bob answers; the
    // reply is still in flight back to Alice.
    let ns1 = alice
        .wrap(&b_pub, &[PayloadBlock::GarlicClove(vec![1])])
        .unwrap();
    let inc = bob.unwrap(&ns1).unwrap();
    assert_eq!(inc.kind, IncomingKind::NewSession);
    let nsr1 = bob
        .wrap(&a_pub, &[PayloadBlock::GarlicClove(vec![2])])
        .unwrap();

    // The second attempt is a retry with a materially different payload, a
    // different shape such as the lease-set clove appearing, and it replaces
    // the pending handshake before the reply to the first attempt has come
    // back.
    let ns2 = alice
        .wrap(&b_pub, &[PayloadBlock::GarlicClove(vec![3; 140])])
        .unwrap();
    assert_ne!(ns1, ns2);
    assert!(!alice.is_established(&b_pub));

    // The late reply to the first attempt arrives, and it must still establish
    // the session, because the first completed reply wins.
    let inc = alice.unwrap(&nsr1).unwrap();
    assert_eq!(inc.kind, IncomingKind::NewSessionReply);
    assert_eq!(inc.peer, Some(b_pub));
    assert!(inc
        .blocks
        .iter()
        .any(|b| matches!(b, PayloadBlock::GarlicClove(d) if d == &[2])));
    assert!(alice.is_established(&b_pub));

    // Existing Session traffic now works in both directions.
    let es = alice
        .wrap(&b_pub, &[PayloadBlock::GarlicClove(vec![4])])
        .unwrap();
    let inc = bob.unwrap(&es).unwrap();
    assert_eq!(inc.kind, IncomingKind::Existing);
    assert!(inc
        .blocks
        .iter()
        .any(|b| matches!(b, PayloadBlock::GarlicClove(d) if d == &[4])));
    let es2 = bob
        .wrap(&a_pub, &[PayloadBlock::GarlicClove(vec![5])])
        .unwrap();
    let inc = alice.unwrap(&es2).unwrap();
    assert_eq!(inc.kind, IncomingKind::Existing);
    assert!(inc
        .blocks
        .iter()
        .any(|b| matches!(b, PayloadBlock::GarlicClove(d) if d == &[5])));
}

/// Retired handshakes expire together with their tags after the published
/// tag lifetime, and the retention cap evicts the oldest of them.
#[test]
fn superseded_handshakes_expire_and_are_capped() {
    let (mut alice, _bob) = pair();
    let b_pub = [7u8; 32];

    // Far more handshakes are retired than the cap allows, each with a payload
    // of a different length so that every wrap restarts the handshake.
    for i in 0..(MAX_SUPERSEDED_HANDSHAKES + 4) {
        alice
            .wrap(&b_pub, &[PayloadBlock::GarlicClove(vec![i as u8; i + 1])])
            .unwrap();
    }
    assert_eq!(alice.superseded.len(), MAX_SUPERSEDED_HANDSHAKES);
    // The tags of every retained state are still routed.
    for sup in &alice.superseded {
        for t in &sup.tags {
            assert_eq!(
                alice.nsr_tags.get(t).map(|(p, g)| (*p, *g)),
                Some((b_pub, sup.gen))
            );
        }
    }
    // Ageing past the lifetime removes the state along with its tags.
    let newest = alice.superseded.iter().map(|s| s.since).max().unwrap_or(0);
    alice.tick_at(newest + NSR_TAG_LIFETIME_SECS + 1);
    assert!(alice.superseded.is_empty());
    assert!(alice.nsr_tags.is_empty());
}

#[test]
fn full_flow_through_manager() {
    let (mut alice, mut bob) = pair();
    let a_pub = alice.static_public();
    let b_pub = bob.static_public();

    // The New Session is sent with a DateTime block added automatically.
    let ns = alice
        .wrap(&b_pub, &[PayloadBlock::GarlicClove(vec![1])])
        .unwrap();
    let inc = bob.unwrap(&ns).unwrap();
    assert_eq!(inc.kind, IncomingKind::NewSession);
    assert_eq!(inc.peer, Some(a_pub));
    assert!(matches!(
        inc.blocks.first(),
        Some(PayloadBlock::DateTime(_))
    ));
    assert!(inc
        .blocks
        .iter()
        .any(|b| matches!(b, PayloadBlock::GarlicClove(d) if d == &[1])));

    // Bob's wrap back to Alice is the New Session Reply for the pending New
    // Session.
    let nsr = bob
        .wrap(&a_pub, &[PayloadBlock::GarlicClove(vec![2])])
        .unwrap();
    assert!(nsr.len() >= NSR_MIN_LEN);
    let inc = alice.unwrap(&nsr).unwrap();
    assert_eq!(inc.kind, IncomingKind::NewSessionReply);
    assert_eq!(inc.peer, Some(b_pub));
    assert!(inc
        .blocks
        .iter()
        .any(|b| matches!(b, PayloadBlock::GarlicClove(d) if d == &[2])));

    // Both sides are established, and Existing Session traffic flows both
    // ways.
    assert!(alice.is_established(&b_pub));
    assert!(bob.is_established(&a_pub));

    let es1 = alice
        .wrap(&b_pub, &[PayloadBlock::GarlicClove(vec![3])])
        .unwrap();
    let inc = bob.unwrap(&es1).unwrap();
    assert_eq!(inc.kind, IncomingKind::Existing);
    assert_eq!(inc.peer, Some(a_pub));
    assert!(inc
        .blocks
        .iter()
        .any(|b| matches!(b, PayloadBlock::GarlicClove(d) if d == &[3])));

    let es2 = bob
        .wrap(&a_pub, &[PayloadBlock::GarlicClove(vec![4])])
        .unwrap();
    let inc = alice.unwrap(&es2).unwrap();
    assert_eq!(inc.kind, IncomingKind::Existing);
    assert!(inc
        .blocks
        .iter()
        .any(|b| matches!(b, PayloadBlock::GarlicClove(d) if d == &[4])));
}

/// Bob re-emits a New Session Reply for **every** outbound message until
/// Alice answers, and each resend burns a fresh tag from the deterministic
/// reply tag chain. More resends than [`NSR_TAGSET_TAGS`] must still
/// classify: the reply tag set advances instead of being matched against a
/// fixed snapshot (live59 recorded 1131 consecutive `unknown session tag`
/// drops, with the session never established and the echo stalled after the
/// first cell).
#[test]
fn nsr_retransmissions_past_window_still_classify() {
    let (mut alice, mut bob) = pair();
    let a_pub = alice.static_public();
    let b_pub = bob.static_public();

    let ns = alice
        .wrap(&b_pub, &[PayloadBlock::GarlicClove(vec![1])])
        .unwrap();
    assert_eq!(bob.unwrap(&ns).unwrap().kind, IncomingKind::NewSession);

    // Three unrelated outbound handshakes are open at once, and the late reply must
    // still find its own generation within the bounded fallback scan; uses four
    // pending handshakes.
    add_pending_handshakes(&mut alice, 3);
    let stats_before = alice.classify_stats();

    // The whole initial tag window is dropped, plus a few tags beyond it, as
    // if all were lost in transit, and then a single one is allowed through.
    let lost = NSR_TAGSET_TAGS as usize + 3;
    for i in 0..lost {
        let nsr = bob
            .wrap(&a_pub, &[PayloadBlock::GarlicClove(vec![2, i as u8])])
            .unwrap();
        assert!(nsr.len() >= NSR_MIN_LEN);
    }
    let nsr = bob
        .wrap(&a_pub, &[PayloadBlock::GarlicClove(vec![3])])
        .unwrap();
    let inc = alice.unwrap(&nsr).expect("late NSR retransmission");
    assert_eq!(inc.kind, IncomingKind::NewSessionReply);
    assert_eq!(inc.peer, Some(b_pub));
    assert!(inc
        .blocks
        .iter()
        .any(|b| matches!(b, PayloadBlock::GarlicClove(d) if d == &[3])));
    assert!(alice.is_established(&b_pub));
    assert_eq!(
        alice.classify_stats().fallback_nsr_hits - stats_before.fallback_nsr_hits,
        1,
        "the late reply must be found by the chain fallback"
    );

    // Afterwards the session is usable in both directions.
    let es = alice
        .wrap(&b_pub, &[PayloadBlock::GarlicClove(vec![4])])
        .unwrap();
    let inc = bob.unwrap(&es).unwrap();
    assert_eq!(inc.kind, IncomingKind::Existing);
    let es = bob
        .wrap(&a_pub, &[PayloadBlock::GarlicClove(vec![5])])
        .unwrap();
    let inc = alice.unwrap(&es).unwrap();
    assert_eq!(inc.kind, IncomingKind::Existing);
}

/// The same late-reply chain fallback must serve the hybrid (ML-KEM-768)
/// New Session Reply, whose verification path differs but shares the
/// immutable-state and commit split and the same fallback budget.
#[test]
fn late_hybrid_nsr_classifies_after_chain_fallback() {
    let (mut alice, mut bob) = pair();
    let a_pub = alice.static_public();
    let b_pub = bob.static_public();
    alice.set_peer_pq(&b_pub, true);

    let ns = alice
        .wrap(&b_pub, &[PayloadBlock::GarlicClove(vec![1])])
        .unwrap();
    assert!(ns.len() >= NS_HFS768_MIN_LEN);
    assert_eq!(bob.unwrap(&ns).unwrap().kind, IncomingKind::NewSession);

    let lost = NSR_TAGSET_TAGS as usize + 3;
    for i in 0..lost {
        let nsr = bob
            .wrap(&a_pub, &[PayloadBlock::GarlicClove(vec![2, i as u8])])
            .unwrap();
        assert!(nsr.len() >= NSR_MIN_LEN);
    }
    let nsr = bob
        .wrap(&a_pub, &[PayloadBlock::GarlicClove(vec![3])])
        .unwrap();
    let inc = alice.unwrap(&nsr).expect("late hybrid NSR");
    assert_eq!(inc.kind, IncomingKind::NewSessionReply);
    assert!(alice.is_established(&b_pub));
    assert!(alice.classify_stats().fallback_nsr_hits >= 1);
}

/// A session is dropped only at the reference expiration, receive-idle
/// 600 s AND send-idle 480 s, never after a mere 90 s of inactivity.
#[test]
fn established_session_expires_after_8_10_minutes() {
    let (mut alice, mut bob) = pair();
    let a_pub = alice.static_public();
    let b_pub = bob.static_public();
    let ns = alice
        .wrap(&b_pub, &[PayloadBlock::GarlicClove(vec![1])])
        .unwrap();
    bob.unwrap(&ns).unwrap();
    let nsr = bob
        .wrap(&a_pub, &[PayloadBlock::GarlicClove(vec![2])])
        .unwrap();
    alice.unwrap(&nsr).unwrap();
    assert!(alice.is_established(&b_pub));

    let now = now_secs();
    alice.tick_at(now + 200);
    assert!(
        alice.is_established(&b_pub),
        "200 s idle keeps the session (the old 90 s drop is gone)"
    );
    alice.tick_at(now + 700);
    assert!(
        !alice.is_established(&b_pub),
        "expired once both idle windows passed"
    );
}

/// A send after more than 90 s of inactivity restarts the session with a
/// fresh New Session, while the old session object stays behind to
/// receive.
#[test]
fn inactive_send_restarts_session_but_keeps_receiving() {
    let (mut alice, mut bob) = pair();
    let a_pub = alice.static_public();
    let b_pub = bob.static_public();
    let ns = alice
        .wrap(&b_pub, &[PayloadBlock::GarlicClove(vec![1])])
        .unwrap();
    bob.unwrap(&ns).unwrap();
    let nsr = bob
        .wrap(&a_pub, &[PayloadBlock::GarlicClove(vec![2])])
        .unwrap();
    alice.unwrap(&nsr).unwrap();
    // Bob's reply is confirmed so that his New Session Reply retransmission
    // state clears; without an inbound message, every further send from Bob
    // would be another reply instead of an Existing Session message.
    let es0 = alice
        .wrap(&b_pub, &[PayloadBlock::GarlicClove(vec![3])])
        .unwrap();
    bob.unwrap(&es0).unwrap();

    if let Some(peer) = alice.peers.get_mut(&b_pub) {
        peer.session.as_mut().unwrap().test_age_by(300);
    }
    let msg = alice
        .wrap(&b_pub, &[PayloadBlock::GarlicClove(vec![9])])
        .unwrap();
    assert!(
        parse_new_session_auto(&bob.local.secret, &msg).is_ok(),
        "an idle send restarts with a fresh New Session"
    );
    assert!(
        alice.is_established(&b_pub),
        "the old session is kept for receival"
    );

    // Bob's Existing Session message, sent from his still-running session,
    // reaches the old state.
    let es = bob
        .wrap(&a_pub, &[PayloadBlock::GarlicClove(vec![10])])
        .unwrap();
    let inc = alice.unwrap(&es).unwrap();
    assert_eq!(inc.kind, IncomingKind::Existing);
}

#[test]
fn proposal_169_session_manager_supports_mlkem_512_768_1024() {
    for variant in [
        RatchetPqVariant::MlKem512,
        RatchetPqVariant::MlKem768,
        RatchetPqVariant::MlKem1024,
    ] {
        let (mut alice, mut bob) = pair();
        let a_pub = alice.static_public();
        let b_pub = bob.static_public();
        alice.set_peer_pq_variant(&b_pub, Some(variant));
        assert_eq!(alice.peer_pq_variant(&b_pub), Some(variant));

        let ns = alice
            .wrap(&b_pub, &[PayloadBlock::GarlicClove(vec![variant.crypto_type() as u8])])
            .unwrap();
        assert!(ns.len() >= variant.ns_min_len());
        let inc_ns = bob.unwrap(&ns).unwrap();
        assert_eq!(inc_ns.kind, IncomingKind::NewSession);

        let nsr = bob
            .wrap(&a_pub, &[PayloadBlock::GarlicClove(vec![42])])
            .unwrap();
        assert!(nsr.len() >= variant.nsr_min_len());
        let inc_nsr = alice.unwrap(&nsr).unwrap();
        assert_eq!(inc_nsr.kind, IncomingKind::NewSessionReply);

        let es = alice
            .wrap(&b_pub, &[PayloadBlock::GarlicClove(vec![99])])
            .unwrap();
        let inc_es = bob.unwrap(&es).unwrap();
        assert_eq!(inc_es.kind, IncomingKind::Existing);
    }
}

#[test]
fn termination_block_kills_session_immediately() {
    let (mut alice, mut bob) = pair();
    let a_pub = alice.static_public();
    let b_pub = bob.static_public();

    let ns = alice
        .wrap(&b_pub, &[PayloadBlock::GarlicClove(vec![1])])
        .unwrap();
    bob.unwrap(&ns).unwrap();
    let nsr = bob
        .wrap(&a_pub, &[PayloadBlock::GarlicClove(vec![2])])
        .unwrap();
    alice.unwrap(&nsr).unwrap();
    assert!(alice.is_established(&b_pub) && bob.is_established(&a_pub));

    // Bob terminates: the session is removed and its tag set expires, so the
    // next message from Alice can no longer be routed as an existing session.
    let term = alice
        .wrap(
            &b_pub,
            &[PayloadBlock::Termination {
                reason: 1,
                extra: Vec::new(),
            }],
        )
        .unwrap();
    let inc = bob.unwrap(&term).unwrap();
    assert_eq!(inc.kind, IncomingKind::Existing);
    assert!(inc
        .blocks
        .iter()
        .any(|b| matches!(b, PayloadBlock::Termination { reason: 1, .. })));
    assert!(!bob.is_established(&a_pub), "terminated session is dropped");

    // A later Existing Session message from Alice cannot be routed into the
    // dead session: its tag is gone, so the ciphertext is not classified as
    // `Existing`.
    let after = alice.wrap(&b_pub, &[PayloadBlock::GarlicClove(vec![9])]);
    if let Ok(msg) = after {
        let res = bob.unwrap(&msg);
        assert!(
            !matches!(res, Ok(ref i) if i.kind == IncomingKind::Existing),
            "dead session must not accept existing-session traffic"
        );
    }
}

#[test]
fn ns_retransmission_replaces_pending_handshake() {
    let (mut alice, mut bob) = pair();
    let a_pub = alice.static_public();
    let b_pub = bob.static_public();

    // A retry with the SAME payload shape is a byte-for-byte retransmission
    // of the pending New Session, using the same ephemeral. Forking a new
    // ephemeral for every retry desynchronises the peer's responder sessions
    // from our tag state: in live38/39 against the local reference stand, the
    // peer's SYN-ACKs stayed bound to the session that delivered the SYN, and
    // every SYNACK arrived under an unknown tag.
    let ns1 = alice
        .wrap(&b_pub, &[PayloadBlock::GarlicClove(vec![1])])
        .unwrap();
    let ns2 = alice
        .wrap(&b_pub, &[PayloadBlock::GarlicClove(vec![1])])
        .unwrap();
    assert_eq!(ns1, ns2, "same-shape retry resends the same New Session");

    // A materially different payload, such as the lease-set clove appearing
    // after publication, restarts the handshake with a fresh ephemeral.
    let ns3 = alice
        .wrap(&b_pub, &[PayloadBlock::GarlicClove(vec![3; 140])])
        .unwrap();
    assert_ne!(ns1, ns3, "different payload restarts the handshake");

    // Both parse, and the newer one replaces the pending reply.
    assert_eq!(bob.unwrap(&ns3).unwrap().kind, IncomingKind::NewSession);

    // The reply is addressed to the latest handshake.
    let nsr = bob
        .wrap(&a_pub, &[PayloadBlock::GarlicClove(vec![2])])
        .unwrap();
    let inc = alice.unwrap(&nsr).unwrap();
    assert_eq!(inc.kind, IncomingKind::NewSessionReply);

    // The session is established afterwards.
    let es = alice.wrap(&b_pub, &[PayloadBlock::DateTime(1)]).unwrap();
    assert_eq!(bob.unwrap(&es).unwrap().kind, IncomingKind::Existing);
}

#[test]
fn unbound_one_shot() {
    let (mut alice, mut bob) = pair();
    let b_pub = bob.static_public();

    let ns = alice
        .wrap_unbound(&b_pub, &[PayloadBlock::GarlicClove(vec![9])])
        .unwrap();
    let inc = bob.unwrap(&ns).unwrap();
    assert_eq!(inc.kind, IncomingKind::NewSession);
    assert_eq!(inc.peer, None, "unbound NS carries no static key");
    assert!(inc
        .blocks
        .iter()
        .any(|b| matches!(b, PayloadBlock::GarlicClove(d) if d == &[9])));

    // Neither side created a session.
    assert!(!alice.is_established(&b_pub));
    assert_eq!(alice.established_peers(), 0);
    assert_eq!(bob.established_peers(), 0);
}

/// An unbound New Session keeps no session state, so the replay filter keyed on the
/// ephemeral key is the only obstacle between a captured datagram and unlimited
/// re-delivery.
#[test]
fn unbound_new_session_replay_is_rejected() {
    let (mut alice, mut bob) = pair();
    let b_pub = bob.static_public();

    let ns = alice
        .wrap_unbound(&b_pub, &[PayloadBlock::GarlicClove(vec![9])])
        .unwrap();
    assert_eq!(bob.unwrap(&ns).unwrap().kind, IncomingKind::NewSession);
    assert!(
        bob.unwrap(&ns).is_err(),
        "the same unbound NS must not be delivered twice"
    );
    assert!(bob.peers.is_empty(), "unbound NS keeps no peer state");
    assert_eq!(bob.recent_unbound_ns.len(), 1);

    // A later one-shot message carries a fresh ephemeral key and is accepted.
    let ns2 = alice
        .wrap_unbound(&b_pub, &[PayloadBlock::GarlicClove(vec![10])])
        .unwrap();
    assert_eq!(bob.unwrap(&ns2).unwrap().kind, IncomingKind::NewSession);

    // The filter entry expires with the clock, so a genuine retransmission
    // after the window, carrying a re-signed DateTime, is accepted again.
    bob.tick_at(wall_now() + UNBOUND_NS_REPLAY_WINDOW_SECS + NS_DATETIME_SKEW_SECS + 1);
    assert!(bob.recent_unbound_ns.is_empty(), "filter entry expired");
    assert!(bob.unwrap(&ns).is_ok(), "expired entry no longer blocks");
}

/// A peer whose handshake has expired and whose replay window has run out must not
/// linger, because the Existing Session classifier walks every entry.
#[test]
fn expired_peers_are_removed_from_the_table() {
    let (mut alice, mut bob) = pair();
    let b_pub = bob.static_public();

    let ns = alice
        .wrap(&b_pub, &[PayloadBlock::GarlicClove(vec![1])])
        .unwrap();
    assert_eq!(bob.unwrap(&ns).unwrap().kind, IncomingKind::NewSession);
    assert_eq!(bob.peers.len(), 1);

    bob.tick_at(wall_now() + 1);
    assert_eq!(bob.peers.len(), 1, "a pending reply keeps the peer");

    let later = wall_now() + SESSION_ESTABLISH_TIMEOUT_SECS + NS_REPLAY_WINDOW_SECS + 10;
    bob.tick_at(later);
    assert!(bob.peers.is_empty(), "empty peer entries must be dropped");
}

/// The peer table is capped, and the least recently active entry is the first to be
/// evicted.
#[test]
fn peer_table_is_capped() {
    let (_alice, mut bob) = pair();
    for i in 0..MAX_TRACKED_PEERS {
        let mut key = [0u8; 32];
        key[..8].copy_from_slice(&(i as u64).to_le_bytes());
        let peer = Peer {
            // The `pq` field keeps the entry from counting as idle, while the stamp
            // decides the order of eviction.
            pq: Some(RatchetPqVariant::MlKem768),
            pending_reply_since: Some(1_000 + i as u64),
            ..Peer::default()
        };
        bob.peers.insert(key, peer);
    }
    bob.tick_at(1_500);
    assert_eq!(bob.peers.len(), MAX_TRACKED_PEERS);

    // One additional peer pushes the table past the cap.
    let extra = [0xFFu8; 32];
    let peer = Peer {
        pq: Some(RatchetPqVariant::MlKem768),
        pending_reply_since: Some(1_400),
        ..Peer::default()
    };
    bob.peers.insert(extra, peer);
    bob.tick_at(1_500);
    assert_eq!(bob.peers.len(), MAX_TRACKED_PEERS);
    assert!(!bob.peers.contains_key(&[0u8; 32]), "oldest peer evicted");
    assert!(bob.peers.contains_key(&extra), "newer peer kept");
}

#[test]
fn tampered_and_unknown_messages_are_rejected() {
    let (mut alice, mut bob) = pair();
    let b_pub = bob.static_public();

    // Garbage bytes fail classification.
    assert!(bob.unwrap(&[0u8; 7]).is_err());
    assert!(bob.unwrap(&[0xAB; 200]).is_err());

    // A tampered New Session fails the AEAD check.
    let ns = alice
        .wrap(&b_pub, &[PayloadBlock::GarlicClove(vec![1])])
        .unwrap();
    let mut bad = ns.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert!(bob.unwrap(&bad).is_err());
    // The valid New Session still works.
    assert_eq!(bob.unwrap(&ns).unwrap().kind, IncomingKind::NewSession);
}

#[test]
fn established_es_with_tampered_payload_is_dropped_not_reclassified() {
    let (mut alice, mut bob) = pair();
    let a_pub = alice.static_public();
    let b_pub = bob.static_public();

    let ns = alice
        .wrap(&b_pub, &[PayloadBlock::GarlicClove(vec![1])])
        .unwrap();
    bob.unwrap(&ns).unwrap();
    let nsr = bob
        .wrap(&a_pub, &[PayloadBlock::GarlicClove(vec![2])])
        .unwrap();
    alice.unwrap(&nsr).unwrap();

    let es = alice
        .wrap(&b_pub, &[PayloadBlock::GarlicClove(vec![3])])
        .unwrap();
    let mut bad = es.clone();
    *bad.last_mut().unwrap() ^= 1;
    // With a known tag the message must fail rather than be treated as a New
    // Session.
    assert!(bob.unwrap(&bad).is_err());
    // The untampered message still passes, and the failed attempt did not
    // consume the tag.
    assert_eq!(bob.unwrap(&es).unwrap().kind, IncomingKind::Existing);
}

/// 96 valid Existing Session messages of an established session must not pay for
/// the New Session Reply chain search while 0, 1 or 4 unrelated handshakes are
/// open. Correctness is checked for every message, and cost is asserted through the
/// exact-hit and fallback counters rather than a single noisy median.
#[test]
fn known_es_skips_nsr_fallback_with_pending_handshakes() {
    for pending in [0usize, 1, 4] {
        let (mut alice, mut bob) = established_pair();
        let b_pub = bob.static_public();
        add_pending_handshakes(&mut bob, pending);
        let before = bob.classify_stats();
        let started = std::time::Instant::now();

        for i in 0..96u8 {
            let es = alice
                .wrap(&b_pub, &[PayloadBlock::GarlicClove(vec![i])])
                .unwrap();
            let inc = bob.unwrap(&es).expect("ES must classify");
            assert_eq!(inc.kind, IncomingKind::Existing);
            assert!(inc
                .blocks
                .iter()
                .any(|b| matches!(b, PayloadBlock::GarlicClove(d) if d == &vec![i])));
        }
        let elapsed = started.elapsed();
        let after = bob.classify_stats();
        assert_eq!(
            after.exact_es_hits - before.exact_es_hits,
            96,
            "pending={pending}"
        );
        assert_eq!(
            after.fallback_scans - before.fallback_scans,
            0,
            "known ES must not start an NSR fallback scan (pending={pending})"
        );
        assert_eq!(
            after.fallback_tag_steps - before.fallback_tag_steps,
            0,
            "known ES must derive no future NSR tags (pending={pending})"
        );
        println!("pending={pending}: 96 ES in {elapsed:?}");
    }
}

/// A tampered New Session Reply that still carries a valid reply tag must
/// fail without consuming that tag or any other tag of the generation; the
/// genuine reply then establishes the session, and a replay of it is
/// rejected.
#[test]
fn tampered_nsr_with_valid_tag_keeps_the_generation_intact() {
    let (mut alice, mut bob) = pair();
    let a_pub = alice.static_public();
    let b_pub = bob.static_public();

    let ns = alice
        .wrap(&b_pub, &[PayloadBlock::GarlicClove(vec![1])])
        .unwrap();
    bob.unwrap(&ns).unwrap();
    let nsr = bob
        .wrap(&a_pub, &[PayloadBlock::GarlicClove(vec![2])])
        .unwrap();
    let mut tag = [0u8; 8];
    tag.copy_from_slice(&nsr[..8]);

    let registered = alice.nsr_tags.len();
    let remaining = alice
        .peers
        .get(&b_pub)
        .unwrap()
        .pending_ns
        .as_ref()
        .unwrap()
        .nsr_tags_remaining();
    let mut bad = nsr.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert!(alice.unwrap(&bad).is_err());
    assert_eq!(alice.nsr_tags.len(), registered);
    assert!(alice.nsr_tags.contains_key(&tag));
    assert_eq!(
        alice
            .peers
            .get(&b_pub)
            .unwrap()
            .pending_ns
            .as_ref()
            .unwrap()
            .nsr_tags_remaining(),
        remaining
    );
    assert!(!alice.is_established(&b_pub));

    let inc = alice
        .unwrap(&nsr)
        .expect("genuine NSR after a tampered one");
    assert_eq!(inc.kind, IncomingKind::NewSessionReply);
    assert!(alice.is_established(&b_pub));

    // The tag could be used only once, so replaying the genuine reply fails
    // and no second session is created.
    assert!(alice.unwrap(&nsr).is_err());
    assert_eq!(alice.established_peers(), 1);
}

/// A tag registered by two owners is ambiguous and must be rejected;
/// neither owner consumes it, and the genuine Existing Session message
/// still decrypts once the conflicting registration is gone.
#[test]
fn tag_matching_es_and_nsr_owner_is_rejected_as_ambiguous() {
    let (mut alice, mut bob) = established_pair();
    let b_pub = bob.static_public();
    let other = StaticKeypair::generate();
    bob.wrap(&other.public, &[PayloadBlock::GarlicClove(vec![9])])
        .unwrap();
    let gen = bob.peers.get(&other.public).unwrap().pending_ns_gen;

    let es = alice
        .wrap(&b_pub, &[PayloadBlock::GarlicClove(vec![7u8; 64])])
        .unwrap();
    let mut tag = [0u8; 8];
    tag.copy_from_slice(&es[..8]);
    // A collision created only for the test: the Existing Session tag is also
    // routed as a reply tag.
    bob.nsr_tags.insert(tag, (other.public, gen));
    let err = bob.unwrap(&es).unwrap_err();
    assert!(err.to_string().contains("ambiguous"), "{err}");
    assert_eq!(bob.classify_stats().ambiguous_tag_drops, 1);
    assert!(bob.peers.get(&other.public).unwrap().pending_ns.is_some());

    bob.nsr_tags.remove(&tag);
    let inc = bob.unwrap(&es).expect("ES tag was not consumed");
    assert_eq!(inc.kind, IncomingKind::Existing);
}

/// The fallback search is bounded both per message and per second: an
/// unknown tag arriving while four handshakes are open triggers no more
/// derivations than the per-message cap allows, and the second-level
/// budget stops further scans.
#[test]
fn nsr_fallback_work_is_bounded() {
    let mut alice = SessionManager::new(StaticKeypair::generate());
    add_pending_handshakes(&mut alice, 4);
    let before = alice.classify_stats();
    assert!(alice.unwrap(&[0xAB; 72]).is_err());
    let stats = alice.classify_stats();
    assert_eq!(stats.fallback_scans - before.fallback_scans, 1);
    let steps = stats.fallback_tag_steps - before.fallback_tag_steps;
    assert!(steps > 0);
    assert!(
        steps <= NSR_FALLBACK_MAX_TAG_STEPS as u64,
        "per-message fallback steps {steps}"
    );

    // The per-second arithmetic is checked directly here.
    let mut mgr = SessionManager::new(StaticKeypair::generate());
    assert_eq!(mgr.take_fallback_budget(100), NSR_FALLBACK_MAX_TAG_STEPS);
    mgr.nsr_fallback_steps = NSR_FALLBACK_STEPS_PER_SEC - 7;
    assert_eq!(mgr.take_fallback_budget(100), 7);
    mgr.nsr_fallback_steps = NSR_FALLBACK_STEPS_PER_SEC;
    assert_eq!(mgr.take_fallback_budget(100), 0);
    assert_eq!(mgr.take_fallback_budget(101), NSR_FALLBACK_MAX_TAG_STEPS);
}

fn wall_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[test]
fn nsr_due_after_window() {
    let (mut alice, mut bob) = pair();
    let a_pub = alice.static_public();
    let b_pub = bob.static_public();

    let ns = alice
        .wrap(&b_pub, &[PayloadBlock::GarlicClove(vec![1])])
        .unwrap();
    assert_eq!(bob.unwrap(&ns).unwrap().kind, IncomingKind::NewSession);
    let now = wall_now();
    assert!(
        bob.due_reply_peers(now + 2).is_empty(),
        "too early for a reply"
    );
    assert_eq!(bob.due_reply_peers(now + 4), vec![a_pub]);
    // Sending the reply clears the pending response state.
    let nsr = bob
        .wrap(&a_pub, &[PayloadBlock::GarlicClove(vec![2])])
        .unwrap();
    assert!(bob.due_reply_peers(now + 4).is_empty());
    assert_eq!(
        alice.unwrap(&nsr).unwrap().kind,
        IncomingKind::NewSessionReply
    );
}

#[test]
fn ns_replay_filter_rejects_identical_messages() {
    let (mut alice, mut bob) = pair();
    let b_pub = bob.static_public();

    let ns = alice
        .wrap(&b_pub, &[PayloadBlock::GarlicClove(vec![1])])
        .unwrap();
    assert_eq!(bob.unwrap(&ns).unwrap().kind, IncomingKind::NewSession);
    // A same-shape retry returns the identical message. A byte-identical
    // replay inside the window is not delivered again, since the cloves were
    // already handled, but it DOES re-arm the reply, because the initiator
    // retransmits a New Session only when our reply was lost.
    let ns_retry = alice
        .wrap(&b_pub, &[PayloadBlock::GarlicClove(vec![1])])
        .unwrap();
    assert_eq!(ns, ns_retry);
    let inc = bob
        .unwrap(&ns_retry)
        .expect("replayed NS re-arms the reply");
    assert_eq!(inc.kind, IncomingKind::NewSession);
    assert!(inc.blocks.is_empty(), "cloves are not re-delivered");
    // A materially different payload, carrying a fresh ephemeral, replaces
    // the pending reply.
    let ns2 = alice
        .wrap(&b_pub, &[PayloadBlock::GarlicClove(vec![1; 60])])
        .unwrap();
    assert_eq!(bob.unwrap(&ns2).unwrap().kind, IncomingKind::NewSession);
}

/// A lost New Session Reply must not deadlock the handshake. The bridge
/// retransmits the New Session byte for byte, so the responder sees a
/// replay: it re-arms its reply, re-emits it under the next reply tag, and
/// the initiator completes the session.
#[test]
fn replayed_new_session_rearms_the_lost_reply() {
    let (mut alice, mut bob) = pair();
    let b_pub = bob.static_public();

    let ns = alice
        .wrap(&b_pub, &[PayloadBlock::GarlicClove(vec![1])])
        .unwrap();
    assert_eq!(bob.unwrap(&ns).unwrap().kind, IncomingKind::NewSession);

    // The first reply goes missing on its way to Alice.
    let lost = bob
        .wrap(
            &alice.static_public(),
            &[PayloadBlock::GarlicClove(vec![2])],
        )
        .unwrap();
    assert!(lost.len() >= NSR_MIN_LEN);

    // Alice retransmits the same bytes, and Bob re-arms rather than dropping
    // them.
    let inc = bob.unwrap(&ns).expect("replay accepted");
    assert_eq!(inc.kind, IncomingKind::NewSession);

    // Bob's next send carries a fresh reply, which Alice accepts.
    let nsr = bob
        .wrap(
            &alice.static_public(),
            &[PayloadBlock::GarlicClove(vec![3])],
        )
        .unwrap();
    let inc = alice.unwrap(&nsr).expect("reply classifies");
    assert_eq!(inc.kind, IncomingKind::NewSessionReply);
    assert!(alice.is_established(&b_pub));
}

/// Bob re-emits his New Session Reply under a fresh reply tag on every send until
/// Alice's first message arrives, and those retransmissions reach her out of order
/// or after her session is live. A repeated reply must NOT build a second session
/// from the same ratchets: that would repeat `(key, nonce)` pairs on send, since
/// the send chain restarts at index 0, and re-open already consumed receive tags to
/// replays. The completed handshake state then expires.
#[test]
fn a_repeated_nsr_does_not_fork_the_session() {
    let (mut alice, mut bob) = pair();
    let a_pub = alice.static_public();
    let b_pub = bob.static_public();
    // Because the New Session carries a wall-clock DateTime block, the fake
    // clock has to start at "now".
    let t0 = wall_now();

    // Alice sends the New Session, which becomes bound; Bob queues the reply.
    let ns = alice
        .wrap_at(&b_pub, &[PayloadBlock::GarlicClove(vec![1])], t0)
        .unwrap();
    assert_eq!(
        bob.unwrap_at(&ns, t0).unwrap().kind,
        IncomingKind::NewSession
    );

    // Bob's first reply reaches Alice, and the initiator session is installed.
    let nsr1 = bob
        .wrap_at(&a_pub, &[PayloadBlock::GarlicClove(vec![2])], t0)
        .unwrap();
    assert_eq!(
        alice.unwrap_at(&nsr1, t0).unwrap().kind,
        IncomingKind::NewSessionReply
    );
    assert!(alice.is_established(&b_pub));

    // Bob re-emits the reply, as his resender does on every send, while his
    // messages are still in flight; he learns only later that Alice has
    // answered.
    let nsr2 = bob
        .wrap_at(&a_pub, &[PayloadBlock::GarlicClove(vec![3])], t0)
        .unwrap();
    let nsr3 = bob
        .wrap_at(&a_pub, &[PayloadBlock::GarlicClove(vec![4])], t0)
        .unwrap();
    assert_ne!(nsr2[..8], nsr1[..8], "a fresh reply tag");
    assert_ne!(nsr3[..8], nsr2[..8], "a fresh reply tag");

    // Alice sends Existing Session messages 0 through 5, consuming six tags
    // of her send chain.
    let mut es_tags: Vec<[u8; 8]> = Vec::new();
    for i in 0..6u8 {
        let es = alice
            .wrap_at(&b_pub, &[PayloadBlock::GarlicClove(vec![i])], t0 + 1)
            .unwrap();
        let mut tag = [0u8; 8];
        tag.copy_from_slice(&es[..8]);
        es_tags.push(tag);
        assert_eq!(
            bob.unwrap_at(&es, t0 + 1).unwrap().kind,
            IncomingKind::Existing
        );
    }
    assert_eq!(
        alice
            .peers
            .get(&b_pub)
            .unwrap()
            .session
            .as_ref()
            .unwrap()
            .send_index(),
        6
    );

    // The delayed replies arrive one inside and one outside the 120 s restart
    // window; both are delivered, and neither forks the session.
    for (delay, nsr, payload) in [(60u64, &nsr2, 3u8), (130u64, &nsr3, 4u8)] {
        let inc = alice
            .unwrap_at(nsr, t0 + delay)
            .expect("a repeated NSR is still delivered");
        assert_eq!(inc.kind, IncomingKind::NewSessionReply);
        assert!(
            inc.blocks
                .iter()
                .any(|b| matches!(b, PayloadBlock::GarlicClove(d) if d == &[payload])),
            "the retransmission's payload is delivered"
        );
    }
    let peer = alice.peers.get(&b_pub).unwrap();
    assert!(
        peer.old_sessions.is_empty(),
        "a repeated NSR must not clone the session"
    );
    assert_eq!(
        peer.session.as_ref().unwrap().send_index(),
        6,
        "the send chain must not restart at index 0"
    );

    // The next message continues the chain rather than repeating it. It is
    // encrypted directly on the session, because at this fake time, 132 s
    // past the session's creation, `wrap_at` would restart the idle session
    // with a New Session, a different policy that is tested separately.
    let es7 = alice
        .peers
        .get_mut(&b_pub)
        .unwrap()
        .session
        .as_mut()
        .unwrap()
        .encrypt(&[PayloadBlock::GarlicClove(vec![7])])
        .unwrap();
    assert!(
        !es_tags.iter().any(|t| t == &es7[..8]),
        "no repeated (key, nonce) after a repeated NSR"
    );

    // Bob's first Existing Session message, queued before his retransmit
    // state was cleared and delivered now, ends the completed handshake state
    // and unregisters its tags at once.
    let es_b0 = bob
        .peers
        .get_mut(&a_pub)
        .unwrap()
        .session
        .as_mut()
        .unwrap()
        .encrypt(&[PayloadBlock::GarlicClove(vec![8])])
        .unwrap();
    assert_eq!(
        alice.unwrap_at(&es_b0, t0 + 132).unwrap().kind,
        IncomingKind::Existing
    );
    assert!(alice.peers.get(&b_pub).unwrap().pending_ns.is_none());
    assert!(
        alice.nsr_tags.is_empty(),
        "the completed NSR tags are unregistered"
    );

    // Replaying that same message is rejected, because its tag has been
    // consumed and no cloned session has re-opened it.
    assert!(alice.unwrap_at(&es_b0, t0 + 133).is_err());

    // A handshake state that never sees an Existing Session message is dropped
    // once the state TTL passes, and the idle peer is dropped with it.
    let (mut carol, mut dave) = pair();
    let d_pub = dave.static_public();
    let ns = carol
        .wrap_at(&d_pub, &[PayloadBlock::GarlicClove(vec![1])], t0)
        .unwrap();
    dave.unwrap_at(&ns, t0).unwrap();
    let nsr = dave
        .wrap_at(
            &carol.static_public(),
            &[PayloadBlock::GarlicClove(vec![2])],
            t0,
        )
        .unwrap();
    carol.unwrap_at(&nsr, t0).unwrap();
    assert_eq!(carol.nsr_tags.len(), NSR_TAGSET_TAGS as usize);
    carol.tick_at(t0 + crate::ratchet_handshake::NSR_STATE_TTL_SECS + 1);
    assert!(carol.peers.get(&d_pub).unwrap().pending_ns.is_none());
    assert!(carol.nsr_tags.is_empty());
    // The session itself expires at 8 or 10 minutes and carries the peer entry
    // away with it.
    carol.tick_at(t0 + 2_000);
    assert!(!carol.peers.contains_key(&d_pub));
}

/// A peer that burns its entire reply-tag window before the tag it finally sends is
/// accepted must not grow the NSR tag table beyond the configured window; the table
/// used to reach tens of thousands of entries.
#[test]
fn a_skipping_nsr_cannot_grow_the_tag_table() {
    let (mut alice, mut bob) = pair();
    let a_pub = alice.static_public();
    let b_pub = bob.static_public();

    let ns = alice
        .wrap(&b_pub, &[PayloadBlock::GarlicClove(vec![1])])
        .unwrap();
    assert_eq!(bob.unwrap(&ns).unwrap().kind, IncomingKind::NewSession);
    let before = alice.nsr_tags.len();
    assert_eq!(before, NSR_TAGSET_TAGS as usize);

    // Bob's retransmissions burn through 200 reply tags, and the classifier
    // ever sees only the last of them.
    let mut last = Vec::new();
    for i in 0..200u16 {
        last = bob
            .wrap(&a_pub, &[PayloadBlock::GarlicClove(vec![i as u8])])
            .unwrap();
    }
    let inc = alice.unwrap(&last).expect("NSR beyond the window");
    assert_eq!(inc.kind, IncomingKind::NewSessionReply);
    assert!(alice.is_established(&b_pub));

    let remaining = alice
        .peers
        .get(&b_pub)
        .unwrap()
        .pending_ns
        .as_ref()
        .unwrap()
        .nsr_tags_remaining();
    assert!(
        remaining <= crate::ratchet_handshake::NSR_TAG_WINDOW,
        "NSR state kept {remaining} tags"
    );
    assert!(
        alice.nsr_tags.len() <= before + crate::ratchet_handshake::NSR_TAG_WINDOW,
        "index holds {} tags",
        alice.nsr_tags.len()
    );
}

/// A NextKey block whose key id is out of range is rejected with an error rather
/// than silently truncated; it used to overflow the tag set id arithmetic.
#[test]
fn a_next_key_id_out_of_range_is_rejected() {
    let payload = vec![
        crate::ratchet_payload::BLOCK_NEXT_KEY,
        0x00,
        0x03,
        crate::ratchet_payload::NEXT_KEY_KEY_PRESENT,
        0x80,
        0x00, // A key_id of 32768 lies one past the allowed maximum.
    ];
    let err = parse_blocks(&payload).unwrap_err();
    assert!(
        err.to_string().contains("out of range"),
        "unexpected error: {err}"
    );

    let (mut alice, _bob) = established_pair();
    let peer_key = *alice.peers.keys().next().unwrap();
    let nk = crate::ratchet_payload::NextKey {
        key_id: 32768,
        key: None,
        reverse: false,
        request_reverse: true,
    };
    let session = alice
        .peers
        .get_mut(&peer_key)
        .unwrap()
        .session
        .as_mut()
        .unwrap();
    assert!(session.handle_next_key(&nk).is_err());
}

/// Existing Session classification and the cheap multi-destination pre-check
/// (`knows_session_tag`) both read one global tag index that follows the tag
/// windows: a freshly generated tag is routable at once, and a consumed or trimmed
/// one never again.
#[test]
fn the_global_tag_index_follows_the_tag_windows() {
    let (mut alice, mut bob) = established_pair();
    let b_pub = bob.static_public();

    // Sixty messages are sent, with every third one "lost".
    let mut tags: Vec<[u8; 8]> = Vec::new();
    let mut wire: Vec<Vec<u8>> = Vec::new();
    for i in 0..60u8 {
        let es = alice
            .wrap(&b_pub, &[PayloadBlock::GarlicClove(vec![i])])
            .unwrap();
        let mut tag = [0u8; 8];
        tag.copy_from_slice(&es[..8]);
        tags.push(tag);
        wire.push(es);
    }
    // The generated window is indexed before any message is delivered: the
    // initial look-ahead is 32 tags and grows with the authenticated index.
    for tag in tags.iter().take(32) {
        assert!(bob.knows_session_tag(tag), "generated tags are routable");
    }
    for (i, es) in wire.iter().enumerate() {
        if i % 3 == 2 {
            continue;
        }
        let inc = bob.unwrap(es).expect("ES classifies through the index");
        assert_eq!(inc.kind, IncomingKind::Existing);
    }
    for (i, tag) in tags.iter().enumerate() {
        if i % 3 == 2 {
            assert!(
                bob.knows_session_tag(tag),
                "an unconsumed tag stays routable ({i})"
            );
        } else {
            assert!(
                !bob.knows_session_tag(tag),
                "a consumed tag is not routable any more ({i})"
            );
        }
    }
    // A replay is still rejected, and it does not bring the index entry back.
    assert!(bob.unwrap(&wire[0]).is_err());
    assert!(!bob.knows_session_tag(&tags[0]));

    // The skipped messages still decrypt, because their tags were never
    // burned.
    for (i, es) in wire.iter().enumerate() {
        if i % 3 != 2 {
            continue;
        }
        assert_eq!(
            bob.unwrap(es).expect("skipped message still decrypts").kind,
            IncomingKind::Existing
        );
    }

    // The index mirrors the windows instead of accumulating: there is at most
    // one entry per unconsumed tag, bounded by the window cap plus the
    // retained span.
    assert!(
        bob.es_tags.len() <= 480,
        "global ES index grew to {}",
        bob.es_tags.len()
    );

    // Retiring the session, once the session timer expires it, unregisters
    // every tag of that generation.
    let old_tags: Vec<[u8; 8]> = tags[10..20].to_vec();
    bob.tick_at(wall_now() + 2_000);
    for tag in old_tags {
        assert!(!bob.knows_session_tag(&tag));
    }
    assert!(bob.es_tags.is_empty(), "retired tags are unindexed");
}

#[test]
fn established_session_ignores_new_sessions() {
    let alice_kp = StaticKeypair::generate();        let bob_kp = StaticKeypair::generate();
    let a_pub = alice_kp.public;
    let b_pub = bob_kp.public;
    let mut alice = SessionManager::new(StaticKeypair::from_secret(alice_kp.secret.clone()));
    let mut bob = SessionManager::new(StaticKeypair::from_secret(bob_kp.secret.clone()));

    // The handshake is carried through to establishment, from New Session to
    // New Session Reply.
    let ns = alice.wrap(&b_pub, &[]).unwrap();
    assert_eq!(bob.unwrap(&ns).unwrap().kind, IncomingKind::NewSession);
    let nsr = bob.wrap(&a_pub, &[]).unwrap();
    assert_eq!(
        alice.unwrap(&nsr).unwrap().kind,
        IncomingKind::NewSessionReply
    );
    assert!(bob.is_established(&a_pub));

    // A fresh New Session from the same, already established, peer is ignored:
    // the returned blocks are empty, no reply is pending and the session
    // stays intact. The New Session carries the mandatory DateTime block, so
    // the freshness gate accepts it and it is the established-session check
    // that drops it.
    let payload =
        encode_blocks(&[datetime_now(), PayloadBlock::GarlicClove(vec![7])]).unwrap();
    let ns2 = create_new_session(&b_pub, Some(&alice_kp), &payload)
        .unwrap()
        .0;
    let inc = bob.unwrap(&ns2).unwrap();
    assert_eq!(inc.kind, IncomingKind::NewSession);
    assert!(inc.blocks.is_empty());
    assert!(bob.is_established(&a_pub));
    assert!(bob.due_reply_peers(wall_now() + 10).is_empty());
}

#[test]
fn inactivity_restart_and_handshake_expiry() {
    let (mut alice, mut bob) = pair();
    let a_pub = alice.static_public();
    let b_pub = bob.static_public();

    // The session is established first.
    let ns = alice.wrap(&b_pub, &[]).unwrap();
    bob.unwrap(&ns).unwrap();
    let nsr = bob.wrap(&a_pub, &[]).unwrap();
    alice.unwrap(&nsr).unwrap();
    assert!(alice.is_established(&b_pub));

    // Inactivity restart: a tick alone no longer drops the session; the next
    // send after the inactivity window restarts it with a fresh New Session,
    // while the old state keeps receiving until the 8 or 10 minute expiration.
    alice.tick_at(wall_now() + 121);
    assert!(
        alice.is_established(&b_pub),
        "inactivity alone does not drop an established session"
    );
    if let Some(peer) = alice.peers.get_mut(&b_pub) {
        peer.session.as_mut().unwrap().test_age_by(121);
    }
    // The next wrap begins a fresh New Session.
    let ns2 = alice.wrap(&b_pub, &[]).unwrap();
    assert_eq!(bob.unwrap(&ns2).unwrap().kind, IncomingKind::NewSession);

    // Outgoing handshake expiry: while the pending New Session is inside its
    // reply window, a same-shape retry resends it unchanged, keeping a single
    // responder session on the peer's side; past `NSR_TAG_LIFETIME_SECS` the
    // next wrap creates a fresh New Session with a fresh ephemeral.
    let (mut carol, mut dave) = pair();
    let d_pub = dave.static_public();
    let ns3 = carol.wrap(&d_pub, &[]).unwrap();
    let ns3_retry = carol.wrap(&d_pub, &[]).unwrap();
    assert_eq!(ns3, ns3_retry, "in-window retry resends the same NS");
    carol.tick_at(wall_now() + NSR_TAG_LIFETIME_SECS + 1);
    let ns4 = carol.wrap(&d_pub, &[]).unwrap();
    assert_ne!(ns3, ns4);
    assert_eq!(dave.unwrap(&ns4).unwrap().kind, IncomingKind::NewSession);
}

/// Before the New Session Reply arrives, a retransmission used to be recognised by
/// payload *length* alone. Two parallel streams with equal-length but different
/// requests then shared a single New Session: the second stream's SYN was silently
/// replaced by a copy of the first packet and never went out. Now only a
/// byte-identical payload counts as a retransmission.
#[test]
fn equal_length_new_session_payloads_do_not_collide() {
    let (mut alice, bob) = pair();
    let b_pub = bob.static_public();
    let request_a = [PayloadBlock::GarlicClove(b"GET /a.png".to_vec())];
    let request_b = [PayloadBlock::GarlicClove(b"GET /b.png".to_vec())];
    let first = alice.wrap(&b_pub, &request_a).unwrap();
    let second = alice.wrap(&b_pub, &request_b).unwrap();
    assert_ne!(
        first, second,
        "an equal-length but different payload must not reuse the pending New Session"
    );
    // A genuine retransmission of the same blocks is byte-identical to the
    // first packet.
    let retry = alice.wrap(&b_pub, &request_b).unwrap();
    assert_eq!(second, retry, "identical blocks resend the same New Session");
}

/// This is a clove body in the shape the send path builds: delivery
/// instructions, I2NP type, message id, expiration and payload.
fn clove_body(msg_id: u32, expiration: u32, payload: &[u8]) -> Vec<u8> {
    let mut body = vec![1u8 << 5];
    body.extend_from_slice(&[3u8; 32]);
    body.push(20); // The I2NP type byte 20 marks a DataMessage.
    body.extend_from_slice(&msg_id.to_be_bytes());
    body.extend_from_slice(&expiration.to_be_bytes());
    body.extend_from_slice(payload);
    body
}

/// A retransmitted clove differs only in its random message id and its expiration;
/// the pending New Session must still be reused rather than forking a fresh
/// ephemeral on every SYN retry.
#[test]
fn garlic_clove_retransmission_ignores_msg_id_and_expiration() {
    let (mut alice, bob) = pair();
    let b_pub = bob.static_public();
    let first = alice
        .wrap(
            &b_pub,
            &[PayloadBlock::GarlicClove(clove_body(7, 1_000, b"SYN"))],
        )
        .unwrap();
    let retry = alice
        .wrap(
            &b_pub,
            &[PayloadBlock::GarlicClove(clove_body(99, 1_500, b"SYN"))],
        )
        .unwrap();
    assert_eq!(first, retry, "same packet, fresh clove ids: same ephemeral");

    let different = alice
        .wrap(
            &b_pub,
            &[PayloadBlock::GarlicClove(clove_body(100, 1_500, b"FIN"))],
        )
        .unwrap();
    assert_ne!(
        first, different,
        "a different I2NP body must fork a new session"
    );
}

/// The leading DateTime is generated anew for each send, so an explicit
/// DateTime must not change the retransmission identity either.
#[test]
fn leading_datetime_is_not_part_of_the_retransmission_identity() {
    let (mut alice, bob) = pair();
    let b_pub = bob.static_public();
    let blocks = |ts: u32| {
        [
            PayloadBlock::DateTime(ts),
            PayloadBlock::GarlicClove(clove_body(1, 2_000, b"SYN")),
        ]
    };
    let first = alice.wrap(&b_pub, &blocks(100)).unwrap();
    let retry = alice.wrap(&b_pub, &blocks(200)).unwrap();
    assert_eq!(first, retry);
}

#[test]
fn pending_reply_expires_after_establish_timeout() {
    let (mut alice, mut bob) = pair();
    let b_pub = bob.static_public();
    let ns = alice.wrap(&b_pub, &[]).unwrap();
    assert_eq!(bob.unwrap(&ns).unwrap().kind, IncomingKind::NewSession);
    // Once the 15 s establish timeout has passed, the unanswered New Session
    // is dropped.
    bob.tick_at(wall_now() + 16);
    assert!(bob.due_reply_peers(wall_now() + 16).is_empty());
}

/// Bob's first New Session Reply is lost; his next send re-emits it under
/// the next reply tag, so Alice, still waiting in the NS-sent state,
/// completes the handshake instead of being black-holed for the 120 s
/// restart window (batch J).
#[test]
fn nsr_resend_recovers_lost_reply() {
    let (mut alice, mut bob) = pair();
    let a_pub = alice.static_public();
    let b_pub = bob.static_public();

    // Alice sends the New Session, and Bob records the pending reply.
    let ns = alice
        .wrap(&b_pub, &[PayloadBlock::GarlicClove(vec![1])])
        .unwrap();
    assert_eq!(bob.unwrap(&ns).unwrap().kind, IncomingKind::NewSession);

    // Bob's first New Session Reply is LOST in transit.
    let nsr1 = bob
        .wrap(&a_pub, &[PayloadBlock::GarlicClove(vec![2])])
        .unwrap();

    // Bob has more data to send, so the reply is re-emitted under the next
    // tag with the same encoded ephemeral.
    let nsr2 = bob
        .wrap(&a_pub, &[PayloadBlock::GarlicClove(vec![4])])
        .unwrap();
    assert_ne!(nsr2[..8], nsr1[..8], "fresh reply tag");
    assert_eq!(nsr2[8..40], nsr1[8..40], "same encoded ephemeral");

    // Alice, still in the NS-sent state, accepts the retransmitted reply.
    let inc = alice.unwrap(&nsr2).unwrap();
    assert_eq!(inc.kind, IncomingKind::NewSessionReply);
    assert!(matches!(
        inc.blocks.first(),
        Some(PayloadBlock::GarlicClove(d)) if d == &[4]
    ));
    assert!(alice.is_established(&b_pub));

    // Her first message clears Bob's retransmit state, and the paired session
    // then flows in both directions.
    let es = alice
        .wrap(&b_pub, &[PayloadBlock::GarlicClove(vec![5])])
        .unwrap();
    let inc = bob.unwrap(&es).unwrap();
    assert_eq!(inc.kind, IncomingKind::Existing);
    assert!(bob.is_established(&a_pub));
    let es2 = bob
        .wrap(&a_pub, &[PayloadBlock::GarlicClove(vec![6])])
        .unwrap();
    let inc = alice.unwrap(&es2).unwrap();
    assert_eq!(inc.kind, IncomingKind::Existing);
    assert!(matches!(
        inc.blocks.first(),
        Some(PayloadBlock::GarlicClove(d)) if d == &[6]
    ));
}
