//! An SSU2 session loopback integration test.
//!
//! Two in-process routers, carrying real X25519 and Ed25519 keys and real signed
//! RouterInfos, run the complete specification lifecycle over an in-memory pipe:
//!
//! SessionRequest -> Retry (token) -> SessionRequest -> SessionCreated ->
//! SessionConfirmed (single and fragmented, with out-of-order delivery) and its
//! RouterInfo signature, timestamp and `s` validation -> bidirectional data (I2NP
//! blocks, fragment reassembly, acks) -> Termination, together with clock-skew
//! rejection and the server-side connID routing registry.

use ed25519_dalek::SigningKey;
use i2p_core::i2p_base64;
use i2p_core::identity::IdentityEx;
use i2p_core::router_info::RouterInfo;
use i2p_crypto::sign::sign_bytes;
use i2p_transport_ssu2::registry::unmask_conn_id;
use i2p_transport_ssu2::handshake_spec::{build_retry, request_ephemeral};
use i2p_transport_ssu2::session_spec::{SpecSession, SpecState};
use i2p_transport_ssu2::wire::{
    address_data, datetime_block, first_fragment_block, follow_on_fragment_block, i2np_block,
    router_info_block_gzip, BlockType,
};
use i2p_i2np::msg::{I2npMessage, I2npMessageType};
use x25519_dalek::{PublicKey, StaticSecret};

const ALICE_SOURCE: u64 = 0x0102030405060708;
const BOB_SOURCE: u64 = 0x1112131415161718;
const DEST_CONN: u64 = 0x2122232425262728;
const TOKEN: u64 = 0x4142434445464748;

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

struct Router {
    static_secret: StaticSecret,
    static_public: PublicKey,
    intro: [u8; 32],
    ident_hash: [u8; 32],
    ri_bytes: Vec<u8>,
}

fn make_router(seed: u8) -> Router {
    let static_secret = StaticSecret::from([seed; 32]);
    let static_public = PublicKey::from(&static_secret);
    let intro = [seed + 1; 32];
    let sig_sk = SigningKey::from_bytes(&[seed + 2; 32]);
    let identity = IdentityEx::new_ed25519_x25519(
        &static_public.to_bytes(),
        &sig_sk.verifying_key().to_bytes(),
    );
    let ident_hash = *identity.ident_hash();
    // The published host is a loopback address: these fixtures handshake over
    // 127.0.0.1, and the host check matches against every source, with no loopback
    // exemption.
    let mut ri = RouterInfo::with_ssu2(
        identity,
        "127.0.0.1".into(),
        29181,
        i2p_base64::encode(static_public.to_bytes()),
        i2p_base64::encode(intro),
        String::new(),
    );
    ri.signature = sign_bytes(&sig_sk, &ri.canonical_bytes_without_sig());
    let ri_bytes = ri.serialize();
    Router {
        static_secret,
        static_public,
        intro,
        ident_hash,
        ri_bytes,
    }
}

fn frame(msg_type: I2npMessageType, msg_id: u32, payload: &[u8]) -> Vec<u8> {
    I2npMessage {
        msg_type,
        payload: payload.to_vec(),
    }
    .encode_ntcp2(msg_id, 0x6aa3dd9f)
}

/// Like [`make_router`], yet carrying a deterministic pseudo-random `pad` option of
/// about `filler_bytes` high-entropy raw bytes, so that the serialized RouterInfo
/// cannot be gzipped down below the single-part SessionConfirmed budget.
fn make_router_incompressible(seed: u8, filler_bytes: usize) -> Router {
    let static_secret = StaticSecret::from([seed; 32]);
    let static_public = PublicKey::from(&static_secret);
    let intro = [seed + 1; 32];
    let sig_sk = SigningKey::from_bytes(&[seed + 2; 32]);
    let identity = IdentityEx::new_ed25519_x25519(
        &static_public.to_bytes(),
        &sig_sk.verifying_key().to_bytes(),
    );
    let ident_hash = *identity.ident_hash();
    // The published host is again a loopback address (see `make_router`), and the
    // strict host check applies.
    let mut ri = RouterInfo::with_ssu2(
        identity,
        "127.0.0.1".into(),
        29181,
        i2p_base64::encode(static_public.to_bytes()),
        i2p_base64::encode(intro),
        String::new(),
    );
    let mut state = (seed as u64) ^ 0x9E37_79B9_7F4A_7C15;
    let mut filler = Vec::with_capacity(filler_bytes);
    for _ in 0..filler_bytes {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        filler.push((state >> 33) as u8);
    }
    // The wire format caps property values at 255 bytes, and `write_properties` skips
    // anything longer, so the filler is split into 180-byte chunks that encode to 240
    // base64 characters each.
    for (i, chunk) in filler.chunks(180).enumerate() {
        ri.properties
            .insert(format!("pad{i}"), i2p_base64::encode(chunk));
    }
    ri.signature = sign_bytes(&sig_sk, &ri.canonical_bytes_without_sig());
    let ri_bytes = ri.serialize();
    Router {
        static_secret,
        static_public,
        intro,
        ident_hash,
        ri_bytes,
    }
}

#[test]
fn full_loopback_with_token_retry() {
    let now = now_ms();
    let alice = make_router(0x11);
    let bob = make_router(0x21);

    let alice_addr: std::net::SocketAddr = "127.0.0.1:29181".parse().unwrap();
    let bob_addr: std::net::SocketAddr = "127.0.0.1:29182".parse().unwrap();

    let mut a = SpecSession::initiator(
        alice.static_secret,
        alice.intro,
        alice.ident_hash,
        ALICE_SOURCE,
        bob.static_public,
        bob.intro,
        bob.ident_hash,
        StaticSecret::from([0x31; 32]), // This static secret is X.
        StaticSecret::from([0x32; 32]), // This is X after the Retry.
    );
    let mut b = SpecSession::responder(
        bob.static_secret,
        bob.intro,
        bob.ident_hash,
        BOB_SOURCE,
        StaticSecret::from([0x41; 32]), // This static secret is Y.
        Some(TOKEN),
    );
    b.set_peer_addr(alice_addr);
    a.set_peer_addr(bob_addr);

    // Step 1: a SessionRequest with token=0 draws a Retry.
    let req = a.start_request(DEST_CONN, 0x31323334, 0, now, 29).unwrap();
    assert_eq!(unmask_conn_id(&bob.intro, &req), Some(DEST_CONN), "server routing");
    let replies = b.on_datagram(&req, now).unwrap();
    assert_eq!(replies.len(), 1, "Bob answers with a Retry");
    assert_eq!(b.state, SpecState::Idle, "Bob not committed by a bad token");

    // Step 2: Alice sends again with the token she received in the Retry.
    let replies = a.on_datagram(&replies[0], now).unwrap();
    assert_eq!(replies.len(), 1, "Alice re-sends the SessionRequest");
    assert_eq!(a.state, SpecState::RequestSent);
    assert_eq!(a.token, Some(TOKEN));

    // Step 3: Bob accepts the request and answers with SessionCreated.
    let replies = b.on_datagram(&replies[0], now).unwrap();
    assert_eq!(replies.len(), 1);
    assert_eq!(b.state, SpecState::CreatedSent);
    assert_eq!(a.on_datagram(&replies[0], now).unwrap(), Vec::<Vec<u8>>::new());
    assert_eq!(a.state, SpecState::CreatedSent);

    // Step 4: Alice supplies SessionConfirmed carrying her signed RouterInfo.
    let frags = a.build_session_confirmed(&alice.ri_bytes, now, 1600, 0).unwrap();
    assert_eq!(frags.len(), 1, "real RI fits a 1600-byte datagram");
    // As `ProcessSessionConfirmed` requires, the responder answers with a QuickAck.
    let acks = b.on_datagram(&frags[0], now).unwrap();
    assert_eq!(acks.len(), 1, "responder QuickAck");
    a.on_datagram(&acks[0], now).unwrap();
    assert_eq!(b.state, SpecState::Established);
    assert_eq!(b.peer_ident_hash, Some(alice.ident_hash));
    assert_eq!(b.peer_static, Some(alice.static_public));

    // Step 5: Alice sends an I2NP block to Bob in the data phase.
    let f1 = frame(I2npMessageType::DatabaseStore, 0x1234, b"loopback hello");
    let d = a.send_payload_with_ack(now, &i2np_block(&f1)).unwrap();
    assert_eq!(b.on_datagram(&d, now).unwrap(), Vec::<Vec<u8>>::new());
    let (msg_id, recv) = b.poll_received_frame().unwrap();
    assert_eq!(msg_id, 0x1234);
    assert_eq!(recv, f1);

    // Step 6: Bob sends data to Alice and acknowledges her packet.
    let f2 = frame(I2npMessageType::DatabaseLookup, 0x5678, b"reply");
    let d = b.send_payload_with_ack(now, &i2np_block(&f2)).unwrap();
    // Bob addresses his data packet to Alice's connection identifier, `ALICE_SOURCE`.
    assert_eq!(unmask_conn_id(&alice.intro, &d), Some(ALICE_SOURCE));
    assert_eq!(a.on_datagram(&d, now).unwrap(), Vec::<Vec<u8>>::new());
    assert_eq!(a.poll_received_frame().unwrap().0, 0x5678);
    // Acks accumulate as the protocol intends: Bob's QuickAck after SessionConfirmed
    // still acknowledges nothing (an empty ack, for `ackThrough == 0` is ignored), and
    // his data packet acknowledges Alice's data packet number 1, since her
    // SessionConfirmed consumed number 0 (spec section 3.5); the termination reply
    // carries no ack block.
    assert_eq!(
        a.acked_ranges,
        vec![i2p_transport_ssu2::data_phase::AckRange { low: 1, high: 1 }]
    );

    // Step 7: Alice opens the termination handshake with reason 0, and Bob replies with
    // reason 1.
    let term = a.send_termination(0).unwrap();
    assert_eq!(a.state, SpecState::Closing);
    assert_eq!(a.last_termination_reason, Some(0), "own reason, i2pd RequestTermination");
    let replies = b.on_datagram(&term, now).unwrap();
    assert_eq!(replies.len(), 1, "Bob answers with his own termination");
    // Bob's field records the reason with which he replied, for `RequestTermination`
    // overwrites `m_TerminationReason` with TerminationReceived = 1.
    assert_eq!(b.last_termination_reason, Some(1));
    assert_eq!(b.state, SpecState::Closing);
    // The reply carrying reason 1 reaches Alice and confirms the close, while her own
    // recorded reason stays untouched, the state named `ClosingConfirmed`.
    assert_eq!(a.on_datagram(&replies[0], now).unwrap(), Vec::<Vec<u8>>::new());
    assert_eq!(a.last_termination_reason, Some(0));
    assert!(a.closing_confirmed());
    assert_eq!(a.state, SpecState::Closing);
}

/// Drives a fresh pair, within a single test, to the point where Alice must build
/// SessionConfirmed: a SessionRequest with the shared token, followed by
/// SessionCreated.
fn pair_ready_for_confirmed(
    alice: &Router,
    bob: &Router,
    port: u16,
) -> (SpecSession, SpecSession) {
    let now = now_ms();
    let alice_addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let bob_addr: std::net::SocketAddr = format!("127.0.0.1:{}", port + 1).parse().unwrap();
    let mut a = SpecSession::initiator(
        alice.static_secret.clone(),
        alice.intro,
        alice.ident_hash,
        ALICE_SOURCE,
        bob.static_public,
        bob.intro,
        bob.ident_hash,
        StaticSecret::from([0x71; 32]),
        StaticSecret::from([0x72; 32]),
    );
    let mut b = SpecSession::responder(
        bob.static_secret.clone(),
        bob.intro,
        bob.ident_hash,
        BOB_SOURCE,
        StaticSecret::from([0x73; 32]),
        Some(TOKEN),
    );
    b.set_peer_addr(alice_addr);
    a.set_peer_addr(bob_addr);
    let req = a.start_request(DEST_CONN, 0x31323334, TOKEN, now, 29).unwrap();
    let created = b.on_datagram(&req, now).unwrap();
    assert_eq!(b.state, SpecState::CreatedSent);
    assert!(a.on_datagram(&created[0], now).unwrap().is_empty());
    assert_eq!(a.state, SpecState::CreatedSent);
    (a, b)
}

/// A Retry is honoured only once and only for our own connection identifier, and
/// the SessionRequest that follows it is encrypted under a **fresh** ephemeral key
/// (spec section 4.3: ephemeral keys MUST never be reused; the old code
/// re-encrypted a new request with the same X at nonce 0).
#[test]
fn retry_is_accepted_once_and_rekeys_the_request() {
    let now = now_ms();
    let alice = make_router(0x1B);
    let bob = make_router(0x2B);
    let alice_addr: std::net::SocketAddr = "127.0.0.1:39281".parse().unwrap();
    let bob_addr: std::net::SocketAddr = "127.0.0.1:39282".parse().unwrap();
    let mut a = SpecSession::initiator(
        alice.static_secret,
        alice.intro,
        alice.ident_hash,
        ALICE_SOURCE,
        bob.static_public,
        bob.intro,
        bob.ident_hash,
        StaticSecret::from([0x61; 32]),
        StaticSecret::from([0x62; 32]),
    );
    let mut b = SpecSession::responder(
        bob.static_secret,
        bob.intro,
        bob.ident_hash,
        BOB_SOURCE,
        StaticSecret::from([0x63; 32]),
        Some(TOKEN),
    );
    b.set_peer_addr(alice_addr);
    a.set_peer_addr(bob_addr);

    let first = a.start_request(DEST_CONN, 0x31323334, 0, now, 29).unwrap();
    let x_first = request_ephemeral(&first, &bob.intro).expect("ephemeral X");
    let retry = b.on_datagram(&first, now).unwrap();
    assert_eq!(b.state, SpecState::Idle, "bad token: Bob keeps no state");

    // The second request carries a different X from the first.
    let second = a.on_datagram(&retry[0], now).unwrap().pop().unwrap();
    let x_second = request_ephemeral(&second, &bob.intro).expect("ephemeral X");
    assert_ne!(
        x_first, x_second,
        "a Retry must never lead to an ephemeral-key reuse"
    );
    assert_eq!(a.token, Some(TOKEN));
    assert_eq!(a.state, SpecState::RequestSent);

    // A second Retry bearing another token is ignored, as the outbound establishment
    // state requires: the exchange does not restart.
    let retry2 = build_retry(
        &bob.intro,
        BOB_SOURCE,
        ALICE_SOURCE,
        0x51525355,
        2,
        now,
        alice_addr,
        None,
        Some(0xDEAD_BEEF),
        29,
    );
    assert!(a.on_datagram(&retry2, now).unwrap().is_empty());
    assert_eq!(a.token, Some(TOKEN), "the first token stays in force");

    // A Retry addressed to another connection identifier is not ours either (spec
    // section 4.4).
    let retry3 = build_retry(
        &bob.intro,
        BOB_SOURCE,
        ALICE_SOURCE ^ 1,
        0x51525356,
        2,
        now,
        alice_addr,
        None,
        Some(0x0102_0304),
        29,
    );
    assert!(a.on_datagram(&retry3, now).unwrap().is_empty());
    assert_eq!(a.state, SpecState::RequestSent);
}

/// The confirmation carries only a small random Padding block and never a fill up
/// to the local MTU, while a RouterInfo larger than two packets is fragmented and
/// reassembled, the specification allowing up to 15 parts (section 4.5).
#[test]
fn confirm_padding_stays_small_and_large_ris_use_more_fragments() {
    let now = now_ms();

    // (a) A normal RouterInfo fits in one datagram, far below the 1280-byte floor.
    let alice = make_router(0x27);
    let bob = make_router(0x28);
    let (mut a, _b) = pair_ready_for_confirmed(&alice, &bob, 39481);
    let frags = a
        .build_session_confirmed(&alice.ri_bytes, now, 1500, 0)
        .unwrap();
    assert_eq!(frags.len(), 1);
    assert!(
        frags[0].len() + 20 + 8 < 1280,
        "a normal RouterInfo must not be padded towards the MTU ({} bytes)",
        frags[0].len() + 28
    );

    // Even the maximum jitter adds only a 15-byte Padding block, 3 + 15 bytes and
    // nothing more.
    let (mut a15, _b15) = pair_ready_for_confirmed(&alice, &bob, 39483);
    let frags15 = a15
        .build_session_confirmed(&alice.ri_bytes, now, 1500, 15)
        .unwrap();
    assert_eq!(frags15.len(), 1);
    assert_eq!(
        frags15[0].len(),
        frags[0].len() + 3 + 15,
        "only a small random Padding block is appended"
    );

    // (b) An incompressible RouterInfo demands three fragments or more.
    let alice_big = make_router_incompressible(0x2B, 2600);
    let bob_big = make_router(0x2C);
    let (mut ab, mut bb) = pair_ready_for_confirmed(&alice_big, &bob_big, 39485);
    let frags = ab
        .build_session_confirmed(&alice_big.ri_bytes, now, 1280, 0)
        .unwrap();
    assert!(
        (3..=15).contains(&frags.len()),
        "expected 3..=15 fragments, got {}",
        frags.len()
    );
    for (i, d) in frags.iter().enumerate() {
        assert!(
            d.len() + 20 + 8 <= 1280,
            "fragment {i} is {} + 28 bytes, above the 1280 ceiling",
            d.len()
        );
    }

    // They are delivered in reverse order and with a duplicate besides: Bob buffers
    // them by index and reassembles once every part is present.
    for i in (0..frags.len()).rev() {
        let out = bb.on_datagram(&frags[i], now).unwrap();
        if i == 0 {
            assert_eq!(out.len(), 1, "QuickAck after the last missing fragment");
        } else {
            assert!(out.is_empty());
            if i == 1 {
                assert!(
                    bb.on_datagram(&frags[1], now).unwrap().is_empty(),
                    "a repeated fragment is tolerated (i2pd)"
                );
                assert_eq!(bb.state, SpecState::CreatedSent);
            }
        }
    }
    assert_eq!(bb.state, SpecState::Established);
    assert_eq!(bb.peer_ident_hash, Some(alice_big.ident_hash));
    assert_eq!(bb.peer_static, Some(alice_big.static_public));
}

/// A stale token in the first request must not block the single Retry our peer is
/// allowed to send; only a Retry *already accepted* does.
#[test]
fn a_stale_token_still_gets_exactly_one_retry() {
    let now = now_ms();
    let alice = make_router(0x1D);
    let bob = make_router(0x2D);
    let alice_addr: std::net::SocketAddr = "127.0.0.1:39291".parse().unwrap();
    let bob_addr: std::net::SocketAddr = "127.0.0.1:39292".parse().unwrap();
    let mut a = SpecSession::initiator(
        alice.static_secret,
        alice.intro,
        alice.ident_hash,
        ALICE_SOURCE,
        bob.static_public,
        bob.intro,
        bob.ident_hash,
        StaticSecret::from([0x64; 32]),
        StaticSecret::from([0x65; 32]),
    );
    let mut b = SpecSession::responder(
        bob.static_secret,
        bob.intro,
        bob.ident_hash,
        BOB_SOURCE,
        StaticSecret::from([0x66; 32]),
        Some(TOKEN),
    );
    b.set_peer_addr(alice_addr);
    a.set_peer_addr(bob_addr);

    let stale = a
        .start_request(DEST_CONN, 0x31323334, 0x0BAD_0BAD, now, 29)
        .unwrap();
    let retry = b.on_datagram(&stale, now).unwrap();
    assert_eq!(b.state, SpecState::Idle, "an unknown token keeps no state");
    let second = a.on_datagram(&retry[0], now).unwrap().pop().unwrap();
    assert!(!second.is_empty(), "the Retry is accepted and re-keys");
    assert_eq!(a.token, Some(TOKEN));

    // Now a second Retry is ignored, for one restart is permitted per handshake.
    let retry2 = build_retry(
        &bob.intro,
        BOB_SOURCE,
        ALICE_SOURCE,
        0x51525357,
        2,
        now,
        alice_addr,
        None,
        Some(0xDEAD_BEEF),
        29,
    );
    assert!(a.on_datagram(&retry2, now).unwrap().is_empty());
    assert_eq!(a.token, Some(TOKEN));
}

/// A retransmitted SessionConfirmed, whose QuickAck Alice never received, must be
/// answered with a fresh QuickAck once Bob is established; the reference rule for
/// `ProcessData` is that when the type is not Data and the session is established,
/// a QuickAck is sent in case the packet was a SessionConfirmed. Batch J: such
/// packets used to be dropped, so one lost QuickAck killed Alice's handshake on her
/// connect timer. A Retry carrying reason 20 declares that Bob cannot serve the
/// requested hybrid version on his path. The handshake then fails instead of
/// silently re-requesting the classic mode (the version came from the peer's
/// advertised capabilities and our thresholds, a smaller path must not weaken the
/// crypto), and the selected version is not rewritten behind the caller's back.
#[test]
fn version_retry_fails_the_handshake_without_downgrading() {
    let now = now_ms();
    let alice = make_router(0x19);
    let bob = make_router(0x29);
    let alice_addr: std::net::SocketAddr = "127.0.0.1:39181".parse().unwrap();
    let bob_addr: std::net::SocketAddr = "127.0.0.1:39182".parse().unwrap();
    let mut a = SpecSession::initiator(
        alice.static_secret,
        alice.intro,
        alice.ident_hash,
        ALICE_SOURCE,
        bob.static_public,
        bob.intro,
        bob.ident_hash,
        StaticSecret::from([0x51; 32]),
        StaticSecret::from([0x52; 32]),
    );
    a.set_peer_addr(bob_addr);
    a.enable_pq768(1500, false);
    let _req = a.start_request(DEST_CONN, 0x31323334, TOKEN, now, 29).unwrap();
    assert_eq!(a.version(), 4, "ML-KEM-768 selected for this dial");

    let retry = i2p_transport_ssu2::handshake_spec::build_retry(
        &bob.intro,
        BOB_SOURCE,
        ALICE_SOURCE,
        0x51525354,
        2,
        now,
        alice_addr,
        Some(i2p_transport_ssu2::handshake_spec::TERMINATION_REASON_VERSION),
        None,
        29,
    );
    let replies = a.on_datagram(&retry, now).unwrap();
    assert!(
        replies.is_empty(),
        "no classic SessionRequest may be re-sent"
    );
    assert_eq!(a.state, SpecState::Closed, "the handshake fails");
    assert_eq!(a.version(), 4, "the selected version stays untouched");
    assert!(a.pq_hybrid, "no implicit downgrade to the classic mode");
}

/// The `SessionConfirmed` budget derives from the smaller **full IP** ceiling with
/// the family's IP and UDP headers, so that every serialized fragment, in one- or
/// multi-part form and over IPv4 or IPv6 alike, lands inside that ceiling. Since
/// the one-part form is *not* padded up to the ceiling any longer: a normal
/// RouterInfo goes out as a small datagram carrying only small random padding,
/// while a large one is fragmented at the protocol-safe size; the responder
/// reassembles the IPv4 forms.
#[test]
fn session_confirmed_never_exceeds_the_full_ip_ceiling() {
    use i2p_transport_ssu2::wire::{
        SSU2_IPV4_HEADER_SIZE, SSU2_IPV6_HEADER_SIZE, SSU2_UDP_HEADER_SIZE,
    };
    let now = now_ms();
    for &ipv6 in &[false, true] {
        for &ceiling in &[1280usize, 1500] {
            for &big in &[false, true] {
                let alice = if big {
                    // The RouterInfo is larger than one part of the largest ceiling,
                    // yet small enough for two parts of the smallest.
                    make_router_incompressible(0x61, 1100)
                } else {
                    make_router(0x63)
                };
                let bob = make_router(0x65);
                let alice_addr: std::net::SocketAddr = if ipv6 {
                    "[::1]:49281".parse().unwrap()
                } else {
                    "127.0.0.1:49281".parse().unwrap()
                };
                let bob_addr: std::net::SocketAddr = if ipv6 {
                    "[::1]:49282".parse().unwrap()
                } else {
                    "127.0.0.1:49282".parse().unwrap()
                };
                let mut a = SpecSession::initiator(
                    alice.static_secret,
                    alice.intro,
                    alice.ident_hash,
                    ALICE_SOURCE,
                    bob.static_public,
                    bob.intro,
                    bob.ident_hash,
                    StaticSecret::from([0x71; 32]),
                    StaticSecret::from([0x72; 32]),
                );
                let mut b = SpecSession::responder(
                    bob.static_secret,
                    bob.intro,
                    bob.ident_hash,
                    BOB_SOURCE,
                    StaticSecret::from([0x73; 32]),
                    Some(TOKEN),
                );
                b.set_peer_addr(alice_addr);
                a.set_peer_addr(bob_addr);
                let req = a.start_request(DEST_CONN, 0x31323334, TOKEN, now, 29).unwrap();
                let created = b.on_datagram(&req, now).unwrap();
                a.on_datagram(&created[0], now).unwrap();

                let frags = a
                    .build_session_confirmed(&alice.ri_bytes, now, ceiling, 0)
                    .unwrap();
                let ip_udp = if ipv6 {
                    SSU2_IPV6_HEADER_SIZE
                } else {
                    SSU2_IPV4_HEADER_SIZE
                } + SSU2_UDP_HEADER_SIZE;
                let family = if ipv6 { "IPv6" } else { "IPv4" };
                for (i, d) in frags.iter().enumerate() {
                    assert!(
                        d.len() + ip_udp <= ceiling,
                        "{family} ceiling {ceiling}: fragment {i} is {} + {ip_udp} bytes",
                        d.len()
                    );
                }
                if big {
                    assert_eq!(frags.len(), 2, "{family} {ceiling}: two-part form");
                } else {
                    assert_eq!(frags.len(), 1, "{family} {ceiling}: one-part form");
                    assert!(
                        frags[0].len() + ip_udp + 64 < ceiling,
                        "{family} {ceiling}: the one-part form stays small \
                         ({} + {ip_udp} bytes), not padded to the ceiling",
                        frags[0].len()
                    );
                }
                if !ipv6 {
                    // The fixture RouterInfo publishes an IPv4 host, so the responder's
                    // address check runs for that family alone.
                    for (i, d) in frags.iter().enumerate() {
                        let out = b.on_datagram(d, now).unwrap();
                        if i + 1 == frags.len() {
                            assert_eq!(out.len(), 1, "QuickAck after the last fragment");
                        }
                    }
                    assert_eq!(b.state, SpecState::Established);
                }
            }
        }
    }
}

#[test]
fn retransmitted_session_confirmed_gets_fresh_quick_ack() {
    let now = now_ms();
    let alice = make_router(0x11);
    let bob = make_router(0x21);

    let alice_addr: std::net::SocketAddr = "127.0.0.1:29181".parse().unwrap();
    let bob_addr: std::net::SocketAddr = "127.0.0.1:29182".parse().unwrap();

    let mut a = SpecSession::initiator(
        alice.static_secret,
        alice.intro,
        alice.ident_hash,
        ALICE_SOURCE,
        bob.static_public,
        bob.intro,
        bob.ident_hash,
        StaticSecret::from([0x31; 32]),
        StaticSecret::from([0x32; 32]),
    );
    let mut b = SpecSession::responder(
        bob.static_secret,
        bob.intro,
        bob.ident_hash,
        BOB_SOURCE,
        StaticSecret::from([0x41; 32]),
        Some(TOKEN),
    );
    b.set_peer_addr(alice_addr);
    a.set_peer_addr(bob_addr);

    let req = a.start_request(DEST_CONN, 0x31323334, 0, now, 29).unwrap();
    let replies = b.on_datagram(&req, now).unwrap();
    let replies = a.on_datagram(&replies[0], now).unwrap(); // The request uses the token obtained from the Retry.
    let replies = b.on_datagram(&replies[0], now).unwrap(); // This reply is SessionCreated.
    a.on_datagram(&replies[0], now).unwrap();
    let frags = a
        .build_session_confirmed(&alice.ri_bytes, now, 1600, 0)
        .unwrap();
    let acks = b.on_datagram(&frags[0], now).unwrap();
    assert_eq!(acks.len(), 1, "initial QuickAck");
    assert_eq!(b.state, SpecState::Established);

    // The QuickAck was lost on the way: Alice retransmits SessionConfirmed, and Bob
    // acknowledges it again instead of letting the packet fall.
    let acks2 = b.on_datagram(&frags[0], now).unwrap();
    assert_eq!(acks2.len(), 1, "fresh QuickAck for the retransmit");
    assert_ne!(acks2[0], acks[0], "a new packet, not a replay");
    // Alice still accepts the acknowledgement, for she retries the Confirmed until an
    // Ack arrives.
    assert!(a.on_datagram(&acks2[0], now).is_ok());
}

/// Only an **authenticated** handshake datagram may prove a path MTU. A forged
/// `SessionConfirmed`, with a valid header and a corrupted AEAD tag, must leave
/// `probe_mtu`, `large_mtu`, `data_mtu` and the payload budget untouched, while a
/// genuine one-packet confirmation is a *lower* bound only and must not cap the
/// ceiling.
#[test]
fn unauthenticated_confirmed_datagram_does_not_change_mtu() {
    let now = now_ms();
    let alice = make_router(0x11);
    let bob = make_router(0x21);

    let alice_addr: std::net::SocketAddr = "127.0.0.1:29181".parse().unwrap();
    let bob_addr: std::net::SocketAddr = "127.0.0.1:29182".parse().unwrap();

    let mut a = SpecSession::initiator(
        alice.static_secret,
        alice.intro,
        alice.ident_hash,
        ALICE_SOURCE,
        bob.static_public,
        bob.intro,
        bob.ident_hash,
        StaticSecret::from([0x31; 32]),
        StaticSecret::from([0x32; 32]),
    );
    let mut b = SpecSession::responder(
        bob.static_secret,
        bob.intro,
        bob.ident_hash,
        BOB_SOURCE,
        StaticSecret::from([0x41; 32]),
        Some(TOKEN),
    );
    b.set_peer_addr(alice_addr);
    a.set_peer_addr(bob_addr);

    let req = a.start_request(DEST_CONN, 0x31323334, 0, now, 29).unwrap();
    let replies = b.on_datagram(&req, now).unwrap();
    let replies = a.on_datagram(&replies[0], now).unwrap();
    let replies = b.on_datagram(&replies[0], now).unwrap();
    a.on_datagram(&replies[0], now).unwrap();
    assert_eq!(b.state, SpecState::CreatedSent);

    // With a 1300-byte confirmation budget the RouterInfo fits in one datagram,
    // which is only as large as the RouterInfo plus its small padding, and so it
    // cannot prove anything above the 1280-byte floor.
    let frags = a
        .build_session_confirmed(&alice.ri_bytes, now, 1300, 0)
        .unwrap();
    assert_eq!(frags.len(), 1);
    let mut forged = frags[0].clone();
    let last = forged.len() - 1;
    forged[last] ^= 0xFF; // This flip corrupts the AEAD tag.
    let before = (
        b.inbound_mtu_hint(),
        b.large_mtu,
        b.data_mtu,
        b.max_payload,
    );
    assert!(
        b.on_datagram(&forged, now).is_err(),
        "a forged confirmation must be rejected"
    );
    assert_eq!(b.state, SpecState::CreatedSent);
    assert_eq!(
        (
            b.inbound_mtu_hint(),
            b.large_mtu,
            b.data_mtu,
            b.max_payload
        ),
        before,
        "an unauthenticated datagram must not move any MTU state"
    );

    // The genuine datagram is accepted; being small, with only small random
    // padding, it proves nothing above the protocol floor, so the ceiling stays at
    // our own path MTU and the working MTU remains 1280.
    b.on_datagram(&frags[0], now).unwrap();
    assert_eq!(b.state, SpecState::Established);
    assert_eq!(
        b.proven_out_mtu(),
        i2p_transport_ssu2::wire::SSU2_MIN_PACKET_SIZE,
        "an inbound confirmation never lifts the outbound data MTU (plan Step 2.1)"
    );
    assert_eq!(
        b.large_mtu,
        i2p_transport_ssu2::wire::SSU2_MAX_PACKET_SIZE,
        "one authenticated packet is a floor, not a ceiling"
    );
    assert_eq!(b.data_mtu, i2p_transport_ssu2::wire::SSU2_MIN_PACKET_SIZE);
    assert_eq!(
        b.max_payload,
        i2p_transport_ssu2::wire::data_payload_for_mtu(
            i2p_transport_ssu2::wire::SSU2_MIN_PACKET_SIZE,
            false
        )
    );
}

/// As `HandleAddress` describes, an in-session Address block reports the endpoint
/// from which the sender observes us, and the session exposes it for the router's
/// NAT state.
#[test]
fn address_block_reports_observed_endpoint() {
    let now = now_ms();
    let alice = make_router(0x91);
    let bob = make_router(0xA1);
    let alice_addr: std::net::SocketAddr = "127.0.0.1:39181".parse().unwrap();

    let mut a = SpecSession::initiator(
        alice.static_secret,
        alice.intro,
        alice.ident_hash,
        ALICE_SOURCE,
        bob.static_public,
        bob.intro,
        bob.ident_hash,
        StaticSecret::from([0xB1; 32]),
        StaticSecret::from([0xB2; 32]),
    );
    let mut b = SpecSession::responder(
        bob.static_secret,
        bob.intro,
        bob.ident_hash,
        BOB_SOURCE,
        StaticSecret::from([0xC1; 32]),
        Some(TOKEN),
    );
    b.set_peer_addr(alice_addr);

    // The session is established directly, with the right token.
    let req = a.start_request(DEST_CONN, 0x31323334, TOKEN, now, 29).unwrap();
    let created = b.on_datagram(&req, now).unwrap();
    a.on_datagram(&created[0], now).unwrap();
    let frags = a.build_session_confirmed(&alice.ri_bytes, now, 1600, 0).unwrap();
    b.on_datagram(&frags[0], now).unwrap();
    assert_eq!(b.state, SpecState::Established);

    // Bob tells Alice the endpoint from which he sees her.
    let observed: std::net::SocketAddr = "198.51.100.7:39181".parse().unwrap();
    let ad = address_data(observed);
    let mut block = Vec::with_capacity(3 + ad.len());
    block.push(BlockType::Address as u8);
    block.extend_from_slice(&(ad.len() as u16).to_be_bytes());
    block.extend_from_slice(&ad);
    let d = b.send_payload_with_ack(now, &block).unwrap();
    assert_eq!(a.on_datagram(&d, now).unwrap(), Vec::<Vec<u8>>::new());
    // The socket source did NOT change; only the reported endpoint is taken.
    assert_eq!(a.take_received_address(), Some(observed));
    assert_eq!(a.take_received_address(), None, "drained on take");
}

/// Responder-side handshake clock skew: a SessionRequest whose DateTime deviates by
/// more than `SSU2_CLOCK_SKEW` (60 s) is answered with a Retry carrying reason 7, and
/// Bob never admits the session, following `HandleDateTime` in `SessionRequestReceived`
/// through to `SendRetry`.
#[test]
fn session_request_clock_skew_terminates() {
    let now = now_ms();
    let alice = make_router(0x91);
    let bob = make_router(0xA1);
    let alice_addr: std::net::SocketAddr = "127.0.0.1:49181".parse().unwrap();

    let mut a = SpecSession::initiator(
        alice.static_secret,
        alice.intro,
        alice.ident_hash,
        ALICE_SOURCE,
        bob.static_public,
        bob.intro,
        bob.ident_hash,
        StaticSecret::from([0xB1; 32]),
        StaticSecret::from([0xB2; 32]),
    );
    let mut b = SpecSession::responder(
        bob.static_secret,
        bob.intro,
        bob.ident_hash,
        BOB_SOURCE,
        StaticSecret::from([0xC1; 32]),
        Some(TOKEN),
    );
    b.set_peer_addr(alice_addr);

    // Alice's clock runs two minutes ahead of Bob's.
    let req = a
        .start_request(DEST_CONN, 0x31323334, TOKEN, now + 120_000, 29)
        .unwrap();
    let replies = b.on_datagram(&req, now).unwrap();
    assert_eq!(replies.len(), 1, "Bob answers with a Retry");
    let info = i2p_transport_ssu2::handshake_spec::parse_retry(&bob.intro, &replies[0]).unwrap();
    assert_eq!(info.termination_reason, Some(7), "clock-skew reason");
    assert_eq!(b.last_termination_reason, Some(7));
    assert_eq!(b.state, SpecState::Closing, "session never admitted");
}

/// Initiator-side handshake clock skew: the peer's SessionCreated carries a skewed
/// DateTime, yet the handshake continues and the session records the fact for the
/// router, following `HandleDateTime` in `SessionCreatedReceived`.
#[test]
fn session_created_clock_skew_is_surfaced() {
    let now = now_ms();
    let alice = make_router(0xD1);
    let bob = make_router(0xE1);
    let alice_addr: std::net::SocketAddr = "127.0.0.1:59181".parse().unwrap();

    let mut a = SpecSession::initiator(
        alice.static_secret,
        alice.intro,
        alice.ident_hash,
        ALICE_SOURCE,
        bob.static_public,
        bob.intro,
        bob.ident_hash,
        StaticSecret::from([0xF1; 32]),
        StaticSecret::from([0xF2; 32]),
    );
    let mut b = SpecSession::responder(
        bob.static_secret,
        bob.intro,
        bob.ident_hash,
        BOB_SOURCE,
        StaticSecret::from([0x11; 32]),
        Some(TOKEN),
    );
    b.set_peer_addr(alice_addr);

    let req = a.start_request(DEST_CONN, 0x31323334, TOKEN, now, 29).unwrap();
    let created = b.on_datagram(&req, now).unwrap();
    assert!(!a.peer_clock_skew);
    // Alice's own clock runs two minutes ahead at the moment SessionCreated arrives.
    a.on_datagram(&created[0], now + 120_000).unwrap();
    assert_eq!(a.state, SpecState::CreatedSent, "handshake continues");
    assert!(a.peer_clock_skew, "skew surfaced to the router");

    // The handshake nevertheless runs to completion.
    let frags = a
        .build_session_confirmed(&alice.ri_bytes, now + 120_000, 1600, 0)
        .unwrap();
    b.on_datagram(&frags[0], now).unwrap();
    assert_eq!(b.state, SpecState::Established);
}

/// A data-phase PathChallenge is echoed as a PathResponse carrying the same 8 bytes,
/// and the initiator surfaces that response exactly once (`eSSU2BlkPathChallenge` and
/// `eSSU2BlkPathResponse`).
#[test]
fn path_challenge_echo_and_response() {
    let now = now_ms();
    let alice = make_router(0xD5);
    let bob = make_router(0xE5);
    let alice_addr: std::net::SocketAddr = "127.0.0.1:59681".parse().unwrap();

    let mut a = SpecSession::initiator(
        alice.static_secret,
        alice.intro,
        alice.ident_hash,
        ALICE_SOURCE,
        bob.static_public,
        bob.intro,
        bob.ident_hash,
        StaticSecret::from([0xD6; 32]),
        StaticSecret::from([0xD7; 32]),
    );
    let mut b = SpecSession::responder(
        bob.static_secret,
        bob.intro,
        bob.ident_hash,
        BOB_SOURCE,
        StaticSecret::from([0xE6; 32]),
        Some(TOKEN),
    );
    b.set_peer_addr(alice_addr);

    let req = a.start_request(DEST_CONN, 0x31323334, TOKEN, now, 29).unwrap();
    let created = b.on_datagram(&req, now).unwrap();
    a.on_datagram(&created[0], now).unwrap();
    let frags = a.build_session_confirmed(&alice.ri_bytes, now, 1600, 0).unwrap();
    let quick_acks = b.on_datagram(&frags[0], now).unwrap();
    assert_eq!(b.state, SpecState::Established);
    // Bob's QuickAck lets Alice leave `ConfirmedSent`, as `HandleAck` provides.
    a.on_datagram(&quick_acks[0], now).unwrap();
    assert_eq!(a.state, SpecState::Established);

    let data = [0xA5; 8];
    let chal = a
        .send_path_challenge(data, now, alice_addr)
        .unwrap();
    let replies = b.on_datagram(&chal, now).unwrap();
    assert_eq!(replies.len(), 1, "Bob answers with a PathResponse");
    assert!(a.take_path_response().is_none());
    a.on_datagram(&replies[0], now).unwrap();
    assert_eq!(a.take_path_response(), Some(data));
    assert!(a.take_path_response().is_none(), "consumed once");
}

/// A NewToken block received in the data phase is stored for future sessions to that
/// endpoint (`eSSU2BlkNewToken`).
#[test]
fn data_phase_new_token_is_stored() {
    let now = now_ms();
    let alice = make_router(0xD8);
    let bob = make_router(0xE8);
    let alice_addr: std::net::SocketAddr = "127.0.0.1:59781".parse().unwrap();

    let mut a = SpecSession::initiator(
        alice.static_secret,
        alice.intro,
        alice.ident_hash,
        ALICE_SOURCE,
        bob.static_public,
        bob.intro,
        bob.ident_hash,
        StaticSecret::from([0xD9; 32]),
        StaticSecret::from([0xDA; 32]),
    );
    let mut b = SpecSession::responder(
        bob.static_secret,
        bob.intro,
        bob.ident_hash,
        BOB_SOURCE,
        StaticSecret::from([0xE9; 32]),
        Some(TOKEN),
    );
    b.set_peer_addr(alice_addr);

    let req = a.start_request(DEST_CONN, 0x31323334, TOKEN, now, 29).unwrap();
    let created = b.on_datagram(&req, now).unwrap();
    a.on_datagram(&created[0], now).unwrap();
    let frags = a.build_session_confirmed(&alice.ri_bytes, now, 1600, 0).unwrap();
    b.on_datagram(&frags[0], now).unwrap();

    let expires = (now / 1000) as u32 + 3600;
    let blk = i2p_transport_ssu2::wire::new_token_block(expires, 0xDEAD_BEEF);
    let d = b.send_payload_with_ack(now, &blk).unwrap();
    a.on_datagram(&d, now).unwrap();
    assert_eq!(a.take_received_new_token(), Some((0xDEAD_BEEF, expires)));
}

#[test]
fn termination_flow_and_clock_skew() {
    let now = now_ms();
    let alice = make_router(0x51);
    let bob = make_router(0x61);
    let alice_addr: std::net::SocketAddr = "127.0.0.1:39181".parse().unwrap();

    let mut a = SpecSession::initiator(
        alice.static_secret,
        alice.intro,
        alice.ident_hash,
        ALICE_SOURCE,
        bob.static_public,
        bob.intro,
        bob.ident_hash,
        StaticSecret::from([0x71; 32]),
        StaticSecret::from([0x72; 32]),
    );
    let mut b = SpecSession::responder(
        bob.static_secret,
        bob.intro,
        bob.ident_hash,
        BOB_SOURCE,
        StaticSecret::from([0x81; 32]),
        Some(TOKEN),
    );
    b.set_peer_addr(alice_addr);

    // With the right token in hand, the session establishes without a Retry.
    let req = a.start_request(DEST_CONN, 0x31323334, TOKEN, now, 29).unwrap();
    let created = b.on_datagram(&req, now).unwrap();
    a.on_datagram(&created[0], now).unwrap();
    let frags = a.build_session_confirmed(&alice.ri_bytes, now, 1600, 0).unwrap();
    let quick_acks = b.on_datagram(&frags[0], now).unwrap();
    assert_eq!(b.state, SpecState::Established);
    // Bob's QuickAck releases Alice from `ConfirmedSent`, following `HandleAck`.
    a.on_datagram(&quick_acks[0], now).unwrap();
    assert_eq!(a.state, SpecState::Established);

    // To test clock skew, Alice sends a DateTime far in the future.
    let mut payload = datetime_block(now + 7200 * 1000).to_vec();
    payload.extend_from_slice(&i2np_block(&frame(I2npMessageType::Garlic, 9, b"x")));
    let d = a.send_data_payload(&payload).unwrap();
    let replies = b.on_datagram(&d, now).unwrap();
    assert_eq!(replies.len(), 1, "Bob answers with a termination");
    assert_eq!(b.last_termination_reason, Some(7));
    assert_eq!(b.state, SpecState::Closing);

    // The termination reply carrying reason 7 reaches Alice; being Established, she
    // answers with TerminationReceived (1), and her field records that reply, following
    // `HandleTermination` to `RequestTermination`.
    a.on_datagram(&replies[0], now).unwrap();
    assert_eq!(a.last_termination_reason, Some(1));
    assert_eq!(a.state, SpecState::Closing);
}

/// Replacement-by-new-session termination: a session displaced by an IdentHash
/// collision is closed with reason 22, `eSSU2TerminationReasonReplacedByNewSession`, in
/// the wire block layout of `CreateTerminationBlock`. The peer must treat this as a
/// normal termination, answering `TerminationReceived` (1) and closing, so that the
/// replaced session is not kept half-alive. The block bytes are golden in
/// `ssu2_data_phase::golden_blocks` (`termination_block(22, 0)`).
#[test]
fn replaced_session_termination_reason_22() {
    let now = now_ms();
    let alice = make_router(0x91);
    let bob = make_router(0xA1);
    let alice_addr: std::net::SocketAddr = "127.0.0.1:63981".parse().unwrap();

    let mut a = SpecSession::initiator(
        alice.static_secret,
        alice.intro,
        alice.ident_hash,
        ALICE_SOURCE,
        bob.static_public,
        bob.intro,
        bob.ident_hash,
        StaticSecret::from([0xB1; 32]),
        StaticSecret::from([0xB2; 32]),
    );
    let mut b = SpecSession::responder(
        bob.static_secret,
        bob.intro,
        bob.ident_hash,
        BOB_SOURCE,
        StaticSecret::from([0xC1; 32]),
        Some(TOKEN),
    );
    b.set_peer_addr(alice_addr);

    // The session is established directly with the correct token.
    let req = a.start_request(DEST_CONN, 0x31323334, TOKEN, now, 29).unwrap();
    let created = b.on_datagram(&req, now).unwrap();
    a.on_datagram(&created[0], now).unwrap();
    let frags = a.build_session_confirmed(&alice.ri_bytes, now, 1600, 0).unwrap();
    let quick_acks = b.on_datagram(&frags[0], now).unwrap();
    assert_eq!(b.state, SpecState::Established);
    // Bob's QuickAck moves Alice out of `ConfirmedSent`, as `HandleAck` describes.
    a.on_datagram(&quick_acks[0], now).unwrap();
    assert_eq!(a.state, SpecState::Established);

    // A replacement retires the old session by sending reason 22.
    let term = a.send_termination(22).unwrap();
    assert_eq!(a.state, SpecState::Closing);
    assert_eq!(a.last_termination_reason, Some(22));
    let replies = b.on_datagram(&term, now).unwrap();
    assert_eq!(replies.len(), 1, "peer answers with TerminationReceived");
    assert_eq!(b.last_termination_reason, Some(1));
    assert_eq!(b.state, SpecState::Closing);
    // The peer's confirmation closes the replaced side, and reason 22 is kept.
    a.on_datagram(&replies[0], now).unwrap();
    assert_eq!(a.last_termination_reason, Some(22));
    assert!(a.closing_confirmed());
}

#[test]
fn padded_routerinfo_single_fragment_roundtrip() {
    let now = now_ms();
    let alice = make_router_incompressible(0x91, 360);
    let bob = make_router(0xA1);
    let alice_addr: std::net::SocketAddr = "127.0.0.1:49181".parse().unwrap();
    let bob_addr: std::net::SocketAddr = "127.0.0.1:49182".parse().unwrap();
    let mut a = SpecSession::initiator(
        alice.static_secret,
        alice.intro,
        alice.ident_hash,
        ALICE_SOURCE,
        bob.static_public,
        bob.intro,
        bob.ident_hash,
        StaticSecret::from([0xB1; 32]),
        StaticSecret::from([0xB2; 32]),
    );
    let mut b = SpecSession::responder(
        bob.static_secret,
        bob.intro,
        bob.ident_hash,
        BOB_SOURCE,
        StaticSecret::from([0xC1; 32]),
        Some(TOKEN),
    );
    b.set_peer_addr(alice_addr);
    a.set_peer_addr(bob_addr);
    let req = a.start_request(DEST_CONN, 0x31323334, TOKEN, now, 29).unwrap();
    let created = b.on_datagram(&req, now).unwrap();
    a.on_datagram(&created[0], now).unwrap();
    let ri = RouterInfo::deserialize(&alice.ri_bytes).expect("ri roundtrip");
    assert!(ri.verify_signature(), "ri signature");
    let frags = a.build_session_confirmed(&alice.ri_bytes, now, 1600, 0).unwrap();
    assert_eq!(frags.len(), 1);
    b.on_datagram(&frags[0], now).unwrap();
    assert_eq!(b.state, SpecState::Established);
}

#[test]
fn fragmented_session_confirmed_out_of_order() {
    let now = now_ms();
    // An incompressible RouterInfo exceeds one part of the smallest allowed IPv4
    // confirmation: gzip cannot shrink it, so Alice must fragment, for the protocol
    // compresses first and splits only when the compressed form still does not fit.
    let alice = make_router_incompressible(0x91, 900);
    let bob = make_router(0xA1);
    let alice_addr: std::net::SocketAddr = "127.0.0.1:49181".parse().unwrap();
    let bob_addr: std::net::SocketAddr = "127.0.0.1:49182".parse().unwrap();

    let mut a = SpecSession::initiator(
        alice.static_secret,
        alice.intro,
        alice.ident_hash,
        ALICE_SOURCE,
        bob.static_public,
        bob.intro,
        bob.ident_hash,
        StaticSecret::from([0xB1; 32]),
        StaticSecret::from([0xB2; 32]),
    );
    let mut b = SpecSession::responder(
        bob.static_secret,
        bob.intro,
        bob.ident_hash,
        BOB_SOURCE,
        StaticSecret::from([0xC1; 32]),
        Some(TOKEN),
    );
    b.set_peer_addr(alice_addr);
    a.set_peer_addr(bob_addr);

    let req = a.start_request(DEST_CONN, 0x31323334, TOKEN, now, 29).unwrap();
    let created = b.on_datagram(&req, now).unwrap();
    a.on_datagram(&created[0], now).unwrap();

    // The smallest legal IPv4 ceiling of 1280 must still carry the confirmation,
    // here in two fragments, and each serialized fragment must fit that ceiling.
    let ceiling = i2p_transport_ssu2::wire::SSU2_MIN_PACKET_SIZE;
    let gz_len = router_info_block_gzip(&alice.ri_bytes).len();
    assert!(gz_len > 0);
    let frags = a
        .build_session_confirmed(&alice.ri_bytes, now, ceiling, 0)
        .unwrap();
    assert_eq!(frags.len(), 2, "incompressible RouterInfo forces fragmentation");
    let ip_udp = i2p_transport_ssu2::wire::SSU2_IPV4_HEADER_SIZE
        + i2p_transport_ssu2::wire::SSU2_UDP_HEADER_SIZE;
    for (i, d) in frags.iter().enumerate() {
        assert!(
            d.len() + ip_udp <= ceiling,
            "fragment {i} is {} + {ip_udp} bytes, above the {ceiling}-byte ceiling",
            d.len()
        );
    }

    // Fragment 1 is delivered BEFORE fragment 0, exercising out-of-order buffering, and
    // then fragment 1 is delivered AGAIN: a repeated fragment is tolerated and the
    // handshake must still complete.
    assert_eq!(b.on_datagram(&frags[1], now).unwrap(), Vec::<Vec<u8>>::new());
    assert_eq!(b.state, SpecState::CreatedSent, "waiting for the other fragment");
    assert_eq!(b.on_datagram(&frags[1], now).unwrap(), Vec::<Vec<u8>>::new());
    assert_eq!(b.state, SpecState::CreatedSent, "duplicate fragment buffered");
    let acks = b.on_datagram(&frags[0], now).unwrap();
    assert_eq!(acks.len(), 1, "responder QuickAck");
    a.on_datagram(&acks[0], now).unwrap();
    assert_eq!(b.state, SpecState::Established);
    assert_eq!(b.peer_ident_hash, Some(alice.ident_hash));

    // Data still flows once the fragments have been reassembled.
    let d = a.send_payload_with_ack(now, &i2np_block(&frame(I2npMessageType::DatabaseStore, 7, b"post-frag"))).unwrap();
    b.on_datagram(&d, now).unwrap();
    assert_eq!(b.poll_received_frame().unwrap().0, 7);
}

#[test]
fn fragmented_i2np_transfer_loopback() {
    let now = now_ms();
    let alice = make_router(0xD1);
    let bob = make_router(0xE1);
    let alice_addr: std::net::SocketAddr = "127.0.0.1:59181".parse().unwrap();
    let bob_addr: std::net::SocketAddr = "127.0.0.1:59182".parse().unwrap();

    let mut a = SpecSession::initiator(
        alice.static_secret,
        alice.intro,
        alice.ident_hash,
        ALICE_SOURCE,
        bob.static_public,
        bob.intro,
        bob.ident_hash,
        StaticSecret::from([0xF1; 32]),
        StaticSecret::from([0xF2; 32]),
    );
    let mut b = SpecSession::responder(
        bob.static_secret,
        bob.intro,
        bob.ident_hash,
        BOB_SOURCE,
        StaticSecret::from([0x03; 32]),
        Some(TOKEN),
    );
    b.set_peer_addr(alice_addr);
    a.set_peer_addr(bob_addr);

    let req = a.start_request(DEST_CONN, 0x31323334, TOKEN, now, 29).unwrap();
    let created = b.on_datagram(&req, now).unwrap();
    a.on_datagram(&created[0], now).unwrap();
    let frags = a.build_session_confirmed(&alice.ri_bytes, now, 1600, 0).unwrap();
    let quick_acks = b.on_datagram(&frags[0], now).unwrap();
    assert_eq!(b.state, SpecState::Established);
    // Bob's QuickAck lets Alice leave `ConfirmedSent` once more, as `HandleAck`
    // provides.
    a.on_datagram(&quick_acks[0], now).unwrap();
    assert_eq!(a.state, SpecState::Established);

    // A large I2NP message is split into FirstFragment and FollowOnFragment blocks and
    // sent in two data packets, with the follow-on arriving first.
    let big = frame(I2npMessageType::Garlic, 0xBEEF, &[0xAB; 300]);
    let split = 40;
    let mut payload2 = Vec::new();
    payload2.extend_from_slice(&follow_on_fragment_block(1, true, 0xBEEF, &big[split..]));
    let mut payload1 = Vec::new();
    payload1.extend_from_slice(&first_fragment_block(&big[..split]));

    // The follow-on fragment is sent first.
    let d2 = a.send_data_payload(&payload2).unwrap();
    b.on_datagram(&d2, now).unwrap();
    assert!(b.poll_received_frame().is_none(), "follow-on alone is incomplete");
    let d1 = a.send_data_payload(&payload1).unwrap();
    b.on_datagram(&d1, now).unwrap();
    let (msg_id, full) = b.poll_received_frame().unwrap();
    assert_eq!(msg_id, 0xBEEF);
    assert_eq!(full, big);
}

#[test]
fn responder_rejects_wrong_static_ri() {
    let now = now_ms();
    let alice = make_router(0x01);
    let bob = make_router(0x02);
    let other = make_router(0x03);
    let alice_addr: std::net::SocketAddr = "127.0.0.1:61981".parse().unwrap();
    let bob_addr: std::net::SocketAddr = "127.0.0.1:61982".parse().unwrap();

    let mut a = SpecSession::initiator(
        alice.static_secret,
        alice.intro,
        alice.ident_hash,
        ALICE_SOURCE,
        bob.static_public,
        bob.intro,
        bob.ident_hash,
        StaticSecret::from([0x04; 32]),
        StaticSecret::from([0x05; 32]),
    );
    let mut b = SpecSession::responder(
        bob.static_secret,
        bob.intro,
        bob.ident_hash,
        BOB_SOURCE,
        StaticSecret::from([0x06; 32]),
        Some(TOKEN),
    );
    b.set_peer_addr(alice_addr);
    a.set_peer_addr(bob_addr);

    let req = a.start_request(DEST_CONN, 0x31323334, TOKEN, now, 29).unwrap();
    let created = b.on_datagram(&req, now).unwrap();
    a.on_datagram(&created[0], now).unwrap();
    // Alice signs a RouterInfo for a DIFFERENT static key than the one she committed to
    // during the handshake, so Bob must reject it with "s mismatch".
    let frags = a.build_session_confirmed(&other.ri_bytes, now, 1600, 0).unwrap();
    let err = b.on_datagram(&frags[0], now).unwrap_err();
    assert_eq!(
        err,
        i2p_transport_ssu2::session_spec::SpecError::RouterInfoInvalid("s mismatch")
    );
    assert_eq!(b.state, SpecState::CreatedSent, "session not established");
}
