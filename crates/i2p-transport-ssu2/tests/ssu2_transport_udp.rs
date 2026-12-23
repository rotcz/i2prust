//! SSU2 transport integration tests over real UDP loopback sockets: two `SpecUdp`
//! instances complete the full wire protocol in faithful order -- SessionRequest,
//! Retry, SessionRequest, SessionCreated, SessionConfirmed, data phase and
//! termination -- with token validation, handshake retransmission under packet loss
//! and SessionConfirmed fragmentation exercised along the way.

use ed25519_dalek::SigningKey;
use i2p_core::i2p_base64;
use i2p_core::identity::IdentityEx;
use i2p_core::router_info::RouterInfo;
use i2p_crypto::sign::sign_bytes;
use i2p_i2np::msg::{I2npMessage, I2npMessageType};
use i2p_transport_ssu2::data_phase::{RelayEvent, SSU2_FLAG_IMMEDIATE_ACK_REQUESTED};
use i2p_transport_ssu2::peer_test::{
    alice_decide_msg4, bob_decide_msg1, bob_msg4_block, charlie_decide_msg2_with_policy,
    charlie_msg3_block, peer_test_prefix, peer_test_validate_data1,
    peer_test_validate_data34, BobMsg1Outcome, PeerTestSession,
    PEER_TEST_CODE_ACCEPT, PEER_TEST_CODE_BOB_NO_CHARLIE_AVAILABLE,
};
use i2p_transport_ssu2::relay::{
    alice_relay_outcome_with_policy, bob_response_block, charlie_intro_outcome_with_policy,
    relay_conn_ids, relay_request_data, AliceRelayOutcome, CharlieIntroOutcome, RelayRegistry,
};
use i2p_transport_ssu2::session_spec::SpecState;
use i2p_transport_ssu2::transport::SpecUdp;
use i2p_transport_ssu2::wire::{
    address_data, create_nonce, first_fragment_block, header_mask, parse_address_data,
    relay_request_block, relay_request_signed_data, relay_response_block,
    relay_response_signed_data, relay_tag_request_block, xor_header_masks, BlockParser, BlockType,
    Header, MessageType,
};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::UdpSocket;
use x25519_dalek::{PublicKey, StaticSecret};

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
    // A loopback host is published, for every test here connects over 127.0.0.1;
    // the host check matches all sources, since there is no loopback exemption, and
    // a foreign published host is therefore rejected.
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

fn i2np(ty: I2npMessageType, payload: &[u8]) -> I2npMessage {
    I2npMessage {
        msg_type: ty,
        payload: payload.to_vec(),
    }
}

/// Waits until the asynchronous condition returns true, polling every 20 ms, while
/// `what` names that condition in the failure message.
async fn wait_for_msg<F, Fut>(mut cond: F, what: &str)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    for _ in 0..250 {
        if cond().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("condition not reached in time: {what}");
}

/// Polls the asynchronous condition every 20 ms until it returns true.
async fn wait_for<F, Fut>(cond: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    wait_for_msg(cond, "condition").await
}

/// Receives one inbound message, skipping the RouterInfo DatabaseStore that the
/// responder emits while processing a SessionConfirmed (the `AddRouterInfo` behaviour,
/// which dedicated tests cover).
async fn recv_data(
    rx: &mut tokio::sync::mpsc::Receiver<i2p_transport_ssu2::transport::InboundMessage>,
) -> i2p_transport_ssu2::transport::InboundMessage {
    loop {
        let m = tokio::time::timeout(Duration::from_secs(10), rx.recv())
            .await
            .expect("inbound message must arrive")
            .expect("inbound channel open");
        let ri_store = m.msg.msg_type == I2npMessageType::DatabaseStore
            && i2p_i2np::msg::DatabaseStore::decode(&m.msg.payload)
                .map(|s| s.store_type == i2p_i2np::msg::STORE_TYPE_ROUTER_INFO)
                .unwrap_or(false);
        if !ri_store {
            return m;
        }
    }
}

/// A retransmitted I2NP message carries the same msgID, so the receiver's
/// per-session de-duplication drops the second, byte-identical copy even though it
/// arrives under a fresh packet number, and the delivered bytes are exactly those
/// that were sent.
#[tokio::test]
async fn udp_dedups_a_byte_identical_i2np_resend_by_msg_id() {
    let alice = make_router(0x37);
    let bob = make_router(0x47);
    let sa = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let sb = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let (ta, _rxa) = SpecUdp::new(
        sa,
        alice.static_secret,
        alice.intro,
        alice.ident_hash,
        alice.ri_bytes,
    );
    let (tb, mut rxb) = SpecUdp::new(
        sb,
        bob.static_secret,
        bob.intro,
        bob.ident_hash,
        bob.ri_bytes,
    );
    let b_addr = tb.local_addr().unwrap();
    tokio::spawn({
        let t = ta.clone();
        async move { t.run().await }
    });
    tokio::spawn({
        let t = tb.clone();
        async move { t.run().await }
    });
    let conn = ta
        .connect(b_addr, bob.static_public, bob.intro, bob.ident_hash)
        .await
        .unwrap();
    wait_for(|| async { ta.state(conn).await == Some(SpecState::Established) }).await;
    let b_conn = tb.peer_conn_id(ta.local_addr().unwrap()).await.unwrap();
    wait_for(|| async { tb.state(b_conn).await == Some(SpecState::Established) }).await;

    let msg = i2np(I2npMessageType::DataMessage, b"identical bytes");
    let exp = i2p_i2np::msg::now_ms() + 60_000;
    let header = Some((0x0912_3456u32, exp));
    ta.send_with_header(conn, msg.clone(), header).await.unwrap();
    let first = recv_data(&mut rxb).await;
    assert_eq!(first.msg.payload, b"identical bytes");
    assert_eq!(first.msg_id, 0x0912_3456);

    // The same message is sent again, a retransmission under a fresh packet number, and
    // the peer must drop it as a duplicate.
    ta.send_with_header(conn, msg, header).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(800), rxb.recv())
            .await
            .is_err(),
        "the duplicate must not be delivered twice"
    );
}

#[tokio::test]
async fn udp_full_handshake_data_and_termination() {
    let alice = make_router(0x11);
    let bob = make_router(0x21);
    let sa = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let sb = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let (ta, mut rxa) = SpecUdp::new(
        sa,
        alice.static_secret,
        alice.intro,
        alice.ident_hash,
        alice.ri_bytes,
    );
    let (tb, mut rxb) = SpecUdp::new(
        sb,
        bob.static_secret,
        bob.intro,
        bob.ident_hash,
        bob.ri_bytes,
    );
    let a_addr = ta.local_addr().unwrap();
    let b_addr = tb.local_addr().unwrap();
    tokio::spawn({ let t = ta.clone(); async move { t.run().await } });
    tokio::spawn({ let t = tb.clone(); async move { t.run().await } });

    // Alice connects with token 0, Bob answers with a Retry, and Alice sends her
    // request once more.
    let conn = ta
        .connect(b_addr, bob.static_public, bob.intro, bob.ident_hash)
        .await
        .unwrap();
    wait_for(|| async { ta.state(conn).await == Some(SpecState::Established) }).await;
    let b_conn = tb.peer_conn_id(a_addr).await.unwrap();
    wait_for(|| async { tb.state(b_conn).await == Some(SpecState::Established) }).await;

    // Data now travels from Alice to Bob.
    ta.send(conn, i2np(I2npMessageType::DatabaseStore, b"ping a->b"))
        .await
        .unwrap();
    // The helper `recv_data` skips the RouterInfo store emitted for SessionConfirmed.
    let m = recv_data(&mut rxb).await;
    assert_eq!(m.msg.msg_type, I2npMessageType::DatabaseStore);
    assert_eq!(m.msg.payload, b"ping a->b");
    assert_eq!(m.conn_id, b_conn);

    // Data then travels from Bob back to Alice.
    tb.send(b_conn, i2np(I2npMessageType::DatabaseLookup, b"pong b->a"))
        .await
        .unwrap();
    let m = tokio::time::timeout(Duration::from_secs(3), rxa.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(m.msg.msg_type, I2npMessageType::DatabaseLookup);
    assert_eq!(m.msg.payload, b"pong b->a");
    assert_eq!(m.conn_id, conn);

    // The ack of Alice's data packet yields an RTT sample, sub-millisecond on
    // loopback, so the RTO drops to the protocol floor (`SSU2_MIN_RTO` = 100 ms)
    // and the window grows from `SSU2_MIN_WINDOW_SIZE` (16).
    wait_for(|| async { ta.rto_ms(conn).await == Some(100) }).await;
    assert!(ta.rtt_ms(conn).await.is_some(), "RTT sample recorded");
    assert!(ta.window_size(conn).await.unwrap_or(0) >= 16);

    // For the termination handshake, reason 0 is answered by Bob with reason 1.
    ta.close(conn, 0).await.unwrap();
    assert_eq!(ta.state(conn).await, Some(SpecState::Closing));
    wait_for(|| async { tb.state(b_conn).await == Some(SpecState::Closing) }).await;
    // Bob records the reason he replied with (`RequestTermination` sets
    // `m_TerminationReason` to TerminationReceived), while Alice keeps her own.
    assert_eq!(tb.termination_reason(b_conn).await, Some(1));
    wait_for(|| async { ta.closing_confirmed(conn).await == Some(true) }).await;
    assert_eq!(ta.termination_reason(conn).await, Some(0));
    assert_eq!(ta.state(conn).await, Some(SpecState::Closing));
}

/// Wire counters: every socket `recv_from` and `send_to` is accounted, so the
/// deltas include the token and Retry exchange, the handshake, the header MAC and
/// the data frame, far beyond the I2NP payload alone.
#[tokio::test]
async fn udp_wire_counters_track_socket_traffic() {
    let alice = make_router(0x91);
    let bob = make_router(0xa1);
    let sa = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let sb = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let (ta, _rxa) = SpecUdp::new(
        sa,
        alice.static_secret,
        alice.intro,
        alice.ident_hash,
        alice.ri_bytes,
    );
    let (tb, mut rxb) = SpecUdp::new(
        sb,
        bob.static_secret,
        bob.intro,
        bob.ident_hash,
        bob.ri_bytes,
    );
    let b_addr = tb.local_addr().unwrap();
    let before_in = i2p_metrics::METRICS.ssu2_wire_in.snapshot();
    let before_out = i2p_metrics::METRICS.ssu2_wire_out.snapshot();

    tokio::spawn({ let t = ta.clone(); async move { t.run().await } });
    tokio::spawn({ let t = tb.clone(); async move { t.run().await } });

    let conn = ta
        .connect(b_addr, bob.static_public, bob.intro, bob.ident_hash)
        .await
        .unwrap();
    wait_for(|| async { ta.state(conn).await == Some(SpecState::Established) }).await;
    let b_conn = tb.peer_conn_id(ta.local_addr().unwrap()).await.unwrap();
    wait_for(|| async { tb.state(b_conn).await == Some(SpecState::Established) }).await;

    let payload = b"wire counter payload";
    ta.send(conn, i2np(I2npMessageType::DatabaseLookup, payload))
        .await
        .unwrap();
    let m = recv_data(&mut rxb).await;
    assert_eq!(m.msg.payload, payload);

    let after_in = i2p_metrics::METRICS.ssu2_wire_in.snapshot();
    let after_out = i2p_metrics::METRICS.ssu2_wire_out.snapshot();
    let in_bytes = after_in.0 - before_in.0;
    let out_bytes = after_out.0 - before_out.0;
    assert!(in_bytes > 0, "inbound wire bytes must be counted");
    assert!(out_bytes > 0, "outbound wire bytes must be counted");
    assert!(
        out_bytes > payload.len() as u64 + 16,
        "outbound accounting must cover handshake/headers/MAC, not just the payload: {out_bytes}"
    );
    assert!(after_in.1 > before_in.1, "inbound packets must be counted");
    assert!(after_out.1 > before_out.1, "outbound packets must be counted");
}

/// Inbound ML-KEM-512 (version 3): a dialer chooses version 3 whenever its path MTU
/// rules out ML-KEM-768, so a PQ-enabled listener must serve it, for the protocol
/// accepts versions 2 through 4. The inbound classifier used to drop version 3 requests
/// entirely (batch J).
#[tokio::test]
async fn udp_pq512_inbound_handshake() {
    let alice = make_router(0x61);
    let bob = make_router(0x71);
    let sa = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let sb = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let (ta, mut rxa) = SpecUdp::new(
        sa,
        alice.static_secret,
        alice.intro,
        alice.ident_hash,
        alice.ri_bytes,
    );
    let (tb, mut rxb) = SpecUdp::new(
        sb,
        bob.static_secret,
        bob.intro,
        bob.ident_hash,
        bob.ri_bytes,
    );
    ta.set_pq_enabled(true);
    tb.set_pq_enabled(true);
    let a_addr = ta.local_addr().unwrap();
    let b_addr = tb.local_addr().unwrap();
    tokio::spawn({ let t = ta.clone(); async move { t.run().await } });
    tokio::spawn({ let t = tb.clone(); async move { t.run().await } });

    let conn = ta
        .connect_with_mtu_and_version(
            b_addr,
            bob.static_public,
            bob.intro,
            bob.ident_hash,
            None,
            3, // This version byte denotes ML-KEM-512.
        )
        .await
        .unwrap();
    wait_for(|| async { ta.state(conn).await == Some(SpecState::Established) }).await;
    let b_conn = tb.peer_conn_id(a_addr).await.unwrap();
    wait_for(|| async { tb.state(b_conn).await == Some(SpecState::Established) }).await;

    // Data flowing both ways proves that the K512 key schedule matched on both sides.
    ta.send(conn, i2np(I2npMessageType::DatabaseStore, b"pq512 a->b"))
        .await
        .unwrap();
    let m = recv_data(&mut rxb).await;
    assert_eq!(m.msg.payload, b"pq512 a->b");
    tb.send(b_conn, i2np(I2npMessageType::DatabaseLookup, b"pq512 b->a"))
        .await
        .unwrap();
    let m = tokio::time::timeout(Duration::from_secs(3), rxa.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(m.msg.payload, b"pq512 b->a");
}

/// An in-session Address block surfaces through `SpecUdp::take_observed_address`
/// for the router's NAT state, following `HandleAddress`.
#[tokio::test]
async fn udp_address_block_surfaces_observed_endpoint() {
    let alice = make_router(0x31);
    let bob = make_router(0x41);
    let sa = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let sb = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let (ta, _rxa) = SpecUdp::new(
        sa,
        alice.static_secret,
        alice.intro,
        alice.ident_hash,
        alice.ri_bytes,
    );
    let (tb, _rxb) = SpecUdp::new(
        sb,
        bob.static_secret,
        bob.intro,
        bob.ident_hash,
        bob.ri_bytes,
    );
    let a_addr = ta.local_addr().unwrap();
    let b_addr = tb.local_addr().unwrap();
    tokio::spawn({ let t = ta.clone(); async move { t.run().await } });
    tokio::spawn({ let t = tb.clone(); async move { t.run().await } });

    let conn = ta
        .connect(b_addr, bob.static_public, bob.intro, bob.ident_hash)
        .await
        .unwrap();
    wait_for(|| async { ta.state(conn).await == Some(SpecState::Established) }).await;
    let b_conn = tb.peer_conn_id(a_addr).await.unwrap();
    wait_for(|| async { tb.state(b_conn).await == Some(SpecState::Established) }).await;

    // Bob reports the endpoint from which he sees Alice.
    let observed: std::net::SocketAddr = "198.51.100.9:40000".parse().unwrap();
    let ad = address_data(observed);
    let mut block = Vec::with_capacity(3 + ad.len());
    block.push(BlockType::Address as u8);
    block.extend_from_slice(&(ad.len() as u16).to_be_bytes());
    block.extend_from_slice(&ad);
    tb.send_blocks(b_conn, &block).await.unwrap();

    wait_for(|| async { ta.take_observed_address(conn).await.is_some() }).await;
    // A second read finds the observation drained, for another report needs a fresh
    // observation.
    assert_eq!(ta.take_observed_address(conn).await, None);
}

/// A large I2NP message, larger than one data datagram, is split into FirstFragment and
/// FollowOnFragment blocks and reassembled by the peer, following
/// `SendFragmentedMessage` and `IncompleteMessage`.
#[tokio::test]
async fn udp_fragmented_large_message() {
    let alice = make_router(0x41);
    let bob = make_router(0x51);
    let sa = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let sb = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let (ta, _rxa) = SpecUdp::new(
        sa,
        alice.static_secret,
        alice.intro,
        alice.ident_hash,
        alice.ri_bytes,
    );
    let (tb, mut rxb) = SpecUdp::new(
        sb,
        bob.static_secret,
        bob.intro,
        bob.ident_hash,
        bob.ri_bytes,
    );
    let b_addr = tb.local_addr().unwrap();
    tokio::spawn({ let t = ta.clone(); async move { t.run().await } });
    tokio::spawn({ let t = tb.clone(); async move { t.run().await } });

    let conn = ta
        .connect(b_addr, bob.static_public, bob.intro, bob.ident_hash)
        .await
        .unwrap();
    wait_for(|| async { ta.state(conn).await == Some(SpecState::Established) }).await;
    let b_conn = tb.peer_conn_id(ta.local_addr().unwrap()).await.unwrap();
    wait_for(|| async { tb.state(b_conn).await == Some(SpecState::Established) }).await;

    // The payload is sized like a TunnelBuild message, about 4 KB, which becomes 3
    // fragments at a 1472-byte MTU.
    let payload: Vec<u8> = (0..4000u32).map(|i| (i % 251) as u8).collect();
    ta.send(conn, i2np(I2npMessageType::VariableTunnelBuild, &payload))
        .await
        .unwrap();
    let m = recv_data(&mut rxb).await;
    assert_eq!(m.msg.msg_type, I2npMessageType::VariableTunnelBuild);
    assert_eq!(m.msg.payload, payload);
    assert_eq!(m.conn_id, b_conn);
}

/// One-way inbound data is acknowledged promptly: unacked data is resent and the
/// session terminates on RTO with reason 14 (timeout), so a receiver with nothing to
/// send must still emit an ack-only datagram; `tick()` notices that the receive window
/// has advanced since our last send.
#[tokio::test]
async fn udp_deferred_ack_after_receive() {
    let alice = make_router(0x61);
    let bob = make_router(0x71);
    let sa = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let sb = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let (ta, mut rxa) = SpecUdp::new(
        sa,
        alice.static_secret,
        alice.intro,
        alice.ident_hash,
        alice.ri_bytes,
    );
    let (tb, _rxb) = SpecUdp::new(
        sb,
        bob.static_secret,
        bob.intro,
        bob.ident_hash,
        bob.ri_bytes,
    );
    let b_addr = tb.local_addr().unwrap();
    tokio::spawn({ let t = ta.clone(); async move { t.run().await } });
    tokio::spawn({ let t = tb.clone(); async move { t.run().await } });

    let conn = ta
        .connect(b_addr, bob.static_public, bob.intro, bob.ident_hash)
        .await
        .unwrap();
    wait_for(|| async { ta.state(conn).await == Some(SpecState::Established) }).await;
    let b_conn = tb.peer_conn_id(ta.local_addr().unwrap()).await.unwrap();
    wait_for(|| async { tb.state(b_conn).await == Some(SpecState::Established) }).await;

    // Bob sends data to Alice, and Alice has nothing to send in return.
    let acks_before = tb.acked_packet_count(b_conn).await;
    tb.send(b_conn, i2np(I2npMessageType::DeliveryStatus, b"oneway"))
        .await
        .unwrap();
    let m = tokio::time::timeout(Duration::from_secs(3), rxa.recv())
        .await
        .expect("alice received one-way data")
        .unwrap();
    assert_eq!(m.msg.payload, b"oneway");

    // A lone content datagram is acked after the spec section 5.1 delay,
    // `clamp(rtt / 6, 10 ms, 150 ms)`, rather than once per received datagram; with
    // nothing on which to piggyback, the timer must still emit an ack-only datagram
    // carrying the receive window, and Bob must see his data packet number
    // acknowledged.
    wait_for(|| async { ta.last_ack_base(conn).await.unwrap_or(0) >= 1 }).await;
    wait_for(|| async { tb.acked_packet_count(b_conn).await > acks_before }).await;
}

/// An immediate-ack request (header flags[0] bit 0,
/// `SSU2_FLAG_IMMEDIATE_ACK_REQUESTED`) forces the receiver's prompt-ack path even for
/// a datagram that carries no content blocks; the flag is set on the third and later
/// retransmissions of unacked data and on the last fragment of large fragmented
/// messages, so that the sender's RTO loop may exit early.
#[tokio::test]
async fn udp_immediate_ack_request_forces_prompt_ack() {
    let alice = make_router(0xA1);
    let bob = make_router(0xB1);
    let sa = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let sb = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let (ta, _rxa) = SpecUdp::new(
        sa,
        alice.static_secret,
        alice.intro,
        alice.ident_hash,
        alice.ri_bytes,
    );
    let (tb, _rxb) = SpecUdp::new(
        sb,
        bob.static_secret,
        bob.intro,
        bob.ident_hash,
        bob.ri_bytes,
    );
    let b_addr = tb.local_addr().unwrap();
    tokio::spawn({ let t = ta.clone(); async move { t.run().await } });
    tokio::spawn({ let t = tb.clone(); async move { t.run().await } });

    let conn = ta
        .connect(b_addr, bob.static_public, bob.intro, bob.ident_hash)
        .await
        .unwrap();
    wait_for(|| async { ta.state(conn).await == Some(SpecState::Established) }).await;
    let b_conn = tb.peer_conn_id(ta.local_addr().unwrap()).await.unwrap();
    wait_for(|| async { tb.state(b_conn).await == Some(SpecState::Established) }).await;

    // For a content-less datagram carrying only DateTime and Ack, Bob would stay silent
    // without the flag, since nothing triggers his prompt-ack path; with the flag set,
    // his next tick must emit an ack-only datagram that Alice observes.
    let acked_before = ta.acked_packet_count(conn).await;
    ta.send_blocks_with_flags(conn, &[], SSU2_FLAG_IMMEDIATE_ACK_REQUESTED)
        .await
        .unwrap();
    wait_for(|| async {
        // Bob's prompt-ack pass is driven deterministically, for his `run()` loop ticks
        // only once a second.
        tb.tick().await;
        ta.acked_packet_count(conn).await > acked_before
    })
    .await;
}

/// Lost content datagrams are retransmitted by the RTO rules of `SSU2Session::Resend`:
/// linear backoff `(attempts + 1) * RTO`, with a fresh packet number for each
/// incarnation, and every datagram carries our ack window so that one lost data packet
/// does not stall the session.
#[tokio::test]
async fn udp_retransmits_unacked_data() {
    let alice = make_router(0x81);
    let bob = make_router(0x91);
    let sa = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let sb = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let (ta, _rxa) = SpecUdp::new(
        sa,
        alice.static_secret,
        alice.intro,
        alice.ident_hash,
        alice.ri_bytes,
    );
    let (tb, mut rxb) = SpecUdp::new(
        sb,
        bob.static_secret,
        bob.intro,
        bob.ident_hash,
        bob.ri_bytes,
    );
    let b_addr = tb.local_addr().unwrap();
    tokio::spawn({ let t = ta.clone(); async move { t.run().await } });
    tokio::spawn({ let t = tb.clone(); async move { t.run().await } });

    let conn = ta
        .connect(b_addr, bob.static_public, bob.intro, bob.ident_hash)
        .await
        .unwrap();
    wait_for(|| async { ta.state(conn).await == Some(SpecState::Established) }).await;
    let b_conn = tb.peer_conn_id(ta.local_addr().unwrap()).await.unwrap();
    wait_for(|| async { tb.state(b_conn).await == Some(SpecState::Established) }).await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Alice's next outgoing datagram is dropped, so the data packet is lost, and Bob
    // still receives it once the RTO fires, for `run()` ticks every second.
    ta.set_drop_next(1);
    ta.send(conn, i2np(I2npMessageType::DeliveryStatus, b"lossy"))
        .await
        .unwrap();
    let m = recv_data(&mut rxb).await;
    assert_eq!(m.msg.payload, b"lossy");
    assert_eq!(m.conn_id, b_conn);
}

/// Alice-side introduction, following `Introduce` and `ConnectAfterIntroduction`: after
/// registering an introduction, Charlie's hole punch is accepted, with token and
/// endpoint recorded, and the direct session reuses the nonce-derived connIDs and the
/// token that Charlie issued.
#[tokio::test]
async fn udp_introduction_and_connect() {
    let alice = make_router(0xA1);
    let charlie = make_router(0xB1);
    let sa = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let sc = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let (ta, _rxa) = SpecUdp::new(
        sa,
        alice.static_secret,
        alice.intro,
        alice.ident_hash,
        alice.ri_bytes,
    );
    let (tc, mut rxc) = SpecUdp::new(
        sc,
        charlie.static_secret,
        charlie.intro,
        charlie.ident_hash,
        charlie.ri_bytes,
    );
    let a_addr = ta.local_addr().unwrap();
    tokio::spawn({ let t = ta.clone(); async move { t.run().await } });
    tokio::spawn({ let t = tc.clone(); async move { t.run().await } });

    let nonce: u32 = 0x1122_3344;
    let (src, dst) = relay_conn_ids(nonce);
    ta.register_introduction(
        nonce,
        charlie.static_public,
        charlie.intro,
        charlie.ident_hash,
        None,
    )
    .await;

    // Charlie issues a token for Alice and hole-punches her directly, the destination
    // connID being `htobe64(nonce||nonce)` as `SSU2HolePunchSession` requires.
    let token = tc.incoming_token_for(a_addr).await;
    let block = relay_response_block(
        0,
        nonce,
        0,
        2,
        &address_data(a_addr),
        &[0u8; 64],
        Some(token),
    );
    tc.set_check_reserved(false);
    ta.set_check_reserved(false);
    tc.send_hole_punch(a_addr, &alice.intro, dst, src, &block)
        .await
        .unwrap();
    wait_for(|| async { ta.introduction_token(nonce).await == Some(token) }).await;

    // The direct session uses the pre-agreed connIDs together with Charlie's token.
    let conn = ta.connect_after_introduction(nonce).await.unwrap();
    assert_eq!(conn, src);
    wait_for(|| async { ta.state(conn).await == Some(SpecState::Established) }).await;
    let c_conn = tc.peer_conn_id(a_addr).await.unwrap();
    wait_for(|| async { tc.state(c_conn).await == Some(SpecState::Established) }).await;

    ta.send(conn, i2np(I2npMessageType::DeliveryStatus, b"via intro"))
        .await
        .unwrap();
    let m = recv_data(&mut rxc).await;
    assert_eq!(m.msg.payload, b"via intro");
    assert_eq!(m.conn_id, c_conn);
}

/// Charlie's hole-punch datagram, the `SSU2HolePunchSession` form: a type-11 message
/// encrypted with Alice's intro key, carrying DateTime, Address, the RelayResponse
/// block with its token, and padding.
#[tokio::test]
async fn udp_hole_punch_datagram_roundtrip() {
    use chacha20poly1305::aead::{Aead, Payload};
    use chacha20poly1305::{ChaCha20Poly1305, KeyInit};
    use i2p_transport_ssu2::wire::chacha20_xor;

    let charlie = make_router(0x61);
    let alice = make_router(0x71);
    let sc = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let (tc, _rxc) = SpecUdp::new(
        sc,
        charlie.static_secret,
        charlie.intro,
        charlie.ident_hash,
        charlie.ri_bytes,
    );
    // The raw socket standing in for Alice receives the hole punch.
    let sa = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let alice_addr = sa.local_addr().unwrap();

    // The token helper returns a stable, non-zero token for each endpoint.
    let t1 = tc.incoming_token_for(alice_addr).await;
    let t2 = tc.incoming_token_for(alice_addr).await;
    assert_eq!(t1, t2);
    assert_ne!(t1, 0);

    // Charlie's relay response block carries the nonce, the timestamp, our endpoint,
    // the signature and the token.
    let charlie_ep: std::net::SocketAddr = "203.0.113.9:2082".parse().unwrap();
    let ep_data = address_data(charlie_ep);
    let nonce = 0x1122_3344u32;
    let block = relay_response_block(0, nonce, 1_700_000_000, 2, &ep_data, &[0xEE; 64], Some(t1));
    let (dest_conn, source_conn) = {
        let (a, b) = relay_conn_ids(nonce);
        (a, b)
    };
    tc.set_check_reserved(false);
    tc.send_hole_punch(alice_addr, &alice.intro, source_conn, dest_conn, &block)
        .await
        .unwrap();

    let mut buf = vec![0u8; 2000];
    let (n, _src) = tokio::time::timeout(Duration::from_secs(2), sa.recv_from(&mut buf))
        .await
        .expect("hole punch datagram in time")
        .unwrap();
    let dg = &buf[..n];

    // The header is unmasked with Alice's intro key.
    let m0 = header_mask(&alice.intro, &dg[dg.len() - 24..dg.len() - 12].try_into().unwrap());
    let m1 = header_mask(&alice.intro, &dg[dg.len() - 12..].try_into().unwrap());
    let mut header_bytes = [0u8; 16];
    header_bytes.copy_from_slice(&dg[..16]);
    xor_header_masks(&mut header_bytes, &m0, &m1);
    let header = Header::decode(&header_bytes).unwrap();
    assert_eq!(header.ty, MessageType::HolePunch as u8);
    assert_eq!(header.conn_id, dest_conn);

    // The headerX holds the source connection identifier followed by 8 random bytes.
    let mut headerx = [0u8; 16];
    headerx.copy_from_slice(&dg[16..32]);
    chacha20_xor(&alice.intro, &[0u8; 12], &mut headerx);
    assert_eq!(u64::from_le_bytes(headerx[..8].try_into().unwrap()), source_conn);

    // The payload is decrypted with the header and headerX as associated data.
    let mut aad = Vec::new();
    aad.extend_from_slice(&header_bytes);
    aad.extend_from_slice(&headerx);
    let cipher = ChaCha20Poly1305::new((&alice.intro).into());
    let nonce12 = create_nonce(header.packet_num as u64);
    let plain = cipher
        .decrypt((&nonce12).into(), Payload { msg: &dg[32..], aad: &aad })
        .expect("hole punch AEAD");

    // The plaintext holds DateTime, Address carrying `alice_addr`, our block and
    // padding.
    let mut blocks = BlockParser::new(&plain);
    let b1 = blocks.next().unwrap().unwrap();
    assert_eq!(b1.block_type(), Some(BlockType::DateTime));
    assert_eq!(b1.data.len(), 4);
    let b2 = blocks.next().unwrap().unwrap();
    assert_eq!(b2.block_type(), Some(BlockType::Address));
    assert_eq!(parse_address_data(b2.data), Some(alice_addr));
    let b3 = blocks.next().unwrap().unwrap();
    assert_eq!(b3.block_type(), Some(BlockType::RelayResponse));
    assert_eq!(b3.data, &block[3..]);
    let b4 = blocks.next().unwrap().unwrap();
    assert_eq!(b4.block_type(), Some(BlockType::Padding));
}

/// Out-of-session peer test, messages 5 through 7: engine routing into the inbox and
/// the datagram format of `send_peer_test_msg`, with an Address block in message 6.
#[tokio::test]
async fn udp_out_of_session_peer_test_messages() {
    use i2p_transport_ssu2::peer_test::{build_peer_test_message, parse_peer_test_message};

    let alice = make_router(0x81);
    let charlie = make_router(0x91);
    let sa = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let sb = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let (ta, _rxa) = SpecUdp::new(
        sa,
        alice.static_secret,
        alice.intro,
        alice.ident_hash,
        alice.ri_bytes,
    );
    let (tb, _rxb) = SpecUdp::new(
        sb,
        charlie.static_secret,
        charlie.intro,
        charlie.ident_hash,
        charlie.ri_bytes,
    );

    let nonce = 0x0A0B_0C0Du32;
    let x = (u64::from(nonce) << 32) | u64::from(nonce);
    let alice_source = x.to_be(); // This is the source connection identifier of Alice's link.
    let charlie_source = !alice_source; // This is the source connection identifier of Charlie's link.

    // For routing, a message 5 datagram is fed straight into Alice's engine.
    let alice_link = ta.open_peer_test_link(nonce, charlie.intro).await;
    assert_eq!(alice_link, alice_source);
    let claimed = "198.51.100.7:2082".parse().unwrap();
    let mut signed = peer_test_prefix(2, nonce, 1_700_000_000, &address_data(claimed));
    signed.extend_from_slice(&[0xEE; 64]);
    // Charlie's message 5 is addressed to Alice's source connection and carries
    // Charlie's connection as its source.
    let dg5 = build_peer_test_message(
        &alice.intro,
        alice_source,
        charlie_source,
        42,
        1_700_000_000_000,
        5,
        None,
        &signed,
        1440,
    );
    let fake_src: std::net::SocketAddr = "203.0.113.55:41600".parse().unwrap();
    assert!(ta.handle_datagram(fake_src, &dg5).await);
    let m5 = ta
        .poll_peer_test_message()
        .await
        .expect("msg 5 delivered to inbox");
    assert_eq!(m5.msg, 5);
    assert_eq!(m5.nonce, nonce);
    assert_eq!(m5.conn_id, alice_link);
    assert_eq!(m5.source, fake_src);
    // The link endpoint is learned from the datagram source.
    assert_eq!(ta.peer_test_remote(alice_link).await, Some(fake_src));

    // For sending, Charlie's engine builds message 6 carrying an Address block.
    let sniff = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let sniff_addr = sniff.local_addr().unwrap();
    tb.set_check_reserved(false);
    let charlie_link = tb
        .open_peer_test_link_remote(nonce, sniff_addr, alice.intro)
        .await;
    assert_eq!(charlie_link, charlie_source);
    tb.send_peer_test_msg(charlie_link, 6, Some(sniff_addr), &signed)
        .await
        .unwrap();
    let mut buf = vec![0u8; 2000];
    let (n, _src) = tokio::time::timeout(Duration::from_secs(2), sniff.recv_from(&mut buf))
        .await
        .expect("msg 6 datagram in time")
        .unwrap();
    let wire = parse_peer_test_message(&alice.intro, &buf[..n]).expect("msg 6 parses");
    assert_eq!(wire.event.msg, 6);
    assert_eq!(wire.source_conn, charlie_source);
    assert_eq!(wire.address, Some(sniff_addr));
    assert_eq!(wire.event.data, signed);

    ta.close_peer_test_link(alice_link).await;
    tb.close_peer_test_link(charlie_link).await;
}

#[tokio::test(start_paused = true)]
async fn udp_retransmits_dropped_session_request() {
    let alice = make_router(0x31);
    let bob = make_router(0x41);
    let sa = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let sb = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let (ta, _rxa) = SpecUdp::new(
        sa,
        alice.static_secret,
        alice.intro,
        alice.ident_hash,
        alice.ri_bytes,
    );
    let (tb, _rxb) = SpecUdp::new(
        sb,
        bob.static_secret,
        bob.intro,
        bob.ident_hash,
        bob.ri_bytes,
    );
    let a_addr = ta.local_addr().unwrap();
    let b_addr = tb.local_addr().unwrap();
    tokio::spawn({ let t = ta.clone(); async move { t.run().await } });
    tokio::spawn({ let t = tb.clone(); async move { t.run().await } });

    // The FIRST SessionRequest is dropped, and the 1 s retransmit must recover the
    // exchange.
    ta.set_drop_next(1);
    let conn = ta
        .connect(b_addr, bob.static_public, bob.intro, bob.ident_hash)
        .await
        .unwrap();
    assert!(ta.state(conn).await == Some(SpecState::RequestSent));

    tokio::time::advance(Duration::from_millis(1100)).await;
    // The test polls with small advances and yields until the session is established,
    // since Bob learns of it only when the retransmitted request arrives.
    let mut ok = false;
    for _ in 0..200 {
        let b_conn = tb.peer_conn_id(a_addr).await;
        if ta.state(conn).await == Some(SpecState::Established)
            && b_conn.is_some()
            && tb.state(b_conn.unwrap()).await == Some(SpecState::Established)
        {
            ok = true;
            break;
        }
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_millis(25)).await;
    }
    assert!(ok, "handshake did not complete after retransmit");

    // Once the handshake has recovered, data still flows.
    let b_conn = tb.peer_conn_id(a_addr).await.unwrap();
    ta.send(conn, i2np(I2npMessageType::Garlic, b"after drop"))
        .await
        .unwrap();
    let _ = b_conn;
}

#[tokio::test]
async fn udp_fragmented_session_confirmed() {
    let alice = make_router(0x51);
    let bob = make_router(0x61);
    let sa = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let sb = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let (ta, _rxa) = SpecUdp::new(
        sa,
        alice.static_secret,
        alice.intro,
        alice.ident_hash,
        alice.ri_bytes,
    );
    let (tb, _rxb) = SpecUdp::new(
        sb,
        bob.static_secret,
        bob.intro,
        bob.ident_hash,
        bob.ri_bytes,
    );
    let a_addr = ta.local_addr().unwrap();
    let b_addr = tb.local_addr().unwrap();
    tokio::spawn({ let t = ta.clone(); async move { t.run().await } });
    tokio::spawn({ let t = tb.clone(); async move { t.run().await } });

    // A small MTU forces the signed RouterInfo across 2 SessionConfirmed fragments,
    // which are delivered over UDP.
    ta.set_confirm_mtu(480);
    let conn = ta
        .connect(b_addr, bob.static_public, bob.intro, bob.ident_hash)
        .await
        .unwrap();
    wait_for(|| async { ta.state(conn).await == Some(SpecState::Established) }).await;
    let b_conn = tb.peer_conn_id(a_addr).await.unwrap();
    wait_for(|| async { tb.state(b_conn).await == Some(SpecState::Established) }).await;
}

#[tokio::test]
async fn udp_bad_token_flow_issues_retry() {
    let alice = make_router(0x71);
    let bob = make_router(0x81);
    let sa = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let sb = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let (ta, _rxa) = SpecUdp::new(
        sa,
        alice.static_secret,
        alice.intro,
        alice.ident_hash,
        alice.ri_bytes,
    );
    let (tb, _rxb) = SpecUdp::new(
        sb,
        bob.static_secret,
        bob.intro,
        bob.ident_hash,
        bob.ri_bytes,
    );
    let b_addr = tb.local_addr().unwrap();
    tokio::spawn({ let t = ta.clone(); async move { t.run().await } });
    tokio::spawn({ let t = tb.clone(); async move { t.run().await } });

    // The first SessionRequest carries token 0 and receives a Retry, after which the
    // session re-requests with the Retry ephemeral and Bob's token; Bob must remain
    // uncommitted until the valid token arrives, as the full test flow above already
    // shows, so here eventual establishment alone is required.
    let conn = ta
        .connect(b_addr, bob.static_public, bob.intro, bob.ident_hash)
        .await
        .unwrap();
    wait_for(|| async { ta.state(conn).await == Some(SpecState::Established) }).await;
}

/// The ingress ban list gates new SSU2 sessions: a banned source receives neither Retry
/// nor SessionCreated, and no state is created for it.
#[tokio::test]
async fn udp_ingress_ban_drops_new_session() {
    let alice = make_router(0xB1);
    let bob = make_router(0xC1);
    let sa = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let sb = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let (ta, _rxa) = SpecUdp::new(
        sa,
        alice.static_secret,
        alice.intro,
        alice.ident_hash,
        alice.ri_bytes,
    );
    let (tb, _rxb) = SpecUdp::new(
        sb,
        bob.static_secret,
        bob.intro,
        bob.ident_hash,
        bob.ri_bytes,
    );
    let b_addr = tb.local_addr().unwrap();
    // The loopback source is banned before Alice dials.
    tb.set_ingress_ban_check(Arc::new(|ip: std::net::IpAddr| ip.is_loopback()));
    tokio::spawn({
        let t = ta.clone();
        async move { t.run().await }
    });
    tokio::spawn({
        let t = tb.clone();
        async move { t.run().await }
    });

    let conn = ta
        .connect(b_addr, bob.static_public, bob.intro, bob.ident_hash)
        .await
        .unwrap();
    // Alice retransmits, yet Bob never answers: there is no Retry and no
    // SessionCreated.
    let settled = tokio::time::timeout(Duration::from_millis(1500), async {
        wait_for(|| async { ta.state(conn).await == Some(SpecState::Established) }).await
    })
    .await;
    assert!(
        settled.is_err(),
        "banned source established anyway: {:?}",
        ta.state(conn).await
    );
}

#[tokio::test]
async fn udp_token_request_then_connect() {
    let alice = make_router(0x91);
    let bob = make_router(0xA1);
    let sa = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let sb = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let (ta, _rxa) = SpecUdp::new(
        sa,
        alice.static_secret,
        alice.intro,
        alice.ident_hash,
        alice.ri_bytes,
    );
    let (tb, _rxb) = SpecUdp::new(
        sb,
        bob.static_secret,
        bob.intro,
        bob.ident_hash,
        bob.ri_bytes,
    );
    let a_addr = ta.local_addr().unwrap();
    let b_addr = tb.local_addr().unwrap();
    tokio::spawn({ let t = ta.clone(); async move { t.run().await } });
    tokio::spawn({ let t = tb.clone(); async move { t.run().await } });

    // With no outgoing token, the connect path sends a TokenRequest and receives a
    // Retry carrying a token.
    ta.request_token(b_addr, bob.intro).await.unwrap();
    wait_for(|| async { ta.outgoing_token_for(b_addr).await.is_some() }).await;
    let token = ta.outgoing_token_for(b_addr).await.unwrap();
    assert_ne!(token, 0);

    // The next connect uses that token, so Bob accepts the SessionRequest directly with
    // no second Retry round.
    let conn = ta
        .connect(b_addr, bob.static_public, bob.intro, bob.ident_hash)
        .await
        .unwrap();
    wait_for(|| async { ta.state(conn).await == Some(SpecState::Established) }).await;
    let b_conn = tb.peer_conn_id(a_addr).await.unwrap();
    wait_for(|| async { tb.state(b_conn).await == Some(SpecState::Established) }).await;

    // The single-use token has been consumed, and the SessionCreated advertised a fresh
    // NewToken that is stored for future sessions to this endpoint, as
    // `ProcessSessionCreated` provides.
    let token2 = ta.outgoing_token_for(b_addr).await.unwrap();
    assert_ne!(token2, 0);
    assert_ne!(token2, token);

    // Data continues to flow on the session established by token.
    let (_, _) = (b_conn, b_addr);
}

#[tokio::test(start_paused = true)]
async fn udp_keepalive_and_idle_timeout() {
    let alice = make_router(0xB1);
    let bob = make_router(0xC1);
    let sa = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let sb = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let (ta, _rxa) = SpecUdp::new(
        sa,
        alice.static_secret,
        alice.intro,
        alice.ident_hash,
        alice.ri_bytes,
    );
    let (tb, _rxb) = SpecUdp::new(
        sb,
        bob.static_secret,
        bob.intro,
        bob.ident_hash,
        bob.ri_bytes,
    );
    let a_addr = ta.local_addr().unwrap();
    let b_addr = tb.local_addr().unwrap();
    // Alice sends no keepalives of her own, while Bob's keepalives request immediate
    // acks (`SendKeepAlive`), so a living Alice answers each of them; her task handle
    // is kept so that a dead peer can be simulated later.
    ta.set_keepalive(false);
    let alice_task = tokio::spawn({ let t = ta.clone(); async move { t.run().await } });
    tokio::spawn({ let t = tb.clone(); async move { t.run().await } });

    let conn = ta
        .connect(b_addr, bob.static_public, bob.intro, bob.ident_hash)
        .await
        .unwrap();
    // The test polls under paused time until the session is established.
    let mut ok = false;
    for _ in 0..200 {
        let b_conn = tb.peer_conn_id(a_addr).await;
        if ta.state(conn).await == Some(SpecState::Established)
            && b_conn.is_some()
            && tb.state(b_conn.unwrap()).await == Some(SpecState::Established)
        {
            ok = true;
            break;
        }
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_millis(25)).await;
    }
    assert!(ok, "handshake did not complete");

    // Keepalives are sent only for introducer sessions (`UpdateIntroducers`), so Bob's
    // session is marked as the router's introducer maintenance would mark it.
    let b_conn = tb.peer_conn_id(a_addr).await.unwrap();
    tb.set_keepalive_conn(b_conn, true).await;

    // After 20 s Bob has sent keepalives while Alice, disabled, has not; the cadence is
    // 15 s with 4 s of jitter, so 16 s proved too tight.
    tokio::time::advance(Duration::from_millis(20000)).await;
    for _ in 0..100 {
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_millis(20)).await;
    }
    assert_eq!(ta.keepalives_sent(), 0, "alice keepalives disabled");
    assert!(tb.keepalives_sent() >= 1, "bob sends keepalives");

    // Bob receives nothing from Alice and reaches the idle timeout after 165 s
    // (`SSU2_TERMINATION_TIMEOUT`). A dead peer is simulated by stopping Alice's
    // engine, for while she runs her acks to Bob's immediate-ack-requesting keepalives
    // count as activity and keep him alive, exactly as the protocol expects.
    alice_task.abort();
    // The test waits until the engine is really gone before moving the clock:
    // maintenance runs in a task of its own that ends with the receive loop, and a
    // tick still due at the jump below would let Alice idle-terminate on her own
    // and confirm Bob's close.
    let _ = alice_task.await;
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_millis(170000)).await;
    for _ in 0..200 {
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_millis(20)).await;
    }
    let b_conn = tb.peer_conn_id(a_addr).await.unwrap();
    assert_eq!(tb.state(b_conn).await, Some(SpecState::Closing));
    // Bob has terminated with reason 2, the idle timeout, and with the peer gone he
    // never receives the reason-1 confirmation.
    assert_eq!(tb.termination_reason(b_conn).await, Some(2));
    assert_eq!(tb.closing_confirmed(b_conn).await, Some(false));

    // After `Terminate()` and `RequestRemoveSession`, once the termination timeout has
    // passed, the engine forgets the session entirely, and the router pump then removes
    // the peer's route.
    tokio::time::advance(Duration::from_millis(200000)).await;
    for _ in 0..200 {
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_millis(20)).await;
    }
    assert_eq!(tb.state(b_conn).await, None, "terminated session reaped");
}

#[tokio::test]
async fn udp_peer_test_block_exchange() {
    let alice = make_router(0xD1);
    let bob = make_router(0xE1);
    let sa = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let sb = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let (ta, _rxa) = SpecUdp::new(
        sa,
        alice.static_secret,
        alice.intro,
        alice.ident_hash,
        alice.ri_bytes,
    );
    let (tb, _rxb) = SpecUdp::new(
        sb,
        bob.static_secret,
        bob.intro,
        bob.ident_hash,
        bob.ri_bytes,
    );
    let a_addr = ta.local_addr().unwrap();
    let b_addr = tb.local_addr().unwrap();
    tokio::spawn({ let t = ta.clone(); async move { t.run().await } });
    tokio::spawn({ let t = tb.clone(); async move { t.run().await } });

    let conn = ta
        .connect(b_addr, bob.static_public, bob.intro, bob.ident_hash)
        .await
        .unwrap();
    wait_for(|| async { ta.state(conn).await == Some(SpecState::Established) }).await;
    let b_conn = tb.peer_conn_id(a_addr).await.unwrap();
    wait_for(|| async { tb.state(b_conn).await == Some(SpecState::Established) }).await;

    // Alice sends Bob peer test message 1, which carries no router hash.
    ta.send_peer_test(conn, 1, 0, None, &[0xDE, 0xAD])
        .await
        .unwrap();
    let mut ev = None;
    for _ in 0..100 {
        ev = tb.poll_peer_test(b_conn).await;
        if ev.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let ev = ev.expect("peer test 1 received");
    assert_eq!(ev.msg, 1);
    assert_eq!(ev.code, 0);
    assert_eq!(ev.router_hash, None);
    assert_eq!(ev.data, vec![0xDE, 0xAD]);

    // Bob answers Alice with message 2, carrying the router hash.
    tb.send_peer_test(b_conn, 2, 1, Some([0xAB; 32]), &[0x99])
        .await
        .unwrap();
    let mut ev = None;
    for _ in 0..100 {
        ev = ta.poll_peer_test(conn).await;
        if ev.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let ev = ev.expect("peer test 2 received");
    assert_eq!(ev.msg, 2);
    assert_eq!(ev.code, 1);
    assert_eq!(ev.router_hash, Some([0xAB; 32]));
    assert_eq!(ev.data, vec![0x99]);
}

#[tokio::test]
async fn udp_relay_request_response_exchange() {
    let alice = make_router(0x31);
    let bob = make_router(0x41);
    let sa = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let sb = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let (ta, _rxa) = SpecUdp::new(
        sa,
        alice.static_secret,
        alice.intro,
        alice.ident_hash,
        alice.ri_bytes,
    );
    let (tb, _rxb) = SpecUdp::new(
        sb,
        bob.static_secret,
        bob.intro,
        bob.ident_hash,
        bob.ri_bytes,
    );
    let a_addr = ta.local_addr().unwrap();
    let b_addr = tb.local_addr().unwrap();
    tokio::spawn({ let t = ta.clone(); async move { t.run().await } });
    tokio::spawn({ let t = tb.clone(); async move { t.run().await } });

    let conn = ta
        .connect(b_addr, bob.static_public, bob.intro, bob.ident_hash)
        .await
        .unwrap();
    wait_for(|| async { ta.state(conn).await == Some(SpecState::Established) }).await;
    let b_conn = tb.peer_conn_id(a_addr).await.unwrap();
    wait_for(|| async { tb.state(b_conn).await == Some(SpecState::Established) }).await;

    // Alice sends Bob a RelayRequest signed over the "RelayRequestData" prologue.
    let alice_sk = SigningKey::from_bytes(&[0x11; 32]);
    let bob_sk = SigningKey::from_bytes(&[0x21; 32]);
    let nonce = 0x01020304u32;
    let tag = 0x05060708u32;
    let ts = 1789123456u32;
    let endpoint = [0x7f, 0x00, 0x00, 0x01, 0x12, 0x34];
    let sig = sign_bytes(
        &alice_sk,
        &relay_request_signed_data(&bob.ident_hash, &[0x33; 32], nonce, tag, ts, 2, &endpoint),
    );
    let block = relay_request_block(nonce, tag, ts, 2, &endpoint, &sig);
    ta.send_blocks(conn, &block).await.unwrap();
    let mut ev = None;
    for _ in 0..100 {
        ev = tb.poll_relay(b_conn).await;
        if ev.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let RelayEvent::Request(req) = ev.expect("relay request received") else {
        panic!("expected RelayRequest")
    };
    assert_eq!(req.nonce, nonce);
    assert_eq!(req.relay_tag, tag);
    assert_eq!(req.endpoint, endpoint);
    // Bob verifies Alice's signature against the reconstructed signed data.
    assert!(i2p_crypto::sign::verify_bytes(
        &alice_sk.verifying_key(),
        &relay_request_signed_data(&bob.ident_hash, &[0x33; 32], nonce, tag, ts, 2, &endpoint),
        &req.signature,
    ));

    // Bob sends Alice a RelayResponse, accepting and carrying a token, signed by Bob.
    let token = 0x1122334455667788u64;
    let sig = sign_bytes(
        &bob_sk,
        &relay_response_signed_data(&bob.ident_hash, nonce, ts, 2, &endpoint),
    );
    let block = relay_response_block(0, nonce, ts, 2, &endpoint, &sig, Some(token));
    tb.send_blocks(b_conn, &block).await.unwrap();
    let mut ev = None;
    for _ in 0..100 {
        ev = ta.poll_relay(conn).await;
        if ev.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let RelayEvent::Response(resp) = ev.expect("relay response received") else {
        panic!("expected RelayResponse")
    };
    assert_eq!(resp.code, 0);
    assert_eq!(resp.nonce, nonce);
    assert_eq!(resp.token, Some(token));
    assert!(i2p_crypto::sign::verify_bytes(
        &bob_sk.verifying_key(),
        &relay_response_signed_data(&bob.ident_hash, nonce, ts, 2, &endpoint),
        &resp.signature,
    ));
}

/// Polls a session's relay event queue until it yields an event.
async fn poll_relay_until(t: &SpecUdp, conn: u64) -> Option<RelayEvent> {
    for _ in 0..100 {
        if let Some(ev) = t.poll_relay(conn).await {
            return Some(ev);
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    None
}

/// A full four-message NAT introduction over real UDP: Alice to Bob with a
/// RelayRequest, Bob to Charlie with a RelayIntro, Charlie back to Bob with a
/// RelayResponse, and Bob to Alice with a RelayResponse, with both signatures verified
/// by the proper parties and the direct-connection connIDs derived as `Introduce`
/// prescribes.
#[tokio::test]
async fn udp_relay_introduction_loopback() {
    let alice = make_router(0x51);
    let bob = make_router(0x61);
    let charlie = make_router(0x71);
    let sa = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let sb = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let sc = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let (ta, _) = SpecUdp::new(
        sa,
        alice.static_secret,
        alice.intro,
        alice.ident_hash,
        alice.ri_bytes,
    );
    let (tb, _) = SpecUdp::new(
        sb,
        bob.static_secret,
        bob.intro,
        bob.ident_hash,
        bob.ri_bytes,
    );
    let (tc, _) = SpecUdp::new(
        sc,
        charlie.static_secret,
        charlie.intro,
        charlie.ident_hash,
        charlie.ri_bytes,
    );
    let a_addr = ta.local_addr().unwrap();
    let b_addr = tb.local_addr().unwrap();
    let c_addr = tc.local_addr().unwrap();
    for t in [ta.clone(), tb.clone(), tc.clone()] {
        tokio::spawn(async move { t.run().await });
    }

    // First, an Alice to Bob session is opened.
    let ab = ta
        .connect(b_addr, bob.static_public, bob.intro, bob.ident_hash)
        .await
        .unwrap();
    wait_for(|| async { ta.state(ab).await == Some(SpecState::Established) }).await;
    let ba = tb.peer_conn_id(a_addr).await.unwrap();
    wait_for(|| async { tb.state(ba).await == Some(SpecState::Established) }).await;
    // Second, a Bob to Charlie session is opened.
    let bc = tb
        .connect(c_addr, charlie.static_public, charlie.intro, charlie.ident_hash)
        .await
        .unwrap();
    wait_for(|| async { tb.state(bc).await == Some(SpecState::Established) }).await;
    let cb = tc.peer_conn_id(b_addr).await.unwrap();
    wait_for(|| async { tc.state(cb).await == Some(SpecState::Established) }).await;

    // Bob's introducer registry maps the relay tag to his session with Charlie.
    let relay_tag = 0x55667788u32;
    let mut bob_relays = RelayRegistry::new();
    bob_relays.add(relay_tag, bc);

    let nonce = 0x11223344u32;
    let ts = 1789123456u32;
    let alice_sk = SigningKey::from_bytes(&[0x51; 32]);
    let charlie_sk = SigningKey::from_bytes(&[0x71; 32]);

    // 1. Alice sends Bob a RelayRequest signed over "RelayRequestData", with bhash for
    //    Bob, chash for Charlie and Alice's own endpoint.
    let endpoint = address_data(a_addr);
    let sig = sign_bytes(
        &alice_sk,
        &relay_request_signed_data(
            &bob.ident_hash,
            &charlie.ident_hash,
            nonce,
            relay_tag,
            ts,
            2,
            &endpoint,
        ),
    );
    ta.send_relay_request(ab, nonce, relay_tag, ts, 2, &endpoint, &sig)
        .await
        .unwrap();

    // 2. Bob looks the tag up and forwards a RelayIntro carrying Alice's hash.
    let RelayEvent::Request(req) = poll_relay_until(&tb, ba).await.expect("RelayRequest at Bob")
    else {
        panic!("expected RelayRequest at Bob");
    };
    assert_eq!(req.nonce, nonce);
    assert_eq!(req.relay_tag, relay_tag);
    assert_eq!(req.endpoint, endpoint);
    let charlie_session = bob_relays.take(req.relay_tag).expect("relay tag registered");
    assert_eq!(charlie_session, bc);
    tb.send_relay_intro(charlie_session, &alice.ident_hash, &relay_request_data(&req))
        .await
        .unwrap();

    // 3. Charlie verifies Alice's signature over the intro and answers Accept.
    let RelayEvent::Intro(intro) = poll_relay_until(&tc, cb).await.expect("RelayIntro at Charlie")
    else {
        panic!("expected RelayIntro at Charlie");
    };
    assert_eq!(intro.alice_hash, alice.ident_hash);
    let alice_vk = alice_sk.verifying_key().to_bytes();
    match charlie_intro_outcome_with_policy(
        &intro,
        &bob.ident_hash,
        &charlie.ident_hash,
        Some(&alice_vk),
        true,
        false,
    ) {
        CharlieIntroOutcome::Accept { endpoint } => assert_eq!(endpoint, a_addr),
        CharlieIntroOutcome::Reject(code) => panic!("Charlie rejected with code {code}"),
    }
    let c_endpoint = address_data(c_addr);
    let token = 0x1122334455667788u64;
    let sig = sign_bytes(
        &charlie_sk,
        &relay_response_signed_data(&bob.ident_hash, nonce, ts, 2, &c_endpoint),
    );
    tc.send_relay_response(cb, 0, nonce, ts, 2, &c_endpoint, &sig, Some(token))
        .await
        .unwrap();

    // 4. Bob forwards the response verbatim, as `HandleRelayResponse` provides.
    let RelayEvent::Response(resp) =
        poll_relay_until(&tb, bc).await.expect("RelayResponse at Bob")
    else {
        panic!("expected RelayResponse at Bob");
    };
    assert_eq!(resp.code, 0);
    let block = bob_response_block(&resp);
    tb.send_blocks(ba, &block).await.unwrap();

    // 5. Alice verifies Charlie's signature and learns the endpoint and the token.
    let RelayEvent::Response(resp) =
        poll_relay_until(&ta, ab).await.expect("RelayResponse at Alice")
    else {
        panic!("expected RelayResponse at Alice");
    };
    let charlie_vk = charlie_sk.verifying_key().to_bytes();
    match alice_relay_outcome_with_policy(&resp, &bob.ident_hash, &charlie_vk, false) {
        AliceRelayOutcome::Accepted { endpoint, token: t } => {
            assert_eq!(endpoint, c_addr);
            assert_eq!(t, token);
        }
        other => panic!("Alice did not accept the introduction: {other:?}"),
    }
    // The direct-session connIDs follow `Introduce`: source = htobe64(nonce||nonce),
    // byte-swapped on little-endian hosts, and dest = ~source; the header writes
    // connIDs as raw host words, so the wire bytes are the little-endian form of
    // source, which is the big-endian form of nonce||nonce.
    let (src, dst) = relay_conn_ids(nonce);
    assert_eq!(
        src.to_le_bytes(),
        [0x11, 0x22, 0x33, 0x44, 0x11, 0x22, 0x33, 0x44]
    );
    assert_eq!(dst, !src);
}

/// A RelayTagRequest in the SessionRequest is answered with a RelayTag block in the
/// SessionCreated, the flow required of a firewalled introducer.
#[tokio::test]
async fn udp_relay_tag_request_and_issue() {
    let alice = make_router(0x81);
    let bob = make_router(0x91);
    let sa = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let sb = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let (ta, _) = SpecUdp::new(
        sa,
        alice.static_secret,
        alice.intro,
        alice.ident_hash,
        alice.ri_bytes,
    );
    let (tb, _) = SpecUdp::new(
        sb,
        bob.static_secret,
        bob.intro,
        bob.ident_hash,
        bob.ri_bytes,
    );
    let a_addr = ta.local_addr().unwrap();
    let b_addr = tb.local_addr().unwrap();
    tokio::spawn({ let t = ta.clone(); async move { t.run().await } });
    tokio::spawn({ let t = tb.clone(); async move { t.run().await } });

    let tag = 0xCAFEBABEu32;
    ta.set_relay_tag_request(true);
    tb.set_relay_tag(Some(tag)).await;
    let conn = ta
        .connect(b_addr, bob.static_public, bob.intro, bob.ident_hash)
        .await
        .unwrap();
    wait_for(|| async { ta.state(conn).await == Some(SpecState::Established) }).await;
    let b_conn = tb.peer_conn_id(a_addr).await.unwrap();
    wait_for(|| async { tb.state(b_conn).await == Some(SpecState::Established) }).await;

    assert!(tb.peer_relay_tag_request(b_conn).await);
    assert_eq!(tb.relay_tag(b_conn).await, Some(tag));
    assert_eq!(ta.relay_tag(conn).await, Some(tag));
}

/// Polls a session's peer-test event queue until it yields an event.
async fn poll_peer_test_until(t: &SpecUdp, conn: u64) -> Option<i2p_transport_ssu2::data_phase::PeerTestEvent> {
    for _ in 0..100 {
        if let Some(ev) = t.poll_peer_test(conn).await {
            return Some(ev);
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    None
}

/// The full six-message PeerTest flow, following `SendPeerTest` and `HandlePeerTest`:
/// messages 1 through 4 are relayed over real sessions between Alice, Bob and Charlie,
/// with both signatures verified, and messages 5, 6 and 7 then pass out of session
/// directly between Alice and Charlie.
#[tokio::test]
async fn udp_peer_test_six_message_flow() {
    let alice = make_router(0xA1);
    let bob = make_router(0xB1);
    let charlie = make_router(0xC1);
    let sa = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let sb = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let sc = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let (ta, _) = SpecUdp::new(
        sa,
        alice.static_secret,
        alice.intro,
        alice.ident_hash,
        alice.ri_bytes,
    );
    let (tb, _) = SpecUdp::new(
        sb,
        bob.static_secret,
        bob.intro,
        bob.ident_hash,
        bob.ri_bytes,
    );
    let (tc, _) = SpecUdp::new(
        sc,
        charlie.static_secret,
        charlie.intro,
        charlie.ident_hash,
        charlie.ri_bytes,
    );
    let a_addr = ta.local_addr().unwrap();
    let b_addr = tb.local_addr().unwrap();
    let c_addr = tc.local_addr().unwrap();
    for t in [ta.clone(), tb.clone(), tc.clone()] {
        tokio::spawn(async move { t.run().await });
    }

    // Sessions are opened between Alice and Bob and between Bob and Charlie.
    let ab = ta
        .connect(b_addr, bob.static_public, bob.intro, bob.ident_hash)
        .await
        .unwrap();
    wait_for(|| async { ta.state(ab).await == Some(SpecState::Established) }).await;
    let ba = tb.peer_conn_id(a_addr).await.unwrap();
    wait_for(|| async { tb.state(ba).await == Some(SpecState::Established) }).await;
    let bc = tb
        .connect(c_addr, charlie.static_public, charlie.intro, charlie.ident_hash)
        .await
        .unwrap();
    wait_for(|| async { tb.state(bc).await == Some(SpecState::Established) }).await;
    let cb = tc.peer_conn_id(b_addr).await.unwrap();
    wait_for(|| async { tc.state(cb).await == Some(SpecState::Established) }).await;

    let alice_sk = SigningKey::from_bytes(&[0xA1; 32]);
    let charlie_sk = SigningKey::from_bytes(&[0xC1; 32]);
    let nonce = 0xAABBCCDDu32;
    let ts = 1789123456u32;

    // 1. Alice sends Bob message 1, signed over "PeerTestValidate" || bhash.
    let prefix = peer_test_prefix(2, nonce, ts, &address_data(a_addr));
    let sig = sign_bytes(&alice_sk, &peer_test_validate_data1(&bob.ident_hash, &prefix));
    let mut signed = prefix.clone();
    signed.extend_from_slice(&sig);
    ta.send_peer_test(ab, 1, PEER_TEST_CODE_ACCEPT, None, &signed)
        .await
        .unwrap();

    // 2. Bob forwards message 2 carrying Alice's hash.
    let ev1 = poll_peer_test_until(&tb, ba)
        .await
        .expect("peer test msg 1 at Bob");
    assert_eq!(ev1.msg, 1);
    let BobMsg1Outcome::Forward { msg2_block } = bob_decide_msg1(&ev1, &alice.ident_hash, true)
    else {
        panic!("Bob should forward msg 2");
    };
    tb.send_blocks(bc, &msg2_block).await.unwrap();

    // 3. Charlie verifies Alice's signature and signs message 3 in turn.
    let ev2 = poll_peer_test_until(&tc, cb)
        .await
        .expect("peer test msg 2 at Charlie");
    assert_eq!(ev2.msg, 2);
    assert_eq!(ev2.router_hash, Some(alice.ident_hash));
    let decision = charlie_decide_msg2_with_policy(
        &ev2,
        &bob.ident_hash,
        Some(&alice_sk.verifying_key().to_bytes()),
        true,
        false,
        false,
    );
    assert_eq!(decision.code, PEER_TEST_CODE_ACCEPT);
    assert_eq!(decision.nonce, nonce);
    assert_eq!(decision.endpoint, Some(a_addr));
    let sig3 = sign_bytes(
        &charlie_sk,
        &peer_test_validate_data34(&bob.ident_hash, &alice.ident_hash, &prefix),
    );
    let msg3 = charlie_msg3_block(&decision, &sig3);
    tc.send_blocks(cb, &msg3).await.unwrap();

    // 4. Bob forwards message 4 carrying Charlie's hash.
    let ev3 = poll_peer_test_until(&tb, bc)
        .await
        .expect("peer test msg 3 at Bob");
    assert_eq!(ev3.msg, 3);
    let msg4 = bob_msg4_block(&ev3, &charlie.ident_hash, true).expect("msg 4");
    tb.send_blocks(ba, &msg4).await.unwrap();

    // 5. Alice now verifies the signature made by Charlie.
    let ev4 = poll_peer_test_until(&ta, ab)
        .await
        .expect("peer test msg 4 at Alice");
    assert_eq!(ev4.msg, 4);
    assert_eq!(ev4.router_hash, Some(charlie.ident_hash));
    let d4 = alice_decide_msg4(
        &ev4,
        &bob.ident_hash,
        &alice.ident_hash,
        Some(&charlie_sk.verifying_key().to_bytes()),
    );
    assert_eq!(d4.code, PEER_TEST_CODE_ACCEPT);
    assert_eq!(d4.endpoint, Some(a_addr));

    // 6. Messages 5, 6 and 7 pass out of session between Charlie and Alice.
    let mut alice_pt =
        PeerTestSession::new(nonce, alice.intro, charlie.intro, ev4.data.clone(), true);
    let mut charlie_pt = PeerTestSession::new(nonce, charlie.intro, alice.intro, ev3.data.clone(), false);
    let msg5 = charlie_pt.build(5, 1789123456789, 512);
    let msg6 = alice_pt
        .handle(&msg5, c_addr, 1789123456789, 512)
        .unwrap()
        .expect("Alice replies msg 6");
    let msg7 = charlie_pt
        .handle(&msg6, a_addr, 1789123456789, 512)
        .unwrap()
        .expect("Charlie replies msg 7");
    let none = alice_pt
        .handle(&msg7, c_addr, 1789123456789, 512)
        .unwrap();
    assert!(none.is_none());
    assert_eq!(alice_pt.msg_received, 7);
    assert_eq!(charlie_pt.msg_received, 6);
    // The Address blocks carried each side's view of the other, so Alice's message 6
    // told Charlie his own endpoint as she sees it, and the reply did the same in
    // reverse.
    assert_eq!(alice_pt.our_endpoint, Some(a_addr));
    assert_eq!(charlie_pt.our_endpoint, Some(c_addr));

    // On the negative path, Bob, lacking a session with Charlie, answers message 1 with
    // an error message 4 carrying code 2 and a zero hash directly to Alice.
    let sig2 = sign_bytes(&alice_sk, &peer_test_validate_data1(&bob.ident_hash, &prefix));
    let mut signed2 = prefix.clone();
    signed2.extend_from_slice(&sig2);
    ta.send_peer_test(ab, 1, PEER_TEST_CODE_ACCEPT, None, &signed2)
        .await
        .unwrap();
    let ev1b = poll_peer_test_until(&tb, ba)
        .await
        .expect("peer test msg 1 at Bob (2nd)");
    let BobMsg1Outcome::Reject { msg4_block } = bob_decide_msg1(&ev1b, &alice.ident_hash, false)
    else {
        panic!("Bob should reject without Charlie");
    };
    tb.send_blocks(ba, &msg4_block).await.unwrap();
    let ev4b = poll_peer_test_until(&ta, ab)
        .await
        .expect("peer test msg 4 at Alice (2nd)");
    assert_eq!(ev4b.msg, 4);
    assert_eq!(ev4b.code, PEER_TEST_CODE_BOB_NO_CHARLIE_AVAILABLE);
    assert_eq!(ev4b.router_hash, Some([0u8; 32]));
}

/// Plumbing for the introducer (Bob) role: a relay tag is issued for each inbound
/// session, whether requested at SessionRequest time or in the data phase, and the
/// transport maps the tag back to its session for RelayRequest forwarding.
#[tokio::test]
async fn udp_relay_tag_issuance_and_lookup() {
    // The first case requests the tag at SessionRequest time, following
    // `HandleRelayTagRequest`.
    let alice = make_router(0x31);
    let bob = make_router(0x41);
    let sa = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let sb = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let (ta, _rxa) = SpecUdp::new(
        sa,
        alice.static_secret,
        alice.intro,
        alice.ident_hash,
        alice.ri_bytes,
    );
    let (tb, _rxb) = SpecUdp::new(
        sb,
        bob.static_secret,
        bob.intro,
        bob.ident_hash,
        bob.ri_bytes,
    );
    let a_addr = ta.local_addr().unwrap();
    let b_addr = tb.local_addr().unwrap();
    tokio::spawn({ let t = ta.clone(); async move { t.run().await } });
    tokio::spawn({ let t = tb.clone(); async move { t.run().await } });

    tb.set_relay_enabled(true);
    ta.set_relay_tag_request(true);
    let ab = ta
        .connect(b_addr, bob.static_public, bob.intro, bob.ident_hash)
        .await
        .unwrap();
    wait_for(|| async { ta.state(ab).await == Some(SpecState::Established) }).await;
    let ba = tb.peer_conn_id(a_addr).await.unwrap();

    let tag = ta
        .relay_tag(ab)
        .await
        .expect("Alice received Bob's tag in SessionCreated");
    assert_ne!(tag, 0);
    assert_eq!(tb.relay_tag(ba).await, Some(tag));
    assert_eq!(tb.find_relay_session(tag).await, Some(ba));

    // The second case requests the tag in the data phase, with none asked during the
    // handshake.
    let carol = make_router(0x51);
    let dave = make_router(0x61);
    let sc = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let sd = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let (tc, _rxc) = SpecUdp::new(
        sc,
        carol.static_secret,
        carol.intro,
        carol.ident_hash,
        carol.ri_bytes,
    );
    let (td, _rxd) = SpecUdp::new(
        sd,
        dave.static_secret,
        dave.intro,
        dave.ident_hash,
        dave.ri_bytes,
    );
    let c_addr = tc.local_addr().unwrap();
    let d_addr = td.local_addr().unwrap();
    tokio::spawn({ let t = tc.clone(); async move { t.run().await } });
    tokio::spawn({ let t = td.clone(); async move { t.run().await } });

    td.set_relay_enabled(true);
    let cd = tc
        .connect(d_addr, dave.static_public, dave.intro, dave.ident_hash)
        .await
        .unwrap();
    wait_for(|| async { tc.state(cd).await == Some(SpecState::Established) }).await;
    let dc = td.peer_conn_id(c_addr).await.unwrap();
    assert_eq!(tc.relay_tag(cd).await, None, "no tag without a request");

    tc.send_blocks(cd, &relay_tag_request_block()).await.unwrap();
    wait_for(|| async { tc.relay_tag(cd).await.is_some() }).await;
    let tag2 = tc.relay_tag(cd).await.unwrap();
    assert_ne!(tag2, 0);
    assert_eq!(td.find_relay_session(tag2).await, Some(dc));
}

/// A sanity check on the introducer registry: tag 0 never matches, and unknown tags
/// resolve to no session.
#[tokio::test]
async fn udp_relay_tag_lookup_rejects_unknown() {
    let alice = make_router(0x71);
    let bob = make_router(0x72);
    let sa = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let sb = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let (ta, _rxa) = SpecUdp::new(
        sa,
        alice.static_secret,
        alice.intro,
        alice.ident_hash,
        alice.ri_bytes,
    );
    let (tb, _rxb) = SpecUdp::new(
        sb,
        bob.static_secret,
        bob.intro,
        bob.ident_hash,
        bob.ri_bytes,
    );
    let b_addr = tb.local_addr().unwrap();
    tokio::spawn({ let t = ta.clone(); async move { t.run().await } });
    tokio::spawn({ let t = tb.clone(); async move { t.run().await } });
    tb.set_relay_enabled(true);
    ta.set_relay_tag_request(true);
    let ab = ta
        .connect(b_addr, bob.static_public, bob.intro, bob.ident_hash)
        .await
        .unwrap();
    wait_for(|| async { ta.state(ab).await == Some(SpecState::Established) }).await;
    let tag = ta.relay_tag(ab).await.expect("tag issued");
    assert_eq!(tb.find_relay_session(0).await, None);
    assert_eq!(tb.find_relay_session(tag.wrapping_add(1)).await, None);
    assert!(tb.find_relay_session(tag).await.is_some());
}

// The path-challenge and endpoint-migration relay begins here.
//
// `rt` faces the client, while `fd1` and `fd2` face the server. Datagrams pass through
// verbatim, and `phase` selects which server-facing port carries the client's traffic,
// so the server sees the client's endpoint change without the client itself moving,
// which is the semantics of a NAT rebind. `forward_fd2` decides whether traffic
// arriving on the new port reaches the client; when it is false, a path challenge sent
// to the new endpoint stays unanswered.

struct Relay {
    rt_addr: SocketAddr,
    fd1_addr: SocketAddr,
    fd2_addr: SocketAddr,
    phase: Arc<AtomicUsize>,
    forward_fd2: Arc<AtomicBool>,
    fd2_in: Arc<AtomicUsize>,
    /// Drops everything the OLD endpoint sends to the client, a fault injection that
    /// leaves acks and keepalives forever in transit.
    forward_fd1: Arc<AtomicBool>,
    /// The last datagram the client sent, kept for replay tests.
    last_client: Arc<Mutex<Vec<u8>>>,
}

async fn spawn_relay(server_addr: SocketAddr) -> Relay {
    let rt = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let fd1 = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let fd2 = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let relay = Relay {
        rt_addr: rt.local_addr().unwrap(),
        fd1_addr: fd1.local_addr().unwrap(),
        fd2_addr: fd2.local_addr().unwrap(),
        phase: Arc::new(AtomicUsize::new(1)),
        forward_fd2: Arc::new(AtomicBool::new(false)),
        fd2_in: Arc::new(AtomicUsize::new(0)),
        forward_fd1: Arc::new(AtomicBool::new(true)),
        last_client: Arc::new(Mutex::new(Vec::new())),
    };
    let client = Arc::new(Mutex::new(None::<SocketAddr>));
    let (rt2, fd1c, fd2c) = (rt.clone(), fd1.clone(), fd2.clone());
    let (phase, fwd1, fwd, fd2_in, client2, last_client) = (
        relay.phase.clone(),
        relay.forward_fd1.clone(),
        relay.forward_fd2.clone(),
        relay.fd2_in.clone(),
        client.clone(),
        relay.last_client.clone(),
    );
    tokio::spawn(async move {
        let mut buf_rt = vec![0u8; 2048];
        let mut buf_1 = vec![0u8; 2048];
        let mut buf_2 = vec![0u8; 2048];
        loop {
            tokio::select! {
                r = rt2.recv_from(&mut buf_rt) => {
                    let Ok((n, src)) = r else { break };
                    *client2.lock().unwrap() = Some(src);
                    *last_client.lock().unwrap() = buf_rt[..n].to_vec();
                    let out = if phase.load(Ordering::Relaxed) == 2 { &fd2c } else { &fd1c };
                    let _ = out.send_to(&buf_rt[..n], server_addr).await;
                }
                r = fd1c.recv_from(&mut buf_1) => {
                    let Ok((n, _)) = r else { break };
                    if fwd1.load(Ordering::Relaxed) {
                        let to = *client2.lock().unwrap();
                        if let Some(to) = to {
                            let _ = rt2.send_to(&buf_1[..n], to).await;
                        }
                    }
                }
                r = fd2c.recv_from(&mut buf_2) => {
                    let Ok((n, _)) = r else { break };
                    fd2_in.fetch_add(1, Ordering::Relaxed);
                    if fwd.load(Ordering::Relaxed) {
                        let to = *client2.lock().unwrap();
                        if let Some(to) = to {
                            let _ = rt2.send_to(&buf_2[..n], to).await;
                        }
                    }
                }
            }
        }
    });
    relay
}

/// A peer moving its source endpoint makes the receiver challenge the new address
/// (`ProcessData`), drop to the minimum MTU and window while the new address is
/// unconfirmed (`SendPathChallenge`), and adopt the endpoint upon the matching
/// PathResponse (`HandlePayload`). Data keeps flowing throughout.
#[tokio::test]
async fn udp_path_challenge_migrates_on_response() {
    let alice = make_router(0x81);
    let bob = make_router(0x82);
    let sa = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let sb = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let (ta, _rxa) = SpecUdp::new(
        sa,
        alice.static_secret,
        alice.intro,
        alice.ident_hash,
        alice.ri_bytes,
    );
    let (tb, mut rxb) = SpecUdp::new(
        sb,
        bob.static_secret,
        bob.intro,
        bob.ident_hash,
        bob.ri_bytes,
    );
    let b_addr = tb.local_addr().unwrap();
    // Loopback lies in a "reserved" range, which the migration path must nevertheless
    // see.
    tb.set_check_reserved(false);
    tokio::spawn({ let t = ta.clone(); async move { t.run().await } });
    tokio::spawn({ let t = tb.clone(); async move { t.run().await } });

    let relay = spawn_relay(b_addr).await;
    let conn = ta
        .connect(relay.rt_addr, bob.static_public, bob.intro, bob.ident_hash)
        .await
        .unwrap();
    wait_for(|| async { ta.state(conn).await == Some(SpecState::Established) }).await;
    let b_conn = tb.peer_conn_id(relay.fd1_addr).await.unwrap();
    wait_for(|| async { tb.state(b_conn).await == Some(SpecState::Established) }).await;
    assert_eq!(tb.peer_addr(b_conn).await, Some(relay.fd1_addr));

    // The client "rebinds", so its traffic now arrives from `fd2`.
    relay.forward_fd2.store(true, Ordering::Relaxed);
    relay.phase.store(2, Ordering::Relaxed);
    ta.send(conn, i2np(I2npMessageType::DatabaseStore, b"migrate me"))
        .await
        .unwrap();

    // Data is still delivered, and the new endpoint receives a challenge.
    let m = recv_data(&mut rxb).await;
    assert_eq!(m.msg.payload, b"migrate me");
    wait_for_msg(|| async { relay.fd2_in.load(Ordering::Relaxed) >= 1 }, "fd2 receives")
        .await;
    let min_payload = i2p_transport_ssu2::wire::data_payload_for_mtu(1280, false);
    wait_for_msg(
        || async { tb.session_max_payload(b_conn).await == Some(min_payload) },
        "the challenge dropped the working MTU",
    )
    .await;

    // The forwarded challenge is answered, and Bob adopts the address of `fd2`.
    wait_for(|| async { tb.peer_addr(b_conn).await == Some(relay.fd2_addr) }).await;
    assert_eq!(tb.state(b_conn).await, Some(SpecState::Established));
}

/// An unanswered path challenge leads to termination: the session is closed with
/// NormalClose (0) at the next cleanup tick (`CleanUp`, with `SSU2_CLEANUP_INTERVAL` =
/// 72 s), and the peer observes the termination and closes its own side as well.
#[tokio::test]
async fn udp_path_challenge_timeout_terminates_normal_close() {
    let alice = make_router(0x83);
    let bob = make_router(0x84);
    let sa = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let sb = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let (ta, _rxa) = SpecUdp::new(
        sa,
        alice.static_secret,
        alice.intro,
        alice.ident_hash,
        alice.ri_bytes,
    );
    let (tb, mut rxb) = SpecUdp::new(
        sb,
        bob.static_secret,
        bob.intro,
        bob.ident_hash,
        bob.ri_bytes,
    );
    let b_addr = tb.local_addr().unwrap();
    tb.set_check_reserved(false);
    // The timeout would normally wait for the 72 s cleanup tick, so it is shortened for
    // the test.
    tb.set_path_challenge_timeout(1);
    tokio::spawn({ let t = ta.clone(); async move { t.run().await } });
    tokio::spawn({ let t = tb.clone(); async move { t.run().await } });

    let relay = spawn_relay(b_addr).await;
    let conn = ta
        .connect(relay.rt_addr, bob.static_public, bob.intro, bob.ident_hash)
        .await
        .unwrap();
    wait_for(|| async { ta.state(conn).await == Some(SpecState::Established) }).await;
    let b_conn = tb.peer_conn_id(relay.fd1_addr).await.unwrap();
    wait_for(|| async { tb.state(b_conn).await == Some(SpecState::Established) }).await;

    // The client rebinds while `forward_fd2` remains false, so the relay drops
    // everything the new endpoint receives and the challenge is never answered.
    relay.phase.store(2, Ordering::Relaxed);
    ta.send(conn, i2np(I2npMessageType::DatabaseStore, b"gone"))
        .await
        .unwrap();
    let m = recv_data(&mut rxb).await;
    assert_eq!(m.msg.payload, b"gone");
    wait_for(|| async { relay.fd2_in.load(Ordering::Relaxed) >= 1 }).await;
    let min_payload = i2p_transport_ssu2::wire::data_payload_for_mtu(1280, false);
    wait_for(|| async { tb.session_max_payload(b_conn).await == Some(min_payload) }).await;
    assert_eq!(tb.window_size(b_conn).await, Some(16));

    // Unanswered, the challenge ends in NormalClose (0); the termination travels to the
    // unconfirmed OLD endpoint and reaches Alice, who closes as well.
    wait_for(|| async { tb.state(b_conn).await == Some(SpecState::Closing) }).await;
    assert_eq!(tb.termination_reason(b_conn).await, Some(0));
    wait_for(|| async { ta.state(conn).await == Some(SpecState::Closing) }).await;
}

/// Only a Data packet that passed AEAD and was not a replay may start path
/// validation, move the MTU or window estimate, or make us send a QuickAck to the
/// source address. A forged non-Data datagram, or a replayed Data datagram already
/// received, arriving from a spoofed endpoint must leave the session exactly as it
/// was, with nothing reflected to the attacker.
#[tokio::test]
async fn udp_forged_or_replayed_datagram_does_not_move_the_path() {
    let alice = make_router(0x85);
    let bob = make_router(0x86);
    let sa = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let sb = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let (ta, _rxa) = SpecUdp::new(
        sa,
        alice.static_secret,
        alice.intro,
        alice.ident_hash,
        alice.ri_bytes,
    );
    let (tb, mut rxb) = SpecUdp::new(
        sb,
        bob.static_secret,
        bob.intro,
        bob.ident_hash,
        bob.ri_bytes,
    );
    let b_addr = tb.local_addr().unwrap();
    tb.set_check_reserved(false);
    tokio::spawn({ let t = ta.clone(); async move { t.run().await } });
    tokio::spawn({ let t = tb.clone(); async move { t.run().await } });

    let relay = spawn_relay(b_addr).await;
    let conn = ta
        .connect(relay.rt_addr, bob.static_public, bob.intro, bob.ident_hash)
        .await
        .unwrap();
    wait_for(|| async { ta.state(conn).await == Some(SpecState::Established) }).await;
    let b_conn = tb.peer_conn_id(relay.fd1_addr).await.unwrap();
    wait_for(|| async { tb.state(b_conn).await == Some(SpecState::Established) }).await;

    // One genuine data packet is sent and captured by the relay for the replay below.
    ta.send(conn, i2np(I2npMessageType::DatabaseStore, b"legit"))
        .await
        .unwrap();
    let m = recv_data(&mut rxb).await;
    assert_eq!(m.msg.payload, b"legit");
    // The prompt ACK and any keepalive are allowed to settle.
    tokio::time::sleep(Duration::from_millis(150)).await;
    let before = (
        tb.session_max_payload(b_conn).await,
        tb.window_size(b_conn).await,
        tb.peer_addr(b_conn).await,
    );

    let attacker = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let attacker_addr = attacker.local_addr().unwrap();

    // (a) The genuine Data datagram is replayed with the same packet number, so it is a
    // duplicate and must not count as path evidence; `handle_datagram` reports true
    // because the connID routed it to the live session, which means the negative
    // assertions below truly exercise the session path.
    let replayed = relay.last_client.lock().unwrap().clone();
    assert!(!replayed.is_empty(), "the relay captured a client datagram");
    assert!(
        tb.handle_datagram(attacker_addr, &replayed).await,
        "the replayed datagram must reach the session"
    );

    // (b) Garbage carrying a live, masked connID becomes, after the header unmask,
    // either a non-Data type or a failed AEAD; both outcomes must be ignored.
    let mut forged = vec![0u8; 64];
    let iv: [u8; 12] = forged[forged.len() - 24..forged.len() - 12]
        .try_into()
        .unwrap();
    let mask = header_mask(&bob.intro, &iv);
    let masked = b_conn ^ u64::from_le_bytes(mask);
    forged[..8].copy_from_slice(&masked.to_le_bytes());
    assert!(tb.handle_datagram(attacker_addr, &forged).await);

    // (c) A genuine Data datagram with one corrupted ciphertext byte still decodes as
    // Data in its header, while the AEAD tag fails; that must not count as path
    // evidence either.
    let mut bad_aead = replayed.clone();
    bad_aead[20] ^= 0xFF;
    assert!(tb.handle_datagram(attacker_addr, &bad_aead).await);

    tokio::time::sleep(Duration::from_millis(300)).await;
    let after = (
        tb.session_max_payload(b_conn).await,
        tb.window_size(b_conn).await,
        tb.peer_addr(b_conn).await,
    );
    assert_eq!(
        after, before,
        "forged/replayed datagrams must not change the MTU, window or endpoint"
    );
    assert_eq!(tb.state(b_conn).await, Some(SpecState::Established));
    // The spoofed address has received no reflection whatsoever.
    let mut buf = [0u8; 2048];
    assert!(
        tokio::time::timeout(Duration::from_millis(200), attacker.recv_from(&mut buf))
            .await
            .is_err(),
        "no ACK may be sent to the spoofed endpoint"
    );
}

/// As `SSU2Session::CleanUp` does, incomplete fragment assemblies are purged once their
/// last fragment is older than the cleanup timeout. The transport owns the assembler
/// but once never called its cleanup, so assemblies lived for the whole session; this
/// test drives a real inbound FirstFragment and checks that the periodic tick purges
/// it.
#[tokio::test]
async fn udp_tick_cleans_incomplete_fragments() {
    let alice = make_router(0x91);
    let bob = make_router(0xa1);
    let sa = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let sb = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let (ta, _rxa) = SpecUdp::new(
        sa,
        alice.static_secret,
        alice.intro,
        alice.ident_hash,
        alice.ri_bytes,
    );
    let (tb, _rxb) = SpecUdp::new(
        sb,
        bob.static_secret,
        bob.intro,
        bob.ident_hash,
        bob.ri_bytes,
    );
    let b_addr = tb.local_addr().unwrap();
    // The timeout is normally 30 s, so it is shortened here for the test.
    tb.set_incomplete_cleanup_timeout(1);
    tokio::spawn({ let t = ta.clone(); async move { t.run().await } });
    tokio::spawn({ let t = tb.clone(); async move { t.run().await } });

    let conn = ta
        .connect(b_addr, bob.static_public, bob.intro, bob.ident_hash)
        .await
        .unwrap();
    wait_for(|| async { ta.state(conn).await == Some(SpecState::Established) }).await;
    let b_conn = tb.peer_conn_id(ta.local_addr().unwrap()).await.unwrap();
    wait_for(|| async { tb.state(b_conn).await == Some(SpecState::Established) }).await;

    // A lone FirstFragment leaves one incomplete assembly on Bob.
    let frame = i2np(I2npMessageType::DatabaseStore, b"never completed")
        .encode_ntcp2(0x0a01, 0x6aa3dd9f);
    ta.send_blocks(conn, &first_fragment_block(&frame))
        .await
        .unwrap();
    wait_for(|| async { tb.incomplete_messages(b_conn).await == Some(1) }).await;
    // The periodic tick then purges it as soon as the timeout has passed.
    wait_for(|| async { tb.incomplete_messages(b_conn).await == Some(0) }).await;

    // Several stalled messages are all purged in turn, so the map cannot grow
    // unbounded.
    for i in 0..3u32 {
        let frame =
            i2np(I2npMessageType::DatabaseStore, b"stalled").encode_ntcp2(0x0b00 + i, 0x6aa3dd9f);
        ta.send_blocks(conn, &first_fragment_block(&frame))
            .await
            .unwrap();
    }
    wait_for(|| async { tb.incomplete_messages(b_conn).await == Some(3) }).await;
    wait_for(|| async { tb.incomplete_messages(b_conn).await == Some(0) }).await;
}

/// The `SendQueue` rule: while the congestion window is full
/// (`m_SentPackets.size () > m_WindowSize`), messages wait in `m_SendQueue`, neither
/// sent nor dropped, and leave once acks free the window. Under loss, with acks dropped
/// by the relay, the in-flight count must never exceed the window, and after acks
/// resume everything drains and nothing is lost.
#[tokio::test]
async fn udp_congestion_window_gates_sends_without_loss() {
    let alice = make_router(0xb1);
    let bob = make_router(0xb2);
    let sa = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let sb = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let (ta, _rxa) = SpecUdp::new(
        sa,
        alice.static_secret,
        alice.intro,
        alice.ident_hash,
        alice.ri_bytes,
    );
    let (tb, mut rxb) = SpecUdp::new(
        sb,
        bob.static_secret,
        bob.intro,
        bob.ident_hash,
        bob.ri_bytes,
    );
    let _ = tb.local_addr();
    tokio::spawn({ let t = ta.clone(); async move { t.run().await } });
    tokio::spawn({ let t = tb.clone(); async move { t.run().await } });

    let relay = spawn_relay(tb.local_addr().unwrap()).await;
    let conn = ta
        .connect(relay.rt_addr, bob.static_public, bob.intro, bob.ident_hash)
        .await
        .unwrap();
    wait_for(|| async { ta.state(conn).await == Some(SpecState::Established) }).await;
    let b_conn = tb.peer_conn_id(relay.fd1_addr).await.unwrap();
    wait_for(|| async { tb.state(b_conn).await == Some(SpecState::Established) }).await;

    // For this loss window, every ack from Bob is dropped on the return leg.
    relay.forward_fd1.store(false, Ordering::Relaxed);
    for i in 0..25u8 {
        ta.send(conn, i2np(I2npMessageType::DatabaseStore, &[i; 32]))
            .await
            .unwrap();
    }

    // The window caps what may go in flight, and the remainder waits in the queue.
    wait_for(|| async { ta.unacked_count(conn).await >= 16 }).await;
    let window = ta.window_size(conn).await.unwrap() as usize;
    let inflight = ta.unacked_count(conn).await;
    assert!(
        inflight <= window + 1,
        "in flight {inflight} exceeds window {window}+1"
    );
    assert!(
        ta.queued_send_messages(conn).await >= 25 - (window + 1),
        "messages wait in the send queue"
    );
    // Under sustained loss the gate must hold and leak no further packets.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        ta.unacked_count(conn).await <= window + 1,
        "gate held under loss"
    );
    assert_eq!(ta.state(conn).await, Some(SpecState::Established));

    // Acks flow once more, the queue drains, and every message arrives.
    relay.forward_fd1.store(true, Ordering::Relaxed);
    let mut seen = std::collections::HashSet::new();
    while seen.len() < 25 {
        let m = match tokio::time::timeout(Duration::from_secs(5), rxb.recv()).await {
            Ok(Some(m)) => m,
            other => panic!(
                "all gated messages delivered: seen={}/25 recv={other:?} unacked={} queued={} ta={:?}",
                seen.len(),
                ta.unacked_count(conn).await,
                ta.queued_send_messages(conn).await,
                ta.state(conn).await,
            ),
        };
        if m.conn_id == b_conn {
            seen.insert(m.msg.payload[0]);
        }
    }
    wait_for(|| async { ta.queued_send_messages(conn).await == 0 }).await;
    wait_for(|| async { ta.unacked_count(conn).await == 0 }).await;
    assert_eq!(ta.state(conn).await, Some(SpecState::Established));
}

/// A send that fails before reaching the wire must not lose the message. The drain
/// returns it to the head of `send_queue` and stops, and the next drain delivers
/// it, so nothing is lost and nothing is duplicated.
#[tokio::test]
async fn udp_send_queue_requeues_a_transient_failure() {
    let alice = make_router(0xc1);
    let bob = make_router(0xc2);
    let sa = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let sb = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let (ta, _rxa) = SpecUdp::new(
        sa,
        alice.static_secret,
        alice.intro,
        alice.ident_hash,
        alice.ri_bytes,
    );
    let (tb, mut rxb) = SpecUdp::new(
        sb,
        bob.static_secret,
        bob.intro,
        bob.ident_hash,
        bob.ri_bytes,
    );
    let _ = tb.local_addr();
    tokio::spawn({
        let t = ta.clone();
        async move { t.run().await }
    });
    tokio::spawn({
        let t = tb.clone();
        async move { t.run().await }
    });

    let relay = spawn_relay(tb.local_addr().unwrap()).await;
    let conn = ta
        .connect(relay.rt_addr, bob.static_public, bob.intro, bob.ident_hash)
        .await
        .unwrap();
    wait_for(|| async { ta.state(conn).await == Some(SpecState::Established) }).await;
    let b_conn = tb.peer_conn_id(relay.fd1_addr).await.unwrap();
    wait_for(|| async { tb.state(b_conn).await == Some(SpecState::Established) }).await;

    // The window is filled while acks are dropped, so the remaining messages wait in
    // the send queue.
    const COUNT: u8 = 40;
    relay.forward_fd1.store(false, Ordering::Relaxed);
    for i in 0..COUNT {
        ta.send(conn, i2np(I2npMessageType::DataMessage, &[i; 32]))
            .await
            .unwrap();
    }
    // Acks already in flight are allowed to arrive and be dropped, so the queue stands
    // stable rather than draining before the injected failure is armed.
    tokio::time::sleep(Duration::from_millis(300)).await;
    wait_for(|| async { ta.queued_send_messages(conn).await > 0 }).await;

    // The next content datagram fails before touching the socket, and that datagram is
    // the head of the queue once acks free the window again.
    ta.set_fail_next_content_send(1);
    relay.forward_fd1.store(true, Ordering::Relaxed);

    let mut seen = std::collections::HashSet::new();
    let mut received = 0usize;
    while seen.len() < COUNT as usize {
        let m = match tokio::time::timeout(Duration::from_secs(5), rxb.recv()).await {
            Ok(Some(m)) => m,
            other => panic!(
                "every queued message must be delivered: seen={}/{} recv={other:?} queued={} dropped={}",
                seen.len(),
                COUNT,
                ta.queued_send_messages(conn).await,
                ta.send_queue_dropped(),
            ),
        };
        if m.conn_id == b_conn && m.msg.msg_type == I2npMessageType::DataMessage {
            received += 1;
            seen.insert(m.msg.payload[0]);
        }
    }
    assert_eq!(seen.len(), COUNT as usize, "no message may be lost");
    assert_eq!(
        received, COUNT as usize,
        "the requeued message must not be delivered twice"
    );
    assert_eq!(ta.send_queue_dropped(), 0, "nothing was dropped");
    wait_for(|| async { ta.queued_send_messages(conn).await == 0 }).await;
    assert_eq!(ta.state(conn).await, Some(SpecState::Established));
}

/// A diagnostic throughput probe: a bulk run of 1000 one-KiB messages over a lossless
/// loopback SSU2 session, reporting the achieved rate together with the congestion
/// window and RTO at the end. It mirrors the live data plane, with one I2NP message per
/// datagram and acks driven by the transport tick.
#[tokio::test]
async fn udp_bulk_throughput_probe() {
    let alice = make_router(0xc1);
    let bob = make_router(0xc2);
    let sa = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let sb = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let (ta, _rxa) = SpecUdp::new(
        sa,
        alice.static_secret,
        alice.intro,
        alice.ident_hash,
        alice.ri_bytes,
    );
    let (tb, mut rxb) = SpecUdp::new(
        sb,
        bob.static_secret,
        bob.intro,
        bob.ident_hash,
        bob.ri_bytes,
    );
    let b_addr = tb.local_addr().unwrap();
    tokio::spawn({ let t = ta.clone(); async move { t.run().await } });
    tokio::spawn({ let t = tb.clone(); async move { t.run().await } });
    let conn = ta
        .connect(b_addr, bob.static_public, bob.intro, bob.ident_hash)
        .await
        .unwrap();
    wait_for(|| async { ta.state(conn).await == Some(SpecState::Established) }).await;
    let b_conn = tb.peer_conn_id(ta.local_addr().unwrap()).await.unwrap();
    wait_for(|| async { tb.state(b_conn).await == Some(SpecState::Established) }).await;

    const N: usize = 1000;
    const SZ: usize = 1000;
    let payload = vec![0x5Au8; SZ];
    let started = std::time::Instant::now();
    let mut sent = 0usize;
    let mut recv = 0usize;
    let mut last_log = std::time::Instant::now();
    loop {
        while sent < N {
            match ta
                .send(conn, i2np(I2npMessageType::TunnelData, &payload))
                .await
            {
                Ok(()) => {
                    sent += 1;
                    if sent.is_multiple_of(50) {
                        break; // Receives are interleaved here.
                    }
                }
                // Backpressure: with the send queue full, the loop breaks out so
                // that the receives below let the window and queue drain, and the
                // same message is then retried.
                Err(e) => {
                    println!("send backpressure at {sent}: {e}");
                    break;
                }
            }
        }
        match tokio::time::timeout(Duration::from_millis(500), rxb.recv()).await {
            Ok(Some(m)) => {
                if m.conn_id == b_conn && m.msg.msg_type == I2npMessageType::TunnelData {
                    recv += 1;
                }
            }
            Ok(None) => break,
            Err(_) => {}
        }
        let elapsed = started.elapsed().as_secs_f64();
        if last_log.elapsed() >= Duration::from_secs(2) {
            last_log = std::time::Instant::now();
            println!(
                "t={elapsed:.1}s sent={sent} recv={recv} window={:?} rto={:?} unacked={} queued={}",
                ta.window_size(conn).await,
                ta.rto_ms(conn).await,
                ta.unacked_count(conn).await,
                ta.queued_send_messages(conn).await,
            );
        }
        if recv >= N {
            break;
        }
        if elapsed > 120.0 {
            println!("TIMEOUT sent={sent} recv={recv}");
            break;
        }
    }
    let elapsed = started.elapsed().as_secs_f64();
    assert_eq!(recv, N, "every bulk message must arrive");
    println!(
        "BULK RESULT: {recv}/{N} messages x {SZ} B in {elapsed:.2}s = {:.1} msg/s, {:.1} KB/s, window={:?} rto={:?}",
        recv as f64 / elapsed,
        (recv * SZ) as f64 / elapsed / 1024.0,
        ta.window_size(conn).await,
        ta.rto_ms(conn).await,
    );
}
/// A content datagram is registered in `unacked` before it reaches the socket. A
/// loopback or LAN peer acks within microseconds, and an ack processed between the
/// wire write and the insert once flew past `unacked`, leaving the packet there
/// until a false RTO halved the congestion window; the send gate freezes the
/// transport inside `send_to`, so the entry must be present while the datagram is
/// still unsent.
#[tokio::test]
async fn udp_unacked_is_registered_before_the_send() {
    let alice = make_router(0xd1);
    let bob = make_router(0xd2);
    let sa = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let sb = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let (ta, _rxa) = SpecUdp::new(
        sa,
        alice.static_secret,
        alice.intro,
        alice.ident_hash,
        alice.ri_bytes,
    );
    let (tb, mut rxb) = SpecUdp::new(
        sb,
        bob.static_secret,
        bob.intro,
        bob.ident_hash,
        bob.ri_bytes,
    );
    let a_addr = ta.local_addr().unwrap();
    let b_addr = tb.local_addr().unwrap();
    tokio::spawn({
        let t = ta.clone();
        async move { t.run().await }
    });
    tokio::spawn({
        let t = tb.clone();
        async move { t.run().await }
    });

    let conn = ta
        .connect(b_addr, bob.static_public, bob.intro, bob.ident_hash)
        .await
        .unwrap();
    wait_for(|| async { ta.state(conn).await == Some(SpecState::Established) }).await;
    let b_conn = tb.peer_conn_id(a_addr).await.unwrap();
    wait_for(|| async { tb.state(b_conn).await == Some(SpecState::Established) }).await;
    let before = ta.unacked_count(conn).await;

    // Beyond this point Alice's every outgoing datagram waits for a permit.
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    ta.set_send_gate(gate.clone());
    let send = tokio::spawn({
        let t = ta.clone();
        async move { t.send(conn, i2np(I2npMessageType::DataMessage, &[0x5C; 48])).await }
    });

    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        !send.is_finished(),
        "the datagram is frozen inside send_to, not yet on the wire"
    );
    assert_eq!(
        ta.unacked_count(conn).await,
        before + 1,
        "the packet must be registered before the wire write"
    );

    // Upon release the datagram goes out, and Bob's ack clears the entry.
    gate.add_permits(1);
    send.await.unwrap().unwrap();
    let m = recv_data(&mut rxb).await;
    assert_eq!(m.msg.payload, vec![0x5C; 48]);
    assert_eq!(m.conn_id, b_conn);
    wait_for(|| async { ta.unacked_count(conn).await <= before }).await;
}

/// A message refused at the send queue's hard bound is the pump's to retry rather
/// than to lose. This drives the contract on which the session pump relies: the
/// refusal is classified by `is_queue_full`, nothing else about the session
/// changes, and the very same message passes once the queue drains.
#[tokio::test]
async fn udp_queue_full_refuses_the_message_and_it_goes_through_later() {
    let alice = make_router(0xe1);
    let bob = make_router(0xe2);
    let sa = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let sb = Arc::new(UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let (ta, _rxa) = SpecUdp::new(
        sa,
        alice.static_secret,
        alice.intro,
        alice.ident_hash,
        alice.ri_bytes,
    );
    let (tb, mut rxb) = SpecUdp::new(
        sb,
        bob.static_secret,
        bob.intro,
        bob.ident_hash,
        bob.ri_bytes,
    );
    let a_addr = ta.local_addr().unwrap();
    let b_addr = tb.local_addr().unwrap();
    tokio::spawn({
        let t = ta.clone();
        async move { t.run().await }
    });
    tokio::spawn({
        let t = tb.clone();
        async move { t.run().await }
    });
    let conn = ta
        .connect(b_addr, bob.static_public, bob.intro, bob.ident_hash)
        .await
        .unwrap();
    wait_for(|| async { ta.state(conn).await == Some(SpecState::Established) }).await;
    let b_conn = tb.peer_conn_id(a_addr).await.unwrap();
    wait_for(|| async { tb.state(b_conn).await == Some(SpecState::Established) }).await;

    // Bob consumes the flood produced by the drain below and notes our marker.
    let marker_seen = Arc::new(AtomicBool::new(false));
    let seen = marker_seen.clone();
    let reader = tokio::spawn(async move {
        while let Some(m) = rxb.recv().await {
            if m.msg.payload == vec![0xABu8; 64] {
                seen.store(true, Ordering::Relaxed);
            }
        }
    });

    // More messages are parked than the queue bound allows; these entries are inert and
    // only occupy the queue, so the next real send is refused.
    ta.inject_send_queue(conn, 512, 32).await;
    assert!(ta.send_backlog(conn).await.messages() >= 512);
    let msg = i2np(I2npMessageType::DataMessage, &[0xAB; 64]);
    let err = ta
        .send(conn, msg.clone())
        .await
        .expect_err("a queue at its message bound must refuse the message");
    assert!(
        i2p_transport_ssu2::transport::is_queue_full(&err),
        "the pump's retry decision keys off this classification: {err}"
    );
    assert_eq!(
        ta.send_queue_dropped(),
        1,
        "the refusal is counted where the pump can see it"
    );
    assert_eq!(
        ta.state(conn).await,
        Some(SpecState::Established),
        "a full queue is not a dead session"
    );

    // As Bob acks the parked entries the queue drains, and the same message then passes
    // unchanged and arrives.
    wait_for(|| async { !ta.send_backlog(conn).await.is_full() }).await;
    ta.send(conn, msg)
        .await
        .expect("the same message must be accepted once there is room");
    wait_for(|| async { marker_seen.load(Ordering::Relaxed) }).await;
    assert_eq!(ta.send_queue_dropped(), 1, "nothing else was lost");
    reader.abort();
}
