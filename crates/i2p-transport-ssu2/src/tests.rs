use super::*;
use crate::session_spec::SpecState;
use crate::transport::{InboundMessage, SpecUdp};
use ed25519_dalek::SigningKey;
use i2p_core::i2p_base64;
use i2p_core::identity::IdentityEx;
use i2p_core::router_info::RouterInfo;
use i2p_crypto::sign::sign_bytes;
use i2p_i2np::msg::{I2npMessage, I2npMessageType};
use x25519_dalek::{PublicKey, StaticSecret};

struct TestRouter {
    secret: StaticSecret,
    public: PublicKey,
    intro: [u8; 32],
    ident_hash: [u8; 32],
    ri: Vec<u8>,
}

fn make_router(seed: u8) -> TestRouter {
    // The test router publishes the loopback address because the dispatch tests
    // connect through `127.0.0.1`; the host check applies the same rule to every
    // source, with no loopback exemption, so a foreign published host would rightly be
    // rejected during the handshake.
    make_router_impl(seed, "127.0.0.1", false)
}

/// Creates a router published on `host`, which the dual-family snapshot test needs:
/// an IPv6 peer must publish an IPv6 host or the host check rejects it.
fn make_router_with_host(seed: u8, host: &str) -> TestRouter {
    make_router_impl(seed, host, false)
}

/// Creates a router that publishes both loopback families, so one dual-stack engine
/// can dial both IPv4 and IPv6 peers.
fn make_dual_router(seed: u8) -> TestRouter {
    make_router_impl(seed, "127.0.0.1", true)
}

fn make_router_impl(seed: u8, host: &str, dual: bool) -> TestRouter {
    let secret = StaticSecret::from([seed; 32]);
    let public = PublicKey::from(&secret);
    let intro = [seed + 1; 32];
    let sig_sk = SigningKey::from_bytes(&[seed + 2; 32]);
    let identity =
        IdentityEx::new_ed25519_x25519(&public.to_bytes(), &sig_sk.verifying_key().to_bytes());
    let ident_hash = *identity.ident_hash();
    let mut ri = RouterInfo::with_ssu2(
        identity,
        host.into(),
        29181,
        i2p_base64::encode(public.to_bytes()),
        i2p_base64::encode(intro),
        String::new(),
    );
    if dual {
        ri.add_ssu2_address(
            "::1".into(),
            29181,
            i2p_base64::encode(public.to_bytes()),
            i2p_base64::encode(intro),
            String::new(),
            &[],
        );
    }
    ri.signature = sign_bytes(&sig_sk, &ri.canonical_bytes_without_sig());
    TestRouter {
        secret,
        public,
        intro,
        ident_hash,
        ri: ri.serialize(),
    }
}

fn make_shared(
    sock: Arc<UdpSocket>,
    r: &TestRouter,
) -> (
    Arc<Mutex<Shared>>,
    tokio::sync::mpsc::Receiver<InboundMessage>,
) {
    let (spec, rx) = SpecUdp::new(
        sock.clone(),
        r.secret.clone(),
        r.intro,
        r.ident_hash,
        r.ri.clone(),
    );
    let shared = Shared { spec };
    (Arc::new(Mutex::new(shared)), rx)
}

fn spawn_recv(shared: Arc<Mutex<Shared>>, sock: Arc<UdpSocket>) {
    tokio::spawn(async move {
        let mut buf = vec![0u8; 1500];
        while let Ok((n, addr)) = sock.recv_from(&mut buf).await {
            let _ = handle_packet(shared.clone(), addr, &buf[..n]).await;
        }
    });
}
/// Like [`spawn_recv`], but it silently drops every datagram whose IP size exceeds
/// `path_mtu`, with IPv4 assumed, simulating a path MTU the sender was never told
/// about, such as PPPoE, a tunnelled uplink, or a router capped by router
/// advertisements.
fn spawn_recv_capped(shared: Arc<Mutex<Shared>>, sock: Arc<UdpSocket>, path_mtu: usize) {
    tokio::spawn(async move {
        let mut buf = vec![0u8; 1500];
        while let Ok((n, addr)) = sock.recv_from(&mut buf).await {
            if n + crate::wire::SSU2_IPV4_HEADER_SIZE + crate::wire::SSU2_UDP_HEADER_SIZE
                > path_mtu
            {
                continue;
            }
            let _ = handle_packet(shared.clone(), addr, &buf[..n]).await;
        }
    });
}

fn spawn_ticker(shared: Arc<Mutex<Shared>>) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_millis(250));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            let spec = { shared.lock().await.spec.clone() };
            spec.tick().await;
        }
    });
}

/// Keeps the peer session sending small authenticated datagrams: a probe that the
/// simulated path silently drops counts as path evidence only when the peer was
/// heard from after the probe went out, so the silent-drop MTU tests need a peer
/// that is truly alive.
fn spawn_peer_chatter(
    shared: Arc<Mutex<Shared>>,
    conn: u64,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_millis(250)).await;
            let spec = { shared.lock().await.spec.clone() };
            if spec.state(conn).await != Some(SpecState::Established) {
                continue;
            }
            let _ = spec
                .send(
                    conn,
                    store_msg(I2npMessageType::DataMessage, &[0x42u8; 64]),
                )
                .await;
        }
    })
}

/// One engine holding an IPv4 and an IPv6 session splits the live aggregates by
/// family and reports each session's values exactly.
#[tokio::test]
async fn ssu2_mtu_snapshot_aggregates_v4_and_v6_sessions_accurately() {
    let a = make_dual_router(0x31);
    let b4 = make_router(0x41);
    let b6 = make_router_with_host(0x51, "::1");
    // The wildcard IPv6 bind matches the production dual-stack socket and can reach
    // both loopback peers, because the destination mapping turns IPv4 peers into
    // IPv4-mapped addresses.
    let sa = Arc::new(crate::bind_udp("::", 0).await.expect("dual-stack bind"));
    let s4 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let s6 = Arc::new(UdpSocket::bind("[::1]:0").await.unwrap());
    let (shared_a, _rxa) = make_shared(sa.clone(), &a);
    let (shared4, _rx4) = make_shared(s4.clone(), &b4);
    let (shared6, _rx6) = make_shared(s6.clone(), &b6);
    let addr4 = s4.local_addr().unwrap();
    let addr6 = s6.local_addr().unwrap();
    spawn_recv(shared_a.clone(), sa);
    spawn_recv(shared4.clone(), s4);
    spawn_recv(shared6.clone(), s6);
    spawn_ticker(shared_a.clone());
    spawn_ticker(shared4.clone());
    spawn_ticker(shared6.clone());

    let spec = { shared_a.lock().await.spec.clone() };
    let conn4 = spec
        .connect(addr4, b4.public, b4.intro, b4.ident_hash)
        .await
        .expect("v4 connect");
    let conn6 = spec
        .connect(addr6, b6.public, b6.intro, b6.ident_hash)
        .await
        .expect("v6 connect");
    let mut established = false;
    for _ in 0..300 {
        if spec.state(conn4).await == Some(SpecState::Established)
            && spec.state(conn6).await == Some(SpecState::Established)
        {
            established = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        established,
        "handshakes did not complete: v4={:?} v6={:?}",
        spec.state(conn4).await,
        spec.state(conn6).await
    );

    spec.force_session_data_mtu(conn4, 1408).await;
    spec.force_session_data_mtu(conn6, 1344).await;
    let snap = spec.mtu_snapshot().await;
    assert_eq!(snap.all.sessions, 2);
    assert_eq!(snap.v4.sessions, 1);
    assert_eq!(snap.v6.sessions, 1);
    assert_eq!(
        (
            snap.v4.data_mtu.count,
            snap.v4.data_mtu.min,
            snap.v4.data_mtu.avg,
            snap.v4.data_mtu.max
        ),
        (1, 1408, 1408, 1408)
    );
    assert_eq!(
        (
            snap.v6.data_mtu.count,
            snap.v6.data_mtu.min,
            snap.v6.data_mtu.avg,
            snap.v6.data_mtu.max
        ),
        (1, 1344, 1344, 1344)
    );
    assert_eq!(snap.v4.data_buckets.b_1408_1499, 1);
    assert_eq!(snap.v6.data_buckets.b_1281_1407, 1);
    assert_eq!(snap.v4.large_mtu.max, 1500);
    assert_eq!(snap.v6.large_mtu.max, 1500);
    assert_eq!(
        snap.v4.max_payload.max,
        crate::wire::data_payload_for_mtu(1408, false)
    );
    assert_eq!(
        snap.v6.max_payload.max,
        crate::wire::data_payload_for_mtu(1344, true)
    );
    assert_eq!(snap.engine_mtu4, 1500);
    assert_eq!(snap.engine_mtu6, 1500);
    // The full IP packet ceiling for SessionConfirmed is fixed.
    assert_eq!(snap.confirm_mtu4, crate::transport::CONFIRM_MTU_DEFAULT);
    assert_eq!(snap.confirm_mtu6, crate::transport::CONFIRM_MTU_DEFAULT);
    // No uplink consensus has been recorded yet.
    assert_eq!(snap.probed_uplink4, None);
    assert_eq!(snap.probed_uplink6, None);
    assert_eq!(snap.uplink_samples4, 0);
    assert_eq!(snap.uplink_samples6, 0);

    let by_conn = spec.session_mtu_by_conn(&[conn4, conn6]).await;
    assert_eq!(by_conn.len(), 2);
    let info4 = by_conn.get(&conn4).expect("v4 info");
    assert!(!info4.ipv6);
    assert_eq!(info4.data_mtu, 1408);
    assert_eq!(info4.max_payload, crate::wire::data_payload_for_mtu(1408, false));
    let info6 = by_conn.get(&conn6).expect("v6 info");
    assert!(info6.ipv6);
    assert_eq!(info6.data_mtu, 1344);
    assert_eq!(info6.max_payload, crate::wire::data_payload_for_mtu(1344, true));
}

/// The consensus uplink ceiling caps new sessions, the dial itself never spends the
/// full-range re-probe ticket, and the MTU snapshot reports the ceiling actually in
/// force.
#[tokio::test]
async fn ssu2_uplink_consensus_caps_the_engine_mtu_and_reports_the_snapshot() {
    use std::net::{IpAddr, Ipv4Addr};
    let a = make_router(0x61);
    let sa = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let (shared, _rx) = make_shared(sa, &a);
    let spec = { shared.lock().await.spec.clone() };
    for subnet in 0..4u8 {
        let peer = IpAddr::V4(Ipv4Addr::new(10, subnet, 0, 1));
        spec.test_observe_uplink_sample(false, peer, 1492);
    }
    assert_eq!(spec.probed_uplink(false), Some(1492));
    assert_eq!(spec.probed_uplink(true), None);
    // Every new session starts at the consensus ceiling, while the
    // once-per-interval full-range ticket is claimed only at `Established`, so a
    // dial that never completes cannot burn it.
    for _ in 0..3 {
        assert_eq!(spec.test_new_session_mtu(false), 1492);
    }
    // The snapshot reports the value that applies to a new session rather than the
    // raw configured base.
    let snap = spec.mtu_snapshot().await;
    assert_eq!(snap.engine_mtu4, 1492);
    assert_eq!(snap.engine_mtu6, 1500);
    assert_eq!(
        snap.max_payload4,
        crate::wire::data_payload_for_mtu(1492, false)
    );
    assert_eq!(
        snap.max_payload6,
        crate::wire::data_payload_for_mtu(1500, true)
    );
    assert_eq!(snap.probed_uplink4, Some(1492));
    assert_eq!(snap.probed_uplink6, None);
    assert_eq!(snap.uplink_samples4, 4);
    assert_eq!(snap.uplink_samples6, 0);
}

/// A configuration change re-frames the consensus, so the router is notified even
/// when the inferred value itself survives the change.
#[tokio::test]
async fn ssu2_uplink_callback_refires_when_the_base_changes() {
    use std::net::{IpAddr, Ipv4Addr};
    let a = make_router(0x62);
    let sa = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let (shared, _rx) = make_shared(sa, &a);
    let spec = { shared.lock().await.spec.clone() };
    let (tx, events) = std::sync::mpsc::channel::<(Option<usize>, Option<usize>)>();
    spec.set_uplink_probe_callback(Arc::new(move |v4, v6| {
        let _ = tx.send((v4, v6));
    }));
    for subnet in 0..4u8 {
        let peer = IpAddr::V4(Ipv4Addr::new(10, subnet, 0, 1));
        spec.test_observe_uplink_sample(false, peer, 1420);
    }
    assert_eq!(spec.probed_uplink(false), Some(1420));
    assert_eq!(events.try_recv(), Ok((Some(1420), None)));
    assert!(events.try_recv().is_err(), "one callback per change");
    // `1420` still fits under the new 1440 base, so only the forced notification can
    // reach the router.
    spec.set_mtu(1440, 1500);
    assert_eq!(spec.probed_uplink(false), Some(1420));
    assert_eq!(
        events.try_recv(),
        Ok((Some(1420), None)),
        "a base change must re-notify even when the consensus is unchanged"
    );
}

/// `set_mtu` reaches a live established session before its next datagram, so the
/// very first send after the change is cut for the new ceiling, not only the next
/// dial.
#[tokio::test]
async fn hot_apply_set_mtu_immediately_caps_live_established_session() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let a = make_router(0x71);
    let b = make_router(0x72);
    let sa = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let sb = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let (shared_a, _rxa) = make_shared(sa.clone(), &a);
    let (shared_b, mut rxb) = make_shared(sb.clone(), &b);
    let b_addr = sb.local_addr().unwrap();
    spawn_recv(shared_a.clone(), sa);
    // Feeds B's engine while recording the largest A to B datagram, so the assertion
    // measures the real wire size.
    let max_wire = Arc::new(AtomicUsize::new(0));
    {
        let shared_b = shared_b.clone();
        let max_wire = max_wire.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 1500];
            while let Ok((n, addr)) = sb.recv_from(&mut buf).await {
                max_wire.fetch_max(n, Ordering::Relaxed);
                let _ = handle_packet(shared_b.clone(), addr, &buf[..n]).await;
            }
        });
    }
    spawn_ticker(shared_a.clone());
    spawn_ticker(shared_b.clone());
    let spec = { shared_a.lock().await.spec.clone() };
    let conn = spec
        .connect(b_addr, b.public, b.intro, b.ident_hash)
        .await
        .expect("connect");
    for _ in 0..300 {
        if spec.state(conn).await == Some(SpecState::Established) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(spec.state(conn).await, Some(SpecState::Established));
    tokio::time::sleep(Duration::from_millis(300)).await;
    while rxb.try_recv().is_ok() {}

    // At this point the session carries traffic at the full configured size.
    spec.force_session_data_mtu(conn, 1500).await;
    assert_eq!(spec.session_data_mtu(conn).await, Some(1500));
    // A lower configured base must apply to the next datagram before it is packed: a
    // 1260-byte message fits one 1500-byte datagram but not the 1280-byte path, so the
    // send has to re-cut it.
    spec.set_mtu(crate::wire::SSU2_MIN_PACKET_SIZE, 1500);
    max_wire.store(0, Ordering::Relaxed);
    spec.send(conn, store_msg(I2npMessageType::DataMessage, &[0x33u8; 1260]))
        .await
        .expect("send after set_mtu");
    assert!(
        spec.session_data_mtu(conn).await.unwrap() <= crate::wire::SSU2_MIN_PACKET_SIZE,
        "the working MTU must follow the new engine cap"
    );
    let m = tokio::time::timeout(Duration::from_secs(3), rxb.recv())
        .await
        .expect("message delivered")
        .expect("inbound event");
    assert_eq!(m.msg.payload.len(), 1260, "the message survives the re-cut");
    let wire = max_wire.load(Ordering::Relaxed);
    assert!(
        wire + crate::wire::SSU2_IPV4_HEADER_SIZE + crate::wire::SSU2_UDP_HEADER_SIZE
            <= crate::wire::SSU2_MIN_PACKET_SIZE,
        "the datagram on the wire must fit the new cap ({wire} B UDP payload)"
    );
}

fn store_msg(ty: I2npMessageType, payload: &[u8]) -> I2npMessage {
    I2npMessage {
        msg_type: ty,
        payload: payload.to_vec(),
    }
}

/// Builds two loopback engines with an established session and the handshake
/// traffic drained, returning `(alice engine, bob receiver, alice conn, bob addr)`.
async fn established_pair(
    seed_a: u8,
    seed_b: u8,
) -> (
    SpecUdp,
    tokio::sync::mpsc::Receiver<InboundMessage>,
    u64,
    SocketAddr,
) {
    let a = make_router(seed_a);
    let b = make_router(seed_b);
    let sa = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let sb = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let (shared_a, _rxa) = make_shared(sa.clone(), &a);
    let (shared_b, mut rxb) = make_shared(sb.clone(), &b);
    let b_addr = sb.local_addr().unwrap();
    spawn_recv(shared_a.clone(), sa);
    spawn_recv(shared_b.clone(), sb);
    spawn_ticker(shared_a.clone());
    spawn_ticker(shared_b.clone());
    let spec = { shared_a.lock().await.spec.clone() };
    let conn = spec
        .connect(b_addr, b.public, b.intro, b.ident_hash)
        .await
        .expect("connect");
    for _ in 0..300 {
        if spec.state(conn).await == Some(SpecState::Established) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        spec.state(conn).await,
        Some(SpecState::Established),
        "handshake must complete"
    );
    // Drains the handshake RouterInfo store, then quiesces, so Alice's prompt ACK of
    // it is on the wire before a test injects its own drop.
    while tokio::time::timeout(Duration::from_millis(150), rxb.recv())
        .await
        .is_ok()
    {}
    tokio::time::sleep(Duration::from_millis(300)).await;
    while rxb.try_recv().is_ok() {}
    (spec, rxb, conn, b_addr)
}

#[tokio::test]
async fn spec_handshake_and_data_via_handle_packet() {
    let a = make_router(0x11);
    let b = make_router(0x21);
    let sa = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let sb = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let (shared_a, mut rxa) = make_shared(sa.clone(), &a);
    let (shared_b, mut rxb) = make_shared(sb.clone(), &b);
    let a_addr = sa.local_addr().unwrap();
    let b_addr = sb.local_addr().unwrap();
    spawn_recv(shared_a.clone(), sa);
    spawn_recv(shared_b.clone(), sb);
    spawn_ticker(shared_a.clone());
    spawn_ticker(shared_b.clone());

    // The initiator connects through the Shared-held spec engine while `handle_packet`
    // drives the wire exchange on both sides.
    let conn = {
        let spec = { shared_a.lock().await.spec.clone() };
        spec.connect(b_addr, b.public, b.intro, b.ident_hash)
            .await
            .unwrap()
    };
    let mut ok = false;
    let mut b_conn = None;
    for _ in 0..300 {
        let spec_a = { shared_a.lock().await.spec.clone() };
        let spec_b = { shared_b.lock().await.spec.clone() };
        b_conn = spec_b.peer_conn_id(a_addr).await;
        if spec_a.state(conn).await == Some(SpecState::Established)
            && b_conn.is_some()
            && spec_b.state(b_conn.unwrap()).await == Some(SpecState::Established)
        {
            ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(ok, "spec handshake via handle_packet did not complete");
    let b_conn = b_conn.unwrap();

    // Data crosses from Alice to Bob through the dispatch path.
    {
        let spec = { shared_a.lock().await.spec.clone() };
        spec.send(conn, store_msg(I2npMessageType::DatabaseStore, b"via lib"))
            .await
            .unwrap();
    }
    // The RouterInfo from SessionConfirmed arrives first as a no-token DatabaseStore,
    // added to the peer's store before ordinary traffic, so the test skips it.
    let m = tokio::time::timeout(Duration::from_secs(3), rxb.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(m.conn_id, b_conn);
    assert_eq!(m.msg.msg_type, I2npMessageType::DatabaseStore);
    let m = tokio::time::timeout(Duration::from_secs(3), rxb.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(m.conn_id, b_conn);
    assert_eq!(m.msg.payload, b"via lib");

    // Data then crosses from Bob to Alice.
    {
        let spec = { shared_b.lock().await.spec.clone() };
        spec.send(b_conn, store_msg(I2npMessageType::DatabaseLookup, b"pong"))
            .await
            .unwrap();
    }
    let m = tokio::time::timeout(Duration::from_secs(3), rxa.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(m.conn_id, conn);
    assert_eq!(m.msg.payload, b"pong");

    // Termination goes through the dispatch path.
    {
        let spec = { shared_a.lock().await.spec.clone() };
        spec.close(conn, 0).await.unwrap();
    }
    let mut ok = false;
    for _ in 0..300 {
        let spec_a = { shared_a.lock().await.spec.clone() };
        let spec_b = { shared_b.lock().await.spec.clone() };
        // Alice asked for reason 0 and Bob's TerminationReceived (1) reply confirmed the
        // close (`closing_confirmed`); each side records the reason it sent.
        if spec_a.closing_confirmed(conn).await == Some(true)
            && spec_a.termination_reason(conn).await == Some(0)
            && spec_b.termination_reason(b_conn).await == Some(1)
            && spec_b.state(b_conn).await == Some(SpecState::Closing)
        {
            ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(ok, "spec termination via handle_packet did not complete");
}

/// `send_with_header` must put the caller's `msg_id` and expiration on the wire
/// instead of a fresh id and `now + 10 s`, so a forwarded transit message keeps the
/// header it arrived.
#[tokio::test]
async fn spec_send_with_header_preserves_metadata() {
    let a = make_router(0x15);
    let b = make_router(0x25);
    let sa = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let sb = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let (shared_a, _rxa) = make_shared(sa.clone(), &a);
    let (shared_b, mut rxb) = make_shared(sb.clone(), &b);
    let a_addr = sa.local_addr().unwrap();
    let b_addr = sb.local_addr().unwrap();
    spawn_recv(shared_a.clone(), sa);
    spawn_recv(shared_b.clone(), sb);
    spawn_ticker(shared_a.clone());
    spawn_ticker(shared_b.clone());

    let conn = {
        let spec = { shared_a.lock().await.spec.clone() };
        spec.connect(b_addr, b.public, b.intro, b.ident_hash)
            .await
            .unwrap()
    };
    let mut b_conn = None;
    for _ in 0..300 {
        let spec_b = { shared_b.lock().await.spec.clone() };
        b_conn = spec_b.peer_conn_id(a_addr).await;
        let spec_a = { shared_a.lock().await.spec.clone() };
        if spec_a.state(conn).await == Some(SpecState::Established)
            && b_conn.is_some()
            && spec_b.state(b_conn.unwrap()).await == Some(SpecState::Established)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let b_conn = b_conn.expect("spec handshake via handle_packet did not complete");

    let exp_ms = i2p_i2np::msg::now_ms() + 60_000;
    {
        let spec = { shared_a.lock().await.spec.clone() };
        spec.send_with_header(
            conn,
            store_msg(I2npMessageType::DatabaseStore, b"meta"),
            Some((0xDEAD_BEEF, exp_ms)),
        )
        .await
        .unwrap();
    }

    // The SessionConfirmed RouterInfo store arrives first, so the test searches the
    // incoming messages for its own payload.
    let mut got = None;
    for _ in 0..5 {
        let m = tokio::time::timeout(Duration::from_secs(3), rxb.recv())
            .await
            .expect("message not delivered")
            .unwrap();
        if m.msg.payload == b"meta" {
            got = Some(m);
            break;
        }
    }
    let m = got.expect("the explicitly-headed message was not delivered");
    assert_eq!(m.conn_id, b_conn);
    assert_eq!(m.msg_id, 0xDEAD_BEEF);
    assert_eq!(m.exp, (exp_ms / 1000) as u32);
}

#[tokio::test]
async fn spec_mtu_bounds_session_payload_and_fragments() {
    let a = make_router(0x31);
    let b = make_router(0x41);
    let sa = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let sb = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let (shared_a, _rxa) = make_shared(sa.clone(), &a);
    let (shared_b, mut rxb) = make_shared(sb.clone(), &b);
    let a_addr = sa.local_addr().unwrap();
    let b_addr = sb.local_addr().unwrap();
    spawn_recv(shared_a.clone(), sa);
    spawn_recv(shared_b.clone(), sb);
    spawn_ticker(shared_a.clone());
    spawn_ticker(shared_b.clone());

    // A 1300-byte path MTU is configured on both sides.
    shared_a.lock().await.spec.set_mtu(1300, 1300);
    shared_b.lock().await.spec.set_mtu(1300, 1300);
    assert_eq!(shared_a.lock().await.spec.max_payload_for(false), 1240);

    let conn = {
        let spec = { shared_a.lock().await.spec.clone() };
        spec.connect(b_addr, b.public, b.intro, b.ident_hash)
            .await
            .unwrap()
    };
    let mut b_conn = None;
    for _ in 0..300 {
        let spec_b = { shared_b.lock().await.spec.clone() };
        b_conn = spec_b.peer_conn_id(a_addr).await;
        let spec_a = { shared_a.lock().await.spec.clone() };
        if spec_a.state(conn).await == Some(SpecState::Established)
            && b_conn.is_some()
            && spec_b.state(b_conn.unwrap()).await == Some(SpecState::Established)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let b_conn = b_conn.expect("handshake must complete with the smaller MTU");
    // The data path starts at the protocol minimum and ramps toward the 1300-byte
    // ceiling, so the first datagrams carry the minimum-MTU budget (1280 - 60 = 1220)
    // and never exceed the path budget (1300 - 60 = 1240).
    {
        let spec = { shared_a.lock().await.spec.clone() };
        let payload = spec.session_max_payload(conn).await.expect("session");
        assert!(
            (1220..=1240).contains(&payload),
            "session payload {payload} must stay within the 1300-byte path budget"
        );
    }

    // A 1230-byte payload fits one datagram at the 1500 default budget (1251 <= 1440)
    // but must be fragmented at the 1300 budget (1251 > 1240), and intact delivery
    // proves the new sizing path.
    let payload = vec![0x5Au8; 1230];
    {
        let spec = { shared_a.lock().await.spec.clone() };
        spec.send(conn, store_msg(I2npMessageType::DatabaseStore, &payload))
            .await
            .unwrap();
    }
    // Skips the SessionConfirmed RouterInfo store as the dispatch test does.
    let first = tokio::time::timeout(Duration::from_secs(5), rxb.recv())
        .await
        .expect("handshake RouterInfo store must arrive")
        .unwrap();
    assert_eq!(first.msg.msg_type, I2npMessageType::DatabaseStore);
    let m = tokio::time::timeout(Duration::from_secs(5), rxb.recv())
        .await
        .expect("fragmented message must arrive")
        .unwrap();
    assert_eq!(m.conn_id, b_conn);
    assert_eq!(m.msg.payload, payload);
}

/// Bulk traffic that fills the current MTU and is acknowledged without resends
/// raises the session's data-path MTU from the 1280 floor toward the configured
/// path MTU, which makes the per-datagram payload budget grow.
#[tokio::test]
async fn bulk_traffic_ramps_the_session_mtu() {
    let a = make_router(0x51);
    let b = make_router(0x61);
    let sa = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let sb = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let (shared_a, _rxa) = make_shared(sa.clone(), &a);
    let (shared_b, mut rxb) = make_shared(sb.clone(), &b);
    let a_addr = sa.local_addr().unwrap();
    let b_addr = sb.local_addr().unwrap();
    spawn_recv(shared_a.clone(), sa);
    spawn_recv(shared_b.clone(), sb);
    spawn_ticker(shared_a.clone());
    spawn_ticker(shared_b.clone());

    shared_a.lock().await.spec.set_mtu(1500, 1500);
    shared_b.lock().await.spec.set_mtu(1500, 1500);

    let conn = {
        let spec = { shared_a.lock().await.spec.clone() };
        spec.connect(b_addr, b.public, b.intro, b.ident_hash)
            .await
            .unwrap()
    };
    let mut b_conn = None;
    for _ in 0..300 {
        let spec_b = { shared_b.lock().await.spec.clone() };
        b_conn = spec_b.peer_conn_id(a_addr).await;
        let spec_a = { shared_a.lock().await.spec.clone() };
        if spec_a.state(conn).await == Some(SpecState::Established)
            && b_conn.is_some()
            && spec_b.state(b_conn.unwrap()).await == Some(SpecState::Established)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    b_conn.expect("handshake must complete");

    // A fresh session starts at the protocol minimum.
    {
        let spec = { shared_a.lock().await.spec.clone() };
        assert_eq!(
            spec.session_max_payload(conn).await,
            Some(crate::wire::data_payload_for_mtu(
                crate::wire::SSU2_MIN_PACKET_SIZE,
                false
            ))
        );
    }

    // Drains the handshake RouterInfo store, then pushes bulk messages whose
    // fragments fill the current MTU. An ACK proves only the size that was actually
    // sent, so the working MTU cannot grow past what the path already carried: the
    // empty Padding-Ping scan proves the ceiling a couple of seconds after
    // establishment, and the ACKs then keep the ramp inside that evidence.
    let _ = tokio::time::timeout(Duration::from_secs(5), rxb.recv()).await;
    let spec = { shared_a.lock().await.spec.clone() };
    for _ in 0..6 {
        let payload = vec![0x42u8; 4000];
        spec.send(conn, store_msg(I2npMessageType::DatabaseStore, &payload))
            .await
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), rxb.recv()).await;
    }

    let start = crate::wire::data_payload_for_mtu(crate::wire::SSU2_MIN_PACKET_SIZE, false);
    let mut payload = start;
    for _ in 0..300 {
        payload = spec.session_max_payload(conn).await.expect("session");
        if payload > start {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        payload > start,
        "the scan must grow the payload budget (got {payload})"
    );
    assert!(
        payload <= crate::wire::data_payload_for_mtu(1500, false),
        "never beyond the configured path MTU"
    );
}

/// A message longer than one datagram must not be truncated when the path MTU drops
/// between fragments. The fragment cutter re-reads the live budget for every
/// fragment; an earlier design cached it once at the top of `send_now` and returned
/// `SendError::Partial` as soon as a later fragment no longer fitted, silently
/// dropping the rest of the I2NP message while the peer held a broken assembly for
/// 30 s.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fragmented_send_adapts_when_mtu_shrinks_mid_flight() {
    let a = make_router(0x71);
    let b = make_router(0x81);
    let sa = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let sb = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let (shared_a, _rxa) = make_shared(sa.clone(), &a);
    let (shared_b, mut rxb) = make_shared(sb.clone(), &b);
    let a_addr = sa.local_addr().unwrap();
    let b_addr = sb.local_addr().unwrap();
    spawn_recv(shared_a.clone(), sa);
    spawn_recv(shared_b.clone(), sb);
    spawn_ticker(shared_a.clone());
    spawn_ticker(shared_b.clone());

    shared_a.lock().await.spec.set_mtu(1500, 1500);
    shared_b.lock().await.spec.set_mtu(1500, 1500);

    let conn = {
        let spec = { shared_a.lock().await.spec.clone() };
        spec.connect(b_addr, b.public, b.intro, b.ident_hash)
            .await
            .unwrap()
    };
    let mut b_conn = None;
    for _ in 0..300 {
        let spec_b = { shared_b.lock().await.spec.clone() };
        b_conn = spec_b.peer_conn_id(a_addr).await;
        let spec_a = { shared_a.lock().await.spec.clone() };
        if spec_a.state(conn).await == Some(SpecState::Established)
            && b_conn.is_some()
            && spec_b.state(b_conn.unwrap()).await == Some(SpecState::Established)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    b_conn.expect("handshake must complete");
    // Drains the handshake RouterInfo store.
    let _ = tokio::time::timeout(Duration::from_secs(5), rxb.recv()).await;

    let spec = { shared_a.lock().await.spec.clone() };
    // The session starts from the full path MTU so there is room to shrink.
    spec.force_session_data_mtu(conn, 1500).await;
    let payload = vec![0x77u8; 32_000];

    // The test shrinks the path as soon as the first fragment is unacknowledged.
    let shrinker = {
        let spec = spec.clone();
        tokio::spawn(async move {
            for _ in 0..200_000 {
                if spec.unacked_count(conn).await >= 1 {
                    spec.force_session_data_mtu(conn, 1280).await;
                    return true;
                }
                tokio::task::yield_now().await;
            }
            false
        })
    };
    let send = {
        let spec = spec.clone();
        let payload = payload.clone();
        tokio::spawn(async move {
            spec.send(
                conn,
                store_msg(I2npMessageType::DatabaseStore, &payload),
            )
            .await
        })
    };
    let sent = tokio::time::timeout(Duration::from_secs(10), send)
        .await
        .expect("the send must complete")
        .expect("send task");
    assert!(sent.is_ok(), "fragmented send failed mid-flight: {sent:?}");
    let shrunk = tokio::time::timeout(Duration::from_secs(10), shrinker)
        .await
        .expect("shrinker must finish")
        .expect("shrinker task");
    assert!(shrunk, "the shrinker must observe at least one fragment");
    // The live ACK ramp may already have raised the budget again by one step, but what
    // matters is that it never exceeds the path MTU.
    let budget = spec.session_max_payload(conn).await.expect("session");
    assert!(
        budget <= crate::wire::data_payload_for_mtu(1500, false),
        "budget {budget} must stay within the path MTU"
    );

    // Every fragment reaches the peer and the message reassembles intact.
    let mut got = None;
    for _ in 0..50 {
        match tokio::time::timeout(Duration::from_secs(1), rxb.recv()).await {
            Ok(Some(m)) if m.msg.payload.len() == payload.len() => {
                got = Some(m);
                break;
            }
            Ok(Some(_)) => continue,
            _ => break,
        }
    }
    let m = got.expect("the 32 KB message must arrive intact");
    assert_eq!(m.conn_id, b_conn.expect("peer conn"));
    assert_eq!(m.msg.payload, payload);
}

/// On a clean 1500-byte path the very first in-band padding ping confirms the
/// ceiling, so the scan ends after a single empty datagram about two seconds after
/// the session went live, and no `I2npMessage` is ever stretched to find that out.
#[tokio::test]
async fn mtu_scan_proves_the_full_ceiling_with_one_padding_ping() {
    let _diag = i2p_metrics::diag::test_support::DiagScopeGuard::enable_group(
        i2p_metrics::DiagGroup::Transport,
    );
    let (spec, _rxb, conn, _b_addr) = established_pair(0x91, 0xA1).await;
    let mut proven = false;
    for _ in 0..300 {
        if spec.session_data_mtu(conn).await == Some(1500) {
            proven = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        proven,
        "one empty ping must prove the 1500-byte path (data_mtu {:?})",
        spec.session_data_mtu(conn).await
    );
    assert_eq!(
        spec.session_scan_bounds(conn).await,
        Some((1500, 1500)),
        "the optimistic fast path ends the scan at the ceiling"
    );
    let (sent, acked) = spec.probe_counters();
    assert!(sent >= 1, "the padding ping was counted as sent");
    assert!(acked >= 1, "the peer acknowledged the padding ping");
    assert_eq!(
        spec.session_probe_state(conn).await.expect("session").0,
        None,
        "no ping is left in flight"
    );
}

/// A PPPoE-sized path of 1492 B silently drops the 1500-byte ping, and the binary
/// scan then lands exactly on `1492`, whereas a `+64` ramp would have stopped at
/// 1472. A real `I2npMessage` sent meanwhile is neither lost nor rebuilt by an RTO.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mtu_scan_finds_the_exact_pppoe_step_without_touching_content() {
    let _diag = i2p_metrics::diag::test_support::DiagScopeGuard::enable_group(
        i2p_metrics::DiagGroup::Transport,
    );
    let a = make_router(0x93);
    let b = make_router(0xa3);
    let sa = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let sb = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let (shared_a, _rxa) = make_shared(sa.clone(), &a);
    let (shared_b, mut rxb) = make_shared(sb.clone(), &b);
    let b_addr = sb.local_addr().unwrap();
    spawn_recv(shared_a.clone(), sa);
    // The receiving path silently discards any datagram larger than the PPPoE payload.
    spawn_recv_capped(shared_b.clone(), sb, 1492);
    spawn_ticker(shared_a.clone());
    spawn_ticker(shared_b.clone());

    let spec = { shared_a.lock().await.spec.clone() };
    let conn = spec
        .connect(b_addr, b.public, b.intro, b.ident_hash)
        .await
        .expect("connect");
    let mut established = false;
    for _ in 0..300 {
        if spec.state(conn).await == Some(SpecState::Established) {
            established = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(established, "handshake must complete");
    // Drains the handshake RouterInfo store and learns B's connID, because the peer
    // must keep talking while A's scanner runs; otherwise a probe dropped by the
    // path is indistinguishable from a silent peer, and the scan would pause
    // instead of narrowing.
    let first = tokio::time::timeout(Duration::from_secs(5), rxb.recv())
        .await
        .expect("handshake RouterInfo")
        .expect("handshake event");
    let chatter = spawn_peer_chatter(shared_b.clone(), first.conn_id);

    // Real application content is sent while the scanner is still probing the path.
    spec.send(
        conn,
        store_msg(I2npMessageType::TunnelData, &vec![0x77u8; 1028]),
    )
    .await
    .expect("send");

    let mut proven = None;
    for _ in 0..600 {
        if spec.session_data_mtu(conn).await == Some(1492) {
            proven = Some(1492);
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        proven,
        Some(1492),
        "the binary scan must land exactly on the PPPoE step"
    );
    assert_eq!(
        spec.session_scan_bounds(conn).await,
        Some((1492, 1499)),
        "only the ceiling failed, every lower step was dropped"
    );
    chatter.abort();

    // The message crossed the path once, at the working size, with no RTO rebuild, no
    // `EMSGSIZE`, and no duplicate.
    let m = tokio::time::timeout(Duration::from_secs(8), rxb.recv())
        .await
        .expect("the message must be delivered")
        .expect("inbound event");
    assert_eq!(m.msg.payload.len(), 1028);
    assert!(rxb.try_recv().is_err(), "the message was not duplicated");
    assert_eq!(spec.rto_shrinks(), 0, "no retransmission lowered the MTU");
    assert_eq!(spec.emsgsize_shrinks(), 0, "the kernel never refused a send");
    assert!(
        spec.probe_counters().1 >= 1,
        "the scan proved at least one step"
    );
    // The finished scan fed the uplink consensus; one loopback subnet is a single
    // witness, not an inferred ceiling.
    let snap = spec.mtu_snapshot().await;
    assert_eq!(snap.uplink_samples4, 1, "one sample per peer subnet");
    assert_eq!(
        snap.probed_uplink4, None,
        "a single witness never caps the uplink"
    );
}

/// Messages already waiting in the send queue are packed into one datagram, up to
/// `MAX_COALESCED_BLOCKS`, while a lone message is never delayed.
#[tokio::test]
async fn drain_send_queue_coalesces_small_messages_into_one_datagram() {
    let a = make_router(0xd1);
    let b = make_router(0xe1);
    let sa = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let sb = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let (shared_a, _rxa) = make_shared(sa.clone(), &a);
    let (shared_b, mut rxb) = make_shared(sb.clone(), &b);
    let a_addr = sa.local_addr().unwrap();
    let b_addr = sb.local_addr().unwrap();
    spawn_recv(shared_a.clone(), sa);
    spawn_recv(shared_b.clone(), sb);
    spawn_ticker(shared_a.clone());
    spawn_ticker(shared_b.clone());

    let conn = {
        let spec = { shared_a.lock().await.spec.clone() };
        spec.connect(b_addr, b.public, b.intro, b.ident_hash)
            .await
            .unwrap()
    };
    let mut b_conn = None;
    for _ in 0..300 {
        let spec_b = { shared_b.lock().await.spec.clone() };
        b_conn = spec_b.peer_conn_id(a_addr).await;
        let spec_a = { shared_a.lock().await.spec.clone() };
        if spec_a.state(conn).await == Some(SpecState::Established)
            && b_conn.is_some()
            && spec_b.state(b_conn.unwrap()).await == Some(SpecState::Established)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(b_conn.is_some(), "handshake must complete");
    let _ = tokio::time::timeout(Duration::from_secs(5), rxb.recv()).await;

    let spec = { shared_a.lock().await.spec.clone() };
    // Three 200-byte messages wait for the drain.
    spec.inject_send_queue(conn, 3, 200).await;
    spec.tick().await;

    let mut seen = 0;
    for _ in 0..100 {
        match tokio::time::timeout(Duration::from_secs(1), rxb.recv()).await {
            Ok(Some(m)) if m.msg.payload.len() == 200 => {
                seen += 1;
                if seen == 3 {
                    break;
                }
            }
            Ok(Some(_)) => continue,
            _ => break,
        }
    }
    assert_eq!(seen, 3, "all three coalesced messages must arrive");
    assert_eq!(
        spec.session_packets_sent(conn).await,
        Some(1),
        "one datagram must carry all three messages"
    );
}

/// Regression: two coalesced messages of about 650 bytes fit together at 1408 B but
/// not at 1280 B. When RTO recovers them through `rto_refragment` after the path
/// shrinks to 1280 B, each 650-byte message individually fits a single datagram and
/// must go out as a whole `I2npMessage` block, not an orphaned `FirstFragment` with
/// no follow-on `is_last` marker.
#[tokio::test]
async fn rto_refragment_delivers_coalesced_small_messages_intact() {
    let _diag = i2p_metrics::diag::test_support::DiagScopeGuard::enable_group(
        i2p_metrics::DiagGroup::Transport,
    );
    let a = make_router(0xd3);
    let b = make_router(0xe3);
    let sa = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let sb = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let (shared_a, _rxa) = make_shared(sa.clone(), &a);
    let (shared_b, mut rxb) = make_shared(sb.clone(), &b);
    let a_addr = sa.local_addr().unwrap();
    let b_addr = sb.local_addr().unwrap();
    spawn_recv(shared_a.clone(), sa);
    spawn_recv(shared_b.clone(), sb);
    spawn_ticker(shared_a.clone());
    spawn_ticker(shared_b.clone());

    let conn = {
        let spec = { shared_a.lock().await.spec.clone() };
        spec.connect(b_addr, b.public, b.intro, b.ident_hash)
            .await
            .unwrap()
    };
    let mut b_conn = None;
    for _ in 0..300 {
        let spec_b = { shared_b.lock().await.spec.clone() };
        b_conn = spec_b.peer_conn_id(a_addr).await;
        let spec_a = { shared_a.lock().await.spec.clone() };
        if spec_a.state(conn).await == Some(SpecState::Established)
            && b_conn.is_some()
            && spec_b.state(b_conn.unwrap()).await == Some(SpecState::Established)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(b_conn.is_some(), "handshake must complete");
    let _ = tokio::time::timeout(Duration::from_secs(5), rxb.recv()).await;

    let spec = { shared_a.lock().await.spec.clone() };
    spec.force_session_data_mtu(conn, 1408).await;
    // The test drops the initial coalesced datagram and then shrinks the session to
    // 1280, so the RTO path cannot resend the combined pair verbatim and splits it
    // back into individual frames.
    spec.set_drop_next(1);
    spec.inject_send_queue(conn, 2, 650).await;
    spec.tick().await;
    assert_eq!(
        spec.session_packets_sent(conn).await,
        Some(1),
        "both 650-byte messages must coalesce into one 1408-byte datagram"
    );
    spec.force_session_data_mtu(conn, crate::wire::SSU2_MIN_PACKET_SIZE)
        .await;

    let mut seen = 0;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    while seen < 2 && tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_secs(2), rxb.recv()).await {
            Ok(Some(m)) if m.msg.payload.len() == 650 => seen += 1,
            Ok(Some(_)) => continue,
            _ => break,
        }
    }
    assert_eq!(
        seen, 2,
        "both coalesced messages must be delivered intact after RTO shrink"
    );
    assert!(
        spec.refragmented_resends() >= 2,
        "RTO must have split the oversized coalesced datagram"
    );
}

/// The RTO path must not release an `unacked` entry before its re-fragmented frames
/// are on the wire. With the first re-fragmentation attempt failing locally, the
/// message stays owned by the RTO and is delivered on the next tick instead of
/// vanishing.
#[tokio::test]
async fn rto_refragment_keeps_the_entry_when_the_first_resend_fails() {
    let a = make_router(0xd5);
    let b = make_router(0xe5);
    let sa = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let sb = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let (shared_a, _rxa) = make_shared(sa.clone(), &a);
    let (shared_b, mut rxb) = make_shared(sb.clone(), &b);
    let a_addr = sa.local_addr().unwrap();
    let b_addr = sb.local_addr().unwrap();
    spawn_recv(shared_a.clone(), sa);
    spawn_recv(shared_b.clone(), sb);
    spawn_ticker(shared_a.clone());
    spawn_ticker(shared_b.clone());

    let conn = {
        let spec = { shared_a.lock().await.spec.clone() };
        spec.connect(b_addr, b.public, b.intro, b.ident_hash)
            .await
            .unwrap()
    };
    let mut b_conn = None;
    for _ in 0..300 {
        let spec_b = { shared_b.lock().await.spec.clone() };
        b_conn = spec_b.peer_conn_id(a_addr).await;
        let spec_a = { shared_a.lock().await.spec.clone() };
        if spec_a.state(conn).await == Some(SpecState::Established)
            && b_conn.is_some()
            && spec_b.state(b_conn.unwrap()).await == Some(SpecState::Established)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(b_conn.is_some(), "handshake must complete");
    let _ = tokio::time::timeout(Duration::from_secs(5), rxb.recv()).await;

    let spec = { shared_a.lock().await.spec.clone() };
    spec.force_session_data_mtu(conn, 1408).await;
    // The test drops the coalesced datagram and then shrinks the session so the RTO
    // path has to re-fragment it.
    spec.set_drop_next(1);
    spec.inject_send_queue(conn, 2, 650).await;
    spec.tick().await;
    assert_eq!(
        spec.session_packets_sent(conn).await,
        Some(1),
        "both 650-byte messages must coalesce into one datagram"
    );
    spec.force_session_data_mtu(conn, crate::wire::SSU2_MIN_PACKET_SIZE)
        .await;
    // The first re-fragmentation attempt fails before reaching the socket, so the
    // entry must stay in `unacked`.
    spec.set_fail_next_content_send(1);

    let mut seen = 0;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while seen < 2 && tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_secs(2), rxb.recv()).await {
            Ok(Some(m)) if m.msg.payload.len() == 650 => seen += 1,
            Ok(Some(_)) => continue,
            _ => break,
        }
    }
    assert_eq!(
        seen, 2,
        "a failed re-fragmentation must stay owned by the RTO and be retried"
    );
    assert_eq!(spec.state(conn).await, Some(SpecState::Established));
}

/// The kernel's refusal of an MTU ping with `EMSGSIZE` proves that step unreachable
/// at once: the working MTU keeps carrying traffic, the ceiling drops below the
/// refused size, and the next step aims lower.
#[tokio::test]
async fn emsgsize_on_a_mtu_ping_caps_the_route_ceiling_and_the_pmtu_cache() {
    let (spec, _rxb, conn, b_addr) = established_pair(0xD9, 0xEA).await;
    let working = 1400;
    let probed = 1440;
    spec.force_session_data_mtu(conn, working).await;
    spec.force_session_inflight_ping(conn, 7, probed).await;

    // The kernel refuses the 1440-byte ping with `EMSGSIZE`.
    spec.test_on_emsgsize(b_addr, probed - 28).await;
    assert_eq!(
        spec.session_data_mtu(conn).await,
        Some(working),
        "a refused ping must not shrink the working MTU"
    );
    assert_eq!(
        spec.session_mtu_ceiling(conn).await,
        Some(probed - 1),
        "the ceiling must drop below the refused size"
    );
    assert_eq!(
        spec.test_cached_pmtu(b_addr.ip()).await,
        Some((crate::wire::SSU2_MIN_PACKET_SIZE, Some(probed - 1))),
        "the proven ceiling must be remembered for the next session, but a \
         refused size never becomes the cached working MTU (plan Step 2.2)"
    );
    assert_eq!(spec.emsgsize_shrinks(), 0);
    assert_eq!(
        spec.session_probe_state(conn).await.expect("session").0,
        None,
        "the refused ping is no longer in flight"
    );
    let target = spec.session_next_probe_target(conn).await;
    assert!(
        target.is_some_and(|t| t < probed),
        "the next step must stay below the refused size: {target:?}"
    );
}

/// A scan that converges on the PPPoE step of 1492 must not be pushed back to the
/// 1500 ceiling by the ACKs of the big data packets that follow. Before the split
/// of `proven_out_mtu`, the earlier `+64` ramp did exactly that, and the next
/// full-size packet was dropped.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ack_after_scan_never_exceeds_proven_mtu() {
    let a = make_router(0x97);
    let b = make_router(0xA7);
    let sa = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let sb = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let (shared_a, _rxa) = make_shared(sa.clone(), &a);
    let (shared_b, mut rxb) = make_shared(sb.clone(), &b);
    let b_addr = sb.local_addr().unwrap();
    spawn_recv(shared_a.clone(), sa);
    // On PPPoE the receiver silently drops any IP packet above 1492 bytes.
    spawn_recv_capped(shared_b.clone(), sb, 1492);
    spawn_ticker(shared_a.clone());
    spawn_ticker(shared_b.clone());

    let spec = { shared_a.lock().await.spec.clone() };
    let conn = spec
        .connect(b_addr, b.public, b.intro, b.ident_hash)
        .await
        .expect("connect");
    let mut established = false;
    for _ in 0..300 {
        if spec.state(conn).await == Some(SpecState::Established) {
            established = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(established, "handshake must complete");
    // A silent-drop path yields path evidence only while the peer is truly talking,
    // so the test keeps B sending small datagrams.
    let first = tokio::time::timeout(Duration::from_secs(5), rxb.recv())
        .await
        .expect("handshake RouterInfo")
        .expect("handshake event");
    let chatter = spawn_peer_chatter(shared_b.clone(), first.conn_id);

    let mut proven = None;
    for _ in 0..600 {
        if spec.session_data_mtu(conn).await == Some(1492) {
            proven = Some(1492);
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(proven, Some(1492), "the scan must land on the PPPoE step");
    chatter.abort();

    // Full-size datagrams of 1492-byte IP packets follow, whose ACKs used to drive the
    // working MTU back to 1500.
    for len in [1350usize, 1400, 1432] {
        spec.send(
            conn,
            store_msg(I2npMessageType::DataMessage, &vec![0x5Cu8; len]),
        )
        .await
        .expect("send");
        let got = tokio::time::timeout(Duration::from_secs(5), rxb.recv())
            .await
            .expect("every full-size packet must cross the path")
            .expect("inbound event");
        assert_eq!(got.msg.payload.len(), len);
        assert_eq!(
            spec.session_data_mtu(conn).await,
            Some(1492),
            "an ACK may only recover up to the proven outbound size"
        );
    }
    assert_eq!(
        spec.session_scan_bounds(conn).await,
        Some((1492, 1499)),
        "the scan bounds never move for content ACKs"
    );
    assert_eq!(spec.emsgsize_shrinks(), 0, "the kernel never refused a send");
}

/// Rule 4, four local refusals at 1500 bytes are an upper bound, not proof that
/// 1499 works; they must leave the PMTU cache at the protocol minimum and never
/// form an uplink consensus out of negative evidence.
#[tokio::test]
async fn refusal_is_not_proof_of_delivery() {
    let a = make_router(0xC1);
    let sa = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let (shared_a, _rxa) = make_shared(sa.clone(), &a);
    let spec = { shared_a.lock().await.spec.clone() };
    for subnet in 1..=4u8 {
        let addr: SocketAddr = format!("10.{subnet}.{subnet}.1:2082").parse().unwrap();
        // A 1500-byte IP datagram is refused by the kernel.
        spec.test_on_emsgsize(addr, 1500 - 28).await;
        assert_eq!(
            spec.test_cached_pmtu(addr.ip()).await,
            Some((crate::wire::SSU2_MIN_PACKET_SIZE, Some(1499))),
            "the refusal bounds the route; it never proves 1499 works"
        );
    }
    assert_eq!(
        spec.probed_uplink(false),
        None,
        "negative evidence must not reach the uplink consensus"
    );
    assert_eq!(spec.mtu_snapshot().await.uplink_samples4, 0);
}

/// A route that refuses even the 1280-byte SSU2 minimum cannot carry a session; the
/// session is closed at once instead of retrying into the same refusal forever.
#[tokio::test]
async fn emsgsize_at_the_protocol_minimum_closes_the_session() {
    let (spec, _rxb, conn, b_addr) = established_pair(0xC5, 0xD6).await;
    spec.force_session_data_mtu(conn, crate::wire::SSU2_MIN_PACKET_SIZE)
        .await;
    spec.test_on_emsgsize(b_addr, crate::wire::SSU2_MIN_PACKET_SIZE - 28)
        .await;
    assert_eq!(
        spec.state(conn).await,
        None,
        "a route that cannot carry 1280 bytes must not keep a session alive"
    );
    assert_eq!(
        spec.test_cached_pmtu(b_addr.ip()).await,
        Some((
            crate::wire::SSU2_MIN_PACKET_SIZE,
            Some(crate::wire::SSU2_MIN_PACKET_SIZE)
        )),
        "the unusable route is remembered at the minimum, not at the refused size"
    );
}

/// An `EMSGSIZE` on a plain datagram above the route MTU drops the working MTU to
/// the proven ceiling in one step rather than one 64-byte step, and records the
/// ceiling for the next session.
#[tokio::test]
async fn emsgsize_on_a_plain_send_drops_the_working_mtu_in_one_step() {
    let _diag = i2p_metrics::diag::test_support::DiagScopeGuard::enable_group(
        i2p_metrics::DiagGroup::Transport,
    );
    let (spec, _rxb, conn, b_addr) = established_pair(0xB9, 0xCA).await;
    spec.force_session_data_mtu(conn, 1500).await;
    assert_eq!(spec.session_data_mtu(conn).await, Some(1500));

    spec.test_on_emsgsize(b_addr, 1440 - 28).await;
    assert_eq!(spec.session_data_mtu(conn).await, Some(1439));
    assert_eq!(spec.session_mtu_ceiling(conn).await, Some(1439));
    assert_eq!(spec.emsgsize_shrinks(), 1);
    assert_eq!(spec.mtu_snapshot().await.counters.decreases, 1);
    assert_eq!(
        spec.test_cached_pmtu(b_addr.ip()).await,
        Some((crate::wire::SSU2_MIN_PACKET_SIZE, Some(1439))),
        "a refusal proves only an upper bound (plan Step 2.2 rule 4)"
    );
    let target = spec.session_next_probe_target(conn).await;
    assert_eq!(
        target,
        Some(1439),
        "the scan retests the ceiling one byte below the refused size: \
         a refusal proves only an upper bound (plan Step 2.2 rule 4)"
    );
}

/// The kernel's refusal of a whole-message datagram with `EMSGSIZE` proves that
/// nothing reached the wire, so the send path re-cuts it under the tightened
/// budget. An earlier implementation reported a generic `NotSent`, which the
/// session pump treated as fatal and lost the `I2npMessage`.
#[tokio::test]
async fn emsgsize_on_a_whole_message_send_keeps_the_message_intact() {
    let (spec, mut rxb, conn, _b_addr) = established_pair(0xF1, 0xF2).await;
    spec.force_session_data_mtu(conn, crate::wire::SSU2_MAX_PACKET_SIZE)
        .await;
    // A route that carries only 1360-byte IP packets refuses the first oversized
    // datagram once, and the retry must go out.
    spec.set_injected_emsgsize(1360, 0, 1);
    let payload = vec![0x5Au8; 1350];
    spec.send_with_header_or_return(
        conn,
        store_msg(I2npMessageType::DataMessage, &payload),
        None,
    )
    .await
    .expect("an EMSGSIZE must not fail the send");
    let mut delivered = 0usize;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(500), rxb.recv()).await {
            Ok(Some(m)) if m.msg.payload.len() == payload.len() => {
                assert_eq!(m.msg.payload, payload, "the payload must arrive intact");
                delivered += 1;
                break;
            }
            Ok(Some(_)) => continue,
            _ => break,
        }
    }
    assert_eq!(delivered, 1, "the message must be delivered exactly once");
    assert_eq!(
        spec.state(conn).await,
        Some(SpecState::Established),
        "a size refusal must not kill the session"
    );
    assert!(
        spec.session_mtu_ceiling(conn).await.expect("session") < crate::wire::SSU2_MAX_PACKET_SIZE,
        "the refusal must be recorded as a narrower route ceiling"
    );
}

/// An `EMSGSIZE` in the middle of a fragmented message re-cuts only the refused
/// fragment under the tightened budget; the parts already on the wire are not
/// duplicated, and the peer reassembles the message intact.
#[tokio::test]
async fn emsgsize_during_fragmentation_recuts_without_duplicate_fragments() {
    let (spec, mut rxb, conn, _b_addr) = established_pair(0xF3, 0xF4).await;
    spec.force_session_data_mtu(conn, crate::wire::SSU2_MAX_PACKET_SIZE)
        .await;
    // The test lets the first fragment through and then refuses the second one once.
    spec.set_injected_emsgsize(1360, 1, 1);
    let payload: Vec<u8> = (0..3500u32).map(|i| (i % 251) as u8).collect();
    spec.send_with_header_or_return(
        conn,
        store_msg(I2npMessageType::DataMessage, &payload),
        None,
    )
    .await
    .expect("an EMSGSIZE on a fragment must not fail the send");
    let mut delivered = 0usize;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(500), rxb.recv()).await {
            Ok(Some(m)) if m.msg.payload.len() == payload.len() => {
                assert_eq!(m.msg.payload, payload, "the payload must arrive intact");
                delivered += 1;
                break;
            }
            Ok(Some(_)) => continue,
            _ => break,
        }
    }
    assert_eq!(delivered, 1, "the message must be delivered exactly once");
    assert_eq!(
        spec.state(conn).await,
        Some(SpecState::Established),
        "a size refusal must not kill the session"
    );
}

/// An `EMSGSIZE` on the 1338-byte ML-KEM-768 IPv6 handshake is authoritative: the
/// PMTU cache records the proven ceiling, the doomed dial is dropped instead of
/// retried five times, and the next dial to the same IP falls back to the classic
/// version.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn emsgsize_on_an_oversized_handshake_abandons_the_pending_dial() {
    let a = make_dual_router(0xE3);
    let b = make_router_with_host(0xE4, "::1");
    let sa = Arc::new(crate::bind_udp("::", 0).await.expect("dual-stack bind"));
    let sb = Arc::new(UdpSocket::bind("[::1]:0").await.unwrap());
    let (shared_a, _rxa) = make_shared(sa.clone(), &a);
    let (_shared_b, _rxb) = make_shared(sb.clone(), &b);
    let b_addr = sb.local_addr().unwrap();
    // Bob never reads, so the handshake stays half-open.
    spawn_recv(shared_a.clone(), sa);
    spawn_ticker(shared_a.clone());
    let spec = { shared_a.lock().await.spec.clone() };
    spec.set_pq_enabled(true);
    let conn = spec
        .connect_with_mtu_and_version(
            b_addr,
            b.public,
            b.intro,
            b.ident_hash,
            None,
            crate::handshake_spec::SSU2_VERSION_MLKEM768,
        )
        .await
        .expect("dial");
    assert_eq!(
        spec.last_wire_len(),
        crate::handshake_spec::MIN_MLKEM768_MTU_IPV6 - 48,
        "the ML-KEM-768 request is the full 1338-byte IPv6 handshake"
    );
    assert_eq!(
        spec.session_version(conn).await,
        Some(crate::handshake_spec::SSU2_VERSION_MLKEM768)
    );

    // A 1280-byte route cannot carry the 1338-byte hybrid handshake.
    let probed = crate::handshake_spec::MIN_MLKEM768_MTU_IPV6;
    spec.test_on_emsgsize(b_addr, probed - 48).await;
    assert_eq!(
        spec.state(conn).await,
        None,
        "the refused handshake must be dropped, not retried five times"
    );
    assert_eq!(
        spec.test_cached_pmtu(b_addr.ip()).await,
        Some((crate::wire::SSU2_MIN_PACKET_SIZE, Some(probed - 1)))
    );

    // A proven ceiling below the hybrid minimum rules ML-KEM-768 out for this IP, so
    // the next dial uses the classic version.
    let retry = spec
        .connect_with_mtu_and_version(
            b_addr,
            b.public,
            b.intro,
            b.ident_hash,
            None,
            crate::handshake_spec::SSU2_VERSION_MLKEM768,
        )
        .await
        .expect("fallback dial");
    assert_eq!(
        spec.session_version(retry).await,
        Some(crate::handshake_spec::SSU2_VERSION_CLASSIC)
    );
}

/// A peer that offers both ML-KEM variants still receives ML-KEM-512 when the route
/// cannot carry the 768-bit request, either because our effective MTU is 1280 or
/// because an `EMSGSIZE` proved a 1280-byte ceiling to that IP, instead of dropping
/// to classic.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pq768_dial_degrades_to_pq512_on_a_1280_route() {
    let a = make_dual_router(0xC3);
    let b = make_router_with_host(0xC4, "::1");
    let sa = Arc::new(crate::bind_udp("::", 0).await.expect("dual-stack bind"));
    let sb = Arc::new(UdpSocket::bind("[::1]:0").await.unwrap());
    let (shared_a, _rxa) = make_shared(sa.clone(), &a);
    let (shared_b, _rxb) = make_shared(sb.clone(), &b);
    let b_addr = sb.local_addr().unwrap();
    spawn_recv(shared_a.clone(), sa);
    spawn_recv(shared_b, sb);
    spawn_ticker(shared_a.clone());
    let spec = { shared_a.lock().await.spec.clone() };
    spec.set_pq_enabled(true);

    // The router's own uplink consensus has already narrowed to 1280 bytes.
    spec.set_mtu(1280, 1280);
    let first = spec
        .connect_with_mtu_and_version_fallback(
            b_addr,
            b.public,
            b.intro,
            b.ident_hash,
            None,
            crate::handshake_spec::SSU2_VERSION_MLKEM768,
            true,
        )
        .await
        .expect("dial");
    assert_eq!(
        spec.session_version(first).await,
        Some(crate::handshake_spec::SSU2_VERSION_MLKEM512),
        "a 768-bit request cannot fit 1280 bytes, the 512-bit one can"
    );

    // A previous refusal proved a 1280-byte ceiling to this IP, and the same
    // degradation must happen with a 1500-byte configured base.
    spec.set_mtu(1500, 1500);
    let wire = crate::wire::SSU2_MIN_PACKET_SIZE
        - crate::wire::SSU2_IPV6_HEADER_SIZE
        - crate::wire::SSU2_UDP_HEADER_SIZE;
    spec.test_on_emsgsize(b_addr, wire).await;
    let second = spec
        .connect_with_mtu_and_version_fallback(
            b_addr,
            b.public,
            b.intro,
            b.ident_hash,
            None,
            crate::handshake_spec::SSU2_VERSION_MLKEM768,
            true,
        )
        .await
        .expect("fallback dial");
    assert_eq!(
        spec.session_version(second).await,
        Some(crate::handshake_spec::SSU2_VERSION_MLKEM512),
        "the proven 1280-byte ceiling rules out the 768-bit variant"
    );

    // A peer that offers only `pq=4` leaves no further variant to fall back to.
    let third = spec
        .connect_with_mtu_and_version_fallback(
            b_addr,
            b.public,
            b.intro,
            b.ident_hash,
            None,
            crate::handshake_spec::SSU2_VERSION_MLKEM768,
            false,
        )
        .await
        .expect("classic dial");
    assert_eq!(
        spec.session_version(third).await,
        Some(crate::handshake_spec::SSU2_VERSION_CLASSIC)
    );
}

/// The fresh packet number of an RTO resend is bound to the original entry before
/// the datagram reaches the socket. The send gate freezes the transport inside
/// `send_to`, so a fast ACK of the resend can no longer arrive before the number is
/// registered; the earlier order registered it only after the write returned.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resend_binds_the_fresh_number_before_the_wire_write() {
    let (spec, mut rxb, conn, _b) = established_pair(0xE7, 0xF7).await;
    // The test freezes the next wire write before the datagram goes out: on loopback
    // the RTT-derived RTO is the 100 ms floor, so the resend can fire on the first
    // tick after the drop.
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    spec.set_send_gate(gate.clone());
    // The first datagram is dropped locally, so the entry stays in flight under its
    // original number and nothing reaches the peer.
    spec.set_drop_next(1);
    spec.send(
        conn,
        store_msg(I2npMessageType::DataMessage, &[0x51u8; 64]),
    )
    .await
    .expect("send");
    let original = spec.unacked_packet_numbers(conn).await;
    assert_eq!(original.len(), 1, "one incarnation after the first send");

    // The RTO resend must be recorded in the entry while that resend is still unsent.
    let mut bound = Vec::new();
    for _ in 0..240 {
        bound = spec.unacked_packet_numbers(conn).await;
        if bound.len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        bound.len(),
        2,
        "the resend must bind its number before the socket write: {bound:?}"
    );
    assert!(bound.contains(&original[0]), "the original stays bound");
    assert!(rxb.try_recv().is_err(), "nothing reached the peer yet");

    gate.add_permits(1);
    let m = tokio::time::timeout(Duration::from_secs(5), rxb.recv())
        .await
        .expect("the resend must be delivered")
        .expect("inbound event");
    assert_eq!(m.msg.payload, vec![0x51u8; 64]);
    for _ in 0..240 {
        if spec.unacked_count(conn).await == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        spec.unacked_count(conn).await,
        0,
        "the resend's ACK releases the entry"
    );
}

/// An already-sent fragment that no longer fits the shrunken path cannot be re-cut
/// under the same message id; the attempt is released after a bounded delay,
/// counted, and never delivers partial data.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sent_fragment_that_no_longer_fits_is_released_without_partial_data() {
    let _diag = i2p_metrics::diag::test_support::DiagScopeGuard::enable_group(
        i2p_metrics::DiagGroup::Transport,
    );
    let (spec, mut rxb, conn, _b) = established_pair(0xA7, 0xB7).await;
    spec.force_session_data_mtu(conn, 1500).await;
    // The FirstFragment never leaves the host, so the follow-on fragments that do
    // arrive can never complete an assembly.
    spec.set_drop_next(1);
    spec.send(
        conn,
        store_msg(I2npMessageType::DataMessage, &vec![0x66u8; 3200]),
    )
    .await
    .expect("fragmented send");
    // The path then shrinks below the size of the stored fragment.
    spec.force_session_data_mtu(conn, crate::wire::SSU2_MIN_PACKET_SIZE)
        .await;
    let blocked_before = spec.mtu_blocked_resends();
    let mut released = false;
    for _ in 0..140 {
        if spec.unacked_count(conn).await == 0 {
            released = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        released,
        "the stored fragment must be released, not retried forever"
    );
    assert!(
        spec.mtu_blocked_resends() > blocked_before,
        "the release is counted separately"
    );
    assert!(
        rxb.try_recv().is_err(),
        "no partial message may reach the application"
    );
}

/// A stale `unacked` entry must never bind a fresh number to a replacement session
/// that reuses the connID; it is released instead.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stale_entry_never_binds_to_a_replacement_session() {
    let (spec, mut rxb, conn, _b) = established_pair(0x97, 0xA7).await;
    spec.set_drop_next(1);
    spec.send(
        conn,
        store_msg(I2npMessageType::DataMessage, &[0x71u8; 64]),
    )
    .await
    .expect("send");
    assert_eq!(spec.unacked_count(conn).await, 1);
    spec.test_replace_session_keeping_unacked(conn).await;
    // The test waits past the RTO with the stale entry still in the table.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(
        spec.unacked_count(conn).await,
        0,
        "the stale entry is released, not resent"
    );
    assert!(
        rxb.try_recv().is_err(),
        "nothing may be sent for a stale entry"
    );
}

/// Enabling `Don't Fragment` is best-effort: the bind and the socket stay usable
/// whatever the operating system answers.
#[tokio::test]
async fn enable_dont_fragment_never_breaks_bind() {
    let sock = bind_udp("127.0.0.1", 0).await.expect("loopback bind");
    let status = enable_dont_fragment(&sock);
    let local = sock.local_addr().expect("bound address");
    assert!(local.ip().is_loopback());
    // After the option attempt the socket still sends and receives datagrams.
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sock.send_to(b"df", peer.local_addr().unwrap())
        .await
        .expect("send after DF setup");
    let mut buf = [0u8; 8];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), peer.recv_from(&mut buf))
        .await
        .expect("receive timeout")
        .expect("datagram");
    assert_eq!(&buf[..n], b"df");
    // The platforms this implementation supports accept IPv4 `Don't Fragment`;
    // elsewhere the flag is simply false and nothing breaks.
    if cfg!(any(
        windows,
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd"
    )) {
        assert!(status.v4, "IP Don't Fragment must apply to an IPv4 socket");
    }
}

/// `SO_RCVBUF` and `SO_SNDBUF` are sized on every platform, and the size the kernel
/// grants is at least 64 KiB even where it caps the request, as `rmem_max` does on
/// Linux and `kern.ipc.maxsockbuf` does on FreeBSD.
#[tokio::test]
async fn tune_udp_socket_sizes_buffers_on_this_platform() {
    for host in ["127.0.0.1", "::1"] {
        let sock = match bind_udp_for_bandwidth(host, 0, 0).await {
            Ok(sock) => sock,
            Err(e) if host == "::1" => {
                eprintln!("skipping the IPv6 socket: {e}");
                continue;
            }
            Err(e) => panic!("bind {host}: {e}"),
        };
        let sref = socket2::SockRef::from(&sock);
        let rcv = sref.recv_buffer_size().expect("SO_RCVBUF");
        let snd = sref.send_buffer_size().expect("SO_SNDBUF");
        assert!(rcv >= 64 * 1024, "{host}: receive buffer {rcv} < 64 KiB");
        assert!(snd >= 64 * 1024, "{host}: send buffer {snd} < 64 KiB");
    }
}

/// A kernel that refuses the configured size, such as FreeBSD with
/// `kern.ipc.maxsockbuf`, still receives a halved retry down to the 128 KiB floor
/// and no further.
#[test]
fn apply_buffer_size_halves_the_request_down_to_the_floor() {
    let mut seen = Vec::new();
    let granted = apply_buffer_size("SO_RCVBUF", 4 * 1024 * 1024, |size| {
        seen.push(size);
        if size > 512 * 1024 {
            Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
        } else {
            Ok(())
        }
    });
    assert_eq!(granted, Some(512 * 1024));
    assert_eq!(
        seen,
        vec![4 * 1024 * 1024, 2 * 1024 * 1024, 1024 * 1024, 512 * 1024]
    );

    let mut seen = Vec::new();
    let granted = apply_buffer_size("SO_SNDBUF", 128 * 1024, |size| {
        seen.push(size);
        Err::<(), _>(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
    });
    assert_eq!(granted, None);
    assert_eq!(seen, vec![128 * 1024]);
}

/// Only a wildcard IPv6 bind whose operating system reports IPv6 as unavailable may
/// fall back to `0.0.0.0`; `AddrInUse` and explicit IPv6 literals must not.
#[test]
fn ssu2_family_fallback_only_for_unavailable_ipv6_wildcard() {
    let unavailable = std::io::Error::new(
        std::io::ErrorKind::AddrNotAvailable,
        "no IPv6 stack",
    );
    let busy = std::io::Error::new(std::io::ErrorKind::AddrInUse, "port in use");
    assert!(should_fallback_to_v4("::", &unavailable));
    assert!(should_fallback_to_v4("", &unavailable));
    assert!(should_fallback_to_v4("[::]", &unavailable));
    assert!(!should_fallback_to_v4("2001:db8::7", &unavailable));
    assert!(!should_fallback_to_v4("::", &busy));
    assert!(!should_fallback_to_v4("0.0.0.0", &unavailable));

    #[cfg(windows)]
    {
        assert!(is_ipv6_family_unavailable(
            &std::io::Error::from_raw_os_error(10047)
        ));
        assert!(is_ipv6_family_unavailable(
            &std::io::Error::from_raw_os_error(10043)
        ));
        assert!(!is_ipv6_family_unavailable(
            &std::io::Error::from_raw_os_error(10048)
        ));
    }
}

/// On Windows `SO_EXCLUSIVEADDRUSE` prevents another local socket from binding a
/// specific IP on the same UDP port as our wildcard SSU2 socket.
#[cfg(windows)]
#[tokio::test]
async fn windows_ssu2_udp_blocks_specific_ip_hijack() {
    let sock = bind_udp_for_bandwidth("0.0.0.0", 0, 256).await.unwrap();
    let port = sock.local_addr().unwrap().port();
    let hijack = UdpSocket::bind(("127.0.0.1", port)).await;
    assert!(
        hijack.is_err(),
        "SO_EXCLUSIVEADDRUSE must reject specific-IP UDP hijack on port {port}"
    );
}

