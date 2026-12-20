use super::*;
use i2p_crypto::keys::RouterKeys;

/// Regression: a pump that is winding down must never feed its own send
/// queue. Before the fix, the send-queue drain forwarded each buffered
/// message through `ctx.send_i2np` while this pump still held the peer's
/// registered sender, so every message fell back into the very channel being
/// drained and the loop burned at roughly 1.5 M sends per second; the `live18`
/// and `live19` phantom-bandwidth storms were this loop. On the old code the
/// first scenario below never terminates.
#[tokio::test]
async fn dead_pump_queue_is_not_self_feeding() {
    let msg = || {
        I2npOutbound::Auto(i2p_i2np::msg::I2npMessage {
            msg_type: i2p_i2np::msg::I2npMessageType::DatabaseLookup,
            payload: b"buffered".to_vec(),
        })
    };

    // Scenario A leaves no replacement: the buffered message must be parked in
    // the dial-on-demand queue rather than bounce through this pump's own channel.
    let keys = RouterKeys::generate();
    let (pk, sk) = keys.router_identity();
    let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(&pk, &sk);
    let config = i2p_config::ConfigBuilder::default().build();
    let ctx = RouterContext::new(identity, keys, config);
    let peer = [0x77u8; 32];
    let (tx_dead, mut rx_dead) = tokio::sync::mpsc::channel(8);
    assert!(ctx.register_session(peer, tx_dead.clone()).await.is_none());
    tx_dead.send(msg()).await.unwrap();
    // A message the pump retained after a full session queue refused it must be
    // handed over as well, and ahead of whatever remains in the channel.
    let retained = I2npOutbound::Auto(i2p_i2np::msg::I2npMessage {
        msg_type: i2p_i2np::msg::I2npMessageType::DatabaseStore,
        payload: b"retained".to_vec(),
    });
    let parked =
        move_dead_send_queue(&ctx, &peer, &tx_dead, Some(retained), &mut rx_dead).await;
    assert_eq!(
        parked, 2,
        "the retained message and the buffered one must both be preserved"
    );
    assert_eq!(ctx.pending_send_count(), 2);
    assert!(rx_dead.try_recv().is_err(), "our queue must be left empty");
    assert!(!ctx.has_session(&peer).await, "dying pump must be unrouted");

    // Scenario B installs a replacement session on the route: the buffered
    // message passes to that new owner.
    let keys = RouterKeys::generate();
    let (pk, sk) = keys.router_identity();
    let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(&pk, &sk);
    let config = i2p_config::ConfigBuilder::default().build();
    let ctx = RouterContext::new(identity, keys, config);
    let (tx_dead, mut rx_dead) = tokio::sync::mpsc::channel(8);
    assert!(ctx.register_session(peer, tx_dead.clone()).await.is_none());
    let (tx_new, mut rx_new) = tokio::sync::mpsc::channel(8);
    assert!(ctx.register_session(peer, tx_new).await.is_some());
    tx_dead.send(msg()).await.unwrap();
    let parked = move_dead_send_queue(&ctx, &peer, &tx_dead, None, &mut rx_dead).await;
    assert_eq!(parked, 0);
    assert!(matches!(rx_new.try_recv(), Ok(I2npOutbound::Auto(_))));
    assert!(rx_dead.try_recv().is_err());
}

/// `register` collects the peer's previous sessions as termination
/// candidates, while the new `conn` and every other peer stay outside that
/// list.
#[test]
fn replacement_selects_other_conns_of_same_peer() {
    let peer = [0x11u8; 32];
    let mut reg: HashMap<u64, ([u8; 32], bool, u64)> = HashMap::new();
    reg.insert(7, (peer, true, 100));
    reg.insert(8, ([0x22u8; 32], false, 101));

    let mut got = replaced_conns_for_peer(&reg, peer, 9);
    got.sort_unstable();
    assert_eq!(got, vec![7], "old session of the same peer is replaced");
    assert!(
        replaced_conns_for_peer(&reg, [0x33u8; 32], 9).is_empty(),
        "no IdentHash collision -> nothing to terminate"
    );
    assert!(
        replaced_conns_for_peer(&reg, peer, 7).is_empty(),
        "the new conn itself is never a candidate"
    );
}

async fn wait_established(spec: &SpecUdp, conn: u64, stage: &str) {
    for _ in 0..500 {
        if spec.state(conn).await == Some(SpecState::Established) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("session {conn:#x} did not establish ({stage})");
}

async fn wait_until<F, Fut>(mut cond: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    for _ in 0..500 {
        if cond().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("condition not reached in time");
}

/// Using `SpecUdp` over real UDP loopback, this test proves the behaviour:
/// after a replacement, an I2NP frame that arrives on the old `connID` must not
/// re-elect the dead session and evict the live one. `register` once called
/// `ctx.register_session` again and killed the new pump, so a stale `connID`
/// could ping-pong the peer's route; fresh registrations and legitimate
/// replacement must keep working.
#[tokio::test]
async fn stale_conn_frame_cannot_evict_live_session() {
    let keys = RouterKeys::generate();
    let (pk, sk) = keys.router_identity();
    let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(&pk, &sk);
    let config = i2p_config::ConfigBuilder::default().build();
    let ctx = RouterContext::new(identity, keys, config);

    // A peer router built by hand, in the manner of the transport-crate
    // loopbacks.
    let peer_static_secret = x25519_dalek::StaticSecret::from([0x51; 32]);
    let peer_static = x25519_dalek::PublicKey::from(&peer_static_secret);
    let peer_sig = ed25519_dalek::SigningKey::from_bytes(&[0x53; 32]);
    let peer_identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(
        &peer_static.to_bytes(),
        &peer_sig.verifying_key().to_bytes(),
    );
    let peer_pk = *peer_identity.ident_hash();
    let peer_ident_hash = *peer_identity.ident_hash();
    let peer_intro = [0x52u8; 32];
    let mut peer_ri = i2p_core::RouterInfo::with_ssu2(
        peer_identity,
        "203.0.113.9".into(),
        29181,
        i2p_core::i2p_base64::encode(peer_static.to_bytes()),
        i2p_core::i2p_base64::encode(peer_intro),
        String::new(),
    );
    peer_ri.signature =
        i2p_crypto::sign::sign_bytes(&peer_sig, &peer_ri.canonical_bytes_without_sig());

    let sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let (spec, _inbound) = SpecUdp::new(
        sock,
        ctx.keys().ssu2_static_secret(),
        ctx.keys().ssu2_intro_key(),
        *ctx.identity().ident_hash(),
        ctx.local_routerinfo_bytes().await,
    );
    let peer_sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let peer_addr = peer_sock.local_addr().unwrap();
    let (peer_spec, _peer_inbound) = SpecUdp::new(
        peer_sock,
        peer_static_secret,
        peer_intro,
        peer_ident_hash,
        peer_ri.serialize(),
    );
    tokio::spawn({
        let t = spec.clone();
        async move { t.run().await }
    });
    tokio::spawn({
        let t = peer_spec.clone();
        async move { t.run().await }
    });

    // The fixture holds two real established sessions to the same peer.
    let conn1 = spec
        .connect(peer_addr, peer_static, peer_intro, peer_ident_hash)
        .await
        .unwrap();
    wait_established(&spec, conn1, "conn1").await;
    let conn2 = spec
        .connect(peer_addr, peer_static, peer_intro, peer_ident_hash)
        .await
        .unwrap();
    wait_established(&spec, conn2, "conn2").await;

    let (relay_resp_tx, _relay_resp_rx) = tokio::sync::mpsc::unbounded_channel();
    let handle = Ssu2Handle {
        spec: spec.clone(),
        ctx: ctx.clone(),
        netdb: NetDb::new(),
        registered: Arc::new(RwLock::new(HashMap::new())),
        superseded: Arc::new(Mutex::new(HashMap::new())),
        peer_tests: Arc::new(Mutex::new(HashMap::new())),
        intro_pending: Arc::new(Mutex::new(HashMap::new())),
        intro_attempts: Arc::new(Mutex::new(HashMap::new())),
        intro_bad_tags: Arc::new(Mutex::new(HashMap::new())),
        relay_fwd: Arc::new(Mutex::new(HashMap::new())),
        relay_resp_tx,
        inbound_unrouted: Arc::new(AtomicUsize::new(0)),
        peer_ip_votes: Arc::new(Mutex::new(PeerIpVotes::default())),
    };

    // `conn1` registers and `conn2` replaces it: `conn1` receives the reason-22
    // termination and is tombstoned when its displaced pump tears down.
    handle.register(conn1, peer_pk, true).await;
    handle.register(conn2, peer_pk, true).await;
    wait_until(|| async {
        !handle.registered_read().contains_key(&conn1)
            && handle.superseded.lock().await.contains_key(&conn1)
    })
    .await;

    // A frame queued on the old `connID` re-asserts its session, and that attempt
    // must be refused: the live sender stays registered and the peer route remains
    // on `conn2`.
    handle.register(conn1, peer_pk, false).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    {
        let reg = handle.registered_read();
        assert!(!reg.contains_key(&conn1), "stale connID stayed out");
        assert!(reg.contains_key(&conn2), "live sender was not evicted");
    }
    assert!(
        !handle.superseded.lock().await.contains_key(&conn2),
        "live session was not displaced by the stale one"
    );
    assert_eq!(ctx.session_count().await, 1, "peer route unchanged");
    // The displaced session is closing, or already reaped, because the
    // maintenance tick now runs every 100 ms and removes a peer-confirmed
    // termination from the registry on the very next tick.
    assert!(
        matches!(
            spec.state(conn1).await,
            Some(SpecState::Closing) | Some(SpecState::Closed) | None
        ),
        "displaced session must be closing or gone, got {:?}",
        spec.state(conn1).await
    );

    // In the terminated-but-never-displaced variant, a session that is no longer
    // Established cannot register either.
    let conn4 = spec
        .connect(peer_addr, peer_static, peer_intro, peer_ident_hash)
        .await
        .unwrap();
    wait_established(&spec, conn4, "conn4").await;
    spec.close(conn4, 2).await.unwrap();
    // Such a session is closing after its termination was sent, or it has already
    // been reaped by the 100 ms tick.
    wait_until(|| async {
        matches!(
            spec.state(conn4).await,
            Some(SpecState::Closing) | Some(SpecState::Closed) | None
        )
    })
    .await;
    handle.register(conn4, peer_pk, false).await;
    assert!(!handle.registered_read().contains_key(&conn4));
    assert!(!handle.superseded.lock().await.contains_key(&conn4));
    assert!(handle.registered_read().contains_key(&conn2));

    // Legitimate replacement still works: a fresh session registers and takes
    // over, while the old one is terminated and tombstoned.
    let conn5 = spec
        .connect(peer_addr, peer_static, peer_intro, peer_ident_hash)
        .await
        .unwrap();
    wait_established(&spec, conn5, "conn5").await;
    handle.register(conn5, peer_pk, true).await;
    wait_until(|| async {
        let conn2_gone = !handle.registered_read().contains_key(&conn2);
        let conn5_live = handle.registered_read().contains_key(&conn5);
        conn2_gone && conn5_live && handle.superseded.lock().await.contains_key(&conn2)
    })
    .await;
    assert!(ctx.has_session(&peer_pk).await);
}

/// A peer with no copy in the NetDB must still be able to admit its own
/// SessionConfirmed `RouterInfo`, delivered as a no-token `DatabaseStore`; the
/// consume gate accepts such a store when the embedded `RouterInfo` hashes to
/// the session's already-authenticated identity, following the wire convention
/// that stores it straight from the session.
#[tokio::test]
async fn session_router_info_store_accepted_without_netdb_copy() {
    let sig = ed25519_dalek::SigningKey::from_bytes(&[0x71; 32]);
    let static_secret = x25519_dalek::StaticSecret::from([0x72; 32]);
    let static_pub = x25519_dalek::PublicKey::from(&static_secret);
    let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(
        &static_pub.to_bytes(),
        &sig.verifying_key().to_bytes(),
    );
    let mut ri = i2p_core::RouterInfo::with_ssu2(
        identity,
        "203.0.113.44".into(),
        29182,
        i2p_core::i2p_base64::encode(static_pub.to_bytes()),
        i2p_core::i2p_base64::encode([0x73u8; 32]),
        String::new(),
    );
    ri.signature = i2p_crypto::sign::sign_bytes(&sig, &ri.canonical_bytes_without_sig());
    assert!(ri.verify_signature(), "fixture RI must verify");
    let peer_hash = *ri.identity.ident_hash();

    let store = DatabaseStore {
        key: peer_hash,
        store_type: STORE_TYPE_ROUTER_INFO,
        value: ri.serialize(),
        ..Default::default()
    };
    let msg = I2npMessage {
        msg_type: I2npMessageType::DatabaseStore,
        payload: store.encode(),
    };
    assert_eq!(
        Ssu2Handle::session_router_info_peer_pk(&msg, &peer_hash),
        Some(peer_hash),
        "own SessionConfirmed RI must pass without a NetDB copy"
    );

    // A different session identity must not be allowed to adopt the store.
    let foreign_hash = [0x74u8; 32];
    assert_eq!(
        Ssu2Handle::session_router_info_peer_pk(&msg, &foreign_hash),
        None
    );

    // Only `RouterInfo` stores qualify.
    let ls_store = DatabaseStore {
        key: peer_hash,
        store_type: i2p_i2np::msg::STORE_TYPE_LEASESET,
        value: ri.serialize(),
        ..Default::default()
    };
    let ls_msg = I2npMessage {
        msg_type: I2npMessageType::DatabaseStore,
        payload: ls_store.encode(),
    };
    assert_eq!(
        Ssu2Handle::session_router_info_peer_pk(&ls_msg, &peer_hash),
        None
    );

    // Ordinary data messages never follow this path.
    let data_msg = I2npMessage {
        msg_type: I2npMessageType::Garlic,
        payload: vec![1, 2, 3],
    };
    assert_eq!(
        Ssu2Handle::session_router_info_peer_pk(&data_msg, &peer_hash),
        None
    );
}

/// A live SSU2 session whose router-side pump is registered, prepared for the
/// ownership and retry tests.
struct PumpStand {
    ctx: RouterContext,
    spec: SpecUdp,
    _handle: Ssu2Handle,
    peer_rx: tokio::sync::mpsc::Receiver<i2p_transport_ssu2::transport::InboundMessage>,
    _router_rx: tokio::sync::mpsc::Receiver<i2p_transport_ssu2::transport::InboundMessage>,
    peer_pk: [u8; 32],
    _conn: u64,
}

async fn pump_stand() -> PumpStand {
    let keys = RouterKeys::generate();
    let (pk, sk) = keys.router_identity();
    let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(&pk, &sk);
    let config = i2p_config::ConfigBuilder::default().build();
    let ctx = RouterContext::new(identity, keys, config);
    // The measurement watches the send path itself, not the shaper.
    ctx.set_bandwidth_limits_with_burst(0, 0, 0, 0);

    let peer_static_secret = x25519_dalek::StaticSecret::from([0x61; 32]);
    let peer_static = x25519_dalek::PublicKey::from(&peer_static_secret);
    let peer_sig = ed25519_dalek::SigningKey::from_bytes(&[0x63; 32]);
    let peer_identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(
        &peer_static.to_bytes(),
        &peer_sig.verifying_key().to_bytes(),
    );
    let peer_pk = *peer_identity.ident_hash();
    let peer_ident_hash = *peer_identity.ident_hash();
    let peer_intro = [0x62u8; 32];
    let mut peer_ri = i2p_core::RouterInfo::with_ssu2(
        peer_identity,
        "203.0.113.10".into(),
        29183,
        i2p_core::i2p_base64::encode(peer_static.to_bytes()),
        i2p_core::i2p_base64::encode(peer_intro),
        String::new(),
    );
    peer_ri.signature =
        i2p_crypto::sign::sign_bytes(&peer_sig, &peer_ri.canonical_bytes_without_sig());

    let sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let (spec, router_rx) = SpecUdp::new(
        sock,
        ctx.keys().ssu2_static_secret(),
        ctx.keys().ssu2_intro_key(),
        *ctx.identity().ident_hash(),
        ctx.local_routerinfo_bytes().await,
    );
    let peer_sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let peer_addr = peer_sock.local_addr().unwrap();
    let (peer_spec, peer_rx) = SpecUdp::new(
        peer_sock,
        peer_static_secret,
        peer_intro,
        peer_ident_hash,
        peer_ri.serialize(),
    );
    tokio::spawn({
        let t = spec.clone();
        async move { t.run().await }
    });
    tokio::spawn({
        let t = peer_spec.clone();
        async move { t.run().await }
    });

    let conn = spec
        .connect(peer_addr, peer_static, peer_intro, peer_ident_hash)
        .await
        .unwrap();
    wait_established(&spec, conn, "pump stand").await;

    let handle = Ssu2Handle::test_handle(spec.clone(), ctx.clone());
    handle.register(conn, peer_pk, true).await;
    assert!(ctx.has_session(&peer_pk).await, "the pump owns the route");
    PumpStand {
        ctx,
        spec,
        _handle: handle,
        peer_rx,
        _router_rx: router_rx,
        peer_pk,
        _conn: conn,
    }
}

/// A successful send hands the payload over by ownership, so the copy probe sees no
/// `I2npMessage::clone`; a `QueueFull` refusal returns the very same message, so
/// one refused and retried send is delivered exactly once and no drop is counted.
#[tokio::test(flavor = "current_thread")]
async fn the_pump_sends_by_ownership_and_retries_a_refusal_once() {
    use i2p_i2np::msg::copy_probe;
    let mut st = pump_stand().await;

    // The probe must be live, since one clone here is one counted copy.
    copy_probe::reset_payload_copies();
    let control = I2npMessage {
        msg_type: I2npMessageType::Garlic,
        payload: vec![0x11; 32],
    };
    let control_copy = control.clone();
    assert_eq!(
        copy_probe::payload_copies(),
        1,
        "the copy probe sees clones on this thread"
    );
    drop(control);
    drop(control_copy);
    copy_probe::reset_payload_copies();

    let payload: Vec<u8> = (0..512).map(|i| i as u8).collect();
    let msg = I2npMessage {
        msg_type: I2npMessageType::DataMessage,
        payload: payload.clone(),
    };
    // The first attempt is refused before acceptance: the pump retains the same
    // message and retries it immediately, for the queue is empty, and the caller's
    // header must survive that detour.
    let exp_ms = i2p_i2np::msg::now_ms() + 60_000;
    st.spec.set_refuse_next_send(1);
    st.ctx
        .send_i2np(
            &st.peer_pk,
            I2npOutbound::Forced {
                msg,
                msg_id: 0x00BE_EF01,
                exp: exp_ms,
            },
        )
        .await
        .expect("the pump takes the message from the router channel");

    // The first copy of the payload reaches the peer.
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let m = st.peer_rx.recv().await.expect("peer inbound open");
            if m.msg.payload == payload {
                assert_eq!(m.msg_id, 0x00BE_EF01, "the caller's id survives the retry");
                assert_eq!(m.exp, (exp_ms / 1000) as u32, "the caller's expiration survives");
                return;
            }
        }
    })
    .await
    .expect("the retried message must be delivered");
    // A second copy would betray a duplicated retry, so none may appear.
    let duplicate = tokio::time::timeout(Duration::from_millis(300), async {
        loop {
            match st.peer_rx.recv().await {
                Some(m) if m.msg.payload == payload => return,
                Some(_) => {}
                None => return,
            }
        }
    })
    .await;
    assert!(duplicate.is_err(), "the retry must not duplicate the cell");

    assert_eq!(
        copy_probe::payload_copies(),
        0,
        "the normal send path must not clone the I2NP payload"
    );
    assert_eq!(
        st.spec.send_queue_dropped(),
        0,
        "a refusal handed back to the pump is not a drop"
    );
    assert_eq!(st.spec.inbound_dropped(), 0);
}

/// A ready I2NP event the consumer cannot attribute to a peer is counted in its own
/// counter instead of vanishing at a `continue`; the transport's channel drops and
/// the dispatch-lane drops keep separate counters.
#[tokio::test]
async fn an_unroutable_inbound_message_is_counted() {
    use crate::hooks::{FloodfillStats, IpBanList};
    let keys = RouterKeys::generate();
    let (pk, sk) = keys.router_identity();
    let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(&pk, &sk);
    let ctx = RouterContext::new(
        identity,
        keys.clone(),
        i2p_config::ConfigBuilder::default().build(),
    );
    let sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let (spec, _rx) = SpecUdp::new(
        sock,
        ctx.keys().ssu2_static_secret(),
        ctx.keys().ssu2_intro_key(),
        *ctx.identity().ident_hash(),
        ctx.local_routerinfo_bytes().await,
    );
    let handle = Ssu2Handle::test_handle(spec, ctx.clone());
    let netdb = NetDb::new();
    let hooks = Hooks {
        ctx: ctx.clone(),
        netdb: netdb.clone(),
        floodfill: i2p_netdb::floodfill::FloodfillDb::new(netdb.clone()),
        floodfill_stats: Arc::new(FloodfillStats::default()),
        tunnels: crate::tunnel::TunnelManager::new(),
        static_sk: keys.x25519_secret.clone(),
        destinations: crate::dest::DestinationRegistry::default(),
        destination_app: None,
        banned_ips: Arc::new(IpBanList::new()),
        inbound_lanes: Arc::new(std::sync::OnceLock::new()),
        local_hash_prefix16: [0u8; 16],
    };
    let (tx, rx) = tokio::sync::mpsc::channel(4);
    let probe = hooks.clone();
    let consumer = tokio::spawn({
        let h = handle.clone();
        async move { h.consume(rx, hooks).await }
    });
    tx.send(i2p_transport_ssu2::transport::InboundMessage {
        conn_id: 0xDEAD,
        msg: I2npMessage {
            msg_type: I2npMessageType::Garlic,
            payload: vec![1, 2, 3],
        },
        msg_id: 1,
        exp: 0,
    })
    .await
    .unwrap();
    drop(tx);
    consumer.await.unwrap();
    assert_eq!(
        handle.inbound_unrouted(),
        1,
        "the ready I2NP dropped for an unknown session is counted"
    );
    assert_eq!(handle.inbound_dropped(), 0, "no channel overflow");
    assert_eq!(probe.inbound_dropped(), 0, "no dispatch-lane drop");
}

/// Fixture for the consume-path tests: a real established SSU2 session whose peer
/// is discoverable through the handle's NetDB, optionally already registered. It
/// returns `(ctx, handle, hooks, conn, peer_pk)`.
async fn consume_stand(register_now: bool) -> (RouterContext, Ssu2Handle, Hooks, u64, [u8; 32]) {
    use crate::hooks::{FloodfillStats, IpBanList};
    let keys = RouterKeys::generate();
    let (pk, sk) = keys.router_identity();
    let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(&pk, &sk);
    let config = i2p_config::ConfigBuilder::default().build();
    let ctx = RouterContext::new(identity, keys.clone(), config);

    let peer_static_secret = x25519_dalek::StaticSecret::from([0x6A; 32]);
    let peer_static = x25519_dalek::PublicKey::from(&peer_static_secret);
    let peer_sig = ed25519_dalek::SigningKey::from_bytes(&[0x6B; 32]);
    let peer_identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(
        &peer_static.to_bytes(),
        &peer_sig.verifying_key().to_bytes(),
    );
    let peer_pk = *peer_identity.ident_hash();
    let peer_ident_hash = *peer_identity.ident_hash();
    let peer_intro = [0x6C; 32];
    let mut peer_ri = i2p_core::RouterInfo::with_ssu2(
        peer_identity,
        "203.0.113.20".into(),
        29184,
        i2p_core::i2p_base64::encode(peer_static.to_bytes()),
        i2p_core::i2p_base64::encode(peer_intro),
        String::new(),
    );
    peer_ri.signature =
        i2p_crypto::sign::sign_bytes(&peer_sig, &peer_ri.canonical_bytes_without_sig());
    let peer_ri_bytes = peer_ri.serialize();

    let sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let (spec, _router_rx) = SpecUdp::new(
        sock,
        ctx.keys().ssu2_static_secret(),
        ctx.keys().ssu2_intro_key(),
        *ctx.identity().ident_hash(),
        ctx.local_routerinfo_bytes().await,
    );
    let peer_sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let peer_addr = peer_sock.local_addr().unwrap();
    let (peer_spec, _peer_rx) = SpecUdp::new(
        peer_sock,
        peer_static_secret,
        peer_intro,
        peer_ident_hash,
        peer_ri_bytes,
    );
    tokio::spawn({
        let t = spec.clone();
        async move { t.run().await }
    });
    tokio::spawn({
        let t = peer_spec.clone();
        async move { t.run().await }
    });

    let conn = spec
        .connect(peer_addr, peer_static, peer_intro, peer_ident_hash)
        .await
        .unwrap();
    wait_established(&spec, conn, "consume stand").await;

    let handle = Ssu2Handle::test_handle(spec.clone(), ctx.clone());
    // The registration worker resolves unknown peers through the handle's own
    // NetDB, so the fixture's peer must be discoverable there.
    handle
        .netdb
        .insert(crate::test_support::seal(peer_ri))
        .await;
    if register_now {
        handle.register(conn, peer_pk, true).await;
        assert!(ctx.has_session(&peer_pk).await, "the pump owns the route");
    }

    let hooks = Hooks {
        ctx: ctx.clone(),
        netdb: NetDb::new(),
        floodfill: i2p_netdb::floodfill::FloodfillDb::new(NetDb::new()),
        floodfill_stats: Arc::new(FloodfillStats::default()),
        tunnels: crate::tunnel::TunnelManager::new(),
        static_sk: keys.x25519_secret.clone(),
        destinations: crate::dest::DestinationRegistry::default(),
        destination_app: None,
        banned_ips: Arc::new(IpBanList::new()),
        inbound_lanes: Arc::new(std::sync::OnceLock::new()),
        local_hash_prefix16: [0u8; 16],
    };
    (ctx, handle, hooks, conn, peer_pk)
}

/// Frames of an already-registered SSU2 session arrive at `Hooks::on_inbound` in
/// order without re-entering the registration machinery, and the session table
/// together with the peer's router route is asserted exactly once rather than
/// replaced per frame.
#[tokio::test]
async fn registered_session_frames_take_the_consume_fast_path() {
    let (ctx, handle, hooks, conn, peer_pk) = consume_stand(true).await;
    let mut sub = ctx.subscribe_inbound();
    let (tx, rx) = tokio::sync::mpsc::channel(4);
    let consumer = tokio::spawn({
        let h = handle.clone();
        async move { h.consume(rx, hooks).await }
    });

    for id in [41u32, 42, 43] {
        tx.send(i2p_transport_ssu2::transport::InboundMessage {
            conn_id: conn,
            msg: I2npMessage {
                msg_type: I2npMessageType::Garlic,
                payload: vec![id as u8],
            },
            msg_id: id,
            exp: 0,
        })
        .await
        .unwrap();
    }
    for id in [41u32, 42, 43] {
        let inbound = tokio::time::timeout(Duration::from_secs(10), sub.recv())
            .await
            .expect("registered-session frame delivered")
            .unwrap();
        assert_eq!(inbound.env.msg_id, id, "fast-path frames keep their order");
        assert_eq!(inbound.peer, peer_pk, "the registered session key is used");
    }
    assert_eq!(
        handle.registered_session_count().await,
        1,
        "the session table was not re-asserted per frame"
    );
    assert_eq!(ctx.session_count().await, 1, "the peer route was not replaced");
    assert_eq!(handle.inbound_unrouted(), 0, "no cold-path drop");
    drop(tx);
    consumer.await.unwrap();
}

/// The first frames of a brand-new SSU2 session register it exactly once and arrive
/// strictly in order, so no frame overtakes an earlier one still queued in the
/// registration worker.
#[tokio::test]
async fn new_session_frames_register_once_and_deliver_in_order() {
    let (ctx, handle, hooks, conn, peer_pk) = consume_stand(false).await;
    let mut sub = ctx.subscribe_inbound();
    let (tx, rx) = tokio::sync::mpsc::channel(8);
    let consumer = tokio::spawn({
        let h = handle.clone();
        async move { h.consume(rx, hooks).await }
    });

    for id in [7u32, 8, 9, 10] {
        tx.send(i2p_transport_ssu2::transport::InboundMessage {
            conn_id: conn,
            msg: I2npMessage {
                msg_type: I2npMessageType::Garlic,
                payload: vec![id as u8],
            },
            msg_id: id,
            exp: 0,
        })
        .await
        .unwrap();
    }
    for id in [7u32, 8, 9, 10] {
        let inbound = tokio::time::timeout(Duration::from_secs(10), sub.recv())
            .await
            .expect("new-session frame delivered")
            .unwrap();
        assert_eq!(
            inbound.env.msg_id, id,
            "new-session frames keep their order"
        );
        assert_eq!(inbound.peer, peer_pk, "the resolved session key is used");
    }
    wait_until(|| async {
        handle.registered_session_count().await == 1 && ctx.session_count().await == 1
    })
    .await;
    assert_eq!(
        handle.registered_session_count().await,
        1,
        "the new session was registered exactly once"
    );
    assert!(ctx.has_session(&peer_pk).await, "the pump owns the route");
    assert_eq!(handle.inbound_unrouted(), 0, "no frame was dropped");
    drop(tx);
    consumer.await.unwrap();
}

/// A concurrent pump teardown that removes `conn_id` from `self.registered` while
/// `consume` dispatches inbound frames must never trigger a TOCTOU panic.
#[tokio::test]
async fn concurrent_session_removal_during_consume_does_not_panic() {
    let (_ctx, handle, hooks, conn, peer_pk) = consume_stand(true).await;
    let (tx, rx) = tokio::sync::mpsc::channel(32);
    let consumer = tokio::spawn({
        let h = handle.clone();
        async move { h.consume(rx, hooks).await }
    });
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let churn = tokio::spawn({
        let h = handle.clone();
        let stop = Arc::clone(&stop);
        async move {
            while !stop.load(Ordering::Relaxed) {
                h.registered_write().remove(&conn);
                tokio::task::yield_now().await;
                h.registered_write().insert(conn, (peer_pk, true, 1));
                tokio::task::yield_now().await;
            }
        }
    });
    for id in 1..=256u32 {
        tx.send(i2p_transport_ssu2::transport::InboundMessage {
            conn_id: conn,
            msg: I2npMessage {
                msg_type: I2npMessageType::Garlic,
                payload: vec![id as u8],
            },
            msg_id: id,
            exp: 0,
        })
        .await
        .unwrap();
    }
    drop(tx);
    consumer
        .await
        .expect("consume must not panic under concurrent session removal");
    stop.store(true, Ordering::Relaxed);
    churn.await.unwrap();
}

async fn test_ssu2_handle_for_ip() -> (RouterContext, Ssu2Handle) {
    let keys = RouterKeys::generate();
    let (pk, sk) = keys.router_identity();
    let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(&pk, &sk);
    let config = i2p_config::ConfigBuilder::default().build();
    let ctx = RouterContext::new(identity, keys, config);
    let sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let (spec, _inbound) = SpecUdp::new(
        sock,
        ctx.keys().ssu2_static_secret(),
        ctx.keys().ssu2_intro_key(),
        *ctx.identity().ident_hash(),
        ctx.local_routerinfo_bytes().await,
    );
    let handle = Ssu2Handle::test_handle(spec, ctx.clone());
    (ctx, handle)
}

#[tokio::test]
async fn observed_address_requires_outgoing_peer_quorum_and_filters_invalid() {
    use crate::external_ip::Source;
    let (ctx, handle) = test_ssu2_handle_for_ip().await;

    let peer_a = [0x01u8; 32];
    let peer_b = [0x02u8; 32];
    let ep_a: SocketAddr = "8.8.4.4:2082".parse().unwrap();
    let ep_b: SocketAddr = "8.8.4.4:40123".parse().unwrap();

    // Inbound reports are ignored completely.
    handle.on_observed_address(peer_a, ep_a, false).await;
    handle.on_observed_address(peer_b, ep_b, false).await;
    assert_eq!(ctx.external_ip().await, None);
    assert_eq!(ctx.ssu2_last_observed().await, None);

    // Reserved, unspecified, CGNAT, loopback, and zero-port addresses are ignored.
    for bad in [
        "0.0.0.0:2082",
        "10.131.0.8:2082",
        "100.64.0.1:2082",
        "127.0.0.1:2082",
        "8.8.4.4:0",
    ] {
        let addr: SocketAddr = bad.parse().unwrap();
        handle.on_observed_address(peer_a, addr, true).await;
        handle.on_observed_address(peer_b, addr, true).await;
    }
    assert_eq!(ctx.external_ip().await, None);
    assert_eq!(ctx.ssu2_last_observed().await, None);

    // Single outgoing peer records last_observed but does not satisfy quorum.
    handle.on_observed_address(peer_a, ep_a, true).await;
    assert_eq!(ctx.ssu2_last_observed().await, Some(ep_a));
    assert_eq!(ctx.external_ip().await, None);

    // Same peer repeating does not satisfy quorum.
    handle.on_observed_address(peer_a, ep_b, true).await;
    assert_eq!(ctx.external_ip().await, None);

    // Second distinct outgoing peer on the same IPv4 (even a different port) adopts it.
    handle.on_observed_address(peer_b, ep_b, true).await;
    assert_eq!(ctx.external_ip().await, Some("8.8.4.4".parse().unwrap()));
    assert_eq!(ctx.external_ip_source(), Source::Peer);
}

#[tokio::test]
async fn observed_address_canonicalizes_v4_mapped_and_rotates_peer_ip() {
    use crate::external_ip::Source;
    let (ctx, handle) = test_ssu2_handle_for_ip().await;

    let p1 = [0x11u8; 32];
    let p2 = [0x12u8; 32];
    let p3 = [0x13u8; 32];
    let p4 = [0x14u8; 32];
    let p5 = [0x15u8; 32];

    // IPv4-mapped IPv6 canonicalizes into IPv4, leaving IPv6 untouched.
    let mapped1: SocketAddr = "[::ffff:8.8.4.4]:2082".parse().unwrap();
    let mapped2: SocketAddr = "[::ffff:8.8.4.4]:3082".parse().unwrap();
    handle.on_observed_address(p1, mapped1, true).await;
    handle.on_observed_address(p2, mapped2, true).await;
    assert_eq!(ctx.external_ip().await, Some("8.8.4.4".parse().unwrap()));
    assert_eq!(ctx.external_ip_source(), Source::Peer);
    assert_eq!(ctx.external_ip_v6().await, None);

    // Proven endpoint for the old IPv4 is cleared when Peer quorum rotates to a new IPv4.
    let proven_old: SocketAddr = "8.8.4.4:2082".parse().unwrap();
    ctx.set_ssu2_external_endpoint(Some(proven_old)).await;
    let new_ep: SocketAddr = "1.1.1.1:2082".parse().unwrap();

    // 2 votes are not enough to rotate (must reach PEER_IP_ROTATION_QUORUM=3 and outvote old=2).
    handle.on_observed_address(p3, new_ep, true).await;
    handle.on_observed_address(p4, new_ep, true).await;
    assert_eq!(ctx.external_ip().await, Some("8.8.4.4".parse().unwrap()));
    assert_eq!(ctx.ssu2_external_endpoint().await, Some(proven_old));

    // 3rd distinct peer rotates IPv4 and clears the stale proven endpoint.
    handle.on_observed_address(p5, new_ep, true).await;
    assert_eq!(ctx.external_ip().await, Some("1.1.1.1".parse().unwrap()));
    assert_eq!(ctx.external_ip_source(), Source::Peer);
    assert_eq!(ctx.ssu2_external_endpoint().await, None);
}

#[tokio::test]
async fn observed_address_never_overwrites_higher_priority_sources_and_keeps_families_independent() {
    use crate::external_ip::Source;

    // Config, Upnp, and LocalInterface must never be overwritten by peer votes.
    for (src, fixed_v4) in [
        (Source::Config, "8.8.8.8"),
        (Source::Upnp, "8.8.4.4"),
        (Source::LocalInterface, "9.9.9.9"),
    ] {
        let (ctx, handle) = test_ssu2_handle_for_ip().await;
        ctx.set_external_ip_from(Some(fixed_v4.parse().unwrap()), src)
            .await;
        let other: SocketAddr = "1.1.1.1:2082".parse().unwrap();
        for i in 1..=5u8 {
            handle.on_observed_address([i; 32], other, true).await;
        }
        assert_eq!(ctx.external_ip().await, Some(fixed_v4.parse().unwrap()));
        assert_eq!(ctx.external_ip_source(), src);
    }

    // An IPv6 LocalInterface address must not block IPv4 detection from peers.
    let (ctx, handle) = test_ssu2_handle_for_ip().await;
    ctx.set_external_ip_v6_from(Some("2606:4700:4700::1111".parse().unwrap()), Source::LocalInterface)
        .await;
    let v4_ep: SocketAddr = "1.1.1.1:2082".parse().unwrap();
    handle.on_observed_address([0xA1; 32], v4_ep, true).await;
    handle.on_observed_address([0xA2; 32], v4_ep, true).await;
    assert_eq!(ctx.external_ip().await, Some("1.1.1.1".parse().unwrap()));
    assert_eq!(ctx.external_ip_source(), Source::Peer);
    assert_eq!(
        ctx.external_ip_v6().await,
        Some("2606:4700:4700::1111".parse().unwrap())
    );
    assert_eq!(ctx.external_ip_v6_source(), Source::LocalInterface);
}
