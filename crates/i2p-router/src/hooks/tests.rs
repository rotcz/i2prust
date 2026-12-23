use super::*;
use i2p_core::identity::IdentityEx;
use i2p_crypto::keys::RouterKeys;

/// The delivery path of a store that a test feeds in as though it came from a
/// transport peer. The payload inside the variant is never read by
/// `handle_database_store`, since the transport peer travels as its own
/// argument, so a fixed key keeps the call sites readable.
const DIRECT: MessageOrigin = MessageOrigin::DirectPeer([0x66u8; 32]);

fn make_ri(host: &str, ts: u64) -> RouterInfo {
    let keys = RouterKeys::generate();
    let (pk, sk) = keys.router_identity();
    let identity = IdentityEx::new_ed25519_x25519(&pk, &sk);
    let mut ri = RouterInfo::with_ssu2(
        identity,
        host.into(),
        12345,
        i2p_core::i2p_base64::encode([1u8; 32]),
        i2p_core::i2p_base64::encode([2u8; 32]),
        String::new(),
    );
    ri.timestamp = ts;
    crate::test_support::sign(&mut ri, &keys.ed25519_signing);
    ri
}

/// The host-mismatch rule: a peer connecting from a host other than the one it
/// publishes is marked as duplicated when the received RouterInfo is older than
/// the stored NetDB copy by more than the 2-minute
/// `NETDB_EXPIRATION_TIMEOUT_THRESHOLD`; a fresh RouterInfo is merely logged,
/// and a matching host is left untouched.
#[tokio::test]
async fn host_mismatch_marks_stale_router_duplicated() {
    let profiles = crate::profiles::PeerProfiles::default();
    let now = i2p_i2np::msg::now_ms();
    let addr: std::net::SocketAddr = "198.51.100.5:12345".parse().unwrap();

    // A record received 10 min older than the stored copy becomes duplicated,
    // the outcome this test expects.
    let stale = make_ri("8.8.8.8", now - 10 * 60 * 1000);
    check_host_mismatch(&profiles, &stale, addr, Some(now)).await;
    let pk = *stale.identity.ident_hash();
    assert!(profiles.is_duplicated(&pk).await);
    assert!(profiles.is_bad(&pk).await);

    // A record within the 2-min threshold of the stored copy is only logged and
    // left alone.
    let fresh = make_ri("8.8.8.8", now - 60 * 1000);
    check_host_mismatch(&profiles, &fresh, addr, Some(now)).await;
    assert!(!profiles.is_duplicated(fresh.identity.ident_hash()).await);

    // With no stored copy the record can never be stale, and the store would
    // simply adopt it.
    let unknown = make_ri("8.8.8.8", now - 10 * 60 * 1000);
    check_host_mismatch(&profiles, &unknown, addr, None).await;
    assert!(!profiles.is_duplicated(unknown.identity.ident_hash()).await);

    // When the host matches, the peer is left untouched.
    let matching = make_ri("198.51.100.5", now - 10 * 60 * 1000);
    check_host_mismatch(&profiles, &matching, addr, Some(now)).await;
    assert!(!profiles.is_duplicated(matching.identity.ident_hash()).await);
}

/// The threshold is strict: a record more than exactly 2 min older is stale,
/// while one whose timestamp equals the received time is not stale at all.
#[test]
fn host_mismatch_staleness_uses_two_minute_threshold() {
    let t = 1_700_000_000_000u64;
    assert!(host_mismatch_is_stale(t, Some(t + 120_001)));
    assert!(!host_mismatch_is_stale(t, Some(t + 120_000)));
    assert!(!host_mismatch_is_stale(t, Some(t + 60_000)));
    assert!(!host_mismatch_is_stale(t, Some(t)));
    assert!(!host_mismatch_is_stale(t, Some(t - 1)));
    assert!(!host_mismatch_is_stale(t, None));
}

/// A `TunnelGateway` is accepted only for a tunnel of which this router is the
/// gateway, and the zero-hop id serves nothing but a build reply while a
/// `LocalZeroHop` build is in flight. Everything else is dropped and counted rather
/// than dispatched locally.
#[cfg(feature = "spec-tunnels")]
#[tokio::test]
async fn stray_tunnel_gateway_is_dropped_not_dispatched() {
    let ctx = make_context();
    let tunnels = TunnelManager::new();
    let probe = I2npMessage {
        msg_type: I2npMessageType::TunnelTest,
        payload: vec![0u8; 44],
    }
    .encode_full(1, i2p_i2np::msg::default_expiration())
    .to_vec();

    assert!(
        handle_tunnel_gateway_ingress(&tunnels, &ctx, 0xDEAD_BEEF, &probe)
            .await
            .is_empty(),
        "an unknown tunnel id must not dispatch locally"
    );
    assert_eq!(tunnels.unknown_tunnel_gateway_count().await, 1);

    let tid = tunnels.create_zero_hop_inbound().await;
    // States, without a `LocalZeroHop` build in flight the zero-hop id is inert, so
    // a `TunnelTest` or any other non-reply type is counted as stray and never
    // dispatched.
    assert!(
        handle_tunnel_gateway_ingress(&tunnels, &ctx, tid, &probe)
            .await
            .is_empty(),
        "the idle zero-hop tunnel must not dispatch locally"
    );
    assert_eq!(tunnels.unknown_tunnel_gateway_count().await, 2);

    // Even a build reply needs the matching attempt to be in flight.
    let reply = I2npMessage {
        msg_type: I2npMessageType::TunnelBuildReply,
        payload: vec![0u8; 8],
    }
    .encode_full(0x0BAD, i2p_i2np::msg::default_expiration())
    .to_vec();
    assert!(
        handle_tunnel_gateway_ingress(&tunnels, &ctx, tid, &reply)
            .await
            .is_empty(),
        "a build reply without an attempt in flight is stray too"
    );
    assert_eq!(tunnels.unknown_tunnel_gateway_count().await, 3);

    // An active `LocalZeroHop` attempt paired with a build reply is the one
    // shape the zero-hop id serves.
    tunnels.add_zero_hop_build_attempt_for_test(0x0BAD).await;
    let local = handle_tunnel_gateway_ingress(&tunnels, &ctx, tid, &reply).await;
    assert_eq!(
        local,
        vec![reply],
        "the zero-hop tunnel delivers its build reply"
    );
    assert_eq!(
        tunnels.unknown_tunnel_gateway_count().await,
        3,
        "a served gateway is not counted as stray"
    );
}

/// And constrain `zero_hop_inbound` to accept only build replies while a
/// `LocalZeroHop` build attempt is in flight. A `DatabaseStore` or `TunnelTest`
/// inside `TunnelGateway(zero_hop_tid)` is dropped and counted as
/// `unknown_tunnel_gateway`, whereas a valid reply to a `LocalZeroHop` build
/// travels the real Hooks dispatch from the data lane to the control lane and
/// completes the build.
#[cfg(feature = "spec-tunnels")]
#[tokio::test]
async fn zero_hop_inbound_rejects_non_build_reply_messages() {
    let ctx = make_context();
    let own = *ctx.identity().ident_hash();
    let (netdb, peers, keys) = short_build_test_net(3, 66).await;
    let peer_params: Vec<([u8; 32], RouterKeys)> =
        peers.iter().copied().zip(keys.into_iter()).collect();
    let tunnels = TunnelManager::new();
    let ztid = tunnels.create_zero_hop_inbound().await;

    // With no build in flight the zero-hop id is inert, so arbitrary I2NP types
    // inside a `TunnelGateway` are dropped and counted as stray.
    let store = I2npMessage {
        msg_type: I2npMessageType::DatabaseStore,
        payload: vec![0u8; 8],
    }
    .encode_full(0x31, i2p_i2np::msg::default_expiration())
    .to_vec();
    let probe = I2npMessage {
        msg_type: I2npMessageType::TunnelTest,
        payload: vec![0u8; 44],
    }
    .encode_full(0x32, i2p_i2np::msg::default_expiration())
    .to_vec();
    assert!(
        handle_tunnel_gateway_ingress(&tunnels, &ctx, ztid, &store)
            .await
            .is_empty(),
        "a DatabaseStore must not enter the idle zero-hop id"
    );
    assert!(
        handle_tunnel_gateway_ingress(&tunnels, &ctx, ztid, &probe)
            .await
            .is_empty(),
        "a TunnelTest must not enter the idle zero-hop id"
    );
    assert_eq!(tunnels.unknown_tunnel_gateway_count().await, 2);

    // A real `LocalZeroHop` short build is dispatched through the actual Hooks
    // path, with the endpoint's tag garlic entering the zero-hop id on the data
    // lane and the build reply completing on the control lane.
    let (_, msg, exp) = start_short_outbound_build(&ctx, &netdb, &tunnels, &peers, own).await;
    assert_eq!(
        tunnels.loss_snapshot().await.short_reply_local_zero_hop.started,
        1
    );
    assert_eq!(tunnels.short_reply_key_count().await, 1);
    let simulated = simulate_short_build_hops(&msg, exp, &peer_params);

    let hooks = Hooks {
        ctx: ctx.clone(),
        netdb: netdb.clone(),
        floodfill: FloodfillDb::new(netdb.clone()),
        floodfill_stats: Arc::new(FloodfillStats::default()),
        tunnels: tunnels.clone(),
        static_sk: x25519_dalek::StaticSecret::random(),
        destinations: crate::dest::DestinationRegistry::default(),
        destination_app: None,
        banned_ips: Arc::new(IpBanList::new()),
        inbound_lanes: Arc::new(std::sync::OnceLock::new()),
        local_hash_prefix16: [0u8; 16],
    };
    let gateway = I2npMessage {
        msg_type: I2npMessageType::TunnelGateway,
        payload: TunnelGatewayMsg {
            tunnel_id: ztid,
            msg: simulated.garlic,
        }
        .encode(),
    };
    hooks.on_inbound(
        [0x77u8; 32],
        gateway,
        0x9999,
        i2p_i2np::msg::default_expiration(),
    );

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    while tunnels.active_count().await < 1 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the zero-hop build reply never completed the build"
        );
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    let snap = tunnels.loss_snapshot().await;
    assert_eq!(snap.short_reply_local_zero_hop.opened, 1);
    assert_eq!(snap.short_reply_local_zero_hop.accepted, 1);
    assert_eq!(tunnels.short_reply_key_count().await, 0);
}

/// The `(peer_key, msg_id)` deduplication runs before any handler, so a repeated
/// control or gateway message is dropped before the acknowledgment is recorded or
/// the gateway lookup is attempted, and each unique message is handled exactly
/// once.
#[tokio::test]
async fn duplicate_control_and_gateway_messages_are_dropped_before_handler() {
    let ctx = make_context();
    let netdb = NetDb::new();
    let hooks = make_hooks(ctx, &netdb);
    let peer = [0x5Au8; 32];

    // On the control plane two identical `DeliveryStatus` messages produce a
    // single acknowledgment.
    let status = i2p_i2np::msg::DeliveryStatusMsg::new(0xC0FF_EE11, i2p_i2np::msg::now_ms())
        .to_i2np_message();
    hooks
        .dispatch_inbound(lane_envelope(peer, 7, status.clone()))
        .await;
    hooks
        .dispatch_inbound(lane_envelope(peer, 7, status.clone()))
        .await;
    assert_eq!(
        hooks
            .floodfill_stats
            .delivery_statuses_received
            .load(std::sync::atomic::Ordering::Relaxed),
        1,
        "a duplicate control message must not run the handler again"
    );
    hooks
        .dispatch_inbound(lane_envelope(peer, 8, status))
        .await;
    assert_eq!(
        hooks
            .floodfill_stats
            .delivery_statuses_received
            .load(std::sync::atomic::Ordering::Relaxed),
        2
    );

    // On the gateway plane two identical `TunnelGateway` messages naming an id
    // this router does not own produce a single stray count.
    let inner = I2npMessage {
        msg_type: I2npMessageType::DatabaseStore,
        payload: vec![0u8; 8],
    }
    .encode_full(0x21, i2p_i2np::msg::default_expiration())
    .to_vec();
    let gateway = I2npMessage {
        msg_type: I2npMessageType::TunnelGateway,
        payload: TunnelGatewayMsg {
            tunnel_id: 0xDEAD_BEEF,
            msg: inner,
        }
        .encode(),
    };
    hooks
        .dispatch_inbound(lane_envelope(peer, 9, gateway.clone()))
        .await;
    hooks
        .dispatch_inbound(lane_envelope(peer, 9, gateway.clone()))
        .await;
    assert_eq!(
        hooks.tunnels.unknown_tunnel_gateway_count().await,
        1,
        "a duplicate gateway message must not run the ingress lookup again"
    );
    hooks
        .dispatch_inbound(lane_envelope(peer, 10, gateway))
        .await;
    assert_eq!(hooks.tunnels.unknown_tunnel_gateway_count().await, 2);
}

/// `on_inbound` drops a message whose expiration has already passed before it
/// enters a lane, so no handler ever runs it, while `exp == 0`, the mark of a
/// transport-internal re-dispatch, is not treated as an expiration and is kept.
#[tokio::test]
async fn expired_inbound_message_is_dropped_before_dispatch() {
    let ctx = make_context();
    let netdb = NetDb::new();
    let hooks = make_hooks(ctx, &netdb);
    let peer = [0x6Bu8; 32];
    let status = i2p_i2np::msg::DeliveryStatusMsg::new(0x0BAD_CAFE, i2p_i2np::msg::now_ms())
        .to_i2np_message();

    // The expired message never enters a lane, so its handler can never run.
    hooks.on_inbound(
        peer,
        status.clone(),
        0x71,
        i2p_i2np::msg::now_ms() - 1,
    );
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert_eq!(
        hooks
            .floodfill_stats
            .delivery_statuses_received
            .load(std::sync::atomic::Ordering::Relaxed),
        0,
        "an expired message must not reach its handler"
    );

    // Since `exp == 0` marks a transport-internal message rather than an
    // expiration, the fresh message passes; both reach the handler.
    hooks.on_inbound(peer, status.clone(), 0x72, 0);
    hooks.on_inbound(peer, status, 0x73, i2p_i2np::msg::default_expiration());
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    while hooks
        .floodfill_stats
        .delivery_statuses_received
        .load(std::sync::atomic::Ordering::Relaxed)
        < 2
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the live messages never reached the handler"
        );
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
}

/// A `RouterContext` for the NetDB and tests, just enough state for them to run.
fn make_context() -> RouterContext {
    let keys = RouterKeys::generate();
    let (pk, sk) = keys.router_identity();
    let identity = IdentityEx::new_ed25519_x25519(&pk, &sk);
    let config = i2p_config::ConfigBuilder::default().build();
    RouterContext::new(identity, keys, config)
}

/// Router hooks carrying only the fields that the peer-RouterInfo path touches.
fn make_hooks(ctx: RouterContext, netdb: &NetDb) -> Hooks {
    let transport_keys = RouterKeys::generate();
    Hooks {
        ctx,
        netdb: netdb.clone(),
        floodfill: i2p_netdb::floodfill::FloodfillDb::new(netdb.clone()),
        floodfill_stats: Arc::new(FloodfillStats::default()),
        tunnels: TunnelManager::new(),
        static_sk: transport_keys.x25519_secret.clone(),
        destinations: crate::dest::DestinationRegistry::default(),
        destination_app: None,
        banned_ips: Arc::new(IpBanList::new()),
        inbound_lanes: Arc::new(std::sync::OnceLock::new()),
        #[cfg(feature = "spec-tunnels")]
        local_hash_prefix16: [0u8; 16],
    }
}

/// Waits until the NetDB holds `hash` with timestamp `ts`, since the hook
/// stores from a spawned task.
async fn wait_stored_timestamp(netdb: &NetDb, hash: &[u8; 32], ts: u64) {
    for _ in 0..200 {
        if netdb
            .get(hash)
            .await
            .is_some_and(|ri| ri.timestamp == ts)
        {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("RouterInfo with timestamp {ts} did not reach the NetDB");
}

/// Builds a signed, structurally valid RouterInfo for the admission tests, with
/// an SSU2 address and the version and netId properties.
fn valid_store_ri(keys: &RouterKeys, ts: u64) -> RouterInfo {
    let (pk, sk) = keys.router_identity();
    let identity = IdentityEx::new_ed25519_x25519(&pk, &sk);
    let mut ri = RouterInfo::with_ssu2(
        identity,
        "1.2.3.4".into(),
        12345,
        i2p_core::i2p_base64::encode([3u8; 32]),
        i2p_core::i2p_base64::encode([4u8; 32]),
        String::new(),
    );
    ri.properties.insert("netId".into(), "2".into());
    ri.properties
        .insert("router.version".into(), "0.9.67".into());
    ri.timestamp = ts;
    resign(ri, keys)
}

/// Re-signs an edited RouterInfo with the key it already carries.
fn resign(mut ri: RouterInfo, keys: &RouterKeys) -> RouterInfo {
    let canon = ri.canonical_bytes_without_sig();
    ri.signature = i2p_crypto::sign::sign_bytes(&keys.ed25519_signing, &canon);
    ri
}

fn store_msg(ri: &RouterInfo) -> I2npMessage {
    I2npMessage {
        msg_type: I2npMessageType::DatabaseStore,
        payload: DatabaseStore {
            key: *ri.identity.ident_hash(),
            store_type: i2p_i2np::msg::STORE_TYPE_ROUTER_INFO,
            value: ri.serialize(),
            ..Default::default()
        }
        .encode(),
    }
}

/// An unsolicited LeaseSet store is judged by the path it arrived, not by a garlic
/// wrapper. Destinations publish by wrapping the store in a router garlic that
/// arrives directly, and that store used to be confirmed with a DeliveryStatus and
/// then silently dropped, so the publisher counted a publication that never
/// happened and every later lookup answered "not here". A set pushed through one of
/// our own tunnels is still dropped, because a store that arrives from a tunnel was
/// not received directly, while the answer to a lookup this router is running is
/// accepted on both paths.
#[tokio::test]
async fn lease_set_store_is_judged_by_delivery_path_not_by_garlic() {
    let netdb = NetDb::new();
    let floodfill = i2p_netdb::floodfill::FloodfillDb::new(netdb.clone());
    floodfill
        .set_config(i2p_netdb::floodfill::FloodfillConfig {
            enabled: true,
            ..Default::default()
        })
        .await;
    let stats = FloodfillStats::default();
    let ctx = make_context();
    let peer = [0x42u8; 32];

    let signing = i2p_core::ed25519_dalek::SigningKey::generate(&mut rand::rng());
    let identity =
        IdentityEx::new_ed25519_x25519(&[0x71u8; 32], &signing.verifying_key().to_bytes());
    let dest_key = *identity.ident_hash();
    let now_secs = (i2p_i2np::msg::now_ms() / 1000) as u32;
    let ls2 = i2p_core::ls2::build_signed_ls2(
        &identity,
        &signing,
        now_secs,
        600,
        &[i2p_core::ls2::Lease2::new([0xAAu8; 32], 7, now_secs + 500)],
        &[],
        &[],
    )
    .expect("build LS2");
    let ls_msg = |key: [u8; 32]| I2npMessage {
        msg_type: I2npMessageType::DatabaseStore,
        payload: DatabaseStore {
            key,
            store_type: i2p_i2np::msg::STORE_TYPE_STANDARD_LEASESET2,
            value: ls2.clone(),
            ..Default::default()
        }
        .encode(),
    };
    let dropped_through_tunnels = || stats.ls_store_drop_tunnel.load(Ordering::Relaxed);

    // An unsolicited store that arrives through a tunnel is ignored, since the
    // protocol requires such a store to be received directly.
    handle_database_store(
        &netdb,
        &floodfill,
        &stats,
        &ctx,
        &peer,
        &ls_msg(dest_key),
        0,
        0,
        MessageOrigin::ExploratoryTunnel,
    )
    .await;
    assert_eq!(dropped_through_tunnels(), 1);
    assert_eq!(stats.ls_store_stored.load(Ordering::Relaxed), 0);
    assert!(netdb.get_leaseset(&dest_key).await.is_none());

    // An unsolicited store that arrives directly, as the publisher's router
    // garlic does, is stored.
    handle_database_store(
        &netdb,
        &floodfill,
        &stats,
        &ctx,
        &peer,
        &ls_msg(dest_key),
        0,
        0,
        MessageOrigin::DirectPeer(peer),
    )
    .await;
    assert_eq!(
        dropped_through_tunnels(),
        1,
        "a store received directly must not hit the tunnel gate"
    );
    assert_eq!(
        netdb.get_leaseset(&dest_key).await.map(|(_, v)| v),
        Some(ls2.clone()),
        "NDB-02: a directly received unsolicited LeaseSet is stored"
    );

    // A requested store that arrives through a tunnel is the answer to a lookup
    // this router sent, so it reaches the store gate instead of being dropped
    // by the path rule.
    let _ = ctx.begin_lease_set_request(dest_key, None);
    handle_database_store(
        &netdb,
        &floodfill,
        &stats,
        &ctx,
        &peer,
        &ls_msg(dest_key),
        0,
        0,
        MessageOrigin::ExploratoryTunnel,
    )
    .await;
    assert_eq!(
        dropped_through_tunnels(),
        1,
        "the requested answer must not hit the tunnel gate"
    );
    assert_eq!(
        stats.ls_store_stored.load(Ordering::Relaxed)
            + stats.ls_store_drop_rejected.load(Ordering::Relaxed)
            + stats.ls_store_unchanged.load(Ordering::Relaxed),
        2,
        "the requested answer reaches the store gate (stored, unchanged or rejected)"
    );

    // This is the path a publisher actually uses: the store rides as a clove of
    // a direct router garlic. The delivery origin travels with the clove, so a
    // direct garlic does not count as a tunnel, and choosing a key with no
    // pending lookup keeps the tunnel rule observable.
    let other_key = [0x62u8; 32];
    let static_sk = x25519_dalek::StaticSecret::random();
    let static_pk = x25519_dalek::PublicKey::from(&static_sk);
    let exp_secs = (now_secs + 60) as u32;
    let store = ls_msg(other_key);
    let wrapped = i2p_i2np::garlic::wrap_router_garlic(
        static_pk.as_bytes(),
        I2npMessageType::DatabaseStore as u8,
        0x1234_0001,
        exp_secs,
        &store.payload,
        &mut rand::rng(),
    );
    let garlic = I2npMessage {
        msg_type: I2npMessageType::Garlic,
        payload: wrapped,
    };
    let tunnels = TunnelManager::new();
    handle_router_garlic(
        &ctx,
        &netdb,
        &tunnels,
        &floodfill,
        &stats,
        &peer,
        &garlic,
        0x77,
        (exp_secs as u64) * 1000,
        &static_sk,
        MessageOrigin::DirectPeer(peer),
    )
    .await;
    assert_eq!(
        dropped_through_tunnels(),
        1,
        "a direct router garlic clove is not a tunnel store"
    );

    // The same clove arriving through one of this router's own tunnels is
    // dropped.
    handle_router_garlic(
        &ctx,
        &netdb,
        &tunnels,
        &floodfill,
        &stats,
        &peer,
        &garlic,
        0x78,
        (exp_secs as u64) * 1000,
        &static_sk,
        MessageOrigin::ExploratoryTunnel,
    )
    .await;
    assert_eq!(
        dropped_through_tunnels(),
        2,
        "a tunnelled router garlic clove follows the tunnel rule"
    );
}

/// A destination `Garlic` is read only by the destination that owns the inbound
/// tunnel through which it arrived. A direct transport peer, this router's own
/// exploratory tunnel or another client's pool must not even attempt the
/// Diffie-Hellman exchange, because that probe is how a remote peer learned which
/// services this router hosts, and whether two of them share a host, while every
/// junk garlic cost one X25519 operation per hosted destination.
#[tokio::test]
async fn a_destination_garlic_is_read_only_by_its_own_pool() {
    use i2p_client::destination::DestinationContext;
    use i2p_core::destination::LocalDestination;
    use i2p_core::ls2::Lease2;
    use i2p_crypto::ratchet_payload::PayloadBlock;
    use i2p_i2np::garlic::{build_ecies_clove_body, EciesDelivery};

    let now = crate::dest::now_secs();
    let netdb = NetDb::new();

    // The scene is set with a hosted service, Bob, and a remote destination,
    // Alice, that dials it with a `DataMessage`.
    let mut bob = DestinationContext::new(LocalDestination::generate());
    let bob_hash = *bob.ident_hash();
    assert!(bob.update_our_leases(&[Lease2::new([0x99u8; 32], 1, (now + 600) as u32)], now));
    let bob_ls2 = bob.publish_lease_set(now).unwrap().unwrap();
    let mut alice = DestinationContext::new(LocalDestination::generate());
    let alice_hash = *alice.ident_hash();
    assert!(alice.update_our_leases(&[Lease2::new([0x66u8; 32], 2, (now + 600) as u32)], now));
    alice.publish_lease_set(now).unwrap().unwrap();
    alice.update_remote_leaseset(&bob_ls2, now).unwrap();
    let clove = PayloadBlock::GarlicClove(build_ecies_clove_body(
        &EciesDelivery::Local,
        I2npMessageType::DataMessage as u8,
        42,
        (now + 60) as u32,
        b"probe",
    ));
    let plan = alice.plan_outgoing(&bob_hash, &[clove], now).unwrap();

    let registry = crate::dest::DestinationRegistry::new();
    registry.add(
        bob_hash,
        crate::dest::HostedDestination {
            name: None,
            ctx: Arc::new(tokio::sync::Mutex::new(bob)),
            streaming: None,
            app: None,
            datagram: None,
            i2cp_out: None,
            publish_leaseset: false,
        },
    );
    let (app_tx, mut app_rx) = tokio::sync::mpsc::channel(crate::dest::APP_INBOX_DEPTH);

    let ctx = make_context();
    let tunnels = TunnelManager::new();
    let floodfill = i2p_netdb::floodfill::FloodfillDb::new(netdb.clone());
    let stats = FloodfillStats::default();
    let static_sk = x25519_dalek::StaticSecret::random();
    let bytes = I2npMessage {
        msg_type: I2npMessageType::Garlic,
        payload: plan.garlic_payload,
    }
    .encode_full(0x4242, i2p_i2np::msg::now_ms() + 60_000)
    .to_vec();

    for origin in [
        MessageOrigin::DirectPeer([0x11u8; 32]),
        MessageOrigin::ExploratoryTunnel,
        // Another client's pool delivers the garlic, even though Bob is hosted
        // on this router.
        MessageOrigin::ClientTunnel([0x12u8; 32]),
    ] {
        dispatch_local_i2np(
            &tunnels,
            &netdb,
            &floodfill,
            &stats,
            &ctx,
            &bytes,
            origin,
            None,
            &static_sk,
            &registry,
            Some(&app_tx),
        )
        .await;
        assert!(
            app_rx.try_recv().is_err(),
            "{origin:?} must not reach the hosted destination"
        );
        assert!(
            netdb.get_leaseset(&alice_hash).await.is_none(),
            "{origin:?} must not let the destination decrypt the clove"
        );
    }

    // As a positive control, Bob's own pool delivers the same garlic.
    dispatch_local_i2np(
        &tunnels,
        &netdb,
        &floodfill,
        &stats,
        &ctx,
        &bytes,
        MessageOrigin::ClientTunnel(bob_hash),
        None,
        &static_sk,
        &registry,
        Some(&app_tx),
    )
    .await;
    let delivered = app_rx
        .try_recv()
        .expect("Bob's own pool delivers the clove");
    assert_eq!(delivered.local_dest, bob_hash);
    assert_eq!(delivered.msg_id, 42);
    assert_eq!(delivered.payload, b"probe");
}

/// A lease set that arrived through one of this router's own tunnels, as the answer
/// to a lookup it sent, is stored as **privately received**, so a floodfill answer
/// never returns it; the same bytes arriving directly from the network are stored
/// as published, following the rule that a store is published when it has no
/// transport origin.
#[tokio::test]
async fn a_tunnelled_store_is_stored_as_privately_received() {
    let netdb = NetDb::new();
    let floodfill = i2p_netdb::floodfill::FloodfillDb::new(netdb.clone());
    floodfill
        .set_config(i2p_netdb::floodfill::FloodfillConfig {
            enabled: true,
            ..Default::default()
        })
        .await;
    let stats = FloodfillStats::default();
    let ctx = make_context();
    let peer = [0x46u8; 32];
    let exp = i2p_i2np::msg::now_ms() + 60_000;

    let signing = i2p_core::ed25519_dalek::SigningKey::generate(&mut rand::rng());
    let identity =
        IdentityEx::new_ed25519_x25519(&[0x64u8; 32], &signing.verifying_key().to_bytes());
    let dest = *identity.ident_hash();
    let now_secs = (i2p_i2np::msg::now_ms() / 1000) as u32;
    let ls2 = i2p_core::ls2::build_signed_ls2(
        &identity,
        &signing,
        now_secs,
        600,
        &[i2p_core::ls2::Lease2::new([0xACu8; 32], 9, now_secs + 500)],
        &[],
        &[],
    )
    .expect("build LS2");
    let store = I2npMessage {
        msg_type: I2npMessageType::DatabaseStore,
        payload: DatabaseStore {
            key: dest,
            store_type: i2p_i2np::msg::STORE_TYPE_STANDARD_LEASESET2,
            value: ls2.clone(),
            ..Default::default()
        }
        .encode(),
    };

    // The answer to this router's lookup arrives through its own tunnel.
    let _ = ctx.begin_lease_set_request(dest, None);
    handle_database_store(
        &netdb,
        &floodfill,
        &stats,
        &ctx,
        &peer,
        &store,
        1,
        exp,
        MessageOrigin::ExploratoryTunnel,
    )
    .await;
    assert!(netdb.get_leaseset(&dest).await.is_some(), "usable locally");
    assert!(
        !netdb.leaseset_is_published(&dest).await,
        "a tunnelled store must not answer an external lookup"
    );
    assert!(netdb.get_published_leaseset(&dest).await.is_none());

    // The same bytes pushed directly from the network are stored as published.
    handle_database_store(
        &netdb,
        &floodfill,
        &stats,
        &ctx,
        &peer,
        &store,
        2,
        exp,
        MessageOrigin::DirectPeer(peer),
    )
    .await;
    assert!(netdb.leaseset_is_published(&dest).await);
    assert!(netdb.get_published_leaseset(&dest).await.is_some());
}

/// A `DatabaseStore` that came out of one of this router's own tunnels has already
/// crossed the boundary its `reply_token` names; answering it would send a
/// `DeliveryStatus` from the router's own address to whoever the sender named as
/// `reply_ident`, which is exactly the host-to-service link the tunnel was meant to
/// hide.
#[tokio::test]
async fn a_tunnelled_database_store_does_not_answer_its_reply_token() {
    let netdb = NetDb::new();
    let floodfill = i2p_netdb::floodfill::FloodfillDb::new(netdb.clone());
    let stats = FloodfillStats::default();
    let ctx = make_context();
    let peer = [0x55u8; 32];
    // A live session is installed so that a send the handler does attempt would
    // succeed and land in `rx`, since `send_to_ident` falls back to the
    // transport source when `reply_ident` is zero.
    let (tx, mut rx) = mpsc::channel(8);
    let _ = ctx.register_session(peer, tx).await;

    let store = |token: u32| I2npMessage {
        msg_type: I2npMessageType::DatabaseStore,
        payload: DatabaseStore {
            key: [0x5Bu8; 32],
            store_type: i2p_i2np::msg::STORE_TYPE_STANDARD_LEASESET2,
            value: vec![0u8; 32],
            reply_token: token,
            ..Default::default()
        }
        .encode(),
    };
    let exp = i2p_i2np::msg::now_ms() + 60_000;

    // For a direct peer the token is confirmed with a spec-compliant 12-byte
    // `DeliveryStatus`, `[msg_id:4][timestamp_ms:8]`, defines it.
    handle_database_store(
        &netdb,
        &floodfill,
        &stats,
        &ctx,
        &peer,
        &store(0xABCD),
        1,
        exp,
        MessageOrigin::DirectPeer(peer),
    )
    .await;
    let out = rx
        .try_recv()
        .expect("a directly received store is confirmed with a DeliveryStatus");
    let out_msg = match &out {
        I2npOutbound::Auto(m) | I2npOutbound::Forced { msg: m, .. } => m,
    };
    assert_eq!(out_msg.msg_type, I2npMessageType::DeliveryStatus);
    assert_eq!(
        out_msg.payload.len(),
        i2p_i2np::msg::DeliveryStatusMsg::WIRE_SIZE,
        "STD-01: DeliveryStatus payload must be exactly 12 bytes (Java I2P / i2pd)"
    );
    let decoded = i2p_i2np::msg::DeliveryStatusMsg::decode(&out_msg.payload)
        .expect("DeliveryStatus payload decodes");
    assert_eq!(decoded.msg_id, 0xABCD);
    assert!(decoded.timestamp_ms > 0);
    assert_eq!(stats.delivery_statuses_sent.load(Ordering::Relaxed), 1);

    // For this router's own client tunnel and exploratory tunnel the token is
    // spent without a reply.
    for origin in [
        MessageOrigin::ClientTunnel([0x77u8; 32]),
        MessageOrigin::ExploratoryTunnel,
    ] {
        handle_database_store(
            &netdb,
            &floodfill,
            &stats,
            &ctx,
            &peer,
            &store(0xABCE),
            2,
            exp,
            origin,
        )
        .await;
        assert!(
            rx.try_recv().is_err(),
            "{origin:?}: a tunnelled store must not be confirmed"
        );
    }
    assert_eq!(
        stats.delivery_statuses_sent.load(Ordering::Relaxed),
        1,
        "no DeliveryStatus may leave for a store that came out of a tunnel"
    );
}

/// A `RouterInfo` store that arrives from a client tunnel is dropped, because a
/// client destination publishes lease sets and never RouterInfos. This router's own
/// exploratory tunnel and a direct peer keep the usual admission behaviour, which
/// does not look at the source of the store.
#[tokio::test]
async fn a_router_info_store_from_a_client_tunnel_is_dropped() {
    let netdb = NetDb::new();
    let floodfill = i2p_netdb::floodfill::FloodfillDb::new(netdb.clone());
    let stats = FloodfillStats::default();
    let ctx = make_context();
    let peer = [0x56u8; 32];
    let keys = RouterKeys::generate();
    let ri = valid_store_ri(&keys, i2p_i2np::msg::now_ms());
    let hash = *ri.identity.ident_hash();
    let store = store_msg(&ri);
    let exp = i2p_i2np::msg::now_ms() + 60_000;

    handle_database_store(
        &netdb,
        &floodfill,
        &stats,
        &ctx,
        &peer,
        &store,
        1,
        exp,
        MessageOrigin::ClientTunnel([0x77u8; 32]),
    )
    .await;
    assert!(
        netdb.get(&hash).await.is_none(),
        "RouterInfo from a client tunnel must not be stored"
    );
    assert_eq!(
        stats.ri_store_drop_client_tunnel.load(Ordering::Relaxed),
        1
    );

    handle_database_store(
        &netdb,
        &floodfill,
        &stats,
        &ctx,
        &peer,
        &store,
        2,
        exp,
        MessageOrigin::ExploratoryTunnel,
    )
    .await;
    assert!(
        netdb.get(&hash).await.is_some(),
        "an exploratory-tunnel store keeps the i2pd semantics"
    );
}

/// The RouterInfo admission rule: records without valid addresses, version or
/// netId, or dated in the future, are rejected, while a newer invalid update
/// erases the stored entry.
#[tokio::test]
async fn dbr_admission_gates() {
    let netdb = NetDb::new();
    let floodfill = i2p_netdb::floodfill::FloodfillDb::new(netdb.clone());
    let stats = FloodfillStats::default();
    let ctx = make_context();
    let now = i2p_i2np::msg::now_ms();
    let peer = [0u8; 32];

    // A valid RouterInfo is stored.
    let k1 = RouterKeys::generate();
    let ri1 = valid_store_ri(&k1, now - 60_000);
    handle_database_store(
        &netdb,
        &floodfill,
        &stats,
        &ctx,
        &peer,
        &store_msg(&ri1),
        0,
        0,
        DIRECT,
    )
    .await;
    assert_eq!(netdb.count().await, 1);

    // A RouterInfo with netId missing is rejected and becomes unreachable.
    let k2 = RouterKeys::generate();
    let mut ri2 = valid_store_ri(&k2, now - 60_000);
    ri2.properties.remove("netId");
    let ri2 = resign(ri2, &k2);
    handle_database_store(
        &netdb,
        &floodfill,
        &stats,
        &ctx,
        &peer,
        &store_msg(&ri2),
        0,
        0,
        DIRECT,
    )
    .await;
    assert_eq!(netdb.count().await, 1, "netId-less RI rejected");

    // A RouterInfo dated more than 2 min into the future is rejected.
    let k3 = RouterKeys::generate();
    let ri3 = valid_store_ri(&k3, now + 10 * 60 * 1000);
    handle_database_store(
        &netdb,
        &floodfill,
        &stats,
        &ctx,
        &peer,
        &store_msg(&ri3),
        0,
        0,
        DIRECT,
    )
    .await;
    assert_eq!(netdb.count().await, 1, "future RI rejected");

    // A RouterInfo with no addresses is rejected at the valid-addresses gate.
    let k4 = RouterKeys::generate();
    let mut ri4 = valid_store_ri(&k4, now - 60_000);
    ri4.addresses.clear();
    let ri4 = resign(ri4, &k4);
    handle_database_store(
        &netdb,
        &floodfill,
        &stats,
        &ctx,
        &peer,
        &store_msg(&ri4),
        0,
        0,
        DIRECT,
    )
    .await;
    assert_eq!(netdb.count().await, 1, "address-less RI rejected");

    // A newer invalid update erases the entry that was stored before it.
    let mut ri1_newer = valid_store_ri(&k1, now - 30_000);
    ri1_newer.properties.remove("netId");
    let ri1_newer = resign(ri1_newer, &k1);
    handle_database_store(
        &netdb,
        &floodfill,
        &stats,
        &ctx,
        &peer,
        &store_msg(&ri1_newer),
        0,
        0,
        DIRECT,
    )
    .await;
    assert_eq!(netdb.count().await, 0, "invalid update erased the entry");
}

/// A store credits the sender's lookup EWMA only when the payload has validated
/// **and** answers a lookup this router has outstanding. An unsolicited floodfill
/// push is no evidence of lookup service, and the old unconditional credit, granted
/// before the signature and admission gates, lifted the score of every peer that
/// merely flooded us.
#[tokio::test]
async fn lookup_credit_requires_a_validated_answer_to_our_request() {
    let netdb = NetDb::new();
    let floodfill = i2p_netdb::floodfill::FloodfillDb::new(netdb.clone());
    let stats = FloodfillStats::default();
    let ctx = make_context();
    let now = i2p_i2np::msg::now_ms();
    let pusher = [0x91u8; 32];

    // A store that is unsolicited yet valid is stored and never credited.
    let k1 = RouterKeys::generate();
    let ri1 = valid_store_ri(&k1, now - 60_000);
    handle_database_store(
        &netdb,
        &floodfill,
        &stats,
        &ctx,
        &pusher,
        &store_msg(&ri1),
        0,
        0,
        DIRECT,
    )
    .await;
    assert_eq!(netdb.count().await, 1);
    assert!(
        ctx.profiles().lookup_score(&pusher).await.is_none(),
        "an unsolicited store must not credit the lookup EWMA"
    );

    // An outstanding request for a *different* key does not turn the push into
    // an answer.
    let k2 = RouterKeys::generate();
    let ri2 = valid_store_ri(&k2, now - 60_000);
    assert!(ctx.begin_router_request([0x5Au8; 32]));
    handle_database_store(
        &netdb,
        &floodfill,
        &stats,
        &ctx,
        &pusher,
        &store_msg(&ri2),
        0,
        0,
        DIRECT,
    )
    .await;
    assert_eq!(netdb.count().await, 2);
    assert!(
        ctx.profiles().lookup_score(&pusher).await.is_none(),
        "a store for an unrelated key must not credit the lookup EWMA"
    );

    // The answer to this router's own request, validated and matching the
    // pending key, earns the credit.
    let answerer = [0x92u8; 32];
    let k3 = RouterKeys::generate();
    let ri3 = valid_store_ri(&k3, now - 60_000);
    let key3 = *ri3.identity.ident_hash();
    assert!(ctx.begin_router_request(key3));
    handle_database_store(
        &netdb,
        &floodfill,
        &stats,
        &ctx,
        &answerer,
        &store_msg(&ri3),
        0,
        0,
        DIRECT,
    )
    .await;
    assert!(
        ctx.profiles().lookup_score(&answerer).await.is_some(),
        "a validated answer to our lookup must be credited"
    );
    assert!(
        !ctx.router_request_pending(&key3),
        "the answer completes the request"
    );

    // A store that was requested but rejected by the admission gates leaves
    // nothing to credit.
    let liar = [0x93u8; 32];
    let k4 = RouterKeys::generate();
    let mut ri4 = valid_store_ri(&k4, now - 60_000);
    ri4.properties.remove("netId");
    let ri4 = resign(ri4, &k4);
    let key4 = *ri4.identity.ident_hash();
    assert!(ctx.begin_router_request(key4));
    handle_database_store(
        &netdb,
        &floodfill,
        &stats,
        &ctx,
        &liar,
        &store_msg(&ri4),
        0,
        0,
        DIRECT,
    )
    .await;
    assert!(
        ctx.profiles().lookup_score(&liar).await.is_none(),
        "a payload rejected by validation must not be credited"
    );
}

/// The SessionConfirmed seal is the handshake's single signature check, so the
/// router stores the verified RouterInfo without running `verify_signature` a
/// second time. The old code checked every RouterInfo in this hook, doubling the
/// Ed25519 work per handshake.
#[tokio::test]
async fn a_sealed_peer_router_info_is_not_verified_again() {
    use i2p_core::router_info::signature_verifications;

    let netdb = NetDb::new();
    let hooks = make_hooks(make_context(), &netdb);
    let peer_keys = RouterKeys::generate();
    let ri = valid_store_ri(&peer_keys, i2p_i2np::msg::now_ms());
    let peer_key = *ri.identity.ident_hash();
    let ts = ri.timestamp;
    let sealed = ri.verify_seal().expect("the fixture must verify");

    // The counter is process-wide and other tests verify their fixtures in
    // parallel, so the batch is made large enough that their noise stays far
    // below the per-store ratio this test asserts; a hook that re-verified
    // would add one check for every store.
    const STORES: u64 = 4_096;
    let before = signature_verifications();
    for _ in 0..STORES {
        hooks.on_peer_router_info(peer_key, &sealed, false);
    }
    wait_stored_timestamp(&netdb, &peer_key, ts).await;
    // The remaining worker tasks are allowed to drain before the counter is
    // read.
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let verified = signature_verifications() - before;
    assert!(
        verified * 4 < STORES,
        "the hook must not re-verify the handshake signature \
         ({verified} checks for {STORES} stores)"
    );
}

/// The freshness gate is unchanged, so a sealed but older RouterInfo does not
/// replace the stored newer copy, while a newer seal does replace it.
#[tokio::test]
async fn a_stale_sealed_router_info_does_not_replace_a_newer_copy() {
    let netdb = NetDb::new();
    let hooks = make_hooks(make_context(), &netdb);
    let peer_keys = RouterKeys::generate();
    let now = i2p_i2np::msg::now_ms();
    let peer_key = *valid_store_ri(&peer_keys, now).identity.ident_hash();
    let older = now - 120_000;
    let newer = now - 60_000;

    let seal_at = |ts: u64| {
        valid_store_ri(&peer_keys, ts)
            .verify_seal()
            .expect("fixture must verify")
    };

    hooks.on_peer_router_info(peer_key, &seal_at(older), false);
    wait_stored_timestamp(&netdb, &peer_key, older).await;

    hooks.on_peer_router_info(peer_key, &seal_at(newer), false);
    wait_stored_timestamp(&netdb, &peer_key, newer).await;

    // Replaying the stale copy leaves the stored newer version in place.
    hooks.on_peer_router_info(peer_key, &seal_at(older), false);
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert_eq!(
        netdb.get(&peer_key).await.unwrap().timestamp,
        newer,
        "a stale sealed RouterInfo must not replace a newer copy"
    );
}

/// Entries loaded from the local snapshot were not verified by this process, since
/// `NetDb::load_from` fills the store directly. A `DatabaseStore` that repeats
/// those bytes still passes through the prescribed signature check, because the
/// snapshot is not a seal, and an update with a modified signature is therefore
/// refused.
#[tokio::test]
async fn a_database_store_after_the_local_snapshot_is_still_verified() {
    let netdb = NetDb::new();
    let floodfill = i2p_netdb::floodfill::FloodfillDb::new(netdb.clone());
    let stats = FloodfillStats::default();
    let ctx = make_context();
    let peer = [0u8; 32];
    let keys = RouterKeys::generate();
    let now = i2p_i2np::msg::now_ms();
    let ri = valid_store_ri(&keys, now - 60_000);
    let pk = *ri.identity.ident_hash();
    // The local entry was sealed when it was stored, and an on-disk snapshot is
    // re-verified on load yet a later `DatabaseStore` carrying a modified signature
    // must still be refused.
    netdb.insert(crate::test_support::seal(ri.clone())).await;

    let mut tampered = valid_store_ri(&keys, now - 30_000);
    let n = tampered.signature.len();
    tampered.signature[n - 1] ^= 0xFF;
    handle_database_store(
        &netdb,
        &floodfill,
        &stats,
        &ctx,
        &peer,
        &store_msg(&tampered),
        0,
        0,
        DIRECT,
    )
    .await;
    assert_eq!(
        netdb.get(&pk).await.unwrap().timestamp,
        ri.timestamp,
        "a newer copy with a broken signature must be refused"
    );
    assert_eq!(stats.ri_stored.load(Ordering::Relaxed), 0);

    // The exact same bytes are accepted, since the store is not newer than the
    // entry.
    handle_database_store(
        &netdb,
        &floodfill,
        &stats,
        &ctx,
        &peer,
        &store_msg(&ri),
        0,
        0,
        DIRECT,
    )
    .await;
    assert_eq!(
        netdb.get(&pk).await.unwrap().timestamp,
        ri.timestamp
    );
}

/// The SessionConfirmed gate must reject exactly what the NetDB would refuse, so
/// that no session can outlive a RouterInfo the database has turned away.
#[tokio::test]
async fn session_confirmed_admission_follows_the_netdb_gates() {
    let netdb = NetDb::new();
    let hooks = make_hooks(make_context(), &netdb);
    let keys = RouterKeys::generate();
    let now = i2p_i2np::msg::now_ms();

    let valid = valid_store_ri(&keys, now)
        .verify_seal()
        .expect("fixture must verify");
    assert!(
        hooks.admit_peer_router_info(&valid).await,
        "a valid RouterInfo must be admitted"
    );
    assert!(
        netdb
            .get(valid.get().identity.ident_hash())
            .await
            .is_some()
    );

    let mut foreign = valid_store_ri(&keys, now);
    foreign.properties.insert("netId".into(), "1".into());
    let foreign = resign(foreign, &keys)
        .verify_seal()
        .expect("resigned fixture must verify");
    assert!(
        !hooks.admit_peer_router_info(&foreign).await,
        "a RouterInfo for another network must be refused"
    );
}

/// An attacker who copies the victim's encryption public key into its own validly
/// signed identity must not take over anything by which the victim is identified,
/// neither its transport session, nor its NetDB entry, nor its profile.
#[tokio::test]
async fn a_copied_encryption_key_does_not_take_over_the_victim() {
    let ctx = make_context();
    let netdb = NetDb::new();
    let profiles = ctx.profiles().clone();

    let victim_signing = i2p_core::ed25519_dalek::SigningKey::generate(&mut rand::rng());
    let victim_identity = IdentityEx::new_ed25519_x25519(
        &[0x91u8; 32],
        &victim_signing.verifying_key().to_bytes(),
    );
    let attacker_signing =
        i2p_core::ed25519_dalek::SigningKey::generate(&mut rand::rng());
    // The same encryption key under a different signing key is a different
    // identity.
    let attacker_identity = IdentityEx::new_ed25519_x25519(
        &[0x91u8; 32],
        &attacker_signing.verifying_key().to_bytes(),
    );
    assert_eq!(
        victim_identity.public_key(),
        attacker_identity.public_key(),
        "the fixture must copy the victim's encryption key"
    );
    let victim_hash = *victim_identity.ident_hash();
    let attacker_hash = *attacker_identity.ident_hash();
    assert_ne!(victim_hash, attacker_hash);

    let ri_for = |identity: IdentityEx, ts: u64, signing: &i2p_core::ed25519_dalek::SigningKey| {
        let mut ri = RouterInfo::with_ssu2(
            identity,
            "1.2.3.4".into(),
            23456,
            i2p_core::i2p_base64::encode([5u8; 32]),
            i2p_core::i2p_base64::encode([6u8; 32]),
            String::new(),
        );
        ri.properties.insert("netId".into(), "2".into());
        ri.properties
            .insert("router.version".into(), "0.9.67".into());
        ri.timestamp = ts;
        let canon = ri.canonical_bytes_without_sig();
        ri.signature = i2p_crypto::sign::sign_bytes(signing, &canon);
        ri
    };

    // (b) Both entries are stored independently, so inserting the attacker
    // neither hides nor blocks updates of the victim.
    let now = i2p_i2np::msg::now_ms();
    netdb.insert(crate::test_support::seal(ri_for(victim_identity.clone(), now - 60_000, &victim_signing)))
        .await;
    netdb.insert(crate::test_support::seal(ri_for(attacker_identity.clone(), now - 30_000, &attacker_signing)))
        .await;
    assert_eq!(
        netdb.get(&victim_hash).await.expect("victim entry").timestamp,
        now - 60_000
    );
    netdb.insert(crate::test_support::seal(ri_for(victim_identity, now - 10_000, &victim_signing)))
        .await;
    assert_eq!(
        netdb.get(&victim_hash).await.expect("victim entry").timestamp,
        now - 10_000,
        "the victim's own newer RouterInfo must replace its old copy"
    );

    // (a) A session for the attacker leaves the victim's route alone.
    let (victim_tx, _victim_rx) = mpsc::channel(4);
    ctx.register_session(victim_hash, victim_tx).await;
    let (attacker_tx, _attacker_rx) = mpsc::channel(4);
    ctx.register_session(attacker_hash, attacker_tx).await;
    assert!(ctx.has_session(&victim_hash).await);
    assert!(ctx.has_session(&attacker_hash).await);
    assert_eq!(ctx.session_count().await, 2);

    // (c) A penalty recorded for the attacker does not touch the victim.
    profiles.mark_duplicated(&attacker_hash).await;
    profiles.set_unreachable(&attacker_hash, true).await;
    assert!(profiles.is_duplicated(&attacker_hash).await);
    assert!(profiles.is_unreachable(&attacker_hash).await);
    assert!(!profiles.is_duplicated(&victim_hash).await);
    assert!(!profiles.is_unreachable(&victim_hash).await);
    assert!(profiles.is_bad(&attacker_hash).await);
    assert!(!profiles.is_bad(&victim_hash).await);
}

/// Database search reply handling: a reply that answers no outstanding request
/// is ignored, while a reply that does answer one causes the discovered hashes
/// to be requested, never including this router's own hash.
#[tokio::test]
async fn dsr_requires_outstanding_request_and_skips_self() {
    let netdb = NetDb::new();
    let ctx = make_context();
    let tunnels = TunnelManager::new();
    let peer_key = [0x77u8; 32];
    let key = [0x11u8; 32];
    let target = [0x22u8; 32];
    let own = *ctx.identity().ident_hash();

    let dsr = |key: [u8; 32], peers: Vec<[u8; 32]>| I2npMessage {
        msg_type: I2npMessageType::DatabaseSearchReply,
        payload: DatabaseSearchReply {
            key,
            peers,
            from: [0u8; 32],
        }
        .encode(),
    };

    // An unsolicited reply is ignored in its entirety.
    handle_database_search_reply(
        &netdb,
        &ctx,
        &tunnels,
        &peer_key,
        &dsr(key, vec![target]),
        MessageOrigin::DirectPeer(peer_key),
    )
    .await;
    assert_eq!(ctx.router_request_attempts(&target), 0);

    // When a request for the reply key is outstanding, the target is requested
    // exactly once, and this router's own hash is never among the requests.
    ctx.begin_router_request(key);
    handle_database_search_reply(
        &netdb,
        &ctx,
        &tunnels,
        &peer_key,
        &dsr(key, vec![target, own]),
        MessageOrigin::DirectPeer(peer_key),
    )
    .await;
    assert_eq!(ctx.router_request_attempts(&target), 1);
    assert_eq!(ctx.router_request_attempts(&own), 0);
    assert!(
        ctx.router_request_pending(&key),
        "the reply key request stays pending"
    );

    // A replay that falls inside the cache window does not trigger another
    // request.
    handle_database_search_reply(
        &netdb,
        &ctx,
        &tunnels,
        &peer_key,
        &dsr(key, vec![target]),
        MessageOrigin::DirectPeer(peer_key),
    )
    .await;
    assert_eq!(ctx.router_request_attempts(&target), 1);
}

/// Inserts `n` floodfill RouterInfos with distinct keys into the NetDB.
async fn insert_floodfills(netdb: &NetDb, n: usize) {
    for _ in 0..n {
        let keys = RouterKeys::generate();
        let mut ri = valid_store_ri(&keys, i2p_i2np::msg::now_ms());
        ri.properties.insert("caps".into(), "f".into());
        let ri = resign(ri, &keys);
        netdb.insert(crate::test_support::seal(ri)).await;
    }
}

/// The lease-set walk driven by `DatabaseSearchReply`: an initial burst of 3
/// requests, then one hop per reply, up to `LS_MAX_FLOODFILLS`, after which the
/// request is completed and the record dropped. Sends fail in the test context
/// because there are no sessions or tunnels, but a floodfill that was picked
/// still counts as tried.
#[tokio::test]
async fn dsr_walks_lease_set_lookup_over_floodfills() {
    let netdb = NetDb::new();
    let ctx = make_context();
    let tunnels = TunnelManager::new();
    let peer_key = [0x77u8; 32];
    let key = [0x11u8; 32];
    // More floodfills are inserted than the walk cap allows, so that the cap
    // rather than the fixture bounds the walk.
    insert_floodfills(&netdb, crate::context::LS_MAX_FLOODFILLS + 2).await;

    let dsr = I2npMessage {
        msg_type: I2npMessageType::DatabaseSearchReply,
        payload: DatabaseSearchReply {
            key,
            peers: vec![],
            from: [0u8; 32],
        }
        .encode(),
    };

    ctx.begin_lease_set_request(key, None);
    assert_eq!(ctx.router_request_kind(&key), Some(RequestKind::LeaseSet));
    handle_database_search_reply(
        &netdb,
        &ctx,
        &tunnels,
        &peer_key,
        &dsr,
        MessageOrigin::ExploratoryTunnel,
    )
    .await;
    assert_eq!(
        ctx.lease_set_lookup_excluded(&key).len(),
        3,
        "initial burst"
    );

    for expected in 4..=crate::context::LS_MAX_FLOODFILLS {
        handle_database_search_reply(
            &netdb,
            &ctx,
            &tunnels,
            &peer_key,
            &dsr,
            MessageOrigin::ExploratoryTunnel,
        )
        .await;
        assert_eq!(ctx.lease_set_lookup_excluded(&key).len(), expected);
    }

    // Past `LS_MAX_FLOODFILLS` the walk ends and the pending record is dropped,
    // leaving the lookup not found once the floodfill cap is reached.
    handle_database_search_reply(
        &netdb,
        &ctx,
        &tunnels,
        &peer_key,
        &dsr,
        MessageOrigin::ExploratoryTunnel,
    )
    .await;
    assert!(ctx.lease_set_lookup_excluded(&key).is_empty());
    assert!(!ctx.router_request_pending(&key));
}

/// A lease-set walk advances only on a reply from a floodfill it has asked, and
/// only once per floodfill. A peer that merely knew the key used to drive the walk
/// through all twelve floodfills, every hop naming this router to a stranger, and
/// could claim answers in the name of the floodfill that was actually asked.
#[tokio::test]
async fn only_an_asked_floodfill_can_advance_the_lease_set_walk() {
    let netdb = NetDb::new();
    let ctx = make_context();
    let tunnels = TunnelManager::new();
    let key = [0x31u8; 32];
    insert_floodfills(&netdb, 6).await;

    // The scene holds the floodfill the walk asks and a stranger with a NetDB
    // entry of its own, so that the stranger's transport key resolves to its
    // identity hash.
    let floodfill_ri = {
        let keys = RouterKeys::generate();
        let mut ri = valid_store_ri(&keys, i2p_i2np::msg::now_ms());
        ri.properties.insert("caps".into(), "f".into());
        resign(ri, &keys)
    };
    let asked_hash = *floodfill_ri.identity.ident_hash();
    let asked_pk = asked_hash;
    netdb.insert(crate::test_support::seal(floodfill_ri)).await;
    let stranger_ri = {
        // A plain router has no floodfill capabilities, so the walk can never
        // pick it and its reply is exactly the "peer that merely knows the key"
        // case.
        let keys = RouterKeys::generate();
        valid_store_ri(&keys, i2p_i2np::msg::now_ms())
    };
    let stranger_hash = *stranger_ri.identity.ident_hash();
    let stranger_pk = stranger_hash;
    netdb.insert(crate::test_support::seal(stranger_ri)).await;

    let reply = |from: [u8; 32]| I2npMessage {
        msg_type: I2npMessageType::DatabaseSearchReply,
        payload: DatabaseSearchReply {
            key,
            peers: vec![],
            from,
        }
        .encode(),
    };
    let asked = || ctx.lease_set_lookup_excluded(&key).len();

    // The setup mirrors the send path: the walk exists and the step that asked
    // `asked_hash` reserved it before its request left, so the next step can
    // never pick the same floodfill again, which is what makes the duplicate
    // check below meaningful.
    let route = crate::context::LookupRoute::Router;
    let now = i2p_i2np::msg::now_ms();
    ctx.begin_lease_set_request(key, None);
    ctx.lease_set_lookup_step(&key, route, now, true, false);
    ctx.lease_set_lookup_reserve(&key, route, &[asked_hash], now);
    ctx.note_lease_set_step_asked(&key, &[asked_hash]);

    // The reply from the floodfill that was asked drives the walk by one hop.
    handle_database_search_reply(
        &netdb,
        &ctx,
        &tunnels,
        &asked_pk,
        &reply(asked_hash),
        MessageOrigin::DirectPeer(asked_pk),
    )
    .await;
    let after_first_hop = asked();
    assert_eq!(
        after_first_hop,
        2,
        "the asked floodfill plus the one hop it triggered"
    );

    // A duplicate reply from the same floodfill does not advance it twice.
    handle_database_search_reply(
        &netdb,
        &ctx,
        &tunnels,
        &asked_pk,
        &reply(asked_hash),
        MessageOrigin::DirectPeer(asked_pk),
    )
    .await;
    assert_eq!(asked(), after_first_hop);

    // A floodfill the walk never asked cannot move it, however confidently it
    // replies.
    handle_database_search_reply(
        &netdb,
        &ctx,
        &tunnels,
        &stranger_pk,
        &reply(stranger_hash),
        MessageOrigin::DirectPeer(stranger_pk),
    )
    .await;
    assert_eq!(asked(), after_first_hop);

    // Nor can a peer move the walk by naming the asked floodfill as its `from`,
    // because the transport identity has to agree with the claimed sender.
    handle_database_search_reply(
        &netdb,
        &ctx,
        &tunnels,
        &stranger_pk,
        &reply(asked_hash),
        MessageOrigin::DirectPeer(stranger_pk),
    )
    .await;
    assert_eq!(asked(), after_first_hop);
}

/// A `DatabaseSearchReply` continues the walk in the routing context that opened
/// it. Since the reply carries only the key, the pool recorded by the step that
/// asked is what keeps every later hop on the paths its owner allowed, while a bare
/// `None` here silently moved the whole remaining walk onto the router's own
/// policy.
#[tokio::test]
async fn a_search_reply_continues_the_walk_in_its_client_pool() {
    let netdb = NetDb::new();
    let ctx = make_context();
    let tunnels = TunnelManager::new();
    let key = [0x11u8; 32];
    let pool = [0xC3u8; 32];
    insert_floodfills(&netdb, 4).await;
    // The continuation is a client-pool step, and such a step needs an inbound
    // tunnel of its own pool to receive the answer; without one it is deferred and
    // nothing would move.
    let now_ms = i2p_i2np::msg::now_ms();
    tunnels
        .insert_established_inbound(crate::tunnel::InboundTunnelState {
            build_id: 41,
            pool,
            gateway_ident: [0x91u8; 32],
            gateway_tunnel_id: 0x0041,
            endpoint_tunnel_id: 0x8041,
            hops: Vec::new(),
            layer_keys: Default::default(),
            created_ms: now_ms,
            promoted_ms: Some(now_ms),
            generation: crate::tunnel::next_tunnel_generation(),
            received_bytes: 0,
            received_msgs: 0,
            delivered_msgs: 0,
        })
        .await;
    ctx.begin_lease_set_request(key, Some(pool));

    let dsr = I2npMessage {
        msg_type: I2npMessageType::DatabaseSearchReply,
        payload: DatabaseSearchReply {
            key,
            peers: vec![],
            from: [0u8; 32],
        }
        .encode(),
    };
    handle_database_search_reply(
        &netdb,
        &ctx,
        &tunnels,
        &[0x77u8; 32],
        &dsr,
        MessageOrigin::ExploratoryTunnel,
    )
    .await;

    assert_eq!(
        ctx.lease_set_lookup_excluded(&key).len(),
        crate::context::LS_INITIAL_BURST,
        "the reply drove the next step of the walk"
    );
    assert_eq!(
        ctx.router_request_pool(&key),
        Some(pool),
        "the continuation must keep the pool that asked"
    );
    assert_eq!(ctx.router_request_kind(&key), Some(RequestKind::LeaseSet));
}

/// A `DatabaseSearchReply` that returns **through this router's own inbound
/// tunnel** must drive the walk exactly as a direct reply does (the reply leg). The
/// previous local-delivery arm dropped the message, so a reply never advanced the
/// lease-set walk and the walk always died in the 20 s direct-reply fallback.
#[tokio::test]
async fn local_delivery_search_reply_drives_the_lease_set_walk() {
    let netdb = NetDb::new();
    let ctx = make_context();
    let tunnels = TunnelManager::new();
    let key = [0x11u8; 32];
    insert_floodfills(&netdb, crate::context::LS_MAX_FLOODFILLS + 2).await;

    let msg = I2npMessage {
        msg_type: I2npMessageType::DatabaseSearchReply,
        payload: DatabaseSearchReply {
            key,
            peers: vec![],
            from: [0u8; 32],
        }
        .encode(),
    };

    // A stray reply that matches nothing outstanding starts no walk at all.
    handle_local_search_reply(
        &netdb,
        &ctx,
        &tunnels,
        &msg,
        MessageOrigin::ExploratoryTunnel,
    )
    .await;
    assert!(
        ctx.lease_set_lookup_excluded(&key).is_empty(),
        "an unsolicited local reply must not start a walk"
    );

    // With the lease-set request open, the reply hops the walk and the next
    // step picks three floodfills in its initial burst.
    ctx.begin_lease_set_request(key, None);
    handle_local_search_reply(
        &netdb,
        &ctx,
        &tunnels,
        &msg,
        MessageOrigin::ExploratoryTunnel,
    )
    .await;
    assert_eq!(
        ctx.lease_set_lookup_excluded(&key).len(),
        3,
        "the local-delivery reply drives the initial burst"
    );

    // Further replies keep driving later hops, one floodfill at a time.
    handle_local_search_reply(
        &netdb,
        &ctx,
        &tunnels,
        &msg,
        MessageOrigin::ExploratoryTunnel,
    )
    .await;
    assert_eq!(ctx.lease_set_lookup_excluded(&key).len(), 4);
}

/// An `LT_EXPLORATORY` lookup must be answered **exactly once**, with the
/// non-floodfill candidates, and must not fall through to the miss path, which used
/// to send a second, contradictory `DatabaseSearchReply` naming the closest
/// floodfills for the same key, the finding. The `lookups_replies_sent` counter
/// sits at the single send choke point, so it observes the number of replies a peer
/// actually receives.
#[tokio::test]
async fn exploratory_lookup_answered_exactly_once() {
    let netdb = NetDb::new();
    let floodfill = i2p_netdb::floodfill::FloodfillDb::new(netdb.clone());
    floodfill
        .set_config(i2p_netdb::floodfill::FloodfillConfig {
            enabled: true,
            ..Default::default()
        })
        .await;
    assert!(floodfill.is_floodfill().await);
    let stats = FloodfillStats::default();
    let ctx = make_context();
    let peer_key = [0x66u8; 32];
    // The counter is booked only after a successful send, so the asker needs a live
    // session; with a zero `reply_ident`, the transport source `peer_key` becomes
    // the fallback target.
    let (tx, mut rx) = mpsc::channel(8);
    let _ = ctx.register_session(peer_key, tx).await;
    // Peers are placed on both sides of the exploratory and floodfill split, so
    // a fall-through would have floodfills to hand out.
    insert_floodfills(&netdb, 4).await;
    for _ in 0..6 {
        let keys = RouterKeys::generate();
        let ri = valid_store_ri(&keys, i2p_i2np::msg::now_ms());
        netdb.insert(crate::test_support::seal(resign(ri, &keys))).await;
    }
    let key = [0x27u8; 32];
    let lookup = I2npMessage {
        msg_type: I2npMessageType::DatabaseLookup,
        payload: i2p_i2np::msg::DatabaseLookup {
            key,
            reply_ident: [0u8; 32],
            flags: 0x0C, // Flags 0x0C request an exploratory lookup.
            ..Default::default()
        }
        .encode(),
    };
    let before = stats.lookups_replies_sent.load(Ordering::Relaxed);
    handle_database_lookup(&netdb, &TunnelManager::new(), &floodfill, &stats, &ctx, &peer_key, &lookup).await;
    assert_eq!(
        stats.lookups_replies_sent.load(Ordering::Relaxed) - before,
        1,
        "an exploratory lookup must produce exactly one reply"
    );
    let mut delivered = 0;
    while rx.try_recv().is_ok() {
        delivered += 1;
    }
    assert_eq!(delivered, 1, "exactly one reply reaches the peer");
    assert_eq!(stats.lookups_dsr_sent.load(Ordering::Relaxed), 1);
    // Nothing was answered from the RouterInfo or LeaseSet stores.
    assert_eq!(stats.lookups_answered_ri.load(Ordering::Relaxed), 0);
    assert_eq!(stats.lookups_answered_ls.load(Ordering::Relaxed), 0);
}

/// The live148 finding: a `DatabaseLookup` that a peer bundles into a router
/// garlic is a lookup addressed to this router and must be answered. Every
/// clove type except the two short-build ones used to fall into the catch-all
/// and was dropped, 968 145 of them in 35 h, while `lookups_received` never
/// moved.
#[tokio::test]
async fn database_lookup_garlic_clove_is_dispatched() {
    let netdb = NetDb::new();
    let floodfill = i2p_netdb::floodfill::FloodfillDb::new(netdb.clone());
    floodfill
        .set_config(i2p_netdb::floodfill::FloodfillConfig {
            enabled: true,
            ..Default::default()
        })
        .await;
    let stats = FloodfillStats::default();
    let ctx = make_context();
    let tunnels = TunnelManager::new();
    let peer_key = [0x66u8; 32];

    // A local static key stands in for the router's own, so the wrapped garlic
    // can be unwrapped by the same handler that serves live traffic.
    let static_secret = x25519_dalek::StaticSecret::random();
    let static_public = x25519_dalek::PublicKey::from(&static_secret);
    let lookup = I2npMessage {
        msg_type: I2npMessageType::DatabaseLookup,
        payload: i2p_i2np::msg::DatabaseLookup {
            key: [0x27u8; 32],
            reply_ident: [0u8; 32],
            flags: 0x0C, // Flags 0x0C request an exploratory lookup.
            ..Default::default()
        }
        .encode(),
    };
    let exp_secs = (i2p_i2np::msg::now_ms() / 1000 + 60) as u32;
    let wrapped = i2p_i2np::garlic::wrap_router_garlic(
        static_public.as_bytes(),
        I2npMessageType::DatabaseLookup as u8,
        0x1234_5678,
        exp_secs,
        &lookup.payload,
        &mut rand::rng(),
    );
    let garlic = I2npMessage {
        msg_type: I2npMessageType::Garlic,
        payload: wrapped,
    };
    let exp = (exp_secs as u64) * 1000;

    let before = stats.lookups_received.load(Ordering::Relaxed);
    handle_router_garlic(
        &ctx,
        &netdb,
        &tunnels,
        &floodfill,
        &stats,
        &peer_key,
        &garlic,
        0x99,
        exp,
        &static_secret,
        MessageOrigin::DirectPeer(peer_key),
    )
    .await;
    assert_eq!(
        stats.lookups_received.load(Ordering::Relaxed) - before,
        1,
        "a lookup clove must reach handle_database_lookup"
    );

    // The same clove delivered through one of this router's own tunnels has no
    // peer to answer, so it is dropped just as a tunnelled top-level lookup is.
    let before = stats.lookups_received.load(Ordering::Relaxed);
    handle_router_garlic(
        &ctx,
        &netdb,
        &tunnels,
        &floodfill,
        &stats,
        &[0u8; 32],
        &garlic,
        0x99,
        exp,
        &static_secret,
        MessageOrigin::ExploratoryTunnel,
    )
    .await;
    assert_eq!(
        stats.lookups_received.load(Ordering::Relaxed),
        before,
        "a lookup clove without a peer is dropped"
    );

    // Unless the lookup asks for its answer through a reply tunnel, that is: the
    // response then travels to `reply_ident` and `reply_tunnel_id`, so the missing
    // transport peer does not matter.
    let reply_lookup = I2npMessage {
        msg_type: I2npMessageType::DatabaseLookup,
        payload: i2p_i2np::msg::DatabaseLookup {
            key: [0x28u8; 32],
            reply_ident: [0x44u8; 32],
            flags: 0x0C | i2p_i2np::msg::DATABASE_LOOKUP_FLAG_REPLY_TUNNEL,
            reply_tunnel_id: 0x4242,
            ..Default::default()
        }
        .encode(),
    };
    let wrapped = i2p_i2np::garlic::wrap_router_garlic(
        static_public.as_bytes(),
        I2npMessageType::DatabaseLookup as u8,
        0x1234_9999,
        exp_secs,
        &reply_lookup.payload,
        &mut rand::rng(),
    );
    let garlic = I2npMessage {
        msg_type: I2npMessageType::Garlic,
        payload: wrapped,
    };
    let before = stats.lookups_received.load(Ordering::Relaxed);
    handle_router_garlic(
        &ctx,
        &netdb,
        &tunnels,
        &floodfill,
        &stats,
        &[0u8; 32],
        &garlic,
        0x9A,
        exp,
        &static_secret,
        MessageOrigin::ExploratoryTunnel,
    )
    .await;
    assert_eq!(
        stats.lookups_received.load(Ordering::Relaxed) - before,
        1,
        "a reply-tunnel lookup clove without a peer must still be served"
    );
}

/// A lookup that asks for an encrypted answer receives one. The `DatabaseStore`
/// returns as a one-time ECIES garlic under the requested key and tag, so the
/// inbound gateway of the reply tunnel sees only the tag, never which lease set the
/// client resolved, and the requester opens it with the key it generated.
#[tokio::test]
async fn an_encrypted_lookup_answer_is_wrapped_for_the_requester() {
    use i2p_i2np::msg::{
        ReplyEncryption, DATABASE_LOOKUP_FLAG_ECIES_REPLY,
        DATABASE_LOOKUP_FLAG_ENCRYPTED_REPLY,
    };

    let netdb = NetDb::new();
    let floodfill = i2p_netdb::floodfill::FloodfillDb::new(netdb.clone());
    floodfill
        .set_config(i2p_netdb::floodfill::FloodfillConfig {
            enabled: true,
            ..Default::default()
        })
        .await;
    let stats = FloodfillStats::default();
    let ctx = make_context();
    let peer = [0x44u8; 32];
    let (tx, mut rx) = mpsc::channel(8);
    let _ = ctx.register_session(peer, tx).await;

    // A published lease set is stored under `dest`.
    let signing = i2p_core::ed25519_dalek::SigningKey::generate(&mut rand::rng());
    let identity =
        IdentityEx::new_ed25519_x25519(&[0x62u8; 32], &signing.verifying_key().to_bytes());
    let dest = *identity.ident_hash();
    let now_secs = (i2p_i2np::msg::now_ms() / 1000) as u32;
    let ls2 = i2p_core::ls2::build_signed_ls2(
        &identity,
        &signing,
        now_secs,
        600,
        &[i2p_core::ls2::Lease2::new([0xAAu8; 32], 7, now_secs + 500)],
        &[],
        &[],
    )
    .expect("build LS2");
    assert!(netdb.store_leaseset(dest, 3, ls2.clone()).await.is_valid());

    let key = [0x51u8; 32];
    let tag = [0x52u8; 8];
    let encrypted_lookup = |flags: u8, reply: ReplyEncryption| I2npMessage {
        msg_type: I2npMessageType::DatabaseLookup,
        payload: DatabaseLookup {
            key: dest,
            reply_ident: peer,
            flags: 0x04 | i2p_i2np::msg::DATABASE_LOOKUP_FLAG_REPLY_TUNNEL | flags,
            reply_tunnel_id: 0x33,
            reply: Some(reply),
            ..Default::default()
        }
        .encode(),
    };

    handle_database_lookup(
        &netdb,
        &TunnelManager::new(),
        &floodfill,
        &stats,
        &ctx,
        &peer,
        &encrypted_lookup(
            DATABASE_LOOKUP_FLAG_ECIES_REPLY,
            ReplyEncryption::Ecies {
                key,
                tags: vec![tag],
            },
        ),
    )
    .await;
    assert_eq!(stats.lookups_answered_ls.load(Ordering::Relaxed), 1);

    let out = rx.try_recv().expect("the answer was sent to the asker");
    let out_msg = match &out {
        I2npOutbound::Auto(m) | I2npOutbound::Forced { msg: m, .. } => m,
    };
    assert_eq!(out_msg.msg_type, I2npMessageType::TunnelGateway);
    let gw = TunnelGatewayMsg::decode(&out_msg.payload).expect("gateway decodes");
    assert_eq!(gw.tunnel_id, 0x33);
    let (inner, _, _) = I2npMessage::decode_full(&gw.msg).expect("inner message");
    assert_eq!(
        inner.msg_type,
        I2npMessageType::Garlic,
        "the answer travels encrypted, not as a plain DatabaseStore"
    );
    let cloves = i2p_i2np::garlic::unwrap_tag_garlic(&inner.payload, &key)
        .expect("the requester's reply key opens the answer");
    assert_eq!(cloves.len(), 1);
    let store = DatabaseStore::decode(&cloves[0].payload).expect("store decodes");
    assert_eq!(store.key, dest);
    assert_eq!(store.value, ls2);
    assert!(
        i2p_i2np::garlic::unwrap_tag_garlic(&inner.payload, &[0x99u8; 32]).is_none(),
        "no other key opens the answer"
    );

    // A legacy AES-encrypted request is not answered at all, because a
    // clear-text answer would be useless to its author and would leak the key
    // to the gateway.
    let before = stats.lookups_drop_encrypted_reply.load(Ordering::Relaxed);
    handle_database_lookup(
        &netdb,
        &TunnelManager::new(),
        &floodfill,
        &stats,
        &ctx,
        &peer,
        &encrypted_lookup(
            DATABASE_LOOKUP_FLAG_ENCRYPTED_REPLY,
            ReplyEncryption::Aes {
                key: [0x53u8; 32],
                tags: vec![[0x54u8; 32]],
            },
        ),
    )
    .await;
    assert!(rx.try_recv().is_err(), "nothing may be answered in the clear");
    assert_eq!(
        stats.lookups_drop_encrypted_reply.load(Ordering::Relaxed),
        before + 1
    );
}

/// A floodfill answers an external lookup only from a lease set it received **as
/// published**. One learned from a garlic clove, a search answer or a decrypted
/// inner set is kept for local use only, since serving it would let anyone test
/// which destinations this router's clients talk.
#[tokio::test]
async fn a_floodfill_never_serves_a_privately_learned_lease_set() {
    let netdb = NetDb::new();
    let floodfill = i2p_netdb::floodfill::FloodfillDb::new(netdb.clone());
    floodfill
        .set_config(i2p_netdb::floodfill::FloodfillConfig {
            enabled: true,
            ..Default::default()
        })
        .await;
    let stats = FloodfillStats::default();
    let ctx = make_context();
    let peer = [0x45u8; 32];
    let (tx, mut rx) = mpsc::channel(8);
    let _ = ctx.register_session(peer, tx).await;

    let signing = i2p_core::ed25519_dalek::SigningKey::generate(&mut rand::rng());
    let identity =
        IdentityEx::new_ed25519_x25519(&[0x63u8; 32], &signing.verifying_key().to_bytes());
    let dest = *identity.ident_hash();
    let now_secs = (i2p_i2np::msg::now_ms() / 1000) as u32;
    let ls2 = i2p_core::ls2::build_signed_ls2(
        &identity,
        &signing,
        now_secs,
        600,
        &[i2p_core::ls2::Lease2::new([0xABu8; 32], 8, now_secs + 500)],
        &[],
        &[],
    )
    .expect("build LS2");
    let lookup = crate::dest::lease_set_lookup_message(&dest, &[0x11u8; 32], &[]);

    // Learned privately, the set leaves the lookup unanswered.
    assert!(netdb.store_private_leaseset(dest, 3, ls2.clone()).await.is_valid());
    handle_database_lookup(
        &netdb,
        &TunnelManager::new(),
        &floodfill,
        &stats,
        &ctx,
        &peer,
        &lookup,
    )
    .await;
    let first = rx.try_recv().expect("the lookup is answered");
    let first_msg = match &first {
        I2npOutbound::Auto(m) | I2npOutbound::Forced { msg: m, .. } => m,
    };
    assert_eq!(
        first_msg.msg_type,
        I2npMessageType::DatabaseSearchReply,
        "a private set must not be served (the answer is a miss)"
    );
    assert_eq!(stats.lookups_answered_ls.load(Ordering::Relaxed), 0);

    // The same bytes received as a published store are now served.
    assert!(netdb.store_leaseset(dest, 3, ls2.clone()).await.is_valid());
    handle_database_lookup(
        &netdb,
        &TunnelManager::new(),
        &floodfill,
        &stats,
        &ctx,
        &peer,
        &lookup,
    )
    .await;
    let second = rx.try_recv().expect("the lookup is answered");
    let second_msg = match &second {
        I2npOutbound::Auto(m) | I2npOutbound::Forced { msg: m, .. } => m,
    };
    assert_eq!(second_msg.msg_type, I2npMessageType::DatabaseStore);
    let store = DatabaseStore::decode(&second_msg.payload).expect("store decodes");
    assert_eq!(store.key, dest);
    assert_eq!(store.value, ls2);
    assert_eq!(stats.lookups_answered_ls.load(Ordering::Relaxed), 1);
}

/// A plain router ignores exploratory lookups, since they are answered from
/// floodfills only, so no reply is sent and no counter moves.
#[tokio::test]
async fn exploratory_lookup_ignored_by_non_floodfill() {
    let netdb = NetDb::new();
    let floodfill = i2p_netdb::floodfill::FloodfillDb::new(netdb.clone());
    let stats = FloodfillStats::default();
    let ctx = make_context();
    let lookup = I2npMessage {
        msg_type: I2npMessageType::DatabaseLookup,
        payload: i2p_i2np::msg::DatabaseLookup {
            key: [0x27u8; 32],
            reply_ident: [0u8; 32],
            flags: 0x0C,
            ..Default::default()
        }
        .encode(),
    };
    handle_database_lookup(&netdb, &TunnelManager::new(), &floodfill, &stats, &ctx, &[0x66u8; 32], &lookup).await;
    assert_eq!(stats.lookups_replies_sent.load(Ordering::Relaxed), 0);
    assert_eq!(stats.lookups_dsr_sent.load(Ordering::Relaxed), 0);
}

/// A `DatabaseLookup` carrying the maximum exclusion list is still answered from
/// the floodfill subset alone.
///
/// The old fallback sorted **every** stored key by distance, making 24M
/// `Vec::contains` calls at 512 exclusions on a 48k NetDB, and could put plain
/// routers into the `DatabaseSearchReply` even though they are not valid next
/// hops. Here five of six floodfills and 512 entries are excluded, and the
/// answer must still be a floodfill and nothing else.
#[tokio::test]
async fn a_lookup_with_512_exclusions_answers_only_floodfills() {
    let netdb = NetDb::new();
    let floodfill = i2p_netdb::floodfill::FloodfillDb::new(netdb.clone());
    floodfill
        .set_config(i2p_netdb::floodfill::FloodfillConfig {
            enabled: true,
            ..Default::default()
        })
        .await;
    let stats = FloodfillStats::default();
    let ctx = make_context();
    let peer = [0x66u8; 32];
    let (tx, mut rx) = mpsc::channel(8);
    let _ = ctx.register_session(peer, tx).await;

    insert_floodfills(&netdb, 6).await;
    for _ in 0..40 {
        let keys = RouterKeys::generate();
        let ri = valid_store_ri(&keys, i2p_i2np::msg::now_ms());
        netdb.insert(crate::test_support::seal(ri)).await;
    }
    let floodfills: std::collections::HashSet<[u8; 32]> =
        netdb.floodfill_hashes().await.into_iter().collect();
    assert_eq!(floodfills.len(), 6);

    let key = [0x27u8; 32];
    // Five floodfills are excluded and the list is padded to the protocol
    // maximum.
    let mut excluded: Vec<[u8; 32]> = floodfills.iter().copied().take(5).collect();
    let mut filler = 0u16;
    while excluded.len() < 512 {
        let mut hash = [0xEEu8; 32];
        hash[..2].copy_from_slice(&filler.to_be_bytes());
        filler += 1;
        excluded.push(hash);
    }
    assert_eq!(excluded.len(), 512);
    let lookup = I2npMessage {
        msg_type: I2npMessageType::DatabaseLookup,
        payload: i2p_i2np::msg::DatabaseLookup {
            key,
            reply_ident: [0u8; 32],
            excluded_peers: excluded,
            ..Default::default()
        }
        .encode(),
    };
    handle_database_lookup(
        &netdb,
        &TunnelManager::new(),
        &floodfill,
        &stats,
        &ctx,
        &peer,
        &lookup,
    )
    .await;

    let out = rx.try_recv().expect("a miss is answered with a search reply");
    let out_msg = match &out {
        I2npOutbound::Auto(m) | I2npOutbound::Forced { msg: m, .. } => m,
    };
    assert_eq!(out_msg.msg_type, I2npMessageType::DatabaseSearchReply);
    let dsr = DatabaseSearchReply::decode(&out_msg.payload).expect("DSR decodes");
    assert!(!dsr.peers.is_empty(), "one floodfill is still askable");
    assert!(
        dsr.peers.iter().all(|p| floodfills.contains(p)),
        "a search reply must never name a non-floodfill router: {:?}",
        dsr.peers
    );
    assert!(dsr.peers.len() <= 3);
}

/// `lookups_replies_sent` counts replies the peer received, not attempts. With no
/// session for the asker and no outbound tunnel the answer is dropped, so the
/// counter must stay put even though the lookup itself was processed and answered.
#[tokio::test]
async fn lookup_reply_not_counted_when_send_fails() {
    let netdb = NetDb::new();
    let floodfill = i2p_netdb::floodfill::FloodfillDb::new(netdb.clone());
    floodfill
        .set_config(i2p_netdb::floodfill::FloodfillConfig {
            enabled: true,
            ..Default::default()
        })
        .await;
    insert_floodfills(&netdb, 4).await;
    let stats = FloodfillStats::default();
    let ctx = make_context();
    let lookup = I2npMessage {
        msg_type: I2npMessageType::DatabaseLookup,
        payload: i2p_i2np::msg::DatabaseLookup {
            key: [0x27u8; 32],
            reply_ident: [0u8; 32],
            flags: 0x0C, // Flags 0x0C request an exploratory lookup.
            ..Default::default()
        }
        .encode(),
    };
    // With no `register_session` for the asker, `send_to_ident` has no session
    // to hand the reply to and reports the failure.
    handle_database_lookup(&netdb, &TunnelManager::new(), &floodfill, &stats, &ctx, &[0x66u8; 32], &lookup).await;
    assert_eq!(
        stats.lookups_dsr_sent.load(Ordering::Relaxed),
        1,
        "the lookup was processed and a reply was built"
    );
    assert_eq!(
        stats.lookups_replies_sent.load(Ordering::Relaxed),
        0,
        "a refused send must not be counted as a sent reply"
    );
}
/// A lease-set store that answers **this router's own** lookup is accepted even
/// when the router is not a floodfill, because a store that answers an
/// outstanding request is admitted; an unsolicited lease set is still ignored.
/// Without the exemption a non-floodfill node could never resolve a name, since
/// every reply would be dropped at the "not a floodfill" gate.
#[tokio::test]
async fn lease_set_reply_to_own_lookup_accepted_without_floodfill() {
    let netdb = NetDb::new();
    let floodfill = i2p_netdb::floodfill::FloodfillDb::new(netdb.clone());
    let stats = FloodfillStats::default();
    let ctx = make_context();
    let peer_key = [0x42u8; 32];
    assert!(
        !floodfill.is_floodfill().await,
        "fixture must be a plain router"
    );

    // A real, signed LS2 is prepared for a destination that is not this router.
    let signing = i2p_core::ed25519_dalek::SigningKey::generate(&mut rand::rng());
    let identity =
        IdentityEx::new_ed25519_x25519(&[0x31u8; 32], &signing.verifying_key().to_bytes());
    let dest_hash = *identity.ident_hash();
    let now_secs = (i2p_i2np::msg::now_ms() / 1000) as u32;
    let ls2 = i2p_core::ls2::build_signed_ls2(
        &identity,
        &signing,
        now_secs,
        600,
        &[i2p_core::ls2::Lease2::new([0xAAu8; 32], 7, now_secs + 500)],
        &[],
        &[],
    )
    .expect("build LS2");
    let store = I2npMessage {
        msg_type: I2npMessageType::DatabaseStore,
        payload: DatabaseStore {
            key: dest_hash,
            store_type: i2p_i2np::msg::STORE_TYPE_STANDARD_LEASESET2,
            value: ls2.clone(),
            ..Default::default()
        }
        .encode(),
    };
    let now_ms = i2p_i2np::msg::now_ms();

    // Unsolicited, the lease set is ignored, because a plain router is not a
    // lease-set store.
    handle_database_store(
        &netdb,
        &floodfill,
        &stats,
        &ctx,
        &peer_key,
        &store,
        1,
        now_ms + 60_000,
        DIRECT,
    )
    .await;
    assert!(
        netdb.get_leaseset(&dest_hash).await.is_none(),
        "unsolicited lease set must not be stored"
    );

    // As the reply to this router's pending lookup, the lease set is accepted.
    ctx.begin_lease_set_request(dest_hash, None);
    assert_eq!(
        ctx.router_request_kind(&dest_hash),
        Some(RequestKind::LeaseSet)
    );
    handle_database_store(
        &netdb,
        &floodfill,
        &stats,
        &ctx,
        &peer_key,
        &store,
        2,
        now_ms + 60_000,
        DIRECT,
    )
    .await;
    let stored = netdb.get_leaseset(&dest_hash).await;
    assert!(stored.is_some(), "the lookup answer must be stored");
    assert_eq!(
        stored.unwrap().1, ls2,
        "the stored bytes are the reply's lease set"
    );
}

/// A lease-set reply whose `DatabaseStore.key` is not the lease set's own
/// destination is refused even when a lookup for that key is pending, so that
/// the exemption above never becomes a poisoning channel.
#[tokio::test]
async fn lease_set_reply_under_foreign_key_still_rejected() {
    let netdb = NetDb::new();
    let floodfill = i2p_netdb::floodfill::FloodfillDb::new(netdb.clone());
    let stats = FloodfillStats::default();
    let ctx = make_context();
    let peer_key = [0x43u8; 32];

    let signing = i2p_core::ed25519_dalek::SigningKey::generate(&mut rand::rng());
    let identity =
        IdentityEx::new_ed25519_x25519(&[0x32u8; 32], &signing.verifying_key().to_bytes());
    let now_secs = (i2p_i2np::msg::now_ms() / 1000) as u32;
    let ls2 = i2p_core::ls2::build_signed_ls2(
        &identity,
        &signing,
        now_secs,
        600,
        &[i2p_core::ls2::Lease2::new([0xBBu8; 32], 7, now_secs + 500)],
        &[],
        &[],
    )
    .expect("build LS2");
    let victim = [0x5Au8; 32];
    assert_ne!(victim, *identity.ident_hash());
    ctx.begin_lease_set_request(victim, None);
    let store = I2npMessage {
        msg_type: I2npMessageType::DatabaseStore,
        payload: DatabaseStore {
            key: victim,
            store_type: i2p_i2np::msg::STORE_TYPE_STANDARD_LEASESET2,
            value: ls2,
            ..Default::default()
        }
        .encode(),
    };
    let now_ms = i2p_i2np::msg::now_ms();
    handle_database_store(
        &netdb,
        &floodfill,
        &stats,
        &ctx,
        &peer_key,
        &store,
        3,
        now_ms + 60_000,
        DIRECT,
    )
    .await;
    assert!(
        netdb.get_leaseset(&victim).await.is_none(),
        "a foreign-key lease set must never be stored"
    );
}

/// The four store outcomes are kept apart. A peer that repeats a set already held
/// is `unchanged` rather than a store, a newer set is `replaced`, and only an
/// actual change counts as `ls_store_stored`, which is what gates the floodfill
/// re-flood.
#[tokio::test]
async fn a_repeated_lease_set_store_is_unchanged_not_a_store() {
    let netdb = NetDb::new();
    let floodfill = i2p_netdb::floodfill::FloodfillDb::new(netdb.clone());
    floodfill
        .set_config(i2p_netdb::floodfill::FloodfillConfig {
            enabled: true,
            ..Default::default()
        })
        .await;
    let stats = FloodfillStats::default();
    let ctx = make_context();
    let peer_key = [0x44u8; 32];

    let signing = i2p_core::ed25519_dalek::SigningKey::generate(&mut rand::rng());
    let identity =
        IdentityEx::new_ed25519_x25519(&[0x33u8; 32], &signing.verifying_key().to_bytes());
    let dest_hash = *identity.ident_hash();
    let published = (i2p_i2np::msg::now_ms() / 1000) as u32;
    let build = |published: u32| {
        i2p_core::ls2::build_signed_ls2(
            &identity,
            &signing,
            published,
            600,
            &[i2p_core::ls2::Lease2::new([0xCCu8; 32], 7, published + 590)],
            &[],
            &[],
        )
        .expect("build LS2")
    };
    let older = build(published - 300);
    let newer = build(published);

    async fn send(
        netdb: &NetDb,
        floodfill: &i2p_netdb::floodfill::FloodfillDb,
        stats: &FloodfillStats,
        ctx: &RouterContext,
        peer: &[u8; 32],
        key: [u8; 32],
        value: Vec<u8>,
    ) {
        let store = I2npMessage {
            msg_type: I2npMessageType::DatabaseStore,
            payload: DatabaseStore {
                key,
                store_type: i2p_i2np::msg::STORE_TYPE_STANDARD_LEASESET2,
                value,
                ..Default::default()
            }
            .encode(),
        };
        let now_ms = i2p_i2np::msg::now_ms();
        handle_database_store(
            netdb,
            floodfill,
            stats,
            ctx,
            peer,
            &store,
            1,
            now_ms + 60_000,
            DIRECT,
        )
        .await;
    }

    send(&netdb, &floodfill, &stats, &ctx, &peer_key, dest_hash, older.clone()).await;
    // The same bytes arriving again are valid, but nothing needs to change.
    send(&netdb, &floodfill, &stats, &ctx, &peer_key, dest_hash, older).await;
    send(&netdb, &floodfill, &stats, &ctx, &peer_key, dest_hash, newer.clone()).await;
    send(&netdb, &floodfill, &stats, &ctx, &peer_key, dest_hash, newer.clone()).await;

    let count = |c: &AtomicU64| c.load(Ordering::Relaxed);
    assert_eq!(count(&stats.ls_store_arrived), 4);
    assert_eq!(count(&stats.ls_store_valid), 4, "every copy was valid");
    assert_eq!(count(&stats.ls_store_inserted), 1);
    assert_eq!(count(&stats.ls_store_replaced), 1);
    assert_eq!(count(&stats.ls_store_unchanged), 2, "duplicates are not stores");
    assert_eq!(count(&stats.ls_store_stored), 2);
    assert_eq!(count(&stats.ls_store_drop_rejected), 0);
    assert_eq!(netdb.get_leaseset(&dest_hash).await.expect("stored").1, newer);
}

/// A build request older than `MAX_REQUEST_AGE_ECIES` (8 min), or more than 5
/// min in the future, is dropped without a reply, because once the hourly
/// replay buckets rotate the same record could be replayed to re-register a
/// transit tunnel.
#[test]
fn build_request_time_window_matches_java() {
    let now = 1_700_000_000u64;
    assert!(build_request_time_ok(now, now, BUILD_MAX_AGE_ECIES_SECS));
    assert!(build_request_time_ok(
        now,
        now - BUILD_MAX_AGE_ECIES_SECS,
        BUILD_MAX_AGE_ECIES_SECS
    ));
    assert!(!build_request_time_ok(
        now,
        now - BUILD_MAX_AGE_ECIES_SECS - 1,
        BUILD_MAX_AGE_ECIES_SECS
    ));
    assert!(build_request_time_ok(
        now,
        now + BUILD_MAX_FUTURE_SECS,
        BUILD_MAX_AGE_ECIES_SECS
    ));
    assert!(!build_request_time_ok(
        now,
        now + BUILD_MAX_FUTURE_SECS + 1,
        BUILD_MAX_AGE_ECIES_SECS
    ));
    // A record whose `request_time` is 0, the epoch, is hopeless and gets no
    // reply.
    assert!(!build_request_time_ok(now, 0, BUILD_MAX_AGE_ECIES_SECS));
}

#[test]
fn ban_list_ttl_matches_i2pd() {
    let list = IpBanList::new();
    let ip: std::net::IpAddr = "203.0.113.7".parse().unwrap();
    list.ban_at(ip, 1_000);
    assert!(list.is_banned_at(ip, 1_000));
    // The TTL lies in [1800, 2340) seconds, around the 1800-second ban period
    // with its variance: the peer is still banned one second before the minimum
    // TTL and is gone one second after the maximum.
    assert!(list.is_banned_at(ip, 1_000 + IP_BAN_TIME_SECS - 1));
    assert!(!list.is_banned_at(ip, 1_000 + IP_BAN_TIME_SECS + IP_BAN_TIME_VARIANCE_SECS));
    assert!(!list.is_banned_at(ip, 2_000_000));
    // The expired entry is swept away during the negative check.
    assert_eq!(list.len(), 0);
}

#[test]
fn ban_list_ignores_unlisted_ip() {
    let list = IpBanList::new();
    let ip: std::net::IpAddr = "203.0.113.7".parse().unwrap();
    list.ban_at(ip, 1_000);
    let other: std::net::IpAddr = "203.0.113.8".parse().unwrap();
    assert!(!list.is_banned_at(other, 1_500));
    assert_eq!(list.len(), 1);
}

#[test]
fn ban_list_is_bounded() {
    let list = IpBanList::new();
    for i in 0..(MAX_BAN_ENTRIES + 100) {
        let ip = std::net::IpAddr::from([10, 0, (i >> 8) as u8, i as u8]);
        list.ban_at(ip, 1_000);
    }
    assert!(list.len() <= MAX_BAN_ENTRIES);
}

/// A transit build request that arrived without an expiration, as from a
/// transport-internal wrap or an older peer, must not be forwarded with `exp = 0`,
/// because the next NTCP2 hop writes that zero into its header and the receiving
/// decoder drops it as expired. The forwarded message keeps the record's reply id
/// and gains a real deadline.
#[tokio::test]
async fn transit_build_without_expiration_forwards_a_valid_deadline() {
    use i2p_i2np::tunnel_build::{encrypt_short_request_record, BuildHop};

    let ctx = make_context();
    let netdb = NetDb::new();
    let tunnels = TunnelManager::new();

    // The record is encrypted to this router's static key.
    let static_sk = x25519_dalek::StaticSecret::random();
    let static_pub = x25519_dalek::PublicKey::from(&static_sk);

    // The next hop has a resolvable RouterInfo and a registered session, so
    // `send_i2np` can hand the forwarded message over.
    let next_keys = RouterKeys::generate();
    let next_ri = valid_store_ri(&next_keys, i2p_i2np::msg::now_ms());
    let next_ident = *next_ri.identity.ident_hash();
    netdb.insert(crate::test_support::seal(next_ri)).await;
    let (sess_tx, mut sess_rx) = mpsc::channel(8);
    let _ = ctx.register_session(next_ident, sess_tx).await;

    let hop = BuildHop {
        to_peer: *ctx.identity().ident_hash(),
        encryption_pub: static_pub.to_bytes(),
        tunnel_id: 0x0102_0304,
        next_tunnel_id: 0x0506_0708,
        next_ident,
        is_gateway: false,
        is_endpoint: false,
    };
    let now_minutes = (i2p_i2np::msg::now_ms() / 60_000) as u32;
    let (record, _keys) = encrypt_short_request_record(
        &hop,
        0x0A0B_0C0D,
        now_minutes,
        &mut rand::rng(),
    );
    let msg = I2npMessage {
        msg_type: I2npMessageType::ShortTunnelBuild,
        payload: ShortTunnelBuildMsg {
            records: vec![record],
        }
        .encode(),
    };

    handle_short_tunnel_build(
        &ctx,
        &netdb,
        &tunnels,
        &[0x77u8; 32],
        &msg,
        0x4242,
        0,
        &static_sk,
    )
    .await;

    let out = tokio::time::timeout(std::time::Duration::from_secs(2), sess_rx.recv())
        .await
        .expect("the transit handler forwarded nothing")
        .expect("session channel closed");
    match out {
        I2npOutbound::Forced { msg_id, exp, .. } => {
            assert_eq!(msg_id, 0x0A0B_0C0D, "the record's reply id is kept");
            let now = i2p_i2np::msg::now_ms();
            assert!(
                exp > now,
                "a forwarded build must carry a fresh deadline, got {exp}"
            );
            assert!(exp <= now + 11_000, "unexpectedly far deadline {exp}");
        }
        I2npOutbound::Auto(_) => panic!("a transit forward must be Forced"),
    }
}

/// A transit build whose next hop is known in the NetDB but has no live session
/// dials that hop and waits in the isolated transit dial queue, leaving the local
/// dial-on-demand queue empty, and the relay is flushed into the session as soon as
/// it appears.
#[cfg(feature = "spec-tunnels")]
#[tokio::test]
async fn transit_build_to_unconnected_hop_queues_in_transit_dial_without_polluting_local_pending(
) {
    use i2p_i2np::tunnel_build::{encrypt_short_request_record, BuildHop};

    let ctx = make_context();
    let netdb = NetDb::new();
    let tunnels = TunnelManager::new();
    let (creq_tx, mut creq_rx) = mpsc::unbounded_channel();
    ctx.set_connect_requester(creq_tx);

    // The record is encrypted to this router's static key.
    let static_sk = x25519_dalek::StaticSecret::random();
    let static_pub = x25519_dalek::PublicKey::from(&static_sk);

    // The next hop resolves in the NetDB, but no session is registered for it.
    let next_keys = RouterKeys::generate();
    let next_ri = valid_store_ri(&next_keys, i2p_i2np::msg::now_ms());
    let next_ident = *next_ri.identity.ident_hash();
    netdb.insert(crate::test_support::seal(next_ri)).await;

    let hop = BuildHop {
        to_peer: *ctx.identity().ident_hash(),
        encryption_pub: static_pub.to_bytes(),
        tunnel_id: 0x0102_0304,
        next_tunnel_id: 0x0506_0708,
        next_ident,
        is_gateway: false,
        is_endpoint: false,
    };
    let reply_id = 0x0A0B_0C0D;
    let now_minutes = (i2p_i2np::msg::now_ms() / 60_000) as u32;
    let (record, _keys) = encrypt_short_request_record(
        &hop,
        reply_id,
        now_minutes,
        &mut rand::rng(),
    );
    let msg = I2npMessage {
        msg_type: I2npMessageType::ShortTunnelBuild,
        payload: ShortTunnelBuildMsg {
            records: vec![record],
        }
        .encode(),
    };

    handle_short_tunnel_build(
        &ctx,
        &netdb,
        &tunnels,
        &[0x77u8; 32],
        &msg,
        0x4242,
        i2p_i2np::msg::default_expiration(),
        &static_sk,
    )
    .await;

    // The tunnel is registered and its relay waits in the isolated transit dial
    // queue, while the local queue stays untouched.
    assert_eq!(tunnels.transit_count().await, 1);
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    while ctx.transit_pending_count() == 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the relay never reached the transit dial queue"
        );
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert_eq!(
        ctx.pending_send_count(),
        0,
        "transit never pollutes the local dial queue"
    );
    assert_eq!(
        creq_rx.try_recv(),
        Ok(crate::context::DialRequest {
            peer: next_ident,
            class: crate::context::DialClass::Transit,
        }),
        "the relay asks for a transit dial"
    );

    // When the dialed session appears, the relay flushes into it.
    let (tx, mut rx) = mpsc::channel(8);
    let _ = ctx.register_session(next_ident, tx).await;
    let out = tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv())
        .await
        .expect("the queued transit relay was never flushed")
        .expect("session channel closed");
    assert_eq!(ctx.transit_pending_count(), 0, "the transit queue drained");
    match out {
        I2npOutbound::Forced {
            msg,
            msg_id,
            exp,
        } => {
            assert_eq!(msg_id, reply_id, "the record's reply id is kept");
            assert_eq!(msg.msg_type, I2npMessageType::ShortTunnelBuild);
            assert!(exp > i2p_i2np::msg::now_ms(), "fresh deadline");
        }
        I2npOutbound::Auto(_) => panic!("a transit relay must be Forced"),
    }
}

/// When the forward queue to the next hop is full, the relayed build request cannot
/// even be queued, so the handler rolls the registration back instead of leaving a
/// 120 s zombie tunnel in `ShardedTransit`.
#[cfg(feature = "spec-tunnels")]
#[tokio::test]
async fn transit_build_rolls_back_registration_when_forward_queue_is_full() {
    use i2p_i2np::tunnel_build::{encrypt_short_request_record, BuildHop};

    let ctx = make_context();
    let netdb = NetDb::new();
    let tunnels = TunnelManager::new();

    let static_sk = x25519_dalek::StaticSecret::random();
    let static_pub = x25519_dalek::PublicKey::from(&static_sk);
    let next_keys = RouterKeys::generate();
    let next_ri = valid_store_ri(&next_keys, i2p_i2np::msg::now_ms());
    let next_ident = *next_ri.identity.ident_hash();
    netdb.insert(crate::test_support::seal(next_ri)).await;

    // A live session, so that the pre-registration gate passes and the rollback
    // below remains the backstop, has a channel nobody reads, and a 1 KB/s shaper
    // makes the drain stall on the first large item.
    let (tx, _rx) = mpsc::channel::<I2npOutbound>(512);
    let _ = ctx.register_session(next_ident, tx).await;
    ctx.set_bandwidth_limits_with_burst(0, 0, 1, 1);

    // The first relay is large, so the drain pops it at once and blocks on the
    // shaper reservation, holding the queue full while the test runs.
    let big = I2npOutbound::Auto(I2npMessage {
        msg_type: I2npMessageType::TunnelData,
        payload: vec![0u8; 48 * 1024],
    });
    assert_eq!(
        tunnels.enqueue_transit_build(&ctx, next_ident, big),
        crate::tunnel::ForwardOutcome::Queued
    );
    // The spawned drain task is given a moment to pop `big` and park on the 1
    // KB/s shaper before all 96 remaining queue slots are filled.
    tokio::task::yield_now().await;
    // Filling the hop's item budget of 96 makes the 97th item refused.
    let mut full_seen = false;
    for i in 0..200u32 {
        let small = I2npOutbound::Auto(I2npMessage {
            msg_type: I2npMessageType::TunnelData,
            payload: vec![0u8; 433],
        });
        if tunnels.enqueue_transit_build(&ctx, next_ident, small)
            == crate::tunnel::ForwardOutcome::Full
        {
            full_seen = true;
            break;
        }
        assert!(i < 190, "the hop budget never filled");
    }
    assert!(full_seen, "the forward queue must be full now");

    // A genuine transit build for the same hop is registered, then its relay
    // meets the full queue and the registration is rolled back.
    let hop = BuildHop {
        to_peer: *ctx.identity().ident_hash(),
        encryption_pub: static_pub.to_bytes(),
        tunnel_id: 0x0102_0304,
        next_tunnel_id: 0x0506_0708,
        next_ident,
        is_gateway: false,
        is_endpoint: false,
    };
    let reply_id = 0x0A0B_0C0D;
    let now_minutes = (i2p_i2np::msg::now_ms() / 60_000) as u32;
    let (record, _keys) = encrypt_short_request_record(
        &hop,
        reply_id,
        now_minutes,
        &mut rand::rng(),
    );
    let msg = I2npMessage {
        msg_type: I2npMessageType::ShortTunnelBuild,
        payload: ShortTunnelBuildMsg {
            records: vec![record],
        }
        .encode(),
    };
    handle_short_tunnel_build(
        &ctx,
        &netdb,
        &tunnels,
        &[0x77u8; 32],
        &msg,
        0x4242,
        i2p_i2np::msg::default_expiration(),
        &static_sk,
    )
    .await;

    assert_eq!(
        tunnels.transit_count().await,
        0,
        "no zombie tunnel survives the full forward queue"
    );
    assert_eq!(
        tunnels.loss_snapshot().await.transit_builds_accepted,
        1,
        "the build was registered and then rolled back"
    );
    assert!(
        tunnels.forward_queue_stats().refused_full >= 1,
        "the refusal was the queue being full"
    );
}

/// When `register_transit` rejects a colliding `tunnel_id`, both the long and the
/// short transit build handlers must encode `BUILD_RET_REJECTED` (30) into the
/// forwarded reply onion, rather than sealing `BUILD_RET_SUCCESS` (0) before the
/// registration check.
#[cfg(feature = "spec-tunnels")]
#[tokio::test]
async fn duplicate_transit_tunnel_id_encodes_rejection_on_the_wire() {
    use i2p_i2np::tunnel_build::{
        encrypt_request_record, encrypt_short_request_record, process_build_response,
        process_short_build_response, BuildHop, BUILD_RET_REJECTED,
    };

    let ctx = make_context();
    let netdb = NetDb::new();
    let tunnels = TunnelManager::new();

    let static_sk = x25519_dalek::StaticSecret::random();
    let static_pub = x25519_dalek::PublicKey::from(&static_sk);
    let next_keys = RouterKeys::generate();
    let next_ri = valid_store_ri(&next_keys, i2p_i2np::msg::now_ms());
    let next_ident = *next_ri.identity.ident_hash();
    netdb.insert(crate::test_support::seal(next_ri)).await;
    let (tx, mut rx) = mpsc::channel::<I2npOutbound>(8);
    let _ = ctx.register_session(next_ident, tx).await;

    let colliding_tid = 0x55AA_1122;
    assert!(tunnels
        .register_transit(
            colliding_tid,
            Some([0x11u8; 32]),
            next_ident,
            0x9999,
            [0x21u8; 32],
            [0x22u8; 32],
            false,
            false,
        )
        .await);

    let hop = BuildHop {
        to_peer: *ctx.identity().ident_hash(),
        encryption_pub: static_pub.to_bytes(),
        tunnel_id: colliding_tid,
        next_tunnel_id: 0x0506_0708,
        next_ident,
        is_gateway: false,
        is_endpoint: false,
    };
    let now_minutes = (i2p_i2np::msg::now_ms() / 60_000) as u32;

    // First, a short build with a colliding `tunnel_id` must yield retCode 30
    // on the wire.
    let (short_rec, short_keys) = encrypt_short_request_record(
        &hop,
        0x0A0B_0C0D,
        now_minutes,
        &mut rand::rng(),
    );
    let short_msg = I2npMessage {
        msg_type: I2npMessageType::ShortTunnelBuild,
        payload: ShortTunnelBuildMsg {
            records: vec![short_rec],
        }
        .encode(),
    };
    handle_short_tunnel_build(
        &ctx,
        &netdb,
        &tunnels,
        &[0x77u8; 32],
        &short_msg,
        0x4242,
        i2p_i2np::msg::default_expiration(),
        &static_sk,
    )
    .await;
    let out = tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv())
        .await
        .expect("forwarded short build")
        .expect("channel open");
    let I2npOutbound::Forced { msg: fwd_short, .. } = out else {
        panic!("expected Forced");
    };
    let mut short_recs = ShortTunnelBuildMsg::decode(&fwd_short.payload)
        .expect("decode short")
        .records;
    let short_rets =
        process_short_build_response(&mut short_recs, 1, &[0usize], &[short_keys])
            .expect("unwind short");
    assert_eq!(
        short_rets,
        vec![BUILD_RET_REJECTED],
        "short build duplicate tunnel_id must report 30 on the wire"
    );

    // Second, a long `VariableTunnelBuild` with a colliding `tunnel_id` must
    // also yield retCode 30 on the wire.
    let long_onion = encrypt_request_record(
        &hop,
        0x0E0F_1011,
        now_minutes,
        &mut rand::rng(),
    );
    let long_msg = I2npMessage {
        msg_type: I2npMessageType::VariableTunnelBuild,
        payload: VariableTunnelBuildMsg {
            records: vec![TunnelBuildRecord(long_onion.record)],
        }
        .encode(),
    };
    handle_tunnel_build(
        &ctx,
        &netdb,
        &tunnels,
        &[0x77u8; 32],
        &long_msg,
        0x4343,
        i2p_i2np::msg::default_expiration(),
        &static_sk,
    )
    .await;
    let out = tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv())
        .await
        .expect("forwarded long build")
        .expect("channel open");
    let I2npOutbound::Forced { msg: fwd_long, .. } = out else {
        panic!("expected Forced");
    };
    let mut long_recs: Vec<[u8; 528]> = VariableTunnelBuildMsg::decode(&fwd_long.payload)
        .expect("decode long")
        .records
        .into_iter()
        .map(|r| r.0)
        .collect();
    let long_rets = process_build_response(&mut long_recs, 1, &[0usize], &[long_onion])
        .expect("unwind long");
    assert_eq!(
        long_rets,
        vec![BUILD_RET_REJECTED],
        "long build duplicate tunnel_id must report 30 on the wire"
    );
}

/// A router identity the test fully controls: its RouterInfo advertises the
/// ECIES-X25519 key drawn from `keys`, so the build record can be decrypted
/// here, and an old `router.version` keeps the build on the classic 528-byte
/// record path, since short builds require version 0.9.51 or later and are the
/// only path without the phony record this test examines.
#[cfg(feature = "spec-tunnels")]
fn long_build_hop_ri(keys: &RouterKeys) -> RouterInfo {
    let mut ri = valid_store_ri(keys, i2p_i2np::msg::now_ms());
    ri.properties
        .insert("router.version".into(), "0.9.50".into());
    resign(ri, keys)
}

/// Starts a real inbound long-record build for `n` hops, lets every hop answer
/// with `rets[k]`, and returns both the records the last hop sends back to the
/// creator and the build's reply message id.
#[cfg(feature = "spec-tunnels")]
async fn simulate_inbound_long_build(
    ctx: &RouterContext,
    netdb: &NetDb,
    tunnels: &TunnelManager,
    n: usize,
    rets: &[u8],
) -> (Vec<[u8; 528]>, u32) {
    use i2p_i2np::tunnel_build::{create_build_response, decrypt_request_record};

    let mut peers = Vec::with_capacity(n);
    let mut hop_ident = Vec::with_capacity(n);
    let mut hop_secret = Vec::with_capacity(n);
    for _ in 0..n {
        let keys = RouterKeys::generate();
        let ri = long_build_hop_ri(&keys);
        peers.push(*ri.identity.ident_hash());
        hop_ident.push(*ri.identity.ident_hash());
        hop_secret.push(keys.x25519_secret.clone());
        netdb.insert(crate::test_support::seal(ri)).await;
    }
    // The gateway needs a live session before the request can leave.
    let (tx, mut rx) = mpsc::channel(8);
    let _ = ctx.register_session(peers[0], tx).await;

    // The router pool may still bootstrap an inbound build directly whereas a
    // client pool would first need an outbound wrapper.
    let router_pool = *ctx.identity().ident_hash();
    let handle = tunnels
        .initiate_build(ctx, netdb, peers[0], peers.clone(), true, router_pool)
        .await
        .expect("inbound long-record build must start");
    let sent = tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv())
        .await
        .expect("build request not handed to the gateway")
        .expect("gateway session channel closed");
    let I2npOutbound::Forced { msg, .. } = sent else {
        panic!("build request must be Forced");
    };
    let tb = VariableTunnelBuildMsg::decode(&msg.payload).expect("decode build request");
    let num = tb.records.len();
    let mut records: Vec<[u8; 528]> = tb.records.iter().map(|r| r.0).collect();

    // The hops answer in hop order, each decrypting its own record, replacing
    // it with the AEAD response and re-encrypting the rest.
    for (k, (ident, secret)) in hop_ident.iter().zip(hop_secret.iter()).enumerate() {
        let idx = records
            .iter()
            .position(|r| r[..16] == ident[..16])
            .unwrap_or_else(|| panic!("record of hop {k} not found in the build"));
        let (clear, state) = decrypt_request_record(&records[idx], secret)
            .unwrap_or_else(|| panic!("hop {k} cannot decrypt its record"));
        create_build_response(
            &mut records,
            num,
            idx,
            &state,
            &clear.reply_key,
            &clear.reply_iv,
            rets[k],
        );
    }
    (records, handle.msg_id)
}

#[cfg(feature = "spec-tunnels")]
fn build_reply_msg(records: &[[u8; 528]]) -> I2npMessage {
    I2npMessage {
        msg_type: I2npMessageType::VariableTunnelBuild,
        payload: VariableTunnelBuildMsg {
            records: records.iter().map(|r| TunnelBuildRecord(*r)).collect(),
        }
        .encode(),
    }
}

/// A hop capable of short records whose X25519 secret stays with the test, so
/// the outbound short-build records can be walked just as the remote hops are.
#[cfg(feature = "spec-tunnels")]
fn short_build_peer(second_octet: u8) -> (RouterInfo, [u8; 32], RouterKeys) {
    let keys = RouterKeys::generate();
    let (pub_key, sign_key) = keys.router_identity();
    let identity = IdentityEx::new_ed25519_x25519(&pub_key, &sign_key);
    let mut ri = RouterInfo::with_ntcp2_version(
        identity,
        format!("23.{second_octet}.0.1"),
        20_000 + u16::from(second_octet),
        i2p_core::i2p_base64::encode([0x11u8; 32]),
        i2p_core::i2p_base64::encode([0x22u8; 32]),
        2,
    );
    crate::test_support::sign(&mut ri, &keys.ed25519_signing);
    let ident = *ri.identity.ident_hash();
    (ri, ident, keys)
}

#[cfg(feature = "spec-tunnels")]
async fn short_build_test_net(
    n: usize,
    base_octet: u8,
) -> (NetDb, Vec<[u8; 32]>, Vec<RouterKeys>) {
    let netdb = NetDb::new();
    let mut idents = Vec::with_capacity(n);
    let mut keys = Vec::with_capacity(n);
    for i in 0..n {
        let (ri, ident, k) = short_build_peer(base_octet + i as u8);
        netdb.insert(crate::test_support::seal(ri)).await;
        idents.push(ident);
        keys.push(k);
    }
    (netdb, idents, keys)
}

/// Starts an outbound short build for `pool` and captures its
/// `ShortTunnelBuild` request from the first hop's session.
#[cfg(feature = "spec-tunnels")]
async fn start_short_outbound_build(
    ctx: &RouterContext,
    netdb: &NetDb,
    tunnels: &TunnelManager,
    peers: &[[u8; 32]],
    pool: crate::tunnel::PoolId,
) -> (u32, I2npMessage, u64) {
    let (tx, mut rx) = mpsc::channel(8);
    let _ = ctx.register_session(peers[0], tx).await;
    let handle = tunnels
        .initiate_build(ctx, netdb, peers[0], peers.to_vec(), false, pool)
        .await
        .expect("outbound short build must start");
    let sent = tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv())
        .await
        .expect("build request not handed to the gateway")
        .expect("gateway session channel closed");
    let I2npOutbound::Forced { msg, msg_id, exp } = sent else {
        panic!("build request must be Forced");
    };
    assert_eq!(msg_id, handle.msg_id);
    assert_eq!(msg.msg_type, I2npMessageType::ShortTunnelBuild);
    (handle.msg_id, msg, exp)
}

#[cfg(feature = "spec-tunnels")]
struct SimulatedShortReply {
    /// The complete I2NP `Garlic` message bytes, exactly as the endpoint OBEP
    /// sends them.
    garlic: Vec<u8>,
    /// The raw `ShortTunnelBuildReply` payload, type 26 without a garlic
    /// wrapper.
    reply_payload: Vec<u8>,
}

/// Walks the creator's `ShortTunnelBuild` through every hop in order, applying
/// each hop's reply layer with success, and then wraps the final reply as the
/// endpoint OBEP does, a tag garlic keyed by the endpoint's derived
/// `RGarlicKeyAndTag`.
#[cfg(feature = "spec-tunnels")]
fn simulate_short_build_hops(
    msg: &I2npMessage,
    exp: u64,
    peers: &[([u8; 32], RouterKeys)],
) -> SimulatedShortReply {
    let mut build =
        ShortTunnelBuildMsg::decode(&msg.payload).expect("outbound short build must decode");
    let n = peers.len();
    let mut endpoint = None;
    for (i, (ident, keys)) in peers.iter().enumerate() {
        let pos = build
            .records
            .iter()
            .position(|r| r[..16] == ident[..16])
            .unwrap_or_else(|| panic!("hop {i} record prefix not visible"));
        let (clear, dk) =
            decrypt_short_request_record(&build.records[pos], &keys.x25519_secret)
                .unwrap_or_else(|| panic!("hop {i} record decrypt failed"));
        assert_eq!(clear.is_endpoint(), i + 1 == n);
        i2p_i2np::tunnel_build::short_reply_transform(
            &mut build.records,
            pos,
            &dk,
            BUILD_RET_SUCCESS,
        );
        if i + 1 == n {
            endpoint = Some((clear.send_msg_id, dk));
        }
    }
    let (reply_id, dk) = endpoint.expect("at least one hop");
    let reply_payload = build.encode();
    let exp_secs = (exp / 1000).min(u32::MAX as u64) as u32;
    let mut rng = rand::rng();
    let garlic_payload = wrap_tag_garlic(
        I2npMessageType::ShortTunnelBuildReply as u8,
        reply_id,
        exp_secs,
        &reply_payload,
        &dk.garlic_key,
        &dk.garlic_tag,
        &mut rng,
    );
    let garlic = I2npMessage {
        msg_type: I2npMessageType::Garlic,
        payload: garlic_payload,
    }
    .encode_full(reply_id, exp)
    .to_vec();
    SimulatedShortReply {
        garlic,
        reply_payload,
    }
}

#[cfg(feature = "spec-tunnels")]
async fn dispatch_through_tunnel(
    ctx: &RouterContext,
    netdb: &NetDb,
    tunnels: &TunnelManager,
    bytes: &[u8],
    origin: MessageOrigin,
) {
    let floodfill = FloodfillDb::new(netdb.clone());
    let stats = FloodfillStats::default();
    let static_sk = x25519_dalek::StaticSecret::random();
    let registry = crate::dest::DestinationRegistry::new();
    dispatch_local_i2np(
        tunnels,
        netdb,
        &floodfill,
        &stats,
        ctx,
        bytes,
        origin,
        None,
        &static_sk,
        &registry,
        None,
    )
    .await;
}

/// A 3-hop outbound short build of a client pool whose own inbound tunnel carries
/// the reply completes end to end, with `ClientTunnel(client_pool)` opening the
/// tag-garlic, the tunnel becoming active, the pending entry gone and the one-time
/// key consumed.
#[cfg(feature = "spec-tunnels")]
#[tokio::test]
async fn short_build_full_cycle_through_own_client_inbound() {
    let ctx = make_context();
    let client_pool: crate::tunnel::PoolId = [0xC7u8; 32];
    let (netdb, peers, keys) = short_build_test_net(3, 40).await;
    let peer_params: Vec<([u8; 32], RouterKeys)> =
        peers.iter().copied().zip(keys.into_iter()).collect();
    let tunnels = TunnelManager::new();
    tunnels
        .install_test_inbound(
            0xA1,
            client_pool,
            [0x77u8; 32],
            0x7700,
            2,
            i2p_i2np::msg::now_ms(),
        )
        .await;

    let (build_id, msg, exp) =
        start_short_outbound_build(&ctx, &netdb, &tunnels, &peers, client_pool).await;
    let snap = tunnels.loss_snapshot().await;
    assert_eq!(snap.short_reply_own_client.started, 1);
    assert_eq!(snap.pending_out, 1);
    assert_eq!(tunnels.short_reply_key_count().await, 1);

    let simulated = simulate_short_build_hops(&msg, exp, &peer_params);
    dispatch_through_tunnel(
        &ctx,
        &netdb,
        &tunnels,
        &simulated.garlic,
        MessageOrigin::ClientTunnel(client_pool),
    )
    .await;

    let snap = tunnels.loss_snapshot().await;
    assert_eq!(snap.pending_out, 0, "the build must leave the pending set");
    assert_eq!(snap.short_reply_own_client.opened, 1);
    assert_eq!(snap.short_reply_own_client.accepted, 1);
    assert_eq!(tunnels.short_reply_key_count().await, 0);
    assert_eq!(tunnels.active_count().await, 1);
    let diag = tunnels.outbound_diag().await;
    assert!(
        diag.iter()
            .any(|d| d.build_id == build_id && d.pool == client_pool),
        "the promoted outbound tunnel belongs to the client pool"
    );
}

/// A client pool lacking healthy inbound tunnels of its own borrows a healthy
/// exploratory inbound tunnel of at least 2 hops and its tag-garlic reply arrives
/// as `ExploratoryTunnel` with `arrival_pool == own_hash`.
#[cfg(feature = "spec-tunnels")]
#[tokio::test]
async fn short_build_reply_via_borrowed_exploratory_inbound() {
    let ctx = make_context();
    let own = *ctx.identity().ident_hash();
    let client_pool: crate::tunnel::PoolId = [0xC8u8; 32];
    let (netdb, peers, keys) = short_build_test_net(3, 50).await;
    let peer_params: Vec<([u8; 32], RouterKeys)> =
        peers.iter().copied().zip(keys.into_iter()).collect();
    let tunnels = TunnelManager::new();
    tunnels
        .install_test_inbound(
            0xA2,
            own,
            [0x78u8; 32],
            0x7800,
            2,
            i2p_i2np::msg::now_ms(),
        )
        .await;

    let (_, msg, exp) =
        start_short_outbound_build(&ctx, &netdb, &tunnels, &peers, client_pool).await;
    let snap = tunnels.loss_snapshot().await;
    assert_eq!(snap.short_reply_borrowed_exploratory.started, 1);
    assert_eq!(snap.short_reply_own_client.started, 0);
    assert_eq!(tunnels.short_reply_key_count().await, 1);

    let simulated = simulate_short_build_hops(&msg, exp, &peer_params);
    dispatch_through_tunnel(
        &ctx,
        &netdb,
        &tunnels,
        &simulated.garlic,
        MessageOrigin::ExploratoryTunnel,
    )
    .await;

    let snap = tunnels.loss_snapshot().await;
    assert_eq!(snap.pending_out, 0);
    assert_eq!(snap.short_reply_borrowed_exploratory.opened, 1);
    assert_eq!(snap.short_reply_borrowed_exploratory.accepted, 1);
    assert_eq!(snap.short_reply_own_client.accepted, 0);
    assert_eq!(tunnels.short_reply_key_count().await, 0);
    assert_eq!(tunnels.active_count().await, 1);
}

/// The same tag-garlic presented through another client pool or directly from a
/// transport peer is rejected and leaves the waiting build's key alive, after which
/// the real delivery through the owning `ClientTunnel(pool)` completes the build.
#[cfg(feature = "spec-tunnels")]
#[tokio::test]
async fn short_build_reply_wrong_pool_and_direct_peer_keep_key_alive() {
    let ctx = make_context();
    let client_pool: crate::tunnel::PoolId = [0xC9u8; 32];
    let other_pool: crate::tunnel::PoolId = [0xCAu8; 32];
    let (netdb, peers, keys) = short_build_test_net(3, 54).await;
    let peer_params: Vec<([u8; 32], RouterKeys)> =
        peers.iter().copied().zip(keys.into_iter()).collect();
    let tunnels = TunnelManager::new();
    tunnels
        .install_test_inbound(
            0xA3,
            client_pool,
            [0x79u8; 32],
            0x7900,
            2,
            i2p_i2np::msg::now_ms(),
        )
        .await;

    let (build_id, msg, exp) =
        start_short_outbound_build(&ctx, &netdb, &tunnels, &peers, client_pool).await;
    let simulated = simulate_short_build_hops(&msg, exp, &peer_params);

    dispatch_through_tunnel(
        &ctx,
        &netdb,
        &tunnels,
        &simulated.garlic,
        MessageOrigin::ClientTunnel(other_pool),
    )
    .await;
    assert_eq!(tunnels.short_reply_key_count().await, 1);
    assert_eq!(tunnels.loss_snapshot().await.pending_out, 1);
    assert_eq!(tunnels.active_count().await, 0);
    assert_eq!(
        tunnels.loss_snapshot().await.short_reply_own_client.opened,
        0
    );

    dispatch_through_tunnel(
        &ctx,
        &netdb,
        &tunnels,
        &simulated.garlic,
        MessageOrigin::DirectPeer([0xEEu8; 32]),
    )
    .await;
    assert_eq!(
        tunnels.short_reply_key_count().await,
        1,
        "a direct peer must not consume the tunnel reply key"
    );
    assert_eq!(tunnels.loss_snapshot().await.pending_out, 1);
    assert_eq!(tunnels.active_count().await, 0);

    dispatch_through_tunnel(
        &ctx,
        &netdb,
        &tunnels,
        &simulated.garlic,
        MessageOrigin::ClientTunnel(client_pool),
    )
    .await;
    let snap = tunnels.loss_snapshot().await;
    assert_eq!(snap.pending_out, 0);
    assert_eq!(snap.short_reply_own_client.opened, 1);
    assert_eq!(snap.short_reply_own_client.accepted, 1);
    assert_eq!(tunnels.short_reply_key_count().await, 0);
    assert_eq!(tunnels.active_count().await, 1);
    assert!(tunnels
        .outbound_diag()
        .await
        .iter()
        .any(|d| d.build_id == build_id));

    // Replaying the consumed tag-garlic is rejected and changes nothing.
    dispatch_through_tunnel(
        &ctx,
        &netdb,
        &tunnels,
        &simulated.garlic,
        MessageOrigin::ClientTunnel(client_pool),
    )
    .await;
    let snap = tunnels.loss_snapshot().await;
    assert_eq!(snap.short_reply_own_client.opened, 1);
    assert_eq!(snap.short_reply_own_client.accepted, 1);
    assert_eq!(tunnels.active_count().await, 1);
}

/// A corrupted AEAD frame carrying the same 8-byte tag is rejected without
/// destroying the waiting build's key, and the authentic frame then completes the
/// build.
#[cfg(feature = "spec-tunnels")]
#[tokio::test]
async fn short_build_reply_bad_aead_same_tag_keeps_key_alive() {
    let ctx = make_context();
    let client_pool: crate::tunnel::PoolId = [0xCCu8; 32];
    let (netdb, peers, keys) = short_build_test_net(3, 58).await;
    let peer_params: Vec<([u8; 32], RouterKeys)> =
        peers.iter().copied().zip(keys.into_iter()).collect();
    let tunnels = TunnelManager::new();
    tunnels
        .install_test_inbound(
            0xA4,
            client_pool,
            [0x7Au8; 32],
            0x7A00,
            2,
            i2p_i2np::msg::now_ms(),
        )
        .await;

    let (_, msg, exp) =
        start_short_outbound_build(&ctx, &netdb, &tunnels, &peers, client_pool).await;
    let simulated = simulate_short_build_hops(&msg, exp, &peer_params);

    let mut corrupted = simulated.garlic.clone();
    let last = corrupted.len() - 1;
    corrupted[last] ^= 0x01;
    dispatch_through_tunnel(
        &ctx,
        &netdb,
        &tunnels,
        &corrupted,
        MessageOrigin::ClientTunnel(client_pool),
    )
    .await;
    assert_eq!(
        tunnels.short_reply_key_count().await,
        1,
        "a bad AEAD packet must leave the key alive"
    );
    assert_eq!(tunnels.loss_snapshot().await.pending_out, 1);
    assert_eq!(tunnels.active_count().await, 0);
    assert_eq!(
        tunnels.loss_snapshot().await.short_reply_own_client.opened,
        0
    );

    dispatch_through_tunnel(
        &ctx,
        &netdb,
        &tunnels,
        &simulated.garlic,
        MessageOrigin::ClientTunnel(client_pool),
    )
    .await;
    let snap = tunnels.loss_snapshot().await;
    assert_eq!(snap.pending_out, 0);
    assert_eq!(snap.short_reply_own_client.opened, 1);
    assert_eq!(snap.short_reply_own_client.accepted, 1);
    assert_eq!(tunnels.short_reply_key_count().await, 0);
    assert_eq!(tunnels.active_count().await, 1);
}

/// When the outbound OBEP also serves as the reply IBGW, no tag-garlic key is
/// registered and the reply arrives as a raw type-26 `ShortTunnelBuildReply`
/// through the reply tunnel; the build still completes and counts the reply path.
#[cfg(feature = "spec-tunnels")]
#[tokio::test]
async fn short_build_reply_obep_equals_reply_ibgw_raw_type_26() {
    let ctx = make_context();
    let client_pool: crate::tunnel::PoolId = [0xCBu8; 32];
    let (netdb, peers, keys) = short_build_test_net(3, 62).await;
    let peer_params: Vec<([u8; 32], RouterKeys)> =
        peers.iter().copied().zip(keys.into_iter()).collect();
    let tunnels = TunnelManager::new();
    // The client's inbound gateway is the outbound endpoint itself.
    tunnels
        .install_test_inbound(
            0xA5,
            client_pool,
            peers[2],
            0x7B00,
            2,
            i2p_i2np::msg::now_ms(),
        )
        .await;

    let (build_id, msg, exp) =
        start_short_outbound_build(&ctx, &netdb, &tunnels, &peers, client_pool).await;
    assert_eq!(
        tunnels.short_reply_key_count().await,
        0,
        "OBEP == reply IBGW skips the tag-garlic key"
    );
    let simulated = simulate_short_build_hops(&msg, exp, &peer_params);
    let raw = I2npMessage {
        msg_type: I2npMessageType::ShortTunnelBuildReply,
        payload: simulated.reply_payload,
    }
    .encode_full(build_id, exp)
    .to_vec();
    dispatch_through_tunnel(
        &ctx,
        &netdb,
        &tunnels,
        &raw,
        MessageOrigin::ClientTunnel(client_pool),
    )
    .await;

    let snap = tunnels.loss_snapshot().await;
    assert_eq!(snap.pending_out, 0);
    assert_eq!(snap.short_reply_own_client.started, 1);
    assert_eq!(snap.short_reply_own_client.opened, 1);
    assert_eq!(snap.short_reply_own_client.accepted, 1);
    assert_eq!(tunnels.active_count().await, 1);
}

/// The local zero-hop reply path that bootstraps the exploratory pool keeps
/// working, with the endpoint's tag-garlic arriving in a `TunnelGateway` on the
/// zero-hop id and being opened as `ExploratoryTunnel` with
/// `arrival_pool == own_hash`.
#[cfg(feature = "spec-tunnels")]
#[tokio::test]
async fn short_build_reply_zero_hop_service_path() {
    let ctx = make_context();
    let own = *ctx.identity().ident_hash();
    let (netdb, peers, keys) = short_build_test_net(3, 66).await;
    let peer_params: Vec<([u8; 32], RouterKeys)> =
        peers.iter().copied().zip(keys.into_iter()).collect();
    let tunnels = TunnelManager::new();

    let (_, msg, exp) =
        start_short_outbound_build(&ctx, &netdb, &tunnels, &peers, own).await;
    assert_eq!(
        tunnels.loss_snapshot().await.short_reply_local_zero_hop.started,
        1
    );
    assert_eq!(tunnels.short_reply_key_count().await, 1);
    let simulated = simulate_short_build_hops(&msg, exp, &peer_params);
    let ztid = tunnels.create_zero_hop_inbound().await;
    let local = handle_tunnel_gateway_ingress(&tunnels, &ctx, ztid, &simulated.garlic).await;
    assert_eq!(local.len(), 1, "the zero-hop gateway delivers locally");
    dispatch_through_tunnel(
        &ctx,
        &netdb,
        &tunnels,
        &local[0],
        MessageOrigin::ExploratoryTunnel,
    )
    .await;

    let snap = tunnels.loss_snapshot().await;
    assert_eq!(snap.pending_out, 0);
    assert_eq!(snap.short_reply_local_zero_hop.opened, 1);
    assert_eq!(snap.short_reply_local_zero_hop.accepted, 1);
    assert_eq!(tunnels.short_reply_key_count().await, 0);
    assert_eq!(tunnels.active_count().await, 1);
}

/// A long inbound build reply must be recognized **before** the transit record
/// scan. With 1 through 7 hops the build carries a phony record prefixed with this
/// router's own hash, and the scan used to find it, fail to decrypt the filler and
/// return, so the pending build never saw its reply.
#[cfg(feature = "spec-tunnels")]
#[tokio::test]
async fn long_inbound_build_reply_is_dispatched_before_the_transit_scan() {
    let ctx = make_context();
    let netdb = NetDb::new();
    let tunnels = TunnelManager::new();
    let static_sk = x25519_dalek::StaticSecret::random();

    // Requires, this router's own inbound tunnels allow 1 through 7 real hops, so
    // the eighth slot always remains available for its mandatory phony record.
    for n in 1..=7usize {
        let (records, build_id) =
            simulate_inbound_long_build(&ctx, &netdb, &tunnels, n, &vec![0u8; n]).await;
        handle_tunnel_build(
            &ctx,
            &netdb,
            &tunnels,
            &[0x77u8; 32],
            &build_reply_msg(&records),
            build_id,
            i2p_i2np::msg::default_expiration(),
            &static_sk,
        )
        .await;
        let diag = tunnels.inbound_diag().await;
        assert!(
            diag.iter().any(|d| d.build_id == build_id),
            "{n} hops: the reply must promote the inbound tunnel"
        );
        assert!(
            !tunnels.pending_inbound_ids().await.contains(&build_id),
            "{n} hops: a promoted build must leave the pending set"
        );
    }
}

/// The same dispatch must work when a hop has rewritten the message id, because
/// the AEAD unwind of this router's own record is what identifies the build.
#[cfg(feature = "spec-tunnels")]
#[tokio::test]
async fn long_inbound_build_reply_matches_by_aead_when_the_id_changed() {
    let ctx = make_context();
    let netdb = NetDb::new();
    let tunnels = TunnelManager::new();
    let static_sk = x25519_dalek::StaticSecret::random();

    let (records, build_id) =
        simulate_inbound_long_build(&ctx, &netdb, &tunnels, 2, &[0, 0]).await;
    let rewritten = build_id ^ 0x5A5A_5A5A;
    assert!(!tunnels.pending_inbound_ids().await.contains(&rewritten));
    handle_tunnel_build(
        &ctx,
        &netdb,
        &tunnels,
        &[0x78u8; 32],
        &build_reply_msg(&records),
        rewritten,
        i2p_i2np::msg::default_expiration(),
        &static_sk,
    )
    .await;
    assert!(
        tunnels
            .inbound_diag()
            .await
            .iter()
            .any(|d| d.build_id == build_id),
        "the AEAD unwind must promote the build whose id was rewritten"
    );
    assert!(!tunnels.pending_inbound_ids().await.contains(&build_id));
}

/// An explicit rejection from one hop retires the build instead of promoting
/// it, and the reply is still consumed rather than forwarded as a transit
/// request.
#[cfg(feature = "spec-tunnels")]
#[tokio::test]
async fn long_inbound_build_reply_with_a_rejection_is_not_promoted() {
    let ctx = make_context();
    let netdb = NetDb::new();
    let tunnels = TunnelManager::new();
    let static_sk = x25519_dalek::StaticSecret::random();

    let (records, build_id) =
        simulate_inbound_long_build(&ctx, &netdb, &tunnels, 3, &[0, 30, 0]).await;
    handle_tunnel_build(
        &ctx,
        &netdb,
        &tunnels,
        &[0x79u8; 32],
        &build_reply_msg(&records),
        build_id,
        i2p_i2np::msg::default_expiration(),
        &static_sk,
    )
    .await;
    assert!(
        !tunnels
            .inbound_diag()
            .await
            .iter()
            .any(|d| d.build_id == build_id),
        "a declined build must not become an inbound tunnel"
    );
    assert!(
        !tunnels.pending_inbound_ids().await.contains(&build_id),
        "a declined build must be retired"
    );
}

/// A genuine transit build for this router must still be processed as transit
/// while an unrelated inbound build is pending, so the reply check returns
/// false unless the AEAD unwind of a real record matches.
#[cfg(feature = "spec-tunnels")]
#[tokio::test]
async fn genuine_transit_build_is_forwarded_with_a_pending_inbound_build() {
    use i2p_i2np::tunnel_build::{encrypt_request_record, BuildHop};

    let ctx = make_context();
    let netdb = NetDb::new();
    let tunnels = TunnelManager::new();

    // An unrelated inbound build is left pending.
    let (_records, pending_id) =
        simulate_inbound_long_build(&ctx, &netdb, &tunnels, 1, &[0]).await;
    assert!(tunnels.pending_inbound_ids().await.contains(&pending_id));

    // A real transit request arrives with its record encrypted to this router's
    // own static key, while the next hop resolves and holds a session.
    let our_sk = x25519_dalek::StaticSecret::random();
    let our_pub = x25519_dalek::PublicKey::from(&our_sk);
    let next_ri = long_build_hop_ri(&RouterKeys::generate());
    let next_ident = *next_ri.identity.ident_hash();
    netdb.insert(crate::test_support::seal(next_ri)).await;
    let (tx, mut rx) = mpsc::channel(8);
    let _ = ctx.register_session(next_ident, tx).await;

    let hop = BuildHop {
        to_peer: *ctx.identity().ident_hash(),
        encryption_pub: our_pub.to_bytes(),
        tunnel_id: 0x0A0B_0C0D,
        next_tunnel_id: 0x0E0F_1011,
        next_ident,
        is_gateway: false,
        is_endpoint: false,
    };
    let reply_id = 0x1122_3344;
    let now_minutes = (i2p_i2np::msg::now_ms() / 60_000) as u32;
    let enc = encrypt_request_record(&hop, reply_id, now_minutes, &mut rand::rng());
    let msg = I2npMessage {
        msg_type: I2npMessageType::VariableTunnelBuild,
        payload: VariableTunnelBuildMsg {
            records: vec![TunnelBuildRecord(enc.record)],
        }
        .encode(),
    };
    handle_tunnel_build(
        &ctx,
        &netdb,
        &tunnels,
        &[0x33u8; 32],
        &msg,
        0x4242,
        i2p_i2np::msg::default_expiration(),
        &our_sk,
    )
    .await;

    let out = tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv())
        .await
        .expect("the transit build was not forwarded")
        .expect("next-hop session channel closed");
    match out {
        I2npOutbound::Forced {
            msg,
            msg_id,
            exp,
        } => {
            assert_eq!(msg_id, reply_id, "the hop's reply id must be kept");
            assert_eq!(msg.msg_type, I2npMessageType::VariableTunnelBuild);
            assert!(exp > i2p_i2np::msg::now_ms());
        }
        I2npOutbound::Auto(_) => panic!("a transit forward must be Forced"),
    }
    assert!(
        tunnels.pending_inbound_ids().await.contains(&pending_id),
        "the unrelated pending build must stay pending"
    );
}

/// When this router is the endpoint of a build whose reply route is the router
/// itself, the reply is injected into the local tunnel instead of being sent to its
/// own key, since there is no transport session to itself. The zero-hop reply
/// tunnel returns it for local dispatch into `handle_tunnel_build_reply`.
#[cfg(feature = "spec-tunnels")]
#[tokio::test]
async fn endpoint_reply_addressed_to_us_is_injected_locally() {
    use i2p_i2np::tunnel_build::{encrypt_request_record, BuildHop};

    let ctx = make_context();
    let netdb = NetDb::new();
    let tunnels = TunnelManager::new();
    let zero_hop = tunnels.create_zero_hop_inbound().await;
    // The zero-hop id serves a build reply only while a `LocalZeroHop` build
    // attempt is in flight, and the only production shape is this router's own
    // bootstrap build, which uses the zero-hop id as its reply route.
    tunnels.add_zero_hop_build_attempt_for_test(0x4242).await;

    let our_sk = x25519_dalek::StaticSecret::random();
    let our_pub = x25519_dalek::PublicKey::from(&our_sk);
    let hop = BuildHop {
        to_peer: *ctx.identity().ident_hash(),
        encryption_pub: our_pub.to_bytes(),
        tunnel_id: 0x0A0B_0C0D,
        next_tunnel_id: zero_hop,
        next_ident: *ctx.identity().ident_hash(),
        is_gateway: false,
        is_endpoint: true,
    };
    let reply_id = 0x1122_3344;
    let now_minutes = (i2p_i2np::msg::now_ms() / 60_000) as u32;
    let enc = encrypt_request_record(&hop, reply_id, now_minutes, &mut rand::rng());
    let msg = I2npMessage {
        msg_type: I2npMessageType::VariableTunnelBuild,
        payload: VariableTunnelBuildMsg {
            records: vec![TunnelBuildRecord(enc.record)],
        }
        .encode(),
    };
    let locals = handle_tunnel_build(
        &ctx,
        &netdb,
        &tunnels,
        &[0x33u8; 32],
        &msg,
        0x4242,
        i2p_i2np::msg::default_expiration(),
        &our_sk,
    )
    .await;
    assert_eq!(
        locals.len(),
        1,
        "the local zero-hop tunnel delivers the reply"
    );
    let (inner, _, _) = I2npMessage::decode_full(&locals[0]).expect("decodable reply");
    assert_eq!(inner.msg_type, I2npMessageType::VariableTunnelBuildReply);
    assert_eq!(
        tunnels.unknown_tunnel_gateway_count().await,
        0,
        "the local route is known, not a stray gateway"
    );
}

fn lane_envelope(peer: [u8; 32], msg_id: u32, msg: I2npMessage) -> InboundEnvelope {
    InboundEnvelope {
        peer_key: peer,
        msg,
        msg_id,
        exp: i2p_i2np::msg::now_ms() + 60_000,
        enqueued_at: Some((
            std::time::Instant::now(),
            i2p_metrics::diag::active_epoch(i2p_metrics::DiagGroup::DispatchLatency),
        )),
    }
}

/// A lane worker for tests that need no real `Hooks`, allowing any closure to
/// park the worker while the production path stays statically dispatched.
struct TestHandler<F>(F);

impl<F, Fut> InboundHandler for TestHandler<F>
where
    F: Fn(LaneTask) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send,
{
    fn handle(&self, task: LaneTask) -> impl std::future::Future<Output = ()> + Send {
        (self.0)(task)
    }
}

fn data_msg(marker: u8) -> I2npMessage {
    I2npMessage {
        msg_type: I2npMessageType::TunnelData,
        payload: vec![marker],
    }
}

fn control_msg() -> I2npMessage {
    I2npMessage {
        msg_type: I2npMessageType::DatabaseStore,
        payload: vec![0],
    }
}

/// A control-plane handler parked in the NetDB or in a limiter must not hold up the
/// same peer's tunnel cells. Before the split both shared one ordered lane, so a
/// blocked control message delayed the data behind it and could overflow the lane.
#[tokio::test]
async fn a_stuck_control_handler_does_not_delay_tunnel_data() {
    assert_eq!(
        InboundClass::of(&I2npMessageType::TunnelGateway),
        InboundClass::Data,
        "a gateway message carries a tunnel cell too"
    );
    assert_eq!(
        InboundClass::of(&I2npMessageType::DatabaseStore),
        InboundClass::Control
    );

    let data_seen = Arc::new(tokio::sync::Mutex::new(Vec::<u8>::new()));
    let control_started = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let lanes = {
        let data_seen = data_seen.clone();
        let control_started = control_started.clone();
        let release = release.clone();
        let handler = TestHandler(move |task: LaneTask| {
            let data_seen = data_seen.clone();
            let control_started = control_started.clone();
            let release = release.clone();
            async move {
                let LaneTask::Inbound(env) = task else {
                    panic!("the test only queues inbound envelopes")
                };
                match InboundClass::of(&env.msg.msg_type) {
                    InboundClass::Data => data_seen.lock().await.push(env.msg.payload[0]),
                    InboundClass::Control => {
                        control_started.notify_one();
                        release.notified().await;
                    }
                    InboundClass::ClientLocal => {
                        unreachable!("InboundClass::of never routes direct peers to ClientLocal")
                    }
                }
            }
        });
        InboundLanes::new(handler)
    };

    let peer = [0x33u8; 32];
    assert!(matches!(
        lanes.enqueue(InboundClass::Control, lane_envelope(peer, 1, control_msg())),
        LaneSend::Queued
    ));
    control_started.notified().await;

    for marker in 0..32u8 {
        assert!(
            matches!(
                lanes.enqueue(
                    InboundClass::Data,
                    lane_envelope(peer, 2 + u32::from(marker), data_msg(marker))
                ),
                LaneSend::Queued
            ),
            "the data lane must not inherit the control plane's backlog"
        );
    }

    // The cells run to completion while the control handler remains parked.
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    while data_seen.lock().await.len() < 32 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "tunnel data is waiting behind the stuck control handler"
        );
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert_eq!(
        *data_seen.lock().await,
        (0..32u8).collect::<Vec<_>>(),
        "a peer's cells must keep their order inside the data plane"
    );
    assert_eq!(lanes.dropped(InboundClass::Data), 0);
    release.notify_one();
}

/// The drop counters belong to each plane separately: filling a data lane must not
/// appear as a control-plane drop, and the control plane of the same peer keeps
/// accepting its own messages.
#[tokio::test]
async fn a_full_data_lane_counts_its_own_drops_only() {
    let release = Arc::new(tokio::sync::Notify::new());
    let lanes = {
        let release = release.clone();
        let handler = TestHandler(move |_task: LaneTask| {
            let release = release.clone();
            async move { release.notified().await }
        });
        InboundLanes::new(handler)
    };

    let peer = [0x77u8; 32];
    let mut queued = 0u32;
    loop {
        match lanes.enqueue(
            InboundClass::Data,
            lane_envelope(peer, queued + 1, data_msg(0)),
        ) {
            LaneSend::Queued => queued += 1,
            LaneSend::Dropped { class_total } => {
                assert_eq!(class_total, 1, "the first overflow is drop #1");
                break;
            }
            LaneSend::Closed => panic!("lane closed unexpectedly"),
        }
    }
    // One worker holds a message while parked, so the lane itself accepted
    // exactly its depth and nothing beyond that is taken.
    assert!(
        queued == INBOUND_DATA_LANE_DEPTH as u32
            || queued == INBOUND_DATA_LANE_DEPTH as u32 + 1,
        "a full lane accepted {queued} messages (depth {INBOUND_DATA_LANE_DEPTH})"
    );
    assert_eq!(lanes.dropped(InboundClass::Data), 1);
    assert_eq!(
        lanes.dropped(InboundClass::Control),
        0,
        "a data-plane overflow must not be counted as a control-plane drop"
    );
    assert!(
        matches!(
            lanes.enqueue(InboundClass::Control, lane_envelope(peer, 999, control_msg())),
            LaneSend::Queued
        ),
        "the control lane of the same peer is empty"
    );
    assert_eq!(lanes.dropped(InboundClass::Control), 0);
    release.notify_waiters();
}

/// `InboundClass::ClientLocal` accepts strictly `MessageOrigin::ClientTunnel(_)`
/// deliveries, never `DirectPeer` or `ExploratoryTunnel`, and stays unblocked while
/// `Control` workers are parked on floodfill or NetDB work.
#[tokio::test]
async fn client_local_plane_isolates_client_tunnels_and_rejects_non_client_origins() {
    let client_pool = [0xA1u8; 32];
    assert_eq!(
        InboundClass::for_local_origin(&MessageOrigin::ClientTunnel(client_pool)),
        InboundClass::ClientLocal
    );
    assert_eq!(
        InboundClass::for_local_origin(&MessageOrigin::ExploratoryTunnel),
        InboundClass::Control
    );
    assert_eq!(
        InboundClass::for_local_origin(&MessageOrigin::DirectPeer([0xB2u8; 32])),
        InboundClass::Control
    );
    assert_ne!(
        InboundClass::of(&I2npMessageType::Garlic),
        InboundClass::ClientLocal,
        "direct transport Garlic must never enter ClientLocal"
    );

    let client_seen = Arc::new(tokio::sync::Mutex::new(Vec::<u8>::new()));
    let control_started = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let lanes = {
        let client_seen = client_seen.clone();
        let control_started = control_started.clone();
        let release = release.clone();
        let handler = TestHandler(move |task: LaneTask| {
            let client_seen = client_seen.clone();
            let control_started = control_started.clone();
            let release = release.clone();
            async move {
                match task {
                    LaneTask::Local(local)
                        if matches!(local.origin, MessageOrigin::ClientTunnel(_)) =>
                    {
                        client_seen.lock().await.push(local.bytes[0]);
                    }
                    LaneTask::Inbound(_) | LaneTask::Local(_) => {
                        control_started.notify_one();
                        release.notified().await;
                    }
                }
            }
        });
        InboundLanes::new(handler)
    };

    // The control lane is parked for the exact same lane key as `client_pool`.
    assert!(matches!(
        lanes.enqueue(
            InboundClass::Control,
            lane_envelope(client_pool, 1, control_msg())
        ),
        LaneSend::Queued
    ));
    control_started.notified().await;

    // Client-tunnel deliveries complete in strict order while `Control` is
    // completely blocked.
    for seq in 0..24u8 {
        assert!(matches!(
            lanes.enqueue_local(LocalDelivery {
                bytes: vec![seq],
                origin: MessageOrigin::ClientTunnel(client_pool),
                arrived_via_build: Some(7),
                lane_key: client_pool,
                enqueued_at: Some((
                    std::time::Instant::now(),
                    i2p_metrics::diag::active_epoch(i2p_metrics::DiagGroup::DispatchLatency),
                )),
            }),
            LaneSend::Queued
        ));
    }

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    while client_seen.lock().await.len() < 24 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "ClientLocal deliveries stalled behind blocked Control worker"
        );
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert_eq!(*client_seen.lock().await, (0..24u8).collect::<Vec<_>>());
    assert_eq!(lanes.dropped(InboundClass::ClientLocal), 0);
    release.notify_waiters();
}

/// `FloodStoreQueueState` coalesces repeated stores for the same key, keeping the
/// freshest payload together with the union of `and_next_day` and `excluded`, and
/// drops new keys past capacity without evicting the keys already queued.
#[test]
fn flood_store_queue_coalesces_duplicates_and_enforces_cap() {
    let state = FloodStoreQueueState::new(2);
    let k1 = [0x11u8; 32];
    let k2 = [0x22u8; 32];
    let k3 = [0x33u8; 32];

    let mk_job = |key: [u8; 32], val: u8, excl: u8, next_day: bool, freshness_ms: u64| {
        FloodStoreJob {
            key,
            store: DatabaseStore {
                key,
                store_type: i2p_i2np::msg::STORE_TYPE_ROUTER_INFO,
                value: vec![val],
                reply_token: 42,
                ..Default::default()
            },
            excluded: vec![[excl; 32]],
            and_next_day: next_day,
            is_leaseset: false,
            freshness_ms,
            expires_ms: None,
        }
    };

    assert_eq!(
        state.enqueue(mk_job(k1, 1, 0xA0, false, 1000)),
        FloodEnqueueOutcome::Queued
    );
    assert_eq!(
        state.enqueue(mk_job(k2, 2, 0xB0, false, 1000)),
        FloodEnqueueOutcome::Queued
    );
    // With the queue at cap=2, a brand-new key is dropped.
    assert_eq!(
        state.enqueue(mk_job(k3, 3, 0xC0, false, 1000)),
        FloodEnqueueOutcome::Dropped
    );
    assert_eq!(state.dropped.load(Ordering::Relaxed), 1);

    // Coalescing an already-queued key with a fresher revision succeeds even at
    // full cap.
    assert_eq!(
        state.enqueue(mk_job(k1, 99, 0xA1, true, 2000)),
        FloodEnqueueOutcome::Coalesced
    );
    assert_eq!(state.coalesced.load(Ordering::Relaxed), 1);

    let first = state.pop().expect("first job");
    assert_eq!(first.key, k1);
    assert_eq!(first.store.value, vec![99], "freshest payload kept");
    assert!(first.and_next_day, "and_next_day OR-merged");
    assert!(first.excluded.contains(&[0xA0; 32]) && first.excluded.contains(&[0xA1; 32]));

    let second = state.pop().expect("second job");
    assert_eq!(second.key, k2);
    assert!(state.pop().is_none(), "coalesced key was not duplicated");
}

/// The `FloodStoreQueue` workers asynchronously re-flood queued `DatabaseStore`
/// messages with their reply tokens cleared and update `stores_reflooded`.
#[tokio::test]
async fn flood_store_queue_worker_refloods_in_background() {
    let netdb = NetDb::new();
    let ctx = make_context();
    let stats = Arc::new(FloodfillStats::default());

    // Two floodfills are seeded in the NetDB and outbound channels are wired
    // for both.
    let mut rxs = Vec::new();
    for _ in 0..2 {
        let keys = RouterKeys::generate();
        let mut ri = valid_store_ri(&keys, i2p_i2np::msg::now_ms());
        ri.properties.insert("caps".into(), "fR".into());
        let ri = resign(ri, &keys);
        let hash = *ri.identity.ident_hash();
        netdb.insert(crate::test_support::seal(ri)).await;
        let (tx, rx) = mpsc::channel::<I2npOutbound>(4);
        ctx.register_session(hash, tx).await;
        rxs.push(rx);
    }
    assert_eq!(netdb.floodfill_count().await, 2);

    // A published RouterInfo is inserted so the pre-send freshness check admits
    // it.
    let subj_keys = RouterKeys::generate();
    let subj_ts = i2p_i2np::msg::now_ms();
    let subj_ri = valid_store_ri(&subj_keys, subj_ts);
    let store_key = *subj_ri.identity.ident_hash();
    let subj_bytes = subj_ri.serialize();
    netdb.insert(crate::test_support::seal(subj_ri)).await;

    let queue = FloodStoreQueue::spawn_with_cap(netdb, ctx, Arc::clone(&stats), 16, 1);
    assert_eq!(
        queue.enqueue(FloodStoreJob {
            key: store_key,
            store: DatabaseStore {
                key: store_key,
                store_type: i2p_i2np::msg::STORE_TYPE_ROUTER_INFO,
                value: subj_bytes,
                reply_token: 0xDEAD_BEEF,
                ..Default::default()
            },
            excluded: Vec::new(),
            and_next_day: false,
            is_leaseset: false,
            freshness_ms: subj_ts,
            expires_ms: None,
        }),
        FloodEnqueueOutcome::Queued
    );

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    while stats.stores_reflooded.load(Ordering::Relaxed) < 2 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "background FloodStoreQueue worker did not finish re-flooding"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    for mut rx in rxs {
        let out = rx.try_recv().expect("flooded message");
        let I2npOutbound::Auto(msg) = out else {
            panic!("expected Auto outbound");
        };
        assert_eq!(msg.msg_type, I2npMessageType::DatabaseStore);
        let decoded = DatabaseStore::decode(&msg.payload).expect("decode store");
        assert_eq!(decoded.key, store_key);
        assert_eq!(decoded.reply_token, 0, "re-flooded store clears reply token");
    }
}

/// An older RouterInfo or LeaseSet arriving out of order must never overwrite a
/// fresher queued copy, superseded, expired and private entries are skipped before
/// sending, and at most one worker floods a given key at a time.
#[tokio::test]
async fn stage95_flood_store_queue_rejects_stale_versions_and_serializes_per_key() {
    let db = NetDb::new();
    let keys = RouterKeys::generate();
    let now = i2p_i2np::msg::now_ms();
    let old_ri = valid_store_ri(&keys, now - 120_000);
    let new_ri = valid_store_ri(&keys, now - 1_000);
    let hash = *new_ri.identity.ident_hash();
    let old_ts = old_ri.timestamp;
    let new_ts = new_ri.timestamp;
    let old_bytes = old_ri.serialize();
    let new_bytes = new_ri.serialize();
    db.insert(crate::test_support::seal(old_ri)).await;
    db.insert(crate::test_support::seal(new_ri)).await;

    let mk_ri_job = |bytes: Vec<u8>, ts: u64, excl: u8, next_day: bool| FloodStoreJob {
        key: hash,
        store: DatabaseStore {
            key: hash,
            store_type: i2p_i2np::msg::STORE_TYPE_ROUTER_INFO,
            value: bytes,
            reply_token: 123,
            ..Default::default()
        },
        excluded: vec![[excl; 32]],
        and_next_day: next_day,
        is_leaseset: false,
        freshness_ms: ts,
        expires_ms: None,
    };

    // In order A a fresh record arrives first and a stale one after it, so the
    // fresh payload survives and the exclusions are merged.
    let state = Arc::new(FloodStoreQueueState::new(16));
    assert_eq!(
        state.enqueue(mk_ri_job(new_bytes.clone(), new_ts, 0x01, false)),
        FloodEnqueueOutcome::Queued
    );
    assert_eq!(
        state.enqueue(mk_ri_job(old_bytes.clone(), old_ts, 0x02, true)),
        FloodEnqueueOutcome::Coalesced
    );
    let (popped, guard) = state.pop_runnable().expect("runnable job");
    assert_eq!(popped.freshness_ms, new_ts, "stale enqueue must not replace fresher RI");
    assert_eq!(
        RouterInfo::deserialize(&popped.store.value).unwrap().timestamp,
        new_ts
    );
    assert!(popped.and_next_day);
    assert!(popped.excluded.contains(&[0x01; 32]) && popped.excluded.contains(&[0x02; 32]));
    assert!(flood_job_is_still_current(&db, &popped).await);

    // Per-key serialization applies while `guard` is held: a newer job for the
    // same key stays queued and is not popped by a second worker.
    assert_eq!(
        state.enqueue(mk_ri_job(new_bytes.clone(), new_ts + 1, 0x03, false)),
        FloodEnqueueOutcome::Queued
    );
    assert!(
        state.pop_runnable().is_none(),
        "same key must not be flooded concurrently by two workers"
    );
    drop(guard);
    let (second, _g2) = state.pop_runnable().expect("now runnable after in-flight drop");
    assert_eq!(second.freshness_ms, new_ts + 1);

    // A stale RouterInfo compared against the NetDB is rejected by
    // `flood_job_is_still_current`.
    let stale_job = mk_ri_job(old_bytes, old_ts, 0x04, false);
    assert!(
        !flood_job_is_still_current(&db, &stale_job).await,
        "superseded RI must not be re-flooded"
    );

    // A private, non-published LeaseSet is never eligible for flooding.
    let signing = i2p_core::ed25519_dalek::SigningKey::generate(&mut rand::rng());
    let id = IdentityEx::new_ed25519_x25519(&[0x55u8; 32], &signing.verifying_key().to_bytes());
    let now_s = (now / 1000) as u32;
    let ls_bytes = i2p_core::ls2::build_signed_ls2(
        &id,
        &signing,
        now_s,
        600,
        &[i2p_core::ls2::Lease2::new([0xAAu8; 32], 9, now_s + 500)],
        &[],
        &[],
    )
    .expect("build LS2");
    let ls_key = *id.ident_hash();
    let (ls_out, ls_fresh) = db
        .store_leaseset_from_with_freshness(
            ls_key,
            i2p_i2np::msg::STORE_TYPE_STANDARD_LEASESET2,
            ls_bytes.clone(),
            false, // Private, not received as published.
        )
        .await;
    assert!(ls_out.is_valid());
    let priv_ls_job = FloodStoreJob {
        key: ls_key,
        store: DatabaseStore {
            key: ls_key,
            store_type: i2p_i2np::msg::STORE_TYPE_STANDARD_LEASESET2,
            value: ls_bytes,
            reply_token: 77,
            ..Default::default()
        },
        excluded: Vec::new(),
        and_next_day: false,
        is_leaseset: true,
        freshness_ms: ls_fresh,
        expires_ms: ls_out.expires_ms(),
    };
    assert!(
        !flood_job_is_still_current(&db, &priv_ls_job).await,
        "private LeaseSet must never pass flood eligibility check"
    );
}

/// `DeliveryStatus` cloves inside a router garlic must strictly require the 12-byte
/// wire format and reject payloads of 4, 11 and 13 bytes.
#[tokio::test]
async fn stage95_router_garlic_delivery_status_enforces_exact_12_bytes() {
    let ctx = make_context();
    let netdb = NetDb::new();
    let floodfill = i2p_netdb::floodfill::FloodfillDb::new(netdb.clone());
    let tunnels = TunnelManager::new();
    let static_sk = x25519_dalek::StaticSecret::random();
    let static_pk = x25519_dalek::PublicKey::from(&static_sk);
    let exp_secs = ((i2p_i2np::msg::now_ms() / 1000) + 60) as u32;

    for (len, expect_ok) in [(4usize, false), (11, false), (12, true), (13, false)] {
        let stats = FloodfillStats::default();
        let token = 0x1122_3300u32 + len as u32;
        let payload = if len == 12 {
            i2p_i2np::msg::DeliveryStatusMsg::new(token, i2p_i2np::msg::now_ms()).encode()
        } else {
            let mut v = vec![0u8; len];
            v[..4].copy_from_slice(&token.to_be_bytes());
            v
        };
        let wrapped = i2p_i2np::garlic::wrap_router_garlic(
            static_pk.as_bytes(),
            I2npMessageType::DeliveryStatus as u8,
            1,
            exp_secs,
            &payload,
            &mut rand::rng(),
        );
        let msg = I2npMessage {
            msg_type: I2npMessageType::Garlic,
            payload: wrapped,
        };
        handle_router_garlic(
            &ctx,
            &netdb,
            &tunnels,
            &floodfill,
            &stats,
            &[0x44u8; 32],
            &msg,
            1,
            i2p_i2np::msg::now_ms() + 60_000,
            &static_sk,
            MessageOrigin::ExploratoryTunnel,
        )
        .await;
        let got = stats.delivery_statuses_received.load(Ordering::Relaxed);
        assert_eq!(
            got == 1,
            expect_ok,
            "router garlic DeliveryStatus len={len}: expected accepted={expect_ok}, got count={got}"
        );
    }
}

/// `verify_router_info_offload` verifies valid RouterInfos away from the Tokio
/// worker pool and rejects tampered signatures cleanly.
#[tokio::test]
async fn verify_router_info_offload_verifies_valid_and_rejects_tampered() {
    let ri = make_ri("198.51.100.42", i2p_i2np::msg::now_ms());
    let mut bad = ri.clone();
    bad.timestamp += 1;

    assert!(verify_router_info_offload(ri).await.is_some());
    assert!(verify_router_info_offload(bad).await.is_none());
}

/// The stand. A transit cell whose next hop is slow and whose shaper is limited
/// used to be forwarded *inside* the lane worker, so a local cell queued on the
/// same lane waited through the whole forwarding delay. With the forward queue the
/// worker only enqueues, so the local class is served while the transit class is
/// still waiting.
#[cfg(feature = "spec-tunnels")]
#[tokio::test]
async fn the_local_class_is_served_while_transit_waits() {
    let _diag = i2p_metrics::diag::test_support::DiagScopeGuard::enable(
        i2p_metrics::DiagGroup::Transit.bit() | i2p_metrics::DiagGroup::Bandwidth.bit(),
    );
    use std::time::Duration;
    let keys = RouterKeys::generate();
    let (pk, sk) = keys.router_identity();
    let identity = IdentityEx::new_ed25519_x25519(&pk, &sk);
    let ctx = RouterContext::new(
        identity,
        keys.clone(),
        i2p_config::ConfigBuilder::default().build(),
    );
    let netdb = NetDb::new();
    let floodfill = i2p_netdb::floodfill::FloodfillDb::new(netdb.clone());
    let hooks = Hooks {
        ctx: ctx.clone(),
        netdb: netdb.clone(),
        floodfill,
        floodfill_stats: Arc::new(FloodfillStats::default()),
        tunnels: TunnelManager::new(),
        static_sk: keys.x25519_secret.clone(),
        destinations: crate::dest::DestinationRegistry::default(),
        destination_app: None,
        banned_ips: Arc::new(IpBanList::new()),
        inbound_lanes: Arc::new(std::sync::OnceLock::new()),
        local_hash_prefix16: [0u8; 16],
    };
    // Both peers must share one data lane. The lane is a keyed hash of the peer
    // key, so it is found through the pool rather than by a rule on the first byte.
    let local_peer = [0x14u8; 32];
    let transit_peer = {
        let pool = hooks.inbound_lanes().pool(InboundClass::Data);
        let wanted = pool.lane_index(&local_peer);
        (0u8..=255)
            .map(|b| [b; 32])
            .find(|p| *p != local_peer && pool.lane_index(p) == wanted)
            .expect("some peer hashes to the local peer's lane")
    };
    // The next hop is deliberately slow, with a 1 KB/s shaper and a live but
    // idle session.
    let next_hop = [0x51u8; 32];
    ctx.set_bandwidth_limits_with_burst(0, 0, 1, 1);
    let (tx, _rx) = tokio::sync::mpsc::channel::<I2npOutbound>(64);
    ctx.register_session(next_hop, tx).await;
    // The cells below arrive from `transit_peer`, so that peer is registered as the
    // previous hop, requires.
    assert!(hooks
        .tunnels
        .register_transit(
            0x7101,
            Some(transit_peer),
            next_hop,
            0x7102,
            [0x35u8; 32],
            [0x45u8; 32],
            false,
            false,
        )
        .await);

    const BLOCK: usize = i2p_crypto::tunnel_crypto::TUNNEL_DATA_BLOCK_SIZE;
    let mut marker = 1u8;
    let mut cell = |tid: u32| {
        let mut data = vec![0u8; BLOCK];
        data[0] = marker;
        data[1] = marker.wrapping_mul(3);
        marker = marker.wrapping_add(1);
        I2npMessage {
            msg_type: I2npMessageType::TunnelData,
            payload: TunnelDataMsg::new(tid, data).encode(),
        }
    };
    // Eight transit cells are sent, and at 1 KB/s the backlog alone would hold
    // the lane for about eight seconds if it were forwarded inline.
    for i in 0..8 {
        hooks.on_inbound(
            transit_peer,
            cell(0x7101),
            900 + i,
            i2p_i2np::msg::default_expiration(),
        );
    }
    let before = hooks.tunnels.unknown_inbound_data().await;
    // A local cell for an id this router does not own counts one
    // `unknown_inbound_data` when the data lane reaches it.
    hooks.on_inbound(
        local_peer,
        cell(0x7777),
        950,
        i2p_i2np::msg::default_expiration(),
    );

    let started = std::time::Instant::now();
    while hooks.tunnels.unknown_inbound_data().await <= before {
        assert!(
            started.elapsed() < Duration::from_millis(1500),
            "the local cell waited {:?} behind transit forwarding ({:?})",
            started.elapsed(),
            hooks.tunnels.forward_queue_stats()
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let waited = started.elapsed();
    let snap = hooks.tunnels.forward_queue_stats();
    assert!(
        snap.forwarded < 8,
        "the local class must be served while the transit cells still wait: {snap:?}"
    );
    assert!(
        snap.enqueued >= 8,
        "the transit cells went through the queue: {snap:?}"
    );
    assert!(
        waited < Duration::from_millis(1500),
        "the local cell was served in {waited:?} while transit waited"
    );

    // The two classes can be measured apart: the local cell's wait is the value
    // above, while the transit class wait lands in its own histogram.
    let hold_before = i2p_metrics::METRICS.forward_hold.count();
    ctx.set_bandwidth_limits_with_burst(0, 0, 0, 0);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while hooks.tunnels.forward_queue_stats().forwarded < 8 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the transit cells never drained: {:?}",
            hooks.tunnels.forward_queue_stats()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        i2p_metrics::METRICS.forward_hold.count() >= hold_before + 8,
        "every forwarded cell books its transit wait"
    );
    let p99 = i2p_metrics::METRICS.forward_hold.snapshot().quantile_ms(0.99);
    assert!(p99 > 0, "the transit p99 is readable: {p99} ms");
}

/// Direct `DirectPeer` `ShortTunnelBuildReply` messages, whether forged, corrupted
/// or carrying valid records, and corrupted AEAD tunneled replies must not retire
/// an in-flight tunnel-routed short build or delete its one-time garlic key. The
/// genuine tunneled tag-garlic reply arriving afterwards must still promote the
/// tunnel.
#[cfg(feature = "spec-tunnels")]
#[tokio::test]
async fn sec03_direct_and_corrupt_short_build_replies_keep_build_alive() {
    let ctx = make_context();
    let client_pool: crate::tunnel::PoolId = [0xD1u8; 32];
    let (netdb, peers, keys) = short_build_test_net(3, 72).await;
    let peer_params: Vec<([u8; 32], RouterKeys)> =
        peers.iter().copied().zip(keys.into_iter()).collect();
    let tunnels = TunnelManager::new();
    tunnels
        .install_test_inbound(
            0xB1,
            client_pool,
            [0x88u8; 32],
            0x8800,
            2,
            i2p_i2np::msg::now_ms(),
        )
        .await;

    let (build_id, msg, exp) =
        start_short_outbound_build(&ctx, &netdb, &tunnels, &peers, client_pool).await;
    let simulated = simulate_short_build_hops(&msg, exp, &peer_params);
    assert_eq!(tunnels.short_reply_key_count().await, 1);

    // First, a forged direct `ShortTunnelBuildReply` with a matching `msg_id`
    // is sent; the AEAD tag of every record is corrupted so that the corruption
    // cannot land solely on a random filler slot.
    let mut forged_payload = simulated.reply_payload.clone();
    let rec_len = i2p_i2np::msg::SHORT_TUNNEL_BUILD_RECORD_SIZE;
    for chunk in forged_payload[1..].chunks_exact_mut(rec_len) {
        chunk[rec_len - 1] ^= 0xFF;
    }
    let forged_msg = I2npMessage {
        msg_type: I2npMessageType::ShortTunnelBuildReply,
        payload: forged_payload.clone(),
    };
    assert!(
        !handle_short_tunnel_build_reply(&tunnels, &ctx, &forged_msg, build_id, false).await,
        "direct forged ShortTunnelBuildReply must be rejected"
    );
    // Second, even valid reply records arriving directly from `DirectPeer` must be
    // rejected for a tunnel-routed build.
    let direct_valid_msg = I2npMessage {
        msg_type: I2npMessageType::ShortTunnelBuildReply,
        payload: simulated.reply_payload.clone(),
    };
    assert!(
        !handle_short_tunnel_build_reply(&tunnels, &ctx, &direct_valid_msg, build_id, false)
            .await,
        "direct ShortTunnelBuildReply must be rejected for a tunnel-routed build"
    );
    // Third, a corrupted AEAD raw type-26 reply arriving through the tunnel
    // must also leave the pending build and its one-time key alive.
    let raw_corrupted = I2npMessage {
        msg_type: I2npMessageType::ShortTunnelBuildReply,
        payload: forged_payload,
    }
    .encode_full(build_id, exp)
    .to_vec();
    dispatch_through_tunnel(
        &ctx,
        &netdb,
        &tunnels,
        &raw_corrupted,
        MessageOrigin::ClientTunnel(client_pool),
    )
    .await;

    assert_eq!(
        tunnels.loss_snapshot().await.pending_out,
        1,
        "pending short build must survive direct and corrupt replies"
    );
    assert_eq!(
        tunnels.short_reply_key_count().await,
        1,
        "one-time garlic key must survive direct and corrupt replies"
    );
    assert_eq!(tunnels.active_count().await, 0);

    // Fourth, the genuine tunneled tag-garlic reply still completes the build.
    dispatch_through_tunnel(
        &ctx,
        &netdb,
        &tunnels,
        &simulated.garlic,
        MessageOrigin::ClientTunnel(client_pool),
    )
    .await;
    assert_eq!(tunnels.loss_snapshot().await.pending_out, 0);
    assert_eq!(tunnels.short_reply_key_count().await, 0);
    assert_eq!(tunnels.active_count().await, 1);
}

/// A corrupted AEAD long inbound build reply carrying the exact `msg_id` must not
/// delete the pending inbound build, and the genuine reply arriving afterwards
/// still promotes it.
#[cfg(feature = "spec-tunnels")]
#[tokio::test]
async fn sec03_corrupt_long_inbound_reply_keeps_pending_build_alive() {
    let ctx = make_context();
    let netdb = NetDb::new();
    let tunnels = TunnelManager::new();
    let static_sk = x25519_dalek::StaticSecret::random();

    let (records, build_id) =
        simulate_inbound_long_build(&ctx, &netdb, &tunnels, 2, &[0, 0]).await;
    let mut forged = records.clone();
    forged[0][50] ^= 0xAA;
    forged[1][50] ^= 0x55;
    handle_tunnel_build(
        &ctx,
        &netdb,
        &tunnels,
        &[0x7Au8; 32],
        &build_reply_msg(&forged),
        build_id,
        i2p_i2np::msg::default_expiration(),
        &static_sk,
    )
    .await;
    assert!(
        tunnels.pending_inbound_ids().await.contains(&build_id),
        "corrupted long inbound reply must not remove the pending build"
    );
    assert!(tunnels.inbound_diag().await.is_empty());

    // The authentic reply is delivered next and must promote the tunnel.
    handle_tunnel_build(
        &ctx,
        &netdb,
        &tunnels,
        &[0x7Au8; 32],
        &build_reply_msg(&records),
        build_id,
        i2p_i2np::msg::default_expiration(),
        &static_sk,
    )
    .await;
    assert!(
        tunnels
            .inbound_diag()
            .await
            .iter()
            .any(|d| d.build_id == build_id),
        "authentic reply promotes the surviving pending inbound build"
    );
    assert!(!tunnels.pending_inbound_ids().await.contains(&build_id));
}

/// The transit build handlers reject `flags == 0xC0` (gateway and endpoint
/// together), the reserved `tunnel_id == 0` and a non-endpoint
/// `next_tunnel_id == 0`, enforce per-peer rate limiting before any X25519 work,
/// and handle locally delivered `ShortTunnelBuild` and `VariableTunnelBuild`
/// messages without pinning `recv_from` to `[0; 32]`.
#[cfg(feature = "spec-tunnels")]
#[tokio::test]
async fn sec09_transit_build_validation_rate_limit_and_local_vtb() {
    use i2p_i2np::tunnel_build::{
        encrypt_request_record, encrypt_short_request_record, BuildHop,
    };

    let ctx = make_context();
    let netdb = NetDb::new();
    let tunnels = TunnelManager::new();
    let floodfill = FloodfillDb::new(netdb.clone());
    let ff_stats = FloodfillStats::default();
    let destinations = crate::dest::DestinationRegistry::new();

    let static_sk = x25519_dalek::StaticSecret::random();
    let static_pub = x25519_dalek::PublicKey::from(&static_sk);

    let next_keys = RouterKeys::generate();
    let next_ri = valid_store_ri(&next_keys, i2p_i2np::msg::now_ms());
    let next_ident = *next_ri.identity.ident_hash();
    netdb.insert(crate::test_support::seal(next_ri)).await;
    let (sess_tx, mut sess_rx) = mpsc::channel(64);
    let _ = ctx.register_session(next_ident, sess_tx).await;

    let now_minutes = (i2p_i2np::msg::now_ms() / 60_000) as u32;
    let exp = i2p_i2np::msg::default_expiration();
    let peer_a = [0xA1u8; 32];

    // First, a short build with `flags == 0xC0`, both gateway and endpoint, is
    // dropped.
    let bad_flags_hop = BuildHop {
        to_peer: *ctx.identity().ident_hash(),
        encryption_pub: static_pub.to_bytes(),
        tunnel_id: 0x3001,
        next_tunnel_id: 0x3002,
        next_ident,
        is_gateway: true,
        is_endpoint: true,
    };
    let (rec, _) = encrypt_short_request_record(
        &bad_flags_hop,
        0x1111,
        now_minutes,
        &mut rand::rng(),
    );
    handle_short_tunnel_build(
        &ctx,
        &netdb,
        &tunnels,
        &peer_a,
        &I2npMessage {
            msg_type: I2npMessageType::ShortTunnelBuild,
            payload: ShortTunnelBuildMsg { records: vec![rec] }.encode(),
        },
        0x1111,
        exp,
        &static_sk,
    )
    .await;
    assert_eq!(tunnels.transit_count().await, 0, "0xC0 flags must not register");
    assert!(sess_rx.try_recv().is_err(), "0xC0 flags must be dropped silently");

    // Second, a short build with `tunnel_id == 0`, and one with a non-endpoint
    // `next_tunnel_id == 0`, must not register any transit tunnel.
    for (tid, next_tid, rid) in [(0u32, 0x3003u32, 0x1112u32), (0x3004, 0, 0x1113)] {
        let hop = BuildHop {
            to_peer: *ctx.identity().ident_hash(),
            encryption_pub: static_pub.to_bytes(),
            tunnel_id: tid,
            next_tunnel_id: next_tid,
            next_ident,
            is_gateway: false,
            is_endpoint: false,
        };
        let (rec, _) =
            encrypt_short_request_record(&hop, rid, now_minutes, &mut rand::rng());
        handle_short_tunnel_build(
            &ctx,
            &netdb,
            &tunnels,
            &peer_a,
            &I2npMessage {
                msg_type: I2npMessageType::ShortTunnelBuild,
                payload: ShortTunnelBuildMsg { records: vec![rec] }.encode(),
            },
            rid,
            exp,
            &static_sk,
        )
        .await;
    }
    assert_eq!(tunnels.transit_count().await, 0, "zero tunnel_id must not register");

    // Third, a locally delivered `VariableTunnelBuild` for a non-gateway
    // participant registers a transit tunnel with `recv_from == None`, so real
    // cells from the creator are not dropped against a bogus `[0; 32]` peer
    // key.
    let local_vtb_hop = BuildHop {
        to_peer: *ctx.identity().ident_hash(),
        encryption_pub: static_pub.to_bytes(),
        tunnel_id: 0x4001,
        next_tunnel_id: 0x4002,
        next_ident,
        is_gateway: false,
        is_endpoint: false,
    };
    let vtb_enc = encrypt_request_record(
        &local_vtb_hop,
        0x2222,
        now_minutes,
        &mut rand::rng(),
    );
    let vtb_bytes = I2npMessage {
        msg_type: I2npMessageType::VariableTunnelBuild,
        payload: VariableTunnelBuildMsg {
            records: vec![TunnelBuildRecord(vtb_enc.record)],
        }
        .encode(),
    }
    .encode_full(0x2222, exp)
    .to_vec();
    dispatch_local_i2np(
        &tunnels,
        &netdb,
        &floodfill,
        &ff_stats,
        &ctx,
        &vtb_bytes,
        MessageOrigin::ExploratoryTunnel,
        None,
        &static_sk,
        &destinations,
        None,
    )
    .await;
    assert_eq!(
        tunnels.transit_count().await,
        1,
        "local VariableTunnelBuild must register the transit hop"
    );
    // A cell from an arbitrary peer is then accepted, proving that `recv_from`
    // was `None` rather than `Some([0; 32])`.
    let (handled, _) = tunnels
        .process_incoming_tunnel_data(
            &ctx,
            &netdb,
            [0x55u8; 32],
            i2p_i2np::msg::TunnelDataMsg::new(0x4001, vec![0x11u8; 1024]),
        )
        .await;
    assert!(handled);
    let fwd_count = tunnels.forward_queue_stats().forwarded;
    let queued = tunnels.forward_queue_level().0;
    assert!(
        fwd_count > 0 || queued > 0,
        "cell to locally registered non-gateway hop must be forwarded, not rejected by [0;32] recv_from"
    );

    // Fourth, the per-peer rate limit drops excess transit builds from a single
    // peer.
    let flood_peer = [0xF1u8; 32];
    for n in 0..(crate::tunnel::TRANSIT_BUILD_PEER_BURST + 5) {
        let hop = BuildHop {
            to_peer: *ctx.identity().ident_hash(),
            encryption_pub: static_pub.to_bytes(),
            tunnel_id: 0x5000 + n,
            next_tunnel_id: 0x6000 + n,
            next_ident,
            is_gateway: false,
            is_endpoint: false,
        };
        let (rec, _) = encrypt_short_request_record(
            &hop,
            0x7000 + n,
            now_minutes,
            &mut rand::rng(),
        );
        handle_short_tunnel_build(
            &ctx,
            &netdb,
            &tunnels,
            &flood_peer,
            &I2npMessage {
                msg_type: I2npMessageType::ShortTunnelBuild,
                payload: ShortTunnelBuildMsg { records: vec![rec] }.encode(),
            },
            0x7000 + n,
            exp,
            &static_sk,
        )
        .await;
    }
    // One comes from the local `VariableTunnelBuild` and at most
    // `TRANSIT_BUILD_PEER_BURST` from the peer, with one more if the wall clock
    // crossed a refill tick during the loop.
    let registered = tunnels.transit_count().await;
    assert!(
        registered < 1 + (crate::tunnel::TRANSIT_BUILD_PEER_BURST as usize) + 4,
        "per-peer rate limit should cap burst builds, got {registered}"
    );

    // Once shutdown has been requested, new transit builds must be declined and not
    // registered, so that active transit can drain cleanly.
    ctx.request_shutdown();
    let before_shutdown_count = tunnels.transit_count().await;
    let drain_hop = BuildHop {
        to_peer: *ctx.identity().ident_hash(),
        encryption_pub: static_pub.to_bytes(),
        tunnel_id: 0x9991,
        next_tunnel_id: 0x9992,
        next_ident,
        is_gateway: false,
        is_endpoint: false,
    };
    let (drain_rec, _) = encrypt_short_request_record(
        &drain_hop,
        0x9993,
        now_minutes,
        &mut rand::rng(),
    );
    handle_short_tunnel_build(
        &ctx,
        &netdb,
        &tunnels,
        &[0xCCu8; 32],
        &I2npMessage {
            msg_type: I2npMessageType::ShortTunnelBuild,
            payload: ShortTunnelBuildMsg {
                records: vec![drain_rec],
            }
            .encode(),
        },
        0x9993,
        exp,
        &static_sk,
    )
    .await;
    assert!(
        tunnels.transit_count().await <= before_shutdown_count,
        "transit builds arriving after shutdown must be rejected"
    );
    assert!(
        !tunnels
            .transit_snapshot()
            .await
            .iter()
            .any(|info| info.tunnel_id == 0x9991),
        "shutdown-rejected tunnel_id 0x9991 must not be registered"
    );
}

/// Proposal 168 in the transit handler: a request within the configured
/// bandwidth is accepted and answered with `b` clamped by the available
/// headroom, by `r` or by `l` at an IBGW; `m > avail` and the invalid relation
/// `m > r` are rejected with `BUILD_RET_REJECTED` (30) and no `b`; and `b` is
/// omitted when only `l` was requested.
#[cfg(feature = "spec-tunnels")]
#[tokio::test]
async fn prop168_transit_admission_and_reply_bandwidth_estimation() {
    use i2p_i2np::tunnel_build::{
        encrypt_request_record_with_options, encrypt_short_request_record_with_options,
        process_build_response_with_options, process_short_build_response_with_options,
        BuildHop, TunnelBandwidthRequest, BUILD_RET_REJECTED, BUILD_RET_SUCCESS,
    };

    let ctx = make_context();
    // An explicit router bandwidth limit of 100 KBps is configured.
    ctx.set_bandwidth_limits_with_burst(100, 100, 100, 100);
    let netdb = NetDb::new();
    let tunnels = TunnelManager::new();

    let static_sk = x25519_dalek::StaticSecret::random();
    let static_pub = x25519_dalek::PublicKey::from(&static_sk);

    let next_keys = RouterKeys::generate();
    let next_ri = valid_store_ri(&next_keys, i2p_i2np::msg::now_ms());
    let next_ident = *next_ri.identity.ident_hash();
    netdb.insert(crate::test_support::seal(next_ri)).await;
    let (sess_tx, mut sess_rx) = mpsc::channel(32);
    let _ = ctx.register_session(next_ident, sess_tx).await;

    let now_minutes = (i2p_i2np::msg::now_ms() / 60_000) as u32;
    let exp = i2p_i2np::msg::default_expiration();

    // First, a short IBGW build with `m=20` and `l=80` but no `r`, against the
    // 100 KBps limit, is accepted with `b=80`.
    let ibgw_hop = BuildHop {
        to_peer: *ctx.identity().ident_hash(),
        encryption_pub: static_pub.to_bytes(),
        tunnel_id: 0x6101,
        next_tunnel_id: 0x6102,
        next_ident,
        is_gateway: true,
        is_endpoint: false,
    };
    let req_ok = TunnelBandwidthRequest {
        min_kbps: Some(20),
        req_kbps: None,
        limit_kbps: Some(80),
    };
    let (rec_ok, keys_ok) = encrypt_short_request_record_with_options(
        &ibgw_hop,
        0x7101,
        now_minutes,
        req_ok,
        &mut rand::rng(),
    );
    handle_short_tunnel_build(
        &ctx,
        &netdb,
        &tunnels,
        &[0x11u8; 32],
        &I2npMessage {
            msg_type: I2npMessageType::ShortTunnelBuild,
            payload: ShortTunnelBuildMsg {
                records: vec![rec_ok],
            }
            .encode(),
        },
        0x7101,
        exp,
        &static_sk,
    )
    .await;
    let out = tokio::time::timeout(std::time::Duration::from_secs(2), sess_rx.recv())
        .await
        .expect("forwarded short build")
        .expect("session open");
    let I2npOutbound::Forced { msg, .. } = out else {
        panic!("expected forced outbound");
    };
    let mut decoded = ShortTunnelBuildMsg::decode(&msg.payload).unwrap();
    let replies = process_short_build_response_with_options(
        &mut decoded.records,
        1,
        &[0],
        &[keys_ok],
    )
    .unwrap();
    assert_eq!(replies[0].ret, BUILD_RET_SUCCESS);
    assert_eq!(
        replies[0].avail_bw_kbps,
        Some(80),
        "IBGW reply b must clamp to min(avail=100, l=80) = 80"
    );
    assert_eq!(tunnels.transit_count().await, 1);

    // Second, a short participant build with `m=150`, above the available 100,
    // is rejected with code 30 and no `b`, and is not registered.
    let too_high_hop = BuildHop {
        to_peer: *ctx.identity().ident_hash(),
        encryption_pub: static_pub.to_bytes(),
        tunnel_id: 0x6103,
        next_tunnel_id: 0x6104,
        next_ident,
        is_gateway: false,
        is_endpoint: false,
    };
    let req_high = TunnelBandwidthRequest {
        min_kbps: Some(150),
        req_kbps: Some(200),
        limit_kbps: None,
    };
    let (rec_high, keys_high) = encrypt_short_request_record_with_options(
        &too_high_hop,
        0x7102,
        now_minutes,
        req_high,
        &mut rand::rng(),
    );
    handle_short_tunnel_build(
        &ctx,
        &netdb,
        &tunnels,
        &[0x12u8; 32],
        &I2npMessage {
            msg_type: I2npMessageType::ShortTunnelBuild,
            payload: ShortTunnelBuildMsg {
                records: vec![rec_high],
            }
            .encode(),
        },
        0x7102,
        exp,
        &static_sk,
    )
    .await;
    let out = tokio::time::timeout(std::time::Duration::from_secs(2), sess_rx.recv())
        .await
        .expect("forwarded rejected build")
        .expect("session open");
    let I2npOutbound::Forced { msg, .. } = out else {
        panic!("expected forced outbound");
    };
    let mut decoded = ShortTunnelBuildMsg::decode(&msg.payload).unwrap();
    let replies = process_short_build_response_with_options(
        &mut decoded.records,
        1,
        &[0],
        &[keys_high],
    )
    .unwrap();
    assert_eq!(replies[0].ret, BUILD_RET_REJECTED);
    assert_eq!(replies[0].avail_bw_kbps, None);
    assert_eq!(tunnels.transit_count().await, 1);

    // Third, a long build with the valid pair `m=25`, `r=60` is accepted with
    // `b=60`.
    let long_hop = BuildHop {
        to_peer: *ctx.identity().ident_hash(),
        encryption_pub: static_pub.to_bytes(),
        tunnel_id: 0x6105,
        next_tunnel_id: 0x6106,
        next_ident,
        is_gateway: false,
        is_endpoint: false,
    };
    let req_long = TunnelBandwidthRequest {
        min_kbps: Some(25),
        req_kbps: Some(60),
        limit_kbps: None,
    };
    let enc_long = encrypt_request_record_with_options(
        &long_hop,
        0x7103,
        now_minutes,
        req_long,
        &mut rand::rng(),
    );
    handle_tunnel_build(
        &ctx,
        &netdb,
        &tunnels,
        &[0x13u8; 32],
        &I2npMessage {
            msg_type: I2npMessageType::VariableTunnelBuild,
            payload: VariableTunnelBuildMsg {
                records: vec![TunnelBuildRecord(enc_long.record)],
            }
            .encode(),
        },
        0x7103,
        exp,
        &static_sk,
    )
    .await;
    let out = tokio::time::timeout(std::time::Duration::from_secs(2), sess_rx.recv())
        .await
        .expect("forwarded long build")
        .expect("session open");
    let I2npOutbound::Forced { msg, .. } = out else {
        panic!("expected forced outbound");
    };
    let decoded = VariableTunnelBuildMsg::decode(&msg.payload).unwrap();
    let mut raw_recs: Vec<[u8; 528]> = decoded.records.iter().map(|r| r.0).collect();
    let replies = process_build_response_with_options(&mut raw_recs, 1, &[0], &[enc_long])
        .unwrap();
    assert_eq!(replies[0].ret, BUILD_RET_SUCCESS);
    assert_eq!(replies[0].avail_bw_kbps, Some(60));
    assert_eq!(tunnels.transit_count().await, 2);

    // Fourth, a long build with the invalid relation `m > r`, here `m=50` and
    // `r=30`, is rejected with code 30 and no `b`.
    let bad_hop = BuildHop {
        to_peer: *ctx.identity().ident_hash(),
        encryption_pub: static_pub.to_bytes(),
        tunnel_id: 0x6107,
        next_tunnel_id: 0x6108,
        next_ident,
        is_gateway: false,
        is_endpoint: false,
    };
    let bad_req = TunnelBandwidthRequest {
        min_kbps: Some(50),
        req_kbps: Some(30),
        limit_kbps: None,
    };
    let enc_bad = encrypt_request_record_with_options(
        &bad_hop,
        0x7104,
        now_minutes,
        bad_req,
        &mut rand::rng(),
    );
    handle_tunnel_build(
        &ctx,
        &netdb,
        &tunnels,
        &[0x14u8; 32],
        &I2npMessage {
            msg_type: I2npMessageType::VariableTunnelBuild,
            payload: VariableTunnelBuildMsg {
                records: vec![TunnelBuildRecord(enc_bad.record)],
            }
            .encode(),
        },
        0x7104,
        exp,
        &static_sk,
    )
    .await;
    let out = tokio::time::timeout(std::time::Duration::from_secs(2), sess_rx.recv())
        .await
        .expect("forwarded bad-prop168 build")
        .expect("session open");
    let I2npOutbound::Forced { msg, .. } = out else {
        panic!("expected forced outbound");
    };
    let decoded = VariableTunnelBuildMsg::decode(&msg.payload).unwrap();
    let mut raw_recs: Vec<[u8; 528]> = decoded.records.iter().map(|r| r.0).collect();
    let replies = process_build_response_with_options(&mut raw_recs, 1, &[0], &[enc_bad])
        .unwrap();
    assert_eq!(replies[0].ret, BUILD_RET_REJECTED);
    assert_eq!(replies[0].avail_bw_kbps, None);
    assert_eq!(tunnels.transit_count().await, 2);
    // The two accepted builds reserve minimums that add to 45 KBps: 20 from the
    // first and 25 from the third.
    assert_eq!(tunnels.transit_reserved_bw_kbps(), 45);

    // Fifth, the overbooking guard: the remaining headroom is 100 - 45 = 55
    // KBps, so `m=60` must be rejected with ret=30 and no `b` even while live
    // traffic is 0.
    let overbook_hop = BuildHop {
        to_peer: *ctx.identity().ident_hash(),
        encryption_pub: static_pub.to_bytes(),
        tunnel_id: 0x6109,
        next_tunnel_id: 0x610a,
        next_ident,
        is_gateway: false,
        is_endpoint: false,
    };
    let (rec_ob, keys_ob) = encrypt_short_request_record_with_options(
        &overbook_hop,
        0x7105,
        now_minutes,
        TunnelBandwidthRequest {
            min_kbps: Some(60),
            req_kbps: Some(80),
            limit_kbps: None,
        },
        &mut rand::rng(),
    );
    handle_short_tunnel_build(
        &ctx,
        &netdb,
        &tunnels,
        &[0x15u8; 32],
        &I2npMessage {
            msg_type: I2npMessageType::ShortTunnelBuild,
            payload: ShortTunnelBuildMsg {
                records: vec![rec_ob],
            }
            .encode(),
        },
        0x7105,
        exp,
        &static_sk,
    )
    .await;
    let out = tokio::time::timeout(std::time::Duration::from_secs(2), sess_rx.recv())
        .await
        .expect("forwarded overbook build")
        .expect("session open");
    let I2npOutbound::Forced { msg, .. } = out else {
        panic!("expected forced outbound");
    };
    let mut decoded = ShortTunnelBuildMsg::decode(&msg.payload).unwrap();
    let replies =
        process_short_build_response_with_options(&mut decoded.records, 1, &[0], &[keys_ob])
            .unwrap();
    assert_eq!(replies[0].ret, BUILD_RET_REJECTED);
    assert_eq!(replies[0].avail_bw_kbps, None);
    assert_eq!(tunnels.transit_count().await, 2);

    // Sixth, bandwidth-class alignment on an unlimited (0/0) router: the
    // default published class is 'L' with a cap of 128 KBps, so `m=50` and
    // `r=500` yield `b=128`.
    let unlim_keys = RouterKeys::generate();
    let (u_pk, u_sk) = unlim_keys.router_identity();
    let ctx_unlim = RouterContext::new(
        IdentityEx::new_ed25519_x25519(&u_pk, &u_sk),
        unlim_keys,
        i2p_config::Config {
            bandwidth_in_kbps: 0,
            bandwidth_out_kbps: 0,
            bandwidth_class: None,
            is_floodfill: false,
            ..i2p_config::Config::default()
        },
    );
    let (tx_u, mut rx_u) = mpsc::channel(8);
    let _ = ctx_unlim.register_session(next_ident, tx_u).await;
    let tunnels_u = TunnelManager::new();
    let unlim_hop = BuildHop {
        to_peer: *ctx_unlim.identity().ident_hash(),
        encryption_pub: static_pub.to_bytes(),
        tunnel_id: 0x6201,
        next_tunnel_id: 0x6202,
        next_ident,
        is_gateway: false,
        is_endpoint: false,
    };
    let (rec_u, keys_u) = encrypt_short_request_record_with_options(
        &unlim_hop,
        0x7201,
        now_minutes,
        TunnelBandwidthRequest {
            min_kbps: Some(50),
            req_kbps: Some(500),
            limit_kbps: None,
        },
        &mut rand::rng(),
    );
    handle_short_tunnel_build(
        &ctx_unlim,
        &netdb,
        &tunnels_u,
        &[0x16u8; 32],
        &I2npMessage {
            msg_type: I2npMessageType::ShortTunnelBuild,
            payload: ShortTunnelBuildMsg {
                records: vec![rec_u],
            }
            .encode(),
        },
        0x7201,
        exp,
        &static_sk,
    )
    .await;
    let out = tokio::time::timeout(std::time::Duration::from_secs(2), rx_u.recv())
        .await
        .expect("forwarded unlimited-L build")
        .expect("session open");
    let I2npOutbound::Forced { msg, .. } = out else {
        panic!("expected forced outbound");
    };
    let mut decoded = ShortTunnelBuildMsg::decode(&msg.payload).unwrap();
    let replies =
        process_short_build_response_with_options(&mut decoded.records, 1, &[0], &[keys_u])
            .unwrap();
    assert_eq!(replies[0].ret, BUILD_RET_SUCCESS);
    assert_eq!(
        replies[0].avail_bw_kbps,
        Some(128),
        "unlimited router publishing class L must cap Proposal 168 b at 128 KBps"
    );
}

/// The inbound data and control lane counts scale with the CPU count inside safe
/// bounds, and the control lane depth is at least 512 for `New Session` bursts.
#[test]
fn perf05_inbound_lanes_scale_with_cpus_and_control_depth_raised() {
    assert_eq!(scaled_lane_count(1, INBOUND_DATA_LANES_MIN, INBOUND_DATA_LANES_MAX), 4);
    assert_eq!(scaled_lane_count(16, INBOUND_DATA_LANES_MIN, INBOUND_DATA_LANES_MAX), 16);
    assert_eq!(scaled_lane_count(64, INBOUND_DATA_LANES_MIN, INBOUND_DATA_LANES_MAX), 32);
    assert_eq!(scaled_lane_count(32, INBOUND_CONTROL_LANES_MIN, INBOUND_CONTROL_LANES_MAX), 16);
    const {
        assert!(INBOUND_CONTROL_LANE_DEPTH >= 512);
    }
}

/// A reply-tunnel `DatabaseLookup` or `DatabaseStore` whose `reply_ident` is
/// neither connected nor present in the NetDB must never misdeliver a
/// `TunnelGateway` to the unrelated transport neighbor `peer_key`, and must not
/// falsely increment `lookups_replies_sent` or `delivery_statuses_sent`.
#[tokio::test]
async fn std05_unknown_reply_gateway_does_not_misdeliver_to_sender() {
    let netdb = NetDb::new();
    let floodfill = i2p_netdb::floodfill::FloodfillDb::new(netdb.clone());
    floodfill
        .set_config(i2p_netdb::floodfill::FloodfillConfig {
            enabled: true,
            ..Default::default()
        })
        .await;
    let stats = FloodfillStats::default();
    let ctx = make_context();
    let sender = [0x44u8; 32];
    let unknown_gateway = [0x99u8; 32];
    let (tx, mut rx) = mpsc::channel(8);
    let _ = ctx.register_session(sender, tx).await;

    let lookup = I2npMessage {
        msg_type: I2npMessageType::DatabaseLookup,
        payload: DatabaseLookup {
            key: [0x12u8; 32],
            reply_ident: unknown_gateway,
            flags: 0x04 | i2p_i2np::msg::DATABASE_LOOKUP_FLAG_REPLY_TUNNEL,
            reply_tunnel_id: 0x7777,
            ..Default::default()
        }
        .encode(),
    };
    handle_database_lookup(
        &netdb,
        &TunnelManager::new(),
        &floodfill,
        &stats,
        &ctx,
        &sender,
        &lookup,
    )
    .await;
    assert!(
        rx.try_recv().is_err(),
        "TunnelGateway lookup reply must not be misdelivered to unrelated sender"
    );
    assert_eq!(
        stats.lookups_replies_sent.load(Ordering::Relaxed),
        0,
        "undelivered reply-tunnel answer must not count as sent"
    );

    let store = I2npMessage {
        msg_type: I2npMessageType::DatabaseStore,
        payload: DatabaseStore {
            key: [0x5Bu8; 32],
            store_type: i2p_i2np::msg::STORE_TYPE_STANDARD_LEASESET2,
            value: vec![0u8; 32],
            reply_token: 0xBEEF,
            reply_tunnel_id: 0x8888,
            reply_ident: unknown_gateway,
        }
        .encode(),
    };
    let exp = i2p_i2np::msg::now_ms() + 60_000;
    handle_database_store(
        &netdb,
        &floodfill,
        &stats,
        &ctx,
        &sender,
        &store,
        1,
        exp,
        MessageOrigin::DirectPeer(sender),
    )
    .await;
    assert!(
        rx.try_recv().is_err(),
        "TunnelGateway DeliveryStatus must not be misdelivered to unrelated sender"
    );
    assert_eq!(
        stats.delivery_statuses_sent.load(Ordering::Relaxed),
        0,
        "undelivered tunnel DeliveryStatus must not count as sent"
    );
}

/// Regression: a transit build with a Proposal 168 minimum bandwidth reservation
/// whose next hop is already in `unreachable` backoff (and has no live session)
/// is rejected *before* registration so it never holds a ghost transit slot or
/// ghost `reserved_bw_kbps`, while the same peer IS accepted if a live session
/// exists.
#[cfg(feature = "spec-tunnels")]
#[tokio::test]
async fn prop168_transit_build_rejected_before_registration_when_next_hop_unreachable() {
    use i2p_i2np::tunnel_build::{
        encrypt_short_request_record_with_options, BuildHop, TunnelBandwidthRequest,
    };

    let ctx = make_context();
    let netdb = NetDb::new();
    let tunnels = TunnelManager::new();

    let static_sk = x25519_dalek::StaticSecret::random();
    let static_pub = x25519_dalek::PublicKey::from(&static_sk);
    let next_keys = RouterKeys::generate();
    let next_ri = valid_store_ri(&next_keys, i2p_i2np::msg::now_ms());
    let next_ident = *next_ri.identity.ident_hash();
    netdb.insert(crate::test_support::seal(next_ri)).await;

    // Mark next hop unreachable with no live session.
    ctx.profiles().set_unreachable(&next_ident, true).await;

    let now_minutes = (i2p_i2np::msg::now_ms() / 60_000) as u32;
    let hop = BuildHop {
        to_peer: *ctx.identity().ident_hash(),
        encryption_pub: static_pub.to_bytes(),
        tunnel_id: 0x0501_0001,
        next_tunnel_id: 0x0501_0002,
        next_ident,
        is_gateway: false,
        is_endpoint: false,
    };
    let (record, _keys) = encrypt_short_request_record_with_options(
        &hop,
        0x5101,
        now_minutes,
        TunnelBandwidthRequest {
            min_kbps: Some(40),
            req_kbps: Some(80),
            limit_kbps: None,
        },
        &mut rand::rng(),
    );
    let msg = I2npMessage {
        msg_type: I2npMessageType::ShortTunnelBuild,
        payload: ShortTunnelBuildMsg {
            records: vec![record],
        }
        .encode(),
    };
    handle_short_tunnel_build(
        &ctx,
        &netdb,
        &tunnels,
        &[0x77u8; 32],
        &msg,
        0x5101,
        i2p_i2np::msg::default_expiration(),
        &static_sk,
    )
    .await;

    assert_eq!(tunnels.transit_count().await, 0, "no ghost transit tunnel");
    assert_eq!(
        tunnels.transit_reserved_bw_kbps(),
        0,
        "no ghost Proposal 168 bandwidth reservation"
    );
    assert_eq!(ctx.transit_pending_count(), 0, "no dead relay queued");

    // Once a live session exists for that same peer, the build IS accepted and forwarded.
    let (tx, mut rx) = mpsc::channel(8);
    ctx.register_session(next_ident, tx).await;
    let hop2 = BuildHop {
        tunnel_id: 0x0501_0003,
        ..hop
    };
    let (record2, _keys2) = encrypt_short_request_record_with_options(
        &hop2,
        0x5102,
        now_minutes,
        TunnelBandwidthRequest {
            min_kbps: Some(40),
            req_kbps: Some(80),
            limit_kbps: None,
        },
        &mut rand::rng(),
    );
    let msg2 = I2npMessage {
        msg_type: I2npMessageType::ShortTunnelBuild,
        payload: ShortTunnelBuildMsg {
            records: vec![record2],
        }
        .encode(),
    };
    handle_short_tunnel_build(
        &ctx,
        &netdb,
        &tunnels,
        &[0x77u8; 32],
        &msg2,
        0x5102,
        i2p_i2np::msg::default_expiration(),
        &static_sk,
    )
    .await;
    assert!(
        tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv())
            .await
            .expect("relay sent over live session")
            .is_some()
    );
    assert_eq!(tunnels.transit_count().await, 1);
    assert_eq!(tunnels.transit_reserved_bw_kbps(), 40);
}

/// Regression: when an accepted transit build with Proposal 168 `min_kbps` enters
/// `pending_transit_sends` and its `BuildRelay` expires before any session connects,
/// the RAII `TransitRollback` immediately removes the tunnel and releases its
/// `reserved_bw_kbps`; when a session connects in time and flushes the relay, the
/// rollback is disarmed and the reservation stays intact.
#[cfg(feature = "spec-tunnels")]
#[tokio::test]
async fn prop168_transit_build_rolls_back_on_dial_queue_expiry_and_keeps_on_flush() {
    use i2p_i2np::tunnel_build::{
        encrypt_short_request_record_with_options, BuildHop, TunnelBandwidthRequest,
    };

    let _diag = i2p_metrics::diag::test_support::DiagScopeGuard::with_exact_mask(
        i2p_metrics::DiagGroup::Transit.bit(),
    );
    let ctx = make_context();
    let netdb = NetDb::new();
    let tunnels = TunnelManager::new();

    let static_sk = x25519_dalek::StaticSecret::random();
    let static_pub = x25519_dalek::PublicKey::from(&static_sk);
    let next_keys = RouterKeys::generate();
    let next_ri = valid_store_ri(&next_keys, i2p_i2np::msg::now_ms());
    let next_ident = *next_ri.identity.ident_hash();
    netdb.insert(crate::test_support::seal(next_ri)).await;

    let now_minutes = (i2p_i2np::msg::now_ms() / 60_000) as u32;
    let hop_exp = BuildHop {
        to_peer: *ctx.identity().ident_hash(),
        encryption_pub: static_pub.to_bytes(),
        tunnel_id: 0x0601_0001,
        next_tunnel_id: 0x0601_0002,
        next_ident,
        is_gateway: false,
        is_endpoint: false,
    };
    let (rec_exp, _) = encrypt_short_request_record_with_options(
        &hop_exp,
        0x6101,
        now_minutes,
        TunnelBandwidthRequest {
            min_kbps: Some(45),
            req_kbps: Some(90),
            limit_kbps: None,
        },
        &mut rand::rng(),
    );
    let short_exp = i2p_i2np::msg::now_ms() + 120;
    let msg_exp = I2npMessage {
        msg_type: I2npMessageType::ShortTunnelBuild,
        payload: ShortTunnelBuildMsg {
            records: vec![rec_exp],
        }
        .encode(),
    };
    handle_short_tunnel_build(
        &ctx,
        &netdb,
        &tunnels,
        &[0x77u8; 32],
        &msg_exp,
        0x6101,
        short_exp,
        &static_sk,
    )
    .await;

    // Wait until the relay is queued in `pending_transit_sends` (or already rolled back).
    let wait_dl = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
    while ctx.transit_pending_count() == 0 && tunnels.transit_count().await == 1 {
        if tokio::time::Instant::now() >= wait_dl {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }

    // Let `short_exp` lapse and sweep expired pending sends.
    tokio::time::sleep(std::time::Duration::from_millis(160)).await;
    let _ = ctx.purge_expired_pending_sends();
    assert_eq!(
        tunnels.transit_count().await,
        0,
        "expired BuildRelay must roll back registered transit tunnel"
    );
    assert_eq!(
        tunnels.transit_reserved_bw_kbps(),
        0,
        "expired BuildRelay must release Proposal 168 reserved bandwidth"
    );
    assert_eq!(ctx.transit_pending_stats().build_rollbacks, 1);

    // Case 2: fresh build whose relay flushes into a newly registered session stays alive.
    let hop_ok = BuildHop {
        tunnel_id: 0x0601_0003,
        ..hop_exp
    };
    let (rec_ok, _) = encrypt_short_request_record_with_options(
        &hop_ok,
        0x6102,
        now_minutes,
        TunnelBandwidthRequest {
            min_kbps: Some(35),
            req_kbps: Some(70),
            limit_kbps: None,
        },
        &mut rand::rng(),
    );
    let msg_ok = I2npMessage {
        msg_type: I2npMessageType::ShortTunnelBuild,
        payload: ShortTunnelBuildMsg {
            records: vec![rec_ok],
        }
        .encode(),
    };
    handle_short_tunnel_build(
        &ctx,
        &netdb,
        &tunnels,
        &[0x77u8; 32],
        &msg_ok,
        0x6102,
        i2p_i2np::msg::default_expiration(),
        &static_sk,
    )
    .await;
    let wait_dl2 = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
    while ctx.transit_pending_count() == 0 {
        assert!(tokio::time::Instant::now() < wait_dl2);
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    let (tx, mut rx) = mpsc::channel(8);
    ctx.register_session(next_ident, tx).await;
    assert!(
        tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv())
            .await
            .expect("queued BuildRelay flushed")
            .is_some()
    );
    assert_eq!(tunnels.transit_count().await, 1);
    assert_eq!(tunnels.transit_reserved_bw_kbps(), 35);
    assert_eq!(ctx.transit_pending_stats().build_rollbacks, 1);
}

