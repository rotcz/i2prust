use super::*;
use i2p_config::ConfigBuilder;
use i2p_core::identity::IdentityEx;
use i2p_crypto::keys::RouterKeys;
use i2p_i2np::msg::{I2npMessage, I2npMessageType};

fn make_context() -> RouterContext {
    make_context_with(ConfigBuilder::default().build())
}

fn make_context_with(config: Config) -> RouterContext {
    let keys = RouterKeys::generate();
    let (pub_key, sign_key) = keys.router_identity();
    let identity = IdentityEx::new_ed25519_x25519(&pub_key, &sign_key);
    RouterContext::new(identity, keys, config)
}

/// The families a bind serves decide what may be published: a `::` wildcard
/// is dual-stack, for both listeners clear `only_v6`, `0.0.0.0` serves IPv4
/// alone, a literal address serves its own family, and a hostname keeps the
/// historical IPv4 assumption.
#[test]
fn bind_families_follow_the_wildcard_rules() {
    assert_eq!(bind_families(""), (true, true));
    assert_eq!(bind_families("::"), (true, true));
    assert_eq!(bind_families("[::]"), (true, true));
    assert_eq!(bind_families("  ::  "), (true, true));
    assert_eq!(bind_families("0.0.0.0"), (true, false));
    assert_eq!(bind_families("192.168.1.5"), (true, false));
    assert_eq!(bind_families("2a01:620:19ed:da00::1"), (false, true));
    assert_eq!(bind_families("example.com"), (true, false));
}

/// After a wildcard `[::]` listener falls back to IPv4, the RouterInfo builder must
/// drop the IPv6 address of that transport.
#[tokio::test]
async fn bind_families_of_bound_listeners_gate_routerinfo() {
    use i2p_core::router_info::{RouterInfo as CoreRouterInfo, Transport};
    let config = Config {
        advertise_direct: true,
        ssu2_bind_host: "::".to_string(),
        ssu2_mtu4: Some(1500),
        ssu2_mtu6: Some(1500),
        ..Default::default()
    };
    let ctx = make_context_with(config);
    ctx.set_external_ip_from(
        Some("93.184.216.7".parse().unwrap()),
        crate::external_ip::Source::Config,
    )
    .await;
    ctx.set_external_ip_v6_from(
        Some("2a01:620:19ed:da00::1".parse().unwrap()),
        crate::external_ip::Source::Config,
    )
    .await;
    let ntcp2_v6 = |ri: &CoreRouterInfo| {
        ri.addresses.iter().any(|a| {
            a.transport == Transport::NTCP2
                && a.host()
                    .and_then(|h| h.parse::<std::net::IpAddr>().ok())
                    .is_some_and(|ip| ip.is_ipv6())
        })
    };

    let before = CoreRouterInfo::deserialize(&ctx.local_routerinfo_bytes().await).unwrap();
    assert!(ntcp2_v6(&before), "default wildcard publishes IPv6 NTCP2");
    assert!(before.ssu2_address(false).is_some());

    ctx.set_ntcp2_bound_families((true, false));
    let after_ntcp2 =
        CoreRouterInfo::deserialize(&ctx.local_routerinfo_bytes().await).unwrap();
    assert!(
        !ntcp2_v6(&after_ntcp2),
        "an IPv4-only NTCP2 fallback must not publish an IPv6 address"
    );
    assert!(
        after_ntcp2.addresses.iter().any(|a| {
            a.transport == Transport::NTCP2 && a.host() == Some("93.184.216.7")
        }),
        "the IPv4 NTCP2 address stays published"
    );

    ctx.set_ssu2_bound_families((true, false));
    let after_ssu2 =
        CoreRouterInfo::deserialize(&ctx.local_routerinfo_bytes().await).unwrap();
    assert!(after_ssu2.ssu2_address(true).is_some());
    assert!(
        after_ssu2.ssu2_address(false).is_none(),
        "an IPv4-only SSU2 fallback must not publish an IPv6 address"
    );
}

/// Regression: building a RouterInfo refreshes the path-MTU resolution, that
/// refresh fires the MTU listener, and the listener calls
/// `note_ssu2_probed_uplink`, the very function that invalidates the
/// `local_ri_sync` cache. The synchronous builder once held that `StdMutex` across
/// the whole build, so the re-entrant acquisition deadlocked the NTCP2
/// `SendRouterInfo` callback permanently in a single thread.
#[test]
fn local_routerinfo_bytes_sync_survives_probed_uplink_reentry() {
    use i2p_core::router_info::RouterInfo as CoreRouterInfo;
    let config = Config {
        // Both families are configured, so `mtu::resolve` never enumerates the
        // operating system and the expected `mtu=1420` below owes nothing to the
        // host's interface MTU.
        ssu2_mtu4: Some(1500),
        ssu2_mtu6: Some(1500),
        ..Default::default()
    };
    let ctx = make_context_with(config);
    let reentrant = ctx.clone();
    ctx.set_mtu_listener(Arc::new(move |_v4, _v6| {
        reentrant.note_ssu2_probed_uplink(Some(1420), None);
    }));
    // The resolution cache is expired so that the build refreshes it and fires
    // the listener from inside the build.
    if let Ok(mut g) = ctx.inner.mtu_resolution.lock() {
        *g = None;
    }
    let (tx, rx) = std::sync::mpsc::channel();
    let worker = ctx.clone();
    std::thread::spawn(move || {
        let _ = tx.send(worker.local_routerinfo_bytes_sync());
    });
    let bytes = rx
        .recv_timeout(std::time::Duration::from_secs(2))
        .expect("local_routerinfo_bytes_sync deadlocked re-entering local_ri_sync");
    let ri = CoreRouterInfo::deserialize(&bytes).unwrap();
    let v4 = ri.ssu2_address(true).expect("SSU2 v4 address");
    assert_eq!(
        v4.get_option("mtu"),
        Some("1420"),
        "the build must publish the uplink MTU its own refresh discovered"
    );
}

/// Below the ML-KEM-768 threshold the published `pq` option degrades from `4,3` to
/// the ML-KEM-512-only `3` rather than vanishing, since a 1280-byte path cannot
/// carry the 768-bit handshake yet carries the 512-bit one.
#[tokio::test]
async fn ssu2_pq_degrades_to_mlkem512_below_the_768_threshold() {
    use i2p_core::router_info::RouterInfo as CoreRouterInfo;

    let cfg = |mtu4: u16, mtu6: u16| Config {
        advertise_direct: true,
        ssu2_pq: true,
        ssu2_bind_host: "::".to_string(),
        ssu2_bind_port: 29181,
        ssu2_mtu4: Some(mtu4),
        ssu2_mtu6: Some(mtu6),
        ..Default::default()
    };
    for (mtu4, mtu6, expected4, expected6) in [
        (1318u16, 1338u16, "4,3", "4,3"),
        (1317u16, 1337u16, "3", "3"),
    ] {
        let ctx = make_context_with(cfg(mtu4, mtu6));
        ctx.set_external_ip_from(
            Some("8.8.8.8".parse().unwrap()),
            crate::external_ip::Source::Config,
        )
        .await;
        ctx.set_external_ip_v6_from(
            Some("2a01:620:19ed:da00::1".parse().unwrap()),
            crate::external_ip::Source::Config,
        )
        .await;
        let bytes = ctx.local_routerinfo_bytes_sync();
        let ri = CoreRouterInfo::deserialize(&bytes).expect("RouterInfo parses");
        let v4 = ri.ssu2_address(true).expect("published SSU2 v4 address");
        assert_eq!(v4.get_option("pq"), Some(expected4), "IPv4 at mtu={mtu4}");
        let v6 = ri.ssu2_address(false).expect("published SSU2 v6 address");
        assert_eq!(v6.get_option("pq"), Some(expected6), "IPv6 at mtu={mtu6}");
    }

    // With `ssu2_pq = false`, no PQ option is published at all.
    let ctx = make_context_with(Config {
        ssu2_pq: false,
        ssu2_bind_host: "::".to_string(),
        ssu2_bind_port: 29181,
        ssu2_mtu4: Some(1400),
        ssu2_mtu6: Some(1400),
        ..Default::default()
    });
    ctx.set_external_ip_from(
        Some("8.8.8.8".parse().unwrap()),
        crate::external_ip::Source::Config,
    )
    .await;
    let ri = CoreRouterInfo::deserialize(&ctx.local_routerinfo_bytes_sync())
        .expect("RouterInfo parses");
    let v4 = ri.ssu2_address(true).expect("published SSU2 v4 address");
    assert_eq!(v4.get_option("pq"), None);
}

/// A family whose path lies below the SSU2 floor is not published, while the other
/// family keeps working.
#[tokio::test]
async fn an_unusable_family_is_not_published() {
    use i2p_core::router_info::RouterInfo as CoreRouterInfo;

    let ctx = make_context_with(Config {
        advertise_direct: true,
        ssu2_bind_host: "::".to_string(),
        ssu2_bind_port: 29181,
        ..Default::default()
    });
    ctx.set_external_ip_from(
        Some("8.8.8.8".parse().unwrap()),
        crate::external_ip::Source::Config,
    )
    .await;
    ctx.set_external_ip_v6_from(
        Some("2a01:620:19ed:da00::1".parse().unwrap()),
        crate::external_ip::Source::Config,
    )
    .await;
    // The resolution is pinned as though the IPv4 adapter had reported 1000
    // bytes.
    let mut res = crate::mtu::MtuResolution::default();
    res.v4.usable = false;
    res.v4.effective = crate::mtu::SSU2_MIN_MTU;
    res.v4.advertised = Some(crate::mtu::SSU2_MIN_MTU as u16);
    res.v6.usable = true;
    res.v6.effective = crate::mtu::SSU2_MAX_MTU;
    if let Ok(mut g) = ctx.inner.mtu_resolution.lock() {
        *g = Some((res, std::time::Instant::now()));
    }
    let ri = CoreRouterInfo::deserialize(&ctx.local_routerinfo_bytes_sync())
        .expect("RouterInfo parses");
    assert!(
        ri.ssu2_address(true).is_none(),
        "IPv4 must not be published on a 1000-byte path"
    );
    assert!(
        ri.ssu2_address(false).is_some(),
        "the usable IPv6 family keeps working"
    );
}

/// Regression: a probed-uplink change that falls inside the 180 s anti-debounce
/// window must stay marked until the publisher begins its republish; otherwise the
/// new `mtu=` and `pq` pair went out only on the roughly 39-minute periodic tick.
#[tokio::test]
async fn a_probed_uplink_change_inside_the_debounce_window_stays_pending() {
    let ctx = make_context();
    ctx.note_ssu2_probed_uplink(Some(1400), None);
    assert!(
        ctx.ri_republish_pending(),
        "the first change is owed to the publisher"
    );
    // The publisher has consumed the marker and republished.
    assert!(ctx.take_ri_republish_pending());
    // A flap inside the window is throttled, yet it must not be dropped.
    ctx.note_ssu2_probed_uplink(Some(1380), None);
    assert!(
        ctx.ri_republish_pending(),
        "a change inside the debounce window must stay marked"
    );
    assert!(ctx.take_ri_republish_pending());
    assert!(!ctx.ri_republish_pending());
    // Reporting the same pair again is no change and raises nothing.
    ctx.note_ssu2_probed_uplink(Some(1380), None);
    assert!(!ctx.ri_republish_pending());
}

/// An exhausted lease-set walk answers `None` once, while it is being
/// dropped, and `Some` on the very next call, which opens a fresh cycle. A
/// blocking send takes that second answer instead of reporting that its
/// lookup was sent to 0 floodfills and burning through its SYN resend
/// budget; in the `live148` and `live149` traces there were 71 such send
/// failures, and the first hours of `live149` had no connections at all.
/// The `live151` trace showed something quieter still: `zzz.i2p` and
/// `stats.i2p` never had a lease set under their own hash, 0 of 60 each,
/// while the plain-LS destination resolved 53 %. A plain lookup that misses
/// therefore marks its destination so that the name resolver tries the
/// blinded (b33) route for it and for it alone, lest plain destinations pay
/// for a stray lookup.
#[test]
fn blinded_candidates_are_marked_and_cleared() {
    let ctx = make_context();
    let dest = [0x31u8; 32];
    assert!(!ctx.is_blinded_candidate(&dest));
    ctx.note_blinded_candidate(&dest);
    assert!(ctx.is_blinded_candidate(&dest));
    ctx.clear_blinded_candidate(&dest);
    assert!(
        !ctx.is_blinded_candidate(&dest),
        "a destination that resolved the plain way must not stay marked"
    );
}

#[test]
fn exhausted_lease_set_walk_hands_off_to_a_fresh_cycle() {
    let ctx = make_context();
    let dest = [0x5Au8; 32];
    let now = now_ms();

    // The state is fresh, so the first step is the initial burst.
    let route = LookupRoute::Client([0xC1u8; 32]);
    let (excluded, initial, _) = ctx
        .lease_set_lookup_step(&dest, route, now, false, false)
        .expect("a new walk must be answerable");
    assert!(excluded.is_empty() && initial);

    // A full cycle's worth of floodfills is reserved, exhausting the walk.
    let asked: Vec<[u8; 32]> = (0..LS_MAX_FLOODFILLS as u8).map(|i| [i + 1; 32]).collect();
    assert_eq!(
        ctx.lease_set_lookup_reserve(&dest, route, &asked, now),
        asked,
        "every candidate is fresh in a new cycle"
    );

    // Under background traffic the exhausted record is dropped and the call
    // reports nothing to do, while the cap still bounds a passive walk.
    assert!(ctx
        .lease_set_lookup_step(&dest, route, now, false, false)
        .is_none());
    assert!(ctx.lease_set_lookup_excluded(&dest).is_empty());

    // A blocking send is handed a fresh cycle at once instead of a dead end.
    ctx.lease_set_lookup_step(&dest, route, now, false, false)
        .expect("a fresh cycle");
    ctx.lease_set_lookup_reserve(&dest, route, &asked, now);
    let (excluded, initial, _) = ctx
        .lease_set_lookup_step(&dest, route, now, false, true)
        .expect("a blocking send must be handed a fresh cycle");
    assert!(excluded.is_empty() && initial);
}

/// The floodfills of a step are reserved under the walk's short lock **before**
/// their requests leave, so a fast repeat call or a `DatabaseSearchReply` racing
/// the same step reads them as excluded and cannot select the same peer again.
#[test]
fn a_reserved_candidate_is_never_selected_twice_in_one_step() {
    let ctx = make_context();
    let dest = [0x5Bu8; 32];
    let route = LookupRoute::Router;
    let now = now_ms();
    ctx.lease_set_lookup_step(&dest, route, now, true, false)
        .expect("a new walk");

    let picks = vec![[0x01u8; 32], [0x02u8; 32], [0x03u8; 32]];
    assert_eq!(
        ctx.lease_set_lookup_reserve(&dest, route, &picks, now),
        picks,
        "the first step reserves its whole burst"
    );

    // The racing step sees every pick already excluded.
    let (excluded, _, _) = ctx
        .lease_set_lookup_step(&dest, route, now, true, false)
        .expect("an immediate step is allowed");
    assert_eq!(excluded, picks);
    // A second reservation for the same peers comes back empty, so nothing is
    // sent to them twice.
    assert!(ctx
        .lease_set_lookup_reserve(&dest, route, &picks, now)
        .is_empty());
    // A peer not yet picked is still available to the next hop.
    assert_eq!(
        ctx.lease_set_lookup_reserve(&dest, route, &[[0x04u8; 32]], now),
        vec![[0x04u8; 32]]
    );
}

/// Two owners of the same key are two routing contexts; a client pool's walk keeps
/// its own excluded set and hands neither its history nor its reply policy to the
/// router's own lookups.
#[test]
fn two_routing_contexts_keep_separate_walks() {
    let ctx = make_context();
    let dest = [0x5Cu8; 32];
    let now = now_ms();
    let client = LookupRoute::Client([0xAAu8; 32]);
    ctx.lease_set_lookup_step(&dest, client, now, true, false)
        .expect("client walk");
    assert_eq!(
        ctx.lease_set_lookup_reserve(&dest, client, &[[0x11u8; 32]], now),
        vec![[0x11u8; 32]]
    );

    // The router's own walk begins with a full burst of its own.
    let (excluded, initial, _) = ctx
        .lease_set_lookup_step(&dest, LookupRoute::Router, now, true, false)
        .expect("router walk");
    assert!(excluded.is_empty() && initial);
    assert_eq!(
        ctx.lease_set_lookup_reserve(&dest, LookupRoute::Router, &[[0x11u8; 32]], now),
        vec![[0x11u8; 32]],
        "the client's pick does not exclude the peer for another context"
    );
    assert_eq!(
        ctx.lease_set_lookup_reserve(&dest, LookupRoute::Router, &[[0x22u8; 32]], now),
        vec![[0x22u8; 32]]
    );
    // The diagnostic view merges both walks of the key into one account.
    assert_eq!(ctx.lease_set_lookup_excluded(&dest).len(), 2);

    // A store that arrives finishes every walk of the key at once.
    ctx.lease_set_lookup_clear(&dest);
    assert!(ctx.lease_set_lookup_excluded(&dest).is_empty());
}

/// The reply window records the routing context of the step that opened it, and a
/// `DatabaseSearchReply` continues that context instead of receiving a bare `None`.
#[test]
fn the_reply_window_records_the_routing_context() {
    let ctx = make_context();
    let key = [0x5Du8; 32];
    let pool = [0xABu8; 32];
    assert_eq!(ctx.router_request_pool(&key), None);

    ctx.begin_lease_set_request(key, Some(pool));
    assert_eq!(ctx.router_request_kind(&key), Some(RequestKind::LeaseSet));
    assert_eq!(ctx.router_request_pool(&key), Some(pool));

    // A walk owned by the router clears the recorded client context.
    ctx.begin_lease_set_request(key, None);
    assert_eq!(ctx.router_request_pool(&key), None);

    // A router-info request is never a lease-set owner.
    let other = [0x5Eu8; 32];
    assert!(ctx.begin_router_request(other));
    assert_eq!(ctx.router_request_pool(&other), None);
}

/// Refresh jobs are admitted against a router-wide budget and return their slot on
/// drop, whatever ended them.
#[test]
fn the_refresh_budget_is_bounded_and_returned() {
    let ctx = make_context();
    let mut tickets = Vec::new();
    for _ in 0..MAX_REFRESH_JOBS {
        tickets.push(ctx.begin_refresh_job().expect("a slot"));
    }
    assert!(
        ctx.begin_refresh_job().is_none(),
        "the budget must cap the refresh tasks"
    );
    let stats = ctx.refresh_job_stats();
    assert_eq!(stats.active, MAX_REFRESH_JOBS);
    assert_eq!(stats.started, MAX_REFRESH_JOBS as u64);
    assert_eq!(stats.refused, 1);

    drop(tickets);
    assert_eq!(
        ctx.refresh_job_stats().active,
        0,
        "dropping the ticket returns the slot"
    );
    assert!(ctx.begin_refresh_job().is_some());
}

/// Datagram-driven lookups keep their own router-wide budget, returned on drop, so
/// they cannot starve refreshes and refreshes cannot starve them.
#[test]
fn the_datagram_lookup_budget_is_bounded_and_returned() {
    let ctx = make_context();
    let mut tickets = Vec::new();
    for _ in 0..MAX_DG_LOOKUP_JOBS {
        tickets.push(ctx.begin_dg_lookup_job().expect("a slot"));
    }
    assert!(
        ctx.begin_dg_lookup_job().is_none(),
        "the budget must cap the datagram lookup tasks"
    );
    assert_eq!(ctx.dg_lookup_jobs(), MAX_DG_LOOKUP_JOBS);
    assert!(
        ctx.refresh_job_stats().active == 0,
        "refreshes keep their own budget"
    );
    drop(tickets);
    assert_eq!(
        ctx.dg_lookup_jobs(),
        0,
        "dropping the ticket returns the slot"
    );
    assert!(ctx.begin_dg_lookup_job().is_some());
}

fn outbound(payload: &[u8]) -> I2npOutbound {
    I2npOutbound::Auto(I2npMessage {
        msg_type: I2npMessageType::DatabaseLookup,
        payload: payload.to_vec(),
    })
}

#[test]
fn router_request_registry_caps_attempts() {
    let ctx = make_context();
    let h = [9u8; 32];
    assert!(!ctx.router_request_pending(&h));
    assert_eq!(ctx.router_request_attempts(&h), 0);

    // The first request is recorded, left pending, and granted one attempt.
    assert!(ctx.begin_router_request(h));
    assert!(ctx.router_request_pending(&h));
    assert_eq!(ctx.router_request_attempts(&h), 1);
    // A request while one is in flight or cached is refused.
    assert!(!ctx.begin_router_request(h));

    // Each attempt is aged past the cache window to consume the retries; the
    // reference behaviour retries at its minimum request interval, while this
    // gate watches the cache.
    let expire = |ctx: &RouterContext| {
        let mut g = ctx
            .inner
            .requested_routers
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(st) = g.get_mut(&h) {
            st.started_ms -= REQUEST_CACHE_TIME_MS + 1;
        }
    };
    for expected in 2..=MAX_ROUTER_REQUEST_ATTEMPTS {
        expire(&ctx);
        assert!(!ctx.router_request_pending(&h));
        assert!(ctx.begin_router_request(h), "attempt {expected}");
        assert_eq!(ctx.router_request_attempts(&h), expected);
    }
    // Once the cap is reached, further retries are refused; the reference ceiling
    // is 5 attempts.
    expire(&ctx);
    assert!(!ctx.begin_router_request(h));

    // Completing the request drops its record entirely.
    ctx.complete_router_request(&h);
    assert!(!ctx.router_request_pending(&h));
    assert_eq!(ctx.router_request_attempts(&h), 0);
}

#[tokio::test]
async fn netdb_counts_record() {
    let ctx = make_context();
    assert_eq!(ctx.netdb_counts(), (0, 0));
    ctx.set_netdb_counts(123, 45).await;
    assert_eq!(ctx.netdb_counts(), (123, 45));
}

/// Regression (`live65`): `send_i2np` must not keep the session-map lock
/// while it waits for room in a session's bounded sink. Holding that lock
/// across the wait produced a cyclic deadlock, for the pump needs the same
/// lock (`session_holds`) to drain the channel, so one full channel froze
/// every session operation and stalled the dial loop. The reference backlog
/// rule for `isBacklogged(peer)` skips an outbound tunnel whose first hop is
/// not keeping up, since the message would queue there and the stream would
/// time out first; the signal is the occupancy of the session queue, and it
/// therefore flips at half capacity, neither on the first message nor only
/// when the channel is closed.
#[tokio::test]
async fn a_half_full_session_queue_counts_as_backlogged() {
    let ctx = make_context();
    let peer = [9u8; 32];
    assert!(!ctx.is_backlogged(&peer).await, "no session is not backlogged");
    let (tx, mut rx) = tokio::sync::mpsc::channel::<I2npOutbound>(4);
    assert!(ctx.register_session(peer, tx).await.is_none());
    assert!(!ctx.is_backlogged(&peer).await, "an empty queue is not backlogged");
    // One of four slots is occupied: a quarter full is still accepting work.
    ctx.send_i2np(&peer, outbound(b"one"))
        .await
        .expect("first send");
    assert!(!ctx.is_backlogged(&peer).await);
    // Two of four are occupied: at the half-way mark the peer stops being a good
    // first hop.
    ctx.send_i2np(&peer, outbound(b"two"))
        .await
        .expect("second send");
    assert!(ctx.is_backlogged(&peer).await, "a half-full queue is backlogged");
    // Draining the queue clears the signal again.
    let _ = rx.recv().await;
    let _ = rx.recv().await;
    assert!(!ctx.is_backlogged(&peer).await);
}

/// A transport that closes a peer's connection must be able to drop that
/// peer's route, as the reference behaviour erases the closed session's entry
/// from its peer table. `session_sender` and `remove_session_if` do this
/// without racing a concurrent replacement, and the pump's own ownership
/// check (`session_holds`) then fails, so it winds down and releases the
/// channel.
#[tokio::test]
async fn a_transport_can_drop_the_route_it_closed() {
    let ctx = make_context();
    let peer = [0x31u8; 32];
    let (tx_old, _rx_old) = tokio::sync::mpsc::channel::<I2npOutbound>(4);
    assert!(ctx.register_session(peer, tx_old.clone()).await.is_none());

    // The transport looks up the sender it is about to tear down.
    let looked_up = ctx.session_sender(&peer).await.expect("registered");
    assert!(looked_up.same_channel(&tx_old));
    ctx.remove_session_if(&peer, &looked_up).await;
    assert_eq!(ctx.session_count().await, 0, "the route must be gone");
    assert!(!ctx.session_holds(&peer, &tx_old).await, "the pump winds down");

    // A successor registered in between survives the stale teardown: the
    // transport looks up the *current* sender, yet a peer that reconnects after
    // the lookup must not be removed by the old sender.
    let (tx_new, _rx_new) = tokio::sync::mpsc::channel::<I2npOutbound>(4);
    assert!(ctx.register_session(peer, tx_new.clone()).await.is_none());
    ctx.remove_session_if(&peer, &tx_old).await;
    assert_eq!(
        ctx.session_count().await,
        1,
        "a stale sender must not remove the newer session"
    );
    assert!(ctx.session_holds(&peer, &tx_new).await);
}

#[tokio::test]
async fn send_i2np_releases_session_lock_while_blocked() {        use std::time::Duration;
    let ctx = make_context();
    let peer = [7u8; 32];
    // A one-slot channel, so the second send parks on backpressure.
    let (tx, mut rx) = tokio::sync::mpsc::channel::<I2npOutbound>(1);
    assert!(ctx.register_session(peer, tx).await.is_none());
    ctx.send_i2np(&peer, outbound(b"first"))
        .await
        .expect("first send fills the single slot");
    let ctx2 = ctx.clone();
    let blocked =
        tokio::spawn(async move { ctx2.send_i2np(&peer, outbound(b"second")).await });
    tokio::time::sleep(Duration::from_millis(100)).await;
    // The session map must stay reachable while the send is parked.
    let count = tokio::time::timeout(Duration::from_secs(2), ctx.session_count())
        .await
        .expect("session lock held across a blocked sink send");
    assert_eq!(count, 1);
    // Draining the slot lets the parked send complete.
    let _ = rx.recv().await;
    let res = tokio::time::timeout(Duration::from_secs(2), blocked)
        .await
        .expect("blocked send did not complete after draining")
        .expect("dial task join");
    assert!(res.is_ok());
}

#[test]
fn test_router_state() {
    let ctx = make_context();
    assert_eq!(ctx.state(), RouterState::Starting);
    assert!(ctx.is_active());
    assert!(!ctx.is_running());

    ctx.set_state(RouterState::Running);
    assert_eq!(ctx.state(), RouterState::Running);
    assert!(ctx.is_running());
    assert!(ctx.is_active());
}

#[test]
fn test_shutdown() {
    let ctx = make_context();
    assert!(!ctx.is_shutdown_requested());

    ctx.request_shutdown();
    assert!(ctx.is_shutdown_requested());
    assert_eq!(ctx.state(), RouterState::ShuttingDown);
}

#[test]
fn test_uptime() {
    let ctx = make_context();
    let uptime = ctx.uptime_ms();
    assert!(uptime < 1000); // The uptime should be very small, since the context was just created.
}

#[test]
fn test_identity_and_keys() {
    let ctx = make_context();
    assert!(ctx.identity().public_key().iter().any(|&b| b != 0));
    assert!(ctx.public_key().iter().any(|&b| b != 0));
}

/// Firewalled publishing policy: by default both transports stay unpublished,
/// with a wildcard NTCP2 host and SSU2 family caps only; with
/// `advertise_direct`, the detected external IP is published for NTCP2.
#[tokio::test]
async fn published_ri_uses_external_ip() {
    use i2p_core::router_info::RouterInfo as CoreRouterInfo;
    let ctx = make_context();
    // The default configuration binds "::", which leaves the address unpublished
    // (no host option).
    let bytes = ctx.local_routerinfo_bytes().await;
    let ri = CoreRouterInfo::deserialize(&bytes).unwrap();
    let addr = &ri.addresses[0];
    assert!(
        addr.get_option("host").is_none(),
        "wildcard must stay unpublished"
    );

    // External-IP detection alone no longer publishes NTCP2 while the router is
    // firewalled (`advertise_direct = false`).
    ctx.set_external_ip_from(Some("203.0.113.7".parse().unwrap()), crate::external_ip::Source::Config).await;
    let bytes = ctx.local_routerinfo_bytes().await;
    let ri = CoreRouterInfo::deserialize(&bytes).unwrap();
    let addr = &ri.addresses[0];
    assert!(
        addr.get_option("host").is_none(),
        "firewalled NTCP2 stays unpublished"
    );

    // The SSU2 address stays in firewalled style, with no host or port and only
    // family caps, while `s`, `i` and `v` appear once we hold relay tags, along
    // with the introducer options.
    let ssu2 = ri.ssu2_address(true).expect("SSU2 address present");
    assert!(ssu2.get_option("host").is_none(), "SSU2 stays unpublished");
    assert!(ssu2.get_option("port").is_none());
    assert_eq!(ssu2.get_option("caps"), Some("4B"));
    assert_eq!(ssu2.get_option("v"), Some("2"));
    // A wire-format round-trip of the published key material, which also
    // validates the I2P base64 alphabet rather than the standard one.
    let s = ssu2.ssu2_static_key().expect("SSU2 static key decodes");
    let i = ssu2.ssu2_intro_key().expect("SSU2 intro key decodes");
    assert_eq!(s, ctx.keys().ssu2_static_public().to_bytes());
    assert_eq!(i, ctx.keys().ssu2_intro_key());

    // Introducers, following the reference rule for updating them: `ih{i}`
    // carries the introducer router hash in I2P base64, `itag{i}` its tag, and
    // `iexp{i}` its expiration.
    ctx.set_ssu2_introducers(vec![([0xABu8; 32], 0x1234_5678, 1_800_000_000)])
        .await;
    let bytes = ctx.local_routerinfo_bytes().await;
    let ri2 = CoreRouterInfo::deserialize(&bytes).unwrap();
    let ssu2b = ri2.ssu2_address(true).expect("SSU2 address present");
    let expected_hash = i2p_core::i2p_base64::encode([0xABu8; 32]);
    assert_eq!(ssu2b.get_option("ih0"), Some(expected_hash.as_str()));
    assert_eq!(ssu2b.get_option("itag0"), Some("305419896"));
    assert_eq!(ssu2b.get_option("iexp0"), Some("1800000000"));
}

/// Regression (`live56`): a dual-stack `[::]` bind must publish an SSU2
/// address for **both** families.
///
/// A peer resolves our address by *its own* family when processing
/// SessionConfirmed and drops the SessionConfirmed with "Address not found"
/// when that family is missing; a v6-only entry broke every IPv4 SSU2
/// handshake, and in `live56` there were 4 dials, 1 SessionCreated and 0
/// established sessions.
#[tokio::test]
async fn dual_stack_bind_publishes_both_ssu2_families() {
    use i2p_core::router_info::RouterInfo as CoreRouterInfo;
    let keys = RouterKeys::generate();
    let (pub_key, sign_key) = keys.router_identity();
    let identity = IdentityEx::new_ed25519_x25519(&pub_key, &sign_key);
    let config = Config {
        ssu2_bind_host: "::".to_string(),
        ..Default::default()
    };
    let ctx = RouterContext::new(identity, keys, config);
    let bytes = ctx.local_routerinfo_bytes().await;
    let ri = CoreRouterInfo::deserialize(&bytes).unwrap();
    let v4 = ri
        .ssu2_address(true)
        .expect("IPv4 peers need an SSU2 v4 address");
    let v6 = ri
        .ssu2_address(false)
        .expect("IPv6 peers need an SSU2 v6 address");
    assert!(v4.get_option("host").is_none(), "v4 stays unpublished");
    assert!(v6.get_option("host").is_none(), "v6 stays unpublished");
    assert_eq!(v4.get_option("caps"), Some("4B"));
    assert_eq!(v6.get_option("caps"), Some("6B"));
    // Both entries carry the same key material, one static key and one intro
    // key.
    assert_eq!(
        v4.ssu2_static_key(),
        v6.ssu2_static_key(),
        "both families advertise the same SSU2 static key"
    );
}

/// Direct-advertise policy for SSU2 (2026-10-01): with `advertise_direct`,
/// detected external addresses and a **dual-stack bind**, BOTH SSU2 families
/// are published with host and port, because on IPv6 no NAT is involved, only
/// the host firewall.
#[tokio::test]
async fn published_ri_advertises_ssu2_when_not_firewalled() {
    use i2p_core::router_info::RouterInfo as CoreRouterInfo;
    let keys = RouterKeys::generate();
    let (pub_key, sign_key) = keys.router_identity();
    let identity = IdentityEx::new_ed25519_x25519(&pub_key, &sign_key);
    let config = Config {
        advertise_direct: true,
        ssu2_bind_host: "::".to_string(),
        ..Default::default()
    };
    let ctx = RouterContext::new(identity, keys, config);
    // A real public unicast address is needed here, for documentation prefixes such
    // as 203.0.113.0/24 are deliberately classified as non-routable now and can no
    // longer stand in for one.
    ctx.set_external_ip_from(Some("93.184.216.7".parse().unwrap()), crate::external_ip::Source::Config).await;
    ctx.set_external_ip_v6_from(Some("2a01:620:19ed:da00::1".parse().unwrap()), crate::external_ip::Source::Config).await;
    let bytes = ctx.local_routerinfo_bytes().await;
    let ri = CoreRouterInfo::deserialize(&bytes).unwrap();
    let v4 = ri.ssu2_address(true).expect("SSU2 v4 address");
    assert_eq!(v4.get_option("host"), Some("93.184.216.7"));
    assert!(v4.get_option("port").is_some());
    let v6 = ri.ssu2_address(false).expect("SSU2 v6 address");
    assert_eq!(v6.get_option("host"), Some("2a01:620:19ed:da00::1"));
    assert!(v6.get_option("port").is_some());
}

/// The default `ssu2_bind_host = "0.0.0.0"` binds an IPv4-only UDP socket, so
/// a detected IPv6 address must stay out of the RouterInfo lest every IPv6
/// peer dial an endpoint where nothing answers.
#[tokio::test]
async fn a_v4_only_ssu2_bind_does_not_publish_ipv6() {
    use i2p_core::router_info::RouterInfo as CoreRouterInfo;
    let keys = RouterKeys::generate();
    let (pub_key, sign_key) = keys.router_identity();
    let identity = IdentityEx::new_ed25519_x25519(&pub_key, &sign_key);
    let config = Config {
        advertise_direct: true,
        ..Default::default() // Here ssu2_bind_host keeps its default of "0.0.0.0".
    };
    let ctx = RouterContext::new(identity, keys, config);
    ctx.set_external_ip_from(Some("93.184.216.7".parse().unwrap()), crate::external_ip::Source::Config).await;
    ctx.set_external_ip_v6_from(Some("2a01:620:19ed:da00::1".parse().unwrap()), crate::external_ip::Source::Config).await;
    let bytes = ctx.local_routerinfo_bytes().await;
    let ri = CoreRouterInfo::deserialize(&bytes).unwrap();
    let v4 = ri.ssu2_address(true).expect("SSU2 v4 address");
    assert_eq!(v4.get_option("host"), Some("93.184.216.7"));
    assert!(
        ri.ssu2_address(false).is_none(),
        "a v4-only socket must not advertise an IPv6 endpoint"
    );
}

#[tokio::test]
async fn test_session_management() {
    let ctx = make_context();
    let (tx, _rx) = mpsc::channel(64);
    let peer = [0x01u8; 32];

    assert!(!ctx.has_session(&peer).await);
    let _ = ctx.register_session(peer, tx).await;
    assert!(ctx.has_session(&peer).await);
    assert_eq!(ctx.session_count().await, 1);

    ctx.remove_session(&peer).await;
    assert!(!ctx.has_session(&peer).await);
    assert_eq!(ctx.session_count().await, 0);
}

#[tokio::test]
async fn prune_closed_sessions_drops_dead_channels() {
    let ctx = make_context();
    let live = [0x0Au8; 32];
    let dead = [0x0Bu8; 32];
    let (tx_live, _rx_live) = mpsc::channel(64);
    let (tx_dead, rx_dead) = mpsc::channel(64);
    let _ = ctx.register_session(live, tx_live).await;
    let _ = ctx.register_session(dead, tx_dead).await;
    drop(rx_dead);
    assert_eq!(ctx.session_count().await, 2);
    assert_eq!(ctx.prune_closed_sessions().await, 1);
    assert!(ctx.has_session(&live).await);
    assert!(!ctx.has_session(&dead).await);
}

#[tokio::test]
async fn test_session_replacement_and_conditional_removal() {
    let ctx = make_context();
    let peer = [0x07u8; 32];
    let (tx1, _rx1) = mpsc::channel(64);
    let (tx2, _rx2) = mpsc::channel(64);

    // The first registration has no predecessor to return.
    assert!(ctx.register_session(peer, tx1.clone()).await.is_none());
    // Re-registration returns the replaced sender, since the reference behaviour
    // keeps only one session per peer.
    assert!(ctx.register_session(peer, tx2.clone()).await.is_some());

    // A stale watcher holding the old sender must not remove the new session.
    ctx.remove_session_if(&peer, &tx1).await;
    assert!(ctx.has_session(&peer).await);
    // The current sender is the one that removes it.
    ctx.remove_session_if(&peer, &tx2).await;
    assert!(!ctx.has_session(&peer).await);
}

#[tokio::test]
async fn session_superseded_flags_only_replaced_senders() {
    let ctx = make_context();
    let peer = [0x08u8; 32];
    let (tx1, _rx1) = mpsc::channel(64);
    let (tx2, _rx2) = mpsc::channel(64);

    // Not registered yet and then registered: the sender is never "superseded".
    assert!(!ctx.session_superseded(&peer, &tx1).await);
    let _ = ctx.register_session(peer, tx1.clone()).await;
    assert!(!ctx.session_superseded(&peer, &tx1).await);

    // A replacement flags the old sender only.
    let _ = ctx.register_session(peer, tx2.clone()).await;
    assert!(ctx.session_superseded(&peer, &tx1).await);
    assert!(!ctx.session_superseded(&peer, &tx2).await);
    // Of the two senders, only the new one still holds the peer's route.
    assert!(!ctx.session_holds(&peer, &tx1).await);
    assert!(ctx.session_holds(&peer, &tx2).await);

    // When the owner is gone without a successor, recovery stays allowed.
    ctx.remove_session(&peer).await;
    assert!(!ctx.session_superseded(&peer, &tx1).await);
    assert!(!ctx.session_holds(&peer, &tx1).await);
}

#[tokio::test]
async fn test_active_peers() {
    let ctx = make_context();
    let (tx1, _rx1) = mpsc::channel(64);
    let (tx2, _rx2) = mpsc::channel(64);
    let _ = ctx.register_session([0x01u8; 32], tx1).await;
    let _ = ctx.register_session([0x02u8; 32], tx2).await;

    let peers = ctx.active_peers().await;
    assert_eq!(peers.len(), 2);
}

/// The peers monitor reports the transport and direction of a live session and
/// forgets them once that session is torn down, while a stale watcher must not
/// clear a replacement's entry.
#[tokio::test]
async fn peer_rows_report_session_transport_until_removal() {
    let ctx = make_context();
    let peer = [0x11u8; 32];
    let (tx1, _rx1) = mpsc::channel(64);
    let (tx2, _rx2) = mpsc::channel(64);
    ctx.note_session(peer, SessionMeta::new(SessionTransport::Ssu2, false));
    let _ = ctx.register_session(peer, tx1.clone()).await;

    let rows = ctx.peer_rows().await;
    let row = rows.iter().find(|r| r.public_key == peer).expect("row");
    assert!(row.connected);
    assert_eq!(row.transport, Some(SessionTransport::Ssu2));
    assert!(!row.outbound);
    assert_eq!(row.short_hash, hex::encode(&peer[..8]));

    // The session is replaced by an NTCP2 dial and then the stale watcher fires;
    // the new session's metadata stays untouched.
    ctx.note_session(peer, SessionMeta::new(SessionTransport::Ntcp2, true));
    let _ = ctx.register_session(peer, tx2.clone()).await;
    ctx.remove_session_if(&peer, &tx1).await;
    let rows = ctx.peer_rows().await;
    let row = rows.iter().find(|r| r.public_key == peer).expect("row");
    assert_eq!(row.transport, Some(SessionTransport::Ntcp2));
    assert!(row.outbound);

    // The live session ends, and nothing is left to report.
    ctx.remove_session_if(&peer, &tx2).await;
    assert!(ctx.peer_rows().await.is_empty());
}

#[test]
fn test_dedup() {
    let ctx = make_context();
    let peer = [0xAAu8; 32];
    // The first insert should succeed.
    assert!(ctx.check_and_insert_dedup_peer(peer, 42));
    // The second insert should fail as a duplicate.
    assert!(!ctx.check_and_insert_dedup_peer(peer, 42));
    // A different ID should succeed.
    assert!(ctx.check_and_insert_dedup_peer(peer, 43));
    // The same message ID from another peer is not a duplicate.
    assert!(ctx.check_and_insert_dedup_peer([0xBBu8; 32], 42));
    // A message ID of 0 is exempt, as synthetic SSU2 RouterInfo blocks require.
    assert!(ctx.check_and_insert_dedup_peer(peer, 0));
    assert!(ctx.check_and_insert_dedup_peer(peer, 0));
}

/// Dial-on-demand, the reference behaviour's rule for sending when no session
/// exists: messages queued without a session are flushed into the session
/// that registers shortly afterwards.
#[tokio::test]
async fn dial_on_demand_queue_flushes_on_register() {
    let ctx = make_context();
    let peer = [0x11u8; 32];

    // With no session yet, two messages are queued and a direct send fails.
    assert!(ctx.queue_i2np(peer, outbound(b"one")));
    assert!(ctx.queue_i2np(peer, outbound(b"two")));
    assert_eq!(ctx.pending_send_count(), 2);
    assert!(ctx.send_i2np(&peer, outbound(b"now")).await.is_err());

    // The dialed session registers, and both queued messages arrive on it.
    let (tx, mut rx) = mpsc::channel(16);
    assert!(ctx.register_session(peer, tx).await.is_none());
    assert_eq!(ctx.pending_send_count(), 0);
    let mut payloads = Vec::new();
    while let Ok(msg) = rx.try_recv() {
        match msg {
            I2npOutbound::Auto(m) => payloads.push(m.payload),
            other => panic!("unexpected outbound variant: {other:?}"),
        }
    }
    assert_eq!(payloads, vec![b"one".to_vec(), b"two".to_vec()]);
}

/// A send that finds no session must not be charged, since the message is queued
/// for dial-on-demand and paced once by `register_session`; charging it in
/// `send_i2np` as well would debit the same bytes twice.
#[tokio::test]
async fn a_message_for_a_dialed_session_is_charged_once() {
    let ctx = make_context();
    // Finite limits are set so that the bucket records what the pacer admitted.
    ctx.set_bandwidth_limits_with_burst(1024, 1024, 1024, 1024);
    let peer = [0x44u8; 32];
    let queued = outbound(b"queued while the session is dialed");
    let size = queued.approx_size() as u64;

    assert!(ctx.send_i2np(&peer, queued.clone()).await.is_err());
    assert_eq!(
        ctx.bandwidth().outbound().total_bytes(),
        0,
        "a failed send must not be charged to the outbound limiter"
    );
    assert!(ctx.queue_i2np(peer, queued));

    let (tx, mut rx) = mpsc::channel(16);
    assert!(ctx.register_session(peer, tx).await.is_none());
    assert!(rx.try_recv().is_ok(), "the queued message must be flushed");
    assert_eq!(
        ctx.bandwidth().outbound().total_bytes(),
        size,
        "the flush charges the message exactly once"
    );

    // A direct send on the live session charges its own bytes exactly once.
    let direct = outbound(b"direct");
    let direct_size = direct.approx_size() as u64;
    ctx.send_i2np(&peer, direct).await.expect("delivered");
    assert_eq!(
        ctx.bandwidth().outbound().total_bytes(),
        size + direct_size
    );
}

/// Queue cap and expiry: the 9th message for a peer is rejected, and entries
/// past their TTL are dropped at flush time rather than sent.
#[tokio::test]
async fn dial_on_demand_queue_caps_and_expires() {
    let ctx = make_context();
    let peer = [0x22u8; 32];
    for i in 0..PENDING_SEND_MAX_PER_PEER {
        assert!(ctx.queue_i2np(peer, outbound(&[i as u8])), "slot {i}");
    }
    assert!(
        !ctx.queue_i2np(peer, outbound(b"overflow")),
        "per-peer cap must be enforced"
    );

    // Every entry is aged past the TTL and then flushed, so nothing arrives.
    {
        let mut map = ctx.inner.pending_sends.lock().unwrap();
        for list in map.values_mut() {
            for (expires, _) in list.iter_mut() {
                *expires = 0;
            }
        }
    }
    let (tx, mut rx) = mpsc::channel(16);
    ctx.register_session(peer, tx).await;
    assert!(rx.try_recv().is_err(), "expired messages must not flush");
    assert_eq!(ctx.pending_send_count(), 0);

    // Expired entries do not count against the cap on the next queue either.
    assert!(ctx.queue_i2np(peer, outbound(b"fresh")));
    assert_eq!(ctx.pending_send_count(), 1);
}

/// The per-peer cap does not bound the table itself, so queuing for 600 distinct
/// peers must stop at [`MAX_PENDING_PEERS`] entries, and the peer displaced is the
/// one that has waited longest.
#[tokio::test]
async fn dial_on_demand_peer_table_is_capped() {
    let ctx = make_context();
    for i in 0..(MAX_PENDING_PEERS + 88) {
        let mut peer = [0u8; 32];
        peer[..4].copy_from_slice(&(i as u32).to_be_bytes());
        assert!(ctx.queue_i2np(peer, outbound(&[i as u8])), "peer {i}");
    }
    assert_eq!(
        ctx.inner.pending_sends.lock().unwrap().len(),
        MAX_PENDING_PEERS,
        "pending_sends must evict a peer instead of growing past the cap"
    );

    // The eviction order is made deterministic here, since the resolution of
    // `now_ms` is too coarse for a tight loop and expired entries would not count
    // as live; the oldest head expiry goes first.
    let base = now_ms() + 1_000_000;
    {
        let mut map = ctx.inner.pending_sends.lock().unwrap();
        map.clear();
        for i in 0..MAX_PENDING_PEERS {
            let mut peer = [0u8; 32];
            peer[..4].copy_from_slice(&(i as u32).to_be_bytes());
            map.insert(peer, vec![(base + i as u64, outbound(b"waiting"))]);
        }
    }
    let fresh = [0xFFu8; 32];
    assert!(ctx.queue_i2np(fresh, outbound(b"fresh")));
    assert!(!ctx.has_pending_sends(&[0x00u8; 32]), "oldest queue evicted");
    assert!(ctx.has_pending_sends(&fresh), "the new peer is queued");
    assert_eq!(
        ctx.inner.pending_sends.lock().unwrap().len(),
        MAX_PENDING_PEERS
    );
}

/// Expired entries are dropped by the periodic sweep, not only when the same peer
/// is queued or dialed again, because an unreachable peer would otherwise keep its
/// dead messages in the map for the whole life of the process.
#[tokio::test]
async fn expired_pending_sends_are_purged_without_a_peer_lookup() {
    let ctx = make_context();
    let stuck = [0x44u8; 32];
    let live = [0x55u8; 32];
    assert!(ctx.queue_i2np(stuck, outbound(b"dead-1")));
    assert!(ctx.queue_i2np(stuck, outbound(b"dead-2")));
    assert!(ctx.queue_i2np(live, outbound(b"fresh")));
    {
        let mut map = ctx.inner.pending_sends.lock().unwrap();
        for (expires, _) in map.get_mut(&stuck).unwrap() {
            *expires = 0;
        }
    }
    assert_eq!(ctx.pending_send_count(), 3);

    assert_eq!(
        ctx.purge_expired_pending_sends(),
        2,
        "both stale messages of the unreachable peer are dropped"
    );
    assert_eq!(ctx.pending_send_count(), 1);
    {
        let map = ctx.inner.pending_sends.lock().unwrap();
        assert!(
            !map.contains_key(&stuck),
            "the emptied peer entry is removed, not just its messages"
        );
        assert!(map.contains_key(&live), "a live entry survives");
    }
    assert_eq!(
        ctx.purge_expired_pending_sends(),
        0,
        "the sweep is idempotent"
    );
}

/// Dial-on-demand requests: `request_connect` reaches the wired channel and
/// reports failure when no requester is connected.
#[tokio::test]
async fn dial_on_demand_request_channel() {
    let ctx = make_context();
    let peer = [0x33u8; 32];
    assert!(!ctx.request_connect(&peer), "no requester wired");

    let (tx, mut rx) = mpsc::unbounded_channel();
    ctx.set_connect_requester(tx);
    assert!(ctx.request_connect(&peer));
    assert_eq!(
        rx.recv().await,
        Some(DialRequest {
            peer,
            class: DialClass::Local
        })
    );

    // A dropped receiver is reported as a failure rather than a panic.
    drop(rx);
    assert!(!ctx.request_connect(&peer));
}

/// Bandwidth class: an explicit override of the reference `bandwidth = L..X`
/// setting, or the `auto` fallback derived from the KB/s limits, with
/// floodfill folding.
#[test]
fn published_bandwidth_class_override_and_floodfill() {
    let mut cfg = Config {
        bandwidth_in_kbps: 0,
        bandwidth_out_kbps: 0,
        ..Config::default()
    };
    assert_eq!(parse_bandwidth_class("auto"), None);
    assert_eq!(parse_bandwidth_class(" n "), Some('L'));
    assert_eq!(parse_bandwidth_class("x"), Some('X'));
    assert_eq!(parse_bandwidth_class("bogus"), None);

    // The derived class publishes `L` for a non-floodfill when the limits are 0
    // and 0.
    assert_eq!(published_bandwidth_class(&cfg), 'L');
    // Floodfills are published at least as `O`, as the reference capability rule
    // requires.
    cfg.is_floodfill = true;
    assert_eq!(published_bandwidth_class(&cfg), 'O');
    // An explicit class wins, yet the floodfill floor still applies.
    cfg.bandwidth_class = Some("L".into());
    assert_eq!(published_bandwidth_class(&cfg), 'O');
    cfg.bandwidth_class = Some("X".into());
    assert_eq!(published_bandwidth_class(&cfg), 'X');
    // `auto` and invalid values fall back to the derived class.
    cfg.is_floodfill = false;
    cfg.bandwidth_in_kbps = 0;
    cfg.bandwidth_out_kbps = 4096;
    cfg.bandwidth_class = Some("auto".into());
    assert_eq!(published_bandwidth_class(&cfg), 'X');
    cfg.bandwidth_class = Some("bogus".into());
    cfg.bandwidth_in_kbps = 100;
    cfg.bandwidth_out_kbps = 0;
    assert_eq!(published_bandwidth_class(&cfg), 'L');
}

#[test]
fn prop168_effective_share_aligns_with_bandwidth_class() {
    // By default an unlimited non-floodfill publishes 'L', which is 128 KBps.
    let ctx = make_context_with(Config {
        bandwidth_in_kbps: 0,
        bandwidth_out_kbps: 0,
        bandwidth_class: None,
        is_floodfill: false,
        ..Config::default()
    });
    assert_eq!(effective_prop168_share_kbps(&ctx), 128);

    // An unlimited floodfill publishes 'O', which is 256 KBps.
    let ctx_ff = make_context_with(Config {
        bandwidth_in_kbps: 0,
        bandwidth_out_kbps: 0,
        bandwidth_class: None,
        is_floodfill: true,
        ..Config::default()
    });
    assert_eq!(effective_prop168_share_kbps(&ctx_ff), 256);

    // An explicit 'P' with unlimited limits gives 2048 KBps, and 'X' gives
    // 10_000 KBps.
    let ctx_p = make_context_with(Config {
        bandwidth_in_kbps: 0,
        bandwidth_out_kbps: 0,
        bandwidth_class: Some("P".into()),
        ..Config::default()
    });
    assert_eq!(effective_prop168_share_kbps(&ctx_p), 2048);

    let ctx_x = make_context_with(Config {
        bandwidth_in_kbps: 0,
        bandwidth_out_kbps: 0,
        bandwidth_class: Some("X".into()),
        ..Config::default()
    });
    assert_eq!(
        effective_prop168_share_kbps(&ctx_x),
        PROP168_UNLIMITED_ESTIMATE_KBPS
    );

    // An explicit class 'O' caps a higher configured KB/s limit, lowering 1000 to
    // 256.
    let ctx_pinned_low = make_context_with(Config {
        bandwidth_in_kbps: 1000,
        bandwidth_out_kbps: 1000,
        bandwidth_class: Some("O".into()),
        ..Config::default()
    });
    ctx_pinned_low.set_bandwidth_limits_with_burst(1000, 1000, 1000, 1000);
    assert_eq!(effective_prop168_share_kbps(&ctx_pinned_low), 256);

    // An explicit class 'X' never exceeds the hard rate-limiter limit of 100.
    let ctx_pinned_high = make_context_with(Config {
        bandwidth_in_kbps: 100,
        bandwidth_out_kbps: 100,
        bandwidth_class: Some("X".into()),
        ..Config::default()
    });
    ctx_pinned_high.set_bandwidth_limits_with_burst(100, 100, 100, 100);
    assert_eq!(effective_prop168_share_kbps(&ctx_pinned_high), 100);

    // The auto class follows dynamic live limit changes directly.
    ctx.set_bandwidth_limits_with_burst(600, 600, 400, 400);
    assert_eq!(effective_prop168_share_kbps(&ctx), 400);

    // These are the upper bounds for each remote peer class.
    assert_eq!(peer_bandwidth_class_max_kbps('K'), 12);
    assert_eq!(peer_bandwidth_class_max_kbps('M'), 64);
    assert_eq!(peer_bandwidth_class_max_kbps('L'), 128);
    assert_eq!(peer_bandwidth_class_max_kbps('O'), 256);
    assert_eq!(peer_bandwidth_class_max_kbps('P'), 2048);
    assert_eq!(peer_bandwidth_class_max_kbps('X'), u32::MAX);
    assert_eq!(peer_bandwidth_class_max_kbps('\0'), u32::MAX);
}

/// Typed inbound delivery after: `deliver_inbound` only forwards to the subscriber,
/// for the expiration check moved to `Hooks::on_inbound` and the deduplication to
/// the top of `Hooks::dispatch_inbound`, as the hook tests cover. A message whose
/// expiration lies in the past still reaches the passive subscriber, while the
/// dispatch path drops it before any handler sees it.
#[tokio::test]
async fn typed_inbound_delivery_forwards_to_the_subscriber() {
    let ctx = make_context();
    let peer = [0x42u8; 32];
    let msg = I2npMessage {
        msg_type: I2npMessageType::TunnelData,
        payload: vec![1, 2, 3, 4],
    };
    let exp = i2p_i2np::msg::now_ms() + 60_000;

    // No subscriber yet: there is nothing to deliver, no clone is made and no
    // panic arises.
    ctx.deliver_inbound(peer, 1001, exp, &msg);

    let mut rx = ctx.subscribe_inbound();
    ctx.deliver_inbound(peer, 1001, exp, &msg);
    let got = rx.try_recv().expect("first delivery");
    assert_eq!(got.peer, peer);
    assert_eq!(got.env.msg_id, 1001);
    assert_eq!(got.env.expiration, exp);
    assert_eq!(got.env.msg.msg_type, I2npMessageType::TunnelData);
    assert_eq!(got.env.msg.payload, vec![1, 2, 3, 4]);

    let delivered = I2npMessage {
        msg_type: I2npMessageType::Garlic,
        payload: vec![9, 9],
    };
    ctx.deliver_inbound(peer, 1002, exp, &delivered);
    let got = rx.try_recv().expect("second delivery");
    assert_eq!(got.env.msg_id, 1002);
    assert_eq!(got.env.msg.msg_type, I2npMessageType::Garlic);

    // The gates have moved out, so this passive call forwards regardless of
    // expiration; the hooks never hand an expired message over.
    ctx.deliver_inbound(peer, 1003, i2p_i2np::msg::now_ms() - 1, &msg);
    assert!(rx.try_recv().is_ok(), "delivery is a plain forward");
    ctx.deliver_inbound(peer, 1004, 0, &msg);
    assert!(rx.try_recv().is_ok(), "exp 0 is forwarded too");
}

/// A message whose session channel is full is queued again for the next
/// registration, and the first hand-off attempt must refund its reservation, or the
/// flush that finally succeeds will debit the same bytes twice.
#[tokio::test]
async fn a_requeued_message_is_charged_once() {
    let ctx = make_context();
    let peer = [0x2Bu8; 32];
    let msg = || I2npOutbound::Auto(I2npMessage {
        msg_type: I2npMessageType::Garlic,
        payload: vec![7u8; 100],
    });
    let size = msg().approx_size() as u64;
    let bw = ctx.bandwidth().outbound();
    let before = bw.total_bytes();

    let (tx, mut rx) = mpsc::channel::<I2npOutbound>(1);
    ctx.register_session(peer, tx.clone()).await;
    // The channel is filled so that the flush meets `Full`.
    tx.send(msg()).await.expect("the channel takes one message");
    assert!(ctx.queue_i2np(peer, msg()));
    ctx.register_session(peer, tx.clone()).await;
    assert_eq!(
        bw.total_bytes(),
        before,
        "a refused hand-off keeps no debit for the re-queue"
    );
    assert!(
        ctx.has_pending_sends(&peer),
        "the message is back in the dial queue"
    );

    // The channel drains, and the next registration hands the message over.
    assert!(rx.recv().await.is_some());
    ctx.register_session(peer, tx).await;
    assert_eq!(
        bw.total_bytes(),
        before + size,
        "one accepted hand-off is charged exactly once"
    );
    assert!(!ctx.has_pending_sends(&peer));
}

/// A closed session channel refuses the message with an error, and the reservation
/// is refunded, since a failed send must not remain charged to the shaper.
#[tokio::test]
async fn a_closed_channel_keeps_no_debit() {
    let ctx = make_context();
    let peer = [0x2Cu8; 32];
    let (tx, rx) = mpsc::channel::<I2npOutbound>(4);
    ctx.register_session(peer, tx).await;
    drop(rx);
    let bw = ctx.bandwidth().outbound();
    let before = bw.total_bytes();
    let msg = I2npOutbound::Auto(I2npMessage {
        msg_type: I2npMessageType::Garlic,
        payload: vec![3u8; 64],
    });
    let err = ctx.send_i2np(&peer, msg).await;
    assert!(err.is_err(), "a closed channel is a failed send");
    assert_eq!(
        bw.total_bytes(),
        before,
        "the reservation of a failed send goes back"
    );
}

/// The transit reserve is a fixed count of channel slots, clamped so that tiny
/// channels still let transit move.
#[test]
fn transit_slot_reserve_is_clamped_to_small_channels() {
    assert_eq!(reserved_transit_slots(64), TRANSIT_RESERVED_SLOTS);
    assert_eq!(reserved_transit_slots(128), TRANSIT_RESERVED_SLOTS);
    assert_eq!(reserved_transit_slots(4), 2);
    assert_eq!(reserved_transit_slots(2), 1);
    assert_eq!(reserved_transit_slots(1), 0);
}

/// With `bandwidth_out_kbps = 0` and a stalled first-hop pump, a flood of
/// `SendClass::Transit` fills the shared session channel only up to the reserved
/// slots; `Local` and `Build` cells pass promptly instead of blocking until
/// `SESSION_SEND_TIMEOUT`, and every message arrives intact.
#[tokio::test]
async fn mixed_load_b_transit_leaves_reserved_slots_for_local_and_build() {
    use crate::bandwidth::SendClass;
    use std::time::Instant;

    const HOP: [u8; 32] = [0x5Bu8; 32];
    const TRANSIT_TOTAL: u32 = 80;
    const TRANSIT_LEN: usize = 2048;
    const LOCAL_LEN: usize = 256;
    const BUILD_LEN: usize = 128;
    fn tagged(tag: u8, idx: u32, len: usize, msg_type: I2npMessageType) -> I2npOutbound {
        let mut payload = vec![tag; len];
        payload[0] = tag;
        payload[1..5].copy_from_slice(&idx.to_be_bytes());
        I2npOutbound::Auto(I2npMessage { msg_type, payload })
    }
    fn check(msg: &I2npOutbound, tag: u8, idx: u32, len: usize) {
        let I2npOutbound::Auto(m) = msg else {
            panic!("test messages are Auto");
        };
        assert_eq!(m.payload.len(), len, "payload length intact");
        assert_eq!(m.payload[0], tag, "payload tag intact");
        assert_eq!(
            u32::from_be_bytes([
                m.payload[1],
                m.payload[2],
                m.payload[3],
                m.payload[4]
            ]),
            idx,
            "payload index intact"
        );
        assert!(
            m.payload[5..].iter().all(|b| *b == tag),
            "payload body intact"
        );
    }

    let ctx = make_context();
    assert_eq!(ctx.bandwidth().limits_kbps(), (0, 0), "unlimited mode");
    let capacity = 64usize;
    let (tx, mut rx) = mpsc::channel::<I2npOutbound>(capacity);
    assert!(ctx.register_session(HOP, tx.clone()).await.is_none());

    // An NTCP2 session registers its writer backlog probe, and the router sees
    // the trait object through `is_backlogged`.
    let probe: std::sync::Arc<dyn BacklogProbe> =
        std::sync::Arc::new(i2p_transport_ntcp2::SessionBacklog::new());
    assert!(!probe.is_backlogged());
    ctx.set_backlog_probe(HOP, &tx, probe);

    let reserved = reserved_transit_slots(capacity);
    assert_eq!(reserved, TRANSIT_RESERVED_SLOTS);

    // The session channel is flooded with transit cells while nobody drains the
    // receiver, so the pump is stalled in the exact `rate == 0` case.
    let mut transit_joins = Vec::new();
    for i in 0..TRANSIT_TOTAL {
        let ctx = ctx.clone();
        transit_joins.push(tokio::spawn(async move {
            let msg = tagged(
                0x54,
                i,
                TRANSIT_LEN,
                I2npMessageType::TunnelData,
            );
            let result = ctx
                .send_i2np_class(&HOP, msg, SendClass::Transit)
                .await;
            (i, result)
        }));
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    while tx.capacity() > reserved {
        assert!(
            Instant::now() < deadline,
            "transit did not fill the channel; capacity={}",
            tx.capacity()
        );
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    // The remaining transit tasks are given time to try the reserved slots.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        tx.capacity(),
        reserved,
        "transit must stop at the reserved slots, not fill the channel"
    );
    assert!(
        ctx.is_backlogged(&HOP).await,
        "a channel at the reserve mark is already backlogged"
    );

    // Local and Build cells must pass immediately rather than wait out the 10 s
    // `SESSION_SEND_TIMEOUT` behind the transit flood.
    let started = Instant::now();
    tokio::time::timeout(
        Duration::from_secs(1),
        ctx.send_i2np_class(
            &HOP,
            tagged(0x4C, 1, LOCAL_LEN, I2npMessageType::Garlic),
            SendClass::Local,
        ),
    )
    .await
    .expect("SendClass::Local must not block on SESSION_SEND_TIMEOUT")
    .expect("Local cell accepted");
    tokio::time::timeout(
        Duration::from_secs(1),
        ctx.send_i2np_class(
            &HOP,
            tagged(0x42, 2, BUILD_LEN, I2npMessageType::ShortTunnelBuild),
            SendClass::Build,
        ),
    )
    .await
    .expect("SendClass::Build must not block on SESSION_SEND_TIMEOUT")
    .expect("Build cell accepted");
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "Local/Build passed through the reserved slots promptly"
    );
    assert_eq!(
        tx.capacity(),
        reserved - 2,
        "only the reserved slots were consumed by Local and Build"
    );

    // Everything is drained; the waiting transit tasks fill their allowance as
    // slots return, and every payload checks out intact and in one piece.
    let mut received = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    while received.len() < (TRANSIT_TOTAL as usize) + 2 {
        match tokio::time::timeout(Duration::from_millis(100), rx.recv()).await {
            Ok(Some(msg)) => received.push(msg),
            Ok(None) => break,
            Err(_) if Instant::now() < deadline => {}
            Err(_) => break,
        }
    }
    assert_eq!(
        received.len(),
        (TRANSIT_TOTAL as usize) + 2,
        "every transit, Local and Build message arrived"
    );
    // The first `capacity - reserved` messages were the transit fill, followed by
    // Local and then Build, queued into the reserved slots.
    let first_transit = capacity - reserved;
    let mut seen_transit = vec![false; TRANSIT_TOTAL as usize];
    for msg in &received[..first_transit] {
        let I2npOutbound::Auto(m) = msg else {
            panic!("transit message");
        };
        assert_eq!(m.payload[0], 0x54);
        let idx = u32::from_be_bytes([m.payload[1], m.payload[2], m.payload[3], m.payload[4]]);
        assert!(!seen_transit[idx as usize], "no duplicate transit delivery");
        seen_transit[idx as usize] = true;
        check(msg, 0x54, idx, TRANSIT_LEN);
    }
    check(&received[first_transit], 0x4C, 1, LOCAL_LEN);
    check(&received[first_transit + 1], 0x42, 2, BUILD_LEN);
    for msg in &received[first_transit + 2..] {
        let I2npOutbound::Auto(m) = msg else {
            panic!("transit message");
        };
        assert_eq!(m.payload[0], 0x54);
        let idx = u32::from_be_bytes([m.payload[1], m.payload[2], m.payload[3], m.payload[4]]);
        assert!(!seen_transit[idx as usize], "no duplicate transit delivery");
        seen_transit[idx as usize] = true;
        check(msg, 0x54, idx, TRANSIT_LEN);
    }
    assert!(seen_transit.iter().all(|seen| *seen), "all transit indices arrived");

    for join in transit_joins {
        let (idx, result) = join.await.expect("transit task");
        assert!(result.is_ok(), "transit {idx} was accepted eventually");
    }
}

/// A transit sender parked on the full transit quota of a slow peer waits for the
/// channel permit **before** touching the shaper, so its whole
/// `SESSION_SEND_TIMEOUT`-long wait holds no `BandwidthLimiter` tokens, and a
/// parallel transit sender to another peer reserves exactly its own bytes while the
/// slow hop remains stuck.
#[tokio::test]
async fn transit_waiting_on_a_full_slow_peer_holds_no_shaper_tokens() {
    use crate::bandwidth::SendClass;

    const SLOW: [u8; 32] = [0x6Bu8; 32];
    const FAST: [u8; 32] = [0x6Cu8; 32];
    fn cell(tag: u8) -> I2npOutbound {
        I2npOutbound::Auto(I2npMessage {
            msg_type: I2npMessageType::TunnelData,
            payload: vec![tag; 1024],
        })
    }

    let ctx = make_context();
    let capacity = 64usize;
    let (slow_tx, _slow_rx) = mpsc::channel::<I2npOutbound>(capacity);
    assert!(ctx.register_session(SLOW, slow_tx.clone()).await.is_none());
    let (fast_tx, mut fast_rx) = mpsc::channel::<I2npOutbound>(capacity);
    assert!(ctx.register_session(FAST, fast_tx).await.is_none());

    // The slow peer's channel is filled down to the transit reserve. Nobody
    // drains the receiver, since the pump is stalled, so the reserve slots are all
    // the room left and any further transit send parks in the slot gate.
    let reserved = reserved_transit_slots(capacity);
    assert_eq!(reserved, TRANSIT_RESERVED_SLOTS);
    while slow_tx.capacity() > reserved {
        slow_tx.send(cell(0x51)).await.expect("channel takes the fill");
    }
    assert_eq!(slow_tx.capacity(), reserved);

    let slow_send = {
        let ctx = ctx.clone();
        tokio::spawn(async move {
            ctx.send_i2np_class(&SLOW, cell(0x52), SendClass::Transit)
                .await
        })
    };
    // The task is given time to enter the slot-gate polling loop.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!slow_send.is_finished(), "the slow hop still has no room");

    // While that sender waits it must hold nothing on the shaper, so a transit
    // send to another peer reserves exactly its own bytes.
    let size = cell(0x53).approx_size() as u64;
    ctx.send_i2np_class(&FAST, cell(0x53), SendClass::Transit)
        .await
        .expect("the fast hop accepts at once");
    assert_eq!(
        ctx.bandwidth().outbound().total_bytes(),
        size,
        "only the fast hop's bytes sit on the shaper; the waiting \
         sender holds no tokens"
    );
    assert!(fast_rx.try_recv().is_ok(), "the fast hop got its message");

    // The stuck sender is still waiting for its channel, and it still owes the
    // shaper nothing.
    assert!(!slow_send.is_finished());
    slow_send.abort();
}

/// `check_and_insert_dedup_peer` mixes all 32 bytes of `peer` and `msg_id` under a
/// per-instance secret key, so peers that share an 8-byte prefix never collide and
/// synthetic `msg_id == 0` events stay exempt.
#[test]
fn inbound_dedup_is_keyed_per_full_peer_hash_and_exempts_zero() {
    let ctx = make_context();
    let peer_a = [0x42u8; 32];
    let mut peer_b = peer_a;
    peer_b[31] ^= 0x01; // The same 8-byte prefix, differing only in byte 31.

    assert!(ctx.check_and_insert_dedup_peer(peer_a, 0));
    assert!(
        ctx.check_and_insert_dedup_peer(peer_a, 0),
        "msg_id == 0 is exempt from the dedup window"
    );
    assert!(ctx.check_and_insert_dedup_peer(peer_a, 0x1234_5678));
    assert!(
        !ctx.check_and_insert_dedup_peer(peer_a, 0x1234_5678),
        "same peer + same msg_id is a duplicate"
    );
    assert!(
        ctx.check_and_insert_dedup_peer(peer_b, 0x1234_5678),
        "full 32-byte peer hash must be mixed, not just the 8-byte prefix"
    );
}

/// `TransitGate` wakes immediately on `SessionBacklog::notify_drained` without
/// waiting for a polling sleep, while still preserving `TRANSIT_RESERVED_SLOTS` for
/// `Local` and `Build`.
#[tokio::test]
async fn stage8_transit_gate_wakes_immediately_on_notify() {
    let ctx = make_context();
    let peer = [0x81u8; 32];
    let capacity = 32usize;
    let reserved = reserved_transit_slots(capacity);
    let (tx, mut rx) = mpsc::channel::<I2npOutbound>(capacity);
    ctx.register_session(peer, tx.clone()).await;
    let backlog = Arc::new(i2p_transport_ntcp2::SessionBacklog::new());
    ctx.set_backlog_probe(peer, &tx, backlog.clone());

    let mk_msg = || {
        I2npOutbound::Auto(i2p_i2np::msg::I2npMessage {
            msg_type: i2p_i2np::msg::I2npMessageType::TunnelData,
            payload: vec![0u8; 32],
        })
    };
    for _ in 0..(capacity - reserved) {
        ctx.send_i2np_class(&peer, mk_msg(), SendClass::Transit)
            .await
            .expect("fill above reserve");
    }
    assert_eq!(tx.capacity(), reserved);

    let parked = tokio::spawn({
        let ctx = ctx.clone();
        async move {
            ctx.send_i2np_class(&peer, mk_msg(), SendClass::Transit)
                .await
        }
    });
    tokio::time::sleep(Duration::from_millis(15)).await;
    assert!(!parked.is_finished(), "must wait while at reserved slots");

    let _ = rx.recv().await.expect("drained one");
    let woken_at = std::time::Instant::now();
    backlog.notify_drained();
    parked
        .await
        .expect("join")
        .expect("transit send succeeds after notify");
    assert!(
        woken_at.elapsed() < Duration::from_millis(8),
        "event-driven TransitGate wakeup should not wait for fallback timer (took {:?})",
        woken_at.elapsed()
    );
    assert_eq!(tx.capacity(), reserved);
}

/// `send_i2np_owned_if_not_backlogged` performs the backlog check, the session
/// existence check and the transport send in a single route lookup.
#[tokio::test]
async fn stage8_send_i2np_owned_if_not_backlogged_single_lookup() {
    let ctx = make_context();
    let peer = [0x82u8; 32];
    let mk_msg = |tag: u8| {
        I2npOutbound::Auto(i2p_i2np::msg::I2npMessage {
            msg_type: i2p_i2np::msg::I2npMessageType::TunnelData,
            payload: vec![tag; 16],
        })
    };

    let err = ctx
        .send_i2np_owned_if_not_backlogged(&peer, mk_msg(1), SendClass::Transit)
        .await
        .expect_err("no session");
    assert!(matches!(err, TransitSendError::NoSession(_)));

    let (tx, mut rx) = mpsc::channel::<I2npOutbound>(8);
    ctx.register_session(peer, tx.clone()).await;
    ctx.send_i2np_owned_if_not_backlogged(&peer, mk_msg(2), SendClass::Transit)
        .await
        .expect("healthy send succeeds");
    assert!(rx.try_recv().is_ok());

    for _ in 0..4 {
        tx.try_send(mk_msg(9)).unwrap();
    }
    let err = ctx
        .send_i2np_owned_if_not_backlogged(&peer, mk_msg(3), SendClass::Transit)
        .await
        .expect_err("backlogged");
    assert!(matches!(err, TransitSendError::Backlogged(..)));
}

/// `CryptoClass::Priority` uses a dedicated semaphore so that a full
/// `CryptoClass::Transit` saturation burst cannot starve client and own-build
/// crypto offload.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stage9_priority_crypto_offload_not_starved_by_transit() {
    let transit_cap = transit_crypto_offload_concurrency();
    let (started_tx, mut started_rx) = mpsc::channel::<()>(transit_cap);
    let release = Arc::new(std::sync::atomic::AtomicBool::new(false));

    let mut transit_tasks = Vec::new();
    for _ in 0..transit_cap {
        let started_tx = started_tx.clone();
        let release = Arc::clone(&release);
        transit_tasks.push(tokio::spawn(async move {
            run_crypto_blocking_class(CryptoClass::Transit, move || {
                let _ = started_tx.blocking_send(());
                while !release.load(std::sync::atomic::Ordering::Acquire) {
                    std::thread::sleep(Duration::from_millis(2));
                }
            })
            .await;
        }));
    }
    for _ in 0..transit_cap {
        tokio::time::timeout(Duration::from_secs(2), started_rx.recv())
            .await
            .expect("transit crypto started");
    }

    // With 100% of the Transit permits occupied, Priority offload still completes
    // promptly.
    let priority_res = tokio::time::timeout(
        Duration::from_secs(2),
        run_crypto_blocking_class(CryptoClass::Priority, || 42u32),
    )
    .await
    .expect("Priority crypto must not wait behind saturated Transit pool");
    assert_eq!(priority_res, 42);

    release.store(true, std::sync::atomic::Ordering::Release);
    for t in transit_tasks {
        let _ = t.await;
    }
}

/// `flush_pending` enforces deadlines across limiter waits, releasing unused
/// reservations, and never extends a message's original deadline when requeueing it
/// from a full channel.
#[tokio::test]
async fn stage95_flush_pending_enforces_deadline_on_limiter_and_requeue() {
    let ctx = make_context();
    let peer = [0x99u8; 32];
    let mk_msg = |exp: u64, size: usize| I2npOutbound::Forced {
        msg: i2p_i2np::msg::I2npMessage {
            msg_type: i2p_i2np::msg::I2npMessageType::ShortTunnelBuild,
            payload: vec![0xAB; size],
        },
        msg_id: 77,
        exp,
    };

    // First, a full channel requeue must preserve the original `exp`, with no 6 s
    // renewal.
    let exp = now_ms() + 200;
    assert!(ctx.queue_transit_i2np_with_deadline(peer, mk_msg(exp, 64), exp));
    let (full_tx, _full_rx) = mpsc::channel::<I2npOutbound>(1);
    full_tx.try_send(mk_msg(now_ms() + 60_000, 16)).unwrap();
    ctx.register_session(peer, full_tx).await;
    // The message was requeued because the channel was full, and it still keeps
    // `exp`.
    assert_eq!(ctx.transit_pending_count(), 1);
    tokio::time::sleep(Duration::from_millis(240)).await;
    let (open_tx, mut open_rx) = mpsc::channel::<I2npOutbound>(8);
    ctx.register_session(peer, open_tx).await;
    assert!(
        open_rx.try_recv().is_err(),
        "requeued message must expire at its original deadline, not get a fresh 6 s TTL"
    );

    // Second, a message that expires while waiting for a slow outbound limiter
    // drops cleanly without being delivered to the session channel.
    let slow_peer = [0x9Au8; 32];
    ctx.set_bandwidth_limits_with_burst(0, 0, 1, 1); // The outbound limit is 1 KB/s.
    // The 1 KB bucket is drained first so that the next 2 KB transit message must
    // wait more than 1 s.
    let (drain_tx, _drain_rx) = mpsc::channel::<I2npOutbound>(8);
    ctx.register_session([0x9Bu8; 32], drain_tx).await;
    let _ = ctx
        .send_i2np_class(&[0x9Bu8; 32], mk_msg(now_ms() + 60_000, 1024), SendClass::Local)
        .await;

    let short_exp = now_ms() + 120;
    assert!(ctx.queue_transit_i2np_with_deadline(
        slow_peer,
        mk_msg(short_exp, 2048),
        short_exp
    ));
    let (slow_tx, mut slow_rx) = mpsc::channel::<I2npOutbound>(8);
    ctx.register_session(slow_peer, slow_tx).await;
    assert!(
        slow_rx.try_recv().is_err(),
        "message expiring during limiter wait must not be sent"
    );
}

/// Regression (`live-transit-diag-1218`): `purge_expired_pending_sends` must
/// count only expired **transit** entries under `expired_on_sweep` and not
/// local entries, must leave the count at 0 when diagnostics are disabled, and
/// must be idempotent across repeated sweeps.
#[test]
fn purge_expired_pending_sends_tracks_transit_sweep_only_when_diag_enabled() {
    let _guard = i2p_metrics::diag::test_support::DiagScopeGuard::with_exact_mask(0);

    let ctx = make_context();
    let peer_t = [0xC1u8; 32];
    let peer_l = [0xC2u8; 32];
    let mk_msg = |tag: u8| {
        I2npOutbound::Auto(i2p_i2np::msg::I2npMessage {
            msg_type: i2p_i2np::msg::I2npMessageType::TunnelData,
            payload: vec![tag; 16],
        })
    };

    // When diagnostics are disabled, the sweep removes expired entries without
    // raising `expired_on_sweep`.
    set_transit_diagnostics_enabled(false);
    let past = now_ms().saturating_sub(1_000);
    let future = now_ms() + 60_000;
    {
        ctx.inner
            .pending_transit_sends
            .lock()
            .unwrap()
            .insert(peer_t, vec![(past, mk_msg(1), None), (future, mk_msg(2), None)]);
    }
    assert_eq!(ctx.purge_expired_pending_sends(), 1);
    assert_eq!(ctx.transit_pending_stats().expired_on_sweep, 0);

    // When diagnostics are enabled, 2 expired transit entries, 1 live transit
    // entry and 1 expired local entry give a total of 3 purged, a transit
    // `expired_on_sweep` of 2, and 0 on a repeated sweep.
    set_transit_diagnostics_enabled(true);
    ctx.reset_transit_pending_stats();
    {
        ctx.inner.pending_transit_sends.lock().unwrap().insert(
            peer_t,
            vec![
                (past, mk_msg(1), None),
                (past, mk_msg(2), None),
                (future, mk_msg(3), None),
            ],
        );
        ctx.inner
            .pending_sends
            .lock()
            .unwrap()
            .insert(peer_l, vec![(past, mk_msg(9))]);
    }
    assert_eq!(ctx.purge_expired_pending_sends(), 3);
    let snap1 = ctx.transit_pending_stats();
    assert_eq!(snap1.expired_on_sweep, 2);
    assert_eq!(snap1.pending_messages, 1);

    // The second sweep removes nothing and leaves `expired_on_sweep` unchanged.
    assert_eq!(ctx.purge_expired_pending_sends(), 0);
    assert_eq!(ctx.transit_pending_stats().expired_on_sweep, 2);
}

/// Regression (`live-transit-diag-1218`): both orderings of
/// `queue_transit_i2np_with_deadline` and `register_session` must deliver the
/// message exactly once, with zero duplicates and zero stranding, while
/// preserving the original deadline and `SendClass::Transit`.
#[tokio::test]
async fn register_session_and_queue_transit_both_orderings_deliver_without_duplicates() {
    let _guard = i2p_metrics::diag::test_support::DiagScopeGuard::enable_group(
        i2p_metrics::DiagGroup::Transit,
    );

    let ctx = make_context();
    let mk_msg = |tag: u8, exp: u64| I2npOutbound::Forced {
        msg: i2p_i2np::msg::I2npMessage {
            msg_type: i2p_i2np::msg::I2npMessageType::TunnelData,
            payload: vec![tag; 16],
        },
        msg_id: u32::from(tag),
        exp,
    };
    let deadline = now_ms() + 10_000;

    // Ordering A: queue first, then `register_session`.
    let peer_a = [0xD1u8; 32];
    assert!(ctx.queue_transit_i2np_with_deadline(peer_a, mk_msg(1, deadline), deadline));
    assert!(!ctx.flush_transit_pending_if_session_ready(&peer_a).await);
    let (tx_a, mut rx_a) = mpsc::channel::<I2npOutbound>(8);
    ctx.register_session(peer_a, tx_a).await;
    assert!(rx_a.try_recv().is_ok(), "Ordering A must deliver queued message");
    assert!(rx_a.try_recv().is_err(), "Ordering A must not duplicate");
    assert_eq!(ctx.transit_pending_count(), 0);

    // Ordering B: `register_session` first, then queue, then call
    // `flush_transit_pending_if_session_ready`.
    let peer_b = [0xD2u8; 32];
    let (tx_b, mut rx_b) = mpsc::channel::<I2npOutbound>(8);
    ctx.register_session(peer_b, tx_b).await;
    assert!(ctx.queue_transit_i2np_with_deadline(peer_b, mk_msg(2, deadline), deadline));
    assert!(
        ctx.flush_transit_pending_if_session_ready(&peer_b).await,
        "Ordering B must detect already-registered session"
    );
    assert!(rx_b.try_recv().is_ok(), "Ordering B must not strand message");
    assert!(rx_b.try_recv().is_err(), "Ordering B must not duplicate");
    assert_eq!(ctx.transit_pending_count(), 0);

    let stats = ctx.transit_pending_stats();
    assert_eq!(stats.flushed_sent, 2);
    assert_eq!(stats.late_session_flushed, 1);

    // An expired message under Ordering B is still dropped rather than sent.
    let peer_c = [0xD3u8; 32];
    let (tx_c, mut rx_c) = mpsc::channel::<I2npOutbound>(8);
    ctx.register_session(peer_c, tx_c).await;
    let short = now_ms() + 40;
    assert!(ctx.queue_transit_i2np_with_deadline(peer_c, mk_msg(3, short), short));
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(ctx.flush_transit_pending_if_session_ready(&peer_c).await);
    assert!(
        rx_c.try_recv().is_err(),
        "expired transit message must not be delivered via late session flush"
    );
}

#[tokio::test]
async fn local_flush_pending_if_session_ready_closes_toctou_and_keeps_counts_exact() {
    let ctx = make_context();
    let peer = [0xE1u8; 32];
    let (tx, mut rx) = mpsc::channel::<I2npOutbound>(8);

    assert!(ctx.queue_i2np(peer, outbound(b"local-1")));
    assert_eq!(ctx.dial_queue_current(), 1);
    assert!(ctx.pending_deadline_bounds(&peer, DialClass::Local).is_some());
    assert!(!ctx.flush_pending_if_session_ready(&peer).await);

    // Register session then queue a second message simulating the race window.
    ctx.register_session(peer, tx).await;
    assert!(rx.try_recv().is_ok());
    assert_eq!(ctx.dial_queue_current(), 0);

    assert!(ctx.queue_i2np(peer, outbound(b"local-2")));
    assert_eq!(ctx.dial_queue_current(), 1);
    assert!(ctx.flush_pending_if_session_ready(&peer).await);
    assert!(rx.try_recv().is_ok());
    assert_eq!(ctx.dial_queue_current(), 0);
    assert!(ctx.pending_deadline_bounds(&peer, DialClass::Local).is_none());
}

#[tokio::test]
async fn dial_soft_backoff_tracks_budget_cancel_streak_and_no_candidate_without_touching_profiles() {
    let ctx = make_context();
    let peer_bc = [0xF1u8; 32];
    let peer_nc = [0xF2u8; 32];

    // 1..2 consecutive BudgetCancelled do NOT trigger backoff yet; 3rd does.
    assert!(!ctx.is_transit_dial_backed_off(&peer_bc));
    ctx.note_dial_budget_cancelled(&peer_bc);
    assert!(!ctx.is_transit_dial_backed_off(&peer_bc));
    ctx.note_dial_budget_cancelled(&peer_bc);
    assert!(!ctx.is_transit_dial_backed_off(&peer_bc));
    ctx.note_dial_budget_cancelled(&peer_bc);
    assert!(ctx.is_transit_dial_backed_off(&peer_bc));
    assert!(
        !ctx.profiles().is_unreachable(&peer_bc).await,
        "soft transit backoff must never mutate PeerProfiles::is_unreachable"
    );

    // No-candidate immediately sets transit backoff without touching PeerProfiles.
    ctx.note_dial_no_candidate(&peer_nc);
    assert!(ctx.is_transit_dial_backed_off(&peer_nc));
    assert!(!ctx.profiles().is_unreachable(&peer_nc).await);

    // Registering a live session clears soft backoff immediately.
    let (tx, _rx) = mpsc::channel::<I2npOutbound>(4);
    ctx.register_session(peer_bc, tx).await;
    assert!(!ctx.is_transit_dial_backed_off(&peer_bc));

    // Fresh RouterInfo notification (`clear_dial_soft_backoff`) clears `no_candidate`.
    ctx.clear_dial_soft_backoff(&peer_nc);
    assert!(!ctx.is_transit_dial_backed_off(&peer_nc));
}

#[tokio::test]
async fn active_ssu2_peers_filters_by_transport_and_batch_profile_lookup_matches() {
    let ctx = make_context();
    let p_ssu2 = [0xA1u8; 32];
    let p_ntcp2 = [0xA2u8; 32];
    let (tx1, _rx1) = mpsc::channel::<I2npOutbound>(4);
    let (tx2, _rx2) = mpsc::channel::<I2npOutbound>(4);
    ctx.note_session(p_ssu2, SessionMeta::new(SessionTransport::Ssu2, true));
    ctx.register_session(p_ssu2, tx1).await;
    ctx.note_session(p_ntcp2, SessionMeta::new(SessionTransport::Ntcp2, true));
    ctx.register_session(p_ntcp2, tx2).await;

    let ssu2_only = ctx.active_ssu2_peers();
    assert_eq!(ssu2_only, vec![p_ssu2]);

    ctx.profiles().record_bytes_sent(&p_ssu2, 128).await;
    let batch = ctx.profiles().last_traffic_secs_batch(&[p_ssu2, p_ntcp2]).await;
    assert_eq!(batch.len(), 2);
    assert!(batch[0].1 > 0);
    assert_eq!(batch[1].1, 0);
}

#[tokio::test]
async fn session_activity_and_close_ntcp2_session_feed_reaper_candidates() {
    let ctx = make_context();
    let p_ntcp2 = [0xC1u8; 32];
    let p_ssu2 = [0xC2u8; 32];
    let (tx_n, mut rx_n) = mpsc::channel::<I2npOutbound>(8);
    let (tx_s, _rx_s) = mpsc::channel::<I2npOutbound>(8);

    ctx.note_session(p_ntcp2, SessionMeta::new(SessionTransport::Ntcp2, true));
    ctx.register_session(p_ntcp2, tx_n).await;
    ctx.note_session(p_ssu2, SessionMeta::new(SessionTransport::Ssu2, false));
    ctx.register_session(p_ssu2, tx_s).await;

    // Outbound send + inbound activity update lock-free counters without touching PeerProfiles.
    ctx.send_i2np_owned(&p_ntcp2, outbound(b"hello-ntcp2"), SendClass::Local)
        .await
        .expect("send over NTCP2");
    assert!(rx_n.try_recv().is_ok());
    ctx.note_session_activity(&p_ntcp2, 2, 2048);

    let mut pinned = std::collections::HashSet::new();
    pinned.insert(p_ssu2);
    let mut transit_counts = HashMap::new();
    transit_counts.insert(p_ntcp2, 3u32);

    let (cands, ntcp2_count) = ctx.session_reaper_candidates(&pinned, &transit_counts);
    assert_eq!(ntcp2_count, 1);
    assert_eq!(cands.len(), 2);

    let cn = cands.iter().find(|c| c.peer == p_ntcp2).expect("ntcp2 candidate");
    assert_eq!(cn.transport, SessionTransport::Ntcp2);
    assert!(cn.outbound);
    assert_eq!(cn.msg_count, 3);
    assert!(cn.bytes_total >= 2048);
    assert_eq!(cn.transit_tunnels, 3);
    assert!(!cn.is_pinned);

    let cs = cands.iter().find(|c| c.peer == p_ssu2).expect("ssu2 candidate");
    assert_eq!(cs.transport, SessionTransport::Ssu2);
    assert!(cs.is_pinned);

    // `close_ntcp2_session` removes NTCP2 (closing its channel so the task terminates cleanly)
    // and never touches an SSU2 session.
    assert!(!ctx.close_ntcp2_session(&p_ssu2));
    assert!(ctx.has_session(&p_ssu2).await);
    assert!(ctx.close_ntcp2_session(&p_ntcp2));
    assert!(!ctx.has_session(&p_ntcp2).await);
    assert!(
        rx_n.recv().await.is_none(),
        "closing NTCP2 route must drop its sender to trigger clean Termination"
    );

    // Congestion feedback getter/setter stays lock-free and independent of diagnostics.
    ctx.set_session_pool_congestion_pct(84);
    assert_eq!(ctx.session_pool_congestion_pct(), 84);
}

#[tokio::test]
async fn send_i2np_best_effort_bounds_stalled_peer_wait_to_control_timeout() {
    let ctx = make_context();
    let peer = [0x66u8; 32];
    let (tx, _rx) = tokio::sync::mpsc::channel::<I2npOutbound>(1);
    // Fill the single slot so any further send must wait on `tx.reserve()`.
    tx.try_send(I2npOutbound::Auto(i2p_i2np::msg::I2npMessage {
        msg_type: i2p_i2np::msg::I2npMessageType::DeliveryStatus,
        payload: vec![0u8; 12],
    }))
    .unwrap();
    ctx.register_session(peer, tx).await;

    let started = std::time::Instant::now();
    let res = ctx
        .send_i2np_best_effort(
            &peer,
            I2npOutbound::Auto(i2p_i2np::msg::I2npMessage {
                msg_type: i2p_i2np::msg::I2npMessageType::DeliveryStatus,
                payload: vec![1u8; 12],
            }),
        )
        .await;
    let elapsed = started.elapsed();
    assert!(res.is_err(), "stalled peer must time out best-effort send");
    assert!(
        elapsed < std::time::Duration::from_secs(3),
        "best-effort timeout must stay well below 10 s SESSION_SEND_TIMEOUT (got {elapsed:?})"
    );
}

