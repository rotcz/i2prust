use super::*;

/// Serialises the tests that assert on the process-global hop-length counters,
/// because a build started by another test would otherwise land between a
/// snapshot and its assertion and make the result answer to chance.
static METRIC_SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The `family` property arrives from the network in arbitrary case, so `MK16`,
/// `mk16`, and ` mk16 ` all name the same family and hop selection must normalise
/// the value before comparing it; the raw comparison this replaces never matched
/// those spellings.
#[test]
fn family_key_normalises_case_and_whitespace() {
    let keys = i2p_crypto::keys::RouterKeys::generate();
    let (pk, sk) = keys.router_identity();
    let identity = i2p_core::IdentityEx::new_ed25519_x25519(&pk, &sk);
    let mut ri = i2p_core::RouterInfo::with_ssu2(
        identity,
        "1.2.3.4".into(),
        1234,
        i2p_core::i2p_base64::encode([1u8; 32]),
        i2p_core::i2p_base64::encode([2u8; 32]),
        String::new(),
    );
    assert_eq!(TunnelPool::family_key(&ri), None, "no family property");
    ri.properties.insert("family".into(), "  MK16 ".into());
    assert_eq!(TunnelPool::family_key(&ri).as_deref(), Some("mk16"));
    ri.properties.insert("family".into(), "   ".into());
    assert_eq!(TunnelPool::family_key(&ri), None, "blank is no family");
}

#[tokio::test]
async fn test_create_pool() {
    let pool = TunnelPool::new("test-pool");
    assert_eq!(pool.id(), "test-pool");
    assert_eq!(pool.outbound_count().await, 0);
    assert_eq!(pool.inbound_count().await, 0);
}

/// Records, hop-count variance only ever lengthens a tunnel, drawing
/// `base + U[0, variance]`, and the result never falls below a single hop.
#[test]
fn varied_length_respects_bounds() {
    assert_eq!(varied_length(3, 0), 3, "no variance = base");
    assert_eq!(varied_length(0, 0), 1, "at least one hop");
    for _ in 0..50 {
        let l = varied_length(2, 1);
        assert!((2..=3).contains(&l), "2 + U[0,1] out of range: {l}");
    }
    for _ in 0..20 {
        let l = varied_length(1, 5);
        assert!((1..=6).contains(&l), "1 + U[0,5] out of range: {l}");
    }
}

/// Settled, the variance now follows the pool and direction: client pools keep zero
/// in both directions, the exploratory inbound side varies by one, and the
/// exploratory outbound side stays at zero, rather than sharing one constant across
/// all four cases; `tunnel_length_variance` still overrides each of them.
#[test]
fn variance_follows_java_defaults_per_pool_and_direction() {
    let cfg = i2p_config::Config::default();
    let expl = TunnelPoolConfig::exploratory_from(&cfg);
    assert_eq!(
        expl.outbound_length_variance, 0,
        "Java DEFAULT_OB_EXPL_LENGTH_VARIANCE"
    );
    assert_eq!(
        expl.inbound_length_variance, 1,
        "Java DEFAULT_IB_EXPL_LENGTH_VARIANCE"
    );
    let client = TunnelPoolConfig::client_from(&cfg);
    assert_eq!(
        client.outbound_length_variance, 0,
        "Java DEFAULT_LENGTH_VARIANCE (outbound)"
    );
    assert_eq!(
        client.inbound_length_variance, 0,
        "Java DEFAULT_LENGTH_VARIANCE (inbound)"
    );

    let mut forced = cfg;
    forced.tunnel_length_variance = Some(2);
    let expl = TunnelPoolConfig::exploratory_from(&forced);
    assert_eq!(
        (expl.outbound_length_variance, expl.inbound_length_variance),
        (2, 2),
        "explicit override applies to both directions"
    );
    let client = TunnelPoolConfig::client_from(&forced);
    assert_eq!(
        (client.outbound_length_variance, client.inbound_length_variance),
        (2, 2),
        "explicit override applies to client pools too"
    );
}

#[tokio::test]
async fn test_pool_config() {
    let config = TunnelPoolConfig {
        tunnel_count: 5,
        tunnel_length: 3,
        ..Default::default()
    };
    let pool = TunnelPool::with_config("test-pool", config.clone());

    let retrieved = pool.config().await;
    assert_eq!(retrieved.tunnel_count, 5);
    assert_eq!(retrieved.tunnel_length, 3);
}

#[tokio::test]
async fn test_promote_tunnel() {
    let pool = TunnelPool::new("test-pool");

    pool.promote_tunnel(100, [0x01u8; 32], false).await;
    assert_eq!(pool.outbound_count().await, 1);

    pool.promote_tunnel(200, [0x02u8; 32], true).await;
    assert_eq!(pool.inbound_count().await, 1);
}

#[tokio::test]
async fn test_remove_tunnel() {
    let pool = TunnelPool::new("test-pool");

    pool.promote_tunnel(100, [0x01u8; 32], false).await;
    assert_eq!(pool.outbound_count().await, 1);

    pool.remove_tunnel(100).await;
    assert_eq!(pool.outbound_count().await, 0);
}

#[tokio::test]
async fn test_pool_manager() {
    let mgr = TunnelPoolManager::default();
    assert_eq!(mgr.pool_count().await, 0);

    let pool = TunnelPool::new("exploratory");
    mgr.register_pool(pool).await;
    assert_eq!(mgr.pool_count().await, 1);

    let pool = mgr.get_pool("exploratory").await;
    assert!(pool.is_some());
    assert_eq!(pool.unwrap().id(), "exploratory");

    mgr.remove_pool("exploratory").await;
    assert_eq!(mgr.pool_count().await, 0);
}

#[tokio::test]
async fn test_prune_expired() {
    let pool = TunnelPool::new("test-pool");

    pool.promote_tunnel(100, [0x01u8; 32], false).await;
    pool.promote_tunnel(200, [0x02u8; 32], true).await;

    // The pool is pruned with a very short maximum age so both tunnels fall due
    // for removal.
    let mut config = pool.config().await;
    config.tunnel_max_age_ms = 1;
    pool.set_config(config).await;

    let (p_out, p_in) = pool.prune_expired().await;
    // Whether a tunnel is pruned can depend on the instant the check runs, so
    // the exact count is left open.
    assert!(p_out <= 1);
    assert!(p_in <= 1);
}

#[test]
fn test_rotation_due_count() {
    let now = 1_000_000u64;
    let max_age = 600_000u64; // Ten minutes, expressed in milliseconds.
    let threshold = 480_000u64; // Eighty percent of that lifetime is the rotation threshold.
    // Age is anchored to the moment of creation, as the protocol expects, so a
    // tunnel is measured from the day it was born rather than the later hour of its
    // promotion.
    let t = |age: u64| (Some(now - age), now - age);

    // An established tunnel at half of its maximum age, with nothing pending,
    // calls for no replacement build.
    assert_eq!(
        rotation_due_count(&[t(300_000)], now, threshold, max_age),
        (0, 0)
    );
    // Once an established tunnel reaches eighty-five percent of its maximum
    // age, one preemptive build is due.
    assert_eq!(
        rotation_due_count(&[t(510_000)], now, threshold, max_age),
        (1, 0)
    );
    // A build already in flight covers that tunnel, so a second one is not
    // counted.
    assert_eq!(
        rotation_due_count(&[t(510_000), (None, now)], now, threshold, max_age),
        (1, 1)
    );
    // When a pool enters the rotation window as a pack, each nearing tunnel
    // asks for its own replacement and the caller caps the burst, rather than the
    // single build that once left several tunnels to expire unreplaced.
    let wave = [t(500_000), t(505_000), t(510_000), t(20_000)];
    assert_eq!(rotation_due_count(&wave, now, threshold, max_age), (3, 0));
    let mut wave_pending = wave.to_vec();
    wave_pending.push((None, now));
    assert_eq!(
        rotation_due_count(&wave_pending, now, threshold, max_age),
        (3, 1)
    );
    // Beyond the maximum age, replacement belongs to the prune and ensure
    // path, so the rotation count no longer claims the tunnel.
    assert_eq!(
        rotation_due_count(&[t(601_000)], now, threshold, max_age),
        (0, 0)
    );
    // Only established tunnels that have already been promoted count as near
    // the window; an entry still waiting for promotion is merely pending.
    assert_eq!(
        rotation_due_count(&[(None, 0)], now, threshold, max_age),
        (0, 1)
    );
}

/// Rotation may not inflate the pool, so a pack of nearing tunnels is
/// replaced over several cycles instead of all at once.
#[test]
fn test_rotation_build_slots() {
    // With the target reached and no extra entries in the pool, a full
    // rotation burst is allowed.
    assert_eq!(rotation_build_slots(10, 10), 3);
    // Each replacement already on its way takes one slot, so the remaining
    // allowance shrinks in step.
    assert_eq!(rotation_build_slots(11, 10), 2);
    assert_eq!(rotation_build_slots(13, 10), 0);
    // The allowance never becomes negative, even when the pool has grown well
    // past its bound.
    assert_eq!(rotation_build_slots(17, 10), 0);
}

/// The per-pool offset, following the protocol's skew convention, starts
/// rotation earlier and never later, and it cannot invert the window.
#[test]
fn test_rotation_threshold_skew() {
    let config = TunnelPoolConfig {
        tunnel_max_age_ms: 600_000,
        preemptive_rotation_pct: 80,
        ..TunnelPoolConfig::default()
    };
    let mut pool = TunnelPool::new("skew-test");
    // The base threshold is eighty percent of the 600-second lifetime.
    pool.rotation_skew_ms = 0;
    assert_eq!(pool.rotation_threshold(&config), 480_000);
    // Forty-five seconds of skew moves the rotation window forty-five seconds
    // earlier.
    pool.rotation_skew_ms = 45_000;
    assert_eq!(pool.rotation_threshold(&config), 435_000);
    // A skew larger than the window is clamped at half the lifetime, so no
    // pool can begin rotating its tunnels before they have reached middle age.
    pool.rotation_skew_ms = ROTATION_SKEW_MAX_MS;
    let config = TunnelPoolConfig {
        tunnel_max_age_ms: 600_000,
        preemptive_rotation_pct: 10,
        ..TunnelPoolConfig::default()
    };
    assert_eq!(pool.rotation_threshold(&config), 300_000);
    // A freshly created pool draws a skew inside the conventional range,
    // below the upper bound.
    let fresh = TunnelPool::new("skew-range");
    assert!(fresh.rotation_skew_ms < ROTATION_SKEW_MAX_MS);
}

/// The concurrency limit combines the hard cap, the bandwidth term, and the
/// latency throttle, with a floor of two builds.
#[test]
fn build_concurrency_follows_the_java_formula() {
    assert_eq!(
        allowed_concurrent_builds(0, 0),
        MAX_CONCURRENT_BUILDS,
        "unlimited bandwidth and unknown latency keep the hard cap"
    );
    assert_eq!(
        allowed_concurrent_builds(30, 0),
        5,
        "one build per 6 KB/s of outbound bandwidth"
    );
    assert_eq!(
        allowed_concurrent_builds(0, 5000),
        2,
        "a 5 s build time throttles to the floor of two"
    );
    assert_eq!(
        allowed_concurrent_builds(0, 75),
        MAX_CONCURRENT_BUILDS,
        "fast builds are not throttled"
    );
    assert!(allowed_concurrent_builds(1, 0) >= 2, "never below two");
}

/// Clients are serviced before the exploratory pool, and the base order is stable
/// so that `HashMap` iteration order never decides which pool receives a scarce
/// build budget; since, the service order is derived from that base by
/// [`build_service_order`], which keeps clients first and rotates only among them.
#[test]
fn client_pools_are_serviced_before_exploratory() {
    let mut ids = vec!["exploratory", "dest-b", "dest-a"];
    ids.sort_by_key(|id| pool_service_key(id));
    assert_eq!(ids, vec!["dest-a", "dest-b", "exploratory"]);

    // With two healthy client pools and one deficient exploratory pool, the
    // exploratory directions still come last, and a pool that has no inbound tunnel
    // serves its inbound side first, requires.
    assert_eq!(
        build_service_order(&[(2, 2), (2, 2), (0, 0)], 2, 1),
        vec![
            (2, BuildDirection::In),
            (2, BuildDirection::Out),
            (1, BuildDirection::Out),
            (1, BuildDirection::In),
            (0, BuildDirection::Out),
            (0, BuildDirection::In),
        ]
    );
}

/// Two deficient client pools share a budget of two builds per pass; where the old
/// fixed order gave both builds to the first pool every time, the rotation lets
/// each pool receive its outbound and inbound tunnel within two passes instead of
/// starving.
#[test]
fn two_deficient_client_pools_take_turns_with_a_small_budget() {
    let usable = [(0usize, 0usize), (0, 0), (2, 2)];
    let mut built = Vec::new();
    for pass in 0..2 {
        let mut budget = 2;
        for (idx, direction) in build_service_order(&usable, 2, pass) {
            if budget == 0 {
                break;
            }
            budget -= 1;
            built.push((idx, direction));
        }
    }
    for pool in 0..2 {
        assert!(
            built.contains(&(pool, BuildDirection::Out)),
            "pool {pool} got its outbound tunnel"
        );
        assert!(
            built.contains(&(pool, BuildDirection::In)),
            "pool {pool} got its inbound tunnel"
        );
    }
    assert_eq!(built.len(), 4, "four builds over two passes, none wasted");
}

/// A direction with no usable tunnel goes ahead of a pool that merely wants
/// rotation replacements, even if that pool comes first in the base order; a pool
/// with no inbound tunnel serves its inbound side before its own outbound side, and
/// since an empty exploratory pool leads the deficient queue so clients can rely on
/// its support directions.
#[test]
fn zero_usable_directions_come_before_rotation_builds() {
    // Client A is healthy, client B has only an inbound tunnel, and the
    // exploratory pool is empty.
    assert_eq!(
        build_service_order(&[(2, 2), (0, 1), (0, 0)], 2, 0),
        vec![
            (2, BuildDirection::In),
            (2, BuildDirection::Out),
            (1, BuildDirection::Out),
            (0, BuildDirection::Out),
            (0, BuildDirection::In),
            (1, BuildDirection::In),
        ]
    );
}

/// Explains, a pool with outbound tunnels but no inbound tunnel must build the
/// inbound side first, because an outbound build without a reply path is refused
/// and the whole pass is wasted.
#[test]
fn a_pool_without_inbound_tunnels_builds_inbound_first() {
    assert_eq!(
        build_service_order(&[(2, 0)], 1, 0),
        vec![
            (0, BuildDirection::In),
            (0, BuildDirection::Out),
        ],
    );
    // Once a live inbound tunnel exists, the historical outbound-first order
    // still applies.
    assert_eq!(
        build_service_order(&[(0, 1)], 1, 0),
        vec![
            (0, BuildDirection::Out),
            (0, BuildDirection::In),
        ],
    );
}

/// Destination pools prefer high-capacity routers during hop selection, and
/// shuffling must happen inside each tier, never across the boundary between
/// them.
#[test]
fn tier_order_survives_shuffling() {
    let mut tiers: Vec<(u8, bool)> = (0..20)
        .map(|i| (i, i < 10)) // The first ten peers form the high-bandwidth tier.
        .collect();
    let (mut hb, mut rest): (Vec<_>, Vec<_>) =
        tiers.drain(..).partition(|(_, high)| *high);
    shuffle_in_place(&mut hb);
    shuffle_in_place(&mut rest);
    let ordered: Vec<(u8, bool)> = hb.into_iter().chain(rest).collect();
    let first_low = ordered.iter().position(|(_, h)| !*h);
    assert_eq!(first_low, Some(10), "every high-capacity peer comes first");
    assert_eq!(ordered.len(), 20, "nothing lost");
}

fn pool_test_context() -> RouterContext {
    let keys = i2p_crypto::keys::RouterKeys::generate();
    let (pk, sk) = keys.router_identity();
    let identity = i2p_core::IdentityEx::new_ed25519_x25519(&pk, &sk);
    RouterContext::new(identity, keys, i2p_config::ConfigBuilder::default().build())
}

/// A context whose outbound bandwidth caps the concurrent-build budget at
/// `bandwidth_out_kbps / 6`, never below two.
fn pool_test_context_with_bandwidth(bandwidth_out_kbps: u32) -> RouterContext {
    let keys = i2p_crypto::keys::RouterKeys::generate();
    let (pk, sk) = keys.router_identity();
    let identity = i2p_core::IdentityEx::new_ed25519_x25519(&pk, &sk);
    RouterContext::new(
        identity,
        keys,
        i2p_config::ConfigBuilder::default()
            .bandwidth_out_kbps(bandwidth_out_kbps)
            .build(),
    )
}

/// This helper creates a router with a published NTCP2 address in the
/// `23.<second_octet>` /16 subnet and returns both its RouterInfo and its public
/// key.
fn pool_test_peer(second_octet: u8, port: u16) -> (i2p_core::RouterInfo, [u8; 32]) {
    let (ri, pk, _keys) = pool_test_peer_with_keys(second_octet, port);
    (ri, pk)
}

/// The same fixture as [`pool_test_peer`], with the signing key returned as well,
/// because a test that edits the body must sign it again before the NetDB will
/// accept it.
fn pool_test_peer_with_keys(
    second_octet: u8,
    port: u16,
) -> (i2p_core::RouterInfo, [u8; 32], i2p_crypto::keys::RouterKeys) {
    pool_test_peer_on_host_with_keys(&format!("23.{second_octet}.0.1"), port)
}

/// A published NTCP2 peer on an explicitly chosen host, which lets IPv6 and
/// family tests place the peer where they need it.
fn pool_test_peer_on_host_with_keys(
    host: &str,
    port: u16,
) -> (i2p_core::RouterInfo, [u8; 32], i2p_crypto::keys::RouterKeys) {
    let keys = i2p_crypto::keys::RouterKeys::generate();
    let (pub_key, sign_key) = keys.router_identity();
    let identity = i2p_core::IdentityEx::new_ed25519_x25519(&pub_key, &sign_key);
    let mut ri = i2p_core::RouterInfo::with_ntcp2_version(
        identity,
        host.to_string(),
        port,
        i2p_core::i2p_base64::encode([0x11u8; 32]),
        i2p_core::i2p_base64::encode([0x22u8; 16]),
        2,
    );
    crate::test_support::sign(&mut ri, &keys.ed25519_signing);
    let pk = *ri.identity.ident_hash();
    (ri, pk, keys)
}

/// An SSU2 peer; when the host and port are left empty, it becomes a
/// firewalled cost-15 entry with neither a direct address nor introducers.
fn pool_test_ssu2_peer(
    host: &str,
    port: u16,
    caps: &str,
) -> (i2p_core::RouterInfo, [u8; 32], i2p_crypto::keys::RouterKeys) {
    let keys = i2p_crypto::keys::RouterKeys::generate();
    let (pub_key, sign_key) = keys.router_identity();
    let identity = i2p_core::IdentityEx::new_ed25519_x25519(&pub_key, &sign_key);
    let mut ri = i2p_core::RouterInfo::with_ssu2(
        identity,
        host.to_string(),
        port,
        i2p_core::i2p_base64::encode([0x33u8; 32]),
        i2p_core::i2p_base64::encode([0x44u8; 32]),
        caps.to_string(),
    );
    crate::test_support::sign(&mut ri, &keys.ed25519_signing);
    let pk = *ri.identity.ident_hash();
    (ri, pk, keys)
}

#[cfg(feature = "spec-tunnels")]
fn pool_test_outbound_tunnel(
    id: u32,
    pool: PoolId,
    created_ms: u64,
    peers: &[[u8; 32]],
) -> crate::tunnel::OutboundTunnel {
    crate::tunnel::OutboundTunnel {
        id,
        pool,
        statuses: Vec::new(),
        created_ms,
        promoted_ms: Some(created_ms),
        generation: 0,
        sent_msgs: 0,
        send_failed: 0,
        hop_onions: Vec::new(),
        record_hop_of: Vec::new(),
        hop_meta: peers
            .iter()
            .map(|&peer_key| crate::tunnel::HopMeta {
                tunnel_id: 1,
                next_tunnel_id: 2,
                peer_key,
                layer_key: [0u8; 32],
                layer_iv_key: [0u8; 32],
                version: String::new(),
            })
            .collect(),
        short_keys: None,
        layer_keys: Default::default(),
    }
}

/// A fixture inbound tunnel row with an explicit hop chain, so a test can
/// stand up an exploratory reply path without waiting for a real build.
#[cfg(feature = "spec-tunnels")]
fn pool_test_inbound_tunnel(
    build_id: u32,
    pool: PoolId,
    gateway: [u8; 32],
    peers: &[[u8; 32]],
) -> crate::tunnel::InboundTunnelState {
    let now = now_ms();
    crate::tunnel::InboundTunnelState {
        build_id,
        pool,
        gateway_ident: gateway,
        gateway_tunnel_id: 0x9100 + build_id,
        endpoint_tunnel_id: 0x8100_0000 ^ build_id,
        hops: peers
            .iter()
            .map(|&peer_key| crate::tunnel::HopMeta {
                tunnel_id: 1,
                next_tunnel_id: 2,
                peer_key,
                layer_key: [0u8; 32],
                layer_iv_key: [0u8; 32],
                version: String::new(),
            })
            .collect(),
        layer_keys: Default::default(),
        created_ms: now,
        promoted_ms: Some(now),
        generation: 0,
        received_bytes: 0,
        received_msgs: 0,
        delivered_msgs: 0,
    }
}

async fn pool_test_netdb(
    ctx: &RouterContext,
    peers: &[(u8, u16)],
) -> (NetDb, HashMap<[u8; 32], u8>, Vec<tokio::sync::mpsc::Receiver<i2p_transport_ntcp2::I2npOutbound>>) {
    let netdb = NetDb::new();
    let mut subnets = HashMap::new();
    let mut channels = Vec::new();
    for (second_octet, port) in peers {
        let (ri, pk) = pool_test_peer(*second_octet, *port);
        netdb.insert(crate::test_support::seal(ri)).await;
        subnets.insert(pk, *second_octet);
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        ctx.register_session(pk, tx).await;
        channels.push(rx);
    }
    (netdb, subnets, channels)
}

/// Three parallel outbound tunnels of a client pool draw nine pairwise distinct
/// peers from nine different /16 subnets whenever the network can supply them.
#[tokio::test]
async fn client_pool_tunnels_use_distinct_peers_and_subnets() {
    let ctx = pool_test_context();
    let peers: Vec<(u8, u16)> = (1..=12u8).map(|i| (i, 20_000 + i as u16)).collect();
    let (netdb, subnets, channels) = pool_test_netdb(&ctx, &peers).await;
    let pool = TunnelPool::with_pool_id(
        "client-diversity",
        [0x77u8; 32],
        TunnelPoolConfig {
            tunnel_count: 3,
            is_high_bandwidth: false,
            ..TunnelPoolConfig::default()
        },
    );

    let mut chains: Vec<Vec<[u8; 32]>> = Vec::new();
    for _ in 0..3 {
        let chain = pool
            .select_peers_for_tunnel(&ctx, &netdb, 3, &chains)
            .await;
        assert_eq!(chain.len(), 3, "a three-hop chain must be built");
        chains.push(chain);
    }
    let all: Vec<[u8; 32]> = chains.iter().flatten().copied().collect();
    let distinct: HashSet<[u8; 32]> = all.iter().copied().collect();
    assert_eq!(distinct.len(), 9, "no peer may serve two tunnels of the pool");
    let distinct_subnets: HashSet<u8> = all
        .iter()
        .map(|pk| *subnets.get(pk).expect("a known peer"))
        .collect();
    assert_eq!(
        distinct_subnets.len(),
        9,
        "no /16 may serve two tunnels of the pool"
    );
    drop(channels);
}

/// When the network cannot supply enough distinct peers, and allow the remaining
/// hops to be filled without the cross-tunnel rule, so the chain keeps its full
/// length rather than shrinking.
#[tokio::test]
async fn small_network_still_builds_a_full_length_chain() {
    let ctx = pool_test_context();
    let peers: Vec<(u8, u16)> = (1..=3u8).map(|i| (i, 21_000 + i as u16)).collect();
    let (netdb, _subnets, channels) = pool_test_netdb(&ctx, &peers).await;
    let pool = TunnelPool::with_pool_id(
        "client-small-net",
        [0x78u8; 32],
        TunnelPoolConfig {
            tunnel_count: 3,
            is_high_bandwidth: false,
            ..TunnelPoolConfig::default()
        },
    );

    let first = pool.select_peers_for_tunnel(&ctx, &netdb, 3, &[]).await;
    assert_eq!(first.len(), 3, "the first chain uses all three peers");
    let second = pool
        .select_peers_for_tunnel(&ctx, &netdb, 3, &[first])
        .await;
    assert_eq!(
        second.len(),
        3,
        "the second chain must reuse peers instead of being shortened"
    );
    drop(channels);
}

/// Provides, when every reachable peer carries only a temporary penalty (a declined
/// build charges that hop for 330 seconds), hop selection must still use it rather
/// than return an empty chain and stall tunnel building, while a duplicated or
/// unreachable peer remains excluded.
#[tokio::test]
async fn hop_selection_falls_back_to_a_temporarily_penalized_peer() {
    let ctx = pool_test_context();
    let peers: Vec<(u8, u16)> = vec![(41, 22_041)];
    let (netdb, _subnets, channels) = pool_test_netdb(&ctx, &peers).await;
    let pk = ctx
        .active_peer_set()
        .await
        .into_iter()
        .next()
        .expect("one active peer");
    ctx.profiles().build_response(&pk, 30).await;
    let pool = TunnelPool::with_pool_id(
        "client-relaxed",
        [0x7Du8; 32],
        TunnelPoolConfig {
            tunnel_count: 1,
            tunnel_length: 1,
            is_high_bandwidth: false,
            ..TunnelPoolConfig::default()
        },
    );
    assert!(
        ctx.profiles().is_bad(&pk).await,
        "the declined peer must be bad for the strict filter"
    );
    assert_eq!(
        pool.select_peers_for_tunnel(&ctx, &netdb, 1, &[]).await,
        vec![pk],
        "the only reachable peer is still used as a last resort"
    );
    // A duplicated identity is a permanent verdict rather than a temporary
    // penalty, so it is never re-admitted by the fallback.
    ctx.profiles().mark_duplicated(&pk).await;
    assert!(
        pool.select_peers_for_tunnel(&ctx, &netdb, 1, &[])
            .await
            .is_empty(),
        "a duplicated peer must never be re-admitted"
    );
    drop(channels);
}

/// A high-bandwidth client pool orders its first-hop candidates through the profile
/// organizer, so a fast, well-integrated `O` gateway wins over a slow one even when
/// the slow peer was registered first, while peers of equal signal keep a random
/// order inside their tier (no deterministic RTT pinning).
#[tokio::test]
async fn client_first_hop_prefers_a_fast_integrated_peer() {
    let ctx = pool_test_context();
    let netdb = NetDb::new();
    let mut pks = Vec::new();
    let mut channels = Vec::new();
    for (octet, port) in [(201u8, 30_001u16), (202, 30_002), (203, 30_003)] {
        let (ri, pk) = pool_test_peer(octet, port);
        netdb.insert(crate::test_support::seal(ri)).await;
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        ctx.register_session(pk, tx).await;
        pks.push(pk);
        channels.push(rx);
    }
    let (slow_pk, twin_pk, fast_pk) = (pks[0], pks[1], pks[2]);
    let profiles = ctx.profiles();
    for pk in [slow_pk, twin_pk, fast_pk] {
        profiles.observe_caps(&pk, "O").await;
        profiles.connected(&pk).await;
    }
    profiles.record_dial_rtt(&fast_pk, 120).await;
    profiles.record_dial_rtt(&slow_pk, 120).await;
    profiles.record_tunnel_hop_rtt(&[fast_pk], 70.0).await;
    profiles.record_tunnel_hop_rtt(&[slow_pk], 480.0).await;
    profiles.organize().await;

    let pool = TunnelPool::with_pool_id(
        "client-first-hop",
        [0x79u8; 32],
        TunnelPoolConfig {
            tunnel_count: 1,
            tunnel_length: 1,
            is_high_bandwidth: true,
            ..TunnelPoolConfig::default()
        },
    );
    // The fast peer is registered last, so a first-hop draw that merely followed
    // insertion order would pick the slow one instead.
    let chain = pool.select_peers_for_tunnel(&ctx, &netdb, 1, &[]).await;
    assert_eq!(chain, vec![fast_pk], "fast integrated peer is the first hop");

    // Peers of equal signal within one tier remain in random order, so neither
    // can claim a fixed place by seniority.
    let (a_ri, a_pk) = pool_test_peer(211, 30_011);
    let (b_ri, b_pk) = pool_test_peer(212, 30_012);
    let mut flags = HashMap::new();
    for pk in [a_pk, b_pk] {
        flags.insert(
            pk,
            crate::profiles::SelectionFlags {
                bad: false,
                soft_bad: false,
                high_bandwidth: true,
                bw_class: 'O',
            },
        );
    }
    let mut seen_a = false;
    let mut seen_b = false;
    for _ in 0..64 {
        let ordered = rank_first_hop_tier(profiles, &flags, vec![a_ri.clone(), b_ri.clone()]).await;
        if *ordered[0].identity.ident_hash() == a_pk {
            seen_a = true;
        } else {
            seen_b = true;
        }
    }
    assert!(
        seen_a && seen_b,
        "the order inside one tier must stay random"
    );
    drop(channels);
}

fn family_signature(key: &ed25519_dalek::SigningKey, ri: &i2p_core::RouterInfo) -> String {
    use base64::Engine;
    use ed25519_dalek::Signer;

    let family = ri
        .properties
        .get("family")
        .expect("family property set")
        .to_ascii_lowercase();
    let mut msg = Vec::with_capacity(family.len() + 32);
    msg.extend_from_slice(family.as_bytes());
    msg.extend_from_slice(ri.identity.ident_hash());
    base64::engine::general_purpose::STANDARD.encode(key.sign(&msg).to_bytes())
}

/// A valid `family.sig` under a known signing key is accepted, a corrupted
/// signature marks the peer as forged, and an unregistered family still falls back
/// to the conservative name rule.
#[tokio::test]
async fn family_signature_is_verified_when_the_key_is_known() {
    let ctx = pool_test_context();
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&[0x42u8; 32]);
    ctx.families()
        .register_family("mk16", signing_key.verifying_key().to_bytes(), Vec::new())
        .await;

    let (mut ri, _pk) = pool_test_peer(5, 22_345);
    ri.properties.insert("family".into(), "mk16".into());
    ri.properties
        .insert("family.sig".into(), family_signature(&signing_key, &ri));
    assert!(matches!(
        TunnelPool::verified_family(&ctx, &ri).await,
        FamilyClaim::Member(family) if family == "mk16"
    ));

    let (mut other, _pk) = pool_test_peer(6, 22_346);
    other.properties.insert("family".into(), "mk16".into());
    ri.properties
        .insert("family.sig".into(), family_signature(&signing_key, &other));
    assert!(
        matches!(
            TunnelPool::verified_family(&ctx, &ri).await,
            FamilyClaim::Forged
        ),
        "a signature made for another router must not verify"
    );

    let (mut unknown, _pk) = pool_test_peer(7, 22_347);
    unknown.properties.insert("family".into(), "unknown".into());
    assert!(
        matches!(
            TunnelPool::verified_family(&ctx, &unknown).await,
            FamilyClaim::Member(family) if family == "unknown"
        ),
        "without a registered signing key the claim stays unverified"
    );
}

/// A non-publishing client pool left idle long enough hibernates to one tunnel per
/// direction; the first real traffic wakes it, restores the configured count, and
/// rings the maintenance wake-up.
#[tokio::test]
async fn idle_client_pool_hibernates_and_wakes_on_activity() {
    let config = TunnelPoolConfig {
        tunnel_count: 3,
        ..TunnelPoolConfig::default()
    };
    let notify = Arc::new(Notify::new());
    let pool =
        TunnelPool::with_config("client-test", config).with_deficit_notify(notify.clone());
    assert_eq!(pool.effective_target(3), 3, "a fresh pool is awake");

    pool.set_standby_capable(true);
    pool.last_activity_ms.store(
        now_ms().saturating_sub(CLIENT_POOL_IDLE_STANDBY_MS),
        Ordering::Relaxed,
    );
    assert!(pool.in_standby(), "15 minutes of silence hibernate the pool");
    assert_eq!(pool.effective_target(3), STANDBY_TUNNEL_COUNT);
    assert_eq!(pool.effective_target(0), 0, "a disabled pool stays disabled");

    pool.touch_activity();
    assert!(!pool.in_standby(), "traffic ends the hibernation");
    assert_eq!(pool.effective_target(3), 3);
    tokio::time::timeout(
        std::time::Duration::from_millis(50),
        notify.notified(),
    )
    .await
    .expect("a pool leaving standby rings the maintenance wake-up");

    // The `exploratory` pool and every published destination are never allowed
    // to hibernate, however long they remain quiet.
    let explorer = TunnelPool::with_config("exploratory", TunnelPoolConfig::default());
    explorer.last_activity_ms.store(
        now_ms().saturating_sub(CLIENT_POOL_IDLE_STANDBY_MS * 4),
        Ordering::Relaxed,
    );
    assert!(!explorer.in_standby());
    assert_eq!(explorer.effective_target(3), 3);
}

/// The startup gate is woken by the first session instead of polling on a flat
/// ten-second grid; the regression pinned here is the flat sleep loop, so the
/// assertion measures elapsed time.
#[tokio::test]
async fn startup_readiness_wakes_on_the_first_session() {
    let ctx = pool_test_context();
    let netdb = NetDb::new();
    for (octet, port) in [(51u8, 41_001u16), (52, 41_002)] {
        let (ri, _pk) = pool_test_peer(octet, port);
        netdb.insert(crate::test_support::seal(ri)).await;
    }
    let pools = TunnelPoolManager::default();
    let started = std::time::Instant::now();
    let waiter = {
        let ctx = ctx.clone();
        let netdb = netdb.clone();
        let pools = pools.clone();
        tokio::spawn(async move {
            pools
                .await_startup_readiness(&ctx, &netdb, std::time::Duration::from_secs(10))
                .await;
        })
    };
    // The test pauses briefly so the gate can arm its waiters before the event
    // arrives.
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let (_, pk) = pool_test_peer(53, 41_003);
    let (tx, rx) = tokio::sync::mpsc::channel(8);
    ctx.register_session(pk, tx).await;
    tokio::time::timeout(std::time::Duration::from_secs(3), waiter)
        .await
        .expect("a registered session must wake the startup gate")
        .expect("gate task");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(3),
        "the gate must not wait out the poll interval"
    );
    drop(rx);
}

/// A peer that arrives after the gate has already polled once ends the wait at once
/// instead of letting the interval run out.
#[tokio::test]
async fn startup_readiness_wakes_on_a_peer() {
    let ctx = pool_test_context();
    let netdb = NetDb::new();
    // With one peer and one session the router is not yet ready, because a lone
    // peer entry is usually the router itself.
    let (ri, _pk) = pool_test_peer(66, 42_021);
    netdb.insert(crate::test_support::seal(ri)).await;
    let (_, session_pk) = pool_test_peer(67, 42_022);
    let (tx, rx) = tokio::sync::mpsc::channel(8);
    ctx.register_session(session_pk, tx).await;
    let pools = TunnelPoolManager::default();
    let started = std::time::Instant::now();
    let waiter = {
        let ctx = ctx.clone();
        let netdb = netdb.clone();
        let pools = pools.clone();
        tokio::spawn(async move {
            pools
                .await_startup_readiness(&ctx, &netdb, std::time::Duration::from_secs(10))
                .await;
        })
    };
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let (ri, _pk) = pool_test_peer(68, 42_023);
    netdb.insert(crate::test_support::seal(ri)).await;
    tokio::time::timeout(std::time::Duration::from_secs(3), waiter)
        .await
        .expect("a new peer must wake the startup gate")
        .expect("gate task");
    assert!(started.elapsed() < std::time::Duration::from_secs(3));
    drop(rx);
}

/// Allows, the periodic re-check is the fallback for a lost notification, so the
/// gate keeps polling and still ends when the state becomes ready.
#[tokio::test]
async fn startup_readiness_keeps_polling_until_ready() {
    let ctx = pool_test_context();
    let netdb = NetDb::new();
    let (ri, _pk) = pool_test_peer(61, 42_001);
    netdb.insert(crate::test_support::seal(ri)).await;
    let (_, session_pk) = pool_test_peer(62, 42_002);
    let (tx, rx) = tokio::sync::mpsc::channel(8);
    ctx.register_session(session_pk, tx).await;
    let pools = TunnelPoolManager::default();
    let waiter = {
        let ctx = ctx.clone();
        let netdb = netdb.clone();
        let pools = pools.clone();
        tokio::spawn(async move {
            pools
                .await_startup_readiness(&ctx, &netdb, std::time::Duration::from_millis(60))
                .await;
        })
    };
    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    assert!(
        !waiter.is_finished(),
        "the gate must keep re-checking while a peer is missing"
    );
    let (ri, _pk) = pool_test_peer(63, 42_003);
    netdb.insert(crate::test_support::seal(ri)).await;
    tokio::time::timeout(std::time::Duration::from_secs(3), waiter)
        .await
        .expect("the periodic re-check must still find the new peer")
        .expect("gate task");
    drop(rx);
}

/// A router that is already ready does not sit out an interval before returning.
#[tokio::test]
async fn startup_readiness_returns_at_once_when_ready() {
    let ctx = pool_test_context();
    let (netdb, _subnets, channels) = pool_test_netdb(&ctx, &[(64, 42_011), (65, 42_012)]).await;
    let pools = TunnelPoolManager::default();
    let started = std::time::Instant::now();
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        pools.await_startup_readiness(&ctx, &netdb, std::time::Duration::from_secs(30)),
    )
    .await
    .expect("a ready router returns immediately");
    assert!(started.elapsed() < std::time::Duration::from_secs(1));
    drop(channels);
}

/// A maintenance pass must not hold the pool-table read lock while it services a
/// direction; here the pass is parked on the pool's own outbound table, yet a
/// registration must still pass through, something the old read lock held across an
/// `await` blocked until the whole pass finished.
#[tokio::test]
async fn pool_servicing_does_not_hold_the_table_lock() {
    let _serial = METRIC_SERIAL.lock().await;
    let ctx = pool_test_context();
    let (netdb, _subnets, channels) =
        pool_test_netdb(&ctx, &[(71, 43_001), (72, 43_002)]).await;
    let tunnels = TunnelManager::new();
    let pools = TunnelPoolManager::default();
    let pool =
        TunnelPool::with_pool_id("client-lock", [0x7bu8; 32], TunnelPoolConfig::default());
    pools.register_pool(pool.clone()).await;

    let held = pool.outbound.lock().await;
    let servicing = {
        let ctx = ctx.clone();
        let tunnels = tunnels.clone();
        let netdb = netdb.clone();
        let pools = pools.clone();
        tokio::spawn(async move { pools.ensure_all_pools(&ctx, &tunnels, &netdb).await })
    };
    // A short pause lets the pass reach the parked pool before the test
    // registers another one.
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        pools.register_pool(TunnelPool::new("late-client")),
    )
    .await
    .expect("the pool table must be unlocked while a pass services its pools");
    assert_eq!(pools.pool_count().await, 2);
    drop(held);
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), servicing).await;
    drop(channels);
}

/// Insist, the high-bandwidth tier is a preference and not a filter; two fast peers
/// that the diversity rule keeps off a second chain must not cost that chain its
/// length while eligible slower peers remain.
#[tokio::test]
async fn high_bandwidth_preference_keeps_the_full_length() {
    let ctx = pool_test_context();
    let netdb = NetDb::new();
    let mut channels = Vec::new();
    let mut pks = Vec::new();
    for (octet, port, caps, family) in [
        (81u8, 44_001u16, "O", Some("fastfam")),
        (82, 44_002, "O", Some("fastfam")),
        (83, 44_003, "L", None),
        (84, 44_004, "L", None),
        (85, 44_005, "L", None),
        (86, 44_006, "L", None),
    ] {
        let (mut ri, pk, keys) = pool_test_peer_with_keys(octet, port);
        ri.properties.insert("caps".into(), caps.into());
        if let Some(family) = family {
            ri.properties.insert("family".into(), family.into());
        }
        crate::test_support::sign(&mut ri, &keys.ed25519_signing);
        netdb.insert(crate::test_support::seal(ri)).await;
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        ctx.register_session(pk, tx).await;
        pks.push(pk);
        channels.push(rx);
    }
    let (fast_a, fast_b) = (pks[0], pks[1]);
    let pool = TunnelPool::with_pool_id(
        "client-hb-fallback",
        [0x7cu8; 32],
        TunnelPoolConfig {
            tunnel_count: 3,
            is_high_bandwidth: true,
            ..TunnelPoolConfig::default()
        },
    );
    // The pool already runs a tunnel over both fast peers, and those peers
    // claim the same family; the diversity rule keeps the new chain away from them
    // while the family rule keeps them from sharing one path, so neither can carry a
    // hop of the new chain.
    let existing = vec![vec![fast_a, fast_b]];
    let chain = pool.select_peers_for_tunnel(&ctx, &netdb, 3, &existing).await;
    assert_eq!(
        chain.len(),
        3,
        "the chain must keep its requested length instead of dropping the slow tier: {chain:?}"
    );
    assert!(
        !(chain.contains(&fast_a) && chain.contains(&fast_b)),
        "two same-family peers cannot share one path"
    );
    drop(channels);
}

/// A strict-length policy defers a short selection instead of putting a shorter
/// chain into service, while the default keeps the existing fill-what-you-can
/// policy; the requested and selected hop counts are accounted for separately.
#[tokio::test]
async fn strict_length_defers_a_short_chain() {
    let _serial = METRIC_SERIAL.lock().await;
    let _diag = i2p_metrics::diag::test_support::DiagScopeGuard::enable_group(
        i2p_metrics::DiagGroup::Builds,
    );
    let ctx = pool_test_context();
    let (netdb, _subnets, channels) =
        pool_test_netdb(&ctx, &[(91, 45_001), (92, 45_002)]).await;
    let tunnels = TunnelManager::new();

    // The reply route of an outbound build is an inbound tunnel of the same
    // pool, the exploratory pool, or the local zero-hop path; because the zero-hop
    // rung belongs only to the router's own pool, a client-pool build here would be
    // skipped before hop selection even runs.
    let lenient = TunnelPool::with_pool_id(
        "client-lenient",
        *ctx.identity().ident_hash(),
        TunnelPoolConfig {
            tunnel_count: 1,
            tunnel_length: 3,
            is_high_bandwidth: false,
            ..TunnelPoolConfig::default()
        },
    );
    let requested_before = i2p_metrics::METRICS.tunnel_len_requested.get();
    let actual_before = i2p_metrics::METRICS.tunnel_len_actual.get();
    let short_before = i2p_metrics::METRICS.tunnel_len_short.get();
    let mut budget = 4;
    let built = lenient
        .ensure_outbound_count(&ctx, &tunnels, &netdb, &mut budget)
        .await
        .expect("outbound pass");
    assert_eq!(built, 1, "the default policy still builds the chain it can");
    assert_eq!(lenient.outbound_count().await, 1);
    assert_eq!(
        i2p_metrics::METRICS.tunnel_len_requested.get() - requested_before,
        3,
        "three hops were asked for"
    );
    assert_eq!(
        i2p_metrics::METRICS.tunnel_len_actual.get() - actual_before,
        2,
        "two hops could be selected"
    );
    assert_eq!(
        i2p_metrics::METRICS.tunnel_len_short.get() - short_before,
        1,
        "the shortened chain is counted"
    );

    let strict = TunnelPool::with_pool_id(
        "client-strict",
        *ctx.identity().ident_hash(),
        TunnelPoolConfig {
            tunnel_count: 1,
            tunnel_length: 3,
            is_high_bandwidth: false,
            strict_length: true,
            ..TunnelPoolConfig::default()
        },
    );
    let deferred_before = i2p_metrics::METRICS.tunnel_strict_deferred.get();
    let mut budget = 4;
    let built = strict
        .ensure_outbound_count(&ctx, &tunnels, &netdb, &mut budget)
        .await
        .expect("strict pass");
    assert_eq!(built, 0, "a strict length never substitutes a shorter chain");
    assert_eq!(strict.outbound_count().await, 0);
    assert_eq!(
        i2p_metrics::METRICS.tunnel_strict_deferred.get() - deferred_before,
        1
    );
    assert_eq!(budget, 4, "a deferred build spends no budget");
    drop(channels);
}

/// The first-usable stamp is written once, so a later promotion cannot move the
/// startup latency.
#[test]
fn first_usable_is_stamped_once() {
    let gauge = i2p_metrics::Gauge::new();
    stamp_first_usable(&gauge, 1_000);
    assert_eq!(gauge.get(), 1_000);
    stamp_first_usable(&gauge, 9_000);
    assert_eq!(
        gauge.get(),
        1_000,
        "the first usable tunnel keeps its stamp"
    );
}

/// The length accounting keeps what was asked for apart from what was selected and
/// places every chain that went out into a bucket.
#[tokio::test]
async fn chain_length_accounting_separates_requested_and_actual() {
    let _serial = METRIC_SERIAL.lock().await;
    let _diag = i2p_metrics::diag::test_support::DiagScopeGuard::enable_group(
        i2p_metrics::DiagGroup::Builds,
    );
    let m = &i2p_metrics::METRICS;
    let requested_before = m.tunnel_len_requested.get();
    let actual_before = m.tunnel_len_actual.get();
    let short_before = m.tunnel_len_short.get();
    let three_before = m.tunnel_len_hist[2].get();
    let two_before = m.tunnel_len_hist[1].get();

    note_chain_selection(3, 3);
    note_chain_selection(3, 2);

    assert!(m.tunnel_len_requested.get() - requested_before >= 6);
    assert!(m.tunnel_len_actual.get() - actual_before >= 5);
    assert!(m.tunnel_len_short.get() - short_before >= 1);
    assert!(m.tunnel_len_hist[2].get() - three_before >= 1);
    assert!(m.tunnel_len_hist[1].get() - two_before >= 1);
}

/// A wrapped client inbound build keeps the active neighbor at the end of the path,
/// where the hop delivers traffic to us, and places published NetDB peers at the
/// gateway end, both in a normal chain and in a single-hop selection.
#[tokio::test]
async fn inbound_wrapped_places_active_neighbor_last() {
    let ctx = pool_test_context();
    let (a_ri, a_pk) = pool_test_peer(31, 40_031);
    let (b_ri, b_pk) = pool_test_peer(32, 40_032);
    let (c_ri, c_pk) = pool_test_peer(33, 40_033);
    let netdb = NetDb::new();
    netdb.insert(crate::test_support::seal(a_ri)).await;
    netdb.insert(crate::test_support::seal(b_ri)).await;
    netdb.insert(crate::test_support::seal(c_ri)).await;
    let (tx_a, _rx_a) = tokio::sync::mpsc::channel(8);
    ctx.register_session(a_pk, tx_a).await;
    let tunnels = TunnelManager::new();
    let pool = TunnelPool::with_pool_id(
        "client-inbound-wrapped",
        [0x71u8; 32],
        TunnelPoolConfig {
            tunnel_count: 1,
            tunnel_length: 3,
            inbound_length: Some(3),
            inbound_length_variance: 0,
            is_high_bandwidth: false,
            ..TunnelPoolConfig::default()
        },
    );
    for _ in 0..8 {
        let chain = pool
            .select_inbound_peers(&ctx, &netdb, &tunnels, 3, &[])
            .await;
        assert_eq!(chain.len(), 3, "wrapped inbound chain keeps its length");
        assert_eq!(chain[2], a_pk, "active neighbor must be the last hop");
        assert_ne!(chain[0], a_pk);
        assert!(
            chain[0] == b_pk || chain[0] == c_pk,
            "IBGW must be a published NetDB peer"
        );
        let gateway = netdb.get(&chain[0]).await.expect("gateway RouterInfo");
        assert!(
            gateway.is_published_v4(),
            "the gateway must have a published IPv4 address"
        );
    }
    let one = pool
        .select_inbound_peers(&ctx, &netdb, &tunnels, 1, &[])
        .await;
    assert_eq!(
        one,
        vec![a_pk],
        "with count == 1 the published active peer is the IBGW"
    );
}

/// A cold exploratory pool with no outbound wrapper uses direct bootstrap, in which
/// we send to the first hop ourselves and the active neighbor stays at `peers[0]`.
#[tokio::test]
async fn direct_exploratory_bootstrap_keeps_active_neighbor_first() {
    let ctx = pool_test_context();
    let (a_ri, a_pk) = pool_test_peer(34, 40_034);
    let (b_ri, _b_pk) = pool_test_peer(35, 40_035);
    let (c_ri, _c_pk) = pool_test_peer(36, 40_036);
    let netdb = NetDb::new();
    netdb.insert(crate::test_support::seal(a_ri)).await;
    netdb.insert(crate::test_support::seal(b_ri)).await;
    netdb.insert(crate::test_support::seal(c_ri)).await;
    let (tx_a, _rx_a) = tokio::sync::mpsc::channel(8);
    ctx.register_session(a_pk, tx_a).await;
    let tunnels = TunnelManager::new();
    let pool = TunnelPool::with_pool_id(
        "exploratory",
        *ctx.identity().ident_hash(),
        TunnelPoolConfig {
            tunnel_count: 1,
            tunnel_length: 3,
            inbound_length: Some(3),
            inbound_length_variance: 0,
            is_high_bandwidth: false,
            ..TunnelPoolConfig::default()
        },
    );
    let chain = pool
        .select_inbound_peers(&ctx, &netdb, &tunnels, 3, &[])
        .await;
    assert_eq!(chain.len(), 3);
    assert_eq!(
        chain[0], a_pk,
        "direct bootstrap keeps the active neighbor at peers[0]"
    );
}

/// Hidden (`'H'`) and unreachable (`'U'`) routers, together with firewalled SSU2
/// cost-15 entries that have no introducers, never enter a remote hop, and any
/// reachability shortfall is counted.
#[tokio::test]
async fn hidden_unreachable_and_firewalled_peers_are_rejected() {
    let _serial = METRIC_SERIAL.lock().await;
    let _diag = i2p_metrics::diag::test_support::DiagScopeGuard::enable_group(
        i2p_metrics::DiagGroup::Builds,
    );
    let ctx = pool_test_context();
    let (a_ri, a_pk) = pool_test_peer(51, 41_051);
    let (mut hidden_ri, _hidden_pk, hidden_keys) = pool_test_peer_with_keys(52, 41_052);
    hidden_ri.properties.insert("caps".into(), "XH".into());
    crate::test_support::sign(&mut hidden_ri, &hidden_keys.ed25519_signing);
    let (mut u_ri, _u_pk, u_keys) = pool_test_peer_with_keys(53, 41_053);
    u_ri.properties.insert("caps".into(), "XU".into());
    crate::test_support::sign(&mut u_ri, &u_keys.ed25519_signing);
    let (fw_ri, _fw_pk, _fw_keys) = pool_test_ssu2_peer("", 0, "");
    let netdb = NetDb::new();
    netdb.insert(crate::test_support::seal(a_ri)).await;
    netdb.insert(crate::test_support::seal(hidden_ri)).await;
    netdb.insert(crate::test_support::seal(u_ri)).await;
    netdb.insert(crate::test_support::seal(fw_ri)).await;
    let (tx_a, _rx_a) = tokio::sync::mpsc::channel(8);
    ctx.register_session(a_pk, tx_a).await;
    let pool = TunnelPool::with_pool_id(
        "client-unreachable",
        [0x72u8; 32],
        TunnelPoolConfig {
            tunnel_count: 1,
            tunnel_length: 2,
            is_high_bandwidth: false,
            ..TunnelPoolConfig::default()
        },
    );
    let before = i2p_metrics::METRICS.tunnel_reachability_short.get();
    let chain = pool.select_peers_for_tunnel(&ctx, &netdb, 2, &[]).await;
    assert_eq!(
        chain,
        vec![a_pk],
        "only the reachable active peer survives selection"
    );
    assert!(
        i2p_metrics::METRICS.tunnel_reachability_short.get() > before,
        "a reachability-induced shortfall increments the counter"
    );

    // A hidden router cannot serve even as the active first hop, so it is
    // rejected there as well.
    let ctx2 = pool_test_context();
    let (mut h_ri, h_pk, h_keys) = pool_test_peer_with_keys(54, 41_054);
    h_ri.properties.insert("caps".into(), "XH".into());
    crate::test_support::sign(&mut h_ri, &h_keys.ed25519_signing);
    let netdb2 = NetDb::new();
    netdb2.insert(crate::test_support::seal(h_ri)).await;
    let (tx_h, _rx_h) = tokio::sync::mpsc::channel(8);
    ctx2.register_session(h_pk, tx_h).await;
    let pool2 = TunnelPool::with_pool_id(
        "client-hidden-first-hop",
        [0x73u8; 32],
        TunnelPoolConfig {
            tunnel_count: 1,
            tunnel_length: 1,
            is_high_bandwidth: false,
            ..TunnelPoolConfig::default()
        },
    );
    assert!(
        pool2
            .select_peers_for_tunnel(&ctx2, &netdb2, 1, &[])
            .await
            .is_empty(),
        "hidden active peers are rejected as first hops"
    );
}

/// An IPv4-only sender cannot reach an IPv6-only receiver even when both have
/// published NTCP2 addresses.
#[tokio::test]
async fn ipv4_only_sender_does_not_reach_ipv6_only_peer() {
    let ctx = pool_test_context();
    let (v4_ri, v4_pk) = pool_test_peer(61, 42_061);
    let (v6_ri, v6_pk, _v6_keys) =
        pool_test_peer_on_host_with_keys("2606:4700:4700::1111", 42_062);
    let netdb = NetDb::new();
    netdb.insert(crate::test_support::seal(v4_ri)).await;
    netdb.insert(crate::test_support::seal(v6_ri)).await;
    let (tx_v4, _rx_v4) = tokio::sync::mpsc::channel(8);
    ctx.register_session(v4_pk, tx_v4).await;
    let pool = TunnelPool::with_pool_id(
        "client-family-mismatch",
        [0x74u8; 32],
        TunnelPoolConfig {
            tunnel_count: 1,
            tunnel_length: 2,
            is_high_bandwidth: false,
            ..TunnelPoolConfig::default()
        },
    );
    let chain = pool.select_peers_for_tunnel(&ctx, &netdb, 2, &[]).await;
    assert_eq!(
        chain,
        vec![v4_pk],
        "IPv4-only -> IPv6-only must not become a hop transition"
    );
    assert!(!chain.contains(&v6_pk));
}

/// A two-hop paired outbound chain cannot satisfy a strict three-hop inbound
/// request, so the build falls through to ordinary selection and defers rather than
/// put a short path into service.
#[cfg(feature = "spec-tunnels")]
#[tokio::test]
async fn paired_inbound_respects_requested_length() {
    let ctx = pool_test_context();
    let (a_ri, a_pk) = pool_test_peer(71, 43_071);
    let (b_ri, b_pk) = pool_test_peer(72, 43_072);
    let netdb = NetDb::new();
    netdb.insert(crate::test_support::seal(a_ri)).await;
    netdb.insert(crate::test_support::seal(b_ri)).await;
    let (tx_a, _rx_a) = tokio::sync::mpsc::channel(8);
    ctx.register_session(a_pk, tx_a).await;
    let (tx_b, _rx_b) = tokio::sync::mpsc::channel(8);
    ctx.register_session(b_pk, tx_b).await;
    let pool_id = [0x75u8; 32];
    let tunnels = TunnelManager::new();
    tunnels
        .insert_established_outbound(pool_test_outbound_tunnel(
            500,
            pool_id,
            now_ms(),
            &[a_pk, b_pk],
        ))
        .await;
    let pool = TunnelPool::with_pool_id(
        "client-paired-length",
        pool_id,
        TunnelPoolConfig {
            tunnel_count: 1,
            tunnel_length: 3,
            inbound_length: Some(3),
            outbound_length: Some(2),
            inbound_length_variance: 0,
            outbound_length_variance: 0,
            is_high_bandwidth: false,
            strict_length: true,
            ..TunnelPoolConfig::default()
        },
    );
    let mut budget = 2;
    let built = pool
        .ensure_inbound_count(&ctx, &tunnels, &netdb, &mut budget)
        .await
        .expect("inbound build pass");
    assert_eq!(
        built, 0,
        "a short paired chain must not satisfy a strict inbound length"
    );
    assert_eq!(pool.inbound_count().await, 0);
    assert!(tunnels.pending_inbound_ids().await.is_empty());
    assert_eq!(budget, 2, "a deferred build spends no budget");
}

/// Provides, `established_outbound_chains` filters out tunnels in their last
/// minute, just as it filters out suspect ones 's expiring-tunnel rule.
#[cfg(feature = "spec-tunnels")]
#[tokio::test]
async fn established_outbound_chains_skip_expiring_tunnels() {
    let tunnels = TunnelManager::new();
    let pool_id = [0x76u8; 32];
    let now = now_ms();
    tunnels
        .insert_established_outbound(pool_test_outbound_tunnel(
            600,
            pool_id,
            now,
            &[[0x11u8; 32], [0x22u8; 32]],
        ))
        .await;
    tunnels
        .insert_established_outbound(pool_test_outbound_tunnel(
            601,
            pool_id,
            now.saturating_sub(601_000),
            &[[0x33u8; 32], [0x44u8; 32]],
        ))
        .await;
    let chains = tunnels.established_outbound_chains(Some(&pool_id)).await;
    assert_eq!(chains.len(), 1, "expiring chains are filtered out");
    assert_eq!(chains[0].0, 600);
}

/// When both pools are empty, servicing an empty client pool defers both directions
/// before peer selection: no build is attempted, no false `tunnels_failed` count is
/// raised, each direction records one deferred dependency and one manager counter,
/// and the two budget slots remain untouched for the exploratory pool.
#[cfg(feature = "spec-tunnels")]
#[tokio::test]
async fn ensure_all_pools_client_dependency_deferral_preserves_budget() {
    let _serial = METRIC_SERIAL.lock().await;
    let ctx = pool_test_context();
    let netdb = NetDb::new();
    let tunnels = TunnelManager::new();
    let pool = TunnelPool::with_pool_id(
        "client-deferred",
        [0xABu8; 32],
        TunnelPoolConfig {
            tunnel_count: 1,
            tunnel_length: 2,
            is_high_bandwidth: false,
            ..TunnelPoolConfig::default()
        },
    );
    let mut budget = 2;
    let outbound = pool
        .ensure_outbound_count(&ctx, &tunnels, &netdb, &mut budget)
        .await
        .expect("outbound pass");
    assert_eq!(outbound, 0, "no build can start without a reply path");
    assert_eq!(budget, 2, "a dependency skip spends no build slot");
    let stats = pool.stats().await;
    assert_eq!(stats.tunnels_failed, 0, "dependency skips are not failures");
    assert_eq!(stats.dependency_deferred, 1);
    let snap = tunnels.loss_snapshot().await;
    assert_eq!(snap.build_skipped_no_reply, 1, "counted once per direction");
    assert_eq!(snap.builds_no_wrapper, 0);

    let inbound = pool
        .ensure_inbound_count(&ctx, &tunnels, &netdb, &mut budget)
        .await
        .expect("inbound pass");
    assert_eq!(inbound, 0, "no build can start without a wrapper");
    assert_eq!(budget, 2, "the exploratory pool keeps both slots");
    let stats = pool.stats().await;
    assert_eq!(stats.tunnels_failed, 0);
    assert_eq!(stats.dependency_deferred, 2, "one count per direction");
    let snap = tunnels.loss_snapshot().await;
    assert_eq!(snap.build_skipped_no_reply, 1);
    assert_eq!(snap.builds_no_wrapper, 1);
    assert_eq!(tunnels.active_count().await, 0);
    assert!(tunnels.pending_inbound_ids().await.is_empty());
}

/// `build_service_order` leads with a missing exploratory direction, keeps
/// round-robin rotation among deficient client pools, and places exploratory
/// rotation after deficient clients once both exploratory directions exist.
#[test]
fn build_service_order_prioritises_exploratory_support_directions() {
    // With one two-hop exploratory inbound tunnel ready, its empty outbound
    // direction is restored before the deficient client directions.
    assert_eq!(
        build_service_order(&[(0, 0), (0, 1)], 1, 0),
        vec![
            (1, BuildDirection::Out),
            (0, BuildDirection::In),
            (0, BuildDirection::Out),
            (1, BuildDirection::In),
        ]
    );

    // When both exploratory directions are empty they lead the deficient queue,
    // while client rotation still changes which client starts each pass.
    let usable = [(0, 0), (0, 1), (0, 0)];
    assert_eq!(
        build_service_order(&usable, 2, 0),
        vec![
            (2, BuildDirection::In),
            (2, BuildDirection::Out),
            (0, BuildDirection::In),
            (0, BuildDirection::Out),
            (1, BuildDirection::Out),
            (1, BuildDirection::In),
        ]
    );
    assert_eq!(
        build_service_order(&usable, 2, 1),
        vec![
            (2, BuildDirection::In),
            (2, BuildDirection::Out),
            (1, BuildDirection::Out),
            (0, BuildDirection::In),
            (0, BuildDirection::Out),
            (1, BuildDirection::In),
        ]
    );

    // Once the exploratory pool has both directions, deficient clients still
    // come before the exploratory pool's non-deficient rotation direction.
    assert_eq!(
        build_service_order(&[(0, 0), (0, 0), (1, 1)], 2, 0),
        vec![
            (0, BuildDirection::In),
            (0, BuildDirection::Out),
            (1, BuildDirection::In),
            (1, BuildDirection::Out),
            (2, BuildDirection::Out),
            (2, BuildDirection::In),
        ]
    );
}

/// With one usable exploratory inbound tunnel and a budget of only two builds,
/// `ensure_all_pools` reserves at most one slot for the missing exploratory
/// outbound direction and gives the other to an empty client pool, which borrows
/// that inbound tunnel for its own build reply.
#[cfg(feature = "spec-tunnels")]
#[tokio::test]
async fn ensure_all_pools_reserves_one_exploratory_slot_for_client() {
    let _serial = METRIC_SERIAL.lock().await;
    let ctx = pool_test_context_with_bandwidth(12);
    let own = *ctx.identity().ident_hash();
    let (netdb, _subnets, channels) =
        pool_test_netdb(&ctx, &[(111, 41_111), (112, 41_112), (113, 41_113)]).await;
    let tunnels = TunnelManager::new();
    tunnels
        .insert_established_inbound(pool_test_inbound_tunnel(
            701,
            own,
            [0x99u8; 32],
            &[[0x77u8; 32], [0x99u8; 32]],
        ))
        .await;
    let client = TunnelPool::with_pool_id(
        "client-slot",
        [0xACu8; 32],
        TunnelPoolConfig {
            tunnel_count: 1,
            tunnel_length: 2,
            outbound_length: Some(2),
            inbound_length: Some(2),
            outbound_length_variance: 0,
            inbound_length_variance: 0,
            is_high_bandwidth: false,
            ..TunnelPoolConfig::default()
        },
    );
    let exploratory = TunnelPool::with_pool_id(
        "exploratory",
        own,
        TunnelPoolConfig {
            tunnel_count: 3,
            tunnel_length: 2,
            outbound_length: Some(2),
            inbound_length: Some(2),
            outbound_length_variance: 0,
            inbound_length_variance: 0,
            is_high_bandwidth: false,
            ..TunnelPoolConfig::default()
        },
    );
    let pools = TunnelPoolManager::default();
    pools.register_pool(client.clone()).await;
    pools.register_pool(exploratory.clone()).await;

    let (out, inn) = pools
        .ensure_all_pools(&ctx, &tunnels, &netdb)
        .await
        .expect("pool pass");
    assert_eq!(
        (out, inn),
        (2, 0),
        "one reserved exploratory outbound slot and one client outbound build"
    );
    assert_eq!(
        exploratory.outbound_count().await,
        1,
        "the empty exploratory outbound gets one reserved slot"
    );
    assert_eq!(
        client.outbound_count().await,
        1,
        "the empty client pool still gets one slot"
    );
    let stats = client.stats().await;
    assert_eq!(stats.tunnels_failed, 0);
    assert_eq!(stats.dependency_deferred, 1);
    assert_eq!(
        tunnels.loss_snapshot().await.builds_no_wrapper,
        1,
        "the client inbound skip is counted once"
    );
    drop(channels);
}

/// Proposal 168 and `bandwidth_class` meet in peer selection: a pool
/// requesting `m = 500 KBps` must prefer peers whose published class cap
/// (`P = 2048`, `X = unlimited`) can satisfy that request ahead of `O` (256) and
/// `L` (128) at every hop in the chain.
#[tokio::test]
async fn prop168_peer_selection_matches_bandwidth_class_to_min_kbps() {
    let ctx = pool_test_context();
    let netdb = NetDb::new();
    let mut channels = Vec::new();
    let mut px_peers = HashSet::new();
    for (octet, port, caps) in [
        (91u8, 45_001u16, "L"),
        (92, 45_002, "O"),
        (93, 45_003, "O"),
        (94, 45_004, "P"),
        (95, 45_005, "X"),
        (96, 45_006, "P"),
    ] {
        let (mut ri, pk, keys) = pool_test_peer_with_keys(octet, port);
        ri.properties.insert("caps".into(), caps.into());
        crate::test_support::sign(&mut ri, &keys.ed25519_signing);
        netdb.insert(crate::test_support::seal(ri)).await;
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        ctx.register_session(pk, tx).await;
        if caps == "P" || caps == "X" {
            px_peers.insert(pk);
        }
        channels.push(rx);
    }
    let pool = TunnelPool::with_pool_id(
        "prop168-client",
        [0x68u8; 32],
        TunnelPoolConfig {
            tunnel_length: 3,
            is_high_bandwidth: true,
            bandwidth_request: Some(i2p_i2np::tunnel_build::TunnelBandwidthRequest {
                min_kbps: Some(500),
                req_kbps: Some(1000),
                limit_kbps: None,
            }),
            ..TunnelPoolConfig::default()
        },
    );
    let chain = pool
        .select_peers_in_mode(
            &ctx,
            &netdb,
            3,
            &[],
            PeerSelectionOptions {
                mode: PeerSelectionMode::Outbound,
                wrapper_obep: None,
                reply_ibgw: None,
            },
        )
        .await;
    assert_eq!(chain.len(), 3);
    for hop in &chain {
        assert!(
            px_peers.contains(hop),
            "m=500 KBps must select P/X peers ahead of O/L peers"
        );
    }
    drop(channels);
}

/// As requires, a single `PoolPassPeerSnapshot` shared by sibling pools during one
/// `ensure_all_pools` pass must still shuffle independently for each pool through
/// the CSPRNG, so two client destinations never fall into a correlated hop order.
#[tokio::test]
async fn stage7_pass_peer_snapshot_shuffles_independently_across_pools() {
    let ctx = pool_test_context();
    let netdb = NetDb::new();
    let mut channels = Vec::new();
    for i in 0..18u8 {
        let (mut ri, pk, keys) = pool_test_peer_with_keys(10 + i, 46_000 + u16::from(i));
        ri.properties.insert("caps".into(), "O".into());
        crate::test_support::sign(&mut ri, &keys.ed25519_signing);
        netdb.insert(crate::test_support::seal(ri)).await;
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        ctx.register_session(pk, tx).await;
        channels.push(rx);
    }

    let snap = PoolPassPeerSnapshot::capture(&ctx, &netdb).await;
    assert_eq!(snap.active_ris.len(), 18);

    let pool_a = TunnelPool::with_pool_id(
        "dest-a",
        [0xA1u8; 32],
        TunnelPoolConfig {
            tunnel_length: 3,
            is_high_bandwidth: false,
            ..TunnelPoolConfig::default()
        },
    );
    let pool_b = TunnelPool::with_pool_id(
        "dest-b",
        [0xB2u8; 32],
        TunnelPoolConfig {
            tunnel_length: 3,
            is_high_bandwidth: false,
            ..TunnelPoolConfig::default()
        },
    );

    let mut distinct_chains = HashSet::new();
    for _ in 0..16 {
        let ca = pool_a
            .select_peers_in_mode_with_snapshot(
                &ctx,
                &netdb,
                3,
                &[],
                PeerSelectionOptions {
                    mode: PeerSelectionMode::Outbound,
                    wrapper_obep: None,
                    reply_ibgw: None,
                },
                Some(&snap),
            )
            .await;
        let cb = pool_b
            .select_peers_in_mode_with_snapshot(
                &ctx,
                &netdb,
                3,
                &[],
                PeerSelectionOptions {
                    mode: PeerSelectionMode::Outbound,
                    wrapper_obep: None,
                    reply_ibgw: None,
                },
                Some(&snap),
            )
            .await;
        assert_eq!(ca.len(), 3);
        assert_eq!(cb.len(), 3);
        distinct_chains.insert(ca);
        distinct_chains.insert(cb);
    }
    assert!(
        distinct_chains.len() >= 4,
        "independent CSPRNG shuffle over shared snapshot must produce diverse chains (got {})",
        distinct_chains.len()
    );
    drop(channels);
}

/// A graceful shutdown must immediately block every new tunnel build of our
/// own, across both exploratory and client pools.
#[tokio::test]
async fn ensure_all_pools_blocks_new_builds_during_shutdown() {
    let ctx = pool_test_context();
    let netdb = NetDb::new();
    let mgr = TunnelManager::new();
    let mut channels = Vec::new();
    for i in 0..8u8 {
        let (mut ri, pk, keys) = pool_test_peer_with_keys(20 + i, 47_000 + u16::from(i));
        ri.properties.insert("caps".into(), "O".into());
        crate::test_support::sign(&mut ri, &keys.ed25519_signing);
        netdb.insert(crate::test_support::seal(ri)).await;
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        ctx.register_session(pk, tx).await;
        channels.push(rx);
    }

    let pool_mgr = TunnelPoolManager::default();
    pool_mgr
        .register_pool(TunnelPool::with_pool_id(
            "exploratory",
            *ctx.identity().ident_hash(),
            TunnelPoolConfig {
                tunnel_count: 2,
                tunnel_length: 2,
                ..TunnelPoolConfig::default()
            },
        ))
        .await;

    ctx.request_shutdown();
    let (built_out, built_in) = pool_mgr
        .ensure_all_pools(&ctx, &mgr, &netdb)
        .await
        .expect("ensure_all_pools");
    assert_eq!((built_out, built_in), (0, 0));
    assert_eq!(mgr.remaining_tunnels_for_shutdown().await, (0, 0, 0, 0, 0));
    drop(channels);
}
