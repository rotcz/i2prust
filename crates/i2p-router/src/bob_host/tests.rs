use super::*;
use std::time::Duration;

/// The BOB `option` parameters (`inbound.length`, `outbound.length`,
/// `inbound.quantity`, `outbound.quantity`) to propagate to the tunnel's
/// destination pool, both at creation and through `apply_tunnel_options`.
#[tokio::test]
async fn bob_tunnel_options_configure_destination_pool() {
    use i2p_core::identity::IdentityEx;
    let keys = i2p_crypto::keys::RouterKeys::generate();
    let (pk, sk) = keys.router_identity();
    let identity = IdentityEx::new_ed25519_x25519(&pk, &sk);
    let ctx = RouterContext::new(identity, keys, i2p_config::ConfigBuilder::default().build());
    let host = BobHost::new(
        DestinationRegistry::new(),
        ctx,
        NetDb::new(),
        TunnelManager::new(),
        TunnelPoolManager::default(),
        BobTunnelTable::default(),
        ListenerActivity::default(),
    );
    let mut opts = HashMap::new();
    opts.insert("inbound.length".to_string(), "2".to_string());
    opts.insert("outbound.length".to_string(), "3".to_string());
    opts.insert("inbound.quantity".to_string(), "0".to_string());
    opts.insert("outbound.quantity".to_string(), "4".to_string());

    let created = host
        .create_tunnel_with_options("bob-opts", None, &opts)
        .expect("BOB tunnel created");
    let hash = *created.destination.ident_hash();
    let pool = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Some(p) = host.pools.pool_of(&hash).await {
                break p;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("BOB destination pool registered");
    let cfg = pool.config().await;
    assert_eq!(cfg.inbound_length, Some(2));
    assert_eq!(cfg.outbound_length, Some(3));
    assert_eq!(cfg.inbound_count, Some(1), "quantity=0 must clamp to 1");
    assert_eq!(cfg.outbound_count, Some(4));

    // Updating the options after creation reaches the pool configuration as well.
    opts.insert("inbound.length".to_string(), "4".to_string());
    host.apply_tunnel_options(&hash, &opts);
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if pool.config().await.inbound_length == Some(4) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("updated BOB option applied to pool");
}

#[tokio::test]
async fn bob_host_resolve_destination_handles_hosted_netdb_and_missing() {
    use i2p_client::destination::DestinationContext;
    use i2p_client::DestinationResolve;
    use i2p_core::identity::IdentityEx;
    use i2p_core::ls2::{Lease2, NETDB_STORE_TYPE_STANDARD_LEASESET2};

    let keys = i2p_crypto::keys::RouterKeys::generate();
    let (pk, sk) = keys.router_identity();
    let identity = IdentityEx::new_ed25519_x25519(&pk, &sk);
    let ctx = RouterContext::new(identity, keys, i2p_config::ConfigBuilder::default().build());
    let host = BobHost::new(
        DestinationRegistry::new(),
        ctx,
        NetDb::new(),
        TunnelManager::new(),
        TunnelPoolManager::default(),
        BobTunnelTable::default(),
        ListenerActivity::default(),
    );

    // Locally hosted tunnel destination resolves immediately.
    let created = host
        .create_tunnel("bob-resolve", None)
        .expect("BOB tunnel created");
    let hosted_hash = *created.destination.ident_hash();
    match host.resolve_destination(&hosted_hash, None, false) {
        DestinationResolve::Found(id) => assert_eq!(id.ident_hash(), &hosted_hash),
        other => panic!("expected Found for hosted dest, got {other:?}"),
    }

    // Remote destination cached as LS2 in NetDB resolves to its full IdentityEx.
    let now = crate::dest::now_secs();
    let mut remote = DestinationContext::new(LocalDestination::generate());
    let remote_hash = *remote.ident_hash();
    assert!(remote.update_our_leases(&[Lease2::new([0x24u8; 32], 2, (now + 600) as u32)], now));
    let ls2_bytes = remote.publish_lease_set(now).unwrap().unwrap();
    host.netdb
        .try_store_leaseset(remote_hash, NETDB_STORE_TYPE_STANDARD_LEASESET2, ls2_bytes)
        .expect("LS2 stored in netdb");

    match host.resolve_destination(&remote_hash, None, false) {
        DestinationResolve::Found(id) => assert_eq!(id.ident_hash(), &remote_hash),
        other => panic!("expected Found for NetDB LS2, got {other:?}"),
    }

    // Unknown hash with network_lookup=false returns NotFound immediately.
    let unknown = [0xDDu8; 32];
    assert!(matches!(
        host.resolve_destination(&unknown, None, false),
        DestinationResolve::NotFound
    ));
}
