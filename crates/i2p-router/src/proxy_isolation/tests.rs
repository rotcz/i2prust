use super::*;

#[tokio::test]
async fn multiplexer_isolates_hosts_uses_spare_and_evicts_lru() {
    let registry = DestinationRegistry::new();
    let pools = TunnelPoolManager::default();
    let tunnels = TunnelManager::new();
    let cfg = TunnelPoolConfig::default();
    let mux = ProxyIdentityMultiplexer::new("http", registry.clone(), pools.clone(), tunnels, cfg, 2);

    mux.warm_spare().await;
    let snap0 = mux.snapshot().await;
    assert!(snap0.has_warm_spare);
    assert_eq!(snap0.active_identities, 0);

    let h1 = [0x11u8; 32];
    let h2 = [0x22u8; 32];
    let h3 = [0x33u8; 32];
    let out = [0x44u8; 32];

    let id1 = mux.resolve(ProxyIsolationKey::I2pDestination(h1)).await;
    let id1_again = mux.resolve(ProxyIsolationKey::I2pDestination(h1)).await;
    let id2 = mux.resolve(ProxyIsolationKey::I2pDestination(h2)).await;

    // The same host reuses its identity, while different hosts receive
    // distinct identities.
    assert!(Arc::ptr_eq(&id1.streaming, &id1_again.streaming));
    assert!(!Arc::ptr_eq(&id1.streaming, &id2.streaming));

    // Each isolated destination owns a 1-in and 1-out tunnel pool.
    let st = mux.state.lock().await;
    let hash1 = st.slots[&ProxyIsolationKey::I2pDestination(h1)].dest_hash;
    drop(st);
    let pool1 = pools.pool_of(&hash1).await.expect("pool for h1");
    let pcfg = pool1.config().await;
    assert_eq!(pcfg.inbound_count, Some(2));
    assert_eq!(pcfg.outbound_count, Some(2));
    assert_eq!(pcfg.reduce_quantity, Some(1));

    // Resolving a third key at a cap of two evicts the oldest idle slot,
    // which is h1.
    let id3 = mux.resolve(ProxyIsolationKey::I2pDestination(h3)).await;
    assert!(!Arc::ptr_eq(&id2.streaming, &id3.streaming));
    assert!(registry.get(&hash1).is_none(), "evicted identity removed from registry");

    // The outproxy receives its own dedicated contextual identity.
    let id_out = mux.resolve(ProxyIsolationKey::Outproxy(out)).await;
    assert!(!Arc::ptr_eq(&id3.streaming, &id_out.streaming));

    let snap = mux.snapshot().await;
    assert_eq!(snap.active_identities, 2);
    assert!(snap.total_evicted >= 2);
}
