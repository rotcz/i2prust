use super::*;
use i2p_core::router_info::{Address, Transport};
use std::collections::HashMap;

fn make_ri(pk_byte: u8, caps: &str) -> RouterInfo {
    // A deterministic destination, chosen so that the finished body can be signed:
    // the NetDB only accepts sealed RouterInfos.
    let identity = crate::test_support::destination(pk_byte).identity;
    let mut options = HashMap::new();
    options.insert("host".into(), "127.0.0.1".into());
    options.insert("port".into(), "1234".into());
    options.insert("s".into(), "test".into());
    options.insert("v".into(), "4".into());
    let address = Address {
        cost: 1,
        date: 1000,
        transport: Transport::NTCP2,
        options,
    };
    let mut properties = HashMap::new();
    properties.insert("caps".into(), caps.into());
    // Eligibility requires a modern version, the published
    // `NETDB_MIN_FLOODFILL_VERSION` being 0.9.59.
    properties.insert("router.version".into(), "0.9.68".into());
    properties.insert("netId".into(), "2".into());
    RouterInfo {
        identity,
        timestamp: 1000,
        addresses: vec![address],
        properties,
        signature: vec![],
        raw_canonical: None,
    }
}

fn seal(ri: RouterInfo, pk_byte: u8) -> VerifiedRouterInfo {
    crate::test_support::seal(ri, &crate::test_support::destination(pk_byte))
        .verify_seal()
        .expect("fixture signature verifies")
}

#[tokio::test]
async fn test_floodfill_detection() {
    let ff = make_ri(0x01, "LfB");
    assert!(is_floodfill_router(&ff));
    assert!(is_floodfill_lookup_capable(&ff));

    let normal = make_ri(0x02, "B");
    assert!(!is_floodfill_router(&normal));
    assert!(!is_floodfill_lookup_capable(&normal));
}

#[tokio::test]
async fn test_floodfill_db_store_and_get() {
    let netdb = NetDb::new();
    let ffdb = FloodfillDb::new(netdb.clone());
    let ri = make_ri(0x03, "LfB");
    let hash = *ri.identity.ident_hash();

    ffdb.store(seal(ri.clone(), 0x03)).await;
    let got = ffdb.get(&hash).await;
    assert!(got.is_some());
    assert_eq!(got.unwrap().identity.ident_hash(), &hash);
}

/// The floodfill store keeps keys only: the body lives in the NetDB, where the
/// map of RouterInfos already holds it. A second full copy per entry is what
/// pushed the live router to ~900 MB RSS at 36 988 RIs.
#[tokio::test]
async fn floodfill_store_shares_the_netdb_body() {
    let netdb = NetDb::new();
    let ffdb = FloodfillDb::new(netdb.clone());
    let ri = make_ri(0x04, "LfB");
    let hash = *ri.identity.ident_hash();

    ffdb.store(seal(ri, 0x04)).await;
    assert_eq!(ffdb.count().await, 1);
    assert!(netdb.get(&hash).await.is_some(), "body must be in the NetDB");

    // Whatever the NetDB drops, the store stops answering for, without waiting for
    // the next `prune_missing_from_netdb` pass.
    netdb.remove(&hash).await;
    assert!(ffdb.get(&hash).await.is_none());
    assert!(ffdb.find_closest(&hash, 8).await.is_empty());
    assert_eq!(ffdb.prune_missing_from_netdb().await, 1);
    assert_eq!(ffdb.count().await, 0);
}

/// Pruning consults the NetDB once for the whole key set and drops only the entries
/// whose body is gone; a second pass is a no-op, as quiet as the first.
#[tokio::test]
async fn prune_missing_from_netdb_drops_only_absent_keys() {
    let netdb = NetDb::new();
    let ffdb = FloodfillDb::new(netdb.clone());
    let kept = make_ri(0x05, "LfB");
    let gone = make_ri(0x06, "LfB");
    let kept_hash = *kept.identity.ident_hash();
    let gone_hash = *gone.identity.ident_hash();
    ffdb.store(seal(kept, 0x05)).await;
    ffdb.store(seal(gone, 0x06)).await;
    assert_eq!(ffdb.count().await, 2);

    netdb.remove(&gone_hash).await;
    assert_eq!(ffdb.prune_missing_from_netdb().await, 1);
    assert_eq!(ffdb.count().await, 1);
    assert_eq!(ffdb.snapshot_keys().await, vec![kept_hash]);
    assert!(
        ffdb.get(&kept_hash).await.is_some(),
        "the still-stored peer must keep being served"
    );
    assert_eq!(ffdb.prune_missing_from_netdb().await, 0);
}

#[tokio::test]
async fn test_find_closest() {
    let netdb = NetDb::new();
    let ffdb = FloodfillDb::new(netdb);

    for i in 0..10u8 {
        ffdb.store(seal(make_ri(i, "B"), i)).await;
    }

    let target = [0x00u8; 32];
    let closest = ffdb.find_closest(&target, 3).await;
    assert_eq!(closest.len(), 3);
}

#[tokio::test]
async fn test_floodfill_peers() {
    let netdb = NetDb::new();
    let ffdb = FloodfillDb::new(netdb);

    let peer = [0xAAu8; 32];
    ffdb.register_floodfill(peer).await;
    assert!(ffdb.is_floodfill_peer(&peer).await);

    let peers = ffdb.floodfill_peers().await;
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0], peer);
}

#[test]
fn test_xor_distance() {
    let a = [0x00u8; 32];
    let b = [0xFFu8; 32];
    let dist = xor_distance(&a, &b);
    assert_eq!(dist, [0xFFu8; 32]);
}

#[test]
fn test_find_closest_function() {
    let target = [0x00u8; 32];
    let candidates = vec![[0x01u8; 32], [0x10u8; 32], [0xFFu8; 32], [0x00u8; 32]];
    let closest = find_closest(&target, &candidates, 2);
    assert_eq!(closest.len(), 2);
    // `[0x00; 32]` should stand closest, at distance 0, followed by `[0x01; 32]`.
    assert_eq!(closest[0], [0x00u8; 32]);
    assert_eq!(closest[1], [0x01u8; 32]);
}
