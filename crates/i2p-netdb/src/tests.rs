use super::*;
use i2p_core::identity::IdentityEx;
use i2p_core::router_info::{Address, Transport};
use std::collections::HashMap;

fn make_ri(pk_byte: u8, host: &str, port: u16) -> RouterInfo {
    // The identity comes from a deterministic `LocalDestination` so that the test
    // can sign the finished body (`seal_test`): the NetDB now accepts only sealed
    // values.
    let identity = crate::test_support::destination(pk_byte).identity;
    make_ri_with_identity(identity, host, port)
}

fn make_ri_with_identity(identity: IdentityEx, host: &str, port: u16) -> RouterInfo {
    let mut options = HashMap::new();
    options.insert("host".into(), host.to_string());
    options.insert("port".into(), port.to_string());
    options.insert("s".into(), "test".into());
    options.insert("v".into(), "4".into());
    let address = Address {
        cost: 1,
        date: 1000,
        transport: Transport::NTCP2,
        options,
    };
    let mut properties = HashMap::new();
    properties.insert("caps".into(), "B".into());
    // Eligibility needs a version >= 0.9.59, the published floor for floodfill
    // service.
    properties.insert("router.version".into(), "0.9.68".into());
    properties.insert("netId".into(), "2".into());
    RouterInfo {
        identity,
        // A fresh timestamp: the store rejects RIs older than 27 h and future ones, and
        // the startup grace is time-limited.
        timestamp: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64,
        addresses: vec![address],
        properties,
        signature: vec![],
        raw_canonical: None,
    }
}

/// Sign a fixture body built by `make_ri` and seal it for the NetDB, as every stored value must be sealed.
fn seal_test(ri: RouterInfo, pk_byte: u8) -> VerifiedRouterInfo {
    crate::test_support::seal(ri, &crate::test_support::destination(pk_byte))
        .verify_seal()
        .expect("fixture signature verifies")
}

fn make_sealed_ri(pk_byte: u8, host: &str, port: u16) -> VerifiedRouterInfo {
    seal_test(make_ri(pk_byte, host, port), pk_byte)
}

/// Distinct deterministic destinations for snapshots larger than one write batch;
/// the byte-seeded helper above covers only 256 identities.
fn test_destination(index: u16) -> i2p_core::destination::LocalDestination {
    let mut signing = [0u8; 32];
    signing[..2].copy_from_slice(&index.to_le_bytes());
    let mut encryption = [0xA5u8; 32];
    encryption[..2].copy_from_slice(&index.to_be_bytes());
    i2p_core::destination::LocalDestination::from_secrets(signing, encryption)
}

fn seal_with(
    ri: RouterInfo,
    local: &i2p_core::destination::LocalDestination,
) -> VerifiedRouterInfo {
    crate::test_support::seal(ri, local)
        .verify_seal()
        .expect("fixture signature verifies")
}

#[tokio::test]
async fn insert_and_get() {
    let db = NetDb::new();
    let ri = make_ri(0x01, "127.0.0.1", 1234);
    let pk = *ri.identity.public_key();
    let hash = *ri.identity.ident_hash();
    db.insert(seal_test(ri.clone(), 0x01)).await;
    // Looked up by RouterHash.
    let got = db.get(&hash).await;
    assert!(got.is_some());
    assert_eq!(got.unwrap().identity.public_key(), &pk);
    // The encryption key resolves through the search-only index, which never serves as an identity.
    let search = db.inner.read().await;
    assert_eq!(search.resolve_pubkey_for_search(&pk), Some(hash));
}

/// A stale (replayed) RouterInfo must not overwrite a fresher copy of the same
/// identity; the stored timestamp stays untouched.
#[test]
fn insert_rejects_stale_routerinfo() {
    let mut store = NetDbStore::default();
    let mut fresh = make_ri(0x11, "10.0.0.1", 1234);
    fresh.timestamp = 1_700_000_100_000;
    let hash = *fresh.identity.ident_hash();
    assert!(store.insert(seal_test(fresh, 0x11)).is_change());

    let mut stale = make_ri(0x11, "10.0.0.9", 4321);
    stale.timestamp = 1_700_000_050_000;
    assert!(matches!(
        store.insert(seal_test(stale, 0x11)),
        RouterStoreOutcome::Unchanged
    ));

    let stored = store.get_decoded(&hash).expect("entry must remain");
    assert_eq!(stored.timestamp, 1_700_000_100_000);
    assert_eq!(
        stored.addresses[0].options.get("port").map(String::as_str),
        Some("1234")
    );
}

/// RouterInfos published for a foreign network are rejected at the door.
#[test]
fn insert_rejects_foreign_netid() {
    let mut store = NetDbStore::default();
    let mut foreign = make_ri(0x12, "10.0.0.2", 1234);
    foreign.properties.insert("netId".into(), "1".into());
    assert!(matches!(
        store.insert(seal_test(foreign, 0x12)),
        RouterStoreOutcome::Rejected
    ));
    assert!(store.by_hash.is_empty());

    // A missing netId property is nonetheless accepted, leniency kept for older files.
    let mut anon = make_ri(0x13, "10.0.0.3", 1234);
    anon.properties.remove("netId");
    assert!(store.insert(seal_test(anon, 0x13)).is_change());
    assert_eq!(store.by_hash.len(), 1);
}

#[tokio::test]
async fn get_nonexistent() {
    let db = NetDb::new();
    let key = [0xFFu8; 32];
    let got = db.get(&key).await;
    assert!(got.is_none());
    let search = db.inner.read().await;
    assert!(search.resolve_pubkey_for_search(&key).is_none());
}

/// The batched containment check reports exactly the keys with no stored body, and
/// takes one read lock for the whole batch.
#[tokio::test]
async fn filter_missing_keys_reports_only_absent_keys() {
    let db = NetDb::new();
    let present = make_ri(0x21, "10.0.0.21", 2001);
    let present_hash = *present.identity.ident_hash();
    db.insert(seal_test(present, 0x21)).await;

    let absent_hash = *make_ri(0x22, "10.0.0.22", 2002).identity.ident_hash();
    let missing = db
        .filter_missing_keys(&[present_hash, absent_hash])
        .await;
    assert_eq!(missing, vec![absent_hash]);

    // A batch of known keys yields nothing, every one of them found.
    let missing = db.filter_missing_keys(&[present_hash]).await;
    assert!(missing.is_empty());
}

#[tokio::test]
async fn find_by_ntcp2_host_port() {
    let db = NetDb::new();
    let ri = make_ri(0x02, "10.0.0.1", 8888);
    let pk = *ri.identity.public_key();
    db.insert(seal_test(ri.clone(), 0x02)).await;
    let found = db.find_by_ntcp2_host_port("10.0.0.1", 8888).await;
    assert!(found.is_some());
    assert_eq!(found.unwrap().identity.public_key(), &pk);
}

#[tokio::test]
async fn find_by_ntcp2_host_port_not_found() {
    let db = NetDb::new();
    let ri = make_ri(0x03, "10.0.0.1", 8888);
    db.insert(seal_test(ri, 0x03)).await;
    let found = db.find_by_ntcp2_host_port("10.0.0.2", 8888).await;
    assert!(found.is_none());
}

#[tokio::test]
async fn find_by_identity_hash() {
    let db = NetDb::new();
    let ri = make_ri(0x04, "192.168.1.1", 7777);
    let pk = *ri.identity.public_key();
    let hash = *ri.identity.ident_hash();
    db.insert(seal_test(ri.clone(), 0x04)).await;

    let found = db.find_by_identity_hash(&hash).await;
    assert!(found.is_some());
    assert_eq!(found.unwrap().identity.public_key(), &pk);
}

#[tokio::test]
async fn find_by_identity_hash_not_found() {
    let db = NetDb::new();
    let ri = make_ri(0x05, "10.0.0.1", 6666);
    db.insert(seal_test(ri, 0x05)).await;
    let target = [0xFFu8; 32]; // A hash that matches none of the stored keys.
    let found = db.find_by_identity_hash(&target).await;
    assert!(found.is_none());
}

#[tokio::test]
async fn random_peers_basic() {
    let db = NetDb::new();
    for i in 0..10u8 {
        db.insert(make_sealed_ri(i, "host", 1000 + i as u16)).await;
    }
    let peers = db.random_peers(5, &[]).await;
    assert_eq!(peers.len(), 5);
}

#[tokio::test]
async fn random_peers_exclude() {
    let db = NetDb::new();
    let first = make_ri(0, "host", 1000);
    let excluded = *first.identity.ident_hash();
    db.insert(seal_test(first, 0)).await;
    for i in 1..5u8 {
        db.insert(make_sealed_ri(i, "host", 1000 + i as u16)).await;
    }
    // The exclusion set holds RouterHashes.
    let peers = db.random_peers(10, &[excluded]).await;
    // Everything except the excluded one should come back.
    assert_eq!(peers.len(), 4);
    assert!(peers.iter().all(|p| p.identity.ident_hash() != &excluded));
}

#[tokio::test]
async fn random_peers_empty_db() {
    let db = NetDb::new();
    let peers = db.random_peers(5, &[]).await;
    assert!(peers.is_empty());
}

#[tokio::test]
async fn random_peers_zero_count() {
    let db = NetDb::new();
    db.insert(make_sealed_ri(0x01, "host", 1000)).await;
    let peers = db.random_peers(0, &[]).await;
    assert!(peers.is_empty());
}


#[tokio::test]
async fn count_works() {
    let db = NetDb::new();
    assert_eq!(db.count().await, 0);
    db.insert(make_sealed_ri(0x0A, "host", 1000)).await;
    assert_eq!(db.count().await, 1);
    db.insert(make_sealed_ri(0x0B, "host", 1001)).await;
    assert_eq!(db.count().await, 2);
}

/// The live14 lesson: the save loop needs a reliable "did anything change?" signal --
/// rejected inserts must not arm it, while successful mutations must.
#[tokio::test]
async fn dirty_flag_tracks_successful_mutations() {
    let db = NetDb::new();
    assert!(!db.take_dirty());
    db.insert(make_sealed_ri(0x0C, "host", 1002)).await;
    assert!(db.take_dirty());
    assert!(!db.take_dirty());
    let key = *db.snapshot_keys().await.first().expect("one entry");
    db.remove(&key).await;
    assert!(db.take_dirty());
    assert!(!db.take_dirty());
}

#[tokio::test]
async fn prune_older_than() {
    let db = NetDb::new();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let mut ri_old = make_ri(0x10, "host", 1000);
    ri_old.timestamp = now - 10_000; // A timestamp ten seconds in the past.
    db.insert(seal_test(ri_old, 0x10)).await;
    let mut ri_new = make_ri(0x11, "host", 1001);
    ri_new.timestamp = now; // A timestamp taken just now, still fresh.
    db.insert(seal_test(ri_new, 0x11)).await;

    // Pruning removes the entries older than 5 seconds.
    db.prune_older_than(5000).await;
    assert_eq!(db.count().await, 1);
}

#[tokio::test]
async fn future_timestamp_rejected() {
    let db = NetDb::new();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    // Ten minutes into the future is rejected, the published threshold being 2 min.
    let mut ri = make_ri(0x50, "host", 1000);
    ri.timestamp = now + 10 * 60 * 1000;
    db.insert(seal_test(ri, 0x50)).await;
    assert_eq!(db.count().await, 0);
    // Thirty seconds into the future is accepted, well within ordinary clock skew.
    let mut ri = make_ri(0x51, "host", 1001);
    ri.timestamp = now + 30 * 1000;
    db.insert(seal_test(ri, 0x51)).await;
    assert_eq!(db.count().await, 1);
    // Pruning returns the number of entries it removed.
    let mut ri_old = make_ri(0x52, "host", 1002);
    ri_old.timestamp = now - 10_000;
    db.insert(seal_test(ri_old, 0x52)).await;
    assert_eq!(db.count().await, 2);
    assert_eq!(db.prune_older_than(5000).await, 1);
}

#[tokio::test]
async fn too_old_timestamp_rejected_after_startup_grace() {
    let db = NetDb::new();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    // Pretend the process has been up for minutes, so that the startup grace
    // (`NETDB_CHECK_FOR_EXPIRATION_UPTIME` / 10) no longer applies.
    {
        let mut store = db.inner.write().await;
        store.started_ms = now.saturating_sub(NETDB_CHECK_FOR_EXPIRATION_UPTIME_MS);
    }
    // Older than 27 h plus 1 min, the entry is rejected.
    let mut ri = make_ri(0x60, "host", 1000);
    ri.timestamp = now - NETDB_MAX_EXPIRATION_TIMEOUT_MS - 60_000;
    db.insert(seal_test(ri, 0x60)).await;
    assert_eq!(db.count().await, 0);
    // At 27 h minus 1 min the entry is still accepted, for the reference check is a
    // strict `<`.
    let mut ri = make_ri(0x61, "host", 1001);
    ri.timestamp = now - NETDB_MAX_EXPIRATION_TIMEOUT_MS + 60_000;
    db.insert(seal_test(ri, 0x61)).await;
    assert_eq!(db.count().await, 1);
    // Within the startup grace even a very old RI is stored, the exception that lets
    // an on-disk database reload after a restart.
    let db2 = NetDb::new();
    let mut ri = make_ri(0x62, "host", 1002);
    ri.timestamp = now - NETDB_MAX_EXPIRATION_TIMEOUT_MS - 60_000;
    db2.insert(seal_test(ri, 0x62)).await;
    assert_eq!(db2.count().await, 1);
}

#[tokio::test]
async fn snapshot_keys() {
    let db = NetDb::new();
    let ri = make_ri(0x20, "host", 1000);
    let hash = *ri.identity.ident_hash();
    db.insert(seal_test(ri.clone(), 0x20)).await;
    let keys = db.snapshot_keys().await;
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0], hash);
}

/// Exploratory lookup candidates come back unsorted from a single read-lock scan,
/// and `find_closest` must pick the same peers from them as from the previous
/// sorted snapshot path.
#[tokio::test]
async fn exploratory_candidates_match_sorted_find_closest() {
    let db = NetDb::new();
    let mut plain_hashes = Vec::new();
    for i in 0..12u8 {
        let ri = make_ri(0x30 + i, "plain.example", 2000 + i as u16);
        let hash = *ri.identity.ident_hash();
        db.insert(seal_test(ri, 0x30 + i)).await;
        plain_hashes.push(hash);
    }
    for i in 0..4u8 {
        let mut ri = make_ri(0x60 + i, "203.0.113.1", 3000 + i as u16);
        ri.add_cap('f');
        db.insert(seal_test(ri, 0x60 + i)).await;
    }

    let own_hash = plain_hashes[0];
    let excluded: std::collections::HashSet<[u8; 32]> =
        plain_hashes[1..4].iter().copied().collect();
    let candidates = db.exploratory_candidates(&own_hash, &excluded).await;

    let floodfills: std::collections::HashSet<[u8; 32]> =
        db.floodfill_hashes().await.into_iter().collect();
    let mut baseline: Vec<[u8; 32]> = db
        .snapshot_keys()
        .await
        .into_iter()
        .filter(|k| !floodfills.contains(k) && *k != own_hash && !excluded.contains(k))
        .collect();
    baseline.sort_unstable();
    let mut actual = candidates.clone();
    actual.sort_unstable();
    assert_eq!(actual, baseline);
    assert_eq!(actual.len(), 8, "12 plain minus own and 3 excluded");
    assert!(!candidates.contains(&own_hash));
    assert!(excluded.iter().all(|key| !candidates.contains(key)));
    assert!(floodfills.iter().all(|key| !candidates.contains(key)));

    let dht_key = floodfill::daily_routing_key(&[0x27u8; 32]);
    assert_eq!(
        floodfill::find_closest(&dht_key, &candidates, 5),
        floodfill::find_closest(&dht_key, &baseline, 5),
        "unsorted candidates must not change the bounded selection"
    );
}

/// The refresh pass takes the oldest entries through a bounded selection (no
/// full-table sort) and hands them back oldest first, so refreshing them moves the
/// window forward.
#[tokio::test]
async fn stale_router_keys_returns_the_oldest_entries_in_order() {
    let db = NetDb::new();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let mut hashes = Vec::new();
    for (pk_byte, age_secs) in [(0x70u8, 3600u64), (0x71, 7200), (0x72, 1800)] {
        let mut ri = make_ri(pk_byte, "host", 1000 + pk_byte as u16);
        ri.timestamp = now - age_secs * 1000;
        hashes.push((age_secs, *ri.identity.ident_hash()));
        db.insert(seal_test(ri, pk_byte)).await;
    }
    let cutoff_ms = now - 60_000;
    let keys = db.stale_router_keys(cutoff_ms, 2).await;
    assert_eq!(keys.len(), 2, "the scan is capped at the requested limit");
    assert!(keys[0].1 <= keys[1].1, "oldest first");
    assert_eq!(keys[0].0, hashes[1].1, "the two-hour entry is the oldest");
    assert_eq!(keys[1].0, hashes[0].1, "then the one-hour entry");
    assert!(db.stale_router_keys(cutoff_ms, 0).await.is_empty());
    let all = db.stale_router_keys(cutoff_ms, 8).await;
    assert_eq!(all.len(), 3, "every stale entry is reachable");
    assert_eq!(all[2].0, hashes[2].1, "the youngest one comes last");
}

/// Builds a real, signed LS2 with the given `published` and `expires` seconds.
fn make_ls2(published: u32, expires: u16) -> Vec<u8> {
    use i2p_core::ls2::{build_signed_ls2, Lease2};
    let signing = i2p_core::ed25519_dalek::SigningKey::generate(&mut rand::rng());
    let identity =
        IdentityEx::new_ed25519_x25519(&[0x11u8; 32], &signing.verifying_key().to_bytes());
    build_signed_ls2(
        &identity,
        &signing,
        published,
        expires,
        &[Lease2::new(
            [0xAAu8; 32],
            7,
            published + expires as u32 - 10,
        )],
        &[],
        &[],
    )
    .expect("build LS2")
}

/// Synchronous best-effort accessors used by the bridge lookup callbacks (b33
/// resolution stores the inner lease set while holding no async lock): store then
/// read round-trips.
#[tokio::test]
async fn try_leaseset_accessors_round_trip() {
    let db = NetDb::new();
    let published = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as u32;
    let value = make_ls2(published, 600);
    // A lease set is stored under its own destination's IdentHash.
    let key = *i2p_core::ls2::LeaseSet2::parse(&value)
        .expect("parse LS2")
        .destination
        .ident_hash();
    assert!(db.try_get_leaseset(&key).is_none());
    assert!(db
        .try_store_leaseset(key, 3, value.clone())
        .is_some_and(|outcome| outcome.is_valid()));
    let (store_type, got) = db.try_get_leaseset(&key).expect("stored");
    assert_eq!(store_type, 3);
    assert_eq!(got, value);
}

#[test]
fn leaseset_expiry_ls2() {
    let now = 1_000_000_000_000u64;
    let published = (now / 1000) as u32;
    let v = make_ls2(published, 600);
    let exp = leaseset_expiry_ms(3, &v, now).expect("valid LS2");
    assert_eq!(exp, (published as u64 + 600) * 1000);
    // An already expired set is rejected.
    assert!(leaseset_expiry_ms(3, &v, (published as u64 + 700) * 1000).is_none());
    // An unknown store type is rejected.
    assert!(leaseset_expiry_ms(9, &v, now).is_none());
    // A tampered signature is rejected, for the store verifies every value as it
    // arrives.
    let mut bad = v.clone();
    let len = bad.len();
    bad[len - 1] ^= 0x01;
    assert!(leaseset_expiry_ms(3, &bad, now).is_none());
}

#[test]
fn leaseset_expiry_meta_and_encrypted() {
    let now = 1_000_000_000_000u64;
    let published = (now / 1000) as u32;
    let signing = i2p_core::ed25519_dalek::SigningKey::generate(&mut rand::rng());
    let identity =
        IdentityEx::new_ed25519_x25519(&[0x22u8; 32], &signing.verifying_key().to_bytes());

    // A Meta LS2, store type 7.
    let meta = i2p_core::ls2::build_signed_meta_ls2(
        &identity,
        &signing,
        published,
        600,
        &[i2p_core::ls2::MetaLease2::new(
            [0x33u8; 32],
            [0; 3],
            1,
            published + 500,
        )],
        &[],
        &[],
    )
    .expect("build meta");
    assert_eq!(
        leaseset_expiry_ms(7, &meta, now),
        Some((published as u64 + 600) * 1000)
    );
    let mut bad = meta.clone();
    let len = bad.len();
    bad[len - 1] ^= 0x01;
    assert!(leaseset_expiry_ms(7, &bad, now).is_none());

    // An encrypted LS2 of store type 5, built through the real blinding path.
    use i2p_core::blinding::BlindedPublicKey;
    use i2p_core::els2::{build_encrypted_ls2, build_inner_ls2, AuthKeys, InnerKind};
    let key = BlindedPublicKey::from_identity(&identity, false).unwrap();
    let scalar = signing.to_scalar().to_bytes();
    let inner = build_inner_ls2(
        &identity,
        &signing,
        published,
        600,
        &[],
        &[],
        &[],
    )
    .unwrap();
    let els2 = build_encrypted_ls2(
        &key,
        &scalar,
        InnerKind::Standard,
        &inner,
        published,
        600,
        AuthKeys::None,
    )
    .unwrap();
    assert_eq!(
        leaseset_expiry_ms(5, &els2, now),
        Some((published as u64 + 600) * 1000)
    );
    // Garbage is rejected at the door.
    assert!(leaseset_expiry_ms(5, &[0u8; 40], now).is_none());
}

#[test]
fn leaseset_expiry_ls1() {
    use i2p_core::ed25519_dalek::Signer;
    // LS1 values are signature-verified now, so this fixture is built as a properly
    // signed set with a real destination.
    let local = i2p_core::destination::LocalDestination::generate();
    let now = 1_000_000_000_000u64;
    let mut body = Vec::new();
    body.extend_from_slice(&local.identity.to_bytes());
    body.extend_from_slice(&[0u8; 256]); // The ElGamal key, kept in the older cipher's quiet shadow.
    body.extend_from_slice(local.identity.signing_public_key_raw());
    body.push(2); // Two leases, each with its own patient clock.
    for i in 0..2u64 {
        body.extend_from_slice(&[0xAAu8; 32]);
        body.extend_from_slice(&7u32.to_be_bytes());
        body.extend_from_slice(&(now + (i + 1) * 60_000).to_be_bytes());
    }
    let sig = local.signing_key.sign(&body).to_bytes().to_vec();
    body.extend_from_slice(&sig);
    let exp = leaseset_expiry_ms(1, &body, now).expect("valid LS1");
    // The latest lease end date plus the end-date threshold -- the
    // `LeaseSet::UpdateLease` rule followed by `Update`, not the earliest.
    assert_eq!(exp, now + 120_000 + LEASE_ENDDATE_THRESHOLD_MS);
    // A truncated set is rejected.
    assert!(leaseset_expiry_ms(1, &body[..100], now).is_none());
    // With a tampered body -- one byte flipped after signing -- the signature fails.
    let mut bad = body.clone();
    let off = local.identity.full_len() + 256;
    bad[off] ^= 0xFF;
    assert!(leaseset_expiry_ms(1, &bad, now).is_none());
}

/// An LS1 whose leases reach years ahead must be rejected; one within the protocol
/// lifetime is accepted and expires at its latest lease end.
#[test]
fn an_ls1_reaching_far_into_the_future_is_rejected() {
    use i2p_core::ed25519_dalek::Signer;
    let local = i2p_core::destination::LocalDestination::generate();
    let now = 1_000_000_000_000u64;
    let build = |end_ms: u64| {
        let mut body = Vec::new();
        body.extend_from_slice(&local.identity.to_bytes());
        body.extend_from_slice(&[0u8; 256]);
        body.extend_from_slice(local.identity.signing_public_key_raw());
        body.push(1);
        body.extend_from_slice(&[0xAAu8; 32]);
        body.extend_from_slice(&7u32.to_be_bytes());
        body.extend_from_slice(&end_ms.to_be_bytes());
        let sig = local.signing_key.sign(&body).to_bytes().to_vec();
        body.extend_from_slice(&sig);
        body
    };
    assert_eq!(
        leaseset_expiry_ms(1, &build(now + 600_000), now),
        Some(now + 600_000 + LEASE_ENDDATE_THRESHOLD_MS)
    );
    assert!(
        leaseset_expiry_ms(1, &build(now + 365 * 24 * 60 * 60 * 1000), now).is_none(),
        "a year-long LS1 lease is a poison entry"
    );
}

/// Freshness is the monotonic `published` field, not the expiration. A newer set
/// with a shorter TTL must replace the old one, and the old one must never come
/// back over it.
#[tokio::test]
async fn a_newer_published_set_wins_even_with_a_shorter_expiry() {
    use i2p_core::ls2::{build_signed_ls2, Lease2};
    let local = i2p_core::destination::LocalDestination::generate();
    let now = now_ms();
    let published = (now / 1000) as u32;
    let build = |published: u32, expires: u16| {
        build_signed_ls2(
            &local.identity,
            &local.signing_key,
            published,
            expires,
            &[Lease2::new(
                [0xAAu8; 32],
                7,
                published + expires as u32 - 10,
            )],
            &[],
            &[],
        )
        .expect("build LS2")
    };
    // LS2 TTLs above the 12-minute protocol threshold are rejected by the parser
    // itself (`LEASESET_EXPIRATION_TIME_THRESHOLD_SECS`), so "long TTL" is 10 minutes
    // here and "short" is one.
    let old = build(published - 60, 600);
    let new = build(published, 60);
    let db = NetDb::new();
    let key = *local.ident_hash();
    assert!(db.store_leaseset(key, 3, old.clone()).await.is_change());
    let outcome = db.store_leaseset(key, 3, new.clone()).await;
    assert!(outcome.is_change(), "{outcome:?}");
    assert_eq!(db.get_leaseset(&key).await.expect("stored").1, new);
    assert!(
        !db.store_leaseset(key, 3, old).await.is_change(),
        "the older published set must not replace the newer one"
    );
}

/// A store offered under a foreign key is rejected from the header, before a
/// verification slot or a signature check is spent.
#[tokio::test]
async fn a_foreign_key_store_is_rejected_before_verification() {
    let db = NetDb::new();
    let now = now_ms();
    let value = make_ls2((now / 1000) as u32, 600);
    let key = *i2p_core::ls2::LeaseSet2::parse(&value)
        .expect("parse LS2")
        .destination
        .ident_hash();
    assert_ne!(key, [0x77u8; 32]);
    assert_eq!(
        db.store_leaseset([0x77u8; 32], 3, value.clone()).await,
        LeaseSetStore::Rejected
    );
    assert_eq!(
        db.verifications_started(),
        0,
        "no verification slot or signature check may be spent on it"
    );
    // The same bytes under their own key do verify, the signature finding its rightful home.
    assert!(db.store_leaseset(key, 3, value).await.is_valid());
    assert!(db.verifications_started() > 0);
}

/// Both tables evict instead of growing without bound.
#[test]
fn the_tables_evict_instead_of_growing_without_bound() {
    let mut store = NetDbStore::default();
    for pk in 1..=3u8 {
        let mut ri = make_ri(pk, "host", 1000 + pk as u16);
        ri.timestamp = 1_700_000_000_000 + pk as u64;
        store
            .by_hash
            .insert([pk; 32], CompactRouterEntry::from_router_info(&ri));
    }
    store.enforce_router_cap(3);
    assert_eq!(store.by_hash.len(), 2);
    assert!(!store.by_hash.contains_key(&[1u8; 32]), "oldest evicted");

    let entry = |expires_ms: u64| LeaseSetEntry {
        store_type: 3,
        value: Vec::new(),
        expires_ms,
        freshness_ms: 1,
        received_as_published: true,
    };
    store.leasesets.insert([0xA1; 32], entry(100));
    store.leasesets.insert([0xA2; 32], entry(300));
    store.enforce_leaseset_cap(2);
    assert_eq!(store.leasesets.len(), 1);
    assert!(store.leasesets.contains_key(&[0xA2; 32]));
}

/// A floodfill is the DHT's lookup hub, so at the memory guard the oldest **plain**
/// router is evicted before the oldest floodfill, and only a table of nothing but
/// floodfills loses one.
#[test]
fn router_cap_evicts_a_plain_router_before_a_floodfill() {
    let mut store = NetDbStore::default();
    let mut floodfill = make_ri(0x11, "ff.example", 1001);
    floodfill.timestamp = 1_700_000_000_000; // The oldest entry of all, whichever kind it is.
    floodfill.properties.insert("caps".into(), "fB".into());
    let ff_hash = *floodfill.identity.ident_hash();
    let mut plain_old = make_ri(0x22, "old.example", 1002);
    plain_old.timestamp = 1_700_000_100_000;
    let old_hash = *plain_old.identity.ident_hash();
    let mut plain_new = make_ri(0x33, "new.example", 1003);
    plain_new.timestamp = 1_700_000_200_000;
    let new_hash = *plain_new.identity.ident_hash();
    store
        .by_hash
        .insert(ff_hash, CompactRouterEntry::from_router_info(&floodfill));
    store.floodfills.insert(ff_hash);
    store
        .by_hash
        .insert(old_hash, CompactRouterEntry::from_router_info(&plain_old));
    store
        .by_hash
        .insert(new_hash, CompactRouterEntry::from_router_info(&plain_new));

    store.enforce_router_cap(3);

    assert_eq!(store.by_hash.len(), 2);
    assert!(
        store.by_hash.contains_key(&ff_hash),
        "the floodfill must survive while a plain router is evictable"
    );
    assert!(
        !store.by_hash.contains_key(&old_hash),
        "the oldest plain router is evicted, not the older floodfill"
    );
    assert!(store.by_hash.contains_key(&new_hash));

    // Only floodfills are left: the oldest of them is still evicted.
    let mut all_floodfills = NetDbStore::default();
    for (pk, ts) in [(0x44u8, 1_700_000_000_000u64), (0x55u8, 1_700_000_100_000)] {
        let mut ri = make_ri(pk, "ff.example", 2000 + pk as u16);
        ri.timestamp = ts;
        ri.properties.insert("caps".into(), "fB".into());
        let hash = *ri.identity.ident_hash();
        all_floodfills
            .by_hash
            .insert(hash, CompactRouterEntry::from_router_info(&ri));
        all_floodfills.floodfills.insert(hash);
    }
    let oldest = all_floodfills
        .by_hash
        .iter()
        .min_by_key(|(_, ri)| ri.timestamp)
        .map(|(hash, _)| *hash)
        .expect("two entries");
    all_floodfills.enforce_router_cap(2);
    assert_eq!(all_floodfills.by_hash.len(), 1);
    assert!(!all_floodfills.by_hash.contains_key(&oldest));
}

#[tokio::test]
async fn adaptive_hot_cache_sizing_hysteresis_override_and_scan_resistance() {
    assert_eq!(compute_adaptive_hot_cache_cap(0), HOT_ROUTER_CACHE_MIN_CAP);
    assert_eq!(compute_adaptive_hot_cache_cap(150), HOT_ROUTER_CACHE_MIN_CAP);
    assert_eq!(compute_adaptive_hot_cache_cap(1310), 1310 + 327 + 256);
    assert_eq!(
        compute_adaptive_hot_cache_cap(50_000),
        HOT_ROUTER_CACHE_AUTO_MAX_CAP
    );

    let db = NetDb::new();
    // Adaptive sizing starts at a baseline of 512.
    let s0 = db.memory_stats().await;
    assert_eq!(s0.hot_cache_cap, HOT_ROUTER_CACHE_MIN_CAP);
    assert!(s0.hot_cache_adaptive);

    // The cap grows immediately when active sessions surge to 1600, reaching 2256.
    db.set_active_sessions_hint(1600);
    let s1 = db.memory_stats().await;
    assert_eq!(s1.hot_cache_cap, compute_adaptive_hot_cache_cap(1600));

    // A mild dip from 1600 to 1400, with a target of 2006, stays at 2256 because of
    // the 25% hysteresis.
    db.set_active_sessions_hint(1400);
    let s2 = db.memory_stats().await;
    assert_eq!(s2.hot_cache_cap, s1.hot_cache_cap);

    // A large drop from 1400 to 400, whose target of 756 is at most 75% of 2256,
    // shrinks smoothly.
    db.set_active_sessions_hint(400);
    let s3 = db.memory_stats().await;
    assert_eq!(s3.hot_cache_cap, compute_adaptive_hot_cache_cap(400));

    // An explicit manual override pins the cap and disables auto-resizing.
    db.set_hot_cache_cap(Some(1024));
    db.set_active_sessions_hint(5000);
    let s4 = db.memory_stats().await;
    assert_eq!(s4.hot_cache_cap, 1024);
    assert!(!s4.hot_cache_adaptive);

    // `Some(0)` disables the hot cache completely.
    let ri_hot = make_ri(0x81, "198.51.100.81", 12081);
    let h_hot = *ri_hot.identity.ident_hash();
    let ri_cold = make_ri(0x82, "198.51.100.82", 12082);
    let h_cold = *ri_cold.identity.ident_hash();
    db.insert(seal_test(ri_hot, 0x81)).await;
    db.insert(seal_test(ri_cold, 0x82)).await;
    db.set_hot_cache_cap(Some(0));
    assert!(db.get(&h_hot).await.is_some());
    assert_eq!(db.memory_stats().await.hot_cache_entries, 0);

    // Returning to `None` immediately re-applies adaptive sizing from the last hint
    // of 5000.
    db.set_hot_cache_cap(None);
    let s5 = db.memory_stats().await;
    assert!(s5.hot_cache_adaptive);
    assert_eq!(s5.hot_cache_cap, compute_adaptive_hot_cache_cap(5000));

    // `get_many_uncached` does not pollute the hot cache with cold scan entries.
    let _ = db.get(&h_hot).await;
    assert_eq!(db.memory_stats().await.hot_cache_entries, 1);
    let scanned = db.get_many_uncached(&[h_hot, h_cold]).await;
    assert_eq!(scanned.len(), 2);
    assert_eq!(
        db.memory_stats().await.hot_cache_entries,
        1,
        "cold scan entry must not be inserted into hot_cache"
    );
}

#[tokio::test]
async fn compact_wire_storage_hot_cache_and_streaming_binary_roundtrip() {
    let db = NetDb::new();
    let mut ri = make_ri(0x71, "198.51.100.10", 12345);
    ri.properties.insert("caps".into(), "fB".into());
    ri.properties.insert("router.version".into(), "0.9.70".into());
    let hash = *ri.identity.ident_hash();
    let sealed = seal_test(ri, 0x71);
    assert_eq!(db.insert(sealed).await, RouterStoreOutcome::Inserted);

    // The first get decodes from the compact wire buffer, a cache miss; the second
    // hits the cache.
    let first = db.get(&hash).await.expect("stored");
    assert_eq!(first.identity.ident_hash(), &hash);
    let second = db.get(&hash).await.expect("cached");
    assert_eq!(second.timestamp, first.timestamp);

    let stats = db.memory_stats().await;
    assert_eq!(stats.router_count, 1);
    assert!(stats.router_wire_bytes >= 400);
    assert_eq!(stats.hot_cache_entries, 1);
    assert_eq!(stats.hot_cache_misses, 1);
    assert_eq!(stats.hot_cache_hits, 1);

    // The Sybil snapshot reads the inline endpoint without decoding.
    let snaps = db.sybil_snapshots().await;
    assert_eq!(snaps.len(), 1);
    assert_eq!(snaps[0].hash, hash);
    assert_eq!(
        snaps[0].endpoints[0],
        (Some("198.51.100.10".parse::<IpAddr>().unwrap()), 12345)
    );

    // The streaming binary save and load round-trip preserves exact entries and
    // clears the stale cache.
    let path = std::env::temp_dir().join(format!("i2p-netdb-compact-{}.bin", std::process::id()));
    db.save_binary(&path).await.unwrap();
    let reloaded = NetDb::new();
    reloaded.load_binary(&path).await.unwrap();
    let _ = std::fs::remove_file(&path);
    assert_eq!(reloaded.count().await, 1);
    let loaded_ri = reloaded.get(&hash).await.expect("reloaded");
    assert_eq!(loaded_ri.identity.ident_hash(), &hash);

    // Removal invalidates the hot cache immediately.
    assert!(reloaded.remove(&hash).await.is_some());
    assert!(reloaded.get(&hash).await.is_none());
    assert_eq!(reloaded.memory_stats().await.router_wire_bytes, 0);
}

#[tokio::test]
async fn ssu2_introducer_candidate_keys_filters_firewalled_peers_without_touching_hot_cache() {
    let db = NetDb::new();
    // 1. A published direct router, its host present, is not an introducer target.
    let direct = make_ri(0x81, "198.51.100.20", 12345);
    let direct_hash = *direct.identity.ident_hash();
    db.insert(seal_test(direct, 0x81)).await;

    // 2. A firewalled SSU2 router, with no host and a live introducer `ih0`, `itag0`
    // and `iexp0`, is a candidate.
    let mut fw = make_ri(0x82, "198.51.100.21", 12345);
    fw.addresses.clear();
    let mut ssu2_addr = i2p_core::router_info::Address {
        cost: 5,
        date: 0,
        transport: i2p_core::router_info::Transport::SSU2,
        options: std::collections::HashMap::new(),
    };
    ssu2_addr.options.insert("v".into(), "2".into());
    ssu2_addr.options.insert("s".into(), i2p_core::i2p_base64::encode([0x11u8; 32]));
    ssu2_addr.options.insert("i".into(), i2p_core::i2p_base64::encode([0x22u8; 32]));
    ssu2_addr.options.insert("ih0".into(), i2p_core::i2p_base64::encode([0x33u8; 32]));
    ssu2_addr.options.insert("itag0".into(), "123456".into());
    let future_exp = (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 3600)
        .to_string();
    ssu2_addr.options.insert("iexp0".into(), future_exp);
    fw.addresses.push(ssu2_addr);
    let fw_hash = *fw.identity.ident_hash();
    db.insert(seal_test(fw, 0x82)).await;

    // Warm the hot cache with `direct` alone.
    assert!(db.get(&direct_hash).await.is_some());
    let before = db.memory_stats().await;
    assert_eq!(before.hot_cache_entries, 1);

    let candidates = db.ssu2_introducer_candidate_keys().await;
    assert_eq!(candidates, vec![fw_hash]);

    // The uncached decode of candidates must not pollute the hot cache or bump the
    // miss count.
    let decoded = db.get_many_uncached(&candidates).await;
    assert_eq!(decoded.len(), 1);
    let after = db.memory_stats().await;
    assert_eq!(after.hot_cache_entries, 1);
    assert_eq!(after.hot_cache_misses, before.hot_cache_misses);
}

#[tokio::test]
async fn leaseset_store_get_prune() {
    let db = NetDb::new();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let v = make_ls2((now / 1000) as u32, 600);
    let key = *i2p_core::ls2::LeaseSet2::parse(&v)
        .expect("parse LS2")
        .destination
        .ident_hash();
    assert!(db.store_leaseset(key, 3, v.clone()).await.is_valid());
    assert_eq!(db.leaseset_count().await, 1);
    let (ty, got) = db.get_leaseset(&key).await.expect("stored");
    assert_eq!(ty, 3);
    assert_eq!(got, v);
    // An older copy must never replace the fresher one.
    let v_old = make_ls2((now / 1000) as u32 - 300, 600);
    assert!(!db.store_leaseset(key, 3, v_old).await.is_change());
    assert_eq!(db.get_leaseset(&key).await.unwrap().1, v);
    // A malformed value is not stored.
    assert!(!db
        .store_leaseset([0x78u8; 32], 3, vec![0u8; 10])
        .await
        .is_valid());
    assert_eq!(db.leaseset_count().await, 1);
    // `prune_leasesets` is a no-op while the set is unexpired.
    assert_eq!(db.prune_leasesets().await, 0);
}

/// A validly signed lease set offered under somebody else's key must be rejected:
/// that is the NetDB poisoning vector, the rule that the set's hash must equal the
/// key it is offered under.
#[tokio::test]
async fn leaseset_foreign_key_rejected() {
    let db = NetDb::new();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let value = make_ls2((now / 1000) as u32, 600);
    let owner = *i2p_core::ls2::LeaseSet2::parse(&value)
        .expect("parse LS2")
        .destination
        .ident_hash();
    let victim = [0x5Au8; 32];
    assert_ne!(victim, owner);
    // Offering the set under the victim's hash is refused outright...
    assert!(!db
        .store_leaseset(victim, 3, value.clone())
        .await
        .is_valid());
    assert_eq!(db.leaseset_count().await, 0);
    assert!(db.get_leaseset(&victim).await.is_none());
    // The owner's key, by contrast, is accepted.
    assert!(db.store_leaseset(owner, 3, value).await.is_change());
    assert_eq!(db.leaseset_count().await, 1);
}

/// Re-encode a locally built RouterInfo with its property pairs in reverse order,
/// that is, in the non-sorted order some publishers use, as builds of the 0.9.54
/// and 0.9.61 generations have done. Returns the bytes as they would arrive on the
/// wire.
fn with_reversed_property_order(ri: &RouterInfo, pk_byte: u8) -> Vec<u8> {
    use i2p_core::ed25519_dalek::Signer as _;
    let canon = ri.canonical_bytes_without_sig();
    let id_len = ri.identity.to_bytes().len();
    // Walk the identity, timestamp, addresses and peer count to find the properties
    // block: a 2-byte size followed by `[key_len][key]=[val_len][val];` pairs.
    let mut off = id_len + 8;
    let n_addr = canon[off] as usize;
    assert_eq!(n_addr, ri.addresses.len());
    off += 1;
    for _ in 0..n_addr {
        off += 9; // The cost and date fields, read in their quiet order.
        let style_len = canon[off] as usize;
        off += 1 + style_len;
        let opts_len = u16::from_be_bytes([canon[off], canon[off + 1]]) as usize;
        off += 2 + opts_len;
    }
    off += 1; // The peer count, read on the way past.
    let block = &canon[off..];
    let mut pairs = Vec::new();
    let mut i = 2usize; // Skip the block's own size prefix before the pairs begin.
    while i < block.len() {
        let klen = block[i] as usize;
        let vlen_at = i + 1 + klen + 1;
        let end = vlen_at + 1 + block[vlen_at] as usize + 1;
        pairs.push(block[i..end].to_vec());
        i = end;
    }
    assert!(pairs.len() >= 2, "need at least two properties to reorder");
    let body: Vec<u8> = pairs.into_iter().rev().flatten().collect();
    let mut out = canon[..off].to_vec();
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(&body);
    // Sign the reordered body: the NetDB verifies what it stores, and this fixture
    // exists to prove that the *received* order round-trips.
    let local = crate::test_support::destination(pk_byte);
    out.extend_from_slice(&local.signing_key.sign(&out).to_bytes());
    out
}

#[tokio::test]
async fn binary_roundtrip_keeps_the_received_bytes() {
    // A RouterInfo whose published property order is not the sorted order
    // `serialize()` re-encodes: re-serializing it changes the bytes the signature
    // covers, so the on-disk copy must be the received bytes.
    let ri = make_ri(0x71, "10.0.0.7", 7777);
    let wire = with_reversed_property_order(&ri, 0x71);
    assert_ne!(
        wire,
        ri.serialize(),
        "the test fixture must differ from serialize()"
    );

    let hash = *ri.identity.ident_hash();
    let db = NetDb::new();
    db.insert(
        RouterInfo::deserialize(&wire)
            .expect("deserialize")
            .verify_seal()
            .expect("fixture signature verifies"),
    )
    .await;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("netdb.bin");
    db.save_binary(&path).await.unwrap();

    let db2 = NetDb::new();
    db2.load_binary(&path).await.unwrap();
    let loaded = db2.get(&hash).await.expect("entry survived the round trip");
    assert_eq!(
        loaded.wire_bytes(),
        wire,
        "the stored copy must be the bytes we received, not a re-encoding"
    );
}

#[tokio::test]
async fn binary_roundtrip() {
    let db = NetDb::new();
    let ri = make_ri(0x30, "10.0.0.1", 9999);
    let pk = *ri.identity.public_key();
    let hash = *ri.identity.ident_hash();
    db.insert(seal_test(ri.clone(), 0x30)).await;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("netdb.bin");
    db.save_binary(&path).await.unwrap();

    let db2 = NetDb::new();
    db2.load_binary(&path).await.unwrap();
    assert_eq!(db2.count().await, 1);
    // The key is recomputed on load as the RouterHash, and the search index follows.
    assert!(db2.get(&hash).await.is_some());
    let search = db2.inner.read().await;
    assert!(search.resolve_pubkey_for_search(&pk).is_some());
}

#[test]
fn binary_save_counts_entries_removed_after_snapshot() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .expect("test runtime");
    rt.block_on(async {
        let db = NetDb::new();
        let mut hashes = Vec::with_capacity(513);
        for index in 0..513u16 {
            let local = test_destination(index);
            let ri = make_ri_with_identity(local.identity.clone(), "10.0.0.1", 10_000 + index);
            let hash = *ri.identity.ident_hash();
            assert!(db.insert(seal_with(ri, &local)).await.is_change());
            hashes.push(hash);
        }

        // Hold the only blocking thread so that `save_binary` snapshots the keys (513 of
        // them, two batches) but cannot write a record yet.
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let blocker = tokio::task::spawn_blocking(move || {
            started_tx.send(()).expect("signal blocking thread started");
            release_rx.recv().expect("wait for release");
        });
        started_rx.recv().expect("blocking thread started");

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("netdb.bin");
        let db = Arc::new(db);
        let save_db = Arc::clone(&db);
        let save_path = path.clone();
        let save = tokio::spawn(async move { save_db.save_binary(&save_path).await });
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(!save.is_finished(), "save must wait for the blocking thread");

        // The record disappears after the key snapshot, so one of the write batches has
        // nothing to serialize for it.
        assert!(db.remove(&hashes[0]).await.is_some());
        release_tx.send(()).expect("release blocking thread");
        blocker.await.expect("blocker task");
        save.await.expect("save task").expect("save_binary");

        let raw = std::fs::read(&path).unwrap();
        let stored = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
        assert_eq!(stored, 512, "header must count the entries actually written");

        let loaded = NetDb::new();
        loaded
            .load_binary(&path)
            .await
            .expect("snapshot with the corrected count loads");
        assert_eq!(loaded.count().await, 512);
        assert!(loaded.get(&hashes[0]).await.is_none());
    });
}

#[tokio::test]
async fn binary_save_empty_database_writes_zero_count() {
    let db = NetDb::new();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("netdb.bin");
    db.save_binary(&path).await.unwrap();

    let raw = std::fs::read(&path).unwrap();
    assert_eq!(raw.len(), 4);
    assert_eq!(u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]), 0);

    let loaded = NetDb::new();
    loaded.load_binary(&path).await.unwrap();
    assert_eq!(loaded.count().await, 0);
}

#[tokio::test]
async fn binary_save_failure_keeps_previous_snapshot() {
    let db = NetDb::new();
    let ri = make_ri(0x55, "10.0.0.5", 5555);
    let hash = *ri.identity.ident_hash();
    db.insert(seal_test(ri, 0x55)).await;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("netdb.bin");
    db.save_binary(&path).await.unwrap();
    let before = std::fs::read(&path).unwrap();

    // An unusable temp path makes the next save fail before the atomic rename can
    // touch the published snapshot.
    std::fs::create_dir(temp_path(&path)).unwrap();
    assert!(db.save_binary(&path).await.is_err());

    let after = std::fs::read(&path).unwrap();
    assert_eq!(after, before, "the previous snapshot must stay intact");
    let loaded = NetDb::new();
    loaded
        .load_binary(&path)
        .await
        .expect("the previous snapshot still loads");
    assert_eq!(loaded.count().await, 1);
    assert!(loaded.get(&hash).await.is_some());
}

#[tokio::test]
async fn json_roundtrip() {
    let db = NetDb::new();
    let ri = make_ri(0x40, "10.0.0.2", 8888);
    let pk = *ri.identity.public_key();
    let hash = *ri.identity.ident_hash();
    db.insert(seal_test(ri.clone(), 0x40)).await;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("netdb.json");
    db.save_to(&path).await.unwrap();

    let db2 = NetDb::new();
    db2.load_from(&path).await.unwrap();
    assert_eq!(db2.count().await, 1);
    assert!(db2.get(&hash).await.is_some());
    let search = db2.inner.read().await;
    assert!(search.resolve_pubkey_for_search(&pk).is_some());
}

#[tokio::test]
async fn load_nonexistent_file() {
    let db = NetDb::new();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nonexistent.json");
    // This should not raise an error.
    db.load_from(&path).await.unwrap();
    assert_eq!(db.count().await, 0);
}

#[tokio::test]
async fn floodfill_routers_filtered_by_caps() {
    let db = NetDb::new();
    let mut ff = make_ri(0x11, "203.0.113.1", 2048);
    ff.add_cap('f');
    let normal = make_ri(0x22, "203.0.113.2", 2048);
    db.insert(seal_test(ff.clone(), 0x11)).await;
    db.insert(seal_test(normal.clone(), 0x22)).await;

    let floodfills = db.floodfill_routers().await;
    assert_eq!(floodfills.len(), 1);
    assert_eq!(floodfills[0].identity.public_key(), ff.identity.public_key());
    assert!(ff.is_floodfill());
    assert!(!normal.is_floodfill());
    // The allocation-free count matches the hash list, number for number.
    assert_eq!(db.floodfill_count().await, db.floodfill_hashes().await.len());
    assert_eq!(db.floodfill_count().await, 1);
}

#[tokio::test]
async fn closest_floodfills_ordered_by_xor_distance() {
    let db = NetDb::new();
    // Three floodfills; the ordering is by XOR distance of the daily routing key over
    // the RouterHashes, unrelated to the byte value of the raw keys and rotating
    // daily, following the reference `CreateRoutingKey` rule.
    let mut f1 = make_ri(0x01, "203.0.113.1", 2048);
    let f2 = make_ri(0x02, "203.0.113.2", 2048);
    let f5 = make_ri(0x05, "203.0.113.5", 2048);
    f1.add_cap('f');
    let mut f2 = f2;
    let mut f5 = f5;
    f2.add_cap('f');
    f5.add_cap('f');

    // The expectation is the three RouterHashes sorted by XOR distance of the routing
    // key to the target.
    let target = [0x00u8; 32];
    let dest_key = floodfill::daily_routing_key(&target);
    let mut expected: Vec<([u8; 32], [u8; 32])> = [&f1, &f2, &f5]
        .iter()
        .map(|ri| {
            let h = *ri.identity.ident_hash();
            (h, floodfill::xor_distance(&dest_key, &h))
        })
        .collect();
    expected.sort_by(|a, b| floodfill::compare_be(&a.1, &b.1));

    db.insert(seal_test(f1, 0x01)).await;
    db.insert(seal_test(f2, 0x02)).await;
    db.insert(seal_test(f5, 0x05)).await;

    let closest = db.closest_floodfills(&target, 2).await;
    assert_eq!(closest.len(), 2);
    assert_eq!(closest[0].identity.ident_hash(), &expected[0].0);
    assert_eq!(closest[1].identity.ident_hash(), &expected[1].0);
    // All three are returned when more are asked for than exist.
    let all = db.closest_floodfills(&target, 10).await;
    assert_eq!(all.len(), 3);
    let hashes: Vec<&[u8; 32]> = all.iter().map(|r| r.identity.ident_hash()).collect();
    for (h, _) in &expected {
        assert!(hashes.contains(&h));
    }
}

/// The age histogram is what decides whether the refresh task is really replacing old copies, so its bucket boundaries must be exact, not approximate.
#[tokio::test]
async fn age_histogram_buckets_by_publication_age() {
    let db = NetDb::new();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    for (pk, age_secs) in [
        (0x40u8, 60u64),
        (0x41, 3_599),
        (0x42, 3_601),
        (0x43, 7_199),
        (0x44, 7_201),
        (0x45, 21_599),
        (0x46, 21_601),
    ] {
        let mut ri = make_ri(pk, "10.0.0.1", 9000 + pk as u16);
        ri.timestamp = now - age_secs * 1000;
        db.insert(seal_test(ri, pk)).await;
    }
    assert_eq!(db.age_histogram().await, (2, 2, 2, 1));
}

/// The rejection reason must be observable: "malformed" and "expired" mean very
/// different things, a parser gap versus a peer publishing stale data, and the
/// caller's WARN shows neither. Measured 2026-11-30: 109 rejections in 100 minutes
/// all logged identically.
#[test]
fn a_rejected_lease_set_reports_whether_it_was_expired_or_malformed() {
    use i2p_core::destination::LocalDestination;
    use i2p_core::ls2::Lease2;

    let dest = LocalDestination::generate();
    let now = 1_800_000_000u64;
    // A still-valid set is accepted, with nothing reported.
    let lease = Lease2::new([7u8; 32], 0x1234, (now + 300) as u32);
    let good = dest.build_ls2(&[lease], now as u32, 600).unwrap();
    assert!(leaseset_expiry_ms(3, &good, now * 1000).is_some());

    // The same set asked about long after its leases ended is rejected by the
    // verifier itself ("published time is too old") and reported as "stale" rather
    // than "malformed".
    let key = *dest.ident_hash();
    assert!(leaseset_meta(key, 3, &good, (now + 3_600) * 1000).is_none());

    // Truncated bytes are "malformed", not stale or expired, since the parser never reaches a verdict on them.
    let mut broken = good.clone();
    broken.truncate(broken.len() / 2);
    assert!(leaseset_meta(key, 3, &broken, now * 1000).is_none());

    // The throttle is per (key, reason): a fresh key reports each reason once, and
    // this key's two reports are already spent above.
    assert!(!first_leaseset_reject_report(&key, "stale"));
    assert!(!first_leaseset_reject_report(&key, "malformed"));
    let other = [0x5Au8; 32];
    assert!(first_leaseset_reject_report(&other, "malformed"));
    assert!(first_leaseset_reject_report(&other, "stale"));
    assert!(first_leaseset_reject_report(&other, "expired"));
    assert!(!first_leaseset_reject_report(&other, "stale"));
}

/// `stale_router_keys` drives the NetDB refresh task, so its two contracts matter:
/// only entries past the cutoff come back (a refresh re-fetches what we already
/// hold, so a fresh copy must never be re-requested), and they come back
/// oldest-first so successive passes walk the table without needing a cursor.
#[tokio::test]
async fn stale_router_keys_returns_oldest_past_cutoff() {
    let db = NetDb::new();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let mut r_is = Vec::new();
    for (pk, age_mins) in [(0x10u8, 300u64), (0x20, 180), (0x30, 10)] {
        let mut ri = make_ri(pk, "10.0.0.1", 9000 + pk as u16);
        ri.timestamp = now - age_mins * 60 * 1000;
        db.insert(seal_test(ri.clone(), pk)).await;
        r_is.push(ri);
    }
    // Two hours: everything inserted is either 5 h, 3 h or 10 min old.
    let cutoff = now - 2 * 60 * 60 * 1000;
    let stale = db.stale_router_keys(cutoff, 10).await;
    assert_eq!(
        stale.iter().map(|(h, _)| *h).collect::<Vec<_>>(),
        vec![*r_is[0].identity.ident_hash(), *r_is[1].identity.ident_hash()],
        "only the two entries older than the cutoff, oldest first"
    );
    assert_eq!(stale[0].1, r_is[0].timestamp);
    // The limit bounds the work per pass and keeps the oldest ones in view.
    let one = db.stale_router_keys(cutoff, 1).await;
    assert_eq!(one.len(), 1);
    assert_eq!(one[0].0, *r_is[0].identity.ident_hash());
    // Nothing is due when the cutoff predates every entry, so the answer stays empty.
    assert!(db.stale_router_keys(now - 24 * 60 * 60 * 1000, 10)
        .await
        .is_empty());
}

/// Two signed sets for **one** destination: `fresh` published now and `stale`
/// published five minutes earlier. Both are valid, only the expiration tells them
/// apart, which is exactly the "two versions in reverse order" case.
fn make_ls2_pair(now: u64) -> (Vec<u8>, Vec<u8>, [u8; 32]) {
    use i2p_core::ls2::{build_signed_ls2, Lease2};
    let signing = i2p_core::ed25519_dalek::SigningKey::generate(&mut rand::rng());
    let identity =
        IdentityEx::new_ed25519_x25519(&[0x33u8; 32], &signing.verifying_key().to_bytes());
    let build = |published: u32| {
        build_signed_ls2(
            &identity,
            &signing,
            published,
            600,
            &[Lease2::new([0xAAu8; 32], 7, published + 590)],
            &[],
            &[],
        )
        .expect("build LS2")
    };
    let published = (now / 1000) as u32;
    let fresh = build(published);
    let stale = build(published - 300);
    let key = *i2p_core::ls2::LeaseSet2::parse(&fresh)
        .expect("parse LS2")
        .destination
        .ident_hash();
    (fresh, stale, key)
}

/// The parse and signature check must not need the exclusive lock. The test holds a
/// read guard, as a concurrent lookup would, and waits for the verification counter
/// to move: verification proceeds while the store's write is still queued behind
/// that guard. With the old code the write came first and the counter would never
/// advance.
#[tokio::test]
async fn lease_set_verification_does_not_hold_the_exclusive_lock() {
    let db = NetDb::new();
    let (fresh, _, key) = make_ls2_pair(now_ms());
    let guard = db.inner.read().await;
    let store = db.clone();
    let task = tokio::spawn(async move { store.store_leaseset(key, 3, fresh).await });
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while db.verifications_started() == 0 {
        assert!(
            std::time::Instant::now() < deadline,
            "the verification never started; it is waiting for the table lock"
        );
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    // Only the commit still needs the write; releasing it finishes the store without
    // another verification.
    let verifications = db.verifications_started();
    drop(guard);
    let outcome = task.await.expect("store task");
    assert!(outcome.is_change(), "{outcome:?}");
    assert_eq!(db.verifications_started(), verifications);
}

/// Two verifications that finish in reverse order must leave the fresh record
/// stored. The older token commits *second* here, which is the order the lock
/// cannot control.
#[tokio::test]
async fn reverse_order_commits_keep_the_fresh_record() {
    let db = NetDb::new();
    let now = now_ms();
    let (fresh, stale, key) = make_ls2_pair(now);
    let fresh_expiry = leaseset_expiry_ms(3, &fresh, now).expect("fresh valid");
    let stale_expiry = leaseset_expiry_ms(3, &stale, now).expect("stale valid");
    assert!(stale_expiry < fresh_expiry);

    let v_fresh = db
        .verify_leaseset(key, 3, fresh.clone())
        .await
        .expect("fresh verifies");
    let v_stale = db
        .verify_leaseset(key, 3, stale)
        .await
        .expect("stale verifies");
    assert_eq!(
        db.commit_leaseset(key, v_fresh).await,
        LeaseSetStore::Inserted {
            expires_ms: fresh_expiry
        }
    );
    // The stale verification finishes second and must not win, despite arriving last.
    assert_eq!(
        db.commit_leaseset(key, v_stale).await,
        LeaseSetStore::Unchanged {
            expires_ms: fresh_expiry
        }
    );
    assert_eq!(db.get_leaseset(&key).await.expect("stored").1, fresh);
}

/// A lease set that expires while it waits for the write is rejected at commit
/// time, not stored stale (freshness is re-checked under the short write).
#[tokio::test]
async fn a_set_that_expires_before_the_commit_is_rejected() {
    let db = NetDb::new();
    let now = now_ms();
    let (fresh, _, key) = make_ls2_pair(now);
    let verified = db
        .verify_leaseset(key, 3, fresh)
        .await
        .expect("verifies");
    // Commit "ten minutes later", past `published + expires`.
    let mut store = db.inner.write().await;
    let outcome = store.commit_leaseset(key, verified, now + 10 * 60 * 1000, true);
    assert_eq!(outcome, LeaseSetStore::Rejected);
    assert_eq!(store.leasesets.len(), 0);
}

/// A set learned outside a published network store -- a garlic clove, a search
/// answer, a decrypted inner set or a local `dontPublishLeaseSet` registration --
/// is usable inside the router but is never handed to an external `DatabaseLookup`.
/// The same bytes arriving later as a published store upgrade the entry.
#[tokio::test]
async fn a_private_lease_set_is_not_served_and_a_published_store_upgrades_it() {
    let db = NetDb::new();
    let now = now_ms();
    let (fresh, _, key) = make_ls2_pair(now);

    assert!(db
        .store_private_leaseset(key, 3, fresh.clone())
        .await
        .is_valid());
    assert!(db.get_leaseset(&key).await.is_some(), "usable locally");
    assert!(
        db.get_published_leaseset(&key).await.is_none(),
        "a privately learned set must not answer an external lookup"
    );
    assert!(!db.leaseset_is_published(&key).await);

    // The same bytes as a published store: the entry becomes servable without
    // re-verification and without a table change.
    assert!(db.store_leaseset(key, 3, fresh).await.is_valid());
    assert!(
        db.get_published_leaseset(&key).await.is_some(),
        "a published store upgrades the copy learned privately"
    );
    assert!(db.leaseset_is_published(&key).await);
}

/// Incremental `total_leaseset_bytes` stays exact across insert, replace, remove
/// and prune without scanning `leasesets` in `memory_stats`.
#[tokio::test]
async fn stage9_incremental_leaseset_bytes_tracks_all_mutations() {
    let db = NetDb::new();
    let now = now_ms();
    let (fresh, stale, key) = make_ls2_pair(now);
    assert_eq!(db.memory_stats().await.leaseset_bytes, 0);

    assert!(db.store_leaseset(key, 3, stale.clone()).await.is_valid());
    assert_eq!(db.memory_stats().await.leaseset_bytes, stale.len());

    // The entry is replaced with a newer LeaseSet of possibly different length.
    assert!(db.store_leaseset(key, 3, fresh.clone()).await.is_valid());
    assert_eq!(db.memory_stats().await.leaseset_bytes, fresh.len());

    // Removal returns the counter cleanly to 0.
    assert!(db.remove_leaseset(&key).await);
    assert_eq!(db.memory_stats().await.leaseset_bytes, 0);

    // The entry is re-inserted and then expired through `prune_leasesets`.
    assert!(db.store_leaseset(key, 3, fresh.clone()).await.is_valid());
    assert_eq!(db.memory_stats().await.leaseset_bytes, fresh.len());
    {
        let mut store = db.inner.write().await;
        store.leasesets.get_mut(&key).unwrap().expires_ms = 1;
        assert_eq!(store.prune_leasesets(), 1);
        assert_eq!(store.total_leaseset_bytes, 0);
    }
    assert_eq!(db.memory_stats().await.leaseset_bytes, 0);
}

/// A repeated set is `Unchanged`, a newer one `Replaced`, and only a real change
/// may count as a store.
#[tokio::test]
async fn a_repeated_store_is_unchanged_and_a_newer_one_replaces() {
    let db = NetDb::new();
    let now = now_ms();
    let (fresh, stale, key) = make_ls2_pair(now);
    let stale_expiry = leaseset_expiry_ms(3, &stale, now).expect("stale valid");
    assert_eq!(
        db.store_leaseset(key, 3, stale.clone()).await,
        LeaseSetStore::Inserted {
            expires_ms: stale_expiry
        }
    );
    // The same bytes twice: valid, but nothing changed, so the table stays as it was.
    let duplicate = db.store_leaseset(key, 3, stale).await;
    assert_eq!(
        duplicate,
        LeaseSetStore::Unchanged {
            expires_ms: stale_expiry
        }
    );
    assert!(duplicate.is_valid() && !duplicate.is_change());
    let replaced = db.store_leaseset(key, 3, fresh.clone()).await;
    assert!(
        matches!(replaced, LeaseSetStore::Replaced { previous_expires_ms, .. } if previous_expires_ms == stale_expiry),
        "{replaced:?}"
    );
    assert!(replaced.is_change());
    // And repeating the newer one is unchanged again, the second word adding nothing.
    assert!(!db.store_leaseset(key, 3, fresh).await.is_change());
}

/// An exact copy of already-verified bytes is accepted without another signature
/// check; any difference -- signed content, signature, type -- takes the normal
/// verification path.
#[tokio::test]
async fn an_exact_copy_skips_verification_and_a_changed_copy_does_not() {
    let db = NetDb::new();
    let (fresh, _, key) = make_ls2_pair(now_ms());
    assert!(db
        .store_leaseset(key, 3, fresh.clone())
        .await
        .is_change());
    let verified = db.verifications_started();
    assert!(verified > 0);
    assert!(!db.store_leaseset(key, 3, fresh.clone()).await.is_change());
    assert_eq!(
        db.verifications_started(),
        verified,
        "an exact copy must not repeat the cryptography"
    );
    // One flipped signature bit is a different value: the header still names the same
    // key, so it takes the full verification and is rejected, not accepted as "the
    // same set".
    let mut tampered = fresh.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    assert!(!db.store_leaseset(key, 3, tampered).await.is_valid());
    assert_eq!(db.verifications_started(), verified + 1);
    // Same bytes under another store type are a different value too: the ELS2 parser
    // rejects them, so this one pays a verification attempt and is refused there.
    let started = db.verifications_started();
    assert!(!db.store_leaseset(key, 5, fresh).await.is_valid());
    assert_eq!(db.verifications_started(), started + 1);
}

/// The number of concurrent verifications and the bytes they cover are bounded, and
/// both budgets are returned when a verification ends.
#[tokio::test]
async fn the_verify_gate_bounds_slots_and_bytes() {
    let gate = Arc::new(VerifyGate::new());
    let total_units = MAX_LEASESET_VERIFY_BYTES / LEASESET_VERIFY_BYTE_UNIT;
    assert_eq!(gate.free_units(), total_units);

    let mut held = Vec::new();
    for _ in 0..MAX_CONCURRENT_LEASESET_VERIFY {
        held.push(gate.reserve(64, false).await);
    }
    assert!(
        tokio::time::timeout(
            std::time::Duration::from_millis(100),
            gate.reserve(64, false)
        )
        .await
        .is_err(),
        "every remote slot is taken, the next verification must wait"
    );
    // The local slot is still free while every remote slot is held, so a local
    // publication never waits behind a burst of stores.
    let local = tokio::time::timeout(
        std::time::Duration::from_millis(100),
        gate.reserve(64, true),
    )
    .await
    .expect("the local slot is reserved for local publications");
    drop(local);
    held.pop();
    assert!(
        tokio::time::timeout(std::time::Duration::from_secs(2), gate.reserve(64, false))
            .await
            .is_ok(),
        "a freed slot is handed to the waiter"
    );
    drop(held);

    // A large payload is charged against the byte budget in units and released on
    // drop. It is capped at one slot's share (all slots, remote and local), so the
    // budget can always satisfy every slot holder and no deadlock can arise.
    let per_slot = total_units / (MAX_CONCURRENT_LEASESET_VERIFY + MAX_CONCURRENT_LOCAL_VERIFY);
    let big = gate.reserve(MAX_LEASESET_VERIFY_BYTES, false).await;
    assert_eq!(gate.free_units(), total_units - per_slot);
    drop(big);
    assert_eq!(gate.free_units(), total_units);
    // The non-blocking form refuses instead of waiting, leaving the choice to its caller.
    let mut blocking = Vec::new();
    for _ in 0..MAX_CONCURRENT_LEASESET_VERIFY {
        blocking.push(gate.try_reserve(64, false).expect("slot free"));
    }
    assert!(gate.try_reserve(64, false).is_none());
    assert!(gate.try_reserve(64, true).is_some());
}

/// Stores of distinct sets that arrive together all land: the gate bounds the
/// work, it does not drop stores.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_stores_of_distinct_sets_all_land() {
    let db = NetDb::new();
    let published = (now_ms() / 1000) as u32;
    let sets: Vec<(Vec<u8>, [u8; 32])> = (0..16)
        .map(|_| {
            let value = make_ls2(published, 600);
            let key = *i2p_core::ls2::LeaseSet2::parse(&value)
                .expect("parse LS2")
                .destination
                .ident_hash();
            (value, key)
        })
        .collect();
    let mut tasks = Vec::new();
    for (value, key) in sets {
        let db = db.clone();
        tasks.push(tokio::spawn(
            async move { db.store_leaseset(key, 3, value).await },
        ));
    }
    for task in tasks {
        assert!(task.await.expect("store task").is_change());
    }
    assert_eq!(db.leaseset_count().await, 16);
}

/// O(log n) eviction index keeps floodfills ahead of older plain routers,
/// stays synchronized across timestamp updates/removals, and `remove_no_decode`
/// removes entries without decoding.
#[tokio::test]
async fn router_cap_btree_evicts_oldest_plain_first_and_stays_in_sync() {
    let db = NetDb::new();
    db.set_max_routers(3).await;
    let base_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
        - 60_000;

    let mut ff_old = make_ri(1, "198.51.100.1", 9001);
    ff_old.properties.insert("caps".into(), "fX".into());
    ff_old.timestamp = base_ts;

    let mut plain_old = make_ri(2, "198.51.100.2", 9002);
    plain_old.timestamp = base_ts + 1_000;
    let mut plain_mid = make_ri(3, "198.51.100.3", 9003);
    plain_mid.timestamp = base_ts + 2_000;
    let mut plain_new = make_ri(4, "198.51.100.4", 9004);
    plain_new.timestamp = base_ts + 3_000;

    let ff_hash = *ff_old.identity.ident_hash();
    let old_hash = *plain_old.identity.ident_hash();
    let mid_hash = *plain_mid.identity.ident_hash();
    let new_hash = *plain_new.identity.ident_hash();

    db.insert(seal_test(ff_old, 1)).await;
    db.insert(seal_test(plain_old, 2)).await;
    db.insert(seal_test(plain_mid, 3)).await;
    assert_eq!(db.count().await, 3);

    // Inserting a 4th router must evict `plain_old` even though `ff_old` is older.
    db.insert(seal_test(plain_new, 4)).await;
    assert_eq!(db.count().await, 3);
    assert!(db.contains_router(&ff_hash).await);
    assert!(!db.contains_router(&old_hash).await);
    assert!(db.contains_router(&mid_hash).await);
    assert!(db.contains_router(&new_hash).await);

    // `remove_no_decode` drops an entry and returns false on a second removal.
    assert!(db.remove_no_decode(&mid_hash).await);
    assert!(!db.remove_no_decode(&mid_hash).await);
    assert_eq!(db.count().await, 2);
}

/// Bounded top-k `closest_non_floodfill` and `closest_floodfill_hashes` match
/// the legacy full-Vec selection identically without allocating all keys.
#[tokio::test]
async fn closest_non_floodfill_and_floodfill_hashes_match_reference_selection() {
    let db = NetDb::new();
    let mut own_hash = [0u8; 32];
    for seed in 1u8..=12 {
        let mut ri = make_ri(seed, &format!("198.51.100.{seed}"), 9000 + u16::from(seed));
        if seed % 3 == 0 {
            ri.properties.insert("caps".into(), "fX".into());
        }
        if seed == 1 {
            own_hash = *ri.identity.ident_hash();
        }
        db.insert(seal_test(ri, seed)).await;
    }

    let target = [0x42u8; 32];
    let mut excluded = std::collections::HashSet::new();
    let all_plain = db.exploratory_candidates(&own_hash, &excluded).await;
    if let Some(&first) = all_plain.first() {
        excluded.insert(first);
    }
    let expected_plain = floodfill::find_closest(
        &target,
        &db.exploratory_candidates(&own_hash, &excluded).await,
        4,
    );
    let actual_plain = db
        .closest_non_floodfill(&target, 4, &own_hash, &excluded)
        .await;
    assert_eq!(actual_plain, expected_plain);

    let expected_ff: Vec<[u8; 32]> = db
        .closest_floodfills(&target, 3)
        .await
        .into_iter()
        .map(|ri| *ri.identity.ident_hash())
        .collect();
    let actual_ff = db.closest_floodfill_hashes(&target, 3).await;
    assert_eq!(actual_ff, expected_ff);
}

/// `stale_router_keys` merges the plain and floodfill timestamp indices in
/// `O(limit)` and returns oldest-first entries strictly below `cutoff_ms`.
#[tokio::test]
async fn stale_router_keys_merges_plain_and_floodfill_oldest_first() {
    let db = NetDb::new();
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let specs: &[(u8, bool, u64)] = &[
        (1, false, now_ms - 50_000),
        (2, true, now_ms - 40_000),
        (3, false, now_ms - 30_000),
        (4, true, now_ms - 20_000),
        (5, false, now_ms - 5_000),
    ];
    let mut hashes = Vec::new();
    for &(seed, is_ff, ts) in specs {
        let mut ri = make_ri(seed, &format!("198.51.100.{seed}"), 9100 + u16::from(seed));
        ri.timestamp = ts;
        if is_ff {
            ri.properties.insert("caps".into(), "fX".into());
        }
        hashes.push((*ri.identity.ident_hash(), ts));
        db.insert(seal_test(ri, seed)).await;
    }

    let cutoff = now_ms - 10_000;
    let top3 = db.stale_router_keys(cutoff, 3).await;
    assert_eq!(top3, vec![hashes[0], hashes[1], hashes[2]]);

    let all_stale = db.stale_router_keys(cutoff, 10).await;
    assert_eq!(all_stale, vec![hashes[0], hashes[1], hashes[2], hashes[3]]);
    assert!(db.stale_router_keys(now_ms - 60_000, 5).await.is_empty());
}
