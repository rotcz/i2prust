use super::*;
use i2p_config::ConfigBuilder;
use i2p_core::ed25519_dalek::SigningKey;
use i2p_core::els2::{
    build_encrypted_ls2, build_inner_ls2, build_inner_meta_ls2, AuthKeys, InnerKind,
};
use i2p_core::identity::IdentityEx;
use i2p_core::ls2::{Lease2, LeaseSet2, MetaLease2};
use i2p_crypto::keys::RouterKeys;

/// The fixed publication date, 2027-01-01 00:00:00 UTC.
const PUBLISHED: u32 = 1_798_761_600;

/// Builds a private-address case as
/// `(b33 name, store hash, ELS2 value, inner destination hash)`, the last
/// being the REAL destination; `published` must equal the date the lookup
/// will use, which is today for the NetDB test.
fn build_case(published: u32) -> (String, [u8; 32], Vec<u8>, [u8; 32]) {
    build_case_with(published, AuthKeys::None)
}

/// The same construction as [`build_case`], with an explicit client-auth
/// configuration.
fn build_case_with(
    published: u32,
    auth: AuthKeys<'_>,
) -> (String, [u8; 32], Vec<u8>, [u8; 32]) {
    build_case_full(published, 600, auth)
}

/// The same construction as [`build_case_with`], with an explicit lifetime
/// for the inner LS2, given in seconds.
fn build_case_full(
    published: u32,
    inner_expires_secs: u16,
    auth: AuthKeys<'_>,
) -> (String, [u8; 32], Vec<u8>, [u8; 32]) {
    let signing = SigningKey::generate(&mut rand::rng());
    let dest = IdentityEx::new_ed25519_x25519(&[7u8; 32], &signing.verifying_key().to_bytes());
    let key = BlindedPublicKey::from_identity(&dest, false).expect("blinded key");
    let date = date_string(published as u64);
    let scalar = signing.to_scalar().to_bytes();
    // The inner lease set is the REAL destination's LS2 signed with its real
    // key: the published convention embeds the ready standard buffer, while
    // signing the inner set directly uses the unblinded key.
    let inner = build_inner_ls2(
        &dest,
        &signing,
        published,
        inner_expires_secs,
        &[Lease2::new([2u8; 32], 5, published + 400)],
        &[],
        &[],
    )
    .expect("inner lease set");
    let els2 = build_encrypted_ls2(
        &key,
        &scalar,
        InnerKind::Standard,
        &inner,
        published,
        600,
        auth,
    )
    .expect("encrypted lease set");
    let name = format!("{}.b32.i2p", key.to_b33().expect("b33"));
    let store_hash = key.store_hash(&date).expect("store hash");
    (name, store_hash, els2, *dest.ident_hash())
}

/// Builds a meta-inner case as `(b33 name, store hash, ELS2 value)`.
fn build_meta_case(
    published: u32,
    entries: &[MetaLease2],
    revocations: &[[u8; 32]],
) -> (String, [u8; 32], Vec<u8>) {
    let signing = SigningKey::generate(&mut rand::rng());
    let dest = IdentityEx::new_ed25519_x25519(&[7u8; 32], &signing.verifying_key().to_bytes());
    let key = BlindedPublicKey::from_identity(&dest, false).expect("blinded key");
    let date = date_string(published as u64);
    let scalar = signing.to_scalar().to_bytes();
    let inner =
        build_inner_meta_ls2(&dest, &signing, published, 600, entries, revocations, &[])
            .expect("inner meta lease set");
    let els2 = build_encrypted_ls2(
        &key,
        &scalar,
        InnerKind::Meta,
        &inner,
        published,
        600,
        AuthKeys::None,
    )
    .expect("encrypted lease set");
    let name = format!("{}.b32.i2p", key.to_b33().expect("b33"));
    let store_hash = key.store_hash(&date).expect("store hash");
    (name, store_hash, els2)
}

fn make_context() -> RouterContext {
    let keys = RouterKeys::generate();
    let (pub_key, sign_key) = keys.router_identity();
    let identity = IdentityEx::new_ed25519_x25519(&pub_key, &sign_key);
    RouterContext::new(identity, keys, ConfigBuilder::default().build())
}

#[test]
fn decrypts_inner_lease_set_from_b32_name() {
    let (name, _, els2, inner_hash) = build_case(PUBLISHED);
    let key = BlindedPublicKey::from_b33(&name).expect("parse .b32.i2p name");
    match decrypt_els2_value(&key, &els2, PUBLISHED as u64 + 10, None).expect("decrypt") {
        DecryptedEls2::Standard(hash, ls2_bytes) => {
            assert_eq!(hash, inner_hash);
            let ls2 = LeaseSet2::parse_and_verify_at(&ls2_bytes, PUBLISHED as u64)
                .expect("inner LS2 verifies");
            assert_eq!(*ls2.destination.ident_hash(), inner_hash);
            assert_eq!(ls2.leases.len(), 1);
            assert_eq!(ls2.leases[0].tunnel_id, 5);
        }
        other => panic!("expected a standard inner, got {other:?}"),
    }
}

#[test]
fn rejects_a_different_b33_address() {
    let (_, _, els2, _) = build_case(PUBLISHED);
    // A b33 blinder derived from a second, unrelated destination must not be
    // able to decrypt it.
    let other = SigningKey::generate(&mut rand::rng());
    let other_dest =
        IdentityEx::new_ed25519_x25519(&[8u8; 32], &other.verifying_key().to_bytes());
    let other_key = BlindedPublicKey::from_identity(&other_dest, false).unwrap();
    let err = decrypt_els2_value(&other_key, &els2, PUBLISHED as u64 + 10, None).unwrap_err();
    assert!(
        err.to_string().contains("does not match"),
        "unexpected error: {err}"
    );
}

#[test]
fn meta_inner_selects_valid_entry() {
    let valid = [0x01u8; 32];
    let entries = [
        // Lowest cost, yet already expired at the decrypt clock of PUBLISHED + 10,
        // so it must be skipped.
        MetaLease2::new([0x02u8; 32], [0; 3], 0, PUBLISHED + 5),
        // Lowest cost and still valid, but revoked, so it too must be skipped.
        MetaLease2::new([0x03u8; 32], [0; 3], 0, PUBLISHED + 300),
        // The deterministic pick is the lowest cost among the remaining entries.
        MetaLease2::new(valid, [0; 3], 1, PUBLISHED + 300),
        MetaLease2::new([0x04u8; 32], [0; 3], 2, PUBLISHED + 300),
    ];
    let (name, _, els2) = build_meta_case(PUBLISHED, &entries, &[[0x03u8; 32]]);
    let key = BlindedPublicKey::from_b33(&name).expect("parse name");
    match decrypt_els2_value(&key, &els2, PUBLISHED as u64 + 10, None).expect("decrypt") {
        DecryptedEls2::MetaSub(hash) => assert_eq!(hash, valid),
        other => panic!("expected a meta sub-destination, got {other:?}"),
    }
}

/// The synchronous fast path answers from an ELS2 that is already stored and
/// injects its inner lease set into the NetDB beneath the inner hash.
#[tokio::test]
async fn resolve_cached_reads_the_stored_lease_set() {
    // The lookup uses TODAY's date, hence the daily blinded key, so the case
    // must be published for that date.
    let now = crate::dest::now_secs() as u32;
    let (name, store_hash, els2, inner_hash) = build_case(now);
    let netdb = NetDb::new();
    assert!(netdb
        .store_leaseset(store_hash, STORE_TYPE_ENCRYPTED_LEASESET2, els2)
        .await
        .is_valid(), "ELS2 accepted by the NetDB");

    let resolver = B33Resolver::new(netdb.clone(), make_context(), TunnelManager::new());
    assert_eq!(resolver.resolve_cached(&name), Some(inner_hash));

    let (store_type, _) = netdb
        .get_leaseset(&inner_hash)
        .await
        .expect("inner lease set injected");
    assert_eq!(store_type, STORE_TYPE_STANDARD_LEASESET2);
    // The cached alias path answers a second time while the inner set remains
    // live.
    assert_eq!(resolver.resolve_cached(&name), Some(inner_hash));
}

/// A day-long alias must not outlive the inner lease set it points: once the inner
/// LS2 has gone from the NetDB, the name has to be resolved again by re-fetching
/// and re-decrypting the ELS2 rather than handing the dead hash to the send path.
#[tokio::test]
async fn resolve_cached_refreshes_an_expired_inner_lease_set() {
    let now = crate::dest::now_secs() as u32;
    // An inner LS2 expiring inside `LEASE_ENDDATE_THRESHOLD` is accepted now and
    // dropped by the next maintenance pass, which is exactly how a 10-minute
    // inner set looks once it has run out.
    let (name, store_hash, els2, inner_hash) = build_case_full(now, 30, AuthKeys::None);
    let netdb = NetDb::new();
    assert!(netdb
        .store_leaseset(store_hash, STORE_TYPE_ENCRYPTED_LEASESET2, els2)
        .await
        .is_valid(), "ELS2 stored");

    let resolver = B33Resolver::new(netdb.clone(), make_context(), TunnelManager::new());
    assert_eq!(resolver.resolve_cached(&name), Some(inner_hash));
    assert!(netdb.get_leaseset(&inner_hash).await.is_some());

    // Once the inner lease set expires, the alias must no longer serve it.
    assert_eq!(netdb.prune_leasesets().await, 1, "only the inner LS2 is pruned");
    assert_eq!(
        resolver.resolve_cached(&name),
        None,
        "an expired inner lease set must not be served from the alias cache"
    );

    // The still-valid ELS2 is decrypted once more and the inner set is
    // reinstalled under the same hash.
    assert_eq!(resolver.resolve_cached(&name), Some(inner_hash));
    assert!(netdb.get_leaseset(&inner_hash).await.is_some());
}

/// A lease set stored 50 ms into a resolution must be acted on at once, for the
/// poll wait is now a store notification rather than a 5 s tick.
#[tokio::test]
async fn resolve_background_wakes_on_the_leaseset_store() {
    let now = crate::dest::now_secs() as u32;
    let (name, store_hash, els2, inner_hash) = build_case(now);
    let netdb = NetDb::new();
    let resolver = B33Resolver::new(netdb.clone(), make_context(), TunnelManager::new());
    let key = BlindedPublicKey::from_b33(&name).expect("parse .b32.i2p name");
    let started = std::time::Instant::now();
    let task = tokio::spawn({
        let resolver = resolver.clone();
        async move { resolver.resolve_background(key, store_hash, None, false).await }
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(netdb
        .store_leaseset(store_hash, STORE_TYPE_ENCRYPTED_LEASESET2, els2)
        .await
        .is_valid(), "ELS2 stored");
    tokio::time::timeout(Duration::from_millis(200), task)
        .await
        .expect("the resolution woke up on the store, not on the 5 s tick")
        .expect("resolution task");
    assert!(
        started.elapsed() < Duration::from_millis(250),
        "resolution took {:?}",
        started.elapsed()
    );
    assert_eq!(
        netdb.get_leaseset(&inner_hash).await.map(|(t, _)| t),
        Some(STORE_TYPE_STANDARD_LEASESET2),
        "the inner lease set was installed"
    );
}

/// A forced refresh must ask the floodfills instead of serving the copy already in
/// the NetDB, since the proactive hot-path refresh once decrypted the old ELS2 and
/// returned without a single lookup.
#[tokio::test(start_paused = true)]
async fn forced_resolution_does_not_serve_the_cached_outer_lease_set() {
    let now = crate::dest::now_secs() as u32;
    let (name, store_hash, els2, inner_hash) = build_case(now);
    let netdb = NetDb::new();
    assert!(netdb
        .store_leaseset(store_hash, STORE_TYPE_ENCRYPTED_LEASESET2, els2)
        .await
        .is_valid(), "ELS2 stored");
    let resolver = B33Resolver::new(netdb.clone(), make_context(), TunnelManager::new());
    let key = BlindedPublicKey::from_b33(&name).expect("parse .b32.i2p name");

    // Without force, the cached copy is used without waiting for a lookup.
    let started = tokio::time::Instant::now();
    resolver
        .resolve_background(key.clone(), store_hash, None, false)
        .await;
    assert!(
        started.elapsed() < POLL_INTERVAL,
        "an unforced resolution serves the cached ELS2 at once"
    );
    assert!(netdb.get_leaseset(&inner_hash).await.is_some());

    // With force, the first pass sends a lookup and only the next pass
    // decrypts, so the resolution cannot finish before one poll interval has
    // passed.
    let started = tokio::time::Instant::now();
    resolver.resolve_background(key, store_hash, None, true).await;
    assert!(
        started.elapsed() >= POLL_INTERVAL,
        "a forced resolution asks the network before trusting the cache"
    );
}

/// The copy a forced refresh starts against is known to be stale: a NetDB-wide
/// store notification, for any destination, must not make the resolver accept that
/// same publication and stop after one lookup round.
#[tokio::test(start_paused = true)]
async fn a_forced_refresh_ignores_the_copy_it_started_against() {
    let now = crate::dest::now_secs() as u32;
    let (name, store_hash, els2, _inner_hash) = build_case(now);
    let netdb = NetDb::new();
    assert!(netdb
        .store_leaseset(store_hash, STORE_TYPE_ENCRYPTED_LEASESET2, els2)
        .await
        .is_valid(), "ELS2 stored");
    let resolver = B33Resolver::new(netdb.clone(), make_context(), TunnelManager::new());
    let key = BlindedPublicKey::from_b33(&name).expect("parse .b32.i2p name");
    let mut task = tokio::spawn({
        let resolver = resolver.clone();
        async move { resolver.resolve_background(key, store_hash, None, true).await }
    });
    // Store notifications for unrelated destinations wake the shared NetDB
    // notification, and each wake-up re-checks the table while the stale copy
    // must not count as an answer.
    for _ in 0..5 {
        netdb.leaseset_notify().notify_waiters();
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        !task.is_finished(),
        "the stale publication must not end the forced refresh"
    );
    // It keeps asking until the poll budget is exhausted and then gives up.
    tokio::time::timeout(Duration::from_secs(120), &mut task)
        .await
        .expect("the forced refresh finishes when no new copy arrives")
        .expect("resolution task");
}

/// When the cached outer ELS2 outlives the inner lease set it carries, the dead
/// copy is dropped from the NetDB; otherwise every resolution would decrypt the
/// same expired inner and never ask the floodfills.
#[tokio::test(start_paused = true)]
async fn a_dead_inner_lease_set_drops_the_outer_copy() {
    let now = crate::dest::now_secs() as u32;
    // Published 100 s ago with a 30 s inner lifetime, the outer set is still
    // valid while the inner set it carries has already expired.
    let (name, store_hash, els2, inner_hash) = build_case_full(now - 100, 30, AuthKeys::None);
    let netdb = NetDb::new();
    assert!(netdb
        .store_leaseset(store_hash, STORE_TYPE_ENCRYPTED_LEASESET2, els2)
        .await
        .is_valid(), "ELS2 stored");
    let resolver = B33Resolver::new(netdb.clone(), make_context(), TunnelManager::new());
    let key = BlindedPublicKey::from_b33(&name).expect("parse .b32.i2p name");
    resolver.resolve_background(key, store_hash, None, false).await;
    assert!(
        netdb.get_leaseset(&inner_hash).await.is_none(),
        "the expired inner lease set is not stored"
    );
    assert!(
        netdb.get_leaseset(&store_hash).await.is_none(),
        "the dead outer copy was dropped, so later resolutions ask the network"
    );
}

/// `refresh_if_blinded` is the send path's guard against asking the
/// floodfills for an ELS2 inner hash, and it must answer `true` exactly for
/// targets that this resolver has resolved from a b33 name.
#[tokio::test]
async fn refresh_if_blinded_only_matches_resolved_targets() {
    let now = crate::dest::now_secs() as u32;
    let (name, store_hash, els2, inner_hash) = build_case(now);
    let netdb = NetDb::new();
    assert!(netdb
        .store_leaseset(store_hash, STORE_TYPE_ENCRYPTED_LEASESET2, els2)
        .await
        .is_valid(), "ELS2 stored");
    let resolver = B33Resolver::new(netdb.clone(), make_context(), TunnelManager::new());
    assert!(!resolver.refresh_if_blinded(&inner_hash), "not resolved yet");
    assert_eq!(resolver.resolve_cached(&name), Some(inner_hash));
    assert!(
        resolver.refresh_if_blinded(&inner_hash),
        "a resolved ELS2 inner destination is refreshed through its blinded store"
    );
    assert!(
        !resolver.refresh_if_blinded(&[0xAB; 32]),
        "a plain destination is left to the ordinary lookup path"
    );
}

/// A meta inner resolves to the chosen sub-destination once that
/// destination's lease set is in the NetDB, since the send paths need the
/// sub lease set.
#[tokio::test]
async fn resolve_cached_meta_uses_the_sub_lease_set() {
    let now = crate::dest::now_secs() as u32;
    let sub_signing = SigningKey::generate(&mut rand::rng());
    let sub_dest =
        IdentityEx::new_ed25519_x25519(&[0x21u8; 32], &sub_signing.verifying_key().to_bytes());
    let sub_hash = *sub_dest.ident_hash();
    let entries = [MetaLease2::new(sub_hash, [0; 3], 1, now + 300)];
    let (name, store_hash, els2) = build_meta_case(now, &entries, &[]);
    let netdb = NetDb::new();
    assert!(netdb
        .store_leaseset(store_hash, STORE_TYPE_ENCRYPTED_LEASESET2, els2)
        .await
        .is_valid(), "ELS2 stored");

    let resolver = B33Resolver::new(netdb.clone(), make_context(), TunnelManager::new());
    // While the sub lease set is missing, a background fetch starts and no
    // answer is given yet.
    assert_eq!(resolver.resolve_cached(&name), None);
    // The prefetch completes out of band, standing in for the lookup reply that
    // would store the set in real operation.
    let sub_ls2 = i2p_core::ls2::build_signed_ls2(
        &sub_dest,
        &sub_signing,
        now,
        600,
        &[Lease2::new([0x31u8; 32], 7, now + 400)],
        &[],
        &[],
    )
    .expect("sub LS2");
    assert!(netdb
        .store_leaseset(sub_hash, STORE_TYPE_STANDARD_LEASESET2, sub_ls2)
        .await
        .is_valid(), "sub LS2 stored");
    // The background task polls every `POLL_INTERVAL`, so the test short-circuits
    // it by resolving again, the synchronous path now finding both stores.
    assert_eq!(resolver.resolve_cached(&name), Some(sub_hash));
}

/// Under DH client authorization, only the configured client key resolves
/// the name.
#[tokio::test]
async fn resolve_cached_dh_authorized_lease_set() {
    let now = crate::dest::now_secs() as u32;
    let client = x25519_dalek::StaticSecret::random();
    let client_pub = x25519_dalek::PublicKey::from(&client);
    let (name, store_hash, els2, inner_hash) =
        build_case_with(now, AuthKeys::Dh(&[client_pub.to_bytes()]));
    let netdb = NetDb::new();
    assert!(netdb
        .store_leaseset(store_hash, STORE_TYPE_ENCRYPTED_LEASESET2, els2)
        .await
        .is_valid(), "ELS2 stored");

    // Without the key the lease set cannot be decrypted.
    let resolver = B33Resolver::new(netdb.clone(), make_context(), TunnelManager::new());
    assert_eq!(resolver.resolve_cached(&name), None);

    // Once the authorized client key is supplied, the name resolves.
    resolver.set_auth_entries([(name.clone(), client.to_bytes().to_vec())]);
    assert_eq!(resolver.resolve_cached(&name), Some(inner_hash));

    // A stranger's key is rejected, checked on a fresh resolver because the
    // successful resolution above cached the name to destination alias, as
    // intended: a resolved name keeps working.
    let stranger = x25519_dalek::StaticSecret::random();
    let stranger_resolver =
        B33Resolver::new(netdb.clone(), make_context(), TunnelManager::new());
    stranger_resolver.set_auth_entries([(name.clone(), stranger.to_bytes().to_vec())]);
    assert_eq!(stranger_resolver.resolve_cached(&name), None);
}

/// The name resolves under client authorization by pre-shared key.
#[tokio::test]
async fn resolve_cached_psk_authorized_lease_set() {
    let now = crate::dest::now_secs() as u32;
    let psk = [0x5Au8; 32];
    let (name, store_hash, els2, inner_hash) = build_case_with(now, AuthKeys::Psk(&psk));
    let netdb = NetDb::new();
    assert!(netdb
        .store_leaseset(store_hash, STORE_TYPE_ENCRYPTED_LEASESET2, els2)
        .await
        .is_valid(), "ELS2 stored");

    let resolver = B33Resolver::new(netdb.clone(), make_context(), TunnelManager::new());
    assert_eq!(resolver.resolve_cached(&name), None);
    resolver.set_auth_entries([(name.clone(), psk.to_vec())]);
    assert_eq!(resolver.resolve_cached(&name), Some(inner_hash));
}

/// Parsing of `b33_auth.json` accepts both plain strings and objects, with
/// keys in I2P base64 or standard base64.
#[test]
fn auth_store_parses_config_forms() {
    let dir = std::env::temp_dir().join(format!("b33_auth_test_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(B33_AUTH_FILE);
    let psk = i2p_core::i2p_base64::encode([7u8; 32]);
    std::fs::write(
        &path,
        format!(
            "{{\"Name.B32.I2P\": \"{psk}\", \"other.b32.i2p\": {{\"type\": \"dh\", \"key\": \"{psk}\"}}, \"bad.b32.i2p\": \"AAAA\"}}"
        ),
    )
    .unwrap();
    let store = AuthStore::load(&path);
    assert_eq!(store.get("name.b32.i2p"), Some([7u8; 32].to_vec()));
    assert_eq!(store.get("OTHER.b32.i2p"), Some([7u8; 32].to_vec()));
    assert_eq!(store.get("bad.b32.i2p"), None);
    std::fs::remove_dir_all(&dir).ok();
}
