use super::*;
use i2p_core::identity::IdentityEx;
use i2p_core::router_info::{Address, Transport};
use std::collections::HashMap;

fn now_secs() -> u64 {
    now_ms() / 1000
}

fn make_ri(pk_byte: u8) -> RouterInfo {
    // A deterministic destination, chosen so that the body can be signed.
    let identity = crate::test_support::destination(pk_byte).identity;
    let mut options = HashMap::new();
    options.insert("host".to_string(), "192.0.2.7".to_string());
    options.insert("port".to_string(), "18082".to_string());
    options.insert("s".to_string(), "test".to_string());
    options.insert("v".to_string(), "4".to_string());
    let mut properties = HashMap::new();
    properties.insert("caps".to_string(), "fX".to_string());
    properties.insert("router.version".to_string(), "0.9.68".to_string());
    properties.insert("netId".to_string(), "2".to_string());
    RouterInfo {
        identity,
        timestamp: now_ms(),
        addresses: vec![Address {
            cost: 3,
            date: 1_700_000_000_000,
            transport: Transport::SSU2,
            options,
        }],
        properties,
        signature: Vec::new(),
        raw_canonical: None,
    }
}

#[test]
fn parses_hex_b32_and_b33_queries() {
    let hex_key = "ab".repeat(32);
    match parse_inspect_query(&hex_key).expect("hex") {
        NetDbQuery::Hex(hash) => assert_eq!(hash, [0xAB; 32]),
        other => panic!("unexpected {other:?}"),
    }
    // Upper-case hex is accepted, as leniently as its lower-case twin.
    assert!(matches!(
        parse_inspect_query(&"AB".repeat(32)),
        Some(NetDbQuery::Hex(_))
    ));

    let hash = [0x42u8; 32];
    let b32 = format!("{}.b32.i2p", i2p_core::blinding::base32_encode(&hash));
    assert_eq!(
        parse_inspect_query(&b32),
        Some(NetDbQuery::Destination(hash))
    );
    // The bare label is accepted as well, without ceremony.
    assert_eq!(
        parse_inspect_query(&i2p_core::blinding::base32_encode(&hash)),
        Some(NetDbQuery::Destination(hash))
    );

    // The real b33 address of a generated destination.
    let signing = i2p_core::ed25519_dalek::SigningKey::generate(&mut rand::rng());
    let identity =
        IdentityEx::new_ed25519_x25519(&[0x11u8; 32], &signing.verifying_key().to_bytes());
    let key = BlindedPublicKey::from_identity(&identity, false).unwrap();
    let b33 = format!("{}.b33.i2p", key.to_b33().unwrap());
    match parse_inspect_query(&b33).expect("b33") {
        NetDbQuery::Encrypted {
            key: parsed,
            store_hash,
        } => {
            assert_eq!(parsed, key);
            assert_eq!(
                store_hash,
                key.store_hash(&current_date_string()).unwrap()
            );
        }
        other => panic!("unexpected {other:?}"),
    }

    assert!(parse_inspect_query("").is_none());
    assert!(parse_inspect_query("not-an-address").is_none());
    assert!(parse_inspect_query(&"zz".repeat(32)).is_none());
}

#[tokio::test]
async fn inspects_stored_router_by_hash_and_public_key() {
    let db = NetDb::new();
    let ri = make_ri(0x21);
    db.insert(
        crate::test_support::seal(ri.clone(), &crate::test_support::destination(0x21))
            .verify_seal()
            .expect("fixture signature verifies"),
    )
    .await;
    let hash = *ri.identity.ident_hash();
    let public_key = *ri.identity.public_key();

    let view = db.inspect_entry(&hex::encode(hash)).await.expect("router");
    assert_eq!(view.query_kind, NetDbQueryKind::HexKey);
    assert_eq!(view.key, hash);
    assert!(view.leaseset.is_none());
    let router = view.router.expect("router details");
    assert_eq!(router.hash, hash);
    assert_eq!(router.public_key, public_key);
    assert_eq!(router.version.as_deref(), Some("0.9.68"));
    assert_eq!(router.caps, "fX");
    assert!(router.floodfill);
    assert!(router.high_bandwidth);
    assert_eq!(router.addresses.len(), 1);
    assert_eq!(router.addresses[0].transport, "SSU2");
    assert_eq!(router.addresses[0].host.as_deref(), Some("192.0.2.7"));
    assert_eq!(router.addresses[0].port, Some(18082));
    assert!(router
        .properties
        .iter()
        .any(|(k, v)| k == "netId" && v == "2"));

    // The encryption public key is resolved through the secondary index.
    let by_pk = db
        .inspect_entry(&hex::encode(public_key))
        .await
        .expect("by public key");
    assert_eq!(by_pk.key, hash);
}

#[tokio::test]
async fn inspects_stored_ls2_by_b32_name() {
    use i2p_core::ls2::{build_signed_ls2, Lease2};
    let db = NetDb::new();
    let signing = i2p_core::ed25519_dalek::SigningKey::generate(&mut rand::rng());
    let identity =
        IdentityEx::new_ed25519_x25519(&[0x33u8; 32], &signing.verifying_key().to_bytes());
    let published = now_secs() as u32;
    let value = build_signed_ls2(
        &identity,
        &signing,
        published,
        600,
        &[Lease2::new([0xAAu8; 32], 42, published + 590)],
        &[],
        &[],
    )
    .unwrap();
    let hash = *identity.ident_hash();
    assert!(db.store_leaseset(hash, 3, value).await.is_valid());

    let name = format!("{}.b32.i2p", i2p_core::blinding::base32_encode(&hash));
    let view = db.inspect_entry(&name).await.expect("lease set");
    assert_eq!(view.query_kind, NetDbQueryKind::Destination);
    let ls = view.leaseset.expect("lease set details");
    assert_eq!(ls.store_type, 3);
    assert_eq!(ls.kind, "LS2");
    assert_eq!(ls.destination, Some(hash));
    assert_eq!(ls.leases.len(), 1);
    assert_eq!(ls.leases[0].gateway, [0xAAu8; 32]);
    assert_eq!(ls.leases[0].tunnel_id, 42);
    assert!(ls.expires_secs >= published as u64 + 600);
    assert!(view.router.is_none());
}

#[tokio::test]
async fn inspects_els2_inner_set_through_b33_name() {
    use i2p_core::els2::{build_encrypted_ls2, build_inner_ls2, AuthKeys, InnerKind};
    let db = NetDb::new();
    let signing = i2p_core::ed25519_dalek::SigningKey::generate(&mut rand::rng());
    let identity =
        IdentityEx::new_ed25519_x25519(&[0x44u8; 32], &signing.verifying_key().to_bytes());
    let key = BlindedPublicKey::from_identity(&identity, false).unwrap();
    let published = now_secs() as u32;
    let inner = build_inner_ls2(&identity, &signing, published, 600, &[], &[], &[]).unwrap();
    let els2 = build_encrypted_ls2(
        &key,
        &signing.to_scalar().to_bytes(),
        InnerKind::Standard,
        &inner,
        published,
        600,
        AuthKeys::None,
    )
    .unwrap();
    let store_hash = key.store_hash(&current_date_string()).unwrap();
    assert!(db.store_leaseset(store_hash, 5, els2).await.is_valid());

    let b33 = format!("{}.b33.i2p", key.to_b33().unwrap());
    let view = db.inspect_entry(&b33).await.expect("els2");
    let ls = view.leaseset.expect("lease set details");
    assert_eq!(ls.store_type, 5);
    assert_eq!(ls.kind, "ELS2");
    assert_eq!(ls.client_auth, Some(false));
    let inner = ls.inner.expect("decrypted inner set");
    assert_eq!(inner.kind, "LS2");
    assert_eq!(inner.destination, Some(*identity.ident_hash()));
    assert_eq!(view.resolved_destination, Some(*identity.ident_hash()));
    // The inner LS2 is deliberately left uncached by the resolver in this test.
    assert_eq!(view.inner_cached, Some(false));
}

#[tokio::test]
async fn missing_keys_return_none() {
    let db = NetDb::new();
    assert!(db.inspect_entry(&hex::encode([0x99u8; 32])).await.is_none());
    assert!(db.inspect_entry("garbage").await.is_none());
}

#[test]
fn shared_prefix_counts_leading_zero_bits() {
    let mut dist = [0u8; 32];
    assert_eq!(leading_zero_bits(&dist), 256);
    dist[0] = 0x80;
    assert_eq!(leading_zero_bits(&dist), 0);
    dist[0] = 0;
    dist[1] = 0x40;
    assert_eq!(leading_zero_bits(&dist), 9);
    let mut last = [0u8; 32];
    last[31] = 1;
    assert_eq!(leading_zero_bits(&last), 255);
}
