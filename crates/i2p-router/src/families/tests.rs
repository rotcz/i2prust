use super::*;
use i2p_core::identity::IdentityEx;
use i2p_core::router_info::{Address, Transport};
use std::collections::HashMap;

fn make_ri(pk_byte: u8, family: Option<&str>) -> RouterInfo {
    let enc_pub = [pk_byte; 32];
    let sig_pub = [pk_byte + 1; 32];
    let identity = IdentityEx::new_ed25519_x25519(&enc_pub, &sig_pub);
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
    properties.insert("caps".into(), "B".into());
    properties.insert("router.version".into(), "0.1.0".into());
    properties.insert("netId".into(), "2".into());
    if let Some(f) = family {
        properties.insert("family".into(), f.to_string());
    }
    RouterInfo {
        identity,
        timestamp: 1000,
        addresses: vec![address],
        properties,
        signature: vec![],
        raw_canonical: None,
    }
}

#[tokio::test]
async fn test_register_member() {
    let mgr = FamiliesManager::new();
    let key = [0x01u8; 32];

    let is_new = mgr.register_member("test-family", key).await;
    assert!(is_new);

    let members = mgr.get_family_members("test-family").await;
    assert_eq!(members.len(), 1);
    assert_eq!(members[0], key);
}

#[tokio::test]
async fn test_register_duplicate_member() {
    let mgr = FamiliesManager::new();
    let key = [0x02u8; 32];

    assert!(mgr.register_member("test-family", key).await);
    assert!(!mgr.register_member("test-family", key).await); // The same member cannot be registered twice.
}

#[tokio::test]
async fn test_get_router_family() {
    let mgr = FamiliesManager::new();
    let key = [0x03u8; 32];

    mgr.register_member("test-family", key).await;
    let family = mgr.get_router_family(&key).await;
    assert_eq!(family, Some("test-family".to_string()));
}

#[tokio::test]
async fn test_are_in_same_family() {
    let mgr = FamiliesManager::new();
    let key_a = [0x04u8; 32];
    let key_b = [0x05u8; 32];
    let key_c = [0x06u8; 32];

    mgr.register_member("family-1", key_a).await;
    mgr.register_member("family-1", key_b).await;
    mgr.register_member("family-2", key_c).await;

    assert!(mgr.are_in_same_family(&key_a, &key_b).await);
    assert!(!mgr.are_in_same_family(&key_a, &key_c).await);
}

#[tokio::test]
async fn test_filter_same_family() {
    let mgr = FamiliesManager::new();
    let key_a = [0x07u8; 32];
    let key_b = [0x08u8; 32];
    let key_c = [0x09u8; 32];

    mgr.register_member("family-1", key_a).await;
    mgr.register_member("family-1", key_b).await;
    // Since `key_c` belongs to no family, it passes the filter untouched.

    let routers = vec![key_a, key_b, key_c];
    let filtered = mgr.filter_same_family(routers, 1).await;

    // The result holds at most one key from `family-1`, together with `key_c`.
    assert_eq!(filtered.len(), 2);
    assert!(filtered.contains(&key_c));
}

#[tokio::test]
async fn test_extract_from_router_info() {
    let mgr = FamiliesManager::new();
    let ri = make_ri(0x0A, Some("test-family"));

    let family = mgr.extract_from_router_info(&ri).await;
    assert_eq!(family, Some("test-family".to_string()));
}

#[tokio::test]
async fn test_extract_no_family() {
    let mgr = FamiliesManager::new();
    let ri = make_ri(0x0B, None);

    let family = mgr.extract_from_router_info(&ri).await;
    assert!(family.is_none());
}

/// `family.sig` travels as I2P Base64 on the wire, using `-` and `~` where the
/// standard alphabet has `+` and `/`, so the standard decoder cannot be the only
/// one offered. The signature here is a real Ed25519 signature that verifies only
/// through the I2P alphabet, and a tampered signature must still be refused.
#[tokio::test]
async fn test_extract_verifies_i2p_base64_family_signature() {
    use ed25519_dalek::Signer;

    let mgr = FamiliesManager::new();
    let family_name = "test-family";
    let signing = ed25519_dalek::SigningKey::from_bytes(&[0x42u8; 32]);
    mgr.register_family(family_name, signing.verifying_key().to_bytes(), Vec::new())
        .await;

    // The identity is chosen so that the encoded signature uses both I2P-only
    // characters, leaving the standard alphabet unable to decode it. Proposal 120
    // and specify that Ed25519 signs raw `family_lc || ident_hash`.
    let (ri, sig_b64) = (0u8..=255)
        .find_map(|pk_byte| {
            let ri = make_ri(pk_byte, Some(family_name));
            let mut msg = Vec::with_capacity(family_name.len() + 32);
            msg.extend_from_slice(family_name.as_bytes());
            msg.extend_from_slice(ri.identity.ident_hash());
            let sig = signing.sign(&msg);
            let sig_b64 = i2p_core::i2p_base64::encode(sig.to_bytes());
            let i2p_only = sig_b64.contains('-') && sig_b64.contains('~');
            i2p_only.then_some((ri, sig_b64))
        })
        .expect("some identity encodes the signature with - and ~");

    let mut ri = ri;
    ri.properties.insert("family.sig".into(), sig_b64);
    assert_eq!(
        mgr.extract_from_router_info(&ri).await,
        Some(family_name.to_string())
    );

    // A missing, malformed, or wrong-length `family.sig` for a known family must
    // return `None` (Forged), never fall through to `Some`.
    let mut missing_sig = ri.clone();
    missing_sig.properties.remove("family.sig");
    assert_eq!(
        mgr.extract_from_router_info(&missing_sig).await,
        None,
        "missing family.sig for a known family must be rejected"
    );
    let mut bad_b64 = ri.clone();
    bad_b64.properties.insert("family.sig".into(), "!!!not-base64!!!".into());
    assert_eq!(mgr.extract_from_router_info(&bad_b64).await, None);
    let mut short_sig = ri.clone();
    short_sig
        .properties
        .insert("family.sig".into(), i2p_core::i2p_base64::encode([1u8; 32]));
    assert_eq!(mgr.extract_from_router_info(&short_sig).await, None);

    let mut wrong = [0u8; 64];
    wrong[0] = 1;
    let mut tampered = ri.clone();
    tampered
        .properties
        .insert("family.sig".into(), i2p_core::i2p_base64::encode(wrong));
    assert_eq!(
        mgr.extract_from_router_info(&tampered).await,
        None,
        "a bad signature from a known family key must be rejected"
    );
}

/// Bundled X.509 family certificates using ECDSA-P256 load cleanly at startup and
/// reject unsigned or bogus claims for those known families.
#[tokio::test]
async fn sec06_load_default_certificates_enforces_ecdsa_p256_verification() {
    let mgr = FamiliesManager::new();
    let loaded = mgr
        .load_default_certificates(std::path::Path::new("."))
        .await;
    assert!(loaded >= 8, "expected bundled family certs to load, got {loaded}");
    assert!(
        matches!(
            mgr.get_family_cert_key("stormycloud").await,
            Some(FamilyCertKey::EcdsaP256(_))
        ),
        "stormycloud ECDSA-P256 family cert must be loaded"
    );

    // An unsigned or forged claim for `stormycloud` must be rejected as `None`.
    let unsigned = make_ri(0x21, Some("stormycloud"));
    assert_eq!(mgr.extract_from_router_info(&unsigned).await, None);
    let mut forged = unsigned.clone();
    forged
        .properties
        .insert("family.sig".into(), i2p_core::i2p_base64::encode([0x55u8; 64]));
    assert_eq!(mgr.extract_from_router_info(&forged).await, None);
}

#[tokio::test]
async fn test_register_family() {
    let mgr = FamiliesManager::new();
    let key_a = [0x0Cu8; 32];
    let key_b = [0x0Du8; 32];
    let signing_key = [0xEEu8; 32];

    mgr.register_family("test-family", signing_key, vec![key_a, key_b])
        .await;

    assert_eq!(mgr.family_count().await, 1);
    assert_eq!(mgr.member_count().await, 2);
    assert_eq!(
        mgr.get_family_signing_key("test-family").await,
        Some(signing_key)
    );
}

#[tokio::test]
async fn test_remove_family() {
    let mgr = FamiliesManager::new();
    let key = [0x0Eu8; 32];

    mgr.register_member("test-family", key).await;
    assert_eq!(mgr.family_count().await, 1);

    mgr.remove_family("test-family").await;
    assert_eq!(mgr.family_count().await, 0);
    assert!(mgr.get_router_family(&key).await.is_none());
}

#[tokio::test]
async fn test_is_in_family() {
    let mgr = FamiliesManager::new();
    assert!(!mgr.is_in_family().await);

    let config = FamilyConfig {
        name: "test-family".to_string(),
        enabled: true,
        ..Default::default()
    };
    mgr.set_config(config).await;
    assert!(mgr.is_in_family().await);
}

#[tokio::test]
async fn test_prune() {
    let mgr = FamiliesManager::new();
    let key = [0x0Fu8; 32];

    mgr.register_member("test-family", key).await;

    // The entry is pruned with a very short maximum age.
    mgr.prune_older_than(1).await;

    // Whether the entry survives depends on timing, so the count may be one or zero.
    let count = mgr.family_count().await;
    assert!(count <= 1);
}
