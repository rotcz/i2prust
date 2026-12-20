use super::*;

#[test]
fn test_router_hash_from_identity() {
    let enc_pub = [0xAAu8; 32];
    let sig_pub = [0xBBu8; 32];
    let identity = crate::identity::IdentityEx::new_ed25519_x25519(&enc_pub, &sig_pub);
    let hash = RouterHash::from_identity(&identity);
    // A modest first sanity check: the digest must not be all zeros.
    assert_ne!(hash.0, [0u8; 32]);
}

#[test]
fn test_router_hash_base64_roundtrip() {
    let original = RouterHash([0xABu8; 32]);
    let encoded = original.to_base64();
    let decoded = RouterHash::from_base64(&encoded).unwrap();
    assert_eq!(original, decoded);
}

#[test]
fn test_router_hash_display() {
    let hash = RouterHash([0xABu8; 32]);
    let display = format!("{}", hash);
    assert!(!display.is_empty());
    // Thirty-two bytes, once encoded, fill exactly forty-four base64 characters.
    assert_eq!(display.len(), 44);
}
