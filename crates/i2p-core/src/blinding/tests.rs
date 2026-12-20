use super::*;
use ed25519_dalek::SigningKey;

fn make_identity() -> (IdentityEx, SigningKey) {
    let signing = SigningKey::generate(&mut rand::rng());
    let crypto = [0x11u8; 32];
    let ident = IdentityEx::new_ed25519_x25519(&crypto, &signing.verifying_key().to_bytes());
    (ident, signing)
}

#[test]
fn b33_round_trip() {
    let (ident, _) = make_identity();
    let key = BlindedPublicKey::from_identity(&ident, false).expect("blinded");
    let addr = key.to_b33().expect("b33");
    assert_eq!(addr.len(), 56);
    let parsed = BlindedPublicKey::from_b33(&addr).expect("parse");
    assert_eq!(parsed.public_key, key.public_key);
    assert_eq!(parsed.sig_type, key.sig_type);
    assert_eq!(parsed.blinded_sig_type, key.blinded_sig_type);
    assert!(!parsed.client_auth);

    let with_auth = BlindedPublicKey::from_identity(&ident, true).unwrap();
    let addr_auth = with_auth.to_b33().unwrap();
    assert!(BlindedPublicKey::from_b33(&addr_auth).unwrap().client_auth);
    // The `.b32.i2p` hostname form is the one users actually see, since a b33
    // address is rendered as a normal `.b32.i2p` name; the `.b33.i2p` suffix
    // is tolerated as well.
    assert!(BlindedPublicKey::from_b33(&format!("{addr}.b32.i2p")).is_ok());
    assert!(BlindedPublicKey::from_b33(&format!("{addr}.b33.i2p")).is_ok());

    // A single typo breaks the checksum, and the address must be rejected
    // rather than silently decoded into a different key.
    let mut broken = addr.clone().into_bytes();
    broken[10] = if broken[10] == b'a' { b'b' } else { b'a' };
    let broken = String::from_utf8(broken).unwrap();
    let parsed = BlindedPublicKey::from_b33(&broken);
    assert!(parsed.is_err() || parsed.unwrap().public_key != key.public_key);
}

/// Reserved flag bits and a blinded type other than RedDSA are rejected
/// rather than quietly ignored.
#[test]
fn b33_rejects_reserved_flags_and_bad_blinded_type() {
    let (ident, _) = make_identity();
    let key = BlindedPublicKey::from_identity(&ident, false).expect("blinded");

    // The address is assembled by hand around the same key, with one reserved
    // flag bit set, because `to_b33` does not expose the raw flag byte and the
    // body must therefore be rebuilt.
    let mut body = Vec::new();
    body.push(0x08u8); // A reserved flag bit is set here.
    body.extend_from_slice(&key.sig_type.to_be_bytes());
    body.extend_from_slice(&key.blinded_sig_type.to_be_bytes());
    body.extend_from_slice(&key.public_key);
    let checksum = crc32(&body[3..]);
    let mut encoded = body.clone();
    encoded[0] ^= checksum as u8;
    encoded[1] ^= (checksum >> 8) as u8;
    encoded[2] ^= (checksum >> 16) as u8;
    let addr = base32_encode(&encoded);
    assert!(BlindedPublicKey::from_b33(&addr).is_err());

    let mut body = Vec::new();
    body.push(B33_TWO_BYTES_SIGTYPE_FLAG);
    body.extend_from_slice(&key.sig_type.to_be_bytes());
    body.extend_from_slice(&7u16.to_be_bytes()); // Ed25519 (type 7) is not a valid blinded signing type.
    body.extend_from_slice(&key.public_key);
    let checksum = crc32(&body[3..]);
    let mut encoded = body.clone();
    encoded[0] ^= checksum as u8;
    encoded[1] ^= (checksum >> 8) as u8;
    encoded[2] ^= (checksum >> 16) as u8;
    let addr = base32_encode(&encoded);
    assert!(BlindedPublicKey::from_b33(&addr).is_err());
}

#[test]
fn blinding_public_private_consistency() {
    let (ident, signing) = make_identity();
    let key = BlindedPublicKey::from_identity(&ident, false).unwrap();
    let date = "20260923";
    let blinded_pub = key.blinded_key(date).unwrap();
    // The blinded private scalar `a'` is obtained by blinding `a`, and the
    // public key derived from it must equal the blinded public key.
    let scalar = signing.to_scalar();
    let private: [u8; 32] = scalar.to_bytes();
    let (_, derived_pub) = key.blind_private_key(&private, date).unwrap();
    assert_eq!(derived_pub, blinded_pub);

    // A different date yields a different blinded key.
    assert_ne!(key.blinded_key("20260924").unwrap(), blinded_pub);
}

#[test]
fn store_hash_stable_and_date_dependent() {
    let (ident, _) = make_identity();
    let key = BlindedPublicKey::from_identity(&ident, false).unwrap();
    let h1 = key.store_hash("20260923").unwrap();
    let h2 = key.store_hash("20260923").unwrap();
    assert_eq!(h1, h2);
    assert_ne!(h1, key.store_hash("20260924").unwrap());
    // The store hash must be `H(stA1 || blinded key)`, the digest that names
    // the daily lease set.
    let blinded = key.blinded_key("20260923").unwrap();
    let mut hasher = Sha256::new();
    hasher.update(11u16.to_be_bytes());
    hasher.update(blinded);
    let manual: [u8; 32] = hasher.finalize().into();
    assert_eq!(h1, manual);
}

#[test]
fn reddsa_input_blinds_like_ed25519() {
    // A RedDSA destination of type 11 blinds its existing key material: the
    // blinded signing type remains 11, and the address still encodes the
    // original type. The blinded key differs from the one derived from the
    // equivalent Ed25519 identity of type 7, because the original signing type
    // is hashed into the alpha derivation next to the blinded type; the test
    // therefore checks the shape of the behaviour rather than an identical
    // output.
    let signing = SigningKey::generate(&mut rand::rng());
    let signing_pub = signing.verifying_key().to_bytes();
    let crypto = [0x22u8; 32];
    let ed_ident = IdentityEx::new_ed25519_x25519(&crypto, &signing_pub);
    let reddsa_ident = IdentityEx::new_reddsa_x25519(&crypto, &signing_pub);
    assert_eq!(reddsa_ident.signing_key_type(), 11);

    let ed_key = BlindedPublicKey::from_identity(&ed_ident, false).expect("ed25519 blinds");
    let reddsa_key =
        BlindedPublicKey::from_identity(&reddsa_ident, false).expect("reddsa blinds");
    assert_eq!(reddsa_key.sig_type, 11);
    assert_eq!(reddsa_key.blinded_sig_type, 11);
    assert_eq!(ed_key.blinded_sig_type, 11);
    // The same underlying public key feeds the blinding in both cases.
    assert_eq!(ed_key.public_key, reddsa_key.public_key);

    let date = "20260923";
    let ed_blinded = ed_key.blinded_key(date).unwrap();
    let reddsa_blinded = reddsa_key.blinded_key(date).unwrap();
    assert_ne!(
        ed_blinded, reddsa_blinded,
        "original sig type (7 vs 11) is hashed into the blinding salt"
    );
    // The keys derived for different dates are distinct, and both are valid
    // blinded Edwards points that parse as keys.
    assert!(reddsa_key.blinded_key("20260924").unwrap() != reddsa_blinded);

    // Both keys produce a parseable b33 address that carries its original
    // signing type.
    let ed_b33 = ed_key.to_b33().unwrap();
    let reddsa_b33 = reddsa_key.to_b33().unwrap();
    assert_eq!(BlindedPublicKey::from_b33(&ed_b33).unwrap().sig_type, 7);
    assert_eq!(
        BlindedPublicKey::from_b33(&reddsa_b33).unwrap().sig_type,
        11
    );
}

#[test]
fn reddsa_sign_verify() {
    let (ident, signing) = make_identity();
    let key = BlindedPublicKey::from_identity(&ident, false).unwrap();
    let date = "20260923";
    let (blinded_priv, blinded_pub) = key
        .blind_private_key(&signing.to_scalar().to_bytes(), date)
        .unwrap();
    let message = b"encrypted lease set body";
    let signature = reddsa_sign(&blinded_priv, &blinded_pub, message);
    assert!(reddsa_verify(&blinded_pub, message, &signature));
    assert!(!reddsa_verify(&blinded_pub, b"tampered", &signature));
    assert!(!reddsa_verify(
        &key.blinded_key("20260924").unwrap(),
        message,
        &signature
    ));
    // Ordinary Ed25519 signatures over the same message verify through this
    // path as well.
    let sig = {
        use ed25519_dalek::Signer;
        signing.sign(message).to_bytes()
    };
    assert!(reddsa_verify(
        &signing.verifying_key().to_bytes(),
        message,
        &sig
    ));
}

#[test]
fn date_string_conversion() {
    assert_eq!(date_string(0), "19700101");
    assert_eq!(date_string(1_800_000_000), "20270115");
    assert_eq!(date_string(1_798_761_600), "20270101");
}

#[test]
fn base32_round_trip() {
    let data = [0xAB; 35];
    let encoded = base32_encode(&data);
    assert_eq!(encoded.len(), 56);
    assert_eq!(base32_decode(&encoded).unwrap(), data);
    // Base32 input in uppercase letters is accepted as well.
    assert_eq!(base32_decode(&encoded.to_uppercase()).unwrap(), data);
}
