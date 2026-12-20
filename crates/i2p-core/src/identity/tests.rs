use super::*;

#[test]
fn test_standard_identity_roundtrip() {
    let mut pk = [0u8; 256];
    let mut sk = [0u8; 128];
    pk[0] = 1;
    sk[0] = 2;

    let identity = IdentityEx::new_dsa(&pk, &sk);
    let bytes = identity.to_bytes();
    let parsed = IdentityEx::from_bytes(&bytes).unwrap();

    assert_eq!(identity.signing_key_type(), SIGNING_KEY_TYPE_DSA_SHA1);
    assert_eq!(identity.crypto_key_type(), CRYPTO_KEY_TYPE_ELGAMAL);
    assert_eq!(identity.ident_hash(), parsed.ident_hash());
    assert_eq!(identity.full_len(), STANDARD_IDENTITY_SIZE);
}

#[test]
fn test_ed25519_identity_roundtrip() {
    let crypto_key = [0xAAu8; 32];
    let sig_key = [0xBBu8; 32];

    let identity = IdentityEx::new_ed25519_x25519(&crypto_key, &sig_key);
    let bytes = identity.to_bytes();
    let parsed = IdentityEx::from_bytes(&bytes).unwrap();

    assert_eq!(
        identity.signing_key_type(),
        SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519
    );
    assert_eq!(
        identity.crypto_key_type(),
        CRYPTO_KEY_TYPE_ECIES_X25519_AEAD
    );
    assert_eq!(identity.ident_hash(), parsed.ident_hash());
    assert_eq!(identity.full_len(), STANDARD_IDENTITY_SIZE + 4);
    assert_eq!(identity.signing_public_key_raw(), &sig_key);
    assert_eq!(identity.crypto_key(), &crypto_key);
}

#[test]
fn test_identity_hash_consistency() {
    let crypto_key = [0xCCu8; 32];
    let sig_key = [0xDDu8; 32];

    let id1 = IdentityEx::new_ed25519_x25519(&crypto_key, &sig_key);
    let id2 = IdentityEx::new_ed25519_x25519(&crypto_key, &sig_key);

    // The same key material must always produce the same identity hash.
    assert_eq!(id1.ident_hash(), id2.ident_hash());
    assert_eq!(id1, id2);
}

#[test]
fn test_from_bytes_too_short() {
    let result = IdentityEx::from_bytes(&[0u8; 100]);
    assert!(result.is_none());
}

#[test]
fn test_signature_len() {
    let crypto_key = [0xEEu8; 32];
    let sig_key = [0xFFu8; 32];

    let dsa = IdentityEx::new_dsa(&[0u8; 256], &[0u8; 128]);
    assert_eq!(dsa.signature_len(), 40);

    let ed = IdentityEx::new_ed25519_x25519(&crypto_key, &sig_key);
    assert_eq!(ed.signature_len(), 64);

    // For RSA and P-521 the published lengths follow the protocol rule that a
    // signature is as long as its key; because those keys exceed the 128-byte
    // standard signing field, the extracted signing key is empty and the
    // identity fails closed.
    let rsa = IdentityEx::new(
        &[0u8; 256],
        &[0u8; 128],
        SIGNING_KEY_TYPE_RSA_SHA256_2048,
        CRYPTO_KEY_TYPE_ELGAMAL,
    );
    assert_eq!(rsa.signing_public_key_len(), 256);
    assert_eq!(rsa.signature_len(), 256);
    assert!(rsa.signing_public_key_raw().is_empty());

    let rsa4096 = IdentityEx::new(
        &[0u8; 256],
        &[0u8; 128],
        SIGNING_KEY_TYPE_RSA_SHA512_4096,
        CRYPTO_KEY_TYPE_ELGAMAL,
    );
    assert_eq!(rsa4096.signing_public_key_len(), 512);
    assert_eq!(rsa4096.signature_len(), 512);

    let p521 = IdentityEx::new(
        &[0u8; 256],
        &[0u8; 128],
        SIGNING_KEY_TYPE_ECDSA_SHA512_P521,
        CRYPTO_KEY_TYPE_ELGAMAL,
    );
    assert_eq!(p521.signing_public_key_len(), 132);
    assert_eq!(p521.signature_len(), 132);
    assert!(p521.signing_public_key_raw().is_empty());
}

#[test]
fn test_crypto_key_len() {
    let dsa = IdentityEx::new_dsa(&[0u8; 256], &[0u8; 128]);
    assert_eq!(dsa.crypto_key_len(), 256);

    let crypto_key = [0xEEu8; 32];
    let sig_key = [0xFFu8; 32];
    let ed = IdentityEx::new_ed25519_x25519(&crypto_key, &sig_key);
    assert_eq!(ed.crypto_key_len(), 32);
}

#[test]
fn hybrid_crypto_type_round_trip() {
    let crypto_key = [0x11u8; 32];
    let sig_key = [0x22u8; 32];

    let classical = IdentityEx::new_ed25519_x25519(&crypto_key, &sig_key);
    let hybrid = IdentityEx::new_ed25519_x25519_typed(
        CRYPTO_KEY_TYPE_ECIES_MLKEM768_X25519_AEAD,
        &crypto_key,
        &sig_key,
    );

    // The same X25519 key under a different crypto type yields a different
    // identity hash.
    assert_eq!(hybrid.crypto_key_type(), CRYPTO_KEY_TYPE_ECIES_MLKEM768_X25519_AEAD);
    assert_eq!(hybrid.crypto_key(), &crypto_key[..]);
    assert_eq!(hybrid.crypto_key_len(), 32);
    assert_ne!(hybrid.ident_hash(), classical.ident_hash());

    // The crypto type survives a round trip through the serialized bytes.
    let bytes = hybrid.to_bytes();
    let parsed = IdentityEx::from_bytes(&bytes).expect("parses");
    assert_eq!(parsed.crypto_key_type(), CRYPTO_KEY_TYPE_ECIES_MLKEM768_X25519_AEAD);
    assert_eq!(parsed.crypto_key(), &crypto_key[..]);
    assert_eq!(parsed.ident_hash(), hybrid.ident_hash());
}

#[test]
fn test_cert_type() {
    let dsa = IdentityEx::new_dsa(&[0u8; 256], &[0u8; 128]);
    assert_eq!(dsa.cert_type(), CERTIFICATE_TYPE_NULL);

    let crypto_key = [0xEEu8; 32];
    let sig_key = [0xFFu8; 32];
    let ed = IdentityEx::new_ed25519_x25519(&crypto_key, &sig_key);
    assert_eq!(ed.cert_type(), CERTIFICATE_TYPE_KEY);
}

#[test]
fn test_ed25519ph_signing_key_type() {
    let crypto_key = [0xAAu8; 32];
    let sig_key = [0xBBu8; 32];

    let mut public_key = [0u8; 256];
    public_key[..32].copy_from_slice(&crypto_key);
    for i in 1..8 {
        let mut block = [0u8; 32];
        block[0] = i as u8;
        public_key[32 * i..32 * (i + 1)].copy_from_slice(&block);
    }

    let mut signing_key_padded = [0u8; 128];
    let padding = 128 - 32;
    for i in 0..3 {
        let mut block = [0u8; 32];
        block[0] = (i + 1) as u8;
        signing_key_padded[32 * i..32 * (i + 1)].copy_from_slice(&block);
    }
    signing_key_padded[padding..128].copy_from_slice(&sig_key);

    let identity = IdentityEx::new(
        &public_key,
        &signing_key_padded,
        SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519PH,
        CRYPTO_KEY_TYPE_ECIES_X25519_AEAD,
    );

    assert_eq!(
        identity.signing_key_type(),
        SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519PH
    );
    assert_eq!(identity.signature_len(), 64);
    assert_eq!(identity.signing_public_key_len(), 32);
}

#[test]
fn proposal_161_router_identity_repeats_32_byte_random_padding() {
    let keys = i2p_crypto::keys::RouterKeys::generate();
    let pad = keys
        .identity_padding
        .expect("fresh RouterKeys must carry Proposal 161 padding");
    assert_ne!(pad, [0u8; 32]);

    let ident = IdentityEx::from_router_keys(&keys);
    assert_eq!(ident.ident_hash(), &keys.ident_hash());
    // Seven 32-byte blocks fill the encryption field after the 32-byte X25519
    // key, and three more fill the signing field.
    for i in 1..8 {
        assert_eq!(&ident.encryption_public_key()[32 * i..32 * (i + 1)], &pad);
    }
    for i in 0..3 {
        assert_eq!(&ident.signing_public_key()[32 * i..32 * (i + 1)], &pad);
    }

    // Saving and reloading the keys preserves both the Proposal 161 padding
    // and the RouterHash.
    let dir = std::env::temp_dir().join(format!("i2p-p161-rk-{}", std::process::id()));
    let path = dir.join("keys.json");
    let _ = std::fs::remove_dir_all(&dir);
    keys.save_to(&path).unwrap();
    let reloaded = i2p_crypto::keys::RouterKeys::load_from(&path).unwrap();
    assert_eq!(reloaded.identity_padding, Some(pad));
    assert_eq!(reloaded.ident_hash(), keys.ident_hash());
    assert_eq!(
        IdentityEx::from_router_keys(&reloaded).ident_hash(),
        ident.ident_hash()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn proposal_161_destination_repeats_32_byte_padding_eleven_times() {
    let sig = [0x42u8; 32];
    let pad = [0x99u8; 32];
    let dest = IdentityEx::new_ed25519_elgamal_p161(&sig, &pad);
    assert_eq!(dest.crypto_key_type(), CRYPTO_KEY_TYPE_ELGAMAL);
    assert_eq!(dest.signing_key_type(), SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519);
    assert_eq!(dest.signing_public_key_raw(), &sig);
    for chunk in dest.encryption_public_key().as_chunks::<32>().0 {
        assert_eq!(chunk, &pad);
    }
    for i in 0..3 {
        assert_eq!(&dest.signing_public_key()[32 * i..32 * (i + 1)], &pad);
    }
}
