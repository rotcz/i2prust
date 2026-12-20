use super::*;
use ed25519_dalek::SigningKey;

/// A fixed publication date for the tests, namely 2027-01-01 00:00:00 UTC.
const PUBLISHED: u32 = 1_798_761_600;

fn setup() -> (IdentityEx, SigningKey, BlindedPublicKey) {
    let signing = SigningKey::generate(&mut rand::rng());
    let crypto = [7u8; 32];
    let dest = IdentityEx::new_ed25519_x25519(&crypto, &signing.verifying_key().to_bytes());
    let key = BlindedPublicKey::from_identity(&dest, false).unwrap();
    (dest, signing, key)
}

/// Builds a standard inner LS2 signed by the real signing key of the destination.
fn inner_ls2(dest: &IdentityEx, signing: &SigningKey) -> Vec<u8> {
    build_inner_ls2(
        dest,
        signing,
        PUBLISHED,
        600,
        // The lease ends within the twelve-minute future tolerance of the
        // publication time of the ELS2, since the inner lease set is verified
        // against that clock.
        &[Lease2::new([0xAB; 32], 42, PUBLISHED + 400)],
        &[],
        &[],
    )
    .unwrap()
}

#[test]
fn no_auth_round_trip() {
    let (dest, signing, key) = setup();
    let inner = inner_ls2(&dest, &signing);
    let original = signing.to_scalar().to_bytes();
    let els2 = build_encrypted_ls2(
        &key,
        &original,
        InnerKind::Standard,
        &inner,
        PUBLISHED,
        600,
        AuthKeys::None,
    )
    .unwrap();

    let parsed = EncryptedLeaseSet2::parse_and_verify(&els2).expect("verify");
    assert_eq!(parsed.expiration_secs(), PUBLISHED as u64 + 600);
    assert!(!parsed.is_expired_at(PUBLISHED as u64 + 599));
    assert!(parsed.is_expired_at(PUBLISHED as u64 + 601));
    assert_eq!(parsed.serialize().unwrap(), els2);
    assert_eq!(
        parsed.blinded_key,
        key.blinded_key(&date_string(PUBLISHED as u64)).unwrap()
    );

    match parsed.decrypt(&key, None).expect("decrypt") {
        InnerLeaseSet::Standard(ls) => {
            assert_eq!(ls.leases.len(), 1);
            assert_eq!(ls.leases[0].tunnel_id, 42);
            // The inner lease set carries the real destination, signed by its
            // own Ed25519 key, and bears the published-encrypted flag.
            assert_eq!(ls.destination.to_bytes(), dest.to_bytes());
            assert_eq!(
                ls.destination.signing_key_type(),
                crate::identity::SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519
            );
            assert_ne!(ls.flags & LS2_FLAG_PUBLISHED_ENCRYPTED, 0);
        }
        other => panic!("expected a standard inner lease set, got {other:?}"),
    }

    // A different address cannot decrypt the set, because the blinded key
    // must match the one named by the address.
    let other_signing = SigningKey::generate(&mut rand::rng());
    let other =
        IdentityEx::new_ed25519_x25519(&[8u8; 32], &other_signing.verifying_key().to_bytes());
    let other_key = BlindedPublicKey::from_identity(&other, false).unwrap();
    assert!(parsed.decrypt(&other_key, None).is_err());

    // A tampered ciphertext breaks the signature, while the structural parse
    // still succeeds.
    let mut bad = els2.clone();
    let len = bad.len();
    bad[len - 82] ^= 0x01;
    assert!(EncryptedLeaseSet2::parse_and_verify(&bad).is_err());
    assert!(EncryptedLeaseSet2::parse(&bad).is_ok());
}

#[test]
fn psk_auth_round_trip() {
    let (dest, signing, key) = setup();
    let inner = inner_ls2(&dest, &signing);
    let original = signing.to_scalar().to_bytes();
    let psk = [0x5Au8; 32];
    let els2 = build_encrypted_ls2(
        &key,
        &original,
        InnerKind::Standard,
        &inner,
        PUBLISHED,
        600,
        AuthKeys::Psk(&psk),
    )
    .unwrap();
    let parsed = EncryptedLeaseSet2::parse_and_verify(&els2).expect("verify");

    // The request is refused when no key is given or a wrong one is offered,
    // and only the right pre-shared key opens the set.
    assert!(parsed.decrypt(&key, None).is_err());
    assert!(parsed.decrypt(&key, Some(&[0xFFu8; 32])).is_err());
    assert!(matches!(
        parsed.decrypt(&key, Some(&psk)).expect("decrypt"),
        InnerLeaseSet::Standard(_)
    ));
}

#[test]
fn dh_auth_round_trip() {
    let (dest, signing, key) = setup();
    let inner = inner_ls2(&dest, &signing);
    let original = signing.to_scalar().to_bytes();
    let client_secret = StaticSecret::random();
    let client_public = X25519PublicKey::from(&client_secret);
    let els2 = build_encrypted_ls2(
        &key,
        &original,
        InnerKind::Standard,
        &inner,
        PUBLISHED,
        600,
        AuthKeys::Dh(&[client_public.to_bytes()]),
    )
    .unwrap();
    let parsed = EncryptedLeaseSet2::parse_and_verify(&els2).expect("verify");

    // The authorized client key decrypts the set, while a stranger's key is
    // turned away.
    let secret = client_secret.to_bytes();
    assert!(matches!(
        parsed.decrypt(&key, Some(&secret)).expect("decrypt"),
        InnerLeaseSet::Standard(_)
    ));
    let stranger = StaticSecret::random();
    assert!(parsed.decrypt(&key, Some(&stranger.to_bytes())).is_err());
}

#[test]
fn meta_inner_round_trip() {
    let (dest, signing, key) = setup();
    let meta = build_inner_meta_ls2(
        &dest,
        &signing,
        PUBLISHED,
        600,
        &[MetaLease2::new([1u8; 32], [0; 3], 0, 1_800_000_000)],
        &[],
        &[],
    )
    .unwrap();
    let original = signing.to_scalar().to_bytes();
    let els2 = build_encrypted_ls2(
        &key,
        &original,
        InnerKind::Meta,
        &meta,
        PUBLISHED,
        600,
        AuthKeys::None,
    )
    .unwrap();
    let parsed = EncryptedLeaseSet2::parse_and_verify(&els2).expect("verify");
    match parsed.decrypt(&key, None).expect("decrypt") {
        InnerLeaseSet::Meta(m) => {
            assert_eq!(m.entries.len(), 1);
            assert_eq!(m.entries[0].hash, [1u8; 32]);
        }
        other => panic!("expected a meta inner lease set, got {other:?}"),
    }
}
