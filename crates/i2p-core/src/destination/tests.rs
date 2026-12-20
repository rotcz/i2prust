use super::*;
use crate::identity::{
    CRYPTO_KEY_TYPE_ELGAMAL, SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519,
};
use crate::ls2::LeaseSet2;

#[test]
fn generated_destination_has_expected_key_types() {
    let dest = LocalDestination::generate();
    // A destination identity keeps the legacy ElGamal filler certificate, as
    // the reference scheme prescribes, while the advertised encryption type
    // lives in `crypto_type` and in the LS2 sections.
    assert_eq!(dest.crypto_type, CRYPTO_KEY_TYPE_ECIES_X25519_AEAD);
    assert_eq!(dest.identity.crypto_key_type(), CRYPTO_KEY_TYPE_ELGAMAL);
    assert_eq!(
        dest.identity.signing_key_type(),
        SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519
    );
    // Once serialized and parsed again, the identity yields the same hash.
    let parsed = IdentityEx::from_bytes(&dest.to_bytes()).expect("parse");
    assert_eq!(parsed.ident_hash(), dest.ident_hash());
}

#[test]
fn deterministic_from_secrets() {
    let a = LocalDestination::from_secrets([1u8; 32], [2u8; 32]);
    let b = LocalDestination::from_secrets([1u8; 32], [2u8; 32]);
    assert_eq!(a.ident_hash(), b.ident_hash());
    assert_eq!(a.encryption_public(), b.encryption_public());
    let c = LocalDestination::from_secrets([3u8; 32], [2u8; 32]);
    assert_ne!(a.ident_hash(), c.ident_hash());
}

#[test]
fn ls2_built_from_destination_verifies() {
    let dest = LocalDestination::generate();
    let leases = vec![
        Lease2::new([0xAAu8; 32], 1234, 1_800_000_600),
        Lease2::new([0xBBu8; 32], 5678, 1_800_000_700),
    ];
    let ls2 = dest.build_ls2(&leases, 1_800_000_000, 600).unwrap();
    let parsed = LeaseSet2::parse_and_verify_at(&ls2, 1_800_000_000).expect("verify");
    assert_eq!(parsed.destination.ident_hash(), dest.ident_hash());
    assert_eq!(parsed.leases, leases);
    assert_eq!(parsed.expiration_secs(), 1_800_000_600);
}

#[test]
fn elgamal_destination_has_no_ecies_key() {
    let elgamal = IdentityEx::new_dsa(&[0x11u8; 256], &[0x22u8; 128]);
    assert_eq!(elgamal.crypto_key_type(), CRYPTO_KEY_TYPE_ELGAMAL);
    assert!(ecies_encryption_key(&elgamal).is_none());
}

#[test]
fn save_load_round_trip_keeps_address() {
    let dir = std::env::temp_dir().join(format!("i2p-dest-test-{}", std::process::id()));
    let path = dir.join("destination.keys.json");
    let _ = std::fs::remove_file(&path);

    let (dest, created) = LocalDestination::load_or_generate(&path).unwrap();
    assert!(created);
    let addr = *dest.ident_hash();
    let enc = dest.encryption_public();

    // The second load finds the key file already present and returns the same
    // identity.
    let (again, created) = LocalDestination::load_or_generate(&path).unwrap();
    assert!(!created);
    assert_eq!(again.ident_hash(), &addr);
    assert_eq!(again.encryption_public(), enc);

    // A key file bearing an unknown version number is rejected.
    std::fs::write(&path, br#"{"version":9,"signing_private":"00","encryption_private":"00"}"#)
        .unwrap();
    assert!(LocalDestination::load(&path).is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn proposal_161_destination_padding_persists_and_roundtrips_blob() {
    let dest = LocalDestination::generate();
    let pad = dest.padding.expect("fresh destination uses Proposal 161 padding");
    // The padding block must be independent of the encryption key and must
    // repeat eleven times, eight across the encryption field and three across
    // the signing field.
    assert_ne!(pad, dest.encryption_public());
    for chunk in dest.identity.encryption_public_key().as_chunks::<32>().0 {
        assert_eq!(chunk, &pad);
    }
    for i in 0..3 {
        assert_eq!(&dest.identity.signing_public_key()[32 * i..32 * (i + 1)], &pad);
    }

    // A round trip through the PrivateKeys blob preserves the exact identity
    // hash and the Proposal 161 padding.
    let blob = dest.private_keys_blob();
    let parsed = LocalDestination::from_private_keys_blob(&blob).unwrap();
    assert_eq!(parsed.ident_hash(), dest.ident_hash());
    assert_eq!(parsed.padding, Some(pad));
    assert_eq!(parsed.encryption_public(), dest.encryption_public());

    // A legacy JSON key file from before Proposal 161, which has no `padding`
    // field, still loads with the exact legacy address.
    let dir = std::env::temp_dir().join(format!("i2p-dest-legacy-{}", std::process::id()));
    let path = dir.join("legacy.keys.json");
    let _ = std::fs::remove_dir_all(&dir);
    let legacy = LocalDestination::from_secrets([0x11u8; 32], [0x22u8; 32]);
    assert!(legacy.padding.is_none());
    legacy.save(&path).unwrap();
    let loaded = LocalDestination::load(&path).unwrap();
    assert_eq!(loaded.ident_hash(), legacy.ident_hash());
    assert!(loaded.padding.is_none());
    let _ = std::fs::remove_dir_all(&dir);
}
