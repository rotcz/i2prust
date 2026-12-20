use super::*;
use crate::identity::IdentityEx;
use ed25519_dalek::SigningKey;

fn make_destination() -> (IdentityEx, SigningKey) {
    let signing = SigningKey::generate(&mut rand::rng());
    let crypto = [0x42u8; 32];
    let dest = IdentityEx::new_ed25519_x25519(&crypto, &signing.verifying_key().to_bytes());
    (dest, signing)
}

fn sample_leases() -> Vec<Lease2> {
    // The end dates remain within the twelve-minute future threshold of the canonical
    // verify clock these tests share, 1_799_999_000.
    vec![
        Lease2::new([0x11u8; 32], 0x0102_0304, 1_799_999_400),
        Lease2::new([0x22u8; 32], 0x0A0B_0C0D, 1_799_999_600),
    ]
}

#[test]
fn build_parse_verify_round_trip() {
    let (dest, signing) = make_destination();
    let leases = sample_leases();
    let data = build_signed_ls2(&dest, &signing, 1_799_999_000, 600, &leases, &[], &[])
        .expect("build");

    // The wire size sums identity(391), published(4), expires(2), flags(2), props
    // len(2), num keys(1), one key section(2+2+32), num leases(1), two leases of 40
    // bytes, and signature(64); the store type byte is NOT part of the buffer.
    assert_eq!(
        data.len(),
        dest.full_len() + 4 + 2 + 2 + 2 + 1 + 36 + 1 + 80 + 64
    );

    let ls = LeaseSet2::parse_and_verify_at(&data, 1_799_999_000).expect("verify");
    assert_eq!(ls.destination.ident_hash(), dest.ident_hash());
    // The published set must carry at least the destination's own key section, since a
    // decoder rejects `numKeys == 0` and ratcheting cannot proceed without the key.
    assert_eq!(ls.encryption_keys.len(), 1);
    assert_eq!(ls.encryption_keys[0].0, dest.crypto_key_type());
    assert_eq!(ls.encryption_keys[0].1, dest.crypto_key().to_vec());
    assert_eq!(ls.published_secs, 1_799_999_000);
    assert_eq!(ls.expires_secs, 600);
    assert_eq!(ls.leases, leases);
    assert_eq!(ls.expiration_secs(), 1_799_999_600);
    assert!(!ls.is_expired_at(1_799_999_599));
    assert!(ls.is_expired_at(1_799_999_601));

    // Re-serializing must reproduce the original bytes exactly.
    assert_eq!(ls.serialize().unwrap(), data);
}

#[test]
fn tampering_breaks_verification() {
    let (dest, signing) = make_destination();
    // The lease end dates stay inside the twelve-minute future threshold at now=100.
    let leases = vec![Lease2::new([0x11u8; 32], 0x0102_0304, 700)];
    let data = build_signed_ls2(&dest, &signing, 100, 600, &leases, &[], &[])
        .expect("build");

    // One byte of the published timestamp is flipped.
    let mut bad = data.clone();
    bad[dest.full_len()] ^= 0x01;
    assert!(LeaseSet2::parse_and_verify_at(&bad, 100).is_err());
    // The structure still parses, while verification no longer succeeds.
    assert!(LeaseSet2::parse(&bad).is_ok());

    // The signature is tampered with.
    let mut bad = data.clone();
    *bad.last_mut().unwrap() ^= 0x01;
    assert!(LeaseSet2::parse_and_verify_at(&bad, 100).is_err());

    // The untouched copy still verifies.
    assert!(LeaseSet2::parse_and_verify_at(&data, 100).is_ok());
}

#[test]
fn properties_and_extra_keys_round_trip() {
    let (dest, signing) = make_destination();
    let props = b"\x03x\x01zzz".to_vec();
    let keys = vec![(5u16, vec![0xAB; 832])];
    // Once more the lease ends keep within the twelve-minute future threshold at
    // now=100.
    let leases = vec![Lease2::new([0x11u8; 32], 0x0102_0304, 700)];
    let data = build_signed_ls2(&dest, &signing, 100, 600, &leases, &props, &keys)
        .expect("build");
    let ls = LeaseSet2::parse_and_verify_at(&data, 100).expect("verify");
    assert_eq!(ls.properties, props);
    assert_eq!(ls.encryption_keys, keys);
}

#[test]
fn truncated_inputs_are_rejected() {
    let (dest, signing) = make_destination();
    let data = build_signed_ls2(&dest, &signing, 100, 600, &sample_leases(), &[], &[])
        .expect("build");
    for cut in [0, 1, 10, dest.full_len(), data.len() - 1] {
        assert!(
            LeaseSet2::parse(&data[..cut]).is_err(),
            "truncation at {cut} must fail"
        );
    }
    // The signature bytes are missing, the buffer cut short by their length.
    assert!(LeaseSet2::parse(&data[..data.len() - 64]).is_err());
}

#[test]
fn oversized_lease_count_is_rejected_on_build() {
    let (dest, signing) = make_destination();
    let leases: Vec<Lease2> = (0..17)
        .map(|i| Lease2::new([i as u8; 32], i as u32, 1_800_000_000))
        .collect();
    assert!(build_signed_ls2(&dest, &signing, 100, 600, &leases, &[], &[]).is_err());
}

#[test]
fn parse_rejects_excessive_key_and_lease_counts() {
    // The one-byte counts must be capped rather than trusted for allocation: the
    // reference decoder rejects `numKeys > 8` and `numLeases > 16` (10-01).
    let (dest, signing) = make_destination();
    let data = build_signed_ls2(
        &dest,
        &signing,
        100,
        600,
        &[Lease2::new([0x11u8; 32], 1, 700)],
        &[],
        &[],
    )
    .expect("build");
    let base = dest.full_len() + 4 + 2 + 2;
    let num_keys_off = base + 2; // The properties length is zero.
    assert_eq!(data[num_keys_off], 1);
    let num_leases_off = num_keys_off + 1 + 36; // One key section occupies thirty-six bytes.
    assert_eq!(data[num_leases_off], 1);

    let mut too_many_keys = data.clone();
    too_many_keys[num_keys_off] = 9;
    assert!(LeaseSet2::parse(&too_many_keys).is_err());

    let mut too_many_leases = data.clone();
    too_many_leases[num_leases_off] = 17;
    assert!(LeaseSet2::parse(&too_many_leases).is_err());
}

#[test]
fn parse_and_verify_rejects_future_lease_end_dates() {
    // A set whose lease ends more than `LEASESET_EXPIRATION_TIME_THRESHOLD` in the
    // future is dropped, while one ending exactly at the bound is accepted.
    let (dest, signing) = make_destination();
    let now = 1_799_999_000u64;
    let leases = vec![Lease2::new([0x11u8; 32], 1, now as u32 + 721)];
    let data = build_signed_ls2(&dest, &signing, now as u32, 600, &leases, &[], &[])
        .expect("build");
    assert!(LeaseSet2::parse_and_verify_at(&data, now).is_err());

    let leases = vec![Lease2::new([0x11u8; 32], 1, now as u32 + 720)];
    let data = build_signed_ls2(&dest, &signing, now as u32, 600, &leases, &[], &[])
        .expect("build");
    assert!(LeaseSet2::parse_and_verify_at(&data, now).is_ok());
}

#[test]
fn offline_keys_round_trip_and_verification() {
    let (dest, signing) = make_destination();
    let transient = SigningKey::generate(&mut rand::rng());
    let leases = sample_leases();
    let data = build_signed_ls2_offline(
        &dest,
        &signing,
        &transient,
        1_900_000_000,
        1_799_999_000,
        600,
        &leases,
        &[],
        &[],
    )
    .expect("build");
    let ls = LeaseSet2::parse_and_verify_at(&data, 1_799_999_000).expect("verify");
    assert!(ls.has_offline_keys());
    let keys = ls.offline.as_ref().unwrap();
    assert_eq!(keys.sig_type, SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519);
    assert_eq!(
        keys.transient_key,
        transient.verifying_key().to_bytes().to_vec()
    );
    assert_eq!(ls.leases, leases);
    assert_eq!(ls.serialize().unwrap(), data);

    // Expired transient keys are rejected when the offline signature is processed.
    assert!(LeaseSet2::parse_and_verify_at(&data, 1_900_000_001).is_err());

    // Any tampering with the transient public key breaks the signature over that
    // section.
    let key_off = dest.full_len() + 4 + 2 + 2 + 4 + 2;
    let mut bad = data.clone();
    bad[key_off] ^= 0x01;
    assert!(LeaseSet2::parse_and_verify_at(&bad, 1_800_000_000).is_err());

    // Re-signing the body with a stranger's key invalidates the chain.
    let stranger = SigningKey::generate(&mut rand::rng());
    let body_len = data.len() - 64;
    let mut signed = vec![NETDB_STORE_TYPE_STANDARD_LEASESET2];
    signed.extend_from_slice(&data[..body_len]);
    let resigned = stranger.sign(&signed).to_bytes();
    let mut bad = data.clone();
    bad[body_len..].copy_from_slice(&resigned);
    assert!(LeaseSet2::parse_and_verify_at(&bad, 1_800_000_000).is_err());
}

/// Legacy DSA-SHA1 destinations such as `i2p-projekt.i2p` publish ordinary LS2s signed
/// with a forty-byte DSA signature, and every reference verifier accepts them, so this
/// one must as well: live21 once left such a page unresolvable because every response
/// was rejected as an unsupported signing key type.
#[test]
fn dsa_signed_ls2_round_trip() {
    let (dsa_pk, dsa_sk) = i2p_crypto::DsaSecretKey::generate();
    // A legacy identity: a 128-byte DSA public key (`y`), a NULL certificate, and an
    // ElGamal crypto key, forming the 387-byte layout that old destinations use.
    let dest = IdentityEx::new(
        &[0x11u8; 256],
        &dsa_pk.y,
        crate::identity::SIGNING_KEY_TYPE_DSA_SHA1,
        crate::identity::CRYPTO_KEY_TYPE_ELGAMAL,
    );
    assert_eq!(dest.full_len(), 387);
    assert_eq!(
        dest.signing_key_type(),
        crate::identity::SIGNING_KEY_TYPE_DSA_SHA1
    );

    let mut ls = LeaseSet2 {
        destination: dest.clone(),
        published_secs: 1_799_999_000,
        expires_secs: 600,
        flags: 0,
        offline: None,
        properties: Vec::new(),
        encryption_keys: vec![(CRYPTO_KEY_TYPE_ECIES_X25519_AEAD, vec![0x22u8; 32])],
        leases: sample_leases(),
        signature: Vec::new(),
    };
    // The DSA signature, forty bytes long, covers the store type byte together with the
    // serialized body, exactly as in the Ed25519 case.
    let signed = ls.serialize_signed_portion().unwrap();
    ls.signature = dsa_sk.sign(&signed).to_vec();
    assert_eq!(ls.signature.len(), 40);
    let data = ls.serialize().unwrap();
    assert_eq!(
        data.len(),
        dest.full_len() + 4 + 2 + 2 + 2 + 1 + 36 + 1 + 80 + 40
    );

    let parsed = LeaseSet2::parse_and_verify_at(&data, 1_799_999_000)
        .expect("DSA-signed LS2 verifies");
    assert_eq!(parsed.leases, sample_leases());

    // Tampering must still fail closed here as surely as in the Ed25519 tests.
    let mut bad = data.clone();
    bad[dest.full_len() + 4] ^= 0x01; // One bit is flipped in the published timestamp.
    assert!(LeaseSet2::parse_and_verify_at(&bad, 1_799_999_000).is_err());
}

/// The real `i2p-projekt.i2p` destination, legacy DSA-SHA1 with a NULL certificate,
/// taken from the published address book, must decode and parse: it is the destination
/// live21 spent forty-two lookups on while every response (ty=3, 631 bytes) was
/// rejected. The test guards the 387-byte standard identity layout that the parser must
/// accept.
#[test]
fn legacy_dsa_destination_identity_parses() {
    let b64 = "8ZAW~KzGFMUEj0pdchy6GQOOZbuzbqpWtiApEj8LHy2~O~58XKxRrA43cA23a9oDpNZDqWhRWEtehSnX5NoCwJcXWWdO1ksKEUim6cQLP-VpQyuZTIIqwSADwgoe6ikxZG0NGvy5FijgxF4EW9zg39nhUNKRejYNHhOBZKIX38qYyXoB8XCVJybKg89aMMPsCT884F0CLBKbHeYhpYGmhE4YW~aV21c5pebivvxeJPWuTBAOmYxAIgJE3fFU-fucQn9YyGUFa8F3t-0Vco-9qVNSEWfgrdXOdKT6orr3sfssiKo3ybRWdTpxycZ6wB4qHWgTSU5A-gOA3ACTCMZBsASN3W5cz6GRZCspQ0HNu~R~nJ8V06Mmw~iVYOu5lDvipmG6-dJky6XRxCedczxMM1GWFoieQ8Ysfuxq-j8keEtaYmyUQme6TcviCEvQsxyVirr~dTC-F8aZ~y2AlG5IJz5KD02nO6TRkI2fgjHhv9OZ9nskh-I2jxAzFP6Is1kyAAAA";
    let bytes = crate::i2p_base64::decode(b64).expect("decode hosts.txt destination");
    assert_eq!(bytes.len(), 387);
    let identity = IdentityEx::from_bytes(&bytes).expect("legacy identity parses");
    assert_eq!(identity.full_len(), 387);
    assert_eq!(identity.cert_type(), 0);
    assert_eq!(
        identity.signing_key_type(),
        crate::identity::SIGNING_KEY_TYPE_DSA_SHA1
    );
    assert_eq!(
        hex::encode(identity.ident_hash()),
        "a0ce38ce2224d2cecaf9929388f73379259c0c27e0debdbd7ca4cd085b55e25a"
    );
}

#[test]
fn meta_ls2_round_trip_and_tamper() {
    let (dest, signing) = make_destination();
    let entries = vec![
        MetaLease2::new([0x11u8; 32], [0, 0, 1], 10, 1_800_000_600),
        MetaLease2::new([0x22u8; 32], [0, 0, 0], 5, 1_800_000_900),
    ];
    let revocations = vec![[0x33u8; 32]];
    let data = build_signed_meta_ls2(
        &dest,
        &signing,
        1_799_999_000,
        600,
        &entries,
        &revocations,
        b"\x01k",
    )
    .expect("build");
    let ls = MetaLeaseSet2::parse_and_verify_at(&data, 1_799_999_000).expect("verify");
    assert_eq!(ls.entries, entries);
    assert_eq!(ls.revocations, revocations);
    assert_eq!(ls.properties, b"\x01k");
    assert_eq!(ls.expiration_secs(), 1_799_999_600);
    assert!(!ls.is_expired_at(1_799_999_599));
    assert!(ls.is_expired_at(1_799_999_601));
    assert_eq!(ls.serialize().unwrap(), data);

    // A tampered entry breaks the signature without disturbing the structural parse.
    let entry_off = dest.full_len() + 4 + 2 + 2 + 2 + 2 + 1;
    let mut bad = data.clone();
    bad[entry_off] ^= 0x01;
    assert!(MetaLeaseSet2::parse_and_verify_at(&bad, 1_799_999_000).is_err());
    assert!(MetaLeaseSet2::parse(&bad).is_ok());
}

#[test]
fn meta_ls2_with_offline_keys() {
    let (dest, signing) = make_destination();
    let transient = SigningKey::generate(&mut rand::rng());
    let mut offline = OfflineKeys {
        expires_secs: 1_900_000_000,
        sig_type: SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519,
        transient_key: transient.verifying_key().to_bytes().to_vec(),
        signature: Vec::new(),
    };
    offline.signature = signing.sign(&offline.signed_portion()).to_bytes().to_vec();
    let mut ls = MetaLeaseSet2 {
        destination: dest.clone(),
        published_secs: 1_799_999_000,
        expires_secs: 600,
        flags: LS2_FLAG_OFFLINE_KEYS,
        offline: Some(offline),
        properties: Vec::new(),
        entries: vec![MetaLease2::new([0x44u8; 32], [0; 3], 1, 1_800_000_000)],
        revocations: Vec::new(),
        signature: Vec::new(),
    };
    let signed = ls.serialize_signed_portion().unwrap();
    ls.signature = transient.sign(&signed).to_bytes().to_vec();
    let data = ls.serialize().unwrap();
    let parsed = MetaLeaseSet2::parse_and_verify_at(&data, 1_799_999_000).expect("verify");
    assert!(parsed.has_offline_keys());
    assert!(MetaLeaseSet2::parse_and_verify_at(&data, 1_900_000_001).is_err());
}

/// The behaviour of `pick_target`: the cheapest valid entry wins, expired and revoked
/// entries are skipped, and ties are broken by hash.
#[test]
fn meta_ls2_pick_target() {
    let (dest, signing) = make_destination();
    let entries = vec![
        MetaLease2::new([0x11u8; 32], [0; 3], 5, 1_800_000_100), // The cheapest entry.
        MetaLease2::new([0x22u8; 32], [0; 3], 10, 1_800_000_900),
        MetaLease2::new([0x33u8; 32], [0; 3], 1, 1_800_000_050), // The cheapest entry, though it is due to expire.
        MetaLease2::new([0x44u8; 32], [0; 3], 2, 1_800_000_900), // An entry that has been revoked.
    ];
    let data = build_signed_meta_ls2(
        &dest,
        &signing,
        1_799_999_000,
        600,
        &entries,
        &[[0x44u8; 32]],
        &[],
    )
    .expect("build");
    let ls = MetaLeaseSet2::parse_and_verify_at(&data, 1_799_999_000).expect("verify");

    // So long as the cost-1 entry lives, it wins.
    assert_eq!(ls.pick_target(1_800_000_040), Some([0x33u8; 32]));
    // Once that entry expires, the cost-5 entry takes its place.
    assert_eq!(ls.pick_target(1_800_000_060), Some([0x11u8; 32]));
    // Nothing survives the expiry of the last entry.
    assert_eq!(ls.pick_target(1_800_001_000), None);

    // With equal costs, the lowest hash wins.
    let tie = vec![
        MetaLease2::new([0x99u8; 32], [0; 3], 7, 1_800_000_900),
        MetaLease2::new([0x88u8; 32], [0; 3], 7, 1_800_000_900),
    ];
    let data =
        build_signed_meta_ls2(&dest, &signing, 1_799_999_000, 600, &tie, &[], &[]).unwrap();
    let ls = MetaLeaseSet2::parse_and_verify_at(&data, 1_799_999_000).unwrap();
    assert_eq!(ls.pick_target(1_800_000_000), Some([0x88u8; 32]));
}
