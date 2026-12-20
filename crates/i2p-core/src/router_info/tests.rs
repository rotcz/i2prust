use super::*;

#[test]
fn ssu2_mtu_option_set_parse_remove() {
    let identity = IdentityEx::new_ed25519_x25519(&[1u8; 32], &[2u8; 32]);
    let mut ri = RouterInfo::with_ssu2(
        identity,
        "1.2.3.4".to_string(),
        2082,
        "AAAA".to_string(),
        "BBBB".to_string(),
        "B".to_string(),
    );
    assert!(ri.ssu2_address(true).unwrap().ssu2_mtu().is_none());
    ri.set_ssu2_address_mtu(true, Some(1400));
    assert_eq!(ri.ssu2_address(true).unwrap().ssu2_mtu(), Some(1400));
    // The default size is never published; the option is simply omitted from the
    // address.
    ri.set_ssu2_address_mtu(true, Some(1500));
    assert!(ri.ssu2_address(true).unwrap().ssu2_mtu().is_none());
    ri.set_ssu2_address_mtu(true, Some(0));
    assert!(ri.ssu2_address(true).unwrap().ssu2_mtu().is_none());
    // Garbage parses as an absent value rather than as an error.
    let mut addr = ri.ssu2_address(true).unwrap().clone();
    addr.options.insert("mtu".to_string(), "junk".to_string());
    assert!(addr.ssu2_mtu().is_none());
    // A valid value survives a complete RouterInfo serialization round trip, its
    // address options being encoded inline.
    ri.set_ssu2_address_mtu(true, Some(1280));
    let bytes = ri.serialize();
    let decoded = RouterInfo::deserialize(&bytes).expect("deserialize");
    assert_eq!(decoded.ssu2_address(true).unwrap().ssu2_mtu(), Some(1280));
}
use crate::identity::IdentityEx;

fn make_test_identity() -> IdentityEx {
    let crypto_key = [0xAAu8; 32];
    let sig_key = [0xBBu8; 32];
    IdentityEx::new_ed25519_x25519(&crypto_key, &sig_key)
}

#[test]
fn ipv6_hosts_are_classified_correctly() {
    // A globally routable IPv6 address is publishable, whereas link-local,
    // unique-local, loopback, unspecified, and v4-mapped private addresses are not.
    assert!(is_globally_routable_host("2606:4700:4700::1111"));
    assert!(!is_globally_routable_host("fe80::1"));
    assert!(!is_globally_routable_host("fc00::1"));
    assert!(!is_globally_routable_host("fd12:3456::1"));
    assert!(!is_globally_routable_host("::1"));
    assert!(!is_globally_routable_host("::"));
    assert!(!is_globally_routable_host("::ffff:192.168.1.1"));
    assert!(is_globally_routable_host("::ffff:93.184.216.5"));
    assert!(!is_globally_routable_host("203.0.113.5"));
    assert!(!is_globally_routable_host("100.64.1.1"));
}

#[test]
fn add_ntcp2_address_appends_published_v6() {
    let mut ri = RouterInfo::with_ntcp2(
        make_test_identity(),
        "93.184.216.5".into(),
        29180,
        "key".into(),
        "iv".into(),
        false,
    );
    ri.add_ntcp2_address("2606:4700:4700::1111".into(), 29180, "key6", "iv6", false);
    assert_eq!(ri.addresses.len(), 2);
    let v6 = ri
        .addresses
        .iter()
        .find(|a| a.options.get("host").is_some_and(|h| h.contains(':')))
        .expect("v6 address present");
    assert_eq!(v6.cost, 3, "COST_NTCP2_PUBLISHED");
    assert_eq!(v6.get_option("port"), Some("29180"));
    assert_eq!(v6.get_option("s"), Some("key6"));
}

#[test]
fn test_router_info_roundtrip() {
    let identity = make_test_identity();
    let ri = RouterInfo::with_ntcp2(
        identity,
        "93.184.216.5".into(),
        29180,
        "teststaticpubkey==".into(),
        "testiv0000000000000==".into(),
        false,
    );

    let bytes = ri.serialize();
    let parsed = RouterInfo::deserialize(&bytes).unwrap();

    assert_eq!(ri.identity.ident_hash(), parsed.identity.ident_hash());
    assert_eq!(ri.timestamp, parsed.timestamp);
    assert_eq!(ri.addresses.len(), parsed.addresses.len());
    assert_eq!(ri.properties, parsed.properties);
    assert_eq!(ri.signature, parsed.signature);

    // The decoded address is checked field by field.
    let addr = &parsed.addresses[0];
    assert_eq!(addr.transport, Transport::NTCP2);
    assert_eq!(addr.host(), Some("93.184.216.5"));
    assert_eq!(addr.port(), Some(29180));
    assert_eq!(addr.get_option("s"), Some("teststaticpubkey=="));
    assert_eq!(addr.get_option("i"), Some("testiv0000000000000=="));
    assert_eq!(addr.get_option("v"), Some("2"));
}

#[test]
fn test_with_ntcp2_unpublishes_non_routable_hosts() {
    for host in ["127.0.0.1", "10.0.0.1", "192.168.1.1", "169.254.1.1", "0.0.0.0", "::", "::1", ""] {
        let ri = RouterInfo::with_ntcp2(
            make_test_identity(),
            host.into(),
            29180,
            "key".into(),
            "iv".into(),
            false,
        );
        let addr = &ri.addresses[0];
        assert_eq!(addr.host(), None, "host {host:?} should not be published");
        assert_eq!(addr.cost, 14, "unpublished address should use cost 14");
        assert!(addr.get_option("s").is_some());
    }

    // A genuinely public IP address must be published.
    let ri = RouterInfo::with_ntcp2(
        make_test_identity(),
        "93.184.216.5".into(),
        29180,
        "key".into(),
        "iv".into(),
        false,
    );
    assert_eq!(ri.addresses[0].host(), Some("93.184.216.5"));
}

#[test]
fn test_ntcp2_pq_variant_option() {
    // The `pq` option carries the hybrid variant (3, 4, or 5) on published addresses
    // only, while `v` remains 2 for every variant: the published convention keeps `v=2`
    // and announces the hybrid choice in a separate `pq` option.
    for (variant, expected) in [(0u8, None), (3, Some("3")), (4, Some("4")), (5, Some("5"))] {
        let ri = RouterInfo::with_ntcp2_version(
            make_test_identity(),
            "93.184.216.5".into(),
            29180,
            "key".into(),
            "iv".into(),
            variant,
        );
        let addr = &ri.addresses[0];
        assert_eq!(addr.get_option("v"), Some("2"));
        assert_eq!(addr.get_option("pq"), expected, "variant {variant}");
    }
    // Addresses that remain unpublished, as a firewalled router keeps them, never
    // advertise `pq`.
    let ri = RouterInfo::with_ntcp2_version(
        make_test_identity(),
        "192.168.1.1".into(),
        29180,
        "key".into(),
        "iv".into(),
        5,
    );
    assert_eq!(ri.addresses[0].get_option("pq"), None);
    // The older boolean compatibility form still maps to ML-KEM-768, that is, `pq=4`.
    let ri = RouterInfo::with_ntcp2(
        make_test_identity(),
        "93.184.216.5".into(),
        29180,
        "key".into(),
        "iv".into(),
        true,
    );
    assert_eq!(ri.addresses[0].get_option("pq"), Some("4"));
}

#[test]
fn test_version_tuple_and_high_bandwidth() {
    let mut ri = RouterInfo::with_ntcp2(
        make_test_identity(),
        "93.184.216.5".into(),
        29180,
        "key".into(),
        "iv".into(),
        false,
    );
    // The default constructor publishes the version this implementation carries as its
    // own.
    assert!(ri.version_tuple().unwrap() >= (0, 9, 58));

    for (raw, expected) in [
        ("0.9.58", Some((0, 9, 58))),
        ("0.9.70", Some((0, 9, 70))),
        ("0.9.5", Some((0, 9, 5))),
        ("2.60.0", Some((2, 60, 0))),
        ("2.60.0-beta", Some((2, 60, 0))),
        ("garbage", None),
        ("", None),
    ] {
        ri.properties
            .insert("router.version".into(), raw.to_string());
        assert_eq!(ri.version_tuple(), expected, "version {raw:?}");
    }
    ri.properties.remove("router.version");
    assert_eq!(ri.version_tuple(), None);

    // High bandwidth is signalled by the caps O, P, and X alone; `R` and `U`, which
    // speak of reachability, must not qualify.
    for (caps, expected) in [
        ("L", false),
        ("N", false),
        ("O", true),
        ("P", true),
        ("X", true),
        ("RU", false),
        ("fR", false),
        ("fPX", true),
    ] {
        ri.properties.insert("caps".into(), caps.to_string());
        assert_eq!(ri.is_high_bandwidth(), expected, "caps {caps:?}");
    }
}

#[test]
fn test_canonical_bytes_consistency() {
    let identity = make_test_identity();
    let ri = RouterInfo::with_ntcp2(
        identity,
        "192.168.1.1".into(),
        29180,
        "abc123".into(),
        "iv0000".into(),
        false,
    );

    let canon1 = ri.canonical_bytes_without_sig();
    let canon2 = ri.canonical_bytes_without_sig();

    // The canonical bytes must be deterministic from one call to the next.
    assert_eq!(canon1, canon2);
}

#[test]
fn test_multiple_addresses() {
    let identity = make_test_identity();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    let mut ntcp2_opts = HashMap::new();
    ntcp2_opts.insert("host".into(), "10.0.0.1".into());
    ntcp2_opts.insert("port".into(), "29180".into());
    ntcp2_opts.insert("s".into(), "ntcp2key".into());
    ntcp2_opts.insert("v".into(), "4".into());

    let mut ssu2_opts = HashMap::new();
    ssu2_opts.insert("host".into(), "10.0.0.1".into());
    ssu2_opts.insert("port".into(), "29181".into());
    ssu2_opts.insert("i".into(), "introkey".into());
    ssu2_opts.insert("v".into(), "4".into());

    let mut properties = HashMap::new();
    properties.insert("caps".into(), "LB".into());
    properties.insert("router.version".into(), "0.1.0".into());
    properties.insert("netId".into(), "2".into());

    let ri = RouterInfo {
        identity,
        timestamp: now,
        addresses: vec![
            Address {
                cost: 1,
                date: now,
                transport: Transport::NTCP2,
                options: ntcp2_opts,
            },
            Address {
                cost: 2,
                date: now,
                transport: Transport::SSU2,
                options: ssu2_opts,
            },
        ],
        properties,
        signature: Vec::new(),
        raw_canonical: None,
    };

    let bytes = ri.serialize();
    let parsed = RouterInfo::deserialize(&bytes).unwrap();

    assert_eq!(parsed.addresses.len(), 2);
    assert_eq!(parsed.addresses[0].transport, Transport::NTCP2);
    assert_eq!(parsed.addresses[1].transport, Transport::SSU2);
    assert_eq!(parsed.addresses[0].host(), Some("10.0.0.1"));
    assert_eq!(parsed.addresses[1].host(), Some("10.0.0.1"));
    assert_eq!(parsed.addresses[0].port(), Some(29180));
    assert_eq!(parsed.addresses[1].port(), Some(29181));
}

#[test]
fn test_with_ssu2_published_roundtrip() {
    let identity = make_test_identity();
    let static_key = [0x21u8; 32];
    let intro_key = [0x7eu8; 32];
    let ri = RouterInfo::with_ssu2(
        identity,
        "93.184.216.7".into(),
        29181,
        crate::i2p_base64::encode(static_key),
        crate::i2p_base64::encode(intro_key),
        "BC".into(), // Peer testing and the introducer role are both asserted here.
    );

    let addr = &ri.addresses[0];
    assert_eq!(addr.transport, Transport::SSU2);
    assert_eq!(addr.cost, 8, "COST_SSU2_DIRECT");
    assert_eq!(addr.host(), Some("93.184.216.7"));
    assert_eq!(addr.port(), Some(29181));
    assert_eq!(addr.get_option("caps"), Some("BC"));
    assert_eq!(addr.ssu2_version(), Some(2));
    assert_eq!(addr.ssu2_static_key(), Some(static_key));
    assert_eq!(addr.ssu2_intro_key(), Some(intro_key));
    assert!(addr.is_v4());
    assert!(!addr.is_v6());

    // The address survives a round trip over the wire.
    let parsed = RouterInfo::deserialize(&ri.serialize()).unwrap();
    let addr = &parsed.addresses[0];
    assert_eq!(addr.transport, Transport::SSU2);
    assert_eq!(addr.ssu2_static_key(), Some(static_key));
    assert_eq!(addr.ssu2_intro_key(), Some(intro_key));
    assert_eq!(addr.ssu2_version(), Some(2));
}

#[test]
fn test_with_ssu2_unpublished() {
    let identity = make_test_identity();
    let static_key = [0x33u8; 32];
    let intro_key = [0x44u8; 32];
    for host in ["127.0.0.1", "10.0.0.1", "192.168.1.1", "0.0.0.0", ""] {
        let ri = RouterInfo::with_ssu2(
            identity.clone(),
            host.into(),
            29181,
            crate::i2p_base64::encode(static_key),
            crate::i2p_base64::encode(intro_key),
            String::new(),
        );
        let addr = &ri.addresses[0];
        assert_eq!(addr.host(), None, "host {host:?} should not be published");
        assert_eq!(addr.port(), None);
        assert_eq!(addr.cost, 15, "COST_SSU2_NON_PUBLISHED");
        assert_eq!(addr.get_option("caps"), Some("4"), "family flag for v4");
        assert!(addr.is_v4());
        assert!(!addr.is_v6());
        // The `s`, `i`, and `v` options are published even when the address itself is
        // unpublished, as the reference behaviour requires.
        assert_eq!(addr.ssu2_static_key(), Some(static_key));
        assert_eq!(addr.ssu2_intro_key(), Some(intro_key));
        assert_eq!(addr.ssu2_version(), Some(2));
    }

    // The IPv6 wildcard yields the family flag '6'.
    let ri = RouterInfo::with_ssu2(
        identity,
        "::".into(),
        29181,
        crate::i2p_base64::encode(static_key),
        crate::i2p_base64::encode(intro_key),
        String::new(),
    );
    let addr = &ri.addresses[0];
    assert_eq!(addr.get_option("caps"), Some("6"));
    assert!(addr.is_v6());
    assert!(!addr.is_v4());
}

#[test]
fn test_ssu2_key_parsing_negative() {
    let identity = make_test_identity();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    let mut opts = HashMap::new();
    opts.insert("s".into(), "!!!not-base64!!!".into());
    opts.insert("i".into(), crate::i2p_base64::encode([0x11u8; 32]));
    opts.insert("v".into(), "2".into());
    let ri = RouterInfo {
        identity,
        timestamp: now,
        addresses: vec![Address {
            cost: 15,
            date: now,
            transport: Transport::SSU2,
            options: opts,
        }],
        properties: HashMap::new(),
        signature: Vec::new(),
        raw_canonical: None,
    };
    let addr = &ri.addresses[0];
    assert_eq!(addr.ssu2_static_key(), None, "invalid base64");
    assert_eq!(addr.ssu2_intro_key(), Some([0x11u8; 32]));
    assert_eq!(addr.ssu2_version(), Some(2));
}

#[test]
fn test_ssu2_address_selection() {
    let identity = make_test_identity();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    let ssu2_v4 = Address {
        cost: 8,
        date: now,
        transport: Transport::SSU2,
        options: {
            let mut o = HashMap::new();
            o.insert("host".into(), "93.184.216.9".into());
            o.insert("port".into(), "29181".into());
            o
        },
    };
    let ssu2_v6 = Address {
        cost: 8,
        date: now,
        transport: Transport::SSU2,
        options: {
            let mut o = HashMap::new();
            o.insert("host".into(), "2001:db8::1".into());
            o.insert("port".into(), "29181".into());
            o
        },
    };
    let ri = RouterInfo {
        identity,
        timestamp: now,
        addresses: vec![ssu2_v4, ssu2_v6],
        properties: HashMap::new(),
        signature: Vec::new(),
        raw_canonical: None,
    };
    assert_eq!(
        ri.ssu2_address(true).unwrap().host(),
        Some("93.184.216.9")
    );
    assert_eq!(
        ri.ssu2_address(false).unwrap().host(),
        Some("2001:db8::1")
    );
}

#[test]
fn test_properties_roundtrip() {
    let identity = make_test_identity();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    let mut properties = HashMap::new();
    properties.insert("caps".into(), "LfB".into());
    properties.insert("router.version".into(), "2.60.0".into());
    properties.insert("netId".into(), "2".into());
    properties.insert("family".into(), "testfamily".into());

    let ri = RouterInfo {
        identity,
        timestamp: now,
        addresses: vec![],
        properties,
        signature: Vec::new(),
        raw_canonical: None,
    };

    let bytes = ri.serialize();
    let parsed = RouterInfo::deserialize(&bytes).unwrap();

    assert_eq!(parsed.properties.get("caps"), Some(&"LfB".to_string()));
    assert_eq!(
        parsed.properties.get("router.version"),
        Some(&"2.60.0".to_string())
    );
    assert_eq!(parsed.properties.get("netId"), Some(&"2".to_string()));
    assert_eq!(
        parsed.properties.get("family"),
        Some(&"testfamily".to_string())
    );
}

#[test]
fn test_empty_addresses() {
    let identity = make_test_identity();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    let ri = RouterInfo {
        identity,
        timestamp: now,
        addresses: vec![],
        properties: HashMap::new(),
        signature: Vec::new(),
        raw_canonical: None,
    };

    let bytes = ri.serialize();
    let parsed = RouterInfo::deserialize(&bytes).unwrap();

    assert!(parsed.addresses.is_empty());
    assert!(parsed.properties.is_empty());
}

#[test]
fn test_sign_and_verify_ed25519() {
    use crate::identity::CRYPTO_KEY_TYPE_ECIES_X25519_AEAD;
    use crate::identity::SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519;

    // A real Ed25519 keypair is generated.
    let mut csprng = rand::rng();
    let signing_key = ed25519_dalek::SigningKey::generate(&mut csprng);
    let verifying_key = signing_key.verifying_key();

    let sig_pub = verifying_key.to_bytes();
    let crypto_key = [0xAAu8; 32];

    // The identity is assembled around that genuine Ed25519 public key.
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
    signing_key_padded[padding..128].copy_from_slice(&sig_pub);

    let identity = IdentityEx::new(
        &public_key,
        &signing_key_padded,
        SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519,
        CRYPTO_KEY_TYPE_ECIES_X25519_AEAD,
    );

    let mut ri = RouterInfo::with_ntcp2(
        identity,
        "10.0.0.1".into(),
        29180,
        "teststaticpubkey==".into(),
        "testiv0000000000000==".into(),
        false,
    );

    // The canonical bytes are signed with the private key.
    let canon = ri.canonical_bytes_without_sig();
    use ed25519_dalek::Signer;
    let sig = signing_key.sign(&canon);
    ri.signature = sig.to_bytes().to_vec();

    // The signature verifies against the identity.
    assert!(ri.verify_signature());

    // Flipping a byte of the signature makes verification fail.
    let mut tampered = ri.clone();
    tampered.signature[0] ^= 0xFF;
    assert!(!tampered.verify_signature());

    // Changing the signed data makes verification fail as well.
    let mut tampered2 = ri.clone();
    tampered2.timestamp += 1;
    assert!(!tampered2.verify_signature());
}

/// DSA_SHA1, the legacy I2P signature type 0: the identity carries only `y`, and
/// verification relies on the fixed I2P domain parameters.
#[test]
fn test_sign_and_verify_dsa_sha1() {
    use i2p_crypto::DsaSecretKey;

    let (dsa_pub, dsa_sec) = DsaSecretKey::generate();
    let identity = IdentityEx::new_dsa(&[0x11u8; 256], &dsa_pub.y);
    assert_eq!(
        identity.signing_key_type(),
        crate::identity::SIGNING_KEY_TYPE_DSA_SHA1
    );

    let mut ri = RouterInfo {
        identity,
        timestamp: 1_700_000_000_000,
        addresses: vec![],
        properties: std::collections::HashMap::new(),
        signature: Vec::new(),
        raw_canonical: None,
    };
    let canon = ri.canonical_bytes_without_sig();
    ri.signature = dsa_sec.sign(&canon).to_vec();

    assert!(ri.verify_signature());

    // A tampered signature and tampered data must both fail.
    let mut bad_sig = ri.clone();
    bad_sig.signature[0] ^= 0x01;
    assert!(!bad_sig.verify_signature());
    let mut bad_data = ri.clone();
    bad_data.timestamp += 1;
    assert!(!bad_data.verify_signature());
}

/// Unsupported signature types must be rejected in a fail-closed manner; the reference
/// behaviour likewise refuses to construct verifiers for RSA and GOST.
#[test]
fn test_unsupported_sig_type_fails_closed() {
    use crate::identity::CRYPTO_KEY_TYPE_ELGAMAL;

    // RSA_SHA256_2048 (type 4) has no verifier here, and the reference behaviour offers
    // none either; it must not be accepted blindly, as an earlier version of this code
    // once did by returning `true`.
    let identity = IdentityEx::new(
        &[0x22u8; 256],
        &[0x33u8; 128],
        crate::identity::SIGNING_KEY_TYPE_RSA_SHA256_2048,
        CRYPTO_KEY_TYPE_ELGAMAL,
    );
    let ri = RouterInfo {
        identity,
        timestamp: 1_700_000_000_000,
        addresses: vec![],
        properties: std::collections::HashMap::new(),
        // A signature of the RSA-2048 size, deliberately well-formed in appearance.
        signature: vec![0x44u8; 256],
        raw_canonical: None,
    };
    assert!(!ri.verify_signature());
}

/// Confirms that a real RouterInfo from reseed data can be parsed, and with it that the
/// length-prefixed property format works as intended.
#[test]
fn test_parse_real_router_info_with_length_prefixed_options() {
    // A RouterInfo is built by hand in the length-prefixed wire format, imitating what
    // reseed would deliver.
    let identity = make_test_identity();

    // The options are given realistic values.
    let mut options = HashMap::new();
    options.insert("host".into(), "132.145.193.226".into());
    options.insert("port".into(), "10566".into());
    options.insert("s".into(), "duXVlEqyZvxszq9puLgTlzjtRMwOxf7UZwym2~7qriU=".into());
    options.insert("i".into(), "nZ2XSXMKV2v0islma8-yqA==".into());
    options.insert("v".into(), "2".into());

    let address = Address {
        cost: 3,
        date: 1779444127129,
        transport: Transport::NTCP2,
        options,
    };

    let mut properties = HashMap::new();
    properties.insert("caps".into(), "LfB".into());
    properties.insert("router.version".into(), "2.60.0".into());
    properties.insert("netId".into(), "2".into());

    let ri = RouterInfo {
        identity,
        timestamp: 1779444127129,
        addresses: vec![address],
        properties,
        signature: Vec::new(),
        raw_canonical: None,
    };

    let bytes = ri.serialize();
    let parsed = RouterInfo::deserialize(&bytes).unwrap();

    // The address options must come back exactly as they were written.
    let addr = &parsed.addresses[0];
    assert_eq!(addr.host(), Some("132.145.193.226"));
    assert_eq!(addr.port(), Some(10566));
    assert_eq!(addr.get_option("v"), Some("2"));
    assert!(addr.get_option("s").is_some());
    assert!(addr.get_option("i").is_some());

    // The properties are checked as well.
    assert_eq!(parsed.properties.get("caps"), Some(&"LfB".to_string()));
    assert_eq!(
        parsed.properties.get("router.version"),
        Some(&"2.60.0".to_string())
    );
}

#[test]
fn caps_manipulation() {
    let enc_pub = [0x11; 32];
    let sig_pub = [0x22; 32];
    let identity = IdentityEx::new_ed25519_x25519(&enc_pub, &sig_pub);
    let mut ri = RouterInfo::with_ntcp2(
        identity,
        "93.184.216.7".into(),
        2048,
        "s".into(),
        "iv".into(),
        false,
    );
    assert!(!ri.is_floodfill());
    ri.add_cap('f');
    ri.add_cap('f'); // Adding the same cap a second time changes nothing.
    assert!(ri.is_floodfill());
    assert_eq!(ri.properties.get("caps").map(String::as_str), Some("Lf"));
    ri.set_caps("");
    assert!(!ri.properties.contains_key("caps"));
    assert!(!ri.is_floodfill());
}

#[test]
fn update_caps_property_matches_i2pd() {
    let identity = IdentityEx::new_ed25519_x25519(&[0x11; 32], &[0x12; 32]);
    let mut ri = RouterInfo::with_ntcp2(
        identity,
        "93.184.216.7".into(),
        2048,
        "s".into(),
        "iv".into(),
        false,
    );
    // A floodfill router, reachable, with medium congestion.
    ri.update_caps_property('L', true, Some(true), Congestion::Medium);
    assert_eq!(ri.properties.get("caps").map(String::as_str), Some("OfRD"));
    // A non-floodfill router, unreachable, with high congestion.
    ri.update_caps_property('P', false, Some(false), Congestion::High);
    assert_eq!(ri.properties.get("caps").map(String::as_str), Some("PUE"));
    // An extra-bandwidth router that rejects all traffic.
    ri.update_caps_property('X', true, None, Congestion::RejectAll);
    assert_eq!(ri.properties.get("caps").map(String::as_str), Some("XfG"));
    // The lower congestion classes fold to 'L', since K, M, and N are dropped at
    // publication.
    ri.update_caps_property('M', false, None, Congestion::Low);
    assert_eq!(ri.properties.get("caps").map(String::as_str), Some("L"));
}

#[test]
fn ssu2_introducers_roundtrip_and_expiry() {
    let mut ri = RouterInfo::with_ntcp2(
        make_test_identity(),
        "10.0.0.1".into(),
        29180,
        "teststaticpubkey==".into(),
        "testiv0000000000000==".into(),
        false,
    );
    let exp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 3600;
    let hash = [0x11u8; 32];
    let s_b64 = crate::i2p_base64::encode([0x22u8; 32]);
    let i_b64 = crate::i2p_base64::encode([0x33u8; 32]);
    ri.add_ssu2_address(
        "0.0.0.0".into(),
        0,
        s_b64.clone(),
        i_b64.clone(),
        "B".into(),
        &[(hash, 0x5566_7788, exp)],
    );
    let parsed = ri.ssu2_introducers();
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0], (hash, 0x5566_7788, exp));

    // Entries whose expiration has passed are dropped when the introducers are read.
    ri.add_ssu2_address(
        "0.0.0.0".into(),
        0,
        s_b64,
        i_b64,
        "B".into(),
        &[(hash, 7, 1000)],
    );
    assert!(ri.ssu2_introducers().is_empty());
}

/// A RouterInfo signed by a real Ed25519 key, returned together with the wire bytes it
/// was parsed from.
fn signed_wire_ri() -> (Vec<u8>, RouterInfo) {
    use crate::identity::{
        CRYPTO_KEY_TYPE_ECIES_X25519_AEAD, SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519,
    };
    let mut csprng = rand::rng();
    let signing_key = ed25519_dalek::SigningKey::generate(&mut csprng);
    let sig_pub = signing_key.verifying_key().to_bytes();
    let mut public_key = [0u8; 256];
    public_key[..32].copy_from_slice(&[0xAAu8; 32]);
    for i in 1..8 {
        let mut block = [0u8; 32];
        block[0] = i as u8;
        public_key[32 * i..32 * (i + 1)].copy_from_slice(&block);
    }
    let mut signing_key_padded = [0u8; 128];
    signing_key_padded[128 - 32..].copy_from_slice(&sig_pub);
    let identity = IdentityEx::new(
        &public_key,
        &signing_key_padded,
        SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519,
        CRYPTO_KEY_TYPE_ECIES_X25519_AEAD,
    );
    let mut ri = RouterInfo::with_ntcp2(
        identity,
        "10.0.0.1".into(),
        29180,
        "teststaticpubkey==".into(),
        "testiv0000000000000==".into(),
        false,
    );
    ri.properties.insert("netId".into(), "2".into());
    use ed25519_dalek::Signer;
    ri.signature = signing_key
        .sign(&ri.canonical_bytes_without_sig())
        .to_bytes()
        .to_vec();
    let wire = ri.serialize();
    (wire, ri)
}

/// A sealed RouterInfo carries exactly the message whose signature was checked, and
/// reading it back never verifies the signature a second time.
#[test]
fn the_seal_binds_the_exact_signed_bytes() {
    let (wire, _) = signed_wire_ri();
    let parsed = RouterInfo::deserialize(&wire).expect("fixture parses");
    let sealed = parsed.verify_seal().expect("a valid Ed25519 RI must seal");
    assert_eq!(sealed.wire_bytes(), wire, "seal keeps the received message");
    assert_eq!(
        sealed.get().raw_canonical,
        RouterInfo::deserialize(&wire).unwrap().raw_canonical,
        "identity + canonical bytes + signature travel together"
    );

    let before = signature_verifications();
    for _ in 0..1000 {
        std::hint::black_box(sealed.get().timestamp);
        std::hint::black_box(sealed.wire_bytes());
    }
    assert!(
        signature_verifications() - before < 100,
        "shared access to a sealed RouterInfo must not re-verify it"
    );
}

/// `raw_canonical` without the matching signature proves nothing. Keeping the
/// signed bytes but swapping in a foreign signature, or the reverse, must not
/// produce a seal.
#[test]
fn the_same_canonical_bytes_with_a_different_signature_do_not_seal() {
    let (wire, _) = signed_wire_ri();
    let (other, _) = signed_wire_ri();

    // The canonical part is the same, but the signature comes from another RouterInfo.
    let mut swapped = wire.clone();
    let n = swapped.len();
    swapped[n - 64..].copy_from_slice(&other[other.len() - 64..]);
    let parsed = RouterInfo::deserialize(&swapped).expect("parses");
    assert_eq!(
        parsed.raw_canonical,
        RouterInfo::deserialize(&wire).unwrap().raw_canonical,
        "the canonical part is byte-identical"
    );
    assert!(
        parsed.verify_seal().is_none(),
        "a foreign signature must not seal the original bytes"
    );

    // Another RouterInfo's canonical bytes are made to carry our signature.
    let mut retargeted = other.clone();
    let m = retargeted.len();
    retargeted[m - 64..].copy_from_slice(&wire[n - 64..]);
    assert!(
        RouterInfo::deserialize(&retargeted)
            .unwrap()
            .verify_seal()
            .is_none(),
        "a valid signature must not seal different bytes"
    );
}

/// A locally built RouterInfo, having no received buffer, seals over the re-encoding
/// that `wire_bytes` publishes.
#[test]
fn a_locally_built_router_info_seals_over_its_wire_encoding() {
    let (_, ri) = signed_wire_ri();
    let wire = ri.serialize();
    assert!(ri.raw_canonical.is_none());
    let sealed = ri.verify_seal().expect("a self-signed RI must seal");
    assert_eq!(sealed.wire_bytes(), wire);
    assert_eq!(sealed.into_router_info().wire_bytes(), wire);
}

#[test]
fn hidden_and_unreachable_caps_suppress_published_and_reachable() {
    let s = crate::i2p_base64::encode([0x21u8; 32]);
    let i = crate::i2p_base64::encode([0x44u8; 32]);
    let now = 1_700_000_000u64;

    // A cost-15 firewalled SSU2 address with neither host, port, nor introducers.
    for caps in ["XU", "XH"] {
        let mut ri = RouterInfo::with_ssu2(
            make_test_identity(),
            "127.0.0.1".into(),
            29181,
            s.clone(),
            i.clone(),
            String::new(),
        );
        ri.set_caps(caps);
        assert_eq!(ri.addresses[0].cost, 15);
        assert_eq!(ri.addresses[0].host(), None);
        assert_eq!(ri.addresses[0].port(), None);
        assert_eq!(ri.supported_transports(), TransportMask::SSU2_V4);
        assert!(ri.published_transports().is_empty());
        assert!(ri.reachable_transports_at(now).is_empty());
        assert!(!ri.is_published_v4());
    }

    // A hidden or 'U' router that holds a direct published address must not publish it
    // either.
    let mut direct = RouterInfo::with_ssu2(
        make_test_identity(),
        "93.184.216.7".into(),
        29181,
        s,
        i,
        "BC".into(),
    );
    assert_eq!(direct.published_transports(), TransportMask::SSU2_V4);
    assert!(direct.is_published_v4());
    direct.set_caps("XU");
    assert!(direct.has_unreachable_cap());
    assert!(!direct.is_hidden());
    assert!(direct.published_transports().is_empty());
    assert!(direct.reachable_transports_at(now).is_empty());
    direct.set_caps("XH");
    assert!(direct.is_hidden());
    assert!(!direct.has_unreachable_cap());
    assert!(direct.published_transports().is_empty());
    assert!(direct.reachable_transports_at(now).is_empty());
}

#[test]
fn ssu2_introducers_gate_reachability_and_nat2nat() {
    let s = crate::i2p_base64::encode([0x21u8; 32]);
    let i = crate::i2p_base64::encode([0x44u8; 32]);
    let now = 1_700_000_000u64;
    let exp = now + 60;

    let initiator = RouterInfo::with_ssu2(
        make_test_identity(),
        "93.184.216.7".into(),
        29181,
        s.clone(),
        i.clone(),
        "BC".into(),
    );

    // A firewalled SSU2 address reachable only through an introducer whose lease is
    // still live.
    let mut firewalled = RouterInfo::with_ssu2(
        make_test_identity(),
        "127.0.0.1".into(),
        29181,
        s.clone(),
        i.clone(),
        String::new(),
    );
    firewalled.add_ssu2_address(
        "0.0.0.0".into(),
        0,
        s.clone(),
        i.clone(),
        String::new(),
        &[([0x77u8; 32], 0x5566_7788, exp)],
    );
    assert_eq!(firewalled.addresses.len(), 1);
    assert_eq!(firewalled.addresses[0].cost, 15);
    assert!(firewalled.published_transports().is_empty());
    assert_eq!(
        firewalled.reachable_transports_at(now),
        TransportMask::SSU2_V4
    );
    assert!(firewalled.is_reachable_from_at(&initiator, now));
    assert!(firewalled.is_reachable_from_at(&initiator, now + 59));
    assert!(firewalled.reachable_transports_at(exp).is_empty());
    assert!(!firewalled.is_reachable_from_at(&initiator, exp));

    // Two firewalled nodes without direct addresses can reach each other only through
    // NAT-to-NAT traversal.
    let other_firewalled = RouterInfo::with_ssu2(
        make_test_identity(),
        "127.0.0.1".into(),
        29181,
        s.clone(),
        i.clone(),
        String::new(),
    );
    assert!(firewalled.is_nat2nat_only(&other_firewalled));
    assert!(other_firewalled.is_nat2nat_only(&firewalled));
    assert!(!initiator.is_nat2nat_only(&firewalled));
    assert!(!firewalled.is_nat2nat_only(&initiator));

    // Introducers that have expired, or that carry a zero tag or a zero hash, do not
    // make the node reachable.
    let mut expired = RouterInfo::with_ssu2(
        make_test_identity(),
        "127.0.0.1".into(),
        29181,
        s.clone(),
        i.clone(),
        String::new(),
    );
    expired.add_ssu2_address(
        "0.0.0.0".into(),
        0,
        s.clone(),
        i.clone(),
        String::new(),
        &[([0x77u8; 32], 1, now)],
    );
    assert!(expired.reachable_transports_at(now).is_empty());

    let mut zero_tag = RouterInfo::with_ssu2(
        make_test_identity(),
        "127.0.0.1".into(),
        29181,
        s.clone(),
        i.clone(),
        String::new(),
    );
    zero_tag.add_ssu2_address(
        "0.0.0.0".into(),
        0,
        s.clone(),
        i.clone(),
        String::new(),
        &[([0x77u8; 32], 0, exp)],
    );
    assert!(zero_tag.reachable_transports_at(now).is_empty());

    let mut zero_hash = RouterInfo::with_ssu2(
        make_test_identity(),
        "127.0.0.1".into(),
        29181,
        s,
        i,
        String::new(),
    );
    zero_hash.add_ssu2_address(
        "0.0.0.0".into(),
        0,
        crate::i2p_base64::encode([0x21u8; 32]),
        crate::i2p_base64::encode([0x44u8; 32]),
        String::new(),
        &[([0u8; 32], 1, exp)],
    );
    assert!(zero_hash.reachable_transports_at(now).is_empty());
}

#[test]
fn directed_reachability_respects_transport_and_ip_family() {
    let s = crate::i2p_base64::encode([0x21u8; 32]);
    let iv = crate::i2p_base64::encode([0x55u8; 16]);
    let now = 1_700_000_000u64;

    let v4 = RouterInfo::with_ntcp2(
        make_test_identity(),
        "93.184.216.7".into(),
        29180,
        s.clone(),
        iv.clone(),
        false,
    );
    let v6 = RouterInfo::with_ntcp2(
        make_test_identity(),
        "2606:4700:4700::1111".into(),
        29180,
        s.clone(),
        iv.clone(),
        false,
    );
    assert_eq!(v4.supported_transports(), TransportMask::NTCP2_V4);
    assert_eq!(v4.published_transports(), TransportMask::NTCP2_V4);
    assert!(v4.is_published_v4());
    assert_eq!(v6.supported_transports(), TransportMask::NTCP2_V6);
    assert_eq!(v6.published_transports(), TransportMask::NTCP2_V6);
    assert!(!v6.is_published_v4());

    assert!(!v6.is_reachable_from_at(&v4, now));
    assert!(!v4.is_reachable_from_at(&v6, now));

    let mut dual = v4.clone();
    dual.add_ntcp2_address("2606:4700:4700::1111".into(), 29180, &s, &iv, false);
    assert_eq!(
        dual.supported_transports(),
        TransportMask::NTCP2_V4 | TransportMask::NTCP2_V6
    );
    assert_eq!(
        dual.published_transports(),
        TransportMask::NTCP2_V4 | TransportMask::NTCP2_V6
    );
    assert!(dual.published_transports().has_v4());
    assert!(dual.published_transports().has_v6());
    assert!(dual.is_reachable_from_at(&v6, now));
    assert!(v4.is_reachable_from_at(&dual, now));
    assert!(v6.is_reachable_from_at(&dual, now));
    assert!(!dual.is_nat2nat_only(&v4));

    // Different transports within the same IP family do not intersect.
    let ssu2_v4 = RouterInfo::with_ssu2(
        make_test_identity(),
        "93.184.216.7".into(),
        29181,
        s,
        crate::i2p_base64::encode([0x44u8; 32]),
        "BC".into(),
    );
    assert_eq!(ssu2_v4.supported_transports(), TransportMask::SSU2_V4);
    assert!(!ssu2_v4.is_reachable_from_at(&v4, now));
    assert!(!v4.is_reachable_from_at(&ssu2_v4, now));

    // The helpers of `TransportMask` are exercised in turn.
    assert!(TransportMask::default().is_empty());
    assert!(!TransportMask::NTCP2_V4.is_empty());
    assert!(TransportMask::NTCP2_V4.has_v4());
    assert!(!TransportMask::NTCP2_V4.has_v6());
    assert!(TransportMask::SSU2_V6.has_v6());
    assert!(TransportMask::NTCP2_V4.intersects(TransportMask::NTCP2_V4));
    assert!(!TransportMask::NTCP2_V4.intersects(TransportMask::SSU2_V4));
}
