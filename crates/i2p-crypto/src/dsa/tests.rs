use super::*;

#[test]
fn test_dsa_keygen() {
    let (pub_key, sec_key) = DsaSecretKey::generate();
    assert_ne!(sec_key.0, [0u8; 20]);
    let bytes = pub_key.to_bytes();
    let restored = DsaPublicKey::from_bytes(&bytes);
    assert_eq!(restored.p, pub_key.p);
    assert_eq!(restored.q, pub_key.q);
    assert_eq!(restored.g, pub_key.g);
    assert_eq!(restored.y, pub_key.y);
}

/// A DSA_SHA1 RouterInfo carries only `y` (128 bytes), while `p`, `q`, and `g` are the
/// fixed I2P parameters; verification must work with a key in that form.
#[test]
fn test_verify_with_i2p_signing_key_field() {
    let (pub_key, sec_key) = DsaSecretKey::generate();
    let sig = sec_key.sign(b"router info canonical bytes");
    let restored = DsaPublicKey::from_i2p_signing_key(&pub_key.y).unwrap();
    assert_eq!(restored.y, pub_key.y);
    assert!(restored.verify(b"router info canonical bytes", &sig));
    assert!(!restored.verify(b"other bytes", &sig));
    assert!(DsaPublicKey::from_i2p_signing_key(&[0u8; 64]).is_none());
}

#[test]
fn test_dsa_sign_verify() {
    let (pub_key, sec_key) = DsaSecretKey::generate();
    let data = b"Hello I2P DSA!";
    let sig = sec_key.sign(data);
    assert!(pub_key.verify(data, &sig));
}

#[test]
fn test_dsa_verify_wrong_data() {
    let (pub_key, sec_key) = DsaSecretKey::generate();
    let data = b"original data";
    let sig = sec_key.sign(data);
    assert!(!pub_key.verify(b"tampered data", &sig));
}

#[test]
fn test_dsa_verify_wrong_key() {
    let (_, sec_key) = DsaSecretKey::generate();
    let (wrong_pub, _) = DsaSecretKey::generate();
    let data = b"test data";
    let sig = sec_key.sign(data);
    assert!(!wrong_pub.verify(data, &sig));
}

#[test]
fn test_dsa_params_consistency() {
    // The prime `q` must divide `p - 1`.
    let p = i2p_dsa_params_p();
    let q = i2p_dsa_params_q();
    let p_minus_1 = &p - BigUint::one();
    assert_eq!(&p_minus_1 % &q, BigUint::ZERO, "q must divide p-1");

    // The generator `g` must generate the subgroup of order `q`: `g^q mod p == 1`.
    let g = i2p_dsa_params_g();
    let one = g.modpow(&q, &p);
    assert_eq!(one, BigUint::one(), "g^q mod p must be 1");

    // And `g` must not merely be the trivial element.
    assert_ne!(g, BigUint::one(), "g must not be 1");
}

#[test]
fn test_dsa_known_signature() {
    // A fixed-parameter test, for consistency with the published I2P constants.
    let p = i2p_dsa_params_p();
    let q = i2p_dsa_params_q();
    let g = i2p_dsa_params_g();

    // The trivial private key `x = 1` keeps the algebra easy to follow.
    let x = BigUint::one();
    let y = g.modpow(&x, &p);

    let pub_key = DsaPublicKey {
        p: to_128_bytes(&p),
        q: to_20_bytes(&q),
        g: to_128_bytes(&g),
        y: to_128_bytes(&y),
    };
    let sec_key = DsaSecretKey({
        let mut bytes = [0u8; 20];
        bytes[19] = 1;
        bytes
    });

    let data = b"test";
    let sig = sec_key.sign(data);
    assert!(pub_key.verify(data, &sig));
}

/// The secret exponent never reaches `Debug`, and the key can be wiped; `Zeroize`
/// is derived, and the type also zeroizes itself when dropped.
#[test]
fn secret_key_debug_is_redacted_and_zeroizable() {
    let (_pk, mut sk) = DsaSecretKey::generate();
    assert_eq!(format!("{sk:?}"), "DsaSecretKey(<20 bytes, redacted>)");
    sk.zeroize();
    assert!(
        sk.0.iter().all(|&b| b == 0),
        "zeroize must clear the exponent"
    );
}
