use super::*;

#[test]
fn test_elgamal_keygen() {
    let (pub_key, sec_key) = ElGamalSecretKey::generate();
    // Neither key may be all zeros.
    assert_ne!(pub_key.0, [0u8; 256]);
    assert_ne!(sec_key.0, [0u8; 256]);
}

#[test]
fn test_elgamal_encrypt_decrypt() {
    let (pub_key, sec_key) = ElGamalSecretKey::generate();
    let plaintext = [0xABu8; ELGAMAL_PT_SIZE];
    let ciphertext = pub_key.encrypt(&plaintext).unwrap();
    // As the I2P specification requires, the ciphertext is exactly 514 bytes with zero
    // separators.
    assert_eq!(ciphertext.len(), 514);
    assert_eq!(ciphertext[0], 0);
    assert_eq!(ciphertext[257], 0);
    let decrypted = sec_key.decrypt(&ciphertext).unwrap();

    assert_eq!(decrypted, plaintext);
}

#[test]
fn test_elgamal_different_keys_fail() {
    let (pub_key, _) = ElGamalSecretKey::generate();
    let (_, wrong_sec) = ElGamalSecretKey::generate();
    let plaintext = [0xCDu8; ELGAMAL_PT_SIZE];
    let ciphertext = pub_key.encrypt(&plaintext).unwrap();
    // With the wrong key, the embedded SHA-256 will almost certainly fail to match.
    assert!(wrong_sec.decrypt(&ciphertext).is_err());
}

#[test]
fn test_encrypt_block_roundtrip() {
    let (pub_key, sec_key) = ElGamalSecretKey::generate();
    let mut block = [0u8; ELGAMAL_PT_SIZE];
    block[..32].copy_from_slice(&[0x11u8; 32]); // The session key occupies the first thirty-two bytes.
    block[32..64].copy_from_slice(&[0x22u8; 32]); // The next thirty-two bytes carry the pre-IV.
    let ct = encrypt_block(&pub_key, &block).unwrap();
    assert_eq!(ct.len(), ELGAMAL_CT_SIZE);
    let pt = decrypt_block(&sec_key, &ct).unwrap();
    assert_eq!(pt, block);
}

/// The secret exponent never reaches `Debug`, and the key can be wiped; `Zeroize`
/// is derived, and the type also zeroizes itself when dropped.
#[test]
fn secret_key_debug_is_redacted_and_zeroizable() {
    let (_pk, mut sk) = ElGamalSecretKey::generate();
    assert_eq!(format!("{sk:?}"), "ElGamalSecretKey(<256 bytes, redacted>)");
    sk.zeroize();
    assert!(
        sk.0.iter().all(|&b| b == 0),
        "zeroize must clear the exponent"
    );
}
