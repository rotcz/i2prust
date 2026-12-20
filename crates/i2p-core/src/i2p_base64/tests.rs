use super::*;

#[test]
fn roundtrip() {
    let data = [0xFBu8, 0xFF, 0x00, 0x42, 0xFE];
    let enc = encode(data);
    let dec = decode(&enc).unwrap();
    assert_eq!(dec, data);
}

#[test]
fn alphabet_uses_dash_and_tilde() {
    // The bytes 0xFB 0xFF, which standard Base64 would write as `+/`, become
    // `-~` under the I2P alphabet.
    let enc = encode([0xFBu8, 0xFF, 0xFF]);
    assert!(enc.contains('-') || enc.contains('~'));
    assert!(!enc.contains('+') && !enc.contains('/'));
    // The standard alphabet must not decode I2P strings that contain `-` or
    // `~`.
    assert!(base64::engine::general_purpose::STANDARD.decode(&enc).is_err());
}

#[test]
fn routerhash_is_44_chars_with_padding() {
    let hash = [0x42u8; 32];
    let enc = encode(hash);
    assert_eq!(enc.len(), 44);
    assert!(enc.ends_with('='));
    let dec = decode(&enc).unwrap();
    assert_eq!(dec, hash);
}
