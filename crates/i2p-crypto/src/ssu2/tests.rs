use super::*;

fn hex(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

const KEY: &[u8; 32] = b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\
    \x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f";

/// RFC 8439 section 2.4.2 presents the 114-byte "Sunscreen" plaintext
/// encrypted with the key `00..1f`, the nonce
/// `000000000000004a00000000` and the initial counter set to 1.
#[test]
fn rfc8439_sunscreen_counter1() {
    let nonce: [u8; 12] = [0, 0, 0, 0, 0, 0, 0, 0x4a, 0, 0, 0, 0];
    let plaintext = hex(
        "4c616469657320616e642047656e746c656d656e206f662074686520636c617373206f66202739393a204966204920636f756c64206f6666657220796f75206f6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73637265656e20776f756c642062652069742e",
    );
    let expected = hex(
        "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0bf91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d807ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab77937365af90bbf74a35be6b40b8eedf2785e42874d",
    );
    let mut buf = plaintext.clone();
    chacha20_xor(KEY, &nonce, &mut buf);
    assert_eq!(buf, expected);
}

/// This golden vector from `gen_ssu2_vectors.py` gives a 48-byte
/// keystream under the all-zero nonce, the arrangement used to obfuscate
/// the `headerX` of a SessionRequest.
#[test]
fn chacha20_xor_zero_nonce_golden() {
    let nonce = [0u8; 12];
    let expected = hex(
        "18b84231ade6a6d113615c61af434e27f8b1f3f5e1ad5b5cecf8fc122a35755c7208086dd1ee3c5d9d815824640e003c",
    );
    let mut buf = vec![0u8; 48];
    chacha20_xor(KEY, &nonce, &mut buf);
    assert_eq!(buf, expected);
    // XOR is its own inverse, so a second pass over the buffer brings back
    // the zeros it started with.
    chacha20_xor(KEY, &nonce, &mut buf);
    assert!(buf.iter().all(|&b| b == 0));
}

/// This is a golden vector for the header mask over a non-zero 12-byte
/// window.
#[test]
fn header_mask_golden() {
    let nonce: [u8; 12] = [
        0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b,
    ];
    let mask = header_mask(KEY, &nonce);
    assert_eq!(mask, hex("f8547c81724aee01").as_slice());
}

/// The nonce layout places four zero bytes before the packet number as a
/// little-endian 64-bit integer, `[0;4] || LE64(seqn)`.
#[test]
fn create_nonce_layout() {
    assert_eq!(create_nonce(0), [0u8; 12]);
    let n = create_nonce(0x0102030405060708);
    assert_eq!(&n[..4], &[0, 0, 0, 0]);
    assert_eq!(&n[4..], &[0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01]);
    let n = create_nonce(u64::MAX);
    assert_eq!(&n[4..], &[0xff; 8]);
}

/// RFC 5869 test case 3 uses a zero-length salt (HashLen zero bytes) and
/// empty info, which exercises the zero-length-IKM extract path against
/// the published vector.
#[test]
fn hkdf_rfc5869_test3_zerolen() {
    let salt = [0u8; 32];
    let ikm = [0x0bu8; 22];
    let mut out = [0u8; 42];
    hkdf_sha256(&salt, &ikm, b"", &mut out).unwrap();
    assert_eq!(
        out.to_vec(),
        hex("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8")
    );
}

/// This golden vector exercises a kh2-style derivation with an empty IKM.
#[test]
fn hkdf_sess_create_header_golden() {
    let mut out = [0u8; 32];
    hkdf_sha256(KEY, b"", b"SessCreateHeader", &mut out).unwrap();
    assert_eq!(
        out.to_vec(),
        hex("ed8cb976c5687e4ce1c491d4672828bb153a3aa438c8f3250603432e66188a82")
    );
    let mut out = [0u8; 32];
    hkdf_sha256(KEY, b"", b"SessionConfirmed", &mut out).unwrap();
    assert_eq!(
        out.to_vec(),
        hex("c2ee78475a23207694621e951f16497e263c532746b0b464baa1c58db843a56b")
    );
}

/// This golden vector covers the first data-phase KDF step,
/// `HKDF(ck, "", "", 64)`.
#[test]
fn hkdf_zerolen_empty_info_golden() {
    let mut out = [0u8; 64];
    hkdf_sha256(KEY, b"", b"", &mut out).unwrap();
    assert_eq!(
        out.to_vec(),
        hex("1d7e0d6f1d9da2d68dabed53b5f88345f3fd01cb75411fbe5aa4293bd8f430d63ed9b8035bbf370b8cfef7ff15007de45488e18660c84e3d996e8e6c658fa7f8")
    );
}

/// This golden vector exercises a MixKey-style derivation with a
/// non-empty IKM.
#[test]
fn hkdf_full_ikm_golden() {
    let ikm: Vec<u8> = (0x20u8..0x40).collect();
    let mut out = [0u8; 64];
    hkdf_sha256(KEY, &ikm, b"", &mut out).unwrap();
    assert_eq!(
        out.to_vec(),
        hex("2607f5d05b268e0057684567787ed2f250fdb6e5b0572df9ef57a29539e5b5f8ccc538566c93ab32f7106fbee1e0e9fa5501f6363b63ce894b3a27385f13c86c")
    );
}

/// This golden vector covers the data-phase KDF with a fixed chaining
/// key, taken from `gen_ssu2_handshake_vectors.py`.
#[test]
fn derive_ssu2_data_phase_keys_golden() {
    let (ab, ba) = derive_ssu2_data_phase_keys(KEY);
    assert_eq!(
        ab.to_vec(),
        hex("3e1013507ca792670848de323a5fa0aca7d3879e95cdab2f05826965490e41891a7a498c71e01fd5ea965c349dbff42b8bf0ff2c1caa1ea5dd61f07df5dc2075")
    );
    assert_eq!(
        ba.to_vec(),
        hex("8f64e3f0e16758dae77e65e77664f06871bc6d8b29a67dc3f8a8b0d0f356353c92e578c49b907e61c2ea5f3c2c60b93ede0fde0b7eb4b25638c1b141f79ab6fb")
    );
}
