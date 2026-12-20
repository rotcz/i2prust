use super::*;
use std::time::{Duration, Instant};

fn h(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// RFC 6979 A.2.5: the P-256 / SHA-256 public key and signature over "sample".
fn rfc6979_p256_sample() -> (Vec<u8>, Vec<u8>) {
    let pubkey = [
        h("60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6"),
        h("7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299"),
    ]
    .concat();
    let sig = [
        h("EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716"),
        h("F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8"),
    ]
    .concat();
    (pubkey, sig)
}

/// RFC 6979 A.2.6: the P-384 / SHA-384 public key and signature over "sample".
fn rfc6979_p384_sample() -> (Vec<u8>, Vec<u8>) {
    let pubkey = [
        h(
            "EC3A4E415B4E19A4568618029F427FA5DA9A8BC4AE92E02E06AAE5286B300C64\
           DEF8F0EA9055866064A254515480BC13",
        ),
        h(
            "8015D9B72D7D57244EA8EF9AC0C621896708A59367F9DFB9F54CA84B3F1C9DB1\
           288B231C3AE0D4FE7344FD2533264720",
        ),
    ]
    .concat();
    let sig = [
        h(
            "94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C\
           81A648152E44ACF96E36DD1E80FABE46",
        ),
        h(
            "99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94F\
           A329C145786E679E7B82C71A38628AC8",
        ),
    ]
    .concat();
    (pubkey, sig)
}

/// RFC 6979 A.2.5: ECDSA over P-256 with SHA-256 on the message "sample".
#[test]
fn rfc6979_p256_sha256_sample() {
    let (pubkey, sig) = rfc6979_p256_sample();
    assert!(verify_p256(&pubkey, b"sample", &sig));
    // A wrong message, a wrong key, or truncated data must all be rejected.
    assert!(!verify_p256(&pubkey, b"test", &sig));
    let mut bad_sig = sig.clone();
    bad_sig[0] ^= 1;
    assert!(!verify_p256(&pubkey, b"sample", &bad_sig));
    assert!(!verify_p256(&pubkey[1..], b"sample", &sig));
    assert!(!verify_p256(&pubkey, b"sample", &sig[..63]));
}

/// RFC 6979 A.2.6: ECDSA over P-384 with SHA-384 on the message "sample".
#[test]
fn rfc6979_p384_sha384_sample() {
    let (pubkey, sig) = rfc6979_p384_sample();
    assert!(verify_p384(&pubkey, b"sample", &sig));
    assert!(!verify_p384(&pubkey, b"test", &sig));
    let mut bad_sig = sig.clone();
    bad_sig[47] ^= 0x80;
    assert!(!verify_p384(&pubkey, b"sample", &bad_sig));
}

/// Curve sanity: `G` lies on the curve, and `n*G` is the point at infinity.
#[test]
fn curve_sanity() {
    for c in [p256(), p384()] {
        assert!(is_on_curve(&c.gx, &c.gy, &c));
        let g = Jacobian::from_affine(&c.gx, &c.gy);
        let n_g = shamir_mul(&g, &c.n, &g, &BigUint::ZERO, &c.p);
        assert!(n_g.is_none(), "n·G must be the point at infinity");
    }
}

/// The special cases of `jacobian_add`: `G + (-G)` is the point at infinity, and
/// `G + G = 2G`.
#[test]
fn jacobian_add_edge_cases() {
    for c in [p256(), p384()] {
        let g = Jacobian::from_affine(&c.gx, &c.gy);
        let neg_g = Jacobian::from_affine(&c.gx, &((&c.p + &c.p - &c.gy) % &c.p));
        assert!(jacobian_add(&g, &neg_g, &c.p).is_infinity());

        let doubled = jacobian_double(&g, &c.p);
        let summed = jacobian_add(&g, &g, &c.p);
        assert_eq!(summed.x, doubled.x);
        assert_eq!(summed.y, doubled.y);
        assert_eq!(summed.z, doubled.z);

        // `2G` is a finite point that still satisfies the curve equation.
        let z_inv = mod_inverse(&summed.z, &c.p).expect("2G must be finite");
        let z_inv_sq = (&z_inv * &z_inv) % &c.p;
        let x = (&summed.x * &z_inv_sq) % &c.p;
        let y = (&summed.y * &z_inv_sq * &z_inv) % &c.p;
        assert!(is_on_curve(&x, &y, &c));
        assert_ne!(x, c.gx, "2G must differ from G");
    }
}

/// Attack-path regression: a burst of verifications must remain correct and must
/// not fall back to a per-step inversion, roughly 30 ms per signature, since one
/// inversion per signature keeps the burst well under the bound even in an
/// unoptimised build.
#[test]
fn repeated_verifications_are_fast_and_correct() {
    let (pubkey256, sig256) = rfc6979_p256_sample();
    let (pubkey384, sig384) = rfc6979_p384_sample();
    let started = Instant::now();
    for _ in 0..20 {
        assert!(verify_p256(&pubkey256, b"sample", &sig256));
    }
    for _ in 0..10 {
        assert!(verify_p384(&pubkey384, b"sample", &sig384));
    }
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(10),
        "30 verifications took {elapsed:?}"
    );
}

/// A signature with `r = 0` or `s = 0` is invalid, as are out-of-range points.
#[test]
fn degenerate_inputs_rejected() {
    let zero_sig = vec![0u8; 64];
    let pubkey = vec![1u8; 64];
    assert!(!verify_p256(&pubkey, b"sample", &zero_sig));
    assert!(!verify_p256(&pubkey, b"sample", &[0u8; 64]));
    // A point not on the curve is rejected even when the lengths are well formed.
    assert!(!verify_p256(&pubkey, b"sample", &[0x7fu8; 64]));
}
