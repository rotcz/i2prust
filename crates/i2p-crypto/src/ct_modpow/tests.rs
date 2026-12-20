use super::*;
use num_traits::Zero;

fn bn(n: u64) -> BigUint {
    BigUint::from(n)
}

#[test]
fn matches_modpow_for_small_exponents() {
    let modulus = bn(1_000_003); // The modulus is a prime.
    for base in [2u64, 3, 7, 12345, 999_999] {
        for exp in [0u64, 1, 2, 3, 16, 255, 256, 4097, 65_535] {
            let want = bn(base).modpow(&bn(exp), &modulus);
            let got = modpow_ct(&bn(base), &bn(exp), &modulus, 24);
            assert_eq!(got, want, "base={base} exp={exp}");
        }
    }
}

#[test]
fn never_returns_zero_for_nonzero_result() {
    // By Fermat's little theorem, 2^(p-1) = 1 mod p for prime p.
    let p = bn(1_000_003);
    let got = modpow_ct(&bn(2), &(p.clone() - BigUint::one()), &p, 20);
    assert_eq!(got, BigUint::one());
}

#[test]
fn blinding_preserves_the_result() {
    let p = bn(1_000_003);
    let base = bn(65_537);
    let exp = bn(123_456);
    let want = modpow_ct(&base, &exp, &p, 24);
    for _ in 0..4 {
        assert_eq!(modpow_blinded(&base, &exp, &p), want);
    }
}

#[test]
fn zero_exponent_is_one() {
    let p = bn(1_000_003);
    assert_eq!(modpow_ct(&bn(7), &BigUint::zero(), &p, 24), BigUint::one());
}

#[test]
fn write_fixed_be_pads_and_truncates() {
    let mut out = [0xAAu8; 4];
    write_fixed_be(&bn(0x0102), &mut out);
    assert_eq!(out, [0, 0, 0x01, 0x02]);
    write_fixed_be(&BigUint::zero(), &mut out);
    assert_eq!(out, [0, 0, 0, 0]);
    // Values wider than the buffer keep their low bytes instead of causing a panic.
    let mut small = [0u8; 2];
    write_fixed_be(&BigUint::from(0x0102_0304u32), &mut small);
    assert_eq!(small, [0x03, 0x04]);
}
