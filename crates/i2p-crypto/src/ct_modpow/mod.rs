//! Constant-work modular exponentiation for secret exponents.
//!
//! `num_bigint`'s `BigUint::modpow` runs a sliding-window algorithm whose control
//! flow -- how many multiplications, which window sizes -- depends on the *bits of
//! the exponent*. For a secret exponent that is a timing side channel: an observer
//! can learn the Hamming weight and the window pattern of the exponent, and with
//! enough samples recover long-term secrets such as the ElGamal private key `x`.
//!
//! This module provides [`modpow_ct`], a square-and-multiply-**always** ladder:
//!
//! * exactly `exp_bits` squarings and exactly `exp_bits` full-width multiplications,
//!   independent of the exponent value;
//! * the next value is chosen between `sq` and `sq * base` with a branch-free byte mask
//!   (no `if bit { .. }`), so a zero bit costs the same multiplication and reduction as
//!   a one bit;
//! * both candidates and the selected value live in pre-allocated buffers, so the loop
//!   allocates nothing per bit beyond the two `BigUint` products.
//!
//! The remaining data-dependent timing lives inside `num-bigint`'s multiplication and
//! division, in carry propagation and the limb counts of the *values*.
//! [`modpow_blinded`] removes the correlation by randomising the exponent: since
//! `a^(p-1) = 1 (mod p)` for prime `p`, we have `a^e = a^(e + r*(p-1))`, so a fresh
//! random `r` is mixed into the exponent on every call and the exponent's bit pattern
//! is uniformly random from the attacker's point of view.
//!
//! # What the ladder does *not* give you
//!
//! The work pattern -- the count and operand width of every multiplication and
//! reduction -- is fixed, but `num-bigint` arithmetic still branches on the
//! *values* it processes, so single-trace timing can leak information about the
//! operands. A secret exponent must never be fed to [`modpow_ct`] directly; it
//! should always pass through [`modpow_blinded`]. A truly constant-cost
//! implementation needs fixed-width Montgomery arithmetic (`crypto-bigint`), which
//! is a larger change than this 's scope.

use num_bigint::BigUint;
use num_traits::One;
use rand::rngs::SysRng;
use rand::TryRng;

/// A fixed-width big-endian encoding, padded on the left with zeroes.
fn to_fixed_be(n: &BigUint, width: usize) -> Vec<u8> {
    let mut out = vec![0u8; width];
    write_fixed_be(n, &mut out);
    out
}

/// Writes `n` in big-endian form into `out`, left-padded with zeroes.
fn write_fixed_be(n: &BigUint, out: &mut [u8]) {
    out.fill(0);
    let raw = n.to_bytes_be();
    let width = out.len();
    if raw.len() <= width {
        out[width - raw.len()..].copy_from_slice(&raw);
    } else {
        // Callers keep values below the modulus; the low bytes are kept defensively
        // here rather than allowing a panic.
        out.copy_from_slice(&raw[raw.len() - width..]);
    }
}

/// `base^exp mod modulus` with a fixed work pattern.
///
/// `exp_bits` must be at least `exp.bits()`, since the caller fixes it (for example to
/// the modulus bit length) so that the running time does not depend on the exponent.
pub fn modpow_ct(base: &BigUint, exp: &BigUint, modulus: &BigUint, exp_bits: usize) -> BigUint {
    debug_assert!(*modulus > BigUint::one(), "modulus must be > 1");
    debug_assert!(
        exp.bits() <= exp_bits as u64,
        "exponent wider than the declared window"
    );
    let width = modulus.to_bytes_be().len();
    let exp_bytes = to_fixed_be(exp, exp_bits.div_ceil(8));
    let base = base % modulus;
    let mut result = BigUint::one();
    let mut sq_buf = vec![0u8; width];
    let mut prod_buf = vec![0u8; width];
    let mut sel_buf = vec![0u8; width];
    for i in (0..exp_bits).rev() {
        let sq = (&result * &result) % modulus;
        let prod = (&sq * &base) % modulus;
        write_fixed_be(&sq, &mut sq_buf);
        write_fixed_be(&prod, &mut prod_buf);
        let byte = exp_bytes[exp_bytes.len() - 1 - i / 8];
        let bit = (byte >> (i % 8)) & 1;
        let mask = 0u8.wrapping_sub(bit); // The mask is `0x00` or `0xFF`, according to the bit.
        for idx in 0..width {
            sel_buf[idx] = (prod_buf[idx] & mask) | (sq_buf[idx] & !mask);
        }
        result = BigUint::from_bytes_be(&sel_buf);
    }
    result
}

/// `base^exp mod p` with exponent blinding for a prime `p`.
///
/// The exponent becomes `exp + r*(p-1)` for a fresh 64-bit random `r`, which by
/// Fermat's little theorem leaves the result unchanged while rendering the exponent's
/// bit pattern unpredictable. The ladder length is fixed to `p.bits() + 65`, the exact
/// upper bound of `r*(p-1) + exp`.
pub fn modpow_blinded(base: &BigUint, exp: &BigUint, p: &BigUint) -> BigUint {
    let mut r_bytes = [0u8; 8];
    SysRng.try_fill_bytes(&mut r_bytes).expect("OS CSPRNG");
    // The value is kept non-zero, since `r = 0` would leave the exponent unblinded.
    let r = BigUint::from_bytes_be(&r_bytes) | BigUint::one();
    let p_minus_1 = p - BigUint::one();
    let blinded = exp + r * &p_minus_1;
    let exp_bits = p.bits() as usize + 65;
    modpow_ct(base, &blinded, p, exp_bits)
}

#[cfg(test)]
mod tests;
