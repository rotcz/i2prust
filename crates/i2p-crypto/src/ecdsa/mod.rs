//! ECDSA signature verification over NIST P-256 and P-384.
//!
//! These are I2P signing key types 1 (`ECDSA_SHA256_P256`) and 2 (`ECDSA_SHA384_P384`),
//! following the published conventions:
//!
//! - the public key is raw `x || y`, each coordinate big-endian and padded to the field
//!   size (64 or 96 bytes in all, with no `0x04` prefix);
//! - the signature is raw `r || s`, each padded to the group order size (64 or 96 bytes
//!   in all);
//! - the digest is computed internally over the message, SHA-256 for P-256 and SHA-384
//!   for P-384, the hash matching the curve.
//!
//! The arithmetic uses `num-bigint` in projective **Jacobian** coordinates:
//! doubling and addition never invert a field element, and verification combines
//! `u1*G + u2*Q` with Shamir's trick, so a whole signature needs exactly one
//! modular inversion instead of roughly 770 `modpow` calls. Correctness is checked
//! against the RFC 6979 test vectors.

use num_bigint::BigUint;
use num_traits::Zero;
use sha2::{Digest, Sha256, Sha384};

/// The hash used with a curve, matching I2P signature types 1 and 2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HashKind {
    Sha256,
    Sha384,
}

impl HashKind {
    fn digest(self, msg: &[u8]) -> Vec<u8> {
        match self {
            HashKind::Sha256 => Sha256::digest(msg).to_vec(),
            HashKind::Sha384 => Sha384::digest(msg).to_vec(),
        }
    }
}

/// A short-Weierstrass curve `y^2 = x^3 + ax + b` over `GF(p)`, with base point `G` of
/// prime order `n` and the raw coordinate size in bytes.
struct Curve {
    p: BigUint,
    a: BigUint,
    b: BigUint,
    gx: BigUint,
    gy: BigUint,
    n: BigUint,
    coord_len: usize,
    hash: HashKind,
}

fn bn(hex: &str) -> BigUint {
    BigUint::parse_bytes(hex.as_bytes(), 16).expect("valid hex constant")
}

/// NIST P-256 (secp256r1), as published in FIPS 186-4 and SEC 2.
fn p256() -> Curve {
    let p = bn("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff");
    let a = &p - BigUint::from(3u32);
    Curve {
        p,
        a,
        b: bn("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b"),
        gx: bn("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"),
        gy: bn("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"),
        n: bn("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"),
        coord_len: 32,
        hash: HashKind::Sha256,
    }
}

/// NIST P-384 (secp384r1), as published in FIPS 186-4 and SEC 2.
fn p384() -> Curve {
    let p = bn(
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe\
         ffffffff0000000000000000ffffffff",
    );
    let a = &p - BigUint::from(3u32);
    Curve {
        p,
        a,
        b: bn(
            "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875a\
             c656398d8a2ed19d2a85c8edd3ec2aef",
        ),
        gx: bn(
            "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a38\
             5502f25dbf55296c3a545e3872760ab7",
        ),
        gy: bn(
            "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c0\
             0a60b1ce1d7e819d7a431d7c90ea0e5f",
        ),
        n: bn(
            "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf\
             581a0db248b0a77aecec196accc52973",
        ),
        coord_len: 48,
        hash: HashKind::Sha384,
    }
}

/// A point in projective Jacobian coordinates, representing the affine point
/// `(X / Z^2, Y / Z^3)`; `Z == 0` is the point at infinity.
#[derive(Clone)]
struct Jacobian {
    x: BigUint,
    y: BigUint,
    z: BigUint,
}

impl Jacobian {
    fn infinity() -> Self {
        Self {
            x: BigUint::from(1u32),
            y: BigUint::from(1u32),
            z: BigUint::ZERO,
        }
    }

    fn from_affine(x: &BigUint, y: &BigUint) -> Self {
        Self {
            x: x.clone(),
            y: y.clone(),
            z: BigUint::from(1u32),
        }
    }

    fn is_infinity(&self) -> bool {
        self.z.is_zero()
    }
}

/// A modular inverse by Fermat's little theorem; `m` must be prime.
fn mod_inverse(a: &BigUint, m: &BigUint) -> Option<BigUint> {
    if a.is_zero() {
        return None;
    }
    Some(a.modpow(&(m - BigUint::from(2u32)), m))
}

/// The curve equation `y^2 = x^3 + ax + b (mod p)`.
fn is_on_curve(x: &BigUint, y: &BigUint, curve: &Curve) -> bool {
    let lhs = (y * y) % &curve.p;
    let rhs = ((x * x % &curve.p) * x + &curve.a * x + &curve.b) % &curve.p;
    lhs == rhs
}

/// Point doubling for `a = -3`, as on both NIST curves: 4 multiplications and 4
/// squarings with no inversion ("dbl-2001-b" in the EFD).
fn jacobian_double(p1: &Jacobian, p: &BigUint) -> Jacobian {
    if p1.is_infinity() || p1.y.is_zero() {
        return Jacobian::infinity();
    }
    let two = BigUint::from(2u32);
    let three = BigUint::from(3u32);
    let four = BigUint::from(4u32);
    let eight = BigUint::from(8u32);

    let delta = (&p1.z * &p1.z) % p; // The square `Z1^2`.
    let gamma = (&p1.y * &p1.y) % p; // The square `Y1^2`.
    let beta = (&p1.x * &gamma) % p; // The product `X1 * Y1^2`.
    // `alpha = 3*X1^2 + a*Z1^4 = 3(X1 - Z1^2)(X1 + Z1^2)` when `a = -3`.
    let x_minus_delta = (p + &p1.x - &delta) % p;
    let x_plus_delta = (&p1.x + &delta) % p;
    let alpha = (&three * &x_minus_delta * &x_plus_delta) % p;
    let eight_beta = (&eight * &beta) % p;
    let x3 = (&alpha * &alpha + p * &eight - &eight_beta) % p;
    let y_plus_z = (&p1.y + &p1.z) % p;
    let z3 = (&y_plus_z * &y_plus_z + p * &two - &gamma - &delta) % p;
    let four_beta = (&four * &beta) % p;
    let eight_gamma_sq = (&eight * &gamma * &gamma) % p;
    let y3 = (&alpha * (p + &four_beta - &x3) + p * &eight - &eight_gamma_sq) % p;
    Jacobian {
        x: x3,
        y: y3,
        z: z3,
    }
}

/// Point addition in Jacobian coordinates, without inversion ("add-2007-bl" in the
/// EFD). It falls back to [`jacobian_double`] when the points are equal, and returns
/// the point at infinity when they are opposites.
fn jacobian_add(p1: &Jacobian, p2: &Jacobian, p: &BigUint) -> Jacobian {
    if p1.is_infinity() {
        return p2.clone();
    }
    if p2.is_infinity() {
        return p1.clone();
    }
    let two = BigUint::from(2u32);
    let three = BigUint::from(3u32);
    let four = BigUint::from(4u32);

    let z1_sq = (&p1.z * &p1.z) % p;
    let z2_sq = (&p2.z * &p2.z) % p;
    let u1 = (&p1.x * &z2_sq) % p;
    let u2 = (&p2.x * &z1_sq) % p;
    let s1 = (&p1.y * &p2.z * &z2_sq) % p;
    let s2 = (&p2.y * &p1.z * &z1_sq) % p;
    if u1 == u2 {
        // The x coordinates agree: either `P == Q`, which calls for doubling, or
        // `Q == -P`, whose sum is the point at infinity.
        if s1 == s2 {
            return jacobian_double(p1, p);
        }
        return Jacobian::infinity();
    }
    let h = (p + &u2 - &u1) % p;
    let i = (&four * &h * &h) % p;
    let j = (&h * &i) % p;
    let r = (&two * (p + &s2 - &s1)) % p;
    let v = (&u1 * &i) % p;
    let x3 = (&r * &r + p * &three - &j - &two * &v) % p;
    let two_s1_j = (&two * &s1 * &j) % p;
    let y3 = (&r * (p + &v - &x3) + p * &two - &two_s1_j) % p;
    let z_sum = (&p1.z + &p2.z) % p;
    let z3 = ((&z_sum * &z_sum + p * &two - &z1_sq - &z2_sq) % p * &h) % p;
    Jacobian {
        x: x3,
        y: y3,
        z: z3,
    }
}

/// The affine `x` coordinate of `u1*G + u2*Q`, computed with Shamir's trick and a
/// single inversion for the whole sum; `None` when the sum is the point at infinity.
fn shamir_mul(
    g: &Jacobian,
    u1: &BigUint,
    q: &Jacobian,
    u2: &BigUint,
    p: &BigUint,
) -> Option<BigUint> {
    let g_plus_q = jacobian_add(g, q, p);
    let mut acc = Jacobian::infinity();
    let bits = u1.bits().max(u2.bits());
    for i in (0..bits).rev() {
        acc = jacobian_double(&acc, p);
        match (u1.bit(i), u2.bit(i)) {
            (true, false) => acc = jacobian_add(&acc, g, p),
            (false, true) => acc = jacobian_add(&acc, q, p),
            (true, true) => acc = jacobian_add(&acc, &g_plus_q, p),
            (false, false) => {}
        }
    }
    let z_inv = mod_inverse(&acc.z, p)?;
    Some((&acc.x * &z_inv * &z_inv) % p)
}

/// The verification core of ECDSA (FIPS 186-4 section 6.4.2).
fn verify_with(curve: &Curve, pubkey: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let len = curve.coord_len;
    if pubkey.len() != 2 * len || sig.len() != 2 * len {
        return false;
    }
    let qx = BigUint::from_bytes_be(&pubkey[..len]);
    let qy = BigUint::from_bytes_be(&pubkey[len..]);
    if qx >= curve.p || qy >= curve.p || !is_on_curve(&qx, &qy, curve) {
        return false;
    }
    let r = BigUint::from_bytes_be(&sig[..len]);
    let s = BigUint::from_bytes_be(&sig[len..]);
    if r.is_zero() || s.is_zero() || r >= curve.n || s >= curve.n {
        return false;
    }
    // `e` is made of the leftmost `min(hash_bits, n_bits)` bits of the digest; for
    // P-256 and P-384 the hash length equals the order length, so `e` is the full
    // digest.
    let digest = curve.hash.digest(msg);
    let n_bits = curve.n.bits();
    let mut e = BigUint::from_bytes_be(&digest);
    let hash_bits = 8 * digest.len() as u64;
    if hash_bits > n_bits {
        e >>= (hash_bits - n_bits) as usize;
    }
    // `u1 = e*s^-1 mod n` and `u2 = r*s^-1 mod n`.
    let Some(w) = mod_inverse(&s, &curve.n) else {
        return false;
    };
    let u1 = &e * &w % &curve.n;
    let u2 = &r * &w % &curve.n;
    // `R = u1*G + u2*Q`.
    let g = Jacobian::from_affine(&curve.gx, &curve.gy);
    let q = Jacobian::from_affine(&qx, &qy);
    let Some(x) = shamir_mul(&g, &u1, &q, &u2, &curve.p) else {
        return false;
    };
    x % &curve.n == r
}

/// Verifies an ECDSA/SHA-256 signature on P-256 (I2P signature type 1).
///
/// The public key `pubkey` is raw `x||y` (64 bytes), and `sig` is raw `r||s` (64
/// bytes).
pub fn verify_p256(pubkey: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    verify_with(&p256(), pubkey, msg, sig)
}

/// Verifies an ECDSA/SHA-384 signature on P-384 (I2P signature type 2).
///
/// The public key `pubkey` is raw `x||y` (96 bytes), and `sig` is raw `r||s` (96
/// bytes).
pub fn verify_p384(pubkey: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    verify_with(&p384(), pubkey, msg, sig)
}

#[cfg(test)]
mod tests;
