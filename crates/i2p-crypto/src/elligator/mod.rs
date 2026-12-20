//! Elligator2 encoding for Curve25519 public keys, as the I2P ECIES-Ratchet handshake
//! uses it.
//!
//! This implements the Elligator2 map for Curve25519 that the ECIES-X25519-AEAD-Ratchet
//! handshake relies on:
//!
//! - [`encode`] maps a 32-byte Curve25519 public key -- a Montgomery u-coordinate in
//!   little-endian form -- to a 32-byte string that looks uniformly random. It succeeds
//!   only for "elligator-eligible" keys, those where `u*x*(x+A)` is a quadratic residue
//!   (Legendre symbol not `-1`; about half of all keys). The two most significant bits
//!   of the output are taken from the caller-provided random byte, matching the
//!   randomised encoding path of the specification.
//! - [`decode`] reverses the map, ignoring -- masking off -- the two most significant
//!   bits, and fails if the encoded value exceeds `(p-1)/2`.
//!
//! The big-integer arithmetic belongs to `num-bigint`; this code runs only a few times
//! per handshake, so clarity is preferred over speed.
//!
//! Reference: <https://i2p.net/en/docs/specs/ecies/> (Elligator2 section).

use anyhow::{anyhow, Result};
use num_bigint::BigUint;
use num_traits::{One, Zero};
use rand::TryRng;
use std::sync::OnceLock;
use x25519_dalek::{PublicKey, StaticSecret};

/// The precomputed field and curve constants, gathered once for the mapping.
struct Params {
    p: BigUint,
    /// `(p+3)/8`.
    p38: BigUint,
    /// `(p-1)/2`.
    p12: BigUint,
    /// `(p-1)/4`.
    p14: BigUint,
    /// `sqrt(-1) = 2^((p-1)/4) mod p`.
    sqrtn1: BigUint,
    a: BigUint,
    na: BigUint,
    u: BigUint,
    iu: BigUint,
}

fn params() -> &'static Params {
    static P: OnceLock<Params> = OnceLock::new();
    P.get_or_init(|| {
        let p = (BigUint::one() << 255u32) - BigUint::from(19u8);
        let p38 = (&p + BigUint::from(3u8)) / BigUint::from(8u8);
        let p12 = (&p - BigUint::one()) / BigUint::from(2u8);
        let p14 = (&p - BigUint::one()) / BigUint::from(4u8);
        let sqrtn1 = BigUint::from(2u8).modpow(&p14, &p);
        let a = BigUint::from(486662u32);
        let na = &p - &a;
        let u = BigUint::from(2u8);
        // `iu = 2^-1 mod p = (p+1)/2`.
        let iu = (&p + BigUint::one()) / BigUint::from(2u8);
        Params {
            p,
            p38,
            p12,
            p14,
            sqrtn1,
            a,
            na,
            u,
            iu,
        }
    })
}

/// Reads a little-endian 32-byte string as a big integer, byte-swapping first.
fn le_to_bn(b: &[u8; 32]) -> BigUint {
    let mut be = *b;
    be.reverse();
    BigUint::from_bytes_be(&be)
}

/// Writes a big integer as 32 little-endian bytes, padding then reversing.
fn bn_to_le(v: &BigUint) -> [u8; 32] {
    let be = v.to_bytes_be();
    let mut out = [0u8; 32];
    // Left-pad the big-endian bytes to 32, then reverse them into little-endian order.
    out[32 - be.len()..].copy_from_slice(&be);
    out.reverse();
    out
}

/// The Legendre symbol: 1 for a square, 0 for zero, and -1 for a non-square.
fn legendre(a: &BigUint, p: &BigUint, p12: &BigUint) -> i32 {
    if a.is_zero() {
        return 0;
    }
    let r = a.modpow(p12, p);
    if r == BigUint::one() {
        1
    } else if r == p - BigUint::one() {
        -1
    } else {
        0
    }
}

fn inv(a: &BigUint, p: &BigUint) -> Option<BigUint> {
    // A Fermat inverse is used; zero has no inverse.
    if a.is_zero() {
        return None;
    }
    Some(a.modpow(&(p - BigUint::from(2u8)), p))
}

/// The square root `r = sqrt(x) mod p`, normalised so that `r <= (p-1)/2`.
fn square_root(x: &BigUint) -> BigUint {
    let prm = params();
    let p = &prm.p;
    let t = x.modpow(&prm.p14, p); // `t = x^((p-1)/4)`.
    let mut r = x.modpow(&prm.p38, p); // `r = x^((p+3)/8)`.
    if t == p - BigUint::one() {
        // The test `t + 1 == p` is the same as `t == p - 1`.
        r = r * &prm.sqrtn1 % p;
    }
    if r > prm.p12 {
        r = p - &r;
    }
    r
}

/// Elligator2 encoding in its randomised form: `highY` and the two top bits of the
/// output both come from `rand_byte`, whose bit 0 selects `highY` while bits 6-7 are
/// copied into the most significant bits of the encoding.
///
/// Returns `None` for keys that are not elligator-eligible (about half, namely those
/// where `u*x*(x+A)` is a non-square); the caller must generate a fresh ephemeral key
/// and retry.
pub fn encode(key: &[u8; 32], rand_byte: u8) -> Option<[u8; 32]> {
    encode_inner(key, rand_byte & 0x01 != 0, Some(rand_byte))
}

/// Elligator2 encoding in its deterministic form, with the caller supplying `high_y`
/// and the top bits left as the square root produced them.
pub fn encode_deterministic(key: &[u8; 32], high_y: bool) -> Option<[u8; 32]> {
    encode_inner(key, high_y, None)
}

fn encode_inner(key: &[u8; 32], high_y: bool, rand_byte: Option<u8>) -> Option<[u8; 32]> {
    let prm = params();
    let p = &prm.p;

    let x = le_to_bn(key) % p;
    let xa = (p - ((&x + &prm.a) % p)) % p; // `p - (x + A)`.

    let uxxa = (&prm.u * &x % p) * &xa % p;
    if legendre(&uxxa, p, &prm.p12) == -1 {
        // A non-square leaves no Elligator2 preimage for this key.
        return None;
    }

    // `r = sqrt(-x/(u*(x+A)))` when `high_y` holds, and `sqrt(-(x+A)/(u*x))` otherwise.
    let r0 = if high_y {
        let xi = inv(&x, p)?;
        xi * &xa % p
    } else {
        let xai = inv(&xa, p)?;
        xai * &x % p
    };
    let r = square_root(&(r0 * &prm.iu % p));

    let mut encoded = bn_to_le(&r);
    if let Some(rb) = rand_byte {
        // The bits belong on the big-endian most significant byte, which after the byte
        // swap is the last little-endian byte.
        encoded[31] |= rb & 0xC0;
    }
    Some(encoded)
}

/// Recovers the Curve25519 u-coordinate from a 32-byte Elligator2 encoding. The two top
/// bits are masked off, and a masked value greater than `(p-1)/2` is rejected.
pub fn decode(encoded: &[u8; 32]) -> Option<[u8; 32]> {
    let prm = params();
    let p = &prm.p;

    let mut be = *encoded;
    be.reverse();
    be[0] &= 0x3F; // The two highest bits are dropped.
    let r = BigUint::from_bytes_be(&be);
    if r > prm.p12 {
        return None;
    }

    // `v = -A/(1+u*r^2)`.
    let r2 = &r * &r % p;
    let denom = (BigUint::one() + &prm.u * &r2) % p;
    let v = &prm.na * inv(&denom, p)? % p;

    // `t = v^2*(v+A)+v`; choose `x = v` when `t` is a square, and `x = -v-A` otherwise.
    let vpa = (&v + &prm.a) % p;
    let t = ((&v * &v % p) * &vpa % p + &v) % p;
    let x = if legendre(&t, p, &prm.p12) == 1 {
        v
    } else {
        // `(-v - A) mod p`.
        (p - ((&v + &prm.a) % p)) % p
    };

    Some(bn_to_le(&x))
}

/// The ECIES specification's `GENERATE_PRIVATE_ELG2()`: generates a fresh X25519 key
/// pair whose public key admits an Elligator2 encoding. About half of all keys qualify,
/// so the search may loop; the secret key and the encoded public key are returned
/// together.
pub fn generate_keypair_elg2() -> Result<(StaticSecret, [u8; 32])> {
    for _ in 0..128 {
        let secret = StaticSecret::random();
        let public = PublicKey::from(&secret).to_bytes();
        let mut rand_byte = [0u8; 1];
        rand::rngs::SysRng
            .try_fill_bytes(&mut rand_byte)
            .expect("OS CSPRNG");
        if let Some(encoded) = encode(&public, rand_byte[0]) {
            return Ok((secret, encoded));
        }
    }
    Err(anyhow!(
        "no elligator-eligible ephemeral key found in 128 attempts"
    ))
}

#[cfg(test)]
mod tests;
