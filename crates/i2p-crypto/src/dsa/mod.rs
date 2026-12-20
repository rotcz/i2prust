//! I2P DSA (Digital Signature Algorithm), kept for legacy routers.
//!
//! I2P uses DSA with a 1024-bit key, and the signature format is `[r:20][s:20]`, forty
//! bytes in all.
//!
//! The hash is SHA-1, as the I2P specification requires.
//!
//! The `p`, `q`, and `g` parameters are the published I2P constants:
//!
//! - `p` is a 1024-bit prime (128 bytes)
//! - `q` is a 160-bit prime divisor of `p - 1` (20 bytes)
//! - `g` is a generator of the order-`q` subgroup (128 bytes)

use digest::Digest;
use num_bigint::BigUint;
use num_traits::One;
use rand::rngs::SysRng;
use rand::TryRng;
use sha1::Sha1;
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::ct_modpow::{modpow_blinded, modpow_ct};

/// Samples uniformly from `1..limit` by rejection.
///
/// Reducing `BigUint::from_bytes_be(20B) % q` would bias the low end of the range: with
/// the I2P DSA group, `2^160 / q` is approximately 1.54, so the first roughly 54
/// percent of `[0, q)` becomes twice as likely as the rest. For the per-signature nonce
/// `k` that bias suffices to recover the long-term key `x` from a handful of signatures
/// by a hidden-number lattice attack, which is why the reference implementations
/// **reject** out-of-range samples instead of reducing them.
fn sample_nonzero_below(limit: &BigUint, bytes: usize) -> BigUint {
    let mut buf = vec![0u8; bytes];
    loop {
        SysRng.try_fill_bytes(&mut buf).expect("OS CSPRNG");
        let v = BigUint::from_bytes_be(&buf);
        if v > BigUint::ZERO && &v < limit {
            return v;
        }
    }
}

/// An I2P DSA public key, 404 bytes laid out as `p:128 || q:20 || g:128 || y:128`.
#[derive(Debug, Clone)]
pub struct DsaPublicKey {
    pub p: [u8; 128],
    pub q: [u8; 20],
    pub g: [u8; 128],
    pub y: [u8; 128],
}

/// An I2P DSA secret key, twenty bytes holding `x`.
///
/// It is zeroized when dropped, and `Debug` never prints the exponent.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DsaSecretKey(pub [u8; 20]);

impl fmt::Debug for DsaSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DsaSecretKey(<20 bytes, redacted>)")
    }
}

impl DsaPublicKey {
    /// Parses from 404 bytes (`128 + 20 + 128 + 128`).
    pub fn from_bytes(bytes: &[u8; 404]) -> Self {
        let mut p = [0u8; 128];
        let mut q = [0u8; 20];
        let mut g = [0u8; 128];
        let mut y = [0u8; 128];
        p.copy_from_slice(&bytes[0..128]);
        q.copy_from_slice(&bytes[128..148]);
        g.copy_from_slice(&bytes[148..276]);
        y.copy_from_slice(&bytes[276..404]);
        Self { p, q, g, y }
    }

    /// Serializes to 404 bytes.
    pub fn to_bytes(&self) -> [u8; 404] {
        let mut out = [0u8; 404];
        out[0..128].copy_from_slice(&self.p);
        out[128..148].copy_from_slice(&self.q);
        out[148..276].copy_from_slice(&self.g);
        out[276..404].copy_from_slice(&self.y);
        out
    }

    /// Builds a verification key from an I2P identity's signing-key field.
    ///
    /// For DSA_SHA1 an I2P identity carries only `y` (128 bytes), while the fixed `p`,
    /// `q`, and `g` parameters are the published I2P constants, supplied here rather
    /// than read from the identity.
    pub fn from_i2p_signing_key(y: &[u8]) -> Option<Self> {
        if y.len() != 128 {
            return None;
        }
        let mut y_arr = [0u8; 128];
        y_arr.copy_from_slice(y);
        Some(Self {
            p: to_128_bytes(&i2p_dsa_params_p()),
            q: to_20_bytes(&i2p_dsa_params_q()),
            g: to_128_bytes(&i2p_dsa_params_g()),
            y: y_arr,
        })
    }

    /// Verifies a DSA signature of forty bytes, `r:20` followed by `s:20`.
    pub fn verify(&self, data: &[u8], signature: &[u8; 40]) -> bool {
        let p = BigUint::from_bytes_be(&self.p);
        let q = BigUint::from_bytes_be(&self.q);
        let g = BigUint::from_bytes_be(&self.g);
        let y = BigUint::from_bytes_be(&self.y);

        let mut r_bytes = [0u8; 20];
        let mut s_bytes = [0u8; 20];
        r_bytes.copy_from_slice(&signature[0..20]);
        s_bytes.copy_from_slice(&signature[20..40]);
        let r = BigUint::from_bytes_be(&r_bytes);
        let s = BigUint::from_bytes_be(&s_bytes);

        // The range checks: `0 < r < q` and `0 < s < q`.
        if r == BigUint::ZERO || r >= q || s == BigUint::ZERO || s >= q {
            return false;
        }

        // `w = s^-1 mod q`, obtained by Fermat's little theorem since `q` is prime.
        let w = match mod_inverse(&s, &q) {
            Some(w) => w,
            None => return false,
        };

        // The SHA-1 message digest, as the I2P DSA specification prescribes.
        let hash = Sha1::digest(data);
        let hash_int = BigUint::from_bytes_be(&hash);

        // `u1 = (hash * w) mod q`.
        let u1 = (&hash_int * &w) % &q;

        // `u2 = (r * w) mod q`.
        let u2 = (&r * &w) % &q;

        // `v = ((g^u1 * y^u2) mod p) mod q`. The exponents are public during
        // signature verification, yet the same constant-work ladder is used so that
        // no `modpow`-style data-dependent path remains anywhere in the DSA or
        // ElGamal code.
        let exp_bits = q.bits() as usize;
        let gu1 = modpow_ct(&g, &u1, &p, exp_bits);
        let yu2 = modpow_ct(&y, &u2, &p, exp_bits);
        let v = ((gu1 * yu2) % &p) % &q;

        v == r
    }
}

impl DsaSecretKey {
    /// Parses from twenty bytes.
    pub fn from_bytes(bytes: [u8; 20]) -> Self {
        Self(bytes)
    }

    /// Generates a fresh DSA key pair.
    pub fn generate() -> (DsaPublicKey, DsaSecretKey) {
        // The fixed I2P DSA parameters `(p, q, g)` are taken from the published
        // constants.
        let p = i2p_dsa_params_p();
        let q = i2p_dsa_params_q();
        let g = i2p_dsa_params_g();

        // A random `x` with `1 < x < q-1`, drawn by rejection sampling.
        let x = sample_nonzero_below(&(&q - BigUint::one()), 20);

        // `y = g^x mod p`. Here `x` is the long-term secret, so the constant-work
        // ladder is used.
        let y = modpow_ct(&g, &x, &p, q.bits() as usize);

        let pub_key = DsaPublicKey {
            p: to_128_bytes(&p),
            q: to_20_bytes(&q),
            g: to_128_bytes(&g),
            y: to_128_bytes(&y),
        };

        let mut sec_bytes = [0u8; 20];
        let x_bytes = x.to_bytes_be();
        sec_bytes[20 - x_bytes.len()..].copy_from_slice(&x_bytes);

        (pub_key, DsaSecretKey(sec_bytes))
    }

    /// Signs data, producing forty bytes (`r:20`, `s:20`).
    pub fn sign(&self, data: &[u8]) -> [u8; 40] {
        let p = i2p_dsa_params_p();
        let q = i2p_dsa_params_q();
        let g = i2p_dsa_params_g();
        let x = BigUint::from_bytes_be(&self.0);

        let hash = Sha1::digest(data);
        let hash_int = BigUint::from_bytes_be(&hash);

        loop {
            // A random `k` with `1 < k < q-1`, drawn by rejection sampling.
            let k = sample_nonzero_below(&(&q - BigUint::one()), 20);

            // `r = (g^k mod p) mod q`; `k` is used only once but remains secret
            // until `s` is published. The exponent is blinded as well, so the
            // ladder's value-dependent multiplications cannot be correlated across
            // signatures.
            let r = modpow_blinded(&g, &k, &p) % &q;

            if r == BigUint::ZERO {
                continue;
            }

            // `k_inv = k^(-1) mod q`, computed by Fermat's little theorem with the
            // constant-work ladder: the generating loop guarantees `0 < k < q-1`, so
            // `k` is invertible and `modpow_ct` cannot return zero.
            let k_inv = modpow_ct(&k, &(&q - BigUint::from(2u64)), &q, q.bits() as usize);

            // `s = k_inv * (hash + x*r) mod q`.
            let s = (&k_inv * (&hash_int + &x * &r) % &q) % &q;

            if s == BigUint::ZERO {
                continue;
            }

            let mut sig = [0u8; 40];
            let r_bytes = to_20_bytes(&r);
            let s_bytes = to_20_bytes(&s);
            sig[0..20].copy_from_slice(&r_bytes);
            sig[20..40].copy_from_slice(&s_bytes);
            return sig;
        }
    }
}

/// The modular inverse `a^-1 mod m`.
///
/// Fermat's little theorem gives it as `a^(m-2) mod m`, valid because the DSA modulus
/// `q` is prime; the constant-work ladder evaluates it so that the whole DSA path is
/// free of the data-dependent control flow of `modpow`.
fn mod_inverse(a: &BigUint, m: &BigUint) -> Option<BigUint> {
    if a == &BigUint::ZERO {
        return None;
    }
    Some(modpow_ct(
        a,
        &(m - BigUint::from(2u64)),
        m,
        m.bits() as usize,
    ))
}

/// The fixed I2P DSA parameters (1024-bit), the published constants of the I2P DSA
/// group.
///
/// `p` is a 1024-bit prime.
fn i2p_dsa_params_p() -> BigUint {
    BigUint::from_bytes_be(&[
        0x9c, 0x05, 0xb2, 0xaa, 0x96, 0x0d, 0x9b, 0x97, 0xb8, 0x93, 0x19, 0x63, 0xc9, 0xcc, 0x9e,
        0x8c, 0x30, 0x26, 0xe9, 0xb8, 0xed, 0x92, 0xfa, 0xd0, 0xa6, 0x9c, 0xc8, 0x86, 0xd5, 0xbf,
        0x80, 0x15, 0xfc, 0xad, 0xae, 0x31, 0xa0, 0xad, 0x18, 0xfa, 0xb3, 0xf0, 0x1b, 0x00, 0xa3,
        0x58, 0xde, 0x23, 0x76, 0x55, 0xc4, 0x96, 0x4a, 0xfa, 0xa2, 0xb3, 0x37, 0xe9, 0x6a, 0xd3,
        0x16, 0xb9, 0xfb, 0x1c, 0xc5, 0x64, 0xb5, 0xae, 0xc5, 0xb6, 0x9a, 0x9f, 0xf6, 0xc3, 0xe4,
        0x54, 0x87, 0x07, 0xfe, 0xf8, 0x50, 0x3d, 0x91, 0xdd, 0x86, 0x02, 0xe8, 0x67, 0xe6, 0xd3,
        0x5d, 0x22, 0x35, 0xc1, 0x86, 0x9c, 0xe2, 0x47, 0x9c, 0x3b, 0x9d, 0x54, 0x01, 0xde, 0x04,
        0xe0, 0x72, 0x7f, 0xb3, 0x3d, 0x65, 0x11, 0x28, 0x5d, 0x4c, 0xf2, 0x95, 0x38, 0xd9, 0xe3,
        0xb6, 0x05, 0x1f, 0x5b, 0x22, 0xcc, 0x1c, 0x93,
    ])
}

/// `q` is a 160-bit prime dividing `p - 1`.
fn i2p_dsa_params_q() -> BigUint {
    BigUint::from_bytes_be(&[
        0xa5, 0xdf, 0xc2, 0x8f, 0xef, 0x4c, 0xa1, 0xe2, 0x86, 0x74, 0x4c, 0xd8, 0xee, 0xd9, 0xd2,
        0x9d, 0x68, 0x40, 0x46, 0xb7,
    ])
}

/// `g = h^((p-1)/q) mod p`, a generator of the order-`q` subgroup.
fn i2p_dsa_params_g() -> BigUint {
    BigUint::from_bytes_be(&[
        0x0c, 0x1f, 0x4d, 0x27, 0xd4, 0x00, 0x93, 0xb4, 0x29, 0xe9, 0x62, 0xd7, 0x22, 0x38, 0x24,
        0xe0, 0xbb, 0xc4, 0x7e, 0x7c, 0x83, 0x2a, 0x39, 0x23, 0x6f, 0xc6, 0x83, 0xaf, 0x84, 0x88,
        0x95, 0x81, 0x07, 0x5f, 0xf9, 0x08, 0x2e, 0xd3, 0x23, 0x53, 0xd4, 0x37, 0x4d, 0x73, 0x01,
        0xcd, 0xa1, 0xd2, 0x3c, 0x43, 0x1f, 0x46, 0x98, 0x59, 0x9d, 0xda, 0x02, 0x45, 0x18, 0x24,
        0xff, 0x36, 0x97, 0x52, 0x59, 0x36, 0x47, 0xcc, 0x3d, 0xdc, 0x19, 0x7d, 0xe9, 0x85, 0xe4,
        0x3d, 0x13, 0x6c, 0xdc, 0xfc, 0x6b, 0xd5, 0x40, 0x9c, 0xd2, 0xf4, 0x50, 0x82, 0x11, 0x42,
        0xa5, 0xe6, 0xf8, 0xeb, 0x1c, 0x3a, 0xb5, 0xd0, 0x48, 0x4b, 0x81, 0x29, 0xfc, 0xf1, 0x7b,
        0xce, 0x4f, 0x7f, 0x33, 0x32, 0x1c, 0x3c, 0xb3, 0xdb, 0xb1, 0x4a, 0x90, 0x5e, 0x7b, 0x2b,
        0x3e, 0x93, 0xbe, 0x47, 0x08, 0xcb, 0xcc, 0x82,
    ])
}

fn to_128_bytes(n: &BigUint) -> [u8; 128] {
    let bytes = n.to_bytes_be();
    let mut out = [0u8; 128];
    if bytes.len() >= 128 {
        out.copy_from_slice(&bytes[bytes.len() - 128..]);
    } else {
        let offset = 128 - bytes.len();
        out[offset..].copy_from_slice(&bytes);
    }
    out
}

fn to_20_bytes(n: &BigUint) -> [u8; 20] {
    let bytes = n.to_bytes_be();
    let mut out = [0u8; 20];
    if bytes.len() >= 20 {
        out.copy_from_slice(&bytes[bytes.len() - 20..]);
    } else {
        let offset = 20 - bytes.len();
        out[offset..].copy_from_slice(&bytes);
    }
    out
}

#[cfg(test)]
mod tests;
