//! ElGamal encryption as the I2P specification defines it.
//!
//! I2P uses ElGamal with a 2048-bit (256-byte) prime `p` and the generator `g = 2`,
//! encrypting keys in legacy RouterInfos and in Garlic messages.
//!
//! The ciphertext is 514 bytes, laid out as `[0x00][a:256][0x00][b:256]`, where
//! `a = g^k mod p` is a group element, `b = m * y^k mod p` is the masked message,
//! `y = g^x mod p` is the recipient's public key, and `k` is a random exponent.
//!
//! The plaintext block is a 255-byte integer carrying 222 bytes of data: `m[0] = 0xFF`,
//! `m[1..33] = SHA256(data)`, and `m[33..255] = data`.

use anyhow::{anyhow, Result};
use num_bigint::BigUint;
use num_traits::One;
use rand::rngs::SysRng;
use rand::TryRng;
use sha2::{Digest, Sha256};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::ct_modpow::{modpow_blinded, modpow_ct};

/// The size of an I2P ElGamal ciphertext: 514 bytes.
pub const ELGAMAL_CT_SIZE: usize = 514;

/// The payload size of an ElGamal block in I2P: 222 bytes.
pub const ELGAMAL_PT_SIZE: usize = 222;

/// The 2048-bit prime `p` of the I2P specification, where
/// `p = 2^2048 - 2^1984 - 1 + 2^64 * (2^1918 * pi + 124476)`.
///
/// It is parsed once per process: the hex runs to 512 characters, and every ElGamal
/// operation once re-parsed it into a `BigUint`.
fn elgamal_p() -> &'static BigUint {
    static P: std::sync::OnceLock<BigUint> = std::sync::OnceLock::new();
    P.get_or_init(|| {
        // The RFC 3526 Oakley Group 14 prime,
        // `2^2048 - 2^1984 - 1 + 2^64 * (2^1918 * pi + 124476)`, exactly 256 bytes
        // (2048 bits), loaded from a hex file for ease of maintenance.
        let hex = include_str!("../p_hex.txt");
        let hex = hex.trim();
        let bytes = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("p_hex.txt is valid hex"))
            .collect::<Vec<u8>>();
        BigUint::from_bytes_be(&bytes)
    })
}

/// The generator `g = 2`.
fn elgamal_g() -> BigUint {
    BigUint::from(2u64)
}

/// An ElGamal public key, 256 bytes.
#[derive(Debug, Clone)]
pub struct ElGamalPublicKey(pub [u8; 256]);

/// An ElGamal secret key of 256 bytes, holding the random exponent `x`.
///
/// It is zeroized when dropped, and `Debug` never prints the exponent.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ElGamalSecretKey(pub [u8; 256]);

impl fmt::Debug for ElGamalSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ElGamalSecretKey(<256 bytes, redacted>)")
    }
}

impl ElGamalPublicKey {
    /// Parses from raw 256 bytes.
    pub fn from_bytes(bytes: [u8; 256]) -> Self {
        Self(bytes)
    }

    /// Encrypts a 222-byte block in the I2P ElGamal form.
    ///
    /// The 255-byte integer `m = [0xFF][SHA256(data):32][data:222]` is built internally
    /// and encrypted as `a = g^k mod p` and `b = m * y^k mod p`, yielding a 514-byte
    /// ciphertext `[0x00][a:256][0x00][b:256]`.
    ///
    /// Both exponentiations use the constant-work ladder with exponent blinding:
    /// `k` remains secret until the ciphertext is published, and the blinding
    /// prevents even the value-dependent timings of big-integer multiplication from
    /// correlating across messages.
    pub fn encrypt(&self, data: &[u8; ELGAMAL_PT_SIZE]) -> Result<[u8; ELGAMAL_CT_SIZE]> {
        let p = elgamal_p();
        let g = elgamal_g();
        let y = BigUint::from_bytes_be(&self.0);

        // A random `k`, drawn as a full 2048-bit exponent as the reference behaviour
        // does on 64-bit platforms.
        let k = loop {
            let mut k_bytes = [0u8; 256];
            SysRng.try_fill_bytes(&mut k_bytes).expect("OS CSPRNG");
            let k = BigUint::from_bytes_be(&k_bytes) % p;
            if k > BigUint::ZERO {
                break k;
            }
        };

        // `a = g^k mod p`.
        let a = modpow_blinded(&g, &k, p);

        // `b1 = y^k mod p`.
        let b1 = modpow_blinded(&y, &k, p);

        // `m = [0xFF][SHA256(data):32][data:222]`, 255 bytes in big-endian order.
        let mut m = [0u8; 255];
        m[0] = 0xFF;
        let hash = Sha256::digest(data);
        m[1..33].copy_from_slice(&hash);
        m[33..255].copy_from_slice(data);
        let m_bn = BigUint::from_bytes_be(&m);

        // `b = b1 * m mod p`.
        let b = (&b1 * &m_bn) % p;

        let a_bytes = to_256_bytes(&a);
        let b_bytes = to_256_bytes(&b);

        let mut out = [0u8; ELGAMAL_CT_SIZE];
        // `out[0]` is already zero.
        out[1..257].copy_from_slice(&a_bytes);
        // `out[257]` is already zero.
        out[258..514].copy_from_slice(&b_bytes);
        Ok(out)
    }
}

impl ElGamalSecretKey {
    /// Parses from raw 256 bytes.
    pub fn from_bytes(bytes: [u8; 256]) -> Self {
        Self(bytes)
    }

    /// Generates a fresh key pair.
    ///
    /// The secret exponent `x` is drawn as 256 random bytes reduced mod `p`, matching
    /// the reference behaviour on 64-bit platforms.
    pub fn generate() -> (ElGamalPublicKey, ElGamalSecretKey) {
        let p = elgamal_p();
        let g = elgamal_g();

        let x = loop {
            let mut x_bytes = [0u8; 256];
            SysRng.try_fill_bytes(&mut x_bytes).expect("OS CSPRNG");
            let x = BigUint::from_bytes_be(&x_bytes) % p;
            if x > BigUint::ZERO {
                break x;
            }
        };

        // `y = g^x mod p`; `x` is the long-term secret, so the constant-work ladder
        // is used.
        let y = modpow_ct(&g, &x, p, p.bits() as usize);

        let pub_bytes = to_256_bytes(&y);
        let sec_bytes = to_256_bytes(&x);

        (ElGamalPublicKey(pub_bytes), ElGamalSecretKey(sec_bytes))
    }

    /// Decrypts a 514-byte I2P ElGamal ciphertext.
    ///
    /// Rather than computing a modular inverse, it uses the familiar shortcut of taking
    /// `x' = p - x - 1` and then `m = b * a^x' mod p`, since `a^(p-1) = 1`.
    ///
    /// Returns 222 bytes of data after verifying the embedded SHA-256.
    pub fn decrypt(&self, ciphertext: &[u8; ELGAMAL_CT_SIZE]) -> Result<[u8; ELGAMAL_PT_SIZE]> {
        let p = elgamal_p();
        let x = BigUint::from_bytes_be(&self.0) % p;

        let a = BigUint::from_bytes_be(&ciphertext[1..257]);
        let b = BigUint::from_bytes_be(&ciphertext[258..514]);

        if &a >= p || &b >= p {
            return Err(anyhow!("ElGamal ciphertext elements out of range"));
        }

        // `x' = p - x - 1`.
        let x_inv = p - &x - BigUint::one();

        // `m = b * (a^x' mod p) mod p`. The exponent is derived from the private
        // key, so the constant-work ladder with exponent blinding is used in place
        // of `modpow`'s data-dependent sliding window.
        let s = modpow_blinded(&a, &x_inv, p);
        let m_bn = (&b * &s) % p;

        // `m` is written in 255 bytes, big-endian and left-padded with zeros.
        let m_be = m_bn.to_bytes_be();
        if m_be.len() > 255 {
            return Err(anyhow!("ElGamal decrypted m too large"));
        }
        let mut m = [0u8; 255];
        m[255 - m_be.len()..].copy_from_slice(&m_be);

        // The checks: `m[0] == 0xFF` and `m[1..33] == SHA256(m[33..255])`.
        if m[0] != 0xFF {
            return Err(anyhow!("ElGamal decrypt: bad tag byte"));
        }
        let hash = Sha256::digest(&m[33..255]);
        if m[1..33] != hash[..] {
            return Err(anyhow!("ElGamal decrypt: hash mismatch"));
        }

        let mut data = [0u8; ELGAMAL_PT_SIZE];
        data.copy_from_slice(&m[33..255]);
        Ok(data)
    }
}

/// Converts a `BigUint` to 256 bytes, big-endian and left-padded with zeros. Because
/// `BigUint::to_bytes_be()` may prepend a leading `0x00` when the top bit is set, that
/// leading zero is dropped rather than any low byte.
fn to_256_bytes(n: &BigUint) -> [u8; 256] {
    let bytes = n.to_bytes_be();
    let mut out = [0u8; 256];
    if bytes.len() > 256 {
        // Longer than 256 bytes, through that leading `0x00`: keep the low 256 bytes.
        let start = bytes.len() - 256;
        out.copy_from_slice(&bytes[start..]);
    } else {
        // Otherwise copy right-aligned, padding on the left with zeros.
        let offset = 256 - bytes.len();
        out[offset..].copy_from_slice(&bytes);
    }
    out
}

/// ElGamal encryption of a Garlic session block, as the I2P specification describes.
///
/// The 222-byte block `[sessionKey:32][preIV:32][padding:158]` is encrypted into a
/// 514-byte ElGamal ciphertext; the AES part of the garlic message is encrypted
/// separately (see `i2p-i2np::garlic`).
pub fn encrypt_block(pub_key: &ElGamalPublicKey, block: &[u8; ELGAMAL_PT_SIZE]) -> Result<Vec<u8>> {
    Ok(pub_key.encrypt(block)?.to_vec())
}

/// Decrypts a Garlic session ElGamal block, as the I2P specification describes.
pub fn decrypt_block(
    sec_key: &ElGamalSecretKey,
    ciphertext: &[u8],
) -> Result<[u8; ELGAMAL_PT_SIZE]> {
    if ciphertext.len() != ELGAMAL_CT_SIZE {
        return Err(anyhow!(
            "ElGamal block size mismatch: expected {}, got {}",
            ELGAMAL_CT_SIZE,
            ciphertext.len()
        ));
    }
    let ct: &[u8; ELGAMAL_CT_SIZE] = ciphertext
        .try_into()
        .map_err(|_| anyhow!("ElGamal block size mismatch"))?;
    sec_key.decrypt(ct)
}

#[cfg(test)]
mod tests;
