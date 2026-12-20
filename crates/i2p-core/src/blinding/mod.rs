//! Blinded destination keys for encrypted lease sets.
//!
//! An encrypted lease set (store type 5, see `crate::els2`) is published under
//! a per-date *blinded* signing key derived from the key of the destination:
//!
//! ```text
//! alpha   = HKDF(H("I2PGenerateAlpha", A || stA || stA1), date, "i2pblinding1", 64)
//! A'      = A + alpha*B                       (Edwards25519)
//! a'      = (a + alpha) mod L
//! store   = SHA256(stA1 || A')                (netdb key of the daily LS2)
//! ```
//!
//! The public `b33` address carries the original key together with the
//! original and blinded signature types:
//!
//! ```text
//! [flags:1][sig type][blinded sig type][A][key bytes]
//!   flags bit 0 = signature types are 2 bytes each
//!   flags bit 2 = per-client authorization (the LS2 requires a client key)
//! ```
//!
//! The first three bytes are XOR-masked with the little-endian CRC-32 of the
//! key bytes. RedDSA (`SIGNING_KEY_TYPE_REDDSA_SHA512_ED25519`, 11) is the
//! blinded counterpart of Ed25519: its signatures verify with standard Ed25519
//! mathematics and are produced directly from the raw scalar.

use anyhow::{anyhow, Result};
use curve25519_dalek::edwards::CompressedEdwardsY;
use curve25519_dalek::{EdwardsPoint, Scalar};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use rand::TryRng;
use sha2::{Digest, Sha256};

use crate::identity::{
    IdentityEx, SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519, SIGNING_KEY_TYPE_REDDSA_SHA512_ED25519,
};

/// The b33 flag bit announcing that each signature type occupies two bytes.
pub const B33_TWO_BYTES_SIGTYPE_FLAG: u8 = 0x01;
/// The b33 flag bit announcing that the encrypted lease set requires per-client authorization.
pub const B33_PER_CLIENT_AUTH_FLAG: u8 = 0x04;
/// The b33 flag bits that have no defined meaning. Only 0x01, 0x02 and 0x04
/// are documented and the remaining bits are reserved, so any of them being
/// set means that the address came from a different or malicious encoder; the
/// address is rejected rather than the bit being silently ignored.
const B33_RESERVED_FLAGS: u8 = 0x02 | 0x08 | 0x10 | 0x20 | 0x40 | 0x80;

const BASE32_ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// A destination key remembered together with the signature types that govern its blinding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlindedPublicKey {
    /// The original, unblinded signing public key of the destination.
    pub public_key: Vec<u8>,
    /// The original signing key type, either 7 for Ed25519 or 11 for RedDSA.
    pub sig_type: u16,
    /// The blinded signing key type, which is 11 (RedDSA) for both Ed25519 and RedDSA origins.
    pub blinded_sig_type: u16,
    /// Reports whether the address advertises per-client authorization.
    pub client_auth: bool,
}

impl BlindedPublicKey {
    /// Builds the blinded key description from a destination identity.
    pub fn from_identity(identity: &IdentityEx, client_auth: bool) -> Result<Self> {
        let sig_type = identity.signing_key_type();
        if sig_type != SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519
            && sig_type != SIGNING_KEY_TYPE_REDDSA_SHA512_ED25519
        {
            return Err(anyhow!("cannot blind signing key type {sig_type}"));
        }
        let blinded_sig_type = if sig_type == SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519 {
            SIGNING_KEY_TYPE_REDDSA_SHA512_ED25519
        } else {
            sig_type
        };
        Ok(Self {
            public_key: identity.signing_public_key_raw().to_vec(),
            sig_type,
            blinded_sig_type,
            client_auth,
        })
    }

    /// Builds the key description from a b33 address, with or without a
    /// `.b32.i2p` or `.b33.i2p` suffix.
    ///
    /// A b33 address takes the place of the plain destination hash inside an
    /// ordinary `{52 chars}.b32.i2p` hostname, so both suffixes are accepted.
    pub fn from_b33(address: &str) -> Result<Self> {
        let address = address
            .strip_suffix(".b32.i2p")
            .or_else(|| address.strip_suffix(".b33.i2p"))
            .or_else(|| address.strip_suffix(".i2p"))
            .unwrap_or(address);
        let bytes = base32_decode(address)?;
        if bytes.len() < 32 {
            return Err(anyhow!("b33 address too short ({} bytes)", bytes.len()));
        }
        let checksum = crc32(&bytes[3..]);
        let flags = bytes[0] ^ (checksum as u8);
        let sig_a = bytes[1] ^ (checksum >> 8) as u8;
        let sig_b = bytes[2] ^ (checksum >> 16) as u8;
        if flags & B33_RESERVED_FLAGS != 0 {
            return Err(anyhow!(
                "b33 address uses reserved flag bits {:#04x}",
                flags & B33_RESERVED_FLAGS
            ));
        }
        let (sig_type, blinded_sig_type, key_off) = if flags & B33_TWO_BYTES_SIGTYPE_FLAG != 0 {
            if bytes.len() < 5 + 32 {
                return Err(anyhow!("b33 address truncated"));
            }
            (
                u16::from_be_bytes([sig_a, sig_b]),
                u16::from_be_bytes([bytes[3], bytes[4]]),
                5usize,
            )
        } else {
            (sig_a as u16, sig_b as u16, 3usize)
        };
        if sig_type != SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519
            && sig_type != SIGNING_KEY_TYPE_REDDSA_SHA512_ED25519
        {
            return Err(anyhow!("unsupported b33 signature type {sig_type}"));
        }
        // Both Ed25519 and RedDSA destinations blind to RedDSA, so any other
        // blinded type is one for which no blinded key can be recomputed here.
        if blinded_sig_type != SIGNING_KEY_TYPE_REDDSA_SHA512_ED25519 {
            return Err(anyhow!(
                "unsupported b33 blinded signature type {blinded_sig_type}"
            ));
        }
        let key_end = key_off + 32;
        if bytes.len() < key_end {
            return Err(anyhow!("b33 address key truncated"));
        }
        Ok(Self {
            public_key: bytes[key_off..key_end].to_vec(),
            sig_type,
            blinded_sig_type,
            client_auth: flags & B33_PER_CLIENT_AUTH_FLAG != 0,
        })
    }

    /// Encodes the key as a b33 address, without the `.b33.i2p` suffix.
    pub fn to_b33(&self) -> Result<String> {
        if self.public_key.len() != 32 {
            return Err(anyhow!("b33 encoding supports 32-byte keys only"));
        }
        let mut addr = Vec::with_capacity(35);
        let flags = if self.client_auth {
            B33_PER_CLIENT_AUTH_FLAG
        } else {
            0
        };
        addr.push(flags);
        addr.push(self.sig_type as u8);
        addr.push(self.blinded_sig_type as u8);
        addr.extend_from_slice(&self.public_key);
        let checksum = crc32(&addr[3..]);
        addr[0] ^= checksum as u8;
        addr[1] ^= (checksum >> 8) as u8;
        addr[2] ^= (checksum >> 16) as u8;
        Ok(base32_encode(&addr))
    }

    /// Computes the credential as `H("credential", A || stA || stA1)`.
    pub fn credential(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"credential");
        hasher.update(&self.public_key);
        hasher.update(self.sig_type.to_be_bytes());
        hasher.update(self.blinded_sig_type.to_be_bytes());
        hasher.finalize().into()
    }

    /// Computes `subcredential = H("subcredential", credential || blinded key)` from the credential and the blinded key.
    pub fn subcredential(&self, blinded: &[u8]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"subcredential");
        hasher.update(self.credential());
        hasher.update(blinded);
        hasher.finalize().into()
    }

    /// The 64-byte blinding seed for a date written as `"YYYYMMDD"`.
    pub fn alpha_seed(&self, date: &str) -> Result<[u8; 64]> {
        let mut hasher = Sha256::new();
        hasher.update(b"I2PGenerateAlpha");
        hasher.update(&self.public_key);
        hasher.update(self.sig_type.to_be_bytes());
        hasher.update(self.blinded_sig_type.to_be_bytes());
        let salt: [u8; 32] = hasher.finalize().into();
        let mut seed = [0u8; 64];
        i2p_crypto::hkdf_sha256(&salt, date.as_bytes(), b"i2pblinding1", &mut seed)?;
        Ok(seed)
    }

    /// The blinded public key for the given date.
    pub fn blinded_key(&self, date: &str) -> Result<[u8; 32]> {
        let seed = self.alpha_seed(date)?;
        blind_public_key(&self.public_key, &seed)
    }

    /// Blinds a raw private scalar and returns both the blinded scalar and its public key as `(a', A')`.
    pub fn blind_private_key(&self, private: &[u8; 32], date: &str) -> Result<([u8; 32], [u8; 32])> {
        let seed = self.alpha_seed(date)?;
        Ok(blind_private_key(private, &seed))
    }

    /// The network database store hash of the daily lease set, computed as
    /// `SHA256(stA1 || blinded key)`.
    pub fn store_hash(&self, date: &str) -> Result<[u8; 32]> {
        let blinded = self.blinded_key(date)?;
        Ok(store_hash_for(self.blinded_sig_type, &blinded))
    }
}

/// The network database store hash of an encrypted lease set, computed from
/// the parts carried in the document itself as
/// `SHA256(blinded sig type (2 BE) || blinded key)`.
///
/// This is the key under which the lease set must be stored, so a received
/// ELS2 can be checked against the `DatabaseStore` key without any knowledge
/// of the b33 address.
pub fn store_hash_for(blinded_sig_type: u16, blinded_key: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(blinded_sig_type.to_be_bytes());
    hasher.update(blinded_key);
    hasher.finalize().into()
}

/// Computes the blinded public key as `A' = A + alpha*B`, where `alpha = seed mod L`.
pub fn blind_public_key(public_key: &[u8], seed: &[u8; 64]) -> Result<[u8; 32]> {
    let key: [u8; 32] = public_key
        .try_into()
        .map_err(|_| anyhow!("blinding needs a 32-byte public key"))?;
    let point = decompress_edwards(&key).ok_or_else(|| anyhow!("invalid Edwards point"))?;
    let alpha = Scalar::from_bytes_mod_order_wide(seed);
    let blinded = point + EdwardsPoint::mul_base(&alpha);
    Ok(blinded.compress().to_bytes())
}

/// Computes the blinded private scalar as `a' = (a + alpha) mod L` and its public key as `A' = B*a'`.
pub fn blind_private_key(private: &[u8; 32], seed: &[u8; 64]) -> ([u8; 32], [u8; 32]) {
    let alpha = Scalar::from_bytes_mod_order_wide(seed);
    let scalar = Scalar::from_bytes_mod_order(*private) + alpha;
    let public = EdwardsPoint::mul_base(&scalar).compress().to_bytes();
    (scalar.to_bytes(), public)
}

/// Produces a RedDSA-SHA512-Ed25519 signature with a raw scalar private key,
/// in the form that standard Ed25519 verification accepts.
pub fn reddsa_sign(private: &[u8; 32], public: &[u8; 32], data: &[u8]) -> [u8; 64] {
    let a = Scalar::from_bytes_mod_order(*private);
    let mut t = [0u8; 80];
    rand::rngs::SysRng.try_fill_bytes(&mut t).expect("OS CSPRNG");
    use sha2::Sha512;
    let mut r_hasher = Sha512::new();
    r_hasher.update(t);
    r_hasher.update(public);
    r_hasher.update(data);
    let r_digest: [u8; 64] = r_hasher.finalize().into();
    let r = Scalar::from_bytes_mod_order_wide(&r_digest);
    let r_point = EdwardsPoint::mul_base(&r).compress().to_bytes();
    let mut h_hasher = Sha512::new();
    h_hasher.update(r_point);
    h_hasher.update(public);
    h_hasher.update(data);
    let h_digest: [u8; 64] = h_hasher.finalize().into();
    let e = Scalar::from_bytes_mod_order_wide(&h_digest);
    let s = r + e * a;
    let mut signature = [0u8; 64];
    signature[..32].copy_from_slice(&r_point);
    signature[32..].copy_from_slice(&s.to_bytes());
    signature
}

/// Verifies a RedDSA or Ed25519 signature over `data`.
pub fn reddsa_verify(public: &[u8; 32], data: &[u8], signature: &[u8]) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(public) else {
        return false;
    };
    let Ok(sig) = Signature::from_slice(signature) else {
        return false;
    };
    vk.verify(data, &sig).is_ok()
}

/// Formats the UTC date of a Unix timestamp as `"YYYYMMDD"`.
pub fn date_string(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}{m:02}{d:02}")
}

/// Formats the current UTC date as `"YYYYMMDD"`.
pub fn current_date_string() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    date_string(now)
}

/// Converts days since the Unix epoch into a civil UTC date by Howard Hinnant's algorithm.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Decompresses a point encoded in Edwards-Y form.
fn decompress_edwards(bytes: &[u8; 32]) -> Option<EdwardsPoint> {
    CompressedEdwardsY(*bytes).decompress()
}

/// Computes the zlib-compatible CRC-32 used as the b33 checksum.
fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Encodes the bytes as RFC 4648 base32 without padding, in lowercase letters.
pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(5) * 8);
    for chunk in data.chunks(5) {
        let mut buffer = [0u8; 5];
        buffer[..chunk.len()].copy_from_slice(chunk);
        let bits = u64::from_be_bytes([0, 0, 0, buffer[0], buffer[1], buffer[2], buffer[3], buffer[4]]);
        let chars = match chunk.len() {
            5 => 8,
            4 => 7,
            3 => 5,
            2 => 4,
            _ => 2,
        };
        for i in 0..chars {
            let shift = 35 - i * 5;
            let index = ((bits >> shift) & 0x1F) as usize;
            out.push(BASE32_ALPHABET[index] as char);
        }
    }
    out
}

/// Decodes a base32 string, ignoring case, padding and whitespace.
pub fn base32_decode(input: &str) -> Result<Vec<u8>> {
    let mut bits: u64 = 0;
    let mut bit_count: u32 = 0;
    let mut out = Vec::with_capacity(input.len() * 5 / 8);
    for ch in input.chars() {
        if ch == '=' || ch.is_whitespace() {
            continue;
        }
        let lower = ch.to_ascii_lowercase();
        let index = BASE32_ALPHABET
            .iter()
            .position(|&c| c as char == lower)
            .ok_or_else(|| anyhow!("invalid base32 character '{ch}'"))?;
        bits = (bits << 5) | index as u64;
        bit_count += 5;
        if bit_count >= 8 {
            bit_count -= 8;
            out.push((bits >> bit_count) as u8);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests;
