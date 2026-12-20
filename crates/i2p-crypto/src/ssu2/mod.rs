//! This module provides SSU2 wire-compatibility cryptographic
//! primitives.
//!
//! These are the low-level building blocks the SSU2 wire format
//! requires, each following the published behaviour exactly:
//!
//! - A raw ChaCha20 stream whose **initial counter is set to 1**, because
//!   the protocol passes `iv[0] = htole32(1) || nonce`, the IETF layout
//!   in which block 0 is skipped; this serves `headerX` obfuscation and
//!   header masks.
//! - RFC 5869 HKDF-SHA256 with support for a zero-length IKM: the extract
//!   step then reduces to `PRK = HMAC-SHA256(salt, "")`, exactly as the
//!   standard prescribes for an empty key.
//! - The header-mask and data-phase nonce derivations (`header_mask` and
//!   `create_nonce`), transcribed from the protocol rules.
//!
//! The golden vectors in the unit tests below were generated
//! independently with `gen_ssu2_vectors.py`, a from-scratch Python
//! implementation that checks itself against RFC 8439 section 2.3.2 and
//! RFC 5869.

use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use chacha20::ChaCha20;
use hkdf::Hkdf;
use sha2::Sha256;

/// This is the size of one ChaCha20 keystream block, in bytes.
const CHACHA20_BLOCK_SIZE: usize = 64;

/// XORs `buf` in place with the ChaCha20 keystream starting at **counter
/// 1**.
///
/// The protocol's cipher builds a 16-byte IV as
/// `[htole32(1)][nonce: 12]`, counter 1 followed by the 12-byte nonce,
/// which is the RustCrypto `chacha20` IETF layout after the counter has
/// been advanced by one 64-byte block.
///
/// # Panics
/// Panics only on an internal cipher failure, never for well-formed
/// input.
pub fn chacha20_xor(key: &[u8; 32], nonce: &[u8; 12], buf: &mut [u8]) {
    let mut cipher = ChaCha20::new(key.into(), nonce.into());
    // `SeekNum` counts in bytes rather than blocks, so skipping one 64-byte
    // block lands exactly on counter 1.
    cipher.seek(CHACHA20_BLOCK_SIZE as u32);
    cipher.apply_keystream(buf);
}

/// Returns the first 8 bytes of the ChaCha20 keystream at counter 1 for
/// the key `kh` and the `nonce`.
///
/// The 8-byte `nonce` window is read from the *already encrypted*
/// payload, which is what makes the header mask self-referential: the
/// mask depends on bytes it has not yet helped to produce.
pub fn header_mask(kh: &[u8; 32], nonce: &[u8; 12]) -> [u8; 8] {
    let mut data = [0u8; 8];
    chacha20_xor(kh, nonce, &mut data);
    data
}

/// Builds the 12-byte data-phase nonce: four zero bytes followed by the
/// packet number in little-endian order, `[0u8; 4] ||
/// seqn.to_le_bytes()`.
pub fn create_nonce(seqn: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&seqn.to_le_bytes());
    nonce
}

/// RFC 5869 HKDF-SHA256 (extract, then expand) with support for a
/// zero-length IKM.
///
/// When the IKM is empty the extract step degenerates to
/// `PRK = HMAC-SHA256(salt, "")`, which is precisely what RFC 5869
/// specifies for an empty IKM, so the standard construction covers both
/// cases. Every call site passes a 32-byte salt (chaining keys, keydata
/// halves and introduction keys), which also satisfies the RustCrypto
/// `hkdf` crate's minimum-salt-length requirement.
pub fn hkdf_sha256(salt: &[u8], ikm: &[u8], info: &[u8], out: &mut [u8]) -> anyhow::Result<()> {
    assert!(
        salt.len() >= 32,
        "i2pd HKDF always uses a >= 32-byte salt; got {}",
        salt.len()
    );
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    hk.expand(info, out)
        .map_err(|_| anyhow::anyhow!("HKDF-SHA256 expand failed: invalid output length"))
}

/// Derives the SSU2 data-phase keys from the chaining key `ck`, as
/// section 2.7 of the specification describes.
///
/// Returns `(keydata_ab, keydata_ba)`, each 64 bytes: `[0..32]` is the
/// AEAD key and `[32..64]` is the header-mask key. The initiator
/// (Alice) sends with `ab` and receives with `ba`, while the responder
/// (Bob) sees the mirror image.
pub fn derive_ssu2_data_phase_keys(ck: &[u8; 32]) -> ([u8; 64], [u8; 64]) {
    let mut keydata = [0u8; 64];
    hkdf_sha256(ck, b"", b"", &mut keydata).expect("hkdf expand");
    let mut ab = [0u8; 64];
    hkdf_sha256(&keydata[..32], b"", b"HKDFSSU2DataKeys", &mut ab).expect("hkdf expand");
    let mut ba = [0u8; 64];
    hkdf_sha256(&keydata[32..], b"", b"HKDFSSU2DataKeys", &mut ba).expect("hkdf expand");
    (ab, ba)
}

#[cfg(test)]
mod tests;
