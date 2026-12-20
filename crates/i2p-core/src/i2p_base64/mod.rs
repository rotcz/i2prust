//! I2P Base64 encoding and decoding.
//!
//! I2P uses a Base64 alphabet of its own, `A-Z a-z 0-9 - ~`, in which `-` and
//! `~` take the places that `+` and `/` hold in the standard alphabet, while
//! `=` remains the padding character.
//!
//! The encoding appears in RouterHashes, in RouterInfo address options such as
//! `s=` and `i=`, in destinations exchanged over SAM, BOB and I2CP, and in
//! netdb file names.
//!
//! Using the standard Base64 alphabet (`+` and `/`) for any of these is a
//! wire-format bug, for roughly 74% of 32-byte keys encode to at least one `-`
//! or `~` character, and standard-alphabet decoders therefore reject most
//! real-world values.

use base64::alphabet::Alphabet;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};
use base64::Engine;

/// The I2P Base64 alphabet, in which `-` and `~` take the place of `+` and `/`.
const I2P_ALPHABET: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-~";

fn engine() -> &'static GeneralPurpose {
    static ENGINE: std::sync::OnceLock<GeneralPurpose> = std::sync::OnceLock::new();
    ENGINE.get_or_init(|| {
        let alphabet = Alphabet::new(I2P_ALPHABET).expect("valid I2P base64 alphabet");
        GeneralPurpose::new(&alphabet, GeneralPurposeConfig::new())
    })
}

/// Encodes the bytes as I2P Base64, complete with `=` padding.
pub fn encode(data: impl AsRef<[u8]>) -> String {
    engine().encode(data)
}

/// Decodes an I2P Base64 string back into bytes.
pub fn decode(s: &str) -> Result<Vec<u8>, base64::DecodeError> {
    engine().decode(s)
}

#[cfg(test)]
mod tests;
