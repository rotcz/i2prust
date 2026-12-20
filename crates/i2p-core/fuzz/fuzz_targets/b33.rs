#![no_main]
//! Exercises b33, base32 and base64 address decoding with arbitrary input
//! strings, each decoder being expected to refuse malformed text cleanly.

use i2p_core::blinding::{base32_decode, BlindedPublicKey};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = BlindedPublicKey::from_b33(s);
        let _ = base32_decode(s);
        let _ = i2p_core::i2p_base64::decode(s);
    }
});
