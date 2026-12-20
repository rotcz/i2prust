#![no_main]
//! Exercises `EncryptedLeaseSet2::parse`, `parse_and_verify_at` and `decrypt`
//! with arbitrary bytes, so that malformed input meets a clean refusal.

use i2p_core::blinding::BlindedPublicKey;
use i2p_core::ed25519_dalek::SigningKey;
use i2p_core::els2::EncryptedLeaseSet2;
use i2p_core::identity::IdentityEx;
use libfuzzer_sys::fuzz_target;

const NOW: u32 = 1_798_761_600;

fuzz_target!(|data: &[u8]| {
    let _ = EncryptedLeaseSet2::parse(data);
    let _ = EncryptedLeaseSet2::parse_and_verify_at(data, NOW as u64);
    if let Ok(parsed) = EncryptedLeaseSet2::parse(data) {
        // Decryption with a fixed blinded key is attempted as well, and every
        // malformed input must fail cleanly rather than panic.
        let signing = SigningKey::from_bytes(&[3u8; 32]);
        let dest = IdentityEx::new_ed25519_x25519(&[7u8; 32], &signing.verifying_key().to_bytes());
        if let Ok(key) = BlindedPublicKey::from_identity(&dest, false) {
            let _ = parsed.decrypt(&key, None);
        }
    }
});
