//! Best-effort erasure of key material.
//!
//! Because the workspace manifest is frozen (`--offline --locked`), the `zeroize`
//! crate cannot be added here; volatile stores followed by a `SeqCst` compiler
//! fence nevertheless offer the same assurance a handwritten `Drop` wipe requires,
//! since the bytes are written before the memory is released and the stores cannot
//! be discarded as dead code.

use std::sync::atomic::{compiler_fence, Ordering};
use x25519_dalek::StaticSecret;

/// Overwrites `bytes` with zeros, one byte at a time.
pub(crate) fn wipe_bytes(bytes: &mut [u8]) {
    for byte in bytes.iter_mut() {
        // SAFETY: `byte` is a live, aligned, exclusively borrowed `u8`, so the volatile write through its pointer is sound.
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// Overwrites a 32-byte ephemeral or static secret with zeros.
pub(crate) fn wipe_secret(secret: &mut StaticSecret) {
    // SAFETY: `StaticSecret` is a 32-byte wrapper, so replacing the whole
    // value through a unique reference with a zero-key instance is both sound
    // and, because the store is volatile, observable to the caller.
    unsafe { std::ptr::write_volatile(secret, StaticSecret::from([0u8; 32])) };
    compiler_fence(Ordering::SeqCst);
}

/// Overwrites the key schedule of an in-memory ChaCha20-Poly1305 cipher.
pub(crate) fn wipe_cipher(cipher: &mut chacha20poly1305::ChaCha20Poly1305) {
    use chacha20poly1305::KeyInit;
    // SAFETY: The reasoning matches `wipe_secret`: the whole value is replaced
    // through a unique reference with an instance keyed by zeros.
    unsafe {
        std::ptr::write_volatile(
            cipher,
            chacha20poly1305::ChaCha20Poly1305::new((&[0u8; 32]).into()),
        )
    };
    compiler_fence(Ordering::SeqCst);
}
