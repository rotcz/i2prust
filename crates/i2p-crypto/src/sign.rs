use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

/// Computes the SHA-256 digest of `data`, the form the legacy DSA
/// datagram rule signs as `SHA256(payload)`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

pub fn sign_bytes(sk: &SigningKey, data: &[u8]) -> Vec<u8> {
    let sig: Signature = sk.sign(data);
    sig.to_bytes().to_vec()
}

pub fn verify_bytes(vk: &VerifyingKey, data: &[u8], sig: &[u8]) -> bool {
    if let Ok(sig) = Signature::from_slice(sig) {
        vk.verify(data, &sig).is_ok()
    } else {
        false
    }
}

/// Verifies `sig` over `data` with a raw 32-byte Ed25519 public key,
/// returning `false` for any other key length or a malformed signature.
pub fn verify_bytes_raw(pk: &[u8], data: &[u8], sig: &[u8]) -> bool {
    if pk.len() != 32 {
        return false;
    }
    let arr: &[u8; 32] = pk.try_into().unwrap();
    if let Ok(vk) = VerifyingKey::from_bytes(arr) {
        verify_bytes(&vk, data, sig)
    } else {
        false
    }
}
