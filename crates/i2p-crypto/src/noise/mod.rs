//! Noise protocol support for NTCP2.
//!
//! NTCP2 uses a custom Noise_XK pattern,
//! `Noise_XKaesobfse+hs2+hs3_25519_ChaChaPoly_SHA256`.
//!
//! This is not a standard Noise pattern, for it carries three modifications:
//!
//! - `aesobf`, AES-CBC obfuscation of ephemeral public keys;
//! - `fse`, a fixed static ephemeral, where the ephemeral key is used for both
//!   Diffie-Hellman operations;
//! - `hs2` and `hs3`, additional MixHash operations at specific steps.
//!
//! Because the `snow` library does not support these modifiers, the Noise symmetric
//! state is implemented here by hand.

use cbc::cipher::{block_padding::NoPadding, BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};
use zeroize::{Zeroize, ZeroizeOnDrop};

type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;
type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;

/// The full Noise protocol name for NTCP2: 48 bytes of US-ASCII, with no terminating
/// NUL.
pub const NTCP2_PROTOCOL_NAME: &[u8] = b"Noise_XKaesobfse+hs2+hs3_25519_ChaChaPoly_SHA256";

/// The protocol name of PQ Hybrid NTCP2 with ML-KEM-768, introduced in I2P 0.9.69 and
/// described in the `/docs/specs/ntcp2-hybrid/` specification; the `XKhfs` pattern adds
/// the `e1` token (Alice's ML-KEM encapsulation key) and the `ekem1` token (Bob's
/// ciphertext).
pub const NTCP2_HFS768_PROTOCOL_NAME: &[u8] =
    b"Noise_XKhfsaesobfse+hs2+hs3_25519+MLKEM768_ChaChaPoly_SHA256";

/// The protocol name of PQ Hybrid NTCP2 with ML-KEM-512, carried by address option
/// `pq=3`.
pub const NTCP2_HFS512_PROTOCOL_NAME: &[u8] =
    b"Noise_XKhfsaesobfse+hs2+hs3_25519+MLKEM512_ChaChaPoly_SHA256";

/// The protocol name of PQ Hybrid NTCP2 with ML-KEM-1024, carried by address option
/// `pq=5`.
pub const NTCP2_HFS1024_PROTOCOL_NAME: &[u8] =
    b"Noise_XKhfsaesobfse+hs2+hs3_25519+MLKEM1024_ChaChaPoly_SHA256";

/// The full Noise protocol name for SSU2, which obfuscates with ChaCha20 rather than
/// AES.
pub const SSU2_PROTOCOL_NAME: &[u8] = b"Noise_XKchaobfse+hs1+hs2+hs3_25519_ChaChaPoly_SHA256";

/// The protocol name of PQ Hybrid SSU2 with ML-KEM-768, introduced in I2P 0.9.70 and
/// described in `/docs/specs/ssu2-hybrid/`. In this variant the long-header version
/// byte is 4, with no `X` marker, the version byte itself selecting the hybrid KDF, and
/// `MixHash(bhash)` follows the responder static key.
pub const SSU2_HFS768_PROTOCOL_NAME: &[u8] =
    b"Noise_XKhfschaobfse+hs1+hs2+hs3_25519+MLKEM768_ChaChaPoly_SHA256";

/// The protocol name of PQ Hybrid SSU2 with ML-KEM-512, introduced in I2P 0.9.70; its
/// long-header version byte is 3.
pub const SSU2_HFS512_PROTOCOL_NAME: &[u8] =
    b"Noise_XKhfschaobfse+hs1+hs2+hs3_25519+MLKEM512_ChaChaPoly_SHA256";

/// The Noise symmetric state of an NTCP2 handshake.
///
/// It implements the custom Noise_XK pattern that NTCP2 uses and holds the chaining key
/// (`ck`), the handshake hash (`h`), and the nonce (`n`).
///
/// The `ck` field stores the full 64-byte HKDF output, where `ck[0..32]` is the new
/// chaining key used for subsequent MixKey operations and `ck[32..64]` is the
/// encryption key used for AEAD encrypt and decrypt.
///
/// The key material is wiped on drop, since a handshake state can outlive its last
/// use for as long as the owning connection lives.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct NoiseXkState {
    /// The chaining key and encryption key together, the 64 bytes of HKDF output.
    ck: [u8; 64],
    /// The handshake hash, 32 bytes.
    h: [u8; 32],
    /// The nonce counter for AEAD encryption.
    n: u64,
}

impl NoiseXkState {
    /// Initialises the Noise symmetric state for a given protocol name.
    ///
    /// Following the Noise specification and the NTCP2 and SSU2 specifications: first
    /// `h = SHA256(protocol_name)`, since protocol names are longer than 32 bytes; then
    /// `ck = h`; then `h = SHA256(h)`, the MixHash of the empty prologue; and at last
    /// `h = SHA256(h || rs)`, the MixHash of Bob's static public key.
    pub fn new_with_protocol(bob_static_pub: &X25519PublicKey, protocol_name: &[u8]) -> Self {
        let mut h = [0u8; 32];
        if protocol_name.len() <= 32 {
            // The Noise specification pads short protocol names with zeroes instead of
            // hashing them.
            h[..protocol_name.len()].copy_from_slice(protocol_name);
        } else {
            h.copy_from_slice(&Sha256::digest(protocol_name));
        }
        let mut ck = [0u8; 64];
        ck[..32].copy_from_slice(&h);
        let mut state = Self { ck, h, n: 0 };
        // MixHash of the null prologue: `h = SHA256(h)`.
        state.mix_hash(&[]);
        // MixHash(rs): `h = SHA256(h || bob_static_pub)`.
        state.mix_hash(&bob_static_pub.to_bytes());
        state
    }

    /// Initialises the Noise_XK state for the responder, Bob, using the NTCP2 protocol.
    pub fn new_responder(bob_static_pub: &X25519PublicKey) -> Self {
        Self::new_with_protocol(bob_static_pub, NTCP2_PROTOCOL_NAME)
    }

    /// Initialises the Noise_XK state for the initiator, Alice, using the NTCP2
    /// protocol.
    ///
    /// Alice knows Bob's static public key, so the initial hash is
    /// `h = SHA256(SHA256(name) || pub)`, where `pub` is Bob's static public key.
    pub fn new_initiator(bob_static_pub: &X25519PublicKey) -> Self {
        Self::new_with_protocol(bob_static_pub, NTCP2_PROTOCOL_NAME)
    }

    /// MixHash(buf): `h = SHA256(h || buf)`.
    pub fn mix_hash(&mut self, buf: &[u8]) {
        let mut hasher = Sha256::new();
        hasher.update(self.h);
        hasher.update(buf);
        self.h.copy_from_slice(&hasher.finalize());
    }

    /// MixHash over two buffers in order: `h = SHA256(h || a || b)`.
    ///
    /// SSU2 uses it in the hs1 step, where
    /// `h = SHA256(h || header[0..16] || headerX[0..16])`.
    pub fn mix_hash2(&mut self, a: &[u8], b: &[u8]) {
        let mut hasher = Sha256::new();
        hasher.update(self.h);
        hasher.update(a);
        hasher.update(b);
        self.h.copy_from_slice(&hasher.finalize());
    }

    /// MixKey(sharedSecret): `ck = HKDF(ck[..32], sharedSecret)`.
    ///
    /// The full 64-byte HKDF output is stored, with `ck[0..32]` becoming the new
    /// chaining key and `ck[32..64]` the encryption key used for AEAD; `n` is reset to
    /// 0.
    pub fn mix_key(&mut self, shared_secret: &[u8; 32]) {
        let ck_salt: &[u8; 32] = &self.ck[..32].try_into().unwrap();
        let hk = Hkdf::<Sha256>::new(Some(ck_salt), shared_secret);
        let mut okm = [0u8; 64];
        hk.expand(&[], &mut okm).expect("hkdf expand");
        self.ck = okm;
        self.n = 0;
    }

    /// AEAD encryption with the current key, `ck[32..64]`, and `h` as additional
    /// authenticated data, returning the ciphertext followed by its 16-byte MAC tag.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, anyhow::Error> {
        self.check_nonce_exhausted()?;
        let key = &self.ck[32..64];
        let nonce = Nonce::from(self.make_nonce());
        let cipher = ChaCha20Poly1305::new_from_slice(key)?;
        let buf = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: &self.h,
                },
            )
            .map_err(|e| anyhow::anyhow!("AEAD encrypt failed: {:?}", e))?;
        self.n += 1;
        Ok(buf)
    }

    /// AEAD decryption with the current key, `ck[32..64]`, and `h` as additional
    /// authenticated data; the input is the ciphertext followed by its 16-byte MAC tag.
    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, anyhow::Error> {
        self.check_nonce_exhausted()?;
        if ciphertext.len() < 16 {
            return Err(anyhow::anyhow!("ciphertext too short for AEAD"));
        }
        let key = &self.ck[32..64];
        let nonce = Nonce::from(self.make_nonce());
        let cipher = ChaCha20Poly1305::new_from_slice(key)?;
        let buf = cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: ciphertext,
                    aad: &self.h,
                },
            )
            .map_err(|e| anyhow::anyhow!("AEAD decrypt failed: {:?}", e))?;
        self.n += 1;
        Ok(buf)
    }

    /// A non-mutating AEAD decryption with an explicit nonce counter and additional
    /// data.
    ///
    /// As a diagnostic helper it lets callers try alternative wire dialects against the
    /// same key material without disturbing this state, for instance a peer that mixes
    /// the unmodified `X`, marker bit included, into `h`, or one that uses empty
    /// additional data.
    pub fn try_decrypt(
        &self,
        ciphertext: &[u8],
        n: u64,
        ad: &[u8],
    ) -> Result<Vec<u8>, anyhow::Error> {
        if ciphertext.len() < 16 {
            return Err(anyhow::anyhow!("ciphertext too short for AEAD"));
        }
        let key = &self.ck[32..64];
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[4..].copy_from_slice(&n.to_le_bytes());
        let nonce = Nonce::from(nonce_bytes);
        let cipher = ChaCha20Poly1305::new_from_slice(key)?;
        let buf = cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: ciphertext,
                    aad: ad,
                },
            )
            .map_err(|e| anyhow::anyhow!("AEAD decrypt failed: {:?}", e))?;
        Ok(buf)
    }

    /// Returns the current chaining key, the first 32 bytes.
    pub fn ck(&self) -> [u8; 32] {
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&self.ck[..32]);
        arr
    }

    /// Returns the current handshake hash.
    pub fn h(&self) -> &[u8; 32] {
        &self.h
    }

    /// Rejects the last representable nonce counter value.
    ///
    /// `n` is incremented after every AEAD operation, so at `u64::MAX` the next
    /// increment would wrap and reuse an already-spent `(key, nonce)` pair. A key
    /// that reaches this point must be replaced through `mix_key` instead. No real
    /// handshake approaches 2^64 messages, so the check costs nothing in practice.
    fn check_nonce_exhausted(&self) -> Result<(), anyhow::Error> {
        if self.n == u64::MAX {
            return Err(anyhow::anyhow!("AEAD nonce counter exhausted"));
        }
        Ok(())
    }

    /// Builds a 12-byte nonce from the current nonce counter.
    ///
    /// The format, matching the NTCP2 and SSU2 specifications, is
    /// `[0u8; 4] || seq_num.to_le_bytes()`: the counter sits in little-endian order in
    /// the last eight bytes.
    fn make_nonce(&self) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&self.n.to_le_bytes());
        nonce
    }
}

/// AES-CBC encryption of a 32-byte ephemeral public key.
///
/// The recipient's IdentHash serves as the AES key, and the provided IV is updated to
/// the last ciphertext block.
pub fn aes_cbc_encrypt_ephemeral(key: &[u8; 32], iv: &mut [u8; 16], pubkey: &[u8; 32]) -> [u8; 32] {
    let mut buf = *pubkey;
    let cipher = Aes256CbcEnc::new_from_slices(key, iv).expect("valid AES key/IV");
    cipher
        .encrypt_padded::<NoPadding>(&mut buf, 32)
        .expect("AES-CBC encrypt");
    // Keep the last ciphertext block as the IV for the next operation.
    iv.copy_from_slice(&buf[16..32]);
    buf
}

/// AES-CBC decryption of a 32-byte ephemeral public key.
///
/// The recipient's IdentHash serves as the AES key, and the provided IV is updated to
/// the last ciphertext block.
pub fn aes_cbc_decrypt_ephemeral(
    key: &[u8; 32],
    iv: &mut [u8; 16],
    ciphertext: &[u8; 32],
) -> [u8; 32] {
    let mut buf = *ciphertext;
    let cipher = Aes256CbcDec::new_from_slices(key, iv).expect("valid AES key/IV");
    cipher
        .decrypt_padded::<NoPadding>(&mut buf)
        .expect("AES-CBC decrypt");
    // The final ciphertext block becomes the IV for the next operation.
    iv.copy_from_slice(&ciphertext[16..32]);
    buf
}

/// Performs X25519 Diffie-Hellman key agreement.
pub fn x25519_agree(priv_key: &X25519Secret, pub_key: &X25519PublicKey) -> [u8; 32] {
    let shared = priv_key.diffie_hellman(pub_key);
    shared.to_bytes()
}

/// X25519 Diffie-Hellman that rejects an all-zero shared secret.
///
/// The Noise specification's `DH()` processing requires aborting when the output is all
/// zeroes, since such a result means the peer sent a low-order point and the shared
/// secret is public knowledge. Every handshake or ratchet step consuming a
/// peer-supplied public key must use this variant, while `x25519_agree` remains for the
/// few places where the peer key was already validated.
pub fn x25519_agree_checked(
    priv_key: &X25519Secret,
    pub_key: &X25519PublicKey,
) -> Option<[u8; 32]> {
    let shared = priv_key.diffie_hellman(pub_key).to_bytes();
    if shared.iter().all(|&b| b == 0) {
        None
    } else {
        Some(shared)
    }
}

/// Derives the data phase keys from the final handshake state.
///
/// Returns `(k_ab, k_ba, sipkeys_ab, sipkeys_ba)`, where `k_ab` is Alice's key toward
/// Bob (32 bytes), `k_ba` is Bob's key toward Alice (32 bytes), and `sipkeys_ab` and
/// `sipkeys_ba` are the corresponding SipHash keys (32 bytes each, laid out as
/// `k1||k2||iv`).
pub fn derive_data_phase_keys(
    ck: &[u8; 32],
    h: &[u8; 32],
) -> ([u8; 32], [u8; 32], [u8; 32], [u8; 32]) {
    // On HKDF usage: the reference helper takes `HKDF(salt, ikm, ikm_len, info, out)`,
    // where a zero-length IKM means `PRK = HMAC-SHA256(salt, "")`. The equivalent with
    // the `hkdf` crate is `Hkdf::new(Some(salt), &[])` followed by `expand(info, out)`;
    // passing `ck` as the IKM rather than the salt, as in `Hkdf::new(None, ck)`, would
    // produce a completely different PRK and must not be done.

    // `k_ab` and `k_ba` come from `HKDF(ck, zerolen)`, the Noise Split().
    let hk = Hkdf::<Sha256>::new(Some(ck), &[]);
    let mut k = [0u8; 64];
    hk.expand(&[], &mut k).expect("hkdf expand");
    let k_ab = {
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&k[..32]);
        arr
    };
    let k_ba = {
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&k[32..64]);
        arr
    };

    // `ask_master = HKDF(ck, zerolen, info="ask")`.
    let mut ask_master = [0u8; 32];
    let hk2 = Hkdf::<Sha256>::new(Some(ck), &[]);
    hk2.expand(b"ask", &mut ask_master).expect("hkdf expand");

    // `h_siphash = h || "siphash"`.
    let mut h_siphash = [0u8; 39];
    h_siphash[..32].copy_from_slice(h);
    h_siphash[32..].copy_from_slice(b"siphash");

    // `sip_master = HKDF(ask_master, h_siphash)`.
    let mut sip_master = [0u8; 32];
    let hk3 = Hkdf::<Sha256>::new(Some(&ask_master), &h_siphash);
    hk3.expand(&[], &mut sip_master).expect("hkdf expand");

    // `sipkeys_ab` and `sipkeys_ba` come from `HKDF(sip_master, zerolen)`.
    let mut sipkeys = [0u8; 64];
    let hk4 = Hkdf::<Sha256>::new(Some(&sip_master), &[]);
    hk4.expand(&[], &mut sipkeys).expect("hkdf expand");
    let sipkeys_ab = {
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&sipkeys[..32]);
        arr
    };
    let sipkeys_ba = {
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&sipkeys[32..64]);
        arr
    };

    (k_ab, k_ba, sipkeys_ab, sipkeys_ba)
}

#[cfg(test)]
mod tests;
