//! Post-Quantum Cryptography (PQC) module.
//!
//! It implements hybrid encryption schemes for I2P, classical and post-quantum
//! together:
//!
//! - **Hybrid ECIES** (X25519 + ML-KEM-768 + ChaCha20Poly1305), used for modern Garlic
//!   encryption in place of plain ECIES, with the format
//!   `[pq_ek:1184][x_eph_pub:32][kem_ct:1088][nonce:12][ciphertext+tag:...]`.
//! - **Hybrid ElGamal** (ElGamal + ML-KEM-768 + AES-256-CBC), used for legacy Garlic
//!   encryption in place of the plain ElGamal hybrid, with the format
//!   `[pq_ek:1184][eg_ct:512][kem_ct:1088][aes_ct:...]`.
//! - **Hybrid Key Encapsulation** (X25519 + ML-KEM-768), used for the post-quantum
//!   extension of the Noise protocol handshake, producing a 32-byte shared secret by
//!   HKDF-SHA256 over the X25519 and ML-KEM secrets.
//!
//! The security rationale is that hybrid mode offers the best of both worlds: if ML-KEM
//! is broken, X25519 still provides classical security; if X25519 is broken by a
//! quantum computer, ML-KEM still protects; and both shared secrets are combined via
//! HKDF-SHA256.

use anyhow::{anyhow, Result};
use hkdf::Hkdf;
use ml_kem::{
    kem::{Ciphertext, Decapsulate, Encapsulate},
    Kem, KeyExport, MlKem1024, MlKem512, MlKem768, TryKeyInit,
};
use rand::rngs::SysRng;
use rand::TryRng;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as XPublicKey, StaticSecret as XSecret};
use zeroize::Zeroize;

// Constants sizing the post-quantum and hybrid constructions.

/// The size of an ML-KEM-768 encapsulation key, in bytes.
pub const MLKEM768_EK_SIZE: usize = 1184;
/// The size of the ML-KEM-768 seed from which the decapsulation key is reconstructed,
/// in bytes.
pub const MLKEM768_SEED_SIZE: usize = 64;

/// The size of an ML-KEM-768 ciphertext, the encapsulated key, in bytes.
pub const MLKEM768_CT_SIZE: usize = 1088;

/// The size of an ML-KEM-768 shared secret, in bytes.
pub const MLKEM768_SS_SIZE: usize = 32;

/// The size of an ML-KEM-512 encapsulation key in bytes, used by SSU2 version 3.
pub const MLKEM512_EK_SIZE: usize = 800;
/// The size of the ML-KEM-512 seed from which the decapsulation key is reconstructed.
pub const MLKEM512_SEED_SIZE: usize = 64;
/// The size of an ML-KEM-512 ciphertext, the encapsulated key, in bytes.
pub const MLKEM512_CT_SIZE: usize = 768;
/// The size of an ML-KEM-512 shared secret, in bytes.
pub const MLKEM512_SS_SIZE: usize = 32;

/// The size of an ML-KEM-1024 encapsulation key in bytes, used by NTCP2 with `pq=5`.
pub const MLKEM1024_EK_SIZE: usize = 1568;
/// The size of the ML-KEM-1024 seed from which the decapsulation key is reconstructed.
pub const MLKEM1024_SEED_SIZE: usize = 64;
/// The size of an ML-KEM-1024 ciphertext, the encapsulated key, in bytes.
pub const MLKEM1024_CT_SIZE: usize = 1568;
/// The size of an ML-KEM-1024 shared secret in bytes, thirty-two as FIPS 203 specifies.
pub const MLKEM1024_SS_SIZE: usize = 32;

/// The size of an X25519 public key, in bytes.
pub const X25519_PK_SIZE: usize = 32;

/// The size of a ChaCha20Poly1305 nonce, in bytes.
pub const CHACHA_NONCE_SIZE: usize = 12;

/// The size of an ElGamal ciphertext in bytes, which the I2P specification lays out as
/// `[0][a:256][0][b:256]`.
pub const ELGAMAL_CT_SIZE: usize = crate::elgamal::ELGAMAL_CT_SIZE;

// The key types of the hybrid constructions.

/// A post-quantum key pair: X25519 together with ML-KEM-768.
#[derive(Clone)]
pub struct PQKeypair {
    /// The X25519 secret key.
    pub x_secret: XSecret,
    /// The X25519 public key.
    pub x_public: XPublicKey,
    /// The ML-KEM-768 seed of 64 bytes, from which the decapsulation key is
    /// reconstructed.
    pub pq_seed: Vec<u8>,
    /// The serialized ML-KEM-768 encapsulation key, 1184 bytes.
    pub pq_ek: Vec<u8>,
}

impl Drop for PQKeypair {
    /// The serialized decapsulation seed is long-term secret material, persisted in
    /// `router_keys.json`, and is wiped before release.
    fn drop(&mut self) {
        self.pq_seed.zeroize();
    }
}

impl PQKeypair {
    /// Generates a new hybrid key pair.
    pub fn generate() -> Self {
        let x_secret = XSecret::random();
        let x_public = XPublicKey::from(&x_secret);
        let (dk, ek) = MlKem768::generate_keypair();
        let pq_seed = dk.to_seed().unwrap().to_vec();
        let pq_ek = ek.to_bytes().to_vec();
        Self {
            x_secret,
            x_public,
            pq_seed,
            pq_ek,
        }
    }

    /// Creates a key pair from existing key material.
    ///
    /// `pq_seed` must be the 64-byte seed of the ML-KEM-768 decapsulation key.
    pub fn from_bytes(x_secret: [u8; 32], pq_seed: &[u8]) -> Result<Self> {
        if pq_seed.len() != MLKEM768_SEED_SIZE {
            return Err(anyhow!(
                "ML-KEM-768 seed size mismatch: expected {}, got {}",
                MLKEM768_SEED_SIZE,
                pq_seed.len()
            ));
        }
        let x_secret = XSecret::from(x_secret);
        let x_public = XPublicKey::from(&x_secret);
        let seed: ml_kem::Seed = pq_seed
            .try_into()
            .map_err(|_| anyhow!("Failed to convert seed bytes to Seed"))?;
        let dk = ml_kem::DecapsulationKey::<MlKem768>::from_seed(seed);
        let ek = dk.encapsulation_key();
        let pq_ek = ek.to_bytes().to_vec();
        let pq_seed = pq_seed.to_vec();
        Ok(Self {
            x_secret,
            x_public,
            pq_seed,
            pq_ek,
        })
    }

    /// Returns the combined encapsulation key bytes: the X25519 public key followed by
    /// the ML-KEM-768 encapsulation key.
    pub fn encapsulation_key_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(X25519_PK_SIZE + MLKEM768_EK_SIZE);
        out.extend_from_slice(self.x_public.as_bytes());
        out.extend_from_slice(&self.pq_ek);
        out
    }
}

// Raw ML-KEM-768 primitives for the Proposal 169 hybrid ratchet handshake.

/// An ephemeral ML-KEM-768 decapsulation key for the `IKhfselg2` handshake of Proposal
/// 169. Alice generates one pair per New Session, writes the encapsulation key into the
/// NS, and later decapsulates Bob's ciphertext from the NSR.
pub struct MlKem768Ephemeral {
    seed: [u8; MLKEM768_SEED_SIZE],
    ek: Vec<u8>,
}

impl Drop for MlKem768Ephemeral {
    /// The seed reconstructs the decapsulation key and is wiped on drop.
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl MlKem768Ephemeral {
    /// Generates a fresh pair, the encapsulation key being deterministic from the seed.
    pub fn generate() -> Result<Self> {
        let (dk, ek) = MlKem768::generate_keypair();
        let seed: [u8; MLKEM768_SEED_SIZE] = dk
            .to_seed()
            .ok_or_else(|| anyhow!("ML-KEM seed export failed"))?
            .to_vec()
            .try_into()
            .map_err(|_| anyhow!("ML-KEM seed size mismatch"))?;
        Ok(Self {
            seed,
            ek: ek.to_bytes().to_vec(),
        })
    }

    /// Returns the encapsulation key to transmit, 1184 bytes.
    pub fn ek(&self) -> &[u8] {
        &self.ek
    }

    /// Decapsulates the responder's ciphertext of 1088 bytes into the shared secret
    /// that both sides mix into the handshake.
    pub fn decapsulate(&self, ct: &[u8]) -> Result<[u8; MLKEM768_SS_SIZE]> {
        let seed: ml_kem::Seed = self.seed.into();
        let dk = ml_kem::DecapsulationKey::<MlKem768>::from_seed(seed);
        let ct = Ciphertext::<MlKem768>::try_from(ct)
            .map_err(|_| anyhow!("Failed to parse ML-KEM ciphertext"))?;
        let ss = dk.decapsulate(&ct);
        ss.as_slice()
            .try_into()
            .map_err(|_| anyhow!("ML-KEM shared secret size mismatch"))
    }
}

/// Raw ML-KEM-768 encapsulation, with no X25519 part: returns
/// `(ciphertext 1088 bytes, shared secret 32 bytes)`.
pub fn mlkem768_encapsulate(ek: &[u8]) -> Result<(Vec<u8>, [u8; MLKEM768_SS_SIZE])> {
    if ek.len() != MLKEM768_EK_SIZE {
        return Err(anyhow!(
            "ML-KEM-768 EK size mismatch: expected {}, got {}",
            MLKEM768_EK_SIZE,
            ek.len()
        ));
    }
    let ek = ml_kem::EncapsulationKey::<MlKem768>::new_from_slice(ek)
        .map_err(|e| anyhow!("ML-KEM EK new_from_slice failed: {:?}", e))?;
    let (ct, ss) = ek.encapsulate();
    let ss: [u8; MLKEM768_SS_SIZE] = ss
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("ML-KEM shared secret size mismatch"))?;
    Ok((ct.as_slice().to_vec(), ss))
}

// The hybrid key encapsulation section, beginning with the ML-KEM-512 and ML-KEM-1024
// ephemeral pairs.

/// An ephemeral ML-KEM-512 pair for SSU2 version 3, the counterpart of
/// [`MlKem768Ephemeral`] with an 800-byte encapsulation key and a 768-byte ciphertext.
pub struct MlKem512Ephemeral {
    seed: [u8; MLKEM512_SEED_SIZE],
    ek: Vec<u8>,
}

impl Drop for MlKem512Ephemeral {
    /// The seed reconstructs the decapsulation key and is wiped on drop.
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl MlKem512Ephemeral {
    /// Generates a fresh pair, the encapsulation key being deterministic from the seed.
    pub fn generate() -> Result<Self> {
        let (dk, ek) = MlKem512::generate_keypair();
        let seed: [u8; MLKEM512_SEED_SIZE] = dk
            .to_seed()
            .ok_or_else(|| anyhow!("ML-KEM seed export failed"))?
            .to_vec()
            .try_into()
            .map_err(|_| anyhow!("ML-KEM seed size mismatch"))?;
        Ok(Self {
            seed,
            ek: ek.to_bytes().to_vec(),
        })
    }

    /// Returns the encapsulation key to transmit, 800 bytes.
    pub fn ek(&self) -> &[u8] {
        &self.ek
    }

    /// Decapsulates the responder's ciphertext of 768 bytes into the shared secret that
    /// both sides mix into the handshake.
    pub fn decapsulate(&self, ct: &[u8]) -> Result<[u8; MLKEM512_SS_SIZE]> {
        let seed: ml_kem::Seed = self.seed.into();
        let dk = ml_kem::DecapsulationKey::<MlKem512>::from_seed(seed);
        let ct = Ciphertext::<MlKem512>::try_from(ct)
            .map_err(|_| anyhow!("Failed to parse ML-KEM ciphertext"))?;
        let ss = dk.decapsulate(&ct);
        ss.as_slice()
            .try_into()
            .map_err(|_| anyhow!("ML-KEM shared secret size mismatch"))
    }
}

/// Raw ML-KEM-512 encapsulation, with no X25519 part: returns
/// `(ciphertext 768 bytes, shared secret 32 bytes)`.
pub fn mlkem512_encapsulate(ek: &[u8]) -> Result<(Vec<u8>, [u8; MLKEM512_SS_SIZE])> {
    if ek.len() != MLKEM512_EK_SIZE {
        return Err(anyhow!(
            "ML-KEM-512 EK size mismatch: expected {}, got {}",
            MLKEM512_EK_SIZE,
            ek.len()
        ));
    }
    let ek = ml_kem::EncapsulationKey::<MlKem512>::new_from_slice(ek)
        .map_err(|e| anyhow!("ML-KEM EK new_from_slice failed: {:?}", e))?;
    let (ct, ss) = ek.encapsulate();
    let ss: [u8; MLKEM512_SS_SIZE] = ss
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("ML-KEM shared secret size mismatch"))?;
    Ok((ct.as_slice().to_vec(), ss))
}

/// An ephemeral ML-KEM-1024 pair for NTCP2 with `pq=5`, the counterpart of
/// [`MlKem768Ephemeral`] with a 1568-byte encapsulation key and ciphertext.
pub struct MlKem1024Ephemeral {
    seed: [u8; MLKEM1024_SEED_SIZE],
    ek: Vec<u8>,
}

impl Drop for MlKem1024Ephemeral {
    /// The seed reconstructs the decapsulation key and is wiped on drop.
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl MlKem1024Ephemeral {
    /// Generates a fresh pair, the encapsulation key being deterministic from the seed.
    pub fn generate() -> Result<Self> {
        let (dk, ek) = MlKem1024::generate_keypair();
        let seed: [u8; MLKEM1024_SEED_SIZE] = dk
            .to_seed()
            .ok_or_else(|| anyhow!("ML-KEM seed export failed"))?
            .to_vec()
            .try_into()
            .map_err(|_| anyhow!("ML-KEM seed size mismatch"))?;
        Ok(Self {
            seed,
            ek: ek.to_bytes().to_vec(),
        })
    }

    /// Returns the encapsulation key to transmit, 1568 bytes.
    pub fn ek(&self) -> &[u8] {
        &self.ek
    }

    /// Decapsulates the responder's ciphertext of 1568 bytes into the shared secret
    /// that both sides mix into the handshake.
    pub fn decapsulate(&self, ct: &[u8]) -> Result<[u8; MLKEM1024_SS_SIZE]> {
        let seed: ml_kem::Seed = self.seed.into();
        let dk = ml_kem::DecapsulationKey::<MlKem1024>::from_seed(seed);
        let ct = Ciphertext::<MlKem1024>::try_from(ct)
            .map_err(|_| anyhow!("Failed to parse ML-KEM ciphertext"))?;
        let ss = dk.decapsulate(&ct);
        ss.as_slice()
            .try_into()
            .map_err(|_| anyhow!("ML-KEM shared secret size mismatch"))
    }
}

/// Raw ML-KEM-1024 encapsulation, with no X25519 part: returns
/// `(ciphertext 1568 bytes, shared secret 32 bytes)`.
pub fn mlkem1024_encapsulate(ek: &[u8]) -> Result<(Vec<u8>, [u8; MLKEM1024_SS_SIZE])> {
    if ek.len() != MLKEM1024_EK_SIZE {
        return Err(anyhow!(
            "ML-KEM-1024 EK size mismatch: expected {}, got {}",
            MLKEM1024_EK_SIZE,
            ek.len()
        ));
    }
    let ek = ml_kem::EncapsulationKey::<MlKem1024>::new_from_slice(ek)
        .map_err(|e| anyhow!("ML-KEM EK new_from_slice failed: {:?}", e))?;
    let (ct, ss) = ek.encapsulate();
    let ss: [u8; MLKEM1024_SS_SIZE] = ss
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("ML-KEM shared secret size mismatch"))?;
    Ok((ct.as_slice().to_vec(), ss))
}

// Hybrid key encapsulation combining X25519 with ML-KEM-768.

/// Hybrid key encapsulation through X25519 ECDH and ML-KEM-768.
///
/// Returns `(ciphertext, shared_secret)`, where `ciphertext` is
/// `[x_eph_pub:32][kem_ct:1088]`, 1120 bytes in all, and `shared_secret` is 32 bytes
/// derived by HKDF-SHA256 over both shared secrets.
pub fn pq_encapsulate(
    recipient_x_pk: &[u8; 32],
    recipient_pq_ek: &[u8],
) -> Result<(Vec<u8>, [u8; 32])> {
    if recipient_pq_ek.len() != MLKEM768_EK_SIZE {
        return Err(anyhow!(
            "ML-KEM-768 EK size mismatch: expected {}, got {}",
            MLKEM768_EK_SIZE,
            recipient_pq_ek.len()
        ));
    }

    // The X25519 ECDH exchange.
    let eph_sk = XSecret::random();
    let eph_pk = XPublicKey::from(&eph_sk);
    let recip_pk = XPublicKey::from(*recipient_x_pk);
    let x_ss = eph_sk.diffie_hellman(&recip_pk).to_bytes();
    if x_ss.iter().all(|&b| b == 0) {
        return Err(anyhow!(
            "X25519 shared secret is all-zero (low-order recipient key)"
        ));
    }

    // ML-KEM-768 encapsulation.
    let ek = ml_kem::EncapsulationKey::<MlKem768>::new_from_slice(recipient_pq_ek)
        .map_err(|e| anyhow!("ML-KEM EK new_from_slice failed: {:?}", e))?;
    let (kem_ct, kem_ss) = ek.encapsulate();

    // Both shared secrets are combined through HKDF-SHA256.
    let combined = [&x_ss[..], kem_ss.as_slice()].concat();
    let hk = Hkdf::<Sha256>::new(None, &combined);
    let mut okm = [0u8; 32];
    hk.expand(b"i2p-hybrid-kem", &mut okm)
        .map_err(|_| anyhow!("HKDF expand failed"))?;

    // The ciphertext is assembled as `[x_eph_pub:32][kem_ct:1088]`.
    let mut ct = Vec::with_capacity(X25519_PK_SIZE + MLKEM768_CT_SIZE);
    ct.extend_from_slice(eph_pk.as_bytes());
    ct.extend_from_slice(kem_ct.as_slice());

    Ok((ct, okm))
}

/// Hybrid key decapsulation through X25519 ECDH and ML-KEM-768.
///
/// The ciphertext is `[x_eph_pub:32][kem_ct:1088]`.
pub fn pq_decapsulate(
    own_x_sk: &XSecret,
    own_pq_seed: &[u8],
    ciphertext: &[u8],
) -> Result<[u8; 32]> {
    if ciphertext.len() < X25519_PK_SIZE + MLKEM768_CT_SIZE {
        return Err(anyhow!(
            "PQ ciphertext too short: {} < {}",
            ciphertext.len(),
            X25519_PK_SIZE + MLKEM768_CT_SIZE
        ));
    }
    if own_pq_seed.len() != MLKEM768_SEED_SIZE {
        return Err(anyhow!(
            "ML-KEM-768 seed size mismatch: expected {}, got {}",
            MLKEM768_SEED_SIZE,
            own_pq_seed.len()
        ));
    }

    // Parse the X25519 ephemeral public key.
    let mut eph_pk_bytes = [0u8; 32];
    eph_pk_bytes.copy_from_slice(&ciphertext[..X25519_PK_SIZE]);
    let eph_pk = XPublicKey::from(eph_pk_bytes);

    // The X25519 ECDH exchange.
    let x_ss = own_x_sk.diffie_hellman(&eph_pk).to_bytes();
    if x_ss.iter().all(|&b| b == 0) {
        return Err(anyhow!(
            "X25519 shared secret is all-zero (low-order ephemeral key)"
        ));
    }

    // ML-KEM-768 decapsulation.
    let seed: ml_kem::Seed = own_pq_seed
        .try_into()
        .map_err(|_| anyhow!("Failed to convert seed bytes to Seed"))?;
    let dk = ml_kem::DecapsulationKey::<MlKem768>::from_seed(seed);
    let kem_ct_start = X25519_PK_SIZE;
    let kem_ct_end = kem_ct_start + MLKEM768_CT_SIZE;
    let kem_ct = Ciphertext::<MlKem768>::try_from(&ciphertext[kem_ct_start..kem_ct_end])
        .map_err(|_| anyhow!("Failed to parse ML-KEM ciphertext"))?;
    let kem_ss = dk.decapsulate(&kem_ct);

    // Both shared secrets are combined through HKDF-SHA256.
    let combined = [&x_ss[..], kem_ss.as_slice()].concat();
    let hk = Hkdf::<Sha256>::new(None, &combined);
    let mut okm = [0u8; 32];
    hk.expand(b"i2p-hybrid-kem", &mut okm)
        .map_err(|_| anyhow!("HKDF expand failed"))?;

    Ok(okm)
}

// Hybrid ElGamal: ElGamal with ML-KEM-768 and AES-256-CBC.

/// Hybrid ElGamal encryption: ElGamal with ML-KEM-768 and AES-256-CBC.
///
/// The format is `[pq_ek:1184][eg_ct:512][kem_ct:1088][aes_ct:...]`.
///
/// The existing ElGamal hybrid encryption is wrapped with an additional ML-KEM-768
/// layer for post-quantum security.
pub fn pq_hybrid_encrypt(
    eg_pub_key: &crate::ElGamalPublicKey,
    _recipient_x_pk: &[u8; 32],
    recipient_pq_ek: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    use aes::Aes256;
    use cbc::cipher::{block_padding::Pkcs7, BlockModeEncrypt, KeyIvInit};
    use cbc::Encryptor;

    if recipient_pq_ek.len() != MLKEM768_EK_SIZE {
        return Err(anyhow!(
            "ML-KEM-768 EK size mismatch: expected {}, got {}",
            MLKEM768_EK_SIZE,
            recipient_pq_ek.len()
        ));
    }

    // An ephemeral post-quantum key pair is generated for the sender.
    let (_sender_dk, sender_ek) = MlKem768::generate_keypair();
    let sender_ek_bytes = sender_ek.to_bytes();

    // A random 256-bit symmetric key is drawn.
    let mut sym_key_32 = [0u8; 32];
    SysRng.try_fill_bytes(&mut sym_key_32).expect("OS CSPRNG");

    // The key is packed into a 222-byte ElGamal block in the I2P format.
    let mut eg_block = [0u8; crate::elgamal::ELGAMAL_PT_SIZE];
    eg_block[..32].copy_from_slice(&sym_key_32);

    // The symmetric key is encrypted with ElGamal, the legacy layer.
    let eg_ct = eg_pub_key.encrypt(&eg_block)?;

    // The same symmetric key is encapsulated with ML-KEM-768, the post-quantum layer.
    let ek = ml_kem::EncapsulationKey::<MlKem768>::new_from_slice(recipient_pq_ek)
        .map_err(|e| anyhow!("ML-KEM EK new_from_slice failed: {:?}", e))?;
    let (kem_ct, kem_ss) = ek.encapsulate();

    // Both keys are combined through HKDF to obtain the final AES key.
    let combined = [sym_key_32.as_slice(), kem_ss.as_slice()].concat();
    let hk = Hkdf::<Sha256>::new(None, &combined);
    let mut aes_key = [0u8; 32];
    hk.expand(b"i2p-pq-elgamal-key", &mut aes_key)
        .map_err(|_| anyhow!("HKDF expand failed"))?;

    // The IV is derived from the AES key: its SHA-256 digest supplies the first 16
    // bytes.
    let iv = Sha256::digest(aes_key);
    let iv_bytes: [u8; 16] = iv[..16].try_into().unwrap();

    // The plaintext is encrypted with AES-256-CBC.
    let cipher = Encryptor::<Aes256>::new_from_slices(&aes_key, &iv_bytes)
        .map_err(|_| anyhow!("AES init failed"))?;
    let buf = plaintext.to_vec();
    let aes_ct = cipher.encrypt_padded_vec::<Pkcs7>(&buf);

    // The output is laid out as `[sender_pq_ek:1184][eg_ct:512][kem_ct:1088][aes_ct]`.
    let mut out =
        Vec::with_capacity(MLKEM768_EK_SIZE + ELGAMAL_CT_SIZE + MLKEM768_CT_SIZE + aes_ct.len());
    out.extend_from_slice(&sender_ek_bytes);
    out.extend_from_slice(&eg_ct);
    out.extend_from_slice(kem_ct.as_slice());
    out.extend_from_slice(&aes_ct);
    Ok(out)
}

/// Hybrid ElGamal decryption: ElGamal with ML-KEM-768 and AES-256-CBC.
pub fn pq_hybrid_decrypt(
    eg_sec_key: &crate::ElGamalSecretKey,
    _own_x_sk: &XSecret,
    own_pq_seed: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    use aes::Aes256;
    use cbc::cipher::{block_padding::Pkcs7, BlockModeDecrypt, KeyIvInit};
    use cbc::Decryptor;

    let header_len = MLKEM768_EK_SIZE + ELGAMAL_CT_SIZE + MLKEM768_CT_SIZE;
    if ciphertext.len() < header_len {
        return Err(anyhow!(
            "PQ hybrid ciphertext too short: {} < {}",
            ciphertext.len(),
            header_len
        ));
    }

    // Parse the sender's post-quantum encapsulation key.
    let _sender_pq_ek = &ciphertext[..MLKEM768_EK_SIZE];

    // Parse the ElGamal ciphertext.
    let mut eg_ct = [0u8; ELGAMAL_CT_SIZE];
    eg_ct.copy_from_slice(&ciphertext[MLKEM768_EK_SIZE..MLKEM768_EK_SIZE + ELGAMAL_CT_SIZE]);

    // Parse the ML-KEM ciphertext.
    let kem_ct_start = MLKEM768_EK_SIZE + ELGAMAL_CT_SIZE;
    let mut kem_ct = [0u8; MLKEM768_CT_SIZE];
    kem_ct.copy_from_slice(&ciphertext[kem_ct_start..kem_ct_start + MLKEM768_CT_SIZE]);

    // The ElGamal layer is decrypted first, the legacy layer, returning a 222-byte
    // block.
    let eg_block = eg_sec_key.decrypt(&eg_ct)?;
    let mut sym_key_32 = [0u8; 32];
    sym_key_32.copy_from_slice(&eg_block[..32]);

    // The ML-KEM layer is decapsulated, the post-quantum layer.
    let seed: ml_kem::Seed = own_pq_seed
        .try_into()
        .map_err(|_| anyhow!("Failed to convert seed bytes to Seed"))?;
    let dk = ml_kem::DecapsulationKey::<MlKem768>::from_seed(seed);
    let kem_ct = Ciphertext::<MlKem768>::try_from(kem_ct.as_slice())
        .map_err(|_| anyhow!("Failed to parse ML-KEM ciphertext"))?;
    let kem_ss = dk.decapsulate(&kem_ct);

    // Both keys are combined through HKDF.
    let combined = [sym_key_32.as_slice(), kem_ss.as_slice()].concat();
    let hk = Hkdf::<Sha256>::new(None, &combined);
    let mut aes_key = [0u8; 32];
    hk.expand(b"i2p-pq-elgamal-key", &mut aes_key)
        .map_err(|_| anyhow!("HKDF expand failed"))?;

    // The IV is derived in the same way as on the encrypting side.
    let iv = Sha256::digest(aes_key);
    let iv_bytes: [u8; 16] = iv[..16].try_into().unwrap();

    // The ciphertext is decrypted with AES-256-CBC.
    let aes_ct = &ciphertext[header_len..];
    let cipher = Decryptor::<Aes256>::new_from_slices(&aes_key, &iv_bytes)
        .map_err(|_| anyhow!("AES init failed"))?;
    let buf = aes_ct.to_vec();
    let pt = cipher
        .decrypt_padded_vec::<Pkcs7>(&buf)
        .map_err(|_| anyhow!("AES decrypt failed"))?;

    Ok(pt)
}

// Tests of the post-quantum and hybrid constructions.

#[cfg(test)]
mod tests;
