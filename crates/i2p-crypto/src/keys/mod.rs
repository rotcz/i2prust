use ed25519_dalek::{SigningKey, VerifyingKey};
use rand::rngs::SysRng;
use rand::TryRng;
use serde::{Deserialize, Serialize};
use std::{fs, path::Path};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::pqc::PQKeypair;

/// A generic private key for I2P destinations, used by SAM, I2CP, and BOB.
///
/// It stores the raw private key material together with the signature type.
///
/// The buffer is zeroized on drop, and `Debug` prints only its length; raw key
/// material must never reach a log line.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct PrivateKey {
    /// The raw private key bytes, for example an X25519 secret followed by an Ed25519
    /// signing key.
    pub data: Vec<u8>,
    /// The signature type, for example 7 for EdDSA-SHA512-Ed25519.
    pub sig_type: u16,
}

impl std::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrivateKey")
            .field(
                "data",
                &format_args!("<{} bytes, redacted>", self.data.len()),
            )
            .field("sig_type", &self.sig_type)
            .finish()
    }
}

impl PrivateKey {
    pub fn new(data: Vec<u8>, sig_type: u16) -> Self {
        Self { data, sig_type }
    }
}

#[derive(Clone)]
pub struct RouterKeys {
    pub x25519_secret: X25519Secret,
    pub x25519_public: X25519PublicKey,
    pub ed25519_signing: SigningKey,
    pub ed25519_verify: VerifyingKey,
    /// The post-quantum key pair (X25519 + ML-KEM-768) that carries the hybrid PQC
    /// handshake extension.
    pub pq_keypair: PQKeypair,
    /// The NTCP2 AES-CBC IV of 16 bytes, published in the RouterInfo.
    pub ntcp2_iv: [u8; 16],
    /// The Proposal 161 compressible padding block: 32 random bytes repeated 10 times
    /// across the unused encryption and signing key padding of a `RouterIdentity`.
    ///
    /// It is `None` only for legacy pre-Proposal-161 key files loaded from disk, so
    /// that their `RouterHash` stays unchanged across upgrades.
    pub identity_padding: Option<[u8; 32]>,
}

impl RouterKeys {
    pub fn generate() -> Self {
        let mut seed = [0u8; 32];
        SysRng.try_fill_bytes(&mut seed).expect("OS CSPRNG");
        let ed25519_signing = SigningKey::from_bytes(&seed);
        seed.zeroize();
        let ed25519_verify = ed25519_signing.verifying_key();
        let x25519_secret = X25519Secret::random();
        let x25519_public = X25519PublicKey::from(&x25519_secret);
        let pq_keypair = PQKeypair::generate();
        let mut ntcp2_iv = [0u8; 16];
        SysRng.try_fill_bytes(&mut ntcp2_iv).expect("OS CSPRNG");
        let mut identity_padding = [0u8; 32];
        SysRng
            .try_fill_bytes(&mut identity_padding)
            .expect("OS CSPRNG");
        Self {
            x25519_secret,
            x25519_public,
            ed25519_signing,
            ed25519_verify,
            pq_keypair,
            ntcp2_iv,
            identity_padding: Some(identity_padding),
        }
    }

    pub fn router_identity(&self) -> ([u8; 32], [u8; 32]) {
        (
            self.x25519_public.to_bytes(),
            self.ed25519_verify.to_bytes(),
        )
    }

    pub fn x25519_public(&self) -> X25519PublicKey {
        self.x25519_public
    }

    /// Computes the router's IdentHash, the SHA-256 digest of the serialized
    /// IdentityEx: a 387-byte standard identity carrying a KEY certificate plus 4 bytes
    /// of extended data, with signing key type 7 (Ed25519) and crypto key type 4
    /// (X25519).
    ///
    /// This MUST match byte-for-byte the identity produced by
    /// `IdentityEx::from_router_keys` in i2p-core, since the IdentHash serves as the
    /// AES-CBC key for NTCP2 handshake obfuscation and any mismatch leaves the router
    /// unconnectable.
    pub fn ident_hash(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        // Build the public key: the 32-byte X25519 key placed at the start of a
        // 256-byte field.
        let mut public_key = [0u8; 256];
        public_key[..32].copy_from_slice(&self.x25519_public.to_bytes());
        // Build the signing key: the 32-byte Ed25519 key right-aligned in a 128-byte
        // field.
        let mut signing_key = [0u8; 128];
        if let Some(pad) = &self.identity_padding {
            // Under Proposal 161 the same 32-byte random block is repeated 10 times: 7
            // copies in the encryption key field and 3 in the signing key field.
            for i in 1..8 {
                public_key[32 * i..32 * (i + 1)].copy_from_slice(pad);
            }
            for i in 0..3 {
                signing_key[32 * i..32 * (i + 1)].copy_from_slice(pad);
            }
        } else {
            for i in 1..8 {
                let mut block = [0u8; 32];
                block[0] = i as u8;
                public_key[32 * i..32 * (i + 1)].copy_from_slice(&block);
            }
            for i in 0..3 {
                let mut block = [0u8; 32];
                block[0] = (i + 1) as u8;
                signing_key[32 * i..32 * (i + 1)].copy_from_slice(&block);
            }
        }
        signing_key[96..128].copy_from_slice(&self.ed25519_verify.to_bytes());
        // The certificate is a KEY certificate (type 5) of length 4, written
        // big-endian.
        let certificate = [0x05u8, 0x00, 0x04];
        // The standard identity occupies 387 bytes.
        let mut standard = Vec::with_capacity(387);
        standard.extend_from_slice(&public_key);
        standard.extend_from_slice(&signing_key);
        standard.extend_from_slice(&certificate);
        // The extended part: signing key type 7 (Ed25519) followed by crypto key type 4
        // (X25519).
        let extended = [0x00u8, 0x07, 0x00, 0x04]; // In big-endian order: type 7, then type 4.
        let mut buf = Vec::with_capacity(391);
        buf.extend_from_slice(&standard);
        buf.extend_from_slice(&extended);

        Sha256::digest(&buf).into()
    }
}

/// The on-disk form of the router identity.
///
/// It holds the X25519 secret and the ML-KEM decapsulation seed, so the
/// deserialized copy is wiped when it leaves scope.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct RouterKeysDisk {
    x25519_secret: [u8; 32],
    ed25519_secret: [u8; 32],
    /// The ML-KEM-768 seed of 64 bytes, from which the decapsulation key is
    /// reconstructed.
    pq_seed: Vec<u8>,
    /// The published NTCP2 IV (`i=` in the RouterInfo).
    ///
    /// It once was random at first generation and `SHA256(x25519_secret)[..16]` on
    /// every later load, so the value changed at the first restart and broke peers
    /// that had cached our RouterInfo. Persisting it keeps the published value
    /// stable, while older key files lacking the field retain the historical
    /// derivation.
    #[serde(default)]
    ntcp2_iv: Option<[u8; 16]>,
    /// The Proposal 161 32-byte random padding block, repeated 10 times in the
    /// `RouterIdentity`.
    ///
    /// It is absent in pre-Proposal-161 key files, kept as `None` so that existing
    /// RouterHashes stay stable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    identity_padding: Option<[u8; 32]>,
}

impl RouterKeys {
    pub fn save_to<P: AsRef<Path>>(&self, path: P) -> anyhow::Result<()> {
        let disk = RouterKeysDisk {
            x25519_secret: self.x25519_secret.to_bytes(),
            ed25519_secret: self.ed25519_signing.to_bytes(),
            pq_seed: self.pq_keypair.pq_seed.clone(),
            ntcp2_iv: Some(self.ntcp2_iv),
            identity_padding: self.identity_padding,
        };
        let data = serde_json::to_vec_pretty(&disk)?;
        // Owner-only permissions (0600) and a temporary file renamed into place, so
        // that a crash cannot truncate the router identity.
        crate::secure_file::write_secret(&path, &data)?;
        Ok(())
    }

    pub fn load_from<P: AsRef<Path>>(path: P) -> anyhow::Result<Self> {
        let data = fs::read(path)?;
        let disk: RouterKeysDisk = serde_json::from_slice(&data)?;
        let x25519_secret = X25519Secret::from(disk.x25519_secret);
        let x25519_public = X25519PublicKey::from(&x25519_secret);
        let ed25519_signing = SigningKey::from_bytes(&disk.ed25519_secret);
        let ed25519_verify = ed25519_signing.verifying_key();
        let pq_keypair = PQKeypair::from_bytes(x25519_secret.to_bytes(), &disk.pq_seed)?;
        // The published IV: the persisted value when present, and the historical
        // derivation for key files written before.
        let mut ntcp2_iv = disk.ntcp2_iv.unwrap_or([0u8; 16]);
        if ntcp2_iv == [0u8; 16] {
            use sha2::{Digest, Sha256};
            let seed = x25519_secret.to_bytes();
            let hash = Sha256::digest(seed);
            ntcp2_iv.copy_from_slice(&hash[..16]);
        }
        Ok(Self {
            x25519_secret,
            x25519_public,
            ed25519_signing,
            ed25519_verify,
            pq_keypair,
            ntcp2_iv,
            identity_padding: disk.identity_padding,
        })
    }

    pub fn load_or_generate<P: AsRef<Path>>(path: P) -> anyhow::Result<Self> {
        let path = path.as_ref();
        // Keys are generated only on the first start. A file that exists but cannot
        // be read or parsed must surface its error, since overwriting it would
        // silently destroy the router's cryptographic identity.
        if path.exists() {
            return Self::load_from(path);
        }
        let k = Self::generate();
        k.save_to(path)?;
        Ok(k)
    }

    /// The deterministic SSU2 static secret, the Noise XK static key published as the
    /// SSU2 address `s` option.
    ///
    /// It is derived from the master X25519 secret so that it remains **stable across
    /// restarts** without extra key storage; a separate SSU2 key file would be
    /// equivalent in effect. The hash label provides domain separation from the
    /// identity and NTCP2 keys.
    pub fn ssu2_static_secret(&self) -> X25519Secret {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(b"i2p-rs-ssu2-static\0");
        h.update(self.x25519_secret.to_bytes());
        let hash: [u8; 32] = h.finalize().into();
        X25519Secret::from(hash)
    }

    /// The SSU2 static public key, the `s` address option.
    pub fn ssu2_static_public(&self) -> X25519PublicKey {
        X25519PublicKey::from(&self.ssu2_static_secret())
    }

    /// The SSU2 intro key, the `i` address option and header obfuscation key.
    pub fn ssu2_intro_key(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(b"i2p-rs-ssu2-intro\0");
        h.update(self.x25519_secret.to_bytes());
        h.finalize().into()
    }
}

#[cfg(test)]
mod tests;
