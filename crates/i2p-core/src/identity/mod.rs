//! The I2P IdentityEx format, as the I2P specification defines it.
//!
//! ## Identity Format (I2P spec)
//!
//! A standard Identity occupies 387 bytes:
//! ```text
//! [publicKey:256][signingKey:128][certificate:3]
//! ```
//!
//! The certificate type is one of:
//! - 0 = NULL (DSA-SHA1)
//! - 1 = HASHCASH
//! - 2 = HIDDEN
//! - 3 = SIGNED
//! - 4 = MULTIPLE
//! - 5 = KEY (extended identity)
//!
//! An Extended Identity, whose certificate type is KEY, appends the key types
//! and any further data to the standard form:
//! ```text
//! [standardIdentity:387][signingKeyType:2][cryptoKeyType:2][extra:?]
//! ```
//!
//! The signing key types are:
//! - 0 = DSA-SHA1
//! - 1 = ECDSA-SHA256-P256
//! - 2 = ECDSA-SHA384-P384
//! - 3 = ECDSA-SHA512-P521
//! - 4 = RSA-SHA256-2048
//! - 5 = RSA-SHA384-3072
//! - 6 = RSA-SHA512-4096
//! - 7 = EdDSA-SHA512-Ed25519
//! - 8 = EdDSA-SHA512-Ed25519ph
//! - 9 = GOSTR3410-CryptoPro-A-GOSTR3411-256
//! - 10 = GOSTR3410-TC26-A-512-GOSTR3411-512
//! - 11 = RedDSA-SHA512-Ed25519
//!
//! The crypto key types are:
//! - 0 = ElGamal
//! - 1 = ECIES-P256-SHA256-AES256CBC
//! - 4 = ECIES-X25519-AEAD
//! - 5 = ECIES-MLKEM512-X25519-AEAD
//! - 6 = ECIES-MLKEM768-X25519-AEAD
//! - 7 = ECIES-MLKEM1024-X25519-AEAD
//!
//! These are the values that the extended certificate carries for the two key
//! types.

use sha2::{Digest, Sha256};

/// The size of a standard I2P Identity in bytes, without any extended certificate.
pub const STANDARD_IDENTITY_SIZE: usize = 387; // The layout sums to 256 + 128 + 3 bytes.

/// The NULL certificate type, used by legacy DSA-SHA1 identities.
pub const CERTIFICATE_TYPE_NULL: u8 = 0;
/// The HASHCASH certificate type.
pub const CERTIFICATE_TYPE_HASHCASH: u8 = 1;
/// The HIDDEN certificate type.
pub const CERTIFICATE_TYPE_HIDDEN: u8 = 2;
/// The SIGNED certificate type.
pub const CERTIFICATE_TYPE_SIGNED: u8 = 3;
/// The MULTIPLE certificate type.
pub const CERTIFICATE_TYPE_MULTIPLE: u8 = 4;
/// The KEY certificate type, which marks an extended identity.
pub const CERTIFICATE_TYPE_KEY: u8 = 5;

// The signing key types.
pub const SIGNING_KEY_TYPE_DSA_SHA1: u16 = 0;
pub const SIGNING_KEY_TYPE_ECDSA_SHA256_P256: u16 = 1;
pub const SIGNING_KEY_TYPE_ECDSA_SHA384_P384: u16 = 2;
pub const SIGNING_KEY_TYPE_ECDSA_SHA512_P521: u16 = 3;
pub const SIGNING_KEY_TYPE_RSA_SHA256_2048: u16 = 4;
pub const SIGNING_KEY_TYPE_RSA_SHA384_3072: u16 = 5;
pub const SIGNING_KEY_TYPE_RSA_SHA512_4096: u16 = 6;
pub const SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519: u16 = 7;
pub const SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519PH: u16 = 8;
pub const SIGNING_KEY_TYPE_GOSTR3410_256: u16 = 9;
pub const SIGNING_KEY_TYPE_GOSTR3410_512: u16 = 10;
pub const SIGNING_KEY_TYPE_REDDSA_SHA512_ED25519: u16 = 11;

// The crypto key types.
pub const CRYPTO_KEY_TYPE_ELGAMAL: u16 = 0;
pub const CRYPTO_KEY_TYPE_ECIES_P256: u16 = 1;
pub const CRYPTO_KEY_TYPE_ECIES_X25519_AEAD: u16 = 4;
pub const CRYPTO_KEY_TYPE_ECIES_MLKEM512_X25519_AEAD: u16 = 5;
pub const CRYPTO_KEY_TYPE_ECIES_MLKEM768_X25519_AEAD: u16 = 6;
pub const CRYPTO_KEY_TYPE_ECIES_MLKEM1024_X25519_AEAD: u16 = 7;

/// A standard I2P Identity of 387 bytes, holding the 256-byte encryption
/// public key, the 128-byte signing public key and the 3-byte certificate.
#[derive(Debug, Clone)]
pub struct StandardIdentity {
    pub public_key: [u8; 256],
    pub signing_key: [u8; 128],
    pub certificate: [u8; 3],
}

impl Default for StandardIdentity {
    fn default() -> Self {
        Self {
            public_key: [0u8; 256],
            signing_key: [0u8; 128],
            certificate: [0u8; 3],
        }
    }
}

impl StandardIdentity {
    /// Creates a standard identity from raw bytes.
    pub fn from_bytes(data: &[u8]) -> Option<Self> {
        if data.len() < STANDARD_IDENTITY_SIZE {
            return None;
        }
        let mut public_key = [0u8; 256];
        let mut signing_key = [0u8; 128];
        let mut certificate = [0u8; 3];
        public_key.copy_from_slice(&data[0..256]);
        signing_key.copy_from_slice(&data[256..384]);
        certificate.copy_from_slice(&data[384..387]);
        Some(Self {
            public_key,
            signing_key,
            certificate,
        })
    }

    /// Serializes the identity to bytes.
    pub fn to_bytes(&self) -> [u8; STANDARD_IDENTITY_SIZE] {
        let mut buf = [0u8; STANDARD_IDENTITY_SIZE];
        buf[0..256].copy_from_slice(&self.public_key);
        buf[256..384].copy_from_slice(&self.signing_key);
        buf[384..387].copy_from_slice(&self.certificate);
        buf
    }

    /// Returns the certificate type.
    pub fn cert_type(&self) -> u8 {
        self.certificate[0]
    }

    /// Returns the certificate length, read from bytes 1 and 2 as a big-endian `u16`.
    pub fn cert_len(&self) -> u16 {
        u16::from_be_bytes([self.certificate[1], self.certificate[2]])
    }
}

/// The daily routing key of a 32-byte identifier, computed as
/// `SHA256(ident || "YYYYMMDD")`.
///
/// The network database metric for RouterInfo and lease set lookups, publishes,
/// floods and search replies is computed over this key rather than over the
/// raw identifier, and the key rotates at UTC midnight, which spreads floodfill
/// traffic across the overlay a little differently each day.
///
/// `date` is the 8-byte ASCII `YYYYMMDD` string of the current UTC day; see
/// [`crate::blinding::date_string`].
pub fn routing_key(ident: &[u8; 32], date: &str) -> [u8; 32] {
    debug_assert_eq!(date.len(), 8, "date must be yyyymmdd");
    let mut buf = [0u8; 40];
    buf[..32].copy_from_slice(ident);
    buf[32..].copy_from_slice(date.as_bytes());
    Sha256::digest(buf).into()
}

/// An I2P IdentityEx, an extended identity that supports several key types.
///
/// This is the primary identity type of modern I2P, introduced after version
/// 0.9.6. It wraps a StandardIdentity and adds extended data for key types
/// other than DSA.
///
/// The identity hash, the SHA-256 digest of the full identity bytes, serves as
/// the **RouterHash**, the 32-byte key by which routers are looked up in the
/// network database.
#[derive(Debug, Clone)]
pub struct IdentityEx {
    standard: StandardIdentity,
    /// The SHA-256 digest of the full identity bytes, which is the RouterHash itself.
    ident_hash: [u8; 32],
    extended_data: Vec<u8>,
}

impl IdentityEx {
    /// Creates a new IdentityEx from raw bytes, returning `None` if the data
    /// is too short or otherwise malformed.
    pub fn from_bytes(data: &[u8]) -> Option<Self> {
        if data.len() < STANDARD_IDENTITY_SIZE {
            return None;
        }
        let standard = StandardIdentity::from_bytes(data)?;

        let extended_len = standard.cert_len() as usize;
        let full_len = STANDARD_IDENTITY_SIZE + extended_len;
        if data.len() < full_len {
            return None;
        }

        let extended_data = if extended_len > 0 {
            data[STANDARD_IDENTITY_SIZE..full_len].to_vec()
        } else {
            Vec::new()
        };

        // The identity hash is the SHA-256 digest of the full identity bytes.
        let ident_hash = Sha256::digest(&data[0..full_len]).into();

        Some(Self {
            standard,
            ident_hash,
            extended_data,
        })
    }

    /// Creates a new IdentityEx from its explicit components.
    ///
    /// The `public_key` is the 256-byte encryption public key, padded for short
    /// keys such as X25519, and the `signing_key` is the 128-byte signing
    /// public key, right-aligned for short keys such as Ed25519. The
    /// `signing_key_type` and `crypto_key_type` select the two key types, for
    /// example `SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519` and
    /// `CRYPTO_KEY_TYPE_ECIES_X25519_AEAD`.
    pub fn new(
        public_key: &[u8; 256],
        signing_key: &[u8; 128],
        signing_key_type: u16,
        crypto_key_type: u16,
    ) -> Self {
        let mut standard = StandardIdentity::default();
        standard.public_key.copy_from_slice(public_key);
        standard.signing_key.copy_from_slice(signing_key);

        if signing_key_type == SIGNING_KEY_TYPE_DSA_SHA1 {
            // DSA-SHA1 keeps the NULL certificate and carries no extended data.
            standard.certificate = [CERTIFICATE_TYPE_NULL, 0, 0];
            let full_len = STANDARD_IDENTITY_SIZE;
            let mut buf = [0u8; STANDARD_IDENTITY_SIZE + 8];
            buf[..STANDARD_IDENTITY_SIZE].copy_from_slice(&standard.to_bytes());
            let ident_hash = Sha256::digest(&buf[..full_len]).into();
            return Self {
                standard,
                ident_hash,
                extended_data: Vec::new(),
            };
        }

        // Every other key type forms an extended identity with the KEY certificate.
        let extended_len = 4u16; // The extended data holds the signing key type and the crypto key type, two bytes each.
        standard.certificate = [
            CERTIFICATE_TYPE_KEY,
            (extended_len >> 8) as u8,
            extended_len as u8,
        ];

        let mut extended = vec![0u8; extended_len as usize];
        extended[0..2].copy_from_slice(&signing_key_type.to_be_bytes());
        extended[2..4].copy_from_slice(&crypto_key_type.to_be_bytes());

        let full_len = STANDARD_IDENTITY_SIZE + extended_len as usize;
        let mut buf = vec![0u8; full_len];
        buf[..STANDARD_IDENTITY_SIZE].copy_from_slice(&standard.to_bytes());
        buf[STANDARD_IDENTITY_SIZE..].copy_from_slice(&extended);
        let ident_hash = Sha256::digest(&buf).into();

        Self {
            standard,
            ident_hash,
            extended_data: extended,
        }
    }

    /// Creates a simple legacy DSA-SHA1 identity.
    pub fn new_dsa(public_key: &[u8; 256], signing_key: &[u8; 128]) -> Self {
        Self::new(
            public_key,
            signing_key,
            SIGNING_KEY_TYPE_DSA_SHA1,
            CRYPTO_KEY_TYPE_ELGAMAL,
        )
    }

    /// Creates an Ed25519 and X25519 identity of the kind modern I2P uses.
    ///
    /// The `crypto_key` is the 32-byte X25519 public key used for
    /// ECIES-X25519, and the `signing_key` is the 32-byte Ed25519 public key
    /// used for EdDSA-SHA512-Ed25519. Both keys are padded to their respective
    /// field sizes of 256 and 128 bytes with deterministic padding, following
    /// the I2P convention.
    pub fn new_ed25519_x25519(crypto_key: &[u8; 32], signing_key: &[u8; 32]) -> Self {
        Self::new_x25519_keyed(
            crypto_key,
            signing_key,
            SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519,
            CRYPTO_KEY_TYPE_ECIES_X25519_AEAD,
        )
    }

    /// Builds the router's `IdentityEx` from [`i2p_crypto::keys::RouterKeys`],
    /// applying Proposal 161 compressible padding when `keys.identity_padding`
    /// is present, as it is for every newly generated router, while preserving
    /// the legacy deterministic layout for key files persisted before
    /// Proposal 161.
    ///
    /// The result always satisfies `*IdentityEx::from_router_keys(&keys).ident_hash() == keys.ident_hash()`.
    pub fn from_router_keys(keys: &i2p_crypto::keys::RouterKeys) -> Self {
        let (crypto_key, signing_key) = keys.router_identity();
        match &keys.identity_padding {
            Some(pad) => Self::new_ed25519_x25519_p161(&crypto_key, &signing_key, pad),
            None => Self::new_ed25519_x25519(&crypto_key, &signing_key),
        }
    }

    /// Creates an Ed25519 and X25519 router identity with Proposal 161
    /// compressible padding: the random 32-byte `padding` block is repeated
    /// ten times, seven of them filling the 224 unused bytes of the
    /// encryption-key field and three filling the 96 unused signing-key bytes.
    pub fn new_ed25519_x25519_p161(
        crypto_key: &[u8; 32],
        signing_key: &[u8; 32],
        padding: &[u8; 32],
    ) -> Self {
        Self::new_x25519_keyed_with_padding(
            crypto_key,
            signing_key,
            SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519,
            CRYPTO_KEY_TYPE_ECIES_X25519_AEAD,
            Some(padding),
        )
    }

    /// Creates an Ed25519 and X25519 identity with an explicit crypto key
    /// type, used to advertise hybrid ML-KEM ratchet support through types 5,
    /// 6 and 7 while the identity key itself remains the 32-byte X25519 key:
    /// the published hybrid key type carries a 32-byte public key, and the
    /// ML-KEM part of the handshake is ephemeral for each New Session.
    pub fn new_ed25519_x25519_typed(
        crypto_type: u16,
        crypto_key: &[u8; 32],
        signing_key: &[u8; 32],
    ) -> Self {
        Self::new_x25519_keyed(
            crypto_key,
            signing_key,
            SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519,
            crypto_type,
        )
    }

    /// Creates a destination-style Ed25519 identity with a **legacy ElGamal key
    /// certificate** of crypto type 0 and Proposal 161 compressible padding:
    /// the random 32-byte `padding` block is repeated eleven times, eight times
    /// across all 256 bytes of the unused encryption field and three times
    /// across the 96 bytes of signing-key padding.
    pub fn new_ed25519_elgamal_p161(signing_key: &[u8; 32], padding: &[u8; 32]) -> Self {
        let mut public_key = [0u8; 256];
        for chunk in public_key.as_chunks_mut::<32>().0 {
            chunk.copy_from_slice(padding);
        }
        let mut signing_key_padded = [0u8; 128];
        for i in 0..3 {
            signing_key_padded[32 * i..32 * (i + 1)].copy_from_slice(padding);
        }
        signing_key_padded[96..128].copy_from_slice(signing_key);
        Self::new(
            &public_key,
            &signing_key_padded,
            SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519,
            CRYPTO_KEY_TYPE_ELGAMAL,
        )
    }

    /// The legacy destination-style Ed25519 identity of the era before
    /// Proposal 161, with an ElGamal key certificate of crypto type 0, with
    /// `filler` repeated in the 256-byte encryption field and
    /// `[1,0..0],[2,0..0],[3,0..0]` in the signing-key padding. It is kept
    /// only for loading destination key files persisted before Proposal 161
    /// without changing their `.b32.i2p` address; new destinations use
    /// [`Self::new_ed25519_elgamal_p161`].
    ///
    /// Any other key certificate on a *destination* is refused by the reference
    /// behaviour, which accepts only the legacy ElGamal encryption type and
    /// answers with a send failure for unsupported encryption, cause 17; a
    /// Proposal 145 native certificate on a destination therefore breaks
    /// interoperability, for the reference implementation may validate our New
    /// Session but still cannot send the reply.
    pub fn new_ed25519_elgamal_filler(signing_key: &[u8; 32], filler: &[u8; 32]) -> Self {
        // The 256-byte encryption field holds the filler block repeated, in the
        // manner of the reference padding convention; this field is never used
        // for real cryptography.
        let mut public_key = [0u8; 256];
        for chunk in public_key.as_chunks_mut::<32>().0 {
            chunk.copy_from_slice(filler);
        }
        // The 128-byte signing field holds the 32-byte Ed25519 key right-aligned,
        // preceded by the block padding used by [`Self::new_x25519_keyed`].
        let mut signing_key_padded = [0u8; 128];
        let padding = 128 - 32; // The padding occupies 96 bytes before the key.
        for i in 0..3 {
            let mut block = [0u8; 32];
            block[0] = (i + 1) as u8;
            signing_key_padded[32 * i..32 * (i + 1)].copy_from_slice(&block);
        }
        signing_key_padded[padding..128].copy_from_slice(signing_key);
        Self::new(
            &public_key,
            &signing_key_padded,
            SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519,
            CRYPTO_KEY_TYPE_ELGAMAL,
        )
    }

    /// Creates a RedDSA-SHA512-Ed25519 and X25519 identity, the blinded
    /// counterpart of [`Self::new_ed25519_x25519`], used inside encrypted
    /// lease sets, where the inner lease set is signed by the blinded key.
    pub fn new_reddsa_x25519(crypto_key: &[u8; 32], signing_key: &[u8; 32]) -> Self {
        Self::new_x25519_keyed(
            crypto_key,
            signing_key,
            SIGNING_KEY_TYPE_REDDSA_SHA512_ED25519,
            CRYPTO_KEY_TYPE_ECIES_X25519_AEAD,
        )
    }

    fn new_x25519_keyed(
        crypto_key: &[u8; 32],
        signing_key: &[u8; 32],
        sig_type: u16,
        crypto_type: u16,
    ) -> Self {
        Self::new_x25519_keyed_with_padding(crypto_key, signing_key, sig_type, crypto_type, None)
    }

    fn new_x25519_keyed_with_padding(
        crypto_key: &[u8; 32],
        signing_key: &[u8; 32],
        sig_type: u16,
        crypto_type: u16,
        p161_padding: Option<&[u8; 32]>,
    ) -> Self {
        // The 32-byte X25519 key is padded to 256 bytes: the first 32 bytes
        // hold the actual key and the remaining 224 bytes are padding.
        let mut public_key = [0u8; 256];
        public_key[..32].copy_from_slice(crypto_key);
        // The 32-byte signing key is padded to 128 bytes and placed right-aligned.
        let mut signing_key_padded = [0u8; 128];
        let padding = 128 - 32; // The 96-byte padding precedes the right-aligned signing key.
        if let Some(pad) = p161_padding {
            for i in 1..8 {
                public_key[32 * i..32 * (i + 1)].copy_from_slice(pad);
            }
            for i in 0..3 {
                signing_key_padded[32 * i..32 * (i + 1)].copy_from_slice(pad);
            }
        } else {
            // The legacy deterministic padding is used for keys persisted before
            // Proposal 161 and for synthetic fixtures.
            for i in 1..8 {
                let mut block = [0u8; 32];
                block[0] = i as u8;
                public_key[32 * i..32 * (i + 1)].copy_from_slice(&block);
            }
            for i in 0..3 {
                let mut block = [0u8; 32];
                block[0] = (i + 1) as u8;
                signing_key_padded[32 * i..32 * (i + 1)].copy_from_slice(&block);
            }
        }
        signing_key_padded[padding..128].copy_from_slice(signing_key);

        Self::new(
            &public_key,
            &signing_key_padded,
            sig_type,
            crypto_type,
        )
    }

    /// Serializes the identity to bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let full_len = self.full_len();
        let mut buf = vec![0u8; full_len];
        buf[..STANDARD_IDENTITY_SIZE].copy_from_slice(&self.standard.to_bytes());
        if !self.extended_data.is_empty() {
            buf[STANDARD_IDENTITY_SIZE..].copy_from_slice(&self.extended_data);
        }
        buf
    }

    /// Returns the full length of this identity in bytes.
    pub fn full_len(&self) -> usize {
        STANDARD_IDENTITY_SIZE + self.extended_data.len()
    }

    /// Returns the 32-byte identity hash, the SHA-256 digest of the full
    /// identity.
    ///
    /// This is the **RouterHash**, the primary key by which this router is
    /// identified in the network database and in I2NP messages.
    pub fn ident_hash(&self) -> &[u8; 32] {
        &self.ident_hash
    }
    /// Returns the signing key type.
    pub fn signing_key_type(&self) -> u16 {
        if self.standard.cert_type() == CERTIFICATE_TYPE_KEY && self.extended_data.len() >= 2 {
            u16::from_be_bytes([self.extended_data[0], self.extended_data[1]])
        } else {
            SIGNING_KEY_TYPE_DSA_SHA1
        }
    }

    /// Returns the crypto key type.
    pub fn crypto_key_type(&self) -> u16 {
        if self.standard.cert_type() == CERTIFICATE_TYPE_KEY && self.extended_data.len() >= 4 {
            u16::from_be_bytes([self.extended_data[2], self.extended_data[3]])
        } else {
            CRYPTO_KEY_TYPE_ELGAMAL
        }
    }

    /// Returns the full 256-byte encryption public key buffer.
    ///
    /// For short keys such as the 32-byte X25519 key, the actual key lies in
    /// the first 32 bytes and the rest is padding; [`Self::crypto_key`] returns
    /// only the meaningful bytes.
    pub fn encryption_public_key(&self) -> &[u8; 256] {
        &self.standard.public_key
    }

    /// Returns the actual crypto public key, extracted from its padding.
    ///
    /// The number of meaningful bytes of the encryption key depends on the
    /// crypto key type: ElGamal keys occupy 256 bytes, ECIES-X25519 keys 32
    /// bytes, ECIES-P256 keys 64 bytes, and the MLKEM variants vary in
    /// length.
    pub fn crypto_key(&self) -> &[u8] {
        let key_len = self.crypto_key_len();
        &self.standard.public_key[..key_len]
    }

    /// Returns the length of the crypto public key for this key type.
    pub fn crypto_key_len(&self) -> usize {
        match self.crypto_key_type() {
            CRYPTO_KEY_TYPE_ELGAMAL => 256,
            CRYPTO_KEY_TYPE_ECIES_P256 => 64,
            CRYPTO_KEY_TYPE_ECIES_X25519_AEAD => 32,
            // The hybrid types keep the plain 32-byte X25519 destination key:
            // the published hybrid key type has a public key length of 32,
            // because the ML-KEM encapsulation key is ephemeral for each
            // handshake, the hybrid type being numbered 100006 in the
            // reference enumeration.
            CRYPTO_KEY_TYPE_ECIES_MLKEM512_X25519_AEAD
            | CRYPTO_KEY_TYPE_ECIES_MLKEM768_X25519_AEAD
            | CRYPTO_KEY_TYPE_ECIES_MLKEM1024_X25519_AEAD => 32,
            _ => 256,
        }
    }

    /// The first 32 bytes of the encryption public key, which is the X25519
    /// key for ECIES routers.
    ///
    /// **This is not an identity.** Nothing in the signature of the identity
    /// covers ownership of this key, so it must never be used to address a
    /// peer, a session, a profile or a network database entry; that is what
    /// [`Self::ident_hash`] is for. Its only legitimate uses are
    /// cryptographic: the ECIES router garlic and the tunnel-build records
    /// encrypt **to** this key.
    pub fn public_key(&self) -> &[u8; 32] {
        let pk = self.encryption_public_key();
        pk[..32].try_into().unwrap()
    }

    /// Returns the 128-byte signing public key buffer. For key types other
    /// than DSA, the actual key is right-aligned within that 128-byte field.
    pub fn signing_public_key(&self) -> &[u8; 128] {
        &self.standard.signing_key
    }

    /// Returns the actual signing public key, right-aligned in the 128-byte
    /// field. The result is empty for key types whose key exceeds the field,
    /// such as P-521 with 132 bytes or RSA with 256, 384 or 512 bytes, so that
    /// callers fail closed rather than read a truncated key.
    pub fn signing_public_key_raw(&self) -> &[u8] {
        let key_len = self.signing_public_key_len();
        if key_len > 128 {
            return &[];
        }
        let start = 128 - key_len;
        &self.standard.signing_key[start..128]
    }

    /// Returns the length of the signing public key for this key type; for
    /// ECDSA, RSA and GOST the signature length equals the key length.
    pub fn signing_public_key_len(&self) -> usize {
        match self.signing_key_type() {
            SIGNING_KEY_TYPE_DSA_SHA1 => 128,
            SIGNING_KEY_TYPE_ECDSA_SHA256_P256 => 64,
            SIGNING_KEY_TYPE_ECDSA_SHA384_P384 => 96,
            // P-521 with 132 bytes and RSA with 256, 384 or 512 bytes exceed
            // the 128-byte standard field, and no raw key can be extracted for
            // them; the table once reported 128 for all of these, which would
            // have hidden the overflow.
            SIGNING_KEY_TYPE_ECDSA_SHA512_P521 => 132,
            SIGNING_KEY_TYPE_RSA_SHA256_2048 => 256,
            SIGNING_KEY_TYPE_RSA_SHA384_3072 => 384,
            SIGNING_KEY_TYPE_RSA_SHA512_4096 => 512,
            SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519
            | SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519PH
            | SIGNING_KEY_TYPE_REDDSA_SHA512_ED25519 => 32,
            SIGNING_KEY_TYPE_GOSTR3410_256 => 64,
            SIGNING_KEY_TYPE_GOSTR3410_512 => 128,
            _ => 128,
        }
    }

    /// Returns the signature length for this key type, which equals the key
    /// length for ECDSA, RSA and GOST.
    pub fn signature_len(&self) -> usize {
        match self.signing_key_type() {
            SIGNING_KEY_TYPE_DSA_SHA1 => 40,
            SIGNING_KEY_TYPE_ECDSA_SHA256_P256 => 64,
            SIGNING_KEY_TYPE_ECDSA_SHA384_P384 => 96,
            SIGNING_KEY_TYPE_ECDSA_SHA512_P521 => 132,
            SIGNING_KEY_TYPE_RSA_SHA256_2048 => 256,
            SIGNING_KEY_TYPE_RSA_SHA384_3072 => 384,
            SIGNING_KEY_TYPE_RSA_SHA512_4096 => 512,
            SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519
            | SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519PH
            | SIGNING_KEY_TYPE_REDDSA_SHA512_ED25519 => 64,
            SIGNING_KEY_TYPE_GOSTR3410_256 => 64,
            SIGNING_KEY_TYPE_GOSTR3410_512 => 128,
            _ => 40,
        }
    }

    /// Verifies a signature made by this identity over `data`, dispatching on
    /// the signature type as RouterInfo, LeaseSet1 and the offline sections of
    /// lease sets all require.
    ///
    /// **Fails CLOSED**: unsupported signature types, among them RSA, GOST,
    /// Ed25519ph, P-521 and unknown values, return `false` with a warning
    /// instead of being accepted, because no verifier is created for them.
    pub fn verify(&self, data: &[u8], signature: &[u8]) -> bool {
        match self.signing_key_type() {
            SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519 | SIGNING_KEY_TYPE_REDDSA_SHA512_ED25519 => {
                use ed25519_dalek::Verifier;
                let Ok(bytes) = <[u8; 32]>::try_from(self.signing_public_key_raw()) else {
                    return false;
                };
                let Ok(key) = ed25519_dalek::VerifyingKey::from_bytes(&bytes) else {
                    return false;
                };
                let Ok(sig) = <[u8; 64]>::try_from(signature) else {
                    return false;
                };
                key.verify(data, &ed25519_dalek::Signature::from_bytes(&sig))
                    .is_ok()
            }
            SIGNING_KEY_TYPE_DSA_SHA1 => {
                let Some(key) =
                    i2p_crypto::DsaPublicKey::from_i2p_signing_key(self.signing_public_key_raw())
                else {
                    return false;
                };
                let Ok(sig) = <&[u8; 40]>::try_from(signature) else {
                    return false;
                };
                key.verify(data, sig)
            }
            SIGNING_KEY_TYPE_ECDSA_SHA256_P256 => {
                i2p_crypto::ecdsa::verify_p256(self.signing_public_key_raw(), data, signature)
            }
            SIGNING_KEY_TYPE_ECDSA_SHA384_P384 => {
                i2p_crypto::ecdsa::verify_p384(self.signing_public_key_raw(), data, signature)
            }
            other => {
                // The check fails closed for RSA types 4, 5 and 6, for which no
                // verifier exists here, for GOST types 9 and 10, for Ed25519ph
                // type 8, for P-521 and for unknown types.
                tracing::warn!(
                    sig_type = other,
                    "signature type unsupported; rejecting (fail-closed)"
                );
                false
            }
        }
    }

    /// Returns the certificate type.
    pub fn cert_type(&self) -> u8 {
        self.standard.cert_type()
    }

    /// Returns the certificate data, which occupies three bytes.
    pub fn certificate(&self) -> &[u8; 3] {
        &self.standard.certificate
    }

    /// Returns a reference to the underlying standard identity.
    pub fn standard(&self) -> &StandardIdentity {
        &self.standard
    }

    /// Returns the Base64 representation of the identity hash, the RouterHash.
    ///
    /// The I2P Base64 alphabet (`A-Za-z0-9-~`) is used, with `=` padding.
    pub fn ident_hash_base64(&self) -> String {
        crate::i2p_base64::encode(self.ident_hash)
    }
}

impl serde::Serialize for IdentityEx {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use hex::ToHex;
        serializer.serialize_str(&self.to_bytes().encode_hex::<String>())
    }
}

impl<'de> serde::Deserialize<'de> for IdentityEx {
    fn deserialize<D: serde::Deserializer<'de>>(destination: D) -> Result<Self, D::Error> {
        use hex::FromHex;
        let s = String::deserialize(destination)?;
        let bytes = Vec::from_hex(&s).map_err(serde::de::Error::custom)?;
        IdentityEx::from_bytes(&bytes)
            .ok_or_else(|| serde::de::Error::custom("invalid IdentityEx bytes"))
    }
}

impl PartialEq for IdentityEx {
    fn eq(&self, other: &Self) -> bool {
        self.ident_hash == other.ident_hash
    }
}

impl Eq for IdentityEx {}

#[cfg(test)]
mod tests;
