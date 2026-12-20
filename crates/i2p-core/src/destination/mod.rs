//! Local destination keys and the building of lease sets.
//!
//! A destination is an [`IdentityEx`] that carries an ECIES-X25519 encryption
//! key and an Ed25519 signing key; the SHA-256 hash of its encoded identity is
//! the address by which other peers know it ([`LocalDestination::ident_hash`]).
//! Its public half is published in a signed [`crate::ls2::LeaseSet2`] through
//! the network database.

use anyhow::{anyhow, Context, Result};
use ed25519_dalek::SigningKey;
use std::path::Path;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

use crate::identity::{IdentityEx, CRYPTO_KEY_TYPE_ECIES_X25519_AEAD};
use crate::ls2::{build_signed_ls2, Lease2};

/// The crypto type assumed for key files that record none, as files written
/// before post-quantum key types were introduced do not.
fn default_crypto_type() -> u16 {
    CRYPTO_KEY_TYPE_ECIES_X25519_AEAD
}

/// A destination held locally, consisting of a signing key, an encryption key
/// and the public identity derived from them.
pub struct LocalDestination {
    /// The Ed25519 signing key used for lease set signatures.
    pub signing_key: SigningKey,
    /// The X25519 encryption key used for ECIES ratchet sessions.
    pub encryption_secret: StaticSecret,
    /// The public identity as peers see it. Its certificate keeps the legacy
    /// ElGamal filler for destinations, as the reference scheme prescribes,
    /// while the encryption key type travels in [`Self::crypto_type`] and in
    /// the LS2 sections.
    pub identity: IdentityEx,
    /// The advertised encryption key type for the LS2 encryption-key sections,
    /// where 4 stands for ECIES-X25519, 5, 6 and 7 for the ML-KEM-512, 768 and
    /// 1024 hybrids, and 0 for the legacy form that emits no sections.
    pub crypto_type: u16,
    /// The random 32-byte compressible padding block of Proposal 161, repeated
    /// eleven times across the destination identity; `None` for key files
    /// written before Proposal 161, or for external and imported identities
    /// that lack a uniform 32-byte repeat.
    pub padding: Option<[u8; 32]>,
}

impl LocalDestination {
    /// Generates fresh keys of the plain ECIES-X25519 crypto type 4, padded
    /// with Proposal 161 compressible random padding.
    pub fn generate() -> Self {
        Self::generate_with_crypto_type(CRYPTO_KEY_TYPE_ECIES_X25519_AEAD)
    }

    /// Generates fresh keys that publish the given crypto key type, where 4
    /// stands for ECIES-X25519 and 5, 6 and 7 for the ECIES-X25519 with
    /// ML-KEM-512, 768 or 1024 hybrid ratchet of Proposal 169, all padded with
    /// Proposal 161 compressible random padding.
    pub fn generate_with_crypto_type(crypto_type: u16) -> Self {
        use rand::TryRng;
        let mut seed = [0u8; 32];
        rand::rngs::SysRng
            .try_fill_bytes(&mut seed)
            .expect("OS CSPRNG");
        let signing_key = SigningKey::from_bytes(&seed);
        let encryption_secret = StaticSecret::random();
        let mut padding = [0u8; 32];
        rand::rngs::SysRng
            .try_fill_bytes(&mut padding)
            .expect("OS CSPRNG");
        Self::from_keys_with_padding(signing_key, encryption_secret, crypto_type, Some(padding))
    }

    /// Builds a destination from existing secret keys of 32 bytes each under crypto type 4.
    pub fn from_secrets(signing: [u8; 32], encryption: [u8; 32]) -> Self {
        Self::from_secrets_with_crypto_type(signing, encryption, CRYPTO_KEY_TYPE_ECIES_X25519_AEAD)
    }

    /// Builds a destination from existing secret keys with an explicit crypto key type.
    pub fn from_secrets_with_crypto_type(
        signing: [u8; 32],
        encryption: [u8; 32],
        crypto_type: u16,
    ) -> Self {
        Self::from_keys_with_crypto_type(
            SigningKey::from_bytes(&signing),
            StaticSecret::from(encryption),
            crypto_type,
        )
    }

    pub fn from_keys(signing_key: SigningKey, encryption_secret: StaticSecret) -> Self {
        Self::from_keys_with_crypto_type(
            signing_key,
            encryption_secret,
            CRYPTO_KEY_TYPE_ECIES_X25519_AEAD,
        )
    }

    pub fn from_keys_with_crypto_type(
        signing_key: SigningKey,
        encryption_secret: StaticSecret,
        crypto_type: u16,
    ) -> Self {
        Self::from_keys_with_padding(signing_key, encryption_secret, crypto_type, None)
    }

    /// Builds a destination from the given keys with an optional 32-byte Proposal 161 padding block.
    pub fn from_keys_with_padding(
        signing_key: SigningKey,
        encryption_secret: StaticSecret,
        crypto_type: u16,
        padding: Option<[u8; 32]>,
    ) -> Self {
        let sig_pub = signing_key.verifying_key().to_bytes();
        // Destination identities keep the legacy ElGamal key certificate of
        // type 0, while the advertised crypto type travels in the LS2 sections;
        // a Proposal 145 native certificate on a destination causes the
        // reference behaviour to reject replies with cause 17.
        let identity = match &padding {
            Some(pad) => IdentityEx::new_ed25519_elgamal_p161(&sig_pub, pad),
            None => {
                let encryption_public = X25519PublicKey::from(&encryption_secret).to_bytes();
                IdentityEx::new_ed25519_elgamal_filler(&sig_pub, &encryption_public)
            }
        };
        Self {
            signing_key,
            encryption_secret,
            identity,
            crypto_type,
            padding,
        }
    }

    /// Rebuilds a local destination around an external identity whose signing
    /// key is not in our possession, as when I2CP hosts a client identity: the
    /// identity is taken as given, and the signing key is a zeroed placeholder
    /// that must never be used. Callers must never run any signing path, such
    /// as `build_ls2` or lease set publication, for such a destination, for
    /// the owner signs its own lease sets and uploads them already signed; in
    /// the reference behaviour the client identity is kept while only the
    /// encryption key arrives through the I2CP control connection.
    pub fn from_identity_external(identity: IdentityEx, encryption_secret: StaticSecret) -> Self {
        let crypto_type = identity.crypto_key_type();
        Self {
            signing_key: SigningKey::from_bytes(&[0u8; 32]),
            encryption_secret,
            identity,
            crypto_type,
            padding: None,
        }
    }

    /// Persists the secret keys to a JSON key file holding the `version`, both
    /// private keys in hexadecimal and the optional Proposal 161 padding block;
    /// loading that same file preserves the exact destination address.
    pub fn save(&self, path: &Path) -> Result<()> {
        #[derive(serde::Serialize, serde::Deserialize)]
        struct KeyFile {
            version: u8,
            signing_private: String,
            encryption_private: String,
            crypto_type: u16,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            padding: Option<String>,
        }
        let file = KeyFile {
            version: 1,
            signing_private: hex::encode(self.signing_key.to_bytes()),
            encryption_private: hex::encode(self.encryption_secret.to_bytes()),
            crypto_type: self.crypto_type,
            padding: self.padding.map(hex::encode),
        };
        let json = serde_json::to_vec_pretty(&file)?;
        // The key file is given owner-only permissions of 0600 and written to
        // a temporary file that is renamed into place.
        i2p_crypto::secure_file::write_secret(path, &json)
            .with_context(|| format!("writing destination key file {}", path.display()))?;
        Ok(())
    }

    /// The private keys blob, laid out as
    /// `[IdentityEx][encryption private :32][signing private :32]`.
    ///
    /// Encoded with Base64, this is the value carried by the SAM
    /// `DESTINATION=` and `PRIV=` parameters and persisted by clients as their
    /// private key file between sessions.
    pub fn private_keys_blob(&self) -> Vec<u8> {
        let mut out = self.identity.to_bytes();
        out.extend_from_slice(&self.encryption_secret.to_bytes());
        out.extend_from_slice(&self.signing_key.to_bytes());
        out
    }

    /// Parses a private keys blob (see [`Self::private_keys_blob`]).
    ///
    /// Any Ed25519 destination identity is accepted, including one with
    /// Proposal 161 random compressible padding or one produced by another
    /// implementation: the signing private key is checked against the signing
    /// public key of the identity, the encryption key is checked as well when
    /// the key certificate is not ElGamal, and the exact identity bytes and
    /// hash from the blob are preserved.
    pub fn from_private_keys_blob(data: &[u8]) -> Result<Self> {
        let identity = IdentityEx::from_bytes(data)
            .ok_or_else(|| anyhow!("bad identity in private keys blob"))?;
        let off = identity.full_len();
        if data.len() < off + 64 {
            return Err(anyhow!("private keys blob too short"));
        }
        let enc: [u8; 32] = data[off..off + 32].try_into().unwrap();
        let sig: [u8; 32] = data[off + 32..off + 64].try_into().unwrap();
        let signing_key = SigningKey::from_bytes(&sig);
        let encryption_secret = StaticSecret::from(enc);
        if identity.signing_public_key_raw() != signing_key.verifying_key().to_bytes() {
            return Err(anyhow!("private keys do not match the identity"));
        }
        // The identity in a blob written here carries the filler certificate
        // of crypto type 0, and since the blob does not carry the advertised
        // type of the LS2 sections, a filler identity defaults back to plain
        // ECIES-X25519. An identity that already names a type, as produced by
        // other tools, is verified against the encryption key.
        let advertised = match identity.crypto_key_type() {
            0 => CRYPTO_KEY_TYPE_ECIES_X25519_AEAD,
            t => {
                let enc_pub = X25519PublicKey::from(&encryption_secret).to_bytes();
                if identity.crypto_key() != enc_pub {
                    return Err(anyhow!("encryption private key does not match the identity"));
                }
                t
            }
        };
        // The identity is examined for the uniform 32-byte padding block of
        // Proposal 161.
        let candidate_pad: [u8; 32] = identity.encryption_public_key()[..32]
            .try_into()
            .expect("32 bytes");
        let is_p161 = identity.crypto_key_type() == 0
            && identity
                .encryption_public_key()
                .as_chunks::<32>()
                .0
                .iter()
                .all(|c| c == &candidate_pad)
            && identity.signing_public_key()[..96]
                .as_chunks::<32>()
                .0
                .iter()
                .all(|c| c == &candidate_pad);
        Ok(Self {
            signing_key,
            encryption_secret,
            identity,
            crypto_type: advertised,
            padding: is_p161.then_some(candidate_pad),
        })
    }

    /// Loads the secret keys from a JSON key file written by [`Self::save`].
    pub fn load(path: &Path) -> Result<Self> {
        #[derive(serde::Serialize, serde::Deserialize)]
        struct KeyFile {
            version: u8,
            signing_private: String,
            encryption_private: String,
            #[serde(default = "default_crypto_type")]
            crypto_type: u16,
            #[serde(default)]
            padding: Option<String>,
        }
        let data = std::fs::read(path)
            .with_context(|| format!("reading destination key file {}", path.display()))?;
        let file: KeyFile = serde_json::from_slice(&data)
            .with_context(|| format!("parsing destination key file {}", path.display()))?;
        if file.version != 1 {
            return Err(anyhow!("unsupported destination key file version {}", file.version));
        }
        let signing: [u8; 32] = hex::decode(&file.signing_private)
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or_else(|| anyhow!("bad signing key in destination key file"))?;
        let encryption: [u8; 32] = hex::decode(&file.encryption_private)
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or_else(|| anyhow!("bad encryption key in destination key file"))?;
        let padding = match file.padding {
            Some(ref p) => {
                let bytes: [u8; 32] = hex::decode(p)
                    .ok()
                    .and_then(|v| v.try_into().ok())
                    .ok_or_else(|| anyhow!("bad padding in destination key file"))?;
                Some(bytes)
            }
            None => None,
        };
        Ok(Self::from_keys_with_padding(
            SigningKey::from_bytes(&signing),
            StaticSecret::from(encryption),
            file.crypto_type,
            padding,
        ))
    }

    /// Loads an existing key file, or generates and persists a fresh identity
    /// when none exists, returning the destination and whether it was created.
    pub fn load_or_generate(path: &Path) -> Result<(Self, bool)> {
        Self::load_or_generate_with_crypto_type(path, CRYPTO_KEY_TYPE_ECIES_X25519_AEAD)
    }

    /// Acts like [`Self::load_or_generate`], except that a newly generated
    /// identity, and the key file written for it, publishes `crypto_type`. An
    /// existing key file is loaded as it stands, because its recorded crypto
    /// type takes precedence: changing that type would change the destination
    /// address.
    pub fn load_or_generate_with_crypto_type(
        path: &Path,
        crypto_type: u16,
    ) -> Result<(Self, bool)> {
        if path.exists() {
            Ok((Self::load(path)?, false))
        } else {
            let dest = Self::generate_with_crypto_type(crypto_type);
            dest.save(path)?;
            Ok((dest, true))
        }
    }

    /// The destination hash, which is the address itself: the SHA-256 digest of the encoded identity.
    pub fn ident_hash(&self) -> &[u8; 32] {
        self.identity.ident_hash()
    }

    /// The X25519 public key used for ECIES ratchet sessions.
    pub fn encryption_public(&self) -> [u8; 32] {
        X25519PublicKey::from(&self.encryption_secret).to_bytes()
    }

    /// The encoded destination bytes in the form in which they appear in lease sets.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.identity.to_bytes()
    }

    /// Builds and signs an LS2 for this destination.
    ///
    /// `published_secs` is the current time in seconds, and `expires_secs` is
    /// the lifetime relative to it, which is ten minutes under the published
    /// lease set expiration interval.
    pub fn build_ls2(
        &self,
        leases: &[Lease2],
        published_secs: u32,
        expires_secs: u16,
    ) -> Result<Vec<u8>> {
        self.build_ls2_with_options(leases, published_secs, expires_secs, &[])
    }

    /// Builds and signs an LS2 carrying the Proposal 167 `properties` options,
    /// sorted canonically by key so that the signature remains invariant.
    pub fn build_ls2_with_options(
        &self,
        leases: &[Lease2],
        published_secs: u32,
        expires_secs: u16,
        options: &[(String, String)],
    ) -> Result<Vec<u8>> {
        let properties = if options.is_empty() {
            Vec::new()
        } else {
            crate::service_record::encode_ls2_properties(options)?
        };
        // The identity certificate is the legacy filler of crypto type 0, while
        // the real encryption key is written explicitly into the LS2 sections.
        let sections: Vec<(u16, Vec<u8>)> = if self.crypto_type == 0 {
            Vec::new()
        } else {
            vec![(self.crypto_type, self.encryption_public().to_vec())]
        };
        build_signed_ls2(
            &self.identity,
            &self.signing_key,
            published_secs,
            expires_secs,
            leases,
            &properties,
            &sections,
        )
    }
}

/// The ECIES encryption key of a remote destination, present when the
/// destination uses one of the X25519-based crypto types, namely 4 for
/// ECIES-X25519-AEAD and the range 5 through 7 for the ML-KEM hybrids whose
/// X25519 part comes first; `None` for ElGamal and older destinations.
pub fn ecies_encryption_key(identity: &IdentityEx) -> Option<[u8; 32]> {
    match identity.crypto_key_type() {
        CRYPTO_KEY_TYPE_ECIES_X25519_AEAD
        | crate::identity::CRYPTO_KEY_TYPE_ECIES_MLKEM512_X25519_AEAD
        | crate::identity::CRYPTO_KEY_TYPE_ECIES_MLKEM768_X25519_AEAD
        | crate::identity::CRYPTO_KEY_TYPE_ECIES_MLKEM1024_X25519_AEAD => {
            let key = identity.crypto_key();
            (key.len() >= 32).then(|| key[..32].try_into().expect("32 bytes"))
        }
        _ => None,
    }
}

/// Reports whether the destination advertises a hybrid ML-KEM ratchet crypto
/// type, which Proposal 169 assigns the values 5 through 7. New ratchet
/// sessions towards such a peer use the `IKhfselg2` handshake with an
/// ephemeral ML-KEM-768 key.
pub fn is_hybrid_encryption_key(identity: &IdentityEx) -> bool {
    matches!(
        identity.crypto_key_type(),
        crate::identity::CRYPTO_KEY_TYPE_ECIES_MLKEM512_X25519_AEAD
            | crate::identity::CRYPTO_KEY_TYPE_ECIES_MLKEM768_X25519_AEAD
            | crate::identity::CRYPTO_KEY_TYPE_ECIES_MLKEM1024_X25519_AEAD
    )
}

#[cfg(test)]
mod tests;
