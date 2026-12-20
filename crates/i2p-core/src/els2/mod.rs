//! Encrypted LeaseSet2 (ELS2, network database store type 5).
//!
//! An ELS2 hides a real inner lease set behind two ChaCha20 layers keyed by the
//! blinded key of the destination for the publication date, with optional
//! per-client authorization:
//!
//! ```text
//! [blinded sig type:2 BE][blinded public key:32]
//! [published:4 BE][expires:2 BE][flags:2 BE][offline section?]
//! [outer ciphertext length:2 BE][outer ciphertext]
//! [signature:64]                 <- by the blinded (or transient) key
//!
//! outer ciphertext = [outer salt:32][ChaCha20(outer plaintext)]
//!   keys = HKDF(outer salt, subcredential || published, "ELS2_L1K", 44)
//! outer plaintext  = [flags:1][auth data?][inner salt:32][ChaCha20(inner plaintext)]
//!   keys = HKDF(inner salt, [auth cookie:32 ||] subcredential || published,
//!               "ELS2_L2K", 44)
//! inner plaintext  = [store type:1][inner lease set (fields + signature)]
//! ```
//!
//! The inner lease set is the **real** lease set of the destination, carrying
//! its real identity and signed with its real signing key, and only the outer
//! ELS2 layer is signed by the blinded key. The [`BlindedPublicKey`]
//! (`crate::blinding`) supplies the subcredential and lets the reader check
//! that the leaf belongs to the requested `b33` address. Client authorization
//! is either "DH", in which the publisher encrypts a shared authorization
//! cookie to each authorized X25519 client key under the `ELS2_XCA` expansion,
//! or "PSK", which uses an authorized pre-shared key under the `ELS2PSKA`
//! expansion.

use anyhow::{anyhow, Result};
use ed25519_dalek::{Signature as Ed25519Signature, SigningKey, Verifier};
use rand::TryRng;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

use crate::blinding::{date_string, reddsa_sign, BlindedPublicKey};
use crate::identity::{IdentityEx, SIGNING_KEY_TYPE_REDDSA_SHA512_ED25519};
use crate::ls2::{
    build_signed_ls2_with_flags, build_signed_meta_ls2_with_flags, take, take_u16, take_u32,
    verifying_key_for, Lease2, LeaseSet2, MetaLease2, MetaLeaseSet2, OfflineKeys,
    LS2_FLAG_OFFLINE_KEYS, LS2_FLAG_PUBLISHED_ENCRYPTED, NETDB_STORE_TYPE_META_LEASESET2,
    NETDB_STORE_TYPE_STANDARD_LEASESET2,
};

/// The network database store type of an encrypted LeaseSet2.
pub const NETDB_STORE_TYPE_ENCRYPTED_LEASESET2: u8 = 5;
/// The outer-plaintext flag announcing that client authorization data is present.
pub const ELS2_AUTH_FLAG: u8 = 0x01;
/// The outer-plaintext flag announcing pre-shared-key authorization, which occupies bit 1.
pub const ELS2_AUTH_TYPE_PSK: u8 = 0x02;
/// The kinds of inner lease set that an ELS2 may carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InnerKind {
    /// A standard lease set, whose store type is 3.
    Standard,
    /// A meta lease set, whose store type is 7.
    Meta,
}

impl InnerKind {
    fn store_type(self) -> u8 {
        match self {
            InnerKind::Standard => NETDB_STORE_TYPE_STANDARD_LEASESET2,
            InnerKind::Meta => NETDB_STORE_TYPE_META_LEASESET2,
        }
    }
}

/// An encrypted lease set, either parsed from the wire or in the course of being built.
#[derive(Debug, Clone)]
pub struct EncryptedLeaseSet2 {
    /// The signing key type of the blinded key, which is 11 for RedDSA.
    pub blinded_sig_type: u16,
    /// The blinded public key belonging to the publication date.
    pub blinded_key: Vec<u8>,
    /// The publication time, in seconds since the Unix epoch.
    pub published_secs: u32,
    /// The lifetime in seconds measured from `published_secs` until expiration.
    pub expires_secs: u16,
    /// The lease set flags, among them offline keys and the unpublished marker.
    pub flags: u16,
    /// The offline, transient signing key section, present when its flag is set.
    pub offline: Option<OfflineKeys>,
    /// The outer ciphertext, laid out as `[outer salt][ChaCha20(...)]`.
    pub outer_ciphertext: Vec<u8>,
    /// The detached signature, which is empty while the set is still being built.
    pub signature: Vec<u8>,
}

/// A decrypted inner lease set, either standard or meta.
#[derive(Debug, Clone)]
pub enum InnerLeaseSet {
    Standard(LeaseSet2),
    Meta(MetaLeaseSet2),
}

impl EncryptedLeaseSet2 {
    /// The absolute expiration time in seconds.
    pub fn expiration_secs(&self) -> u64 {
        self.published_secs as u64 + self.expires_secs as u64
    }

    /// Reports whether the lease set is expired at `now_secs`.
    pub fn is_expired_at(&self, now_secs: u64) -> bool {
        now_secs > self.expiration_secs()
    }

    /// Reports whether the lease set uses an offline, transient signing key.
    pub fn has_offline_keys(&self) -> bool {
        self.flags & LS2_FLAG_OFFLINE_KEYS != 0
    }

    /// The signed body, **including** the leading store type byte.
    pub fn serialize_signed_portion(&self) -> Result<Vec<u8>> {
        let mut out = vec![NETDB_STORE_TYPE_ENCRYPTED_LEASESET2];
        out.extend_from_slice(&self.serialize_fields()?);
        Ok(out)
    }

    /// The serialized fields without the store type byte and without the signature.
    pub fn serialize_fields(&self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(64 + self.outer_ciphertext.len());
        out.extend_from_slice(&self.blinded_sig_type.to_be_bytes());
        out.extend_from_slice(&self.blinded_key);
        out.extend_from_slice(&self.published_secs.to_be_bytes());
        out.extend_from_slice(&self.expires_secs.to_be_bytes());
        out.extend_from_slice(&self.flags.to_be_bytes());
        match (&self.offline, self.has_offline_keys()) {
            (Some(keys), true) => {
                out.extend_from_slice(&keys.signed_portion());
                out.extend_from_slice(&keys.signature);
            }
            (None, false) => {}
            (Some(_), false) => return Err(anyhow!("offline section without the flag")),
            (None, true) => return Err(anyhow!("offline flag without the section")),
        }
        let outer_len: u16 = self
            .outer_ciphertext
            .len()
            .try_into()
            .map_err(|_| anyhow!("outer ciphertext too long"))?;
        out.extend_from_slice(&outer_len.to_be_bytes());
        out.extend_from_slice(&self.outer_ciphertext);
        Ok(out)
    }

    /// Serializes the `DatabaseStore` value, consisting of the fields followed by the signature.
    pub fn serialize(&self) -> Result<Vec<u8>> {
        let expected = match &self.offline {
            Some(keys) => sig_len(keys.sig_type)?,
            None => sig_len(self.blinded_sig_type)?,
        };
        if self.signature.len() != expected {
            return Err(anyhow!(
                "signature length {} does not match the signing key ({expected})",
                self.signature.len()
            ));
        }
        let mut out = self.serialize_fields()?;
        out.extend_from_slice(&self.signature);
        Ok(out)
    }

    /// Parses the `DatabaseStore` buffer, which begins after the store type byte, without verifying any signature.
    pub fn parse(data: &[u8]) -> Result<Self> {
        let mut offset = 0usize;
        let blinded_sig_type = take_u16(data, &mut offset)?;
        let key_len = sig_len(blinded_sig_type)? / 2; // The 25519 family uses 32-byte keys, half the signature width.
        let blinded_key = take(data, &mut offset, key_len)?.to_vec();
        let published_secs = take_u32(data, &mut offset)?;
        let expires_secs = take_u16(data, &mut offset)?;
        let flags = take_u16(data, &mut offset)?;
        let offline = if flags & LS2_FLAG_OFFLINE_KEYS != 0 {
            // The section is signed by the blinded destination, so its
            // signature uses that destination's width rather than a fixed 64
            // bytes.
            Some(crate::ls2::parse_offline_keys(
                data,
                &mut offset,
                sig_len(blinded_sig_type)?,
            )?)
        } else {
            None
        };
        let outer_len = take_u16(data, &mut offset)? as usize;
        let outer_ciphertext = take(data, &mut offset, outer_len)?.to_vec();
        let signature = take(
            data,
            &mut offset,
            match &offline {
                Some(keys) => sig_len(keys.sig_type)?,
                None => sig_len(blinded_sig_type)?,
            },
        )?
        .to_vec();
        if offset != data.len() {
            return Err(anyhow!(
                "{} trailing bytes after the encrypted lease set",
                data.len() - offset
            ));
        }
        Ok(Self {
            blinded_sig_type,
            blinded_key,
            published_secs,
            expires_secs,
            flags,
            offline,
            outer_ciphertext,
            signature,
        })
    }

    /// Parses the set and verifies its chain of signatures, checking the
    /// offline section against the blinded key and the lease set itself against
    /// the transient key when one is present, or else the blinded key.
    pub fn parse_and_verify(data: &[u8]) -> Result<Self> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Self::parse_and_verify_at(data, now)
    }

    /// Performs the same work as [`Self::parse_and_verify`] with an explicit
    /// clock against which the expiry of an offline key is judged.
    pub fn parse_and_verify_at(data: &[u8], now_secs: u64) -> Result<Self> {
        let els2 = Self::parse(data)?;
        if let Some(keys) = &els2.offline {
            // The offline section is itself signed by the blinded key.
            if els2.blinded_sig_type != SIGNING_KEY_TYPE_REDDSA_SHA512_ED25519 {
                return Err(anyhow!("unsupported blinded signing key type"));
            }
            let vk = verifying_key_for(els2.blinded_sig_type, &els2.blinded_key)?;
            if keys.is_expired_at(now_secs) {
                return Err(anyhow!("offline signing key expired"));
            }
            let sig = Ed25519Signature::from_slice(&keys.signature)
                .map_err(|_| anyhow!("invalid offline signature encoding"))?;
            vk.verify(&keys.signed_portion(), &sig)
                .map_err(|_| anyhow!("offline signature verification failed"))?;
        }
        let signed_len = data.len() - els2.signature.len();
        let mut signed = Vec::with_capacity(signed_len + 1);
        signed.push(NETDB_STORE_TYPE_ENCRYPTED_LEASESET2);
        signed.extend_from_slice(&data[..signed_len]);
        let vk = match &els2.offline {
            Some(keys) => keys.transient_verifying_key()?,
            None => verifying_key_for(els2.blinded_sig_type, &els2.blinded_key)?,
        };
        let sig = Ed25519Signature::from_slice(&els2.signature)
            .map_err(|_| anyhow!("invalid signature encoding"))?;
        vk.verify(&signed, &sig)
            .map_err(|_| anyhow!("encrypted lease set signature verification failed"))?;
        Ok(els2)
    }

    /// Decrypts the inner lease set using the origin blinder of the destination.
    ///
    /// When the lease set demands authorization, `secret` supplies the client
    /// credential: the 32-byte X25519 static private key for DH authorization,
    /// or the pre-shared key for PSK authorization.
    pub fn decrypt(&self, key: &BlindedPublicKey, secret: Option<&[u8]>) -> Result<InnerLeaseSet> {
        // First, the blinded key must match the one that the requested b33
        // address yields for the publication date, or the set belongs to a
        // different address.
        let date = date_string(self.published_secs as u64);
        let expected = key.blinded_key(&date)?;
        if expected.as_slice() != self.blinded_key.as_slice() {
            return Err(anyhow!("blinded public key does not match the address"));
        }
        let subcred = key.subcredential(&self.blinded_key);
        // The publication timestamp is appended to the subcredential before
        // the result is used in the authorization inputs.
        let mut subcred_time = [0u8; 36];
        subcred_time[..32].copy_from_slice(&subcred);
        subcred_time[32..].copy_from_slice(&self.published_secs.to_be_bytes());

        // Second, the outer layer is opened with its salt and ChaCha20.
        if self.outer_ciphertext.len() < 32 {
            return Err(anyhow!("outer ciphertext too short"));
        }
        let (outer_salt, outer_ct) = self.outer_ciphertext.split_at(32);
        let mut outer_input = [0u8; 36];
        outer_input[..32].copy_from_slice(&subcred);
        outer_input[32..].copy_from_slice(&self.published_secs.to_be_bytes());
        let keys1 = derive_layer_keys(outer_salt, &outer_input, b"ELS2_L1K")?;
        let mut outer_plain = outer_ct.to_vec();
        i2p_crypto::chacha20_xor(
            keys1[..32].try_into().expect("32"),
            keys1[32..].try_into().expect("12"),
            &mut outer_plain,
        );
        if outer_plain.is_empty() {
            return Err(anyhow!("empty outer plaintext"));
        }
        let outer_flags = outer_plain[0];
        let mut offset = 1usize;

        // Third, the client authorization data, when the outer flag announces
        // it, yields the shared cookie for the inner layer.
        let mut auth_cookie: Option<[u8; 32]> = None;
        if outer_flags & ELS2_AUTH_FLAG != 0 {
            if outer_flags & 0x0E == 0 {
                // DH authorization carries `[ephemeral:32][num clients:2][entries*40]`.
                let ephemeral: [u8; 32] = take(&outer_plain, &mut offset, 32)?
                    .try_into()
                    .expect("checked");
                let num_clients = take_u16(&outer_plain, &mut offset)? as usize;
                let clients = take(&outer_plain, &mut offset, num_clients * 40)?;
                let secret = secret
                    .ok_or_else(|| anyhow!("DH authorization requires a client private key"))?;
                let client_secret: [u8; 32] = secret
                    .try_into()
                    .map_err(|_| anyhow!("client private key must be 32 bytes"))?;
                let static_secret = StaticSecret::from(client_secret);
                let shared = i2p_crypto::x25519_agree_checked(
                    &static_secret,
                    &X25519PublicKey::from(ephemeral),
                )
                .ok_or_else(|| anyhow!("ELS2 DH shared secret is all-zero"))?;
                let client_public = X25519PublicKey::from(&static_secret);
                let mut auth_input = [0u8; 100];
                auth_input[..32].copy_from_slice(&shared);
                auth_input[32..64].copy_from_slice(client_public.as_bytes());
                auth_input[64..].copy_from_slice(&subcred_time);
                let mut okm = [0u8; 64];
                i2p_crypto::hkdf_sha256(&ephemeral, &auth_input, b"ELS2_XCA", &mut okm)?;
                auth_cookie = Some(
                    find_auth_cookie(clients, num_clients, &okm)
                        .ok_or_else(|| anyhow!("client key is not authorized"))?,
                );
            } else if outer_flags & ELS2_AUTH_TYPE_PSK != 0 {
                // PSK authorization carries `[auth salt:32][num clients:2][entries*40]`.
                let auth_salt = take(&outer_plain, &mut offset, 32)?;
                let num_clients = take_u16(&outer_plain, &mut offset)? as usize;
                let clients = take(&outer_plain, &mut offset, num_clients * 40)?;
                let secret =
                    secret.ok_or_else(|| anyhow!("PSK authorization requires the shared key"))?;
                let mut auth_input = [0u8; 68];
                auth_input[..32].copy_from_slice(
                    secret
                        .get(..32)
                        .ok_or_else(|| anyhow!("pre-shared key must be 32 bytes"))?,
                );
                auth_input[32..].copy_from_slice(&subcred_time);
                let mut okm = [0u8; 64];
                i2p_crypto::hkdf_sha256(auth_salt, &auth_input, b"ELS2PSKA", &mut okm)?;
                auth_cookie = Some(
                    find_auth_cookie(clients, num_clients, &okm)
                        .ok_or_else(|| anyhow!("pre-shared key is not authorized"))?,
                );
            } else {
                return Err(anyhow!(
                    "unknown client authorization type {outer_flags:#x}"
                ));
            }
        }

        // Last, the inner layer is opened with its own salt and ChaCha20.
        let inner_salt = take(&outer_plain, &mut offset, 32)?;
        let mut inner_input = Vec::with_capacity(68);
        if let Some(cookie) = &auth_cookie {
            inner_input.extend_from_slice(cookie);
        }
        inner_input.extend_from_slice(&subcred);
        inner_input.extend_from_slice(&self.published_secs.to_be_bytes());
        let keys2 = derive_layer_keys(inner_salt, &inner_input, b"ELS2_L2K")?;
        let mut inner_plain = outer_plain[offset..].to_vec();
        i2p_crypto::chacha20_xor(
            keys2[..32].try_into().expect("32"),
            keys2[32..].try_into().expect("12"),
            &mut inner_plain,
        );
        if inner_plain.is_empty() {
            return Err(anyhow!("empty inner plaintext"));
        }
        let inner_type = inner_plain[0];
        let inner_body = &inner_plain[1..];
        match inner_type {
            NETDB_STORE_TYPE_STANDARD_LEASESET2 => Ok(InnerLeaseSet::Standard(
                // The inner set is validated at the publication time of the
                // outer layer, since the two are built together and the sanity
                // checks are relative to that epoch; a stale inner set still
                // fails.
                LeaseSet2::parse_and_verify_at(inner_body, self.published_secs as u64)?,
            )),
            NETDB_STORE_TYPE_META_LEASESET2 => Ok(InnerLeaseSet::Meta(
                MetaLeaseSet2::parse_and_verify_at(inner_body, self.published_secs as u64)?,
            )),
            other => Err(anyhow!("unexpected inner lease set type {other}")),
        }
    }
}

/// Returns the signature length for a key type of the 25519 family, rejecting the rest.
fn sig_len(sig_type: u16) -> Result<usize> {
    match sig_type {
        crate::identity::SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519
        | SIGNING_KEY_TYPE_REDDSA_SHA512_ED25519 => Ok(64),
        other => Err(anyhow!("unsupported ELS2 signing key type {other}")),
    }
}

/// Expands HKDF-SHA256 into `[key:32][iv:12]`, the 44 bytes that each encryption layer needs.
fn derive_layer_keys(salt: &[u8], ikm: &[u8], info: &[u8]) -> Result<[u8; 44]> {
    let mut keys = [0u8; 44];
    i2p_crypto::hkdf_sha256(salt, ikm, info, &mut keys)?;
    Ok(keys)
}

/// Finds in a client entry list the authorization cookie addressed to us:
/// each entry is `[client ID:8][encrypted cookie:32]`, and the client ID is
/// `okm[44..52]` of the `ELS2_XCA` or `ELS2PSKA` expansion.
fn find_auth_cookie(clients: &[u8], num_clients: usize, okm: &[u8; 64]) -> Option<[u8; 32]> {
    for i in 0..num_clients {
        let entry = clients.get(i * 40..i * 40 + 40)?;
        if entry[..8] == okm[44..52] {
            let mut cookie = [0u8; 32];
            cookie.copy_from_slice(&entry[8..40]);
            i2p_crypto::chacha20_xor(
                okm[..32].try_into().expect("32"),
                okm[32..44].try_into().expect("12"),
                &mut cookie,
            );
            return Some(cookie);
        }
    }
    None
}

/// Builds the inner standard lease set embedded in an ELS2.
///
/// The inner lease set is the **real**, unblinded LS2 of the destination,
/// signed with its real signing key before blinding and encryption, and it
/// carries [`LS2_FLAG_PUBLISHED_ENCRYPTED`] to mark that it is published only
/// in encrypted form.
#[allow(clippy::too_many_arguments)]
pub fn build_inner_ls2(
    destination: &IdentityEx,
    signing_key: &SigningKey,
    published_secs: u32,
    expires_secs: u16,
    leases: &[Lease2],
    properties: &[u8],
    extra_encryption_keys: &[(u16, Vec<u8>)],
) -> Result<Vec<u8>> {
    build_signed_ls2_with_flags(
        destination,
        signing_key,
        published_secs,
        expires_secs,
        LS2_FLAG_PUBLISHED_ENCRYPTED,
        leases,
        properties,
        extra_encryption_keys,
    )
}

/// Builds the inner meta lease set embedded in an ELS2, with the same
/// real-identity and real-signature semantics as [`build_inner_ls2`]; a meta
/// lease set is accepted as the inner set of an encrypted lease set.
#[allow(clippy::too_many_arguments)]
pub fn build_inner_meta_ls2(
    destination: &IdentityEx,
    signing_key: &SigningKey,
    published_secs: u32,
    expires_secs: u16,
    entries: &[MetaLease2],
    revocations: &[[u8; 32]],
    properties: &[u8],
) -> Result<Vec<u8>> {
    build_signed_meta_ls2_with_flags(
        destination,
        signing_key,
        published_secs,
        expires_secs,
        LS2_FLAG_PUBLISHED_ENCRYPTED,
        entries,
        revocations,
        properties,
    )
}

/// The client authorization configuration for [`build_encrypted_ls2`].
pub enum AuthKeys<'a> {
    /// No authorization is required: anyone who knows the address can read the lease set.
    None,
    /// Per-client DH authorization, listing the X25519 public keys of the clients.
    Dh(&'a [[u8; 32]]),
    /// Authorization by a pre-shared key.
    Psk(&'a [u8; 32]),
}

/// Encrypts and signs a lease set into an ELS2. `inner_body` is the serialized
/// inner lease set including its signature, without a store type byte, and
/// `inner_kind` selects the store type byte that is prepended inside the
/// encryption layers.
///
/// `destination_private` is the raw signing scalar of the destination, 32
/// bytes as returned by `ed25519_dalek::SigningKey::to_scalar().to_bytes()`,
/// from which the blinded key pair for the publication date is derived
/// internally.
#[allow(clippy::too_many_arguments)]
pub fn build_encrypted_ls2(
    key: &BlindedPublicKey,
    destination_private: &[u8; 32],
    inner_kind: InnerKind,
    inner_body: &[u8],
    published_secs: u32,
    expires_secs: u16,
    auth: AuthKeys<'_>,
) -> Result<Vec<u8>> {
    let date = date_string(published_secs as u64);
    let blinded_public = key.blinded_key(&date)?;
    let (blinded_scalar, derived_public) = key.blind_private_key(destination_private, &date)?;
    if derived_public != blinded_public {
        return Err(anyhow!("blinded key derivation mismatch"));
    }
    let subcred = key.subcredential(&blinded_public);
    let mut subcred_time = [0u8; 36];
    subcred_time[..32].copy_from_slice(&subcred);
    subcred_time[32..].copy_from_slice(&published_secs.to_be_bytes());

    // The authorization data is assembled together with the shared cookie that layer 2 will use.
    let (inner_flags, auth_data, auth_cookie) = match auth {
        AuthKeys::None => (0u8, Vec::new(), None),
        AuthKeys::Dh(client_keys) => {
            let ephemeral_secret = StaticSecret::random();
            let ephemeral_public = X25519PublicKey::from(&ephemeral_secret);
            let mut cookie = [0u8; 32];
            rand::rngs::SysRng
                .try_fill_bytes(&mut cookie)
                .expect("OS CSPRNG");
            let mut data = Vec::with_capacity(34 + client_keys.len() * 40);
            data.extend_from_slice(ephemeral_public.as_bytes());
            data.extend_from_slice(&(client_keys.len() as u16).to_be_bytes());
            for client in client_keys {
                let shared = ephemeral_secret.diffie_hellman(&X25519PublicKey::from(*client));
                let mut auth_input = [0u8; 100];
                auth_input[..32].copy_from_slice(shared.as_bytes());
                auth_input[32..64].copy_from_slice(client);
                auth_input[64..].copy_from_slice(&subcred_time);
                let mut okm = [0u8; 64];
                i2p_crypto::hkdf_sha256(
                    ephemeral_public.as_bytes(),
                    &auth_input,
                    b"ELS2_XCA",
                    &mut okm,
                )?;
                data.extend_from_slice(&okm[44..52]);
                let mut encrypted_cookie = cookie;
                i2p_crypto::chacha20_xor(
                    okm[..32].try_into().expect("32"),
                    okm[32..44].try_into().expect("12"),
                    &mut encrypted_cookie,
                );
                data.extend_from_slice(&encrypted_cookie);
            }
            (ELS2_AUTH_FLAG, data, Some(cookie))
        }
        AuthKeys::Psk(psk) => {
            let mut auth_salt = [0u8; 32];
            rand::rngs::SysRng
                .try_fill_bytes(&mut auth_salt)
                .expect("OS CSPRNG");
            let mut cookie = [0u8; 32];
            rand::rngs::SysRng
                .try_fill_bytes(&mut cookie)
                .expect("OS CSPRNG");
            let mut auth_input = [0u8; 68];
            auth_input[..32].copy_from_slice(psk.as_slice());
            auth_input[32..].copy_from_slice(&subcred_time);
            let mut okm = [0u8; 64];
            i2p_crypto::hkdf_sha256(&auth_salt, &auth_input, b"ELS2PSKA", &mut okm)?;
            let mut data = Vec::with_capacity(74);
            data.extend_from_slice(&auth_salt);
            data.extend_from_slice(&1u16.to_be_bytes());
            data.extend_from_slice(&okm[44..52]);
            let mut encrypted_cookie = cookie;
            i2p_crypto::chacha20_xor(
                okm[..32].try_into().expect("32"),
                okm[32..44].try_into().expect("12"),
                &mut encrypted_cookie,
            );
            data.extend_from_slice(&encrypted_cookie);
            (ELS2_AUTH_FLAG | ELS2_AUTH_TYPE_PSK, data, Some(cookie))
        }
    };

    // The second layer wraps the inner lease set beneath a store type byte.
    let mut inner_plain = Vec::with_capacity(1 + inner_body.len());
    inner_plain.push(inner_kind.store_type());
    inner_plain.extend_from_slice(inner_body);
    let mut inner_salt = [0u8; 32];
    rand::rngs::SysRng
        .try_fill_bytes(&mut inner_salt)
        .expect("OS CSPRNG");
    let mut inner_input = Vec::with_capacity(68);
    if let Some(cookie) = &auth_cookie {
        inner_input.extend_from_slice(cookie);
    }
    inner_input.extend_from_slice(&subcred);
    inner_input.extend_from_slice(&published_secs.to_be_bytes());
    let keys2 = derive_layer_keys(&inner_salt, &inner_input, b"ELS2_L2K")?;
    i2p_crypto::chacha20_xor(
        keys2[..32].try_into().expect("32"),
        keys2[32..].try_into().expect("12"),
        &mut inner_plain,
    );

    // The outer plaintext gathers the flags, authorization data and inner ciphertext before the first layer encrypts it.
    let mut outer_plain = Vec::with_capacity(1 + auth_data.len() + 32 + inner_plain.len());
    outer_plain.push(inner_flags);
    outer_plain.extend_from_slice(&auth_data);
    outer_plain.extend_from_slice(&inner_salt);
    outer_plain.extend_from_slice(&inner_plain);
    let mut outer_salt = [0u8; 32];
    rand::rngs::SysRng
        .try_fill_bytes(&mut outer_salt)
        .expect("OS CSPRNG");
    let mut outer_input = [0u8; 36];
    outer_input[..32].copy_from_slice(&subcred);
    outer_input[32..].copy_from_slice(&published_secs.to_be_bytes());
    let keys1 = derive_layer_keys(&outer_salt, &outer_input, b"ELS2_L1K")?;
    i2p_crypto::chacha20_xor(
        keys1[..32].try_into().expect("32"),
        keys1[32..].try_into().expect("12"),
        &mut outer_plain,
    );
    let mut outer_ciphertext = Vec::with_capacity(32 + outer_plain.len());
    outer_ciphertext.extend_from_slice(&outer_salt);
    outer_ciphertext.extend_from_slice(&outer_plain);

    let mut els2 = EncryptedLeaseSet2 {
        blinded_sig_type: SIGNING_KEY_TYPE_REDDSA_SHA512_ED25519,
        blinded_key: blinded_public.to_vec(),
        published_secs,
        expires_secs,
        flags: 0,
        offline: None,
        outer_ciphertext,
        signature: Vec::new(),
    };
    let signed = els2.serialize_signed_portion()?;
    els2.signature = reddsa_sign(&blinded_scalar, &blinded_public, &signed).to_vec();
    els2.serialize()
}

#[cfg(test)]
mod tests;
