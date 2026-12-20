//! Standard LeaseSet2 (LS2), the signed lease set that destinations publish as network
//! database store type 3.
//!
//! LeaseSet2 is the modern signed lease set, and its serialized buffer follows the I2NP
//! layout below.
//!
//! ```text
//! [destination: IdentityEx]     <- Keys and Certificates, 71..391+ bytes
//! [published:4 BE]              seconds
//! [expires:2 BE]                seconds, relative to published
//! [flags:2 BE]                  OFFLINE_KEYS / UNPUBLISHED / PUBLISHED_ENCRYPTED
//! [properties length:2 BE][properties]
//! [num key sections:1]
//!   per section: [key type:2 BE][key length:2 BE][key]
//! [num leases:1]
//!   per lease: [gateway:32][tunnel id:4 BE][end date:4 BE]  (40 bytes)
//! [signature:64]                Ed25519
//! ```
//!
//! The buffer deliberately does NOT begin with the store type byte, because the store
//! type (3 for a standard LS2) is the `store_type` field of the DatabaseStore message
//! that carries the buffer. The Ed25519 signature covers the store type byte prefixed
//! to the buffer up to, but not including, the signature itself; the reference verifier
//! reads that leading byte from the position immediately before the buffer. Lease end
//! dates are absolute seconds since the epoch, and `published + expires` is the LS2
//! expiration.
//!
//! Offline keys (flag bit 0) insert a transient signing key section between the flags
//! and the type-specific part, laid out as
//! `[expires:4 BE][key type:2 BE][transient public key][signature]`; the destination
//! key signs the section over `[expires][key type][key]`, while the final lease-set
//! signature is made by the **transient** key. The same header, with offline keys, is
//! shared by the meta lease set (store type 7, [`MetaLeaseSet2`]) and the encrypted
//! lease set wrapper (store type 5, `crate::els2`).

use anyhow::{anyhow, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

use crate::identity::{
    IdentityEx, CRYPTO_KEY_TYPE_ECIES_MLKEM1024_X25519_AEAD,
    CRYPTO_KEY_TYPE_ECIES_MLKEM512_X25519_AEAD, CRYPTO_KEY_TYPE_ECIES_MLKEM768_X25519_AEAD,
    CRYPTO_KEY_TYPE_ECIES_X25519_AEAD, SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519,
    SIGNING_KEY_TYPE_REDDSA_SHA512_ED25519,
};

/// The network database store type of a standard LeaseSet2.
pub const NETDB_STORE_TYPE_STANDARD_LEASESET2: u8 = 3;
/// The network database store type of a MetaLeaseSet2.
pub const NETDB_STORE_TYPE_META_LEASESET2: u8 = 7;
/// A flag announcing that the leases are signed by an offline (transient) key.
pub const LS2_FLAG_OFFLINE_KEYS: u16 = 0x0001;
/// A flag announcing that the lease set is not published to the network database.
pub const LS2_FLAG_UNPUBLISHED: u16 = 0x0002;
/// A flag announcing that the lease set was published in encrypted, blinded form.
pub const LS2_FLAG_PUBLISHED_ENCRYPTED: u16 = 0x0004;
/// The encoded size of one LS2 lease, forty bytes.
pub const LS2_LEASE_SIZE: usize = 40;

/// The caps a decoder enforces on the one-byte counts: at most 8 encryption key
/// sections and 16 leases; because the counts occupy a single byte on the wire, a
/// hostile set could otherwise make the parser walk memory without bound (10-01).
const LS2_MAX_KEY_SECTIONS: u8 = 8;
const LS2_MAX_LEASES: u8 = 16;
/// The encoded size of one meta LS2 entry, forty bytes.
pub const META_LS2_ENTRY_SIZE: usize = 40;
/// The greatest number of leases a lease set may carry, sixteen.
pub const MAX_LS2_LEASES: usize = 16;

/// Reads `n` bytes at `*off` and advances the offset past them, or fails if the slice
/// ends too soon.
pub(crate) fn take<'a>(data: &'a [u8], off: &mut usize, n: usize) -> Result<&'a [u8]> {
    let s = data
        .get(*off..*off + n)
        .ok_or_else(|| anyhow!("lease set truncated at offset {}", *off))?;
    *off += n;
    Ok(s)
}

pub(crate) fn take_u16(data: &[u8], off: &mut usize) -> Result<u16> {
    let s = take(data, off, 2)?;
    Ok(u16::from_be_bytes([s[0], s[1]]))
}

pub(crate) fn take_u32(data: &[u8], off: &mut usize) -> Result<u32> {
    let s = take(data, off, 4)?;
    Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

/// The signature length for a 25519-family signing key type, namely Ed25519 or RedDSA:
/// sixty-four bytes.
fn sig_len_for(sig_type: u16) -> Option<usize> {
    match sig_type {
        SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519 | SIGNING_KEY_TYPE_REDDSA_SHA512_ED25519 => Some(64),
        _ => None,
    }
}

/// The public key length for a 25519-family signing key type: thirty-two bytes.
fn key_len_for(sig_type: u16) -> Option<usize> {
    sig_len_for(sig_type).map(|_| 32)
}

/// An offline, transient signing key section of a lease set, as processed when an
/// offline signature is parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfflineKeys {
    /// The absolute expiration of the transient key, in seconds since the epoch.
    pub expires_secs: u32,
    /// The signing key type of the transient key, 7 for Ed25519 or 11 for RedDSA.
    pub sig_type: u16,
    /// The bytes of the transient public key.
    pub transient_key: Vec<u8>,
    /// The destination key's signature over `[expires][sig type][key]`.
    pub signature: Vec<u8>,
}

impl OfflineKeys {
    /// Returns the bytes over which the destination key places its signature.
    pub fn signed_portion(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(6 + self.transient_key.len());
        out.extend_from_slice(&self.expires_secs.to_be_bytes());
        out.extend_from_slice(&self.sig_type.to_be_bytes());
        out.extend_from_slice(&self.transient_key);
        out
    }

    /// Whether the transient key has expired by `now_secs`.
    pub fn is_expired_at(&self, now_secs: u64) -> bool {
        self.expires_secs as u64 <= now_secs
    }

    /// Verifies the section signature against the destination identity and checks that
    /// the transient key is unexpired, since expired transient keys are rejected at
    /// parse time; the section signature passes through the full destination dispatch
    /// of [`IdentityEx::verify`].
    pub fn verify(&self, destination: &IdentityEx, now_secs: u64) -> Result<()> {
        if self.is_expired_at(now_secs) {
            return Err(anyhow!(
                "offline signing key expired at {}",
                self.expires_secs
            ));
        }
        if self.signature.len() != destination.signature_len() {
            return Err(anyhow!("offline signature length mismatch"));
        }
        if !destination.verify(&self.signed_portion(), &self.signature) {
            return Err(anyhow!("offline signature verification failed"));
        }
        Ok(())
    }

    /// Returns the verifier belonging to the transient key, which is what checks the
    /// final signature.
    pub fn transient_verifying_key(&self) -> Result<VerifyingKey> {
        verifying_key_for(self.sig_type, &self.transient_key)
    }
}

/// Builds a `VerifyingKey` for a 25519-family signing key type.
pub(crate) fn verifying_key_for(sig_type: u16, key: &[u8]) -> Result<VerifyingKey> {
    if sig_len_for(sig_type).is_none() {
        return Err(anyhow!("unsupported signing key type {sig_type}"));
    }
    let bytes: [u8; 32] = key
        .try_into()
        .map_err(|_| anyhow!("bad signing key length {}", key.len()))?;
    VerifyingKey::from_bytes(&bytes).map_err(|_| anyhow!("invalid Ed25519 signing key"))
}

/// Parses an offline key section at `*off`.
///
/// `offline_sig_len` is the signature length of the **signer** of the section --
/// the destination, or the blinded destination for encrypted lease sets -- and not
/// of the transient key: the reference decoder derives the signature width from the
/// destination's signing public key type, so a DSA (40) or P-384 (96) destination
/// needs a different width than the 64 bytes of an Ed25519 or RedDSA signature that
/// a hardcoded read would consume.
pub(crate) fn parse_offline_keys(
    data: &[u8],
    off: &mut usize,
    offline_sig_len: usize,
) -> Result<OfflineKeys> {
    let expires_secs = take_u32(data, off)?;
    let sig_type = take_u16(data, off)?;
    let key_len = key_len_for(sig_type)
        .ok_or_else(|| anyhow!("unsupported transient signing key type {sig_type}"))?;
    let transient_key = take(data, off, key_len)?.to_vec();
    let signature = take(data, off, offline_sig_len)?.to_vec();
    Ok(OfflineKeys {
        expires_secs,
        sig_type,
        transient_key,
        signature,
    })
}

/// Verifies the final signature of a lease-set-family object: when offline keys are
/// present the transient key signs, and otherwise the destination key signs through the
/// **full** signature-type dispatch of [`IdentityEx::verify`] (Ed25519, RedDSA,
/// DSA-SHA1, ECDSA P-256 and P-384, with RSA, GOST, and P-521 failing closed -- the
/// same set of verifiers the reference decoder constructs). `fields` is the signed body
/// **with** its leading store type byte.
pub(crate) fn verify_final_signature(
    fields: &[u8],
    signature: &[u8],
    offline: &Option<OfflineKeys>,
    destination: &IdentityEx,
) -> Result<()> {
    match offline {
        // With offline keys, the transient key -- Ed25519 or RedDSA only, as the
        // specification requires -- signs the final buffer.
        Some(keys) => {
            let vk = keys.transient_verifying_key()?;
            let sig = Signature::from_slice(signature)
                .map_err(|_| anyhow!("invalid signature encoding"))?;
            vk.verify(fields, &sig)
                .map_err(|_| anyhow!("lease set signature verification failed"))
        }
        // Without an offline section, the destination key signs the buffer directly.
        None => {
            if destination.verify(fields, signature) {
                Ok(())
            } else {
                Err(anyhow!("lease set signature verification failed"))
            }
        }
    }
}

/// One LS2 lease: the gateway router, the tunnel id, and the absolute end date.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lease2 {
    /// The router hash of the tunnel's inbound endpoint, the gateway that leads toward
    /// us.
    pub gateway: [u8; 32],
    /// The tunnel id as it is known on the gateway router.
    pub tunnel_id: u32,
    /// The absolute end date, in seconds since the epoch.
    pub end_secs: u32,
}

impl Lease2 {
    pub fn new(gateway: [u8; 32], tunnel_id: u32, end_secs: u32) -> Self {
        Self {
            gateway,
            tunnel_id,
            end_secs,
        }
    }

    /// Whether the lease remains valid at `now_secs`.
    pub fn is_valid_at(&self, now_secs: u64) -> bool {
        now_secs < self.end_secs as u64
    }
}

/// A LeaseSet2, whether just parsed or still waiting to be signed.
#[derive(Debug, Clone)]
pub struct LeaseSet2 {
    /// The destination to which these leases belong.
    pub destination: IdentityEx,
    /// The publication time, in seconds since the epoch.
    pub published_secs: u32,
    /// The expiration measured relative to `published_secs`, in seconds.
    pub expires_secs: u16,
    /// The LS2 flags.
    pub flags: u16,
    /// The offline (transient) signing key section, present when the corresponding flag
    /// is set.
    pub offline: Option<OfflineKeys>,
    /// The raw properties blob lying after the two-byte length prefix.
    pub properties: Vec<u8>,
    /// The additional encryption key sections, each a `(key type, key bytes)` pair.
    pub encryption_keys: Vec<(u16, Vec<u8>)>,
    /// The current leases.
    pub leases: Vec<Lease2>,
    /// The detached signature, still empty while the lease set is being built.
    pub signature: Vec<u8>,
}

impl LeaseSet2 {
    /// The absolute expiration time, in seconds.
    pub fn expiration_secs(&self) -> u64 {
        self.published_secs as u64 + self.expires_secs as u64
    }

    /// Whether the lease set has expired by `now_secs`.
    pub fn is_expired_at(&self, now_secs: u64) -> bool {
        now_secs > self.expiration_secs()
    }

    /// Whether the lease set relies on an offline (transient) signing key.
    pub fn has_offline_keys(&self) -> bool {
        self.flags & LS2_FLAG_OFFLINE_KEYS != 0
    }

    /// The serialized buffer without the signature, prefixed by the store type byte,
    /// which is exactly what gets signed.
    pub fn serialize_signed_portion(&self) -> Result<Vec<u8>> {
        let mut out = vec![NETDB_STORE_TYPE_STANDARD_LEASESET2];
        out.extend_from_slice(&self.serialize_fields()?);
        Ok(out)
    }

    /// The serialized buffer without the store type byte or the signature, which is the
    /// buffer a DatabaseStore message carries.
    pub fn serialize_fields(&self) -> Result<Vec<u8>> {
        if self.leases.len() > MAX_LS2_LEASES {
            return Err(anyhow!("too many leases: {}", self.leases.len()));
        }
        if self.flags & LS2_FLAG_UNPUBLISHED != 0 {
            return Err(anyhow!(
                "unpublished lease sets cannot be serialized as standard LS2"
            ));
        }
        let mut out = Vec::with_capacity(512);
        out.extend_from_slice(&self.destination.to_bytes());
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
        let properties_len: u16 = self
            .properties
            .len()
            .try_into()
            .map_err(|_| anyhow!("properties too long"))?;
        out.extend_from_slice(&properties_len.to_be_bytes());
        out.extend_from_slice(&self.properties);
        let num_keys: u8 = self
            .encryption_keys
            .len()
            .try_into()
            .map_err(|_| anyhow!("too many key sections"))?;
        out.push(num_keys);
        for (key_type, key) in &self.encryption_keys {
            let key_len: u16 = key
                .len()
                .try_into()
                .map_err(|_| anyhow!("encryption key too long"))?;
            out.extend_from_slice(&key_type.to_be_bytes());
            out.extend_from_slice(&key_len.to_be_bytes());
            out.extend_from_slice(key);
        }
        out.push(self.leases.len() as u8);
        for lease in &self.leases {
            out.extend_from_slice(&lease.gateway);
            out.extend_from_slice(&lease.tunnel_id.to_be_bytes());
            out.extend_from_slice(&lease.end_secs.to_be_bytes());
        }
        Ok(out)
    }

    /// Serializes the buffer carried in a DatabaseStore value, the fields followed by
    /// the signature and no leading store type byte.
    pub fn serialize(&self) -> Result<Vec<u8>> {
        let expected = match &self.offline {
            Some(keys) => sig_len_for(keys.sig_type)
                .ok_or_else(|| anyhow!("unsupported transient key type {}", keys.sig_type))?,
            None => self.destination.signature_len(),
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

    /// Decodes the LS2 `properties` I2P `Mapping` into `(key, value)` pairs, as
    /// Proposal 167 describes.
    pub fn parsed_properties(&self) -> Result<Vec<(String, String)>> {
        crate::service_record::decode_ls2_properties(&self.properties)
    }

    /// Looks up and parses the Proposal 167 service records for `_<service>._<proto>`
    /// among this LeaseSet2's options, returning an empty `Vec` when none are present.
    pub fn service_records(
        &self,
        service: &str,
        proto: &str,
    ) -> Result<Vec<crate::service_record::ServiceRecord>> {
        let key = crate::service_record::ServiceKey::new(service, proto)?.to_option_key();
        for (k, v) in self.parsed_properties()? {
            if k == key {
                return crate::service_record::parse_service_records(&v);
            }
        }
        Ok(Vec::new())
    }

    /// Returns every valid Proposal 167 service record present in this LeaseSet2.
    pub fn all_service_records(
        &self,
    ) -> Vec<(
        crate::service_record::ServiceKey,
        Vec<crate::service_record::ServiceRecord>,
    )> {
        let Ok(props) = self.parsed_properties() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (k, v) in props {
            if let (Ok(sk), Ok(recs)) = (
                crate::service_record::ServiceKey::parse(&k),
                crate::service_record::parse_service_records(&v),
            ) {
                out.push((sk, recs));
            }
        }
        out
    }

    /// Parses the DatabaseStore buffer, which carries no leading store type byte,
    /// without verifying the signature.
    pub fn parse(data: &[u8]) -> Result<Self> {
        let (ls, used) = Self::parse_with_len(data)?;
        // A DatabaseStore payload is exactly one lease set; trailing bytes mean the
        // buffer is not what it claims to be. Callers that work with framed data
        // use `parse_with_len`.
        if used != data.len() {
            return Err(anyhow!(
                "{} trailing bytes after the lease set",
                data.len() - used
            ));
        }
        Ok(ls)
    }

    /// The same as [`Self::parse`], but also returning the number of bytes consumed,
    /// since the I2CP `CreateLeaseSet2` framing needs the lease-set boundary to locate
    /// the private-key container that follows.
    pub fn parse_with_len(data: &[u8]) -> Result<(Self, usize)> {
        let destination = IdentityEx::from_bytes(data)
            .ok_or_else(|| anyhow!("invalid destination in lease set"))?;
        let mut offset = destination.full_len();

        let published_secs = take_u32(data, &mut offset)?;
        let expires_secs = take_u16(data, &mut offset)?;
        let flags = take_u16(data, &mut offset)?;
        let offline = if flags & LS2_FLAG_OFFLINE_KEYS != 0 {
            Some(parse_offline_keys(
                data,
                &mut offset,
                destination.signature_len(),
            )?)
        } else {
            None
        };

        let properties_len = take_u16(data, &mut offset)? as usize;
        let properties = take(data, &mut offset, properties_len)?.to_vec();

        let num_keys = *take(data, &mut offset, 1)?.first().expect("checked");
        if num_keys > LS2_MAX_KEY_SECTIONS {
            // The reference decoder rejects `numKeys > 8`.
            return Err(anyhow!("too many encryption keys: {num_keys}"));
        }
        let mut encryption_keys = Vec::with_capacity(num_keys as usize);
        for _ in 0..num_keys {
            let key_type = take_u16(data, &mut offset)?;
            let key_len = take_u16(data, &mut offset)? as usize;
            let key = take(data, &mut offset, key_len)?.to_vec();
            encryption_keys.push((key_type, key));
        }

        let num_leases = *take(data, &mut offset, 1)?.first().expect("checked");
        if num_leases > LS2_MAX_LEASES {
            // The reference decoder rejects `numLeases > 16`.
            return Err(anyhow!("too many leases: {num_leases}"));
        }
        let sig_len = match &offline {
            Some(keys) => sig_len_for(keys.sig_type)
                .ok_or_else(|| anyhow!("unsupported transient key type {}", keys.sig_type))?,
            None => destination.signature_len(),
        };
        let leases_end = offset
            .checked_add(num_leases as usize * LS2_LEASE_SIZE)
            .ok_or_else(|| anyhow!("lease count overflow"))?;
        let mut leases = Vec::with_capacity(num_leases as usize);
        for _ in 0..num_leases {
            let gw = take(data, &mut offset, 32)?;
            let mut gateway = [0u8; 32];
            gateway.copy_from_slice(gw);
            let tid = {
                let s = take(data, &mut offset, 4)?;
                u32::from_be_bytes([s[0], s[1], s[2], s[3]])
            };
            let end = {
                let s = take(data, &mut offset, 4)?;
                u32::from_be_bytes([s[0], s[1], s[2], s[3]])
            };
            leases.push(Lease2::new(gateway, tid, end));
        }
        debug_assert_eq!(offset, leases_end);

        let signature = take(data, &mut offset, sig_len)?.to_vec();

        Ok((
            Self {
                destination,
                published_secs,
                expires_secs,
                flags,
                offline,
                properties,
                encryption_keys,
                leases,
                signature,
            },
            offset,
        ))
    }

    /// Returns the key section for `key_type` as a ratchet key -- its first 32 bytes
    /// being the X25519 part -- when the set carries a usable one.
    pub fn encryption_key_section(&self, key_type: u16) -> Option<[u8; 32]> {
        self.encryption_keys
            .iter()
            .find(|(t, k)| *t == key_type && k.len() >= 32)
            .map(|(_, k)| k[..32].try_into().expect("32 bytes checked"))
    }

    /// Returns the first usable ratchet key section, meaning an X25519-based type in
    /// 4..=7 with at least 32 bytes, together with its type and its first 32 bytes.
    pub fn ratchet_key_section(&self) -> Option<(u16, [u8; 32])> {
        self.encryption_keys
            .iter()
            .find(|(t, k)| (4..=7).contains(t) && k.len() >= 32)
            .map(|(t, k)| (*t, k[..32].try_into().expect("32 bytes checked")))
    }

    /// Whether any key section advertises a hybrid ML-KEM crypto type; under Proposal
    /// 169 the destination's identity stays X25519, and the ML-KEM keys live in the
    /// sections.
    pub fn has_hybrid_key_section(&self) -> bool {
        self.encryption_keys
            .iter()
            .any(|(t, _)| (5..=7).contains(t))
    }

    /// Parses and verifies the signature chain: the offline section, when present, is
    /// checked against the destination key, and the lease set itself against the
    /// transient or destination key, the signed data being the store type byte
    /// prepended to the buffer.
    pub fn parse_and_verify(data: &[u8]) -> Result<Self> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Self::parse_and_verify_at(data, now)
    }

    /// [`Self::parse_and_verify`] with an explicit clock, used for the offline key
    /// expiry.
    pub fn parse_and_verify_at(data: &[u8], now_secs: u64) -> Result<Self> {
        let ls = Self::parse(data)?;
        ls.validate_at(now_secs)?;
        // There is no Ed25519-only gate here: legacy destinations using DSA-SHA1 or
        // ECDSA publish LS2 as well, and every reference verifier accepts them. The
        // final signature passes through the full dispatch in
        // [`verify_final_signature`], a lesson from the live21 finding in which
        // `i2p-projekt.i2p`, a DSA destination, had every response rejected as an
        // unsupported signing key type.
        if let Some(keys) = &ls.offline {
            keys.verify(&ls.destination, now_secs)?;
        }
        let signed_len = data.len() - ls.signature.len();
        let mut signed = Vec::with_capacity(signed_len + 1);
        signed.push(NETDB_STORE_TYPE_STANDARD_LEASESET2);
        signed.extend_from_slice(&data[..signed_len]);
        verify_final_signature(&signed, &ls.signature, &ls.offline, &ls.destination)?;
        Ok(ls)
    }

    /// Performs only the clock-dependent checks of [`Self::parse_and_verify_at`],
    /// since a byte string that has already been verified must be checked again
    /// against the current time whenever it is seen once more, while its signature
    /// remains valid over exactly those bytes.
    pub fn validate_at(&self, now_secs: u64) -> Result<()> {
        // The time sanity checks, governed by `LEASESET_EXPIRATION_TIME_THRESHOLD`: an
        // expiration lying in the future and a stale publication time are both rejected
        // outright.
        let published = self.published_secs as u64;
        if published + self.expires_secs as u64
            > now_secs + LEASESET_EXPIRATION_TIME_THRESHOLD_SECS
        {
            return Err(anyhow!("lease set expiration is from the future"));
        }
        if now_secs > published + LEASESET_EXPIRATION_TIME_THRESHOLD_SECS {
            return Err(anyhow!("lease set published time is too old"));
        }
        // Per-lease end dates are held to the same threshold: the whole set is dropped
        // when any lease ends more than that far in the future.
        for lease in &self.leases {
            if lease.end_secs as u64 > now_secs + LEASESET_EXPIRATION_TIME_THRESHOLD_SECS {
                return Err(anyhow!("lease end date is from the future"));
            }
        }
        Ok(())
    }
}

/// The lease-set time-sanity threshold of twelve minutes: a set whose expiration lies
/// further in the future, or whose publication time is older, is rejected at parse
/// time.
pub const LEASESET_EXPIRATION_TIME_THRESHOLD_SECS: u64 = 12 * 60;

pub fn build_signed_ls2(    destination: &IdentityEx,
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
        0,
        leases,
        properties,
        extra_encryption_keys,
    )
}

/// The key sections to store in a lease set: the caller's extra keys when any are
/// provided, and otherwise the destination's own encryption key for the X25519-based
/// crypto types 4..=7.
///
/// Publishing zero sections is not acceptable to the reference implementations: a
/// decoder rejects `numKeys <= 0` with a "Bad key count" error, and ratcheting cannot
/// reach a key-less lease set, encryption being a no-op without an encryptor and the
/// destination then failing with a static-key mismatch. A zero-section LS2 renders the
/// hosted destination unreachable to real clients, and both builders once emitted no
/// sections at all.
fn default_key_sections(
    destination: &IdentityEx,
    extra_encryption_keys: &[(u16, Vec<u8>)],
) -> Vec<(u16, Vec<u8>)> {
    if !extra_encryption_keys.is_empty() {
        return extra_encryption_keys.to_vec();
    }
    match destination.crypto_key_type() {
        CRYPTO_KEY_TYPE_ECIES_X25519_AEAD
        | CRYPTO_KEY_TYPE_ECIES_MLKEM512_X25519_AEAD
        | CRYPTO_KEY_TYPE_ECIES_MLKEM768_X25519_AEAD
        | CRYPTO_KEY_TYPE_ECIES_MLKEM1024_X25519_AEAD => {
            vec![(destination.crypto_key_type(), destination.crypto_key().to_vec())]
        }
        _ => Vec::new(),
    }
}

/// [`build_signed_ls2`] with explicit flags: the inner lease set of an encrypted LS2
/// carries `LS2_FLAG_PUBLISHED_ENCRYPTED`, and the reference builder of that form
/// likewise forces the set public, leaving the unpublished bit clear.
#[allow(clippy::too_many_arguments)]
pub fn build_signed_ls2_with_flags(
    destination: &IdentityEx,
    signing_key: &SigningKey,
    published_secs: u32,
    expires_secs: u16,
    flags: u16,
    leases: &[Lease2],
    properties: &[u8],
    extra_encryption_keys: &[(u16, Vec<u8>)],
) -> Result<Vec<u8>> {
    if destination.signing_key_type() != SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519 {
        return Err(anyhow!(
            "destination signing key type {} is not supported",
            destination.signing_key_type()
        ));
    }
    if flags & LS2_FLAG_OFFLINE_KEYS != 0 {
        return Err(anyhow!(
            "offline keys need build_signed_ls2_offline"
        ));
    }
    let mut ls = LeaseSet2 {
        destination: destination.clone(),
        published_secs,
        expires_secs,
        flags,
        offline: None,
        properties: properties.to_vec(),
        encryption_keys: default_key_sections(destination, extra_encryption_keys),
        leases: leases.to_vec(),
        signature: Vec::new(),
    };
    let signed = ls.serialize_signed_portion()?;
    ls.signature = signing_key.sign(&signed).to_bytes().to_vec();
    ls.serialize()
}

/// Builds and signs a standard LS2 with offline (transient) keys: the destination key
/// signs only the offline key section, while the transient key signs the lease set
/// itself.
#[allow(clippy::too_many_arguments)]
pub fn build_signed_ls2_offline(
    destination: &IdentityEx,
    signing_key: &SigningKey,
    transient_key: &SigningKey,
    offline_expires_secs: u32,
    published_secs: u32,
    expires_secs: u16,
    leases: &[Lease2],
    properties: &[u8],
    extra_encryption_keys: &[(u16, Vec<u8>)],
) -> Result<Vec<u8>> {
    if destination.signing_key_type() != SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519 {
        return Err(anyhow!(
            "destination signing key type {} is not supported",
            destination.signing_key_type()
        ));
    }
    let mut offline = OfflineKeys {
        expires_secs: offline_expires_secs,
        sig_type: SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519,
        transient_key: transient_key.verifying_key().to_bytes().to_vec(),
        signature: Vec::new(),
    };
    offline.signature = signing_key.sign(&offline.signed_portion()).to_bytes().to_vec();
    let mut ls = LeaseSet2 {
        destination: destination.clone(),
        published_secs,
        expires_secs,
        flags: LS2_FLAG_OFFLINE_KEYS,
        offline: Some(offline),
        properties: properties.to_vec(),
        encryption_keys: default_key_sections(destination, extra_encryption_keys),
        leases: leases.to_vec(),
        signature: Vec::new(),
    };
    let signed = ls.serialize_signed_portion()?;
    ls.signature = transient_key.sign(&signed).to_bytes().to_vec();
    ls.serialize()
}

/// One entry of a MetaLeaseSet2, pointing toward another lease set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetaLease2 {
    /// The hash of the lease set being pointed at, which for a standard LS2 is the
    /// destination hash.
    pub hash: [u8; 32],
    /// The three-byte entry flags, whose meaning belongs to the publishing destination.
    pub flags: [u8; 3],
    /// The routing cost, where a lower value is preferred.
    pub cost: u8,
    /// The absolute expiration of the entry, in seconds since the epoch.
    pub expires_secs: u32,
}

impl MetaLease2 {
    pub fn new(hash: [u8; 32], flags: [u8; 3], cost: u8, expires_secs: u32) -> Self {
        Self {
            hash,
            flags,
            cost,
            expires_secs,
        }
    }

    /// Whether the entry remains valid at `now_secs`.
    pub fn is_valid_at(&self, now_secs: u64) -> bool {
        now_secs < self.expires_secs as u64
    }
}

/// A MetaLeaseSet2, parsed or awaiting signature, carried as network database store
/// type 7; it points at other lease sets (for example the per-client or per-service
/// LS2s of a destination) and carries revocations.
#[derive(Debug, Clone)]
pub struct MetaLeaseSet2 {
    /// The destination that publishes the meta lease set.
    pub destination: IdentityEx,
    /// The publication time, in seconds since the epoch.
    pub published_secs: u32,
    /// The expiration measured relative to `published_secs`, in seconds.
    pub expires_secs: u16,
    /// The LS2 flags.
    pub flags: u16,
    /// The offline (transient) signing key section, present when the corresponding flag
    /// is set.
    pub offline: Option<OfflineKeys>,
    /// The raw properties blob lying after the two-byte length prefix.
    pub properties: Vec<u8>,
    /// The entries pointing at other lease sets.
    pub entries: Vec<MetaLease2>,
    /// The hashes of revoked lease sets.
    pub revocations: Vec<[u8; 32]>,
    /// The detached signature, still empty while the lease set is being built.
    pub signature: Vec<u8>,
}

/// Appends the lease-set-family header shared by the standard LS2 and the meta LS2: the
/// identity, the timestamps, the flags, and the offline section.
fn write_common_header(
    out: &mut Vec<u8>,
    destination: &IdentityEx,
    published_secs: u32,
    expires_secs: u16,
    flags: u16,
    offline: &Option<OfflineKeys>,
) -> Result<()> {
    out.extend_from_slice(&destination.to_bytes());
    out.extend_from_slice(&published_secs.to_be_bytes());
    out.extend_from_slice(&expires_secs.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    match (offline, flags & LS2_FLAG_OFFLINE_KEYS != 0) {
        (Some(keys), true) => {
            out.extend_from_slice(&keys.signed_portion());
            out.extend_from_slice(&keys.signature);
        }
        (None, false) => {}
        (Some(_), false) => return Err(anyhow!("offline section without the flag")),
        (None, true) => return Err(anyhow!("offline flag without the section")),
    }
    Ok(())
}

impl MetaLeaseSet2 {
    /// The absolute expiration time, in seconds.
    pub fn expiration_secs(&self) -> u64 {
        self.published_secs as u64 + self.expires_secs as u64
    }

    /// Whether the lease set has expired by `now_secs`.
    pub fn is_expired_at(&self, now_secs: u64) -> bool {
        now_secs > self.expiration_secs()
    }

    /// Picks the best usable entry: one that is valid at `now_secs` and not revoked,
    /// taking the lowest cost and then the lowest hash, so the choice is deterministic
    /// and load balancing is left to be encoded in the entry costs by the publisher.
    pub fn pick_target(&self, now_secs: u64) -> Option<[u8; 32]> {
        self.entries
            .iter()
            .filter(|e| e.is_valid_at(now_secs))
            .filter(|e| !self.revocations.contains(&e.hash))
            .min_by_key(|e| (e.cost, e.hash))
            .map(|e| e.hash)
    }

    /// Whether the lease set relies on an offline (transient) signing key.
    pub fn has_offline_keys(&self) -> bool {
        self.flags & LS2_FLAG_OFFLINE_KEYS != 0
    }

    /// The serialized signed body **with** its leading store type byte.
    pub fn serialize_signed_portion(&self) -> Result<Vec<u8>> {
        let mut out = vec![NETDB_STORE_TYPE_META_LEASESET2];
        out.extend_from_slice(&self.serialize_fields()?);
        Ok(out)
    }

    /// The serialized buffer without the store type byte or the signature.
    pub fn serialize_fields(&self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(256);
        write_common_header(
            &mut out,
            &self.destination,
            self.published_secs,
            self.expires_secs,
            self.flags,
            &self.offline,
        )?;
        let properties_len: u16 = self
            .properties
            .len()
            .try_into()
            .map_err(|_| anyhow!("properties too long"))?;
        out.extend_from_slice(&properties_len.to_be_bytes());
        out.extend_from_slice(&self.properties);
        let num_entries: u8 = self
            .entries
            .len()
            .try_into()
            .map_err(|_| anyhow!("too many meta entries"))?;
        out.push(num_entries);
        for entry in &self.entries {
            out.extend_from_slice(&entry.hash);
            out.extend_from_slice(&entry.flags);
            out.push(entry.cost);
            out.extend_from_slice(&entry.expires_secs.to_be_bytes());
        }
        let num_revocations: u8 = self
            .revocations
            .len()
            .try_into()
            .map_err(|_| anyhow!("too many revocations"))?;
        out.push(num_revocations);
        for hash in &self.revocations {
            out.extend_from_slice(hash);
        }
        Ok(out)
    }

    /// Serializes the DatabaseStore value, the fields followed by the signature.
    pub fn serialize(&self) -> Result<Vec<u8>> {
        let expected = match &self.offline {
            Some(keys) => sig_len_for(keys.sig_type)
                .ok_or_else(|| anyhow!("unsupported transient key type {}", keys.sig_type))?,
            None => self.destination.signature_len(),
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

    /// Parses the DatabaseStore buffer, which carries no leading store type byte,
    /// without verifying the signature.
    pub fn parse(data: &[u8]) -> Result<Self> {
        let destination = IdentityEx::from_bytes(data)
            .ok_or_else(|| anyhow!("invalid destination in meta lease set"))?;
        let mut offset = destination.full_len();
        let published_secs = take_u32(data, &mut offset)?;
        let expires_secs = take_u16(data, &mut offset)?;
        let flags = take_u16(data, &mut offset)?;
        let offline = if flags & LS2_FLAG_OFFLINE_KEYS != 0 {
            Some(parse_offline_keys(
                data,
                &mut offset,
                destination.signature_len(),
            )?)
        } else {
            None
        };
        let properties_len = take_u16(data, &mut offset)? as usize;
        let properties = take(data, &mut offset, properties_len)?.to_vec();
        let num_entries = *take(data, &mut offset, 1)?.first().expect("checked");
        let mut entries = Vec::with_capacity(num_entries as usize);
        for _ in 0..num_entries {
            let mut hash = [0u8; 32];
            hash.copy_from_slice(take(data, &mut offset, 32)?);
            let mut entry_flags = [0u8; 3];
            entry_flags.copy_from_slice(take(data, &mut offset, 3)?);
            let cost = *take(data, &mut offset, 1)?.first().expect("checked");
            let entry_expires = take_u32(data, &mut offset)?;
            entries.push(MetaLease2::new(hash, entry_flags, cost, entry_expires));
        }
        let num_revocations = *take(data, &mut offset, 1)?.first().expect("checked");
        let mut revocations = Vec::with_capacity(num_revocations as usize);
        for _ in 0..num_revocations {
            let mut hash = [0u8; 32];
            hash.copy_from_slice(take(data, &mut offset, 32)?);
            revocations.push(hash);
        }
        let sig_len = match &offline {
            Some(keys) => sig_len_for(keys.sig_type)
                .ok_or_else(|| anyhow!("unsupported transient key type {}", keys.sig_type))?,
            None => destination.signature_len(),
        };
        let signature = take(data, &mut offset, sig_len)?.to_vec();
        if offset != data.len() {
            return Err(anyhow!(
                "{} trailing bytes after the meta lease set",
                data.len() - offset
            ));
        }
        Ok(Self {
            destination,
            published_secs,
            expires_secs,
            flags,
            offline,
            properties,
            entries,
            revocations,
            signature,
        })
    }

    /// Parses and verifies the signature chain, as [`LeaseSet2::parse_and_verify`]
    /// does.
    pub fn parse_and_verify(data: &[u8]) -> Result<Self> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Self::parse_and_verify_at(data, now)
    }

    /// [`Self::parse_and_verify`] with an explicit clock, used for the offline key
    /// expiry.
    pub fn parse_and_verify_at(data: &[u8], now_secs: u64) -> Result<Self> {
        let ls = Self::parse(data)?;
        // The same time sanity checks as the standard lease set apply here.
        let published = ls.published_secs as u64;
        if published + ls.expires_secs as u64
            > now_secs + LEASESET_EXPIRATION_TIME_THRESHOLD_SECS
        {
            return Err(anyhow!("meta lease set expiration is from the future"));
        }
        if now_secs > published + LEASESET_EXPIRATION_TIME_THRESHOLD_SECS {
            return Err(anyhow!("meta lease set published time is too old"));
        }
        // As with the standard set, there is no Ed25519-only gate: the full signature
        // dispatch of the destination key decides, and legacy DSA or ECDSA meta sets
        // are valid on the wire.
        if let Some(keys) = &ls.offline {
            keys.verify(&ls.destination, now_secs)?;
        }
        let signed_len = data.len() - ls.signature.len();
        let mut signed = Vec::with_capacity(signed_len + 1);
        signed.push(NETDB_STORE_TYPE_META_LEASESET2);
        signed.extend_from_slice(&data[..signed_len]);
        verify_final_signature(&signed, &ls.signature, &ls.offline, &ls.destination)?;
        Ok(ls)
    }
}

/// Builds and signs a MetaLeaseSet2 for `destination`, which must be Ed25519.
pub fn build_signed_meta_ls2(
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
        0,
        entries,
        revocations,
        properties,
    )
}

/// [`build_signed_meta_ls2`] with explicit flags; the inner meta lease set of an
/// encrypted LS2 carries `LS2_FLAG_PUBLISHED_ENCRYPTED`.
#[allow(clippy::too_many_arguments)]
pub fn build_signed_meta_ls2_with_flags(
    destination: &IdentityEx,
    signing_key: &SigningKey,
    published_secs: u32,
    expires_secs: u16,
    flags: u16,
    entries: &[MetaLease2],
    revocations: &[[u8; 32]],
    properties: &[u8],
) -> Result<Vec<u8>> {
    if destination.signing_key_type() != SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519 {
        return Err(anyhow!(
            "destination signing key type {} is not supported",
            destination.signing_key_type()
        ));
    }
    if flags & LS2_FLAG_OFFLINE_KEYS != 0 {
        return Err(anyhow!(
            "offline keys need build_signed_meta_ls2_offline"
        ));
    }
    let mut ls = MetaLeaseSet2 {
        destination: destination.clone(),
        published_secs,
        expires_secs,
        flags,
        offline: None,
        properties: properties.to_vec(),
        entries: entries.to_vec(),
        revocations: revocations.to_vec(),
        signature: Vec::new(),
    };
    let signed = ls.serialize_signed_portion()?;
    ls.signature = signing_key.sign(&signed).to_bytes().to_vec();
    ls.serialize()
}

#[cfg(test)]
mod tests;
