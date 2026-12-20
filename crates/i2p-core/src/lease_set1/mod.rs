//! LeaseSet version 1 (store type 1) wire format.
//!
//! ```text
//! [destination: full IdentityEx]              (387+ bytes, cert included)
//! [encryption public key: 256]                (ElGamal -- legacy destinations)
//! [signing public key copy: signer key len]   (unused, right-aligned)
//! [num leases: 1]
//! [leases: num x 44]                          ([gateway:32][tunnel:4][end:8 ms])
//! [signature: signer signature len]           (over everything before it)
//! ```
//!
//! The signature is verified at parse time, and a lease set whose signature
//! fails is marked invalid, so an unverified LS1 is never stored or served.
//! This module follows the same rule and fails closed: signature types
//! without a verifier are rejected with a warning by [`IdentityEx::verify`].

use anyhow::{bail, Result};

use crate::identity::IdentityEx;

/// The size of a lease on the wire, composed of `[gateway:32][tunnel_id:4][end_date:8]`.
pub const LS1_LEASE_SIZE: usize = 44;
/// The size of the ElGamal encryption public key, since an LS1 always carries the full 256-byte key.
pub const LS1_ENCRYPTION_KEY_SIZE: usize = 256;
/// The largest number of leases that an LS1 may carry, as fixed by the published constants.
pub const MAX_NUM_LEASES: usize = 16;

/// A single lease of a version-1 lease set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lease1 {
    /// The router hash of the gateway.
    pub gateway: [u8; 32],
    /// The identifier of the inbound tunnel at the gateway.
    pub tunnel_id: u32,
    /// The expiration of the lease, in milliseconds since the Unix epoch.
    pub end_date_ms: u64,
}

/// A version-1 lease set that has been parsed and whose signature has been verified.
#[derive(Debug, Clone)]
pub struct LeaseSet1 {
    /// The destination that owns the leases, taken from the wire body.
    pub destination: IdentityEx,
    /// The leases, of which there are between 1 and 16 inclusive.
    pub leases: Vec<Lease1>,
    /// The signature of the owner, already verified.
    pub signature: Vec<u8>,
}

impl LeaseSet1 {
    /// Parses and verifies a version-1 lease set. The signature covers the
    /// whole body up to the signature field, and no unverified set is
    /// returned.
    pub fn parse_and_verify(buf: &[u8]) -> Result<Self> {
        let destination =
            IdentityEx::from_bytes(buf).ok_or_else(|| anyhow_bad("destination"))?;
        let identity_len = destination.full_len();
        // The body begins with the identity, then the 256-byte encryption
        // key, then a copy of the signing key.
        let mut off = identity_len + LS1_ENCRYPTION_KEY_SIZE + destination.signing_public_key_len();
        let count = *buf
            .get(off)
            .ok_or_else(|| anyhow_bad("lease count"))? as usize;
        off += 1;
        if count == 0 || count > MAX_NUM_LEASES {
            bail!("LS1: invalid lease count {count}");
        }
        let leases_end = off + count * LS1_LEASE_SIZE;
        if buf.len() < leases_end {
            bail!("LS1: truncated leases");
        }
        let mut leases = Vec::with_capacity(count);
        for i in 0..count {
            let l = off + i * LS1_LEASE_SIZE;
            let gateway: [u8; 32] = buf[l..l + 32].try_into().expect("32 bytes");
            let tunnel_id = u32::from_be_bytes(buf[l + 32..l + 36].try_into().expect("4 bytes"));
            let end_date_ms =
                u64::from_be_bytes(buf[l + 36..l + 44].try_into().expect("8 bytes"));
            leases.push(Lease1 {
                gateway,
                tunnel_id,
                end_date_ms,
            });
        }
        let sig_len = destination.signature_len();
        if buf.len() < leases_end + sig_len {
            bail!("LS1: truncated signature");
        }
        let signature = buf[leases_end..leases_end + sig_len].to_vec();
        if !destination.verify(&buf[..leases_end], &signature) {
            bail!("LS1: signature verification failed");
        }
        Ok(Self {
            destination,
            leases,
            signature,
        })
    }

    /// The latest lease end date, in milliseconds since the Unix epoch.
    ///
    /// The published rule stores an LS1 in the network database only when the
    /// maximum lease end date is later than that of the stored copy, and the
    /// expiration of the set is likewise derived from that maximum. Taking
    /// the minimum here once made a set with one short lease appear expired
    /// and allowed a replayed set with a longer lease to win.
    pub fn expiration_ms(&self) -> u64 {
        self.leases
            .iter()
            .map(|l| l.end_date_ms)
            .max()
            .unwrap_or(0)
    }
}

fn anyhow_bad(what: &str) -> anyhow::Error {
    anyhow::anyhow!("LS1: bad {what}")
}

#[cfg(test)]
mod tests;
