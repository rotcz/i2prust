//! A LeaseSet is a set of leases, each represented by a `Lease`, through
//! which a destination receives messages over a tunnel.
//!
//! An I2P LeaseSet contains the RouterHash of the router where the tunnel
//! ends, the four-byte TunnelId used for routing on that router, the start
//! and end times of the lease, and the owner's signature, which covers the
//! leases.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// A four-byte tunnel identifier, carried in the I2P wire format as a big-endian `u32`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct TunnelId(pub u32);

impl TunnelId {
    pub const fn new(id: u32) -> Self {
        Self(id)
    }

    pub fn to_be_bytes(self) -> [u8; 4] {
        self.0.to_be_bytes()
    }

    pub fn from_be_bytes(bytes: [u8; 4]) -> Self {
        Self(u32::from_be_bytes(bytes))
    }
}

impl std::fmt::Display for TunnelId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// A single lease, the permission to send messages through one tunnel.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Lease {
    /// The router hash of the far end of the tunnel, the gateway that leads towards us.
    pub tunnel_gw: [u8; 32],
    /// The tunnel identifier at the destination router.
    pub tunnel_id: TunnelId,
    /// The start time of the lease, in milliseconds since the Unix epoch.
    pub start_ms: u64,
    /// The end time of the lease, in milliseconds since the Unix epoch.
    pub end_ms: u64,
}

impl Lease {
    /// Creates a new lease that begins now and lasts for the given `ttl`.
    pub fn new(tunnel_gw: [u8; 32], tunnel_id: TunnelId, ttl: Duration) -> Self {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        Self {
            tunnel_gw,
            tunnel_id,
            start_ms: now,
            end_ms: now + ttl.as_millis() as u64,
        }
    }

    /// Checks whether the lease is active at the present moment.
    pub fn is_valid(&self) -> bool {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        now >= self.start_ms && now < self.end_ms
    }

    /// Serializes the lease into the I2P wire format, whose fields of 32, 4, 8 and 8 bytes follow one another in that order.
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(32 + 4 + 8 + 8);
        out.extend_from_slice(&self.tunnel_gw);
        out.extend_from_slice(&self.tunnel_id.to_be_bytes());
        out.extend_from_slice(&self.start_ms.to_be_bytes());
        out.extend_from_slice(&self.end_ms.to_be_bytes());
        out
    }

    /// Deserializes a lease from the I2P wire format.
    pub fn deserialize(data: &[u8]) -> Result<Self> {
        if data.len() < 52 {
            return Err(anyhow!("Lease data too short: {} < 52", data.len()));
        }
        let mut gw = [0u8; 32];
        gw.copy_from_slice(&data[0..32]);
        let tid = TunnelId(u32::from_be_bytes([data[32], data[33], data[34], data[35]]));
        let start = u64::from_be_bytes([
            data[36], data[37], data[38], data[39], data[40], data[41], data[42], data[43],
        ]);
        let end = u64::from_be_bytes([
            data[44], data[45], data[46], data[47], data[48], data[49], data[50], data[51],
        ]);
        Ok(Self {
            tunnel_gw: gw,
            tunnel_id: tid,
            start_ms: start,
            end_ms: end,
        })
    }
}

/// A LeaseSet, the collection of leases belonging to one destination.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeaseSet {
    /// The public key of the destination, 32 bytes in length.
    pub dest_key: [u8; 32],
    /// The signature of the owner, which is 64 bytes for EdDSA.
    pub signature: Vec<u8>,
    /// The leases, of which there are up to 16 in practice.
    pub leases: Vec<Lease>,
}

impl LeaseSet {
    /// Creates a new LeaseSet whose signature field is still empty.
    pub fn new(dest_key: [u8; 32], leases: Vec<Lease>) -> Self {
        Self {
            dest_key,
            signature: Vec::new(),
            leases,
        }
    }

    /// Attaches the signature of the owner to the set.
    pub fn sign(&mut self, signature: Vec<u8>) {
        self.signature = signature;
    }

    /// Reports whether at least one lease is currently active.
    pub fn has_valid_lease(&self) -> bool {
        self.leases.iter().any(|l| l.is_valid())
    }

    /// Serializes the LeaseSet as `[dest_key:32][count:1][leases...][sig_len:2][sig]`, in that order.
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.dest_key);
        out.push(self.leases.len() as u8);
        for lease in &self.leases {
            out.extend_from_slice(&lease.serialize());
        }
        out.extend_from_slice(&(self.signature.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.signature);
        out
    }

    /// Deserializes a LeaseSet from its binary format.
    pub fn deserialize(data: &[u8]) -> Result<Self> {
        if data.len() < 32 + 1 {
            return Err(anyhow!("LeaseSet data too short"));
        }
        let mut dest_key = [0u8; 32];
        dest_key.copy_from_slice(&data[0..32]);
        let lease_count = data[32] as usize;
        let mut pos = 33;
        let mut leases = Vec::with_capacity(lease_count);
        for _ in 0..lease_count {
            if pos + 52 > data.len() {
                return Err(anyhow!("Lease truncated at offset {}", pos));
            }
            let lease = Lease::deserialize(&data[pos..pos + 52])?;
            leases.push(lease);
            pos += 52;
        }
        if pos + 2 > data.len() {
            return Err(anyhow!("Missing signature length"));
        }
        let sig_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
        pos += 2;
        if pos + sig_len > data.len() {
            return Err(anyhow!("Signature truncated"));
        }
        let signature = data[pos..pos + sig_len].to_vec();
        Ok(Self {
            dest_key,
            signature,
            leases,
        })
    }
}

#[cfg(test)]
mod tests;
