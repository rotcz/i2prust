use serde::{Deserialize, Serialize};

/// A router's thirty-two-byte hash, the SHA-256 digest taken over its serialized
/// `RouterIdentity`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct RouterHash(pub [u8; 32]);

impl RouterHash {
    /// Builds a `RouterHash` from thirty-two raw bytes, taking them exactly as they are
    /// given.
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Computes the `RouterHash` of an `IdentityEx`, hashing the identity exactly as it
    /// is serialized, so that the digest and the published bytes agree.
    pub fn from_identity(identity: &crate::identity::IdentityEx) -> Self {
        let hash = identity.ident_hash();
        Self(*hash)
    }

    /// Borrows the underlying bytes without copying them.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Renders the hash in I2P base64, the standard textual form in which a
    /// `RouterHash` travels through configuration and logs.
    pub fn to_base64(&self) -> String {
        crate::i2p_base64::encode(self.0)
    }

    /// Decodes a `RouterHash` from I2P base64, whose alphabet is `A-Za-z0-9-~`.
    pub fn from_base64(s: &str) -> Result<Self, base64::DecodeError> {
        let bytes = crate::i2p_base64::decode(s)?;
        if bytes.len() != 32 {
            return Err(base64::DecodeError::InvalidLength(bytes.len()));
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        Ok(Self(out))
    }
}

impl std::fmt::Display for RouterHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.to_base64())
    }
}

impl From<[u8; 32]> for RouterHash {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

/// A peer identifier of thirty-two bytes, naming either a router hash or a destination.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct PeerId(pub [u8; 32]);

impl PeerId {
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl From<[u8; 32]> for PeerId {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl From<RouterHash> for PeerId {
    fn from(hash: RouterHash) -> Self {
        Self(hash.0)
    }
}

#[cfg(test)]
mod tests;
