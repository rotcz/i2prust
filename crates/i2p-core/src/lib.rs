pub mod destination;
pub mod blinding;
pub mod els2;
pub mod i2p_base64;
pub mod identity;
pub mod lease_manager;
pub mod lease_set;
pub mod lease_set1;
pub mod ls2;
pub mod net;
pub mod router_info;
pub mod service_record;
pub mod types;

/// Re-exports the Ed25519 signing library for dependents that need to sign
/// lease sets or destinations.
pub use ed25519_dalek;

pub use identity::{IdentityEx, StandardIdentity, STANDARD_IDENTITY_SIZE};
pub use identity::{
    CERTIFICATE_TYPE_KEY, CERTIFICATE_TYPE_NULL, CRYPTO_KEY_TYPE_ECIES_X25519_AEAD,
    CRYPTO_KEY_TYPE_ELGAMAL, SIGNING_KEY_TYPE_DSA_SHA1, SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519,
};
pub use lease_set::{Lease, LeaseSet, TunnelId};
pub use router_info::{Address, RouterInfo, Transport, VerifiedRouterInfo};
pub use types::{PeerId, RouterHash};
