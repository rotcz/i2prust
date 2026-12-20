//! Client-facing implementations of the three principal I2P protocols, each
//! addressed to a different temperament of client application.
//!
//! **SAM**, the Simplified Anonymous Messaging protocol, is a text protocol
//! carried over TCP for applications that would speak to the network without
//! carrying its whole stack within themselves; it offers STREAM, DATAGRAM and RAW
//! session types, and it listens by default on port 7656.
//!
//! **I2CP**, the I2P Control Protocol, is a binary protocol over TCP through which
//! destinations, sessions and lease sets are managed, and its default port is
//! 7654.
//!
//! **BOB**, the Basic Open Bridge, is a plain text command protocol for managing
//! I2P tunnels, and it waits by default on port 2827.
//!
//! ## Architecture
//!
//! Each protocol lives in a bridge that listens on a TCP port and tends the client
//! connections arriving there; through callbacks a bridge reaches the router core
//! to send data and to look up destinations.
//!
//! ## Usage
//!
//! ```rust,no_run
//! use i2p_client::sam::{SamBridge, SamConfig};
//! use i2p_client::i2cp::{I2cpBridge, I2cpConfig};
//! use i2p_client::bob::{BobBridge, BobConfig};
//!
//! # async fn example() -> anyhow::Result<()> {
//! let sam = SamBridge::new(SamConfig::default());
//! let i2cp = I2cpBridge::new(I2cpConfig::default());
//! let bob = BobBridge::new(BobConfig::default());
//!
//! tokio::try_join!(
//!     sam.run(),
//!     i2cp.run(),
//!     bob.run(),
//! )?;
//! # Ok(())
//! # }
//! ```

pub mod activity;
pub mod bob;
pub mod cancel;
pub mod datagram;
pub mod destination;
pub mod http_proxy;
pub mod socks;
pub mod i2cp;
pub mod pump;
pub mod sam;

use std::sync::Arc;

use i2p_core::identity::IdentityEx;

/// A destination that a bridge's lookup callback has resolved from a host name,
/// held in whatever form the resolver could honestly give.
#[derive(Clone, Debug)]
#[allow(clippy::large_enum_variant)] // IdentityEx dominates; boxing would ripple through the bridge APIs.
pub enum ResolvedDest {
    /// This variant carries the full destination identity, as a base64 destination or
    /// an address-book answer.
    Identity(IdentityEx),
    /// This variant carries a bare destination hash, the form returned by b33 and ELS2
    /// resolution: the decrypted inner lease set has already been stored in the NetDB
    /// by the resolver, so the ordinary send path finds it under this hash.
    Hash([u8; 32]),
    /// The name is known, yet its lease set cannot be resolved just now: the
    /// destination publishes an **encrypted** lease set (ELS2), and the background b33
    /// lookup is still running, with roughly sixty seconds to wait.
    ///
    /// Returning [`Self::Identity`] in this state was what made the first page load
    /// of `stats.i2p` or `zzz.i2p` fail, for that identity has no store under its
    /// own hash and every stream towards it is doomed until the blinded set lands.
    /// A bridge does better to wait and poll: `resolve_destination_wait` treats
    /// this state as "keep polling", while the synchronous callers preserve their
    /// fast-fail behaviour.
    Pending,
}

impl ResolvedDest {
    /// The routing key, which is the destination hash, of this target; it stays `None`
    /// while resolution is still pending.
    pub fn hash(&self) -> Option<[u8; 32]> {
        match self {
            ResolvedDest::Identity(identity) => Some(*identity.ident_hash()),
            ResolvedDest::Hash(hash) => Some(*hash),
            ResolvedDest::Pending => None,
        }
    }
}

/// Result of asking a router bridge backend to resolve a 32-byte destination hash
/// to its full [`IdentityEx`].
#[derive(Clone, Debug)]
#[allow(clippy::large_enum_variant)]
pub enum DestinationResolve {
    /// Full destination identity was found locally (hosted registry or NetDB LeaseSet cache).
    Found(IdentityEx),
    /// An asynchronous NetDB LeaseSet lookup was started; caller may poll cache-only until found.
    Pending,
    /// Not found and no network lookup was initiated.
    NotFound,
}

/// This constant lists the local ports of a default I2P router installation, among
/// them the web console, I2CP, SAM, BOB, the HTTP proxy and the SOCKS proxy.
///
/// A client bridge that dials one of these ports turns an event initiated from the
/// I2P network into a request against the router's own control interfaces, a form
/// of SSRF recorded; the router replaces this list with the ports it was actually
/// configured to use.
pub const DEFAULT_ROUTER_SERVICE_PORTS: [u16; 6] = [7650, 7654, 7656, 2827, 4444, 4447];

/// This type is the host-name lookup callback that the SAM, I2CP, BOB and HTTP
/// bridges all share.
pub type LookupCb = Arc<dyn Fn(&str) -> Option<ResolvedDest> + Send + Sync>;

/// This function returns a process-wide broadcast fired whenever a host name
/// finishes resolving.
///
/// The router's b33 resolver signals it after installing a name-to-destination
/// alias, so a bridge awaiting an asynchronous resolution wakes at once rather than
/// paying a poll step each round; the fixed 400 ms step together with the
/// resolver's own 5 s tick could cost up to 5.4 s of time to first byte on the
/// first visit to an ELS2 site.
pub fn host_resolve_notify() -> Arc<tokio::sync::Notify> {
    static NOTIFY: std::sync::OnceLock<Arc<tokio::sync::Notify>> = std::sync::OnceLock::new();
    NOTIFY
        .get_or_init(|| Arc::new(tokio::sync::Notify::new()))
        .clone()
}

/// The public `{52 chars}.b32.i2p` name of a destination hash, which is the
/// address form shared by the console and its clients and which carries no key
/// material.
pub fn b32_address(hash: &[u8; 32]) -> String {
    format!("{}.b32.i2p", i2p_core::blinding::base32_encode(hash))
}
