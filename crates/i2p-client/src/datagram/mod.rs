//! I2P datagram transport, carrying the connectionless messages of I2CP.
//!
//! Datagrams ride inside I2CP-enveloped DataMessages, framed as
//! `[size:4][gzip]` (see [`i2p_i2np::i2cp`]), and they come in four wire
//! flavours, each selected by the protocol byte of the envelope. Protocol 17,
//! datagram1, carries the inner message `[identity][signature][payload]` and
//! authenticates it with a signature over the payload, with the DSA case
//! signing `SHA256(payload)`. Protocol 19, datagram2, carries
//! `[identity][flags:2][options*][offline?][payload][signature]` and signs over
//! `recipient_hash || flags || options || offline || payload`. Protocol 20,
//! datagram3, carries `[ident_hash:32][flags:2][options*][payload]` and is
//! authenticated by the ratchet session, whose sender lease-set static key must
//! equal the remote static key of the delivering session. Protocol 18, raw,
//! carries just `[payload]`, has no authentication at all, and is delivered to
//! raw receivers only.
//!
//! The byte `flags[1]` holds the version in its low nibble (`0x02` for
//! datagram2 and `0x03` for datagram3), together with `0x10` when an options
//! blob follows and `0x20` when an offline (transient) signature is present.
//! The options blob follows the mapping framing
//! `[u16 be total][len || name || '=' || len || value || ';']...`, and the
//! offline block,
//! `expires:4 || key type:2 || transient pubkey || identity signature`,
//! precedes the payload.
//!
//! Whenever the remote static key of the delivering ratchet session matches the
//! sender's lease set, the datagram1 and datagram2 signatures are **not**
//! verified, because the ratchet already authenticates the sender; the caller
//! passes that relation in through [`PeerAuth`]. Even along this path the
//! offline block is still measured, so that the payload offset remains exact.
//!
//! Receiver dispatch keeps per-port receivers beside a default receiver, with
//! raw receivers held separately, as the two families of subscribers require.
//!
//! Inbound processing is split into two phases: [`DatagramService::prepare`]
//! decodes the I2CP envelope, parses the message and verifies the signature
//! *without* the service lock, and then [`DatagramService::dispatch`] selects the
//! receiver, records the peer's wire version and builds the event under a short
//! critical section, after which the receiver is invoked through
//! [`DatagramDelivery::deliver`]. One authenticated datagram therefore produces
//! exactly one event, and the receiver registry, the `peer_version` map read by
//! outbound sends, and the signature check never share a lock.
//!
//! `MAX_DATAGRAM_SIZE` is the single source of truth for the protocol limit; SAM
//! applies its own, smaller client-facing cap (see `sam::MAX_SAM_DATAGRAM_SIZE`).
//! The decompressed envelope admits [`MAX_DATAGRAM_ENVELOPE_SIZE`] bytes, so that a
//! maximum-size payload together with its headers always decodes.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use anyhow::{anyhow, bail, Result};
use i2p_core::ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};
use i2p_core::identity::{
    IdentityEx, SIGNING_KEY_TYPE_DSA_SHA1, SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519,
};

/// The maximum datagram payload size, 32768 bytes, which is the protocol's
/// published limit for a single datagram.
pub const MAX_DATAGRAM_SIZE: usize = 32768;

/// The bound for the *decompressed* I2CP envelope of a datagram, which must hold
/// the payload together with the sender identity, flags, options, an offline block
/// and the signature. Without that headroom, a maximum-size datagram produced by
/// this stack could not be decoded again.
pub const MAX_DATAGRAM_ENVELOPE_SIZE: usize = MAX_DATAGRAM_SIZE + 1024;

/// The upper bound of the per-peer wire-version map. Each entry is merely a hint
/// for reply version selection, and the oldest activity is evicted first through a
/// `BTreeSet` keyed by last-seen time, so that authenticated senders cannot grow
/// the map without limit.
pub const MAX_PEER_VERSIONS: usize = 4096;

/// The minimum length of a datagram2 message, below which the bytes cannot form
/// one.
const DATAGRAM2_MIN_SIZE: usize = 433;

/// The smallest byte count that a datagram3 message can have; anything shorter
/// is refused at once.
const DATAGRAM3_MIN_SIZE: usize = 34;

/// The `flags[1]` bit that announces an options blob immediately after the
/// flags.
const FLAG_OPTIONS: u8 = 0x10;

/// The `flags[1]` bit that marks an offline (transient-key) signature; only
/// datagram2 carries it.
const FLAG_OFFLINE_SIGNATURE: u8 = 0x20;

/// The low nibble of `flags[1]`, which carries the datagram2 wire version.
const DATAGRAM2_VERSION: u8 = 0x02;
const FLAG_VERSION_MASK: u8 = 0x0F;

/// The wire version of a datagram, distinguishing the three protocol flavours
/// that carry a version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatagramVersion {
    /// `datagram1` (protocol 17) is authenticated by a signature over its
    /// payload.
    V1,
    /// `datagram2` (protocol 19) is authenticated by a signature and carries
    /// flags and optional options.
    V2,
    /// `datagram3` (protocol 20) is authenticated solely by the ratchet session
    /// that delivered it.
    V3,
}

impl DatagramVersion {
    /// The I2CP protocol byte that identifies this version on the wire.
    pub fn protocol_type(self) -> u8 {
        match self {
            Self::V1 => i2p_i2np::i2cp::PROTOCOL_TYPE_DATAGRAM,
            Self::V2 => i2p_i2np::i2cp::PROTOCOL_TYPE_DATAGRAM2,
            Self::V3 => i2p_i2np::i2cp::PROTOCOL_TYPE_DATAGRAM3,
        }
    }

    /// Maps an I2CP protocol byte back to the datagram version it denotes, or
    /// to `None` when it denotes no version.
    pub fn from_protocol(protocol: u8) -> Option<Self> {
        match protocol {
            i2p_i2np::i2cp::PROTOCOL_TYPE_DATAGRAM => Some(Self::V1),
            i2p_i2np::i2cp::PROTOCOL_TYPE_DATAGRAM2 => Some(Self::V2),
            i2p_i2np::i2cp::PROTOCOL_TYPE_DATAGRAM3 => Some(Self::V3),
            _ => None,
        }
    }
}

/// An inbound datagram in the form in which a receiver is handed it.
#[derive(Debug, Clone)]
pub struct DatagramEvent {
    /// The wire version observed, or `None` when the datagram was raw.
    pub version: Option<DatagramVersion>,
    /// The full identity bytes of the sender for datagram1 and datagram2, and
    /// for datagram3 when the sender's lease set was known; the vector is empty
    /// when the identity is unknown.
    pub from_identity: Vec<u8>,
    /// The destination hash of the sender, all zeros in the case of a raw
    /// datagram.
    pub from_hash: [u8; 32],
    /// The sender's port, as carried by the I2CP `fromPort` field.
    pub from_port: u16,
    /// The receiver port to which the datagram was addressed, taken from the
    /// I2CP `toPort` field.
    pub to_port: u16,
    /// The application payload, with any options already removed.
    pub payload: Vec<u8>,
    /// The raw options blob in mapping framing when the options flag was set,
    /// left unparsed for the receiver.
    pub options: Option<Vec<u8>>,
}

/// The idle time after which a peer is forgotten: ten minutes, expressed in
/// milliseconds.
pub const DATAGRAM_PEER_MAX_IDLE_MS: u64 = 10 * 60 * 1000;

/// Returns the current time in milliseconds since the Unix epoch.
fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// The callback type of a datagram receiver, shared by ordinary and raw
/// receivers alike.
pub type DatagramReceiver = Arc<dyn Fn(DatagramEvent) + Send + Sync>;

/// The ratchet-session context of the DataMessage that carried a datagram.
///
/// When the remote static key of the delivering ECIES ratchet session matches
/// the sender's lease set, the datagram is taken as authenticated and the
/// signature check is skipped.
#[derive(Debug, Clone, Default)]
pub struct PeerAuth {
    /// The remote static key of the delivering ratchet session, when such a
    /// session exists.
    pub static_key: Option<[u8; 32]>,
    /// The destination hash that owns [`Self::static_key`], taken from the
    /// adopted remote lease set, or `None` when the peer is unknown to us.
    pub dest: Option<[u8; 32]>,
    /// The full identity carried by that lease set, offered to datagram3
    /// receivers as the sender identity.
    pub identity: Option<Vec<u8>>,
    /// The ratchet static key advertised by the cached lease set of
    /// [`Self::dest`].
    ///
    /// A reverse-map entry alone is not proof, since a stale entry, or one written
    /// before a re-key, would let a session holding the old key skip the signature
    /// check for a destination it does not actually own. The session key must equal
    /// the key of the lease set from which the datagram claims to come, re-derived
    /// from that lease set at verification time.
    pub ls_key: Option<[u8; 32]>,
}

impl PeerAuth {
    /// Reports whether the delivering session authenticates `hash`, meaning
    /// that the peer's own static key from its lease set is bound to a live
    /// ratchet session.
    fn authenticates(&self, hash: &[u8; 32]) -> bool {
        let (Some(static_key), Some(dest), Some(ls_key)) =
            (self.static_key, self.dest, self.ls_key)
        else {
            return false;
        };
        if dest != *hash || static_key != ls_key {
            return false;
        }
        match self.identity.as_deref().and_then(IdentityEx::from_bytes) {
            Some(identity) => identity.ident_hash() == hash,
            None => false,
        }
    }
}

/// An inbound datagram that has been parsed and authenticated but for which no
/// receiver has yet been chosen.
///
/// It is built by [`DatagramService::prepare`] without the service lock, with
/// the payload, identity and options already carved out of the decoded body, so
/// that [`DatagramService::dispatch`] need only consult the registry. Its
/// fields are private because the port and the sender identity are exactly what
/// the signature covered, and no later caller may retarget the datagram to
/// another subscription.
#[derive(Debug)]
pub struct PreparedDatagram {
    version: Option<DatagramVersion>,
    raw: bool,
    from_identity: Vec<u8>,
    from_hash: [u8; 32],
    from_port: u16,
    to_port: u16,
    payload: Vec<u8>,
    options: Option<Vec<u8>>,
}

impl PreparedDatagram {
    /// The wire version of the datagram, or `None` when it was raw.
    pub fn version(&self) -> Option<DatagramVersion> {
        self.version
    }

    /// The destination hash of the sender, left all-zero for a raw datagram.
    pub fn from_hash(&self) -> &[u8; 32] {
        &self.from_hash
    }

    /// The port of the receiver that the sender addressed.
    pub fn to_port(&self) -> u16 {
        self.to_port
    }

    /// The application payload, with the options excluded.
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }
}

/// The verdict that [`DatagramService::prepare`] reaches on a DataMessage body.
#[derive(Debug)]
#[must_use = "a prepared datagram must still be dispatched or explicitly dropped"]
pub enum InboundDatagram {
    /// The body does not carry a datagram protocol, so other consumers may
    /// claim it.
    NotDatagram,
    /// A datagram protocol whose message was dropped after a parse or
    /// authentication failure; the body must not fall through to other
    /// consumers.
    Dropped,
    /// The message has been parsed and authenticated and is ready to be passed
    /// to [`DatagramService::dispatch`].
    Ready(PreparedDatagram),
}

/// An authenticated datagram bound, at dispatch time, to the receiver registered
/// for its port and ready to be handed over.
///
/// Building it is the last step that needs the service lock, and the receiver
/// callback runs only after the lock is released, so a slow or backlogged
/// receiver, whether a SAM socket that stopped reading or a full SOCKS relay
/// buffer, cannot stall outbound version lookups or receiver registration. The
/// binding is fixed at dispatch, so a SOCKS association that unsubscribes and a
/// new one that reuses its port can never capture an event that belonged to the
/// old subscription.
pub struct DatagramDelivery {
    receiver: DatagramReceiver,
    event: DatagramEvent,
}

impl DatagramDelivery {
    /// Hands the event to its receiver; exactly one event is produced for each
    /// authenticated datagram, since `dispatch` builds at most one delivery and
    /// this method consumes it.
    ///
    /// Receiver callbacks must not block: SAM uses a bounded `try_send` and the
    /// SOCKS relay a non-blocking `try_send_to`.
    pub fn deliver(self) {
        (self.receiver)(self.event);
    }
}

/// The receivers of one datagram service, gathered behind a short synchronous
/// lock.
///
/// The SOCKS UDP hooks must register and unregister from a **synchronous**
/// callback, while the service itself lives behind a `tokio::sync::Mutex`. Taking
/// that mutex from the callback meant spinning on `try_lock` and `yield_now`, and a
/// single lost race during unregister could leave a dead association's receiver
/// registered forever. The registry is therefore shared through `Arc`, locked only
/// for the map access itself and never held across an `await`.
#[derive(Default)]
pub struct ReceiverRegistry {
    receivers: HashMap<u16, DatagramReceiver>,
    default_receiver: Option<DatagramReceiver>,
    raw_receivers: HashMap<u16, DatagramReceiver>,
    default_raw_receiver: Option<DatagramReceiver>,
}

impl ReceiverRegistry {
    /// Registers a receiver for `port`, replacing any receiver already bound to
    /// it.
    pub fn set(&mut self, port: u16, receiver: DatagramReceiver) {
        self.receivers.insert(port, receiver);
    }

    /// Registers the default receiver, which takes any datagram whose port has
    /// no receiver of its own.
    pub fn set_default(&mut self, receiver: DatagramReceiver) {
        self.default_receiver = Some(receiver);
    }

    /// Registers a raw receiver for `port`, replacing any raw receiver already
    /// bound to it.
    pub fn set_raw(&mut self, port: u16, receiver: DatagramReceiver) {
        self.raw_receivers.insert(port, receiver);
    }

    /// Registers the default raw receiver, to which unmatched raw datagrams are
    /// directed.
    pub fn set_default_raw(&mut self, receiver: DatagramReceiver) {
        self.default_raw_receiver = Some(receiver);
    }

    /// Removes the receiver registered for `port` and reports whether one was
    /// actually there.
    pub fn remove(&mut self, port: u16) -> bool {
        self.receivers.remove(&port).is_some()
    }

    /// Removes the raw receiver registered for `port`, answering `true` only
    /// when one existed.
    pub fn remove_raw(&mut self, port: u16) -> bool {
        self.raw_receivers.remove(&port).is_some()
    }

    /// Reports whether any receiver, port-specific or default, could accept a
    /// datagram for `port`.
    pub fn has(&self, port: u16) -> bool {
        self.receivers.contains_key(&port) || self.default_receiver.is_some()
    }

    /// Returns the receiver that handles a datagram for `port`, or `None` when
    /// nobody listens for it.
    pub fn find(&self, port: u16, raw: bool) -> Option<DatagramReceiver> {
        if raw {
            self.raw_receivers
                .get(&port)
                .or(self.default_raw_receiver.as_ref())
                .cloned()
        } else {
            self.receivers
                .get(&port)
                .or(self.default_receiver.as_ref())
                .cloned()
        }
    }
}

/// The datagram service of one destination: a receiver registry together with
/// the wire versions observed from each peer, recorded on receipt and consulted
/// when choosing the version of replies.
#[derive(Default)]
pub struct DatagramService {
    /// The registry is shared with the SOCKS UDP hooks, which cannot take the async
    /// lock of the service.
    receivers: Arc<std::sync::RwLock<ReceiverRegistry>>,
    peer_versions: HashMap<[u8; 32], DatagramVersion>,
    /// The last activity time of each peer, in milliseconds since the epoch,
    /// kept for the idle prune.
    peer_last_seen: HashMap<[u8; 32], u64>,
    /// An index of `(last_seen, peer)` pairs, giving O(log n) least-recently-used
    /// eviction both to the idle prune and to the [`MAX_PEER_VERSIONS`] bound.
    peer_order: BTreeSet<(u64, [u8; 32])>,
    /// The time of the last idle prune, which rate-limits pruning along the
    /// receive path.
    last_prune_ms: u64,
}

impl DatagramService {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the shared receiver registry, so that a synchronous hook such as
    /// SOCKS UDP can register and unregister without the async service lock.
    pub fn receivers(&self) -> Arc<std::sync::RwLock<ReceiverRegistry>> {
        Arc::clone(&self.receivers)
    }

    /// Registers a receiver for `port` on the shared registry.
    pub fn set_receiver(&mut self, port: u16, receiver: DatagramReceiver) {
        if let Ok(mut r) = self.receivers.write() {
            r.set(port, receiver);
        }
    }

    /// Registers the default receiver, consulted whenever no receiver matches
    /// the port.
    pub fn set_default_receiver(&mut self, receiver: DatagramReceiver) {
        if let Ok(mut r) = self.receivers.write() {
            r.set_default(receiver);
        }
    }

    /// Registers a raw receiver for `port` on the shared registry.
    pub fn set_raw_receiver(&mut self, port: u16, receiver: DatagramReceiver) {
        if let Ok(mut r) = self.receivers.write() {
            r.set_raw(port, receiver);
        }
    }

    /// Registers the default raw receiver, the fallback for raw datagrams.
    pub fn set_default_raw_receiver(&mut self, receiver: DatagramReceiver) {
        if let Ok(mut r) = self.receivers.write() {
            r.set_default_raw(receiver);
        }
    }

    /// Removes the receiver registered for `port`, returning `false` if the
    /// port had none.
    pub fn remove_receiver(&mut self, port: u16) -> bool {
        self.receivers
            .write()
            .map(|mut r| r.remove(port))
            .unwrap_or(false)
    }

    /// Removes the raw receiver registered for `port`, returning whether one
    /// was present.
    pub fn remove_raw_receiver(&mut self, port: u16) -> bool {
        self.receivers
            .write()
            .map(|mut r| r.remove_raw(port))
            .unwrap_or(false)
    }

    /// Reports whether any receiver could accept a datagram addressed to
    /// `port`.
    pub fn has_receiver(&self, port: u16) -> bool {
        self.receivers.read().map(|r| r.has(port)).unwrap_or(false)
    }

    /// True when any per-port, raw or default receiver is registered, as
    /// happens while a SOCKS5 UDP ASSOCIATE session is active and must not be
    /// disrupted by idle destination rotation.
    pub fn has_active_receivers(&self) -> bool {
        self.receivers
            .read()
            .map(|r| {
                !r.receivers.is_empty()
                    || !r.raw_receivers.is_empty()
                    || r.default_receiver.is_some()
            })
            .unwrap_or(false)
    }

    /// Returns the wire version last observed from `peer`, if any was ever
    /// recorded.
    pub fn peer_version(&self, peer: &[u8; 32]) -> Option<DatagramVersion> {
        self.peer_versions.get(peer).copied()
    }

    /// Records the wire version observed from `peer` and refreshes its place in
    /// the idle order.
    pub fn set_peer_version(&mut self, peer: [u8; 32], version: DatagramVersion) {
        let now = now_ms();
        self.set_peer_version_at(peer, version, now);
    }

    /// Performs [`Self::set_peer_version`] at an explicit time, which lets
    /// tests place activity in the past.
    #[doc(hidden)]
    pub fn set_peer_version_at(&mut self, peer: [u8; 32], version: DatagramVersion, now: u64) {
        if let Some(old) = self.peer_last_seen.insert(peer, now) {
            self.peer_order.remove(&(old, peer));
        }
        self.peer_versions.insert(peer, version);
        self.peer_order.insert((now, peer));
        while self.peer_versions.len() > MAX_PEER_VERSIONS {
            let Some(&(seen, oldest)) = self.peer_order.iter().next() else {
                break;
            };
            self.peer_order.remove(&(seen, oldest));
            if self.peer_last_seen.get(&oldest) == Some(&seen) {
                self.peer_versions.remove(&oldest);
                self.peer_last_seen.remove(&oldest);
            }
        }
        self.prune_if_due(now);
    }

    /// Returns the number of peers that currently have a recorded wire version,
    /// for diagnostics and tests.
    pub fn peer_count(&self) -> usize {
        self.peer_versions.len()
    }

    /// Drops every peer idle for [`DATAGRAM_PEER_MAX_IDLE_MS`] and returns how
    /// many were removed. It is called from the receive path at most once a
    /// minute, so no periodic task is needed, and it may also be called from a
    /// tick.
    ///
    /// The LRU index makes the work incremental: only the expired prefix is
    /// touched, never the whole map.
    pub fn prune_peers(&mut self, now: u64) -> usize {
        self.last_prune_ms = now;
        let mut removed = 0;
        while let Some(&(seen, peer)) = self.peer_order.iter().next() {
            if now.saturating_sub(seen) < DATAGRAM_PEER_MAX_IDLE_MS {
                break;
            }
            self.peer_order.remove(&(seen, peer));
            if self.peer_last_seen.get(&peer) == Some(&seen) {
                self.peer_versions.remove(&peer);
                self.peer_last_seen.remove(&peer);
                removed += 1;
            }
        }
        if removed > 0 {
            tracing::debug!(removed, "datagram: pruned idle peers");
        }
        removed
    }

    /// Runs [`Self::prune_peers`] when a minute has passed since the previous
    /// run, and otherwise does nothing.
    fn prune_if_due(&mut self, now: u64) {
        if now.saturating_sub(self.last_prune_ms) >= 60_000 {
            self.prune_peers(now);
        }
    }

    fn find_receiver(&self, to_port: u16, raw: bool) -> Option<DatagramReceiver> {
        self.receivers
            .read()
            .ok()
            .and_then(|r| r.find(to_port, raw))
    }

    /// Handles an inbound DataMessage body, the decrypted garlic clove payload,
    /// and returns `true` when the body carried a datagram protocol, whether it
    /// was delivered or dropped after a parse or authentication failure.
    ///
    /// Streaming, protocol 6, and unknown protocols return `false` so that the
    /// caller may try other consumers.
    ///
    /// This convenience path combines [`Self::prepare`], [`Self::dispatch`] and
    /// delivery for tests and for callers that already hold the service
    /// exclusively; the async router path splits the phases so that the lock
    /// never covers the cryptography.
    pub fn handle_data_message(
        &mut self,
        body: &[u8],
        peer: &PeerAuth,
        own_dest_hash: &[u8; 32],
    ) -> bool {
        match Self::prepare(body, peer, own_dest_hash) {
            InboundDatagram::NotDatagram => false,
            InboundDatagram::Dropped => true,
            InboundDatagram::Ready(datagram) => {
                if let Some(delivery) = self.dispatch(datagram) {
                    delivery.deliver();
                }
                true
            }
        }
    }

    /// Decodes and authenticates an inbound DataMessage body **without the service
    /// lock**.
    ///
    /// The I2CP envelope is inflated, the message parsed and the signature
    /// checked over immutable bytes here; nothing in this function touches the
    /// receiver registry or the peer-version map, so verification never queues
    /// behind an outbound send or a receiver registration.
    ///
    /// Verification is a plain signature check over one contiguous message
    /// slice, with no `spawn_blocking` and no task per message. Its concurrency
    /// is therefore the caller's: the router feeds datagrams from its bounded
    /// inbound dispatcher, so the CPU spent here is bounded by the size of that
    /// dispatcher rather than by the number of peers.
    ///
    /// `own_dest_hash` is the hash of the receiving destination, because Datagram2
    /// signs over the **recipient** hash, which is what stops a datagram from being
    /// replayed to a third destination.
    pub fn prepare(body: &[u8], peer: &PeerAuth, own_dest_hash: &[u8; 32]) -> InboundDatagram {
        let Some((from_port, to_port, protocol, payload)) =
            i2p_i2np::i2cp::decode_i2cp_payload(body, MAX_DATAGRAM_ENVELOPE_SIZE)
        else {
            return InboundDatagram::NotDatagram;
        };
        Self::prepare_decoded(
            from_port,
            to_port,
            protocol,
            payload,
            peer,
            own_dest_hash,
        )
    }

    /// Applies [`Self::prepare`] to an envelope that the dispatcher has already
    /// inflated and routed by its protocol byte, so that each message is gunzipped
    /// only once.
    pub fn prepare_decoded(
        from_port: u16,
        to_port: u16,
        protocol: u8,
        payload: Vec<u8>,
        peer: &PeerAuth,
        own_dest_hash: &[u8; 32],
    ) -> InboundDatagram {
        match DatagramVersion::from_protocol(protocol) {
            Some(DatagramVersion::V1) => prepare_v1(from_port, to_port, payload, peer),
            Some(DatagramVersion::V2) => {
                prepare_v2(from_port, to_port, payload, peer, own_dest_hash)
            }
            Some(DatagramVersion::V3) => prepare_v3(from_port, to_port, payload, peer),
            None if protocol == i2p_i2np::i2cp::PROTOCOL_TYPE_RAW => {
                InboundDatagram::Ready(PreparedDatagram {
                    version: None,
                    raw: true,
                    from_identity: Vec::new(),
                    from_hash: [0u8; 32],
                    from_port,
                    to_port,
                    payload,
                    options: None,
                })
            }
            None => InboundDatagram::NotDatagram,
        }
    }

    /// Chooses the receiver, records the peer's wire version and builds the event,
    /// all within the caller's short critical section.
    ///
    /// The registry and the version map are updated in one step, so a
    /// concurrent `set_receiver` or `remove_receiver` either wins, sending the
    /// datagram to the new receiver or to none, or loses, in which case the
    /// chosen receiver still receives exactly one event; it never does both.
    /// The receiver itself is invoked by [`DatagramDelivery::deliver`], once
    /// the lock has been released.
    pub fn dispatch(&mut self, datagram: PreparedDatagram) -> Option<DatagramDelivery> {
        let PreparedDatagram {
            version,
            raw,
            from_identity,
            from_hash,
            from_port,
            to_port,
            payload,
            options,
        } = datagram;
        // Only an authenticated datagram may teach the service a peer's
        // version, so replies continue to address a peer in the version it has
        // proved it speaks.
        if let Some(version) = version {
            self.set_peer_version(from_hash, version);
        }
        let Some(receiver) = self.find_receiver(to_port, raw) else {
            // At most one line is written per window, so that a peer sending to a
            // port with no receiver cannot flood the log.
            warn_malformed("datagram: no receiver registered for the port");
            return None;
        };
        Some(DatagramDelivery {
            receiver,
            event: DatagramEvent {
                version,
                from_identity,
                from_hash,
                from_port,
                to_port,
                payload,
                options,
            },
        })
    }
}

/// Logs one malformed inbound datagram, at most once per five-second window.
///
/// The bytes that trigger these warnings are chosen by whoever sends the datagram,
/// so an unthrottled line per packet would be a log-flood vector, and the
/// identifier it might print would be the sender's own choice. The count of lines
/// suppressed during a window is folded into the next line that is written.
fn warn_malformed(reason: &'static str) {
    use std::sync::atomic::{AtomicU64, Ordering};
    const WINDOW_MS: u64 = 5_000;
    static LAST_MS: AtomicU64 = AtomicU64::new(0);
    static SUPPRESSED: AtomicU64 = AtomicU64::new(0);
    let now = i2p_metrics::now_ms();
    let last = LAST_MS.load(Ordering::Relaxed);
    if now.saturating_sub(last) < WINDOW_MS
        || LAST_MS
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
    {
        SUPPRESSED.fetch_add(1, Ordering::Relaxed);
        return;
    }
    let suppressed = SUPPRESSED.swap(0, Ordering::Relaxed);
    tracing::warn!(
        reason,
        suppressed,
        "datagram: malformed inbound datagram dropped"
    );
}

/// Parses and authenticates a datagram1 message.
fn prepare_v1(
    from_port: u16,
    to_port: u16,
    mut inner: Vec<u8>,
    peer: &PeerAuth,
) -> InboundDatagram {
    let Some(identity) = IdentityEx::from_bytes(&inner) else {
        warn_malformed("datagram1: bad sender identity");
        return InboundDatagram::Dropped;
    };
    let identity_len = identity.full_len();
    let sig_len = identity.signature_len();
    if inner.len() < identity_len + sig_len {
        warn_malformed("datagram1: too short");
        return InboundDatagram::Dropped;
    }
    let from_hash = *identity.ident_hash();
    let verified = peer.authenticates(&from_hash)
        || verify_datagram1_signature(
            &identity,
            &inner[identity_len..identity_len + sig_len],
            &inner[identity_len + sig_len..],
        );
    if !verified {
        warn_malformed("datagram1: signature verification failed");
        return InboundDatagram::Dropped;
    }
    let from_identity = inner[..identity_len].to_vec();
    // The payload is the tail of the message, so it is kept in place rather
    // than copied into a second buffer.
    inner.drain(..identity_len + sig_len);
    InboundDatagram::Ready(PreparedDatagram {
        version: Some(DatagramVersion::V1),
        raw: false,
        from_identity,
        from_hash,
        from_port,
        to_port,
        payload: inner,
        options: None,
    })
}

/// Parses and authenticates a datagram2 message, with its flags, options and
/// possible offline block.
fn prepare_v2(
    from_port: u16,
    to_port: u16,
    inner: Vec<u8>,
    peer: &PeerAuth,
    own_dest_hash: &[u8; 32],
) -> InboundDatagram {
    if inner.len() < DATAGRAM2_MIN_SIZE {
        warn_malformed("datagram2: too short");
        return InboundDatagram::Dropped;
    }
    let Some(identity) = IdentityEx::from_bytes(&inner) else {
        warn_malformed("datagram2: bad sender identity");
        return InboundDatagram::Dropped;
    };
    let identity_len = identity.full_len();
    if identity_len + 2 > inner.len() {
        warn_malformed("datagram2: truncated");
        return InboundDatagram::Dropped;
    }
    let flags = [inner[identity_len], inner[identity_len + 1]];
    // The low nibble of `flags[1]` carries the wire version, and any other
    // value means the message is not datagram2.
    if flags[1] & FLAG_VERSION_MASK != DATAGRAM2_VERSION {
        warn_malformed("datagram2: wrong version nibble");
        return InboundDatagram::Dropped;
    }
    let from_hash = *identity.ident_hash();
    let ratchet_verified = peer.authenticates(&from_hash);
    let mut offset = identity_len + 2;
    let mut options = None;
    if flags[1] & FLAG_OPTIONS != 0 {
        let Some(total) = option_blob_len(&inner, offset) else {
            warn_malformed("datagram2: bad options blob");
            return InboundDatagram::Dropped;
        };
        options = Some(inner[offset..offset + total].to_vec());
        offset += total;
    }

    // The offline (transient-key) block,
    // `expires:4 || type:2 || pubkey || identity signature`, sits after the options
    // and before the payload. It is always parsed so that the payload offset stays
    // exact even along the ratchet-authenticated short path, where skipping it
    // would shift the payload; the signatures inside it are checked only when the
    // ratchet session has not already authenticated the sender.
    let mut signature_type = identity.signing_key_type();
    let mut transient_key: Option<Vec<u8>> = None;
    let mut signature_len = identity.signature_len();
    if flags[1] & FLAG_OFFLINE_SIGNATURE != 0 {
        let Some(block) = parse_offline_signature(&identity, &inner, offset, !ratchet_verified)
        else {
            return InboundDatagram::Dropped;
        };
        offset = block.next_offset;
        signature_type = block.signature_type;
        signature_len = block.signature_len;
        transient_key = Some(block.public_key);
    }
    if signature_len == 0 || offset + signature_len > inner.len() {
        warn_malformed("datagram2: truncated");
        return InboundDatagram::Dropped;
    }
    let sig_start = inner.len() - signature_len;
    if offset > sig_start {
        warn_malformed("datagram2: too short after options");
        return InboundDatagram::Dropped;
    }
    let payload = if ratchet_verified {
        inner[offset..sig_start].to_vec()
    } else {
        // The signature covers
        // `recipient_hash || flags || options || offline || payload`. Signing over
        // the sender's own hash, as an older behaviour once did, both broke interop
        // and let a receiver replay the datagram to another destination. The signed
        // bytes are assembled once, outside the service lock.
        let mut signed = Vec::with_capacity(32 + (sig_start - identity_len));
        signed.extend_from_slice(own_dest_hash);
        signed.extend_from_slice(&inner[identity_len..sig_start]);
        let verified = match transient_key.as_deref() {
            Some(key) => verify_with_raw_key(
                signature_type,
                key,
                &signed,
                &inner[sig_start..sig_start + signature_len],
            ),
            None => identity.verify(&signed, &inner[sig_start..sig_start + signature_len]),
        };
        if !verified {
            warn_malformed("datagram2: signature verification failed");
            return InboundDatagram::Dropped;
        }
        // After a successful check the signed buffer holds exactly
        // `recipient_hash || flags || options || offline || payload`, so its
        // payload tail is kept and not copied a second time.
        signed.drain(..32 + (offset - identity_len));
        signed
    };
    InboundDatagram::Ready(PreparedDatagram {
        version: Some(DatagramVersion::V2),
        raw: false,
        from_identity: inner[..identity_len].to_vec(),
        from_hash,
        from_port,
        to_port,
        payload,
        options,
    })
}

/// The pieces of a datagram2 offline block once it has been parsed.
struct OfflineBlock {
    next_offset: usize,
    signature_type: u16,
    signature_len: usize,
    public_key: Vec<u8>,
}

/// Parses the datagram2 offline (transient-key) block at `offset`. When
/// `verify` is true, the identity's signature over `expires || type || pubkey`
/// is checked and the block must not have expired; when it is false, the block
/// is only measured, since the ratchet session has already authenticated the
/// sender.
fn parse_offline_signature(
    identity: &IdentityEx,
    buf: &[u8],
    offset: usize,
    verify: bool,
) -> Option<OfflineBlock> {
    if offset + 6 > buf.len() {
        warn_malformed("datagram2: truncated offline signature block");
        return None;
    }
    let expires = u32::from_be_bytes(buf[offset..offset + 4].try_into().ok()?);
    if u64::from(expires) < now_secs() {
        warn_malformed("datagram2: offline key expired");
        return None;
    }
    let signature_type = u16::from_be_bytes(buf[offset + 4..offset + 6].try_into().ok()?);
    let Some((pubkey_len, signature_len)) = signature_type_lens(signature_type) else {
        warn_malformed("datagram2: unsupported offline signing key type");
        return None;
    };
    let key_start = offset + 6;
    let key_end = key_start + pubkey_len;
    let block_end = key_end + identity.signature_len();
    if block_end > buf.len() {
        warn_malformed("datagram2: truncated offline signature block");
        return None;
    }
    if verify && !identity.verify(&buf[offset..key_end], &buf[key_end..block_end]) {
        warn_malformed("datagram2: offline key signature failed");
        return None;
    }
    Some(OfflineBlock {
        next_offset: block_end,
        signature_type,
        signature_len,
        public_key: buf[key_start..key_end].to_vec(),
    })
}

/// Parses a datagram3 message, which is accepted only from a ratchet session
/// whose remote static key matches the lease set of the destination it claims.
fn prepare_v3(
    from_port: u16,
    to_port: u16,
    mut inner: Vec<u8>,
    peer: &PeerAuth,
) -> InboundDatagram {
    if inner.len() < DATAGRAM3_MIN_SIZE {
        warn_malformed("datagram3: too short");
        return InboundDatagram::Dropped;
    }
    if peer.static_key.is_none() {
        warn_malformed("datagram3: no ratchet session");
        return InboundDatagram::Dropped;
    }
    let claimed: [u8; 32] = inner[..32].try_into().expect("32 bytes");
    if peer.dest != Some(claimed) || peer.static_key != peer.ls_key {
        // The hash inside the message is chosen by the sender, so printing it would
        // let an attacker write arbitrary identifiers into the log.
        warn_malformed("datagram3: remote lease set static key mismatch");
        return InboundDatagram::Dropped;
    }
    let flags = inner[33];
    let mut offset = 34;
    let mut options = None;
    if flags & FLAG_OPTIONS != 0 {
        let Some(total) = option_blob_len(&inner, offset) else {
            warn_malformed("datagram3: bad options blob");
            return InboundDatagram::Dropped;
        };
        options = Some(inner[offset..offset + total].to_vec());
        offset += total;
    }
    if offset > inner.len() {
        warn_malformed("datagram3: too short after options");
        return InboundDatagram::Dropped;
    }
    let from_identity = peer.identity.clone().unwrap_or_default();
    inner.drain(..offset);
    InboundDatagram::Ready(PreparedDatagram {
        version: Some(DatagramVersion::V3),
        raw: false,
        from_identity,
        from_hash: claimed,
        from_port,
        to_port,
        payload: inner,
        options,
    })
}


/// Returns the current time in seconds since the Unix epoch, the scale on which
/// offline-key expiry is measured.
fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The verification rule for datagram1: the signature covers the payload
/// itself, except in the legacy DSA-SHA1 case, which signs `SHA256(payload)`.
fn verify_datagram1_signature(identity: &IdentityEx, signature: &[u8], payload: &[u8]) -> bool {
    if identity.signing_key_type() == SIGNING_KEY_TYPE_DSA_SHA1 {
        identity.verify(&i2p_crypto::sha256(payload), signature)
    } else {
        identity.verify(payload, signature)
    }
}

/// Returns the public-key and signature lengths belonging to an I2P signing key
/// type, or `None` when the type is unknown.
fn signature_type_lens(key_type: u16) -> Option<(usize, usize)> {
    use i2p_core::identity::*;
    match key_type {
        SIGNING_KEY_TYPE_DSA_SHA1 => Some((128, 40)),
        SIGNING_KEY_TYPE_ECDSA_SHA256_P256 => Some((64, 64)),
        SIGNING_KEY_TYPE_ECDSA_SHA384_P384 => Some((96, 96)),
        SIGNING_KEY_TYPE_ECDSA_SHA512_P521 => Some((132, 132)),
        SIGNING_KEY_TYPE_RSA_SHA256_2048 => Some((256, 256)),
        SIGNING_KEY_TYPE_RSA_SHA384_3072 => Some((384, 384)),
        SIGNING_KEY_TYPE_RSA_SHA512_4096 => Some((512, 512)),
        SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519
        | SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519PH
        | SIGNING_KEY_TYPE_REDDSA_SHA512_ED25519 => Some((32, 64)),
        SIGNING_KEY_TYPE_GOSTR3410_256 => Some((64, 64)),
        SIGNING_KEY_TYPE_GOSTR3410_512 => Some((128, 128)),
        _ => None,
    }
}

/// Verifies a datagram2 signature against a transient (offline) public key of
/// `key_type`. Unsupported types fail closed, since RSA, GOST and P-521 have no
/// verifier in this stack.
fn verify_with_raw_key(key_type: u16, public_key: &[u8], data: &[u8], signature: &[u8]) -> bool {
    use i2p_core::identity::*;
    match key_type {
        SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519 => {
            let Ok(raw) = <[u8; 32]>::try_from(public_key) else {
                return false;
            };
            let Ok(vk) = VerifyingKey::from_bytes(&raw) else {
                return false;
            };
            let Ok(sig) = <[u8; 64]>::try_from(signature) else {
                return false;
            };
            vk.verify(data, &i2p_core::ed25519_dalek::Signature::from_bytes(&sig))
                .is_ok()
        }
        SIGNING_KEY_TYPE_REDDSA_SHA512_ED25519 => {
            let Ok(raw) = <&[u8; 32]>::try_from(public_key) else {
                return false;
            };
            i2p_core::blinding::reddsa_verify(raw, data, signature)
        }
        SIGNING_KEY_TYPE_ECDSA_SHA256_P256 => {
            i2p_crypto::ecdsa::verify_p256(public_key, data, signature)
        }
        SIGNING_KEY_TYPE_ECDSA_SHA384_P384 => {
            i2p_crypto::ecdsa::verify_p384(public_key, data, signature)
        }
        SIGNING_KEY_TYPE_DSA_SHA1 => {
            let Ok(key) = <&[u8; 128]>::try_from(public_key) else {
                return false;
            };
            let Some(pk) = i2p_crypto::DsaPublicKey::from_i2p_signing_key(key) else {
                return false;
            };
            let Ok(sig) = <&[u8; 40]>::try_from(signature) else {
                return false;
            };
            pk.verify(data, sig)
        }
        _ => {
            warn_malformed("datagram: transient signature key type unsupported");
            false
        }
    }
}

/// Returns the length, including the two-byte prefix, of a mapping-framed
/// options blob at `offset`, or `None` when it does not fit in the buffer.
fn option_blob_len(buf: &[u8], offset: usize) -> Option<usize> {
    if buf.len() < offset + 2 {
        return None;
    }
    let total = u16::from_be_bytes(buf[offset..offset + 2].try_into().ok()?) as usize + 2;
    if buf.len() < offset + total {
        return None;
    }
    Some(total)
}

fn sign_with_key(key: &SigningKey, data: &[u8]) -> Vec<u8> {
    key.sign(data).to_bytes().to_vec()
}

/// Builds a datagram1 inner message, `[identity][signature][payload]`.
///
/// The DSA special case, in which `SHA256(payload)` would be signed, cannot
/// arise here, because DSA signing is not implemented for hosted destinations,
/// which use Ed25519 only.
pub fn build_datagram1(
    identity: &IdentityEx,
    signing_key: &SigningKey,
    payload: &[u8],
) -> Result<Vec<u8>> {
    if identity.signing_key_type() != SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519 {
        bail!(
            "datagram1: signing type {} unsupported (Ed25519 only)",
            identity.signing_key_type()
        );
    }
    let signature = sign_with_key(signing_key, payload);
    let mut out = Vec::with_capacity(identity.full_len() + signature.len() + payload.len());
    out.extend_from_slice(&identity.to_bytes());
    out.extend_from_slice(&signature);
    out.extend_from_slice(payload);
    Ok(out)
}

/// Builds a datagram2 inner message, `[identity][0x00,0x02][payload][signature]`,
/// with the signature covering `recipient_hash || flags || payload`. Signing over
/// the sender's own hash, as an earlier form did, broke interop and allowed a
/// receiver to replay the message to another destination.
pub fn build_datagram2(
    identity: &IdentityEx,
    signing_key: &SigningKey,
    recipient_hash: &[u8; 32],
    payload: &[u8],
    options: Option<&[u8]>,
) -> Result<Vec<u8>> {
    if identity.signing_key_type() != SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519 {
        bail!(
            "datagram2: signing type {} unsupported (Ed25519 only)",
            identity.signing_key_type()
        );
    }
    let mut flags = [0x00u8, 0x02];
    if options.is_some() {
        flags[1] |= FLAG_OPTIONS;
    }
    let mut signed = Vec::with_capacity(34 + options.map_or(0, |o| o.len()) + payload.len());
    signed.extend_from_slice(recipient_hash);
    signed.extend_from_slice(&flags);
    if let Some(o) = options {
        signed.extend_from_slice(o);
    }
    signed.extend_from_slice(payload);
    let signature = sign_with_key(signing_key, &signed);

    let mut out = Vec::with_capacity(signed.len() + signature.len());
    out.extend_from_slice(&identity.to_bytes());
    out.extend_from_slice(&flags);
    if let Some(o) = options {
        out.extend_from_slice(o);
    }
    out.extend_from_slice(payload);
    out.extend_from_slice(&signature);
    Ok(out)
}

/// Builds a datagram3 inner message, `[ident_hash:32][0x00,0x03][payload]`,
/// which is authenticated by the ratchet and carries no signature.
pub fn build_datagram3(ident_hash: &[u8; 32], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(34 + payload.len());
    out.extend_from_slice(ident_hash);
    out.extend_from_slice(&[0x00, 0x03]);
    out.extend_from_slice(payload);
    out
}

/// Wraps an inner datagram in the I2CP envelope stamped with the protocol byte
/// of its version.
pub fn encode_envelope(
    version: DatagramVersion,
    from_port: u16,
    to_port: u16,
    inner: &[u8],
) -> Option<Vec<u8>> {
    i2p_i2np::i2cp::encode_i2cp_payload(inner, from_port, to_port, version.protocol_type())
}

/// Wraps a raw datagram in the I2CP envelope under protocol 18.
pub fn encode_raw_envelope(from_port: u16, to_port: u16, payload: &[u8]) -> Option<Vec<u8>> {
    i2p_i2np::i2cp::encode_i2cp_payload(
        payload,
        from_port,
        to_port,
        i2p_i2np::i2cp::PROTOCOL_TYPE_RAW,
    )
}

/// Builds the complete outgoing envelope for a signed or ratchet-authenticated
/// datagram.
///
/// `V1` and `V2` sign with `signing_key`, which must be an Ed25519 key; `V2`
/// signs over the recipient's hash, while `V3` uses the local identity hash.
/// Payloads larger than [`MAX_DATAGRAM_SIZE`] are rejected.
#[allow(clippy::too_many_arguments)]
pub fn encode_outgoing(
    version: DatagramVersion,
    identity: &IdentityEx,
    signing_key: &SigningKey,
    recipient_hash: &[u8; 32],
    from_port: u16,
    to_port: u16,
    payload: &[u8],
) -> Result<Vec<u8>> {
    if payload.len() > MAX_DATAGRAM_SIZE {
        return Err(anyhow!(
            "datagram too large: {} > {MAX_DATAGRAM_SIZE}",
            payload.len()
        ));
    }
    let inner = match version {
        DatagramVersion::V1 => build_datagram1(identity, signing_key, payload)?,
        DatagramVersion::V2 => {
            build_datagram2(identity, signing_key, recipient_hash, payload, None)?
        }
        DatagramVersion::V3 => build_datagram3(identity.ident_hash(), payload),
    };
    encode_envelope(version, from_port, to_port, &inner)
        .ok_or_else(|| anyhow!("datagram envelope encode failed"))
}

#[cfg(test)]
mod tests;
