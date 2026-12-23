//! The router's destination-context glue hosts an I2P destination inside the
//! router process, following the ECIES "client stack" data path with the
//! quiet care such an arrangement requires.
//!
//! Inbound messages for a hosted destination arrive as I2NP Garlic messages
//! whose payload is the framed ECIES ratchet message
//! (`[size:4 BE][NS/NSR/ES]`), delivered locally by our inbound tunnel
//! endpoint or directly. [`is_destination_garlic`] separates these from
//! router-level garlic, which is based on Noise-N and tags, and
//! [`handle_inbound_garlic`] decrypts the message, dispatches its cloves --
//! DatabaseStore lease sets are carried to the NetDB -- and returns the
//! decrypted result.
//!
//! Outbound traffic passes through [`send_blocks_to_destination`], which resolves
//! the remote lease set from the cache or the NetDB, prepares the tunnel message
//! through the [`DestinationContext`], and sends it through one of our outbound
//! tunnels with tunnel delivery instructions addressed to the remote lease.
//!
//! The decrypted cloves of every hosted destination meet one bounded [`AppInbox`].
//! The [`AppDispatcher`] only routes them, finding the owner, reserving the work
//! and handing it over, while each destination drains its own bounded queue in a
//! single worker, so a destination that pauses over its streaming endpoint, a
//! datagram signature or a tunnel lookup no longer delays every other destination's
//! ACKs.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Result};
use tokio::sync::Mutex;

use i2p_client::destination::{
    DestinationContext, IncomingGarlic, OutgoingPlan, OutgoingTunnelMessage,
    LEASESET_HOT_REFRESH_SECS,
};
use i2p_core::blinding::{base32_encode, date_string, BlindedPublicKey};
use i2p_core::els2::{AuthKeys, InnerKind};
use i2p_core::ls2::{build_signed_meta_ls2, Lease2, LeaseSet2, MetaLease2};
use i2p_crypto::ratchet_payload::PayloadBlock;
use i2p_i2np::garlic::{
    build_ecies_clove_body, parse_ecies_clove, unwrap_ratchet_message, EciesDelivery,
    RouterGarlicClove,
};
use i2p_i2np::msg::{
    DatabaseLookup, DatabaseStore, I2npMessage, I2npMessageType, STORE_TYPE_ENCRYPTED_LEASESET2,
    STORE_TYPE_META_LEASESET2, STORE_TYPE_STANDARD_LEASESET2,
};
use i2p_netdb::NetDb;

use i2p_transport_ntcp2::I2npOutbound;

use crate::context::{RouterContext, LS_INITIAL_BURST};
use crate::tunnel::{
    PoolId, TunnelDelivery, TunnelManager, TUNNEL_EXPIRATION_THRESHOLD_MS,
    TUNNEL_EXPIRATION_TIMEOUT_MS,
};

/// Acts as a shared handle to the hosted destination's context.
pub type SharedDestination = Arc<Mutex<DestinationContext>>;

/// Carries an application message delivered to the hosted destination from a
/// garlic clove inside a decrypted ratchet message.
#[derive(Debug, Clone)]
pub struct DestinationAppMessage {
    /// Names the hash of the local destination that received the message,
    /// since several destinations may be hosted at once.
    pub local_dest: [u8; 32],
    /// Carries the remote static key, the peer's ECIES identity, when it is
    /// known.
    pub peer: Option<[u8; 32]>,
    /// Holds the remote destination hash once the peer's lease set has been
    /// seen, and replies are addressed to it.
    pub peer_dest: Option<[u8; 32]>,
    /// Gives the I2NP message type of the clove, for instance `DataMessage` =
    /// 20.
    pub msg_type: u8,
    /// Carries the I2NP message id.
    pub msg_id: u32,
    /// Carries the application payload.
    pub payload: Vec<u8>,
    /// Records the wall-clock time in milliseconds when the message entered the
    /// shared inbox. The consumer reports this stamp as the message's wait and
    /// hands the successor's stamp to [`i2p_metrics::QueueStat::pop_with_head`], so
    /// the queue's head age follows the element that is actually waiting. A value
    /// of `0` means the message was not stamped, as in a test or a custom sender,
    /// and it reports no wait.
    pub enqueued_ms: u64,
    /// Active `DiagGroup::Streaming` epoch captured when the message entered the
    /// shared app inbox, or `None` when Streaming diagnostics were disabled at
    /// enqueue time. `app_rx_wait` only records waits that began and ended within
    /// the same uninterrupted active epoch.
    pub enqueued_epoch: Option<u64>,
}

impl DestinationAppMessage {
    /// Captures the active `DiagGroup::Streaming` epoch while holding a short
    /// write guard so enqueue stamping cannot race with a concurrent disable or
    /// reset. Returns `None` with a single relaxed load when Streaming
    /// diagnostics are disabled.
    #[inline]
    pub fn current_diag_epoch() -> Option<u64> {
        i2p_metrics::diag::DiagWriteGuard::try_enter(i2p_metrics::DiagGroup::Streaming)
            .map(|_g| i2p_metrics::diag::active_epoch(i2p_metrics::DiagGroup::Streaming))
    }
}

/// Buffers application messages from the destination data path.
///
/// The queue is bounded: the dispatcher used to await the streaming flush inside
/// its receive loop, so an unbounded queue grew with every message that arrived
/// while one send was stuck. A depth of [`APP_INBOX_DEPTH`] absorbs a normal burst,
/// such as the ACKs of a full window from several peers, and makes a stuck consumer
/// visible as a drop counter instead of as unbounded memory.
pub type AppInbox = tokio::sync::mpsc::Sender<DestinationAppMessage>;

/// Sets the queue depth of one destination's [`AppInbox`].
pub const APP_INBOX_DEPTH: usize = 1024;

/// Sets the queue depth of one destination's inbound work queue.
///
/// The shared [`AppInbox`] used to be drained by one loop that performed the whole
/// per-destination work itself, so one slow destination delayed every other one.
/// The [`AppDispatcher`] now only routes; each owner keeps a queue of this depth,
/// which is what the whole router held before, so a single destination can never
/// queue more messages than that.
pub const OWNER_INBOX_DEPTH: usize = APP_INBOX_DEPTH;

/// Limits the payload bytes that one destination's inbound work queue may hold:
/// 1024 messages are harmless only while they stay small, and the shared inbox used
/// to bound messages without bounding their total size.
pub const OWNER_INBOX_BYTES: usize = 2 * 1024 * 1024;

/// Sets the number of inbound messages queued across every hosted destination.
pub const ROUTER_APP_ITEMS: usize = 4096;

/// Caps the inbound payload bytes queued across every hosted destination: the
/// per-destination ceilings must not be multiplied by the number of SAM, BOB and
/// I2CP sessions.
pub const ROUTER_APP_BYTES: usize = 16 * 1024 * 1024;

/// Caps the dispatcher's removal notes. The dispatcher drains this queue on every
/// pass, and the cap keeps a dispatcher that is gone, as during router shutdown,
/// from growing it without limit.
const MAX_APP_REMOVED_NOTES: usize = 1024;

/// Sets the payload size up to which an exhausted `router_items` budget still
/// admits a message from its control headroom: a Streaming ACK, a RESET or a small
/// keepalive must not be dropped because bulk data filled the queues of the same
/// destination.
const CONTROL_PACKET_MAX_BYTES: usize = 256;

/// Associates a hosted destination with its optional per-destination
/// services.
#[derive(Clone)]
pub struct HostedDestination {
    /// Carries a human-readable label of the owning service: a built-in name
    /// (`primary` or `echo`), a SAM session name or a BOB nickname. It is
    /// `None` for client-hosted I2CP identities, which have no local name.
    /// The label is display-only and never used for routing.
    pub name: Option<String>,
    /// Carries the ratchet and lease-set context.
    pub ctx: SharedDestination,
    /// Carries the streaming endpoint: the router drains its outbox and feeds
    /// inbound DataMessage payloads into it.
    pub streaming: Option<crate::streaming::SharedStreaming>,
    /// Provides the optional per-destination application inbox for
    /// DataMessage cloves.
    pub app: Option<AppInbox>,
    /// Provides the optional datagram transport service (I2CP envelope
    /// protocols 17, 18, 19 and 20) together with its receiver registry; see
    /// [`crate::datagram`].
    pub datagram: Option<crate::datagram::SharedDatagram>,
    /// Carries the outbound channel to the owner's I2CP connection for
    /// client-hosted destinations under I2CP identity hosting: the lease-set
    /// publisher asks the client to sign a set instead of signing it itself
    /// (`RequestVariableLeaseSet`). It is `None` for router-owned
    /// destinations such as SAM and BOB sessions and everything else.
    pub i2cp_out: Option<tokio::sync::mpsc::Sender<i2p_client::i2cp::ServerToClient>>,
    /// Reports whether this destination's lease set is published to the NetDB
    /// (`i2cp.dontPublishLeaseSet` set to `false`). A non-publishing destination
    /// still keeps its live leases and the attachable `current_ls2` fresh, since
    /// senders receive the set inside the New Session clove, but it never sends a
    /// `DatabaseStore` to a floodfill.
    pub publish_leaseset: bool,
}

/// Indexes hosted destinations by hash, each with the registration generation that
/// admitted it.
type HostedMap = std::collections::HashMap<[u8; 32], (u64, HostedDestination)>;

/// Reports that [`DestinationRegistry::try_insert_new`] found the hash
/// already hosted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DuplicateDest;

/// Queues removals the shared inbound dispatcher has not yet seen, each with the
/// generation whose pending work must be cancelled.
type RemovedNotes = std::collections::VecDeque<([u8; 32], u64)>;

/// Maintains a dynamic registry of hosted destinations keyed by destination
/// hash.
///
/// The transport hooks for inbound routing, the lease-set publisher, the
/// session tick and the streaming flush loop all read this registry, so
/// destinations created at runtime, such as SAM sessions, participate without
/// restarting tasks. The lock is a standard library `RwLock`, and guards are
/// never held across `await`, since every accessor returns clones.
#[derive(Clone, Default)]
pub struct DestinationRegistry {
    /// Stores hosted destinations, each with the registration generation that
    /// admitted it: the inbound dispatcher serves exactly that generation's pending
    /// work.
    inner: Arc<std::sync::RwLock<HostedMap>>,
    /// Holds the generation handed to the next [`DestinationRegistry::add`]: a
    /// destination removed and re-registered under the same hash must not inherit
    /// its predecessor's queued messages.
    next_generation: Arc<AtomicU64>,
    /// Records destinations removed or replaced since the shared inbound dispatcher
    /// last looked, with the generation that owned their pending work.
    app_removed: Arc<std::sync::Mutex<RemovedNotes>>,
    /// Wakes the dispatcher so it cancels the removed destination's work
    /// instead of waiting for its next message.
    app_removed_notify: Arc<tokio::sync::Notify>,
    /// Wakes the streaming flush loop when an inbound packet may have queued a
    /// reply: the dispatcher feeds the stream state machine and rings this wake-up
    /// instead of awaiting the flush itself, so the next inbound message is not
    /// delayed by a send.
    outbox_notify: Arc<tokio::sync::Notify>,
    /// Wakes the event-driven same-process public lease-set sync when a
    /// destination joins or leaves, or publishes a new public LS2.
    peer_sync_notify: Arc<tokio::sync::Notify>,
    /// Shares one whole-router Streaming outbox reservation across every hosted
    /// destination: the per-destination ceilings cannot be multiplied by the number
    /// of SAM, BOB and I2CP sessions.
    router_outbox: Arc<i2p_streaming::RouterOutboxBudget>,
    /// Tracks outbound datagram admission per hosted destination: created when the
    /// destination registers, replaced and cancelled when the same hash registers
    /// again, and cancelled on removal. A closed SAM session therefore starts no
    /// new sends, and its pending ones end with their payloads freed.
    datagram_sends: Arc<std::sync::Mutex<std::collections::HashMap<[u8; 32], Arc<crate::datagram::DatagramSends>>>>,
    /// Bounds datagram admission for the whole router, since the per-session
    /// budgets must not be multiplied by the number of hosted destinations.
    router_datagram: Arc<crate::datagram::DatagramSends>,
}

impl DestinationRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a hosted destination.
    ///
    /// The call returns the entry it replaced, if any, so callers can surface
    /// `DUPLICATED_DEST` instead of silently dropping the live destination's
    /// routing.
    pub fn add(&self, hash: [u8; 32], entry: HostedDestination) -> Option<HostedDestination> {
        // A new session generation begins with an empty datagram admission, and the
        // previous generation's pending sends are cancelled.
        let previous_sends = self.datagram_sends.lock().ok().map(|mut m| {
            m.insert(hash, crate::datagram::DatagramSends::session())
        });
        if let Some(Some(previous)) = previous_sends {
            previous.cancel();
        }
        let generation = self.next_generation.fetch_add(1, Ordering::Relaxed) + 1;
        let replaced = self
            .inner
            .write()
            .ok()
            .and_then(|mut m| m.insert(hash, (generation, entry)));
        self.peer_sync_notify.notify_one();
        let (previous_generation, previous) = replaced?;
        tracing::warn!(
            "destination registry: replacing an already-hosted destination"
        );
        // The predecessor's queued inbound work belongs to its own generation.
        self.note_app_removed(hash, previous_generation);
        Some(previous)
    }

    /// Registers a hosted destination only when its hash is free.
    ///
    /// Unlike [`Self::add`], a duplicate leaves the live destination completely
    /// untouched: its routing generation, pending inbound work and datagram
    /// admission stay as they. A second SAM `SESSION CREATE` with the same keys has
    /// to be refused with `DUPLICATED_DEST`; replacing the entry killed the running
    /// session's routing, and the follow-up cleanup removed the destination
    /// altogether.
    pub fn try_insert_new(
        &self,
        hash: [u8; 32],
        entry: HostedDestination,
    ) -> Result<(), DuplicateDest> {
        // The lock order matches `add` and `remove`: datagram admission
        // first, then the map, so no path takes the two in the opposite
        // order.
        let Ok(mut sends) = self.datagram_sends.lock() else {
            return Err(DuplicateDest);
        };
        let Ok(mut map) = self.inner.write() else {
            return Err(DuplicateDest);
        };
        if map.contains_key(&hash) {
            // The live entry and its admission in `sends` are untouched.
            return Err(DuplicateDest);
        }
        let generation = self.next_generation.fetch_add(1, Ordering::Relaxed) + 1;
        sends.insert(hash, crate::datagram::DatagramSends::session());
        map.insert(hash, (generation, entry));
        drop(map);
        drop(sends);
        self.peer_sync_notify.notify_one();
        tracing::info!(
            "destination registry: registered a new hosted destination"
        );
        Ok(())
    }

    /// Removes a hosted destination.
    pub fn remove(&self, hash: &[u8; 32]) -> Option<HostedDestination> {
        // The session's datagram work stops first, since a task that outlived
        // the session would keep holding its payload and destination context.
        if let Some(sends) = self.datagram_sends.lock().ok().and_then(|mut m| m.remove(hash)) {
            sends.cancel();
        }
        let removed = self.inner.write().ok().and_then(|mut m| m.remove(hash));
        let (generation, entry) = removed?;
        // Only this generation's pending inbound work is cancelled; a session that
        // registers the same hash again starts a new worker.
        self.note_app_removed(*hash, generation);
        self.peer_sync_notify.notify_one();
        Some(entry)
    }

    /// Looks up one hosted destination.
    pub fn get(&self, hash: &[u8; 32]) -> Option<HostedDestination> {
        self.inner
            .read()
            .ok()
            .and_then(|m| m.get(hash).map(|(_, e)| e.clone()))
    }

    /// Looks up one hosted destination together with the generation that owns its
    /// inbound work.
    pub fn get_with_generation(&self, hash: &[u8; 32]) -> Option<(HostedDestination, u64)> {
        self.inner
            .read()
            .ok()
            .and_then(|m| m.get(hash).map(|(generation, e)| (e.clone(), *generation)))
    }

    /// Counts the currently hosted destinations in O(1) under a read lock.
    pub fn len(&self) -> usize {
        self.inner.read().map(|m| m.len()).unwrap_or(0)
    }

    /// Takes a snapshot of all hosted destinations.
    pub fn entries(&self) -> Vec<([u8; 32], HostedDestination)> {
        match self.inner.read() {
            Ok(m) => m.iter().map(|(k, (_, v))| (*k, v.clone())).collect(),
            Err(_) => Vec::new(),
        }
    }

    /// Takes a snapshot of all hosted destinations together with their
    /// registration generations.
    pub fn entries_with_generation(&self) -> Vec<([u8; 32], u64, HostedDestination)> {
        match self.inner.read() {
            Ok(m) => m.iter().map(|(k, (g, v))| (*k, *g, v.clone())).collect(),
            Err(_) => Vec::new(),
        }
    }

    /// Carries the wake-up handle for the event-driven same-process public
    /// LS2 sync.
    pub fn peer_sync_notify(&self) -> Arc<tokio::sync::Notify> {
        self.peer_sync_notify.clone()
    }

    /// Wakes the same-process peer sync after a public destination, one with
    /// `publish_leaseset` set to `true`, publishes an updated plain LS2.
    pub fn notify_public_leaseset_updated(&self) {
        self.peer_sync_notify.notify_one();
    }

    /// Carries the wake-up handle of the shared inbound dispatcher.
    pub fn app_removed_notify(&self) -> Arc<tokio::sync::Notify> {
        self.app_removed_notify.clone()
    }

    /// Records destinations removed or replaced since the last call, each with the
    /// generation that owned them: the dispatcher cancels exactly those
    /// generations' pending inbound work.
    pub fn take_app_removed(&self) -> Vec<([u8; 32], u64)> {
        self.app_removed
            .lock()
            .map(|mut v| v.drain(..).collect())
            .unwrap_or_default()
    }

    fn note_app_removed(&self, hash: [u8; 32], generation: u64) {
        if let Ok(mut v) = self.app_removed.lock() {
            if v.len() >= MAX_APP_REMOVED_NOTES {
                v.pop_front();
            }
            v.push_back((hash, generation));
        }
        self.app_removed_notify.notify_one();
    }

    /// Takes a snapshot of destination contexts for inbound garlic dispatch.
    pub fn contexts(&self) -> Vec<SharedDestination> {
        self.entries().into_iter().map(|(_, e)| e.ctx).collect()
    }

    /// Takes a snapshot of destination contexts that explicitly publish a
    /// public lease set (`publish_leaseset` is `true`). Non-publishing client
    /// or proxy identities (`dontPublishLeaseSet`, Proposal 166) are never
    /// exposed here.
    pub fn public_contexts(&self) -> Vec<SharedDestination> {
        self.entries()
            .into_iter()
            .filter(|(_, e)| e.publish_leaseset)
            .map(|(_, e)| e.ctx)
            .collect()
    }

    /// Carries the wake-up handle that the streaming flush loop waits on.
    pub fn outbox_notify(&self) -> Arc<tokio::sync::Notify> {
        self.outbox_notify.clone()
    }

    /// Shares the whole-router Streaming outbox reservation across every streaming
    /// endpoint this registry hosts.
    pub fn router_outbox_budget(&self) -> Arc<i2p_streaming::RouterOutboxBudget> {
        Arc::clone(&self.router_outbox)
    }

    /// Returns the outbound datagram admission of one hosted destination in its
    /// session generation, if it is still registered.
    pub fn datagram_sends(
        &self,
        hash: &[u8; 32],
    ) -> Option<Arc<crate::datagram::DatagramSends>> {
        self.datagram_sends
            .lock()
            .ok()
            .and_then(|m| m.get(hash).cloned())
    }

    /// Returns the whole-router outbound datagram admission.
    pub fn router_datagram_sends(&self) -> Arc<crate::datagram::DatagramSends> {
        Arc::clone(&self.router_datagram)
    }

    /// Informs the flush loop that new outbound packets may be queued.
    pub fn notify_outbox(&self) {
        self.outbox_notify.notify_one();
    }

    /// Releases every streaming endpoint's packets parked for `key` and wakes the
    /// flush loop, because the lease set that the lookup was waiting for has just
    /// arrived.
    ///
    /// Without this, the ready SYN waits out the rest of the destination's
    /// requeue backoff, which may last up to
    /// [`i2p_streaming::MAX_REQUEUE_BACKOFF_MS`].
    pub fn notify_leaseset_arrived(&self, key: &[u8; 32]) {
        self.notify_leaseset_arrived_with_bytes(key, None);
    }

    /// Behaves like [`Self::notify_leaseset_arrived`], and when `ls2_bytes`
    /// is a verified `LeaseSet2` it also pushes the set immediately into any
    /// hosted destination already caching `key`, so long-lived transfers
    /// switch to refreshed remote leases before expiry instead of waiting
    /// until every old lease has expired.
    pub fn notify_leaseset_arrived_with_bytes(&self, key: &[u8; 32], ls2_bytes: Option<&[u8]>) {
        let now = now_secs();
        for (_, entry) in self.entries() {
            if let Some(bytes) = ls2_bytes {
                if let Ok(mut dcx) = entry.ctx.try_lock() {
                    if dcx.remote_leaseset(key).is_some() {
                        let _ = dcx.update_remote_leaseset(bytes, now);
                    }
                } else if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    let ctx = entry.ctx.clone();
                    let key_copy = *key;
                    let bytes_owned = bytes.to_vec();
                    handle.spawn(async move {
                        let mut dcx = ctx.lock().await;
                        if dcx.remote_leaseset(&key_copy).is_some() {
                            let _ = dcx.update_remote_leaseset(&bytes_owned, now_secs());
                        }
                    });
                }
            }
            let Some(streaming) = entry.streaming else {
                continue;
            };
            if let Ok(mut endpoint) = streaming.try_lock() {
                endpoint.note_leaseset_arrived(key);
                continue;
            }
            // The flush loop owns the endpoint at this moment, so the pause
            // is lifted as soon as it lets go; otherwise the store would race
            // the pass that just re-armed it.
            let key = *key;
            match tokio::runtime::Handle::try_current() {
                Ok(handle) => {
                    handle.spawn(async move {
                        streaming.lock().await.note_leaseset_arrived(&key);
                    });
                }
                Err(_) => tracing::debug!(
                    key = ?key,
                    "destination registry: no runtime to defer the requeue pause lift"
                ),
            }
        }
        self.notify_outbox();
    }

    /// Takes a snapshot of every hosted destination for the console's Services tab
    /// (`GET /api/destinations`).
    ///
    /// The `cfg` argument supplies the publication mode, so the reported
    /// LeaseSet type is the one [`update_and_publish_leases`] would publish
    /// rather than a guess from raw flags; without a router context a plain
    /// LS2 is assumed. The snapshot holds public material only, namely the
    /// destination hash, its addresses and counters. Signing and encryption
    /// secrets never leave [`DestinationContext`].
    pub async fn inspect(&self, cfg: Option<&i2p_config::Config>) -> Vec<DestinationInfo> {
        let (els2, meta_targets, b33_auth) = match cfg {
            Some(cfg) => (
                cfg.els2_enabled,
                configured_meta_targets(cfg),
                Els2AuthKeys::from_config(cfg)
                    .map(|a| a.needs_auth())
                    .unwrap_or(false),
            ),
            None => (false, Vec::new(), false),
        };
        let mut out = Vec::new();
        for (hash, entry) in self.entries() {
            let meta = !meta_targets_without_self(&meta_targets, &hash).is_empty();
            // An I2CP-hosted identity is signed by its client, so the router
            // neither chooses the flavour nor can wrap it, and the
            // config-derived labels below would be wrong for it.
            let i2cp_hosted = entry.i2cp_out.is_some();
            let leaseset = if i2cp_hosted {
                LeaseSetKind::ClientSigned
            } else {
                match (els2, meta) {
                    (true, true) => LeaseSetKind::Els2MetaLs2,
                    (true, false) => LeaseSetKind::Els2,
                    (false, true) => LeaseSetKind::MetaLs2,
                    (false, false) => LeaseSetKind::Ls2,
                }
            };
            let open_streams = match &entry.streaming {
                Some(streaming) => streaming.lock().await.streams.len(),
                None => 0,
            };
            let (crypto_type, b33_address, published_secs, lease_count, lifetime, remotes) = {
                let dcx = entry.ctx.lock().await;
                let b33_address = if els2 && !i2cp_hosted {
                    BlindedPublicKey::from_identity(&dcx.local.identity, b33_auth)
                        .ok()
                        .and_then(|key| key.to_b33().ok())
                        .map(|name| format!("{name}.b32.i2p"))
                } else {
                    None
                };
                (
                    dcx.local.crypto_type,
                    b33_address,
                    dcx.leases.published_secs(),
                    dcx.leases.leases().len(),
                    dcx.leases.lifetime_secs(),
                    dcx.remote_count(),
                )
            };
            out.push(DestinationInfo {
                hash,
                name: entry.name.clone(),
                address: format!("{}.b32.i2p", base32_encode(&hash)),
                b33_address,
                crypto_type,
                leaseset,
                published_secs,
                lease_count,
                lease_lifetime_secs: lifetime,
                open_streams,
                streaming: entry.streaming.is_some(),
                remote_clients: remotes,
                app_inbox: entry.app.is_some(),
                datagram: entry.datagram.is_some(),
                i2cp_hosted,
                publish_leaseset: entry.publish_leaseset,
            });
        }
        out.sort_by_key(|a| a.hash);
        out
    }

    /// Computes the live streaming-MTU aggregate for `/api/status`.
    ///
    /// The method clones the `SharedStreaming` handles out of the registry
    /// first, since the registry lock is never held across an await, and then
    /// walks the destinations one lock at a time. The per-destination
    /// averages are weighted by their open stream count.
    pub async fn streaming_mtu_snapshot(&self) -> StreamingMtuSnapshot {
        let endpoints: Vec<crate::streaming::SharedStreaming> = self
            .entries()
            .into_iter()
            .filter_map(|(_, entry)| entry.streaming)
            .collect();
        let mut snap = StreamingMtuSnapshot::default();
        let mut weighted_sum: u64 = 0;
        for endpoint in endpoints {
            let guard = endpoint.lock().await;
            let stats = guard.mtu_stats();
            if snap.destinations == 0 {
                snap.local_min = stats.local_mtu;
                snap.local_max = stats.local_mtu;
            } else {
                snap.local_min = snap.local_min.min(stats.local_mtu);
                snap.local_max = snap.local_max.max(stats.local_mtu);
            }
            snap.destinations += 1;
            snap.established_streams += stats.established_streams;
            snap.pending_streams += stats.pending_streams;
            snap.terminating_streams += stats.terminating_streams;
            if stats.open_streams > 0 {
                if snap.open_streams == 0 {
                    snap.effective_min = stats.effective_min;
                    snap.effective_max = stats.effective_max;
                } else {
                    snap.effective_min = snap.effective_min.min(stats.effective_min);
                    snap.effective_max = snap.effective_max.max(stats.effective_max);
                }
                weighted_sum += stats.effective_avg as u64 * stats.open_streams as u64;
                snap.open_streams += stats.open_streams;
            }
            snap.peer_limited_streams += stats.peer_limited_streams;
            if let Some(remote) = stats.remote_min {
                snap.remote_min = Some(snap.remote_min.map_or(remote, |m| m.min(remote)));
            }
        }
        snap.effective_avg = if snap.open_streams == 0 {
            0
        } else {
            (weighted_sum / snap.open_streams as u64) as usize
        };
        snap
    }

    /// Computes the Streaming outbox aggregate for `/api/status.resources`.
    ///
    /// The queue gauge in `i2p-metrics` empties the moment a drain takes the
    /// packets, which is exactly when they are still on their way to a
    /// transport. This walks the destinations one lock at a time and sums the
    /// reservation ledger instead, keeping queued, in-flight and backoff-held
    /// packets as separate numbers.
    pub async fn stream_outbox_snapshot(&self) -> StreamOutboxSnapshot {
        let endpoints: Vec<crate::streaming::SharedStreaming> = self
            .entries()
            .into_iter()
            .filter_map(|(_, entry)| entry.streaming)
            .collect();
        let mut snap = StreamOutboxSnapshot::default();
        for endpoint in endpoints {
            let stats = endpoint.lock().await.outbox_stats();
            snap.destinations += 1;
            snap.queued_packets += stats.queued_packets;
            snap.queued_bytes += stats.queued_bytes;
            snap.inflight_packets += stats.inflight_packets;
            snap.inflight_bytes += stats.inflight_bytes;
            snap.paused_packets += stats.paused_packets;
            snap.paused_bytes += stats.paused_bytes;
            snap.rejected_packets += stats.rejected_packets;
            snap.rejected_bytes += stats.rejected_bytes;
            snap.dropped_packets += stats.dropped_packets;
            snap.dropped_bytes += stats.dropped_bytes;
            snap.oldest_age_ms = snap.oldest_age_ms.max(stats.oldest_age_ms);
        }
        snap
    }

    /// Returns `(hosted, remotes)` counts without locking any `StreamingDestination`,
    /// so lightweight status and 5-minute resource reports always preserve accurate
    /// destination census numbers without walking streaming queues or MTU tables.
    pub async fn hosted_and_remotes_counts(&self) -> (u64, u64) {
        let entries = self.entries();
        let hosted = entries.len() as u64;
        let mut remotes = 0u64;
        for (_, entry) in entries {
            remotes += entry.ctx.lock().await.remote_count() as u64;
        }
        (hosted, remotes)
    }

    /// Builds a single-pass console snapshot of hosted and remote destination
    /// counts, Streaming outbox state and Streaming MTU aggregates.
    ///
    /// The method takes each destination's streaming lock at most once,
    /// instead of walking all endpoints twice for outbox and MTU separately.
    pub async fn console_status_snapshot(&self) -> DestinationConsoleSnapshot {
        let entries = self.entries();
        let mut out = DestinationConsoleSnapshot {
            hosted: entries.len() as u64,
            ..DestinationConsoleSnapshot::default()
        };
        let mut weighted_sum: u64 = 0;
        for (_, entry) in entries {
            out.remotes += entry.ctx.lock().await.remote_count() as u64;
            let Some(endpoint) = entry.streaming else {
                continue;
            };
            let guard = endpoint.lock().await;
            let ob = guard.outbox_stats();
            out.outbox.destinations += 1;
            out.outbox.queued_packets += ob.queued_packets;
            out.outbox.queued_bytes += ob.queued_bytes;
            out.outbox.inflight_packets += ob.inflight_packets;
            out.outbox.inflight_bytes += ob.inflight_bytes;
            out.outbox.paused_packets += ob.paused_packets;
            out.outbox.paused_bytes += ob.paused_bytes;
            out.outbox.rejected_packets += ob.rejected_packets;
            out.outbox.rejected_bytes += ob.rejected_bytes;
            out.outbox.dropped_packets += ob.dropped_packets;
            out.outbox.dropped_bytes += ob.dropped_bytes;
            out.outbox.oldest_age_ms = out.outbox.oldest_age_ms.max(ob.oldest_age_ms);

            let mtu = guard.mtu_stats();
            if out.mtu.destinations == 0 {
                out.mtu.local_min = mtu.local_mtu;
                out.mtu.local_max = mtu.local_mtu;
            } else {
                out.mtu.local_min = out.mtu.local_min.min(mtu.local_mtu);
                out.mtu.local_max = out.mtu.local_max.max(mtu.local_mtu);
            }
            out.mtu.destinations += 1;
            out.mtu.established_streams += mtu.established_streams;
            out.mtu.pending_streams += mtu.pending_streams;
            out.mtu.terminating_streams += mtu.terminating_streams;
            if mtu.open_streams > 0 {
                if out.mtu.open_streams == 0 {
                    out.mtu.effective_min = mtu.effective_min;
                    out.mtu.effective_max = mtu.effective_max;
                } else {
                    out.mtu.effective_min = out.mtu.effective_min.min(mtu.effective_min);
                    out.mtu.effective_max = out.mtu.effective_max.max(mtu.effective_max);
                }
                weighted_sum += mtu.effective_avg as u64 * mtu.open_streams as u64;
                out.mtu.open_streams += mtu.open_streams;
            }
            out.mtu.peer_limited_streams += mtu.peer_limited_streams;
            if let Some(remote) = mtu.remote_min {
                out.mtu.remote_min = Some(out.mtu.remote_min.map_or(remote, |m| m.min(remote)));
            }
        }
        out.mtu.effective_avg = if out.mtu.open_streams == 0 {
            0
        } else {
            (weighted_sum / out.mtu.open_streams as u64) as usize
        };
        out
    }
}

/// Captures a combined destination and streaming status snapshot in one pass
/// for `/api/status`, cached briefly in the web console.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DestinationConsoleSnapshot {
    pub hosted: u64,
    pub remotes: u64,
    pub outbox: StreamOutboxSnapshot,
    pub mtu: StreamingMtuSnapshot,
}

/// Aggregates the Streaming outbox reservation ledgers. The `paused_*` fields are
/// the part of `queued_*` held back by a peer's requeue backoff, not a fourth
/// stage.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StreamOutboxSnapshot {
    pub destinations: usize,
    pub queued_packets: usize,
    pub queued_bytes: usize,
    pub inflight_packets: usize,
    pub inflight_bytes: usize,
    pub paused_packets: usize,
    pub paused_bytes: usize,
    pub rejected_packets: u64,
    pub rejected_bytes: u64,
    pub dropped_packets: u64,
    pub dropped_bytes: u64,
    /// Reports the age of the oldest real outbox head across every hosted
    /// destination: the exact number that the process-wide queue gauge can only
    /// approximate once several outboxes feed it.
    pub oldest_age_ms: u64,
}

/// Names the lease-set flavour a destination publishes under the current
/// configuration. The choice mirrors the branching of
/// [`update_and_publish_leases`], so the console names the set the router
/// actually stores.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseSetKind {
    /// Selects a plain LS2, store type 3.
    Ls2,
    /// Selects an encrypted LS2 under the daily blinded store hash, store
    /// type 5.
    Els2,
    /// Selects a plain meta LS2, store type 7.
    MetaLs2,
    /// Selects a meta LS2 wrapped in an ELS2.
    Els2MetaLs2,
    /// Selects the client-signed set of an I2CP-hosted identity, whose bytes
    /// the router publishes as-is.
    ClientSigned,
}

impl LeaseSetKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ls2 => "LS2",
            Self::Els2 => "ELS2",
            Self::MetaLs2 => "MetaLS2",
            Self::Els2MetaLs2 => "ELS2+MetaLS2",
            Self::ClientSigned => "client-signed",
        }
    }
}

/// Names a destination crypto-key type (proposal 144 or 169).
pub fn crypto_type_name(crypto_type: u16) -> &'static str {
    match crypto_type {
        i2p_core::identity::CRYPTO_KEY_TYPE_ELGAMAL => "ElGamal-2048",
        i2p_core::identity::CRYPTO_KEY_TYPE_ECIES_P256 => "ECIES-P256",
        i2p_core::identity::CRYPTO_KEY_TYPE_ECIES_X25519_AEAD => "ECIES-X25519",
        i2p_core::identity::CRYPTO_KEY_TYPE_ECIES_MLKEM512_X25519_AEAD => "ECIES-MLKEM512-X25519",
        i2p_core::identity::CRYPTO_KEY_TYPE_ECIES_MLKEM768_X25519_AEAD => "ECIES-MLKEM768-X25519",
        i2p_core::identity::CRYPTO_KEY_TYPE_ECIES_MLKEM1024_X25519_AEAD => "ECIES-MLKEM1024-X25519",
        _ => "unknown",
    }
}

/// Describes one hosted destination as the Services tab reports it.
///
/// This is public inspection data only: the destination hash is the address,
/// and no key material is ever copied out of the context.
#[derive(Debug, Clone)]
pub struct DestinationInfo {
    /// Carries the destination hash, which is public and from which the
    /// base32 address is derived.
    pub hash: [u8; 32],
    /// Names the service: `primary` or `echo`, a SAM name or a BOB nickname.
    pub name: Option<String>,
    /// Gives the plain `*.b32.i2p` address.
    pub address: String,
    /// Gives the blinded `*.b32.i2p` address clients must use while the ELS2
    /// is published.
    pub b33_address: Option<String>,
    /// Names the crypto-key type of the destination; see
    /// [`crypto_type_name`].
    pub crypto_type: u16,
    /// Names the lease-set flavour the router publishes, or
    /// [`LeaseSetKind::ClientSigned`] for an I2CP-hosted identity.
    pub leaseset: LeaseSetKind,
    /// Records the last successful publication instant, if any.
    pub published_secs: Option<u32>,
    /// Counts the leases in the current set.
    pub lease_count: usize,
    /// Records the lease lifetime the set is signed with.
    pub lease_lifetime_secs: u32,
    /// Reports the live streams on the destination's streaming endpoint.
    ///
    /// This is the table size, so it also counts a stream still waiting for its
    /// SYN-ACK and a closed stream that the sweep has not removed yet. The MTU
    /// summary at `/api/status.mtu.streaming` splits those states with
    /// `established_streams`, `pending_streams` and `terminating_streams`.
    pub open_streams: usize,
    /// Reports whether a streaming endpoint is registered.
    pub streaming: bool,
    /// Counts the remote destinations with a cached lease set, that is, the
    /// connected clients.
    pub remote_clients: usize,
    /// Reports whether the destination has an application inbox for I2CP or
    /// BOB.
    pub app_inbox: bool,
    /// Reports whether a datagram service is registered.
    pub datagram: bool,
    /// Reports whether this is a client-hosted I2CP identity whose lease sets
    /// are signed by the client.
    pub i2cp_hosted: bool,
    /// Reports whether the lease set is published to the NetDB; `false` means
    /// `dontPublishLeaseSet`.
    pub publish_leaseset: bool,
}

/// Aggregates streaming-layer MTU across every hosted destination. The endpoint
/// counters describe the configured MTU, while the `effective_*` counters describe
/// live streams after each peer's `MAX_PACKET_SIZE` cap.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StreamingMtuSnapshot {
    /// Counts the hosted destinations with a streaming endpoint.
    pub destinations: usize,
    /// Records the smallest and largest endpoint MTU handed to streams.
    pub local_min: usize,
    pub local_max: usize,
    /// Counts the table entries in any state; see
    /// [`StreamingMtuStats::open_streams`] for why this is not the number of
    /// usable connections.
    pub open_streams: usize,
    pub established_streams: usize,
    pub pending_streams: usize,
    pub terminating_streams: usize,
    pub effective_min: usize,
    pub effective_avg: usize,
    pub effective_max: usize,
    pub peer_limited_streams: usize,
    /// Records the smallest peer-advertised `MAX_PACKET_SIZE` below the
    /// endpoint MTU.
    pub remote_min: Option<usize>,
}

/// Gives the minimum framed ratchet message length for an Existing Session:
/// an 8-byte tag and a 16-byte MAC.
const MIN_RATCHET_MESSAGE: usize = 24;

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Reports whether an inbound I2NP Garlic payload carries an ECIES ratchet
/// message for a hosted destination, as opposed to a router-level garlic
/// message based on Noise-N or a tag.
pub fn is_destination_garlic(payload: &[u8]) -> bool {
    matches!(
        unwrap_ratchet_message(payload),
        Some(message) if message.len() >= MIN_RATCHET_MESSAGE
    )
}

/// Processes an inbound destination garlic payload.
///
/// The method returns `Ok(None)` when the payload is not an ECIES destination
/// message, in which case the caller falls back to router garlic handling, or
/// when `require_tag` is given and no session of this destination owns the
/// tag. On success the ratchet message is decrypted, DatabaseStore cloves are
/// stored in the NetDB, and the decrypted result is returned to the caller.
pub async fn handle_inbound_garlic(
    netdb: &NetDb,
    destination: &SharedDestination,
    payload: &[u8],
    app: Option<&AppInbox>,
) -> Result<Option<IncomingGarlic>> {
    if !is_destination_garlic(payload) {
        return Ok(None);
    }
    let Some(ratchet) = unwrap_ratchet_message(payload) else {
        return Ok(None);
    };
    handle_ratchet_garlic(netdb, destination, ratchet, None, app).await
}

/// Acts as the counterpart of [`handle_inbound_garlic`] for an already
/// unwrapped ratchet frame.
///
/// Giving `require_tag` makes the ownership check and the unwrap happen under one
/// destination lock: the multi-destination dispatch used to lock once to ask
/// [`DestinationContext::knows_ratchet_tag`] and again to decrypt, and a session
/// retired in between made the second lock fail on a tag that had just been
/// reported as owned.
///
/// The cloves are dispatched here, app inbox first and NetDB stores second,
/// and then consumed; the returned value carries the frame metadata (`peer`,
/// `kind` and `blocks`) with an empty clove list.
async fn handle_ratchet_garlic(
    netdb: &NetDb,
    destination: &SharedDestination,
    ratchet: &[u8],
    require_tag: Option<[u8; 8]>,
    app: Option<&AppInbox>,
) -> Result<Option<IncomingGarlic>> {
    let now = now_secs();
    // Checks tag ownership and performs the fast-path ES or NSR decryption under a
    // brief destination lock. If no known session or handshake tag matches, leaving
    // a New Session candidate, the lock is released before X25519, Noise IK and
    // AEAD run off-lock through `run_crypto_blocking`.
    let existing_or_secret = {
        let mut dcx = destination.lock().await;
        if let Some(tag) = require_tag {
            if !dcx.knows_ratchet_tag(&tag) {
                return Ok(None);
            }
        }
        if let Some((incoming, pushed)) = dcx.try_decrypt_existing_frame(ratchet, now)? {
            let local_hash = *dcx.ident_hash();
            let peer_dest = incoming
                .peer
                .and_then(|static_key| dcx.peer_destination(&static_key));
            let verifier = dcx.verifier();
            Ok((incoming, local_hash, peer_dest, pushed, verifier))
        } else if require_tag.is_some() {
            // Pass 1 of multi-destination dispatch handles only tag-owned
            // frames.
            return Ok(None);
        } else {
            Err(dcx.ns_decrypt_secret())
        }
    };

    let (mut incoming, local_hash, mut peer_dest, pushed, verifier) = match existing_or_secret {
        Ok(res) => res,
        Err(secret) => {
            // X25519 DH, Elligator2, Noise IK, AEAD and the SHA-256 hash on the
            // priority crypto blocking pool.
            let frame_owned = ratchet.to_vec();
            let ns_result = crate::context::run_crypto_blocking(move || {
                use sha2::{Digest, Sha256};
                let parsed =
                    i2p_crypto::ratchet_handshake::parse_new_session_auto(&secret, &frame_owned)?;
                let hash: [u8; 32] = Sha256::digest(&frame_owned).into();
                Ok::<_, anyhow::Error>((parsed, hash))
            })
            .await;

            // Re-acquires a brief lock, validates the DateTime skew, re-checks the
            // `recent_ns` and `recent_unbound_ns` anti-replay filters to prevent
            // TOCTOU races across concurrent duplicate New Sessions, and adopts the
            // result.
            let mut dcx = destination.lock().await;
            let (parsed, msg_hash) = match ns_result {
                Ok(pair) => pair,
                Err(e) => return Err(dcx.note_unowned_ns_failure(ratchet, e)),
            };
            let (incoming, pushed) = dcx.adopt_decrypted_new_session(parsed, msg_hash, now)?;
            let local_hash = *dcx.ident_hash();
            let peer_dest = incoming
                .peer
                .and_then(|static_key| dcx.peer_destination(&static_key));
            let verifier = dcx.verifier();
            (incoming, local_hash, peer_dest, pushed, verifier)
        }
    };
    tracing::debug!(
        kind = ?incoming.kind,
        peer = ?incoming.peer,
        peer_known = incoming.peer.is_some(),
        cloves = incoming.cloves.len(),
        "destination: inbound garlic decrypted"
    );

    // Signature verification of a pushed lease set runs without the destination
    // mutex, and adoption takes it again for the map update alone. The peer's
    // destination hash is read back only if the first garlic of a session carried
    // the set that names it, because a SYN in that same garlic must still be
    // answerable.
    if !pushed.is_empty() {
        let mut verified = Vec::with_capacity(pushed.len());
        for value in pushed {
            match verifier.verify(&value, now, incoming.peer) {
                Ok(ls2) => verified.push(ls2),
                Err(e) => {
                    tracing::debug!(error = %e, "destination: rejected a pushed lease set");
                }
            }
        }
        if !verified.is_empty() {
            let mut dcx = destination.lock().await;
            for ls2 in verified {
                dcx.adopt_remote_leaseset(ls2, now, incoming.peer);
            }
            if peer_dest.is_none() {
                peer_dest = incoming.peer.and_then(|key| dcx.peer_destination(&key));
            }
        }
    }

    // The application's cloves are queued before the NetDB write of a pushed lease
    // set. They used to be queued after that awaited store, so a message could
    // overtake its predecessor while the store waited.
    //
    // The pass takes its fields by value: the decrypted cloves belong to this
    // handler, so a DataMessage payload moves straight into the app inbox instead
    // of being copied. DatabaseStore cloves need an awaited NetDB write and are
    // collected into `stores` first, so no app message waits behind them.
    let mut stores: Vec<RouterGarlicClove> = Vec::new();
    for clove in std::mem::take(&mut incoming.cloves) {
        if clove.msg_type == I2npMessageType::DataMessage as u8 {
            // `app_rx` is an always-on stateful `QueueStat` (Category 1/2), so the
            // enqueue stamp must always be a real wall-clock timestamp; passing 0
            // would clamp to sentinel 1 and corrupt `queue_app_rx_oldest_ms`.
            let enqueued_ms = i2p_metrics::now_ms();
            let enqueued_epoch = DestinationAppMessage::current_diag_epoch();
            let message = DestinationAppMessage {
                local_dest: local_hash,
                peer: incoming.peer,
                peer_dest,
                msg_type: clove.msg_type,
                msg_id: clove.msg_id,
                payload: clove.payload,
                enqueued_ms,
                enqueued_epoch,
            };
            let len = message.payload.len() as u64;
            match app {
                Some(inbox) => match inbox.try_send(message) {
                    Ok(()) => i2p_metrics::METRICS.app_rx.push(len, enqueued_ms),
                    Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                        // The consumer is behind. Dropping the newest message is
                        // what a stuck application would do anyway, and counting it
                        // keeps the queue's depth meaningful.
                        i2p_metrics::METRICS.app_rx_dropped.inc();
                        tracing::debug!(
                            local_dest = ?local_hash,
                            len,
                            "destination: app inbox full, message dropped"
                        );
                    }
                    Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                        // Nobody is listening any more because the session was torn
                        // down, so the message is a drop like the `Full` one rather
                        // than a silent disappearance.
                        i2p_metrics::METRICS.app_rx_dropped.inc();
                        tracing::debug!("destination: app inbox closed, message dropped");
                    }
                },
                None => {
                    tracing::debug!(
                        msg_id = clove.msg_id,
                        len,
                        "destination: DataMessage received (no app inbox wired)"
                    );
                }
            }
        } else if clove.msg_type == I2npMessageType::DatabaseStore as u8 {
            stores.push(clove);
        } else {
            tracing::debug!(
                msg_type = clove.msg_type,
                msg_id = clove.msg_id,
                len = clove.payload.len(),
                "destination: clove received (unhandled type)"
            );
        }
    }
    for clove in stores {
        match DatabaseStore::decode(&clove.payload) {
            Ok(store) => {
                // A set a peer pushed inside a garlic clove is not a published
                // store: it must be usable locally but must never leave as a
                // floodfill answer.
                let stored = netdb
                    .store_private_leaseset(store.key, store.store_type, store.value)
                    .await;
                // The line is logged at debug rather than info, because a remote
                // peer decides how often it fires and an info line per clove was
                // something that peer could force.
                tracing::debug!(
                    msg_id = clove.msg_id,
                    store_type = store.store_type,
                    stored = stored.is_valid(),
                    changed = stored.is_change(),
                    "destination: lease set stored from garlic clove"
                );
            }
            Err(e) => {
                tracing::warn!(error = %e, "destination: bad DatabaseStore clove");
            }
        }
    }
    Ok(Some(incoming))
}

/// Builds a DataMessage garlic clove block for outgoing application payloads.
///
/// The delivery instructions name the destination, using flag `1 << 5`
/// followed by the 32-byte target hash, in keeping with the wire convention
/// for every clove that must reach a destination. Local delivery of a
/// DataMessage is a silent drop on the receiving router: when the delivery
/// mode is local, the data is discarded, since data messages aimed at the
/// local router are treated as load tests while real data messages target
/// destinations. That is why an eepsite never answered our SYN with a SYN-ACK
/// when the garlic decrypted as locally delivered and then came to nothing.
pub fn data_message_block(target: &[u8; 32], payload: &[u8], now: u64) -> PayloadBlock {
    use i2p_client::destination::CLOVE_EXPIRATION_SECS;
    use i2p_i2np::garlic::{build_ecies_clove_body, EciesDelivery};
    let body = build_ecies_clove_body(
        &EciesDelivery::Destination(*target),
        I2npMessageType::DataMessage as u8,
        rand::random::<u32>(),
        (now + CLOVE_EXPIRATION_SECS as u64) as u32,
        payload,
    );
    PayloadBlock::GarlicClove(body)
}

/// Reports whether a cached lease set still carries a usable lease at `now`,
/// since the set expires with its last valid lease. The resolution path uses
/// this check to flush stale copies instead of letting them pin the
/// destination.
pub(crate) fn has_valid_lease(ls: &LeaseSet2, now: u64) -> bool {
    ls.leases.iter().any(|l| l.is_valid_at(now))
}

/// Describes how a send that finds no cached remote lease set may obtain one.
///
/// The blocking senders, namely a streaming SYN, an I2CP retry or a loopback echo,
/// own the outcome and wait for the walk step. A fire-and-forget datagram must not,
/// so at most one background walk runs per sending context, pool and target.
#[derive(Clone, Debug, Default)]
pub enum LookupPolicy {
    /// Runs one urgent walk step now and reports its outcome.
    #[default]
    Blocking,
    /// Admits one background walk step for this `(context, pool, target)` and
    /// holds the datagram until the set arrives; `cancel` ends the walk along
    /// with the session that owns it.
    Background {
        cancel: i2p_client::cancel::SendCancel,
    },
}

/// Sets the admission window of a background walk: it matches the router's
/// walk budget, so a new walk is allowed once the previous one has expired
/// ([`crate::context::LS_REQUEST_MAX_AGE_MS`]).
const BACKGROUND_LOOKUP_WINDOW_MS: u64 = crate::context::LS_REQUEST_MAX_AGE_MS;

/// Sets the upper bound of one background walk. A walk that cannot even
/// select floodfills or hand its requests to a tunnel, as when the shaper is
/// wedged, ends here instead of holding the task and the destination context
/// forever.
const BACKGROUND_LOOKUP_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(crate::context::LS_REQUEST_MAX_AGE_MS / 1000);

/// Sets the pause between two hops of a background walk that this task
/// initiates: the same pacing that [`crate::context::lease_set_lookup_step`]
/// applies, awaited here so that a `0` answer from the step unambiguously
/// means the walk is exhausted.
const BACKGROUND_LOOKUP_HOP_INTERVAL: std::time::Duration =
    std::time::Duration::from_millis(crate::context::LS_MIN_HOP_INTERVAL_MS);

/// Admits one background lease-set walk for `target` in `destination`'s context and
/// drives it in its own task.
///
/// Returns whether the walk was admitted; `false` means a walk for the same
/// `(context, pool, target)` is still pending and this request only counts as
/// coalesced. The caller reports the send as dropped either way, since a
/// datagram send never waits for the network answer.
///
/// The task steps the walk at the router's own hop pacing
/// ([`crate::context::LS_MIN_HOP_INTERVAL_MS`]) until the store arrives, the
/// walk is exhausted, [`BACKGROUND_LOOKUP_TIMEOUT`] passes or its session is
/// cancelled. That keeps the old per-datagram retry behaviour without letting
/// a burst of datagrams multiply it.
async fn start_background_lookup(
    ctx: &RouterContext,
    tunnels: &TunnelManager,
    netdb: &NetDb,
    destination: &SharedDestination,
    target: &[u8; 32],
    pool: &PoolId,
    cancel: &i2p_client::cancel::SendCancel,
) -> bool {
    if cancel.is_cancelled() {
        return false;
    }
    // Two real budgets are taken before any task exists: the router-wide slot and
    // this destination's semaphore. Both are returned by RAII, so a cancelled or
    // panicking walk cannot leak them the way the old `try_lock`-based admission
    // release could.
    let Some(global_slot) = ctx.begin_dg_lookup_job() else {
        return false;
    };
    let (slot, admitted) = {
        let mut dcx = destination.lock().await;
        match dcx.try_acquire_lookup_slot() {
            Some(slot) => {
                let admitted =
                    dcx.begin_background_lookup(target, pool, now_ms(), BACKGROUND_LOOKUP_WINDOW_MS);
                (slot, admitted)
            }
            None => return false,
        }
    };
    if !admitted {
        return false;
    }
    let ctx = ctx.clone();
    let tunnels = tunnels.clone();
    let netdb = netdb.clone();
    let destination = destination.clone();
    let target = *target;
    let pool = *pool;
    let cancel = cancel.clone();
    tokio::spawn(async move {
        // The walk's slots live exactly as long as the task.
        let _slot = slot;
        let _global = global_slot;
        let deadline = tokio::time::Instant::now() + BACKGROUND_LOOKUP_TIMEOUT;
        let mut sent_total = 0usize;
        let mut cancelled = false;
        'walk: loop {
            if tokio::time::Instant::now() >= deadline {
                break;
            }
            // The store arrived, either as a DatabaseStore push or as the
            // reply to an earlier hop, so nothing is left to do. A contended
            // context lock may not outlive the walk either, and the session's
            // cancellation ends the task even here.
            let resolved = tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    cancelled = true;
                    break 'walk;
                }
                held = tokio::time::timeout_at(deadline, destination.lock()) => match held {
                    Ok(dcx) => dcx.remote_leaseset(&target).is_some(),
                    Err(_) => break 'walk,
                },
            };
            if resolved {
                break;
            }
            if sent_total > 0 {
                // The pacing between hops follows the lease-set request rule;
                // a `DatabaseSearchReply` hop is driven by the hook instead.
                let pause = tokio::time::sleep(BACKGROUND_LOOKUP_HOP_INTERVAL);
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => {
                        cancelled = true;
                        break 'walk;
                    }
                    _ = pause => {}
                }
            }
            let step = tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    cancelled = true;
                    break 'walk;
                }
                step = tokio::time::timeout_at(
                    deadline,
                    request_lease_set(&ctx, &tunnels, &netdb, &target, Some(&pool)),
                ) => match step {
                    Ok(step) => step,
                    Err(_) => break 'walk,
                },
            };
            if step == 0 {
                // The walk is exhausted or aged, and pacing cannot be the
                // reason because the hop interval was awaited: the next
                // datagram after the admission window starts a fresh cycle.
                break;
            }
            sent_total += step;
        }
        if cancelled {
            // Frees the admission under the same bounded wait the normal path uses:
            // a contended lock must not silence this target for the rest of the
            // window, and unlike the old `try_lock` the wait is bounded. The slots
            // themselves already returned with the task's guards.
            if let Ok(mut dcx) =
                tokio::time::timeout(BACKGROUND_LOOKUP_HOP_INTERVAL, destination.lock()).await
            {
                dcx.end_background_lookup(&target, &pool, 0);
            }
            tracing::debug!(
                target = %hex::encode(target),
                sent = sent_total,
                "destination: background lease-set walk cancelled with its session"
            );
            return;
        }
        // A step that never reached a floodfill frees the admission so the
        // next send can retry; a step that did reach one keeps it until the
        // store arrives or the window expires.
        if let Ok(mut dcx) =
            tokio::time::timeout(BACKGROUND_LOOKUP_HOP_INTERVAL, destination.lock()).await
        {
            dcx.end_background_lookup(&target, &pool, sent_total);
        }
        // A datagram held for this destination leaves as soon as the walk ends with
        // a usable set. Unresolved targets are put back by the flush and expire
        // with their TTL.
        let flushed = flush_pending_datagrams(&ctx, &tunnels, &netdb, &destination, &target).await;
        tracing::debug!(
            target = %hex::encode(target),
            sent = sent_total,
            flushed,
            "destination: background lease-set walk finished"
        );
    });
    true
}

/// Retries the datagrams held for `target`.
///
/// The method is called when a lookup ends and by tests. Resolution is cached
/// only through `resolve_cached_target`: no walk is started and nothing is
/// queued again. A datagram whose target is still unresolved goes back into
/// the bucket under its original TTL, so a later flush can serve it. The
/// return value is the number of datagrams that left the queue, that is,
/// attempted sends.
pub async fn flush_pending_datagrams(
    ctx: &RouterContext,
    tunnels: &TunnelManager,
    netdb: &NetDb,
    destination: &SharedDestination,
    target: &[u8; 32],
) -> usize {
    let pending = {
        let mut dcx = destination.lock().await;
        dcx.take_pending_datagrams(target, now_secs())
    };
    if pending.is_empty() {
        return 0;
    }
    let mut attempted = 0usize;
    let mut unserved = Vec::new();
    // Groups resolved datagrams by `(pool, concrete)` so that multiple small held
    // datagrams pack into shared 1024-byte `TunnelData` cells.
    let mut grouped_order: Vec<(PoolId, [u8; 32])> = Vec::new();
    type GroupedPlanMap = std::collections::HashMap<
        (PoolId, [u8; 32]),
        (Option<u32>, Vec<OutgoingTunnelMessage>),
    >;
    let mut grouped_plans: GroupedPlanMap = std::collections::HashMap::new();
    for held in pending {
        if held.cancel.is_cancelled() {
            continue;
        }
        let Some(concrete) =
            resolve_cached_target(destination, netdb, target, now_secs()).await
        else {
            unserved.push(held);
            continue;
        };
        attempted += 1;
        match plan_outgoing_blocks(
            ctx,
            tunnels,
            netdb,
            destination,
            &held.addressed,
            &concrete,
            &held.blocks,
            &held.pool,
        )
        .await
        {
            Ok((plan, pinned)) => {
                let key = (held.pool, concrete);
                let entry = grouped_plans.entry(key).or_insert_with(|| {
                    grouped_order.push(key);
                    (pinned, Vec::new())
                });
                entry.1.push(plan);
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "destination: a held datagram could not be planned"
                );
            }
        }
    }
    for key in grouped_order {
        let Some((pinned, plans)) = grouped_plans.remove(&key) else {
            continue;
        };
        let (pool, concrete) = key;
        match send_plans_batch(ctx, tunnels, plans, &pool, &concrete, pinned).await {
            Ok(used) => {
                if pinned != Some(used) {
                    destination.lock().await.pin_out_tunnel(&concrete, used);
                }
            }
            Err(e) => {
                destination.lock().await.unpin_out_tunnel(&concrete);
                tracing::warn!(
                    error = %e,
                    "destination: held datagram batch could not be sent"
                );
            }
        }
    }
    if !unserved.is_empty() {
        destination
            .lock()
            .await
            .requeue_pending_datagrams(target, unserved, now_secs());
    }
    attempted
}

/// Resolves `dest_hash` from what is already cached: the destination's remote
/// cache followed by the NetDB copy, including plain meta lease sets. The
/// method never touches the network. It returns the concrete target, or
/// `None` when any step of the chain is missing.
async fn resolve_cached_target(
    destination: &SharedDestination,
    netdb: &NetDb,
    dest_hash: &[u8; 32],
    now: u64,
) -> Option<[u8; 32]> {
    let mut target = *dest_hash;
    for _ in 0..4 {
            let (cached, nearing_expiry) = {
                let mut dcx = destination.lock().await;
                if dcx
                    .remote_leaseset(&target)
                    .is_some_and(|ls| !has_valid_lease(ls, now))
                {
                    dcx.drop_remote_leaseset(&target);
                }
                let has = dcx.remote_leaseset(&target).is_some();
                let expiring = has && dcx.refresh_request_due(&target, now);
                (has, expiring)
            };
            if cached && !nearing_expiry {
                return Some(target);
            }
            if let Some((store_type, value)) = netdb.get_leaseset(&target).await {
                match store_type {
                    STORE_TYPE_STANDARD_LEASESET2 => {
                        let mut dcx = destination.lock().await;
                        let _ = dcx.update_remote_leaseset(&value, now);
                        if dcx.remote_leaseset(&target).is_some() {
                            return Some(target);
                        }
                    }
                    STORE_TYPE_META_LEASESET2 if !cached => {
                        let meta = i2p_core::ls2::MetaLeaseSet2::parse_and_verify(&value).ok()?;
                        let next = meta.pick_target(now)?;
                        if next == target {
                            return None;
                        }
                        target = next;
                        continue;
                    }
                    _ => {}
                }
            }
            if cached {
                return Some(target);
            }
            return None;
    }
    None
}

/// Rewrites the delivery instructions of outgoing cloves that still name a meta
/// lease set: after the resolver has picked a concrete target, the clove must be
/// addressed to that target rather than to the meta hash (in parity with the
/// reference behaviour).
fn retarget_cloves(
    blocks: &[PayloadBlock],
    meta: &[u8; 32],
    target: &[u8; 32],
) -> Vec<PayloadBlock> {
    blocks
        .iter()
        .map(|block| {
            let PayloadBlock::GarlicClove(body) = block else {
                return block.clone();
            };
            let Some(clove) = parse_ecies_clove(body) else {
                return block.clone();
            };
            match clove.delivery {
                EciesDelivery::Destination(hash) if hash == *meta => PayloadBlock::GarlicClove(
                    build_ecies_clove_body(
                        &EciesDelivery::Destination(*target),
                        clove.msg_type,
                        clove.msg_id,
                        clove.expiration_secs,
                        &clove.payload,
                    ),
                ),
                _ => block.clone(),
            }
        })
        .collect()
}

/// Drives one admitted background refresh of a still-usable lease set.
///
/// The task runs after the user's request has already left the router: the send
/// path pays only the admission and this `spawn`. Before the data path awaited
/// `request_lease_set_now` here, so the first garlic of a burst waited for the
/// floodfill request to be posted, including tunnel selection, the shaper and up to
/// three floodfills, while the cached set was perfectly good.
///
/// The walk steps at the router's own hop pacing for at most
/// [`BACKGROUND_LOOKUP_TIMEOUT`] and stops when a newer copy of the set
/// arrives, when its cycle is exhausted, or when the session that asked is
/// gone; the `Weak` handle is how the task learns that without keeping the
/// session alive. The first step is urgent, opening the cycle and skipping
/// the reply-tunnel grace, and later hops use the passive walk, which
/// terminates at the floodfill cap instead of restarting, so the retries are
/// bounded and not merely the time.
///
/// The `baseline` argument is the arrival stamp of the copy being refreshed, read
/// by the caller before this task starts: reading it inside the task let a copy
/// that arrived in the spawn window become its own baseline, so the walk never saw
/// it as new and ran until exhausted.
///
/// Routing and privacy stay exactly those of the caller: `pool` is the
/// destination's own pool and never a foreign client pool, the request rides an
/// outbound tunnel like every other lookup, and a known ELS2 target is refreshed
/// through its daily blinded store hash, while the inner hash is never asked.
#[allow(clippy::too_many_arguments)]
fn spawn_refresh(
    ctx: &RouterContext,
    tunnels: &TunnelManager,
    netdb: &NetDb,
    destination: &SharedDestination,
    target: &[u8; 32],
    pool: &PoolId,
    ticket: crate::context::RefreshTicket,
    baseline: Option<u64>,
) {
    let ctx = ctx.clone();
    let tunnels = tunnels.clone();
    let netdb = netdb.clone();
    let target = *target;
    let pool = *pool;
    let weak = Arc::downgrade(destination);
    tokio::spawn(async move {
        // The budget is held for the whole job, and the router-wide slot
        // returns on every exit path, including a panic.
        let _ticket = ticket;
        let mut sent_total = 0usize;
        // The ELS2 case comes first: a known inner destination has no store
        // under its own hash, so a plain lookup would only reveal it to the
        // floodfills. The blinded resolver refreshes today's store hash and
        // dedupes per store hash by itself.
        let finish = |sent_total: usize| {
            tracing::debug!(
                target = %hex::encode(target),
                sent = sent_total,
                "destination: background lease-set refresh finished"
            );
        };
        if ctx.refresh_blinded_target(&target) {
            if let Some(shared) = weak.upgrade() {
                shared
                    .lock()
                    .await
                    .end_background_lookup(&target, &pool, 0);
            }
            finish(0);
            return;
        }
        let deadline = tokio::time::Instant::now() + BACKGROUND_LOOKUP_TIMEOUT;
        // Records when the cached copy being refreshed was learned: a newer one
        // means the walk is done (`RemoteDestination::received_at_secs`). The
        // caller captured this stamp before the task existed.
        loop {
            if tokio::time::Instant::now() >= deadline {
                break;
            }
            let Some(shared) = weak.upgrade() else {
                // The session is gone, and its admission died with it.
                tracing::debug!(
                    target = %hex::encode(target),
                    "destination: background lease-set refresh cancelled with its session"
                );
                return;
            };
            // Syncs any newer copy that already landed in the NetDB before
            // sending another floodfill lookup; `update_remote_leaseset`
            // ignores older or equal `published_secs`.
            if let Ok(Some((STORE_TYPE_STANDARD_LEASESET2, value))) =
                tokio::time::timeout_at(deadline, netdb.get_leaseset(&target)).await
            {
                if let Ok(mut dcx) = tokio::time::timeout_at(deadline, shared.lock()).await {
                    let _ = dcx.update_remote_leaseset(&value, now_secs());
                }
            }
            let current = match tokio::time::timeout_at(deadline, shared.lock()).await {
                Ok(dcx) => dcx.remote_received_at(&target),
                Err(_) => break,
            };
            if baseline.is_some_and(|before| current.is_some_and(|at| at > before)) {
                break;
            }
            if sent_total > 0 {
                let pause = tokio::time::sleep(BACKGROUND_LOOKUP_HOP_INTERVAL);
                if tokio::time::timeout_at(deadline, pause).await.is_err() {
                    break;
                }
            }
            // The first step is urgent, so a dead cycle is restarted rather
            // than reported as zero, while later steps are passive so that
            // the walk ends at the floodfill cap.
            let step = if sent_total == 0 {
                tokio::time::timeout_at(
                    deadline,
                    request_lease_set_now(&ctx, &tunnels, &netdb, &target, Some(&pool)),
                )
                .await
            } else {
                tokio::time::timeout_at(
                    deadline,
                    request_lease_set(&ctx, &tunnels, &netdb, &target, Some(&pool)),
                )
                .await
            };
            match step {
                Ok(0) => break, // The cycle is exhausted, with nothing left to ask in this round.
                Ok(sent) => sent_total += sent,
                Err(_) => break,
            }
        }
        // A step that never reached a floodfill frees the admission at once
        // so the next send retries; a step that did reach one keeps it until
        // the window expires or the store arrives.
        if let Some(shared) = weak.upgrade() {
            if let Ok(mut dcx) =
                tokio::time::timeout(BACKGROUND_LOOKUP_HOP_INTERVAL, shared.lock()).await
            {
                dcx.end_background_lookup(&target, &pool, sent_total);
            }
        }
        finish(sent_total);
    });
}

/// Sends payload blocks to a remote destination.
///
/// The method resolves the remote lease set from the cache or by a NetDB lookup,
/// prepares the tunnel message ([`DestinationContext::plan_outgoing`]) and sends it
/// through an established outbound tunnel of `pool`, which is the sending
/// destination's own tunnel pool.
#[allow(clippy::too_many_arguments)]
pub async fn send_blocks_to_destination(
    ctx: &RouterContext,
    tunnels: &TunnelManager,
    netdb: &NetDb,
    destination: &SharedDestination,
    dest_hash: &[u8; 32],
    blocks: &[PayloadBlock],
    pool: &PoolId,
    lookup: &LookupPolicy,
) -> Result<()> {
    let now = now_secs();
    // Resolves `dest_hash`, following plain meta lease sets of store type 7:
    // a meta set carries no leases itself and points at other destinations.
    let mut target = *dest_hash;
    let mut hops = 0usize;
    loop {
        // Under the destination lock only the cache lookups run, together with the
        // self-adoption and expired-copy flush that keep a stale set from pinning
        // the destination. The NetDB fetch below runs outside the lock: it awaits a
        // floodfill walk, and every other sender to this destination used to queue
        // behind that round trip.
        let (cached, nearing_expiry) = {
            let mut dcx = destination.lock().await;
            if target == *dcx.ident_hash() {
                // Self-addressing, or loopback, takes our own published lease
                // set as the remote target. It always refreshes from the
                // latest publication, because a stale adopted copy used to
                // pin the destination forever: its leases expired and every
                // send failed with "no valid lease" until restart, as
                // observed in debug_tail1.
                dcx.adopt_own_leaseset(now);
            }
            // A cached set whose leases have all expired must not count as
            // resolved: it is flushed so that the fresh DatabaseStore copy,
            // pushed by floodfills in the meantime or fetched below, can be
            // adopted, and a request is made again when the NetDB has none
            // either. This is the same "stale copy pins the destination"
            // failure mode as the self-adopted set above, seen in live21 when
            // the set for `stats.i2p` expired at 06:40 and every send stayed
            // on "no valid lease" until restart. The cleanup of remote lease
            // sets drops expired entries, and a lease-set request runs again
            // on expiry.
            if dcx
                .remote_leaseset(&target)
                .is_some_and(|ls| !has_valid_lease(ls, now))
            {
                dcx.drop_remote_leaseset(&target);
            }
            let has = dcx.remote_leaseset(&target).is_some();
            let expiring = has && dcx.refresh_request_due(&target, now);
            (has, expiring)
        };
        if cached && !nearing_expiry {
            break;
        }
        if let Some((store_type, value)) = netdb.get_leaseset(&target).await {
            let mut dcx = destination.lock().await;
            let still_missing = dcx.remote_leaseset(&target).is_none();
            match store_type {
                STORE_TYPE_STANDARD_LEASESET2 => {
                    // The `adopt_remote_leaseset` call keeps the existing
                    // copy when `published_secs <= existing`, so adopting a
                    // newer NetDB copy ahead of expiry never downgrades a
                    // fresher push.
                    if still_missing {
                        dcx.update_remote_leaseset(&value, now)?;
                    } else {
                        let _ = dcx.update_remote_leaseset(&value, now);
                    }
                }
                STORE_TYPE_META_LEASESET2 if still_missing => {
                    if let Ok(meta) = i2p_core::ls2::MetaLeaseSet2::parse_and_verify(&value) {
                        if let Some(next) = meta.pick_target(now) {
                            if next == target {
                                // A self-referential entry would spin until
                                // the hop limit, so it is treated as a dead
                                // end.
                                tracing::warn!(
                                    "destination: meta lease set points at itself; ignoring it"
                                );
                            } else {
                                tracing::debug!(
                                    meta = %hex::encode(target),
                                    next = %hex::encode(next),
                                    "destination: following meta lease set"
                                );
                                drop(dcx);
                                target = next;
                                hops += 1;
                                if hops > 3 {
                                    return Err(anyhow!("meta lease set chain too long"));
                                }
                                continue;
                            }
                        } else {
                            tracing::warn!(
                                "destination: meta lease set has no valid entries"
                            );
                        }
                    }
                }
                _ => {}
            }
            if dcx.remote_leaseset(&target).is_some() {
                break;
            }
        } else if cached {
            break;
        }
        // A known ELS2 inner destination has no store under its own hash: asking
        // for it can never succeed and reveals the hidden destination to the
        // floodfills. The daily encrypted lease set is refreshed through its
        // blinded store hash instead.
        if ctx.refresh_blinded_target(&target) {
            return Err(anyhow!(
                "lease set unknown; encrypted lease set refresh requested for the blinded store"
            ));
        }
        // Nothing was found under the destination's own hash, and the destination
        // may publish an encrypted lease set whose store lives at the daily blinded
        // hash. It is marked so the name resolver tries the b33 route instead of
        // repeating a plain lookup that can never succeed; in live151, `zzz.i2p`
        // and `stats.i2p` were 0 out of 60 each for exactly this reason. The mark
        // is set only after repeated misses, because marking the very first miss
        // turned the parallel streams of one page load into hollow b33 searches for
        // plain sites.
        if ctx.note_plain_ls_miss(&target) {
            ctx.note_blinded_candidate(&target);
        }
        match lookup {
            LookupPolicy::Blocking => {
                let sent =
                    request_lease_set_now(ctx, tunnels, netdb, &target, Some(pool)).await;
                return Err(anyhow!(
                    "lease set unknown; lookup sent to {sent} floodfills, retry after the store arrives"
                ));
            }
            LookupPolicy::Background { cancel } => {
                // The datagram is held while the walk runs, since a request and
                // response protocol over SAM would otherwise lose its first packet.
                // The bucket is bounded and the datagram expires with
                // `PENDING_DATAGRAM_TTL_SECS`.
                let queued = {
                    let mut dcx = destination.lock().await;
                    dcx.queue_datagram(&target, dest_hash, pool, blocks, now, cancel)
                };
                let started = start_background_lookup(
                    ctx,
                    tunnels,
                    netdb,
                    destination,
                    &target,
                    pool,
                    cancel,
                )
                .await;
                if queued {
                    return Ok(());
                }
                return Err(anyhow!(if started {
                    "lease set unknown; background lookup started, retry after the store arrives"
                } else {
                    "lease set unknown; a lookup for this destination is already in flight or the lookup budget is exhausted"
                }));
            }
        }
    }
    // A send that followed a meta lease set addresses the concrete target; leaving
    // the meta hash inside the clove would make the receiving destination drop it.
    send_planned_blocks(
        ctx,
        tunnels,
        netdb,
        destination,
        dest_hash,
        &target,
        blocks,
        pool,
    )
    .await
}

/// Selects one outgoing garlic for a resolved target without sending it yet,
/// scheduling any proactive LeaseSet refresh after the selection step. The function
/// is shared by [`send_planned_blocks`] and the batched
/// [`flush_pending_datagrams`].
#[allow(clippy::too_many_arguments)]
async fn plan_outgoing_blocks(
    ctx: &RouterContext,
    tunnels: &TunnelManager,
    netdb: &NetDb,
    destination: &SharedDestination,
    dest_hash: &[u8; 32],
    target: &[u8; 32],
    blocks: &[PayloadBlock],
    pool: &PoolId,
) -> Result<(OutgoingTunnelMessage, Option<u32>)> {
    let now = now_secs();
    let retargeted;
    let blocks: &[PayloadBlock] = if *target != *dest_hash {
        retargeted = retarget_cloves(blocks, dest_hash, target);
        &retargeted
    } else {
        blocks
    };
    let (plan, pinned, refresh) = {
        let mut dcx = destination.lock().await;
        let mut refresh = None;
        if dcx.refresh_request_due(target, now)
            && dcx.begin_background_lookup(
                target,
                pool,
                now_ms(),
                BACKGROUND_LOOKUP_WINDOW_MS,
            )
        {
            match ctx.begin_refresh_job() {
                Some(ticket) => {
                    dcx.mark_refresh_requested(target, now);
                    refresh = Some((ticket, dcx.remote_received_at(target)));
                }
                None => dcx.end_background_lookup(target, pool, 0),
            }
        }
        dcx.touch_remote(target, now);
        let pinned = dcx.pinned_out_tunnel(target);
        (dcx.begin_outgoing(target, blocks, now), pinned, refresh)
    };
    let plan = match plan {
        Ok(OutgoingPlan::Ready(plan)) => Ok(plan),
        Ok(OutgoingPlan::NewSession(plan)) => {
            match crate::context::run_crypto_blocking(move || plan.build()).await {
                Ok(built) => destination.lock().await.finish_outgoing(built, now),
                Err(e) => Err(e),
            }
        }
        Err(e) => Err(e),
    };
    if let Some((ticket, baseline)) = refresh {
        spawn_refresh(
            ctx,
            tunnels,
            netdb,
            destination,
            target,
            pool,
            ticket,
            baseline,
        );
    }
    plan.map(|p| (p, pinned))
}

/// Selects and sends blocks for a resolved target.
///
/// The `dest_hash` argument is what the caller addressed, possibly a meta lease
/// set, while `target` is the concrete destination whose leases and keys are used.
/// The function is kept separate from [`send_blocks_to_destination`] so the
/// held-datagram flush can reuse it without forming a recursive async call graph.
#[allow(clippy::too_many_arguments)]
async fn send_planned_blocks(
    ctx: &RouterContext,
    tunnels: &TunnelManager,
    netdb: &NetDb,
    destination: &SharedDestination,
    dest_hash: &[u8; 32],
    target: &[u8; 32],
    blocks: &[PayloadBlock],
    pool: &PoolId,
) -> Result<()> {
    let now = now_secs();
    let retargeted;
    let blocks: &[PayloadBlock] = if *target != *dest_hash {
        retargeted = retarget_cloves(blocks, dest_hash, target);
        &retargeted
    } else {
        blocks
    };
    // One lock acquisition covers the "prepare this send" step: the
    // proactive-refresh decision, the recency touch, the lease pick, the
    // pinned-tunnel read and the cheap session branch all consult the same map
    // entry, and this path runs once per message of a bulk transfer (counted four
    // acquisitions on the happy path). The New Session key agreement is
    // deliberately not part of it.
    //
    // A resolved but old set belongs to a slowly dying destination: it stays
    // usable until its last lease expires, so nothing in the path above ever
    // asks for a newer copy. In live154 the canary connected through a set
    // with `age_secs=592` against `expires=599`, and live152 showed picks
    // with 1 to 4 seconds of lease life left. The floodfills are therefore
    // asked in the background while the old copy keeps serving, so that the
    // replacement arrives before the tunnels die.
    //
    // The refresh is only admitted here: one job per session, pool and target, so a
    // burst of sends or the second stream of the same destination joins the walk
    // already in flight, and the router-wide budget bounds how many of these tasks
    // may exist at all.
    let (plan, pinned, refresh) = {
        let mut dcx = destination.lock().await;
        let mut refresh = None;
        if dcx.refresh_request_due(target, now)
            && dcx.begin_background_lookup(
                target,
                pool,
                now_ms(),
                BACKGROUND_LOOKUP_WINDOW_MS,
            )
        {
            match ctx.begin_refresh_job() {
                Some(ticket) => {
                    // The throttle is armed only once both budgets have accepted
                    // the job, and the baseline for "a newer copy arrived" is
                    // captured before the task starts, so a copy landing in between
                    // cannot become the baseline.
                    dcx.mark_refresh_requested(target, now);
                    refresh = Some((ticket, dcx.remote_received_at(target)));
                }
                None => dcx.end_background_lookup(target, pool, 0),
            }
        }
        // Feeds the proactive refresh: a destination we are sending to at
        // this moment must still be warm when the user comes back a few
        // minutes later.
        dcx.touch_remote(target, now);
        let pinned = dcx.pinned_out_tunnel(target);
        (dcx.begin_outgoing(target, blocks, now), pinned, refresh)
    };
    // A New Session's key agreement, including Elligator2 key generation and X25519
    // or ML-KEM-768, runs without the destination mutex; under the lock it stalled
    // every other flow of this destination for the duration of the handshake
    // crypto. Committing the result takes the lock again only for the short state
    // update.
    let plan = match plan {
        Ok(OutgoingPlan::Ready(plan)) => Ok(plan),
        Ok(OutgoingPlan::NewSession(plan)) => {
            match crate::context::run_crypto_blocking(move || plan.build()).await {
                Ok(built) => destination.lock().await.finish_outgoing(built, now),
                Err(e) => Err(e),
            }
        }
        Err(e) => Err(e),
    };
    let plan = match plan {
        Ok(plan) => plan,
        Err(e) => {
            // The cached copy cannot carry this send any more, and the
            // refresh is the only thing that can fix the destination, so the
            // refresh is posted before the failure is reported.
            if let Some((ticket, baseline)) = refresh {
                spawn_refresh(
                    ctx,
                    tunnels,
                    netdb,
                    destination,
                    target,
                    pool,
                    ticket,
                    baseline,
                );
            }
            return Err(e);
        }
    };
    let outcome = send_plan(ctx, tunnels, plan, pool, target, pinned).await;
    match &outcome {
        Ok(used) => {
            // A tunnel used for a `(from,to)` pair is remembered, and the
            // next message to this destination reuses it unless the tunnel
            // stops being usable or its first hop turns backlogged.
            if pinned != Some(*used) {
                destination.lock().await.pin_out_tunnel(target, *used);
            }
        }
        Err(_) => {
            // A path that just failed is never pinned, so the next attempt
            // starts from a fresh selection.
            destination.lock().await.unpin_out_tunnel(target);
        }
    }
    // The data is on its way, and only now is the refresh posted in its own task.
    // Waiting for even its local hand-off here is what made a usable lease set cost
    // the first garlic of a burst the whole floodfill request.
    if let Some((ticket, baseline)) = refresh {
        spawn_refresh(
            ctx,
            tunnels,
            netdb,
            destination,
            target,
            pool,
            ticket,
            baseline,
        );
    }
    outcome.map(|_| ())
}

/// Keeps the lease sets of recently used destinations warm.
///
/// The maintenance loop runs this once a minute. The send-path refresh fires only
/// inside the 90 s expiry margin and therefore never runs while the user is idle,
/// so a destination that is visited, left alone for a few minutes and visited again
/// is cold on the second visit and the first request pays for a full lookup, as the
/// client path. This asks for a newer copy while the current one still has minutes
/// of life, giving the lookup time to complete before anything needs it.
///
/// Each pass is bounded by [`crate::dest::HOT_REFRESH_MAX_PER_PASS`], and the
/// per-destination throttle inside `hot_refresh_due` keeps a caller that runs
/// every minute from spamming.
pub async fn refresh_hot_remotes(
    ctx: &RouterContext,
    tunnels: &TunnelManager,
    netdb: &NetDb,
    destination: &SharedDestination,
    pool: &PoolId,
) {
    let now = now_secs();
    let due = {
        let mut dcx = destination.lock().await;
        // Otherwise expired sets would stay in the remote tables until the send
        // path happened to touch them.
        dcx.prune_remote_leasesets(now);
        dcx.hot_refresh_due(now, LEASESET_HOT_REFRESH_SECS, HOT_REFRESH_MAX_PER_PASS)
    };
    if due.is_empty() {
        return;
    }
    for target in due {
        // An ELS2 inner destination has no store under its own hash, so the daily
        // encrypted lease set is refreshed instead of leaking the inner hash to the
        // floodfills with a lookup that always misses.
        if ctx.refresh_blinded_target(&target) {
            tracing::debug!(
                dest = %hex::encode(target),
                "destination: ELS2 target; refreshed the blinded store instead of a plain lookup"
            );
            continue;
        }
        // The call is `request_lease_set_now`, not the passive
        // `request_lease_set`: the passive walk only advances a cycle that is
        // already open and answers `sent = 0` for a fresh one. On 2026-11-26
        // the proactive refresh fired 258 s after the last visit and sent
        // zero lookups, so the set expired anyway and the next visit still
        // failed. The urgent variant opens a cycle and skips the reply-tunnel
        // grace, which costs three direct lookups per hot destination every
        // four minutes.
        let sent = request_lease_set_now(ctx, tunnels, netdb, &target, Some(pool)).await;
        tracing::debug!(
            dest = %hex::encode(target),
            sent,
            "destination: proactive refresh of a recently used lease set"
        );
    }
}

/// Sets the upper bound of proactive refresh requests per destination and
/// pass.
pub const HOT_REFRESH_MAX_PER_PASS: usize = 8;

/// Picks an outbound tunnel for `pool`: only the pool's own tunnels are
/// candidates.
///
/// Sharing with another client pool is forbidden, because two unrelated
/// destinations behind one OBEP are linkable, and sharing with the router's
/// exploratory pool is forbidden as well: its bootstrap tunnels are short and carry
/// the router's own identity, so client data never rides them. A client pool
/// without a usable outbound returns `None`, and the caller defers the message. The
/// `excluded` list names the ids this attempt has already rejected, namely the
/// retry's failed tunnel from `send_plan` and every candidate this walk rejected.
///
/// A tunnel whose first hop is backlogged is passed over (the reference selection
/// checks the leader's backlog), since the message would only join that peer's
/// queue. Up to [`MAX_BACKLOG_SKIPS`] candidates are tried, and each rejected one
/// joins `excluded` for the next selection; otherwise the round robin hands back
/// the same overloaded leader (`Tier A`), the repeat looks like the end of the walk
/// and the free tunnel is never checked (where the count ran 10, then 20, then 10).
/// When every candidate is backlogged, the first is used anyway, because a slow
/// path is better than no path.
async fn pick_outbound(
    ctx: &RouterContext,
    tunnels: &TunnelManager,
    pool: &PoolId,
    excluded: &[u32],
) -> Option<(u32, [u8; 32])> {
    let mut fallback = None;
    let mut checked: Vec<u32> = excluded.to_vec();
    for _ in 0..MAX_BACKLOG_SKIPS {
        let Some((id, first)) = pick_outbound_any(tunnels, pool, &checked).await else {
            break;
        };
        if checked.contains(&id) {
            break; // Every tunnel of the pool is excluded.
        }
        checked.push(id);
        if !ctx.is_backlogged(&first).await {
            return Some((id, first));
        }
        tracing::debug!(
            build_id = id,
            "destination: outbound tunnel has a backlogged first hop; trying another"
        );
        fallback.get_or_insert((id, first));
    }
    fallback
}

/// Sets the number of candidates [`pick_outbound`] looks at before it settles
/// for a tunnel with a backlogged first hop.
const MAX_BACKLOG_SKIPS: usize = 4;

/// Performs the work of [`pick_outbound`] without the first-hop backlog
/// check.
///
/// Only the pool's own usable tunnels are considered. The router's exploratory pool
/// is not a reserve for client data: those paths carry the router's own identity,
/// and the bootstrap builder used to make them one hop long, so a client message on
/// one would link the destination to this router. `None` must never be handed to
/// [`TunnelManager::next_outbound_for_send`] here either, because with no pool
/// filter it picks any pool, including a sibling client destination's.
async fn pick_outbound_any(
    tunnels: &TunnelManager,
    pool: &PoolId,
    excluded: &[u32],
) -> Option<(u32, [u8; 32])> {
    tunnels.next_outbound_for_send(Some(pool), excluded).await
}

/// Returns the tunnel to send through for `target`, namely the pinned one
/// while it is still good and a fresh round-robin pick otherwise.
///
/// The rule follows the reference one-shot client message selection: the per-pair
/// tunnel cache is kept unless the tunnel fails validation, which for us is
/// [`TunnelManager::outbound_ready`], or its first hop is backlogged. This affinity
/// is what gives a stream a stable path; without it the RTO of a stream is
/// estimated over tunnels whose latency differs by seconds, and the retransmissions
/// and abandoned handshakes that follow cost extra connections to the destination,
/// as the client path.
///
/// The `pinned` argument is the caller's cached build id, and the chosen id
/// is returned so the caller can store it.
pub(crate) async fn pick_outbound_pinned(
    ctx: &RouterContext,
    tunnels: &TunnelManager,
    pool: &PoolId,
    excluded: &[u32],
    pinned: Option<u32>,
) -> Option<(u32, [u8; 32])> {
    if let Some(id) = pinned {
        // A retry after a failed send must not go back to the same tunnel.
        if !excluded.contains(&id) {
            // The `outbound_ready` check also rejects a pin bound to another
            // pool.
            if let Some(first) = tunnels.outbound_ready(id, pool).await {
                if !ctx.is_backlogged(&first).await {
                    tunnels.note_pin_outcome(true);
                    return Some((id, first));
                }
                tracing::debug!(
                    build_id = id,
                    "destination: pinned outbound tunnel has a backlogged first hop; re-selecting"
                );
            } else {
                tracing::debug!(
                    build_id = id,
                    "destination: pinned outbound tunnel is no longer usable; re-selecting"
                );
            }
        }
    }
    // A backlogged pin is passed over by the re-selection's own first-hop check, so
    // it is not handed straight back.
    let picked = pick_outbound(ctx, tunnels, pool, excluded).await;
    if picked.is_some() {
        tunnels.note_pin_outcome(false);
    }
    picked
}

/// Implements Proposal 171 (`SWITCH_OUTBOUND_TUNNEL`): picks an alternate
/// outbound tunnel uniformly at random from `pool`, excluding the tunnel
/// currently pinned for `target` and the pool's single most recently failed
/// outbound tunnel, and updates the destination's outbound pin. If no
/// alternate tunnel is eligible, the request is silently ignored and the
/// existing pin stays intact.
pub async fn switch_outbound_tunnel(
    tunnels: &TunnelManager,
    destination: &SharedDestination,
    target: &[u8; 32],
    pool: &PoolId,
) -> Option<u32> {
    let current = destination.lock().await.pinned_out_tunnel(target);
    let (new_id, _) = tunnels.select_uniform_random_outbound(pool, current).await?;
    destination.lock().await.pin_out_tunnel(target, new_id);
    tracing::debug!(
        dest = ?target,
        prev = current,
        next = new_id,
        "destination: Proposal 171 SWITCH_OUTBOUND_TUNNEL applied"
    );
    Some(new_id)
}

/// Sends a prepared tunnel message through an established outbound tunnel,
/// delivering it to the remote lease gateway.
///
/// The `pinned` argument is the caller's tunnel affinity for this destination
/// (see [`pick_outbound_pinned`]); the function returns the build id actually
/// used so the caller can cache it.
pub async fn send_plan(
    ctx: &RouterContext,
    tunnels: &TunnelManager,
    plan: OutgoingTunnelMessage,
    pool: &PoolId,
    dest: &[u8; 32],
    pinned: Option<u32>,
) -> Result<u32> {
    send_plans_batch(ctx, tunnels, vec![plan], pool, dest, pinned).await
}

/// Sends a batch of already-prepared garlic messages through one outbound tunnel of
/// `pool`, packing multiple small messages into shared 1024-byte `TunnelData` cells
/// via [`TunnelManager::send_tunnel_data_batch`].
pub async fn send_plans_batch(
    ctx: &RouterContext,
    tunnels: &TunnelManager,
    plans: Vec<OutgoingTunnelMessage>,
    pool: &PoolId,
    dest: &[u8; 32],
    pinned: Option<u32>,
) -> Result<u32> {
    if plans.is_empty() {
        return Err(anyhow!("empty outgoing plan batch"));
    }
    let expiration_ms = now_ms() + 60_000;
    let entries: Vec<(TunnelDelivery, Vec<u8>)> = plans
        .into_iter()
        .map(|plan| {
            let frame = I2npMessage {
                msg_type: I2npMessageType::Garlic,
                payload: plan.garlic_payload,
            };
            let msg_id = rand::random::<u32>();
            let bytes = frame.encode_full(msg_id, expiration_ms).to_vec();
            (
                TunnelDelivery::Tunnel {
                    hash: plan.gateway,
                    tunnel_id: plan.tunnel_id,
                },
                bytes,
            )
        })
        .collect();
    let count = entries.len();

    // The picked tunnel's gateway may have lost its session during churn, with the
    // send failing because no session exists for the peer, as observed live while
    // the network degraded; the retry therefore uses other tunnels before giving
    // up. Every failed id stays excluded for the rest of the attempt.
    let mut excluded: Vec<u32> = Vec::new();
    let mut last_err: Option<anyhow::Error> = None;
    for _ in 0..3 {
        let Some((build_id, first_hop)) =
            pick_outbound_pinned(ctx, tunnels, pool, &excluded, pinned).await
        else {
            break;
        };
        match tunnels
            .send_tunnel_data_batch(ctx, first_hop, build_id, pool, &entries)
            .await
        {
            Ok(cells) => {
                tracing::debug!(
                    dest = ?dest,
                    count,
                    cells,
                    build_id,
                    pinned = pinned == Some(build_id),
                    "destination: message batch sent through outbound tunnel"
                );
                return Ok(build_id);
            }
            Err(e) => {
                tracing::debug!(
                    build_id,
                    count,
                    error = %e,
                    "destination: outbound batch send failed; trying another tunnel"
                );
                last_err = Some(e);
                excluded.push(build_id);
            }
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow!("no established outbound tunnel for destination send")))
}

/// Computes the lease end date for a tunnel created at `created_secs`:
/// creation plus `TUNNEL_EXPIRATION_TIMEOUT` minus
/// `TUNNEL_EXPIRATION_THRESHOLD`, which is one minute before the hops drop
/// the tunnel at creation plus 660 s.
///
/// Both the anchor and the formula follow the wire convention. An older version
/// anchored to the moment the build confirmed (`promoted_ms`) and subtracted the
/// margin from the lease-set lifetime instead, so with a build delay of `d` seconds
/// a local lease ended `d - 60` s earlier than the peer's own accounting, and for
/// `d < 60` we stopped advertising a tunnel that still had life left. The anchor
/// also matches the filter of [`TunnelManager::inbound_leases`], which drops a
/// tunnel at exactly `created + 600 s`.
fn lease_end_secs(created_secs: u64) -> u32 {
    let end = created_secs
        .saturating_add(TUNNEL_EXPIRATION_TIMEOUT_MS / 1000)
        .saturating_sub(TUNNEL_EXPIRATION_THRESHOLD_MS / 1000);
    u32::try_from(end).unwrap_or(u32::MAX)
}

/// Returns the `pool`'s established inbound tunnels as lease candidates. The
/// selection is strict: each destination advertises only the tunnels of its
/// own pool, and messages sent to a lease arrive at our router and reach that
/// destination's data path.
pub async fn lease_candidates(tunnels: &TunnelManager, pool: &PoolId) -> Vec<Lease2> {
    tunnels
        .inbound_leases(pool)
        .await
        .into_iter()
        .map(|(gateway, tunnel_id, created_secs)| {
            Lease2::new(gateway, tunnel_id, lease_end_secs(created_secs))
        })
        .collect()
}

/// Builds a DatabaseStore message publishing a lease set (store type 3, with
/// the buffer omitting the leading store type byte) whose `DeliveryStatus`
/// confirmation comes back through one of our own inbound tunnels:
/// `reply_ident` is the reply tunnel's gateway and `reply_tunnel_id` its
/// tunnel id.
///
/// A direct `reply_ident` naming our router hash told the floodfill exactly which
/// router hosts the published destination, whereas the tunnel-bound reply reveals
/// only a gateway. The non-zero `token` ties the `DatabaseStore delivery confirmed`
/// lines back to the publication that produced them, since a store and its three
/// copies share one token.
pub fn lease_set_store_message_with_reply(
    dest_hash: [u8; 32],
    ls2: Vec<u8>,
    reply_gateway: [u8; 32],
    reply_tunnel_id: u32,
    token: u32,
) -> I2npMessage {
    I2npMessage {
        msg_type: I2npMessageType::DatabaseStore,
        payload: DatabaseStore {
            key: dest_hash,
            store_type: STORE_TYPE_STANDARD_LEASESET2,
            value: ls2,
            reply_token: token,
            reply_tunnel_id,
            reply_ident: reply_gateway,
        }
        .encode(),
    }
}

/// Returns a non-zero and non-reserved reply token for store confirmations.
fn random_reply_token() -> u32 {
    loop {
        let t = rand::random::<u32>();
        if t != 0 && t != 0xFFFF_FFFF {
            return t;
        }
    }
}

/// Carries the client-authorization configuration for published ELS2s (config
/// keys `els2_auth`, `els2_psk` and `els2_client_keys`; the auth type numbers
/// `0`, `1` and `2` are accepted as aliases).
pub enum Els2AuthKeys {
    /// The set is readable by anyone who knows the b33 address.
    None,
    /// The set requires per-client DH authorization with X25519 client public
    /// keys.
    Dh(Vec<[u8; 32]>),
    /// The set requires pre-shared-key authorization.
    Psk([u8; 32]),
}

impl Els2AuthKeys {
    pub fn from_config(cfg: &i2p_config::Config) -> Result<Self> {
        match cfg.els2_auth.trim().to_ascii_lowercase().as_str() {
            "" | "none" | "0" => Ok(Self::None),
            "psk" | "2" => {
                let key = decode_b64_key(cfg.els2_psk.trim())
                    .ok_or_else(|| anyhow!("els2_psk must be a base64 32-byte key"))?;
                Ok(Self::Psk(key))
            }
            "dh" | "1" => {
                let mut keys = Vec::new();
                for part in cfg.els2_client_keys.split(',') {
                    let part = part.trim();
                    if part.is_empty() {
                        continue;
                    }
                    let key = decode_b64_key(part)
                        .ok_or_else(|| anyhow!("bad els2_client_keys entry"))?;
                    keys.push(key);
                }
                if keys.is_empty() {
                    return Err(anyhow!("els2_auth=dh needs els2_client_keys"));
                }
                Ok(Self::Dh(keys))
            }
            other => Err(anyhow!("unknown els2_auth value {other:?}")),
        }
    }

    fn as_auth_keys(&self) -> AuthKeys<'_> {
        match self {
            Self::None => AuthKeys::None,
            Self::Dh(keys) => AuthKeys::Dh(keys),
            Self::Psk(key) => AuthKeys::Psk(key),
        }
    }

    /// Reports whether the lease set demands authorization, which sets the
    /// b33 flag.
    pub fn needs_auth(&self) -> bool {
        !matches!(self, Self::None)
    }
}

/// Forgets the destination's publication state after a failed delivery, when
/// there are no live sessions to the floodfills yet, so the next maintenance
/// tick retries instead of waiting for the next lease change.
pub(crate) async fn retry_publication_later(destination: &SharedDestination) {
    destination.lock().await.leases.mark_unpublished();
}

/// Decodes a 32-byte key given in I2P base64, falling back to standard
/// base64.
fn decode_b64_key(text: &str) -> Option<[u8; 32]> {
    let bytes = i2p_core::i2p_base64::decode(text).ok().or_else(|| {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD
            .decode(text.trim())
            .ok()
    })?;
    bytes.try_into().ok()
}

/// Decodes a meta lease set target: an I2P destination address, either a full
/// base64 identity or a bare 32-byte hash, a standard-base64 hash, or a plain
/// `{52 chars}.b32.i2p` name.
fn decode_destination_target(text: &str) -> Option<[u8; 32]> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    if let Some(label) = text
        .strip_suffix(".b32.i2p")
        .or_else(|| text.strip_suffix(".b32"))
    {
        return i2p_core::blinding::base32_decode(&label.to_ascii_lowercase())
            .ok()
            .and_then(|bytes| bytes.try_into().ok());
    }
    let bytes = i2p_core::i2p_base64::decode(text).ok().or_else(|| {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.decode(text).ok()
    })?;
    if bytes.len() == 32 {
        return bytes.try_into().ok();
    }
    i2p_core::identity::IdentityEx::from_bytes(&bytes).map(|id| *id.ident_hash())
}

/// Builds meta lease set entries for `targets`, each valid until
/// `now_secs + lifetime_secs`. The cost is 30, the default lease cost; equal
/// costs leave the deterministic pick to the resolver.
fn meta_entries(targets: &[[u8; 32]], now_secs: u64, lifetime_secs: u16) -> Vec<MetaLease2> {
    let expires = (now_secs + lifetime_secs as u64) as u32;
    targets
        .iter()
        .map(|hash| MetaLease2::new(*hash, [0, 0, 0], 30, expires))
        .collect()
}

/// Returns the configured meta lease set targets, empty when disabled or when
/// all of them are invalid.
fn configured_meta_targets(cfg: &i2p_config::Config) -> Vec<[u8; 32]> {
    if !cfg.meta_ls2_enabled {
        return Vec::new();
    }
    cfg.meta_ls2_targets
        .split(',')
        .filter_map(|part| {
            let part = part.trim();
            if part.is_empty() {
                return None;
            }
            match decode_destination_target(part) {
                Some(hash) => Some(hash),
                None => {
                    tracing::warn!(target = %part, "destination: bad meta_ls2_targets entry");
                    None
                }
            }
        })
        .collect()
}

/// Drops the destination's own hash from the meta targets: an entry pointing
/// at the publishing destination itself would redirect clients in a loop
/// instead of reaching a real lease set.
fn meta_targets_without_self(targets: &[[u8; 32]], own_hash: &[u8; 32]) -> Vec<[u8; 32]> {
    targets.iter().copied().filter(|h| h != own_hash).collect()
}

/// Wraps a freshly built plain LS2 into an ELS2: the inner lease set is the
/// real signed LS2, while the outer layer is signed by the daily blinded key.
/// The function returns `(store hash, ELS2 value)`. The outer expiry is the
/// inner lifetime capped to the next midnight, since the blinded key rotates
/// daily and a lease set must not outlive its publication date.
pub fn build_els2(
    dcx: &DestinationContext,
    inner_ls2: &[u8],
    inner_expires_secs: u16,
    auth: &Els2AuthKeys,
    now_secs: u64,
) -> Result<([u8; 32], Vec<u8>)> {
    let key = BlindedPublicKey::from_identity(&dcx.local.identity, auth.needs_auth())?;
    let scalar = dcx.local.signing_key.to_scalar().to_bytes();
    let until_midnight = (now_secs / 86_400 + 1) * 86_400 - now_secs;
    let expires = (inner_expires_secs as u64).min(until_midnight).max(1) as u16;
    let els2 = i2p_core::els2::build_encrypted_ls2(
        &key,
        &scalar,
        InnerKind::Standard,
        inner_ls2,
        now_secs as u32,
        expires,
        auth.as_auth_keys(),
    )?;
    let store_hash = key.store_hash(&date_string(now_secs))?;
    Ok((store_hash, els2))
}

/// Builds the DatabaseStore message publishing an encrypted lease set (store
/// type 5) under its daily blinded store hash, with a tunnel-bound reply (see
/// [`lease_set_store_message_with_reply`]).
pub fn encrypted_lease_set_store_message_with_reply(
    store_hash: [u8; 32],
    els2: Vec<u8>,
    reply_gateway: [u8; 32],
    reply_tunnel_id: u32,
    token: u32,
) -> I2npMessage {
    I2npMessage {
        msg_type: I2npMessageType::DatabaseStore,
        payload: DatabaseStore {
            key: store_hash,
            store_type: STORE_TYPE_ENCRYPTED_LEASESET2,
            value: els2,
            reply_token: token,
            reply_tunnel_id,
            reply_ident: reply_gateway,
        }
        .encode(),
    }
}

/// Wraps a freshly built meta entry list into an ELS2, where the inner kind
/// is meta and the outer decryption accepts a meta inner set. The function
/// returns `(store hash, ELS2 value)`.
pub fn build_els2_meta(
    dcx: &DestinationContext,
    entries: &[MetaLease2],
    inner_expires_secs: u16,
    auth: &Els2AuthKeys,
    now_secs: u64,
) -> Result<([u8; 32], Vec<u8>)> {
    let key = BlindedPublicKey::from_identity(&dcx.local.identity, auth.needs_auth())?;
    let scalar = dcx.local.signing_key.to_scalar().to_bytes();
    let until_midnight = (now_secs / 86_400 + 1) * 86_400 - now_secs;
    let expires = (inner_expires_secs as u64).min(until_midnight).max(1) as u16;
    let inner = i2p_core::els2::build_inner_meta_ls2(
        &dcx.local.identity,
        &dcx.local.signing_key,
        now_secs as u32,
        expires,
        entries,
        &[],
        &[],
    )?;
    let els2 = i2p_core::els2::build_encrypted_ls2(
        &key,
        &scalar,
        InnerKind::Meta,
        &inner,
        now_secs as u32,
        expires,
        auth.as_auth_keys(),
    )?;
    let store_hash = key.store_hash(&date_string(now_secs))?;
    Ok((store_hash, els2))
}

/// Builds and signs a plain meta lease set (store type 7) for `dcx`.
pub fn build_plain_meta_ls2(
    dcx: &DestinationContext,
    entries: &[MetaLease2],
    expires_secs: u16,
    now_secs: u64,
) -> Result<Vec<u8>> {
    build_signed_meta_ls2(
        &dcx.local.identity,
        &dcx.local.signing_key,
        now_secs as u32,
        expires_secs,
        entries,
        &[],
        &[],
    )
}

/// Builds the DatabaseStore message publishing a meta lease set (store type
/// 7) under the publishing destination's own hash, with a tunnel-bound reply
/// (see [`lease_set_store_message_with_reply`]).
pub fn meta_lease_set_store_message_with_reply(
    dest_hash: [u8; 32],
    meta: Vec<u8>,
    reply_gateway: [u8; 32],
    reply_tunnel_id: u32,
    token: u32,
) -> I2npMessage {
    I2npMessage {
        msg_type: I2npMessageType::DatabaseStore,
        payload: DatabaseStore {
            key: dest_hash,
            store_type: STORE_TYPE_META_LEASESET2,
            value: meta,
            reply_token: token,
            reply_tunnel_id,
            reply_ident: reply_gateway,
        }
        .encode(),
    }
}

/// Builds a DatabaseLookup request for a lease set, using lookup type flag
/// `0x04` and replying to our own router hash, since the responder sends its
/// answer to `reply_ident`. The `excluded` list names the floodfills already
/// tried, the router hashes the responder must not suggest back.
///
/// Only the router's own lookups use this form, and only for the direct-reply
/// tail of a cycle. A client lookup always asks for an encrypted reply
/// through its pool's inbound tunnel; see
/// [`lease_set_lookup_message_with_reply_encrypted`].
pub fn lease_set_lookup_message(
    dest_hash: &[u8; 32],
    own_hash: &[u8; 32],
    excluded: &[[u8; 32]],
) -> I2npMessage {
    I2npMessage {
        msg_type: I2npMessageType::DatabaseLookup,
        payload: DatabaseLookup {
            key: *dest_hash,
            reply_ident: *own_hash,
            flags: 0x04,
            excluded_peers: excluded.to_vec(),
            ..Default::default()
        }
        .encode(),
    }
}

/// Builds [`lease_set_lookup_message`] with a one-time ECIES reply key.
///
/// The answer comes back through our own inbound tunnel: the floodfill wraps
/// it in a `TunnelGateway` for `reply_tunnel_id` addressed to the tunnel's
/// gateway, the same shape as a router-info lookup that names a reply tunnel.
/// The floodfill encrypts its `DatabaseStore` or `DatabaseSearchReply` under
/// `reply_key` and prefixes it with `reply_tag` before wrapping it, so the
/// inbound gateway of that tunnel cannot read which destination the client
/// resolved. Only the destination that owns the pool knows the key.
pub fn lease_set_lookup_message_with_reply_encrypted(
    dest_hash: &[u8; 32],
    reply_gateway: &[u8; 32],
    reply_tunnel_id: u32,
    excluded: &[[u8; 32]],
    reply_key: &[u8; 32],
    reply_tag: &[u8; 8],
) -> I2npMessage {
    I2npMessage {
        msg_type: I2npMessageType::DatabaseLookup,
        payload: DatabaseLookup {
            key: *dest_hash,
            reply_ident: *reply_gateway,
            flags: 0x04
                | i2p_i2np::msg::DATABASE_LOOKUP_FLAG_REPLY_TUNNEL
                | i2p_i2np::msg::DATABASE_LOOKUP_FLAG_ECIES_REPLY,
            reply_tunnel_id,
            excluded_peers: excluded.to_vec(),
            reply: Some(i2p_i2np::msg::ReplyEncryption::Ecies {
                key: *reply_key,
                tags: vec![*reply_tag],
            }),
        }
        .encode(),
    }
}

/// Opens a one-time ECIES answer to a lease-set lookup we sent from `pool`.
///
/// The floodfill answers with `WrapECIESX25519Message`:
/// `[len:4][tag:8][AEAD]` under a key this router generated for exactly one
/// lookup and registered against `pool`. The payload is not a ratchet session
/// frame, so the destination classifier cannot read it; the key belongs to
/// that pool, and the slot is consumed only after the frame has authenticated
/// and opened. The function returns the cloves to dispatch locally, either a
/// `DatabaseStore` or a `DatabaseSearchReply`, and `None` when this is not an
/// answer we asked for.
pub fn open_leaseset_reply_garlic(
    ctx: &RouterContext,
    pool: &PoolId,
    payload: &[u8],
) -> Option<Vec<I2npMessage>> {
    if payload.len() < 4 + 8 {
        return None;
    }
    let tag: [u8; 8] = payload[4..12].try_into().ok()?;
    let key = ctx.lease_set_reply_key(pool, &tag)?;
    let cloves = i2p_i2np::garlic::unwrap_tag_garlic(payload, &key)?;
    ctx.take_lease_set_reply_key(pool, &tag);
    let mut out = Vec::with_capacity(cloves.len());
    for clove in cloves {
        match I2npMessageType::from_wire(clove.msg_type) {
            Some(msg_type) => out.push(I2npMessage {
                msg_type,
                payload: clove.payload,
            }),
            None => tracing::debug!(
                ty = clove.msg_type,
                "lookup answer: unknown clove type dropped"
            ),
        }
    }
    Some(out)
}

/// Picks the reply-tunnel lease to advertise to a floodfill, as a pair of
/// gateway hash and gateway tunnel id.
///
/// A floodfill gateway wins: the responder must be able to route a `TunnelGateway`
/// to that hash, and every router knows the floodfills, so a floodfill gateway is
/// reachable from practically everywhere. With no floodfill gateway available, the
/// newest tunnel is used, since its hops are the least likely to have expired. On
/// live132, during 2.5 h, there were 984 direct replies and 0 through the reply
/// tunnel with random gateways; this is the responder to gateway leg that the
/// points.
fn pick_reply_lease(
    leases: Vec<([u8; 32], u32, u64)>,
    is_floodfill: impl Fn(&[u8; 32]) -> bool,
) -> Option<([u8; 32], u32)> {
    let mut best_ff: Option<([u8; 32], u32, u64)> = None;
    let mut best_any: Option<([u8; 32], u32, u64)> = None;
    for (gateway, tunnel_id, established) in leases {
        // A zero id cannot be addressed through a `TunnelGateway`.
        if tunnel_id == 0 {
            continue;
        }
        if best_any.map(|(_, _, t)| established > t).unwrap_or(true) {
            best_any = Some((gateway, tunnel_id, established));
        }
        if is_floodfill(&gateway)
            && best_ff.map(|(_, _, t)| established > t).unwrap_or(true)
        {
            best_ff = Some((gateway, tunnel_id, established));
        }
    }
    best_ff
        .or(best_any)
        .map(|(gateway, tunnel_id, _)| (gateway, tunnel_id))
}

/// Chooses one of our established inbound tunnels on which to receive a
/// reply, as a pair of gateway ident hash and gateway tunnel id.
///
/// Only the router's exploratory pool is used, because that is the tunnel carrying
/// the router's own traffic. Picking across pools, as the previous code did when it
/// called `next_inbound_for_send(None, ...)`, tied two client destinations to one
/// reply gateway, which is the same linkability that the outbound build already
/// avoids, and it also handed the responder a tunnel our own tests never exercise.
/// With no exploratory inbound tunnel, the walk simply asks for a direct reply
/// (`reply = None`), which is the earlier behaviour. Tunnels in their last minute
/// are never picked, since `inbound_leases` filters them.
async fn reply_tunnel(
    ctx: &RouterContext,
    tunnels: &TunnelManager,
    netdb: &NetDb,
) -> Option<([u8; 32], u32)> {
    let router_pool = *ctx.identity().ident_hash();
    reply_lease_from_pool(tunnels, netdb, &router_pool).await
}

/// Applies [`pick_reply_lease`] over the established inbound tunnels of `pool`,
/// with the id registered in the reply ring. Lease publication and lookups use the
/// owning destination's pool, because a reply gateway shared with another
/// destination would link the two.
async fn reply_lease_from_pool(
    tunnels: &TunnelManager,
    netdb: &NetDb,
    pool: &PoolId,
) -> Option<([u8; 32], u32)> {
    let leases = tunnels.inbound_leases(pool).await;
    if leases.is_empty() {
        return None;
    }
    // Records the floodfill status of each candidate gateway, looked up once
    // per step.
    let mut caps: std::collections::HashMap<[u8; 32], bool> = std::collections::HashMap::new();
    for (gateway, _, _) in &leases {
        if !caps.contains_key(gateway) {
            let ff = netdb
                .find_by_identity_hash(gateway)
                .await
                .map(|ri| ri.is_floodfill())
                .unwrap_or(false);
            caps.insert(*gateway, ff);
        }
    }
    let reply = pick_reply_lease(leases, |gateway| {
        *caps.get(gateway).unwrap_or(&false)
    });
    if let Some((gateway, tunnel_id)) = reply {
        // Remembers the advertised id: an inbound answer arrives as TunnelData for
        // exactly this id, so the ring lets `process_incoming_tunnel_data` tell
        // "the responder answered into a tunnel we lost" from "nobody answered
        // through the reply tunnel at all".
        tunnels.note_reply_lease(tunnel_id).await;
        tracing::debug!(
            gw = %hex::encode(&gateway[..6]),
            tunnel_id,
            floodfill = *caps.get(&gateway).unwrap_or(&false),
            "lookup: reply tunnel picked"
        );
    }
    reply
}

/// Sends an I2NP message through one of our outbound tunnels with router
/// delivery, that is, without a direct transport session to the target.
///
/// It is used for lookup answers that must reach a reply gateway we have no session
/// to (`send_lookup_reply`): the `TunnelGateway` for the asker's reply tunnel goes
/// through the router's exploratory pool. Lease-set requests use
/// [`send_leaseset_lookup_to_floodfill`] instead, which is pool-strict and
/// garlic-wraps the request.
///
/// Availability beats anonymity when no tunnel exists yet, since a fresh
/// router must still be able to answer: the direct path is then used and the
/// fact is logged.
pub async fn send_i2np_to_router_via_tunnel(
    ctx: &RouterContext,
    tunnels: &TunnelManager,
    peer_hash: &[u8; 32],
    msg: I2npMessage,
) -> Result<()> {
    let router_pool = *ctx.identity().ident_hash();
    if let Some((build_id, first_hop)) = pick_outbound(ctx, tunnels, &router_pool, &[]).await {
        let msg_id = rand::random::<u32>();
        let expiration_ms = now_ms() + 60_000;
        let bytes = msg.encode_full(msg_id, expiration_ms);
        match tunnels
            .send_tunnel_data_with_delivery(
                ctx,
                first_hop,
                build_id,
                &router_pool,
                TunnelDelivery::Router { hash: *peer_hash },
                bytes.to_vec(),
            )
            .await
        {
            Ok(()) => {
                tracing::debug!(
                    peer = ?peer_hash,
                    build_id,
                    "lookup: sent via outbound tunnel (no direct session to the floodfill)"
                );
                return Ok(());
            }
            Err(e) => {
                tracing::debug!(
                    peer = ?peer_hash,
                    error = %e,
                    "lookup: outbound tunnel send failed, trying the direct path"
                );
            }
        }
    }
    tracing::debug!(
        peer = ?peer_hash,
        "lookup: no usable outbound tunnel; falling back to a direct send"
    );
    send_i2np_to_router(ctx, tunnels, peer_hash, msg).await
}

/// Tries each hosted destination for a framed destination-garlic payload
/// (multi-destination hosting, such as a client destination plus a local echo
/// peer). Returns `true` when one of them handled the message.
pub async fn handle_inbound_garlic_multi(
    netdb: &NetDb,
    destinations: &[SharedDestination],
    payload: &[u8],
    app: Option<&AppInbox>,
) -> bool {
    if destinations.is_empty() {
        return false;
    }
    let Some(ratchet) = unwrap_ratchet_message(payload) else {
        return false;
    };
    if ratchet.len() < MIN_RATCHET_MESSAGE {
        return false;
    }
    // A tag-bearing frame, either an Existing Session or a New Session Reply,
    // belongs to exactly one hosted destination. Resolving it up front keeps the
    // cost at one AEAD open instead of one X25519 DH per hosted destination, since
    // `SessionManager::unwrap` falls through to `parse_new_session_auto`, a DH
    // against the local static key, for every destination that does not own the
    // tag.
    //
    // The ownership check and the unwrap share one destination lock, whereas the
    // previous two-pass version could see the owner change between the check and
    // the decryption.
    let mut tag = [0u8; 8];
    tag.copy_from_slice(&ratchet[..8]);
    let mut owned = false;
    for destination in destinations {
        match handle_ratchet_garlic(netdb, destination, ratchet, Some(tag), app).await {
            Ok(Some(_)) => return true,
            Ok(None) => continue,
            Err(e) => {
                // The tag matched but the frame did not open, as with a
                // replay, a truncated frame or an AEAD failure; the same
                // fall-through as before applies, so the caller still tries
                // router garlic.
                let hash = { *destination.lock().await.ident_hash() };
                tracing::debug!(
                    dest = ?hash,
                    error = %e,
                    "destination: tag-matched garlic failed to open"
                );
                owned = true;
            }
        }
    }
    if owned {
        // Some destination owns this tag, so the frame was a ratchet message
        // and must not be re-tried as a New Session of another destination.
        return false;
    }
    // New Session frames carry no receive tag, so every hosted destination
    // has to try its own DH, which is inherent to ECIES garlic.
    let mut last_err: Option<anyhow::Error> = None;
    let mut attempted = 0usize;
    for destination in destinations {
        match handle_inbound_garlic(netdb, destination, payload, app).await {
            Ok(Some(_)) => return true,
            Ok(None) => continue,
            Err(e) => {
                attempted += 1;
                let hash = { *destination.lock().await.ident_hash() };
                tracing::debug!(dest = ?hash, error = %e, "destination: garlic not for this hosted destination");
                last_err = Some(e);
            }
        }
    }
    if let Some(e) = last_err {
        // Every candidate destination failed to classify or decrypt the framed
        // message. For a client-pool garlic there is intentionally no fallback to
        // `handle_router_garlic`: tag-garlic short-build replies for the pool are
        // opened by `TunnelManager` before the destination classifier runs, and
        // anything left here is dropped without touching another destination or the
        // router context. A `WARN` here was almost entirely false-positive noise,
        // observed live at 4 to 5 per second, so the message stays at debug with
        // all its fields; a real destination ratchet frame that fails its tags
        // still shows up under `i2p_router=debug`.
        let prefix: Vec<u8> = payload.iter().copied().take(16).collect();
        tracing::debug!(
            destinations = attempted,
            len = payload.len(),
            prefix = ?prefix,
            error = %e,
            "destination: inbound garlic not classified"
        );
    }
    false
}

/// Sends an I2NP message to a router: through a direct session when one exists,
/// otherwise by dialing on demand and falling back to an established outbound
/// tunnel of the router's own pool with router delivery, the way the router
/// publishes NetDB stores and lookups through tunnels. If even the tunnel is
/// unavailable, the message is queued and flushed when the dialed session
/// registers, within a 30 s TTL. A client pool's tunnel is never borrowed: only the
/// router's own exploratory pool is eligible.
pub async fn send_i2np_to_router(
    ctx: &RouterContext,
    tunnels: &TunnelManager,
    peer_hash: &[u8; 32],
    msg: I2npMessage,
) -> Result<()> {
    if ctx
        .send_i2np(peer_hash, I2npOutbound::Auto(msg.clone()))
        .await
        .is_ok()
    {
        return Ok(());
    }
    // With no live session, the message is queued for the dialed session,
    // following the reference send behaviour in which the queue is flushed
    // when the dial completes, and a dial is nudged so future sends go
    // direct. The tunnel attempt below stays opportunistic, because
    // router-directed delivery only lands when the peer happens to be the
    // tunnel endpoint.
    let queued = ctx.queue_i2np(*peer_hash, I2npOutbound::Auto(msg.clone()));
    let dialing = if queued {
        if ctx.flush_pending_if_session_ready(peer_hash).await {
            false
        } else {
            ctx.request_connect_class(peer_hash, crate::context::DialClass::Local)
        }
    } else {
        false
    };
    let router_pool = *ctx.identity().ident_hash();
    let Some((build_id, first_hop)) = pick_outbound(ctx, tunnels, &router_pool, &[]).await else {
        // With no tunnel either, the queued copy is the only chance.
        tracing::debug!(
            peer = ?peer_hash,
            dialing,
            queued,
            "no session and no tunnel; message queued for the dialed session"
        );
        return Err(anyhow!(
            "no session and no established outbound tunnel for router-directed message"
        ));
    };
    let msg_id = rand::random::<u32>();
    let expiration_ms = now_ms() + 60_000;
    let bytes = msg.encode_full(msg_id, expiration_ms);
    let result = tunnels
        .send_tunnel_data_with_delivery(
            ctx,
            first_hop,
            build_id,
            &router_pool,
            TunnelDelivery::Router { hash: *peer_hash },
            bytes.to_vec(),
        )
        .await;
    match result {
        Ok(()) => {
            tracing::debug!(peer = ?peer_hash, dialing, "no live session; sent via outbound tunnel");
            Ok(())
        }
        Err(e) => {
            // Avoid double-queuing when the first copy was already accepted.
            let queued = if queued {
                true
            } else {
                let retry_queued = ctx.queue_i2np(*peer_hash, I2npOutbound::Auto(msg.clone()));
                if retry_queued && !ctx.flush_pending_if_session_ready(peer_hash).await {
                    ctx.request_connect_class(peer_hash, crate::context::DialClass::Local);
                }
                retry_queued
            };
            tracing::debug!(
                peer = ?peer_hash,
                dialing,
                queued,
                error = %e,
                "tunnel send failed; message queued for the dialed session"
            );
            Err(e)
        }
    }
}

/// Returns the target router's X25519 key when it can open a one-time ECIES
/// router garlic (`CRYPTO_KEY_TYPE_ECIES_X25519_AEAD`). Older peers,
/// including bootstrap and test networks, cannot, and receive the plain
/// message.
///
/// This is the one place where the router's encryption key is still the right
/// value, because the garlic is encrypted to it. Everything that addresses
/// the peer, such as sessions, lookups and profiles, uses its RouterHash
/// instead.
fn ecies_wrap_key(target_ri: &i2p_core::router_info::RouterInfo) -> Option<[u8; 32]> {
    (target_ri.identity.crypto_key_type()
        == i2p_core::identity::CRYPTO_KEY_TYPE_ECIES_X25519_AEAD)
        .then(|| *target_ri.identity.public_key())
}

/// Wraps `msg` in a one-time ECIES router garlic for `target_key`: the OBEP of our
/// outbound tunnel then sees only an encrypted `Garlic` addressed to the target and
/// not the inner `DatabaseStore` or `DatabaseLookup` (proposal 154).
fn wrap_router_garlic_frame(
    target_key: &[u8; 32],
    msg: &I2npMessage,
    msg_id: u32,
) -> I2npMessage {
    let exp_secs = (now_ms() / 1000 + 60) as u32;
    let payload = i2p_i2np::garlic::wrap_router_garlic(
        target_key,
        msg.msg_type.clone() as u8,
        msg_id,
        exp_secs,
        &msg.payload,
        &mut rand::rng(),
    );
    I2npMessage {
        msg_type: I2npMessageType::Garlic,
        payload,
    }
}

/// Builds the I2NP message that carries `store_msg` to `target_ri`: an ECIES
/// floodfill receives a one-time router garlic, so the OBEP of our outbound tunnel
/// sees only an encrypted `Garlic` addressed to the floodfill and not the published
/// `LeaseSet2` (proposal 154). Non-ECIES peers receive the plain store, since
/// `wrap_router_garlic` only speaks X25519.
fn leaseset_store_frame(
    target_ri: &i2p_core::router_info::RouterInfo,
    store_msg: &I2npMessage,
    msg_id: u32,
) -> I2npMessage {
    match ecies_wrap_key(target_ri) {
        Some(key) => wrap_router_garlic_frame(&key, store_msg, msg_id),
        None => store_msg.clone(),
    }
}

/// Sends a lease-set `DatabaseStore` to `target_ri` strictly through an
/// established outbound tunnel of the destination's own pool.
///
/// There is deliberately no fallback to a direct transport session or to a foreign
/// pool: publishing from our transport identity would tell the floodfill the IP and
/// `RouterIdentity` behind the destination, and borrowing another client pool's
/// tunnel would link two unrelated destinations. When the pool has no usable
/// outbound tunnel, the caller defers the publication through
/// `retry_publication_later` to the next maintenance tick.
async fn send_leaseset_store_via_client_pool(
    ctx: &RouterContext,
    tunnels: &TunnelManager,
    pool: &PoolId,
    target_ri: &i2p_core::router_info::RouterInfo,
    store_msg: &I2npMessage,
) -> Result<()> {
    let target_hash = *target_ri.identity.ident_hash();
    let msg_id = rand::random::<u32>();
    let frame = leaseset_store_frame(target_ri, store_msg, msg_id);
    let wrapped = frame.msg_type == I2npMessageType::Garlic;
    let expiration_ms = now_ms() + 60_000;
    let bytes = frame.encode_full(msg_id, expiration_ms).to_vec();
    let mut excluded: Vec<u32> = Vec::new();
    let mut last_err: Option<anyhow::Error> = None;
    for _ in 0..3 {
        let Some((build_id, first_hop)) =
            tunnels.next_outbound_for_send(Some(pool), &excluded).await
        else {
            break;
        };
        if excluded.contains(&build_id) {
            break; // The round robin came back to the backlogged pick.
        }
        if ctx.is_backlogged(&first_hop).await {
            excluded.push(build_id);
            continue;
        }
        match tunnels
            .send_tunnel_data_with_delivery(
                ctx,
                first_hop,
                build_id,
                pool,
                TunnelDelivery::Router { hash: target_hash },
                bytes.clone(),
            )
            .await
        {
            Ok(()) => {
                tracing::debug!(
                    target = ?target_hash,
                    build_id,
                    wrapped,
                    "destination: lease-set store sent through the destination's own outbound tunnel"
                );
                return Ok(());
            }
            Err(e) => {
                tracing::debug!(
                    target = ?target_hash,
                    build_id,
                    error = %e,
                    "destination: lease-set store send failed; trying another tunnel of the pool"
                );
                last_err = Some(e);
                excluded.push(build_id);
            }
        }
    }
    Err(last_err.unwrap_or_else(|| {
        anyhow!("no usable outbound tunnel in the destination's own pool for lease-set publication")
    }))
}

/// Reports whether this `DatabaseLookup` requests its answer through a reply
/// tunnel. Only then can the request be garlic-wrapped: a wrapped lookup that
/// asks for a direct reply has no reply path left at the floodfill, because
/// the receiver sees a `Garlic` clove with no transport peer, and the
/// protocol rule answers a direct-reply lookup only to the peer that sent it
/// (`from == null` means dropped). The same rule our own floodfill path
/// enforces applies here.
fn lookup_asks_for_reply_tunnel(lookup: &I2npMessage) -> bool {
    DatabaseLookup::decode(&lookup.payload)
        .map(|dl| {
            dl.flags & i2p_i2np::msg::DATABASE_LOOKUP_FLAG_REPLY_TUNNEL != 0
                && dl.reply_tunnel_id != 0
        })
        .unwrap_or(false)
}

/// Sends a client `DatabaseLookup` for a lease set to one floodfill, strictly
/// through an established outbound tunnel of `pool` and always as a one-time ECIES
/// garlic.
///
/// There is deliberately no fallback: not to the router's exploratory pool,
/// which would link the destination to the router's own traffic; not to a
/// direct transport session, by which the floodfill would learn which router
/// resolves which destination; and not to a plain frame, which would let the
/// OBEP of the tunnel see the looked-up hash. A floodfill without an X25519
/// key, or a pool without a usable outbound tunnel, is a refusal: the caller
/// treats the step as unsent and the walk retries later.
async fn send_private_leaseset_lookup(
    ctx: &RouterContext,
    tunnels: &TunnelManager,
    pool: &PoolId,
    target_hash: &[u8; 32],
    wrap_key: Option<[u8; 32]>,
    lookup: &I2npMessage,
) -> Result<()> {
    let Some(key) = wrap_key else {
        return Err(anyhow!(
            "floodfill without an ECIES key cannot receive a private lease-set lookup"
        ));
    };
    let msg_id = rand::random::<u32>();
    let frame = wrap_router_garlic_frame(&key, lookup, msg_id);
    let expiration_ms = now_ms() + 60_000;
    let bytes = frame.encode_full(msg_id, expiration_ms).to_vec();
    let mut excluded: Vec<u32> = Vec::new();
    let mut last_err: Option<anyhow::Error> = None;
    for _ in 0..3 {
        let Some((build_id, first_hop)) =
            tunnels.next_outbound_for_send(Some(pool), &excluded).await
        else {
            break;
        };
        if excluded.contains(&build_id) {
            break; // The round robin has come back to the pick it skipped.
        }
        if ctx.is_backlogged(&first_hop).await {
            excluded.push(build_id);
            continue;
        }
        match tunnels
            .send_tunnel_data_with_delivery(
                ctx,
                first_hop,
                build_id,
                pool,
                TunnelDelivery::Router { hash: *target_hash },
                bytes.clone(),
            )
            .await
        {
            Ok(()) => {
                tracing::debug!(
                    target = ?target_hash,
                    build_id,
                    "lookup: private lease-set request sent through the pool's outbound tunnel"
                );
                return Ok(());
            }
            Err(e) => {
                tracing::debug!(
                    target = ?target_hash,
                    build_id,
                    error = %e,
                    "lookup: private tunnel send failed; trying another tunnel of the pool"
                );
                last_err = Some(e);
                excluded.push(build_id);
            }
        }
    }
    Err(last_err.unwrap_or_else(|| {
        anyhow!("no usable outbound tunnel in the client pool for the lease-set lookup")
    }))
}

/// Sends one of the router's own lease-set `DatabaseLookup` messages through
/// an established outbound tunnel of the exploratory pool.
///
/// When the lookup asks for its answer through a reply tunnel and the floodfill is
/// ECIES-capable, the request travels as a one-time router garlic: the OBEP then
/// sees only an encrypted `Garlic` for the floodfill and not which `.i2p` hash the
/// router resolves (proposal 154). A wrapped lookup that asked for a direct reply
/// would be unanswerable (see [`lookup_asks_for_reply_tunnel`]), so only the
/// tunneled-reply form is wrapped. The direct transport path survives only for
/// bootstrap, because a router with no established outbound tunnel at all still has
/// to resolve names.
async fn send_leaseset_lookup_to_floodfill(
    ctx: &RouterContext,
    tunnels: &TunnelManager,
    target_hash: &[u8; 32],
    wrap_key: Option<[u8; 32]>,
    lookup: &I2npMessage,
) -> Result<()> {
    let router_pool = *ctx.identity().ident_hash();
    let msg_id = rand::random::<u32>();
    let frame = match wrap_key {
        Some(key) if lookup_asks_for_reply_tunnel(lookup) => {
            wrap_router_garlic_frame(&key, lookup, msg_id)
        }
        _ => lookup.clone(),
    };
    let wrapped = frame.msg_type == I2npMessageType::Garlic;
    let expiration_ms = now_ms() + 60_000;
    let bytes = frame.encode_full(msg_id, expiration_ms).to_vec();
    let mut last_err: Option<anyhow::Error> = None;
    let mut excluded: Vec<u32> = Vec::new();
    for _ in 0..3 {
        let Some((build_id, first_hop)) = tunnels
            .next_outbound_for_send(Some(&router_pool), &excluded)
            .await
        else {
            break;
        };
        if excluded.contains(&build_id) {
            break; // Once again the round robin returns to the skipped pick.
        }
        if ctx.is_backlogged(&first_hop).await {
            excluded.push(build_id);
            continue;
        }
        match tunnels
            .send_tunnel_data_with_delivery(
                ctx,
                first_hop,
                build_id,
                &router_pool,
                TunnelDelivery::Router { hash: *target_hash },
                bytes.clone(),
            )
            .await
        {
            Ok(()) => {
                tracing::debug!(
                    target = ?target_hash,
                    build_id,
                    wrapped,
                    "lookup: lease-set request sent through an outbound tunnel"
                );
                return Ok(());
            }
            Err(e) => {
                tracing::debug!(
                    target = ?target_hash,
                    build_id,
                    error = %e,
                    "lookup: tunnel send failed; trying another tunnel"
                );
                last_err = Some(e);
                excluded.push(build_id);
            }
        }
    }
    // This path is used for bootstrap only: with no established outbound tunnel at
    // all, not even one in the exploratory pool, resolving a name has to dial the
    // floodfill directly. Any live tunnel forces the private path.
    if tunnels.usable_counts(Some(&router_pool)).await.0 == 0 {
        tracing::debug!(
            target = ?target_hash,
            "lookup: no established outbound tunnel anywhere; bootstrap direct send"
        );
        return send_i2np_to_router(ctx, tunnels, target_hash, lookup.clone()).await;
    }
    Err(last_err
        .unwrap_or_else(|| anyhow!("no usable outbound tunnel for the lease-set lookup")))
}

/// Refreshes `pool`'s leases from that pool's inbound tunnels and publishes a
/// signed lease set to the closest floodfills when the rotation policy says a
/// publication is due. Returns `true` when a store was sent.
///
/// When `publish_to_netdb == false` (`i2cp.dontPublishLeaseSet`, as for the
/// ephemeral browser-proxy destination), everything stays local: the live leases
/// and the attachable `current_ls2` are refreshed and registered for local routing,
/// but no `DatabaseStore` leaves the router.
pub async fn update_and_publish_leases(
    ctx: &RouterContext,
    netdb: &NetDb,
    tunnels: &TunnelManager,
    destination: &SharedDestination,
    pool: &PoolId,
    i2cp_out: Option<&tokio::sync::mpsc::Sender<i2p_client::i2cp::ServerToClient>>,
    publish_to_netdb: bool,
) -> Result<bool> {
    let now = now_secs();
    let candidates = lease_candidates(tunnels, pool).await;
    if candidates.is_empty() {
        // The pool has no established inbound tunnels yet, and publishing now
        // would emit a zero-lease withdrawal lease set, so the publication
        // waits for the pool.
        tracing::debug!(
            pool = ?pool,
            "destination: no inbound tunnels in the pool yet; skipping publication"
        );
        return Ok(false);
    }
    // Under I2CP client-identity hosting the lease set must be signed by the
    // client, since we hold no signing key (see
    // `LocalDestination::from_identity_external`). The client is asked to
    // create one, following the same request-variable-lease-set flow, and
    // replies with `CreateLeaseSet2`, which is adopted and published by
    // `host_lease_set`.
    if let Some(out) = i2cp_out {
        // A fresh client-signed set is requested only when the rotation
        // policy says a publication is due: on the first request, on a
        // live-set change or as expiry approaches. The maintenance loop runs
        // every 60 s and would otherwise re-request on every tick, while the
        // client is properly asked when the leases change.
        let due = {
            let mut dcx = destination.lock().await;
            dcx.external_publish_request_due(&candidates, now)
        };
        if !due {
            return Ok(false);
        }
        let leases: Vec<i2p_client::i2cp::ServerLease> = candidates
            .iter()
            .map(|lease| i2p_client::i2cp::ServerLease {
                gateway: lease.gateway,
                tunnel_id: lease.tunnel_id,
                end_date_ms: lease.end_secs as u64 * 1000,
            })
            .collect();
        // The session queue is bounded, so a client that stopped reading drops this
        // request and the maintenance tick re-issues it.
        let sent = out
            .try_send(i2p_client::i2cp::ServerToClient::RequestVariableLeaseSet { leases })
            .is_ok();
        tracing::debug!(
            pool = ?pool,
            sent,
            "I2CP: lease-set creation requested from the client"
        );
        return Ok(false);
    }
    if !publish_to_netdb {
        // Under `dontPublishLeaseSet`, nobody dials this destination from the
        // NetDB, because browser proxies attach the set inside their New Sessions
        // and clients of an I2CP session received it over I2CP. The live leases and
        // the attachable set stay fresh and are registered locally, but nothing is
        // sent to the floodfills.
        let (hash, fresh) = {
            let mut dcx = destination.lock().await;
            dcx.update_our_live_leases(&candidates, now);
            let refreshed = dcx.ensure_leaseset_for_attach(now);
            (
                *dcx.ident_hash(),
                refreshed
                    .then(|| dcx.current_lease_set().map(|bytes| bytes.to_vec()))
                    .flatten(),
            )
        };
        if let Some(bytes) = fresh {
            register_local_lease_set(netdb, &hash, &bytes, false).await;
        }
        tracing::debug!(
            pool = ?pool,
            "destination: leases refreshed locally (publication disabled)"
        );
        return Ok(false);
    }
    let (dest_hash, ls2) = {
        let mut dcx = destination.lock().await;
        // The advertised set is pruned by liveness and becomes exactly the
        // live pool tunnels, so a failed tunnel's lease disappears now rather
        // than at its end date.
        if dcx.update_our_live_leases(&candidates, now) {
            tracing::debug!(
                pool = ?pool,
                leases = candidates.len(),
                "destination: lease set updated from live inbound tunnels"
            );
        }
        let hash = *dcx.ident_hash();
        let ls2 = dcx.publish_lease_set(now)?;
        (hash, ls2)
    };
    let Some(ls2) = ls2 else {
        return Ok(false);
    };
    // This is the local rendezvous: the set goes into our own NetDB as well
    // as to the floodfills. The DatabaseStore we publish never loops back to
    // us, so without this entry a stream between two hosted destinations has
    // no way to address its peer. The sender resolves through
    // `NetDb::get_leaseset`, finds nothing and retries "after the store
    // arrives" forever; this was observed live between SOCKS and the built-in
    // echo destination, where CONNECT succeeded, zero bytes echoed, and
    // "lease set unknown; lookup sent to 3 floodfills" appeared on every 10 s
    // resend.
    register_local_lease_set(netdb, &dest_hash, &ls2, true).await;

    // The confirmation of every store must come back through an inbound tunnel of
    // this very pool: a direct reply to our router hash would tell the floodfill
    // which router hosts the destination.
    let Some((reply_gateway, reply_tunnel_id)) = reply_lease_from_pool(tunnels, netdb, pool).await
    else {
        tracing::debug!(
            pool = ?pool,
            "destination: no inbound tunnel of the pool available for a publication reply; deferred"
        );
        retry_publication_later(destination).await;
        return Ok(false);
    };

    // In meta mode, instead of a plain lease set the destination publishes a
    // meta lease set (store type 7) pointing at the configured targets,
    // wrapped in an ELS2 when encrypted mode is on. The plain LS2 stays in
    // memory (`published_ls2`) for local paths such as self-test and peer
    // sync. A target list that contains only this destination is pointless
    // because of the self-referential entry, so the publication falls through
    // to the normal path.
    let meta_targets = configured_meta_targets(&ctx.config());
    if !meta_targets.is_empty() {
        let cfg = ctx.config();
        let own_hash = *destination.lock().await.ident_hash();
        let targets = meta_targets_without_self(&meta_targets, &own_hash);
        if targets.is_empty() {
            tracing::debug!(
                "destination: meta targets contain only this destination; publishing a plain lease set"
            );
        } else {
            let token = random_reply_token();
            let (store_hash, store) = {
                let dcx = destination.lock().await;
                let lifetime = dcx.leases.lifetime_secs() as u16;
                let entries = meta_entries(&targets, now, lifetime);
                if cfg.els2_enabled {
                    let auth = Els2AuthKeys::from_config(&cfg)?;
                    let (store_hash, els2) = build_els2_meta(&dcx, &entries, lifetime, &auth, now)?;
                    (
                        store_hash,
                        encrypted_lease_set_store_message_with_reply(
                            store_hash,
                            els2,
                            reply_gateway,
                            reply_tunnel_id,
                            token,
                        ),
                    )
                } else {
                    let meta = build_plain_meta_ls2(&dcx, &entries, lifetime, now)?;
                    let hash = *dcx.ident_hash();
                    (
                        hash,
                        meta_lease_set_store_message_with_reply(
                            hash,
                            meta,
                            reply_gateway,
                            reply_tunnel_id,
                            token,
                        ),
                    )
                }
            };
            let floodfills = crate::flood_select::select_floodfills(ctx, netdb, &store_hash, 3, &[]).await;
            let mut sent = 0usize;
            for target in floodfills {
                let key = *target.identity.ident_hash();
                let ok =
                    send_leaseset_store_via_client_pool(ctx, tunnels, pool, &target, &store)
                        .await
                        .is_ok();
                // Only a send that left the router credits the peer. A failure here
                // is a local tunnel or backlog problem, and debiting the target
                // floodfill for it demoted healthy floodfills during a local tunnel
                // outage.
                if ok {
                    ctx.profiles().record_lookup(&key, true).await;
                    sent += 1;
                }
            }
            tracing::info!(
                sent,
                token,
                entries = targets.len(),
                encrypted = cfg.els2_enabled,
                "destination: meta lease set published to floodfills"
            );
            if sent == 0 {
                retry_publication_later(destination).await;
            }
            return Ok(sent > 0);
        }
    }

    // In encrypted mode, store type 5, only the ELS2 reaches the NetDB, under
    // its daily blinded store hash. The plain LS2 stays in memory
    // (`published_ls2`) for local paths such as self-test and peer sync.
    if ctx.config().els2_enabled {
        let cfg = ctx.config();
        let auth = Els2AuthKeys::from_config(&cfg)?;
        let token = random_reply_token();
        let (store_hash, els2, expires) = {
            let dcx = destination.lock().await;
            let expires = dcx.leases.lifetime_secs() as u16;
            let (store_hash, els2) = build_els2(&dcx, &ls2, expires, &auth, now)?;
            (store_hash, els2, expires)
        };
        let store = encrypted_lease_set_store_message_with_reply(
            store_hash,
            els2,
            reply_gateway,
            reply_tunnel_id,
            token,
        );
        let targets =
            crate::flood_select::select_floodfills(ctx, netdb, &store_hash, 3, &[]).await;
        let mut sent = 0usize;
        for target in targets {
            let key = *target.identity.ident_hash();
            let ok = send_leaseset_store_via_client_pool(ctx, tunnels, pool, &target, &store)
                .await
                .is_ok();
            // A local send failure says nothing about the target.
            if ok {
                ctx.profiles().record_lookup(&key, true).await;
                sent += 1;
            }
        }
        tracing::info!(
            sent,
            token,
            expires,
            "destination: encrypted lease set (ELS2) published to floodfills"
        );
        if sent == 0 {
            retry_publication_later(destination).await;
        }
        return Ok(sent > 0);
    }

    let token = random_reply_token();
    // The full LS2 hex is logged at debug, because the published bytes are the only
    // artefact that can be compared field by field with another implementation when
    // a floodfill accepts the store but no client ever gets the lease set back.
    tracing::debug!(
        dest = %hex::encode(dest_hash),
        len = ls2.len(),
        ls2 = %hex::encode(&ls2),
        "destination: publishing lease set bytes"
    );
    let store = lease_set_store_message_with_reply(
        dest_hash,
        ls2,
        reply_gateway,
        reply_tunnel_id,
        token,
    );
    let targets = crate::flood_select::select_floodfills(ctx, netdb, &dest_hash, 3, &[]).await;
    let mut sent = 0usize;
    for target in targets {
        let key = *target.identity.ident_hash();
        let ok = send_leaseset_store_via_client_pool(ctx, tunnels, pool, &target, &store)
            .await
            .is_ok();
        // The rule holds here as well: a failure on the local side is no evidence
        // against the target.
        if ok {
            ctx.profiles().record_lookup(&key, true).await;
            sent += 1;
        }
    }
    // The `token` ties this line to the `DatabaseStore delivery confirmed` lines,
    // so a publish and lookup set mismatch for the same key becomes visible without
    // guessing. The destination hash and the picked floodfills stay out of `INFO`.
    tracing::info!(
        sent,
        token,
        "destination: lease set published to floodfills"
    );
    if sent == 0 {
        retry_publication_later(destination).await;
    }
    Ok(sent > 0)
}

/// Registers a hosted destination's lease set in the local NetDB.
///
/// Every local sender resolves its peer through `NetDb::get_leaseset`, and
/// the DatabaseStore we publish to the floodfills never comes back to us, so
/// this entry is the only thing that makes a stream between two hosted
/// destinations addressable. The `send_blocks_to_destination` path already
/// short-circuits the self case through `adopt_own_leaseset`, which is why
/// the router's own ping self-test kept working while the SOCKS or HTTP-proxy
/// path stayed silent.
pub async fn register_local_lease_set(
    netdb: &NetDb,
    dest_hash: &[u8; 32],
    ls2: &[u8],
    published: bool,
) {
    // A destination that does not publish (`dontPublishLeaseSet`,
    // `LS2_FLAG_UNPUBLISHED`) or an open inner set of an encrypted service is
    // registered for local routing only, because a floodfill must never hand it to
    // an external lookup.
    //
    // A set this router owns uses the verification slot reserved for local
    // publications, so remote stores cannot make it fail.
    let outcome = netdb
        .store_local_leaseset(*dest_hash, STORE_TYPE_STANDARD_LEASESET2, ls2.to_vec(), published)
        .await;
    if outcome.is_valid() {
        tracing::debug!(
            dest = %hex::encode(dest_hash),
            len = ls2.len(),
            expires = outcome.expires_ms(),
            changed = outcome.is_change(),
            "destination: lease set registered in the local NetDB"
        );
    } else {
        tracing::warn!(
            len = ls2.len(),
            "destination: local lease set rejected by the NetDB"
        );
    }
}

/// Publishes a lease set signed by an external owner under I2CP
/// client-identity hosting: the bytes go up as-is, since we hold no signing
/// key for the identity (`LocalDestination::from_identity_external`) and the
/// client signed it.
///
/// When `publish_to_netdb == false` (`i2cp.dontPublishLeaseSet`), the set
/// stays local: it is registered for in-router routing, but no store is sent.
pub async fn publish_external_lease_set(
    ctx: &RouterContext,
    netdb: &NetDb,
    tunnels: &TunnelManager,
    hash: &[u8; 32],
    store_type: u8,
    ls2: &[u8],
    publish_to_netdb: bool,
) -> Result<bool> {
    // A client-hosted destination is just as local as a built-in one, so its
    // set has to be resolvable from inside the router too;
    // `register_local_lease_set` above explains why nothing else provides
    // that.
    if store_type != i2p_core::ls2::NETDB_STORE_TYPE_META_LEASESET2 {
        register_local_lease_set(netdb, hash, ls2, publish_to_netdb).await;
    }
    if !publish_to_netdb {
        tracing::debug!(
            dest = %hex::encode(hash),
            "I2CP: client lease set kept local (publication disabled)"
        );
        return Ok(false);
    }
    let Some((reply_gateway, reply_tunnel_id)) =
        reply_lease_from_pool(tunnels, netdb, hash).await
    else {
        tracing::debug!(
            dest = %hex::encode(hash),
            "I2CP: no inbound tunnel of the session pool for a publication reply; deferred"
        );
        return Ok(false);
    };
    let token = random_reply_token();
    // Store type 7, a Meta LS2, needs the meta DatabaseStore wrapper,
    // although the value bytes omit the leading type byte either way.
    let store = match store_type {
        i2p_core::ls2::NETDB_STORE_TYPE_META_LEASESET2 => meta_lease_set_store_message_with_reply(
            *hash,
            ls2.to_vec(),
            reply_gateway,
            reply_tunnel_id,
            token,
        ),
        _ => lease_set_store_message_with_reply(
            *hash,
            ls2.to_vec(),
            reply_gateway,
            reply_tunnel_id,
            token,
        ),
    };
    let targets = crate::flood_select::select_floodfills(ctx, netdb, hash, 3, &[]).await;
    let mut sent = 0usize;
    for target in targets {
        let key = *target.identity.ident_hash();
        let ok = send_leaseset_store_via_client_pool(ctx, tunnels, hash, &target, &store)
            .await
            .is_ok();
        // A send failure that happened locally does not impeach the target.
        if ok {
            ctx.profiles().record_lookup(&key, true).await;
            sent += 1;
        }
    }
    tracing::info!(
        sent,
        token,
        "I2CP: external (client-signed) lease set published to floodfills"
    );
    Ok(sent > 0)
}

/// Asks the closest floodfills for a remote destination's lease set. The
/// reply arrives asynchronously as a DatabaseStore and is stored into the
/// NetDB by the DatabaseStore handler. Returns the number of lookups sent.
///
/// One cycle walks the floodfills closest to the destination: an initial
/// burst, then one hop per call or per `DatabaseSearchReply`, for at most
/// `LS_REQUEST_MAX_AGE_MS` and `LS_MAX_FLOODFILLS` floodfills in total.
pub async fn request_lease_set(
    ctx: &RouterContext,
    tunnels: &TunnelManager,
    netdb: &NetDb,
    dest_hash: &[u8; 32],
    client_pool: Option<&PoolId>,
) -> usize {
    advance_lease_set_lookup(ctx, tunnels, netdb, dest_hash, false, client_pool).await
}

/// Handles the urgent lease-set request of a blocking send: a stream has a
/// SYN to deliver and no usable lease set for its destination.
///
/// The regular walk starts with a reply tunnel and only asks for a direct reply
/// after `REPLY_TUNNEL_GRACE_MS`, then paces its hops. On live142 a connect that
/// began with a stale or expired set needed about 41 s on average, while a fresh
/// set connected in 815 ms. A blocking send skips the grace wait and asks for a
/// direct reply right away. The request itself still travels through an outbound
/// tunnel, and only a router without any established outbound tunnel falls back to
/// a direct send. Only the first round is urgent; later refresh traffic keeps the
/// private path.
pub async fn request_lease_set_now(
    ctx: &RouterContext,
    tunnels: &TunnelManager,
    netdb: &NetDb,
    dest_hash: &[u8; 32],
    client_pool: Option<&PoolId>,
) -> usize {
    advance_lease_set_lookup_opts(ctx, tunnels, netdb, dest_hash, true, true, client_pool).await
}

/// Describes one step of the lease-set lookup walk (see
/// [`request_lease_set`]).
///
/// The `immediate` flag marks the `DatabaseSearchReply`-driven hop, which is
/// performed right away, whereas timeout-driven hops are paced by
/// `LS_MIN_HOP_INTERVAL_MS`.
pub async fn advance_lease_set_lookup(
    ctx: &RouterContext,
    tunnels: &TunnelManager,
    netdb: &NetDb,
    dest_hash: &[u8; 32],
    immediate: bool,
    client_pool: Option<&PoolId>,
) -> usize {
    advance_lease_set_lookup_opts(ctx, tunnels, netdb, dest_hash, immediate, false, client_pool)
        .await
}

/// Describes one floodfill to which a lease-set lookup step is sent.
struct LookupTarget {
    /// Carries the floodfill's RouterHash, which serves as the DHT key, the
    /// transport session key and the profile key.
    hash: [u8; 32],
    /// Carries its X25519 key when a one-time router garlic can wrap the
    /// request.
    wrap_key: Option<[u8; 32]>,
}

/// Calls [`advance_lease_set_lookup`] with the reply strategy spelled out: `urgent`
/// skips the reply tunnel and the grace wait entirely and asks for a direct reply,
/// while the request itself still travels through an outbound tunnel whenever one
/// exists.
async fn advance_lease_set_lookup_opts(
    ctx: &RouterContext,
    tunnels: &TunnelManager,
    netdb: &NetDb,
    dest_hash: &[u8; 32],
    immediate: bool,
    urgent: bool,
    client_pool: Option<&PoolId>,
) -> usize {
    let own_hash = *ctx.identity().ident_hash();
    let now = now_ms();
    // The `urgent` flag also lets an exhausted cycle hand off to a fresh one
    // in the same call: a blocking send must not report "lookup sent to 0
    // floodfills" and keep resending a SYN into a walk that is already dead,
    // as live148 and live149 recorded with 71 such send failures. Passive
    // refresh traffic keeps the terminating behaviour, so the floodfill cap
    // still bounds it.
    //
    // The walk belongs to one routing context: a client pool and the router's own
    // lookups keep separate hop states, so this step never continues, and is never
    // continued, a walk with another policy.
    let route = crate::context::LookupRoute::of(client_pool);
    let Some((excluded, initial, started_ms)) =
        ctx.lease_set_lookup_step(dest_hash, route, now, immediate, urgent)
    else {
        return 0;
    };
    // Keeps the pending window open while the walk is active: `DatabaseStore`
    // and `DatabaseSearchReply` messages for this key are matched against it,
    // just as the pending request stays active for its lookup, and the record
    // carries `route` so that a reply continues this walk.
    ctx.begin_lease_set_request(*dest_hash, route.pool());
    if initial {
        // A fresh cycle owns its own asked set, so the floodfills of the previous
        // cycle cannot move it with a late reply.
        ctx.clear_lease_set_asked(dest_hash);
    }
    // Selects the closest known floodfill that has not yet been asked,
    // over-fetching so that excluded entries can be skipped cheaply.
    let want = if initial { LS_INITIAL_BURST } else { 1 };
    let mut hops: Vec<LookupTarget> = Vec::with_capacity(want);
    // Healthy floodfills come first; the already-asked ones are skipped through
    // `excluded`, and dead or silent peers return only when nothing else is left,
    // so a lookup is never starved.
    for target in crate::flood_select::select_floodfills(
        ctx,
        netdb,
        dest_hash,
        want + excluded.len(),
        &excluded,
    )
    .await
    {
        let h = *target.identity.ident_hash();
        if excluded.contains(&h) || hops.iter().any(|t| t.hash == h) {
            continue;
        }
        hops.push(LookupTarget {
            hash: h,
            wrap_key: ecies_wrap_key(&target),
        });
        if hops.len() >= want {
            break;
        }
    }
    if hops.is_empty() {
        // There are no more floodfills to ask, so the cycle gives up and the
        // request is completed with failure, much as a lookup that was not
        // found on seven floodfills would report it.
        ctx.lease_set_lookup_clear(dest_hash);
        ctx.complete_router_request(dest_hash);
        tracing::debug!(
            dest = ?dest_hash,
            "destination: no more floodfills for lease set lookup"
        );
        return 0;
    }
    // The selected picks are committed to the walk's short lock before their
    // requests leave: the peers join the excluded set here, so a fast repeat call
    // or a racing `DatabaseSearchReply` handler treats them as tried instead of
    // asking the same floodfill twice in one hop.
    //
    // The reply path of this step follows. The lookup asks for the answer through
    // an inbound tunnel of the destination's own pool and carries a one-time ECIES
    // reply key, so the floodfill returns an Existing Session garlic that only that
    // destination can open. A client lookup never asks for a direct reply:
    // `reply_ident = own_hash`, or an answer straight to the transport source,
    // would link the destination to this host, and with no inbound tunnel in the
    // pool there is nowhere to receive the answer at all, so the step is deferred
    // instead of sent.
    //
    // Only the router's own lookups, those with no client pool, keep the measured
    // direct-reply tail of a cycle, since they name no destination. The
    // `REPLY_TUNNEL_GRACE_MS` value is the window measured on live129 to live137,
    // back when the reply-tunnel leg could not deliver anything; it stays as the
    // fallback for those lookups only.
    const REPLY_TUNNEL_GRACE_MS: u64 = 6_000;
    let private = client_pool.is_some();
    let reply = if let Some(pool) = client_pool {
        match reply_lease_from_pool(tunnels, netdb, pool).await {
            Some(lease) => Some(lease),
            None => {
                tracing::debug!(
                    dest = ?dest_hash,
                    "destination: client lease-set lookup deferred — no inbound tunnel in the pool"
                );
                return 0;
            }
        }
    } else if urgent || now.saturating_sub(started_ms) < REPLY_TUNNEL_GRACE_MS {
        reply_tunnel(ctx, tunnels, netdb).await
    } else {
        tracing::debug!(
            dest = ?dest_hash,
            asked = excluded.len(),
            age_ms = now.saturating_sub(started_ms),
            "lookup: falling back to a direct reply after tunnel rounds"
        );
        None
    };
    if let Some((gw, tid)) = reply {
        // Records the diagnostic for the reply leg: the responder wraps its answer
        // in a `TunnelGateway` for exactly this id, addressed to this hash.
        tracing::debug!(
            dest = ?dest_hash,
            gw = %hex::encode(&gw[..6]),
            tid,
            private,
            "lookup: reply tunnel chosen"
        );
    }
    // The chosen peers are reserved under the walk's short lock before their
    // requests leave, so a racing repeat call or `DatabaseSearchReply` handler
    // reads them as tried instead of asking the same floodfill twice within one
    // hop.
    let picks: Vec<[u8; 32]> = hops.iter().map(|t| t.hash).collect();
    let reserved = ctx.lease_set_lookup_reserve(dest_hash, route, &picks, now);
    // Only the floodfills of this step may answer it.
    ctx.note_lease_set_step_asked(dest_hash, &reserved);
    if reserved.len() < hops.len() {
        hops.retain(|t| reserved.contains(&t.hash));
    }
    if hops.is_empty() {
        // Another step has reserved every candidate just picked and is
        // already asking them, so this call has nothing of its own to send.
        tracing::debug!(
            dest = ?dest_hash,
            "destination: lookup step lost the candidate race; nothing to send"
        );
        return 0;
    }
    let mut sent = 0usize;
    // One-time reply keys belong to the pool that asks: the answer arrives
    // through that pool's inbound tunnel and is handed to its destination,
    // never to another one. The router's own lookups use the router pool.
    let reply_pool = client_pool.copied().unwrap_or(own_hash);
    for target in &hops {
        // Rebuilds the message for each target so the excluded list names the
        // floodfills already tried, and gives every target of the burst its
        // own one-time key, since each answer must be openable and not only
        // the first one back.
        let lookup = match reply {
            Some((gateway, tunnel_id)) => {
                let (key, tag) = ctx.register_lease_set_reply_key(reply_pool);
                lease_set_lookup_message_with_reply_encrypted(
                    dest_hash,
                    &gateway,
                    tunnel_id,
                    &excluded,
                    &key,
                    &tag,
                )
            }
            None => lease_set_lookup_message(dest_hash, &own_hash, &excluded),
        };
        let ok = if let Some(pool) = client_pool {
            send_private_leaseset_lookup(
                ctx,
                tunnels,
                pool,
                &target.hash,
                target.wrap_key,
                &lookup,
            )
            .await
            .is_ok()
        } else {
            send_leaseset_lookup_to_floodfill(
                ctx,
                tunnels,
                &target.hash,
                target.wrap_key,
                &lookup,
            )
            .await
            .is_ok()
        };
        // Every failure this helper reports is local, whether it is a missing
        // usable pool tunnel, a backlogged first hop or a failed hand-off to that
        // tunnel, so it says nothing about the floodfill. The floodfill is debited
        // only when the request actually leaves the router and no answer ever comes
        // back, which is the walk's timeout rather than this send. The answer
        // itself credits the peer in the DatabaseStore handler.
        if ok {
            sent += 1;
        }
    }
    // The targets count as tried even when the send failed, because they were
    // reserved before the loop in `lease_set_lookup_reserve`, just as a
    // floodfill is excluded once it has been picked for an attempt.
    if sent > 0 {
        // The `asked` field is the lookup-side counterpart of the publish-side
        // `targets` field: for one key the two sets must overlap, otherwise the
        // store and the lookups go to different floodfills.
        let asked = hops
            .iter()
            .map(|t| hex::encode(t.hash))
            .collect::<Vec<_>>()
            .join(",");
        tracing::debug!(
            sent,
            initial,
            dest = %hex::encode(dest_hash),
            asked = %asked,
            "destination: lease set lookup sent"
        );
    }
    sent
}

/// These are the inbound admission limits.
#[derive(Debug, Clone, Copy)]
struct AppLimits {
    /// Sets the number of messages one destination's queue may hold.
    owner_items: usize,
    /// Sets the payload bytes one destination's queue may hold.
    owner_bytes: usize,
    /// Sets the number of messages queued across every destination.
    router_items: usize,
    /// Sets the payload bytes queued across every destination.
    router_bytes: usize,
    /// Sets the item share of the router-wide budget that one destination may hold,
    /// so a single flood cannot starve every other destination.
    owner_router_items: usize,
    /// Sets the number of items of priority headroom above `router_items` reserved
    /// for short control packets.
    control_items: usize,
    /// Sets the largest payload that counts as a short control packet; a
    /// Streaming ACK inside its I2CP envelope is about 50 bytes.
    control_max_bytes: usize,
}

impl AppLimits {
    const DEFAULT: Self = Self {
        owner_items: OWNER_INBOX_DEPTH,
        owner_bytes: OWNER_INBOX_BYTES,
        router_items: ROUTER_APP_ITEMS,
        router_bytes: ROUTER_APP_BYTES,
        // One destination may hold a quarter of the router-wide item budget, since
        // four fully loaded destinations used to consume every slot and silence the
        // rest.
        owner_router_items: ROUTER_APP_ITEMS / 4,
        // Short control packets, for instance a Streaming ACK of a few dozen bytes,
        // may use this headroom above the general item budget.
        control_items: ROUTER_APP_ITEMS / 8,
        control_max_bytes: CONTROL_PACKET_MAX_BYTES,
    };
}

/// Accounts for the queued but unprocessed inbound work of the shared
/// dispatcher: payload bytes and messages, per owner (held by
/// [`OwnerHandle::bytes`]) and in total.
#[derive(Default)]
struct AppBudget {
    bytes: AtomicUsize,
    items: AtomicUsize,
}

impl AppBudget {
    fn reserve(
        self: &Arc<Self>,
        owner: &OwnerBudget,
        bytes: usize,
        limits: &AppLimits,
    ) -> Option<Reservation> {
        if !reserve_below(&self.bytes, bytes, limits.router_bytes) {
            return None;
        }
        // The general item budget is checked first; once it is exhausted, a short
        // control packet may still use the reserved headroom, so a bulk sender that
        // filled every queue cannot silence the ACKs its peer needs.
        let items_ok = reserve_below(&self.items, 1, limits.router_items)
            || (bytes <= limits.control_max_bytes
                && reserve_below(
                    &self.items,
                    1,
                    limits.router_items.saturating_add(limits.control_items),
                ));
        if !items_ok {
            self.bytes.fetch_sub(bytes, Ordering::Relaxed);
            return None;
        }
        // Records one destination's share of the router-wide budget, in addition to
        // its own queue depth.
        if !reserve_below(&owner.items, 1, limits.owner_router_items) {
            self.items.fetch_sub(1, Ordering::Relaxed);
            self.bytes.fetch_sub(bytes, Ordering::Relaxed);
            return None;
        }
        if !reserve_below(&owner.bytes, bytes, limits.owner_bytes) {
            owner.items.fetch_sub(1, Ordering::Relaxed);
            self.items.fetch_sub(1, Ordering::Relaxed);
            self.bytes.fetch_sub(bytes, Ordering::Relaxed);
            return None;
        }
        Some(Reservation {
            bytes,
            owner: owner.clone(),
            router: Arc::clone(self),
        })
    }
}

/// Records the accounted share of [`AppBudget`] belonging to one destination.
#[derive(Clone)]
struct OwnerBudget {
    /// Records the payload bytes queued for this owner.
    bytes: Arc<AtomicUsize>,
    /// Records the messages queued for this owner.
    items: Arc<AtomicUsize>,
}

impl OwnerBudget {
    fn new() -> Self {
        Self {
            bytes: Arc::new(AtomicUsize::new(0)),
            items: Arc::new(AtomicUsize::new(0)),
        }
    }
}

/// Tracks one admitted message's share of [`AppBudget`]. The share is
/// released when the message is processed or dropped, so a cancelled owner
/// cannot keep its portion of the router-wide budget.
struct Reservation {
    bytes: usize,
    owner: OwnerBudget,
    router: Arc<AppBudget>,
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.owner.bytes.fetch_sub(self.bytes, Ordering::Relaxed);
        self.owner.items.fetch_sub(1, Ordering::Relaxed);
        self.router.bytes.fetch_sub(self.bytes, Ordering::Relaxed);
        self.router.items.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Adds `add` to `counter` only while the result stays at or below `limit`.
fn reserve_below(counter: &AtomicUsize, add: usize, limit: usize) -> bool {
    counter
        .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
            let next = current.checked_add(add)?;
            (next <= limit).then_some(next)
        })
        .is_ok()
}

/// Carries one inbound message admitted to an owner's queue.
struct OwnerWork {
    msg: DestinationAppMessage,
    /// Holds the registry entry that admitted the message. Delivery uses this
    /// generation's services and never performs a fresh lookup, so a destination
    /// removed and re-registered under the same hash cannot receive a message
    /// admitted for its predecessor.
    entry: HostedDestination,
    /// The reservation is released when the message is processed or dropped.
    _reservation: Reservation,
}

/// Holds the dispatcher-side handle of one destination's inbound worker.
struct OwnerHandle {
    tx: tokio::sync::mpsc::Sender<OwnerWork>,
    /// Marks a removed or replaced worker: the worker finishes the message it
    /// is already holding and drops the rest of its queue.
    cancel: tokio::sync::watch::Sender<bool>,
    /// Names the registration generation this worker serves.
    generation: u64,
    /// Records the payload bytes and messages queued for this owner.
    budget: OwnerBudget,
}

/// These are the router-side parts an owner worker needs; they are identical
/// for every owner.
#[derive(Clone)]
struct WorkerContext {
    registry: DestinationRegistry,
}

/// Takes the next queued inbox message, if any, and returns its arrival stamp while
/// keeping it for the following iteration.
///
/// The consumer needs the successor's enqueue time to correct the queue's
/// head stamp on [`i2p_metrics::QueueStat::pop_with_head`], and the channel
/// has no `peek`. While the message stays held, the metric's depth is one
/// behind the channel, a gap of one synchronous `route` that is therefore not
/// observable in a sample.
fn peek_next_head(
    app_rx: &mut tokio::sync::mpsc::Receiver<DestinationAppMessage>,
    pending: &mut Option<DestinationAppMessage>,
) -> Option<u64> {
    match app_rx.try_recv() {
        Ok(next) => {
            let stamp = next.enqueued_ms;
            *pending = Some(next);
            Some(stamp)
        }
        Err(_) => None,
    }
}

/// Coordinates the shared inbound dispatcher of the hosted destinations.
///
/// Every transport hands its decrypted `DataMessage` cloves to one bounded
/// [`AppInbox`], and [`AppDispatcher::run`] is its only consumer, doing
/// nothing but routing: pop the message, find the owning destination, reserve
/// its queue slot and bytes, and hand it to that owner. One worker per
/// destination drains its own queue, so waiting for a streaming endpoint
/// lock, a datagram signature or a tunnel lookup delays only that
/// destination.
///
/// Order is preserved per owner: the dispatcher enqueues in arrival order and
/// a single worker per destination processes FIFO, exactly the order the
/// single shared loop used to give, so the SYN, DATA, ACK and CLOSE of one
/// stream stay in sequence. Independent destinations are not serialized.
pub struct AppDispatcher {
    registry: DestinationRegistry,
    worker: WorkerContext,
    limits: AppLimits,
    budget: Arc<AppBudget>,
    owners: std::collections::HashMap<[u8; 32], OwnerHandle>,
}

impl AppDispatcher {
    pub fn new(registry: DestinationRegistry) -> Self {
        Self {
            worker: WorkerContext {
                registry: registry.clone(),
            },
            registry,
            limits: AppLimits::DEFAULT,
            budget: Arc::new(AppBudget::default()),
            owners: std::collections::HashMap::new(),
        }
    }

    #[cfg(test)]
    fn with_limits(mut self, limits: AppLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Routes inbound messages until the shared inbox is closed.
    pub async fn run(mut self, mut app_rx: tokio::sync::mpsc::Receiver<DestinationAppMessage>) {
        let removed = self.registry.app_removed_notify();
        // Holds the message taken off the channel but not yet routed: the
        // consumer needs the next element's arrival time to correct the
        // queue's head stamp, and the channel has no `peek`.
        let mut pending: Option<DestinationAppMessage> = None;
        loop {
            // A removal that happened while the previous message was being
            // routed is handled before the next message is admitted, so a
            // stale generation never absorbs new work.
            self.cancel_removed();
            let m = match pending.take() {
                Some(m) => m,
                None => tokio::select! {
                    biased;
                    _ = removed.notified() => continue,
                    m = app_rx.recv() => match m {
                        Some(m) => m,
                        None => break,
                    },
                },
            };
            let next_head = peek_next_head(&mut app_rx, &mut pending);
            self.route(m, next_head);
        }
        // Dropping the handles closes every owner queue; a worker that is
        // still running finishes the message it holds and then exits.
    }

    /// Times and routes one message. The wait is the message's own age in the
    /// shared inbox, while the handling is what the dispatcher does with it next,
    /// two different numbers that used to be one.
    fn route(&mut self, m: DestinationAppMessage, next_head_ms: Option<u64>) {
        let Some(handle_epoch) = DestinationAppMessage::current_diag_epoch() else {
            self.route_inner(m, next_head_ms);
            return;
        };
        // A value of `0` marks a message written without a stamp, as by a
        // test or a custom sender, and never contributes a wait. Wait time is
        // attributed only when the message was enqueued and dequeued within the
        // same uninterrupted active Streaming diagnostic epoch.
        if m.enqueued_ms != 0 {
            if let Some(enq_epoch) = m.enqueued_epoch {
                if let Some(_g) =
                    i2p_metrics::diag::DiagWriteGuard::try_enter(i2p_metrics::DiagGroup::Streaming)
                {
                    if i2p_metrics::diag::active_epoch(i2p_metrics::DiagGroup::Streaming)
                        == enq_epoch
                    {
                        let waited = i2p_metrics::now_ms().saturating_sub(m.enqueued_ms);
                        i2p_metrics::METRICS.app_rx_wait.note_ms(waited);
                    }
                }
            }
        }
        let started = std::time::Instant::now();
        self.route_inner(m, next_head_ms);
        if let Some(_g) =
            i2p_metrics::diag::DiagWriteGuard::try_enter(i2p_metrics::DiagGroup::Streaming)
        {
            if i2p_metrics::diag::active_epoch(i2p_metrics::DiagGroup::Streaming) == handle_epoch {
                i2p_metrics::METRICS
                    .app_rx_handle
                    .note_us(started.elapsed().as_micros() as u64);
            }
        }
    }

    /// Hands one message to its owner. The hand-off is deliberately synchronous,
    /// because the shared loop must never wait for a single destination.
    fn route_inner(&mut self, m: DestinationAppMessage, next_head_ms: Option<u64>) {
        let local_dest = m.local_dest;
        i2p_metrics::METRICS.app_rx.pop_with_head(
            m.payload.len() as u64,
            (m.enqueued_ms != 0).then_some(m.enqueued_ms),
            next_head_ms,
        );
        // Keeps per-message detail at debug: every inbound DataMessage, ACKs
        // included, used to be an `INFO` line on the hot path.
        tracing::debug!(
            local_dest = ?m.local_dest,
            peer = ?m.peer,
            peer_dest = ?m.peer_dest,
            msg_type = m.msg_type,
            msg_id = m.msg_id,
            len = m.payload.len(),
            "destination app message received"
        );
        // Performs a runtime lookup: sessions join the registry after
        // startup, while built-ins are registered before this task runs.
        let Some((entry, generation)) = self.registry.get_with_generation(&m.local_dest) else {
            // Nothing hosts this destination any more, so the message will never be
            // delivered and is accounted for as a drop.
            i2p_metrics::METRICS.app_rx_dropped.inc();
            tracing::debug!(
                local_dest = ?m.local_dest,
                len = m.payload.len(),
                "destination: message for an unhosted destination dropped"
            );
            return;
        };
        let current_generation = self.owners.get(&m.local_dest).map(|h| h.generation);
        if current_generation != Some(generation) {
            // This is the first message for the owner, or the hash has been
            // re-registered since, so a fresh worker serves the new
            // generation only.
            if current_generation.is_some() {
                self.cancel_owner(&m.local_dest);
            }
            let handle = self.spawn_owner(m.local_dest, generation);
            self.owners.insert(m.local_dest, handle);
        }
        let handle = match self.owners.get(&m.local_dest) {
            Some(handle) => handle,
            None => return,
        };
        // The refusal happens before any per-destination work, since an exhausted
        // queue is counted apart from a drop after processing.
        let bytes = m.payload.len();
        let Some(reservation) = self.budget.reserve(&handle.budget, bytes, &self.limits) else {
            i2p_metrics::METRICS.app_rx_overflow.inc();
            tracing::debug!(
                local_dest = ?m.local_dest,
                len = bytes,
                "destination: inbound queue budget exhausted, message refused before processing"
            );
            return;
        };
        let work = OwnerWork {
            msg: m,
            entry,
            _reservation: reservation,
        };
        match handle.tx.try_send(work) {
            Ok(()) => {}
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                i2p_metrics::METRICS.app_rx_overflow.inc();
                tracing::debug!(
                    local_dest = ?local_dest,
                    "destination: inbound queue full, message refused before processing"
                );
            }
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                // The worker is gone, cancelled by a removal that this route
                // has not observed yet, so the message dies here like an
                // unhosted one.
                i2p_metrics::METRICS.app_rx_dropped.inc();
                tracing::debug!("destination: inbound queue closed, message dropped");
            }
        }
    }

    fn spawn_owner(&self, hash: [u8; 32], generation: u64) -> OwnerHandle {
        let (tx, rx) = tokio::sync::mpsc::channel(self.limits.owner_items);
        let (cancel, cancel_rx) = tokio::sync::watch::channel(false);
        let worker = run_owner(hash, rx, cancel_rx, self.worker.clone());
        match tokio::runtime::Handle::try_current() {
            Ok(handle) => {
                handle.spawn(worker);
            }
            // No runtime is available to run the worker in, and the queue is
            // closed with it, so the messages that follow are dropped instead
            // of being buffered for a worker that can never run.
            Err(_) => tracing::error!(
                "destination: no runtime for the inbound worker"
            ),
        }
        OwnerHandle {
            tx,
            cancel,
            generation,
            budget: OwnerBudget::new(),
        }
    }

    /// Cancels one destination's pending inbound work while other owners keep
    /// running.
    fn cancel_owner(&mut self, hash: &[u8; 32]) {
        if let Some(handle) = self.owners.remove(hash) {
            // Dropping the sender closes the queue, and the flag makes the
            // worker stop instead of draining what it already has.
            let _ = handle.cancel.send(true);
        }
    }

    fn cancel_removed(&mut self) {
        for (hash, generation) in self.registry.take_app_removed() {
            // Only the generation that was actually removed is affected: a
            // destination that re-registered under the same hash has its own
            // worker.
            if self.owners.get(&hash).map(|h| h.generation) == Some(generation) {
                tracing::debug!(
                    local_dest = ?hash,
                    "destination: pending inbound work cancelled"
                );
                self.cancel_owner(&hash);
            }
        }
    }
}

/// Drains one destination's inbound queue in arrival order.
async fn run_owner(
    local_dest: [u8; 32],
    mut rx: tokio::sync::mpsc::Receiver<OwnerWork>,
    mut cancel: tokio::sync::watch::Receiver<bool>,
    worker: WorkerContext,
) {
    loop {
        let work = tokio::select! {
            biased;
            // On removal or replacement, the worker stops before taking more
            // work and drops what is still queued, with its reservations
            // going along with it.
            _ = cancel.changed() => break,
            work = rx.recv() => match work {
                Some(work) => work,
                None => break,
            },
        };
        tracing::debug!(
            local_dest = ?local_dest,
            len = work.msg.payload.len(),
            "destination: inbound work started"
        );
        deliver_owner_work(&worker, work).await;
    }
}

/// Runs the per-destination work of one admitted message: streaming first,
/// then datagrams, then the session forward, and finally the `echo: `
/// diagnostic, which is the body the shared loop used to run inline.
async fn deliver_owner_work(worker: &WorkerContext, work: OwnerWork) {
    let OwnerWork {
        msg,
        entry,
        _reservation,
    } = work;
    let local_dest = msg.local_dest;
    // Streaming packets ride inside DataMessage cloves in the I2CP envelope,
    // as `[size:4][gzip]` with the protocol in the gzip header.
    //
    // The envelope is inflated once, by the service that the header names. Trying
    // streaming and then datagrams used to gunzip the same payload twice for every
    // destination that hosts both.
    let protocol = i2p_i2np::i2cp::envelope_ports_protocol(&msg.payload)
        .map(|(_, _, protocol)| protocol);
    match protocol {
        Some(i2p_i2np::i2cp::PROTOCOL_TYPE_STREAMING) => {
            if let Some(ref endpoint) = entry.streaming {
                if let Some(peer_dest) = msg.peer_dest {
                    if let Some((_, _, _, payload)) = i2p_i2np::i2cp::decode_i2cp_payload(
                        &msg.payload,
                        i2p_streaming::MAX_PACKET_SIZE,
                    ) {
                        if crate::streaming::feed_payload(endpoint, &payload, &peer_dest).await {
                            // The payload may have queued a reply, such as a
                            // SYN-ACK, a quick ACK or data. Waking the flush loop
                            // instead of awaiting the flush here keeps this
                            // destination's inbound path free.
                            worker.registry.notify_outbox();
                            return;
                        }
                    }
                } else {
                    // A streaming SYN always carries the sender's destination
                    // in its garlic clove, and without it the stream cannot
                    // be identified, so the gap is reported instead of
                    // silently falling through to the datagram path.
                    tracing::debug!(
                        local_dest = ?local_dest,
                        len = msg.payload.len(),
                        "streaming: inbound message without a peer destination"
                    );
                }
            }
        }
        Some(protocol) if crate::datagram::is_datagram_protocol(protocol) => {
            if let Some(ref service) = entry.datagram {
                if let Some((from_port, to_port, protocol, payload)) =
                    i2p_i2np::i2cp::decode_i2cp_payload(
                        &msg.payload,
                        i2p_client::datagram::MAX_DATAGRAM_ENVELOPE_SIZE,
                    )
                {
                    // For the I2P datagram transport, protocols 17, 18, 19 and 20
                    // are parsed, authenticated and delivered by the destination's
                    // datagram service. Verification and the receiver callback run
                    // here, off the service lock.
                    if crate::datagram::feed_decoded(
                        service,
                        &entry.ctx,
                        from_port,
                        to_port,
                        protocol,
                        payload,
                        msg.peer,
                        msg.peer_dest,
                    )
                    .await
                    {
                        return;
                    }
                }
            }
        }
        _ => {}
    }
    // Non-streaming consumers, that is, I2CP sessions, receive the message.
    // They do not need the peer destination to be known. I2CP session
    // destinations use the plain framing `[size:4][payload]`.
    if let Some(ref app) = entry.app {
        tracing::debug!(
            local_dest = ?local_dest,
            len = msg.payload.len(),
            "forwarding app message to session consumer"
        );
        let mut out = msg;
        let replaced =
            i2p_i2np::i2cp::strip_i2cp_plain(&out.payload).map(|payload| payload.to_vec());
        if let Some(payload) = replaced {
            out.payload = payload;
        }
        let len = out.payload.len();
        match app.try_send(out) {
            Ok(()) => {}
            Err(_) => {
                // The shared `app_rx` gauge counts the dispatcher's inbox only: the
                // per-session channel is an internal stage, and counting it as well
                // made one message take two slots and its wait get recorded twice.
                tracing::debug!(
                    local_dest = ?local_dest,
                    len,
                    "destination: session inbox full or closed, message dropped"
                );
            }
        }
        return;
    }
    // Nothing answers an unhandled `DataMessage` any more. The primary destination
    // used to echo the payload back as "echo:..." with a blocking send from its
    // single worker, so any peer holding the service's public lease set could use
    // the router as a reflector and liveness oracle, and a stream of junk stalled
    // that destination's ACKs. An unknown message is dropped and counted like any
    // other inbound item with no consumer.
    i2p_metrics::METRICS.app_rx_dropped.inc();
    tracing::debug!(
        local_dest = ?local_dest,
        len = msg.payload.len(),
        "destination: no consumer for the inbound message, dropped"
    );
}

#[cfg(test)]
pub(crate) async fn test_run_app_dispatcher_across_reset<F: std::future::Future<Output = ()>>(
    transition: F,
) {
    let registry = DestinationRegistry::new();
    let mut dispatcher = AppDispatcher::new(registry.clone());
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let lock_thread = std::thread::spawn(move || {
        let _lock = registry.inner.write().unwrap();
        ready_tx.send(()).unwrap();
        release_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .is_ok()
    });
    ready_rx.recv().unwrap();
    let worker = std::thread::spawn(move || {
        let when = i2p_metrics::now_ms();
        let m = DestinationAppMessage {
            local_dest: [0x42; 32],
            peer: None,
            peer_dest: None,
            msg_type: 20,
            msg_id: 1,
            payload: vec![0u8; 32],
            enqueued_ms: when,
            enqueued_epoch: DestinationAppMessage::current_diag_epoch(),
        };
        i2p_metrics::METRICS.app_rx.push(32, when);
        dispatcher.route(m, None);
    });
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while i2p_metrics::METRICS.app_rx_wait.snapshot().count == 0 {
        assert!(std::time::Instant::now() < deadline);
        tokio::task::yield_now().await;
    }
    assert_eq!(i2p_metrics::METRICS.app_rx_handle.snapshot().count, 0);
    transition.await;
    release_tx.send(()).unwrap();
    assert!(lock_thread.join().unwrap());
    worker.join().unwrap();
}

#[cfg(test)]
mod tests;
