//! Router-side datagram transport, which carries datagrams between the
//! per-destination [`i2p_client::datagram::DatagramService`], the wire codecs
//! and receiver registry that mirror the reference datagram destination, and
//! the hosted destination's tunnel pipeline.
//!
//! Outbound, [`send`] builds the datagram inner message, wraps it in the I2CP
//! envelope with the protocol byte its version requires (17, 19 and 20 for
//! datagram1, datagram2 and datagram3, and 18 for raw), and sends it as a
//! DataMessage garlic clove through
//! [`crate::dest::send_blocks_to_destination`], following the same path
//! streaming packets take.
//!
//! [`spawn_send`] is the fire-and-forget entry point used by SAM and SOCKS.
//! Admission controls it: a payload is either handed to one bounded task or dropped
//! locally and counted; an unresolved destination starts at most one background
//! lease-set walk per context and pool and holds the first datagrams until it
//! resolves; the work ends with the session generation that began it.
//!
//! Inbound, the destination app loop passes each DataMessage body to
//! [`feed_incoming`], which decodes and authenticates it outside the service lock
//! and only then hands datagram protocols to the service; the ratchet session's
//! peer static key and its resolved destination, taken from the adopted remote
//! lease set, travel along for datagram3 authentication, as the datagram3 rule
//! requires.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Result};
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore};

use i2p_client::cancel::SendCancel;
use i2p_client::datagram::{DatagramService, DatagramVersion, InboundDatagram, PeerAuth};
use i2p_netdb::NetDb;

use crate::context::RouterContext;
use crate::dest::{self, SharedDestination};
use crate::tunnel::{PoolId, TunnelManager};

/// The number of concurrent datagram send tasks one hosted destination, that is one
/// session generation, may have in flight.
///
/// Every send once spawned unconditionally, so a SAM or SOCKS client that
/// wrote faster than the tunnels drained accumulated one task and one payload
/// buffer per message with nothing to stop it; this ceiling and the byte
/// budget below are what now hold the line.
pub const DATAGRAM_MAX_CONCURRENT_SENDS: usize = 8;

/// This is the number of payload bytes one hosted destination may hold in
/// those tasks.
pub const DATAGRAM_MAX_SEND_BYTES: usize = 512 * 1024;

/// These are the same limits for the whole router, because the per-session
/// ceilings must not multiply with the number of hosted destinations.
pub const ROUTER_DATAGRAM_MAX_CONCURRENT_SENDS: usize = 64;
pub const ROUTER_DATAGRAM_MAX_SEND_BYTES: usize = 4 * 1024 * 1024;

/// This is the life budget of one datagram send task: once it expires, the
/// payload is dropped and counted, so neither a wedged shaper nor a permanently
/// contended destination lock can hold a task, with its reservation, for
/// ever.
pub const DATAGRAM_SEND_TIMEOUT: Duration =
    Duration::from_secs(i2p_client::destination::CLOVE_EXPIRATION_SECS as u64);

/// This is the shared datagram service of a hosted destination.
pub type SharedDatagram = Arc<Mutex<DatagramService>>;

/// Creates a new shared datagram service.
pub fn new_shared() -> SharedDatagram {
    Arc::new(Mutex::new(DatagramService::new()))
}

/// A refused send names the reason it never reached a task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatagramSendRejected {
    /// Every task slot, or the whole byte budget, is in use.
    Busy,
    /// The payload alone exceeds a session's whole budget, so waiting for permits
    /// could never succeed.
    Oversized,
    /// The owning session is gone.
    Closed,
}

impl DatagramSendRejected {
    pub fn reason(self) -> &'static str {
        match self {
            Self::Busy => "busy",
            Self::Oversized => "oversized",
            Self::Closed => "session closed",
        }
    }
}

/// Outbound datagram admission, kept by a task slot, a payload-byte budget and the
/// session cancellation.
///
/// One instance is created for each hosted destination and replaced with its
/// session generation, while a second instance bounds the whole router.
pub struct DatagramSends {
    slots: Arc<Semaphore>,
    bytes: Arc<Semaphore>,
    max_tasks: usize,
    max_bytes: usize,
    cancel: SendCancel,
    rejected: AtomicU64,
    dropped: AtomicU64,
}

impl DatagramSends {
    /// Creates the per-session admission using the `DATAGRAM_MAX_*` limits.
    pub fn session() -> Arc<Self> {
        Arc::new(Self::with_limits(
            DATAGRAM_MAX_CONCURRENT_SENDS,
            DATAGRAM_MAX_SEND_BYTES,
        ))
    }

    /// Creates the whole-router admission using the `ROUTER_DATAGRAM_MAX_*`
    /// limits.
    pub fn router() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn with_limits(max_tasks: usize, max_bytes: usize) -> Self {
        Self {
            slots: Arc::new(Semaphore::new(max_tasks)),
            bytes: Arc::new(Semaphore::new(max_bytes)),
            max_tasks,
            max_bytes,
            cancel: SendCancel::new(),
            rejected: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
        }
    }

    /// Returns the session's cancellation handle, cloned into every task it
    /// starts.
    pub fn cancel_handle(&self) -> SendCancel {
        self.cancel.clone()
    }

    /// Admits one send or refuses it at once, because the SAM and SOCKS paths are
    /// synchronous and must never wait for room.
    fn try_reserve(self: &Arc<Self>, bytes: usize) -> Result<DatagramSendPermit, DatagramSendRejected> {
        if bytes > self.max_bytes {
            self.rejected.fetch_add(1, Ordering::Relaxed);
            return Err(DatagramSendRejected::Oversized);
        }
        if self.cancel.is_cancelled() {
            self.rejected.fetch_add(1, Ordering::Relaxed);
            return Err(DatagramSendRejected::Closed);
        }
        let slot = Arc::clone(&self.slots)
            .try_acquire_owned()
            .map_err(|_| {
                self.rejected.fetch_add(1, Ordering::Relaxed);
                DatagramSendRejected::Busy
            })?;
        // `bytes` is bounded by the semaphore's capacity above, so the cast is
        // exact.
        let budget = Arc::clone(&self.bytes)
            .try_acquire_many_owned(bytes as u32)
            .map_err(|_| {
                self.rejected.fetch_add(1, Ordering::Relaxed);
                DatagramSendRejected::Busy
            })?;
        Ok(DatagramSendPermit {
            _slot: slot,
            _bytes: budget,
        })
    }

    /// Returns the sends currently admitted, whose payload bytes stay reserved
    /// until their task ends.
    pub fn in_flight(&self) -> usize {
        self.max_tasks.saturating_sub(self.slots.available_permits())
    }

    /// Returns the payload bytes admitted to tasks that have not yet finished.
    pub fn queued_bytes(&self) -> usize {
        self.max_bytes.saturating_sub(self.bytes.available_permits())
    }

    /// Counts the sends refused before a task existed, whether for `busy`,
    /// `oversized` or a closed session.
    pub fn rejected(&self) -> u64 {
        self.rejected.load(Ordering::Relaxed)
    }

    /// Counts the admitted sends that ended without a delivery, through a timeout
    /// or a refusal from the pipeline.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    fn note_dropped(&self) {
        self.dropped.fetch_add(1, Ordering::Relaxed);
    }

    /// Stops every admitted send: a pending send returns at once, and one in
    /// flight is dropped rather than finishing for a dead session.
    pub fn cancel(&self) {
        self.cancel.cancel();
    }

    /// Reports whether the owning session has ended.
    pub fn is_cancelled(&self) -> bool {
        self.cancel.is_cancelled()
    }
}

impl Default for DatagramSends {
    fn default() -> Self {
        // `Default` is what the derive on `DestinationRegistry` uses, so the shared
        // instance is the router-wide budget.
        Self::with_limits(
            ROUTER_DATAGRAM_MAX_CONCURRENT_SENDS,
            ROUTER_DATAGRAM_MAX_SEND_BYTES,
        )
    }
}

/// This permit stands for one admitted send: its slot and the payload's bytes
/// stay reserved until the task holding it ends.
#[derive(Debug)]
struct DatagramSendPermit {
    _slot: OwnedSemaphorePermit,
    _bytes: OwnedSemaphorePermit,
}

/// Sends one datagram, or one raw datagram, from `destination` to `to_hash`.
///
/// Unknown peers are sent as datagram3, which is ratchet-authenticated,
/// unless the caller has recorded a different observed version; datagram3
/// requires an established ratchet session, and that is exactly what
/// [`crate::dest::send_blocks_to_destination`] establishes on demand.
///
/// `cancel` ends a background lookup this send started when the owning session
/// closes; the send itself reports "held" instead of waiting, so the first datagram
/// to an unresolved destination is kept until its lease set arrives.
#[allow(clippy::too_many_arguments)]
pub async fn send(
    ctx: &RouterContext,
    tunnels: &TunnelManager,
    netdb: &NetDb,
    destination: &SharedDestination,
    to_hash: &[u8; 32],
    from_port: u16,
    to_port: u16,
    payload: &[u8],
    version: DatagramVersion,
    raw: bool,
    pool: &PoolId,
    cancel: &SendCancel,
) -> Result<()> {
    let (identity, signing_key) = {
        let dcx = destination.lock().await;
        (dcx.local.identity.clone(), dcx.local.signing_key.clone())
    };
    let message = if raw {
        i2p_client::datagram::encode_raw_envelope(from_port, to_port, payload)
            .ok_or_else(|| anyhow!("raw datagram envelope encode failed"))?
    } else {
        i2p_client::datagram::encode_outgoing(
            version,
            &identity,
            &signing_key,
            to_hash,
            from_port,
            to_port,
            payload,
        )?
    };
    // The reassembled I2NP message is bounded at 62708 bytes, which is the
    // published maximum, so the DataMessage body may carry only that number less
    // its 9-byte header.
    if message.len() > i2p_i2np::msg::I2NP_MAX_MESSAGE_SIZE - 9 {
        bail!(
            "datagram DataMessage exceeds I2NP max size ({} bytes)",
            message.len()
        );
    }
    let block = dest::data_message_block(to_hash, &message, dest::now_secs());
    // A datagram has no delivery promise: an unresolved destination starts at most
    // one background walk for this context and holds the payload until the lease
    // set arrives.
    let lookup = dest::LookupPolicy::Background {
        cancel: cancel.clone(),
    };
    dest::send_blocks_to_destination(
        ctx,
        tunnels,
        netdb,
        destination,
        to_hash,
        &[block],
        pool,
        &lookup,
    )
    .await
}

/// Whether an I2CP envelope protocol belongs to the datagram service
/// (datagram1, raw, datagram2 and datagram3), following the reference rule
/// for handling a DataMessage.
pub fn is_datagram_protocol(protocol: u8) -> bool {
    matches!(
        protocol,
        i2p_i2np::i2cp::PROTOCOL_TYPE_DATAGRAM
            | i2p_i2np::i2cp::PROTOCOL_TYPE_RAW
            | i2p_i2np::i2cp::PROTOCOL_TYPE_DATAGRAM2
            | i2p_i2np::i2cp::PROTOCOL_TYPE_DATAGRAM3
    )
}

/// Feeds an inbound DataMessage body into the destination's datagram service,
/// returning `true` when the body carried a datagram protocol, whether
/// delivered or dropped after an authentication or parse failure.
///
/// This is a test and loopback convenience for callers that hold the raw body: the
/// router dispatcher inflates the envelope once, routes on its protocol byte and
/// calls [`feed_decoded`].
///
/// `peer` and `peer_dest` come from the decrypted ratchet envelope: they are
/// the session's remote static key and the destination hash it resolves to,
/// through our lease-set derived mapping, which is the same relation as the
/// reference check that encrypting the lease set with no recipient yields
/// the sender's remote static key.
///
/// The envelope decode and the signature check run *before* the service lock, the
/// receiver selection and the `peer_version` update under it, and the receiver
/// callback after it, so a datagram being authenticated never blocks an outbound
/// send that only needs the peer's version, nor a SOCKS association registering its
/// receiver.
#[cfg(test)]
pub async fn feed_incoming(
    service: &SharedDatagram,
    destination: &SharedDestination,
    body: &[u8],
    peer: Option<[u8; 32]>,
    peer_dest: Option<[u8; 32]>,
) -> bool {
    let Some((from_port, to_port, protocol, payload)) =
        i2p_i2np::i2cp::decode_i2cp_payload(body, i2p_client::datagram::MAX_DATAGRAM_ENVELOPE_SIZE)
    else {
        return false;
    };
    feed_decoded(
        service,
        destination,
        from_port,
        to_port,
        protocol,
        payload,
        peer,
        peer_dest,
    )
    .await
}

/// Feeds an envelope the dispatcher has already inflated and routed by its protocol
/// byte, as [`feed_incoming`] does, so one gunzip suffices per message.
#[allow(clippy::too_many_arguments)]
pub async fn feed_decoded(
    service: &SharedDatagram,
    destination: &SharedDestination,
    from_port: u16,
    to_port: u16,
    protocol: u8,
    payload: Vec<u8>,
    peer: Option<[u8; 32]>,
    peer_dest: Option<[u8; 32]>,
) -> bool {
    let (own_dest_hash, identity, ls_key) = {
        let dcx = destination.lock().await;
        let own = *dcx.local.identity.ident_hash();
        let identity = peer_dest.and_then(|hash| {
            dcx.remote_leaseset(&hash)
                .map(|ls| ls.destination.to_bytes())
        });
        let ls_key = peer_dest.and_then(|hash| dcx.peer_ratchet_key(&hash));
        (own, identity, ls_key)
    };
    let auth = PeerAuth {
        static_key: peer,
        dest: peer_dest,
        identity,
        ls_key,
    };
    match DatagramService::prepare_decoded(
        from_port,
        to_port,
        protocol,
        payload,
        &auth,
        &own_dest_hash,
    ) {
        InboundDatagram::NotDatagram => false,
        InboundDatagram::Dropped => true,
        InboundDatagram::Ready(datagram) => {
            // The guard lives only for this statement: the receiver is selected and
            // the version fixed under the lock, then delivery proceeds unlocked.
            let delivery = service.lock().await.dispatch(datagram);
            if let Some(delivery) = delivery {
                delivery.deliver();
            }
            true
        }
    }
}

/// Sends a datagram from a session hosted in the registry, for SAM and SOCKS
/// style callers that hold no direct `SharedDestination` handle.
///
/// The wire version is chosen from the service's observed peer versions,
/// which are fixed on receive as the reference session rule prescribes, and
/// falls back to `requested` when none has been seen.
///
/// The call is fire-and-forget, yet **admission-controlled**: the payload is either
/// handed to one bounded task or refused here with a [`DatagramSendRejected`]
/// reason, so `Ok` means "queued" and not "sent".
///
/// `association` carries the lifetime of a SOCKS UDP association; a SAM
/// session uses the cancellation of its own budget, created and cancelled by
/// the registry along with the session generation, and therefore passes
/// `None`.
#[allow(clippy::too_many_arguments)]
pub fn spawn_send(
    ctx: &RouterContext,
    tunnels: &TunnelManager,
    netdb: &NetDb,
    registry: &crate::dest::DestinationRegistry,
    from_hash: &[u8; 32],
    to_hash: [u8; 32],
    from_port: u16,
    to_port: u16,
    payload: Vec<u8>,
    requested: DatagramVersion,
    raw: bool,
    association: Option<SendCancel>,
) -> Result<()> {
    let Some(entry) = registry.get(from_hash) else {
        bail!("datagram send: hosted destination not found");
    };
    let Some(sends) = registry.datagram_sends(from_hash) else {
        bail!("datagram send: no admission control for the hosted destination");
    };
    let pool = *from_hash;
    let ctx = ctx.clone();
    let tunnels = tunnels.clone();
    let netdb = netdb.clone();
    spawn_admitted(
        &sends,
        &registry.router_datagram_sends(),
        payload.len(),
        association,
        move |cancel| async move {
            // The service lock is now held only for a dispatch, so this read no
            // longer waits for an inbound signature check.
            let version = match entry.datagram.as_ref() {
                Some(service) => service
                    .lock()
                    .await
                    .peer_version(&to_hash)
                    .unwrap_or(requested),
                None => requested,
            };
            match send(
                &ctx,
                &tunnels,
                &netdb,
                &entry.ctx,
                &to_hash,
                from_port,
                to_port,
                &payload,
                version,
                raw,
                &pool,
                &cancel,
            )
            .await
            {
                Ok(()) => true,
                Err(e) => {
                    tracing::warn!(
                        len = payload.len(),
                        error = %e,
                        "datagram send failed"
                    );
                    false
                }
            }
        },
    )
}

/// Admits one datagram send against both budgets and runs `body` in its own task.
///
/// Refusal happens before anything is allocated for the send, so a client
/// that writes faster than the tunnels drain sees a counted local drop
/// instead of yet another task. The task ends at the latest after
/// [`DATAGRAM_SEND_TIMEOUT`], or when the session or its SOCKS association is
/// cancelled, which frees the payload and both reservations. `body` reports
/// whether the pipeline accepted the payload, and anything else is counted as
/// a drop.
fn spawn_admitted<F, Fut>(
    sends: &Arc<DatagramSends>,
    router: &Arc<DatagramSends>,
    bytes: usize,
    association: Option<SendCancel>,
    body: F,
) -> Result<()>
where
    F: FnOnce(SendCancel) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = bool> + Send + 'static,
{
    let session_permit = sends.try_reserve(bytes).map_err(|rejected| {
        refuse(sends, rejected, bytes);
        anyhow!("datagram send refused: {}", rejected.reason())
    })?;
    // The router permit is taken second, always after the session permit, so the
    // two levels cannot deadlock; a refusal releases the session slot through
    // `session_permit`'s drop.
    let router_permit = router.try_reserve(bytes).map_err(|rejected| {
        refuse(router, rejected, bytes);
        anyhow!(
            "datagram send refused: router {}",
            rejected.reason()
        )
    })?;
    let session_cancel = sends.cancel_handle();
    let task_cancel = session_cancel.clone();
    let body_cancel = association.clone().unwrap_or_else(|| task_cancel.clone());
    let sends = Arc::clone(sends);
    tokio::spawn(async move {
        // The reservations live exactly as long as the task does.
        let _held = (session_permit, router_permit);
        tokio::select! {
            biased;
            _ = wait_cancelled(&task_cancel, association.as_ref()) => {
                tracing::debug!(len = bytes, "datagram send cancelled with its session");
            }
            outcome = tokio::time::timeout(DATAGRAM_SEND_TIMEOUT, body(body_cancel)) => {
                match outcome {
                    Ok(true) => {}
                    Ok(false) => sends.note_dropped(),
                    Err(_) => {
                        sends.note_dropped();
                        tracing::warn!(
                            len = bytes,
                            timeout_ms = DATAGRAM_SEND_TIMEOUT.as_millis() as u64,
                            "datagram send exceeded its life budget; payload dropped"
                        );
                    }
                }
            }
        }
    });
    Ok(())
}

/// Counts and logs one refused send, because the overflow policy of is a counted
/// local drop and never an unbounded wait.
fn refuse(sends: &DatagramSends, rejected: DatagramSendRejected, bytes: usize) {
    if i2p_metrics::diag::is_enabled(i2p_metrics::DiagGroup::ClientProxy) {
        i2p_metrics::METRICS.datagram_send_rejected.inc();
    }
    tracing::warn!(
        len = bytes,
        reason = rejected.reason(),
        in_flight = sends.in_flight(),
        queued_bytes = sends.queued_bytes(),
        "datagram send refused, the send budget is exhausted"
    );
}

/// Resolves when the session budget or the caller's association ends,
/// whichever comes first.
async fn wait_cancelled(session: &SendCancel, association: Option<&SendCancel>) {
    match association {
        Some(association) => {
            tokio::select! {
                biased;
                _ = session.cancelled() => {}
                _ = association.cancelled() => {}
            }
        }
        None => session.cancelled().await,
    }
}

#[cfg(test)]
mod tests;
