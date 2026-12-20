//! The router-side I2CP backend owns the router's half of hosted sessions: it
//! allocates a destination for each session, enters that destination in the
//! dynamic registry, where inbound routing, LS2 publication and the session
//! timers all find it, and carries outbound `SendMessage` payloads toward their
//! destination.
//!
//! Registration is the whole of what a session requires, because the shared
//! services simply iterate the registry; the `sam_host` module follows the same
//! quiet arrangement.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Result};
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};

use i2p_client::activity::{ListenerActivity, ListenerSnapshot};
use i2p_client::i2cp::{
    DeliveryOutcome, I2cpBackend, I2cpCreatedSession, I2cpSessionSnapshot, I2cpSessionTable,
    SendRefusal, SendReport,
};
use i2p_core::destination::LocalDestination;
use i2p_core::identity::IdentityEx;
use i2p_netdb::NetDb;

use crate::context::RouterContext;
use crate::dest::{DestinationRegistry, HostedDestination, SharedDestination};
use crate::tunnel::TunnelManager;
use crate::tunnel_pool::{TunnelPoolConfig, TunnelPoolManager};

/// The I2CP session options this backend acts upon, named as the wire and
/// configuration conventions name them.
///
/// `i2cp.dontPublishLeaseSet` and `i2cp.leaseSetEncType` carry the `i2cp.` prefix,
/// while the tunnel parameters such as `inbound.length` and `outbound.length` do
/// not. The old code looked only for `dontPublishLeaseSet` without the prefix, so
/// every real client's request was ignored and a hidden destination's lease set was
/// published.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SessionOptions {
    /// Whether the session's lease set is published to the NetDB; the
    /// protocol's default is yes.
    pub(crate) publish_leaseset: bool,
    pub(crate) inbound_length: Option<usize>,
    pub(crate) outbound_length: Option<usize>,
    pub(crate) inbound_count: Option<usize>,
    pub(crate) outbound_count: Option<usize>,
    pub(crate) inbound_length_variance: Option<usize>,
    pub(crate) outbound_length_variance: Option<usize>,
    pub(crate) inbound_backup_quantity: Option<usize>,
    pub(crate) outbound_backup_quantity: Option<usize>,
    pub(crate) reduce_on_idle: Option<bool>,
    pub(crate) reduce_idle_time_ms: Option<u64>,
    pub(crate) reduce_quantity: Option<usize>,
    pub(crate) bandwidth_request: Option<i2p_i2np::tunnel_build::TunnelBandwidthRequest>,
}

/// The longest tunnel I2P permits, the ceiling of the `i2cp.length` parameter,
/// clamped at 7 hops.
const MAX_SESSION_TUNNEL_LENGTH: usize = 7;
/// The greatest number of tunnels per direction a session may request.
const MAX_SESSION_TUNNEL_QUANTITY: usize = 8;
/// The largest positive hop-count variance accepted from `*.lengthVariance`.
const MAX_SESSION_LENGTH_VARIANCE: usize = 3;
/// The largest number of warm backup tunnels per direction allowed by
/// `*.backupQuantity`.
const MAX_SESSION_BACKUP_QUANTITY: usize = 4;
/// The millisecond bounds between which `i2cp.reduceIdleTime` is clamped, from
/// 1 min to 1 hr.
const MIN_REDUCE_IDLE_TIME_MS: u64 = 60_000;
const MAX_REDUCE_IDLE_TIME_MS: u64 = 3_600_000;

impl SessionOptions {
    pub(crate) fn from_mapping(options: &HashMap<String, String>) -> Self {
        let get = |name: &str| options.get(name).map(|v| v.trim());
        // The prefix-less key survives only as a fallback alias for older
        // clients.
        let dont_publish = get("i2cp.dontPublishLeaseSet")
            .or_else(|| get("dontPublishLeaseSet"))
            .map(|v| v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        let parse_bool = |primary: &str, alias: &str| -> Option<bool> {
            let v = get(primary).or_else(|| get(alias))?;
            if v.eq_ignore_ascii_case("true") {
                Some(true)
            } else if v.eq_ignore_ascii_case("false") {
                Some(false)
            } else {
                None
            }
        };
        let number = |name: &str, max: usize| -> Option<usize> {
            get(name)
                .and_then(|v| v.parse::<usize>().ok())
                .map(|v| v.min(max))
        };
        // A 0-hop tunnel or a 0-tunnel pool cannot carry traffic, so both length
        // and quantity are clamped to at least 1.
        let length = |name: &str| number(name, MAX_SESSION_TUNNEL_LENGTH).map(|v| v.max(1));
        let quantity = |name: &str| number(name, MAX_SESSION_TUNNEL_QUANTITY).map(|v| v.max(1));
        let variance = |name: &str| {
            get(name)
                .and_then(|v| v.parse::<isize>().ok())
                .map(|v| v.max(0) as usize)
                .map(|v| v.min(MAX_SESSION_LENGTH_VARIANCE))
        };
        let backup = |name: &str| number(name, MAX_SESSION_BACKUP_QUANTITY);
        let reduce_on_idle = parse_bool("i2cp.reduceOnIdle", "reduceOnIdle");
        let reduce_idle_time_ms = get("i2cp.reduceIdleTime")
            .or_else(|| get("reduceIdleTime"))
            .and_then(|v| v.parse::<u64>().ok())
            .map(|v| v.clamp(MIN_REDUCE_IDLE_TIME_MS, MAX_REDUCE_IDLE_TIME_MS));
        let reduce_quantity = get("i2cp.reduceQuantity")
            .or_else(|| get("reduceQuantity"))
            .and_then(|v| v.parse::<usize>().ok())
            .map(|v| v.clamp(1, MAX_SESSION_TUNNEL_QUANTITY));
        let pos_u32 = |name: &str| -> Option<u32> {
            get(name)
                .and_then(|v| v.parse::<u32>().ok())
                .filter(|&v| v > 0)
        };
        let bw_candidate = i2p_i2np::tunnel_build::TunnelBandwidthRequest {
            min_kbps: pos_u32("i2cp.tunnel.bw.min"),
            req_kbps: pos_u32("i2cp.tunnel.bw.req"),
            limit_kbps: pos_u32("i2cp.tunnel.bw.limit"),
        };
        let bandwidth_request =
            (!bw_candidate.is_empty() && bw_candidate.validate(true).is_ok()).then_some(bw_candidate);
        Self {
            publish_leaseset: !dont_publish,
            inbound_length: length("inbound.length"),
            outbound_length: length("outbound.length"),
            inbound_count: quantity("inbound.quantity"),
            outbound_count: quantity("outbound.quantity"),
            inbound_length_variance: variance("inbound.lengthVariance"),
            outbound_length_variance: variance("outbound.lengthVariance"),
            inbound_backup_quantity: backup("inbound.backupQuantity"),
            outbound_backup_quantity: backup("outbound.backupQuantity"),
            reduce_on_idle,
            reduce_idle_time_ms,
            reduce_quantity,
            bandwidth_request,
        }
    }

    /// Returns the client's tunnel geometry laid over the router's client
    /// defaults, leaving each field untouched when the session did not name it.
    pub(crate) fn pool_config(&self, mut cfg: TunnelPoolConfig) -> TunnelPoolConfig {
        if let Some(v) = self.inbound_length {
            cfg.inbound_length = Some(v);
        }
        if let Some(v) = self.outbound_length {
            cfg.outbound_length = Some(v);
        }
        if let Some(v) = self.inbound_count {
            cfg.inbound_count = Some(v);
        }
        if let Some(v) = self.outbound_count {
            cfg.outbound_count = Some(v);
        }
        if let Some(v) = self.inbound_length_variance {
            cfg.inbound_length_variance = v;
        }
        if let Some(v) = self.outbound_length_variance {
            cfg.outbound_length_variance = v;
        }
        if let Some(v) = self.inbound_backup_quantity {
            cfg.inbound_backup_quantity = v;
        }
        if let Some(v) = self.outbound_backup_quantity {
            cfg.outbound_backup_quantity = v;
        }
        if let Some(v) = self.reduce_on_idle {
            cfg.reduce_on_idle = Some(v);
        }
        if let Some(v) = self.reduce_idle_time_ms {
            cfg.reduce_idle_time_ms = Some(v);
        }
        if let Some(v) = self.reduce_quantity {
            cfg.reduce_quantity = Some(v);
        }
        if let Some(v) = self.bandwidth_request {
            cfg.bandwidth_request = Some(v);
        }
        cfg
    }
}

/// The I2CP backend handle, bundling the router's routing state with the
/// dynamic destination registry.
#[derive(Clone)]
pub struct I2cpHost {
    registry: DestinationRegistry,
    ctx: RouterContext,
    netdb: NetDb,
    tunnels: TunnelManager,
    /// Destination tunnel pools. A session's `inbound.*` and `outbound.*`
    /// options shape the pool through which its destination routes.
    pools: TunnelPoolManager,
    /// Per-session send admission and cancellation keyed by destination hash;
    /// `destroy_session` fires the cancellation.
    sessions: Arc<std::sync::Mutex<HashMap<[u8; 32], Arc<SessionSends>>>>,
    /// The live I2CP sessions. The bridge owns the protocol conversation, while
    /// this backend keeps the same handle so that the console can list sessions
    /// through an object outliving the bridge's accept loop.
    session_table: I2cpSessionTable,
    /// A live record of the open I2CP client connections.
    listener: ListenerActivity,
}

impl I2cpHost {
    pub fn new(
        registry: DestinationRegistry,
        ctx: RouterContext,
        netdb: NetDb,
        tunnels: TunnelManager,
        pools: TunnelPoolManager,
        session_table: I2cpSessionTable,
        listener: ListenerActivity,
    ) -> Self {
        Self {
            registry,
            ctx,
            netdb,
            tunnels,
            pools,
            sessions: Arc::default(),
            session_table,
            listener,
        }
    }

    /// Returns the sessions currently attached to the I2CP bridge, sorted by
    /// id.
    pub async fn client_sessions(&self) -> Vec<I2cpSessionSnapshot> {
        self.session_table.snapshot().await
    }

    /// Returns the I2CP client connections: how many are active now, and how
    /// many have been accepted and dropped at the limit since start.
    pub fn connections(&self) -> ListenerSnapshot {
        self.listener.snapshot()
    }

    /// Registers the send admission of a new session and cancels the send
    /// control of any session it replaces.
    fn register_session(&self, hash: [u8; 32]) -> Arc<SessionSends> {
        let session = SessionSends::new();
        if let Ok(mut m) = self.sessions.lock() {
            if let Some(previous) = m.insert(hash, session.clone()) {
                previous.cancel();
            }
        }
        session
    }

    fn session_sends(&self, hash: &[u8; 32]) -> Option<Arc<SessionSends>> {
        self.sessions.lock().ok().and_then(|m| m.get(hash).cloned())
    }
}

// Send admission and retries, the patient accounting that keeps one slow client
// from exhausting the router.

/// The number of concurrent `SendMessage` tasks one I2CP session may keep in
/// flight.
///
/// Every send used to `spawn` without restraint, so a client that wrote faster
/// than the tunnels drained accumulated one task, one clove buffer and one
/// tunnel round trip for every payload, with nothing to stop it.
pub const I2CP_MAX_CONCURRENT_SENDS: usize = 8;

/// The payload bytes one session may keep queued in those tasks.
pub const I2CP_MAX_SEND_BYTES: usize = 1024 * 1024;

/// The attempts allowed per message and the pause between them, preserving the
/// original schedule.
const SEND_MAX_ATTEMPTS: u32 = 25;
const SEND_RETRY_DELAY: Duration = Duration::from_secs(3);

/// Per-session send admission: a task slot, a byte budget and the cancellation
/// that `destroy_session` fires.
struct SessionSends {
    slots: Arc<Semaphore>,
    bytes: Arc<Semaphore>,
    cancel: watch::Sender<bool>,
}

/// The reason a send was refused before it ever reached a task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SendRejected {
    /// Every task slot, or the whole byte budget, is in use.
    Busy,
    /// The payload alone is larger than a session's whole budget, so waiting
    /// for permits could never help.
    Oversized,
}

impl SendRejected {
    fn reason(self) -> &'static str {
        match self {
            Self::Busy => "busy",
            Self::Oversized => "oversized",
        }
    }
}

impl SessionSends {
    fn new() -> Arc<Self> {
        let (cancel, _) = watch::channel(false);
        Arc::new(Self {
            slots: Arc::new(Semaphore::new(I2CP_MAX_CONCURRENT_SENDS)),
            bytes: Arc::new(Semaphore::new(I2CP_MAX_SEND_BYTES)),
            cancel,
        })
    }

    /// Admits one send or refuses it immediately, because `send_message` is
    /// synchronous and must never wait for room.
    fn try_reserve(self: &Arc<Self>, bytes: usize) -> Result<SendPermit, SendRejected> {
        // The check below keeps `bytes` within the semaphore's capacity, so the
        // cast to `u32` is exact.
        if bytes > I2CP_MAX_SEND_BYTES {
            return Err(SendRejected::Oversized);
        }
        let slot = Arc::clone(&self.slots)
            .try_acquire_owned()
            .map_err(|_| SendRejected::Busy)?;
        let budget = Arc::clone(&self.bytes)
            .try_acquire_many_owned(bytes as u32)
            .map_err(|_| SendRejected::Busy)?;
        Ok(SendPermit {
            _slot: slot,
            _bytes: budget,
            cancel: self.cancel.subscribe(),
        })
    }

    fn in_flight(&self) -> usize {
        I2CP_MAX_CONCURRENT_SENDS - self.slots.available_permits()
    }

    fn queued_bytes(&self) -> usize {
        I2CP_MAX_SEND_BYTES - self.bytes.available_permits()
    }

    /// Stops every admitted send: a pending retry returns at once and an
    /// in-flight attempt is dropped.
    fn cancel(&self) {
        self.cancel.send_replace(true);
    }
}

/// One admitted send, whose task slot and payload bytes stay reserved until it
/// finishes while the receiver carries the session's cancellation.
#[derive(Debug)]
struct SendPermit {
    _slot: OwnedSemaphorePermit,
    _bytes: OwnedSemaphorePermit,
    cancel: watch::Receiver<bool>,
}

impl SendPermit {
    /// Runs one attempt unless the session is already cancelled or becomes so
    /// while the attempt is pending.
    async fn attempt<F: std::future::Future>(&self, fut: F) -> Option<F::Output> {
        let mut cancel = self.cancel.clone();
        if *cancel.borrow() {
            return None;
        }
        tokio::select! {
            biased;
            _ = cancel.changed() => None,
            out = fut => Some(out),
        }
    }

    /// Pauses between attempts, returning `false` when the session was
    /// cancelled during the pause.
    async fn pause(&self, delay: Duration) -> bool {
        self.attempt(tokio::time::sleep(delay)).await.is_some()
    }
}

/// The retry policy for one `SendMessage`.
#[derive(Debug, Clone, Copy)]
struct SendPolicy {
    attempts: u32,
    delay: Duration,
    budget: Duration,
}

impl SendPolicy {
    /// The production schedule: 25 attempts three seconds apart, stopped at the
    /// original clove deadline, so that a message which cannot be delivered within
    /// its lifetime is dropped rather than handed to the network with a deadline
    /// its sender has already missed.
    fn i2cp() -> Self {
        Self {
            attempts: SEND_MAX_ATTEMPTS,
            delay: SEND_RETRY_DELAY,
            budget: Duration::from_secs(i2p_client::destination::CLOVE_EXPIRATION_SECS as u64),
        }
    }
}

/// The way a send ended, whether in success, cancellation, expiry or
/// exhaustion.
#[derive(Debug)]
enum SendOutcome {
    Sent {
        attempts: u32,
    },
    Cancelled {
        attempts: u32,
    },
    /// The original clove deadline passed before the attempts ran out.
    Expired {
        attempts: u32,
        error: anyhow::Error,
    },
    /// The attempt limit was reached before the clove deadline.
    Exhausted {
        attempts: u32,
        error: anyhow::Error,
    },
}

/// Retries one message under `permit`.
///
/// The clove is rebuilt from `now` for **every** attempt, because the deadline
/// is stamped when the clove is created, and a block built once before the loop
/// would carry an expiration up to `24 x 3 s` in the past by the time a late
/// attempt finally left the router. For the same reason `budget` bounds the
/// whole loop by the original `CLOVE_EXPIRATION_SECS`.
async fn send_with_retries<B, S, F>(
    permit: &SendPermit,
    policy: SendPolicy,
    mut now: impl FnMut() -> u64,
    mut build: B,
    mut send: S,
) -> SendOutcome
where
    B: FnMut(u64) -> i2p_crypto::ratchet_payload::PayloadBlock,
    S: FnMut(i2p_crypto::ratchet_payload::PayloadBlock) -> F,
    F: std::future::Future<Output = Result<()>>,
{
    let started = std::time::Instant::now();
    let mut attempts = 0u32;
    let mut last_error: Option<anyhow::Error> = None;
    loop {
        if started.elapsed() >= policy.budget {
            return SendOutcome::Expired {
                attempts,
                error: last_error.unwrap_or_else(|| anyhow!("no attempt completed")),
            };
        }
        if attempts >= policy.attempts {
            return SendOutcome::Exhausted {
                attempts,
                error: last_error.unwrap_or_else(|| anyhow!("no attempt completed")),
            };
        }
        attempts += 1;
        let block = build(now());
        match permit.attempt(send(block)).await {
            None => return SendOutcome::Cancelled { attempts },
            Some(Ok(())) => return SendOutcome::Sent { attempts },
            Some(Err(e)) => {
                tracing::debug!(attempt = attempts, error = %e, "I2CP: send attempt failed");
                last_error = Some(e);
            }
        }
        let left = policy.budget.saturating_sub(started.elapsed());
        if !permit.pause(policy.delay.min(left)).await {
            return SendOutcome::Cancelled { attempts };
        }
    }
}

/// Bridges one hosted destination's inbox into its I2CP session socket.
///
/// This is an internal stage behind the shared dispatcher, not the shared inbox:
/// `app_rx` and `app_rx_wait` belong to the dispatcher's own queue, which already
/// counted the message when it arrived, and accounting it again here made one
/// message take two slots and recorded its wait twice. When the session socket is
/// gone, the messages still queued behind the failure are drained instead of dying
/// with the channel.
async fn forward_app_inbox(
    mut app_rx: tokio::sync::mpsc::Receiver<crate::dest::DestinationAppMessage>,
    tx: tokio::sync::mpsc::Sender<(Option<[u8; 32]>, Vec<u8>)>,
) {
    loop {
        let m = match app_rx.recv().await {
            Some(m) => m,
            None => return,
        };
        // The session queue is bounded, so a client that stops reading its I2CP
        // socket drops messages here instead of letting memory grow.
        match tx.try_send((m.peer_dest, m.payload)) {
            Ok(()) => continue,
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                tracing::debug!("I2CP: session inbound queue full; message dropped");
                continue;
            }
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {}
        }
        // Closing first matters: from here on the dispatcher's `try_send` fails
        // with `Closed`, so nothing new can slip into the queue between the
        // drain and this task ending.
        app_rx.close();
        let mut drained = 0usize;
        while app_rx.try_recv().is_ok() {
            drained += 1;
        }
        tracing::debug!(drained, "I2CP: session socket gone; inbound backlog drained");
        return;
    }
}

/// Applies an uploaded lease set to the session's existing context when the client
/// kept its X25519 key, the in-place path.
///
/// Returns `false` when the context still holds the placeholder key of
/// [`I2cpHost::create_session`] or when the client truly rotated its key; the
/// caller then rebuilds the context, which is the only case in which doing so
/// is right.
fn adopt_client_leaseset(
    ctx: &mut i2p_client::destination::DestinationContext,
    client_key: &[u8; 32],
    ls2: &[u8],
    now: u64,
) -> bool {
    if !ctx.is_external() || ctx.local_encryption_public() != *client_key {
        return false;
    }
    // The client-signed set is adopted, so the context keeps routing with the
    // client's keys and its published set, exactly as the protocol expects once
    // a lease set is created. Ratchet sessions, the remote-lease cache, lease
    // pins and backoff all stay exactly as they were.
    ctx.adopt_external_leaseset(ls2.to_vec());
    // The adoption time is refreshed so that the maintenance loop's rotation
    // gate does not immediately ask for another set.
    ctx.mark_external_published(now);
    true
}

/// Builds a fresh context for the session's destination and swaps it into the
/// registry under the same hash, used only for the first `CreateLeaseSet2` and for
/// a real X25519 key change.
fn rebuild_client_context(
    registry: &DestinationRegistry,
    hash: [u8; 32],
    entry: &HostedDestination,
    local: LocalDestination,
    ls2: &[u8],
    now: u64,
) -> SharedDestination {
    let mut new_ctx = i2p_client::destination::DestinationContext::new_external(local);
    new_ctx.adopt_external_leaseset(ls2.to_vec());
    new_ctx.mark_external_published(now);
    let dcx = Arc::new(tokio::sync::Mutex::new(new_ctx));
    // The session's app channel and outbound writer are carried over into the
    // new entry.
    registry.add(
        hash,
        HostedDestination {
            name: entry.name.clone(),
            ctx: dcx.clone(),
            streaming: entry.streaming.clone(),
            app: entry.app.clone(),
            datagram: entry.datagram.clone(),
            i2cp_out: entry.i2cp_out.clone(),
            publish_leaseset: entry.publish_leaseset,
        },
    );
    dcx
}

/// One client lease-set publication, which adopts the set locally and sends it
/// on to the floodfills; since the router holds no signing key for a
/// client-hosted identity, the set goes out exactly as it was uploaded.
struct ClientLeaseSetPublication {
    ctx: RouterContext,
    netdb: NetDb,
    tunnels: TunnelManager,
    registry: DestinationRegistry,
    hash: [u8; 32],
    store_type: u8,
    bytes: Vec<u8>,
    dcx: SharedDestination,
    publish_leaseset: bool,
}

impl ClientLeaseSetPublication {
    async fn run(self) {
        let Self {
            ctx,
            netdb,
            tunnels,
            registry,
            hash,
            store_type,
            bytes,
            dcx,
            publish_leaseset,
        } = self;
        match crate::dest::publish_external_lease_set(
            &ctx,
            &netdb,
            &tunnels,
            &hash,
            store_type,
            &bytes,
            publish_leaseset,
        )
        .await
        {
            Ok(true) => {
                if publish_leaseset
                    && store_type == i2p_i2np::msg::STORE_TYPE_STANDARD_LEASESET2
                    && !ctx.config().els2_enabled
                {
                    registry.notify_public_leaseset_updated();
                }
                tracing::info!("I2CP: client lease set published to floodfills")
            }
            Ok(false) if publish_leaseset => {
                // No pool tunnel exists yet, so a fresh set is requested on the
                // next maintenance tick rather than waiting out the rotation
                // policy.
                crate::dest::retry_publication_later(&dcx).await;
                tracing::debug!(
                    "I2CP: client lease set publication deferred"
                );
            }
            Ok(false) => tracing::debug!(
                "I2CP: client lease set refreshed locally (publication disabled)"
            ),
            Err(e) => tracing::warn!(error = %e, "I2CP: client lease set publication failed"),
        }
    }
}

impl I2cpBackend for I2cpHost {
    fn create_session(
        &self,
        identity: &i2p_core::identity::IdentityEx,
        options: &std::collections::HashMap<String, String>,
        out: tokio::sync::mpsc::Sender<i2p_client::i2cp::ServerToClient>,
    ) -> Result<I2cpCreatedSession> {
        // Client-identity hosting means the router hosts the CLIENT's address.
        // The encryption secret is only a placeholder, replaced when the client
        // uploads its real key in `CreateLeaseSet2`, at which point the
        // identity from `CreateSession` is kept and the uploaded key is applied
        // to it.
        let secret = x25519_dalek::StaticSecret::random();
        let local = LocalDestination::from_identity_external(identity.clone(), secret);
        let hash = *identity.ident_hash();
        // The bounded outbound admission for this session is registered here.
        self.register_session(hash);
        // The registry inbox carries `DestinationAppMessage` values while the
        // I2CP session consumes `(peer, payload)` pairs, so a small adapter
        // task bridges the two.
        let (app_tx, app_rx) = tokio::sync::mpsc::channel::<crate::dest::DestinationAppMessage>(
            crate::dest::APP_INBOX_DEPTH,
        );
        let (tx, rx) = tokio::sync::mpsc::channel(i2p_client::i2cp::I2CP_SESSION_QUEUE_DEPTH);
        tokio::spawn(forward_app_inbox(app_rx, tx));
        let dcx = Arc::new(tokio::sync::Mutex::new(
            i2p_client::destination::DestinationContext::new_external(local),
        ));
        // The other *public* hosted destinations are snapshotted before this
        // one is registered, so that the new context can be seeded with their
        // plain lease sets without leaking non-publishing or ELS2 identities.
        let others: Vec<crate::dest::SharedDestination> = if self.ctx.config().els2_enabled {
            Vec::new()
        } else {
            self.registry.public_contexts()
        };
        let out_pub = out.clone();
        let options_seen = SessionOptions::from_mapping(options);
        let publish_leaseset = options_seen.publish_leaseset;
        // The tunnel geometry comes from the session's `inbound.length`,
        // `outbound.length`, `inbound.quantity` and `outbound.quantity`
        // options. Since the pool manager registers pools for new destinations
        // on its own schedule with the router defaults, the session pushes its
        // own settings as soon as the pool exists.
        let pool_cfg =
            options_seen.pool_config(TunnelPoolConfig::client_from(self.ctx.config().as_ref()));
        {
            let pools = self.pools.clone();
            tokio::spawn(async move {
                let pool = pools.ensure_destination_pool(hash, pool_cfg.clone()).await;
                pool.set_config(pool_cfg).await;
                pool.set_standby_capable(!publish_leaseset);
            });
        }
        self.registry.add(
            hash,
            HostedDestination {
                name: None,
                ctx: dcx.clone(),
                streaming: None,
                app: Some(app_tx),
                datagram: None,
                i2cp_out: Some(out),
                publish_leaseset,
            },
        );
        {
            let seed_dcx = dcx.clone();
            tokio::spawn(async move {
                let now = crate::dest::now_secs();
                for other in others {
                    let ls = { other.lock().await.published_lease_set().map(|v| v.to_vec()) };
                    if let Some(bytes) = ls {
                        let mut d = seed_dcx.lock().await;
                        let _ = d.update_remote_leaseset(&bytes, now);
                    }
                }
            });
        }
        // The client is asked for a lease set as soon as the inbound pool has
        // tunnels, which is usually still empty this early, in which case the
        // periodic tick retries in the manner of a readiness timer.
        {
            let ctx = self.ctx.clone();
            let netdb = self.netdb.clone();
            let tunnels = self.tunnels.clone();
            let pub_dcx = dcx.clone();
            let pool = hash;
            tokio::spawn(async move {
                if let Err(e) = crate::dest::update_and_publish_leases(
                    &ctx,
                    &netdb,
                    &tunnels,
                    &pub_dcx,
                    &pool,
                    Some(&out_pub),
                    publish_leaseset,
                )
                .await
                {
                    tracing::warn!(error = %e, "I2CP: initial lease-set request failed");
                }
            });
        }
        tracing::info!(
            options = options.len(),
            "I2CP: client identity registered with the router (keys pending CreateLeaseSet2)"
        );
        Ok(I2cpCreatedSession {
            destination: identity.clone(),
            inbound: rx,
        })
    }

    fn host_lease_set(
        &self,
        identity: &i2p_core::identity::IdentityEx,
        store_type: u8,
        ls2: &[u8],
        keys: &[(u16, Vec<u8>)],
    ) -> Result<()> {
        let hash = *identity.ident_hash();
        let Some(entry) = self.registry.get(&hash) else {
            return Err(anyhow!("I2CP: no hosted destination for the lease set"));
        };
        // A Meta LS2 (`CreateLeaseSet2` store type 7) carries no key container,
        // so the current client-applied encryption key is kept and the
        // delegation set is adopted and republished under the session hash with
        // store type 7.
        if store_type == i2p_core::ls2::NETDB_STORE_TYPE_META_LEASESET2 {
            // Adoption must not swap the context, since the keys are kept, and
            // the backend API is synchronous, so adoption and republication are
            // carried out in a spawned task.
            let dcx = entry.ctx.clone();
            let bytes = ls2.to_vec();
            let publish_leaseset = entry.publish_leaseset;
            let router_ctx = self.ctx.clone();
            let netdb = self.netdb.clone();
            let tunnels = self.tunnels.clone();
            let registry = self.registry.clone();
            tokio::spawn(async move {
                {
                    let mut d = dcx.lock().await;
                    d.adopt_external_leaseset(bytes.clone());
                    d.mark_external_published(crate::dest::now_secs());
                }
                ClientLeaseSetPublication {
                    ctx: router_ctx,
                    netdb,
                    tunnels,
                    registry,
                    hash,
                    store_type,
                    bytes,
                    dcx,
                    publish_leaseset,
                }
                .run()
                .await;
            });
            tracing::info!(
                "I2CP: client META lease set adopted (keys kept)"
            );
            return Ok(());
        }
        // Pure ECIES-X25519, key type 4, is preferred when it appears in a
        // multi-key container such as `5,4,0` or `4,0`, with key types 5
        // through 7 serving as the fallback.
        let Some(secret_bytes) = keys
            .iter()
            .find(|(key_type, key)| *key_type == 4 && key.len() == 32)
            .or_else(|| {
                keys.iter()
                    .find(|(key_type, key)| (5..=7).contains(key_type) && key.len() == 32)
            })
            .and_then(|(_, key)| <[u8; 32]>::try_from(key.as_slice()).ok())
        else {
            return Err(anyhow!("I2CP: no ECIES-X25519 key in the container"));
        };
        let secret = x25519_dalek::StaticSecret::from(secret_bytes);
        let local = LocalDestination::from_identity_external(identity.clone(), secret);
        let client_key = local.encryption_public();
        let bytes = ls2.to_vec();
        let now = crate::dest::now_secs();
        // A client re-uploads its lease set on every lease rotation with the
        // **same** X25519 key. Rebuilding the context each time discarded every
        // live ratchet session, the remote-lease cache, the lease pins and the
        // backoff of this destination, so every peer's traffic became undecryptable
        // until a new session handshake, once per rotation. The set is therefore
        // adopted in place when the key did not change, and the context is rebuilt
        // only on the first install or a real key change.
        let in_place = match entry.ctx.try_lock() {
            Ok(mut ctx) => {
                let adopted = adopt_client_leaseset(&mut ctx, &client_key, &bytes, now);
                drop(ctx);
                Some(adopted)
            }
            Err(_) => None,
        };
        let dcx = match in_place {
            Some(true) => {
                tracing::info!(
                    "I2CP: lease set rotated with the same keys, context kept"
                );
                entry.ctx.clone()
            }
            Some(false) => {
                tracing::info!(
                    "I2CP: client keys applied and lease set adopted"
                );
                rebuild_client_context(&self.registry, hash, &entry, local, &bytes, now)
            }
            None => {
                // The destination tick may hold the context for a moment, and the
                // in-place decision needs the lock; swapping a live context merely
                // because the lock was busy is exactly the loss guards against, so
                // the decision is made in a task instead.
                let registry = self.registry.clone();
                let router_ctx = self.ctx.clone();
                let netdb = self.netdb.clone();
                let tunnels = self.tunnels.clone();
                tokio::spawn(async move {
                    let mut ctx = entry.ctx.lock().await;
                    let same = adopt_client_leaseset(&mut ctx, &client_key, &bytes, now);
                    drop(ctx);
                    let dcx = if same {
                        entry.ctx.clone()
                    } else {
                        rebuild_client_context(&registry, hash, &entry, local, &bytes, now)
                    };
                    ClientLeaseSetPublication {
                        ctx: router_ctx,
                        netdb,
                        tunnels,
                        registry,
                        hash,
                        store_type,
                        bytes,
                        dcx,
                        publish_leaseset: entry.publish_leaseset,
                    }
                    .run()
                    .await;
                });
                return Ok(());
            }
        };
        // The pre-signed set is published to the closest floodfills exactly as
        // it stands, since the router cannot sign for this identity.
        tokio::spawn(
            ClientLeaseSetPublication {
                ctx: self.ctx.clone(),
                netdb: self.netdb.clone(),
                tunnels: self.tunnels.clone(),
                registry: self.registry.clone(),
                hash,
                store_type,
                bytes,
                dcx,
                publish_leaseset: entry.publish_leaseset,
            }
            .run(),
        );
        Ok(())
    }

    fn destroy_session(&self, hash: &[u8; 32]) {
        // The session's sends are stopped first: a retry that outlived the session
        // would keep holding the destination context and would forget the message
        // anyway, only 72 s later.
        if let Some(session) = self.sessions.lock().ok().and_then(|mut m| m.remove(hash)) {
            session.cancel();
        }
        if self.registry.remove(hash).is_some() {
            tracing::info!("I2CP: session destination removed");
        }
    }

    fn send_message(&self, hash: &[u8; 32], dest: &[u8; 32], payload: Vec<u8>) -> SendReport {
        self.send_message_with_flags(hash, dest, payload, 0)
    }

    fn send_message_with_flags(
        &self,
        hash: &[u8; 32],
        dest: &[u8; 32],
        payload: Vec<u8>,
        flags: u16,
    ) -> SendReport {
        let switch_outbound = (flags & i2p_client::i2cp::I2CP_FLAG_SWITCH_OUTBOUND_TUNNEL) != 0;
        let Some(entry) = self.registry.get(hash) else {
            tracing::warn!("I2CP: send from unknown session destination");
            return SendReport::refused(SendRefusal::Unavailable);
        };
        let Some(session) = self.session_sends(hash) else {
            tracing::warn!("I2CP: send from a session with no admission control");
            return SendReport::refused(SendRefusal::Unavailable);
        };
        // I2CP session destinations use the plain framing, `[size:4][payload]`
        // with no gzip, as the protocol defines it.
        let framed = payload.len() + 4;
        if framed > i2p_i2np::msg::I2NP_MAX_MESSAGE_SIZE - 9 {
            tracing::warn!(
                len = framed,
                "I2CP: message exceeds I2NP max size, dropped"
            );
            // Nothing was sent and nothing can be, because the payload alone
            // exceeds the router's message budget; that is the refusal the client
            // is told.
            return SendReport::refused(SendRefusal::Overflow);
        }
        // Admission is bounded: the refusal happens before anything is spawned, so
        // a client that writes faster than the tunnels drain sees a counted
        // rejection instead of an unbounded pile of tasks.
        let permit = match session.try_reserve(payload.len()) {
            Ok(permit) => permit,
            Err(reject) => {
                if i2p_metrics::diag::is_enabled(i2p_metrics::DiagGroup::ClientProxy) {
                    i2p_metrics::METRICS.i2cp_send_rejected.inc();
                }
                tracing::warn!(
                    len = payload.len(),
                    reason = reject.reason(),
                    in_flight = session.in_flight(),
                    queued_bytes = session.queued_bytes(),
                    "I2CP: send rejected, the session's send budget is exhausted"
                );
                return SendReport::refused(SendRefusal::Overflow);
            }
        };
        let ctx = self.ctx.clone();
        let netdb = self.netdb.clone();
        let tunnels = self.tunnels.clone();
        let registry = self.registry.clone();
        let sender = entry.ctx.clone();
        let dest = *dest;
        let pool = *hash;
        let len = payload.len();
        // The final delivery outcome travels as a second `MessageStatus`, and every
        // early return below still sends one.
        let (outcome_tx, outcome_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let body = i2p_i2np::i2cp::wrap_i2cp_plain(&payload);
            // Proposal 171: when `SWITCH_OUTBOUND_TUNNEL` (bit 15) is set, a
            // different outbound tunnel is chosen uniformly at random before
            // the message is sent.
            if switch_outbound {
                crate::dest::switch_outbound_tunnel(&tunnels, &sender, &dest, &pool).await;
            }
            // Client-hosted sessions cannot send before the client uploads its
            // keys and lease set, because the context still holds a placeholder
            // secret and no published set. The protocol answers `NoLeaseSet`
            // until adoption; here the missing set is the session's own, which
            // is reported as `SEND_FAILURE_LOCAL_LEASESET`.
            {
                let dcx = sender.lock().await;
                if dcx.is_external() && dcx.published_lease_set().is_none() {
                    tracing::warn!(
                        "I2CP: send before client key upload (no lease set yet); dropped"
                    );
                    let _ = outcome_tx.send(DeliveryOutcome::LocalLeaseSet);
                    return;
                }
            }
            let outcome = send_with_retries(
                &permit,
                SendPolicy::i2cp(),
                crate::dest::now_secs,
                |now| crate::dest::data_message_block(&dest, &body, now),
                |block| {
                    let ctx = ctx.clone();
                    let netdb = netdb.clone();
                    let tunnels = tunnels.clone();
                    let registry = registry.clone();
                    let sender = sender.clone();
                    async move {
                        // When the target is hosted by this router, its lease
                        // set is refreshed from the registry before every
                        // attempt, since a zero-lease publication can be cached
                        // before the router's tunnels are established.
                        if let Some(target) = registry.get(&dest) {
                            let ls = {
                                target
                                    .ctx
                                    .lock()
                                    .await
                                    .published_lease_set()
                                    .map(|v| v.to_vec())
                            };
                            if let Some(bytes) = ls {
                                let mut own = sender.lock().await;
                                let _ =
                                    own.update_remote_leaseset(&bytes, crate::dest::now_secs());
                            }
                        }
                        crate::dest::send_blocks_to_destination(
                            &ctx,
                            &tunnels,
                            &netdb,
                            &sender,
                            &dest,
                            std::slice::from_ref(&block),
                            &pool,
                            &crate::dest::LookupPolicy::Blocking,
                        )
                        .await
                    }
                },
            )
            .await;
            let final_outcome = match outcome {
                SendOutcome::Sent { attempts } => {
                    // A single line marks each successfully sent chunk; information
                    // level had made an ordinary I2CP workload log twice per
                    // message.
                    tracing::debug!(dest = ?dest, len, attempts, "I2CP: message sent");
                    DeliveryOutcome::Success
                }
                SendOutcome::Cancelled { attempts } => {
                    tracing::debug!(
                        dest = ?dest,
                        len,
                        attempts,
                        "I2CP: send cancelled with its session"
                    );
                    DeliveryOutcome::Failure
                }
                SendOutcome::Expired { attempts, error } => {
                    tracing::warn!(
                        len,
                        attempts,
                        error = %error,
                        "I2CP: clove deadline reached before delivery, dropped"
                    );
                    DeliveryOutcome::Failure
                }
                SendOutcome::Exhausted { attempts, error } => {
                    tracing::warn!(
                        len,
                        attempts,
                        error = %error,
                        "I2CP: send failed after retries"
                    );
                    DeliveryOutcome::Failure
                }
            };
            let _ = outcome_tx.send(final_outcome);
        });
        // With the slot and the bytes reserved, the admission is `Accepted`, and
        // the task above reports how the message actually ended.
        SendReport::accepted(outcome_rx)
    }

    fn lease_set(&self, hash: &[u8; 32]) -> Option<Vec<u8>> {
        let entry = self.registry.get(hash)?;
        // The read is non-blocking because the session tick and flush tasks may
        // hold the context briefly; the client simply retries.
        let dcx = entry.ctx.try_lock().ok()?;
        dcx.published_lease_set().map(|b| b.to_vec())
    }

    fn resolve_destination(
        &self,
        target: &[u8; 32],
        requester: Option<&[u8; 32]>,
    ) -> Option<IdentityEx> {
        self.resolve_destination_with_options(target, requester)
            .map(|(identity, _)| identity)
    }

    fn resolve_destination_with_options(
        &self,
        target: &[u8; 32],
        requester: Option<&[u8; 32]>,
    ) -> Option<(IdentityEx, Vec<(String, String)>)> {
        // A destination hosted by this router resolves from the session's
        // published set, which carries both the identity and any LS2 options,
        // because a local set is consulted before the NetDB.
        let hosted = self.registry.get(target).and_then(|entry| {
            let dcx = entry.ctx.try_lock().ok()?;
            dcx.published_lease_set().map(|b| b.to_vec())
        });
        if let Some(bytes) = hosted.as_deref() {
            if let Ok(ls) = i2p_core::ls2::LeaseSet2::parse_and_verify(bytes) {
                let opts = ls.parsed_properties().unwrap_or_default();
                return Some((ls.destination, opts));
            }
        }
        // A set known to the NetDB answers from the store: LS2 carries options,
        // while LS1 yields an empty option list per Proposal 167.
        if let Some((store_type, bytes)) = self.netdb.try_get_leaseset(target) {
            if store_type == i2p_core::ls2::NETDB_STORE_TYPE_STANDARD_LEASESET2 {
                if let Ok(ls) = i2p_core::ls2::LeaseSet2::parse_and_verify(&bytes) {
                    let opts = ls.parsed_properties().unwrap_or_default();
                    return Some((ls.destination, opts));
                }
            } else if store_type == i2p_i2np::msg::STORE_TYPE_LEASESET {
                if let Ok(ls1) = i2p_core::lease_set1::LeaseSet1::parse_and_verify(&bytes) {
                    return Some((ls1.destination, Vec::new()));
                }
            }
        }
        // An unknown destination starts its lookup through the requesting
        // session's client pool, as decision 1 requires, and answers "not
        // found" at once, so that the client's retry finds the set once the
        // lookup completes.
        //
        // Without a session there is no client pool, and an exploratory lookup
        // on a client's behalf would leak the router's identity, again by
        // decision 1, so the answer is simply "not found".
        let pool = requester.copied()?;
        let ctx = self.ctx.clone();
        let netdb = self.netdb.clone();
        let tunnels = self.tunnels.clone();
        let target = *target;
        tokio::spawn(async move {
            let sent = crate::dest::advance_lease_set_lookup(
                &ctx,
                &tunnels,
                &netdb,
                &target,
                true,
                Some(&pool),
            )
            .await;
            if sent == 0 {
                tracing::debug!(
                    target = ?target,
                    "I2CP HostLookup: no floodfill available for the lookup"
                );
            }
        });
        None
    }
}

#[cfg(test)]
mod tests;
