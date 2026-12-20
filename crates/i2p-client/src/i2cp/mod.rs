//! I2CP, the I2P client protocol, as this crate implements it.
//!
//! I2CP is a binary protocol carried over TCP, allowing client applications to manage
//! I2P destinations, create and destroy sessions, send and receive messages, and manage
//! lease sets.
//!
//! ## Protocol Format
//!
//! Every I2CP message begins with a five-byte header:
//! - 4 bytes: message length (big-endian, excluding these 4 bytes)
//! - 1 byte: message type
//!
//! ## Message Types
//!
//! - 1: CreateSession
//! - 3: DestroySession
//! - 4: CreateLeaseSet
//! - 5: SendMessage
//! - 32: GetDate
//! - 33: SetDate
//! - 34: DestLookup
//! - 35: DestReply
//! - 36: SendMessageExpires
//! - 37: RequestVariableLeaseSet
//! - 38: HostLookup
//! - 39: HostReply
//! - 41: CreateLeaseSet2
//!
//! ## References
//!
//! - The I2P I2CP specification, which fixes the framing, message types and status
//!   codes described here.

use crate::activity::ListenerActivity;
use anyhow::{anyhow, Result};
use i2p_core::identity::IdentityEx;
use i2p_core::ls2::{
    LeaseSet2, MetaLeaseSet2, NETDB_STORE_TYPE_META_LEASESET2,
    NETDB_STORE_TYPE_STANDARD_LEASESET2,
};
use i2p_crypto::keys::PrivateKey;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::RwLock;
use tracing::{debug, error, info, warn};

// These constants give the protocol its byte, its timeouts and its bounds.

/// Opens every I2CP handshake with the protocol byte 0x2A.
pub const I2CP_PROTOCOL_BYTE: u8 = 0x2A;

/// The deadline for the protocol byte: a client that connects and never sends it
/// would otherwise pin the task and its file descriptor forever.
const I2CP_HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// The idle budget of a connection that has passed the handshake but has not yet
/// created a session. Once `CreateSession` succeeds, the connection owns a live
/// session and its traffic and is never timed out; before that, a silent socket
/// would hold a task and a descriptor forever.
const I2CP_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// The number of I2CP connections served at once, beyond which newly accepted
/// sockets are dropped (an unbounded `tokio::spawn` for every accepted socket would
/// exhaust the file descriptors).
const MAX_CONCURRENT_CONNECTIONS: usize = 64;

/// The default I2CP port is 7654.
pub const I2CP_DEFAULT_PORT: u16 = 7654;

/// The upper bound on an I2CP message size is 65535 bytes.
pub const I2CP_MAX_MESSAGE_SIZE: usize = 65535;

/// Proposal 171 defines bit 15 of the big-endian flags of `SendMessageExpiresMessage`:
/// it asks the router to choose a different outbound tunnel, uniformly at random, for
/// later messages to this destination, excluding both the tunnel currently in use and
/// the single most recently failed tunnel in the pool.
pub const I2CP_FLAG_SWITCH_OUTBOUND_TUNNEL: u16 = 0x8000;

// Proposal 167 defines these lookup types for `HostLookup` and these reply codes for
// `HostReply`.
pub const I2CP_HOST_LOOKUP_HASH: u8 = 0;
pub const I2CP_HOST_LOOKUP_HOST: u8 = 1;
pub const I2CP_HOST_LOOKUP_HASH_OPT: u8 = 2;
pub const I2CP_HOST_LOOKUP_HOST_OPT: u8 = 3;
pub const I2CP_HOST_LOOKUP_DEST_OPT: u8 = 4;

pub const I2CP_HOST_REPLY_SUCCESS: u8 = 0;
pub const I2CP_HOST_REPLY_FAILURE: u8 = 1;
pub const I2CP_HOST_REPLY_LEASESET_LOOKUP_FAILURE: u8 = 6;
pub const I2CP_HOST_REPLY_LOOKUP_TYPE_UNSUPPORTED: u8 = 7;

/// The depth of the bounded queues that carry messages between router and client
/// for each session. Both directions once used `unbounded_channel`, so a client
/// that stopped reading its socket made the router buffer `MessagePayload` and
/// `RequestVariableLeaseSet` messages without limit. A full queue now drops the
/// message instead: datagrams are unreliable by contract, and a dropped lease-set
/// request is issued again by the maintenance tick.
pub const I2CP_SESSION_QUEUE_DEPTH: usize = 512;

// The bridge understands the message type identifiers gathered in this section.

/// These identifiers name the I2CP message types, in the numbering fixed by the
/// protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum I2cpMessageType {
    CreateSession = 1,
    ReconfigureSession = 2,
    DestroySession = 3,
    CreateLeaseSet = 4,
    SendMessage = 5,
    GetBandwidthLimits = 8,
    SessionStatus = 20,
    MessageStatus = 22,
    BandwidthLimits = 23,
    MessagePayload = 31,
    GetDate = 32,
    SetDate = 33,
    DestLookup = 34,
    DestReply = 35,
    SendMessageExpires = 36,
    RequestVariableLeaseSet = 37,
    HostLookup = 38,
    HostReply = 39,
    CreateLeaseSet2 = 41,
}

impl I2cpMessageType {
    pub fn from_byte(b: u8) -> Option<Self> {
        match b {
            1 => Some(Self::CreateSession),
            2 => Some(Self::ReconfigureSession),
            3 => Some(Self::DestroySession),
            4 => Some(Self::CreateLeaseSet),
            5 => Some(Self::SendMessage),
            8 => Some(Self::GetBandwidthLimits),
            20 => Some(Self::SessionStatus),
            22 => Some(Self::MessageStatus),
            23 => Some(Self::BandwidthLimits),
            31 => Some(Self::MessagePayload),
            32 => Some(Self::GetDate),
            33 => Some(Self::SetDate),
            34 => Some(Self::DestLookup),
            35 => Some(Self::DestReply),
            36 => Some(Self::SendMessageExpires),
            37 => Some(Self::RequestVariableLeaseSet),
            38 => Some(Self::HostLookup),
            39 => Some(Self::HostReply),
            41 => Some(Self::CreateLeaseSet2),
            _ => None,
        }
    }
}

// These status codes are the ones the router reports in `SessionStatus`.

/// These are the status codes a router reports for an I2CP session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum I2cpSessionStatus {
    Created = 1,
    Updated = 2,
    Destroyed = 0,
    Invalid = 3,
    Refused = 4,
}

// This structure is the session the bridge keeps for each client destination.

/// An I2CP session is the bridge's record of one client's I2P destination and the state
/// that keeps it alive.
pub struct I2cpSession {
    /// Holds the session id the router assigned when the session was created.
    pub id: u32,
    /// Holds the identity of the local destination, once it is known.
    pub local_dest: Option<IdentityEx>,
    /// Holds the local destination's private key, when one has been supplied.
    pub local_private_key: Option<PrivateKey>,
    /// Holds the lease set uploaded by the client through `CreateLeaseSet2`, its
    /// signature already verified against the session destination.
    pub lease_set: Option<Vec<u8>>,
    /// Holds the encryption private keys carried by `CreateLeaseSet2`, each as
    /// `(key type, key bytes)` and each checked against the corresponding key section
    /// of the lease set.
    pub lease_set_keys: Vec<(u16, Vec<u8>)>,
    /// This is the outbound channel to the session's I2CP connection, on which
    /// router-to-client messages such as `RequestVariableLeaseSet` travel; it is
    /// bounded at [`I2CP_SESSION_QUEUE_DEPTH`], and senders use `try_send`.
    pub outbound: Option<tokio::sync::mpsc::Sender<ServerToClient>>,
    /// Records whether the destination is transient, generated on the client's behalf
    /// rather than supplied by it.
    pub is_transient: bool,
    /// Holds the session options the client sent in `CreateSession`.
    pub options: HashMap<String, String>,
    /// Records the time at which the session was created.
    pub created_at: u64,
    /// Records the time of the session's last protocol activity.
    pub last_activity: u64,
}

impl I2cpSession {
    pub fn new(id: u32) -> Self {
        Self {
            id,
            local_dest: None,
            local_private_key: None,
            lease_set: None,
            lease_set_keys: Vec::new(),
            outbound: None,
            is_transient: true,
            options: HashMap::new(),
            created_at: now_ms(),
            last_activity: now_ms(),
        }
    }
}

// These types let the router observe live sessions without interrupting the accept
// loop.

/// Gives a handle on the live I2CP sessions, cloned out of [`I2cpBridge`] so that
/// the router can list them while the accept loop still owns the bridge.
#[derive(Clone, Default)]
pub struct I2cpSessionTable {
    sessions: Arc<RwLock<HashMap<u32, I2cpSession>>>,
}

/// Describes one live session, as the router's `GET /api/bridges` endpoint reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I2cpSessionSnapshot {
    /// Holds the router-assigned session id, the `SessionId` returned by
    /// `CreateSession`.
    pub id: u32,
    /// Holds the public `.b32.i2p` address of the session destination, when one is
    /// known.
    pub address: Option<String>,
    /// Records whether the destination is ephemeral, with no key material supplied by
    /// the client.
    pub transient: bool,
    /// Records whether the client has signed and uploaded a lease set through
    /// `CreateLeaseSet2`.
    pub has_lease_set: bool,
    /// Counts the seconds since the session was created.
    pub age_secs: u64,
    /// Counts the seconds since the last protocol activity.
    pub idle_secs: u64,
}

impl I2cpSessionTable {
    /// Takes a snapshot of every live session, sorted by id so that the console table
    /// does not reshuffle between polls.
    pub async fn snapshot(&self) -> Vec<I2cpSessionSnapshot> {
        let now = now_ms();
        let sessions = self.sessions.read().await;
        let mut rows: Vec<I2cpSessionSnapshot> = sessions
            .values()
            .map(|s| I2cpSessionSnapshot {
                id: s.id,
                address: s
                    .local_dest
                    .as_ref()
                    .map(|d| crate::b32_address(d.ident_hash())),
                transient: s.is_transient,
                has_lease_set: s.lease_set.is_some(),
                age_secs: now.saturating_sub(s.created_at) / 1000,
                idle_secs: now.saturating_sub(s.last_activity) / 1000,
            })
            .collect();
        rows.sort_by_key(|r| r.id);
        rows
    }
}

/// Describes a session destination created by the router backend, with the channels
/// that connect it to the client.
pub struct I2cpCreatedSession {
    /// Holds the identity of the session's destination.
    pub destination: IdentityEx,
    /// Carries the inbound stream of `DataMessage` payloads for the session, each
    /// paired with its peer destination hash when one is present, bounded at
    /// [`I2CP_SESSION_QUEUE_DEPTH`].
    pub inbound: tokio::sync::mpsc::Receiver<(Option<[u8; 32]>, Vec<u8>)>,
}

/// Represents one classic `Lease` entry, forty-four bytes on the wire -- a 32-byte
/// gateway, a 4-byte tunnel ID and an 8-byte end date -- as carried in router-to-client
/// messages.
#[derive(Debug, Clone)]
pub struct ServerLease {
    /// Holds the router hash of the tunnel gateway.
    pub gateway: [u8; 32],
    /// Holds the tunnel ID by which the gateway knows the tunnel.
    pub tunnel_id: u32,
    /// Holds the lease's end date in milliseconds since the epoch, the unit in which
    /// `Lease` stores it.
    pub end_date_ms: u64,
}

/// Holds the router-to-client messages that fall outside the request and reply flow,
/// delivered on the session's outbound channel.
#[derive(Debug, Clone)]
pub enum ServerToClient {
    /// `RequestVariableLeaseSet` has type 37: the router has built inbound tunnels for
    /// the session and asks the client to sign and upload a lease set describing them;
    /// the reply is `CreateLeaseSet` or `CreateLeaseSet2`.
    RequestVariableLeaseSet { leases: Vec<ServerLease> },
}

/// Serializes a `RequestVariableLeaseSet` payload as
/// `[sessionID:2 BE][numLeases:1][lease*44]`, each lease filling forty-four bytes after
/// the big-endian session id and count.
pub fn build_request_variable_lease_set(sid: u16, leases: &[ServerLease]) -> Vec<u8> {
    let mut body = Vec::with_capacity(3 + 44 * leases.len());
    body.extend_from_slice(&sid.to_be_bytes());
    body.push(leases.len() as u8);
    for lease in leases {
        body.extend_from_slice(&lease.gateway);
        body.extend_from_slice(&lease.tunnel_id.to_be_bytes());
        body.extend_from_slice(&lease.end_date_ms.to_be_bytes());
    }
    body
}

/// What the router has done with one `SendMessage`, a decision known before
/// anything leaves the router. `ACCEPTED` once was reported whenever a backend
/// existed, even when the router had already refused the message for a full send
/// budget, so the client believed a message had been taken while it was being
/// dropped. Only [`Self::Accepted`], a reservation of a task slot and the payload's
/// bytes, may now be reported as `ACCEPTED`; a delivery that fails after hand-off
/// is a network outcome and never a local refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendAdmission {
    /// The message is admitted when a task slot and the payload's bytes have been
    /// reserved for this session, so it will be attempted.
    Accepted,
    /// The message is refused locally before any byte has left the router.
    Refused(SendRefusal),
}

/// Gives the reason the router refused a `SendMessage` locally.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendRefusal {
    /// The session's send budget is exhausted, or the message alone is larger than the
    /// router can ever send from it; reported as `SEND_FAILURE_OVERFLOW` (13).
    Overflow,
    /// The router has no session from which to send, whether the destination is unknown
    /// or the session was destroyed; reported as `NO_LOCAL_TUNNELS` (16).
    Unavailable,
}

/// The final outcome of a message the router accepted, reported to the client as a
/// second `MessageStatus`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryOutcome {
    /// This outcome is reported with the `STATUS_SEND_GUARANTEED_SUCCESS` code, 4.
    Success,
    /// This outcome is reported with the `STATUS_SEND_GUARANTEED_FAILURE` code, 5.
    Failure,
    /// This outcome is reported with `STATUS_SEND_FAILURE_LOCAL_LEASESET` (15) when the
    /// session's own lease set is missing, because the client has not yet uploaded its
    /// keys or its lease set.
    LocalLeaseSet,
    /// This outcome is reported with the `STATUS_SEND_FAILURE_NO_TUNNELS` code, 16.
    NoTunnels,
    /// This outcome is reported with `STATUS_SEND_FAILURE_NO_LEASESET` (21) when the
    /// peer's lease set never resolved.
    NoLeaseSet,
}

impl DeliveryOutcome {
    /// Returns the `MessageStatus` code with which this outcome is reported.
    pub fn status_code(self) -> u8 {
        match self {
            Self::Success => I2CP_MSG_STATUS_GUARANTEED_SUCCESS,
            Self::Failure => I2CP_MSG_STATUS_GUARANTEED_FAILURE,
            Self::LocalLeaseSet => I2CP_MSG_STATUS_LOCAL_LEASESET,
            Self::NoTunnels => I2CP_MSG_STATUS_NO_LOCAL_TUNNELS,
            Self::NoLeaseSet => I2CP_MSG_STATUS_NO_LEASESET,
        }
    }
}

/// The router's answer to one `SendMessage`: the immediate admission decision, when
/// the message is admitted, the channel on which its final outcome will be
/// reported. The two are kept apart on purpose, for `Accepted` says only that the
/// router reserved a task slot and the bytes (/), while the outcome arrives after
/// the tunnels have had their chance; a client waiting for a guaranteed status once
/// waited forever.
pub struct SendReport {
    /// Carries the local admission decision, which is the status the client receives at
    /// once.
    pub admission: SendAdmission,
    /// Carries the final delivery outcome, or `None` when the message was refused
    /// locally.
    pub outcome: Option<tokio::sync::oneshot::Receiver<DeliveryOutcome>>,
}

impl SendReport {
    /// Nothing was sent, so only the refusal is reported.
    pub fn refused(reason: SendRefusal) -> Self {
        Self {
            admission: SendAdmission::Refused(reason),
            outcome: None,
        }
    }

    /// The message was admitted, and `outcome` will report how it ended.
    pub fn accepted(outcome: tokio::sync::oneshot::Receiver<DeliveryOutcome>) -> Self {
        Self {
            admission: SendAdmission::Accepted,
            outcome: Some(outcome),
        }
    }
}

/// This trait is the router-provided I2CP backend, which allocates destinations and
/// routes live traffic.
pub trait I2cpBackend: Send + Sync {
    /// Creates a session destination for the client's own identity, the arrangement
    /// known as I2CP client-identity hosting: the router hosts the client's address,
    /// while the encryption key arrives later through [`Self::host_lease_set`]. The
    /// `out` channel carries router-to-client messages for this session,
    /// `RequestVariableLeaseSet` and its kin; it is bounded, so an implementation must
    /// use `try_send` and drop the message on overflow.
    fn create_session(
        &self,
        identity: &IdentityEx,
        options: &HashMap<String, String>,
        out: tokio::sync::mpsc::Sender<ServerToClient>,
    ) -> Result<I2cpCreatedSession>;

    /// Drops a session destination and releases everything held for it.
    fn destroy_session(&self, hash: &[u8; 32]);

    /// Takes one payload for a remote destination. The return value carries the
    /// local admission decision that the client's `MessageStatus` reports --
    /// [`SendAdmission::Accepted`] only after a task slot and the payload's bytes
    /// have been reserved, [`SendAdmission::Refused`] when nothing was sent --
    /// together with the channel that will report the final delivery outcome.
    fn send_message(
        &self,
        hash: &[u8; 32],
        dest: &[u8; 32],
        payload: Vec<u8>,
    ) -> SendReport;

    /// Takes one payload together with the 16-bit flags of `SendMessageExpiresMessage`,
    /// including Proposal 171's bit 15 [`I2CP_FLAG_SWITCH_OUTBOUND_TUNNEL`]. The
    /// default implementation ignores the flags and delegates to
    /// [`Self::send_message`].
    fn send_message_with_flags(
        &self,
        hash: &[u8; 32],
        dest: &[u8; 32],
        payload: Vec<u8>,
        _flags: u16,
    ) -> SendReport {
        self.send_message(hash, dest, payload)
    }

    /// `HostLookup` resolution: returns the identity behind `target` when its lease set
    /// is known, and `None` otherwise while starting a lookup in the background so that
    /// the client's retry may succeed. The `requester` is the session destination on
    /// whose behalf the lookup runs, whose client pool carries the `DatabaseLookup`.
    fn resolve_destination(
        &self,
        _target: &[u8; 32],
        _requester: Option<&[u8; 32]>,
    ) -> Option<IdentityEx> {
        None
    }

    /// Under Proposal 167 (`HostLookup` types 2 through 4), this method resolves a
    /// destination's LeaseSet and returns `(identity, ls2_options)`. It returns `None`
    /// while the LeaseSet is not yet known, initiating a private lookup when
    /// `requester` is present, and returns an empty options list for LS1 or for an LS2
    /// that carries no options.
    fn resolve_destination_with_options(
        &self,
        _target: &[u8; 32],
        _requester: Option<&[u8; 32]>,
    ) -> Option<(IdentityEx, Vec<(String, String)>)> {
        None
    }

    /// Returns the current published lease set of the session destination, when one
    /// exists.
    fn lease_set(&self, hash: &[u8; 32]) -> Option<Vec<u8>>;

    /// Applies a validated `CreateLeaseSet2` upload: the client's encryption private
    /// key takes effect for ratchet decryption and encryption, and the pre-signed set
    /// is adopted and published, for the router holds no signing key for this identity.
    /// The `store_type` is the netdb store type byte carried by the message: 3 denotes
    /// a standard LS2, for which a key container is required, and 7 denotes a Meta LS2,
    /// which carries no container and leaves `keys` empty. The default implementation
    /// is a no-op returning `Ok(())`, as suits a standalone bridge without routing.
    fn host_lease_set(
        &self,
        _identity: &IdentityEx,
        _store_type: u8,
        _ls2: &[u8],
        _keys: &[(u16, Vec<u8>)],
    ) -> Result<()> {
        Ok(())
    }
}

// This section holds the configuration that places the I2CP listener and bounds its
// sessions.

/// This structure holds the settings that govern the I2CP bridge, from its listening
/// address to its session limit.
#[derive(Debug, Clone)]
pub struct I2cpConfig {
    /// Records whether the I2CP bridge is enabled at all.
    pub enabled: bool,
    /// Holds the address to which the I2CP TCP listener binds.
    pub bind_address: String,
    /// Holds the port on which the I2CP TCP listener waits for clients.
    pub port: u16,
    /// Holds the largest number of sessions the bridge will hold at once.
    pub max_sessions: usize,
}

impl Default for I2cpConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            bind_address: "127.0.0.1".to_string(),
            port: I2CP_DEFAULT_PORT,
            max_sessions: 256,
        }
    }
}

// This section presents the bridge itself, its connection handler and the framing that
// carries every I2CP message.

/// This is the I2CP bridge, which accepts TCP connections and speaks the I2CP protocol
/// on each of them.
pub struct I2cpBridge {
    config: I2cpConfig,
    sessions: Arc<RwLock<HashMap<u32, I2cpSession>>>,
    /// Counts the open client connections, which the router reads through
    /// [`Self::activity`].
    activity: ListenerActivity,
    /// Holds the callback used to look up destinations by name.
    lookup_callback: Option<crate::LookupCb>,
    next_session_id: Arc<RwLock<u32>>,
    /// Holds the router backend, which allocates destinations and routes traffic, or
    /// `None` in standalone mode.
    backend: Option<Arc<dyn I2cpBackend>>,
}

impl I2cpBridge {
    /// Creates a new I2CP bridge with the given configuration and no backend attached.
    pub fn new(config: I2cpConfig) -> Self {
        Self {
            config,
            sessions: Arc::new(RwLock::new(HashMap::new())),
            activity: ListenerActivity::default(),
            lookup_callback: None,
            next_session_id: Arc::new(RwLock::new(1)),
            backend: None,
        }
    }

    /// Returns a handle on the live session registry, so that the router may list
    /// sessions without taking the bridge away from its accept loop.
    pub fn sessions(&self) -> I2cpSessionTable {
        I2cpSessionTable {
            sessions: self.sessions.clone(),
        }
    }

    /// Returns the live client-connection counters.
    pub fn activity(&self) -> ListenerActivity {
        self.activity.clone()
    }

    /// Attaches the router backend that provides destination allocation and live
    /// routing.
    pub fn set_backend(&mut self, backend: Arc<dyn I2cpBackend>) {
        self.backend = Some(backend);
    }

    /// Sets the callback used to look up destinations by name.
    pub fn set_lookup_callback<F>(&mut self, callback: F)
    where
        F: Fn(&str) -> Option<crate::ResolvedDest> + Send + Sync + 'static,
    {
        self.lookup_callback = Some(Arc::new(callback));
    }

    /// Starts the I2CP bridge listener and serves connections until it fails.
    pub async fn run(&self) -> Result<()> {
        if !self.config.enabled {
            info!("I2CP bridge is disabled");
            return Ok(());
        }

        let addr = format!("{}:{}", self.config.bind_address, self.config.port);
        let listener = TcpListener::bind(&addr).await?;
        info!(addr = %addr, "I2CP bridge started");

        let sessions = self.sessions.clone();
        let config = self.config.clone();
        let lookup_cb = self.lookup_callback.clone();
        let next_id = self.next_session_id.clone();
        let backend = self.backend.clone();
        let activity = self.activity.clone();
        let limiter = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_CONNECTIONS));

        loop {
            match listener.accept().await {
                Ok((stream, peer_addr)) => {
                    // I2CP is request and response traffic on a loopback socket,
                    // where Nagle's algorithm would hold a 15-byte status behind
                    // the previous segment; every other listener in the router
                    // disables it as well.
                    if let Err(e) = stream.set_nodelay(true) {
                        debug!(peer = %peer_addr, error = %e, "I2CP: TCP_NODELAY not set");
                    }
                    let Ok(permit) = limiter.clone().try_acquire_owned() else {
                        debug!(peer = %peer_addr, "I2CP: connection limit reached, dropping");
                        activity.rejected();
                        drop(stream);
                        continue;
                    };
                    info!(peer = %peer_addr, "I2CP connection accepted");
                    let sessions = sessions.clone();
                    let config = config.clone();
                    let lookup_cb = lookup_cb.clone();
                    let next_id = next_id.clone();
                    let backend = backend.clone();
                    let activity = activity.clone();

                    tokio::spawn(async move {
                        let _connection = activity.accepted();
                        let _permit = permit;
                        if let Err(e) = handle_i2cp_connection(
                            stream, sessions, config, lookup_cb, next_id, backend,
                        )
                        .await
                        {
                            warn!(peer = %peer_addr, error = %e, "I2CP connection error");
                        }
                    });
                }
                Err(e) => {
                    error!(error = %e, "I2CP accept error");
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
            }
        }
    }
}

// This section describes the handler that carries one I2CP connection from its first
// byte to its last.

/// Handles a single I2CP TCP connection until the client goes away or the protocol
/// fails.
async fn handle_i2cp_connection(
    stream: TcpStream,
    sessions: Arc<RwLock<HashMap<u32, I2cpSession>>>,
    config: I2cpConfig,
    lookup_cb: Option<crate::LookupCb>,
    next_session_id: Arc<RwLock<u32>>,
    backend: Option<Arc<dyn I2cpBackend>>,
) -> Result<()> {
    let (mut reader, write_half) = stream.into_split();
    let writer = Arc::new(tokio::sync::Mutex::new(write_half));

    // In the I2CP handshake the client sends the protocol byte `0x2A` before any
    // message. Without that byte the client's first message would be read one byte out
    // of step, its length prefix already mislaid.
    {
        let mut proto = [0u8; 1];
        let read = tokio::time::timeout(I2CP_HANDSHAKE_TIMEOUT, reader.read_exact(&mut proto)).await;
        match read {
            Ok(Ok(_)) if proto[0] == I2CP_PROTOCOL_BYTE => {}
            _ => {
                debug!(got = proto[0], "I2CP connection without protocol byte dropped");
                return Ok(());
            }
        }
    }

    let mut session_id: Option<u32> = None;
    let mut session_hash: Option<[u8; 32]> = None;
    // The message id counter is incremented for every `MessageStatus` sent. It is
    // shared so that the task reporting a message's final outcome can allocate its
    // own id without touching the connection loop.
    let next_msg_id = Arc::new(AtomicU32::new(0));

    loop {
        // I2CP framing is `[length:4 BE][type:1][payload]`, where the four-byte
        // big-endian length counts only the payload and the single type byte follows
        // it.
        let mut header = [0u8; 5];
        // A socket that never creates a session is bounded in time, while one that
        // owns a session stays untimed.
        let read = if session_id.is_none() {
            match tokio::time::timeout(I2CP_IDLE_TIMEOUT, reader.read_exact(&mut header)).await {
                Ok(read) => read,
                Err(_) => {
                    debug!("I2CP: idle connection without a session closed");
                    break;
                }
            }
        } else {
            reader.read_exact(&mut header).await
        };
        match read {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                debug!("I2CP connection closed by peer");
                break;
            }
            Err(e) => return Err(anyhow!("I2CP read error: {}", e)),
        }

        let msg_len = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
        if msg_len > I2CP_MAX_MESSAGE_SIZE {
            warn!(msg_len, "I2CP message too large, closing connection");
            break;
        }

        let Some(msg_type) = I2cpMessageType::from_byte(header[4]) else {
            warn!(msg_type = header[4], "Unknown I2CP message type");
            let mut discard = vec![0u8; msg_len];
            reader.read_exact(&mut discard).await?;
            continue;
        };

        let mut payload = vec![0u8; msg_len];
        reader.read_exact(&mut payload).await?;
        debug!(?msg_type, msg_len, "I2CP message received");

        match msg_type {
            I2cpMessageType::CreateSession => {
                let (status, sid, inbound, outbound) = handle_i2cp_create_session(
                    &payload,
                    session_id,
                    &next_session_id,
                    &sessions,
                    &config,
                    &backend,
                )
                .await?;
                {
                    let mut w = writer.lock().await;
                    // `SessionStatus` carries `[sessionID:2][status:1]`. The
                    // unsolicited `SetDate` that the old code sent is gone, for
                    // `SetDate` is sent only as a reply to `GetDate`.
                    let mut body = Vec::with_capacity(3);
                    body.extend_from_slice(&(sid as u16).to_be_bytes());
                    body.push(status);
                    send_i2cp_message(&mut *w, I2cpMessageType::SessionStatus, &body).await?;
                }
                if status == I2cpSessionStatus::Created as u8 {
                    session_id = Some(sid);
                    {
                        let sessions_r = sessions.read().await;
                        if let Some(s) = sessions_r.get(&sid) {
                            session_hash = s.local_dest.as_ref().map(|d| *d.ident_hash());
                        }
                    }
                    if let Some(mut rx) = inbound {
                        // This is the `MessagePayload` pump, which writes
                        // `[sessionID:2][messageID:4][len:4][payload]` to the client.
                        let writer = writer.clone();
                        let sid16 = sid as u16;
                        tokio::spawn(async move {
                            let mut msg_id: u32 = 0;
                            while let Some((_peer, payload)) = rx.recv().await {
                                let mut body = Vec::with_capacity(10 + payload.len());
                                body.extend_from_slice(&sid16.to_be_bytes());
                                body.extend_from_slice(&msg_id.to_be_bytes());
                                body.extend_from_slice(&(payload.len() as u32).to_be_bytes());
                                body.extend_from_slice(&payload);
                                let mut w = writer.lock().await;
                                if send_i2cp_message(
                                    &mut *w,
                                    I2cpMessageType::MessagePayload,
                                    &body,
                                )
                                .await
                                .is_err()
                                {
                                    break;
                                }
                                debug!(
                                    session = sid16,
                                    msg_id,
                                    len = payload.len(),
                                    "I2CP MessagePayload sent to client"
                                );
                                msg_id += 1;
                            }
                        });
                    }
                    if let Some(mut out_rx) = outbound {
                        // This is the router-to-client pump, which carries lease-set
                        // creation requests such as `RequestVariableLeaseSet`, type 37.
                        let writer = writer.clone();
                        let sid16 = sid as u16;
                        tokio::spawn(async move {
                            while let Some(msg) = out_rx.recv().await {
                                let ServerToClient::RequestVariableLeaseSet { leases } = msg;
                                let body = build_request_variable_lease_set(sid16, &leases);
                                let mut w = writer.lock().await;
                                if send_i2cp_message(
                                    &mut *w,
                                    I2cpMessageType::RequestVariableLeaseSet,
                                    &body,
                                )
                                .await
                                .is_err()
                                {
                                    break;
                                }
                                debug!(
                                    session = sid16,
                                    leases = leases.len(),
                                    "I2CP RequestVariableLeaseSet sent to client"
                                );
                            }
                        });
                    }
                    info!(session = sid, "I2CP session created");
                } else {
                    warn!(status, "I2CP session refused/invalid");
                }
            }
            I2cpMessageType::DestroySession => {
                if let Some(sid) = session_id {
                    sessions.write().await.remove(&sid);
                    if let (Some(ref b), Some(ref h)) = (&backend, &session_hash) {
                        b.destroy_session(h);
                    }
                    let mut body = Vec::with_capacity(3);
                    body.extend_from_slice(&(sid as u16).to_be_bytes());
                    body.push(I2cpSessionStatus::Destroyed as u8);
                    let mut w = writer.lock().await;
                    send_i2cp_message(&mut *w, I2cpMessageType::SessionStatus, &body).await?;
                    info!(session = sid, "I2CP session destroyed");
                    session_id = None;
                    session_hash = None;
                }
            }
            I2cpMessageType::CreateLeaseSet => {
                // A legacy LS1 upload has the old ElGamal and DSA container as its
                // private-key section, with a dummy 20-byte signing key, and it carries
                // no keys that the ECIES-X25519 pipeline can use, so the message is
                // kept informational only.
                info!(
                    len = payload.len(),
                    "I2CP LS1 lease set uploaded (legacy, informational)"
                );
            }
            I2cpMessageType::CreateLeaseSet2 => {
                // For a client-keyed lease set upload no reply is sent, for the client
                // expects only that the set be verified and hosted.
                if !handle_i2cp_create_lease_set2(&payload, &sessions, &backend).await {
                    warn!(len = payload.len(), "I2CP CreateLeaseSet2 rejected");
                }
            }
            I2cpMessageType::RequestVariableLeaseSet => {
                // The reference router ignores this legacy request; this bridge answers
                // it with the current LS2 so that a client polling for its first
                // publication can still fetch an address.
                if let (Some(ref b), Some(ref h)) = (&backend, &session_hash) {
                    if let Some(ls2) = b.lease_set(h) {
                        let mut w = writer.lock().await;
                        send_i2cp_message(&mut *w, I2cpMessageType::CreateLeaseSet2, &ls2)
                            .await?;
                        info!(len = ls2.len(), "I2CP lease set sent to client");
                    } else {
                        debug!("I2CP lease set requested before first publication");
                    }
                }
            }
            I2cpMessageType::SendMessage | I2cpMessageType::SendMessageExpires => {
                let mut body = payload.as_slice();
                let flags: u16 =
                    if msg_type == I2cpMessageType::SendMessageExpires && body.len() > 8 {
                        // `DateAndFlags` is laid out as
                        // `[flags:2 BE][expiration:6 BE]`, the two flag bytes read
                        // before the six-byte expiration.
                        let tail = &body[body.len() - 8..];
                        body = &body[..body.len() - 8];
                        u16::from_be_bytes([tail[0], tail[1]])
                    } else {
                        0
                    };
                match parse_i2cp_send_message(body) {
                    Some((sid16, dest_hash, data, nonce)) => {
                        // A `SendMessage` addressed to another session is dropped with
                        // a warning.
                        if session_id.map(|s| s as u16 == sid16) != Some(true) {
                            warn!(sid16, "I2CP SendMessage for unknown session dropped");
                        } else {
                            // The status reports the router's *local* decision for
                            // this message, while a delivery that fails after
                            // hand-off is reported as a second and final
                            // `MessageStatus`.
                            let report = match (&backend, &session_hash) {
                                (Some(b), Some(h)) => {
                                    b.send_message_with_flags(h, &dest_hash, data, flags)
                                }
                                // In the standalone bridge nothing can be sent from
                                // this destination at all.
                                _ => SendReport::refused(SendRefusal::Unavailable),
                            };
                            // No status is sent when the nonce is 0, as the wire
                            // convention prescribes.
                            if nonce != 0 {
                                let status_code = match report.admission {
                                    SendAdmission::Accepted => I2CP_MSG_STATUS_ACCEPTED,
                                    SendAdmission::Refused(SendRefusal::Overflow) => {
                                        I2CP_MSG_STATUS_SEND_FAILURE_OVERFLOW
                                    }
                                    SendAdmission::Refused(SendRefusal::Unavailable) => {
                                        I2CP_MSG_STATUS_NO_LOCAL_TUNNELS
                                    }
                                };
                                send_message_status(&writer, &next_msg_id, sid16, status_code, nonce)
                                    .await?;
                                // A client waiting for the guaranteed status once
                                // waited forever: after `Accepted`, the outcome arrives
                                // on its own channel and is reported with a fresh
                                // message id.
                                if let Some(outcome) = report.outcome {
                                    let writer = writer.clone();
                                    let ids = next_msg_id.clone();
                                    tokio::spawn(async move {
                                        let Ok(outcome) = outcome.await else {
                                            return;
                                        };
                                        if let Err(e) = send_message_status(
                                            &writer,
                                            &ids,
                                            sid16,
                                            outcome.status_code(),
                                            nonce,
                                        )
                                        .await
                                        {
                                            debug!(
                                                session = sid16,
                                                error = %e,
                                                "I2CP final MessageStatus not delivered"
                                            );
                                        }
                                    });
                                }
                            }
                        }
                    }
                    None => warn!(len = body.len(), "I2CP SendMessage parse failed"),
                }
            }
            I2cpMessageType::GetDate => {
                // The `GetDate` reply is `[date:8][version]`, the version being an
                // I2P `String` in `[u8 len][utf8]` form. Without the length byte
                // the client took the first character of the version for a length,
                // and the handshake broke on the very first message.
                let now = now_ms();
                let mut body = now.to_be_bytes().to_vec();
                body.push(I2CP_ROUTER_VERSION.len() as u8);
                body.extend_from_slice(I2CP_ROUTER_VERSION.as_bytes());
                let mut w = writer.lock().await;
                send_i2cp_message(&mut *w, I2cpMessageType::SetDate, &body).await?;
            }
            I2cpMessageType::ReconfigureSession => {
                // The `ReconfigureSession` body is
                // `[sessionID:2][identity][optsSize:2][options][date:8][sig]`, and
                // `Updated` is answered only when the identity and the signature
                // both verify.
                let status = handle_i2cp_reconfigure(&payload, session_id, &session_hash);
                let sid16 = payload
                    .get(..2)
                    .map(|b| u16::from_be_bytes([b[0], b[1]]))
                    .unwrap_or(0);
                let mut body = Vec::with_capacity(3);
                body.extend_from_slice(&sid16.to_be_bytes());
                body.push(status);
                let mut w = writer.lock().await;
                send_i2cp_message(&mut *w, I2cpMessageType::SessionStatus, &body).await?;
            }
            I2cpMessageType::GetBandwidthLimits => {
                // The `GetBandwidthLimits` reply is 64 bytes:
                // `[inbound:4][outbound:4][zeros]`, with 0 meaning unlimited in either
                // direction.
                let limits = [0u8; 64];
                let mut w = writer.lock().await;
                send_i2cp_message(&mut *w, I2cpMessageType::BandwidthLimits, &limits).await?;
            }
            I2cpMessageType::SetDate
            | I2cpMessageType::SessionStatus
            | I2cpMessageType::MessageStatus
            | I2cpMessageType::MessagePayload
            | I2cpMessageType::DestReply
            | I2cpMessageType::BandwidthLimits
            | I2cpMessageType::HostReply => {
                debug!(?msg_type, "I2CP server-to-client message ignored");
            }
            I2cpMessageType::DestLookup => {
                let result = handle_i2cp_dest_lookup(&payload, &lookup_cb).await;
                let mut w = writer.lock().await;
                send_i2cp_message(&mut *w, I2cpMessageType::DestReply, &result).await?;
            }
            I2cpMessageType::HostLookup => {
                let result =
                    handle_i2cp_host_lookup(&payload, &lookup_cb, &backend, &session_hash).await;
                let mut w = writer.lock().await;
                send_i2cp_message(&mut *w, I2cpMessageType::HostReply, &result).await?;
            }
        }
    }

    // The connection is closing, so the session it owned is cleaned up.
    if let Some(sid) = session_id {
        sessions.write().await.remove(&sid);
        if let (Some(ref b), Some(ref h)) = (&backend, &session_hash) {
            b.destroy_session(h);
        }
        info!(session = sid, "I2CP session cleaned up");
    }

    Ok(())
}

/// The accepted message status code, 1.
const I2CP_MSG_STATUS_ACCEPTED: u8 = 1;
/// The router could not take the message although it exists: the session's send budget
/// is full, or the payload alone exceeds what the router can send. The code is
/// `SEND_FAILURE_OVERFLOW`, 13.
const I2CP_MSG_STATUS_SEND_FAILURE_OVERFLOW: u8 = 13;
/// The message was handed to the tunnels and left the router, reported as
/// `STATUS_SEND_GUARANTEED_SUCCESS` (4).
const I2CP_MSG_STATUS_GUARANTEED_SUCCESS: u8 = 4;
/// The message was accepted but never left the router, reported as
/// `STATUS_SEND_GUARANTEED_FAILURE` (5).
const I2CP_MSG_STATUS_GUARANTEED_FAILURE: u8 = 5;
/// The session's own lease set is missing or unusable, the client having not uploaded
/// one yet; the code is `STATUS_SEND_FAILURE_LOCAL_LEASESET` (15).
const I2CP_MSG_STATUS_LOCAL_LEASESET: u8 = 15;
/// The destination is not ready, for no tunnels exist yet; reported as
/// `STATUS_SEND_FAILURE_NO_TUNNELS` (16).
const I2CP_MSG_STATUS_NO_LOCAL_TUNNELS: u8 = 16;
/// The far end's lease set could not be found; reported as
/// `STATUS_SEND_FAILURE_NO_LEASESET` (21).
const I2CP_MSG_STATUS_NO_LEASESET: u8 = 21;

/// The router version reported in `SetDate`. It must be an I2P router version, for
/// clients gate features on it (LS2, offline keys, ECIES and Proposals 167, 168,
/// 169 and 171) and read its first byte as a length; the crate version, `0.1.x`,
/// both broke the handshake and advertised an ancient router. It is kept aligned
/// with `i2p_core::router_info::ROUTER_VERSION`, which is `"0.9.70"`.
pub const I2CP_ROUTER_VERSION: &str = "0.9.70";

/// Parses an I2CP `SendMessage` body:
/// `[sessionID:2 BE][destination identity][payloadLen:4 BE][payload][nonce:4 BE]`,
/// where the destination identity is the full serialized identity of the destination.
fn parse_i2cp_send_message(buf: &[u8]) -> Option<(u16, [u8; 32], Vec<u8>, u32)> {
    if buf.len() < 2 {
        return None;
    }
    let sid = u16::from_be_bytes([buf[0], buf[1]]);
    let ident = IdentityEx::from_bytes(&buf[2..])?;
    let ident_len = ident.to_bytes().len();
    let mut pos = 2 + ident_len;
    if pos + 4 > buf.len() {
        return None;
    }
    let payload_len =
        u32::from_be_bytes([buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]]) as usize;
    pos += 4;
    if pos + payload_len + 4 > buf.len() {
        return None;
    }
    let data = buf[pos..pos + payload_len].to_vec();
    pos += payload_len;
    let nonce = u32::from_be_bytes([buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]]);
    Some((sid, *ident.ident_hash(), data, nonce))
}

// This section holds the handlers that turn each client message into session state and
// router work.

/// Handles a `CreateSession` message: it parses the client's options and, when a
/// backend is attached, allocates a destination for the client; it returns the status,
/// the session id and the inbound and outbound receivers.
async fn handle_i2cp_create_session(
    payload: &[u8],
    current_session: Option<u32>,
    next_session_id: &Arc<RwLock<u32>>,
    sessions: &Arc<RwLock<HashMap<u32, I2cpSession>>>,
    config: &I2cpConfig,
    backend: &Option<Arc<dyn I2cpBackend>>,
) -> Result<(
    u8,
    u32,
    Option<tokio::sync::mpsc::Receiver<(Option<[u8; 32]>, Vec<u8>)>>,
    Option<tokio::sync::mpsc::Receiver<ServerToClient>>,
)> {
    // Only one session is allowed per connection, and a repeated `CreateSession` is
    // answered with `Refused`. The repeated call once overwrote the connection's
    // session pointer and leaked the previous backend destination *and* its
    // `max_sessions` slot, so that 256 calls from one local process exhausted the
    // bridge for good.
    if let Some(existing) = current_session {
        warn!(
            session = existing,
            "I2CP CreateSession: the connection already owns a session"
        );
        return Ok((I2cpSessionStatus::Refused as u8, existing, None, None));
    }
    // The body is `[identity][optsSize:2 BE][options][date:8 BE][signature]`, in which
    // the signature covers every byte before it and is verified with the identity
    // carried in the message.
    let Some((client_identity, options)) = parse_i2cp_create_session(payload) else {
        warn!("I2CP CreateSession: parse or signature verification failed");
        return Ok((I2cpSessionStatus::Invalid as u8, 0, None, None));
    };
    // The check for a duplicate destination, the session limit and the id
    // allocation all happen under one write lock: when `max_sessions` and the
    // duplicate were checked under separate read locks and the insert came later,
    // two connections could pass both checks, and the id counter could wrap onto
    // live ids.
    let mut sessions_w = sessions.write().await;
    if sessions_w.values().any(|s| {
        s.local_dest
            .as_ref()
            .map(|d| d.ident_hash())
            == Some(client_identity.ident_hash())
    }) {
        warn!("I2CP CreateSession: duplicate destination");
        return Ok((I2cpSessionStatus::Invalid as u8, 0, None, None));
    }
    if sessions_w.len() >= config.max_sessions {
        warn!(
            sessions = sessions_w.len(),
            max = config.max_sessions,
            "I2CP CreateSession: session limit reached"
        );
        return Ok((I2cpSessionStatus::Refused as u8, 0, None, None));
    }
    // The protocol carries the session id as a `u16`, and `0xFFFF` is reserved; once
    // the counter wraps, it skips ids that are still live rather than handing them out
    // twice. The reference behaviour instead draws a random id and refuses a duplicate.
    let sid = {
        let mut next_id = next_session_id.write().await;
        loop {
            if *next_id == 0 || *next_id >= 0xFFFF {
                *next_id = 1;
            }
            let candidate = *next_id;
            *next_id += 1;
            if !sessions_w.contains_key(&candidate) {
                break candidate;
            }
        }
    };

    let mut session = I2cpSession::new(sid);
    session.options = options;
    session.local_dest = Some(client_identity.clone());

    // This is the router-to-client channel on which `RequestVariableLeaseSet` and its
    // kin travel, bounded so that a client which stops reading cannot grow router
    // memory without limit.
    let (out_tx, out_rx) =
        tokio::sync::mpsc::channel::<ServerToClient>(I2CP_SESSION_QUEUE_DEPTH);
    session.outbound = Some(out_tx.clone());

    let mut inbound = None;
    if let Some(b) = backend {
        // In client-identity hosting the router hosts the client's own address, the
        // identity arriving in `CreateSession` and the encryption key later through
        // `CreateLeaseSet2`.
        match b.create_session(&client_identity, &session.options, out_tx) {
            Ok(created) => {
                let addr = i2p_core::i2p_base64::encode(created.destination.ident_hash());
                session.local_dest = Some(created.destination);
                session.is_transient = true;
                info!(session = sid, address = %addr, "I2CP session destination allocated");
                inbound = Some(created.inbound);
            }
            Err(e) => {
                warn!(error = %e, "I2CP backend session creation failed");
                return Ok((I2cpSessionStatus::Refused as u8, 0, None, None));
            }
        }
    }

    sessions_w.insert(sid, session);
    drop(sessions_w);
    Ok((
        I2cpSessionStatus::Created as u8,
        sid,
        inbound,
        Some(out_rx),
    ))
}

/// This tuple holds the parts of a parsed `CreateLeaseSet2` body: the session id, the
/// netdb store type, the raw lease-set body without its type byte, and the private-key
/// container as a list of `(key type, key bytes)`, empty for a Meta LS2.
type CreateLeaseSet2Parts = (u16, u8, Vec<u8>, Vec<(u16, Vec<u8>)>);

/// Parses a `CreateLeaseSet2` body:
/// `[sessionID:2][storeType:1][lease set][numKeys:1][(keyType:2, keyLen:2, key)*]`. The
/// key container is absent for a Meta LS2, whose private keys are simply not present.
/// Standard LS2 (3) and Meta LS2 (7) parse here; encrypted LS2 (5) is not accepted yet.
fn parse_i2cp_create_lease_set2(payload: &[u8]) -> Option<CreateLeaseSet2Parts> {
    if payload.len() < 4 {
        return None;
    }
    let sid = u16::from_be_bytes([payload[0], payload[1]]);
    match payload[2] {
        NETDB_STORE_TYPE_STANDARD_LEASESET2 => {
            let (_, ls2_len) = LeaseSet2::parse_with_len(&payload[3..]).ok()?;
            let mut offset = 3 + ls2_len;
            let num_keys = *payload.get(offset)? as usize;
            offset += 1;
            let mut keys = Vec::with_capacity(num_keys);
            for _ in 0..num_keys {
                let key_type =
                    u16::from_be_bytes(payload.get(offset..offset + 2)?.try_into().ok()?);
                let key_len =
                    u16::from_be_bytes(payload.get(offset + 2..offset + 4)?.try_into().ok()?)
                        as usize;
                offset += 4;
                let key = payload.get(offset..offset + key_len)?.to_vec();
                offset += key_len;
                keys.push((key_type, key));
            }
            Some((sid, payload[2], payload[3..3 + ls2_len].to_vec(), keys))
        }
        NETDB_STORE_TYPE_META_LEASESET2 => {
            // No key container is present, so the lease set runs to the end of the
            // message; this parse is only a structural gate, and the handler verifies
            // the signature.
            let body = payload[3..].to_vec();
            MetaLeaseSet2::parse(&body).ok()?;
            Some((sid, payload[2], body, Vec::new()))
        }
        _ => None,
    }
}

/// Validates and applies a `CreateLeaseSet2` upload, returning whether the lease set
/// was accepted. The checks run in a fixed order:
/// 1. the message is well-formed; standard LS2 (3) and Meta LS2 (7) are accepted -- the
///    meta variant carries no keys, and its signature must verify against the session
///    destination as well -- while encrypted LS2 (5) stays unsupported;
/// 2. the LS2 signature verifies against the destination it carries
///    (`LeaseSet2::parse_and_verify`), and that destination is the session destination;
/// 3. the private key container holds exactly one key per lease set key section, with
///    matching type and length, and the public key derived from each private key equals
///    the key in its section, which proves the keys to be the effective ones and not
///    merely well-formed.
///
/// On success the verified lease set and keys are stored on the session, and
/// router-side hosting switches over through `I2cpBackend::host_lease_set`: the client
/// keys are applied and the pre-signed set is adopted and published.
async fn handle_i2cp_create_lease_set2(
    payload: &[u8],
    sessions: &Arc<RwLock<HashMap<u32, I2cpSession>>>,
    backend: &Option<Arc<dyn I2cpBackend>>,
) -> bool {
    let Some((sid, store_type, ls2_body, keys)) = parse_i2cp_create_lease_set2(payload) else {
        warn!("I2CP CreateLeaseSet2: malformed message or unsupported store type");
        return false;
    };
    // A Meta LS2 (store type 7) has no key container and is signed by the session
    // destination itself, so it is verified, adopted and published exactly as it
    // arrived.
    if store_type == NETDB_STORE_TYPE_META_LEASESET2 {
        let ls = match MetaLeaseSet2::parse_and_verify(&ls2_body) {
            Ok(ls) => ls,
            Err(e) => {
                warn!(error = %e, "I2CP CreateLeaseSet2: meta lease set verification failed");
                return false;
            }
        };
        let mut sessions_w = sessions.write().await;
        let Some(session) = sessions_w.get_mut(&(sid as u32)) else {
            warn!(sid, "I2CP CreateLeaseSet2: unknown session");
            return false;
        };
        let Some(identity) = session.local_dest.clone() else {
            warn!(sid, "I2CP CreateLeaseSet2: session has no destination");
            return false;
        };
        if ls.destination.ident_hash() != identity.ident_hash() {
            warn!(
                sid,
                "I2CP CreateLeaseSet2: meta lease set is not for the session destination"
            );
            return false;
        }
        if let Some(b) = backend {
            if let Err(e) = b.host_lease_set(&identity, store_type, &ls2_body, &[]) {
                warn!(sid, error = %e, "I2CP CreateLeaseSet2: meta hosting failed");
                return false;
            }
        }
        session.lease_set = Some(ls2_body);
        session.lease_set_keys = Vec::new();
        info!(session = sid, "I2CP client META lease set accepted");
        return true;
    }
    if store_type != NETDB_STORE_TYPE_STANDARD_LEASESET2 {
        warn!(sid, store_type, "I2CP CreateLeaseSet2: store type not supported");
        return false;
    }
    let ls = match LeaseSet2::parse_and_verify(&ls2_body) {
        Ok(ls) => ls,
        Err(e) => {
            warn!(error = %e, "I2CP CreateLeaseSet2: lease set verification failed");
            return false;
        }
    };
    let mut sessions_w = sessions.write().await;
    let Some(session) = sessions_w.get_mut(&(sid as u32)) else {
        warn!(sid, "I2CP CreateLeaseSet2: unknown session");
        return false;
    };
    let Some(identity) = session.local_dest.clone() else {
        warn!(sid, "I2CP CreateLeaseSet2: session has no destination");
        return false;
    };
    if ls.destination.ident_hash() != identity.ident_hash() {
        warn!(
            sid,
            "I2CP CreateLeaseSet2: lease set is not for the session destination"
        );
        return false;
    }
    if keys.len() != ls.encryption_keys.len() {
        warn!(
            sid,
            keys = keys.len(),
            sections = ls.encryption_keys.len(),
            "I2CP CreateLeaseSet2: key count does not match the lease set"
        );
        return false;
    }
    let mut has_ecies_key = false;
    for ((key_type, key), (section_type, section_key)) in keys.iter().zip(ls.encryption_keys.iter())
    {
        if key_type != section_type {
            warn!(
                sid,
                key_type,
                section_type,
                "I2CP CreateLeaseSet2: key type mismatch"
            );
            return false;
        }
        match *key_type {
            // ECIES-X25519 (4) and the Proposal 169 MLKEM*_X25519 types (5 through 7)
            // carry a 32-byte X25519 private key matching a 32-byte LS2 key section,
            // for types 4 through 7 all use a public and private length of 32 bytes.
            4..=7 => {
                if key.len() != 32 || section_key.len() < 32 {
                    warn!(sid, key_type, "I2CP CreateLeaseSet2: key type/length mismatch");
                    return false;
                }
                let secret: [u8; 32] = key[..32].try_into().expect("32 bytes checked");
                let derived =
                    x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(secret));
                if !section_key.starts_with(derived.as_bytes()) {
                    warn!(
                        sid,
                        key_type,
                        "I2CP CreateLeaseSet2: private key does not match the lease set key"
                    );
                    return false;
                }
                has_ecies_key = true;
            }
            // Legacy ElGamal-2048, type 0, uses 256-byte public and private keys;
            // deployed clients commonly send `i2cp.leaseSetEncType=4,0` by default, so
            // the wire lengths are validated and the key is allowed alongside an
            // ECIES-X25519 key section.
            0 => {
                if key.len() != 256 || section_key.len() != 256 {
                    warn!(sid, key_type, "I2CP CreateLeaseSet2: key type/length mismatch");
                    return false;
                }
            }
            _ => {
                warn!(sid, key_type, "I2CP CreateLeaseSet2: unsupported key type");
                return false;
            }
        }
    }
    if !has_ecies_key {
        warn!(sid, "I2CP CreateLeaseSet2: no ECIES-X25519 key in lease set");
        return false;
    }
    // Applies the upload to the router-hosted destination, where the client's
    // encryption key takes effect and the pre-signed LS2 is adopted and published. Only
    // after this succeeds are the session fields updated, so a hosting failure is a
    // rejection with no state change at all.
    if let Some(b) = backend {
        if let Err(e) = b.host_lease_set(&identity, store_type, &ls2_body, &keys) {
            warn!(sid, error = %e, "I2CP CreateLeaseSet2: hosting failed");
            return false;
        }
    }
    session.lease_set = Some(ls2_body);
    session.lease_set_keys = keys;
    info!(
        session = sid,
        keys = session.lease_set_keys.len(),
        "I2CP client lease set accepted"
    );
    true
}

/// Parses an I2CP session `Mapping`: `[u16 total][entries]`, each entry shaped
/// `<u8 klen><key>=<u8 vlen><value>;`. The previous parser invented a
/// `[key_len:2][key][val_len:2][val]` layout, so a real client's options came out
/// empty or mangled, and the lost `i2cp.dontPublishLeaseSet` let a hidden client's
/// lease set be published to the floodfills. Malformed input is rejected as a whole
/// rather than silently dropping the options behind the bad entry.
fn parse_i2cp_mapping(bytes: &[u8]) -> Option<HashMap<String, String>> {
    let mut options = HashMap::new();
    if bytes.len() < 2 {
        return None;
    }
    let size = u16::from_be_bytes([bytes[0], bytes[1]]) as usize;
    if size > bytes.len() - 2 {
        return None;
    }
    let end = 2 + size;
    let mut pos = 2;
    while pos < end {
        let key_len = *bytes.get(pos)? as usize;
        pos += 1;
        let key_end = pos.checked_add(key_len)?;
        if key_end >= end {
            return None;
        }
        let key = String::from_utf8_lossy(bytes.get(pos..key_end)?).into_owned();
        pos = key_end;
        if bytes.get(pos)? != &b'=' {
            return None;
        }
        pos += 1;
        let value_len = *bytes.get(pos)? as usize;
        pos += 1;
        let value_end = pos.checked_add(value_len)?;
        if value_end >= end {
            return None;
        }
        let value = String::from_utf8_lossy(bytes.get(pos..value_end)?).into_owned();
        pos = value_end;
        if bytes.get(pos)? != &b';' {
            return None;
        }
        pos += 1;
        options.insert(key, value);
    }
    Some(options)
}

/// Parses and verifies an I2CP `CreateSession` body:
/// `[identity][mapping][date:8 BE][signature]`. It returns the client identity and
/// its options when the signature is valid. Every signing type
/// [`IdentityEx::verify`] implements is accepted: Ed25519, RedDSA (the destination
/// type of b33 and ELS2 addresses), ECDSA P-256 and P-384, and DSA-SHA1. The old
/// `Ed25519`-only filter rejected standard clients before their signature was even
/// examined.
fn parse_i2cp_create_session(payload: &[u8]) -> Option<(IdentityEx, HashMap<String, String>)> {
    let client_identity = IdentityEx::from_bytes(payload)?;
    let ident_len = client_identity.full_len();
    if payload.len() < ident_len + 2 {
        return None;
    }
    let opts_size = u16::from_be_bytes([payload[ident_len], payload[ident_len + 1]]) as usize;
    let opts_start = ident_len + 2;
    if opts_start + opts_size + 8 > payload.len() {
        return None;
    }
    let options = parse_i2cp_mapping(&payload[ident_len..opts_start + opts_size])?;
    let signed_len = opts_start + opts_size + 8;
    // The identity's signing type fixes the signature length, so a body whose tail is
    // not exactly one signature long is malformed rather than merely unverified.
    if payload.len() != signed_len + client_identity.signature_len() {
        return None;
    }
    if !verify_identity_signature(
        &client_identity,
        &payload[..signed_len],
        &payload[signed_len..],
    ) {
        return None;
    }
    Some((client_identity, options))
}

/// Verifies one I2CP `ReconfigureSession` body: the leading identity must match the
/// session, and its signature must cover `[identity][optsSize][options][date]`. It
/// returns the `SessionStatus` code, which is `Updated` only on success. The
/// options themselves are not applied yet, but an unauthenticated message can no
/// longer be acknowledged.
fn handle_i2cp_reconfigure(
    payload: &[u8],
    session_id: Option<u32>,
    session_hash: &Option<[u8; 32]>,
) -> u8 {
    let Some(sid_bytes) = payload.get(..2) else {
        warn!("I2CP ReconfigureSession: truncated");
        return I2cpSessionStatus::Invalid as u8;
    };
    let sid16 = u16::from_be_bytes([sid_bytes[0], sid_bytes[1]]);
    if session_id.map(|s| s as u16 == sid16) != Some(true) {
        debug!(sid16, "I2CP ReconfigureSession: session mismatch");
        return I2cpSessionStatus::Invalid as u8;
    }
    let Some(identity) = IdentityEx::from_bytes(&payload[2..]) else {
        warn!("I2CP ReconfigureSession: malformed identity");
        return I2cpSessionStatus::Invalid as u8;
    };
    if session_hash.as_ref() != Some(identity.ident_hash()) {
        warn!("I2CP ReconfigureSession: destination mismatch");
        return I2cpSessionStatus::Invalid as u8;
    }
    let identsz = identity.full_len();
    let sig_len = identity.signature_len();
    if payload.len() < 2 + identsz + 2 + 8 + sig_len {
        warn!("I2CP ReconfigureSession: truncated body");
        return I2cpSessionStatus::Invalid as u8;
    }
    let opts_size = u16::from_be_bytes([payload[2 + identsz], payload[2 + identsz + 1]]) as usize;
    let signed_len = payload.len() - sig_len;
    if 2 + identsz + 2 + opts_size + 8 != signed_len {
        warn!(opts_size, "I2CP ReconfigureSession: mapping size mismatch");
        return I2cpSessionStatus::Invalid as u8;
    }
    if !verify_identity_signature(&identity, &payload[2..signed_len], &payload[signed_len..]) {
        warn!("I2CP ReconfigureSession: invalid signature");
        return I2cpSessionStatus::Invalid as u8;
    }
    debug!("I2CP ReconfigureSession: signature verified");
    I2cpSessionStatus::Updated as u8
}

/// Verifies a signature made by `identity`, using its raw signing public key, over
/// `data`; this serves the `CreateSession` and `ReconfigureSession` bodies. It
/// delegates to [`IdentityEx::verify`], which dispatches on the identity's signing key
/// type (Ed25519, RedDSA, ECDSA P-256 or P-384, DSA-SHA1) and fails closed on any type
/// for which no verifier exists.
fn verify_identity_signature(identity: &IdentityEx, data: &[u8], signature: &[u8]) -> bool {
    identity.verify(data, signature)
}

/// Handles `DestLookup`: the payload is a raw 32-byte `IdentHash`, and the reply is the
/// full identity when it is known, or the 32-byte hash itself otherwise.
async fn handle_i2cp_dest_lookup(
    payload: &[u8],
    lookup_cb: &Option<crate::LookupCb>,
) -> Vec<u8> {
    if payload.len() < 32 {
        return Vec::new();
    }
    let hash: [u8; 32] = payload[..32].try_into().unwrap();
    // The lookup callback resolves names, b33 or b32, and a raw hash cannot be
    // represented as one; without a session-scoped netdb the protocol's own "not found"
    // answer, the hash itself, is returned.
    let _ = lookup_cb;
    hash.to_vec()
}

/// Handles `HostLookup`: `[sessionID:2][requestID:4][timeout:4][type:1][data]`. The
/// `data` is a 32-byte hash for type 0 and an I2P `String`, `[u8 len][utf8]`, for
/// type 1. The reply is `[sessionID:2][requestID:4][result:1]` followed by the
/// identity on success (result 0), and seven bytes in all on failure (result 1).
/// Type 1 once kept the length byte inside the name, so every lookup asked for
/// `"\x0ename.i2p"`, and type 0 always answered "not found", so a client resolving
/// names or hashes through I2CP resolved nothing.
async fn handle_i2cp_host_lookup(
    payload: &[u8],
    lookup_cb: &Option<crate::LookupCb>,
    backend: &Option<Arc<dyn I2cpBackend>>,
    requester: &Option<[u8; 32]>,
) -> Vec<u8> {
    if payload.len() < 11 {
        return Vec::new();
    }
    let sid = u16::from_be_bytes([payload[0], payload[1]]);
    let request_id = u32::from_be_bytes([payload[2], payload[3], payload[4], payload[5]]);
    // The timeout field is ignored, for the lookups here are synchronous.
    let lookup_type = payload[10];

    let reply = |result: u8,
                 identity: Option<&IdentityEx>,
                 options: Option<&[(String, String)]>|
     -> Vec<u8> {
        let mut out = Vec::with_capacity(7 + 391 + 64);
        out.extend_from_slice(&sid.to_be_bytes());
        out.extend_from_slice(&request_id.to_be_bytes());
        out.push(result);
        if result == I2CP_HOST_REPLY_SUCCESS {
            if let Some(id) = identity {
                out.extend_from_slice(&id.to_bytes());
            }
            if let Some(opts) = options {
                let encoded = i2p_core::service_record::encode_i2cp_mapping(opts)
                    .unwrap_or_else(|_| vec![0u8, 0u8]);
                out.extend_from_slice(&encoded);
            }
        }
        out
    };
    // A hash resolves through the router's NetDB, hosted destinations first and
    // then the lease set, and a lookup is started when the set is still missing.
    let resolve_hash = |hash: &[u8; 32]| -> Option<IdentityEx> {
        backend
            .as_ref()?
            .resolve_destination(hash, requester.as_ref())
    };
    let resolve_hash_with_opts =
        |hash: &[u8; 32]| -> Option<(IdentityEx, Vec<(String, String)>)> {
            backend
                .as_ref()?
                .resolve_destination_with_options(hash, requester.as_ref())
        };
    let read_host_string = |buf: &[u8]| -> Option<String> {
        let &name_len = buf.get(11)?;
        let start = 12usize;
        let end = start.checked_add(name_len as usize)?;
        let name_bytes = buf.get(start..end)?;
        Some(String::from_utf8_lossy(name_bytes).into_owned())
    };

    match lookup_type {
        I2CP_HOST_LOOKUP_HASH => {
            let Some(hash_bytes) = payload.get(11..43) else {
                return reply(I2CP_HOST_REPLY_FAILURE, None, None);
            };
            let hash: [u8; 32] = hash_bytes.try_into().expect("32 bytes sliced");
            match resolve_hash(&hash) {
                Some(identity) => reply(I2CP_HOST_REPLY_SUCCESS, Some(&identity), None),
                None => reply(I2CP_HOST_REPLY_FAILURE, None, None),
            }
        }
        I2CP_HOST_LOOKUP_HOST => {
            let Some(name) = read_host_string(payload) else {
                return reply(I2CP_HOST_REPLY_FAILURE, None, None);
            };
            let Some(ref cb) = lookup_cb else {
                return reply(I2CP_HOST_REPLY_FAILURE, None, None);
            };
            match cb(&name) {
                Some(crate::ResolvedDest::Identity(dest)) => {
                    reply(I2CP_HOST_REPLY_SUCCESS, Some(&dest), None)
                }
                Some(crate::ResolvedDest::Hash(hash)) => match resolve_hash(&hash) {
                    Some(identity) => reply(I2CP_HOST_REPLY_SUCCESS, Some(&identity), None),
                    None => reply(I2CP_HOST_REPLY_FAILURE, None, None),
                },
                // A lookup still pending answers "not found", and the client retries.
                _ => reply(I2CP_HOST_REPLY_FAILURE, None, None),
            }
        }
        // Under Proposal 167 type 2, a hash lookup also returns the LS2 options
        // mapping.
        I2CP_HOST_LOOKUP_HASH_OPT => {
            let Some(hash_bytes) = payload.get(11..43) else {
                return reply(I2CP_HOST_REPLY_FAILURE, None, None);
            };
            let hash: [u8; 32] = hash_bytes.try_into().expect("32 bytes sliced");
            match resolve_hash_with_opts(&hash) {
                Some((identity, opts)) => {
                    reply(I2CP_HOST_REPLY_SUCCESS, Some(&identity), Some(&opts))
                }
                None => reply(I2CP_HOST_REPLY_LEASESET_LOOKUP_FAILURE, None, None),
            }
        }
        // Under Proposal 167 type 3, a host name lookup also returns the LS2 options
        // mapping. The router must fetch the LeaseSet even when the host name is
        // already in the address book.
        I2CP_HOST_LOOKUP_HOST_OPT => {
            let Some(name) = read_host_string(payload) else {
                return reply(I2CP_HOST_REPLY_FAILURE, None, None);
            };
            let Some(ref cb) = lookup_cb else {
                return reply(I2CP_HOST_REPLY_FAILURE, None, None);
            };
            let target_hash = match cb(&name) {
                Some(crate::ResolvedDest::Identity(dest)) => *dest.ident_hash(),
                Some(crate::ResolvedDest::Hash(hash)) => hash,
                _ => return reply(I2CP_HOST_REPLY_FAILURE, None, None),
            };
            match resolve_hash_with_opts(&target_hash) {
                Some((identity, opts)) => {
                    reply(I2CP_HOST_REPLY_SUCCESS, Some(&identity), Some(&opts))
                }
                None => reply(I2CP_HOST_REPLY_LEASESET_LOOKUP_FAILURE, None, None),
            }
        }
        // Under Proposal 167 type 4, a full destination lookup also returns the LS2
        // options mapping.
        I2CP_HOST_LOOKUP_DEST_OPT => {
            let Some(dest_bytes) = payload.get(11..) else {
                return reply(I2CP_HOST_REPLY_FAILURE, None, None);
            };
            let Some(dest) = IdentityEx::from_bytes(dest_bytes) else {
                return reply(I2CP_HOST_REPLY_FAILURE, None, None);
            };
            match resolve_hash_with_opts(dest.ident_hash()) {
                Some((identity, opts)) => {
                    reply(I2CP_HOST_REPLY_SUCCESS, Some(&identity), Some(&opts))
                }
                None => reply(I2CP_HOST_REPLY_LEASESET_LOOKUP_FAILURE, None, None),
            }
        }
        // Proposal 167: an unsupported lookup type is answered with error code 7.
        _ => reply(I2CP_HOST_REPLY_LOOKUP_TYPE_UNSUPPORTED, None, None),
    }
}

// This section covers the writing of an I2CP message to a client and the reporting of
// its fate.

/// Sends an I2CP message in the standard framing, `[length:4 BE][type:1][payload]`,
/// where the length counts only the payload and the header is a four-byte length
/// followed by a one-byte type.
async fn send_i2cp_message(
    stream: &mut (impl AsyncWriteExt + Unpin),
    msg_type: I2cpMessageType,
    payload: &[u8],
) -> Result<()> {
    let mut header = Vec::with_capacity(5 + payload.len());
    header.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    header.push(msg_type as u8);
    header.extend_from_slice(payload);

    stream.write_all(&header).await?;
    stream.flush().await?;
    Ok(())
}

/// Sends one `MessageStatus`,
/// `[sessionID:2][messageID:4][status:1][size:4][nonce:4]`, to a client connection.
/// The `message_ids` counter is shared with the connection loop so that a spawned
/// final status and an inline admission status never reuse an id.
async fn send_message_status(
    writer: &Arc<tokio::sync::Mutex<tokio::net::tcp::OwnedWriteHalf>>,
    message_ids: &AtomicU32,
    sid: u16,
    status_code: u8,
    nonce: u32,
) -> Result<()> {
    let mut status = Vec::with_capacity(15);
    status.extend_from_slice(&sid.to_be_bytes());
    status.extend_from_slice(&message_ids.fetch_add(1, Ordering::Relaxed).to_be_bytes());
    status.push(status_code);
    status.extend_from_slice(&0u32.to_be_bytes()); // The size field holds four zero bytes in this status.
    status.extend_from_slice(&nonce.to_be_bytes());
    let mut w = writer.lock().await;
    send_i2cp_message(&mut *w, I2cpMessageType::MessageStatus, &status).await
}

// This section gathers the small helpers shared by the bridge and its handlers.

/// Returns the current time in milliseconds since the Unix epoch.
fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(test)]
mod tests;
