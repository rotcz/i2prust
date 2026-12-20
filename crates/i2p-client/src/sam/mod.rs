//! This module implements the SAM (Simplified Anonymous Messaging) protocol, by
//! which a client application borrows the I2P network without carrying its whole
//! stack.
//!
//! SAM is a TCP-based text protocol that knows three kinds of session: STREAM
//! sessions, which are reliable, ordered and TCP-like; DATAGRAM sessions, which
//! are unreliable and packet-based; and RAW sessions, which carry raw I2NP
//! datagrams.
//!
//! ## Protocol Version
//!
//! The bridge answers SAM versions 3.0 through 3.3.
//!
//! ## Wire Format
//!
//! Every SAM message is ASCII text terminated by a newline, and its parameters
//! are space-separated `key=value` pairs.
//!
//! ## References
//!
//! The wire behaviour followed here is that of the I2P SAM v3.3 specification.

use anyhow::{anyhow, Result};
use i2p_core::identity::IdentityEx;
use i2p_crypto::keys::PrivateKey;
use i2p_streaming::stream::{Stream, StreamStatus, StreamingDestination};
use rand::RngExt;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::sync::Mutex as StdMutex;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, RwLock};
use tracing::{debug, error, info, warn};

use crate::{LookupCb, ResolvedDest};
use crate::activity::ListenerActivity;
use crate::datagram::DatagramVersion;
use crate::pump::StreamLease;

// --- Constants ---------------------------------------------------------------

/// This is the lowest SAM protocol version the bridge answers, kept as a
/// `(major, minor)` pair.
///
/// Versions are held as a pair rather than an `f32`, because the former float
/// constants made `HELLO REPLY` print `VERSION=3` for 3.0, an `f32` rendering `3.0`
/// as "3", which strict clients read as a different version.
pub const MIN_SAM_VERSION: (u8, u8) = (3, 0);

/// This is the highest SAM protocol version the bridge answers, the upper bound
/// of the range it is willing to speak.
pub const MAX_SAM_VERSION: (u8, u8) = (3, 3);

/// This table lists the versions offered inside a `MIN=` and `MAX=` range,
/// highest first so that negotiation chooses the newest version both sides can
/// speak.
const SAM_VERSIONS: [(u8, u8); 4] = [(3, 3), (3, 2), (3, 1), (3, 0)];

/// A fresh SAM connection has sixty seconds to send its `HELLO`, and the configured
/// `session_timeout_secs` can only shorten that wait. A socket that completed
/// `HELLO` is never closed for silence: the reference keeps it and probes with
/// `PING`, for killing a live control socket once dropped the client's session and
/// destination every hour.
const SAM_HELLO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// This timeout bounds how long `STREAM CONNECT` waits for the peer's SYN-ACK
/// before answering `TIMEOUT` (decision 5: SAM reports success only once the
/// stream is established, unlike SOCKS and HTTP, which answer on the local open).
const STREAM_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// This constant sets the fallback timer of a `STREAM CONNECT` waiting for its
/// SYN-ACK.
///
/// The status notify normally wakes the wait, since the router's packet path
/// promotes the stream to `Open`; the timer only keeps a bridge alive when nobody
/// else ticks the destination, as in unit tests or an embedded bridge without the
/// router's flush loop. `StreamingDestination::tick_if_due` rate-limits it across
/// every waiter of the destination, so a hundred pending connects do not multiply
/// the full stream walk.
const STREAM_CONNECT_TICK: std::time::Duration = std::time::Duration::from_millis(25);

/// This deadline bounds the writing of a command reply into the client socket.
///
/// The `SESSION CREATE` reply carries the destination's private keys and is several
/// hundred bytes long; a client that asked for a session and then stopped reading
/// its socket used to keep that write, and the process-wide creation lock it was
/// issued under, blocked indefinitely.
const SAM_REPLY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// This limit bounds the bytes an accepting client may send while `STREAM ACCEPT`
/// waits for a peer.
///
/// They were once read into a 64-byte probe and thrown away, which would lose the
/// request of a SAM client that sends before the peer connects. The buffer is
/// bounded, and once it is full the reader stops polling the socket: TCP
/// backpressure holds the rest until the stream exists.
const MAX_EARLY_STREAM_BYTES: usize = 64 * 1024;

/// A SAM bridge listens on this port by default.
pub const SAM_DEFAULT_PORT: u16 = 7656;

/// A SAM command line may be at most 8192 bytes long, the published socket
/// buffer size; a longer line closes the connection.
pub const MAX_SAM_LINE: usize = 8192;

/// Serialises `SESSION CREATE` from the duplicate-ID check through destination
/// creation and registration.
///
/// The destination is allocated between the check and the insert, so without this
/// lock two sockets could both pass the check and the second `create_session` would
/// replace the first's hosted destination and streaming endpoint before the
/// duplicate could be noticed. Creating a session is rare and already CPU-bound,
/// unlike the stream paths.
static SESSION_CREATE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The maximum size of a SAM DATAGRAM payload accepted from or returned to a
/// client is 31744 bytes, or 31 KiB, the client-facing SAM limit; the datagram
/// *wire* limit is [`crate::datagram::MAX_DATAGRAM_SIZE`], 32768 bytes.
pub const MAX_SAM_DATAGRAM_SIZE: usize = 31744;

/// The largest RAW payload that the bridge will carry.
pub const MAX_RAW_SIZE: usize = 31744;

/// A single packet carries at most this many bytes of STREAM payload.
pub const MAX_STREAM_PAYLOAD: usize = 16384;

/// The bridge serves this many concurrent SAM connections before new accepts are
/// dropped (an unbounded `tokio::spawn` per accepted socket exhausts file
/// descriptors).
const MAX_CONCURRENT_CONNECTIONS: usize = 128;

/// This constant sets the depth of the inbound datagram queue per DATAGRAM or RAW
/// session.
///
/// The queue was once unbounded, so a client that stopped reading its SAM socket,
/// or a blocked `STREAM FORWARD` push on the same writer, made the router buffer
/// datagrams without limit. SAM datagrams are UDP-like: when the queue is full the
/// datagram is dropped, with a `debug!` record, rather than growing memory or
/// blocking the router's delivery path.
pub const SAM_DATAGRAM_QUEUE_DEPTH: usize = 512;

/// One `STREAM FORWARD` acceptor keeps this many forward slots dialing at once.
///
/// An accepted stream has exactly one owner and can never go back to the queue, so
/// the acceptor takes one only when a slot is free; the rest stay queued, where the
/// destination bounds and expires them.
const MAX_SAM_FORWARD_IN_FLIGHT: usize = 64;

/// This duration is the bounded wait of a `STREAM ACCEPT` or `STREAM FORWARD`
/// acceptor: a wakeup arrives as soon as a stream is queued, and the wait is only
/// the safety net.
const SAM_ACCEPT_IDLE: std::time::Duration = std::time::Duration::from_secs(1);

/// This deadline bounds the dialing of the local receiver of a forwarded stream.
/// The dial is triggered by an I2P peer, so an unresponsive target must not hold a
/// forward slot forever.
const SAM_FORWARD_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// This deadline bounds the payload that follows a DATAGRAM or RAW SEND header. The
/// length is announced by the command line, so a client that sent only the header
/// once pinned the session socket and its buffers forever.
const SAM_DATAGRAM_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

const SAM_NAMING_LOOKUP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
const SAM_NAMING_LOOKUP_POLL: std::time::Duration = std::time::Duration::from_millis(200);

// --- SAM Session Types ------------------------------------------------------

/// This enum names the type of a SAM session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SamSessionType {
    /// This variant carries a reliable, ordered stream, TCP-like in its guarantees.
    Stream,
    /// This variant carries unreliable datagrams, packet-based and UDP-like.
    Datagram,
    /// This variant carries raw I2NP datagrams in their bare form.
    Raw,
}

impl SamSessionType {
    #[allow(clippy::should_implement_trait)] // The inherent name mirrors the SAM command spelling.
    pub fn from_str(s: &str) -> Option<Self> {
        Self::parse_style(s).map(|(t, _)| t)
    }

    /// Parses a SAM session style into the session type and its datagram version:
    /// `STREAM`, `DATAGRAM` or `DATAGRAM1` for V1, `DATAGRAM2`, `DATAGRAM3`, and
    /// `RAW`, where an unknown suffix yields `INVALID_STYLE`.
    pub fn parse_style(s: &str) -> Option<(Self, DatagramVersion)> {
        match s.to_uppercase().as_str() {
            "STREAM" => Some((Self::Stream, DatagramVersion::V1)),
            "DATAGRAM" | "DATAGRAM1" => Some((Self::Datagram, DatagramVersion::V1)),
            "DATAGRAM2" => Some((Self::Datagram, DatagramVersion::V2)),
            "DATAGRAM3" => Some((Self::Datagram, DatagramVersion::V3)),
            "RAW" => Some((Self::Raw, DatagramVersion::V1)),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Stream => "STREAM",
            Self::Datagram => "DATAGRAM",
            Self::Raw => "RAW",
        }
    }
}

// --- SAM Socket State -------------------------------------------------------

/// This enum records the state of a SAM socket connection.
///
/// A stream socket has no state of its own: `STREAM CONNECT` and `STREAM ACCEPT`
/// pump until the stream ends and the connection is closed with it, so there is no
/// "connected" command mode between the pump and EOF.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SamSocketState {
    /// The socket waits for `HELLO` in this initial state.
    New,
    /// After `HELLO` the socket stands ready for `SESSION CREATE` or `STREAM
    /// FORWARD`.
    Ready,
    /// A session has been created, and the socket waits for commands.
    SessionReady,
    /// The socket is in forwarding mode.
    Forward,
    /// The socket is terminating.
    Terminated,
}

// --- SAM Session ------------------------------------------------------------

/// A SAM session manages a single client's I2P destination and its streams.
pub struct SamSession {
    /// The client chooses this session ID.
    pub id: String,
    /// This field holds a monotonic registration generation.
    ///
    /// Two sockets may pass the "ID already taken" check concurrently while their
    /// destinations are still being created. The generation ties the registration
    /// and the later cleanup to *this* attempt, so a late duplicate attempt can
    /// neither replace the winner nor remove the next session the same client opens
    /// under the same ID.
    pub generation: u64,
    /// The session type is the one requested by `STYLE=`.
    pub session_type: SamSessionType,
    /// This is the local destination identity of the session.
    pub local_dest: Option<IdentityEx>,
    /// The local destination private key is retained for non-transient sessions.
    pub local_private_key: Option<PrivateKey>,
    /// The destination is transient, that is, ephemeral, when this flag is set.
    pub is_transient: bool,
    /// Single-threaded mode is selected by this flag.
    pub is_single_threaded: bool,
    /// Message delivery uses I2CP when this flag is set.
    pub use_i2cp: bool,
    /// A STREAM session keeps its streaming destination here.
    pub streaming_dest: Option<Arc<Mutex<StreamingDestination>>>,
    /// A STREAM session keeps its active streams here.
    pub streams: Arc<Mutex<HashMap<u32, Arc<StdMutex<Stream>>>>>,
    /// This channel is the sending end of this session's datagram inbound queue, into
    /// which the router's registered receiver feeds datagrams; it is `None` for STREAM
    /// sessions. Bounded at [`SAM_DATAGRAM_QUEUE_DEPTH`], with the receiver dropping
    /// datagrams when the queue is full.
    pub datagram_tx: Option<tokio::sync::mpsc::Sender<SamDatagram>>,
    /// The session records its creation time here.
    pub created_at: u64,
    /// The session records the time of its most recent activity here.
    pub last_activity: u64,
    /// The name of the inbound tunnel pool is kept here.
    pub inbound_pool: Option<String>,
    /// The name of the outbound tunnel pool is kept here.
    pub outbound_pool: Option<String>,
    /// The signature type of the destination is recorded here.
    pub sig_type: u16,
    /// The I2CP options of the session are collected here.
    pub i2cp_options: HashMap<String, String>,
}

impl SamSession {
    pub fn new(id: String, session_type: SamSessionType) -> Self {
        static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);
        Self {
            id,
            generation: NEXT_GENERATION.fetch_add(1, Ordering::Relaxed),
            session_type,
            local_dest: None,
            local_private_key: None,
            is_transient: true,
            is_single_threaded: false,
            use_i2cp: false,
            streaming_dest: None,
            streams: Arc::new(Mutex::new(HashMap::new())),
            datagram_tx: None,
            created_at: now_ms(),
            last_activity: now_ms(),
            inbound_pool: None,
            outbound_pool: None,
            sig_type: 7, // The default signature type is EdDSA-SHA512-Ed25519.
            i2cp_options: HashMap::new(),
        }
    }

    pub fn update_activity(&mut self) {
        self.last_activity = now_ms();
    }
}

/// Registers `session` under its ID unless that ID is already taken.
///
/// The pre-check in the command loop gives a clean `DUPLICATED_ID` reply for the
/// common case, but this check is the authority, because two sockets can pass the
/// first check concurrently while their destinations are being created. The loser
/// keeps its own destination and must clean it up itself.
fn register_sam_session(
    sessions: &mut HashMap<String, SamSession>,
    session: SamSession,
) -> bool {
    if sessions.contains_key(&session.id) {
        return false;
    }
    sessions.insert(session.id.clone(), session);
    true
}

/// Removes `id` only when it still belongs to `generation`.
///
/// `generation` is `None` when the connection never registered a session, and such
/// a cleanup must not remove an entry another connection created. Keeping the
/// comparison also means that a late cleanup of an old socket cannot remove the new
/// session the same client opened under the same ID.
fn unregister_sam_session(
    sessions: &mut HashMap<String, SamSession>,
    id: &str,
    generation: Option<u64>,
) -> bool {
    let Some(generation) = generation else {
        return false;
    };
    match sessions.get(id) {
        Some(session) if session.generation == generation => {
            sessions.remove(id);
            true
        }
        _ => false,
    }
}

// --- Session observability --------------------------------------------------

/// The live SAM sessions, cloned out of [`SamBridge`] so that the router can list
/// them while the accept loop owns the bridge.
#[derive(Clone, Default)]
pub struct SamSessionTable {
    sessions: Arc<RwLock<HashMap<String, SamSession>>>,
}

/// This structure describes one live session in the shape that the router's `GET
/// /api/bridges` endpoint reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SamSessionSnapshot {
    /// The client chooses this session id in `SESSION CREATE ID=`.
    pub id: String,
    /// The session style is one of `STREAM`, `DATAGRAM` or `RAW`.
    pub style: &'static str,
    /// The public `.b32.i2p` address of the session destination is recorded here.
    pub address: Option<String>,
    /// The destination is ephemeral when neither `DESTINATION=` nor a named session
    /// was given.
    pub transient: bool,
    /// The number of seconds since the session was created is kept here.
    pub age_secs: u64,
    /// The number of seconds since the last protocol activity is kept here.
    pub idle_secs: u64,
}

impl SamSessionTable {
    /// Takes a snapshot of every live session, sorted by id so that the console
    /// table does not reshuffle between polls.
    pub async fn snapshot(&self) -> Vec<SamSessionSnapshot> {
        let now = now_ms();
        let sessions = self.sessions.read().await;
        let mut rows: Vec<SamSessionSnapshot> = sessions
            .values()
            .map(|s| SamSessionSnapshot {
                id: s.id.clone(),
                style: s.session_type.as_str(),
                address: s
                    .local_dest
                    .as_ref()
                    .map(|d| crate::b32_address(d.ident_hash())),
                transient: s.is_transient,
                age_secs: now.saturating_sub(s.created_at) / 1000,
                idle_secs: now.saturating_sub(s.last_activity) / 1000,
            })
            .collect();
        rows.sort_by(|a, b| a.id.cmp(&b.id));
        rows
    }
}

// --- SAM Bridge -------------------------------------------------------------

/// This structure holds the configuration of the SAM bridge.
#[derive(Debug, Clone)]
pub struct SamConfig {
    /// The bridge listens only when this flag is enabled.
    pub enabled: bool,
    /// The SAM TCP listener binds to this address.
    pub bind_address: String,
    /// The SAM TCP listener accepts connections on this port.
    pub port: u16,
    /// The idle timeout of the SAM socket is expressed in seconds, and `0` disables
    /// the timeout altogether.
    pub session_timeout_secs: u64,
    /// Anonymous, transient sessions are allowed when this flag is set.
    pub allow_anonymous: bool,
    /// Clients must authenticate when this flag is set.
    pub require_auth: bool,
    /// This token is checked whenever authentication is required.
    pub auth_token: String,
    /// This path names the file of named destinations, a `sam.keys` keystore whose
    /// lines pair a name with saved keys: `DESTINATION=<name>` re-uses the saved
    /// destination, while an unknown name generates a new destination and persists it.
    /// An empty path disables persistence.
    pub destination_keys_file: String,
    /// This list holds the local ports of the router's own services, among them the
    /// console, bridges and proxies, that `STREAM FORWARD` must not target:
    /// forwarded connections are triggered by I2P peers, so a router port here
    /// would expose the control interfaces to the network (SSRF).
    pub protected_ports: Vec<u16>,
}

impl Default for SamConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            bind_address: "127.0.0.1".to_string(),
            port: SAM_DEFAULT_PORT,
            session_timeout_secs: 3600,
            allow_anonymous: true,
            require_auth: false,
            auth_token: String::new(),
            destination_keys_file: "sam.keys".to_string(),
            protected_ports: crate::DEFAULT_ROUTER_SERVICE_PORTS.to_vec(),
        }
    }
}

/// This structure describes an inbound SAM datagram as the router-side receiver
/// delivers it, with the sender and receiver details that the wire style can
/// supply.
#[derive(Debug, Clone)]
pub struct SamDatagram {
    /// This field carries the full sender identity bytes for datagram1 and datagram2,
    /// and for datagram3 when the sender's lease set was known; the field is empty
    /// when the sender is unknown.
    pub from_identity: Vec<u8>,
    /// This field carries the sender destination hash.
    pub from_hash: [u8; 32],
    /// This field carries the sender port, the `fromPort` of I2CP.
    pub from_port: u16,
    /// This field carries the receiver port, the `toPort` of I2CP.
    pub to_port: u16,
    /// The application payload follows in this field.
    pub payload: Vec<u8>,
    /// A raw datagram of protocol 18 carries no sender information.
    pub raw: bool,
}

/// The router backend creates a session destination of this shape.
pub struct SamCreatedSession {
    /// This is the local destination identity of the session, returned to the
    /// client.
    pub destination: IdentityEx,
    /// The router owns this streaming endpoint, which is present for STREAM
    /// sessions.
    pub streaming: Arc<Mutex<StreamingDestination>>,
    /// This is the `PrivateKeys` blob `[identity][encryption priv][signing priv]`,
    /// base64-encoded for the `SESSION STATUS ... DESTINATION=` reply.
    pub private_keys: Vec<u8>,
}

/// This enum states why a SAM session destination could not be created.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SamCreateError {
    /// The destination is already hosted by a live session, reported as
    /// `DUPLICATED_DEST`.
    ///
    /// The existing destination must be left **untouched**: replacing it killed the
    /// first session's routing, and the follow-up cleanup removed the destination
    /// altogether.
    DuplicateDest,
    /// Any other local failure, such as a bad key blob or a backend that has gone
    /// away.
    Refused,
}

/// This trait describes a router-provided SAM backend.
///
/// Without a backend the bridge runs standalone, with sessions allocated locally
/// but unable to route. With a backend, sessions are registered with the router's
/// live destination pipeline: inbound ratchet routing, lease set publication to
/// floodfills, the streaming flush loop and, for DATAGRAM and RAW sessions, a
/// datagram service whose receiver feeds the session socket.
pub trait SamBackend: Send + Sync {
    /// Creates a session destination. `requested` is the `PrivateKeys` blob parsed
    /// from `DESTINATION=` for persistent sessions, while `None` asks for a transient
    /// destination. `kind` selects the service set: DATAGRAM and RAW sessions receive
    /// a datagram service whose default receiver pushes into `datagram_inbound`,
    /// registered as the port-0 receiver of the TCP path. The queue is bounded, and
    /// the receiver must drop datagrams instead of blocking when it is full.
    /// `publish_leaseset` reflects the `i2cp.dontPublishLeaseSet=true` option, which
    /// sets it to `false`: the destination keeps its leases for attaching to New
    /// Sessions, but nothing is stored in the NetDB.
    fn create_session(
        &self,
        name: &str,
        requested: Option<&[u8]>,
        kind: SamSessionType,
        datagram_inbound: Option<tokio::sync::mpsc::Sender<SamDatagram>>,
        publish_leaseset: bool,
    ) -> Result<SamCreatedSession, SamCreateError>;

    /// This method is a variant of [`Self::create_session`] that receives the
    /// parsed SAM and I2CP session options (`inbound.length`, `outbound.length`,
    /// `inbound.quantity`, `outbound.quantity`, and so on), and by default
    /// delegates to [`Self::create_session`].
    fn create_session_with_options(
        &self,
        name: &str,
        requested: Option<&[u8]>,
        kind: SamSessionType,
        datagram_inbound: Option<tokio::sync::mpsc::Sender<SamDatagram>>,
        publish_leaseset: bool,
        _options: &HashMap<String, String>,
    ) -> Result<SamCreatedSession, SamCreateError> {
        self.create_session(name, requested, kind, datagram_inbound, publish_leaseset)
    }

    /// Drops a session destination when its SAM connection has closed.
    fn destroy_session(&self, hash: &[u8; 32]);

    /// Sends one DATAGRAM or RAW payload through the router's destination pipeline.
    ///
    /// Delivery is fire-and-forget above a bounded admission: `Ok` means the
    /// payload was queued for a send task, not that it reached the network, while
    /// `Err` is a local drop, caused by an exhausted send budget, a destination
    /// that is gone or an invalid envelope. A refusal must not end the SAM socket,
    /// for UDP has no delivery promise to break.
    #[allow(clippy::too_many_arguments)]
    fn send_datagram(
        &self,
        from_hash: &[u8; 32],
        to_hash: &[u8; 32],
        version: DatagramVersion,
        from_port: u16,
        to_port: u16,
        payload: &[u8],
        raw: bool,
    ) -> Result<()>;

    /// This method performs the Proposal 167 lookup used by `NAMING LOOKUP ...
    /// OPTIONS=true`: it looks up the LeaseSet for `target` and returns `(identity,
    /// ls2_options)`, or `None` when the LeaseSet is not yet available, which triggers
    /// a private lookup when `requester` is present.
    fn resolve_leaseset_options(
        &self,
        _target: &[u8; 32],
        _requester: Option<&[u8; 32]>,
    ) -> Option<(IdentityEx, Vec<(String, String)>)> {
        None
    }

    /// Resolves a 32-byte destination hash to its full [`IdentityEx`].
    /// When `network_lookup` is `true` and the destination is not cached, the
    /// backend may spawn an asynchronous NetDB LeaseSet lookup and return
    /// [`crate::DestinationResolve::Pending`].
    fn resolve_destination(
        &self,
        target: &[u8; 32],
        requester: Option<&[u8; 32]>,
        _network_lookup: bool,
    ) -> crate::DestinationResolve {
        match self.resolve_leaseset_options(target, requester) {
            Some((id, _)) => crate::DestinationResolve::Found(id),
            None => crate::DestinationResolve::NotFound,
        }
    }
}

/// This store holds named persistent destinations, kept in a `sam.keys` keystore as
/// `name=base64(PrivateKeys blob)` lines.
///
/// A `DESTINATION=<value>` that is neither `TRANSIENT` nor a decodable blob is
/// looked up here; a hit re-uses the saved keys, and a miss generates a fresh
/// destination which is saved under the name when creation succeeds. The keystore
/// is a convenience of the reference behaviour rather than a form the wire
/// protocol itself defines.
pub struct SamKeyStore {
    path: std::path::PathBuf,
    /// Serialises the read-merge-write of the file between writers. It is a `std`
    /// mutex held only inside [`Self::put`] and never across an `await`, and the
    /// write itself runs on a blocking worker, because the global
    /// `SESSION_CREATE_LOCK` must not be held through file I/O.
    write_lock: std::sync::Mutex<()>,
}

impl SamKeyStore {
    /// This constructor creates a store backed by `path`, where an empty path disables
    /// persistence.
    pub fn new(path: impl Into<std::path::PathBuf>) -> Self {
        Self {
            path: path.into(),
            write_lock: std::sync::Mutex::new(()),
        }
    }

    /// Persistence is configured when a non-empty path has been supplied.
    pub fn enabled(&self) -> bool {
        !self.path.as_os_str().is_empty()
    }

    /// Whether `name` can be stored.
    ///
    /// The file holds `name=base64` lines, so a `=`, a line break or any whitespace
    /// inside a name makes the line parse as a different entry on the next load;
    /// the former code wrote such a name verbatim and corrupted the record of a
    /// second name.
    pub fn valid_name(name: &str) -> bool {
        !name.is_empty()
            && name.len() <= 255
            && !name
                .chars()
                .any(|c| c == '=' || c == '\r' || c == '\n' || c.is_whitespace())
    }

    fn load(&self) -> HashMap<String, String> {
        let Ok(text) = std::fs::read_to_string(&self.path) else {
            return HashMap::new();
        };
        text.lines()
            .filter_map(|line| {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    return None;
                }
                let (name, value) = line.split_once('=')?;
                Some((name.trim().to_string(), value.trim().to_string()))
            })
            .collect()
    }

    /// Looks a name up and returns the decoded `PrivateKeys` blob, if the name is
    /// present.
    pub fn get(&self, name: &str) -> Option<Vec<u8>> {
        if !self.enabled() {
            return None;
        }
        let blob = self.load().remove(name)?;
        i2p_core::i2p_base64::decode(&blob).ok()
    }

    /// Persists `blob` under `name`, rewriting the file while keeping the other
    /// names.
    ///
    /// Invalid names are refused instead of written, for one such line would make the
    /// whole entry unreadable on the next load.
    pub fn put(&self, name: &str, blob: &[u8]) {
        if !self.enabled() {
            return;
        }
        if !Self::valid_name(name) {
            warn!(
                path = %self.path.display(),
                "SAM: refusing to persist a named destination with an invalid name"
            );
            return;
        }
        // A concurrent `put` from another session would otherwise lose one of the two
        // entries: both would read, both would rewrite, and the later would win.
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut map = self.load();
        map.insert(name.to_string(), i2p_core::i2p_base64::encode(blob));
        let mut out = String::from("# SAM named destinations (Java sam.keys format)\n");
        for (name, value) in map {
            out.push_str(&format!("{name}={value}\n"));
        }
        // The file holds the private keys of every named destination, so it is
        // written owner-only (0600) and atomically.
        if let Err(e) = i2p_crypto::secure_file::write_secret(&self.path, out.as_bytes()) {
            warn!(
                path = %self.path.display(),
                error = %e,
                "SAM: cannot write the destination keystore"
            );
        }
    }
}

/// The SAM bridge accepts TCP connections and speaks the SAM protocol.
pub struct SamBridge {
    config: SamConfig,
    sessions: Arc<RwLock<HashMap<String, SamSession>>>,
    /// This counter tracks the open client connections, read by the router through
    /// [`Self::activity`].
    activity: ListenerActivity,
    /// This callback looks up destinations for the bridge.
    lookup_callback: Option<LookupCb>,
    /// The router backend allocates destinations and routes them, and it is `None` in
    /// standalone mode.
    backend: Option<Arc<dyn SamBackend>>,
    /// The keystore of named destinations is held here.
    key_store: Arc<SamKeyStore>,
}

impl SamBridge {
    /// Creates a new SAM bridge.
    pub fn new(config: SamConfig) -> Self {
        let key_store = Arc::new(SamKeyStore::new(config.destination_keys_file.clone()));
        Self {
            config,
            sessions: Arc::new(RwLock::new(HashMap::new())),
            activity: ListenerActivity::default(),
            lookup_callback: None,
            backend: None,
            key_store,
        }
    }

    /// This handle lets the router list the live sessions without taking the bridge
    /// away from its accept loop.
    pub fn sessions(&self) -> SamSessionTable {
        SamSessionTable {
            sessions: self.sessions.clone(),
        }
    }

    /// The counters of live client connections are kept here.
    pub fn activity(&self) -> ListenerActivity {
        self.activity.clone()
    }

    /// Attaches the router backend, which provides destination allocation and live
    /// routing.
    pub fn set_backend(&mut self, backend: Arc<dyn SamBackend>) {
        self.backend = Some(backend);
    }

    /// Installs a callback for looking up destinations.
    pub fn set_lookup_callback<F>(&mut self, callback: F)
    where
        F: Fn(&str) -> Option<ResolvedDest> + Send + Sync + 'static,
    {
        self.lookup_callback = Some(Arc::new(callback));
    }

    /// Starts the SAM bridge listener.
    pub async fn run(&self) -> Result<()> {
        if !self.config.enabled {
            info!("SAM bridge is disabled");
            return Ok(());
        }

        let addr = format!("{}:{}", self.config.bind_address, self.config.port);
        let listener = TcpListener::bind(&addr).await?;
        info!(addr = %addr, "SAM bridge started");

        let sessions = self.sessions.clone();
        let config = self.config.clone();
        let lookup_cb = self.lookup_callback.clone();
        let backend = self.backend.clone();
        let key_store = self.key_store.clone();
        let activity = self.activity.clone();
        let limiter = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_CONNECTIONS));

        loop {
            match listener.accept().await {
                Ok((stream, peer_addr)) => {
                    // Nagle would delay the SAM status lines and forwarded segments
                    // by the delayed-ACK window.
                    let _ = stream.set_nodelay(true);
                    let Ok(permit) = limiter.clone().try_acquire_owned() else {
                        debug!(peer = %peer_addr, "SAM: connection limit reached, dropping");
                        activity.rejected();
                        drop(stream);
                        continue;
                    };
                    info!(peer = %peer_addr, "SAM connection accepted");
                    let sessions = sessions.clone();
                    let config = config.clone();
                    let lookup_cb = lookup_cb.clone();
                    let backend = backend.clone();
                    let key_store = key_store.clone();
                    let activity = activity.clone();

                    tokio::spawn(async move {
                        let _connection = activity.accepted();
                        let _permit = permit;
                        if let Err(e) =
                            handle_sam_connection(stream, sessions, config, lookup_cb, backend, key_store)
                                .await
                        {
                            warn!(peer = %peer_addr, error = %e, "SAM connection error");
                        }
                    });
                }
                Err(e) => {
                    error!(error = %e, "SAM accept error");
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
            }
        }
    }
}

// --- Connection Handler -----------------------------------------------------

/// The parameter keys whose SAM values must never reach a log line: `DESTINATION`
/// carries a full `PrivateKeys` blob, the base64 of the private destination, while
/// `PASSWORD` and `TOKEN` carry credentials.
const SAM_SECRET_KEYS: [&str; 3] = ["DESTINATION", "PASSWORD", "TOKEN"];

/// Redacts the secret values of a SAM command line before it is logged.
///
/// The `debug!` output lands in the in-memory ring buffer served by `/api/logs` and
/// `/api/diagnostics/export`, so a raw command would leak the private keys of every
/// session created with an explicit `DESTINATION=`. `DESTINATION=TRANSIENT` is not
/// a secret and is kept verbatim.
fn redact_sam_command(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    for (i, part) in line.split_whitespace().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        match part.split_once('=') {
            Some((key, value))
                if !value.is_empty()
                    && !value.eq_ignore_ascii_case("TRANSIENT")
                    && SAM_SECRET_KEYS.iter().any(|k| key.eq_ignore_ascii_case(k)) =>
            {
                out.push_str(key);
                out.push_str("=<redacted>");
            }
            _ => out.push_str(part),
        }
    }
    out
}

/// Handles a single SAM TCP connection.
async fn handle_sam_connection(
    mut stream: TcpStream,
    sessions: Arc<RwLock<HashMap<String, SamSession>>>,
    config: SamConfig,
    lookup_cb: Option<LookupCb>,
    backend: Option<Arc<dyn SamBackend>>,
    key_store: Arc<SamKeyStore>,
) -> Result<()> {
    // This is the address from which the SAM client connected: `STREAM FORWARD`
    // defaults its receiver host to this address when `HOST=` is absent, as the
    // reference does when it reads the socket's remote endpoint.
    let peer_addr = stream.peer_addr().ok();
    let (reader, mut writer) = stream.split();
    let mut reader = BufReader::new(reader);

    // --- State -----------------------------------------------------------------
    let mut state = SamSocketState::New;
    let mut session_id = String::new();
    // This field holds the SAM protocol version negotiated in `HELLO VERSION`,
    // `(3, 3)` when the client sends no bounds. From SAM 3.2 onward the incoming-stream
    // destination line carries `FROM_PORT` and `TO_PORT`.
    let mut sam_version: (u8, u8) = MAX_SAM_VERSION;
    // This variable holds the generation of the session this socket registered, if
    // any.
    let mut session_generation: Option<u64> = None;
    let mut session_type = SamSessionType::Stream;
    let mut is_transient = true;
    let mut local_dest: Option<IdentityEx> = None;
    let mut local_priv_key: Option<PrivateKey> = None;
    let mut sig_type: u16 = 7;
    let mut inbound_pool: Option<String> = None;
    let mut outbound_pool: Option<String> = None;
    let mut i2cp_options: HashMap<String, String> = HashMap::new();
    let mut is_single_threaded = false;
    let mut use_i2cp = false;

    // This handle names the active `STREAM FORWARD` acceptor, aborted when the SAM
    // socket closes.
    let mut forward_task: Option<tokio::task::JoinHandle<()>> = None;

    // This map holds the open streams, kept for STREAM sessions.
    let mut stream_sessions: HashMap<u32, Arc<StdMutex<Stream>>> = HashMap::new();
    let mut streaming_dest: Option<Arc<Mutex<StreamingDestination>>> = None;
    let mut created_streaming: Option<Arc<Mutex<StreamingDestination>>> = None;
    // This field holds the `PrivateKeys` blob of the current session, sent in the
    // SESSION CREATE reply.
    let mut private_keys_blob: Option<Vec<u8>> = None;

    // For DATAGRAM and RAW sessions, the router-side receiver feeds this queue,
    // and the session records its datagram version (`DATAGRAM1`, `DATAGRAM2` or
    // `DATAGRAM3`).
    let (datagram_tx, mut datagram_rx) =
        tokio::sync::mpsc::channel::<SamDatagram>(SAM_DATAGRAM_QUEUE_DEPTH);
    let mut datagram_version = DatagramVersion::V1;
    // Inbound datagrams are pushed asynchronously as soon as a DATAGRAM or RAW
    // session exists on this socket; the receiver writes on arrival, since SAM v3
    // has no receive command.
    let mut push_datagrams = false;

    // The server-side buffer for command-line assembly. `fill_buf` is cancel safe,
    // since nothing is consumed on cancellation, so a datagram push racing a command
    // read can never lose client bytes, unlike `read_line`, which may already have
    // consumed a partial line into its String.
    let mut pending: Vec<u8> = Vec::new();

    // The idle timeout of the SAM socket once applied to the whole connection
    // dropped an idle control socket after `session_timeout_secs`, an hour by
    // default, losing the client's session and destination. Only the wait for
    // `HELLO` is bounded now (60 s, the reference handshake timeout); a socket that
    // completed the handshake stays until the client closes it, sends `PING` or an
    // error occurs.
    let hello_timeout = if config.session_timeout_secs == 0 {
        SAM_HELLO_TIMEOUT
    } else {
        SAM_HELLO_TIMEOUT.min(std::time::Duration::from_secs(config.session_timeout_secs))
    };
    // The first line is the only read that carries a deadline.
    let mut read_timeout = Some(hello_timeout);

    loop {
        let mut eof = false;
        let line: String = 'read: loop {
            if let Some(pos) = pending.iter().position(|&b| b == b'\n') {
                let bytes: Vec<u8> = pending.drain(..=pos).collect();
                break 'read String::from_utf8_lossy(&bytes[..bytes.len() - 1]).into_owned();
            }
            if push_datagrams {
                tokio::select! {
                    r = fill_buf_with_idle(&mut reader, read_timeout) => {
                        let chunk = match r {
                            Ok(c) => c,
                            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                                debug!("SAM socket idle timeout");
                                eof = true;
                                break 'read String::new();
                            }
                            Err(e) => {
                                // A reset control socket must take the same path as
                                // EOF: the cleanup below destroys the session and
                                // frees its hash. Returning early leaked the
                                // registration, and the next SESSION CREATE with
                                // the same ID then failed with DUPLICATED_ID (the
                                // w34 cross-router run).
                                warn!(error = %e, "SAM read error; closing connection");
                                eof = true;
                                break 'read String::new();
                            }
                        };
                        if chunk.is_empty() {
                            eof = true;
                            break 'read String::new();
                        }
                        // Take only up to the first newline and leave any payload bytes
                        // buffered for the SEND handlers.
                        let take = chunk
                            .iter()
                            .position(|&b| b == b'\n')
                            .map(|p| p + 1)
                            .unwrap_or(chunk.len());
                        pending.extend_from_slice(&chunk[..take]);
                        reader.consume(take);
                        if pending.len() > MAX_SAM_LINE {
                            warn!(len = pending.len(), "SAM command line too long");
                            eof = true;
                            break 'read String::new();
                        }
                    }
                    maybe = datagram_rx.recv() => {
                        if let Some(d) = maybe {
                            push_inbound_datagram(&mut writer, &d, datagram_version).await?;
                        }
                    }
                }
            } else {
                let chunk = match fill_buf_with_idle(&mut reader, read_timeout).await {
                    Ok(c) => c,
                    Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                        debug!("SAM socket idle timeout");
                        eof = true;
                        break 'read String::new();
                    }
                    Err(e) => {
                        // As in the select! arm above, a hard read error counts as EOF for cleanup
                        // purposes; otherwise the session leaks.
                        warn!(error = %e, "SAM read error; closing connection");
                        eof = true;
                        break 'read String::new();
                    }
                };
                if chunk.is_empty() {
                    eof = true;
                    break 'read String::new();
                }
                let take = chunk
                    .iter()
                    .position(|&b| b == b'\n')
                    .map(|p| p + 1)
                    .unwrap_or(chunk.len());
                pending.extend_from_slice(&chunk[..take]);
                reader.consume(take);
                if pending.len() > MAX_SAM_LINE {
                    warn!(len = pending.len(), "SAM command line too long");
                    eof = true;
                    break 'read String::new();
                }
            }
        };
        if eof {
            debug!("SAM connection closed by peer");
            break;
        }

        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        debug!(
            state = ?state,
            line = %redact_sam_command(trimmed),
            "SAM received"
        );

        match state {
            SamSocketState::New => {
                if trimmed.starts_with("HELLO") {
                    sam_version = handle_hello(trimmed, &mut writer, &config).await?;
                    state = SamSocketState::Ready;
                    // From here the socket is a live control channel, with no read
                    // deadline.
                    read_timeout = None;
                } else {
                    send_sam_reply(&mut writer, "HELLO", "RESULT", "INVALID_KEY").await?;
                    break;
                }
            }
            SamSocketState::Ready => {
                if trimmed.starts_with("SESSION CREATE") {
                    // Everything up to the registration runs under the process-wide
                    // creation lock, because destination allocation must not race
                    // another attempt with the same ID; every socket write happens
                    // *after* the lock is released, since a client that stops
                    // reading would otherwise stop all other SESSION CREATEs and
                    // the session cleanup.
                    let requested_id = sam_param(trimmed, "ID=")
                        .map(str::to_string)
                        .unwrap_or_else(|| session_id.clone());
                    let mut failure: Option<String> = None;
                    let mut success_blob: Option<Vec<u8>> = None;
                    let mut pending_persist: Option<(String, Vec<u8>)> = None;
                    {
                        let _create_guard = SESSION_CREATE_LOCK.lock().await;
                        // The session ID is checked before anything is allocated (`DUPLICATED_ID`),
                        // and the destination after allocation (`DUPLICATED_DEST`).
                        if sessions.read().await.contains_key(&requested_id) {
                            failure = Some("DUPLICATED_ID".to_string());
                        } else {
                            let result = handle_session_create(
                                trimmed,
                                &mut session_id,
                                &mut session_type,
                                &mut is_transient,
                                &mut local_dest,
                                &mut local_priv_key,
                                &mut sig_type,
                                &mut inbound_pool,
                                &mut outbound_pool,
                                &mut i2cp_options,
                                &mut is_single_threaded,
                                &mut use_i2cp,
                                &lookup_cb,
                                &backend,
                                &key_store,
                                &mut created_streaming,
                                &mut private_keys_blob,
                                &mut pending_persist,
                                &mut datagram_version,
                                &datagram_tx,
                            )
                            .await?;

                            if result == "OK" {
                                let mut session =
                                    SamSession::new(session_id.clone(), session_type);
                                session.local_dest = local_dest.clone();
                                session.local_private_key = local_priv_key.clone();
                                session.is_transient = is_transient;
                                session.is_single_threaded = is_single_threaded;
                                session.use_i2cp = use_i2cp;
                                session.inbound_pool = inbound_pool.clone();
                                session.outbound_pool = outbound_pool.clone();
                                session.sig_type = sig_type;
                                session.i2cp_options = i2cp_options.clone();

                                if session_type == SamSessionType::Stream {
                                    let sd = created_streaming.clone().unwrap_or_else(|| {
                                        Arc::new(Mutex::new(StreamingDestination::new()))
                                    });
                                    session.streaming_dest = Some(sd.clone());
                                    streaming_dest = Some(sd);
                                }

                                if matches!(
                                    session_type,
                                    SamSessionType::Datagram | SamSessionType::Raw
                                ) {
                                    session.datagram_tx = Some(datagram_tx.clone());
                                    push_datagrams = true;
                                }

                                let generation = session.generation;
                                let registered = {
                                    let mut map = sessions.write().await;
                                    register_sam_session(&mut map, session)
                                };
                                if !registered {
                                    // The creation lock makes this unreachable within one
                                    // process; the generation check stays the authority
                                    // in case another bridge instance, or a future
                                    // caller, registers without it. The winner's
                                    // session stays, this attempt removes only its own
                                    // destination, and the reply is DUPLICATED_ID.
                                    warn!(
                                        session = %session_id,
                                        "SAM SESSION CREATE lost a duplicate-ID race; keeping the winner"
                                    );
                                    let new_hash =
                                        local_dest.as_ref().map(|d| *d.ident_hash());
                                    if let (Some(b), Some(hash)) =
                                        (backend.as_ref(), new_hash)
                                    {
                                        b.destroy_session(&hash);
                                    }
                                    streaming_dest = None;
                                    created_streaming = None;
                                    push_datagrams = false;
                                    failure = Some("DUPLICATED_ID".to_string());
                                } else {
                                    session_generation = Some(generation);
                                    success_blob = Some(
                                        private_keys_blob.clone().unwrap_or_default(),
                                    );
                                }
                            } else {
                                // All failure results use the SESSION STATUS
                                // reply, as the protocol maps them.
                                failure = Some(result);
                            }
                        }
                    }

                    // Persist a freshly generated named destination, as the
                    // reference server's keystore does, so that a later
                    // `DESTINATION=<name>` re-uses the same keys. The write runs on
                    // a blocking worker, outside the creation lock.
                    if let Some((name, blob)) = pending_persist {
                        let store = key_store.clone();
                        if let Err(e) =
                            tokio::task::spawn_blocking(move || store.put(&name, &blob)).await
                        {
                            warn!(error = %e, "SAM: keystore write task failed");
                        }
                    }

                    if let Some(result) = failure {
                        send_sam_reply(&mut writer, "SESSION STATUS", "RESULT", &result).await?;
                    } else if let Some(blob) = success_blob {
                        // The OK reply of SESSION CREATE carries the private
                        // keys so that the client can persist the destination
                        // and re-use it later as `DESTINATION=`.
                        let b64 = i2p_core::i2p_base64::encode(&blob);
                        write_reply_with_deadline(
                            &mut writer,
                            format!("SESSION STATUS RESULT=OK DESTINATION={b64}\n").as_bytes(),
                            SAM_REPLY_TIMEOUT,
                        )
                        .await?;
                        state = SamSocketState::SessionReady;
                    }
                } else if trimmed.starts_with("DEST GENERATE") {
                    handle_dest_generate(trimmed, &mut writer).await?;
                } else if trimmed.starts_with("STREAM CONNECT") {
                    // In SAM v3 the stream lives on its own socket and names the session through
                    // `ID=`.
                    let streamed = handle_stream_connect(
                        trimmed,
                        &session_id,
                        &mut stream_sessions,
                        &None,
                        &local_dest,
                        &sessions,
                        &lookup_cb,
                        &mut reader,
                        &mut writer,
                    )
                    .await?;
                    if streamed {
                        // The stream has ended, so SAM v3 closes the socket with it
                        // rather than reading the client's raw bytes as commands.
                        break;
                    }
                } else if trimmed.starts_with("STREAM ACCEPT") {
                    let streamed = handle_stream_accept(
                        trimmed,
                        &session_id,
                        &mut stream_sessions,
                        &None,
                        &i2cp_options,
                        &sessions,
                        &mut reader,
                        &mut writer,
                        sam_version,
                    )
                    .await?;
                    if streamed {
                        break;
                    }
                } else if trimmed.starts_with("STREAM FORWARD") {
                    // STREAM FORWARD is dispatched in every post-HELLO state: a
                    // standard client opens a fresh socket, sends HELLO and then
                    // FORWARD with `ID=` naming a session created elsewhere.
                    if let Some(task) = handle_stream_forward(
                        trimmed,
                        &mut writer,
                        &session_id,
                        &None,
                        &sessions,
                        peer_addr,
                        forward_task.is_some(),
                        &config.protected_ports,
                    )
                    .await?
                    {
                        forward_task = Some(task);
                        state = SamSocketState::Forward;
                    }
                } else if trimmed.starts_with("NAMING LOOKUP") {
                    handle_naming_lookup(trimmed, &mut writer, &local_dest, &lookup_cb, &backend)
                        .await?;
                } else if trimmed.starts_with("PING") {
                    send_pong(&mut writer, trimmed).await?;
                } else {
                    send_sam_reply(&mut writer, "SESSION STATUS", "RESULT", "INVALID_KEY").await?;
                }
            }
            SamSocketState::SessionReady => match session_type {
                SamSessionType::Stream => {
                    if trimmed.starts_with("DEST GENERATE") {
                        handle_dest_generate(trimmed, &mut writer).await?;
                    } else if trimmed.starts_with("STREAM CONNECT") {
                        let streamed = handle_stream_connect(
                            trimmed,
                            &session_id,
                            &mut stream_sessions,
                            &streaming_dest,
                            &local_dest,
                            &sessions,
                            &lookup_cb,
                            &mut reader,
                            &mut writer,
                        )
                        .await?;
                        if streamed {
                            break;
                        }
                    } else if trimmed.starts_with("STREAM ACCEPT") {
                        let streamed = handle_stream_accept(
                            trimmed,
                            &session_id,
                            &mut stream_sessions,
                            &streaming_dest,
                            &i2cp_options,
                            &sessions,
                            &mut reader,
                            &mut writer,
                            sam_version,
                        )
                        .await?;
                        if streamed {
                            break;
                        }
                    } else if trimmed.starts_with("STREAM FORWARD") {
                        if let Some(task) = handle_stream_forward(
                            trimmed,
                            &mut writer,
                            &session_id,
                            &streaming_dest,
                            &sessions,
                            peer_addr,
                            forward_task.is_some(),
                            &config.protected_ports,
                        )
                        .await?
                        {
                            forward_task = Some(task);
                            state = SamSocketState::Forward;
                        }
                    } else if trimmed.starts_with("STREAM CLOSE") {
                        handle_stream_close(trimmed, &mut stream_sessions).await?;
                    } else if trimmed.starts_with("SESSION STATUS") {
                        handle_session_status(trimmed, &local_dest, &mut writer).await?;
                    } else if trimmed.starts_with("NAMING LOOKUP") {
                        handle_naming_lookup(
                            trimmed,
                            &mut writer,
                            &local_dest,
                            &lookup_cb,
                            &backend,
                        )
                        .await?;
                    } else if trimmed.starts_with("PING") {
                        send_pong(&mut writer, trimmed).await?;
                    } else {
                        send_sam_reply(&mut writer, "STREAM", "RESULT", "INVALID_KEY").await?;
                    }
                }
                SamSessionType::Datagram => {
                    if trimmed.starts_with("DEST GENERATE") {
                        handle_dest_generate(trimmed, &mut writer).await?;
                    } else if trimmed.starts_with("DATAGRAM SEND") {
                        handle_datagram_send(
                            trimmed,
                            &mut reader,
                            &session_id,
                            &local_dest,
                            &backend,
                            datagram_version,
                        )
                        .await?;
                    } else if trimmed.starts_with("DATAGRAM RECEIVE") {
                        // A legacy v1 or v2 pull command: SAM v3 pushes
                        // datagrams asynchronously and defines no useful
                        // reply to a pull request, so accepting it as a
                        // no-op keeps old clients working with push
                        // delivery.
                        debug!(session = %session_id, "SAM: DATAGRAM RECEIVE is a no-op (push mode)");
                    } else if trimmed.starts_with("SESSION STATUS") {
                        handle_session_status(trimmed, &local_dest, &mut writer).await?;
                    } else if trimmed.starts_with("NAMING LOOKUP") {
                        handle_naming_lookup(
                            trimmed,
                            &mut writer,
                            &local_dest,
                            &lookup_cb,
                            &backend,
                        )
                        .await?;
                    } else if trimmed.starts_with("PING") {
                        send_pong(&mut writer, trimmed).await?;
                    } else {
                        send_sam_reply(&mut writer, "DATAGRAM", "RESULT", "INVALID_KEY").await?;
                    }
                }
                SamSessionType::Raw => {
                    if trimmed.starts_with("DEST GENERATE") {
                        handle_dest_generate(trimmed, &mut writer).await?;
                    } else if trimmed.starts_with("RAW SEND") {
                        handle_raw_send(trimmed, &mut reader, &session_id, &local_dest, &backend)
                            .await?;
                    } else if trimmed.starts_with("RAW RECEIVE") {
                        // This arm handles a legacy v1 or v2 pull command as
                        // described for DATAGRAM RECEIVE.
                        debug!(session = %session_id, "SAM: RAW RECEIVE is a no-op (push mode)");
                    } else if trimmed.starts_with("SESSION STATUS") {
                        handle_session_status(trimmed, &local_dest, &mut writer).await?;
                    } else if trimmed.starts_with("NAMING LOOKUP") {
                        handle_naming_lookup(
                            trimmed,
                            &mut writer,
                            &local_dest,
                            &lookup_cb,
                            &backend,
                        )
                        .await?;
                    } else if trimmed.starts_with("PING") {
                        send_pong(&mut writer, trimmed).await?;
                    } else {
                        send_sam_reply(&mut writer, "RAW", "RESULT", "INVALID_KEY").await?;
                    }
                }
            },
            SamSocketState::Forward => {
                if trimmed.starts_with("STREAM CLOSE") {
                    handle_stream_close(trimmed, &mut stream_sessions).await?;
                    state = SamSocketState::SessionReady;
                } else if trimmed.starts_with("STREAM FORWARD") {
                    // A second forwarder is refused for a destination that already has one.
                    send_stream_error(&mut writer, "Forwarding already active").await?;
                } else {
                    send_sam_reply(&mut writer, "STREAM", "RESULT", "INVALID_KEY").await?;
                }
            }
            SamSocketState::Terminated => {
                break;
            }
        }
    }

    // Stops the STREAM FORWARD acceptor when the SAM socket closes.
    if let Some(task) = forward_task {
        task.abort();
    }

    // Cleanup of the session when its socket terminates: every session, transient
    // or persistent, is removed with its socket.
    //
    // The destination may only leave the router when no session hosts it any more:
    // a persistent key blob can be re-opened under a new ID by the same client, and
    // a late cleanup must not close that newer session. The creation lock
    // serialises the check with SESSION CREATE, which would otherwise register the
    // destination between the check and the removal.
    let own_hash = local_dest.as_ref().map(|d| *d.ident_hash());
    let (removed, destroyed) = {
        let _create_guard = SESSION_CREATE_LOCK.lock().await;
        let mut map = sessions.write().await;
        let removed = unregister_sam_session(&mut map, &session_id, session_generation);
        let still_hosted = own_hash.is_some_and(|hash| {
            map.values()
                .any(|s| s.local_dest.as_ref().map(|d| *d.ident_hash()) == Some(hash))
        });
        // Release the registry before the backend call; both stay under the creation
        // lock.
        drop(map);
        let destroyed = match (backend.as_ref(), own_hash) {
            (Some(b), Some(hash)) if !still_hosted => {
                b.destroy_session(&hash);
                true
            }
            _ => false,
        };
        (removed, destroyed)
    };
    if destroyed {
        debug!(session = %session_id, "SAM session destination destroyed");
    }
    if removed {
        info!(session = %session_id, "SAM session cleaned up");
    } else if session_generation.is_some() {
        // The same client opened a newer session under this ID, and a late cleanup
        // of the old socket must not remove it.
        debug!(
            session = %session_id,
            "SAM session was replaced; cleanup left the new generation"
        );
    }

    Ok(())
}

// --- HELLO Handler ----------------------------------------------------------

/// Parses a SAM protocol version such as `3.2` into `(major, minor)`.
///
/// A bare major is read as `<major>.0`, so `MAX=3` allows at most 3.0; anything
/// else is a parse error, for versions are digits and a dot and nothing more.
fn parse_sam_version(text: &str) -> Option<(u8, u8)> {
    let text = text.trim();
    match text.split_once('.') {
        Some((major, minor)) => Some((major.parse().ok()?, minor.parse().ok()?)),
        None => Some((text.parse().ok()?, 0)),
    }
}

/// This function splits a SAM command line into `key=value` tokens.
///
/// `split_once('=')` keeps everything after the **first** `=`, so a `PASSWORD=`
/// value that contains `=` survives; the former `split('=').nth(1)` truncated it.
fn sam_tokens(line: &str) -> impl Iterator<Item = (&str, &str)> {
    line.split_whitespace().filter_map(|part| part.split_once('='))
}

/// Strips one layer of surrounding double quotes, as SAM 3.2 writes
/// `USER="name"`.
fn unquote(value: &str) -> &str {
    value
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .unwrap_or(value)
}

/// Handles the HELLO handshake and returns the negotiated SAM version.
///
/// `HELLO VERSION MIN=3.1 MAX=3.3` must answer `VERSION=3.3`, choosing the highest
/// version both sides offer. The former code ignored `MIN=` and `MAX=` and printed
/// an `f32`, which gave `VERSION=3` for 3.0 and was rejected by strict clients.
/// Authentication accepts the SAM 3.2 `USER=` and `PASSWORD=` pair as well as the
/// legacy `TOKEN=`.
async fn handle_hello(
    line: &str,
    writer: &mut (impl AsyncWriteExt + Unpin),
    config: &SamConfig,
) -> Result<(u8, u8)> {
    let mut min_req: Option<(u8, u8)> = None;
    let mut max_req: Option<(u8, u8)> = None;
    let mut token: Option<&str> = None;
    let mut user: Option<&str> = None;
    let mut password: Option<&str> = None;
    let mut malformed = false;

    for (key, value) in sam_tokens(line) {
        let value = unquote(value);
        match key.to_ascii_uppercase().as_str() {
            "MIN" => match parse_sam_version(value) {
                Some(v) => min_req = Some(v),
                None => malformed = true,
            },
            "MAX" => match parse_sam_version(value) {
                Some(v) => max_req = Some(v),
                None => malformed = true,
            },
            "TOKEN" => token = Some(value),
            "USER" => user = Some(value),
            "PASSWORD" => password = Some(value),
            _ => {}
        }
    }

    // An absent bound means anything: the lower bound defaults to 1 and the upper
    // bound to 99.99.
    let min = min_req.unwrap_or((1, 0));
    let max = max_req.unwrap_or((99, 99));
    let negotiated = if malformed || min > max {
        None
    } else {
        SAM_VERSIONS
            .iter()
            .copied()
            .find(|version| *version >= min && *version <= max)
    };
    let Some(version) = negotiated else {
        // The missing compatible version is reported as `HELLO REPLY
        // RESULT=NOVERSION`, and the connection is closed.
        writer
            .write_all(b"HELLO REPLY RESULT=NOVERSION\n")
            .await?;
        writer.flush().await?;
        return Err(anyhow!("no compatible SAM version"));
    };

    if config.require_auth {
        // A presented credential is either `TOKEN=` or the SAM 3.2 `USER=` and
        // `PASSWORD=` pair. An **empty** credential never matches: with
        // `require_auth` an unset token used to authenticate every `TOKEN=` and an
        // empty password matched an empty token.
        let expected = config.auth_token.as_str();
        let presented = token
            .filter(|t| !t.is_empty())
            .or_else(|| {
                password
                    .filter(|p| !p.is_empty())
                    .filter(|_| user.is_some_and(|u| !u.is_empty()))
            });
        if expected.is_empty() || presented != Some(expected) {
            // HELLO has no AUTH_REQUIRED result; authentication failures are reported as
            // I2P_ERROR with a message, while AUTH STATUS belongs to the AUTH commands.
            writer
                .write_all(b"HELLO REPLY RESULT=I2P_ERROR MESSAGE=Authorization required\n")
                .await?;
            writer.flush().await?;
            return Err(anyhow!("SAM authentication required"));
        }
    }

    let reply = format!(
        "HELLO REPLY RESULT=OK VERSION={}.{}\n",
        version.0, version.1
    );
    writer.write_all(reply.as_bytes()).await?;
    writer.flush().await?;

    info!(version = %format!("{}.{}", version.0, version.1), "SAM handshake completed");
    Ok(version)
}

// --- SESSION STATUS Handler -------------------------------------------------

/// Handles SESSION STATUS, replying with the session's destination address as
/// `SESSION STATUS RESULT=OK DESTINATION=<b64>`.
async fn handle_session_status(
    line: &str,
    local_dest: &Option<IdentityEx>,
    writer: &mut (impl AsyncWriteExt + Unpin),
) -> Result<()> {
    let silent = line.split_whitespace().any(|p| p == "SILENT=true");
    let Some(dest) = local_dest else {
        send_sam_reply(writer, "SESSION", "RESULT", "INVALID_KEY").await?;
        return Ok(());
    };
    let b64 = i2p_core::i2p_base64::encode(dest.to_bytes());
    if silent {
        writer.write_all(format!("{}\n", b64).as_bytes()).await?;
    } else {
        writer
            .write_all(format!("SESSION STATUS RESULT=OK DESTINATION={}\n", b64).as_bytes())
            .await?;
    }
    writer.flush().await?;
    Ok(())
}

/// Extracts the value of a `KEY=value` parameter from a SAM command line.
fn sam_param<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    line.split_whitespace().find_map(|part| part.strip_prefix(key))
}

/// `AsyncBufRead::fill_buf` with the SAM socket idle timeout applied: a timed-out
/// read is reported as `TimedOut` so that the caller can close the socket
/// cleanly.
async fn fill_buf_with_idle<R>(
    reader: &mut R,
    idle: Option<std::time::Duration>,
) -> std::io::Result<&[u8]>
where
    R: tokio::io::AsyncBufRead + Unpin,
{
    match idle {
        Some(d) => match tokio::time::timeout(d, reader.fill_buf()).await {
            Ok(res) => res,
            Err(_) => Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "SAM socket idle timeout",
            )),
        },
        None => reader.fill_buf().await,
    }
}

// --- SESSION CREATE Handler -------------------------------------------------

/// Handles the SESSION CREATE command.
#[allow(clippy::too_many_arguments)]
async fn handle_session_create(
    line: &str,
    session_id: &mut String,
    session_type: &mut SamSessionType,
    is_transient: &mut bool,
    local_dest: &mut Option<IdentityEx>,
    local_priv_key: &mut Option<PrivateKey>,
    sig_type: &mut u16,
    inbound_pool: &mut Option<String>,
    outbound_pool: &mut Option<String>,
    i2cp_options: &mut HashMap<String, String>,
    is_single_threaded: &mut bool,
    use_i2cp: &mut bool,
    lookup_cb: &Option<LookupCb>,
    backend: &Option<Arc<dyn SamBackend>>,
    key_store: &SamKeyStore,
    streaming_out: &mut Option<Arc<Mutex<StreamingDestination>>>,
    private_keys_out: &mut Option<Vec<u8>>,
    // The named destination to persist once the caller has released the creation
    // lock.
    persist_out: &mut Option<(String, Vec<u8>)>,
    datagram_version: &mut DatagramVersion,
    datagram_tx: &tokio::sync::mpsc::Sender<SamDatagram>,
) -> Result<String> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    // This holds the `PrivateKeys` blob parsed from `DESTINATION=<b64>`.
    let mut requested_keys: Option<Vec<u8>> = None;
    // This field names the persistent destination to save on success.
    let mut persist_name: Option<String> = None;

    for part in parts.iter().skip(1) {
        if let Some(val) = part.strip_prefix("STYLE=") {
            match SamSessionType::parse_style(val) {
                Some((t, v)) => {
                    *session_type = t;
                    *datagram_version = v;
                }
                None => return Ok("INVALID_STYLE".to_string()),
            }
        } else if let Some(val) = part.strip_prefix("ID=") {
            *session_id = val.to_string();
        } else if let Some(val) = part.strip_prefix("DESTINATION=") {
            if val.eq_ignore_ascii_case("transient") {
                // The reference client sends `DESTINATION=TRANSIENT` in uppercase, while the
                // comparison here is case-insensitive.
                *is_transient = true;
            } else if let Ok(bytes) = i2p_core::i2p_base64::decode(val) {
                // A full `PrivateKeys` blob, from which the exact destination is reused.
                if i2p_core::destination::LocalDestination::from_private_keys_blob(&bytes).is_ok()
                {
                    if let Some(id) = IdentityEx::from_bytes(&bytes) {
                        *local_dest = Some(id);
                    }
                    requested_keys = Some(bytes);
                    *is_transient = false;
                } else if backend.is_some() {
                    return Ok("INVALID_DESTINATION".to_string());
                } else if let Some(dest) = parse_destination_from_base64(val) {
                    *local_dest = Some(dest);
                    *is_transient = false;
                } else {
                    return Ok("INVALID_DESTINATION".to_string());
                }
            } else if let Some(blob) = key_store.get(val) {
                // A named persistent destination is looked up here and reused, giving the full
                // `PrivateKeys` blob.
                if i2p_core::destination::LocalDestination::from_private_keys_blob(&blob).is_ok() {
                    if let Some(id) = IdentityEx::from_bytes(&blob) {
                        *local_dest = Some(id);
                    }
                    requested_keys = Some(blob);
                    *is_transient = false;
                } else {
                    return Ok("INVALID_DESTINATION".to_string());
                }
            } else if let Some(dest) = parse_destination_from_base64(val) {
                *local_dest = Some(dest);
                *is_transient = false;
            } else if let Some(ref cb) = lookup_cb {
                // A local, inbound destination needs the full identity, since a bare hash from
                // a b33 resolution cannot host a session.
                if let Some(ResolvedDest::Identity(dest)) = cb(val) {
                    *local_dest = Some(dest);
                    *is_transient = false;
                } else {
                    return Ok("INVALID_DESTINATION".to_string());
                }
            } else if key_store.enabled() {
                // An unknown name is a new persistent destination: it is generated through the
                // transient path and its keys are saved on success below.
                persist_name = Some(val.to_string());
            } else {
                return Ok("INVALID_DESTINATION".to_string());
            }
        } else if let Some(val) = part.strip_prefix("SIGNATURE_TYPE=") {
            *sig_type = val.parse::<u16>().unwrap_or(7);
        } else if let Some(val) = part.strip_prefix("i2cp.inboundPool=") {
            *inbound_pool = Some(val.to_string());
        } else if let Some(val) = part.strip_prefix("i2cp.outboundPool=") {
            *outbound_pool = Some(val.to_string());
        } else if let Some(val) = part.strip_prefix("i2cp.") {
            let kv: Vec<&str> = val.splitn(2, '=').collect();
            if kv.len() == 2 {
                i2cp_options.insert(kv[0].to_string(), kv[1].to_string());
            }
        } else if *part == "SINGLE_THREADED" {
            *is_single_threaded = true;
        } else if *part == "USE_I2CP" {
            *use_i2cp = true;
        }
    }

    if session_id.is_empty() {
        return Ok("ID_REQUIRED".to_string());
    }

    // The `i2cp.dontPublishLeaseSet` option: the session's address is not stored in
    // the NetDB.
    let publish_leaseset = !i2cp_options
        .get("dontPublishLeaseSet")
        .map(|v| v.trim().eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    if *is_transient {
        if let Some(b) = backend {
            // This branch creates a router-allocated destination, registered with the live
            // destination pipeline for routing, publication and streaming.
            let requested = requested_keys.as_deref();
            match b.create_session_with_options(
                session_id,
                requested,
                *session_type,
                Some(datagram_tx.clone()),
                publish_leaseset,
                i2cp_options,
            ) {
                Ok(created) => {
                    *local_dest = Some(created.destination);
                    *streaming_out = Some(created.streaming);
                    *private_keys_out = Some(created.private_keys);
                }
                Err(SamCreateError::DuplicateDest) => {
                    // The same keys are already hosted by a live session, so the
                    // reply is DUPLICATED_DEST and the live destination was left
                    // untouched.
                    return Ok("DUPLICATED_DEST".to_string());
                }
                Err(SamCreateError::Refused) => {
                    warn!("SAM: backend session creation failed");
                    return Ok("INVALID_KEY".to_string());
                }
            }
        } else {
            let (dest, priv_key) = generate_transient_destination(*sig_type);
            // Builds the `PrivateKeys` blob for the reply.
            let mut blob = dest.to_bytes();
            blob.extend_from_slice(&priv_key.data);
            *private_keys_out = Some(blob);
            *local_dest = Some(dest);
            *local_priv_key = Some(priv_key);
        }
    } else if let Some(blob) = requested_keys {
        // A persistent destination was requested and is reused as it stands: with a
        // backend it must be allocated from the blob, while standalone mode keeps only
        // the parsed identity, since no routing is available there anyway.
        *private_keys_out = Some(blob.clone());
        if let Some(b) = backend {
            match b.create_session_with_options(
                session_id,
                Some(&blob),
                *session_type,
                Some(datagram_tx.clone()),
                publish_leaseset,
                i2cp_options,
            ) {
                Ok(created) => {
                    *local_dest = Some(created.destination);
                    *streaming_out = Some(created.streaming);
                    *private_keys_out = Some(created.private_keys);
                }
                Err(SamCreateError::DuplicateDest) => {
                    // As above, the live destination stays untouched.
                    return Ok("DUPLICATED_DEST".to_string());
                }
                Err(SamCreateError::Refused) => {
                    warn!("SAM: backend session creation failed");
                    return Ok("INVALID_KEY".to_string());
                }
            }
        }
    } else if backend.is_some() && persist_name.is_none() {
        // With a router backend only transient destinations or full-blob destinations
        // can be allocated; a bare identity cannot yet be hosted.
        return Ok("INVALID_DESTINATION".to_string());
    }

    // Persists a freshly generated named destination so that a later
    // `DESTINATION=<name>` re-uses the same keys; the caller writes the file after
    // the creation lock is released.
    if let Some(name) = persist_name {
        if !SamKeyStore::valid_name(&name) {
            // The name becomes a `name=<blob>` line, so a `=`, whitespace or a line break
            // inside it would corrupt another entry on reload.
            return Ok("INVALID_DESTINATION".to_string());
        }
        if let Some(blob) = private_keys_out.as_ref() {
            *persist_out = Some((name, blob.clone()));
        }
    }
    Ok("OK".to_string())
}

// --- Raw stream pump --------------------------------------------------------

/// This function is a raw bidirectional pump between a SAM TCP connection and an
/// I2P stream. SAM v3 switches the connection to raw bytes after the status line,
/// and the pump runs until either side closes, draining for up to 30 s after the
/// socket reaches EOF so that a request sent with `SHUT_WR` still gets its answer.
/// The mechanics, waking on stream notifications, 64 KiB reads and the send-buffer
/// watermark, are shared with the HTTP and SOCKS proxies and BOB in
/// [`crate::pump`].
async fn pump_stream<R, W>(
    reader: &mut R,
    writer: &mut W,
    stream: &Arc<StdMutex<Stream>>,
) -> Result<()>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    crate::pump::pump(
        reader,
        writer,
        stream,
        crate::pump::PumpOptions::default(),
        None,
    )
    .await?;
    Ok(())
}

// --- STREAM CONNECT Handler -------------------------------------------------

/// Handles the STREAM CONNECT command.
///
/// SAM v3 streams live on their own socket and name the session with
/// `ID=<nickname>`, for the session may have been created on a different socket.
/// Without `ID=` the session created on this socket is used, as pre-v3 clients and
/// simple single-socket demos expect.
#[allow(clippy::too_many_arguments)]
async fn handle_stream_connect<R: tokio::io::AsyncRead + Unpin>(
    line: &str,
    session_id: &str,
    stream_sessions: &mut HashMap<u32, Arc<StdMutex<Stream>>>,
    local_streaming: &Option<Arc<Mutex<StreamingDestination>>>,
    local_dest: &Option<IdentityEx>,
    sessions: &Arc<RwLock<HashMap<String, SamSession>>>,
    lookup_cb: &Option<LookupCb>,
    reader: &mut R,
    writer: &mut (impl AsyncWriteExt + Unpin),
) -> Result<bool> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    let mut dest_str: Option<String> = None;
    let mut target_session: Option<String> = None;
    let mut port: u16 = 0;
    let mut silent = false;

    for part in parts.iter().skip(1) {
        if let Some(val) = part.strip_prefix("DESTINATION=") {
            dest_str = Some(val.to_string());
        } else if let Some(val) = part.strip_prefix("ID=") {
            target_session = Some(val.to_string());
        } else if let Some(val) = part.strip_prefix("TO_PORT=") {
            port = val.parse::<u16>().unwrap_or(0);
        } else if let Some(val) = part.strip_prefix("PORT=") {
            port = val.parse::<u16>().unwrap_or(port);
        } else if let Some(val) = part.strip_prefix("SILENT=") {
            silent = val == "true";
        }
    }

    // Session resolution: `ID=` is the session nickname, a string rather than a
    // stream number, and an unknown ID is answered with INVALID_ID.
    let mut named_missing = false;
    let (streaming, self_hash) = {
        let reg = sessions.read().await;
        match target_session.as_deref().filter(|id| !id.is_empty()) {
            Some(id) => match reg.get(id) {
                Some(s) => (
                    s.streaming_dest.clone(),
                    s.local_dest.as_ref().map(|d| *d.ident_hash()),
                ),
                None => {
                    named_missing = true;
                    (None, None)
                }
            },
            None => (
                local_streaming.clone(),
                local_dest.as_ref().map(|d| *d.ident_hash()),
            ),
        }
    };
    if named_missing {
        send_sam_reply(writer, "STREAM STATUS", "RESULT", "INVALID_ID").await?;
        return Ok(false);
    }
    let sd = match streaming {
        Some(sd) => sd,
        None => {
            // There is no session at all, neither named by `ID=` nor created on this
            // socket.
            send_sam_reply(writer, "STREAM STATUS", "RESULT", "INVALID_ID").await?;
            return Ok(false);
        }
    };

    let dest_str = match dest_str {
        Some(d) => d,
        None => {
            send_sam_reply(writer, "STREAM STATUS", "RESULT", "INVALID_KEY").await?;
            return Ok(false);
        }
    };

    let remote_dest = if let Some(ref cb) = lookup_cb {
        cb(&dest_str)
    } else {
        parse_destination_from_base64(&dest_str).map(ResolvedDest::Identity)
    };

    // Destination addressing: a full destination is preferred, since it carries the
    // identity, but a raw 32-byte hash address works too, because routing only needs
    // the hash; such addresses arise in the router's own log output or as the inner
    // hash of a b33 or encrypted lease set that the router has resolved.
    let remote_dest_key: [u8; 32] = match remote_dest {
        Some(d) => match d.hash() {
            Some(h) => h,
            // Still resolving, whether an ELS2 name or a NetDB lookup: the
            // destination is not known yet, which is a "retry later" rather than a
            // malformed key.
            None => {
                send_sam_reply(writer, "STREAM STATUS", "RESULT", "PEER_NOT_FOUND").await?;
                return Ok(false);
            }
        },
        None => match i2p_core::i2p_base64::decode(&dest_str) {
            Ok(bytes) if bytes.len() == 32 => {
                let mut h = [0u8; 32];
                h.copy_from_slice(&bytes);
                h
            }
            _ => {
                send_sam_reply(writer, "STREAM STATUS", "RESULT", "INVALID_KEY").await?;
                return Ok(false);
            }
        },
    };

    if Some(remote_dest_key) == self_hash {
        // A destination that turns out to be the session's own is refused with
        // CANT_REACH_PEER and the message "Can't connect to myself".
        writer
            .write_all(
                b"STREAM STATUS RESULT=CANT_REACH_PEER MESSAGE=\"Can't connect to myself\"\n",
            )
            .await?;
        writer.flush().await?;
        return Ok(false);
    }

    let stream = { sd.lock().await.create_outgoing_stream(remote_dest_key, port) };
    // The lease ends the stream on any early exit below, including a client that
    // vanished before its `STREAM STATUS` line was written; the session map keeps
    // its own handle for `STREAM CLOSE`.
    let lease = StreamLease::new(stream);

    let sid = rand::rng().random::<u32>();
    stream_sessions.insert(sid, Arc::clone(lease.handle()));

    // SAM `STREAM CONNECT` is a transparent tunnel, so the handshake starts at once
    // and a server-first peer has a stream to accept even if the SAM client stays
    // silent until the status line. No coalescing window is used: the client sends
    // nothing before `STREAM STATUS`, so there is no first payload to bundle with
    // the SYN.
    if let Ok(mut st) = lease.handle().lock() {
        st.open_immediate();
    }

    // Decision 5: the SAM status line reports the **established** stream rather
    // than the local open, so a refused or unanswered handshake becomes
    // CANT_REACH_PEER or TIMEOUT. The SYN-ACK is turned into `Open` by whoever
    // reads the destination, the router's packet path in production or the
    // rate-limited tick below in a stand-alone bridge, and `set_status` wakes us
    // instead of the former 5 ms poll of `tick()` under the destination lock.
    let status_notify = lease
        .handle()
        .lock()
        .map(|st| st.status_notify())
        .unwrap_or_else(|_| Arc::new(tokio::sync::Notify::new()));
    let deadline = tokio::time::Instant::now() + STREAM_CONNECT_TIMEOUT;
    loop {
        // Register before looking at the status: `Notify` stores no permit, so a SYN-ACK
        // handled between the check and the wait would otherwise go unseen until the
        // fallback tick.
        let notified = status_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        let status = lease.handle().lock().ok().map(|st| st.status);
        match status {
            // `Open` is the established state of the streaming layer; `Closing` means the
            // peer accepted and closed at once, with EOF following.
            Some(StreamStatus::Open) | Some(StreamStatus::Closing) => break,
            Some(StreamStatus::Reset)
            | Some(StreamStatus::Closed)
            | Some(StreamStatus::Terminated) => {
                // CANT_REACH_PEER is the reply for a stream that was reset, closed or
                // terminated before establishment, matching the socket-level no-route and
                // connection-refused conditions.
                writer
                    .write_all(
                        b"STREAM STATUS RESULT=CANT_REACH_PEER MESSAGE=\"Peer refused the stream\"\n",
                    )
                    .await?;
                writer.flush().await?;
                return Ok(false);
            }
            Some(StreamStatus::New) | Some(StreamStatus::Connecting) | None => {}
        }
        if tokio::time::Instant::now() >= deadline {
            // An expired wait is reported as TIMEOUT.
            send_sam_reply(writer, "STREAM STATUS", "RESULT", "TIMEOUT").await?;
            return Ok(false);
        }
        tokio::select! {
            _ = notified => {}
            _ = tokio::time::sleep(STREAM_CONNECT_TICK) => {}
        }
        // Without the router's flush loop, as in unit tests or an embedded bridge, no
        // one else drives the handshake; the timestamp on the destination keeps a
        // hundred pending connects at one pass per interval.
        sd.lock().await.tick_if_due(STREAM_CONNECT_TICK);
    }

    if !silent {
        // The OK reply carries no ID field, as the SAM stream status convention
        // prescribes.
        writer.write_all(b"STREAM STATUS RESULT=OK\n").await?;
        writer.flush().await?;
    }

    info!(session = %session_id, stream = sid, "SAM stream connected (raw mode)");

    // SAM v3 switches to raw bytes right after the status line. Any bytes already
    // buffered after the command line, or still in flight, belong to the stream and
    // are forwarded rather than discarded, for SAM clients commonly send data
    // immediately after the status line.
    pump_stream(reader, writer, lease.handle()).await?;
    Ok(true)
}

// --- STREAM ACCEPT Handler --------------------------------------------------

/// Handles the STREAM ACCEPT command.
///
/// As with STREAM CONNECT, `ID=` names a session that may live on another socket;
/// without `ID=` the session of this socket is used.
///
/// Returns `true` when the socket must be closed, whether because the stream ended
/// or because the client vanished while waiting; SAM v3 has no command mode after a
/// stream.
#[allow(clippy::too_many_arguments)]
async fn handle_stream_accept<R: tokio::io::AsyncRead + Unpin>(
    line: &str,
    session_id: &str,
    stream_sessions: &mut HashMap<u32, Arc<StdMutex<Stream>>>,
    local_streaming: &Option<Arc<Mutex<StreamingDestination>>>,
    local_options: &HashMap<String, String>,
    sessions: &Arc<RwLock<HashMap<String, SamSession>>>,
    reader: &mut R,
    writer: &mut (impl AsyncWriteExt + Unpin),
    sam_version: (u8, u8),
) -> Result<bool> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    let mut target_session: Option<String> = None;
    let mut silent = false;

    for part in parts.iter().skip(1) {
        if let Some(val) = part.strip_prefix("ID=") {
            target_session = Some(val.to_string());
        } else if *part == "SILENT=true" {
            silent = true;
        }
    }

    // The session is resolved as in STREAM CONNECT, and the session's own
    // `FROM_PORT` and `TO_PORT` feed the SAM 3.2 destination line.
    let mut named_missing = false;
    let (streaming, session_options) = {
        let reg = sessions.read().await;
        match target_session.as_deref().filter(|id| !id.is_empty()) {
            Some(id) => match reg.get(id) {
                Some(s) => (s.streaming_dest.clone(), s.i2cp_options.clone()),
                None => {
                    named_missing = true;
                    (None, HashMap::new())
                }
            },
            None => (local_streaming.clone(), local_options.clone()),
        }
    };
    if named_missing {
        send_sam_reply(writer, "STREAM STATUS", "RESULT", "INVALID_ID").await?;
        return Ok(false);
    }
    let sd = match streaming {
        Some(sd) => sd,
        None => {
            send_sam_reply(writer, "STREAM STATUS", "RESULT", "INVALID_ID").await?;
            return Ok(false);
        }
    };

    // The OK status is sent before waiting for a stream, so that a client learns
    // the acceptor is armed even if no peer connects for a while; the former order
    // answered only after the peer arrived, and a client with a status timeout
    // concluded that the router had hung.
    if !silent {
        writer.write_all(b"STREAM STATUS RESULT=OK\n").await?;
        writer.flush().await?;
    }

    // Wait for the peer while watching the socket: bytes the client already sent
    // belong to the stream that is about to exist and are replayed into it (they
    // used to be read into a probe and dropped). The buffer is bounded, and once it
    // is full the reader stops polling and TCP backpressure holds the rest until
    // the stream exists.
    let mut wake = { sd.lock().await.incoming_wake() };
    let mut early: Vec<u8> = Vec::new();
    let stream = loop {
        if let Some(s) = sd.lock().await.accept_incoming() {
            break s;
        }
        let mut probe = [0u8; 4096];
        tokio::select! {
            r = reader.read(&mut probe), if early.len() < MAX_EARLY_STREAM_BYTES => {
                match r {
                    Ok(0) | Err(_) => return Ok(true), // The client has gone away; there is no stream to accept.
                    Ok(n) => early.extend_from_slice(&probe[..n]),
                }
            }
            _ = wake.changed() => {}
            _ = tokio::time::sleep(SAM_ACCEPT_IDLE) => {}
        }
    };

    let sid = rand::rng().random::<u32>();
    let lease = StreamLease::new(stream);
    stream_sessions.insert(sid, Arc::clone(lease.handle()));
    // From SAM 3.2 onwards the peer destination line carries the session's ports,
    // as `FROM_PORT` and `TO_PORT`.
    let peer_line = peer_identity_line_with_ports(
        lease.handle(),
        sam_version,
        session_options
            .get("FROM_PORT")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0),
        session_options
            .get("TO_PORT")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0),
    );

    if !silent {
        if let Some(line) = peer_line {
            writer.write_all(&line).await?;
            writer.flush().await?;
        }
    }

    info!(session = %session_id, stream = sid, "SAM stream accepted (raw mode)");
    let mut early_reader = tokio::io::BufReader::new(&early[..]);
    let mut combined = tokio::io::AsyncReadExt::chain(&mut early_reader, reader);
    pump_stream(&mut combined, writer, lease.handle()).await?;
    Ok(true)
}

// --- STREAM FORWARD Handler --------------------------------------------------

/// This function sends the `STREAM STATUS RESULT=I2P_ERROR MESSAGE="..."` reply
/// used for stream commands that fail.
async fn send_stream_error(
    writer: &mut (impl AsyncWriteExt + Unpin),
    message: &str,
) -> Result<()> {
    let reply = format!("STREAM STATUS RESULT=I2P_ERROR MESSAGE=\"{message}\"\n");
    writer.write_all(reply.as_bytes()).await?;
    writer.flush().await?;
    Ok(())
}

/// The `STREAM FORWARD` command names the session with `ID=`, gives the local
/// receiver port in `PORT=` and the receiver host in `HOST=`, a numeric IP that
/// defaults to the SAM client's own address. Every incoming I2P stream is
/// forwarded over a fresh TCP connection to HOST:PORT, and unless `SILENT=true` the
/// peer destination line is sent first, exactly as in STREAM ACCEPT. The `STREAM
/// STATUS` reply is always sent, even when SILENT is set, for as the specification
/// and the reference note, "Messages ARE sent if SILENT=true, which is different
/// from CONNECT and ACCEPT".
///
/// This predicate decides whether `ip` is a target a `STREAM FORWARD` may reach
/// without the `I2P_SAM_FORWARD_ALLOW_REMOTE` opt-in: loopback, private,
/// link-local, CGNAT and unique-local addresses are allowed, while globally
/// routable ones are not (see the guard in `handle_stream_forward`).
fn forward_target_allowed(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                // 100.64.0.0/10 is the CGNAT range, which `is_private()` does not cover.
                || (o[0] == 100 && (64..128).contains(&o[1]))
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                // fc00::/7 is the IPv6 unique-local range.
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                // fe80::/10 is the IPv6 link-local range.
                || (v6.segments()[0] & 0xffc0) == 0xfe80
                // For an IPv4-mapped address, the IPv4 rules apply unchanged.
                || v6.to_ipv4_mapped().map(|v4| forward_target_allowed(IpAddr::V4(v4))).unwrap_or(false)
        }
    }
}

#[allow(clippy::too_many_arguments)] // The SAM socket state, with one handle kept for each concern.
async fn handle_stream_forward(
    line: &str,
    writer: &mut (impl AsyncWriteExt + Unpin),
    local_session_id: &str,
    local_streaming: &Option<Arc<Mutex<StreamingDestination>>>,
    sessions: &Arc<RwLock<HashMap<String, SamSession>>>,
    peer_addr: Option<SocketAddr>,
    already_forwarding: bool,
    protected_ports: &[u16],
) -> Result<Option<tokio::task::JoinHandle<()>>> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    let mut target_session: Option<String> = None;
    let mut host_str: Option<&str> = None;
    let mut port: Option<u16> = None;
    let mut port_invalid = false;
    let mut silent = false;

    for part in parts.iter().skip(1) {
        if let Some(val) = part.strip_prefix("ID=") {
            target_session = Some(val.to_string());
        } else if let Some(val) = part.strip_prefix("HOST=") {
            host_str = Some(val);
        } else if let Some(val) = part.strip_prefix("PORT=") {
            match val.parse::<u16>() {
                Ok(p) => port = Some(p),
                Err(_) => port_invalid = true,
            }
        } else if let Some(val) = part.strip_prefix("SILENT=") {
            silent = val == "true";
        }
    }

    if already_forwarding {
        send_stream_error(writer, "Forwarding already active").await?;
        return Ok(None);
    }
    if port_invalid {
        // A non-numeric port is refused; the reply is STREAM STATUS, as the
        // specification and the reference client expect, rather than a SESSION STATUS
        // quirk.
        send_stream_error(writer, "Port must be numeric").await?;
        return Ok(None);
    }
    let port = match port {
        Some(p) => p,
        None => {
            // The PORT parameter is missing altogether.
            send_stream_error(writer, "PORT is missing").await?;
            return Ok(None);
        }
    };
    let host = match host_str {
        Some(h) => match h.parse::<IpAddr>() {
            Ok(ip) => ip,
            Err(_) => {
                // A non-numeric HOST is rejected, for only an IP address is accepted there.
                send_stream_error(writer, "Invalid IP Address in HOST").await?;
                return Ok(None);
            }
        },
        None => match peer_addr {
            Some(addr) => addr.ip(),
            None => {
                // Without a peer address on the socket, the default receiver host cannot be
                // derived.
                send_stream_error(writer, "Socket error: cannot get remote endpoint").await?;
                return Ok(None);
            }
        },
    };
    let target = SocketAddr::new(host, port);

    // Guarding the router's own services: the connections that STREAM FORWARD makes
    // are triggered by I2P peers, so the router's local control surfaces, the
    // console, bridges and proxies, are off limits even though they are local
    // targets.
    if protected_ports.contains(&port) && forward_target_allowed(host) {
        tracing::warn!(
            %host,
            port,
            "SAM STREAM FORWARD to a router service port rejected"
        );
        send_stream_error(writer, "PORT belongs to a router service").await?;
        return Ok(None);
    }

    // A guard against local SSRF (11-16). `STREAM FORWARD` makes this process open
    // a TCP connection to whatever address the SAM client names, and the streams
    // that trigger it come from the I2P network, so a malicious or merely reachable
    // SAM port would turn the router into a proxy into the local host and the LAN.
    // Legitimate uses forward to a service on this machine or on the local network,
    // so only non-global targets are allowed by default;
    // `I2P_SAM_FORWARD_ALLOW_REMOTE=1` restores the unrestricted behaviour.
    if !forward_target_allowed(host) && std::env::var_os("I2P_SAM_FORWARD_ALLOW_REMOTE").is_none() {
        tracing::warn!(
            %host,
            port,
            "SAM STREAM FORWARD to a globally routable address rejected \
             (set I2P_SAM_FORWARD_ALLOW_REMOTE=1 to allow)"
        );
        send_stream_error(writer, "HOST must be a local or private address").await?;
        return Ok(None);
    }

    // Session resolution as in STREAM CONNECT and STREAM ACCEPT: `ID=` may name a
    // session from another socket, and otherwise this socket's session is used.
    let mut named_missing = false;
    let streaming = {
        let reg = sessions.read().await;
        match target_session.as_deref().filter(|id| !id.is_empty()) {
            Some(id) => match reg.get(id) {
                Some(s) => s.streaming_dest.clone(),
                None => {
                    named_missing = true;
                    None
                }
            },
            None => local_streaming.clone(),
        }
    };
    if named_missing {
        send_sam_reply(writer, "STREAM STATUS", "RESULT", "INVALID_ID").await?;
        return Ok(None);
    }
    let sd = match streaming {
        Some(sd) => sd,
        None => {
            send_sam_reply(writer, "STREAM STATUS", "RESULT", "INVALID_ID").await?;
            return Ok(None);
        }
    };

    // The acceptor is registered before the reply is sent; the order is race-free
    // here because unaccepted streams wait in the destination queue.
    writer.write_all(b"STREAM STATUS RESULT=OK\n").await?;
    writer.flush().await?;

    // The loop makes one TCP connection per incoming stream and accepts forever.
    // The destination notifies on every queued stream, so the loop wakes instead of
    // polling, and the bounded wait below is the safety net. The task is aborted
    // when the SAM socket closes.
    let task = tokio::spawn(async move {
        let mut wake = { sd.lock().await.incoming_wake() };
        let slots = Arc::new(tokio::sync::Semaphore::new(MAX_SAM_FORWARD_IN_FLIGHT));
        loop {
            // A slot is taken first: the queue hands a stream to one owner only,
            // and it can never be put back, so no connection is taken while the
            // forward set is saturated. Waiting on the semaphore wakes as soon as
            // one forward ends instead of sleeping out a fixed second.
            let Ok(permit) = Arc::clone(&slots).acquire_owned().await else {
                return;
            };
            let accepted = { sd.lock().await.accept_incoming() };
            if let Some(stream) = accepted {
                tokio::spawn(async move {
                    let _permit = permit;
                    forward_incoming_stream(stream, target, silent).await;
                });
            } else {
                drop(permit);
                let _ = tokio::time::timeout(SAM_ACCEPT_IDLE, wake.changed()).await;
            }
        }
    });

    info!(session = %local_session_id, silent, "SAM stream forward mode");
    Ok(Some(task))
}

/// Forwards one incoming I2P stream to the local TCP receiver: connect, announce
/// the peer destination first unless SILENT is set, then pump both directions
/// until either side closes. A failed connect ends the I2P stream, as a symmetric
/// close requires.
async fn forward_incoming_stream(stream: Arc<StdMutex<Stream>>, target: SocketAddr, silent: bool) {
    // The lease ends the stream on every exit below: a local receiver that is
    // unreachable, or gone while the peer identity line is written, used to leak
    // one New or Open stream per failed forward.
    let lease = StreamLease::new(stream);
    let connect = tokio::time::timeout(
        SAM_FORWARD_CONNECT_TIMEOUT,
        TcpStream::connect(target),
    )
    .await;
    let tcp = match connect {
        Ok(Ok(tcp)) => tcp,
        Ok(Err(e)) => {
            warn!(error = %e, "SAM forward: cannot reach local receiver");
            return;
        }
        Err(_) => {
            warn!("SAM forward: local connect timed out");
            return;
        }
    };
    let (mut tcp_r, mut tcp_w) = tcp.into_split();
    if !silent {
        // The peer identity is sent as though it were the first stream bytes, with the
        // reference writing the same base64 line as an incoming stream announcement.
        if let Some(line) = peer_identity_line(lease.handle()) {
            if tcp_w.write_all(&line).await.is_err() {
                return;
            }
            let _ = tcp_w.flush().await;
        }
    }
    let _ = pump_stream(&mut tcp_r, &mut tcp_w, lease.handle()).await;
}

/// This function builds the v3 peer destination line (`base64\n`) written to the
/// SAM client after `STREAM STATUS RESULT=OK` and to the forwarded socket on STREAM
/// FORWARD: the full identity verified from the SYN's FROM option. A bare 32-byte
/// hash is never written, for it is not a destination and the application could not
/// distinguish a spoofed peer from a verified one.
fn peer_identity_line(stream: &Arc<StdMutex<Stream>>) -> Option<Vec<u8>> {
    let id = stream
        .lock()
        .ok()
        .and_then(|st| st.remote_identity.as_ref().map(|id| id.to_bytes()))?;
    let mut line = i2p_core::i2p_base64::encode(&id).into_bytes();
    line.push(b'\n');
    Some(line)
}

/// [`peer_identity_line`] with the SAM 3.2 `FROM_PORT` and `TO_PORT` suffix.
///
/// The session's ports are appended only when the negotiated version is 3.2 or
/// later, that is, when the major version is 3 and the minor version at least 2; a
/// 3.0 or 3.1 client receives the plain destination line so that its parser keeps
/// working.
fn peer_identity_line_with_ports(
    stream: &Arc<StdMutex<Stream>>,
    version: (u8, u8),
    from_port: u16,
    to_port: u16,
) -> Option<Vec<u8>> {
    let mut line = peer_identity_line(stream)?;
    let sends_ports = (version.0 == 3 && version.1 >= 2) || version.0 > 3;
    if sends_ports {
        line.pop(); // This discards the trailing newline.
        line.extend_from_slice(format!(" FROM_PORT={from_port} TO_PORT={to_port}\n").as_bytes());
    }
    Some(line)
}

// --- STREAM CLOSE Handler ----------------------------------------------------

/// Handles the STREAM CLOSE command.
async fn handle_stream_close(
    line: &str,
    stream_sessions: &mut HashMap<u32, Arc<StdMutex<Stream>>>,
) -> Result<()> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    for part in parts.iter().skip(1) {
        if let Some(val) = part.strip_prefix("ID=") {
            if let Ok(sid) = val.parse::<u32>() {
                if let Some(stream) = stream_sessions.remove(&sid) {
                    let mut s = stream.lock().expect("stream lock");
                    s.close();
                    info!(stream = sid, "SAM stream closed");
                }
            }
        }
    }
    Ok(())
}

// --- DATAGRAM SEND Handler ---------------------------------------------------

/// Destination addressing for datagram sends: a full base64 destination, which
/// is an identity, or a bare 32-byte base64 hash, both of which address the same
/// routing hash.
fn parse_destination_hash(dest: &str) -> Option<[u8; 32]> {
    let bytes = i2p_core::i2p_base64::decode(dest).ok()?;
    if bytes.len() == 32 {
        return bytes.try_into().ok();
    }
    let identity = IdentityEx::from_bytes(&bytes)?;
    Some(*identity.ident_hash())
}

/// Parses the `DESTINATION=`, `SIZE=`, `FROM_PORT=` and `TO_PORT=` options of
/// DATAGRAM SEND and RAW SEND.
fn parse_send_params(line: &str) -> Result<(String, usize, u16, u16)> {
    let mut dest: Option<String> = None;
    let mut size = 0usize;
    let mut from_port = 0u16;
    let mut to_port = 0u16;
    for part in line.split_whitespace().skip(1) {
        if let Some(val) = part.strip_prefix("DESTINATION=") {
            dest = Some(val.to_string());
        } else if let Some(val) = part.strip_prefix("SIZE=") {
            size = val.parse::<usize>().unwrap_or(0);
        } else if let Some(val) = part.strip_prefix("FROM_PORT=") {
            from_port = val.parse().unwrap_or(0);
        } else if let Some(val) = part.strip_prefix("TO_PORT=") {
            to_port = val.parse().unwrap_or(0);
        }
    }
    match dest {
        Some(d) => Ok((d, size, from_port, to_port)),
        None => Err(anyhow!("SEND missing DESTINATION")),
    }
}

/// Handles DATAGRAM SEND: the payload follows the command line and is `SIZE` bytes
/// long. SAM sends no reply, so a local drop is logged and counted instead of
/// failing the command, and the session socket must survive a full send budget.
async fn handle_datagram_send(
    line: &str,
    reader: &mut BufReader<tokio::net::tcp::ReadHalf<'_>>,
    session_id: &str,
    local_dest: &Option<IdentityEx>,
    backend: &Option<Arc<dyn SamBackend>>,
    datagram_version: DatagramVersion,
) -> Result<()> {
    let (dest_str, size, from_port, to_port) = parse_send_params(line)?;
    if size == 0 || size > MAX_SAM_DATAGRAM_SIZE {
        return Err(anyhow!("invalid DATAGRAM size: {}", size));
    }

    let mut data = vec![0u8; size];
    match tokio::time::timeout(SAM_DATAGRAM_READ_TIMEOUT, reader.read_exact(&mut data)).await {
        Ok(read) => {
            read?;
        }
        Err(_) => return Err(anyhow!("DATAGRAM payload read timed out")),
    }

    let Some(to_hash) = parse_destination_hash(&dest_str) else {
        warn!(session = %session_id, "SAM datagram: bad destination");
        return Ok(());
    };
    match backend {
        Some(b) => {
            let from_hash = local_dest
                .as_ref()
                .map(|d| *d.ident_hash())
                .unwrap_or([0u8; 32]);
            match b.send_datagram(
                &from_hash,
                &to_hash,
                datagram_version,
                from_port,
                to_port,
                &data,
                false,
            ) {
                Ok(_) => {
                    info!(session = %session_id, size, "SAM datagram queued")
                }
                Err(e) => warn!(
                    session = %session_id,
                    size,
                    error = %e,
                    "SAM datagram dropped (not queued)"
                ),
            }
        }
        None => warn!(
            session = %session_id,
            "SAM datagram dropped: no router backend (standalone bridge)"
        ),
    }
    Ok(())
}

// --- Inbound datagram push ---------------------------------------------------

/// Writes one inbound datagram to the session socket as `DATAGRAM RECEIVED`
/// followed by the raw payload, or as `RAW RECEIVED` for raw datagrams. SAM v3
/// pushes these asynchronously as soon as they arrive, there being no receive
/// command, so the write is performed directly on arrival.
async fn push_inbound_datagram(
    writer: &mut (impl AsyncWriteExt + Unpin),
    d: &SamDatagram,
    version: DatagramVersion,
) -> Result<()> {
    if d.raw {
        let reply = format!("RAW RECEIVED SIZE={}\n", d.payload.len());
        writer.write_all(reply.as_bytes()).await?;
    } else {
        // DATAGRAM3 carries only the sender hash, while DATAGRAM1 and DATAGRAM2 carry
        // the full identity when it is known.
        let dest_b64 = match version {
            DatagramVersion::V3 => i2p_core::i2p_base64::encode(d.from_hash),
            _ if d.from_identity.is_empty() => i2p_core::i2p_base64::encode(d.from_hash),
            _ => i2p_core::i2p_base64::encode(&d.from_identity),
        };
        let reply = format!(
            "DATAGRAM RECEIVED DESTINATION={} SIZE={} FROM_PORT={} TO_PORT={}\n",
            dest_b64,
            d.payload.len(),
            d.from_port,
            d.to_port
        );
        writer.write_all(reply.as_bytes()).await?;
    }
    writer.write_all(&d.payload).await?;
    writer.flush().await?;
    debug!(size = d.payload.len(), raw = d.raw, "SAM datagram pushed to client");
    Ok(())
}

// --- RAW SEND Handler --------------------------------------------------------

/// Handles RAW SEND with the same framing as DATAGRAM SEND: the payload rides as
/// an unauthenticated raw datagram of protocol 18.
async fn handle_raw_send(
    line: &str,
    reader: &mut BufReader<tokio::net::tcp::ReadHalf<'_>>,
    session_id: &str,
    local_dest: &Option<IdentityEx>,
    backend: &Option<Arc<dyn SamBackend>>,
) -> Result<()> {
    let (dest_str, size, from_port, to_port) = parse_send_params(line)?;
    if size == 0 || size > MAX_RAW_SIZE {
        return Err(anyhow!("invalid RAW size: {}", size));
    }

    let mut data = vec![0u8; size];
    match tokio::time::timeout(SAM_DATAGRAM_READ_TIMEOUT, reader.read_exact(&mut data)).await {
        Ok(read) => {
            read?;
        }
        Err(_) => return Err(anyhow!("RAW payload read timed out")),
    }

    let Some(to_hash) = parse_destination_hash(&dest_str) else {
        warn!(session = %session_id, "SAM raw datagram: bad destination");
        return Ok(());
    };
    match backend {
        Some(b) => {
            let from_hash = local_dest
                .as_ref()
                .map(|d| *d.ident_hash())
                .unwrap_or([0u8; 32]);
            match b.send_datagram(
                &from_hash,
                &to_hash,
                DatagramVersion::V1,
                from_port,
                to_port,
                &data,
                true,
            ) {
                Ok(_) => {
                    info!(session = %session_id, size, "SAM raw datagram queued")
                }
                Err(e) => warn!(
                    session = %session_id,
                    size,
                    error = %e,
                    "SAM raw datagram dropped (not queued)"
                ),
            }
        }
        None => warn!(
            session = %session_id,
            "SAM raw datagram dropped: no router backend (standalone bridge)"
        ),
    }
    Ok(())
}

// --- NAMING LOOKUP Handler ---------------------------------------------------

/// Handles the NAMING LOOKUP command, including Proposal 167 `OPTIONS=true`.
async fn handle_naming_lookup(
    line: &str,
    writer: &mut (impl AsyncWriteExt + Unpin),
    local_dest: &Option<IdentityEx>,
    lookup_cb: &Option<LookupCb>,
    backend: &Option<Arc<dyn SamBackend>>,
) -> Result<()> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    let mut name: Option<String> = None;
    let mut want_options = false;

    for part in parts.iter().skip(1) {
        if let Some(val) = part.strip_prefix("NAME=") {
            name = Some(val.to_string());
        } else if let Some(val) = part.strip_prefix("OPTIONS=") {
            want_options = val.eq_ignore_ascii_case("true");
        }
    }

    let name = match name {
        Some(n) => n,
        None => {
            // Every NAMING reply uses the REPLY verb and the NAME= parameter, as the
            // specification prescribes.
            writer
                .write_all(b"NAMING REPLY RESULT=INVALID_KEY NAME=\n")
                .await?;
            writer.flush().await?;
            return Ok(());
        }
    };

    let own_hash = local_dest.as_ref().map(|d| *d.ident_hash());

    // Proposal 167: when OPTIONS=true, the LeaseSet options are fetched, even for
    // NAME=ME, address-book names or a full base64 destination, and an unavailable
    // LeaseSet is answered with LEASESET_NOT_FOUND.
    if want_options {
        let target_hash: Option<[u8; 32]> = if name == "ME" {
            own_hash
        } else if let Some(dest) = parse_destination_from_base64(&name) {
            Some(*dest.ident_hash())
        } else if let Some(ref cb) = lookup_cb {
            match cb(&name) {
                Some(ResolvedDest::Identity(identity)) => Some(*identity.ident_hash()),
                Some(ResolvedDest::Hash(hash)) => Some(hash),
                _ => None,
            }
        } else {
            None
        };

        let Some(hash) = target_hash else {
            writer
                .write_all(format!("NAMING REPLY RESULT=KEY_NOT_FOUND NAME={name}\n").as_bytes())
                .await?;
            writer.flush().await?;
            return Ok(());
        };

        let resolved_ls = backend
            .as_ref()
            .and_then(|b| b.resolve_leaseset_options(&hash, own_hash.as_ref()));
        match resolved_ls {
            Some((identity, opts)) => {
                let dest_b64 = i2p_core::i2p_base64::encode(identity.to_bytes());
                let opts_suffix = i2p_core::service_record::format_sam_options(&opts);
                let reply = format!(
                    "NAMING REPLY RESULT=OK NAME={} VALUE={}{}\n",
                    name, dest_b64, opts_suffix
                );
                writer.write_all(reply.as_bytes()).await?;
                writer.flush().await?;
                info!(name, options = opts.len(), "SAM naming lookup with OPTIONS=true succeeded");
            }
            None => {
                writer
                    .write_all(
                        format!("NAMING REPLY RESULT=LEASESET_NOT_FOUND NAME={name}\n").as_bytes(),
                    )
                    .await?;
                writer.flush().await?;
            }
        }
        return Ok(());
    }

    // NAME=ME resolves to the destination of the session on this socket, which is
    // useful for TRANSIENT sessions.
    if name == "ME" {
        match local_dest {
            Some(d) => {
                let dest_b64 = i2p_core::i2p_base64::encode(d.to_bytes());
                let reply = format!("NAMING REPLY RESULT=OK NAME=ME VALUE={}\n", dest_b64);
                writer.write_all(reply.as_bytes()).await?;
                writer.flush().await?;
                info!("SAM naming lookup: NAME=ME served from the session");
            }
            None => {
                // The router's shared local destination is the fallback when this socket has
                // none; without one there is nothing to resolve.
                writer
                    .write_all(b"NAMING REPLY RESULT=KEY_NOT_FOUND NAME=ME\n")
                    .await?;
                writer.flush().await?;
            }
        }
        return Ok(());
    }

    if let Some(ref cb) = lookup_cb {
        if let Some(resolved) = cb(&name) {
            // Full identities reply with their serialized form, while a bare hash from a b33
            // or ELS2 resolution replies with the 32-byte hash value.
            let value_bytes = match resolved {
                ResolvedDest::Identity(identity) => identity.to_bytes(),
                ResolvedDest::Hash(hash) => {
                    if let Some(ref b) = backend {
                        let resolved_id = match b.resolve_destination(&hash, own_hash.as_ref(), true) {
                            crate::DestinationResolve::Found(id) => Some(id),
                            crate::DestinationResolve::Pending => {
                                let deadline =
                                    tokio::time::Instant::now() + SAM_NAMING_LOOKUP_TIMEOUT;
                                loop {
                                    if tokio::time::Instant::now() >= deadline {
                                        break None;
                                    }
                                    tokio::time::sleep(SAM_NAMING_LOOKUP_POLL).await;
                                    match b.resolve_destination(&hash, own_hash.as_ref(), false) {
                                        crate::DestinationResolve::Found(id) => break Some(id),
                                        crate::DestinationResolve::Pending => continue,
                                        crate::DestinationResolve::NotFound => break None,
                                    }
                                }
                            }
                            crate::DestinationResolve::NotFound => None,
                        };
                        match resolved_id {
                            Some(id) => id.to_bytes(),
                            None => {
                                writer
                                    .write_all(
                                        format!("NAMING REPLY RESULT=KEY_NOT_FOUND NAME={name}\n")
                                            .as_bytes(),
                                    )
                                    .await?;
                                writer.flush().await?;
                                return Ok(());
                            }
                        }
                    } else {
                        hash.to_vec()
                    }
                }
                // A name whose ELS2 is still being fetched has no key to publish yet, so the
                // client retries the lookup later.
                ResolvedDest::Pending => {
                    writer
                        .write_all(
                            format!("NAMING REPLY RESULT=KEY_NOT_FOUND NAME={name}\n").as_bytes(),
                        )
                        .await?;
                    writer.flush().await?;
                    return Ok(());
                }
            };
            let dest_b64 = i2p_core::i2p_base64::encode(&value_bytes);
            let reply = format!("NAMING REPLY RESULT=OK NAME={} VALUE={}\n", name, dest_b64);
            writer.write_all(reply.as_bytes()).await?;
            writer.flush().await?;
            info!(name, "SAM naming lookup succeeded");
        } else {
            writer
                .write_all(
                    format!("NAMING REPLY RESULT=KEY_NOT_FOUND NAME={}\n", name).as_bytes(),
                )
                .await?;
            writer.flush().await?;
        }
    } else {
        writer
            .write_all(
                format!("NAMING REPLY RESULT=KEY_NOT_FOUND NAME={}\n", name).as_bytes(),
            )
            .await?;
        writer.flush().await?;
    }

    Ok(())
}

// --- Utility Functions -------------------------------------------------------

/// Handles DEST GENERATE, replying with the public identity and the full
/// private-keys blob as `DEST REPLY PUB=<b64 identity> PRIV=<b64 private keys>`.
async fn handle_dest_generate(
    line: &str,
    writer: &mut (impl AsyncWriteExt + Unpin),
) -> Result<()> {
    let mut sig_type: u16 = 7;
    for part in line.split_whitespace().skip(1) {
        if let Some(v) = part.strip_prefix("SIGNATURE_TYPE=") {
            sig_type = v.parse::<u16>().unwrap_or(7);
        }
    }
    if sig_type != 7 {
        writer
            .write_all(b"DEST REPLY RESULT=I2P_ERROR MESSAGE=unsupported signature type\n")
            .await?;
        writer.flush().await?;
        return Ok(());
    }
    let local = i2p_core::destination::LocalDestination::generate();
    let pub_b64 = i2p_core::i2p_base64::encode(local.identity.to_bytes());
    let priv_b64 = i2p_core::i2p_base64::encode(local.private_keys_blob());
    writer
        .write_all(format!("DEST REPLY PUB={pub_b64} PRIV={priv_b64}\n").as_bytes())
        .await?;
    writer.flush().await?;
    info!("SAM destination generated");
    Ok(())
}

/// Answers a PING with `PONG <tag>`, echoing the text after the command; the
/// socket stays open and further commands remain valid.
async fn send_pong(
    writer: &mut (impl AsyncWriteExt + Unpin),
    ping_line: &str,
) -> Result<()> {
    let tag = ping_line
        .strip_prefix("PING")
        .map(str::trim_start)
        .unwrap_or("");
    if tag.is_empty() {
        writer.write_all(b"PONG\n").await?;
    } else {
        writer.write_all(format!("PONG {tag}\n").as_bytes()).await?;
    }
    writer.flush().await?;
    Ok(())
}

/// Sends a SAM reply message.
async fn send_sam_reply(
    writer: &mut (impl AsyncWriteExt + Unpin),
    command: &str,
    key: &str,
    value: &str,
) -> Result<()> {
    let reply = format!("{} {}={}\n", command, key, value);
    writer.write_all(reply.as_bytes()).await?;
    writer.flush().await?;
    Ok(())
}

/// Sends a reply that must not wait forever on a client which stopped reading: a
/// session that was created is registered before this runs, so a stuck connection
/// only delays its own answer.
async fn write_reply_with_deadline(
    writer: &mut (impl AsyncWriteExt + Unpin),
    reply: &[u8],
    deadline: std::time::Duration,
) -> Result<()> {
    match tokio::time::timeout(deadline, async {
        writer.write_all(reply).await?;
        writer.flush().await
    })
    .await
    {
        Ok(result) => result.map_err(Into::into),
        Err(_) => Err(anyhow!("SAM reply write timed out after {deadline:?}")),
    }
}

/// Parses a base64-encoded I2P destination into an `IdentityEx`.
fn parse_destination_from_base64(s: &str) -> Option<IdentityEx> {
    let bytes = i2p_core::i2p_base64::decode(s).ok()?;
    IdentityEx::from_bytes(&bytes)
}

/// Generates a transient, ephemeral destination for anonymous sessions, using the
/// compressible random padding of Proposal 161.
fn generate_transient_destination(sig_type: u16) -> (IdentityEx, PrivateKey) {
    use ed25519_dalek::{SigningKey, VerifyingKey};
    use rand::TryRng;
    use x25519_dalek::StaticSecret as X25519Secret;

    let mut seed = [0u8; 32];
    rand::rngs::SysRng
        .try_fill_bytes(&mut seed)
        .expect("OS CSPRNG");

    // A fresh Ed25519 signing key is drawn for the destination.
    let ed_signing = SigningKey::from_bytes(&seed);
    let ed_verify: VerifyingKey = ed_signing.verifying_key();

    // A fresh X25519 encryption key is drawn beside it.
    let x_secret = X25519Secret::random();

    // Proposal 161 fills the unused Destination fields with 32 random bytes repeated
    // 11 times.
    let mut padding = [0u8; 32];
    rand::rngs::SysRng
        .try_fill_bytes(&mut padding)
        .expect("OS CSPRNG");
    let identity = IdentityEx::new_ed25519_elgamal_p161(&ed_verify.to_bytes(), &padding);

    // The private key material is stored for the session's later use.
    let mut priv_key_bytes = Vec::with_capacity(64);
    priv_key_bytes.extend_from_slice(&x_secret.to_bytes());
    priv_key_bytes.extend_from_slice(&ed_signing.to_bytes());
    let priv_key = PrivateKey::new(priv_key_bytes, sig_type);

    (identity, priv_key)
}

/// Returns the current time in milliseconds since the Unix epoch.
fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(test)]
mod tests;
