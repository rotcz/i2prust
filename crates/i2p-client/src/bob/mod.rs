//! BOB (Basic Open Bridge) protocol implementation.
//!
//! BOB is a simple text-based command protocol over TCP for managing I2P
//! tunnels; it lets client applications create and manage I2P tunnels without
//! implementing the full I2P protocol stack.
//!
//! The commands fall into a few quiet families. `zap` closes the command
//! connection without a reply, while `quit` disconnects with `OK Bye!`; `start`
//! and `stop` begin and end the tunnel, `setnick <nick>` gives it a nickname
//! and `getnick` reads that nickname back, and `clear` returns the session to
//! its blank beginning. Keys and destinations are handled by `newkeys`, which
//! generates fresh destination keys and holds the full `PrivateKeys` blob;
//! `getkeys`, which returns that blob in base64; `setkeys <keys>`, which
//! accepts the same base64 `PrivateKeys` blob; and `getdest`, which returns the
//! current public destination in base64. The four proxy setters
//! `outhost <host>`, `outport <port>`, `inhost <host>` and `inport <port>`
//! choose where traffic is forwarded, `settunneltype <type>` selects a `socks`
//! or `httpproxy` tunnel, `quiet` suppresses the peer destination line on
//! tunnel data, and `option <key>=<value>` adds a tunnel option. Name service
//! is served by `lookup <name>` and `lookuplocal <name>`, the streaming ECHO
//! round trip by `ping <dest>`, which answers `OK pong ... time=N ms`; `status`
//! reports the tunnel state, `list` emits `DATA ...` status lines followed by
//! `OK Listing done`, and `help` reproduces the command summary.
//!
//! The dialect speaks the published BOB framing: the banner is `BOB 00.00.10`
//! followed by `OK`, and every command answers with `OK [text]` or
//! `ERROR <text>`.
//!
//! The I2P BOB protocol specification remains the authority for the command
//! grammar and the meaning of its replies.

use crate::activity::ListenerActivity;
use crate::pump::StreamLease;
use anyhow::Result;
use i2p_core::identity::IdentityEx;
use i2p_crypto::keys::PrivateKey;
use i2p_streaming::stream::{Stream, StreamingDestination};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::Mutex as StdMutex;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, RwLock};
use tracing::{debug, error, info, warn};

// The fixed measures of the bridge -- its default port, the lengths of its
// buffers and its patient deadlines -- are gathered here.

/// The port on which a BOB listener waits when no other is configured.
pub const BOB_DEFAULT_PORT: u16 = 2827;

/// The maximum length of a BOB command line, 1024 bytes, matching the published
/// command buffer size; a line that grows beyond it closes the connection
/// instead of extending the buffer.
const MAX_BOB_LINE: usize = 1024;

/// The deadline for the first line of an IN-side connection, which carries the
/// destination address; without it, a client that connects and then falls silent
/// would pin its task and its descriptor forever.
const BOB_IN_LINE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// The number of BOB connections the bridge serves at once before newly accepted
/// sockets are dropped, for an unbounded `tokio::spawn` for every accepted socket
/// would exhaust the file descriptors.
const MAX_CONCURRENT_CONNECTIONS: usize = 128;

/// The 8000-millisecond window allowed for a `ping` round trip; when it passes
/// without a pong, the command answers `ERROR timeout`.
pub const BOB_PING_TIMEOUT_MS: u64 = 8000;

/// The number of forward slots one BOB OUT listener may have dialing at the
/// same time.
///
/// Draining the accept queue on every wakeup must not turn a burst of SYNs into an
/// unbounded pile of dial tasks, so the streams left waiting in the queue remain
/// bounded and expire on their own.
const MAX_BOB_OUT_FORWARDS: usize = 64;

/// The bounded wait of the OUT acceptor; because a wakeup arrives as soon as a
/// stream is queued, this pause is only the safety net.
const BOB_ACCEPT_IDLE: std::time::Duration = std::time::Duration::from_secs(1);

/// The number of local connections one `BOB IN` listener serves at once before
/// further accepts are dropped; the listener is reachable by any local process, and
/// it used to spawn one task per accepted socket without any bound.
const MAX_BOB_IN_CONNECTIONS: usize = 256;

/// How long a BOB control connection may remain silent **before it owns a running
/// tunnel**. A tunnel lives exactly as long as the connection that started it, so
/// an established session is never timed out; a socket that holds only a nickname
/// and its keys, however, must not pin a task and a descriptor forever.
const BOB_CONTROL_IDLE: std::time::Duration = std::time::Duration::from_secs(600);

/// The deadline for writing one reply to the control socket; a client that stops
/// reading must not pin its connection, and the `tunnels` snapshot that connection
/// may hold, for the whole life of the router.
const BOB_WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// The deadline for dialing the local OUT target; since the connect is triggered by
/// an I2P peer, an unresponsive target must not be allowed to hold a forward slot
/// forever.
const BOB_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

const BOB_LOOKUP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
const BOB_LOOKUP_POLL: std::time::Duration = std::time::Duration::from_millis(200);

// The kind of proxy a tunnel presents -- a SOCKS proxy or an HTTP proxy -- is
// chosen here.

/// The kind of tunnel BOB creates, either a SOCKS proxy or an HTTP proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BobTunnelType {
    /// A SOCKS proxy tunnel.
    Socks,
    /// An HTTP proxy tunnel.
    HttpProxy,
}

impl BobTunnelType {
    #[allow(clippy::should_implement_trait)] // It mirrors the BOB command name.
    pub fn from_str(s: &str) -> Option<Self> {
        match s.to_uppercase().as_str() {
            "SOCKS" => Some(Self::Socks),
            "HTTP_PROXY" => Some(Self::HttpProxy),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Socks => "SOCKS",
            Self::HttpProxy => "HTTP_PROXY",
        }
    }
}

// A single BOB tunnel, its identity and its forwarding settings, is described
// by the structure below.

/// A BOB tunnel, gathering the identity, the keys and the forwarding settings
/// of one I2P tunnel configuration.
#[derive(Clone)]
pub struct BobTunnel {
    /// The nickname under which the tunnel is known to the session.
    pub nick: String,
    /// The proxy type of the tunnel.
    pub tunnel_type: BobTunnelType,
    /// The local destination identity of the tunnel.
    pub local_dest: Option<IdentityEx>,
    /// The private key belonging to that local destination.
    pub local_private_key: Option<PrivateKey>,
    /// The full `PrivateKeys` blob
    /// (`[destination][256-byte private key][signing private key]`), held
    /// exactly as `getkeys` returns it and `setkeys` expects it back; the same
    /// encoding is used when a destination is reported through SAM's
    /// `SESSION STATUS DESTINATION=`.
    pub private_keys_blob: Option<Vec<u8>>,
    /// The host of the outbound proxy target.
    pub out_host: String,
    /// The port of the outbound proxy target.
    pub out_port: u16,
    /// The host on which the inbound proxy listener waits.
    pub in_host: String,
    /// The port on which the inbound proxy listener waits.
    pub in_port: u16,
    /// Whether the tunnel has been started and is running.
    pub is_running: bool,
    /// Whether the tunnel keeps quiet and suppresses the peer destination line
    /// on forwarded data.
    pub is_quiet: bool,
    /// The key/value options attached to the tunnel.
    pub options: HashMap<String, String>,
    /// The router-owned streaming endpoint, installed by `newkeys` or `setkeys`
    /// when a router backend is attached.
    pub streaming: Option<Arc<Mutex<StreamingDestination>>>,
    /// The creation time of the nickname, in milliseconds since the Unix epoch.
    pub created_at: u64,
}

impl BobTunnel {
    pub fn new(nick: String) -> Self {
        Self {
            nick,
            tunnel_type: BobTunnelType::Socks,
            local_dest: None,
            local_private_key: None,
            private_keys_blob: None,
            out_host: "127.0.0.1".to_string(),
            out_port: 0,
            in_host: "127.0.0.1".to_string(),
            in_port: 0,
            is_running: false,
            is_quiet: false,
            options: HashMap::new(),
            streaming: None,
            created_at: now_ms(),
        }
    }

    /// Generates new destination keys in standalone mode, drawing a
    /// `LocalDestination` from `i2p-core` so that `getkeys` yields the
    /// canonical `PrivateKeys` blob just as the backend path does.
    pub fn generate_keys(&mut self) {
        let local = i2p_core::destination::LocalDestination::generate();
        self.private_keys_blob = Some(local.private_keys_blob());
        self.local_dest = Some(local.identity.clone());
        self.local_private_key = None;
    }
}

// Observing the live tunnels -- snapshots the console can read without
// disturbing the accept loop -- is the concern of the types below.

/// A handle to the live BOB tunnels, cloned out of [`BobBridge`] so that the router
/// may list them while the accept loop still owns the bridge.
#[derive(Clone, Default)]
pub struct BobTunnelTable {
    tunnels: Arc<RwLock<HashMap<String, BobTunnel>>>,
}

/// One live tunnel in the shape that the router's `GET /api/bridges` reports
/// it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BobTunnelSnapshot {
    /// The nickname of the tunnel.
    pub nick: String,
    /// The proxy style, spelled either `SOCKS` or `HTTP_PROXY`.
    pub style: &'static str,
    /// The public `.b32.i2p` address of the tunnel destination, when a
    /// destination exists.
    pub address: Option<String>,
    /// Whether `start` has been issued and the tunnel has not since been
    /// stopped.
    pub running: bool,
    /// The number of whole seconds elapsed since the nickname was created.
    pub age_secs: u64,
}

impl BobTunnelTable {
    /// Takes a snapshot of every live tunnel, sorted by nickname so that the
    /// console table does not reshuffle itself between polls.
    pub async fn snapshot(&self) -> Vec<BobTunnelSnapshot> {
        let now = now_ms();
        let tunnels = self.tunnels.read().await;
        let mut rows: Vec<BobTunnelSnapshot> = tunnels
            .values()
            .map(|t| BobTunnelSnapshot {
                nick: t.nick.clone(),
                style: t.tunnel_type.as_str(),
                address: t
                    .local_dest
                    .as_ref()
                    .map(|d| crate::b32_address(d.ident_hash())),
                running: t.is_running,
                age_secs: now.saturating_sub(t.created_at) / 1000,
            })
            .collect();
        rows.sort_by(|a, b| a.nick.cmp(&b.nick));
        rows
    }
}

/// A tunnel destination as the router backend created it.
pub struct BobCreatedTunnel {
    /// The identity that the tunnel's local destination presents to the
    /// network.
    pub destination: IdentityEx,
    /// The full `PrivateKeys` blob returned by `getkeys`, laid out as
    /// `[destination][256-byte legacy private key][signing private key]`.
    pub private_keys_blob: Vec<u8>,
    /// The streaming endpoint owned by the router for this tunnel.
    pub streaming: Arc<Mutex<StreamingDestination>>,
}

/// The reason why the backend declined to allocate a tunnel destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BobCreateError {
    /// The same private keys already host a live destination, and that existing
    /// destination is left untouched; replacing it and then destroying it once
    /// killed the first session's tunnel (the BOB half).
    DuplicateDest,
    /// The supplied key blob could not be parsed.
    InvalidKeys,
}

/// A router-provided BOB backend, responsible for allocating tunnel
/// destinations, whether transient or built from client-supplied keys, and for
/// registering them with the router's live destination pipeline, where inbound
/// routing, LS2 publication and stream flushing take place.
pub trait BobBackend: Send + Sync {
    /// Allocates a tunnel destination, or re-creates it from `private_key` when
    /// keys are supplied.
    fn create_tunnel(
        &self,
        nick: &str,
        private_key: Option<&[u8]>,
    ) -> std::result::Result<BobCreatedTunnel, BobCreateError>;

    /// Allocates, or re-creates, a tunnel destination with a set of BOB `option`
    /// key/value pairs, such as `inbound.length`, `outbound.length`,
    /// `inbound.quantity` and `outbound.quantity`; by default it delegates to
    /// [`Self::create_tunnel`].
    fn create_tunnel_with_options(
        &self,
        nick: &str,
        private_key: Option<&[u8]>,
        _options: &HashMap<String, String>,
    ) -> std::result::Result<BobCreatedTunnel, BobCreateError> {
        self.create_tunnel(nick, private_key)
    }

    /// Applies updated BOB tunnel options to a destination that already exists,
    /// as when the client sends `option key=value` after `newkeys` or
    /// `setkeys`.
    fn apply_tunnel_options(&self, _hash: &[u8; 32], _options: &HashMap<String, String>) {}

    /// Releases a tunnel destination that the backend no longer needs.
    fn destroy_tunnel(&self, hash: &[u8; 32]);

    /// Resolves a 32-byte destination hash to its full [`IdentityEx`].
    /// When `network_lookup` is `true` and the destination is not cached, the
    /// backend may spawn an asynchronous NetDB LeaseSet lookup and return
    /// [`crate::DestinationResolve::Pending`].
    fn resolve_destination(
        &self,
        _target: &[u8; 32],
        _requester: Option<&[u8; 32]>,
        _network_lookup: bool,
    ) -> crate::DestinationResolve {
        crate::DestinationResolve::NotFound
    }
}

// The configuration of the bridge -- whether it listens at all, and where, and
// which router ports lie beyond its reach -- is collected here.

/// The configuration governing the BOB bridge.
#[derive(Debug, Clone)]
pub struct BobConfig {
    /// Whether the BOB bridge is enabled at all.
    pub enabled: bool,
    /// The address to which the BOB TCP listener binds.
    pub bind_address: String,
    /// The port on which the BOB TCP listener accepts connections.
    pub port: u16,
    /// The local ports of the router's own services, such as its console, bridges
    /// and proxies, at which a tunnel must never be pointed through
    /// `outhost:outport`. Since any I2P peer that opens a stream to the tunnel
    /// destination can trigger the outbound dial, this list is what keeps BOB from
    /// becoming a proxy into the router itself (SSRF).
    pub protected_ports: Vec<u16>,
}

impl Default for BobConfig {
    fn default() -> Self {
        Self {
            // Disabled by default: the bridge has no authentication and would let
            // any local process open listeners and forward I2P streams into the
            // host, so the router opts in explicitly.
            enabled: false,
            bind_address: "127.0.0.1".to_string(),
            port: BOB_DEFAULT_PORT,
            // The standard ports of a default router installation; the router
            // replaces this list with the ports it has actually been configured
            // to use.
            protected_ports: crate::DEFAULT_ROUTER_SERVICE_PORTS.to_vec(),
        }
    }
}

// The bridge itself -- its listener, its tunnel table and the handles through
// which the router observes them -- is defined below.

/// The BOB bridge, which accepts TCP connections and answers them in the BOB
/// protocol.
pub struct BobBridge {
    config: BobConfig,
    tunnels: Arc<RwLock<HashMap<String, BobTunnel>>>,
    /// The count of open client connections, which the router reads through
    /// [`Self::activity`].
    activity: ListenerActivity,
    /// The callback through which destination names are looked up.
    lookup_callback: Option<crate::LookupCb>,
    /// The router backend that allocates tunnel destinations, absent when the
    /// bridge runs in standalone mode.
    backend: Option<Arc<dyn BobBackend>>,
}

impl BobBridge {
    /// Creates a new BOB bridge with no backend and no lookup callback
    /// attached.
    pub fn new(config: BobConfig) -> Self {
        Self {
            config,
            tunnels: Arc::new(RwLock::new(HashMap::new())),
            activity: ListenerActivity::default(),
            lookup_callback: None,
            backend: None,
        }
    }

    /// Returns a handle on the live tunnel registry, so that the router may
    /// list tunnels without taking the bridge away from its accept loop.
    pub fn tunnels(&self) -> BobTunnelTable {
        BobTunnelTable {
            tunnels: self.tunnels.clone(),
        }
    }

    /// Returns the live client-connection counters of the bridge.
    pub fn activity(&self) -> ListenerActivity {
        self.activity.clone()
    }

    /// Attaches the router backend that supplies tunnel destinations and live
    /// routing.
    pub fn set_backend(&mut self, backend: Arc<dyn BobBackend>) {
        self.backend = Some(backend);
    }

    /// Installs the callback used to look up destinations by name.
    pub fn set_lookup_callback<F>(&mut self, callback: F)
    where
        F: Fn(&str) -> Option<crate::ResolvedDest> + Send + Sync + 'static,
    {
        self.lookup_callback = Some(Arc::new(callback));
    }

    /// Starts the BOB bridge listener and serves connections until the task is
    /// cancelled.
    pub async fn run(&self) -> Result<()> {
        if !self.config.enabled {
            info!("BOB bridge is disabled");
            return Ok(());
        }

        let addr = format!("{}:{}", self.config.bind_address, self.config.port);
        let listener = TcpListener::bind(&addr).await?;
        info!(addr = %addr, "BOB bridge started");

        let tunnels = self.tunnels.clone();
        let config = self.config.clone();
        let lookup_cb = self.lookup_callback.clone();
        let backend = self.backend.clone();
        let activity = self.activity.clone();
        let limiter = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_CONNECTIONS));

        loop {
            match listener.accept().await {
                Ok((stream, peer_addr)) => {
                    // Nagle's algorithm would hold back BOB status lines and
                    // forwarded segments for the delayed-ACK window, so it is
                    // disabled on every accepted stream.
                    let _ = stream.set_nodelay(true);
                    let Ok(permit) = limiter.clone().try_acquire_owned() else {
                        debug!(peer = %peer_addr, "BOB: connection limit reached, dropping");
                        activity.rejected();
                        drop(stream);
                        continue;
                    };
                    info!(peer = %peer_addr, "BOB connection accepted");
                    let tunnels = tunnels.clone();
                    let config = config.clone();
                    let lookup_cb = lookup_cb.clone();
                    let backend = backend.clone();
                    let activity = activity.clone();

                    tokio::spawn(async move {
                        let _connection = activity.accepted();
                        let _permit = permit;
                        if let Err(e) =
                            handle_bob_connection(stream, tunnels, config, lookup_cb, backend).await
                        {
                            warn!(peer = %peer_addr, error = %e, "BOB connection error");
                        }
                    });
                }
                Err(e) => {
                    error!(error = %e, "BOB accept error");
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
            }
        }
    }
}

// The handling of a single connection -- its redaction rules, its target guard
// and its command loop -- occupies the section that follows.

/// Redacts the secret argument of a BOB command before the command is logged.
///
/// The `setkeys <blob>` command carries the same base64 `PrivateKeys` blob that
/// `getkeys` returns, and the BOB DEBUG lines settle into the ring buffer served by
/// `/api/logs`, where the blob must never be written. All other commands remain
/// readable, since they are needed for interop forensics.
fn redact_bob_command(line: &str) -> std::borrow::Cow<'_, str> {
    let mut parts = line.split_whitespace();
    if let Some(command) = parts.next() {
        if command.eq_ignore_ascii_case("setkeys") && parts.next().is_some() {
            return std::borrow::Cow::Borrowed("setkeys <redacted>");
        }
    }
    std::borrow::Cow::Borrowed(line)
}

/// Determines whether a BOB tunnel target (`outhost:outport`) points at one of
/// the router's own local services.
///
/// The OUT side dials the target for every stream that an I2P peer opens to the
/// tunnel destination, so a target on this host or on the local network that
/// matches a router port would let the network drive the console, the bridges or
/// the proxies (SSRF).
fn is_router_service_target(host: &str, port: u16, protected: &[u16]) -> bool {
    if !protected.contains(&port) {
        return false;
    }
    match host.parse::<std::net::IpAddr>() {
        // `to_canonical` folds an IPv4-mapped IPv6 literal such as
        // `::ffff:127.0.0.1` into the IPv4 address it names; without that step the
        // v6 arm rejected only `::1` and `::`, and a mapped loopback address could
        // still reach the router's own ports.
        Ok(ip) => match ip.to_canonical() {
            std::net::IpAddr::V4(v4) => {
                v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified()
            }
            std::net::IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified(),
        },
        // A host that is not an IP literal, or that is empty, is left to fail
        // on its own when the dial is attempted.
        Err(_) => false,
    }
}

/// Handles one BOB TCP connection from its banner through the last command to
/// its cleanup.
async fn handle_bob_connection(
    mut stream: TcpStream,
    tunnels: Arc<RwLock<HashMap<String, BobTunnel>>>,
    config: BobConfig,
    lookup_cb: Option<crate::LookupCb>,
    backend: Option<Arc<dyn BobBackend>>,
) -> Result<()> {
    let (reader, mut writer) = stream.split();
    let mut reader = BufReader::new(reader);
    let mut line = String::new();

    // The tunnel state that this connection currently holds.
    let mut current_tunnel: Option<BobTunnel> = None;
    // The tasks of the running tunnel: its local listener and its I2P stream
    // forwarder.
    let mut running: Vec<tokio::task::JoinHandle<()>> = Vec::new();
    // The destination hash that this connection registered with the backend.
    let mut created_hash: Option<[u8; 32]> = None;
    // The nickname of the tunnel that this connection actually started; only that
    // nickname may be unregistered when the connection ends, because `getnick` can
    // adopt a tunnel that another live connection still owns.
    let mut started_nick: Option<String> = None;

    // The session opens, as the protocol requires, with a banner line followed
    // by an empty `OK`.
    bob_write(&mut writer, b"BOB 00.00.10\n").await?;
    bob_reply_ok(&mut writer, "").await?;

    loop {
        // A control connection without a running tunnel is bounded in time, so that
        // a local process which connects and then falls silent cannot pin a
        // descriptor for the life of the router; once a tunnel runs, the session
        // becomes its owner and is no longer timed.
        let read = if current_tunnel.as_ref().is_some_and(|t| t.is_running) {
            read_line_capped(&mut reader, &mut line, MAX_BOB_LINE).await
        } else {
            match tokio::time::timeout(
                BOB_CONTROL_IDLE,
                read_line_capped(&mut reader, &mut line, MAX_BOB_LINE),
            )
            .await
            {
                Ok(read) => read,
                Err(_) => {
                    debug!("BOB: idle control connection closed");
                    break;
                }
            }
        };
        let n = read?;
        if n == 0 {
            debug!("BOB connection closed by peer");
            break;
        }

        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        debug!(line = %redact_bob_command(trimmed), "BOB received");

        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        let command = parts[0].to_lowercase();

        match command.as_str() {
            "zap" => {
                // `zap` closes the connection without a reply, leaving the
                // cleanup below to release this session's tunnel.
                debug!("BOB: zap received, closing connection");
                break;
            }
            "quit" => {
                bob_reply_ok(&mut writer, "Bye!").await?;
                break;
            }
            "start" => {
                let Some(tunnel) = current_tunnel.as_mut() else {
                    bob_reply_error(&mut writer, "no nickname has been set").await?;
                    continue;
                };
                if tunnel.is_running {
                    bob_reply_error(&mut writer, "tunnel is active").await?;
                    continue;
                }
                if tunnel.private_keys_blob.is_none() && tunnel.local_dest.is_none() {
                    bob_reply_error(&mut writer, "Keys must be set.").await?;
                    continue;
                }
                if tunnel.in_port == 0 && tunnel.out_port == 0 {
                    bob_reply_error(
                        &mut writer,
                        "(inhost):inport or outhost:outport must be set.",
                    )
                    .await?;
                    continue;
                }
                // Non-empty hosts must be IP literals, since hostname operands are
                // not yet accepted here either; this rule was recorded -10-01.
                if !tunnel.in_host.is_empty()
                    && tunnel.in_host.parse::<std::net::IpAddr>().is_err()
                {
                    bob_reply_error(&mut writer, "inhost must be a valid IPv4 address.")
                        .await?;
                    continue;
                }
                if !tunnel.out_host.is_empty()
                    && tunnel.out_host.parse::<std::net::IpAddr>().is_err()
                {
                    bob_reply_error(&mut writer, "outhost must be a IPv4 address.").await?;
                    continue;
                }
                if tunnel.out_port != 0
                    && is_router_service_target(
                        &tunnel.out_host,
                        tunnel.out_port,
                        &config.protected_ports,
                    )
                {
                    bob_reply_error(
                        &mut writer,
                        "outhost:outport targets a router service port.",
                    )
                    .await?;
                    continue;
                }
                let Some(sd) = tunnel.streaming.clone() else {
                    // A standalone bridge allocates destinations but has no
                    // routing or streaming pipeline attached, so a start cannot
                    // proceed.
                    bob_reply_error(&mut writer, "No streaming destination").await?;
                    continue;
                };
                for h in running.drain(..) {
                    h.abort();
                }
                // When the nickname has been changed since the previous start,
                // that start has no runtime left, and its table entry is
                // removed along with its tasks.
                if let Some(old) = started_nick.take() {
                    if old != tunnel.nick {
                        tunnels.write().await.remove(&old);
                    }
                }
                running = spawn_bob_tunnel(
                    sd,
                    tunnel.in_host.clone(),
                    tunnel.in_port,
                    tunnel.out_host.clone(),
                    tunnel.out_port,
                    lookup_cb.clone(),
                    tunnel.is_quiet,
                );
                tunnel.is_running = true;
                started_nick = Some(tunnel.nick.clone());
                tunnels
                    .write()
                    .await
                    .insert(tunnel.nick.clone(), tunnel.clone());
                info!(
                    nick = %tunnel.nick,
                    in_port = tunnel.in_port,
                    out_port = tunnel.out_port,
                    "BOB tunnel started"
                );
                bob_reply_ok(&mut writer, "Tunnel starting").await?;
            }
            "stop" => {
                let Some(tunnel) = current_tunnel.as_mut() else {
                    bob_reply_error(&mut writer, "tunnel is inactive").await?;
                    continue;
                };
                if !tunnel.is_running {
                    bob_reply_error(&mut writer, "tunnel is inactive").await?;
                    continue;
                }
                tunnel.is_running = false;
                tunnels.write().await.remove(&tunnel.nick);
                started_nick = None;
                for h in running.drain(..) {
                    h.abort();
                }
                info!(nick = %tunnel.nick, "BOB tunnel stopped");
                bob_reply_ok(&mut writer, "Tunnel stopping").await?;
            }
            "setnick" => {
                if parts.len() < 2 {
                    bob_reply_error(&mut writer, "no nickname has been set").await?;
                    continue;
                }
                let nick = parts[1..].join(" ");
                if tunnels.read().await.contains_key(&nick) {
                    // Nicknames already present in the live tunnel table are
                    // refused with `ERROR tunnel is active`, so that two
                    // sessions cannot quietly share a name.
                    bob_reply_error(&mut writer, "tunnel is active").await?;
                    continue;
                }
                current_tunnel = Some(BobTunnel::new(nick.clone()));
                bob_reply_ok(&mut writer, &format!("Nickname set to {nick}")).await?;
            }
            "getnick" => {
                if let Some(nick) = parts.get(1) {
                    let found = tunnels.read().await.get(*nick).cloned();
                    match found {
                        Some(t) => current_tunnel = Some(t),
                        None => {
                            bob_reply_error(&mut writer, "no nickname has been set").await?;
                            continue;
                        }
                    }
                }
                match current_tunnel.as_ref() {
                    Some(t) => {
                        bob_reply_ok(&mut writer, &format!("Nickname set to {}", t.nick)).await?
                    }
                    None => bob_reply_error(&mut writer, "no nickname has been set").await?,
                }
            }
            "newkeys" => {
                let Some(tunnel) = current_tunnel.as_mut() else {
                    bob_reply_error(&mut writer, "no nickname has been set").await?;
                    continue;
                };
                // Optional `SIGNATURE_TYPE` and `CRYPTO_TYPE` operands are
                // accepted and ignored, because this implementation creates
                // only Ed25519 and X25519 keys, as the protocol's own defaults
                // do.
                if let Some(b) = backend.as_ref() {
                    match b.create_tunnel_with_options(&tunnel.nick, None, &tunnel.options) {
                        Ok(created) => {
                            // The previous destination is released only once the
                            // new one exists, so that a refused replacement leaves
                            // the tunnel as usable as before.
                            if let Some(hash) = created_hash.replace(*created.destination.ident_hash()) {
                                b.destroy_tunnel(&hash);
                            }
                            let public =
                                i2p_core::i2p_base64::encode(created.destination.to_bytes());
                            tunnel.local_dest = Some(created.destination);
                            tunnel.private_keys_blob = Some(created.private_keys_blob);
                            tunnel.streaming = Some(created.streaming);
                            bob_reply_ok(&mut writer, &public).await?;
                        }
                        Err(e) => {
                            warn!(error = ?e, "BOB: backend tunnel creation failed");
                            bob_reply_error(&mut writer, bob_create_error_text(e)).await?;
                        }
                    }
                } else {
                    tunnel.generate_keys();
                    let public = tunnel
                        .local_dest
                        .as_ref()
                        .map(|d| i2p_core::i2p_base64::encode(d.to_bytes()))
                        .unwrap_or_default();
                    bob_reply_ok(&mut writer, &public).await?;
                }
            }
            "getkeys" => {
                // `getkeys` answers with the full serialized `PrivateKeys`
                // blob, the very string that `setkeys` consumes.
                match current_tunnel
                    .as_ref()
                    .and_then(|t| t.private_keys_blob.as_ref())
                {
                    Some(blob) => {
                        let b64 = i2p_core::i2p_base64::encode(blob);
                        bob_reply_ok(&mut writer, &b64).await?;
                    }
                    None => bob_reply_error(&mut writer, "keys are not set").await?,
                }
            }
            "setkeys" => {
                let keys_bytes = parts
                    .get(1)
                    .and_then(|s| i2p_core::i2p_base64::decode(s).ok());
                let Some(keys_bytes) = keys_bytes else {
                    bob_reply_error(&mut writer, "invalid keys").await?;
                    continue;
                };
                let Some(tunnel) = current_tunnel.as_mut() else {
                    bob_reply_error(&mut writer, "no nickname has been set").await?;
                    continue;
                };
                // The round trip `setkeys $(getkeys)` is the ordinary case: the
                // keys name the destination already in place, so re-creating it
                // would be refused as a duplicate and would needlessly destroy the
                // live destination first.
                let same_dest = tunnel.local_dest.as_ref().is_some_and(|current| {
                    i2p_core::destination::LocalDestination::from_private_keys_blob(&keys_bytes)
                        .is_ok_and(|parsed| parsed.identity.ident_hash() == current.ident_hash())
                });
                if same_dest {
                    let public = tunnel
                        .local_dest
                        .as_ref()
                        .map(|d| i2p_core::i2p_base64::encode(d.to_bytes()))
                        .unwrap_or_default();
                    bob_reply_ok(&mut writer, &public).await?;
                    continue;
                }
                if let Some(b) = backend.as_ref() {
                    match b.create_tunnel_with_options(&tunnel.nick, Some(&keys_bytes), &tunnel.options) {
                        Ok(created) => {
                            // The previous destination is released only at this
                            // point, because a refusal on duplicate grounds must
                            // leave the live destination of this tunnel untouched.
                            if let Some(hash) =
                                created_hash.replace(*created.destination.ident_hash())
                            {
                                b.destroy_tunnel(&hash);
                            }
                            let public =
                                i2p_core::i2p_base64::encode(created.destination.to_bytes());
                            tunnel.local_dest = Some(created.destination);
                            tunnel.private_keys_blob = Some(created.private_keys_blob);
                            tunnel.streaming = Some(created.streaming);
                            bob_reply_ok(&mut writer, &public).await?;
                        }
                        Err(e) => {
                            warn!(error = ?e, "BOB: setkeys failed");
                            bob_reply_error(&mut writer, bob_create_error_text(e)).await?;
                        }
                    }
                } else {
                    // In standalone mode, the `PrivateKeys` blob is parsed
                    // directly, without any backend to consult.
                    match i2p_core::destination::LocalDestination::from_private_keys_blob(
                        &keys_bytes,
                    ) {
                        Ok(local) => {
                            let public = i2p_core::i2p_base64::encode(local.identity.to_bytes());
                            tunnel.local_dest = Some(local.identity.clone());
                            tunnel.private_keys_blob = Some(keys_bytes.clone());
                            bob_reply_ok(&mut writer, &public).await?;
                        }
                        Err(_) => bob_reply_error(&mut writer, "invalid keys").await?,
                    }
                }
            }
            "getdest" => {
                match current_tunnel.as_ref().and_then(|t| t.local_dest.as_ref()) {
                    Some(dest) => {
                        let b64 = i2p_core::i2p_base64::encode(dest.to_bytes());
                        bob_reply_ok(&mut writer, &b64).await?;
                    }
                    None => bob_reply_error(&mut writer, "keys are not set").await?,
                }
            }
            "outhost" => {
                match parts.get(1) {
                    Some(h) => {
                        if let Some(t) = current_tunnel.as_mut() {
                            t.out_host = h.to_string();
                        }
                        bob_reply_ok(&mut writer, "outhost set").await?;
                    }
                    None => bob_reply_error(&mut writer, "empty outhost").await?,
                }
            }
            "outport" => {
                match parts.get(1) {
                    Some(p) => match p.parse::<u16>() {
                        Ok(port) => {
                            if let Some(t) = current_tunnel.as_mut() {
                                t.out_port = port;
                            }
                            bob_reply_ok(&mut writer, "outbound port set").await?;
                        }
                        Err(_) => bob_reply_error(&mut writer, "port out of range").await?,
                    },
                    None => bob_reply_error(&mut writer, "empty outport").await?,
                }
            }
            "inhost" => {
                match parts.get(1) {
                    Some(h) => {
                        if let Some(t) = current_tunnel.as_mut() {
                            t.in_host = h.to_string();
                        }
                        bob_reply_ok(&mut writer, "inhost set").await?;
                    }
                    None => bob_reply_error(&mut writer, "empty inhost").await?,
                }
            }
            "inport" => {
                match parts.get(1) {
                    Some(p) => match p.parse::<u16>() {
                        Ok(port) => {
                            if let Some(t) = current_tunnel.as_mut() {
                                t.in_port = port;
                            }
                            bob_reply_ok(&mut writer, "inbound port set").await?;
                        }
                        Err(_) => bob_reply_error(&mut writer, "port out of range").await?,
                    },
                    None => bob_reply_error(&mut writer, "empty inport").await?,
                }
            }
            "quiet" => {
                // `quiet` is meaningful only for a nickname that exists and
                // only before its tunnel is running.
                match current_tunnel.as_mut() {
                    None => bob_reply_error(&mut writer, "no nickname has been set").await?,
                    Some(t) if t.is_running => {
                        bob_reply_error(&mut writer, "tunnel is active").await?
                    }
                    Some(t) => {
                        t.is_quiet = true;
                        bob_reply_ok(&mut writer, "Quiet set").await?;
                    }
                }
            }
            "lookup" | "lookuplocal" => {
                if parts.len() < 2 {
                    bob_reply_error(&mut writer, "empty lookup address").await?;
                    continue;
                }
                let is_local = command == "lookuplocal";
                let name = parts[1..].join(" ");
                match lookup_cb.as_ref().and_then(|cb| cb(&name)) {
                    Some(crate::ResolvedDest::Identity(dest)) => {
                        let b64 = i2p_core::i2p_base64::encode(dest.to_bytes());
                        bob_reply_ok(&mut writer, &b64).await?;
                    }
                    Some(crate::ResolvedDest::Hash(hash)) => {
                        let resolved = if let Some(ref backend) = backend {
                            let requester = current_tunnel
                                .as_ref()
                                .and_then(|t| t.local_dest.as_ref())
                                .map(|d| *d.ident_hash());
                            match backend.resolve_destination(&hash, requester.as_ref(), !is_local)
                            {
                                crate::DestinationResolve::Found(dest) => Some(dest),
                                crate::DestinationResolve::Pending if !is_local => {
                                    let deadline = tokio::time::Instant::now() + BOB_LOOKUP_TIMEOUT;
                                    loop {
                                        if tokio::time::Instant::now() >= deadline {
                                            break None;
                                        }
                                        tokio::time::sleep(BOB_LOOKUP_POLL).await;
                                        match backend.resolve_destination(
                                            &hash,
                                            requester.as_ref(),
                                            false,
                                        ) {
                                            crate::DestinationResolve::Found(dest) => {
                                                break Some(dest)
                                            }
                                            crate::DestinationResolve::Pending => continue,
                                            crate::DestinationResolve::NotFound => break None,
                                        }
                                    }
                                }
                                _ => None,
                            }
                        } else {
                            None
                        };
                        match resolved {
                            Some(dest) => {
                                let b64 = i2p_core::i2p_base64::encode(dest.to_bytes());
                                bob_reply_ok(&mut writer, &b64).await?;
                            }
                            None => bob_reply_error(&mut writer, "Address Not found").await?,
                        }
                    }
                    _ => bob_reply_error(&mut writer, "Address Not found").await?,
                }
            }
            "ping" => {
                // `ping` performs a streaming ECHO round trip to the peer,
                // answering `OK pong from <b32>.b32.i2p: time=N ms` (or the
                // shorter `OK pong: time=N ms`), and answers `ERROR timeout`
                // once `BOB_PING_TIMEOUT_MS` has passed without a pong.
                if parts.len() < 2 {
                    bob_reply_error(&mut writer, "empty ping address").await?;
                    continue;
                }
                let remote = lookup_cb
                    .as_ref()
                    .and_then(|cb| cb(parts[1]))
                    .and_then(|r| r.hash());
                let Some(remote) = remote else {
                    bob_reply_error(&mut writer, "Address Not found").await?;
                    continue;
                };
                let Some(sd) = current_tunnel.as_ref().and_then(|t| t.streaming.clone()) else {
                    bob_reply_error(&mut writer, "No local destination").await?;
                    continue;
                };
                {
                    let mut g = sd.lock().await;
                    g.send_ping(remote);
                }
                let started = std::time::Instant::now();
                let mut rtt = None;
                while started.elapsed() < std::time::Duration::from_millis(BOB_PING_TIMEOUT_MS) {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    if let Some(t) = sd.lock().await.take_pong(&remote) {
                        rtt = Some(t);
                        break;
                    }
                }
                match rtt {
                    Some(t) => {
                        let b32 = i2p_core::blinding::base32_encode(&remote);
                        bob_reply_ok(
                            &mut writer,
                            &format!("pong from {b32}.b32.i2p: time={t} ms"),
                        )
                        .await?;
                    }
                    None => bob_reply_error(&mut writer, "timeout").await?,
                }
            }
            "clear" => {
                // `clear` resets the current session: the tunnel that this
                // connection started dies with it, and its registry entry goes too,
                // for otherwise `setnick <nick>` would answer that the tunnel is
                // active for a tunnel that no longer exists; a tunnel adopted
                // through `getnick` belongs to another live connection and stays
                // listed.
                if let Some(nick) = started_nick.take() {
                    tunnels.write().await.remove(&nick);
                }
                current_tunnel = None;
                for h in running.drain(..) {
                    h.abort();
                }
                if let (Some(ref b), Some(hash)) = (&backend, created_hash.take()) {
                    b.destroy_tunnel(&hash);
                }
                bob_reply_ok(&mut writer, "cleared").await?;
            }
            "list" => {
                // The whole listing is built under the lock and written only after
                // the guard is released, so that a client which stops reading
                // cannot block every other BOB command, or the console snapshot, on
                // the `tunnels` read lock.
                let mut text = String::new();
                {
                    let map = tunnels.read().await;
                    for t in map.values() {
                        text.push_str(&bob_status_line(t));
                        text.push('\n');
                    }
                }
                if let Some(t) = &current_tunnel {
                    if !tunnels.read().await.contains_key(&t.nick) {
                        text.push_str(&bob_status_line(t));
                        text.push('\n');
                    }
                }
                bob_write(&mut writer, text.as_bytes()).await?;
                bob_reply_ok(&mut writer, "Listing done").await?;
            }
            "option" => {
                if parts.len() < 2 {
                    bob_reply_error(&mut writer, "malformed").await?;
                    continue;
                }
                let opt = parts[1];
                if let Some(pos) = opt.find('=') {
                    let key = &opt[..pos];
                    let val = &opt[pos + 1..];
                    if let Some(t) = current_tunnel.as_mut() {
                        t.options.insert(key.to_string(), val.to_string());
                        if let (Some(b), Some(hash)) = (backend.as_ref(), created_hash.as_ref()) {
                            b.apply_tunnel_options(hash, &t.options);
                        }
                    }
                    bob_reply_ok(&mut writer, &format!("option {key} set to {val}")).await?;
                } else {
                    bob_reply_error(&mut writer, "malformed").await?;
                }
            }
            "status" => {
                let line = {
                    let map = tunnels.read().await;
                    parts
                        .get(1)
                        .and_then(|n| map.get(*n))
                        .map(bob_status_line)
                        .or_else(|| current_tunnel.as_ref().map(bob_status_line))
                };
                match line {
                    Some(l) => bob_reply_ok(&mut writer, &l).await?,
                    None => bob_reply_error(&mut writer, "no nickname has been set").await?,
                }
            }
            "help" => {
                if parts.len() < 2 {
                    bob_reply_ok(
                        &mut writer,
                        "COMMANDS: zap quit start stop setnick getnick newkeys getkeys setkeys getdest outhost outport inhost inport quiet lookup lookuplocal ping clear list option status help settunneltype",
                    )
                    .await?;
                } else {
                    let text = match parts[1] {
                        "zap" => Some("zap - close the connection"),
                        "quit" => Some("quit - close the connection (OK Bye!)"),
                        "start" => Some("start - start the tunnel"),
                        "stop" => Some("stop - stop the tunnel"),
                        "setnick" => Some("setnick <nick> - set the tunnel nickname"),
                        "getnick" => Some("getnick [<nick>] - get/activate a nickname"),
                        "newkeys" => Some("newkeys [sigtype [cryptotype]] - generate keys"),
                        "getkeys" => Some("getkeys - the PrivateKeys blob (base64)"),
                        "setkeys" => Some("setkeys <base64> - set the PrivateKeys blob"),
                        "getdest" => Some("getdest - the public destination (base64)"),
                        "outhost" => Some("outhost <host> - outbound proxy host"),
                        "outport" => Some("outport <port> - outbound proxy port"),
                        "inhost" => Some("inhost <host> - inbound proxy host"),
                        "inport" => Some("inport <port> - inbound proxy port"),
                        "quiet" => Some("quiet - suppress the peer destination line"),
                        "lookup" => Some("lookup <name> - resolve a destination"),
                        "lookuplocal" => Some("lookuplocal <name> - resolve a local destination"),
                        "ping" => Some("ping <dest> - streaming round-trip to the peer"),
                        "clear" => Some("clear - drop the current tunnel"),
                        "list" => Some("list - list tunnels"),
                        "option" => Some("option <key>=<value> - set a tunnel option"),
                        "status" => Some("status [<nick>] - tunnel status line"),
                        "help" => Some("help [<command>] - this text"),
                        "settunneltype" => {
                            Some("settunneltype <socks|httpproxy> - proxy tunnel type")
                        }
                        _ => None,
                    };
                    match text {
                        Some(t) => bob_reply_ok(&mut writer, t).await?,
                        None => bob_reply_error(&mut writer, "No such command").await?,
                    }
                }
            }
            "settunneltype" => {
                match parts.get(1).map(|s| s.to_ascii_lowercase()).as_deref() {
                    Some("socks") => {
                        if let Some(t) = current_tunnel.as_mut() {
                            t.tunnel_type = BobTunnelType::Socks;
                        }
                        bob_reply_ok(&mut writer, "tunnel type set to SOCKS").await?;
                    }
                    Some("httpproxy") => {
                        if let Some(t) = current_tunnel.as_mut() {
                            t.tunnel_type = BobTunnelType::HttpProxy;
                        }
                        bob_reply_ok(&mut writer, "tunnel type set to HTTP proxy").await?;
                    }
                    _ => bob_reply_error(&mut writer, "Unsupported tunnel type.").await?,
                }
            }
            _ => {
                bob_reply_error(&mut writer, "unknown command").await?;
            }
        }
    }

    // Cleanup unregisters the tunnel that this connection started, since its
    // runtime ends with the connection, stops its tasks and destroys the backend
    // destination; a tunnel adopted through `getnick` belongs to the connection
    // that started it and stays listed.
    if let Some(nick) = started_nick.take() {
        tunnels.write().await.remove(&nick);
    }
    for h in running.drain(..) {
        h.abort();
    }
    if let (Some(ref b), Some(hash)) = (&backend, created_hash) {
        b.destroy_tunnel(&hash);
    }
    info!("BOB connection cleaned up");
    Ok(())
}

// The small helpers that shape replies, status lines and bounded reads for the
// command loop are gathered here.

/// Writes bytes to the control socket under a deadline, so that a client which has
/// stopped reading cannot pin this connection.
async fn bob_write(writer: &mut (impl AsyncWriteExt + Unpin), bytes: &[u8]) -> Result<()> {
    match tokio::time::timeout(BOB_WRITE_TIMEOUT, writer.write_all(bytes)).await {
        Ok(res) => res?,
        Err(_) => anyhow::bail!("BOB: reply write timed out"),
    }
    Ok(())
}

/// Writes an affirmative reply, `OK` on its own or `OK <text>` when a message
/// is supplied.
async fn bob_reply_ok(
    writer: &mut (impl AsyncWriteExt + Unpin),
    msg: &str,
) -> Result<()> {
    if msg.is_empty() {
        bob_write(writer, b"OK\n").await?;
    } else {
        bob_write(writer, format!("OK {msg}\n").as_bytes()).await?;
    }
    writer.flush().await?;
    Ok(())
}

/// Writes a refusal in the form `ERROR <text>`.
async fn bob_reply_error(
    writer: &mut (impl AsyncWriteExt + Unpin),
    msg: &str,
) -> Result<()> {
    bob_write(writer, format!("ERROR {msg}\n").as_bytes()).await?;
    writer.flush().await?;
    Ok(())
}

/// Returns the `ERROR` text that belongs to a backend destination the router
/// refused to create.
fn bob_create_error_text(e: BobCreateError) -> &'static str {
    match e {
        BobCreateError::DuplicateDest => "destination is already active",
        BobCreateError::InvalidKeys => "invalid keys",
    }
}

/// Builds the status line `DATA NICKNAME: ... STARTING: ... RUNNING: ...`,
/// writing `not_set` for any host or port that has not been given a value.
fn bob_status_line(t: &BobTunnel) -> String {
    let inport = if t.in_port == 0 {
        "not_set".to_string()
    } else {
        t.in_port.to_string()
    };
    let outport = if t.out_port == 0 {
        "not_set".to_string()
    } else {
        t.out_port.to_string()
    };
    let inhost = if t.in_host.is_empty() {
        "not_set".to_string()
    } else {
        t.in_host.clone()
    };
    let outhost = if t.out_host.is_empty() {
        "not_set".to_string()
    } else {
        t.out_host.clone()
    };
    format!(
        "DATA NICKNAME: {} STARTING: {} RUNNING: {} STOPPING: false KEYS: {} QUIET: {} \
         INPORT: {} INHOST: {} OUTPORT: {} OUTHOST: {} PROXYTYPE: NONE PROXYSTART: false",
        t.nick,
        !t.is_running && t.local_dest.is_some(),
        t.is_running,
        t.local_dest.is_some(),
        t.is_quiet,
        inport,
        inhost,
        outport,
        outhost
    )
}

/// Reads one newline-terminated line under a hard cap; a line that would exceed the
/// cap closes the connection instead of letting memory grow without bound.
async fn read_line_capped<R>(reader: &mut R, line: &mut String, max: usize) -> Result<usize>
where
    R: tokio::io::AsyncBufRead + Unpin,
{
    line.clear();
    loop {
        let (chunk, done) = {
            let buf = reader.fill_buf().await?;
            if buf.is_empty() {
                return Ok(line.len());
            }
            match buf.iter().position(|&b| b == b'\n') {
                Some(pos) => (buf[..=pos].to_vec(), true),
                None => (buf.to_vec(), false),
            }
        };
        if line.len() + chunk.len() > max {
            return Err(anyhow::anyhow!("BOB command exceeds {max} bytes"));
        }
        line.push_str(&String::from_utf8_lossy(&chunk));
        reader.consume(chunk.len());
        if done {
            return Ok(line.len());
        }
    }
}

// The runtime of a running tunnel -- its inbound listener, its outbound
// forwarder and the pumps between them -- is assembled here.

/// Spawns the runtime of a running BOB tunnel.
///
/// The IN side listens on `in_host:in_port`, and every local connection that
/// arrives there reads a destination address line before being bridged to a new
/// I2P stream towards that address. The OUT side forwards incoming I2P streams
/// for the tunnel destination to `out_host:out_port`.
fn spawn_bob_tunnel(
    tunnel_streaming: Arc<Mutex<StreamingDestination>>,
    in_host: String,
    in_port: u16,
    out_host: String,
    out_port: u16,
    lookup_cb: Option<crate::LookupCb>,
    quiet: bool,
) -> Vec<tokio::task::JoinHandle<()>> {
    let mut handles = Vec::new();

    if in_port != 0 {
        let sd = tunnel_streaming.clone();
        let lookup = lookup_cb.clone();
        handles.push(tokio::spawn(async move {
            let addr = format!("{}:{}", in_host, in_port);
            let listener = match TcpListener::bind(&addr).await {
                Ok(l) => {
                    info!(addr = %addr, "BOB: inbound (IN) listener started");
                    l
                }
                Err(e) => {
                    warn!(addr = %addr, error = %e, "BOB: IN listener bind failed");
                    return;
                }
            };
            let slots = Arc::new(tokio::sync::Semaphore::new(MAX_BOB_IN_CONNECTIONS));
            loop {
                match listener.accept().await {
                    Ok((tcp, peer)) => {
                        let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
                            debug!(peer = %peer, "BOB: IN connection limit reached, dropping");
                            drop(tcp);
                            continue;
                        };
                        debug!(peer = %peer, "BOB: IN local connection");
                        let sd = sd.clone();
                        let lookup = lookup.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Err(e) = handle_bob_in_connection(tcp, sd, lookup).await {
                                debug!(error = %e, "BOB: IN connection ended");
                            }
                        });
                    }
                    Err(e) => {
                        debug!(error = %e, "BOB: IN accept error");
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    }
                }
            }
        }));
    }

    if out_port != 0 {
        let sd = tunnel_streaming.clone();
        handles.push(tokio::spawn(async move {
            let target = format!("{}:{}", out_host, out_port);
            // The destination raises a notification for every queued stream, so the
            // loop no longer polls: it wakes, takes the oldest stream and forwards
            // it, with the timeout remaining only as the bounded safety net.
            let mut wake = { sd.lock().await.incoming_wake() };
            let slots = Arc::new(tokio::sync::Semaphore::new(MAX_BOB_OUT_FORWARDS));
            loop {
                // A forward slot is taken first, because a stream that has been
                // handed out has exactly one owner and can never return to the
                // queue; while the forward set is saturated nothing is taken, and
                // the queue bounds and expires the rest. Waiting on the semaphore
                // wakes the loop as soon as a forward ends, rather than sleeping
                // out a fixed second.
                let Ok(permit) = Arc::clone(&slots).acquire_owned().await else {
                    return;
                };
                // The stream is bound before anything else, so that the
                // destination guard is released before the wait below.
                let accepted = { sd.lock().await.accept_incoming() };
                let Some(stream) = accepted else {
                    drop(permit);
                    let _ = tokio::time::timeout(BOB_ACCEPT_IDLE, wake.changed()).await;
                    continue;
                };
                info!(target = %target, "BOB: forwarding incoming I2P stream to local endpoint");
                let target = target.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    // The lease ends the stream whenever the local endpoint proves
                    // unreachable or hangs up.
                    let lease = StreamLease::new(stream);
                    let connect = tokio::time::timeout(
                        BOB_CONNECT_TIMEOUT,
                        TcpStream::connect(&target),
                    )
                    .await;
                    match connect {
                        Ok(Ok(tcp)) => {
                            let (r, mut w) = tcp.into_split();
                            // Unless the tunnel is quiet, the local server receives
                            // the peer destination as its first line, exactly as if
                            // the I2P stream itself had sent it; without that line,
                            // a server that reads the address first would take the
                            // peer's first payload line for the address.
                            if !quiet {
                                if let Some(line) = peer_identity_line(lease.handle()) {
                                    let _ = w.write_all(&line).await;
                                    let _ = w.flush().await;
                                }
                            }
                            let mut r = BufReader::new(r);
                            if let Err(e) = pump_bob(&mut r, &mut w, lease.handle()).await {
                                debug!(error = %e, "BOB: OUT pump ended");
                            }
                        }
                        Ok(Err(e)) => {
                            warn!(target = %target, error = %e, "BOB: OUT local connect failed");
                        }
                        Err(_) => {
                            warn!(target = %target, "BOB: OUT local connect timed out");
                        }
                    }
                });
            }
        }));
    }

    handles
}

/// Handles one IN-side local connection: it reads the destination address line,
/// opens an I2P stream towards that destination and pumps raw bytes in both
/// directions.
async fn handle_bob_in_connection(
    tcp: TcpStream,
    sd: Arc<Mutex<StreamingDestination>>,
    lookup_cb: Option<crate::LookupCb>,
) -> Result<()> {
    let (r, mut w) = tcp.into_split();
    let mut reader = BufReader::new(r);
    let mut addr = String::new();
    // The read is bounded both in size and in time, for an unbounded `read_line`
    // would let a single local client grow the buffer until memory is exhausted,
    // and a client that never sends the line would pin the task indefinitely.
    let n = match tokio::time::timeout(
        BOB_IN_LINE_TIMEOUT,
        read_line_capped(&mut reader, &mut addr, MAX_BOB_LINE),
    )
    .await
    {
        Ok(Ok(n)) => n,
        Ok(Err(e)) => return Err(e),
        Err(_) => anyhow::bail!("BOB: address line read timed out"),
    };
    if n == 0 {
        anyhow::bail!("connection closed before the address line");
    }
    let addr = addr.trim();
    let resolved = lookup_cb.as_ref().and_then(|cb| cb(addr)).or_else(|| {
        i2p_core::i2p_base64::decode(addr)
            .ok()
            .and_then(|b| IdentityEx::from_bytes(&b))
            .map(crate::ResolvedDest::Identity)
    });
    let hash: [u8; 32] = match resolved {
        // A b33 resolution that is still pending has no routing key yet, so BOB
        // answers "address not found" and the client may retry while the router
        // keeps resolving in the background.
        Some(r) => match r.hash() {
            Some(h) => h,
            None => anyhow::bail!("BOB: address not resolved yet: {}", addr),
        },
        None => match i2p_core::i2p_base64::decode(addr) {
            Ok(bytes) if bytes.len() == 32 => {
                let mut h = [0u8; 32];
                h.copy_from_slice(&bytes);
                h
            }
            _ => anyhow::bail!("BOB: address not found: {}", addr),
        },
    };
    let stream = { sd.lock().await.create_outgoing_stream(hash, 0) };
    debug!(?hash, "BOB: outgoing I2P stream created");
    // The lease ends the stream however `pump_bob` returns, whether it finished
    // cleanly or failed.
    let lease = StreamLease::new(stream);
    // BOB's IN bridge is transparent, and the local TCP peer may be waiting for a
    // server greeting before it sends any bytes of its own, so the SYN must not
    // wait for the first local payload.
    if let Ok(mut st) = lease.handle().lock() {
        st.open();
    }
    pump_bob(&mut reader, &mut w, lease.handle()).await
}

/// Builds the peer destination line that a BOB OUT server receives first when
/// the tunnel is not `quiet`: the full base64 identity taken from the stream's
/// verified `FROM` option, followed by a newline.
fn peer_identity_line(stream: &Arc<StdMutex<Stream>>) -> Option<Vec<u8>> {
    let id = stream
        .lock()
        .ok()
        .and_then(|st| st.remote_identity.as_ref().map(|id| id.to_bytes()))?;
    let mut line = i2p_core::i2p_base64::encode(&id).into_bytes();
    line.push(b'\n');
    Some(line)
}

/// A raw bidirectional pump between a TCP peer and an I2P stream. Its mechanics,
/// namely waking on stream notifications, 64 KiB reads and the send-buffer
/// watermark, are shared with SAM and with the HTTP and SOCKS proxies in
/// [`crate::pump`].
async fn pump_bob<R, W>(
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

// A few small utilities that the rest of the module consults complete the file.

/// Returns the current time as milliseconds since the Unix epoch.
fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(test)]
mod tests;
