//! Web Console: the HTTP dashboard through which the I2P router is watched and,
//! when the evening calls for it, quietly steered.
//!
//! The console offers a web-based user interface that lets an operator:
//!
//! - view router status, uptime, version, NetDB size, tunnels and sessions;
//! - view profiling statistics;
//! - view active peers and sessions;
//! - browse the in-memory log and download a diagnostic bundle;
//! - receive live status, bandwidth and tunnel updates over `GET /api/events`
//!   (server-sent events);
//! - request router shutdown;
//! - view network settings.
//!
//! The front-end (`index.html`, `style.css`, `script.js`, `favicon.svg`) lives
//! in `crates/i2p-router/web/` and is compiled into the binary with
//! `rust-embed`, while the same server provides a REST-like JSON API for
//! dynamic data.
//!
//! # Usage
//!
//! Open `http://127.0.0.1:7650` in a web browser.

use crate::constant_time::constant_time_eq;
use crate::context::{published_bandwidth_class, RouterContext};
use crate::daemon::Daemon;
use crate::reseed::ReseedManager;
use crate::ssu2::Ssu2Handle;
use crate::tunnel::TunnelManager;
use crate::tunnel_pool::{TunnelPoolConfig, TunnelPoolManager};
use anyhow::Result;
use base64::Engine;
use i2p_config::Config;
use i2p_netdb::floodfill::FloodfillDb;
use i2p_netdb::NetDb;
use i2p_transport_ssu2::transport::{PeerMtuInfo, SessionMtuGroupStats, Ssu2MtuSnapshot};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::{broadcast, Mutex, RwLock};
use tracing::{debug, info, warn};

// The Web Console Server: the object that owns the listener, the caches and
// the small rituals of authentication and freshness described below.

/// The Web Console's configuration, gathered in one place before the server is
/// built.
#[derive(Debug, Clone)]
pub struct WebConsoleConfig {
    /// Whether the web console should be enabled at all, a switch left to the
    /// operator's judgement.
    pub enabled: bool,
    /// The bind address on which the HTTP server waits for its callers.
    pub bind_address: String,
    /// The port on which the HTTP server listens for those callers.
    pub port: u16,
    /// The authentication password; when it is empty, no authentication is required.
    pub auth_password: String,
    /// The optional path to a PEM certificate, should the console serve over
    /// HTTPS/TLS.
    pub tls_cert_path: Option<String>,
    /// The optional path to the PEM PKCS#8 private key that is paired with
    /// `tls_cert_path`.
    pub tls_key_path: Option<String>,
}

impl Default for WebConsoleConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bind_address: "127.0.0.1".to_string(),
            port: 7650,
            auth_password: String::new(),
            tls_cert_path: None,
            tls_key_path: None,
        }
    }
}

/// The number of failed Basic-Auth attempts from one client IP that are
/// tolerated before rate limiting takes hold.
const AUTH_RATE_LIMIT_MAX_FAILURES: u32 = 10;
/// The length in seconds of the sliding window over which Basic-Auth brute-force
/// rate limiting counts its failures.
const AUTH_RATE_LIMIT_WINDOW_SECS: u64 = 60;

/// The per-IP limiter that watches repeated Basic-Auth failures and quietly
/// slows their source.
#[derive(Default)]
struct AuthRateLimiter {
    failures: std::sync::Mutex<std::collections::HashMap<std::net::IpAddr, (u32, std::time::Instant)>>,
}

impl AuthRateLimiter {
    fn is_limited(&self, ip: std::net::IpAddr) -> bool {
        let Ok(mut map) = self.failures.lock() else {
            return false;
        };
        let window = std::time::Duration::from_secs(AUTH_RATE_LIMIT_WINDOW_SECS);
        if let Some((count, since)) = map.get(&ip).copied() {
            if since.elapsed() >= window {
                map.remove(&ip);
                return false;
            }
            return count >= AUTH_RATE_LIMIT_MAX_FAILURES;
        }
        false
    }

    fn record_failure(&self, ip: std::net::IpAddr) {
        let Ok(mut map) = self.failures.lock() else {
            return;
        };
        let window = std::time::Duration::from_secs(AUTH_RATE_LIMIT_WINDOW_SECS);
        if map.len() > 256 {
            map.retain(|_, (_, since)| since.elapsed() < window);
        }
        let now = std::time::Instant::now();
        match map.get_mut(&ip) {
            Some((count, since)) if since.elapsed() < window => {
                *count = count.saturating_add(1);
            }
            _ => {
                map.insert(ip, (1, now));
            }
        }
    }

    fn record_success(&self, ip: std::net::IpAddr) {
        if let Ok(mut map) = self.failures.lock() {
            map.remove(&ip);
        }
    }
}

/// Generates a 32-byte random hex CSRF token from the operating system's CSPRNG.
fn generate_csrf_token() -> String {
    use rand::TryRng;
    let mut bytes = [0u8; 32];
    rand::rngs::SysRng
        .try_fill_bytes(&mut bytes)
        .expect("OS CSPRNG");
    hex::encode(bytes)
}

/// Builds an optional TLS acceptor from the PEM certificate and the PKCS#8 key
/// file, when both are given.
fn load_tls_acceptor(
    cert_path: Option<&str>,
    key_path: Option<&str>,
) -> Result<Option<tokio_native_tls::TlsAcceptor>> {
    let (Some(cert_p), Some(key_p)) = (
        cert_path.map(str::trim).filter(|s| !s.is_empty()),
        key_path.map(str::trim).filter(|s| !s.is_empty()),
    ) else {
        return Ok(None);
    };
    let cert_pem = std::fs::read(cert_p)
        .map_err(|e| anyhow::anyhow!("reading console TLS cert {cert_p}: {e}"))?;
    let key_pem = std::fs::read(key_p)
        .map_err(|e| anyhow::anyhow!("reading console TLS key {key_p}: {e}"))?;
    let identity = native_tls::Identity::from_pkcs8(&cert_pem, &key_pem)
        .map_err(|e| anyhow::anyhow!("parsing console TLS PKCS#8 identity: {e}"))?;
    let acceptor = native_tls::TlsAcceptor::new(identity)
        .map_err(|e| anyhow::anyhow!("initializing console TLS acceptor: {e}"))?;
    Ok(Some(tokio_native_tls::TlsAcceptor::from(acceptor)))
}

/// The capacity of the `/api/events` broadcast channel. A slow tab that falls
/// further behind misses ticks (`RecvError::Lagged`) rather than stalling the
/// refresher, and because every event carries a complete document, the next one
/// received heals the gap without a word of complaint.
const EVENT_CHANNEL_CAPACITY: usize = 64;

/// The age for which a cached `/api/status` snapshot is served just as it stands.
/// While SSE subscribers are connected, the status refresher replaces it every
/// [`STATUS_SSE_INTERVAL_SECS`] seconds, even as `bandwidth` continues at 1 Hz;
/// with no viewer, a request rebuilds the snapshot on demand once it is older than
/// this window.
const STATUS_SNAPSHOT_FRESH_MS: u64 = 3_000;

/// The cadence in seconds of the full `/api/status` SSE event while tabs are
/// connected, kept apart from the 1 Hz `bandwidth` event so that the heavy work
/// of collecting status does not run every second.
pub(crate) const STATUS_SSE_INTERVAL_SECS: u64 = 3;

/// The time for which the status collector reuses the
/// `PeerProfiles::stats_with_active` summary. Walking 10 000+ profiles under the
/// profile mutex every second contended with tunnel selection, so that walk is
/// spared, while the live session counts and bandwidth rates around it still
/// refresh on every status collection.
const PROFILE_STATS_CACHE_MS: u64 = 5_000;

/// The time for which the status collector reuses the SSU2 send-queue backlog
/// statistics, whose gathering walks all 8 SSU2 shard locks.
const SSU2_SEND_QUEUE_CACHE_MS: u64 = 2_500;

/// The time for which the status collector reuses the SSU2 MTU snapshot, whose
/// gathering walks all 8 SSU2 shards and the PMTU cache.
const SSU2_MTU_CACHE_MS: u64 = 10_000;

/// The time for which the status collector reuses the combined destination and
/// Streaming snapshot, with its `hosted` and `remotes` counts, outbox ledger
/// and Streaming MTU.
const STREAMING_STATS_CACHE_MS: u64 = 4_000;

/// The number of concurrent Web Console connections served before new accepts are
/// dropped (an unbounded `tokio::spawn` per accepted socket exhausts file
/// descriptors and lets a Slowloris client pin memory).
const MAX_CONCURRENT_CONNECTIONS: usize = 256;

/// The deadline for reading one complete HTTP request, header block and body
/// together. Without it, a client that never finishes its headers holds the
/// connection and its slot forever (Slowloris). SSE streams begin only after the
/// request has been read, so they remain unaffected.
const REQUEST_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// The cap on the HTTP header block; a request that needs more than this is
/// dropped.
const MAX_HTTP_HEAD_BYTES: usize = 65536;

/// The cap on the request body that is read into memory.
const MAX_HTTP_BODY_BYTES: usize = 1_048_576;

/// Reads one HTTP request from `stream`: first the header block, then -- when a
/// `Content-Length` has been announced -- the body, both held to their size
/// caps.
///
/// `None` means that the connection closed before a request arrived, or that the
/// header block exceeded [`MAX_HTTP_HEAD_BYTES`]; in either case the caller drops
/// the connection.
async fn read_http_request<S>(stream: &mut S) -> Option<Vec<u8>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut buf: Vec<u8> = Vec::with_capacity(16384);
    let mut tmp = [0u8; 8192];
    let mut headers_end: Option<usize> = None;
    loop {
        let n = match stream.read(&mut tmp).await {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                warn!(error = %e, "Web Console read error");
                return None;
            }
        };
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            headers_end = Some(pos + 4);
            break;
        }
        if buf.len() > MAX_HTTP_HEAD_BYTES {
            return None;
        }
    }

    if let Some(he) = headers_end {
        let head = String::from_utf8_lossy(&buf[..he]).to_ascii_lowercase();
        // Some clients, PowerShell among them, may wait for a 100-continue before they
        // condescend to send the body.
        if head.contains("expect: 100-continue") {
            let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await;
            let _ = stream.flush().await;
        }
        let mut content_length = 0usize;
        for line in head.lines() {
            if let Some(v) = line.strip_prefix("content-length:") {
                content_length = v.trim().parse().unwrap_or(0);
            }
        }
        while buf.len() < he + content_length && buf.len() < MAX_HTTP_BODY_BYTES {
            let n = match stream.read(&mut tmp).await {
                Ok(0) => break,
                Ok(n) => n,
                Err(_) => break,
            };
            buf.extend_from_slice(&tmp[..n]);
        }
    } else if buf.is_empty() {
        return None;
    }
    Some(buf)
}

/// One Server-Sent Event as it is published to the subscribers of
/// `GET /api/events`.
#[derive(Debug, Clone)]
struct RouterEvent {
    /// The SSE event name, one of `status`, `bandwidth` or `tunnels`.
    event: &'static str,
    /// The pre-serialized JSON payload, written verbatim after `data: ` and never
    /// touched again.
    data: Arc<str>,
}

impl RouterEvent {
    fn new(event: &'static str, data: impl Into<Arc<str>>) -> Self {
        Self {
            event,
            data: data.into(),
        }
    }
}

/// Tunnel counters held between status refresher ticks for comparison, so that a
/// `tunnels` event is published only when something the Tunnels tab displays has
/// actually changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct TunnelDigest {
    active: u64,
    pending: u64,
    pools: u64,
    transit: u64,
}

impl TunnelDigest {
    fn from_payload(payload: &serde_json::Value) -> Self {
        let count = |key: &str| payload.get(key).and_then(|v| v.as_u64()).unwrap_or(0);
        Self {
            active: count("active_tunnels"),
            pending: count("pending_tunnels"),
            pools: count("pool_count"),
            transit: count("transit_tunnels"),
        }
    }

    fn to_json(self) -> String {
        serde_json::json!({
            "active": self.active,
            "pending": self.pending,
            "pools": self.pools,
            "transit": self.transit,
        })
        .to_string()
    }
}

/// The immutable `/api/status` document produced by the background refresher.
///
/// The whole document -- scalar counters, `tunnel_pools`, the diagnostic tunnel
/// arrays and `resources` -- is assembled under the router component locks once per
/// refresh tick and serialized here. HTTP readers only clone the `Arc` and hand out
/// this text, so serving status never waits on `ctx`, `netdb`, `tunnel_mgr`,
/// `pool_mgr` or `ssu2_handle`.
#[derive(Debug, Clone)]
pub struct RouterStatusSnapshot {
    /// The pre-serialized document, returned verbatim by `GET /api/status`.
    pub json: String,
    /// The tunnel counters of this sample, compared on the next tick to decide
    /// whether a `tunnels` event is due.
    digest: TunnelDigest,
    /// The wall-clock time at which the document finished assembling. Requests
    /// serve this snapshot while it is fresh and rebuild it otherwise; measuring
    /// freshness from completion is what keeps a slow collection from being stale
    /// before it has even been stored.
    captured_ms: u64,
}

/// The cached `/api/status.profiling` aggregate, held between refreshes so the
/// profile walk is not repeated.
#[derive(Debug, Clone)]
struct CachedProfileStats {
    stats: crate::profiles::ProfileStats,
    captured_ms: u64,
}

/// The cached SSU2 shard-walk aggregates (`send_queue_stats` and `mtu_snapshot`),
/// each with its own TTL; when both have expired, a single pass collects the two
/// together under one lock per shard.
#[derive(Debug, Clone, Default)]
struct CachedSsu2Stats {
    send_queue: Option<(i2p_transport_ssu2::transport::SendQueueStats, u64)>,
    mtu: Option<(i2p_transport_ssu2::transport::Ssu2MtuSnapshot, u64)>,
}

/// The cached aggregate that joins destination and Streaming status into one
/// view.
#[derive(Debug, Clone)]
struct CachedDestStatus {
    snapshot: crate::dest::DestinationConsoleSnapshot,
    captured_ms: u64,
}

/// The Web Console server, which offers the router its HTTP dashboard and keeps
/// every tab's view current.
#[derive(Clone)]
pub struct WebConsole {
    config: Arc<WebConsoleConfig>,
    ctx: Arc<Mutex<Option<RouterContext>>>,
    daemon: Arc<Mutex<Option<Daemon>>>,
    netdb: Arc<Mutex<Option<NetDb>>>,
    floodfill_db: Arc<Mutex<Option<FloodfillDb>>>,
    floodfill_stats: Arc<Mutex<Option<Arc<crate::hooks::FloodfillStats>>>>,
    ssu2_handle: Arc<Mutex<Option<Ssu2Handle>>>,
    tunnel_mgr: Arc<Mutex<Option<TunnelManager>>>,
    pool_mgr: Arc<Mutex<Option<TunnelPoolManager>>>,
    reseed_mgr: Arc<Mutex<Option<ReseedManager>>>,
    address_book: Arc<Mutex<Option<crate::addressbook::AddressBook>>>,
    /// The hosted destinations (eepsites and local services), set once at startup;
    /// it rests at `None` until the router wires it, and remains so in tests that
    /// exercise only other tabs.
    destinations: Arc<Mutex<Option<crate::dest::DestinationRegistry>>>,
    /// The client bridges (SAM v3, I2CP, BOB and the HTTP and SOCKS proxies), set
    /// once at startup with the handles that the bridge accept loops expose.
    bridges: Arc<Mutex<Option<crate::bridges::BridgeMonitor>>>,
    /// The configurable static server and client user tunnels (`tunnels.json` or
    /// `tunnels.conf`), managed live from `/api/tunnels/services`.
    user_tunnels: Arc<Mutex<Option<Arc<crate::user_tunnels::UserTunnelManager>>>>,
    /// The last fully assembled status document, replaced atomically by the
    /// background refresher. It stays `None` until the first refresh, since the
    /// console is built -- and tests call it -- before the router wires its
    /// components.
    status_snapshot: Arc<RwLock<Option<Arc<RouterStatusSnapshot>>>>,
    /// Serializes the expensive collection behind `status_snapshot`: the 1 Hz
    /// refresher and every `/api/status` reader share it, so two readers that find
    /// the snapshot stale cannot walk every profile, tunnel and SSU2 shard twice at
    /// once, and an older document cannot overwrite a newer one.
    status_lock: Arc<tokio::sync::Mutex<()>>,
    /// The count of full status documents built since start-up, where a reader
    /// stampede becomes visible instead of lingering only in the CPU profile.
    status_collections: Arc<AtomicU64>,
    /// Set while one status document is being built. A collection slower than the
    /// freshness window used to make every following request -- and the 1 Hz tick
    /// -- start another one back to back; this flag lets the refresher skip a tick
    /// instead.
    collecting: Arc<AtomicBool>,
    /// The cached `PeerProfiles::stats_with_active` summary, refreshed no more than
    /// once per [`PROFILE_STATS_CACHE_MS`], while the live session counts and
    /// bandwidth rates are still collected on every status tick.
    profile_stats_cache: Arc<Mutex<Option<CachedProfileStats>>>,
    /// The cached SSU2 send-queue backlog and MTU snapshots, each carried until its
    /// own TTL asks for a fresh walk.
    ssu2_stats_cache: Arc<Mutex<CachedSsu2Stats>>,
    /// The cached snapshot that combines destination and Streaming status.
    dest_status_cache: Arc<Mutex<Option<CachedDestStatus>>>,
    /// Per-group baseline snapshots for monotonic counters and frozen window
    /// snapshots captured when a group is disabled or expires by TTL.
    diag_windows: Arc<Mutex<DiagWindowStore>>,
    /// Serializes all async diagnostic lifecycle transitions (TTL expiry,
    /// `POST /api/diagnostics`, `POST /api/transit/diagnostics`, and reads)
    /// without ever holding a synchronous mutex across `.await`.
    diag_control_lock: Arc<tokio::sync::Mutex<()>>,
    /// The fan-out channel for `GET /api/events`; the refresher publishes only
    /// while at least one tab remains subscribed.
    events_tx: broadcast::Sender<Arc<RouterEvent>>,
    /// The per-boot CSPRNG CSRF token (`X-I2P-CSRF-Token`), embedded into `/` and
    /// served through the same-origin `GET /api/csrf-token`.
    csrf_token: Arc<str>,
    /// The per-IP rate limiter that guards Basic-Auth against brute force, one
    /// patient account per client address.
    auth_limiter: Arc<AuthRateLimiter>,
    /// Whether TLS is active, which is true when the console serves over HTTPS.
    tls_enabled: Arc<AtomicBool>,
}

/// Clears [`WebConsole::collecting`] however a status collection ends, be it
/// through an early return, a panic or a cancelled task.
struct CollectingGuard(Arc<AtomicBool>);

impl Drop for CollectingGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl WebConsole {
    /// Creates a new Web Console server, with its caches empty and its channels
    /// waiting.
    pub fn new(config: WebConsoleConfig) -> Self {
        // The initial receiver is dropped at once: `send` fails only while no tab is
        // connected, which is exactly when no event needs to be built.
        let (events_tx, _events_rx) = broadcast::channel(EVENT_CHANNEL_CAPACITY);
        Self {
            config: Arc::new(config),
            ctx: Arc::new(Mutex::new(None)),
            daemon: Arc::new(Mutex::new(None)),
            netdb: Arc::new(Mutex::new(None)),
            floodfill_db: Arc::new(Mutex::new(None)),
            floodfill_stats: Arc::new(Mutex::new(None)),
            ssu2_handle: Arc::new(Mutex::new(None)),
            tunnel_mgr: Arc::new(Mutex::new(None)),
            pool_mgr: Arc::new(Mutex::new(None)),
            reseed_mgr: Arc::new(Mutex::new(None)),
            address_book: Arc::new(Mutex::new(None)),
            destinations: Arc::new(Mutex::new(None)),
            bridges: Arc::new(Mutex::new(None)),
            user_tunnels: Arc::new(Mutex::new(None)),
            status_snapshot: Arc::new(RwLock::new(None)),
            status_lock: Arc::new(tokio::sync::Mutex::new(())),
            status_collections: Arc::new(AtomicU64::new(0)),
            collecting: Arc::new(AtomicBool::new(false)),
            profile_stats_cache: Arc::new(Mutex::new(None)),
            ssu2_stats_cache: Arc::new(Mutex::new(CachedSsu2Stats::default())),
            dest_status_cache: Arc::new(Mutex::new(None)),
            diag_windows: Arc::new(Mutex::new(DiagWindowStore::default())),
            diag_control_lock: Arc::new(tokio::sync::Mutex::new(())),
            events_tx,
            csrf_token: Arc::from(generate_csrf_token()),
            auth_limiter: Arc::new(AuthRateLimiter::default()),
            tls_enabled: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Returns the console's per-boot CSRF token, for embedding in the UI and for
    /// tests to inspect.
    pub fn csrf_token(&self) -> &str {
        &self.csrf_token
    }

    /// Sets the router context reference, through which the console reads the
    /// router's shared state.
    pub async fn set_router_context(&self, ctx: RouterContext) {
        *self.ctx.lock().await = Some(ctx);
    }

    /// Sets the daemon reference, the console's channel for status and shutdown.
    pub async fn set_daemon(&self, daemon: Daemon) {
        *self.daemon.lock().await = Some(daemon);
    }

    /// Sets the NetDB reference, the console's window onto the network database.
    pub async fn set_netdb(&self, netdb: NetDb) {
        *self.netdb.lock().await = Some(netdb);
    }

    /// Sets the floodfill database reference, which the settings page toggles live.
    pub async fn set_floodfill_db(&self, db: FloodfillDb) {
        *self.floodfill_db.lock().await = Some(db);
    }

    /// Sets the floodfill/NetDB statistics handle for `/api/diagnostics`.
    pub async fn set_floodfill_stats(&self, stats: Arc<crate::hooks::FloodfillStats>) {
        *self.floodfill_stats.lock().await = Some(stats);
    }

    /// Sets the SSU2 transport handle, whose engine tuning applies live.
    pub async fn set_ssu2_handle(&self, handle: Ssu2Handle) {
        *self.ssu2_handle.lock().await = Some(handle);
        *self.ssu2_stats_cache.lock().await = CachedSsu2Stats::default();
    }

    /// Sets the tunnel manager reference, from which the Tunnels tab draws its
    /// ledger.
    pub async fn set_tunnel_manager(&self, mgr: TunnelManager) {
        *self.tunnel_mgr.lock().await = Some(mgr);
    }

    /// Sets the tunnel pool manager reference, keeper of the exploratory and
    /// destination pools.
    pub async fn set_pool_manager(&self, mgr: TunnelPoolManager) {
        *self.pool_mgr.lock().await = Some(mgr);
    }

    /// Sets the address book reference that feeds the names management page.
    pub async fn set_address_book(&self, book: crate::addressbook::AddressBook) {
        *self.address_book.lock().await = Some(book);
    }

    /// Sets the reseed manager reference, through which the Reseed Center speaks.
    pub async fn set_reseed_manager(&self, mgr: ReseedManager) {
        *self.reseed_mgr.lock().await = Some(mgr);
    }

    /// Sets the hosted-destination registry reference, the source of the Services
    /// tab and of the `hosted` and `remotes` resource counters.
    pub async fn set_destination_registry(&self, registry: crate::dest::DestinationRegistry) {
        *self.destinations.lock().await = Some(registry);
        *self.dest_status_cache.lock().await = None;
    }

    /// Sets the client-bridge handles, which serve both the Services tab's "Client
    /// Bridges & Proxies" panel and `GET /api/bridges`.
    pub async fn set_bridge_monitor(&self, monitor: crate::bridges::BridgeMonitor) {
        *self.bridges.lock().await = Some(monitor);
    }

    /// Sets the static user tunnels manager behind the Services tab and
    /// `/api/tunnels/services`.
    pub async fn set_user_tunnels(&self, mgr: Arc<crate::user_tunnels::UserTunnelManager>) {
        *self.user_tunnels.lock().await = Some(mgr);
    }

    /// Starts the Web Console HTTP or HTTPS server.
    ///
    /// It listens on the configured address and port and serves the web UI; when
    /// both `tls_cert_path` and `tls_key_path` are configured, the conversation is
    /// carried over TLS.
    pub async fn run(&self) -> Result<()> {
        if !self.config.enabled {
            return Ok(());
        }

        let tls_acceptor = load_tls_acceptor(
            self.config.tls_cert_path.as_deref(),
            self.config.tls_key_path.as_deref(),
        )?;
        let is_tls = tls_acceptor.is_some();
        self.tls_enabled.store(is_tls, Ordering::Relaxed);

        let addr = format!("{}:{}", self.config.bind_address, self.config.port);
        let listener = tokio::net::TcpListener::bind(&addr).await?;
        info!(addr = %addr, tls = is_tls, "Web Console started");

        self.spawn_accept_loop_with_tls(listener, tls_acceptor);

        Ok(())
    }

    /// Serves connections on `listener` in a background task.
    ///
    /// The listener is taken as a parameter rather than bound here, so that tests
    /// may bind an ephemeral port and learn its actual address from `local_addr`
    /// before the accept loop starts.
    pub(crate) fn spawn_accept_loop(&self, listener: tokio::net::TcpListener) {
        self.spawn_accept_loop_with_tls(listener, None);
    }

    fn spawn_accept_loop_with_tls(
        &self,
        listener: tokio::net::TcpListener,
        tls_acceptor: Option<tokio_native_tls::TlsAcceptor>,
    ) {
        let this = self.clone();
        let tls_acceptor = tls_acceptor.map(Arc::new);
        tokio::spawn(async move {
            let limiter = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
            loop {
                match listener.accept().await {
                    Ok((stream, peer_addr)) => {
                        // The `Host` header can be forged by the client; the TCP
                        // peer cannot. A console bound to loopback must never be
                        // reached by a non-loopback peer, whatever the header may
                        // claim.
                        if is_loopback_name(&this.config.bind_address)
                            && !is_loopback_peer(peer_addr.ip())
                        {
                            debug!(peer = %peer_addr, "Web Console: non-loopback peer dropped");
                            drop(stream);
                            continue;
                        }
                        let Ok(permit) = limiter.clone().try_acquire_owned() else {
                            warn!(
                                peer = %peer_addr,
                                "Web Console: connection limit reached, dropping"
                            );
                            drop(stream);
                            continue;
                        };
                        let handler = this.clone();
                        let tls = tls_acceptor.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Some(acceptor) = tls {
                                match tokio::time::timeout(
                                    REQUEST_READ_TIMEOUT,
                                    acceptor.accept(stream),
                                )
                                .await
                                {
                                    Ok(Ok(tls_stream)) => {
                                        handler.handle_connection(tls_stream, peer_addr, true).await;
                                    }
                                    Ok(Err(e)) => {
                                        debug!(peer = %peer_addr, error = %e, "Web Console: TLS handshake failed");
                                    }
                                    Err(_) => {
                                        debug!(peer = %peer_addr, "Web Console: TLS handshake timed out");
                                    }
                                }
                            } else {
                                handler.handle_connection(stream, peer_addr, false).await;
                            }
                        });
                    }
                    Err(e) => {
                        warn!(error = %e, "Web Console accept error");
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    }
                }
            }
        });
    }

    async fn handle_connection<S>(&self, mut stream: S, peer_addr: std::net::SocketAddr, is_tls: bool)
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let handler = self;
        // Reading continues to the end of the headers and then until the whole body
        // announced by `Content-Length` has arrived; a request that does not
        // complete within its deadline is dropped.
        let buf = match tokio::time::timeout(REQUEST_READ_TIMEOUT, read_http_request(&mut stream))
            .await
        {
            Ok(Some(buf)) => buf,
            Ok(None) => return,
            Err(_) => {
                warn!("Web Console: request read timed out");
                return;
            }
        };

        let request = String::from_utf8_lossy(&buf);

        // The request line is parsed first, to learn the method and the path.
        let (method, path) = match parse_http_request_line(&request) {
            Some(m) => m,
            None => {
                let _ = write_http_response_tls(
                    &mut stream,
                    "",
                    "400 Bad Request",
                    "text/plain",
                    b"Bad Request",
                    is_tls,
                )
                .await;
                return;
            }
        };

        // A non-loopback `Host` is rejected before authentication and routing: loopback
        // binds are reachable from web pages through DNS rebinding, and only loopback
        // hostnames belong to the console.
        if !is_loopback_host(&request) {
            let _ = write_http_response_tls(
                &mut stream,
                path,
                "403 Forbidden",
                "text/plain",
                b"Forbidden",
                is_tls,
            )
            .await;
            return;
        }

        // The CSRF guard (the synchronizer token):
        // - Every state-changing request must carry `Content-Type: application/json`
        //   and pass the local `Origin`, `Referer` and `Sec-Fetch-Site` checks.
        // - Whenever `X-I2P-CSRF-Token` is sent, or browser context headers (`Origin`,
        //   `Referer` or `Sec-Fetch-Site`) are present, the token must match the
        //   console's per-boot CSPRNG token in constant time.
        if method != "GET"
            && method != "HEAD"
            && !check_csrf(&request, &handler.csrf_token)
        {
            let _ = write_http_response_tls(
                &mut stream,
                path,
                "403 Forbidden",
                "text/plain",
                b"Forbidden",
                is_tls,
            )
            .await;
            return;
        }

        // Authentication is checked next, and the brute-force rate limit with it,
        // whenever either is configured.
        if !handler.config.auth_password.is_empty() {
            if handler.auth_limiter.is_limited(peer_addr.ip()) {
                let _ = write_http_response_with_headers_tls(
                    &mut stream,
                    path,
                    "429 Too Many Requests",
                    "text/plain",
                    &[("Retry-After", "60")],
                    b"Too Many Requests",
                    is_tls,
                )
                .await;
                return;
            }
            if !check_auth(&request, &handler.config.auth_password) {
                handler.auth_limiter.record_failure(peer_addr.ip());
                let _ = write_http_response_tls(
                    &mut stream,
                    path,
                    "401 Unauthorized",
                    "text/plain",
                    b"Unauthorized",
                    is_tls,
                )
                .await;
                return;
            }
            handler.auth_limiter.record_success(peer_addr.ip());
        }

        // The query string is parsed by the paged or filtered endpoints
        // (`/api/addressbook`, `/api/peers`, `/api/netdb/inspect`); it is therefore
        // stripped from the path, so that every other route keeps exact matching.
        let (path, query) = match path.split_once('?') {
            Some((p, q)) => (p, q),
            None => (path, ""),
        };

        // Sensitive read endpoints refuse a browser request that arrives from another
        // origin.
        if (path == "/api/status"
            || path == "/api/events"
            || path == "/api/csrf-token"
            || path == "/api/security"
            || path == "/api/tunnels/services"
            || path == "/api/diagnostics"
            || path == "/api/transit/diagnostics")
            && !origin_is_local(&request)
        {
            let _ = write_http_response_tls(
                &mut stream,
                path,
                "403 Forbidden",
                "text/plain",
                b"Forbidden",
                is_tls,
            )
            .await;
            return;
        }

        // The request is matched against its route, where the dispatch table waits.
        match (method, path) {
            ("GET", "/") | ("GET", "/index.html") => {
                let _ = serve_index_html(&mut stream, &request, path, &handler.csrf_token, is_tls)
                    .await;
            }
            ("GET", "/theme.js") => {
                let _ =
                    serve_static_asset(&mut stream, &request, path, "theme.js", is_tls).await;
            }
            ("GET", "/style.css") => {
                let _ =
                    serve_static_asset(&mut stream, &request, path, "style.css", is_tls).await;
            }
            ("GET", "/script.js") => {
                let _ =
                    serve_static_asset(&mut stream, &request, path, "script.js", is_tls).await;
            }
            ("GET", "/favicon.svg") => {
                let _ =
                    serve_static_asset(&mut stream, &request, path, "favicon.svg", is_tls).await;
            }
            ("GET", "/api/csrf-token") => {
                let json = serde_json::json!({ "token": &*handler.csrf_token }).to_string();
                let _ = write_http_response_tls(
                    &mut stream,
                    path,
                    "200 OK",
                    "application/json",
                    json.as_bytes(),
                    is_tls,
                )
                .await;
            }
            ("GET", "/api/security") => {
                let json = handler.get_security_json().await;
                let _ = write_http_response_tls(
                    &mut stream,
                    path,
                    "200 OK",
                    "application/json",
                    json.as_bytes(),
                    is_tls,
                )
                .await;
            }
            ("POST", "/api/security/blocklist") => {
                let body = request.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
                let (status, json) = handler.handle_blocklist_update(&body).await;
                let _ = write_http_response_tls(
                    &mut stream,
                    path,
                    status,
                    "application/json",
                    json.as_bytes(),
                    is_tls,
                )
                .await;
            }
            ("POST", "/api/security/sybil-scan") => {
                let (status, json) = handler.handle_sybil_scan().await;
                let _ = write_http_response_tls(
                    &mut stream,
                    path,
                    status,
                    "application/json",
                    json.as_bytes(),
                    is_tls,
                )
                .await;
            }
            ("GET", "/api/tunnels/services") => {
                let json = handler.get_user_tunnels_json().await;
                let _ = write_http_response_tls(
                    &mut stream,
                    path,
                    "200 OK",
                    "application/json",
                    json.as_bytes(),
                    is_tls,
                )
                .await;
            }
            ("POST", "/api/tunnels/services") => {
                let body = request.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
                let (status, json) = handler.handle_user_tunnel_upsert(&body).await;
                let _ = write_http_response_tls(
                    &mut stream,
                    path,
                    status,
                    "application/json",
                    json.as_bytes(),
                    is_tls,
                )
                .await;
            }
            ("POST", "/api/tunnels/services/toggle") => {
                let body = request.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
                let (status, json) = handler.handle_user_tunnel_toggle(&body).await;
                let _ = write_http_response_tls(
                    &mut stream,
                    path,
                    status,
                    "application/json",
                    json.as_bytes(),
                    is_tls,
                )
                .await;
            }
            ("POST", "/api/tunnels/services/delete") => {
                let body = request.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
                let (status, json) = handler.handle_user_tunnel_delete(&body).await;
                let _ = write_http_response_tls(
                    &mut stream,
                    path,
                    status,
                    "application/json",
                    json.as_bytes(),
                    is_tls,
                )
                .await;
            }
            ("GET", "/api/status") => {
                match tokio::time::timeout(
                    std::time::Duration::from_secs(8),
                    handler.get_status_json(),
                )
                .await
                {
                    Ok(json) => {
                        let _ = write_http_response_tls(
                            &mut stream,
                            path,
                            "200 OK",
                            "application/json",
                            json.as_bytes(),
                            is_tls,
                        )
                        .await;
                    }
                    Err(_) => {
                        warn!("Web Console: /api/status timed out");
                        let _ = write_http_response_tls(
                            &mut stream,
                            path,
                            "503 Service Unavailable",
                            "application/json",
                            b"{\"error\":\"status timeout\"}",
                            is_tls,
                        )
                        .await;
                    }
                }
            }
            ("GET", "/api/events") => {
                handler.stream_events(&mut stream).await;
            }
            ("GET", "/api/transit") => {
                let json = handler.get_transit_json().await;
                let _ = write_http_response_tls(
                    &mut stream,
                    path,
                    "200 OK",
                    "application/json",
                    json.as_bytes(),
                    is_tls,
                )
                .await;
            }
            ("GET", "/api/tunnels") => {
                let json = handler.get_local_tunnels_json().await;
                let _ = write_http_response_tls(
                    &mut stream,
                    path,
                    "200 OK",
                    "application/json",
                    json.as_bytes(),
                    is_tls,
                )
                .await;
            }
            ("GET", "/api/diagnostics") => {
                let (status, json) = handler.get_diagnostics_json(query).await;
                let _ = write_http_response_tls(
                    &mut stream,
                    path,
                    status,
                    "application/json",
                    json.as_bytes(),
                    is_tls,
                )
                .await;
            }
            ("POST", "/api/diagnostics") => {
                let body = request.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
                let (status, json) = handler.handle_diagnostics_update(&body).await;
                let _ = write_http_response_tls(
                    &mut stream,
                    path,
                    status,
                    "application/json",
                    json.as_bytes(),
                    is_tls,
                )
                .await;
            }
            ("GET", "/api/transit/diagnostics") => {
                let json = handler.get_transit_diagnostics_json().await;
                let _ = write_http_response_tls(
                    &mut stream,
                    path,
                    "200 OK",
                    "application/json",
                    json.as_bytes(),
                    is_tls,
                )
                .await;
            }
            ("POST", "/api/transit/diagnostics") => {
                let body = request.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
                let (status, json) = handler.handle_transit_diagnostics_update(&body).await;
                let _ = write_http_response_tls(
                    &mut stream,
                    path,
                    status,
                    "application/json",
                    json.as_bytes(),
                    is_tls,
                )
                .await;
            }
            ("GET", "/api/bandwidth") => {
                let json = handler.get_bandwidth_json().await;
                let _ = write_http_response_tls(
                    &mut stream,
                    path,
                    "200 OK",
                    "application/json",
                    json.as_bytes(),
                    is_tls,
                )
                .await;
            }
            ("GET", "/api/peers") => {
                let json = handler.get_peers_json(query).await;
                let _ = write_http_response_tls(
                    &mut stream,
                    path,
                    "200 OK",
                    "application/json",
                    json.as_bytes(),
                    is_tls,
                )
                .await;
            }
            ("GET", "/api/destinations") => {
                let json = handler.get_destinations_json().await;
                let _ = write_http_response_tls(
                    &mut stream,
                    path,
                    "200 OK",
                    "application/json",
                    json.as_bytes(),
                    is_tls,
                )
                .await;
            }
            ("GET", "/api/bridges") => {
                let json = handler.get_bridges_json().await;
                let _ = write_http_response_tls(
                    &mut stream,
                    path,
                    "200 OK",
                    "application/json",
                    json.as_bytes(),
                    is_tls,
                )
                .await;
            }
            ("GET", "/api/netdb/inspect") => {
                let (status, json) = handler.get_netdb_inspect_json(query).await;
                let _ = write_http_response_tls(
                    &mut stream,
                    path,
                    status,
                    "application/json",
                    json.as_bytes(),
                    is_tls,
                )
                .await;
            }
            ("GET", "/api/reseed") => {
                let json = handler.get_reseed_json().await;
                let _ = write_http_response_tls(
                    &mut stream,
                    path,
                    "200 OK",
                    "application/json",
                    json.as_bytes(),
                    is_tls,
                )
                .await;
            }
            ("POST", "/api/reseed") => {
                let (status, json) = handler.handle_reseed_trigger().await;
                let _ = write_http_response_tls(
                    &mut stream,
                    path,
                    status,
                    "application/json",
                    json.as_bytes(),
                    is_tls,
                )
                .await;
            }
            ("GET", "/api/logs") => {
                let (status, json) = WebConsole::get_logs_json(query);
                let _ = write_http_response_tls(
                    &mut stream,
                    path,
                    status,
                    "application/json",
                    json.as_bytes(),
                    is_tls,
                )
                .await;
            }
            ("GET", "/api/diagnostics/export") => {
                let json = handler.get_diagnostics_export().await;
                let _ = write_http_response_with_headers_tls(
                    &mut stream,
                    path,
                    "200 OK",
                    "application/json",
                    &[(
                        "Content-Disposition",
                        "attachment; filename=\"i2p-router-diagnostics.json\"",
                    )],
                    json.as_bytes(),
                    is_tls,
                )
                .await;
            }
            ("GET", "/api/config") => {
                let json = handler.get_config_json().await;
                let _ = write_http_response_tls(
                    &mut stream,
                    path,
                    "200 OK",
                    "application/json",
                    json.as_bytes(),
                    is_tls,
                )
                .await;
            }
            ("POST", "/api/config") => {
                let body = request.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
                let json = handler.handle_config_update(&body).await;
                let _ = write_http_response_tls(
                    &mut stream,
                    path,
                    "200 OK",
                    "application/json",
                    json.as_bytes(),
                    is_tls,
                )
                .await;
            }
            ("GET", "/api/addressbook") => {
                let json = handler.get_addressbook_json(query).await;
                let _ = write_http_response_tls(
                    &mut stream,
                    path,
                    "200 OK",
                    "application/json",
                    json.as_bytes(),
                    is_tls,
                )
                .await;
            }
            ("POST", "/api/addressbook") => {
                let body = request.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
                let json = handler.handle_addressbook_update(&body).await;
                let _ = write_http_response_tls(
                    &mut stream,
                    path,
                    "200 OK",
                    "application/json",
                    json.as_bytes(),
                    is_tls,
                )
                .await;
            }
            ("POST", "/api/graceful-shutdown") => {
                let json = handler.handle_graceful_shutdown().await;
                let _ = write_http_response_tls(
                    &mut stream,
                    path,
                    "200 OK",
                    "application/json",
                    json.as_bytes(),
                    is_tls,
                )
                .await;
            }
            ("POST", "/api/shutdown") => {
                let body = request.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
                let json = handler.handle_shutdown(&body).await;
                let _ = write_http_response_tls(
                    &mut stream,
                    path,
                    "200 OK",
                    "application/json",
                    json.as_bytes(),
                    is_tls,
                )
                .await;
            }
            _ => {
                let _ = write_http_response_tls(
                    &mut stream,
                    path,
                    "404 Not Found",
                    "text/plain",
                    b"Not Found",
                    is_tls,
                )
                .await;
            }
        }
    }

    /// Returns the cached `PeerProfiles::stats_with_active` summary, refreshing it
    /// only after [`PROFILE_STATS_CACHE_MS`].
    ///
    /// The `active_peer_set` call and the profile walk both take session and profile
    /// locks, and doing that once per second contended with tunnel selection. Live
    /// session counts and bandwidth rates remain on the status tick; only this
    /// profile aggregate is cached.
    async fn cached_profile_stats(&self, ctx: &RouterContext) -> crate::profiles::ProfileStats {
        let now = i2p_metrics::now_ms();
        {
            let cache = self.profile_stats_cache.lock().await;
            if let Some(cached) = cache.as_ref() {
                if now.saturating_sub(cached.captured_ms) < PROFILE_STATS_CACHE_MS {
                    return cached.stats.clone();
                }
            }
        }
        let active_peers = ctx.active_peer_set().await;
        let stats = ctx.profiles().stats_with_active(&active_peers).await;
        let captured_ms = i2p_metrics::now_ms();
        *self.profile_stats_cache.lock().await = Some(CachedProfileStats {
            stats: stats.clone(),
            captured_ms,
        });
        stats
    }

    /// Returns the cached SSU2 send-queue and MTU snapshots with their independent
    /// TTLs ([`SSU2_SEND_QUEUE_CACHE_MS`] and [`SSU2_MTU_CACHE_MS`]). When both are
    /// stale, it collects the two in a single shard walk through
    /// [`Ssu2Handle::status_snapshots`], while the atomic drop and error counters
    /// are always read live.
    async fn cached_ssu2_status(
        &self,
        handle: &Ssu2Handle,
    ) -> (
        crate::metrics_view::Ssu2ResourceStats,
        i2p_transport_ssu2::transport::Ssu2MtuSnapshot,
    ) {
        let now = i2p_metrics::now_ms();
        let (cached_q, cached_mtu) = {
            let cache = self.ssu2_stats_cache.lock().await;
            let q = cache.send_queue.as_ref().and_then(|(s, ts)| {
                (now.saturating_sub(*ts) < SSU2_SEND_QUEUE_CACHE_MS).then_some(*s)
            });
            let mtu = cache.mtu.as_ref().and_then(|(m, ts)| {
                (now.saturating_sub(*ts) < SSU2_MTU_CACHE_MS).then(|| m.clone())
            });
            (q, mtu)
        };

        let (q, mtu) = match (cached_q, cached_mtu) {
            (Some(q), Some(mtu)) => (q, mtu),
            (None, None) => {
                let (q, mtu) = handle.status_snapshots().await;
                let captured = i2p_metrics::now_ms();
                let mut cache = self.ssu2_stats_cache.lock().await;
                cache.send_queue = Some((q, captured));
                cache.mtu = Some((mtu.clone(), captured));
                (q, mtu)
            }
            (None, Some(mtu)) => {
                let q = handle.send_queue_stats().await;
                let captured = i2p_metrics::now_ms();
                self.ssu2_stats_cache.lock().await.send_queue = Some((q, captured));
                (q, mtu)
            }
            (Some(q), None) => {
                let mtu = handle.mtu_snapshot().await;
                let captured = i2p_metrics::now_ms();
                self.ssu2_stats_cache.lock().await.mtu = Some((mtu.clone(), captured));
                (q, mtu)
            }
        };

        let resource_stats = crate::metrics_view::Ssu2ResourceStats {
            inbound_dropped: handle.inbound_dropped() as u64,
            inbound_unrouted: handle.inbound_unrouted() as u64,
            send_queue_dropped: handle.send_queue_dropped() as u64,
            send_queue_messages: q.messages,
            send_queue_bytes: q.bytes,
            send_queue_oldest_ms: q.oldest_age_ms,
            recv_dropped: handle.recv_dropped() as u64,
            recv_errors: handle.recv_errors() as u64,
        };
        (resource_stats, mtu)
    }

    /// Returns the cached combined destination and Streaming snapshot (outbox, MTU,
    /// `hosted` and `remotes`), refreshed after [`STREAMING_STATS_CACHE_MS`] or at
    /// once when the hosted destination count changes.
    async fn cached_dest_status(
        &self,
        registry: &crate::dest::DestinationRegistry,
    ) -> crate::dest::DestinationConsoleSnapshot {
        let now = i2p_metrics::now_ms();
        let live_hosted = registry.len() as u64;
        {
            let cache = self.dest_status_cache.lock().await;
            if let Some(cached) = cache.as_ref() {
                if cached.snapshot.hosted == live_hosted
                    && now.saturating_sub(cached.captured_ms) < STREAMING_STATS_CACHE_MS
                {
                    return cached.snapshot.clone();
                }
            }
        }
        let snapshot = registry.console_status_snapshot().await;
        let captured_ms = i2p_metrics::now_ms();
        *self.dest_status_cache.lock().await = Some(CachedDestStatus {
            snapshot: snapshot.clone(),
            captured_ms,
        });
        snapshot
    }

    /// Collects a fresh `/api/status` document under the router locks.
    ///
    /// This is the only place the status values are gathered: it runs in the
    /// background refresher (`spawn_status_snapshot_refresh`) while SSE viewers are
    /// connected, and on demand for one-shot HTTP requests.
    async fn collect_status_payload(&self) -> serde_json::Value {
        let ctx_guard = self.ctx.lock().await;
        let ctx = match ctx_guard.as_ref() {
            Some(c) => c,
            None => {
                return serde_json::json!({
                    "error": "Router context not initialized"
                });
            }
        };

        let state = ctx.state();
        let state_str = match state {
            crate::context::RouterState::Starting => "Starting",
            crate::context::RouterState::Running => "Running",
            crate::context::RouterState::ShuttingDown => "ShuttingDown",
            crate::context::RouterState::Stopped => "Stopped",
        };

        let uptime_secs = ctx.uptime().as_secs();
        let uptime_str = format!(
            "{}d {}h {}m {}s",
            uptime_secs / 86400,
            (uptime_secs % 86400) / 3600,
            (uptime_secs % 3600) / 60,
            uptime_secs % 60,
        );

        let session_count = ctx.session_count().await;
        // The live SSU2 session pumps. Because the registry above is keyed by peer --
        // one entry per peer, both transports together -- this counter is what makes a
        // reading such as 2905 sessions against 1516 sockets legible: the difference is
        // the UDP transport, plus the peers that hold both.
        let ssu2_sessions = {
            let handle = self.ssu2_handle.lock().await;
            match handle.as_ref() {
                Some(h) => h.registered_session_count().await,
                None => 0,
            }
        };
        let shutdown_requested = ctx.is_shutdown_requested();
        let shutdown_started_ms = ctx.shutdown_started_ms();
        let dial_queue_current = ctx.dial_queue_current();
        let dial_demand_depth = ctx.dial_demand_depth();
        let session_pool_congestion_pct = ctx.session_pool_congestion_pct();
        let public_key = base64::engine::general_purpose::STANDARD.encode(ctx.public_key());
        // The transit-tunnel limit for the live Tunnels block, expressed as a
        // congestion percentage.
        let max_transit_tunnels = ctx.config().max_transit_tunnels;
        let bw_class = {
            let c = ctx.config();
            published_bandwidth_class(&c).to_string()
        };
        // Live per-peer profiling aggregates (`RouterProfile` data) walk all
        // profiles under the profile mutex. In steady-state `/api/status` (when
        // neither `Netdb` nor `Builds` diagnostics are enabled), avoid the full
        // table walk and serve O(1) peer/session counts; the Profiling tab loads
        // the full summary via `GET /api/peers` and `/api/diagnostics?include_state=profiling_summary`.
        let profiling_sampled = i2p_metrics::diag::any_enabled(
            i2p_metrics::DiagGroup::Netdb.bit() | i2p_metrics::DiagGroup::Builds.bit(),
        );
        let profile_stats = if profiling_sampled {
            self.cached_profile_stats(ctx).await
        } else {
            crate::profiles::ProfileStats {
                total_peers: ctx.profiles().len().await,
                connected_peers: session_count,
                ..Default::default()
            }
        };
        // External reachability, detected addresses and the published SSU2
        // introducers, all for the Overview `Network` card.
        let network_json = {
            let net = ctx.network_status();
            let introducers: Vec<serde_json::Value> = net
                .introducers
                .iter()
                .map(|i| {
                    serde_json::json!({
                        "peer_hash": base64::engine::general_purpose::STANDARD.encode(i.peer_hash),
                        "relay_tag": i.relay_tag,
                        "expires_in_secs": i.expires_in_secs,
                    })
                })
                .collect();
            serde_json::json!({
                "external_ipv4": net.external_ipv4.map(|ip| ip.to_string()),
                "external_ipv4_source": net.external_ipv4_source.as_str(),
                "external_ipv6": net.external_ipv6.map(|ip| ip.to_string()),
                "external_ipv6_source": net.external_ipv6_source.as_str(),
                "ssu2_status": net.ssu2_status.as_str(),
                "ssu2_external_endpoint": net.ssu2_external_endpoint.map(|ep| ep.to_string()),
                "ssu2_last_observed": net.ssu2_last_observed.map(|ep| ep.to_string()),
                "upnp_status": net.upnp_status.as_str(),
                "introducers": introducers,
            })
        };
        // The cached path-MTU resolution -- configuration, OS value, quirk,
        // effective value and RI advertisement -- for the MTU card.
        let local_mtu = ctx.current_mtu_resolution();
        let resource_ctx = ctx.clone();
        drop(ctx_guard);

        // The daemon status is read here, its uptime and state taken from the daemon
        // handle.
        let daemon_status_str = {
            let daemon = self.daemon.lock().await;
            match daemon.as_ref() {
                Some(d) => match d.status().await {
                    crate::daemon::DaemonStatus::Initializing => "Initializing",
                    crate::daemon::DaemonStatus::Starting => "Starting",
                    crate::daemon::DaemonStatus::Running => "Running",
                    crate::daemon::DaemonStatus::ShuttingDown => "ShuttingDown",
                    crate::daemon::DaemonStatus::Stopped => "Stopped",
                },
                None => "Unknown",
            }
        };

        // The NetDB size is read next, from the database the router keeps.
        let netdb_size = {
            let netdb = self.netdb.lock().await;
            match netdb.as_ref() {
                Some(n) => n.count().await,
                None => 0,
            }
        };
        // The usable floodfill targets, counted by the eligibility rule. A NetDB that
        // reloaded from disk but lost its floodfill index cannot perform exploratory
        // lookups at all, so this count belongs beside `netdb_size` in the status line.
        let netdb_floodfills = {
            let netdb = self.netdb.lock().await;
            match netdb.as_ref() {
                Some(n) => n.floodfill_count().await,
                None => 0,
            }
        };

        // One lightweight single-lock capture holds all tunnel manager counters
        // and `established` rows (needed for `tunnel_pools[]` and `tunnels_usable_*`)
        // while skipping per-tunnel diagnostic vectors; the Tunnels tab fetches
        // individual tunnel rows lazily from `GET /api/tunnels`.
        let tunnel_mgr = self.tunnel_mgr.lock().await.clone();
        let tunnel_snap = match tunnel_mgr.as_ref() {
            Some(t) => Some(t.status_snapshot_light().await),
            None => None,
        };
        let (
            active_tunnels,
            pending_tunnels,
            transit_tunnels,
            forward_queued_items,
            unknown_inbound_data,
            dial_queued,
            send_failed,
            local_send_failed,
            transit_reserved_bw_kbps,
            transit_gw_rate_limited,
        ) = match tunnel_snap.as_ref() {
            Some(s) => (
                s.active_out,
                s.pending_count,
                s.transit_count,
                s.forward_queued_items,
                s.unknown_inbound_data,
                s.dial_queued,
                s.send_failed,
                s.local_send_failed,
                s.transit_reserved_bw_kbps,
                s.transit_gw_rate_limited,
            ),
            None => (0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        };
        let transit_send_failed = send_failed.saturating_sub(local_send_failed);
        #[cfg(feature = "spec-tunnels")]
        let inbound_tunnels = match tunnel_snap.as_ref() {
            Some(s) => {
                let now = i2p_i2np::msg::now_ms();
                serde_json::Value::Array(
                    s.inbound_diag
                        .iter()
                        .map(|d| {
                            serde_json::json!({
                                "id": d.build_id,
                                "tunnel_id": d.tunnel_id,
                                "pool": base64::engine::general_purpose::STANDARD.encode(d.pool),
                                "age_secs": now.saturating_sub(d.created_ms) / 1000,
                                "received_msgs": d.received_msgs,
                                "delivered_msgs": d.delivered_msgs,
                                "received_kb": d.received_bytes / 1024,
                                "suspect": d.suspect,
                                "test_failures": d.test_failures,
                                "allocated_bw_kbps": d.allocated_bw_kbps,
                            })
                        })
                        .collect(),
                )
            }
            None => serde_json::Value::Array(Vec::new()),
        };
        #[cfg(not(feature = "spec-tunnels"))]
        let inbound_tunnels = serde_json::Value::Array(Vec::new());
        let outbound_tunnels = match tunnel_snap.as_ref() {
            Some(s) => {
                let now = i2p_i2np::msg::now_ms();
                serde_json::Value::Array(
                    s.outbound_diag
                        .iter()
                        .map(|d| {
                            serde_json::json!({
                                "id": d.build_id,
                                "pool": base64::engine::general_purpose::STANDARD.encode(d.pool),
                                "age_secs": now.saturating_sub(d.created_ms) / 1000,
                                "sent_msgs": d.sent_msgs,
                                "send_failed": d.send_failed,
                                "suspect": d.suspect,
                                "allocated_bw_kbps": d.allocated_bw_kbps,
                            })
                        })
                        .collect(),
                )
            }
            None => serde_json::Value::Array(Vec::new()),
        };

        // Per-pool tunnel configuration and live counts: the settings page lists
        // every pool type (exploratory and hosted destinations) with its configured
        // tunnel count and hop lengths per direction. One snapshot taken at one
        // `now_ms` also feeds the aggregated `resources.tunnels_usable_*` below, so
        // the two views cannot drift apart.
        let pool_mgr = self.pool_mgr.lock().await.clone();
        let (tunnel_pools, pools_snapshot) = {
            let snapshot = match pool_mgr.as_ref() {
                Some(p) => Some(
                    p.usable_snapshot_from_established(
                        tunnel_snap.as_ref().and_then(|s| s.established.as_ref()),
                        i2p_metrics::now_ms(),
                    )
                    .await,
                ),
                None => None,
            };
            let rows = match snapshot.as_ref() {
                Some(snap) => {
                    let mut rows: Vec<(u8, String, serde_json::Value)> = snap
                        .pools
                        .iter()
                        .map(|pool| {
                            let kind = pool_kind(&pool.id);
                            let cfg = &pool.config;
                            (
                                pool_rank(kind),
                                pool.id.clone(),
                                serde_json::json!({
                                    "id": pool.id,
                                    "kind": kind,
                                    "target": cfg.tunnel_count,
                                    "out_length": cfg.outbound_length.unwrap_or(cfg.tunnel_length),
                                    "in_length": cfg.inbound_length.unwrap_or(cfg.tunnel_length),
                                    "out_variance": cfg.outbound_length_variance,
                                    "in_variance": cfg.inbound_length_variance,
                                    "active_out": pool.active_out,
                                    "pending_out": pool.outbound_total.saturating_sub(pool.active_out),
                                    "active_in": pool.active_in,
                                    "pending_in": pool.inbound_total.saturating_sub(pool.active_in),
                                    "usable_out": pool.usable_out,
                                    "usable_in": pool.usable_in,
                                }),
                            )
                        })
                        .collect();
                    rows.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
                    serde_json::Value::Array(rows.into_iter().map(|(_, _, v)| v).collect())
                }
                None => serde_json::Value::Array(Vec::new()),
            };
            (rows, snapshot)
        };
        let pool_count = pools_snapshot.as_ref().map(|s| s.pools.len()).unwrap_or(0);
        let congestion_percent = crate::tunnel::effective_congestion_level(
            transit_tunnels,
            max_transit_tunnels,
            forward_queued_items,
            crate::tunnel::FORWARD_QUEUE_MAX_TOTAL,
        )
        .max(u32::from(session_pool_congestion_pct));

        // The *decision* is reported rather than the raw timer: a healthy table is
        // never reseeded at start-up (`ReseedManager::reseed_due`), and a status field
        // that said otherwise read like a permanent alarm.
        let reseed_needed = {
            let reseed = self.reseed_mgr.lock().await;
            match reseed.as_ref() {
                Some(r) => r.reseed_due(netdb_size, netdb_floodfills).await,
                None => false,
            }
        };

        let profiling_json = serde_json::json!({
            "total_peers": profile_stats.total_peers,
            "connected_peers": profile_stats.connected_peers,
            "reliable_peers": profile_stats.reliable_peers,
            "avg_rtt_ms": profile_stats.avg_rtt_ms,
            "total_tunnel_successes": profile_stats.tunnel_successes,
            "total_tunnel_failures": profile_stats.tunnel_failures,
        });

        // The same numbers as the five-minute `router resources` line, exposed for
        // sampling, because (RSS against live heap) and (which side loses the
        // tunnels) are questions about a *series*, and a redirected log makes a
        // poor sampler.
        //
        // The block also carries the aggregates that only the producing layers can
        // see (queue depth and age, stream lifecycle, tick and limiter cost, ECIES
        // decrypt, TTFB stages, build cohorts), and all of them are
        // identifier-free. The block is the same snapshot that the five-minute
        // `router resources` line renders, so the two views cannot drift apart.
        // Handles are cloned before awaiting -- no engine lock is held while a
        // console mutex is -- and the TTL-cached SSU2 and Streaming/destination
        // snapshots are reused.
        let ssu2 = self.ssu2_handle.lock().await.clone();
        let destinations = self.destinations.lock().await.clone();
        let transport_diag = i2p_metrics::diag::is_enabled(i2p_metrics::DiagGroup::Transport);
        let streaming_diag = i2p_metrics::diag::is_enabled(i2p_metrics::DiagGroup::Streaming);
        // Only walk the 8 SSU2 shards / PMTU cache and StreamingDestination locks
        // inside `/api/status` when the corresponding diagnostic group is enabled;
        // otherwise read lock-free SSU2 atomics and O(destinations) hosted/remotes counts.
        let ssu2_cached = if transport_diag {
            match ssu2.as_ref() {
                Some(h) => Some(self.cached_ssu2_status(h).await),
                None => None,
            }
        } else {
            None
        };
        let dest_cached = if streaming_diag {
            match destinations.as_ref() {
                Some(d) => Some(self.cached_dest_status(d).await),
                None => None,
            }
        } else {
            None
        };

        let resources_json = crate::metrics_view::RouterResourceSnapshot::capture_with_cached_inputs(
            Some(&resource_ctx),
            None,
            tunnel_mgr.as_ref(),
            pool_mgr.as_ref(),
            destinations.as_ref(),
            ssu2.as_ref(),
            tunnel_snap.as_ref(),
            pools_snapshot.as_ref(),
            ssu2_cached.as_ref().map(|(s, _)| *s),
            dest_cached.as_ref(),
        )
        .await
        .to_json();

        // The additive `mtu` block shows every MTU level as it stands at the moment
        // of display; when `Transport` diagnostics are off, `ssu2_engine` reports
        // `running` and `sampled: false` without walking the 8 SSU2 shards.
        let mtu_json = mtu_status_json(
            &local_mtu,
            ssu2.is_some(),
            ssu2_cached.as_ref().map(|(_, m)| m),
            dest_cached.as_ref().map(|d| &d.mtu),
        );

        // `netdb_memory` locks NetDB + HotRouterCache; keep it on-demand via
        // `/api/security` and `/api/diagnostics?include_state=netdb_memory`
        // unless `DiagGroup::Netdb` is explicitly enabled.
        let netdb_memory = if i2p_metrics::diag::is_enabled(i2p_metrics::DiagGroup::Netdb) {
            let netdb = self.netdb.lock().await;
            match netdb.as_ref() {
                Some(n) => Some(n.memory_stats().await),
                None => None,
            }
        } else {
            None
        };

        let graceful_shutdown_json = if shutdown_requested {
            let elapsed_secs = shutdown_started_ms
                .map(|s| i2p_i2np::msg::now_ms().saturating_sub(s) / 1000)
                .unwrap_or(0);
            let immediate = {
                let d = self.daemon.lock().await;
                d.as_ref().is_some_and(|dm| dm.is_immediate_shutdown())
            };
            let own_out = tunnel_snap.as_ref().map_or(0, |s| s.active_out);
            let own_in = tunnel_snap.as_ref().map_or(0, |s| s.active_in);
            let remaining_tunnels = transit_tunnels + own_out + own_in + pending_tunnels;
            serde_json::json!({
                "active": true,
                "immediate": immediate,
                "elapsed_secs": elapsed_secs,
                "max_secs": 675,
                "remaining_tunnels": remaining_tunnels,
                "transit": transit_tunnels,
                "own_out": own_out,
                "own_in": own_in,
                "pending": pending_tunnels,
            })
        } else {
            serde_json::Value::Null
        };

        serde_json::json!({
            "status": state_str,
            "daemon_status": daemon_status_str,
            "uptime": uptime_str,
            "uptime_secs": uptime_secs,
            "version": env!("CARGO_PKG_VERSION"),
            "router_public_key": public_key,
            "netdb_size": netdb_size,
            "netdb_floodfills": netdb_floodfills,
            "netdb_memory": netdb_memory,
            "session_count": session_count,
            "ssu2_sessions": ssu2_sessions,
            "active_tunnels": active_tunnels,
            "pending_tunnels": pending_tunnels,
            "pool_count": pool_count,
            "transit_tunnels": transit_tunnels,
            "transit_max": max_transit_tunnels,
            "transit_reserved_bw_kbps": transit_reserved_bw_kbps,
            "transit_gw_rate_limited": transit_gw_rate_limited,
            "congestion_percent": congestion_percent,
            "bandwidth_class": bw_class,
            "tunnel_pools": tunnel_pools,
            "inbound_tunnels": inbound_tunnels,
            "outbound_tunnels": outbound_tunnels,
            "unknown_inbound_data": unknown_inbound_data,
            "dial_queued": dial_queued,
            "dial_queue_current": dial_queue_current,
            "dial_demand_depth": dial_demand_depth,
            "send_failed": send_failed,
            "local_send_failed": local_send_failed,
            "transit_send_failed": transit_send_failed,
            "reseed_needed": reseed_needed,
            "shutdown_requested": shutdown_requested,
            "graceful_shutdown": graceful_shutdown_json,
            "profiling": profiling_json,
            "profiling_sampled": profiling_sampled,
            "resources": resources_json,
            "network": network_json,
            "mtu": mtu_json,
        })
    }

    /// Rebuilds the cached `/api/status` snapshot.
    ///
    /// The router component locks are taken in one short tick, in the same order the
    /// old per-request collection used, and the previous snapshot is replaced
    /// atomically, so readers see either the old document or the new one, never a
    /// partial view.
    ///
    /// This is also the only event source for `GET /api/events`: every tick
    /// publishes the pre-serialized status document, the live bandwidth sample,
    /// when the tunnel counters have moved since the previous tick, a `tunnels`
    /// event. Nothing is assembled while no tab is subscribed (`receiver_count() ==
    /// 0`), so a console that nobody watches costs exactly what it did before SSE
    /// existed.
    pub(crate) async fn refresh_status_snapshot(&self) {
        // A collection still running means that the previous tick -- or a reader's
        // rebuild -- has outlasted the interval: this tick is skipped rather than a
        // second collection queued behind the first, which is what once made a
        // sweep longer than 2.5 s run back to back.
        if self.collecting.swap(true, Ordering::AcqRel) {
            return;
        }
        let _running = CollectingGuard(Arc::clone(&self.collecting));
        // One collection at a time, shared by the refresher and every reader: two
        // at once would walk every profile twice and could store an older document
        // after a newer one.
        let _collecting = self.status_lock.lock().await;
        let previous = self.status_snapshot.read().await.clone();
        let (json, digest, _sampled_ms) = self.collect_status_document().await;

        if self.events_tx.receiver_count() > 0 {
            self.publish_event("status", json.clone());
            if previous.map(|p| p.digest) != Some(digest) {
                self.publish_event("tunnels", digest.to_json());
            }
            let bandwidth = self.get_bandwidth_json().await;
            self.publish_event("bandwidth", bandwidth);
        }

        let snapshot = RouterStatusSnapshot {
            json,
            digest,
            // Freshness is counted from the moment the document is ready: a sample
            // stamped at the start made a collection longer than
            // `STATUS_SNAPSHOT_FRESH_MS` look stale the instant it was stored, so
            // every waiter began another one.
            captured_ms: i2p_metrics::now_ms(),
        };
        *self.status_snapshot.write().await = Some(Arc::new(snapshot));
    }

    /// [`Self::refresh_status_snapshot`], gated on live SSE subscribers (SSE-aware
    /// since).
    ///
    /// The 1 Hz refresher scans every peer profile, the tunnel managers and the
    /// SSU2 shards; doing that while no console tab is open was the router's
    /// largest idle overhead. With no subscriber, the tick costs one atomic read
    /// and no collection, while a one-shot `/api/status` request is served on
    /// demand under [`STATUS_SNAPSHOT_FRESH_MS`] instead of keeping the background
    /// refresh alive for another 15 s.
    pub(crate) async fn refresh_status_snapshot_if_active(&self) {
        if self.events_tx.receiver_count() > 0 {
            self.refresh_status_snapshot().await;
        }
    }

    /// Whether at least one browser tab is subscribed to `GET /api/events` at this
    /// moment.
    #[cfg(test)]
    pub(crate) fn has_sse_subscribers(&self) -> bool {
        self.events_tx.receiver_count() > 0
    }

    /// Publishes a lightweight 1 Hz `bandwidth` SSE frame without collecting the
    /// full `/api/status` snapshot; only the atomic totals and speed rings are read.
    pub(crate) async fn publish_bandwidth_if_active(&self) {
        if self.events_tx.receiver_count() > 0 {
            let bandwidth = self.get_bandwidth_json().await;
            self.publish_event("bandwidth", bandwidth);
        }
    }

    /// Sends one event to every subscriber of `GET /api/events`.
    ///
    /// The `send` call fails when no tab is connected, which is the normal idle
    /// state and not an error to be mourned.
    fn publish_event(&self, event: &'static str, data: impl Into<Arc<str>>) {
        let _ = self.events_tx.send(Arc::new(RouterEvent::new(event, data)));
    }

    /// Collects and serializes one status document together with its tunnel
    /// counters.
    ///
    /// The additive `snapshot_ms` freshness marker is added, so that a client can
    /// tell when the sample was taken, and whether the refresher has stalled,
    /// without another call.
    async fn collect_status_document(&self) -> (String, TunnelDigest, u64) {
        self.status_collections.fetch_add(1, Ordering::Relaxed);
        let captured_ms = i2p_metrics::now_ms();
        let mut payload = self.collect_status_payload().await;
        if let Some(obj) = payload.as_object_mut() {
            obj.insert("snapshot_ms".to_string(), captured_ms.into());
        }
        let digest = TunnelDigest::from_payload(&payload);
        (payload.to_string(), digest, captured_ms)
    }

    /// Returns the router status as JSON.
    ///
    /// The fast path clones the last snapshot out of the cache and returns its
    /// pre-serialized text without touching a single router component lock. A
    /// snapshot older than [`STATUS_SNAPSHOT_FRESH_MS`] is rebuilt and stored on
    /// demand (on demand since): the background refresher samples only while SSE
    /// viewers are connected, so a one-shot request must neither serve a stale
    /// document nor leave 15 s of background passes behind it.
    async fn get_status_json(&self) -> String {
        let cached = self.status_snapshot.read().await.clone();
        if let Some(snapshot) = cached {
            if i2p_metrics::now_ms().saturating_sub(snapshot.captured_ms)
                <= STATUS_SNAPSHOT_FRESH_MS
            {
                return snapshot.json.clone();
            }
        }
        // Stale: rebuild, but only one reader at a time. A second reader of a stale
        // snapshot waits here and then finds the document that the first one
        // stored, so two tabs opening together cost one collection rather than two.
        let _collecting = self.status_lock.lock().await;
        let cached = self.status_snapshot.read().await.clone();
        if let Some(snapshot) = cached {
            if i2p_metrics::now_ms().saturating_sub(snapshot.captured_ms)
                <= STATUS_SNAPSHOT_FRESH_MS
            {
                return snapshot.json.clone();
            }
        }
        let (json, digest, _sampled_ms) = self.collect_status_document().await;
        let snapshot = RouterStatusSnapshot {
            json: json.clone(),
            digest,
            // The completion time, for the reason given in `refresh_status_snapshot`.
            captured_ms: i2p_metrics::now_ms(),
        };
        *self.status_snapshot.write().await = Some(Arc::new(snapshot));
        json
    }

    /// A test-only entry to the same `/api/status` document that is served over
    /// HTTP.
    #[cfg(test)]
    pub(crate) async fn status_json_for_tests(&self) -> String {
        self.get_status_json().await
    }

    /// Streams live router events to one `GET /api/events` client.
    ///
    /// The response stays open until the client disconnects: the 1 s status
    /// refresher pushes a pre-serialized `status` frame (the same document as
    /// `/api/status`), a `bandwidth` frame and, when the tunnel counters change, a
    /// compact `tunnels` frame. One tab therefore holds one connection instead of
    /// opening a new TCP connection every 5 s, and every second for the bandwidth
    /// graph.
    ///
    /// `GET /api/security`: blocklist state, the latest Sybil report, NetDB memory
    /// footprint and console TLS status.
    async fn get_security_json(&self) -> String {
        let (blocklist, sybil) = {
            let ctx = self.ctx.lock().await;
            match ctx.as_ref() {
                Some(c) => (Some(c.blocklist().snapshot()), Some(c.sybil().report())),
                None => (None, None),
            }
        };
        let netdb_memory = {
            let netdb = self.netdb.lock().await;
            match netdb.as_ref() {
                Some(n) => Some(n.memory_stats().await),
                None => None,
            }
        };
        serde_json::json!({
            "blocklist": blocklist,
            "sybil": sybil,
            "netdb_memory": netdb_memory,
            "console_tls": self.tls_enabled.load(Ordering::Relaxed),
        })
        .to_string()
    }

    /// `POST /api/security/blocklist`: adds or removes one runtime rule, whether an
    /// IP address, a CIDR block, a range or a hash.
    async fn handle_blocklist_update(&self, body: &str) -> (&'static str, String) {
        let ctx_opt = self.ctx.lock().await.clone();
        let Some(ctx) = ctx_opt else {
            return (
                "503 Service Unavailable",
                serde_json::json!({"ok": false, "error": "router context not initialized"})
                    .to_string(),
            );
        };
        let Ok(val) = serde_json::from_str::<serde_json::Value>(body) else {
            return (
                "400 Bad Request",
                serde_json::json!({"ok": false, "error": "invalid JSON body"}).to_string(),
            );
        };
        let action = val
            .get("action")
            .and_then(|v| v.as_str())
            .unwrap_or("add");
        let Some(rule) = val.get("rule").and_then(|v| v.as_str()) else {
            return (
                "400 Bad Request",
                serde_json::json!({"ok": false, "error": "missing 'rule' field"}).to_string(),
            );
        };
        match action {
            "add" => {
                let reason = val
                    .get("reason")
                    .and_then(|v| v.as_str())
                    .unwrap_or("manual");
                let ttl_secs = val.get("ttl_secs").and_then(|v| v.as_u64());
                match ctx.blocklist().add_rule(rule, reason, ttl_secs) {
                    Ok(canonical) => (
                        "200 OK",
                        serde_json::json!({
                            "ok": true,
                            "action": "add",
                            "target": canonical,
                        })
                        .to_string(),
                    ),
                    Err(e) => (
                        "400 Bad Request",
                        serde_json::json!({"ok": false, "error": e.to_string()}).to_string(),
                    ),
                }
            }
            "remove" => match ctx.blocklist().remove_rule(rule) {
                Ok(removed) => (
                    "200 OK",
                    serde_json::json!({
                        "ok": true,
                        "action": "remove",
                        "removed": removed,
                    })
                    .to_string(),
                ),
                Err(e) => (
                    "400 Bad Request",
                    serde_json::json!({"ok": false, "error": e.to_string()}).to_string(),
                ),
            },
            other => (
                "400 Bad Request",
                serde_json::json!({"ok": false, "error": format!("unknown action {other:?}")})
                    .to_string(),
            ),
        }
    }

    /// `POST /api/security/sybil-scan`: runs a Sybil analysis pass at once.
    async fn handle_sybil_scan(&self) -> (&'static str, String) {
        let ctx_opt = self.ctx.lock().await.clone();
        let netdb_opt = self.netdb.lock().await.clone();
        let (Some(ctx), Some(netdb)) = (ctx_opt, netdb_opt) else {
            return (
                "503 Service Unavailable",
                serde_json::json!({"ok": false, "error": "router not initialized"}).to_string(),
            );
        };
        let report = ctx
            .sybil()
            .analyze_netdb_with_families(
                &netdb,
                Some(ctx.families()),
                *ctx.identity().ident_hash(),
            )
            .await;
        (
            "200 OK",
            serde_json::json!({"ok": true, "report": report}).to_string(),
        )
    }

    /// `GET /api/tunnels/services`: lists the configured static user tunnels
    /// together with their live `.b32.i2p` addresses, tunnel counts and connection
    /// counters.
    async fn get_user_tunnels_json(&self) -> String {
        let mgr = self.user_tunnels.lock().await.clone();
        let Some(mgr) = mgr else {
            return serde_json::json!({"tunnels": []}).to_string();
        };
        let tunnels = mgr.snapshots().await;
        serde_json::json!({"tunnels": tunnels}).to_string()
    }

    /// `POST /api/tunnels/services`: adds or updates a static user tunnel and
    /// applies it live, without a restart of the router.
    async fn handle_user_tunnel_upsert(&self, body: &str) -> (&'static str, String) {
        let mgr = self.user_tunnels.lock().await.clone();
        let Some(mgr) = mgr else {
            return (
                "503 Service Unavailable",
                serde_json::json!({"ok": false, "error": "user tunnels manager not initialized"})
                    .to_string(),
            );
        };
        let spec: crate::user_tunnels::UserTunnelSpec = match serde_json::from_str(body) {
            Ok(s) => s,
            Err(e) => {
                return (
                    "400 Bad Request",
                    serde_json::json!({"ok": false, "error": format!("invalid tunnel JSON: {e}")})
                        .to_string(),
                );
            }
        };
        match mgr.upsert(spec).await {
            Ok(snap) => (
                "200 OK",
                serde_json::json!({"ok": true, "tunnel": snap}).to_string(),
            ),
            Err(e) => (
                "400 Bad Request",
                serde_json::json!({"ok": false, "error": e.to_string()}).to_string(),
            ),
        }
    }

    /// `POST /api/tunnels/services/toggle`: enables or disables a tunnel while the
    /// router keeps running.
    async fn handle_user_tunnel_toggle(&self, body: &str) -> (&'static str, String) {
        let mgr = self.user_tunnels.lock().await.clone();
        let Some(mgr) = mgr else {
            return (
                "503 Service Unavailable",
                serde_json::json!({"ok": false, "error": "user tunnels manager not initialized"})
                    .to_string(),
            );
        };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(body) else {
            return (
                "400 Bad Request",
                serde_json::json!({"ok": false, "error": "invalid JSON"}).to_string(),
            );
        };
        let Some(name) = v.get("name").and_then(|x| x.as_str()) else {
            return (
                "400 Bad Request",
                serde_json::json!({"ok": false, "error": "missing tunnel name"}).to_string(),
            );
        };
        let Some(enabled) = v.get("enabled").and_then(|x| x.as_bool()) else {
            return (
                "400 Bad Request",
                serde_json::json!({"ok": false, "error": "missing boolean 'enabled'"}).to_string(),
            );
        };
        match mgr.set_enabled(name, enabled).await {
            Ok(snap) => (
                "200 OK",
                serde_json::json!({"ok": true, "tunnel": snap}).to_string(),
            ),
            Err(e) => (
                "400 Bad Request",
                serde_json::json!({"ok": false, "error": e.to_string()}).to_string(),
            ),
        }
    }

    /// `POST /api/tunnels/services/delete`: stops a static tunnel and removes it
    /// from the configuration.
    async fn handle_user_tunnel_delete(&self, body: &str) -> (&'static str, String) {
        let mgr = self.user_tunnels.lock().await.clone();
        let Some(mgr) = mgr else {
            return (
                "503 Service Unavailable",
                serde_json::json!({"ok": false, "error": "user tunnels manager not initialized"})
                    .to_string(),
            );
        };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(body) else {
            return (
                "400 Bad Request",
                serde_json::json!({"ok": false, "error": "invalid JSON"}).to_string(),
            );
        };
        let Some(name) = v.get("name").and_then(|x| x.as_str()) else {
            return (
                "400 Bad Request",
                serde_json::json!({"ok": false, "error": "missing tunnel name"}).to_string(),
            );
        };
        match mgr.delete(name).await {
            Ok(removed) => (
                "200 OK",
                serde_json::json!({"ok": true, "removed": removed}).to_string(),
            ),
            Err(e) => (
                "400 Bad Request",
                serde_json::json!({"ok": false, "error": e.to_string()}).to_string(),
            ),
        }
    }

    async fn stream_events<S>(&self, stream: &mut S)
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        use tokio::io::AsyncWriteExt;

        // The subscription is made before the answer is written, so that any event
        // published from this moment on is certain to reach the client.
        let mut rx = self.events_tx.subscribe();

        // There is no `Content-Length`, for the stream is delimited by the connection
        // itself; `Transfer-Encoding: chunked` keeps the response a well-formed
        // HTTP/1.1 reply for as long as it stays open.
        let headers = "HTTP/1.1 200 OK\r\n\
                       Content-Type: text/event-stream; charset=utf-8\r\n\
                       Cache-Control: no-cache\r\n\
                       Connection: keep-alive\r\n\
                       Transfer-Encoding: chunked\r\n\
                       X-Accel-Buffering: no\r\n\r\n";
        if stream.write_all(headers.as_bytes()).await.is_err() {
            return;
        }

        // The `retry` field sets the browser's reconnect delay, while the priming
        // status frame renders the page before the next refresher tick has had time to
        // arrive.
        if write_sse_chunk(stream, "retry: 2000\n\n").await.is_err() {
            return;
        }
        let prime = format_sse_frame("status", &self.get_status_json().await);
        if write_sse_chunk(stream, &prime).await.is_err() {
            return;
        }

        let mut keepalive = tokio::time::interval(std::time::Duration::from_secs(15));
        keepalive.tick().await; // The first tick completes at once, so the stream opens with a current view.
        loop {
            tokio::select! {
                _ = keepalive.tick() => {
                    // A comment line keeps the long path warm and notices a client that has
                    // vanished, even while no event is being sent.
                    if write_sse_chunk(stream, ": keep-alive\n\n").await.is_err() {
                        break;
                    }
                }
                received = rx.recv() => match received {
                    Ok(event) => {
                        let frame = format_sse_frame(event.event, &event.data);
                        if write_sse_chunk(stream, &frame).await.is_err() {
                            break;
                        }
                    }
                    // A suspended tab has missed ticks, but the next event carries a complete
                    // document, so the gap needs no replay.
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                },
            }
        }
    }

    /// Live bandwidth rates and history for the Overview chart.
    ///
    /// The byte totals are atomics and the rate rings are folded by the router's
    /// one-second sampler, so reading them costs a brief borrow of the context and
    /// never touches a network-component lock.
    async fn get_bandwidth_json(&self) -> String {
        let ctx_guard = self.ctx.lock().await;
        let Some(ctx) = ctx_guard.as_ref() else {
            return serde_json::json!({"error": "Router context not initialized"}).to_string();
        };
        let bw = ctx.bandwidth();
        let (inbound, outbound) = bw.speed_history();
        let (wire_in, wire_out) = bw.wire_speed_history();
        let wire = bw.wire_totals();
        let (in_limit_kbps, out_limit_kbps) = bw.limits_kbps();
        let wire_in_bps = wire_in.current_bps();
        let wire_out_bps = wire_out.current_bps();
        serde_json::json!({
            "current_in_bps": inbound.current_bps(),
            "current_out_bps": outbound.current_bps(),
            "total_in_bytes": bw.inbound().total_bytes(),
            "total_out_bytes": bw.outbound().total_bytes(),
            "in_per_second": inbound.per_second_bps,
            "out_per_second": outbound.per_second_bps,
            "in_per_minute": inbound.per_minute_bps,
            "out_per_minute": outbound.per_minute_bps,
            // The physical socket traffic, which can be compared with the operating
            // system's network counters, unlike the I2NP payload totals above.
            "wire_in_bps": wire_in_bps,
            "wire_out_bps": wire_out_bps,
            "wire_total_in_bytes": wire.total_in_bytes(),
            "wire_total_out_bytes": wire.total_out_bytes(),
            "wire_in_per_second": wire_in.per_second_bps,
            "wire_out_per_second": wire_out.per_second_bps,
            "wire_in_per_minute": wire_in.per_minute_bps,
            "wire_out_per_minute": wire_out.per_minute_bps,
            "wire_by_transport": {
                "ssu2_in_bytes": wire.ssu2_in_bytes,
                "ssu2_out_bytes": wire.ssu2_out_bytes,
                "ssu2_in_packets": wire.ssu2_in_packets,
                "ssu2_out_packets": wire.ssu2_out_packets,
                "ntcp2_in_bytes": wire.ntcp2_in_bytes,
                "ntcp2_out_bytes": wire.ntcp2_out_bytes,
                "ntcp2_in_frames": wire.ntcp2_in_frames,
                "ntcp2_out_frames": wire.ntcp2_out_frames,
            },
            "in_limit_kbps": in_limit_kbps,
            "out_limit_kbps": out_limit_kbps,
            "sample_ms": i2p_metrics::now_ms(),
        })
        .to_string()
    }

    /// The peer monitor (`GET /api/peers`): one row per peer that the router
    /// tracks, filtered, sorted and paged on the server, so that a router with
    /// thousands of profiles never ships them all to the browser.
    async fn get_peers_json(&self, query: &str) -> String {
       let params = PeersQuery::parse(query);
       let ctx = {
           let ctx_guard = self.ctx.lock().await;
           match ctx_guard.as_ref() {
               Some(c) => c.clone(),
               None => {
                   return serde_json::json!({"error": "Router context not initialized"})
                       .to_string();
               }
           }
       };
       // `self.ctx` is released before collecting rows so `/api/peers` never blocks
       // `/api/status` or SSE updates on the console mutex.
       let rows = ctx.peer_rows().await;
       let profile_summary = self.cached_profile_stats(&ctx).await;
       let count = rows.len();
       let mut matched: Vec<crate::profiles::PeerRow> = rows
           .into_iter()
           .filter(|row| match params.filter {
               PeerFilter::All => true,
               PeerFilter::Connected => row.connected,
               PeerFilter::Floodfill => row.floodfill,
               PeerFilter::Banned => row.banned,
           })
           .filter(|row| {
               params.search.is_empty() || row.short_hash.starts_with(&params.search)
           })
           .collect();
       let total_count = matched.len();
       let cmp_rows = |a: &crate::profiles::PeerRow, b: &crate::profiles::PeerRow| match params.sort
       {
           PeerSort::Rtt => b
               .connected
               .cmp(&a.connected)
               .then_with(|| rtt_sort_key(a).total_cmp(&rtt_sort_key(b)))
               .then_with(|| a.short_hash.cmp(&b.short_hash)),
           PeerSort::Activity => b
               .connected
               .cmp(&a.connected)
               .then_with(|| activity_secs(b).cmp(&activity_secs(a)))
               .then_with(|| a.short_hash.cmp(&b.short_hash)),
       };
       let page_end = params.offset.saturating_add(params.limit).min(total_count);
       let page: Vec<crate::profiles::PeerRow> = if params.offset >= page_end {
           Vec::new()
       } else {
           // Partial select + sort only the prefix needed for `offset..page_end`
           // instead of sorting all 10k-45k rows on every `limit=50` poll.
           if page_end < total_count {
               matched.select_nth_unstable_by(page_end, cmp_rows);
               matched.truncate(page_end);
           }
           matched.sort_by(cmp_rows);
           matched.into_iter().skip(params.offset).collect()
       };
       // Only the connected SSU2 peers present on this page are looked up, and only
       // for their current sessions.
       let ssu2_keys: Vec<[u8; 32]> = page
           .iter()
           .filter(|row| {
               row.connected
                   && matches!(row.transport, Some(crate::context::SessionTransport::Ssu2))
           })
           .map(|row| row.public_key)
           .collect();
       let peer_mtus = if ssu2_keys.is_empty() {
           std::collections::HashMap::new()
       } else {
           let handle = self.ssu2_handle.lock().await.clone();
           match handle {
               Some(h) => h.peer_mtus(&ssu2_keys).await,
               None => std::collections::HashMap::new(),
           }
       };
       let peers: Vec<serde_json::Value> = page
           .iter()
           .map(|row| peer_json(row, peer_mtus.get(&row.public_key)))
           .collect();
       serde_json::json!({
           "count": count,
           "total_count": total_count,
           "offset": params.offset,
           "limit": params.limit,
           "filter": params.filter.as_str(),
           "search": params.search,
           "sort": params.sort.as_str(),
           "profiling": {
               "total_peers": profile_summary.total_peers,
               "connected_peers": profile_summary.connected_peers,
               "reliable_peers": profile_summary.reliable_peers,
               "avg_rtt_ms": profile_summary.avg_rtt_ms,
               "total_tunnel_successes": profile_summary.tunnel_successes,
               "total_tunnel_failures": profile_summary.tunnel_failures,
           },
           "peers": peers,
       })
       .to_string()
    }

    /// Hosted services (`GET /api/destinations`): the built-in eepsites and every
    /// SAM, BOB or I2CP destination registered at runtime, each with its public
    /// `.b32.i2p` address and lease-set state.
    ///
    /// Private keys never appear here: the registry snapshot carries only the
    /// destination hash (which *is* the public address) and counters.
    async fn get_destinations_json(&self) -> String {
        let registry = self.destinations.lock().await.clone();
        let Some(registry) = registry else {
            return serde_json::json!({
                "count": 0,
                "destinations": [],
                "error": "destination registry not initialized",
            })
            .to_string();
        };
        // The publication mode belongs to the router-wide configuration; without a
        // context, the registry reports a plain LS2.
        let cfg = self.ctx.lock().await.as_ref().map(|c| c.config());
        let els2_enabled = cfg.as_ref().map(|c| c.els2_enabled).unwrap_or(false);
        let infos = registry.inspect(cfg.as_deref()).await;
        let now = crate::dest::now_secs();
        let rows: Vec<serde_json::Value> =
            infos.iter().map(|info| destination_json(info, now)).collect();
        serde_json::json!({
            "count": rows.len(),
            "now_secs": now,
            "els2_enabled": els2_enabled,
            "destinations": rows,
        })
        .to_string()
    }

    /// Client bridges (`GET /api/bridges`): which local applications are connected
    /// through SAM v3, I2CP or BOB, and what load the built-in HTTP and SOCKS5
    /// proxies currently carry.
    ///
    /// Every subsystem key is always present -- `{"enabled": false}` when the router
    /// did not start it -- so the tab renders one stable table.
    async fn get_bridges_json(&self) -> String {
        let monitor = self.bridges.lock().await.clone();
        let snapshot = match monitor {
            Some(monitor) => monitor.snapshot().await,
            None => crate::bridges::BridgesSnapshot::default(),
        };
        serde_json::json!({
            "now_secs": crate::dest::now_secs(),
            "bridges": {
                "sam": session_bridge_json(snapshot.sam.as_ref()),
                "i2cp": session_bridge_json(snapshot.i2cp.as_ref()),
                "bob": session_bridge_json(snapshot.bob.as_ref()),
                "http_proxy": proxy_bridge_json(snapshot.http_proxy.as_ref()),
                "socks": proxy_bridge_json(snapshot.socks.as_ref()),
            },
        })
        .to_string()
    }

    /// The NetDB Explorer (`GET /api/netdb/inspect`): resolves a hex RouterHash, a
    /// `.b32.i2p` name or a `.b33.i2p` name to the stored RouterInfo or LeaseSet
    /// and its nearest floodfills.
    ///
    /// Status codes carry the meaning for the UI: `400` for a query that matches
    /// none of those forms, `404` when nothing is stored under the key, and `503`
    /// before the router wires its NetDB.
    async fn get_netdb_inspect_json(&self, query: &str) -> (&'static str, String) {
        let raw = netdb_query_param(query);
        let Some(raw) = raw.filter(|q| !q.is_empty()) else {
            return (
                "400 Bad Request",
                serde_json::json!({
                    "found": false,
                    "error": "missing `query` parameter",
                })
                .to_string(),
            );
        };
        if i2p_netdb::parse_inspect_query(&raw).is_none() {
            return (
                "400 Bad Request",
                serde_json::json!({
                    "found": false,
                    "query": raw,
                    "error": "query must be a 64-character hex key, a .b32.i2p name or a .b33.i2p name",
                })
                .to_string(),
            );
        }
        let netdb = self.netdb.lock().await.clone();
        let Some(netdb) = netdb else {
            return (
                "503 Service Unavailable",
                serde_json::json!({
                    "found": false,
                    "error": "netdb not initialized",
                })
                .to_string(),
            );
        };
        let now_secs = crate::dest::now_secs();
        let Some(inspection) = netdb.inspect_entry(&raw).await else {
            return (
                "404 Not Found",
                serde_json::json!({
                    "found": false,
                    "query": raw,
                    "error": "no RouterInfo or LeaseSet is stored under this key",
                })
                .to_string(),
            );
        };
        let resolved_address = inspection
            .resolved_destination
            .as_ref()
            .map(i2p_client::b32_address);
        let body = serde_json::json!({
            "found": true,
            "query": raw,
            "query_kind": inspection.query_kind.as_str(),
            "key": hex::encode(inspection.key),
            "now_secs": now_secs,
            "router": inspection.router.as_ref().map(router_inspection_json),
            "leaseset": inspection
                .leaseset
                .as_ref()
                .map(|ls| leaseset_inspection_json(ls, now_secs)),
            "resolved_destination": inspection.resolved_destination.map(hex::encode),
            "resolved_address": resolved_address,
            "inner_cached": inspection.inner_cached,
            "closest_floodfills": inspection
                .closest_floodfills
                .iter()
                .map(|f| {
                    serde_json::json!({
                        "hash": hex::encode(f.hash),
                        "distance": hex::encode(f.distance),
                        "shared_prefix_bits": f.shared_prefix_bits,
                    })
                })
                .collect::<Vec<_>>(),
        });
        ("200 OK", body.to_string())
    }

    /// The Reseed Center (`GET /api/reseed`): whether a reseed is running at this
    /// moment, when this process last succeeded, the configured servers and the
    /// attempt log that the manager keeps.
    ///
    /// The `needs_reseed` flag is the same decision that `/api/status` reports, so
    /// the tab can explain a manual run ("the table is below the count or floodfill
    /// threshold") instead of only showing a button.
    async fn get_reseed_json(&self) -> String {
        let Some(reseed) = self.reseed_mgr.lock().await.clone() else {
            return serde_json::json!({
                "available": false,
                "active": false,
                "servers": [],
                "attempts": [],
                "error": "reseed manager not initialized",
            })
            .to_string();
        };
        let config = reseed.config().await;
        let active = reseed.is_reseeding().await;
        let last_success_ms = reseed.last_reseed_ms().await;
        let attempts = reseed.recent_attempts().await;
        // Both counters are cheap: `count` and `floodfill_count` read an index length
        // and allocate nothing.
        let netdb = self.netdb.lock().await.clone();
        let (known_routers, floodfills) = match netdb {
            Some(netdb) => (netdb.count().await, netdb.floodfill_count().await),
            None => (0, 0),
        };
        let needs_reseed = reseed.reseed_due(known_routers, floodfills).await;
        serde_json::json!({
            "available": true,
            "active": active,
            "last_success_ms": last_success_ms,
            "needs_reseed": needs_reseed,
            "now_secs": crate::dest::now_secs(),
            "known_routers": known_routers,
            "floodfills": floodfills,
            "servers": config
                .servers
                .iter()
                .map(|server| {
                    serde_json::json!({
                        "url": server.url,
                        "tls": server.use_tls,
                    })
                })
                .collect::<Vec<_>>(),
            "config": {
                "auto_reseed_interval_secs": config.auto_reseed_interval_secs,
                "threshold": config.threshold,
                "request_timeout_secs": config.request_timeout_secs,
                "verify_signatures": config.verify_signatures,
                "max_entries_per_reseed": config.max_entries_per_reseed,
                "follow_redirects": config.follow_redirects,
                "su3_file": config.su3_file,
                "zip_file": config.zip_file,
            },
            "attempts": attempts
                .iter()
                .map(|attempt| {
                    serde_json::json!({
                        "source": attempt.source.as_str(),
                        "target": attempt.target,
                        "started_ms": attempt.started_ms,
                        "finished_ms": attempt.finished_ms,
                        "duration_ms": attempt.finished_ms.saturating_sub(attempt.started_ms),
                        "http_status": attempt.http_status,
                        "imported": attempt.imported,
                        "ok": attempt.ok,
                        "error": attempt.error,
                    })
                })
                .collect::<Vec<_>>(),
        })
        .to_string()
    }

    /// Starts a reseed at once (`POST /api/reseed`).
    ///
    /// The accept loop has already enforced the CSRF guard (JSON body, local
    /// `Origin`) and the loopback `Host` before routing, so this handler only claims
    /// the reseed slot and answers. A run already in progress receives
    /// `409 Conflict`, so a second click cannot start a parallel download.
    async fn handle_reseed_trigger(&self) -> (&'static str, String) {
        let Some(reseed) = self.reseed_mgr.lock().await.clone() else {
            return (
                "503 Service Unavailable",
                serde_json::json!({
                    "ok": false,
                    "error": "reseed manager not initialized",
                })
                .to_string(),
            );
        };
        let Some(netdb) = self.netdb.lock().await.clone() else {
            return (
                "503 Service Unavailable",
                serde_json::json!({
                    "ok": false,
                    "error": "netdb not initialized",
                })
                .to_string(),
            );
        };
        match reseed.trigger_reseed(netdb).await {
            Ok(()) => (
                "200 OK",
                serde_json::json!({
                    "ok": true,
                    "message": "reseed started",
                })
                .to_string(),
            ),
            Err(e) => (
                "409 Conflict",
                serde_json::json!({
                    "ok": false,
                    "error": e.to_string(),
                })
                .to_string(),
            ),
        }
    }

    /// The log viewer (`GET /api/logs`): the newest records that the in-memory ring
    /// buffer holds.
    ///
    /// `level=WARN` returns WARN and ERROR, while `limit` defaults to 100 and is
    /// clamped to the ring capacity. An unknown level yields `400` rather than "show
    /// everything", so a typo cannot silently hide the error that the operator was
    /// looking for.
    fn get_logs_json(query: &str) -> (&'static str, String) {
        let level_param = query_param(query, "level").unwrap_or_default();
        let level = if level_param.is_empty() || level_param.eq_ignore_ascii_case("all") {
            None
        } else {
            match crate::router_tracing::LogLevel::parse(&level_param) {
                Some(level) => Some(level),
                None => {
                    return (
                        "400 Bad Request",
                        serde_json::json!({
                            "error": format!(
                                "level must be ERROR, WARN, INFO, DEBUG or TRACE (got `{level_param}`)"
                            ),
                        })
                        .to_string(),
                    )
                }
            }
        };
        let limit = match query_param(query, "limit") {
            Some(raw) if !raw.is_empty() => match raw.parse::<usize>() {
                Ok(limit) => limit.clamp(1, crate::router_tracing::MAX_LOG_RECORDS),
                Err(_) => {
                    return (
                        "400 Bad Request",
                        serde_json::json!({
                            "error": format!("limit must be a positive integer (got `{raw}`)"),
                        })
                        .to_string(),
                    )
                }
            },
            _ => 100,
        };
        let snapshot = crate::router_tracing::recent_logs(level, limit);
        (
            "200 OK",
            serde_json::json!({
                "records": snapshot
                    .records
                    .iter()
                    .map(log_record_json)
                    .collect::<Vec<_>>(),
                "count": snapshot.records.len(),
                "level": level.map(|level| level.as_str()),
                "limit": limit,
                "capacity": snapshot.capacity,
                "total_recorded": snapshot.total_recorded,
            })
            .to_string(),
        )
    }

    /// The diagnostic bundle (`GET /api/diagnostics/export`).
    ///
    /// One JSON document for a bug report: build version, uptime, the aggregated
    /// `resources` counters (queue depth and age, build cohorts, TTFB, ECIES
    /// stages), per-pool tunnel counts and the last 200 log records
    /// (`DIAGNOSTIC_LOG_LINES`).
    ///
    /// Identities and addresses are deliberately left out: no router public key, no
    /// external endpoints, no destination or pool hashes. The `router` and
    /// `resources` blocks carry the same values that `/api/status` serves, so the
    /// bundle and the console cannot disagree.
    async fn get_diagnostics_export(&self) -> String {
        let status: serde_json::Value = serde_json::from_str(&self.get_status_json().await)
            .unwrap_or_else(|_| serde_json::json!({}));

        // The version is always known, even before the context has been wired.
        const ROUTER_KEYS: &[&str] = &[
            "status",
            "daemon_status",
            "uptime",
            "uptime_secs",
            "netdb_size",
            "netdb_floodfills",
            "session_count",
            "ssu2_sessions",
            "active_tunnels",
            "pending_tunnels",
            "pool_count",
            "transit_tunnels",
            "transit_max",
            "congestion_percent",
            "bandwidth_class",
            "reseed_needed",
            "unknown_inbound_data",
            "dial_queued",
            "dial_queue_current",
            "dial_demand_depth",
            "send_failed",
            "local_send_failed",
            "transit_send_failed",
            "snapshot_ms",
        ];
        let mut router = serde_json::Map::new();
        router.insert(
            "version".to_string(),
            serde_json::json!(env!("CARGO_PKG_VERSION")),
        );
        for key in ROUTER_KEYS {
            if let Some(value) = status.get(*key) {
                router.insert((*key).to_string(), value.clone());
            }
        }

        // Queue statistics and tunnel build cohorts already live inside `resources`.
        let resources = status
            .get("resources")
            .cloned()
            .unwrap_or_else(|| serde_json::json!({}));
        let pools: Vec<serde_json::Value> = status
            .get("tunnel_pools")
            .and_then(serde_json::Value::as_array)
            .map(|rows| {
                rows.iter()
                    .filter_map(|row| {
                        let mut row = row.clone();
                        // For client pools, the pool id is a destination hash.
                        row.as_object_mut()?.remove("id");
                        Some(row)
                    })
                    .collect()
            })
            .unwrap_or_default();
        let profiling = status
            .get("profiling")
            .cloned()
            .unwrap_or_else(|| serde_json::json!({}));

        let diagnostics_section = {
            let (_, diag_json) = self
                .get_diagnostics_json("groups=all&include_state=all")
                .await;
            serde_json::from_str::<serde_json::Value>(&diag_json)
                .unwrap_or_else(|_| serde_json::json!({}))
        };
        let logs = crate::router_tracing::recent_logs(
            None,
            crate::router_tracing::DIAGNOSTIC_LOG_LINES,
        );
        let bundle = serde_json::json!({
            "bundle_version": 1,
            "generated_ms": i2p_metrics::now_ms(),
            "router": router,
            "resources": resources,
            "diagnostics": diagnostics_section,
            "tunnels": {
                "pools": pools,
                "profiling": profiling,
            },
            "logs": {
                "capacity": logs.capacity,
                "count": logs.records.len(),
                "total_recorded": logs.total_recorded,
                "records": logs
                    .records
                    .iter()
                    .map(log_record_json)
                    .collect::<Vec<_>>(),
            },
        });
        serde_json::to_string_pretty(&bundle).unwrap_or_else(|_| bundle.to_string())
    }

    /// Transit ("participating") tunnels for the Tunnels tab, laid out as the
    /// "Participating tunnels" table: receive id and from, send id and to, role,
    /// expiry and the message and byte counters. The rows are sorted by usage;
    /// tunnels without traffic are counted but not listed, the display limit being
    /// 200.
    ///
    /// The filtering, the aggregate totals and the selection and sorting of the top
    /// 200 active tunnels all happen on typed `TransitTunnelInfo` structs *before*
    /// allocation.
    ///
    /// On-demand transit diagnostics (`GET /api/transit/diagnostics`) return the
    /// current toggle state, `ForwardQueueSnapshot`, detailed expired/refused
    /// breakdowns and `transit_pending` dial-queue outcomes, kept apart from
    /// `/api/status` and SSE so that normal console traffic pays zero extra lock or
    /// JSON serialization cost.
    async fn get_transit_diagnostics_json(&self) -> String {
        let _ctl = self.diag_control_lock.lock().await;
        self.expire_and_freeze_due_diagnostics_locked().await;
        let enabled = crate::context::transit_diagnostics_enabled();
        let fq_json = {
            let tm = self.tunnel_mgr.lock().await;
            #[cfg(feature = "spec-tunnels")]
            {
                match tm.as_ref() {
                    Some(t) => forward_queue_snapshot_json(t.forward_queue_stats()),
                    None => serde_json::Value::Null,
                }
            }
            #[cfg(not(feature = "spec-tunnels"))]
            {
                let _ = tm;
                serde_json::Value::Null
            }
        };
        let frozen_transit = if !enabled {
            self.diag_windows.lock().await.frozen[i2p_metrics::DiagGroup::Transit.index()].clone()
        } else {
            None
        };
        let (diag_json, dial_json, dispatcher_json) = if let Some(frozen) = frozen_transit {
            (
                frozen
                    .get("forward_diagnostics")
                    .cloned()
                    .unwrap_or(serde_json::Value::Null),
                frozen
                    .get("transit_dial_queue")
                    .cloned()
                    .unwrap_or(serde_json::Value::Null),
                frozen
                    .get("dial_dispatcher")
                    .cloned()
                    .unwrap_or(serde_json::Value::Null),
            )
        } else {
            let live = self
                .collect_diagnostics_profiling_live(i2p_metrics::DiagGroup::Transit.bit())
                .await;
            let tr = live
                .get("transit")
                .cloned()
                .unwrap_or(serde_json::Value::Null);
            (
                tr.get("forward_diagnostics")
                    .cloned()
                    .unwrap_or(serde_json::Value::Null),
                tr.get("transit_dial_queue")
                    .cloned()
                    .unwrap_or(serde_json::Value::Null),
                tr.get("dial_dispatcher")
                    .cloned()
                    .unwrap_or(serde_json::Value::Null),
            )
        };
        serde_json::json!({
            "enabled": enabled,
            "now_ms": i2p_i2np::msg::now_ms(),
            "forward_queue": fq_json,
            "forward_diagnostics": diag_json,
            "transit_dial_queue": dial_json,
            "dial_dispatcher": dispatcher_json,
        })
        .to_string()
    }

    /// Toggles or resets on-demand transit diagnostics through
    /// `POST /api/transit/diagnostics`, taking
    /// `{"enabled": bool, "reset": bool}`.
    async fn handle_transit_diagnostics_update(&self, body: &str) -> (&'static str, String) {
        let Ok(val) = serde_json::from_str::<serde_json::Value>(body) else {
            return (
                "400 Bad Request",
                serde_json::json!({"ok": false, "error": "invalid JSON body"}).to_string(),
            );
        };
        let Some(obj) = val.as_object() else {
            return (
                "400 Bad Request",
                serde_json::json!({"ok": false, "error": "expected a JSON object"}).to_string(),
            );
        };
        let enabled = match obj.get("enabled") {
            Some(en) => match en.as_bool() {
                Some(b) => Some(b),
                None => {
                    return (
                        "400 Bad Request",
                        serde_json::json!({"ok": false, "error": "`enabled` must be a boolean"})
                            .to_string(),
                    );
                }
            },
            None => None,
        };
        let reset = match obj.get("reset") {
            Some(rst) => match rst.as_bool() {
                Some(b) => b,
                None => {
                    return (
                        "400 Bad Request",
                        serde_json::json!({"ok": false, "error": "`reset` must be a boolean"})
                            .to_string(),
                    );
                }
            },
            None => false,
        };
        let bit = i2p_metrics::DiagGroup::Transit.bit();
        let enable_mask = if enabled == Some(true) { bit } else { 0 };
        let disable_mask = if enabled == Some(false) { bit } else { 0 };
        let reset_mask = if reset { bit } else { 0 };
        let now_enabled = {
            let _ctl = self.diag_control_lock.lock().await;
            self.apply_diagnostics_transition_locked(enable_mask, disable_mask, reset_mask, 0)
                .await;
            (i2p_metrics::diag::enabled_flags() & bit) != 0
        };
        (
            "200 OK",
            serde_json::json!({
                "ok": true,
                "enabled": now_enabled,
            })
            .to_string(),
        )
    }

    /// Local-only Tunnels tab endpoint (`GET /api/tunnels`), returning individual
    /// router-owned inbound and outbound tunnel rows. Kept separate from
    /// `/api/diagnostics` so diagnostic snapshots remain strictly aggregate and
    /// identifier-free.
    async fn get_local_tunnels_json(&self) -> String {
        let tm = self.tunnel_mgr.lock().await.clone();
        let Some(t) = tm.as_ref() else {
            return serde_json::json!({"inbound_tunnels": [], "outbound_tunnels": []}).to_string();
        };
        let snap = t.status_snapshot().await;
        let now = i2p_i2np::msg::now_ms();
        #[cfg(feature = "spec-tunnels")]
        let inbound: Vec<serde_json::Value> = snap
            .inbound_diag
            .iter()
            .map(|d| {
                serde_json::json!({
                    "id": d.build_id,
                    "tunnel_id": d.tunnel_id,
                    "pool": base64::engine::general_purpose::STANDARD.encode(d.pool),
                    "age_secs": now.saturating_sub(d.created_ms) / 1000,
                    "received_msgs": d.received_msgs,
                    "delivered_msgs": d.delivered_msgs,
                    "received_kb": d.received_bytes / 1024,
                    "suspect": d.suspect,
                    "test_failures": d.test_failures,
                    "allocated_bw_kbps": d.allocated_bw_kbps,
                })
            })
            .collect();
        #[cfg(not(feature = "spec-tunnels"))]
        let inbound: Vec<serde_json::Value> = Vec::new();
        let outbound: Vec<serde_json::Value> = snap
            .outbound_diag
            .iter()
            .map(|d| {
                serde_json::json!({
                    "id": d.build_id,
                    "pool": base64::engine::general_purpose::STANDARD.encode(d.pool),
                    "age_secs": now.saturating_sub(d.created_ms) / 1000,
                    "sent_msgs": d.sent_msgs,
                    "send_failed": d.send_failed,
                    "suspect": d.suspect,
                    "allocated_bw_kbps": d.allocated_bw_kbps,
                })
            })
            .collect();
        serde_json::json!({
            "inbound_tunnels": inbound,
            "outbound_tunnels": outbound,
        })
        .to_string()
    }

    /// Reads the current monotonic counters for `mask` without mutating `diag_windows`.
    async fn sample_monotonic_baselines(
        &self,
        mask: u64,
    ) -> (
        Option<BandwidthBaseline>,
        Option<BuildsBaseline>,
        Option<TransportBaseline>,
        Option<NetdbBaseline>,
    ) {
        use i2p_metrics::DiagGroup;

        let bw = if (mask & DiagGroup::Bandwidth.bit()) != 0 {
            let ctx = self.ctx.lock().await;
            ctx.as_ref().map(|c| {
                let bw = c.bandwidth();
                BandwidthBaseline {
                    out_calls: bw.outbound().calls(),
                    in_calls: bw.inbound().calls(),
                }
            })
        } else {
            None
        };
        let builds = if (mask & DiagGroup::Builds.bit()) != 0 {
            let tm = self.tunnel_mgr.lock().await.clone();
            match tm.as_ref() {
                Some(t) => {
                    let ts = t.metrics_snapshot().await;
                    Some(BuildsBaseline {
                        cohorts: ts.build_cohorts,
                        lifecycle: ts.build_lifecycle,
                        match_by_id: ts.build_match_by_id,
                        match_by_aead: ts.build_match_by_aead,
                        loss: ts.loss,
                    })
                }
                None => None,
            }
        } else {
            None
        };
        let transport = if (mask & DiagGroup::Transport.bit()) != 0 {
            let (classic_after_marker, no_hypothesis) =
                i2p_transport_ntcp2::hybrid_marker_fallback_counts();
            let (ntcp2_dropped, ntcp2_hs_err, ntcp2_frame_err) =
                i2p_transport_ntcp2::error_counts();
            let ssu2_unrouted = {
                let h = self.ssu2_handle.lock().await;
                h.as_ref().map(|s| s.inbound_unrouted() as u64).unwrap_or(0)
            };
            Some(TransportBaseline {
                ntcp2_classic_after_marker: classic_after_marker,
                ntcp2_no_hypothesis: no_hypothesis,
                ntcp2_inbound_dropped: ntcp2_dropped,
                ntcp2_handshake_errors: ntcp2_hs_err,
                ntcp2_framing_errors: ntcp2_frame_err,
                ssu2_inbound_unrouted: ssu2_unrouted,
            })
        } else {
            None
        };
        let netdb = if (mask & DiagGroup::Netdb.bit()) != 0 {
            let ff = self.floodfill_stats.lock().await.clone();
            Some(NetdbBaseline {
                netdb_refresh_req: crate::NETDB_REFRESH_REQUESTS.load(Ordering::Relaxed),
                floodfill: ff.as_deref().map(snapshot_floodfill_array),
            })
        } else {
            None
        };
        (bw, builds, transport, netdb)
    }

    /// Cancel-safe two-phase disable:
    /// 1. Reversibly pauses hot-path writers via [`DiagPauseGuard`] and drains
    ///    in-flight writers, then performs all async reads (`capture`, `store`).
    ///    If cancelled here, dropping `_pause` restores the exact prior state.
    /// 2. Synchronously (zero `.await`) commits `frozen`, `*_closed_delta`, and
    ///    `disable_mask(mask)`.
    ///
    /// Must be called with `self.diag_control_lock` held.
    async fn freeze_and_disable_groups_locked(&self, mask: u64) {
        use i2p_metrics::DiagGroup;

        let active_to_close = mask & i2p_metrics::diag::enabled_flags();
        if active_to_close == 0 {
            i2p_metrics::diag::disable_mask(mask);
            return;
        }
        // Phase 1 (reversible): pause hot-path writers and drain in-flight
        // writers before awaiting component locks; logical flags and TTLs stay
        // untouched until Phase 2 commits.
        let _pause = i2p_metrics::diag::pause_mask(active_to_close);
        let captured = self
            .collect_diagnostics_profiling_capture(active_to_close)
            .await;
        let mut store = self.diag_windows.lock().await;

        // Phase 2 (synchronous commit point — zero `.await`, cannot be cancelled):
        for g in DiagGroup::ALL {
            if (active_to_close & g.bit()) != 0 {
                if let Some(v) = captured.map.get(g.as_str()) {
                    store.frozen[g.index()] = Some(v.clone());
                }
            }
        }
        if let Some(delta) = captured.bandwidth_delta {
            store.bandwidth_closed_delta = Some(delta);
        }
        if let Some(delta) = captured.builds_delta {
            store.builds_closed_delta = Some(delta);
        }
        if let Some(delta) = captured.transport_delta {
            store.transport_closed_delta = Some(delta);
        }
        if let Some(delta) = captured.netdb_delta {
            store.netdb_closed_delta = Some(delta);
        }
        i2p_metrics::diag::disable_mask(mask);
        drop(store);
        drop(_pause);
    }

    /// Expires any overdue groups and freezes their window snapshots before
    /// clearing their flags. Lock-free fast path when nothing is due.
    pub(crate) async fn expire_and_freeze_due_diagnostics(&self) {
        if i2p_metrics::diag::due_groups_mask() == 0 {
            return;
        }
        let _ctl = self.diag_control_lock.lock().await;
        self.expire_and_freeze_due_diagnostics_locked().await;
    }

    /// Internal helper: expires and freezes all due groups while
    /// `self.diag_control_lock` is already held.
    async fn expire_and_freeze_due_diagnostics_locked(&self) {
        let due = i2p_metrics::diag::due_groups_mask();
        if due != 0 {
            self.freeze_and_disable_groups_locked(due).await;
        }
    }

    /// Cancel-safe two-phase reset for `reset_mask`:
    /// 1. Under [`DiagPauseGuard`], runs every `.await` (sampling monotonic
    ///    baselines, cloning Transit handles, acquiring `diag_windows`) BEFORE
    ///    clearing any counter. Cancelling here leaves all prior data intact.
    /// 2. Synchronously (zero `.await`) resets `METRICS`, Transit stats,
    ///    baselines, frozen zero snapshots for `still_off_reset`, and bumps
    ///    `generation` / `active_epoch`.
    async fn reset_and_optionally_freeze_locked(&self, reset_mask: u64, still_off_reset: u64) {
        use i2p_metrics::DiagGroup;

        let reset_mask = reset_mask & DiagGroup::ALL_MASK;
        if reset_mask == 0 {
            return;
        }
        // Phase 1 (reversible): pause hot-path writers (preserving logical
        // enabled flags & TTLs) and gather every async dependency before mutating.
        let _pause = i2p_metrics::diag::pause_mask(reset_mask);
        let (bw_base, builds_base, tr_base, netdb_base) =
            self.sample_monotonic_baselines(reset_mask).await;
        let transit_tm = if (reset_mask & DiagGroup::Transit.bit()) != 0 {
            self.tunnel_mgr.lock().await.clone()
        } else {
            None
        };
        let transit_ctx = if (reset_mask & DiagGroup::Transit.bit()) != 0 {
            self.ctx.lock().await.clone()
        } else {
            None
        };
        let bw_max_uptime = if (still_off_reset & DiagGroup::Bandwidth.bit()) != 0 {
            let ctx = self.ctx.lock().await;
            ctx.as_ref()
                .map(|c| {
                    let bw = c.bandwidth();
                    (
                        bw.outbound().max_seen_bytes(),
                        bw.inbound().max_seen_bytes(),
                    )
                })
                .unwrap_or((0, 0))
        } else {
            (0, 0)
        };
        let mut store = self.diag_windows.lock().await;

        // Phase 2 (synchronous commit point — zero `.await`, cannot be cancelled):
        for group in DiagGroup::ALL {
            if (reset_mask & group.bit()) == 0 {
                continue;
            }
            i2p_metrics::METRICS.reset_group(group);
            if group == DiagGroup::Transit {
                #[cfg(feature = "spec-tunnels")]
                if let Some(t) = transit_tm.as_ref() {
                    t.reset_forward_queue_diagnostics();
                }
                if let Some(c) = transit_ctx.as_ref() {
                    c.reset_transit_pending_stats();
                }
            }
        }
        if let Some(b) = bw_base {
            store.bandwidth = b;
            store.bandwidth_closed_delta = None;
        }
        if let Some(b) = builds_base {
            store.builds = Some(b);
            store.builds_closed_delta = None;
        }
        if let Some(b) = tr_base {
            store.transport = b;
            store.transport_closed_delta = None;
        }
        if let Some(b) = netdb_base {
            store.netdb = b;
            store.netdb_closed_delta = None;
        }
        for g in DiagGroup::ALL {
            if (reset_mask & g.bit()) != 0 {
                store.frozen[g.index()] = None;
            }
        }
        if still_off_reset != 0 {
            let zero_map = build_zero_profiling_map_sync(
                still_off_reset,
                &store,
                transit_tm.as_ref(),
                transit_ctx.as_ref(),
                bw_max_uptime,
            );
            for g in DiagGroup::ALL {
                if (still_off_reset & g.bit()) != 0 {
                    if let Some(v) = zero_map.get(g.as_str()) {
                        store.frozen[g.index()] = Some(v.clone());
                    }
                }
            }
            if (still_off_reset & DiagGroup::Bandwidth.bit()) != 0 {
                store.bandwidth_closed_delta = Some(BandwidthBaseline::default());
            }
            if (still_off_reset & DiagGroup::Builds.bit()) != 0 && store.builds.is_some() {
                store.builds_closed_delta = Some(BuildsBaseline::default());
            }
            if (still_off_reset & DiagGroup::Transport.bit()) != 0 {
                store.transport_closed_delta = Some(TransportBaseline::default());
            }
            if (still_off_reset & DiagGroup::Netdb.bit()) != 0 {
                store.netdb_closed_delta = Some(NetdbBaseline {
                    netdb_refresh_req: 0,
                    floodfill: store.netdb.floodfill.map(|_| [0u64; 21]),
                });
            }
        }
        i2p_metrics::diag::note_reset_mask(reset_mask);
        drop(store);
        drop(_pause);
    }

    /// Unified cancel-safe lifecycle transition for both `POST /api/diagnostics`
    /// and legacy `POST /api/transit/diagnostics`. Must be called with
    /// `diag_control_lock` held.
    async fn apply_diagnostics_transition_locked(
        &self,
        enable_mask: u64,
        disable_mask: u64,
        reset_mask: u64,
        ttl_secs: u64,
    ) {
        use i2p_metrics::DiagGroup;

        self.expire_and_freeze_due_diagnostics_locked().await;
        if disable_mask != 0 {
            self.freeze_and_disable_groups_locked(disable_mask).await;
        }
        if reset_mask != 0 {
            // Freeze a coherent zero snapshot for every group that is currently
            // disabled at the moment of reset — even if the same command plans
            // to enable it next — so cancelling between reset and enable never
            // leaves a disabled group with `generation > 0` and `measured: false`.
            let off_during_reset = reset_mask & !i2p_metrics::diag::enabled_flags();
            self.reset_and_optionally_freeze_locked(reset_mask, off_during_reset)
                .await;
        }
        if enable_mask != 0 {
            let currently_on = i2p_metrics::diag::enabled_flags();
            let mut first_enable_mask = 0u64;
            let mut reopen_mask = 0u64;
            for g in DiagGroup::ALL {
                let bit = g.bit();
                if (enable_mask & bit) == 0 {
                    continue;
                }
                if i2p_metrics::diag::generation(g) == 0 {
                    first_enable_mask |= bit;
                } else if (currently_on & bit) == 0 {
                    reopen_mask |= bit;
                }
            }
            let sample_mask = first_enable_mask | reopen_mask;
            let sampled = if sample_mask != 0 {
                Some(self.sample_monotonic_baselines(sample_mask).await)
            } else {
                None
            };
            let mut store = self.diag_windows.lock().await;
            // Synchronous commit point for enable:
            if let Some((bw_cur, builds_cur, tr_cur, netdb_cur)) = sampled {
                if let Some(cur) = bw_cur {
                    if (first_enable_mask & DiagGroup::Bandwidth.bit()) != 0 {
                        store.bandwidth = cur;
                        store.bandwidth_closed_delta = None;
                    } else if (reopen_mask & DiagGroup::Bandwidth.bit()) != 0 {
                        let prior = store.bandwidth_closed_delta.take().unwrap_or_default();
                        store.bandwidth = cur.delta_from(prior);
                    }
                }
                if let Some(cur) = builds_cur {
                    if (first_enable_mask & DiagGroup::Builds.bit()) != 0 {
                        store.builds = Some(cur);
                        store.builds_closed_delta = None;
                    } else if (reopen_mask & DiagGroup::Builds.bit()) != 0 {
                        let prior = store.builds_closed_delta.take().unwrap_or_default();
                        store.builds = Some(cur.delta_from(prior));
                    }
                }
                if let Some(cur) = tr_cur {
                    if (first_enable_mask & DiagGroup::Transport.bit()) != 0 {
                        store.transport = cur;
                        store.transport_closed_delta = None;
                    } else if (reopen_mask & DiagGroup::Transport.bit()) != 0 {
                        let prior = store.transport_closed_delta.take().unwrap_or_default();
                        store.transport = cur.delta_from(prior);
                    }
                }
                if let Some(cur) = netdb_cur {
                    if (first_enable_mask & DiagGroup::Netdb.bit()) != 0 {
                        store.netdb = cur;
                        store.netdb_closed_delta = None;
                    } else if (reopen_mask & DiagGroup::Netdb.bit()) != 0 {
                        let prior = store.netdb_closed_delta.take().unwrap_or_default();
                        store.netdb = cur.delta_from(prior);
                    }
                }
            }
            for g in DiagGroup::ALL {
                if (enable_mask & g.bit()) != 0 {
                    store.frozen[g.index()] = None;
                }
            }
            i2p_metrics::diag::enable_mask(enable_mask, ttl_secs);
            drop(store);
        }
        // Re-check TTLs after any async awaits inside this transition so a group
        // whose TTL elapsed while another group was being updated is frozen
        // before `diag_control_lock` is released.
        self.expire_and_freeze_due_diagnostics_locked().await;
    }

    /// Serializes the status metadata of every diagnostic group without mutating
    /// any flags (callers run `expire_and_freeze_due_diagnostics_locked` first).
    fn diagnostics_groups_json_no_expire() -> serde_json::Value {
        let mut map = serde_json::Map::new();
        for (group, st) in i2p_metrics::diag::all_group_statuses_no_expire() {
            map.insert(
                group.as_str().to_string(),
                serde_json::json!({
                    "enabled": st.enabled,
                    "ttl_remaining_secs": st.ttl_remaining_secs,
                    "generation": st.generation,
                    "window_started_ms": st.window_started_ms,
                }),
            );
        }
        serde_json::Value::Object(map)
    }

    /// Unified on-demand diagnostics endpoint (`GET /api/diagnostics`).
    ///
    /// Query parameters:
    /// - `groups=enabled|all|none|<csv>` (default: `enabled`)
    /// - `include_state=none|all|<csv>` (default: `none`)
    async fn get_diagnostics_json(&self, query: &str) -> (&'static str, String) {
        let mut groups_param: Option<&str> = None;
        let mut state_param: Option<&str> = None;
        for part in query.split('&').filter(|s| !s.is_empty()) {
            if let Some((k, v)) = part.split_once('=') {
                match k {
                    "groups" => groups_param = Some(v),
                    "include_state" => state_param = Some(v),
                    _ => {}
                }
            }
        }

        let _ctl = self.diag_control_lock.lock().await;
        // Freeze and disable any overdue TTLs BEFORE taking the pure read-only
        // status header and profiling snapshots so auto-disabled windows stay frozen.
        self.expire_and_freeze_due_diagnostics_locked().await;
        let statuses = i2p_metrics::diag::all_group_statuses_no_expire();

        let groups_mask = match parse_diag_groups_query(groups_param, &statuses) {
            Ok(mask) => mask,
            Err(err) => {
                return (
                    "400 Bad Request",
                    serde_json::json!({"ok": false, "error": err}).to_string(),
                );
            }
        };
        let state_mask = match parse_diag_state_query(state_param) {
            Ok(mask) => mask,
            Err(err) => {
                return (
                    "400 Bad Request",
                    serde_json::json!({"ok": false, "error": err}).to_string(),
                );
            }
        };

        let mut groups_map = serde_json::Map::new();
        for (group, st) in statuses {
            groups_map.insert(
                group.as_str().to_string(),
                serde_json::json!({
                    "enabled": st.enabled,
                    "ttl_remaining_secs": st.ttl_remaining_secs,
                    "generation": st.generation,
                    "window_started_ms": st.window_started_ms,
                }),
            );
        }

        let state_map = self.collect_diagnostics_state(state_mask).await;
        let profiling_map = self.collect_diagnostics_profiling(groups_mask).await;

        (
            "200 OK",
            serde_json::json!({
                "now_ms": i2p_metrics::now_ms(),
                "groups": groups_map,
                "state": state_map,
                "profiling": profiling_map,
            })
            .to_string(),
        )
    }

    /// Unified on-demand diagnostics control endpoint (`POST /api/diagnostics`).
    ///
    /// Validates the entire payload before mutating any flag, TTL, or counter.
    async fn handle_diagnostics_update(&self, body: &str) -> (&'static str, String) {
        let Ok(val) = serde_json::from_str::<serde_json::Value>(body) else {
            return (
                "400 Bad Request",
                serde_json::json!({"ok": false, "error": "invalid JSON body"}).to_string(),
            );
        };
        let Some(obj) = val.as_object() else {
            return (
                "400 Bad Request",
                serde_json::json!({"ok": false, "error": "expected a JSON object"}).to_string(),
            );
        };

        let has_enable = obj.contains_key("enable");
        let has_disable = obj.contains_key("disable");
        let has_reset = obj.contains_key("reset");
        if !has_enable && !has_disable && !has_reset {
            return (
                "400 Bad Request",
                serde_json::json!({
                    "ok": false,
                    "error": "at least one of `enable`, `disable`, or `reset` must be provided"
                })
                .to_string(),
            );
        }

        let enable_mask = match obj.get("enable") {
            Some(v) => match parse_group_selector(v, "enable") {
                Ok(m) => m,
                Err(e) => {
                    return (
                        "400 Bad Request",
                        serde_json::json!({"ok": false, "error": e}).to_string(),
                    );
                }
            },
            None => 0,
        };
        let disable_mask = match obj.get("disable") {
            Some(v) => match parse_group_selector(v, "disable") {
                Ok(m) => m,
                Err(e) => {
                    return (
                        "400 Bad Request",
                        serde_json::json!({"ok": false, "error": e}).to_string(),
                    );
                }
            },
            None => 0,
        };
        if (enable_mask & disable_mask) != 0 {
            return (
                "400 Bad Request",
                serde_json::json!({
                    "ok": false,
                    "error": "a group cannot appear in both `enable` and `disable`"
                })
                .to_string(),
            );
        }

        enum ResetSpec {
            None,
            Bool(bool),
            Mask(u64),
        }
        let reset_spec = match obj.get("reset") {
            None => ResetSpec::None,
            Some(serde_json::Value::Bool(b)) => ResetSpec::Bool(*b),
            Some(v) => match parse_group_selector(v, "reset") {
                Ok(m) => ResetSpec::Mask(m),
                Err(e) => {
                    return (
                        "400 Bad Request",
                        serde_json::json!({"ok": false, "error": e}).to_string(),
                    );
                }
            },
        };

        let ttl_secs = match obj.get("ttl_secs") {
            None => i2p_metrics::diag::DEFAULT_TTL_SECS,
            Some(v) => match v.as_u64() {
                Some(s) if s <= i2p_metrics::diag::MAX_TTL_SECS => s,
                Some(_) => {
                    return (
                        "400 Bad Request",
                        serde_json::json!({
                            "ok": false,
                            "error": format!(
                                "`ttl_secs` must be within 0..={}",
                                i2p_metrics::diag::MAX_TTL_SECS
                            )
                        })
                        .to_string(),
                    );
                }
                None => {
                    return (
                        "400 Bad Request",
                        serde_json::json!({
                            "ok": false,
                            "error": "`ttl_secs` must be a non-negative integer"
                        })
                        .to_string(),
                    );
                }
            },
        };

        // Validation succeeded completely; run the unified cancel-safe
        // transition and read the response group statuses under `diag_control_lock`.
        let groups_json = {
            let _ctl = self.diag_control_lock.lock().await;
            self.expire_and_freeze_due_diagnostics_locked().await;
            let reset_mask = match reset_spec {
                ResetSpec::None | ResetSpec::Bool(false) => 0,
                ResetSpec::Bool(true) => {
                    if enable_mask != 0 {
                        enable_mask
                    } else {
                        i2p_metrics::diag::enabled_flags() & !disable_mask
                    }
                }
                ResetSpec::Mask(m) => m,
            };
            self.apply_diagnostics_transition_locked(
                enable_mask,
                disable_mask,
                reset_mask,
                ttl_secs,
            )
            .await;
            Self::diagnostics_groups_json_no_expire()
        };

        (
            "200 OK",
            serde_json::json!({
                "ok": true,
                "now_ms": i2p_metrics::now_ms(),
                "groups": groups_json,
            })
            .to_string(),
        )
    }

    /// Collects only the requested Category 3 pull-on-demand state sections.
    /// Zero heavy locks are acquired when `state_mask == 0`.
    async fn collect_diagnostics_state(
        &self,
        state_mask: u32,
    ) -> serde_json::Map<String, serde_json::Value> {
        let mut out = serde_json::Map::new();
        if state_mask == 0 {
            return out;
        }

        if (state_mask & DIAG_STATE_FORWARD_QUEUE) != 0 {
            let tm = self.tunnel_mgr.lock().await.clone();
            #[cfg(feature = "spec-tunnels")]
            let v = match tm.as_ref() {
                Some(t) => forward_queue_snapshot_json(t.forward_queue_stats()),
                None => serde_json::Value::Null,
            };
            #[cfg(not(feature = "spec-tunnels"))]
            let v = {
                let _ = tm;
                serde_json::Value::Null
            };
            out.insert("forward_queue".to_string(), v);
        }

        if (state_mask & (DIAG_STATE_NETDB_AGE | DIAG_STATE_NETDB_MEMORY)) != 0 {
            let netdb = self.netdb.lock().await.clone();
            if (state_mask & DIAG_STATE_NETDB_AGE) != 0 {
                let v = match netdb.as_ref() {
                    Some(n) => {
                        let (b0, b1, b2, b3) = n.age_histogram().await;
                        serde_json::json!({
                            "lt1h": b0,
                            "1_2h": b1,
                            "2_6h": b2,
                            "gt6h": b3,
                        })
                    }
                    None => serde_json::Value::Null,
                };
                out.insert("netdb_age".to_string(), v);
            }
            if (state_mask & DIAG_STATE_NETDB_MEMORY) != 0 {
                let v = match netdb.as_ref() {
                    Some(n) => serde_json::json!(n.memory_stats().await),
                    None => serde_json::Value::Null,
                };
                out.insert("netdb_memory".to_string(), v);
            }
        }

        if (state_mask & (DIAG_STATE_SSU2_SEND_QUEUE | DIAG_STATE_SSU2_MTU)) != 0 {
            let ssu2 = self.ssu2_handle.lock().await.clone();
            let cached = match ssu2.as_ref() {
                Some(h) => Some(self.cached_ssu2_status(h).await),
                None => None,
            };
            if (state_mask & DIAG_STATE_SSU2_SEND_QUEUE) != 0 {
                let v = match cached.as_ref() {
                    Some((s, _)) => serde_json::json!({
                        "messages": s.send_queue_messages,
                        "bytes": s.send_queue_bytes,
                        "oldest_ms": s.send_queue_oldest_ms,
                        "dropped": s.send_queue_dropped,
                    }),
                    None => serde_json::Value::Null,
                };
                out.insert("ssu2_send_queue".to_string(), v);
            }
            if (state_mask & DIAG_STATE_SSU2_MTU) != 0 {
                let local_mtu = {
                    let ctx = self.ctx.lock().await;
                    ctx.as_ref().map(|c| c.current_mtu_resolution())
                };
                // Strictly anonymous MTU snapshot for `/api/diagnostics`: omits
                // `egress_ip` and `interface_name` per ON_DEMAND_METRICS §2.5.
                let v = match local_mtu {
                    Some(local) => diag_ssu2_mtu_json(
                        &local,
                        ssu2.is_some(),
                        cached.as_ref().map(|(_, m)| m),
                    ),
                    None => serde_json::Value::Null,
                };
                out.insert("ssu2_mtu".to_string(), v);
            }
        }

        if (state_mask & (DIAG_STATE_STREAMING_OUTBOX | DIAG_STATE_STREAMING_MTU)) != 0 {
            let destinations = self.destinations.lock().await.clone();
            let cached = match destinations.as_ref() {
                Some(d) => Some(self.cached_dest_status(d).await),
                None => None,
            };
            if (state_mask & DIAG_STATE_STREAMING_OUTBOX) != 0 {
                let v = match cached.as_ref() {
                    Some(d) => serde_json::json!({
                        "destinations": d.outbox.destinations,
                        "queued_packets": d.outbox.queued_packets,
                        "queued_bytes": d.outbox.queued_bytes,
                        "inflight_packets": d.outbox.inflight_packets,
                        "inflight_bytes": d.outbox.inflight_bytes,
                        "paused_packets": d.outbox.paused_packets,
                        "paused_bytes": d.outbox.paused_bytes,
                        "rejected_packets": d.outbox.rejected_packets,
                        "rejected_bytes": d.outbox.rejected_bytes,
                        "dropped_packets": d.outbox.dropped_packets,
                        "dropped_bytes": d.outbox.dropped_bytes,
                        "oldest_ms": d.outbox.oldest_age_ms,
                    }),
                    None => serde_json::Value::Null,
                };
                out.insert("streaming_outbox".to_string(), v);
            }
            if (state_mask & DIAG_STATE_STREAMING_MTU) != 0 {
                let v = match cached.as_ref() {
                    Some(d) => serde_json::json!({
                        "destinations": d.mtu.destinations,
                        "local_min": d.mtu.local_min,
                        "local_max": d.mtu.local_max,
                        "open_streams": d.mtu.open_streams,
                        "established_streams": d.mtu.established_streams,
                        "pending_streams": d.mtu.pending_streams,
                        "terminating_streams": d.mtu.terminating_streams,
                        "effective_min": d.mtu.effective_min,
                        "effective_avg": d.mtu.effective_avg,
                        "effective_max": d.mtu.effective_max,
                        "peer_limited_streams": d.mtu.peer_limited_streams,
                        "remote_min": d.mtu.remote_min,
                    }),
                    None => serde_json::Value::Null,
                };
                out.insert("streaming_mtu".to_string(), v);
            }
        }

        if (state_mask & DIAG_STATE_PROFILING_SUMMARY) != 0 {
            let ctx = self.ctx.lock().await.clone();
            let v = match ctx.as_ref() {
                Some(c) => {
                    let s = self.cached_profile_stats(c).await;
                    serde_json::json!({
                        "total_peers": s.total_peers,
                        "connected_peers": s.connected_peers,
                        "reliable_peers": s.reliable_peers,
                        "avg_rtt_ms": s.avg_rtt_ms,
                        "total_tunnel_successes": s.tunnel_successes,
                        "total_tunnel_failures": s.tunnel_failures,
                    })
                }
                None => serde_json::Value::Null,
            };
            out.insert("profiling_summary".to_string(), v);
        }

        if (state_mask & DIAG_STATE_TUNNELS) != 0 {
            // Strictly aggregate tunnel summary for `/api/diagnostics`: never
            // emits `tunnel_id`, `build_id`, or `pool` hashes (per §2.5). Local
            // per-tunnel tables live on `GET /api/tunnels`.
            let tm = self.tunnel_mgr.lock().await.clone();
            let v = match tm.as_ref() {
                Some(t) => {
                    let snap = t.status_snapshot().await;
                    #[cfg(feature = "spec-tunnels")]
                    let (in_suspect, in_recv_msgs, in_deliv_msgs, in_recv_kb) = snap
                        .inbound_diag
                        .iter()
                        .fold((0usize, 0u64, 0u64, 0u64), |acc, d| {
                            (
                                acc.0 + usize::from(d.suspect),
                                acc.1.saturating_add(d.received_msgs),
                                acc.2.saturating_add(d.delivered_msgs),
                                acc.3.saturating_add(d.received_bytes / 1024),
                            )
                        });
                    #[cfg(not(feature = "spec-tunnels"))]
                    let (in_suspect, in_recv_msgs, in_deliv_msgs, in_recv_kb) =
                        (0usize, 0u64, 0u64, 0u64);
                    let (out_suspect, out_sent_msgs, out_send_failed) = snap
                        .outbound_diag
                        .iter()
                        .fold((0usize, 0u64, 0u64), |acc, d| {
                            (
                                acc.0 + usize::from(d.suspect),
                                acc.1.saturating_add(d.sent_msgs),
                                acc.2.saturating_add(d.send_failed),
                            )
                        });
                    serde_json::json!({
                        "active_in": snap.active_in,
                        "active_out": snap.active_out,
                        "pending": snap.pending_count,
                        "transit": snap.transit_count,
                        "inbound_suspect": in_suspect,
                        "outbound_suspect": out_suspect,
                        "inbound_received_msgs": in_recv_msgs,
                        "inbound_delivered_msgs": in_deliv_msgs,
                        "inbound_received_kb": in_recv_kb,
                        "outbound_sent_msgs": out_sent_msgs,
                        "outbound_send_failed": out_send_failed,
                    })
                }
                None => serde_json::Value::Null,
            };
            out.insert("tunnels".to_string(), v);
        }

        if (state_mask & DIAG_STATE_DIAL_DISPATCHER) != 0 {
            let ctx = self.ctx.lock().await;
            let v = match ctx.as_ref() {
                Some(c) => dial_dispatcher_state_json(c.dial_dispatcher_state()),
                None => serde_json::Value::Null,
            };
            out.insert("dial_dispatcher".to_string(), v);
        }

        out
    }

    /// Collects the requested Category 4 profiling group sections, returning the
    /// frozen snapshot for disabled groups that recorded one on stop and live
    /// per-window deltas for active groups.
    async fn collect_diagnostics_profiling(
        &self,
        groups_mask: u64,
    ) -> serde_json::Map<String, serde_json::Value> {
        use i2p_metrics::DiagGroup;

        let mut out = serde_json::Map::new();
        if groups_mask == 0 {
            return out;
        }
        let enabled = i2p_metrics::diag::enabled_flags();
        let mut live_mask = 0u64;
        {
            let store = self.diag_windows.lock().await;
            for g in DiagGroup::ALL {
                if (groups_mask & g.bit()) == 0 {
                    continue;
                }
                if (enabled & g.bit()) == 0 {
                    if i2p_metrics::diag::generation(g) == 0 {
                        // Group has never been enabled or reset; never masquerade
                        // lifetime monotonic totals as a measurement window.
                        out.insert(
                            g.as_str().to_string(),
                            serde_json::json!({ "measured": false }),
                        );
                    } else if let Some(frozen) = &store.frozen[g.index()] {
                        out.insert(g.as_str().to_string(), frozen.clone());
                    } else {
                        // Safety invariant: a disabled group must never fall through
                        // into `live_mask` and leak live post-disable counter growth.
                        out.insert(
                            g.as_str().to_string(),
                            serde_json::json!({ "measured": false }),
                        );
                    }
                    continue;
                }
                live_mask |= g.bit();
            }
        }
        if live_mask != 0 {
            for (k, v) in self.collect_diagnostics_profiling_live(live_mask).await {
                out.insert(k, v);
            }
        }
        out
    }

    /// Collects live Category 4 profiling sections for `groups_mask`, applying
    /// per-group monotonic baselines so every group honors its measurement window.
    async fn collect_diagnostics_profiling_live(
        &self,
        groups_mask: u64,
    ) -> serde_json::Map<String, serde_json::Value> {
        self.collect_diagnostics_profiling_capture(groups_mask)
            .await
            .map
    }

    /// Single-pass profiling collector returning both the rendered JSON map and
    /// the exact monotonic deltas computed from the same counter reads.
    async fn collect_diagnostics_profiling_capture(&self, groups_mask: u64) -> ProfilingCapture {
        use i2p_metrics::DiagGroup;

        let mut captured = ProfilingCapture::default();
        let out = &mut captured.map;
        if groups_mask == 0 {
            return captured;
        }
        let m = &i2p_metrics::METRICS;

        if (groups_mask & DiagGroup::Transit.bit()) != 0 {
            let diag_json = {
                let tm = self.tunnel_mgr.lock().await;
                #[cfg(feature = "spec-tunnels")]
                {
                    tm.as_ref()
                        .map(|t| forward_diag_snapshot_json(t.forward_queue_diagnostics()))
                }
                #[cfg(not(feature = "spec-tunnels"))]
                {
                    let _ = tm;
                    None::<serde_json::Value>
                }
            };
            let (dial_json, dispatcher_json) = {
                let ctx = self.ctx.lock().await;
                if let Some(c) = ctx.as_ref() {
                    (
                        transit_pending_snapshot_json(c.transit_pending_stats()),
                        dial_dispatcher_snapshot_json(c.dial_dispatcher_stats()),
                    )
                } else {
                    (serde_json::Value::Null, serde_json::Value::Null)
                }
            };
            out.insert(
                "transit".to_string(),
                serde_json::json!({
                    "forward_hold": crate::metrics_view::tail(m.forward_hold.snapshot()),
                    "forward_diagnostics": diag_json.unwrap_or(serde_json::Value::Null),
                    "transit_dial_queue": dial_json,
                    "dial_dispatcher": dispatcher_json,
                }),
            );
        }

        if (groups_mask & DiagGroup::DispatchLatency.bit()) != 0 {
            let data_wait = m.inbound_data_wait.snapshot();
            let control_wait = m.inbound_control_wait.snapshot();
            let client_wait = m.inbound_client_wait.snapshot();
            out.insert(
                "dispatch_latency".to_string(),
                serde_json::json!({
                    "inbound_dispatch": {
                        "data": {
                            "dropped": m.router_inbound_dropped_data.get(),
                            "wait_count": data_wait.count,
                            "wait_mean_us": data_wait.mean_us(),
                            "wait_max_us": data_wait.max_us,
                        },
                        "control": {
                            "dropped": m.router_inbound_dropped_control.get(),
                            "wait_count": control_wait.count,
                            "wait_mean_us": control_wait.mean_us(),
                            "wait_max_us": control_wait.max_us,
                        },
                        "client_local": {
                            "dropped": m.router_inbound_dropped_client.get(),
                            "wait_count": client_wait.count,
                            "wait_mean_us": client_wait.mean_us(),
                            "wait_max_us": client_wait.max_us,
                        },
                    }
                }),
            );
        }

        if (groups_mask & DiagGroup::Bandwidth.bit()) != 0 {
            let (bw_delta, out_max_msg_bytes, in_max_msg_bytes) = {
                let bw_base = self.diag_windows.lock().await.bandwidth;
                let ctx = self.ctx.lock().await;
                if let Some(c) = ctx.as_ref() {
                    let bw = c.bandwidth();
                    let cur = BandwidthBaseline {
                        out_calls: bw.outbound().calls(),
                        in_calls: bw.inbound().calls(),
                    };
                    (
                        cur.delta_from(bw_base),
                        bw.outbound().max_seen_bytes(),
                        bw.inbound().max_seen_bytes(),
                    )
                } else {
                    (BandwidthBaseline::default(), 0, 0)
                }
            };
            captured.bandwidth_delta = Some(bw_delta);
            out.insert(
                "bandwidth".to_string(),
                serde_json::json!({
                    "window_scope": "delta",
                    "limiter_wait": crate::metrics_view::stage(m.limiter_wait.snapshot()),
                    "limiter_wait_in": crate::metrics_view::stage(m.limiter_wait_in.snapshot()),
                    "limiter_wait_out": crate::metrics_view::stage(m.limiter_wait_out.snapshot()),
                    "limiter_wait_out_build": crate::metrics_view::tail(m.limiter_wait_out_build.snapshot()),
                    "limiter_wait_out_local": crate::metrics_view::tail(m.limiter_wait_out_local.snapshot()),
                    "limiter_wait_out_transit": crate::metrics_view::tail(m.limiter_wait_out_transit.snapshot()),
                    "limiter_refunds": m.limiter_refunds.get(),
                    "limiter_refunded_bytes": m.limiter_refunded_bytes.get(),
                    "limiter_reserve_revised": m.limiter_reserve_revised.get(),
                    "out_calls": bw_delta.out_calls,
                    "in_calls": bw_delta.in_calls,
                    "out_max_msg_bytes_uptime": out_max_msg_bytes,
                    "in_max_msg_bytes_uptime": in_max_msg_bytes,
                }),
            );
        }

        if (groups_mask & DiagGroup::Builds.bit()) != 0 {
            let builds_base = self.diag_windows.lock().await.builds;
            let by_length: Vec<u64> = m.tunnel_len_hist.iter().map(|c| c.get()).collect();
            let (builds_delta_opt, in_flight_cohorts) = {
                let tm = self.tunnel_mgr.lock().await.clone();
                match tm.as_ref() {
                    Some(t) => {
                        let ts = t.metrics_snapshot().await;
                        let cur = BuildsBaseline {
                            cohorts: ts.build_cohorts,
                            lifecycle: ts.build_lifecycle,
                            match_by_id: ts.build_match_by_id,
                            match_by_aead: ts.build_match_by_aead,
                            loss: ts.loss,
                        };
                        let base = builds_base.unwrap_or_default();
                        (Some(cur.delta_from(base)), Some(cur.cohorts))
                    }
                    None => (None, None),
                }
            };
            captured.builds_delta = builds_delta_opt;
            let tunnel_part = match (builds_delta_opt, in_flight_cohorts) {
                (Some(delta), Some(live_cohorts)) => {
                    let mut rows = Vec::new();
                    for (dir_idx, inbound) in [false, true].into_iter().enumerate() {
                        for (fmt_idx, long_format) in [true, false].into_iter().enumerate() {
                            let d = delta.cohorts[dir_idx][fmt_idx];
                            let cur = live_cohorts[dir_idx][fmt_idx];
                            rows.push(serde_json::json!({
                                "direction": if inbound { "in" } else { "out" },
                                "format": if long_format { "long" } else { "short" },
                                "started": d.started,
                                "accepted": d.accepted,
                                "explicit_reject": d.explicit_reject,
                                "unwind_failed": d.unwind_failed,
                                "expired": d.expired,
                                "in_flight": cur.in_flight(),
                            }));
                        }
                    }
                    let life = delta.lifecycle;
                    let loss = delta.loss;
                    serde_json::json!({
                        "window_scope": "delta",
                        "build_cohorts": rows,
                        "build_reserved": life.reserved,
                        "build_queued": life.queued,
                        "build_handed_to_transport": life.handed_to_transport,
                        "build_reply_received": life.reply_received,
                        "build_expired": life.expired,
                        "build_send_failed": life.send_failed,
                        "build_match_by_id": delta.match_by_id,
                        "build_match_by_aead": delta.match_by_aead,
                        "pin_reuse": loss.out_pin_reuse,
                        "pin_reselect": loss.out_pin_reselect,
                        "out_expired": loss.out_expired,
                        "out_test_failed": loss.out_test_failed,
                        "out_suspect": loss.out_send_suspect,
                        "in_expired": loss.in_expired,
                        "in_dead": loss.in_dead,
                        "in_test_failed": loss.in_test_failed,
                        "skip_no_reply": loss.build_skipped_no_reply,
                        "reply_borrowed": loss.build_reply_borrowed,
                        "builds_wrapped": loss.builds_wrapped,
                        "builds_no_wrapper": loss.builds_no_wrapper,
                        "transit_accepted": loss.transit_builds_accepted,
                        "transit_no_hop": loss.transit_builds_no_hop,
                        "transit_no_reply": loss.transit_builds_no_reply,
                    })
                }
                _ => serde_json::Value::Null,
            };
            out.insert(
                "builds".to_string(),
                serde_json::json!({
                    "tunnel_chains": {
                        "requested_hops": m.tunnel_len_requested.get(),
                        "actual_hops": m.tunnel_len_actual.get(),
                        "short_chains": m.tunnel_len_short.get(),
                        "by_length": by_length,
                        "strict_deferred": m.tunnel_strict_deferred.get(),
                        "reachability_short": m.tunnel_reachability_short.get(),
                    },
                    "manager": tunnel_part,
                }),
            );
        }

        if (groups_mask & DiagGroup::Transport.bit()) != 0 {
            let tr_delta = {
                let tr_base = self.diag_windows.lock().await.transport;
                let (classic_after_marker, no_hypothesis) =
                    i2p_transport_ntcp2::hybrid_marker_fallback_counts();
                let (ntcp2_dropped, ntcp2_hs_err, ntcp2_frame_err) =
                    i2p_transport_ntcp2::error_counts();
                let ssu2_unrouted = {
                    let h = self.ssu2_handle.lock().await;
                    h.as_ref().map(|s| s.inbound_unrouted() as u64).unwrap_or(0)
                };
                let cur = TransportBaseline {
                    ntcp2_classic_after_marker: classic_after_marker,
                    ntcp2_no_hypothesis: no_hypothesis,
                    ntcp2_inbound_dropped: ntcp2_dropped,
                    ntcp2_handshake_errors: ntcp2_hs_err,
                    ntcp2_framing_errors: ntcp2_frame_err,
                    ssu2_inbound_unrouted: ssu2_unrouted,
                };
                cur.delta_from(tr_base)
            };
            captured.transport_delta = Some(tr_delta);
            out.insert(
                "transport".to_string(),
                serde_json::json!({
                    "window_scope": "delta",
                    "ntcp2_classic_after_marker": tr_delta.ntcp2_classic_after_marker,
                    "ntcp2_no_hypothesis": tr_delta.ntcp2_no_hypothesis,
                    "ntcp2_inbound_dropped": tr_delta.ntcp2_inbound_dropped,
                    "ntcp2_handshake_errors": tr_delta.ntcp2_handshake_errors,
                    "ntcp2_framing_errors": tr_delta.ntcp2_framing_errors,
                    "ssu2_inbound_unrouted": tr_delta.ssu2_inbound_unrouted,
                }),
            );
        }

        if (groups_mask & DiagGroup::Streaming.bit()) != 0 {
            let tick = m.stream_tick.snapshot();
            let syn = m.stream_syn.snapshot();
            out.insert(
                "streaming".to_string(),
                serde_json::json!({
                    "stream_tick": {
                        "count": tick.count,
                        "last_us": tick.last_us,
                        "max_us": tick.max_us,
                        "total_us": tick.total_us,
                    },
                    "stream_syn": {
                        "count": syn.count,
                        "last_ms": syn.last_us / 1000,
                        "max_ms": syn.max_us / 1000,
                        "mean_ms": syn.mean_us() / 1000,
                    },
                    "stream_syn_hist": crate::metrics_view::tail(m.stream_syn_hist.snapshot()),
                    "stream_outbox_wait": crate::metrics_view::tail(m.stream_outbox_wait.snapshot()),
                    "app_rx_wait": crate::metrics_view::tail(m.app_rx_wait.snapshot()),
                    "app_rx_handle": crate::metrics_view::tail(m.app_rx_handle.snapshot()),
                    "streams_live": m.streams_live.get(),
                    "streams_closed_reaped": m.streams_closed_reaped.get(),
                    "stream_send_pending_items": m.stream_send_pending_items.get(),
                    "stream_send_pending_bytes": m.stream_send_pending_bytes.get(),
                    "stream_send_pending_oldest_ms": m.stream_send_pending_oldest_ms.get(),
                    "stream_receive_pending_items": m.stream_receive_pending_items.get(),
                    "stream_receive_pending_bytes": m.stream_receive_pending_bytes.get(),
                    "stream_receive_pending_oldest_ms": m.stream_receive_pending_oldest_ms.get(),
                }),
            );
        }

        if (groups_mask & DiagGroup::ClientProxy.bit()) != 0 {
            let stages = i2p_client::activity::global_http_request_snapshot();
            out.insert(
                "client_proxy".to_string(),
                serde_json::json!({
                    "ttfb": {
                        "resolve": crate::metrics_view::stage(m.http_resolve.snapshot()),
                        "gate": crate::metrics_view::stage(m.http_gate.snapshot()),
                        "dial": crate::metrics_view::stage(m.http_dial.snapshot()),
                        "first_byte": crate::metrics_view::stage(m.http_first_byte.snapshot()),
                        "total": crate::metrics_view::stage(m.http_ttfb_total.snapshot()),
                    },
                    "latency": {
                        "ttfb_total": crate::metrics_view::tail(m.http_ttfb_total_hist.snapshot()),
                        "ttfb_first_byte": crate::metrics_view::tail(m.http_first_byte_hist.snapshot()),
                        "body_complete": crate::metrics_view::tail(m.http_body.snapshot()),
                    },
                    "http_requests": {
                        "started": m.http_requests_started.get(),
                        "completed": m.http_requests_completed.get(),
                        "timeout": m.http_requests_timeout.get(),
                        "failed": m.http_requests_failed.get(),
                        "running": m.http_requests_active.get(),
                        "resolve_active": stages.resolve_active,
                        "resolve_oldest_ms": stages.resolve_oldest_ms,
                        "gate_waiters": stages.gate_waiters,
                        "gate_oldest_ms": stages.gate_oldest_ms,
                        "dial_active": stages.dial_active,
                        "dial_oldest_ms": stages.dial_oldest_ms,
                        "transfer_active": stages.transfer_active,
                        "transfer_oldest_ms": stages.transfer_oldest_ms,
                        "gate_rejected": stages.gate_rejected,
                    },
                    "http_framing": {
                        "answered": m.http_first_byte.snapshot().count,
                        "framed_complete": m.http_framed_complete.get(),
                    },
                    "http_keepalive": {
                        "reused": m.http_stream_reused.get(),
                        "pooled": m.http_stream_pooled.get(),
                        "stale": m.http_stream_stale.get(),
                    },
                    "i2cp_send_rejected": m.i2cp_send_rejected.get(),
                    "datagram_send_rejected": m.datagram_send_rejected.get(),
                }),
            );
        }

        if (groups_mask & DiagGroup::Netdb.bit()) != 0 {
            let netdb_base = self.diag_windows.lock().await.netdb;
            let netdb_delta = {
                let ff = self.floodfill_stats.lock().await.clone();
                let cur = NetdbBaseline {
                    netdb_refresh_req: crate::NETDB_REFRESH_REQUESTS.load(Ordering::Relaxed),
                    floodfill: ff.as_deref().map(snapshot_floodfill_array),
                };
                cur.delta_from(netdb_base)
            };
            captured.netdb_delta = Some(netdb_delta);
            let ff_json = match netdb_delta.floodfill {
                Some(d) => serde_json::json!({
                    "lookups_received": d[0],
                    "lookups_answered_ri": d[1],
                    "lookups_answered_ls": d[2],
                    "lookups_dsr_sent": d[3],
                    "lookups_replies_sent": d[4],
                    "lookups_drop_encrypted_reply": d[5],
                    "ri_stored": d[6],
                    "stores_reflooded": d[7],
                    "delivery_statuses_sent": d[8],
                    "delivery_statuses_received": d[9],
                    "ls_store_arrived": d[10],
                    "ls_store_valid": d[11],
                    "ls_store_inserted": d[12],
                    "ls_store_replaced": d[13],
                    "ls_store_unchanged": d[14],
                    "ls_store_stored": d[15],
                    "ls_store_drop_tunnel": d[16],
                    "ls_store_drop_unrequested": d[17],
                    "ri_store_drop_client_tunnel": d[18],
                    "ls_store_drop_bad_type": d[19],
                    "ls_store_drop_rejected": d[20],
                }),
                None => serde_json::Value::Null,
            };
            out.insert(
                "netdb".to_string(),
                serde_json::json!({
                    "window_scope": "delta",
                    "netdb_refresh_req": netdb_delta.netdb_refresh_req,
                    "netdb_refresh_stale_last": crate::NETDB_REFRESH_STALE_LAST.load(Ordering::Relaxed),
                    "floodfill": ff_json,
                }),
            );
        }

        if (groups_mask & DiagGroup::Crypto.bit()) != 0 {
            let ecies = m.ecies_decrypt.snapshot();
            let buckets: Vec<serde_json::Value> = m
                .ecies_by_index
                .iter()
                .map(|d| {
                    let s = d.snapshot();
                    serde_json::json!({
                        "count": s.count,
                        "last_us": s.last_us,
                        "max_us": s.max_us,
                        "total_us": s.total_us,
                    })
                })
                .collect();
            out.insert(
                "crypto".to_string(),
                serde_json::json!({
                    "ecies_decrypt": {
                        "count": ecies.count,
                        "last_us": ecies.last_us,
                        "max_us": ecies.max_us,
                        "total_us": ecies.total_us,
                        "failures": m.ecies_decrypt_failures.get(),
                    },
                    "ecies_decrypt_by_index": buckets,
                }),
            );
        }

        captured
    }

    /// This response is made of Base64 strings and `serde_json::Value` rows.
    async fn get_transit_json(&self) -> String {
        const DISPLAY_LIMIT: usize = 200;
        let top_snap = {
            let tunnel_mgr = self.tunnel_mgr.lock().await;
            match tunnel_mgr.as_ref() {
                Some(t) => t.transit_snapshot_top(DISPLAY_LIMIT).await,
                None => return serde_json::json!({"error": "tunnels not initialized"}).to_string(),
            }
        };
        let now = i2p_i2np::msg::now_ms();
        let inactive = top_snap.inactive;
        let total_reserved_bw_kbps = top_snap.total_reserved_bw_kbps;
        let total = top_snap.total_active;
        let active = top_snap.active_top;
        let rows: Vec<serde_json::Value> = active
            .into_iter()
            .map(|info| {
                let role = if info.is_gateway {
                    "Inbound Gateway"
                } else if info.is_endpoint {
                    "Outbound Endpoint"
                } else {
                    "Participant"
                };
                serde_json::json!({
                    "id": info.tunnel_id,
                    "role": role,
                    "from": info.recv_from.map(|h| base64::engine::general_purpose::STANDARD.encode(h)),
                    "next_id": info.next_tunnel_id,
                    "to": info.next_peer.map(|h| base64::engine::general_purpose::STANDARD.encode(h)),
                    "created_ms": info.created_ms,
                    "expires_ms": info.expires_ms,
                    "age_ms": now.saturating_sub(info.created_ms),
                    "messages": info.messages,
                    "bytes": info.bytes,
                    "reserved_bw_kbps": info.reserved_bw_kbps,
                    "gw_limit_kbps": info.gw_limit_kbps,
                    "gw_rate_limited": info.gw_rate_limited,
                })
            })
            .collect();
        serde_json::json!({
            "total": total,
            "shown": rows.len(),
            "inactive": inactive,
            "total_reserved_bw_kbps": total_reserved_bw_kbps,
            "now_ms": now,
            "tunnels": rows,
        })
        .to_string()
    }

    /// The current configuration, together with a type schema for the settings
    /// form.
    async fn get_config_json(&self) -> String {
        let ctx_guard = self.ctx.lock().await;
        let Some(ctx) = ctx_guard.as_ref() else {
            return serde_json::json!({"error": "Router context not initialized"}).to_string();
        };
        let cfg = ctx.config();
        let mut value = serde_json::json!({
            "config": cfg.as_ref(),
            "schema": config_schema_json(),
            "meta": config_schema_meta_json(),
        });
        // The raw secrets are never handed to a page: a GET that leaked the console
        // password (and the ELS2 PSK) would turn any local XSS or browser extension
        // into full console access. The sentinel is understood by
        // `handle_config_update`, which keeps the current value when it comes back
        // unchanged.
        if let Some(config) = value.get_mut("config").and_then(|c| c.as_object_mut()) {
            for key in ["web_console_password", "els2_psk"] {
                if let Some(field) = config.get_mut(key) {
                    if !field.as_str().unwrap_or("").is_empty() {
                        *field = serde_json::Value::String(SECRET_MASK.to_string());
                    }
                }
            }
        }
        value.to_string()
    }

    /// The address-book snapshot for the console's "Names" tab: one page of resolved
    /// names together with the subscription URLs and their last-fetch times.
    ///
    /// The book can hold tens of thousands of names, so the page is built on the
    /// server through the `offset`, `limit` and `filter` query parameters: the
    /// browser only ever receives and re-renders a bounded slice. The `count` field
    /// stays the total number of names in the book, and `total_count` is the number
    /// matching `filter`, even when that is larger than the returned page.
    async fn get_addressbook_json(&self, query: &str) -> String {
        let params = AddressbookQuery::parse(query);
        // Clone the cheap `AddressBook` handle and drop the lock before
        // acquiring `self.ctx` or doing synchronous disk reads.
        let book = {
            let book_guard = self.address_book.lock().await;
            let Some(book) = book_guard.as_ref() else {
                return serde_json::json!({"error": "address book not initialized"}).to_string();
            };
            book.clone()
        };
        let cfg_subs = self
            .ctx
            .lock()
            .await
            .as_ref()
            .map(|c| c.config().addressbook_subscriptions.clone())
            .unwrap_or_default();
        let filter_for_task = params.filter.clone();
        let offset = params.offset;
        let limit = params.limit;
        let (count, total_count, page, sub_rows) = tokio::task::spawn_blocking(move || {
            let (count, total_count, page) = book.entries_page(&filter_for_task, offset, limit);
            let sub_rows = book.subscription_status(&cfg_subs);
            (count, total_count, page, sub_rows)
        })
        .await
        .unwrap_or_default();
        let names: Vec<serde_json::Value> = page
            .into_iter()
            .map(|(name, value)| serde_json::json!({"name": name, "value": value}))
            .collect();
        let subscriptions: Vec<serde_json::Value> = sub_rows
            .into_iter()
            .map(|(url, fetched_secs)| {
                serde_json::json!({"url": url, "fetched_secs": fetched_secs})
            })
            .collect();
        serde_json::json!({
            "count": count,
            "total_count": total_count,
            "offset": params.offset,
            "limit": params.limit,
            "filter": params.filter,
            "names": names,
            "subscriptions": subscriptions,
        })
        .to_string()
    }

    /// Console address-book actions: `{"action":"add","name":..,"value":..}`
    /// inserts a name into the local `hosts.txt` in jump style, while `remove`
    /// takes one out again.
    async fn handle_addressbook_update(&self, body: &str) -> String {
        #[derive(serde::Deserialize)]
        struct Req {
            action: String,
            name: Option<String>,
            value: Option<String>,
        }
        let Ok(req) = serde_json::from_str::<Req>(body) else {
            return serde_json::json!({"ok": false, "error": "invalid JSON"}).to_string();
        };
        let book_guard = self.address_book.lock().await;
        let Some(book) = book_guard.as_ref() else {
            return serde_json::json!({"ok": false, "error": "address book not initialized"})
                .to_string();
        };
        let name = req.name.unwrap_or_default();
        match req.action.as_str() {
            "add" => {
                let value = req.value.unwrap_or_default();
                if book.insert_address(&name, &value) {
                    info!(name = %name, "address book: name added from console");
                    serde_json::json!({"ok": true}).to_string()
                } else {
                    serde_json::json!({
                        "ok": false,
                        "error": "invalid name or destination (need `name.i2p` and a base64 / xxx.b32.i2p value)"
                    })
                    .to_string()
                }
            }
            "remove" => {
                if book.remove_address(&name) {
                    info!(name = %name, "address book: name removed from console");
                    serde_json::json!({"ok": true}).to_string()
                } else {
                    serde_json::json!({"ok": false, "error": "name not found in the local hosts.txt"})
                        .to_string()
                }
            }
            "refresh" => {
                book.request_refresh();
                info!("address book: manual subscription refresh requested");
                serde_json::json!({"ok": true}).to_string()
            }
            other => serde_json::json!({"ok": false, "error": format!("unsupported action {other}")})
                .to_string(),
        }
    }

    /// Settings fields whose value is baked into a listener, a socket or an actor
    /// started at boot. `handle_config_update` reports them to the page as
    /// `restart_required`, and the settings metadata publishes the same flag
    /// (`config_schema_meta_json`), so the form and the handler cannot disagree.
    const RESTART_FIELDS: &[&str] = &[
        "data_dir",
        "ntcp2_bind_host",
        "ntcp2_bind_port",
        "ssu2_bind_host",
        "ssu2_bind_port",
        "upnp_enabled",
        "destination_enabled",
        "pq_ratchet",
        "ntcp2_pq",
        "ssu2_pq",
        "web_console_enabled",
        "web_console_bind",
        "web_console_port",
        "web_console_password",
        "http_proxy_enabled",
        "http_proxy_bind",
        "http_proxy_port",
        "http_proxy_outproxy",
        "socks_proxy_enabled",
        "socks_proxy_bind",
        "socks_proxy_port",
        "socks_proxy_outproxy",
        "proxy_host_isolation",
        "proxy_max_isolated_identities",
        "tunnels_file",
        "sam_enabled",
        "sam_bind",
        "sam_port",
        "i2cp_enabled",
        "i2cp_bind",
        "i2cp_port",
        "bob_enabled",
        "bob_bind",
        "bob_port",
        "els2_enabled",
        "els2_auth",
        "els2_psk",
        "els2_client_keys",
        "meta_ls2_enabled",
        "meta_ls2_targets",
        "addresshelper_enabled",
        "jump_servers",
    ];

    /// Applies a settings update: persists it to `config.json` and applies it live
    /// wherever that is possible, while fields baked into listeners or directories
    /// at startup are reported in `restart_required`.
    async fn handle_config_update(&self, body: &str) -> String {
        let Ok(raw_val) = serde_json::from_str::<serde_json::Value>(body) else {
            return serde_json::json!({"ok": false, "error": "invalid JSON config"}).to_string();
        };
        let Some(obj) = raw_val.as_object() else {
            return serde_json::json!({"ok": false, "error": "invalid JSON config: expected a JSON object"})
                .to_string();
        };
        if obj.is_empty() {
            return serde_json::json!({"ok": false, "error": "invalid JSON config: empty config object"})
                .to_string();
        }
        if obj.contains_key("config") {
            return serde_json::json!({
                "ok": false,
                "error": "invalid JSON config: send a flat config object, not the GET /api/config wrapper",
            })
            .to_string();
        }
        if let Ok(serde_json::Value::Object(known)) = serde_json::to_value(Config::default()) {
            let unknown: Vec<&str> = obj
                .keys()
                .filter(|k| !known.contains_key(*k))
                .map(String::as_str)
                .collect();
            if !unknown.is_empty() {
                return serde_json::json!({
                    "ok": false,
                    "error": format!("invalid JSON config: unknown field(s): {}", unknown.join(", ")),
                })
                .to_string();
            }
        }
        let Ok(mut new_cfg) = serde_json::from_value::<Config>(raw_val) else {
            return serde_json::json!({"ok": false, "error": "invalid JSON config"}).to_string();
        };
        // An `ssu2_mtu*` outside 1280..=1500 would be silently clamped to the
        // protocol bounds (or disable the family altogether), leaving the operator
        // to believe that the value took effect. It is therefore rejected before
        // anything is persisted.
        let in_range = |v: u16| (crate::mtu::SSU2_MIN_MTU..=crate::mtu::SSU2_MAX_MTU)
            .contains(&(v as usize));
        let bad_mtu = |v: Option<u16>| v.is_some_and(|m| m != 0 && !in_range(m));
        if bad_mtu(new_cfg.ssu2_mtu4) || bad_mtu(new_cfg.ssu2_mtu6) {
            return serde_json::json!({
                "ok": false,
                "error": "ssu2_mtu must be between 1280 and 1500 (or empty/0 for auto)",
            })
            .to_string();
        }
        let ctx_guard = self.ctx.lock().await;
        let Some(ctx) = ctx_guard.as_ref() else {
            return serde_json::json!({"ok": false, "error": "router not initialized"}).to_string();
        };
        let old = ctx.config();
        // The console receives masked secrets from `GET /api/config`, and an
        // unchanged sentinel means "keep the current value".
        if new_cfg.web_console_password == SECRET_MASK {
            new_cfg.web_console_password = old.web_console_password.clone();
        }
        if new_cfg.els2_psk == SECRET_MASK {
            new_cfg.els2_psk = old.els2_psk.clone();
        }
        // The external address supplied by the operator applies at once --
        // `set_external_ip_from` republishes the RouterInfo, and the transports
        // pick the new addresses up on their next handshake. No restart is needed,
        // so a mistyped address can be corrected without dropping every session.
        if old.external_ip != new_cfg.external_ip || old.external_ip6 != new_cfg.external_ip6 {
            let v4 = crate::external_ip::parse_config_v4(new_cfg.external_ip.as_deref());
            let v6 = crate::external_ip::parse_config_v6(new_cfg.external_ip6.as_deref());
            // A cleared field leaves the address unknown, while an asserted one belongs to
            // the operator and is marked `Source::Config`.
            let v4_source = if v4.is_some() {
                crate::external_ip::Source::Config
            } else {
                crate::external_ip::Source::Unknown
            };
            let v6_source = if v6.is_some() {
                crate::external_ip::Source::Config
            } else {
                crate::external_ip::Source::Unknown
            };
            ctx.set_external_ip_from(v4.map(std::net::IpAddr::V4), v4_source)
                .await;
            ctx.set_external_ip_v6_from(v6, v6_source).await;
        }
        // Everything else in `RESTART_FIELDS` is compared by its serialized value, and
        // a change there takes effect only after a restart.
        let old_json = serde_json::to_value(&*old).unwrap_or(serde_json::Value::Null);
        let new_json = serde_json::to_value(&new_cfg).unwrap_or(serde_json::Value::Null);
        let mut restart: Vec<&str> = Self::RESTART_FIELDS
            .iter()
            .copied()
            .filter(|field| old_json.get(*field) != new_json.get(*field))
            .collect();
        // The `ntcp2_version` setting matters only while hybrid PQ is on, so it is
        // compared by the value that actually reaches the handshake.
        if old.ntcp2_pq_version() != new_cfg.ntcp2_pq_version() {
            restart.push("ntcp2_version");
        }
        // Logging is the one field whose failure mode stays invisible: a rejected
        // directive list would leave the operator believing that the router had gone
        // quiet on purpose. It is therefore validated before anything is persisted.
        if old.log_filter != new_cfg.log_filter {
            if let Err(e) = crate::router_tracing::validate_filter(new_cfg.log_filter.as_deref()) {
                return serde_json::json!({"ok": false, "error": e}).to_string();
            }
        }

        if let Err(e) = ctx.update_config(new_cfg.clone()).await {
            return serde_json::json!({"ok": false, "error": format!("save failed: {e}")})
                .to_string();
        }
        drop(ctx_guard);

        // Hot-apply: the log filter. Every other field either needs a restart or is
        // pushed out to a subsystem, while this one exists to take effect *now*, as the
        // operator watches the write rate.
        if old.log_filter != new_cfg.log_filter {
            if let Err(e) =
                crate::router_tracing::apply_log_filter(new_cfg.log_filter.as_deref())
            {
                return serde_json::json!({
                    "ok": false,
                    "error": e,
                    "note": "saved to config.json, but the running router kept the previous filter",
                })
                .to_string();
            }
        }

        // Hot-apply: floodfill participation, meaning the stores and the 'f' cap, while
        // `update_config` rebuilds and republishes the RouterInfo.
        if old.is_floodfill != new_cfg.is_floodfill {
            let db_guard = self.floodfill_db.lock().await;
            if let Some(db) = db_guard.as_ref() {
                let mut fc = db.config().await;
                fc.enabled = new_cfg.is_floodfill;
                db.set_config(fc).await;
            }
        }

        // Hot-apply: the NetDB in-memory router cap (`netdb_max_routers`) and the
        // parsed hot-cache cap (`netdb_hot_cache_cap`).
        if old.netdb_max_routers != new_cfg.netdb_max_routers
            || old.netdb_hot_cache_cap != new_cfg.netdb_hot_cache_cap
        {
            let db_guard = self.netdb.lock().await;
            if let Some(netdb) = db_guard.as_ref() {
                if old.netdb_max_routers != new_cfg.netdb_max_routers {
                    netdb
                        .set_max_routers(new_cfg.netdb_max_routers.unwrap_or(25_000))
                        .await;
                }
                if old.netdb_hot_cache_cap != new_cfg.netdb_hot_cache_cap {
                    netdb.set_hot_cache_cap(new_cfg.netdb_hot_cache_cap);
                }
            }
        }

        // Hot-apply: the SSU2 engine tuning, namely the idle timeout, the token age and
        // the half-open session limit.
        if old.ssu2_idle_timeout_secs != new_cfg.ssu2_idle_timeout_secs
            || old.ssu2_token_max_age_secs != new_cfg.ssu2_token_max_age_secs
            || old.ssu2_half_open_limit != new_cfg.ssu2_half_open_limit
        {
            let g = self.ssu2_handle.lock().await;
            if let Some(h) = g.as_ref() {
                h.apply_tuning(&new_cfg);
            }
        }

        // Hot-apply: the SSU2 path MTU (`ssu2_mtu4` and `ssu2_mtu6`). The shared
        // resolution is recomputed -- the RouterInfo then advertises the same value
        // -- and pushed into the engine. Lock order: `ctx` is released before
        // `ssu2_handle` is taken.
        if old.ssu2_mtu4 != new_cfg.ssu2_mtu4 || old.ssu2_mtu6 != new_cfg.ssu2_mtu6 {
            let res = {
                let g = self.ctx.lock().await;
                g.as_ref().map(|c| c.refresh_mtu_resolution())
            };
            if let Some(res) = res {
                tracing::info!(
                    mtu4 = res.v4.effective,
                    mtu6 = res.v6.effective,
                    usable4 = res.v4.usable,
                    usable6 = res.v6.usable,
                    source4 = res.v4.source.as_str(),
                    source6 = res.v6.source.as_str(),
                    "SSU2 path MTU changed, applying without restart"
                );
                let g = self.ssu2_handle.lock().await;
                if let Some(h) = g.as_ref() {
                    h.apply_mtu(res.v4.effective, res.v6.effective);
                }
            }
        }
        // A changed bind host or `ssu2_mtu*` describes a different path, and the
        // in-band uplink consensus of the old one must not keep capping the new
        // one.
        if old.ssu2_mtu4 != new_cfg.ssu2_mtu4
            || old.ssu2_mtu6 != new_cfg.ssu2_mtu6
            || old.ssu2_bind_host != new_cfg.ssu2_bind_host
        {
            let g = self.ssu2_handle.lock().await;
            if let Some(h) = g.as_ref() {
                h.reset_uplink_consensus();
            }
        }

        // Hot-apply: the tunnel-pool geometry of the exploratory pool and of every
        // destination pool. New pools pick the settings up through
        // `TunnelPoolConfig::{exploratory,client}_from`, while existing pools are
        // updated in place (`TunnelPool::set_config`) so that the next sync builds
        // replacements with the new count, hops and variance. The session reaper
        // (`session_max`) and the dial cap (`session_dial_cap`) read the live config on
        // every cycle and need no push from here.
        if old.exploratory_tunnels != new_cfg.exploratory_tunnels
            || old.exploratory_out_hops != new_cfg.exploratory_out_hops
            || old.exploratory_in_hops != new_cfg.exploratory_in_hops
            || old.client_tunnels != new_cfg.client_tunnels
            || old.client_out_hops != new_cfg.client_out_hops
            || old.client_in_hops != new_cfg.client_in_hops
            || old.tunnel_length_variance != new_cfg.tunnel_length_variance
        {
            let pm_guard = self.pool_mgr.lock().await;
            if let Some(pm) = pm_guard.as_ref() {
                for id in pm.pool_ids().await {
                    let Some(pool) = pm.get_pool(&id).await else {
                        continue;
                    };
                    let src = if pool_kind(&id) == "exploratory" {
                        TunnelPoolConfig::exploratory_from(&new_cfg)
                    } else {
                        TunnelPoolConfig::client_from(&new_cfg)
                    };
                    let mut c = pool.config().await;
                    c.tunnel_count = src.tunnel_count;
                    c.outbound_length = src.outbound_length;
                    c.inbound_length = src.inbound_length;
                    c.outbound_length_variance = src.outbound_length_variance;
                    c.inbound_length_variance = src.inbound_length_variance;
                    pool.set_config(c).await;
                }
            }
        }

        serde_json::json!({
            "ok": true,
            "restart_required": restart,
            "note": "Saved to config.json. Fields in restart_required apply after a router restart.",
        })
        .to_string()
    }

    /// Starts a graceful shutdown: new tunnels are blocked, active tunnels are left
    /// to expire, and then the NetDB and profiles are saved before the process
    /// exits. Repeated calls remain graceful and never accidentally escalate to an
    /// immediate stop.
    async fn handle_graceful_shutdown(&self) -> String {
        {
            let ctx_guard = self.ctx.lock().await;
            if let Some(ctx) = ctx_guard.as_ref() {
                ctx.request_shutdown();
                info!("Web Console: graceful shutdown requested");
            }
        }
        {
            let daemon_guard = self.daemon.lock().await;
            if let Some(daemon) = daemon_guard.as_ref() {
                daemon.request_shutdown();
            }
        }
        serde_json::json!({
            "status": "ok",
            "mode": "graceful",
            "message": "Graceful shutdown started: new tunnels blocked, waiting for active tunnels to expire.",
        })
        .to_string()
    }

    /// Handles the shutdown request (`POST /api/shutdown`).
    ///
    /// The first call, unless it passes `{"immediate": true}`, starts a graceful
    /// shutdown; a further call to `/api/shutdown` while graceful shutdown is
    /// already active, or any call passing `{"immediate": true}`, escalates to an
    /// immediate shutdown that skips the remaining tunnel drain while still
    /// persisting the NetDB and profiles.
    async fn handle_shutdown(&self, body: &str) -> String {
        let wants_immediate = serde_json::from_str::<serde_json::Value>(body)
            .ok()
            .and_then(|v| v.get("immediate").and_then(|b| b.as_bool()))
            .unwrap_or(false);
        let already_shutting_down = {
            let daemon_guard = self.daemon.lock().await;
            daemon_guard
                .as_ref()
                .is_some_and(|d| d.is_shutdown_requested())
        };
        let immediate = wants_immediate || already_shutting_down;
        {
            let ctx_guard = self.ctx.lock().await;
            if let Some(ctx) = ctx_guard.as_ref() {
                ctx.request_shutdown();
                if immediate {
                    info!("Web Console: immediate shutdown requested");
                } else {
                    info!("Web Console: graceful shutdown requested");
                }
            }
        }
        {
            let daemon_guard = self.daemon.lock().await;
            if let Some(daemon) = daemon_guard.as_ref() {
                if immediate {
                    daemon.request_immediate_shutdown();
                } else {
                    daemon.request_shutdown();
                }
            }
        }
        if immediate {
            serde_json::json!({
                "status": "ok",
                "mode": "immediate",
                "message": "Immediate shutdown requested: saving NetDB and stopping.",
            })
            .to_string()
        } else {
            serde_json::json!({
                "status": "ok",
                "mode": "graceful",
                "message": "Graceful shutdown started: new tunnels blocked, waiting for active tunnels to expire. Click Shutdown again for immediate stop.",
            })
            .to_string()
        }
    }
}

// HTTP Helpers: small services of parsing, validation and response writing that
// every console route borrows when it needs to speak with a browser.

/// Parses the HTTP request line to obtain the method and the path.
///
/// The pool kind shown in the console is `exploratory` for the router's own
/// pool, `client` for a hosted destination pool named `dest-*`, and `other` for
/// anything else.
fn pool_kind(id: &str) -> &'static str {
    if id == "exploratory" {
        "exploratory"
    } else if id.starts_with("dest-") {
        "client"
    } else {
        "other"
    }
}

/// The sort rank of a pool kind, with the exploratory pool first and client
/// pools after it.
fn pool_rank(kind: &str) -> u8 {
    match kind {
        "exploratory" => 0,
        "client" => 1,
        _ => 2,
    }
}

fn parse_http_request_line(request: &str) -> Option<(&str, &str)> {
    let first_line = request.lines().next()?;
    let mut parts = first_line.split_whitespace();
    let method = parts.next()?;
    let path = parts.next()?;
    Some((method, path))
}

/// Decodes one query-string component, turning `%XX` escapes and a `+` into the
/// characters they stand for.
///
/// Invalid escapes are kept literally, so that a malformed filter still works
/// instead of being turned away.
fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hi = (bytes[i + 1] as char).to_digit(16);
                let lo = (bytes[i + 2] as char).to_digit(16);
                match (hi, lo) {
                    (Some(hi), Some(lo)) => {
                        out.push((hi * 16 + lo) as u8);
                        i += 3;
                    }
                    _ => {
                        out.push(b'%');
                        i += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The pagination and filter parameters of `GET /api/addressbook`.
///
/// The console never asks for more than `AB_PAGE_SIZE` rows, yet the API default
/// of 100 also protects old clients that request the endpoint without
/// parameters: before pagination existed, such a client received all 20k-45k
/// names in one breath.
struct AddressbookQuery {
    offset: usize,
    limit: usize,
    filter: String,
}

impl AddressbookQuery {
    const DEFAULT_LIMIT: usize = 100;
    const MAX_LIMIT: usize = 1000;

    fn parse(query: &str) -> Self {
        let mut out = Self {
            offset: 0,
            limit: Self::DEFAULT_LIMIT,
            filter: String::new(),
        };
        for pair in query.split('&') {
            let (key, raw) = pair.split_once('=').unwrap_or((pair, ""));
            let value = percent_decode(raw);
            match key {
                "offset" => out.offset = value.trim().parse().unwrap_or(0),
                "limit" => {
                    out.limit = value
                        .trim()
                        .parse()
                        .unwrap_or(Self::DEFAULT_LIMIT)
                        .clamp(1, Self::MAX_LIMIT)
                }
                "filter" => out.filter = value.trim().to_string(),
                _ => {}
            }
        }
        out
    }
}

/// The pagination, filter and sort parameters of `GET /api/peers`.
///
/// The page size is fixed at 50 peers, so an operator scrolling the monitor
/// never asks the router to serialize thousands of profiles at once.
struct PeersQuery {
    offset: usize,
    limit: usize,
    filter: PeerFilter,
    /// The case-insensitive substring of the short peer hash by which the list is
    /// narrowed.
    search: String,
    sort: PeerSort,
}

/// The peer-list filter of `GET /api/peers`, corresponding to the console's
/// filter buttons.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PeerFilter {
    All,
    Connected,
    Floodfill,
    Banned,
}

impl PeerFilter {
    fn parse(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "connected" => Self::Connected,
            "floodfill" => Self::Floodfill,
            "banned" => Self::Banned,
            _ => Self::All,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Connected => "connected",
            Self::Floodfill => "floodfill",
            Self::Banned => "banned",
        }
    }
}

/// The sort order of `GET /api/peers`: lowest RTT first or most recently active
/// first. In either order, connected peers lead the rest.
#[derive(Clone, Copy)]
enum PeerSort {
    Rtt,
    Activity,
}

impl PeerSort {
    fn parse(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "rtt" => Self::Rtt,
            _ => Self::Activity,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Rtt => "rtt",
            Self::Activity => "activity",
        }
    }
}

impl PeersQuery {
    /// The page size that the console uses.
    const DEFAULT_LIMIT: usize = 50;
    const MAX_LIMIT: usize = 500;

    fn parse(query: &str) -> Self {
        let mut out = Self {
            offset: 0,
            limit: Self::DEFAULT_LIMIT,
            filter: PeerFilter::All,
            search: String::new(),
            sort: PeerSort::Activity,
        };
        for pair in query.split('&') {
            let (key, raw) = pair.split_once('=').unwrap_or((pair, ""));
            let value = percent_decode(raw);
            match key {
                "offset" => out.offset = value.trim().parse().unwrap_or(0),
                "limit" => {
                    out.limit = value
                        .trim()
                        .parse()
                        .unwrap_or(Self::DEFAULT_LIMIT)
                        .clamp(1, Self::MAX_LIMIT)
                }
                "filter" => out.filter = PeerFilter::parse(&value),
                "search" => out.search = value.trim().to_ascii_lowercase(),
                "sort" => out.sort = PeerSort::parse(&value),
                _ => {}
            }
        }
        out
    }
}

/// The RTT sort key: peers without a sample sort last and not first.
fn rtt_sort_key(row: &crate::profiles::PeerRow) -> f32 {
    if row.rtt_ms > 0.0 {
        row.rtt_ms
    } else {
        f32::INFINITY
    }
}

/// The activity sort key, which is the newest traffic timestamp the profile
/// carries.
fn activity_secs(row: &crate::profiles::PeerRow) -> u64 {
    row.last_heard_secs.max(row.last_send_secs)
}

/// One `/api/peers` row. The profile keys are the peers' session identities, so
/// the short hash is the hex prefix that the router log uses for the same peer,
/// and not a NetDB RouterHash.
///
/// One family of the local SSU2 path-MTU resolution.
fn family_mtu_json(info: &crate::mtu::FamilyMtuInfo, ipv6: bool) -> serde_json::Value {
    // ML-KEM-768 needs a datagram large enough to carry the hybrid handshake.
    let pq_min = if ipv6 { 1338 } else { 1318 };
    serde_json::json!({
        "configured": info.configured,
        "detected_raw": info.detected_raw,
        "detected_after_quirk": info.detected_after_quirk,
        "effective": info.effective,
        "usable": info.usable,
        "advertised_ri": info.advertised,
        "source": info.source.as_str(),
        // The uplink MTU that the SSU2 engine proved in-band, and whether it is
        // what narrowed `effective`.
        "probed_uplink": info.probed_uplink,
        "interface_name": info.interface_name,
        "egress_ip": info.egress_ip.map(|ip| ip.to_string()),
        "quirk": info.quirk,
        "pq768_eligible": info.effective >= pq_min,
        "pq768_min": pq_min,
    })
}

/// One session MTU aggregate group, whether `all`, `v4` or `v6`.
fn session_mtu_group_json(group: &SessionMtuGroupStats) -> serde_json::Value {
    let range = |r: &i2p_transport_ssu2::transport::MtuRangeStats| {
        serde_json::json!({
            "count": r.count,
            "min": r.min,
            "avg": r.avg,
            "max": r.max,
        })
    };
    serde_json::json!({
        "sessions": group.sessions,
        "data_mtu": range(&group.data_mtu),
        "large_mtu": range(&group.large_mtu),
        "max_payload": range(&group.max_payload),
        "data_buckets": {
            "at_1280": group.data_buckets.at_1280,
            "b_1281_1407": group.data_buckets.b_1281_1407,
            "b_1408_1499": group.data_buckets.b_1408_1499,
            "at_1500": group.data_buckets.at_1500,
        },
        "peer_capped_sessions": group.peer_capped_sessions,
        "peer_mtu_min": group.peer_mtu_min,
        "probe_sessions": group.probe_sessions,
        "probe_mtu_max": group.probe_mtu_max,
    })
}

/// The SSU2 engine level of the MTU card, gathered from the engine's own view.
fn ssu2_mtu_json(snapshot: &Ssu2MtuSnapshot) -> serde_json::Value {
    serde_json::json!({
        "running": true,
        "mtu4": snapshot.engine_mtu4,
        "mtu6": snapshot.engine_mtu6,
        "max_payload4": snapshot.max_payload4,
        "max_payload6": snapshot.max_payload6,
        "confirm_mtu4": snapshot.confirm_mtu4,
        "confirm_mtu6": snapshot.confirm_mtu6,
        "confirm_ipv6_classic_cap": i2p_transport_ssu2::wire::SSU2_MIN_PACKET_SIZE,
        "df_v4": snapshot.df_v4,
        "df_v6": snapshot.df_v6,
        "min_mtu": i2p_transport_ssu2::wire::SSU2_MIN_PACKET_SIZE,
        "max_mtu": i2p_transport_ssu2::wire::SSU2_MAX_PACKET_SIZE,
        "step": i2p_transport_ssu2::wire::MTU_STEP,
        "pq768_min_v4": i2p_transport_ssu2::handshake_spec::MIN_MLKEM768_MTU_IPV4,
        "pq768_min_v6": i2p_transport_ssu2::handshake_spec::MIN_MLKEM768_MTU_IPV6,
        // The router's own uplink as the engine measured it in-band, with the
        // number of independent peer subnets behind that estimate.
        "probed_uplink4": snapshot.probed_uplink4,
        "probed_uplink6": snapshot.probed_uplink6,
        "uplink_samples4": snapshot.uplink_samples4,
        "uplink_samples6": snapshot.uplink_samples6,
        "ssu2_sessions": {
            "all": session_mtu_group_json(&snapshot.all),
            "v4": session_mtu_group_json(&snapshot.v4),
            "v6": session_mtu_group_json(&snapshot.v6),
            "counters": {
                "increases": snapshot.counters.increases,
                "decreases": snapshot.counters.decreases,
                "rto_shrinks": snapshot.counters.rto_shrinks,
                "emsgsize_shrinks": snapshot.counters.emsgsize_shrinks,
                "probes_sent": snapshot.counters.probes_sent,
                "probes_acked": snapshot.counters.probes_acked,
                "padding_stripped_resends": snapshot.counters.padding_stripped_resends,
                "refragmented_resends": snapshot.counters.refragmented_resends,
                "mtu_blocked_resends": snapshot.counters.mtu_blocked_resends,
            },
        },
        "ssu2_pmtu_cache": {
            "entries": snapshot.pmtu_cache.entries,
            "hits": snapshot.pmtu_cache.hits,
            "min_mtu": snapshot.pmtu_cache.min_mtu,
            "max_mtu": snapshot.pmtu_cache.max_mtu,
        },
    })
}

/// The Streaming level of the MTU card, drawn from the Streaming layer's own view.
/// `sampled` distinguishes a real per-destination walk (`true`) from an
/// intentionally skipped walk when Streaming diagnostics are disabled (`false`).
fn streaming_mtu_json(snapshot: Option<&crate::dest::StreamingMtuSnapshot>) -> serde_json::Value {
    let sampled = snapshot.is_some();
    let empty = crate::dest::StreamingMtuSnapshot::default();
    let s = snapshot.unwrap_or(&empty);
    serde_json::json!({
        "sampled": sampled,
        "default_mtu": i2p_streaming::STREAMING_MTU,
        "ratchets_mtu": i2p_streaming::STREAMING_MTU_RATCHETS,
        "destinations": s.destinations,
        "local_min": s.local_min,
        "local_max": s.local_max,
        "open_streams": s.open_streams,
        "established_streams": s.established_streams,
        "pending_streams": s.pending_streams,
        "terminating_streams": s.terminating_streams,
        "effective_min": s.effective_min,
        "effective_avg": s.effective_avg,
        "effective_max": s.effective_max,
        "peer_limited_streams": s.peer_limited_streams,
        "remote_min": s.remote_min,
    })
}

/// The additive `mtu` block of `/api/status`: every MTU level as it stands at the
/// moment of display, with stable keys even when a subsystem is not running.
fn mtu_status_json(
    local: &crate::mtu::MtuResolution,
    ssu2_running: bool,
    ssu2: Option<&Ssu2MtuSnapshot>,
    streaming: Option<&crate::dest::StreamingMtuSnapshot>,
) -> serde_json::Value {
    serde_json::json!({
        "resolved_at_ms": local.resolved_at_ms,
        "local": {
            "resolved_at_ms": local.resolved_at_ms,
            "ipv4": family_mtu_json(&local.v4, false),
            "ipv6": family_mtu_json(&local.v6, true),
        },
        "ssu2_engine": match ssu2 {
            Some(snapshot) => {
                let mut v = ssu2_mtu_json(snapshot);
                if let Some(obj) = v.as_object_mut() {
                    obj.insert("sampled".to_string(), serde_json::json!(true));
                }
                v
            }
            None => serde_json::json!({ "running": ssu2_running, "sampled": false }),
        },
        "streaming": streaming_mtu_json(streaming),
    })
}

/// Strictly anonymous MTU snapshot for `GET /api/diagnostics?include_state=ssu2_mtu`.
/// Omits host-identifying fields (`egress_ip`, `interface_name`) per §2.5.
fn diag_family_mtu_json(info: &crate::mtu::FamilyMtuInfo, ipv6: bool) -> serde_json::Value {
    let pq_min = if ipv6 { 1338 } else { 1318 };
    serde_json::json!({
        "configured": info.configured,
        "detected_raw": info.detected_raw,
        "detected_after_quirk": info.detected_after_quirk,
        "effective": info.effective,
        "usable": info.usable,
        "advertised_ri": info.advertised,
        "source": info.source.as_str(),
        "probed_uplink": info.probed_uplink,
        "quirk": info.quirk,
        "pq768_eligible": info.effective >= pq_min,
        "pq768_min": pq_min,
    })
}

fn diag_ssu2_mtu_json(
    local: &crate::mtu::MtuResolution,
    ssu2_running: bool,
    ssu2: Option<&Ssu2MtuSnapshot>,
) -> serde_json::Value {
    serde_json::json!({
        "resolved_at_ms": local.resolved_at_ms,
        "local": {
            "resolved_at_ms": local.resolved_at_ms,
            "ipv4": diag_family_mtu_json(&local.v4, false),
            "ipv6": diag_family_mtu_json(&local.v6, true),
        },
        "ssu2_engine": match ssu2 {
            Some(snapshot) => ssu2_mtu_json(snapshot),
            None => serde_json::json!({ "running": ssu2_running }),
        },
    })
}

fn peer_json(row: &crate::profiles::PeerRow, mtu: Option<&PeerMtuInfo>) -> serde_json::Value {
    let rtt = if row.rtt_ms.is_finite() {
        (row.rtt_ms * 10.0).round() / 10.0
    } else {
        0.0
    };
    serde_json::json!({
        "hash": row.short_hash,
        "public_key": base64::engine::general_purpose::STANDARD.encode(row.public_key),
        "connected": row.connected,
        "transport": row.transport.map(|t| t.as_str()),
        "outbound": row.outbound,
        "session_age_secs": row.session_age_secs,
        "rtt_ms": rtt,
        "bandwidth_class": if row.bandwidth_class == '\0' {
            String::new()
        } else {
            row.bandwidth_class.to_string()
        },
        "builds_accepted": row.tunnels_agreed,
        "builds_declined": row.tunnels_declined,
        "builds_non_replied": (row.tunnels_non_replied * 10.0).round() / 10.0,
        "floodfill": row.floodfill,
        "reliable": row.reliable,
        "banned": row.banned,
        "bytes_sent": row.bytes_sent,
        "bytes_received": row.bytes_received,
        "last_heard_secs": row.last_heard_secs,
        "last_send_secs": row.last_send_secs,
        "mtu": mtu.map(|m| serde_json::json!({
            "ipv6": m.ipv6,
            "data": m.data_mtu,
            "ceiling": m.large_mtu,
            "max_payload": m.max_payload,
            "peer_advertised": m.peer_mtu,
            "probe": m.probe_mtu,
        })),
    })
}

/// One `/api/destinations` row.
///
/// The `pool` field is the destination hash in the console's usual base64 form
/// -- the lease-set pool id -- and `address` is the public `.b32.i2p` name
/// derived from it. Nothing here is secret.
fn destination_json(info: &crate::dest::DestinationInfo, now: u64) -> serde_json::Value {
    let published_age_secs = info.published_secs.map(|s| now.saturating_sub(s as u64));
    // The signed TTL of the last publication; a negative value means the lease set
    // is overdue.
    let expires_in_secs = info
        .published_secs
        .map(|s| s as i64 + info.lease_lifetime_secs as i64 - now as i64);
    let mut services: Vec<&str> = Vec::new();
    if info.streaming {
        services.push("streaming");
    }
    if info.datagram {
        services.push("datagram");
    }
    if info.app_inbox {
        services.push("app");
    }
    if info.i2cp_hosted {
        services.push("i2cp");
    }
    serde_json::json!({
        "pool": base64::engine::general_purpose::STANDARD.encode(info.hash),
        "name": info.name,
        "address": info.address,
        "b33_address": info.b33_address,
        "crypto_type": info.crypto_type,
        "encryption": crate::dest::crypto_type_name(info.crypto_type),
        "leaseset_type": info.leaseset.as_str(),
        "publish_leaseset": info.publish_leaseset,
        "published": info.published_secs.is_some(),
        "published_age_secs": published_age_secs,
        "expires_in_secs": expires_in_secs,
        "lease_count": info.lease_count,
        "lifetime_secs": info.lease_lifetime_secs,
        "open_streams": info.open_streams,
        "remote_clients": info.remote_clients,
        "client_hosted": info.i2cp_hosted,
        "services": services,
    })
}

/// The connection counters that every `/api/bridges` subsystem shares.
fn connections_json(connections: i2p_client::activity::ListenerSnapshot) -> serde_json::Value {
    serde_json::json!({
        "active": connections.active,
        "total": connections.total,
        "rejected": connections.rejected,
    })
}

/// One session bridge (SAM v3, I2CP or BOB) for `GET /api/bridges`. A subsystem
/// that the router did not start keeps the same envelope with `enabled: false`, so
/// the tab has a single row shape to render.
fn session_bridge_json(view: Option<&crate::bridges::SessionBridge>) -> serde_json::Value {
    let Some(view) = view else {
        return serde_json::json!({
            "enabled": false,
            "session_count": 0,
            "sessions": [],
        });
    };
    let sessions: Vec<serde_json::Value> = view
        .sessions
        .iter()
        .map(|s| {
            serde_json::json!({
                "id": s.id,
                "style": s.style,
                "address": s.address,
                "transient": s.transient,
                "age_secs": s.age_secs,
                "idle_secs": s.idle_secs,
            })
        })
        .collect();
    serde_json::json!({
        "enabled": true,
        "endpoint": view.endpoint,
        "connections": connections_json(view.connections),
        "session_count": sessions.len(),
        "sessions": sessions,
    })
}

/// One proxy (HTTP or SOCKS5) for `GET /api/bridges`.
///
/// The `idle_streams` and `streams_opened` fields exist only for the HTTP proxy,
/// since SOCKS5 opens a stream per connection and keeps no keep-alive pool. The
/// live request stages and `gate_rejected` are HTTP-only as well, and stay flat so
/// that the bridge card reads the same names as `resources.http_requests`.
fn proxy_bridge_json(view: Option<&crate::bridges::ProxyBridge>) -> serde_json::Value {
    let Some(view) = view else {
        return serde_json::json!({ "enabled": false });
    };
    let mut value = serde_json::json!({
        "enabled": true,
        "endpoint": view.endpoint,
        "connections": connections_json(view.connections),
    });
    if let Some(idle) = view.idle_streams {
        value["idle_streams"] = serde_json::json!(idle);
    }
    if let Some(opened) = view.streams_opened {
        value["streams_opened"] = serde_json::json!(opened);
    }
    if let Some(requests) = view.requests {
        value["resolve_active"] = serde_json::json!(requests.resolve_active);
        value["resolve_oldest_ms"] = serde_json::json!(requests.resolve_oldest_ms);
        value["gate_waiters"] = serde_json::json!(requests.gate_waiters);
        value["gate_oldest_ms"] = serde_json::json!(requests.gate_oldest_ms);
        value["dial_active"] = serde_json::json!(requests.dial_active);
        value["dial_oldest_ms"] = serde_json::json!(requests.dial_oldest_ms);
        value["transfer_active"] = serde_json::json!(requests.transfer_active);
        value["transfer_oldest_ms"] = serde_json::json!(requests.transfer_oldest_ms);
        value["gate_rejected"] = serde_json::json!(requests.gate_rejected);
    }
    if let Some(outproxy) = &view.outproxy {
        value["outproxy"] = serde_json::json!(outproxy);
    }
    if let Some(iso) = &view.isolation {
        value["isolation"] = serde_json::json!({
            "enabled": iso.enabled,
            "active_identities": iso.active_identities,
            "max_identities": iso.max_identities,
            "has_warm_spare": iso.has_warm_spare,
            "total_created": iso.total_created,
            "total_evicted": iso.total_evicted,
        });
    }
    value
}

/// One `tracing` record as it is presented to `GET /api/logs` and to the
/// diagnostic bundle.
fn log_record_json(record: &crate::router_tracing::LogRecord) -> serde_json::Value {
    serde_json::json!({
        "seq": record.seq,
        "timestamp_ms": record.timestamp_ms,
        "level": record.level.as_str(),
        "target": record.target,
        "message": record.message,
    })
}

/// One named parameter of a raw query string, already percent-decoded and
/// trimmed; when a name repeats, the first occurrence wins.
fn query_param(query: &str, name: &str) -> Option<String> {
    for pair in query.split('&') {
        let (key, raw) = pair.split_once('=').unwrap_or((pair, ""));
        if key == name {
            return Some(percent_decode(raw).trim().to_string());
        }
    }
    None
}

/// The `query` parameter of `GET /api/netdb/inspect`, already percent-decoded and
/// trimmed; when it repeats, the first occurrence wins.
fn netdb_query_param(query: &str) -> Option<String> {
    query_param(query, "query")
}

/// Sorts a property or option map so that the JSON output keeps a stable order.
fn sorted_string_map(pairs: &[(String, String)]) -> serde_json::Map<String, serde_json::Value> {
    pairs
        .iter()
        .map(|(k, v)| (k.clone(), serde_json::Value::String(v.clone())))
        .collect()
}

/// One published transport address of a RouterInfo, as shown in
/// `/api/netdb/inspect`.
fn router_address_json(address: &i2p_netdb::RouterAddressInspection) -> serde_json::Value {
    serde_json::json!({
        "transport": address.transport,
        "host": address.host,
        "port": address.port,
        "cost": address.cost,
        "date_ms": address.date_ms,
        "options": sorted_string_map(&address.options),
    })
}

/// This is the RouterInfo section of `GET /api/netdb/inspect`.
fn router_inspection_json(router: &i2p_netdb::RouterInspection) -> serde_json::Value {
    serde_json::json!({
        "hash": hex::encode(router.hash),
        "public_key": hex::encode(router.public_key),
        "version": router.version,
        "caps": router.caps,
        "published_ms": router.published_ms,
        "floodfill": router.floodfill,
        "high_bandwidth": router.high_bandwidth,
        "addresses": router
            .addresses
            .iter()
            .map(router_address_json)
            .collect::<Vec<_>>(),
        "properties": sorted_string_map(&router.properties),
    })
}

/// This is the LeaseSet section of `GET /api/netdb/inspect`.
///
/// Lease end dates are absolute seconds, and the console also receives the TTL
/// (`expires_in_secs`, negative once the lease is overdue) so that it need not
/// depend on the browser clock for the "in ..." labels. The `inner` field is an
/// ELS2's decrypted inner set, rendered one level deep, since an ELS2 never
/// nests further.
fn leaseset_inspection_json(
    leaseset: &i2p_netdb::LeaseSetInspection,
    now_secs: u64,
) -> serde_json::Value {
    let ttl = |secs: u64| secs as i64 - now_secs as i64;
    let address = leaseset
        .destination
        .as_ref()
        .map(i2p_client::b32_address);
    serde_json::json!({
        "store_type": leaseset.store_type,
        "kind": leaseset.kind,
        "destination": leaseset.destination.as_ref().map(hex::encode),
        "address": address,
        "published_secs": leaseset.published_secs,
        "expires_secs": leaseset.expires_secs,
        "expires_in_secs": ttl(leaseset.expires_secs),
        "offline_keys": leaseset.offline_keys,
        "leases": leaseset
            .leases
            .iter()
            .map(|lease| {
                serde_json::json!({
                    "gateway": hex::encode(lease.gateway),
                    "tunnel_id": lease.tunnel_id,
                    "expires_secs": lease.expires_secs,
                    "expires_in_secs": ttl(lease.expires_secs),
                })
            })
            .collect::<Vec<_>>(),
        "meta_targets": leaseset
            .meta_targets
            .iter()
            .map(|target| {
                serde_json::json!({
                    "hash": hex::encode(target.hash),
                    "address": i2p_client::b32_address(&target.hash),
                    "cost": target.cost,
                    "expires_secs": target.expires_secs,
                    "expires_in_secs": ttl(target.expires_secs),
                    "revoked": target.revoked,
                })
            })
            .collect::<Vec<_>>(),
        "client_auth": leaseset.client_auth,
        "inner": leaseset
            .inner
            .as_ref()
            .map(|inner| leaseset_inspection_json(inner, now_secs)),
        "inner_error": leaseset.inner_error,
        "error": leaseset.error,
    })
}

/// The type schema for the settings form, which must be kept in step with
/// `i2p_config::Config` whenever fields are added: the form renders every key
/// listed here and posts the whole config back as JSON.
/// [`config_schema_meta_json`] derives one metadata entry per key from this
/// schema, so a new field appears there automatically.
fn config_schema_json() -> serde_json::Value {
    serde_json::json!({
        "data_dir": "string",
        "log_filter": "log_level",
        "ntcp2_bind_host": "string",
        "ntcp2_bind_port": "u16",
        "ssu2_bind_host": "string",
        "ssu2_bind_port": "u16",
        "ssu2_idle_timeout_secs": "opt_u64",
        "ssu2_half_open_limit": "opt_usize",
        "ssu2_token_max_age_secs": "opt_u64",
        "ssu2_mtu4": "opt_u16",
        "ssu2_mtu6": "opt_u16",
        "max_transit_tunnels": "u32",
        "session_max": "opt_usize",
        "session_dial_cap": "opt_usize",
        "exploratory_tunnels": "opt_u32",
        "exploratory_out_hops": "opt_u32",
        "exploratory_in_hops": "opt_u32",
        "client_tunnels": "opt_u32",
        "client_out_hops": "opt_u32",
        "client_in_hops": "opt_u32",
        "tunnel_length_variance": "opt_u32",
        "bandwidth_in_kbps": "u32",
        "bandwidth_out_kbps": "u32",
        "bandwidth_in_burst_kbps": "u32",
        "bandwidth_out_burst_kbps": "u32",
        "bandwidth_class": "opt_string",
        "upnp_enabled": "bool",
        "advertise_direct": "bool",
        "external_ip": "opt_string",
        "external_ip6": "opt_string",
        "is_floodfill": "bool",
        "destination_enabled": "bool",
        "pq_ratchet": "bool",
        "ntcp2_pq": "bool",
        "ntcp2_version": "u8",
        "ssu2_pq": "bool",
        "addressbook_enabled": "bool",
        "addressbook_update_hours": "u32",
        "addressbook_subscriptions": "string",
        "addresshelper_enabled": "opt_bool",
        "jump_servers": "opt_string",
        "web_console_enabled": "bool",
        "web_console_bind": "string",
        "web_console_port": "u16",
        "web_console_password": "string",
        "web_console_tls_cert": "opt_string",
        "web_console_tls_key": "opt_string",
        "blocklist_file": "opt_string",
        "sybil_detection_enabled": "bool",
        "netdb_max_routers": "opt_usize",
        "netdb_hot_cache_cap": "opt_usize",
        "http_proxy_enabled": "bool",
        "http_proxy_bind": "string",
        "http_proxy_port": "u16",
        "http_proxy_outproxy": "opt_string",
        "socks_proxy_enabled": "bool",
        "socks_proxy_bind": "string",
        "socks_proxy_port": "u16",
        "socks_proxy_outproxy": "opt_string",
        "proxy_host_isolation": "bool",
        "proxy_max_isolated_identities": "opt_usize",
        "tunnels_file": "opt_string",
        "sam_enabled": "bool",
        "sam_bind": "string",
        "sam_port": "u16",
        "i2cp_enabled": "bool",
        "i2cp_bind": "string",
        "i2cp_port": "u16",
        "bob_enabled": "bool",
        "bob_bind": "string",
        "bob_port": "u16",
        "els2_enabled": "bool",
        "els2_auth": "string",
        "els2_psk": "string",
        "els2_client_keys": "string",
        "meta_ls2_enabled": "bool",
        "meta_ls2_targets": "string",
    })
}

/// Safe metadata for the settings form, one entry per field of
/// [`config_schema_json`]: the shipped default, the unit a number is expressed
/// in, the meaning of an empty (`null`) value and of a `0` value, and whether
/// the field needs a restart.
///
/// Only compile-time defaults are published, because `Config::default()` also
/// carries the data-directory path, the console password and the ELS2 keys, none
/// of which may reach a page. Defaults are therefore limited to fields whose
/// JSON type is numeric or boolean, and string fields receive no `default` key
/// at all. A field that ships as `null` publishes the effective value instead
/// (see [`effective_default`]), which is what the router really uses.
fn config_schema_meta_json() -> serde_json::Value {
    let cfg = Config::default();
    let shipped = serde_json::to_value(&cfg).unwrap_or(serde_json::Value::Null);
    let mut meta = serde_json::Map::new();
    let Some(schema) = config_schema_json().as_object().cloned() else {
        return serde_json::Value::Object(meta);
    };
    for (field, json_type) in &schema {
        let json_type = json_type.as_str().unwrap_or_default();
        let mut entry = serde_json::Map::new();
        let numeric = json_type != "log_level" && !json_type.ends_with("string");
        if numeric {
            // A field that is `null` in the shipped config still has a concrete effective
            // value (`None` -> `165 s`, ...), and that is the one the form should show.
            let value = effective_default(field, &cfg).or_else(|| {
                shipped
                    .get(field)
                    .filter(|value| value.is_number() || value.is_boolean())
                    .cloned()
            });
            if let Some(value) = value {
                entry.insert("default".to_string(), value);
            }
        }
        if let Some(semantics) = field_semantics(field).as_object() {
            for (key, value) in semantics {
                entry.insert(key.clone(), value.clone());
            }
        }
        entry.insert(
            "restart_required".to_string(),
            WebConsole::RESTART_FIELDS.contains(&field.as_str()).into(),
        );
        meta.insert(field.clone(), entry.into());
    }
    serde_json::Value::Object(meta)
}

/// The value that the router actually uses for a field whose `None` carries
/// meaning (`session_max`, `session_dial_cap` and the SSU2 knobs): the shipped
/// default from `i2p_config::defaults`, and not the raw `null`.
fn effective_default(field: &str, cfg: &Config) -> Option<serde_json::Value> {
    let tuning = cfg.effective_ssu2_tuning();
    Some(match field {
        "session_max" => cfg.effective_session_max().into(),
        "session_dial_cap" => cfg.effective_session_dial_cap().into(),
        "ssu2_idle_timeout_secs" => tuning.idle_timeout_secs.into(),
        "ssu2_token_max_age_secs" => tuning.token_max_age_secs.into(),
        "ssu2_half_open_limit" => tuning.half_open_limit.into(),
        _ => return None,
    })
}

/// The unit of a settings field and the meaning of `0` or of an empty value.
/// This is static text only, never a user path, URL, password or key.
fn field_semantics(field: &str) -> serde_json::Value {
    match field {
        "ssu2_idle_timeout_secs" | "ssu2_token_max_age_secs" => {
            serde_json::json!({"unit": "seconds", "empty_means": "default"})
        }
        "ssu2_half_open_limit" => {
            serde_json::json!({"unit": "sessions", "empty_means": "default"})
        }
        "session_max" => serde_json::json!({
            "unit": "sessions",
            "zero_means": "no fixed cap (natural 120s idle trim + automatic FD/RAM guard)",
            "empty_means": "default",
        }),
        "session_dial_cap" => serde_json::json!({
            "unit": "sessions",
            "zero_means": "no cap: pre-emptive dialing is unlimited",
            "empty_means": "default",
        }),
        "max_transit_tunnels" => {
            serde_json::json!({"unit": "tunnels", "zero_means": "no transit tunnels accepted"})
        }
        "exploratory_tunnels" | "client_tunnels" => {
            serde_json::json!({"unit": "tunnels per direction"})
        }
        "exploratory_out_hops"
        | "exploratory_in_hops"
        | "client_out_hops"
        | "client_in_hops"
        | "tunnel_length_variance" => serde_json::json!({"unit": "hops"}),
        "addressbook_update_hours" => serde_json::json!({"unit": "hours"}),
        "bandwidth_in_kbps"
        | "bandwidth_out_kbps"
        | "bandwidth_in_burst_kbps"
        | "bandwidth_out_burst_kbps" => {
            serde_json::json!({"unit": "KB/s", "zero_means": "unlimited"})
        }
        "ssu2_mtu4" | "ssu2_mtu6" => {
            serde_json::json!({"unit": "bytes", "zero_means": "auto", "empty_means": "auto"})
        }
        "netdb_max_routers" => serde_json::json!({
            "unit": "routers",
            "empty_means": "25000",
        }),
        "netdb_hot_cache_cap" => serde_json::json!({
            "unit": "routers",
            "zero_means": "disabled",
            "empty_means": "auto (1.25× active sessions + 256, clamped 512..8192)",
        }),
        _ => serde_json::Value::Object(serde_json::Map::new()),
    }
}

/// Checks whether the request carries valid authentication. The password is
/// compared in constant time through `constant_time_eq`, because a plain `==`
/// short-circuits on the first differing byte and leaks prefix information
/// through timing.
fn check_auth(request: &str, password: &str) -> bool {
    for line in request.lines() {
        if line.to_lowercase().starts_with("authorization:") {
            let value = line.split_once(':').map(|x| x.1).unwrap_or("").trim();
            // The supported form is `Authorization: Basic base64(username:password)`.
            if let Some(encoded) = value.strip_prefix("Basic ") {
                if let Ok(decoded) =
                    base64::engine::general_purpose::STANDARD.decode(encoded.trim())
                {
                    if let Ok(credentials) = String::from_utf8(decoded) {
                        // The decoded form is "username:password", and only the
                        // password part is checked. Everything after the **first**
                        // colon is taken as the password, so a password containing
                        // `:` can still authenticate.
                        if let Some((_user, pwd)) = credentials.split_once(':') {
                            return constant_time_eq(pwd.as_bytes(), password.as_bytes());
                        }
                    }
                }
            }
            return false;
        }
    }
    // The absence of an authorization header means that no authentication is
    // required, though execution should not reach here when a password is set.
    false
}

/// Whether the `Host` header names a loopback address -- `127.0.0.1`,
/// `localhost` or `[::1]`, each with an optional `:port`. Missing or non-loopback
/// hosts are rejected: the console binds to loopback, and a page on `evil.example`
/// that DNS-resolves to 127.0.0.1 still sends its own hostname in `Host`, which
/// must not reach the console, just as the reference behaviour keeps its own web
/// console loopback-only.
pub(crate) fn is_loopback_host(request: &str) -> bool {
    const HOST_PREFIX: &str = "host:";
    for line in request.lines() {
        if !line.to_ascii_lowercase().starts_with(HOST_PREFIX) {
            continue;
        }
        let value = line[HOST_PREFIX.len()..].trim();
        if let Some(rest) = value.strip_prefix('[') {
            // An IPv6 literal, namely `[::1]` with an optional `:port` after it.
            return match rest.split_once(']') {
                Some((addr, suffix)) => addr == "::1" && is_optional_port_suffix(suffix),
                None => false,
            };
        }
        return match value.split_once(':') {
            Some((name, _)) => {
                is_loopback_name(name) && is_optional_port_suffix(&value[name.len()..])
            }
            None => is_loopback_name(value),
        };
    }
    false
}

/// Whether this is one of the hostnames by which the console can be reached on
/// loopback.
fn is_loopback_name(name: &str) -> bool {
    name.eq_ignore_ascii_case("127.0.0.1") || name.eq_ignore_ascii_case("localhost")
}

/// Whether this is a loopback peer address, including the IPv4-mapped IPv6 form
/// that a dual-stack listener reports for `127.0.0.1`.
fn is_loopback_peer(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => v4.is_loopback(),
        std::net::IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

/// Whether `suffix` is empty or holds a well-formed `:<digits>` port.
fn is_optional_port_suffix(suffix: &str) -> bool {
    if suffix.is_empty() {
        return true;
    }
    match suffix.strip_prefix(':') {
        Some(port) => !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()),
        None => false,
    }
}

/// The sentinel that `GET /api/config` returns in place of a stored secret, so
/// the secret itself never leaves the server.
pub(crate) const SECRET_MASK: &str = "***";

/// The value of the first header named `name`, matched without regard to case,
/// when such a header is present.
pub(crate) fn header_value<'a>(request: &'a str, name: &str) -> Option<&'a str> {
    request.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        if key.trim().eq_ignore_ascii_case(name) {
            Some(value.trim())
        } else {
            None
        }
    })
}

/// Whether the request body is declared as JSON.
///
/// A cross-origin HTML form, and likewise a `fetch(..., {mode: "no-cors"})` call,
/// can send only `text/plain`, `application/x-www-form-urlencoded` or
/// `multipart/form-data`, so requiring JSON blocks drive-by CSRF without a token.
pub(crate) fn is_json_body(request: &str) -> bool {
    header_value(request, "content-type")
        .map(|v| v.to_ascii_lowercase().starts_with("application/json"))
        .unwrap_or(false)
}

/// Whether `Origin` and `Referer`, when present, point at a loopback console
/// (`http://` or `https://`) and `Sec-Fetch-Site` is not `cross-site`.
pub(crate) fn origin_is_local(request: &str) -> bool {
    if let Some(site) = header_value(request, "sec-fetch-site") {
        if site.eq_ignore_ascii_case("cross-site") {
            return false;
        }
    }
    if let Some(origin) = header_value(request, "origin") {
        if !origin_host_is_loopback(origin) {
            return false;
        }
    }
    if let Some(referer) = header_value(request, "referer") {
        if !referer_host_is_loopback(referer) {
            return false;
        }
    }
    true
}

/// The full CSRF check for state-changing requests (hardening):
/// 1. It requires `Content-Type: application/json` and a local `Origin`,
///    `Referer` or `Sec-Fetch-Site`.
/// 2. If `X-I2P-CSRF-Token` is sent, it MUST match `expected_token` in constant
///    time.
/// 3. If browser context headers (`Origin`, `Referer` or `Sec-Fetch-Site`) are
///    present, `X-I2P-CSRF-Token` is REQUIRED and must match `expected_token`.
pub(crate) fn check_csrf(request: &str, expected_token: &str) -> bool {
    if !is_json_body(request) || !origin_is_local(request) {
        return false;
    }
    let has_browser_headers = header_value(request, "origin").is_some()
        || header_value(request, "referer").is_some()
        || header_value(request, "sec-fetch-site").is_some();
    match header_value(request, "x-i2p-csrf-token") {
        Some(supplied) => constant_time_eq(supplied.as_bytes(), expected_token.as_bytes()),
        None => !has_browser_headers,
    }
}

/// Whether an `Origin` header names the loopback console itself, over `http://`
/// or `https://`.
///
/// The host is parsed exactly, as everything after the scheme up to a port or the
/// end of the value, so `http://127.0.0.1.evil.example` is not accepted merely
/// because it begins with the digits of a loopback address. `Origin` never carries
/// a path, so a `/` after the host is treated as malformed.
fn origin_host_is_loopback(origin: &str) -> bool {
    let origin = origin.trim().to_ascii_lowercase();
    let rest = match origin
        .strip_prefix("http://")
        .or_else(|| origin.strip_prefix("https://"))
    {
        Some(r) => r,
        // An `Origin: null` (from sandboxed frames or `file://`) and any other scheme
        // are never a legitimate console client.
        None => return false,
    };
    if let Some(rest) = rest.strip_prefix('[') {
        // An IPv6 literal, namely `[::1]` with an optional `:port` and nothing else
        // after it.
        return match rest.split_once(']') {
            Some((addr, suffix)) => addr == "::1" && is_optional_port_suffix(suffix),
            None => false,
        };
    }
    // The host ends at the first `:` (the port) or `/` (a malformed path).
    let host = match rest.find([':', '/']) {
        Some(end) => &rest[..end],
        None => rest,
    };
    if !is_loopback_name(host) {
        return false;
    }
    let suffix = &rest[host.len()..];
    !suffix.starts_with('/') && is_optional_port_suffix(suffix)
}

/// Whether a `Referer` URL points at a loopback console over `http://` or
/// `https://`, with an optional path or query after the host and port.
fn referer_host_is_loopback(referer: &str) -> bool {
    let referer = referer.trim().to_ascii_lowercase();
    let Some(rest) = referer
        .strip_prefix("http://")
        .or_else(|| referer.strip_prefix("https://"))
    else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let synthetic_origin = format!("http://{authority}");
    origin_host_is_loopback(&synthetic_origin)
}

/// Writes an HTTP response over either a plain or a TLS connection.
async fn write_http_response_tls<S>(
    stream: &mut S,
    path: &str,
    status: &str,
    content_type: &str,
    body: &[u8],
    is_tls: bool,
) -> Result<(), std::io::Error>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    write_http_response_with_headers_tls(stream, path, status, content_type, &[], body, is_tls)
        .await
}

/// The same reply as [`write_http_response_tls`], with extra response headers
/// added to it.
async fn write_http_response_with_headers_tls<S>(
    stream: &mut S,
    path: &str,
    status: &str,
    content_type: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
    is_tls: bool,
) -> Result<(), std::io::Error>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt;

    let headers =
        build_http_headers_tls(path, status, content_type, body.len(), extra_headers, is_tls);

    stream.write_all(headers.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await?;
    Ok(())
}

/// One Server-Sent Events frame, formatted as
/// `event: <name>\ndata: <json>\n\n`.
fn format_sse_frame(event: &str, data: &str) -> String {
    format!("event: {event}\ndata: {data}\n\n")
}

/// Writes one HTTP/1.1 chunk carrying a whole SSE frame, then flushes it.
async fn write_sse_chunk<S>(stream: &mut S, frame: &str) -> Result<(), std::io::Error>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt;

    let chunk = format!("{:x}\r\n{frame}\r\n", frame.len());
    stream.write_all(chunk.as_bytes()).await?;
    stream.flush().await
}

/// Builds the hardened HTTP response headers:
/// - strict same-origin, with no `Access-Control-Allow-Origin: *`, so that
///   cross-origin pages cannot read the embedded CSRF token from `/` or data
///   from `/api/*`;
/// - `Content-Security-Policy` with `script-src 'self'`, excluding inline
///   scripts;
/// - `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`,
///   `Referrer-Policy: no-referrer` and `Permissions-Policy`;
/// - `Cache-Control: no-store` on `/api/*` and `no-cache` on static assets;
/// - `Strict-Transport-Security` when the console is served over TLS.
#[cfg_attr(not(test), allow(dead_code))]
fn build_http_headers(
    path: &str,
    status: &str,
    content_type: &str,
    content_length: usize,
    extra_headers: &[(&str, &str)],
) -> String {
    build_http_headers_tls(path, status, content_type, content_length, extra_headers, false)
}

fn build_http_headers_tls(
    path: &str,
    status: &str,
    content_type: &str,
    content_length: usize,
    extra_headers: &[(&str, &str)],
    is_tls: bool,
) -> String {
    let cache_control = if path.starts_with("/api/") {
        "no-store"
    } else {
        "no-cache"
    };
    let mut headers = format!(
        "HTTP/1.1 {}\r\n\
         Content-Type: {}\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\n\
         Referrer-Policy: no-referrer\r\n\
         Permissions-Policy: geolocation=(), microphone=(), camera=()\r\n\
         Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'\r\n",
        status, content_type, content_length
    );
    if is_tls {
        headers.push_str("Strict-Transport-Security: max-age=31536000\r\n");
    }
    for (name, value) in extra_headers {
        headers.push_str(name);
        headers.push_str(": ");
        headers.push_str(value);
        headers.push_str("\r\n");
    }
    // Browsers open the Basic credential prompt only when challenged. A 401 without
    // `WWW-Authenticate` renders the plain "Unauthorized" body and leaves a
    // password-protected console unusable.
    if status.starts_with("401") {
        headers.push_str("WWW-Authenticate: Basic realm=\"I2P Web Console\"\r\n");
    }
    headers.push_str("Cache-Control: ");
    headers.push_str(cache_control);
    headers.push_str("\r\n\r\n");
    headers
}

// Static Assets: the front-end embedded at compile time and served from the
// bundle, which in a release build never needs the files on disk.

/// The console front-end sources (HTML, CSS, JS and favicon) live in `web/` and
/// are compiled into the binary by `rust-embed`, while debug builds read them
/// from disk, so that styles and scripts may be edited without rebuilding the
/// router.
#[derive(rust_embed::RustEmbed)]
#[folder = "web/"]
struct ConsoleAssets;

// String views of the same files, offered to the unit tests that assert on
// markup and script fragments. They exist in test builds only, since the
// production binary carries each asset once, through `ConsoleAssets`.
#[cfg(test)]
const INDEX_HTML: &str = include_str!("../../web/index.html");
#[cfg(test)]
const STYLE_CSS: &str = include_str!("../../web/style.css");
#[cfg(test)]
const SCRIPT_JS: &str = include_str!("../../web/script.js");
#[cfg(test)]
const THEME_JS: &str = include_str!("../../web/theme.js");

/// The content type for a console asset, derived from the file extension.
fn asset_content_type(name: &str) -> &'static str {
    match name.rsplit('.').next().unwrap_or_default() {
        "html" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" => "application/javascript; charset=utf-8",
        "svg" => "image/svg+xml",
        "ico" => "image/x-icon",
        "png" => "image/png",
        "json" => "application/json",
        "txt" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

/// A strong `ETag` for an asset: the first 8 bytes of its SHA-256, quoted.
/// Hashing the bytes rather than the mtime keeps the validator stable across
/// restarts and correct in debug builds, where the file is re-read from disk.
fn asset_etag(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    format!("\"{}\"", hex::encode(&Sha256::digest(bytes)[..8]))
}

/// Whether an `If-None-Match` value names `etag`; the weak prefix and a
/// comma-separated list are both understood, which is what browsers send for a
/// page holding several cached assets.
fn etag_matches(if_none_match: &str, etag: &str) -> bool {
    if_none_match.split(',').any(|candidate| {
        let candidate = candidate.trim();
        let candidate = candidate.strip_prefix("W/").unwrap_or(candidate);
        candidate == etag
    })
}

/// Serves `index.html` with the per-boot CSRF token embedded in a `<meta>` tag.
async fn serve_index_html<S>(
    stream: &mut S,
    request: &str,
    path: &str,
    csrf_token: &str,
    is_tls: bool,
) -> Result<(), std::io::Error>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    let Some(asset) = ConsoleAssets::get("index.html") else {
        return write_http_response_tls(
            stream,
            path,
            "404 Not Found",
            "text/plain; charset=utf-8",
            b"Not Found",
            is_tls,
        )
        .await;
    };
    let html = String::from_utf8_lossy(&asset.data);
    let meta = format!(
        "<meta name=\"i2p-csrf-token\" content=\"{csrf_token}\">\n</head>"
    );
    let rendered = html.replacen("</head>", &meta, 1);
    let bytes = rendered.as_bytes();
    let etag = asset_etag(bytes);
    if header_value(request, "if-none-match").is_some_and(|value| etag_matches(value, &etag)) {
        return write_http_response_with_headers_tls(
            stream,
            path,
            "304 Not Modified",
            "text/html; charset=utf-8",
            &[("ETag", etag.as_str())],
            b"",
            is_tls,
        )
        .await;
    }
    write_http_response_with_headers_tls(
        stream,
        path,
        "200 OK",
        "text/html; charset=utf-8",
        &[("ETag", etag.as_str())],
        bytes,
        is_tls,
    )
    .await
}

/// Cached strong `ETag` for an embedded static console asset. In release builds
/// `ConsoleAssets` is compiled into the binary and immutable, so each asset's
/// SHA-256 is computed at most once per process; debug builds re-read from disk
/// and recompute on each request.
fn static_asset_etag(name: &str, bytes: &[u8]) -> String {
    #[cfg(not(debug_assertions))]
    {
        use std::collections::HashMap;
        use std::sync::{Mutex as StdMutex, OnceLock};
        static CACHE: OnceLock<StdMutex<HashMap<String, String>>> = OnceLock::new();
        let cache = CACHE.get_or_init(|| StdMutex::new(HashMap::new()));
        if let Ok(g) = cache.lock() {
            if let Some(etag) = g.get(name) {
                return etag.clone();
            }
        }
        let etag = asset_etag(bytes);
        if let Ok(mut g) = cache.lock() {
            g.insert(name.to_string(), etag.clone());
        }
        etag
    }
    #[cfg(debug_assertions)]
    {
        let _ = name;
        asset_etag(bytes)
    }
}

/// Serves one console asset from the bundle compiled out of `web/`.
async fn serve_static_asset<S>(
    stream: &mut S,
    request: &str,
    path: &str,
    name: &str,
    is_tls: bool,
) -> Result<(), std::io::Error>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    let Some(asset) = ConsoleAssets::get(name) else {
        return write_http_response_tls(
            stream,
            path,
            "404 Not Found",
            "text/plain; charset=utf-8",
            b"Not Found",
            is_tls,
        )
        .await;
    };
    let etag = static_asset_etag(name, &asset.data);
    if header_value(request, "if-none-match").is_some_and(|value| etag_matches(value, &etag)) {
        return write_http_response_with_headers_tls(
            stream,
            path,
            "304 Not Modified",
            asset_content_type(name),
            &[("ETag", etag.as_str())],
            b"",
            is_tls,
        )
        .await;
    }
    write_http_response_with_headers_tls(
        stream,
        path,
        "200 OK",
        asset_content_type(name),
        &[("ETag", etag.as_str())],
        &asset.data,
        is_tls,
    )
    .await
}

#[derive(Debug, Clone, Copy, Default)]
struct BandwidthBaseline {
    out_calls: u64,
    in_calls: u64,
}

impl BandwidthBaseline {
    fn delta_from(self, other: Self) -> Self {
        Self {
            out_calls: self.out_calls.saturating_sub(other.out_calls),
            in_calls: self.in_calls.saturating_sub(other.in_calls),
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct BuildsBaseline {
    cohorts: [[i2p_metrics::BuildCohort; 2]; 2],
    lifecycle: crate::tunnel::BuildLifecycle,
    match_by_id: u64,
    match_by_aead: u64,
    loss: crate::tunnel::TunnelLossSnapshot,
}

impl BuildsBaseline {
    fn delta_from(self, other: Self) -> Self {
        let mut cohorts = [[i2p_metrics::BuildCohort::default(); 2]; 2];
        for d in 0..2 {
            for f in 0..2 {
                let a = self.cohorts[d][f];
                let b = other.cohorts[d][f];
                cohorts[d][f] = i2p_metrics::BuildCohort {
                    started: a.started.saturating_sub(b.started),
                    accepted: a.accepted.saturating_sub(b.accepted),
                    explicit_reject: a.explicit_reject.saturating_sub(b.explicit_reject),
                    unwind_failed: a.unwind_failed.saturating_sub(b.unwind_failed),
                    expired: a.expired.saturating_sub(b.expired),
                };
            }
        }
        let sub_rp = |a: crate::tunnel::ReplyPathStats, b: crate::tunnel::ReplyPathStats| {
            crate::tunnel::ReplyPathStats {
                started: a.started.saturating_sub(b.started),
                opened: a.opened.saturating_sub(b.opened),
                accepted: a.accepted.saturating_sub(b.accepted),
                expired: a.expired.saturating_sub(b.expired),
            }
        };
        let a = self.loss;
        let b = other.loss;
        Self {
            cohorts,
            lifecycle: crate::tunnel::BuildLifecycle {
                reserved: self.lifecycle.reserved.saturating_sub(other.lifecycle.reserved),
                queued: self.lifecycle.queued.saturating_sub(other.lifecycle.queued),
                handed_to_transport: self
                    .lifecycle
                    .handed_to_transport
                    .saturating_sub(other.lifecycle.handed_to_transport),
                reply_received: self
                    .lifecycle
                    .reply_received
                    .saturating_sub(other.lifecycle.reply_received),
                expired: self.lifecycle.expired.saturating_sub(other.lifecycle.expired),
                send_failed: self
                    .lifecycle
                    .send_failed
                    .saturating_sub(other.lifecycle.send_failed),
            },
            match_by_id: self.match_by_id.saturating_sub(other.match_by_id),
            match_by_aead: self.match_by_aead.saturating_sub(other.match_by_aead),
            loss: crate::tunnel::TunnelLossSnapshot {
                builds_started: a.builds_started.saturating_sub(b.builds_started),
                builds_succeeded: a.builds_succeeded.saturating_sub(b.builds_succeeded),
                builds_ok_out: a.builds_ok_out.saturating_sub(b.builds_ok_out),
                out_expired: a.out_expired.saturating_sub(b.out_expired),
                out_test_failed: a.out_test_failed.saturating_sub(b.out_test_failed),
                out_send_suspect: a.out_send_suspect.saturating_sub(b.out_send_suspect),
                in_expired: a.in_expired.saturating_sub(b.in_expired),
                in_dead: a.in_dead.saturating_sub(b.in_dead),
                in_test_failed: a.in_test_failed.saturating_sub(b.in_test_failed),
                build_skipped_no_reply: a
                    .build_skipped_no_reply
                    .saturating_sub(b.build_skipped_no_reply),
                build_reply_borrowed: a
                    .build_reply_borrowed
                    .saturating_sub(b.build_reply_borrowed),
                builds_wrapped: a.builds_wrapped.saturating_sub(b.builds_wrapped),
                builds_no_wrapper: a.builds_no_wrapper.saturating_sub(b.builds_no_wrapper),
                transit_builds_accepted: a
                    .transit_builds_accepted
                    .saturating_sub(b.transit_builds_accepted),
                transit_builds_no_hop: a
                    .transit_builds_no_hop
                    .saturating_sub(b.transit_builds_no_hop),
                transit_builds_no_reply: a
                    .transit_builds_no_reply
                    .saturating_sub(b.transit_builds_no_reply),
                out_pin_reuse: a.out_pin_reuse.saturating_sub(b.out_pin_reuse),
                out_pin_reselect: a.out_pin_reselect.saturating_sub(b.out_pin_reselect),
                short_reply_own_client: sub_rp(a.short_reply_own_client, b.short_reply_own_client),
                short_reply_borrowed_exploratory: sub_rp(
                    a.short_reply_borrowed_exploratory,
                    b.short_reply_borrowed_exploratory,
                ),
                short_reply_local_zero_hop: sub_rp(
                    a.short_reply_local_zero_hop,
                    b.short_reply_local_zero_hop,
                ),
                suspects: a.suspects,
                pending_out: a.pending_out,
                pending_in: a.pending_in,
            },
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct TransportBaseline {
    ntcp2_classic_after_marker: u64,
    ntcp2_no_hypothesis: u64,
    ntcp2_inbound_dropped: u64,
    ntcp2_handshake_errors: u64,
    ntcp2_framing_errors: u64,
    ssu2_inbound_unrouted: u64,
}

impl TransportBaseline {
    fn delta_from(self, other: Self) -> Self {
        Self {
            ntcp2_classic_after_marker: self
                .ntcp2_classic_after_marker
                .saturating_sub(other.ntcp2_classic_after_marker),
            ntcp2_no_hypothesis: self
                .ntcp2_no_hypothesis
                .saturating_sub(other.ntcp2_no_hypothesis),
            ntcp2_inbound_dropped: self
                .ntcp2_inbound_dropped
                .saturating_sub(other.ntcp2_inbound_dropped),
            ntcp2_handshake_errors: self
                .ntcp2_handshake_errors
                .saturating_sub(other.ntcp2_handshake_errors),
            ntcp2_framing_errors: self
                .ntcp2_framing_errors
                .saturating_sub(other.ntcp2_framing_errors),
            ssu2_inbound_unrouted: self
                .ssu2_inbound_unrouted
                .saturating_sub(other.ssu2_inbound_unrouted),
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct NetdbBaseline {
    netdb_refresh_req: u64,
    floodfill: Option<[u64; 21]>,
}

impl NetdbBaseline {
    fn delta_from(self, other: Self) -> Self {
        let floodfill = match (self.floodfill, other.floodfill) {
            (Some(a), Some(b)) => {
                let mut d = [0u64; 21];
                for i in 0..21 {
                    d[i] = a[i].saturating_sub(b[i]);
                }
                Some(d)
            }
            (Some(a), None) => Some(a),
            (None, _) => None,
        };
        Self {
            netdb_refresh_req: self.netdb_refresh_req.saturating_sub(other.netdb_refresh_req),
            floodfill,
        }
    }
}

/// Synchronously builds the zeroed frozen profiling map for disabled groups
/// immediately after their Phase 2 reset commit (zero `.await`, zero re-reads
/// of shared monotonic counters).
fn build_zero_profiling_map_sync(
    groups_mask: u64,
    store: &DiagWindowStore,
    transit_tm: Option<&TunnelManager>,
    transit_ctx: Option<&RouterContext>,
    bw_max_uptime: (u64, u64),
) -> serde_json::Map<String, serde_json::Value> {
    use i2p_metrics::DiagGroup;

    let mut out = serde_json::Map::new();
    let m = &i2p_metrics::METRICS;

    if (groups_mask & DiagGroup::Transit.bit()) != 0 {
        #[cfg(feature = "spec-tunnels")]
        let diag_json = transit_tm.map(|t| forward_diag_snapshot_json(t.forward_queue_diagnostics()));
        #[cfg(not(feature = "spec-tunnels"))]
        let diag_json = {
            let _ = transit_tm;
            None::<serde_json::Value>
        };
        let (dial_json, dispatcher_json) = if let Some(c) = transit_ctx {
            (
                transit_pending_snapshot_json(c.transit_pending_stats()),
                dial_dispatcher_snapshot_json(c.dial_dispatcher_stats()),
            )
        } else {
            (serde_json::Value::Null, serde_json::Value::Null)
        };
        out.insert(
            "transit".to_string(),
            serde_json::json!({
                "forward_hold": crate::metrics_view::tail(m.forward_hold.snapshot()),
                "forward_diagnostics": diag_json.unwrap_or(serde_json::Value::Null),
                "transit_dial_queue": dial_json,
                "dial_dispatcher": dispatcher_json,
            }),
        );
    }

    if (groups_mask & DiagGroup::DispatchLatency.bit()) != 0 {
        let data_wait = m.inbound_data_wait.snapshot();
        let control_wait = m.inbound_control_wait.snapshot();
        let client_wait = m.inbound_client_wait.snapshot();
        out.insert(
            "dispatch_latency".to_string(),
            serde_json::json!({
                "inbound_dispatch": {
                    "data": {
                        "dropped": m.router_inbound_dropped_data.get(),
                        "wait_count": data_wait.count,
                        "wait_mean_us": data_wait.mean_us(),
                        "wait_max_us": data_wait.max_us,
                    },
                    "control": {
                        "dropped": m.router_inbound_dropped_control.get(),
                        "wait_count": control_wait.count,
                        "wait_mean_us": control_wait.mean_us(),
                        "wait_max_us": control_wait.max_us,
                    },
                    "client_local": {
                        "dropped": m.router_inbound_dropped_client.get(),
                        "wait_count": client_wait.count,
                        "wait_mean_us": client_wait.mean_us(),
                        "wait_max_us": client_wait.max_us,
                    },
                }
            }),
        );
    }

    if (groups_mask & DiagGroup::Bandwidth.bit()) != 0 {
        out.insert(
            "bandwidth".to_string(),
            serde_json::json!({
                "window_scope": "delta",
                "limiter_wait": crate::metrics_view::stage(m.limiter_wait.snapshot()),
                "limiter_wait_in": crate::metrics_view::stage(m.limiter_wait_in.snapshot()),
                "limiter_wait_out": crate::metrics_view::stage(m.limiter_wait_out.snapshot()),
                "limiter_wait_out_build": crate::metrics_view::tail(m.limiter_wait_out_build.snapshot()),
                "limiter_wait_out_local": crate::metrics_view::tail(m.limiter_wait_out_local.snapshot()),
                "limiter_wait_out_transit": crate::metrics_view::tail(m.limiter_wait_out_transit.snapshot()),
                "limiter_refunds": m.limiter_refunds.get(),
                "limiter_refunded_bytes": m.limiter_refunded_bytes.get(),
                "limiter_reserve_revised": m.limiter_reserve_revised.get(),
                "out_calls": 0u64,
                "in_calls": 0u64,
                "out_max_msg_bytes_uptime": bw_max_uptime.0,
                "in_max_msg_bytes_uptime": bw_max_uptime.1,
            }),
        );
    }

    if (groups_mask & DiagGroup::Builds.bit()) != 0 {
        let by_length: Vec<u64> = m.tunnel_len_hist.iter().map(|c| c.get()).collect();
        let tunnel_part = match store.builds {
            Some(base) => {
                let mut rows = Vec::new();
                for (dir_idx, inbound) in [false, true].into_iter().enumerate() {
                    for (fmt_idx, long_format) in [true, false].into_iter().enumerate() {
                        rows.push(serde_json::json!({
                            "direction": if inbound { "in" } else { "out" },
                            "format": if long_format { "long" } else { "short" },
                            "started": 0u64,
                            "accepted": 0u64,
                            "explicit_reject": 0u64,
                            "unwind_failed": 0u64,
                            "expired": 0u64,
                            "in_flight": base.cohorts[dir_idx][fmt_idx].in_flight(),
                        }));
                    }
                }
                serde_json::json!({
                    "window_scope": "delta",
                    "build_cohorts": rows,
                    "build_reserved": 0u64,
                    "build_queued": 0u64,
                    "build_handed_to_transport": 0u64,
                    "build_reply_received": 0u64,
                    "build_expired": 0u64,
                    "build_send_failed": 0u64,
                    "build_match_by_id": 0u64,
                    "build_match_by_aead": 0u64,
                    "pin_reuse": 0u64,
                    "pin_reselect": 0u64,
                    "out_expired": 0u64,
                    "out_test_failed": 0u64,
                    "out_suspect": 0u64,
                    "in_expired": 0u64,
                    "in_dead": 0u64,
                    "in_test_failed": 0u64,
                    "skip_no_reply": 0u64,
                    "reply_borrowed": 0u64,
                    "builds_wrapped": 0u64,
                    "builds_no_wrapper": 0u64,
                    "transit_accepted": 0u64,
                    "transit_no_hop": 0u64,
                    "transit_no_reply": 0u64,
                })
            }
            None => serde_json::Value::Null,
        };
        out.insert(
            "builds".to_string(),
            serde_json::json!({
                "tunnel_chains": {
                    "requested_hops": m.tunnel_len_requested.get(),
                    "actual_hops": m.tunnel_len_actual.get(),
                    "short_chains": m.tunnel_len_short.get(),
                    "by_length": by_length,
                    "strict_deferred": m.tunnel_strict_deferred.get(),
                    "reachability_short": m.tunnel_reachability_short.get(),
                },
                "manager": tunnel_part,
            }),
        );
    }

    if (groups_mask & DiagGroup::Transport.bit()) != 0 {
        out.insert(
            "transport".to_string(),
            serde_json::json!({
                "window_scope": "delta",
                "ntcp2_classic_after_marker": 0u64,
                "ntcp2_no_hypothesis": 0u64,
                "ntcp2_inbound_dropped": 0u64,
                "ntcp2_handshake_errors": 0u64,
                "ntcp2_framing_errors": 0u64,
                "ssu2_inbound_unrouted": 0u64,
            }),
        );
    }

    if (groups_mask & DiagGroup::Streaming.bit()) != 0 {
        let tick = m.stream_tick.snapshot();
        let syn = m.stream_syn.snapshot();
        out.insert(
            "streaming".to_string(),
            serde_json::json!({
                "stream_tick": {
                    "count": tick.count,
                    "last_us": tick.last_us,
                    "max_us": tick.max_us,
                    "total_us": tick.total_us,
                },
                "stream_syn": {
                    "count": syn.count,
                    "last_ms": syn.last_us / 1000,
                    "max_ms": syn.max_us / 1000,
                    "mean_ms": syn.mean_us() / 1000,
                },
                "stream_syn_hist": crate::metrics_view::tail(m.stream_syn_hist.snapshot()),
                "stream_outbox_wait": crate::metrics_view::tail(m.stream_outbox_wait.snapshot()),
                "app_rx_wait": crate::metrics_view::tail(m.app_rx_wait.snapshot()),
                "app_rx_handle": crate::metrics_view::tail(m.app_rx_handle.snapshot()),
                "streams_live": m.streams_live.get(),
                "streams_closed_reaped": m.streams_closed_reaped.get(),
                "stream_send_pending_items": m.stream_send_pending_items.get(),
                "stream_send_pending_bytes": m.stream_send_pending_bytes.get(),
                "stream_send_pending_oldest_ms": m.stream_send_pending_oldest_ms.get(),
                "stream_receive_pending_items": m.stream_receive_pending_items.get(),
                "stream_receive_pending_bytes": m.stream_receive_pending_bytes.get(),
                "stream_receive_pending_oldest_ms": m.stream_receive_pending_oldest_ms.get(),
            }),
        );
    }

    if (groups_mask & DiagGroup::ClientProxy.bit()) != 0 {
        let stages = i2p_client::activity::global_http_request_snapshot();
        out.insert(
            "client_proxy".to_string(),
            serde_json::json!({
                "ttfb": {
                    "resolve": crate::metrics_view::stage(m.http_resolve.snapshot()),
                    "gate": crate::metrics_view::stage(m.http_gate.snapshot()),
                    "dial": crate::metrics_view::stage(m.http_dial.snapshot()),
                    "first_byte": crate::metrics_view::stage(m.http_first_byte.snapshot()),
                    "total": crate::metrics_view::stage(m.http_ttfb_total.snapshot()),
                },
                "latency": {
                    "ttfb_total": crate::metrics_view::tail(m.http_ttfb_total_hist.snapshot()),
                    "ttfb_first_byte": crate::metrics_view::tail(m.http_first_byte_hist.snapshot()),
                    "body_complete": crate::metrics_view::tail(m.http_body.snapshot()),
                },
                "http_requests": {
                    "started": m.http_requests_started.get(),
                    "completed": m.http_requests_completed.get(),
                    "timeout": m.http_requests_timeout.get(),
                    "failed": m.http_requests_failed.get(),
                    "running": m.http_requests_active.get(),
                    "resolve_active": stages.resolve_active,
                    "resolve_oldest_ms": stages.resolve_oldest_ms,
                    "gate_waiters": stages.gate_waiters,
                    "gate_oldest_ms": stages.gate_oldest_ms,
                    "dial_active": stages.dial_active,
                    "dial_oldest_ms": stages.dial_oldest_ms,
                    "transfer_active": stages.transfer_active,
                    "transfer_oldest_ms": stages.transfer_oldest_ms,
                    "gate_rejected": stages.gate_rejected,
                },
                "http_framing": {
                    "answered": m.http_first_byte.snapshot().count,
                    "framed_complete": m.http_framed_complete.get(),
                },
                "http_keepalive": {
                    "reused": m.http_stream_reused.get(),
                    "pooled": m.http_stream_pooled.get(),
                    "stale": m.http_stream_stale.get(),
                },
                "i2cp_send_rejected": m.i2cp_send_rejected.get(),
                "datagram_send_rejected": m.datagram_send_rejected.get(),
            }),
        );
    }

    if (groups_mask & DiagGroup::Netdb.bit()) != 0 {
        let ff_json = store.netdb.floodfill.map(|_| {
            serde_json::json!({
                "lookups_received": 0u64,
                "lookups_answered_ri": 0u64,
                "lookups_answered_ls": 0u64,
                "lookups_dsr_sent": 0u64,
                "lookups_replies_sent": 0u64,
                "lookups_drop_encrypted_reply": 0u64,
                "ri_stored": 0u64,
                "stores_reflooded": 0u64,
                "delivery_statuses_sent": 0u64,
                "delivery_statuses_received": 0u64,
                "ls_store_arrived": 0u64,
                "ls_store_valid": 0u64,
                "ls_store_inserted": 0u64,
                "ls_store_replaced": 0u64,
                "ls_store_unchanged": 0u64,
                "ls_store_stored": 0u64,
                "ls_store_drop_tunnel": 0u64,
                "ls_store_drop_unrequested": 0u64,
                "ri_store_drop_client_tunnel": 0u64,
                "ls_store_drop_bad_type": 0u64,
                "ls_store_drop_rejected": 0u64,
            })
        });
        out.insert(
            "netdb".to_string(),
            serde_json::json!({
                "window_scope": "delta",
                "netdb_refresh_req": 0u64,
                "netdb_refresh_stale_last": crate::NETDB_REFRESH_STALE_LAST.load(Ordering::Relaxed),
                "floodfill": ff_json.unwrap_or(serde_json::Value::Null),
            }),
        );
    }

    if (groups_mask & DiagGroup::Crypto.bit()) != 0 {
        let ecies = m.ecies_decrypt.snapshot();
        let buckets: Vec<serde_json::Value> = m
            .ecies_by_index
            .iter()
            .map(|d| {
                let s = d.snapshot();
                serde_json::json!({
                    "count": s.count,
                    "last_us": s.last_us,
                    "max_us": s.max_us,
                    "total_us": s.total_us,
                })
            })
            .collect();
        out.insert(
            "crypto".to_string(),
            serde_json::json!({
                "ecies_decrypt": {
                    "count": ecies.count,
                    "last_us": ecies.last_us,
                    "max_us": ecies.max_us,
                    "total_us": ecies.total_us,
                    "failures": m.ecies_decrypt_failures.get(),
                },
                "ecies_decrypt_by_index": buckets,
            }),
        );
    }

    out
}

#[derive(Debug, Default)]
struct ProfilingCapture {
    map: serde_json::Map<String, serde_json::Value>,
    bandwidth_delta: Option<BandwidthBaseline>,
    builds_delta: Option<BuildsBaseline>,
    transport_delta: Option<TransportBaseline>,
    netdb_delta: Option<NetdbBaseline>,
}

#[derive(Debug, Default)]
struct DiagWindowStore {
    bandwidth: BandwidthBaseline,
    bandwidth_closed_delta: Option<BandwidthBaseline>,
    builds: Option<BuildsBaseline>,
    builds_closed_delta: Option<BuildsBaseline>,
    transport: TransportBaseline,
    transport_closed_delta: Option<TransportBaseline>,
    netdb: NetdbBaseline,
    netdb_closed_delta: Option<NetdbBaseline>,
    frozen: [Option<serde_json::Value>; i2p_metrics::DiagGroup::COUNT],
}

fn snapshot_floodfill_array(s: &crate::hooks::FloodfillStats) -> [u64; 21] {
    [
        s.lookups_received.load(Ordering::Relaxed),
        s.lookups_answered_ri.load(Ordering::Relaxed),
        s.lookups_answered_ls.load(Ordering::Relaxed),
        s.lookups_dsr_sent.load(Ordering::Relaxed),
        s.lookups_replies_sent.load(Ordering::Relaxed),
        s.lookups_drop_encrypted_reply.load(Ordering::Relaxed),
        s.ri_stored.load(Ordering::Relaxed),
        s.stores_reflooded.load(Ordering::Relaxed),
        s.delivery_statuses_sent.load(Ordering::Relaxed),
        s.delivery_statuses_received.load(Ordering::Relaxed),
        s.ls_store_arrived.load(Ordering::Relaxed),
        s.ls_store_valid.load(Ordering::Relaxed),
        s.ls_store_inserted.load(Ordering::Relaxed),
        s.ls_store_replaced.load(Ordering::Relaxed),
        s.ls_store_unchanged.load(Ordering::Relaxed),
        s.ls_store_stored.load(Ordering::Relaxed),
        s.ls_store_drop_tunnel.load(Ordering::Relaxed),
        s.ls_store_drop_unrequested.load(Ordering::Relaxed),
        s.ri_store_drop_client_tunnel.load(Ordering::Relaxed),
        s.ls_store_drop_bad_type.load(Ordering::Relaxed),
        s.ls_store_drop_rejected.load(Ordering::Relaxed),
    ]
}

const DIAG_STATE_FORWARD_QUEUE: u32 = 1 << 0;
const DIAG_STATE_NETDB_AGE: u32 = 1 << 1;
const DIAG_STATE_NETDB_MEMORY: u32 = 1 << 2;
const DIAG_STATE_SSU2_SEND_QUEUE: u32 = 1 << 3;
const DIAG_STATE_SSU2_MTU: u32 = 1 << 4;
const DIAG_STATE_STREAMING_OUTBOX: u32 = 1 << 5;
const DIAG_STATE_STREAMING_MTU: u32 = 1 << 6;
const DIAG_STATE_PROFILING_SUMMARY: u32 = 1 << 7;
const DIAG_STATE_TUNNELS: u32 = 1 << 8;
const DIAG_STATE_DIAL_DISPATCHER: u32 = 1 << 9;
const DIAG_STATE_ALL: u32 = (1 << 10) - 1;

fn diag_state_bit(name: &str) -> Option<u32> {
    match name {
        "forward_queue" => Some(DIAG_STATE_FORWARD_QUEUE),
        "netdb_age" => Some(DIAG_STATE_NETDB_AGE),
        "netdb_memory" => Some(DIAG_STATE_NETDB_MEMORY),
        "ssu2_send_queue" => Some(DIAG_STATE_SSU2_SEND_QUEUE),
        "ssu2_mtu" => Some(DIAG_STATE_SSU2_MTU),
        "streaming_outbox" => Some(DIAG_STATE_STREAMING_OUTBOX),
        "streaming_mtu" => Some(DIAG_STATE_STREAMING_MTU),
        "profiling_summary" => Some(DIAG_STATE_PROFILING_SUMMARY),
        "tunnels" => Some(DIAG_STATE_TUNNELS),
        "dial_dispatcher" => Some(DIAG_STATE_DIAL_DISPATCHER),
        _ => None,
    }
}

#[cfg(feature = "spec-tunnels")]
fn forward_diag_snapshot_json(d: crate::tunnel::ForwardDiagSnapshot) -> serde_json::Value {
    serde_json::json!({
        "expired_at_enqueue": d.expired_at_enqueue,
        "expired_i2np_in_queue": d.expired_i2np_in_queue,
        "expired_local_hold": d.expired_local_hold,
        "expired_stage_pop": d.expired_stage_pop,
        "expired_stage_drain": d.expired_stage_drain,
        "expired_role_participant": d.expired_role_participant,
        "expired_role_gateway": d.expired_role_gateway,
        "expired_role_endpoint": d.expired_role_endpoint,
        "expired_role_build_relay": d.expired_role_build_relay,
        "refused_send_no_session_transit": d.refused_send_no_session_transit,
        "refused_send_obep_netdb_miss": d.refused_send_obep_netdb_miss,
        "refused_send_peer_unreachable": d.refused_send_peer_unreachable,
        "refused_send_dial_backoff": d.refused_send_dial_backoff,
        "refused_send_expired_before_queue": d.refused_send_expired_before_queue,
        "refused_send_dial_queue_full": d.refused_send_dial_queue_full,
        "refused_send_transport_err": d.refused_send_transport_err,
        "refused_send_timeout": d.refused_send_timeout,
    })
}

fn transit_pending_snapshot_json(tp: crate::context::TransitPendingSnapshot) -> serde_json::Value {
    serde_json::json!({
        "pending_peers": tp.pending_peers,
        "pending_messages": tp.pending_messages,
        "in_flush": tp.in_flush,
        "demand_total": tp.demand_total,
        "queued": tp.queued,
        "refused_expired": tp.refused_expired,
        "refused_per_peer_cap": tp.refused_per_peer_cap,
        "evicted_peers": tp.evicted_peers,
        "evicted_messages": tp.evicted_messages,
        "expired_on_prune": tp.expired_on_prune,
        "expired_on_sweep": tp.expired_on_sweep,
        "late_session_flushed": tp.late_session_flushed,
        "flushed_sent": tp.flushed_sent,
        "flushed_expired_before_limiter": tp.flushed_expired_before_limiter,
        "flushed_expired_in_limiter": tp.flushed_expired_in_limiter,
        "flushed_requeued": tp.flushed_requeued,
        "flushed_requeue_dropped": tp.flushed_requeue_dropped,
        "flushed_closed_dropped": tp.flushed_closed_dropped,
        "build_rollbacks": tp.build_rollbacks,
    })
}

fn dial_dispatcher_snapshot_json(dd: crate::context::DialDispatcherSnapshot) -> serde_json::Value {
    serde_json::json!({
        "active_dials": dd.active_dials,
        "demand_enqueued": dd.demand_enqueued,
        "demand_deduped": dd.demand_deduped,
        "demand_dropped_backlog": dd.demand_dropped_backlog,
        "skipped_has_session": dd.skipped_has_session,
        "skipped_in_flight": dd.skipped_in_flight,
        "skipped_unreachable": dd.skipped_unreachable,
        "skipped_soft_backoff": dd.skipped_soft_backoff,
        "skipped_already_connected": dd.skipped_already_connected,
        "skipped_no_candidate": dd.skipped_no_candidate,
        "deferred_no_slot": dd.deferred_no_slot,
        "local_waited_in_flight": dd.local_waited_in_flight,
        "dropped_expired_before_dial": dd.dropped_expired_before_dial,
        "dropped_low_slack": dd.dropped_low_slack,
        "dial_started": dd.dial_started,
        "dial_succeeded": dd.dial_succeeded,
        "dial_failed": dd.dial_failed,
        "dial_timeout": dd.dial_timeout,
        "dial_budget_cancelled": dd.dial_budget_cancelled,
        "dial_half_open_limited": dd.dial_half_open_limited,
        "half_open_hits": dd.half_open_hits,
        "dial_ok_rtt_count": dd.dial_ok_rtt_count,
        "dial_ok_rtt_mean_ms": dd.dial_ok_rtt_mean_ms,
        "mode_switches_lifo": dd.mode_switches_lifo,
        "concurrency_inc": dd.concurrency_inc,
        "concurrency_dec": dd.concurrency_dec,
        "fallback_ntcp2_to_ssu2_ok": dd.fallback_ntcp2_to_ssu2_ok,
        "fallback_ssu2_to_ntcp2_ok": dd.fallback_ssu2_to_ntcp2_ok,
        "demand_wait_count": dd.demand_wait_count,
        "demand_wait_mean_ms": dd.demand_wait_mean_ms,
        "demand_wait_max_ms": dd.demand_wait_max_ms,
        "demand_wait_local_count": dd.demand_wait_local_count,
        "demand_wait_local_mean_ms": dd.demand_wait_local_mean_ms,
        "demand_wait_local_max_ms": dd.demand_wait_local_max_ms,
        "demand_wait_transit_count": dd.demand_wait_transit_count,
        "demand_wait_transit_mean_ms": dd.demand_wait_transit_mean_ms,
        "demand_wait_transit_max_ms": dd.demand_wait_transit_max_ms,
        "dial_connect_count": dd.dial_connect_count,
        "dial_connect_mean_ms": dd.dial_connect_mean_ms,
        "dial_connect_max_ms": dd.dial_connect_max_ms,
    })
}

fn dial_dispatcher_state_json(s: crate::context::DialDispatcherStateSnapshot) -> serde_json::Value {
    serde_json::json!({
        "target_concurrency": s.target_concurrency,
        "active_dials": s.active_dials,
        "active_ssu2_dials": s.active_ssu2_dials,
        "ssu2_quota_limit": s.ssu2_quota_limit,
        "transit_queue_mode": s.transit_queue_mode,
        "pending_demand_local": s.pending_demand_local,
        "pending_demand_transit": s.pending_demand_transit,
        "pending_demand_warmup": s.pending_demand_warmup,
        "pending_demand_unique_peers": s.pending_demand_unique_peers,
        "pending_local_peers": s.pending_local_peers,
        "pending_local_messages": s.pending_local_messages,
        "pending_local_live_messages": s.pending_local_live_messages,
        "pending_transit_peers": s.pending_transit_peers,
        "pending_transit_messages": s.pending_transit_messages,
        "pending_transit_live_messages": s.pending_transit_live_messages,
        "transit_in_flush": s.transit_in_flush,
        "ssu2_outbound_half_open": s.ssu2_outbound_half_open,
        "ssu2_half_open_limit": s.ssu2_half_open_limit,
    })
}

fn parse_diag_groups_query(
    raw: Option<&str>,
    statuses: &[(i2p_metrics::DiagGroup, i2p_metrics::diag::GroupStatus)],
) -> Result<u64, String> {
    let decoded = raw.map(percent_decode);
    let spec = decoded.as_deref().map(str::trim).unwrap_or("enabled");
    if spec.is_empty() || spec == "enabled" {
        let mut mask = 0u64;
        for (g, st) in statuses {
            if st.enabled {
                mask |= g.bit();
            }
        }
        return Ok(mask);
    }
    if spec == "none" {
        return Ok(0);
    }
    if spec == "all" {
        return Ok(i2p_metrics::DiagGroup::ALL_MASK);
    }
    let mut mask = 0u64;
    for item in spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let Some(g) = i2p_metrics::DiagGroup::from_name(item) else {
            return Err(format!("unknown diagnostic group: `{item}`"));
        };
        mask |= g.bit();
    }
    Ok(mask)
}

fn parse_diag_state_query(raw: Option<&str>) -> Result<u32, String> {
    let decoded = raw.map(percent_decode);
    let spec = decoded.as_deref().map(str::trim).unwrap_or("none");
    if spec.is_empty() || spec == "none" {
        return Ok(0);
    }
    if spec == "all" {
        return Ok(DIAG_STATE_ALL);
    }
    let mut mask = 0u32;
    for item in spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let Some(bit) = diag_state_bit(item) else {
            return Err(format!("unknown diagnostic state section: `{item}`"));
        };
        mask |= bit;
    }
    Ok(mask)
}

fn parse_group_selector(val: &serde_json::Value, field: &str) -> Result<u64, String> {
    match val {
        serde_json::Value::String(s) if s == "all" => Ok(i2p_metrics::DiagGroup::ALL_MASK),
        serde_json::Value::Array(arr) => {
            let mut mask = 0u64;
            for entry in arr {
                let Some(name) = entry.as_str() else {
                    return Err(format!("`{field}` entries must be group name strings"));
                };
                let Some(g) = i2p_metrics::DiagGroup::from_name(name) else {
                    return Err(format!("unknown diagnostic group in `{field}`: `{name}`"));
                };
                mask |= g.bit();
            }
            Ok(mask)
        }
        _ => Err(format!(
            "`{field}` must be \"all\" or an array of diagnostic group names"
        )),
    }
}

#[cfg(feature = "spec-tunnels")]
fn forward_queue_snapshot_json(fq: crate::tunnel::ForwardQueueSnapshot) -> serde_json::Value {
    serde_json::json!({
        "peers": fq.peers,
        "items": fq.items,
        "bytes": fq.bytes,
        "oldest_age_ms": fq.oldest_age_ms,
        "max_items": fq.max_items,
        "max_bytes": fq.max_bytes,
        "enqueued": fq.enqueued,
        "forwarded": fq.forwarded,
        "dial_queued": fq.dial_queued,
        "refused_full": fq.refused_full,
        "refused_full_peer": fq.refused_full_peer,
        "refused_full_total": fq.refused_full_total,
        "refused_full_bytes": fq.refused_full_bytes,
        "refused_send": fq.refused_send,
        "dropped_expired": fq.dropped_expired,
        "dropped_stale": fq.dropped_stale,
        "dropped_backlogged": fq.dropped_backlogged,
        "dropped_backlogged_channel": fq.dropped_backlogged_channel,
        "dropped_backlogged_probe": fq.dropped_backlogged_probe,
        "dropped_backlogged_ntcp2_in": fq.dropped_backlogged_ntcp2_in,
        "dropped_backlogged_ntcp2_out": fq.dropped_backlogged_ntcp2_out,
        "dropped_backlogged_ssu2": fq.dropped_backlogged_ssu2,
    })
}

// Tests: the quiet rehearsal of routes, guards and helpers that closes the
// module and asks whether each promise still holds.

#[cfg(test)]
mod tests;
