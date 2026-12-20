//! A client-side HTTP proxy carried over I2P streaming: local clients present
//! `GET http://<dest>[:port]/path` or `CONNECT <dest>:<port>`, and the proxy
//! opens an outgoing I2P stream from the bound (hosted) destination towards the
//! target, then bridges raw bytes between the two sides. An absolute-URI request
//! is tried again on a fresh stream only while no response byte has arrived and
//! only for the safe methods (GET, HEAD, OPTIONS and TRACE), so that POST and its
//! kin execute at most once. The destination may be given as a full base64
//! destination, as a bare 32-byte hash address, or as a name resolved through
//! the lookup callback.

use std::sync::Arc;
use std::sync::Mutex as StdMutex;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use anyhow::Result;
use i2p_core::identity::IdentityEx;
use crate::destination::DestinationContext;
use i2p_streaming::stream::{Stream, StreamingDestination};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tracing::{debug, error, info, warn};

use crate::{LookupCb, ResolvedDest};
use crate::activity::{
    ListenerActivity, ListenerSnapshot, RequestActivity, RequestStage,
};
use crate::pump::{PumpBuffers, StreamLease};

/// The largest request head, its request line and all of its headers together,
/// that the proxy will accept.
const MAX_HEAD: usize = 16 * 1024;

/// The longest single line of a request head, its terminator not counted.
const MAX_HEAD_LINE: usize = 8192;

/// The time a local client is allowed for sending the whole request head, so that a
/// peer which connects and then stalls cannot hold its task and file descriptor
/// forever; the browser socket receives this same fifteen-second bound before
/// parsing begins, as the reference behaviour sets it.
const HEAD_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// The upper bound on writing an error response to a local client that has stopped
/// reading, since a stalled browser must not pin the handler forever.
const ERROR_RESPONSE_WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// The safety bound for auxiliary lock waits on the request path, covering
/// `DestinationContext` and the streaming endpoint.
const AUX_LOCK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// The time the client-facing side may stay silent before the proxy gives up on
/// the connection: four hours, the reference behaviour's browser-socket read
/// timeout set once the head has been parsed, as a failsafe after the headers and
/// throughout `CONNECT` tunnels. The reference then leaves the I2P side
/// unbounded, which is why it hangs on a stall in the middle of a body instead of
/// ending the transfer.
const BROWSER_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(4 * 60 * 60);

/// The time a transfer may remain silent after it has started before the proxy
/// abandons it. A destination whose path dies in the middle of a body can simply
/// stop sending, without a FIN or a reset -- measured against
/// `stormycloud.i2p/guides/` as a burst of 80 KB at 27-40 KB/s followed by 75 s
/// of complete silence, with `num_duplicate_packets` and `num_resent_packets`
/// both 0 -- and the streaming layer keeps no idle timer of its own, just as the
/// reference behaviour does not reap idle established streams. Without this bound
/// the client socket would hang until the browser itself timed out.
const BODY_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// The number of concurrent proxy connections served before new accepts are
/// dropped.
const MAX_CONCURRENT_CONNECTIONS: usize = 256;

/// The time a `CONNECT` tunnel may remain silent before the proxy gives up on it.
/// The reference bounds only the browser socket, by way of
/// [`BROWSER_READ_TIMEOUT`], and leaves the I2P side untimed, so four silent
/// tunnels could hold every stream slot of their destination until the browser
/// itself timed out, while each new request for that host waited out
/// `GATE_MAX_WAIT`. Five minutes of complete silence lie far beyond any live
/// tunnel's idle period, and they free the slot when a path dies without a FIN.
const CONNECT_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);

/// The number of attempts spent forwarding an absolute-URI request.
///
/// The reference clients open one connection per request, trusting the browser to
/// retry on reload, while remote sites count connections per source destination
/// and reject the excess: per-peer minute, hour and day throttles answer with a
/// `SYN` followed by `CLOSE`, or with `RST` followed by `SYNCHRONIZE`, the very
/// packets `stats.i2p` returned after an earlier build's retry storm, even as the
/// reference proxy fetched the same page in 3 s during the same minute. The
/// budget therefore stays at one attempt plus a single browser-style retry after
/// a clear failure.
const MAX_ATTEMPTS: u8 = 2;

/// The longest wait for the first response byte of an absolute-URI request.
/// The streaming layer ends a connect whose `SYN` stays unacknowledged after four
/// start-up RTO intervals, twelve seconds at the current three-second
/// `INITIAL_SYN_RTO`, and the router then rotates the lease, so this backstop sits
/// above that window and leaves the attempt lifecycle to the stream's own
/// decisions. It also covers the server's time to think, which the reference
/// tunnel does not bound at all: the reference limits only the connect, to 60 s by
/// way of `DEFAULT_CONNECT_TIMEOUT`, and then reads the reply with no deadline
/// (`DEFAULT_READ_TIMEOUT = -1`).
const FIRST_RESPONSE_TIMEOUT_SECS: u64 = 120;

/// The total wall-clock budget of the retry loop for safe methods. Remote sites
/// may need one to three minutes before their first response, since the lease-set
/// lookup alone runs for tens of seconds (`LS_REQUEST_MAX_AGE_MS`), and an attempt
/// made before the set is known dies within seconds in the streaming layer with
/// "lease set unknown; lookup sent to N floodfills". The earlier three-attempt
/// budget expired after roughly 30 s and closed the client connection without any
/// HTTP response ("connection closed unexpectedly"), a boundary that `stats.i2p`
/// and `i2p-projekt` never got past in live runs 48 and 49.
const RETRY_BUDGET_SECS: u64 = 300;

/// The number of attempts and the total budget for an absolute-URI request,
/// chosen by method.
///
/// An automatic retry is safe only for methods without side effects, the RFC 9110
/// safe methods, and only for a request that carried no body: the first attempt
/// reads the body from the browser socket once, so a repeated request would reach
/// the origin without it. A request that is not safe, or that carried a body,
/// receives exactly one attempt, and that single attempt still needs a real budget,
/// since a zero total budget once made the first-byte timeout zero as well, so the
/// loop answered `504` before it had created even one stream.
fn absolute_uri_budget(method: &str, repeatable: bool) -> (u8, std::time::Duration) {
    let safe = is_safe_method(method);
    let secs = if safe {
        RETRY_BUDGET_SECS
    } else {
        FIRST_RESPONSE_TIMEOUT_SECS
    };
    let attempts = if safe && repeatable { MAX_ATTEMPTS } else { 1 };
    (attempts, std::time::Duration::from_secs(secs))
}

/// The RFC 9110 safe methods, whose repetition at the origin has no side effect
/// and which alone are retried; they alone also ride a reused keep-alive stream,
/// which may prove to be dead once the request is already on it.
fn is_safe_method(method: &str) -> bool {
    matches!(method, "GET" | "HEAD" | "OPTIONS" | "TRACE")
}

/// The conclusion of the pump's inactivity check (see
/// [`crate::pump::inactivity`]): only the tests below name this type directly,
/// while the pump consumes it.
#[cfg(test)]
pub(crate) use crate::pump::{inactivity, Inactivity};

/// The streams the proxy keeps open to one destination at a time.
///
/// A browser opens a stream for every resource, so a single page load becomes 10
/// to 30 simultaneous `SYN`s towards the same eepsite. The reference streaming
/// layer throttles peers per source destination in minute, hour and day buckets,
/// thirty per minute by default, and once the limit is passed it answers
/// `HTTP/1.1 429 Denied` with the body "Denied due to excessive requests. Please
/// try again later." and `Retry-After: 900`, as measured on 2026-11-27 against
/// `stats.i2p`. Six streams at a time match the usual per-origin concurrency of a
/// browser while staying well below the per-minute buckets, and they leave
/// headroom for `Connection: close` eepsites when a download is also running.
const MAX_STREAMS_PER_DESTINATION: usize = 6;

/// The requests that may queue at once for a destination's stream slots.
///
/// Active streams together with this queue bound what one silent or hanging
/// destination can hold: the former unbounded wait could park up to 252 of the 256
/// global proxy slots behind a single host (report cause 1). Sixty-four places
/// absorb the burst of a heavy eepsite page, especially against `Connection: close`
/// origins, without inviting false `503` refusals, and they still cap any single
/// host at 25% of `MAX_CONCURRENT_CONNECTIONS`.
pub(crate) const MAX_WAITERS_PER_DESTINATION: usize = 64;

/// The cooldown applied when the origin answers `429` without a usable
/// `Retry-After` header; the reference sends 900.
const DEFAULT_RETRY_AFTER_SECS: u64 = 900;

/// The upper bound on a `Retry-After` value this router honours.
///
/// The reference asks for 900 s, so one hour leaves every legitimate value intact
/// while preventing a single header such as `Retry-After: u64::MAX` -- which once
/// overflowed the deadline arithmetic -- from parking a destination indefinitely.
const MAX_RETRY_AFTER_SECS: u64 = 3600;

/// One jump-service entry for the "host not found" page: a display name paired
/// with a URL prefix to which the searched host is appended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JumpService {
    pub name: String,
    pub url: String,
}

/// The default jump services, each pinned to a b32 address and written as a
/// `name=URL-prefix` entry.
pub const DEFAULT_JUMP_SERVERS: &str = "reg.i2p=http://shx5vqsw7usdaunyzr2qmes2fq37oumybpudrd4jjj4e4vk4uusa.b32.i2p/jump/,\
stats.i2p=http://7tbay5p4kzeekxvyvbf6v7eauazemsnnl2aoyqhg5jzpr5eke7tq.b32.i2p/cgi-bin/jump.cgi?a=,\
identiguy.i2p=http://3mzmrus2oron5fxptw7hw2puho3bnqmw2hqy7nw64dsrrjwdilva.b32.i2p/cgi-bin/query?hostname=,\
notbob.i2p=http://nytzrhrjjfsutowojvxi7hphesskpqqr65wpistz6wa7cpajhp7a.b32.i2p/cgi-bin/jump.cgi?q=";

/// Parses `name=URL-prefix` entries separated by commas or whitespace; a bare
/// URL keeps its hostname as the display name, and an invalid entry is quietly
/// skipped.
pub fn parse_jump_servers(spec: &str) -> Vec<JumpService> {
    let mut out = Vec::new();
    for item in spec.split([',', ' ', '\n', '\r', '\t']) {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        let (name, url) = match item.split_once('=') {
            Some((n, u)) => (n.trim().to_string(), u.trim().to_string()),
            None => (String::new(), item.to_string()),
        };
        if !url.starts_with("http://") && !url.starts_with("https://") {
            continue;
        }
        let name = if name.is_empty() {
            url.trim_start_matches("http://")
                .trim_start_matches("https://")
                .split('/')
                .next()
                .unwrap_or("jump")
                .to_string()
        } else {
            name
        };
        out.push(JumpService { name, url });
    }
    out
}

/// The shape of an operation on the local address book: it receives a `name` and
/// a `value` and returns a `bool`.
pub type AddressBookOp = std::sync::Arc<dyn Fn(&str, &str) -> bool + Send + Sync>;
/// The shape of a lookup in the local address book: it receives a `name` and
/// returns a `bool`.
pub type AddressBookLookup = std::sync::Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// Router-side address-book operations for the address-helper flow: inserting an
/// address, checking whether a record exists, and finding an address.
#[derive(Clone)]
pub struct AddressBookOps {
    /// Inserts or replaces the mapping from `name` to `value`, a base64 destination
    /// or an `xxx.b32.i2p` name.
    pub insert: AddressBookOp,
    /// Whether `name` already maps to exactly this jump target.
    pub record_matches: AddressBookOp,
    /// Whether `name` resolves inside the local book.
    pub known: AddressBookLookup,
}

/// The upstream transport scheme of an I2P outproxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutproxyScheme {
    /// A standard I2P HTTP outproxy, such as `exit.stormycloud.i2p:80`, which
    /// carries absolute-URI HTTP requests and `CONNECT host:port` tunnels.
    Http,
    /// An I2P SOCKS5 outproxy, written `socks5://host.i2p:1080`.
    Socks5,
}

/// One configured I2P outproxy destination: a `host:port` address together with
/// its upstream protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutproxyEndpoint {
    pub scheme: OutproxyScheme,
    pub host: String,
    pub port: u16,
}

/// Parses comma or whitespace separated outproxy entries such as
/// `exit.stormycloud.i2p`, `http://exit.stormycloud.i2p:80`, or
/// `socks5://socks.i2p:1080`.
pub fn parse_outproxies(spec: &str, default_scheme: OutproxyScheme) -> Vec<OutproxyEndpoint> {
    let mut out = Vec::new();
    for raw in spec.split([',', ' ', '\n', '\r', '\t']) {
        let item = raw.trim();
        if item.is_empty() {
            continue;
        }
        let (scheme, rest) = if let Some(r) = item.strip_prefix("socks5://") {
            (OutproxyScheme::Socks5, r)
        } else if let Some(r) = item.strip_prefix("SOCKS5://") {
            (OutproxyScheme::Socks5, r)
        } else if let Some(r) = item.strip_prefix("http://") {
            (OutproxyScheme::Http, r)
        } else if let Some(r) = item.strip_prefix("HTTP://") {
            (OutproxyScheme::Http, r)
        } else {
            (default_scheme, item)
        };
        let rest = rest.trim_end_matches('/');
        if rest.is_empty() {
            continue;
        }
        let (host, parsed_port) = split_host_port(rest);
        if host.is_empty() {
            continue;
        }
        let port = if parsed_port != 0 {
            parsed_port
        } else {
            match scheme {
                OutproxyScheme::Http => 80,
                OutproxyScheme::Socks5 => 1080,
            }
        };
        out.push(OutproxyEndpoint { scheme, host, port });
    }
    out
}

/// Sticky per-target-host outproxy selection (Proposal 166): every request for
/// the same clearnet hostname is mapped deterministically to the same outproxy.
pub fn select_outproxy<'a>(
    outproxies: &'a [OutproxyEndpoint],
    target_host: &str,
) -> Option<&'a OutproxyEndpoint> {
    if outproxies.is_empty() {
        return None;
    }
    if outproxies.len() == 1 {
        return Some(&outproxies[0]);
    }
    // The FNV-1a 64-bit digest is taken over the lowercased host, with no
    // trailing dot.
    let mut h: u64 = 0xcbf29ce484222325;
    for b in target_host.trim().trim_end_matches('.').bytes() {
        h ^= b.to_ascii_lowercase() as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    Some(&outproxies[(h as usize) % outproxies.len()])
}

/// Returns `true` when `host` names an I2P address, whether a `.i2p`,
/// `.i2p.alt` or `.b32.i2p` name, a full base64 Destination, or a bare 32-byte
/// hash.
pub fn is_i2p_host(host: &str) -> bool {
    let trimmed = host.trim().trim_end_matches('.');
    let lower = trimmed.to_ascii_lowercase();
    lower.ends_with(".i2p")
        || lower.ends_with(".i2p.alt")
        || resolve_static(trimmed).is_some()
}

/// Rejects loopback, link-local and unspecified clearnet targets before they are
/// sent to an outproxy, so that local hostnames are not leaked and the outproxy's
/// own loopback services are not probed.
pub fn is_blocked_outproxy_target(host: &str) -> bool {
    let trimmed = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    if trimmed.is_empty() {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower == "localhost" || lower.ends_with(".localhost") {
        return true;
    }
    if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => {
                v4.is_loopback() || v4.is_unspecified() || v4.is_link_local()
            }
            std::net::IpAddr::V6(v6) => {
                v6.is_loopback()
                    || v6.is_unspecified()
                    || (v6.segments()[0] & 0xffc0) == 0xfe80
                    || v6.to_ipv4_mapped().is_some_and(|v4| {
                        v4.is_loopback() || v4.is_unspecified() || v4.is_link_local()
                    })
            }
        };
    }
    false
}

/// A contextual isolation key for Proposal 166 host-aware proxying.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProxyIsolationKey {
    /// A direct I2P destination hash; each distinct I2P destination receives its
    /// own ephemeral local destination and its own 1-in/1-out tunnel pool.
    I2pDestination([u8; 32]),
    /// Clearnet traffic routed through an outproxy; such traffic shares one
    /// dedicated outproxy-only local destination, as Proposal 166 requires.
    Outproxy([u8; 32]),
}

/// An isolated client identity returned by [`ProxyIdentityProvider`].
#[derive(Clone)]
pub struct ProxyIdentity {
    pub streaming: Arc<Mutex<StreamingDestination>>,
    pub dest_ctx: Option<Arc<Mutex<DestinationContext>>>,
    pub gate: StreamGate,
    pub pool: IdleStreamPool,
}

/// An asynchronous resolver mapping a [`ProxyIsolationKey`] to its isolated
/// client identity (Proposal 166).
pub type ProxyIdentityProvider = Arc<
    dyn Fn(
            ProxyIsolationKey,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ProxyIdentity> + Send>>
        + Send
        + Sync,
>;

/// Per-connection context for jumps and outproxies.
#[derive(Clone)]
struct JumpCtx {
    addresshelper: bool,
    jump_servers: Vec<JumpService>,
    book: Option<AddressBookOps>,
    outproxies: Vec<OutproxyEndpoint>,
    identity_provider: Option<ProxyIdentityProvider>,
}

/// The settings that configure the HTTP proxy.
#[derive(Debug, Clone)]
pub struct HttpProxyConfig {
    /// Whether the proxy is enabled at all.
    pub enabled: bool,
    /// The address on which the proxy listener binds.
    pub bind_address: String,
    /// The port on which the proxy listener binds.
    pub port: u16,
    /// Whether `?i2paddresshelper=` support is enabled.
    pub addresshelper: bool,
    /// Jump-service links shown on the "host not found" page; an empty list
    /// disables the links.
    pub jump_servers: Vec<JumpService>,
    /// Optional I2P HTTP outproxies for clearnet requests, chosen stickily by
    /// target host.
    pub outproxies: Vec<OutproxyEndpoint>,
}

impl Default for HttpProxyConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            bind_address: "127.0.0.1".to_string(),
            port: 4444,
            addresshelper: true,
            jump_servers: parse_jump_servers(DEFAULT_JUMP_SERVERS),
            outproxies: Vec::new(),
        }
    }
}

/// The HTTP proxy, which bridges local HTTP requests to I2P streams.
pub struct HttpProxy {
    config: HttpProxyConfig,
    /// The streaming endpoint of the hosted destination that owns the outgoing
    /// connections, through which replies are routed back.
    streaming: Arc<Mutex<StreamingDestination>>,
    /// An optional name lookup, covering the address book and b33 resolution.
    lookup_cb: Option<LookupCb>,
    /// Optional write access to the address book, used by the address-helper jump
    /// flow.
    book: Option<AddressBookOps>,
    /// The hosted destination's context, carrying the per-destination connect
    /// backoff so a destination that has just refused a connection is not offered
    /// another (see [`DestinationContext::should_refuse_connect`], which a recent
    /// success overrides).
    dest_ctx: Option<Arc<Mutex<DestinationContext>>>,
    /// The open client connections, read by the router's console.
    listener: ListenerActivity,
    /// The idle keep-alive streams, created here and swept by `run`.
    pool: IdleStreamPool,
    /// The per-destination stream budget and `429` cooldown, shared with the SOCKS
    /// proxy when the router owns one.
    gate: StreamGate,
    /// Counts of live requests in each stage and of gate rejections.
    requests: RequestActivity,
    /// An optional Proposal 166 per-host identity multiplexer.
    identity_provider: Option<ProxyIdentityProvider>,
}

/// A point-in-time [`HttpProxyActivity`] snapshot for the console's
/// `/api/bridges`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HttpProxySnapshot {
    /// Client connections counted as active, accepted, and dropped at the limit.
    pub connections: ListenerSnapshot,
    /// The keep-alive streams parked for reuse at this moment.
    pub idle_streams: usize,
    /// The count of fresh outgoing streams opened since the proxy started.
    pub streams_opened: u64,
    /// Live requests in each HTTP stage, together with the destination queue
    /// rejections.
    pub resolve_active: usize,
    pub resolve_oldest_ms: u64,
    pub gate_waiters: usize,
    pub gate_oldest_ms: u64,
    pub dial_active: usize,
    pub dial_oldest_ms: u64,
    pub transfer_active: usize,
    pub transfer_oldest_ms: u64,
    pub gate_rejected: u64,
}

/// A clonable view of the proxy's live state; because `run()` owns the
/// listener, the router keeps this handle from construction time.
#[derive(Clone, Default)]
pub struct HttpProxyActivity {
    listener: ListenerActivity,
    pool: IdleStreamPool,
    requests: RequestActivity,
}

impl HttpProxyActivity {
    pub fn snapshot(&self) -> HttpProxySnapshot {
        let requests = self.requests.snapshot();
        HttpProxySnapshot {
            connections: self.listener.snapshot(),
            idle_streams: self.pool.idle_count(),
            streams_opened: self.pool.opened(),
            resolve_active: requests.resolve_active,
            resolve_oldest_ms: requests.resolve_oldest_ms,
            gate_waiters: requests.gate_waiters,
            gate_oldest_ms: requests.gate_oldest_ms,
            dial_active: requests.dial_active,
            dial_oldest_ms: requests.dial_oldest_ms,
            transfer_active: requests.transfer_active,
            transfer_oldest_ms: requests.transfer_oldest_ms,
            gate_rejected: requests.gate_rejected,
        }
    }
}

impl HttpProxy {
    pub fn new(
        config: HttpProxyConfig,
        streaming: Arc<Mutex<StreamingDestination>>,
        lookup_cb: Option<LookupCb>,
        book: Option<AddressBookOps>,
        dest_ctx: Option<Arc<Mutex<DestinationContext>>>,
    ) -> Self {
        Self {
            config,
            streaming,
            lookup_cb,
            book,
            dest_ctx,
            listener: ListenerActivity::default(),
            pool: IdleStreamPool::default(),
            gate: StreamGate::new(),
            requests: RequestActivity::default(),
            identity_provider: None,
        }
    }

    /// Attaches a Proposal 166 host-isolated identity multiplexer.
    pub fn set_identity_provider(&mut self, provider: ProxyIdentityProvider) {
        self.identity_provider = Some(provider);
    }

    /// Shares one [`StreamGate`] with another client proxy: both reach the same
    /// destinations from the same hosted destination, so they must queue against
    /// one stream budget and honour one `429` cooldown. This must be called before
    /// [`Self::run`].
    pub fn set_gate(&mut self, gate: StreamGate) {
        self.gate = gate;
    }

    /// The live counters and the state of the keep-alive pool.
    pub fn activity(&self) -> HttpProxyActivity {
        HttpProxyActivity {
            listener: self.listener.clone(),
            pool: self.pool.clone(),
            requests: self.requests.clone(),
        }
    }

    /// Starts the proxy listener.
    pub async fn run(&self) -> Result<()> {
        if !self.config.enabled {
            info!("HTTP proxy is disabled");
            return Ok(());
        }
        let addr = format!("{}:{}", self.config.bind_address, self.config.port);
        let listener = TcpListener::bind(&addr).await?;
        info!(addr = %addr, "HTTP proxy started");
        let streaming = self.streaming.clone();
        let lookup = self.lookup_cb.clone();
        let dest_ctx = self.dest_ctx.clone();
        let ctx = JumpCtx {
            addresshelper: self.config.addresshelper,
            jump_servers: self.config.jump_servers.clone(),
            book: self.book.clone(),
            outproxies: self.config.outproxies.clone(),
            identity_provider: self.identity_provider.clone(),
        };
        let limiter = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
        // Shared across connections: the per-destination stream budget and its `429`
        // cooldown (see `MAX_STREAMS_PER_DESTINATION`).
        let gate = self.gate.clone();
        gate.spawn_pruner();
        // Shared across connections: the idle keep-alive streams. The handle lives
        // on `self`, so the console can see the pool fill.
        let pool = self.pool.clone();
        pool.spawn_sweeper();
        let listener_activity = self.listener.clone();
        let requests = self.requests.clone();
        crate::activity::register_http_request_activity(requests.clone());
        loop {
            match listener.accept().await {
                Ok((tcp, peer)) => {
                    // Nagle's algorithm would hold small responses, headers and
                    // `304`s among them, until the delayed acknowledgement of the
                    // previous segment.
                    let _ = tcp.set_nodelay(true);
                    let Ok(permit) = limiter.clone().try_acquire_owned() else {
                        debug!(peer = %peer, "HTTP proxy: connection limit reached, answering 503");
                        listener_activity.rejected();
                        // Tells the browser what happened instead of resetting the
                        // socket beneath it; the write is bounded, so a stalled
                        // peer cannot hold the accept loop.
                        tokio::spawn(async move {
                            let mut tcp = tcp;
                            let _ = tokio::time::timeout(
                                std::time::Duration::from_millis(500),
                                tcp.write_all(
                                    b"HTTP/1.1 503 Service Unavailable\r\n\
                                      Connection: close\r\nContent-Length: 0\r\n\r\n",
                                ),
                            )
                            .await;
                            // The request bytes are still unread, and a plain close
                            // would reset the socket on Windows so that the browser
                            // would never see this `503`.
                            graceful_close_tcp(&mut tcp).await;
                        });
                        continue;
                    };
                    debug!(peer = %peer, "HTTP proxy connection");
                    let streaming = streaming.clone();
                    let lookup = lookup.clone();
                    let ctx = ctx.clone();
                    let gate = gate.clone();
                    let dest_ctx = dest_ctx.clone();
                    let pool = pool.clone();
                    let listener_activity = listener_activity.clone();
                    let requests = requests.clone();
                    tokio::spawn(async move {
                        let _connection = listener_activity.accepted();
                        let _permit = permit;
                        if let Err(e) = handle_client(
                            tcp,
                            streaming,
                            lookup,
                            ctx,
                            gate,
                            dest_ctx,
                            pool,
                            requests,
                        )
                        .await
                        {
                            debug!(error = %e, "HTTP proxy connection ended");
                        }
                    });
                }
                Err(e) => {
                    error!(error = %e, "HTTP proxy accept error");
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
            }
        }
    }
}

/// Monotonic milliseconds for every gate timestamp, so that a wall-clock adjustment
/// cannot stall dialling or expire a `429` cooldown early.
fn gate_monotonic_ms() -> u64 {
    static EPOCH: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    EPOCH.get_or_init(std::time::Instant::now).elapsed().as_millis() as u64
}

/// One destination's stream budget and `429` cooldown.
struct GateEntry {
    /// The free stream slots towards this destination (a waiter parks on the
    /// semaphore instead of polling a counter every 50 ms).
    slots: std::sync::Arc<tokio::sync::Semaphore>,
    /// The monotonic deadline of the `429` cooldown ([`gate_monotonic_ms`]).
    blocked_until_ms: u64,
    /// The monotonic time, in milliseconds, of the next fresh-stream dial towards
    /// this destination ([`gate_monotonic_ms`]), where `0` means "never dialled".
    /// It is a reservation rather than a last-seen stamp, so concurrent requests
    /// queue up instead of all waking on the same deadline.
    last_dial_ms: u64,
    /// The monotonic time of the last activity towards this destination, whether a
    /// slot taken, a dial, or an answer; entries quiet for [`GATE_IDLE_PRUNE_SECS`]
    /// are dropped by [`StreamGate::prune`].
    last_active_ms: u64,
    /// The count of consecutive `429` answers, kept for the log line and for future
    /// backoff tuning.
    #[allow(dead_code)] // The allowance above keeps the dead-code warning quiet for this field.
    strikes: u32,
    /// Monotonic deadline until which the destination counts as warm: it answered
    /// recently, so its lease set, tunnels and ECIES session are in place; `0`
    /// means "cold".
    ///
    /// It deliberately lives in the same row as the stream slots, because
    /// [`StreamGate`] is owned by one hosted destination, one local identity, and
    /// shared by the HTTP and SOCKS proxies of that destination, so warmth, the
    /// `429` cooldown and the connection budget all describe the same pair of local
    /// identity and remote destination. A `401` or `403` warms the row, since it
    /// proves that the destination answers, yet grants no further right: it neither
    /// cools the row down nor authorises a reuse that the framing rules reject.
    warm_until_ms: u64,
    /// The single cold-start probe currently dialling this destination; parallel
    /// requests wait on it instead of racing their own `SYN`s into the same cold
    /// lease-set lookup.
    probe: Option<std::sync::Arc<tokio::sync::Notify>>,
    /// The requests currently parked in the wait queue of this destination.
    waiters: std::sync::Arc<AtomicUsize>,
    /// The requests refused immediately because [`Self::waiters`] reached
    /// [`MAX_WAITERS_PER_DESTINATION`].
    queue_full_refusals: std::sync::Arc<AtomicU64>,
    /// Wakes a parked waiter when a reusable keep-alive stream for this destination
    /// is returned to [`IdleStreamPool`], so that safe requests do not stay blocked
    /// behind full dial slots while a live idle stream sits unused.
    parked_notify: std::sync::Arc<tokio::sync::Notify>,
}

impl Default for GateEntry {
    fn default() -> Self {
        Self {
            slots: std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_STREAMS_PER_DESTINATION)),
            blocked_until_ms: 0,
            last_dial_ms: 0,
            last_active_ms: gate_monotonic_ms(),
            strikes: 0,
            warm_until_ms: 0,
            probe: None,
            waiters: std::sync::Arc::new(AtomicUsize::new(0)),
            queue_full_refusals: std::sync::Arc::new(AtomicU64::new(0)),
            parked_notify: std::sync::Arc::new(tokio::sync::Notify::new()),
        }
    }
}

/// The cold-start admission decision for one fresh dial towards a
/// destination.
enum ColdStart {
    /// The request dials now; the guard is set when it owns the probe.
    Dial(Option<ColdProbe>),
    /// Another request is already probing the destination, so this one waits on it.
    ///
    /// The future is created while the gate lock is still held, so a probe that
    /// finishes right after this call cannot be missed.
    Wait(tokio::sync::futures::OwnedNotified),
}

/// The one fresh stream that warms a cold destination.
///
/// It is released on the way out of the attempt: [`ColdProbe::answered`] marks the
/// host warm and wakes the waiting siblings, while a plain drop wakes them so that
/// the next one takes over.
struct ColdProbe {
    gate: StreamGate,
    dest: [u8; 32],
    notify: std::sync::Arc<tokio::sync::Notify>,
    finished: bool,
}

impl ColdProbe {
    /// The destination answered the probe, so fresh streams now reach it without a
    /// cold lease-set lookup.
    fn answered(mut self) {
        self.finished = true;
        self.gate.finish_probe(&self.dest, &self.notify, true);
    }
}

impl Drop for ColdProbe {
    fn drop(&mut self) {
        if !self.finished {
            self.gate.finish_probe(&self.dest, &self.notify, false);
        }
    }
}

/// The per-destination stream budget shared by every proxied connection, and by
/// both client proxies: `SocksProxy` and `HttpProxy` reach the same destinations
/// from one hosted destination, so they must queue against one set of slots and one
/// `429` cooldown.
///
/// All timestamps are monotonic (`gate_monotonic_ms`), and entries are pruned
/// after `GATE_IDLE_PRUNE_SECS` of inactivity so that the table does not grow by
/// one row for every destination ever visited.
#[derive(Clone, Default)]
pub struct StreamGate {
    inner: Arc<StdMutex<std::collections::HashMap<[u8; 32], GateEntry>>>,
    /// Guards [`Self::spawn_pruner`]: both proxies may share one gate, and the prune
    /// loop must run only once.
    pruner: Arc<std::sync::Once>,
}

impl StreamGate {
    pub fn new() -> Self {
        Self::default()
    }

    /// The remaining cooldown for `dest` when it has throttled us recently.
    pub fn blocked_for_ms(&self, dest: &[u8; 32]) -> Option<u64> {
        let now_ms = gate_monotonic_ms();
        let map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let e = map.get(dest)?;
        (e.blocked_until_ms > now_ms).then(|| e.blocked_until_ms - now_ms)
    }

    /// The slot gate of `dest`, created on first use; touching it marks the entry as
    /// active, so `prune` keeps it.
    fn slots(&self, dest: &[u8; 32]) -> std::sync::Arc<tokio::sync::Semaphore> {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let e = map.entry(*dest).or_default();
        e.last_active_ms = gate_monotonic_ms();
        e.slots.clone()
    }

    /// The requests currently parked in the wait queue towards `dest`.
    pub fn waiting(&self, dest: &[u8; 32]) -> usize {
        let map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        map.get(dest)
            .map(|e| e.waiters.load(Ordering::Relaxed))
            .unwrap_or(0)
    }

    /// The requests refused at once because the wait queue towards `dest` was
    /// already full.
    pub fn queue_full_refusals(&self, dest: &[u8; 32]) -> u64 {
        let map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        map.get(dest)
            .map(|e| e.queue_full_refusals.load(Ordering::Relaxed))
            .unwrap_or(0)
    }

    /// Enters `dest`'s wait queue when it still has room. The returned guard
    /// releases the queue place on drop, so a cancelled wait never leaks it; a full
    /// queue bumps the refusal counter and fails at once.
    fn begin_wait(
        &self,
        dest: &[u8; 32],
    ) -> std::result::Result<
        (
            std::sync::Arc<tokio::sync::Semaphore>,
            std::sync::Arc<tokio::sync::Notify>,
            WaiterGuard,
        ),
        GateAcquireError,
    > {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let e = map.entry(*dest).or_default();
        e.last_active_ms = gate_monotonic_ms();
        let admitted = e.waiters.try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
            (n < MAX_WAITERS_PER_DESTINATION).then_some(n + 1)
        });
        if admitted.is_err() {
            e.queue_full_refusals.fetch_add(1, Ordering::Relaxed);
            return Err(GateAcquireError::QueueFull);
        }
        Ok((
            e.slots.clone(),
            e.parked_notify.clone(),
            WaiterGuard {
                waiters: e.waiters.clone(),
            },
        ))
    }

    /// Wakes one queued waiter for `dest` because a reusable keep-alive stream was
    /// just parked in [`IdleStreamPool`].
    pub(crate) fn notify_stream_parked(&self, dest: &[u8; 32]) {
        let notify = {
            let map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            map.get(dest).map(|e| e.parked_notify.clone())
        };
        if let Some(notify) = notify {
            notify.notify_one();
        }
    }

    /// Waits for a free slot towards `dest`.
    ///
    /// The wait is bounded twice: at most `MAX_WAITERS_PER_DESTINATION` requests
    /// may be queued for one destination ([`GateAcquireError::QueueFull`] refuses
    /// the rest at once), and a queued request waits at most `limit`
    /// ([`GateAcquireError::TimedOut`]). The old pass-through turned every request
    /// queued behind a hanging site into an unbudgeted stream the moment the wait
    /// expired -- one avalanche.
    pub async fn acquire(
        &self,
        dest: [u8; 32],
    ) -> std::result::Result<GatePermit, GateAcquireError> {
        self.acquire_within(dest, GATE_MAX_WAIT).await
    }

    /// [`Self::acquire`] with a caller-chosen bound: a request that is already late
    /// in its own budget must not spend another `GATE_MAX_WAIT` queueing for the
    /// slot of a fresh dial it may then no longer use.
    pub async fn acquire_within(
        &self,
        dest: [u8; 32],
        limit: std::time::Duration,
    ) -> std::result::Result<GatePermit, GateAcquireError> {
        let slots = self.slots(&dest);
        // A free slot is granted without touching the wait queue, which exists only for
        // requests that actually have to park.
        if let Ok(permit) = std::sync::Arc::clone(&slots).try_acquire_owned() {
            return Ok(GatePermit { _permit: permit });
        }
        let (slots, _parked_notify, _waiter) = self.begin_wait(&dest)?;
        match tokio::time::timeout(limit, slots.acquire_owned()).await {
            Ok(Ok(permit)) => Ok(GatePermit { _permit: permit }),
            // The gate stayed saturated for too long, or it is gone.
            Ok(Err(_)) | Err(_) => Err(GateAcquireError::TimedOut),
        }
    }

    /// Waits for either a free dial slot or a freshly parked keep-alive stream from
    /// [`IdleStreamPool`]. It holds a single wait-queue place across any spurious
    /// wake-ups and registers `Notified::enable` before each checkout attempt, so a
    /// concurrent `pool.put` followed by `notify_stream_parked` cannot be missed.
    async fn acquire_or_pooled_within(
        &self,
        dest: [u8; 32],
        limit: std::time::Duration,
        pool_hint: Option<(&IdleStreamPool, u16)>,
    ) -> std::result::Result<GateGrant, GateAcquireError> {
        if let Some((pool, port)) = pool_hint {
            if let Some(stream) = pool.checkout(dest, port) {
                return Ok(GateGrant::Pooled(stream));
            }
        }
        let slots = self.slots(&dest);
        if let Ok(permit) = std::sync::Arc::clone(&slots).try_acquire_owned() {
            return Ok(GateGrant::Permit(GatePermit { _permit: permit }));
        }
        let (slots, parked_notify, _waiter) = self.begin_wait(&dest)?;
        let Some((pool, port)) = pool_hint else {
            return match tokio::time::timeout(limit, slots.acquire_owned()).await {
                Ok(Ok(permit)) => Ok(GateGrant::Permit(GatePermit { _permit: permit })),
                Ok(Err(_)) | Err(_) => Err(GateAcquireError::TimedOut),
            };
        };
        let deadline = tokio::time::Instant::now() + limit;
        loop {
            let notified = parked_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(stream) = pool.checkout(dest, port) {
                return Ok(GateGrant::Pooled(stream));
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(GateAcquireError::TimedOut);
            }
            tokio::select! {
                biased;
                _ = &mut notified => continue,
                res = std::sync::Arc::clone(&slots).acquire_owned() => match res {
                    Ok(permit) => return Ok(GateGrant::Permit(GatePermit { _permit: permit })),
                    Err(_) => return Err(GateAcquireError::TimedOut),
                },
                _ = tokio::time::sleep_until(deadline) => {
                    return Err(GateAcquireError::TimedOut);
                }
            }
        }
    }

    /// Reserves this destination's next dial turn and returns how long the caller
    /// must wait before opening the stream.
    fn reserve_dial(&self, dest: [u8; 32]) -> std::time::Duration {
        let interval_ms = SYN_PACING_INTERVAL.as_millis() as u64;
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let e = map.entry(dest).or_default();
        let now = gate_monotonic_ms();
        let at = if e.last_dial_ms == 0 {
            now
        } else {
            e.last_dial_ms.saturating_add(interval_ms).max(now)
        };
        // Since `0` is the "never dialled" sentinel, the first stamp is nudged to at
        // least one.
        e.last_dial_ms = at.max(1);
        e.last_active_ms = now;
        std::time::Duration::from_millis(at.saturating_sub(now))
    }

    /// Waits for this destination's dial turn: fresh streams towards it are opened
    /// at least `SYN_PACING_INTERVAL` apart, so that a browser's burst of four
    /// sockets does not become one burst of four `SYN`s in the same inbound
    /// gateway. Pooled streams skip this wait, needing no `SYN` at all.
    pub async fn pace_dial(&self, dest: [u8; 32]) {
        let wait = self.reserve_dial(dest);
        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }
    }

    /// This destination's dial reservation, exposed for tests.
    #[cfg(test)]
    pub(crate) fn last_dial_ms(&self, dest: &[u8; 32]) -> u64 {
        let map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        map.get(dest).map(|e| e.last_dial_ms).unwrap_or(0)
    }

    /// Pushes the next dial reservation `delay` into the future so that a test has
    /// a deterministic window to act while a request sleeps in [`Self::pace_dial`].
    #[cfg(test)]
    pub(crate) fn delay_next_dial(&self, dest: &[u8; 32], delay: std::time::Duration) {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let e = map.entry(*dest).or_default();
        let now = gate_monotonic_ms();
        e.last_dial_ms = now.saturating_add(delay.as_millis() as u64);
        e.last_dial_ms = e.last_dial_ms.max(1);
        e.last_active_ms = now;
    }

    /// Records a `429`: stops opening streams to this destination for
    /// `retry_after_secs`, clamped to
    /// [`GATE_MIN_COOLDOWN_SECS`]`..=`[`MAX_RETRY_AFTER_SECS`].
    pub(crate) fn note_throttled(&self, dest: &[u8; 32], retry_after_secs: u64) {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let e = map.entry(*dest).or_default();
        e.strikes = e.strikes.saturating_add(1);
        let now = gate_monotonic_ms();
        let secs = retry_after_secs.clamp(GATE_MIN_COOLDOWN_SECS, MAX_RETRY_AFTER_SECS);
        e.blocked_until_ms = now.saturating_add(secs.saturating_mul(1000));
        e.last_active_ms = now;
    }

    /// Admission for one **fresh** stream towards `dest`.
    ///
    /// A destination that answered within [`HOST_WARM_SECS`], or one that has a
    /// parked stream waiting (`has_idle_stream`), is dialled at once. For a cold
    /// destination exactly one request becomes the probe and dials; the others
    /// receive the probe's `Notify` and wait for it instead of sending their own
    /// `SYN`s into the same cold lease-set lookup.
    fn cold_start(&self, dest: &[u8; 32], has_idle_stream: bool) -> ColdStart {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let e = map.entry(*dest).or_default();
        if has_idle_stream || e.warm_until_ms > gate_monotonic_ms() {
            return ColdStart::Dial(None);
        }
        if let Some(probe) = e.probe.clone() {
            // Subscribes before the lock is released: `notify_waiters` keeps no
            // permit, and a probe finishing in the window between this unlock and a
            // later `notified()` would leave the waiter asleep for the whole
            // `COLD_START_WAIT`. The owned future snapshots the broadcast counter
            // here.
            return ColdStart::Wait(probe.notified_owned());
        }
        let notify = std::sync::Arc::new(tokio::sync::Notify::new());
        e.probe = Some(notify.clone());
        ColdStart::Dial(Some(ColdProbe {
            gate: self.clone(),
            dest: *dest,
            notify,
            finished: false,
        }))
    }

    /// Releases this destination's cold-start probe and wakes everything that waited
    /// on it; `answered` also marks the host warm.
    fn finish_probe(
        &self,
        dest: &[u8; 32],
        probe: &std::sync::Arc<tokio::sync::Notify>,
        answered: bool,
    ) {
        {
            let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(e) = map.get_mut(dest) {
                // Only the current probe may release it, so a late finish cannot clear the probe
                // that replaced it.
                if e.probe
                    .as_ref()
                    .is_some_and(|p| std::sync::Arc::ptr_eq(p, probe))
                {
                    e.probe = None;
                    if answered {
                        e.warm_until_ms = gate_monotonic_ms() + HOST_WARM_SECS * 1000;
                    }
                }
            }
        }
        probe.notify_waiters();
    }

    /// The destination answered on some stream, so it stays warm for the next
    /// [`HOST_WARM_SECS`].
    pub(crate) fn note_answered(&self, dest: &[u8; 32]) {
        let now = gate_monotonic_ms();
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let e = map.entry(*dest).or_default();
        e.warm_until_ms = now + HOST_WARM_SECS * 1000;
        e.last_active_ms = now;
    }

    /// Drops the entries of destinations that went quiet for
    /// `GATE_IDLE_PRUNE_SECS`: all their stream slots are free, with nothing
    /// running or waiting towards them, no `429` cooldown is due, and no cold-start
    /// probe is in flight. Without this the table grew by one row per destination
    /// ever visited.
    pub fn prune(&self) {
        prune_gate_entries(&self.inner, gate_monotonic_ms());
    }

    /// Runs [`Self::prune`] every `GATE_PRUNE_PERIOD` for as long as this gate is
    /// alive. Whichever proxy starts first wins, so a shared gate prunes only
    /// once.
    pub fn spawn_pruner(&self) {
        let weak = Arc::downgrade(&self.inner);
        self.pruner.call_once(|| {
            tokio::spawn(async move {
                let mut every = tokio::time::interval(GATE_PRUNE_PERIOD);
                every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    every.tick().await;
                    let Some(inner) = weak.upgrade() else { break };
                    prune_gate_entries(&inner, gate_monotonic_ms());
                }
            });
        });
    }
}

/// The bounded wait for a stream slot (see [`StreamGate::acquire`]).
const GATE_MAX_WAIT: std::time::Duration = std::time::Duration::from_secs(120);

/// The minimum gap between two fresh streams towards one destination: a browser
/// opens its socket burst within a millisecond, and four `SYN`s hitting the same
/// inbound gateway at once queue up and are dropped.
const SYN_PACING_INTERVAL: std::time::Duration = std::time::Duration::from_millis(50);

/// A `429` that carried no usable `Retry-After` still means "later", not "now".
const GATE_MIN_COOLDOWN_SECS: u64 = 30;

/// How long a destination must be quiet -- no slot taken, no dial, no answer --
/// before [`StreamGate::prune`] drops its entry.
const GATE_IDLE_PRUNE_SECS: u64 = 900;

/// The interval at which the shared gate drops the entries of quiet
/// destinations.
const GATE_PRUNE_PERIOD: std::time::Duration = std::time::Duration::from_secs(60);

/// How long a destination that has just answered counts as warm: its lease set,
/// tunnels and ECIES session are in place, so fresh streams reach it without a cold
/// lookup.
const HOST_WARM_SECS: u64 = 600;

/// The upper bound on how long a request waits for another request's cold-start
/// probe before dialling its own stream anyway.
const COLD_START_WAIT: std::time::Duration = std::time::Duration::from_secs(20);

/// Held while a stream towards one destination is open; releases the slot on
/// drop.
///
/// Only a request that dials a stream takes one: a request riding a parked
/// keep-alive stream sends no `SYN` and never queues for a slot, and a parked
/// stream hands its slot back when its exchange completes.
pub struct GatePermit {
    _permit: tokio::sync::OwnedSemaphorePermit,
}

/// The reason [`StreamGate::acquire`] did not hand out a stream slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateAcquireError {
    /// The destination already had `MAX_WAITERS_PER_DESTINATION` requests waiting,
    /// so the request is refused at once instead of parking.
    QueueFull,
    /// The caller's wait budget expired before any slot became free.
    TimedOut,
}

/// One counted place in a destination's wait queue; it releases that place on
/// drop, so a cancelled wait never leaks it.
struct WaiterGuard {
    waiters: std::sync::Arc<AtomicUsize>,
}

impl Drop for WaiterGuard {
    fn drop(&mut self) {
        self.waiters.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Removes the gate entries that are completely idle (see
/// [`StreamGate::prune`]).
fn prune_gate_entries(
    inner: &StdMutex<std::collections::HashMap<[u8; 32], GateEntry>>,
    now: u64,
) {
    let mut map = inner.lock().unwrap_or_else(|e| e.into_inner());
    map.retain(|_, e| {
        let busy = e.slots.available_permits() < MAX_STREAMS_PER_DESTINATION;
        let waiting = e.waiters.load(Ordering::Relaxed) > 0;
        let throttled = e.blocked_until_ms > now;
        let probing = e.probe.is_some();
        let fresh = now.saturating_sub(e.last_active_ms) < GATE_IDLE_PRUNE_SECS * 1000;
        busy || waiting || throttled || probing || fresh
    });
}

/// The bytes of the origin response kept for status inspection.
///
/// Large enough for a real error response: the reference behaviour sends a `429`
/// with several headers before `Retry-After`, and the earlier 256-byte window cut
/// the value off, so it fell back to [`DEFAULT_RETRY_AFTER_SECS`] instead of the
/// server's own delay.
const CAPTURE_HEAD: usize = 2048;

/// Examines a complete HTTP response head, as captured in at most
/// [`CAPTURE_HEAD`] bytes, and decides whether the hop-by-hop `Connection: close`
/// can be stripped so that the browser socket stays alive while the upstream I2P
/// stream closes (RFC 9110 section 7.6.1).
///
/// Returns `(bytes_to_write, is_interim_1xx)`. Only strictly framed `HTTP/1.1`
/// final responses without `Upgrade` are rewritten; close-delimited bodies,
/// `101 Switching Protocols`, `Upgrade` and `HTTP/1.0` pass through untouched.
fn rewrite_response_head_for_keepalive(raw_head: &[u8], method_is_head: bool) -> (Vec<u8>, bool) {
    let text = String::from_utf8_lossy(raw_head);
    let crlf = raw_head.ends_with(b"\r\n\r\n");
    let line_sep = if crlf { "\r\n" } else { "\n" };
    let mut lines = text.split('\n').map(|l| l.trim_end_matches('\r'));
    let Some(status_line) = lines.next() else {
        return (raw_head.to_vec(), false);
    };
    let http11 = status_line
        .split_whitespace()
        .next()
        .is_some_and(|v| v.eq_ignore_ascii_case("HTTP/1.1"));
    let Some(status) = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse::<u16>().ok())
    else {
        return (raw_head.to_vec(), false);
    };
    if (100..200).contains(&status) && status != 101 {
        return (raw_head.to_vec(), true);
    }
    if !http11 || status == 101 {
        return (raw_head.to_vec(), false);
    }
    let mut chunked = false;
    let mut content_length = None;
    let mut length_conflict = false;
    let mut has_upgrade = false;
    let mut has_connection_close = false;
    let mut header_lines: Vec<&str> = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        header_lines.push(line);
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match name.trim().to_ascii_lowercase().as_str() {
            "upgrade" => has_upgrade = true,
            "connection" | "proxy-connection" => {
                if connection_wants_upgrade(value) {
                    has_upgrade = true;
                }
                if value
                    .split(',')
                    .map(str::trim)
                    .any(|t| t.eq_ignore_ascii_case("close"))
                {
                    has_connection_close = true;
                }
            }
            "transfer-encoding" => {
                let last = value.rsplit(',').next().unwrap_or_default().trim();
                chunked = last.eq_ignore_ascii_case("chunked");
            }
            "content-length" => match value.parse::<u64>() {
                Ok(n) if content_length.is_none() || content_length == Some(n) => {
                    content_length = Some(n);
                }
                _ => length_conflict = true,
            },
            _ => {}
        }
    }
    let strictly_framed = method_is_head
        || status == 204
        || status == 304
        || chunked
        || (content_length.is_some() && !length_conflict);
    if !strictly_framed || has_upgrade || !has_connection_close {
        return (raw_head.to_vec(), false);
    }

    let mut out = String::with_capacity(raw_head.len());
    out.push_str(status_line);
    out.push_str(line_sep);
    for line in header_lines {
        if let Some((name, value)) = line.split_once(':') {
            let lname = name.trim().to_ascii_lowercase();
            if lname == "connection" || lname == "proxy-connection" {
                let remaining: Vec<&str> = value
                    .split(',')
                    .map(str::trim)
                    .filter(|t| !t.is_empty() && !t.eq_ignore_ascii_case("close"))
                    .collect();
                if remaining.is_empty() {
                    continue;
                }
                out.push_str(name.trim());
                out.push_str(": ");
                out.push_str(&remaining.join(", "));
                out.push_str(line_sep);
                continue;
            }
        }
        out.push_str(line);
        out.push_str(line_sep);
    }
    out.push_str(line_sep);
    (out.into_bytes(), false)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CapturePhase {
    PassThrough,
    BufferingHead,
}

/// A writer that records the first [`CAPTURE_HEAD`] bytes it forwards, so that
/// the proxy can read the origin's status line without buffering the body.
///
/// When `decouple_client_keepalive` is enabled, the browser having asked for
/// HTTP/1.1 keep-alive, the response head alone is buffered until the blank line,
/// so hop-by-hop `Connection: close` can be stripped from strictly framed
/// HTTP/1.1 responses before they are written to the browser socket. The response
/// body always streams directly, with zero buffering.
struct CaptureWriter<'a, W> {
    inner: &'a mut W,
    head: Vec<u8>,
    /// When the first byte was written through (TTFB stage).
    first_write_at: Option<std::time::Instant>,
    phase: CapturePhase,
    method_is_head: bool,
    head_buf: Vec<u8>,
    pending: Vec<u8>,
    pending_off: usize,
}

impl<'a, W> CaptureWriter<'a, W> {
    #[cfg(test)]
    fn new(inner: &'a mut W) -> Self {
        Self::new_with_keepalive_rewrite(inner, false, false)
    }

    fn new_with_keepalive_rewrite(
        inner: &'a mut W,
        decouple_client_keepalive: bool,
        method_is_head: bool,
    ) -> Self {
        Self {
            inner,
            head: Vec::new(),
            first_write_at: None,
            phase: if decouple_client_keepalive {
                CapturePhase::BufferingHead
            } else {
                CapturePhase::PassThrough
            },
            method_is_head,
            head_buf: Vec::new(),
            pending: Vec::new(),
            pending_off: 0,
        }
    }

    fn head(&self) -> &[u8] {
        &self.head
    }

    fn first_write_at(&self) -> Option<std::time::Instant> {
        self.first_write_at
    }

    fn record_head(&mut self, bytes: &[u8]) {
        if self.head.len() < CAPTURE_HEAD {
            let room = CAPTURE_HEAD - self.head.len();
            self.head.extend_from_slice(&bytes[..bytes.len().min(room)]);
        }
    }

    /// Flushes any incomplete buffered response head when the origin closed in the
    /// middle of its head.
    async fn flush_unfinished_head(&mut self) -> std::io::Result<()>
    where
        W: tokio::io::AsyncWrite + Unpin,
    {
        if !self.head_buf.is_empty() {
            let raw = std::mem::take(&mut self.head_buf);
            self.pending.extend_from_slice(&raw);
            self.phase = CapturePhase::PassThrough;
        }
        while self.pending_off < self.pending.len() {
            let n = self.inner.write(&self.pending[self.pending_off..]).await?;
            if n == 0 {
                return Err(std::io::Error::from(std::io::ErrorKind::WriteZero));
            }
            if self.first_write_at.is_none() {
                self.first_write_at = Some(std::time::Instant::now());
            }
            self.pending_off += n;
        }
        self.pending.clear();
        self.pending_off = 0;
        self.inner.flush().await
    }
}

impl<W: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for CaptureWriter<'_, W> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        use std::task::Poll;
        let me = self.get_mut();
        while me.pending_off < me.pending.len() {
            match std::pin::Pin::new(&mut *me.inner).poll_write(cx, &me.pending[me.pending_off..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(std::io::Error::from(std::io::ErrorKind::WriteZero)));
                }
                Poll::Ready(Ok(n)) => {
                    if me.first_write_at.is_none() {
                        me.first_write_at = Some(std::time::Instant::now());
                    }
                    me.pending_off += n;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if !me.pending.is_empty() {
            me.pending.clear();
            me.pending_off = 0;
        }
        if me.phase == CapturePhase::PassThrough {
            let n = match std::pin::Pin::new(&mut *me.inner).poll_write(cx, buf) {
                Poll::Ready(Ok(n)) => n,
                other => return other,
            };
            if me.first_write_at.is_none() && n > 0 {
                me.first_write_at = Some(std::time::Instant::now());
            }
            me.record_head(&buf[..n]);
            return Poll::Ready(Ok(n));
        }

        // In the `BufferingHead` phase, bytes are consumed up to the head terminator,
        // `\r\n\r\n` or `\n\n`.
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut consumed = 0usize;
        let mut head_done = false;
        while consumed < buf.len() {
            let b = buf[consumed];
            // Stray leading CR or LF bytes before the status line are skipped
            // (RFC 9112 section 2.2), matching `ResponseFraming::feed`.
            if me.head_buf.is_empty() && (b == b'\r' || b == b'\n') {
                consumed += 1;
                continue;
            }
            me.head_buf.push(b);
            consumed += 1;
            if me.head_buf.len() > MAX_RESPONSE_HEAD {
                let raw = std::mem::take(&mut me.head_buf);
                me.record_head(&raw);
                me.pending = raw;
                me.pending_off = 0;
                me.phase = CapturePhase::PassThrough;
                head_done = true;
                break;
            }
            if me.head_buf.ends_with(b"\r\n\r\n") || me.head_buf.ends_with(b"\n\n") {
                let raw = std::mem::take(&mut me.head_buf);
                me.record_head(&raw);
                let (rewritten, is_interim) =
                    rewrite_response_head_for_keepalive(&raw, me.method_is_head);
                me.pending = rewritten;
                me.pending_off = 0;
                if !is_interim {
                    me.phase = CapturePhase::PassThrough;
                }
                head_done = true;
                break;
            }
        }
        if head_done {
            // A best-effort immediate flush into `inner` stamps TTFB on the first delivered
            // head write, while any remainder drains on the next `poll_write` or
            // `poll_flush`.
            while me.pending_off < me.pending.len() {
                match std::pin::Pin::new(&mut *me.inner)
                    .poll_write(cx, &me.pending[me.pending_off..])
                {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(std::io::Error::from(
                            std::io::ErrorKind::WriteZero,
                        )));
                    }
                    Poll::Ready(Ok(n)) => {
                        if me.first_write_at.is_none() {
                            me.first_write_at = Some(std::time::Instant::now());
                        }
                        me.pending_off += n;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => break,
                }
            }
            if me.pending_off == me.pending.len() {
                me.pending.clear();
                me.pending_off = 0;
            }
        }
        Poll::Ready(Ok(consumed))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::task::Poll;
        let me = self.get_mut();
        while me.pending_off < me.pending.len() {
            match std::pin::Pin::new(&mut *me.inner).poll_write(cx, &me.pending[me.pending_off..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(std::io::Error::from(std::io::ErrorKind::WriteZero)));
                }
                Poll::Ready(Ok(n)) => {
                    if me.first_write_at.is_none() {
                        me.first_write_at = Some(std::time::Instant::now());
                    }
                    me.pending_off += n;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if !me.pending.is_empty() {
            me.pending.clear();
            me.pending_off = 0;
        }
        std::pin::Pin::new(&mut *me.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut *self.get_mut().inner).poll_shutdown(cx)
    }
}

/// The largest response head, status line and headers together, that the
/// framing detector keeps. A head that large belongs to a broken origin, so the
/// detector gives up on early completion and reads until the stream closes instead
/// of buffering further.
const MAX_RESPONSE_HEAD: usize = 64 * 1024;

/// The largest chunk-size or trailer line kept by the chunked parser.
const MAX_CHUNK_LINE: usize = 4 * 1024;

/// Where the incremental HTTP/1.1 end-of-body detector currently stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FrameState {
    /// The status line and headers.
    Head,
    /// The `Content-Length` body bytes still to come.
    Body { remaining: u64 },
    /// A single chunk-size line.
    ChunkSize,
    /// The chunk data bytes still to come.
    ChunkData { remaining: u64 },
    /// The CRLF that closes the current chunk.
    ChunkEnd,
    /// The trailer section, terminated by an empty line.
    Trailer,
    /// A response with no framing headers (HTTP/1.0, `Connection: close`, `101`):
    /// the body ends when the origin closes the stream.
    CloseDelimited,
    /// The status line, headers and body are all on the browser socket.
    Complete,
}

/// An incremental HTTP/1.1 response framing detector (RFC 9112 section 6).
///
/// Fed with the bytes the pump writes towards the browser, it lets the proxy learn
/// that the transaction is over on the last body byte instead of waiting for the
/// origin's FIN or the 60 s [`BODY_IDLE_TIMEOUT`]. The body is never buffered: the
/// detector counts bytes and keeps only a small parsing scratch, the head, one
/// chunk-size line and one trailer line.
///
/// Anything it cannot parse falls back to [`FrameState::CloseDelimited`], so a
/// malformed response can never be cut short by a wrong guess.
#[derive(Debug)]
struct ResponseFraming {
    /// `HEAD` responses carry no body, whatever `Content-Length` may say.
    head_request: bool,
    state: FrameState,
    scratch: Vec<u8>,
    /// The final response is `HTTP/1.1` and its `Connection` header carries neither
    /// `close` nor `upgrade`, with no `Upgrade` header either, so the origin
    /// expects the stream to carry another request.
    keep_alive: bool,
    /// Whether the final response carried `HTTP/1.1` in its status line.
    is_http11: bool,
    /// The final response carried `101 Switching Protocols` or an `Upgrade` header.
    is_upgrade: bool,
    /// Bytes arrived past the end of the message. They do not belong to this
    /// transaction, and the stream is out of step, so it is never reused.
    overrun: bool,
    /// The head of the first final (non-`1xx`) response, kept once its blank line
    /// has arrived. It is taken by [`Self::take_final_head`], so the cold-start
    /// wait and the `429` cooldown settle on the headers rather than on the last
    /// body byte.
    final_head: Option<Vec<u8>>,
}

impl ResponseFraming {
    fn new(method: &str) -> Self {
        Self {
            head_request: method.eq_ignore_ascii_case("HEAD"),
            state: FrameState::Head,
            scratch: Vec::new(),
            keep_alive: false,
            is_http11: false,
            is_upgrade: false,
            overrun: false,
            final_head: None,
        }
    }

    /// The message ended exactly on a delivered byte, and the origin left the
    /// upstream I2P stream open for another request.
    fn reusable(&self) -> bool {
        self.state == FrameState::Complete && self.keep_alive && !self.overrun
    }

    /// The message ended exactly on a framed HTTP/1.1 byte boundary without
    /// `Upgrade`, so the **browser** TCP socket may carry another request even if
    /// the origin sent `Connection: close` for its own upstream I2P stream (browser
    /// keep-alive decoupling).
    fn client_reusable(&self) -> bool {
        self.state == FrameState::Complete && !self.overrun && self.is_http11 && !self.is_upgrade
    }

    /// The final response head, once it has been fully parsed. Interim `1xx`
    /// answers are not final and leave the wait running.
    fn take_final_head(&mut self) -> Option<Vec<u8>> {
        self.final_head.take()
    }

    /// Feeds one delivered slice and returns `true` once the message is complete.
    fn feed(&mut self, mut bytes: &[u8]) -> bool {
        loop {
            match self.state {
                FrameState::Complete => {
                    // Whatever follows the last body byte does not belong to this transaction, as
                    // when an origin answers more than it was asked.
                    self.overrun |= !bytes.is_empty();
                    return true;
                }
                FrameState::CloseDelimited => return false,
                FrameState::Head => {
                    // Stray CRLFs may precede a status line (RFC 9112 section 2.2).
                    if self.scratch.is_empty() {
                        let skip = bytes
                            .iter()
                            .take_while(|&&b| b == b'\r' || b == b'\n')
                            .count();
                        bytes = &bytes[skip..];
                    }
                    // Whole lines are copied instead of one byte at a time: a head
                    // delivered in one slice then costs a handful of line scans
                    // rather than an `ends_with` per byte.
                    loop {
                        let Some(i) = bytes.iter().position(|&b| b == b'\n') else {
                            self.scratch.extend_from_slice(bytes);
                            if self.scratch.len() > MAX_RESPONSE_HEAD {
                                self.state = FrameState::CloseDelimited;
                            }
                            return false;
                        };
                        self.scratch.extend_from_slice(&bytes[..=i]);
                        bytes = &bytes[i + 1..];
                        if self.scratch.len() > MAX_RESPONSE_HEAD {
                            self.state = FrameState::CloseDelimited;
                            return false;
                        }
                        if self.scratch.ends_with(b"\r\n\r\n") || self.scratch.ends_with(b"\n\n") {
                            break;
                        }
                    }
                    let head = std::mem::take(&mut self.scratch);
                    self.after_head(&head);
                }
                FrameState::Body { remaining } => {
                    if bytes.is_empty() {
                        return false;
                    }
                    // Everything past the declared body belongs to the next message, so this
                    // transaction is over on the boundary byte.
                    let take = (bytes.len() as u64).min(remaining);
                    let left = remaining - take;
                    if left == 0 {
                        bytes = &bytes[take as usize..];
                        self.state = FrameState::Complete;
                        continue;
                    }
                    self.state = FrameState::Body { remaining: left };
                    return false;
                }
                FrameState::ChunkSize => {
                    let Some(i) = bytes.iter().position(|&b| b == b'\n') else {
                        self.scratch.extend_from_slice(bytes);
                        if self.scratch.len() > MAX_CHUNK_LINE {
                            self.state = FrameState::CloseDelimited;
                        }
                        return false;
                    };
                    self.scratch.extend_from_slice(&bytes[..i]);
                    bytes = &bytes[i + 1..];
                    let line = std::mem::take(&mut self.scratch);
                    let line = line.strip_suffix(b"\r").unwrap_or(&line);
                    match chunk_size(line) {
                        Some(0) => self.state = FrameState::Trailer,
                        Some(n) => self.state = FrameState::ChunkData { remaining: n },
                        None => {
                            self.state = FrameState::CloseDelimited;
                            return false;
                        }
                    }
                }
                FrameState::ChunkData { remaining } => {
                    if bytes.is_empty() {
                        return false;
                    }
                    let take = (bytes.len() as u64).min(remaining) as usize;
                    bytes = &bytes[take..];
                    let left = remaining - take as u64;
                    if left > 0 {
                        self.state = FrameState::ChunkData { remaining: left };
                        return false;
                    }
                    self.state = FrameState::ChunkEnd;
                }
                FrameState::ChunkEnd => match bytes.first() {
                    None => return false,
                    Some(b'\n') => {
                        bytes = &bytes[1..];
                        self.state = FrameState::ChunkSize;
                    }
                    // A split CRLF is tolerated; anything else is a broken chunk.
                    Some(b'\r') => bytes = &bytes[1..],
                    Some(_) => {
                        self.state = FrameState::CloseDelimited;
                        return false;
                    }
                },
                FrameState::Trailer => {
                    let Some(i) = bytes.iter().position(|&b| b == b'\n') else {
                        self.scratch.extend_from_slice(bytes);
                        if self.scratch.len() > MAX_CHUNK_LINE {
                            self.state = FrameState::CloseDelimited;
                        }
                        return false;
                    };
                    self.scratch.extend_from_slice(&bytes[..i]);
                    bytes = &bytes[i + 1..];
                    let line = std::mem::take(&mut self.scratch);
                    let line = line.strip_suffix(b"\r").unwrap_or(&line);
                    if line.is_empty() {
                        self.state = FrameState::Complete;
                        continue;
                    }
                    // A further trailer field follows.
                }
            }
        }
    }

    /// Picks the body framing from a complete head.
    fn after_head(&mut self, head: &[u8]) {
        let text = String::from_utf8_lossy(head);
        let mut lines = text.split('\n').map(|l| l.trim_end_matches('\r'));
        let status_line = lines.next().unwrap_or_default();
        let http11 = status_line
            .split_whitespace()
            .next()
            .is_some_and(|v| v.eq_ignore_ascii_case("HTTP/1.1"));
        let status = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|code| code.parse::<u16>().ok());
        let Some(status) = status else {
            // A line that is not an HTTP status line: the detector reads until the origin
            // closes, exactly as the proxy used to.
            self.state = FrameState::CloseDelimited;
            return;
        };
        let mut chunked = false;
        let mut content_length = None;
        let mut length_conflict = false;
        let mut persistent = http11;
        let mut upgrade = status == 101;
        for line in lines {
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            let value = value.trim();
            match name.trim().to_ascii_lowercase().as_str() {
                "connection" => {
                    if connection_forbids_reuse(value) {
                        persistent = false;
                    }
                    if connection_wants_upgrade(value) {
                        upgrade = true;
                    }
                }
                "upgrade" => {
                    persistent = false;
                    upgrade = true;
                }
                // RFC 9112 section 6.1: the *final* coding decides the framing.
                "transfer-encoding" => {
                    let last = value.rsplit(',').next().unwrap_or_default().trim();
                    chunked = last.eq_ignore_ascii_case("chunked");
                }
                "content-length" => match value.parse::<u64>() {
                    Ok(n) if content_length.is_none() || content_length == Some(n) => {
                        content_length = Some(n);
                    }
                    _ => length_conflict = true,
                },
                _ => {}
            }
        }
        if (100..200).contains(&status) && status != 101 {
            // An interim answer, after which the final response follows on the same
            // stream.
            self.state = FrameState::Head;
            return;
        }
        // The final status line is known and the head is complete: from here on the
        // destination counts as reachable, whatever its body does.
        self.final_head = Some(head.to_vec());
        // Only the final response decides whether the connection may persist.
        self.keep_alive = persistent && status != 101;
        self.is_http11 = http11;
        self.is_upgrade = upgrade;
        if status == 101 {
            // A protocol switch: from here on the bytes are an opaque tunnel.
            self.state = FrameState::CloseDelimited;
            return;
        }
        if self.head_request || status == 204 || status == 304 {
            self.state = FrameState::Complete;
            return;
        }
        if chunked {
            self.state = FrameState::ChunkSize;
            return;
        }
        match content_length {
            Some(0) => self.state = FrameState::Complete,
            Some(n) if !length_conflict => self.state = FrameState::Body { remaining: n },
            // With no usable length, the body ends at the origin's FIN.
            _ => self.state = FrameState::CloseDelimited,
        }
    }
}

/// The chunk length parsed from a chunk-size line, so that `1a;ext=value`
/// yields `0x1a`.
fn chunk_size(line: &[u8]) -> Option<u64> {
    let digits = match line.iter().position(|&b| b == b';') {
        Some(i) => &line[..i],
        None => line,
    };
    u64::from_str_radix(std::str::from_utf8(digits).ok()?.trim(), 16).ok()
}

/// A `Connection` or `Proxy-Connection` value that ends the connection after
/// this message, whether by a `close` or an `upgrade` token (RFC 9110
/// section 7.6.1).
fn connection_forbids_reuse(value: &str) -> bool {
    value.split(',').map(str::trim).any(|token| {
        token.eq_ignore_ascii_case("close") || token.eq_ignore_ascii_case("upgrade")
    })
}

/// A `Connection` value carrying the `upgrade` token, whose hop-by-hop
/// handshake headers (`Upgrade`) must reach the origin unchanged.
fn connection_wants_upgrade(value: &str) -> bool {
    value
        .split(',')
        .map(str::trim)
        .any(|token| token.eq_ignore_ascii_case("upgrade"))
}

/// What the request head declares about its body and about its connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RequestFraming {
    /// The request body length: `Some(0)` when there is no body, `Some(n)` for
    /// `Content-Length: n`, and `None` when the body has no length the proxy can
    /// count, as with `Transfer-Encoding` or a conflicting or broken `Content-Length`.
    /// Such a body is passed through until the browser stops sending.
    body: Option<u64>,
    /// `HTTP/1.1`, with no `close` or `upgrade` token in `Connection` or
    /// `Proxy-Connection`, no `Upgrade` header, and a countable body: the browser
    /// expects to send another request on this socket, and the origin will see a
    /// request that does not ask it to close.
    keep_alive: bool,
}

impl RequestFraming {
    fn parse(head: &str) -> Self {
        let mut lines = head.split("\r\n");
        let http11 = lines
            .next()
            .and_then(|line| line.split_whitespace().nth(2))
            .is_some_and(|v| v.eq_ignore_ascii_case("HTTP/1.1"));
        let mut keep_alive = http11;
        let mut body = Some(0u64);
        let mut content_length: Option<u64> = None;
        for line in lines {
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            let value = value.trim();
            match name.trim().to_ascii_lowercase().as_str() {
                "connection" | "proxy-connection" if connection_forbids_reuse(value) => {
                    keep_alive = false
                }
                "upgrade" => keep_alive = false,
                "transfer-encoding" => body = None,
                // RFC 9112 section 6.3: only plain ASCII digits count -- `+5`, `-0`
                // and embedded spaces are not a length. The head validator already
                // refused such a request, and keeping the rule here means no caller
                // can silently accept one.
                "content-length" if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) => {
                    match value.parse::<u64>() {
                        Ok(n) if content_length.is_none() || content_length == Some(n) => {
                            content_length = Some(n);
                        }
                        _ => body = None,
                    }
                }
                "content-length" => body = None,
                _ => {}
            }
        }
        if let (Some(_), Some(n)) = (body, content_length) {
            body = Some(n);
        }
        Self {
            body,
            keep_alive: keep_alive && body.is_some(),
        }
    }
}

/// A browser-side reader of one request body.
///
/// It hands the pump at most the declared body, so the next request on a keep-alive
/// browser socket stays in the connection's buffer instead of being forwarded into
/// the current stream. Once the body has passed it still polls the socket without
/// consuming: buffered bytes are the next request, an empty buffer is the browser's
/// half-close (`SHUT_WR`) rather than the end of the exchange, since the client
/// still reads the response, and an explicit read error (`RST`) is fatal even after
/// a complete request.
struct RequestBodyReader<'a, R> {
    inner: &'a mut R,
    /// The body bytes still to forward; `None` passes everything through.
    remaining: Option<u64>,
    /// Whether a clean read EOF (`FIN`) has been observed on the browser
    /// socket.
    read_eof_seen: bool,
    /// Whether the browser socket has reported an explicit read error (`RST`).
    socket_error: bool,
}

/// The finding of one non-consuming poll of the browser socket.
enum ClientSocket {
    /// Non-empty bytes are buffered and have not been consumed.
    Data,
    /// The peer has closed its sending half cleanly (`FIN`).
    Eof,
    /// The socket failed with `RST` or another read error.
    Error(std::io::Error),
}

impl<'a, R> RequestBodyReader<'a, R> {
    fn new(inner: &'a mut R, body: Option<u64>) -> Self {
        Self {
            inner,
            remaining: body,
            read_eof_seen: false,
            socket_error: false,
        }
    }

    /// Whether the declared body has gone through in full.
    fn body_done(&self) -> bool {
        self.remaining == Some(0)
    }

    /// The browser vanished while its request was still incomplete, or the socket
    /// failed. A clean half-close after a complete body is not a hang-up, but an
    /// explicit socket error is fatal either way.
    fn browser_gone(&self) -> bool {
        self.socket_error || (self.read_eof_seen && !self.body_done())
    }

    /// Raw access for the early-close drain helpers, which must keep reading the
    /// socket even after the declared request body is complete.
    fn inner_mut(&mut self) -> &mut R {
        self.inner
    }
}

impl<R: AsyncBufRead + Unpin> RequestBodyReader<'_, R> {
    /// Polls the browser socket without consuming a single byte. A buffered next
    /// request or body stays untouched, a clean `FIN` only marks
    /// [`Self::read_eof_seen`], and an explicit read error marks
    /// [`Self::socket_error`] even when the declared body is already complete.
    fn poll_client(&mut self, cx: &mut std::task::Context<'_>) -> std::task::Poll<ClientSocket> {
        use std::task::Poll;
        if self.socket_error {
            return Poll::Ready(ClientSocket::Error(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "browser socket failed",
            )));
        }
        match std::pin::Pin::new(&mut *self.inner).poll_fill_buf(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(available)) => {
                if available.is_empty() {
                    self.read_eof_seen = true;
                    Poll::Ready(ClientSocket::Eof)
                } else {
                    Poll::Ready(ClientSocket::Data)
                }
            }
            Poll::Ready(Err(e)) => {
                self.socket_error = true;
                Poll::Ready(ClientSocket::Error(e))
            }
        }
    }

    /// Whether the client is known to be gone: an explicit socket error always
    /// counts, while a clean EOF counts only while the request is incomplete, with a
    /// `CONNECT` tunnel whose reader passes everything through counted as incomplete
    /// as well.
    fn poll_client_gone(&mut self, cx: &mut std::task::Context<'_>) -> std::task::Poll<bool> {
        use std::task::Poll;
        if self.socket_error {
            return Poll::Ready(true);
        }
        if self.read_eof_seen && !self.body_done() {
            return Poll::Ready(true);
        }
        match self.poll_client(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(ClientSocket::Data) => Poll::Pending,
            Poll::Ready(ClientSocket::Eof) => Poll::Ready(!self.body_done()),
            Poll::Ready(ClientSocket::Error(_)) => Poll::Ready(true),
        }
    }

    /// One non-blocking check of the browser socket; buffered bytes stay untouched,
    /// and a clean `SHUT_WR` after the complete request is not a hang-up.
    async fn hung_up(&mut self) -> bool {
        let probe = std::future::poll_fn(|cx| self.poll_client_gone(cx));
        matches!(
            tokio::time::timeout(std::time::Duration::ZERO, probe).await,
            Ok(true)
        )
    }
}

/// Resolves when the browser is known to be gone; a clean `SHUT_WR` after a
/// complete request, or buffered bytes of the next request, keep it pending.
async fn wait_client_gone<R>(reader: &mut RequestBodyReader<'_, R>)
where
    R: AsyncBufRead + Unpin,
{
    std::future::poll_fn(|cx| match reader.poll_client_gone(cx) {
        std::task::Poll::Ready(true) => std::task::Poll::Ready(()),
        _ => std::task::Poll::Pending,
    })
    .await
}

impl<R: AsyncBufRead + Unpin> tokio::io::AsyncRead for RequestBodyReader<'_, R> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::task::Poll;
        let me = self.get_mut();
        // The declared body is through and the request is complete, so buffered
        // bytes are the next request, and a clean half-close still receives its
        // response; an explicit socket error is fatal even here.
        if me.remaining == Some(0) {
            return match me.poll_client(cx) {
                Poll::Ready(ClientSocket::Error(e)) => Poll::Ready(Err(e)),
                Poll::Ready(ClientSocket::Data)
                | Poll::Ready(ClientSocket::Eof)
                | Poll::Pending => Poll::Pending,
            };
        }
        if me.socket_error {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "browser socket failed",
            )));
        }
        if me.read_eof_seen {
            return Poll::Ready(Ok(()));
        }
        let available = match std::pin::Pin::new(&mut *me.inner).poll_fill_buf(cx) {
            Poll::Ready(Ok(available)) => available,
            Poll::Ready(Err(e)) => {
                me.socket_error = true;
                return Poll::Ready(Err(e));
            }
            Poll::Pending => return Poll::Pending,
        };
        if available.is_empty() {
            me.read_eof_seen = true;
            return Poll::Ready(Ok(())); // An EOF means the browser has closed its sending side.
        }
        let take = match me.remaining {
            None => available.len(),
            Some(n) => available.len().min(usize::try_from(n).unwrap_or(usize::MAX)),
        };
        let take = take.min(buf.remaining());
        buf.put_slice(&available[..take]);
        std::pin::Pin::new(&mut *me.inner).consume(take);
        if let Some(n) = me.remaining.as_mut() {
            *n -= take as u64;
        }
        Poll::Ready(Ok(()))
    }
}

/// The result of waiting for another request's cold-start probe.
enum ProbeWait {
    /// The probe finished, so admission is checked again; the host may now be
    /// warm.
    Signalled,
    /// The probe is stuck past [`COLD_START_WAIT`], so the request dials anyway.
    TimedOut,
    /// The browser hung up, so nothing is worth dialling for it any more.
    BrowserGone,
}

/// The admission decision for one fresh dial after the cold-start wait.
enum ColdAdmission {
    /// The request dials now; the guard is set when it owns the probe.
    Dial(Option<ColdProbe>),
    /// The browser hung up while waiting for the probe.
    BrowserGone,
}

/// Waits for this destination's cold-start probe, bailing out at once when the
/// browser hangs up.
///
/// The subscription was created under the gate lock in [`StreamGate::cold_start`];
/// `enable` registers it with the notifier before the first liveness poll, so a
/// probe that finished in between still wakes this waiter.
async fn wait_for_probe<R>(
    notified: tokio::sync::futures::OwnedNotified,
    reader: &mut RequestBodyReader<'_, R>,
    timeout: std::time::Duration,
) -> ProbeWait
where
    R: AsyncBufRead + Unpin,
{
    tokio::pin!(notified);
    notified.as_mut().enable();
    let deadline = tokio::time::Instant::now() + timeout;
    tokio::select! {
        biased;
        _ = wait_client_gone(reader) => ProbeWait::BrowserGone,
        _ = notified.as_mut() => ProbeWait::Signalled,
        _ = tokio::time::sleep_until(deadline) => ProbeWait::TimedOut,
    }
}

/// Admission for a fresh stream towards a cold destination.
///
/// The first request becomes the probe and dials; the rest wait until it answers,
/// leaving the lease set, tunnels and ECIES session warm, or gives up, in which
/// case the next waiter takes over. A browser that hangs up stops waiting
/// immediately. The `wait` argument is the caller's remaining request budget,
/// capped at [`COLD_START_WAIT`].
async fn cold_start_admission<R>(
    gate: &StreamGate,
    dest: &[u8; 32],
    has_idle_stream: bool,
    reader: &mut RequestBodyReader<'_, R>,
    wait: std::time::Duration,
) -> ColdAdmission
where
    R: AsyncBufRead + Unpin,
{
    let deadline = tokio::time::Instant::now() + COLD_START_WAIT.min(wait);
    loop {
        match gate.cold_start(dest, has_idle_stream) {
            ColdStart::Dial(probe) => return ColdAdmission::Dial(probe),
            ColdStart::Wait(notified) => {
                let left = deadline.saturating_duration_since(tokio::time::Instant::now());
                if left.is_zero() {
                    // The probe is stuck: the request dials anyway, since the stream budget and
                    // the `SYN` pacing still bound the burst.
                    return ColdAdmission::Dial(None);
                }
                match wait_for_probe(notified, reader, left).await {
                    ProbeWait::Signalled => continue,
                    ProbeWait::TimedOut => return ColdAdmission::Dial(None),
                    ProbeWait::BrowserGone => return ColdAdmission::BrowserGone,
                }
            }
        }
    }
}

/// What [`StreamGate::acquire_or_pooled_within`] hands to the caller: either a
/// fresh dial slot or an idle keep-alive stream checked out from the pool.
enum GateGrant {
    Permit(GatePermit),
    Pooled(Arc<StdMutex<Stream>>),
}

/// The result of waiting for a destination stream slot while watching the
/// browser.
enum SlotWait {
    Acquired(GatePermit),
    Pooled(StreamLease),
    Refused(GateAcquireError),
    ClientGone,
}

/// Acquires a destination slot, or a freshly parked keep-alive stream when
/// `pool_hint` is set, aborting as soon as the browser is gone even though the slot
/// wait may last up to `GATE_MAX_WAIT`.
async fn acquire_slot_or_client_gone<R>(
    gate: &StreamGate,
    dest: [u8; 32],
    limit: std::time::Duration,
    reader: &mut RequestBodyReader<'_, R>,
    pool_hint: Option<(&IdleStreamPool, u16)>,
) -> SlotWait
where
    R: AsyncBufRead + Unpin,
{
    tokio::select! {
        biased;
        _ = wait_client_gone(reader) => SlotWait::ClientGone,
        acquired = gate.acquire_or_pooled_within(dest, limit, pool_hint) => match acquired {
            Ok(GateGrant::Permit(permit)) => SlotWait::Acquired(permit),
            Ok(GateGrant::Pooled(stream)) => SlotWait::Pooled(StreamLease::new(stream)),
            Err(reason) => SlotWait::Refused(reason),
        }
    }
}

/// The outcome of waiting for this destination's dial turn.
enum PaceOutcome {
    Paced,
    ClientGone,
    BudgetExpired,
}

/// Waits for the dial pacing, bounded both by the browser's liveness and by what is
/// left of the request budget.
async fn pace_dial_or_abort<R>(
    gate: &StreamGate,
    dest: [u8; 32],
    reader: &mut RequestBodyReader<'_, R>,
    remaining: std::time::Duration,
) -> PaceOutcome
where
    R: AsyncBufRead + Unpin,
{
    let wait = gate.reserve_dial(dest);
    if wait.is_zero() {
        return if reader.hung_up().await {
            PaceOutcome::ClientGone
        } else {
            PaceOutcome::Paced
        };
    }
    let bounded = wait.min(remaining);
    if bounded.is_zero() {
        return PaceOutcome::BudgetExpired;
    }
    tokio::select! {
        biased;
        _ = wait_client_gone(reader) => PaceOutcome::ClientGone,
        _ = tokio::time::sleep(bounded) => {
            if bounded < wait {
                PaceOutcome::BudgetExpired
            } else {
                PaceOutcome::Paced
            }
        }
    }
}

/// The idle keep-alive streams kept per destination and port. The number matches
/// the per-destination stream budget, so a page that ran four streams in parallel
/// can reuse all four for its next burst.
const MAX_IDLE_STREAMS_PER_DESTINATION: usize = MAX_STREAMS_PER_DESTINATION;

/// The idle streams kept across all destinations.
const MAX_IDLE_STREAMS: usize = 64;

/// How long an idle stream is kept for reuse. The window lies below the keep-alive
/// timeouts of common origins, such as 75 s for nginx and 130 s for the reference
/// tunnel, and long enough that a page's resources keep finding its stream parked;
/// the longer a stream sits, the likelier its origin has already dropped it, and a
/// window that is too short turns every request into a fresh dial.
const IDLE_STREAM_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// First-response patience for a stream taken from the pool. Such a stream
/// completed its handshake and delivered its first response long ago, so silence
/// after a request on it means the origin dropped the keep-alive rather than that
/// the site is slow; waiting the full [`FIRST_RESPONSE_TIMEOUT_SECS`] would freeze
/// the request.
const REUSED_FIRST_BYTE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// The first-response budget of one attempt: the request's remaining budget,
/// shortened to a fresh dial's backstop and, on a reused stream, to
/// [`REUSED_FIRST_BYTE_TIMEOUT`].
fn first_byte_budget(remaining: std::time::Duration, reused: bool) -> std::time::Duration {
    let backstop = std::time::Duration::from_secs(FIRST_RESPONSE_TIMEOUT_SECS);
    let budget = remaining.min(backstop);
    if reused {
        budget.min(REUSED_FIRST_BYTE_TIMEOUT)
    } else {
        budget
    }
}

/// The time left before the request's wall-clock deadline, or `None` once it has
/// expired.
fn request_budget_remaining(
    deadline: std::time::Instant,
    now: std::time::Instant,
) -> Option<std::time::Duration> {
    let remaining = deadline.saturating_duration_since(now);
    (!remaining.is_zero()).then_some(remaining)
}

/// A slot wait never exceeds [`GATE_MAX_WAIT`], nor what is left of the
/// request's own budget.
fn gate_wait_limit(remaining: std::time::Duration) -> std::time::Duration {
    GATE_MAX_WAIT.min(remaining)
}

/// The period at which the background sweep closes expired idle streams.
const IDLE_SWEEP_PERIOD: std::time::Duration = std::time::Duration::from_secs(10);

/// How long a browser socket may sit idle between two requests before the proxy
/// closes it. Browsers retry an idempotent request themselves when a reused
/// connection turns out to be closed.
const CLIENT_KEEPALIVE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// A finished stream may carry the next request when it is still `Open`, neither
/// side having closed or reset it, and nothing unread waits in it, since data
/// that arrived while idle (a `408`, a stray byte) would be taken for the next
/// response.
fn stream_is_reusable(stream: &Arc<StdMutex<Stream>>) -> bool {
    match stream.lock() {
        Ok(st) => {
            st.status == i2p_streaming::stream::StreamStatus::Open
                && st.receive_queue.iter().all(|p| p.payload_len() == 0)
        }
        Err(_) => false,
    }
}

fn close_stream(stream: &Arc<StdMutex<Stream>>) {
    if let Ok(mut st) = stream.lock() {
        st.close();
    }
}

struct IdleStream {
    stream: Arc<StdMutex<Stream>>,
    since: std::time::Instant,
}

/// A parked stream copied out of the pool for a sweep, recorded as
/// `(key, handle, age)`.
type SweepEntry = (([u8; 32], u16), Arc<StdMutex<Stream>>, std::time::Instant);

/// A stale parked stream selected for removal, recorded as `(key, handle)`.
type StaleEntry = (([u8; 32], u16), Arc<StdMutex<Stream>>);

#[derive(Default)]
struct IdlePoolInner {
    /// The parked streams per `(destination, port)`, oldest first.
    idle: std::collections::HashMap<([u8; 32], u16), std::collections::VecDeque<IdleStream>>,
    total: usize,
    /// The count of fresh outgoing streams the proxy has opened.
    opened: u64,
    /// When each fresh stream was opened; test-only, so the gate's `SYN` pacing can
    /// be observed without a fake clock.
    #[cfg(test)]
    open_times: Vec<std::time::Instant>,
}

impl IdlePoolInner {
    /// Removes the globally oldest idle stream.
    fn pop_oldest(&mut self) -> Option<Arc<StdMutex<Stream>>> {
        let key = *self
            .idle
            .iter()
            .filter_map(|(k, q)| q.front().map(|e| (k, e.since)))
            .min_by_key(|(_, since)| *since)?
            .0;
        let queue = self.idle.get_mut(&key)?;
        let entry = queue.pop_front()?;
        if queue.is_empty() {
            self.idle.remove(&key);
        }
        self.total -= 1;
        Some(entry.stream)
    }
}

/// The per-destination pool of idle HTTP keep-alive streams.
///
/// Every proxied request used to open its own stream, a `SYN` round trip through
/// two tunnel pairs before the first request byte and one more connection counted
/// against us by the origin's per-source throttler. A stream whose response ended
/// exactly on its framed body, with neither side asking to close, is parked here
/// and handed to the next request for the same destination and port.
///
/// The pool never awaits while it holds its lock; streams leaving it are closed
/// (`FIN`) outside the lock.
#[derive(Clone, Default)]
pub struct IdleStreamPool {
    inner: Arc<StdMutex<IdlePoolInner>>,
}

impl IdleStreamPool {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, IdlePoolInner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Opens a fresh outgoing stream and counts it, so that reuse is observable.
    async fn open(
        &self,
        streaming: &Arc<Mutex<StreamingDestination>>,
        dest: [u8; 32],
        port: u16,
    ) -> Option<Arc<StdMutex<Stream>>> {
        self.open_within(streaming, dest, port, AUX_LOCK_TIMEOUT).await
    }

    /// [`Self::open`] with an explicit bound on the endpoint lock, so that a
    /// stalled streaming endpoint cannot pin the request handler forever.
    async fn open_within(
        &self,
        streaming: &Arc<Mutex<StreamingDestination>>,
        dest: [u8; 32],
        port: u16,
        lock_limit: std::time::Duration,
    ) -> Option<Arc<StdMutex<Stream>>> {
        // Stamped before the endpoint lock is taken: the pacing test measures when
        // the dial left `pace_dial`, not how long a loaded endpoint took to answer
        // (discipline).
        #[cfg(test)]
        let opened_at = std::time::Instant::now();
        let mut endpoint = match tokio::time::timeout(lock_limit, streaming.lock()).await {
            Ok(endpoint) => endpoint,
            Err(_) => {
                warn!("HTTP proxy: streaming endpoint lock wait timed out");
                return None;
            }
        };
        {
            let mut inner = self.lock();
            inner.opened += 1;
            #[cfg(test)]
            inner.open_times.push(opened_at);
        }
        Some(endpoint.create_outgoing_stream(dest, port))
    }

    /// The number of fresh streams opened so far.
    fn opened(&self) -> u64 {
        self.lock().opened
    }

    /// The time at which each fresh stream was opened (see
    /// [`IdlePoolInner::open_times`]).
    #[cfg(test)]
    fn open_times(&self) -> Vec<std::time::Instant> {
        self.lock().open_times.clone()
    }

    /// The number of idle streams currently parked.
    fn idle_count(&self) -> usize {
        self.lock().total
    }

    /// A parked stream towards `dest:port` exists, so the host recently proved
    /// reachable and a fresh dial needs no cold-start probe.
    fn has_idle(&self, dest: [u8; 32], port: u16) -> bool {
        let inner = self.lock();
        inner
            .idle
            .get(&(dest, port))
            .is_some_and(|queue| !queue.is_empty())
    }

    /// The most recently parked live stream towards `dest:port`. Expired and dead
    /// entries met along the way are closed and dropped.
    fn checkout(&self, dest: [u8; 32], port: u16) -> Option<Arc<StdMutex<Stream>>> {
        let mut discarded = Vec::new();
        let mut found = None;
        loop {
            // Only the entry's age is judged under the pool lock: liveness takes
            // the stream mutex, which every pump on the connection also takes, so
            // checking it here would stall every other proxied request behind one
            // busy stream.
            let entry = {
                let mut inner = self.lock();
                let entry = inner.idle.get_mut(&(dest, port)).and_then(|q| q.pop_back());
                if entry.is_some() {
                    inner.total -= 1;
                }
                if inner
                    .idle
                    .get(&(dest, port))
                    .is_some_and(|queue| queue.is_empty())
                {
                    inner.idle.remove(&(dest, port));
                }
                entry
            };
            let Some(entry) = entry else { break };
            if entry.since.elapsed() < IDLE_STREAM_TIMEOUT && stream_is_reusable(&entry.stream) {
                found = Some(entry.stream);
                break;
            }
            discarded.push(entry.stream);
        }
        if !discarded.is_empty()
            && i2p_metrics::diag::is_enabled(i2p_metrics::DiagGroup::ClientProxy)
        {
            i2p_metrics::METRICS
                .http_stream_stale
                .add(discarded.len() as u64);
        }
        for stream in &discarded {
            close_stream(stream);
        }
        // `http_stream_reused` is booked by the request path once the answer
        // arrives, since handing a stream out is not yet a reuse -- the origin may
        // have dropped it while it sat parked.
        found
    }

    /// Parks a finished stream for the next request towards `dest:port`. The oldest
    /// idle stream of the destination, or of the whole pool, makes room when a cap is
    /// reached.
    fn put(&self, dest: [u8; 32], port: u16, stream: Arc<StdMutex<Stream>>) {
        let mut evicted = Vec::new();
        {
            let mut inner = self.lock();
            let queue = inner.idle.entry((dest, port)).or_default();
            if queue.len() >= MAX_IDLE_STREAMS_PER_DESTINATION {
                if let Some(old) = queue.pop_front() {
                    evicted.push(old.stream);
                }
            }
            queue.push_back(IdleStream {
                stream,
                since: std::time::Instant::now(),
            });
            inner.total = inner.total + 1 - evicted.len();
            while inner.total > MAX_IDLE_STREAMS {
                match inner.pop_oldest() {
                    Some(old) => evicted.push(old),
                    None => break,
                }
            }
        }
        if i2p_metrics::diag::is_enabled(i2p_metrics::DiagGroup::ClientProxy) {
            i2p_metrics::METRICS.http_stream_pooled.inc();
        }
        for stream in &evicted {
            close_stream(stream);
        }
    }

    /// Closes every idle stream that expired or died while parked, counting each as
    /// stale: most streams leave the pool here, so an uncounted sweep understates
    /// how often the keep-alive guess was wrong.
    fn sweep(&self) {
        // Liveness is judged outside the pool lock, since `stream_is_reusable` takes
        // the stream mutex that every pump on the connection also takes, but on a
        // snapshot of clones, so the live entries stay in their queues. Draining the
        // queues once made a concurrent `checkout` or `has_idle` see an empty pool and
        // open an extra `SYN`, and re-inserting the survivors at the back inverted the
        // LIFO order on which `checkout` relies.
        let snapshot: Vec<SweepEntry> = {
            let inner = self.lock();
            inner
                .idle
                .iter()
                .flat_map(|(key, queue)| {
                    queue
                        .iter()
                        .map(|entry| (*key, Arc::clone(&entry.stream), entry.since))
                })
                .collect()
        };
        let stale: Vec<StaleEntry> = snapshot
            .into_iter()
            .filter(|(_, stream, since)| {
                since.elapsed() >= IDLE_STREAM_TIMEOUT || !stream_is_reusable(stream)
            })
            .map(|(key, stream, _)| (key, stream))
            .collect();
        if stale.is_empty() {
            return;
        }
        // Exactly the judged entries are removed (a concurrent `checkout` may have taken
        // one already, in which case it is no longer in the queue and must not be closed
        // here), and the per-destination order of the survivors is kept.
        let mut removed = Vec::new();
        {
            let mut inner = self.lock();
            for (key, stream) in stale {
                let mut gone = false;
                {
                    let Some(queue) = inner.idle.get_mut(&key) else {
                        continue;
                    };
                    if let Some(pos) = queue.iter().position(|e| Arc::ptr_eq(&e.stream, &stream)) {
                        queue.remove(pos);
                        gone = true;
                    }
                    if queue.is_empty() {
                        inner.idle.remove(&key);
                    }
                }
                if gone {
                    inner.total = inner.total.saturating_sub(1);
                    removed.push(stream);
                }
            }
        }
        if !removed.is_empty()
            && i2p_metrics::diag::is_enabled(i2p_metrics::DiagGroup::ClientProxy)
        {
            i2p_metrics::METRICS
                .http_stream_stale
                .add(removed.len() as u64);
        }
        for stream in &removed {
            close_stream(stream);
        }
    }

    /// Runs `Self::sweep` every `IDLE_SWEEP_PERIOD` for as long as the pool
    /// exists.
    pub fn spawn_sweeper(&self) {
        let weak = Arc::downgrade(&self.inner);
        tokio::spawn(async move {
            let mut every = tokio::time::interval(IDLE_SWEEP_PERIOD);
            every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                every.tick().await;
                let Some(inner) = weak.upgrade() else { break };
                IdleStreamPool { inner }.sweep();
            }
        });
    }
}

/// The `Retry-After` seconds when `head` is a `429` response.
///
/// The reference streaming layer answers an over-limit destination with exactly
/// `HTTP/1.1 429 Denied` and `Retry-After: 900`, and the same message appeared in
/// the browser against `stats.i2p` on 2026-11-27, which is also the proof that the
/// destination had been reachable all along.
fn throttled_retry_after(head: &[u8]) -> Option<u64> {
    let text = String::from_utf8_lossy(head);
    let first = text.lines().next().unwrap_or("");
    // The status code is its own token: ` 429` as a substring would also match
    // `4290` or a reason phrase that merely contains the digits.
    if first.split_whitespace().nth(1) != Some("429") {
        return None;
    }
    for line in text.lines() {
        let lower = line.to_ascii_lowercase();
        if let Some(v) = lower.strip_prefix("retry-after:") {
            if let Ok(secs) = v.trim().parse::<u64>() {
                // An origin must not lock its own destination out for longer than
                // the router is willing to wait.
                return Some(secs.min(MAX_RETRY_AFTER_SECS));
            }
        }
    }
    Some(DEFAULT_RETRY_AFTER_SECS)
}

/// The seconds left before the destination's connect backoff must refuse this
/// request, or `None` when the request may proceed.
///
/// The refusal is not `blocked_secs`: a destination that carried a connect moments
/// ago keeps taking new ones, so one failed parallel `SYN` does not cut off the
/// page that is loading.
pub(crate) async fn destination_backoff_secs(
    dest_ctx: &Option<Arc<Mutex<DestinationContext>>>,
    hash: &[u8; 32],
) -> Option<u64> {
    destination_backoff_secs_within(dest_ctx, hash, AUX_LOCK_TIMEOUT).await
}

/// [`destination_backoff_secs`] with an explicit bound on the context lock.
async fn destination_backoff_secs_within(
    dest_ctx: &Option<Arc<Mutex<DestinationContext>>>,
    hash: &[u8; 32],
    lock_limit: std::time::Duration,
) -> Option<u64> {
    let ctx = dest_ctx.as_ref()?;
    let guard = match tokio::time::timeout(lock_limit, ctx.lock()).await {
        Ok(guard) => guard,
        Err(_) => {
            warn!("Proxy: destination context lock wait timed out; skipping backoff check");
            return None;
        }
    };
    guard.should_refuse_connect(hash, crate::destination::current_time_secs())
}

/// Clears the destination's failure streak after an answer, bounded so that a
/// stalled context lock cannot pin the handler once the response is done.
async fn note_connect_success(
    dest_ctx: &Option<Arc<Mutex<DestinationContext>>>,
    hash: &[u8; 32],
) {
    let Some(ctx) = dest_ctx.as_ref() else {
        return;
    };
    match tokio::time::timeout(AUX_LOCK_TIMEOUT, ctx.lock()).await {
        Ok(mut guard) => guard.note_connect_success(hash),
        Err(_) => warn!("HTTP proxy: destination context lock wait timed out after answer"),
    }
}

/// Whether the browser socket may carry another request after the current
/// one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AfterRequest {
    /// The response ended on its framed last byte and neither side asked to close,
    /// so the proxy waits for the browser's next request.
    KeepAlive,
    /// The browser socket is closed.
    Close,
}

/// One proxied client connection: a sequence of requests for as long as the browser
/// keeps the socket alive (HTTP persistent connection).
#[allow(clippy::too_many_arguments)]
async fn handle_client(
    tcp: TcpStream,
    streaming: Arc<Mutex<StreamingDestination>>,
    lookup_cb: Option<LookupCb>,
    ctx: JumpCtx,
    gate: StreamGate,
    dest_ctx: Option<Arc<Mutex<DestinationContext>>>,
    pool: IdleStreamPool,
    requests: RequestActivity,
) -> Result<()> {
    use tokio::io::AsyncBufReadExt;
    let (r, mut w) = tcp.into_split();
    let mut reader = BufReader::new(r);
    let mut served = 0u64;
    // One pair per browser connection: every keep-alive request reuses it instead
    // of zeroing `2 x READ_CHUNK` again.
    let mut buffers = PumpBuffers::new();
    loop {
        if served > 0 {
            // Between two requests the browser owes us nothing: an EOF, an error or a long
            // silence simply ends the connection, without the `408` that a stalled *head*
            // receives. Nothing is consumed here, since the head reader below takes the
            // bytes from the buffer.
            match tokio::time::timeout(CLIENT_KEEPALIVE_TIMEOUT, reader.fill_buf()).await {
                Ok(Ok(buf)) if !buf.is_empty() => {}
                _ => return Ok(()),
            }
        }
        served += 1;
        let next = match handle_request(
            &mut reader,
            &mut w,
            &streaming,
            &lookup_cb,
            &ctx,
            &gate,
            &dest_ctx,
            &pool,
            &requests,
            &mut buffers,
        )
        .await
        {
            Ok(next) => next,
            Err(e) => {
                // An error return is the third way a request can end without a
                // framed body: it is counted apart from a timeout.
                i2p_metrics::METRICS.http_requests_failed.inc();
                return Err(e);
            }
        };
        if next == AfterRequest::Close {
            return Ok(());
        }
        debug!(served, "HTTP proxy: keeping the browser connection open");
    }
}

/// Reads one HTTP request head, up to and including the blank line.
///
/// It works on whole buffered slices (`fill_buf` and `consume`) instead of one
/// `.await` per byte: the old loop cost up to `MAX_HEAD` wake-ups for a head a
/// browser sends in a single segment. Only the head bytes are consumed, so a body
/// that arrived in the same segment stays in `reader`. `Ok(None)` means the peer
/// closed before the blank line arrived.
async fn read_request_head<R>(reader: &mut R) -> Result<Option<Vec<u8>>>
where
    R: tokio::io::AsyncBufRead + Unpin,
{
    let mut head: Vec<u8> = Vec::new();
    // The length of the current line seen so far, in case it spans deliveries.
    let mut line_len = 0usize;
    loop {
        let mut consumed = 0usize;
        let mut done = false;
        let mut eof = false;
        {
            let available = reader.fill_buf().await?;
            if available.is_empty() {
                eof = true;
            } else {
                while consumed < available.len() {
                    let rest = &available[consumed..];
                    let Some(nl) = rest.iter().position(|&b| b == b'\n') else {
                        line_len += rest.len();
                        if line_len > MAX_HEAD_LINE {
                            anyhow::bail!("header line too long");
                        }
                        head.extend_from_slice(rest);
                        consumed = available.len();
                        if head.len() > MAX_HEAD {
                            anyhow::bail!("request head too large");
                        }
                        break;
                    };
                    line_len += nl;
                    if line_len > MAX_HEAD_LINE {
                        anyhow::bail!("header line too long");
                    }
                    head.extend_from_slice(&rest[..=nl]);
                    consumed += nl + 1;
                    if head.len() > MAX_HEAD {
                        anyhow::bail!("request head too large");
                    }
                    // The terminator is judged on the accumulated bytes, not on the current
                    // delivery: a segment split between a header line and its CRLF once made the
                    // bare `\r\n` look like the blank line, truncating the head and leaving the
                    // rest of it to be read as the body or the next request.
                    let seen = head.as_slice();
                    if seen.ends_with(b"\r\n\r\n")
                        || seen.ends_with(b"\n\n")
                        || seen == b"\r\n"
                        || seen == b"\n"
                    {
                        done = true;
                        break;
                    }
                    line_len = 0;
                }
            }
        }
        if eof {
            return Ok(None);
        }
        reader.consume(consumed);
        if done {
            return Ok(Some(head));
        }
    }
}

/// The RFC 9112 violations that make a request head unforwardable.
///
/// The proxy sanitizes and frames a head by splitting it on `\r\n`, while
/// [`read_request_head`] also finds a bare-`LF` boundary. A raw local client could
/// therefore send `X: a\nUser-Agent: real\nTransfer-Encoding: chunked`, one header
/// for the sanitizer and three for an origin that accepts bare `LF`, and so slip
/// its real fingerprint past the filter or desynchronise the body framing on a
/// keep-alive stream (RFC 9112).
///
/// `Content-Length` must be plain ASCII digits, and repeated values must agree
/// (section 6.3): `+5`, `-0`, `5 5`, an out-of-range number or `1`/`2` duplicates
/// are rejected. A header field with whitespace before its colon and an obsolete
/// line fold are refused as well (section 5.1), since both let the proxy and the
/// origin disagree about where a field name or value ends.
fn request_head_violation(head: &[u8]) -> Option<&'static str> {
    // Every line ends with CRLF: there is no bare LF and no CR outside a pair.
    let mut i = 0;
    while i < head.len() {
        match head[i] {
            b'\r' if head.get(i + 1) == Some(&b'\n') => i += 2,
            b'\r' | b'\n' => return Some("bare CR or LF in the request head"),
            _ => i += 1,
        }
    }
    let mut content_length: Option<u64> = None;
    for line in head.split(|&b| b == b'\n').skip(1) {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            break;
        }
        // RFC 9112 section 5.1: an obs-fold, a line starting with SP or HTAB, is not a
        // field of its own, and rejecting it avoids folding-based ambiguity.
        if line.first().is_some_and(|b| *b == b' ' || *b == b'\t') {
            return Some("obsolete line folding in the request head");
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            continue;
        };
        // RFC 9112 section 5.1: whitespace between a field name and the colon is a
        // `400`, not part of the name.
        if line[..colon]
            .last()
            .is_some_and(|b| *b == b' ' || *b == b'\t')
        {
            return Some("whitespace before a header colon");
        }
        if !line[..colon]
            .trim_ascii()
            .eq_ignore_ascii_case(b"content-length")
        {
            continue;
        }
        let value = line[colon + 1..].trim_ascii();
        if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
            return Some("invalid Content-Length");
        }
        let Ok(text) = std::str::from_utf8(value) else {
            return Some("invalid Content-Length");
        };
        let Ok(n) = text.parse::<u64>() else {
            return Some("Content-Length out of range");
        };
        match content_length {
            Some(previous) if previous != n => return Some("conflicting Content-Length"),
            _ => content_length = Some(n),
        }
    }
    None
}

/// Decrements the running-request gauge on every exit from [`handle_request`],
/// including a task cancelled with its browser socket.
struct ActiveRequestGuard;

impl ActiveRequestGuard {
    fn new() -> Self {
        i2p_metrics::METRICS.http_requests_active.inc();
        Self
    }
}

impl Drop for ActiveRequestGuard {
    fn drop(&mut self) {
        i2p_metrics::METRICS.http_requests_active.dec();
    }
}

/// Serves one request on a browser connection.
#[allow(clippy::too_many_arguments)]
async fn handle_request(
    reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
    w: &mut tokio::net::tcp::OwnedWriteHalf,
    streaming: &Arc<Mutex<StreamingDestination>>,
    lookup_cb: &Option<LookupCb>,
    ctx: &JumpCtx,
    gate: &StreamGate,
    dest_ctx: &Option<Arc<Mutex<DestinationContext>>>,
    pool: &IdleStreamPool,
    requests: &RequestActivity,
    buffers: &mut PumpBuffers,
) -> Result<AfterRequest> {
    // Reads the request head, up to the blank line. The read is bounded, since a
    // peer that opens the connection and then dribbles header bytes would otherwise
    // keep the task and its file descriptor alive forever; everything after the
    // head is the unbounded data phase.
    let head = match tokio::time::timeout(HEAD_READ_TIMEOUT, read_request_head(reader)).await {
        Ok(Ok(Some(head))) => head,
        Ok(Ok(None)) => return Ok(AfterRequest::Close),
        Ok(Err(e)) => return Err(e),
        Err(_) => {
            warn!("HTTP proxy: request head timed out");
            i2p_metrics::METRICS.http_requests_timeout.inc();
            let _ = write_response_bounded(
                w,
                b"HTTP/1.1 408 Request Timeout\r\nContent-Length: 0\r\n\r\n",
            )
            .await;
            graceful_close_early(reader, w).await;
            return Ok(AfterRequest::Close);
        }
    };
    // A head whose framing the proxy and the origin could read differently is
    // refused here, before the sanitizer: `read_request_head` accepts a bare `LF`
    // as a line boundary, and an origin that accepts one too would see a different
    // set of headers than the filter does.
    if let Some(reason) = request_head_violation(&head) {
        warn!(reason, "HTTP proxy: malformed request head; answering 400");
        let _ = write_response_bounded(
            w,
            b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n",
        )
        .await;
        graceful_close_early(reader, w).await;
        return Ok(AfterRequest::Close);
    }

    let head_str = String::from_utf8_lossy(&head).to_string();
    let mut parts = head_str.split("\r\n");
    let request_line = parts.next().unwrap_or_default().to_string();
    let mut tokens = request_line.split_whitespace();
    let method = tokens.next().unwrap_or_default().to_string();
    let target = tokens.next().unwrap_or_default().to_string();
    let version = tokens.next().unwrap_or_default();
    if method.is_empty() || target.is_empty() {
        let _ = write_response_bounded(
            w,
            b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n",
        )
        .await;
        graceful_close_early(reader, w).await;
        return Ok(AfterRequest::Close);
    }
    // A 1.0 request is forwarded as 1.0, so that an origin does not answer it with
    // `Transfer-Encoding: chunked`, which the client cannot parse (RFC 9112).
    // Anything else is treated as HTTP/1.1.
    let forward_version = if version.eq_ignore_ascii_case("HTTP/1.0") {
        "HTTP/1.0"
    } else {
        "HTTP/1.1"
    };
    // From here on this is one request the proxy owns: the lifecycle counters and
    // the tail histograms in `latency` count outcomes against it, so a request that
    // never finishes cannot improve the completed distribution. The guard makes the
    // "currently running" gauge exact on every exit below, whether an early return,
    // an error `?`, or a task cancelled with the browser socket.
    //
    // End-to-end TTFB starts here and is recorded only when an origin response byte
    // is actually delivered to the browser (`capture.first_write_at()`), so local
    // refusals (400, 429, 500 and 503) and 504 gateway timeouts never pollute the
    // origin latency distribution.
    let (diag_proxy, diag_epoch) =
        if let Some(_g) =
            i2p_metrics::diag::DiagWriteGuard::try_enter(i2p_metrics::DiagGroup::ClientProxy)
        {
            i2p_metrics::METRICS.http_requests_started.inc();
            (
                true,
                Some(i2p_metrics::diag::active_epoch(
                    i2p_metrics::DiagGroup::ClientProxy,
                )),
            )
        } else {
            (false, None)
        };
    let diag_enter_if_same_epoch = |captured: Option<u64>| {
        let epoch = captured?;
        let guard =
            i2p_metrics::diag::DiagWriteGuard::try_enter(i2p_metrics::DiagGroup::ClientProxy)?;
        (i2p_metrics::diag::active_epoch(i2p_metrics::DiagGroup::ClientProxy) == epoch)
            .then_some(guard)
    };
    let request_started_at = diag_proxy.then(std::time::Instant::now);
    let _active = ActiveRequestGuard::new();
    let mut stage = requests.guard(RequestStage::Resolve);

    // Resolves the `(host, port)` pair, the path to forward, an optional
    // `i2paddresshelper` jump destination, and whether the target was in absolute
    // form, which decides the forwarded `Host` below.
    let (host_port, path, helper, absolute) = if method == "CONNECT" {
        (target.clone(), String::new(), None, false)
    } else if let Some((host_port, path)) = absolute_uri_target(&target) {
        let (helper, path) = extract_address_helper(&path);
        (host_port.to_string(), path, helper, true)
    } else if target.starts_with('/') {
        // Transparent-proxy origin form: the destination comes from the `Host`
        // header.
        let Some(host) = host_header(&head_str) else {
            let _ = write_response_bounded(
                w,
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n\
                  Can't detect destination host from request\r\n",
            )
            .await;
            graceful_close_early(reader, w).await;
            return Ok(AfterRequest::Close);
        };
        let (helper, path) = extract_address_helper(&target);
        (host, path, helper, false)
    } else {
        let _ = write_response_bounded(
            w,
            b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n\
              proxy accepts absolute http:// URIs or CONNECT\r\n",
        )
        .await;
        graceful_close_early(reader, w).await;
        return Ok(AfterRequest::Close);
    };

    // The request's own framing decides what may be reused afterwards, when a
    // browser hang-up is unambiguous, and which body goes into the stream.
    let request = RequestFraming::parse(&head_str);
    // A request that carries a body is never repeated and never rides a pooled
    // stream: the one body is read out of the browser socket once, so the repeat
    // that a dead pooled stream needs would reach the origin without it. Only a
    // bodiless safe request may be retried.
    let repeatable = is_safe_method(&method) && request.body == Some(0);

    let (host, mut port) = split_host_port(&host_port);
    if port == 0 && method != "CONNECT" {
        port = 80; // A non-CONNECT request defaults to the well-known port.
    }

    // Address-helper and jump flow: a verified `?i2paddresshelper=` registers the
    // name in the local address book behind confirm and update pages with the
    // referer protection, and the request continues only once the record matches the
    // helper, with the browser reloading the cleaned URL after clicking through.
    if let Some(h) = &helper {
        let full_url = format!("http://{}{}", host_port, path);
        let referer = referer_host(&head_str);
        match address_helper_action(
            &host,
            &full_url,
            &h.jump,
            h.confirm,
            referer.as_deref(),
            ctx,
        ) {
            HelperAction::Redirect { location } => {
                let response = format!(
                    "HTTP/1.1 302 Found\r\nLocation: {location}\r\n\
                     Content-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = write_response_bounded(w, response.as_bytes()).await;
                graceful_close_early(reader, w).await;
                return Ok(AfterRequest::Close);
            }
            HelperAction::Page { title, body } => {
                send_error_page(w, &title, &body).await;
                graceful_close_early(reader, w).await;
                return Ok(AfterRequest::Close);
            }
        }
    }

    let resolve_started = diag_proxy.then(std::time::Instant::now);
    let direct_hash = resolve_destination_wait(&host, lookup_cb, ASYNC_RESOLVE_WAIT).await;
    let (hash, dial_port, via_outproxy) = if let Some(h) = direct_hash {
        (h, port, false)
    } else if !is_i2p_host(&host) && !ctx.outproxies.is_empty() {
        if is_blocked_outproxy_target(&host) {
            warn!(host = %host, "HTTP proxy: refusing to route local target to outproxy");
            send_error_page(
                w,
                "Proxy error: Forbidden target",
                "<p>Loopback and link-local hosts cannot be routed through an I2P outproxy.</p>",
            )
            .await;
            graceful_close_early(reader, w).await;
            return Ok(AfterRequest::Close);
        }
        let outproxy = select_outproxy(&ctx.outproxies, &host).expect("non-empty outproxies");
        let out_hash = resolve_destination_wait(&outproxy.host, lookup_cb, ASYNC_RESOLVE_WAIT).await;
        match out_hash {
            Some(h) => {
                debug!(
                    host = %host,
                    outproxy = %outproxy.host,
                    outproxy_port = outproxy.port,
                    "HTTP proxy: routing clearnet request via I2P outproxy"
                );
                (h, outproxy.port, true)
            }
            None => {
                warn!(
                    outproxy = %outproxy.host,
                    "HTTP proxy: configured outproxy destination is not resolvable"
                );
                let body = format!(
                    "<p>Configured outproxy <code>{}</code> could not be resolved in the addressbook.</p>",
                    escape_html(&outproxy.host)
                );
                send_error_page(w, "Proxy error: Outproxy not found", &body).await;
                graceful_close_early(reader, w).await;
                return Ok(AfterRequest::Close);
            }
        }
    } else {
        if let Some(started) = resolve_started {
            if let Some(_g) = diag_enter_if_same_epoch(diag_epoch) {
                i2p_metrics::METRICS
                    .http_resolve
                    .note_us(started.elapsed().as_micros() as u64);
            }
        }
        warn!("HTTP proxy: destination not resolvable");
        // When the host is not found, the page suggests the jump services.
        let body = if !is_i2p_host(&host) {
            "<p>Clearnet host requested, but no HTTP outproxy is configured (set <code>http_proxy_outproxy</code> in Settings).</p>".to_string()
        } else {
            format!(
                "<p>Remote host not found in the router's addressbook</p>\n{}",
                jump_links_html(&host, &ctx.jump_servers)
            )
        };
        send_error_page(w, "Proxy error: Host not found", &body).await;
        graceful_close_early(reader, w).await;
        return Ok(AfterRequest::Close);
    };
    if let Some(started) = resolve_started {
        if let Some(_g) = diag_enter_if_same_epoch(diag_epoch) {
            i2p_metrics::METRICS
                .http_resolve
                .note_us(started.elapsed().as_micros() as u64);
        }
    }

    // Proposal 166: when host-isolated proxy identities are enabled, the request
    // switches to the destination and pool dedicated to this I2P destination, or to
    // the dedicated outproxy identity for clearnet requests.
    let isolated_identity = if let Some(provider) = &ctx.identity_provider {
        let key = if via_outproxy {
            ProxyIsolationKey::Outproxy(hash)
        } else {
            ProxyIsolationKey::I2pDestination(hash)
        };
        Some(provider(key).await)
    } else {
        None
    };
    let streaming = isolated_identity
        .as_ref()
        .map(|id| &id.streaming)
        .unwrap_or(streaming);
    let dest_ctx = isolated_identity
        .as_ref()
        .map(|id| &id.dest_ctx)
        .unwrap_or(dest_ctx);
    let gate = isolated_identity
        .as_ref()
        .map(|id| &id.gate)
        .unwrap_or(gate);
    let pool = isolated_identity
        .as_ref()
        .map(|id| &id.pool)
        .unwrap_or(pool);

    // Rewrites the request line with sanitized headers: direct I2P requests use
    // origin form, while clearnet requests forwarded to an HTTP outproxy keep
    // absolute-URI form so that the outproxy knows the clearnet target.
    let rewritten_head = if method == "CONNECT" {
        None
    } else {
        let rest_headers = head_str.split_once("\r\n").map(|x| x.1).unwrap_or_default();
        let req_target = if via_outproxy {
            format!("http://{}{}", host_port, path)
        } else {
            path.clone()
        };
        let mut rebuilt = format!(
            "{} {} {}\r\n{}",
            method, req_target, forward_version, rest_headers
        );
        if absolute || via_outproxy {
            // RFC 9112 section 3.2.2: for an absolute-URI target the authority is
            // the host that gets dialled, not whatever the client wrote in `Host`;
            // the origin must see the same name, and the `Referer` and `Origin`
            // checks below must use it too.
            rebuilt = force_host_header(&rebuilt, &host_port);
        }
        Some(sanitize_request_head(&rebuilt))
    };

    let port = dial_port;
    debug!(host = %host, port, via_outproxy, ?hash, "HTTP proxy: opening I2P stream");

    // The request's total wall-clock budget starts before the per-destination
    // queue: queueing, the cold-start probe, dial pacing and the first response
    // byte all share one deadline. `CONNECT` receives the same first-response
    // budget as a non-retryable request.
    let (attempts, budget) = absolute_uri_budget(&method, repeatable);
    let deadline = std::time::Instant::now() + budget;
    // One reader for every wait and every attempt: retries never forward a body
    // twice, and liveness checks never consume buffered bytes.
    let mut body_reader = RequestBodyReader::new(
        reader,
        if method == "CONNECT" {
            None
        } else {
            request.body
        },
    );

    // A destination that answered `429` asked us to come back later
    // (`Retry-After`); the proxy honours that request instead of reopening the stream
    // and making the server's per-source counters worse.
    if let Some(wait_ms) = gate.blocked_for_ms(&hash) {
        return refuse_throttled(body_reader.inner_mut(), w, wait_ms).await;
    }
    // Refuses early while the destination is inside its connect-backoff window:
    // every further connection is counted against us by the remote site's
    // per-source throttler, which answers `429 Retry-After: 86400` once we overdo
    // it (measured on `stormycloud.i2p`), so retrying now only extends the ban. A
    // connect that succeeded seconds ago wins over the window: the site is alive
    // and the rest of its page is still loading.
    if let Some(secs) = destination_backoff_secs(dest_ctx, &hash).await {
        return refuse_backoff(body_reader.inner_mut(), w, secs).await;
    }
    // Budgets the streams we keep open towards this destination: a page with 20
    // resources must not turn into 20 simultaneous `SYN`s.
    //
    // A parked stream is taken out of the pool *here*, atomically. The right to
    // skip the destination's slot belongs to the request that actually holds a live
    // stream -- such a request sends no `SYN` at all, so queueing it for up to
    // `GATE_MAX_WAIT` behind the destination's busy streams would only let the
    // parked one expire unused. Seeing one parked is not enough: the origin may
    // have dropped it, or a sibling may have taken it, and then the dial needs a
    // real slot of its own. A request with a body never rides a parked stream,
    // since its one repeat would arrive at the origin without the body.
    let mut parked = if repeatable {
        pool.checkout(hash, port).map(StreamLease::new)
    } else {
        None
    };
    let mut permit: Option<GatePermit> = None;
    if parked.is_none() {
        stage.enter(RequestStage::Gate);
        let gate_started = diag_proxy.then(std::time::Instant::now);
        let remaining = request_budget_remaining(deadline, std::time::Instant::now())
            .unwrap_or_default();
        let acquired = acquire_slot_or_client_gone(
            gate,
            hash,
            gate_wait_limit(remaining),
            &mut body_reader,
            repeatable.then_some((pool, port)),
        )
        .await;
        // The per-destination stream-slot wait is its own TTFB stage: on a page
        // with 20 resources it is what serialises them.
        if let Some(started) = gate_started {
            if let Some(_g) = diag_enter_if_same_epoch(diag_epoch) {
                i2p_metrics::METRICS
                    .http_gate
                    .note_us(started.elapsed().as_micros() as u64);
            }
        }
        match acquired {
            SlotWait::Acquired(slot) => {
                permit = Some(slot);
                stage.enter(RequestStage::Dial);
            }
            SlotWait::Pooled(lease) => {
                parked = Some(lease);
                stage.enter(RequestStage::Dial);
            }
            // When the destination's wait queue is full, or stayed saturated for
            // `GATE_MAX_WAIT`, the proxy answers with an honest refusal instead of
            // releasing every queued request into it at once.
            SlotWait::Refused(reason) => {
                if reason == GateAcquireError::QueueFull {
                    requests.note_gate_rejected();
                }
                debug!(?reason, host = %host, "HTTP proxy: destination stream slot refused");
                return refuse_busy(body_reader.inner_mut(), w).await;
            }
            SlotWait::ClientGone => {
                debug!(
                    host = %host,
                    "HTTP proxy: browser disconnected while waiting in gate; aborting early"
                );
                return Ok(AfterRequest::Close);
            }
        }
    }
    stage.enter(RequestStage::Dial);

    // The slot wait can last up to `GATE_MAX_WAIT`: an explicit socket error, or an
    // EOF before the request is complete, means the browser is gone, while a clean
    // `SHUT_WR` after the complete request is still served.
    if body_reader.hung_up().await {
        debug!(
            host = %host,
            method = %method,
            "HTTP proxy: browser disconnected while waiting in gate; aborting early"
        );
        return Ok(AfterRequest::Close);
    }

    if method == "CONNECT" {
        // A tunnel is never a safe method, and the block above has already taken a real
        // slot for it.
        debug_assert!(permit.is_some(), "CONNECT must hold a dial slot");
        // The slot wait above can last `GATE_MAX_WAIT`, so a cooldown set by
        // another request in the meantime must be honoured before this dial.
        if let Some(wait_ms) = gate.blocked_for_ms(&hash) {
            return refuse_throttled(body_reader.inner_mut(), w, wait_ms).await;
        }
        if let Some(secs) = destination_backoff_secs(dest_ctx, &hash).await {
            return refuse_backoff(body_reader.inner_mut(), w, secs).await;
        }
        let remaining = request_budget_remaining(deadline, std::time::Instant::now())
            .unwrap_or_default();
        match pace_dial_or_abort(gate, hash, &mut body_reader, remaining).await {
            PaceOutcome::Paced => {}
            PaceOutcome::ClientGone => {
                debug!(
                    host = %host,
                    "HTTP proxy: browser disconnected during CONNECT pacing; aborting early"
                );
                return Ok(AfterRequest::Close);
            }
            PaceOutcome::BudgetExpired => {
                send_gateway_timeout(w).await;
                graceful_close_early(body_reader.inner_mut(), w).await;
                return Ok(AfterRequest::Close);
            }
        }
        if body_reader.hung_up().await {
            debug!(
                host = %host,
                "HTTP proxy: browser disconnected during CONNECT pacing; no stream opened"
            );
            return Ok(AfterRequest::Close);
        }
        // The pacing sleep is a wait too: a cooldown or backoff that appeared while
        // this request was parked is honoured before dialling.
        if let Some(wait_ms) = gate.blocked_for_ms(&hash) {
            return refuse_throttled(body_reader.inner_mut(), w, wait_ms).await;
        }
        if let Some(secs) = destination_backoff_secs(dest_ctx, &hash).await {
            return refuse_backoff(body_reader.inner_mut(), w, secs).await;
        }
        if request_budget_remaining(deadline, std::time::Instant::now()).is_none() {
            send_gateway_timeout(w).await;
            graceful_close_early(body_reader.inner_mut(), w).await;
            return Ok(AfterRequest::Close);
        }
        // The lease owns the stream from here: an early return below, such as the
        // browser vanishing while the `200` is written, ends the stream instead of
        // leaving it in `New` or `Open` for a reaper that only looks at terminal
        // streams.
        let Some(stream) = pool.open(streaming, hash, port).await else {
            return refuse_stream_open(body_reader.inner_mut(), w).await;
        };
        let mut lease = StreamLease::new(stream);
        let Some(remaining) = request_budget_remaining(deadline, std::time::Instant::now())
        else {
            lease.mark_abort();
            send_gateway_timeout(w).await;
            graceful_close_early(body_reader.inner_mut(), w).await;
            return Ok(AfterRequest::Close);
        };
        // A tunnel has no HTTP framing, so both budgets measure the I2P side: the
        // first server byte within the remaining request budget, with an upload
        // that keeps moving counting as progress, and then `CONNECT_IDLE_TIMEOUT`
        // of silence.
        let first_byte_timeout = first_byte_budget(remaining, false);
        if via_outproxy {
            let connect_target = if host_port.contains(':') {
                host_port.clone()
            } else {
                format!("{}:443", host_port)
            };
            match upstream_http_connect(lease.handle(), &connect_target, first_byte_timeout).await {
                Ok(trailing) => {
                    if !write_response_bounded(
                        w,
                        b"HTTP/1.1 200 Connection established\r\n\r\n",
                    )
                    .await
                    {
                        lease.mark_abort();
                        return Ok(AfterRequest::Close);
                    }
                    if !trailing.is_empty() && !write_response_bounded(w, &trailing).await {
                        lease.mark_abort();
                        return Ok(AfterRequest::Close);
                    }
                }
                Err(reason) => {
                    warn!(target = %connect_target, %reason, "HTTP proxy: outproxy CONNECT failed");
                    lease.mark_abort();
                    let _ = write_response_bounded(
                        w,
                        b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                    )
                    .await;
                    graceful_close_early(body_reader.inner_mut(), w).await;
                    return Ok(AfterRequest::Close);
                }
            }
        } else {
            // A transparent tunnel must start its handshake before the browser
            // sends anything: a server-first service has nothing to answer until
            // the peer accepts a stream, and both sides would otherwise wait for
            // the other's greeting. The `200` below reports this local open, not a
            // remote SYN-ACK.
            if let Ok(mut st) = lease.handle().lock() {
                st.open();
            }
            if !write_response_bounded(w, b"HTTP/1.1 200 Connection established\r\n\r\n").await {
                lease.mark_abort();
                debug!(host = %host, "HTTP proxy: CONNECT reply failed; stream reset");
                return Ok(AfterRequest::Close);
            }
        }
        stage.enter(RequestStage::Transfer);
        pump_stream(
            &mut body_reader,
            w,
            lease.handle(),
            Some(first_byte_timeout),
            Some(CONNECT_IDLE_TIMEOUT),
            None,
            // `CONNECT` is a transparent tunnel, with no HTTP framing to detect.
            None,
        )
        .await?;
        return Ok(AfterRequest::Close);
    }

    // Absolute-URI request: the rewritten head is forwarded inside the stream.
    // Cold-start streams can die before the stream establishes end to end, when the
    // SYN-ACK never returns, so the request is retried on a fresh stream while no
    // response byte has been delivered to the client yet.
    let Some(new_head) = rewritten_head else {
        let _ = write_response_bounded(
            w,
            b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n",
        )
        .await;
        graceful_close_early(body_reader.inner_mut(), w).await;
        return Ok(AfterRequest::Close);
    };
    // Pacing between attempts: a new stream right away only adds to the per-source
    // counters, since the second attempt is a distinct connection.
    const RETRY_PACING: std::time::Duration = std::time::Duration::from_secs(5);
    // An idle stream the origin dropped while it sat in the pool is only noticed
    // once the request is on it, and only a safe request without a body may then be
    // repeated. `POST` and its kin, and every request with a body, therefore always
    // open a fresh stream and reach the origin exactly once.
    let mut use_pool = repeatable;
    let mut attempt = 0u8;
    while attempt < attempts {
        attempt += 1;
        if request_budget_remaining(deadline, std::time::Instant::now()).is_none() {
            break;
        }
        stage.enter(RequestStage::Dial);
        let dial_started = diag_proxy.then(std::time::Instant::now);
        // The stream checked out before the gate is this attempt's; a later retry may
        // look again only while the method is still safe.
        let pooled = match parked.take() {
            Some(lease) => Some(lease.into_pool()),
            None if use_pool => pool.checkout(hash, port),
            None => None,
        };
        let mut reused = pooled.is_some();
        // The lease owns the stream for this attempt: an early `?`, such as a
        // broken browser socket while the request head is written, ends it, and so
        // does every `continue` or `return` below, instead of leaving it in `New`
        // or `Open` for a reaper that never looks there.
        let mut probe: Option<ColdProbe> = None;
        let stream = match pooled {
            // A parked stream finished its handshake long ago, so it needs no `SYN` and
            // therefore no pacing and no dial slot; any permit acquired while waiting in
            // `StreamGate` is released so that the next waiter can proceed.
            Some(stream) => {
                permit = None;
                stream
            }
            None => {
                // A stream that was parked but turned out dead cost no slot: its
                // replacement is a real dial and takes one of its own, within what
                // is left of this request's budget.
                if permit.is_none() {
                    stage.enter(RequestStage::Gate);
                    let remaining = request_budget_remaining(deadline, std::time::Instant::now())
                        .unwrap_or_default();
                    let gate_started = diag_proxy.then(std::time::Instant::now);
                    let acquired = acquire_slot_or_client_gone(
                        gate,
                        hash,
                        gate_wait_limit(remaining),
                        &mut body_reader,
                        None,
                    )
                    .await;
                    if let Some(started) = gate_started {
                        if let Some(_g) = diag_enter_if_same_epoch(diag_epoch) {
                            i2p_metrics::METRICS
                                .http_gate
                                .note_us(started.elapsed().as_micros() as u64);
                        }
                    }
                    match acquired {
                        SlotWait::Acquired(slot) => {
                            permit = Some(slot);
                            stage.enter(RequestStage::Dial);
                        }
                        SlotWait::Pooled(_) => {
                            unreachable!("pool_hint is None on non-pooled retry")
                        }
                        SlotWait::Refused(reason) => {
                            if reason == GateAcquireError::QueueFull {
                                requests.note_gate_rejected();
                            }
                            debug!(
                                ?reason,
                                host = %host,
                                "HTTP proxy: destination stream slot refused"
                            );
                            return refuse_busy(body_reader.inner_mut(), w).await;
                        }
                        SlotWait::ClientGone => {
                            debug!(
                                host = %host,
                                method = %method,
                                "HTTP proxy: browser disconnected while waiting in gate; aborting early"
                            );
                            return Ok(AfterRequest::Close);
                        }
                    }
                    if body_reader.hung_up().await {
                        debug!(
                            host = %host,
                            "HTTP proxy: browser disconnected while waiting in gate; aborting early"
                        );
                        return Ok(AfterRequest::Close);
                    }
                }
                // A sibling's probe may have learned that the destination throttles
                // us: the cooldown must be honoured before any new connection, not
                // only before the first one.
                if let Some(wait_ms) = gate.blocked_for_ms(&hash) {
                    return refuse_throttled(body_reader.inner_mut(), w, wait_ms).await;
                }
                if let Some(secs) = destination_backoff_secs(dest_ctx, &hash).await {
                    return refuse_backoff(body_reader.inner_mut(), w, secs).await;
                }
                let Some(remaining) =
                    request_budget_remaining(deadline, std::time::Instant::now())
                else {
                    break;
                };
                // Cold destination: one request probes it while its siblings wait,
                // so four browser sockets do not become four `SYN`s racing the same
                // cold lease-set lookup. The probe wait is bounded by the remaining
                // request budget.
                match cold_start_admission(
                    gate,
                    &hash,
                    pool.has_idle(hash, port),
                    &mut body_reader,
                    COLD_START_WAIT.min(remaining),
                )
                .await
                {
                    ColdAdmission::Dial(owner) => probe = owner,
                    ColdAdmission::BrowserGone => {
                        debug!(
                            method = %method,
                            "HTTP proxy: browser hung up while waiting for the cold-start probe"
                        );
                        return Ok(AfterRequest::Close);
                    }
                }
                if body_reader.hung_up().await {
                    debug!(
                        method = %method,
                        "HTTP proxy: browser disconnected after the cold-start wait"
                    );
                    return Ok(AfterRequest::Close);
                }
                // A sibling's probe may have found the destination throttling us
                // while this request waited: the cooldown it learned must be
                // honoured before this dial, exactly like one seen at the first
                // attempt.
                if let Some(wait_ms) = gate.blocked_for_ms(&hash) {
                    return refuse_throttled(body_reader.inner_mut(), w, wait_ms).await;
                }
                if let Some(secs) = destination_backoff_secs(dest_ctx, &hash).await {
                    return refuse_backoff(body_reader.inner_mut(), w, secs).await;
                }
                if request_budget_remaining(deadline, std::time::Instant::now()).is_none() {
                    break;
                }
                // A sibling may have finished and parked its stream while this
                // request waited: it is taken before a `SYN` and its pacing turn
                // are spent on a fresh dial.
                let after_wait = if use_pool {
                    pool.checkout(hash, port)
                } else {
                    None
                };
                if let Some(stream) = after_wait {
                    reused = true;
                    drop(probe.take());
                    permit = None;
                    stream
                } else {
                    let remaining = request_budget_remaining(deadline, std::time::Instant::now())
                        .unwrap_or_default();
                    match pace_dial_or_abort(gate, hash, &mut body_reader, remaining).await {
                        PaceOutcome::Paced => {}
                        PaceOutcome::ClientGone => {
                            debug!(
                                method = %method,
                                "HTTP proxy: browser disconnected during dial pacing; aborting early"
                            );
                            return Ok(AfterRequest::Close);
                        }
                        PaceOutcome::BudgetExpired => break,
                    }
                    if body_reader.hung_up().await {
                        debug!(
                            method = %method,
                            "HTTP proxy: browser disconnected during dial pacing; aborting early"
                        );
                        return Ok(AfterRequest::Close);
                    }
                    // The pacing sleep is another wait: a cooldown or backoff
                    // learned meanwhile must stop this dial.
                    if let Some(wait_ms) = gate.blocked_for_ms(&hash) {
                        return refuse_throttled(body_reader.inner_mut(), w, wait_ms).await;
                    }
                    if let Some(secs) = destination_backoff_secs(dest_ctx, &hash).await {
                        return refuse_backoff(body_reader.inner_mut(), w, secs).await;
                    }
                    if request_budget_remaining(deadline, std::time::Instant::now()).is_none() {
                        break;
                    }
                    // Another sibling's stream may have been parked during the
                    // pacing sleep too: a reused stream needs no `SYN`.
                    let after_pacing = if use_pool {
                        pool.checkout(hash, port)
                    } else {
                        None
                    };
                    if let Some(stream) = after_pacing {
                        reused = true;
                        drop(probe.take());
                        permit = None;
                        stream
                    } else {
                        let Some(stream) = pool.open(streaming, hash, port).await else {
                            return refuse_stream_open(body_reader.inner_mut(), w).await;
                        };
                        stream
                    }
                }
            }
        };
        // Recomputed after every wait and the final reuse decision: the first
        // response budget is capped by what is actually left.
        let Some(remaining) = request_budget_remaining(deadline, std::time::Instant::now())
        else {
            let mut lease = StreamLease::new(stream);
            lease.mark_abort();
            break;
        };
        let first_byte_timeout = first_byte_budget(remaining, reused);
        let mut lease = StreamLease::new(stream);
        if body_reader.hung_up().await {
            debug!(
                method = %method,
                "HTTP proxy: browser disconnected before sending the request; aborting"
            );
            lease.mark_abort();
            return Ok(AfterRequest::Close);
        }
        // A poisoned stream mutex means the request cannot be queued at all, and
        // pumping it would only sit out the first-byte budget, so the attempt skips
        // straight to the retry that the failed attempt earns.
        let mut head_queued = true;
        match lease.handle().lock() {
            Ok(mut st) => {
                st.send(new_head.as_bytes());
            }
            Err(_) => head_queued = false,
        }
        if let Some(started) = dial_started {
            if let Some(_g) = diag_enter_if_same_epoch(diag_epoch) {
                i2p_metrics::METRICS
                    .http_dial
                    .note_us(started.elapsed().as_micros() as u64);
            }
        }
        let mut outcome = crate::pump::PumpOutcome::default();
        let mut response_reusable = false;
        let mut client_response_reusable = false;
        // Set once the final response head has been parsed: from that moment the
        // destination is known to answer, even if its body takes minutes.
        let mut answered_on_headers = false;
        let mut on_final_head = |head: &[u8]| {
            answered_on_headers = true;
            // A final head, whatever its status, so that a `401` or `403` counts as
            // the reachability it proves and nothing more, is all a waiting sibling
            // needs: the lease set, the tunnels and the ECIES session are in place
            // while the body is still arriving. Interim `100` and `103` answers
            // never get here.
            if let Some(retry_after) = throttled_retry_after(head) {
                // Applied before the siblings wake, so that they re-check the
                // cooldown instead of dialling into it.
                gate.note_throttled(&hash, retry_after);
                warn!(
                    retry_after_secs = retry_after,
                    "HTTP proxy: destination throttled this router (429); backing off"
                );
            }
            if let Some(owner) = probe.take() {
                owner.answered();
            } else {
                gate.note_answered(&hash);
            }
        };
        if head_queued {
            let head_queued_at = diag_proxy.then(std::time::Instant::now);
            stage.enter(RequestStage::Transfer);
            // The first bytes of the response are watched: a `429` from the reference
            // streaming layer means that this destination throttles our whole destination
            // for `Retry-After` seconds, and every further stream only deepens it.
            //
            // When the browser requested HTTP/1.1 keep-alive (`request.keep_alive`),
            // hop-by-hop `Connection: close` is stripped from strictly framed HTTP/1.1
            // responses, so the local browser socket stays open even when the origin closes
            // its upstream I2P stream.
            let mut capture = CaptureWriter::new_with_keepalive_rewrite(
                &mut *w,
                request.keep_alive,
                method.eq_ignore_ascii_case("HEAD"),
            );
            let exchange = pump_http_with_buffers(
                buffers,
                &mut body_reader,
                &mut capture,
                lease.handle(),
                Some(first_byte_timeout),
                Some(BODY_IDLE_TIMEOUT),
                Some(BROWSER_READ_TIMEOUT),
                Some(method.as_str()),
                Some(&mut on_final_head),
            )
            .await?;
            // If the origin closed mid-head before `\r\n\r\n`, whatever raw prefix was
            // buffered is flushed so that the client still sees the exact bytes.
            if exchange.outcome.delivered > 0 {
                let _ = capture.flush_unfinished_head().await;
            }
            if let (Some(at), Some(head_queued_at), Some(request_started_at)) =
                (capture.first_write_at(), head_queued_at, request_started_at)
            {
                if let Some(_g) = diag_enter_if_same_epoch(diag_epoch) {
                    let first_byte_us = at
                        .saturating_duration_since(head_queued_at)
                        .as_micros() as u64;
                    i2p_metrics::METRICS.http_first_byte.note_us(first_byte_us);
                    i2p_metrics::METRICS
                        .http_first_byte_hist
                        .note_us(first_byte_us);
                    let total_us = at
                        .saturating_duration_since(request_started_at)
                        .as_micros() as u64;
                    i2p_metrics::METRICS.http_ttfb_total.note_us(total_us);
                    i2p_metrics::METRICS
                        .http_ttfb_total_hist
                        .note_us(total_us);
                }
            }
            // A fallback for a head the framing detector could not parse: the captured
            // bytes still start with the origin's first status line.
            if !answered_on_headers {
                if let Some(retry_after) = throttled_retry_after(capture.head()) {
                    gate.note_throttled(&hash, retry_after);
                    warn!(
                        retry_after_secs = retry_after,
                        "HTTP proxy: destination throttled this router (429); backing off"
                    );
                }
            }
            outcome = exchange.outcome;
            response_reusable = exchange.reusable;
            client_response_reusable = exchange.client_reusable;
        } else {
            warn!(
                attempt,
                method = %method,
                "HTTP proxy: stream lock poisoned; retrying without pumping"
            );
        }
        if outcome.delivered > 0 {
            // The destination answered: the probe, or a warm host, proved that a fresh
            // stream reaches it, so waiting siblings may dial. The final headers already did
            // that; this covers a response whose head never parsed.
            if !answered_on_headers {
                if let Some(owner) = probe.take() {
                    owner.answered();
                } else {
                    gate.note_answered(&hash);
                }
            }
            // The destination answered on this stream. For a pooled one this is the
            // proof that the reuse was real, since a stale stream never gets this
            // far and is retried on a fresh stream below, so counting here keeps
            // `reused` and `answered` an honest share.
            if reused {
                if let Some(_g) = diag_enter_if_same_epoch(diag_epoch) {
                    i2p_metrics::METRICS.http_stream_reused.inc();
                }
            }
            // The destination answered, so it is reachable again and the failure streak is
            // cleared instead of being left to a quiet-window timeout. Returning drops
            // `permit`, so the per-destination stream slot is back as soon as the body is
            // complete, not at the origin's FIN. A request that rode a parked stream holds
            // no slot at all.
            note_connect_success(dest_ctx, &hash).await;
            // Two independent questions. The upstream stream is parked only when the
            // origin left it open (`response_reusable`), whereas the browser TCP socket
            // stays open whenever the client asked for keep-alive, its request body went
            // through in full, and the response was strictly framed HTTP/1.1 without
            // `Upgrade` (`client_response_reusable`), even if the origin sent
            // `Connection: close` for its own upstream stream, the hop-by-hop `close` token
            // having already been stripped by `CaptureWriter`.
            let upstream_reusable = outcome.completed
                && response_reusable
                && body_reader.body_done()
                && stream_is_reusable(lease.handle());
            let client_keep_alive = outcome.completed
                && client_response_reusable
                && request.keep_alive
                && body_reader.body_done();
            if upstream_reusable {
                // Parked: the pool owns the stream from here on. Any safe request queued in
                // `StreamGate` is woken so that it can reuse this stream even when all dial
                // slots are held by long transfers.
                pool.put(hash, port, lease.into_pool());
                gate.notify_stream_parked(&hash);
            } else if outcome.completed {
                // The whole response went out, so the stream is ended the normal way, letting
                // the origin see a `FIN` rather than a `RST`.
                lease.close_graceful();
            }
            // Otherwise the lease ends the stream on its way out, with a `FIN`, or a `RST`
            // after `mark_abort`.
            return Ok(if client_keep_alive {
                AfterRequest::KeepAlive
            } else {
                AfterRequest::Close
            });
        }
        // The browser gave up before the first response byte: a retry would dial a
        // second stream into a dead socket and hold the destination slot for it.
        if body_reader.browser_gone() {
            debug!(
                method = %method,
                "HTTP proxy: browser hung up before the first byte; no retry"
            );
            lease.mark_abort();
            return Ok(AfterRequest::Close);
        }
        // The probe failed, so it is released before pacing the retry, letting a
        // waiting sibling take over instead of idling behind a dead attempt.
        drop(probe.take());
        // Not a single response byte arrived. A reused stream that answered nothing
        // was dropped by the origin while it sat idle, or died in the network
        // before its first byte, its first-byte budget being the short
        // `REUSED_FIRST_BYTE_TIMEOUT`; this is a keep-alive race rather than a
        // failure of the destination. The request is abandoned, `mark_abort`
        // resetting the stream instead of letting a `FIN` make the origin answer
        // something nobody will read, and it is repeated on a fresh stream right
        // away, without spending an attempt or waiting out the pacing. This happens
        // only when no body byte went into the dead stream and only once:
        // `use_pool` stays false, so the fresh attempt cannot loop.
        lease.mark_abort();
        use_pool = false;
        if reused && outcome.sent == 0 {
            if let Some(_g) = diag_enter_if_same_epoch(diag_epoch) {
                i2p_metrics::METRICS.http_stream_stale.inc();
            }
            debug!(
                method = %method,
                "HTTP proxy: idle keep-alive stream was gone; repeating on a fresh stream"
            );
            attempt -= 1;
            continue;
        }
        if attempt >= attempts || std::time::Instant::now() >= deadline {
            break;
        }
        stage.enter(RequestStage::Dial);
        warn!(
            attempt,
            method = %method,
            "HTTP proxy: no response yet; retrying on a fresh stream"
        );
        tokio::select! {
            biased;
            _ = wait_client_gone(&mut body_reader) => {
                debug!(
                    attempt,
                    method = %method,
                    "HTTP proxy: browser hung up during the retry pacing; no second stream"
                );
                return Ok(AfterRequest::Close);
            }
            _ = tokio::time::sleep(RETRY_PACING) => {}
        }
        // The pacing delay is long enough for the browser to give up, and dialling
        // a second stream into a dead socket is pure waste.
        if body_reader.hung_up().await {
            debug!(
                attempt,
                method = %method,
                "HTTP proxy: browser hung up during the retry pacing; no second stream"
            );
            return Ok(AfterRequest::Close);
        }
    }
    // The retry budget is exhausted without a single response byte, so the proxy
    // answers with an honest gateway timeout instead of closing the client
    // connection.
    debug!(attempts = attempt, "HTTP proxy: giving up, no response from destination");
    send_gateway_timeout(w).await;
    graceful_close_early(body_reader.inner_mut(), w).await;
    Ok(AfterRequest::Close)
}

/// Splits an absolute-URI request target into `host[:port]` and the origin-form
/// path to forward.
///
/// The scheme is matched case-insensitively, since `HTTP://stats.i2p/` is a legal
/// URI (RFC 3986 section 3.1), and a query with no path keeps its leading `?`
/// behind a `/`, because [`extract_address_helper`] only parses a path that starts
/// with one (`http://stats.i2p?i2paddresshelper=...` used to become a host name
/// carrying the whole query).
fn absolute_uri_target(target: &str) -> Option<(&str, String)> {
    if !target
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("http://"))
    {
        return None;
    }
    let rest = target.get(7..)?;
    let Some(idx) = rest.find(['/', '?']) else {
        return Some((rest, "/".to_string()));
    };
    let path = if rest.as_bytes()[idx] == b'?' {
        format!("/{}", &rest[idx..])
    } else {
        rest[idx..].to_string()
    };
    Some((&rest[..idx], path))
}

/// Splits `host[:port]`, tolerating the bracketed `[v6]:port` form as well.
fn split_host_port(s: &str) -> (String, u16) {
    if let Some(rest) = s.strip_prefix('[') {
        if let Some((host, tail)) = rest.split_once(']') {
            let port = tail
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .unwrap_or(0);
            return (host.to_string(), port);
        }
    }
    match s.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => (
            host.to_string(),
            port.parse::<u16>().unwrap_or(0),
        ),
        _ => (s.to_string(), 0),
    }
}

/// Resolves a host to a destination hash: a name lookup through the address
/// book and b33 encrypted lease sets, or a full destination or bare 32-byte hash
/// address.
pub(crate) fn resolve_destination(host: &str, lookup_cb: &Option<LookupCb>) -> Option<[u8; 32]> {
    if let Some(cb) = lookup_cb.as_ref() {
        if let Some(resolved) = cb(host) {
            // `None` here means the name is known but its lease set is still being
            // resolved (ELS2); synchronous callers keep their fast-fail behaviour, while
            // `resolve_destination_wait` polls instead.
            return resolved.hash();
        }
    }
    resolve_static(host)
}

/// The name forms that need no lookup callback: an `xxx.b32.i2p` name, a full
/// base64 destination, or a bare 32-byte hash.
fn resolve_static(host: &str) -> Option<[u8; 32]> {
    // An `xxx.b32.i2p` name needs no address book, because the label *is* the
    // destination hash in base32. Without this the proxies answered every b32 address
    // with the "remote host not found" page and jump-service links, as in live
    // run 87, where a b32 request for our own echo destination never left the router.
    // A b33 (blinded) label decodes to the blinded hash, which is the key the
    // lease-set lookup uses.
    if let Some(hash) = parse_b32_name(host) {
        return Some(hash);
    }
    let bytes = i2p_core::i2p_base64::decode(host).ok()?;
    if let Some(identity) = IdentityEx::from_bytes(&bytes) {
        return Some(*identity.ident_hash());
    }
    if bytes.len() == 32 {
        let mut h = [0u8; 32];
        h.copy_from_slice(&bytes);
        return Some(h);
    }
    None
}

/// How long a request waits for a name that resolves asynchronously.
///
/// A b33 (blinded) name has no local mapping: the lookup callback starts the
/// resolution and answers `None` until the encrypted lease set has been fetched
/// and decrypted, typically a few seconds, with live run 96 measuring 5 s from
/// the lookup to `b33: resolved`. Failing the first request with "host not found"
/// made every first visit to a b33 site fail.
pub(crate) const ASYNC_RESOLVE_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// How long a request waits when the callback says the name is **pending**,
/// meaning an address-book destination whose encrypted lease set is being
/// fetched.
///
/// The b33 walk may need up to about 60 s on a bad day, twelve polls of 5 s, and
/// a shorter wait here turns the first click into "host not found" for a site
/// that is about to become reachable.
const PENDING_RESOLVE_WAIT: std::time::Duration = std::time::Duration::from_secs(60);
/// The fallback poll cadence while waiting for an asynchronous resolution; the
/// router's b33 resolver signals [`crate::host_resolve_notify`] and wakes the wait
/// immediately, so this is only the safety net for resolutions that do not
/// signal.
const ASYNC_RESOLVE_POLL: std::time::Duration = std::time::Duration::from_millis(400);

/// Resolves `host`, waiting up to `wait` for an asynchronous resolution.
///
/// Two cases are worth waiting: a b33 (blinded) name, whose resolution always runs
/// in the background, and a name the callback reported as
/// [`ResolvedDest::Pending`], an address-book name whose destination publishes an
/// **encrypted** lease set, so the plain hash has no store under it and the blinded
/// lookup is still running. A plain unknown name stays a fast failure, as the
/// reference resolution does.
pub(crate) async fn resolve_destination_wait(
    host: &str,
    lookup_cb: &Option<LookupCb>,
    wait: std::time::Duration,
) -> Option<[u8; 32]> {
    let mut pending = false;
    if let Some(cb) = lookup_cb.as_ref() {
        match cb(host) {
            Some(ResolvedDest::Pending) => pending = true,
            Some(resolved) => return resolved.hash(),
            None => {}
        }
    }
    if let Some(hash) = resolve_static(host) {
        return Some(hash);
    }
    if !pending && i2p_core::blinding::BlindedPublicKey::from_b33(host).is_err() {
        return None;
    }
    let wait = if pending {
        wait.max(PENDING_RESOLVE_WAIT)
    } else {
        wait
    };
    let deadline = std::time::Instant::now() + wait;
    let notify = crate::host_resolve_notify();
    loop {
        // Interest is registered *before* the callback is asked: a resolution that
        // completes between the two would otherwise miss the wake-up and cost a whole
        // poll step, since `notify_waiters` only wakes registered waiters.
        let notified = notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if let Some(cb) = lookup_cb.as_ref() {
            if let Some(hash) = cb(host).and_then(|resolved| resolved.hash()) {
                return Some(hash);
            }
        }
        if let Some(hash) = resolve_static(host) {
            return Some(hash);
        }
        let now = std::time::Instant::now();
        if now >= deadline {
            return None;
        }
        // Wakes as soon as the router resolves *any* name, while the poll step
        // remains as a fallback for resolutions that do not signal.
        tokio::select! {
            _ = &mut notified => {}
            _ = tokio::time::sleep(ASYNC_RESOLVE_POLL.min(deadline - now)) => {}
        }
    }
}

/// The case-insensitive `Host` header value from a request head.
fn host_header(head: &str) -> Option<String> {
    head.split("\r\n").skip(1).find_map(|line| {
        let (name, value) = line.split_once(':')?;
        (name.eq_ignore_ascii_case("host") && !value.trim().is_empty())
            .then(|| value.trim().to_string())
    })
}

/// Replaces every `Host` field of a head with `Host: {authority}` (RFC 9112
/// section 3.2.2).
///
/// For an absolute-URI request target the authority is the host the proxy dials,
/// not whatever the client wrote: a mismatched `Host` must not reach the origin,
/// and the `Referer` and `Origin` checks must compare against this same canonical
/// host.
fn force_host_header(head: &str, authority: &str) -> String {
    let mut out = String::with_capacity(head.len() + authority.len() + 8);
    for (idx, line) in head.split("\r\n").enumerate() {
        if line.is_empty() {
            continue;
        }
        if idx > 0
            && line
                .split_once(':')
                .is_some_and(|(name, _)| name.trim().eq_ignore_ascii_case("host"))
        {
            continue;
        }
        push_head_line(&mut out, line);
    }
    push_head_line(&mut out, &format!("Host: {authority}"));
    out
}

/// Strips proxy and privacy headers, keeps `Accept-Encoding`, drops the other
/// `Accept*` fields, and replaces the user agent with the fixed
/// `MYOB/6.66 (AN/ON)` string, written once at the position of the first
/// `User-Agent` line or appended when the client sent none.
fn sanitize_request_head(head: &str) -> String {
    const FIXED_UA: &str = "User-Agent: MYOB/6.66 (AN/ON)";
    let mut out = String::with_capacity(head.len() + 24);
    let mut ua_written = false;
    let mut connection_written = false;
    // A hop-by-hop `Upgrade` handshake, such as a WebSocket over the plain-HTTP
    // path, is forwarded as the client wrote it; every other `Connection` value is
    // replaced by the proxy's own (below). An `Upgrade` field without the matching
    // `Connection: upgrade` token is hop-by-hop noise and is dropped.
    let upgrade = head.split("\r\n").any(|line| {
        line.split_once(':').is_some_and(|(name, value)| {
            name.trim().eq_ignore_ascii_case("connection") && connection_wants_upgrade(value)
        })
    }) && head.split("\r\n").any(|line| {
        line.split_once(':')
            .is_some_and(|(name, _)| name.trim().eq_ignore_ascii_case("upgrade"))
    });
    // A `Referer` is forwarded only when it points at the same host, so neither
    // another eepsite nor a clearnet page learns where the user came; `Origin`
    // follows the same rule.
    let target_host = host_header(head)
        .map(|h| bare_host(&h))
        .unwrap_or_default();
    // Header names the client listed in `Connection` describe this hop only and
    // must not be forwarded (RFC 9110 section 7.6.1).
    let connection_listed = connection_listed_fields(head);
    // RFC 9112 section 6.3: a forwarded request must not carry both framings, and
    // since the transfer coding decides the body, the length field is removed instead
    // of letting the origin pick the other reading.
    let has_transfer_encoding = head.split("\r\n").any(|line| {
        line.split_once(':')
            .is_some_and(|(name, _)| name.trim().eq_ignore_ascii_case("transfer-encoding"))
    });
    for (idx, line) in head.split("\r\n").enumerate() {
        if line.is_empty() {
            continue;
        }
        if idx == 0 {
            out.push_str(line); // The request line is copied as written.
            continue;
        }
        let (name, value) = match line.split_once(':') {
            Some(kv) => kv,
            None => {
                push_head_line(&mut out, line);
                continue;
            }
        };
        let lname = name.trim().to_ascii_lowercase();
        if lname == "upgrade" {
            if upgrade {
                push_head_line(&mut out, line);
            }
            continue;
        }
        if lname == "user-agent" {
            if !ua_written {
                push_head_line(&mut out, FIXED_UA);
                ua_written = true;
            }
            continue; // Every `User-Agent` line collapses into the single fixed one.
        }
        if (lname == "referer" || lname == "origin")
            && !referer_value_host(value)
                .map(|h| !target_host.is_empty() && h == target_host)
                .unwrap_or(false)
        {
            continue;
        }
        if lname == "connection" {
            // The browser's keep-alive wish is not the origin's: the stream
            // outlives this browser socket and is parked for the next request, so
            // the head asks the origin to keep it open even when the client sent
            // `Connection: close`.
            if upgrade && connection_wants_upgrade(value) {
                push_head_line(&mut out, line);
                connection_written = true;
            }
            continue;
        }
        if connection_listed.iter().any(|listed| listed == &lname) {
            continue;
        }
        if has_transfer_encoding && lname == "content-length" {
            continue;
        }
        if should_drop_header(&lname) {
            continue;
        }
        push_head_line(&mut out, line);
    }
    if !ua_written {
        // A client that sent no `User-Agent` at all must not look different from
        // one whose agent string was replaced: the origin always sees the fixed
        // string.
        push_head_line(&mut out, FIXED_UA);
    }
    if !connection_written {
        push_head_line(&mut out, "Connection: keep-alive");
    }
    out.push_str("\r\n\r\n");
    out
}

/// The field names the client declared as hop-by-hop through `Connection` or
/// `Proxy-Connection` (RFC 9110 section 7.6.1): they belong to this connection and
/// must not reach the origin.
fn connection_listed_fields(head: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in head.split("\r\n") {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        if !(name.eq_ignore_ascii_case("connection")
            || name.eq_ignore_ascii_case("proxy-connection"))
        {
            continue;
        }
        for token in value.split(',') {
            let token = token.trim().to_ascii_lowercase();
            // The `close`, `keep-alive` and `upgrade` options are not header field names;
            // the first two are rewritten and `upgrade` is handled with the `Upgrade`
            // handshake itself.
            if token.is_empty()
                || token == "close"
                || token == "keep-alive"
                || token == "upgrade"
            {
                continue;
            }
            out.push(token);
        }
    }
    out
}

/// Appends one line to a head being rebuilt, `CRLF`-separated from the previous
/// one. A dropped header must leave no blank line behind, since the origin reads
/// a blank line as the end of the head.
fn push_head_line(out: &mut String, line: &str) {
    if !out.is_empty() {
        out.push_str("\r\n");
    }
    out.push_str(line);
}

/// Reduces `host[:port]` or `[v6][:port]` to a bare lowercase host.
fn bare_host(value: &str) -> String {
    let host = value.trim();
    let host = host.trim_start_matches('[');
    let host = match host.split_once(']') {
        Some((v6, _)) => v6,
        None => host.split(':').next().unwrap_or(host),
    };
    host.to_ascii_lowercase()
}

/// The lowercased host of a raw `Referer` value, with scheme, userinfo and port
/// stripped.
fn referer_value_host(value: &str) -> Option<String> {
    let value = value.trim();
    let rest = value
        .strip_prefix("http://")
        .or_else(|| value.strip_prefix("https://"))?;
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = host.rsplit('@').next().unwrap_or(host);
    let host = bare_host(host);
    if host.is_empty() {
        None
    } else {
        Some(host)
    }
}

/// True for the headers the reference sanitizer removes, plus the common client-IP
/// forwarding headers that reference implementations omit, since any of them would
/// leak the local address to the remote destination. `Keep-Alive` is hop-by-hop as
/// well: the origin must keep the stream open for the next proxied request, not for
/// this browser socket. `Sec-CH-UA*` client hints name the exact browser build and
/// operating system, and `Sec-Fetch-*` describes how the request was triggered:
/// neither is needed by the origin and both fingerprint the user. Every `Sec-CH-*`,
/// not only the UA family, is a client hint, and `Priority`, `TE` and `Trailer` are
/// hop-by-hop or fingerprinting fields the origin does not need from a proxied
/// browser.
fn should_drop_header(lname: &str) -> bool {
    matches!(
        lname,
        "via"
            | "from"
            | "forwarded"
            | "dnt"
            | "keep-alive"
            | "priority"
            | "te"
            | "trailer"
            | "x-real-ip"
            | "x-client-ip"
            | "client-ip"
            | "true-client-ip"
            | "x-originating-ip"
            | "x-cluster-client-ip"
            | "cf-connecting-ip"
            | "fastly-client-ip"
            | "x-proxyuser-ip"
    ) || (lname.starts_with("accept") && lname != "accept-encoding")
        || lname.starts_with("sec-ch-")
        || lname.starts_with("sec-fetch-")
        || lname.starts_with("x-forwarded")
        || lname.starts_with("proxy-")
}

/// A verified `i2paddresshelper=` value.
struct Helper {
    /// The raw jump target: a base64 destination or an `xxx.b32.i2p` name.
    jump: String,
    /// Whether `update=true` was present, forcing a record update.
    confirm: bool,
}

/// Extracts and verifies `i2paddresshelper=` from a request path: returns the
/// jump value, together with the `update=true` flag, and the path with the
/// parameters removed. Anything malformed leaves the path untouched.
fn extract_address_helper(path: &str) -> (Option<Helper>, String) {
    let Some((prefix, query)) = path.split_once('?') else {
        return (None, path.to_string());
    };
    let mut kept: Vec<&str> = Vec::new();
    let mut helper: Option<Helper> = None;
    let mut confirm = false;
    for item in query.split('&') {
        if item.is_empty() {
            continue;
        }
        if let Some(raw) = item.strip_prefix("i2paddresshelper=") {
            let value = url_decode(raw);
            if parse_address_helper_value(&value).is_some() {
                // `.b32.i2p` names are case-insensitive while base64 values are not, so only
                // the b32 form is lowercased.
                let jump = if value.to_ascii_lowercase().ends_with(".b32.i2p") {
                    value.to_ascii_lowercase()
                } else {
                    value
                };
                helper = Some(Helper {
                    jump,
                    confirm: false,
                });
                continue; // The verified parameter is dropped from the cleaned path.
            }
            // An unverifiable helper leaves the parameter as it was.
            kept.push(item);
            continue;
        }
        if item == "update=true" {
            confirm = true;
            continue;
        }
        kept.push(item);
    }
    let Some(mut h) = helper else {
        return (None, path.to_string());
    };
    h.confirm = confirm;
    let cleaned = if kept.is_empty() {
        prefix.to_string()
    } else {
        format!("{}?{}", prefix, kept.join("&"))
    };
    (Some(h), cleaned)
}

/// Decodes an address-helper value: a full I2P destination, a bare 32-byte
/// routing hash, or an `xxx.b32.i2p` name.
fn parse_address_helper_value(value: &str) -> Option<[u8; 32]> {
    if let Some(h) = parse_b32_name(value) {
        return Some(h);
    }
    let bytes = i2p_core::i2p_base64::decode(value).ok()?;
    if let Some(identity) = IdentityEx::from_bytes(&bytes) {
        return Some(*identity.ident_hash());
    }
    if bytes.len() == 32 {
        let mut h = [0u8; 32];
        h.copy_from_slice(&bytes);
        return Some(h);
    }
    None
}

/// Decodes an `xxx.b32.i2p` name to its 32-byte routing hash, with the base32
/// alphabet verified.
fn parse_b32_name(value: &str) -> Option<[u8; 32]> {
    let label = value.trim().to_ascii_lowercase();
    let label = label.strip_suffix(".b32.i2p")?;
    if label.is_empty()
        || !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
    {
        return None;
    }
    let bytes = i2p_core::blinding::base32_decode(label).ok()?;
    if bytes.len() != 32 {
        return None;
    }
    let mut h = [0u8; 32];
    h.copy_from_slice(&bytes);
    Some(h)
}

/// How an `?i2paddresshelper=` request is answered.
enum HelperAction {
    /// A `302` redirect to the cleaned URL, the record already matching.
    Redirect { location: String },
    /// An HTML page in reply, after which the connection is closed.
    Page { title: String, body: String },
}

/// Decides how an `?i2paddresshelper=` request is answered: a redirect when the
/// record already matches, otherwise a confirm or update page. The insert runs
/// only when the referer is the host itself, so that a hostile page cannot
/// silently rewrite the book.
fn address_helper_action(
    host: &str,
    full_url: &str,
    jump: &str,
    confirm: bool,
    referer_host: Option<&str>,
    ctx: &JumpCtx,
) -> HelperAction {
    let not_supported = HelperAction::Page {
        title: "Invalid request".into(),
        body: "<p>Addresshelper is not supported</p>".into(),
    };
    if !ctx.addresshelper {
        return not_supported;
    }
    let Some(book) = ctx.book.as_ref() else {
        return not_supported;
    };
    if (book.record_matches)(host, jump) {
        return HelperAction::Redirect {
            location: full_url.to_string(),
        };
    }
    let from_same = referer_host
        .map(|r| r.eq_ignore_ascii_case(host))
        .unwrap_or(false);
    if !(book.known)(host) || confirm {
        if !from_same {
            if confirm {
                // A forced update from a harmful source is kept behind another click as
                // well.
                let link = helper_link(full_url, jump, true);
                return HelperAction::Page {
                    title: "Addresshelper forced update rejected".into(),
                    body: format!(
                        "<p>Host <b>{}</b> is <b>already in the router's addressbook</b>. \
                         <b>Be careful: the source of this URL may be harmful!</b> \
                         Click here to update the record: <a href=\"{}\">Continue</a>.</p>",
                        escape_html(host),
                        escape_html(&link)
                    ),
                };
            }
            let link = helper_link(full_url, jump, false);
            return HelperAction::Page {
                title: "Addresshelper request".into(),
                body: format!(
                    "<p>To add host <b>{}</b> to the router's addressbook, \
                     click here: <a href=\"{}\">Continue</a>.</p>",
                    escape_html(host),
                    escape_html(&link)
                ),
            };
        }
        if (book.insert)(host, jump) {
            return HelperAction::Page {
                title: "Addresshelper adding".into(),
                body: format!(
                    "<p>Host <b>{}</b> added to the router's addressbook from the helper. \
                     Click here to proceed: <a href=\"{}\">Continue</a>.</p>",
                    escape_html(host),
                    escape_html(full_url)
                ),
            };
        }
        return HelperAction::Page {
            title: "Addresshelper".into(),
            body: format!("<p>Failed to add host {}</p>", escape_html(host)),
        };
    }
    // A known entry with a different target: the explicit update is offered.
    let link = helper_link(full_url, jump, true);
    HelperAction::Page {
        title: "Addresshelper update".into(),
        body: format!(
            "<p>Host {} is <b>already in the router's addressbook</b>.\
             Click here to update the record: <a href=\"{}\">Continue</a>.</p>",
            escape_html(host),
            escape_html(&link)
        ),
    }
}

/// Builds `full_url` followed by `?i2paddresshelper=jump` and, when asked,
/// `&update=true`; the jump value is already URL-decoded, and the I2P base64
/// alphabet has no `+` or `/`.
fn helper_link(full_url: &str, jump: &str, update: bool) -> String {
    let mut link = String::with_capacity(full_url.len() + jump.len() + 32);
    link.push_str(full_url);
    link.push(if full_url.contains('?') { '&' } else { '?' });
    link.push_str("i2paddresshelper=");
    link.push_str(jump);
    if update {
        link.push_str("&update=true");
    }
    link
}

/// The lowercased host of the `Referer` header, with scheme, userinfo and port
/// stripped.
fn referer_host(head: &str) -> Option<String> {
    let value = head.lines().skip(1).find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("referer")
            .then(|| value.trim().to_string())
    })?;
    referer_value_host(&value)
}

/// Builds the "host not found" jump-service list.
fn jump_links_html(host: &str, servers: &[JumpService]) -> String {
    if servers.is_empty() {
        return String::new();
    }
    let mut out =
        String::from("<p>You may try to find this host on jump services below:</p>\n<ul>\n");
    for s in servers {
        out.push_str(&format!(
            "  <li><a href=\"{}\">{}</a></li>\n",
            escape_html(&format!("{}{}", s.url, host)),
            escape_html(&s.name)
        ));
    }
    out.push_str("</ul>\n");
    out
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Replies with a minimal HTML proxy-error page carrying the `500` code.
async fn send_error_page<W: tokio::io::AsyncWriteExt + Unpin>(w: &mut W, title: &str, body: &str) {
    send_status_page(w, "500 Proxy Error", "", title, body).await;
}

/// Writes a complete fixed response, headers and optional body, with a bounded
/// wait, so that a stalled local client cannot pin the handler forever.
async fn write_response_bounded<W>(w: &mut W, bytes: &[u8]) -> bool
where
    W: tokio::io::AsyncWrite + Unpin,
{
    write_response_bounded_within(w, bytes, ERROR_RESPONSE_WRITE_TIMEOUT).await
}

async fn write_response_bounded_within<W>(
    w: &mut W,
    bytes: &[u8],
    limit: std::time::Duration,
) -> bool
where
    W: tokio::io::AsyncWrite + Unpin,
{
    matches!(
        tokio::time::timeout(limit, async {
            w.write_all(bytes).await?;
            w.flush().await
        })
        .await,
        Ok(Ok(()))
    )
}

/// The number of bytes of unread client input drained after an early refusal.
const EARLY_CLOSE_DRAIN_BYTES: usize = 4 * 1024;

/// The time budget for draining unread client input after an early refusal.
const EARLY_CLOSE_DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(200);

/// Half-closes the socket and absorbs a bounded amount of unread request bytes.
///
/// Closing a socket that still holds unread input makes Windows send a `TCP RST`
/// (`WSAECONNABORTED 10053`), so the browser loses the `503` or `429` response it
/// was just sent (report cause 2). Sending the FIN first and draining for at most
/// [`EARLY_CLOSE_DRAIN_BYTES`] over 200 ms delivers the response reliably without
/// letting a stalled peer pin the handler.
async fn graceful_close_early<R, W>(reader: &mut R, w: &mut W)
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let _ = w.shutdown().await;
    drain_early_input(reader).await;
}

/// The bounded read-side drain shared by the split and unsplit early-close
/// paths.
async fn drain_early_input<R>(reader: &mut R)
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut buf = [0u8; 1024];
    let mut drained = 0usize;
    let deadline = tokio::time::Instant::now() + EARLY_CLOSE_DRAIN_TIMEOUT;
    while drained < EARLY_CLOSE_DRAIN_BYTES {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        let want = (EARLY_CLOSE_DRAIN_BYTES - drained).min(buf.len());
        match tokio::time::timeout(remaining, reader.read(&mut buf[..want])).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => drained += n,
        }
    }
}

/// [`graceful_close_early`] for an accepted socket that has not been split
/// yet.
async fn graceful_close_tcp(tcp: &mut TcpStream) {
    let _ = tcp.shutdown().await;
    drain_early_input(tcp).await;
}

/// Answers a destination inside its connect-backoff window without dialling, then
/// closes the browser socket cleanly.
async fn refuse_backoff<R, W>(reader: &mut R, w: &mut W, secs: u64) -> Result<AfterRequest>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    warn!(
        retry_after_secs = secs,
        "HTTP proxy: destination in connect backoff; refusing this request early"
    );
    send_status_page(
        w,
        "503 Service Unavailable",
        &format!("Retry-After: {secs}\r\n"),
        "Destination unavailable",
        &format!(
            "<p>This destination refused the router's recent connections. \
             The proxy will try again in {secs} seconds.</p>"
        ),
    )
    .await;
    graceful_close_early(reader, w).await;
    Ok(AfterRequest::Close)
}

/// Replies with a minimal HTML page under `status`, the full status line, plus
/// any `extra` header lines such as `Retry-After`.
///
/// The connection always closes: these answers are written before the request
/// body has been read, so the socket must not carry another request
/// (prohibition 4).
async fn send_status_page<W: tokio::io::AsyncWriteExt + Unpin>(
    w: &mut W,
    status: &str,
    extra: &str,
    title: &str,
    body: &str,
) {
    let page = format!(
        "<!DOCTYPE html>\n<html>\n<head><meta charset=\"utf-8\"><title>{t}</title>\
<style>body{{font:100%/1.5em sans-serif;margin:0;padding:1.5em;background:#FAFAFA;color:#103456;}}\
h1{{font-size:1.7em;color:#894C84;}}</style></head>\n<body>\n<h1>{t}</h1>\n{body}\n</body>\n</html>\n",
        t = escape_html(title),
        body = body
    );
    let mut response = format!(
        "HTTP/1.1 {status}\r\n{extra}Content-Type: text/html; charset=UTF-8\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n",
        page.len()
    )
    .into_bytes();
    response.extend_from_slice(page.as_bytes());
    let _ = write_response_bounded(w, &response).await;
}

/// Answers a destination whose stream budget stayed exhausted for
/// [`GATE_MAX_WAIT`], or whose wait queue is full.
async fn refuse_busy<R, W>(reader: &mut R, w: &mut W) -> Result<AfterRequest>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    warn!("HTTP proxy: destination stream budget exhausted; answering 503");
    send_status_page(
        w,
        "503 Service Unavailable",
        &format!("Retry-After: {}\r\n", GATE_MAX_WAIT.as_secs()),
        "Destination busy",
        &format!(
            "<p>Too many streams to this destination are already open. \
             The proxy will try again in {} seconds.</p>",
            GATE_MAX_WAIT.as_secs()
        ),
    )
    .await;
    graceful_close_early(reader, w).await;
    Ok(AfterRequest::Close)
}

/// Answers a destination's `429` cooldown without opening a stream, whether the
/// cooldown is found at the first attempt or after a cold-start wait.
async fn refuse_throttled<R, W>(reader: &mut R, w: &mut W, wait_ms: u64) -> Result<AfterRequest>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    warn!(
        wait_secs = wait_ms / 1000,
        "HTTP proxy: destination is throttling this router; answering 429 without opening a stream"
    );
    let response = format!(
        "HTTP/1.1 429 Too Many Requests\r\nRetry-After: {}\r\n\
         Content-Type: text/html; charset=iso-8859-1\r\n\
         Content-Length: 0\r\nConnection: close\r\n\r\n",
        wait_ms / 1000 + 1
    );
    let _ = write_response_bounded(w, response.as_bytes()).await;
    graceful_close_early(reader, w).await;
    Ok(AfterRequest::Close)
}

/// Answers when the streaming endpoint lock stayed busy past the safety bound.
async fn refuse_stream_open<R, W>(reader: &mut R, w: &mut W) -> Result<AfterRequest>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    warn!("HTTP proxy: streaming endpoint busy; answering 503");
    send_status_page(
        w,
        "503 Service Unavailable",
        "Retry-After: 5\r\n",
        "Proxy busy",
        "<p>The proxy could not allocate an outbound stream in time. Try again shortly.</p>",
    )
    .await;
    graceful_close_early(reader, w).await;
    Ok(AfterRequest::Close)
}

/// The shared `504` page sent for a request that has used up its response
/// budget.
async fn send_gateway_timeout<W>(w: &mut W)
where
    W: tokio::io::AsyncWrite + Unpin,
{
    send_status_page(
        w,
        "504 Gateway Timeout",
        "",
        "Gateway Timeout",
        "<p>The destination did not answer in time. It may be offline or \
         overloaded; try again later.</p>",
    )
    .await;
}

/// Minimal `application/x-www-form-urlencoded` percent-decoding, with `+`
/// becoming a space.
fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            // A `%XX` triplet needs the three bytes at `i`, `i + 1` and `i + 2`,
            // and the last one must still lie inside the slice.
            b'%' if bytes.len() - i >= 3 => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                if let Ok(b) = u8::from_str_radix(hex, 16) {
                    out.push(b);
                    i += 3;
                    continue;
                }
                out.push(b'%');
                i += 1;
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

/// Raw bidirectional pump between the client socket and the I2P stream.
///
/// The mechanics live in [`crate::pump`], shared with the SAM and BOB bridges: the
/// pump wakes on `read_notify` instead of polling every 20 ms, moves 64 KiB per
/// wake-up instead of 8 KiB, and stops reading the client socket while
/// `send_buffer` is at its high watermark. It returns the number of application
/// bytes delivered to the client writer.
///
/// Two independent budgets guard against a destination that stops talking:
/// `first_byte_timeout` applies while nothing has been delivered yet, those
/// attempts being the ones the caller retries on a fresh stream, and
/// `body_idle_timeout` applies from the first delivered byte onwards, so a
/// transfer that dies mid-body is detected instead of hanging. The first is fed
/// by activity in either direction, the second only by delivered bytes; see
/// [`inactivity`]. Both leave the retry decision to the caller.
///
/// `client_idle_timeout` is the reference's browser-socket failsafe
/// (`BROWSER_READ_TIMEOUT`): when the client has sent nothing for that long the
/// connection is dropped, exactly like a socket read timeout on the browser socket
/// in the reference. Tunnels that the reference leaves untimed pass `None`, while
/// the `CONNECT` tunnel passes its own budgets instead, so that a dead one frees
/// its per-destination slot in minutes rather than hours.
///
/// `request_method` enables the response end-of-body detector: pass the method the
/// browser sent, so that a `HEAD` response is known to carry no body. `CONNECT` and
/// the other transparent bridges pass `None`, their bytes being an opaque tunnel
/// with no HTTP framing at all.
pub(crate) async fn pump_stream<R, W>(
    reader: &mut R,
    writer: &mut W,
    stream: &Arc<StdMutex<Stream>>,
    first_byte_timeout: Option<std::time::Duration>,
    body_idle_timeout: Option<std::time::Duration>,
    client_idle_timeout: Option<std::time::Duration>,
    request_method: Option<&str>,
) -> Result<usize>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let exchange = pump_http(
        reader,
        writer,
        stream,
        first_byte_timeout,
        body_idle_timeout,
        client_idle_timeout,
        request_method,
    )
    .await?;
    if exchange.outcome.completed {
        // The last body byte is on the browser socket, so the transaction is over
        // even though the origin keeps its half of the stream open. The proxy
        // closes its own half, nothing queued needing to go out any more, and lets
        // the caller return, which releases the per-destination slot immediately
        // instead of after the 60 s idle budget.
        close_stream(stream);
    }
    Ok(exchange.outcome.delivered)
}

/// The result of one pumped HTTP exchange (see [`pump_http`]).
#[derive(Debug, Clone, Copy)]
struct HttpExchange {
    outcome: crate::pump::PumpOutcome,
    /// The response ended exactly on its framed last byte, nothing followed it,
    /// and the origin did not ask to close (see [`ResponseFraming::reusable`]). The
    /// caller still has to check its own side, the request, and the stream state
    /// before reusing anything.
    reusable: bool,
    /// The response was strictly framed HTTP/1.1 without `Upgrade`, so the browser
    /// TCP socket may stay alive even if the origin sent `Connection: close` for its
    /// upstream stream.
    client_reusable: bool,
}

/// Called once with the raw bytes of the final response head, the first
/// non-`1xx` status line and its headers, before a byte of that response's body
/// is relayed. It is `Send` for the same reason as
/// [`crate::pump::DeliverHook`].
type FinalHeadHook<'a> = &'a mut (dyn FnMut(&[u8]) + Send);

/// [`pump_stream`] without the end-of-transaction close: the caller decides whether
/// a completed stream is closed or parked for keep-alive reuse.
async fn pump_http<R, W>(
    reader: &mut R,
    writer: &mut W,
    stream: &Arc<StdMutex<Stream>>,
    first_byte_timeout: Option<std::time::Duration>,
    body_idle_timeout: Option<std::time::Duration>,
    client_idle_timeout: Option<std::time::Duration>,
    request_method: Option<&str>,
) -> Result<HttpExchange>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut buffers = PumpBuffers::new();
    pump_http_with_buffers(
        &mut buffers,
        reader,
        writer,
        stream,
        first_byte_timeout,
        body_idle_timeout,
        client_idle_timeout,
        request_method,
        None,
    )
    .await
}

/// [`pump_http`] with caller-owned buffers: the keep-alive loop allocates the pair
/// once per browser connection instead of once per request.
#[allow(clippy::too_many_arguments)]
async fn pump_http_with_buffers<R, W>(
    buffers: &mut PumpBuffers,
    reader: &mut R,
    writer: &mut W,
    stream: &Arc<StdMutex<Stream>>,
    first_byte_timeout: Option<std::time::Duration>,
    body_idle_timeout: Option<std::time::Duration>,
    client_idle_timeout: Option<std::time::Duration>,
    request_method: Option<&str>,
    mut on_final_head: Option<FinalHeadHook<'_>>,
) -> Result<HttpExchange>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut framing = request_method.map(ResponseFraming::new);
    let framed = framing.is_some();
    // Body completion is measured from here: `handle_request` has just queued the
    // request head, so this is the same instant as the TTFB stage within a lock
    // acquisition.
    let body_diag_epoch = i2p_metrics::diag::is_enabled(i2p_metrics::DiagGroup::ClientProxy)
        .then(|| i2p_metrics::diag::active_epoch(i2p_metrics::DiagGroup::ClientProxy));
    let body_started = body_diag_epoch.map(|_| std::time::Instant::now());
    let mut detect = |bytes: &[u8]| {
        let Some(f) = framing.as_mut() else {
            return false;
        };
        let complete = f.feed(bytes);
        if let Some(head) = f.take_final_head() {
            if let Some(hook) = on_final_head.as_mut() {
                hook(&head);
            }
        }
        complete
    };
    let outcome = crate::pump::pump_with_buffers(
        buffers,
        reader,
        writer,
        stream,
        crate::pump::PumpOptions {
            first_byte_timeout,
            body_idle_timeout,
            client_idle_timeout,
        },
        framed.then_some(&mut detect as crate::pump::DeliverHook<'_>),
    )
    .await?;
    let reusable = outcome.completed
        && outcome.undelivered == 0
        && framing.as_ref().is_some_and(ResponseFraming::reusable);
    let client_reusable = outcome.completed
        && outcome.undelivered == 0
        && framing
            .as_ref()
            .is_some_and(ResponseFraming::client_reusable);
    if outcome.completed {
        if let (Some(started), Some(epoch)) = (body_started, body_diag_epoch) {
            if let Some(_g) =
                i2p_metrics::diag::DiagWriteGuard::try_enter(i2p_metrics::DiagGroup::ClientProxy)
            {
                if i2p_metrics::diag::active_epoch(i2p_metrics::DiagGroup::ClientProxy) == epoch {
                    i2p_metrics::METRICS.http_framed_complete.inc();
                    i2p_metrics::METRICS.http_requests_completed.inc();
                    i2p_metrics::METRICS
                        .http_body
                        .note_us(started.elapsed().as_micros() as u64);
                }
            }
        }
        debug!(
            delivered = outcome.delivered,
            reusable,
            "HTTP proxy: response body complete, ending the transaction"
        );
    }
    if outcome.stalled || outcome.no_response {
        // An unfinished request must not enter the completion histograms, nor pass
        // for a fast one either: it is counted here.
        i2p_metrics::METRICS.http_requests_timeout.inc();
    }
    if outcome.stalled {
        // The destination went silent mid-body: the pump has already reset the stream
        // instead of leaving it, and its tunnel, open for the client's own timeout.
        // `idle_secs` is the *measured* silence, reported the way a socket timeout
        // reports it ("idle for Xms"), while `budget_secs` is the configured limit
        // (`INACTIVITY_TIMEOUT`, also 60 s).
        warn!(
            delivered = outcome.delivered,
            sent = outcome.sent,
            idle_secs = outcome.idle_secs,
            budget_secs = body_idle_timeout.map(|d| d.as_secs()).unwrap_or(0),
            "HTTP proxy: transfer stalled mid-body; resetting the stream"
        );
    }
    if outcome.client_idle {
        info!(
            delivered = outcome.delivered,
            sent = outcome.sent,
            cap_secs = client_idle_timeout.map(|d| d.as_secs()).unwrap_or(0),
            "pump: client idle beyond the browser read timeout; closing"
        );
    }
    // The same pair is reported when the forwarders end ("sent: X received: Y"),
    // which is what makes a truncated transfer explainable after the fact.
    tracing::debug!(
        delivered = outcome.delivered,
        sent = outcome.sent,
        stalled = outcome.stalled,
        client_idle = outcome.client_idle,
        completed = outcome.completed,
        "pump: finished"
    );
    Ok(HttpExchange {
        outcome,
        reusable,
        client_reusable,
    })
}

/// Reads from an I2P stream until `done(buf)` returns `Some(T)`, the timeout
/// expires, or the stream closes.
async fn stream_read_until<T, F>(
    stream: &Arc<StdMutex<Stream>>,
    timeout: std::time::Duration,
    max_bytes: usize,
    mut done: F,
) -> Result<T>
where
    F: FnMut(&[u8]) -> Option<T>,
{
    let read_notify = {
        let st = stream
            .lock()
            .map_err(|_| anyhow::anyhow!("stream lock poisoned"))?;
        st.read_notify()
    };
    let deadline = tokio::time::Instant::now() + timeout;
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        let (got, ended) = {
            let mut st = stream
                .lock()
                .map_err(|_| anyhow::anyhow!("stream lock poisoned"))?;
            let n = st.read_some(&mut tmp);
            let ended = n == 0 && (st.status.is_terminal() || st.is_read_closed());
            (n, ended)
        };
        if got > 0 {
            buf.extend_from_slice(&tmp[..got]);
            if let Some(val) = done(&buf) {
                return Ok(val);
            }
            if buf.len() > max_bytes {
                anyhow::bail!("upstream outproxy reply exceeded {} bytes", max_bytes);
            }
            continue;
        }
        if ended {
            anyhow::bail!("upstream outproxy closed stream during handshake");
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            anyhow::bail!("upstream outproxy handshake timed out");
        }
        let _ = tokio::time::timeout(remaining, read_notify.notified()).await;
    }
}

/// Performs an HTTP `CONNECT target HTTP/1.1` handshake over an I2P stream to an
/// HTTP outproxy, used by HTTP proxy `CONNECT` and SOCKS outproxy tunnelling. It
/// returns any trailing payload bytes that arrived after `\r\n\r\n`.
pub(crate) async fn upstream_http_connect(
    stream: &Arc<StdMutex<Stream>>,
    target: &str,
    timeout: std::time::Duration,
) -> Result<Vec<u8>> {
    let req = format!(
        "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nUser-Agent: MYOB/6.66 (AN/ON)\r\n\r\n"
    );
    {
        let mut st = stream
            .lock()
            .map_err(|_| anyhow::anyhow!("stream lock poisoned"))?;
        st.send(req.as_bytes());
    }
    let (head, trailing) = stream_read_until(stream, timeout, MAX_HEAD, |buf| {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            return Some((buf[..pos + 4].to_vec(), buf[pos + 4..].to_vec()));
        }
        if let Some(pos) = buf.windows(2).position(|w| w == b"\n\n") {
            return Some((buf[..pos + 2].to_vec(), buf[pos + 2..].to_vec()));
        }
        None
    })
    .await?;
    let text = String::from_utf8_lossy(&head);
    let status_line = text.lines().next().unwrap_or_default();
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    if !(200..300).contains(&status) {
        anyhow::bail!("outproxy CONNECT rejected with status {}: {}", status, status_line.trim());
    }
    Ok(trailing)
}

/// Performs a SOCKS5 no-auth `CONNECT` handshake over an I2P stream to an I2P
/// SOCKS5 outproxy (`socks5://...`). It returns any trailing bytes that arrived
/// after the SOCKS5 reply.
pub(crate) async fn upstream_socks5_connect(
    stream: &Arc<StdMutex<Stream>>,
    atyp: u8,
    addr: &[u8],
    host: &str,
    port: u16,
    timeout: std::time::Duration,
) -> Result<Vec<u8>> {
    {
        let mut st = stream
            .lock()
            .map_err(|_| anyhow::anyhow!("stream lock poisoned"))?;
        // The greeting carries `VER=5`, `NMETHODS=1` and no authentication (`0x00`).
        st.send(&[5, 1, 0]);
    }
    let greet_rest = stream_read_until(stream, timeout, 64, |buf| {
        (buf.len() >= 2).then(|| (buf[0], buf[1], buf[2..].to_vec()))
    })
    .await?;
    if greet_rest.0 != 5 || greet_rest.1 != 0 {
        anyhow::bail!(
            "upstream SOCKS5 outproxy rejected no-auth greeting (ver={}, method={})",
            greet_rest.0,
            greet_rest.1
        );
    }

    // The SOCKS5 `CONNECT` request is built from the address type and target.
    let mut req = vec![5u8, 1, 0];
    match atyp {
        1 if addr.len() == 4 => {
            req.push(1);
            req.extend_from_slice(addr);
        }
        4 if addr.len() == 16 => {
            req.push(4);
            req.extend_from_slice(addr);
        }
        _ => {
            let hb = host.as_bytes();
            if hb.is_empty() || hb.len() > 255 {
                anyhow::bail!("invalid hostname length for upstream SOCKS5");
            }
            req.push(3);
            req.push(hb.len() as u8);
            req.extend_from_slice(hb);
        }
    }
    req.extend_from_slice(&port.to_be_bytes());
    {
        let mut st = stream
            .lock()
            .map_err(|_| anyhow::anyhow!("stream lock poisoned"))?;
        st.send(&req);
    }

    let mut pre = greet_rest.2;
    let parse_reply = |buf: &[u8]| -> Option<Result<(u8, Vec<u8>)>> {
        if buf.len() < 4 {
            return None;
        }
        if buf[0] != 5 {
            return Some(Err(anyhow::anyhow!("invalid upstream SOCKS5 reply version {}", buf[0])));
        }
        let rep = buf[1];
        let needed = match buf[3] {
            1 => 4 + 4 + 2,
            4 => 4 + 16 + 2,
            3 => {
                if buf.len() < 5 {
                    return None;
                }
                5 + buf[4] as usize + 2
            }
            other => {
                return Some(Err(anyhow::anyhow!("unknown upstream SOCKS5 ATYP {}", other)));
            }
        };
        if buf.len() < needed {
            return None;
        }
        Some(Ok((rep, buf[needed..].to_vec())))
    };

    let (rep, trailing) = if let Some(res) = parse_reply(&pre) {
        res?
    } else {
        let combined = std::mem::take(&mut pre);
        stream_read_until(stream, timeout, 512, |chunk| {
            let mut full = Vec::with_capacity(combined.len() + chunk.len());
            full.extend_from_slice(&combined);
            full.extend_from_slice(chunk);
            parse_reply(&full)
        })
        .await??
    };
    if rep != 0 {
        anyhow::bail!("upstream SOCKS5 outproxy rejected CONNECT with code {}", rep);
    }
    Ok(trailing)
}

#[cfg(test)]
mod tests;
