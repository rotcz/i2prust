//! I2PControl exposes a JSON-RPC 2.0 HTTP interface through which a local
//! operator may watch and steer the I2P router.
//!
//! The endpoint answers on POST /jsonrpc and lets an external application
//! inquire after the router's status, uptime, version, NetDB size, tunnels and
//! sessions, request an orderly shutdown, or read and change network settings.
//!
//! - Query the router's status, uptime, version, NetDB size, tunnels and
//!   sessions.
//! - Request that the router shut down.
//! - Read and change network settings.
//!
//! # API Methods
//!
//! | Method | Description |
//! |--------|-------------|
//! | `RouterInfo` | Returns router status, uptime, version and related fields |
//! | `RouterManager` | Manages the router, including shutdown |
//! | `NetworkSetting` | Reads and changes network settings |
//!
//! # Usage
//!
//! ```text
//! POST /jsonrpc
//! Content-Type: application/json
//!
//! {"jsonrpc":"2.0","id":"1","method":"RouterInfo","params":{}}
//! ```

use crate::constant_time::constant_time_eq;
use crate::context::RouterContext;
use crate::daemon::Daemon;
use crate::profiles::PeerProfiles;
use crate::reseed::ReseedManager;
use crate::tunnel::TunnelManager;
use crate::tunnel_pool::TunnelPoolManager;
use anyhow::Result;
use base64::Engine;
use i2p_netdb::NetDb;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::sync::Mutex;
use tracing::{info, warn};

// The JSON-RPC message types come first: a request as it arrives, the response
// that carries either a result or an error, and the error object itself.

/// A JSON-RPC 2.0 request as it arrives from the wire.
///
/// The `jsonrpc` member is accepted and quietly forgotten: serde drops fields
/// the struct does not name, and nothing ever read the parsed value, since
/// every response stamps its own "2.0".
#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    #[serde(default)]
    id: serde_json::Value,
    method: String,
    #[serde(default)]
    params: serde_json::Value,
}

/// A JSON-RPC 2.0 response, carrying either a result or an error under the
/// version it always names.
#[derive(Debug, Serialize)]
struct JsonRpcResponse {
    jsonrpc: String,
    #[serde(skip_serializing_if = "serde_json::Value::is_null")]
    id: serde_json::Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<JsonRpcError>,
}

/// A JSON-RPC 2.0 error object with its numeric code, human-readable message
/// and optional data.
#[derive(Debug, Serialize)]
struct JsonRpcError {
    code: i32,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<serde_json::Value>,
}

impl JsonRpcResponse {
    fn success(id: serde_json::Value, result: serde_json::Value) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id,
            result: Some(result),
            error: None,
        }
    }

    fn error(id: serde_json::Value, code: i32, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
                data: None,
            }),
        }
    }

    fn parse_error() -> Self {
        Self::error(serde_json::Value::Null, -32700, "Parse error")
    }

    fn method_not_found(id: serde_json::Value, method: &str) -> Self {
        Self::error(id, -32601, format!("Method not found: {}", method))
    }

    fn invalid_params(id: serde_json::Value, msg: impl Into<String>) -> Self {
        Self::error(id, -32602, msg)
    }

    fn internal_error(id: serde_json::Value, msg: impl Into<String>) -> Self {
        Self::error(id, -32603, msg)
    }
}

// The I2PControl server follows: its configuration, the long-lived handles it
// keeps to the router's parts, and the listener that turns requests into
// answers.

/// Configuration for the I2PControl endpoint: whether it listens, where it
/// listens, and under which token.
#[derive(Debug, Clone)]
pub struct I2PControlConfig {
    /// Whether the JSON-RPC endpoint is enabled at all.
    pub enabled: bool,
    /// The address on which the HTTP listener waits.
    pub bind_address: String,
    /// The port on which the HTTP listener waits.
    pub port: u16,
    /// The shared authentication token; an empty string leaves the endpoint
    /// open without a check.
    pub auth_token: String,
}

impl Default for I2PControlConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bind_address: "127.0.0.1".to_string(),
            port: 7651,
            auth_token: String::new(),
        }
    }
}

/// The I2PControl server, which offers a JSON-RPC 2.0 API over HTTP and keeps
/// lazy handles to the router's moving parts.
#[derive(Clone)]
pub struct I2PControl {
    config: Arc<I2PControlConfig>,
    ctx: Arc<Mutex<Option<RouterContext>>>,
    daemon: Arc<Mutex<Option<Daemon>>>,
    netdb: Arc<Mutex<Option<NetDb>>>,
    tunnel_mgr: Arc<Mutex<Option<TunnelManager>>>,
    pool_mgr: Arc<Mutex<Option<TunnelPoolManager>>>,
    profiling: Arc<Mutex<Option<PeerProfiles>>>,
    reseed_mgr: Arc<Mutex<Option<ReseedManager>>>,
}

impl I2PControl {
    /// Creates a new server from the given configuration, with every handle
    /// still empty.
    pub fn new(config: I2PControlConfig) -> Self {
        Self {
            config: Arc::new(config),
            ctx: Arc::new(Mutex::new(None)),
            daemon: Arc::new(Mutex::new(None)),
            netdb: Arc::new(Mutex::new(None)),
            tunnel_mgr: Arc::new(Mutex::new(None)),
            pool_mgr: Arc::new(Mutex::new(None)),
            profiling: Arc::new(Mutex::new(None)),
            reseed_mgr: Arc::new(Mutex::new(None)),
        }
    }

    /// Installs the router context whose state the `RouterInfo` and
    /// `NetworkSetting` calls report.
    pub async fn set_router_context(&self, ctx: RouterContext) {
        *self.ctx.lock().await = Some(ctx);
    }

    /// Installs the daemon handle whose lifecycle status `RouterInfo` reports.
    pub async fn set_daemon(&self, daemon: Daemon) {
        *self.daemon.lock().await = Some(daemon);
    }

    /// Installs the NetDB handle from which the size and floodfill counts are
    /// read.
    pub async fn set_netdb(&self, netdb: NetDb) {
        *self.netdb.lock().await = Some(netdb);
    }

    /// Installs the tunnel manager handle that supplies the active and pending
    /// tunnel counts.
    pub async fn set_tunnel_manager(&self, mgr: TunnelManager) {
        *self.tunnel_mgr.lock().await = Some(mgr);
    }

    /// Installs the tunnel pool manager handle whose pool count appears in
    /// `RouterInfo`.
    pub async fn set_pool_manager(&self, mgr: TunnelPoolManager) {
        *self.pool_mgr.lock().await = Some(mgr);
    }

    /// Installs the peer profile store whose live `RouterProfile` aggregates
    /// feed the statistics block.
    pub async fn set_profiles(&self, profiles: PeerProfiles) {
        *self.profiling.lock().await = Some(profiles);
    }

    /// Installs the reseed manager whose decision says whether the router needs
    /// fresh router information.
    pub async fn set_reseed_manager(&self, mgr: ReseedManager) {
        *self.reseed_mgr.lock().await = Some(mgr);
    }

    /// Starts the I2PControl HTTP server.
    ///
    /// The listener binds the configured address and port and accepts JSON-RPC
    /// 2.0 calls sent by HTTP POST to `/jsonrpc`.
    pub async fn run(&self) -> Result<()> {
        if !self.config.enabled {
            return Ok(());
        }

        let addr = format!("{}:{}", self.config.bind_address, self.config.port);
        let listener = tokio::net::TcpListener::bind(&addr).await?;
        info!(addr = %addr, "I2PControl endpoint started");

        let this = self.clone();
        tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((mut stream, _peer_addr)) => {
                        let handler = this.clone();
                        tokio::spawn(async move {
                            // The request is read in full, headers up to the
                            // blank line and then exactly `Content-Length` body
                            // bytes, because a single `read()` returned only
                            // what the first TCP segment happened to carry, and
                            // a JSON-RPC call whose body arrived in a second
                            // segment was answered with a parse error while a
                            // slowloris client could occupy the task
                            // indefinitely.
                            let request = match read_http_request(&mut stream).await {
                                Some(r) => r,
                                None => return,
                            };

                            // Since the endpoint binds loopback by default,
                            // requests that a browser could send on behalf of
                            // another site are refused while that is so: a
                            // foreign `Host` header suggests DNS rebinding, a
                            // cross-site `Origin` or `Sec-Fetch-Site` betrays
                            // another page, and a body that is not JSON cannot
                            // come from an HTML form or a `mode: "no-cors"`
                            // request. Because `RouterManager` can shut the
                            // router down, an empty `auth_token` must never be
                            // drivable from a web page.
                            if handler.config.bind_address.starts_with("127.")
                                || handler.config.bind_address == "::1"
                                || handler.config.bind_address == "localhost"
                            {
                                let has_body = request
                                    .split_once("\r\n\r\n")
                                    .map(|(_, b)| !b.trim().is_empty())
                                    .unwrap_or(false);
                                if !crate::web_console::is_loopback_host(&request)
                                    || !crate::web_console::origin_is_local(&request)
                                    || (has_body && !crate::web_console::is_json_body(&request))
                                {
                                    warn!(
                                        host = crate::web_console::header_value(&request, "host")
                                            .unwrap_or(""),
                                        origin = crate::web_console::header_value(&request, "origin")
                                            .unwrap_or(""),
                                        "I2PControl: cross-origin or non-JSON request rejected"
                                    );
                                    let resp = JsonRpcResponse::error(
                                        serde_json::Value::Null,
                                        -32002,
                                        "Forbidden: loopback JSON-RPC only",
                                    );
                                    let _ = write_http_response(&mut stream, &resp).await;
                                    return;
                                }
                            }

                            // The HTTP envelope is parsed next so that only the
                            // JSON body is kept.
                            let body = match extract_json_body(&request) {
                                Some(b) => b.to_string(),
                                None => {
                                    let resp = JsonRpcResponse::parse_error();
                                    let _ = write_http_response(&mut stream, &resp).await;
                                    return;
                                }
                            };

                            // The body is then read as a JSON-RPC request, with
                            // any syntax error answered by the standard parse
                            // error.
                            let req: JsonRpcRequest = match serde_json::from_str(&body) {
                                Ok(r) => r,
                                Err(e) => {
                                    warn!(error = %e, "I2PControl JSON parse error");
                                    let resp = JsonRpcResponse::parse_error();
                                    let _ = write_http_response(&mut stream, &resp).await;
                                    return;
                                }
                            };

                            // When an authentication token is configured it is
                            // compared in constant time through
                            // `constant_time_eq`, since a secret compared byte
                            // by byte at the first mismatch leaks a little of
                            // itself in the timing.
                            if !handler.config.auth_token.is_empty() {
                                let provided = extract_auth_token(&request).unwrap_or_default();
                                if !constant_time_eq(
                                    provided.as_bytes(),
                                    handler.config.auth_token.as_bytes(),
                                ) {
                                    let resp = JsonRpcResponse::error(
                                        req.id,
                                        -32001,
                                        "Authentication required",
                                    );
                                    let _ = write_http_response(&mut stream, &resp).await;
                                    return;
                                }
                            }

                            // With the request authenticated, the named method
                            // is dispatched and its response written back.
                            let response = handler.handle_method(&req).await;
                            let _ = write_http_response(&mut stream, &response).await;
                        });
                    }
                    Err(e) => {
                        warn!(error = %e, "I2PControl accept error");
                    }
                }
            }
        });

        Ok(())
    }

    /// Dispatches one JSON-RPC method call to its handler, or answers with the
    /// standard method-not-found error.
    async fn handle_method(&self, req: &JsonRpcRequest) -> JsonRpcResponse {
        match req.method.as_str() {
            "RouterInfo" => self.handle_router_info(req).await,
            "RouterManager" => self.handle_router_manager(req).await,
            "NetworkSetting" => self.handle_network_setting(req).await,
            _ => JsonRpcResponse::method_not_found(req.id.clone(), &req.method),
        }
    }

    /// Answers `RouterInfo`, gathering the router's state, uptime, version,
    /// NetDB, tunnel and pool figures into a single result.
    async fn handle_router_info(&self, req: &JsonRpcRequest) -> JsonRpcResponse {
        let ctx = self.ctx.lock().await;
        let ctx = match ctx.as_ref() {
            Some(c) => c,
            None => {
                return JsonRpcResponse::internal_error(
                    req.id.clone(),
                    "Router context not initialized",
                );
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
        let shutdown_requested = ctx.is_shutdown_requested();
        let public_key = *ctx.public_key();
        let active_peers: std::collections::HashSet<[u8; 32]> = ctx.active_peer_set().await;

        // The daemon's own lifecycle status is read first, falling back to
        // `Unknown` when no daemon handle is installed.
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

        // The NetDB contributes its total router count and its floodfill count,
        // or zero for either when absent.
        let netdb_size = {
            let netdb = self.netdb.lock().await;
            match netdb.as_ref() {
                Some(n) => n.count().await,
                None => 0,
            }
        };
        let netdb_floodfills = {
            let netdb = self.netdb.lock().await;
            match netdb.as_ref() {
                Some(n) => n.floodfill_count().await,
                None => 0,
            }
        };

        // The tunnel manager reports how many tunnels are active and how many
        // are still pending.
        let (active_tunnels, pending_tunnels) = {
            let tunnel_mgr = self.tunnel_mgr.lock().await;
            match tunnel_mgr.as_ref() {
                Some(t) => (t.active_count().await, t.pending_count().await),
                None => (0, 0),
            }
        };

        // The tunnel pool manager reports how many pools it currently holds.
        let pool_count = {
            let pool_mgr = self.pool_mgr.lock().await;
            match pool_mgr.as_ref() {
                Some(p) => p.pool_count().await,
                None => 0,
            }
        };

        // What is reported here is the reseed decision rather than a raw timer,
        // as `ReseedManager::reseed_due` explains: a healthy table is never
        // reseeded.
        let reseed_needed = {
            let reseed = self.reseed_mgr.lock().await;
            match reseed.as_ref() {
                Some(r) => r.reseed_due(netdb_size, netdb_floodfills).await,
                None => false,
            }
        };

        // When peer profiling is available, its live `RouterProfile` aggregates
        // are collected into a short summary of peers, round trips and tunnel
        // outcomes.
        let profiling_json = {
            let profiling = self.profiling.lock().await;
            match profiling.as_ref() {
                Some(p) => {
                    let stats = p.stats_with_active(&active_peers).await;
                    Some(serde_json::json!({
                        "total_peers": stats.total_peers,
                        "connected_peers": stats.connected_peers,
                        "reliable_peers": stats.reliable_peers,
                        "avg_rtt_ms": stats.avg_rtt_ms,
                        "total_tunnel_successes": stats.tunnel_successes,
                        "total_tunnel_failures": stats.tunnel_failures,
                    }))
                }
                None => None,
            }
        };

        // The `resources` block was made to render the same snapshot that
        // `GET /api/status` and the five-minute `router resources` line produce, so
        // an I2PControl dashboard such as a Prometheus exporter or Grafana sees an
        // identical field set. The tunnel and pool handles are cloned out before
        // `capture` is called, because `capture` takes their internal locks and
        // holding the outer mutexes across it would invert the lock order used by
        // the rest of the handler.
        let resources_json = {
            let tunnel_mgr = self.tunnel_mgr.lock().await.clone();
            let pool_mgr = self.pool_mgr.lock().await.clone();
            crate::metrics_view::RouterResourceSnapshot::capture(
                Some(ctx),
                None,
                tunnel_mgr.as_ref(),
                pool_mgr.as_ref(),
                None,
                None,
            )
            .await
            .to_json()
        };

        let mut result = serde_json::json!({
            "status": state_str,
            "daemon_status": daemon_status_str,
            "uptime": uptime_str,
            "uptime_secs": uptime_secs,
            "version": env!("CARGO_PKG_VERSION"),
            "router_public_key": base64::engine::general_purpose::STANDARD
                .encode(public_key),
            "netdb_size": netdb_size,
            "session_count": session_count,
            "active_tunnels": active_tunnels,
            "pending_tunnels": pending_tunnels,
            "pool_count": pool_count,
            "reseed_needed": reseed_needed,
            "shutdown_requested": shutdown_requested,
        });

        // The profiling block is attached only when a profile store was
        // installed.
        if let Some(profiling_val) = profiling_json {
            result["profiling"] = profiling_val;
        }
        // The `resources` block added gathers queues, latency, drops and memory,
        // and it is purely additive: every pre-existing key keeps its name and its
        // shape.
        result["resources"] = resources_json;

        JsonRpcResponse::success(req.id.clone(), result)
    }

    /// Answers `RouterManager`, which currently understands only the `shutdown`
    /// action and asks both the router context and the daemon to stop.
    async fn handle_router_manager(&self, req: &JsonRpcRequest) -> JsonRpcResponse {
        let params = match req.params.as_object() {
            Some(p) => p,
            None => {
                return JsonRpcResponse::invalid_params(req.id.clone(), "Params must be an object");
            }
        };

        let action = match params.get("action").and_then(|v| v.as_str()) {
            Some(a) => a,
            None => {
                return JsonRpcResponse::invalid_params(
                    req.id.clone(),
                    "Missing 'action' parameter",
                );
            }
        };

        match action {
            "shutdown" => {
                // The router context is asked to shut down, which stops new
                // work from being admitted.
                {
                    let ctx_guard = self.ctx.lock().await;
                    if let Some(ctx) = ctx_guard.as_ref() {
                        ctx.request_shutdown();
                        info!("I2PControl: shutdown requested");
                    }
                }

                // The daemon handle, when present, is asked for the same
                // shutdown so that its status reflects it.
                {
                    let daemon_guard = self.daemon.lock().await;
                    if let Some(daemon) = daemon_guard.as_ref() {
                        daemon.request_shutdown();
                    }
                }

                JsonRpcResponse::success(
                    req.id.clone(),
                    serde_json::json!({
                        "result": "ok",
                        "message": "Shutdown requested"
                    }),
                )
            }
            _ => JsonRpcResponse::invalid_params(
                req.id.clone(),
                format!("Unknown action: {}", action),
            ),
        }
    }

    /// Answers `NetworkSetting`, returning one requested setting when a `key`
    /// is named and the complete map otherwise.
    async fn handle_network_setting(&self, req: &JsonRpcRequest) -> JsonRpcResponse {
        let params = match req.params.as_object() {
            Some(p) => p,
            None => {
                return JsonRpcResponse::invalid_params(req.id.clone(), "Params must be an object");
            }
        };

        let ctx_guard = self.ctx.lock().await;
        let ctx = match ctx_guard.as_ref() {
            Some(c) => c,
            None => {
                return JsonRpcResponse::internal_error(
                    req.id.clone(),
                    "Router context not initialized",
                );
            }
        };

        let config = ctx.config();

        // When the caller names a specific key, only that setting is returned,
        // wrapped with the key that asked for it.
        if let Some(key) = params.get("key").and_then(|v| v.as_str()) {
            let value = match key {
                "ntcp2.port" => serde_json::json!(config.ntcp2_bind_port),
                "ntcp2.host" => serde_json::json!(config.ntcp2_bind_host),
                "ssu2.port" => serde_json::json!(config.ssu2_bind_port),
                "ssu2.host" => serde_json::json!(config.ssu2_bind_host),
                "data_dir" => serde_json::json!(config.data_dir.to_string_lossy().to_string()),
                _ => {
                    return JsonRpcResponse::error(
                        req.id.clone(),
                        -32000,
                        format!("Unknown setting: {}", key),
                    );
                }
            };
            return JsonRpcResponse::success(
                req.id.clone(),
                serde_json::json!({ "key": key, "value": value }),
            );
        }

        // Without a key the complete set of settings is returned in one object.
        let settings = serde_json::json!({
            "ntcp2.port": config.ntcp2_bind_port,
            "ntcp2.host": config.ntcp2_bind_host,
            "ssu2.port": config.ssu2_bind_port,
            "ssu2.host": config.ssu2_bind_host,
            "data_dir": config.data_dir.to_string_lossy().to_string(),
        });

        JsonRpcResponse::success(req.id.clone(), settings)
    }
}

// Small helpers read an HTTP request and write its response, keeping the
// JSON-RPC handler above free of framing detail.

/// Extracts the body from an HTTP request, trusting the first blank line to
/// mark where the headers end.
fn extract_json_body(request: &str) -> Option<&str> {
    // The separator is usually a double CRLF, though a bare double newline is
    // accepted in its place.
    if let Some(pos) = request.find("\r\n\r\n") {
        Some(&request[pos + 4..])
    } else if let Some(pos) = request.find("\n\n") {
        Some(&request[pos + 2..])
    } else {
        None
    }
}

/// The largest request accepted, counted over headers and JSON-RPC body
/// together, which is 64 KiB.
const MAX_REQUEST_BYTES: usize = 64 * 1024;

/// Reads one HTTP request from the stream: headers up to the blank line, then
/// exactly `Content-Length` body bytes.
///
/// A single `read()` is not enough, since a JSON-RPC body routinely arrives in
/// a second TCP segment and truncating it answered a perfectly valid call with
/// a parse error; the read is bounded in both size and time so that a slowloris
/// client cannot pin the task forever.
async fn read_http_request(stream: &mut tokio::net::TcpStream) -> Option<String> {
    use tokio::io::AsyncReadExt;
    const HEAD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
    let mut buf: Vec<u8> = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(pos) = find_head_end(&buf) {
            break pos;
        }
        if buf.len() >= MAX_REQUEST_BYTES {
            warn!("I2PControl: request headers exceed the size cap");
            return None;
        }
        let n = match tokio::time::timeout(HEAD_TIMEOUT, stream.read(&mut chunk)).await {
            Ok(Ok(0)) => return None,
            Ok(Ok(n)) => n,
            Ok(Err(e)) => {
                warn!(error = %e, "I2PControl read error");
                return None;
            }
            Err(_) => {
                warn!("I2PControl: request headers timed out");
                return None;
            }
        };
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let content_length = crate::web_console::header_value(&head, "content-length")
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(0);
    if content_length > MAX_REQUEST_BYTES {
        warn!(content_length, "I2PControl: body exceeds the size cap");
        return None;
    }
    let body_start = head_end + 4;
    while buf.len() < body_start + content_length {
        if buf.len() >= MAX_REQUEST_BYTES {
            return None;
        }
        let n = match tokio::time::timeout(HEAD_TIMEOUT, stream.read(&mut chunk)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => n,
            Ok(Err(e)) => {
                warn!(error = %e, "I2PControl body read error");
                break;
            }
            Err(_) => {
                warn!("I2PControl: request body timed out");
                break;
            }
        };
        buf.extend_from_slice(&chunk[..n]);
    }
    Some(String::from_utf8_lossy(&buf).to_string())
}

/// Finds the double CRLF that ends the HTTP headers and returns the offset
/// where it begins.
fn find_head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Pulls the authentication token out of the request's `Authorization` header,
/// whatever scheme prefixes it.
fn extract_auth_token(request: &str) -> Option<&str> {
    for line in request.lines() {
        if line.to_lowercase().starts_with("authorization:") {
            let value = line.split_once(':')?.1.trim();
            // The `token` scheme is accepted when it prefixes the value.
            if let Some(token) = value.strip_prefix("token ") {
                return Some(token.trim());
            }
            // The `Bearer` scheme is accepted as well, and a bare value is
            // taken as the token itself.
            if let Some(token) = value.strip_prefix("Bearer ") {
                return Some(token.trim());
            }
            return Some(value);
        }
    }
    None
}

/// Writes a JSON-RPC response as an HTTP response with no CORS header:
/// `Access-Control-Allow-Origin: *` would let any web page drive the control
/// API from a browser, while the endpoint is meant for local tools, and
/// same-origin desktop clients have no need of CORS.
async fn write_http_response(
    stream: &mut tokio::net::TcpStream,
    response: &JsonRpcResponse,
) -> Result<(), std::io::Error> {
    use tokio::io::AsyncWriteExt;

    let body = serde_json::to_string(response).unwrap_or_default();
    let headers = format!(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n",
        body.len()
    );

    stream.write_all(headers.as_bytes()).await?;
    stream.write_all(body.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}

// The tests for the JSON-RPC surface, the HTTP helpers and the handlers are
// kept in the submodule beside this file.

#[cfg(test)]
mod tests;
