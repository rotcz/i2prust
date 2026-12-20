//! Static I2P server, HTTP-server, and client tunnels that can be configured
//! through `tunnels.json` or the conventional `tunnels.conf` INI format and
//! managed while the router runs through the Web Console API.
//!
//! A `server` tunnel publishes a persistent I2P destination
//! (`publish_leaseset = true`) and forwards accepted I2P streams to a local TCP
//! service at `host:port`; it may restrict callers with an `access_list` of
//! remote `.b32.i2p` names or hashes and may publish Proposal 167 LS2 service
//! records through `options`.
//!
//! An `http_server` tunnel behaves as a `server` tunnel while also allowing a
//! `Host:` rewrite (`host_override`) and, on the first request head, the
//! conventional `X-I2P-DestB32` and `X-I2P-DestHash` headers; any `X-I2P-*`
//! header supplied by the client is removed there so a caller cannot borrow an
//! identity it does not own.
//!
//! A `client` tunnel listens on a local TCP endpoint (`bind_address:bind_port`)
//! and opens outgoing I2P streams toward `destination:destination_port` from a
//! non-publishing local destination (`publish_leaseset = false`).

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Result};
use i2p_client::destination::DestinationContext;
use i2p_client::pump::{pump, PumpOptions, StreamLease};
use i2p_client::{b32_address, LookupCb};
use i2p_core::destination::LocalDestination;
use i2p_streaming::stream::Stream;
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tracing::{debug, error, info, warn};

use crate::dest::{DestinationRegistry, HostedDestination};
use crate::tunnel::TunnelManager;
use crate::tunnel_pool::{TunnelPoolConfig, TunnelPoolManager};

const DEFAULT_MAX_CONNECTIONS: usize = 256;
const LOCAL_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const ACCEPT_WAKE_SAFETY_TIMEOUT: Duration = Duration::from_secs(1);
const HTTP_SERVER_HEAD_TIMEOUT: Duration = Duration::from_secs(15);
const HTTP_SERVER_MAX_HEAD: usize = 16 * 1024;

fn default_true() -> bool {
    true
}

fn default_loopback() -> String {
    "127.0.0.1".to_string()
}

/// The kind of static user tunnel, which fixes the direction in which its
/// streams travel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserTunnelKind {
    /// A generic TCP server tunnel that carries services such as SSH, IRC, or Git
    /// to the I2P network without interpreting their traffic.
    Server,
    /// An HTTP server tunnel for an eepsite, which strips spoofed `X-I2P-*`
    /// headers from the first request head, optionally rewrites `Host:`, and injects
    /// the `X-I2P-DestB32` and `X-I2P-DestHash` headers when the remote identity is
    /// known.
    HttpServer,
    /// A TCP client tunnel that accepts connections on a local listener and
    /// carries each stream to a remote I2P destination.
    Client,
}

impl UserTunnelKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Server => "server",
            Self::HttpServer => "http_server",
            Self::Client => "client",
        }
    }
}

/// The persistent configuration of a single user tunnel, as written to
/// `tunnels.json` and read back at startup.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UserTunnelSpec {
    /// The unique name of the tunnel, drawn from one to sixty-four characters in
    /// `[a-zA-Z0-9._-]`.
    pub name: String,
    /// The mode in which the tunnel operates: `server`, `http_server`, or
    /// `client`.
    pub kind: UserTunnelKind,
    /// Whether the tunnel should be started automatically when the configuration
    /// is loaded.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// An optional key-file name stored beneath `<data_dir>/tunnels/`; server
    /// tunnels default to `<name>.keys.json` so their `.b32.i2p` address survives a
    /// restart, while client tunnels keep ephemeral keys unless a key file is named
    /// explicitly.
    #[serde(default)]
    pub keys: Option<String>,
    // The fields below configure the inbound side shared by `server` and
    // `http_server` tunnels.
    /// The local host to which incoming I2P streams are forwarded; it defaults
    /// to `127.0.0.1`.
    #[serde(default = "default_loopback")]
    pub host: String,
    /// The local TCP port that receives the forwarded I2P streams.
    #[serde(default)]
    pub port: u16,
    /// An optional I2P service port carried for informational purposes and LS2
    /// metadata; it defaults to `0`.
    #[serde(default)]
    pub in_port: u16,
    /// An optional `Host:` header override for `http_server` tunnels, which
    /// replaces the header seen by the local service.
    #[serde(default)]
    pub host_override: Option<String>,
    /// Whether an `http_server` tunnel injects `X-I2P-DestB32` and
    /// `X-I2P-DestHash` when the remote client identity is known; the default is
    /// `true`.
    #[serde(default = "default_true")]
    pub inject_i2p_headers: bool,
    /// An optional whitelist of remote client destinations, given as `.b32.i2p`
    /// names or base64 hashes, for `server` and `http_server` tunnels; an empty list
    /// allows every caller.
    #[serde(default)]
    pub access_list: Vec<String>,
    /// Optional LS2 options and Proposal 167 service records, expressed either
    /// as `i2cp.leaseSetOption.nnn` entries or as direct `_service._tcp` keys.
    #[serde(default)]
    pub options: HashMap<String, String>,
    // The fields below configure the outbound side used by client tunnels.
    /// The local address on which a `client` tunnel listens; it defaults to
    /// `127.0.0.1`.
    #[serde(default = "default_loopback")]
    pub bind_address: String,
    /// The local TCP port on which a `client` tunnel accepts connections.
    #[serde(default)]
    pub bind_port: u16,
    /// The remote I2P destination for a `client` tunnel, given as a `.i2p`
    /// name, a `.b32.i2p` or `.b33` address, or a base64 hash.
    #[serde(default)]
    pub destination: String,
    /// The remote I2P destination port for a `client` tunnel; it defaults to
    /// `0`.
    #[serde(default)]
    pub destination_port: u16,
    // The fields that follow override the default tunnel-pool shape for this
    // tunnel.
    #[serde(default)]
    pub inbound_length: Option<u32>,
    #[serde(default)]
    pub outbound_length: Option<u32>,
    #[serde(default)]
    pub inbound_quantity: Option<u32>,
    #[serde(default)]
    pub outbound_quantity: Option<u32>,
    #[serde(default)]
    pub max_connections: Option<usize>,
}

/// A live status snapshot of one user tunnel, returned by
/// `GET /api/tunnels/services` so the console can show what the running tunnel is
/// doing.
#[derive(Debug, Clone, Serialize)]
pub struct UserTunnelSnapshot {
    pub spec: UserTunnelSpec,
    pub running: bool,
    pub b32_address: Option<String>,
    pub active_connections: usize,
    pub total_connections: u64,
    pub rejected_connections: u64,
    pub inbound_tunnels: usize,
    pub outbound_tunnels: usize,
    pub last_error: Option<String>,
}

#[derive(Default)]
struct TunnelCounters {
    active: AtomicUsize,
    total: AtomicU64,
    rejected: AtomicU64,
}

struct RunningTunnel {
    dest_hash: [u8; 32],
    b32_address: String,
    counters: Arc<TunnelCounters>,
    handle: JoinHandle<()>,
}

struct TunnelRecord {
    spec: UserTunnelSpec,
    running: Option<RunningTunnel>,
    last_error: Option<String>,
}

/// Checks a [`UserTunnelSpec`] for consistency before it is saved or started,
/// so an invalid name, port, or destination fails while the failure is still
/// harmless.
pub fn validate_spec(spec: &UserTunnelSpec, protected_router_ports: &[u16]) -> Result<()> {
    if spec.name.is_empty() || spec.name.len() > 64 {
        return Err(anyhow!("tunnel name must be 1..=64 characters"));
    }
    if !spec
        .name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(anyhow!(
            "tunnel name '{}' contains invalid characters (allowed: A-Z, a-z, 0-9, '.', '_', '-')",
            spec.name
        ));
    }
    if let Some(keys) = &spec.keys {
        if !keys.trim().is_empty()
            && (keys.contains("..")
                || keys.contains('/')
                || keys.contains('\\')
                || keys.contains(':'))
        {
            return Err(anyhow!(
                "keys file name '{}' must be a plain file name without path separators",
                keys
            ));
        }
    }
    match spec.kind {
        UserTunnelKind::Server | UserTunnelKind::HttpServer => {
            if spec.host.trim().is_empty() {
                return Err(anyhow!("server tunnel '{}' requires a target host", spec.name));
            }
            if spec.port == 0 {
                return Err(anyhow!("server tunnel '{}' requires a non-zero target port", spec.name));
            }
            if is_loopback_or_wildcard(&spec.host) && protected_router_ports.contains(&spec.port) {
                return Err(anyhow!(
                    "server tunnel '{}' cannot forward to protected router control port {}",
                    spec.name,
                    spec.port
                ));
            }
        }
        UserTunnelKind::Client => {
            if spec.bind_address.trim().is_empty() {
                return Err(anyhow!("client tunnel '{}' requires a bind address", spec.name));
            }
            if spec.bind_port == 0 {
                return Err(anyhow!("client tunnel '{}' requires a non-zero bind_port", spec.name));
            }
            if spec.destination.trim().is_empty() {
                return Err(anyhow!("client tunnel '{}' requires a destination", spec.name));
            }
        }
    }
    Ok(())
}

fn is_loopback_or_wildcard(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return ip.is_loopback() || ip.is_unspecified();
    }
    false
}

/// Parses a `tunnels.conf` INI file into a list of [`UserTunnelSpec`] values,
/// recognising the conventional keys `type` (one of `server`, `http`, or
/// `client`), `host`, `port`, `inport`, `address`, `destination`,
/// `destinationport`, `keys`, `hostoverride`, `accesslist`, `inbound.length`,
/// `outbound.length`, `inbound.quantity`, `outbound.quantity`, and `enabled`,
/// together with `i2cp.leaseSetOption.*` entries and `_service._proto` records.
pub fn parse_tunnels_ini(content: &str) -> Result<Vec<UserTunnelSpec>> {
    let mut sections: Vec<(String, HashMap<String, String>)> = Vec::new();
    let mut current: Option<(String, HashMap<String, String>)> = None;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            if let Some(sec) = current.take() {
                sections.push(sec);
            }
            let name = line[1..line.len() - 1].trim().to_string();
            if name.is_empty() {
                return Err(anyhow!("empty section header in tunnels.conf"));
            }
            current = Some((name, HashMap::new()));
            continue;
        }
        let Some((_, map)) = current.as_mut() else {
            continue;
        };
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    if let Some(sec) = current {
        sections.push(sec);
    }

    let mut specs = Vec::with_capacity(sections.len());
    for (name, map) in sections {
        let get_ci = |key: &str| -> Option<String> {
            map.iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(key))
                .map(|(_, v)| v.clone())
        };
        let kind_raw = get_ci("type").unwrap_or_else(|| "client".to_string());
        let kind = match kind_raw.to_ascii_lowercase().as_str() {
            "server" | "irc" => UserTunnelKind::Server,
            "http" | "http_server" | "httpserver" => UserTunnelKind::HttpServer,
            "client" => UserTunnelKind::Client,
            other => {
                warn!(tunnel = %name, kind = %other, "tunnels.conf: skipping unsupported tunnel type");
                continue;
            }
        };
        let enabled = get_ci("enabled")
            .map(|v| !matches!(v.to_ascii_lowercase().as_str(), "false" | "0" | "no" | "off"))
            .unwrap_or(true);
        let keys = get_ci("keys").filter(|k| !k.is_empty() && !k.eq_ignore_ascii_case("transient"));
        let port = get_ci("port")
            .and_then(|v| v.parse::<u16>().ok())
            .unwrap_or(0);
        let in_port = get_ci("inport")
            .and_then(|v| v.parse::<u16>().ok())
            .unwrap_or(0);
        let destination_port = get_ci("destinationport")
            .and_then(|v| v.parse::<u16>().ok())
            .unwrap_or(0);
        let access_list = get_ci("accesslist")
            .map(|v| {
                v.split([',', ' ', '\t'])
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let mut options = HashMap::new();
        for (k, v) in &map {
            if k.starts_with("i2cp.leaseSetOption.") || k.starts_with('_') {
                options.insert(k.clone(), v.clone());
            }
        }
        let (host, bind_address, bind_port, srv_port) = match kind {
            UserTunnelKind::Server | UserTunnelKind::HttpServer => (
                get_ci("host").unwrap_or_else(default_loopback),
                default_loopback(),
                0,
                port,
            ),
            UserTunnelKind::Client => (
                default_loopback(),
                get_ci("address").unwrap_or_else(default_loopback),
                port,
                0,
            ),
        };
        specs.push(UserTunnelSpec {
            name,
            kind,
            enabled,
            keys,
            host,
            port: srv_port,
            in_port,
            host_override: get_ci("hostoverride").filter(|s| !s.is_empty()),
            inject_i2p_headers: true,
            access_list,
            options,
            bind_address,
            bind_port,
            destination: get_ci("destination").unwrap_or_default(),
            destination_port,
            inbound_length: get_ci("inbound.length").and_then(|v| v.parse().ok()),
            outbound_length: get_ci("outbound.length").and_then(|v| v.parse().ok()),
            inbound_quantity: get_ci("inbound.quantity").and_then(|v| v.parse().ok()),
            outbound_quantity: get_ci("outbound.quantity").and_then(|v| v.parse().ok()),
            max_connections: get_ci("maxconnections").and_then(|v| v.parse().ok()),
        });
    }
    Ok(specs)
}

/// Loads tunnel specifications from `path`, accepting both the JSON document
/// written by this module and the conventional INI syntax of `tunnels.conf`.
pub fn load_specs_from_path(path: &Path) -> Result<Vec<UserTunnelSpec>> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let raw = fs::read_to_string(path)?;
    let trimmed = raw.strip_prefix('\u{feff}').unwrap_or(&raw).trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if let Ok(specs) = serde_json::from_str::<Vec<UserTunnelSpec>>(trimmed) {
        return Ok(specs);
    }
    // When the path does not hold JSON, the content is given one more chance as
    // a `tunnels.conf` INI document.
    parse_tunnels_ini(trimmed)
}

/// Saves the specifications atomically as indented JSON, with permissions
/// restricted to `0600` on Unix.
pub fn save_specs_atomic(path: &Path, specs: &[UserTunnelSpec]) -> Result<()> {
    let data = serde_json::to_string_pretty(specs)?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let mut tmp_name = path.as_os_str().to_owned();
    tmp_name.push(".tmp");
    let tmp = PathBuf::from(tmp_name);

    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let write_res = (|| -> std::io::Result<()> {
        let mut f = opts.open(&tmp)?;
        f.write_all(data.as_bytes())?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// Parses one `access_list` entry, either a `.b32.i2p` name or a 44-character
/// base64 encoding of a 32-byte hash, into the underlying 32-byte destination
/// hash.
fn parse_access_hash(entry: &str) -> Option<[u8; 32]> {
    let s = entry.trim().trim_end_matches('.');
    if s.is_empty() {
        return None;
    }
    let lower = s.to_ascii_lowercase();
    if let Some(label) = lower.strip_suffix(".b32.i2p") {
        if label.len() == 52 {
            let decoded = i2p_core::blinding::base32_decode(label).ok()?;
            if decoded.len() == 32 {
                let mut h = [0u8; 32];
                h.copy_from_slice(&decoded);
                return Some(h);
            }
        }
    }
    if let Ok(bytes) = i2p_core::i2p_base64::decode(s) {
        if bytes.len() == 32 {
            let mut h = [0u8; 32];
            h.copy_from_slice(&bytes);
            return Some(h);
        }
    }
    None
}

/// Rewrites the first HTTP request head on an `http_server` tunnel: it removes
/// every `X-I2P-*` header supplied by the client so a caller cannot spoof an
/// identity, optionally replaces `Host:` with `host_override`, and optionally
/// injects the `X-I2P-DestB32` and `X-I2P-DestHash` headers for the known remote
/// identity.
pub fn rewrite_http_server_request_head(
    raw_head: &[u8],
    host_override: Option<&str>,
    inject_headers: bool,
    remote_hash: Option<[u8; 32]>,
) -> Vec<u8> {
    let text = String::from_utf8_lossy(raw_head);
    let crlf = raw_head.ends_with(b"\r\n\r\n");
    let sep = if crlf { "\r\n" } else { "\n" };
    let mut lines = text.split('\n').map(|l| l.trim_end_matches('\r'));
    let Some(req_line) = lines.next() else {
        return raw_head.to_vec();
    };
    let mut out = String::with_capacity(raw_head.len() + 128);
    out.push_str(req_line);
    out.push_str(sep);
    let mut host_written = false;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, _)) = line.split_once(':') {
            let lname = name.trim().to_ascii_lowercase();
            // Nothing the client writes in an `X-I2P-*` header can be trusted, so each
            // such header is discarded before the head is rebuilt.
            if lname.starts_with("x-i2p-") {
                continue;
            }
            if lname == "host" {
                if let Some(override_host) = host_override {
                    if !host_written {
                        out.push_str("Host: ");
                        out.push_str(override_host);
                        out.push_str(sep);
                        host_written = true;
                    }
                    continue;
                }
            }
        }
        out.push_str(line);
        out.push_str(sep);
    }
    if let Some(override_host) = host_override {
        if !host_written {
            out.push_str("Host: ");
            out.push_str(override_host);
            out.push_str(sep);
        }
    }
    if inject_headers {
        if let Some(hash) = remote_hash {
            out.push_str("X-I2P-DestB32: ");
            out.push_str(&b32_address(&hash));
            out.push_str(sep);
            out.push_str("X-I2P-DestHash: ");
            out.push_str(&i2p_core::i2p_base64::encode(hash));
            out.push_str(sep);
        }
    }
    out.push_str(sep);
    out.into_bytes()
}

/// The manager that owns the lifecycle of every static user tunnel, from the
/// first load of `tunnels.json` to a later stop or removal.
#[derive(Clone)]
pub struct UserTunnelManager {
    data_dir: PathBuf,
    save_path: PathBuf,
    load_path: PathBuf,
    registry: DestinationRegistry,
    pools: TunnelPoolManager,
    tunnels: TunnelManager,
    base_client_pool_cfg: TunnelPoolConfig,
    lookup: LookupCb,
    protected_router_ports: Vec<u16>,
    records: Arc<Mutex<Vec<TunnelRecord>>>,
}

impl UserTunnelManager {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        data_dir: PathBuf,
        tunnels_file_override: Option<String>,
        registry: DestinationRegistry,
        pools: TunnelPoolManager,
        tunnels: TunnelManager,
        base_client_pool_cfg: TunnelPoolConfig,
        lookup: LookupCb,
        protected_router_ports: Vec<u16>,
    ) -> Self {
        let default_json = data_dir.join("tunnels.json");
        let default_conf = data_dir.join("tunnels.conf");
        let (load_path, save_path) = match tunnels_file_override
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(p) => {
                let pb = PathBuf::from(p);
                let save = if pb.extension().is_some_and(|e| e.eq_ignore_ascii_case("conf")) {
                    default_json.clone()
                } else {
                    pb.clone()
                };
                (pb, save)
            }
            None => {
                if default_json.exists() || !default_conf.exists() {
                    (default_json.clone(), default_json)
                } else {
                    (default_conf, default_json)
                }
            }
        };

        Self {
            data_dir,
            save_path,
            load_path,
            registry,
            pools,
            tunnels,
            base_client_pool_cfg,
            lookup,
            protected_router_ports,
            records: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Loads the configured tunnels from disk and starts each one whose `enabled`
    /// flag is set, returning the number that started.
    pub async fn load_and_start(&self) -> Result<usize> {
        let specs = load_specs_from_path(&self.load_path)?;
        let mut started = 0usize;
        for spec in specs {
            if let Err(e) = validate_spec(&spec, &self.protected_router_ports) {
                warn!(tunnel = %spec.name, error = %e, "user_tunnels: skipping invalid tunnel config");
                let mut recs = self.records.lock().await;
                recs.push(TunnelRecord {
                    spec,
                    running: None,
                    last_error: Some(e.to_string()),
                });
                continue;
            }
            let enabled = spec.enabled;
            let name = spec.name.clone();
            {
                let mut recs = self.records.lock().await;
                recs.push(TunnelRecord {
                    spec,
                    running: None,
                    last_error: None,
                });
            }
            if enabled {
                match self.start_record(&name).await {
                    Ok(()) => started += 1,
                    Err(e) => {
                        error!(tunnel = %name, error = %e, "user_tunnels: failed to start tunnel");
                    }
                }
            }
        }
        if started > 0 {
            info!(
                started,
                file = %self.load_path.display(),
                "user_tunnels: started configured tunnels"
            );
        }
        Ok(started)
    }

    /// Creates or replaces a tunnel specification, persists the change to disk,
    /// and starts or restarts the tunnel at once when it is enabled.
    pub async fn upsert(&self, spec: UserTunnelSpec) -> Result<UserTunnelSnapshot> {
        validate_spec(&spec, &self.protected_router_ports)?;
        let name = spec.name.clone();
        let should_run = spec.enabled;

        // Any running instance under the same name is stopped before the new
        // specification takes its place.
        self.stop_record(&name).await;

        {
            let mut recs = self.records.lock().await;
            if let Some(existing) = recs.iter_mut().find(|r| r.spec.name == name) {
                existing.spec = spec;
                existing.last_error = None;
            } else {
                recs.push(TunnelRecord {
                    spec,
                    running: None,
                    last_error: None,
                });
            }
            let all_specs: Vec<UserTunnelSpec> = recs.iter().map(|r| r.spec.clone()).collect();
            save_specs_atomic(&self.save_path, &all_specs)?;
        }

        if should_run {
            let _ = self.start_record(&name).await;
        }
        self.snapshot_one(&name)
            .await
            .ok_or_else(|| anyhow!("tunnel '{}' disappeared after upsert", name))
    }

    /// Enables or disables an existing tunnel at runtime and writes the resulting
    /// state to `tunnels.json`.
    pub async fn set_enabled(&self, name: &str, enabled: bool) -> Result<UserTunnelSnapshot> {
        {
            let mut recs = self.records.lock().await;
            let Some(rec) = recs.iter_mut().find(|r| r.spec.name == name) else {
                return Err(anyhow!("tunnel '{}' not found", name));
            };
            rec.spec.enabled = enabled;
            rec.last_error = None;
            let all_specs: Vec<UserTunnelSpec> = recs.iter().map(|r| r.spec.clone()).collect();
            save_specs_atomic(&self.save_path, &all_specs)?;
        }
        if enabled {
            let _ = self.start_record(name).await;
        } else {
            self.stop_record(name).await;
        }
        self.snapshot_one(name)
            .await
            .ok_or_else(|| anyhow!("tunnel '{}' not found", name))
    }

    /// Stops and removes a tunnel, retiring its destination and tunnel pool so no
    /// listener or lease remains behind.
    pub async fn delete(&self, name: &str) -> Result<bool> {
        self.stop_record(name).await;
        let removed = {
            let mut recs = self.records.lock().await;
            let before = recs.len();
            recs.retain(|r| r.spec.name != name);
            let removed = recs.len() != before;
            if removed {
                let all_specs: Vec<UserTunnelSpec> = recs.iter().map(|r| r.spec.clone()).collect();
                save_specs_atomic(&self.save_path, &all_specs)?;
            }
            removed
        };
        Ok(removed)
    }

    /// Returns a live status snapshot for every configured tunnel, whether or not
    /// it is currently running.
    pub async fn snapshots(&self) -> Vec<UserTunnelSnapshot> {
        type SnapshotItem = (
            UserTunnelSpec,
            Option<([u8; 32], String, Arc<TunnelCounters>)>,
            Option<String>,
        );
        let items: Vec<SnapshotItem> = {
            let recs = self.records.lock().await;
            recs.iter()
                .map(|r| {
                    (
                        r.spec.clone(),
                        r.running
                            .as_ref()
                            .map(|run| (run.dest_hash, run.b32_address.clone(), run.counters.clone())),
                        r.last_error.clone(),
                    )
                })
                .collect()
        };

        let mut out = Vec::with_capacity(items.len());
        for (spec, run, last_error) in items {
            let (running, b32_addr, active, total, rejected, in_tuns, out_tuns) = match run {
                Some((hash, b32, counters)) => {
                    let (in_c, out_c) = if let Some(pool) = self.pools.pool_of(&hash).await {
                        (pool.inbound_count().await, pool.outbound_count().await)
                    } else {
                        (0, 0)
                    };
                    (
                        true,
                        Some(b32),
                        counters.active.load(Ordering::Relaxed),
                        counters.total.load(Ordering::Relaxed),
                        counters.rejected.load(Ordering::Relaxed),
                        in_c,
                        out_c,
                    )
                }
                None => {
                    let b32 = self.peek_saved_b32(&spec);
                    (false, b32, 0, 0, 0, 0, 0)
                }
            };
            out.push(UserTunnelSnapshot {
                spec,
                running,
                b32_address: b32_addr,
                active_connections: active,
                total_connections: total,
                rejected_connections: rejected,
                inbound_tunnels: in_tuns,
                outbound_tunnels: out_tuns,
                last_error,
            });
        }
        out
    }

    async fn snapshot_one(&self, name: &str) -> Option<UserTunnelSnapshot> {
        self.snapshots()
            .await
            .into_iter()
            .find(|s| s.spec.name == name)
    }

    fn key_path_for(&self, spec: &UserTunnelSpec) -> Option<PathBuf> {
        let dir = self.data_dir.join("tunnels");
        match &spec.keys {
            Some(k) if !k.trim().is_empty() => Some(dir.join(k.trim())),
            _ => match spec.kind {
                UserTunnelKind::Server | UserTunnelKind::HttpServer => {
                    Some(dir.join(format!("{}.keys.json", spec.name)))
                }
                UserTunnelKind::Client => None,
            },
        }
    }

    fn peek_saved_b32(&self, spec: &UserTunnelSpec) -> Option<String> {
        let path = self.key_path_for(spec)?;
        let local = LocalDestination::load(&path).ok()?;
        Some(b32_address(local.ident_hash()))
    }

    fn pool_config_for(&self, spec: &UserTunnelSpec) -> TunnelPoolConfig {
        let mut cfg = self.base_client_pool_cfg.clone();
        if let Some(l) = spec.inbound_length {
            cfg.inbound_length = Some((l as usize).clamp(1, 7));
        }
        if let Some(l) = spec.outbound_length {
            cfg.outbound_length = Some((l as usize).clamp(1, 7));
        }
        if let Some(q) = spec.inbound_quantity {
            cfg.inbound_count = Some((q as usize).clamp(1, 8));
        }
        if let Some(q) = spec.outbound_quantity {
            cfg.outbound_count = Some((q as usize).clamp(1, 8));
        }
        cfg
    }

    async fn stop_record(&self, name: &str) {
        let old = {
            let mut recs = self.records.lock().await;
            recs.iter_mut()
                .find(|r| r.spec.name == name)
                .and_then(|r| r.running.take())
        };
        if let Some(run) = old {
            run.handle.abort();
            self.registry.remove(&run.dest_hash);
            self.pools.remove_destination_pool(&run.dest_hash).await;
            self.tunnels.retire_pool(run.dest_hash).await;
            info!(tunnel = %name, b32 = %run.b32_address, "user_tunnels: stopped tunnel");
        }
    }

    async fn start_record(&self, name: &str) -> Result<()> {
        self.stop_record(name).await;
        let spec = {
            let recs = self.records.lock().await;
            recs.iter()
                .find(|r| r.spec.name == name)
                .map(|r| r.spec.clone())
                .ok_or_else(|| anyhow!("tunnel '{}' not found", name))?
        };
        if let Err(e) = validate_spec(&spec, &self.protected_router_ports) {
            self.set_record_error(name, Some(e.to_string())).await;
            return Err(e);
        }

        let local = match self.key_path_for(&spec) {
            Some(path) => {
                if let Some(parent) = path.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                match LocalDestination::load_or_generate(&path) {
                    Ok((d, _)) => d,
                    Err(e) => {
                        self.set_record_error(name, Some(e.to_string())).await;
                        return Err(e);
                    }
                }
            }
            None => LocalDestination::generate(),
        };

        let identity = local.identity.clone();
        let dest_hash = *identity.ident_hash();
        let b32 = b32_address(&dest_hash);
        let signing_key = local.signing_key.to_bytes().to_vec();
        let remote_ids: i2p_streaming::stream::RemoteIdentityMap = Default::default();
        let mut dest_ctx =
            DestinationContext::new_with_remote_identity_source(local, remote_ids.clone());

        // The configured LS2 options and Proposal 167 service records are attached
        // to the destination before the tunnel starts.
        if !spec.options.is_empty() {
            let mut ls_opts = i2p_core::service_record::extract_i2cp_leaseset_options(&spec.options);
            for (k, v) in &spec.options {
                if !k.starts_with("i2cp.leaseSetOption.") {
                    ls_opts.push((k.clone(), v.clone()));
                }
            }
            if !ls_opts.is_empty() {
                dest_ctx.set_leaseset_options(ls_opts);
            }
        }

        let shared_ctx = Arc::new(Mutex::new(dest_ctx));
        let streaming = crate::streaming::new_shared_with_identity(
            identity.to_bytes(),
            signing_key,
            remote_ids,
            self.registry.outbox_notify(),
            self.registry.router_outbox_budget(),
        );
        let publish_leaseset = matches!(
            spec.kind,
            UserTunnelKind::Server | UserTunnelKind::HttpServer
        );

        let counters = Arc::new(TunnelCounters::default());
        let pool_cfg = self.pool_config_for(&spec);

        // The client TCP listener is bound before the destination is registered, so
        // a port conflict fails cleanly without leaving a destination entry behind.
        let handle = match spec.kind {
            UserTunnelKind::Client => {
                let bind_addr = format!("{}:{}", spec.bind_address, spec.bind_port);
                let listener = match TcpListener::bind(&bind_addr).await {
                    Ok(l) => l,
                    Err(e) => {
                        let msg = format!("failed to bind {}: {}", bind_addr, e);
                        self.set_record_error(name, Some(msg.clone())).await;
                        return Err(anyhow!(msg));
                    }
                };
                self.registry.add(
                    dest_hash,
                    HostedDestination {
                        name: Some(format!("tunnel:{}", spec.name)),
                        ctx: shared_ctx,
                        streaming: Some(streaming.clone()),
                        app: None,
                        datagram: None,
                        i2cp_out: None,
                        publish_leaseset: false,
                    },
                );
                let pool = self
                    .pools
                    .ensure_destination_pool(dest_hash, pool_cfg)
                    .await;
                pool.set_standby_capable(true);

                let lookup = self.lookup.clone();
                let counters_bg = counters.clone();
                let spec_bg = spec.clone();
                tokio::spawn(async move {
                    run_client_tunnel_loop(listener, streaming, lookup, spec_bg, counters_bg).await;
                })
            }
            UserTunnelKind::Server | UserTunnelKind::HttpServer => {
                self.registry.add(
                    dest_hash,
                    HostedDestination {
                        name: Some(format!("tunnel:{}", spec.name)),
                        ctx: shared_ctx,
                        streaming: Some(streaming.clone()),
                        app: None,
                        datagram: None,
                        i2cp_out: None,
                        publish_leaseset,
                    },
                );
                let _pool = self
                    .pools
                    .ensure_destination_pool(dest_hash, pool_cfg)
                    .await;

                let counters_bg = counters.clone();
                let spec_bg = spec.clone();
                tokio::spawn(async move {
                    run_server_tunnel_loop(streaming, spec_bg, counters_bg).await;
                })
            }
        };

        {
            let mut recs = self.records.lock().await;
            if let Some(rec) = recs.iter_mut().find(|r| r.spec.name == name) {
                rec.running = Some(RunningTunnel {
                    dest_hash,
                    b32_address: b32.clone(),
                    counters,
                    handle,
                });
                rec.last_error = None;
            }
        }
        info!(
            tunnel = %spec.name,
            kind = spec.kind.as_str(),
            b32 = %b32,
            "user_tunnels: started tunnel"
        );
        Ok(())
    }

    async fn set_record_error(&self, name: &str, err: Option<String>) {
        let mut recs = self.records.lock().await;
        if let Some(rec) = recs.iter_mut().find(|r| r.spec.name == name) {
            rec.last_error = err;
        }
    }
}

async fn run_client_tunnel_loop(
    listener: TcpListener,
    streaming: crate::streaming::SharedStreaming,
    lookup: LookupCb,
    spec: UserTunnelSpec,
    counters: Arc<TunnelCounters>,
) {
    let max_conns = spec.max_connections.unwrap_or(DEFAULT_MAX_CONNECTIONS).max(1);
    let limiter = Arc::new(tokio::sync::Semaphore::new(max_conns));
    loop {
        match listener.accept().await {
            Ok((tcp, peer)) => {
                let _ = tcp.set_nodelay(true);
                let Ok(permit) = limiter.clone().try_acquire_owned() else {
                    counters.rejected.fetch_add(1, Ordering::Relaxed);
                    debug!(tunnel = %spec.name, %peer, "user_tunnels: client connection limit reached");
                    drop(tcp);
                    continue;
                };
                let streaming = streaming.clone();
                let lookup = lookup.clone();
                let counters = counters.clone();
                let dest_str = spec.destination.clone();
                let dest_port = spec.destination_port;
                let tunnel_name = spec.name.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    counters.total.fetch_add(1, Ordering::Relaxed);
                    counters.active.fetch_add(1, Ordering::Relaxed);
                    let res = handle_client_tunnel_conn(
                        tcp,
                        &streaming,
                        &lookup,
                        &dest_str,
                        dest_port,
                    )
                    .await;
                    counters.active.fetch_sub(1, Ordering::Relaxed);
                    if let Err(e) = res {
                        debug!(tunnel = %tunnel_name, error = %e, "user_tunnels: client connection ended");
                    }
                });
            }
            Err(e) => {
                error!(tunnel = %spec.name, error = %e, "user_tunnels: client accept error");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

async fn resolve_tunnel_destination(dest: &str, lookup: &LookupCb) -> Option<[u8; 32]> {
    if let Some(h) = parse_access_hash(dest) {
        return Some(h);
    }
    if let Ok(bytes) = i2p_core::i2p_base64::decode(dest.trim()) {
        if let Some(id) = i2p_core::identity::IdentityEx::from_bytes(&bytes) {
            return Some(*id.ident_hash());
        }
    }
    // The lookup callback is polled briefly so that an asynchronous `.b33` or
    // ELS2 resolution has time to settle.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        if let Some(resolved) = lookup(dest) {
            if let Some(h) = resolved.hash() {
                return Some(h);
            }
            // While ELS2 resolution is still pending, the loop waits for the
            // notification or the next short retry instead of giving up immediately.
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                return None;
            }
            let notify = i2p_client::host_resolve_notify();
            let _ = tokio::time::timeout(rem.min(Duration::from_millis(400)), notify.notified()).await;
            continue;
        }
        return None;
    }
}

async fn handle_client_tunnel_conn(
    tcp: TcpStream,
    streaming: &crate::streaming::SharedStreaming,
    lookup: &LookupCb,
    destination: &str,
    dest_port: u16,
) -> Result<()> {
    let Some(dest_hash) = resolve_tunnel_destination(destination, lookup).await else {
        return Err(anyhow!("could not resolve destination '{}'", destination));
    };
    let stream = {
        streaming
            .lock()
            .await
            .create_outgoing_stream(dest_hash, dest_port)
    };
    let lease = StreamLease::new(stream);
    if let Ok(mut st) = lease.handle().lock() {
        st.open();
    }
    let (mut r, mut w) = tcp.into_split();
    pump(&mut r, &mut w, lease.handle(), PumpOptions::default(), None).await?;
    Ok(())
}

async fn run_server_tunnel_loop(
    streaming: crate::streaming::SharedStreaming,
    spec: UserTunnelSpec,
    counters: Arc<TunnelCounters>,
) {
    let max_conns = spec.max_connections.unwrap_or(DEFAULT_MAX_CONNECTIONS).max(1);
    let slots = Arc::new(tokio::sync::Semaphore::new(max_conns));
    let allowed: Option<HashSet<[u8; 32]>> = if spec.access_list.is_empty() {
        None
    } else {
        let mut set = HashSet::new();
        for entry in &spec.access_list {
            if let Some(h) = parse_access_hash(entry) {
                set.insert(h);
            } else {
                warn!(tunnel = %spec.name, entry = %entry, "user_tunnels: ignoring invalid access_list entry");
            }
        }
        Some(set)
    };
    let target = format!("{}:{}", spec.host, spec.port);
    let mut wake = { streaming.lock().await.incoming_wake() };
    loop {
        let Ok(permit) = Arc::clone(&slots).acquire_owned().await else {
            return;
        };
        let accepted = { streaming.lock().await.accept_incoming() };
        let Some(stream) = accepted else {
            drop(permit);
            let _ = tokio::time::timeout(ACCEPT_WAKE_SAFETY_TIMEOUT, wake.changed()).await;
            continue;
        };

        let remote_hash = stream.lock().ok().and_then(|st| {
            st.remote_identity
                .as_ref()
                .map(|id| *id.ident_hash())
                .or(st.remote_dest_key)
        });

        if let Some(allow_set) = &allowed {
            let permitted = remote_hash.is_some_and(|h| allow_set.contains(&h));
            if !permitted {
                counters.rejected.fetch_add(1, Ordering::Relaxed);
                if let Ok(mut st) = stream.lock() {
                    st.reset();
                }
                warn!(
                    tunnel = %spec.name,
                    remote = ?remote_hash.map(|h| b32_address(&h)),
                    "user_tunnels: rejected incoming stream not in access_list"
                );
                drop(permit);
                continue;
            }
        }

        let target = target.clone();
        let counters = counters.clone();
        let is_http = spec.kind == UserTunnelKind::HttpServer;
        let host_override = spec.host_override.clone();
        let inject_headers = spec.inject_i2p_headers;
        let tunnel_name = spec.name.clone();
        tokio::spawn(async move {
            let _permit = permit;
            counters.total.fetch_add(1, Ordering::Relaxed);
            counters.active.fetch_add(1, Ordering::Relaxed);
            let res = handle_server_tunnel_conn(
                stream,
                &target,
                is_http,
                host_override.as_deref(),
                inject_headers,
                remote_hash,
            )
            .await;
            counters.active.fetch_sub(1, Ordering::Relaxed);
            if let Err(e) = res {
                debug!(tunnel = %tunnel_name, error = %e, "user_tunnels: server forward ended");
            }
        });
    }
}

async fn read_first_http_head_from_stream(
    stream: &Arc<std::sync::Mutex<Stream>>,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let read_notify = {
        let st = stream
            .lock()
            .map_err(|_| anyhow!("stream lock poisoned"))?;
        st.read_notify()
    };
    let deadline = tokio::time::Instant::now() + HTTP_SERVER_HEAD_TIMEOUT;
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        let (got, ended) = {
            let mut st = stream
                .lock()
                .map_err(|_| anyhow!("stream lock poisoned"))?;
            let n = st.read_some(&mut tmp);
            let ended = n == 0 && (st.status.is_terminal() || st.is_read_closed());
            (n, ended)
        };
        if got > 0 {
            buf.extend_from_slice(&tmp[..got]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                return Ok((buf[..pos + 4].to_vec(), buf[pos + 4..].to_vec()));
            }
            if let Some(pos) = buf.windows(2).position(|w| w == b"\n\n") {
                return Ok((buf[..pos + 2].to_vec(), buf[pos + 2..].to_vec()));
            }
            if buf.len() > HTTP_SERVER_MAX_HEAD {
                return Ok((buf, Vec::new()));
            }
            continue;
        }
        if ended {
            return Ok((buf, Vec::new()));
        }
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return Err(anyhow!("timed out reading HTTP request head"));
        }
        let _ = tokio::time::timeout(rem, read_notify.notified()).await;
    }
}

async fn handle_server_tunnel_conn(
    stream: Arc<std::sync::Mutex<Stream>>,
    target: &str,
    is_http: bool,
    host_override: Option<&str>,
    inject_headers: bool,
    remote_hash: Option<[u8; 32]>,
) -> Result<()> {
    let mut lease = StreamLease::new(stream);
    let tcp = match tokio::time::timeout(LOCAL_CONNECT_TIMEOUT, TcpStream::connect(target)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            lease.mark_abort();
            return Err(anyhow!("failed to connect local target {}: {}", target, e));
        }
        Err(_) => {
            lease.mark_abort();
            return Err(anyhow!("timed out connecting local target {}", target));
        }
    };
    let _ = tcp.set_nodelay(true);
    let (mut r, mut w) = tcp.into_split();

    if is_http && (host_override.is_some() || inject_headers) {
        let (raw_head, trailing) = read_first_http_head_from_stream(lease.handle()).await?;
        if !raw_head.is_empty() {
            let rewritten =
                rewrite_http_server_request_head(&raw_head, host_override, inject_headers, remote_hash);
            w.write_all(&rewritten).await?;
            if !trailing.is_empty() {
                w.write_all(&trailing).await?;
            }
            w.flush().await?;
        }
    }

    pump(&mut r, &mut w, lease.handle(), PumpOptions::default(), None).await?;
    Ok(())
}

#[cfg(test)]
mod tests;
