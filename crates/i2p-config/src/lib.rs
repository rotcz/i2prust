use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::{fs, io::Write, path::PathBuf};
use tracing::info;

pub mod defaults;
pub mod paths;

pub use paths::default_data_dir;

fn default_true() -> bool {
    true
}

/// Router configuration, the quiet ledger of everything the daemon has been told
/// about itself.
///
/// `#[serde(default)]` keeps the file format forward-compatible: a field that is
/// missing -- `upnp_enabled` in a configuration written by an older build, say --
/// falls back to the value `Config::default()` assigns, as though the file had
/// never spoken of it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub data_dir: PathBuf,
    /// The logging filter, which the web console may apply **live**, without a
    /// restart.
    ///
    /// It accepts the presets `off` / `error` / `warn` / `info` / `debug` / `trace`,
    /// or a full `tracing` directive list so that one noisy module can be muted while
    /// the rest stays at a lower level (`info,i2p_router::hooks=off`). `None`, the
    /// default, keeps whatever `RUST_LOG` set at startup.
    ///
    /// This exists because the router's own log volume is its dominant I/O cost: a
    /// 15 h DEBUG run writes ~4 GB, and 78 % of the lines come from a single
    /// module. At `info` the same run produced ~4 lines/s instead of ~156.
    #[serde(default)]
    pub log_filter: Option<String>,
    pub ntcp2_bind_host: String,
    pub ntcp2_bind_port: u16,
    pub ssu2_bind_host: String,
    pub ssu2_bind_port: u16,
    // The SSU2 engine knobs that answer to live tuning (see `SpecUdp::set_tuning`);
    // they are applied at startup and hot-applied from the web console, without the
    // ceremony of a restart.
    pub ssu2_idle_timeout_secs: Option<u64>,
    pub ssu2_half_open_limit: Option<usize>,
    pub ssu2_token_max_age_secs: Option<u64>,
    /// The path MTU for SSU2 over IPv4 and IPv6, known in the settings vocabulary as
    /// `ssu2.mtu4` and `ssu2.mtu6`, clamped by the engine to 1280..1500. When unset,
    /// the value is auto-detected from the network interface of the bind address,
    /// following the reference MTU policy, and otherwise settles at 1500; it is
    /// advertised in the RouterInfo SSU2 address whenever it is smaller than 1500.
    pub ssu2_mtu4: Option<u16>,
    pub ssu2_mtu6: Option<u16>,
    /// The maximum number of concurrent transit tunnels (`limits.transittunnels`,
    /// default 2000, a client-sized pool that may be raised for a floodfill). Builds
    /// are rejected with retCode 30 as the transit count approaches the limit,
    /// following the published congestion policy; a value of 0 means the router never
    /// accepts transit tunnels.
    pub max_transit_tunnels: u32,
    /// The router's bandwidth limits in KBytes/s, named
    /// `i2np.bandwidth.inboundKBytesPerSecond` and
    /// `i2np.bandwidth.outboundKBytesPerSecond` in the published configuration. The
    /// outbound limit paces every session and tunnel send, while the inbound limit
    /// accounts for received traffic; 0 means unlimited, and both may be hot-applied.
    pub bandwidth_in_kbps: u32,
    pub bandwidth_out_kbps: u32,
    /// The burst rates in KBytes/s for the same two directions, named
    /// `i2np.bandwidth.inboundBurstKBytesPerSecond` and
    /// `i2np.bandwidth.outboundBurstKBytesPerSecond`, with defaults of 300 and 60.
    /// The limiter saves up to 60 s of burst-rate credit while idle and spends it
    /// above the base rate; each burst rate is clamped to at least the base rate and
    /// ignored while that base is 0 (unlimited). Both may be hot-applied.
    pub bandwidth_in_burst_kbps: u32,
    pub bandwidth_out_burst_kbps: u32,
    /// The explicit published bandwidth class in the RouterInfo `caps`: `L`, `O`,
    /// `P` or `X`, matched case-insensitively, while the lower classes `K`, `M` and
    /// `N` fold into `L`. `None`, an empty string or "auto" derives the class from
    /// the KB/s limits above, preserving the published `bandwidth = L` configuration
    /// behavior; floodfills are published at least `O` regardless, following the rule
    /// that raises their advertised class. Hot-appliable.
    pub bandwidth_class: Option<String>,
    // Session pool housekeeping, whose quiet thresholds may be tuned while the
    // router runs.
    /// A soft cap for the session pool: while the router holds more sessions than
    /// this, the idle reaper closes the quietest SSU2 sessions every 30 s. An unset
    /// or `null` field takes [`defaults::DEFAULT_SESSION_MAX`] (900), exactly as a
    /// missing field does; `Some(0)` disables the reaper. Closed peers reconnect on
    /// demand, so only silent sessions are dropped. Hot-appliable.
    pub session_max: Option<usize>,
    /// Pre-emptive dialing stops at this many sessions, though requests arriving on
    /// demand are still served, so the pool settles below `session_max`. An unset or
    /// `null` field takes [`defaults::DEFAULT_SESSION_DIAL_CAP`] (300, where it once
    /// stood at 700); `Some(0)` disables the cap, allowing pre-emptive dialing to grow
    /// the pool without bound. Hot-appliable.
    pub session_dial_cap: Option<usize>,
    // The tunnel pool settings, which may be tuned while the router runs.
    /// The tunnel count per direction maintained by the exploratory pool; the
    /// published default is 2.
    pub exploratory_tunnels: Option<u32>,
    /// The exploratory outbound hop count, recorded in the published constants as
    /// `DEFAULT_OB_LENGTH = 3`.
    pub exploratory_out_hops: Option<u32>,
    /// The exploratory inbound hop count, recorded in the published constants as
    /// `DEFAULT_IB_EXPL_LENGTH = 2`.
    pub exploratory_in_hops: Option<u32>,
    /// The tunnel count per direction maintained by the client (destination) pools.
    pub client_tunnels: Option<u32>,
    /// The client outbound hop count, whose published default is 3.
    pub client_out_hops: Option<u32>,
    /// The client inbound hop count, the return half of the same route.
    pub client_in_hops: Option<u32>,
    /// An override for hop-count randomization: each build picks `hops + U[0,
    /// variance]`, following the reference length-variance rule, under which a
    /// positive variance only ever *lengthens* a tunnel and shortening is not
    /// exposed.
    ///
    /// `None`, the default, means **the reference defaults per pool and direction**:
    /// exploratory inbound 1, exploratory outbound 0, and client pools 0 in both
    /// directions (published constants `DEFAULT_IB_EXPL_LENGTH_VARIANCE = 1`,
    /// `DEFAULT_OB_EXPL_LENGTH_VARIANCE = 0`, `DEFAULT_LENGTH_VARIANCE = 0`). `Some(n)`
    /// forces `n` on every direction of both pool families.
    pub tunnel_length_variance: Option<u32>,
    // External IP detection at startup, restricted to UPnP IGD alone. There is
    // deliberately no clearnet "what is my IP" probe; without UPnP the address is
    // learned from peers at runtime, through the SSU2 `Address` block or PeerTest,
    // and the RouterInfo stays unpublished until then.
    pub upnp_enabled: bool,
    /// Publish directly reachable transport addresses (NTCP2 host and port). Disabled
    /// by default: a firewalled router must not advertise dialable addresses it
    /// cannot answer, for peers would dial, time out and mark the router unreachable,
    /// which in turn makes their peer tests reject us. Enable it after forwarding the
    /// TCP port, and for SSU2 once a peer test proves the UDP endpoint.
    pub advertise_direct: bool,
    /// An operator-supplied external IPv4 address, used as the publication address
    /// when `advertise_direct` is on and neither UPnP nor a proven peer-test
    /// endpoint has supplied one, which is the ordinary case behind a router
    /// without an IGD. There is no probing: the operator asserts that this is the
    /// public address, and a private, loopback or wildcard value is rejected with a
    /// warning and ignored. Applied immediately on change, without a restart.
    pub external_ip: Option<String>,
    /// An operator-supplied external IPv6 address, governed by the same rules as
    /// [`Self::external_ip`].
    pub external_ip6: Option<String>,
    // Participation in the NetDB floodfill role, storing RouterInfos for the network
    // and answering database lookups; it publishes the 'f' capability flag.
    pub is_floodfill: bool,
    /// Host an ECIES destination inside the router process (the destination-layer
    /// data path, with ephemeral keys for now). Off by default.
    pub destination_enabled: bool,
    /// Publish the secondary "echo peer" destination with the hybrid
    /// ECIES-X25519+ML-KEM-768 crypto type (proposal 169): sessions towards it use
    /// the `IKhfselg2` ratchet handshake. Off by default (classical type 4); an
    /// existing `echo.keys.json` keeps the type it recorded.
    pub pq_ratchet: bool,
    /// PQ hybrid NTCP2 (the `ntcp2-hybrid` specification at the 0.9.69 revision):
    /// advertise the `pq` option in published NTCP2 addresses and dial the hybrid
    /// handshake towards peers that publish it. On by default for parity with the
    /// reference behavior; inbound hybrid connections are accepted whenever the
    /// feature is enabled.
    pub ntcp2_pq: bool,
    /// The NTCP2 transport version (`ntcp2.version`): 2 means classic, while 3, 4 and
    /// 5 select ML-KEM-512, ML-KEM-768 and ML-KEM-1024 hybrid; the published address
    /// keeps `v=2` and carries the variant as `pq=3|4|5`, following the published
    /// wire convention.
    pub ntcp2_version: u8,
    /// PQ hybrid SSU2 (the `ssu2-hybrid` specification at the 0.9.70 revision):
    /// advertise `pq="4,3"` in published SSU2 addresses, MTU permitting, and offer
    /// the hybrid handshake to capable peers.
    pub ssu2_pq: bool,
    // The address book, with `hosts.txt` naming and subscriptions.
    /// Enable the local address book (`<data_dir>/addressbook/hosts.txt`, with
    /// subscription fetching); names resolve through SAM, I2CP, BOB and the proxies.
    pub addressbook_enabled: bool,
    /// The subscription refresh interval in hours, named `update_delay` in the address
    /// book settings, with a default of 12.
    pub addressbook_update_hours: u32,
    /// Additional subscription URLs, comma-separated, merged with
    /// `addressbook/subscriptions.txt`, which holds one URL per line.
    pub addressbook_subscriptions: String,
    /// Address-helper support in the HTTP proxy (`?i2paddresshelper=` jump links; the
    /// `httpproxy.addresshelper` setting, on by default): the parameter registers the
    /// name in the local address book after a confirmation page, with the referer and
    /// `update=true` protections included. The proxy reads this setting at startup, so
    /// a restart is required.
    pub addresshelper_enabled: Option<bool>,
    /// Jump-service links on the HTTP proxy's "host not found" page (`jumpservices`):
    /// comma-separated or space-separated `name=URL-prefix` entries. `None` or an
    /// empty value uses the published defaults -- reg.i2p, stats.i2p, identiguy.i2p
    /// and notbob.i2p, pinned to their b32 addresses. Restart required.
    pub jump_servers: Option<String>,
    // The web console, the router's quiet HTTP dashboard.
    /// Enable the built-in web console, the small window through which the operator watches the router's weather.
    pub web_console_enabled: bool,
    /// The bind address of the console HTTP server.
    pub web_console_bind: String,
    /// The port of the console HTTP server.
    pub web_console_port: u16,
    /// The basic-auth password; an empty string means no authentication.
    pub web_console_password: String,
    /// An optional PEM certificate file used to serve the web console over HTTPS/TLS.
    #[serde(default)]
    pub web_console_tls_cert: Option<String>,
    /// An optional PEM PKCS#8 private key file paired with `web_console_tls_cert`.
    #[serde(default)]
    pub web_console_tls_key: Option<String>,
    /// An optional path to an IP, CIDR or RouterHash blocklist file; when absent,
    /// `<data_dir>/blocklist.txt` is used if it is present.
    #[serde(default)]
    pub blocklist_file: Option<String>,
    /// Enable periodic Sybil and Eclipse cluster detection over NetDB snapshots.
    #[serde(default = "default_true")]
    pub sybil_detection_enabled: bool,
    /// An optional soft ceiling on in-memory NetDB RouterInfo entries, defaulting to
    /// 25 000.
    #[serde(default)]
    pub netdb_max_routers: Option<usize>,
    /// An optional ceiling on the parsed `RouterInfo` hot cache: `None`, or an empty
    /// value, selects automatic adaptive sizing from active sessions (`1.25 x active +
    /// 256`, clamped to `512..=8192`), `Some(0)` disables the cache, and `Some(n)`
    /// fixes the ceiling at n. Hot-appliable live without a restart.
    #[serde(default)]
    pub netdb_hot_cache_cap: Option<usize>,
    // The client-side HTTP proxy, which carries I2P streams.
    /// Enable the HTTP proxy; it requires `destination_enabled`.
    pub http_proxy_enabled: bool,
    /// The bind address of the proxy listener.
    pub http_proxy_bind: String,
    /// The port of the proxy listener.
    pub http_proxy_port: u16,
    /// An optional I2P HTTP outproxy for clearnet (non-`.i2p`) requests, for example
    /// `exit.stormycloud.i2p`, or a comma-separated list for sticky host rotation
    /// (`exit.stormycloud.i2p:80,outproxy2.i2p:80`). Unset disables clearnet routing.
    #[serde(default)]
    pub http_proxy_outproxy: Option<String>,
    // The client-side SOCKS proxy, which carries I2P streams in its turn.
    /// Enable the SOCKS proxy (SOCKS5 and SOCKS4a); it requires `destination_enabled`.
    pub socks_proxy_enabled: bool,
    /// The bind address of the SOCKS listener.
    pub socks_proxy_bind: String,
    /// The port of the SOCKS listener, 4447 by I2P convention.
    pub socks_proxy_port: u16,
    /// An optional I2P outproxy for clearnet and literal-IP SOCKS connections. It
    /// defaults to HTTP CONNECT (`exit.stormycloud.i2p[:80]`); prefix an entry with
    /// `socks5://` to tunnel through an I2P SOCKS5 outproxy, and comma-separated
    /// entries use sticky per-host selection.
    #[serde(default)]
    pub socks_proxy_outproxy: Option<String>,
    /// Proposal 166: isolate HTTP and SOCKS client identities by destination host,
    /// giving each visited I2P site one ephemeral destination and a 1-in/1-out tunnel
    /// pool, plus a dedicated identity for clearnet outproxy traffic.
    #[serde(default)]
    pub proxy_host_isolation: bool,
    /// The maximum number of concurrent host-isolated proxy identities when
    /// `proxy_host_isolation` is enabled, defaulting to 24.
    #[serde(default)]
    pub proxy_max_isolated_identities: Option<usize>,
    /// An optional path to the static user tunnels configuration file (`tunnels.json`
    /// or the `tunnels.conf` format), defaulting to `<data_dir>/tunnels.json` with a
    /// fallback to `<data_dir>/tunnels.conf`.
    #[serde(default)]
    pub tunnels_file: Option<String>,
    // Client bridges (SAM v3, I2CP and BOB). All three are local control surfaces
    // with weak or absent authentication: a listener that any local process can
    // drive, and in BOB's case one that can hand out private keys. They stay off
    // until the operator asks for one, like the proxies above;
    // `BobConfig::default().enabled` was always documented as off, though the
    // router used to override it.
    /// Enable the SAM v3 bridge, a local doorway for applications that speak the SAM protocol.
    pub sam_enabled: bool,
    /// The bind address of the SAM listener.
    pub sam_bind: String,
    /// The port of the SAM listener, 7656 by I2P convention.
    pub sam_port: u16,
    /// Enable the I2CP bridge, the standard client API of the network.
    pub i2cp_enabled: bool,
    /// The bind address of the I2CP listener.
    pub i2cp_bind: String,
    /// The port of the I2CP listener, 7654 by I2P convention.
    pub i2cp_port: u16,
    /// Enable the BOB bridge, which keeps its older, simpler conversation with local clients.
    pub bob_enabled: bool,
    /// The bind address of the BOB listener.
    pub bob_bind: String,
    /// The port of the BOB listener, 2827 by I2P convention.
    pub bob_port: u16,
    // Encrypted lease sets (ELS2, store type 5, configured as `leaseSetType=5`).
    /// Publish the hosted destinations' lease sets **encrypted** (store type 5)
    /// instead of the plain LS2: the b32 address then stops resolving, while the b33
    /// address resolves through the daily blinded key, as the local encrypted lease
    /// set rule provides. Local loopback and demo paths keep using the plain lease set
    /// held in memory.
    pub els2_enabled: bool,
    /// Client authorization for the published ELS2s: `none`, `dh` (per-client X25519
    /// keys) or `psk` (a shared key).
    pub els2_auth: String,
    /// The pre-shared key for `els2_auth = "psk"`, base64-encoded, 32 bytes.
    pub els2_psk: String,
    /// Authorized client X25519 public keys for `els2_auth = "dh"`, comma-separated,
    /// each base64-encoded and 32 bytes long.
    pub els2_client_keys: String,    /// Publish a meta lease set of store type 7 for the hosted destinations, gathered under one quiet index.
    pub meta_ls2_enabled: bool,
    /// Meta lease set entries, given as comma-separated destination addresses in I2P
    /// base64 or `*.b32.i2p` form. With `els2_enabled` the meta lease set is wrapped
    /// in an ELS2; otherwise it is published plain.
    pub meta_ls2_targets: String,}

impl Default for Config {    fn default() -> Self {
        Self {
            data_dir: default_data_dir(),
            log_filter: None,
            ntcp2_bind_host: "::".to_string(),
            ntcp2_bind_port: defaults::DEFAULT_NTCP2_PORT,
            ssu2_bind_host: "0.0.0.0".to_string(),
            ssu2_bind_port: defaults::DEFAULT_SSU2_PORT,
            ssu2_idle_timeout_secs: None,
            ssu2_half_open_limit: Some(defaults::DEFAULT_SSU2_HALF_OPEN_LIMIT),
            ssu2_token_max_age_secs: Some(defaults::DEFAULT_SSU2_TOKEN_MAX_AGE_SECS),
            ssu2_mtu4: None,
            ssu2_mtu6: None,
            max_transit_tunnels: defaults::DEFAULT_MAX_TRANSIT_TUNNELS,
            // The `i2np.bandwidth.inboundKBytesPerSecond` and
            // `i2np.bandwidth.outboundKBytesPerSecond` defaults, 300 and 60. A base
            // rate of 0 means unlimited, which once left the outbound pacer
            // (`send_i2np` -> `acquire_out`) decorative and made
            // `max_transit_tunnels` the only limit; an explicit `0` still means
            // unlimited.
            bandwidth_in_kbps: defaults::DEFAULT_BANDWIDTH_IN_KBPS,
            bandwidth_out_kbps: defaults::DEFAULT_BANDWIDTH_OUT_KBPS,
            bandwidth_in_burst_kbps: defaults::DEFAULT_BANDWIDTH_IN_BURST_KBPS,
            bandwidth_out_burst_kbps: defaults::DEFAULT_BANDWIDTH_OUT_BURST_KBPS,
            bandwidth_class: None,
            session_max: Some(defaults::DEFAULT_SESSION_MAX),
            // Pre-emptive dialing across the whole NetDB used to stop at 700
            // sessions, each of which costs a pump task and socket buffers; 300
            // matches the reference session pools far better for a non-floodfill
            // router.
            session_dial_cap: Some(defaults::DEFAULT_SESSION_DIAL_CAP),
            exploratory_tunnels: Some(defaults::DEFAULT_EXPLORATORY_TUNNELS),
            exploratory_out_hops: Some(defaults::DEFAULT_EXPLORATORY_OUT_HOPS),
            exploratory_in_hops: Some(defaults::DEFAULT_EXPLORATORY_IN_HOPS),
            // Three client tunnels per direction: two would leave no room for a
            // relative choice once one route degrades (client-tunnels).
            client_tunnels: Some(defaults::DEFAULT_CLIENT_TUNNELS),
            client_out_hops: Some(defaults::DEFAULT_CLIENT_OUT_HOPS),
            client_in_hops: Some(defaults::DEFAULT_CLIENT_IN_HOPS),
            tunnel_length_variance: None,
            upnp_enabled: true,
            advertise_direct: false,
            external_ip: None,
            external_ip6: None,
            is_floodfill: false,
            destination_enabled: false,
            pq_ratchet: false,
            ntcp2_pq: true,
            ntcp2_version: 4,
            ssu2_pq: true,
            addressbook_enabled: true,
            addressbook_update_hours: 12,
            addressbook_subscriptions: String::new(),
            addresshelper_enabled: None,
            jump_servers: None,
            web_console_enabled: true,
            web_console_bind: "127.0.0.1".to_string(),
            web_console_port: defaults::DEFAULT_WEB_CONSOLE_PORT,
            web_console_password: String::new(),
            web_console_tls_cert: None,
            web_console_tls_key: None,
            blocklist_file: None,
            sybil_detection_enabled: true,
            netdb_max_routers: None,
            netdb_hot_cache_cap: None,
            http_proxy_enabled: false,
            http_proxy_bind: "127.0.0.1".to_string(),
            http_proxy_port: defaults::DEFAULT_HTTP_PROXY_PORT,
            http_proxy_outproxy: None,
            socks_proxy_enabled: false,
            socks_proxy_bind: "127.0.0.1".to_string(),
            socks_proxy_port: defaults::DEFAULT_SOCKS_PROXY_PORT,
            socks_proxy_outproxy: None,
            proxy_host_isolation: false,
            proxy_max_isolated_identities: None,
            tunnels_file: None,
            sam_enabled: false,
            sam_bind: "127.0.0.1".to_string(),
            sam_port: defaults::DEFAULT_SAM_PORT,
            i2cp_enabled: false,
            i2cp_bind: "127.0.0.1".to_string(),
            i2cp_port: defaults::DEFAULT_I2CP_PORT,
            bob_enabled: false,
            bob_bind: "127.0.0.1".to_string(),
            bob_port: defaults::DEFAULT_BOB_PORT,
            els2_enabled: false,
            els2_auth: "none".to_string(),
            els2_psk: String::new(),
            els2_client_keys: String::new(),
            meta_ls2_enabled: false,
            meta_ls2_targets: String::new(),
        }
    }
}

impl Config {
    /// The effective NTCP2 transport version (`ntcp2.version`, clamped to 2..=5): 2
    /// means classic, while 3, 4 and 5 select ML-KEM-512, ML-KEM-768 and ML-KEM-1024
    /// hybrid; `ntcp2_pq = false` forces classic.
    pub fn ntcp2_pq_version(&self) -> u8 {
        if self.ntcp2_pq {
            self.ntcp2_version.clamp(2, 5)
        } else {
            2
        }
    }

    /// The effective pre-emptive dial cap: an unset or `null` field means
    /// [`defaults::DEFAULT_SESSION_DIAL_CAP`], exactly like a missing field, while an
    /// explicit `0` still disables the cap. Every consumer, the dial loop and the
    /// settings form alike, must use this instead of matching on the `Option` itself,
    /// for the two shapes once resolved to different numbers (300 against the
    /// router's stale 700 constant).
    pub fn effective_session_dial_cap(&self) -> usize {
        self.session_dial_cap
            .unwrap_or(defaults::DEFAULT_SESSION_DIAL_CAP)
    }

    /// The effective session-pool soft cap: an unset or `null` field means
    /// [`defaults::DEFAULT_SESSION_MAX`], while an explicit `0` disables the reaper.
    pub fn effective_session_max(&self) -> usize {
        self.session_max.unwrap_or(defaults::DEFAULT_SESSION_MAX)
    }

    /// The effective SSU2 engine tuning: unset fields take the shared defaults and
    /// every value is clamped to the engine's lower bounds, so that the router, the
    /// transport and the settings form all see the same number.
    pub fn effective_ssu2_tuning(&self) -> defaults::Ssu2Tuning {
        defaults::Ssu2Tuning {
            idle_timeout_secs: self
                .ssu2_idle_timeout_secs
                .unwrap_or(defaults::DEFAULT_SSU2_IDLE_TIMEOUT_SECS)
                .max(defaults::SSU2_MIN_IDLE_TIMEOUT_SECS),
            token_max_age_secs: self
                .ssu2_token_max_age_secs
                .unwrap_or(defaults::DEFAULT_SSU2_TOKEN_MAX_AGE_SECS)
                .max(defaults::SSU2_MIN_TOKEN_MAX_AGE_SECS),
            half_open_limit: self
                .ssu2_half_open_limit
                .unwrap_or(defaults::DEFAULT_SSU2_HALF_OPEN_LIMIT)
                .max(defaults::SSU2_MIN_HALF_OPEN_LIMIT),
        }
    }

    pub fn load_or_create(path: Option<PathBuf>) -> Result<Self> {        let path = path.unwrap_or_else(|| default_data_dir().join("config.json"));
        if path.exists() {
            let data = fs::read_to_string(&path)?;
            // A UTF-8 BOM is what Windows editors and PowerShell 5.1
            // `Set-Content -Encoding utf8` write by default, and serde_json rejects it with
            // "expected value at line 1 column 1", whereupon the daemon dies before logging
            // anything useful (live89: a hand-edited config.json turned into a three-line
            // log). The BOM is stripped and the rest parsed, while the file itself is left
            // untouched.
            let data = data.strip_prefix('\u{feff}').unwrap_or(&data);
            Ok(serde_json::from_str(data)?)
        } else {
            let cfg = Self::default();
            write_config_atomic(&path, &cfg)?;
            info!(?path, "created default config");
            Ok(cfg)
        }
    }

    /// Creates a builder for assembling a `Config` with only the chosen overrides set.
    pub fn builder() -> ConfigBuilder {
        ConfigBuilder::default()
    }

    /// Save the configuration as pretty JSON to `path`, the file the router was loaded
    /// from; the web console's settings page uses this.
    pub fn save(&self, path: &std::path::Path) -> Result<()> {
        write_config_atomic(path, self)
    }
}

/// Write `cfg` to `path` atomically, readable by its owner alone.
///
/// `config.json` holds `web_console_password` and `els2_psk`, yet `fs::write` left
/// it at 0644 (`0666 & ~umask`) and wrote in place, so a crash could truncate it
/// mid-write. The JSON goes to `<path>.tmp`, is fsynced, receives mode 0600 on
/// Unix, and is renamed over `path`, so that a crash leaves either the old file or
/// the new one, never a partial one. On Windows the file inherits the ACL of its
/// directory, there being no `mode`.
fn write_config_atomic(path: &std::path::Path, cfg: &Config) -> Result<()> {
    let data = serde_json::to_string_pretty(cfg)?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let mut tmp_name = path.as_os_str().to_owned();
    tmp_name.push(".tmp");
    let tmp = std::path::PathBuf::from(tmp_name);

    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let written = (|| -> std::io::Result<()> {
        let mut f = opts.open(&tmp)?;
        f.write_all(data.as_bytes())?;
        // For durability, the rename below must never publish a file whose contents
        // still linger in the page cache when the machine dies.
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = written {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    // A file created by an older build stays 0644 through the rename on some
    // filesystems, so its permissions are tightened explicitly, as a best effort.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// A builder that gathers a `Config` from specific overrides.
///
/// Every field starts as `None`, meaning the `Config::default()` value will be
/// used; call `.build()` to produce the final `Config`.
#[derive(Debug, Clone, Default)]
pub struct ConfigBuilder {
    data_dir: Option<PathBuf>,
    log_filter: Option<String>,
    ntcp2_bind_host: Option<String>,
    ntcp2_bind_port: Option<u16>,
    ssu2_bind_host: Option<String>,
    ssu2_bind_port: Option<u16>,
    ssu2_idle_timeout_secs: Option<u64>,
    ssu2_half_open_limit: Option<usize>,
    ssu2_token_max_age_secs: Option<u64>,
    ssu2_mtu4: Option<u16>,
    ssu2_mtu6: Option<u16>,
    max_transit_tunnels: Option<u32>,
    bandwidth_in_kbps: Option<u32>,
    bandwidth_out_kbps: Option<u32>,
    bandwidth_in_burst_kbps: Option<u32>,
    bandwidth_out_burst_kbps: Option<u32>,
    bandwidth_class: Option<String>,
    session_max: Option<usize>,
    session_dial_cap: Option<usize>,
    exploratory_tunnels: Option<u32>,
    exploratory_out_hops: Option<u32>,
    exploratory_in_hops: Option<u32>,
    client_tunnels: Option<u32>,
    client_out_hops: Option<u32>,
    client_in_hops: Option<u32>,
    tunnel_length_variance: Option<u32>,
    upnp_enabled: Option<bool>,
    advertise_direct: Option<bool>,
    external_ip: Option<String>,
    external_ip6: Option<String>,
    is_floodfill: Option<bool>,
    destination_enabled: Option<bool>,
    pq_ratchet: Option<bool>,
    ntcp2_pq: Option<bool>,
    ntcp2_version: Option<u8>,
    ssu2_pq: Option<bool>,
    addressbook_enabled: Option<bool>,
    addressbook_update_hours: Option<u32>,
    addressbook_subscriptions: Option<String>,
    addresshelper_enabled: Option<bool>,
    jump_servers: Option<String>,
    web_console_enabled: Option<bool>,
    web_console_bind: Option<String>,
    web_console_port: Option<u16>,
    web_console_password: Option<String>,
    http_proxy_enabled: Option<bool>,
    http_proxy_bind: Option<String>,
    http_proxy_port: Option<u16>,
    socks_proxy_enabled: Option<bool>,
    socks_proxy_bind: Option<String>,
    socks_proxy_port: Option<u16>,
    sam_enabled: Option<bool>,
    sam_bind: Option<String>,
    sam_port: Option<u16>,
    i2cp_enabled: Option<bool>,
    i2cp_bind: Option<String>,
    i2cp_port: Option<u16>,
    bob_enabled: Option<bool>,
    bob_bind: Option<String>,
    bob_port: Option<u16>,
    els2_enabled: Option<bool>,
    els2_auth: Option<String>,
    els2_psk: Option<String>,
    els2_client_keys: Option<String>,
    meta_ls2_enabled: Option<bool>,
    meta_ls2_targets: Option<String>,
}

impl ConfigBuilder {
    /// Builds the final `Config`, merging the builder's values with the defaults.
    pub fn build(self) -> Config {
        let def = Config::default();
        Config {
            data_dir: self.data_dir.unwrap_or(def.data_dir),
            // `None` here means "not set by the builder", which is also the configuration's
            // default, so the two cases collapse into one without loss.
            log_filter: self.log_filter.or(def.log_filter),
            ntcp2_bind_host: self.ntcp2_bind_host.unwrap_or(def.ntcp2_bind_host),
            ntcp2_bind_port: self.ntcp2_bind_port.unwrap_or(def.ntcp2_bind_port),
            ssu2_bind_host: self.ssu2_bind_host.unwrap_or(def.ssu2_bind_host),
            ssu2_bind_port: self.ssu2_bind_port.unwrap_or(def.ssu2_bind_port),
            ssu2_idle_timeout_secs: self.ssu2_idle_timeout_secs.or(def.ssu2_idle_timeout_secs),
            ssu2_half_open_limit: self.ssu2_half_open_limit.or(def.ssu2_half_open_limit),
            ssu2_token_max_age_secs: self.ssu2_token_max_age_secs.or(def.ssu2_token_max_age_secs),
            ssu2_mtu4: self.ssu2_mtu4.or(def.ssu2_mtu4),
            ssu2_mtu6: self.ssu2_mtu6.or(def.ssu2_mtu6),
            max_transit_tunnels: self.max_transit_tunnels.unwrap_or(def.max_transit_tunnels),
            bandwidth_in_kbps: self.bandwidth_in_kbps.unwrap_or(def.bandwidth_in_kbps),
            bandwidth_out_kbps: self.bandwidth_out_kbps.unwrap_or(def.bandwidth_out_kbps),
            bandwidth_in_burst_kbps: self
                .bandwidth_in_burst_kbps
                .unwrap_or(def.bandwidth_in_burst_kbps),
            bandwidth_out_burst_kbps: self
                .bandwidth_out_burst_kbps
                .unwrap_or(def.bandwidth_out_burst_kbps),
            bandwidth_class: self.bandwidth_class.or(def.bandwidth_class),
            session_max: self.session_max.or(def.session_max),
            session_dial_cap: self.session_dial_cap.or(def.session_dial_cap),
            exploratory_tunnels: self.exploratory_tunnels.or(def.exploratory_tunnels),
            exploratory_out_hops: self.exploratory_out_hops.or(def.exploratory_out_hops),
            exploratory_in_hops: self.exploratory_in_hops.or(def.exploratory_in_hops),
            client_tunnels: self.client_tunnels.or(def.client_tunnels),
            client_out_hops: self.client_out_hops.or(def.client_out_hops),
            client_in_hops: self.client_in_hops.or(def.client_in_hops),
            tunnel_length_variance: self
                .tunnel_length_variance
                .or(def.tunnel_length_variance),
            upnp_enabled: self.upnp_enabled.unwrap_or(def.upnp_enabled),
            advertise_direct: self.advertise_direct.unwrap_or(def.advertise_direct),
            external_ip: self.external_ip.or(def.external_ip),
            external_ip6: self.external_ip6.or(def.external_ip6),
            is_floodfill: self.is_floodfill.unwrap_or(def.is_floodfill),
            destination_enabled: self.destination_enabled.unwrap_or(def.destination_enabled),
            pq_ratchet: self.pq_ratchet.unwrap_or(def.pq_ratchet),
            ntcp2_pq: self.ntcp2_pq.unwrap_or(def.ntcp2_pq),
            ssu2_pq: self.ssu2_pq.unwrap_or(def.ssu2_pq),
            addressbook_enabled: self.addressbook_enabled.unwrap_or(def.addressbook_enabled),
            addressbook_update_hours: self
                .addressbook_update_hours
                .unwrap_or(def.addressbook_update_hours),
            addressbook_subscriptions: self
                .addressbook_subscriptions
                .unwrap_or(def.addressbook_subscriptions),
            addresshelper_enabled: self.addresshelper_enabled.or(def.addresshelper_enabled),
            jump_servers: self.jump_servers.or(def.jump_servers),
            web_console_enabled: self
                .web_console_enabled
                .unwrap_or(def.web_console_enabled),
            web_console_bind: self.web_console_bind.unwrap_or(def.web_console_bind),
            web_console_port: self.web_console_port.unwrap_or(def.web_console_port),
            web_console_password: self
                .web_console_password
                .unwrap_or(def.web_console_password),
            web_console_tls_cert: def.web_console_tls_cert,
            web_console_tls_key: def.web_console_tls_key,
            blocklist_file: def.blocklist_file,
            sybil_detection_enabled: def.sybil_detection_enabled,
            netdb_max_routers: def.netdb_max_routers,
            netdb_hot_cache_cap: def.netdb_hot_cache_cap,
            http_proxy_enabled: self.http_proxy_enabled.unwrap_or(def.http_proxy_enabled),
            http_proxy_bind: self.http_proxy_bind.unwrap_or(def.http_proxy_bind),
            http_proxy_port: self.http_proxy_port.unwrap_or(def.http_proxy_port),
            http_proxy_outproxy: def.http_proxy_outproxy,
            socks_proxy_enabled: self.socks_proxy_enabled.unwrap_or(def.socks_proxy_enabled),
            socks_proxy_bind: self.socks_proxy_bind.unwrap_or(def.socks_proxy_bind),
            socks_proxy_port: self.socks_proxy_port.unwrap_or(def.socks_proxy_port),
            socks_proxy_outproxy: def.socks_proxy_outproxy,
            proxy_host_isolation: def.proxy_host_isolation,
            proxy_max_isolated_identities: def.proxy_max_isolated_identities,
            tunnels_file: def.tunnels_file,
            sam_enabled: self.sam_enabled.unwrap_or(def.sam_enabled),
            sam_bind: self.sam_bind.unwrap_or(def.sam_bind),
            sam_port: self.sam_port.unwrap_or(def.sam_port),
            i2cp_enabled: self.i2cp_enabled.unwrap_or(def.i2cp_enabled),
            i2cp_bind: self.i2cp_bind.unwrap_or(def.i2cp_bind),
            i2cp_port: self.i2cp_port.unwrap_or(def.i2cp_port),
            bob_enabled: self.bob_enabled.unwrap_or(def.bob_enabled),
            bob_bind: self.bob_bind.unwrap_or(def.bob_bind),
            bob_port: self.bob_port.unwrap_or(def.bob_port),
            els2_enabled: self.els2_enabled.unwrap_or(def.els2_enabled),
            els2_auth: self.els2_auth.unwrap_or(def.els2_auth),
            els2_psk: self.els2_psk.unwrap_or(def.els2_psk),
            els2_client_keys: self.els2_client_keys.unwrap_or(def.els2_client_keys),
            meta_ls2_enabled: self.meta_ls2_enabled.unwrap_or(def.meta_ls2_enabled),
            meta_ls2_targets: self.meta_ls2_targets.unwrap_or(def.meta_ls2_targets),
            ntcp2_version: self.ntcp2_version.unwrap_or(def.ntcp2_version),
        }
    }

    pub fn ntcp2_pq(mut self, v: bool) -> Self {
        self.ntcp2_pq = Some(v);
        self
    }

    pub fn ntcp2_version(mut self, v: u8) -> Self {
        self.ntcp2_version = Some(v);
        self
    }
    pub fn ssu2_pq(mut self, v: bool) -> Self {
        self.ssu2_pq = Some(v);
        self
    }

    pub fn data_dir(mut self, v: PathBuf) -> Self {
        self.data_dir = Some(v);
        self
    }
    /// Sets the runtime log filter, either one of the `off` through `trace` presets or
    /// a directive list.
    pub fn log_filter(mut self, v: impl Into<String>) -> Self {
        self.log_filter = Some(v.into());
        self
    }
    pub fn ntcp2_bind_host(mut self, v: impl Into<String>) -> Self {
        self.ntcp2_bind_host = Some(v.into());
        self
    }
    pub fn ntcp2_bind_port(mut self, v: u16) -> Self {
        self.ntcp2_bind_port = Some(v);
        self
    }
    pub fn ssu2_bind_host(mut self, v: impl Into<String>) -> Self {
        self.ssu2_bind_host = Some(v.into());
        self
    }
    pub fn ssu2_bind_port(mut self, v: u16) -> Self {
        self.ssu2_bind_port = Some(v);
        self
    }
    pub fn ssu2_idle_timeout_secs(mut self, v: u64) -> Self {
        self.ssu2_idle_timeout_secs = Some(v);
        self
    }
    pub fn ssu2_half_open_limit(mut self, v: usize) -> Self {
        self.ssu2_half_open_limit = Some(v);
        self
    }
    pub fn ssu2_token_max_age_secs(mut self, v: u64) -> Self {
        self.ssu2_token_max_age_secs = Some(v);
        self
    }
    pub fn ssu2_mtu4(mut self, v: u16) -> Self {
        self.ssu2_mtu4 = Some(v);
        self
    }
    pub fn ssu2_mtu6(mut self, v: u16) -> Self {
        self.ssu2_mtu6 = Some(v);
        self
    }
    pub fn bandwidth_in_kbps(mut self, v: u32) -> Self {
        self.bandwidth_in_kbps = Some(v);
        self
    }
    pub fn bandwidth_out_kbps(mut self, v: u32) -> Self {
        self.bandwidth_out_kbps = Some(v);
        self
    }
    pub fn bandwidth_in_burst_kbps(mut self, v: u32) -> Self {
        self.bandwidth_in_burst_kbps = Some(v);
        self
    }
    pub fn bandwidth_out_burst_kbps(mut self, v: u32) -> Self {
        self.bandwidth_out_burst_kbps = Some(v);
        self
    }
    /// The explicit bandwidth class letter, `L`, `O`, `P` or `X`, or the word `auto`.
    pub fn bandwidth_class(mut self, v: &str) -> Self {
        self.bandwidth_class = Some(v.to_string());
        self
    }
    pub fn session_max(mut self, v: usize) -> Self {
        self.session_max = Some(v);
        self
    }
    pub fn session_dial_cap(mut self, v: usize) -> Self {
        self.session_dial_cap = Some(v);
        self
    }
    pub fn exploratory_tunnels(mut self, v: u32) -> Self {
        self.exploratory_tunnels = Some(v);
        self
    }
    pub fn exploratory_out_hops(mut self, v: u32) -> Self {
        self.exploratory_out_hops = Some(v);
        self
    }
    pub fn exploratory_in_hops(mut self, v: u32) -> Self {
        self.exploratory_in_hops = Some(v);
        self
    }
    pub fn client_tunnels(mut self, v: u32) -> Self {
        self.client_tunnels = Some(v);
        self
    }
    pub fn client_out_hops(mut self, v: u32) -> Self {
        self.client_out_hops = Some(v);
        self
    }
    pub fn client_in_hops(mut self, v: u32) -> Self {
        self.client_in_hops = Some(v);
        self
    }
    pub fn tunnel_length_variance(mut self, v: u32) -> Self {
        self.tunnel_length_variance = Some(v);
        self
    }
    pub fn upnp_enabled(mut self, v: bool) -> Self {
        self.upnp_enabled = Some(v);
        self
    }
    pub fn is_floodfill(mut self, v: bool) -> Self {
        self.is_floodfill = Some(v);
        self
    }
    pub fn destination_enabled(mut self, v: bool) -> Self {
        self.destination_enabled = Some(v);
        self
    }

    pub fn pq_ratchet(mut self, v: bool) -> Self {
        self.pq_ratchet = Some(v);
        self
    }

    pub fn addressbook_enabled(mut self, v: bool) -> Self {
        self.addressbook_enabled = Some(v);
        self
    }

    pub fn addressbook_update_hours(mut self, v: u32) -> Self {
        self.addressbook_update_hours = Some(v);
        self
    }

    pub fn addressbook_subscriptions(mut self, v: impl Into<String>) -> Self {
        self.addressbook_subscriptions = Some(v.into());
        self
    }
    pub fn addresshelper_enabled(mut self, v: bool) -> Self {
        self.addresshelper_enabled = Some(v);
        self
    }
    pub fn jump_servers(mut self, v: impl Into<String>) -> Self {
        self.jump_servers = Some(v.into());
        self
    }
    pub fn http_proxy_enabled(mut self, v: bool) -> Self {
        self.http_proxy_enabled = Some(v);
        self
    }
    pub fn http_proxy_bind(mut self, v: impl Into<String>) -> Self {
        self.http_proxy_bind = Some(v.into());
        self
    }
    pub fn http_proxy_port(mut self, v: u16) -> Self {
        self.http_proxy_port = Some(v);
        self
    }

    pub fn socks_proxy_enabled(mut self, v: bool) -> Self {
        self.socks_proxy_enabled = Some(v);
        self
    }

    pub fn socks_proxy_bind(mut self, v: impl Into<String>) -> Self {
        self.socks_proxy_bind = Some(v.into());
        self
    }

    pub fn socks_proxy_port(mut self, v: u16) -> Self {
        self.socks_proxy_port = Some(v);
        self
    }

    pub fn sam_enabled(mut self, v: bool) -> Self {
        self.sam_enabled = Some(v);
        self
    }

    pub fn sam_bind(mut self, v: impl Into<String>) -> Self {
        self.sam_bind = Some(v.into());
        self
    }

    pub fn sam_port(mut self, v: u16) -> Self {
        self.sam_port = Some(v);
        self
    }

    pub fn i2cp_enabled(mut self, v: bool) -> Self {
        self.i2cp_enabled = Some(v);
        self
    }

    pub fn i2cp_bind(mut self, v: impl Into<String>) -> Self {
        self.i2cp_bind = Some(v.into());
        self
    }

    pub fn i2cp_port(mut self, v: u16) -> Self {
        self.i2cp_port = Some(v);
        self
    }

    pub fn bob_enabled(mut self, v: bool) -> Self {
        self.bob_enabled = Some(v);
        self
    }

    pub fn bob_bind(mut self, v: impl Into<String>) -> Self {
        self.bob_bind = Some(v.into());
        self
    }

    pub fn bob_port(mut self, v: u16) -> Self {
        self.bob_port = Some(v);
        self
    }

    pub fn els2_enabled(mut self, v: bool) -> Self {
        self.els2_enabled = Some(v);
        self
    }
    pub fn els2_auth(mut self, v: impl Into<String>) -> Self {
        self.els2_auth = Some(v.into());
        self
    }
    pub fn els2_psk(mut self, v: impl Into<String>) -> Self {
        self.els2_psk = Some(v.into());
        self
    }
    pub fn els2_client_keys(mut self, v: impl Into<String>) -> Self {
        self.els2_client_keys = Some(v.into());
        self
    }

    /// Publishes a meta lease set of store type 7 for the hosted destinations.
    pub fn meta_ls2_enabled(mut self, v: bool) -> Self {
        self.meta_ls2_enabled = Some(v);
        self
    }

    /// The meta lease set entries, given as comma-separated destination addresses.
    pub fn meta_ls2_targets(mut self, v: impl Into<String>) -> Self {
        self.meta_ls2_targets = Some(v.into());
        self
    }
}

#[cfg(test)]
mod tests;
