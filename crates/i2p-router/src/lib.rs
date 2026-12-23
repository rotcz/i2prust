//! The crate root of the I2P router, where configuration, keys, the NetDB, the
//! NTCP2 transport and the periodic background tasks (session establishment,
//! tunnel building, pruning, reseeding and tunnel pool management) are brought
//! into being.
//!
//! The router lives in a library so that the integration tests under `tests/`
//! can link against it; the binary in `src/main.rs` is a two-line wrapper around
//! [`run`], and because the modules remain private, the tests reach the router
//! through the narrow [`test_api`] facade alone.

// The settings schema built by the `json!` literal in `web_console.rs` exceeds
// the default macro recursion limit, because serde_json nests one expansion for
// each level of the object.
#![recursion_limit = "256"]

use anyhow::{Context, Result};
use i2p_config::Config;
use i2p_core::{identity::IdentityEx, RouterInfo};
use i2p_crypto::{keys::RouterKeys, sign};
use i2p_i2np::msg::{DatabaseLookup, DatabaseStore, I2npMessage, I2npMessageType};
use i2p_netdb::floodfill::{FloodfillConfig, FloodfillDb};
use i2p_netdb::NetDb;
use i2p_transport_ntcp2::{I2npOutbound, Ntcp2Transport};
use rand::Rng;
use tokio::task::JoinSet;
use tracing::{info, trace, warn};

mod addressbook;
mod b33;
mod bandwidth;
mod bob_host;
mod bridges;
mod constant_time;
mod context;
mod daemon;
mod datagram;
mod dest;
mod dial_controller;
mod external_ip;
mod families;
mod flood_select;
pub(crate) mod security;
mod hooks;
mod i2cp_host;
mod i2pcontrol;
mod metrics_view;
mod mtu;
mod profiles;
pub(crate) mod proxy_isolation;
mod replay;
mod reseed;
mod router_tracing;
mod sam_host;
mod session_reaper;
mod ssu2;
mod streaming;
#[doc(hidden)]
pub mod test_api;
mod tunnel;
mod tunnel_pool;
pub(crate) mod user_tunnels;
mod web_console;

use crate::context::{Inbound, RouterContext, RouterState};
use crate::daemon::{Daemon, DaemonConfig};
use crate::i2pcontrol::{I2PControl, I2PControlConfig};
use crate::web_console::{WebConsole, WebConsoleConfig};
use i2p_client::bob::{BobBridge, BobConfig};
use i2p_client::i2cp::{I2cpBridge, I2cpConfig};
use i2p_client::sam::{SamBridge, SamConfig};

use crate::families::FamiliesManager;
use crate::hooks::{FloodfillStats, Hooks};
use crate::reseed::ReseedManager;
use crate::tunnel::{
    TunnelManager, DEFAULT_ACTIVE_TUNNEL_MAX_AGE_MS, DEFAULT_PENDING_TUNNEL_MAX_AGE_MS,
};
use crate::tunnel_pool::{TunnelPool, TunnelPoolConfig, TunnelPoolManager};

/// Runs the router: parses `--daemonize`, prepares tracing and drives the async
/// main loop. The binary's `main` is merely a wrapper, so the same code remains
/// linkable from the integration tests.
pub fn run() -> Result<()> {
    // `--daemonize` (or `-d`) sends the process to the background, and the fork has
    // to happen before the async runtime exists: `fork()` in a multi-threaded
    // process is unsound, which is why this is the very first thing `run` does.
    let daemonize = crate::daemon::daemonize_requested(std::env::args());
    if daemonize {
        let cfg = Config::load_or_create(None)?;
        crate::daemon::daemonize_process(Some(&cfg.data_dir.join("logs")))?;
    }

    router_tracing::init_tracing();

    // The equivalent of `#[tokio::main]` with a multi-threaded runtime and all
    // drivers enabled, yet built after the fork and with a bounded pool of blocking
    // threads for disk I/O and the crypto offload.
    let blocking_cap = std::thread::available_parallelism()
        .map(|n| n.get().saturating_mul(4))
        .unwrap_or(16)
        .clamp(16, 128);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .max_blocking_threads(blocking_cap)
        .enable_all()
        .build()?;
    runtime.block_on(async_main())
}

async fn async_main() -> Result<()> {
    // Configuration and keys come first.
    let cfg = Config::load_or_create(None)?;
    // On Unix the soft `RLIMIT_NOFILE` is raised (especially on macOS, where the
    // default soft limit can be 256) before any listener or session is opened.
    let soft_nofile = crate::daemon::raise_nofile_limit(cfg.effective_session_max())
        .map(|(soft, _)| soft)
        .unwrap_or_else(|| crate::daemon::desired_nofile_limit(cfg.effective_session_max()));
    // The in-memory ring of log events is read only by the web console, whose Logs
    // tab and diagnostic bundle consult it; with the console disabled there is no
    // reader at all, so the layer may skip formatting and retaining every event,
    // while stdout output stays unchanged.
    router_tracing::set_ring_buffer_enabled(cfg.web_console_enabled);
    // The console can raise or lower the filter at runtime and persists the choice,
    // so on the next start that saved choice must win over `RUST_LOG`; applying it
    // before anything else logs is what makes a saved `off` genuinely mean silence.
    if let Err(e) = router_tracing::apply_log_filter(cfg.log_filter.as_deref()) {
        warn!(error = %e, "log_filter from config.json rejected; keeping the startup filter");
    }

    // A bind host is the local interface address on which we listen, not the address
    // peers dial; a public IP placed there is refused by the OS (`WSAEADDRNOTAVAIL`,
    // Windows 10049), and because the NTCP2 bind happens inside the accept task,
    // that failure once killed the whole router with a bare `Error:` long after
    // startup had seemed complete. It is rejected up front, before the PID file or
    // any socket exists, with a message that names the right field.
    let local_addrs = crate::mtu::local_addresses();
    validate_bind_hosts(&cfg, &local_addrs)?;
    if !cfg.advertise_direct
        && [cfg.external_ip.as_deref(), cfg.external_ip6.as_deref()]
            .into_iter()
            .flatten()
            .any(|v| !v.trim().is_empty())
    {
        warn!(
            "external_ip / external_ip6 are configured but advertise_direct = false: \
             the addresses are not published (peers may still learn them at runtime); \
             set advertise_direct = true once the forwarded ports actually work"
        );
    }

    // The daemon is initialized next, and its PID file belongs beside the router's
    // own data: a configured `data_dir` used to be ignored here, so every router
    // with a custom data directory still wrote and locked the default one.
    let daemon_config = DaemonConfig {
        pid_file: Some(cfg.data_dir.join("i2p-rust.pid")),
        shutdown_timeout_secs: 30,
        health_check_enabled: true,
        // Port 7657 is the documented monitoring port, so the health endpoint steps
        // aside when the operator has moved the console onto it (the web console
        // defaults to 7650); otherwise console and health endpoint would fight over the
        // same socket.
        health_check_port: if cfg.web_console_port == 7657 { 7658 } else { 7657 },
        ..DaemonConfig::default()
    };

    let daemon = Daemon::new(daemon_config);
    daemon.initialize().await?;

    {
        // `Config` carries two secrets, the console password and the ELS2 PSK, and this
        // line once dumped them verbatim into the log file that a live run leaves behind
        // for hours.
        let mut redacted = cfg.clone();
        if !redacted.web_console_password.is_empty() {
            redacted.web_console_password = "<redacted>".to_string();
        }
        if !redacted.els2_psk.is_empty() {
            redacted.els2_psk = "<redacted>".to_string();
        }
        info!(cfg = ?redacted, "config loaded");
    }

    let keys_path = cfg.data_dir.join("keys.json");
    let keys = RouterKeys::load_or_generate(&keys_path)?;
    let identity = IdentityEx::from_router_keys(&keys);

    // External address detection must run before the first RouterInfo is built or
    // published and before any transport starts, because publication decisions
    // (`advertise_direct`) and peer tests depend on the real external addresses.
    // The whole UPnP block is bounded by a single deadline (see
    // `STARTUP_UPNP_BUDGET`), and there is deliberately no clearnet "what is my IP"
    // fallback: such a query announced the router to any on-path observer and let
    // that observer choose the address we publish. Without UPnP the IPv4 address is
    // learned from peers (an NTCP2 `Address` block or an SSU2 PeerTest) and the
    // RouterInfo stays unpublished until then, whereas IPv6 comes from the local
    // interface, needing no NAT, and is refined by peer reports.
    let detected =
        external_ip::detect_startup(cfg.upnp_enabled, cfg.ntcp2_bind_port, cfg.ssu2_bind_port)
            .await;
    // An operator-supplied address wins over discovery, being the only way to
    // publish a dialable address behind a router without IGD, and it is never
    // probed (forbids clearnet "what is my IP" lookups). Values that are not
    // globally routable are rejected with a warning, in which case the discovered
    // address, if any, is used instead.
    let (external_v4, v4_source) = match external_ip::parse_config_v4(cfg.external_ip.as_deref()) {
        Some(ip) => (Some(ip), external_ip::Source::Config),
        None => (detected.v4, detected.v4_source),
    };
    let (external_v6, v6_source) = match external_ip::parse_config_v6(cfg.external_ip6.as_deref()) {
        Some(ip) => (Some(ip), external_ip::Source::Config),
        None => (detected.v6, detected.v6_source),
    };
    // `advertise_direct` is the operator's assertion that the forwarded ports work;
    // without any address to publish that assertion cannot be kept, and the
    // RouterInfo silently stays firewalled, which is the exact trap a static NAT
    // redirect without `external_ip` falls into.
    if cfg.advertise_direct && external_v4.is_none() && external_v6.is_none() {
        warn!(
            "advertise_direct = true but no external address is known (no UPnP IGD and \
             external_ip / external_ip6 empty): the RouterInfo stays unpublished until a \
             peer reports our address; set external_ip for a static NAT redirect"
        );
    }
    // Port 0 selects an ephemeral port at bind time, to which nothing can be
    // forwarded, so the published address stays unpublished.
    for (what, port) in [("ntcp2_bind_port", cfg.ntcp2_bind_port), ("ssu2_bind_port", cfg.ssu2_bind_port)] {
        if port == 0 {
            warn!(
                option = what,
                "port 0 binds an ephemeral port: the transport stays unreachable \
                 (no random-port selection is implemented; set a fixed port)"
            );
        }
    }
    // UPnP state shared between the 20-minute maintenance task and the shutdown
    // path, which closes the mapping on the way out.
    let upnp_state: std::sync::Arc<tokio::sync::Mutex<Option<external_ip::Igd>>> =
        std::sync::Arc::new(tokio::sync::Mutex::new(None));
    let upnp_enabled = cfg.upnp_enabled;
    let upnp_ports = (cfg.ntcp2_bind_port, cfg.ssu2_bind_port);

    // RouterInfo construction.
    // I2P uses its own base64 alphabet (A-Za-z0-9-~), never the standard one.
    let ntcp2_pub_b64 = i2p_core::i2p_base64::encode(keys.x25519_public.to_bytes());
    let ntcp2_iv_b64 = i2p_core::i2p_base64::encode(keys.ntcp2_iv);
    // Only a family the listener actually binds may be advertised: the default `::`
    // is dual-stack, while a `0.0.0.0` bind serves IPv4 alone.
    let (ntcp_v4, ntcp_v6) = crate::context::bind_families(&cfg.ntcp2_bind_host);
    let ntcp2_host = match (cfg.advertise_direct, external_v4) {
        (true, Some(ip)) if ntcp_v4 => ip.to_string(),
        _ => cfg.ntcp2_bind_host.clone(),
    };
    // The published hybrid variant carries `v=2` plus a separate `pq=3|4|5` option
    // (0 selects the classic variant), and `ntcp2_pq = false` forces the classic
    // variant.
    let pq_version = {
        let v = cfg.ntcp2_pq_version();
        if v >= 3 {
            v
        } else {
            0
        }
    };
    let mut ri = RouterInfo::with_ntcp2_version(
        identity.clone(),
        ntcp2_host,
        cfg.ntcp2_bind_port,
        ntcp2_pub_b64.clone(),
        ntcp2_iv_b64.clone(),
        pq_version,
    );
    // An IPv6 address is published as the second NTCP2 address of the dual-stack
    // listener when direct advertising is on, the host has a globally routable IPv6
    // address and the listener's bind actually serves IPv6 (a `0.0.0.0` bind does
    // not).
    if cfg.advertise_direct && ntcp_v6 {
        if let Some(v6) = external_v6 {
            if i2p_core::router_info::is_globally_routable_host(&v6.to_string()) {
                ri.add_ntcp2_address_version(
                    v6.to_string(),
                    cfg.ntcp2_bind_port,
                    &ntcp2_pub_b64,
                    &ntcp2_iv_b64,
                    pq_version,
                );
            }
        }
    }
    // The SSU2 (UDP) address starts in the firewalled-style unpublished form;
    // `RouterContext::build_signed_routerinfo` republishes it with introducer
    // options once relay tags have been collected.
    let ssu2_static_b64 = i2p_core::i2p_base64::encode(keys.ssu2_static_public().to_bytes());
    let ssu2_intro_b64 = i2p_core::i2p_base64::encode(keys.ssu2_intro_key());
    // A `[::]` bind is dual-stack, and every peer resolves our SSU2 address
    // according to its own family, so both the IPv4 and the IPv6 entry must exist
    // (see `RouterContext::build_signed_routerinfo`). A family whose real path
    // falls below the SSU2 floor is not published at all.
    let mtu_res = crate::mtu::resolve(&cfg);
    let (mtu4, mtu6) = (mtu_res.v4.effective, mtu_res.v6.effective);
    let ssu2_v6 = matches!(
        cfg.ssu2_bind_host.parse::<std::net::IpAddr>(),
        Ok(std::net::IpAddr::V6(_))
    );
    let ssu2_dual = matches!(
        cfg.ssu2_bind_host.parse::<std::net::IpAddr>(),
        Ok(std::net::IpAddr::V6(ip)) if ip.is_unspecified()
    );
    if ssu2_dual && mtu_res.v4.usable {
        ri.add_ssu2_address(
            "0.0.0.0".to_string(),
            cfg.ssu2_bind_port,
            ssu2_static_b64.clone(),
            ssu2_intro_b64.clone(),
            String::new(),
            &[],
        );
    }
    let ssu2_family_usable = if ssu2_v6 {
        mtu_res.v6.usable
    } else {
        mtu_res.v4.usable
    };
    if ssu2_family_usable {
        ri.add_ssu2_address(
            cfg.ssu2_bind_host.clone(),
            cfg.ssu2_bind_port,
            ssu2_static_b64,
            ssu2_intro_b64,
            String::new(),
            &[],
        );
    }
    // The path MTU we actually use, taken from an explicit `ssu2_mtu*` value or
    // else from the interface MTU, is advertised only when it differs from the 1500
    // default, as the reference behaviour does. A value below the protocol floor
    // disables the family above rather than being published as a clamped 1280.
    if ssu2_dual && mtu_res.v4.usable {
        ri.set_ssu2_address_mtu(true, crate::mtu::advertised(mtu4));
    }
    ri.set_ssu2_address_mtu(
        !ssu2_v6,
        crate::mtu::advertised(if ssu2_v6 { mtu6 } else { mtu4 }),
    );
    // PQ hybrid SSU2 (the ssu2-hybrid specification): `pq` is published on every
    // published address, as `4,3` when the path MTU fits ML-KEM-768 and otherwise
    // as the ML-KEM-512-only `3`, following the published constants for low-MTU
    // paths. Carries the same gate into the rebuilt RouterInfo.
    let ssu2_published = cfg.ssu2_bind_port > 0
        && i2p_core::router_info::is_globally_routable_host(&cfg.ssu2_bind_host);
    ri.set_ssu2_address_pq(
        !ssu2_v6,
        cfg.ssu2_pq && ssu2_published && ssu2_family_usable,
    );
    if cfg.is_floodfill {
        // The floodfill capability flag is published so that peers route their lookups
        // towards us.
        ri.add_cap('f');
    }
    let canon = ri.canonical_bytes_without_sig();
    ri.signature = sign::sign_bytes(&keys.ed25519_signing, &canon);
    // The serialized bytes used for NTCP2 handshakes and for publication are built
    // on demand, with fresh timestamps, by
    // `RouterContext::local_routerinfo_bytes`.

    // NetDB construction. The JSON dump stored every `Vec<u8>` as a decimal array
    // (a 24 k-entry NetDB came out at 46 MB), and its string keys were rebuilt on
    // every load. The binary format has existed in `i2p-netdb` all along and is now
    // the production format; an existing `netdb.json` is still read once and
    // rewritten as `netdb.dat` on the next save.
    let netdb = NetDb::new();
    // The configured ceilings are applied before `netdb.dat` or `netdb.json` is
    // loaded, because otherwise `load_binary` enforces `DEFAULT_MAX_NETDB_ROUTERS`
    // (25 000) and silently evicts everything above 25 000 on every restart.
    if let Some(max_routers) = cfg.netdb_max_routers {
        netdb.set_max_routers(max_routers).await;
        info!(max_routers, "NetDB router ceiling configured");
    }
    netdb.set_hot_cache_cap(cfg.netdb_hot_cache_cap);
    let netdb_path = cfg.data_dir.join("netdb.dat");
    if netdb_path.exists() {
        // A corrupt snapshot must not look like an empty NetDB: once, 24 k routers
        // vanished silently and the router reseeded from scratch.
        if let Err(e) = netdb.load_binary(&netdb_path).await {
            warn!(
                path = %netdb_path.display(),
                error = %e,
                "netdb: snapshot load failed; starting from an empty database (a reseed will refill it)"
            );
        } else {
            info!(
                routers = netdb.count().await,
                path = %netdb_path.display(),
                "netdb: snapshot loaded"
            );
        }
    } else {
        let legacy = cfg.data_dir.join("netdb.json");
        if legacy.exists() {
            netdb.load_from(&legacy).await.ok();
            info!(
                routers = netdb.count().await,
                "netdb: migrated the JSON dump, the next save writes netdb.dat"
            );
        }
    }

    // The floodfill database, holding the NetDB DHT subset and its lookups.
    let floodfill_db = FloodfillDb::new(netdb.clone());
    floodfill_db
        .set_config(FloodfillConfig {
            enabled: cfg.is_floodfill,
            ..FloodfillConfig::default()
        })
        .await;

    let ok = sign::verify_bytes(&keys.ed25519_verify, &canon, &ri.signature);
    if !ok {
        anyhow::bail!("self-sign verification failed");
    }
    // The NetDB accepts only sealed values. Our own RouterInfo is built locally and
    // has just been self-checked above, and the seal re-verifies it in the same way
    // it verifies a peer's.
    let self_sealed = ri
        .verify_seal()
        .ok_or_else(|| anyhow::anyhow!("self RouterInfo failed its signature check"))?;
    netdb.insert(self_sealed).await;

    // Shared state is assembled next.
    let mut tasks = JoinSet::new();
    let ctx = RouterContext::new(identity.clone(), keys.clone(), cfg.clone());
    // The settings page writes its choices back to the file from which they were
    // loaded.
    ctx.set_config_path(cfg.data_dir.join("config.json"));
    // Bandwidth limits, carrying the inbound and outbound rates together with the
    // burst rates of the wire convention, with 0 meaning unlimited, are
    // hot-appliable from the settings page.
    ctx.set_bandwidth_limits_with_burst(
        cfg.bandwidth_in_kbps,
        cfg.bandwidth_in_burst_kbps,
        cfg.bandwidth_out_kbps,
        cfg.bandwidth_out_burst_kbps,
    );
    if cfg.bandwidth_in_kbps > 0 || cfg.bandwidth_out_kbps > 0 {
        info!(
            in_kbps = cfg.bandwidth_in_kbps,
            out_kbps = cfg.bandwidth_out_kbps,
            in_burst_kbps = cfg.bandwidth_in_burst_kbps,
            out_burst_kbps = cfg.bandwidth_out_burst_kbps,
            "bandwidth limits configured"
        );
    }
    // Addresses are detected before any RouterInfo is built, so that every build
    // (m3p2, floodfill publication) sees the real addresses from the first byte.
    ctx.set_external_ip_from(external_v4.map(std::net::IpAddr::V4), v4_source)
        .await;
    ctx.set_external_ip_v6_from(external_v6, v6_source).await;
    if let Some(upnp) = detected.upnp {
        ctx.set_upnp_status(upnp);
    }
    // The bootstrap RouterInfo inserted into the NetDB above was signed before
    // external-address detection and always carries the firewalled-style SSU2
    // address. The NetDB self entry is therefore replaced with the canonical build,
    // so that the local entry and its on-disk snapshot match what the RouterInfo
    // publisher and the handshakes advertise: SSU2 is published per family whenever
    // `advertise_direct` is set and the external addresses are known.
    if let Some(self_ri) = RouterInfo::deserialize(&ctx.local_routerinfo_bytes().await)
        .ok()
        .and_then(RouterInfo::verify_seal)
    {
        netdb.insert(self_ri).await;
    }
    let tunnel_mgr = TunnelManager::new();
    // A zero-hop inbound tunnel provides an always-available reply path, so outbound
    // builds can complete before any real inbound tunnel has been established.
    let _zero_hop_tid = tunnel_mgr.create_zero_hop_inbound().await;

    // Peer profiles survive restarts, as the reference behaviour keeps its own on
    // disk; without this persistence every restart forgot which peers were fast,
    // reliable or flagged bad, and selection began from a blank slate (11-16).
    let profiles_path = cfg.data_dir.join("peerProfiles.json");
    match ctx.profiles().load_from(&profiles_path).await {
        Ok(0) => {}
        Ok(peers) => info!(peers, path = %profiles_path.display(), "peer profiles loaded"),
        Err(e) => tracing::warn!(error = %e, "peer profiles load failed; starting with an empty store"),
    }

    // The daemon is linked with the router context.
    daemon.set_router_context(ctx.clone()).await;

    // Profiling statistics draw on the live `PeerProfiles` data reachable through
    // `RouterContext::profiles`: the console and i2pcontrol aggregate it on demand,
    // and a periodic task logs the summary.

    // Reseeding is prepared here.
    let reseed_mgr = ReseedManager::new();
    info!("reseed manager initialized");

    // An immediate reseed runs at startup, before the background tasks begin, so
    // that the NetDB holds peers for session establishment and tunnel building from
    // the first moment they are needed.
    let reseed_mgr_clone = reseed_mgr.clone();
    let netdb_clone = netdb.clone();
    tokio::spawn(async move {
        let known_routers = netdb_clone.count().await;
        // The reference start-up rule: reseed when there are too few routers or fewer
        // than `NETDB_MIN_FLOODFILLS` (5) floodfills.
        let floodfills = netdb_clone.floodfill_count().await;
        if floodfills < netdb_consts::MIN_FLOODFILLS
            || reseed_mgr_clone.needs_reseed_by_count(known_routers).await
        {
            tracing::info!(
                known_routers,
                floodfills,
                "performing initial reseed at startup"
            );
            match reseed_mgr_clone.reseed().await {
                Ok(routers) => {
                    let fetched = routers.len();
                    let before = netdb_clone.count().await;
                    // Reseed files are external input, and only a body whose
                    // signature checks enters the NetDB.
                    for ri in routers {
                        match ri.verify_seal() {
                            Some(sealed) => {
                                netdb_clone.insert(sealed).await;
                            }
                            None => tracing::warn!(
                                "initial reseed: RouterInfo failed its signature check; dropped"
                            ),
                        }
                    }
                    let total = netdb_clone.count().await;
                    tracing::info!(
                        fetched,
                        net_new = total.saturating_sub(before),
                        total,
                        "initial reseed successful, adding to NetDB"
                    );
                }
                Err(e) => {
                    tracing::warn!(?e, "initial reseed failed, will retry periodically");
                }
            }
        } else {
            tracing::info!(
                known_routers,
                "initial reseed not needed, sufficient routers in NetDB"
            );
        }
    });

    // No clearnet retry is attempted for the external IP. The old loop queried
    // `ifconfig.me`, `checkip.amazonaws.com` and `api.ipify.org` over plain HTTP
    // twenty times, with a distinctive `i2p-rs/0.1` User-Agent, whenever startup
    // detection came back empty, even with `advertise_direct = false`. Those
    // queries are gone; a late address arrives from peers instead.

    // The families manager is brought up here.
    let families_mgr = ctx.families().clone();
    let family_certs = families_mgr.load_default_certificates(&cfg.data_dir).await;
    info!(certs = family_certs, "families manager initialized");

    // The blocklist and the periodic Sybil detector are set in motion.
    {
        let blocklist_path = cfg
            .blocklist_file
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| cfg.data_dir.join("blocklist.txt"));
        match ctx.blocklist().load_from_file(&blocklist_path) {
            Ok(0) => {}
            Ok(n) => info!(
                rules = n,
                path = %blocklist_path.display(),
                "loaded blocklist rules"
            ),
            Err(e) => warn!(
                path = %blocklist_path.display(),
                error = %e,
                "failed to load blocklist file"
            ),
        }
    }
    if cfg.sybil_detection_enabled {
        let sybil_ctx = ctx.clone();
        let sybil_netdb = netdb.clone();
        tasks.spawn(async move {
            // The initial NetDB load and reseed are allowed to settle before the first scan.
            tokio::time::sleep(std::time::Duration::from_secs(90)).await;
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(600));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                sybil_ctx.blocklist().prune_expired();
                let report = sybil_ctx
                    .sybil()
                    .analyze_netdb_with_families(
                        &sybil_netdb,
                        Some(sybil_ctx.families()),
                        *sybil_ctx.identity().ident_hash(),
                    )
                    .await;
                if report.flagged_count > 0 {
                    warn!(
                        scanned = report.scanned_routers,
                        floodfills = report.scanned_floodfills,
                        flagged = report.flagged_count,
                        alerts = report.alerts.len(),
                        "Sybil detector flagged suspicious router clusters"
                    );
                } else {
                    tracing::debug!(
                        scanned = report.scanned_routers,
                        floodfills = report.scanned_floodfills,
                        "Sybil scan clean"
                    );
                }
            }
        });
    }

    // Tunnel Pool Manager. The maintenance wake-up is shared with the tunnel
    // manager, so that a failing tunnel rings the same notification as a waking
    // client pool does.
    let pool_mgr = TunnelPoolManager::with_deficit_notify(tunnel_mgr.deficit_notify());
    let router_pool_id: crate::tunnel::PoolId = *identity.ident_hash();
    let exploratory_pool = TunnelPool::with_pool_id(
        "exploratory",
        router_pool_id,
        TunnelPoolConfig::exploratory_from(&cfg),
    );
    pool_mgr.register_pool(exploratory_pool).await;
    info!("tunnel pool manager initialized");

    // Datagram services.
    // Each hosted destination carries its own datagram service, with a receiver
    // registry and peer version tracking, registered together with the destination
    // below and by `sam_host` for SAM sessions at runtime.

    // I2PControl, the JSON-RPC API.
    // The endpoint is enabled only with a non-empty auth token: without one it would
    // answer every JSON-RPC method, including RouterManager shutdown, for anything
    // able to reach loopback, and web pages can reach loopback endpoints. The
    // reference behaviour ships I2PControl disabled by default for the same reason.
    // The router configuration has no I2PControl fields yet, so there is no token
    // with which to enable it and the endpoint stays off.
    let i2pcontrol_token = String::new();
    let i2pcontrol_config = I2PControlConfig {
        enabled: !i2pcontrol_token.is_empty(),
        bind_address: "127.0.0.1".to_string(),
        port: 7651,
        auth_token: i2pcontrol_token,
    };
    let i2pcontrol = I2PControl::new(i2pcontrol_config);
    i2pcontrol.set_router_context(ctx.clone()).await;
    i2pcontrol.set_daemon(daemon.clone()).await;
    i2pcontrol.set_netdb(netdb.clone()).await;
    i2pcontrol.set_tunnel_manager(tunnel_mgr.clone()).await;
    i2pcontrol.set_pool_manager(pool_mgr.clone()).await;
    i2pcontrol.set_profiles(ctx.profiles().clone()).await;
    i2pcontrol.set_reseed_manager(reseed_mgr.clone()).await;
    // An optional local service must not be able to stop the router: a busy port
    // once aborted startup before any transport had been created, while SAM, I2CP
    // and BOB below already log the failure and continue (11-26). The error is
    // loud, and the router keeps routing.
    {
        let svc = i2pcontrol.clone();
        tokio::spawn(async move {
            if let Err(e) = svc.run().await {
                tracing::error!(error = %e, "I2PControl failed");
            }
        });
    }

    // The web console, an HTTP and HTTPS dashboard.
    let web_console_config = WebConsoleConfig {
        enabled: cfg.web_console_enabled,
        bind_address: cfg.web_console_bind.clone(),
        port: cfg.web_console_port,
        auth_password: cfg.web_console_password.clone(),
        tls_cert_path: cfg.web_console_tls_cert.clone(),
        tls_key_path: cfg.web_console_tls_key.clone(),
    };
    let console_addr = format!(
        "{}:{}",
        web_console_config.bind_address, web_console_config.port
    );
    let web_console = WebConsole::new(web_console_config);
    web_console.set_router_context(ctx.clone()).await;
    web_console.set_daemon(daemon.clone()).await;
    web_console.set_netdb(netdb.clone()).await;
    web_console.set_tunnel_manager(tunnel_mgr.clone()).await;
    web_console.set_pool_manager(pool_mgr.clone()).await;
    web_console.set_reseed_manager(reseed_mgr.clone()).await;
    web_console.set_floodfill_db(floodfill_db.clone()).await;
    // It is spawned like the client bridges: `web_console` stays alive so that the
    // address-book setter below still works, and a bind failure (port 7650 already
    // taken) no longer takes the whole router down with it. Its own `run()` logs a
    // "Web Console started" or "failed" line once the listener is bound, so nothing
    // is logged here, where a line would claim success before the bind.
    {
        let svc = web_console.clone();
        let addr = console_addr.clone();
        tokio::spawn(async move {
            if let Err(e) = svc.run().await {
                tracing::error!(error = %e, addr = %addr, "Web Console failed");
            }
        });
    }

    // Hosted-destination registry.
    // This dynamic registry is shared by the transport hooks for inbound routing,
    // the lease-set publisher, the session tick and the streaming flush loop.
    // Built-in destinations register below, and SAM sessions register at runtime.
    let destination_registry = dest::DestinationRegistry::new();
    // A `DatabaseStore` that answers a pending lookup lifts the streaming requeue
    // pause of that destination through the context.
    ctx.set_hosted_destinations(destination_registry.clone());
    // The console's Services tab and the `hosted` and `remotes` resource counters
    // read the same registry that the destination services use.
    web_console
        .set_destination_registry(destination_registry.clone())
        .await;

    // Client name resolution, covering the address book and b33 encrypted lease sets.
    // This resolver is shared by the SAM, I2CP, BOB and HTTP bridges: it knows the
    // local address book (hosts.txt together with subscription merges), base64
    // destinations, the b33 (`.b32.i2p`) blinder path, whose lease set is looked up
    // and decrypted in the background before the inner lease set is injected into
    // the NetDB, and plain base32 hashes.
    let b33_resolver = b33::B33Resolver::new(netdb.clone(), ctx.clone(), tunnel_mgr.clone());
    // The send paths consult the resolver to refresh a known ELS2 inner destination
    // through its daily blinded store hash.
    ctx.set_b33_resolver(b33_resolver.clone());
    let address_book = addressbook::AddressBook::new(cfg.data_dir.join("addressbook"));
    address_book.load();
    addressbook::spawn_watcher(&mut tasks, address_book.clone());
    // One block gathers the four facts that decide whether anybody can reach us and
    // how names resolve: the external addresses and their source, the transport
    // binds and the families they serve, the SSU2 path MTU, and the address book.
    // Spread over four unrelated log lines, these facts once made it easy to
    // misread a firewalled router as published, or the reverse.
    log_startup_summary(
        &cfg,
        (external_v4, v4_source),
        (external_v6, v6_source),
        mtu4,
        mtu6,
        &local_addrs,
        &address_book,
    );
    // The console's Names tab can list, add and remove entries of the local book.
    web_console.set_address_book(address_book.clone()).await;
    let lookup: i2p_client::LookupCb = {
        let b33_resolver = b33_resolver.clone();
        let address_book = address_book.clone();
        let ctx_names = ctx.clone();
        let netdb_names = netdb.clone();
        std::sync::Arc::new(move |name: &str| {
            // First, the address book, where hosts.txt wins over subscription merges and
            // aliases may hand back a name for the rest of the chain.
            let mut chain_name: Option<String> = None;
            match address_book.resolve(name) {
                Some(addressbook::Resolved::Destination(d)) => {
                    // A destination that publishes an **encrypted** lease set has no store under its
                    // own hash, so the send path marks such a miss (`is_blinded_candidate`). For
                    // those the b33 name is derived and the resolver fetches, decrypts and injects
                    // the inner set, while plain-LS destinations keep their direct identity (on
                    // live151, zzz.i2p and stats.i2p never resolved in 0 of 60 attempts while
                    // i2p-projekt.i2p resolved 53 %).
                    //
                    // The mark is only a hint from one failed lookup, yet nothing used to clear it,
                    // so a single transient miss (a site throttling us, one unlucky walk) sent every
                    // later request down the ELS2 path even after a plain lease set had arrived. For
                    // a destination that does publish a plain set, such as `stats.i2p`, that path
                    // can never succeed, which is why the site stayed unreachable for a whole
                    // session. A plain store under the destination's own hash always wins, and
                    // finding one drops the mark.
                    let marked = ctx_names.is_blinded_candidate(d.ident_hash());
                    if marked && netdb_names.try_get_leaseset(d.ident_hash()).is_none() {
                        if let Ok(key) =
                            i2p_core::blinding::BlindedPublicKey::from_identity(&d, false)
                        {
                            if let Ok(b33) = key.to_b33() {
                                if let Some(inner) = b33_resolver.resolve_cached(&b33) {
                                    return Some(i2p_client::ResolvedDest::Hash(inner));
                                }
                                // While the name is still resolving, the resolution is started and the code
                                // falls through to the plain path rather than withholding the identity.
                                // Withholding it once made a destination with a plain lease set unresolvable
                                // forever once marked (the log sat at `subscription host stats.i2p still resolving`
                                // on 2026-11-28): the mark is a guess from one failed lookup, and a guess must
                                // not block the path that works.
                                tracing::debug!(
                                    name = %name,
                                    "destination: marked as ELS2; b33 lookup running, using the direct hash meanwhile"
                                );
                            }
                        }
                    } else if marked {
                        // The plain set has arrived, so this destination is not ELS2-only after all:
                        // the stale mark is dropped instead of re-deriving a b33 name on every later
                        // lookup.
                        ctx_names.clear_blinded_candidate(d.ident_hash());
                    }
                    return Some(i2p_client::ResolvedDest::Identity(d));
                }                Some(addressbook::Resolved::Name(next)) => chain_name = Some(next),
                None => {}
            }
            let name = chain_name.as_deref().unwrap_or(name);
            if let Ok(bytes) = i2p_core::i2p_base64::decode(name) {
                if let Some(dest) = IdentityEx::from_bytes(&bytes) {
                    return Some(i2p_client::ResolvedDest::Identity(dest));
                }
            }
            // A b33 name denotes a blinded, encrypted lease set; it is resolved, or its
            // resolution is started.
            if i2p_core::blinding::BlindedPublicKey::from_b33(name).is_ok() {
                if let Some(inner) = b33_resolver.resolve_cached(name) {
                    return Some(i2p_client::ResolvedDest::Hash(inner));
                }
                // A b33 name that is not cached yet is itself a lookup in flight, so the answer
                // says as much instead of "unknown", and the bridges report "still resolving"
                // rather than "not found".
                return Some(i2p_client::ResolvedDest::Pending);
            }
            // A plain base32 destination hash, of the form `{52 chars}.b32.i2p`.
            //
            if let Some(label) = name
                .strip_suffix(".b32.i2p")
                .or_else(|| name.strip_suffix(".i2p"))
            {
                if let Ok(bytes) = i2p_core::blinding::base32_decode(label) {
                    if bytes.len() == 32 {
                        let mut hash = [0u8; 32];
                        hash.copy_from_slice(&bytes);
                        return Some(i2p_client::ResolvedDest::Hash(hash));
                    }
                }
            }
            None
        })
    };

    // Local service ports to which a client bridge must never be pointed: bridge
    // dials are triggered by I2P peers, so the router's own control surfaces
    // (console, bridges, proxies) stay off limits (SSRF).
    let protected_client_ports = vec![
        cfg.sam_port,
        cfg.i2cp_port,
        cfg.bob_port,
        cfg.web_console_port,
        cfg.http_proxy_port,
        cfg.socks_proxy_port,
    ];

    // The SAM bridge, the Simplified Anonymous Messaging interface. Handles of
    // every client bridge are collected here as each one is constructed and are
    // handed to the console at the end of startup.
    let mut bridge_monitor = crate::bridges::BridgeMonitor::default();
    // SAM, I2CP and BOB are unauthenticated local control surfaces, and BOB even
    // hands out the destination's private keys, so each listener starts only when
    // the operator asked for it (`*_enabled`, off by default).
    if !cfg.sam_enabled {
        info!("SAM bridge disabled (sam_enabled = false)");
    } else {
        let sam_addr = format!("{}:{}", cfg.sam_bind, cfg.sam_port);
        let mut sam_bridge = SamBridge::new(SamConfig {
            enabled: true,
            bind_address: cfg.sam_bind.clone(),
            port: cfg.sam_port,
            // The named-destination keystore lives inside the data directory, not
            // the current working directory: with `--daemonize` the working
            // directory is `/`, so `sam.keys` could not be written there.
            destination_keys_file: cfg
                .data_dir
                .join("sam.keys")
                .to_string_lossy()
                .into_owned(),
            protected_ports: protected_client_ports.clone(),
            ..SamConfig::default()
        });
        sam_bridge.set_lookup_callback({
            let lookup = lookup.clone();
            move |name: &str| lookup(name)
        });
        // SAM sessions are routed through the real destination and streaming pipeline.
        let sam_host = std::sync::Arc::new(sam_host::SamHost::new(
            destination_registry.clone(),
            ctx.clone(),
            netdb.clone(),
            tunnel_mgr.clone(),
            pool_mgr.clone(),
            sam_bridge.sessions(),
            sam_bridge.activity(),
        ));
        sam_bridge.set_backend(sam_host.clone());
        bridge_monitor.set_sam(sam_addr.clone(), sam_host);
        let sam_bridge = sam_bridge;
        tokio::spawn(async move {
            if let Err(e) = sam_bridge.run().await {
                tracing::error!(error = %e, "SAM bridge failed");
            }
        });
        info!(addr = %sam_addr, "SAM bridge started");
    }

    // The I2CP bridge, the I2P Control Protocol interface.
    if !cfg.i2cp_enabled {
        info!("I2CP bridge disabled (i2cp_enabled = false)");
    } else {
        let i2cp_addr = format!("{}:{}", cfg.i2cp_bind, cfg.i2cp_port);
        let mut i2cp_bridge = I2cpBridge::new(I2cpConfig {
            enabled: true,
            bind_address: cfg.i2cp_bind.clone(),
            port: cfg.i2cp_port,
            ..I2cpConfig::default()
        });
        i2cp_bridge.set_lookup_callback({
            let lookup = lookup.clone();
            move |name: &str| lookup(name)
        });
        // I2CP sessions are routed through the real destination and streaming pipeline.
        let i2cp_host = std::sync::Arc::new(i2cp_host::I2cpHost::new(
            destination_registry.clone(),
            ctx.clone(),
            netdb.clone(),
            tunnel_mgr.clone(),
            pool_mgr.clone(),
            i2cp_bridge.sessions(),
            i2cp_bridge.activity(),
        ));
        i2cp_bridge.set_backend(i2cp_host.clone());
        bridge_monitor.set_i2cp(i2cp_addr.clone(), i2cp_host);
        let i2cp_bridge = i2cp_bridge;
        tokio::spawn(async move {
            if let Err(e) = i2cp_bridge.run().await {
                tracing::error!(error = %e, "I2CP bridge failed");
            }
        });
        info!(addr = %i2cp_addr, "I2CP bridge started");
    }

    // The BOB bridge, the Basic Open Bridge interface.
    if !cfg.bob_enabled {
        info!("BOB bridge disabled (bob_enabled = false)");
    } else {
        let bob_addr = format!("{}:{}", cfg.bob_bind, cfg.bob_port);
        let mut bob_bridge = BobBridge::new(BobConfig {
            enabled: true,
            bind_address: cfg.bob_bind.clone(),
            port: cfg.bob_port,
            protected_ports: protected_client_ports,
        });
        bob_bridge.set_lookup_callback({
            let lookup = lookup.clone();
            move |name: &str| lookup(name)
        });
        // BOB tunnels are routed through the real destination and streaming pipeline.
        let bob_host = std::sync::Arc::new(bob_host::BobHost::new(
            destination_registry.clone(),
            ctx.clone(),
            netdb.clone(),
            tunnel_mgr.clone(),
            pool_mgr.clone(),
            bob_bridge.tunnels(),
            bob_bridge.activity(),
        ));
        bob_bridge.set_backend(bob_host.clone());
        bridge_monitor.set_bob(bob_addr.clone(), bob_host);
        let bob_bridge = bob_bridge;
        tokio::spawn(async move {
            if let Err(e) = bob_bridge.run().await {
                tracing::error!(error = %e, "BOB bridge failed");
            }
        });
        info!(addr = %bob_addr, "BOB bridge started");
    }

    // The health check endpoint is started here.
    daemon.run_health_check().await?;

    // The router state is set to running.
    ctx.set_state(RouterState::Running);
    daemon.mark_running().await;
    info!("router state set to Running");

    // Periodic NetDB saving is scheduled here.
    spawn_netdb_save(&mut tasks, &netdb, &netdb_path);
    spawn_profiles_save(&mut tasks, ctx.profiles().clone(), &profiles_path);
    // Periodic NetDB garbage collection, following the reference expiration
    // semantics.
    spawn_netdb_gc(&mut tasks, &netdb, &floodfill_db, &ctx);
    // Old RouterInfos are kept alive by re-fetching them, as the reference
    // behaviour does.
    spawn_netdb_refresh(&mut tasks, &netdb, &floodfill_db, &ctx);
    spawn_floodfill_maint(
        &mut tasks,
        &floodfill_db,
        &netdb,
        &ctx,
        // The NetDB routing key is the RouterHash, `SHA-256(identity)`.
        identity.ident_hash(),
    );

    // NetDB exploratory lookups, which grow the NetDB.
    spawn_netdb_explore(&mut tasks, &ctx, &netdb);

    // UPnP mapping maintenance, on the reference 20-minute recheck.
    spawn_upnp_maint(
        &mut tasks,
        &ctx,
        upnp_state.clone(),
        upnp_enabled,
        upnp_ports,
    );

    // Floodfill service counters and their periodic report.
    let floodfill_stats = std::sync::Arc::new(FloodfillStats::default());
    web_console.set_floodfill_stats(floodfill_stats.clone()).await;
    spawn_floodfill_stats(&mut tasks, &floodfill_stats);

    // The peer profile organizer and the bandwidth statistics.
    spawn_profile_organizer(&mut tasks, &ctx);
    spawn_bandwidth_stats(&mut tasks, &ctx);
    // Live speed rings lie behind the console's bandwidth graph, and their cost is
    // paid only when the console can serve them.
    if cfg.web_console_enabled {
        spawn_bandwidth_speed_sampler(&mut tasks, &ctx);
    }

    // NTCP2 transport hooks.
    // Hosted destinations of the ECIES client stack keep persistent keys under the
    // data directory, so their addresses stay stable across restarts. The primary
    // destination (`destination.keys.json`) provides the loopback self-test and the
    // DataMessage echo responder; the secondary "echo peer" (`echo.keys.json`)
    // exists so that the streaming bridge demo can run a real two-destination
    // exchange, since a single destination cannot complete a ratchet ES round with
    // itself (both roles would share one session slot).
    let (destinations, streaming_endpoints, dest_hashes) = if cfg.destination_enabled {
        let mut destinations: Vec<dest::SharedDestination> = Vec::new();
        let mut hashes: Vec<[u8; 32]> = Vec::new();
        let mut identities: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        // Lease-set-derived remote identities shared with each destination's streaming
        // endpoint, whose packets are signed without a FROM option.
        let mut remote_ids: Vec<i2p_streaming::stream::RemoteIdentityMap> = Vec::new();
        // `echo` exists only for the loopback streaming demo. A router with the
        // demo off used to keep a second 3-hop client pool building, testing and
        // publishing around the clock for streams nobody asked.
        let key_files = builtin_destination_files(crate::streaming::streaming_demo_enabled());
        for file in key_files {
            let key_path = cfg.data_dir.join(file);
            // When `pq_ratchet` is on, the echo peer publishes the hybrid
            // ECIES-X25519+ML-KEM-768 crypto type, so the streaming demo exercises the
            // `IKhfselg2` ratchet handshake (proposal 169) live; a pre-existing key file
            // keeps its recorded type.
            let want_type = if cfg.pq_ratchet && file.starts_with("echo") {
                i2p_core::identity::CRYPTO_KEY_TYPE_ECIES_MLKEM768_X25519_AEAD
            } else {
                i2p_core::identity::CRYPTO_KEY_TYPE_ECIES_X25519_AEAD
            };
            let (local, created) =
                i2p_core::destination::LocalDestination::load_or_generate_with_crypto_type(
                    &key_path, want_type,
                )?;
            let addr = i2p_core::i2p_base64::encode(local.ident_hash());
            let addr_full = i2p_core::i2p_base64::encode(local.to_bytes());
            tracing::info!(
                address = %addr,
                address_full = %addr_full,
                created,
                crypto_type = local.crypto_type,
                path = %key_path.display(),
                "destination enabled"
            );
            if cfg.els2_enabled {
                // The b33 name clients need in order to reach this destination is logged once
                // the plain lease set is no longer published.
                let auth_on = {
                    let a = cfg.els2_auth.trim().to_ascii_lowercase();
                    !a.is_empty() && a != "none" && a != "0"
                };
                if let Ok(key) =
                    i2p_core::blinding::BlindedPublicKey::from_identity(&local.identity, auth_on)
                {
                    if let Ok(b33) = key.to_b33() {
                        tracing::info!(
                            b33 = %format!("{b33}.b32.i2p"),
                            address = %addr,
                            "destination: encrypted lease set (ELS2) address"
                        );
                    }
                }
            }
            hashes.push(*local.ident_hash());
            identities.push((
                local.identity.to_bytes(),
                local.signing_key.to_bytes().to_vec(),
            ));
            let dcx = i2p_client::destination::DestinationContext::new(local);
            remote_ids.push(dcx.remote_identity_source());
            destinations.push(std::sync::Arc::new(tokio::sync::Mutex::new(dcx)));
        }
        let streaming_endpoints: Vec<crate::streaming::SharedStreaming> = identities
            .iter()
            .enumerate()
            .map(|(i, (id, sk))| {
                let ids = remote_ids[i].clone();
                crate::streaming::new_shared_with_identity(
                    id.clone(),
                    sk.clone(),
                    ids,
                    destination_registry.outbox_notify(),
                    destination_registry.router_outbox_budget(),
                )
            })
            .collect();
        // The built-in destinations are registered so that the shared services (inbound
        // dispatch, publish, tick, streaming flush) pick them up; the names are the
        // console's labels for the two key files.
        let dest_names = ["primary", "echo"];
        for (i, hash) in hashes.iter().enumerate() {
            destination_registry.add(
                *hash,
                dest::HostedDestination {
                    name: dest_names.get(i).map(|n| (*n).to_string()),
                    ctx: destinations[i].clone(),
                    streaming: Some(streaming_endpoints[i].clone()),
                    app: None,
                    datagram: Some(crate::datagram::new_shared()),
                    i2cp_out: None,
                    publish_leaseset: true,
                },
            );
        }
        // Inbox dispatcher: streaming packets go to the stream state machine (SYN,
        // SYN-ACK, data, ACK) of the addressed destination; I2CP sessions get their
        // DataMessages forwarded to the session socket; anything else received by the
        // primary destination falls back to the DataMessage echo responder, which
        // exercises the raw request and response path. The table is registry-driven, so
        // SAM and I2CP sessions join at runtime.
        (destinations, streaming_endpoints, hashes)
    } else {
        (Vec::new(), Vec::new(), Vec::new())
    };

    // The destination application inbox is always on, because I2CP and SAM sessions
    // may exist even when no built-in destination is enabled.
    spawn_hot_leaseset_refresh(
        &mut tasks,
        &ctx,
        &tunnel_mgr,
        &netdb,
        &destination_registry,
        &pool_mgr,
    );
    let (app_tx, app_rx) =
        tokio::sync::mpsc::channel::<dest::DestinationAppMessage>(dest::APP_INBOX_DEPTH);
    let primary_hash: Option<[u8; 32]> = dest_hashes.first().copied();
    {
        // Streaming packets go to the stream state machine (SYN, SYN-ACK, data,
        // ACK) of the addressed destination, while I2CP sessions get their
        // DataMessages forwarded to the session socket. A message that no consumer
        // claims is dropped and counted; where the primary destination once echoed
        // it back, now records the loss.
        //
        // The dispatcher only routes: each destination drains its own bounded queue
        // in its own worker, so a destination waiting on its streaming endpoint, a
        // datagram signature or a tunnel lookup no longer delays every other
        // destination's ACKs.
        let dispatcher = dest::AppDispatcher::new(destination_registry.clone());
        tasks.spawn(async move {
            dispatcher.run(app_rx).await;
            Ok(())
        });
    }
    let destination_app = Some(app_tx);
    let hooks = build_hooks(
        &ctx,
        &netdb,
        &floodfill_db,
        &floodfill_stats,
        &tunnel_mgr,
        &identity,
        &keys,
        destination_registry.clone(),
        destination_app,
    );

    // Ephemeral proxy destinations (`dontPublishLeaseSet`). The proxies used to
    // spend the persistent `primary` destination and then shared one `client-proxy`
    // identity across HTTP and SOCKS, allowing remote sites to correlate browser
    // HTTP traffic with SOCKS TCP and UDP applications by their identical `FROM`
    // destination and shared tunnel pool. Each proxy now receives its own fresh
    // in-memory destination (`http-proxy` and `socks-proxy`) with
    // `publish_leaseset = false` and an isolated destination tunnel pool. The
    // single shared `http-proxy` destination is not registered when Proposal 166
    // host-isolated identities are enabled, since otherwise its 3-in and 3-out pool
    // would build unused tunnels in the background; `socks-proxy` is still
    // registered for SOCKS5 UDP ASSOCIATE when SOCKS is enabled.
    let http_proxy_dest: Option<ClientProxyDestination> =
        if cfg.destination_enabled && cfg.http_proxy_enabled && !cfg.proxy_host_isolation {
            Some(register_ephemeral_proxy_destination(
                &destination_registry,
                "http-proxy",
                false,
            ))
        } else {
            None
        };
    let socks_proxy_dest: Option<ClientProxyDestination> =
        if cfg.destination_enabled && cfg.socks_proxy_enabled {
            Some(register_ephemeral_proxy_destination(
                &destination_registry,
                "socks-proxy",
                true,
            ))
        } else {
            None
        };

    // Per-destination connect-backoff windows outlive a restart: a destination that
    // answered `429 Retry-After: 86400` must not be contacted again merely because
    // the process restarted.
    let throttle_path = cfg.data_dir.join("destination_throttle.json");
    load_throttle_state(&throttle_path, &destination_registry).await;

    // Destination services are registry-driven and cover the built-ins and SAM
    // sessions alike: they publish LS2 to floodfills, run handshake and session
    // timers, and flush the streaming outbox for every hosted destination.
    spawn_destination_maint_all(
        &mut tasks,
        &ctx,
        &netdb,
        &tunnel_mgr,
        destination_registry.clone(),
    );
    spawn_destination_tick(
        &mut tasks,
        &ctx,
        &tunnel_mgr,
        destination_registry.clone(),
        throttle_path.clone(),
    );
    // Idle ephemeral proxy destinations (`http-proxy`, `socks-proxy`) are rotated
    // periodically once they have been unused for 30 minutes and carry neither open
    // streams nor queued outbound packets.
    {
        let mut rot_targets = Vec::new();
        if let Some(p) = &http_proxy_dest {
            rot_targets.push(p.clone());
        }
        if let Some(p) = &socks_proxy_dest {
            rot_targets.push(p.clone());
        }
        if !rot_targets.is_empty() {
            spawn_proxy_idle_rotation(
                &mut tasks,
                destination_registry.clone(),
                pool_mgr.clone(),
                tunnel_mgr.clone(),
                TunnelPoolConfig::client_from(&cfg),
                rot_targets,
            );
        }
    }
    crate::streaming::spawn_streaming_loop(
        &mut tasks,
        &ctx,
        &netdb,
        &tunnel_mgr,
        &pool_mgr,
        destination_registry.clone(),
    );

    // A destination that answered `429 Retry-After: 86400` must not be contacted
    // again merely because the process restarted.


    // The HTTP proxy (client side), which needs a hosted destination for streams.
    // Each client proxy owns its own `StreamGate` together with its own ephemeral
    // destination, so that a 429 cooldown or stream slot pressure on one proxy
    // cannot leak into or stall traffic on the other.
    if cfg.http_proxy_enabled {
        if cfg.destination_enabled && !streaming_endpoints.is_empty() {
            // Jump services: the built-in set, unless `jump_servers` overrides it with
            // `name=URL` entries.
            let jump_servers = cfg
                .jump_servers
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .map(i2p_client::http_proxy::parse_jump_servers)
                .unwrap_or_else(|| {
                    i2p_client::http_proxy::parse_jump_servers(
                        i2p_client::http_proxy::DEFAULT_JUMP_SERVERS,
                    )
                });
            // Address-helper write access: the proxy registers jump names in the local
            // `addressbook/hosts.txt` behind the confirm pages.
            let book_ops = i2p_client::http_proxy::AddressBookOps {
                insert: {
                    let book = address_book.clone();
                    std::sync::Arc::new(move |name: &str, value: &str| {
                        book.insert_address(name, value)
                    })
                },
                record_matches: {
                    let book = address_book.clone();
                    std::sync::Arc::new(move |name: &str, jump: &str| {
                        book.record_matches(name, jump)
                    })
                },
                known: {
                    let book = address_book.clone();
                    std::sync::Arc::new(move |name: &str| book.known(name))
                },
            };
            // The browser talks through its own ephemeral `http-proxy` destination;
            // the fallback exists only for a build without a hosted destination.
            let proxy_streaming = http_proxy_dest
                .as_ref()
                .map(|p| p.streaming.clone())
                .unwrap_or_else(|| streaming_endpoints[0].clone());
            let proxy_dest = http_proxy_dest
                .as_ref()
                .map(|p| p.ctx.clone())
                .or_else(|| destinations.first().cloned());
            let http_outproxies = cfg
                .http_proxy_outproxy
                .as_deref()
                .map(|s| {
                    i2p_client::http_proxy::parse_outproxies(
                        s,
                        i2p_client::http_proxy::OutproxyScheme::Http,
                    )
                })
                .unwrap_or_default();
            let mut proxy = i2p_client::http_proxy::HttpProxy::new(
                i2p_client::http_proxy::HttpProxyConfig {
                    enabled: true,
                    bind_address: cfg.http_proxy_bind.clone(),
                    port: cfg.http_proxy_port,
                    addresshelper: cfg.addresshelper_enabled.unwrap_or(true),
                    jump_servers,
                    outproxies: http_outproxies,
                },
                proxy_streaming,
                Some(lookup.clone()),
                Some(book_ops),
                // The proxy's own destination owns the per-destination connect backoff that the
                // proxy consults before opening a stream.
                proxy_dest,
            );
            proxy.set_gate(i2p_client::http_proxy::StreamGate::new());
            let http_iso_mux = if cfg.proxy_host_isolation {
                let max_ids = cfg
                    .proxy_max_isolated_identities
                    .unwrap_or(proxy_isolation::DEFAULT_MAX_ISOLATED_IDENTITIES);
                let mux = proxy_isolation::ProxyIdentityMultiplexer::new(
                    "http-proxy",
                    destination_registry.clone(),
                    pool_mgr.clone(),
                    tunnel_mgr.clone(),
                    TunnelPoolConfig::client_from(&cfg),
                    max_ids,
                );
                mux.spawn_maintenance();
                proxy.set_identity_provider(mux.provider());
                Some(mux)
            } else {
                None
            };
            bridge_monitor.set_http_proxy(
                format!("{}:{}", cfg.http_proxy_bind, cfg.http_proxy_port),
                proxy.activity(),
            );
            bridge_monitor.set_http_proxy_meta(cfg.http_proxy_outproxy.clone(), http_iso_mux);
            tokio::spawn(async move {
                if let Err(e) = proxy.run().await {
                    tracing::error!(error = %e, "HTTP proxy failed");
                }
            });
            tracing::info!(
                bind = %cfg.http_proxy_bind,
                port = cfg.http_proxy_port,
                outproxy = ?cfg.http_proxy_outproxy,
                host_isolation = cfg.proxy_host_isolation,
                "HTTP proxy started"
            );
        } else {
            tracing::warn!("http_proxy_enabled requires destination_enabled");
        }
    }
    // The SOCKS proxy (client side): SOCKS5 and SOCKS4a over I2P streams, with SOCKS5
    // UDP ASSOCIATE carried over the datagrams of its own `socks-proxy` destination.
    if cfg.socks_proxy_enabled {
        if cfg.destination_enabled && !streaming_endpoints.is_empty() {
            let proxy_streaming = socks_proxy_dest
                .as_ref()
                .map(|p| p.streaming.clone())
                .unwrap_or_else(|| streaming_endpoints[0].clone());
            let socks_outproxies = cfg
                .socks_proxy_outproxy
                .as_deref()
                .map(|s| {
                    i2p_client::http_proxy::parse_outproxies(
                        s,
                        i2p_client::http_proxy::OutproxyScheme::Http,
                    )
                })
                .unwrap_or_default();
            let mut proxy = i2p_client::socks::SocksProxy::new(
                i2p_client::socks::SocksConfig {
                    enabled: true,
                    bind_address: cfg.socks_proxy_bind.clone(),
                    port: cfg.socks_proxy_port,
                    udp_enabled: true,
                    outproxies: socks_outproxies,
                },
                proxy_streaming,
                Some(lookup.clone()),
            );
            // An isolated per-proxy stream budget and connect backoff.
            proxy.set_gate(i2p_client::http_proxy::StreamGate::new());
            let socks_iso_mux = if cfg.proxy_host_isolation {
                let max_ids = cfg
                    .proxy_max_isolated_identities
                    .unwrap_or(proxy_isolation::DEFAULT_MAX_ISOLATED_IDENTITIES);
                let mux = proxy_isolation::ProxyIdentityMultiplexer::new(
                    "socks-proxy",
                    destination_registry.clone(),
                    pool_mgr.clone(),
                    tunnel_mgr.clone(),
                    TunnelPoolConfig::client_from(&cfg),
                    max_ids,
                );
                mux.spawn_maintenance();
                proxy.set_identity_provider(mux.provider());
                Some(mux)
            } else {
                None
            };
            let proxy_dest = socks_proxy_dest
                .as_ref()
                .map(|p| p.ctx.clone())
                .or_else(|| destinations.first().cloned());
            if let Some(ctx) = proxy_dest {
                proxy.set_destination_context(ctx);
            }
            // UDP ASSOCIATE hooks: sends go through the datagram transport with the
            // association's relay port as the I2CP from-port, so that replies route back to
            // the right association, and receivers register on that port.
            let udp_source = socks_proxy_dest
                .as_ref()
                .and_then(|p| {
                    p.datagram
                        .clone()
                        .map(|d| (p.current_hash.clone(), p.hash(), d))
                })
                .or_else(|| {
                    primary_hash.and_then(|hash| {
                        destination_registry
                            .get(&hash)
                            .and_then(|e| e.datagram)
                            .map(|service| {
                                (
                                    std::sync::Arc::new(std::sync::RwLock::new(hash)),
                                    hash,
                                    service,
                                )
                            })
                    })
                });
            if let Some((current_hash, initial_hash, service)) = udp_source {
                let reg = destination_registry.clone();
                let dctx = ctx.clone();
                let dnetdb = netdb.clone();
                let dtunnels = tunnel_mgr.clone();
                // Receiver registration runs from a synchronous hook, so it uses
                // the service's short synchronous registry instead of spinning
                // `try_lock` on the async service mutex.
                let receivers = service.lock().await.receivers();
                let sub_receivers = receivers.clone();
                proxy.set_udp(i2p_client::socks::SocksUdpHooks {
                    from_hash: initial_hash,
                    send: std::sync::Arc::new(move |association, to, from_port, to_port, payload| {
                        let hash = *current_hash.read().unwrap_or_else(|e| e.into_inner());
                        crate::datagram::spawn_send(
                            &dctx,
                            &dtunnels,
                            &dnetdb,
                            &reg,
                            &hash,
                            to,
                            from_port,
                            to_port,
                            payload,
                            i2p_client::datagram::DatagramVersion::V3,
                            false,
                            Some(association.clone()),
                        )
                    }),
                    subscribe: std::sync::Arc::new(move |port, cb| {
                        let receiver: i2p_client::datagram::DatagramReceiver =
                            std::sync::Arc::new(move |ev| {
                                cb(i2p_client::socks::SocksInboundDatagram {
                                    from_hash: ev.from_hash,
                                    from_port: ev.from_port,
                                    payload: ev.payload,
                                });
                            });
                        if let Ok(mut r) = sub_receivers.write() {
                            r.set(port, receiver);
                        }
                        let unsubscribe = sub_receivers.clone();
                        Box::new(move || {
                            if let Ok(mut r) = unsubscribe.write() {
                                r.remove(port);
                            }
                        })
                    }),
                });
            } else {
                tracing::warn!("SOCKS UDP ASSOCIATE disabled: no datagram service");
            }
            bridge_monitor.set_socks(
                format!("{}:{}", cfg.socks_proxy_bind, cfg.socks_proxy_port),
                proxy.activity(),
            );
            bridge_monitor.set_socks_meta(cfg.socks_proxy_outproxy.clone(), socks_iso_mux);
            tokio::spawn(async move {
                if let Err(e) = proxy.run().await {
                    tracing::error!(error = %e, "SOCKS proxy failed");
                }
            });
            tracing::info!(
                bind = %cfg.socks_proxy_bind,
                port = cfg.socks_proxy_port,
                outproxy = ?cfg.socks_proxy_outproxy,
                host_isolation = cfg.proxy_host_isolation,
                "SOCKS proxy started"
            );
        } else {
            tracing::warn!("socks_proxy_enabled requires destination_enabled");
        }
    }
    // Static user tunnels, defined by `tunnels.json` and the live web UI.
    {
        let protected_ports = vec![
            cfg.web_console_port,
            cfg.sam_port,
            cfg.i2cp_port,
            cfg.bob_port,
            cfg.http_proxy_port,
            cfg.socks_proxy_port,
        ];
        let user_tunnels_mgr = std::sync::Arc::new(user_tunnels::UserTunnelManager::new(
            cfg.data_dir.clone(),
            cfg.tunnels_file.clone(),
            destination_registry.clone(),
            pool_mgr.clone(),
            tunnel_mgr.clone(),
            TunnelPoolConfig::client_from(&cfg),
            lookup.clone(),
            protected_ports,
        ));
        if let Err(e) = user_tunnels_mgr.load_and_start().await {
            tracing::error!(error = %e, "user_tunnels: failed loading tunnel configuration");
        }
        web_console.set_user_tunnels(user_tunnels_mgr).await;
    }
    // The Services tab and `/api/bridges` read the handles collected above, with
    // their endpoints and live sessions and counters.
    web_console.set_bridge_monitor(bridge_monitor).await;
    if !destinations.is_empty() {
        let primary = destinations[0].clone();
        spawn_destination_selftest(&mut tasks, &ctx, &netdb, &tunnel_mgr, primary.clone());
        // Same-process lease set exchange: these destinations are hosted by this
        // router, so they may resolve each other directly instead of each one having to
        // look the peer up through floodfills. The exchange is registry-driven and must
        // not depend on the demo-only `echo` destination.
        spawn_destination_peer_sync(&mut tasks, ctx.clone(), destination_registry.clone());
        // Diagnostics, not router function: the loopback demo spends the user's
        // `primary` destination on streams nobody asked, so it is opt-. With the
        // demo off there is no `echo` destination at all.
        if crate::streaming::streaming_demo_enabled() && destinations.len() >= 2 {
            crate::streaming::spawn_streaming_demo(
                &mut tasks,
                streaming_endpoints[0].clone(),
                dest_hashes[1],
                streaming_endpoints[1].clone(),
            );
        }
        if let Some(endpoint) = streaming_endpoints.first() {
            // `i2p-projekt.i2p` comes first, since it answered in 875 ms on live141 while
            // `stats.i2p` failed 54 of 54 attempts with a 577 s old lease set; `isitup.i2p`
            // is dropped because it does not resolve on this router at all (every live141
            // cycle ended with `canary target not resolvable`), and `zzz.i2p` is the third
            // probe, since one target cannot tell "every site is unreachable" from "that
            // site does not answer this router".
            // The reasoning of the demo applies here too: unsolicited HTTP probes to public
            // eepsites on the user's `primary` destination are a diagnostic, not something a
            // router does by default.
            if env_flag_enabled("I2P_ENABLE_CANARY") {
                spawn_destination_canary(
                    &mut tasks,
                    endpoint.clone(),
                    primary.clone(),
                    lookup.clone(),
                    &["i2p-projekt.i2p", "stats.i2p", "zzz.i2p"],
                );
            }
        }
    }

    // Address book subscriptions, fetched through the primary destination.
    // The task is spawned unconditionally because `addressbook_enabled` is
    // documented as live togglable and the task re-reads it every round; gating the
    // spawn on the startup value made "enable it later in the console" a no-op.
    addressbook::spawn_subscriptions(
        &mut tasks,
        address_book.clone(),
        streaming_endpoints.first().cloned(),
        lookup.clone(),
        &ctx,
    );

    // The SSU2 transport (UDP).
    // Failures are non-fatal, because NTCP2 keeps the router functional.
    let ssu2_handle = match ssu2::spawn(&mut tasks, &ctx, &netdb, hooks.clone()).await {
        Ok(h) => {
            // The families the bound UDP socket actually serves are recorded here,
            // so that a wildcard fallback to 0.0.0.0 stops IPv6 RouterInfo
            // publication.
            ctx.set_ssu2_bound_families((h.supports_family(false), h.supports_family(true)));
            // Live Category 3 half-open probe for `include_state=dial_dispatcher`.
            let h_probe = h.clone();
            ctx.set_ssu2_half_open_probe(std::sync::Arc::new(move || {
                h_probe.outbound_half_open_stats()
            }));
            // The settings page hot-applies engine tuning through this handle.
            web_console.set_ssu2_handle(h.clone()).await;
            Some(h)
        }
        Err(e) => {
            ctx.set_ssu2_bound_families((false, false));
            tracing::error!(?e, "SSU2 transport failed to start");
            None
        }
    };

    // Periodic outbound session establishment, dialling over NTCP2 and SSU2.
    // Dialling is on demand via a bounded coalescing demand hub + `Notify`.
    let dial_policy = crate::context::DialPolicyConfig {
        ssu2_enabled: ssu2_handle.is_some(),
        ssu2_half_open_limit: cfg.effective_ssu2_tuning().half_open_limit,
        ..Default::default()
    };
    let demand_hub = crate::context::DialDemandHub::new(dial_policy);
    ctx.set_connect_hub(std::sync::Arc::clone(&demand_hub));
    spawn_session_establisher(
        &mut tasks,
        &ctx,
        &netdb,
        &keys,
        &identity,
        hooks.clone(),
        ssu2_handle.clone(),
        demand_hub,
    );
    // Session-pool housekeeping, which manages both SSU2 and NTCP2 sessions
    // under the transport-neutral 2Q Utility/Cost policy and resource guard.
    let ssu2_for_report = ssu2_handle.clone();

    spawn_session_reaper(&mut tasks, &ctx, &tunnel_mgr, ssu2_handle, soft_nofile);
    let cfg2 = cfg.clone();
    let keys2 = keys.clone();
    let ntcp2_ctx = ctx.clone();
    tasks.spawn(async move {
        // A bind failure inside this task once surfaced as a bare `Error:` from the
        // task-set join, with nothing to say which transport had died. The bound
        // families are reported right after the bind, so that a wildcard fallback
        // to 0.0.0.0 stops IPv6 RouterInfo publication.
        let result = Ntcp2Transport::run_with_keys_and_hooks_and_bound_families(
            &cfg2,
            keys2,
            hooks,
            move |families| ntcp2_ctx.set_ntcp2_bound_families(families),
        )
        .await;
        if let Err(e) = &result {
            tracing::error!(?e, "NTCP2 transport failed");
        }
        result
    });

    // The inbound subscriber used by the demo.
    spawn_inbound_logger(&mut tasks, &ctx);

    // Router-level tunnel building is owned exclusively by
    // `TunnelPoolManager::ensure_all_pools`: the old parallel 10 s
    // `spawn_tunnel_builder` loop built outside the pool budget, the
    // `allowed_concurrent_builds` limit and the `build_service_order` priority.

    // Periodic tunnel pruning.
    spawn_tunnel_pruner(&mut tasks, &ctx, &tunnel_mgr);

    // A periodic resource report, so that memory growth stays visible.
    spawn_resource_report(

        &mut tasks,

        &ctx,

        &tunnel_mgr,

        &netdb,

        &destination_registry,

        &pool_mgr,

        ssu2_for_report,

    );

    // Periodic congestion publication, on the reference 11-minute cadence.
    spawn_congestion_maint(&mut tasks, &ctx, &tunnel_mgr);

    // Periodic tunnel pool management.
    spawn_tunnel_pool_manager(
        &mut tasks,
        &ctx,
        &tunnel_mgr,
        &netdb,
        &pool_mgr,
        destination_registry.clone(),
    );

    // Periodic reseeding.
    spawn_reseed_task(&mut tasks, &reseed_mgr, &netdb);

    // Periodic profiling statistics.
    spawn_profiling_stats(&mut tasks, &ctx);

    // Periodic families cleanup.
    spawn_families_cleanup(&mut tasks, &families_mgr);

    // A periodic snapshot of `/api/status` for the web console, paying the 1 s
    // collection cost only when the console can serve it.
    if cfg.web_console_enabled {
        spawn_status_snapshot_refresh(&mut tasks, &web_console);
    }

    // The OS signal handler for SIGINT and SIGTERM: the first signal means graceful
    // shutdown, the second immediate shutdown.
    spawn_signal_handler(&daemon, &ctx);

    // The router waits here for the shutdown signal.
    tokio::select! {
        _ = daemon.wait_for_shutdown() => {
            info!("daemon shutdown requested, entering graceful drain...");
        }
        result = async {
            while let Some(res) = tasks.join_next().await {
                res??;
            }
            Ok::<_, anyhow::Error>(())
        } => {
            result?;
        }
    }

    // Graceful shutdown.
    // All new participating (transit) builds are rejected and no new own client or
    // exploratory tunnels are started, after which transports, forwarding and the
    // tunnel pruner keep running until every active tunnel has naturally expired
    // (capped at 675 s, just above the 660 s maximum I2P tunnel lifetime), unless an
    // immediate shutdown escalation arrives as a second SIGINT or SIGTERM or a
    // forced API call.
    ctx.request_shutdown();
    let persist_state = |stage: &'static str| {
        let netdb = netdb.clone();
        let netdb_path = netdb_path.clone();
        let ctx = ctx.clone();
        let profiles_path = profiles_path.clone();
        async move {
            let save_started = std::time::Instant::now();
            match netdb.save_binary(&netdb_path).await {
                Ok(()) => info!(
                    stage,
                    routers = netdb.count().await,
                    elapsed_ms = save_started.elapsed().as_millis() as u64,
                    "netdb saved during shutdown"
                ),
                Err(e) => tracing::warn!(
                    stage,
                    ?e,
                    elapsed_ms = save_started.elapsed().as_millis() as u64,
                    "netdb save during shutdown failed"
                ),
            }
            match ctx.profiles().save_to(&profiles_path).await {
                Ok(peers) => info!(stage, peers, "peer profiles saved during shutdown"),
                Err(e) => tracing::warn!(stage, ?e, "peer profiles save during shutdown failed"),
            }
        }
    };
    let mut drained = false;
    {
        const GRACEFUL_DRAIN_MAX: std::time::Duration = std::time::Duration::from_secs(675);
        const GRACEFUL_DRAIN_POLL: std::time::Duration = std::time::Duration::from_millis(500);
        const PROGRESS_LOG_INTERVAL: std::time::Duration = std::time::Duration::from_secs(15);
        let (t0, o0, i0, p0, q0) = tunnel_mgr.remaining_tunnels_for_shutdown().await;
        if !daemon.is_immediate_shutdown() && (t0 + o0 + i0 + p0 + q0) > 0 {
            // Checkpoint NetDB and peer profiles before starting the up-to-675 s
            // tunnel drain so an external supervisor timeout (e.g. systemd
            // TimeoutStopSec=30) cannot discard recent state via SIGKILL.
            persist_state("pre-drain").await;
            drained = true;
            info!(
                transit = t0,
                own_out = o0,
                own_in = i0,
                pending = p0,
                queued = q0,
                max_secs = GRACEFUL_DRAIN_MAX.as_secs(),
                "graceful shutdown: new tunnels blocked; waiting for active tunnels to expire (send signal or call shutdown again for immediate stop)"
            );
            let drain_started = std::time::Instant::now();
            let mut last_log = drain_started;
            while !daemon.is_immediate_shutdown() && drain_started.elapsed() < GRACEFUL_DRAIN_MAX {
                let (transit, own_out, own_in, pending, queued) =
                    tunnel_mgr.remaining_tunnels_for_shutdown().await;
                if transit == 0 && own_out == 0 && own_in == 0 && pending == 0 && queued == 0 {
                    break;
                }
                if last_log.elapsed() >= PROGRESS_LOG_INTERVAL {
                    last_log = std::time::Instant::now();
                    info!(
                        transit,
                        own_out,
                        own_in,
                        pending,
                        queued,
                        elapsed_secs = drain_started.elapsed().as_secs(),
                        max_secs = GRACEFUL_DRAIN_MAX.as_secs(),
                        "graceful shutdown: draining tunnels"
                    );
                }
                tokio::select! {
                    biased;
                    _ = daemon.wait_for_immediate_shutdown() => {
                        info!("graceful shutdown interrupted by immediate shutdown request");
                        break;
                    }
                    _ = tokio::time::sleep(GRACEFUL_DRAIN_POLL) => {}
                }
            }
            let (transit, own_out, own_in, pending, queued) =
                tunnel_mgr.remaining_tunnels_for_shutdown().await;
            info!(
                transit,
                own_out,
                own_in,
                pending,
                queued,
                immediate = daemon.is_immediate_shutdown(),
                elapsed_secs = drain_started.elapsed().as_secs(),
                "graceful tunnel drain finished"
            );
        }
    }
    // Final NetDB and peer-profile dumps are taken before terminating tasks.
    persist_state(if drained { "final" } else { "immediate" }).await;
    // The UPnP port mappings are removed on the way out.
    //
    if let Some(igd) = upnp_state.lock().await.take() {
        for (proto, port) in [("TCP", upnp_ports.0), ("UDP", upnp_ports.1)] {
            let started = std::time::Instant::now();
            match external_ip::delete_port_mapping(
                &igd,
                proto,
                port,
                std::time::Duration::from_secs(4),
            )
            .await
            {
                Ok(()) => info!(
                    proto,
                    port,
                    elapsed_ms = started.elapsed().as_millis() as u64,
                    "UPnP port mapping removed"
                ),
                Err(e) => tracing::warn!(
                    proto,
                    port,
                    ?e,
                    elapsed_ms = started.elapsed().as_millis() as u64,
                    "UPnP port mapping removal failed"
                ),
            }
        }
    }
    // The completion signal must precede `shutdown()`: that method waits for this
    // signal with the 30 s graceful timeout, so emitting it afterwards made the
    // timeout fire on every stop; the router's tasks and cleanup are already done
    // here.
    daemon.signal_shutdown_complete().await;
    daemon.shutdown().await?;
    info!("router shutdown complete");
    Ok(())
}

// ---------------------------------------------------------------------------
// Spawners of the router's background tasks
// ---------------------------------------------------------------------------

/// Periodically saves the NetDB to disk when it has changed.
///
/// `netdb.json` is a single full-dump file; rewriting it every 30 s made a
/// debug-build router write tens of megabytes continuously and hold the NetDB read
/// lock through serialization (a 76 MB file grew to about 29k entries while the GC
/// was wedged, as the live14 post-mortem showed). The loop now saves only when the
/// table has actually changed and throttles dumps to one per
/// `NETDB_SAVE_MIN_INTERVAL_SECS`, while shutdown performs a final dump. Peer
/// profiles are saved periodically as well, -11-16 asked: the store is small, since
/// only peers with real history are written, and worthless if it lags by hours, so
/// it is flushed every two minutes instead of riding on the NetDB dump.
fn spawn_profiles_save(
    tasks: &mut JoinSet<Result<()>>,
    profiles: crate::profiles::PeerProfiles,
    path: &std::path::Path,
) {
    const PROFILE_SAVE_INTERVAL_SECS: u64 = 5 * 60;
    let path = path.to_path_buf();
    tasks.spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(
            PROFILE_SAVE_INTERVAL_SECS,
        ));
        ticker.tick().await; // The first tick fires immediately and is skipped.
        loop {
            ticker.tick().await;
            match profiles.save_to(&path).await {
                Ok(0) => {}
                Ok(n) => tracing::debug!(peers = n, "peer profiles saved"),
                Err(e) => tracing::warn!(error = %e, "peer profiles save failed"),
            }
        }
    });
}
/// Waits for the OS termination signals (Ctrl+C or SIGINT, plus SIGTERM on Unix).
///
/// The first signal begins a graceful shutdown, blocking new tunnels and waiting
/// for active tunnels to expire; a second signal escalates to an immediate
/// shutdown, which jumps straight to the final NetDB and profile persistence.
fn spawn_signal_handler(daemon: &Daemon, ctx: &RouterContext) {
    let daemon = daemon.clone();
    let ctx = ctx.clone();
    tokio::spawn(async move {
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum OsStopSignal {
            Graceful,
            #[cfg_attr(not(windows), allow(dead_code))]
            Immediate,
            None,
        }

        async fn next_signal() -> OsStopSignal {
            #[cfg(unix)]
            {
                use tokio::signal::unix::{signal, SignalKind};
                let mut sigterm = match signal(SignalKind::terminate()) {
                    Ok(s) => Some(s),
                    Err(e) => {
                        tracing::warn!(?e, "failed to install SIGTERM handler");
                        None
                    }
                };
                if let Some(ref mut term) = sigterm {
                    let ok = tokio::select! {
                        res = tokio::signal::ctrl_c() => res.is_ok(),
                        res = term.recv() => res.is_some(),
                    };
                    if ok {
                        OsStopSignal::Graceful
                    } else {
                        OsStopSignal::None
                    }
                } else if tokio::signal::ctrl_c().await.is_ok() {
                    OsStopSignal::Graceful
                } else {
                    OsStopSignal::None
                }
            }
            #[cfg(windows)]
            {
                use tokio::signal::windows::{
                    ctrl_close, ctrl_logoff, ctrl_shutdown, CtrlClose, CtrlLogoff, CtrlShutdown,
                };
                async fn wait_close(opt: &mut Option<CtrlClose>) -> bool {
                    match opt {
                        Some(s) => s.recv().await.is_some(),
                        None => std::future::pending().await,
                    }
                }
                async fn wait_shutdown(opt: &mut Option<CtrlShutdown>) -> bool {
                    match opt {
                        Some(s) => s.recv().await.is_some(),
                        None => std::future::pending().await,
                    }
                }
                async fn wait_logoff(opt: &mut Option<CtrlLogoff>) -> bool {
                    match opt {
                        Some(s) => s.recv().await.is_some(),
                        None => std::future::pending().await,
                    }
                }
                let mut close = ctrl_close().ok();
                let mut shutdown = ctrl_shutdown().ok();
                let mut logoff = ctrl_logoff().ok();
                // Console close, logoff, and OS shutdown give only ~5 s before
                // Windows terminates the process, so they trigger immediate
                // save-and-exit rather than a 675 s tunnel drain.
                tokio::select! {
                    res = tokio::signal::ctrl_c() => {
                        if res.is_ok() { OsStopSignal::Graceful } else { OsStopSignal::None }
                    }
                    ok = wait_close(&mut close) => {
                        if ok { OsStopSignal::Immediate } else { OsStopSignal::None }
                    }
                    ok = wait_shutdown(&mut shutdown) => {
                        if ok { OsStopSignal::Immediate } else { OsStopSignal::None }
                    }
                    ok = wait_logoff(&mut logoff) => {
                        if ok { OsStopSignal::Immediate } else { OsStopSignal::None }
                    }
                }
            }
            #[cfg(not(any(unix, windows)))]
            {
                if tokio::signal::ctrl_c().await.is_ok() {
                    OsStopSignal::Graceful
                } else {
                    OsStopSignal::None
                }
            }
        }

        match next_signal().await {
            OsStopSignal::None => return,
            OsStopSignal::Immediate => {
                info!("OS console-close/shutdown/logoff signal received: starting immediate save and shutdown");
                ctx.request_shutdown();
                daemon.request_shutdown();
                daemon.request_immediate_shutdown();
                return;
            }
            OsStopSignal::Graceful => {}
        }
        if daemon.is_shutdown_requested() {
            info!("second OS shutdown signal received: escalating to immediate shutdown");
            daemon.request_immediate_shutdown();
            return;
        }
        info!("OS shutdown signal received: starting graceful shutdown (send again for immediate stop)");
        ctx.request_shutdown();
        daemon.request_shutdown();

        if next_signal().await != OsStopSignal::None {
            info!("second OS shutdown signal received: escalating to immediate shutdown");
            daemon.request_immediate_shutdown();
        }
    });
}

fn spawn_netdb_save(tasks: &mut JoinSet<Result<()>>, netdb: &NetDb, netdb_path: &std::path::Path) {
    const NETDB_SAVE_MIN_INTERVAL_SECS: u64 = 5 * 60;
    const SAVE_TIMEOUT_SECS: u64 = 120;
    let netdb_clone = netdb.clone();
    let path = netdb_path.to_path_buf();
    tasks.spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(30));
        ticker.tick().await; // The first tick fires at once and is skipped.
        let mut last_save = std::time::Instant::now();
        loop {
            ticker.tick().await;
            if !netdb_clone.take_dirty() {
                continue; // Nothing has changed since the last dump.
            }
            if last_save.elapsed() < std::time::Duration::from_secs(NETDB_SAVE_MIN_INTERVAL_SECS) {
                // Too soon: the ticker is re-armed so that a later tick persists the change.
                netdb_clone.mark_dirty();
                continue;
            }
            match tokio::time::timeout(
                std::time::Duration::from_secs(SAVE_TIMEOUT_SECS),
                netdb_clone.save_binary(&path),
            )
            .await
            {
                Ok(Ok(())) => last_save = std::time::Instant::now(),
                Ok(Err(e)) => {
                    tracing::warn!(?e, "netdb save failed");
                    netdb_clone.mark_dirty();
                }
                Err(_) => {
                    tracing::warn!("netdb save timed out after {SAVE_TIMEOUT_SECS}s");
                    netdb_clone.mark_dirty();
                }
            }
        }
    });
}

/// The reference NetDB expiration constants.
mod netdb_consts {
    /// Routers do not expire while the NetDB is smaller than this.
    pub const MIN_ROUTERS: usize = 90;
    /// No expiration checks run during the first 10 minutes of uptime.
    pub const CHECK_FOR_EXPIRATION_UPTIME_SECS: u64 = 10 * 60;
    /// A floodfill peer's patience lasts one hour before it expires.
    pub const FLOODFILL_EXPIRATION_TIMEOUT_SECS: u64 = 60 * 60;
    /// The base expiration for regular routers is 1.5 h.
    pub const MIN_EXPIRATION_TIMEOUT_SECS: u64 = 90 * 60;
    /// Regular routers expire at 27 h at the latest.
    pub const MAX_EXPIRATION_TIMEOUT_SECS: u64 = 27 * 60 * 60;
    /// After this uptime (1 h), the tighter timeout takes over.
    pub const FULL_TIMEOUT_UPTIME_SECS: u64 = 60 * 60;
    /// Below this floodfill count, which the published constants set at
    /// `NETDB_MIN_FLOODFILLS`, a reseed is warranted.
    pub const MIN_FLOODFILLS: usize = 5;
    /// Above this threshold (`NETDB_NUM_ROUTERS_THRESHOLD`) the half-expiration
    /// eviction of low-bandwidth non-floodfills applies.
    pub const NUM_ROUTERS_THRESHOLD: usize = 8000;
}

/// The expiration timeout in seconds for the GC pass, or `None` when checks are
/// skipped. The pass hands it to [`gc_unreachable_routers`] as the age gate: aged
/// RouterInfos are marked unreachable, subject to the rescue gates, rather than
/// pruned outright.
fn netdb_expiration_timeout_secs(
    total: usize,
    uptime_secs: u64,
    is_floodfill: bool,
) -> Option<u64> {
    use netdb_consts::*;
    if total <= MIN_ROUTERS || uptime_secs <= CHECK_FOR_EXPIRATION_UPTIME_SECS {
        return None;
    }
    Some(if uptime_secs > FULL_TIMEOUT_UPTIME_SECS {
        if is_floodfill {
            FLOODFILL_EXPIRATION_TIMEOUT_SECS
        } else {
            let timeout = MIN_EXPIRATION_TIMEOUT_SECS
                + (MAX_EXPIRATION_TIMEOUT_SECS - MIN_EXPIRATION_TIMEOUT_SECS) * MIN_ROUTERS as u64
                    / total.max(1) as u64;
            timeout.min(MAX_EXPIRATION_TIMEOUT_SECS)
        }
    } else {
        MAX_EXPIRATION_TIMEOUT_SECS
    })
}

/// The number of RouterInfos requested by the NetDB refresh task so far. Exposed
/// through `/api/status.resources`, so that the reference-parity refresh can be
/// observed without debug logs, since a redirected stdout is not a reliable
/// sampler.
pub static NETDB_REFRESH_REQUESTS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);
/// The number of RouterInfos the last refresh pass found eligible. It sat at the
/// scan window ceiling while an old table was being worked off.
pub static NETDB_REFRESH_STALE_LAST: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);
/// An age histogram of the NetDB as of the last refresh pass:
/// `(younger than 1 h, 1 to 2 h, 2 to 6 h, older than 6 h)`. This is the honest
/// measure of whether refreshing works, since request counts alone cannot tell a
/// successful re-fetch from a no-op.
pub static NETDB_AGE_BUCKETS: [std::sync::atomic::AtomicU64; 4] = [
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
];

/// The refresh bookkeeping kept for a single entry.
struct RefreshAttempt {
    /// The RouterInfo timestamp against which the attempts were made.
    ri_ts: u64,
    /// When the most recent lookup was sent; this retry clock lets a pass skip what
    /// it has already asked for and move on to the next candidate.
    last_at: u64,
    /// When the first lookup for this copy was sent; this is the give-up clock.
    first_at: u64,
    /// The lookups that actually reached the transport.
    tries: u32,
}
type RefreshAttempts = std::sync::Mutex<std::collections::HashMap<[u8; 32], RefreshAttempt>>;
static NETDB_REFRESH_ATTEMPTS: std::sync::OnceLock<RefreshAttempts> = std::sync::OnceLock::new();

/// How long the re-fetch of one copy is given, measured from the **first**
/// attempt, before the sweep may drop the entry. The bound is generous on
/// purpose, since `request_router_info_from` retries through the shared request
/// registry and at this refresh rate it keeps the in-flight set to a few hundred
/// entries.
///
/// It has to be measured from the first attempt rather than the last: the retry
/// clock re-arms on every attempt, so a give-up clock that also re-armed would
/// never expire while the entry stays at the front of the candidate window, and
/// the sweep would look for a window that never opens while the working
/// threshold quietly became inert again.
const NETDB_REFRESH_GRACE_MS: u64 = 10 * 60 * 1000;
/// How soon the refresh task may re-ask for the same RouterInfo, so that each
/// copy is retried once per window against a different floodfill.
const NETDB_REFRESH_RETRY_MS: u64 = NETDB_REFRESH_GRACE_MS;
/// The number of failed refreshes needed before the sweep may drop the entry.
/// Two, because a single miss says little (the floodfill may simply not have had
/// it), and a wrongly deleted live RouterInfo costs a `next hop unknown` later.
const NETDB_REFRESH_REQUIRED_TRIES: u32 = 2;
/// An upper bound on tracked hashes. Past it the oldest half is dropped; a
/// dropped hash counts as "not requested yet" and is re-requested instead of
/// being deleted, so the cap can never cause a deletion.
const NETDB_REFRESH_ATTEMPTS_MAX: usize = 40_000;

fn netdb_refresh_attempts() -> &'static RefreshAttempts {
    NETDB_REFRESH_ATTEMPTS.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

/// Records that a lookup for `hash` carrying `ri_ts` was sent, or refused.
fn note_netdb_refresh_attempt(hash: &[u8; 32], ri_ts: u64, now_ms: u64, sent: bool) {
    let mut map = match netdb_refresh_attempts().lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    if map.len() >= NETDB_REFRESH_ATTEMPTS_MAX {
        let mut by_age: Vec<(u64, [u8; 32])> =
            map.iter().map(|(h, a)| (a.last_at, *h)).collect();
        by_age.sort_unstable();
        for (_, h) in by_age.into_iter().take(NETDB_REFRESH_ATTEMPTS_MAX / 2) {
            map.remove(&h);
        }
    }
    match map.get_mut(hash) {
        // A newer copy resets everything, because this is a different question now.
        Some(existing) if existing.ri_ts != ri_ts => {
            *existing = RefreshAttempt {
                ri_ts,
                last_at: now_ms,
                first_at: now_ms,
                tries: u32::from(sent),
            };
        }
        Some(existing) => {
            existing.last_at = now_ms;
            if sent {
                existing.tries += 1;
            }
        }
        None => {
            map.insert(
                *hash,
                RefreshAttempt {
                    ri_ts,
                    last_at: now_ms,
                    first_at: now_ms,
                    tries: u32::from(sent),
                },
            );
        }
    }
}

/// True when the sweep has grounds to drop the entry: it asked for this exact
/// copy `NETDB_REFRESH_REQUIRED_TRIES` times and the window that started with the
/// first attempt has passed without a newer copy arriving.
fn refresh_gave_up(hash: &[u8; 32], ri_ts: u64, now_ms: u64) -> bool {
    let map = match netdb_refresh_attempts().lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    matches!(
        map.get(hash),
        Some(a)
            if a.ri_ts == ri_ts
                && a.tries >= NETDB_REFRESH_REQUIRED_TRIES
                && now_ms.saturating_sub(a.first_at) >= NETDB_REFRESH_GRACE_MS
    )
}

/// True while this RouterInfo is inside its retry window, so that the refresh
/// task moves on to the next candidate instead of asking for it again.
fn refresh_recently_requested(hash: &[u8; 32], now_ms: u64) -> bool {
    let map = match netdb_refresh_attempts().lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    matches!(
        map.get(hash),
        Some(a) if now_ms.saturating_sub(a.last_at) < NETDB_REFRESH_RETRY_MS
    )
}

/// Drops bookkeeping for entries the NetDB no longer holds, so the map tracks the
/// live table instead of everything ever seen.
fn prune_netdb_refresh_attempts(present: &std::collections::HashSet<[u8; 32]>) {
    let mut map = match netdb_refresh_attempts().lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    map.retain(|hash, _| present.contains(hash));
}

/// Keeps old RouterInfos alive the way the references do, by re-fetching them
/// rather than letting them age out.
///
/// The reference behaviour uses an *adaptive* threshold (1 h on a floodfill,
/// `1.5h + 25.5h*90/total` otherwise) as the point where a local copy stops
/// being usable, keeping the 27 h figure only as that formula's ceiling. Neither
/// hits a cliff at the threshold because their copies are refreshed first: every
/// router republishes its RouterInfo roughly every 39 min, well inside the
/// one-hour window, and the other reference adds an explicit refresh job that
/// re-fetches anything older than a fixed two hours.
///
/// We had neither half. Entries sat until the 27 h hard expiry and then a whole
/// cohort went in one sweep (37 500 down to 5 718 on 2026-11-29), while 25 % of
/// the table stayed past the working threshold. Exploratory lookups cannot cover
/// that either: with about 30 000 known routers the reference cadence
/// (`800 / routers`, clamped to at least 1) sends about one lookup every two
/// minutes.
///
/// This task supplies our half. Every tick it takes the oldest entries at the
/// same threshold the expiry sweep uses (capped at 2 h, so that a restart
/// repairs the table immediately) and asks a connected floodfill for a fresh copy
/// via [`hooks::request_router_info_from`]. The sweep's rule is that an entry is
/// deleted only once re-fetching that exact copy has failed twice, so the table
/// shrinks only where a router really stopped publishing.
fn spawn_netdb_refresh(
    tasks: &mut JoinSet<Result<()>>,
    netdb: &NetDb,
    floodfill_db: &FloodfillDb,
    ctx: &RouterContext,
) {
    /// The pass cadence. Each pass is one bounded NetDB scan plus a batch of lookups,
    /// so it stays cheap.
    const REFRESH_TICK_SECS: u64 = 5;
    /// Refreshes per pass, roughly 96 per minute. That is well above the roughly 24
    /// per minute the other reference manages with its 2.5 s one-entry loop, because
    /// our table is much bigger, and small enough to stay a rounding error next to
    /// tunnel traffic (one ~600 B request and one ~1.5 KB reply each).
    ///
    /// Note what this rate can and cannot do. Full parity with the one-hour window
    /// would need every entry replaced inside an hour: with 30 000 entries whose
    /// timestamps span two hours that is about 290 lookups per minute, three times
    /// this rate and twelve times the other reference's, aimed at the handful of
    /// floodfills we are connected to. The reference gets that renewal for free
    /// because every router republishes to the four floodfills closest to it; we are
    /// only among those for a sliver of the network, so renewal here has to be
    /// fetched. The rate is therefore set to repair continuously rather than to hold
    /// the whole table inside the threshold: entries keep their place in the table,
    /// so transit next hops keep resolving, and only those the refresh reached and
    /// could not renew are dropped.
    const REFRESH_PER_PASS: usize = 16;
    /// Adaptive burst cap when the candidate scan window is saturated (for
    /// example after restart from an older `netdb.dat` or on a large 35k-router
    /// floodfill table), keeping refresh throughput near the reference ~288/min
    /// pace (~6–10 KB/s) until the backlog drains.
    const REFRESH_PER_PASS_SATURATED: usize = 24;
    /// The candidate window. Oldest-first alone would pin the task to the same few
    /// entries until they answer, so the window is wide enough to skip everything
    /// inside its retry clock (`REFRESH_PER_PASS_SATURATED` x tick x retry = 2880
    /// entries per 10 min) and still find work.
    const REFRESH_SCAN: usize = 4_096;
    /// The age at which an entry is refreshed no matter what the adaptive threshold
    /// says. The reference fixes this at two hours and runs the job from startup, the
    /// point being to repair the table after a long shutdown, which the one-hour gate
    /// alone would postpone.
    const REFRESH_STARTUP_SECS: u64 = 2 * 60 * 60;
    let netdb = netdb.clone();
    let floodfill_db = floodfill_db.clone();
    let ctx = ctx.clone();
    tasks.spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(REFRESH_TICK_SECS));
        ticker.tick().await; // The immediate first tick is skipped.
        let started = std::time::Instant::now();
        let mut requested_total: u64 = 0;
        let mut pass: u64 = 0;
        loop {
            ticker.tick().await;
            let uptime_secs = started.elapsed().as_secs();
            let total = netdb.count().await;
            let is_floodfill = floodfill_db.is_floodfill().await;
            // The same threshold the expiry sweep works with, but never more than
            // `REFRESH_STARTUP_SECS`: the sweep only starts deleting after an hour of
            // uptime, while refreshing has to begin at startup to repair whatever the
            // previous run left behind.
            let timeout_secs = netdb_expiration_timeout_secs(total, uptime_secs, is_floodfill)
                .unwrap_or(REFRESH_STARTUP_SECS)
                .min(REFRESH_STARTUP_SECS);
            let now_ms = i2p_i2np::msg::now_ms();
            let cutoff_ms = now_ms.saturating_sub(timeout_secs * 1000);
            let candidates = netdb.stale_router_keys(cutoff_ms, REFRESH_SCAN).await;
            NETDB_REFRESH_STALE_LAST
                .store(candidates.len() as u64, std::sync::atomic::Ordering::Relaxed);
            if candidates.is_empty() {
                continue;
            }
            // A refresh needs a peer that will answer. A floodfill with a live session is
            // preferred, since it holds the DHT index, and any peer is the fallback so that
            // a restart with few sessions still repairs the table.
            let active = ctx.active_peer_set().await;
            if active.is_empty() {
                continue;
            }
            // A hash index only: cloning every floodfill RouterInfo every five
            // seconds was the deep copy this loop was paying for an address set.
            let mut floodfills: Vec<[u8; 32]> = netdb
                .floodfill_hashes()
                .await
                .into_iter()
                .filter(|pk| active.contains(pk))
                .collect();
            floodfills.sort_unstable();
            // The target is rotated so that one wedged floodfill cannot stall every refresh,
            // and so that the load spreads across the reachable ones.
            pass = pass.wrapping_add(1);
            let target = if floodfills.is_empty() {
                match active.iter().min() {
                    Some(pk) => *pk,
                    None => continue,
                }
            } else {
                floodfills[pass as usize % floodfills.len()]
            };
            let pass_budget = if candidates.len() >= REFRESH_SCAN {
                REFRESH_PER_PASS_SATURATED
            } else {
                REFRESH_PER_PASS
            };
            let mut requested = 0_u64;
            for (hash, ri_ts) in &candidates {
                if requested as usize >= pass_budget {
                    break;
                }
                if refresh_recently_requested(hash, now_ms) {
                    continue;
                }
                let sent = hooks::request_router_info_from(&ctx, &target, hash).await;
                // The attempt is recorded even when the transport refused, so the pass skips
                // this hash for one retry window instead of retrying it every five seconds;
                // `sent` is what the sweep later weighs.
                note_netdb_refresh_attempt(hash, *ri_ts, now_ms, sent);
                if sent {
                    requested += 1;
                }
            }
            requested_total += requested;
            NETDB_REFRESH_REQUESTS
                .fetch_add(requested, std::sync::atomic::Ordering::Relaxed);
            tracing::debug!(
                candidates = candidates.len(),
                requested,
                requested_total,
                timeout_secs,
                total,
                "netdb refresh pass"
            );
        }
    });
}

/// The periodic NetDB garbage collection matches the reference expiration logic:
///
/// - it is skipped while the NetDB has 90 routers or fewer, or uptime is below
///   10 minutes;
/// - before 1 hour of uptime the maximum timeout (27 h) is kept;
/// - afterwards floodfills get 1 h and regular routers get
///   `5400 + 91800 * 90 / total` seconds, the timeout shrinking as the NetDB
///   grows.
///
/// That adaptive value is the *working* threshold, exactly as in the references:
/// it is what [`gc_unreachable_routers`] uses as the age gate and as the
/// half-expiry valve for low-bandwidth routers in a large NetDB. Deletion there
/// also requires [`spawn_netdb_refresh`] to have tried a re-fetch first, and the
/// 27 h maximum stays as the unconditional memory bound.
///
/// The pass runs every minute, matching the reference cadence of one sweep per
/// persistence pass.
fn spawn_netdb_gc(
    tasks: &mut JoinSet<Result<()>>,
    netdb: &NetDb,
    floodfill_db: &FloodfillDb,
    ctx: &RouterContext,
) {
    let netdb_clone = netdb.clone();
    let floodfill_clone = floodfill_db.clone();
    let ctx_clone = ctx.clone();
    tasks.spawn(async move {
        let start = std::time::Instant::now();
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(60));
        ticker.tick().await; // The first tick fires immediately and is skipped.
        loop {
            ticker.tick().await;
            let uptime = start.elapsed().as_secs();
            // Watchdog (live14 post-mortem): one pass silently stopped running for hours,
            // freezing the GC and its neighbours, while the NetDB grew unbounded. A
            // timed-out pass is cancelled, dropping any partially held locks, and loudly
            // reported, so that the next tick retries instead of dying quietly.
            let started = std::time::Instant::now();
            let pass = tokio::time::timeout(
                std::time::Duration::from_secs(300),
                netdb_gc_pass(&netdb_clone, &floodfill_clone, &ctx_clone, uptime),
            )
            .await;
            match pass {
                Err(_) => {
                    tracing::warn!("netdb GC pass timed out after 300s; skipped");
                }
                Ok(()) => {
                    let elapsed = started.elapsed();
                    if elapsed >= std::time::Duration::from_secs(30) {
                        tracing::warn!(
                            elapsed_ms = elapsed.as_millis() as u64,
                            "netdb GC pass slow"
                        );
                    }
                }
            }
        }
    });
}

/// One NetDB GC pass, covering expiry and reachability, extracted so that the
/// ticker can watchdog it with a timeout.
async fn netdb_gc_pass(
    netdb: &NetDb,
    floodfill_db: &FloodfillDb,
    ctx: &RouterContext,
    uptime_secs: u64,
) {
    let total = netdb.count().await;
    let is_floodfill = floodfill_db.is_floodfill().await;
    // Session-registry hygiene (live45 post-mortem): a closed mpsc channel can never
    // deliver I2NP, so such entries are dropped and the map and `active_peer_set`,
    // the GC rescue gate, stay truthful.
    let sessions = ctx.session_count().await;
    let pruned_sessions = ctx.prune_closed_sessions().await;
    if sessions > 0 {
        tracing::debug!(sessions, pruned_sessions, "session registry");
    }
    // Step timing (live18 post-mortem): the GC pass hung for the full 300 s watchdog
    // window every cycle from about 16:18 UTC, and these logs pin down which step
    // never returns.
    let t0 = std::time::Instant::now();
    // LeaseSets expire on their own schedule, independent of the RouterInfo GC
    // gates: the reference maintenance runs on every worker-loop tick while online,
    // with no minimum router count or uptime condition.
    let removed_ls = netdb.prune_leasesets().await;
    tracing::debug!(
        step = "leasesets",
        ms = t0.elapsed().as_millis() as u64,
        removed_ls,
        "netdb GC step"
    );
    // Age expiry follows the reference shape: an entry past its timestamp plus
    // `expirationTimeout` is first marked unreachable, and only the rescue-gated
    // pass at the end of the expiry sweep erases it. `gc_unreachable_routers`
    // applies the same gates, with one addition: an entry past the working threshold
    // is kept until `spawn_netdb_refresh` has asked for a fresh copy and failed to
    // get one.
    let timeout_secs =
        netdb_expiration_timeout_secs(total, uptime_secs, is_floodfill).unwrap_or(0);
    // The reference reachability and age rules of the expiry sweep.
    let t1 = std::time::Instant::now();
    let removed_reach = gc_unreachable_routers(ctx, netdb, timeout_secs, is_floodfill).await;
    tracing::debug!(
        step = "reachability",
        ms = t1.elapsed().as_millis() as u64,
        removed_reach,
        "netdb GC step"
    );
    // The floodfill store mirrors the NetDB, as the reference floodfill table
    // references the router-info table: an entry leaves when its NetDB copy is gone,
    // never on age alone.
    let removed_ff = floodfill_db.prune_missing_from_netdb().await;
    if removed_ls > 0 || removed_ff > 0 || removed_reach > 0 {
        tracing::info!(
            total,
            timeout_secs,
            removed_ls,
            removed_ff,
            removed_reach,
            "netdb GC pruned entries"
        );
    }
}

/// The reference reachability rules of the expiry sweep:
///
/// - an entry past the **working** threshold (1 h on a floodfill, the adaptive
///   formula otherwise, the same value the references use) is **deleted**, but
///   only once [`spawn_netdb_refresh`] has already asked for a fresh copy of that
///   exact timestamp and nothing came back, that is, only when the owner really
///   stopped publishing;
/// - an entry past `MAX_EXPIRATION_TIMEOUT_SECS` (27 h) is deleted
///   unconditionally, since that is the memory bound the references also keep;
/// - RouterInfos timestamped in the future, non-high-bandwidth peers below
///   `NETDB_MIN_ALLOWED_VERSION` (0.9.58) and peers the profile marks unreachable
///   are **marked unreachable**: the entry stays in the in-memory table and keeps
///   answering next-hop lookups, exactly as the reference behaviour does;
/// - entries past half their expiration in a large NetDB are **kept and not
///   marked** (see the note at the rule: the flag also gates dialling);
/// - the peer is resurrected when it is connected or the NetDB or floodfill set
///   is starved (the reference resurrection gates).
///
/// All changes stop at the `NETDB_MIN_ROUTERS` (90) floor.
async fn gc_unreachable_routers(
    ctx: &RouterContext,
    netdb: &NetDb,
    expiration_timeout_secs: u64,
    is_floodfill: bool,
) -> usize {
    use netdb_consts::*;
    /// The reference `NETDB_EXPIRATION_TIMEOUT_THRESHOLD` (2 min).
    const FROM_FUTURE_MS: u64 = 2 * 60 * 1000;
    /// The reference `NETDB_MIN_ALLOWED_VERSION`.
    const MIN_ALLOWED_VERSION: (u64, u64, u64) = (0, 9, 58);
    let total = netdb.count().await;
    if total <= MIN_ROUTERS {
        return 0;
    }
    let now = i2p_i2np::msg::now_ms();
    let active = ctx.active_peer_set().await;
    let low_floodfills = netdb.floodfill_count().await < MIN_FLOODFILLS;
    // The half-expiry valve is scoped by the daily routing key on a floodfill: only
    // routers whose routing key differs from ours in the top 7 bits of the first
    // byte are candidates. With a salted key that is about 0.8 % of the table, so a
    // floodfill does not evict nearly every low-bandwidth router twice an hour.
    let own_routing_key = i2p_netdb::floodfill::daily_routing_key(ctx.identity().ident_hash());
    let mut removed = 0usize;
    let mut deleted_floodfills = 0usize;
    let mut marked = 0usize;
    let mut aged = 0usize;
    let mut stale = 0usize;
    // A compact snapshot instead of one `RouterInfo` clone per entry and one
    // profile lookup per entry.
    let unreachable = ctx.profiles().unreachable_snapshot().await;
    let mut present: std::collections::HashSet<[u8; 32]> = std::collections::HashSet::new();
    for summary in netdb.summaries().await {
        present.insert(summary.hash);
        // Deletion stops once the NetDB drops below the floor.
        if total.saturating_sub(removed) <= MIN_ROUTERS {
            break;
        }
        let key = summary.hash;
        // Profiles, sessions and NetDB entries share the RouterHash key.
        let pk = key;
        // Connected peers are resurrected, since a live connection refutes the
        // unreachable mark.
        if active.contains(&pk) {
            ctx.profiles().set_unreachable(&pk, false).await;
            continue;
        }
        // When floodfills grow scarce, floodfill entries are brought back to life.
        if summary.is_floodfill && low_floodfills {
            ctx.profiles().set_unreachable(&pk, false).await;
            continue;
        }
        let from_future = now + FROM_FUTURE_MS < summary.timestamp;
        let old_version = !summary.is_high_bandwidth
            && summary
                .version
                .map(|v| v < MIN_ALLOWED_VERSION)
                .unwrap_or(false);
        let half_expired_low_bw = total > NUM_ROUTERS_THRESHOLD
            && !summary.is_high_bandwidth
            && !summary.is_floodfill
            && expiration_timeout_secs > 0
            && summary.timestamp + (expiration_timeout_secs / 2) * 1000 < now
            && (!is_floodfill
                || (i2p_netdb::floodfill::daily_routing_key(&key)[0] ^ own_routing_key[0]) >= 0x02);
        // The working threshold (reference parity). The references use the *adaptive*
        // value, 1 h on a floodfill and `1.5h + 25.5h*90/total` otherwise, as the point
        // where a RouterInfo stops being usable, and both keep the 27 h figure only as
        // the ceiling of that formula. We used to treat 27 h itself as the gate, so a
        // cohort that crossed it was deleted in one sweep (37 500 down to 5 718 on
        // 2026-11-29) and 25 % of the table sat past the working threshold. Treating the
        // short value as a bare deletion gate is what produced 2 250 per hour
        // `next hop unknown` errors in live94 and 40 298 over the 65 h of live65: peers
        // keep building through routers whose RouterInfo we had just evicted, so the
        // deletion has to be earned, not scheduled.
        //
        // Deleting at the working threshold is only safe because the references
        // *refresh*: one walks the whole table re-fetching anything older than 2 h, and
        // the other gets the same effect from publishes and lookups.
        // `spawn_netdb_refresh` now supplies that half, and this branch waits for it: an
        // entry is deleted only once re-fetching *that exact copy* has failed twice
        // (`NETDB_REFRESH_REQUIRED_TRIES`) with no newer one arriving. Entries that
        // still have owners come back with a newer timestamp and are kept, which is what
        // keeps the table from collapsing.
        let expired = expiration_timeout_secs > 0
            && now > summary.timestamp.saturating_add(expiration_timeout_secs * 1000);
        let refresh_exhausted = expired && refresh_gave_up(&key, summary.timestamp, now);
        let hard_expired = now
            > summary
                .timestamp
                .saturating_add(MAX_EXPIRATION_TIMEOUT_SECS * 1000);
        // The 27 h maximum stays as the unconditional memory bound: no reference keeps a
        // RouterInfo forever, and by then the entry has outlived anything a refresh
        // could rescue.
        if hard_expired || refresh_exhausted {
            if netdb.remove_no_decode(&key).await {
                removed += 1;
                if summary.is_floodfill {
                    deleted_floodfills += 1;
                }
            }
            continue;
        }
        if expired {
            // Past the working threshold but not yet given a fair chance to refresh: the
            // entry is kept, counted, and left to `spawn_netdb_refresh`.
            stale += 1;
        }
        if from_future || old_version || unreachable.contains(&pk) {
            ctx.profiles().set_unreachable(&pk, true).await;
            marked += 1;
        }
        if half_expired_low_bw {
            // The reference marks these too, but our profile flag also gates *dialling*
            // (`profiles.is_unreachable` in the connect scanner and in dial-on-demand), and
            // this rule matches about 99 % of the non-high-bandwidth table, so marking would
            // quietly stop us from dialling most of the network. The entry is kept (that is
            // the transit fix: it must stay resolvable as a next hop), and staleness is
            // handled by the failure path, which marks a peer after two failed connects. The
            // count exists only for the log line.
            aged += 1;
        }
    }
    prune_netdb_refresh_attempts(&present);
    if marked > 0 || aged > 0 || stale > 0 || removed > 0 {
        tracing::info!(
            marked,
            aged,
            stale,
            removed,
            deleted_floodfills,
            "netdb: aged RIs marked; threshold-stale RIs kept until refreshed; expired-after-refresh and 27 h RIs deleted"
        );
    }
    removed
}

/// Floodfill maintenance does two things:
/// - refreshes the known-floodfill peer set from the NetDB (caps 'f');
/// - publishes our own RouterInfo to the closest floodfills, immediately at
///   startup and then on the replication interval.
///
fn spawn_floodfill_maint(
    tasks: &mut JoinSet<Result<()>>,
    floodfill_db: &FloodfillDb,
    netdb: &NetDb,
    ctx: &RouterContext,
    own_hash: &[u8; 32],
) {
    let floodfill_clone = floodfill_db.clone();
    let netdb_clone = netdb.clone();
    let ctx_clone = ctx.clone();
    let own_hash = *own_hash;
    tasks.spawn(async move {
        let interval_secs = floodfill_clone
            .config()
            .await
            .replication_interval_secs
            .max(60);
        let mut first = true;
        // The reference republishes our RouterInfo roughly every 39 min so that
        // receiving floodfills keep a fresh copy, since their GC expires it after about
        // 1 h.
        const REPUBLISH_INTERVAL: std::time::Duration = std::time::Duration::from_secs(39 * 60);
        /// The reference initial publish interval of 10 s: while the RouterInfo has not
        /// yet been published with a usable address, the attempt is retried this often.
        const INITIAL_PUBLISH_RETRY: std::time::Duration = std::time::Duration::from_secs(10);
        let mut last_publish: Option<std::time::Instant> = None;
        // Time until the next periodic republish: 39 min plus 0 to 105 s of jitter.
        let mut next_republish_after = REPUBLISH_INTERVAL;
        // Whether the last published RouterInfo carried the real external address; if
        // not, we republish as soon as it becomes known.
        let mut published_with_ip = false;
        // One reply token for the whole publisher, not one per cycle: when a floodfill
        // has to be dialed, the store is queued and delivered seconds later, so its
        // `DeliveryStatus` lands after the cycle that sent it has ended. A fresh token
        // per cycle threw those acks away and the router never reached `confirmed`;
        // live75 spun 15 stores every 25 s forever
        // (`attempts=15 confirmed=false excluded=15`).
        let token = rand::random::<u32>() | 1;
        // While bootstrapping, the tick runs every `INITIAL_PUBLISH_RETRY` so that a
        // failed first attempt is retried quickly; the periodic republish stays gated by
        // `next_republish_after`.
        let mut ticker = tokio::time::interval(
            INITIAL_PUBLISH_RETRY.min(std::time::Duration::from_secs(interval_secs)),
        );
        // Material RouterInfo changes (introducers, proven endpoint) wake the publisher
        // immediately, as the reference behaviour republishes as soon as the RouterInfo
        // changes.
        let notify = ctx_clone.ri_publish_notify();
        // The first tick fires immediately.
        loop {
            let forced = tokio::select! {
                _ = ticker.tick() => false,
                _ = notify.notified() => true,
            };
            // The floodfill peer set is refreshed from the NetDB. A hash index is
            // enough (the old form cloned every floodfill RouterInfo on each pass),
            // and the set is replaced rather than extended so that entries which
            // left the NetDB do not accumulate.
            let floodfills: Vec<[u8; 32]> = netdb_clone
                .floodfill_hashes()
                .await
                .into_iter()
                .filter(|h| h != &own_hash)
                .collect();
            let count = floodfills.len();
            floodfill_clone.set_floodfill_peers(floodfills).await;
            let is_ff = floodfill_clone.is_floodfill().await;
            if is_ff {
                // The reference statistics update: floodfills publish the NetDB sizes, so they
                // are refreshed here and the cached RouterInfo is invalidated so that the next
                // build and publish carries fresh `routers` and `leasesets` properties.
                ctx_clone
                    .set_netdb_counts(
                        netdb_clone.count().await,
                        netdb_clone.leaseset_count().await,
                    )
                    .await;
            }
            tracing::debug!(
                known_floodfills = count,
                is_floodfill = is_ff,
                "floodfill maintenance pass"
            );
            // Before the first publish, external-IP detection is given a moment (public
            // resolvers answer within seconds): publishing the wildcard bind address would
            // make us undialable, since an unpublished address is never selected as a tunnel
            // hop.
            if first {
                for _ in 0..25 {
                    if ctx_clone.external_ip().await.is_some() {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                }
            }
            let has_ip = ctx_clone.external_ip().await.is_some();
            // Notify-driven republishing is throttled: the introducer list churns with
            // session and tag rotation, and flooding the full RouterInfo every minute is
            // noise. The periodic tick still covers eventual consistency.
            let debounce_elapsed = last_publish
                .map(|t| t.elapsed() >= crate::context::PROBED_UPLINK_REPUBLISH_INTERVAL)
                .unwrap_or(true);
            let forced = forced && debounce_elapsed;
            // A RouterInfo change that landed inside the window left
            // `ri_publish_pending` raised, and it must go out on the first tick
            // after the window rather than roughly 39 min later on the periodic
            // republish.
            let owed_republish = ctx_clone.ri_republish_pending() && debounce_elapsed;
            // Floodfills are deliberately **not** special-cased here. They used to republish
            // on every tick (an `|| is_ff` term), which at the 10 s bootstrap tick meant
            // about 8 600 signed DatabaseStores a day for the router's own RouterInfo. The
            // reference republishes on the same roughly 39 min schedule for every router and
            // only wakes early when the RouterInfo actually changed (`ri_publish_notify`).
            let publish_due = forced
                || owed_republish
                || first
                || (has_ip && !published_with_ip)
                || last_publish
                    .map(|t| t.elapsed() >= next_republish_after)
                    .unwrap_or(true);
            if !publish_due {
                continue;
            }
            // The owed republish starts now: the marker is consumed so that a change landing
            // during this cycle raises it again for the next one.
            ctx_clone.take_ri_republish_pending();
            // Our RouterInfo is published thus: one closest floodfill at a time carries a
            // random reply token, re-sent every `ROUTER_INFO_CONFIRMATION_TIMEOUT`
            // (1600 ms) until a DeliveryStatus confirms, excluding failed floodfills up to
            // `ROUTER_INFO_MAX_PUBLISH_EXCLUDED_FLOODFILLS` = 15. The RouterInfo is rebuilt
            // with a fresh timestamp and signature on every attempt; a stale timestamp makes
            // receiving floodfills drop the store.
            const CONFIRMATION_TIMEOUT: std::time::Duration =
                std::time::Duration::from_millis(1600);
            const MAX_EXCLUDED: usize = 15;
            // Our bound on one publish cycle (the reference retries indefinitely; we stop
            // after the exclusion budget or this deadline so that the maintenance loop keeps
            // running).
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
            let mut excluded: std::collections::HashSet<[u8; 32]> =
                std::collections::HashSet::new();
            let mut confirmed = false;
            let mut attempts = 0usize;
            let mut queued = false;
            while !confirmed
                && excluded.len() < MAX_EXCLUDED
                && std::time::Instant::now() < deadline
            {
                let targets = netdb_clone
                    .closest_floodfills(&own_hash, MAX_EXCLUDED + 3)
                    .await;
                let Some(target) = targets.iter().find(|t| {
                    let h = t.identity.ident_hash();
                    h != &own_hash && !excluded.contains(h)
                }) else {
                    break;
                };
                let target_hash = *target.identity.ident_hash();
                let ri_bytes = ctx_clone.local_routerinfo_bytes().await;
                let store = I2npMessage {
                    msg_type: I2npMessageType::DatabaseStore,
                    payload: DatabaseStore {
                        key: own_hash,
                        store_type: i2p_i2np::msg::STORE_TYPE_ROUTER_INFO,
                        value: ri_bytes,
                        reply_token: token,
                        reply_ident: own_hash,
                        ..Default::default()
                    }
                    .encode(),
                };
                attempts += 1;
                // A direct send only. With no session the store cannot be delivered and no
                // `DeliveryStatus` can arrive within the confirmation timeout, so waiting
                // 1600 ms per target just burned the whole cycle (live75: 15 x 1.6 s is about
                // 24 s, all unconfirmed). The reference transport dials instead: one copy is
                // queued for the dialed session and the next tick publishes over it.
                if ctx_clone
                    .send_i2np(&target_hash, I2npOutbound::Auto(store.clone()))
                    .await
                    .is_err()
                {
                    excluded.insert(target_hash);
                    if !queued && !ctx_clone.has_pending_sends(&target_hash) {
                        // The store is queued and the peer is dialed, with the queue flushed by
                        // `register_session`; peers that already have a copy waiting are skipped so
                        // that the retry sweep moves on to the next floodfill.
                        if ctx_clone.queue_i2np(target_hash, I2npOutbound::Auto(store)) {
                            if !ctx_clone.flush_pending_if_session_ready(&target_hash).await {
                                ctx_clone.request_connect_class(
                                    &target_hash,
                                    crate::context::DialClass::Local,
                                );
                            }
                            queued = true;
                        }
                    }
                    continue;
                }
                // The code then waits for the DeliveryStatus confirmation, for at most one
                // confirmation timeout.
                let wait_until = std::time::Instant::now() + CONFIRMATION_TIMEOUT;
                while std::time::Instant::now() < wait_until {
                    if ctx_clone.take_publish_ack(token) {
                        confirmed = true;
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
                if !confirmed {
                    tracing::debug!(
                        floodfill = ?target_hash,
                        "RouterInfo publish not confirmed; excluding floodfill"
                    );
                    excluded.insert(target_hash);
                }
            }
            tracing::info!(
                attempts,
                confirmed,
                excluded = excluded.len(),
                queued,
                token,
                "published our RouterInfo to floodfills"
            );
            // The NetDB self entry is kept in sync with what was just published (external
            // addresses, SSU2 introducers and proven endpoint), since the NetDB is
            // otherwise seeded only once at startup and would go stale.
            if let Some(self_ri) = RouterInfo::deserialize(&ctx_clone.local_routerinfo_bytes().await)
                .ok()
                .and_then(RouterInfo::verify_seal)
            {
                netdb_clone.insert(self_ri).await;
            }
            first = false;
            // Only a confirmed publish counts as "published with IP"; an unconfirmed cycle
            // is retried on the next 10 s tick.
            published_with_ip = has_ip && confirmed;
            last_publish = Some(std::time::Instant::now());
            next_republish_after = REPUBLISH_INTERVAL
                + std::time::Duration::from_secs(u64::from(rand::rng().next_u32() % 105));
        }
    });
}

/// NetDB exploratory lookups: periodically send `DatabaseLookup`s for random keys
/// to the closest floodfills. Their `DatabaseSearchReply`s are handled in the
/// hooks, which request the discovered router hashes; this grows the NetDB and
/// keeps our knowledge fresh. The cadence and batch size match the published
/// reference figures: below 2500 known routers the interval is
/// `(55 + rand%55)/2` s (note that the modulo uses the *interval* constant, not
/// the variance one, giving 27 to 54 s), and above it `55 + rand%170` s (55 to
/// 224 s); the batch is `clamp(800/num_routers, 1, 9)` lookups.
///
/// As in the reference, lookups are sent **directly** to the closest floodfills,
/// with dial-on-demand when no session exists; the note inside explains why the
/// tunnel route was removed.
fn spawn_netdb_explore(tasks: &mut JoinSet<Result<()>>, ctx: &RouterContext, netdb: &NetDb) {
    let ctx_clone = ctx.clone();
    let netdb_clone = netdb.clone();
    tasks.spawn(async move {
        loop {
            // Reference timing: faster while the NetDB is small. Below 2500 known routers
            // the interval is `(55 + rng % 55)/2` seconds (27 to 54 s, because the modulo
            // uses the interval constant itself), and above it `55 + rng % 170` seconds
            // (55 to 224 s).
            let count = netdb_clone.count().await.max(1);
            let interval_secs = if count < 2500 {
                (55 + rand::rng().next_u32() % 55) / 2
            } else {
                55 + rand::rng().next_u32() % 170
            };
            tokio::time::sleep(std::time::Duration::from_secs(interval_secs as u64)).await;

            let count = netdb_clone.count().await.max(1);
            // The reference bootstrap batch (`800 / routers`), with a small floor: at a few
            // hundred known routers one lookup per round grew the NetDB too slowly
            // (observed about 95 RI/h with a shrinking database).
            let mut num = 800 / count;
            if count < 800 {
                num = num.max(2);
            }
            let num = num.clamp(1, 9);
            // `send_i2np` can only use live sessions, so direct sends go to the floodfills
            // we are connected to and the tunnel path covers the rest; the reference
            // exploratory lookup falls back to the direct transport unless a floodfill we
            // already talk to is picked.
            let active = ctx_clone.active_peer_set().await;
            // Exploratory lookups go **direct**, with dial-on-demand for a floodfill we have
            // no session with (the reference transport dials, while our raw `send_i2np` does
            // not, which is why the previous version fell back to tunnels). Measured
            // 2026-11-13 on live78 and live79: every lookup routed through the exploratory
            // tunnel went unanswered, and 15 lookups in live79's first three rounds produced
            // `DatabaseSearchReply processed = 0`, while lookups sent straight to a peer did
            // get replies. A tunnel-routed lookup therefore costs a dial-free send yet never
            // grows the NetDB (124 to 135 routers in 12 min). The reply path itself is
            // unproven rather than fixed.
            let mut sent = 0usize;
            let mut queued = 0usize;
            let mut attempts = 0usize;
            let mut excluded: Vec<[u8; 32]> = Vec::new();
            for _ in 0..num {
                let mut key = [0u8; 32];
                rand::rng().fill_bytes(&mut key);
                // The exploratory lookup is registered as an outstanding request: its reply,
                // whether store or search reply, is matched against the record, while
                // unsolicited replies are ignored.
                ctx_clone.begin_router_request(key);
                let mut candidates: Vec<[u8; 32]> = netdb_clone
                    .closest_floodfill_hashes(&key, 8)
                    .await;
                if candidates.is_empty() {
                    // Fallback to connected peers: sessions are keyed by RouterHash, so their keys
                    // are exactly these hashes.
                    candidates = active.iter().copied().collect();
                }
                candidates.sort();
                candidates.dedup();
                // A random pick keeps the load spread across floodfills.
                if candidates.is_empty() {
                    break;
                }
                let idx = (rand::rng().next_u32() as usize) % candidates.len();
                let peer = candidates[idx];
                attempts += 1;
                let lookup = I2npMessage {
                    msg_type: I2npMessageType::DatabaseLookup,
                    payload: DatabaseLookup {
                        key,
                        // `from` is our own hash: the floodfill answers directly, so no reply tunnel is
                        // requested.
                        reply_ident: *ctx_clone.identity().ident_hash(),
                        // Exploratory lookup (`DATABASE_LOOKUP_TYPE_EXPLORATORY_LOOKUP = 0x0C`):
                        // floodfills answer with non-floodfill routers close to the random key.
                        flags: 0x0C,
                        reply_tunnel_id: 0,
                        // RouterHashes already asked in this round, kept as the excluded peers.
                        excluded_peers: excluded.clone(),
                        // RouterInfo lookups keep a direct reply: the answer names
                        // no destination, so there is nothing to hide from the
                        // floodfill (scopes the private path to lease sets).
                        reply: None,
                    }
                    .encode(),
                };
                excluded.push(peer);
                // The floodfill is told about us first, as the reference attaches a store to
                // every exploratory send, because an unknown sender's lookup is easy to drop.
                let store = I2npMessage {
                    msg_type: I2npMessageType::DatabaseStore,
                    payload: DatabaseStore {
                        key: *ctx_clone.identity().ident_hash(),
                        store_type: i2p_i2np::msg::STORE_TYPE_ROUTER_INFO,
                        value: ctx_clone.local_routerinfo_bytes().await,
                        ..Default::default()
                    }
                    .encode(),
                };
                // The lookup goes first: the store below is only worth sending once a session
                // exists, and sending it first aborted the attempt for every floodfill we were
                // not connected to. The queued-lookup path was never reached and the NetDB
                // stayed flat at 211 routers for two minutes (live80).
                match ctx_clone
                    .send_i2np(&peer, I2npOutbound::Auto(lookup.clone()))
                    .await
                {
                    Ok(()) => {
                        sent += 1;
                        // The floodfill is told about us as well, following the reference practice of
                        // attaching a store to every exploratory send.
                        if ctx_clone
                            .send_i2np(&peer, I2npOutbound::Auto(store))
                            .await
                            .is_ok()
                        {
                            sent += 1;
                        }
                    }
                    // No session: the lookup is queued and the establisher is asked to dial, since
                    // the reference transport dials on demand and the queue is flushed by
                    // `register_session`.
                    Err(_) => {
                        if !ctx_clone.has_pending_sends(&peer)
                            && ctx_clone.queue_i2np(peer, I2npOutbound::Auto(lookup))
                        {
                            if !ctx_clone.flush_pending_if_session_ready(&peer).await {
                                ctx_clone
                                    .request_connect_class(&peer, crate::context::DialClass::Local);
                            }
                            queued += 1;
                        }
                        tracing::debug!(peer = ?peer, "netdb explore: no session, dialing floodfill");
                    }
                }
            }
            // Floodfill index size: the lookups above can only snowball when the index
            // survives the restart, since a NetDB with entries but no floodfills falls back
            // to arbitrary peers, which answer exploratory lookups with three hashes or drop
            // them.
            let floodfills = netdb_clone.floodfill_count().await;
            tracing::info!(
                sent,
                attempts,
                queued,
                known = count,
                floodfills,
                active = active.len(),
                next_secs = interval_secs,
                "netdb: exploratory lookups round"
            );
        }
    });
}

/// Periodically reports floodfill service counters (lookups served, stores
/// reflooded), logging only when something changed since the previous report. It
/// also keeps the lease sets of recently used destinations warm.
///
/// The send-path refresh only fires inside the 90 s expiry margin, so it never runs
/// while the user is idle; a destination visited, left alone for a few minutes and
/// visited again is cold on the second visit, and the first request pays for a full
/// lookup ('s client-path note). This pass asks for a newer copy every
/// `LEASESET_HOT_REFRESH_SECS` while the current one still has minutes of life, so
/// the answer has time to arrive before anything needs it.
fn spawn_hot_leaseset_refresh(
    tasks: &mut JoinSet<Result<()>>,
    ctx: &RouterContext,
    tunnels: &TunnelManager,
    netdb: &NetDb,
    registry: &dest::DestinationRegistry,
    pools: &TunnelPoolManager,
) {
    let ctx = ctx.clone();
    let tunnels = tunnels.clone();
    let netdb = netdb.clone();
    let registry = registry.clone();
    let pools = pools.clone();
    tasks.spawn(async move {
        let mut iv = tokio::time::interval(std::time::Duration::from_secs(60));
        iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        iv.tick().await; // The immediate first tick is consumed here.
        loop {
            iv.tick().await;
            for (hash, hosted) in registry.entries() {
                if pools.is_pool_in_standby(&hash).await {
                    // An idle client pool in standby must not keep firing proactive floodfill
                    // lookups for past destinations; it only prunes expired remote LeaseSets so that
                    // `remote_clients` drops cleanly to 0 while idle.
                    let now = dest::now_secs();
                    hosted.ctx.lock().await.prune_remote_leasesets(now);
                    continue;
                }
                dest::refresh_hot_remotes(&ctx, &tunnels, &netdb, &hosted.ctx, &hash).await;
            }
        }
    });
}

/// Restores the per-destination connect-backoff windows saved by
/// [`save_throttle_state`]. A restart used to forget a `429 Retry-After: 86400`
/// ban and immediately knock on the same door again.
async fn load_throttle_state(path: &std::path::Path, registry: &dest::DestinationRegistry) {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return;
    };
    let Ok(rows) = serde_json::from_str::<Vec<(String, u64, u32)>>(&raw) else {
        tracing::debug!(path = %path.display(), "destination: unreadable throttle state, ignoring");
        return;
    };
    for (_, entry) in registry.entries() {
        let mut dcx = entry.ctx.lock().await;
        dcx.restore_throttle_snapshot(&rows);
    }
    tracing::info!(rows = rows.len(), "destination: connect-backoff windows restored");
}

/// Persists the per-destination connect-backoff windows (see
/// `DestinationContext::throttle_snapshot`).
async fn save_throttle_state(path: &std::path::Path, registry: &dest::DestinationRegistry) {
    let mut rows: Vec<(String, u64, u32)> = Vec::new();
    for (_, entry) in registry.entries() {
        let dcx = entry.ctx.lock().await;
        for row in dcx.throttle_snapshot() {
            if !rows.iter().any(|(k, _, _)| k == &row.0) {
                rows.push(row);
            }
        }
    }
    if rows.is_empty() {
        return;
    }
    match serde_json::to_string(&rows) {
        Ok(json) => {
            if let Err(e) = std::fs::write(path, json) {
                tracing::debug!(error = %e, "destination: throttle state write failed");
            }
        }
        Err(e) => tracing::debug!(error = %e, "destination: throttle state encode failed"),
    }
}

/// The `tracing` target of the periodic reports emitted from this crate root
/// (`lib.rs`). The reporters check `tracing::enabled!` against this exact target
/// before doing any work.
const ROUTER_LOG_TARGET: &str = "i2p_router";

/// Reads the floodfill counters compared by the five-minute report.
///
/// A tuple would stop at `PartialEq`'s 12-element limit; the array also keeps
/// the change test and the logged fields in one place.
fn floodfill_report_values(stats: &FloodfillStats) -> [u64; 17] {
    use std::sync::atomic::Ordering;
    [
        stats.lookups_received.load(Ordering::Relaxed),
        stats.lookups_answered_ri.load(Ordering::Relaxed),
        stats.lookups_answered_ls.load(Ordering::Relaxed),
        stats.lookups_dsr_sent.load(Ordering::Relaxed),
        stats.ri_stored.load(Ordering::Relaxed),
        stats.stores_reflooded.load(Ordering::Relaxed),
        stats.lookups_replies_sent.load(Ordering::Relaxed),
        stats.ls_store_arrived.load(Ordering::Relaxed),
        stats.ls_store_stored.load(Ordering::Relaxed),
        stats.ls_store_drop_tunnel.load(Ordering::Relaxed),
        stats.ls_store_drop_unrequested.load(Ordering::Relaxed),
        stats.ls_store_drop_bad_type.load(Ordering::Relaxed),
        stats.ls_store_drop_rejected.load(Ordering::Relaxed),
        stats.ls_store_valid.load(Ordering::Relaxed),
        stats.ls_store_inserted.load(Ordering::Relaxed),
        stats.ls_store_replaced.load(Ordering::Relaxed),
        stats.ls_store_unchanged.load(Ordering::Relaxed),
    ]
}

/// One five-minute floodfill report tick.
///
/// The INFO gate runs on every tick because the log filter is reloadable at
/// runtime. The interval baseline advances even when the report is filtered, so
/// re-enabling INFO never labels a multi-minute accumulation as "5 min".
fn floodfill_report_tick(stats: &FloodfillStats, last: &mut [u64; 17]) {
    use std::sync::atomic::Ordering;
    let now = floodfill_report_values(stats);
    if now == *last {
        return;
    }
    if tracing::enabled!(target: ROUTER_LOG_TARGET, tracing::Level::INFO) {
        let d = [
            now[0].saturating_sub(last[0]),
            now[1].saturating_sub(last[1]),
            now[2].saturating_sub(last[2]),
            now[3].saturating_sub(last[3]),
            now[4].saturating_sub(last[4]),
            now[5].saturating_sub(last[5]),
            now[6].saturating_sub(last[6]),
        ];
        tracing::info!(
            target: ROUTER_LOG_TARGET,
            lookups = now[0],
            answered_ri = now[1],
            answered_ls = now[2],
            dsr_sent = now[3],
            ri_stored = now[4],
            reflooded = now[5],
            replies_sent = now[6],
            d_lookups = d[0],
            d_answered = d[1] + d[2],
            d_dsr = d[3],
            d_stored = d[4],
            d_reflooded = d[5],
            d_replies = d[6],
            "floodfill stats (5 min)"
        );
        // Lease-set answer accounting: `arrived` counts the stores that reached the
        // handler, and the rest names the gate that dropped them. `arrived == 0`
        // over a run with lookups sent means the floodfills never answered;
        // anything else points at a specific gate.
        tracing::info!(
            target: ROUTER_LOG_TARGET,
            ls_arrived = now[7],
            ls_stored = now[8],
            drop_tunnel = now[9],
            drop_unrequested = now[10],
            drop_bad_type = now[11],
            drop_rejected = now[12],
            ls_valid = now[13],
            ls_inserted = now[14],
            ls_replaced = now[15],
            ls_unchanged = now[16],
            drop_encrypted_reply = stats.lookups_drop_encrypted_reply.load(Ordering::Relaxed),
            "lease-set store stats"
        );
    }
    *last = now;
}

fn spawn_floodfill_stats(tasks: &mut JoinSet<Result<()>>, stats: &std::sync::Arc<FloodfillStats>) {
    let stats = stats.clone();
    tasks.spawn(async move {
        // `ls_store_*` is part of the change test: a router that stores lease sets
        // without receiving lookups must still report the store, otherwise the
        // stats line never appears.
        let mut last = [0u64; 17];
        let mut iv = tokio::time::interval(std::time::Duration::from_secs(300));
        iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        iv.tick().await; // The immediate first tick is consumed here.
        loop {
            iv.tick().await;
            floodfill_report_tick(&stats, &mut last);
        }
    });
}

/// Periodic profile reorganization, in the manner of the reference organizer
/// thread: recompute the tier thresholds the hop selection consults.
fn spawn_profile_organizer(tasks: &mut JoinSet<Result<()>>, ctx: &RouterContext) {
    let ctx = ctx.clone();
    tasks.spawn(async move {
        let mut iv = tokio::time::interval(std::time::Duration::from_secs(60));
        iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        iv.tick().await; // The immediate first tick is consumed here.
        loop {
            iv.tick().await;
            let t = ctx.profiles().organize().await;
            // The reference profile persistence also drops in-memory profiles that have been
            // idle for the persist interval (22 min).
            let pruned = ctx.profiles().prune_idle().await;
            let peers = ctx.profiles().len().await;
            tracing::debug!(
                peers,
                pruned,
                speed = t.speed,
                capacity = t.capacity,
                integration = t.integration,
                "profiles reorganized"
            );
        }
    });
}

/// The counters on which the previous five-minute bandwidth report was based.
#[derive(Default)]
struct BandwidthReportBaseline {
    outbound: u64,
    inbound: u64,
    out_calls: u64,
    in_calls: u64,
    wire: i2p_metrics::WireSnapshot,
}

/// A single tick of the five-minute bandwidth report.
///
/// The INFO gate runs on every tick because the log filter is reloadable at
/// runtime. The baseline advances even while suppressed, so the first report after
/// INFO returns covers only its own interval.
fn bandwidth_report_tick(ctx: &RouterContext, last: &mut BandwidthReportBaseline) {
    let bw = ctx.bandwidth();
    let out = bw.outbound().total_bytes();
    let inn = bw.inbound().total_bytes();
    let out_calls = bw.outbound().calls();
    let in_calls = bw.inbound().calls();
    let wire = bw.wire_totals();
    let wire_in = wire.total_in_bytes();
    let wire_out = wire.total_out_bytes();
    if out != last.outbound
        || inn != last.inbound
        || out_calls != last.out_calls
        || wire_in != last.wire.total_in_bytes()
        || wire_out != last.wire.total_out_bytes()
    {
        if tracing::enabled!(target: ROUTER_LOG_TARGET, tracing::Level::INFO) {
            let (lim_in, lim_out) = bw.limits_kbps();
            tracing::info!(
                target: ROUTER_LOG_TARGET,
                limit_in_kbps = lim_in,
                limit_out_kbps = lim_out,
                out_total_mb = out / (1024 * 1024),
                in_total_mb = inn / (1024 * 1024),
                out_5min_kb = out.saturating_sub(last.outbound) / 1024,
                in_5min_kb = inn.saturating_sub(last.inbound) / 1024,
                out_5min_calls = out_calls.saturating_sub(last.out_calls),
                in_5min_calls = in_calls.saturating_sub(last.in_calls),
                out_max_msg_bytes = bw.outbound().max_seen_bytes(),
                wire_out_total_mb = wire_out / (1024 * 1024),
                wire_in_total_mb = wire_in / (1024 * 1024),
                wire_out_5min_kb =
                    wire_out.saturating_sub(last.wire.total_out_bytes()) / 1024,
                wire_in_5min_kb = wire_in.saturating_sub(last.wire.total_in_bytes()) / 1024,
                wire_ssu2_in_5min_kb =
                    wire.ssu2_in_bytes.saturating_sub(last.wire.ssu2_in_bytes) / 1024,
                wire_ssu2_out_5min_kb = wire
                    .ssu2_out_bytes
                    .saturating_sub(last.wire.ssu2_out_bytes)
                    / 1024,
                wire_ntcp2_in_5min_kb = wire
                    .ntcp2_in_bytes
                    .saturating_sub(last.wire.ntcp2_in_bytes)
                    / 1024,
                wire_ntcp2_out_5min_kb = wire
                    .ntcp2_out_bytes
                    .saturating_sub(last.wire.ntcp2_out_bytes)
                    / 1024,
                "bandwidth stats (5 min)"
            );
        }
        last.outbound = out;
        last.inbound = inn;
        last.out_calls = out_calls;
        last.in_calls = in_calls;
        last.wire = wire;
    }
}

/// Periodic bandwidth report (totals and the last five minutes), logged only when
/// traffic actually flowed.
fn spawn_bandwidth_stats(tasks: &mut JoinSet<Result<()>>, ctx: &RouterContext) {
    let ctx = ctx.clone();
    tasks.spawn(async move {
        let mut last = BandwidthReportBaseline::default();
        let mut iv = tokio::time::interval(std::time::Duration::from_secs(300));
        iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        iv.tick().await; // The immediate first tick is consumed here.
        loop {
            iv.tick().await;
            bandwidth_report_tick(&ctx, &mut last);
        }
    });
}

/// Samples the bandwidth counters once per second into the limiter's speed rings.
///
/// The rings are what `GET /api/bandwidth` serves: the console draws live rates
/// without touching the limiter's hot path, which only bumps atomics.
fn spawn_bandwidth_speed_sampler(tasks: &mut JoinSet<Result<()>>, ctx: &RouterContext) {
    let ctx = ctx.clone();
    tasks.spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(1));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        interval.tick().await; // The first tick fires at once, so counting starts from a full second.
        loop {
            interval.tick().await;
            ctx.bandwidth().sample_speeds();
        }
    });
}

/// Builds the NTCP2 transport hooks.
#[allow(clippy::too_many_arguments)] // One parameter for each hooked subsystem.
fn build_hooks(
    ctx: &RouterContext,
    netdb: &NetDb,
    floodfill: &FloodfillDb,
    floodfill_stats: &std::sync::Arc<hooks::FloodfillStats>,
    tunnel_mgr: &TunnelManager,
    identity: &IdentityEx,
    keys: &RouterKeys,
    destinations: dest::DestinationRegistry,
    destination_app: Option<dest::AppInbox>,
) -> Hooks {
    #[cfg(feature = "spec-tunnels")]
    let local_hash_prefix16 = {
        // The local RouterHash prefix (identifiers are identity hashes, never the
        // encryption key).
        let mut prefix = [0u8; 16];
        prefix.copy_from_slice(&identity.ident_hash()[0..16]);
        prefix
    };

    Hooks {
        ctx: ctx.clone(),
        netdb: netdb.clone(),
        floodfill: floodfill.clone(),
        floodfill_stats: floodfill_stats.clone(),
        tunnels: tunnel_mgr.clone(),
        static_sk: keys.x25519_secret.clone(),
        destinations,
        destination_app,
        banned_ips: std::sync::Arc::new(hooks::IpBanList::new()),
        // The two inbound dispatch pools (data plane and control plane) are created
        // on the first message, inside the runtime.
        inbound_lanes: std::sync::Arc::new(std::sync::OnceLock::new()),
        #[cfg(feature = "spec-tunnels")]
        local_hash_prefix16,
    }
}

/// Incremental state for event-driven same-process public LS2 exchange.
///
/// Tracks the SHA-256 digest of each publishing destination's latest plain LS2
/// and which `(source, digest)` each recipient `(dest, generation)` has already
/// received. Steady-state sync cost is O(0) when nothing changed and O(D) when a
/// single public destination rotates its LS2.
///
/// **Security invariant:** non-publishing identities (those with
/// `publish_leaseset == false`, Proposal 166 and `i2cp.dontPublishLeaseSet`)
/// and encrypted-LS2 services (`els2_enabled == true`) are never distributed to
/// sibling destinations.
type DeliveredLs2Map =
    std::collections::HashMap<[u8; 32], (u64, std::collections::HashMap<[u8; 32], [u8; 32]>)>;

#[derive(Default)]
struct DestinationPeerSyncState {
    last_published: std::collections::HashMap<[u8; 32], ([u8; 32], Vec<u8>)>,
    /// Maps each recipient hash to its generation together with a table from source
    /// hash to delivered digest.
    delivered: DeliveredLs2Map,
}

impl DestinationPeerSyncState {
    async fn sync_once(
        &mut self,
        registry: &dest::DestinationRegistry,
        els2_enabled: bool,
        now: u64,
    ) -> usize {
        if els2_enabled {
            self.last_published.clear();
            self.delivered.clear();
            return 0;
        }
        let entries = registry.entries_with_generation();
        let live_hashes: std::collections::HashSet<[u8; 32]> =
            entries.iter().map(|(h, _, _)| *h).collect();
        self.last_published.retain(|h, _| live_hashes.contains(h));
        self.delivered.retain(|h, _| live_hashes.contains(h));

        // The delivery ledger is reset for any hash re-registered under a new
        // generation.
        for &(dst_hash, dst_gen, _) in &entries {
            if let Some((seen_gen, map)) = self.delivered.get_mut(&dst_hash) {
                if *seen_gen != dst_gen {
                    *seen_gen = dst_gen;
                    map.clear();
                }
            }
        }

        // The latest published plain LS2 is refreshed strictly for
        // `publish_leaseset == true`.
        let mut active_public: std::collections::HashSet<[u8; 32]> =
            std::collections::HashSet::new();
        for (src_hash, _, entry) in &entries {
            if !entry.publish_leaseset {
                self.last_published.remove(src_hash);
                continue;
            }
            let ls = { entry.ctx.lock().await.published_lease_set().map(|v| v.to_vec()) };
            let Some(bytes) = ls else {
                self.last_published.remove(src_hash);
                continue;
            };
            active_public.insert(*src_hash);
            let digest: [u8; 32] = {
                use sha2::{Digest, Sha256};
                Sha256::digest(&bytes).into()
            };
            let unchanged = self
                .last_published
                .get(src_hash)
                .map(|(d, _)| *d == digest)
                .unwrap_or(false);
            if !unchanged {
                self.last_published.insert(*src_hash, (digest, bytes));
            }
        }
        self.last_published.retain(|h, _| active_public.contains(h));

        // Only new `(src_hash, digest)` pairs are delivered to recipients that have not
        // seen them yet.
        let mut updates = 0usize;
        for (src_hash, (digest, bytes)) in &self.last_published {
            for (dst_hash, dst_gen, dst_entry) in &entries {
                if dst_hash == src_hash {
                    continue;
                }
                let already = self
                    .delivered
                    .get(dst_hash)
                    .and_then(|(g, m)| (*g == *dst_gen).then(|| m.get(src_hash)))
                    .flatten()
                    == Some(digest);
                if already {
                    continue;
                }
                let ok = {
                    let mut dcx = dst_entry.ctx.lock().await;
                    match dcx.update_remote_leaseset(bytes, now) {
                        Ok(_) => true,
                        Err(err) => {
                            tracing::debug!(error = %err, "destination: peer lease set sync failed");
                            false
                        }
                    }
                };
                if ok {
                    let entry = self
                        .delivered
                        .entry(*dst_hash)
                        .or_insert_with(|| (*dst_gen, std::collections::HashMap::new()));
                    entry.0 = *dst_gen;
                    entry.1.insert(*src_hash, *digest);
                    updates += 1;
                }
            }
        }
        updates
    }
}

/// Event-driven same-process lease set exchange between hosted destinations: it
/// wakes whenever a destination registers or unregisters or publishes a new
/// public plain LS2 (plus a low-frequency 60 s safety sweep), replacing the
/// previous 5 s O(D^2) full-mesh rescan.
fn spawn_destination_peer_sync(
    tasks: &mut JoinSet<Result<()>>,
    ctx: RouterContext,
    registry: dest::DestinationRegistry,
) {
    tasks.spawn(async move {
        let notify = registry.peer_sync_notify();
        let mut safety = tokio::time::interval(std::time::Duration::from_secs(60));
        safety.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut state = DestinationPeerSyncState::default();
        loop {
            tokio::select! {
                _ = notify.notified() => {}
                _ = safety.tick() => {}
            }
            let els2_enabled = ctx.config().els2_enabled;
            let now = dest::now_secs();
            state.sync_once(&registry, els2_enabled, now).await;
        }
    });
}

/// Destination session tick (1 s): handshake and session timers
/// (inactive-session restarts, unconfirmed Ack cleanup) and due New Session
/// Replies (the reference response timer) for every hosted destination, driven by
/// the registry.
///
fn spawn_destination_tick(
    tasks: &mut JoinSet<Result<()>>,
    ctx: &RouterContext,
    tunnels: &TunnelManager,
    registry: dest::DestinationRegistry,
    throttle_path: std::path::PathBuf,
) {
    let ctx = ctx.clone();
    let tunnels = tunnels.clone();
    tasks.spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(1));
        let throttle_path = throttle_path.clone();
        let mut since_save = 0u32;
        // A per-(pool, generation) lock-free Ratchet timer schedule lets idle
        // destinations skip `destination.lock().await` every second while mandatory
        // protocol timers (NSR replies, ACK retries, session and replay expiry)
        // still fire on time.
        let mut schedules: std::collections::HashMap<
            ([u8; 32], u64),
            std::sync::Arc<i2p_client::destination::TickSchedule>,
        > = std::collections::HashMap::new();
        loop {
            ticker.tick().await;
            let now = dest::now_secs();
            since_save += 1;
            if since_save >= 60 {
                since_save = 0;
                save_throttle_state(&throttle_path, &registry).await;
            }
            let entries = registry.entries_with_generation();
            let live_keys: std::collections::HashSet<([u8; 32], u64)> =
                entries.iter().map(|(p, g, _)| (*p, *g)).collect();
            schedules.retain(|k, _| live_keys.contains(k));
            for (pool, gen, entry) in entries {
                if let Some(sched) = schedules.get(&(pool, gen)) {
                    if !sched.is_due(now) {
                        continue;
                    }
                }
                let destination = &entry.ctx;
                let due = {
                    let mut dcx = destination.lock().await;
                    schedules
                        .entry((pool, gen))
                        .or_insert_with(|| dcx.tick_schedule());
                    dcx.tick_and_due_responses(now)
                };
                if !due.is_empty() {
                    if let Err(e) =
                        dest::send_plans_batch(&ctx, &tunnels, due, &pool, &pool, None).await
                    {
                        tracing::debug!(error = %e, "destination: due session reply batch send failed");
                    } else {
                        tracing::debug!("destination: session reply batch sent (response timer)");
                    }
                }
            }
        }
    });
}

/// Destination lease maintenance: refresh leases from the router's inbound tunnels
/// and publish the signed lease set to the closest floodfills when the rotation
/// policy says so. Every hosted destination is maintained, driven by the
/// registry, so that SAM sessions are published within one cycle of
/// `SESSION CREATE`.
fn spawn_destination_maint_all(
    tasks: &mut JoinSet<Result<()>>,
    ctx: &RouterContext,
    netdb: &NetDb,
    tunnels: &TunnelManager,
    registry: dest::DestinationRegistry,
) {
    let ctx = ctx.clone();
    let netdb = netdb.clone();
    let tunnels = tunnels.clone();
    tasks.spawn(async move {
        // The pass runs every 20 s so that non-publishing proxy destinations refresh
        // their attachable `current_ls2` promptly after inbound tunnel rotations (and
        // push it in-band over active Existing Sessions well before old leases expire);
        // NetDB publication itself stays gated by `LeaseManager::should_publish`.
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(20));
        loop {
            ticker.tick().await;
            for (pool, entry) in registry.entries() {
                match dest::update_and_publish_leases(
                    &ctx,
                    &netdb,
                    &tunnels,
                    &entry.ctx,
                    &pool,
                    entry.i2cp_out.as_ref(),
                    entry.publish_leaseset,
                )
                .await
                {
                    Ok(true) if entry.publish_leaseset && !ctx.config().els2_enabled => {
                        registry.notify_public_leaseset_updated();
                    }
                    Ok(_) => {}
                    Err(e) => {
                        tracing::warn!(error = %e, "destination: lease publication failed");
                    }
                }
            }
        }
    });
}

/// Live loopback self-test: periodically sends a DataMessage to our own
/// destination through real tunnels, which exercises the whole client stack
/// (lease set, NS, NSR, ES, garlic, tunnel delivery) end to end.
///
/// The message itself ends at the destination: nothing answers a raw `DataMessage`
/// (the former `echo: ...` answer has been removed), so what the test proves is the
/// delivery path to our own inbound endpoint.
fn spawn_destination_selftest(
    tasks: &mut JoinSet<Result<()>>,
    ctx: &RouterContext,
    netdb: &NetDb,
    tunnels: &TunnelManager,
    destination: dest::SharedDestination,
) {
    let ctx = ctx.clone();
    let netdb = netdb.clone();
    let tunnels = tunnels.clone();
    tasks.spawn(async move {
        // The tunnels and the first lease set publication are given time.
        tokio::time::sleep(std::time::Duration::from_secs(120)).await;
        loop {
            let own_hash = *destination.lock().await.ident_hash();
            let now = dest::now_secs();
            let ping = dest::data_message_block(
                &own_hash,
                &i2p_i2np::i2cp::wrap_i2cp_plain(b"self-test ping"),
                now,
            );
            match dest::send_blocks_to_destination(
                &ctx,
                &tunnels,
                &netdb,
                &destination,
                &own_hash,
                &[ping],
                &own_hash,
                &dest::LookupPolicy::Blocking,
            )
            .await
            {
                Ok(()) => {
                    tracing::info!("destination: self-test ping sent");
                    tokio::time::sleep(std::time::Duration::from_secs(300)).await;
                }
                Err(e) => {
                    tracing::debug!(error = %e, "destination: self-test ping skipped");
                    // The first attempt can race the first lease set publication, so it is retried
                    // soon instead of waiting a full cycle.
                    tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                }
            }
        }
    });
}

/// Whether a diagnostic background task was explicitly enabled.
///
/// The streaming demo and the destination canary both spend the user's `primary`
/// destination (loopback streams, unsolicited HTTP probes to public eepsites that
/// book `connect_failure` backoff, which means a `503` on the user's proxy while it
/// is idle). They are diagnostics, so they only run when the named environment
/// variable is set to `1`, `true` or `yes`.
fn env_flag_enabled(name: &str) -> bool {
    std::env::var(name)
        .map(|v| matches!(v.trim(), "1" | "true" | "yes"))
        .unwrap_or(false)
}

/// Key files of the built-in destinations: `primary` always, `echo` only when the
/// loopback streaming demo is enabled (since the echo destination otherwise builds,
/// tests and publishes a whole client pool around the clock for streams that never
/// run).
fn builtin_destination_files(streaming_demo: bool) -> Vec<&'static str> {
    let mut files = vec!["destination.keys.json"];
    if streaming_demo {
        files.push("echo.keys.json");
    }
    files
}

/// Default idle interval before rotating an unused ephemeral proxy destination
/// (`http-proxy` or `socks-proxy`): 30 minutes.
const DEFAULT_PROXY_IDLE_ROTATE_MS: u64 = 30 * 60 * 1000;

/// Handles of an ephemeral client-proxy destination (`http-proxy` or
/// `socks-proxy`): an in-memory identity with `publish_leaseset = false`, isolated
/// from both the persistent `primary` destination and sibling client proxies.
#[derive(Clone)]
struct ClientProxyDestination {
    name: &'static str,
    ctx: dest::SharedDestination,
    streaming: crate::streaming::SharedStreaming,
    current_hash: std::sync::Arc<std::sync::RwLock<[u8; 32]>>,
    datagram: Option<crate::datagram::SharedDatagram>,
}

impl ClientProxyDestination {
    fn hash(&self) -> [u8; 32] {
        *self.current_hash.read().unwrap_or_else(|e| e.into_inner())
    }
}

/// Allocates and registers a fresh ephemeral proxy destination with
/// `publish_leaseset = false`. Each proxy receives its own destination hash,
/// streaming stack, via `TunnelPoolManager`, its own isolated tunnel pool.
fn register_ephemeral_proxy_destination(
    registry: &dest::DestinationRegistry,
    name: &'static str,
    with_datagram: bool,
) -> ClientProxyDestination {
    let local = i2p_core::destination::LocalDestination::generate();
    let identity = local.identity.clone();
    let hash = *identity.ident_hash();
    let signing_key = local.signing_key.to_bytes().to_vec();
    let remote_ids: i2p_streaming::stream::RemoteIdentityMap = Default::default();
    let proxy_ctx = std::sync::Arc::new(tokio::sync::Mutex::new(
        i2p_client::destination::DestinationContext::new_with_remote_identity_source(
            local,
            remote_ids.clone(),
        ),
    ));
    let streaming = crate::streaming::new_shared_with_identity(
        identity.to_bytes(),
        signing_key,
        remote_ids,
        registry.outbox_notify(),
        registry.router_outbox_budget(),
    );
    let datagram = with_datagram.then(crate::datagram::new_shared);
    registry.add(
        hash,
        dest::HostedDestination {
            name: Some(name.to_string()),
            ctx: proxy_ctx.clone(),
            streaming: Some(streaming.clone()),
            app: None,
            datagram: datagram.clone(),
            i2cp_out: None,
            publish_leaseset: false,
        },
    );
    tracing::info!(
        proxy = name,
        address = %i2p_core::i2p_base64::encode(hash),
        "destination: ephemeral proxy registered (lease set not published)"
    );
    ClientProxyDestination {
        name,
        ctx: proxy_ctx,
        streaming,
        current_hash: std::sync::Arc::new(std::sync::RwLock::new(hash)),
        datagram,
    }
}

/// Rotates an ephemeral proxy destination in place when it has carried traffic, its
/// pool has then been idle for at least `min_idle_ms`, and no streams or outbound
/// packets are active. Returns `Some((old_hash, new_hash))` if rotated.
///
/// Unused identities are not rotated (no remote peer has ever observed them), the
/// retired pool is marked in [`TunnelManager`] so that its stale inbound endpoints
/// drain instead of leaking, and the replacement pool starts directly in standby
/// so that rotation does not wake an idle proxy to build full tunnel sets.
async fn rotate_idle_proxy_destination(
    proxy: &ClientProxyDestination,
    registry: &dest::DestinationRegistry,
    pools: &TunnelPoolManager,
    tunnels: &TunnelManager,
    pool_cfg: TunnelPoolConfig,
    min_idle_ms: u64,
) -> Option<([u8; 32], [u8; 32])> {
    let old_hash = proxy.hash();
    if !pools.pool_has_traffic(&old_hash).await.unwrap_or(false) {
        return None;
    }
    let idle_ms = pools.pool_idle_ms(&old_hash).await?;
    if idle_ms < min_idle_ms {
        return None;
    }
    let mut streaming = proxy.streaming.lock().await;
    if !streaming.streams.is_empty() || streaming.has_pending_outbound() {
        return None;
    }
    if let Some(dg) = &proxy.datagram {
        if dg.lock().await.has_active_receivers() {
            return None;
        }
    }
    let new_local = i2p_core::destination::LocalDestination::generate();
    let new_identity_bytes = new_local.identity.to_bytes();
    let new_hash = *new_local.ident_hash();
    let new_signing_key = new_local.signing_key.to_bytes().to_vec();

    {
        let mut dcx = proxy.ctx.lock().await;
        dcx.rotate_identity(new_local);
        dcx.prune_remote_leasesets(dest::now_secs());
    }
    streaming.set_local_identity(new_identity_bytes, new_signing_key);
    drop(streaming);

    registry.remove(&old_hash);
    registry.add(
        new_hash,
        dest::HostedDestination {
            name: Some(proxy.name.to_string()),
            ctx: proxy.ctx.clone(),
            streaming: Some(proxy.streaming.clone()),
            app: None,
            datagram: proxy.datagram.clone(),
            i2cp_out: None,
            publish_leaseset: false,
        },
    );
    *proxy.current_hash.write().unwrap_or_else(|e| e.into_inner()) = new_hash;

    pools.remove_destination_pool(&old_hash).await;
    tunnels.retire_pool(old_hash).await;
    let new_pool = pools.ensure_destination_pool(new_hash, pool_cfg).await;
    new_pool.set_standby_capable(true);
    new_pool.enter_standby();

    tracing::info!(
        proxy = proxy.name,
        old_address = %i2p_core::i2p_base64::encode(old_hash),
        new_address = %i2p_core::i2p_base64::encode(new_hash),
        idle_ms,
        "destination: rotated idle ephemeral proxy identity and tunnel pool (standby)"
    );
    Some((old_hash, new_hash))
}

fn spawn_proxy_idle_rotation(
    tasks: &mut JoinSet<Result<()>>,
    registry: dest::DestinationRegistry,
    pools: TunnelPoolManager,
    tunnels: TunnelManager,
    pool_cfg: TunnelPoolConfig,
    proxies: Vec<ClientProxyDestination>,
) {
    tasks.spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(60));
        // The immediate startup tick is skipped so that freshly registered proxies are
        // not checked before their pools exist.
        ticker.tick().await;
        loop {
            ticker.tick().await;
            for proxy in &proxies {
                let _ = rotate_idle_proxy_destination(
                    proxy,
                    &registry,
                    &pools,
                    &tunnels,
                    pool_cfg.clone(),
                    DEFAULT_PROXY_IDLE_ROTATE_MS,
                )
                .await;
            }
        }
    });
}


/// Remote health canary: a real HTTP GET to a well-known eepsite through the
/// primary destination's streaming stack, once every ten minutes.
///
/// The loopback self-test cannot serve as a health metric: it runs between two
/// destinations of this router, so it is only as good as our own tunnels (37 h of
/// live85 gave 23 % SYN arrival and 9 % echoed, which was tunnel mortality rather
/// than a code regression). A remote site answers through its *own* lease set,
/// which is what a user experiences, and an HTTP status line proves the whole
/// chain (lease-set lookup, outbound tunnel, remote destination, reply tunnel).
///
/// The markers are `destination: canary ok` (bytes, status line, latency, rate)
/// or `destination: canary failed`.
///
/// Several targets are probed independently: live140 showed `stats.i2p` silent
/// for 53 of 53 attempts while the router itself was healthy (22 930 lease sets
/// received, 7 608 lookups, no send errors), and a single dead site cannot tell
/// "our NS or ratchet is broken" from "that site does not answer". `names` holds
/// the targets in probe order; each gets its own task and a staggered first run
/// so that the probes never burst together.
///
/// Diagnostic only: spawned when `I2P_ENABLE_CANARY=1` is set. The probes run on
/// the user's `primary` destination and a failed connect books the site's backoff
/// (`503` on the proxy while it is idle), so a healthy router must not do this by
/// default.
fn spawn_destination_canary(
    tasks: &mut JoinSet<Result<()>>,
    streaming: crate::streaming::SharedStreaming,
    destination: crate::dest::SharedDestination,
    lookup: i2p_client::LookupCb,
    names: &[&'static str],
) {
    for (idx, name) in names.iter().enumerate() {
        let delay = std::time::Duration::from_secs(120 * idx as u64);
        spawn_one_canary(
            tasks,
            streaming.clone(),
            destination.clone(),
            lookup.clone(),
            name,
            delay,
        );
    }
}

/// A single canary target, holding the probe loop that
/// [`spawn_destination_canary`] runs for it.
fn spawn_one_canary(
    tasks: &mut JoinSet<Result<()>>,
    streaming: crate::streaming::SharedStreaming,
    destination: crate::dest::SharedDestination,
    lookup: i2p_client::LookupCb,
    name: &str,
    delay: std::time::Duration,
) {
    use std::time::{Duration, Instant};
    let name = name.to_string();
    // Cadence override for measurement runs: the production values are ten minutes
    // apart (the reference jump-service probes are similar, low rate and never a
    // burst), but a 10-minute interval needs hours before a handful of attempts
    // exist, and live142 showed that the per-attempt numbers (lease age, valid
    // count, latency) are what the decisions are made from. The floor of 10 s keeps
    // a typo from turning the probe into a flood.
    let secs_from_env = |key: &str, default: u64| {
        std::env::var(key)
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|s| *s >= 10)
            .unwrap_or(default)
    };
    let interval = Duration::from_secs(secs_from_env("I2P_CANARY_INTERVAL_SECS", 600));
    let first_run = Duration::from_secs(secs_from_env("I2P_CANARY_FIRST_SECS", 240));
    tasks.spawn(async move {
        /// Time allowed for the SYN, SYN-ACK and get cycle before any byte.
        const CONNECT_TIMEOUT: Duration = Duration::from_secs(150);
        /// How long the connection may sit idle after the last body byte before the
        /// read is abandoned.
        const BODY_TIMEOUT: Duration = Duration::from_secs(90);
        /// A cap so that a huge page cannot keep the probe alive for a whole cycle.
        const MAX_BODY: usize = 1024 * 1024;
        tokio::time::sleep(first_run + delay).await;
        loop {
            // `Pending` means the name is known but its encrypted lease set is still being
            // fetched; this cycle has nothing to probe yet.
            let Some(canary_hash) = lookup(&name).and_then(|r| r.hash()) else {
                tracing::warn!(name = %name, "destination: canary target not resolvable; skipped");
                tokio::time::sleep(interval).await;
                continue;
            };
            // The lease-set state at stream creation: a canary that fails with
            // `send_stream_id = 0` cannot tell "we shouted into a stale set" from "the SYN
            // died on the way". Both are visible here: how many leases the cached set has,
            // how many of them are still valid now, and how old the publication is.
            let now_secs = crate::dest::now_secs();
            let ls_state = {
                let dcx = destination.lock().await;
                dcx.remote_leaseset(&canary_hash).map(|ls| {
                    (
                        ls.leases.len(),
                        ls.leases.iter().filter(|l| l.is_valid_at(now_secs)).count(),
                        ls.published_secs,
                        ls.expires_secs,
                    )
                })
            };
            match ls_state {
                Some((leases, valid, published, expires)) => tracing::info!(
                    name = %name,
                    leases,
                    valid,
                    age_secs = now_secs.saturating_sub(published as u64),
                    expires,
                    "destination: canary lease set state"
                ),
                None => tracing::warn!(
                    name = %name,
                    "destination: canary lease set not cached (lookup still in flight)"
                ),
            }
            let stream = {
                streaming
                    .lock()
                    .await
                    .create_outgoing_stream(canary_hash, 80)
            };
            let head = format!(
                "GET / HTTP/1.1\r\nHost: {name}\r\nUser-Agent: MYOB/6.66 (AN/ON)\r\nConnection: close\r\n\r\n"
            );
            if let Ok(mut s) = stream.lock() {
                s.send(head.as_bytes());
            }
            let started = Instant::now();
            let mut buf = vec![0u8; 4096];
            let mut total = 0usize;
            let mut status_line: Option<String> = None;
            let mut last_data = started;
            let mut timed_out = false;
            loop {
                if total == 0 && started.elapsed() > CONNECT_TIMEOUT {
                    timed_out = true;
                    break;
                }
                if total > 0 && last_data.elapsed() > BODY_TIMEOUT {
                    timed_out = true;
                    break;
                }
                let (n, closed) = match stream.lock() {
                    Ok(mut s) => {
                        let n = s.read_some(&mut buf);
                        let closed = matches!(
                            s.status,
                            i2p_streaming::stream::StreamStatus::Closed
                                | i2p_streaming::stream::StreamStatus::Reset
                                | i2p_streaming::stream::StreamStatus::Terminated
                        );
                        (n, closed)
                    }
                    Err(_) => (0, true),
                };
                if n == 0 {
                    if closed {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
                if status_line.is_none() {
                    let end = buf[..n].iter().position(|&b| b == b'\r').unwrap_or(n);
                    status_line = Some(String::from_utf8_lossy(&buf[..end.min(60)]).to_string());
                }
                total += n;
                last_data = Instant::now();
                if total >= MAX_BODY {
                    break;
                }
            }
            if let Ok(mut s) = stream.lock() {
                // A probe that gave up must not stay half-open: `close()` keeps
                // retransmitting FIN and lets a late reply arrive for a cycle
                // already accounted as failed, so the timeout path resets instead.
                if timed_out {
                    s.reset();
                } else {
                    s.close();
                }
            }
            let ms = started.elapsed().as_millis() as u64;
            // Staged counters: "canary failed (no response) after 99 s" could not say
            // **where** the chain stopped, whether the stream was created but the SYN never
            // acknowledged, the SYN was ACKed but nothing came back, or the data arrived too
            // late. Every stage is derivable from the stream state we already keep, so the
            // failure line carries them instead of forcing another run with a debugger.
            //
            //   status          : the final stream state (Connecting, Open, Closed...)
            //   send_stream_id  : 0 means the SYN-ACK never arrived, so the remote
            //                     destination never accepted the SYN
            //   sent_packets    : packets handed to a tunnel and not yet ACKed
            //   nacked          : packets the peer explicitly asked for again
            //   buffered        : bytes still queued (never reached a packet)
            let (status, send_id, recv_id, in_flight, nacked, buffered, window, sent_all, resent_all) =
                match stream.lock() {
                    Ok(s) => (
                        format!("{:?}", s.status),
                        s.send_stream_id,
                        s.recv_stream_id,
                        s.sent_packets.len(),
                        s.nacked_packets.len(),
                        s.send_buffer.size(),
                        s.window_size,
                        s.num_sent_packets,
                        s.num_resent_packets,
                    ),
                    Err(_) => ("poisoned".to_string(), 0, 0, 0, 0, 0, 0.0, 0, 0),
                };
            if total > 0 {
                let kbps = if ms > 0 {
                    (total as f64 / 1024.0) / (ms as f64 / 1000.0)
                } else {
                    0.0
                };
                tracing::info!(
                    name = %name,
                    bytes = total,
                    ms,
                    kbps,
                    status = status_line.as_deref().unwrap_or(""),
                    "destination: canary ok"
                );
            } else {
                // Which gateway actually received the SYN, how many times it was
                // retransmitted, and whether anything at all came back. "SYN sent,
                // nothing came back" is otherwise indistinguishable from "we aimed
                // at a lease that was already dead", and both look the same in the
                // aggregate counters.
                let pick = {
                    let now = crate::dest::now_secs();
                    destination
                        .lock()
                        .await
                        .remote_last_pick(&canary_hash, now)
                        .map(|(tid, gw, left)| (tid, hex::encode(&gw[..8]), left))
                };
                let (lease_tunnel, lease_gateway, lease_left_secs) = match pick {
                    Some((tid, gw, left)) => (Some(tid), Some(gw), Some(left)),
                    None => (None, None, None),
                };
                tracing::warn!(
                    name = %name,
                    ms,
                    stream_status = %status,
                    send_stream_id = send_id,
                    recv_stream_id = recv_id,
                    in_flight,
                    nacked,
                    buffered,
                    window,
                    sent_all,
                    resent_all,
                    lease_tunnel,
                    lease_gateway = lease_gateway.as_deref().unwrap_or(""),
                    lease_left_secs,
                    "destination: canary failed (no response)"
                );
            }
            // A connect that never learned our send id got no SYN-ACK. The cached lease set
            // used to be dropped unconditionally here, on the theory that `has_valid_lease`
            // only checks lease *timestamps*, so a set whose tunnels are all dead stays
            // "valid" forever.
            //
            // The measured effect on live152 (15 h, 11-26) was a cold-start loop:
            // `stats.i2p` produced 339 failures and exactly 339 drops, so 325 of
            // the following probes started with **no** lease set, re-ran the whole
            // b33 chain from zero and failed again. The theory is also out of date:
            // a lease that swallowed a SYN is already skipped for 90 s by
            // `suspect_until` (`i2p_client::destination::note_connect_failure`),
            // which solves the problem at lease granularity. The set is dropped
            // only when it has no valid lease left, since then a fresh copy is
            // genuinely the only way forward.
            if total == 0 && send_id == 0 {
                let now = crate::dest::now_secs();
                let mut dcx = destination.lock().await;
                let has_live_lease = dcx
                    .remote_leaseset(&canary_hash)
                    .is_some_and(|ls| crate::dest::has_valid_lease(ls, now));
                let dropped = if has_live_lease {
                    false
                } else {
                    dcx.drop_remote_leaseset(&canary_hash)
                };
                tracing::warn!(
                    name = %name,
                    dropped,
                    has_live_lease,
                    "destination: canary connect failed; cached lease set dropped for re-resolution"
                );
            }
            tokio::time::sleep(interval).await;
        }
    });
}

/// Subscribes to inbound messages and logs them, as a demo handler.
fn spawn_inbound_logger(tasks: &mut JoinSet<Result<()>>, ctx: &RouterContext) {
    let mut rx = ctx.subscribe_inbound();
    tasks.spawn(async move {
        loop {
            match rx.recv().await {
                Ok(Inbound { peer, env }) => {
                    // A per-message trace only: 15.5k info lines in 4.8 h of live37.
                    trace!(peer=?peer, id=env.msg_id, exp=env.expiration, ty=?env.msg.msg_type, sz=env.msg.payload.len(), "inbound delivered to RouterContext");
                }
                // The broadcast ring overflowed: the messages that did not fit are
                // gone, but the next ones are not. The old `while let Ok` ended the
                // logger, and with it every later message, on the first burst it
                // could not follow.
                Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                    tracing::debug!(skipped, "inbound logger lagged; continuing");
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
        Ok::<(), anyhow::Error>(())
    });
}

/// Periodically establishes outbound NTCP2 and SSU2 sessions to peers from the
/// NetDB.
///
/// The strategy follows the reference approach:
///
/// 1. Floodfill peers, whose capabilities contain 'f', come first because they
///    are most likely to be reachable.
/// 2. Peers with lower cost values are preferred.
/// 3. The dialer is more aggressive when no sessions exist, using a larger batch
///    and a shorter interval.
/// 4. Detailed failure reasons are logged for debugging.
/// 5. No wasteful TCP connectivity pre-test is made; the opening handshake
///    handles timeouts itself.
///
/// One validated SSU2 dial target parsed from a published RouterInfo address. Every
/// option comes from that specific record: two SSU2 entries of one peer may
/// advertise different keys, MTU or PQ variants.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Ssu2DialCandidate {
    addr: std::net::SocketAddr,
    static_key: [u8; 32],
    intro_key: [u8; 32],
    mtu: Option<u16>,
    pq_version: u8,
    fallback_pq512: bool,
}

/// A validated NTCP2 dial target parsed from an address published in a RouterInfo.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Ntcp2DialCandidate {
    addr: std::net::SocketAddr,
    static_key: [u8; 32],
    iv: [u8; 16],
    /// The hybrid version the peer advertises (3, 4 or 5), or 0 when the classic
    /// variant is meant.
    pq_version: u8,
}

/// Local family gates for outbound dialing.
///
/// `tcp_v4` and `tcp_v6` reflect non-loopback local interfaces (used for public
/// peers), while `tcp_loopback_v4` and `tcp_loopback_v6` allow dialing loopback
/// targets (`127.0.0.1` and `::1`) without making `::1` alone enable unreachable
/// public IPv6 dials on an IPv4-only host.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct DialFamilyCaps {
    ssu2_v4: bool,
    ssu2_v6: bool,
    tcp_v4: bool,
    tcp_v6: bool,
    tcp_loopback_v4: bool,
    tcp_loopback_v6: bool,
}

/// The valid dial targets of a single peer, gathered by transport.
#[derive(Debug, Clone, Default)]
struct DialPlan {
    ssu2: Vec<Ssu2DialCandidate>,
    ntcp2: Vec<Ntcp2DialCandidate>,
}

impl DialPlan {
    fn is_empty(&self) -> bool {
        self.ssu2.is_empty() && self.ntcp2.is_empty()
    }
}

fn decode_option_32(a: &i2p_core::router_info::Address, key: &str) -> Option<[u8; 32]> {
    let bytes = i2p_core::i2p_base64::decode(a.get_option(key)?).ok()?;
    if bytes.len() != 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Some(out)
}

/// Parses and validates an outbound dial endpoint from a `RouterInfo` address.
///
/// Rejects port 0, unspecified addresses, and — unless `allow_loopback` is
/// explicitly enabled for loopback-only tests — all non-routable ranges
/// (loopback, RFC1918 private, link-local, CGNAT, unique-local, multicast,
/// and IPv4-mapped non-routable IPv6) to prevent blind SSRF from hostile NetDB
/// entries.
fn dial_socket_addr_with_loopback(
    a: &i2p_core::router_info::Address,
    allow_loopback: bool,
) -> Option<std::net::SocketAddr> {
    let host = a.host()?;
    if host.is_empty() || host == "?" {
        return None;
    }
    let ip: std::net::IpAddr = i2p_core::net::canonical_ip(host.parse().ok()?);
    let port = a.port().filter(|p| *p > 0)?;
    if ip.is_unspecified() {
        return None;
    }
    if ip.is_loopback() {
        if !allow_loopback {
            return None;
        }
    } else if !i2p_core::router_info::is_globally_routable_host(&ip.to_string()) {
        return None;
    }
    Some(std::net::SocketAddr::new(ip, port))
}

fn ssu2_candidate_from_address(
    a: &i2p_core::router_info::Address,
) -> Option<Ssu2DialCandidate> {
    if !matches!(a.transport, i2p_core::router_info::Transport::SSU2) {
        return None;
    }
    let addr = dial_socket_addr_with_loopback(a, false)?;
    let static_key = decode_option_32(a, "s")?;
    let intro_key = decode_option_32(a, "i")?;
    let pq_option = a.get_option("pq").unwrap_or_default();
    let peer_has_v4 = pq_option.split(',').any(|p| p.trim() == "4");
    let peer_has_v3 = pq_option.split(',').any(|p| p.trim() == "3");
    let (pq_version, fallback_pq512) = if peer_has_v4 {
        (
            i2p_transport_ssu2::handshake_spec::SSU2_VERSION_MLKEM768,
            peer_has_v3,
        )
    } else if peer_has_v3 {
        (
            i2p_transport_ssu2::handshake_spec::SSU2_VERSION_MLKEM512,
            false,
        )
    } else {
        (0, false)
    };
    Some(Ssu2DialCandidate {
        addr,
        static_key,
        intro_key,
        mtu: a.ssu2_mtu(),
        pq_version,
        fallback_pq512,
    })
}

fn ntcp2_candidate_from_address(
    a: &i2p_core::router_info::Address,
    allow_loopback: bool,
) -> Option<Ntcp2DialCandidate> {
    if !matches!(a.transport, i2p_core::router_info::Transport::NTCP2) {
        return None;
    }
    let addr = dial_socket_addr_with_loopback(a, allow_loopback)?;
    let static_key = decode_option_32(a, "s")?;
    let iv = a.ntcp2_iv()?;
    let pq_version = a
        .get_option("pq")
        .and_then(|v| {
            v.split(',')
                .filter_map(|p| p.trim().parse::<u8>().ok())
                .filter(|v| (3..=5).contains(v))
                .max()
        })
        .unwrap_or(0);
    Some(Ntcp2DialCandidate {
        addr,
        static_key,
        iv,
        pq_version,
    })
}

fn ssu2_dial_candidates(
    ri: &RouterInfo,
    allow_v4: bool,
    allow_v6: bool,
) -> Vec<Ssu2DialCandidate> {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for a in &ri.addresses {
        let Some(candidate) = ssu2_candidate_from_address(a) else {
            continue;
        };
        if candidate.addr.is_ipv4() {
            if allow_v4 {
                v4.push(candidate);
            }
        } else if allow_v6 {
            v6.push(candidate);
        }
    }
    v4.extend(v6);
    v4
}

#[cfg(test)]
fn ntcp2_dial_candidates(
    ri: &RouterInfo,
    allow_v4: bool,
    allow_v6: bool,
) -> Vec<Ntcp2DialCandidate> {
    ntcp2_dial_candidates_with_loopback(ri, allow_v4, allow_v6, allow_v4, allow_v6)
}

fn ntcp2_dial_candidates_with_loopback(
    ri: &RouterInfo,
    allow_v4: bool,
    allow_v6: bool,
    allow_loopback_v4: bool,
    allow_loopback_v6: bool,
) -> Vec<Ntcp2DialCandidate> {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    let any_loopback = allow_loopback_v4 || allow_loopback_v6;
    for a in &ri.addresses {
        let Some(candidate) = ntcp2_candidate_from_address(a, any_loopback) else {
            continue;
        };
        let is_loopback = candidate.addr.ip().is_loopback();
        if candidate.addr.is_ipv4() {
            if if is_loopback {
                allow_loopback_v4
            } else {
                allow_v4
            } {
                v4.push(candidate);
            }
        } else if if is_loopback {
            allow_loopback_v6
        } else {
            allow_v6
        } {
            v6.push(candidate);
        }
    }
    v4.extend(v6);
    v4
}

/// Unified collector for both the periodic scanner and `dial_peer`: every published
/// address that is valid for its transport and allowed by the local family gates
/// becomes a dial candidate, so an unpublished first record never shadows a later
/// valid one.
fn collect_dial_candidates(ri: &RouterInfo, caps: DialFamilyCaps) -> DialPlan {
    DialPlan {
        ssu2: ssu2_dial_candidates(ri, caps.ssu2_v4, caps.ssu2_v6),
        ntcp2: ntcp2_dial_candidates_with_loopback(
            ri,
            caps.tcp_v4,
            caps.tcp_v6,
            caps.tcp_loopback_v4,
            caps.tcp_loopback_v6,
        ),
    }
}

/// Splits local interface addresses into the four TCP dial capabilities
/// `(non_loopback_v4, non_loopback_v6, loopback_v4, loopback_v6)`.
///
/// Almost every IPv4-only Windows, Linux and FreeBSD machine carries `::1` on its
/// loopback adapter; counting `::1` towards `tcp_v6` made public IPv6-only NTCP2
/// peers look dialable and charged them a false `connect_failure`. An empty slice
/// (unsupported platform) keeps every family allowed.
fn local_tcp_dial_families_from(addrs: &[std::net::IpAddr]) -> (bool, bool, bool, bool) {
    if addrs.is_empty() {
        return (true, true, true, true);
    }
    (
        addrs.iter().any(|a| a.is_ipv4() && !a.is_loopback()),
        addrs.iter().any(|a| a.is_ipv6() && !a.is_loopback()),
        addrs.iter().any(|a| a.is_ipv4() && a.is_loopback()),
        addrs.iter().any(|a| a.is_ipv6() && a.is_loopback()),
    )
}

/// The local TCP family gates derived from the OS interface table, obtained
/// without sending a packet.
fn local_tcp_dial_families() -> (bool, bool, bool, bool) {
    let addrs = crate::mtu::local_addresses();
    local_tcp_dial_families_from(&addrs)
}

/// Local family gates for one dial or scan tick: SSU2 follows the bound UDP socket
/// family plus path MTU usability, NTCP2 follows local interfaces.
fn dial_family_caps(ctx: &RouterContext, ssu2: Option<&ssu2::Ssu2Handle>) -> DialFamilyCaps {
    let mtu = ctx.current_mtu_resolution();
    let (tcp_v4, tcp_v6, _tcp_loopback_v4, _tcp_loopback_v6) = local_tcp_dial_families();
    let (ssu2_v4, ssu2_v6) = match ssu2 {
        Some(handle) => (
            handle.supports_family(false) && mtu.v4.usable,
            handle.supports_family(true) && mtu.v6.usable,
        ),
        None => (false, false),
    };
    // Production dials never target loopback addresses advertised in untrusted
    // NetDB RouterInfos (preventing blind SSRF against local services); loopback
    // flags remain explicit opt-ins for unit tests only.
    DialFamilyCaps {
        ssu2_v4,
        ssu2_v6,
        tcp_v4,
        tcp_v6,
        tcp_loopback_v4: false,
        tcp_loopback_v6: false,
    }
}

/// Test-only helper that returns the first valid SSU2 address in an allowed
/// family, preferring IPv4, and keeps the pre-collector helper API intact.
#[cfg(test)]
fn ssu2_dial_address_families(
    ri: &RouterInfo,
    allow_v4: bool,
    allow_v6: bool,
) -> Option<&i2p_core::router_info::Address> {
    let mut v6 = None;
    for a in &ri.addresses {
        let Some(candidate) = ssu2_candidate_from_address(a) else {
            continue;
        };
        if candidate.addr.is_ipv4() {
            if allow_v4 {
                return Some(a);
            }
        } else if allow_v6 && v6.is_none() {
            v6 = Some(a);
        }
    }
    v6
}

#[cfg(test)]
fn ssu2_dial_address_in(
    ri: &RouterInfo,
    allow_v6: bool,
) -> Option<&i2p_core::router_info::Address> {
    ssu2_dial_address_families(ri, true, allow_v6)
}

/// Test-only helper reporting SSU2 connectability within the allowed families.
#[cfg(test)]
fn ssu2_dialable_families(ri: &RouterInfo, allow_v4: bool, allow_v6: bool) -> bool {
    !ssu2_dial_candidates(ri, allow_v4, allow_v6).is_empty()
}

#[cfg(test)]
fn ssu2_dialable_in(ri: &RouterInfo, allow_v6: bool) -> bool {
    ssu2_dialable_families(ri, true, allow_v6)
}

/// Test-only helper reporting NTCP2 connectability across every family.
#[cfg(test)]
fn ntcp2_dialable(ri: &RouterInfo) -> bool {
    !ntcp2_dial_candidates(ri, true, true).is_empty()
}

/// Outer safety fuse per dial task. Both transports and the adaptive controller
/// enforce tighter budgets; this only bounds a dial that hangs below them.
const DIAL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);
/// RouterInfos one periodic scan may deep-read.
///
/// Every `netdb.get` clones the whole entry (addresses, properties, canonical
/// bytes), and the old scan did it for all 30 000+ keys every tick, copying tens
/// of megabytes every 5 to 15 s. The scan now walks a rotating window of this
/// many keys, so consecutive ticks cover the whole table while each tick stays
/// cheap.
const SESSION_SCAN_BUDGET: usize = 512;

/// Reports whether the session pool has reached its pre-emptive dialing cap.
///
/// `dial_cap == 0` disables the cap (config `session_dial_cap`); otherwise the
/// pool stops pre-emptive dialing at `dial_cap` sessions and serves only
/// dial-on-demand requests.
fn preemptive_dial_capped(existing_count: usize, dial_cap: usize) -> bool {
    dial_cap != 0 && existing_count >= dial_cap
}

/// The key list one periodic-scan tick may walk.
///
/// The snapshot of every 32-byte NetDB key was built *before* the session-pool cap
/// was evaluated, so each tick at the cap allocated the whole list and dropped it
/// unused. The snapshot arrives as a lazy future, so at the cap it is not polled at
/// all, which a test can observe.
async fn periodic_scan_keys<F>(capped: bool, snapshot: F) -> Option<Vec<[u8; 32]>>
where
    F: std::future::Future<Output = Vec<[u8; 32]>>,
{
    if capped {
        return None;
    }
    Some(snapshot.await)
}

/// Outcome of attempting one transport candidate inside `dial_peer_with_budget`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CandidateAttemptOutcome {
    Succeeded { rtt_ms: u64 },
    Failed,
    BudgetCancelled,
    HalfOpenLimited,
}

/// Future returned by a testable budgeted dial transport attempt.
type BudgetedDialFuture =
    std::pin::Pin<Box<dyn std::future::Future<Output = CandidateAttemptOutcome> + Send>>;

/// Future returned by a legacy boolean dial transport attempt (kept for existing tests).
#[cfg(test)]
type DialFuture = std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send>>;

/// Detailed result of [`dial_peer_with_budget`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DialAttemptSummary {
    outcome: crate::context::DialEnd,
    half_open_hit: bool,
    v6_ssu2_ok: u8,
    v6_ssu2_fail: u8,
    v6_ntcp2_ok: u8,
    v6_ntcp2_fail: u8,
}

/// Starts one dial in the pool, returning a [`DialTaskReport`] when finished.
#[allow(clippy::too_many_arguments)] // One parameter for each wired subsystem.
fn spawn_dial(
    dials: &mut JoinSet<crate::context::DialTaskReport>,
    peer: [u8; 32],
    class: crate::context::DialClass,
    generation: u64,
    budget: crate::context::DialBudget,
    used_ssu2_quota: bool,
    ctx: &RouterContext,
    netdb: &NetDb,
    keys: &RouterKeys,
    hooks: &std::sync::Arc<Hooks>,
    ssu2: &Option<ssu2::Ssu2Handle>,
    demand_wait_ms: Option<u64>,
) {
    let ctx_task = ctx.clone();
    let netdb_task = netdb.clone();
    let keys_task = keys.clone();
    let hooks_task = hooks.clone();
    let ssu2_task = ssu2.clone();
    ctx.note_dial_started_classed(class, demand_wait_ms);
    let diag_epoch = crate::context::transit_diagnostics_enabled()
        .then(|| i2p_metrics::diag::active_epoch(i2p_metrics::DiagGroup::Transit));
    let started_at = std::time::Instant::now();
    dials.spawn(async move {
        struct ActiveDialGuard {
            ctx: RouterContext,
            diag_epoch: Option<u64>,
            started_at: std::time::Instant,
            finished: bool,
        }
        impl Drop for ActiveDialGuard {
            fn drop(&mut self) {
                if !self.finished {
                    let elapsed = Some(self.started_at.elapsed().as_millis() as u64);
                    // Task cancelled/panicked: release active_dials without charging peer profile.
                    self.ctx.note_dial_finished_outcome(
                        self.diag_epoch,
                        elapsed,
                        crate::context::DialEnd::Skipped,
                        false,
                    );
                }
            }
        }
        let mut diag_guard = ActiveDialGuard {
            ctx: ctx_task.clone(),
            diag_epoch,
            started_at,
            finished: false,
        };
        let dial = dial_peer(
            peer,
            budget,
            ctx_task.clone(),
            netdb_task,
            keys_task,
            hooks_task,
            ssu2_task,
        );
        let summary = match tokio::time::timeout(DIAL_TIMEOUT, dial).await {
            Ok(s) => s,
            Err(_) => {
                tracing::warn!("dial attempt hit 60 s safety timeout; releasing pool slot");
                tracing::debug!(peer=?peer, "dial attempt hit 60 s safety timeout");
                DialAttemptSummary {
                    outcome: crate::context::DialEnd::TimedOut,
                    half_open_hit: false,
                    v6_ssu2_ok: 0,
                    v6_ssu2_fail: 0,
                    v6_ntcp2_ok: 0,
                    v6_ntcp2_fail: 0,
                }
            }
        };
        let total_ms = started_at.elapsed().as_millis() as u64;
        diag_guard.finished = true;
        ctx_task.note_dial_finished_outcome(
            diag_epoch,
            Some(total_ms),
            summary.outcome,
            summary.half_open_hit,
        );
        crate::context::DialTaskReport {
            peer,
            generation,
            class,
            outcome: summary.outcome,
            total_ms,
            used_ssu2_quota,
            half_open_hit: summary.half_open_hit,
            v6_ssu2_ok: summary.v6_ssu2_ok,
            v6_ssu2_fail: summary.v6_ssu2_fail,
            v6_ntcp2_ok: summary.v6_ntcp2_ok,
            v6_ntcp2_fail: summary.v6_ntcp2_fail,
        }
    });
}

/// One outbound dial: resolve the peer's RouterInfo, choose primary transport
/// (50/50 SSU2 vs NTCP2 when both are dialable, with symmetric fallback to the
/// other transport on failure) and run within `budget`.
async fn dial_peer(
    peer_key: [u8; 32],
    budget: crate::context::DialBudget,
    ctx: RouterContext,
    netdb: NetDb,
    keys: RouterKeys,
    hooks: std::sync::Arc<Hooks>,
    ssu2: Option<ssu2::Ssu2Handle>,
) -> DialAttemptSummary {
    if ctx.blocklist().is_hash_blocked(&peer_key) {
        tracing::debug!(peer=?peer_key, "skipping outbound dial: RouterHash is blocklisted");
        return DialAttemptSummary {
            outcome: crate::context::DialEnd::Skipped,
            half_open_hit: false,
            v6_ssu2_ok: 0,
            v6_ssu2_fail: 0,
            v6_ntcp2_ok: 0,
            v6_ntcp2_fail: 0,
        };
    }
    let caps = dial_family_caps(&ctx, ssu2.as_ref());
    let ctx_ssu2 = ctx.clone();
    let ssu2_handle = ssu2.clone();
    let ctx_ntcp2 = ctx.clone();
    let keys_ntcp2 = keys.clone();
    let hooks_ntcp2 = hooks.clone();
    let prefer_ssu2 = rand::random::<bool>();
    dial_peer_with_budget(
        peer_key,
        &ctx,
        &netdb,
        caps,
        prefer_ssu2,
        budget,
        move |candidate: Ssu2DialCandidate, cand_timeout: std::time::Duration| -> BudgetedDialFuture {
            let ctx = ctx_ssu2.clone();
            let handle = ssu2_handle.clone();
            Box::pin(async move {
                let Some(handle) = handle else {
                    return CandidateAttemptOutcome::Failed;
                };
                tracing::debug!(peer=?peer_key, addr=%candidate.addr, "attempting outbound SSU2 session");
                match handle
                    .dial_with_timeout(
                        candidate.addr,
                        candidate.static_key,
                        candidate.intro_key,
                        peer_key,
                        candidate.mtu,
                        candidate.pq_version,
                        candidate.fallback_pq512,
                        cand_timeout,
                    )
                    .await
                {
                    Ok(rtt_ms) => {
                        tracing::info!("outbound SSU2 session established");
                        tracing::debug!(
                            peer=?peer_key,
                            addr=%candidate.addr,
                            rtt_ms,
                            "outbound SSU2 session established"
                        );
                        ctx.profiles().record_dial_rtt(&peer_key, rtt_ms).await;
                        ctx.profiles().connected(&peer_key).await;
                        CandidateAttemptOutcome::Succeeded { rtt_ms }
                    }
                    Err(ssu2::Ssu2DialError::HalfOpenLimitReached(_)) => {
                        tracing::debug!(
                            peer=?peer_key,
                            addr=%candidate.addr,
                            "SSU2 outbound half-open limit reached"
                        );
                        CandidateAttemptOutcome::HalfOpenLimited
                    }
                    Err(ssu2::Ssu2DialError::HandshakeTimeout) => {
                        tracing::debug!(
                            peer=?peer_key,
                            addr=%candidate.addr,
                            timeout_ms = cand_timeout.as_millis() as u64,
                            "SSU2 handshake timed out"
                        );
                        // Truncated below the full 15 s transport timeout: do not blame the peer.
                        if cand_timeout < std::time::Duration::from_secs(15) {
                            CandidateAttemptOutcome::BudgetCancelled
                        } else {
                            CandidateAttemptOutcome::Failed
                        }
                    }
                    Err(ssu2::Ssu2DialError::Failed(e)) => {
                        tracing::warn!(error=%e, "SSU2 handshake failed");
                        tracing::debug!(
                            peer=?peer_key,
                            addr=%candidate.addr,
                            "SSU2 handshake failed"
                        );
                        CandidateAttemptOutcome::Failed
                    }
                }
            })
        },
        move |candidate: Ntcp2DialCandidate, cand_timeout: std::time::Duration| -> BudgetedDialFuture {
            let ctx = ctx_ntcp2.clone();
            let keys = keys_ntcp2.clone();
            let hooks = hooks_ntcp2.clone();
            Box::pin(async move {
                let addr_str = candidate.addr.to_string();
                tracing::debug!(
                    peer=?peer_key,
                    addr=%addr_str,
                    ident_hash=%hex::encode(peer_key),
                    "attempting outbound NTCP2 session"
                );
                let mut variant = if ctx.config().ntcp2_pq {
                    i2p_transport_ntcp2::PqVariant::from_transport_version(candidate.pq_version)
                } else {
                    i2p_transport_ntcp2::PqVariant::Classic
                };
                if variant.is_pq() && rand::random::<u8>().is_multiple_of(4) {
                    variant = i2p_transport_ntcp2::PqVariant::Classic;
                }
                if variant.is_pq() {
                    tracing::debug!(
                        peer=?peer_key,
                        version = variant.transport_version(),
                        "NTCP2: dialing PQ hybrid (v={})",
                        variant.transport_version()
                    );
                }
                let local_ri = ctx.local_routerinfo_bytes().await;
                let responder_pub = x25519_dalek::PublicKey::from(candidate.static_key);
                let dial_start = std::time::Instant::now();
                // Bound strictly the network connect+handshake phase; never cancel mid-registration.
                let net_res = tokio::time::timeout(
                    cand_timeout,
                    i2p_transport_ntcp2::open_session_with_incoming_probed(
                        &addr_str,
                        &keys,
                        &responder_pub,
                        &peer_key,
                        &candidate.iv,
                        &local_ri,
                        variant,
                        Some(
                            hooks.clone()
                                as std::sync::Arc<dyn i2p_transport_ntcp2::TransportHooks>,
                        ),
                    ),
                )
                .await;
                match net_res {
                    Ok(Ok((tx_out, mut rx_in, backlog))) => {
                        let rtt_ms = dial_start.elapsed().as_millis() as u64;
                        let tx_weak = tx_out.downgrade();
                        ctx.note_session(
                            peer_key,
                            crate::context::SessionMeta::new(
                                crate::context::SessionTransport::Ntcp2,
                                true,
                            ),
                        );
                        if let Some(old) = ctx.register_session(peer_key, tx_out).await {
                            drop(old);
                            tracing::debug!(peer=?peer_key, "replaced existing session for peer");
                        }
                        if let Some(tx_ref) = tx_weak.upgrade() {
                            ctx.set_backlog_probe(peer_key, &tx_ref, backlog);
                        }
                        let ctx2 = ctx.clone();
                        let hooks2 = hooks.clone();
                        tokio::spawn(async move {
                            while let Some(msg) = rx_in.recv().await {
                                i2p_transport_ntcp2::TransportHooks::on_inbound(
                                    hooks2.as_ref(),
                                    peer_key,
                                    msg.msg,
                                    msg.msg_id,
                                    msg.exp_ms,
                                );
                            }
                            if let Some(tx_ref) = tx_weak.upgrade() {
                                ctx2.remove_session_if(&peer_key, &tx_ref).await;
                            }
                        });
                        tracing::info!("outbound NTCP2 session established");
                        tracing::debug!(
                            peer=?peer_key,
                            addr=%addr_str,
                            rtt_ms,
                            "outbound NTCP2 session established"
                        );
                        ctx.profiles().record_dial_rtt(&peer_key, rtt_ms).await;
                        ctx.profiles().connected(&peer_key).await;
                        CandidateAttemptOutcome::Succeeded { rtt_ms }
                    }
                    Ok(Err(e)) => {
                        tracing::warn!(error=%e, "NTCP2 handshake failed");
                        tracing::debug!(peer=?peer_key, addr=%addr_str, "NTCP2 handshake failed");
                        CandidateAttemptOutcome::Failed
                    }
                    Err(_) => {
                        tracing::debug!(
                            peer=?peer_key,
                            addr=%addr_str,
                            timeout_ms = cand_timeout.as_millis() as u64,
                            "NTCP2 attempt cut short by candidate budget"
                        );
                        // Truncated below NTCP2's full 10 s connect timeout: do not blame the peer.
                        if cand_timeout < std::time::Duration::from_secs(10) {
                            CandidateAttemptOutcome::BudgetCancelled
                        } else {
                            CandidateAttemptOutcome::Failed
                        }
                    }
                }
            })
        },
    )
    .await
}

/// Budgeted dial policy shared by production and tests:
/// - collects every valid SSU2 and NTCP2 candidate allowed by local family gates;
/// - tries the selected primary transport first and falls back **symmetrically**
///   (`SSU2 -> NTCP2` and `NTCP2 -> SSU2`);
/// - when `budget.max_candidates == 2` and both transports are available, tries one
///   candidate from each transport so two addresses of one transport cannot exhaust
///   the entire budget;
/// - charges at most one `connect_failure` **only** when all attempted candidates
///   failed with genuine network/protocol errors or full transport timeouts, never
///   on `BudgetCancelled`, `HalfOpenLimited`, or concurrent `AlreadyConnected`.
#[allow(clippy::too_many_arguments)]
async fn dial_peer_with_budget<FS, FN>(
    peer_key: [u8; 32],
    ctx: &RouterContext,
    netdb: &NetDb,
    caps: DialFamilyCaps,
    prefer_ssu2: bool,
    budget: crate::context::DialBudget,
    mut dial_ssu2: FS,
    mut dial_ntcp2: FN,
) -> DialAttemptSummary
where
    FS: FnMut(Ssu2DialCandidate, std::time::Duration) -> BudgetedDialFuture,
    FN: FnMut(Ntcp2DialCandidate, std::time::Duration) -> BudgetedDialFuture,
{
    let mut summary = DialAttemptSummary {
        outcome: crate::context::DialEnd::Skipped,
        half_open_hit: false,
        v6_ssu2_ok: 0,
        v6_ssu2_fail: 0,
        v6_ntcp2_ok: 0,
        v6_ntcp2_fail: 0,
    };

    if ctx.has_session(&peer_key).await {
        summary.outcome = crate::context::DialEnd::AlreadyConnected;
        return summary;
    }

    // The dial key is the RouterHash: sessions, profiles and NetDB entries all use
    // it, so no translation is needed.
    let ri = match netdb.get(&peer_key).await {
        Some(ri) => ri,
        None => {
            tracing::debug!(peer=?peer_key, "peer disappeared from NetDB");
            return summary;
        }
    };
    if ctx.blocklist().is_router_blocked(&ri) {
        tracing::debug!(peer=?peer_key, "skipping outbound dial: peer is blocklisted");
        return summary;
    }
    let plan = collect_dial_candidates(&ri, caps);
    if plan.is_empty() {
        tracing::debug!(peer=?peer_key, "peer has no dialable address");
        ctx.note_dial_no_candidate(&peer_key);
        return summary;
    }
    ctx.profiles()
        .observe_caps(&peer_key, &ri.capabilities())
        .await;

    let plan_had_ssu2 = !plan.ssu2.is_empty();
    let ssu2_cands = if budget.allow_ssu2 {
        plan.ssu2
    } else {
        Vec::new()
    };
    let ntcp2_cands = plan.ntcp2;
    let ssu2_has_v4 = ssu2_cands.iter().any(|c| c.addr.is_ipv4());
    let ntcp2_has_v4 = ntcp2_cands.iter().any(|c| c.addr.is_ipv4());

    enum Candidate {
        Ssu2(Ssu2DialCandidate),
        Ntcp2(Ntcp2DialCandidate),
    }
    impl Candidate {
        fn transport(&self) -> crate::context::DialTransport {
            match self {
                Self::Ssu2(_) => crate::context::DialTransport::Ssu2,
                Self::Ntcp2(_) => crate::context::DialTransport::Ntcp2,
            }
        }
        fn is_v6(&self) -> bool {
            match self {
                Self::Ssu2(c) => c.addr.is_ipv6(),
                Self::Ntcp2(c) => c.addr.is_ipv6(),
            }
        }
    }

    let ssu2_available = !ssu2_cands.is_empty();
    let ntcp2_available = !ntcp2_cands.is_empty();
    if !ssu2_available && !ntcp2_available {
        // Only SSU2 was available, and SSU2 quota was saturated.
        summary.outcome = if !budget.allow_ssu2 && plan_had_ssu2 {
            crate::context::DialEnd::HalfOpenLimited
        } else {
            crate::context::DialEnd::Skipped
        };
        return summary;
    }

    let ssu2_first = ssu2_available && (!ntcp2_available || prefer_ssu2);
    let primary_transport = if ssu2_first {
        crate::context::DialTransport::Ssu2
    } else {
        crate::context::DialTransport::Ntcp2
    };

    let mut ordered: Vec<Candidate> = Vec::with_capacity(ssu2_cands.len() + ntcp2_cands.len());
    if budget.max_candidates == 2 && ssu2_available && ntcp2_available {
        // Reserve the second slot for the other transport so two addresses of one
        // transport cannot consume the entire 2-candidate budget.
        let mut s_it = ssu2_cands.into_iter();
        let mut n_it = ntcp2_cands.into_iter();
        if ssu2_first {
            if let Some(c) = s_it.next() {
                ordered.push(Candidate::Ssu2(c));
            }
            if let Some(c) = n_it.next() {
                ordered.push(Candidate::Ntcp2(c));
            }
        } else {
            if let Some(c) = n_it.next() {
                ordered.push(Candidate::Ntcp2(c));
            }
            if let Some(c) = s_it.next() {
                ordered.push(Candidate::Ssu2(c));
            }
        }
    } else if ssu2_first {
        ordered.extend(ssu2_cands.into_iter().map(Candidate::Ssu2));
        ordered.extend(ntcp2_cands.into_iter().map(Candidate::Ntcp2));
    } else {
        ordered.extend(ntcp2_cands.into_iter().map(Candidate::Ntcp2));
        ordered.extend(ssu2_cands.into_iter().map(Candidate::Ssu2));
    }

    if ordered.len() > budget.max_candidates {
        ordered.truncate(budget.max_candidates);
    }

    let overall_deadline = std::time::Instant::now() + budget.total_timeout;
    let mut real_failure = false;
    let mut any_budget_cancelled = false;

    let compute_timeout = |transport: crate::context::DialTransport,
                           is_v6: bool,
                           rem: std::time::Duration|
     -> std::time::Duration {
        let mut cand_timeout = budget.candidate_timeout.min(rem);
        // Apply optional IPv6 degradation cap only when an IPv4 candidate also exists.
        if is_v6 {
            match transport {
                crate::context::DialTransport::Ssu2 if ssu2_has_v4 => {
                    if let Some(cap) = budget.ipv6_ssu2_cap_ms {
                        cand_timeout = cand_timeout.min(std::time::Duration::from_millis(cap));
                    }
                }
                crate::context::DialTransport::Ntcp2 if ntcp2_has_v4 => {
                    if let Some(cap) = budget.ipv6_ntcp2_cap_ms {
                        cand_timeout = cand_timeout.min(std::time::Duration::from_millis(cap));
                    }
                }
                _ => {}
            }
        }
        cand_timeout
    };

    let mut ordered_iter = ordered.into_iter().peekable();

    // Happy Eyeballs staggered dual-transport race for tight budgets: when both
    // SSU2 and NTCP2 candidates are available under a short budget
    // (`second_transport_reserve_ms > 0`), start the primary transport immediately
    // and launch the secondary transport after a 400 ms stagger if the primary
    // has not settled yet. Whichever succeeds first cancels the other cleanly
    // (cancel-safe via `PendingDialAbortGuard` for SSU2 and TCP drop for NTCP2).
    let use_staggered_race = budget.second_transport_reserve_ms > 0
        && ssu2_available
        && ntcp2_available
        && ordered_iter.len() >= 2;

    if use_staggered_race {
        let cand0 = ordered_iter.next().expect("len >= 2");
        let cand1 = ordered_iter.next().expect("len >= 2");
        let t0 = cand0.transport();
        let v6_0 = cand0.is_v6();
        let t1 = cand1.transport();
        let v6_1 = cand1.is_v6();

        if let Some(rem0) = overall_deadline.checked_duration_since(std::time::Instant::now()) {
            if !rem0.is_zero() {
                let to0 = compute_timeout(t0, v6_0, rem0);
                let mut fut0 = match cand0 {
                    Candidate::Ssu2(c) => dial_ssu2(c, to0),
                    Candidate::Ntcp2(c) => dial_ntcp2(c, to0),
                };
                // 400 ms sits comfortably above median single-transport RTT (~260 ms),
                // so healthy primary dials finish without ever starting a second dial.
                let stagger = std::time::Duration::from_millis(400).min(rem0 / 3);
                let mut res0_opt: Option<CandidateAttemptOutcome> = None;

                tokio::select! {
                    biased;
                    r0 = &mut fut0 => {
                        res0_opt = Some(r0);
                    }
                    _ = tokio::time::sleep(stagger) => {}
                }

                let mut apply_non_success =
                    |res: CandidateAttemptOutcome,
                     transport: crate::context::DialTransport,
                     is_v6: bool,
                     cand_timeout: std::time::Duration| {
                        match res {
                            CandidateAttemptOutcome::Succeeded { .. } => {}
                            CandidateAttemptOutcome::Failed => {
                                real_failure = true;
                                if is_v6 {
                                    match transport {
                                        crate::context::DialTransport::Ssu2 => {
                                            summary.v6_ssu2_fail =
                                                summary.v6_ssu2_fail.saturating_add(1);
                                        }
                                        crate::context::DialTransport::Ntcp2 => {
                                            summary.v6_ntcp2_fail =
                                                summary.v6_ntcp2_fail.saturating_add(1);
                                        }
                                    }
                                }
                            }
                            CandidateAttemptOutcome::BudgetCancelled => {
                                any_budget_cancelled = true;
                                if is_v6 && cand_timeout >= std::time::Duration::from_millis(1_500)
                                {
                                    match transport {
                                        crate::context::DialTransport::Ssu2 => {
                                            summary.v6_ssu2_fail =
                                                summary.v6_ssu2_fail.saturating_add(1);
                                        }
                                        crate::context::DialTransport::Ntcp2 => {
                                            summary.v6_ntcp2_fail =
                                                summary.v6_ntcp2_fail.saturating_add(1);
                                        }
                                    }
                                }
                            }
                            CandidateAttemptOutcome::HalfOpenLimited => {
                                summary.half_open_hit = true;
                            }
                        }
                    };

                let mut winner: Option<(u64, crate::context::DialTransport, bool)> = None;
                if let Some(r0) = res0_opt {
                    if let CandidateAttemptOutcome::Succeeded { rtt_ms } = r0 {
                        winner = Some((rtt_ms, t0, v6_0));
                    } else {
                        apply_non_success(r0, t0, v6_0, to0);
                        // Primary finished early without succeeding: run secondary immediately.
                        if let Some(rem1) =
                            overall_deadline.checked_duration_since(std::time::Instant::now())
                        {
                            if !rem1.is_zero() {
                                let to1 = compute_timeout(t1, v6_1, rem1);
                                let r1 = match cand1 {
                                    Candidate::Ssu2(c) => dial_ssu2(c, to1).await,
                                    Candidate::Ntcp2(c) => dial_ntcp2(c, to1).await,
                                };
                                if let CandidateAttemptOutcome::Succeeded { rtt_ms } = r1 {
                                    winner = Some((rtt_ms, t1, v6_1));
                                } else {
                                    apply_non_success(r1, t1, v6_1, to1);
                                }
                            } else {
                                any_budget_cancelled = true;
                            }
                        } else {
                            any_budget_cancelled = true;
                        }
                    }
                } else {
                    // Stagger elapsed with primary still in flight: launch secondary concurrently.
                    let rem1 = overall_deadline
                        .checked_duration_since(std::time::Instant::now())
                        .unwrap_or_default();
                    if rem1.is_zero() {
                        any_budget_cancelled = true;
                    } else {
                        let to1 = compute_timeout(t1, v6_1, rem1);
                        let mut fut1 = match cand1 {
                            Candidate::Ssu2(c) => dial_ssu2(c, to1),
                            Candidate::Ntcp2(c) => dial_ntcp2(c, to1),
                        };
                        let mut done0 = false;
                        let mut done1 = false;
                        while !done0 || !done1 {
                            tokio::select! {
                                r0 = &mut fut0, if !done0 => {
                                    done0 = true;
                                    if let CandidateAttemptOutcome::Succeeded { rtt_ms } = r0 {
                                        winner = Some((rtt_ms, t0, v6_0));
                                        break;
                                    }
                                    apply_non_success(r0, t0, v6_0, to0);
                                }
                                r1 = &mut fut1, if !done1 => {
                                    done1 = true;
                                    if let CandidateAttemptOutcome::Succeeded { rtt_ms } = r1 {
                                        winner = Some((rtt_ms, t1, v6_1));
                                        break;
                                    }
                                    apply_non_success(r1, t1, v6_1, to1);
                                }
                            }
                        }
                    }
                }

                if let Some((rtt_ms, transport, is_v6)) = winner {
                    if is_v6 {
                        match transport {
                            crate::context::DialTransport::Ssu2 => {
                                summary.v6_ssu2_ok = summary.v6_ssu2_ok.saturating_add(1);
                            }
                            crate::context::DialTransport::Ntcp2 => {
                                summary.v6_ntcp2_ok = summary.v6_ntcp2_ok.saturating_add(1);
                            }
                        }
                    }
                    ctx.profiles().connected(&peer_key).await;
                    ctx.clear_dial_soft_backoff(&peer_key);
                    summary.outcome = crate::context::DialEnd::Succeeded {
                        rtt_ms,
                        transport,
                        is_v6,
                        fallback_used: transport != primary_transport,
                    };
                    return summary;
                }
            } else {
                any_budget_cancelled = true;
            }
        } else {
            any_budget_cancelled = true;
        }
    }

    for cand in ordered_iter {
        let now = std::time::Instant::now();
        let Some(rem) = overall_deadline.checked_duration_since(now) else {
            any_budget_cancelled = true;
            break;
        };
        if rem.is_zero() {
            any_budget_cancelled = true;
            break;
        }

        let transport = cand.transport();
        let is_v6 = cand.is_v6();
        let cand_timeout = compute_timeout(transport, is_v6, rem);

        let res = match cand {
            Candidate::Ssu2(c) => dial_ssu2(c, cand_timeout).await,
            Candidate::Ntcp2(c) => dial_ntcp2(c, cand_timeout).await,
        };

        match res {
            CandidateAttemptOutcome::Succeeded { rtt_ms } => {
                if is_v6 {
                    match transport {
                        crate::context::DialTransport::Ssu2 => {
                            summary.v6_ssu2_ok = summary.v6_ssu2_ok.saturating_add(1);
                        }
                        crate::context::DialTransport::Ntcp2 => {
                            summary.v6_ntcp2_ok = summary.v6_ntcp2_ok.saturating_add(1);
                        }
                    }
                }
                // Re-assert connected after fallback success so an async `on_unreachable`
                // from an earlier NTCP2 crypto failure cannot leave the peer banned.
                ctx.profiles().connected(&peer_key).await;
                ctx.clear_dial_soft_backoff(&peer_key);
                summary.outcome = crate::context::DialEnd::Succeeded {
                    rtt_ms,
                    transport,
                    is_v6,
                    fallback_used: transport != primary_transport,
                };
                return summary;
            }
            CandidateAttemptOutcome::Failed => {
                real_failure = true;
                if is_v6 {
                    match transport {
                        crate::context::DialTransport::Ssu2 => {
                            summary.v6_ssu2_fail = summary.v6_ssu2_fail.saturating_add(1);
                        }
                        crate::context::DialTransport::Ntcp2 => {
                            summary.v6_ntcp2_fail = summary.v6_ntcp2_fail.saturating_add(1);
                        }
                    }
                }
            }
            CandidateAttemptOutcome::BudgetCancelled => {
                any_budget_cancelled = true;
                // A >=1.5 s silent IPv6 timeout is a valid degradation sample for
                // `Ipv6Tracker` so broken outbound IPv6 still trips the cap under short budgets.
                if is_v6 && cand_timeout >= std::time::Duration::from_millis(1_500) {
                    match transport {
                        crate::context::DialTransport::Ssu2 => {
                            summary.v6_ssu2_fail = summary.v6_ssu2_fail.saturating_add(1);
                        }
                        crate::context::DialTransport::Ntcp2 => {
                            summary.v6_ntcp2_fail = summary.v6_ntcp2_fail.saturating_add(1);
                        }
                    }
                }
            }
            CandidateAttemptOutcome::HalfOpenLimited => {
                summary.half_open_hit = true;
            }
        }
    }

    // Check whether an inbound session appeared while we were dialing.
    if ctx.has_session(&peer_key).await {
        ctx.clear_dial_soft_backoff(&peer_key);
        summary.outcome = crate::context::DialEnd::AlreadyConnected;
        return summary;
    }

    if any_budget_cancelled {
        ctx.note_dial_budget_cancelled(&peer_key);
        summary.outcome = crate::context::DialEnd::BudgetCancelled;
    } else if real_failure {
        // One `dial_peer` call charges at most one failure when all attempted
        // candidates failed with real network/protocol errors or full timeouts.
        ctx.profiles().connect_failure(&peer_key).await;
        summary.outcome = crate::context::DialEnd::Failed;
    } else if summary.half_open_hit {
        summary.outcome = crate::context::DialEnd::HalfOpenLimited;
    } else {
        summary.outcome = crate::context::DialEnd::Skipped;
    }
    summary
}

/// Legacy test wrapper around [`dial_peer_with_budget`] with full budgets.
#[cfg(test)]
async fn dial_peer_with<FS, FN>(
    peer_key: [u8; 32],
    ctx: &RouterContext,
    netdb: &NetDb,
    caps: DialFamilyCaps,
    prefer_ssu2: bool,
    mut dial_ssu2: FS,
    mut dial_ntcp2: FN,
) -> bool
where
    FS: FnMut(Ssu2DialCandidate) -> DialFuture,
    FN: FnMut(Ntcp2DialCandidate) -> DialFuture,
{
    let budget = crate::context::DialBudget {
        total_timeout: std::time::Duration::from_secs(60),
        candidate_timeout: std::time::Duration::from_secs(15),
        max_candidates: usize::MAX,
        allow_ssu2: true,
        second_transport_reserve_ms: 0,
        ipv6_ssu2_cap_ms: None,
        ipv6_ntcp2_cap_ms: None,
    };
    let summary = dial_peer_with_budget(
        peer_key,
        ctx,
        netdb,
        caps,
        prefer_ssu2,
        budget,
        move |cand, _| {
            let fut = dial_ssu2(cand);
            Box::pin(async move {
                if fut.await {
                    CandidateAttemptOutcome::Succeeded { rtt_ms: 50 }
                } else {
                    CandidateAttemptOutcome::Failed
                }
            })
        },
        move |cand, _| {
            let fut = dial_ntcp2(cand);
            Box::pin(async move {
                if fut.await {
                    CandidateAttemptOutcome::Succeeded { rtt_ms: 50 }
                } else {
                    CandidateAttemptOutcome::Failed
                }
            })
        },
    )
    .await;
    matches!(summary.outcome, crate::context::DialEnd::Succeeded { .. })
}

#[allow(clippy::too_many_arguments)] // One parameter for each wired subsystem.
fn spawn_session_establisher(
    tasks: &mut JoinSet<Result<()>>,
    ctx: &RouterContext,
    netdb: &NetDb,
    keys: &RouterKeys,
    identity: &IdentityEx,
    hooks: Hooks,
    ssu2: Option<ssu2::Ssu2Handle>,
    demand_hub: std::sync::Arc<crate::context::DialDemandHub>,
) {
    let ctx_clone = ctx.clone();
    let netdb_clone = netdb.clone();
    let keys_clone = keys.clone();
    // Our own identifier is the RouterHash; sessions, dials and profiles are keyed
    // by it.
    let own_hash = *identity.ident_hash();
    let hooks = std::sync::Arc::new(hooks);

    tasks.spawn(async move {
        struct HubCloseGuard(std::sync::Arc<crate::context::DialDemandHub>);
        impl Drop for HubCloseGuard {
            fn drop(&mut self) {
                self.0.close();
            }
        }
        let _close_guard = HubCloseGuard(std::sync::Arc::clone(&demand_hub));

        // Continuous adaptive dial pool: dial-on-demand requests are coalesced in
        // `demand_hub` and dispatched immediately under Local > Transit > Warmup
        // priority; periodic maintenance sweeps expired entries every 5 s even
        // while NetDB is empty or the periodic scan is capped.
        let mut dials: JoinSet<crate::context::DialTaskReport> = JoinSet::new();
        let mut capped_announced = false;
        let mut scan_cursor = 0usize;
        let mut next_scan = tokio::time::Instant::now();
        let mut next_maint = tokio::time::Instant::now() + std::time::Duration::from_secs(4);

        loop {
            // 1. Reap completed dials first so freed slots are immediately reusable.
            while let Some(res) = dials.try_join_next() {
                match res {
                    Ok(report) => {
                        let ev = demand_hub
                            .with_controller(|ctrl, now| ctrl.on_dial_finished(&report, now));
                        ctx_clone.note_dial_controller_events(ev);
                    }
                    Err(e) => {
                        tracing::warn!(?e, "session dial task failed");
                    }
                }
            }

            // 2. Sync live `ssu2_half_open_limit` in case settings hot-reloaded it.
            let h_limit = ctx_clone.config().effective_ssu2_tuning().half_open_limit;
            demand_hub.with_controller(|ctrl, _| {
                ctrl.update_ssu2_limit(ssu2.is_some(), h_limit);
            });

            // 3. Register notification BEFORE draining so no wake-up between drain
            //    and `select!` can ever be lost.
            let hub_notified = demand_hub.notified();
            tokio::pin!(hub_notified);

            // 4. Drain eligible dial-on-demand requests under Local > Transit > Warmup.
            loop {
                let (selected, pop_diag, ev) = demand_hub.with_controller(|ctrl, now| {
                    ctrl.pop_next(now, |peer, class| {
                        ctx_clone.pending_deadline_bounds(peer, class)
                    })
                });
                ctx_clone.note_dial_dropped_expired(pop_diag.dropped_expired);
                ctx_clone.note_dial_dropped_low_slack(pop_diag.dropped_low_slack);
                ctx_clone.note_dial_local_waited_in_flight(pop_diag.local_waited_in_flight);
                if pop_diag.deferred_no_slot {
                    ctx_clone.note_dial_deferred_no_slot();
                }
                ctx_clone.note_dial_controller_events(ev);

                let Some(sel) = selected else {
                    break;
                };
                let peer = sel.peer;

                if peer == own_hash || ctx_clone.has_session(&peer).await {
                    demand_hub.with_controller(|ctrl, now| ctrl.abort_selected(&sel, now));
                    if peer != own_hash {
                        ctx_clone.note_dial_skipped_has_session();
                        // Re-check buffers on `skipped_has_session` so messages queued
                        // concurrently with registration never stay stranded.
                        let _ = ctx_clone.flush_pending_if_session_ready(&peer).await;
                        let _ = ctx_clone.flush_transit_pending_if_session_ready(&peer).await;
                    }
                    continue;
                }

                // Soft transit dial backoff (`BudgetCancelled` streak or `no_candidate`)
                // applies only to Transit/Warmup; `Local` keeps its full 30 s chance.
                if sel.class != crate::context::DialClass::Local
                    && ctx_clone.is_transit_dial_backed_off(&peer)
                {
                    demand_hub.with_controller(|ctrl, now| ctrl.abort_selected(&sel, now));
                    ctx_clone.note_dial_skipped_soft_backoff();
                    continue;
                }

                if ctx_clone.profiles().is_unreachable(&peer).await {
                    demand_hub.with_controller(|ctrl, now| ctrl.abort_selected(&sel, now));
                    ctx_clone.note_dial_skipped_unreachable();
                    tracing::debug!(peer=?peer, "dial-on-demand: peer in unreachable backoff, skipping");
                    continue;
                }

                // Re-check live deadline after async profile admission before spawning.
                if matches!(
                    sel.class,
                    crate::context::DialClass::Local | crate::context::DialClass::Transit
                ) && ctx_clone.pending_deadline_bounds(&peer, sel.class).is_none()
                {
                    demand_hub.with_controller(|ctrl, now| ctrl.abort_selected(&sel, now));
                    ctx_clone.note_dial_dropped_expired(1);
                    continue;
                }

                tracing::debug!(peer = ?peer, class = ?sel.class, "dial-on-demand: connecting to peer");
                spawn_dial(
                    &mut dials,
                    peer,
                    sel.class,
                    sel.generation,
                    sel.budget,
                    sel.used_ssu2_quota,
                    &ctx_clone,
                    &netdb_clone,
                    &keys_clone,
                    &hooks,
                    &ssu2,
                    Some(sel.wait_ms),
                );
            }

            // 5. Independent 4 s maintenance sweep: purge expired buffers/demand and
            //    evaluate AIMD/Vegas windows even when NetDB is empty or scan is capped.
            let now_inst = tokio::time::Instant::now();
            if now_inst >= next_maint {
                next_maint = now_inst + std::time::Duration::from_secs(4);
                let purged = ctx_clone.purge_expired_pending_sends();
                if purged > 0 {
                    tracing::debug!(purged, "dial-on-demand: dropped expired queued messages");
                }
                let (pruned_demand, ev) = demand_hub.with_controller(|ctrl, now| {
                    let dropped = ctrl.prune_expired(now, |peer, class| {
                        ctx_clone.pending_deadline_bounds(peer, class)
                    });
                    let ev = ctrl.advance_time(now);
                    (dropped, ev)
                });
                ctx_clone.note_dial_dropped_expired(pruned_demand);
                ctx_clone.note_dial_controller_events(ev);
            }

            // 6. Periodic pre-emptive scan.
            let now = tokio::time::Instant::now();
            if now >= next_scan {
                let existing: std::collections::HashSet<[u8; 32]> =
                    ctx_clone.active_peers().await.into_iter().collect();
                let existing_count = existing.len();
                let scan_delay = if existing_count == 0 {
                    std::time::Duration::from_secs(5)
                } else {
                    std::time::Duration::from_secs(15)
                };
                next_scan = now + scan_delay;
                let dial_cap = ctx_clone.config().effective_session_dial_cap();
                let preemptively_capped = preemptive_dial_capped(existing_count, dial_cap);
                if preemptively_capped && !capped_announced {
                    capped_announced = true;
                    tracing::info!(
                        sessions = existing_count,
                        cap = dial_cap,
                        "session pool at cap: pre-emptive dialing paused (dial-on-demand only)"
                    );
                }
                // At the cap nothing will be scanned, so the snapshot future is
                // never polled; the previous code built the list of every 32-byte
                // key first and dropped it unused.
                let Some(all_peers) =
                    periodic_scan_keys(preemptively_capped, netdb_clone.snapshot_keys()).await
                else {
                    tracing::debug!(
                        sessions = existing_count,
                        cap = dial_cap,
                        "session dial cap reached; periodic dialing paused"
                    );
                    continue;
                };
                if all_peers.is_empty() {
                    tracing::debug!("no peers in NetDB, skipping session establishment");
                } else {
                    // The candidate list is built with priority: floodfill first, then by cost. Flags
                    // are (ssu2_ok, ntcp2_ok), and transport choice mirrors the reference priority
                    // rule (random 50/50 when both are usable).
                    let mut candidates: Vec<([u8; 32], u8, bool, bool)> = Vec::new(); // Each tuple is (key, priority, ssu2_ok, ntcp2_ok).
                    let mut stats_no_ntcp2 = 0usize;
                    let mut stats_no_host = 0usize;
                    let mut stats_no_port = 0usize;
                    let mut stats_no_key = 0usize;
                    let mut stats_bad_key = 0usize;
                    let mut stats_valid = 0usize;
                    let mut stats_ssu2 = 0usize;
                    let mut stats_ssu2_only = 0usize;
                    // Budgeted scan: only this many keys are deep-read per tick,
                    // and `scan_cursor` rotates so that every entry is eventually
                    // examined. Since, sessions, dials, profiles and NetDB entries
                    // share one key (the RouterHash), so the key filters apply to
                    // `k` directly.
                    let scan_len = all_peers.len().min(SESSION_SCAN_BUDGET);
                    let scan_start = scan_cursor % all_peers.len();
                    scan_cursor = (scan_start + scan_len) % all_peers.len();
                    let mut scanned = 0usize;
                    // One profile snapshot for the whole window instead of a mutex
                    // acquisition per key, and the cheap filters run before the
                    // NetDB is touched at all.
                    let unreachable = ctx_clone.profiles().unreachable_snapshot().await;
                    let mut batch_keys: Vec<[u8; 32]> = Vec::with_capacity(scan_len);
                    for i in 0..scan_len {
                        let k = all_peers[(scan_start + i) % all_peers.len()];
                        if k == own_hash || existing.contains(&k) {
                            continue;
                        }
                        scanned += 1;
                        // The reference unreachable rule: skip peers with recent connect failures for the
                        // 480 s unreachable interval.
                        if unreachable.contains(&k) {
                            continue;
                        }
                        batch_keys.push(k);
                    }
                    let batch_set: std::collections::HashSet<[u8; 32]> =
                        batch_keys.iter().copied().collect();
                    // One family and transport gate for the whole scan window,
                    // shared with `dial_peer` through the same collector.
                    let dial_caps = dial_family_caps(&ctx_clone, ssu2.as_ref());
                    // The read is scan-resistant: cold pre-emptive dial candidates decode
                    // straight from their compact wire buffers without evicting active peers from
                    // the NetDB hot cache.
                    for ri in netdb_clone.get_many_uncached(&batch_keys).await {
                        // The RouterHash `k` serves as the session identity.
                        let peer_pk = *ri.identity.ident_hash();
                        if !batch_set.contains(&peer_pk) {
                            // Every NetDB entry has to hash to the key under which it sits.
                            continue;
                        }
                        let is_floodfill = ri
                            .properties
                            .get("caps")
                            .map(|c| c.contains('f') || c.contains('F'))
                            .unwrap_or(false);
                        let min_cost = ri
                            .addresses
                            .iter()
                            .filter(|a| matches!(a.transport, i2p_core::router_info::Transport::NTCP2))
                            .map(|a| a.cost)
                            .min()
                            .unwrap_or(255);

                        // NTCP2 connectability: host, port, the 32-byte static key ('s') and the 16-byte
                        // IV ('i').
                        let ntcp2_addr = ri
                            .addresses
                            .iter()
                            .find(|a| matches!(a.transport, i2p_core::router_info::Transport::NTCP2));
                        let ntcp2_bits = ntcp2_addr.map(|a| {
                            (
                                a.host().map(|h| !h.is_empty() && h != "?").unwrap_or(false),
                                a.port().map(|p| p > 0).unwrap_or(false),
                                a.get_option("s")
                                    .and_then(|s| i2p_core::i2p_base64::decode(s).ok())
                                    .map(|b| b.len() == 32)
                                    .unwrap_or(false),
                                a.get_option("i")
                                    .and_then(|v| i2p_core::i2p_base64::decode(v).ok())
                                    .map(|b| b.len() == 16)
                                    .unwrap_or(false),
                            )
                        });
                        // Both transports use the unified candidate collector: all
                        // valid published records are considered, not only the
                        // first NTCP2 or SSU2 entry.
                        let dial_plan = collect_dial_candidates(&ri, dial_caps);
                        let ntcp2_ok = !dial_plan.ntcp2.is_empty();
                        let ssu2_ok = !dial_plan.ssu2.is_empty();

                        if !ntcp2_ok && !ssu2_ok {
                            match ntcp2_bits {
                                None => stats_no_ntcp2 += 1,
                                Some((h, p, k, _iv)) => {
                                    if !h {
                                        stats_no_host += 1;
                                    } else if !p {
                                        stats_no_port += 1;
                                    } else if !k {
                                        let has_key_opt = ntcp2_addr
                                            .map(|a| a.get_option("s").is_some())
                                            .unwrap_or(false);
                                        if has_key_opt {
                                            stats_bad_key += 1;
                                        } else {
                                            stats_no_key += 1;
                                        }
                                    } else {
                                        // Only the 'i' IV is missing or unusable.
                                        stats_no_port += 1;
                                    }
                                }
                            }
                            continue;
                        }
                        stats_valid += 1;
                        if ssu2_ok {
                            stats_ssu2 += 1;
                        }
                        let ssu2_only = ssu2_ok && !ntcp2_ok;
                        if ssu2_only {
                            stats_ssu2_only += 1;
                        }

                        // Priority: floodfill is 0, low cost is 1, high cost is 2.
                        let priority = if is_floodfill {
                            0u8
                        } else if min_cost <= 5 {
                            1u8
                        } else {
                            2u8
                        };
                        candidates.push((peer_pk, priority, ssu2_ok, ntcp2_ok));
                    }

                    // Dial-on-demand peers never reach this list: the request loop above dials them
                    // directly, ahead of the periodic scan and outside its batch.

                    // The candidates are sorted by priority, floodfills first and then low cost.
                    candidates.sort_by_key(|(_, p, _, _)| *p);

                    if candidates.is_empty() {
                        tracing::warn!(
                            total = all_peers.len(),
                            scanned,
                            no_ntcp2 = stats_no_ntcp2,
                            no_host = stats_no_host,
                            no_port = stats_no_port,
                            no_key = stats_no_key,
                            bad_key = stats_bad_key,
                            ssu2 = stats_ssu2,
                            "no candidate peers for session establishment - all peers filtered out"
                        );
                        continue;
                    } else {
                        tracing::info!(
                            total = all_peers.len(),
                            scanned,
                            valid = stats_valid,
                            ssu2 = stats_ssu2,
                            ssu2_only = stats_ssu2_only,
                            filtered = stats_no_ntcp2 + stats_no_host + stats_no_port + stats_no_key + stats_bad_key,
                            "found candidate peers for session establishment"
                        );
                    }

                    // Batch size: more aggressive when no sessions exist.
                    let batch_size = if existing_count == 0 {
                        candidates.len().min(8) // Up to 8 peers are tried when we have no sessions.
                    } else {
                        candidates.len().min(3)
                    };

                    // The dials of this pass then begin: the periodic scan never touches
                    // urgent reserve slots or runs while urgent demand is pending.
                    let mut started = 0usize;
                    for (peer_key, ..) in candidates.into_iter().take(batch_size) {
                        let start_info = demand_hub.with_controller(|ctrl, now| {
                            if ctrl.is_in_flight(&peer_key) || !ctrl.can_start_periodic_scan() {
                                return None;
                            }
                            Some(ctrl.note_periodic_scan_started(peer_key, now))
                        });
                        let Some((gen, budget, used_ssu2_quota)) = start_info else {
                            break;
                        };
                        spawn_dial(
                            &mut dials,
                            peer_key,
                            crate::context::DialClass::Warmup,
                            gen,
                            budget,
                            used_ssu2_quota,
                            &ctx_clone,
                            &netdb_clone,
                            &keys_clone,
                            &hooks,
                            &ssu2,
                            None,
                        );
                        started += 1;
                    }
                    if started < batch_size {
                        tracing::debug!(
                            started,
                            batch = batch_size,
                            "dial pool full; the rest of this scan is deferred"
                        );
                    }
                    // A summary of the pass is logged here.
                    let session_count = ctx_clone.session_count().await;
                    if session_count == 0 {
                        tracing::warn!(
                            netdb_size = all_peers.len(),
                            "no NTCP2 sessions established yet - peers may be behind NAT or unreachable"
                        );
                    } else {
                        tracing::info!(
                            session_count,
                            netdb_size = all_peers.len(),
                            "NTCP2 session establishment summary"
                        );
                    }
                }
            }

            // Park until a coalesced demand notification arrives, a dial finishes,
            // or the maintenance/scan timer fires.
            let next_wake = next_scan.min(next_maint);
            let wake_tick = tokio::time::sleep_until(next_wake);
            tokio::select! {
                _ = &mut hub_notified => {}
                Some(res) = dials.join_next(), if !dials.is_empty() => {
                    match res {
                        Ok(report) => {
                            let ev = demand_hub
                                .with_controller(|ctrl, now| ctrl.on_dial_finished(&report, now));
                            ctx_clone.note_dial_controller_events(ev);
                        }
                        Err(e) => {
                            tracing::warn!(?e, "session dial task failed");
                        }
                    }
                }
                _ = wake_tick => {}
            }
        }
    });
}

/// Session-pool housekeeping thresholds (live66 observation: the pool grew to
/// about 5.7k sessions, roughly the whole NetDB, and about 571 MB RSS; every
/// session has a pump task, socket buffers and, for SSU2, a 15 s keepalive that
/// keeps it alive indefinitely).
///
/// Pre-emptive dialing stops at `session_dial_cap` (dial-on-demand requests are
/// always served); the reaper trims idle SSU2 sessions above `session_max`. Both
/// read the live configuration through [`Config::effective_session_dial_cap`] and
/// [`Config::effective_session_max`], so an unset field and one cleared in the
/// console (`null`) take the same default; `0` disables the cap or the reaper.
/// NTCP2 sessions need no reaping: they self-close after 120 s without traffic,
/// following the reference NTCP2 session semantics.
#[cfg(test)]
const SESSION_REAP_BATCH: usize = 24;
#[cfg(test)]
const SESSION_REAP_MAX_BATCH: usize = 256;
#[cfg(test)]
const SESSION_REAP_FRESH_GUARD_SECS: u64 = 15;

#[cfg(test)]
fn reap_batch_size(over: usize) -> usize {
    if over == 0 {
        return 0;
    }
    let scaled = (over / 10).clamp(SESSION_REAP_BATCH, SESSION_REAP_MAX_BATCH);
    over.min(scaled)
}

#[cfg(test)]
fn select_reap_candidates(
    ranked: &[([u8; 32], u64)],
    now: u64,
    guard_secs: u64,
    batch: usize,
) -> Vec<[u8; 32]> {
    ranked
        .iter()
        .filter(|(_, last)| *last == 0 || now.saturating_sub(*last) >= guard_secs)
        .take(batch)
        .map(|(pk, _)| *pk)
        .collect()
}

/// Transport-neutral unified session-pool manager (`2Q Probation/Protected +
/// Utility/Cost + ResourcePressure guard`).
///
/// Manages both SSU2 and NTCP2 sessions using lock-free per-session activity
/// counters and active tunnel membership (pinning local first/last hops,
/// SSU2 introducers, and Proposal 168 bandwidth-reserved transit peers).
/// When `session_max == 0` (unlimited), trims truly idle probationary SSU2
/// sessions (matching NTCP2's natural 120 s idle close) and engages automatic
/// FD/RAM backpressure protection when host resources tighten.
fn spawn_session_reaper(
    tasks: &mut JoinSet<Result<()>>,
    ctx: &RouterContext,
    tunnel_mgr: &TunnelManager,
    ssu2: Option<ssu2::Ssu2Handle>,
    soft_nofile: u64,
) {
    let ctx = ctx.clone();
    let tunnel_mgr = tunnel_mgr.clone();
    tasks.spawn(async move {
        let mut jitter_seed: u64 = rand::random();
        let mut next_wait_secs = session_reaper::REAP_INTERVAL_NORMAL_SECS;
        let mut prev_mono = std::time::Instant::now();
        let mut prev_wall = std::time::SystemTime::now();
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(next_wait_secs)).await;
            jitter_seed = jitter_seed.wrapping_add(1);
            let now_mono = std::time::Instant::now();
            let now_wall = std::time::SystemTime::now();
            let mono_elapsed_secs = now_mono.duration_since(prev_mono).as_secs_f64();
            let wall_delta_secs = match now_wall.duration_since(prev_wall) {
                Ok(d) => d.as_secs_f64(),
                Err(e) => -e.duration().as_secs_f64(),
            };
            prev_mono = now_mono;
            prev_wall = now_wall;

            let now_secs = now_wall
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let soft_target = ctx.config().effective_session_max();
            // Flush lock-free SessionActivity byte, goodput, and backlog deltas
            // into PeerProfiles under a single mutex acquisition per tick.
            let traffic_deltas = ctx.drain_session_traffic_deltas(now_secs);
            if !traffic_deltas.is_empty() {
                ctx.profiles()
                    .sync_session_traffic_batch(&traffic_deltas)
                    .await;
            }
            let (pinned, transit_counts) = tunnel_mgr.reaper_tunnel_peers().await;
            let (candidates, ntcp2_count) =
                ctx.session_reaper_candidates(&pinned, &transit_counts);

            if let Some(drift_secs) =
                session_reaper::detect_clock_jump_secs(mono_elapsed_secs, wall_delta_secs)
            {
                let mut reset_ssu2 = 0usize;
                let mut reset_ntcp2 = 0usize;
                for c in &candidates {
                    match c.transport {
                        context::SessionTransport::Ssu2 => {
                            if let Some(ref ssu2) = ssu2 {
                                if ssu2
                                    .close_peer_sessions(
                                        &c.peer,
                                        i2p_transport_ssu2::transport::TERMINATION_REASON_NORMAL_CLOSE,
                                    )
                                    .await
                                {
                                    reset_ssu2 += 1;
                                }
                            }
                        }
                        context::SessionTransport::Ntcp2 => {
                            if ctx.close_ntcp2_session(&c.peer) {
                                reset_ntcp2 += 1;
                            }
                        }
                    }
                }
                tracing::warn!(
                    drift_secs = format_args!("{drift_secs:.1}"),
                    mono_elapsed_secs = format_args!("{mono_elapsed_secs:.1}"),
                    wall_delta_secs = format_args!("{wall_delta_secs:.1}"),
                    reset_ssu2,
                    reset_ntcp2,
                    "host suspend, VM pause/restore, or large clock jump detected: reset active transport sessions to establish fresh ephemeral keys and timestamps"
                );
                next_wait_secs = session_reaper::REAP_INTERVAL_NORMAL_SECS;
                continue;
            }
            // Keep idle NTCP2 sessions carrying live tunnels (local or transit)
            // alive across the 120 s NTCP2 idle cliff using a legal Padding-only
            // frame so live tunnels do not drop into `NoSessionTransit`.
            for c in &candidates {
                if c.transport == context::SessionTransport::Ntcp2
                    && (c.is_pinned || c.transit_tunnels > 0)
                    && c.idle_secs(now_secs) >= 75
                {
                    ctx.request_session_keepalive(&c.peer);
                }
            }
            let pressure = session_reaper::sample_resource_pressure(ntcp2_count, soft_nofile);
            let plan = session_reaper::plan_evictions(
                &candidates,
                soft_target,
                pressure,
                now_secs,
                jitter_seed,
            );

            ctx.set_session_pool_congestion_pct(plan.session_pool_congestion_pct);

            let mut closed_ssu2 = 0usize;
            let mut closed_ntcp2 = 0usize;
            for item in &plan.evictions {
                match item.transport {
                    context::SessionTransport::Ssu2 => {
                        if let Some(ref ssu2) = ssu2 {
                            if ssu2
                                .close_peer_sessions(
                                    &item.peer,
                                    i2p_transport_ssu2::transport::TERMINATION_REASON_IDLE_TIMEOUT,
                                )
                                .await
                            {
                                closed_ssu2 += 1;
                            }
                        }
                    }
                    context::SessionTransport::Ntcp2 => {
                        if ctx.close_ntcp2_session(&item.peer) {
                            closed_ntcp2 += 1;
                        }
                    }
                }
            }
            let closed = closed_ssu2 + closed_ntcp2;
            let sessions_after = ctx.session_count().await;
            next_wait_secs =
                session_reaper::next_reap_interval_secs(sessions_after, soft_target, &pressure);
            if closed > 0 || plan.session_pool_congestion_pct > 0 {
                tracing::info!(
                    closed,
                    closed_ssu2,
                    closed_ntcp2,
                    sessions = sessions_after,
                    soft_target,
                    next_wait_secs,
                    pinned = plan.pinned_count,
                    probation = plan.probation_count,
                    protected = plan.protected_count,
                    congestion_pct = plan.session_pool_congestion_pct,
                    fd_ratio = format_args!("{:.2}", pressure.fd_ratio),
                    mem_pressure = format_args!("{:.2}", pressure.mem_pressure),
                    "session reaper: unified 2Q utility/cost pass"
                );
            }
        }
    });
}


/// Periodically prunes expired tunnels.
fn spawn_tunnel_pruner(
    tasks: &mut JoinSet<Result<()>>,
    ctx: &RouterContext,
    tunnel_mgr: &TunnelManager,
) {
    let tunnels_clone = tunnel_mgr.clone();
    let ctx_clone = ctx.clone();
    tasks.spawn(async move {
        // The reference checks pending builds every second. With the 10 s build
        // timeout a 10 s tick stretched the effective lifetime to 10 to 20 s; a 2 s
        // tick keeps expiry inside the promised 10 to 12 s.
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(2));
        loop {
            interval.tick().await;
            let (p, a, i) = tunnels_clone
                .prune_expired_with_shutdown(
                    DEFAULT_PENDING_TUNNEL_MAX_AGE_MS,
                    DEFAULT_ACTIVE_TUNNEL_MAX_AGE_MS,
                    ctx_clone.profiles(),
                    ctx_clone.is_shutdown_requested(),
                )
                .await;
            if p > 0 || a > 0 || i > 0 {
                tracing::info!(
                    pruned_pending = p,
                    pruned_active = a,
                    pruned_inbound = i,
                    "tunnel pruning pass"
                );
            }
        }
    });
}

mod process_memory;
pub(crate) use process_memory::process_memory;


/// Live-byte accounting for the periodic resource report.
///
/// The question ("RSS grew 852 MB over 15 h while every collection stayed flat")
/// has exactly two answers: a collection the report does not count, or the
/// allocator holding pages it cannot return to the OS. Tracked live heap bytes next
/// to RSS separate them inside a single run.
///
/// Every allocation in the process passes through here, so the counters are split
/// onto separate cache lines and the high-water mark is only written when it
/// actually moves. The cost is one relaxed load per allocation, which is still a
/// rounding error beside the network and crypto work.
mod heap {
    use std::alloc::{GlobalAlloc, Layout};
    #[cfg(feature = "heap-tracking")]
    use std::sync::atomic::{AtomicIsize, AtomicUsize, Ordering::Relaxed};

    #[cfg(target_os = "linux")]
    static BACKEND: mimalloc::MiMalloc = mimalloc::MiMalloc;
    #[cfg(not(target_os = "linux"))]
    static BACKEND: std::alloc::System = std::alloc::System;

    #[cfg(feature = "heap-tracking")]
    const SHARDS: usize = 64;

    /// A signed counter alone on its own cache line. Sharding across 64 slots
    /// keyed by the caller's stack-pointer region eliminates cross-core MESI
    /// invalidation between Tokio worker threads while staying allocation-free,
    /// TLS-free, and identical across Windows, FreeBSD, and Linux.
    #[cfg(feature = "heap-tracking")]
    #[repr(align(64))]
    struct AlignedAtomicIsize(AtomicIsize);

    #[cfg(feature = "heap-tracking")]
    #[repr(align(64))]
    struct AlignedAtomicUsize(AtomicUsize);

    #[cfg(feature = "heap-tracking")]
    static LIVE_SHARDS: [AlignedAtomicIsize; SHARDS] =
        [const { AlignedAtomicIsize(AtomicIsize::new(0)) }; SHARDS];
    #[cfg(feature = "heap-tracking")]
    static PEAK: AlignedAtomicUsize = AlignedAtomicUsize(AtomicUsize::new(0));
    /// The live bytes held by allocations of [`BIG_ALLOC`] or more.
    #[cfg(feature = "heap-tracking")]
    static LIVE_BIG: AlignedAtomicUsize = AlignedAtomicUsize(AtomicUsize::new(0));
    /// The high-water mark reached by [`LIVE_BIG`].
    #[cfg(feature = "heap-tracking")]
    static PEAK_BIG: AlignedAtomicUsize = AlignedAtomicUsize(AtomicUsize::new(0));

    /// An allocation this large is a buffer someone built by hand (a serialized
    /// NetDB, a lease-set batch), not steady state. Tracking those separately names
    /// the transient that sets the heap high-water mark, the number RSS follows
    /// while the current heap stays flat.
    #[cfg(feature = "heap-tracking")]
    const BIG_ALLOC: usize = 4 * 1024 * 1024;

    /// Maps the current thread to a stable shard without touching TLS or OS APIs
    /// (both of which are unsafe/re-entrant inside `GlobalAlloc`). Each thread's
    /// stack lives in a distinct virtual address region, so hashing the upper bits
    /// of a stack local spreads workers cleanly across cache lines.
    #[cfg(feature = "heap-tracking")]
    #[inline(always)]
    fn shard_index() -> usize {
        let stack_anchor: usize = 0;
        let addr = (&stack_anchor as *const usize) as usize;
        #[cfg(target_pointer_width = "64")]
        let h = (addr >> 16).wrapping_mul(0x9e37_79b9_7f4a_7c15usize) >> 58;
        #[cfg(not(target_pointer_width = "64"))]
        let h = (addr >> 16).wrapping_mul(0x9e37_79b9usize) >> 26;
        h & (SHARDS - 1)
    }

    pub struct Tracking;

    #[cfg(feature = "heap-tracking")]
    impl Tracking {
        #[inline(always)]
        fn add(size: usize) {
            LIVE_SHARDS[shard_index()]
                .0
                .fetch_add(size as isize, Relaxed);
            if size >= BIG_ALLOC {
                let big = LIVE_BIG.0.fetch_add(size, Relaxed) + size;
                if big > PEAK_BIG.0.load(Relaxed) {
                    PEAK_BIG.0.fetch_max(big, Relaxed);
                }
            }
        }

        #[inline(always)]
        fn sub(size: usize) {
            LIVE_SHARDS[shard_index()]
                .0
                .fetch_sub(size as isize, Relaxed);
            if size >= BIG_ALLOC {
                LIVE_BIG.0.fetch_sub(size, Relaxed);
            }
        }
    }

    #[cfg(not(feature = "heap-tracking"))]
    impl Tracking {
        #[inline(always)]
        fn add(_size: usize) {}

        #[inline(always)]
        fn sub(_size: usize) {}
    }

    unsafe impl GlobalAlloc for Tracking {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            let p = unsafe { BACKEND.alloc(layout) };
            if !p.is_null() {
                Self::add(layout.size());
            }
            p
        }

        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            let p = unsafe { BACKEND.alloc_zeroed(layout) };
            if !p.is_null() {
                Self::add(layout.size());
            }
            p
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            unsafe { BACKEND.dealloc(ptr, layout) };
            Self::sub(layout.size());
        }

        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            let p = unsafe { BACKEND.realloc(ptr, layout, new_size) };
            if !p.is_null() {
                Self::sub(layout.size());
                Self::add(new_size);
            }
            p
        }
    }

    /// The bytes allocated so far and not yet freed, aggregated on demand from
    /// all 64 shards (also updating the observed high-water mark).
    #[cfg(feature = "heap-tracking")]
    pub fn live_bytes() -> usize {
        let mut total: i128 = 0;
        for shard in &LIVE_SHARDS {
            total += shard.0.load(Relaxed) as i128;
        }
        let live = if total <= 0 {
            0
        } else {
            total.min(usize::MAX as i128) as usize
        };
        if live > PEAK.0.load(Relaxed) {
            PEAK.0.fetch_max(live, Relaxed);
        }
        live
    }

    #[cfg(not(feature = "heap-tracking"))]
    pub fn live_bytes() -> usize {
        0
    }

    /// The high-water mark reached by [`live_bytes`].
    #[cfg(feature = "heap-tracking")]
    pub fn peak_bytes() -> usize {
        let _ = live_bytes();
        PEAK.0.load(Relaxed)
    }

    #[cfg(not(feature = "heap-tracking"))]
    pub fn peak_bytes() -> usize {
        0
    }

    /// The live bytes held in allocations of [`BIG_ALLOC`] or more, together with
    /// their peak.
    #[cfg(feature = "heap-tracking")]
    pub fn big_bytes() -> (usize, usize) {
        (LIVE_BIG.0.load(Relaxed), PEAK_BIG.0.load(Relaxed))
    }

    #[cfg(not(feature = "heap-tracking"))]
    pub fn big_bytes() -> (usize, usize) {
        (0, 0)
    }
}

#[global_allocator]
static GLOBAL_ALLOC: heap::Tracking = heap::Tracking;


/// Collects and logs one five-minute `router resources` line when INFO for
/// `i2p_router::metrics_view` is enabled.
///
/// The gate runs before [`RouterResourceSnapshot::capture`] on every firing: the
/// filter is reloadable at runtime, and a suppressed report must not walk the
/// router's locks and queues. The same snapshot is still collected for
/// `/api/status` and the diagnostic bundle independently of the log filter.
/// Returns whether a snapshot was collected.
async fn log_resource_report(
    ctx: &RouterContext,
    tunnel_mgr: &TunnelManager,
    netdb: &NetDb,
    destinations: &crate::dest::DestinationRegistry,
    pool_mgr: &crate::tunnel_pool::TunnelPoolManager,
    ssu2_handle: Option<&crate::ssu2::Ssu2Handle>,
) -> bool {
    if !tracing::enabled!(
        target: crate::metrics_view::RESOURCE_LOG_TARGET,
        tracing::Level::INFO
    ) {
        return false;
    }
    // The line comes from the same generator that `/api/status.resources` renders.
    // Every aggregate the console serves (queues, stream backlog, ECIES buckets,
    // build cohorts by direction and format, HTTP framing and keep-alive) is
    // therefore in the log as well.
    crate::metrics_view::RouterResourceSnapshot::capture(
        Some(ctx),
        Some(netdb),
        Some(tunnel_mgr),
        Some(pool_mgr),
        Some(destinations),
        ssu2_handle,
    )
    .await
    .log_resource_line();
    true
}

/// Periodic resource report (2026-11-04 post-mortem): RSS went from 432 MB to
/// 1.14 GB over 13 h while the counters we *do* log (NetDB 37.8 k to 46.5 k,
/// sessions 2.5 k to 3.1 k) grew only about 25 %, and nothing in the log could
/// tell a leak from fragmentation. One line every five minutes fixes that.
///
/// live149 added the two collections that were missing from the report:
/// `profiles` (one entry per peer ever seen, never evicted) and `remotes` (cached
/// lease sets per destination). With them the series can say which collection
/// tracks RSS instead of only that RSS grew.
fn spawn_resource_report(
    tasks: &mut JoinSet<Result<()>>,
    ctx: &RouterContext,
    tunnel_mgr: &TunnelManager,
    netdb: &NetDb,
    destinations: &crate::dest::DestinationRegistry,
    pool_mgr: &crate::tunnel_pool::TunnelPoolManager,
    ssu2_handle: Option<crate::ssu2::Ssu2Handle>,
) {
    let ctx_clone = ctx.clone();
    let tunnels_clone = tunnel_mgr.clone();
    let netdb_clone = netdb.clone();
    let destinations_clone = destinations.clone();
    let pool_clone = pool_mgr.clone();
    tasks.spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(300));
        ticker.tick().await; // The immediate first tick is skipped.
        loop {
            ticker.tick().await;
            log_resource_report(
                &ctx_clone,
                &tunnels_clone,
                &netdb_clone,
                &destinations_clone,
                &pool_clone,
                ssu2_handle.as_ref(),
            )
            .await;
        }
    });
}

/// UPnP port mapping maintenance: every 20 minutes the IGD is re-checked and the
/// TCP and UDP mappings are re-added if they are missing (the lease is permanent,
/// so nothing expires between checks). The discovered IGD is stored for the
/// shutdown path, which removes the mappings as the reference stop behaviour does.
fn spawn_upnp_maint(
    tasks: &mut JoinSet<Result<()>>,
    ctx: &RouterContext,
    state: std::sync::Arc<tokio::sync::Mutex<Option<external_ip::Igd>>>,
    enabled: bool,
    ports: (u16, u16),
) {
    let ctx_clone = ctx.clone();
    tasks.spawn(async move {
        if !enabled {
            return Ok(());
        }
        /// The reference `UPNP_PORT_FORWARDING_INTERVAL`.
        const INTERVAL: std::time::Duration = std::time::Duration::from_secs(20 * 60);
        let timeout = std::time::Duration::from_secs(4);
        loop {
            let igd = match external_ip::discover_igd(timeout).await {
                Ok(igd) => igd,
                Err(e) => {
                    tracing::debug!(?e, "UPnP maintenance: IGD discovery failed");
                    ctx_clone.set_upnp_status(external_ip::UpnpStatus::NotFound);
                    tokio::time::sleep(INTERVAL).await;
                    continue;
                }
            };
            if let Ok(std::net::IpAddr::V4(ip)) = external_ip::get_external_ip(&igd, timeout).await
            {
                if !external_ip::publishable_external_v4(ip) {
                    // The WAN address itself is an operator identifier: INFO and
                    // WARN stay anonymous, while DEBUG carries the value.
                    tracing::warn!(
                        "external IPv4 from UPnP is not globally routable (CGNAT or private WAN); not using it"
                    );
                    tracing::debug!(
                        %ip,
                        "external IPv4 from UPnP is not globally routable (CGNAT or private WAN); not using it"
                    );
                } else if ctx_clone.external_ip().await != Some(std::net::IpAddr::V4(ip)) {
                    tracing::info!("external IPv4 changed (UPnP)");
                    tracing::debug!(%ip, "external IPv4 changed (UPnP)");
                    ctx_clone
                        .set_external_ip_from(
                            Some(std::net::IpAddr::V4(ip)),
                            external_ip::Source::Upnp,
                        )
                        .await;
                }
            }
            let mut attempted = 0u32;
            let mut failed = 0u32;
            if let Some(host) = external_ip::local_ipv4().await {
                for (proto, port, what) in [
                    ("TCP", ports.0, "i2p-rs NTCP2"),
                    ("UDP", ports.1, "i2p-rs SSU2"),
                ] {
                    if port == 0 {
                        continue;
                    }
                    attempted += 1;
                    match external_ip::add_port_mapping(
                        &igd,
                        proto,
                        port,
                        port,
                        &host.to_string(),
                        what,
                        0,
                        timeout,
                    )
                    .await
                    {
                        Ok(external_ip::MappingOutcome::Added) => {
                            tracing::debug!(proto, port, "UPnP port mapping refreshed")
                        }
                        // The operator's own static rule already forwards this port. There is nothing to
                        // do and nothing to warn about.
                        Ok(external_ip::MappingOutcome::AlreadyMapped) => {
                            tracing::debug!(proto, port, "UPnP port already mapped (static rule)")
                        }
                        Err(e) => {
                            failed += 1;
                            tracing::warn!(proto, port, ?e, "UPnP port mapping refresh failed")
                        }
                    }
                }
            }
            ctx_clone.set_upnp_status(if attempted > 0 && failed == 0 {
                external_ip::UpnpStatus::Mapped
            } else {
                external_ip::UpnpStatus::Enabled
            });
            *state.lock().await = Some(igd);
            tokio::time::sleep(INTERVAL).await;
        }
    });
}

/// Congestion update scheduling: every 11 min (plus 0 to 130 s of jitter) the
/// congestion level is recomputed and caps `'D'`, `'E'` and `'G'` are published
/// when the state changed, which republishes our RouterInfo. The level now also
/// includes the forward queue's fill, and a state change shortens the next check to
/// about 30 s so that the caps follow the load quickly; the republication debounce
/// in `RouterContext::set_congestion` still guards the floodfills against spam.
fn spawn_congestion_maint(
    tasks: &mut JoinSet<Result<()>>,
    ctx: &RouterContext,
    tunnel_mgr: &TunnelManager,
) {
    let tunnels_clone = tunnel_mgr.clone();
    let ctx_clone = ctx.clone();
    tasks.spawn(async move {
        use i2p_core::router_info::Congestion;
        let mut short_next = false;
        loop {
            let wait = if short_next {
                std::time::Duration::from_secs(30)
            } else {
                let jitter = rand::random::<u64>() % 131;
                std::time::Duration::from_secs(11 * 60 + jitter)
            };
            tokio::time::sleep(wait).await;
            let max = ctx_clone.config().max_transit_tunnels;
            let c = if max == 0 {
                Congestion::RejectAll
            } else {
                let (items, _) = tunnels_clone.forward_queue_level();
                let level = crate::tunnel::effective_congestion_level(
                    tunnels_clone.transit_count().await,
                    max,
                    items,
                    crate::tunnel::FORWARD_QUEUE_MAX_TOTAL,
                )
                .max(u32::from(ctx_clone.session_pool_congestion_pct()));
                if level > crate::tunnel::CONGESTION_LEVEL_HIGH {
                    Congestion::High
                } else if level > crate::tunnel::CONGESTION_LEVEL_MEDIUM {
                    Congestion::Medium
                } else {
                    Congestion::Low
                }
            };
            short_next = ctx_clone.set_congestion(c).await;
            if short_next {
                tracing::info!(congestion = ?c, "router congestion state changed");
            }
        }
    });
}

/// Periodically manages tunnel pools, ensuring tunnel counts and pruning expired
/// tunnels.
fn spawn_tunnel_pool_manager(
    tasks: &mut JoinSet<Result<()>>,
    ctx: &RouterContext,
    tunnel_mgr: &TunnelManager,
    netdb: &NetDb,
    pool_mgr: &TunnelPoolManager,
    registry: dest::DestinationRegistry,
) {
    let ctx_clone = ctx.clone();
    let tunnels_clone = tunnel_mgr.clone();
    let netdb_clone = netdb.clone();
    let pools_clone = pool_mgr.clone();

    tasks.spawn(async move {
        // Pools for the currently hosted destinations are registered right away so that
        // their tunnels start filling in parallel with the peer wait below.
        let client_cfg = TunnelPoolConfig::client_from(ctx_clone.config().as_ref());
        let mut live = std::collections::HashSet::new();
        for (hash, entry) in registry.entries() {
            live.insert(hash);
            let pool = pools_clone
                .ensure_destination_pool(hash, client_cfg.clone())
                .await;
            // Only a non-publishing client pool may hibernate: `exploratory` and
            // published destinations keep their tunnels announced.
            pool.set_standby_capable(!entry.publish_leaseset);
        }
        // Startup delay: the NetDB is allowed to acquire peers and sessions are
        // allowed to establish before tunnel builds are attempted, which prevents
        // the "no peers available" warnings that occur when the router starts with
        // an empty NetDB. The wait is woken by the first peer or the first session
        // instead of polling on a flat 10 s grid. The periodic check stays as the
        // fallback, and the events are deliberately *not* wired into the deficit
        // wake-up: one event ends the gate once, and the pass behind it still runs
        // under the normal build budget and per-pool cap, so a burst of arriving
        // peers cannot turn into a build storm.
        pools_clone
            .await_startup_readiness(
                &ctx_clone,
                &netdb_clone,
                std::time::Duration::from_secs(10),
            )
            .await;
        tracing::info!("tunnel pool manager startup delay complete, beginning pool maintenance");

        // The reference pool management interval is 10 s (plus 0 to 4 s of jitter
        // per pool). One jittered sleep for all pools keeps the builds spread
        // instead of bunching up on a fixed 10.000 s grid, and a pool deficit cuts
        // the sleep short so that a replacement build (or a waking client pool)
        // never waits it out.
        let deficit_notify = pools_clone.deficit_notify();
        // `run_tunnel_tests` keeps its own 8.5 s floor: a burst of deficits must not turn
        // into a test storm.
        let mut last_tests = std::time::Instant::now();
        let mut first_pass = true;
        loop {
            if !first_pass {
                let sleep_ms = 8_500 + (rand::random::<u64>() % 4_001);
                tokio::select! {
                    _ = tokio::time::sleep(std::time::Duration::from_millis(sleep_ms)) => {}
                    _ = deficit_notify.notified() => {
                        // A page load fails several streams at once (and a waking proxy rings once per
                        // destination), so the burst is coalesced into a single maintenance pass.
                        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                    }
                }
            }
            first_pass = false;
            // Adaptive NetDB hot-cache capacity is kept aligned with the live session count
            // (it grows immediately and shrinks with 25% hysteresis).
            netdb_clone.set_active_sessions_hint(ctx_clone.session_count().await);
            // Destination pools are kept in sync with the registry: pools are registered for
            // new sessions and dropped for removed ones.
            let mut live = std::collections::HashSet::new();
            let client_cfg = TunnelPoolConfig::client_from(ctx_clone.config().as_ref());
            for (hash, entry) in registry.entries() {
                live.insert(hash);
                let pool = pools_clone
                    .ensure_destination_pool(hash, client_cfg.clone())
                    .await;
                pool.set_standby_capable(!entry.publish_leaseset);
            }
            let removed_pools = pools_clone.retain_destination_pools(&live).await;
            tunnels_clone.retire_pools(&removed_pools).await;
            // The router-level tunnel creation success rate is fed into the profile
            // organizer.
            ctx_clone
                .profiles()
                .set_creation_success_rate_percent(
                    tunnels_clone.creation_success_rate_percent().await,
                )
                .await;
            // Pool bookkeeping is synced with the tunnel manager (established versus failed
            // builds), and every pool is then ensured its configured tunnel counts.
            pools_clone.sync_all(&tunnels_clone, &ctx_clone).await;
            match pools_clone
                .ensure_all_pools(&ctx_clone, &tunnels_clone, &netdb_clone)
                .await
            {
                Ok((out, inbound)) => {
                    if out > 0 || inbound > 0 {
                        tracing::info!(
                            built_outbound = out,
                            built_inbound = inbound,
                            "tunnel pool maintenance"
                        );
                    }
                }
                Err(e) => {
                    tracing::warn!(?e, "tunnel pool maintenance failed");
                }
            }
            // Tunnel liveness tests: a test is sent through an outbound and inbound pair, and
            // dead tunnels are failed after repeated timeouts (never the last one). The tests
            // are throttled to at most once per 8.5 s so that deficit wake-ups cannot drive a
            // test storm.
            if last_tests.elapsed() >= std::time::Duration::from_millis(8_500) {
                last_tests = std::time::Instant::now();
                tunnels_clone.run_tunnel_tests(&ctx_clone).await;
            }
            // Expired tunnels are pruned from all pools.
            let (p_out, p_in) = pools_clone.prune_all().await;
            if p_out > 0 || p_in > 0 {
                tracing::info!(
                    pruned_outbound = p_out,
                    pruned_inbound = p_in,
                    "tunnel pool pruning"
                );
            }
        }
    });
}

/// A `v4`, `v6`, `v4+v6` or `none` label for a
/// [`crate::context::bind_families`] result.
fn families_label((v4, v6): (bool, bool)) -> &'static str {
    match (v4, v6) {
        (true, true) => "v4+v6",
        (true, false) => "v4",
        (false, true) => "v6",
        (false, false) => "none",
    }
}

/// An `addr (source)` or `none (source)` label for the startup summary.
fn address_label(addr: Option<std::net::IpAddr>, source: crate::external_ip::Source) -> String {
    match addr {
        Some(ip) => format!("{ip} ({})", source.as_str()),
        None => format!("none ({})", source.as_str()),
    }
}

/// A `host:port` label, bracketing an IPv6 literal (`:::2082` is unreadable).
fn endpoint_label(host: &str, port: u16) -> String {
    if host.trim().contains(':') && !host.trim().starts_with('[') {
        format!("[{}]:{port}", host.trim())
    } else {
        format!("{}:{port}", host.trim())
    }
}

/// Comma-separated local addresses of one family, or `none` when the machine has
/// no address of that family. These are the values a bind host may name.
fn local_addresses_label(local: &[std::net::IpAddr], v6: bool) -> String {
    let mut list: Vec<String> = local
        .iter()
        .filter(|ip| ip.is_ipv6() == v6)
        .map(ToString::to_string)
        .collect();
    list.sort();
    list.dedup();
    if list.is_empty() {
        "none".to_string()
    } else {
        list.join(",")
    }
}

/// Rejects a transport bind host that is not an address of this machine.
///
/// `ntcp2_bind_host` and `ssu2_bind_host` are the *listening* addresses, not the
/// addresses peers dial. A public IP there makes the OS refuse the bind
/// (`WSAEADDRNOTAVAIL` or `EADDRNOTAVAIL`); the public address belongs in
/// `external_ip` or `external_ip6`, and `advertise_direct = true` publishes it.
///
/// Only literals are checked: wildcards bind every interface, and a hostname is
/// resolved by the OS at bind time. An empty `local` (unsupported platform) skips
/// the check rather than rejecting every configuration.
fn validate_bind_hosts(cfg: &Config, local: &[std::net::IpAddr]) -> Result<()> {
    if local.is_empty() {
        return Ok(());
    }
    let mut bad = Vec::new();
    for (field, host) in [
        ("ntcp2_bind_host", cfg.ntcp2_bind_host.trim()),
        ("ssu2_bind_host", cfg.ssu2_bind_host.trim()),
    ] {
        let Ok(ip) = host.parse::<std::net::IpAddr>() else {
            continue;
        };
        if ip.is_unspecified() || local.contains(&ip) {
            continue;
        }
        bad.push(format!("{field}={ip}"));
    }
    if bad.is_empty() {
        return Ok(());
    }
    let mut usable: Vec<String> = local.iter().map(ToString::to_string).collect();
    usable.sort();
    usable.dedup();
    Err(anyhow::anyhow!(
        "{} cannot be bound: not an address of this machine (local addresses: {})",
        bad.join(", "),
        usable.join(", ")
    ))
    .context(
        "ntcp2_bind_host / ssu2_bind_host must be a local listen address \
         (0.0.0.0 or :: for every interface); the public address peers should \
         dial goes into external_ip / external_ip6 with advertise_direct = true",
    )
}

/// One block that states what the startup actually resolved to.
///
/// Five facts decide whether the router is reachable and how names resolve: the
/// external addresses and **where they came from**, the transport binds and the
/// address families each socket serves, the local addresses a bind host may name,
/// the SSU2 path MTU, and the address book. Previously they were spread over
/// separate `config loaded`, `external IPv4 detected via UPnP`, `SSU2 path MTU`
/// and `address book loaded` lines, so a firewalled router with a stale configured
/// address was easy to misread as published.
fn log_startup_summary(
    cfg: &Config,
    v4: (Option<std::net::Ipv4Addr>, crate::external_ip::Source),
    v6: (Option<std::net::Ipv6Addr>, crate::external_ip::Source),
    mtu4: usize,
    mtu6: usize,
    local: &[std::net::IpAddr],
    book: &crate::addressbook::AddressBook,
) {
    info!(
        v4 = %address_label(v4.0.map(std::net::IpAddr::V4), v4.1),
        v6 = %address_label(v6.0.map(std::net::IpAddr::V6), v6.1),
        advertise_direct = cfg.advertise_direct,
        "startup: external addresses (published only with advertise_direct, otherwise learned from peers)"
    );
    info!(
        ntcp2 = %endpoint_label(&cfg.ntcp2_bind_host, cfg.ntcp2_bind_port),
        ntcp2_families = families_label(crate::context::bind_families(&cfg.ntcp2_bind_host)),
        ssu2 = %endpoint_label(&cfg.ssu2_bind_host, cfg.ssu2_bind_port),
        ssu2_families = families_label(crate::context::bind_families(&cfg.ssu2_bind_host)),
        upnp = cfg.upnp_enabled,
        "startup: transport binds"
    );
    info!(
        v4 = %local_addresses_label(local, false),
        v6 = %local_addresses_label(local, true),
        "startup: local interface addresses (the only valid bind hosts; 0.0.0.0 / :: bind every interface)"
    );
    info!(
        mtu4,
        mtu6,
        published4 = ?crate::mtu::advertised(mtu4),
        published6 = ?crate::mtu::advertised(mtu6),
        "startup: SSU2 path MTU (ssu2_mtu4/6, else the interface; advertised only below 1500)"
    );
    info!(
        dir = %book.dir().display(),
        names = book.len(),
        enabled = cfg.addressbook_enabled,
        subscriptions = book
            .subscription_status(&cfg.addressbook_subscriptions)
            .len(),
        "startup: address book"
    );
}

/// Whether the *time-based* reseed trigger applies.
///
/// `ReseedManager::last_reseed_ms` lives in memory, so a freshly started process
/// always reports "never reseeded" and the hourly trigger fired on **every
/// launch**. Measured on 2026-11-26: a start with **40 534 routers and 2 167
/// floodfills** already loaded from `netdb.dat` still downloaded a full reseed
/// bundle, which was pure waste and the reason every restart in the logs opens
/// with `reseed needed, starting...`.
///
/// A start that loaded a healthy table has nothing to bootstrap, so the
/// never-reseeded case is ignored while the table is healthy. Everything else is
/// unchanged: a weak table still reseeds (through the count and floodfill
/// triggers, which do not consult this function), and once a process *has*
/// reseeded, the periodic trigger applies exactly as before.
///
fn time_reseed_applies(time_due: bool, ever_reseeded: bool, healthy: bool) -> bool {
    time_due && (ever_reseeded || !healthy)
}

/// Periodic reseed: a weak NetDB is refilled, and a long run re-checks the bundle
/// once an hour (see [`time_reseed_applies`] for the start-up case).
fn spawn_reseed_task(tasks: &mut JoinSet<Result<()>>, reseed_mgr: &ReseedManager, netdb: &NetDb) {
    let reseed = reseed_mgr.clone();
    let netdb_clone = netdb.clone();

    tasks.spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(300)); // The interval is five minutes.
        loop {
            interval.tick().await;
            let known_routers = netdb_clone.count().await;
            let threshold = reseed.config().await.threshold;
            // This mirrors `ReseedManager::reseed_due`, which the status API reports; a
            // change to the triggers must update both.
            let needs_by_count = reseed.needs_reseed_by_count(known_routers).await;
            // The reference start-up reseed trigger also covers a floodfill shortage
            // (`NETDB_MIN_FLOODFILLS` = 5).
            let floodfills = netdb_clone.floodfill_count().await;
            let needs_by_floodfills = floodfills < netdb_consts::MIN_FLOODFILLS;
            let healthy = !needs_by_count && !needs_by_floodfills;
            let needs_by_time = time_reseed_applies(
                reseed.needs_reseed().await,
                reseed.last_reseed_ms().await > 0,
                healthy,
            );
            if needs_by_count || needs_by_time || needs_by_floodfills {
                tracing::info!(
                    known_routers,
                    floodfills,
                    threshold,
                    "reseed needed, starting..."
                );

                match reseed.reseed().await {
                    Ok(routers) => {
                        let fetched = routers.len();
                        let before = netdb_clone.count().await;
                        // Verification happens before the table takes the body, off
                        // the Tokio worker pool so that a batch of 100+ RIs does
                        // not stall tunnel or transport tasks.
                        let (verified, dropped) = tokio::task::spawn_blocking(move || {
                            let mut verified = Vec::with_capacity(routers.len());
                            let mut dropped = 0usize;
                            for ri in routers {
                                match ri.verify_seal() {
                                    Some(sealed) => verified.push(sealed),
                                    None => dropped += 1,
                                }
                            }
                            (verified, dropped)
                        })
                        .await
                        .unwrap_or_else(|_| (Vec::new(), fetched));
                        if dropped > 0 {
                            tracing::warn!(
                                dropped,
                                "reseed: RouterInfo entries failed signature check; dropped"
                            );
                        }
                        for sealed in verified {
                            netdb_clone.insert(sealed).await;
                        }
                        let total = netdb_clone.count().await;
                        tracing::info!(
                            fetched,
                            net_new = total.saturating_sub(before),
                            total,
                            "reseed successful, adding to NetDB"
                        );
                    }
                    Err(e) => {
                        tracing::warn!(?e, "reseed failed");
                    }
                }
            }
        }
    });
}

/// Collects and logs one `peer profile stats` line when INFO for the crate root
/// target is enabled.
///
/// The gate runs before `active_peer_set` and `stats_with_active` on every timer
/// firing (including the immediate first tick): the filter is reloadable at
/// runtime, and the profile walk holds the profile mutex. Returns whether the stats
/// were collected.
async fn log_profile_stats(ctx: &RouterContext) -> bool {
    if !tracing::enabled!(target: ROUTER_LOG_TARGET, tracing::Level::INFO) {
        return false;
    }
    let active_peers = ctx.active_peer_set().await;
    let stats = ctx.profiles().stats_with_active(&active_peers).await;
    tracing::info!(
        target: ROUTER_LOG_TARGET,
        total_peers = stats.total_peers,
        connected = stats.connected_peers,
        reliable = stats.reliable_peers,
        tunnel_successes = stats.tunnel_successes,
        tunnel_failures = stats.tunnel_failures,
        avg_rtt_ms = stats.avg_rtt_ms,
        "peer profile stats"
    );
    true
}

/// Periodically logs peer-profile statistics (live `RouterProfile` data).
fn spawn_profiling_stats(tasks: &mut JoinSet<Result<()>>, ctx: &crate::context::RouterContext) {
    let ctx = ctx.clone();
    tasks.spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(120)); // The interval is two minutes.
        loop {
            interval.tick().await;
            log_profile_stats(&ctx).await;
        }
    });
}

/// Keeps the web console's `/api/status` snapshot fresh for live SSE viewers
/// (SSE-aware since, decoupled tasks since).
///
/// Two independent lightweight loops are spawned so that a slower full
/// `/api/status` collection never shifts the 1 Hz `bandwidth` chart cadence:
/// - 1 Hz `bandwidth` emitter (`publish_bandwidth_if_active`);
/// - 3 s full `/api/status` refresher (`refresh_status_snapshot_if_active`).
///
/// With no SSE subscriber both ticks do a single atomic read and zero work.
fn spawn_status_snapshot_refresh(tasks: &mut JoinSet<Result<()>>, web_console: &WebConsole) {
    let status_console = web_console.clone();
    tasks.spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(
            web_console::STATUS_SSE_INTERVAL_SECS,
        ));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            interval.tick().await;
            status_console.refresh_status_snapshot_if_active().await;
        }
    });
    let bw_console = web_console.clone();
    tasks.spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_millis(1000));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            interval.tick().await;
            bw_console.expire_and_freeze_due_diagnostics().await;
            bw_console.publish_bandwidth_if_active().await;
        }
    });
}

/// Periodically cleans up stale family entries.
fn spawn_families_cleanup(tasks: &mut JoinSet<Result<()>>, families_mgr: &FamiliesManager) {
    let families_clone = families_mgr.clone();
    tasks.spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(3600)); // The interval is one hour.
        loop {
            interval.tick().await;
            // Families not updated in 24 hours are pruned.
            families_clone.prune_older_than(24 * 60 * 60 * 1000).await;
            let count = families_clone.family_count().await;
            let members = families_clone.member_count().await;
            tracing::info!(families = count, members, "families cleanup");
        }
    });
}




/// Fixtures shared by the router's unit tests (the NetDB only takes sealed
/// RouterInfos, so every test body has to carry a real signature).
#[cfg(test)]
pub(crate) mod test_support {
    use i2p_core::destination::LocalDestination;
    use i2p_core::ed25519_dalek::SigningKey;
    use i2p_core::{RouterInfo, VerifiedRouterInfo};

    /// Seals an already signed fixture.
    pub(crate) fn seal(ri: RouterInfo) -> VerifiedRouterInfo {
        ri.verify_seal().expect("test fixture signature verifies")
    }

    /// Signs `ri` with `key` (which must match its identity's signing key).
    pub(crate) fn sign(ri: &mut RouterInfo, key: &SigningKey) {
        let canon = ri.canonical_bytes_without_sig();
        ri.signature = i2p_crypto::sign::sign_bytes(key, &canon);
    }

    /// A deterministic destination for fixtures that build an identity from a single
    /// byte and then need the matching private key.
    ///
    pub(crate) fn destination(seed: u8) -> LocalDestination {
        LocalDestination::from_secrets([seed; 32], [seed.wrapping_add(0x80); 32])
    }
}

#[cfg(test)]
mod tests;
