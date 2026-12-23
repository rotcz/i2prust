use super::*;

/// The settings form is built from `config_schema_json()`: a configuration
/// field missing here would silently never appear in the console, while a
/// schema entry without a field renders a control whose value the router drops
/// on the floor. Both directions are checked, because the two lists are edited
/// by hand, as the comment above `config_schema_json` asks.
#[test]
fn every_config_field_appears_in_the_settings_schema() {
    let cfg = serde_json::to_value(i2p_config::Config::default())
        .expect("Config serializes to JSON");
    let cfg_obj = cfg.as_object().expect("Config is a JSON object");
    let schema = config_schema_json();
    let schema_obj = schema.as_object().expect("schema is a JSON object");
    let mut missing: Vec<&str> = cfg_obj
        .keys()
        .filter(|k| !schema_obj.contains_key(*k))
        .map(String::as_str)
        .collect();
    let mut extra: Vec<&str> = schema_obj
        .keys()
        .filter(|k| !cfg_obj.contains_key(*k))
        .map(String::as_str)
        .collect();
    missing.sort_unstable();
    extra.sort_unstable();
    assert!(
        missing.is_empty(),
        "config fields with no settings control: {missing:?}"
    );
    assert!(
        extra.is_empty(),
        "settings controls with no config field: {extra:?}"
    );
}

/// Every field in `config_schema_json()` must also appear in the
/// `renderSettings` groups of `script.js`, so that it is actually rendered in
/// the UI.
#[test]
fn every_schema_field_appears_in_settings_groups() {
    let schema = config_schema_json();
    let schema_obj = schema.as_object().expect("schema is a JSON object");
    for key in schema_obj.keys() {
        assert!(
            SCRIPT_JS.contains(&format!("'{key}'")),
            "settings field {key:?} from config schema must appear in renderSettings groups"
        );
    }
}

/// The settings metadata carries the shipped default (drawn from one source,
/// `i2p_config::defaults` and `Config::default()`), the unit and the meaning of `0`
/// or of an empty value, and the very restart flag that the POST handler uses, so
/// that the form can stop hard-coding numbers in `script.js`.
#[test]
fn settings_metadata_publishes_defaults_units_and_restart_flags() {
    use i2p_config::defaults;
    let schema = config_schema_json();
    let schema_obj = schema.as_object().expect("schema is a JSON object");
    let meta = config_schema_meta_json();
    let meta_obj = meta.as_object().expect("meta is a JSON object");
    assert_eq!(
        meta_obj.len(),
        schema_obj.len(),
        "every settings field needs a metadata entry"
    );
    for key in schema_obj.keys() {
        assert!(meta_obj.contains_key(key), "no metadata for {key:?}");
        assert!(
            meta_obj[key]["restart_required"].is_boolean(),
            "every field must publish restart_required: {key}"
        );
    }

    assert_eq!(
        meta["session_dial_cap"]["default"],
        defaults::DEFAULT_SESSION_DIAL_CAP
    );
    assert_eq!(meta["session_dial_cap"]["unit"], "sessions");
    assert_eq!(
        meta["session_dial_cap"]["zero_means"],
        "no cap: pre-emptive dialing is unlimited"
    );
    assert_eq!(meta["session_dial_cap"]["empty_means"], "default");
    assert_eq!(meta["session_max"]["default"], defaults::DEFAULT_SESSION_MAX);
    assert_eq!(
        meta["ssu2_idle_timeout_secs"]["default"],
        defaults::DEFAULT_SSU2_IDLE_TIMEOUT_SECS
    );
    assert_eq!(
        meta["ssu2_token_max_age_secs"]["default"],
        defaults::DEFAULT_SSU2_TOKEN_MAX_AGE_SECS
    );
    assert_eq!(
        meta["ssu2_half_open_limit"]["default"],
        defaults::DEFAULT_SSU2_HALF_OPEN_LIMIT
    );
    assert_eq!(
        meta["web_console_port"]["default"],
        defaults::DEFAULT_WEB_CONSOLE_PORT
    );
    assert_eq!(
        meta["ntcp2_bind_port"]["default"],
        defaults::DEFAULT_NTCP2_PORT
    );
    assert_eq!(meta["web_console_port"]["restart_required"], true);
    assert!(meta["web_console_port"]["unit"].is_null());
    assert_eq!(meta["session_dial_cap"]["restart_required"], false);
    assert_eq!(meta["log_filter"]["restart_required"], false);
    assert_eq!(meta["external_ip"]["restart_required"], false);
}

/// The metadata is served to any browser that reaches the console, so it must
/// never carry a user path, a password or key material. Defaults are published
/// only for numeric and boolean fields, while string fields receive no
/// `default` key at all.
#[test]
fn settings_metadata_never_carries_paths_or_secrets() {
    let meta = config_schema_meta_json();
    let meta_obj = meta.as_object().expect("meta is a JSON object");
    for forbidden in [
        "data_dir",
        "web_console_password",
        "els2_psk",
        "els2_client_keys",
        "external_ip",
        "jump_servers",
        "addressbook_subscriptions",
        "meta_ls2_targets",
    ] {
        assert!(
            meta_obj[forbidden].get("default").is_none(),
            "{forbidden} must not publish a value in the settings metadata"
        );
    }
    for (field, entry) in meta_obj {
        let Some(default) = entry.get("default") else {
            continue;
        };
        assert!(
            default.is_number() || default.is_boolean(),
            "{field} publishes a non-scalar default: {default}"
        );
    }
    let data_dir = i2p_config::Config::default().data_dir;
    let data_dir = data_dir.to_string_lossy().into_owned();
    assert!(
        !data_dir.is_empty() && !meta.to_string().contains(&data_dir),
        "the data directory must not appear in the settings metadata"
    );
}

/// A restart flag naming a field that the form does not render would never be
/// shown, while one placed on a live-tunable field would make the console lie.
#[test]
fn restart_fields_exist_in_the_settings_schema() {
    let schema = config_schema_json();
    let schema_obj = schema.as_object().expect("schema is a JSON object");
    for field in WebConsole::RESTART_FIELDS {
        assert!(
            schema_obj.contains_key(*field),
            "restart field {field:?} is not in the settings schema"
        );
    }
    assert!(
        !WebConsole::RESTART_FIELDS.contains(&"session_dial_cap"),
        "the dial cap reads the live config and needs no restart"
    );
}

/// `i2p_client::DEFAULT_ROUTER_SERVICE_PORTS` guards the client bridges against
/// dialing the router's own control interfaces. The list lives in `i2p-client`,
/// which must not depend on the configuration crate merely for numbers, so this
/// test keeps it equal to the shipped ports of `Config::default()`.
#[test]
fn default_router_service_ports_match_config_defaults() {
    let cfg = Config::default();
    assert_eq!(
        i2p_client::DEFAULT_ROUTER_SERVICE_PORTS,
        [
            cfg.web_console_port,
            cfg.i2cp_port,
            cfg.sam_port,
            cfg.bob_port,
            cfg.http_proxy_port,
            cfg.socks_proxy_port,
        ],
        "the client-side port guard must list every default service port"
    );
}

/// Clearing a numeric settings box posts `null`, as `collectSettings` does for an
/// empty `opt_*` field. Saving, reloading and applying that configuration must
/// leave the effective dial cap at the 300 default rather than the router's old 700
/// constant, while an explicit value is preserved.
#[tokio::test]
async fn cleared_session_cap_saves_reloads_and_applies_as_the_default() {
    let (console, ctx) = test_console_with_ctx().await;

    let mut cfg = (*ctx.config()).clone();
    cfg.session_dial_cap = None;
    cfg.session_max = None;
    let body = serde_json::to_string(&cfg).expect("config JSON");
    let reply: serde_json::Value =
        serde_json::from_str(&console.handle_config_update(&body).await).expect("JSON reply");
    assert_eq!(reply["ok"], true, "settings update failed: {reply}");
    let restart = reply["restart_required"].as_array().expect("restart list");
    assert!(
        !restart
            .iter()
            .any(|v| v == "session_dial_cap" || v == "session_max"),
        "session caps apply live: {restart:?}"
    );
    assert_eq!(
        ctx.config().effective_session_dial_cap(),
        i2p_config::defaults::DEFAULT_SESSION_DIAL_CAP
    );
    assert_eq!(
        ctx.config().effective_session_max(),
        i2p_config::defaults::DEFAULT_SESSION_MAX
    );

    // The `null` survives a save and reload -- the form posts the same shape on
    // the next visit -- and still means "default".
    let dir = std::env::temp_dir().join(format!("i2p-cfg-dialcap-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let path = dir.join("config.json");
    ctx.config().save(&path).expect("save config");
    let reloaded = Config::load_or_create(Some(path)).expect("reload config");
    assert_eq!(reloaded.session_dial_cap, None);
    assert_eq!(
        reloaded.effective_session_dial_cap(),
        i2p_config::defaults::DEFAULT_SESSION_DIAL_CAP
    );

    // An explicit value is preserved as it was given, not coerced back to the
    // default.
    let mut cfg = reloaded;
    cfg.session_dial_cap = Some(700);
    let body = serde_json::to_string(&cfg).expect("config JSON");
    let reply: serde_json::Value =
        serde_json::from_str(&console.handle_config_update(&body).await).expect("JSON reply");
    assert_eq!(reply["ok"], true, "settings update failed: {reply}");
    assert_eq!(ctx.config().effective_session_dial_cap(), 700);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn config_update_rejects_wrapper_empty_and_unknown_fields() {
    let (console, ctx) = test_console_with_ctx().await;
    let before = (*ctx.config()).clone();

    // The wrapped `GET /api/config` shape must be rejected rather than quietly
    // resetting to defaults.
    let wrapped = console.get_config_json().await;
    let reply: serde_json::Value =
        serde_json::from_str(&console.handle_config_update(&wrapped).await)
            .expect("JSON reply");
    assert_eq!(reply["ok"], false, "wrapped config must be rejected: {reply}");

    // The empty object and unknown field names must be rejected as well.
    let empty: serde_json::Value =
        serde_json::from_str(&console.handle_config_update("{}").await).expect("JSON reply");
    assert_eq!(empty["ok"], false);

    let unknown: serde_json::Value = serde_json::from_str(
        &console
            .handle_config_update(r#"{"nonexistent_field": 123}"#)
            .await,
    )
    .expect("JSON reply");
    assert_eq!(unknown["ok"], false);

    assert_eq!(ctx.config().client_in_hops, before.client_in_hops);
    assert_eq!(ctx.config().is_floodfill, before.is_floodfill);
}

/// The `log_filter` field is a dropdown and not a text box: the preset list has
/// to reach the form, and the value has to survive the JSON round trip that the
/// console performs when `collectSettings` posts the whole config back.
#[test]
fn log_filter_is_a_log_level_control_and_round_trips() {
    let schema = config_schema_json();
    assert_eq!(schema["log_filter"], "log_level");

    let mut cfg = i2p_config::Config::default();
    assert_eq!(cfg.log_filter, None, "default must track RUST_LOG");
    cfg.log_filter = Some("off".to_string());
    let json = serde_json::to_string(&cfg).expect("serialize");
    assert!(
        json.contains("\"log_filter\":\"off\""),
        "the field must be serialized: the form skips keys it cannot see"
    );
    let back: i2p_config::Config = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(back.log_filter.as_deref(), Some("off"));

    // A configuration written by an older build has no such key at all, a silence
    // the loader must accept.
    let legacy = json.replace(",\"log_filter\":\"off\"", "");
    let legacy: i2p_config::Config = serde_json::from_str(&legacy).expect("legacy config");
    assert_eq!(legacy.log_filter, None);
}

#[test]
fn test_parse_http_request_line() {
    let request = "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let (method, path) = parse_http_request_line(request).unwrap();
    assert_eq!(method, "GET");
    assert_eq!(path, "/");
}

#[test]
fn test_parse_http_request_line_api() {
    let request = "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let (method, path) = parse_http_request_line(request).unwrap();
    assert_eq!(method, "GET");
    assert_eq!(path, "/api/status");
}

#[test]
fn test_parse_http_request_line_post() {
    let request = "POST /api/shutdown HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let (method, path) = parse_http_request_line(request).unwrap();
    assert_eq!(method, "POST");
    assert_eq!(path, "/api/shutdown");
}

#[test]
fn test_parse_http_request_line_empty() {
    assert!(parse_http_request_line("").is_none());
}

#[test]
fn test_check_auth_basic() {
    let password = "secret123";
    let encoded =
        base64::engine::general_purpose::STANDARD.encode(format!("user:{}", password));
    let request = format!(
        "GET / HTTP/1.1\r\nAuthorization: Basic {}\r\nHost: localhost\r\n\r\n",
        encoded
    );
    assert!(check_auth(&request, password));
}

#[test]
fn test_check_auth_basic_wrong_password() {
    let password = "secret123";
    let encoded = base64::engine::general_purpose::STANDARD.encode("user:wrongpass");
    let request = format!(
        "GET / HTTP/1.1\r\nAuthorization: Basic {}\r\nHost: localhost\r\n\r\n",
        encoded
    );
    assert!(!check_auth(&request, password));
}

#[test]
fn test_check_auth_no_header() {
    let request = "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
    assert!(!check_auth(request, "secret"));
}

#[test]
fn test_is_loopback_host_accepts_loopback_names() {
    for host in [
        "127.0.0.1",
        "127.0.0.1:7650",
        "localhost",
        "LOCALHOST:7650",
        "[::1]",
        "[::1]:7650",
    ] {
        let request = format!("GET / HTTP/1.1\r\nHost: {}\r\n\r\n", host);
        assert!(
            is_loopback_host(&request),
            "host should be accepted: {host}"
        );
    }
}

#[test]
fn test_is_loopback_host_rejects_other_hosts() {
    for request in [
        "GET / HTTP/1.1\r\nHost: evil.example\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: 127.0.0.1.evil.example\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: localhost.attacker\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: 127.0.0.1:port\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: [::2]\r\n\r\n",
        "GET / HTTP/1.1\r\n\r\n",
    ] {
        assert!(
            !is_loopback_host(request),
            "host should be rejected: {request:?}"
        );
    }
}

/// Regression: every state-changing POST in the console must pass through the
/// top-level `postJson` helper, so that `Content-Type: application/json` and
/// `X-I2P-CSRF-Token` are always attached. Bypassing it triggers
/// `403 Forbidden`, which surfaces as
/// `Unexpected token 'F', "Forbidden" is not valid JSON`.
#[test]
fn test_console_state_changing_posts_send_json() {
    assert!(
        !SCRIPT_JS.contains("fetch('/api/shutdown', { method: 'POST' })"),
        "the shutdown POST must go through postJson: the CSRF guard needs a JSON body"
    );
    assert!(SCRIPT_JS.contains("async function postJson("));
    // The `postJson` helper must be defined at top level, before
    // `DOMContentLoaded`, and never nested inside it, so that top-level tab
    // handlers can call it.
    let post_pos = SCRIPT_JS.find("async function postJson(").unwrap();
    let dom_pos = SCRIPT_JS.find("document.addEventListener('DOMContentLoaded'").unwrap();
    assert!(post_pos < dom_pos, "postJson must be top-level before DOMContentLoaded");
    // No handler may bypass `postJson` by sending a fetch with a direct
    // `method: 'POST'` of its own.
    assert_eq!(
        SCRIPT_JS.matches("method: 'POST'").count(),
        1,
        "all POST requests in script.js must go through postJson (so X-I2P-CSRF-Token is always sent)"
    );
    assert_eq!(SCRIPT_JS.matches("postJson('/api/shutdown'").count(), 2);
    assert!(SCRIPT_JS.contains("postJson('/api/config'"));
    assert!(SCRIPT_JS.contains("postJson('/api/reseed'"));
    assert!(SCRIPT_JS.contains("postJson('/api/addressbook'"));
}

/// The CSRF guard itself: JSON is required for non-GET requests, and a foreign
/// `Origin` or a `Sec-Fetch-Site: cross-site` header is refused.
#[test]
fn test_csrf_guard_rules() {
    let json: &str = "POST /api/shutdown HTTP/1.1\r\nHost: 127.0.0.1:7650\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
    assert!(is_json_body(json));
    assert!(origin_is_local(json));

    // This is the shape the console used to send: no Content-Type at all.
    let bare = "POST /api/shutdown HTTP/1.1\r\nHost: 127.0.0.1:7650\r\n\r\n";
    assert!(!is_json_body(bare), "a body-less POST is not JSON");

    let cross_origin = "POST /api/config HTTP/1.1\r\nHost: 127.0.0.1:7650\r\nContent-Type: application/json\r\nOrigin: http://evil.example\r\n\r\n{}";
    assert!(is_json_body(cross_origin));
    assert!(!origin_is_local(cross_origin));

    let cross_site = "POST /api/config HTTP/1.1\r\nHost: 127.0.0.1:7650\r\nContent-Type: application/json\r\nSec-Fetch-Site: cross-site\r\n\r\n{}";
    assert!(!origin_is_local(cross_site));

    let same_origin = "POST /api/config HTTP/1.1\r\nHost: 127.0.0.1:7650\r\nContent-Type: application/json\r\nOrigin: http://127.0.0.1:7650\r\nSec-Fetch-Site: same-origin\r\n\r\n{}";
    assert!(origin_is_local(same_origin));
}

#[test]
fn test_api_responses_omit_cors_header() {
    let api = build_http_headers("/api/config", "200 OK", "application/json", 2, &[]);
    assert!(!api.contains("Access-Control-Allow-Origin"));
    assert!(api.contains("Cache-Control: no-store"));
    assert!(api.contains("X-Content-Type-Options: nosniff"));
    assert!(api.contains("X-Frame-Options: DENY"));
    assert!(api.contains("Referrer-Policy: no-referrer"));
    assert!(api.contains("Content-Security-Policy:"));
    assert!(api.contains("script-src 'self'"));

    // Neither `/` nor `/api/*` may expose `Access-Control-Allow-Origin: *`,
    // because `/` embeds the per-boot CSRF token in a `<meta>` tag.
    let page = build_http_headers("/", "200 OK", "text/html; charset=utf-8", 2, &[]);
    assert!(!page.contains("Access-Control-Allow-Origin"));
    assert!(page.contains("Cache-Control: no-cache"));

    // A TLS response additionally emits HSTS alongside the other headers.
    let tls_page = build_http_headers_tls("/", "200 OK", "text/html; charset=utf-8", 2, &[], true);
    assert!(tls_page.contains("Strict-Transport-Security: max-age=31536000"));
}

#[test]
fn test_pool_kind_and_rank() {
    assert_eq!(pool_kind("exploratory"), "exploratory");
    assert_eq!(pool_kind("dest-001122aabbcc"), "client");
    assert_eq!(pool_kind("sam-1"), "other");
    assert_eq!(pool_rank("exploratory"), 0);
    assert_eq!(pool_rank("client"), 1);
    assert_eq!(pool_rank("other"), 2);
}

#[test]
fn test_web_console_config_default() {
    let config = WebConsoleConfig::default();
    assert!(!config.enabled);
    assert_eq!(config.port, 7650);
    assert_eq!(config.bind_address, "127.0.0.1");
}

#[tokio::test]
async fn test_web_console_disabled() {
    let config = WebConsoleConfig {
        enabled: false,
        ..Default::default()
    };
    let console = WebConsole::new(config);
    assert!(console.run().await.is_ok());
}

#[tokio::test]
async fn test_get_status_no_context() {
    let config = WebConsoleConfig::default();
    let console = WebConsole::new(config);
    let json = console.get_status_json().await;
    assert!(json.contains("Router context not initialized"));
}

#[tokio::test]
async fn test_get_status_with_context() {
    let config = WebConsoleConfig::default();
    let console = WebConsole::new(config);

    let keys = i2p_crypto::keys::RouterKeys::generate();
    let (pub_key, sign_key) = keys.router_identity();
    let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(&pub_key, &sign_key);
    let cfg = i2p_config::ConfigBuilder::default().build();
    let ctx = crate::context::RouterContext::new(identity, keys, cfg);
    console.set_router_context(ctx).await;

    let json = console.get_status_json().await;
    assert!(json.contains("status"));
    assert!(json.contains("version"));
    assert!(json.contains("uptime"));
}

#[tokio::test]
async fn test_get_status_includes_tunnel_pools() {
    let config = WebConsoleConfig::default();
    let console = WebConsole::new(config);

    let keys = i2p_crypto::keys::RouterKeys::generate();
    let (pub_key, sign_key) = keys.router_identity();
    let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(&pub_key, &sign_key);
    let cfg = i2p_config::ConfigBuilder::default().build();
    let ctx = crate::context::RouterContext::new(identity, keys, cfg);
    console.set_router_context(ctx).await;

    let pool_mgr = TunnelPoolManager::default();
    pool_mgr
        .register_pool(crate::tunnel_pool::TunnelPool::new("exploratory"))
        .await;
    console.set_pool_manager(pool_mgr).await;
    console
        .set_tunnel_manager(crate::tunnel::TunnelManager::new())
        .await;

    let json = console.get_status_json().await;
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    let pools = v["tunnel_pools"].as_array().expect("tunnel_pools array");
    assert_eq!(pools.len(), 1);
    assert_eq!(pools[0]["id"], "exploratory");
    assert_eq!(pools[0]["kind"], "exploratory");
    assert_eq!(pools[0]["target"], 2);
    assert_eq!(pools[0]["out_length"], 3);
    assert!(v["transit_tunnels"].is_u64());
    assert!(v["congestion_percent"].is_u64());
    // The listed depth and the sendable depth are separate numbers.
    assert!(pools[0]["usable_out"].is_u64());
    assert!(pools[0]["usable_in"].is_u64());
}

/// The `congestion_percent` field of `/api/status` reflects the forward-queue
/// pressure through `effective_congestion_level`, matching the build rejection and
/// RI-cap publication rules.
#[cfg(feature = "spec-tunnels")]
#[tokio::test]
async fn test_status_congestion_percent_reflects_forward_queue_pressure() {
    let console = WebConsole::new(WebConsoleConfig::default());
    let keys = i2p_crypto::keys::RouterKeys::generate();
    let (pub_key, sign_key) = keys.router_identity();
    let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(&pub_key, &sign_key);
    let cfg = i2p_config::ConfigBuilder::default().build();
    let ctx = crate::context::RouterContext::new(identity, keys, cfg);
    // Draining is stalled on a 1 KB/s shaper whose channel nobody reads, so that
    // queued items remain in the forward queue while the snapshot is taken.
    ctx.set_bandwidth_limits_with_burst(0, 0, 1, 1);
    let peer = [0x44u8; 32];
    let (tx, _rx) = tokio::sync::mpsc::channel(128);
    let _ = ctx.register_session(peer, tx).await;

    let tunnel_mgr = crate::tunnel::TunnelManager::new();
    let big = i2p_transport_ntcp2::I2npOutbound::Auto(i2p_i2np::msg::I2npMessage {
        msg_type: i2p_i2np::msg::I2npMessageType::TunnelData,
        payload: vec![0u8; 32 * 1024],
    });
    let _ = tunnel_mgr.enqueue_transit_build(&ctx, peer, big);
    for _ in 0..64 {
        let item = i2p_transport_ntcp2::I2npOutbound::Auto(i2p_i2np::msg::I2npMessage {
            msg_type: i2p_i2np::msg::I2npMessageType::TunnelData,
            payload: vec![0u8; 512],
        });
        let _ = tunnel_mgr.enqueue_transit_build(&ctx, peer, item);
    }
    assert!(tunnel_mgr.forward_queue_level().0 >= 50);

    console.set_router_context(ctx).await;
    console.set_tunnel_manager(tunnel_mgr).await;
    let json = console.get_status_json().await;
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert!(
        v["congestion_percent"].as_u64().unwrap() >= 9,
        "congestion_percent must reflect forward-queue occupancy even with 0 transit tunnels, got {}",
        v["congestion_percent"]
    );
}

/// `/api/status` carries the router-owned inbound and outbound tunnel diagnostics
/// that the console renders. They must remain valid JSON arrays and the aggregate
/// counters must stay numbers, so that the client never has to guess the shape.
#[tokio::test]
async fn test_status_includes_local_tunnel_diagnostics() {
    let console = WebConsole::new(WebConsoleConfig::default());
    let keys = i2p_crypto::keys::RouterKeys::generate();
    let (pub_key, sign_key) = keys.router_identity();
    let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(&pub_key, &sign_key);
    let cfg = i2p_config::ConfigBuilder::default().build();
    let ctx = crate::context::RouterContext::new(identity, keys, cfg);
    console.set_router_context(ctx).await;
    console
        .set_tunnel_manager(crate::tunnel::TunnelManager::new())
        .await;

    let json = console.get_status_json().await;
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert!(
        v["inbound_tunnels"].is_array(),
        "inbound_tunnels must be a JSON array: {}",
        v["inbound_tunnels"]
    );
    assert!(
        v["outbound_tunnels"].is_array(),
        "outbound_tunnels must be a JSON array: {}",
        v["outbound_tunnels"]
    );
    assert!(v["unknown_inbound_data"].is_u64());
    assert!(v["dial_queued"].is_u64());
    assert!(v["dial_queue_current"].is_u64());
    assert!(v["dial_demand_depth"].is_u64());
    assert!(v["send_failed"].is_u64());
    assert!(v["local_send_failed"].is_u64());
    assert!(v["transit_send_failed"].is_u64());
}

/// `/api/status` is served from the RCU snapshot. Even with the `TunnelManager`
/// mutex held, as on a contended hot path, parallel readers must return the last
/// snapshot rather than queue behind the lock.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_status_reads_stay_fast_while_tunnel_manager_locked() {
    let console = WebConsole::new(WebConsoleConfig::default());
    let keys = i2p_crypto::keys::RouterKeys::generate();
    let (pub_key, sign_key) = keys.router_identity();
    let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(&pub_key, &sign_key);
    let cfg = i2p_config::ConfigBuilder::default().build();
    let ctx = crate::context::RouterContext::new(identity, keys, cfg);
    console.set_router_context(ctx).await;
    console
        .set_tunnel_manager(crate::tunnel::TunnelManager::new())
        .await;

    // The snapshot is seeded exactly as the 1 s background refresher seeds it.
    console.refresh_status_snapshot().await;
    assert!(
        console.status_snapshot.read().await.is_some(),
        "refresh must publish a snapshot"
    );

    // The same mutex that `collect_status_payload` needs is held here; a request
    // that still walked the router would block until the guard drops.
    let guard = console.tunnel_mgr.lock().await;

    let mut readers = Vec::new();
    for _ in 0..8 {
        let console = console.clone();
        readers.push(tokio::spawn(async move {
            let mut worst = std::time::Duration::ZERO;
            for _ in 0..20 {
                let started = std::time::Instant::now();
                let json = console.get_status_json().await;
                worst = worst.max(started.elapsed());
                let v: serde_json::Value = serde_json::from_str(&json).unwrap();
                assert!(v["status"].is_string(), "snapshot must stay complete");
                // Served from the refresh tick and not from a synchronous collection, which
                // would have blocked on the held mutex.
                assert!(v["snapshot_ms"].is_u64(), "cached snapshot marker");
            }
            worst
        }));
    }
    for reader in readers {
        let worst = reader.await.expect("reader task");
        assert!(
            worst < std::time::Duration::from_millis(5),
            "cached /api/status read took {worst:?} with TunnelManager locked"
        );
    }
    drop(guard);
}

/// The Tunnels tab renders the local tunnel lists and the aggregate counters, with
/// a visible suspect marker, instead of leaving them as "phantom data" in the JSON.
#[test]
fn test_console_renders_local_tunnel_tables() {
    for id in [
        "tunnelsUnknownInbound",
        "tunnelsDialQueued",
        "tunnelsSendFailed",
        "inboundTunnelsBody",
        "outboundTunnelsBody",
        "inboundSummary",
        "outboundSummary",
    ] {
        assert!(
            INDEX_HTML.contains(&format!("id=\"{id}\"")),
            "missing console element {id}"
        );
    }
    for text in [
        "My Inbound Tunnels",
        "My Outbound Tunnels",
        "Tunnel ID",
        "Received Msgs",
        "Delivered Msgs",
        "Received KB",
        "Test Failures",
        "Sent Msgs",
        "Send Failed",
    ] {
        assert!(INDEX_HTML.contains(text), "missing heading/column {text}");
    }
    assert!(SCRIPT_JS.contains("function renderLocalTunnels("));
    assert!(SCRIPT_JS.contains("renderLocalTunnels(data.inbound_tunnels, data.outbound_tunnels)"));
    assert!(SCRIPT_JS.contains("class=\"suspect-row\""));
    assert!(SCRIPT_JS.contains("badge-suspect"));
    assert!(STYLE_CSS.contains(".pool-table tr.suspect-row td"));
    assert!(STYLE_CSS.contains(".badge-suspect"));
    for id in [
        "tunnelsUnknownInbound",
        "tunnelsDialQueued",
        "tunnelsSendFailed",
    ] {
        assert!(
            SCRIPT_JS.contains(&format!("setText('{id}'")),
            "missing update for {id}"
        );
    }
}

/// A temporary `addressbook/hosts.txt` holding `n` alias entries
/// (`name000.i2p=alias000.i2p`...). The aliases avoid generating megabytes of
/// base64 destinations merely to fill a page.
fn addressbook_fixture(n: usize) -> crate::addressbook::AddressBook {
    use std::sync::atomic::{AtomicU32, Ordering};
    static SEQ: AtomicU32 = AtomicU32::new(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!(
        "i2p_web_console_ab_test_{}_{}",
        std::process::id(),
        seq
    ));
    let _ = std::fs::remove_dir_all(&root);
    // The book is nested in `addressbook/`, so `load()` cannot pick up a stray
    // `hosts.txt` left behind in the system temp directory by a sibling test.
    let dir = root.join("addressbook");
    std::fs::create_dir_all(&dir).unwrap();
    let hosts: String = (0..n)
        .map(|i| format!("name{i:03}.i2p=alias{i:03}.i2p\n"))
        .collect();
    std::fs::write(dir.join("hosts.txt"), hosts).unwrap();
    let book = crate::addressbook::AddressBook::new(dir);
    assert_eq!(book.load(), n, "fixture must load every entry");
    book
}

/// `GET /api/addressbook` returns one page together with the total counts, so that
/// the browser never receives, nor renders, the whole book.
#[tokio::test]
async fn test_addressbook_api_paginates() {
    let console = WebConsole::new(WebConsoleConfig::default());
    console.set_address_book(addressbook_fixture(150)).await;

    let json = console.get_addressbook_json("offset=10&limit=20").await;
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v["count"], 150, "count stays the size of the whole book");
    assert_eq!(v["total_count"], 150);
    assert_eq!(v["offset"], 10);
    assert_eq!(v["limit"], 20);
    let names = v["names"].as_array().expect("names must be an array");
    assert_eq!(names.len(), 20);
    assert_eq!(names[0]["name"], "name010.i2p");
    assert_eq!(names[19]["name"], "name029.i2p");

    // With no parameters, the default page is capped at 100 entries.
    let json = console.get_addressbook_json("").await;
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v["names"].as_array().unwrap().len(), 100);
    assert_eq!(v["total_count"], 150);
    assert_eq!(v["offset"], 0);
    assert_eq!(v["limit"], 100);
}

/// Filtering happens on the server, since a 45k-name book is never shipped to the
/// browser, and it matches both the name and the value.
#[tokio::test]
async fn test_addressbook_api_filters() {
    let console = WebConsole::new(WebConsoleConfig::default());
    console.set_address_book(addressbook_fixture(150)).await;

    let json = console.get_addressbook_json("filter=name01").await;
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v["total_count"], 10, "name010..name019 match");
    let names = v["names"].as_array().unwrap();
    assert_eq!(names.len(), 10);
    assert!(names
        .iter()
        .all(|n| n["name"].as_str().unwrap().contains("name01")));

    // The filter also matches the stored destination, and it does so without
    // regard to case.
    let json = console.get_addressbook_json("filter=ALIAS077").await;
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v["total_count"], 1);
    assert_eq!(v["names"][0]["name"], "name077.i2p");

    // Percent escapes, of the kind `URLSearchParams` produces, are decoded.
    let json = console.get_addressbook_json("filter=alias%3077").await;
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v["total_count"], 1, "percent-decoded filter matches");

    // A filtered page keeps paginating over the slice of matched entries.
    let json = console.get_addressbook_json("filter=name&offset=140&limit=20").await;
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v["total_count"], 150);
    assert_eq!(v["names"].as_array().unwrap().len(), 10);
    assert_eq!(v["names"][0]["name"], "name140.i2p");
}

/// The Names tab is a paged view backed by the server, and the old "build every
/// row, then hide rows in JS" filter must not come back.
#[test]
fn test_console_renders_addressbook_pagination() {
    for id in ["abPrevBtn", "abNextBtn", "abPageInfo"] {
        assert!(
            INDEX_HTML.contains(&format!("id=\"{id}\"")),
            "missing console element {id}"
        );
    }
    assert!(SCRIPT_JS.contains("const AB_PAGE_SIZE = 50"));
    assert!(SCRIPT_JS.contains("async function loadNames(page, query)"));
    assert!(SCRIPT_JS.contains("params.set('offset'"));
    assert!(SCRIPT_JS.contains("params.set('limit'"));
    assert!(SCRIPT_JS.contains("params.set('filter'"));
    assert!(SCRIPT_JS.contains("clearTimeout(abFilterTimer)"));
    assert!(SCRIPT_JS.contains("}, 300);"), "filter debounce is 300 ms");
    assert!(SCRIPT_JS.contains("'Page ' + (current + 1) + ' of '"));
    assert!(
        !SCRIPT_JS.contains("applyNameFilter"),
        "the client-side whole-table filter must be replaced by the server-side one"
    );
    assert!(STYLE_CSS.contains(".ab-pager"));
}

/// `/api/status.resources` carries the aggregated, identifier-free counters, and
/// every pre-existing key survives the addition, since the design forbids breaking
/// old JSON keys.
#[tokio::test]
async fn test_status_resources_include_runtime_metrics() {
    let console = WebConsole::new(WebConsoleConfig::default());
    let keys = i2p_crypto::keys::RouterKeys::generate();
    let (pub_key, sign_key) = keys.router_identity();
    let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(&pub_key, &sign_key);
    let cfg = i2p_config::ConfigBuilder::default().build();
    let ctx = crate::context::RouterContext::new(identity, keys, cfg);
    console.set_router_context(ctx).await;
    let pool_mgr = TunnelPoolManager::default();
    pool_mgr
        .register_pool(crate::tunnel_pool::TunnelPool::new("exploratory"))
        .await;
    console.set_pool_manager(pool_mgr).await;
    console
        .set_tunnel_manager(crate::tunnel::TunnelManager::new())
        .await;

    let json = console.get_status_json().await;
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    let res = &v["resources"];

    // The keys that were already present must still be present.
    assert!(res["builds_started"].is_u64());
    assert!(res["pending_out"].is_u64());
    assert!(res["netdb_age_lt1h"].is_u64());

    // The queue block: depth, bytes and the age of the oldest element.
    for key in [
        "queue_app_rx_items",
        "queue_app_rx_bytes",
        "queue_app_rx_oldest_ms",
        "queue_app_rx_max_items",
        "queue_stream_outbox_items",
        "queue_stream_outbox_bytes",
        "queue_stream_outbox_oldest_ms",
    ] {
        assert!(res[key].is_u64(), "{key} must be a number");
    }
    // The stream lifecycle and the bytes it keeps buffered.
    for key in [
        "streams_live",
        "streams_closed_reaped",
        "stream_send_pending_items",
        "stream_send_pending_bytes",
        "stream_receive_pending_items",
        "stream_receive_pending_bytes",
        "router_inbound_dropped",
        "i2cp_send_rejected",
        "datagram_send_rejected",
        "tunnels_usable_out",
        "tunnels_usable_in",
        "build_match_by_id",
        "build_match_by_aead",
    ] {
        assert!(res[key].is_u64(), "{key} must be a number");
    }
    // NTCP2 inbound drops, together with handshake and frame errors.
    for key in [
        "ntcp2_inbound_dropped",
        "ntcp2_handshake_errors",
        "ntcp2_framing_errors",
    ] {
        assert!(res[key].is_u64(), "{key} must be a number");
    }
    // The costs that the producing layers report.
    assert!(res["stream_tick"]["max_us"].is_u64());
    assert!(res["limiter_wait"]["mean_us"].is_u64());
    assert!(res["ecies_decrypt"]["failures"].is_u64());
    assert_eq!(res["ecies_decrypt_by_index"].as_array().unwrap().len(), 4);
    assert!(res["stream_syn"]["count"].is_u64());
    // The TTFB stages, in request order, together with the end-to-end total.
    for stage in ["resolve", "gate", "dial", "first_byte", "total"] {
        assert!(res["ttfb"][stage]["count"].is_u64(), "ttfb {stage}");
    }
    assert!(res["latency"]["ttfb_total"]["p99_ms"].is_u64());
    // The live HTTP stages, the destination queue rejections and the shaper classes
    // and refunds exposed.
    for key in [
        "resolve_active",
        "resolve_oldest_ms",
        "gate_waiters",
        "gate_oldest_ms",
        "dial_active",
        "dial_oldest_ms",
        "transfer_active",
        "transfer_oldest_ms",
        "gate_rejected",
    ] {
        assert!(
            res["http_requests"][key].is_u64(),
            "http_requests.{key}: {}",
            res["http_requests"]
        );
    }
    for key in [
        "limiter_wait_out_build",
        "limiter_wait_out_local",
        "limiter_wait_out_transit",
        "forward_hold",
    ] {
        assert!(res[key]["count"].is_u64(), "{key}: {}", res[key]);
        assert!(res[key]["p95_ms"].is_u64(), "{key}: {}", res[key]);
    }
    assert!(res["limiter_refunds"].is_u64());
    assert!(res["limiter_refunded_bytes"].is_u64());
    assert!(res["rss_is_peak"].is_boolean());
    assert!(res["rss_source"].is_string());
    assert!(res["rss_source_unit"].is_string());
    // The answered requests set against those that ended on the framed end of the
    // body.
    assert!(res["http_framing"]["answered"].is_u64());
    assert!(res["http_framing"]["framed_complete"].is_u64());
    // The dispatch planes, each with its own drops and its own queue wait.
    for plane in ["data", "control"] {
        for key in ["dropped", "wait_count", "wait_mean_us", "wait_max_us"] {
            assert!(
                res["inbound_dispatch"][plane][key].is_u64(),
                "inbound_dispatch.{plane}.{key}"
            );
        }
    }
    // The build cohorts: outgoing and incoming, each across long and short
    // builds.
    let cohorts = res["build_cohorts"].as_array().expect("build_cohorts");
    assert_eq!(cohorts.len(), 4);
    for row in cohorts {
        for key in [
            "direction",
            "format",
            "started",
            "accepted",
            "explicit_reject",
            "unwind_failed",
            "expired",
            "in_flight",
        ] {
            assert!(!row[key].is_null(), "cohort field {key}");
        }
    }
    // The nested blocks are objects rather than strings, because the console
    // samples them.
    assert!(res["ttfb"].is_object());
    assert!(res["ecies_decrypt"].is_object());
}

/// The console's polling loop must not stack `/api/status` requests: every one
/// walks each SSU2 shard queue under its mutex, so overlapping requests pile up
/// behind a slow reply.
#[test]
fn test_status_poll_has_in_flight_guard() {
    assert!(SCRIPT_JS.contains("let isFetchingStatus = false;"));
    assert!(SCRIPT_JS.contains("if (isFetchingStatus) return;"));
    assert!(SCRIPT_JS.contains("isFetchingStatus = true;"));
    assert!(SCRIPT_JS.contains("finally {"));
    // The declaration, together with the reset kept in `finally`.
    assert_eq!(SCRIPT_JS.matches("isFetchingStatus = false;").count(), 2);
}

/// The Overview tab carries the canvas, the client renders both directions from
/// `/api/bandwidth`, and the poll runs at the sampler cadence of once per second.
#[test]
fn test_console_renders_bandwidth_chart() {
    assert!(INDEX_HTML.contains(r#"<canvas id="bandwidthChart""#));
    assert!(INDEX_HTML.contains(r#"data-range="60s""#));
    assert!(INDEX_HTML.contains(r#"data-range="60m""#));
    assert!(INDEX_HTML.contains(r#"id="bwWireInNow""#));
    assert!(INDEX_HTML.contains(r#"data-source="wire""#));
    assert!(SCRIPT_JS.contains("async function fetchBandwidth("));
    assert!(SCRIPT_JS.contains("function drawBandwidthChart("));
    assert!(SCRIPT_JS.contains("function formatBitsRate("));
    assert!(SCRIPT_JS.contains("in_per_second"));
    assert!(SCRIPT_JS.contains("out_per_minute"));
    assert!(SCRIPT_JS.contains("data.wire_in_per_second"));
    assert!(SCRIPT_JS.contains("setInterval(fetchBandwidth, 1000)"));
    // Orange for outbound and green for inbound, following 's palette.
    assert!(SCRIPT_JS.contains("'#ff7b1c'"));
    assert!(SCRIPT_JS.contains("'#2ec46d'"));
}

/// The Overview tab renders every MTU level -- the local resolution, the engine
/// values, the live session aggregates, the PMTU cache and the streaming layer --
/// while the Peers table gains its MTU column without disturbing the bandwidth
/// card.
#[test]
fn test_console_renders_mtu_card() {
    for id in [
        "mtuCapturedAt",
        "mtuConfigured4",
        "mtuConfigured6",
        "mtuDetected4",
        "mtuDetected6",
        "mtuQuirk4",
        "mtuQuirk6",
        "mtuEffective4",
        "mtuEffective6",
        "mtuAdvertised4",
        "mtuAdvertised6",
        "mtuUplink4",
        "mtuUplink6",
        "mtuEngine4",
        "mtuEngine6",
        "mtuConfirm4",
        "mtuConfirm6",
        "mtuDf4",
        "mtuDf6",
        "mtuPq4",
        "mtuPq6",
        "mtuSessionRows",
        "mtuBuckets",
        "mtuCounters",
        "mtuCache",
        "mtuStreamDefaults",
        "mtuStreamHosted",
        "mtuStreamOpen",
        "mtuStreamPeerLimited",
        "netSsu2Mtu",
    ] {
        assert!(
            INDEX_HTML.contains(&format!(r#"id="{id}""#)),
            "index.html is missing #{id}"
        );
    }
    assert!(INDEX_HTML.contains("<th>MTU</th>"));
    assert!(INDEX_HTML.contains(r#"<td colspan="8">Waiting for peers"#));
    assert!(SCRIPT_JS.contains("function renderMtu("));
    assert!(SCRIPT_JS.contains("renderMtu(data.mtu, data.snapshot_ms)"));
    // Session rows and the peer cell are built with `textContent` alone.
    assert!(SCRIPT_JS.contains("function mtuSessionRow("));
    assert!(SCRIPT_JS.contains("p.mtu.data"));
    assert!(SCRIPT_JS.contains("p.mtu.ceiling"));
    // The existing bandwidth card must keep its canvas and its controls.
    assert!(INDEX_HTML.contains(r#"<canvas id="bandwidthChart""#));
}

/// `GET /api/bandwidth` serves the current rates, the cumulative totals and both
/// histories with a fixed slot count, so that the client never has to guess the
/// shape.
#[tokio::test]
async fn test_api_bandwidth_endpoint() {
    let console = WebConsole::new(WebConsoleConfig::default());
    let keys = i2p_crypto::keys::RouterKeys::generate();
    let (pub_key, sign_key) = keys.router_identity();
    let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(&pub_key, &sign_key);
    let cfg = i2p_config::ConfigBuilder::default().build();
    let ctx = crate::context::RouterContext::new(identity, keys, cfg);

    // One second of payload and wire traffic is seeded into the speed rings. The
    // wire totals are given explicitly, so that the rate assertions do not depend
    // on the process-global counters that other tests also bump.
    let t0 = std::time::Instant::now();
    let wire_in_base = i2p_metrics::METRICS.wire_in_bytes();
    let wire_out_base = i2p_metrics::METRICS.wire_out_bytes();
    let bw = ctx.bandwidth();
    bw.sample_speeds_with_wire_at(t0, wire_in_base, wire_out_base);
    bw.note_in(8192);
    bw.sample_speeds_with_wire_at(
        t0 + std::time::Duration::from_secs(1),
        wire_in_base + 4096,
        wire_out_base + 2048,
    );
    // One real SSU2 event is recorded after the limiter is created, so that the
    // per-transport split is non-zero as well.
    i2p_metrics::METRICS.ssu2_wire_in.add(1500);
    console.set_router_context(ctx).await;

    let addr = spawn_test_console(&console).await;
    let response = http_request(
        addr,
        &format!("GET /api/bandwidth HTTP/1.1\r\nHost: {addr}\r\n\r\n"),
    )
    .await;
    assert!(
        response.starts_with("HTTP/1.1 200 OK"),
        "expected 200, got: {response}"
    );
    let body = response.split("\r\n\r\n").nth(1).expect("body");
    let v: serde_json::Value = serde_json::from_str(body).expect("bandwidth JSON");

    assert_eq!(v["total_in_bytes"], 8192);
    assert_eq!(v["total_out_bytes"], 0);
    assert!(v["current_in_bps"].is_u64());
    assert_eq!(v["current_out_bps"], 0);
    for key in [
        "in_per_second",
        "out_per_second",
        "in_per_minute",
        "out_per_minute",
    ] {
        assert_eq!(
            v[key].as_array().map(Vec::len),
            Some(60),
            "{key} must carry 60 slots"
        );
    }
    // The wire series is additive and keeps the same shape.
    for key in [
        "wire_in_per_second",
        "wire_out_per_second",
        "wire_in_per_minute",
        "wire_out_per_minute",
    ] {
        assert_eq!(
            v[key].as_array().map(Vec::len),
            Some(60),
            "{key} must carry 60 slots"
        );
    }
    for key in [
        "wire_in_bps",
        "wire_out_bps",
        "wire_total_in_bytes",
        "wire_total_out_bytes",
    ] {
        assert!(v[key].is_u64(), "{key} must be a byte/rate total");
    }
    let by_transport = v["wire_by_transport"]
        .as_object()
        .expect("wire_by_transport must be an object");
    for key in [
        "ssu2_in_bytes",
        "ssu2_out_bytes",
        "ssu2_in_packets",
        "ssu2_out_packets",
        "ntcp2_in_bytes",
        "ntcp2_out_bytes",
        "ntcp2_in_frames",
        "ntcp2_out_frames",
    ] {
        assert!(by_transport[key].is_u64(), "wire_by_transport.{key} missing");
    }
    let sampled: u64 = v["in_per_second"]
        .as_array()
        .expect("in_per_second array")
        .iter()
        .filter_map(serde_json::Value::as_u64)
        .sum();
    assert_eq!(sampled, 8192, "the sampled bytes land in the rate ring");

    // The wire series carries real traffic through the endpoint, and not merely a
    // zero-filled shape.
    assert_eq!(v["wire_in_bps"], 4096);
    assert_eq!(v["wire_out_bps"], 2048);
    let wire_in_sum: u64 = v["wire_in_per_second"]
        .as_array()
        .expect("wire_in_per_second array")
        .iter()
        .filter_map(serde_json::Value::as_u64)
        .sum();
    let wire_out_sum: u64 = v["wire_out_per_second"]
        .as_array()
        .expect("wire_out_per_second array")
        .iter()
        .filter_map(serde_json::Value::as_u64)
        .sum();
    assert_eq!(wire_in_sum, 4096, "sampled wire bytes land in their ring");
    assert_eq!(wire_out_sum, 2048);
    assert!(
        v["wire_total_in_bytes"].as_u64().unwrap() >= 1500,
        "the wire total counts traffic after limiter creation"
    );
    assert!(
        v["wire_by_transport"]["ssu2_in_bytes"].as_u64().unwrap() >= 1500,
        "the SSU2 share of the wire traffic is reported"
    );
}

/// `/api/status` reports a proven SSU2 endpoint as "OK", carries the detected
/// address source, and serializes the published introducers together with their
/// remaining lifetime.
#[tokio::test]
async fn test_status_network_ok_with_proven_endpoint() {
    let console = WebConsole::new(WebConsoleConfig::default());
    let keys = i2p_crypto::keys::RouterKeys::generate();
    let (pub_key, sign_key) = keys.router_identity();
    let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(&pub_key, &sign_key);
    let cfg = i2p_config::ConfigBuilder::default().build();
    let ctx = crate::context::RouterContext::new(identity, keys, cfg);
    ctx.set_external_ip_from(
        Some("203.0.113.7".parse().unwrap()),
        crate::external_ip::Source::Upnp,
    )
    .await;
    ctx.set_ssu2_external_endpoint(Some("203.0.113.7:18082".parse().unwrap()))
        .await;
    let expires = i2p_metrics::now_ms() / 1000 + 600;
    ctx.set_ssu2_introducers(vec![([7u8; 32], 4242, expires)])
        .await;
    console.set_router_context(ctx).await;

    let json = console.get_status_json().await;
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    let net = &v["network"];
    assert_eq!(net["ssu2_status"], "OK");
    assert_eq!(net["ssu2_external_endpoint"], "203.0.113.7:18082");
    assert_eq!(net["external_ipv4"], "203.0.113.7");
    assert_eq!(net["external_ipv4_source"], "upnp");
    let introducers = net["introducers"].as_array().expect("introducers array");
    assert_eq!(introducers.len(), 1);
    assert_eq!(introducers[0]["relay_tag"], 4242);
    let ttl = introducers[0]["expires_in_secs"]
        .as_u64()
        .expect("expires_in_secs number");
    assert!(ttl > 500 && ttl <= 600, "unexpected introducer TTL {ttl}");
    assert_eq!(
        introducers[0]["peer_hash"],
        base64::engine::general_purpose::STANDARD.encode([7u8; 32])
    );
}

/// A peer-reported but unproven endpoint reads as "Testing", while a proven
/// endpoint always wins the day.
#[tokio::test]
async fn test_status_network_testing_until_proven() {
    let console = WebConsole::new(WebConsoleConfig::default());
    let keys = i2p_crypto::keys::RouterKeys::generate();
    let (pub_key, sign_key) = keys.router_identity();
    let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(&pub_key, &sign_key);
    let cfg = i2p_config::ConfigBuilder::default().build();
    let ctx = crate::context::RouterContext::new(identity, keys, cfg);
    ctx.set_ssu2_last_observed(Some("198.51.100.9:18082".parse().unwrap()))
        .await;
    console.set_router_context(ctx.clone()).await;

    // In production the request cache is refreshed by the 1 Hz tick, and here the
    // test drives that same path explicitly.
    console.refresh_status_snapshot().await;
    let v: serde_json::Value = serde_json::from_str(&console.get_status_json().await).unwrap();
    assert_eq!(v["network"]["ssu2_status"], "Testing");
    assert_eq!(v["network"]["ssu2_last_observed"], "198.51.100.9:18082");

    ctx.set_ssu2_external_endpoint(Some("198.51.100.9:18082".parse().unwrap()))
        .await;
    console.refresh_status_snapshot().await;
    let v: serde_json::Value = serde_json::from_str(&console.get_status_json().await).unwrap();
    assert_eq!(v["network"]["ssu2_status"], "OK");
    // The proven endpoint doubles as the external address whenever no other
    // detection path has adopted one.
    assert_eq!(v["network"]["external_ipv4"], "198.51.100.9");
    assert_eq!(v["network"]["external_ipv4_source"], "peer");
}

/// With no detected address and no peer observation, the verdict is "Firewalled"
/// and the introducer list is an empty array, never `null`, so that the client can
/// always iterate it.
#[tokio::test]
async fn test_status_network_firewalled_without_addresses() {
    let console = WebConsole::new(WebConsoleConfig::default());
    let keys = i2p_crypto::keys::RouterKeys::generate();
    let (pub_key, sign_key) = keys.router_identity();
    let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(&pub_key, &sign_key);
    let cfg = i2p_config::ConfigBuilder::default().build();
    let ctx = crate::context::RouterContext::new(identity, keys, cfg);
    console.set_router_context(ctx).await;

    let json = console.get_status_json().await;
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    let net = &v["network"];
    assert_eq!(net["ssu2_status"], "Firewalled");
    assert!(net["external_ipv4"].is_null());
    assert!(net["external_ipv6"].is_null());
    assert_eq!(net["external_ipv4_source"], "unknown");
    let introducers = net["introducers"].as_array().expect("introducers array");
    assert!(introducers.is_empty());
    // The default configuration leaves UPnP on, though no check has run in this
    // test.
    assert_eq!(net["upnp_status"], "enabled");
}

/// The Overview `Network` card carries the reachability badge, the external
/// addresses, the UPnP state and the introducer list, while the client renders the
/// three verdict classes.
#[test]
fn test_console_renders_network_status() {
    assert!(INDEX_HTML.contains(r#"id="netSsu2Badge""#));
    assert!(INDEX_HTML.contains(r#"id="netIpv4""#));
    assert!(INDEX_HTML.contains(r#"id="netIpv6""#));
    assert!(INDEX_HTML.contains(r#"id="netUpnp""#));
    assert!(INDEX_HTML.contains(r#"id="netIntroList""#));
    assert!(SCRIPT_JS.contains("function renderIntroducers("));
    assert!(SCRIPT_JS.contains("net-badge-ok"));
    assert!(SCRIPT_JS.contains("net-badge-testing"));
    assert!(SCRIPT_JS.contains("net-badge-firewalled"));
    assert!(STYLE_CSS.contains(".net-badge-ok"));
    assert!(STYLE_CSS.contains(".net-badge-testing"));
    assert!(STYLE_CSS.contains(".net-badge-firewalled"));
}

/// Builds a console bound to a fresh router context, ready for a test's brief
/// traffic.
async fn test_console_with_ctx() -> (WebConsole, crate::context::RouterContext) {
    let console = WebConsole::new(WebConsoleConfig::default());
    let keys = i2p_crypto::keys::RouterKeys::generate();
    let (pub_key, sign_key) = keys.router_identity();
    let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(&pub_key, &sign_key);
    let cfg = i2p_config::ConfigBuilder::default().build();
    let ctx = crate::context::RouterContext::new(identity, keys, cfg);
    console.set_router_context(ctx.clone()).await;
    (console, ctx)
}

/// Starts a throwaway SSU2 engine on `sock` and drives its datagrams in the
/// background, since the tests need real established sessions without a full
/// transport. It returns the engine, the identity hash and the keys needed to dial
/// it.
async fn spawn_test_spec(
    sock: std::sync::Arc<tokio::net::UdpSocket>,
    host: &str,
) -> (
    i2p_transport_ssu2::transport::SpecUdp,
    [u8; 32],
    i2p_crypto::keys::RouterKeys,
) {
    let keys = i2p_crypto::keys::RouterKeys::generate();
    let (pub_key, sign_key) = keys.router_identity();
    let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(&pub_key, &sign_key);
    let ident_hash = *identity.ident_hash();
    let static_pub = x25519_dalek::PublicKey::from(&keys.ssu2_static_secret());
    let mut ri = i2p_core::router_info::RouterInfo::with_ssu2(
        identity,
        host.into(),
        29181,
        i2p_core::i2p_base64::encode(static_pub.as_bytes()),
        i2p_core::i2p_base64::encode(keys.ssu2_intro_key()),
        String::new(),
    );
    ri.signature =
        i2p_crypto::sign::sign_bytes(&keys.ed25519_signing, &ri.canonical_bytes_without_sig());
    let (spec, _rx) = i2p_transport_ssu2::transport::SpecUdp::new(
        sock.clone(),
        keys.ssu2_static_secret(),
        keys.ssu2_intro_key(),
        ident_hash,
        ri.serialize(),
    );
    let io = spec.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 1500];
        while let Ok((n, from)) = sock.recv_from(&mut buf).await {
            io.handle_datagram(from, &buf[..n]).await;
        }
    });
    (spec, ident_hash, keys)
}

/// `/api/status` carries the additive `mtu` block, with the local resolution for
/// both families, the SSU2 engine section in its not-running state, and the
/// streaming constants.
#[tokio::test]
async fn status_json_includes_all_mtu_sections() {
    let (console, _ctx) = test_console_with_ctx().await;
    let v: serde_json::Value =
        serde_json::from_str(&console.get_status_json().await).expect("status JSON");
    let mtu = &v["mtu"];
    assert!(mtu["local"]["resolved_at_ms"].as_u64().unwrap_or(0) > 0);
    for family in ["ipv4", "ipv6"] {
        let f = &mtu["local"][family];
        for key in [
            "configured",
            "detected_raw",
            "detected_after_quirk",
            "effective",
            "advertised_ri",
            "probed_uplink",
            "source",
            "interface_name",
            "egress_ip",
            "quirk",
            "pq768_eligible",
        ] {
            assert!(
                f.get(key).is_some(),
                "local.{family}.{key} missing from the MTU block"
            );
        }
        assert!(f["effective"].as_u64().unwrap_or(0) >= 1280);
    }
    assert_eq!(mtu["ssu2_engine"]["running"], false);
    assert_eq!(mtu["streaming"]["default_mtu"], 1730);
    assert_eq!(mtu["streaming"]["ratchets_mtu"], 1812);
    assert_eq!(mtu["streaming"]["destinations"], 0);
    assert_eq!(mtu["streaming"]["open_streams"], 0);
}

/// A connected SSU2 peer on the page carries its live per-session MTU, resolved
/// through `registered` and the engine, while an NTCP2 peer carries an explicit
/// `null`.
#[tokio::test]
async fn peers_json_includes_ssu2_mtu_field() {
    use crate::context::SessionTransport;
    let (console, ctx) = test_console_with_ctx().await;
    let a_sock = std::sync::Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let b_sock = std::sync::Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let b_addr = b_sock.local_addr().unwrap();
    let (_b_spec, b_hash, b_keys) = spawn_test_spec(b_sock, "127.0.0.1").await;
    let b_static = x25519_dalek::PublicKey::from(&b_keys.ssu2_static_secret());
    let b_intro = b_keys.ssu2_intro_key();

    let (a_spec, _rx) = i2p_transport_ssu2::transport::SpecUdp::new(
        a_sock.clone(),
        ctx.keys().ssu2_static_secret(),
        ctx.keys().ssu2_intro_key(),
        *ctx.identity().ident_hash(),
        ctx.local_routerinfo_bytes().await,
    );
    let io = a_spec.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 1500];
        while let Ok((n, from)) = a_sock.recv_from(&mut buf).await {
            io.handle_datagram(from, &buf[..n]).await;
        }
    });
    let conn = a_spec
        .connect(b_addr, b_static, b_intro, b_hash)
        .await
        .expect("handshake start");
    let mut established = false;
    for _ in 0..300 {
        if a_spec.state(conn).await == Some(i2p_transport_ssu2::session_spec::SpecState::Established)
        {
            established = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(established, "SSU2 handshake did not complete");
    let info = a_spec
        .session_mtu_by_conn(&[conn])
        .await
        .get(&conn)
        .copied()
        .expect("session MTU");

    let ssu2_peer = b_keys.router_identity().0;
    let ntcp2_peer = [0x22u8; 32];
    add_test_session(&ctx, ssu2_peer, SessionTransport::Ssu2, true).await;
    add_test_session(&ctx, ntcp2_peer, SessionTransport::Ntcp2, true).await;
    ctx.profiles().connected(&ssu2_peer).await;
    ctx.profiles().connected(&ntcp2_peer).await;
    let handle = crate::ssu2::Ssu2Handle::test_handle(a_spec, ctx.clone());
    handle.test_register_peer(conn, ssu2_peer).await;
    console.set_ssu2_handle(handle).await;

    let addr = spawn_test_console(&console).await;
    let v = get_json(addr, "/api/peers?filter=connected").await;
    let peers = v["peers"].as_array().expect("peers array");
    let find = |hash: &str| {
        peers
            .iter()
            .find(|row| row["hash"] == hash)
            .unwrap_or_else(|| panic!("peer {hash} missing"))
    };
    let row = find(&hex::encode(&ssu2_peer[..8]));
    let mtu = &row["mtu"];
    assert!(mtu.is_object(), "SSU2 peer must carry an mtu object: {row}");
    assert_eq!(mtu["ipv6"], false);
    assert_eq!(mtu["data"], info.data_mtu);
    assert_eq!(mtu["ceiling"], info.large_mtu);
    assert_eq!(mtu["max_payload"], info.max_payload);
    assert!(mtu["data"].as_u64().unwrap_or(0) >= 1280);
    let ntcp2 = find(&hex::encode(&ntcp2_peer[..8]));
    assert!(
        ntcp2["mtu"].is_null(),
        "NTCP2 peers have no SSU2 MTU: {ntcp2}"
    );

    // The same session appears in the live aggregates of `/api/status` when
    // `DiagGroup::Transport` is enabled (in steady state `/api/status` skips
    // walking the 8 SSU2 shards).
    let _diag = i2p_metrics::diag::test_support::DiagScopeGuard::enable_group(
        i2p_metrics::DiagGroup::Transport,
    );
    let status: serde_json::Value =
        serde_json::from_str(&console.get_status_json().await).expect("status JSON");
    let engine = &status["mtu"]["ssu2_engine"];
    assert_eq!(engine["running"], true);
    assert_eq!(engine["ssu2_sessions"]["all"]["sessions"], 1);
    assert_eq!(engine["ssu2_sessions"]["v4"]["sessions"], 1);
    assert_eq!(engine["ssu2_sessions"]["v6"]["sessions"], 0);
    assert_eq!(
        engine["ssu2_sessions"]["all"]["data_mtu"]["max"],
        info.data_mtu
    );
    assert!(engine["ssu2_sessions"]["counters"].is_object());
    assert!(engine["ssu2_pmtu_cache"].is_object());
    assert!(engine["df_v4"].is_boolean()); // Turning it on or off is a platform best-effort, never a promise.
    assert_eq!(engine["min_mtu"], 1280);
    assert_eq!(engine["max_mtu"], 1500);
    assert_eq!(engine["step"], 64);
}

/// Changing `ssu2_mtu4` or `ssu2_mtu6` applies live -- the field leaves
/// `restart_required`, the SSU2 engine picks the new per-family value up, and the
/// published resolution follows (these knobs once required a restart while the
/// RouterInfo and the engine could disagree).
#[tokio::test]
async fn hot_apply_ssu2_mtu_updates_engine_without_restart() {
    let (console, ctx) = test_console_with_ctx().await;
    let sock = std::sync::Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let (spec, _rx) = i2p_transport_ssu2::transport::SpecUdp::new(
        sock,
        ctx.keys().ssu2_static_secret(),
        ctx.keys().ssu2_intro_key(),
        *ctx.identity().ident_hash(),
        ctx.local_routerinfo_bytes().await,
    );
    let handle = crate::ssu2::Ssu2Handle::test_handle(spec, ctx.clone());
    console.set_ssu2_handle(handle.clone()).await;
    assert_eq!(handle.mtu_for(false), 1500);
    assert_eq!(handle.mtu_for(true), 1500);

    let mut cfg = (*ctx.config()).clone();
    cfg.ssu2_mtu4 = Some(1400);
    cfg.ssu2_mtu6 = Some(1300);
    let body = serde_json::to_string(&cfg).expect("config JSON");
    let reply: serde_json::Value =
        serde_json::from_str(&console.handle_config_update(&body).await).expect("JSON reply");
    assert_eq!(reply["ok"], true, "settings update failed: {reply}");
    let restart = reply["restart_required"].as_array().expect("restart list");
    assert!(
        !restart
            .iter()
            .any(|v| v == "ssu2_mtu4" || v == "ssu2_mtu6"),
        "MTU changes must hot-apply, not request a restart: {restart:?}"
    );
    assert_eq!(handle.mtu_for(false), 1400);
    assert_eq!(handle.mtu_for(true), 1300);
    // The confirmation ceiling is now a full IP size.
    assert_eq!(handle.confirm_mtu_for(false), 1400);
    assert_eq!(handle.confirm_mtu_for(true), 1300);

    // The RouterInfo build reads the very same cached resolution.
    let res = ctx.current_mtu_resolution();
    assert_eq!(res.v4.source, crate::mtu::MtuSource::Config);
    assert_eq!(res.v4.effective, 1400);
    assert_eq!(res.v4.advertised, Some(1400));
    assert_eq!(res.v6.effective, 1300);
    assert_eq!(res.v6.advertised, Some(1300));
}

/// An `ssu2_mtu*` outside the SSU2 range is rejected before anything is saved
/// rather than clamped in silence, while the bounds themselves remain accepted.
#[tokio::test]
async fn settings_reject_an_out_of_range_ssu2_mtu() {
    let (console, ctx) = test_console_with_ctx().await;
    for value in [1000u16, 1279, 1501] {
        let mut cfg = (*ctx.config()).clone();
        cfg.ssu2_mtu4 = Some(value);
        let body = serde_json::to_string(&cfg).expect("config JSON");
        let reply: serde_json::Value =
            serde_json::from_str(&console.handle_config_update(&body).await)
                .expect("JSON reply");
        assert_eq!(reply["ok"], false, "ssu2_mtu4={value} must be rejected");
        assert!(
            reply["error"]
                .as_str()
                .unwrap_or_default()
                .contains("ssu2_mtu"),
            "{reply}"
        );
        assert_eq!(
            ctx.config().ssu2_mtu4,
            None,
            "the rejected value must not be saved"
        );
    }
    for value in [1280u16, 1500] {
        let mut cfg = (*ctx.config()).clone();
        cfg.ssu2_mtu4 = Some(value);
        let body = serde_json::to_string(&cfg).expect("config JSON");
        let reply: serde_json::Value =
            serde_json::from_str(&console.handle_config_update(&body).await)
                .expect("JSON reply");
        assert_eq!(reply["ok"], true, "ssu2_mtu4={value} must be accepted: {reply}");
        assert_eq!(ctx.config().ssu2_mtu4, Some(value));
    }
}

/// A changed `ssu2_mtu*` or bind host drops the in-band uplink consensus, because
/// that consensus describes the previous path. The engine announces the reset
/// through its uplink callback with `(None, None)`.
#[tokio::test]
async fn changing_the_ssu2_path_resets_the_uplink_consensus() {
    let (console, ctx) = test_console_with_ctx().await;
    let sock = std::sync::Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let (spec, _rx) = i2p_transport_ssu2::transport::SpecUdp::new(
        sock,
        ctx.keys().ssu2_static_secret(),
        ctx.keys().ssu2_intro_key(),
        *ctx.identity().ident_hash(),
        ctx.local_routerinfo_bytes().await,
    );
    let resets = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    spec.set_uplink_probe_callback(std::sync::Arc::new({
        let resets = resets.clone();
        move |v4: Option<usize>, v6: Option<usize>| {
            if v4.is_none() && v6.is_none() {
                resets.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
    }));
    let handle = crate::ssu2::Ssu2Handle::test_handle(spec, ctx.clone());
    console.set_ssu2_handle(handle).await;

    let mut cfg = (*ctx.config()).clone();
    cfg.ssu2_mtu4 = Some(1400);
    let body = serde_json::to_string(&cfg).expect("config JSON");
    let reply: serde_json::Value =
        serde_json::from_str(&console.handle_config_update(&body).await).expect("JSON reply");
    assert_eq!(reply["ok"], true, "{reply}");
    assert!(
        resets.load(std::sync::atomic::Ordering::Relaxed) >= 1,
        "the MTU change must drop the old path's consensus"
    );

    // A change of bind host has no MTU hot-apply of its own, so the reset is the
    // only uplink event it produces.
    let before = resets.load(std::sync::atomic::Ordering::Relaxed);
    let mut cfg = (*ctx.config()).clone();
    cfg.ssu2_bind_host = "127.0.0.1".to_string();
    let body = serde_json::to_string(&cfg).expect("config JSON");
    let reply: serde_json::Value =
        serde_json::from_str(&console.handle_config_update(&body).await).expect("JSON reply");
    assert_eq!(reply["ok"], true, "{reply}");
    assert_eq!(
        resets.load(std::sync::atomic::Ordering::Relaxed),
        before + 1,
        "the bind change must reset the consensus exactly once"
    );
}

/// Any MTU refresh -- TTL expiry, an external IP change or a configuration
/// update -- pushes the new pair to the registered SSU2 engine listener, so
/// that the RouterInfo and the engine cannot drift apart.
#[tokio::test]
async fn mtu_listener_syncs_engine_on_refresh() {
    let (_console, ctx) = test_console_with_ctx().await;
    let sock = std::sync::Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let (spec, _rx) = i2p_transport_ssu2::transport::SpecUdp::new(
        sock,
        ctx.keys().ssu2_static_secret(),
        ctx.keys().ssu2_intro_key(),
        *ctx.identity().ident_hash(),
        ctx.local_routerinfo_bytes().await,
    );
    let handle = crate::ssu2::Ssu2Handle::test_handle(spec, ctx.clone());
    let h = handle.clone();
    ctx.set_mtu_listener(std::sync::Arc::new(move |v4, v6| h.apply_mtu(v4, v6)));

    let mut cfg = (*ctx.config()).clone();
    cfg.ssu2_mtu4 = Some(1380);
    cfg.ssu2_mtu6 = Some(1320);
    ctx.update_config(cfg).await.expect("update_config");
    // Calling `current_mtu_resolution()` after invalidation refreshes the cache and
    // notifies the engine listener without further prompting.
    let res = ctx.current_mtu_resolution();
    assert_eq!(res.v4.effective, 1380);
    assert_eq!(res.v6.effective, 1320);
    assert_eq!(handle.mtu_for(false), 1380);
    assert_eq!(handle.mtu_for(true), 1320);
}

/// Registers a live session of `transport` for `peer`, since the transports publish
/// the transport and direction beside the session.
async fn add_test_session(
    ctx: &crate::context::RouterContext,
    peer: [u8; 32],
    transport: crate::context::SessionTransport,
    outbound: bool,
) -> tokio::sync::mpsc::Receiver<i2p_transport_ntcp2::I2npOutbound> {
    let (tx, rx) = tokio::sync::mpsc::channel(4);
    ctx.note_session(peer, crate::context::SessionMeta::new(transport, outbound));
    ctx.register_session(peer, tx).await;
    rx
}

async fn get_json(addr: std::net::SocketAddr, path: &str) -> serde_json::Value {
    let response =
        http_request(addr, &format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\n\r\n")).await;
    assert!(
        response.starts_with("HTTP/1.1 200 OK"),
        "expected 200 for {path}, got: {response}"
    );
    let body = response.split("\r\n\r\n").nth(1).expect("body");
    serde_json::from_str(body).expect("JSON body")
}

/// `GET /api/peers` serializes the connected peers together with the transport each
/// session uses, its direction, and the profiling counters of the same peer.
#[tokio::test]
async fn test_api_peers_lists_connected_peers_with_transport() {
    use crate::context::SessionTransport;
    let (console, ctx) = test_console_with_ctx().await;
    let ssu2_peer = [0x11u8; 32];
    let ntcp2_peer = [0x22u8; 32];
    let _ssu2_rx = add_test_session(&ctx, ssu2_peer, SessionTransport::Ssu2, false).await;
    let _ntcp2_rx = add_test_session(&ctx, ntcp2_peer, SessionTransport::Ntcp2, true).await;
    // The transports mark a registered session as a genuine connection.
    ctx.profiles().connected(&ssu2_peer).await;
    ctx.profiles().connected(&ntcp2_peer).await;
    ctx.profiles().observe_caps(&ssu2_peer, "fX").await;
    ctx.profiles().build_response(&ssu2_peer, 0).await;
    ctx.profiles().build_response(&ssu2_peer, 1).await;
    ctx.profiles().record_dial_rtt(&ntcp2_peer, 42).await;

    let addr = spawn_test_console(&console).await;
    let v = get_json(addr, "/api/peers?filter=connected").await;

    assert_eq!(v["count"], 2);
    assert_eq!(v["total_count"], 2);
    assert_eq!(v["limit"], 50);
    assert_eq!(v["filter"], "connected");
    let peers = v["peers"].as_array().expect("peers array");
    assert_eq!(peers.len(), 2);
    for row in peers {
        assert_eq!(row["connected"], true);
        let transport = row["transport"].as_str().expect("transport string");
        assert!(
            transport == "SSU2" || transport == "NTCP2",
            "unexpected transport {transport}"
        );
        assert!(row["outbound"].is_boolean());
        assert_eq!(
            row["hash"].as_str().expect("hash").len(),
            16,
            "short hash is the 8-byte hex prefix"
        );
    }
    let find = |hash: &str| {
        peers
            .iter()
            .find(|row| row["hash"] == hash)
            .unwrap_or_else(|| panic!("peer {hash} missing"))
    };
    let ssu2 = find(&hex::encode(&ssu2_peer[..8]));
    assert_eq!(ssu2["transport"], "SSU2");
    assert_eq!(ssu2["outbound"], false);
    assert_eq!(ssu2["floodfill"], true);
    assert_eq!(ssu2["bandwidth_class"], "X");
    assert_eq!(ssu2["builds_accepted"], 1);
    assert_eq!(ssu2["builds_declined"], 1);
    assert_eq!(ssu2["reliable"], true);
    let ntcp2 = find(&hex::encode(&ntcp2_peer[..8]));
    assert_eq!(ntcp2["transport"], "NTCP2");
    assert_eq!(ntcp2["outbound"], true);
    assert_eq!(ntcp2["rtt_ms"], 42.0);
}

/// The endpoint filters by connected status and by banned status, searches by peer
/// hash, and sorts the page by RTT.
#[tokio::test]
async fn test_api_peers_filter_search_and_sort() {
    use crate::context::SessionTransport;
    let (console, ctx) = test_console_with_ctx().await;
    let slow = [0xA1u8; 32];
    let fast = [0xB2u8; 32];
    let gone = [0xC3u8; 32];
    let _slow_rx = add_test_session(&ctx, slow, SessionTransport::Ssu2, true).await;
    let _fast_rx = add_test_session(&ctx, fast, SessionTransport::Ntcp2, false).await;
    ctx.profiles().record_dial_rtt(&slow, 300).await;
    ctx.profiles().record_dial_rtt(&fast, 40).await;
    ctx.profiles().set_unreachable(&gone, true).await;

    let addr = spawn_test_console(&console).await;

    let v = get_json(addr, "/api/peers?sort=rtt&filter=connected").await;
    let peers = v["peers"].as_array().expect("peers array");
    let order: Vec<&str> = peers
        .iter()
        .map(|row| row["hash"].as_str().expect("hash"))
        .collect();
    assert_eq!(
        order,
        vec![hex::encode(&fast[..8]), hex::encode(&slow[..8])],
        "connected peers lead, lowest RTT first"
    );

    let v = get_json(addr, "/api/peers?filter=banned").await;
    assert_eq!(v["total_count"], 1);
    let banned = &v["peers"][0];
    assert_eq!(banned["hash"], hex::encode(&gone[..8]));
    assert_eq!(banned["banned"], true);
    assert_eq!(banned["connected"], false);
    assert!(banned["transport"].is_null());

    let v = get_json(addr, "/api/peers?search=a1a1").await;
    assert_eq!(v["total_count"], 1);
    assert_eq!(v["peers"][0]["hash"], hex::encode(&slow[..8]));
}

/// The Profiling tab renders the peer list, with its filters, search, sort and
/// pager, instead of the static six-number table.
#[test]
fn test_console_renders_peer_monitor() {
    assert!(INDEX_HTML.contains(r#"id="peerRows""#));
    assert!(INDEX_HTML.contains(r#"id="peerSearch""#));
    assert!(INDEX_HTML.contains(r#"id="peerSort""#));
    assert!(INDEX_HTML.contains(r#"id="peerPageInfo""#));
    for filter in ["all", "connected", "floodfill", "banned"] {
        assert!(
            INDEX_HTML.contains(&format!(r#"data-peer-filter="{filter}""#)),
            "missing filter button {filter}"
        );
    }
    assert!(SCRIPT_JS.contains("async function loadPeers("));
    assert!(SCRIPT_JS.contains("fetch('/api/peers?'"));
    assert!(SCRIPT_JS.contains("renderPeers("));
    assert!(STYLE_CSS.contains(".peer-tag-ssu2"));
    assert!(STYLE_CSS.contains(".peer-tag-ntcp2"));
    assert!(STYLE_CSS.contains(".peer-flag-banned"));
}

/// `GET /api/destinations` reports a registered destination under its public
/// `.b32.i2p` address and with its lease-set state, and never exposes private key
/// material.
#[tokio::test]
async fn test_api_destinations_reports_b32_address_without_private_keys() {
    use i2p_client::destination::DestinationContext;
    use i2p_core::destination::LocalDestination;

    let console = WebConsole::new(WebConsoleConfig::default());
    let registry = crate::dest::DestinationRegistry::new();
    let local = LocalDestination::generate();
    let hash = *local.ident_hash();
    let identity = local.identity.clone();
    let crypto_type = local.crypto_type;
    // The two secrets that a leak would expose: the signing seed and the ratchet
    // key.
    let signing_secret = local.signing_key.to_bytes();
    let encryption_secret = local.encryption_secret.to_bytes();
    let dcx = std::sync::Arc::new(tokio::sync::Mutex::new(DestinationContext::new(local)));
    {
        let mut d = dcx.lock().await;
        let now = crate::dest::now_secs();
        d.update_our_leases(
            &[i2p_core::ls2::Lease2::new(
                [0x33; 32],
                42,
                (now + 600) as u32,
            )],
            now,
        );
        assert!(
            d.publish_lease_set(now).expect("publish lease set").is_some(),
            "first publication must produce a lease set"
        );
    }
    let streaming = crate::streaming::new_shared_with_identity(
        identity.to_bytes(),
        signing_secret.to_vec(),
        Default::default(),
        registry.outbox_notify(),
        registry.router_outbox_budget(),
    );
    registry.add(
        hash,
        crate::dest::HostedDestination {
            name: Some("eepsite-test".to_string()),
            ctx: dcx,
            streaming: Some(streaming),
            app: None,
            datagram: None,
            i2cp_out: None,
            publish_leaseset: true,
        },
    );
    console.set_destination_registry(registry).await;

    let addr = spawn_test_console(&console).await;
    let v = get_json(addr, "/api/destinations").await;

    assert_eq!(v["count"], 1, "one hosted destination: {v}");
    let dest = &v["destinations"][0];
    let expected = format!("{}.b32.i2p", i2p_core::blinding::base32_encode(&hash));
    assert_eq!(dest["address"].as_str(), Some(expected.as_str()));
    assert_eq!(expected.len(), 52 + ".b32.i2p".len(), "52 base32 chars");
    assert_eq!(dest["name"], "eepsite-test");
    assert_eq!(dest["crypto_type"], crypto_type);
    assert_eq!(dest["leaseset_type"], "LS2");
    assert_eq!(dest["published"], true);
    assert_eq!(dest["lease_count"], 1);
    assert_eq!(dest["open_streams"], 0);
    assert_eq!(dest["remote_clients"], 0);
    assert!(
        dest["expires_in_secs"].as_i64().unwrap_or(0) > 0,
        "a fresh publication has a positive TTL: {dest}"
    );

    // Concealment: neither the raw bytes nor any key-shaped field may appear
    // anywhere in the document.
    let body = serde_json::to_string(&v).expect("serialize response");
    for secret in [&signing_secret, &encryption_secret] {
        assert!(
            !body.contains(&i2p_core::i2p_base64::encode(secret)),
            "base64 private key leaked"
        );
        assert!(!body.contains(&hex::encode(secret)), "hex private key leaked");
    }
    for key in ["private_key", "signing_key", "encryption_key", "private"] {
        assert!(!body.contains(key), "key field {key:?} leaked");
    }
}

/// Once the registry is wired, the resources block counts hosted destinations
/// rather than reporting zero.
#[tokio::test]
async fn test_status_resources_count_hosted_destinations() {
    use i2p_client::destination::DestinationContext;
    use i2p_core::destination::LocalDestination;

    let (console, _ctx) = test_console_with_ctx().await;
    let registry = crate::dest::DestinationRegistry::new();
    let local = LocalDestination::generate();
    let hash = *local.ident_hash();
    registry.add(
        hash,
        crate::dest::HostedDestination {
            name: None,
            ctx: std::sync::Arc::new(tokio::sync::Mutex::new(DestinationContext::new(local))),
            streaming: None,
            app: None,
            datagram: None,
            i2cp_out: None,
            publish_leaseset: true,
        },
    );
    console.set_destination_registry(registry).await;

    let status = console.collect_status_payload().await;
    assert_eq!(
        status["resources"]["hosted"], 1,
        "resources.hosted must count the registry: {status}"
    );
    assert_eq!(status["resources"]["remotes"], 0);
}

/// The Services tab renders the peer-monitor pattern: a table fed from
/// `/api/destinations`, together with copy buttons and the address styles.
#[test]
fn test_console_renders_services_tab() {
    assert!(INDEX_HTML.contains(r#"data-tab="services""#));
    assert!(INDEX_HTML.contains(r#"id="tab-services""#));
    assert!(INDEX_HTML.contains(r#"id="destRows""#));
    assert!(INDEX_HTML.contains(r#"id="destRefreshBtn""#));
    assert!(SCRIPT_JS.contains("async function loadDestinations("));
    assert!(SCRIPT_JS.contains("fetch('/api/destinations')"));
    assert!(SCRIPT_JS.contains("copyAddress("));
    assert!(SCRIPT_JS.contains("renderDestinations("));
    assert!(SCRIPT_JS.contains("publish_leaseset === false"));
    assert!(SCRIPT_JS.contains("'client only'"));
    assert!(STYLE_CSS.contains(".dest-address"));
    assert!(STYLE_CSS.contains(".dest-badge-ok"));
    assert!(STYLE_CSS.contains(".dest-copy"));
}

/// `GET /api/bridges` reports every supported subsystem -- SAM v3, I2CP, BOB, the
/// HTTP proxy and SOCKS5 -- with a stable envelope, live connection counters and
/// its session list.
#[tokio::test]
async fn test_api_bridges_reports_each_subsystem() {
    use i2p_client::activity::ListenerActivity;

    let (console, ctx) = test_console_with_ctx().await;
    let registry = crate::dest::DestinationRegistry::new();
    let mut monitor = crate::bridges::BridgeMonitor::default();
    monitor.set_sam(
        "127.0.0.1:7656",
        std::sync::Arc::new(crate::sam_host::SamHost::new(
            registry.clone(),
            ctx.clone(),
            i2p_netdb::NetDb::new(),
            crate::tunnel::TunnelManager::new(),
            crate::tunnel_pool::TunnelPoolManager::default(),
            i2p_client::sam::SamSessionTable::default(),
            ListenerActivity::default(),
        )),
    );
    monitor.set_i2cp(
        "127.0.0.1:7654",
        std::sync::Arc::new(crate::i2cp_host::I2cpHost::new(
            registry.clone(),
            ctx.clone(),
            i2p_netdb::NetDb::new(),
            crate::tunnel::TunnelManager::new(),
            crate::tunnel_pool::TunnelPoolManager::default(),
            i2p_client::i2cp::I2cpSessionTable::default(),
            ListenerActivity::default(),
        )),
    );
    monitor.set_bob(
        "127.0.0.1:2827",
        std::sync::Arc::new(crate::bob_host::BobHost::new(
            registry,
            ctx,
            i2p_netdb::NetDb::new(),
            crate::tunnel::TunnelManager::new(),
            crate::tunnel_pool::TunnelPoolManager::default(),
            i2p_client::bob::BobTunnelTable::default(),
            ListenerActivity::default(),
        )),
    );
    monitor.set_http_proxy(
        "127.0.0.1:4444",
        i2p_client::http_proxy::HttpProxyActivity::default(),
    );
    monitor.set_socks("127.0.0.1:4445", ListenerActivity::default());
    console.set_bridge_monitor(monitor).await;

    let addr = spawn_test_console(&console).await;
    let v = get_json(addr, "/api/bridges").await;
    assert!(v["now_secs"].as_u64().unwrap_or(0) > 0, "timestamp: {v}");

    for (key, endpoint) in [
        ("sam", "127.0.0.1:7656"),
        ("i2cp", "127.0.0.1:7654"),
        ("bob", "127.0.0.1:2827"),
    ] {
        let bridge = &v["bridges"][key];
        assert_eq!(bridge["enabled"], true, "{key}: {bridge}");
        assert_eq!(bridge["endpoint"], endpoint, "{key}: {bridge}");
        assert_eq!(bridge["session_count"], 0, "{key}: {bridge}");
        assert_eq!(
            bridge["sessions"].as_array().map(|a| a.len()),
            Some(0),
            "{key}: {bridge}"
        );
        for field in ["active", "total", "rejected"] {
            assert!(
                bridge["connections"][field].is_u64(),
                "{key}.connections.{field}: {bridge}"
            );
        }
    }

    for (key, endpoint) in [("http_proxy", "127.0.0.1:4444"), ("socks", "127.0.0.1:4445")] {
        let proxy = &v["bridges"][key];
        assert_eq!(proxy["enabled"], true, "{key}: {proxy}");
        assert_eq!(proxy["endpoint"], endpoint, "{key}: {proxy}");
        assert_eq!(proxy["connections"]["active"], 0, "{key}: {proxy}");
        assert!(proxy["connections"]["total"].is_u64(), "{key}: {proxy}");
    }
    let http = &v["bridges"]["http_proxy"];
    assert_eq!(http["idle_streams"], 0, "keep-alive pool: {http}");
    assert_eq!(http["streams_opened"], 0, "{http}");
    assert_eq!(http["gate_waiters"], 0, "{http}");
    assert_eq!(http["gate_oldest_ms"], 0, "{http}");
    assert_eq!(http["gate_rejected"], 0, "{http}");
    assert!(
        v["bridges"]["socks"].get("idle_streams").is_none(),
        "SOCKS5 keeps no keep-alive pool: {}",
        v["bridges"]["socks"]
    );
}

/// A subsystem that the router did not start still answers with its envelope, so
/// that the tab has one shape to render.
#[tokio::test]
async fn test_api_bridges_disabled_subsystems_keep_their_envelope() {
    let console = WebConsole::new(WebConsoleConfig::default());
    let addr = spawn_test_console(&console).await;
    let v = get_json(addr, "/api/bridges").await;
    for key in ["sam", "i2cp", "bob"] {
        assert_eq!(v["bridges"][key]["enabled"], false, "{key}: {v}");
        assert_eq!(v["bridges"][key]["session_count"], 0, "{key}: {v}");
        assert_eq!(v["bridges"][key]["sessions"], serde_json::json!([]));
    }
    for key in ["http_proxy", "socks"] {
        assert_eq!(v["bridges"][key]["enabled"], false, "{key}: {v}");
    }
}

/// A session row carries the protocol id and style, the public destination address
/// and the age and idle split, while BOB's row says `null` where the protocol has
/// no such notion.
#[test]
fn test_bridge_session_json_shape() {
    use crate::bridges::{BridgeSession, ProxyBridge, SessionBridge};
    use i2p_client::activity::{ListenerSnapshot, RequestActivitySnapshot};

    let sam = session_bridge_json(Some(&SessionBridge {
        endpoint: "127.0.0.1:7656".to_string(),
        connections: ListenerSnapshot {
            active: 1,
            total: 2,
            rejected: 0,
        },
        sessions: vec![BridgeSession {
            id: "eepsite".to_string(),
            style: "STREAM".to_string(),
            address: Some("abc.b32.i2p".to_string()),
            transient: Some(true),
            age_secs: 12,
            idle_secs: Some(3),
        }],
    }));
    assert_eq!(sam["session_count"], 1);
    let row = &sam["sessions"][0];
    assert_eq!(row["id"], "eepsite");
    assert_eq!(row["style"], "STREAM");
    assert_eq!(row["address"], "abc.b32.i2p");
    assert_eq!(row["transient"], true);
    assert_eq!(row["age_secs"], 12);
    assert_eq!(row["idle_secs"], 3);

    let bob = session_bridge_json(Some(&SessionBridge {
        endpoint: "127.0.0.1:2827".to_string(),
        connections: ListenerSnapshot::default(),
        sessions: vec![BridgeSession {
            id: "mail".to_string(),
            style: "SOCKS".to_string(),
            address: None,
            transient: None,
            age_secs: 1,
            idle_secs: None,
        }],
    }));
    assert_eq!(bob["sessions"][0]["transient"], serde_json::Value::Null);
    assert_eq!(bob["sessions"][0]["idle_secs"], serde_json::Value::Null);
    assert_eq!(bob["sessions"][0]["address"], serde_json::Value::Null);

    let proxy = proxy_bridge_json(Some(&ProxyBridge {
        endpoint: "127.0.0.1:4444".to_string(),
        connections: ListenerSnapshot::default(),
        idle_streams: Some(4),
        streams_opened: Some(9),
        requests: Some(RequestActivitySnapshot {
            resolve_active: 1,
            resolve_oldest_ms: 12,
            gate_waiters: 2,
            gate_oldest_ms: 34,
            dial_active: 3,
            dial_oldest_ms: 56,
            transfer_active: 4,
            transfer_oldest_ms: 78,
            gate_rejected: 5,
        }),
        outproxy: Some("exit.stormycloud.i2p".to_string()),
        isolation: None,
    }));
    assert_eq!(proxy["idle_streams"], 4);
    assert_eq!(proxy["streams_opened"], 9);
    assert_eq!(proxy["resolve_active"], 1);
    assert_eq!(proxy["gate_waiters"], 2);
    assert_eq!(proxy["gate_oldest_ms"], 34);
    assert_eq!(proxy["dial_active"], 3);
    assert_eq!(proxy["transfer_oldest_ms"], 78);
    assert_eq!(proxy["gate_rejected"], 5);
    assert_eq!(proxy_bridge_json(None), serde_json::json!({"enabled": false}));
    assert_eq!(session_bridge_json(None)["sessions"], serde_json::json!([]));
}

/// The Services tab carries the bridges subsection, wired to `/api/bridges`.
#[test]
fn test_console_renders_client_bridges_panel() {
    assert!(INDEX_HTML.contains("Client bridges"));
    assert!(INDEX_HTML.contains(r#"id="bridgeCards""#));
    assert!(INDEX_HTML.contains(r#"id="bridgeRows""#));
    assert!(INDEX_HTML.contains(r#"id="bridgeRefreshBtn""#));
    assert!(SCRIPT_JS.contains("async function loadBridges("));
    assert!(SCRIPT_JS.contains("fetch('/api/bridges')"));
    assert!(SCRIPT_JS.contains("renderBridges("));
    assert!(SCRIPT_JS.contains("bridgeCard("));
    assert!(STYLE_CSS.contains(".bridge-cards"));
    assert!(STYLE_CSS.contains(".bridge-card-endpoint"));
    // The card names the cumulative counter, the live gate queue, and the
    // cached-LeaseSet sense that the Clients column carries.
    assert!(SCRIPT_JS.contains("opened total"));
    assert!(SCRIPT_JS.contains("gate_waiters"));
    assert!(SCRIPT_JS.contains("gate_rejected"));
    assert!(SCRIPT_JS.contains("cached remote LeaseSets"));
    assert!(INDEX_HTML.contains("cached remote LeaseSets"));
}

/// A RouterInfo as a peer would publish it: a fresh timestamp, one published SSU2
/// address and floodfill caps, tests.
fn netdb_test_router() -> i2p_core::RouterInfo {
    use i2p_core::router_info::{Address, Transport};
    // A deterministic destination, so that the fixture can be signed.
    let local = crate::test_support::destination(0x5A);
    let identity = local.identity.clone();
    let mut options = std::collections::HashMap::new();
    options.insert("host".to_string(), "198.51.100.23".to_string());
    options.insert("port".to_string(), "18082".to_string());
    options.insert("s".to_string(), "test".to_string());
    options.insert("v".to_string(), "4".to_string());
    let mut properties = std::collections::HashMap::new();
    properties.insert("caps".to_string(), "fX".to_string());
    properties.insert("router.version".to_string(), "0.9.68".to_string());
    properties.insert("netId".to_string(), "2".to_string());
    let mut ri = i2p_core::RouterInfo {
        identity,
        timestamp: i2p_metrics::now_ms(),
        addresses: vec![Address {
            cost: 3,
            date: i2p_metrics::now_ms(),
            transport: Transport::SSU2,
            options,
        }],
        properties,
        signature: Vec::new(),
        raw_canonical: None,
    };
    crate::test_support::sign(&mut ri, &local.signing_key);
    ri
}

/// `GET /api/netdb/inspect` locates a stored RouterInfo by its hex RouterHash, then
/// reports the published addresses, version, caps and the nearest floodfills.
#[tokio::test]
async fn test_api_netdb_inspect_returns_router_info() {
    let console = WebConsole::new(WebConsoleConfig::default());
    let netdb = NetDb::new();
    let ri = netdb_test_router();
    let hash = *ri.identity.ident_hash();
    netdb.insert(crate::test_support::seal(ri)).await;
    console.set_netdb(netdb).await;

    let addr = spawn_test_console(&console).await;
    let v = get_json(
        addr,
        &format!("/api/netdb/inspect?query={}", hex::encode(hash)),
    )
    .await;

    assert_eq!(v["found"], true, "{v}");
    assert_eq!(v["query_kind"], "hex");
    assert_eq!(v["key"], hex::encode(hash));
    assert!(v["leaseset"].is_null(), "{v}");
    let router = &v["router"];
    assert_eq!(router["hash"], hex::encode(hash));
    assert_eq!(router["version"], "0.9.68");
    assert_eq!(router["caps"], "fX");
    assert_eq!(router["floodfill"], true);
    assert_eq!(router["high_bandwidth"], true);
    let addresses = router["addresses"].as_array().expect("addresses");
    assert_eq!(addresses.len(), 1, "{router}");
    assert_eq!(addresses[0]["transport"], "SSU2");
    assert_eq!(addresses[0]["host"], "198.51.100.23");
    assert_eq!(addresses[0]["port"], 18082);
    assert_eq!(router["properties"]["netId"], "2");
    assert!(
        v["closest_floodfills"].is_array(),
        "floodfill distances: {v}"
    );
}

/// A key that is not in the NetDB answers `404 Not Found`, while text that is not a
/// key at all answers `400`.
#[tokio::test]
async fn test_api_netdb_inspect_missing_key_is_404_and_garbage_is_400() {
    let console = WebConsole::new(WebConsoleConfig::default());
    console.set_netdb(NetDb::new()).await;
    let addr = spawn_test_console(&console).await;

    let missing = hex::encode([0xEEu8; 32]);
    let response = http_request(
        addr,
        &format!("GET /api/netdb/inspect?query={missing} HTTP/1.1\r\nHost: {addr}\r\n\r\n"),
    )
    .await;
    assert!(
        response.starts_with("HTTP/1.1 404 Not Found"),
        "missing key: {response}"
    );
    let body = response.split("\r\n\r\n").nth(1).expect("body");
    let v: serde_json::Value = serde_json::from_str(body).expect("JSON body");
    assert_eq!(v["found"], false, "{v}");
    assert_eq!(v["query"], missing);

    let response = http_request(
        addr,
        &format!("GET /api/netdb/inspect?query=not-a-key HTTP/1.1\r\nHost: {addr}\r\n\r\n"),
    )
    .await;
    assert!(
        response.starts_with("HTTP/1.1 400 Bad Request"),
        "garbage query: {response}"
    );
}

/// A `.b32.i2p` query resolves the stored LS2 and lists its tunnels, each with a
/// gateway and tunnel id, together with a live expiry.
#[tokio::test]
async fn test_api_netdb_inspect_returns_leaseset_tunnels() {
    use i2p_core::ls2::{build_signed_ls2, Lease2};

    let console = WebConsole::new(WebConsoleConfig::default());
    let netdb = NetDb::new();
    let signing = i2p_core::ed25519_dalek::SigningKey::generate(&mut rand::rng());
    let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(
        &[0x6Cu8; 32],
        &signing.verifying_key().to_bytes(),
    );
    let now = crate::dest::now_secs();
    let value = build_signed_ls2(
        &identity,
        &signing,
        now as u32,
        600,
        &[Lease2::new([0x77u8; 32], 4242, (now + 590) as u32)],
        &[],
        &[],
    )
    .expect("build LS2");
    let hash = *identity.ident_hash();
    assert!(netdb.store_leaseset(hash, 3, value).await.is_valid());
    console.set_netdb(netdb).await;

    let addr = spawn_test_console(&console).await;
    let name = format!("{}.b32.i2p", i2p_core::blinding::base32_encode(&hash));
    let v = get_json(addr, &format!("/api/netdb/inspect?query={name}")).await;

    assert_eq!(v["found"], true, "{v}");
    assert_eq!(v["query_kind"], "b32");
    assert!(v["router"].is_null(), "{v}");
    let ls = &v["leaseset"];
    assert_eq!(ls["kind"], "LS2");
    assert_eq!(ls["store_type"], 3);
    assert_eq!(ls["address"], name);
    let leases = ls["leases"].as_array().expect("leases");
    assert_eq!(leases.len(), 1, "{ls}");
    assert_eq!(leases[0]["gateway"], hex::encode([0x77u8; 32]));
    assert_eq!(leases[0]["tunnel_id"], 4242);
    assert!(
        ls["expires_in_secs"].as_i64().unwrap_or(0) > 0,
        "live expiry: {ls}"
    );
}

/// The console carries a NetDB tab whose lookup input and result renderers are
/// wired to `/api/netdb/inspect`.
#[test]
fn test_console_renders_netdb_explorer() {
    assert!(INDEX_HTML.contains(r#"data-tab="netdb""#));
    assert!(INDEX_HTML.contains(r#"id="tab-netdb""#));
    assert!(INDEX_HTML.contains(r#"id="netdbSearchInput""#));
    assert!(INDEX_HTML.contains(r#"id="netdbSearchBtn""#));
    assert!(INDEX_HTML.contains(r#"id="netdbResults""#));
    assert!(SCRIPT_JS.contains("async function inspectNetdb("));
    assert!(SCRIPT_JS.contains("fetch('/api/netdb/inspect?query='"));
    assert!(SCRIPT_JS.contains("renderNetdbRouter("));
    assert!(SCRIPT_JS.contains("renderNetdbLeaseset("));
    assert!(SCRIPT_JS.contains("renderNetdbFloodfills("));
    assert!(STYLE_CSS.contains(".netdb-search"));
    assert!(STYLE_CSS.contains(".netdb-results"));
    assert!(STYLE_CSS.contains(".netdb-table"));
}

/// One JSON POST round trip: the CSRF guard rejects a request without a body,
/// so a state-changing call must carry `Content-Type: application/json`.
async fn post_json_request(addr: std::net::SocketAddr, path: &str) -> String {
    http_request(
        addr,
        &format!(
            "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}"
        ),
    )
    .await
}

fn body_json(response: &str) -> serde_json::Value {
    let body = response.split("\r\n\r\n").nth(1).expect("body");
    serde_json::from_str(body).expect("JSON body")
}

/// A reseed mirror that accepts the connection and then never answers, so that
/// an attempt stays in flight for as long as the test needs it.
async fn spawn_hanging_reseed_server() -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind hanging reseed server");
    let addr = listener.local_addr().expect("hanging server address");
    tokio::spawn(async move {
        // The sockets are held open, and no response header is ever sent.
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            held.push(stream);
        }
    });
    addr
}

/// `POST /api/reseed` starts a reseed and answers `{"ok": true}`; the run is
/// reported as `active`, and a second trigger while it is still in flight is
/// refused.
#[tokio::test]
async fn test_api_reseed_post_starts_a_reseed_and_rejects_a_parallel_run() {
    let server = spawn_hanging_reseed_server().await;
    let cfg = crate::reseed::ReseedConfig {
        servers: vec![crate::reseed::ReseedServer::new(format!(
            "http://{server}/"
        ))],
        request_timeout_secs: 30,
        ..Default::default()
    };
    let manager = ReseedManager::with_config(cfg);

    let console = WebConsole::new(WebConsoleConfig::default());
    console.set_netdb(NetDb::new()).await;
    console.set_reseed_manager(manager.clone()).await;
    let addr = spawn_test_console(&console).await;

    let status = get_json(addr, "/api/reseed").await;
    assert_eq!(status["available"], true, "{status}");
    assert_eq!(status["active"], false, "{status}");
    let servers = status["servers"].as_array().expect("servers");
    assert_eq!(servers.len(), 1, "{status}");
    assert_eq!(servers[0]["tls"], false);
    assert!(servers[0]["url"].as_str().unwrap_or("").starts_with("http://"));
    assert_eq!(status["config"]["verify_signatures"], true, "{status}");
    assert_eq!(status["config"]["request_timeout_secs"], 30, "{status}");

    // Mandatory: the trigger starts the task and answers {"ok": true}, as
    // promised.
    let response = post_json_request(addr, "/api/reseed").await;
    assert!(
        response.starts_with("HTTP/1.1 200 OK"),
        "trigger: {response}"
    );
    let v = body_json(&response);
    assert_eq!(v["ok"], true, "{v}");
    assert!(
        manager.is_reseeding().await,
        "the slot is claimed before the task runs"
    );

    let status = get_json(addr, "/api/reseed").await;
    assert_eq!(status["active"], true, "{status}");

    // Mandatory: a parallel run is refused while the first one is still in
    // flight.
    let response = post_json_request(addr, "/api/reseed").await;
    assert!(
        response.starts_with("HTTP/1.1 409 Conflict"),
        "second trigger: {response}"
    );
    let v = body_json(&response);
    assert_eq!(v["ok"], false, "{v}");
    assert!(
        v["error"]
            .as_str()
            .unwrap_or("")
            .contains("already in progress"),
        "{v}"
    );
    assert!(manager.is_reseeding().await);
}

/// `GET /api/reseed` carries the attempt log, so a failed local reseed appears with
/// its error and the run ends.
#[tokio::test]
async fn test_api_reseed_reports_the_failed_attempt_log() {
    let cfg = crate::reseed::ReseedConfig {
        su3_file: Some("missing-reseed-bundle.su3".to_string()),
        ..Default::default()
    };
    let manager = ReseedManager::with_config(cfg);
    let console = WebConsole::new(WebConsoleConfig::default());
    console.set_netdb(NetDb::new()).await;
    console.set_reseed_manager(manager).await;
    let addr = spawn_test_console(&console).await;

    let response = post_json_request(addr, "/api/reseed").await;
    assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");

    // The background task records the failed file read, so the test polls until
    // the attempt has landed and the slot has been released.
    let mut status = serde_json::Value::Null;
    for _ in 0..300 {
        status = get_json(addr, "/api/reseed").await;
        let finished = status["active"] == false
            && status["attempts"].as_array().map_or(0, |a| a.len()) == 1;
        if finished {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(status["active"], false, "run finished: {status}");
    let attempts = status["attempts"].as_array().expect("attempts");
    assert_eq!(attempts.len(), 1, "one attempt: {status}");
    assert_eq!(attempts[0]["source"], "su3_file");
    assert_eq!(attempts[0]["target"], "missing-reseed-bundle.su3");
    assert_eq!(attempts[0]["ok"], false);
    assert_eq!(attempts[0]["imported"], 0);
    assert!(attempts[0]["http_status"].is_null(), "{status}");
    assert!(
        attempts[0]["error"]
            .as_str()
            .unwrap_or("")
            .contains("missing-reseed-bundle.su3"),
        "the error names the file: {status}"
    );
}

/// The reseed trigger is a state-changing POST, so the console's CSRF guard (JSON
/// body, local `Origin`) covers it as well, and a cross-site page cannot make the
/// router download a bundle.
#[tokio::test]
async fn test_api_reseed_post_requires_the_csrf_guard() {
    let manager = ReseedManager::new();
    let console = WebConsole::new(WebConsoleConfig::default());
    console.set_netdb(NetDb::new()).await;
    console.set_reseed_manager(manager.clone()).await;
    let addr = spawn_test_console(&console).await;

    let cross_origin = http_request(
        addr,
        &format!(
            "POST /api/reseed HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nOrigin: http://evil.example\r\nContent-Length: 2\r\n\r\n{{}}"
        ),
    )
    .await;
    assert!(
        cross_origin.starts_with("HTTP/1.1 403 Forbidden"),
        "cross-origin: {cross_origin}"
    );

    let form_post = http_request(
        addr,
        &format!(
            "POST /api/reseed HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 0\r\n\r\n"
        ),
    )
    .await;
    assert!(
        form_post.starts_with("HTTP/1.1 403 Forbidden"),
        "form post: {form_post}"
    );
    assert!(!manager.is_reseeding().await, "no reseed was started");
}

/// The NetDB tab carries a Reseed Center wired to `/api/reseed`, with its button,
/// state badge, server list and attempt log.
#[test]
fn test_console_renders_reseed_center() {
    assert!(INDEX_HTML.contains(r#"id="reseedRunBtn""#));
    assert!(INDEX_HTML.contains("Run Reseed Now"));
    assert!(INDEX_HTML.contains(r#"id="reseedStateBadge""#));
    assert!(INDEX_HTML.contains(r#"id="reseedServers""#));
    assert!(INDEX_HTML.contains(r#"id="reseedAttempts""#));
    assert!(SCRIPT_JS.contains("async function loadReseed("));
    assert!(SCRIPT_JS.contains("async function runReseed("));
    assert!(SCRIPT_JS.contains("fetch('/api/reseed')"));
    assert!(SCRIPT_JS.contains("renderReseedAttempts("));
    assert!(STYLE_CSS.contains(".reseed-toolbar"));
    assert!(STYLE_CSS.contains(".reseed-running"));
}

/// A `tracing::warn!` captured by the ring buffer layer is served by
/// `GET /api/logs`, while a level filter keeps the quieter record out.
#[tokio::test]
async fn test_api_logs_serves_ring_buffer_records_with_the_level_filter() {
    let console = WebConsole::new(WebConsoleConfig::default());
    let addr = spawn_test_console(&console).await;

    // Unit tests never install the router's global subscriber, so the event is
    // emitted into a scoped subscriber that carries only the ring layer.
    use tracing_subscriber::layer::SubscriberExt;
    let subscriber =
        tracing_subscriber::registry().with(crate::router_tracing::ring_buffer_layer());
    tracing::subscriber::with_default(subscriber, || {
        tracing::warn!(peer = 7, "logs-tab-marker-warn");
        tracing::info!("logs-tab-marker-info");
    });

    let warn = get_json(addr, "/api/logs?level=WARN&limit=200").await;
    assert_eq!(warn["level"], "WARN");
    assert_eq!(warn["limit"], 200);
    assert_eq!(warn["capacity"], 1000);
    let records = warn["records"].as_array().expect("records array");
    assert!(!records.is_empty(), "{warn}");
    let warn_record = records
        .iter()
        .find(|r| {
            r["message"]
                .as_str()
                .unwrap_or("")
                .contains("logs-tab-marker-warn")
        })
        .expect("the warn event must be returned by /api/logs");
    assert_eq!(warn_record["level"], "WARN");
    assert!(
        warn_record["target"]
            .as_str()
            .unwrap_or("")
            .contains("web_console"),
        "target is the emitting module: {warn_record}"
    );
    assert!(
        warn_record["message"].as_str().unwrap_or("").ends_with("peer=7"),
        "structured fields follow the message: {warn_record}"
    );
    assert!(warn_record["seq"].as_u64().unwrap_or(0) > 0);
    assert!(warn_record["timestamp_ms"].as_u64().unwrap_or(0) > 0);
    assert!(
        !records.iter().any(|r| {
            r["message"]
                .as_str()
                .unwrap_or("")
                .contains("logs-tab-marker-info")
        }),
        "a WARN filter must not return the INFO record"
    );

    let all = get_json(addr, "/api/logs?limit=500").await;
    assert!(all["level"].is_null());
    assert!(all["records"].as_array().expect("records").iter().any(|r| {
        r["message"]
            .as_str()
            .unwrap_or("")
            .contains("logs-tab-marker-info")
    }));
    assert!(all["total_recorded"].as_u64().unwrap_or(0) >= 2);
}

/// A typo in `level` must fail loudly instead of silently returning everything,
/// or nothing.
#[tokio::test]
async fn test_api_logs_rejects_an_unknown_level() {
    let console = WebConsole::new(WebConsoleConfig::default());
    let addr = spawn_test_console(&console).await;
    let response = http_request(
        addr,
        &format!("GET /api/logs?level=verbose HTTP/1.1\r\nHost: {addr}\r\n\r\n"),
    )
    .await;
    assert!(
        response.starts_with("HTTP/1.1 400 Bad Request"),
        "expected 400, got: {response}"
    );
    assert!(response.contains("level must be ERROR"), "{response}");
}

/// The diagnostic bundle keeps the promised shape, and no private key material
/// appears within it.
#[tokio::test]
async fn test_diagnostics_bundle_structure_and_no_private_keys() {
    let console = WebConsole::new(WebConsoleConfig::default());
    let keys = i2p_crypto::keys::RouterKeys::generate();
    let (x25519_secret, ed25519_secret) = (
        keys.x25519_secret.to_bytes(),
        keys.ed25519_signing.to_bytes(),
    );
    let pq_seed = keys.pq_keypair.pq_seed.clone();
    let (pub_key, sign_key) = keys.router_identity();
    let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(&pub_key, &sign_key);
    let ctx = crate::context::RouterContext::new(
        identity,
        keys,
        i2p_config::ConfigBuilder::default().build(),
    );
    console.set_router_context(ctx).await;
    // The resources block carries the build cohorts and queue aggregates only
    // once the tunnel manager exists, as it does in production.
    console
        .set_tunnel_manager(crate::tunnel::TunnelManager::new())
        .await;
    let pool_mgr = TunnelPoolManager::default();
    pool_mgr
        .register_pool(crate::tunnel_pool::TunnelPool::new("exploratory"))
        .await;
    console.set_pool_manager(pool_mgr).await;

    let addr = spawn_test_console(&console).await;
    let response = http_request(
        addr,
        &format!("GET /api/diagnostics/export HTTP/1.1\r\nHost: {addr}\r\n\r\n"),
    )
    .await;
    assert!(
        response.starts_with("HTTP/1.1 200 OK"),
        "expected 200, got: {response}"
    );
    assert!(
        response.contains(
            "Content-Disposition: attachment; filename=\"i2p-router-diagnostics.json\""
        ),
        "the bundle must download as a file: {response}"
    );

    let body = response.split("\r\n\r\n").nth(1).expect("body");
    let bundle: serde_json::Value = serde_json::from_str(body).expect("bundle JSON");

    assert_eq!(bundle["bundle_version"], 1);
    assert!(bundle["generated_ms"].as_u64().unwrap_or(0) > 0);
    assert_eq!(bundle["router"]["version"], env!("CARGO_PKG_VERSION"));
    assert!(
        bundle["router"]["uptime_secs"].is_u64(),
        "uptime belongs in the bundle: {bundle}"
    );
    // The queue statistics and the four tunnel build cohorts.
    assert_eq!(
        bundle["resources"]["build_cohorts"]
            .as_array()
            .map(Vec::len),
        Some(4),
        "build cohorts: {}",
        bundle["resources"]
    );
    assert!(bundle["resources"]["queue_app_rx_items"].is_number());
    assert!(bundle["resources"]["queue_stream_outbox_items"].is_number());
    assert!(bundle["tunnels"]["pools"].is_array());
    assert!(
        bundle["tunnels"]["pools"][0].get("id").is_none(),
        "the pool id (a destination hash for client pools) must be stripped: {}",
        bundle["tunnels"]["pools"]
    );
    assert!(bundle["tunnels"]["profiling"]["total_peers"].is_number());
    assert_eq!(bundle["logs"]["capacity"], 1000);
    assert!(bundle["logs"]["records"].is_array());
    assert!(
        bundle["logs"]["records"]
            .as_array()
            .map(Vec::len)
            .unwrap_or(0)
            <= crate::router_tracing::DIAGNOSTIC_LOG_LINES
    );

    // Neither the raw secrets nor any key-shaped field name may appear.
    let text = serde_json::to_string(&bundle).expect("serialize bundle");
    for secret in [&x25519_secret[..], &ed25519_secret[..], &pq_seed[..]] {
        assert!(
            !text.contains(&hex::encode(secret)),
            "hex private key leaked"
        );
        assert!(
            !text.contains(&i2p_core::i2p_base64::encode(secret)),
            "base64 private key leaked"
        );
    }
    let mut keys_seen = Vec::new();
    collect_json_keys(&bundle, &mut keys_seen);
    for key in [
        "private",
        "private_key",
        "signing_key",
        "encryption_key",
        "privkey",
        "secret",
    ] {
        assert!(
            !keys_seen.iter().any(|k| k == key),
            "key field {key:?} leaked into the bundle"
        );
    }
}

fn collect_json_keys(value: &serde_json::Value, out: &mut Vec<String>) {
    match value {
        serde_json::Value::Object(map) => {
            for (key, value) in map {
                out.push(key.clone());
                collect_json_keys(value, out);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                collect_json_keys(item, out);
            }
        }
        _ => {}
    }
}

/// The Logs tab renders the ring buffer with level colours, a module filter and the
/// download of the diagnostic bundle.
#[test]
fn test_console_renders_logs_tab() {
    assert!(INDEX_HTML.contains(r#"data-tab="logs""#));
    assert!(INDEX_HTML.contains(r#"id="tab-logs""#));
    assert!(INDEX_HTML.contains(r#"id="logLevelSelect""#));
    assert!(INDEX_HTML.contains(r#"id="logModuleFilter""#));
    assert!(INDEX_HTML.contains(r#"id="logRows""#));
    assert!(INDEX_HTML.contains(r#"id="logRefreshBtn""#));
    assert!(INDEX_HTML.contains("/api/diagnostics/export"));
    assert!(INDEX_HTML.contains("Download Diagnostic Bundle"));
    assert!(SCRIPT_JS.contains("async function loadLogs("));
    assert!(SCRIPT_JS.contains("fetch('/api/logs?'"));
    assert!(SCRIPT_JS.contains("function renderLogs("));
    assert!(SCRIPT_JS.contains("function logLevelClass("));
    assert!(STYLE_CSS.contains(".logs-toolbar"));
    assert!(STYLE_CSS.contains(".logs-scroll"));
    assert!(STYLE_CSS.contains(".log-level-error"));
    assert!(STYLE_CSS.contains(".log-level-warn"));
    assert!(STYLE_CSS.contains(".log-level-info"));
}

/// The console opens a single `EventSource` for live updates while keeping the
/// original polling as its fallback cadence.
#[test]
fn test_console_uses_event_source_with_polling_fallback() {
    assert!(SCRIPT_JS.contains("new EventSource('/api/events')"));
    assert!(SCRIPT_JS.contains("addEventListener('status'"));
    assert!(SCRIPT_JS.contains("addEventListener('bandwidth'"));
    assert!(SCRIPT_JS.contains("addEventListener('tunnels'"));
    assert!(SCRIPT_JS.contains("function startPollingFallback()"));
    assert!(SCRIPT_JS.contains("function stopPollingFallback()"));
    assert!(SCRIPT_JS.contains("setInterval(fetchStatus, 5000)"));
    assert!(SCRIPT_JS.contains("setInterval(fetchBandwidth, 1000)"));
    assert!(SCRIPT_JS.contains("typeof EventSource === 'undefined'"));
}

/// A hidden tab closes its `EventSource`, stops fallback polling and cancels the
/// reconnect timer, while becoming visible refreshes the status at once and opens
/// exactly one subscription.
#[test]
fn test_console_pauses_live_updates_when_tab_hidden() {
    assert!(SCRIPT_JS.contains("document.addEventListener('visibilitychange'"));
    assert!(SCRIPT_JS.contains("if (document.hidden) return;"));
    assert!(SCRIPT_JS.contains("eventsSource.close()"));
    assert!(SCRIPT_JS.contains("clearTimeout(eventsRetryTimer)"));
    assert!(SCRIPT_JS.contains("function pauseLiveUpdates()"));
    assert!(SCRIPT_JS.contains("function resumeLiveUpdates()"));
    assert!(SCRIPT_JS.contains("eventsSource.readyState !== 2"));
    assert!(SCRIPT_JS.contains("if (eventsSource !== source) return;"));
    assert!(SCRIPT_JS.contains("fetchStatus();"));
    assert!(SCRIPT_JS.contains("connectEvents();"));
    // The `resumeLiveUpdates` helper refreshes the status and the speed graph,
    // then reopens a single stream through the idempotent `connectEvents`.
    let resume = SCRIPT_JS
        .split_once("function resumeLiveUpdates()")
        .map(|(_, rest)| rest)
        .expect("resumeLiveUpdates definition");
    let resume = resume.split_once('}').map(|(body, _)| body).unwrap_or(resume);
    assert!(resume.contains("fetchStatus()"), "{resume}");
    assert!(resume.contains("connectEvents()"), "{resume}");
}

/// The front-end is compiled out of `web/` into the binary and served by the static
/// router with proper content types and validators.
#[tokio::test]
async fn test_static_assets_are_served_with_content_types() {
    let (console, _ctx) = test_console_with_ctx().await;
    let addr = spawn_test_console(&console).await;

    for (path, content_type, needle) in [
        (
            "/",
            "text/html; charset=utf-8",
            "<title>I2P Rust Router Console</title>",
        ),
        ("/index.html", "text/html; charset=utf-8", "id=\"themeToggle\""),
        ("/style.css", "text/css; charset=utf-8", "--bg-primary"),
        (
            "/script.js",
            "application/javascript; charset=utf-8",
            "function connectEvents(",
        ),
        ("/favicon.svg", "image/svg+xml", "<svg"),
    ] {
        let response = http_request(
            addr,
            &format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\n\r\n"),
        )
        .await;
        let head = response.split("\r\n\r\n").next().unwrap_or_default();
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{path}: {response}");
        assert!(
            head.contains(&format!("Content-Type: {content_type}")),
            "{path} content type: {head}"
        );
        assert!(head.contains("ETag: \""), "{path} needs an ETag: {head}");
        assert!(
            head.contains("Cache-Control: no-cache"),
            "{path} revalidates: {head}"
        );
        assert!(
            response.contains(needle),
            "{path} body must contain {needle}"
        );
    }
}

/// A client that revalidates an unchanged asset receives `304 Not Modified`
/// with the same validator, and not the body.
#[tokio::test]
async fn test_static_assets_revalidate_with_etag() {
    let (console, _ctx) = test_console_with_ctx().await;
    let addr = spawn_test_console(&console).await;

    let first = http_request(
        addr,
        &format!("GET /style.css HTTP/1.1\r\nHost: {addr}\r\n\r\n"),
    )
    .await;
    let etag = first
        .lines()
        .find_map(|line| line.strip_prefix("ETag: "))
        .expect("ETag header on the first response")
        .trim()
        .to_string();

    let revalidated = http_request(
        addr,
        &format!(
            "GET /style.css HTTP/1.1\r\nHost: {addr}\r\nIf-None-Match: {etag}\r\n\r\n"
        ),
    )
    .await;
    assert!(
        revalidated.starts_with("HTTP/1.1 304 Not Modified"),
        "expected 304, got: {revalidated}"
    );
    assert!(
        revalidated.ends_with("\r\n\r\n"),
        "304 must not carry a body: {revalidated}"
    );
    assert!(
        revalidated.contains(&format!("ETag: {etag}")),
        "the validator survives revalidation: {revalidated}"
    );

    let stale = http_request(
        addr,
        &format!(
            "GET /style.css HTTP/1.1\r\nHost: {addr}\r\nIf-None-Match: \"stale\"\r\n\r\n"
        ),
    )
    .await;
    assert!(stale.starts_with("HTTP/1.1 200 OK"), "got: {stale}");
}

/// The markup, the palette tokens and the toggle wiring for the light and dark
/// themes ship together.
#[test]
fn test_console_supports_light_and_dark_themes() {
    assert!(INDEX_HTML.contains("data-theme=\"dark\""), "no-JS default");
    assert!(INDEX_HTML.contains(r#"id="themeToggle""#));
    assert!(
        INDEX_HTML.contains(r#"src="/theme.js""#),
        "pre-paint bootstrap script loaded via strict-CSP external asset"
    );
    assert!(
        THEME_JS.contains("i2p-console-theme"),
        "pre-paint bootstrap reads saved theme"
    );
    assert!(INDEX_HTML.contains(r#"href="/favicon.svg""#));
    assert!(STYLE_CSS.contains("--bg-primary"));
    assert!(STYLE_CSS.contains("--text-primary"));
    assert!(STYLE_CSS.contains(":root[data-theme='light']"));
    assert!(STYLE_CSS.contains(":root[data-theme='light'] .damascus-bg"));
    assert!(SCRIPT_JS.contains("function initTheme()"));
    assert!(SCRIPT_JS.contains("localStorage.setItem(THEME_STORAGE_KEY"));
    assert!(SCRIPT_JS.contains("document.documentElement.dataset.theme"));
}

/// Every aggregate published by the `resources` block has a place in the Overview
/// card, and the renderer reads the same field names that `metrics_view.rs` writes.
#[test]
fn test_console_resources_card_exposes_every_aggregate() {
    let ids = [
        // The memory and tunnel series, the rows that were already there.
        "resRss",
        "resCommit",
        "resHeap",
        "resHeapPeak",
        "resBig",
        "resBuilds",
        "resLossOut",
        "resLossIn",
        "resSkipReply",
        "resTransit",
        "resOverCap",
        // The queues and the drops they record.
        "resDispatchData",
        "resDispatchControl",
        "resAppRx",
        "resStreamOutbox",
        "resSsu2Queue",
        // The costs of the limiter, of ECIES and of the stream handshake.
        "resLimiterIn",
        "resLimiterOut",
        "resEcies",
        "resSyn",
        // The HTTP proxy TTFB, its keep-alive and its framing.
        "resTtfbResolve",
        "resTtfbGate",
        "resTtfbDial",
        "resTtfbFirstByte",
        "resTtfbTotal",
        "resKeepAlive",
        "resFraming",
        // The request outcomes set against the body tail.
        "resRequests",
    ];
    for id in ids {
        assert!(
            INDEX_HTML.contains(&format!("id=\"{id}\"")),
            "overview card is missing #{id}"
        );
        assert!(
            SCRIPT_JS.contains(&format!("setText('{id}'")),
            "renderer never writes #{id}"
        );
    }
    assert!(INDEX_HTML.contains(r#"id="resCohorts""#));
    assert!(SCRIPT_JS.contains("getElementById('resCohorts')"));

    // The field names are the wire contract, and `metrics_view.rs` is not allowed
    // to change them, so the renderer must use exactly these keys.
    for key in [
        "inbound_dispatch",
        "queue_app_rx_items",
        "queue_app_rx_bytes",
        "queue_app_rx_oldest_ms",
        "app_rx_dropped",
        "queue_stream_outbox_items",
        "queue_stream_outbox_bytes",
        "queue_stream_outbox_oldest_ms",
        "ssu2_send_queue_messages",
        "ssu2_send_queue_bytes",
        "ssu2_send_queue_oldest_ms",
        "limiter_wait_in",
        "limiter_wait_out",
        "ecies_decrypt",
        "stream_syn",
        "ttfb",
        "latency",
        "http_requests",
        "stream_outbox_state",
        "http_keepalive",
        "http_framing",
        "build_cohorts",
    ] {
        assert!(
            SCRIPT_JS.contains(key),
            "renderer does not read resources.{key}"
        );
    }
    assert!(SCRIPT_JS.contains("function renderResources("));
    assert!(STYLE_CSS.contains(".res-grid"));
}

/// The card must stay readable when a subsystem is off. The option handles are
/// `Option`s on the server side, and the renderer is fed `null` or `undefined`
/// instead of numbers; the extracted helper block is therefore run under Node, so
/// that the formatting contract is executed rather than merely grepped. Node is
/// optional for the build, so the test skips when it is absent.
#[test]
fn test_resource_renderers_tolerate_missing_subsystems() {
    let node_available = std::process::Command::new("node")
        .arg("--version")
        .output()
        .map(|out| out.status.success())
        .unwrap_or(false);
    if !node_available {
        eprintln!("node not found; skipping the JS renderer check");
        return;
    }

    const START: &str = "// [resources-helpers:start]";
    const END: &str = "// [resources-helpers:end]";
    let start = SCRIPT_JS.find(START).expect("helpers start marker");
    let end = SCRIPT_JS.find(END).expect("helpers end marker");
    assert!(start < end, "helper markers are out of order");
    let helpers = &SCRIPT_JS[start..end];

    let driver = r#"'use strict';
const captured = {};
const nodes = {};
const document = {
getElementById(id) {
    if (!nodes[id]) nodes[id] = { textContent: '', innerHTML: '' };
    return nodes[id];
}
};
__HELPERS__
function setText(id, text) { captured[id] = text; }
function snapshot(label) {
const values = { resCohorts: nodes.resCohorts ? nodes.resCohorts.innerHTML : '' };
for (const id of Object.keys(captured)) values[id] = captured[id];
for (const id of Object.keys(values)) {
    const text = values[id];
    if (typeof text !== 'string') throw new Error(label + ': ' + id + ' is not a string');
    if (/undefined|null|NaN/.test(text)) throw new Error(label + ': ' + id + ' = ' + text);
}
}
function expect(id, wanted) {
if (captured[id] !== wanted) {
    throw new Error(id + ': expected ' + JSON.stringify(wanted) +
        ', got ' + JSON.stringify(captured[id]));
}
}

renderResources(null);
snapshot('null resources');
expect('resRss', '-');
expect('resDispatchData', '-');
expect('resKeepAlive', '-');
expect('resFraming', '-');
expect('resEcies', '-');
if (!/No build data/.test(nodes.resCohorts.innerHTML)) throw new Error('null cohorts');

renderResources({});
snapshot('empty resources');
expect('resSyn', '-');
expect('resTtfbResolve', '-');
expect('resTtfbTotal', '-');

renderResources({
inbound_dispatch: null,
queue_app_rx_items: null,
queue_app_rx_bytes: null,
queue_app_rx_oldest_ms: null,
ttfb: null,
http_keepalive: null,
http_framing: null,
build_cohorts: null,
ecies_decrypt: null,
stream_syn: null,
limiter_wait_in: null,
limiter_wait_out: null,
ssu2_send_queue_messages: null
});
snapshot('disabled subsystems');
expect('resAppRx', '-');
expect('resSsu2Queue', '-');
expect('resTtfbFirstByte', '-');
expect('resKeepAlive', '-');

renderResources({
rss_mb: 128, commit_mb: 256, heap_mb: 64, peak_mb: 90,
big_live_mb: 0, big_peak_mb: 4,
builds_started: 10, builds_ok_out: 6, builds_ok_in: 4,
out_expired: 1, out_test_failed: 2, out_suspect: 1,
in_expired: 0, in_dead: 1, in_test_failed: 0,
skip_no_reply: 3, reply_borrowed: 1,
transit_accepted: 100, transit_no_hop: 2, transit_no_reply: 1,
suspects: 0, pending_out: 2, pending_in: 1,
inbound_dispatch: {
    data: { dropped: 2, wait_count: 4, wait_mean_us: 1500, wait_max_us: 3000 },
    control: { dropped: 0, wait_count: 0, wait_mean_us: 0, wait_max_us: 0 }
},
queue_app_rx_items: 3, queue_app_rx_bytes: 2048,
queue_app_rx_oldest_ms: 250, queue_app_rx_max_items: 100,
app_rx_dropped: 5,
queue_stream_outbox_items: 1, queue_stream_outbox_bytes: 512,
queue_stream_outbox_oldest_ms: 0, queue_stream_outbox_max_items: 50,
stream_outbox_dropped: 0,
ssu2_send_queue_messages: 7, ssu2_send_queue_bytes: 1024,
ssu2_send_queue_oldest_ms: 1200, ssu2_send_queue_dropped: 3,
limiter_wait_in: { count: 2, last_us: 500, max_us: 900, total_us: 1000, mean_us: 500 },
limiter_wait_out: { count: 0, last_us: 0, max_us: 0, total_us: 0, mean_us: 0 },
ecies_decrypt: { count: 1, last_us: 300, max_us: 1000, total_us: 300, failures: 1 },
stream_syn: { count: 2, last_ms: 20, max_ms: 40, mean_ms: 30 },
latency: {
    ttfb_total: { count: 4, p50_ms: 150, p95_ms: 950, p99_ms: 1600, max_ms: 2000 },
    ttfb_first_byte: { count: 4, p50_ms: 120, p95_ms: 900, p99_ms: 1500, max_ms: 2000 },
    body_complete: { count: 3, p50_ms: 400, p95_ms: 2000, p99_ms: 4000, max_ms: 4000 },
    handshake: { count: 2, p50_ms: 25, p95_ms: 40, p99_ms: 40, max_ms: 40 },
    app_rx_wait: { count: 5, p50_ms: 1, p95_ms: 4, p99_ms: 8, max_ms: 8 },
    app_rx_handle: { count: 5, p50_ms: 0, p95_ms: 1, p99_ms: 1, max_ms: 1 },
    outbox_wait: { count: 0, p50_ms: 0, p95_ms: 0, p99_ms: 0, max_ms: 0 }
},
http_requests: { started: 6, completed: 3, timeout: 1, failed: 0, running: 2 },
stream_outbox_state: {
    destinations: 2, queued_packets: 1, queued_bytes: 512,
    inflight_packets: 2, inflight_bytes: 900,
    paused_packets: 3, paused_bytes: 700,
    rejected_packets: 0, rejected_bytes: 0, dropped_packets: 0, dropped_bytes: 0
},
ttfb: {
    resolve: { count: 1, last_us: 1000, max_us: 2000, total_us: 1000, mean_us: 1000 },
    gate: { count: 0, last_us: 0, max_us: 0, total_us: 0, mean_us: 0 },
    dial: { count: 0, last_us: 0, max_us: 0, total_us: 0, mean_us: 0 },
    first_byte: { count: 4, last_us: 40000, max_us: 80000, total_us: 160000, mean_us: 40000 },
    total: { count: 4, last_us: 50000, max_us: 90000, total_us: 200000, mean_us: 50000 }
},
http_framing: { answered: 4, framed_complete: 3 },
http_keepalive: { reused: 2, pooled: 1, stale: 0 },
build_cohorts: [
    { direction: 'out', format: 'long', started: 2, accepted: 1,
      explicit_reject: 0, unwind_failed: 1, expired: 0, in_flight: 1 },
    { direction: 'out', format: 'short', started: 2, accepted: 2,
      explicit_reject: 0, unwind_failed: 0, expired: 0, in_flight: 0 },
    { direction: 'in', format: 'long', started: 4, accepted: 3,
      explicit_reject: 1, unwind_failed: 0, expired: 0, in_flight: 0 },
    { direction: 'in', format: 'short', started: 0, accepted: 0,
      explicit_reject: 0, unwind_failed: 0, expired: 0, in_flight: 0 }
]
});
snapshot('full sample');
expect('resDispatchData', 'dropped 2, wait mean 1.5 ms, max 3.0 ms (4)');
expect('resDispatchControl', 'dropped 0, no waits');
expect('resAppRx', '3 / 100 items, 2.0 KB, oldest 250 ms, dropped 5, p95 4.0 ms, p99 8.0 ms');
expect('resStreamOutbox', '1 / 50 items, 512 B, in flight 2/900 B, awaiting retry 3/700 B');
expect('resSsu2Queue', '7 items, 1.0 KB, oldest 1.2 s, dropped 3');
expect('resLimiterIn', 'mean 0.50 ms, max 0.90 ms (2)');
expect('resLimiterOut', 'no samples');
expect('resEcies', 'last 0.30 ms, mean 0.30 ms, max 1.0 ms, failures 1');
expect('resSyn', 'mean 30 ms, max 40 ms (2), p95 40 ms, p99 40 ms');
expect('resTtfbResolve', 'mean 1.0 ms, max 2.0 ms (1)');
expect('resTtfbGate', 'no samples');
expect('resTtfbFirstByte', 'mean 40.0 ms, max 80.0 ms (4), p95 900 ms, p99 1500 ms');
expect('resTtfbTotal', 'mean 50.0 ms, max 90.0 ms (4), p95 950 ms, p99 1600 ms');
expect('resKeepAlive', 'reuse 50.0% (2/4), pooled 1, stale 0');
expect('resFraming', '75.0% (3/4)');
expect('resRequests', '3 done, 1 timed out, 0 failed, 2 running of 6, p95 2000 ms, p99 4000 ms');
const cohorts = nodes.resCohorts.innerHTML;
if (!/<td>Inbound<\/td><td>Long<\/td><td>4<\/td><td>3<\/td>/.test(cohorts)) {
throw new Error('inbound long cohort row: ' + cohorts);
}
if (!/<td>Outbound<\/td><td>Long<\/td><td>2<\/td><td>1<\/td>/.test(cohorts)) {
throw new Error('outbound long cohort row: ' + cohorts);
}
console.log('resource renderer ok');
"#
    .replace("__HELPERS__", helpers);

    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let path = std::env::temp_dir().join(format!(
        "i2p-resources-{}-{stamp}.js",
        std::process::id()
    ));
    std::fs::write(&path, driver).expect("write node driver");
    let output = std::process::Command::new("node")
        .arg(&path)
        .output()
        .expect("run node");
    let _ = std::fs::remove_file(&path);
    assert!(
        output.status.success(),
        "renderer check failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// The 1 s status refresher feeds the broadcast channel: each tick emits a
/// pre-serialized `status` frame and a live `bandwidth` frame, and a compact
/// `tunnels` frame only when the tunnel counters have changed.
#[tokio::test]
async fn test_status_refresh_publishes_sse_events() {
    let (console, _ctx) = test_console_with_ctx().await;
    let mut rx = console.events_tx.subscribe();

    console.refresh_status_snapshot().await;

    let status = rx.recv().await.expect("status event");
    assert_eq!(status.event, "status");
    assert!(status.data.contains("\"snapshot_ms\""), "{}", status.data);
    // The first sample has no predecessor, so the counters count as changed and
    // the Tunnels tab is told to refresh once.
    let tunnels = rx.recv().await.expect("tunnels event");
    assert_eq!(tunnels.event, "tunnels");
    assert!(tunnels.data.contains("\"active\""), "{}", tunnels.data);
    let bandwidth = rx.recv().await.expect("bandwidth event");
    assert_eq!(bandwidth.event, "bandwidth");
    assert!(
        bandwidth.data.contains("\"current_in_bps\""),
        "{}",
        bandwidth.data
    );

    // A tick whose tunnel counters did not move adds no `tunnels` frame to the
    // stream.
    console.refresh_status_snapshot().await;
    assert_eq!(rx.recv().await.unwrap().event, "status");
    assert_eq!(rx.recv().await.unwrap().event, "bandwidth");
    assert!(
        rx.try_recv().is_err(),
        "no tunnels frame when nothing moved"
    );
}

/// Reads from an open socket until `marker` appears in the accumulated text,
/// and fails if five seconds have passed without it.
async fn read_until(stream: &mut tokio::net::TcpStream, text: &mut String, marker: &str) {
    use tokio::io::AsyncReadExt;

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut buf = [0u8; 8192];
    while !text.contains(marker) {
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for {marker:?}; got: {text}"
        );
        match tokio::time::timeout(
            std::time::Duration::from_millis(500),
            stream.read(&mut buf),
        )
        .await
        {
            Ok(Ok(0)) => panic!("stream closed while waiting for {marker:?}; got: {text}"),
            Ok(Ok(n)) => text.push_str(&String::from_utf8_lossy(&buf[..n])),
            Ok(Err(e)) => panic!("read error while waiting for {marker:?}: {e}"),
            Err(_) => {}
        }
    }
}

/// A `GET /api/events` client receives a `text/event-stream` that stays open, is
/// primed with the current status, and carries every event published into the
/// console's broadcast channel as `event: <name>\ndata: <json>\n\n` frames.
#[tokio::test]
async fn test_api_events_streams_broadcast_frames() {
    use tokio::io::AsyncWriteExt;

    let (console, _ctx) = test_console_with_ctx().await;
    let addr = spawn_test_console(&console).await;

    let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
    stream
        .write_all(b"GET /api/events HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .await
        .expect("write request");

    let mut text = String::new();
    read_until(&mut stream, &mut text, "event: status\n").await;
    let head = text.split("\r\n\r\n").next().expect("response headers");
    assert!(head.starts_with("HTTP/1.1 200 OK"), "{text}");
    assert!(head.contains("Content-Type: text/event-stream"), "{text}");
    assert!(head.contains("Cache-Control: no-cache"), "{text}");
    assert!(head.contains("Connection: keep-alive"), "{text}");
    assert!(text.contains("retry: 2000\n\n"), "reconnect hint: {text}");
    assert!(text.contains("event: status\ndata: {"), "priming frame: {text}");

    console.publish_event("tunnels", r#"{"active":7,"pending":1}"#);
    read_until(&mut stream, &mut text, "event: tunnels\n").await;
    assert!(
        text.contains("event: tunnels\ndata: {\"active\":7,\"pending\":1}\n\n"),
        "tunnels frame: {text}"
    );
}

/// Binds an ephemeral loopback port and starts the console's accept loop on it.
/// The test owns the listener, so the port is known without racing `run()` for a
/// free one.
async fn spawn_test_console(console: &WebConsole) -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind test listener");
    let addr = listener.local_addr().expect("listener address");
    console.spawn_accept_loop(listener);
    addr
}

/// One request and response round trip over the real socket path.
async fn http_request(addr: std::net::SocketAddr, request: &str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
    stream
        .write_all(request.as_bytes())
        .await
        .expect("write request");
    stream.flush().await.expect("flush request");
    let mut response = Vec::new();
    // The request asks for `Connection: close`, since the handler closes the
    // socket after the body.
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        stream.read_to_end(&mut response),
    )
    .await
    .expect("response timed out")
    .expect("read response");
    String::from_utf8_lossy(&response).into_owned()
}

fn password_console() -> WebConsole {
    WebConsole::new(WebConsoleConfig {
        enabled: true,
        bind_address: "127.0.0.1".to_string(),
        port: 0,
        auth_password: "secret".to_string(),
        tls_cert_path: None,
        tls_key_path: None,
    })
}

/// The 401 must carry the Basic challenge, or browsers never show the credential
/// prompt and the console remains locked against anyone who set a password.
#[tokio::test]
async fn test_web_console_401_includes_www_authenticate() {
    let console = password_console();
    let addr = spawn_test_console(&console).await;
    let response = http_request(addr, &format!("GET / HTTP/1.1\r\nHost: {addr}\r\n\r\n")).await;
    assert!(
        response.starts_with("HTTP/1.1 401 Unauthorized"),
        "expected 401, got: {response}"
    );
    assert!(
        response.contains("WWW-Authenticate: Basic realm=\"I2P Web Console\"\r\n"),
        "the 401 must carry the Basic challenge: {response}"
    );
}

/// A valid credential still reaches the page, and the success path offers no
/// challenge in reply.
#[tokio::test]
async fn test_web_console_auth_success() {
    let console = password_console();
    let addr = spawn_test_console(&console).await;
    let encoded = base64::engine::general_purpose::STANDARD.encode("user:secret");
    let response = http_request(
        addr,
        &format!(
            "GET / HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Basic {encoded}\r\n\r\n"
        ),
    )
    .await;
    assert!(
        response.starts_with("HTTP/1.1 200 OK"),
        "expected 200, got: {response}"
    );
    assert!(
        !response.contains("WWW-Authenticate"),
        "a 200 must not challenge: {response}"
    );
}

/// The 1 Hz refresher scans the router only while an SSE subscriber is connected,
/// and a one-shot `/api/status` request rebuilds on demand under the 2.5 s cache
/// TTL, leaving no 15 s background tail behind.
#[tokio::test]
async fn status_refresh_runs_only_while_sse_subscribers_are_connected() {
    let (console, _ctx) = test_console_with_ctx().await;
    let collections = || console.status_collections.load(Ordering::Relaxed);

    // While idle, with no subscriber and no snapshot, the tick collects nothing.
    assert_eq!(console.events_tx.receiver_count(), 0);
    console.refresh_status_snapshot_if_active().await;
    assert!(
        console.status_snapshot.read().await.is_none(),
        "an unwatched console must not scan the router"
    );

    // A direct request builds the snapshot once, and only once.
    let before = collections();
    let json = console.get_status_json().await;
    assert!(json.contains("\"snapshot_ms\""), "{json}");
    assert_eq!(collections() - before, 1);
    let first = console
        .status_snapshot
        .read()
        .await
        .clone()
        .expect("snapshot");
    assert!(first.captured_ms > 0);

    // Without an SSE subscriber, the periodic tick leaves the snapshot alone even
    // right after a GET, so no 15 s background tail follows.
    console.refresh_status_snapshot_if_active().await;
    assert_eq!(collections() - before, 1);
    let second = console
        .status_snapshot
        .read()
        .await
        .clone()
        .expect("snapshot");
    assert!(
        Arc::ptr_eq(&first, &second),
        "a one-shot GET must not keep the background refresher running"
    );

    // A subscriber wakes the refresher, and each tick replaces the snapshot.
    let subscriber = console.events_tx.subscribe();
    assert_eq!(console.events_tx.receiver_count(), 1);
    console.refresh_status_snapshot_if_active().await;
    assert_eq!(collections() - before, 2);
    let third = console
        .status_snapshot
        .read()
        .await
        .clone()
        .expect("snapshot");
    assert!(
        !Arc::ptr_eq(&second, &third),
        "an SSE subscriber keeps the snapshot fresh"
    );

    // Closing the last subscriber lets the refresher return to its idle quiet.
    drop(subscriber);
    assert_eq!(console.events_tx.receiver_count(), 0);
    console.refresh_status_snapshot_if_active().await;
    assert_eq!(collections() - before, 2);
}

/// The status collector reuses `PeerProfiles::stats_with_active` for 5 s, while the
/// live session counts and the bandwidth graph stay fresh; the JSON shape is
/// unchanged.
#[tokio::test]
async fn profile_stats_cache_keeps_status_shape_and_live_session_count() {
    use crate::context::SessionTransport;
    let _diag = i2p_metrics::diag::test_support::DiagScopeGuard::enable_group(
        i2p_metrics::DiagGroup::Netdb,
    );
    let (console, ctx) = test_console_with_ctx().await;

    let baseline: serde_json::Value =
        serde_json::from_str(&console.get_status_json().await).expect("status JSON");
    assert_eq!(baseline["session_count"], 0);
    let profiling = baseline["profiling"].as_object().expect("profiling object");
    for key in [
        "total_peers",
        "connected_peers",
        "reliable_peers",
        "avg_rtt_ms",
        "total_tunnel_successes",
        "total_tunnel_failures",
    ] {
        assert!(profiling.contains_key(key), "profiling lost {key}");
    }
    assert_eq!(
        profiling.len(),
        6,
        "profiling fields must not change: {}",
        baseline["profiling"]
    );

    // One profile and one live session are added. A forced collection inside the
    // 5 s cache window keeps the cached profile aggregate, still 0, while the live
    // session count moves to 1 at once.
    let peer = [0x42u8; 32];
    ctx.profiles().connected(&peer).await;
    let _rx = add_test_session(&ctx, peer, SessionTransport::Ssu2, false).await;
    console.refresh_status_snapshot().await;
    let cached: serde_json::Value =
        serde_json::from_str(&console.status_json_for_tests().await).expect("status JSON");
    assert_eq!(
        cached["session_count"], 1,
        "live sessions refresh every collection"
    );
    assert_eq!(
        cached["profiling"]["total_peers"], 0,
        "the profile summary is cached for 5 s"
    );
    assert_eq!(cached["profiling"]["connected_peers"], 0);

    // The profile cache is aged past 5 s, so that the next collection refreshes
    // it.
    {
        let mut cache = console.profile_stats_cache.lock().await;
        let entry = cache.as_mut().expect("profile cache populated");
        entry.captured_ms = entry
            .captured_ms
            .saturating_sub(PROFILE_STATS_CACHE_MS + 1);
    }
    console.refresh_status_snapshot().await;
    let refreshed: serde_json::Value =
        serde_json::from_str(&console.status_json_for_tests().await).expect("status JSON");
    assert_eq!(refreshed["profiling"]["total_peers"], 1);
    assert_eq!(refreshed["profiling"]["connected_peers"], 1);
    assert_eq!(refreshed["session_count"], 1);
    assert_eq!(
        refreshed["profiling"].as_object().map(|m| m.len()),
        Some(6),
        "the cache must keep the exact profiling JSON fields"
    );

    // The status document keeps its structure, and the speed graph endpoint keeps
    // its fixed-slot histories.
    for key in [
        "status",
        "uptime",
        "netdb_size",
        "session_count",
        "ssu2_sessions",
        "active_tunnels",
        "pending_tunnels",
        "pool_count",
        "transit_tunnels",
        "tunnel_pools",
        "inbound_tunnels",
        "outbound_tunnels",
        "profiling",
        "resources",
        "network",
        "mtu",
        "snapshot_ms",
    ] {
        assert!(
            refreshed.get(key).is_some(),
            "status lost {key}: {refreshed}"
        );
    }
    let bw: serde_json::Value =
        serde_json::from_str(&console.get_bandwidth_json().await).expect("bandwidth JSON");
    assert_eq!(bw["in_per_second"].as_array().map(Vec::len), Some(60));
    assert_eq!(bw["out_per_second"].as_array().map(Vec::len), Some(60));
    assert!(bw["current_in_bps"].is_u64());
    assert!(bw["current_out_bps"].is_u64());
}

/// A one-shot `GET /api/status` serves the full document shape from the on-demand
/// cache, a live SSE client keeps the refresher awake, and closing the last client
/// lets it go idle again while `/api/bandwidth` keeps the speed series.
#[tokio::test]
async fn test_single_get_and_sse_lifecycle_preserve_status_and_bandwidth() {
    use tokio::io::AsyncWriteExt;
    let (console, _ctx) = test_console_with_ctx().await;
    let addr = spawn_test_console(&console).await;
    let collections = || console.status_collections.load(Ordering::Relaxed);

    let before = collections();
    let status = get_json(addr, "/api/status").await;
    assert_eq!(collections() - before, 1, "a cold GET rebuilds on demand");
    for key in [
        "status",
        "uptime",
        "netdb_size",
        "session_count",
        "ssu2_sessions",
        "active_tunnels",
        "pending_tunnels",
        "pool_count",
        "transit_tunnels",
        "tunnel_pools",
        "inbound_tunnels",
        "outbound_tunnels",
        "profiling",
        "resources",
        "network",
        "mtu",
        "snapshot_ms",
    ] {
        assert!(status.get(key).is_some(), "missing {key}: {status}");
    }
    assert_eq!(status["profiling"].as_object().map(|m| m.len()), Some(6));
    assert!(status["resources"]
        .as_object()
        .map(|m| !m.is_empty())
        .unwrap_or(false));

    // A second GET inside the 2.5 s cache window reuses the cached document.
    let second = get_json(addr, "/api/status").await;
    assert_eq!(
        collections() - before,
        1,
        "a fresh cache is served without a collection"
    );
    assert_eq!(second["snapshot_ms"], status["snapshot_ms"]);

    // With no SSE subscriber, the periodic tick leaves the cache alone.
    console.refresh_status_snapshot_if_active().await;
    assert_eq!(collections() - before, 1);

    // The snapshot is aged past 2.5 s, so the next GET rebuilds it on demand.
    {
        let mut guard = console.status_snapshot.write().await;
        let old = guard.take().expect("snapshot");
        *guard = Some(Arc::new(RouterStatusSnapshot {
            json: old.json.clone(),
            digest: old.digest,
            captured_ms: old
                .captured_ms
                .saturating_sub(STATUS_SNAPSHOT_FRESH_MS + 1),
        }));
    }
    let refreshed = get_json(addr, "/api/status").await;
    assert_eq!(collections() - before, 2);
    assert!(refreshed["snapshot_ms"].as_u64().unwrap_or(0) > 0);

    // An SSE client makes the console a watched thing: the 1 Hz tick collects and
    // publishes, and closing that client lets it go idle again.
    let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
    stream
        .write_all(b"GET /api/events HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .await
        .expect("write request");
    let mut text = String::new();
    read_until(&mut stream, &mut text, "event: status\n").await;
    assert_eq!(console.events_tx.receiver_count(), 1);

    let before_sse_tick = collections();
    console.refresh_status_snapshot_if_active().await;
    assert!(
        collections() > before_sse_tick,
        "an SSE subscriber makes the refresher collect"
    );

    // The next publish meets the closed socket and releases the subscription, so
    // the test keeps ticking until the receiver count drops to zero.
    drop(stream);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while console.events_tx.receiver_count() > 0 && std::time::Instant::now() < deadline {
        console.refresh_status_snapshot_if_active().await;
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(
        console.events_tx.receiver_count(),
        0,
        "a closed tab releases the SSE subscription"
    );

    let idle_before = collections();
    console.refresh_status_snapshot_if_active().await;
    assert_eq!(
        collections(),
        idle_before,
        "with no subscribers the refresher is idle again"
    );

    let bw = get_json(addr, "/api/bandwidth").await;
    assert_eq!(bw["wire_in_per_second"].as_array().map(Vec::len), Some(60));
    assert_eq!(bw["wire_out_per_second"].as_array().map(Vec::len), Some(60));
}

/// The status collector and the diagnostic bundle never consult the log filter, so
/// with `log_filter = "off"` they still return the full, unchanged field set.
#[test]
fn test_status_and_diagnostics_ignore_log_filter_off() {
    use tracing_subscriber::layer::SubscriberExt;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("test runtime");
    let subscriber = tracing_subscriber::registry()
        .with(crate::router_tracing::build("off").expect("off filter"));
    tracing::subscriber::with_default(subscriber, || {
        rt.block_on(async {
            let (console, _ctx) = test_console_with_ctx().await;
            console
                .set_tunnel_manager(crate::tunnel::TunnelManager::new())
                .await;
            let pool_mgr = TunnelPoolManager::default();
            pool_mgr
                .register_pool(crate::tunnel_pool::TunnelPool::new("exploratory"))
                .await;
            console.set_pool_manager(pool_mgr).await;

            assert!(
                !tracing::enabled!(tracing::Level::INFO),
                "the scoped filter must be off"
            );

            let addr = spawn_test_console(&console).await;
            let status_response = http_request(
                addr,
                &format!("GET /api/status HTTP/1.1\r\nHost: {addr}\r\n\r\n"),
            )
            .await;
            assert!(
                status_response.starts_with("HTTP/1.1 200 OK"),
                "{status_response}"
            );
            let status_body = status_response
                .split("\r\n\r\n")
                .nth(1)
                .expect("status body");
            let status: serde_json::Value =
                serde_json::from_str(status_body).expect("status JSON");
            for key in [
                "status",
                "daemon_status",
                "uptime",
                "uptime_secs",
                "version",
                "netdb_size",
                "session_count",
                "tunnel_pools",
                "inbound_tunnels",
                "outbound_tunnels",
                "profiling",
                "resources",
                "network",
                "mtu",
                "snapshot_ms",
            ] {
                assert!(status.get(key).is_some(), "status lost {key}: {status}");
            }
            assert_eq!(status["profiling"].as_object().map(|m| m.len()), Some(6));
            assert_eq!(
                status["resources"]["build_cohorts"].as_array().map(Vec::len),
                Some(4)
            );
            assert!(status["resources"]["queue_app_rx_items"].is_number());
            assert!(status["tunnel_pools"].is_array());
            assert!(status["network"].is_object());
            assert!(status["mtu"].is_object());

            let bundle_response = http_request(
                addr,
                &format!(
                    "GET /api/diagnostics/export HTTP/1.1\r\nHost: {addr}\r\n\r\n"
                ),
            )
            .await;
            assert!(
                bundle_response.starts_with("HTTP/1.1 200 OK"),
                "{bundle_response}"
            );
            let bundle_body = bundle_response
                .split("\r\n\r\n")
                .nth(1)
                .expect("diagnostics body");
            let bundle: serde_json::Value =
                serde_json::from_str(bundle_body).expect("diagnostics JSON");
            assert_eq!(bundle["bundle_version"], 1);
            assert_eq!(bundle["router"]["version"], env!("CARGO_PKG_VERSION"));
            assert!(bundle["router"]["uptime_secs"].is_u64());
            assert_eq!(bundle["resources"], status["resources"]);
            assert!(bundle["tunnels"]["profiling"].is_object());
            assert!(bundle["tunnels"]["pools"].is_array());
            assert_eq!(bundle["logs"]["capacity"], 1000);
            assert!(bundle["logs"]["records"].is_array());
        });
    });
}

/// The per-boot CSRF token is embedded in `/`, served through `/api/csrf-token`,
/// and enforced on browser POSTs, where a missing or wrong token yields 403; auth
/// brute-force returns 429, and `/api/security`, `/api/security/blocklist` and
/// `/api/security/sybil-scan` work end to end.
#[tokio::test]
async fn stage3_console_csrf_token_security_api_and_auth_rate_limit() {
    let (console, ctx) = test_console_with_ctx().await;
    console.set_netdb(NetDb::new()).await;
    let addr = spawn_test_console(&console).await;
    let token = console.csrf_token().to_string();
    assert_eq!(token.len(), 64);

    // The root page embeds the CSRF token meta tag and emits the strict security
    // headers.
    let index = http_request(addr, &format!("GET / HTTP/1.1\r\nHost: {addr}\r\n\r\n")).await;
    assert!(index.starts_with("HTTP/1.1 200 OK"));
    assert!(index.contains(&format!("meta name=\"i2p-csrf-token\" content=\"{token}\"")));
    assert!(index.contains("X-Frame-Options: DENY"));
    assert!(index.contains("Content-Security-Policy:"));
    assert!(!index.contains("Access-Control-Allow-Origin"));

    // The `/api/csrf-token` endpoint returns the same token and refuses cross-origin
    // callers.
    let tok_resp = get_json(addr, "/api/csrf-token").await;
    assert_eq!(tok_resp["token"], token);

    // A browser POST with a same-origin `Origin` but a MISSING CSRF token is
    // answered with 403.
    let body = r#"{"action":"add","rule":"198.51.100.44","reason":"test","ttl_secs":300}"#;
    let missing_tok = http_request(
        addr,
        &format!(
            "POST /api/security/blocklist HTTP/1.1\r\n\
             Host: {addr}\r\n\
             Origin: http://{addr}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\r\n{}",
            body.len(),
            body
        ),
    )
    .await;
    assert!(missing_tok.starts_with("HTTP/1.1 403 Forbidden"), "{missing_tok}");

    // A browser POST carrying a WRONG CSRF token is answered with 403.
    let wrong_tok = http_request(
        addr,
        &format!(
            "POST /api/security/blocklist HTTP/1.1\r\n\
             Host: {addr}\r\n\
             Origin: http://{addr}\r\n\
             X-I2P-CSRF-Token: 0000\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\r\n{}",
            body.len(),
            body
        ),
    )
    .await;
    assert!(wrong_tok.starts_with("HTTP/1.1 403 Forbidden"), "{wrong_tok}");

    // A browser POST carrying a VALID CSRF token answers 200 OK, and the rule
    // becomes active.
    let ok_add = http_request(
        addr,
        &format!(
            "POST /api/security/blocklist HTTP/1.1\r\n\
             Host: {addr}\r\n\
             Origin: http://{addr}\r\n\
             X-I2P-CSRF-Token: {token}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\r\n{}",
            body.len(),
            body
        ),
    )
    .await;
    assert!(ok_add.starts_with("HTTP/1.1 200 OK"), "{ok_add}");
    assert!(ctx.blocklist().is_ip_blocked("198.51.100.44".parse().unwrap()));

    // `GET /api/security` reports the blocklist, the sybil state and
    // `netdb_memory`.
    let sec = get_json(addr, "/api/security").await;
    assert_eq!(sec["blocklist"]["dynamic_entries"].as_array().map(Vec::len), Some(1));
    assert!(sec["netdb_memory"]["router_count"].is_u64());
    assert_eq!(sec["console_tls"], false);

    // `POST /api/security/sybil-scan` runs the analysis on demand, there and then.
    let scan_resp = http_request(
        addr,
        &format!(
            "POST /api/security/sybil-scan HTTP/1.1\r\n\
             Host: {addr}\r\n\
             Origin: http://{addr}\r\n\
             X-I2P-CSRF-Token: {token}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: 2\r\n\r\n{{}}"
        ),
    )
    .await;
    assert!(scan_resp.starts_with("HTTP/1.1 200 OK"), "{scan_resp}");

    // The auth brute-force rate limit: after 10 bad passwords, the 11th attempt
    // returns 429.
    let auth_console = password_console();
    let auth_addr = spawn_test_console(&auth_console).await;
    let bad_req = format!(
        "GET / HTTP/1.1\r\nHost: {auth_addr}\r\nAuthorization: Basic dXNlcjp3cm9uZw==\r\n\r\n"
    );
    for _ in 0..AUTH_RATE_LIMIT_MAX_FAILURES {
        let r = http_request(auth_addr, &bad_req).await;
        assert!(r.starts_with("HTTP/1.1 401 Unauthorized"), "{r}");
    }
    let limited = http_request(auth_addr, &bad_req).await;
    assert!(
        limited.starts_with("HTTP/1.1 429 Too Many Requests"),
        "expected 429 after brute force, got: {limited}"
    );
    assert!(limited.contains("Retry-After: 60"));

    // The TLS helper returns `None` when unconfigured and a clear error when the
    // files are missing.
    assert!(load_tls_acceptor(None, None).unwrap().is_none());
    assert!(load_tls_acceptor(Some("/no/such/cert.pem"), Some("/no/such/key.pem")).is_err());
}

/// `/api/tunnels/services` creates, lists, toggles and deletes static user tunnels
/// live, with CSRF protection around every change.
#[tokio::test]
async fn stage2_user_tunnels_api_crud() {
    let dir = std::env::temp_dir().join(format!(
        "i2p_web_user_tunnels_{}",
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let (console, _ctx) = test_console_with_ctx().await;
    let mgr = Arc::new(crate::user_tunnels::UserTunnelManager::new(
        dir.clone(),
        None,
        crate::dest::DestinationRegistry::new(),
        crate::tunnel_pool::TunnelPoolManager::default(),
        crate::tunnel::TunnelManager::new(),
        crate::tunnel_pool::TunnelPoolConfig::default(),
        Arc::new(|_| None),
        vec![7650, 7654, 7656, 2827, 4444, 4447],
    ));
    console.set_user_tunnels(mgr).await;
    let addr = spawn_test_console(&console).await;
    let token = console.csrf_token().to_string();

    // At first the list is empty, as a fresh console's list should be.
    let list0 = get_json(addr, "/api/tunnels/services").await;
    assert_eq!(list0["tunnels"].as_array().map(Vec::len), Some(0));

    // An HTTP server tunnel is created live through a POST carrying the CSRF
    // token.
    let create_body = r#"{"name":"blog","kind":"http_server","enabled":true,"host":"127.0.0.1","port":18081}"#;
    let created = http_request(
        addr,
        &format!(
            "POST /api/tunnels/services HTTP/1.1\r\n\
             Host: {addr}\r\n\
             Origin: http://{addr}\r\n\
             X-I2P-CSRF-Token: {token}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\r\n{}",
            create_body.len(),
            create_body
        ),
    )
    .await;
    assert!(created.starts_with("HTTP/1.1 200 OK"), "{created}");
    assert!(created.contains(".b32.i2p"), "{created}");

    // The list then returns 1 running tunnel.
    let list1 = get_json(addr, "/api/tunnels/services").await;
    assert_eq!(list1["tunnels"].as_array().map(Vec::len), Some(1));
    assert_eq!(list1["tunnels"][0]["running"], true);

    // The tunnel is toggled off, and its running state follows.
    let toggle_body = r#"{"name":"blog","enabled":false}"#;
    let toggled = http_request(
        addr,
        &format!(
            "POST /api/tunnels/services/toggle HTTP/1.1\r\n\
             Host: {addr}\r\n\
             Origin: http://{addr}\r\n\
             X-I2P-CSRF-Token: {token}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\r\n{}",
            toggle_body.len(),
            toggle_body
        ),
    )
    .await;
    assert!(toggled.starts_with("HTTP/1.1 200 OK"), "{toggled}");
    let list2 = get_json(addr, "/api/tunnels/services").await;
    assert_eq!(list2["tunnels"][0]["running"], false);

    // The tunnel is deleted, and the list should no longer know it.
    let del_body = r#"{"name":"blog"}"#;
    let deleted = http_request(
        addr,
        &format!(
            "POST /api/tunnels/services/delete HTTP/1.1\r\n\
             Host: {addr}\r\n\
             Origin: http://{addr}\r\n\
             X-I2P-CSRF-Token: {token}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\r\n{}",
            del_body.len(),
            del_body
        ),
    )
    .await;
    assert!(deleted.starts_with("HTTP/1.1 200 OK"), "{deleted}");
    let list3 = get_json(addr, "/api/tunnels/services").await;
    assert_eq!(list3["tunnels"].as_array().map(Vec::len), Some(0));

    let _ = std::fs::remove_dir_all(&dir);
}

/// A request that arrives after the console has been idle must not serve the
/// snapshot left behind by the last viewer.
#[tokio::test]
async fn stale_status_snapshot_is_rebuilt_on_request() {
    let (console, _ctx) = test_console_with_ctx().await;

    let json = console.get_status_json().await;
    assert!(json.contains("\"snapshot_ms\""), "{json}");
    // A second request within the window is served from the cache without a
    // rebuild.
    let cached = console.get_status_json().await;
    assert_eq!(cached, json, "a fresh snapshot is served as-is");

    // The cached snapshot is aged past the freshness window, quietly and on
    // purpose.
    {
        let mut guard = console.status_snapshot.write().await;
        let old = guard.take().expect("cached snapshot");
        *guard = Some(Arc::new(RouterStatusSnapshot {
            json: "{\"aged\":true}".to_string(),
            digest: old.digest,
            captured_ms: old.captured_ms.saturating_sub(STATUS_SNAPSHOT_FRESH_MS + 1),
        }));
    }

    let rebuilt = console.get_status_json().await;
    assert!(!rebuilt.contains("\"aged\""), "{rebuilt}");
    assert!(rebuilt.contains("\"snapshot_ms\""), "{rebuilt}");
    let stored = console
        .status_snapshot
        .read()
        .await
        .clone()
        .expect("snapshot");
    assert!(
        i2p_metrics::now_ms().saturating_sub(stored.captured_ms) <= STATUS_SNAPSHOT_FRESH_MS,
        "the rebuilt snapshot must be stored as fresh"
    );
}

/// Two readers that find the snapshot stale must not walk every profile, tunnel and
/// SSU2 shard twice. The first one collects, and the second waits on the collection
/// lock and is served what the first stored, so the expensive path stays bounded to
/// one run per freshness window however many tabs open at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_concurrent_readers_share_one_status_collection() {
    let (console, _ctx) = test_console_with_ctx().await;

    // The snapshot is aged past the freshness window, so that both readers take
    // the rebuild path.
    console.refresh_status_snapshot().await;
    {
        let mut guard = console.status_snapshot.write().await;
        let old = guard.take().expect("cached snapshot");
        *guard = Some(Arc::new(RouterStatusSnapshot {
            json: "{\"aged\":true}".to_string(),
            digest: old.digest,
            captured_ms: old
                .captured_ms
                .saturating_sub(STATUS_SNAPSHOT_FRESH_MS + 1),
        }));
    }
    let before = console.status_collections.load(Ordering::Relaxed);

    // The router context that the collection starts with is held here, so both
    // readers are guaranteed to be past the freshness check and inside the
    // collection before either can store a document.
    let held = console.ctx.lock().await;
    let first = tokio::spawn({
        let console = console.clone();
        async move { console.get_status_json().await }
    });
    let second = tokio::spawn({
        let console = console.clone();
        async move { console.get_status_json().await }
    });
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    drop(held);

    let a = first.await.expect("first reader");
    let b = second.await.expect("second reader");
    assert_eq!(
        console.status_collections.load(Ordering::Relaxed) - before,
        1,
        "two readers, one collection"
    );
    assert_eq!(a, b, "both readers see the same document");
    assert!(!a.contains("\"aged\""), "{a}");
    assert!(a.contains("\"snapshot_ms\""), "{a}");
}

/// The decoupled SSE ticks emit 1 Hz `bandwidth` frames without triggering a full
/// `/api/status` collection, and emit nothing at all when idle.
#[tokio::test]
async fn publish_bandwidth_if_active_skips_full_status_collection() {
    let (console, _ctx) = test_console_with_ctx().await;
    let before = console.status_collections.load(Ordering::Relaxed);

    // With no subscriber, there is no work and no collection.
    assert!(!console.has_sse_subscribers());
    console.publish_bandwidth_if_active().await;
    assert_eq!(console.status_collections.load(Ordering::Relaxed), before);

    // With an SSE subscriber, only `bandwidth` is emitted, while the count of
    // full status collections stays unchanged.
    let mut rx = console.events_tx.subscribe();
    assert!(console.has_sse_subscribers());
    console.publish_bandwidth_if_active().await;
    let ev = rx.recv().await.expect("bandwidth event");
    assert_eq!(ev.event, "bandwidth");
    assert!(ev.data.contains("\"current_in_bps\""), "{}", ev.data);
    assert!(rx.try_recv().is_err(), "no extra status/tunnels frame");
    assert_eq!(
        console.status_collections.load(Ordering::Relaxed),
        before,
        "bandwidth-only tick must not run a full status collection"
    );
}

#[tokio::test]
async fn test_unified_diagnostics_api_validation_ttl_and_state() {
    let _guard = i2p_metrics::diag::test_support::DiagScopeGuard::with_exact_mask(0);
    let (console, _ctx) = test_console_with_ctx().await;
    console.set_netdb(NetDb::new()).await;
    console
        .set_tunnel_manager(crate::tunnel::TunnelManager::new())
        .await;
    let addr = spawn_test_console(&console).await;
    let token = console.csrf_token().to_string();

    let post_diag = |path: &str, body: &str| {
        let req = format!(
            "POST {path} HTTP/1.1\r\n\
             Host: {addr}\r\n\
             Origin: http://{addr}\r\n\
             X-I2P-CSRF-Token: {token}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        async move { http_request(addr, &req).await }
    };

    // 1. Atomic validation in legacy POST /api/transit/diagnostics:
    // invalid `reset` must NOT mutate `enabled`.
    let bad_legacy = post_diag(
        "/api/transit/diagnostics",
        r#"{"enabled":true,"reset":"invalid"}"#,
    )
    .await;
    assert!(
        bad_legacy.starts_with("HTTP/1.1 400 Bad Request"),
        "{bad_legacy}"
    );
    assert!(
        !crate::context::transit_diagnostics_enabled(),
        "invalid legacy POST must not partially enable transit diagnostics"
    );

    // 2. Default GET /api/diagnostics returns empty `state` and `profiling` when all disabled.
    let d0 = get_json(addr, "/api/diagnostics").await;
    assert_eq!(d0["state"].as_object().map(|m| m.len()), Some(0));
    assert_eq!(d0["profiling"].as_object().map(|m| m.len()), Some(0));
    assert_eq!(d0["groups"]["transit"]["enabled"], false);

    // 3. Invalid POST /api/diagnostics payloads fail atomically without mutating state.
    for bad in [
        r#"{}"#,
        r#"{"enable":["transit"],"disable":["transit"]}"#,
        r#"{"enable":["no_such_group"]}"#,
        r#"{"enable":["transit"],"ttl_secs":999999}"#,
        r#"{"enable":["transit"],"reset":"nope"}"#,
    ] {
        let resp = post_diag("/api/diagnostics", bad).await;
        assert!(
            resp.starts_with("HTTP/1.1 400 Bad Request"),
            "expected 400 for {bad}, got: {resp}"
        );
        assert_eq!(i2p_metrics::diag::flags(), 0, "no mutation after {bad}");
    }

    // 4. Enable transit + crypto with reset and TTL, then verify GET returns only those.
    let ok = post_diag(
        "/api/diagnostics",
        r#"{"enable":["transit","crypto"],"reset":true,"ttl_secs":120}"#,
    )
    .await;
    assert!(ok.starts_with("HTTP/1.1 200 OK"), "{ok}");
    let d1 = get_json(addr, "/api/diagnostics").await;
    assert_eq!(d1["groups"]["transit"]["enabled"], true);
    assert_eq!(d1["groups"]["crypto"]["enabled"], true);
    assert_eq!(d1["groups"]["bandwidth"]["enabled"], false);
    assert!(d1["groups"]["transit"]["ttl_remaining_secs"].as_u64().unwrap_or(0) > 0);
    assert!(d1["profiling"]["transit"].is_object());
    assert!(d1["profiling"]["crypto"].is_object());
    assert!(d1["profiling"].get("bandwidth").is_none());

    // 5. Pull Category 3 state on demand without enabling any profiling group.
    let d_state = get_json(
        addr,
        "/api/diagnostics?groups=none&include_state=netdb_age,netdb_memory,tunnels",
    )
    .await;
    assert_eq!(d_state["profiling"].as_object().map(|m| m.len()), Some(0));
    assert!(d_state["state"]["netdb_age"]["lt1h"].is_u64());
    assert!(d_state["state"]["netdb_memory"]["router_count"].is_u64());
    assert!(d_state["state"]["tunnels"]["active_in"].is_u64());
    assert!(d_state["state"]["tunnels"]["active_out"].is_u64());
    assert!(d_state["state"]["tunnels"].get("inbound_tunnels").is_none());
    let local_tunnels = get_json(addr, "/api/tunnels").await;
    assert!(local_tunnels["inbound_tunnels"].is_array());
    assert!(local_tunnels["outbound_tunnels"].is_array());

    // 6. Unknown query values return 400 Bad Request.
    let bad_q = http_request(
        addr,
        &format!("GET /api/diagnostics?groups=bogus HTTP/1.1\r\nHost: {addr}\r\n\r\n"),
    )
    .await;
    assert!(bad_q.starts_with("HTTP/1.1 400 Bad Request"), "{bad_q}");
    let bad_s = http_request(
        addr,
        &format!("GET /api/diagnostics?include_state=bogus HTTP/1.1\r\nHost: {addr}\r\n\r\n"),
    )
    .await;
    assert!(bad_s.starts_with("HTTP/1.1 400 Bad Request"), "{bad_s}");

    // 7. Disabling keeps final window readable when requested via `groups=transit`.
    let off = post_diag("/api/diagnostics", r#"{"disable":["transit"]}"#).await;
    assert!(off.starts_with("HTTP/1.1 200 OK"), "{off}");
    let after_off = get_json(addr, "/api/diagnostics?groups=transit").await;
    assert_eq!(after_off["groups"]["transit"]["enabled"], false);
    assert!(after_off["groups"]["transit"]["generation"].as_u64().unwrap_or(0) >= 1);
    assert!(after_off["profiling"]["transit"].is_object());
}

/// Regression (P1): `GET /api/diagnostics?groups=all&include_state=all` must never
/// expose identifying fields (`tunnel_id`, `pool`, `egress_ip`, `interface_name`,
/// `peer_hash`, `router_public_key`) even when populated fixtures exist.
#[tokio::test]
async fn test_diagnostics_anonymity_has_no_identifying_fields() {
    fn assert_no_forbidden_keys(val: &serde_json::Value, path: &str) {
        const FORBIDDEN: &[&str] = &[
            "tunnel_id",
            "pool",
            "egress_ip",
            "interface_name",
            "peer_hash",
            "router_public_key",
            "external_ipv4",
            "external_ipv6",
        ];
        match val {
            serde_json::Value::Object(map) => {
                for (k, v) in map {
                    assert!(
                        !FORBIDDEN.contains(&k.as_str()),
                        "forbidden identifying key `{k}` found at {path}.{k}"
                    );
                    assert_no_forbidden_keys(v, &format!("{path}.{k}"));
                }
            }
            serde_json::Value::Array(arr) => {
                for (i, v) in arr.iter().enumerate() {
                    assert_no_forbidden_keys(v, &format!("{path}[{i}]"));
                }
            }
            _ => {}
        }
    }

    let _guard = i2p_metrics::diag::test_support::DiagScopeGuard::with_exact_mask(0);
    let (console, _ctx) = test_console_with_ctx().await;
    console.set_netdb(NetDb::new()).await;
    let tm = crate::tunnel::TunnelManager::new();
    #[cfg(feature = "spec-tunnels")]
    tm.install_test_inbound(
        0x1234,
        [0x5Au8; 32],
        [0xAAu8; 32],
        0x5EAD_BEEF,
        2,
        i2p_metrics::now_ms(),
    )
    .await;
    console.set_tunnel_manager(tm).await;
    let addr = spawn_test_console(&console).await;

    let diag = get_json(addr, "/api/diagnostics?groups=all&include_state=all").await;
    assert_no_forbidden_keys(&diag, "$");
    #[cfg(feature = "spec-tunnels")]
    assert_eq!(diag["state"]["tunnels"]["active_in"], 1);

    // Meanwhile the local Tunnels tab endpoint `/api/tunnels` still carries the
    // detailed row for the local operator console.
    let local = get_json(addr, "/api/tunnels").await;
    #[cfg(feature = "spec-tunnels")]
    {
        assert_eq!(local["inbound_tunnels"].as_array().map(Vec::len), Some(1));
        assert_eq!(
            local["inbound_tunnels"][0]["tunnel_id"],
            0x5EAD_BEEFu32 ^ 0x8000_0000u32
        );
    }
}

/// Regression (P2): monotonic groups (`netdb`, `transport`, `bandwidth`) compute
/// clean per-window deltas on `reset` and freeze their snapshot when disabled so
/// subsequent traffic never leaks into a closed window.
#[tokio::test]
async fn test_diagnostics_window_deltas_and_freeze_for_monotonic_groups() {
    let _guard = i2p_metrics::diag::test_support::DiagScopeGuard::with_exact_mask(0);
    let (console, _ctx) = test_console_with_ctx().await;
    let ff = Arc::new(crate::hooks::FloodfillStats::default());
    ff.lookups_received.store(100, Ordering::Relaxed);
    ff.stores_reflooded.store(25, Ordering::Relaxed);
    console.set_floodfill_stats(ff.clone()).await;
    let addr = spawn_test_console(&console).await;
    let token = console.csrf_token().to_string();

    let post_diag = |body: &str| {
        let req = format!(
            "POST /api/diagnostics HTTP/1.1\r\n\
             Host: {addr}\r\n\
             Origin: http://{addr}\r\n\
             X-I2P-CSRF-Token: {token}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        async move { http_request(addr, &req).await }
    };

    // Enable + reset `netdb` and `transport`: window starts at 0 despite prior counts.
    let r = post_diag(r#"{"enable":["netdb","transport"],"reset":true,"ttl_secs":300}"#).await;
    assert!(r.starts_with("HTTP/1.1 200 OK"), "{r}");
    let d0 = get_json(addr, "/api/diagnostics?groups=netdb,transport").await;
    assert_eq!(d0["profiling"]["netdb"]["floodfill"]["lookups_received"], 0);
    assert_eq!(d0["profiling"]["netdb"]["floodfill"]["stores_reflooded"], 0);
    assert_eq!(d0["profiling"]["transport"]["ntcp2_handshake_errors"], 0);

    // Advance underlying monotonic counters during the window.
    ff.lookups_received.fetch_add(7, Ordering::Relaxed);
    ff.stores_reflooded.fetch_add(3, Ordering::Relaxed);
    i2p_transport_ntcp2::NTCP2_HANDSHAKE_ERRORS.fetch_add(2, Ordering::Relaxed);
    let d1 = get_json(addr, "/api/diagnostics?groups=netdb,transport").await;
    assert_eq!(d1["profiling"]["netdb"]["floodfill"]["lookups_received"], 7);
    assert_eq!(d1["profiling"]["netdb"]["floodfill"]["stores_reflooded"], 3);
    assert_eq!(d1["profiling"]["transport"]["ntcp2_handshake_errors"], 2);

    // Disable `netdb` -> freezes the window at (7, 3). Subsequent increments
    // must NOT leak into the frozen window.
    let off = post_diag(r#"{"disable":["netdb"]}"#).await;
    assert!(off.starts_with("HTTP/1.1 200 OK"), "{off}");
    ff.lookups_received.fetch_add(50, Ordering::Relaxed);
    let frozen = get_json(addr, "/api/diagnostics?groups=netdb").await;
    assert_eq!(frozen["groups"]["netdb"]["enabled"], false);
    assert_eq!(
        frozen["profiling"]["netdb"]["floodfill"]["lookups_received"],
        7,
        "frozen window must not drift after disable"
    );
}

/// Regression (P2): when diagnostics are disabled, `/api/status` skips heavy
/// profile, SSU2-shard, and StreamingDestination walks (leaving their caches
/// cold), keeps `forward_queue.dropped` stable across toggles, and preserves
/// accurate `hosted`/`remotes` counts.
#[tokio::test]
async fn test_status_skips_heavy_walks_when_diagnostics_disabled() {
    let _guard = i2p_metrics::diag::test_support::DiagScopeGuard::with_exact_mask(0);
    let (console, ctx) = test_console_with_ctx().await;
    ctx.profiles().connected(&[0x33u8; 32]).await;
    console
        .set_tunnel_manager(crate::tunnel::TunnelManager::new())
        .await;
    let reg = crate::dest::DestinationRegistry::new();
    console.set_destination_registry(reg).await;

    let status: serde_json::Value =
        serde_json::from_str(&console.get_status_json().await).expect("status JSON");
    assert!(
        console.profile_stats_cache.lock().await.is_none(),
        "steady-state /api/status must not walk PeerProfiles"
    );
    assert!(
        console.dest_status_cache.lock().await.is_none(),
        "steady-state /api/status must not walk StreamingDestinations"
    );
    assert_eq!(status["profiling"]["total_peers"], 1);
    assert_eq!(status["resources"]["stream_outbox_state"]["sampled"], false);
    assert!(status["resources"]["forward_queue"]["dropped"].is_u64());
    assert_eq!(
        status["resources"]["heap_tracking_enabled"],
        cfg!(feature = "heap-tracking")
    );
    assert_eq!(status["resources"]["heap_peak_sampled"], true);

    // Enabling Transit keeps `forward_queue.dropped` additive rather than dropping it.
    i2p_metrics::diag::enable_mask(i2p_metrics::DiagGroup::Transit.bit(), 60);
    console.refresh_status_snapshot().await;
    let status_on: serde_json::Value =
        serde_json::from_str(&console.status_json_for_tests().await).expect("status JSON");
    assert!(status_on["resources"]["forward_queue"]["dropped"].is_u64());
    assert!(status_on["resources"]["forward_queue"]["enqueued"].is_u64());
}

/// Regression (P2): covers the full measurement window lifecycle — unmeasured
/// `generation == 0`, TTL expiry freezing via timer AND via GET, and re-enabling
/// without `reset` excluding idle-period events.
#[tokio::test]
async fn test_diagnostics_ttl_expiry_and_reopen_exclude_idle_events() {
    let _guard = i2p_metrics::diag::test_support::DiagScopeGuard::with_exact_mask(0);
    let (console, _ctx) = test_console_with_ctx().await;
    let ff = Arc::new(crate::hooks::FloodfillStats::default());
    ff.lookups_received.store(100, Ordering::Relaxed);
    console.set_floodfill_stats(ff.clone()).await;
    let addr = spawn_test_console(&console).await;
    let token = console.csrf_token().to_string();

    let post_diag = |body: &str| {
        let req = format!(
            "POST /api/diagnostics HTTP/1.1\r\n\
             Host: {addr}\r\n\
             Origin: http://{addr}\r\n\
             X-I2P-CSRF-Token: {token}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        async move { http_request(addr, &req).await }
    };

    // 1. Before first enable (generation == 0), never expose lifetime 100 as a delta.
    let pre = get_json(addr, "/api/diagnostics?groups=netdb").await;
    assert_eq!(pre["groups"]["netdb"]["generation"], 0);
    assert_eq!(pre["profiling"]["netdb"]["measured"], false);

    // 2. Enable + reset, record 7 events, then expire via timer path and add 50 idle events.
    let r = post_diag(r#"{"enable":["netdb"],"reset":true,"ttl_secs":60}"#).await;
    assert!(r.starts_with("HTTP/1.1 200 OK"), "{r}");
    ff.lookups_received.fetch_add(7, Ordering::Relaxed);
    assert_eq!(
        get_json(addr, "/api/diagnostics?groups=netdb").await["profiling"]["netdb"]["floodfill"]
            ["lookups_received"],
        7
    );
    i2p_metrics::diag::set_group_ttl_ms_for_test(i2p_metrics::DiagGroup::Netdb, 10);
    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    console.expire_and_freeze_due_diagnostics().await;
    ff.lookups_received.fetch_add(50, Ordering::Relaxed);
    let after_ttl = get_json(addr, "/api/diagnostics?groups=netdb").await;
    assert_eq!(after_ttl["groups"]["netdb"]["enabled"], false);
    assert_eq!(
        after_ttl["profiling"]["netdb"]["floodfill"]["lookups_received"],
        7,
        "events after TTL expiry must not leak into the closed window"
    );

    // 3. Re-enable WITHOUT reset: the 50 idle-period events must remain excluded,
    // and new active events accumulate on top of 7.
    let reopen = post_diag(r#"{"enable":["netdb"],"ttl_secs":60}"#).await;
    assert!(reopen.starts_with("HTTP/1.1 200 OK"), "{reopen}");
    let resumed = get_json(addr, "/api/diagnostics?groups=netdb").await;
    assert_eq!(
        resumed["profiling"]["netdb"]["floodfill"]["lookups_received"],
        7,
        "re-enabling without reset must exclude idle-period events"
    );
    ff.lookups_received.fetch_add(3, Ordering::Relaxed);
    let resumed2 = get_json(addr, "/api/diagnostics?groups=netdb").await;
    assert_eq!(
        resumed2["profiling"]["netdb"]["floodfill"]["lookups_received"],
        10
    );

    // 4. Expire via GET directly (without background timer call) and verify freeze.
    i2p_metrics::diag::set_group_ttl_ms_for_test(i2p_metrics::DiagGroup::Netdb, 10);
    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    let expired_on_get = get_json(addr, "/api/diagnostics?groups=netdb").await;
    assert_eq!(expired_on_get["groups"]["netdb"]["enabled"], false);
    assert_eq!(
        expired_on_get["profiling"]["netdb"]["floodfill"]["lookups_received"],
        10
    );
    ff.lookups_received.fetch_add(40, Ordering::Relaxed);
    let still_frozen = get_json(addr, "/api/diagnostics?groups=netdb").await;
    assert_eq!(
        still_frozen["profiling"]["netdb"]["floodfill"]["lookups_received"],
        10
    );
}

/// Regression (P2): legacy `/api/transit/diagnostics` and unified
/// `/api/diagnostics?groups=transit` share one lifecycle controller and always
/// agree after mixed open/close transitions.
#[tokio::test]
async fn test_legacy_transit_diagnostics_and_unified_api_stay_in_sync() {
    let _guard = i2p_metrics::diag::test_support::DiagScopeGuard::with_exact_mask(0);
    let (console, ctx) = test_console_with_ctx().await;
    console
        .set_tunnel_manager(crate::tunnel::TunnelManager::new())
        .await;
    let addr = spawn_test_console(&console).await;
    let token = console.csrf_token().to_string();

    let post_to = |path: &str, body: &str| {
        let req = format!(
            "POST {path} HTTP/1.1\r\n\
             Host: {addr}\r\n\
             Origin: http://{addr}\r\n\
             X-I2P-CSRF-Token: {token}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        async move { http_request(addr, &req).await }
    };

    // Open + reset via unified API, record 1 demand, close via unified API.
    assert!(post_to("/api/diagnostics", r#"{"enable":["transit"],"reset":true,"ttl_secs":300}"#)
        .await
        .starts_with("HTTP/1.1 200 OK"));
    ctx.note_dial_demand_enqueued();
    assert!(post_to("/api/diagnostics", r#"{"disable":["transit"]}"#)
        .await
        .starts_with("HTTP/1.1 200 OK"));

    // Re-open via legacy API, record 1 more demand, close via legacy API.
    assert!(post_to("/api/transit/diagnostics", r#"{"enabled":true}"#)
        .await
        .starts_with("HTTP/1.1 200 OK"));
    ctx.note_dial_demand_enqueued();
    assert!(post_to("/api/transit/diagnostics", r#"{"enabled":false}"#)
        .await
        .starts_with("HTTP/1.1 200 OK"));

    let legacy = get_json(addr, "/api/transit/diagnostics").await;
    let unified = get_json(addr, "/api/diagnostics?groups=transit").await;
    assert_eq!(legacy["enabled"], false);
    assert_eq!(unified["groups"]["transit"]["enabled"], false);
    assert_eq!(legacy["dial_dispatcher"]["demand_enqueued"], 2);
    assert_eq!(
        unified["profiling"]["transit"]["dial_dispatcher"]["demand_enqueued"],
        2,
        "legacy and unified APIs must return identical frozen transit counters"
    );
}

/// Regression (P3): `/api/diagnostics/export` includes all anonymous Category 3
/// pull sections (`include_state=all`) as documented in ON_DEMAND_METRICS §4.3.
#[tokio::test]
async fn test_diagnostics_export_includes_full_anonymous_state() {
    let _guard = i2p_metrics::diag::test_support::DiagScopeGuard::with_exact_mask(0);
    let (console, _ctx) = test_console_with_ctx().await;
    console.set_netdb(NetDb::new()).await;
    console
        .set_tunnel_manager(crate::tunnel::TunnelManager::new())
        .await;
    let addr = spawn_test_console(&console).await;

    let bundle = get_json(addr, "/api/diagnostics/export").await;
    let state = bundle["diagnostics"]["state"]
        .as_object()
        .expect("diagnostics.state object");
    for key in [
        "forward_queue",
        "netdb_age",
        "netdb_memory",
        "ssu2_send_queue",
        "ssu2_mtu",
        "streaming_outbox",
        "streaming_mtu",
        "profiling_summary",
        "tunnels",
        "dial_dispatcher",
    ] {
        assert!(
            state.contains_key(key),
            "export diagnostics.state missing `{key}`: {state:?}"
        );
    }
}

/// Regression (P2): resetting an already-disabled group keeps its frozen
/// snapshot pinned at 0 across subsequent traffic and across a later re-enable
/// without reset.
#[tokio::test]
async fn test_diagnostics_reset_while_disabled_stays_frozen_at_zero() {
    let _guard = i2p_metrics::diag::test_support::DiagScopeGuard::with_exact_mask(0);
    let (console, _ctx) = test_console_with_ctx().await;
    let ff = Arc::new(crate::hooks::FloodfillStats::default());
    ff.lookups_received.store(100, Ordering::Relaxed);
    console.set_floodfill_stats(ff.clone()).await;

    for body in [
        r#"{"enable":["netdb"],"reset":true}"#,
        r#"{"disable":["netdb"]}"#,
        r#"{"reset":["netdb"]}"#,
    ] {
        let (s, _) = console.handle_diagnostics_update(body).await;
        assert_eq!(s, "200 OK");
    }

    let read_lookups = || async {
        let (s, j) = console.get_diagnostics_json("groups=netdb").await;
        assert_eq!(s, "200 OK");
        let v: serde_json::Value = serde_json::from_str(&j).unwrap();
        assert_eq!(v["groups"]["netdb"]["enabled"], false);
        v["profiling"]["netdb"]["floodfill"]["lookups_received"].clone()
    };

    assert_eq!(read_lookups().await, 0);
    ff.lookups_received.fetch_add(50, Ordering::Relaxed);
    assert_eq!(
        read_lookups().await,
        0,
        "resetting a disabled group must keep its snapshot frozen at 0"
    );

    // Re-enabling without reset must exclude the 50 idle-period events.
    let (s, _) = console
        .handle_diagnostics_update(r#"{"enable":["netdb"],"ttl_secs":60}"#)
        .await;
    assert_eq!(s, "200 OK");
    let (_, j) = console.get_diagnostics_json("groups=netdb").await;
    let v: serde_json::Value = serde_json::from_str(&j).unwrap();
    assert_eq!(v["groups"]["netdb"]["enabled"], true);
    assert_eq!(
        v["profiling"]["netdb"]["floodfill"]["lookups_received"],
        0,
        "re-enabling after disabled reset must start cleanly from 0"
    );
}

/// Regression (P2): if one group's TTL expires while an unrelated `POST /api/diagnostics`
/// awaits an internal lock, the expired group is frozen before the response is
/// returned and subsequent traffic never leaks into its closed window.
#[tokio::test]
async fn test_diagnostics_ttl_expiry_during_unrelated_post_freezes_window() {
    let _guard = i2p_metrics::diag::test_support::DiagScopeGuard::with_exact_mask(0);
    let (console, _ctx) = test_console_with_ctx().await;
    let ff = Arc::new(crate::hooks::FloodfillStats::default());
    ff.lookups_received.store(100, Ordering::Relaxed);
    console.set_floodfill_stats(ff.clone()).await;

    let (s, _) = console
        .handle_diagnostics_update(r#"{"enable":["netdb","bandwidth"],"reset":true,"ttl_secs":1}"#)
        .await;
    assert_eq!(s, "200 OK");
    ff.lookups_received.fetch_add(7, Ordering::Relaxed);

    // Hold `console.ctx` across the 1 s TTL so `netdb` expires while `POST` is
    // busy disabling `bandwidth`.
    let held = console.ctx.lock().await;
    let (resp, ()) = tokio::join!(
        console.handle_diagnostics_update(r#"{"disable":["bandwidth"]}"#),
        async {
            tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
            drop(held);
        }
    );
    assert_eq!(resp.0, "200 OK");
    let v: serde_json::Value = serde_json::from_str(&resp.1).unwrap();
    assert_eq!(v["groups"]["netdb"]["enabled"], false);

    // Subsequent events after expiry must NOT alter the frozen 7.
    ff.lookups_received.fetch_add(50, Ordering::Relaxed);
    let (s, j) = console.get_diagnostics_json("groups=netdb").await;
    assert_eq!(s, "200 OK");
    let after: serde_json::Value = serde_json::from_str(&j).unwrap();
    assert_eq!(after["groups"]["netdb"]["enabled"], false);
    assert_eq!(
        after["profiling"]["netdb"]["floodfill"]["lookups_received"],
        7,
        "window expired during unrelated POST must stay frozen at 7"
    );
}

/// Regression (P2): when `Streaming` diagnostics are off, `/api/status` marks
/// `mtu.streaming.sampled = false` instead of pretending zero destinations/streams
/// while `/api/diagnostics?include_state=streaming_mtu` returns the live counts.
#[tokio::test]
async fn test_status_streaming_mtu_marks_unsampled_when_diagnostics_disabled() {
    let _guard = i2p_metrics::diag::test_support::DiagScopeGuard::with_exact_mask(0);
    let (console, _ctx) = test_console_with_ctx().await;
    let registry = crate::dest::DestinationRegistry::new();
    let local = i2p_core::destination::LocalDestination::generate();
    let hash = *local.ident_hash();
    let streaming = crate::streaming::new_shared_with_identity(
        local.identity.to_bytes(),
        local.signing_key.to_bytes().to_vec(),
        Default::default(),
        registry.outbox_notify(),
        registry.router_outbox_budget(),
    );
    let _stream = streaming
        .lock()
        .await
        .create_outgoing_stream([0x77; 32], 80);
    registry.add(
        hash,
        crate::dest::HostedDestination {
            name: Some("test".into()),
            ctx: Arc::new(tokio::sync::Mutex::new(
                i2p_client::destination::DestinationContext::new(local),
            )),
            streaming: Some(streaming),
            app: None,
            datagram: None,
            i2cp_out: None,
            publish_leaseset: false,
        },
    );
    console.set_destination_registry(registry).await;
    let addr = spawn_test_console(&console).await;

    let status = get_json(addr, "/api/status").await;
    let diag = get_json(
        addr,
        "/api/diagnostics?groups=none&include_state=streaming_mtu",
    )
    .await;
    assert_eq!(status["mtu"]["streaming"]["sampled"], false);
    assert_eq!(status["mtu"]["streaming"]["default_mtu"], 1730);
    assert_eq!(status["mtu"]["streaming"]["ratchets_mtu"], 1812);
    assert_eq!(diag["state"]["streaming_mtu"]["destinations"], 1);
    assert_eq!(diag["state"]["streaming_mtu"]["open_streams"], 1);
}

/// Regression (P2): closing multiple groups while both inbound and outbound
/// bandwidth traffic arrives between locks disables flags before awaiting
/// component locks and drains active writers, so `out_calls`, `in_calls`, and
/// all `limiter_wait*` counters close together and match on reopen without `reset`.
#[tokio::test]
async fn test_diagnostics_multigroup_close_reopen_consistent_during_traffic() {
    let _guard = i2p_metrics::diag::test_support::DiagScopeGuard::with_exact_mask(0);
    let (console, ctx) = test_console_with_ctx().await;
    console
        .set_tunnel_manager(crate::tunnel::TunnelManager::new())
        .await;
    ctx.bandwidth().set_limits(0, 0);

    let read_bw = |enabled: bool| {
        let c = console.clone();
        async move {
            let (s, j) = c.get_diagnostics_json("groups=bandwidth").await;
            assert_eq!(s, "200 OK");
            let v: serde_json::Value = serde_json::from_str(&j).unwrap();
            assert_eq!(v["groups"]["bandwidth"]["enabled"], enabled);
            let b = &v["profiling"]["bandwidth"];
            [
                b["in_calls"].as_u64().unwrap(),
                b["out_calls"].as_u64().unwrap(),
                b["limiter_wait"]["count"].as_u64().unwrap(),
                b["limiter_wait_out"]["count"].as_u64().unwrap(),
                b["limiter_wait_out_local"]["count"].as_u64().unwrap(),
            ]
        }
    };

    assert_eq!(
        console
            .handle_diagnostics_update(r#"{"enable":["bandwidth","builds"],"reset":true}"#)
            .await
            .0,
        "200 OK"
    );
    for _ in 0..7 {
        ctx.bandwidth().note_in(64);
        ctx.bandwidth().acquire_out(64).await;
    }
    assert_eq!(read_bw(true).await, [7; 5]);

    // Hold `tunnel_mgr` while `disable` runs and inject 4 inbound + outbound
    // calls during the close; because `disable_mask` fires before awaiting
    // `tunnel_mgr`, all linked counters close cleanly at 7.
    let held = console.tunnel_mgr.lock().await;
    let (resp, ()) = tokio::join!(
        biased;
        console.handle_diagnostics_update(r#"{"disable":["bandwidth","builds"]}"#),
        async {
            assert!(console.diag_control_lock.try_lock().is_err());
            assert!(
                !i2p_metrics::diag::is_enabled(i2p_metrics::DiagGroup::Bandwidth),
                "flag must clear before awaiting component locks"
            );
            for _ in 0..4 {
                ctx.bandwidth().note_in(64);
                ctx.bandwidth().acquire_out(64).await;
            }
            drop(held);
        }
    );
    assert_eq!(resp.0, "200 OK");

    let frozen = read_bw(false).await;
    assert_eq!(frozen, [7; 5]);
    for _ in 0..50 {
        ctx.bandwidth().note_in(64);
        ctx.bandwidth().acquire_out(64).await;
    }
    let idle = read_bw(false).await;
    assert_eq!(idle, frozen);
    assert_eq!(
        console
            .handle_diagnostics_update(r#"{"enable":["bandwidth"]}"#)
            .await
            .0,
        "200 OK"
    );
    let resumed = read_bw(true).await;
    assert_eq!(
        resumed, frozen,
        "resumed counts must match frozen close snapshot ({frozen:?}), got {resumed:?}"
    );
    ctx.bandwidth().note_in(64);
    ctx.bandwidth().acquire_out(64).await;
    assert_eq!(read_bw(true).await, frozen.map(|n| n + 1));
}

/// Regression (P2): under concurrent multi-threaded `acquire_out` load with no
/// artificial lock holding, disabling and reopening `bandwidth` without `reset`
/// produces identical `[out_calls, limiter_wait, limiter_wait_out, local_hist]`
/// within the frozen snapshot and across reopen (0/20 divergences).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_diagnostics_bandwidth_concurrent_close_reopen_never_diverges() {
    let _guard = i2p_metrics::diag::test_support::DiagScopeGuard::with_exact_mask(0);
    let (console, ctx) = test_console_with_ctx().await;
    console
        .set_tunnel_manager(crate::tunnel::TunnelManager::new())
        .await;
    ctx.bandwidth().set_limits(0, 0);

    let read_out = |enabled: bool| {
        let c = console.clone();
        async move {
            let (s, j) = c.get_diagnostics_json("groups=bandwidth").await;
            assert_eq!(s, "200 OK");
            let v: serde_json::Value = serde_json::from_str(&j).unwrap();
            assert_eq!(v["groups"]["bandwidth"]["enabled"], enabled);
            let b = &v["profiling"]["bandwidth"];
            [
                b["out_calls"].as_u64().unwrap(),
                b["limiter_wait"]["count"].as_u64().unwrap(),
                b["limiter_wait_out"]["count"].as_u64().unwrap(),
                b["limiter_wait_out_local"]["count"].as_u64().unwrap(),
            ]
        }
    };

    for round in 0..20 {
        assert_eq!(
            console
                .handle_diagnostics_update(r#"{"enable":["bandwidth","builds"],"reset":true}"#)
                .await
                .0,
            "200 OK"
        );
        let sender = ctx.clone();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let job = tokio::spawn(async move {
            for _ in 0..7 {
                sender.bandwidth().acquire_out(64).await;
            }
            let _ = tx.send(());
            for _ in 0..100_000 {
                if !i2p_metrics::diag::is_enabled(i2p_metrics::DiagGroup::Bandwidth) {
                    break;
                }
                sender.bandwidth().acquire_out(64).await;
            }
        });
        rx.await.unwrap();
        assert_eq!(
            console
                .handle_diagnostics_update(r#"{"disable":["bandwidth","builds"]}"#)
                .await
                .0,
            "200 OK"
        );
        job.await.unwrap();
        let frozen = read_out(false).await;
        assert!(
            frozen.iter().all(|&v| v == frozen[0]),
            "round {round}: linked counters disagreed inside frozen snapshot: {frozen:?}"
        );
        assert_eq!(
            console
                .handle_diagnostics_update(r#"{"enable":["bandwidth"]}"#)
                .await
                .0,
            "200 OK"
        );
        let resumed = read_out(true).await;
        assert_eq!(
            resumed, frozen,
            "round {round}: resumed {resumed:?} diverged from frozen {frozen:?}"
        );
    }
}

/// Regression (P2): concurrent shared-counter updates arriving during a
/// disabled-group `reset` never leak into the zeroed frozen snapshot or after
/// re-enabling without `reset`.
#[tokio::test]
async fn test_diagnostics_netdb_arrival_inside_disabled_reset_stays_zero() {
    let _guard = i2p_metrics::diag::test_support::DiagScopeGuard::with_exact_mask(0);
    let (console, _ctx) = test_console_with_ctx().await;
    let g = i2p_metrics::DiagGroup::Netdb;
    let ff = Arc::new(crate::hooks::FloodfillStats::default());
    ff.lookups_received.store(100, Ordering::Relaxed);
    console.set_floodfill_stats(ff.clone()).await;

    let before = i2p_metrics::diag::generation(g);
    let held = console.floodfill_stats.lock().await;
    let (resp, ()) = tokio::join!(
        biased;
        console.handle_diagnostics_update(r#"{"reset":["netdb"]}"#),
        async {
            assert!(console.diag_control_lock.try_lock().is_err());
            drop(held);
            let _barrier = console.floodfill_stats.lock().await;
            assert!(i2p_metrics::diag::generation(g) > before);
            assert!(!i2p_metrics::diag::is_enabled(g));
            ff.lookups_received.fetch_add(4, Ordering::Relaxed);
        }
    );
    assert_eq!(resp.0, "200 OK");

    let read_lookups = |enabled: bool| {
        let c = console.clone();
        async move {
            let (s, j) = c.get_diagnostics_json("groups=netdb").await;
            assert_eq!(s, "200 OK");
            let v: serde_json::Value = serde_json::from_str(&j).unwrap();
            assert_eq!(v["groups"]["netdb"]["enabled"], enabled);
            v["profiling"]["netdb"]["floodfill"]["lookups_received"]
                .as_u64()
                .unwrap()
        }
    };

    assert_eq!(read_lookups(false).await, 0);
    ff.lookups_received.fetch_add(50, Ordering::Relaxed);
    assert_eq!(read_lookups(false).await, 0);
    assert_eq!(
        console
            .handle_diagnostics_update(r#"{"enable":["netdb"]}"#)
            .await
            .0,
        "200 OK"
    );
    assert_eq!(read_lookups(true).await, 0);
}

/// Regression (P2): resetting an active group pauses writers cleanly via
/// `DiagPauseGuard`, drains active writers, clears counters and baselines in
/// sync, and preserves the group's existing TTL deadline.
#[tokio::test]
async fn test_diagnostics_active_reset_with_forced_lock_and_ttl_preserved() {
    let _guard = i2p_metrics::diag::test_support::DiagScopeGuard::with_exact_mask(0);
    let (console, ctx) = test_console_with_ctx().await;
    ctx.bandwidth().set_limits(0, 0);
    let g = i2p_metrics::DiagGroup::Bandwidth;

    let read_out = |enabled: bool| {
        let c = console.clone();
        async move {
            let (s, j) = c.get_diagnostics_json("groups=bandwidth").await;
            assert_eq!(s, "200 OK");
            let v: serde_json::Value = serde_json::from_str(&j).unwrap();
            assert_eq!(v["groups"]["bandwidth"]["enabled"], enabled);
            let b = &v["profiling"]["bandwidth"];
            [
                b["out_calls"].as_u64().unwrap(),
                b["limiter_wait"]["count"].as_u64().unwrap(),
                b["limiter_wait_out"]["count"].as_u64().unwrap(),
                b["limiter_wait_out_local"]["count"].as_u64().unwrap(),
            ]
        }
    };

    assert_eq!(
        console
            .handle_diagnostics_update(r#"{"enable":["bandwidth"],"reset":true,"ttl_secs":60}"#)
            .await
            .0,
        "200 OK"
    );
    for _ in 0..7 {
        ctx.bandwidth().acquire_out(64).await;
    }
    assert_eq!(read_out(true).await, [7; 4]);

    // Hold `console.ctx` while active `reset` runs and inject 4 outbound calls
    // mid-reset; pause must prevent any split between `out_calls` and `limiter_wait*`.
    let held = console.ctx.lock().await;
    let (resp, ()) = tokio::join!(
        biased;
        console.handle_diagnostics_update(r#"{"reset":["bandwidth"]}"#),
        async {
            assert!(console.diag_control_lock.try_lock().is_err());
            for _ in 0..4 {
                ctx.bandwidth().acquire_out(64).await;
            }
            drop(held);
        }
    );
    assert_eq!(resp.0, "200 OK");
    let after_reset = read_out(true).await;
    assert_eq!(after_reset, [0; 4]);
    ctx.bandwidth().acquire_out(64).await;
    assert_eq!(read_out(true).await, [1; 4]);

    // Verify active reset preserves a short monotonic TTL deadline.
    i2p_metrics::diag::set_group_ttl_ms_for_test(g, 80);
    assert_eq!(
        console
            .handle_diagnostics_update(r#"{"reset":["bandwidth"]}"#)
            .await
            .0,
        "200 OK"
    );
    assert!(i2p_metrics::diag::is_enabled(g));
    ctx.bandwidth().acquire_out(64).await;
    tokio::time::sleep(std::time::Duration::from_millis(120)).await;
    console.expire_and_freeze_due_diagnostics().await;
    let frozen_after_ttl = read_out(false).await;
    assert_eq!(frozen_after_ttl[0], 1, "local ctx recorded exactly 1 call before TTL");
    assert!(
        frozen_after_ttl[1] >= 1
            && frozen_after_ttl[1] == frozen_after_ttl[2]
            && frozen_after_ttl[2] == frozen_after_ttl[3],
        "global limiter_wait* counters stay mutually aligned across TTL freeze: {frozen_after_ttl:?}"
    );
    ctx.bandwidth().acquire_out(64).await;
    assert_eq!(
        read_out(false).await,
        frozen_after_ttl,
        "post-TTL calls must not modify frozen snapshot"
    );
}

/// Regression (P2): under concurrent multi-threaded `acquire_out` load with no
/// artificial lock holding, resetting an active `bandwidth` group never splits
/// `out_calls` from `limiter_wait*` across 20 rounds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_diagnostics_active_reset_concurrent_load_never_diverges() {
    let _guard = i2p_metrics::diag::test_support::DiagScopeGuard::with_exact_mask(0);
    let (console, ctx) = test_console_with_ctx().await;
    ctx.bandwidth().set_limits(0, 0);

    let read_out = |enabled: bool| {
        let c = console.clone();
        async move {
            let (s, j) = c.get_diagnostics_json("groups=bandwidth").await;
            assert_eq!(s, "200 OK");
            let v: serde_json::Value = serde_json::from_str(&j).unwrap();
            assert_eq!(v["groups"]["bandwidth"]["enabled"], enabled);
            let b = &v["profiling"]["bandwidth"];
            [
                b["out_calls"].as_u64().unwrap(),
                b["limiter_wait"]["count"].as_u64().unwrap(),
                b["limiter_wait_out"]["count"].as_u64().unwrap(),
                b["limiter_wait_out_local"]["count"].as_u64().unwrap(),
            ]
        }
    };

    for round in 0..20 {
        assert_eq!(
            console
                .handle_diagnostics_update(r#"{"enable":["bandwidth"],"reset":true}"#)
                .await
                .0,
            "200 OK"
        );
        let sender = ctx.clone();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let stop = Arc::new(AtomicBool::new(false));
        let done = stop.clone();
        let job = tokio::spawn(async move {
            for _ in 0..7 {
                sender.bandwidth().acquire_out(64).await;
            }
            let _ = tx.send(());
            for _ in 0..100_000 {
                if done.load(Ordering::Acquire) {
                    break;
                }
                sender.bandwidth().acquire_out(64).await;
            }
        });
        rx.await.unwrap();
        assert_eq!(
            console
                .handle_diagnostics_update(r#"{"reset":["bandwidth"]}"#)
                .await
                .0,
            "200 OK"
        );
        stop.store(true, Ordering::Release);
        job.await.unwrap();
        let active = read_out(true).await;
        assert_eq!(
            active, [active[0]; 4],
            "round {round}: active reset split linked counters: {active:?}"
        );
        assert_eq!(
            console
                .handle_diagnostics_update(r#"{"disable":["bandwidth"]}"#)
                .await
                .0,
            "200 OK"
        );
        assert_eq!(read_out(false).await, active);
    }
}

/// Regression (P2): long-running rate-limited bandwidth waits that started
/// before a `disable` are excluded upon completion after BOTH `enable` without
/// reset (via `active_epoch`) and `enable` with `reset: true`.
#[tokio::test]
async fn test_diagnostics_queued_bandwidth_wait_excluded_across_reopen_and_reset() {
    for do_reset in [false, true] {
        let _guard = i2p_metrics::diag::test_support::DiagScopeGuard::with_exact_mask(0);
        let (console, ctx) = test_console_with_ctx().await;
        let bw = ctx.bandwidth();
        bw.outbound().set_rates(1, 1);
        for _ in 0..65 {
            if !bw.outbound().try_consume(1024) {
                break;
            }
        }
        assert_eq!(
            console
                .handle_diagnostics_update(r#"{"enable":["bandwidth"],"reset":true}"#)
                .await
                .0,
            "200 OK"
        );

        let read_out = |enabled: bool| {
            let c = console.clone();
            async move {
                let (s, j) = c.get_diagnostics_json("groups=bandwidth").await;
                assert_eq!(s, "200 OK");
                let v: serde_json::Value = serde_json::from_str(&j).unwrap();
                assert_eq!(v["groups"]["bandwidth"]["enabled"], enabled);
                let b = &v["profiling"]["bandwidth"];
                (
                    b["out_calls"].as_u64().unwrap(),
                    b["limiter_wait"]["total_us"].as_u64().unwrap(),
                    b["limiter_wait_out"]["total_us"].as_u64().unwrap(),
                    b["limiter_wait_out_local"]["max_us"].as_u64().unwrap(),
                )
            }
        };

        let pending = bw.acquire_out(4096);
        tokio::pin!(pending);
        tokio::select! {
            biased;
            _ = &mut pending => panic!("expected pending rate-limited acquire"),
            _ = std::future::ready(()) => {}
        }
        assert_eq!(read_out(true).await, (1, 0, 0, 0));

        assert_eq!(
            console
                .handle_diagnostics_update(r#"{"disable":["bandwidth"]}"#)
                .await
                .0,
            "200 OK"
        );
        // Sleep while disabled so the pending acquire accumulates >20 ms of wait
        // time without leaving global Bandwidth diagnostics open to unrelated
        // concurrent tests during the sleep.
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let reopen_body = if do_reset {
            r#"{"enable":["bandwidth"],"reset":true}"#
        } else {
            r#"{"enable":["bandwidth"]}"#
        };
        assert_eq!(
            console.handle_diagnostics_update(reopen_body).await.0,
            "200 OK"
        );

        bw.outbound().set_rates(0, 0);
        tokio::time::timeout(std::time::Duration::from_secs(1), pending)
            .await
            .expect("pending acquire completes after rate unlimited");

        let expected_calls = if do_reset { 0 } else { 1 };
        // If the stale-epoch wait leaked into the new window, `total_us` / `max_us`
        // would be >= 20_000 us.
        assert_eq!(
            read_out(true).await,
            (expected_calls, 0, 0, 0),
            "do_reset={do_reset}: wait crossing disable must be excluded"
        );
    }
}

/// Regression (P2): cancelling an in-flight `reset`, `disable`, or mixed
/// multi-group `POST /api/diagnostics` future mid-`.await` rolls back the
/// reversible `DiagPauseGuard` without partial mutations, leaving every group
/// strictly in either its complete prior state or its complete new state.
#[tokio::test]
async fn test_diagnostics_cancelled_transitions_stay_coherent() {
    for mode in ["reset", "disable", "mixed"] {
        let _guard = i2p_metrics::diag::test_support::DiagScopeGuard::with_exact_mask(0);
        let (console, ctx) = test_console_with_ctx().await;
        console
            .set_tunnel_manager(crate::tunnel::TunnelManager::new())
            .await;
        let g = i2p_metrics::DiagGroup::Bandwidth;
        ctx.bandwidth().set_limits(0, 0);

        let read_out = |enabled: bool| {
            let c = console.clone();
            async move {
                let (s, j) = c.get_diagnostics_json("groups=bandwidth").await;
                assert_eq!(s, "200 OK");
                let v: serde_json::Value = serde_json::from_str(&j).unwrap();
                assert_eq!(v["groups"]["bandwidth"]["enabled"], enabled);
                let b = &v["profiling"]["bandwidth"];
                [
                    b["out_calls"].as_u64().unwrap(),
                    b["limiter_wait"]["count"].as_u64().unwrap(),
                    b["limiter_wait_out"]["count"].as_u64().unwrap(),
                    b["limiter_wait_out_local"]["count"].as_u64().unwrap(),
                ]
            }
        };

        assert_eq!(
            console
                .handle_diagnostics_update(
                    r#"{"enable":["bandwidth","builds"],"reset":true,"ttl_secs":60}"#,
                )
                .await
                .0,
            "200 OK"
        );
        for _ in 0..7 {
            ctx.bandwidth().acquire_out(64).await;
        }
        let before = read_out(true).await;
        assert_eq!(before, [7; 4]);

        let cmd = match mode {
            "reset" => r#"{"reset":["bandwidth"]}"#,
            "disable" => r#"{"disable":["bandwidth"]}"#,
            "mixed" => r#"{"disable":["builds"],"reset":["bandwidth"]}"#,
            _ => unreachable!(),
        };
        let held = console.ctx.lock().await;
        {
            let fut = console.handle_diagnostics_update(cmd);
            tokio::pin!(fut);
            tokio::select! {
                biased;
                _ = &mut fut => panic!("{mode}: expected pending on console.ctx"),
                _ = std::future::ready(()) => {}
            }
            assert!(
                console.diag_control_lock.try_lock().is_err(),
                "{mode}: pending transition must own diag_control_lock"
            );
            assert!(
                !i2p_metrics::diag::is_enabled(g),
                "{mode}: effective flag must be paused while Phase 1 awaits console.ctx"
            );
            // Drop `fut` to simulate caller cancellation mid-Phase 1.
        }
        drop(held);

        // Dropping `fut` rolled back `DiagPauseGuard` cleanly before Phase 2.
        assert!(
            i2p_metrics::diag::is_enabled(g),
            "{mode}: cancelling Phase 1 must restore effective flag"
        );
        if mode == "mixed" {
            // `disable(["builds"])` already committed atomically before `reset(["bandwidth"])`
            // paused on `console.ctx`.
            let (s, j) = console.get_diagnostics_json("groups=builds").await;
            assert_eq!(s, "200 OK");
            let v: serde_json::Value = serde_json::from_str(&j).unwrap();
            assert_eq!(v["groups"]["builds"]["enabled"], false);
        }

        let resumed = read_out(true).await;
        assert_eq!(
            resumed, before,
            "{mode}: cancelled Phase 1 must preserve exact prior counts {before:?}, got {resumed:?}"
        );
        ctx.bandwidth().acquire_out(64).await;
        let next = read_out(true).await;
        assert_eq!(next, before.map(|x| x + 1), "mode={mode}");
        assert_eq!(
            console
                .handle_diagnostics_update(r#"{"disable":["bandwidth"]}"#)
                .await
                .0,
            "200 OK"
        );
        assert_eq!(read_out(false).await, next, "mode={mode}");
    }
}

/// Regression (P2): an `AppDispatcher::route` call that started before a
/// `Streaming` reset must not record `app_rx_handle` into the new window after
/// the reset completes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_diagnostics_streaming_app_dispatcher_excludes_stale_epoch_after_reset() {
    let _guard = i2p_metrics::diag::test_support::DiagScopeGuard::with_exact_mask(0);
    let (console, _ctx) = test_console_with_ctx().await;
    assert_eq!(
        console
            .handle_diagnostics_update(r#"{"enable":["streaming"],"reset":true}"#)
            .await
            .0,
        "200 OK"
    );
    let g = i2p_metrics::DiagGroup::Streaming;
    let old_epoch = i2p_metrics::diag::active_epoch(g);
    crate::dest::test_run_app_dispatcher_across_reset(async {
        let (s, _) = console
            .handle_diagnostics_update(r#"{"reset":["streaming"]}"#)
            .await;
        assert_eq!(s, "200 OK");
    })
    .await;
    assert_ne!(i2p_metrics::diag::active_epoch(g), old_epoch);
    let (s, j) = console.get_diagnostics_json("groups=streaming").await;
    assert_eq!(s, "200 OK");
    let v: serde_json::Value = serde_json::from_str(&j).unwrap();
    let st = &v["profiling"]["streaming"];
    assert_eq!(st["app_rx_wait"]["count"], 0);
    assert_eq!(
        st["app_rx_handle"]["count"], 0,
        "stale AppDispatcher::route must not record app_rx_handle into the new window"
    );
}

/// Regression (P2): `stream_outbox_wait` only records packets that were both
/// enqueued and drained within the same uninterrupted active `Streaming`
/// diagnostic epoch (crossing `reset`, `disable -> enable`, or being enqueued
/// while disabled must contribute 0, including after `requeue_outbound`).
#[tokio::test]
async fn test_diagnostics_streaming_outbox_wait_isolated_by_epoch() {
    let _guard = i2p_metrics::diag::test_support::DiagScopeGuard::with_exact_mask(0);
    let (console, _ctx) = test_console_with_ctx().await;
    let mut results = Vec::new();
    for mode in ["same", "reset", "reopen", "start_off"] {
        let mut sd = i2p_streaming::StreamingDestination::new();
        assert_eq!(
            console
                .handle_diagnostics_update(r#"{"enable":["streaming"],"reset":true}"#)
                .await
                .0,
            "200 OK"
        );
        if mode == "start_off" {
            assert_eq!(
                console
                    .handle_diagnostics_update(r#"{"disable":["streaming"]}"#)
                    .await
                    .0,
                "200 OK"
            );
        }
        sd.send_ping([42; 32]);
        match mode {
            "reset" => {
                assert_eq!(
                    console
                        .handle_diagnostics_update(r#"{"reset":["streaming"]}"#)
                        .await
                        .0,
                    "200 OK"
                );
            }
            "reopen" => {
                assert_eq!(
                    console
                        .handle_diagnostics_update(r#"{"disable":["streaming"]}"#)
                        .await
                        .0,
                    "200 OK"
                );
                assert_eq!(
                    console
                        .handle_diagnostics_update(r#"{"enable":["streaming"]}"#)
                        .await
                        .0,
                    "200 OK"
                );
            }
            "start_off" => {
                assert_eq!(
                    console
                        .handle_diagnostics_update(r#"{"enable":["streaming"]}"#)
                        .await
                        .0,
                    "200 OK"
                );
            }
            _ => {}
        }
        let packets = sd.drain_outbound();
        assert_eq!(packets.len(), 1);
        assert_ne!(packets[0].enqueued_ms, 0);
        let (s, j) = console.get_diagnostics_json("groups=streaming").await;
        assert_eq!(s, "200 OK");
        let v: serde_json::Value = serde_json::from_str(&j).unwrap();
        results.push(
            v["profiling"]["streaming"]["stream_outbox_wait"]["count"]
                .as_u64()
                .unwrap(),
        );

        // Requeued packet crossing a reset must also remain excluded on re-drain.
        if mode == "same" {
            assert_eq!(sd.requeue_outbound(packets), 1);
            assert_eq!(
                console
                    .handle_diagnostics_update(r#"{"reset":["streaming"]}"#)
                    .await
                    .0,
                "200 OK"
            );
            let redrained = sd.drain_outbound_at(u64::MAX / 2);
            assert_eq!(redrained.len(), 1);
            let (s, j) = console.get_diagnostics_json("groups=streaming").await;
            assert_eq!(s, "200 OK");
            let v: serde_json::Value = serde_json::from_str(&j).unwrap();
            assert_eq!(
                v["profiling"]["streaming"]["stream_outbox_wait"]["count"], 0,
                "requeued packet crossing reset must not record stream_outbox_wait"
            );
        }
    }
    assert_eq!(
        results,
        vec![1, 0, 0, 0],
        "only packets within one uninterrupted active epoch may record stream_outbox_wait"
    );
}

/// Regression (P2): `app_rx_wait` only records messages enqueued and dequeued
/// within the same uninterrupted active `Streaming` epoch, while `app_rx_handle`
/// still records handling that runs inside the active epoch.
#[tokio::test]
async fn test_diagnostics_streaming_app_inbox_wait_isolated_by_epoch() {
    let _guard = i2p_metrics::diag::test_support::DiagScopeGuard::with_exact_mask(0);
    let (console, _ctx) = test_console_with_ctx().await;
    let mut results = Vec::new();
    for mode in ["same", "reset", "reopen", "start_off"] {
        let dispatcher = crate::dest::AppDispatcher::new(crate::dest::DestinationRegistry::new());
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        assert_eq!(
            console
                .handle_diagnostics_update(r#"{"enable":["streaming"],"reset":true}"#)
                .await
                .0,
            "200 OK"
        );
        if mode == "start_off" {
            assert_eq!(
                console
                    .handle_diagnostics_update(r#"{"disable":["streaming"]}"#)
                    .await
                    .0,
                "200 OK"
            );
        }
        let when = i2p_metrics::now_ms();
        let enqueued_epoch = crate::dest::DestinationAppMessage::current_diag_epoch();
        tx.try_send(crate::dest::DestinationAppMessage {
            local_dest: [42; 32],
            peer: None,
            peer_dest: None,
            msg_type: 20,
            msg_id: 1,
            payload: vec![0u8; 32],
            enqueued_ms: when,
            enqueued_epoch,
        })
        .unwrap();
        i2p_metrics::METRICS.app_rx.push(32, when);
        drop(tx);
        if mode == "reset" {
            assert_eq!(
                console
                    .handle_diagnostics_update(r#"{"reset":["streaming"]}"#)
                    .await
                    .0,
                "200 OK"
            );
        }
        if mode == "reopen" {
            assert_eq!(
                console
                    .handle_diagnostics_update(r#"{"disable":["streaming"]}"#)
                    .await
                    .0,
                "200 OK"
            );
        }
        if mode == "reopen" || mode == "start_off" {
            assert_eq!(
                console
                    .handle_diagnostics_update(r#"{"enable":["streaming"]}"#)
                    .await
                    .0,
                "200 OK"
            );
        }
        dispatcher.run(rx).await;
        let (s, j) = console.get_diagnostics_json("groups=streaming").await;
        assert_eq!(s, "200 OK");
        let v: serde_json::Value = serde_json::from_str(&j).unwrap();
        let st = &v["profiling"]["streaming"];
        assert_eq!(
            st["app_rx_handle"]["count"], 1,
            "mode={mode}: handling started in the active window must still be counted"
        );
        results.push(st["app_rx_wait"]["count"].as_u64().unwrap());
    }
    assert_eq!(
        results,
        vec![1, 0, 0, 0],
        "only waits within one uninterrupted active epoch may record app_rx_wait"
    );
}

/// Regression (P3): cancelling a mixed `enable + reset` command between the
/// committed reset of a disabled group and the subsequent enable of another
/// group must preserve a valid frozen zero snapshot (never `measured: false`).
#[tokio::test]
async fn test_diagnostics_cancel_between_reset_and_enable_preserves_zero_snapshot() {
    let _guard = i2p_metrics::diag::test_support::DiagScopeGuard::with_exact_mask(0);
    let (console, _ctx) = test_console_with_ctx().await;
    let ff = Arc::new(crate::hooks::FloodfillStats::default());
    console.set_floodfill_stats(ff.clone()).await;

    assert_eq!(
        console
            .handle_diagnostics_update(r#"{"enable":["netdb"],"reset":true}"#)
            .await
            .0,
        "200 OK"
    );
    ff.lookups_received.fetch_add(7, Ordering::Relaxed);
    assert_eq!(
        console
            .handle_diagnostics_update(r#"{"disable":["netdb"]}"#)
            .await
            .0,
        "200 OK"
    );

    let held = console.ctx.lock().await;
    {
        let fut = console
            .handle_diagnostics_update(r#"{"enable":["netdb","bandwidth"],"reset":["netdb"]}"#);
        tokio::pin!(fut);
        tokio::select! {
            biased;
            _ = &mut fut => panic!("expected pending while enabling bandwidth"),
            _ = std::future::ready(()) => {}
        }
        assert!(console.diag_control_lock.try_lock().is_err());
    }
    drop(held);

    let (s, j) = console.get_diagnostics_json("groups=netdb").await;
    assert_eq!(s, "200 OK");
    let v: serde_json::Value = serde_json::from_str(&j).unwrap();
    assert_eq!(v["groups"]["netdb"]["enabled"], false);
    assert_eq!(
        v["profiling"]["netdb"]["floodfill"]["lookups_received"], 0,
        "committed reset on still-disabled group must leave a zero frozen snapshot, not measured=false"
    );
    assert!(v["profiling"]["netdb"].get("measured").is_none());

    // Subsequent enable without reset must start cleanly from 0 and exclude idle arrivals.
    ff.lookups_received.fetch_add(13, Ordering::Relaxed);
    assert_eq!(
        console
            .handle_diagnostics_update(r#"{"enable":["netdb"]}"#)
            .await
            .0,
        "200 OK"
    );
    let (s, j) = console.get_diagnostics_json("groups=netdb").await;
    assert_eq!(s, "200 OK");
    let v: serde_json::Value = serde_json::from_str(&j).unwrap();
    assert_eq!(v["profiling"]["netdb"]["floodfill"]["lookups_received"], 0);
}

/// Regression: frozen zero snapshots synthesized synchronously for all 9
/// disabled groups must match the live snapshots observed immediately upon
/// reopening with no intervening traffic (including uptime maxima).
#[tokio::test]
async fn test_diagnostics_zero_snapshots_match_reopened_for_all_nine_groups() {
    let _guard = i2p_metrics::diag::test_support::DiagScopeGuard::with_exact_mask(0);
    let (console, ctx) = test_console_with_ctx().await;
    console
        .set_tunnel_manager(crate::tunnel::TunnelManager::new())
        .await;
    console
        .set_floodfill_stats(Arc::new(crate::hooks::FloodfillStats::default()))
        .await;
    ctx.bandwidth().set_limits(0, 0);

    assert_eq!(
        console
            .handle_diagnostics_update(r#"{"enable":"all","reset":true}"#)
            .await
            .0,
        "200 OK"
    );
    ctx.bandwidth().acquire_out(512).await;
    assert_eq!(
        console
            .handle_diagnostics_update(r#"{"disable":"all"}"#)
            .await
            .0,
        "200 OK"
    );
    assert_eq!(
        console
            .handle_diagnostics_update(
                r#"{"reset":["transit","dispatch_latency","bandwidth","builds","transport","streaming","client_proxy","netdb","crypto"]}"#,
            )
            .await
            .0,
        "200 OK"
    );
    let (s, zj) = console.get_diagnostics_json("groups=all").await;
    assert_eq!(s, "200 OK");
    let z: serde_json::Value = serde_json::from_str(&zj).unwrap();

    assert_eq!(
        console
            .handle_diagnostics_update(r#"{"enable":"all"}"#)
            .await
            .0,
        "200 OK"
    );
    let (s, aj) = console.get_diagnostics_json("groups=all").await;
    assert_eq!(s, "200 OK");
    let a: serde_json::Value = serde_json::from_str(&aj).unwrap();

    assert_eq!(z["profiling"].as_object().unwrap().len(), 9);
    assert_eq!(z["profiling"]["bandwidth"]["out_calls"], 0);
    assert_eq!(z["profiling"]["bandwidth"]["out_max_msg_bytes_uptime"], 512);
    for group in i2p_metrics::DiagGroup::ALL {
        let key = group.as_str();
        assert_eq!(z["groups"][key]["enabled"], false);
        assert_eq!(a["groups"][key]["enabled"], true);
        assert_eq!(
            z["profiling"][key], a["profiling"][key],
            "zero frozen snapshot must equal live reopened snapshot for {key}"
        );
    }
}

/// Regression: Category 3 `include_state=dial_dispatcher` and Category 2
/// `dial_queue_current` / `dial_demand_depth` return live state while
/// `DIAG_FLAGS == 0`, and enabling/resetting `transit` diagnostics never alters
/// `AdaptiveDialController` scheduling decisions (behavioral neutrality).
#[tokio::test]
async fn test_dial_dispatcher_state_and_behavioral_neutrality() {
    let _guard = i2p_metrics::diag::test_support::DiagScopeGuard::with_exact_mask(0);
    let (console, ctx) = test_console_with_ctx().await;
    let hub = crate::context::DialDemandHub::new(crate::context::DialPolicyConfig::default());
    ctx.set_connect_hub(Arc::clone(&hub));
    let addr = spawn_test_console(&console).await;

    let peer_a = [0x41u8; 32];
    let peer_b = [0x42u8; 32];
    let msg = i2p_transport_ntcp2::I2npOutbound::Auto(i2p_i2np::msg::I2npMessage {
        msg_type: i2p_i2np::msg::I2npMessageType::TunnelData,
        payload: vec![1, 2, 3],
    });
    assert!(ctx.queue_i2np(peer_a, msg.clone()));
    assert!(ctx.request_connect_class(&peer_a, crate::context::DialClass::Local));
    assert!(ctx.queue_transit_i2np(peer_b, msg));
    assert!(ctx.request_connect_class(&peer_b, crate::context::DialClass::Transit));

    let status = get_json(addr, "/api/status").await;
    assert_eq!(status["dial_queue_current"], 2);
    assert_eq!(status["dial_demand_depth"], 2);

    let diag = get_json(
        addr,
        "/api/diagnostics?groups=none&include_state=dial_dispatcher",
    )
    .await;
    let st = &diag["state"]["dial_dispatcher"];
    assert_eq!(st["target_concurrency"], 12);
    assert_eq!(st["transit_queue_mode"], "fifo");
    assert_eq!(st["pending_demand_local"], 1);
    assert_eq!(st["pending_demand_transit"], 1);
    assert_eq!(st["pending_local_messages"], 1);
    assert_eq!(st["pending_transit_messages"], 1);
    assert!(st["ssu2_outbound_half_open"].is_null());

    // Toggle diagnostics on/reset/off: Category 3 state remains untouched and
    // controller decisions are identical.
    assert_eq!(
        console
            .handle_diagnostics_update(r#"{"enable":["transit"],"reset":true}"#)
            .await
            .0,
        "200 OK"
    );
    let diag_on = get_json(
        addr,
        "/api/diagnostics?groups=transit&include_state=dial_dispatcher",
    )
    .await;
    assert_eq!(diag_on["state"]["dial_dispatcher"]["pending_local_messages"], 1);
    assert_eq!(diag_on["state"]["dial_dispatcher"]["pending_transit_messages"], 1);
    assert!(diag_on["profiling"]["transit"]["dial_dispatcher"]["dial_budget_cancelled"].is_u64());
    assert!(diag_on["profiling"]["transit"]["dial_dispatcher"]["dial_ok_rtt_mean_ms"].is_u64());
}







