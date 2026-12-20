use super::*;

#[test]
fn test_extract_json_body() {
    let request = "POST /jsonrpc HTTP/1.1\r\nHost: localhost\r\n\r\n{\"jsonrpc\":\"2.0\",\"id\":\"1\",\"method\":\"RouterInfo\"}";
    let body = extract_json_body(request);
    assert!(body.is_some());
    assert!(body.unwrap().contains("RouterInfo"));
}

#[test]
fn test_extract_json_body_no_body() {
    let request = "POST /jsonrpc HTTP/1.1\r\nHost: localhost";
    assert!(extract_json_body(request).is_none());
}

#[test]
fn test_extract_auth_token() {
    let request = "POST /jsonrpc HTTP/1.1\r\nAuthorization: token my-secret-token\r\nHost: localhost\r\n\r\n{}";
    let token = extract_auth_token(request);
    assert_eq!(token, Some("my-secret-token"));
}

#[test]
fn test_extract_auth_token_bearer() {
    let request = "POST /jsonrpc HTTP/1.1\r\nAuthorization: Bearer my-bearer-token\r\nHost: localhost\r\n\r\n{}";
    let token = extract_auth_token(request);
    assert_eq!(token, Some("my-bearer-token"));
}

#[test]
fn test_extract_auth_token_no_auth() {
    let request = "POST /jsonrpc HTTP/1.1\r\nHost: localhost\r\n\r\n{}";
    assert!(extract_auth_token(request).is_none());
}

#[test]
fn test_json_rpc_response_success() {
    let resp = JsonRpcResponse::success(
        serde_json::json!("1"),
        serde_json::json!({"status": "Running"}),
    );
    let json = serde_json::to_string(&resp).unwrap();
    assert!(json.contains("\"result\""));
    assert!(json.contains("\"Running\""));
    assert!(!json.contains("\"error\""));
}

#[test]
fn test_json_rpc_response_error() {
    let resp = JsonRpcResponse::error(serde_json::json!("1"), -32601, "Method not found");
    let json = serde_json::to_string(&resp).unwrap();
    assert!(json.contains("\"error\""));
    assert!(json.contains("\"code\":-32601"));
    assert!(!json.contains("\"result\""));
}

#[test]
fn test_json_rpc_parse_error() {
    let resp = JsonRpcResponse::parse_error();
    let json = serde_json::to_string(&resp).unwrap();
    assert!(json.contains("\"code\":-32700"));
}

#[test]
fn test_i2pcontrol_config_default() {
    let config = I2PControlConfig::default();
    assert!(!config.enabled);
    assert_eq!(config.port, 7651);
    assert_eq!(config.bind_address, "127.0.0.1");
}

#[tokio::test]
async fn test_i2pcontrol_disabled() {
    let config = I2PControlConfig {
        enabled: false,
        ..Default::default()
    };
    let ctrl = I2PControl::new(config);
    // With the endpoint disabled, the call returns `Ok` without binding a
    // listener or starting anything.
    assert!(ctrl.run().await.is_ok());
}

#[tokio::test]
async fn test_i2pcontrol_method_not_found() {
    let config = I2PControlConfig::default();
    let ctrl = I2PControl::new(config);

    let req = JsonRpcRequest {
        id: serde_json::json!("1"),
        method: "NonExistentMethod".to_string(),
        params: serde_json::json!({}),
    };

    let resp = ctrl.handle_method(&req).await;
    assert!(resp.error.is_some());
    assert_eq!(resp.error.as_ref().unwrap().code, -32601);
}

#[tokio::test]
async fn test_router_info_no_context() {
    let config = I2PControlConfig::default();
    let ctrl = I2PControl::new(config);

    let req = JsonRpcRequest {
        id: serde_json::json!("1"),
        method: "RouterInfo".to_string(),
        params: serde_json::json!({}),
    };

    let resp = ctrl.handle_method(&req).await;
    assert!(resp.error.is_some());
    assert_eq!(resp.error.as_ref().unwrap().code, -32603);
}

/// The rule records that `RouterInfo` carries a `resources` block built from the
/// same snapshot that `/api/status` serves, so that the point is answered from a
/// single source of truth.
#[tokio::test]
async fn test_i2pcontrol_router_info_includes_resources() {
    let config = I2PControlConfig::default();
    let ctrl = I2PControl::new(config);

    let keys = i2p_crypto::keys::RouterKeys::generate();
    let (pub_key, sign_key) = keys.router_identity();
    let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(&pub_key, &sign_key);
    let cfg = i2p_config::ConfigBuilder::default().build();
    let ctx = RouterContext::new(identity, keys, cfg);
    ctrl.set_router_context(ctx).await;

    let req = JsonRpcRequest {
        id: serde_json::json!("1"),
        method: "RouterInfo".to_string(),
        params: serde_json::json!({}),
    };
    let resp = ctrl.handle_method(&req).await;
    let result = resp.result.expect("RouterInfo must succeed");

    let resources = result.get("resources").expect("resources block");
    let obj = resources.as_object().expect("resources must be an object");
    // Each key belongs to one producer family a monitoring client samples, from
    // memory and queues through limiter latency in both directions, dispatch
    // drops and HTTP keep-alive, down to the NTCP2 counters, so that every
    // instrument keeps its own small ledger.
    for key in [
        "rss_mb",
        "queue_app_rx_items",
        "limiter_wait",
        "limiter_wait_in",
        "limiter_wait_out",
        "inbound_dispatch",
        "http_keepalive",
        "ntcp2_inbound_dropped",
        "ntcp2_handshake_errors",
        "ntcp2_framing_errors",
    ] {
        assert!(obj.contains_key(key), "resources is missing {key}");
    }
    assert!(obj["queue_app_rx_items"].is_u64());

    // Every pre-existing key keeps its name and its shape, since the new block
    // only adds fields and takes none away.
    assert!(result["status"].is_string());
    assert!(result["netdb_size"].is_u64());
    assert!(result["active_tunnels"].is_u64());
}

#[tokio::test]
async fn test_router_manager_no_action() {
    let config = I2PControlConfig::default();
    let ctrl = I2PControl::new(config);

    let req = JsonRpcRequest {
        id: serde_json::json!("1"),
        method: "RouterManager".to_string(),
        params: serde_json::json!({}),
    };

    let resp = ctrl.handle_method(&req).await;
    assert!(resp.error.is_some());
    assert_eq!(resp.error.as_ref().unwrap().code, -32602);
}

#[tokio::test]
async fn test_router_manager_unknown_action() {
    let config = I2PControlConfig::default();
    let ctrl = I2PControl::new(config);

    let req = JsonRpcRequest {
        id: serde_json::json!("1"),
        method: "RouterManager".to_string(),
        params: serde_json::json!({"action": "restart"}),
    };

    let resp = ctrl.handle_method(&req).await;
    assert!(resp.error.is_some());
    assert!(resp
        .error
        .as_ref()
        .unwrap()
        .message
        .contains("Unknown action"));
}

#[tokio::test]
async fn test_network_setting_no_context() {
    let config = I2PControlConfig::default();
    let ctrl = I2PControl::new(config);

    let req = JsonRpcRequest {
        id: serde_json::json!("1"),
        method: "NetworkSetting".to_string(),
        params: serde_json::json!({}),
    };

    let resp = ctrl.handle_method(&req).await;
    assert!(resp.error.is_some());
    assert_eq!(resp.error.as_ref().unwrap().code, -32603);
}

#[tokio::test]
async fn test_network_setting_unknown_key() {
    let config = I2PControlConfig::default();
    let ctrl = I2PControl::new(config);

    // A minimal router context is assembled here so that the handler has
    // something to read.
    let keys = i2p_crypto::keys::RouterKeys::generate();
    let (pub_key, sign_key) = keys.router_identity();
    let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(&pub_key, &sign_key);
    let cfg = i2p_config::ConfigBuilder::default().build();
    let ctx = RouterContext::new(identity, keys, cfg);
    ctrl.set_router_context(ctx).await;

    let req = JsonRpcRequest {
        id: serde_json::json!("1"),
        method: "NetworkSetting".to_string(),
        params: serde_json::json!({"key": "nonexistent.setting"}),
    };

    let resp = ctrl.handle_method(&req).await;
    assert!(resp.error.is_some());
    assert_eq!(resp.error.as_ref().unwrap().code, -32000);
}

#[tokio::test]
async fn test_network_setting_get_key() {
    let config = I2PControlConfig::default();
    let ctrl = I2PControl::new(config);

    let keys = i2p_crypto::keys::RouterKeys::generate();
    let (pub_key, sign_key) = keys.router_identity();
    let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(&pub_key, &sign_key);
    let cfg = i2p_config::ConfigBuilder::default().build();
    let ctx = RouterContext::new(identity, keys, cfg);
    ctrl.set_router_context(ctx).await;

    let req = JsonRpcRequest {
        id: serde_json::json!("1"),
        method: "NetworkSetting".to_string(),
        params: serde_json::json!({"key": "ntcp2.port"}),
    };

    let resp = ctrl.handle_method(&req).await;
    assert!(resp.result.is_some());
    let result = resp.result.unwrap();
    assert_eq!(result["key"], "ntcp2.port");
}

#[tokio::test]
async fn test_network_setting_all() {
    let config = I2PControlConfig::default();
    let ctrl = I2PControl::new(config);

    let keys = i2p_crypto::keys::RouterKeys::generate();
    let (pub_key, sign_key) = keys.router_identity();
    let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(&pub_key, &sign_key);
    let cfg = i2p_config::ConfigBuilder::default().build();
    let ctx = RouterContext::new(identity, keys, cfg);
    ctrl.set_router_context(ctx).await;

    let req = JsonRpcRequest {
        id: serde_json::json!("1"),
        method: "NetworkSetting".to_string(),
        params: serde_json::json!({}),
    };

    let resp = ctrl.handle_method(&req).await;
    assert!(resp.result.is_some());
    let result = resp.result.unwrap();
    assert!(result.get("ntcp2.port").is_some());
    assert!(result.get("ntcp2.host").is_some());
    assert!(result.get("data_dir").is_some());
}

#[tokio::test]
async fn test_router_manager_shutdown() {
    let config = I2PControlConfig::default();
    let ctrl = I2PControl::new(config);

    let keys = i2p_crypto::keys::RouterKeys::generate();
    let (pub_key, sign_key) = keys.router_identity();
    let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(&pub_key, &sign_key);
    let cfg = i2p_config::ConfigBuilder::default().build();
    let ctx = RouterContext::new(identity, keys, cfg);
    ctrl.set_router_context(ctx.clone()).await;

    let req = JsonRpcRequest {
        id: serde_json::json!("1"),
        method: "RouterManager".to_string(),
        params: serde_json::json!({"action": "shutdown"}),
    };

    let resp = ctrl.handle_method(&req).await;
    assert!(resp.result.is_some());
    assert_eq!(resp.result.unwrap()["result"], "ok");
    assert!(ctx.is_shutdown_requested());
}
