use super::*;

#[test]
fn parses_i2pd_tunnels_conf_ini() {
    let ini = r#"
# Example i2pd tunnels.conf
[my-eepsite]
type = http
host = 127.0.0.1
port = 8080
inport = 80
keys = my-eepsite.keys.json
hostoverride = mysite.i2p
inbound.length = 3
outbound.length = 3
inbound.quantity = 4
outbound.quantity = 4
accesslist = shx5vqsw7usdaunyzr2qmes2fq37oumybpudrd4jjj4e4vk4uusa.b32.i2p
i2cp.leaseSetOption.0 = _http._tcp=0 10 80

[irc-client]
type = client
address = 127.0.0.1
port = 6668
destination = irc.ilita.i2p
destinationport = 6667
keys = transient
"#;
    let specs = parse_tunnels_ini(ini).expect("parse ini");
    assert_eq!(specs.len(), 2);

    let srv = &specs[0];
    assert_eq!(srv.name, "my-eepsite");
    assert_eq!(srv.kind, UserTunnelKind::HttpServer);
    assert_eq!(srv.host, "127.0.0.1");
    assert_eq!(srv.port, 8080);
    assert_eq!(srv.in_port, 80);
    assert_eq!(srv.keys.as_deref(), Some("my-eepsite.keys.json"));
    assert_eq!(srv.host_override.as_deref(), Some("mysite.i2p"));
    assert_eq!(srv.inbound_length, Some(3));
    assert_eq!(srv.inbound_quantity, Some(4));
    assert_eq!(srv.access_list.len(), 1);
    assert_eq!(
        srv.options.get("i2cp.leaseSetOption.0").map(String::as_str),
        Some("_http._tcp=0 10 80")
    );

    let cli = &specs[1];
    assert_eq!(cli.name, "irc-client");
    assert_eq!(cli.kind, UserTunnelKind::Client);
    assert_eq!(cli.bind_address, "127.0.0.1");
    assert_eq!(cli.bind_port, 6668);
    assert_eq!(cli.destination, "irc.ilita.i2p");
    assert_eq!(cli.destination_port, 6667);
    assert_eq!(cli.keys, None);
}

#[test]
fn validate_spec_blocks_ssrf_and_path_traversal() {
    let protected = [7650, 7654, 7656, 2827, 4444, 4447];
    let mut bad_ssrf = UserTunnelSpec {
        name: "evil".into(),
        kind: UserTunnelKind::Server,
        enabled: true,
        keys: None,
        host: "127.0.0.1".into(),
        port: 7650,
        in_port: 80,
        host_override: None,
        inject_i2p_headers: true,
        access_list: vec![],
        options: HashMap::new(),
        bind_address: "127.0.0.1".into(),
        bind_port: 0,
        destination: String::new(),
        destination_port: 0,
        inbound_length: None,
        outbound_length: None,
        inbound_quantity: None,
        outbound_quantity: None,
        max_connections: None,
    };
    assert!(validate_spec(&bad_ssrf, &protected).is_err());

    bad_ssrf.port = 8080;
    bad_ssrf.keys = Some("../router.keys.json".into());
    assert!(validate_spec(&bad_ssrf, &protected).is_err());

    bad_ssrf.keys = Some("site.keys.json".into());
    assert!(validate_spec(&bad_ssrf, &protected).is_ok());
}

#[test]
fn http_server_head_rewrite_strips_spoofed_headers_and_injects_real_b32() {
    let raw = b"GET / HTTP/1.1\r\nHost: old.i2p\r\nX-I2P-DestB32: spoofed.b32.i2p\r\nAccept: */*\r\n\r\n";
    let hash = [0xABu8; 32];
    let out = rewrite_http_server_request_head(raw, Some("real.local"), true, Some(hash));
    let text = String::from_utf8_lossy(&out);
    assert!(!text.contains("spoofed.b32.i2p"), "spoofed header must be stripped: {text}");
    assert!(text.contains("Host: real.local\r\n"), "host override missing: {text}");
    assert!(
        text.contains(&format!("X-I2P-DestB32: {}\r\n", b32_address(&hash))),
        "real b32 missing: {text}"
    );
    assert!(text.contains("Accept: */*\r\n"), "other headers preserved: {text}");
}

#[tokio::test]
async fn manager_upsert_toggle_and_delete_lifecycle() {
    let dir = std::env::temp_dir().join(format!(
        "i2p_user_tunnels_test_{}",
        rand::random::<u64>()
    ));
    fs::create_dir_all(&dir).unwrap();

    let registry = DestinationRegistry::new();
    let pools = TunnelPoolManager::default();
    let tunnels = TunnelManager::new();
    let lookup: LookupCb = Arc::new(|_| None);
    let mgr = UserTunnelManager::new(
        dir.clone(),
        None,
        registry.clone(),
        pools.clone(),
        tunnels,
        TunnelPoolConfig::default(),
        lookup,
        vec![7650, 7654, 7656, 2827, 4444, 4447],
    );

    let spec = UserTunnelSpec {
        name: "demo-eepsite".into(),
        kind: UserTunnelKind::HttpServer,
        enabled: true,
        keys: None,
        host: "127.0.0.1".into(),
        port: 18080,
        in_port: 80,
        host_override: Some("demo.i2p".into()),
        inject_i2p_headers: true,
        access_list: vec![],
        options: HashMap::new(),
        bind_address: "127.0.0.1".into(),
        bind_port: 0,
        destination: String::new(),
        destination_port: 0,
        inbound_length: Some(3),
        outbound_length: Some(3),
        inbound_quantity: Some(2),
        outbound_quantity: Some(2),
        max_connections: Some(64),
    };

    let snap = mgr.upsert(spec).await.expect("upsert");
    assert!(snap.running);
    let b32 = snap.b32_address.clone().expect("b32 assigned");
    assert!(b32.ends_with(".b32.i2p"));
    assert!(dir.join("tunnels.json").exists());
    assert!(dir.join("tunnels").join("demo-eepsite.keys.json").exists());

    // Disabling a tunnel at runtime stops it while the `.b32.i2p` address
    // derived from its saved keys remains unchanged.
    let disabled = mgr.set_enabled("demo-eepsite", false).await.expect("disable");
    assert!(!disabled.running);
    assert_eq!(disabled.b32_address.as_deref(), Some(b32.as_str()));

    // Enabling the tunnel again brings back the same persistent `.b32.i2p`
    // address, since the saved identity was never rewritten.
    let reenabled = mgr.set_enabled("demo-eepsite", true).await.expect("enable");
    assert!(reenabled.running);
    assert_eq!(reenabled.b32_address.as_deref(), Some(b32.as_str()));

    // Deleting the tunnel removes it both from the in-memory registry and from
    // `tunnels.json`.
    assert!(mgr.delete("demo-eepsite").await.expect("delete"));
    assert!(mgr.snapshots().await.is_empty());

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn http_server_sanitizes_pipelined_keepalive_and_chunked_requests_and_blocks_smuggling() {
    let real_hash = [0xCDu8; 32];
    let expected_b32 = b32_address(&real_hash);
    let expected_b64 = i2p_core::i2p_base64::encode(real_hash);

    // 1. Pipelined second request + POST with Content-Length + chunked POST with
    //    spoofed `X-I2P-*` headers and trailers arriving back-to-back on one stream.
    let wire = concat!(
        "GET /first HTTP/1.1\r\n",
        "Host: evil.i2p\r\n",
        "X-I2P-DestB32: victim1.b32.i2p\r\n",
        "Connection: keep-alive, Upgrade\r\n",
        "Upgrade: websocket\r\n",
        "\r\n",
        "POST /admin HTTP/1.1\r\n",
        "Host: evil.i2p\r\n",
        "X-I2P-DestB32: victim2.b32.i2p\r\n",
        "X-I2P-DestHash: SPOOFEDHASH==\r\n",
        "Content-Length: 5\r\n",
        "\r\n",
        "hello",
        "POST /chunked HTTP/1.1\r\n",
        "Host: evil.i2p\r\n",
        "Transfer-Encoding: chunked\r\n",
        "X-I2P-Custom: evil\r\n",
        "\r\n",
        "4\r\nbody\r\n0\r\nX-I2P-DestB32: trailer-spoof.b32.i2p\r\nX-Ok: 1\r\n\r\n"
    );

    let source = HttpSource::AsyncReader(Box::new(std::io::Cursor::new(wire.as_bytes().to_vec())));
    let mut backend_rx = Vec::new();
    forward_http_server_requests(
        source,
        &mut backend_rx,
        Some("backend.local"),
        true,
        Some(real_hash),
    )
    .await
    .expect("valid pipelined/chunked HTTP stream succeeds");

    let forwarded = String::from_utf8(backend_rx).expect("utf-8 forwarded stream");
    assert!(
        !forwarded.contains("victim1")
            && !forwarded.contains("victim2")
            && !forwarded.contains("SPOOFEDHASH")
            && !forwarded.contains("trailer-spoof")
            && !forwarded.contains("X-I2P-Custom")
            && !forwarded.contains("Upgrade: websocket"),
        "all spoofed X-I2P-* and Upgrade headers must be stripped: {forwarded}"
    );
    assert_eq!(
        forwarded.matches(&format!("X-I2P-DestB32: {expected_b32}\r\n")).count(),
        3,
        "every pipelined/keep-alive request must receive real X-I2P-DestB32: {forwarded}"
    );
    assert_eq!(
        forwarded.matches(&format!("X-I2P-DestHash: {expected_b64}\r\n")).count(),
        3,
        "every pipelined/keep-alive request must receive real X-I2P-DestHash: {forwarded}"
    );
    assert_eq!(
        forwarded.matches("Host: backend.local\r\n").count(),
        3,
        "Host override must apply to every request: {forwarded}"
    );
    assert!(forwarded.contains("helloPOST /chunked") || forwarded.contains("hello"));
    assert!(forwarded.contains("X-Ok: 1\r\n"));

    // 2. Conflicting Content-Length + Transfer-Encoding must be rejected with zero bytes forwarded.
    let smuggle_cl_te = concat!(
        "POST / HTTP/1.1\r\n",
        "Host: x\r\n",
        "Content-Length: 4\r\n",
        "Transfer-Encoding: chunked\r\n",
        "\r\n",
        "0\r\n\r\n"
    );
    let mut out_smuggle = Vec::new();
    let err = forward_http_server_requests(
        HttpSource::AsyncReader(Box::new(std::io::Cursor::new(
            smuggle_cl_te.as_bytes().to_vec(),
        ))),
        &mut out_smuggle,
        Some("backend.local"),
        true,
        Some(real_hash),
    )
    .await;
    assert!(err.is_err(), "conflicting CL+TE must be rejected");
    assert!(
        out_smuggle.is_empty(),
        "rejected request must forward zero bytes"
    );

    // 3. Oversized request head (> HTTP_SERVER_MAX_HEAD) must be rejected, never forwarded raw.
    let mut oversized = b"GET / HTTP/1.1\r\nHost: x\r\nX-Pad: ".to_vec();
    oversized.extend(std::iter::repeat_n(b'A', HTTP_SERVER_MAX_HEAD + 128));
    oversized.extend_from_slice(b"\r\nX-I2P-DestB32: victim.b32.i2p\r\n\r\n");
    let mut out_big = Vec::new();
    let err_big = forward_http_server_requests(
        HttpSource::AsyncReader(Box::new(std::io::Cursor::new(oversized))),
        &mut out_big,
        Some("backend.local"),
        true,
        Some(real_hash),
    )
    .await;
    assert!(err_big.is_err(), "oversized head must be rejected");
    assert!(
        out_big.is_empty(),
        "oversized head must forward zero bytes"
    );

    // 4. Control characters in chunk size extensions or trailer values must be rejected.
    let bad_chunk_ext = concat!(
        "POST /c HTTP/1.1\r\n",
        "Host: x\r\n",
        "Transfer-Encoding: chunked\r\n",
        "\r\n",
        "1;ext=\x07bad\r\n",
        "a\r\n",
        "0\r\n\r\n"
    );
    let mut out_ctl = Vec::new();
    let err_ctl = forward_http_server_requests(
        HttpSource::AsyncReader(Box::new(std::io::Cursor::new(
            bad_chunk_ext.as_bytes().to_vec(),
        ))),
        &mut out_ctl,
        Some("backend.local"),
        true,
        Some(real_hash),
    )
    .await;
    assert!(err_ctl.is_err(), "control char in chunk extension must be rejected");

    let bad_trailer = concat!(
        "POST /c HTTP/1.1\r\n",
        "Host: x\r\n",
        "Transfer-Encoding: chunked\r\n",
        "\r\n",
        "0\r\n",
        "X-Note: hi\x00there\r\n",
        "\r\n"
    );
    let mut out_tctl = Vec::new();
    let err_tctl = forward_http_server_requests(
        HttpSource::AsyncReader(Box::new(std::io::Cursor::new(
            bad_trailer.as_bytes().to_vec(),
        ))),
        &mut out_tctl,
        Some("backend.local"),
        true,
        Some(real_hash),
    )
    .await;
    assert!(err_tctl.is_err(), "control char in chunk trailer must be rejected");
}
