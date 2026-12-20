use super::*;

/// A BOB tunnel must never be pointed at a router service on this host, because the
/// OUT dial is driven by any I2P peer that opens a stream to the tunnel destination
/// and would thus be handed the router's own ports.
#[tokio::test]
async fn start_refuses_outhost_pointing_at_a_router_port() {
    let addr = spawn_bridge().await;
    let sock = TcpStream::connect(addr).await.expect("connect");
    let (r, mut w) = sock.into_split();
    let mut r = BufReader::new(r);
    let mut line = String::new();
    // The first thing the server says is its banner: a version line, followed
    // by an empty `OK`.
    r.read_line(&mut line).await.unwrap();
    line.clear();
    r.read_line(&mut line).await.unwrap();

    let reply = bob_cmd(&mut r, &mut w, "setnick ssrf\n").await;
    assert_eq!(reply.trim(), "OK Nickname set to ssrf");
    let reply = bob_cmd(&mut r, &mut w, "newkeys\n").await;
    assert!(reply.starts_with("OK "), "newkeys: {reply}");

    let reply = bob_cmd(&mut r, &mut w, "outhost 127.0.0.1\n").await;
    assert_eq!(reply.trim(), "OK outhost set");
    let reply = bob_cmd(&mut r, &mut w, "outport 7650\n").await;
    assert_eq!(reply.trim(), "OK outbound port set");
    let reply = bob_cmd(&mut r, &mut w, "start\n").await;
    assert_eq!(
        reply.trim(),
        "ERROR outhost:outport targets a router service port."
    );

    // The same port on a non-local host is not a router service at all, so the
    // next start passes the guard and fails later for want of a streaming
    // destination.
    let reply = bob_cmd(&mut r, &mut w, "outhost 203.0.113.7\n").await;
    assert_eq!(reply.trim(), "OK outhost set");
    let reply = bob_cmd(&mut r, &mut w, "start\n").await;
    assert_eq!(reply.trim(), "ERROR No streaming destination");
}

/// The IN side reads a single address line under a hard bound, and a line that
/// grows past that bound without a newline is refused rather than buffered without
/// limit.
#[tokio::test]
async fn in_connection_rejects_an_overlong_address_line() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let client = tokio::spawn(async move { TcpStream::connect(addr).await.expect("connect") });
    let (server, _) = listener.accept().await.expect("accept");
    let mut client = client.await.expect("client task");

    let sd = Arc::new(Mutex::new(StreamingDestination::new()));
    let task = tokio::spawn(async move { handle_bob_in_connection(server, sd, None).await });

    // The write half is deliberately left open, so that the rejection must
    // spring from the length cap and not from an end of file.
    client
        .write_all(&vec![b'a'; MAX_BOB_LINE + 1])
        .await
        .expect("write");
    client.flush().await.expect("flush");
    let result = tokio::time::timeout(std::time::Duration::from_secs(5), task)
        .await
        .expect("the over-long line must be refused promptly")
        .expect("join");
    let err = result.expect_err("an over-long address line must close the connection");
    assert!(
        err.to_string().contains("exceeds"),
        "unexpected error: {err}"
    );
}

/// The BOB `IN` bridge is transparent, so the SYN must depart as soon as the
/// address line has been read, before the local TCP peer has sent any payload of
/// its own.
#[tokio::test]
async fn in_connection_starts_the_handshake_before_local_payload() {
    use i2p_streaming::stream::StreamStatus;

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let sd = Arc::new(Mutex::new(StreamingDestination::new()));
    let task = {
        let sd = sd.clone();
        tokio::spawn(async move {
            let (server, _) = listener.accept().await.expect("accept");
            handle_bob_in_connection(server, sd, None).await
        })
    };
    let mut client = TcpStream::connect(addr).await.expect("connect");
    let line = i2p_core::i2p_base64::encode([7u8; 32]);
    client
        .write_all(format!("{line}\n").as_bytes())
        .await
        .expect("write address");
    client.flush().await.expect("flush");

    // The SYN is already queued even though the local peer has sent nothing beyond
    // the address line; it will leave when the coalescing window closes, so the
    // poll below drives the endpoint's tick and waits for that quiet departure.
    let stream = {
        let mut found = None;
        for _ in 0..2_000 {
            {
                let mut ep = sd.lock().await;
                ep.tick();
                found = ep.streams.values().next().cloned();
            }
            if found.is_some() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        found.expect("the IN bridge opened no stream")
    };
    let mut connecting = false;
    for _ in 0..200 {
        {
            let mut ep = sd.lock().await;
            ep.tick();
        }
        {
            let st = stream.lock().expect("stream");
            connecting = st.status == StreamStatus::Connecting;
            if connecting {
                assert_eq!(st.send_buffer.size(), 0, "the local peer sent nothing");
                assert_eq!(st.num_sent_packets, 1, "exactly one SYN left");
            }
        }
        if connecting {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert!(connecting, "the SYN must leave before the local peer speaks");

    task.abort();
}

/// The `setkeys <PrivateKeys blob>` command must never reach the DEBUG ring buffer,
/// while every other command remains legible for the sake of diagnosis.
#[test]
fn bob_command_redaction_hides_setkeys() {
    assert_eq!(
        redact_bob_command("setkeys SecretBobKey").as_ref(),
        "setkeys <redacted>"
    );
    assert_eq!(
        redact_bob_command("SETKEYS SecretBobKey").as_ref(),
        "setkeys <redacted>"
    );
    assert_eq!(
        redact_bob_command("getkeys").as_ref(),
        "getkeys",
        "non-secret commands stay readable"
    );
    assert_eq!(
        redact_bob_command("setkeys").as_ref(),
        "setkeys",
        "a bare setkeys carries no secret"
    );
}

/// The OUT side forwards a burst of incoming streams without waiting out a 200 ms
/// tick for each connection, and forwards every stream exactly once.
#[tokio::test]
async fn out_forwards_a_burst_of_incoming_streams() {
    use i2p_streaming::{Packet, PACKET_FLAG_SYNCHRONIZE};

    const BURST: u32 = 6;
    let receiver = TcpListener::bind("127.0.0.1:0").await.expect("receiver bind");
    let receiver_addr = receiver.local_addr().expect("receiver addr");

    let sd = Arc::new(Mutex::new(StreamingDestination::new()));
    let handles = spawn_bob_tunnel(
        sd.clone(),
        "127.0.0.1".to_string(),
        0,
        receiver_addr.ip().to_string(),
        receiver_addr.port(),
        None,
        true,
    );
    assert_eq!(handles.len(), 1, "the OUT forwarder is running");

    let peer = i2p_core::destination::LocalDestination::generate();
    let options = peer.identity.to_bytes();
    for i in 0..BURST {
        let syn = Packet::new_header(
            0,
            500 + i,
            0,
            0,
            &[],
            PACKET_FLAG_SYNCHRONIZE | i2p_streaming::PACKET_FLAG_FROM_INCLUDED,
            0,
            &options,
        );
        sd.lock()
            .await
            .handle_data_message_payload(&syn.buf, peer.identity.ident_hash());
    }

    let mut peers = std::collections::HashSet::new();
    let collect = async {
        for _ in 0..BURST {
            let (conn, _) = receiver.accept().await.expect("accept");
            peers.insert(conn.peer_addr().expect("peer addr"));
        }
    };
    // Six connections are expected within 700 ms, whereas the old
    // `interval(200 ms)` loop needed at least 1.2 s because it released a
    // single stream per tick.
    tokio::time::timeout(std::time::Duration::from_millis(700), collect)
        .await
        .expect("the burst is forwarded without one 200 ms tick per stream");
    assert_eq!(peers.len(), BURST as usize, "one forward per stream");
    assert!(
        sd.lock().await.pending_incoming.is_empty(),
        "the queue was drained exactly once"
    );
    for handle in handles {
        handle.abort();
    }
}

/// Spawns a loopback BOB bridge with one shared tunnel registry and a test
/// lookup callback that resolves `known.i2p` and fails on every other name.
async fn spawn_bridge() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let tunnels: Arc<RwLock<HashMap<String, BobTunnel>>> =
        Arc::new(RwLock::new(HashMap::new()));
    let lookup: crate::LookupCb = Arc::new(|name: &str| {
        if name == "known.i2p" {
            Some(crate::ResolvedDest::Hash([7u8; 32]))
        } else {
            None
        }
    });
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let tunnels = tunnels.clone();
            let lookup = lookup.clone();
            tokio::spawn(async move {
                let _ = handle_bob_connection(
                    stream,
                    tunnels,
                    BobConfig::default(),
                    Some(lookup),
                    None,
                )
                .await;
            });
        }
    });
    addr
}

/// Sends a single command and reads a single reply line in return.
async fn bob_cmd(
    reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    cmd: &str,
) -> String {
    writer.write_all(cmd.as_bytes()).await.expect("send");
    writer.flush().await.expect("flush");
    let mut line = String::new();
    reader.read_line(&mut line).await.expect("read");
    line
}

/// The dialect observed here opens with the banner `BOB 00.00.10` followed by
/// `OK`, answers with `OK [text]` or `ERROR <text>`, lets `getkeys` and
/// `setkeys` round-trip the full `PrivateKeys` blob, and closes the socket
/// without a reply upon `zap`.
#[tokio::test]
async fn keys_blob_dialect_and_zap() {
    let addr = spawn_bridge().await;
    let sock = TcpStream::connect(addr).await.expect("connect");
    let (r, mut w) = sock.into_split();
    let mut r = BufReader::new(r);

    // The banner consists of a version line followed by an empty `OK`, as the
    // protocol prescribes at the start of every session.
    let mut line = String::new();
    r.read_line(&mut line).await.unwrap();
    assert_eq!(line.trim(), "BOB 00.00.10");
    line.clear();
    r.read_line(&mut line).await.unwrap();
    assert_eq!(line.trim(), "OK");

    let reply = bob_cmd(&mut r, &mut w, "setnick testbob\n").await;
    assert_eq!(reply.trim(), "OK Nickname set to testbob");

    // Keys must be set before a start is accepted, and the guards run in the
    // fixed order of active tunnel, then keys, then ports.
    let reply = bob_cmd(&mut r, &mut w, "start\n").await;
    assert_eq!(reply.trim(), "ERROR Keys must be set.");

    // `newkeys` answers with the public destination in base64.
    let reply = bob_cmd(&mut r, &mut w, "newkeys\n").await;
    let public_b64 = reply.trim().strip_prefix("OK ").expect("OK <dest>").to_string();
    let public = IdentityEx::from_bytes(&i2p_core::i2p_base64::decode(&public_b64).unwrap())
        .expect("public destination");

    // `getkeys` answers with the full serialized `PrivateKeys` blob, which
    // `setkeys` accepts back and turns into the very same destination.
    let reply = bob_cmd(&mut r, &mut w, "getkeys\n").await;
    let blob_b64 = reply.trim().strip_prefix("OK ").expect("OK <blob>").to_string();
    let blob = i2p_core::i2p_base64::decode(&blob_b64).expect("blob b64");
    let parsed = i2p_core::destination::LocalDestination::from_private_keys_blob(&blob)
        .expect("PrivateKeys blob");
    assert_eq!(parsed.ident_hash(), public.ident_hash());

    let reply = bob_cmd(&mut r, &mut w, &format!("setkeys {blob_b64}\n")).await;
    assert_eq!(reply.trim(), format!("OK {public_b64}"));

    let reply = bob_cmd(&mut r, &mut w, "getdest\n").await;
    assert_eq!(reply.trim(), format!("OK {public_b64}"));

    // Corrupt keys earn the reply `ERROR invalid keys`, and an unknown command
    // earns a plain `ERROR`.
    let reply = bob_cmd(&mut r, &mut w, "setkeys !!!not-base64!!!\n").await;
    assert_eq!(reply.trim(), "ERROR invalid keys");
    let reply = bob_cmd(&mut r, &mut w, "nosuchcmd\n").await;
    assert_eq!(reply.trim(), "ERROR unknown command");

    // For `ping`, an unresolvable name yields `ERROR Address Not found`, while
    // a resolvable name without a routed destination in standalone mode yields
    // `ERROR No local destination`.
    let reply = bob_cmd(&mut r, &mut w, "ping unknown.i2p\n").await;
    assert_eq!(reply.trim(), "ERROR Address Not found");
    let reply = bob_cmd(&mut r, &mut w, "ping known.i2p\n").await;
    assert_eq!(reply.trim(), "ERROR No local destination");

    // `zap` closes the socket quietly, without a reply of any kind.
    w.write_all(b"zap\n").await.unwrap();
    w.flush().await.unwrap();
    line.clear();
    let n = tokio::time::timeout(std::time::Duration::from_secs(5), r.read_line(&mut line))
        .await
        .expect("zap timeout")
        .expect("read");
    assert_eq!(n, 0, "zap must close the connection, got {line:?}");
}

/// The table read by the console reports each BOB nickname, tunnel type, public
/// destination address and running state, ordered by nickname so that it holds
/// still between polls.
#[tokio::test]
async fn tunnel_table_snapshots_live_tunnels() {
    let tunnels: Arc<RwLock<HashMap<String, BobTunnel>>> = Arc::default();
    let table = BobTunnelTable {
        tunnels: tunnels.clone(),
    };
    let local = i2p_core::destination::LocalDestination::generate();
    let address = crate::b32_address(local.ident_hash());

    let mut mail = BobTunnel::new("mail".to_string());
    mail.tunnel_type = BobTunnelType::HttpProxy;
    mail.local_dest = Some(local.identity.clone());
    mail.is_running = true;
    mail.created_at = now_ms().saturating_sub(4_000);

    let mut anon = BobTunnel::new("alpha".to_string());
    anon.local_dest = Some(local.identity.clone());

    {
        let mut map = tunnels.write().await;
        map.insert("mail".to_string(), mail);
        map.insert("alpha".to_string(), anon);
    }

    let rows = table.snapshot().await;
    assert_eq!(
        rows.iter().map(|r| r.nick.as_str()).collect::<Vec<_>>(),
        ["alpha", "mail"],
        "the console table must not reshuffle between polls"
    );
    assert_eq!(rows[0].style, "SOCKS");
    assert!(!rows[0].running);
    assert_eq!(rows[1].style, "HTTP_PROXY");
    assert!(rows[1].running);
    assert_eq!(rows[1].address.as_deref(), Some(address.as_str()));
    assert!(rows[1].age_secs >= 3);
}

#[tokio::test]
async fn bob_lookup_and_lookuplocal_resolve_b32_via_backend() {
    struct ResolvingBobBackend {
        cached: IdentityEx,
        pending: IdentityEx,
        pending_calls: std::sync::Mutex<Vec<bool>>,
    }
    impl BobBackend for ResolvingBobBackend {
        fn create_tunnel(
            &self,
            _nick: &str,
            _private_key: Option<&[u8]>,
        ) -> std::result::Result<BobCreatedTunnel, BobCreateError> {
            let local = i2p_core::destination::LocalDestination::generate();
            Ok(BobCreatedTunnel {
                destination: local.identity.clone(),
                private_keys_blob: local.private_keys_blob(),
                streaming: Arc::new(Mutex::new(StreamingDestination::new())),
            })
        }
        fn destroy_tunnel(&self, _hash: &[u8; 32]) {}
        fn resolve_destination(
            &self,
            target: &[u8; 32],
            _requester: Option<&[u8; 32]>,
            network_lookup: bool,
        ) -> crate::DestinationResolve {
            if target == self.cached.ident_hash() {
                crate::DestinationResolve::Found(self.cached.clone())
            } else if target == self.pending.ident_hash() {
                let mut calls = self.pending_calls.lock().unwrap();
                calls.push(network_lookup);
                if !network_lookup && calls.iter().filter(|&&c| c).count() >= 1 && calls.len() >= 2 {
                    crate::DestinationResolve::Found(self.pending.clone())
                } else if network_lookup {
                    crate::DestinationResolve::Pending
                } else {
                    crate::DestinationResolve::NotFound
                }
            } else {
                crate::DestinationResolve::NotFound
            }
        }
    }

    let cached = i2p_core::destination::LocalDestination::generate();
    let pending = i2p_core::destination::LocalDestination::generate();
    let missing = i2p_core::destination::LocalDestination::generate();

    let cached_b32 = crate::b32_address(cached.ident_hash());
    let pending_b32 = crate::b32_address(pending.ident_hash());
    let missing_b32 = crate::b32_address(missing.ident_hash());

    let backend_impl = Arc::new(ResolvingBobBackend {
        cached: cached.identity.clone(),
        pending: pending.identity.clone(),
        pending_calls: std::sync::Mutex::new(Vec::new()),
    });
    let backend: Arc<dyn BobBackend> = backend_impl.clone();

    let cached_hash = *cached.ident_hash();
    let pending_hash = *pending.ident_hash();
    let missing_hash = *missing.ident_hash();
    let lookup: crate::LookupCb = Arc::new({
        let cached_b32 = cached_b32.clone();
        let pending_b32 = pending_b32.clone();
        let missing_b32 = missing_b32.clone();
        move |name: &str| {
            if name == cached_b32 {
                Some(crate::ResolvedDest::Hash(cached_hash))
            } else if name == pending_b32 {
                Some(crate::ResolvedDest::Hash(pending_hash))
            } else if name == missing_b32 {
                Some(crate::ResolvedDest::Hash(missing_hash))
            } else {
                None
            }
        }
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let tunnels: Arc<RwLock<HashMap<String, BobTunnel>>> =
        Arc::new(RwLock::new(HashMap::new()));
    tokio::spawn(async move {
        let Ok((stream, _)) = listener.accept().await else {
            return;
        };
        let _ = handle_bob_connection(
            stream,
            tunnels,
            BobConfig::default(),
            Some(lookup),
            Some(backend),
        )
        .await;
    });

    let sock = TcpStream::connect(addr).await.expect("connect");
    let (r, mut w) = sock.into_split();
    let mut r = BufReader::new(r);
    let mut line = String::new();
    r.read_line(&mut line).await.unwrap();
    line.clear();
    r.read_line(&mut line).await.unwrap();

    // Cached b32 resolves with lookuplocal.
    let expected_cached = i2p_core::i2p_base64::encode(cached.identity.to_bytes());
    let reply = bob_cmd(&mut r, &mut w, &format!("lookuplocal {cached_b32}\n")).await;
    assert_eq!(reply.trim(), format!("OK {expected_cached}"));

    // Uncached b32 fails immediately on lookuplocal without triggering network lookup.
    let started = std::time::Instant::now();
    let reply = bob_cmd(&mut r, &mut w, &format!("lookuplocal {pending_b32}\n")).await;
    assert_eq!(reply.trim(), "ERROR Address Not found");
    assert!(started.elapsed() < std::time::Duration::from_secs(1));
    assert_eq!(*backend_impl.pending_calls.lock().unwrap(), vec![false]);

    // Uncached b32 triggers network lookup once on `lookup` and polls until Found.
    let expected_pending = i2p_core::i2p_base64::encode(pending.identity.to_bytes());
    let reply = bob_cmd(&mut r, &mut w, &format!("lookup {pending_b32}\n")).await;
    assert_eq!(reply.trim(), format!("OK {expected_pending}"));
    assert_eq!(
        *backend_impl.pending_calls.lock().unwrap(),
        vec![false, true, false]
    );

    // Missing b32 returns ERROR immediately.
    let started = std::time::Instant::now();
    let reply = bob_cmd(&mut r, &mut w, &format!("lookup {missing_b32}\n")).await;
    assert_eq!(reply.trim(), "ERROR Address Not found");
    assert!(started.elapsed() < std::time::Duration::from_secs(1));

    let _ = bob_cmd(&mut r, &mut w, "quit\n").await;
}
