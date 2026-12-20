use super::*;
use i2p_streaming::stream::StreamStatus;

/// The DEBUG lines of the SAM bridge must carry neither destination private keys
/// nor credentials, though `DESTINATION=TRANSIENT` alone remains readable.
#[test]
fn sam_command_redaction_hides_secrets() {
    let line =
        redact_sam_command("SESSION CREATE STYLE=STREAM ID=s1 DESTINATION=AAAASecretKeyBBBB");
    assert!(!line.contains("AAAASecretKeyBBBB"), "key leaked: {line}");
    assert!(line.contains("DESTINATION=<redacted>"), "{line}");
    assert!(line.contains("ID=s1"), "non-secret params stay: {line}");
    assert_eq!(
        redact_sam_command("SESSION CREATE STYLE=STREAM DESTINATION=TRANSIENT"),
        "SESSION CREATE STYLE=STREAM DESTINATION=TRANSIENT"
    );
    let hello = redact_sam_command("HELLO VERSION=3.3 USER=me PASSWORD=hunter2 TOKEN=tok3n");
    assert!(!hello.contains("hunter2"), "password leaked: {hello}");
    assert!(!hello.contains("tok3n"), "token leaked: {hello}");
    assert!(hello.contains("USER=me"), "{hello}");
    // Key matching is case-insensitive, while the value itself is still dropped.
    let lower = redact_sam_command("SESSION CREATE destination=AnotherSecret");
    assert!(!lower.contains("AnotherSecret"), "key leaked: {lower}");
}

/// Registration and cleanup are bound to a monotonic session generation. A
/// duplicate `SESSION CREATE` that lost a race cannot replace the winner, and a
/// late cleanup of an old socket cannot remove the new session the same client
/// opened under the same ID.
#[test]
fn session_generation_guards_late_duplicate_cleanup() {
    let mut map: HashMap<String, SamSession> = HashMap::new();
    let first = SamSession::new("dup".to_string(), SamSessionType::Stream);
    let first_gen = first.generation;
    assert!(register_sam_session(&mut map, first));

    let second = SamSession::new("dup".to_string(), SamSessionType::Stream);
    let second_gen = second.generation;
    assert_ne!(first_gen, second_gen);
    assert!(
        !register_sam_session(&mut map, second),
        "the first registration wins"
    );
    assert_eq!(map["dup"].generation, first_gen);

    // A connection that never registered a session can remove no entry at all.
    assert!(!unregister_sam_session(&mut map, "dup", None));
    assert!(map.contains_key("dup"));

    // The owner removes its own generation and nothing newer.
    assert!(unregister_sam_session(&mut map, "dup", Some(first_gen)));
    assert!(!map.contains_key("dup"));

    // A newer session under the same client ID survives late cleanups of both older
    // attempts.
    let newer = SamSession::new("dup".to_string(), SamSessionType::Stream);
    let newer_gen = newer.generation;
    assert!(register_sam_session(&mut map, newer));
    assert!(!unregister_sam_session(&mut map, "dup", Some(first_gen)));
    assert!(!unregister_sam_session(&mut map, "dup", Some(second_gen)));
    assert_eq!(map["dup"].generation, newer_gen);
    assert!(unregister_sam_session(&mut map, "dup", Some(newer_gen)));
    assert!(!map.contains_key("dup"));
}
/// `STREAM FORWARD` must not quietly turn the router into a general-purpose TCP
/// proxy into the internet (11-16); by default only loopback, RFC1918, CGNAT,
/// link-local and ULA targets are accepted.
#[test]
fn stream_forward_targets_are_local_only() {
    use std::net::IpAddr;
    for ok in [
        "127.0.0.1",
        "10.1.2.3",
        "172.16.9.9",
        "192.168.1.10",
        "169.254.7.7",
        "100.64.0.1",
        "0.0.0.0",
        "::1",
        "fc00::1",
        "fd12:3456::1",
        "fe80::1",
        "::ffff:192.168.0.5",
    ] {
        let ip: IpAddr = ok.parse().unwrap();
        assert!(forward_target_allowed(ip), "{ok} should be reachable");
    }
    for bad in [
        "8.8.8.8",
        "1.1.1.1",
        "203.0.113.9",
        "64.233.160.1",
        "2001:db8::1",
        "2606:4700::1111",
        "::ffff:8.8.8.8",
    ] {
        let ip: IpAddr = bad.parse().unwrap();
        assert!(!forward_target_allowed(ip), "{bad} must be refused");
    }
}

/// This test covers STYLE parsing, including the DATAGRAM1, DATAGRAM2 and
/// DATAGRAM3 suffixes.
#[test]
fn session_style_versions() {
    assert_eq!(
        SamSessionType::parse_style("STREAM"),
        Some((SamSessionType::Stream, DatagramVersion::V1))
    );
    assert_eq!(
        SamSessionType::parse_style("DATAGRAM"),
        Some((SamSessionType::Datagram, DatagramVersion::V1))
    );
    assert_eq!(
        SamSessionType::parse_style("DATAGRAM2"),
        Some((SamSessionType::Datagram, DatagramVersion::V2))
    );
    assert_eq!(
        SamSessionType::parse_style("DATAGRAM3"),
        Some((SamSessionType::Datagram, DatagramVersion::V3))
    );
    // The style is matched without regard to case, and an unknown suffix is rejected
    // with INVALID_STYLE.
    assert_eq!(SamSessionType::from_str("datagram3"), Some(SamSessionType::Datagram));
    assert_eq!(SamSessionType::parse_style("DATAGRAM9"), None);
    assert_eq!(SamSessionType::parse_style("TUNNEL"), None);
}

/// This test covers datagram destination addressing: a full base64 destination or
/// a bare 32-byte hash, while garbage is rejected.
#[test]
fn destination_hash_forms() {
    let identity = IdentityEx::new_ed25519_x25519(&[1u8; 32], &[2u8; 32]);
    let full = i2p_core::i2p_base64::encode(identity.to_bytes());
    assert_eq!(parse_destination_hash(&full), Some(*identity.ident_hash()));
    let hash = i2p_core::i2p_base64::encode([9u8; 32]);
    assert_eq!(parse_destination_hash(&hash), Some([9u8; 32]));
    assert_eq!(parse_destination_hash("not-base64!"), None);
    assert_eq!(parse_destination_hash(&i2p_core::i2p_base64::encode([1u8; 7])), None);
}

/// This test covers parsing of the DATAGRAM SEND and RAW SEND options, where the
/// ports default to 0 and a missing DESTINATION is an error.
#[test]
fn send_param_parsing() {
    let (dest, size, fp, tp) =
        parse_send_params("DATAGRAM SEND DESTINATION=abc SIZE=12 FROM_PORT=7 TO_PORT=9")
            .expect("params");
    assert_eq!((dest.as_str(), size, fp, tp), ("abc", 12, 7, 9));
    let (_, _, fp, tp) = parse_send_params("DATAGRAM SEND DESTINATION=abc SIZE=3").unwrap();
    assert_eq!((fp, tp), (0, 0));
    assert!(parse_send_params("DATAGRAM SEND SIZE=3").is_err());
}

// --- Live loopback bridge tests -------------------------------------------------

/// Spawns a loopback SAM bridge in which every accepted socket is handled by
/// [`handle_sam_connection`] against one shared session registry.
async fn spawn_bridge(
    backend: Option<Arc<dyn SamBackend>>,
) -> (std::net::SocketAddr, Arc<RwLock<HashMap<String, SamSession>>>) {
    spawn_bridge_cfg(backend, SamConfig::default()).await
}

/// [`spawn_bridge`] with an explicit configuration, such as a temporary
/// `sam.keys` path for the persistence tests.
async fn spawn_bridge_cfg(
    backend: Option<Arc<dyn SamBackend>>,
    config: SamConfig,
) -> (std::net::SocketAddr, Arc<RwLock<HashMap<String, SamSession>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let sessions: Arc<RwLock<HashMap<String, SamSession>>> =
        Arc::new(RwLock::new(HashMap::new()));
    let reg = sessions.clone();
    let key_store = Arc::new(SamKeyStore::new(config.destination_keys_file.clone()));
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let reg = reg.clone();
            let backend = backend.clone();
            let key_store = key_store.clone();
            let config = config.clone();
            tokio::spawn(async move {
                let _ = handle_sam_connection(stream, reg, config, None, backend, key_store)
                    .await;
            });
        }
    });
    (addr, sessions)
}

/// Connects a SAM client and splits it into a line reader and a matching writer.
async fn sam_client(
    addr: std::net::SocketAddr,
) -> (
    BufReader<tokio::net::tcp::OwnedReadHalf>,
    tokio::net::tcp::OwnedWriteHalf,
) {
    let stream = TcpStream::connect(addr).await.expect("connect");
    let (r, w) = stream.into_split();
    (BufReader::new(r), w)
}

/// Sends one command line and reads back one reply line.
async fn sam_cmd(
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

/// This helper builds an incoming SYN carrying the sender's full identity in, which
/// has been mandatory.
fn incoming_syn(
    peer: &i2p_core::destination::LocalDestination,
    recv_id: u32,
) -> i2p_streaming::Packet {
    let options = peer.identity.to_bytes();
    i2p_streaming::Packet::new_header(
        0,
        recv_id,
        0,
        0,
        &[],
        i2p_streaming::PACKET_FLAG_SYNCHRONIZE | i2p_streaming::PACKET_FLAG_FROM_INCLUDED,
        0,
        &options,
    )
}

/// The standard SAM v3 flow: the session is created on one socket and
/// `STREAM CONNECT ID=` arrives on another; unknown IDs yield INVALID_ID and
/// self-connects are refused.
#[tokio::test]
async fn stream_connect_on_separate_socket_uses_registry() {
    let (addr, sessions) = spawn_bridge(None).await;

    // The first socket creates the session.
    let (mut r1, mut w1) = sam_client(addr).await;
    let hello = sam_cmd(&mut r1, &mut w1, "HELLO VERSION MIN=3.0 MAX=3.3\n").await;
    assert!(hello.starts_with("HELLO REPLY RESULT=OK"), "{hello}");
    let created = sam_cmd(
        &mut r1,
        &mut w1,
        "SESSION CREATE STYLE=STREAM ID=regtest DESTINATION=TRANSIENT\n",
    )
    .await;
    assert!(created.starts_with("SESSION STATUS RESULT=OK"), "{created}");

    // The second socket connects through that session by its ID.
    let (mut r2, mut w2) = sam_client(addr).await;
    let hello = sam_cmd(&mut r2, &mut w2, "HELLO VERSION MIN=3.0 MAX=3.3\n").await;
    assert!(hello.starts_with("HELLO REPLY RESULT=OK"), "{hello}");
    // The peer that will answer the SYN: connecting to its full destination binds
    // the stream to its hash, which is what the packet dispatch checks.
    let peer = i2p_core::destination::LocalDestination::generate();
    let target = i2p_core::i2p_base64::encode(peer.identity.to_bytes());
    w2.write_all(format!("STREAM CONNECT ID=regtest DESTINATION={target}\n").as_bytes())
        .await
        .expect("send connect");
    w2.flush().await.expect("flush");

    // `STREAM CONNECT` starts the handshake before the SAM client sends a single
    // payload byte, so that a server-first peer has a stream to accept. The empty
    // SYN leaves when the coalescing window closes, driven by the endpoint's tick.
    use i2p_streaming::stream::StreamStatus;
    let sd = {
        let reg = sessions.read().await;
        reg.get("regtest")
            .expect("session")
            .streaming_dest
            .clone()
            .expect("streaming dest")
    };
    let stream = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            {
                let ep = sd.lock().await;
                if let Some(s) = ep.streams.values().next().cloned() {
                    break s;
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the connect creates the stream");
    let mut send_id = 0u32;
    let mut recv_id = 0u32;
    let mut connecting = false;
    for _ in 0..200 {
        {
            let mut ep = sd.lock().await;
            ep.tick();
        }
        {
            let st = stream.lock().expect("stream");
            send_id = st.send_stream_id;
            recv_id = st.recv_stream_id;
            connecting = st.status == StreamStatus::Connecting;
            if connecting {
                assert_eq!(st.send_buffer.size(), 0, "the SAM client sent nothing");
                assert_eq!(st.num_sent_packets, 1, "exactly one SYN left");
            }
        }
        if connecting {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert!(connecting, "the SYN must leave before the SAM client speaks");

    // Decision 5: the SAM status line reports the *established* stream, so it
    // arrives only once the peer's SYN-ACK does. The peer answers our
    // `send_stream_id` and uses our `recv_stream_id` as its own send id, which is how
    // the destination routes the packet back to the stream.
    let synack = i2p_streaming::Packet::new_header(
        recv_id,
        send_id,
        0,
        0,
        &[],
        i2p_streaming::PACKET_FLAG_SYNCHRONIZE | i2p_streaming::PACKET_FLAG_FROM_INCLUDED,
        0,
        &peer.identity.to_bytes(),
    );
    sd.lock().await.handle_data_message_payload(
        &synack.buf[..synack.len],
        peer.identity.ident_hash(),
    );
    let status = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let mut line = String::new();
        r2.read_line(&mut line).await.expect("status line");
        line
    })
    .await
    .expect("connect status timeout");
    assert_eq!(status.trim(), "STREAM STATUS RESULT=OK");

    // An unknown session ID yields INVALID_ID.
    let (mut r3, mut w3) = sam_client(addr).await;
    let _ = sam_cmd(&mut r3, &mut w3, "HELLO VERSION MIN=3.0 MAX=3.3\n").await;
    let reply = sam_cmd(
        &mut r3,
        &mut w3,
        &format!("STREAM CONNECT ID=missing DESTINATION={target}\n"),
    )
    .await;
    assert_eq!(reply.trim(), "STREAM STATUS RESULT=INVALID_ID");

    // A connection to the session's own destination is refused.
    let own = {
        let reg = sessions.read().await;
        let dest = reg
            .get("regtest")
            .expect("session")
            .local_dest
            .clone()
            .expect("local dest");
        i2p_core::i2p_base64::encode(dest.to_bytes())
    };
    let reply = sam_cmd(
        &mut r3,
        &mut w3,
        &format!("STREAM CONNECT ID=regtest DESTINATION={own}\n"),
    )
    .await;
    assert!(
        reply.starts_with("STREAM STATUS RESULT=CANT_REACH_PEER"),
        "{reply}"
    );
}

/// `STREAM CONNECT` puts the SYN on the wire in the pass that creates the stream,
/// whereas the former `open()` held it for the 20 ms coalescing window, pure lost
/// time for a SAM client that stays silent until the status line. The status line
/// then follows the stream-status wake instead of a 5 ms poll of `tick()` under the
/// destination lock, for both the SYN-ACK and a RESET.
#[tokio::test]
async fn stream_connect_sends_the_syn_at_once_and_wakes_on_the_synack() {
    let (addr, sessions) = spawn_bridge(None).await;

    let (mut r1, mut w1) = sam_client(addr).await;
    let _ = sam_cmd(&mut r1, &mut w1, "HELLO VERSION MIN=3.0 MAX=3.3\n").await;
    let created = sam_cmd(
        &mut r1,
        &mut w1,
        "SESSION CREATE STYLE=STREAM ID=fastsyn DESTINATION=TRANSIENT\n",
    )
    .await;
    assert!(created.starts_with("SESSION STATUS RESULT=OK"), "{created}");

    let peer = i2p_core::destination::LocalDestination::generate();
    let target = i2p_core::i2p_base64::encode(peer.identity.to_bytes());
    let (mut r2, mut w2) = sam_client(addr).await;
    let _ = sam_cmd(&mut r2, &mut w2, "HELLO VERSION MIN=3.0 MAX=3.3\n").await;
    let started = std::time::Instant::now();
    w2.write_all(format!("STREAM CONNECT ID=fastsyn DESTINATION={target}\n").as_bytes())
        .await
        .expect("send connect");
    w2.flush().await.expect("flush");

    let sd = {
        let reg = sessions.read().await;
        reg.get("fastsyn")
            .expect("session")
            .streaming_dest
            .clone()
            .expect("streaming dest")
    };
    // There is deliberately no `tick()` here: the SYN must leave without one.
    let stream = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            {
                let ep = sd.lock().await;
                if let Some(s) = ep.streams.values().next().cloned() {
                    break s;
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the connect creates the stream");
    let (recv_id, connecting) = {
        let st = stream.lock().expect("stream");
        assert_eq!(st.num_sent_packets, 1, "exactly one SYN left");
        (st.recv_stream_id, st.status == StreamStatus::Connecting)
    };
    assert!(
        connecting,
        "the SYN leaves inside STREAM CONNECT, before any tick (took {:?})",
        started.elapsed()
    );

    // The SYN-ACK wakes the parked handler through the status notification.
    let synack = i2p_streaming::Packet::new_header(
        recv_id,
        0x1234_5678,
        0,
        0,
        &[],
        i2p_streaming::PACKET_FLAG_SYNCHRONIZE | i2p_streaming::PACKET_FLAG_FROM_INCLUDED,
        0,
        &peer.identity.to_bytes(),
    );
    sd.lock().await.handle_data_message_payload(
        &synack.buf[..synack.len],
        peer.identity.ident_hash(),
    );
    let status = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let mut line = String::new();
        r2.read_line(&mut line).await.expect("status line");
        line
    })
    .await
    .expect("connect status timeout");
    assert_eq!(status.trim(), "STREAM STATUS RESULT=OK");

    // A RESET on the next connection must wake it in the same way.
    let (mut r3, mut w3) = sam_client(addr).await;
    let _ = sam_cmd(&mut r3, &mut w3, "HELLO VERSION MIN=3.0 MAX=3.3\n").await;
    w3.write_all(format!("STREAM CONNECT ID=fastsyn DESTINATION={target}\n").as_bytes())
        .await
        .expect("send second connect");
    w3.flush().await.expect("flush");
    let second = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            {
                let ep = sd.lock().await;
                if ep.streams.len() == 2 {
                    if let Some(s) = ep.streams.values().find(|s| {
                        s.lock()
                            .map(|st| st.status == StreamStatus::Connecting)
                            .unwrap_or(false)
                    }) {
                        break s.clone();
                    }
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the second connect creates its stream");
    let (send_id, recv_id) = {
        let st = second.lock().expect("stream");
        (st.send_stream_id, st.recv_stream_id)
    };
    let reset = i2p_streaming::Packet::new_header(
        recv_id,
        send_id,
        0,
        0,
        &[],
        i2p_streaming::PACKET_FLAG_RESET | i2p_streaming::PACKET_FLAG_FROM_INCLUDED,
        0,
        &peer.identity.to_bytes(),
    );
    sd.lock()
        .await
        .handle_data_message_payload(&reset.buf[..reset.len], peer.identity.ident_hash());
    let status = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let mut line = String::new();
        r3.read_line(&mut line).await.expect("status line");
        line
    })
    .await
    .expect("reset status timeout");
    assert!(
        status.starts_with("STREAM STATUS RESULT=CANT_REACH_PEER"),
        "{status}"
    );
}

/// `STREAM ACCEPT` answers `RESULT=OK` before a peer arrives, keeps the bytes the
/// client sent while waiting, appends the SAM 3.2 ports to the destination line,
/// and closes the socket when the stream ends, so the client sees EOF instead of a
/// command mode.
#[tokio::test]
async fn stream_accept_answers_immediately_and_closes_with_the_stream() {
    let (addr, sessions) = spawn_bridge(None).await;

    let (mut r1, mut w1) = sam_client(addr).await;
    let _ = sam_cmd(&mut r1, &mut w1, "HELLO VERSION MIN=3.0 MAX=3.3\n").await;
    let created = sam_cmd(
        &mut r1,
        &mut w1,
        "SESSION CREATE STYLE=STREAM ID=acc2 DESTINATION=TRANSIENT\n",
    )
    .await;
    assert!(created.starts_with("SESSION STATUS RESULT=OK"), "{created}");

    let (mut r2, mut w2) = sam_client(addr).await;
    let hello = sam_cmd(&mut r2, &mut w2, "HELLO VERSION MIN=3.0 MAX=3.3\n").await;
    assert_eq!(hello.trim(), "HELLO REPLY RESULT=OK VERSION=3.3");
    w2.write_all(b"STREAM ACCEPT ID=acc2\n").await.expect("accept");
    w2.flush().await.expect("flush");

    // The status line arrives with no peer in sight.
    let status = tokio::time::timeout(std::time::Duration::from_secs(2), async {
        let mut line = String::new();
        r2.read_line(&mut line).await.expect("status");
        line
    })
    .await
    .expect("the acceptor must answer before a peer connects");
    assert_eq!(status.trim(), "STREAM STATUS RESULT=OK");

    // Bytes the client sends while waiting belong to the stream that is about to
    // exist.
    w2.write_all(b"early-bytes").await.expect("early bytes");
    w2.flush().await.expect("flush");
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    let sd = {
        let reg = sessions.read().await;
        reg.get("acc2")
            .expect("session")
            .streaming_dest
            .clone()
            .expect("streaming dest")
    };
    let sender = i2p_core::destination::LocalDestination::generate();
    let syn = incoming_syn(&sender, 321);
    sd.lock().await.handle_data_message_payload(
        &syn.buf[..syn.len],
        sender.identity.ident_hash(),
    );

    let peer = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let mut line = String::new();
        r2.read_line(&mut line).await.expect("peer line");
        line
    })
    .await
    .expect("peer timeout");
    let (peer_dest, ports) = peer.trim().split_once(' ').expect("3.2 peer line");
    assert_eq!(
        i2p_core::i2p_base64::decode(peer_dest).expect("b64 peer"),
        sender.identity.to_bytes()
    );
    assert_eq!(ports, "FROM_PORT=0 TO_PORT=0");

    // The early bytes reached the stream: an incoming stream answers the SYN with a
    // SYN-ACK that carries them, so they show up as the payload of a sent packet, or
    // still wait in the send buffer.
    let stream = {
        let ep = sd.lock().await;
        ep.streams
            .values()
            .next()
            .cloned()
            .expect("the accepted stream")
    };
    let mut carried = false;
    for _ in 0..100 {
        {
            let st = stream.lock().expect("stream");
            carried = st
                .sent_packets
                .values()
                .any(|packet| packet.payload() == b"early-bytes")
                || st.send_buffered_bytes() >= b"early-bytes".len();
        }
        if carried {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(carried, "the waiting client's bytes are kept");

    // The peer finishes, so the pump sees EOF and closes the SAM socket.
    let fin = i2p_streaming::Packet::new_header(
        0,
        321,
        1,
        0,
        &[],
        i2p_streaming::PACKET_FLAG_CLOSE,
        0,
        &[],
    );
    sd.lock()
        .await
        .handle_data_message_payload(&fin.buf[..fin.len], sender.identity.ident_hash());
    let mut buf = [0u8; 16];
    let n = tokio::time::timeout(std::time::Duration::from_secs(5), r2.read(&mut buf))
        .await
        .expect("the socket closes with the stream (BRG-02)")
        .expect("read");
    assert_eq!(n, 0, "EOF, not a command-mode reply");
}

/// A standard client opens a fresh socket, sends `HELLO` and then
/// `STREAM FORWARD ID=` naming a session created elsewhere, a command dispatched in
/// every post-HELLO state.
#[tokio::test]
async fn stream_forward_on_a_fresh_socket_after_hello() {
    let (addr, _sessions) = spawn_bridge(None).await;

    let (mut r1, mut w1) = sam_client(addr).await;
    let _ = sam_cmd(&mut r1, &mut w1, "HELLO VERSION MIN=3.0 MAX=3.3\n").await;
    let created = sam_cmd(
        &mut r1,
        &mut w1,
        "SESSION CREATE STYLE=STREAM ID=fw2 DESTINATION=TRANSIENT\n",
    )
    .await;
    assert!(created.starts_with("SESSION STATUS RESULT=OK"), "{created}");

    let (mut r2, mut w2) = sam_client(addr).await;
    let hello = sam_cmd(&mut r2, &mut w2, "HELLO VERSION MIN=3.1 MAX=3.3\n").await;
    assert_eq!(hello.trim(), "HELLO REPLY RESULT=OK VERSION=3.3");
    let reply = sam_cmd(&mut r2, &mut w2, "STREAM FORWARD ID=fw2 PORT=9\n").await;
    assert_eq!(reply.trim(), "STREAM STATUS RESULT=OK");
}

/// A second `SESSION CREATE` with the same private key must be refused with
/// `DUPLICATED_DEST` and leave the first session's destination completely alone,
/// the backend never seeing a replacement.
#[tokio::test]
async fn a_duplicate_destination_session_create_is_refused() {
    #[derive(Default)]
    struct RegistryBackend {
        hosted: StdMutex<std::collections::HashSet<[u8; 32]>>,
    }
    impl SamBackend for RegistryBackend {
        fn create_session(
            &self,
            _name: &str,
            requested: Option<&[u8]>,
            _kind: SamSessionType,
            _datagram_inbound: Option<tokio::sync::mpsc::Sender<SamDatagram>>,
            _publish_leaseset: bool,
        ) -> Result<SamCreatedSession, SamCreateError> {
            let local = match requested {
                Some(blob) => i2p_core::destination::LocalDestination::from_private_keys_blob(
                    blob,
                )
                .map_err(|_| SamCreateError::Refused)?,
                None => i2p_core::destination::LocalDestination::generate(),
            };
            let hash = *local.ident_hash();
            if !self.hosted.lock().unwrap().insert(hash) {
                // A real registry refuses the duplicate without touching the live entry.
                return Err(SamCreateError::DuplicateDest);
            }
            Ok(SamCreatedSession {
                destination: local.identity.clone(),
                streaming: Arc::new(Mutex::new(StreamingDestination::new())),
                private_keys: local.private_keys_blob(),
            })
        }
        fn destroy_session(&self, hash: &[u8; 32]) {
            self.hosted.lock().unwrap().remove(hash);
        }
        fn send_datagram(
            &self,
            _from_hash: &[u8; 32],
            _to_hash: &[u8; 32],
            _version: DatagramVersion,
            _from_port: u16,
            _to_port: u16,
            _payload: &[u8],
            _raw: bool,
        ) -> Result<()> {
            Ok(())
        }
    }

    let backend = Arc::new(RegistryBackend::default());
    let (addr, sessions) = spawn_bridge(Some(backend.clone() as Arc<dyn SamBackend>)).await;

    let (mut r1, mut w1) = sam_client(addr).await;
    let _ = sam_cmd(&mut r1, &mut w1, "HELLO VERSION MIN=3.0 MAX=3.3\n").await;
    let first = sam_cmd(
        &mut r1,
        &mut w1,
        "SESSION CREATE STYLE=STREAM ID=keep DESTINATION=TRANSIENT\n",
    )
    .await;
    assert!(first.starts_with("SESSION STATUS RESULT=OK"), "{first}");
    let keys = first
        .split("DESTINATION=")
        .nth(1)
        .expect("the reply carries the private keys")
        .trim()
        .to_string();
    let first_gen = {
        let reg = sessions.read().await;
        reg.get("keep").expect("first session").generation
    };

    let (mut r2, mut w2) = sam_client(addr).await;
    let _ = sam_cmd(&mut r2, &mut w2, "HELLO VERSION MIN=3.0 MAX=3.3\n").await;
    let dup = sam_cmd(
        &mut r2,
        &mut w2,
        &format!("SESSION CREATE STYLE=STREAM ID=other DESTINATION={keys}\n"),
    )
    .await;
    assert_eq!(dup.trim(), "SESSION STATUS RESULT=DUPLICATED_DEST");

    let reg = sessions.read().await;
    assert_eq!(
        reg.get("keep").expect("first session alive").generation,
        first_gen,
        "the first session must survive the duplicate"
    );
    assert_eq!(reg.len(), 1, "the refused attempt registered nothing");
    drop(reg);
    assert_eq!(
        backend.hosted.lock().unwrap().len(),
        1,
        "the live destination was not replaced"
    );
}

/// `MIN=` and `MAX=` are honoured as `(major, minor)` pairs, and the reply always
/// carries the decimal part, never `VERSION=3`.
#[tokio::test]
async fn hello_negotiates_the_requested_version_range() {
    let (addr, _sessions) = spawn_bridge(None).await;
    for (command, expected) in [
        ("HELLO VERSION MIN=3.1 MAX=3.3\n", Some("3.3")),
        ("HELLO VERSION MIN=3.0 MAX=3.0\n", Some("3.0")),
        ("HELLO VERSION MIN=3.2 MAX=3.2\n", Some("3.2")),
        ("HELLO VERSION\n", Some("3.3")),
        ("HELLO VERSION MAX=3.1\n", Some("3.1")),
        ("HELLO VERSION MIN=3.4\n", None),
        ("HELLO VERSION MIN=3.3 MAX=3.1\n", None),
        ("HELLO VERSION MIN=three\n", None),
    ] {
        let (mut r, mut w) = sam_client(addr).await;
        let reply = sam_cmd(&mut r, &mut w, command).await;
        match expected {
            Some(version) => assert_eq!(
                reply.trim(),
                format!("HELLO REPLY RESULT=OK VERSION={version}"),
                "{command}"
            ),
            None => assert_eq!(
                reply.trim(),
                "HELLO REPLY RESULT=NOVERSION",
                "{command}"
            ),
        }
    }
}

/// Authentication accepts the SAM 3.2 `USER=` and `PASSWORD=` pair as well as
/// `TOKEN=`, keeps `=` inside values, and never accepts an empty credential.
#[tokio::test]
async fn hello_accepts_user_password_and_token_only_when_configured() {
    let config = SamConfig {
        require_auth: true,
        auth_token: "s3=a".to_string(),
        ..SamConfig::default()
    };
    let (addr, _sessions) = spawn_bridge_cfg(None, config).await;

    for (command, ok) in [
        ("HELLO VERSION MIN=3.0 MAX=3.3 TOKEN=\n", false),
        ("HELLO VERSION MIN=3.0 MAX=3.3 TOKEN=wrong\n", false),
        ("HELLO VERSION MIN=3.0 MAX=3.3 TOKEN=s3=a\n", true),
        ("HELLO VERSION MIN=3.2 MAX=3.3 USER=\"me\" PASSWORD=\"s3=a\"\n", true),
        ("HELLO VERSION MIN=3.2 MAX=3.3 USER=me PASSWORD=s3=a\n", true),
        ("HELLO VERSION MIN=3.2 MAX=3.3 PASSWORD=\"s3=a\"\n", false),
    ] {
        let (mut r, mut w) = sam_client(addr).await;
        let reply = sam_cmd(&mut r, &mut w, command).await;
        if ok {
            assert!(
                reply.starts_with("HELLO REPLY RESULT=OK"),
                "{command} should authenticate: {reply}"
            );
        } else {
            assert!(
                reply.contains("I2P_ERROR"),
                "{command} must be rejected: {reply}"
            );
        }
    }

    // With `require_auth` but no configured token, nobody is authenticated.
    let config = SamConfig {
        require_auth: true,
        auth_token: String::new(),
        ..SamConfig::default()
    };
    let (addr, _sessions) = spawn_bridge_cfg(None, config).await;
    let (mut r, mut w) = sam_client(addr).await;
    let reply = sam_cmd(&mut r, &mut w, "HELLO VERSION MIN=3.0 MAX=3.3 TOKEN=\n").await;
    assert!(reply.contains("I2P_ERROR"), "{reply}");
}

/// A name containing `=`, whitespace or a line break would corrupt another
/// `sam.keys` entry when the file is read back, so it is refused.
#[test]
fn keystore_names_cannot_corrupt_other_entries() {
    assert!(SamKeyStore::valid_name("alice"));
    assert!(SamKeyStore::valid_name("alice-1_i2p"));
    for bad in ["a=b", "a b", "a\nb", "a\rb", "", "a\tb"] {
        assert!(!SamKeyStore::valid_name(bad), "{bad:?} must be refused");
    }

    let dir = std::env::temp_dir().join(format!("sam-keys-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let path = dir.join("sam.keys");
    let store = SamKeyStore::new(path.clone());
    store.put("ok", b"blob1");
    store.put("a=b", b"blob2");
    store.put("ok2", b"blob3");

    let text = std::fs::read_to_string(&path).expect("keystore");
    assert!(text.contains("ok="), "{text}");
    assert!(text.contains("ok2="), "{text}");
    assert!(!text.contains("a=b="), "the invalid name was not written");
    assert_eq!(store.get("ok"), Some(b"blob1".to_vec()));
    assert_eq!(store.get("ok2"), Some(b"blob3".to_vec()));
    assert_eq!(store.get("a"), None);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Only the wait for `HELLO` is bounded. A silent control socket used to be dropped
/// after `session_timeout_secs`, an hour by default, losing the client's session
/// and destination.
#[tokio::test]
async fn only_the_hello_wait_is_bounded() {
    let config = SamConfig {
        session_timeout_secs: 1,
        ..SamConfig::default()
    };
    let (addr, _sessions) = spawn_bridge_cfg(None, config).await;

    // A socket that never sends HELLO is closed after the shortened handshake
    // deadline.
    let (mut r, w) = sam_client(addr).await;
    let mut buf = [0u8; 16];
    let n = tokio::time::timeout(std::time::Duration::from_secs(5), r.read(&mut buf))
        .await
        .expect("the HELLO deadline must close the socket")
        .expect("read");
    assert_eq!(n, 0, "EOF, not data");
    drop(w);

    // A live control socket outlives that same interval of silence.
    let (mut r, mut w) = sam_client(addr).await;
    let _ = sam_cmd(&mut r, &mut w, "HELLO VERSION MIN=3.0 MAX=3.3\n").await;
    let created = sam_cmd(
        &mut r,
        &mut w,
        "SESSION CREATE STYLE=STREAM ID=idle DESTINATION=TRANSIENT\n",
    )
    .await;
    assert!(created.starts_with("SESSION STATUS RESULT=OK"), "{created}");
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
    let status = sam_cmd(&mut r, &mut w, "SESSION STATUS\n").await;
    assert!(
        status.starts_with("SESSION STATUS RESULT=OK"),
        "the control socket must survive silence: {status}"
    );
}

/// A peer that resets the handshake is reported as `CANT_REACH_PEER` instead of a
/// success followed by EOF.
#[tokio::test]
async fn stream_connect_reports_a_refused_peer() {
    let (addr, sessions) = spawn_bridge(None).await;

    let (mut r1, mut w1) = sam_client(addr).await;
    let _ = sam_cmd(&mut r1, &mut w1, "HELLO VERSION MIN=3.0 MAX=3.3\n").await;
    let created = sam_cmd(
        &mut r1,
        &mut w1,
        "SESSION CREATE STYLE=STREAM ID=refused DESTINATION=TRANSIENT\n",
    )
    .await;
    assert!(created.starts_with("SESSION STATUS RESULT=OK"), "{created}");

    let peer = i2p_core::destination::LocalDestination::generate();
    let target = i2p_core::i2p_base64::encode(peer.identity.to_bytes());
    let (mut r2, mut w2) = sam_client(addr).await;
    let _ = sam_cmd(&mut r2, &mut w2, "HELLO VERSION MIN=3.0 MAX=3.3\n").await;
    w2.write_all(format!("STREAM CONNECT ID=refused DESTINATION={target}\n").as_bytes())
        .await
        .expect("send connect");
    w2.flush().await.expect("flush");

    let sd = {
        let reg = sessions.read().await;
        reg.get("refused")
            .expect("session")
            .streaming_dest
            .clone()
            .expect("streaming dest")
    };
    let stream = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            {
                let ep = sd.lock().await;
                if let Some(s) = ep.streams.values().next().cloned() {
                    break s;
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the connect creates the stream");
    let (send_id, recv_id) = {
        let st = stream.lock().expect("stream");
        (st.send_stream_id, st.recv_stream_id)
    };
    let reset = i2p_streaming::Packet::new_header(
        recv_id,
        send_id,
        0,
        0,
        &[],
        i2p_streaming::PACKET_FLAG_RESET | i2p_streaming::PACKET_FLAG_FROM_INCLUDED,
        0,
        &peer.identity.to_bytes(),
    );
    sd.lock()
        .await
        .handle_data_message_payload(&reset.buf[..reset.len], peer.identity.ident_hash());

    let status = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let mut line = String::new();
        r2.read_line(&mut line).await.expect("status line");
        line
    })
    .await
    .expect("connect status timeout");
    assert!(
        status.starts_with("STREAM STATUS RESULT=CANT_REACH_PEER"),
        "{status}"
    );
}

/// A second `SESSION CREATE` with an ID that is already registered is refused
/// before any destination is created, and the first session survives, for the
/// duplicate must not replace its generation.
#[tokio::test]
async fn duplicate_session_id_is_refused_without_replacing_the_first() {
    let (addr, sessions) = spawn_bridge(None).await;

    let (mut r1, mut w1) = sam_client(addr).await;
    let _ = sam_cmd(&mut r1, &mut w1, "HELLO VERSION MIN=3.0 MAX=3.3\n").await;
    let created = sam_cmd(
        &mut r1,
        &mut w1,
        "SESSION CREATE STYLE=STREAM ID=dup DESTINATION=TRANSIENT\n",
    )
    .await;
    assert!(created.starts_with("SESSION STATUS RESULT=OK"), "{created}");
    let first_gen = {
        let reg = sessions.read().await;
        reg.get("dup").expect("first session").generation
    };

    let (mut r2, mut w2) = sam_client(addr).await;
    let _ = sam_cmd(&mut r2, &mut w2, "HELLO VERSION MIN=3.0 MAX=3.3\n").await;
    let dup = sam_cmd(
        &mut r2,
        &mut w2,
        "SESSION CREATE STYLE=STREAM ID=dup DESTINATION=TRANSIENT\n",
    )
    .await;
    assert_eq!(dup.trim(), "SESSION STATUS RESULT=DUPLICATED_ID");

    let reg = sessions.read().await;
    assert_eq!(
        reg.get("dup").expect("first session survives").generation,
        first_gen
    );
    assert_eq!(reg.len(), 1, "the duplicate registered nothing");
}

/// The `SESSION CREATE` reply is written after the creation lock is released and
/// under a deadline. A client that asked for a session and then stopped reading
/// used to keep the write, and the process-wide lock it was issued under, blocked
/// until the connection died.
#[tokio::test]
async fn a_reply_write_gives_up_instead_of_hanging_on_a_client() {
    /// A socket whose client never drains it, so every write stays pending.
    struct Stalled;

    impl tokio::io::AsyncWrite for Stalled {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Pending
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Pending
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    let mut stalled = Stalled;
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        write_reply_with_deadline(
            &mut stalled,
            b"SESSION STATUS RESULT=OK DESTINATION=...\n",
            std::time::Duration::from_millis(50),
        ),
    )
    .await
    .expect("the reply write must give up, not hang");
    assert!(result.is_err(), "a write that never completes is an error");
}

/// STREAM ACCEPT on a separate socket resolves the session by `ID=` and
/// completes the v3 flow: the status line, then the peer address line.
#[tokio::test]
async fn stream_accept_on_separate_socket_uses_registry() {
    let (addr, sessions) = spawn_bridge(None).await;

    // The first socket creates the session.
    let (mut r1, mut w1) = sam_client(addr).await;
    let _ = sam_cmd(&mut r1, &mut w1, "HELLO VERSION MIN=3.0 MAX=3.3\n").await;
    let created = sam_cmd(
        &mut r1,
        &mut w1,
        "SESSION CREATE STYLE=STREAM ID=acc DESTINATION=TRANSIENT\n",
    )
    .await;
    assert!(created.starts_with("SESSION STATUS RESULT=OK"), "{created}");

    // The second socket accepts through that session by its ID.
    let (mut r2, mut w2) = sam_client(addr).await;
    let _ = sam_cmd(&mut r2, &mut w2, "HELLO VERSION MIN=3.0 MAX=3.3\n").await;
    w2.write_all(b"STREAM ACCEPT ID=acc\n").await.unwrap();
    w2.flush().await.unwrap();

    // One incoming SYN is fed into the session's streaming destination.
    let sd = {
        let reg = sessions.read().await;
        reg.get("acc")
            .expect("session")
            .streaming_dest
            .clone()
            .expect("streaming dest")
    };
    let sender = i2p_core::destination::LocalDestination::generate();
    let syn = incoming_syn(&sender, 123);
    sd.lock()
        .await
        .handle_data_message_payload(&syn.buf[..syn.len], sender.identity.ident_hash());

    let status = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let mut line = String::new();
        r2.read_line(&mut line).await.expect("status");
        line
    })
    .await
    .expect("accept timeout");
    assert_eq!(status.trim(), "STREAM STATUS RESULT=OK");

    let peer = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let mut line = String::new();
        r2.read_line(&mut line).await.expect("peer line");
        line
    })
    .await
    .expect("peer timeout");
    // `MIN=3.0 MAX=3.3` negotiates 3.3, so the line carries the SAM 3.2 ports after
    // the destination.
    let (peer_dest, ports) = peer
        .trim()
        .split_once(' ')
        .expect("the 3.2 peer line has ports");
    assert_eq!(
        i2p_core::i2p_base64::decode(peer_dest).expect("b64 peer"),
        sender.identity.to_bytes()
    );
    assert_eq!(ports, "FROM_PORT=0 TO_PORT=0");
}

/// The validation replies of STREAM FORWARD: PORT is required and numeric, HOST
/// must be a numeric IP, unknown sessions yield INVALID_ID, a second forwarder is
/// refused, and the OK reply is always `STREAM STATUS`, even with SILENT=true.
#[tokio::test]
async fn stream_forward_validation() {
    let (addr, _sessions) = spawn_bridge(None).await;
    let (mut r, mut w) = sam_client(addr).await;
    let _ = sam_cmd(&mut r, &mut w, "HELLO VERSION MIN=3.0 MAX=3.3\n").await;
    let created = sam_cmd(
        &mut r,
        &mut w,
        "SESSION CREATE STYLE=STREAM ID=fwv DESTINATION=TRANSIENT\n",
    )
    .await;
    assert!(created.starts_with("SESSION STATUS RESULT=OK"), "{created}");

    // An unknown session yields INVALID_ID.
    let reply = sam_cmd(&mut r, &mut w, "STREAM FORWARD ID=missing PORT=9\n").await;
    assert_eq!(reply.trim(), "STREAM STATUS RESULT=INVALID_ID");

    // A missing or non-numeric PORT and a non-IP HOST are rejected before any
    // forwarding is armed.
    let reply = sam_cmd(&mut r, &mut w, "STREAM FORWARD ID=fwv\n").await;
    assert!(reply.starts_with("STREAM STATUS RESULT=I2P_ERROR"), "{reply}");
    assert!(reply.contains("PORT"), "{reply}");
    let reply = sam_cmd(&mut r, &mut w, "STREAM FORWARD ID=fwv PORT=abc\n").await;
    assert!(reply.starts_with("STREAM STATUS RESULT=I2P_ERROR"), "{reply}");
    let reply = sam_cmd(
        &mut r,
        &mut w,
        "STREAM FORWARD ID=fwv PORT=9876 HOST=not-an-ip\n",
    )
    .await;
    assert!(reply.starts_with("STREAM STATUS RESULT=I2P_ERROR"), "{reply}");
    assert!(reply.contains("HOST"), "{reply}");

    // A local port of the router's own services is refused (SSRF guard), for a
    // forwarded connection would hand an I2P peer the console.
    let reply = sam_cmd(
        &mut r,
        &mut w,
        "STREAM FORWARD ID=fwv PORT=7650 HOST=127.0.0.1\n",
    )
    .await;
    assert!(reply.starts_with("STREAM STATUS RESULT=I2P_ERROR"), "{reply}");
    assert!(reply.contains("router service"), "{reply}");

    // A valid FORWARD with SILENT=true still receives STREAM STATUS OK, for the
    // reply is always sent for FORWARD.
    let reply = sam_cmd(&mut r, &mut w, "STREAM FORWARD ID=fwv PORT=9 SILENT=true\n").await;
    assert_eq!(reply.trim(), "STREAM STATUS RESULT=OK");

    // A second forwarder is refused, since a forwarding server is already defined
    // for this destination.
    let reply = sam_cmd(&mut r, &mut w, "STREAM FORWARD ID=fwv PORT=9\n").await;
    assert!(reply.starts_with("STREAM STATUS RESULT=I2P_ERROR"), "{reply}");
}

/// STREAM FORWARD end to end over the live loopback bridge: require a burst of
/// incoming connections to be forwarded in one go and each queued stream to be
/// forwarded exactly once. The acceptor used to take a single stream per 200 ms
/// tick, so ten queued connections needed two seconds.
#[tokio::test]
async fn stream_forward_drains_a_burst_of_incoming_streams() {
    const BURST: u32 = 10;
    let (addr, sessions) = spawn_bridge(None).await;
    let receiver = TcpListener::bind("127.0.0.1:0").await.expect("receiver bind");
    let receiver_addr = receiver.local_addr().expect("receiver addr");

    let (mut r1, mut w1) = sam_client(addr).await;
    let _ = sam_cmd(&mut r1, &mut w1, "HELLO VERSION MIN=3.0 MAX=3.3\n").await;
    let created = sam_cmd(
        &mut r1,
        &mut w1,
        "SESSION CREATE STYLE=STREAM ID=burst DESTINATION=TRANSIENT\n",
    )
    .await;
    assert!(created.starts_with("SESSION STATUS RESULT=OK"), "{created}");
    // With SILENT=true the connection itself is the signal and no peer line is
    // sent.
    let reply = sam_cmd(
        &mut r1,
        &mut w1,
        &format!(
            "STREAM FORWARD ID=burst PORT={} SILENT=true\n",
            receiver_addr.port()
        ),
    )
    .await;
    assert_eq!(reply.trim(), "STREAM STATUS RESULT=OK");

    let sd = {
        let reg = sessions.read().await;
        reg.get("burst")
            .expect("session")
            .streaming_dest
            .clone()
            .expect("streaming dest")
    };

    let peer = i2p_core::destination::LocalDestination::generate();
    for i in 0..BURST {
        let syn = incoming_syn(&peer, 400 + i);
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
    // The whole burst is handed over within one short budget: the queue wakeup
    // replaces the 200 ms idle poll, so ten connections do not wait out ten timer
    // ticks.
    tokio::time::timeout(std::time::Duration::from_millis(900), collect)
        .await
        .expect("the burst is forwarded without waiting out a 200 ms poll per stream");
    assert_eq!(peers.len(), BURST as usize, "one forward per stream");
    assert!(
        sd.lock().await.pending_incoming.is_empty(),
        "the queue was drained exactly once"
    );
}

/// After the `STREAM STATUS RESULT=OK` reply, every incoming I2P stream opens a
/// fresh TCP connection to the receiver; the peer destination line arrives first
/// unless SILENT is set, `HOST=` defaults to the SAM client's address, and the
/// acceptor keeps accepting.
#[tokio::test]
async fn stream_forward_bridges_incoming_streams() {
    let (addr, sessions) = spawn_bridge(None).await;
    let receiver = TcpListener::bind("127.0.0.1:0").await.expect("receiver bind");
    let receiver_addr = receiver.local_addr().expect("receiver addr");

    let (mut r1, mut w1) = sam_client(addr).await;
    let _ = sam_cmd(&mut r1, &mut w1, "HELLO VERSION MIN=3.0 MAX=3.3\n").await;
    let created = sam_cmd(
        &mut r1,
        &mut w1,
        "SESSION CREATE STYLE=STREAM ID=fw DESTINATION=TRANSIENT\n",
    )
    .await;
    assert!(created.starts_with("SESSION STATUS RESULT=OK"), "{created}");

    // Without `HOST=`, the receiver host defaults to the address of the SAM
    // client.
    let reply = sam_cmd(
        &mut r1,
        &mut w1,
        &format!("STREAM FORWARD ID=fw PORT={}\n", receiver_addr.port()),
    )
    .await;
    assert_eq!(reply.trim(), "STREAM STATUS RESULT=OK");

    let sd = {
        let reg = sessions.read().await;
        reg.get("fw")
            .expect("session")
            .streaming_dest
            .clone()
            .expect("streaming dest")
    };

    // The first incoming stream is a SYN from a synthetic peer.
    let from1 = i2p_core::destination::LocalDestination::generate();
    let syn1 = incoming_syn(&from1, 101);
    sd.lock()
        .await
        .handle_data_message_payload(&syn1.buf[..syn1.len], from1.identity.ident_hash());
    let (conn1, _) = tokio::time::timeout(std::time::Duration::from_secs(5), receiver.accept())
        .await
        .expect("forward connect timeout")
        .expect("accept");
    let mut lines1 = BufReader::new(conn1);
    let mut peer1 = String::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        lines1.read_line(&mut peer1),
    )
    .await
    .expect("peer line timeout")
    .expect("read peer line");
    assert_eq!(
        i2p_core::i2p_base64::decode(peer1.trim()).expect("b64"),
        from1.identity.to_bytes()
    );

    // The second incoming stream shows that the acceptor keeps accepting.
    let from2 = i2p_core::destination::LocalDestination::generate();
    let syn2 = incoming_syn(&from2, 102);
    sd.lock()
        .await
        .handle_data_message_payload(&syn2.buf[..syn2.len], from2.identity.ident_hash());
    let (conn2, _) = tokio::time::timeout(std::time::Duration::from_secs(5), receiver.accept())
        .await
        .expect("second forward connect timeout")
        .expect("accept");
    let mut lines2 = BufReader::new(conn2);
    let mut peer2 = String::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        lines2.read_line(&mut peer2),
    )
    .await
    .expect("second peer line timeout")
    .expect("read peer line");
    assert_eq!(
        i2p_core::i2p_base64::decode(peer2.trim()).expect("b64"),
        from2.identity.to_bytes()
    );
}

/// The STREAM FORWARD data pump: I2P-side bytes reach the receiver, SILENT=true
/// skips the peer line, and a receiver EOF closes the I2P side.
#[tokio::test]
async fn stream_forward_pumps_payload_and_honours_silent() {
    use i2p_streaming::Packet;

    let (addr, sessions) = spawn_bridge(None).await;
    let receiver = TcpListener::bind("127.0.0.1:0").await.expect("receiver bind");
    let receiver_addr = receiver.local_addr().expect("receiver addr");

    let (mut r1, mut w1) = sam_client(addr).await;
    let _ = sam_cmd(&mut r1, &mut w1, "HELLO VERSION MIN=3.0 MAX=3.3\n").await;
    let created = sam_cmd(
        &mut r1,
        &mut w1,
        "SESSION CREATE STYLE=STREAM ID=fwp DESTINATION=TRANSIENT\n",
    )
    .await;
    assert!(created.starts_with("SESSION STATUS RESULT=OK"), "{created}");
    let sd = {
        let reg = sessions.read().await;
        reg.get("fwp")
            .expect("session")
            .streaming_dest
            .clone()
            .expect("streaming dest")
    };

    // The first stream uses a non-silent bridge: identity line, then payload.
    let from1 = i2p_core::destination::LocalDestination::generate();
    let syn1 = incoming_syn(&from1, 101);
    sd.lock()
        .await
        .handle_data_message_payload(&syn1.buf[..syn1.len], from1.identity.ident_hash());
    let stream1 = sd.lock().await.accept_incoming().expect("incoming stream");
    let _bridge1 = tokio::spawn(forward_incoming_stream(
        Arc::clone(&stream1),
        receiver_addr,
        false,
    ));
    let (conn1, _) = tokio::time::timeout(std::time::Duration::from_secs(5), receiver.accept())
        .await
        .expect("forward connect timeout")
        .expect("accept");
    let (conn1_r, conn1_w) = conn1.into_split();
    let mut lines1 = BufReader::new(conn1_r);
    let mut peer1 = String::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        lines1.read_line(&mut peer1),
    )
    .await
    .expect("peer line timeout")
    .expect("read peer line");
    assert_eq!(
        i2p_core::i2p_base64::decode(peer1.trim()).expect("b64"),
        from1.identity.to_bytes()
    );

    // In the I2P-to-TCP direction, the next in-order packet after the SYN carries
    // the payload.
    let mut data1 = Packet::new_header(0, 101, 1, 0, &[], 0, 0, &[]);
    data1.append_payload(b"hello-forward");
    stream1.lock().expect("lock").handle_next_packet(data1);
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(std::time::Duration::from_secs(5), lines1.read(&mut buf))
        .await
        .expect("payload timeout")
        .expect("read payload");
    assert_eq!(&buf[..n], b"hello-forward");

    // The second stream uses SILENT=true, so no identity line precedes the
    // payload.
    let from2 = i2p_core::destination::LocalDestination::generate();
    let syn2 = incoming_syn(&from2, 102);
    sd.lock()
        .await
        .handle_data_message_payload(&syn2.buf[..syn2.len], from2.identity.ident_hash());
    let stream2 = sd.lock().await.accept_incoming().expect("second stream");
    let _bridge2 = tokio::spawn(forward_incoming_stream(
        Arc::clone(&stream2),
        receiver_addr,
        true,
    ));
    let (mut conn2, _) = tokio::time::timeout(std::time::Duration::from_secs(5), receiver.accept())
        .await
        .expect("second forward connect timeout")
        .expect("accept");
    let mut data2 = Packet::new_header(0, 102, 1, 0, &[], 0, 0, &[]);
    data2.append_payload(b"silent-payload");
    stream2.lock().expect("lock").handle_next_packet(data2);
    let mut buf2 = [0u8; 64];
    let n2 = tokio::time::timeout(std::time::Duration::from_secs(5), conn2.read(&mut buf2))
        .await
        .expect("silent payload timeout")
        .expect("read silent payload");
    assert_eq!(&buf2[..n2], b"silent-payload");

    // Receiver EOF closes the I2P side (`pump_stream` closes the stream on socket
    // EOF, and the reference closes the stream symmetrically). The close stays in
    // `Closing` until the FIN is acknowledged; it used to jump to `Closed` before
    // the FIN was even sent, so a FIN lost in a tunnel was never retransmitted.
    drop(lines1);
    drop(conn1_w);
    let (recv_id, send_id, fin_seqn) =
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                {
                    let st = stream1.lock().expect("lock");
                    if st.fin_sent {
                        let seqn =
                            *st.sent_packets.keys().next().expect("the FIN is tracked");
                        break (st.recv_stream_id, st.send_stream_id, seqn);
                    }
                    assert!(
                        !matches!(
                            st.status,
                            StreamStatus::Reset | StreamStatus::Terminated
                        ),
                        "a socket EOF is a graceful close, got {:?}",
                        st.status
                    );
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("receiver EOF must start a graceful close");

    let ack = Packet::new_header(recv_id, send_id, fin_seqn, fin_seqn, &[], 0, 0, &[]);
    stream1.lock().expect("lock").handle_next_packet(ack);
    assert_eq!(
        stream1.lock().expect("lock").status,
        StreamStatus::Closed,
        "the acknowledged FIN completes the close"
    );
}

/// NAMING LOOKUP NAME=ME returns the session's own destination even though it
/// was created as TRANSIENT on this socket.
#[tokio::test]
async fn naming_lookup_me_returns_session_destination() {
    let (addr, sessions) = spawn_bridge(None).await;
    let (mut r, mut w) = sam_client(addr).await;
    let hello = sam_cmd(&mut r, &mut w, "HELLO VERSION MIN=3.0 MAX=3.3\n").await;
    assert!(hello.starts_with("HELLO REPLY RESULT=OK"), "{hello}");
    let created = sam_cmd(
        &mut r,
        &mut w,
        "SESSION CREATE STYLE=STREAM ID=me1 DESTINATION=TRANSIENT\n",
    )
    .await;
    assert!(created.starts_with("SESSION STATUS RESULT=OK"), "{created}");

    let reply = sam_cmd(&mut r, &mut w, "NAMING LOOKUP NAME=ME\n").await;
    let prefix = "NAMING REPLY RESULT=OK NAME=ME VALUE=";
    assert!(reply.starts_with(prefix), "{reply}");
    let value = i2p_core::i2p_base64::decode(reply[prefix.len()..].trim()).expect("b64 value");
    let expected = {
        let reg = sessions.read().await;
        reg.get("me1")
            .expect("session")
            .local_dest
            .clone()
            .expect("local dest")
            .to_bytes()
    };
    assert_eq!(value, expected);
}

/// Inbound datagrams are pushed asynchronously on the session socket as
/// `DATAGRAM RECEIVED ...` followed by the payload, written on arrival; no receive
/// command exists in SAM v3, and the legacy one is a no-op.
#[tokio::test]
async fn inbound_datagrams_are_pushed_without_receive_command() {
    struct PushBackend {
        sink: StdMutex<Option<tokio::sync::mpsc::Sender<SamDatagram>>>,
    }
    impl SamBackend for PushBackend {
        fn create_session(
            &self,
            _name: &str,
            _requested: Option<&[u8]>,
            _kind: SamSessionType,
            datagram_inbound: Option<tokio::sync::mpsc::Sender<SamDatagram>>,
            _publish_leaseset: bool,
        ) -> Result<SamCreatedSession, SamCreateError> {
            *self.sink.lock().unwrap() = datagram_inbound;
            Ok(SamCreatedSession {
                destination: IdentityEx::new_ed25519_x25519(&[3u8; 32], &[4u8; 32]),
                streaming: Arc::new(Mutex::new(StreamingDestination::new())),
                private_keys: vec![1, 2, 3, 4],
            })
        }
        fn destroy_session(&self, _hash: &[u8; 32]) {}
        fn send_datagram(
            &self,
            _from_hash: &[u8; 32],
            _to_hash: &[u8; 32],
            _version: DatagramVersion,
            _from_port: u16,
            _to_port: u16,
            _payload: &[u8],
            _raw: bool,
        ) -> Result<()> {
            Ok(())
        }
    }

    let backend = Arc::new(PushBackend {
        sink: StdMutex::new(None),
    });
    let (addr, _sessions) = spawn_bridge(Some(backend.clone() as Arc<dyn SamBackend>)).await;
    let (mut r, mut w) = sam_client(addr).await;
    let hello = sam_cmd(&mut r, &mut w, "HELLO VERSION MIN=3.0 MAX=3.3\n").await;
    assert!(hello.starts_with("HELLO REPLY RESULT=OK"), "{hello}");
    let created = sam_cmd(
        &mut r,
        &mut w,
        "SESSION CREATE STYLE=DATAGRAM ID=dg DESTINATION=TRANSIENT\n",
    )
    .await;
    assert!(created.starts_with("SESSION STATUS RESULT=OK"), "{created}");

    // A legacy client may still send the v1 or v2 pull command; it must be a no-op
    // and must not block push delivery.
    w.write_all(b"DATAGRAM RECEIVE\n").await.unwrap();
    w.flush().await.unwrap();

    let sender = IdentityEx::new_ed25519_x25519(&[5u8; 32], &[6u8; 32]);
    let tx = backend
        .sink
        .lock()
        .unwrap()
        .clone()
        .expect("router-side receiver registered");
    assert_eq!(
        tx.max_capacity(),
        SAM_DATAGRAM_QUEUE_DEPTH,
        "the router-side receiver must feed a bounded queue"
    );
    tx.try_send(SamDatagram {
        from_identity: sender.to_bytes(),
        from_hash: *sender.ident_hash(),
        from_port: 42,
        to_port: 80,
        payload: b"hello".to_vec(),
        raw: false,
    })
    .unwrap();

    let frame = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let mut line = String::new();
        r.read_line(&mut line).await.expect("read frame");
        line
    })
    .await
    .expect("push timeout");
    let expected_dest = i2p_core::i2p_base64::encode(sender.to_bytes());
    assert_eq!(
        frame.trim(),
        format!(
            "DATAGRAM RECEIVED DESTINATION={expected_dest} SIZE=5 FROM_PORT=42 TO_PORT=80"
        )
    );
    let mut payload = [0u8; 5];
    r.read_exact(&mut payload).await.expect("read payload");
    assert_eq!(&payload, b"hello");
}

/// The per-session datagram queue is bounded. Delivery uses the non-blocking
/// `try_send`, so a client that stops reading its socket makes the router drop
/// datagrams rather than grow memory or block the delivering task, with
/// `SAM_DATAGRAM_QUEUE_DEPTH` as the cap.
#[test]
fn datagram_queue_overflow_is_dropped_not_buffered() {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<SamDatagram>(SAM_DATAGRAM_QUEUE_DEPTH);
    let datagram = || SamDatagram {
        from_identity: Vec::new(),
        from_hash: [0u8; 32],
        from_port: 0,
        to_port: 0,
        payload: b"x".to_vec(),
        raw: false,
    };
    for slot in 0..SAM_DATAGRAM_QUEUE_DEPTH {
        assert!(tx.try_send(datagram()).is_ok(), "slot {slot} must be free");
    }
    assert!(
        matches!(
            tx.try_send(datagram()),
            Err(tokio::sync::mpsc::error::TrySendError::Full(_))
        ),
        "a full queue must refuse the datagram instead of waiting"
    );
    let mut drained = 0;
    while rx.try_recv().is_ok() {
        drained += 1;
    }
    assert_eq!(drained, SAM_DATAGRAM_QUEUE_DEPTH, "overflow was buffered");
}

/// The router refuses a datagram locally when its send budget is exhausted. SAM has
/// no reply for `DATAGRAM SEND`, so the refusal is a counted local drop, and the
/// session socket must stay usable, keeping its framing, instead of being torn down
/// by a datagram that was never promised delivery.
#[tokio::test]
async fn a_locally_refused_datagram_keeps_the_sam_session() {
    struct RefusingBackend {
        payloads: StdMutex<Vec<usize>>,
    }
    impl SamBackend for RefusingBackend {
        fn create_session(
            &self,
            _name: &str,
            _requested: Option<&[u8]>,
            _kind: SamSessionType,
            _datagram_inbound: Option<tokio::sync::mpsc::Sender<SamDatagram>>,
            _publish_leaseset: bool,
        ) -> Result<SamCreatedSession, SamCreateError> {
            Ok(SamCreatedSession {
                destination: IdentityEx::new_ed25519_x25519(&[3u8; 32], &[4u8; 32]),
                streaming: Arc::new(Mutex::new(StreamingDestination::new())),
                private_keys: vec![1, 2, 3, 4],
            })
        }
        fn destroy_session(&self, _hash: &[u8; 32]) {}
        fn send_datagram(
            &self,
            _from_hash: &[u8; 32],
            _to_hash: &[u8; 32],
            _version: DatagramVersion,
            _from_port: u16,
            _to_port: u16,
            payload: &[u8],
            _raw: bool,
        ) -> Result<()> {
            let mut seen = self.payloads.lock().unwrap();
            seen.push(payload.len());
            if seen.len() == 1 {
                // What `datagram::spawn_send` answers when both budgets are spent.
                return Err(anyhow!("datagram send refused: busy"));
            }
            Ok(())
        }
    }

    let backend = Arc::new(RefusingBackend {
        payloads: StdMutex::new(Vec::new()),
    });
    let (addr, _sessions) = spawn_bridge(Some(backend.clone() as Arc<dyn SamBackend>)).await;
    let (mut r, mut w) = sam_client(addr).await;
    let hello = sam_cmd(&mut r, &mut w, "HELLO VERSION MIN=3.0 MAX=3.3\n").await;
    assert!(hello.starts_with("HELLO REPLY RESULT=OK"), "{hello}");
    let created = sam_cmd(
        &mut r,
        &mut w,
        "SESSION CREATE STYLE=DATAGRAM ID=busy DESTINATION=TRANSIENT\n",
    )
    .await;
    assert!(created.starts_with("SESSION STATUS RESULT=OK"), "{created}");

    let target = i2p_core::i2p_base64::encode([7u8; 32]);
    let send = |size: usize| {
        format!("DATAGRAM SEND DESTINATION={target} SIZE={size} FROM_PORT=1 TO_PORT=2\n")
    };
    // The refused datagram, for which no reply is defined for DATAGRAM SEND.
    let cmd = send(4);
    w.write_all(cmd.as_bytes()).await.unwrap();
    w.write_all(b"refu").await.unwrap();
    w.flush().await.unwrap();
    // A second datagram on the same socket is still accepted.
    let cmd = send(3);
    w.write_all(cmd.as_bytes()).await.unwrap();
    w.write_all(b"nxt").await.unwrap();
    w.flush().await.unwrap();
    // The socket still speaks SAM afterwards, for the command loop was not closed
    // by the refusal and the payload framing stayed aligned.
    let reply = sam_cmd(&mut r, &mut w, "NAMING LOOKUP NAME=ME\n").await;
    assert!(
        reply.starts_with("NAMING REPLY RESULT=OK NAME=ME VALUE="),
        "the session survived the refused datagram: {reply}"
    );
    assert_eq!(
        *backend.payloads.lock().unwrap(),
        vec![4, 3],
        "both datagrams reached the backend in order"
    );
}

/// This test covers persistent named destinations in the `sam.keys` keystore: an
/// unknown `DESTINATION=<name>` generates a destination and saves its keys to the
/// keystore, and a later session with the same name re-uses them.
#[tokio::test]
async fn session_create_persistent_named_destination() {
    let keys_path = std::env::temp_dir().join(format!(
        "sam_keys_test_{}_{}.keys",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    let _ = std::fs::remove_file(&keys_path);
    let config = SamConfig {
        destination_keys_file: keys_path.to_string_lossy().into_owned(),
        ..SamConfig::default()
    };
    let (addr, _sessions) = spawn_bridge_cfg(None, config).await;

    // In the first session the name is unknown, so a destination is generated and
    // persisted.
    let (mut r1, mut w1) = sam_client(addr).await;
    let hello = sam_cmd(&mut r1, &mut w1, "HELLO VERSION MIN=3.0 MAX=3.3\n").await;
    assert!(hello.starts_with("HELLO REPLY RESULT=OK"), "{hello}");
    let created = sam_cmd(
        &mut r1,
        &mut w1,
        "SESSION CREATE STYLE=STREAM ID=persist1 DESTINATION=mykeyname\n",
    )
    .await;
    assert!(created.starts_with("SESSION STATUS RESULT=OK"), "{created}");
    let b64_1 = created
        .trim()
        .strip_prefix("SESSION STATUS RESULT=OK DESTINATION=")
        .expect("destination in reply")
        .to_string();
    assert!(!b64_1.is_empty());
    let text = std::fs::read_to_string(&keys_path).expect("keystore written");
    assert!(text.contains("mykeyname="), "{text}");

    // A fresh bridge opened over the same keystore finds and re-uses the saved
    // keys.
    let config2 = SamConfig {
        destination_keys_file: keys_path.to_string_lossy().into_owned(),
        ..SamConfig::default()
    };
    let (addr2, _sessions2) = spawn_bridge_cfg(None, config2).await;
    let (mut r2, mut w2) = sam_client(addr2).await;
    let hello = sam_cmd(&mut r2, &mut w2, "HELLO VERSION MIN=3.0 MAX=3.3\n").await;
    assert!(hello.starts_with("HELLO REPLY RESULT=OK"), "{hello}");
    let created2 = sam_cmd(
        &mut r2,
        &mut w2,
        "SESSION CREATE STYLE=STREAM ID=persist2 DESTINATION=mykeyname\n",
    )
    .await;
    assert!(created2.starts_with("SESSION STATUS RESULT=OK"), "{created2}");
    let b64_2 = created2
        .trim()
        .strip_prefix("SESSION STATUS RESULT=OK DESTINATION=")
        .expect("destination in reply")
        .to_string();
    assert_eq!(b64_1, b64_2, "the named destination must be re-used");

    let _ = std::fs::remove_file(&keys_path);
}

/// The table the console reads reports the session id, style, public destination
/// address and the split between age and idle time, sorted by id.
#[tokio::test]
async fn session_table_snapshots_live_sessions() {
    let sessions: Arc<RwLock<HashMap<String, SamSession>>> = Arc::default();
    let table = SamSessionTable {
        sessions: sessions.clone(),
    };
    let local = i2p_core::destination::LocalDestination::generate();
    let address = crate::b32_address(local.ident_hash());

    let mut datagram = SamSession::new("z-last".to_string(), SamSessionType::Datagram);
    datagram.local_dest = Some(local.identity.clone());
    datagram.is_transient = false;
    datagram.created_at = now_ms().saturating_sub(5_000);
    datagram.last_activity = now_ms().saturating_sub(1_000);

    let mut stream = SamSession::new("a-first".to_string(), SamSessionType::Stream);
    stream.local_dest = Some(local.identity.clone());
    stream.created_at = now_ms();

    {
        let mut map = sessions.write().await;
        map.insert("z-last".to_string(), datagram);
        map.insert("a-first".to_string(), stream);
    }

    let rows = table.snapshot().await;
    assert_eq!(rows.len(), 2);
    assert_eq!(
        rows.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
        ["a-first", "z-last"],
        "the console table must not reshuffle between polls"
    );
    assert_eq!(rows[0].style, "STREAM");
    assert_eq!(rows[0].address.as_deref(), Some(address.as_str()));
    assert!(rows[0].age_secs < 2);
    assert_eq!(rows[1].style, "DATAGRAM");
    assert!(!rows[1].transient);
    assert!(rows[1].age_secs >= 4);
    assert!(
        rows[1].idle_secs <= rows[1].age_secs,
        "idle cannot exceed the session's age"
    );
}

/// Proposal 167: SAMv3 `NAMING LOOKUP NAME=... OPTIONS=true` accepts both host
/// names and full base64 destinations, returns `OPTION:key=value` pairs while
/// dropping malformed keys and values, and answers `RESULT=LEASESET_NOT_FOUND`
/// when the LeaseSet is unavailable.
#[tokio::test]
async fn prop167_sam_naming_lookup_with_options() {
    struct OptsSamBackend {
        target: IdentityEx,
        opts: Vec<(String, String)>,
    }
    impl SamBackend for OptsSamBackend {
        fn create_session(
            &self,
            _name: &str,
            _requested: Option<&[u8]>,
            _kind: SamSessionType,
            _datagram_inbound: Option<tokio::sync::mpsc::Sender<SamDatagram>>,
            _publish_leaseset: bool,
        ) -> Result<SamCreatedSession, SamCreateError> {
            let local = i2p_core::destination::LocalDestination::generate();
            Ok(SamCreatedSession {
                destination: local.identity.clone(),
                streaming: Arc::new(Mutex::new(StreamingDestination::new())),
                private_keys: local.private_keys_blob(),
            })
        }
        fn destroy_session(&self, _hash: &[u8; 32]) {}
        fn send_datagram(
            &self,
            _from_hash: &[u8; 32],
            _to_hash: &[u8; 32],
            _version: DatagramVersion,
            _from_port: u16,
            _to_port: u16,
            _payload: &[u8],
            _raw: bool,
        ) -> Result<()> {
            Ok(())
        }
        fn resolve_leaseset_options(
            &self,
            target: &[u8; 32],
            _requester: Option<&[u8; 32]>,
        ) -> Option<(IdentityEx, Vec<(String, String)>)> {
            (target == self.target.ident_hash())
                .then(|| (self.target.clone(), self.opts.clone()))
        }
    }

    let target = i2p_core::destination::LocalDestination::generate();
    let missing = i2p_core::destination::LocalDestination::generate();
    let backend: Option<Arc<dyn SamBackend>> = Some(Arc::new(OptsSamBackend {
        target: target.identity.clone(),
        opts: vec![
            ("_smtp._tcp".to_string(), "0 86400 25".to_string()),
            ("bad=k".to_string(), "ignored".to_string()),
        ],
    }));

    let target_b64 = i2p_core::i2p_base64::encode(target.to_bytes());
    let missing_b64 = i2p_core::i2p_base64::encode(missing.to_bytes());

    let mut buf = Vec::new();
    handle_naming_lookup(
        &format!("NAMING LOOKUP NAME={target_b64} OPTIONS=true"),
        &mut buf,
        &None,
        &None,
        &backend,
    )
    .await
    .unwrap();
    let reply = String::from_utf8(buf).unwrap();
    assert_eq!(
        reply,
        format!(
            "NAMING REPLY RESULT=OK NAME={target_b64} VALUE={target_b64} OPTION:_smtp._tcp=\"0 86400 25\"\n"
        )
    );

    let mut buf2 = Vec::new();
    handle_naming_lookup(
        &format!("NAMING LOOKUP NAME={missing_b64} OPTIONS=true"),
        &mut buf2,
        &None,
        &None,
        &backend,
    )
    .await
    .unwrap();
    let reply2 = String::from_utf8(buf2).unwrap();
    assert_eq!(
        reply2,
        format!("NAMING REPLY RESULT=LEASESET_NOT_FOUND NAME={missing_b64}\n")
    );
}

#[tokio::test]
async fn sam_naming_lookup_b32_resolves_full_destination_and_polls_pending() {
    struct ResolvingSamBackend {
        target: IdentityEx,
        pending_target: IdentityEx,
        pending_calls: std::sync::Mutex<Vec<bool>>,
    }
    impl SamBackend for ResolvingSamBackend {
        fn create_session(
            &self,
            _name: &str,
            _requested: Option<&[u8]>,
            _kind: SamSessionType,
            _datagram_inbound: Option<tokio::sync::mpsc::Sender<SamDatagram>>,
            _publish_leaseset: bool,
        ) -> Result<SamCreatedSession, SamCreateError> {
            let local = i2p_core::destination::LocalDestination::generate();
            Ok(SamCreatedSession {
                destination: local.identity.clone(),
                streaming: Arc::new(Mutex::new(StreamingDestination::new())),
                private_keys: local.private_keys_blob(),
            })
        }
        fn destroy_session(&self, _hash: &[u8; 32]) {}
        fn send_datagram(
            &self,
            _from_hash: &[u8; 32],
            _to_hash: &[u8; 32],
            _version: DatagramVersion,
            _from_port: u16,
            _to_port: u16,
            _payload: &[u8],
            _raw: bool,
        ) -> Result<()> {
            Ok(())
        }
        fn resolve_destination(
            &self,
            target: &[u8; 32],
            _requester: Option<&[u8; 32]>,
            network_lookup: bool,
        ) -> crate::DestinationResolve {
            if target == self.target.ident_hash() {
                crate::DestinationResolve::Found(self.target.clone())
            } else if target == self.pending_target.ident_hash() {
                let mut calls = self.pending_calls.lock().unwrap();
                calls.push(network_lookup);
                if calls.len() >= 2 {
                    crate::DestinationResolve::Found(self.pending_target.clone())
                } else {
                    crate::DestinationResolve::Pending
                }
            } else {
                crate::DestinationResolve::NotFound
            }
        }
    }

    let immediate = i2p_core::destination::LocalDestination::generate();
    let pending = i2p_core::destination::LocalDestination::generate();
    let missing = i2p_core::destination::LocalDestination::generate();

    let imm_b32 = crate::b32_address(immediate.ident_hash());
    let pend_b32 = crate::b32_address(pending.ident_hash());
    let miss_b32 = crate::b32_address(missing.ident_hash());

    let backend_impl = Arc::new(ResolvingSamBackend {
        target: immediate.identity.clone(),
        pending_target: pending.identity.clone(),
        pending_calls: std::sync::Mutex::new(Vec::new()),
    });
    let backend: Option<Arc<dyn SamBackend>> = Some(backend_impl.clone());

    let imm_hash = *immediate.ident_hash();
    let pend_hash = *pending.ident_hash();
    let miss_hash = *missing.ident_hash();
    let lookup_cb: Option<LookupCb> = Some(Arc::new({
        let imm_b32 = imm_b32.clone();
        let pend_b32 = pend_b32.clone();
        let miss_b32 = miss_b32.clone();
        move |name: &str| {
            if name == imm_b32 {
                Some(ResolvedDest::Hash(imm_hash))
            } else if name == pend_b32 {
                Some(ResolvedDest::Hash(pend_hash))
            } else if name == miss_b32 {
                Some(ResolvedDest::Hash(miss_hash))
            } else {
                None
            }
        }
    }));

    // 1. Immediate Found returns full Base64 IdentityEx.
    let mut buf = Vec::new();
    handle_naming_lookup(
        &format!("NAMING LOOKUP NAME={imm_b32}"),
        &mut buf,
        &None,
        &lookup_cb,
        &backend,
    )
    .await
    .unwrap();
    let reply = String::from_utf8(buf).unwrap();
    let expected_imm = i2p_core::i2p_base64::encode(immediate.identity.to_bytes());
    assert_eq!(
        reply,
        format!("NAMING REPLY RESULT=OK NAME={imm_b32} VALUE={expected_imm}\n")
    );

    // 2. Pending triggers network lookup once and polls cache-only until Found.
    let mut buf2 = Vec::new();
    handle_naming_lookup(
        &format!("NAMING LOOKUP NAME={pend_b32}"),
        &mut buf2,
        &None,
        &lookup_cb,
        &backend,
    )
    .await
    .unwrap();
    let reply2 = String::from_utf8(buf2).unwrap();
    let expected_pend = i2p_core::i2p_base64::encode(pending.identity.to_bytes());
    assert_eq!(
        reply2,
        format!("NAMING REPLY RESULT=OK NAME={pend_b32} VALUE={expected_pend}\n")
    );
    assert_eq!(*backend_impl.pending_calls.lock().unwrap(), vec![true, false]);

    // 3. NotFound returns KEY_NOT_FOUND immediately without stalling.
    let started = std::time::Instant::now();
    let mut buf3 = Vec::new();
    handle_naming_lookup(
        &format!("NAMING LOOKUP NAME={miss_b32}"),
        &mut buf3,
        &None,
        &lookup_cb,
        &backend,
    )
    .await
    .unwrap();
    assert!(started.elapsed() < std::time::Duration::from_secs(1));
    assert_eq!(
        String::from_utf8(buf3).unwrap(),
        format!("NAMING REPLY RESULT=KEY_NOT_FOUND NAME={miss_b32}\n")
    );
}
