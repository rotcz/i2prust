use super::*;
use crate::ResolvedDest;

#[test]
fn auth_choice_prefers_no_auth() {
    assert_eq!(choose_auth(&[0, 2]), Some(0));
    assert_eq!(choose_auth(&[2, 0]), Some(0));
    assert_eq!(choose_auth(&[2]), Some(2));
    assert_eq!(choose_auth(&[1]), None);
    assert_eq!(choose_auth(&[]), None);
}

#[test]
fn v5_reply_forms() {
    // A `.i2p` name is rewritten to the all-zero IPv4 address, the "six HEX
    // zeros" of the wire convention.
    assert_eq!(
        socks5_reply(REP5_OK, ATYP_DNS, &[], "site.i2p", 80),
        vec![5, 0, 0, 1, 0, 0, 0, 0, 0, 0]
    );
    assert_eq!(
        socks5_reply(REP5_OK, ATYP_DNS, &[], "site.i2p.alt", 80),
        vec![5, 0, 0, 1, 0, 0, 0, 0, 0, 0]
    );
    // A domain outside I2P keeps the DNS form, with the name and port in place.
    assert_eq!(
        socks5_reply(REP5_OK, ATYP_DNS, &[], "host.example", 8080),
        {
            let mut v = vec![5, 0, 0, 3, 12];
            v.extend_from_slice(b"host.example");
            v.extend_from_slice(&8080u16.to_be_bytes());
            v
        }
    );
    // Oversized names, such as full Base64 destinations used as hostnames,
    // fall back to the zero form so that the reply stays well-formed.
    let long = "A".repeat(524);
    assert_eq!(
        socks5_reply(REP5_OK, ATYP_DNS, &[], &long, 80),
        vec![5, 0, 0, 1, 0, 0, 0, 0, 0, 0]
    );
    // Replies with literal address types echo the address they were given.
    assert_eq!(
        socks5_reply(REP5_ADDR_UNSUP, ATYP_IPV4, &[1, 2, 3, 4], "", 9),
        vec![5, 8, 0, 1, 1, 2, 3, 4, 0, 9]
    );
    assert_eq!(
        socks5_reply(REP5_ADDR_UNSUP, ATYP_IPV6, &[7; 16], "", 0),
        {
            let mut v = vec![5, 8, 0, 4];
            v.extend_from_slice(&[7; 16]);
            v.extend_from_slice(&[0, 0]);
            v
        }
    );
}

#[test]
fn v4_reply_form() {
    assert_eq!(socks4_reply(REP4_OK, [0, 0, 0, 0], 4444), [0, 90, 0x11, 0x5c, 0, 0, 0, 0]);
    assert_eq!(socks4_reply(REP4_FAIL, [0, 0, 0, 1], 80), [0, 91, 0, 80, 0, 0, 0, 1]);
}

/// The bytes `userid\0host.i2p\0` arrive in one buffered slice: each string
/// stops at its own NUL, and the bytes that follow stay in the reader.
#[tokio::test]
async fn read_nul_string_stops_at_its_own_nul() {
    let wire = b"userid\0host.i2p\0tail".to_vec();
    let mut reader = BufReader::new(&wire[..]);
    assert_eq!(
        read_nul_string(&mut reader, MAX_HOSTNAME).await.expect("userid"),
        "userid"
    );
    assert_eq!(
        read_nul_string(&mut reader, MAX_HOSTNAME).await.expect("host"),
        "host.i2p"
    );
    let mut rest = Vec::new();
    reader.read_to_end(&mut rest).await.expect("rest");
    assert_eq!(rest, b"tail");
}

/// A UDP association that talks to many destinations must keep its
/// reply-header cache bounded rather than letting it grow without limit.
#[test]
fn reply_header_cache_stays_bounded() {
    let mut cache = HashMap::new();
    for i in 0..300u16 {
        let mut hash = [0u8; 32];
        hash[..2].copy_from_slice(&i.to_le_bytes());
        cache_reply_header(&mut cache, (hash, 1024 + i), vec![0, 0, 0]);
    }
    assert_eq!(cache.len(), MAX_UDP_DESTINATIONS);
    // A repeated destination refreshes its entry in place instead of evicting another one.
    cache_reply_header(&mut cache, ([0u8; 32], 1024), vec![1, 2, 3]);
    assert_eq!(cache.len(), MAX_UDP_DESTINATIONS);
}

/// Exercises greeting rejections and literal-address rejections over a duplex
/// pipe, since the happy path needs a real I2P stream and is covered live.
#[tokio::test]
async fn v5_rejects_unacceptable_auth_and_literal_ip() {
    let endpoint = Arc::new(Mutex::new(StreamingDestination::new()));

    // No method is acceptable, since the greeting offers only GSSAPI: the reply is `[5, 0xFF]`.
    let (server, mut client) = tokio::io::duplex(1024);
    let (sr, mut sw) = tokio::io::split(server);
    let mut reader = BufReader::new(sr);
    let ep = endpoint.clone();
    let task = tokio::spawn(async move {
        // The version byte has already been consumed by `handle_client` before this point.
        let _version = read_u8(&mut reader).await.unwrap();
        let gate = StreamGate::new();
        handle_v5(&mut reader, &mut sw, ep, None, None, "127.0.0.1:0", &gate, &None, None).await
    });
    client.write_all(&[5, 1, 1]).await.unwrap();
    let mut resp = [0u8; 2];
    client.read_exact(&mut resp).await.unwrap();
    assert_eq!(resp, [5, 0xFF]);
    task.await.unwrap().unwrap();

    // A CONNECT to a literal IPv4 address passes the greeting and is then answered with `REP_ADDR_UNSUP`.
    let (server, mut client) = tokio::io::duplex(1024);
    let (sr, mut sw) = tokio::io::split(server);
    let mut reader = BufReader::new(sr);
    let ep = endpoint.clone();
    let task = tokio::spawn(async move {
        // This helper is entered after `handle_client` has consumed the version byte.
        let _version = read_u8(&mut reader).await.unwrap();
        let gate = StreamGate::new();
        handle_v5(&mut reader, &mut sw, ep, None, None, "127.0.0.1:0", &gate, &None, None).await
    });
    client.write_all(&[5, 1, 0]).await.unwrap(); // The client greets with version 5 and the no-auth method only.
    let mut sel = [0u8; 2];
    client.read_exact(&mut sel).await.unwrap();
    assert_eq!(sel, [5, 0]);
    // A CONNECT request names 1.2.3.4 port 80.
    client
        .write_all(&[5, 1, 0, 1, 1, 2, 3, 4, 0, 80])
        .await
        .unwrap();
    let mut rep = [0u8; 10];
    client.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep, [5, 8, 0, 1, 1, 2, 3, 4, 0, 80]);
    task.await.unwrap().unwrap();

    // A UDP ASSOCIATE naming a domain, with no datagram transport attached,
    // passes the greeting and is then rejected with `REP5_CMD_UNSUP` in the
    // `.i2p` reply form.
    let (server, mut client) = tokio::io::duplex(1024);
    let (sr, mut sw) = tokio::io::split(server);
    let mut reader = BufReader::new(sr);
    let ep = endpoint.clone();
    let task = tokio::spawn(async move {
        // Version 5 has been read by `handle_client` already, leaving the greeting to this task.
        let _version = read_u8(&mut reader).await.unwrap();
        let gate = StreamGate::new();
        handle_v5(&mut reader, &mut sw, ep, None, None, "127.0.0.1:0", &gate, &None, None).await
    });
    client.write_all(&[5, 1, 0]).await.unwrap();
    let mut sel = [0u8; 2];
    client.read_exact(&mut sel).await.unwrap();
    // The request asks for command 3 (UDP) to domain "x.i2p" on port 9.
    let mut req = vec![5, 3, 0, 3, 5];
    req.extend_from_slice(b"x.i2p");
    req.extend_from_slice(&9u16.to_be_bytes());
    client.write_all(&req).await.unwrap();
    let mut rep = [0u8; 10];
    client.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep, [5, 7, 0, 1, 0, 0, 0, 0, 0, 0]); // The reply reports the unsupported command in the `.i2p` form.
    task.await.unwrap().unwrap();

    // An unknown ATYP code of 0x09 receives the generic failure of value 1.
    let (server, mut client) = tokio::io::duplex(1024);
    let (sr, mut sw) = tokio::io::split(server);
    let mut reader = BufReader::new(sr);
    let ep = endpoint.clone();
    let task = tokio::spawn(async move {
        // The dispatch has already read and consumed the version byte.
        let _version = read_u8(&mut reader).await.unwrap();
        let gate = StreamGate::new();
        handle_v5(&mut reader, &mut sw, ep, None, None, "127.0.0.1:0", &gate, &None, None).await
    });
    client.write_all(&[5, 1, 0]).await.unwrap();
    let mut sel = [0u8; 2];
    client.read_exact(&mut sel).await.unwrap();
    client.write_all(&[5, 1, 0, 0x09]).await.unwrap();
    let mut rep = [0u8; 10];
    client.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep, [5, 1, 0, 1, 0, 0, 0, 0, 0, 0]);
    task.await.unwrap().unwrap();
}

/// A plain SOCKS4 request carrying a real IPv4 address is rejected, while a
/// SOCKS4a request with a resolvable name proceeds past the handshake; a name
/// that cannot be resolved here yields the failure code 0x5B.
#[tokio::test]
async fn v4_rejects_literal_ip_and_unresolvable_4a() {
    let endpoint = Arc::new(Mutex::new(StreamingDestination::new()));

    // A plain SOCKS4 request for 9.9.9.9 is answered with `[0, 91, ...]`.
    let (server, mut client) = tokio::io::duplex(1024);
    let (sr, mut sw) = tokio::io::split(server);
    let mut reader = BufReader::new(sr);
    let ep = endpoint.clone();
    let task = tokio::spawn(async move {
        // `handle_client` has read the version byte that precedes this SOCKS4 request.
        let _version = read_u8(&mut reader).await.unwrap();
        let gate = StreamGate::new();
        handle_v4(&mut reader, &mut sw, ep, None, &gate, &None).await
    });
    client
        .write_all(&[4, 1, 0, 80, 9, 9, 9, 9, 0])
        .await
        .unwrap();
    let mut rep = [0u8; 8];
    client.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep, [0, 91, 0, 80, 9, 9, 9, 9]);
    task.await.unwrap().unwrap();

    // A SOCKS4a request whose name cannot be resolved, there being no lookup
    // callback, is answered with `[0, 91, ...]`.
    let (server, mut client) = tokio::io::duplex(1024);
    let (sr, mut sw) = tokio::io::split(server);
    let mut reader = BufReader::new(sr);
    let ep = endpoint.clone();
    let task = tokio::spawn(async move {
        // The SOCKS version byte was consumed before the task was spawned.
        let _version = read_u8(&mut reader).await.unwrap();
        let gate = StreamGate::new();
        handle_v4(&mut reader, &mut sw, ep, None, &gate, &None).await
    });
    let mut req = vec![4, 1, 0, 80, 0, 0, 0, 1, b'u', b's', b'e', b'r', 0];
    req.extend_from_slice(b"unknown.i2p");
    req.push(0);
    client.write_all(&req).await.unwrap();
    let mut rep = [0u8; 8];
    client.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep, [0, 91, 0, 80, 0, 0, 0, 1]);
    task.await.unwrap().unwrap();
}

/// A destination inside its connect backoff is refused with a SOCKS error
/// code before any I2P stream is opened: the SOCKS socket is a fresh
/// connection from the point of view of the client, but it must not become a
/// fresh `SYN` towards a site that keeps swallowing them.
#[tokio::test]
async fn v5_refuses_a_destination_in_connect_backoff_without_a_stream() {
    let endpoint = Arc::new(Mutex::new(StreamingDestination::new()));
    let now = crate::destination::current_time_secs();
    let remote = i2p_core::destination::LocalDestination::generate();
    let lease = i2p_core::ls2::Lease2::new([9u8; 32], 0x7777, (now + 300) as u32);
    let ls2 = remote.build_ls2(&[lease], now as u32, 600).expect("ls2");
    let mut dcx =
        DestinationContext::new(i2p_core::destination::LocalDestination::generate());
    let hash = dcx.update_remote_leaseset(&ls2, now).expect("remote set");
    dcx.note_connect_failure(&hash);
    assert!(
        dcx.should_refuse_connect(&hash, crate::destination::current_time_secs())
            .is_some(),
        "the first failure opens a backoff window"
    );
    let dctx = Arc::new(Mutex::new(dcx));

    let lookup: LookupCb =
        Arc::new(move |name: &str| (name == "dest.i2p").then_some(ResolvedDest::Hash(hash)));
    let (server, mut client) = tokio::io::duplex(1024);
    let (sr, mut sw) = tokio::io::split(server);
    let mut reader = BufReader::new(sr);
    let ep = endpoint.clone();
    let task = tokio::spawn(async move {
        // The leading version byte has been consumed by the caller.
        let _version = read_u8(&mut reader).await.unwrap();
        let gate = StreamGate::new();
        handle_v5(
            &mut reader,
            &mut sw,
            ep,
            Some(lookup),
            None,
            "127.0.0.1:0",
            &gate,
            &Some(dctx),
            None,
        )
        .await
    });
    client.write_all(&[5, 1, 0]).await.unwrap(); // The greeting offers the no-auth method.
    let mut sel = [0u8; 2];
    client.read_exact(&mut sel).await.unwrap();
    assert_eq!(sel, [5, 0]);
    let mut req = vec![5, 1, 0, 3, 8];
    req.extend_from_slice(b"dest.i2p");
    req.extend_from_slice(&80u16.to_be_bytes());
    client.write_all(&req).await.unwrap();
    let mut rep = [0u8; 10];
    client.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[1], REP5_HOST_UNREACH, "a backed-off host is unreachable");
    task.await.unwrap().unwrap();
    assert_eq!(
        endpoint.lock().await.streams.len(),
        0,
        "the refusal must come before any stream is opened"
    );
}

/// A `429` cooldown learned while a SOCKS5 CONNECT sleeps in `pace_dial` must
/// stop the dial before any stream is opened.
#[tokio::test]
async fn v5_rechecks_the_429_cooldown_after_pacing() {
    let endpoint = Arc::new(Mutex::new(StreamingDestination::new()));
    let hash = [0x5au8; 32];
    let lookup: LookupCb =
        Arc::new(move |name: &str| (name == "dest.i2p").then_some(ResolvedDest::Hash(hash)));
    let gate = StreamGate::new();
    gate.note_answered(&hash);
    gate.delay_next_dial(&hash, std::time::Duration::from_millis(500));
    let before = gate.last_dial_ms(&hash);
    let gate_for_task = gate.clone();
    let (server, mut client) = tokio::io::duplex(1024);
    let (sr, mut sw) = tokio::io::split(server);
    let mut reader = BufReader::new(sr);
    let ep = endpoint.clone();
    let task = tokio::spawn(async move {
        let _version = read_u8(&mut reader).await.unwrap();
        handle_v5(
            &mut reader,
            &mut sw,
            ep,
            Some(lookup),
            None,
            "127.0.0.1:0",
            &gate_for_task,
            &None,
            None,
        )
        .await
    });
    client.write_all(&[5, 1, 0]).await.unwrap();
    let mut sel = [0u8; 2];
    client.read_exact(&mut sel).await.unwrap();
    assert_eq!(sel, [5, 0]);
    let mut req = vec![5, 1, 0, 3, 8];
    req.extend_from_slice(b"dest.i2p");
    req.extend_from_slice(&80u16.to_be_bytes());
    client.write_all(&req).await.unwrap();

    let mut reserved = false;
    for _ in 0..2_000 {
        if gate.last_dial_ms(&hash) != before {
            reserved = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
    assert!(reserved, "SOCKS5 request did not reach pace_dial");
    gate.note_throttled(&hash, 900);
    let mut rep = [0u8; 10];
    client.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[1], REP5_GENERAL_FAILURE);
    task.await.unwrap().unwrap();
    assert_eq!(
        endpoint.lock().await.streams.len(),
        0,
        "no stream may be opened after the cooldown appeared"
    );
}

/// Checks the same re-check after `pace_dial` for a SOCKS4a request.
#[tokio::test]
async fn v4_rechecks_the_429_cooldown_after_pacing() {
    let endpoint = Arc::new(Mutex::new(StreamingDestination::new()));
    let hash = [0x4au8; 32];
    let lookup: LookupCb =
        Arc::new(move |name: &str| (name == "dest.i2p").then_some(ResolvedDest::Hash(hash)));
    let gate = StreamGate::new();
    gate.note_answered(&hash);
    gate.delay_next_dial(&hash, std::time::Duration::from_millis(500));
    let before = gate.last_dial_ms(&hash);
    let gate_for_task = gate.clone();
    let (server, mut client) = tokio::io::duplex(1024);
    let (sr, mut sw) = tokio::io::split(server);
    let mut reader = BufReader::new(sr);
    let ep = endpoint.clone();
    let task = tokio::spawn(async move {
        let _version = read_u8(&mut reader).await.unwrap();
        handle_v4(&mut reader, &mut sw, ep, Some(lookup), &gate_for_task, &None).await
    });
    let mut req = vec![4, 1, 0, 80, 0, 0, 0, 1, b'u', b's', b'e', b'r', 0];
    req.extend_from_slice(b"dest.i2p");
    req.push(0);
    client.write_all(&req).await.unwrap();

    let mut reserved = false;
    for _ in 0..2_000 {
        if gate.last_dial_ms(&hash) != before {
            reserved = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
    assert!(reserved, "SOCKS4a request did not reach pace_dial");
    gate.note_throttled(&hash, 900);
    let mut rep = [0u8; 8];
    client.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[1], REP4_FAIL);
    task.await.unwrap().unwrap();
    assert_eq!(
        endpoint.lock().await.streams.len(),
        0,
        "no stream may be opened after the cooldown appeared"
    );
}

/// Exercises UDP request parsing: a nonzero FRAG, literal addresses, bad
/// lengths and unresolvable names drop the datagram, while a domain request
/// resolves and keeps its original header for replies.
#[test]
fn udp_request_parsing() {
    let lookup: LookupCb = Arc::new(|name: &str| {
        if name == "dest.i2p" {
            Some(ResolvedDest::Hash([7u8; 32]))
        } else {
            None
        }
    });
    let lookup = Some(lookup);

    // A valid request addresses dest.i2p on port 4321 with the payload "ping".
    let mut req = vec![0, 0, 0, 3, 8];
    req.extend_from_slice(b"dest.i2p");
    req.extend_from_slice(&4321u16.to_be_bytes());
    req.extend_from_slice(b"ping");
    let parsed = parse_udp_request(&req, &lookup).expect("valid request");
    assert_eq!(parsed.to_hash, [7u8; 32]);
    assert_eq!(parsed.to_port, 4321);
    assert_eq!(parsed.header, req[..15]);
    assert_eq!(parsed.payload_offset, 15);

    // A nonzero FRAG causes the datagram to be dropped.
    let mut frag = req.clone();
    frag[2] = 1;
    assert!(parse_udp_request(&frag, &lookup).is_none());
    // Nonzero reserved bytes cause the datagram to be dropped.
    let mut rsv = req.clone();
    rsv[1] = 0xFF;
    assert!(parse_udp_request(&rsv, &lookup).is_none());
    // A literal IPv4 address causes the datagram to be dropped, since it is not
    // routable inside I2P.
    assert!(parse_udp_request(&[0, 0, 0, 1, 1, 2, 3, 4, 0, 80], &lookup).is_none());
    // A literal IPv6 address is dropped as well.
    let mut v6 = vec![0, 0, 0, 4];
    v6.extend_from_slice(&[7u8; 16]);
    v6.extend_from_slice(&[0, 80]);
    assert!(parse_udp_request(&v6, &lookup).is_none());
    // A truncated domain name causes the datagram to be dropped.
    assert!(parse_udp_request(&[0, 0, 0, 3, 20, b'x'], &lookup).is_none());
    // A name that cannot be resolved causes the datagram to be dropped.
    let mut bad = vec![0, 0, 0, 3, 9];
    bad.extend_from_slice(b"unknown.i2p");
    bad.extend_from_slice(&80u16.to_be_bytes());
    assert!(parse_udp_request(&bad, &lookup).is_none());
}

/// Exercises UDP ASSOCIATE from end to end over a duplex control connection
/// and a fake router transport: the BND reply is checked, a client datagram
/// becomes an I2P send with the relay port as its I2P from-port, a second
/// local socket is dropped by the endpoint pinning, an injected reply becomes
/// a SOCKS-wrapped UDP response echoing the original header, and closing the
/// TCP connection closes the association and unregisters the receiver.
#[tokio::test]
async fn v5_udp_associate_relays_datagrams() {
    use std::sync::atomic::{AtomicBool, Ordering};

    type SentLog = Arc<StdMutex<Vec<([u8; 32], u16, u16, Vec<u8>)>>>;
    type ReceiverMap =
        Arc<StdMutex<HashMap<u16, Arc<dyn Fn(SocksInboundDatagram) + Send + Sync>>>>;
    let hash = [7u8; 32];
    let sent: SentLog = Arc::new(StdMutex::new(Vec::new()));
    let receivers: ReceiverMap = Arc::new(StdMutex::new(HashMap::new()));
    let unsubscribed = Arc::new(AtomicBool::new(false));
    // The association handle that each send receives must be live while the
    // control connection is open and cancelled once it ends.
    let seen_association: Arc<StdMutex<Option<super::UdpAssociation>>> =
        Arc::new(StdMutex::new(None));
    let hooks = SocksUdpHooks {
        from_hash: hash,
        send: {
            let sent = sent.clone();
            let seen_association = seen_association.clone();
            Arc::new(move |association, to, from_port, to_port, payload| {
                assert!(
                    !association.is_cancelled(),
                    "a live association must admit sends"
                );
                *seen_association.lock().expect("association") = Some(association.clone());
                sent.lock()
                    .expect("sent")
                    .push((to, from_port, to_port, payload));
                Ok(())
            })
        },
        subscribe: {
            let receivers = receivers.clone();
            let unsubscribed = unsubscribed.clone();
            Arc::new(move |port, cb| {
                receivers.lock().expect("receivers").insert(port, cb);
                let receivers = receivers.clone();
                let unsubscribed = unsubscribed.clone();
                Box::new(move || {
                    unsubscribed.store(true, Ordering::SeqCst);
                    receivers.lock().expect("receivers").remove(&port);
                })
            })
        },
    };
    let lookup: LookupCb = Arc::new(move |name: &str| {
        if name == "dest.i2p" {
            Some(ResolvedDest::Hash(hash))
        } else {
            None
        }
    });

    let endpoint = Arc::new(Mutex::new(StreamingDestination::new()));
    let (server, mut client) = tokio::io::duplex(4096);
    let (sr, mut sw) = tokio::io::split(server);
    let mut reader = BufReader::new(sr);
    let task = tokio::spawn(async move {
        let _version = read_u8(&mut reader).await.unwrap();
        let gate = StreamGate::new();
        handle_v5(
            &mut reader,
            &mut sw,
            endpoint,
            Some(lookup),
            Some(hooks),
            "127.0.0.1:0",
            &gate,
            &None,
            Some(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
        )
        .await
    });

    // The client sends the greeting and then UDP ASSOCIATE for 0.0.0.0:0.
    client.write_all(&[5, 1, 0]).await.unwrap();
    let mut sel = [0u8; 2];
    client.read_exact(&mut sel).await.unwrap();
    assert_eq!(sel, [5, 0]);
    client.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
    let mut rep = [0u8; 10];
    client.read_exact(&mut rep).await.unwrap();
    assert_eq!((rep[0], rep[1], rep[3]), (5, 0, ATYP_IPV4));
    let relay = SocketAddr::from((
        [rep[4], rep[5], rep[6], rep[7]],
        u16::from_be_bytes([rep[8], rep[9]]),
    ));

    // The receiver of the association registers a little while after the reply is sent.
    for _ in 0..200 {
        if receivers.lock().expect("receivers").contains_key(&relay.port()) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert!(receivers.lock().expect("receivers").contains_key(&relay.port()));

    // The client datagram becomes an I2P send whose from-port is the relay
    // port, so that replies route back to this association.
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut req = vec![0, 0, 0, 3, 8];
    req.extend_from_slice(b"dest.i2p");
    req.extend_from_slice(&4321u16.to_be_bytes());
    req.extend_from_slice(b"ping");
    udp.send_to(&req, relay).await.unwrap();
    let sent_now = loop {
        {
            let s = sent.lock().expect("sent");
            if !s.is_empty() {
                break s.clone();
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    };
    assert_eq!(sent_now.len(), 1);
    assert_eq!(sent_now[0].0, hash);
    assert_eq!(sent_now[0].1, relay.port());
    assert_eq!(sent_now[0].2, 4321);
    assert_eq!(sent_now[0].3, b"ping");

    // The first valid datagram pins the endpoint, so a second local socket,
    // with another source port, must not hijack the association.
    let hijack = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    hijack.send_to(&req, relay).await.unwrap();
    for _ in 0..20 {
        if sent.lock().expect("sent").len() > 1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert_eq!(
        sent.lock().expect("sent").len(),
        1,
        "a datagram from an unpinned endpoint must be dropped"
    );

    // An injected reply from dest.i2p:4321 becomes a SOCKS-wrapped UDP reply
    // to the client, headed by its original header. It must still reach the
    // pinned socket, meaning that `client_ep` was not overwritten by the
    // hijack attempt above.
    let cb = receivers
        .lock()
        .expect("receivers")
        .get(&relay.port())
        .cloned()
        .expect("association receiver");
    cb(SocksInboundDatagram {
        from_hash: hash,
        from_port: 4321,
        payload: b"pong".to_vec(),
    });
    let mut rbuf = [0u8; 128];
    let (n, _) = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        udp.recv_from(&mut rbuf),
    )
    .await
    .expect("relay reply timeout")
    .unwrap();
    assert_eq!(&rbuf[..15], &req[..15]);
    assert_eq!(&rbuf[15..n], b"pong");

    // Closing the TCP control connection ends the association and unregisters
    // its receiver.
    drop(client);
    task.await.unwrap().unwrap();
    assert!(unsubscribed.load(Ordering::SeqCst));
    assert!(!receivers.lock().expect("receivers").contains_key(&relay.port()));
    // It also cancels the association handle with which every queued send was
    // admitted, so a payload still waiting in a task is dropped instead of
    // being sent for a client that is gone.
    let association = seen_association
        .lock()
        .expect("association")
        .clone()
        .expect("the send received the association");
    assert!(
        association.is_cancelled(),
        "closing the control connection must cancel its sends"
    );
}

/// A SOCKS `CONNECT` is a transparent tunnel, so the SYN must leave before
/// the client sends its first byte; a server-first service would otherwise
/// wait forever.
#[tokio::test]
async fn v5_connect_starts_the_handshake_before_the_client_payload() {
    use i2p_streaming::stream::StreamStatus;

    let endpoint = Arc::new(Mutex::new(StreamingDestination::new()));
    let hash = [0x42u8; 32];
    let lookup: LookupCb = Arc::new(move |name: &str| {
        (name == "dest.i2p").then_some(ResolvedDest::Hash(hash))
    });
    let (server, mut client) = tokio::io::duplex(4096);
    let (sr, mut sw) = tokio::io::split(server);
    let mut reader = BufReader::new(sr);
    let ep = endpoint.clone();
    let task = tokio::spawn(async move {
        // The caller has already consumed the version byte, so this task starts at the greeting.
        let _version = read_u8(&mut reader).await.unwrap();
        let gate = StreamGate::new();
        handle_v5(
            &mut reader,
            &mut sw,
            ep,
            Some(lookup),
            None,
            "127.0.0.1:0",
            &gate,
            &None,
            None,
        )
        .await
    });

    client.write_all(&[5, 1, 0]).await.unwrap();
    let mut sel = [0u8; 2];
    client.read_exact(&mut sel).await.unwrap();
    assert_eq!(sel, [5, 0]);

    let mut request = vec![5, 1, 0, ATYP_DNS, 8];
    request.extend_from_slice(b"dest.i2p");
    request.extend_from_slice(&80u16.to_be_bytes());
    client.write_all(&request).await.unwrap();
    let mut rep = [0u8; 10];
    client.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep, [5, 0, 0, 1, 0, 0, 0, 0, 0, 0], "CONNECT accepted");

    // The client has not yet sent a byte into the tunnel; the SYN leaves from
    // the coalescing window, so it takes a tick of the endpoint to appear.
    let sd = endpoint.lock().await;
    let stream = sd.streams.values().next().cloned().expect("stream");
    drop(sd);
    let mut connecting = false;
    for _ in 0..200 {
        {
            let mut ep = endpoint.lock().await;
            ep.tick();
        }
        {
            let st = stream.lock().expect("stream");
            connecting = st.status == StreamStatus::Connecting;
            if connecting {
                assert_eq!(st.send_buffer.size(), 0, "the SOCKS client sent nothing");
                assert_eq!(st.num_sent_packets, 1, "exactly one SYN left");
            }
        }
        if connecting {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert!(connecting, "open() must emit the SYN before the client speaks");

    task.abort();
}

/// In the second stage SOCKS5 routes clearnet domains and literal IPv4 targets
/// through a configured I2P outproxy, over either HTTP CONNECT or `socks5://`.
#[tokio::test]
async fn v5_outproxy_routes_clearnet_via_http_connect_and_socks5() {
    use i2p_core::destination::LocalDestination;

    async fn run_case(scheme_prefix: &str, expect_http_connect: bool) {
        let client_dest = LocalDestination::generate();
        let outproxy_dest = LocalDestination::generate();
        let client_hash = *client_dest.ident_hash();
        let outproxy_hash = *outproxy_dest.ident_hash();
        let outproxy_b32 = crate::b32_address(&outproxy_hash);
        let ids: i2p_streaming::stream::RemoteIdentityMap = Default::default();
        {
            let mut map = ids.lock().unwrap();
            map.insert(client_hash, client_dest.identity.to_bytes());
            map.insert(outproxy_hash, outproxy_dest.identity.to_bytes());
        }

        let mut client_sd = StreamingDestination::new();
        client_sd.set_local_identity(
            client_dest.identity.to_bytes(),
            client_dest.signing_key.to_bytes().to_vec(),
        );
        client_sd.set_remote_identity_source(ids.clone());
        let client_ep = Arc::new(Mutex::new(client_sd));
        let mut outproxy_sd = StreamingDestination::new();
        outproxy_sd.set_local_identity(
            outproxy_dest.identity.to_bytes(),
            outproxy_dest.signing_key.to_bytes().to_vec(),
        );
        outproxy_sd.set_remote_identity_source(ids);
        let outproxy_ep = Arc::new(Mutex::new(outproxy_sd));

        // An in-process pump carries streaming packets between `client_ep` and `outproxy_ep`.
        let c_wire = client_ep.clone();
        let o_wire = outproxy_ep.clone();
        let c_out = client_ep.lock().await.outbox();
        let o_out = outproxy_ep.lock().await.outbox();
        let wire_task = tokio::spawn(async move {
            loop {
                {
                    c_wire.lock().await.tick();
                }
                {
                    o_wire.lock().await.tick();
                }
                let c_pkts: Vec<_> = {
                    let mut q = c_out.lock().unwrap();
                    q.drain(..).map(|p| p.bytes).collect()
                };
                if !c_pkts.is_empty() {
                    let mut o = o_wire.lock().await;
                    for pkt in c_pkts {
                        o.handle_data_message_payload(&pkt, &client_hash);
                    }
                }
                let o_pkts: Vec<_> = {
                    let mut q = o_out.lock().unwrap();
                    q.drain(..).map(|p| p.bytes).collect()
                };
                if !o_pkts.is_empty() {
                    let mut c = c_wire.lock().await;
                    for pkt in o_pkts {
                        c.handle_data_message_payload(&pkt, &outproxy_hash);
                    }
                }
                tokio::time::sleep(std::time::Duration::from_millis(2)).await;
            }
        });

        // A mock outproxy server answers over I2P streaming.
        let o_srv = outproxy_ep.clone();
        let srv_task = tokio::spawn(async move {
            let stream = loop {
                if let Some(s) = o_srv.lock().await.accept_incoming() {
                    break s;
                }
                tokio::time::sleep(std::time::Duration::from_millis(2)).await;
            };
            let mut buf = [0u8; 2048];
            if expect_http_connect {
                let mut head = Vec::new();
                loop {
                    let n = stream.lock().map(|mut s| s.read_some(&mut buf)).unwrap_or(0);
                    if n > 0 {
                        head.extend_from_slice(&buf[..n]);
                        if head.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(2)).await;
                }
                assert!(
                    String::from_utf8_lossy(&head).starts_with("CONNECT 1.1.1.1:443 HTTP/1.1"),
                    "unexpected CONNECT head: {}",
                    String::from_utf8_lossy(&head)
                );
                stream
                    .lock()
                    .unwrap()
                    .send(b"HTTP/1.1 200 Connection established\r\n\r\n");
            } else {
                // The upstream SOCKS5 server expects the greeting `[5, 1, 0]` and then a CONNECT request.
                let mut acc = Vec::new();
                while acc.len() < 3 {
                    let n = stream.lock().map(|mut s| s.read_some(&mut buf)).unwrap_or(0);
                    if n > 0 {
                        acc.extend_from_slice(&buf[..n]);
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(2)).await;
                }
                assert_eq!(&acc[..3], &[5, 1, 0]);
                stream.lock().unwrap().send(&[5, 0]);
                let mut req = acc[3..].to_vec();
                while req.len() < 10 {
                    let n = stream.lock().map(|mut s| s.read_some(&mut buf)).unwrap_or(0);
                    if n > 0 {
                        req.extend_from_slice(&buf[..n]);
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(2)).await;
                }
                assert_eq!(&req[..4], &[5, 1, 0, ATYP_IPV4]);
                assert_eq!(&req[4..8], &[1, 1, 1, 1]);
                assert_eq!(&req[8..10], &443u16.to_be_bytes());
                stream
                    .lock()
                    .unwrap()
                    .send(&[5, 0, 0, ATYP_IPV4, 0, 0, 0, 0, 0, 0]);
            }
            // The server echoes a single payload chunk back to the client.
            loop {
                let n = stream.lock().map(|mut s| s.read_some(&mut buf)).unwrap_or(0);
                if n > 0 {
                    let mut s = stream.lock().unwrap();
                    s.send(&buf[..n]);
                    s.close();
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(2)).await;
            }
        });

        let outproxies = crate::http_proxy::parse_outproxies(
            &format!("{scheme_prefix}{outproxy_b32}"),
            OutproxyScheme::Http,
        );
        let (server, mut client) = tokio::io::duplex(4096);
        let (sr, mut sw) = tokio::io::split(server);
        let mut reader = BufReader::new(sr);
        let task = tokio::spawn(async move {
            let _version = read_u8(&mut reader).await.unwrap();
            let gate = StreamGate::new();
            handle_v5_with_routing(
                &mut reader,
                &mut sw,
                client_ep,
                None,
                None,
                "127.0.0.1:0",
                &gate,
                &None,
                None,
                &outproxies,
                &None,
            )
            .await
        });

        client.write_all(&[5, 1, 0]).await.unwrap();
        let mut sel = [0u8; 2];
        client.read_exact(&mut sel).await.unwrap();
        assert_eq!(sel, [5, 0]);

        // A literal IPv4 request for 1.1.1.1:443 is routed through the outproxy.
        let mut req = vec![5, 1, 0, ATYP_IPV4, 1, 1, 1, 1];
        req.extend_from_slice(&443u16.to_be_bytes());
        client.write_all(&req).await.unwrap();
        let mut rep = [0u8; 10];
        client.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[0], 5);
        assert_eq!(rep[1], REP5_OK, "expected SOCKS5 OK via outproxy");

        client.write_all(b"hi-clearnet").await.unwrap();
        let mut echo = [0u8; 11];
        client.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"hi-clearnet");

        drop(client);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), task).await;
        srv_task.abort();
        wire_task.abort();
    }

    run_case("http://", true).await;
    run_case("socks5://", false).await;
}
