use super::*;
use std::sync::atomic::{AtomicU32, Ordering};

/// A name whose ELS2 is still being fetched must be **waited for** rather
/// than treated as unknown; the older behaviour answered
/// `cannot resolve subscription host stats.i2p` while the very same name
/// resolved for the proxy a few seconds later, as observed on 2026-11-28.
#[tokio::test]
async fn a_pending_subscription_host_is_waited_for() {
    let calls = Arc::new(AtomicU32::new(0));
    let counter = calls.clone();
    let lookup: i2p_client::LookupCb = Arc::new(move |_host: &str| {
        if counter.fetch_add(1, Ordering::SeqCst) == 0 {
            Some(i2p_client::ResolvedDest::Pending)
        } else {
            Some(i2p_client::ResolvedDest::Hash([5u8; 32]))
        }
    });
    let hash = resolve_subscription_host(&lookup, "stats.i2p")
        .await
        .expect("a pending name resolves once the lookup lands");
    assert_eq!(hash, [5u8; 32]);
    assert!(
        calls.load(Ordering::SeqCst) >= 2,
        "the resolver must poll while the name is pending"
    );
}

/// A truly unknown name still fails at once, for waiting 60 s on the chance
/// of a typo would hold up the whole round.
#[tokio::test]
async fn an_unknown_subscription_host_fails_fast() {
    let lookup: i2p_client::LookupCb = Arc::new(|_host: &str| None);
    let started = std::time::Instant::now();
    assert!(resolve_subscription_host(&lookup, "nope.i2p").await.is_err());
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "unknown names must not wait"
    );
}

/// Only an interrupted transfer is worth a second stream; a throttle or an
/// HTTP error must remain on the caller's cooldown path.
#[test]
fn only_interrupted_transfers_are_retried() {
    assert!(retryable_fetch_error(&anyhow!("truncated HTTP response")));
    assert!(retryable_fetch_error(&anyhow!("subscription fetch timed out")));
    assert!(!retryable_fetch_error(&anyhow!(
        "subscription fetch returned HTTP 404"
    )));
    assert!(!retryable_fetch_error(&anyhow!(
        "cannot resolve subscription host x.i2p"
    )));
}

/// A subscription fetch that times out must leave its stream in a terminal state,
/// since `stream_reapable` collects only such streams; the old code returned
/// straight out of the loop while the stream was still `Connecting`.
#[tokio::test(start_paused = true)]
async fn a_timed_out_fetch_resets_its_stream() {
    let streaming: SharedStreaming = Arc::new(tokio::sync::Mutex::new(
        i2p_streaming::StreamingDestination::new(),
    ));
    let started = tokio::time::Instant::now();
    let err = match eepget_once(
        &streaming,
        [0x41u8; 32],
        80,
        "/hosts.txt",
        "subs.i2p",
        "http://subs.i2p/hosts.txt",
        None,
        None,
    )
    .await
    {
        Ok(_) => panic!("a peer that never answers must time out"),
        Err(e) => e,
    };
    assert!(err.to_string().contains("timed out"), "{err}");
    assert!(
        started.elapsed() >= Duration::from_secs(FETCH_TIMEOUT_SECS),
        "the deadline, not an earlier error, must end the fetch"
    );
    let endpoint = streaming.lock().await;
    let stream = endpoint
        .streams
        .values()
        .next()
        .cloned()
        .expect("the fetch opened a stream");
    drop(endpoint);
    let status = stream.lock().expect("stream").status;
    assert!(
        status.is_terminal(),
        "a timed-out fetch must reset its stream, got {status:?}"
    );
}

/// A completed subscription fetch must end with a terminal stream, not the eternal
/// `Open` one the reaper cannot collect, and its request must not fingerprint the
/// router by sending `i2p-rs-addressbook/0.1` plus `Accept: */*`; instead it
/// follows the wire convention of `MYOB/6.66 (AN/ON)` and no `Accept` at all.
#[tokio::test]
async fn a_fetched_hosts_file_closes_its_stream_and_sends_the_myob_user_agent() {
    let client: SharedStreaming = Arc::new(tokio::sync::Mutex::new(
        i2p_streaming::StreamingDestination::new(),
    ));
    let mut server = i2p_streaming::StreamingDestination::new();
    // Both ends carry identities of their own, so the SYN must name its
    // authenticated sender in, requires.
    let client_id = i2p_core::destination::LocalDestination::generate();
    let server_id = i2p_core::destination::LocalDestination::generate();
    client.lock().await.set_local_identity(
        client_id.identity.to_bytes(),
        client_id.signing_key.to_bytes().to_vec(),
    );
    server.set_local_identity(
        server_id.identity.to_bytes(),
        server_id.signing_key.to_bytes().to_vec(),
    );
    let client_hash = *client_id.ident_hash();
    let server_hash = *server_id.ident_hash();
    let body: &[u8] = b"example.i2p=5555555555555555555555555555555555555555555555555555555555555555.b32.i2p\n";
    let fetch = tokio::spawn({
        let client = client.clone();
        async move {
            eepget_once(
                &client,
                server_hash,
                80,
                "/hosts.txt",
                "subs.i2p",
                "http://subs.i2p/hosts.txt",
                None,
                None,
            )
            .await
        }
    });
    let mut request: Vec<u8> = Vec::new();
    let mut responded = false;
    let mut server_stream: Option<Arc<StdMutex<Stream>>> = None;
    let mut client_stream: Option<Arc<StdMutex<Stream>>> = None;
    let started = std::time::Instant::now();
    while !fetch.is_finished() {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "the fetch stalled; request so far: {}",
            String::from_utf8_lossy(&request)
        );
        for p in client.lock().await.drain_outbound() {
            server.handle_data_message_payload(&p.bytes, &client_hash);
        }
        if client_stream.is_none() {
            client_stream = client.lock().await.streams.values().next().cloned();
        }
        if server_stream.is_none() {
            server_stream = server.accept_incoming();
        }
        if let Some(s) = &server_stream {
            let mut chunk = [0u8; 4096];
            let n = s.lock().expect("server stream").read_some(&mut chunk);
            request.extend_from_slice(&chunk[..n]);
            if !responded && find_subslice(&request, b"\r\n\r\n").is_some() {
                responded = true;
                let mut st = s.lock().expect("server stream");
                st.send(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n");
                st.send(body);
                st.close();
            }
        }
        for p in server.drain_outbound() {
            client
                .lock()
                .await
                .handle_data_message_payload(&p.bytes, &server_hash);
        }
        client.lock().await.tick();
        server.tick();
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    let outcome = fetch.await.expect("fetch task").expect("a 200 OK fetch");
    match outcome {
        FetchOutcome::Fetched { body: got, .. } => {
            assert_eq!(got, body, "the body must arrive whole")
        }
        _ => panic!("expected a fetched body"),
    }
    let head = String::from_utf8_lossy(&request);
    assert!(
        head.contains("User-Agent: MYOB/6.66 (AN/ON)"),
        "request head: {head}"
    );
    assert!(
        !head.contains("Accept:"),
        "the address-book fingerprint must be gone: {head}"
    );
    let stream = client_stream.expect("the fetch opened a stream");
    let status = stream.lock().expect("client stream").status;
    assert!(status.is_terminal(), "the fetch left its stream {status:?}");
}

fn temp_book_dir() -> PathBuf {
    static SEQ: AtomicU32 = AtomicU32::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("i2p_ab_test_{}_{}", std::process::id(), n));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join(SUBDIR)).unwrap();
    dir
}

fn test_destination(seed: u8) -> (IdentityEx, String) {
    let signing = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
    let crypto = [seed ^ 0x55; 32];
    let ident = IdentityEx::new_ed25519_x25519(&crypto, &signing.verifying_key().to_bytes());
    let b64 = i2p_core::i2p_base64::encode(ident.to_bytes());
    (ident, b64)
}

/// A console deletion, or a hand edit of `deleted.txt`, must take effect
/// without any hosts file being touched; because the watcher compares the
/// mtime of `deleted.txt` as well, the deleted name slips out of the live
/// map.
#[test]
fn deleted_txt_edit_triggers_a_reload() {
    let dir = temp_book_dir();
    let book = AddressBook::new(dir.clone());
    let (_, b64) = test_destination(7);
    std::fs::write(dir.join("hosts.txt"), format!("keep.i2p={b64}\n")).unwrap();
    std::fs::write(dir.join("deleted.txt"), "").unwrap();
    assert_eq!(book.load(), 1);
    assert!(!book.reload_if_changed(), "nothing changed yet");

    std::fs::write(dir.join("deleted.txt"), "keep.i2p\n").unwrap();
    // File systems differ in the granularity of their timestamps, so the edit
    // is made unmistakably newer than the moment `load` recorded.
    let f = std::fs::OpenOptions::new()
        .write(true)
        .open(dir.join("deleted.txt"))
        .unwrap();
    f.set_modified(SystemTime::now() + std::time::Duration::from_secs(5))
        .unwrap();
    assert!(book.reload_if_changed(), "deleted.txt change must reload");
    assert_eq!(book.len(), 0, "the deleted name is gone");
}

#[test]
fn parse_hosts_txt_semantics() {
    let (ident, b64) = test_destination(1);
    let content = format!(
        "# comment\n; also comment\n\
         MySite.i2p={b64}   # inline comment\n\
         alias.i2p=MySite.i2p\n\
         jump.b32.i2p={b64}\n\
         badline\n\
         noti2p.example={b64}\n\
         empty.i2p=\n\
         dup.i2p={b64}\n\
         dup.i2p=other.i2p\n"
    );
    let entries = parse_hosts_txt(&content);
    // `mysite`, `alias` and `dup` make three entries, while the b32 key, the
    // name outside `.i2p` and the empty line are all skipped.
    assert_eq!(entries.len(), 3, "{entries:?}");
    match &entries[0] {
        (name, EntryValue::Destination(d)) => {
            assert_eq!(name, "mysite.i2p");
            assert_eq!(d.ident_hash(), ident.ident_hash());
        }
        other => panic!("unexpected {other:?}"),
    }
    match &entries[1] {
        (name, EntryValue::Alias(a)) => {
            assert_eq!(name, "alias.i2p");
            assert_eq!(a, "mysite.i2p");
        }
        other => panic!("unexpected {other:?}"),
    }
    // Within one file the last duplicate wins, in the manner of a map whose
    // final write takes precedence, so the line `dup.i2p=other.i2p` shadows the
    // earlier destination value.
    match &entries[2] {
        (name, EntryValue::Alias(a)) => {
            assert_eq!(name, "dup.i2p");
            assert_eq!(a, "other.i2p");
        }
        other => panic!("unexpected {other:?}"),
    }
    // A base64 value too short to pass the reference length gate is not a
    // destination, and so the line falls through to being skipped just as a
    // line without `.i2p` would be.
    let short_b64 = i2p_core::i2p_base64::encode([0u8; 64]);
    let content = format!("short.i2p={short_b64}\n");
    assert!(parse_hosts_txt(&content).is_empty());
}

#[test]
fn resolve_priority_aliases_and_fallbacks() {
    let dir = temp_book_dir();
    let (_ident_a, b64_a) = test_destination(2);
    let (ident_b, b64_b) = test_destination(3);
    // `published.txt` holds a subscription entry and one more that the local
    // file overrides.
    std::fs::write(
        dir.join("published.txt"),
        format!("sub.i2p={b64_a}\nboth.i2p={b64_a}\n"),
    )
    .unwrap();
    std::fs::write(
        dir.join("hosts.txt"),
        format!(
            "both.i2p={b64_b}\nAlias.i2p=BOTH.i2p\nlink.i2p=some.b32.i2p\nwww.i2p={b64_a}\n"
        ),
    )
    .unwrap();
    let book = AddressBook::new(dir);
    assert_eq!(book.load(), 5);

    // The local file takes precedence over the published one.
    match book.resolve("both.i2p") {
        Some(Resolved::Destination(d)) => assert_eq!(d.ident_hash(), ident_b.ident_hash()),
        _ => panic!("both.i2p must resolve"),
    }
    // Lookup is case-insensitive and follows the alias chain from `alias.i2p` to
    // `both.i2p` and then to the local destination.
    match book.resolve("alias.i2p") {
        Some(Resolved::Destination(d)) => assert_eq!(d.ident_hash(), ident_b.ident_hash()),
        _ => panic!("alias.i2p must resolve"),
    }
    // An alias that points outside the book is handed back as a name for the
    // caller to continue resolving.
    match book.resolve("link.i2p") {
        Some(Resolved::Name(n)) => assert_eq!(n, "some.b32.i2p"),
        _ => panic!("link.i2p must hand back a name"),
    }
    // The `www.` fallback turns the name `www.www.i2p` into `www.i2p`.
    match book.resolve("www.www.i2p") {
        Some(Resolved::Destination(_)) => {}
        _ => panic!("www fallback must resolve"),
    }
    // For a name the book does not know, it offers no opinion at all.
    assert!(book.resolve("unknown.i2p").is_none());
}

#[test]
fn merge_newer_fetch_wins_and_delete_local_removes() {
    let dir = temp_book_dir();
    let (ident_a, b64_a) = test_destination(4);
    let (ident_b, b64_b) = test_destination(5);
    let book = AddressBook::new(dir.clone());
    book.load();
    // The older subscription maps `dup.i2p` to `ident_a`, while the newer
    // subscription maps it to `ident_b`.
    let sub1 = format!("dup.i2p={b64_a}\nold.i2p={b64_a}\n");
    let sub2 = format!("dup.i2p={b64_b}\nnew.i2p={b64_b}\n");
    let names = book
        .merge_subscriptions(&[(100, sub1), (200, sub2)])
        .unwrap();
    assert_eq!(names, 3);
    match book.resolve("dup.i2p") {
        Some(Resolved::Destination(d)) => assert_eq!(d.ident_hash(), ident_b.ident_hash()),
        _ => panic!("dup.i2p must resolve"),
    }
    // A local name overrides the subscription entry, and deleting that local
    // name restores the value the subscription gave.
    std::fs::write(dir.join("hosts.txt"), format!("local.i2p={b64_a}\n")).unwrap();
    book.load();
    assert_eq!(book.len(), 4);
    match book.resolve("local.i2p") {
        Some(Resolved::Destination(d)) => assert_eq!(d.ident_hash(), ident_a.ident_hash()),
        _ => panic!("local.i2p must resolve"),
    }
    std::fs::write(dir.join("hosts.txt"), "").unwrap();
    book.load();
    assert_eq!(book.len(), 3);
    assert!(book.resolve("local.i2p").is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn parse_subscriptions_lines() {
    // Faithful to the reference subscription parser: every non-empty,
    // non-comment line is taken as a location, and validation happens only at
    // fetch time.
    let content = "# just a comment\nhttp://a.i2p/hosts.txt\n\n  http://b.i2p/x.txt  # trailing\nnot a url\n";
    let urls = parse_subscriptions_txt(content);
    assert_eq!(
        urls,
        vec!["http://a.i2p/hosts.txt", "http://b.i2p/x.txt", "not a url"]
    );
}

#[test]
fn url_parsing() {
    assert_eq!(
        parse_url("http://host.i2p/hosts.txt").unwrap(),
        ("host.i2p".to_string(), 80, "/hosts.txt".to_string())
    );
    assert_eq!(
        parse_url("http://host.i2p:8080").unwrap(),
        ("host.i2p".to_string(), 8080, "/".to_string())
    );
    assert!(parse_url("https://host.i2p/").is_err());
    assert!(parse_url("host.i2p/x").is_err());
}

#[test]
fn http_response_content_length() {
    let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nETag: \"x\"\r\n\r\nhelloEXTRA";
    let resp = try_parse_http_response(raw, false).unwrap().unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, b"hello");
    assert_eq!(resp.headers.get("etag").unwrap(), "\"x\"");
    // Headers alone leave the response incomplete until more bytes arrive or
    // the end of the stream is reached.
    let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhel";
    assert!(try_parse_http_response(raw, false).unwrap().is_none());
    let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhel";
    assert!(try_parse_http_response(raw, true).unwrap().is_none());
}

/// On live92, `stats.i2p` answered `429` to the address book for hours; a
/// throttle response must therefore surface as `RateLimited`, with the
/// server's `Retry-After` parsed, rather than as a generic error, so that the
/// fetch loop backs off for hours instead of retrying a few minutes later
/// and refreshing the per-destination penalty.
#[test]
fn throttle_response_is_reported_as_rate_limited() {
    let raw = b"HTTP/1.1 429 Denied\r\nRetry-After: 900\r\nContent-Length: 0\r\n\r\n";
    let resp = try_parse_http_response(raw, false).unwrap().unwrap();
    match finish_fetch(resp) {
        Ok(FetchOutcome::RateLimited {
            status,
            retry_after_secs,
        }) => {
            assert_eq!(status, 429);
            assert_eq!(retry_after_secs, Some(900));
        }
        _ => panic!("429 must map to RateLimited"),
    }
    // A `503` carrying a date-form `Retry-After` still counts as a throttle.
    let raw = b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: Wed, 21 Oct 2026 07:28:00 GMT\r\nContent-Length: 0\r\n\r\n";
    let resp = try_parse_http_response(raw, false).unwrap().unwrap();
    match finish_fetch(resp) {
        Ok(FetchOutcome::RateLimited {
            status,
            retry_after_secs,
        }) => {
            assert_eq!(status, 503);
            assert_eq!(retry_after_secs, None, "date form is ignored");
        }
        _ => panic!("503 must map to RateLimited"),
    }
    // A plain client error remains an error, being either our own mistake or a
    // bad URL.
    let raw = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
    let resp = try_parse_http_response(raw, false).unwrap().unwrap();
    assert!(finish_fetch(resp).is_err());
}

#[test]
fn throttle_cooldown_escalates_and_has_a_floor() {
    // On the first hit the cooldown is the six-hour base, even though the
    // server asked for 900 s.
    assert_eq!(throttle_cooldown(1, Some(900)), THROTTLE_COOLDOWN_BASE_SECS);
    // A `Retry-After` longer than the base wins out over it.
    assert_eq!(throttle_cooldown(1, Some(20 * 3600)), 20 * 3600);
    // Repeated hits double the wait to 12 h and then meet the 24 h cap.
    assert_eq!(throttle_cooldown(2, None), 12 * 3600);
    assert_eq!(throttle_cooldown(3, None), THROTTLE_COOLDOWN_MAX_SECS);
    assert_eq!(throttle_cooldown(9, None), THROTTLE_COOLDOWN_MAX_SECS);
    // The cooldown never drops below its floor.
    assert_eq!(throttle_cooldown(1, None), THROTTLE_COOLDOWN_MIN_SECS.max(THROTTLE_COOLDOWN_BASE_SECS));
}

/// A meta file written by an older build carries no cooldown fields, yet it
/// must still load with defaults, and a cooldown must survive a save and
/// load round trip, since the whole point is that a restart cannot bypass
/// it.
#[test]
fn sub_meta_cooldown_round_trips_and_old_files_load() {
    let old = br#"{"url":"http://stats.i2p/cgi-bin/newhosts.txt","etag":null,"last_modified":null,"fetched_secs":5}"#;
    let meta: SubMeta = serde_json::from_slice(old).unwrap();
    assert_eq!(meta.cooldown_until_secs, 0);
    assert_eq!(meta.throttle_hits, 0);

    let meta = SubMeta {
        url: "http://stats.i2p/cgi-bin/newhosts.txt".to_string(),
        etag: None,
        last_modified: None,
        fetched_secs: 5,
        cooldown_until_secs: 1_800_000_000,
        throttle_hits: 2,
    };
    let raw = serde_json::to_vec(&meta).unwrap();
    let back: SubMeta = serde_json::from_slice(&raw).unwrap();
    assert_eq!(back.cooldown_until_secs, 1_800_000_000);
    assert_eq!(back.throttle_hits, 2);
}

#[test]
fn http_response_chunked_and_304() {
    let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
    let resp = try_parse_http_response(raw, false).unwrap().unwrap();
    assert_eq!(resp.body, b"hello world");
    // A partial chunk leaves the parse incomplete, returning `None`.
    let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel";
    assert!(try_parse_http_response(raw, false).unwrap().is_none());
    assert!(try_parse_http_response(raw, true).is_err());
    // A `304` has no body at all and completes at once.
    let raw = b"HTTP/1.1 304 Not Modified\r\nETag: \"y\"\r\n\r\n";
    let resp = try_parse_http_response(raw, false).unwrap().unwrap();
    assert_eq!(resp.status, 304);
    assert!(resp.body.is_empty());
}

#[test]
fn http_response_gzip() {
    use flate2::write::GzEncoder;
    use std::io::Write;
    let mut enc = GzEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(b"name.i2p=xyz").unwrap();
    let gz = enc.finish().unwrap();
    let mut raw = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: ".to_vec();
    raw.extend_from_slice(gz.len().to_string().as_bytes());
    raw.extend_from_slice(b"\r\n\r\n");
    raw.extend_from_slice(&gz);
    let resp = try_parse_http_response(&raw, false).unwrap().unwrap();
    assert_eq!(resp.body, b"name.i2p=xyz");
}

/// Regression guarded a gzip bomb must be rejected while it is inflating, not after
/// it has already expanded beyond the fetch cap.
#[test]
fn http_response_gzip_bomb_is_rejected() {
    use flate2::write::GzEncoder;
    use std::io::Write;
    let mut enc = GzEncoder::new(Vec::new(), flate2::Compression::best());
    enc.write_all(&vec![0u8; MAX_FETCH_BYTES + 1]).unwrap();
    let gz = enc.finish().unwrap();
    assert!(gz.len() < MAX_FETCH_BYTES); // Tiny on the wire, the bomb carries far more than it seems.
    let mut raw = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: ".to_vec();
    raw.extend_from_slice(gz.len().to_string().as_bytes());
    raw.extend_from_slice(b"\r\n\r\n");
    raw.extend_from_slice(&gz);
    assert!(try_parse_http_response(&raw, true).is_err());
}

/// Jump-link bookkeeping: the reference address-book operations insert an
/// address into the local `hosts.txt` and tell whether a name already maps
/// to a target, and the proxy's address-helper flow relies on that.
#[test]
fn insert_address_writes_local_hosts_and_matches() {
    let dir = temp_book_dir();
    let book = AddressBook::new(dir.clone());
    let (_ident, b64) = test_destination(7);
    let b32 = format!(
        "{}.b32.i2p",
        i2p_core::blinding::base32_encode(&[0x11u8; 32])
    );

    assert!(book.insert_address("myhost.i2p", &b64));
    assert!(book.insert_address("alias.i2p", &b32.to_uppercase()));
    // Malformed values and `.b32.i2p` keys are refused, as the published
    // address-book rules require.
    assert!(!book.insert_address("bad.i2p", "not-a-destination"));
    assert!(!book.insert_address("x.b32.i2p", &b64));
    assert!(!book.insert_address("nope", &b64)); // A key must contain `.i2p` to be accepted.

    // The insert reloads the map, so resolution works right away.
    assert!(book.known("myhost.i2p"));
    assert!(matches!(
        book.resolve("myhost.i2p"),
        Some(Resolved::Destination(_))
    ));
    // A record matches the same target and refuses any other.
    assert!(book.record_matches("myhost.i2p", &b64));
    assert!(!book.record_matches(
        "myhost.i2p",
        &i2p_core::i2p_base64::encode([0x22u8; 32])
    ));
    assert!(book.record_matches("alias.i2p", &b32.to_uppercase()));

    // Inserting the name again replaces its line instead of duplicating it.
    let (_ident_b, b64_b) = test_destination(9);
    assert!(book.insert_address("myhost.i2p", &b64_b));
    let content = std::fs::read_to_string(dir.join("hosts.txt")).unwrap();
    assert_eq!(content.matches("myhost.i2p=").count(), 1);
    assert!(book.record_matches("myhost.i2p", &b64_b));
    assert!(!book.record_matches("myhost.i2p", &b64));
}

/// The semantics of the reference deleted-hosts list: entries in
/// `deleted.txt`, whether names or globs, filter every source; an explicit
/// add lifts the ban; and a console remove writes the ban down so that
/// subscriptions cannot resurrect the name.
#[test]
fn deleted_hosts_filter_insert_remove() {
    let dir = temp_book_dir();
    let (_i1, b64) = test_destination(11);
    let (_i2, b64_b) = test_destination(12);
    std::fs::write(
        dir.join("hosts.txt"),
        format!("gone.i2p={b64}\nkeep.i2p={b64}\nnode.example.i2p={b64_b}\n"),
    )
    .unwrap();
    std::fs::write(
        dir.join("deleted.txt"),
        "# ban list\ngone.i2p\n*.example.i2p\n",
    )
    .unwrap();
    let book = AddressBook::new(dir.clone());
    assert_eq!(book.load(), 1); // Only `keep.i2p` survives the filter.
    assert!(!book.known("gone.i2p"));
    assert!(!book.known("node.example.i2p"));
    assert!(book.known("keep.i2p"));

    assert!(deleted_match("*.example.i2p", "node.example.i2p"));
    assert!(!deleted_match("*.example.i2p", "example.i2p"));
    assert!(deleted_match("gone.i2p", "gone.i2p"));
    assert!(!deleted_match("gone.i2p", "notgone.i2p"));

    // Inserting the name explicitly lifts the ban again.
    assert!(book.insert_address("gone.i2p", &b64));
    assert!(book.known("gone.i2p"));
    let deleted = std::fs::read_to_string(dir.join("deleted.txt")).unwrap();
    assert!(!deleted.lines().any(|l| l == "gone.i2p"));

    // A console removal writes the ban and clears the local entry at the same
    // time.
    assert!(book.remove_address("keep.i2p"));
    assert!(!book.known("keep.i2p"));
    let deleted = std::fs::read_to_string(dir.join("deleted.txt")).unwrap();
    assert!(deleted.lines().any(|l| l == "keep.i2p"));
}
