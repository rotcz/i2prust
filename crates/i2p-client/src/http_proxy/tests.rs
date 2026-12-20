use super::*;
use i2p_streaming::stream::StreamStatus;
use tokio::io::AsyncReadExt;

/// The two budgets divide at the first delivered byte, and neither of them cuts short a
/// transfer that keeps producing bytes.
#[test]
fn inactivity_picks_the_right_budget() {
    let secs = std::time::Duration::from_secs;
    let (first, body) = (Some(secs(120)), Some(secs(60)));
    // The three arguments name what has been delivered, the time since the last
    // delivery and the time since any progress at all.
    let idle = |delivered, since_delivered, since_any| {
        inactivity(delivered, secs(since_delivered), secs(since_any), first, body)
    };

    // Before the first byte arrives, the request and response budget is the one that
    // governs the wait.
    assert_eq!(idle(0, 30, 30), Inactivity::Running);
    assert_eq!(idle(0, 121, 121), Inactivity::NoResponse);
    // Yet an upload that keeps moving still counts as liveness, so a large `POST` is
    // not cut while the destination has not yet answered.
    assert_eq!(idle(0, 200, 3), Inactivity::Running);
    // After the first byte the stall budget takes over: 60 seconds of silence is a dead
    // transfer even though the 120-second budget has not expired, and a trickling
    // upload must not be allowed to hide that silence.
    assert_eq!(idle(80 * 1024, 59, 59), Inactivity::Running);
    assert_eq!(idle(80 * 1024, 61, 1), Inactivity::Stalled);
    // A tunnel-style pump that carries no stall budget never reports a stall, however
    // long the silence lasts.
    let tunnel = |delivered, since| inactivity(delivered, secs(since), secs(since), None, None);
    assert_eq!(tunnel(1, 3600), Inactivity::Running);
    let no_body_budget = |delivered, since| {
        inactivity(delivered, secs(since), secs(since), first, None)
    };
    assert_eq!(no_body_budget(0, 3600), Inactivity::NoResponse);
    assert_eq!(no_body_budget(1, 3600), Inactivity::Running);
}

/// Delivers at most `chunk` bytes on each `poll_read`, as a peer would whose segments
/// arrive one small TCP read at a time.
struct ChunkedRead {
    data: Vec<u8>,
    pos: usize,
    chunk: usize,
}

impl ChunkedRead {
    fn new(data: Vec<u8>, chunk: usize) -> Self {
        Self { data, pos: 0, chunk }
    }
}

impl tokio::io::AsyncRead for ChunkedRead {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let take = (self.data.len() - self.pos)
            .min(self.chunk)
            .min(buf.remaining());
        let end = self.pos + take;
        buf.put_slice(&self.data[self.pos..end]);
        self.pos = end;
        std::task::Poll::Ready(Ok(()))
    }
}

/// A single delivery carrying head and body together: only the head is consumed,
/// while the body remains for the request phase.
#[tokio::test]
async fn read_request_head_leaves_the_body_unread() {
    let wire = b"POST http://x.i2p/ HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello";
    let mut reader = BufReader::new(&wire[..]);
    let head = read_request_head(&mut reader)
        .await
        .expect("read head")
        .expect("not EOF");
    assert_eq!(
        head,
        b"POST http://x.i2p/ HTTP/1.1\r\nContent-Length: 5\r\n\r\n"
    );
    let mut rest = Vec::new();
    reader.read_to_end(&mut rest).await.expect("read body");
    assert_eq!(rest, b"hello");
}

/// Deliveries of three bytes at a time exercise the accounting of lines across chunks,
/// and a head ends at `\n\n` just as it does at `\r\n\r\n`.
#[tokio::test]
async fn read_request_head_handles_chunked_delivery_and_bare_lf() {
    let wire = b"GET / HTTP/1.0\nHost: x.i2p\n\nBODY".to_vec();
    let mut reader = BufReader::new(ChunkedRead::new(wire, 3));
    let head = read_request_head(&mut reader)
        .await
        .expect("read head")
        .expect("not EOF");
    assert_eq!(head, b"GET / HTTP/1.0\nHost: x.i2p\n\n");
}

/// A delivery boundary falling between a header line and its CRLF must not end the head
/// there, for the terminator is judged on the accumulated bytes. The old comparison,
/// made afresh on every delivery, saw a bare `\r\n` and stopped early, leaving the
/// remaining headers to be read as the body or as the next request.
#[tokio::test]
async fn read_request_head_does_not_end_at_a_split_crlf() {
    let wire = b"GET /a HTTP/1.1\r\nHost: x.i2p\r\nCookie: a=b\r\n\r\nhello".to_vec();
    let mut reader = BufReader::new(ChunkedRead::new(wire, 1));
    let head = read_request_head(&mut reader)
        .await
        .expect("read head")
        .expect("not EOF");
    assert_eq!(
        head,
        b"GET /a HTTP/1.1\r\nHost: x.i2p\r\nCookie: a=b\r\n\r\n"
    );
    let mut rest = Vec::new();
    reader.read_to_end(&mut rest).await.expect("read body");
    assert_eq!(rest, b"hello");
}

/// A single line that grows too long is rejected before the blank line ever arrives,
/// and so is a head that passes `MAX_HEAD` by way of many short lines.
#[tokio::test]
async fn read_request_head_rejects_oversized_lines_and_heads() {
    let long_line = format!("GET / HTTP/1.1\r\nX: {}\r\n\r\n", "a".repeat(MAX_HEAD_LINE));
    let mut reader = BufReader::new(long_line.as_bytes());
    assert!(read_request_head(&mut reader).await.is_err());

    let mut big = String::from("GET / HTTP/1.1\r\n");
    while big.len() <= MAX_HEAD {
        big.push_str(&format!("X-Pad: {}\r\n", "b".repeat(4000)));
    }
    big.push_str("\r\n");
    let mut reader = BufReader::new(big.as_bytes());
    assert!(read_request_head(&mut reader).await.is_err());
}

/// A peer that sends nothing at all and then closes cleanly is reported as EOF rather
/// than as a protocol error.
#[tokio::test]
async fn read_request_head_reports_clean_eof() {
    let mut reader = BufReader::new(&b""[..]);
    assert!(read_request_head(&mut reader)
        .await
        .expect("no error")
        .is_none());
}

/// A bare `LF` line ending, or a lone `CR`, lets the sanitizer and the origin
/// disagree about where one header ends, and a `Content-Length` that is not plain
/// digits has the same effect on body framing (RFC 9112 section 2.2, section 6.3).
#[test]
fn request_head_violations_are_rejected() {
    assert_eq!(
        request_head_violation(
            b"GET http://x.i2p/ HTTP/1.1\r\nHost: x.i2p\r\nContent-Length: 5\r\n\r\n"
        ),
        None
    );
    // A bare-LF header line inside a CRLF-terminated head lets the sanitizer see one
    // header while an origin that accepts bare LF sees two.
    assert!(request_head_violation(
        b"GET / HTTP/1.1\r\nX: a\nUser-Agent: leak\r\n\r\n"
    )
    .is_some());
    // A head that ends with a bare LF alone is refused as well.
    assert!(request_head_violation(b"GET / HTTP/1.0\nHost: x.i2p\n\n").is_some());
    // A lone CR hidden inside a header value violates the framing.
    assert!(request_head_violation(b"GET / HTTP/1.1\r\nX: a\rb\r\n\r\n").is_some());
    // An obsolete line fold and whitespace placed before a colon are the other two
    // framing ambiguities that RFC 9112 section 5.1 rejects.
    assert!(request_head_violation(
        b"GET / HTTP/1.1\r\nX: a\r\n b\r\n\r\n"
    )
    .is_some());
    assert!(request_head_violation(
        b"GET / HTTP/1.1\r\nContent-Length : 5\r\n\r\n"
    )
    .is_some());
    for head in [
        &b"POST / HTTP/1.1\r\nContent-Length: +5\r\n\r\n"[..],
        b"POST / HTTP/1.1\r\nContent-Length: -0\r\n\r\n",
        b"POST / HTTP/1.1\r\nContent-Length: 5 5\r\n\r\n",
        b"POST / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
        b"POST / HTTP/1.1\r\nContent-Length: 999999999999999999999999\r\n\r\n",
    ] {
        assert!(
            request_head_violation(head).is_some(),
            "{}",
            String::from_utf8_lossy(head)
        );
    }
    // A header repeated with identical values remains legal under RFC 9112 section 6.3.
    assert_eq!(
        request_head_violation(
            b"POST / HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n"
        ),
        None
    );
}

/// The first-byte TTFB stage is stamped by the writer that actually delivers the
/// response to the browser, so the stage measures the moment the destination
/// answered rather than the moment the proxy loop woke up.
#[tokio::test]
async fn capture_writer_stamps_the_first_delivered_byte() {
    use tokio::io::AsyncWriteExt;

    let mut sink = tokio::io::sink();
    let mut cap = CaptureWriter::new(&mut sink);
    assert!(cap.first_write_at().is_none(), "nothing delivered yet");
    cap.write_all(b"HTTP/1.1 200 OK\r\n").await.unwrap();
    assert!(cap.first_write_at().is_some(), "the first byte is stamped");
    assert_eq!(cap.head(), b"HTTP/1.1 200 OK\r\n");
}

/// A destination that falls silent in the middle of its body is cut after the stall
/// budget, while a request still being uploaded is not, for the two phases consult
/// different clocks (see [`inactivity`]).
#[tokio::test]
async fn a_silent_body_is_cut_but_a_running_upload_is_not() {
    use std::time::{Duration, Instant};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let new_stream = || {
        let outbox = StreamingDestination::new().outbox();
        Arc::new(StdMutex::new(Stream::new_outgoing(outbox, [3u8; 32], 80)))
    };

    // A response body arrives and then the destination falls quiet.
    let stream = new_stream();
    let (client_tx, mut proxy_in) = tokio::io::duplex(4096);
    let (mut proxy_out, mut client_rx) = tokio::io::duplex(4096);
    {
        let mut st = stream.lock().expect("lock");
        let mut data = i2p_streaming::Packet::new_header(0, 42, 0, 0, &[], 0, 0, &[]);
        data.append_payload(b"hello");
        st.handle_next_packet(data);
    }
    let pump = tokio::spawn(async move {
        let r = pump_stream(
            &mut proxy_in,
            &mut proxy_out,
            &stream,
            Some(Duration::from_secs(30)),
            Some(Duration::from_millis(150)),
            None,
            None,
        )
        .await;
        (r, stream)
    });
    let mut got = [0u8; 5];
    client_rx.read_exact(&mut got).await.expect("payload");
    assert_eq!(&got, b"hello");
    let silent_at = Instant::now();
    let (res, stream) = tokio::time::timeout(Duration::from_secs(5), pump)
        .await
        .expect("stall detected")
        .expect("pump task");
    assert_eq!(res.expect("pump ok"), 5);
    assert!(silent_at.elapsed() >= Duration::from_millis(150));
    // The stalled stream is released rather than left open for the client.
    assert!(
        stream.lock().expect("lock").status.is_terminal(),
        "a stalled stream must be reset"
    );
    drop(client_tx);

    // The client is still uploading, and the request stays alive even though the
    // destination has not produced a single response byte.
    let stream = new_stream();
    let (mut client_tx, mut proxy_in) = tokio::io::duplex(4096);
    let (mut proxy_out, _client_rx) = tokio::io::duplex(4096);
    let (budget, body) = (Duration::from_millis(200), Duration::from_millis(150));
    let pump = tokio::spawn(async move {
        pump_stream(
            &mut proxy_in,
            &mut proxy_out,
            &stream,
            Some(budget),
            Some(body),
            None,
            None,
        )
        .await
    });
    let started = Instant::now();
    for _ in 0..10 {
        client_tx.write_all(b"0123456789").await.expect("upload");
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
    let uploaded_for = started.elapsed();
    let delivered = tokio::time::timeout(Duration::from_secs(5), pump)
        .await
        .expect("no-response detected")
        .expect("pump task")
        .expect("pump ok");
    assert!(
        uploaded_for >= Duration::from_millis(500),
        "upload kept the request alive for {uploaded_for:?}"
    );
    assert_eq!(delivered, 0, "nothing was delivered to the client");
}

/// The body histogram is a distribution of **finished** responses. A request that
/// stalls in the middle of its body must be counted as a timeout, and its missing
/// body must not enter the histogram, or an outage would make the completed-request
/// p95 look better than it. The check is the pairing invariant of one body sample
/// per completion, since the store is process-wide and other tests pump in
/// parallel.
#[tokio::test]
async fn only_a_completed_body_enters_the_body_histogram() {
    let _diag = i2p_metrics::diag::test_support::DiagScopeGuard::enable_group(
        i2p_metrics::DiagGroup::ClientProxy,
    );
    use std::time::Duration;
    use tokio::io::AsyncReadExt;

    let new_stream = || {
        let outbox = StreamingDestination::new().outbox();
        Arc::new(StdMutex::new(Stream::new_outgoing(outbox, [5u8; 32], 80)))
    };
    let counts = || {
        let m = &i2p_metrics::METRICS;
        (
            m.http_body.count(),
            m.http_requests_completed.get(),
            m.http_requests_timeout.get(),
        )
    };

    // A complete `Content-Length` body yields one sample and one completion.
    let stream = new_stream();
    let (_client_tx, mut proxy_in) = tokio::io::duplex(4096);
    let (mut proxy_out, mut client_rx) = tokio::io::duplex(4096);
    {
        let mut st = stream.lock().expect("lock");
        let mut data = i2p_streaming::Packet::new_header(0, 42, 0, 0, &[], 0, 0, &[]);
        data.append_payload(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
        st.handle_next_packet(data);
    }
    let (body_before, done_before, _) = counts();
    pump_http(
        &mut proxy_in,
        &mut proxy_out,
        &stream,
        Some(Duration::from_secs(5)),
        Some(Duration::from_secs(5)),
        None,
        Some("GET"),
    )
    .await
    .expect("pump ok");
    // The proxy side of the browser socket is closed here, so that the read below sees
    // EOF rather than waiting for a writer this test still owns.
    drop(proxy_out);
    let mut got = Vec::new();
    client_rx
        .read_to_end(&mut got)
        .await
        .expect("the browser side closes after the body");
    assert!(got.ends_with(b"hello"), "{:?}", String::from_utf8_lossy(&got));
    let (body_after, done_after, _) = counts();
    assert!(
        done_after > done_before,
        "the framed end of the body is a completion"
    );
    assert_eq!(
        body_after - body_before,
        done_after - done_before,
        "one body sample per completed response"
    );

    // A body that stops midway is counted as a timeout and leaves no body sample.
    let stream = new_stream();
    let (_client_tx, mut proxy_in) = tokio::io::duplex(4096);
    let (mut proxy_out, mut client_rx) = tokio::io::duplex(4096);
    {
        let mut st = stream.lock().expect("lock");
        let mut data = i2p_streaming::Packet::new_header(0, 43, 0, 0, &[], 0, 0, &[]);
        data.append_payload(b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\nhel");
        st.handle_next_packet(data);
    }
    let (body_before, done_before, timeout_before) = counts();
    let exchange = pump_http(
        &mut proxy_in,
        &mut proxy_out,
        &stream,
        Some(Duration::from_secs(5)),
        Some(Duration::from_millis(120)),
        None,
        Some("GET"),
    )
    .await
    .expect("pump ok");
    assert!(exchange.outcome.stalled, "the silent body is a stall");
    let _ = tokio::time::timeout(Duration::from_secs(1), async {
        let mut rest = Vec::new();
        let _ = client_rx.read_to_end(&mut rest).await;
    })
    .await;
    let (body_after, done_after, timeout_after) = counts();
    assert!(
        timeout_after > timeout_before,
        "a stalled body is a timeout, not a fast answer"
    );
    assert_eq!(
        body_after - body_before,
        done_after - done_before,
        "a stalled response contributes no body sample"
    );

    // Silence before the first byte yields `no_response`, which is likewise a timeout.
    let stream = new_stream();
    let (_client_tx, mut proxy_in) = tokio::io::duplex(4096);
    let (mut proxy_out, _client_rx) = tokio::io::duplex(4096);
    let exchange = pump_http(
        &mut proxy_in,
        &mut proxy_out,
        &stream,
        Some(Duration::from_millis(120)),
        Some(Duration::from_secs(5)),
        None,
        Some("GET"),
    )
    .await
    .expect("pump ok");
    assert!(
        exchange.outcome.no_response && !exchange.outcome.stalled,
        "the first-byte budget is its own outcome: {:?}",
        exchange.outcome
    );
}

/// The browser-socket failsafe (`BROWSER_READ_TIMEOUT`, four hours): a client that
/// sends nothing for that span loses its connection even though the I2P side
/// carries no budget at all. The stream must end with the connection, for the pump
/// once merely stopped and left the stream `Open` for a reaper that looks only at
/// terminal streams.
#[tokio::test]
async fn a_client_that_goes_quiet_hits_the_browser_failsafe() {
    use std::time::Duration;

    let outbox = StreamingDestination::new().outbox();
    let stream = Arc::new(StdMutex::new(Stream::new_outgoing(outbox, [4u8; 32], 80)));
    let (_client_tx, mut proxy_in) = tokio::io::duplex(4096);
    let (mut proxy_out, _client_rx) = tokio::io::duplex(4096);
    let started = std::time::Instant::now();
    let delivered = pump_stream(
        &mut proxy_in,
        &mut proxy_out,
        &stream,
        None,
        None,
        Some(Duration::from_millis(120)),
        None,
    )
    .await
    .expect("pump ok");
    assert_eq!(delivered, 0);
    assert!(
        started.elapsed() >= Duration::from_millis(120),
        "failsafe fired early"
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "failsafe did not fire"
    );
    assert_eq!(
        stream.lock().expect("lock").status,
        StreamStatus::Terminated,
        "an idle-cut tunnel must be reset, not left open"
    );
}

/// This writer fails on its very first byte, standing in for a browser socket whose
/// client has already closed it.
struct DeadBrowser;

impl tokio::io::AsyncWrite for DeadBrowser {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        _buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::task::Poll::Ready(Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe)))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

/// The `CONNECT` arm writes `200 Connection established` after creating the stream,
/// so a browser that hung up first made the `?` drop an `Open` stream that nothing
/// ever closed, and since the reaper looks only at terminal streams it stayed for
/// the router's lifetime. The lease now ends the stream on any early return.
#[tokio::test]
async fn a_browser_that_dies_before_the_connect_reply_ends_the_stream() {
    use tokio::io::AsyncWriteExt;

    /// This is the `CONNECT` arm reduced to the part of it that can fail.
    async fn connect_reply(stream: Arc<StdMutex<Stream>>) -> Result<()> {
        // The lease is held rather than read, living until the early `?` below unwinds
        // the scope.
        let _lease = StreamLease::new(stream);
        let mut browser = DeadBrowser;
        browser
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .await?;
        Ok(())
    }

    let outbox = StreamingDestination::new().outbox();
    let stream = Arc::new(StdMutex::new(Stream::new_outgoing(outbox, [9u8; 32], 443)));
    assert!(!stream.lock().expect("lock").status.is_terminal());
    connect_reply(Arc::clone(&stream))
        .await
        .expect_err("the browser socket is gone");
    assert!(
        stream.lock().expect("lock").status.is_terminal(),
        "the abandoned stream stayed in a live state"
    );
}

/// The lease hands a stream over untouched when it is parked for keep-alive reuse, and
/// closes a finished one gracefully, with a `FIN` and not an `RST`.
#[test]
fn a_stream_lease_hands_over_parked_streams_and_closes_finished_ones() {
    let parked = Arc::new(StdMutex::new(Stream::new_outgoing(
        StreamingDestination::new().outbox(),
        [6u8; 32],
        80,
    )));
    let handed = StreamLease::new(Arc::clone(&parked)).into_pool();
    assert!(Arc::ptr_eq(&handed, &parked));
    assert!(!parked.lock().expect("lock").status.is_terminal());

    StreamLease::new(Arc::clone(&handed)).close_graceful();
    // Nothing has ever been sent on this stream, so the graceful close is a purely
    // local matter.
    assert_eq!(handed.lock().expect("lock").status, StreamStatus::Closed);
}

/// A `CONNECT` tunnel that outlived its browser once stayed `Open`, holding its
/// `StreamGate` slot and its stream for hours; the lease ends it as soon as the
/// pump returns.
#[tokio::test]
async fn a_connect_tunnel_dies_with_its_browser_socket() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let loopback = Loopback::new().start().await;
    let proxy = spawn_proxy(&loopback, IdleStreamPool::default()).await;
    let mut browser = TcpStream::connect(proxy).await.expect("browser");
    let request = format!("CONNECT {}:443 HTTP/1.1\r\n\r\n", loopback.b32_host());
    browser.write_all(request.as_bytes()).await.expect("write");
    let mut reply = [0u8; 39];
    browser.read_exact(&mut reply).await.expect("connect reply");
    assert_eq!(&reply, b"HTTP/1.1 200 Connection established\r\n\r\n");
    // This is the tunnel's own stream, so the wait below must not pass by finding no
    // destination at all.
    let stream = {
        let ep = loopback.client.lock().await;
        ep.streams.values().next().cloned()
    }
    .expect("the CONNECT opened no stream");
    assert!(!stream.lock().expect("stream").status.is_terminal());
    // The browser hangs up without having sent a single tunnel byte.
    drop(browser);
    for _ in 0..1_000 {
        if stream.lock().expect("stream").status.is_terminal() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!(
        "the CONNECT stream outlived its browser socket: {:?}",
        stream.lock().expect("stream").status
    );
}

/// For a server-first service, the browser sends nothing after
/// `200 Connection established`, yet the origin's greeting must still arrive; the
/// `SYN` is emitted by `open()` at `CONNECT` time, before any local payload.
#[tokio::test]
async fn connect_reaches_a_service_that_speaks_first() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let loopback = Loopback::new().start().await;
    let proxy = spawn_proxy(&loopback, IdleStreamPool::default()).await;
    let accepted = Arc::new(AtomicUsize::new(0));
    spawn_greeting_origin(
        loopback.origin.clone(),
        accepted.clone(),
        b"220 hello\r\n",
    );

    let mut browser = TcpStream::connect(proxy).await.expect("browser");
    let request = format!("CONNECT {}:443 HTTP/1.1\r\n\r\n", loopback.b32_host());
    browser.write_all(request.as_bytes()).await.expect("write");
    let mut reply = [0u8; 39];
    tokio::time::timeout(
        std::time::Duration::from_secs(20),
        browser.read_exact(&mut reply),
    )
    .await
    .expect("connect reply timed out")
    .expect("connect reply");
    assert_eq!(&reply, b"HTTP/1.1 200 Connection established\r\n\r\n");

    // The handshake is already under way although the browser has sent no tunnel
    // byte: `open()` holds the empty `SYN` for a short coalescing window so that
    // the first tunnel byte may ride in it, and the loopback's tick emits it once
    // that window closes.
    let stream = {
        let mut found = None;
        for _ in 0..400 {
            {
                let ep = loopback.client.lock().await;
                found = ep.streams.values().next().cloned();
            }
            if found.is_some() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        found.expect("the CONNECT opened no stream")
    };
    let mut syn_sent = false;
    for _ in 0..400 {
        {
            let st = stream.lock().expect("stream");
            syn_sent = st.num_sent_packets >= 1
                && matches!(st.status, StreamStatus::Connecting | StreamStatus::Open);
            if syn_sent {
                assert_eq!(st.send_buffer.size(), 0, "the browser sent nothing");
                break;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert!(
        syn_sent,
        "open() must emit the SYN before the first local payload"
    );

    let mut greeting = [0u8; 11];
    tokio::time::timeout(
        std::time::Duration::from_secs(20),
        browser.read_exact(&mut greeting),
    )
    .await
    .expect("server-first greeting timed out: the SYN did not start the handshake")
    .expect("greeting");
    assert_eq!(&greeting, b"220 hello\r\n");
    assert_eq!(accepted.load(Ordering::SeqCst), 1, "one stream, one handshake");
}

/// In a client-first service the first tunnel payload must cross exactly once,
/// joining the handshake that `open()` already began instead of producing a second
/// `SYN` or a duplicate request.
#[tokio::test]
async fn connect_client_first_payload_crosses_exactly_once() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let loopback = Loopback::new().start().await;
    let proxy = spawn_proxy(&loopback, IdleStreamPool::default()).await;
    let received = Arc::new(StdMutex::new(Vec::new()));
    spawn_echo_origin(loopback.origin.clone(), received.clone());

    let mut browser = TcpStream::connect(proxy).await.expect("browser");
    let request = format!("CONNECT {}:443 HTTP/1.1\r\n\r\n", loopback.b32_host());
    browser.write_all(request.as_bytes()).await.expect("write");
    let mut reply = [0u8; 39];
    tokio::time::timeout(
        std::time::Duration::from_secs(20),
        browser.read_exact(&mut reply),
    )
    .await
    .expect("connect reply timed out")
    .expect("connect reply");
    assert_eq!(&reply, b"HTTP/1.1 200 Connection established\r\n\r\n");

    let payload = b"GET / HTTP/1.0\r\nHost: site.i2p\r\n\r\n";
    browser.write_all(payload).await.expect("write payload");
    let mut echoed = vec![0u8; payload.len()];
    tokio::time::timeout(
        std::time::Duration::from_secs(20),
        browser.read_exact(&mut echoed),
    )
    .await
    .expect("echo timed out")
    .expect("echo");
    assert_eq!(echoed, payload, "the first payload was not duplicated");
    assert_eq!(
        *received.lock().expect("received"),
        payload,
        "the origin saw the payload exactly once"
    );
}

/// The reference behaviour answers an over-limit source with this exact response, and a
/// real browser encounter with it is what identified throttling, rather than an
/// unreachable site, as the cause.
#[test]
fn java_429_is_detected_with_its_retry_after() {
    let head = b"HTTP/1.1 429 Denied\r\nContent-Type: text/html; charset=iso-8859-1\r\n\
Cache-Control: no-cache\r\nConnection: close\r\nRetry-After: 900\r\n\r\n<html>...";
    assert_eq!(throttled_retry_after(head), Some(900));
    // The header name is matched without regard to case, while the value itself is what
    // the parser honours.
    let lower = b"HTTP/1.1 429 Denied\r\nretry-after: 120\r\n\r\n";
    assert_eq!(throttled_retry_after(lower), Some(120));
    // A 429 that carries no `Retry-After` header still means later, never retry now,
    // and the default interval stands.
    assert_eq!(
        throttled_retry_after(b"HTTP/1.1 429 Denied\r\n\r\n"),
        Some(DEFAULT_RETRY_AFTER_SECS)
    );
    // The status code is a token of its own, so a longer number such as 4290 is not
    // a 429.
    assert_eq!(throttled_retry_after(b"HTTP/1.1 4290 Nonsense\r\n\r\n"), None);
    assert_eq!(throttled_retry_after(b"HTTP/1.1 1429 Nonsense\r\n\r\n"), None);
    // An ordinary response such as 200 carries no throttle at all.
    assert_eq!(throttled_retry_after(b"HTTP/1.1 200 OK\r\n\r\nbody"), None);
    assert_eq!(throttled_retry_after(b"HTTP/1.1 404 Not Found\r\n\r\n"), None);
    assert_eq!(throttled_retry_after(b""), None);
}

/// An origin `Retry-After` near `u64::MAX` must neither overflow the deadline
/// arithmetic nor park the destination forever, so the wait is clamped to the
/// published ceiling.
#[tokio::test]
async fn a_giant_retry_after_is_capped_and_does_not_overflow() {
    let head = b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 18446744073709551615\r\n\r\n";
    assert_eq!(throttled_retry_after(head), Some(MAX_RETRY_AFTER_SECS));
    let gate = StreamGate::new();
    let dest = [0x42u8; 32];
    gate.note_throttled(&dest, u64::MAX);
    let wait = gate.blocked_for_ms(&dest).expect("cooldown");
    assert!(wait > 0 && wait <= MAX_RETRY_AFTER_SECS * 1000, "{wait}");
}

/// A `Retry-After` lying beyond the old 256-byte capture window must still reach
/// the gate, for a real 429 carries several headers first, and losing the value
/// fell back to the 900-second default.
#[tokio::test]
async fn a_long_429_head_is_captured_past_the_first_256_bytes() {
    let mut response = Vec::new();
    response.extend_from_slice(b"HTTP/1.1 429 Denied\r\n");
    for i in 0..40 {
        response.extend_from_slice(format!("X-Padding-{i}: {}\r\n", "x".repeat(20)).as_bytes());
    }
    response.extend_from_slice(b"Retry-After: 900\r\n\r\n");
    assert!(
        response.len() > 256 && response.len() < CAPTURE_HEAD,
        "the header must sit past the old window and inside the new one: {}",
        response.len()
    );
    let mut sink = tokio::io::sink();
    let mut cap = CaptureWriter::new(&mut sink);
    cap.write_all(&response).await.expect("write");
    assert_eq!(throttled_retry_after(cap.head()), Some(900));
}

/// The `503` and `504` answers are HTML pages the browser can show, and they always
/// close the socket, for the request body may still be unread.
#[tokio::test]
async fn error_pages_carry_a_status_a_body_and_a_close() {
    let mut out = Vec::new();
    send_status_page(
        &mut out,
        "503 Service Unavailable",
        "Retry-After: 120\r\n",
        "Destination busy",
        "<p>busy</p>",
    )
    .await;
    let text = String::from_utf8(out).expect("utf-8");
    assert!(text.starts_with("HTTP/1.1 503 Service Unavailable\r\n"), "{text}");
    assert!(text.contains("Retry-After: 120\r\n"), "{text}");
    assert!(text.contains("Content-Type: text/html"), "{text}");
    assert!(text.contains("Connection: close\r\n"), "{text}");
    assert!(!text.contains("Connection: keep-alive"), "{text}");
    assert!(text.contains("<p>busy</p>"), "{text}");

    let mut out = Vec::new();
    send_status_page(
        &mut out,
        "504 Gateway Timeout",
        "",
        "Gateway Timeout",
        "<p>timeout</p>",
    )
    .await;
    let text = String::from_utf8(out).expect("utf-8");
    assert!(text.starts_with("HTTP/1.1 504 Gateway Timeout\r\n"), "{text}");
    assert!(text.contains("<p>timeout</p>"), "{text}");
    assert!(text.ends_with("</html>\n"), "{text}");
}

/// A throttled destination receives no new streams for the span its `Retry-After`
/// names, and the slot budget is returned as soon as the permits are dropped.
#[tokio::test]
async fn the_gate_honours_a_429_cooldown_and_releases_slots() {
    let gate = StreamGate::new();
    let dest = [3u8; 32];
    assert_eq!(gate.blocked_for_ms(&dest), None);
    {
        let _permit = gate.acquire(dest).await.expect("a free slot");
        assert!(gate.blocked_for_ms(&dest).is_none());
    }
    gate.note_throttled(&dest, 900);
    let wait = gate
        .blocked_for_ms(&dest)
        .expect("a throttled destination is in cooldown");
    assert!(wait > 880_000, "cooldown should be ~900 s, got {wait} ms");
    // Another destination is untouched, for a throttle belongs to its destination
    // alone.
    assert_eq!(gate.blocked_for_ms(&[4u8; 32]), None);

    // The slot budget never exceeds its cap, and every permit returns its slot when
    // dropped.
    let permits: Vec<GatePermit> = {
        let mut v = Vec::new();
        for _ in 0..MAX_STREAMS_PER_DESTINATION {
            v.push(gate.acquire(dest).await.expect("a free slot"));
        }
        v
    };
    let free = {
        let map = gate.inner.lock().unwrap_or_else(|e| e.into_inner());
        map.get(&dest)
            .map(|e| e.slots.available_permits())
            .unwrap_or(MAX_STREAMS_PER_DESTINATION)
    };
    assert_eq!(free, 0);
    // A waiter parks on the semaphore rather than polling a counter, and a released
    // slot wakes it.
    let waiter = {
        let gate = gate.clone();
        tokio::spawn(async move { gate.acquire(dest).await })
    };
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    assert!(!waiter.is_finished(), "the cap must hold while all slots are taken");
    drop(permits);
    let granted = tokio::time::timeout(std::time::Duration::from_secs(1), waiter)
        .await
        .expect("a released slot wakes the waiter")
        .expect("waiter")
        .expect("a released slot is granted");
    drop(granted);
    let free = {
        let map = gate.inner.lock().unwrap_or_else(|e| e.into_inner());
        map.get(&dest).map(|e| e.slots.available_permits()).unwrap_or(0)
    };
    assert_eq!(free, MAX_STREAMS_PER_DESTINATION, "every permit must release its slot");
}

/// The slot budget never over-grants: with every slot held, neither the blocking nor
/// the non-blocking path hands out a fifth, and a released slot is granted again. The
/// `GATE_MAX_WAIT` refusal itself involves a 120-second wait and is not exercised here.
#[tokio::test]
async fn a_saturated_gate_never_grants_an_extra_slot() {
    let gate = StreamGate::new();
    let dest = [5u8; 32];
    let slots = gate.slots(&dest);
    let held: Vec<_> = (0..MAX_STREAMS_PER_DESTINATION)
        .map(|_| std::sync::Arc::clone(&slots).try_acquire_owned().expect("slot"))
        .collect();
    assert_eq!(slots.available_permits(), 0);
    // When no slot is free, the non-blocking path refuses at once and never queues for
    // one.
    assert!(slots.clone().try_acquire_owned().is_err());
    drop(held);
    assert!(gate.acquire(dest).await.is_ok(), "a free slot is granted again");
}

/// The per-destination wait queue is bounded and its counters exact: a full queue
/// answers [`GateAcquireError::QueueFull`] at once rather than
/// [`GateAcquireError::TimedOut`], and every aborted waiter releases the place it
/// was counted.
#[tokio::test]
async fn gate_wait_queue_is_bounded_and_counts_waiters() {
    let gate = StreamGate::new();
    let dest = [0x2au8; 32];
    let mut held = Vec::new();
    for _ in 0..MAX_STREAMS_PER_DESTINATION {
        held.push(gate.acquire(dest).await.expect("slot"));
    }
    let mut waiters = Vec::new();
    for _ in 0..MAX_WAITERS_PER_DESTINATION {
        let gate = gate.clone();
        waiters.push(tokio::spawn(async move {
            gate.acquire_within(dest, std::time::Duration::from_secs(60))
                .await
        }));
    }
    for _ in 0..2_000 {
        if gate.waiting(&dest) == MAX_WAITERS_PER_DESTINATION {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
    assert_eq!(gate.waiting(&dest), MAX_WAITERS_PER_DESTINATION);
    assert!(matches!(
        gate.acquire(dest).await,
        Err(GateAcquireError::QueueFull)
    ));
    assert!(matches!(
        gate.acquire_within(dest, std::time::Duration::from_millis(10))
            .await,
        Err(GateAcquireError::QueueFull)
    ));
    assert_eq!(gate.queue_full_refusals(&dest), 2);

    // A destination whose slots are saturated but whose queue still has room answers
    // `TimedOut` instead.
    let other = [0x2bu8; 32];
    let mut other_held = Vec::new();
    for _ in 0..MAX_STREAMS_PER_DESTINATION {
        other_held.push(gate.acquire(other).await.expect("slot"));
    }
    assert!(matches!(
        gate.acquire_within(other, std::time::Duration::from_millis(30))
            .await,
        Err(GateAcquireError::TimedOut)
    ));
    assert_eq!(gate.waiting(&other), 0, "the timed-out waiter leaked its place");
    assert_eq!(gate.queue_full_refusals(&other), 0);

    for waiter in waiters {
        waiter.abort();
    }
    drop(held);
    drop(other_held);
    for _ in 0..2_000 {
        if gate.waiting(&dest) == 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
    assert_eq!(gate.waiting(&dest), 0, "aborted waiters must release their places");
}

/// [`StreamGate::prune`] drops the rows of destinations that are done with us, yet
/// it never drops a row that still holds a stream slot, an unexpired `429` cooldown
/// or a cold-start probe.
#[test]
fn prune_drops_quiet_destinations_and_keeps_active_ones() {
    let gate = StreamGate::new();
    let quiet = [1u8; 32];
    let busy = [2u8; 32];
    let throttled = [3u8; 32];
    let recent = [4u8; 32];
    // Four rows are prepared: one busy, one throttled, one merely recent and one quiet.
    // Asking for `slots` creates a row and stamps it as active, exactly as a request
    // does the first time it touches a destination.
    for key in [quiet, busy, throttled, recent] {
        let _ = gate.slots(&key);
    }
    assert_eq!(
        gate.blocked_for_ms(&[9u8; 32]),
        None,
        "an untouched destination has no row"
    );
    let busy_slots = gate.slots(&busy);
    let perm = busy_slots.try_acquire_owned().expect("slot");
    // An hour-long throttle will outlive the prune instant chosen below.
    gate.note_throttled(&throttled, 3600);
    // The rows are judged at one common instant instead of after a sleep, for activity
    // stamps are monotonic milliseconds and "long ago" is only a subtraction.
    let now = gate_monotonic_ms() + GATE_IDLE_PRUNE_SECS * 1000 + 2;
    let stale = now - (GATE_IDLE_PRUNE_SECS * 1000 + 1);
    {
        let mut map = gate.inner.lock().unwrap_or_else(|e| e.into_inner());
        for key in [quiet, busy, throttled] {
            map.get_mut(&key).expect("row").last_active_ms = stale;
        }
        map.get_mut(&recent).expect("row").last_active_ms = now;
    }
    prune_gate_entries(&gate.inner, now);
    {
        let map = gate.inner.lock().unwrap_or_else(|e| e.into_inner());
        assert!(!map.contains_key(&quiet), "a quiet destination is pruned");
        assert!(map.contains_key(&busy), "a held stream slot keeps its row");
        assert!(map.contains_key(&throttled), "an unexpired 429 keeps its row");
        assert!(map.contains_key(&recent), "recent activity keeps its row");
    }
    // Once the slot is returned and the cooldown has run out, those rows are pruned as
    // well.
    drop(perm);
    {
        let mut map = gate.inner.lock().unwrap_or_else(|e| e.into_inner());
        for key in [busy, throttled] {
            map.get_mut(&key).expect("row").blocked_until_ms = 0;
        }
    }
    prune_gate_entries(&gate.inner, now);
    let map = gate.inner.lock().unwrap_or_else(|e| e.into_inner());
    assert!(!map.contains_key(&busy));
    assert!(!map.contains_key(&throttled));
    assert!(map.contains_key(&recent), "a fresh row survives every prune");
}

/// A name whose encrypted lease set is still being fetched must make the request
/// wait rather than fail: handing back the plain identity produced a stream that
/// could never work.
#[tokio::test]
async fn a_pending_name_is_polled_until_it_resolves() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    assert_eq!(ResolvedDest::Pending.hash(), None);
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = calls.clone();
    let cb: LookupCb = Arc::new(move |_host: &str| {
        if counter.fetch_add(1, Ordering::SeqCst) == 0 {
            Some(ResolvedDest::Pending)
        } else {
            Some(ResolvedDest::Hash([9u8; 32]))
        }
    });
    let got =
        resolve_destination_wait("site.i2p", &Some(cb), std::time::Duration::from_secs(2))
            .await;
    assert_eq!(got, Some([9u8; 32]));
    assert!(
        calls.load(Ordering::SeqCst) >= 2,
        "the resolver must poll while the name is pending"
    );
}

#[test]
fn split_host_port_variants() {        assert_eq!(split_host_port("host.i2p"), ("host.i2p".to_string(), 0));
    assert_eq!(split_host_port("host.i2p:8080"), ("host.i2p".to_string(), 8080));
    assert_eq!(
        split_host_port("snjg7U7zxjW24-BmrXj8oczRHOUF8aV6EfWi9RMixPlj03tfQfFQN1TTI="),
        ("snjg7U7zxjW24-BmrXj8oczRHOUF8aV6EfWi9RMixPlj03tfQfFQN1TTI=".to_string(), 0)
    );
    assert_eq!(split_host_port("[::1]:4444"), ("::1".to_string(), 4444));
    assert_eq!(split_host_port("[::1]"), ("::1".to_string(), 0));
    // A bare IPv6 address without brackets is ambiguous, so it is treated as a host
    // name alone.
    assert_eq!(split_host_port("::1"), ("::1".to_string(), 0));
    // A port that is not numeric falls back to 0.
    assert_eq!(split_host_port("host:http"), ("host".to_string(), 0));
}

#[test]
fn resolve_destination_accepts_full_destination_and_hash() {
    // A bare 32-byte hash address may be written in base64 with the I2P alphabet.
    let hash = [7u8; 32];
    let b64 = i2p_core::i2p_base64::encode(hash);
    assert_eq!(resolve_destination(&b64, &None), Some(hash));
    // Text that is not base64 at all resolves to nothing.
    assert_eq!(resolve_destination("not-base64!!!", &None), None);
}

/// A b33, or blinded, name has no local mapping: the callback starts the resolution and
/// answers `None` until the encrypted lease set has been fetched and decrypted. The
/// proxy must wait for that instead of answering "host not found" on the first attempt;
/// in the live96 incident the first request to our own b33 site returned 500, the
/// resolution finished five seconds later, and the retry would have worked.
#[tokio::test]
async fn resolve_destination_wait_polls_asynchronous_names() {
    use crate::ResolvedDest;
    use std::sync::atomic::{AtomicUsize, Ordering};
    // A real b33 label of 52 characters, with non-canonical trailing bits, so the
    // plain-b32 parser rejects it and only the callback can resolve it.
    const B33: &str = "hpeu5v53y54ojogx2k5gyg3qjruhhggmi5hezq4t2nvayjmeulpx4brm.b32.i2p";
    assert_eq!(resolve_destination(B33, &None), None);
    let hits = std::sync::Arc::new(AtomicUsize::new(0));
    let cb: LookupCb = {
        let hits = hits.clone();
        std::sync::Arc::new(move |_: &str| {
            if hits.fetch_add(1, Ordering::Relaxed) == 0 {
                None
            } else {
                Some(ResolvedDest::Hash([0x33u8; 32]))
            }
        })
    };
    assert_eq!(
        resolve_destination_wait(B33, &Some(cb), std::time::Duration::from_secs(2)).await,
        Some([0x33u8; 32])
    );
    // A plain unknown name still fails at once, without waiting on any pending
    // resolution.
    let none: LookupCb = std::sync::Arc::new(|_: &str| None);
    let t0 = std::time::Instant::now();
    assert_eq!(
        resolve_destination_wait("nope.i2p", &Some(none), std::time::Duration::from_secs(2))
            .await,
        None
    );
    assert!(t0.elapsed() < std::time::Duration::from_millis(500));
}

/// Plain `xxx.b32.i2p` names resolve to their destination hash without any address book
/// entry, though the proxies once answered them with the "host not found" page.
#[test]
fn resolve_destination_decodes_b32_names() {
    let hash = [0x11u8; 32];
    let label = i2p_core::blinding::base32_encode(&hash);
    let name = format!("{}.b32.i2p", label.to_ascii_lowercase());
    assert_eq!(resolve_destination(&name, &None), Some(hash));
    // The name is matched without regard to case, as b32 names are in every reference
    // client.
    assert_eq!(
        resolve_destination(&name.to_ascii_uppercase(), &None),
        Some(hash)
    );
    // A b32 label of the wrong length is not a destination at all.
    assert_eq!(resolve_destination("short.b32.i2p", &None), None);
}

/// The lookup callback resolves either to a full identity or to a bare hash, for b33
/// and ELS2 resolution injects the inner lease set through the NetDB and only the
/// routing hash is needed here.
#[test]
fn resolve_destination_accepts_hash_callbacks() {
    use crate::ResolvedDest;
    let cb: LookupCb = std::sync::Arc::new(|name: &str| {
        if name == "blinded.b32.i2p" {
            Some(ResolvedDest::Hash([0x5Au8; 32]))
        } else {
            None
        }
    });
    assert_eq!(
        resolve_destination("blinded.b32.i2p", &Some(cb.clone())),
        Some([0x5Au8; 32])
    );
    // Unknown names fall through to the literal address parsing as before.
    assert_eq!(resolve_destination("other.i2p", &Some(cb)), None);
}

#[test]
fn sanitize_request_head_drops_proxy_and_privacy_headers() {
    let head = "GET / HTTP/1.1\r\nHost: x.i2p\r\nUser-Agent: Mozilla/5.0\r\n\
Via: 1.1 proxy\r\nFrom: a@b\r\nForwarded: for=1.2.3.4\r\nDNT: 1\r\n\
Accept: text/html\r\nAccept-Language: ru\r\nAccept-Encoding: gzip\r\n\
X-Forwarded-For: 1.2.3.4\r\nProxy-Connection: keep-alive\r\n\
Connection: close\r\nKeep-Alive: timeout=5\r\n\r\n";
    let out = sanitize_request_head(head);
    assert!(out.contains("Host: x.i2p"));
    assert!(out.contains("User-Agent: MYOB/6.66 (AN/ON)"));
    assert!(out.contains("Accept-Encoding: gzip"));
    // The browser's `Connection: close` never reaches the origin, for the stream is
    // parked for the next request whatever this client socket does.
    assert!(!out.contains("Connection: close"));
    assert_eq!(
        out.matches("Connection: keep-alive").count(),
        1,
        "exactly one persistent-connection header: {out}"
    );
    assert!(!out.contains("Keep-Alive"));
    assert!(!out.contains("Mozilla"));
    assert!(!out.contains("Via:"));
    assert!(!out.contains("From:"));
    assert!(!out.contains("Forwarded:"));
    assert!(!out.contains("DNT:"));
    assert!(!out.contains("Accept: text/html"));
    assert!(!out.contains("Accept-Language"));
    assert!(!out.contains("X-Forwarded"));
    assert!(!out.contains("Proxy-Connection"));
    // The rewritten head still ends with its terminating blank line.
    assert!(out.ends_with("\r\n\r\n"));
    assert!(out.contains("\r\nConnection: keep-alive\r\n\r\n"), "header goes last: {out}");
}

/// A hop-by-hop `Upgrade` handshake is left untouched, for the origin needs the
/// client's own `Connection: Upgrade` to accept it.
#[test]
fn sanitize_request_head_keeps_an_upgrade_connection() {
    let head =
        "GET /ws HTTP/1.1\r\nHost: x.i2p\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
    let out = sanitize_request_head(head);
    assert!(out.contains("Upgrade: websocket"), "{out}");
    assert!(out.contains("Connection: Upgrade"), "{out}");
    assert!(!out.contains("Connection: keep-alive"), "{out}");
}

/// Because client hints name the exact browser build and operating system, they are
/// stripped; a request that carried no `User-Agent` must still reach the origin
/// with the fixed one.
#[test]
fn sanitize_request_head_drops_client_hints_and_always_sends_a_user_agent() {
    let head = "GET / HTTP/1.1\r\nHost: x.i2p\r\n\
Sec-CH-UA: \"Chromium\";v=\"131\", \"Not_A Brand\";v=\"24\"\r\n\
Sec-CH-UA-Platform: \"Windows\"\r\nSec-CH-UA-Mobile: ?0\r\n\
Sec-Fetch-Site: same-origin\r\nSec-Fetch-Mode: navigate\r\n\r\n";
    let out = sanitize_request_head(head);
    assert!(!out.contains("Sec-CH-UA"), "{out}");
    assert!(!out.contains("Sec-Fetch"), "{out}");
    assert_eq!(
        out.matches("User-Agent: MYOB/6.66 (AN/ON)").count(),
        1,
        "{out}"
    );
    assert!(out.contains("\r\nUser-Agent: MYOB/6.66 (AN/ON)\r\n"), "{out}");
    assert!(out.ends_with("\r\n\r\n"), "{out}");
    // A browser's own agent string is replaced by exactly one fixed line.
    let with_ua = "GET / HTTP/1.1\r\nHost: x.i2p\r\nUser-Agent: Mozilla/5.0\r\n\r\n";
    let out = sanitize_request_head(with_ua);
    assert_eq!(out.matches("User-Agent:").count(), 1, "{out}");
    assert!(!out.contains("Mozilla"), "{out}");
}

/// A request such as `GET HTTP://stats.i2p?i2paddresshelper=...` matches the scheme
/// in any case, and the query is not glued to the host name.
#[test]
fn absolute_uri_target_handles_the_scheme_case_and_a_bare_query() {
    let b64 = i2p_core::i2p_base64::encode([7u8; 32]);
    let target = format!("HTTP://stats.i2p?i2paddresshelper={b64}");
    let (host, path) = absolute_uri_target(&target).expect("an http URI");
    assert_eq!(host, "stats.i2p");
    assert_eq!(path, format!("/?i2paddresshelper={b64}"));
    let (helper, cleaned) = extract_address_helper(&path);
    assert_eq!(helper.expect("helper").jump, b64);
    assert_eq!(cleaned, "/");
    // The path and query are split from the `host[:port]` exactly as before.
    assert_eq!(
        absolute_uri_target("http://Site.i2p:8080/p?q=1"),
        Some(("Site.i2p:8080", "/p?q=1".to_string()))
    );
    assert_eq!(
        absolute_uri_target("http://x.i2p"),
        Some(("x.i2p", "/".to_string()))
    );
    // Other schemes and the origin form keep their former paths unchanged.
    assert_eq!(absolute_uri_target("https://x.i2p/"), None);
    assert_eq!(absolute_uri_target("/origin-form"), None);
}

/// A `Referer` is forwarded only when it names the same host; otherwise the target
/// eepsite, or a clearnet page, would learn from which site the user came.
#[test]
fn sanitize_request_head_keeps_only_same_site_referer() {
    let same = "GET /p HTTP/1.1\r\nHost: x.i2p\r\nReferer: http://x.i2p:8080/a\r\n\r\n";
    assert!(sanitize_request_head(same).contains("Referer: http://x.i2p:8080/a"));
    let cross = "GET /p HTTP/1.1\r\nHost: x.i2p\r\nReferer: http://other.i2p/a\r\n\r\n";
    assert!(!sanitize_request_head(cross).contains("Referer"));
    // A clearnet referer never reaches the destination at all.
    let clear = "GET /p HTTP/1.1\r\nHost: x.i2p\r\nReferer: https://example.com/a\r\n\r\n";
    assert!(!sanitize_request_head(clear).contains("Referer"));
    // With no `Host` header at all, the referer cannot be proven same-site and is
    // dropped.
    let hostless = "GET /p HTTP/1.1\r\nReferer: http://x.i2p/a\r\n\r\n";
    assert!(!sanitize_request_head(hostless).contains("Referer"));
    // Case and port are normalised, so these still count as the same site.
    let mixed = "GET /p HTTP/1.1\r\nHost: X.I2P\r\nReferer: http://x.i2p/a\r\n\r\n";
    assert!(sanitize_request_head(mixed).contains("Referer"));
}

/// For an absolute-URI target the `Host` the origin sees is the authority of the
/// URI, whatever the client sent, and the `Referer` check then compares against
/// that same canonical host.
#[test]
fn force_host_header_replaces_every_client_host_field() {
    let rewritten = force_host_header(
        "GET /p HTTP/1.1\r\nHost: attacker.i2p\r\nReferer: http://attacker.i2p/x\r\nX: y",
        "victim.i2p:8080",
    );
    let out = sanitize_request_head(&rewritten);
    assert!(out.contains("Host: victim.i2p:8080"), "{out}");
    assert_eq!(out.matches("Host:").count(), 1, "{out}");
    assert!(!out.contains("attacker"), "{out}");
    // A referer whose authority matches survives the check untouched.
    let rewritten = force_host_header(
        "GET /p HTTP/1.1\r\nHost: VICTIM.i2p\r\nReferer: http://victim.i2p/a",
        "victim.i2p",
    );
    let out = sanitize_request_head(&rewritten);
    assert!(out.contains("Referer: http://victim.i2p/a"), "{out}");
}

/// Every client hint, and not merely the `Sec-CH-UA` family, is stripped together
/// with the other fingerprinting and hop-by-hop fields and with any field the
/// client itself listed in `Connection`. A cross-site `Origin` goes as well, while
/// a same-site one stays.
#[test]
fn sanitize_request_head_drops_hints_connection_fields_and_cross_site_origin() {
    let head = "GET / HTTP/1.1\r\nHost: x.i2p\r\n\
Sec-CH-UA-Full-Version: \"131.0\"\r\nSec-CH-Prefers-Color-Scheme: dark\r\n\
Priority: u=0, i\r\nTE: trailers\r\nTrailer: X-Sum\r\n\
Connection: keep-alive, X-Hop\r\nX-Hop: secret\r\n\
Origin: http://other.i2p\r\n\r\n";
    let out = sanitize_request_head(head);
    for gone in [
        "Sec-CH-",
        "Priority:",
        "TE:",
        "Trailer:",
        "X-Hop",
        "Origin:",
    ] {
        assert!(!out.contains(gone), "{gone} survived: {out}");
    }
    let same = "GET / HTTP/1.1\r\nHost: x.i2p\r\nOrigin: http://x.i2p:8080\r\n\r\n";
    assert!(
        sanitize_request_head(same).contains("Origin: http://x.i2p:8080"),
        "a same-site origin is kept"
    );
}

/// A field named in `Connection` is hop-by-hop by definition, and an `Upgrade`
/// without the matching `Connection: upgrade` token is not a handshake at all and
/// goes with it.
#[test]
fn sanitize_request_head_drops_an_upgrade_without_its_connection_token() {
    let out = sanitize_request_head(
        "GET / HTTP/1.1\r\nHost: x.i2p\r\nUpgrade: h2c\r\n\r\n",
    );
    assert!(!out.contains("Upgrade"), "{out}");
    assert!(out.contains("Connection: keep-alive"), "{out}");
}

/// Under RFC 9112 section 6.3, when both framings are present the transfer coding
/// decides the body, so the forwarded request carries no `Content-Length` for the
/// origin to prefer.
#[test]
fn sanitize_request_head_drops_content_length_beside_transfer_encoding() {
    let out = sanitize_request_head(
        "POST / HTTP/1.1\r\nHost: x.i2p\r\nTransfer-Encoding: chunked\r\n\
Content-Length: 5\r\n\r\n",
    );
    assert!(out.contains("Transfer-Encoding: chunked"), "{out}");
    assert!(!out.contains("Content-Length"), "{out}");
    // When no transfer coding is present, the length stays as it was.
    let out = sanitize_request_head(
        "POST / HTTP/1.1\r\nHost: x.i2p\r\nContent-Length: 5\r\n\r\n",
    );
    assert!(out.contains("Content-Length: 5"), "{out}");
}

#[test]
fn extract_address_helper_extracts_and_strips_query() {
    let hash = [3u8; 32];
    let b64 = i2p_core::i2p_base64::encode(hash);
    // A verified helper is stripped from the query, while the other parameters survive.
    let (h, path) = extract_address_helper(&format!("/page?x=1&i2paddresshelper={b64}&y=2"));
    let h = h.expect("helper");
    assert_eq!(h.jump, b64);
    assert!(!h.confirm);
    assert_eq!(path, "/page?x=1&y=2");
    // A URL-encoded padding sign, written as `%3D`, decodes as well.
    let enc = b64.replace('=', "%3D");
    let (h, path) = extract_address_helper(&format!("/?i2paddresshelper={enc}"));
    assert_eq!(h.unwrap().jump, b64);
    assert_eq!(path, "/");
    // An `update=true` parameter is captured and stripped together with the helper.
    let (h, path) = extract_address_helper(&format!("/p?i2paddresshelper={b64}&update=true"));
    let h = h.unwrap();
    assert!(h.confirm);
    assert_eq!(path, "/p");
    // A `.b32.i2p` helper of 52 base32 characters is accepted and lowercased.
    let b32 = format!("{}.b32.i2p", i2p_core::blinding::base32_encode(&hash));
    let (h, path) = extract_address_helper(&format!("/p?i2paddresshelper={}", b32.to_uppercase()));
    assert_eq!(h.unwrap().jump, b32);
    assert_eq!(path, "/p");
    // An invalid helper leaves the path untouched and yields no jump destination.
    let (h, path) = extract_address_helper("/p?i2paddresshelper=zzz");
    assert!(h.is_none());
    assert_eq!(path, "/p?i2paddresshelper=zzz");
    // A path with no query at all passes through unchanged.
    let (h, path) = extract_address_helper("/only/path");
    assert!(h.is_none());
    assert_eq!(path, "/only/path");
}

/// A `%XX` triplet that ends the string is decoded, and only a truncated escape
/// stays literal.
#[test]
fn url_decode_handles_a_trailing_percent_triplet() {
    assert_eq!(url_decode("foo%3D"), "foo=");
    assert_eq!(url_decode("a%2Bb%20c+d"), "a+b c d");
    assert_eq!(url_decode("100%"), "100%");
    assert_eq!(url_decode("a%2"), "a%2");
}

#[test]
fn jump_servers_defaults_and_parsing() {
    let defaults = parse_jump_servers(DEFAULT_JUMP_SERVERS);
    assert_eq!(defaults.len(), 4);
    assert_eq!(defaults[0].name, "reg.i2p");
    assert!(defaults[1].url.ends_with("/cgi-bin/jump.cgi?a="));
    // A custom specification with a bare URL takes the host name as its label.
    let custom = parse_jump_servers("http://myjump.i2p/jump/,stats.i2p=http://x.b32.i2p/?q=");
    assert_eq!(custom.len(), 2);
    assert_eq!(custom[0].name, "myjump.i2p");
    assert_eq!(custom[1].name, "stats.i2p");
    // Entries that make no sense are dropped without complaint.
    assert!(parse_jump_servers("nope, ftp://x/ , ").is_empty());
}

#[test]
fn host_not_found_page_lists_jump_links() {
    let servers = parse_jump_servers(DEFAULT_JUMP_SERVERS);
    let html = jump_links_html("unknown-host.i2p", &servers);
    assert!(html.contains("jump services"));
    assert!(html.contains("unknown-host.i2p"));
    assert!(html.contains("reg.i2p"));
    // When no servers are configured, the page carries no list at all.
    assert!(jump_links_html("x.i2p", &[]).is_empty());
}

#[test]
fn referer_host_is_normalized() {
    let head = "GET / HTTP/1.1\r\nReferer: http://Example.i2p:8080/a?b\r\n\r\n";
    assert_eq!(referer_host(head).as_deref(), Some("example.i2p"));
    assert_eq!(referer_host("GET / HTTP/1.1\r\n\r\n"), None);
    // Referers that are not HTTP are ignored.
    assert_eq!(
        referer_host("GET / HTTP/1.1\r\nReferer: ftp://x/\r\n\r\n"),
        None
    );
}

#[test]
fn address_helper_flow_pages_and_insert() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let inserts = Arc::new(AtomicUsize::new(0));
    let known = Arc::new(AtomicBool::new(false));
    let matches = Arc::new(AtomicBool::new(false));
    let ops = AddressBookOps {
        insert: {
            let inserts = inserts.clone();
            Arc::new(move |_, _| {
                inserts.fetch_add(1, Ordering::SeqCst);
                true
            })
        },
        record_matches: {
            let matches = matches.clone();
            Arc::new(move |_, _| matches.load(Ordering::SeqCst))
        },
        known: {
            let known = known.clone();
            Arc::new(move |_| known.load(Ordering::SeqCst))
        },
    };
    let ctx = JumpCtx {
        addresshelper: true,
        jump_servers: vec![],
        book: Some(ops),
        outproxies: Vec::new(),
        identity_provider: None,
    };
    let jump = i2p_core::i2p_base64::encode([9u8; 32]);

    // For an unknown host with no referer, a confirmation page is shown and nothing is
    // inserted.
    match address_helper_action("new.i2p", "http://new.i2p/", &jump, false, None, &ctx) {
        HelperAction::Page { title, body } => {
            assert_eq!(title, "Addresshelper request");
            assert!(body.contains("Continue"));
            assert!(body.contains("i2paddresshelper="));
        }
        _ => panic!("expected confirm page"),
    }
    assert_eq!(inserts.load(Ordering::SeqCst), 0);

    // With a same-site referer the insert runs, and the page says as much.
    match address_helper_action(
        "new.i2p",
        "http://new.i2p/",
        &jump,
        false,
        Some("new.i2p"),
        &ctx,
    ) {
        HelperAction::Page { title, .. } => assert_eq!(title, "Addresshelper adding"),
        _ => panic!("expected added page"),
    }
    assert_eq!(inserts.load(Ordering::SeqCst), 1);

    // When the record already matches, the response redirects to the cleaned URL.
    matches.store(true, Ordering::SeqCst);
    match address_helper_action("new.i2p", "http://new.i2p/y", &jump, false, None, &ctx) {
        HelperAction::Redirect { location } => assert_eq!(location, "http://new.i2p/y"),
        _ => panic!("expected redirect"),
    }
    matches.store(false, Ordering::SeqCst);

    // For a known host whose target differs, an explicit update page is offered.
    known.store(true, Ordering::SeqCst);
    match address_helper_action("old.i2p", "http://old.i2p/", &jump, false, None, &ctx) {
        HelperAction::Page { title, body } => {
            assert_eq!(title, "Addresshelper update");
            assert!(body.contains("update=true"));
        }
        _ => panic!("expected update page"),
    }
    // A forced update coming from a foreign referer is rejected with a warning.
    match address_helper_action(
        "old.i2p",
        "http://old.i2p/",
        &jump,
        true,
        Some("evil.i2p"),
        &ctx,
    ) {
        HelperAction::Page { title, body } => {
            assert_eq!(title, "Addresshelper forced update rejected");
            assert!(body.contains("harmful"));
        }
        _ => panic!("expected forced-update page"),
    }

    // When the address helper is disabled, the feature is reported as unsupported.
    let off = JumpCtx {
        addresshelper: false,
        jump_servers: vec![],
        book: Some(AddressBookOps {
            insert: Arc::new(|_, _| true),
            record_matches: Arc::new(|_, _| false),
            known: Arc::new(|_| false),
        }),
        outproxies: Vec::new(),
        identity_provider: None,
    };
    match address_helper_action("new.i2p", "http://new.i2p/", &jump, false, None, &off) {
        HelperAction::Page { body, .. } => assert!(body.contains("not supported")),
        _ => panic!("expected not-supported page"),
    }
}

#[test]
fn host_header_is_read_case_insensitively() {
    assert_eq!(
        host_header("GET / HTTP/1.1\r\nhOsT: x.i2p:8080\r\n\r\n"),
        Some("x.i2p:8080".to_string())
    );
    assert_eq!(host_header("GET / HTTP/1.1\r\nConnection: close\r\n\r\n"), None);
}

/// `POST`, `PUT` and `DELETE` receive exactly one attempt, but with a real budget:
/// a zero total budget once made the first-byte timeout zero as well, so the
/// request loop answered `504` before creating a single stream. A safe method that
/// carried a body is not repeated either, for the first attempt has already spent
/// the body.
#[test]
fn side_effect_methods_get_one_attempt_with_a_full_response_window() {
    let window = std::time::Duration::from_secs(FIRST_RESPONSE_TIMEOUT_SECS);
    for method in ["POST", "PUT", "DELETE", "PATCH"] {
        for repeatable in [true, false] {
            let (attempts, budget) = absolute_uri_budget(method, repeatable);
            assert_eq!(attempts, 1, "{method} must not be retried");
            assert_eq!(budget, window, "{method} needs the response window");
        }
        // The first-byte timeout of the loop is `remaining.min(window)`, so a short
        // budget never outlives the window.
        let (_, budget) = absolute_uri_budget(method, true);
        assert_eq!(budget.min(window), window, "{method} must reach the origin");
    }
    for method in ["GET", "HEAD", "OPTIONS", "TRACE"] {
        let (attempts, budget) = absolute_uri_budget(method, true);
        assert_eq!(attempts, MAX_ATTEMPTS);
        assert_eq!(budget, std::time::Duration::from_secs(RETRY_BUDGET_SECS));
        // Because a body can be read only once, a bodied request receives the same
        // single attempt as a side-effecting method.
        let (attempts, budget) = absolute_uri_budget(method, false);
        assert_eq!(attempts, 1, "{method} with a body must not be retried");
        assert_eq!(budget, std::time::Duration::from_secs(RETRY_BUDGET_SECS));
    }
}

/// This structure is an in-process stand-in for the tunnel path, handing the packets
/// queued by one streaming endpoint to the other exactly as the router bridge does.
struct Loopback {
    client: Arc<Mutex<StreamingDestination>>,
    client_hash: [u8; 32],
    origin: Arc<Mutex<StreamingDestination>>,
    origin_hash: [u8; 32],
}

impl Loopback {
    fn new() -> Self {
        use i2p_core::destination::LocalDestination;
        use i2p_streaming::stream::RemoteIdentityMap;

        let alice = LocalDestination::generate();
        let bob = LocalDestination::generate();
        let ids: RemoteIdentityMap = Default::default();
        {
            let mut ids = ids.lock().expect("ids");
            ids.insert(*alice.ident_hash(), alice.identity.to_bytes());
            ids.insert(*bob.ident_hash(), bob.identity.to_bytes());
        }
        let mut client = StreamingDestination::new();
        client.set_local_identity(
            alice.identity.to_bytes(),
            alice.signing_key.to_bytes().to_vec(),
        );
        client.set_remote_identity_source(ids.clone());
        let mut origin = StreamingDestination::new();
        origin.set_local_identity(bob.identity.to_bytes(), bob.signing_key.to_bytes().to_vec());
        origin.set_remote_identity_source(ids);
        Self {
            client: Arc::new(Mutex::new(client)),
            client_hash: *alice.ident_hash(),
            origin: Arc::new(Mutex::new(origin)),
            origin_hash: *bob.ident_hash(),
        }
    }

    async fn start(self) -> Self {
        let (client, origin) = (self.client.clone(), self.origin.clone());
        let (client_hash, origin_hash) = (self.client_hash, self.origin_hash);
        let client_out = self.client.lock().await.outbox();
        let origin_out = self.origin.lock().await.outbox();
        tokio::spawn(async move {
            loop {
                {
                    let mut ep = client.lock().await;
                    ep.tick();
                }
                {
                    let mut ep = origin.lock().await;
                    ep.tick();
                }
                let to_origin: Vec<_> = {
                    let mut q = client_out.lock().expect("outbox");
                    q.drain(..).map(|p| p.bytes).collect()
                };
                let to_client: Vec<_> = {
                    let mut q = origin_out.lock().expect("outbox");
                    q.drain(..).map(|p| p.bytes).collect()
                };
                if !to_origin.is_empty() {
                    let mut ep = origin.lock().await;
                    for bytes in to_origin {
                        ep.handle_data_message_payload(&bytes, &client_hash);
                    }
                }
                if !to_client.is_empty() {
                    let mut ep = client.lock().await;
                    for bytes in to_client {
                        ep.handle_data_message_payload(&bytes, &origin_hash);
                    }
                }
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        });
        self
    }

    fn b32_host(&self) -> String {
        format!(
            "{}.b32.i2p",
            i2p_core::blinding::base32_encode(&self.origin_hash)
        )
    }
}

/// This mock origin accepts every stream and counts it, then either answers `200` and
/// closes or drops the stream without a single response byte.
fn spawn_mock_origin(
    origin: Arc<Mutex<StreamingDestination>>,
    hits: Arc<std::sync::atomic::AtomicUsize>,
    answer: bool,
) {
    tokio::spawn(async move {
        loop {
            let accepted = { origin.lock().await.accept_incoming() };
            let Some(stream) = accepted else {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                continue;
            };
            let hits = hits.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut buf = vec![0u8; 4096];
                for _ in 0..5_000 {
                    let n = match stream.lock() {
                        Ok(mut s) => s.read_some(&mut buf),
                        Err(_) => 0,
                    };
                    if n > 0 {
                        head.extend_from_slice(&buf[..n]);
                        if head.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                }
                hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if let Ok(mut s) = stream.lock() {
                    if answer {
                        s.send(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                    }
                    s.close();
                }
            });
        }
    });
}

/// This origin speaks first, greeting every accepted stream immediately without
/// waiting for a request; this reproduces the server-first case, where both sides
/// once waited for the other's greeting.
fn spawn_greeting_origin(
    origin: Arc<Mutex<StreamingDestination>>,
    accepted: Arc<std::sync::atomic::AtomicUsize>,
    banner: &'static [u8],
) {
    tokio::spawn(async move {
        loop {
            let accepted_stream = { origin.lock().await.accept_incoming() };
            let Some(stream) = accepted_stream else {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                continue;
            };
            accepted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            tokio::spawn(async move {
                if let Ok(mut s) = stream.lock() {
                    s.send(banner);
                }
                // The accepted stream is held open while the tunnel test reads from it.
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            });
        }
    });
}

/// This origin echoes and records every byte it receives, so that a test can tell one
/// delivery from a duplicated first payload.
fn spawn_echo_origin(
    origin: Arc<Mutex<StreamingDestination>>,
    received: Arc<StdMutex<Vec<u8>>>,
) {
    tokio::spawn(async move {
        loop {
            let accepted = { origin.lock().await.accept_incoming() };
            let Some(stream) = accepted else {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                continue;
            };
            let received = Arc::clone(&received);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                loop {
                    let n = match stream.lock() {
                        Ok(mut s) => s.read_some(&mut buf),
                        Err(_) => 0,
                    };
                    if n > 0 {
                        received.lock().expect("received").extend_from_slice(&buf[..n]);
                        if let Ok(mut s) = stream.lock() {
                            s.send(&buf[..n]);
                        }
                    }
                    if stream.lock().map(|s| s.status.is_terminal()).unwrap_or(true) {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                }
            });
        }
    });
}


/// Drives one proxied request through [`handle_client`] and returns the status line the
/// client received.
async fn proxy_once(
    loopback: &Loopback,
    method: &str,
    dest_ctx: Option<Arc<Mutex<DestinationContext>>>,
) -> String {
    let host = loopback.b32_host();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let streaming = loopback.client.clone();
    let handler = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let ctx = JumpCtx {
            addresshelper: true,
            jump_servers: Vec::new(),
            book: None,
            outproxies: Vec::new(),
            identity_provider: None,
        };
        handle_client(
            tcp,
            streaming,
            None,
            ctx,
            StreamGate::new(),
            dest_ctx,
            IdleStreamPool::default(),
            RequestActivity::default(),
        )
            .await
            .map_err(|e| e.to_string())
    });
    let mut client = TcpStream::connect(addr).await.expect("connect");
    let body = "payload";
    let request = format!(
        "{method} http://{host}/submit HTTP/1.1\r\nHost: {host}\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    client
        .write_all(request.as_bytes())
        .await
        .expect("write request");
    client.flush().await.expect("flush");
    let mut response = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        match tokio::time::timeout(std::time::Duration::from_secs(20), client.read(&mut buf))
            .await
        {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => {
                response.extend_from_slice(&buf[..n]);
                if response.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
        }
    }
    let status = String::from_utf8_lossy(&response)
        .lines()
        .next()
        .unwrap_or_default()
        .to_string();
    // The handler must return of its own accord rather than park the task.
    let ended = tokio::time::timeout(std::time::Duration::from_secs(20), handler).await;
    assert!(ended.is_ok(), "handle_client did not return");
    status
}

/// A raw local client that uses bare `LF` line endings, or a `Content-Length` that
/// is not plain digits, is refused with `400` before the sanitizer can merge
/// headers that it would otherwise have split.
#[tokio::test]
async fn a_malformed_request_head_is_answered_with_400() {
    let loopback = Loopback::new();
    for request in [
        "GET http://x.i2p/ HTTP/1.1\r\nX: a\nUser-Agent: leak\r\n\r\n",
        "POST http://x.i2p/ HTTP/1.1\r\nContent-Length: +5\r\n\r\nhello",
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let streaming = loopback.client.clone();
        let handler = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("accept");
            let ctx = JumpCtx {
                addresshelper: true,
                jump_servers: Vec::new(),
                book: None,
                outproxies: Vec::new(),
                identity_provider: None,
            };
            handle_client(
                tcp,
                streaming,
                None,
                ctx,
                StreamGate::new(),
                None,
                IdleStreamPool::default(),
                RequestActivity::default(),
            )
            .await
            .map_err(|e| e.to_string())
        });
        let mut browser = TcpStream::connect(addr).await.expect("connect");
        browser.write_all(request.as_bytes()).await.expect("write");
        let mut response = Vec::new();
        loop {
            let mut buf = [0u8; 256];
            let n = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                browser.read(&mut buf),
            )
            .await
            .expect("a response head")
            .expect("read");
            if n == 0 {
                break;
            }
            response.extend_from_slice(&buf[..n]);
            if response.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let status = String::from_utf8_lossy(&response);
        assert!(
            status.starts_with("HTTP/1.1 400 Bad Request"),
            "{request:?} was not refused: {status}"
        );
        let ended = tokio::time::timeout(std::time::Duration::from_secs(5), handler).await;
        assert!(ended.is_ok(), "handle_client did not return");
    }
}

/// An `HTTP/1.0` request is forwarded as 1.0, so that a compliant origin does not
/// answer it with `Transfer-Encoding: chunked`.
#[tokio::test]
async fn an_http_1_0_request_is_forwarded_as_http_1_0() {
    let loopback = Loopback::new().start().await;
    let received = Arc::new(StdMutex::new(Vec::new()));
    spawn_echo_origin(loopback.origin.clone(), received.clone());
    let addr = spawn_proxy(&loopback, IdleStreamPool::default()).await;
    let host = loopback.b32_host();

    let mut browser = TcpStream::connect(addr).await.expect("connect");
    let request = format!("GET http://{host}/old HTTP/1.0\r\nHost: {host}\r\n\r\n");
    browser
        .write_all(request.as_bytes())
        .await
        .expect("write request");
    for _ in 0..2_000 {
        if !received.lock().expect("received").is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
    }
    let seen = String::from_utf8_lossy(&received.lock().expect("received")).to_string();
    assert!(seen.starts_with("GET /old HTTP/1.0\r\n"), "{seen}");
    assert!(!seen.contains("HTTP/1.1"), "{seen}");
}

/// A `POST` carrying an absolute URI once received `504` before any stream was opened,
/// because the side-effect-safe branch budgeted zero seconds, the first-byte timeout
/// became zero with it, and the loop broke on entry.
#[tokio::test]
async fn a_post_with_an_absolute_uri_reaches_the_origin_exactly_once() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let loopback = Loopback::new().start().await;
    let hits = Arc::new(AtomicUsize::new(0));
    spawn_mock_origin(loopback.origin.clone(), hits.clone(), true);

    // A failure streak restored from the throttle snapshot: its window has already
    // passed, so the request is served, and the answer must clear the streak rather
    // than leave it for the next failure to extend.
    let dctx = Arc::new(Mutex::new(DestinationContext::new(
        i2p_core::destination::LocalDestination::generate(),
    )));
    dctx.lock()
        .await
        .restore_throttle_snapshot(&[(hex::encode(loopback.origin_hash), 0, 5)]);
    assert_eq!(dctx.lock().await.throttle_snapshot().len(), 1);

    let status = proxy_once(&loopback, "POST", Some(dctx.clone())).await;
    assert_eq!(status, "HTTP/1.1 200 OK", "the origin's answer came back");
    assert_eq!(hits.load(Ordering::SeqCst), 1, "the origin saw one request");
    assert!(
        dctx.lock().await.throttle_snapshot().is_empty(),
        "the successful connect cleared the streak"
    );
}

/// Here too the refusal path holds: a silent origin produces exactly one connection and
/// an honest `504`, never a second attempt.
#[tokio::test]
async fn a_post_that_the_origin_drops_is_not_retried() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let loopback = Loopback::new().start().await;
    let hits = Arc::new(AtomicUsize::new(0));
    spawn_mock_origin(loopback.origin.clone(), hits.clone(), false);

    let status = proxy_once(&loopback, "PUT", None).await;
    assert_eq!(status, "HTTP/1.1 504 Gateway Timeout");
    assert_eq!(hits.load(Ordering::SeqCst), 1, "no retry for PUT");
}

/// `PUT` and `DELETE` follow the same single-attempt path as `POST`.
#[tokio::test]
async fn other_side_effect_methods_also_reach_the_origin() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    for method in ["PUT", "DELETE"] {
        let loopback = Loopback::new().start().await;
        let hits = Arc::new(AtomicUsize::new(0));
        spawn_mock_origin(loopback.origin.clone(), hits.clone(), true);

        let status = proxy_once(&loopback, method, None).await;
        assert_eq!(status, "HTTP/1.1 200 OK", "{method} got its answer");
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "{method} reached the origin exactly once"
        );
    }
}

// This section covers HTTP response framing.

/// With one byte per `feed`, the detector must report completion exactly on the last
/// byte of the message, never earlier, which would cut a body, and never later, which
/// would leave the transaction parked.
#[test]
fn framing_completes_exactly_on_the_last_byte_of_the_message() {
    let cases: &[(&str, &[u8])] = &[
        // The first body is framed by `Content-Length`.
        ("GET", b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"),
        ("GET", b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
        // The chunked case carries a chunk extension and a trailer section.
        (
            "GET",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
              5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\nX-Checksum: 7\r\n\r\n",
        ),
        ("GET", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"),
        // These answers by their nature never carry a body.
        ("HEAD", b"HTTP/1.1 200 OK\r\nContent-Length: 4096\r\n\r\n"),
        ("GET", b"HTTP/1.1 204 No Content\r\n\r\n"),
        ("GET", b"HTTP/1.1 304 Not Modified\r\nETag: \"x\"\r\n\r\n"),
        // Stray CRLFs before the status line are tolerated by the detector.
        ("GET", b"\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx"),
    ];
    for (method, message) in cases {
        let mut framing = ResponseFraming::new(method);
        for (i, byte) in message.iter().enumerate() {
            let done = framing.feed(&[*byte]);
            assert_eq!(
                done,
                i + 1 == message.len(),
                "{method} {}: byte {} of {}",
                String::from_utf8_lossy(message),
                i + 1,
                message.len()
            );
        }
    }
}

/// An interim `1xx` is not the answer itself: the final response follows on the same
/// stream, and only its body ends the transaction.
#[test]
fn interim_responses_do_not_end_the_transaction() {
    let mut framing = ResponseFraming::new("GET");
    assert!(!framing.feed(b"HTTP/1.1 100 Continue\r\n\r\n"));
    assert!(!framing.feed(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n"));
    assert!(framing.feed(b"ok"));
}

/// Bodies carried without a length, as in `HTTP/1.0`, `Connection: close` or a `101`
/// switch, can be cut only at the end of the stream, and the detector must never guess
/// a boundary there.
#[test]
fn a_body_without_framing_is_left_to_the_stream_end() {
    for head in [
        &b"HTTP/1.0 200 OK\r\n\r\n"[..],
        &b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n"[..],
        &b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n"[..],
        // Nothing here resembles an HTTP status line at all.
        &b"SSH-2.0-OpenSSH_9.6\r\n\r\n"[..],
    ] {
        let mut framing = ResponseFraming::new("GET");
        assert!(!framing.feed(head), "{head:?} must stay close-delimited");
        for _ in 0..3 {
            assert!(!framing.feed(b"body bytes"), "{head:?} must never complete");
        }
    }
}

/// When the detector cannot parse a response, it falls back to close-delimited framing
/// instead of ending on a wrong guess.
#[test]
fn a_broken_chunk_never_cuts_the_body() {
    let mut framing = ResponseFraming::new("GET");
    assert!(!framing.feed(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"));
    assert!(!framing.feed(b"zz\r\n"));
    assert!(!framing.feed(b"whatever follows"), "the body must not be cut");
}

/// This is a scripted origin that reads the request head of every accepted stream and
/// then sends its segments in order, waiting for a `go` tick before each segment after
/// the first so that a test can split a response exactly at a read boundary. With
/// `hold_open` the stream is never closed, and this is the origin that once parked a
/// proxied request until the 60-second idle budget ran out.
fn spawn_scripted_origin(
    origin: Arc<Mutex<StreamingDestination>>,
    segments: Vec<&'static [u8]>,
    hold_open: bool,
    go: Arc<tokio::sync::Notify>,
) {
    tokio::spawn(async move {
        loop {
            let accepted = { origin.lock().await.accept_incoming() };
            let Some(stream) = accepted else {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                continue;
            };
            let segments = segments.clone();
            let go = go.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut buf = vec![0u8; 4096];
                for _ in 0..5_000 {
                    let n = match stream.lock() {
                        Ok(mut s) => s.read_some(&mut buf),
                        Err(_) => 0,
                    };
                    if n > 0 {
                        head.extend_from_slice(&buf[..n]);
                        if head.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                }
                for (i, segment) in segments.iter().enumerate() {
                    if i > 0 {
                        go.notified().await;
                    }
                    if let Ok(mut s) = stream.lock() {
                        s.send(segment);
                    }
                }
                if !hold_open {
                    if let Ok(mut s) = stream.lock() {
                        s.close();
                    }
                }
            });
        }
    });
}

/// Drives one absolute-URI request through [`handle_client`] and reads the browser side
/// to EOF. The `unlock_origin_after` threshold lets the test release the scripted
/// origin's next segment once the browser has that many bytes; the return value is what
/// the browser saw and how long the transaction took to end.
async fn proxy_to_eof(
    loopback: &Loopback,
    method: &str,
    unlock_origin_after: Option<usize>,
    go: Arc<tokio::sync::Notify>,
    gate: StreamGate,
) -> (Vec<u8>, std::time::Duration) {
    let host = loopback.b32_host();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let streaming = loopback.client.clone();
    let handler = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let ctx = JumpCtx {
            addresshelper: true,
            jump_servers: Vec::new(),
            book: None,
            outproxies: Vec::new(),
            identity_provider: None,
        };
        handle_client(
            tcp,
            streaming,
            None,
            ctx,
            gate,
            None,
            IdleStreamPool::default(),
            RequestActivity::default(),
        )
        .await
        .map_err(|e| e.to_string())
    });
    let request = format!(
        "{method} http://{host}/framing HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    );
    let mut client = TcpStream::connect(addr).await.expect("connect");
    let started = std::time::Instant::now();
    client
        .write_all(request.as_bytes())
        .await
        .expect("write request");
    client.flush().await.expect("flush");
    let mut response = Vec::new();
    let mut released = unlock_origin_after.is_none();
    let mut buf = [0u8; 4096];
    loop {
        // The browser is not expected to wait out the idle budget, so a response that
        // never ends here fails the elapsed-time assertion below.
        match tokio::time::timeout(std::time::Duration::from_secs(90), client.read(&mut buf))
            .await
        {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => {
                response.extend_from_slice(&buf[..n]);
                if !released && response.len() >= unlock_origin_after.unwrap_or(usize::MAX) {
                    released = true;
                    go.notify_one();
                }
            }
        }
    }
    let elapsed = started.elapsed();
    let ended = tokio::time::timeout(std::time::Duration::from_secs(30), handler).await;
    assert!(ended.is_ok(), "handle_client did not return");
    (response, elapsed)
}

/// Runs `method` against one scripted response and requires the transaction to end on
/// the last body byte, with the origin still holding the stream open.
async fn assert_ends_on_the_body(method: &str, response: &'static [u8]) {
    let loopback = Loopback::new().start().await;
    let go = Arc::new(tokio::sync::Notify::new());
    spawn_scripted_origin(loopback.origin.clone(), vec![response], true, go.clone());
    let (seen, elapsed) = proxy_to_eof(&loopback, method, None, go, StreamGate::new()).await;
    assert_eq!(seen, response, "{method}: the browser got the whole response");
    assert!(
        elapsed < std::time::Duration::from_secs(5),
        "{method} {} took {elapsed:?} although the body was complete",
        String::from_utf8_lossy(response)
    );
}

/// A complete `Content-Length` body ends the transaction right there, even though
/// the origin keeps its half of the stream open; the request once stayed parked
/// until `BODY_IDLE_TIMEOUT`.
#[tokio::test]
async fn a_content_length_body_ends_the_transaction_while_the_origin_holds_the_stream() {
    assert_ends_on_the_body(
        "GET",
        &b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello"[..],
    )
    .await;
}

/// With `Transfer-Encoding: chunked`, even when the chunk data and the chunk-size line
/// are split across reads, the transaction ends on the final `0\r\n\r\n`.
#[tokio::test]
async fn a_chunked_body_split_across_reads_still_ends_the_transaction() {
    let loopback = Loopback::new().start().await;
    let go = Arc::new(tokio::sync::Notify::new());
    let first = &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel"[..];
    let rest = &b"lo\r\n6;ext=1\r\n world\r\n0\r\nX-Trailer: 1\r\n\r\n"[..];
    spawn_scripted_origin(
        loopback.origin.clone(),
        vec![first, rest],
        true,
        go.clone(),
    );
    let (seen, elapsed) =
        proxy_to_eof(&loopback, "GET", Some(first.len()), go, StreamGate::new()).await;
    let mut expected = first.to_vec();
    expected.extend_from_slice(rest);
    assert_eq!(seen, expected);
    assert!(
        elapsed < std::time::Duration::from_secs(5),
        "the split chunked body took {elapsed:?}"
    );
}

/// A `HEAD` response carries no body at all, not even the `Content-Length` it
/// announces, so the head alone is the whole transaction.
#[tokio::test]
async fn a_head_response_ends_after_the_head() {
    assert_ends_on_the_body(
        "HEAD",
        &b"HTTP/1.1 200 OK\r\nContent-Length: 4096\r\nContent-Type: text/html\r\n\r\n"[..],
    )
    .await;
}

/// Neither `204` nor `304` ever carries a body, whatever its headers say.
#[tokio::test]
async fn bodiless_statuses_end_after_the_head() {
    assert_ends_on_the_body("GET", &b"HTTP/1.1 204 No Content\r\n\r\n"[..]).await;
    assert_ends_on_the_body(
        "GET",
        &b"HTTP/1.1 304 Not Modified\r\nETag: \"abc\"\r\n\r\n"[..],
    )
    .await;
}

/// Even with `Connection: close`, a declared length still ends the transaction on the
/// body and not on the `FIN` the origin is holding back.
#[tokio::test]
async fn a_close_marked_response_ends_on_its_declared_body() {
    assert_ends_on_the_body(
        "GET",
        &b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok"[..],
    )
    .await;
}

/// The fallback still works: a body with no length ends when the origin closes, and
/// every byte of it reaches the browser.
#[tokio::test]
async fn a_close_delimited_body_ends_when_the_origin_closes() {
    let loopback = Loopback::new().start().await;
    let go = Arc::new(tokio::sync::Notify::new());
    let response = &b"HTTP/1.0 200 OK\r\n\r\nuntil the origin closes"[..];
    spawn_scripted_origin(loopback.origin.clone(), vec![response], false, go.clone());
    let (seen, elapsed) = proxy_to_eof(&loopback, "GET", None, go, StreamGate::new()).await;
    assert_eq!(seen, response);
    assert!(elapsed < std::time::Duration::from_secs(5));
}

/// The stream slot returns the moment the body is complete, so more than
/// `MAX_STREAMS_PER_DESTINATION` sequential requests against one destination all pass
/// while the origin holds every stream open.
#[tokio::test]
async fn a_completed_body_gives_the_stream_slot_back() {
    let loopback = Loopback::new().start().await;
    let gate = StreamGate::new();
    let hash = loopback.origin_hash;
    let response = &b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"[..];
    let go = Arc::new(tokio::sync::Notify::new());
    spawn_scripted_origin(loopback.origin.clone(), vec![response], true, go.clone());
    for i in 0..=MAX_STREAMS_PER_DESTINATION {
        let (seen, elapsed) =
            proxy_to_eof(&loopback, "GET", None, go.clone(), gate.clone()).await;
        assert_eq!(seen, response, "request {i}");
        assert!(
            elapsed < std::time::Duration::from_secs(5),
            "request {i} took {elapsed:?}"
        );
        assert_eq!(
            gate.slots(&hash).available_permits(),
            MAX_STREAMS_PER_DESTINATION,
            "the slot of request {i} was not released"
        );
    }
}

// This section covers HTTP keep-alive stream pooling.

/// This keep-alive origin serves the requests of every stream in turn. The first
/// `answers_per_stream` requests of a stream receive `response`; the next makes it
/// close the stream without answering, as an origin does whose keep-alive ran out while
/// the proxy held the stream idle. Every request line it reads is logged, and every
/// accepted stream is counted.
fn spawn_keepalive_origin(
    origin: Arc<Mutex<StreamingDestination>>,
    response: &'static [u8],
    answers_per_stream: usize,
    seen: Arc<StdMutex<Vec<String>>>,
    accepted: Arc<std::sync::atomic::AtomicUsize>,
) {
    tokio::spawn(async move {
        loop {
            let next = { origin.lock().await.accept_incoming() };
            let Some(stream) = next else {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                continue;
            };
            accepted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let mut pending: Vec<u8> = Vec::new();
                let mut answered = 0usize;
                for _ in 0..60_000 {
                    let (n, ended) = {
                        let Ok(mut s) = stream.lock() else { return };
                        let n = s.read_some(&mut buf);
                        (n, n == 0 && s.status.is_terminal())
                    };
                    if ended {
                        return;
                    }
                    pending.extend_from_slice(&buf[..n]);
                    while let Some(end) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&pending[..end + 4]).to_string();
                        let body = head
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        if pending.len() < end + 4 + body {
                            break;
                        }
                        pending.drain(..end + 4 + body);
                        seen.lock()
                            .expect("seen")
                            .push(head.lines().next().unwrap_or_default().to_string());
                        let Ok(mut s) = stream.lock() else { return };
                        if answered < answers_per_stream {
                            s.send(response);
                            answered += 1;
                        } else {
                            s.close();
                            return;
                        }
                    }
                    if n == 0 {
                        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                    }
                }
            });
        }
    });
}

/// This origin answers the first request of every stream and then keeps the stream
/// open in silence, so the stream the proxy parks has been dropped by the origin in
/// every way that matters although nothing on the wire says so: the stale
/// keep-alive stream.
fn spawn_answer_once_then_silent_origin(
    origin: Arc<Mutex<StreamingDestination>>,
    accepted: Arc<std::sync::atomic::AtomicUsize>,
) {
    tokio::spawn(async move {
        loop {
            let next = { origin.lock().await.accept_incoming() };
            let Some(stream) = next else {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                continue;
            };
            accepted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let mut pending: Vec<u8> = Vec::new();
                let mut answered = false;
                loop {
                    let n = match stream.lock() {
                        Ok(mut s) => {
                            let n = s.read_some(&mut buf);
                            if s.status.is_terminal() {
                                return;
                            }
                            n
                        }
                        Err(_) => return,
                    };
                    pending.extend_from_slice(&buf[..n]);
                    if !answered && pending.windows(4).any(|w| w == b"\r\n\r\n") {
                        if let Ok(mut s) = stream.lock() {
                            s.send(KEEPALIVE_OK);
                        }
                        answered = true;
                    }
                    if n == 0 {
                        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                    }
                }
            });
        }
    });
}

/// This helper starts the proxy listener over the loopback endpoint with a shared
/// `pool`, where every accepted browser connection runs [`handle_client`].
async fn spawn_proxy(loopback: &Loopback, pool: IdleStreamPool) -> std::net::SocketAddr {
    spawn_proxy_with_gate(loopback, pool, StreamGate::new()).await
}

/// [`spawn_proxy`] over a caller-owned gate, so that a test can hold the
/// destination's stream slots and control when a request leaves `gate.acquire`.
async fn spawn_proxy_with_gate(
    loopback: &Loopback,
    pool: IdleStreamPool,
    gate: StreamGate,
) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let streaming = loopback.client.clone();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else { return };
            let ctx = JumpCtx {
                addresshelper: true,
                jump_servers: Vec::new(),
                book: None,
                outproxies: Vec::new(),
                identity_provider: None,
            };
            tokio::spawn(handle_client(
                tcp,
                streaming.clone(),
                None,
                ctx,
                gate.clone(),
                None,
                pool.clone(),
                RequestActivity::default(),
            ));
        }
    });
    addr
}

/// Reads one response framed by `Content-Length` from the browser socket, leaving any
/// bytes past it in `pending`.
async fn read_one_response(browser: &mut TcpStream, pending: &mut Vec<u8>) -> Vec<u8> {
    let mut buf = [0u8; 4096];
    loop {
        if let Some(end) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&pending[..end + 4]).to_string();
            let body = head
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse::<usize>().ok())
                        .flatten()
                })
                .unwrap_or(0);
            if pending.len() >= end + 4 + body {
                return pending.drain(..end + 4 + body).collect();
            }
        }
        match tokio::time::timeout(std::time::Duration::from_secs(20), browser.read(&mut buf))
            .await
        {
            Ok(Ok(n)) if n > 0 => pending.extend_from_slice(&buf[..n]),
            other => panic!("no complete response: {other:?}, got {pending:?}"),
        }
    }
}

/// Asserts that the proxy closes the browser socket within a few seconds.
async fn assert_browser_closed(browser: &mut TcpStream) {
    let mut buf = [0u8; 64];
    let r = tokio::time::timeout(std::time::Duration::from_secs(5), browser.read(&mut buf))
        .await;
    assert!(
        matches!(r, Ok(Ok(0)) | Ok(Err(_))),
        "the proxy kept a non-persistent browser connection open: {r:?}"
    );
}

/// A browser's next click arrives after the previous response has been handled, so this
/// waits until the finished stream is parked.
async fn wait_idle(pool: &IdleStreamPool, n: usize) {
    for _ in 0..2_000 {
        if pool.idle_count() == n {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
    panic!("pool holds {} idle streams, expected {n}", pool.idle_count());
}

fn get(host: &str, path: &str, extra: &str) -> String {
    format!("GET http://{host}{path} HTTP/1.1\r\nHost: {host}\r\n{extra}\r\n")
}

const KEEPALIVE_OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

/// A browser that asks to close its own socket must not cost the origin its stream:
/// the parked stream outlives the browser connection and the next request rides it.
#[tokio::test]
async fn a_client_connection_close_still_parks_the_upstream_stream() {
    let loopback = Loopback::new().start().await;
    let pool = IdleStreamPool::default();
    let addr = spawn_proxy(&loopback, pool.clone()).await;
    let host = loopback.b32_host();
    let seen = Arc::new(StdMutex::new(Vec::new()));
    let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    spawn_keepalive_origin(
        loopback.origin.clone(),
        KEEPALIVE_OK,
        8,
        seen.clone(),
        accepted.clone(),
    );

    let mut browser = TcpStream::connect(addr).await.expect("connect");
    browser
        .write_all(get(&host, "/one", "Connection: close\r\n").as_bytes())
        .await
        .expect("write");
    assert_eq!(
        read_one_response(&mut browser, &mut Vec::new()).await,
        KEEPALIVE_OK
    );
    assert_browser_closed(&mut browser).await;
    // The client socket is gone, while the upstream stream remains alive.
    wait_idle(&pool, 1).await;

    let mut browser = TcpStream::connect(addr).await.expect("connect");
    browser
        .write_all(get(&host, "/two", "Connection: close\r\n").as_bytes())
        .await
        .expect("write");
    assert_eq!(
        read_one_response(&mut browser, &mut Vec::new()).await,
        KEEPALIVE_OK
    );
    assert_eq!(
        pool.opened(),
        1,
        "the second browser must ride the parked stream"
    );
    assert_eq!(
        accepted.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the origin saw a single stream"
    );
    wait_idle(&pool, 1).await;
}

/// A parked stream that the origin silently dropped looks exactly like a slow one,
/// so a request sent on it receives the short reuse budget and then repeats itself
/// on a fresh stream, not after the full 120-second first-byte timeout.
#[tokio::test]
async fn a_stale_pooled_stream_is_replaced_after_the_reuse_timeout() {
    let loopback = Loopback::new().start().await;
    let pool = IdleStreamPool::default();
    let addr = spawn_proxy(&loopback, pool.clone()).await;
    let host = loopback.b32_host();
    let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    spawn_answer_once_then_silent_origin(loopback.origin.clone(), accepted.clone());

    let mut browser = TcpStream::connect(addr).await.expect("connect");
    browser
        .write_all(get(&host, "/one", "").as_bytes())
        .await
        .expect("write");
    assert_eq!(
        read_one_response(&mut browser, &mut Vec::new()).await,
        KEEPALIVE_OK
    );
    wait_idle(&pool, 1).await;
    drop(browser);

    let started = std::time::Instant::now();
    let mut browser = TcpStream::connect(addr).await.expect("connect");
    browser
        .write_all(get(&host, "/two", "").as_bytes())
        .await
        .expect("write");
    // `read_one_response` gives up after 20 seconds, so a regression to the 120-second
    // fresh-stream budget fails here rather than hanging the test suite.
    assert_eq!(
        read_one_response(&mut browser, &mut Vec::new()).await,
        KEEPALIVE_OK
    );
    let elapsed = started.elapsed();
    assert!(
        elapsed >= REUSED_FIRST_BYTE_TIMEOUT,
        "the parked stream gets its own budget first: {elapsed:?}"
    );
    assert!(
        elapsed < std::time::Duration::from_secs(60),
        "a silent parked stream must be replaced in ~15 s, not 120: {elapsed:?}"
    );
    assert_eq!(
        pool.opened(),
        2,
        "one fresh stream replaced the dead parked one"
    );
    assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 2);
}

#[test]
fn reused_streams_get_the_short_first_byte_budget() {
    let full = std::time::Duration::from_secs(FIRST_RESPONSE_TIMEOUT_SECS);
    assert_eq!(first_byte_budget(full, false), full);
    assert_eq!(first_byte_budget(full, true), REUSED_FIRST_BYTE_TIMEOUT);
    // The patience granted to a reused stream never outlives a shorter remaining
    // budget.
    let short = std::time::Duration::from_secs(3);
    assert_eq!(first_byte_budget(short, true), short);
    assert_eq!(first_byte_budget(short, false), short);
}

/// A browser that hung up in the middle of its request while that request waited
/// for a stream slot must not cost an I2P stream: when the slot frees up, the proxy
/// sees the unfinished body and never calls `create_outgoing_stream`. A request
/// whose declared body has already gone through is a plain `SHUT_WR` and is served.
#[tokio::test]
async fn browser_hangup_while_waiting_in_the_gate_costs_no_stream() {
    let loopback = Loopback::new().start().await;
    let gate = StreamGate::new();
    let slots = gate.slots(&loopback.origin_hash);
    // The destination's budget is filled so that the request must park in
    // `gate.acquire`, the very window in which the browser goes away.
    let held: Vec<_> = {
        let mut v = Vec::new();
        for _ in 0..MAX_STREAMS_PER_DESTINATION {
            v.push(slots.clone().acquire_owned().await.expect("slot"));
        }
        v
    };
    let pool = IdleStreamPool::default();
    let addr = spawn_proxy_with_gate(&loopback, pool.clone(), gate).await;
    let host = loopback.b32_host();

    let mut browser = TcpStream::connect(addr).await.expect("connect");
    browser
        .write_all(
            format!(
                "POST http://{host}/upload HTTP/1.1\r\nHost: {host}\r\n\
                 Content-Length: 32\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .expect("write");
    // The request is parked here: its head has been parsed and the task now waits for a
    // slot.
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    browser.shutdown().await.expect("shutdown");
    // The `FIN` is given time to reach the proxy before its slot frees up.
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert_eq!(pool.opened(), 0, "nothing is dialled while the gate is full");

    drop(held);
    // The permit's return proves that the request has left `gate.acquire`.
    for _ in 0..2_000 {
        if slots.available_permits() == MAX_STREAMS_PER_DESTINATION {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
    assert_eq!(
        slots.available_permits(),
        MAX_STREAMS_PER_DESTINATION,
        "the request must leave the gate"
    );
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert_eq!(
        pool.opened(),
        0,
        "a dead browser must not open an I2P stream"
    );
    assert_eq!(pool.idle_count(), 0);
    assert_browser_closed(&mut browser).await;
}

/// A browser that half-closed its sending side right after the request, with
/// `SHUT_WR`, still reads the response however long the destination takes. The old
/// three-second post-EOF drain window used to kill the transfer before the answer
/// arrived; the pump now drains for thirty seconds, as the reference behaviour
/// does.
#[tokio::test]
async fn a_half_closed_browser_still_receives_the_response() {
    let loopback = Loopback::new().start().await;
    let pool = IdleStreamPool::default();
    let addr = spawn_proxy(&loopback, pool.clone()).await;
    let host = loopback.b32_host();
    let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    // The answer is due well past the old three-second drain window.
    spawn_slow_first_origin(
        loopback.origin.clone(),
        accepted.clone(),
        std::time::Duration::from_secs(4),
    );

    let mut browser = TcpStream::connect(addr).await.expect("connect");
    browser
        .write_all(get(&host, "/", "").as_bytes())
        .await
        .expect("write");
    // The `GET` is complete, so shutting the sending side down is a half-close and not
    // a hang-up.
    browser.shutdown().await.expect("shutdown");
    assert_eq!(
        read_one_response(&mut browser, &mut Vec::new()).await,
        KEEPALIVE_OK
    );
}

/// This origin accepts every stream and never answers, leaving the destination silent
/// so that only the browser side can end the exchange.
fn spawn_silent_origin(
    origin: Arc<Mutex<StreamingDestination>>,
    accepted: Arc<std::sync::atomic::AtomicUsize>,
) {
    tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            let next = { origin.lock().await.accept_incoming() };
            if let Some(stream) = next {
                accepted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                held.push(stream);
            }
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
    });
}

/// This origin answers every stream and answers the first only after `first_delay`,
/// the window in which a cold host's parallel requests must wait on the probe
/// instead of dialling streams of their own.
fn spawn_slow_first_origin(
    origin: Arc<Mutex<StreamingDestination>>,
    accepted: Arc<std::sync::atomic::AtomicUsize>,
    first_delay: std::time::Duration,
) {
    tokio::spawn(async move {
        loop {
            let next = { origin.lock().await.accept_incoming() };
            let Some(stream) = next else {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                continue;
            };
            let order = accepted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let mut head = Vec::new();
                for _ in 0..5_000 {
                    let n = match stream.lock() {
                        Ok(mut s) => s.read_some(&mut buf),
                        Err(_) => 0,
                    };
                    if n > 0 {
                        head.extend_from_slice(&buf[..n]);
                        if head.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                }
                if order == 0 {
                    tokio::time::sleep(first_delay).await;
                }
                if let Ok(mut s) = stream.lock() {
                    s.send(KEEPALIVE_OK);
                }
            });
        }
    });
}

/// A browser that closed its tab before the first response byte must end the
/// request: no `RETRY_PACING` sleep and no second `SYN` into a dead socket. Here
/// the browser died in the middle of its declared body, the one hang-up that is
/// unambiguous, since a complete request may simply end in `SHUT_WR` and still read
/// the response.
#[tokio::test]
async fn a_browser_gone_before_the_first_byte_stops_the_retry_loop() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let loopback = Loopback::new().start().await;
    let accepted = Arc::new(AtomicUsize::new(0));
    spawn_silent_origin(loopback.origin.clone(), accepted.clone());
    let gate = StreamGate::new();
    let slots = gate.slots(&loopback.origin_hash);
    let pool = IdleStreamPool::default();
    let addr = spawn_proxy_with_gate(&loopback, pool.clone(), gate).await;
    let host = loopback.b32_host();

    let mut browser = TcpStream::connect(addr).await.expect("connect");
    browser
        .write_all(
            format!(
                "GET http://{host}/gone.png HTTP/1.1\r\nHost: {host}\r\n\
                 Content-Length: 8\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .expect("write");
    browser.flush().await.expect("flush");
    // The browser hangs up only once the request is on its stream, for a socket
    // already gone when the dial is due belongs to the gate check and not to the
    // retry path this test is about.
    for _ in 0..2_000 {
        if pool.opened() >= 1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
    assert_eq!(pool.opened(), 1, "the request must dial its stream");
    browser.shutdown().await.expect("shutdown");

    // Until the request returns its slot, the pump drains the half-closed socket for
    // `EOF_DRAIN_WINDOW`, thirty seconds in the reference behaviour, and the retry loop
    // must end there.
    let mut released = false;
    for _ in 0..5_000 {
        if slots.available_permits() == MAX_STREAMS_PER_DESTINATION {
            released = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(
        released,
        "the request kept its destination slot after the browser left"
    );
    assert_eq!(pool.opened(), 1, "only the first stream was dialled");

    // A retry would dial its stream five seconds after the pump returned.
    tokio::time::sleep(std::time::Duration::from_secs(6)).await;
    assert_eq!(
        pool.opened(),
        1,
        "a retry dialled a stream into a dead socket"
    );
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
}

/// Four sockets of one cold page must not become four `SYN`s racing the same cold
/// lease-set lookup: one request probes the host and the rest dial once it has
/// answered.
#[tokio::test]
async fn parallel_requests_to_a_cold_host_share_one_probe() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let loopback = Loopback::new().start().await;
    let accepted = Arc::new(AtomicUsize::new(0));
    spawn_slow_first_origin(
        loopback.origin.clone(),
        accepted.clone(),
        std::time::Duration::from_millis(800),
    );
    let pool = IdleStreamPool::default();
    let addr = spawn_proxy(&loopback, pool.clone()).await;
    let host = loopback.b32_host();

    // A port of its own for each request keeps the idle pool out of the picture, so
    // that every request must dial once the probe is through.
    let mut browsers = Vec::new();
    for i in 0..MAX_STREAMS_PER_DESTINATION {
        let mut browser = TcpStream::connect(addr).await.expect("connect");
        let authority = format!("{host}:{}", 8080 + i);
        browser
            .write_all(get(&authority, &format!("/img{i}.png"), "").as_bytes())
            .await
            .expect("write");
        browsers.push(browser);
    }
    // The first request is allowed to reach the origin, and then its siblings are
    // checked to be still waiting; without synchronisation all four streams would be
    // dialled within the 50 ms pacing gaps.
    for _ in 0..2_000 {
        if accepted.load(Ordering::SeqCst) >= 1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(
        pool.opened(),
        1,
        "parallel requests dialled before the cold probe answered"
    );
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        1,
        "the origin saw one stream before the probe answered"
    );

    for (i, browser) in browsers.iter_mut().enumerate() {
        let response = read_one_response(browser, &mut Vec::new()).await;
        assert_eq!(response, KEEPALIVE_OK, "request {i}");
    }
    assert_eq!(
        pool.opened(),
        MAX_STREAMS_PER_DESTINATION as u64,
        "after the probe answered each request dialled its own stream"
    );
    assert_eq!(accepted.load(Ordering::SeqCst), MAX_STREAMS_PER_DESTINATION);
}

/// A browser opens four sockets at once and the gate grants all four slots
/// immediately, yet the fresh streams behind them must still be dialled
/// [`SYN_PACING_INTERVAL`] apart rather than firing one `SYN` burst into the same
/// inbound gateway.
#[tokio::test]
async fn parallel_requests_pace_their_fresh_streams() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let loopback = Loopback::new().start().await;
    let accepted = Arc::new(AtomicUsize::new(0));
    spawn_keepalive_origin(
        loopback.origin.clone(),
        KEEPALIVE_OK,
        usize::MAX,
        Arc::new(StdMutex::new(Vec::new())),
        accepted.clone(),
    );
    let pool = IdleStreamPool::default();
    let addr = spawn_proxy(&loopback, pool.clone()).await;
    let host = loopback.b32_host();

    // Four sockets are opened and all are written before the first response is read. A
    // port of its own for each request keeps the idle pool from satisfying a later
    // request with an earlier one's parked stream, since pacing is per destination and
    // every request must dial for itself.
    let mut browsers = Vec::new();
    for i in 0..MAX_STREAMS_PER_DESTINATION {
        let mut browser = TcpStream::connect(addr).await.expect("connect");
        let authority = format!("{host}:{}", 8080 + i);
        browser
            .write_all(get(&authority, &format!("/img{i}.png"), "").as_bytes())
            .await
            .expect("write");
        browsers.push(browser);
    }
    for browser in &mut browsers {
        let response = read_one_response(browser, &mut Vec::new()).await;
        assert_eq!(response, KEEPALIVE_OK);
    }

    let mut opened = pool.open_times();
    assert_eq!(
        opened.len(),
        MAX_STREAMS_PER_DESTINATION,
        "every request needs its own stream"
    );
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        MAX_STREAMS_PER_DESTINATION,
        "the origin saw one stream per request"
    );
    opened.sort();
    // The gate reserves slots [`SYN_PACING_INTERVAL`] apart, but a wake-up can land
    // late: the Windows timer tick is 15.6 ms, so one gap may fall shorter than the
    // interval while the total span stays intact. Both are checked, for a burst would
    // still fail every gap and a halved pacing would fail the span.
    for pair in opened.windows(2) {
        let gap = pair[1].duration_since(pair[0]);
        assert!(
            gap >= std::time::Duration::from_millis(30),
            "two fresh streams only {gap:?} apart"
        );
    }
    let span = opened[opened.len() - 1].duration_since(opened[0]);
    let paced = SYN_PACING_INTERVAL * (MAX_STREAMS_PER_DESTINATION as u32 - 1);
    assert!(
        span >= paced - std::time::Duration::from_millis(15),
        "four fresh streams spanned only {span:?}, expected about {paced:?}"
    );
}

/// A stream drawn from the idle pool finished its handshake long ago, so the
/// request riding it must not wait for the pacing meant for fresh dials.
#[tokio::test]
async fn a_pooled_stream_is_not_paced() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let loopback = Loopback::new().start().await;
    let accepted = Arc::new(AtomicUsize::new(0));
    spawn_keepalive_origin(
        loopback.origin.clone(),
        KEEPALIVE_OK,
        usize::MAX,
        Arc::new(StdMutex::new(Vec::new())),
        accepted.clone(),
    );
    let gate = StreamGate::new();
    let pool = IdleStreamPool::default();
    let addr = spawn_proxy_with_gate(&loopback, pool.clone(), gate.clone()).await;
    let host = loopback.b32_host();
    let mut browser = TcpStream::connect(addr).await.expect("connect");
    let mut pending = Vec::new();

    browser
        .write_all(get(&host, "/first", "").as_bytes())
        .await
        .expect("write");
    assert_eq!(
        read_one_response(&mut browser, &mut pending).await,
        KEEPALIVE_OK
    );
    wait_idle(&pool, 1).await;
    let dial = gate.last_dial_ms(&loopback.origin_hash);
    assert_ne!(dial, 0, "the first request dialled a fresh stream");

    browser
        .write_all(get(&host, "/second", "").as_bytes())
        .await
        .expect("write");
    assert_eq!(
        read_one_response(&mut browser, &mut pending).await,
        KEEPALIVE_OK
    );

    // The request took the parked stream and never asked the gate for a dial turn,
    // which a reservation would have recorded by moving the stamp. Wall-clock latency
    // cannot tell the two apart, for the pump's 100 ms watchdog dominates a single
    // response.
    assert_eq!(
        gate.last_dial_ms(&loopback.origin_hash),
        dial,
        "a pooled request must not reserve a dial slot"
    );
    assert_eq!(pool.opened(), 1, "the second request reused the parked stream");
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
}

/// Three sequential `GET`s towards one destination ride a single I2P stream: two on one
/// persistent browser connection, and the third on a new browser connection that takes
/// the parked stream from the pool.
#[tokio::test]
async fn sequential_gets_share_one_i2p_stream() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let loopback = Loopback::new().start().await;
    let seen = Arc::new(StdMutex::new(Vec::new()));
    let accepted = Arc::new(AtomicUsize::new(0));
    spawn_keepalive_origin(
        loopback.origin.clone(),
        KEEPALIVE_OK,
        usize::MAX,
        seen.clone(),
        accepted.clone(),
    );
    let pool = IdleStreamPool::default();
    let addr = spawn_proxy(&loopback, pool.clone()).await;
    let host = loopback.b32_host();

    let mut browser = TcpStream::connect(addr).await.expect("connect");
    let mut pending = Vec::new();
    for i in 0..2 {
        browser
            .write_all(get(&host, &format!("/r{i}"), "").as_bytes())
            .await
            .expect("write");
        let response = read_one_response(&mut browser, &mut pending).await;
        assert_eq!(response, KEEPALIVE_OK, "request {i}");
        wait_idle(&pool, 1).await;
    }
    drop(browser);

    let mut browser = TcpStream::connect(addr).await.expect("connect");
    browser
        .write_all(get(&host, "/r2", "").as_bytes())
        .await
        .expect("write");
    let response = read_one_response(&mut browser, &mut Vec::new()).await;
    assert_eq!(response, KEEPALIVE_OK, "request 2");
    wait_idle(&pool, 1).await;

    assert_eq!(pool.opened(), 1, "create_outgoing_stream ran once");
    assert_eq!(accepted.load(Ordering::SeqCst), 1, "the origin saw one stream");
    assert_eq!(
        *seen.lock().expect("seen"),
        vec![
            "GET /r0 HTTP/1.1".to_string(),
            "GET /r1 HTTP/1.1".to_string(),
            "GET /r2 HTTP/1.1".to_string()
        ]
    );
}

/// A response that ends the upstream connection, whether through `Connection: close` or
/// through `Upgrade`, never parks its I2P stream in `IdleStreamPool`.
///
/// Decoupling, a strictly framed `HTTP/1.1` response with `Connection: close` has
/// the hop-by-hop `close` token stripped so that the local browser socket stays
/// open for the next request while the upstream I2P stream closes normally;
/// `Upgrade` responses still close both sides.
#[tokio::test]
async fn close_or_upgrade_never_returns_the_stream_to_the_pool() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    // In this first case the origin sends `Connection: close` with an explicit
    // `Content-Length`. The upstream stream is not parked, yet the browser reuses one
    // local TCP socket across two consecutive requests and never sees
    // `Connection: close`.
    {
        let response = b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok";
        let expected = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        let loopback = Loopback::new().start().await;
        let seen = Arc::new(StdMutex::new(Vec::new()));
        let accepted = Arc::new(AtomicUsize::new(0));
        spawn_keepalive_origin(
            loopback.origin.clone(),
            response,
            usize::MAX,
            seen.clone(),
            accepted.clone(),
        );
        let pool = IdleStreamPool::default();
        let addr = spawn_proxy(&loopback, pool.clone()).await;
        let host = loopback.b32_host();
        let mut browser = TcpStream::connect(addr).await.expect("connect");
        let mut pending = Vec::new();
        for i in 0..2 {
            browser
                .write_all(get(&host, &format!("/r{i}"), "").as_bytes())
                .await
                .expect("write");
            let got = read_one_response(&mut browser, &mut pending).await;
            assert_eq!(got, expected, "decoupled request {i}");
            assert_eq!(pool.idle_count(), 0, "request {i} must not park upstream stream");
        }
        assert_eq!(pool.opened(), 2, "each request opened a fresh upstream I2P stream");
        assert_eq!(accepted.load(Ordering::SeqCst), 2);
    }

    // In the second case an `Upgrade` closes both the upstream stream and the browser
    // socket.
    {
        let response =
            b"HTTP/1.1 200 OK\r\nConnection: Upgrade\r\nUpgrade: h2c\r\nContent-Length: 2\r\n\r\nok";
        let loopback = Loopback::new().start().await;
        let seen = Arc::new(StdMutex::new(Vec::new()));
        let accepted = Arc::new(AtomicUsize::new(0));
        spawn_keepalive_origin(
            loopback.origin.clone(),
            response,
            usize::MAX,
            seen.clone(),
            accepted.clone(),
        );
        let pool = IdleStreamPool::default();
        let addr = spawn_proxy(&loopback, pool.clone()).await;
        let host = loopback.b32_host();
        for i in 0..2 {
            let mut browser = TcpStream::connect(addr).await.expect("connect");
            browser
                .write_all(get(&host, "/", "").as_bytes())
                .await
                .expect("write");
            let got = read_one_response(&mut browser, &mut Vec::new()).await;
            assert_eq!(got, response, "upgrade request {i}");
            assert_browser_closed(&mut browser).await;
            assert_eq!(pool.idle_count(), 0, "upgrade request {i} parked its stream");
        }
        assert_eq!(pool.opened(), 2, "upgrade: every request needs a fresh stream");
        assert_eq!(accepted.load(Ordering::SeqCst), 2);
    }
}

/// Clearnet `GET` and `CONNECT` route through the configured I2P outproxy, keeping
/// the absolute-URI form for `GET` and issuing an upstream `CONNECT` for tunnels,
/// while loopback targets are refused locally.
#[tokio::test]
async fn outproxy_routes_clearnet_get_and_connect_and_blocks_loopback() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let loopback = Loopback::new().start().await;
    let outproxy_b32 = loopback.b32_host();
    let seen = Arc::new(StdMutex::new(Vec::new()));
    let accepted = Arc::new(AtomicUsize::new(0));

    // This mock I2P outproxy answers an absolute-URI `GET` with `200`, answers
    // `CONNECT` with `200` and then echoes one tunnel frame.
    {
        let origin = loopback.origin.clone();
        let seen = seen.clone();
        let accepted = accepted.clone();
        tokio::spawn(async move {
            loop {
                let next = { origin.lock().await.accept_incoming() };
                let Some(stream) = next else {
                    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                    continue;
                };
                accepted.fetch_add(1, Ordering::SeqCst);
                let seen = seen.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let mut head = Vec::new();
                    for _ in 0..5000 {
                        let n = stream.lock().map(|mut s| s.read_some(&mut buf)).unwrap_or(0);
                        if n > 0 {
                            head.extend_from_slice(&buf[..n]);
                            if head.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                    }
                    let req_line = String::from_utf8_lossy(&head)
                        .lines()
                        .next()
                        .unwrap_or_default()
                        .to_string();
                    seen.lock().expect("seen").push(req_line.clone());
                    if req_line.starts_with("CONNECT ") {
                        if let Ok(mut s) = stream.lock() {
                            s.send(b"HTTP/1.1 200 Connection established\r\n\r\n");
                        }
                        // The proxy waits for tunnel payload and echoes it back.
                        for _ in 0..5000 {
                            let n = stream.lock().map(|mut s| s.read_some(&mut buf)).unwrap_or(0);
                            if n > 0 {
                                if let Ok(mut s) = stream.lock() {
                                    s.send(&buf[..n]);
                                    s.close();
                                }
                                break;
                            }
                            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                        }
                    } else if let Ok(mut s) = stream.lock() {
                        s.send(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npong");
                    }
                });
            }
        });
    }

    let probe = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = probe.local_addr().expect("addr").port();
    drop(probe);
    let config = HttpProxyConfig {
        enabled: true,
        bind_address: "127.0.0.1".to_string(),
        port,
        addresshelper: false,
        jump_servers: Vec::new(),
        outproxies: parse_outproxies(&outproxy_b32, OutproxyScheme::Http),
    };
    let proxy = HttpProxy::new(config, loopback.client.clone(), None, None, None);
    tokio::spawn(async move {
        let _ = proxy.run().await;
    });
    let addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(25)).await;

    // First, a clearnet `GET` keeps its absolute-URI form when forwarded to the
    // outproxy.
    {
        let mut browser = TcpStream::connect(addr).await.expect("connect");
        browser
            .write_all(
                b"GET http://example.com/hello HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
            )
            .await
            .expect("write");
        let got = read_one_response(&mut browser, &mut Vec::new()).await;
        assert!(got.ends_with(b"pong"), "got={}", String::from_utf8_lossy(&got));
    }
    // Second, a clearnet `CONNECT` tunnels through the outproxy and echoes its bytes.
    {
        let mut browser = TcpStream::connect(addr).await.expect("connect");
        browser
            .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
            .await
            .expect("write");
        let mut resp = vec![0u8; 128];
        let n = browser.read(&mut resp).await.expect("read 200");
        assert!(
            String::from_utf8_lossy(&resp[..n]).starts_with("HTTP/1.1 200"),
            "CONNECT status: {}",
            String::from_utf8_lossy(&resp[..n])
        );
        browser.write_all(b"tls-hello").await.expect("write tunnel");
        let mut echo = [0u8; 9];
        browser.read_exact(&mut echo).await.expect("read echo");
        assert_eq!(&echo, b"tls-hello");
    }
    // Third, a loopback clearnet target is refused locally and never sent to the
    // outproxy.
    {
        let mut browser = TcpStream::connect(addr).await.expect("connect");
        browser
            .write_all(
                b"GET http://127.0.0.1:7650/ HTTP/1.1\r\nHost: 127.0.0.1:7650\r\nConnection: close\r\n\r\n",
            )
            .await
            .expect("write");
        let mut resp = Vec::new();
        browser.read_to_end(&mut resp).await.expect("read");
        assert!(
            String::from_utf8_lossy(&resp).contains("Forbidden target"),
            "loopback must be blocked: {}",
            String::from_utf8_lossy(&resp)
        );
    }

    let lines = seen.lock().expect("seen").clone();
    assert_eq!(
        lines,
        vec![
            "GET http://example.com/hello HTTP/1.1".to_string(),
            "CONNECT example.com:443 HTTP/1.1".to_string(),
        ]
    );
    assert_eq!(accepted.load(Ordering::SeqCst), 2);
}

/// Under Proposal 166, `ProxyIdentityProvider` receives distinct
/// destination-isolation keys for different I2P targets and an `Outproxy` key for
/// clearnet traffic.
#[tokio::test]
async fn proposal_166_identity_provider_isolates_destinations_and_outproxy() {
    let loopback = Loopback::new().start().await;
    let seen = Arc::new(StdMutex::new(Vec::new()));
    let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    spawn_keepalive_origin(
        loopback.origin.clone(),
        KEEPALIVE_OK,
        usize::MAX,
        seen,
        accepted,
    );

    let keys_seen = Arc::new(StdMutex::new(Vec::<ProxyIsolationKey>::new()));
    let client = loopback.client.clone();
    let keys_cb = keys_seen.clone();
    let provider: ProxyIdentityProvider = Arc::new(move |key| {
        keys_cb.lock().unwrap().push(key);
        let streaming = client.clone();
        Box::pin(async move {
            ProxyIdentity {
                streaming,
                dest_ctx: None,
                gate: StreamGate::new(),
                pool: IdleStreamPool::new(),
            }
        })
    });

    let host = loopback.b32_host();
    let probe = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = probe.local_addr().expect("addr").port();
    drop(probe);
    let config = HttpProxyConfig {
        enabled: true,
        bind_address: "127.0.0.1".to_string(),
        port,
        addresshelper: false,
        jump_servers: Vec::new(),
        outproxies: parse_outproxies(&host, OutproxyScheme::Http),
    };
    let mut proxy = HttpProxy::new(
        config,
        Arc::new(Mutex::new(StreamingDestination::new())), // This argument goes unused once a provider has been set.
        None,
        None,
        None,
    );
    proxy.set_identity_provider(provider);
    tokio::spawn(async move {
        let _ = proxy.run().await;
    });
    let addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(25)).await;

    // A direct I2P request obtains a destination-isolation key carrying the
    // target hash.
    {
        let mut browser = TcpStream::connect(addr).await.expect("connect");
        browser
            .write_all(get(&host, "/a", "Connection: close\r\n").as_bytes())
            .await
            .expect("write");
        let got = read_one_response(&mut browser, &mut Vec::new()).await;
        assert_eq!(got, KEEPALIVE_OK);
    }
    // A clearnet request obtains `ProxyIsolationKey::Outproxy(hash)`.
    {
        let mut browser = TcpStream::connect(addr).await.expect("connect");
        browser
            .write_all(
                b"GET http://clearnet.example/b HTTP/1.1\r\nHost: clearnet.example\r\nConnection: close\r\n\r\n",
            )
            .await
            .expect("write");
        let got = read_one_response(&mut browser, &mut Vec::new()).await;
        assert_eq!(got, KEEPALIVE_OK);
    }

    let keys = keys_seen.lock().unwrap().clone();
    assert_eq!(
        keys,
        vec![
            ProxyIsolationKey::I2pDestination(loopback.origin_hash),
            ProxyIsolationKey::Outproxy(loopback.origin_hash),
        ]
    );
}

/// An idle stream that the origin dropped is replaced by a fresh one for a `GET`,
/// transparently, so the browser simply gets its answer, while a `POST` never rides a
/// pooled stream and reaches the origin exactly once.
#[tokio::test]
async fn a_stale_idle_stream_is_replaced_for_get_and_post_is_not_duplicated() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let loopback = Loopback::new().start().await;
    let seen = Arc::new(StdMutex::new(Vec::new()));
    let accepted = Arc::new(AtomicUsize::new(0));
    // The origin gives one answer per stream, so the second request on a stream finds
    // it dead.
    spawn_keepalive_origin(
        loopback.origin.clone(),
        KEEPALIVE_OK,
        1,
        seen.clone(),
        accepted.clone(),
    );
    let pool = IdleStreamPool::default();
    let addr = spawn_proxy(&loopback, pool.clone()).await;
    let host = loopback.b32_host();
    let mut browser = TcpStream::connect(addr).await.expect("connect");
    let mut pending = Vec::new();

    // The first stream answers its request and is parked in the pool.
    browser
        .write_all(get(&host, "/first", "").as_bytes())
        .await
        .expect("write");
    assert_eq!(read_one_response(&mut browser, &mut pending).await, KEEPALIVE_OK);
    wait_idle(&pool, 1).await;

    // The `GET` lands on stream A, which the origin closes without answering, and the
    // proxy repeats it on a fresh stream B, without the five-second retry pacing.
    let started = std::time::Instant::now();
    browser
        .write_all(get(&host, "/second", "").as_bytes())
        .await
        .expect("write");
    assert_eq!(read_one_response(&mut browser, &mut pending).await, KEEPALIVE_OK);
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "the stale stream cost {:?}",
        started.elapsed()
    );
    wait_idle(&pool, 1).await;
    assert_eq!(pool.opened(), 2, "one fresh stream replaced the stale one");

    // Stream B is parked and would die on its next request too, so the `POST` must not
    // take it: it opens stream C and the origin sees it exactly once.
    let post = format!(
        "POST http://{host}/submit HTTP/1.1\r\nHost: {host}\r\nContent-Length: 3\r\n\r\nx=1"
    );
    browser.write_all(post.as_bytes()).await.expect("write");
    assert_eq!(read_one_response(&mut browser, &mut pending).await, KEEPALIVE_OK);
    assert_eq!(pool.opened(), 3, "the POST opened its own stream");
    assert_eq!(accepted.load(Ordering::SeqCst), 3);
    let seen = seen.lock().expect("seen").clone();
    assert_eq!(
        seen.iter().filter(|l| l.starts_with("POST ")).count(),
        1,
        "the POST reached the origin exactly once: {seen:?}"
    );
    assert_eq!(
        seen.iter().filter(|l| l.as_str() == "GET /second HTTP/1.1").count(),
        2,
        "the GET went to the dead stream, then to the fresh one: {seen:?}"
    );
}

// This section covers cold HTTP and keep-alive rights, set them out.

/// This origin answers as a slow cold site does: an interim `103` right away, the
/// final headers after `head_delay`, and the body only after `body_delay`, long
/// after the headers have proved the site is up.
fn spawn_late_body_origin(
    origin: Arc<Mutex<StreamingDestination>>,
    accepted: Arc<std::sync::atomic::AtomicUsize>,
    final_head: &'static [u8],
    head_delay: std::time::Duration,
    body_delay: std::time::Duration,
) {
    tokio::spawn(async move {
        loop {
            let next = { origin.lock().await.accept_incoming() };
            let Some(stream) = next else {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                continue;
            };
            accepted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let mut head = Vec::new();
                for _ in 0..5_000 {
                    let n = match stream.lock() {
                        Ok(mut s) => s.read_some(&mut buf),
                        Err(_) => 0,
                    };
                    if n > 0 {
                        head.extend_from_slice(&buf[..n]);
                        if head.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                }
                if let Ok(mut s) = stream.lock() {
                    s.send(b"HTTP/1.1 103 Early Hints\r\nLink: </slow.css>\r\n\r\n");
                }
                tokio::time::sleep(head_delay).await;
                if let Ok(mut s) = stream.lock() {
                    s.send(final_head);
                }
                tokio::time::sleep(body_delay).await;
                if let Ok(mut s) = stream.lock() {
                    s.send(b"body");
                    s.close();
                }
            });
        }
    });
}

/// Reads one response, skipping interim `1xx` answers as a browser does, and returns
/// the final status line and body; bytes past the response stay in `pending`.
async fn read_final_response(
    browser: &mut TcpStream,
    pending: &mut Vec<u8>,
) -> (String, Vec<u8>) {
    let mut buf = [0u8; 4096];
    loop {
        let mut offset = 0usize;
        while let Some(pos) = pending[offset..].windows(4).position(|w| w == b"\r\n\r\n") {
            let end = offset + pos + 4;
            let head = String::from_utf8_lossy(&pending[offset..end]).to_string();
            let status = head.lines().next().unwrap_or_default().to_string();
            let interim = status
                .split_whitespace()
                .nth(1)
                .and_then(|c| c.parse::<u16>().ok())
                .is_some_and(|c| (100..200).contains(&c) && c != 101);
            if interim {
                offset = end;
                continue;
            }
            let body = head
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse::<usize>().ok())
                        .flatten()
                })
                .unwrap_or(0);
            if pending.len() >= end + body {
                let body_bytes = pending[end..end + body].to_vec();
                pending.drain(..end + body);
                return (status, body_bytes);
            }
            break;
        }
        match tokio::time::timeout(
            std::time::Duration::from_secs(20),
            browser.read(&mut buf),
        )
        .await
        {
            Ok(Ok(n)) if n > 0 => pending.extend_from_slice(&buf[..n]),
            other => panic!("no complete final response: {other:?}, got {pending:?}"),
        }
    }
}

/// A cold destination's siblings wait for the final headers, not for the last body
/// byte: a long HTML body once held every other resource of the page behind the
/// cold-start probe until it had been fully relayed.
#[tokio::test]
async fn a_cold_sibling_is_released_by_the_final_headers_not_the_last_body_byte() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let loopback = Loopback::new().start().await;
    let accepted = Arc::new(AtomicUsize::new(0));
    spawn_late_body_origin(
        loopback.origin.clone(),
        accepted.clone(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n",
        std::time::Duration::from_millis(1_500),
        std::time::Duration::from_millis(2_500),
    );
    let gate = StreamGate::new();
    let pool = IdleStreamPool::default();
    let addr = spawn_proxy_with_gate(&loopback, pool.clone(), gate.clone()).await;
    let host = loopback.b32_host();

    let mut first = TcpStream::connect(addr).await.expect("connect");
    first
        .write_all(get(&host, "/index.html", "").as_bytes())
        .await
        .expect("write");
    for _ in 0..2_000 {
        if pool.opened() >= 1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
    assert_eq!(pool.opened(), 1, "the probe must dial first");

    // Since a second resource on a port of its own has to dial for itself, only the
    // cold-start admission decides when it does.
    let mut second = TcpStream::connect(addr).await.expect("connect");
    let authority = format!("{host}:8081");
    second
        .write_all(get(&authority, "/style.css", "").as_bytes())
        .await
        .expect("write");
    // The `103` is already on its way, and an interim answer must not release the
    // sibling, or every cold page would begin its whole burst on a hint that the body
    // may yet take a minute.
    tokio::time::sleep(std::time::Duration::from_millis(800)).await;
    assert_eq!(pool.opened(), 1, "the interim 103 released the cold wait");
    assert_eq!(accepted.load(Ordering::SeqCst), 1);

    // The final head is due at about 1.5 seconds, and the body only at about 4 seconds.
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(2_500);
    while tokio::time::Instant::now() < deadline && pool.opened() < 2 {
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert_eq!(
        pool.opened(),
        2,
        "the final headers did not release the cold-start wait"
    );

    let (status, body) = read_final_response(&mut first, &mut Vec::new()).await;
    assert_eq!(status, "HTTP/1.1 200 OK");
    assert_eq!(body, b"body", "the long body still reaches its browser");
    let (status, body) = read_final_response(&mut second, &mut Vec::new()).await;
    assert_eq!(status, "HTTP/1.1 200 OK");
    assert_eq!(body, b"body");
    assert_eq!(accepted.load(Ordering::SeqCst), 2);
    assert!(
        gate.blocked_for_ms(&loopback.origin_hash).is_none(),
        "a plain answer grants no cooldown"
    );
}

/// A `401` or `403` is a proof of reachability and nothing more: it releases the
/// cold-start wait and warms the destination, while granting neither reuse nor a
/// cooldown of its own.
#[tokio::test]
async fn a_401_warms_the_destination_and_grants_nothing_else() {
    let loopback = Loopback::new().start().await;
    let response = &b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n"[..];
    let go = Arc::new(tokio::sync::Notify::new());
    spawn_scripted_origin(loopback.origin.clone(), vec![response], false, go);
    let gate = StreamGate::new();
    let pool = IdleStreamPool::default();
    let addr = spawn_proxy_with_gate(&loopback, pool.clone(), gate.clone()).await;
    let host = loopback.b32_host();

    let mut browser = TcpStream::connect(addr).await.expect("connect");
    browser
        .write_all(get(&host, "/private", "").as_bytes())
        .await
        .expect("write");
    let mut pending = Vec::new();
    let got = read_one_response(&mut browser, &mut pending).await;
    assert!(
        got.starts_with(b"HTTP/1.1 401 Unauthorized"),
        "{}",
        String::from_utf8_lossy(&got)
    );
    // The answer has warmed the destination, so a fresh stream needs no probe.
    assert!(
        matches!(gate.cold_start(&loopback.origin_hash, false), ColdStart::Dial(None)),
        "a destination that answered must count as warm"
    );
    assert!(
        gate.blocked_for_ms(&loopback.origin_hash).is_none(),
        "a 401 grants no `Retry-After` cooldown"
    );
}

/// A waiter subscribes to the probe while the gate lock is still held, so a probe
/// finishing right after `cold_start` returns is not missed; the old code created
/// its `Notified` only after unlocking and slept the whole 20-second
/// `COLD_START_WAIT`.
#[tokio::test]
async fn a_probe_finishing_before_the_wait_poll_still_wakes_the_waiter() {
    let gate = StreamGate::new();
    let dest = [7u8; 32];
    let ColdStart::Dial(probe) = gate.cold_start(&dest, false) else {
        panic!("the first request must own the probe");
    };
    let wait = match gate.cold_start(&dest, false) {
        ColdStart::Wait(wait) => wait,
        _ => panic!("the second request must wait for it"),
    };
    // The probe finishes before the waiter is polled for the very first time.
    drop(probe);
    tokio::pin!(wait);
    assert!(
        wait.as_mut().enable(),
        "the broadcast fired before the waiter subscribed"
    );
}

/// In the `103` then `429` sequence, the cooldown comes from the final head and is
/// applied before the waiting siblings wake, so they answer `429` instead of
/// opening a connection into the ban.
#[tokio::test]
async fn a_429_behind_an_interim_103_stops_the_cold_sibling_from_dialling() {
    let loopback = Loopback::new().start().await;
    let go = Arc::new(tokio::sync::Notify::new());
    // Every accepted stream receives the same script: a `103` at once and then, once
    // the test opens the gate, the `429` that carries the cooldown.
    spawn_scripted_origin(
        loopback.origin.clone(),
        vec![
            b"HTTP/1.1 103 Early Hints\r\n\r\n",
            b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 900\r\nContent-Length: 0\r\n\r\n",
        ],
        false,
        go.clone(),
    );
    let gate = StreamGate::new();
    let pool = IdleStreamPool::default();
    let addr = spawn_proxy_with_gate(&loopback, pool.clone(), gate.clone()).await;
    let host = loopback.b32_host();

    let mut first = TcpStream::connect(addr).await.expect("connect");
    first
        .write_all(get(&host, "/one", "").as_bytes())
        .await
        .expect("write");
    for _ in 0..2_000 {
        if pool.opened() >= 1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
    assert_eq!(pool.opened(), 1, "the probe dialled");

    // A sibling request for the same destination, on a port of its own, waits on the
    // probe.
    let mut second = TcpStream::connect(addr).await.expect("connect");
    let authority = format!("{host}:8081");
    second
        .write_all(get(&authority, "/two", "").as_bytes())
        .await
        .expect("write");
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(pool.opened(), 1, "the sibling waits for the probe");

    // The final head is released here, and the probe learns the `Retry-After`.
    go.notify_one();
    let mut pending = Vec::new();
    let got = read_one_response(&mut first, &mut pending).await;
    assert!(
        got.starts_with(b"HTTP/1.1 103 Early Hints"),
        "the interim answer is relayed first: {}",
        String::from_utf8_lossy(&got)
    );
    assert_eq!(
        read_final_response(&mut first, &mut pending).await.0,
        "HTTP/1.1 429 Too Many Requests"
    );
    // Woken by the final head, the sibling must honour the ban.
    let mut pending = Vec::new();
    let got = read_one_response(&mut second, &mut pending).await;
    assert!(
        got.starts_with(b"HTTP/1.1 429 Too Many Requests"),
        "{}",
        String::from_utf8_lossy(&got)
    );
    assert!(
        String::from_utf8_lossy(&got).contains("Retry-After:"),
        "the local 429 must carry the cooldown"
    );
    assert_eq!(pool.opened(), 1, "the woken sibling dialled into the ban");
    let wait_ms = gate
        .blocked_for_ms(&loopback.origin_hash)
        .expect("the final 429 set the cooldown");
    assert!(
        wait_ms > 880_000,
        "the cooldown must honour Retry-After: {wait_ms} ms"
    );
}

/// `101 Switching Protocols` ends HTTP on that stream, which never returns to the
/// keep-alive pool, so the next request dials a stream of its own.
#[tokio::test]
async fn a_101_switching_protocols_never_returns_the_stream_to_the_pool() {
    let loopback = Loopback::new().start().await;
    spawn_scripted_origin(
        loopback.origin.clone(),
        vec![
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n",
        ],
        false,
        Arc::new(tokio::sync::Notify::new()),
    );
    let pool = IdleStreamPool::default();
    let addr = spawn_proxy(&loopback, pool.clone()).await;
    let host = loopback.b32_host();

    for i in 0..2 {
        let mut browser = TcpStream::connect(addr).await.expect("connect");
        browser
            .write_all(get(&host, "/ws", "").as_bytes())
            .await
            .expect("write");
        let response = read_one_response(&mut browser, &mut Vec::new()).await;
        assert!(
            response.starts_with(b"HTTP/1.1 101 Switching Protocols"),
            "request {i}: {}",
            String::from_utf8_lossy(&response)
        );
        assert_eq!(
            pool.idle_count(),
            0,
            "request {i} parked a switched-protocol stream"
        );
        assert_browser_closed(&mut browser).await;
    }
    assert_eq!(
        pool.opened(),
        2,
        "the second request needs a stream of its own"
    );
}

/// A parked stream that turns out to be dead earns no slot: its replacement is a
/// real dial and queues behind the destination's budget, so with every slot busy
/// nothing may be dialled.
#[tokio::test]
async fn a_dead_parked_streams_replacement_needs_its_own_slot() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let loopback = Loopback::new().start().await;
    let accepted = Arc::new(AtomicUsize::new(0));
    // The origin answers once per stream, so a second request on a stream finds it
    // dead.
    spawn_keepalive_origin(
        loopback.origin.clone(),
        KEEPALIVE_OK,
        1,
        Arc::new(StdMutex::new(Vec::new())),
        accepted.clone(),
    );
    let gate = StreamGate::new();
    let slots = gate.slots(&loopback.origin_hash);
    let pool = IdleStreamPool::default();
    let addr = spawn_proxy_with_gate(&loopback, pool.clone(), gate.clone()).await;
    let host = loopback.b32_host();

    let mut browser = TcpStream::connect(addr).await.expect("connect");
    browser
        .write_all(get(&host, "/first", "").as_bytes())
        .await
        .expect("write");
    assert_eq!(
        read_one_response(&mut browser, &mut Vec::new()).await,
        KEEPALIVE_OK
    );
    wait_idle(&pool, 1).await;

    // Every slot of the destination has been taken by someone else.
    let held: Vec<_> = {
        let mut v = Vec::new();
        for _ in 0..MAX_STREAMS_PER_DESTINATION {
            v.push(std::sync::Arc::clone(&slots).acquire_owned().await.expect("slot"));
        }
        v
    };
    // The next request takes the parked stream, needing no slot for that, finds it
    // dead, and then must queue for a real slot before it may dial.
    let mut browser = TcpStream::connect(addr).await.expect("connect");
    browser
        .write_all(get(&host, "/second", "").as_bytes())
        .await
        .expect("write");
    tokio::time::sleep(std::time::Duration::from_millis(1_500)).await;
    assert_eq!(
        pool.opened(),
        1,
        "a dead parked stream let its replacement dial without a slot"
    );
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        1,
        "the origin saw more than the parked stream"
    );
    assert_eq!(pool.idle_count(), 0, "the dead stream must not come back");

    drop(held);
    assert_eq!(
        read_one_response(&mut browser, &mut Vec::new()).await,
        KEEPALIVE_OK
    );
    assert_eq!(pool.opened(), 2, "the replacement dialled once a slot was free");
    assert_eq!(accepted.load(Ordering::SeqCst), 2);
}

/// Two requests race for one parked stream: exactly one rides it, and the other
/// needs a real slot for its own dial. The old look-then-dial let the loser open a
/// stream for free.
#[tokio::test]
async fn two_requests_racing_for_one_parked_stream_never_dial_for_free() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let loopback = Loopback::new().start().await;
    let accepted = Arc::new(AtomicUsize::new(0));
    spawn_keepalive_origin(
        loopback.origin.clone(),
        KEEPALIVE_OK,
        usize::MAX,
        Arc::new(StdMutex::new(Vec::new())),
        accepted.clone(),
    );
    let gate = StreamGate::new();
    let slots = gate.slots(&loopback.origin_hash);
    let pool = IdleStreamPool::default();
    let addr = spawn_proxy_with_gate(&loopback, pool.clone(), gate.clone()).await;
    let host = loopback.b32_host();

    // One parked stream is prepared: the first request is answered and its stream is
    // kept in the pool.
    let mut warmup = TcpStream::connect(addr).await.expect("connect");
    warmup
        .write_all(get(&host, "/warm", "").as_bytes())
        .await
        .expect("write");
    assert_eq!(
        read_one_response(&mut warmup, &mut Vec::new()).await,
        KEEPALIVE_OK
    );
    wait_idle(&pool, 1).await;
    assert_eq!(pool.opened(), 1);

    // Nobody else may dial, for every slot of the destination has been taken.
    let held: Vec<_> = {
        let mut v = Vec::new();
        for _ in 0..MAX_STREAMS_PER_DESTINATION {
            v.push(std::sync::Arc::clone(&slots).acquire_owned().await.expect("slot"));
        }
        v
    };

    let mut winner = TcpStream::connect(addr).await.expect("connect");
    let mut loser = TcpStream::connect(addr).await.expect("connect");
    winner
        .write_all(get(&host, "/a", "").as_bytes())
        .await
        .expect("write");
    loser
        .write_all(get(&host, "/b", "").as_bytes())
        .await
        .expect("write");
    tokio::time::sleep(std::time::Duration::from_millis(1_500)).await;
    assert_eq!(
        pool.opened(),
        1,
        "the request that lost the parked stream dialled without a slot"
    );
    assert_eq!(accepted.load(Ordering::SeqCst), 1);

    // Both `GET`s are served in turn over the single parked stream without opening a
    // second dial while every dial slot stays busy: once the winner finishes and
    // re-parks the stream, the loser wakes from `StreamGate` and reuses it.
    let first = read_one_response(&mut winner, &mut Vec::new()).await;
    assert_eq!(first, KEEPALIVE_OK, "the request that took the stream");
    let second = read_one_response(&mut loser, &mut Vec::new()).await;
    assert_eq!(second, KEEPALIVE_OK, "the waiter reused the re-parked stream");
    assert_eq!(
        pool.opened(),
        1,
        "neither GET may dial a fresh stream while all slots are held"
    );
    assert_eq!(accepted.load(Ordering::SeqCst), 1);

    // A non-repeatable request such as a `POST` cannot ride a parked stream and must
    // still wait in `StreamGate` until a real dial slot is freed.
    let mut poster = TcpStream::connect(addr).await.expect("connect");
    poster
        .write_all(
            format!(
                "POST http://{host}/c HTTP/1.1\r\nHost: {host}\r\nContent-Length: 0\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .expect("write");
    let mut buf = [0u8; 16];
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(300), poster.read(&mut buf))
            .await
            .is_err(),
        "a request that needs a fresh dial must wait for a slot"
    );
    assert_eq!(pool.opened(), 1, "POST did not dial without a slot");

    drop(held);
    assert_eq!(
        read_one_response(&mut poster, &mut Vec::new()).await,
        KEEPALIVE_OK
    );
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        2,
        "POST dialled once a slot became free"
    );
}

/// Only a complete `HTTP/1.1` response that keeps the connection alive and has nothing
/// after its last byte may leave its stream for the next request.
#[test]
fn framing_reports_which_responses_keep_the_connection() {
    let cases: &[(&[u8], bool)] = &[
        (b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", true),
        (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", true),
        (b"HTTP/1.1 304 Not Modified\r\n\r\n", true),
        (b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n", true),
        (b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok", false),
        (b"HTTP/1.1 200 OK\r\nConnection: keep-alive, Upgrade\r\nContent-Length: 0\r\n\r\n", false),
        (b"HTTP/1.1 200 OK\r\nUpgrade: h2c\r\nContent-Length: 0\r\n\r\n", false),
        (b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok", false),
        // Bytes beyond the body leave the stream out of step with the protocol.
        (b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nokEXTRA", false),
        (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nX", false),
    ];
    for (response, reusable) in cases {
        let mut framing = ResponseFraming::new("GET");
        assert!(framing.feed(response), "{}", String::from_utf8_lossy(response));
        assert_eq!(
            framing.reusable(),
            *reusable,
            "{}",
            String::from_utf8_lossy(response)
        );
    }
    // An overrun that arrives in a later slice counts just the same.
    let mut framing = ResponseFraming::new("GET");
    assert!(framing.feed(b"HTTP/1.1 204 No Content\r\n\r\n"));
    assert!(framing.reusable());
    assert!(framing.feed(b"late"));
    assert!(!framing.reusable());
}

/// Only the final response head is reported, once, and only after its blank line,
/// for the cold-start wait and the `429` cooldown are settled upon it.
#[test]
fn only_the_final_response_head_is_reported() {
    let mut framing = ResponseFraming::new("GET");
    assert!(!framing.feed(b"HTTP/1.1 100 Continue\r\n\r\n"));
    assert!(
        framing.take_final_head().is_none(),
        "an interim 100 is not a final answer"
    );
    assert!(!framing.feed(b"HTTP/1.1 103 Early Hints\r\nLink: </a>;\r\n"));
    assert!(
        framing.take_final_head().is_none(),
        "a head that is still split is not final"
    );
    assert!(!framing.feed(b"\r\n"));
    assert!(
        framing.take_final_head().is_none(),
        "a completed 103 is not a final answer"
    );
    assert!(!framing.feed(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n"));
    let head = framing
        .take_final_head()
        .expect("the final head is reported as soon as it is parsed");
    assert!(
        head.starts_with(b"HTTP/1.1 200 OK\r\n"),
        "{}",
        String::from_utf8_lossy(&head)
    );
    assert!(
        framing.take_final_head().is_none(),
        "the final head is reported exactly once"
    );
    // A protocol switch is final as well, and carries its upgrade headers.
    let mut framing = ResponseFraming::new("GET");
    assert!(!framing.feed(
        b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\
          Upgrade: h2c\r\n\r\n"
    ));
    assert!(framing.take_final_head().is_some());
    assert!(!framing.reusable(), "a 101 never rejoins the HTTP pool");
}

#[test]
fn request_framing_reads_body_and_persistence() {
    let parse = |head: &str| RequestFraming::parse(head);
    assert_eq!(
        parse("GET / HTTP/1.1\r\nHost: a\r\n\r\n"),
        RequestFraming { body: Some(0), keep_alive: true }
    );
    assert_eq!(
        parse("POST / HTTP/1.1\r\nContent-Length: 12\r\n\r\n"),
        RequestFraming { body: Some(12), keep_alive: true }
    );
    assert_eq!(
        parse("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"),
        RequestFraming { body: None, keep_alive: false }
    );
    assert_eq!(
        parse("POST / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n"),
        RequestFraming { body: None, keep_alive: false }
    );
    for head in [
        "GET / HTTP/1.1\r\nConnection: close\r\n\r\n",
        "GET / HTTP/1.1\r\nProxy-Connection: Close\r\n\r\n",
        "GET / HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
        "GET / HTTP/1.0\r\n\r\n",
    ] {
        assert!(!parse(head).keep_alive, "{head}");
        assert_eq!(parse(head).body, Some(0), "{head}");
    }
}

/// The pump receives exactly the declared body, the browser's next request stays
/// buffered, and a half-close after the body is not treated as an EOF, for the
/// client still reads the response.
#[tokio::test]
async fn the_request_body_reader_stops_at_the_declared_body() {
    let mut conn = BufReader::new(&b"abcGET /next"[..]);
    let mut body = RequestBodyReader::new(&mut conn, Some(3));
    let mut buf = [0u8; 64];
    let n = body.read(&mut buf).await.expect("read");
    assert_eq!(&buf[..n], b"abc");
    assert!(body.body_done());
    let parked =
        tokio::time::timeout(std::time::Duration::from_millis(50), body.read(&mut buf)).await;
    assert!(parked.is_err(), "the next request must not be handed to the pump");
    assert!(!body.browser_gone());
    let mut rest = String::new();
    conn.read_to_string(&mut rest).await.expect("rest");
    assert_eq!(rest, "GET /next");

    let mut conn = BufReader::new(&b"abc"[..]);
    let mut body = RequestBodyReader::new(&mut conn, Some(3));
    assert_eq!(body.read(&mut buf).await.expect("read"), 3);
    // The body is through and the socket is empty, which is a half-closed browser and
    // not a hang-up, so the pump keeps waiting for the response.
    let parked =
        tokio::time::timeout(std::time::Duration::from_millis(50), body.read(&mut buf)).await;
    assert!(parked.is_err(), "a `SHUT_WR` after the body is not an EOF");
    assert!(!body.browser_gone());
    assert!(!body.hung_up().await, "a finished request is not a hang-up");

    // An unfinished body still reports the EOF, so the pump closes the stream and the
    // retry loop knows that the browser is gone.
    let mut conn = BufReader::new(&b"abc"[..]);
    let mut body = RequestBodyReader::new(&mut conn, Some(10));
    assert_eq!(body.read(&mut buf).await.expect("read"), 3);
    assert_eq!(body.read(&mut buf).await.expect("read"), 0, "EOF mid-body");
    assert!(body.browser_gone());

    // A body whose length cannot be counted passes everything through untouched.
    let mut conn = BufReader::new(&b"5\r\nhello\r\n0\r\n\r\n"[..]);
    let mut body = RequestBodyReader::new(&mut conn, None);
    let mut all = Vec::new();
    body.read_to_end(&mut all).await.expect("read");
    assert_eq!(all, b"5\r\nhello\r\n0\r\n\r\n");
}

fn open_stream(port: u16) -> Arc<StdMutex<Stream>> {
    let outbox = StreamingDestination::new().outbox();
    let mut st = Stream::new_outgoing(outbox, [9u8; 32], port);
    st.status = StreamStatus::Open;
    Arc::new(StdMutex::new(st))
}

fn status(stream: &Arc<StdMutex<Stream>>) -> StreamStatus {
    stream.lock().expect("stream").status
}

/// The periodic sweep is how most idle streams leave the pool, so each one it
/// closes must be counted as stale; otherwise `pooled` would grow while `stale`
/// stayed flat, and the keep-alive hit rate would look better than it. A checkout,
/// by contrast, must not count a reuse before the stream has actually answered.
#[test]
fn http_pool_sweep_increments_stale_counter() {
    let _diag = i2p_metrics::diag::test_support::DiagScopeGuard::enable_group(
        i2p_metrics::DiagGroup::ClientProxy,
    );
    let pool = IdleStreamPool::default();
    let dest = [7u8; 32];
    let expired: Vec<_> = (0..3).map(|_| open_stream(80)).collect();
    for stream in &expired {
        pool.put(dest, 80, Arc::clone(stream));
    }
    // The parked entries are backdated past the idle timeout instead of sleeping thirty
    // seconds against the real clock, because `sweep` reads only `since`.
    {
        let mut inner = pool.lock();
        let queue = inner.idle.get_mut(&(dest, 80)).expect("parked entries");
        let since = std::time::Instant::now()
            .checked_sub(IDLE_STREAM_TIMEOUT + std::time::Duration::from_secs(1))
            .expect("instant arithmetic");
        for entry in queue.iter_mut() {
            entry.since = since;
        }
    }
    let before = i2p_metrics::METRICS.http_stream_stale.get();
    pool.sweep();
    let after = i2p_metrics::METRICS.http_stream_stale.get();
    assert_eq!(pool.idle_count(), 0, "every expired stream left the pool");
    assert!(
        expired.iter().all(|s| status(s) != StreamStatus::Open),
        "and every one was closed"
    );
    // The comparison is `>=` because other tests in this binary exercise the same
    // global counter in parallel, so three removals must add at least three.
    assert!(
        after - before >= 3,
        "the sweep must count each removed stream ({} -> {})",
        before,
        after
    );

    // Handing out a parked stream is not yet counted as a reuse, for only a response
    // upon it proves that the pool guessed right.
    let pool = IdleStreamPool::default();
    let live = open_stream(80);
    pool.put(dest, 80, Arc::clone(&live));
    let reused_before = i2p_metrics::METRICS.http_stream_reused.get();
    let got = pool.checkout(dest, 80).expect("live stream");
    assert!(Arc::ptr_eq(&got, &live));
    assert_eq!(
        i2p_metrics::METRICS.http_stream_reused.get(),
        reused_before,
        "checkout must not count the reuse before the origin answers"
    );
}

/// A sweep must leave live entries in their queues: draining the pool let a concurrent
/// checkout see it empty, causing an extra `SYN`, and re-inserting the survivors at the
/// back inverted the LIFO order that `checkout` uses.
#[test]
fn a_sweep_keeps_live_streams_in_place() {
    let pool = IdleStreamPool::default();
    let dest = [3u8; 32];
    let older = open_stream(80);
    let newer = open_stream(80);
    pool.put(dest, 80, Arc::clone(&older));
    pool.put(dest, 80, Arc::clone(&newer));
    // A single dead entry sends the sweep through its second pass.
    let dead = open_stream(80);
    dead.lock().expect("dead").status = StreamStatus::Closed;
    pool.put([4u8; 32], 80, Arc::clone(&dead));

    pool.sweep();
    assert_eq!(pool.idle_count(), 2, "the live entries stayed parked");
    assert!(pool.has_idle(dest, 80));
    let got = pool.checkout(dest, 80).expect("newest live stream");
    assert!(
        Arc::ptr_eq(&got, &newer),
        "the sweep must not disturb the LIFO order"
    );
    assert!(Arc::ptr_eq(
        &pool.checkout(dest, 80).expect("older live stream"),
        &older
    ));
    assert_ne!(status(&dead), StreamStatus::Open, "the dead one was closed");
}

/// The per-destination and global caps evict and close the oldest idle stream; dead
/// streams are never handed out, and ports are kept apart.
#[test]
fn the_idle_pool_caps_evicts_and_skips_dead_streams() {
    let pool = IdleStreamPool::default();
    let dest = [1u8; 32];
    let streams: Vec<_> = (0..=MAX_IDLE_STREAMS_PER_DESTINATION)
        .map(|_| open_stream(80))
        .collect();
    for s in &streams {
        pool.put(dest, 80, Arc::clone(s));
    }
    assert_eq!(pool.idle_count(), MAX_IDLE_STREAMS_PER_DESTINATION);
    assert_ne!(status(&streams[0]), StreamStatus::Open, "the oldest was closed");
    assert!(pool.checkout(dest, 8080).is_none(), "another port is another origin");
    let newest = pool.checkout(dest, 80).expect("idle stream");
    assert!(Arc::ptr_eq(&newest, streams.last().expect("last")));

    // A stream that died while parked is dropped, and the next one is used instead.
    let pool = IdleStreamPool::default();
    let alive = open_stream(80);
    let dead = open_stream(80);
    pool.put(dest, 80, Arc::clone(&alive));
    pool.put(dest, 80, Arc::clone(&dead));
    dead.lock().expect("dead").status = StreamStatus::Closed;
    let got = pool.checkout(dest, 80).expect("live stream");
    assert!(Arc::ptr_eq(&got, &alive));
    assert_eq!(pool.idle_count(), 0);

    // Unread bytes sitting in an idle stream make it unusable, and the sweep closes it.
    let pool = IdleStreamPool::default();
    let noisy = open_stream(80);
    pool.put(dest, 80, Arc::clone(&noisy));
    let mut late = i2p_streaming::packet::Packet::new_header(1, 2, 3, 0, &[], 0, 0, &[]);
    late.append_payload(b"HTTP/1.1 408");
    {
        let mut st = noisy.lock().expect("noisy");
        // Pushing straight into the queue must keep the stream's own unread-byte
        // counter in step, for the backlog gauge reads that counter.
        st.receive_queue_bytes += late.payload_len();
        st.receive_queue.push_back(late);
    }
    pool.sweep();
    assert_eq!(pool.idle_count(), 0);
    assert_ne!(status(&noisy), StreamStatus::Open);

    // The global cap holds across all destinations together.
    let pool = IdleStreamPool::default();
    for i in 0..MAX_IDLE_STREAMS + 8 {
        pool.put([(i % 250) as u8; 32], i as u16, open_stream(i as u16));
    }
    assert_eq!(pool.idle_count(), MAX_IDLE_STREAMS);
}

// The wait-queue limit, the `429` re-checks and reuse after a wait.

/// This structure is a multi-destination stand-in for the tunnel path: one client
/// endpoint talks to any number of origin endpoints, routing every packet by its
/// destination hash, so a single proxy can serve a silent address and a healthy one in
/// the same test.
struct Mesh {
    client: Arc<Mutex<StreamingDestination>>,
    client_hash: [u8; 32],
    origins: Vec<Arc<Mutex<StreamingDestination>>>,
    origin_hashes: Vec<[u8; 32]>,
}

impl Mesh {
    fn new(origin_count: usize) -> Self {
        use i2p_core::destination::LocalDestination;
        use i2p_streaming::stream::RemoteIdentityMap;

        let alice = LocalDestination::generate();
        let remotes: Vec<_> = (0..origin_count)
            .map(|_| LocalDestination::generate())
            .collect();
        let ids: RemoteIdentityMap = Default::default();
        {
            let mut ids = ids.lock().expect("ids");
            ids.insert(*alice.ident_hash(), alice.identity.to_bytes());
            for remote in &remotes {
                ids.insert(*remote.ident_hash(), remote.identity.to_bytes());
            }
        }
        let mut client = StreamingDestination::new();
        client.set_local_identity(
            alice.identity.to_bytes(),
            alice.signing_key.to_bytes().to_vec(),
        );
        client.set_remote_identity_source(ids.clone());
        let mut origins = Vec::new();
        let mut origin_hashes = Vec::new();
        for remote in &remotes {
            let mut origin = StreamingDestination::new();
            origin.set_local_identity(
                remote.identity.to_bytes(),
                remote.signing_key.to_bytes().to_vec(),
            );
            origin.set_remote_identity_source(ids.clone());
            origin_hashes.push(*remote.ident_hash());
            origins.push(Arc::new(Mutex::new(origin)));
        }
        Self {
            client: Arc::new(Mutex::new(client)),
            client_hash: *alice.ident_hash(),
            origins,
            origin_hashes,
        }
    }

    async fn start(self) -> Self {
        let client = self.client.clone();
        let client_hash = self.client_hash;
        let client_out = client.lock().await.outbox();
        let endpoints: Vec<_> = self
            .origins
            .iter()
            .zip(self.origin_hashes.iter())
            .map(|(origin, hash)| (origin.clone(), *hash))
            .collect();
        let mut origin_outs = Vec::new();
        for (origin, _) in &endpoints {
            origin_outs.push(origin.lock().await.outbox());
        }
        tokio::spawn(async move {
            loop {
                {
                    client.lock().await.tick();
                }
                for (origin, _) in &endpoints {
                    origin.lock().await.tick();
                }
                let to_origins: Vec<_> = {
                    let mut q = client_out.lock().expect("outbox");
                    q.drain(..).collect()
                };
                for packet in to_origins {
                    if let Some((origin, _)) =
                        endpoints.iter().find(|(_, hash)| *hash == packet.dest)
                    {
                        origin
                            .lock()
                            .await
                            .handle_data_message_payload(&packet.bytes, &client_hash);
                    }
                }
                for ((_, hash), out) in endpoints.iter().zip(origin_outs.iter()) {
                    let to_client: Vec<_> = {
                        let mut q = out.lock().expect("outbox");
                        q.drain(..).collect()
                    };
                    for packet in to_client {
                        if packet.dest == client_hash {
                            client
                                .lock()
                                .await
                                .handle_data_message_payload(&packet.bytes, hash);
                        }
                    }
                }
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        });
        self
    }

    fn origin(&self, i: usize) -> Arc<Mutex<StreamingDestination>> {
        self.origins[i].clone()
    }

    fn origin_hash(&self, i: usize) -> [u8; 32] {
        self.origin_hashes[i]
    }

    fn b32_host(&self, i: usize) -> String {
        format!(
            "{}.b32.i2p",
            i2p_core::blinding::base32_encode(&self.origin_hashes[i])
        )
    }
}

/// Starts the real `HttpProxy::run` listener, with its 256-connection accept limit, on
/// a free loopback port.
async fn spawn_run_proxy(
    streaming: Arc<Mutex<StreamingDestination>>,
    gate: StreamGate,
) -> (std::net::SocketAddr, HttpProxyActivity) {
    spawn_run_proxy_with_lookup(streaming, gate, None).await
}

async fn spawn_run_proxy_with_lookup(
    streaming: Arc<Mutex<StreamingDestination>>,
    gate: StreamGate,
    lookup: Option<LookupCb>,
) -> (std::net::SocketAddr, HttpProxyActivity) {
    let probe = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = probe.local_addr().expect("addr").port();
    drop(probe);
    let config = HttpProxyConfig {
        enabled: true,
        bind_address: "127.0.0.1".to_string(),
        port,
        addresshelper: false,
        jump_servers: Vec::new(),
        outproxies: Vec::new(),
    };
    let mut proxy = HttpProxy::new(config, streaming, lookup, None, None);
    proxy.set_gate(gate);
    let activity = proxy.activity();
    tokio::spawn(async move {
        let _ = proxy.run().await;
    });
    let addr: std::net::SocketAddr =
        format!("127.0.0.1:{port}").parse().expect("socket addr");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        match TcpStream::connect(addr).await {
            Ok(_) => break,
            Err(_) if std::time::Instant::now() < deadline => {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            Err(e) => panic!("proxy listener did not start: {e}"),
        }
    }
    (addr, activity)
}

/// Reads one response until the proxy closes the socket, returning the I/O error, if
/// any, together with the bytes received before EOF.
async fn read_to_close(browser: &mut TcpStream) -> (Option<String>, Vec<u8>) {
    let mut response = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match browser.read(&mut buf).await {
            Ok(0) => return (None, response),
            Ok(n) => response.extend_from_slice(&buf[..n]),
            Err(e) => return (Some(e.to_string()), response),
        }
    }
}

/// Asserts a complete `Connection: close` response: a clean EOF, the expected status
/// line and the whole declared `Content-Length` body.
fn assert_complete_response(err: &Option<String>, response: &[u8], status: &str) {
    assert!(
        err.is_none(),
        "connection failed before a clean close: {err:?}"
    );
    let text = String::from_utf8_lossy(response);
    assert!(
        text.starts_with(&format!("HTTP/1.1 {status}")),
        "unexpected response: {text}"
    );
    let (head, body) = text.split_once("\r\n\r\n").expect("response head");
    let len = head
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or_else(|| panic!("no content-length: {text}"));
    assert_eq!(body.len(), len, "body truncated: {text}");
}

/// Flooding one silent destination must not pin the proxy: four active streams and
/// at most `MAX_WAITERS_PER_DESTINATION` queued requests stay parked, the rest
/// receive a clean HTTP `503` immediately, and a healthy second destination keeps
/// answering (report cause 1).
#[tokio::test]
async fn a_silent_destination_flood_leaves_other_destinations_served() {
    use tokio::sync::mpsc;
    const FLOOD: usize = 300;
    let mesh = Mesh::new(2).start().await;
    let accepted_silent = Arc::new(AtomicUsize::new(0));
    spawn_silent_origin(mesh.origin(0), accepted_silent.clone());
    let accepted_healthy = Arc::new(AtomicUsize::new(0));
    spawn_keepalive_origin(
        mesh.origin(1),
        KEEPALIVE_OK,
        usize::MAX,
        Arc::new(StdMutex::new(Vec::new())),
        accepted_healthy.clone(),
    );
    let gate = StreamGate::new();
    let silent_hash = mesh.origin_hash(0);
    // A warm host skips the cold-start probe, so all four allowed streams dial and hang
    // on the silent origin, exactly the four active slots of the report.
    gate.note_answered(&silent_hash);
    let (addr, activity) = spawn_run_proxy(mesh.client.clone(), gate.clone()).await;
    let silent = mesh.b32_host(0);
    let healthy = mesh.b32_host(1);

    let (tx, mut rx) = mpsc::unbounded_channel();
    let mut tasks = Vec::new();
    for i in 0..FLOOD {
        let tx = tx.clone();
        let host = silent.clone();
        tasks.push(tokio::spawn(async move {
            let outcome = async {
                let mut tcp = TcpStream::connect(addr).await?;
                tcp.write_all(get(&host, &format!("/slow{i}"), "").as_bytes())
                    .await?;
                Ok::<_, std::io::Error>(read_to_close(&mut tcp).await)
            }
            .await;
            let _ = tx.send(outcome);
        }));
    }
    drop(tx);

    let held_handlers = MAX_STREAMS_PER_DESTINATION + MAX_WAITERS_PER_DESTINATION;
    let expected_refused = FLOOD - held_handlers;
    let mut refused = Vec::new();
    for _ in 0..expected_refused {
        let outcome = tokio::time::timeout(std::time::Duration::from_secs(15), rx.recv())
            .await
            .expect("flood responses must arrive")
            .expect("response channel");
        refused.push(outcome.expect("flood client I/O"));
    }
    for (err, response) in &refused {
        assert_complete_response(err, response, "503 Service Unavailable");
    }

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        if activity.snapshot().connections.active == held_handlers {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "refused handlers did not finish: {:?}",
            activity.snapshot()
        );
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    let snap = activity.snapshot();
    assert_eq!(
        gate.waiting(&silent_hash),
        MAX_WAITERS_PER_DESTINATION,
        "the wait queue must stay capped"
    );
    assert_eq!(
        gate.queue_full_refusals(&silent_hash) + snap.connections.rejected,
        expected_refused as u64,
        "every refusal is either queue-full or accept-limit: {snap:?}"
    );
    assert_eq!(
        snap.gate_rejected,
        gate.queue_full_refusals(&silent_hash),
        "the HTTP snapshot publishes the destination queue rejection count"
    );
    assert_eq!(
        snap.streams_opened, MAX_STREAMS_PER_DESTINATION as u64,
        "a queued or refused request must not dial"
    );
    assert_eq!(
        accepted_silent.load(Ordering::SeqCst),
        MAX_STREAMS_PER_DESTINATION
    );

    let mut tcp = TcpStream::connect(addr).await.expect("connect to proxy");
    tcp.write_all(get(&healthy, "/ok", "Connection: close\r\n").as_bytes())
        .await
        .expect("write");
    let (err, response) = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        read_to_close(&mut tcp),
    )
    .await
    .expect("healthy destination must not wait behind the silent one");
    assert_complete_response(&err, &response, "200 OK");
    assert!(String::from_utf8_lossy(&response).ends_with("ok"));
    assert!(accepted_healthy.load(Ordering::SeqCst) >= 1);
    // The held flood tasks and their sockets are kept alive until the test ends.
    drop(tasks);
}

/// The accept-limit `503` must reach the browser cleanly even though the proxy has
/// not read a single byte of its request, for a plain close would reset the socket
/// on Windows and lose the response.
#[tokio::test]
async fn accept_limit_503_is_delivered_without_a_reset() {
    let loopback = Loopback::new().start().await;
    let gate = StreamGate::new();
    let (addr, activity) = spawn_run_proxy(loopback.client.clone(), gate).await;
    let host = loopback.b32_host();

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while activity.snapshot().connections.active != 0 {
        assert!(
            std::time::Instant::now() < deadline,
            "readiness probe still active"
        );
        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
    }
    let mut holders = Vec::new();
    for _ in 0..MAX_CONCURRENT_CONNECTIONS {
        holders.push(TcpStream::connect(addr).await.expect("holder connect"));
    }
    while activity.snapshot().connections.active < MAX_CONCURRENT_CONNECTIONS {
        assert!(
            std::time::Instant::now() < deadline,
            "accept limit not reached: {:?}",
            activity.snapshot()
        );
        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
    }

    let mut browser = TcpStream::connect(addr).await.expect("connect");
    browser
        .write_all(get(&host, "/over-limit", "").as_bytes())
        .await
        .expect("write");
    let (err, response) = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        read_to_close(&mut browser),
    )
    .await
    .expect("the accept limit must answer promptly");
    assert_complete_response(&err, &response, "503 Service Unavailable");
    assert_eq!(activity.snapshot().connections.rejected, 1);
    drop(holders);
}

/// The per-destination wait limit also covers the `acquire_within` retry after a
/// dead keep-alive stream: with every slot held and the queue full, the request is
/// refused at once rather than parking for `GATE_MAX_WAIT`.
#[tokio::test]
async fn a_full_wait_queue_refuses_the_retry_after_a_dead_parked_stream() {
    let loopback = Loopback::new().start().await;
    let accepted = Arc::new(AtomicUsize::new(0));
    spawn_keepalive_origin(
        loopback.origin.clone(),
        KEEPALIVE_OK,
        1,
        Arc::new(StdMutex::new(Vec::new())),
        accepted.clone(),
    );
    let gate = StreamGate::new();
    let slots = gate.slots(&loopback.origin_hash);
    let pool = IdleStreamPool::default();
    let addr = spawn_proxy_with_gate(&loopback, pool.clone(), gate.clone()).await;
    let host = loopback.b32_host();

    let mut warmup = TcpStream::connect(addr).await.expect("connect");
    warmup
        .write_all(get(&host, "/warm", "").as_bytes())
        .await
        .expect("write");
    assert_eq!(
        read_one_response(&mut warmup, &mut Vec::new()).await,
        KEEPALIVE_OK
    );
    wait_idle(&pool, 1).await;
    drop(warmup);

    let held: Vec<_> = {
        let mut v = Vec::new();
        for _ in 0..MAX_STREAMS_PER_DESTINATION {
            v.push(slots.clone().acquire_owned().await.expect("slot"));
        }
        v
    };
    let mut waiters = Vec::new();
    for _ in 0..MAX_WAITERS_PER_DESTINATION {
        let gate = gate.clone();
        let hash = loopback.origin_hash;
        waiters.push(tokio::spawn(async move {
            gate.acquire_within(hash, std::time::Duration::from_secs(60))
                .await
        }));
    }
    for _ in 0..2_000 {
        if gate.waiting(&loopback.origin_hash) == MAX_WAITERS_PER_DESTINATION {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
    assert_eq!(
        gate.waiting(&loopback.origin_hash),
        MAX_WAITERS_PER_DESTINATION,
        "the queue must be saturated"
    );

    let started = std::time::Instant::now();
    let mut browser = TcpStream::connect(addr).await.expect("connect");
    browser
        .write_all(get(&host, "/second", "").as_bytes())
        .await
        .expect("write");
    let (err, response) = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        read_to_close(&mut browser),
    )
    .await
    .expect("a full queue must refuse at once, not park for 120 s");
    assert_complete_response(&err, &response, "503 Service Unavailable");
    assert!(started.elapsed() < std::time::Duration::from_secs(3));
    assert_eq!(gate.queue_full_refusals(&loopback.origin_hash), 1);
    assert_eq!(pool.opened(), 1, "the retry must not dial without a slot");

    for waiter in waiters {
        waiter.abort();
    }
    drop(held);
}

/// Four parallel `GET`s on a cold host whose first answer is `429 Retry-After: 900`
/// open exactly one stream: the siblings wait on the cold-start probe, and the
/// cooldown is applied before they wake.
#[tokio::test]
async fn parallel_429_gets_open_only_one_stream() {
    const THROTTLED: &[u8] = b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 900\r\n\
Content-Length: 0\r\nConnection: close\r\n\r\n";
    let loopback = Loopback::new().start().await;
    let seen = Arc::new(StdMutex::new(Vec::new()));
    let accepted = Arc::new(AtomicUsize::new(0));
    spawn_keepalive_origin(
        loopback.origin.clone(),
        THROTTLED,
        usize::MAX,
        seen.clone(),
        accepted.clone(),
    );
    let gate = StreamGate::new();
    let pool = IdleStreamPool::default();
    let addr = spawn_proxy_with_gate(&loopback, pool.clone(), gate.clone()).await;
    let host = loopback.b32_host();

    let mut browsers = Vec::new();
    for _ in 0..MAX_STREAMS_PER_DESTINATION {
        browsers.push(TcpStream::connect(addr).await.expect("connect"));
    }
    for browser in &mut browsers {
        browser
            .write_all(get(&host, "/hit", "Connection: close\r\n").as_bytes())
            .await
            .expect("write");
    }
    for (i, browser) in browsers.iter_mut().enumerate() {
        let response = read_one_response(browser, &mut Vec::new()).await;
        assert!(
            response.starts_with(b"HTTP/1.1 429 Too Many Requests"),
            "request {i}: {}",
            String::from_utf8_lossy(&response)
        );
    }
    assert_eq!(pool.opened(), 1, "the siblings dialled after the 429");
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        1,
        "one request reached the origin"
    );
    assert_eq!(
        seen.lock().expect("seen").len(),
        1,
        "only the probe request reached the origin"
    );
    assert!(gate.blocked_for_ms(&loopback.origin_hash).is_some());
}

/// A `GET` whose request sleeps in `pace_dial` must re-check the `429` cooldown
/// when it wakes, for the old code passed the pre-pacing check and dialled after
/// the cooldown had appeared.
#[tokio::test]
async fn get_rechecks_429_after_pacing() {
    let loopback = Loopback::new().start().await;
    let accepted = Arc::new(AtomicUsize::new(0));
    spawn_keepalive_origin(
        loopback.origin.clone(),
        KEEPALIVE_OK,
        usize::MAX,
        Arc::new(StdMutex::new(Vec::new())),
        accepted.clone(),
    );
    let gate = StreamGate::new();
    gate.note_answered(&loopback.origin_hash);
    gate.delay_next_dial(&loopback.origin_hash, std::time::Duration::from_millis(500));
    let before = gate.last_dial_ms(&loopback.origin_hash);
    let pool = IdleStreamPool::default();
    let addr = spawn_proxy_with_gate(&loopback, pool.clone(), gate.clone()).await;
    let host = loopback.b32_host();

    let mut browser = TcpStream::connect(addr).await.expect("connect");
    browser
        .write_all(get(&host, "/hit", "Connection: close\r\n").as_bytes())
        .await
        .expect("write");
    let mut reserved = false;
    for _ in 0..2_000 {
        if gate.last_dial_ms(&loopback.origin_hash) != before {
            reserved = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
    assert!(reserved, "GET did not reach pace_dial");
    gate.note_throttled(&loopback.origin_hash, 900);

    let response = read_one_response(&mut browser, &mut Vec::new()).await;
    assert!(
        response.starts_with(b"HTTP/1.1 429 Too Many Requests"),
        "{}",
        String::from_utf8_lossy(&response)
    );
    assert_eq!(pool.opened(), 0, "a stream was dialled into the 429 cooldown");
    assert_eq!(accepted.load(Ordering::SeqCst), 0);
}

/// Four parallel `GET`s against a fast keep-alive origin reuse one parked stream
/// through the re-checkout after the wait, while a `POST` and any request with a
/// body never touch the pool.
#[tokio::test]
async fn parallel_gets_reuse_one_parked_stream_while_bodies_never_do() {
    let loopback = Loopback::new().start().await;
    let seen = Arc::new(StdMutex::new(Vec::new()));
    let accepted = Arc::new(AtomicUsize::new(0));
    spawn_keepalive_origin(
        loopback.origin.clone(),
        KEEPALIVE_OK,
        usize::MAX,
        seen.clone(),
        accepted.clone(),
    );
    let gate = StreamGate::new();
    gate.note_answered(&loopback.origin_hash);
    let pool = IdleStreamPool::default();
    let addr = spawn_proxy_with_gate(&loopback, pool.clone(), gate.clone()).await;
    let host = loopback.b32_host();

    let mut browsers = Vec::new();
    for _ in 0..MAX_STREAMS_PER_DESTINATION {
        browsers.push(TcpStream::connect(addr).await.expect("connect"));
    }
    for browser in &mut browsers {
        browser
            .write_all(get(&host, "/asset", "Connection: close\r\n").as_bytes())
            .await
            .expect("write");
    }
    for (i, browser) in browsers.iter_mut().enumerate() {
        let response = read_one_response(browser, &mut Vec::new()).await;
        assert_eq!(response, KEEPALIVE_OK, "GET {i}");
    }
    assert_eq!(pool.opened(), 1, "the siblings opened fresh streams");
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        1,
        "the origin saw one stream"
    );
    assert_eq!(
        seen.lock().expect("seen").len(),
        MAX_STREAMS_PER_DESTINATION
    );
    wait_idle(&pool, 1).await;

    let post = format!(
        "POST http://{host}/submit HTTP/1.1\r\nHost: {host}\r\n\
         Content-Length: 3\r\nConnection: close\r\n\r\nx=1"
    );
    let mut browser = TcpStream::connect(addr).await.expect("connect");
    browser.write_all(post.as_bytes()).await.expect("write");
    assert_eq!(
        read_one_response(&mut browser, &mut Vec::new()).await,
        KEEPALIVE_OK
    );
    assert_eq!(pool.opened(), 2, "the POST rode the keep-alive pool");

    let get_body = format!(
        "GET http://{host}/search HTTP/1.1\r\nHost: {host}\r\n\
         Content-Length: 3\r\nConnection: close\r\n\r\nx=1"
    );
    let mut browser = TcpStream::connect(addr).await.expect("connect");
    browser.write_all(get_body.as_bytes()).await.expect("write");
    assert_eq!(
        read_one_response(&mut browser, &mut Vec::new()).await,
        KEEPALIVE_OK
    );
    assert_eq!(
        pool.opened(),
        3,
        "a GET with a body rode the keep-alive pool"
    );
    assert_eq!(accepted.load(Ordering::SeqCst), 3);
}

/// A `CONNECT` re-checks the `429` cooldown after `pace_dial`, so a cooldown
/// learned while the request slept for its dial turn stops the stream from opening.
#[tokio::test]
async fn connect_rechecks_429_after_pacing() {
    let loopback = Loopback::new().start().await;
    let gate = StreamGate::new();
    gate.note_answered(&loopback.origin_hash);
    gate.delay_next_dial(&loopback.origin_hash, std::time::Duration::from_millis(500));
    let before = gate.last_dial_ms(&loopback.origin_hash);
    let pool = IdleStreamPool::default();
    let addr = spawn_proxy_with_gate(&loopback, pool.clone(), gate.clone()).await;
    let host = loopback.b32_host();

    let mut browser = TcpStream::connect(addr).await.expect("connect");
    browser
        .write_all(
            format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n").as_bytes(),
        )
        .await
        .expect("write");
    let mut reserved = false;
    for _ in 0..2_000 {
        if gate.last_dial_ms(&loopback.origin_hash) != before {
            reserved = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
    assert!(reserved, "CONNECT did not reach pace_dial");
    gate.note_throttled(&loopback.origin_hash, 900);

    let response = read_one_response(&mut browser, &mut Vec::new()).await;
    assert!(
        response.starts_with(b"HTTP/1.1 429 Too Many Requests"),
        "{}",
        String::from_utf8_lossy(&response)
    );
    assert_eq!(
        pool.opened(),
        0,
        "a stream was dialled into the 429 cooldown"
    );
    assert_eq!(
        loopback.client.lock().await.streams.len(),
        0,
        "no outgoing stream may exist"
    );
}

// This section covers the client socket's lifecycle and the request budget.

/// Connects with `SO_LINGER = 0`, so dropping the socket sends a TCP `RST`, while
/// `shutdown()` sends a clean `FIN`.
async fn connect_for_reset(addr: std::net::SocketAddr) -> TcpStream {
    let socket = tokio::net::TcpSocket::new_v4().expect("tcp socket");
    socket.set_zero_linger().expect("zero linger");
    socket.connect(addr).await.expect("connect")
}

async fn wait_until(what: &str, mut ready: impl FnMut() -> bool) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while !ready() {
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
    }
}

/// A complete `GET` followed by a client reset must cancel both the `StreamGate`
/// wait and attempt 2 of the retry loop, freeing the destination slot immediately.
#[tokio::test]
async fn a_full_get_reset_by_the_client_cancels_gate_wait_and_retry() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let loopback = Loopback::new().start().await;
    let accepted = Arc::new(AtomicUsize::new(0));
    spawn_silent_origin(loopback.origin.clone(), accepted.clone());
    let gate = StreamGate::new();
    gate.note_answered(&loopback.origin_hash);
    let slots = gate.slots(&loopback.origin_hash);
    let pool = IdleStreamPool::default();
    let addr = spawn_proxy_with_gate(&loopback, pool.clone(), gate.clone()).await;
    let host = loopback.b32_host();

    let held: Vec<_> = {
        let mut v = Vec::new();
        for _ in 0..MAX_STREAMS_PER_DESTINATION {
            v.push(slots.clone().acquire_owned().await.expect("slot"));
        }
        v
    };
    let mut browser = connect_for_reset(addr).await;
    browser
        .write_all(get(&host, "/reset-in-queue", "").as_bytes())
        .await
        .expect("write");
    wait_until("the request to park in the gate", || {
        gate.waiting(&loopback.origin_hash) == 1
    })
    .await;
    drop(browser);
    wait_until("the reset client to leave the gate queue", || {
        gate.waiting(&loopback.origin_hash) == 0
    })
    .await;
    drop(held);
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert_eq!(pool.opened(), 0, "a reset client must not open a stream");
    assert_eq!(
        loopback.client.lock().await.streams.len(),
        0,
        "no outgoing stream may exist after a gate reset"
    );

    // Attempt 1 reaches a silent origin and the client then resets the connection; the
    // pump must see the read error at once, and attempt 2 must never dial.
    let mut browser = connect_for_reset(addr).await;
    browser
        .write_all(get(&host, "/reset-after-dial", "").as_bytes())
        .await
        .expect("write");
    wait_until("attempt 1 to reach the origin", || {
        accepted.load(Ordering::SeqCst) == 1
    })
    .await;
    drop(browser);
    wait_until("the destination slot to be released", || {
        slots.available_permits() == MAX_STREAMS_PER_DESTINATION
    })
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(5_500)).await;
    assert_eq!(
        pool.opened(),
        1,
        "a reset client must not earn a second stream"
    );
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
}

/// A complete `GET` followed by a clean half-close still receives a delayed answer,
/// even while it waits for a stream slot.
#[tokio::test]
async fn a_clean_fin_after_a_full_get_still_receives_a_delayed_response() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let loopback = Loopback::new().start().await;
    let accepted = Arc::new(AtomicUsize::new(0));
    spawn_slow_first_origin(
        loopback.origin.clone(),
        accepted.clone(),
        std::time::Duration::from_millis(600),
    );
    let gate = StreamGate::new();
    gate.note_answered(&loopback.origin_hash);
    let slots = gate.slots(&loopback.origin_hash);
    let pool = IdleStreamPool::default();
    let addr = spawn_proxy_with_gate(&loopback, pool.clone(), gate.clone()).await;
    let host = loopback.b32_host();

    let held: Vec<_> = {
        let mut v = Vec::new();
        for _ in 0..MAX_STREAMS_PER_DESTINATION {
            v.push(slots.clone().acquire_owned().await.expect("slot"));
        }
        v
    };
    let mut browser = TcpStream::connect(addr).await.expect("connect");
    browser
        .write_all(get(&host, "/delayed", "Connection: close\r\n").as_bytes())
        .await
        .expect("write");
    browser.shutdown().await.expect("shutdown");
    wait_until("the request to wait in the gate", || {
        gate.waiting(&loopback.origin_hash) == 1
    })
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert_eq!(
        gate.waiting(&loopback.origin_hash),
        1,
        "a clean FIN after a complete GET must not cancel the request"
    );
    drop(held);
    assert_eq!(
        read_one_response(&mut browser, &mut Vec::new()).await,
        KEEPALIVE_OK
    );
    assert_eq!(pool.opened(), 1);
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
}

/// A `Content-Length` request is cancelled when the browser disappears before the
/// body is complete, while a clean `FIN` after the full body still waits for the
/// delayed reply.
#[tokio::test]
async fn a_content_length_body_must_complete_and_a_full_body_fin_waits_for_the_reply() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let loopback = Loopback::new().start().await;
    let gate = StreamGate::new();
    gate.note_answered(&loopback.origin_hash);
    let slots = gate.slots(&loopback.origin_hash);
    let pool = IdleStreamPool::default();
    let addr = spawn_proxy_with_gate(&loopback, pool.clone(), gate.clone()).await;
    let host = loopback.b32_host();

    let held: Vec<_> = {
        let mut v = Vec::new();
        for _ in 0..MAX_STREAMS_PER_DESTINATION {
            v.push(slots.clone().acquire_owned().await.expect("slot"));
        }
        v
    };
    let mut browser = TcpStream::connect(addr).await.expect("connect");
    browser
        .write_all(
            format!(
                "POST http://{host}/upload HTTP/1.1\r\nHost: {host}\r\n\
                 Content-Length: 8\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .expect("write");
    wait_until("the incomplete-body request to park", || {
        gate.waiting(&loopback.origin_hash) == 1
    })
    .await;
    browser.shutdown().await.expect("shutdown");
    wait_until("EOF before the declared body to cancel the wait", || {
        gate.waiting(&loopback.origin_hash) == 0
    })
    .await;
    drop(held);
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert_eq!(
        pool.opened(),
        0,
        "an incomplete body must not open a stream"
    );

    // When a partial body is followed by a reset during the pump, the request aborts
    // promptly.
    let accepted = Arc::new(AtomicUsize::new(0));
    spawn_silent_origin(loopback.origin.clone(), accepted.clone());
    let mut browser = connect_for_reset(addr).await;
    browser
        .write_all(
            format!(
                "POST http://{host}/upload HTTP/1.1\r\nHost: {host}\r\n\
                 Content-Length: 8\r\nConnection: close\r\n\r\nabc"
            )
            .as_bytes(),
        )
        .await
        .expect("write");
    wait_until("the partial-body request to reach the origin", || {
        accepted.load(Ordering::SeqCst) == 1
    })
    .await;
    drop(browser);
    wait_until("the reset mid-body to release the slot", || {
        slots.available_permits() == MAX_STREAMS_PER_DESTINATION
    })
    .await;
    assert_eq!(pool.opened(), 1, "POST has one attempt only");

    // With a full body and a clean `FIN`, the delayed answer is still delivered.
    let loopback = Loopback::new().start().await;
    let accepted = Arc::new(AtomicUsize::new(0));
    spawn_slow_first_origin(
        loopback.origin.clone(),
        accepted.clone(),
        std::time::Duration::from_millis(500),
    );
    let gate = StreamGate::new();
    gate.note_answered(&loopback.origin_hash);
    let slots = gate.slots(&loopback.origin_hash);
    let pool = IdleStreamPool::default();
    let addr = spawn_proxy_with_gate(&loopback, pool.clone(), gate.clone()).await;
    let host = loopback.b32_host();
    let held: Vec<_> = {
        let mut v = Vec::new();
        for _ in 0..MAX_STREAMS_PER_DESTINATION {
            v.push(slots.clone().acquire_owned().await.expect("slot"));
        }
        v
    };
    let mut browser = TcpStream::connect(addr).await.expect("connect");
    browser
        .write_all(
            format!(
                "POST http://{host}/upload HTTP/1.1\r\nHost: {host}\r\n\
                 Content-Length: 8\r\nConnection: close\r\n\r\npayload!"
            )
            .as_bytes(),
        )
        .await
        .expect("write");
    browser.shutdown().await.expect("shutdown");
    wait_until("the full-body request to park", || {
        gate.waiting(&loopback.origin_hash) == 1
    })
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert_eq!(
        gate.waiting(&loopback.origin_hash),
        1,
        "a clean FIN after the complete body must keep the request"
    );
    drop(held);
    assert_eq!(
        read_one_response(&mut browser, &mut Vec::new()).await,
        KEEPALIVE_OK
    );
    assert_eq!(pool.opened(), 1);
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
}

/// A second request already buffered behind a complete `GET` is neither consumed
/// nor lost by the first request's liveness checks.
#[tokio::test]
async fn a_pipelined_request_already_in_the_buffer_is_served_after_the_first() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let loopback = Loopback::new().start().await;
    let seen = Arc::new(StdMutex::new(Vec::new()));
    let accepted = Arc::new(AtomicUsize::new(0));
    spawn_keepalive_origin(
        loopback.origin.clone(),
        KEEPALIVE_OK,
        usize::MAX,
        seen.clone(),
        accepted.clone(),
    );
    let pool = IdleStreamPool::default();
    let addr = spawn_proxy(&loopback, pool.clone()).await;
    let host = loopback.b32_host();
    let mut browser = TcpStream::connect(addr).await.expect("connect");
    let pipelined = format!(
        "{}{}",
        get(&host, "/one", ""),
        get(&host, "/two", "Connection: close\r\n")
    );
    browser
        .write_all(pipelined.as_bytes())
        .await
        .expect("write pipelined requests");
    let mut pending = Vec::new();
    assert_eq!(
        read_one_response(&mut browser, &mut pending).await,
        KEEPALIVE_OK
    );
    assert_eq!(
        read_one_response(&mut browser, &mut pending).await,
        KEEPALIVE_OK
    );
    assert_eq!(
        *seen.lock().expect("seen"),
        vec![
            "GET /one HTTP/1.1".to_string(),
            "GET /two HTTP/1.1".to_string()
        ],
        "the buffered second request must reach the origin intact"
    );
    assert_eq!(pool.opened(), 1);
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
}

/// A `CONNECT` waiting in the gate or in `pace_dial` is cancelled when the browser
/// disappears before the tunnel is established, while an established tunnel still
/// carries bytes in both directions.
#[tokio::test]
async fn connect_disconnect_during_wait_cancels_and_established_tunnel_works() {
    let loopback = Loopback::new().start().await;
    let gate = StreamGate::new();
    gate.note_answered(&loopback.origin_hash);
    let slots = gate.slots(&loopback.origin_hash);
    let pool = IdleStreamPool::default();
    let addr = spawn_proxy_with_gate(&loopback, pool.clone(), gate.clone()).await;
    let host = loopback.b32_host();

    let held: Vec<_> = {
        let mut v = Vec::new();
        for _ in 0..MAX_STREAMS_PER_DESTINATION {
            v.push(slots.clone().acquire_owned().await.expect("slot"));
        }
        v
    };
    let mut browser = TcpStream::connect(addr).await.expect("connect");
    browser
        .write_all(
            format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n").as_bytes(),
        )
        .await
        .expect("write");
    wait_until("CONNECT to park in the gate", || {
        gate.waiting(&loopback.origin_hash) == 1
    })
    .await;
    browser.shutdown().await.expect("shutdown");
    wait_until("EOF before CONNECT established to cancel the wait", || {
        gate.waiting(&loopback.origin_hash) == 0
    })
    .await;
    drop(held);
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert_eq!(pool.opened(), 0);
    assert_eq!(loopback.client.lock().await.streams.len(), 0);

    gate.delay_next_dial(&loopback.origin_hash, std::time::Duration::from_secs(5));
    let before = gate.last_dial_ms(&loopback.origin_hash);
    let mut browser = connect_for_reset(addr).await;
    browser
        .write_all(
            format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n").as_bytes(),
        )
        .await
        .expect("write");
    wait_until("CONNECT to enter pace_dial", || {
        gate.last_dial_ms(&loopback.origin_hash) != before
    })
    .await;
    drop(browser);
    let started = std::time::Instant::now();
    wait_until("reset during pacing to release the slot", || {
        slots.available_permits() == MAX_STREAMS_PER_DESTINATION
    })
    .await;
    assert!(
        started.elapsed() < std::time::Duration::from_secs(2),
        "pacing cancellation waited out the dial reservation"
    );
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert_eq!(pool.opened(), 0, "reset during pacing must not open a stream");

    let loopback = Loopback::new().start().await;
    let proxy = spawn_proxy(&loopback, IdleStreamPool::default()).await;
    let received = Arc::new(StdMutex::new(Vec::new()));
    spawn_echo_origin(loopback.origin.clone(), received.clone());
    let mut browser = TcpStream::connect(proxy).await.expect("browser");
    browser
        .write_all(format!("CONNECT {}:443 HTTP/1.1\r\n\r\n", loopback.b32_host()).as_bytes())
        .await
        .expect("write CONNECT");
    let mut reply = [0u8; 39];
    tokio::time::timeout(
        std::time::Duration::from_secs(20),
        browser.read_exact(&mut reply),
    )
    .await
    .expect("connect reply timed out")
    .expect("connect reply");
    assert_eq!(&reply, b"HTTP/1.1 200 Connection established\r\n\r\n");
    let payload = b"client-to-origin";
    browser.write_all(payload).await.expect("write tunnel");
    let mut echoed = vec![0u8; payload.len()];
    tokio::time::timeout(
        std::time::Duration::from_secs(20),
        browser.read_exact(&mut echoed),
    )
    .await
    .expect("echo timed out")
    .expect("echo");
    assert_eq!(echoed, payload);
    assert_eq!(*received.lock().expect("received"), payload);
}

/// The request budget covers gate queueing, the cold-start probe, pacing and the
/// first-response window all together.
#[test]
fn the_request_budget_bounds_gate_probe_pacing_and_first_byte() {
    let started = std::time::Instant::now();
    let budget = std::time::Duration::from_secs(RETRY_BUDGET_SECS);
    let deadline = started + budget;
    let after_gate = started + GATE_MAX_WAIT;
    let after_cold = after_gate + COLD_START_WAIT;
    let after_pace = after_cold + SYN_PACING_INTERVAL;
    let remaining = request_budget_remaining(deadline, after_pace).expect("budget remains");
    let first_byte = first_byte_budget(remaining, false);
    let spent = after_pace.duration_since(started);
    assert!(
        spent + first_byte <= budget,
        "gate + cold probe + pacing + first byte ({:?}) exceeds {:?}",
        spent + first_byte,
        budget
    );
    assert_eq!(
        first_byte,
        std::time::Duration::from_secs(FIRST_RESPONSE_TIMEOUT_SECS)
    );
    assert_eq!(gate_wait_limit(budget), GATE_MAX_WAIT);
    assert_eq!(
        gate_wait_limit(std::time::Duration::from_secs(9)),
        std::time::Duration::from_secs(9)
    );
    assert!(request_budget_remaining(deadline, deadline).is_none());
    assert_eq!(
        first_byte_budget(std::time::Duration::from_secs(4), true),
        std::time::Duration::from_secs(4)
    );
}

/// The cold-start probe wait is capped by the remaining request budget rather than
/// always spending the full `COLD_START_WAIT`.
#[tokio::test]
async fn the_cold_start_wait_is_bounded_by_the_remaining_request_budget() {
    let gate = StreamGate::new();
    let dest = [0x55u8; 32];
    let _probe = match gate.cold_start(&dest, false) {
        ColdStart::Dial(Some(probe)) => probe,
        _ => panic!("the first request must own the cold-start probe"),
    };
    let (_tx, rx) = tokio::io::duplex(64);
    let mut conn = BufReader::new(rx);
    let mut body = RequestBodyReader::new(&mut conn, Some(0));
    let started = std::time::Instant::now();
    let admission = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        cold_start_admission(
            &gate,
            &dest,
            false,
            &mut body,
            std::time::Duration::from_millis(40),
        ),
    )
    .await
    .expect("the cold-start wait outlived the remaining budget");
    assert!(matches!(admission, ColdAdmission::Dial(None)));
    assert!(started.elapsed() < std::time::Duration::from_millis(300));
}

/// Dial pacing is capped by the remaining request budget, so it never sleeps past
/// that budget's end.
#[tokio::test]
async fn dial_pacing_cannot_outlive_the_remaining_request_budget() {
    let gate = StreamGate::new();
    let dest = [0x44u8; 32];
    gate.delay_next_dial(&dest, std::time::Duration::from_millis(500));
    let (_tx, rx) = tokio::io::duplex(64);
    let mut conn = BufReader::new(rx);
    let mut body = RequestBodyReader::new(&mut conn, Some(0));
    let started = std::time::Instant::now();
    let outcome = pace_dial_or_abort(
        &gate,
        dest,
        &mut body,
        std::time::Duration::from_millis(30),
    )
    .await;
    assert!(matches!(outcome, PaceOutcome::BudgetExpired));
    assert!(
        started.elapsed() < std::time::Duration::from_millis(300),
        "pacing slept past the remaining budget: {:?}",
        started.elapsed()
    );
}

struct StalledWriter;

impl tokio::io::AsyncWrite for StalledWriter {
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

/// A stalled local client cannot pin a handler in the writing of an error response.
#[tokio::test]
async fn error_response_writes_are_bounded() {
    let started = std::time::Instant::now();
    let ok = write_response_bounded_within(
        &mut StalledWriter,
        b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n",
        std::time::Duration::from_millis(30),
    )
    .await;
    assert!(!ok, "a stalled writer must time out");
    assert!(started.elapsed() < std::time::Duration::from_secs(1));
}

/// Auxiliary lock waits on `DestinationContext` and on the streaming endpoint carry
/// a safety bound.
#[tokio::test]
async fn auxiliary_lock_waits_are_bounded() {
    let loopback = Loopback::new().start().await;
    let pool = IdleStreamPool::default();
    {
        let _held = loopback.client.lock().await;
        let started = std::time::Instant::now();
        let opened = pool
            .open_within(
                &loopback.client,
                loopback.origin_hash,
                80,
                std::time::Duration::from_millis(30),
            )
            .await;
        assert!(opened.is_none());
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
    }
    assert_eq!(pool.opened(), 0);

    let dctx = Some(Arc::new(Mutex::new(DestinationContext::new(
        i2p_core::destination::LocalDestination::generate(),
    ))));
    let _held = dctx.as_ref().expect("ctx").lock().await;
    let started = std::time::Instant::now();
    assert_eq!(
        destination_backoff_secs_within(
            &dctx,
            &[7u8; 32],
            std::time::Duration::from_millis(30),
        )
        .await,
        None
    );
    assert!(started.elapsed() < std::time::Duration::from_secs(1));
}

/// End-to-end TTFB starts when the full request head arrives, so a slow resolver
/// and a queued `StreamGate` wait lie inside the measurement, unlike the old
/// `http_first_byte` stage.
#[tokio::test]
async fn http_ttfb_total_includes_resolver_and_gate_waits() {
    let _diag = i2p_metrics::diag::test_support::DiagScopeGuard::enable_group(
        i2p_metrics::DiagGroup::ClientProxy,
    );
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let delay = std::time::Duration::from_millis(150);

    // A resolver delay is simulated: the callback keeps the name pending until the
    // timer fires and wakes the proxy through `host_resolve_notify`.
    let loopback = Loopback::new().start().await;
    let accepted = Arc::new(AtomicUsize::new(0));
    spawn_keepalive_origin(
        loopback.origin.clone(),
        KEEPALIVE_OK,
        4,
        Arc::new(StdMutex::new(Vec::new())),
        accepted.clone(),
    );
    let ready = Arc::new(AtomicBool::new(false));
    let ready_cb = ready.clone();
    let origin_hash = loopback.origin_hash;
    let host = "slow-lookup.i2p".to_string();
    let lookup_host = host.clone();
    let lookup: LookupCb = Arc::new(move |name: &str| {
        if name != lookup_host {
            return None;
        }
        Some(if ready_cb.load(Ordering::SeqCst) {
            ResolvedDest::Hash(origin_hash)
        } else {
            ResolvedDest::Pending
        })
    });
    let (addr, _activity) = spawn_run_proxy_with_lookup(
        loopback.client.clone(),
        StreamGate::new(),
        Some(lookup),
    )
    .await;
    let before = i2p_metrics::METRICS.http_ttfb_total.snapshot();
    let hist_before = i2p_metrics::METRICS.http_ttfb_total_hist.count();
    let mut browser = TcpStream::connect(addr).await.expect("browser");
    browser
        .write_all(get(&host, "/lookup", "Connection: close\r\n").as_bytes())
        .await
        .expect("write lookup request");
    let notify = crate::host_resolve_notify();
    tokio::spawn(async move {
        tokio::time::sleep(delay).await;
        ready.store(true, Ordering::SeqCst);
        notify.notify_waiters();
    });
    let response = read_one_response(&mut browser, &mut Vec::new()).await;
    assert_eq!(response, KEEPALIVE_OK);
    let after = i2p_metrics::METRICS.http_ttfb_total.snapshot();
    assert!(after.count > before.count);
    assert!(
        after.total_us.saturating_sub(before.total_us) >= 120_000,
        "resolver delay missing from http_ttfb_total: {:?} -> {:?}",
        before,
        after
    );
    assert!(i2p_metrics::METRICS.http_ttfb_total_hist.count() > hist_before);

    // A gate delay is simulated: every slot of the destination is held while the
    // request parks, and releasing it starts the dial.
    let loopback = Loopback::new().start().await;
    spawn_keepalive_origin(
        loopback.origin.clone(),
        KEEPALIVE_OK,
        4,
        Arc::new(StdMutex::new(Vec::new())),
        Arc::new(AtomicUsize::new(0)),
    );
    let gate = StreamGate::new();
    let slots = gate.slots(&loopback.origin_hash);
    let held: Vec<_> = {
        let mut v = Vec::new();
        for _ in 0..MAX_STREAMS_PER_DESTINATION {
            v.push(slots.clone().acquire_owned().await.expect("slot"));
        }
        v
    };
    let (addr, _activity) = spawn_run_proxy(loopback.client.clone(), gate).await;
    let host = loopback.b32_host();
    let before = i2p_metrics::METRICS.http_ttfb_total.snapshot();
    let mut browser = TcpStream::connect(addr).await.expect("browser");
    browser
        .write_all(get(&host, "/gate", "Connection: close\r\n").as_bytes())
        .await
        .expect("write gate request");
    tokio::time::sleep(delay).await;
    drop(held);
    let response = read_one_response(&mut browser, &mut Vec::new()).await;
    assert_eq!(response, KEEPALIVE_OK);
    let after = i2p_metrics::METRICS.http_ttfb_total.snapshot();
    assert!(after.count > before.count);
    assert!(
        after.total_us.saturating_sub(before.total_us) >= 120_000,
        "gate wait missing from http_ttfb_total: {:?} -> {:?}",
        before,
        after
    );

    // Local proxy refusals, whether `400`, `500` for a host not found or `429` for a
    // cooldown, never reach the origin and must not record sub-millisecond TTFB samples
    // into `http_ttfb_total` or `http_ttfb_total_hist`.
    let refusal_gate = StreamGate::new();
    refusal_gate.note_throttled(&loopback.origin_hash, 120);
    let (refusal_addr, _activity) =
        spawn_run_proxy(loopback.client.clone(), refusal_gate).await;
    let before_refusals = i2p_metrics::METRICS.http_ttfb_total.snapshot();
    let hist_before_refusals = i2p_metrics::METRICS.http_ttfb_total_hist.count();
    for raw in [
        "GET not-a-uri HTTP/1.1\r\nHost: bad\r\n\r\n".to_string(),
        get("unknown-host.i2p", "/", "Connection: close\r\n"),
        get(&host, "/throttled", "Connection: close\r\n"),
    ] {
        let mut client = TcpStream::connect(refusal_addr).await.expect("browser");
        client.write_all(raw.as_bytes()).await.expect("write");
        let reply = read_one_response(&mut client, &mut Vec::new()).await;
        assert!(!reply.is_empty());
    }
    assert_eq!(
        i2p_metrics::METRICS.http_ttfb_total.snapshot().count,
        before_refusals.count,
        "local proxy error pages must not count as origin TTFB"
    );
    assert_eq!(
        i2p_metrics::METRICS.http_ttfb_total_hist.count(),
        hist_before_refusals,
        "local proxy error pages must not enter http_ttfb_total_hist"
    );
}

/// A sibling waiting for another request's cold-start probe counts that wait in
/// `http_ttfb_total` as well.
#[tokio::test]
async fn http_ttfb_total_includes_the_cold_probe_wait() {
    let _diag = i2p_metrics::diag::test_support::DiagScopeGuard::enable_group(
        i2p_metrics::DiagGroup::ClientProxy,
    );
    use std::sync::atomic::{AtomicUsize, Ordering};
    let loopback = Loopback::new().start().await;
    let accepted = Arc::new(AtomicUsize::new(0));
    let probe_delay = std::time::Duration::from_millis(500);
    spawn_slow_first_origin(
        loopback.origin.clone(),
        accepted.clone(),
        probe_delay,
    );
    let gate = StreamGate::new();
    let (addr, _activity) = spawn_run_proxy(loopback.client.clone(), gate).await;
    let host = loopback.b32_host();

    let before = i2p_metrics::METRICS.http_ttfb_total.snapshot();
    let mut first = TcpStream::connect(addr).await.expect("browser");
    first
        .write_all(get(&host, "/one", "Connection: close\r\n").as_bytes())
        .await
        .expect("write first");
    wait_until("the cold probe to dial", || {
        accepted.load(Ordering::SeqCst) >= 1
    })
    .await;

    // Another port forces a fresh stream, and the cold destination makes it wait for
    // the probe rather than race a `SYN` of its own.
    let mut second = TcpStream::connect(addr).await.expect("browser");
    let second_host = format!("{host}:8081");
    second
        .write_all(get(&second_host, "/two", "Connection: close\r\n").as_bytes())
        .await
        .expect("write second");

    let first_response = read_one_response(&mut first, &mut Vec::new()).await;
    assert_eq!(first_response, KEEPALIVE_OK);
    let second_response = read_one_response(&mut second, &mut Vec::new()).await;
    assert_eq!(second_response, KEEPALIVE_OK);
    assert_eq!(accepted.load(Ordering::SeqCst), 2);

    let after = i2p_metrics::METRICS.http_ttfb_total.snapshot();
    assert!(
        after.count >= before.count + 2,
        "both requests must record end-to-end TTFB: {:?} -> {:?}",
        before,
        after
    );
    let total_delta = after.total_us.saturating_sub(before.total_us);
    assert!(
        total_delta >= 850_000,
        "cold-probe wait missing from http_ttfb_total: delta {total_delta} us"
    );
}

/// The live stage snapshot shows a parked gate request with a non-zero age, and
/// returns to zero both on completion and on an early abort caused by a client
/// reset.
#[tokio::test]
async fn gate_stage_snapshot_tracks_waiters_and_clears_on_every_exit() {
    let _diag = i2p_metrics::diag::test_support::DiagScopeGuard::enable_group(
        i2p_metrics::DiagGroup::ClientProxy,
    );
    use std::sync::atomic::AtomicUsize;
    let loopback = Loopback::new().start().await;
    spawn_keepalive_origin(
        loopback.origin.clone(),
        KEEPALIVE_OK,
        usize::MAX,
        Arc::new(StdMutex::new(Vec::new())),
        Arc::new(AtomicUsize::new(0)),
    );
    let gate = StreamGate::new();
    let slots = gate.slots(&loopback.origin_hash);
    let held: Vec<_> = {
        let mut v = Vec::new();
        for _ in 0..MAX_STREAMS_PER_DESTINATION {
            v.push(slots.clone().acquire_owned().await.expect("slot"));
        }
        v
    };
    let (addr, activity) = spawn_run_proxy(loopback.client.clone(), gate).await;
    let host = loopback.b32_host();

    let mut browser = TcpStream::connect(addr).await.expect("browser");
    browser
        .write_all(get(&host, "/queued", "Connection: close\r\n").as_bytes())
        .await
        .expect("write");
    wait_until("a request parked in the gate", || {
        activity.snapshot().gate_waiters == 1
    })
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    let snap = activity.snapshot();
    assert_eq!(snap.gate_waiters, 1, "{snap:?}");
    assert!(snap.gate_oldest_ms > 0, "gate age did not advance: {snap:?}");
    assert_eq!(snap.resolve_active, 0, "{snap:?}");
    assert_eq!(snap.transfer_active, 0, "{snap:?}");

    drop(held);
    assert_eq!(
        read_one_response(&mut browser, &mut Vec::new()).await,
        KEEPALIVE_OK
    );
    wait_until("the completed request to leave every stage", || {
        let s = activity.snapshot();
        s.resolve_active == 0
            && s.resolve_oldest_ms == 0
            && s.gate_waiters == 0
            && s.gate_oldest_ms == 0
            && s.dial_active == 0
            && s.dial_oldest_ms == 0
            && s.transfer_active == 0
            && s.transfer_oldest_ms == 0
    })
    .await;

    // On the early return path, a reset browser cancels its gate wait.
    let held: Vec<_> = {
        let mut v = Vec::new();
        for _ in 0..MAX_STREAMS_PER_DESTINATION {
            v.push(slots.clone().acquire_owned().await.expect("slot"));
        }
        v
    };
    let mut reset_browser = connect_for_reset(addr).await;
    let other_port = format!("{host}:8080");
    reset_browser
        .write_all(get(&other_port, "/reset", "Connection: close\r\n").as_bytes())
        .await
        .expect("write reset request");
    wait_until("the reset request in the gate", || {
        activity.snapshot().gate_waiters == 1
    })
    .await;
    drop(reset_browser);
    wait_until("the cancelled request to leave the gate stage", || {
        let s = activity.snapshot();
        s.gate_waiters == 0 && s.gate_oldest_ms == 0 && s.resolve_active == 0
    })
    .await;
    drop(held);
}

/// Parking a reusable keep-alive stream must wake a queued `StreamGate` waiter at once,
/// even while every dial slot remains occupied.
#[tokio::test]
async fn parked_keepalive_stream_wakes_gate_waiter_while_dial_slots_are_full() {
    let gate = StreamGate::new();
    let pool = IdleStreamPool::default();
    let dest = [0x42u8; 32];
    let port = 80u16;

    let mut held = Vec::new();
    for _ in 0..MAX_STREAMS_PER_DESTINATION {
        held.push(gate.acquire(dest).await.expect("dial slot"));
    }

    let gate_bg = gate.clone();
    let pool_bg = pool.clone();
    let waiter = tokio::spawn(async move {
        gate_bg
            .acquire_or_pooled_within(
                dest,
                std::time::Duration::from_secs(5),
                Some((&pool_bg, port)),
            )
            .await
    });

    wait_until("waiter parked in StreamGate", || gate.waiting(&dest) == 1).await;

    let live = open_stream(port);
    pool.put(dest, port, Arc::clone(&live));
    gate.notify_stream_parked(&dest);

    let grant = tokio::time::timeout(std::time::Duration::from_secs(2), waiter)
        .await
        .expect("waiter must wake promptly on stream park")
        .expect("task ok")
        .expect("grant ok");
    match grant {
        GateGrant::Pooled(got) => assert!(Arc::ptr_eq(&got, &live)),
        GateGrant::Permit(_) => panic!("expected pooled stream while all dial slots are held"),
    }
    assert_eq!(gate.waiting(&dest), 0, "waiter queue slot released");
    drop(held);
}
