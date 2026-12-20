use super::*;
use i2p_streaming::packet::Packet;
use i2p_streaming::stream::{StreamingDestination, StreamStatus};
use std::time::Instant;

fn new_stream() -> Arc<StdMutex<Stream>> {
    let outbox = StreamingDestination::new().outbox();
    Arc::new(StdMutex::new(Stream::new_outgoing(
        outbox,
        [5u8; 32],
        80,
    )))
}

/// The pump used to deliver 8 KiB per 20 ms tick, so a 1 MiB transfer could not
/// finish inside 2.5 s. Both directions now move 64 KiB per wake-up, and the bytes
/// must arrive unchanged.
#[tokio::test]
async fn a_mib_crosses_the_pump_well_under_the_old_ceiling() {
    const TOTAL: usize = 1024 * 1024;
    let stream = new_stream();
    // This stream is established, and its transport drains as fast as the pump feeds
    // it: no pacing slot and no congestion window.
    {
        let mut st = stream.lock().expect("lock");
        st.status = StreamStatus::Open;
        st.send_stream_id = 7;
        st.window_size = 4096.0;
        st.pacing_time = 0;
    }
    let outbox = { stream.lock().expect("lock").outbox.clone() };

    // The synthetic transport collects the payloads the stream emits, then hands
    // the very same bytes back as though the peer had echoed them, and closes the
    // stream once the echo is complete.
    let uplink = tokio::spawn({
        let stream = Arc::clone(&stream);
        async move {
            let mut uploaded = 0usize;
            let mut payloads: Vec<Vec<u8>> = Vec::new();
            while uploaded < TOTAL {
                let drained: Vec<_> = {
                    let mut q = outbox.lock().expect("outbox");
                    q.drain(..).map(|p| p.bytes).collect()
                };
                for bytes in drained {
                    let payload = Packet::from_bytes(&bytes).expect("packet").payload().to_vec();
                    if !payload.is_empty() {
                        uploaded += payload.len();
                        payloads.push(payload);
                    }
                }
                if uploaded < TOTAL {
                    tokio::task::yield_now().await;
                }
            }
            let mut echoed = Vec::with_capacity(TOTAL);
            let mut st = stream.lock().expect("lock");
            for (seqn, payload) in payloads.iter().enumerate() {
                let mut reply = Packet::new_header(
                    0,
                    st.recv_stream_id,
                    seqn as u32,
                    0,
                    &[],
                    0,
                    0,
                    &[],
                );
                reply.append_payload(payload);
                st.handle_next_packet(reply);
                echoed.extend_from_slice(payload);
            }
            // Nothing else can arrive, so the pump stops on the terminal status once it has
            // delivered everything.
            st.set_status(StreamStatus::Closed);
            echoed
        }
    });

    let source: Vec<u8> = (0..TOTAL).map(|i| (i % 251) as u8).collect();
    let (mut client_tx, mut proxy_in) = tokio::io::duplex(READ_CHUNK);
    let (mut proxy_out, mut client_rx) = tokio::io::duplex(READ_CHUNK);
    let uplink_data = source.clone();
    let feeder = tokio::spawn(async move {
        client_tx.write_all(&uplink_data).await.expect("upload");
        client_tx
    });
    let reader = tokio::spawn(async move {
        let mut got = Vec::with_capacity(TOTAL);
        let mut buf = vec![0u8; READ_CHUNK];
        while got.len() < TOTAL {
            let n = client_rx.read(&mut buf).await.expect("download");
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
        }
        got
    });

    let started = Instant::now();
    pump(
        &mut proxy_in,
        &mut proxy_out,
        &stream,
        PumpOptions::default(),
        None,
    )
    .await
    .expect("pump");
    let received = reader.await.expect("reader");
    feeder.await.expect("feeder");
    let echoed = uplink.await.expect("uplink");
    assert_eq!(echoed, source, "the uplink bytes must arrive unchanged");
    assert_eq!(
        received, source,
        "the download bytes must arrive unchanged"
    );
    assert!(
        started.elapsed() < Duration::from_millis(1500),
        "1 MiB each way took {:?}; the old 8 KiB/20 ms pump needed 2.5 s for one direction",
        started.elapsed()
    );
}

/// `Stream::send` has no byte feedback of its own, so the pump has to stop reading
/// the client socket at the high watermark, and it has to release what is queued
/// when the socket dies.
#[tokio::test]
async fn a_full_send_buffer_pauses_the_client_read_and_is_released_on_close() {
    // Nothing can be flushed, since there is no SYN-ACK, so every byte read from
    // the client piles up in `send_buffer`.
    let stream = new_stream();
    let (mut client_tx, mut proxy_in) = tokio::io::duplex(READ_CHUNK);
    let (mut proxy_out, client_rx) = tokio::io::duplex(READ_CHUNK);
    let feeder = tokio::spawn(async move {
        let chunk = vec![b'x'; 8192];
        for _ in 0..512 {
            if client_tx.write_all(&chunk).await.is_err() {
                break;
            }
        }
        client_tx
    });
    let pumped = Arc::clone(&stream);
    let pump_task = tokio::spawn(async move {
        pump(
            &mut proxy_in,
            &mut proxy_out,
            &pumped,
            PumpOptions::default(),
            None,
        )
        .await
        .is_err()
    });

    // The buffer fills up to the watermark and stops there, although 4 MiB are on
    // offer.
    let filled = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let buffered = stream.lock().expect("lock").send_buffered_bytes();
            if buffered >= SEND_HIGH_WATERMARK {
                break buffered;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the send buffer reaches the watermark");
    assert!(filled <= SEND_HIGH_WATERMARK + READ_CHUNK);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let buffered = stream.lock().expect("lock").send_buffered_bytes();
    assert!(
        buffered <= SEND_HIGH_WATERMARK + READ_CHUNK,
        "buffered {buffered} exceeds the watermark"
    );
    assert!(!feeder.is_finished(), "the client upload must stall");

    // The peer sends a few bytes and then the client socket dies: the pump fails
    // to deliver them and releases everything.
    {
        let mut st = stream.lock().expect("lock");
        let mut reply = Packet::new_header(0, st.recv_stream_id, 0, 0, &[], 0, 0, &[]);
        reply.append_payload(b"gone");
        st.handle_next_packet(reply);
    }
    drop(client_rx);
    let failed = tokio::time::timeout(Duration::from_secs(5), pump_task)
        .await
        .expect("the pump stops when the socket closes")
        .expect("pump task");
    assert!(failed, "a dead client socket is reported to the caller");
    let st = stream.lock().expect("lock");
    assert_eq!(st.send_buffered_bytes(), 0, "queued upload bytes are freed");
    assert!(
        st.receive_queue.is_empty(),
        "undeliverable replies are freed"
    );
    assert_eq!(st.status, StreamStatus::Terminated);
    feeder.abort();
}

/// The keep-alive loop pumps every request of a browser connection through the same
/// `PumpBuffers`, and a later run must deliver exactly its own bytes rather than a
/// stale tail of the previous response.
#[tokio::test]
async fn reused_buffers_deliver_exactly_each_runs_bytes() {
    let mut buffers = PumpBuffers::new();
    let bodies: [&[u8]; 3] = [
        b"first response body",
        b"x",
        b"third, slightly longer response body",
    ];
    for body in bodies {
        let stream = new_stream();
        {
            let mut st = stream.lock().expect("lock");
            st.status = StreamStatus::Open;
            st.send_stream_id = 7;
            let mut reply = Packet::new_header(0, st.recv_stream_id, 0, 0, &[], 0, 0, &[]);
            reply.append_payload(body);
            st.handle_next_packet(reply);
            // Nothing else can arrive, so the pump stops on the terminal status once the
            // bytes are delivered.
            st.set_status(StreamStatus::Closed);
        }
        let (_client_tx, mut proxy_in) = tokio::io::duplex(READ_CHUNK);
        let (mut proxy_out, mut client_rx) = tokio::io::duplex(READ_CHUNK);
        pump_with_buffers(
            &mut buffers,
            &mut proxy_in,
            &mut proxy_out,
            &stream,
            PumpOptions::default(),
            None,
        )
        .await
        .expect("pump");
        drop(proxy_out);
        let mut got = Vec::new();
        client_rx.read_to_end(&mut got).await.expect("read");
        assert_eq!(got, body, "each run delivers exactly its own bytes");
    }
}

struct ResetReader;

impl AsyncRead for ResetReader {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        _buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Err(std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "client reset",
        )))
    }
}

/// A client read error (`RST`) resets the stream at once instead of being mistaken
/// for a clean `FIN` that waits out the EOF drain window.
#[tokio::test]
async fn a_client_read_error_resets_the_stream_without_the_eof_drain_window() {
    let stream = new_stream();
    let mut reader = ResetReader;
    let mut writer = tokio::io::sink();
    let started = Instant::now();
    let result = tokio::time::timeout(
        Duration::from_secs(1),
        pump(
            &mut reader,
            &mut writer,
            &stream,
            PumpOptions::default(),
            None,
        ),
    )
    .await
    .expect("a read error must not wait for the 30 s EOF drain window");
    assert!(result.is_err(), "a socket error is reported to the caller");
    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(
        stream.lock().expect("lock").status,
        StreamStatus::Terminated,
        "the stream must be reset, not left open"
    );
}

/// Regression test: when a client sends a request and immediately half-closes
/// its write side (`SHUT_WR`), an active download must *not* be cut off after
/// `EOF_DRAIN_WINDOW` (or `client_idle_timeout`) while the peer is still
/// delivering bytes to the client socket.
#[tokio::test]
async fn active_download_survives_client_idle_timeout_while_bytes_flow() {
    let stream = new_stream();
    {
        let mut st = stream.lock().expect("lock");
        st.status = StreamStatus::Open;
        st.send_stream_id = 9;
    }
    let feeder = Arc::clone(&stream);
    let producer = tokio::spawn(async move {
        // Deliver 6 chunks spaced 40 ms apart (a total of about 240 ms, longer than
        // the 120 ms `client_idle_timeout`), then close the stream.
        for seq in 0u32..6 {
            tokio::time::sleep(Duration::from_millis(40)).await;
            let mut st = feeder.lock().expect("lock");
            let mut pkt = Packet::new_header(0, st.recv_stream_id, seq, 0, &[], 0, 0, &[]);
            pkt.append_payload(&vec![b'x'; 512]);
            st.handle_next_packet(pkt);
        }
        feeder.lock().expect("lock").set_status(StreamStatus::Closed);
    });

    let (_tx, mut reader) = tokio::io::duplex(64);
    let mut writer = Vec::new();
    let outcome = pump(
        &mut reader,
        &mut writer,
        &stream,
        PumpOptions {
            first_byte_timeout: Some(Duration::from_secs(2)),
            body_idle_timeout: Some(Duration::from_secs(2)),
            client_idle_timeout: Some(Duration::from_millis(120)),
        },
        None,
    )
    .await
    .expect("pump ok");
    producer.await.expect("producer");
    assert!(!outcome.client_idle, "active download must not hit client_idle_timeout");
    assert_eq!(outcome.delivered, 6 * 512);
    assert_eq!(writer.len(), 6 * 512);

    // The half-close drain anchor moves forward with peer progress, so a
    // half-closed download never aborts 30 s after `SHUT_WR` while it is still
    // active.
    let t0 = Instant::now();
    let t_eof = t0 + Duration::from_secs(1);
    let t_prog = t0 + Duration::from_secs(25);
    assert_eq!(eof_drain_anchor(t_eof, t0), t_eof);
    assert_eq!(eof_drain_anchor(t_eof, t_prog), t_prog);
}
