//! End-to-end observability test.
//!
//! Real events are driven through the router -- an overflow of the inbound
//! dispatcher and pushes onto the application queue -- and then the check asks
//! whether `GET /api/status` reports the same numbers that `i2p-metrics` has
//! quietly accumulated. This is the coverage missing: the in-crate console test had
//! asserted only that the keys exist and carry `u64` values, never that those
//! values follow real events.

use i2p_router::test_api::TestNode;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Requests `GET /api/status` over a real socket and returns the JSON body once
/// it has been parsed, with nothing assumed about the answer beforehand.
async fn get_status(addr: std::net::SocketAddr) -> serde_json::Value {
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(b"GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    let text = String::from_utf8(response).unwrap();
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, body)| body)
        .expect("an HTTP response carries a body after the header block");
    serde_json::from_str(body).expect("the status body is JSON")
}

#[tokio::test]
async fn dispatcher_drops_and_queue_depth_reach_api_status() {
    let node = TestNode::new();

    // The listener is bound before anything else, so that its address is known by
    // the time the accept loop begins its long watch.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let console = node.serve_console(listener).await;

    // A real queue event: one application message left waiting for a consumer
    // that, for the moment, has not yet arrived.
    i2p_metrics::METRICS
        .app_rx
        .push(1234, i2p_metrics::now_ms());

    // One data lane is overflowed deliberately. The current-thread runtime cannot
    // run the lane workers while this loop remains synchronous, so the lane accepts
    // exactly its depth of 128 messages and the 129th is dropped.
    let dropped_before = i2p_metrics::METRICS.router_inbound_dropped_data.get();
    let peer = [0u8; 32];
    for msg_id in 1..=129 {
        node.tunnel_data(peer, msg_id);
    }
    assert_eq!(
        node.dispatcher_drops(),
        1,
        "the lane accepted 128 messages and dropped the 129th"
    );
    assert_eq!(
        i2p_metrics::METRICS.router_inbound_dropped_data.get(),
        dropped_before + 1,
        "the drop must be booked on the data plane"
    );
    assert_eq!(
        i2p_metrics::METRICS.router_inbound_dropped_control.get(),
        0,
        "a data-plane overflow is not a control-plane drop"
    );

    // The status endpoint must now report the very events with which it was just
    // driven, as a faithful ledger echoes only what truly passed through it.
    let status = get_status(addr).await;
    let resources = &status["resources"];
    assert_eq!(
        resources["inbound_dispatch"]["data"]["dropped"].as_u64(),
        Some(dropped_before + 1),
        "resources.inbound_dispatch.data.dropped must match the dispatcher"
    );
    assert_eq!(
        resources["inbound_dispatch"]["control"]["dropped"].as_u64(),
        Some(0)
    );
    assert_eq!(
        resources["router_inbound_dropped"].as_u64(),
        Some(i2p_metrics::METRICS.router_inbound_dropped.get())
    );
    assert_eq!(
        resources["queue_app_rx_items"].as_u64(),
        Some(1),
        "the pushed application message must show up as queue depth"
    );
    assert_eq!(resources["queue_app_rx_bytes"].as_u64(), Some(1234));
    assert_eq!(status["status"].as_str(), Some("Starting"));

    // The JSON is a live snapshot and not a cached template: once the next refresh
    // tick arrives -- driven here by hand rather than by waiting for the 1 Hz
    // timer -- the second push becomes visible in its pages.
    i2p_metrics::METRICS
        .app_rx
        .push(66, i2p_metrics::now_ms());
    node.refresh_status(&console).await;
    let status = get_status(addr).await;
    assert_eq!(status["resources"]["queue_app_rx_items"].as_u64(), Some(2));
    assert_eq!(
        status["resources"]["queue_app_rx_bytes"].as_u64(),
        Some(1300)
    );

    // The process-wide queue is left as the rest of the workspace expects to find
    // it, its borrowed depth returned before the test departs.
    i2p_metrics::METRICS.app_rx.pop(1300);
}

/// The physical wire counters of `i2p-metrics` must surface in
/// `/api/status.resources`, the same figures that the 5-minute `router resources`
/// log line and I2PControl draw upon in turn.
#[tokio::test]
async fn wire_counters_reach_api_status_resources() {
    let node = TestNode::new();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    node.serve_console(listener).await;

    // A single real wire event is staged: the SSU2 socket path books every
    // received datagram into the process-global counter. Because the first status
    // request builds a fresh snapshot, the new value is visible on it without
    // further ceremony.
    let ssu2_before = i2p_metrics::METRICS.ssu2_wire_in.bytes();
    let total_before = i2p_metrics::METRICS.wire_in_bytes();
    i2p_metrics::METRICS.ssu2_wire_in.add(1500);

    let status = get_status(addr).await;
    let resources = &status["resources"];
    assert!(
        resources["wire_ssu2_in_bytes"].as_u64().unwrap() >= ssu2_before + 1500,
        "resources.wire_ssu2_in_bytes must follow the SSU2 counter"
    );
    assert!(
        resources["wire_in_bytes"].as_u64().unwrap() >= total_before + 1500,
        "wire_in_bytes is the SSU2 + NTCP2 sum"
    );
    for key in [
        "wire_out_bytes",
        "wire_ssu2_out_bytes",
        "wire_ssu2_in_packets",
        "wire_ssu2_out_packets",
        "wire_ntcp2_in_bytes",
        "wire_ntcp2_out_bytes",
        "wire_ntcp2_in_frames",
        "wire_ntcp2_out_frames",
    ] {
        assert!(resources[key].is_u64(), "{key} must be served");
    }
}

/// The fixed-bucket tails, the request outcomes and the outbox states are the
/// numbers that the A/B run reads, so they must be served by
/// `/api/status.resources` and not merely accumulated in the store, where no reader
/// could find them.
#[tokio::test]
async fn latency_tails_and_request_outcomes_reach_api_status_resources() {
    let node = TestNode::new();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    node.serve_console(listener).await;

    // One real sample is noted in two of the histograms, so that their tails have
    // something true to remember.
    i2p_metrics::METRICS.http_first_byte_hist.note_ms(250);
    i2p_metrics::METRICS.app_rx_wait.note_ms(7);

    let status = get_status(addr).await;
    let resources = &status["resources"];
    for key in [
        "ttfb_first_byte",
        "body_complete",
        "handshake",
        "app_rx_wait",
        "app_rx_handle",
        "outbox_wait",
    ] {
        let hist = &resources["latency"][key];
        assert!(hist["count"].is_u64(), "latency.{key}.count");
        assert!(hist["p50_ms"].is_u64(), "latency.{key}.p50_ms");
        assert!(hist["p95_ms"].is_u64(), "latency.{key}.p95_ms");
        assert!(hist["p99_ms"].is_u64(), "latency.{key}.p99_ms");
        assert!(hist["max_ms"].is_u64(), "latency.{key}.max_ms");
    }
    assert!(
        resources["latency"]["ttfb_first_byte"]["p95_ms"]
            .as_u64()
            .unwrap()
            >= 250,
        "the recorded first byte must reach the served p95"
    );
    assert!(
        resources["latency"]["app_rx_wait"]["count"].as_u64().unwrap() >= 1,
        "the queue wait histogram is served"
    );
    for key in ["started", "completed", "timeout", "failed"] {
        assert!(
            resources["http_requests"][key].is_u64(),
            "http_requests.{key}"
        );
    }
    for key in [
        "destinations",
        "queued_packets",
        "queued_bytes",
        "inflight_packets",
        "inflight_bytes",
        "paused_packets",
        "paused_bytes",
        "rejected_packets",
        "dropped_packets",
    ] {
        assert!(
            resources["stream_outbox_state"][key].is_u64(),
            "stream_outbox_state.{key}"
        );
    }
}
