use super::*;
use i2p_client::activity::{
    register_http_request_activity, RequestActivity, RequestStage,
};
use i2p_metrics::LatencyHist;

#[test]
fn metrics_view_publishes_shaper_classes_forward_hold_and_refunds() {
    let m = &i2p_metrics::METRICS;
    m.limiter_wait_out_build.note_us(1_999);
    m.limiter_wait_out_local.note_ms(5);
    m.limiter_wait_out_transit.note_ms(60_001);
    m.forward_hold.note_us(500);
    m.limiter_refunds.inc();
    m.limiter_refunded_bytes.add(64);

    let fields = globals();
    for key in [
        "limiter_wait_out_build",
        "limiter_wait_out_local",
        "limiter_wait_out_transit",
        "forward_hold",
    ] {
        let value = fields.get(key).unwrap_or_else(|| panic!("missing {key}"));
        assert!(value["count"].as_u64().unwrap_or(0) >= 1, "{key}: {value}");
        assert!(value["p95_ms"].is_u64(), "{key}: {value}");
        assert!(value["max_us"].is_u64(), "{key}: {value}");
        assert!(value["overflow"].is_u64(), "{key}: {value}");
        assert!(value["open_upper"].is_boolean(), "{key}: {value}");
    }
    assert!(fields["limiter_refunds"].as_u64().unwrap_or(0) >= 1);
    assert!(
        fields["limiter_refunded_bytes"]
            .as_u64()
            .unwrap_or(0)
            >= 64
    );
    assert!(fields["ttfb"]["total"]["count"].is_u64());
    assert!(fields["latency"]["ttfb_total"]["p99_ms"].is_u64());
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
            fields["http_requests"][key].is_u64(),
            "http_requests.{key}: {}",
            fields["http_requests"]
        );
    }
}

#[test]
fn metrics_view_histogram_tail_reports_real_max_and_overflow() {
    let h = LatencyHist::new();
    h.note_ms(60_001);
    let h2 = LatencyHist::new();
    h2.note_ms(700_000);
    let one = tail(h.snapshot());
    let two = tail(h2.snapshot());
    assert_eq!(one["overflow"], 1);
    assert_eq!(one["open_upper"], true);
    assert_eq!(one["max_ms"], 60_001);
    assert_eq!(one["max_us"], 60_001_000u64);
    assert_eq!(two["overflow"], 1);
    assert_eq!(two["open_upper"], true);
    assert_eq!(two["max_ms"], 700_000);
    assert_eq!(two["p99_open_upper"], true);
}

#[tokio::test]
async fn metrics_view_publishes_live_http_request_stages() {
    let _diag = i2p_metrics::diag::test_support::DiagScopeGuard::enable_group(
        i2p_metrics::DiagGroup::ClientProxy,
    );
    let activity = RequestActivity::default();
    register_http_request_activity(activity.clone());
    let guard = activity.guard(RequestStage::Gate);
    activity.note_gate_rejected();
    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    let fields = globals();
    let requests = &fields["http_requests"];
    assert_eq!(requests["gate_waiters"], 1, "{requests}");
    assert!(
        requests["gate_oldest_ms"].as_u64().unwrap_or(0) > 0,
        "{requests}"
    );
    assert_eq!(requests["gate_rejected"], 1, "{requests}");
    drop(guard);
    let cleared = globals();
    assert_eq!(cleared["http_requests"]["gate_waiters"], 0);
    assert_eq!(cleared["http_requests"]["gate_oldest_ms"], 0);
    register_http_request_activity(RequestActivity::default());
}

#[tokio::test]
async fn metrics_view_process_memory_source_and_peak_are_published() {
    let fields = collect_fields(None, None, None, Ssu2ResourceStats::default(), None).await;
    assert!(fields["rss_is_peak"].is_boolean());
    assert!(fields["rss_source"].is_string());
    assert!(fields["rss_source_unit"].is_string());
}
