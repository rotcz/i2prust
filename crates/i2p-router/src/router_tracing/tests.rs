use super::*;

#[test]
fn presets_are_recognised_case_insensitively() {
    assert_eq!(preset("off"), Some(LevelFilter::OFF));
    assert_eq!(preset("WARN"), Some(LevelFilter::WARN));
    assert_eq!(preset(" Debug "), Some(LevelFilter::DEBUG));
    assert_eq!(preset("info,i2p_router=off"), None);
}

#[test]
fn off_disables_everything_and_info_enables_info() {
    let off = build("off").expect("off parses");
    assert_eq!(off.max_level_hint(), Some(LevelFilter::OFF));
    let info = build("info").expect("info parses");
    assert_eq!(info.max_level_hint(), Some(LevelFilter::INFO));
    let debug = build("debug").expect("debug parses");
    assert_eq!(debug.max_level_hint(), Some(LevelFilter::DEBUG));
}

#[test]
fn directive_lists_are_accepted_and_garbage_is_rejected() {
    assert!(build("info,i2p_router::hooks=off").is_ok());
    // An empty field is what the console sends when the operator has never
    // touched it, and it must fall back to `info` rather than to logging
    // nothing at all.
    assert_eq!(
        build("").expect("empty parses").max_level_hint(),
        Some(LevelFilter::INFO)
    );
    assert!(build("=oops=").is_err());
}

#[test]
fn validate_rejects_only_bad_directive_lists() {
    assert!(validate_filter(Some("debug")).is_ok());
    assert!(validate_filter(Some("off")).is_ok());
    assert!(validate_filter(Some("  ")).is_ok());
    assert!(validate_filter(None).is_ok());
    assert!(validate_filter(Some("info,")).is_ok());
    assert!(validate_filter(Some("=oops=")).is_err());
}

#[test]
fn apply_is_a_no_op_without_an_installed_subscriber() {
    // Unit tests never call `init_tracing`, so `RELOAD` remains empty; the
    // call must still validate its argument and succeed rather than panic.
    assert!(apply_log_filter(Some("off")).is_ok());
    assert!(apply_log_filter(None).is_ok());
    assert!(apply_log_filter(Some("=oops=")).is_err());
}

#[test]
fn level_names_round_trip_and_order_by_severity() {
    assert_eq!(LogLevel::parse("warn"), Some(LogLevel::Warn));
    assert_eq!(LogLevel::parse(" WARNING "), Some(LogLevel::Warn));
    assert_eq!(LogLevel::parse("ERROR"), Some(LogLevel::Error));
    assert_eq!(LogLevel::parse("verbose"), None);
    assert_eq!(LogLevel::Warn.as_str(), "WARN");
    assert!(LogLevel::Error > LogLevel::Warn);
    assert!(LogLevel::Trace < LogLevel::Debug);
}

/// A `tracing::warn!` reaches the ring buffer intact, carrying its level, target,
/// message and structured fields.
#[test]
fn a_warn_event_reaches_the_ring_buffer_with_its_fields() {
    let subscriber = tracing_subscriber::registry().with(ring_buffer_layer());
    tracing::subscriber::with_default(subscriber, || {
        tracing::warn!(peer = 42, "ring-marker-warn-with-fields");
    });
    let snapshot = recent_logs(Some(LogLevel::Warn), 100);
    assert_eq!(snapshot.capacity, MAX_LOG_RECORDS);
    assert!(snapshot.total_recorded >= 1);
    let record = snapshot
        .records
        .iter()
        .find(|r| r.message.contains("ring-marker-warn-with-fields"))
        .expect("the warn event must be retained");
    assert_eq!(record.level, LogLevel::Warn);
    assert!(
        record.target.contains("router_tracing"),
        "target must be the emitting module: {}",
        record.target
    );
    assert!(
        record.message.ends_with("peer=42"),
        "structured fields follow the message: {}",
        record.message
    );
    assert!(record.timestamp_ms > 0);
}

/// The level filter keeps the severe records and lets the quiet ones pass
/// out of memory.
#[test]
fn a_level_filter_hides_less_severe_records() {
    let subscriber = tracing_subscriber::registry().with(ring_buffer_layer());
    tracing::subscriber::with_default(subscriber, || {
        tracing::info!("ring-marker-quiet-info");
        tracing::error!("ring-marker-loud-error");
    });
    let errors = recent_logs(Some(LogLevel::Error), 100);
    assert!(errors
        .records
        .iter()
        .any(|r| r.message.contains("ring-marker-loud-error")));
    assert!(
        !errors
            .records
            .iter()
            .any(|r| r.message.contains("ring-marker-quiet-info")),
        "an ERROR filter must not return INFO records"
    );
    let all = recent_logs(None, MAX_LOG_RECORDS);
    assert!(all
        .records
        .iter()
        .any(|r| r.message.contains("ring-marker-quiet-info")));
}

/// When the ring is switched off the layer must return before formatting or
/// retaining a record, and switching it back on restores the earlier behaviour; a
/// local switch keeps this test independent of the process-global ring that the
/// other tests share.
#[test]
fn ring_buffer_layer_skips_records_when_disabled_and_resumes_when_enabled() {
    let active = Arc::new(AtomicBool::new(false));
    let layer = RingBufferLayer {
        active: Arc::clone(&active),
    };

    let subscriber = tracing_subscriber::registry().with(layer.clone());
    tracing::subscriber::with_default(subscriber, || {
        tracing::warn!(peer = 5, "ring-disabled-marker");
    });
    let snapshot = recent_logs(None, MAX_LOG_RECORDS);
    assert!(
        !snapshot
            .records
            .iter()
            .any(|r| r.message.contains("ring-disabled-marker")),
        "a disabled RingBufferLayer must not retain records"
    );

    active.store(true, Ordering::Relaxed);
    let subscriber = tracing_subscriber::registry().with(layer);
    tracing::subscriber::with_default(subscriber, || {
        tracing::warn!(peer = 11, "ring-enabled-marker");
    });
    let snapshot = recent_logs(None, MAX_LOG_RECORDS);
    let record = snapshot
        .records
        .iter()
        .find(|r| r.message.contains("ring-enabled-marker"))
        .expect("an enabled RingBufferLayer must retain the event");
    assert_eq!(record.level, LogLevel::Warn);
    assert!(
        record.message.ends_with("peer=11"),
        "fields are rendered as before: {}",
        record.message
    );
}

/// `BoundedNonBlockingMakeWriter` never blocks its callers under the slow
/// backpressure of stdout or disk, drops excess lines cleanly, and emits a
/// drop-count marker once the sink drains.
#[test]
fn stage9_non_blocking_log_writer_drops_under_backpressure_without_blocking() {
    use std::io::Write;
    use tracing_subscriber::fmt::MakeWriter;

    struct GateWriter {
        gate: Arc<std::sync::atomic::AtomicBool>,
        out: Arc<Mutex<Vec<u8>>>,
    }
    impl Write for GateWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            while !self.gate.load(Ordering::Acquire) {
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
            self.out.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let gate = Arc::new(AtomicBool::new(false));
    let out = Arc::new(Mutex::new(Vec::<u8>::new()));
    let make = BoundedNonBlockingMakeWriter::spawn_for_writer(
        GateWriter {
            gate: Arc::clone(&gate),
            out: Arc::clone(&out),
        },
        2,
    );

    let started = std::time::Instant::now();
    for i in 0..40 {
        let mut w = make.make_writer();
        let _ = writeln!(w, "line-{i}");
    }
    assert!(
        started.elapsed() < std::time::Duration::from_millis(200),
        "non-blocking writer must not stall caller on blocked sink (took {:?})",
        started.elapsed()
    );
    assert!(
        make.dropped.load(Ordering::Relaxed) > 0,
        "excess lines beyond bounded capacity must be counted as dropped"
    );

    // The sink gate is opened, and the test waits for the background writer
    // to flush its buffered lines together with the drop marker.
    gate.store(true, Ordering::Release);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while std::time::Instant::now() < deadline {
        let text = String::from_utf8_lossy(&out.lock().unwrap()).into_owned();
        if text.contains("dropped") && text.contains("line-0") {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let text = String::from_utf8_lossy(&out.lock().unwrap()).into_owned();
    panic!("expected delivered line and drop marker in sink, got: {text:?}");
}

/// The ring keeps the newest records, exercised on a local ring so that it
/// cannot evict the records the parallel web-console tests are looking for.
#[test]
fn the_ring_keeps_only_the_newest_records() {
    let mut ring = LogRing::default();
    for i in 0..(MAX_LOG_RECORDS + 5) {
        ring.push(LogRecord {
            seq: i as u64,
            timestamp_ms: 0,
            level: if i % 2 == 0 {
                LogLevel::Info
            } else {
                LogLevel::Warn
            },
            target: "test::ring".to_string(),
            message: format!("record-{i}"),
        });
    }
    assert_eq!(ring.records.len(), MAX_LOG_RECORDS);
    assert_eq!(ring.total, (MAX_LOG_RECORDS + 5) as u64);
    assert_eq!(
        ring.records.front().map(|r| r.seq),
        Some(5),
        "the oldest five must have been evicted"
    );

    let newest = ring.snapshot(None, 3);
    assert_eq!(
        newest.iter().map(|r| r.seq).collect::<Vec<_>>(),
        vec![
            (MAX_LOG_RECORDS + 2) as u64,
            (MAX_LOG_RECORDS + 3) as u64,
            (MAX_LOG_RECORDS + 4) as u64
        ],
        "the newest three, returned oldest first"
    );

    let warns = ring.snapshot(Some(LogLevel::Warn), MAX_LOG_RECORDS);
    assert_eq!(warns.len(), MAX_LOG_RECORDS / 2);
    assert!(warns.iter().all(|r| r.level == LogLevel::Warn));
}

#[test]
fn overlong_messages_are_truncated_on_a_char_boundary() {
    let long = format!("{}é", "x".repeat(MAX_LOG_MESSAGE_BYTES));
    let truncated = truncate_message(long);
    assert!(truncated.len() <= MAX_LOG_MESSAGE_BYTES + '…'.len_utf8());
    assert!(truncated.ends_with('…'));
    assert!(truncated.is_char_boundary(truncated.len()));
}

/// The point of the whole change is that a reload takes effect on a live
/// subscriber in both directions. The test is built on a scoped subscriber
/// with an in-memory sink, so it touches no global state and creates no
/// ordering dependency between tests.
#[test]
fn reloading_to_off_suppresses_events_and_back_again_restores_them() {
    use std::io::Write;
    use std::sync::{Arc, Mutex};
    use tracing_subscriber::fmt::MakeWriter;

    #[derive(Clone)]
    struct Sink(Arc<Mutex<Vec<u8>>>);
    impl Write for Sink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("sink").extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> MakeWriter<'a> for Sink {
        type Writer = Sink;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    let sink = Sink(Arc::new(Mutex::new(Vec::new())));
    let (filter_layer, handle) = reload::Layer::new(build("off").expect("off parses"));
    let subscriber = tracing_subscriber::registry().with(filter_layer).with(
        tracing_subscriber::fmt::layer()
            .with_ansi(false)
            .with_writer(sink.clone()),
    );
    tracing::subscriber::with_default(subscriber, || {
        tracing::info!("before-the-reload");
        handle
            .reload(build("info").expect("info parses"))
            .expect("reload to info");
        tracing::info!("after-the-reload");
        handle
            .reload(build("off").expect("off parses"))
            .expect("reload to off");
        tracing::info!("after-the-second-reload");
    });

    let text = String::from_utf8(sink.0.lock().expect("sink").clone()).expect("utf8");
    assert!(
        !text.contains("before-the-reload"),
        "`off` must suppress every event, got: {text}"
    );
    assert!(
        text.contains("after-the-reload"),
        "reloading to `info` must emit again, got: {text}"
    );
    assert!(
        !text.contains("after-the-second-reload"),
        "reloading back to `off` must silence again, got: {text}"
    );
}
