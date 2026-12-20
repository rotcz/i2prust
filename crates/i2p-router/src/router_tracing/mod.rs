//! This module initializes tracing for the I2P router.
//!
//! The filter is **reloadable at runtime**. The router's own log volume is the
//! dominant I/O cost of a live run -- a 15 h DEBUG session writes about 4 GB, 78
//! percent of it from `i2p_router::hooks` alone -- so the operator has to be able
//! to raise and lower it from the web console without restarting the router and
//! losing every session.
//!
//! The console drives [`apply_log_filter`] through the `log_filter` config
//! field, while `RUST_LOG` stays the startup default and the fallback when
//! the field is empty.
//!
//! A [`RingBufferLayer`] in the same subscriber also keeps the newest records in
//! memory, so that the console's Logs tab and the diagnostic bundle can show them
//! without reading a multi-gigabyte redirected log file. It observes only the
//! events the filter has already let through, and the stdout layer's formatting and
//! the disk output remain untouched. When the web console is disabled, being the
//! ring's only reader in the router, the ring is switched off before each event is
//! formatted.

use std::collections::VecDeque;
use std::io::IsTerminal;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::filter::{EnvFilter, LevelFilter};
use tracing_subscriber::layer::{Context, Layer, SubscriberExt};
use tracing_subscriber::reload;
use tracing_subscriber::util::SubscriberInitExt;

type Handle = reload::Handle<EnvFilter, tracing_subscriber::Registry>;

/// The filter spec that was in force at startup (`RUST_LOG`, possibly
/// empty), kept so that clearing the console field restores exactly the
/// startup behaviour instead of silently hard-coding `info`.
static STARTUP_SPEC: OnceLock<String> = OnceLock::new();

/// Set by [`init_tracing`]; absent when the subscriber could not be
/// installed, as in a second `main` in the same process or in a test binary.
static RELOAD: OnceLock<Handle> = OnceLock::new();

/// Maps a bare level name to a filter level, where `None` means that the
/// name is not a preset and the caller should parse the string as a
/// directive list instead.
fn preset(spec: &str) -> Option<LevelFilter> {
    match spec.trim().to_ascii_lowercase().as_str() {
        "off" => Some(LevelFilter::OFF),
        "error" => Some(LevelFilter::ERROR),
        "warn" => Some(LevelFilter::WARN),
        "info" => Some(LevelFilter::INFO),
        "debug" => Some(LevelFilter::DEBUG),
        "trace" => Some(LevelFilter::TRACE),
        _ => None,
    }
}

/// Builds a filter from a spec.
///
/// A preset becomes the *default directive* rather than a parsed directive,
/// for `off` is the operator's volume switch and must mean exactly "nothing
/// at all"; it therefore must not depend on how a bare level interacts with
/// the rest of the directive grammar.
pub(crate) fn build(spec: &str) -> Result<EnvFilter, String> {
    let t = spec.trim();
    if let Some(level) = preset(t) {
        return Ok(EnvFilter::builder()
            .with_default_directive(level.into())
            .parse_lossy(""));
    }
    if t.is_empty() {
        return Ok(EnvFilter::builder()
            .with_default_directive(LevelFilter::INFO.into())
            .parse_lossy(""));
    }
    EnvFilter::try_new(t).map_err(|e| format!("invalid log filter `{t}`: {e}"))
}

/// The spec to which a `None` or empty config value resolves.
fn startup_spec() -> &'static str {
    STARTUP_SPEC.get().map(String::as_str).unwrap_or("")
}

/// Initializes the tracing subscriber with the `RUST_LOG` environment
/// variable (defaulting to `info`) and keeps a handle for
/// [`apply_log_filter`].
///
/// ANSI styling is enabled only when stdout is a terminal, so redirected
/// logs such as `*> debug_run.log` then contain no escape sequences; those
/// used to break field extraction and `Select-String`, since an ESC could
/// sit between a field name and its `=`. `I2P_LOG_ANSI=1` or `0` forces the
/// choice.
pub fn init_tracing() {
    // `RUST_LOG` supplies the spec (defaulting to `info`). No
    // `with_max_level` may be layered on top of the env filter: together
    // they lowered the effective cap to TRACE, so debug builds streamed
    // NTCP2 full-hex frames even with `RUST_LOG=info,...` (about 3 GB per
    // 10 h in the live14 run).
    let raw = std::env::var("RUST_LOG").unwrap_or_default();
    let _ = STARTUP_SPEC.set(raw.clone());
    let filter = match build(&raw) {
        Ok(f) => f,
        Err(e) => {
            // A malformed `RUST_LOG` must not cost the router its logs altogether.
            eprintln!("router: {e}; falling back to `info`");
            EnvFilter::builder()
                .with_default_directive(LevelFilter::INFO.into())
                .parse_lossy("")
        }
    };
    let ansi = match std::env::var("I2P_LOG_ANSI").ok().as_deref() {
        Some("1") | Some("true") => true,
        Some("0") | Some("false") => false,
        _ => std::io::stdout().is_terminal(),
    };
    let (filter_layer, handle) = reload::Layer::new(filter);
    let subscriber = tracing_subscriber::registry()
        .with(filter_layer)
        // The same filter and the same events feed two sinks: a bounded
        // non-blocking stdout writer, so that slow stdout or disk I/O never stalls
        // Tokio workers, and the in-memory ring that the console reads.
        .with(ring_buffer_layer())
        .with(
            tracing_subscriber::fmt::layer()
                .with_ansi(ansi)
                .with_writer(non_blocking_stdout_writer()),
        );
    if subscriber.try_init().is_ok() {
        let _ = RELOAD.set(handle);
    }
}

/// The bounded queue depth of the background stdout log writer.
const LOG_WRITER_QUEUE_CAP: usize = 4096;

/// The maximum number of bytes retained per buffered log line before it
/// is truncated.
const LOG_WRITER_MAX_LINE_BYTES: usize = 16 * 1024;

/// A bounded non-blocking `MakeWriter` backed by a `sync_channel` and a single
/// dedicated OS thread.
///
/// Under the backpressure of stdout or disk, `try_send` drops excess lines
/// instead of blocking Tokio worker threads, and the background writer
/// periodically emits a drop-count marker once space returns.
#[derive(Clone)]
struct BoundedNonBlockingMakeWriter {
    tx: std::sync::mpsc::SyncSender<Vec<u8>>,
    dropped: Arc<AtomicU64>,
}

struct BoundedLineWriter {
    tx: std::sync::mpsc::SyncSender<Vec<u8>>,
    dropped: Arc<AtomicU64>,
    buf: Vec<u8>,
}

impl std::io::Write for BoundedLineWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let remaining = LOG_WRITER_MAX_LINE_BYTES.saturating_sub(self.buf.len());
        if remaining > 0 {
            let take = data.len().min(remaining);
            self.buf.extend_from_slice(&data[..take]);
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Drop for BoundedLineWriter {
    fn drop(&mut self) {
        if self.buf.is_empty() {
            return;
        }
        let line = std::mem::take(&mut self.buf);
        if self.tx.try_send(line).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for BoundedNonBlockingMakeWriter {
    type Writer = BoundedLineWriter;

    fn make_writer(&'a self) -> Self::Writer {
        BoundedLineWriter {
            tx: self.tx.clone(),
            dropped: Arc::clone(&self.dropped),
            buf: Vec::with_capacity(256),
        }
    }
}

impl BoundedNonBlockingMakeWriter {
    fn spawn_for_writer<W: std::io::Write + Send + 'static>(writer: W, cap: usize) -> Self {
        let (tx, rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(cap.max(1));
        let dropped = Arc::new(AtomicU64::new(0));
        let dropped_bg = Arc::clone(&dropped);
        let _ = std::thread::Builder::new()
            .name("i2p-log-writer".into())
            .spawn(move || {
                use std::io::Write;
                let mut out = std::io::BufWriter::with_capacity(32 * 1024, writer);
                while let Ok(first) = rx.recv() {
                    let _ = out.write_all(&first);
                    // Any ready burst is drained in one batch before the buffer is flushed.
                    let mut batch = 1usize;
                    while batch < 128 {
                        match rx.try_recv() {
                            Ok(line) => {
                                let _ = out.write_all(&line);
                                batch += 1;
                            }
                            Err(_) => break,
                        }
                    }
                    let lost = dropped_bg.swap(0, Ordering::Relaxed);
                    if lost > 0 {
                        let _ = writeln!(
                            out,
                            "[router-log] dropped {lost} lines (log writer backpressure)"
                        );
                    }
                    let _ = out.flush();
                }
                let _ = out.flush();
            });
        Self { tx, dropped }
    }
}

fn non_blocking_stdout_writer() -> BoundedNonBlockingMakeWriter {
    static WRITER: OnceLock<BoundedNonBlockingMakeWriter> = OnceLock::new();
    WRITER
        .get_or_init(|| {
            BoundedNonBlockingMakeWriter::spawn_for_writer(std::io::stdout(), LOG_WRITER_QUEUE_CAP)
        })
        .clone()
}

/// Checks a spec without installing it, so that the console can reject a
/// bad filter *before* the configuration is persisted.
pub fn validate_filter(spec: Option<&str>) -> Result<(), String> {
    let raw = match spec.map(str::trim) {
        None | Some("") => startup_spec(),
        Some(s) => s,
    };
    build(raw).map(|_| ())
}

/// Installs a new filter; `None` or `""` restores the startup spec drawn
/// from `RUST_LOG`.
pub fn apply_log_filter(spec: Option<&str>) -> Result<(), String> {
    let raw = match spec.map(str::trim) {
        None | Some("") => startup_spec(),
        Some(s) => s,
    };
    let filter = build(raw)?;
    match RELOAD.get() {
        Some(handle) => handle
            .reload(filter)
            .map_err(|e| format!("log filter reload failed: {e}")),
        // When no subscriber is installed, as in tests or early exits, the
        // value is still persisted, so validating it is enough.
        None => Ok(()),
    }
}

// The in-memory log ring buffer keeps the recent past close at hand for the console
// to read.

/// How many records the console is able to look back through.
pub const MAX_LOG_RECORDS: usize = 1000;

/// The longest message kept per record. A `trace!` of a hex-encoded frame
/// is legitimately multi-kilobyte, yet the viewer needs only its head, and
/// one such record must not crowd a whole screen of ordinary ones out of the
/// ring.
const MAX_LOG_MESSAGE_BYTES: usize = 4096;

/// How many records the diagnostic bundle carries with it.
pub const DIAGNOSTIC_LOG_LINES: usize = 200;

/// The severity of a retained record.
///
/// Variants are ordered from least to most severe, so that the console's
/// `level` filter ("WARN and above") becomes one comparison instead of a set
/// of variants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LogLevel {
    /// Fine-grained tracing, useful when following a single exchange.
    Trace,
    /// Diagnostic detail that lies just beneath normal operation.
    Debug,
    /// Normal operation, recorded without alarm.
    Info,
    /// Something degraded, yet survivable.
    Warn,
    /// Something has failed.
    Error,
}

impl LogLevel {
    /// The upper-case name as `tracing` prints it and the console filters on.
    pub fn as_str(self) -> &'static str {
        match self {
            LogLevel::Trace => "TRACE",
            LogLevel::Debug => "DEBUG",
            LogLevel::Info => "INFO",
            LogLevel::Warn => "WARN",
            LogLevel::Error => "ERROR",
        }
    }

    /// Parses a console filter value without regard to case, accepting
    /// `warning` as well because that is what many operators type.
    pub fn parse(spec: &str) -> Option<Self> {
        match spec.trim().to_ascii_uppercase().as_str() {
            "TRACE" => Some(LogLevel::Trace),
            "DEBUG" => Some(LogLevel::Debug),
            "INFO" => Some(LogLevel::Info),
            "WARN" | "WARNING" => Some(LogLevel::Warn),
            "ERROR" => Some(LogLevel::Error),
            _ => None,
        }
    }

    fn from_tracing(level: &Level) -> Self {
        // The associated constants of `Level` cannot be used as match patterns.
        if *level == Level::ERROR {
            LogLevel::Error
        } else if *level == Level::WARN {
            LogLevel::Warn
        } else if *level == Level::INFO {
            LogLevel::Info
        } else if *level == Level::DEBUG {
            LogLevel::Debug
        } else {
            LogLevel::Trace
        }
    }
}

/// One retained log record, as the console and the diagnostic bundle see it.
#[derive(Debug, Clone)]
pub struct LogRecord {
    /// A monotonic id assigned on capture, so that a client can tell new
    /// records from re-served ones without trusting the wall clock.
    pub seq: u64,
    /// The capture time in Unix milliseconds.
    pub timestamp_ms: u64,
    /// The severity of the event.
    pub level: LogLevel,
    /// The `tracing` target, which is the module path that emitted the event.
    pub target: String,
    /// The rendered message, with structured fields appended as `key=value`.
    pub message: String,
}

/// The result of [`recent_logs`]: the requested window of records, oldest
/// first.
#[derive(Debug, Clone, Default)]
pub struct LogSnapshot {
    /// The matching records in emission order.
    pub records: Vec<LogRecord>,
    /// The number of records captured by this process since it started;
    /// `records` is a window over the newest of them, not the whole history.
    pub total_recorded: u64,
    /// The ring capacity, for the console's "showing N of M retained" line.
    pub capacity: usize,
}

#[derive(Default)]
struct LogRing {
    records: VecDeque<LogRecord>,
    total: u64,
}

impl LogRing {
    fn push(&mut self, record: LogRecord) {
        if self.records.len() >= MAX_LOG_RECORDS {
            self.records.pop_front();
        }
        self.total += 1;
        self.records.push_back(record);
    }

    /// The newest `limit` records at or above `min_level`, returned oldest
    /// first.
    fn snapshot(&self, min_level: Option<LogLevel>, limit: usize) -> Vec<LogRecord> {
        let mut out: Vec<LogRecord> = self
            .records
            .iter()
            .rev()
            .filter(|r| match min_level {
                Some(min) => r.level >= min,
                None => true,
            })
            .take(limit)
            .cloned()
            .collect();
        out.reverse();
        out
    }
}

static LOG_RING: OnceLock<Mutex<LogRing>> = OnceLock::new();
static LOG_SEQ: AtomicU64 = AtomicU64::new(1);

fn ring() -> &'static Mutex<LogRing> {
    LOG_RING.get_or_init(|| Mutex::new(LogRing::default()))
}

/// The newest captured records, returned oldest first.
///
/// `min_level` keeps only records at that severity and above, while `limit`
/// is clamped to the capacity of the ring.
pub fn recent_logs(min_level: Option<LogLevel>, limit: usize) -> LogSnapshot {
    // Should an event formatter panic, the poison is recovered rather than
    // costing the router its log viewer.
    let ring = ring().lock().unwrap_or_else(|e| e.into_inner());
    LogSnapshot {
        records: ring.snapshot(min_level, limit.min(MAX_LOG_RECORDS)),
        total_recorded: ring.total,
        capacity: MAX_LOG_RECORDS,
    }
}

fn push_record(level: LogLevel, target: &str, message: String) {
    let record = LogRecord {
        seq: LOG_SEQ.fetch_add(1, Ordering::Relaxed),
        timestamp_ms: i2p_metrics::now_ms(),
        level,
        target: target.to_string(),
        message: truncate_message(message),
    };
    ring()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(record);
}

fn truncate_message(mut message: String) -> String {
    if message.len() > MAX_LOG_MESSAGE_BYTES {
        let mut end = MAX_LOG_MESSAGE_BYTES;
        while !message.is_char_boundary(end) {
            end -= 1;
        }
        message.truncate(end);
        message.push('…');
    }
    message
}

/// The shared switch for [`RingBufferLayer`].
///
/// The in-memory ring exists for the web console's Logs tab and the
/// diagnostic bundle; when the console is disabled there is no reader, so
/// the router turns the switch off after loading the configuration and the
/// layer skips formatting and retaining every event while stdout stays
/// untouched. The handle is shared so that the change reaches the layer
/// already installed in the subscriber by [`init_tracing`].
static RING_BUFFER_ACTIVE: OnceLock<Arc<AtomicBool>> = OnceLock::new();

fn ring_buffer_switch() -> Arc<AtomicBool> {
    Arc::clone(RING_BUFFER_ACTIVE.get_or_init(|| Arc::new(AtomicBool::new(true))))
}

/// Enables or disables retention in the in-memory log ring.
///
/// The router calls this with `web_console_enabled` once the configuration
/// is loaded, and any other reader of [`recent_logs`] must keep the switch
/// enabled.
pub fn set_ring_buffer_enabled(enabled: bool) {
    ring_buffer_switch().store(enabled, Ordering::Relaxed);
}

/// A `tracing` layer that mirrors each event into the in-memory ring.
///
/// It is installed by [`init_tracing`] *after* the reloadable filter, so it
/// retains exactly what the operator's log level lets through; setting the
/// filter to `off` also stops the ring, which is what "logger off" has to
/// mean.
#[derive(Debug, Clone)]
pub struct RingBufferLayer {
    active: Arc<AtomicBool>,
}

impl Default for RingBufferLayer {
    fn default() -> Self {
        Self {
            active: ring_buffer_switch(),
        }
    }
}

/// The layer that [`init_tracing`] installs; tests can build their own
/// subscriber around it.
pub fn ring_buffer_layer() -> RingBufferLayer {
    RingBufferLayer::default()
}

impl<S: Subscriber> Layer<S> for RingBufferLayer {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        // The console is the ring's only reader in production, so with it disabled
        // there is nothing to format or retain.
        if !self.active.load(Ordering::Relaxed) {
            return;
        }
        let metadata = event.metadata();
        let level = LogLevel::from_tracing(metadata.level());
        let mut fields = FieldCollector::default();
        event.record(&mut fields);
        let message = fields.finish();
        if message.is_empty() {
            return;
        }
        push_record(level, metadata.target(), message);
    }
}

/// Renders an event's fields: `message` becomes the text, and everything
/// else appears as the same `key=value` suffixes that the stdout layer
/// prints.
#[derive(Default)]
struct FieldCollector {
    message: Option<String>,
    fields: Vec<(String, String)>,
}

impl FieldCollector {
    fn finish(self) -> String {
        let mut out = self.message.unwrap_or_default();
        for (name, value) in self.fields {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(&name);
            out.push('=');
            out.push_str(&value);
        }
        out
    }

    fn record(&mut self, field: &Field, value: String) {
        if field.name() == "message" {
            self.message = Some(value);
        } else {
            self.fields.push((field.name().to_string(), value));
        }
    }
}

impl Visit for FieldCollector {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.record(field, value.to_string());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.record(field, format!("{value:?}"));
    }
}

#[cfg(test)]
mod tests;
