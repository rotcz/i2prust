//! Log throttling for expected handshake outcomes.
//!
//! A public NTCP2 port hears the same peer-driven failures again and again:
//! `hybrid e1 read timeout`, `SessionConfirmed RouterInfo version 0.9.56 is
//! too old`, duplicate dials while a handshake is pending. Live87 measured
//! roughly 660 inbound connections per minute, about 300 of which produced
//! such a line, and one run with `ntcp2::wire=debug` wrote 1.26 GB in 18 h.
//!
//! Two limits apply, because the flood is a sweep rather than one noisy
//! neighbour (live87 saw 2280 distinct addresses among 2479 connections, where
//! a per-IP limit alone would barely help):
//!
//! - per IP, one line per class per IP per [`LOG_WINDOW`];
//! - per class, at most [`CLASS_BUDGET`] lines per class per [`CLASS_WINDOW`],
//!   so a sweep of unique addresses cannot flood the log either.
//!
//! Repeats remain available at DEBUG, so `RUST_LOG=...,ntcp2::handshake=debug`
//! shows every line, while the next emitted line carries `suppressed=` and the
//! number of lines dropped since the previous emission. Unexpected errors such
//! as signature failures, parse errors and I/O failures are not throttled, for
//! they are rare and carry diagnostic weight.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tracing::{debug, info, warn};

/// How long a (class, IP) pair remains quiet after one line has been emitted.
pub(crate) const LOG_WINDOW: Duration = Duration::from_secs(300);

/// The window over which the per-class emission budget is counted.
pub(crate) const CLASS_WINDOW: Duration = Duration::from_secs(60);

/// The number of lines allowed per class in each [`CLASS_WINDOW`], however many peers report the same trouble.
pub(crate) const CLASS_BUDGET: u32 = 10;

/// The upper bound on tracked (class, IP) pairs; the table is pruned on insert once it is exceeded.
const TABLE_MAX: usize = 8192;

/// The log level of an emitted line, following the published split: the
/// RouterInfo version gate is INFO, and everything else is WARN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Level {
    Info,
    Warn,
}

/// What the throttle decides to do with the current occurrence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Decision {
    /// Emit the line, reporting how many occurrences of this class were dropped
    /// since the previous emitted line.
    Emit { suppressed: u32 },
    /// Stay quiet, though the caller may still write the line at DEBUG.
    Suppress,
}

struct IpEntry {
    window_start: Instant,
}

struct ClassEntry {
    window_start: Instant,
    emitted: u32,
    suppressed: u32,
}

#[derive(Default)]
struct Table {
    per_ip: HashMap<(&'static str, IpAddr), IpEntry>,
    per_class: HashMap<&'static str, ClassEntry>,
}

/// A rate limiter for one set of log classes; the production instance is shared
/// process-wide, while tests build their own with shorter windows.
pub(crate) struct LogThrottle {
    ip_window: Duration,
    class_window: Duration,
    class_budget: u32,
    table: Mutex<Table>,
}

impl LogThrottle {
    pub(crate) fn new(ip_window: Duration, class_window: Duration, class_budget: u32) -> Self {
        Self {
            ip_window,
            class_window,
            class_budget,
            table: Mutex::new(Table::default()),
        }
    }

    /// Decides whether an occurrence of `class` from `ip` should be logged.
    pub(crate) fn decide(&self, class: &'static str, ip: IpAddr) -> Decision {
        self.decide_at(class, ip, Instant::now())
    }

    pub(crate) fn decide_at(&self, class: &'static str, ip: IpAddr, now: Instant) -> Decision {
        let mut guard = self.table.lock().unwrap_or_else(|e| e.into_inner());
        let Table { per_ip, per_class } = &mut *guard;
        if per_ip.len() >= TABLE_MAX {
            let window = self.ip_window;
            per_ip.retain(|_, e| now.duration_since(e.window_start) < window);
        }

        let class_entry = per_class.entry(class).or_insert(ClassEntry {
            window_start: now,
            emitted: 0,
            suppressed: 0,
        });
        if now.duration_since(class_entry.window_start) >= self.class_window {
            class_entry.window_start = now;
            class_entry.emitted = 0;
        }

        let ip_idle = per_ip
            .get(&(class, ip))
            .map(|e| now.duration_since(e.window_start) >= self.ip_window)
            .unwrap_or(true);
        let over_budget = class_entry.emitted >= self.class_budget;

        if ip_idle && !over_budget {
            per_ip.insert((class, ip), IpEntry { window_start: now });
            class_entry.emitted += 1;
            Decision::Emit {
                suppressed: std::mem::take(&mut class_entry.suppressed),
            }
        } else {
            class_entry.suppressed = class_entry.suppressed.saturating_add(1);
            // The per-IP quiet window is started, or restarted, so that this IP cannot
            // consume the next budget slots either.
            match per_ip.get_mut(&(class, ip)) {
                Some(entry) if now.duration_since(entry.window_start) >= self.ip_window => {
                    entry.window_start = now;
                }
                Some(_) => {}
                None => {
                    per_ip.insert((class, ip), IpEntry { window_start: now });
                }
            }
            Decision::Suppress
        }
    }
}

/// The process-wide throttle shared by the accept loop and the handshake.
static GLOBAL: std::sync::OnceLock<LogThrottle> = std::sync::OnceLock::new();

fn global() -> &'static LogThrottle {
    GLOBAL.get_or_init(|| LogThrottle::new(LOG_WINDOW, CLASS_WINDOW, CLASS_BUDGET))
}

/// Logs `msg` for `class` and `ip` at most once per IP per window and at most
/// `CLASS_BUDGET` times per class per minute, sending repeats to DEBUG.
///
/// The function is public so the router can throttle its own peer-driven lines,
/// such as the host mismatch check in `hooks::check_host_mismatch`, through the
/// same table and the same windows as the handshake.
pub fn warn_throttled(class: &'static str, ip: IpAddr, peer: &str, msg: &str) {
    log_throttled(Level::Warn, class, ip, peer, msg);
}

/// [`warn_throttled`] at INFO, the level the RouterInfo version gate has always preferred.
pub fn info_throttled(class: &'static str, ip: IpAddr, peer: &str, msg: &str) {
    log_throttled(Level::Info, class, ip, peer, msg);
}

fn log_throttled(level: Level, class: &'static str, ip: IpAddr, peer: &str, msg: &str) {
    match global().decide(class, ip) {
        Decision::Emit { suppressed } => match level {
            Level::Info => info!(target: "ntcp2::handshake", %peer, suppressed, "{msg}"),
            Level::Warn => warn!(target: "ntcp2::handshake", %peer, suppressed, "{msg}"),
        },
        Decision::Suppress => debug!(target: "ntcp2::handshake", %peer, "{msg}"),
    }
}

/// Maps an inbound-handshake error message to its expected-outcome class.
///
/// `None` means that the error is not an expected class; the caller keeps its
/// unthrottled WARN so that genuinely surprising failures remain visible.
pub(crate) fn classify_handshake_error(msg: &str) -> Option<&'static str> {
    // Order matters here, because the hybrid variants all begin with the same prefix.
    if msg.starts_with("hybrid e1 read timeout")
        || msg.starts_with("hybrid e1 idle timeout")
        || msg.starts_with("hybrid e1 closed after")
    {
        Some("e1-stall")
    } else if msg.starts_with("SessionRequest e1 AEAD failed") {
        Some("e1-aead")
    } else if msg.starts_with("SessionRequest options AEAD failed") {
        Some("options-aead")
    } else if msg.starts_with("handshake read timeout")
        || msg.starts_with("handshake timeout")
        || msg.starts_with("handshake options idle timeout")
        || msg.starts_with("handshake options timeout")
        || msg.starts_with("handshake options closed after")
        || msg.starts_with("handshake padding idle timeout")
        || msg.starts_with("handshake padding timeout")
        || msg.starts_with("handshake padding closed after")
        || msg.starts_with("SessionConfirmed idle timeout")
        || msg.starts_with("SessionConfirmed timeout")
        || msg.starts_with("SessionConfirmed closed after")
    {
        Some("handshake-timeout")
    } else if msg.starts_with("early eof") {
        Some("early-eof")
    } else if msg.starts_with("SessionConfirmed: published NTCP2 host mismatch") {
        // Raised after the RouterInfo was validated: the peer publishes a loopback or
        // LAN address (`127.0.0.1`, `::1`, `192.168.x`) but dials from its real one.
        // The wire convention bans it in the same manner, and that is expected on a
        // public network (live94 saw 45,399 in 73 h), so one line per IP per window
        // is remembrance enough.
        Some("sc-host")
    } else {
        None
    }
}

#[cfg(test)]
mod tests;
