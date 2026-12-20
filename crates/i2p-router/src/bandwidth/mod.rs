//! Bandwidth accounting and outbound pacing, built around a token-bucket
//! kernel of the kind the published protocol describes.
//!
//! The reference limiter is a fair FIFO queue for each direction: senders
//! request an allocation, which is granted as the configured rate in KBytes/s
//! refills the queue, and the router advertises its bandwidth class from
//! these same limits, with caps `K` through `X`. We implement the equivalent
//! two-tier bucket per direction, faithfully following the refill rule:
//!
//! - The **base rate** refills the normal queue, which is capped at one
//!   second of the **burst rate** (`burstKBps * 1024` bytes).
//! - Refill that overflows the queue is **saved** as burst credit, capped at
//!   `DEFAULT_BURST_SECONDS` (60) seconds of the burst rate; a request the
//!   queue cannot satisfy drains that saved credit, so bursts above the base
//!   rate become possible after idle periods.
//! - The **burst rate** defaults to the published inbound and outbound values
//!   of 300 and 60 KBps and is always clamped up to the base rate.
//!
//! - **Outbound**: senders await capacity before handing a message to a
//!   transport, and `RouterContext::send_i2np` is the single choke point
//!   through which all session traffic, and therefore all tunnel cells, flow.
//! - **Class order**: local traffic and traffic forwarded for someone else's tunnel
//!   share the bucket but not the arrival-order queue, for each class has its own
//!   turnstile, so a transit cell parked at the local reserve cannot delay a local
//!   send. Local is served first and transit takes what is left, in the manner of
//!   the participating-tunnel policy of the published convention. A `Local`/`Build`
//!   request inside the limiter parks every transit request until it has been
//!   served; transit itself is charged in [`TRANSIT_QUANTUM_BYTES`] slices that
//!   never touch the saved burst credit and release the turnstile between slices,
//!   so the cells of other tunnels pass between them.
//! - **Inbound**: traffic is accounted (`note_in`), and backpressure comes
//!   from the transport sockets; the alternative of blocking the reader on a
//!   limited stream is deliberately left aside, and the socket model is kept.
//!
//! A base rate of 0 means unlimited, following the convention we have
//! adopted, whereas the other convention remaps 0 to the default inbound and
//! outbound rates of 300/60 KBps, a documented divergence. A hot rate change
//! wakes the requests parked in the FIFO (`rate_changed`), so switching to
//! unlimited releases them at once instead of leaving them to pace at the
//! old rate.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Instant;

/// The published burst horizon, `DEFAULT_BURST_SECONDS` (60), which bounds how
/// much burst-rate traffic may be saved up while the link is idle and spent
/// later in a burst.
pub const DEFAULT_BURST_SECONDS: u64 = 60;

/// How long, in milliseconds, a build-class request may wait outside the FIFO for
/// its tokens before it joins the queue. Bounding the bypass keeps the promise that
/// a stream of build requests can never overtake the FIFO head for longer than
/// this.
pub const BUILD_BYPASS_SLICE_MS: u64 = 100;

/// How many bytes one transit pacing step may charge per hold of the transit
/// turnstile: enough for one `TunnelData` cell of roughly 1037 bytes. A multi-KB
/// relayed build or OBEP delivery is split into this many slices, and the turnstile
/// is released between them so that the cells of other tunnels pass while the large
/// message fills up.
pub const TRANSIT_QUANTUM_BYTES: u64 = 2048;

/// Which traffic class a bandwidth request belongs.
///
/// The class decides four things: which percentile histogram the wait lands, so
/// that a slow *transit* hop is not averaged into the local class; whether the
/// request may overtake those already queued; which arrival-order turnstile it
/// queues, transit having its own so that a parked transit cell never delays a
/// local send; and how much of the bucket it may drain, transit leaving the local
/// reserve untouched. Only [`SendClass::Build`] may skip the FIFO, and only this
/// router's **own** build requests receive that class, since a build it forwards or
/// answers for another router's tunnel is transit traffic, while the pools
/// rate-limit our own builds so that their volume cannot starve the data classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendClass {
    /// Client traffic and this router's own traffic, control messages included.
    Local,
    /// A cell forwarded for someone else's tunnel, or a build request or reply relayed on its behalf.
    Transit,
    /// One of this router's own tunnel build requests, the only class that skips the FIFO.
    Build,
}

impl SendClass {
    /// Answers `true` for the queue-skipping class.
    fn is_priority(self) -> bool {
        matches!(self, SendClass::Build)
    }
}

/// The number of one-second slots kept for the console's live bandwidth graph,
/// covering the last 60 seconds of per-second rates.
pub const SPEED_SECONDS: usize = 60;
/// The number of one-minute slots kept for the long bandwidth history, covering the last hour.
pub const SPEED_MINUTES: usize = 60;
/// The number of seconds folded into one minute slot of the long history.
const SPEED_SECONDS_PER_MINUTE: u32 = 60;
/// Samples arriving faster than this many milliseconds are folded into the
/// next slot, so a burst of calls cannot spin the speed rings.
const SPEED_MIN_SAMPLE_MS: u64 = 900;

/// One direction of the limiter, holding the bucket and the counters that belong to it.
pub struct Direction {
    /// Which side of the router this direction paces, selecting either the
    /// `limiter_wait_in` or the `limiter_wait_out` metric.
    kind: DirectionKind,
    /// The configured base rate in bytes per second, where 0 means unlimited.
    rate: AtomicU64,
    /// The configured burst rate in bytes per second, named after the published
    /// `...BurstKBytesPerSecond` setting; 0 means unlimited.
    burst_rate: AtomicU64,
    /// The token queue together with the saved burst credit.
    state: Mutex<Bucket>,
    /// The arrival-order turnstile for the local class (/): the reference limiter
    /// is a FIFO queue, so a request waits for those that arrived before it.
    /// Without this turnstile the 1 KB `TunnelData` charges kept overtaking the
    /// queued multi-KB requests and the large messages starved; a build request
    /// that has used up its bypass slice joins this queue as well.
    fair_local: tokio::sync::Mutex<()>,
    /// The arrival-order turnstile for transit traffic alone.
    ///
    /// Transit keeps a FIFO of its own, so that a transit cell parked at the local
    /// reserve cannot hold the turnstile a local request needs: **transit never
    /// blocks local**. Both classes draw on the same bucket, under the policy the
    /// reference applies to participating tunnels, wherein our own traffic goes
    /// first and transit takes whatever is left above the local reserve. A large
    /// forwarded message charges at most [`TRANSIT_QUANTUM_BYTES`] per hold of this
    /// turnstile and re-enters the FIFO tail between slices, so the cells queued
    /// behind it pass between its slices instead of waiting out the whole message.
    fair_transit: tokio::sync::Mutex<()>,
    /// The number of active `Local`/`Build` requests on the paid path: while it is
    /// non-zero, transit spends nothing, so that a steady stream of forwarded cells
    /// cannot refill the reserve faster than a large local request accumulates it.
    /// It is managed through [`PriorityWaiterGuard`], so the count is decremented
    /// even when a request is cancelled.
    priority_waiters: AtomicUsize,
    /// Wakes the transit requests parked by [`Self::priority_waiters`] once the
    /// last high-priority waiter has been served, releasing them into a bucket
    /// that is theirs again.
    priority_cleared: tokio::sync::Notify,
    /// Wakes the requests parked in [`Self::acquire`] whenever the configured rate
    /// changes, since a hot switch to unlimited must release the FIFO at once
    /// instead of waiting out the backoff slice.
    rate_changed: tokio::sync::Notify,
    /// Wakes the same requests when [`Self::refund`] returns tokens after a failed
    /// hand-off: the refunded bytes may be exactly the ones a waiter lacks, so it
    /// re-checks rather than sleeping out its backoff slice.
    tokens_freed: tokio::sync::Notify,
    /// The total number of bytes consumed or counted since creation, kept for diagnostics.
    total: AtomicU64,
    /// The number of requests made to this direction, kept for diagnostics.
    calls: AtomicU64,
    /// The largest single request seen, in bytes, which lets the periodic
    /// diagnostics tell a storm of small calls apart from a few huge charges.
    max_seen: AtomicU64,
    /// The per-second and per-minute speed rings, into which the router's sampler
    /// folds `total` once each second.
    speed: Mutex<SpeedWindow>,

}

struct Bucket {
    /// The ordinary queue, whose cap is one second at the burst rate.
    tokens: f64,
    /// The saved burst credit, capped at `DEFAULT_BURST_SECONDS` seconds of the burst rate.
    burst: f64,
    last: Instant,
}

/// A reserved slice of outbound capacity.
///
/// The reservation separates the three things that once collapsed into a single
/// number: the *reserve* taken from the shaper, the *debit* kept when the message
/// reaches a transport, and the *hand-off* the transport reports. A `QueueFull`, a
/// closed channel or a timed-out send releases the reserve, so that the re-queue
/// path can charge the same bytes again without debiting them twice, the double
/// debit described.
pub struct Reservation<'a> {
    dir: &'a Direction,
    bytes: u64,
    settled: bool,
}

impl<'a> Reservation<'a> {
    fn new(dir: &'a Direction, bytes: u64) -> Self {
        Self {
            dir,
            bytes,
            settled: false,
        }
    }


    /// Keeps the debit, since the bytes have been handed to a transport.
    pub fn commit(mut self) {
        self.settled = true;
    }

    /// Gives the debit back, because the hand-off failed.
    pub fn release(mut self) {
        self.settled = true;
        self.dir.refund(self.bytes);
    }
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        // A ticket neither committed nor released never reached a transport, whether
        // because a send was cancelled or an early return intervened, so it refunds
        // rather than losing the bytes from the totals.
        if !self.settled {
            self.dir.refund(self.bytes);
        }
    }
}

/// An RAII marker of one `Local`/`Build` request inside the paid path: while any of
/// them waits, transit must not spend tokens above the local reserve, or a stream
/// of forwarded cells would keep the bucket just above the reserve and starve the
/// local request. The counter is decremented on `Drop`, so a cancelled request
/// releases the transit class as reliably as a served one.
struct PriorityWaiterGuard<'a> {
    dir: &'a Direction,
}

impl<'a> PriorityWaiterGuard<'a> {
    fn new(dir: &'a Direction) -> Self {
        dir.priority_waiters.fetch_add(1, Ordering::AcqRel);
        Self { dir }
    }
}

impl Drop for PriorityWaiterGuard<'_> {
    fn drop(&mut self) {
        if self.dir.priority_waiters.fetch_sub(1, Ordering::AcqRel) == 1 {
            // The last high-priority waiter has left, so the transit requests parked by
            // the counter are released.
            self.dir.priority_cleared.notify_waiters();
        }
    }
}

/// One direction's recorded speed history, oldest sample first. Both series are in
/// bytes per second, the minute series holding the average over each completed
/// minute, so that a single chart can switch ranges without rescaling.
#[derive(Debug, Clone, Default)]
pub struct SpeedSeries {
    /// The most recent [`SPEED_SECONDS`] one-second samples, oldest first.
    pub per_second_bps: Vec<u64>,
    /// The most recent [`SPEED_MINUTES`] completed one-minute averages.
    pub per_minute_bps: Vec<u64>,
}

impl SpeedSeries {
    /// The most recent one-second sample, expressed in bytes per second.
    pub fn current_bps(&self) -> u64 {
        self.per_second_bps.last().copied().unwrap_or(0)
    }
}

/// A ring buffer of per-second byte counts together with a one-hour minute
/// history for one direction.
///
/// The cumulative `Direction::total` counter is the source, and [`Self::record`]
/// folds its delta into the rings; feeding cumulative totals rather than
/// hooking every `acquire` or `note` keeps the hot path lock-free, for the
/// router's sampler calls `record` once per second and only the console
/// reads the rings.
#[derive(Debug)]
struct SpeedWindow {
    /// The cumulative byte count at the previous sample.
    last_total: u64,
    /// The instant at which the previous slot was completed.
    last_at: Instant,
    /// Bytes seen since `last_at` that have not yet spanned a full sample.
    pending: u64,
    /// The per-second slots in ring order, `sec_pos` marking the oldest.
    per_second: [u64; SPEED_SECONDS],
    sec_pos: usize,
    /// The per-minute slots in ring order, `min_pos` marking the oldest.
    per_minute: [u64; SPEED_MINUTES],
    min_pos: usize,
    /// The bytes accumulated so far into the minute currently being filled.
    minute_acc: u64,
    /// The number of seconds already folded into `minute_acc`.
    minute_ticks: u32,
}

impl SpeedWindow {
    fn new(now: Instant) -> Self {
        Self::new_with_base(now, 0)
    }

    /// The same as [`Self::new`], but starting from a non-zero cumulative counter:
    /// wire totals are process-global, so a limiter created after earlier traffic
    /// must not draw that backlog as its first sample.
    fn new_with_base(now: Instant, base_total: u64) -> Self {
        Self {
            last_total: base_total,
            last_at: now,
            pending: 0,
            per_second: [0; SPEED_SECONDS],
            sec_pos: 0,
            per_minute: [0; SPEED_MINUTES],
            min_pos: 0,
            minute_acc: 0,
            minute_ticks: 0,
        }
    }

    /// Folds the cumulative counter into the rings.
    ///
    /// A sample that covers several seconds, whether from a starved sampler or
    /// from a test driving synthetic time, is spread evenly over the elapsed
    /// slots rather than drawn as a single spike; the totals stay exact.
    fn record(&mut self, total: u64, now: Instant) {
        let delta = total.saturating_sub(self.last_total);
        self.last_total = total;
        let elapsed_ms = now.saturating_duration_since(self.last_at).as_millis() as u64;
        if elapsed_ms < SPEED_MIN_SAMPLE_MS {
            self.pending += delta;
            return;
        }
        let delta = self.pending + delta;
        self.pending = 0;
        self.last_at = now;
        let secs = (((elapsed_ms + 500) / 1000) as usize).clamp(1, SPEED_SECONDS);
        let base = delta / secs as u64;
        let extra = (delta % secs as u64) as usize;
        for i in 0..secs {
            // The remainder is spread over the newest samples.
            let value = base + u64::from(i >= secs - extra);
            self.push_second(value);
        }
    }

    /// Appends one completed second to both rings.
    fn push_second(&mut self, bytes: u64) {
        self.per_second[self.sec_pos] = bytes;
        self.sec_pos = (self.sec_pos + 1) % SPEED_SECONDS;
        self.minute_acc += bytes;
        self.minute_ticks += 1;
        if self.minute_ticks >= SPEED_SECONDS_PER_MINUTE {
            self.per_minute[self.min_pos] = self.minute_acc;
            self.min_pos = (self.min_pos + 1) % SPEED_MINUTES;
            self.minute_acc = 0;
            self.minute_ticks = 0;
        }
    }

    /// Copies the rings out in chronological order, oldest first.
    fn series(&self) -> SpeedSeries {
        let per_second_bps = (0..SPEED_SECONDS)
            .map(|i| self.per_second[(self.sec_pos + i) % SPEED_SECONDS])
            .collect();
        let per_minute_bps = (0..SPEED_MINUTES)
            .map(|i| self.per_minute[(self.min_pos + i) % SPEED_MINUTES] / 60)
            .collect();
        SpeedSeries {
            per_second_bps,
            per_minute_bps,
        }
    }
}

fn record_into(window: &Mutex<SpeedWindow>, total: u64, now: Instant) {
    let mut w = match window.lock() {
        Ok(w) => w,
        Err(e) => e.into_inner(),
    };
    w.record(total, now);
}

fn window_series(window: &Mutex<SpeedWindow>) -> SpeedSeries {
    let w = match window.lock() {
        Ok(w) => w,
        Err(e) => e.into_inner(),
    };
    w.series()
}

/// Which way a [`Direction`] paces: the wait is booked to `limiter_wait_in` or
/// `limiter_wait_out` so that a stalled direction can be identified, while the
/// combined `limiter_wait` remains for compatibility.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DirectionKind {
    Inbound,
    Outbound,
}

impl Direction {
    /// Builds a direction whose burst rate defaults to the base rate.
    #[allow(dead_code)] // Kept; the per-item verdict is noted
    fn new(rate_kbps: u32) -> Self {
        Self::with_burst(rate_kbps, rate_kbps, DirectionKind::Outbound)
    }

    /// Builds a direction with explicit base and burst rates in KBytes/s,
    /// clamping the burst rate up to the base rate as the published update rule
    /// requires.
    fn with_burst(rate_kbps: u32, burst_kbps: u32, kind: DirectionKind) -> Self {
        let rate = rate_kbps as u64 * 1024;
        let burst_rate = if rate_kbps == 0 {
            0 // Unlimited short-circuits the bucket.
        } else {
            u64::from(burst_kbps).max(u64::from(rate_kbps)) * 1024
        };
        Self {
            kind,
            rate: AtomicU64::new(rate),
            burst_rate: AtomicU64::new(burst_rate),
            state: Mutex::new(Bucket {
                tokens: burst_rate as f64,
                burst: 0.0,
                last: Instant::now(),
            }),
            fair_local: tokio::sync::Mutex::new(()),
            fair_transit: tokio::sync::Mutex::new(()),
            rate_changed: tokio::sync::Notify::new(),
            tokens_freed: tokio::sync::Notify::new(),
            priority_waiters: AtomicUsize::new(0),
            priority_cleared: tokio::sync::Notify::new(),

            total: AtomicU64::new(0),
            calls: AtomicU64::new(0),
            max_seen: AtomicU64::new(0),
            speed: Mutex::new(SpeedWindow::new(Instant::now())),
        }
    }

    /// The configured rate in bytes per second, where 0 means unlimited.
    pub fn rate_bytes_per_sec(&self) -> u64 {
        self.rate.load(Ordering::Relaxed)
    }

    /// The configured rate in KBytes/s, where 0 means unlimited.
    pub fn rate_kbps(&self) -> u32 {
        (self.rate_bytes_per_sec() / 1024) as u32
    }

    /// The configured burst rate in KBytes/s, where 0 means unlimited.
    pub fn burst_rate_kbps(&self) -> u32 {
        (self.burst_rate.load(Ordering::Relaxed) / 1024) as u32
    }

    /// The saved burst credit in bytes, exposed for diagnostics.
    #[allow(dead_code)] // Retained deliberately, as the per-item verdict
    pub fn burst_credit_bytes(&self) -> u64 {
        let Ok(b) = self.state.lock() else {
            return 0;
        };
        b.burst as u64
    }

    /// Changes the base rate, hot-appliable from the settings page, while keeping
    /// the burst rate clamped to it.
    pub fn set_rate_kbps(&self, kbps: u32) {
        self.set_rates(kbps, self.burst_rate_kbps())
    }

    /// Changes the base and burst rates together, hot-appliably: an increase
    /// grants the new one-second burst queue at once so that it takes effect
    /// immediately, and the saved burst credit is preserved.
    pub fn set_rates(&self, kbps: u32, burst_kbps: u32) {
        let new_rate = kbps as u64 * 1024;
        let new_burst = if kbps == 0 {
            0
        } else {
            u64::from(burst_kbps).max(u64::from(kbps)) * 1024
        };
        let old_rate = self.rate.swap(new_rate, Ordering::Relaxed);
        let old_burst = self.burst_rate.swap(new_burst, Ordering::Relaxed);
        // The ordinary queue and the saved burst credit are recomputed *before*
        // anyone is woken, because a waiter woken by the notification must observe
        // the new budgets; otherwise it would decide its target from a stale
        // capacity and sleep again. Unlimited needs no bucket.
        if new_rate != 0 {
            let mut b = match self.state.lock() {
                Ok(b) => b,
                Err(e) => e.into_inner(),
            };
            let max = new_burst as f64;
            let peak = max * DEFAULT_BURST_SECONDS as f64;
            if (new_rate > old_rate || new_burst > old_burst) && b.tokens < max {
                b.tokens = max;
            }
            if new_burst >= old_burst {
                // A widened queue absorbs the saved credit, in the same way the reference
                // moves overflow back and forth across refills.
                b.tokens += b.burst;
                b.burst = 0.0;
            }
            if b.tokens > max {
                b.burst = (b.burst + (b.tokens - max)).min(peak);
                b.tokens = max;
            }
            if b.burst > peak {
                b.burst = peak;
            }
        }
        // Whatever is parked in `acquire` is released, since the new rate,
        // including a switch to unlimited, must take effect at once.
        self.rate_changed.notify_waiters();
    }

    /// The total bytes accounted since creation.
    pub fn total_bytes(&self) -> u64 {
        self.total.load(Ordering::Relaxed)
    }

    /// The number of requests made to this direction since creation, reported for
    /// diagnostics by the periodic bandwidth stats.
    pub fn calls(&self) -> u64 {
        self.calls.load(Ordering::Relaxed)
    }

    /// The largest single request seen since creation, in bytes, kept for
    /// diagnostics.
    pub fn max_seen_bytes(&self) -> u64 {
        self.max_seen.load(Ordering::Relaxed)
    }

    /// Folds the cumulative byte counter into the speed rings.
    fn sample_speed_at(&self, now: Instant) {
        let total = self.total.load(Ordering::Relaxed);
        let mut window = match self.speed.lock() {
            Ok(w) => w,
            Err(e) => e.into_inner(),
        };
        window.record(total, now);
    }

    /// The recorded speed history for this direction, oldest sample first.
    pub fn speed_history(&self) -> SpeedSeries {
        let window = match self.speed.lock() {
            Ok(w) => w,
            Err(e) => e.into_inner(),
        };
        window.series()
    }

    /// Records a request for diagnostics, updating the call count and the
    /// largest size seen (gated by [`i2p_metrics::DiagGroup::Bandwidth`]).
    fn note_call(&self, n: u64) {
        let Some(_guard) =
            i2p_metrics::diag::DiagWriteGuard::try_enter(i2p_metrics::DiagGroup::Bandwidth)
        else {
            return;
        };
        self.note_call_unchecked(n);
    }

    #[inline]
    fn note_call_unchecked(&self, n: u64) {
        self.calls.fetch_add(1, Ordering::Relaxed);
        // `fetch_max` is a read-modify-write even when the new value is smaller, so
        // loading first keeps the common case a plain read.
        if n > self.max_seen.load(Ordering::Relaxed) {
            self.max_seen.fetch_max(n, Ordering::Relaxed);
        }
    }

    #[inline]
    fn note_wait_us_unchecked(&self, us: u64, class: SendClass) {
        i2p_metrics::METRICS.limiter_wait.note_us(us);
        self.wait_stat().note_us(us);
        if self.kind == DirectionKind::Outbound {
            let hist = match class {
                SendClass::Transit => &i2p_metrics::METRICS.limiter_wait_out_transit,
                SendClass::Build => &i2p_metrics::METRICS.limiter_wait_out_build,
                SendClass::Local => &i2p_metrics::METRICS.limiter_wait_out_local,
            };
            hist.note_us(us);
        }
    }

    fn note_wait(&self, since: Option<(Instant, u64)>, class: SendClass) {
        if let Some((since, epoch)) = since {
            if let Some(_guard) =
                i2p_metrics::diag::DiagWriteGuard::try_enter(i2p_metrics::DiagGroup::Bandwidth)
            {
                if i2p_metrics::diag::active_epoch(i2p_metrics::DiagGroup::Bandwidth) == epoch {
                    self.note_wait_us_unchecked(since.elapsed().as_micros() as u64, class);
                }
            }
        }
    }

    fn wait_stat(&self) -> &'static i2p_metrics::DurationStat {
        match self.kind {
            DirectionKind::Inbound => &i2p_metrics::METRICS.limiter_wait_in,
            DirectionKind::Outbound => &i2p_metrics::METRICS.limiter_wait_out,
        }
    }

    /// The bytes currently available, reported as `u64::MAX` when the direction is unlimited.
    #[allow(dead_code)] // Kept by decision; holds the per-item verdict.
    pub fn available(&self) -> u64 {
        let rate = self.rate.load(Ordering::Relaxed);
        if rate == 0 {
            return u64::MAX;
        }
        let mut b = match self.state.lock() {
            Ok(b) => b,
            Err(e) => e.into_inner(),
        };
        self.refill(&mut b, rate) as u64
    }

    /// Refills the queue in place and returns the available tokens, queue plus
    /// saved burst credit combined; refill that overflows the queue turns into
    /// burst credit, capped at `DEFAULT_BURST_SECONDS` of the burst rate.
    fn refill(&self, b: &mut Bucket, rate: u64) -> f64 {
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(b.last).as_secs_f64();
        if elapsed > 0.0 {
            b.last = now;
            let burst_rate = self.burst_rate.load(Ordering::Relaxed);
            let max = if burst_rate == 0 {
                rate as f64
            } else {
                burst_rate as f64
            };
            let peak = max * DEFAULT_BURST_SECONDS as f64;
            b.tokens += elapsed * rate as f64;
            if b.tokens > max {
                b.burst = (b.burst + (b.tokens - max)).min(peak);
                b.tokens = max;
            }
        }
        b.tokens + b.burst
    }

    /// Takes `n` tokens from the queue first and then from the saved burst credit.
    fn take(b: &mut Bucket, n: f64) -> bool {
        if b.tokens + b.burst < n {
            return false;
        }
        if b.tokens >= n {
            b.tokens -= n;
        } else {
            let left = n - b.tokens;
            b.tokens = 0.0;
            b.burst = (b.burst - left).max(0.0);
        }
        true
    }

    /// Consumes without blocking, returning `true` when the bytes were accounted.
    #[allow(dead_code)] // Still kept.
    pub fn try_consume(&self, n: u64) -> bool {
        self.note_call(n);
        let rate = self.rate.load(Ordering::Relaxed);
        if rate == 0 {
            self.total.fetch_add(n, Ordering::Relaxed);
            return true;
        }
        let mut b = match self.state.lock() {
            Ok(b) => b,
            Err(e) => e.into_inner(),
        };
        let available = self.refill(&mut b, rate);
        if available >= n as f64 && Self::take(&mut b, n as f64) {
            self.total.fetch_add(n, Ordering::Relaxed);
            true
        } else {
            false
        }
    }

    /// Accounts bytes without pacing, as the inbound direction does.
    pub fn note(&self, n: u64) {
        self.note_call(n);
        self.total.fetch_add(n, Ordering::Relaxed);
    }

    /// Waits until `n` bytes of capacity are available and then consumes them.
    ///
    /// The request is capped at the ceiling the current configuration can
    /// satisfy, that is `DEFAULT_BURST_SECONDS` at the burst rate, so that an
    /// oversized message, such as a multi-KB tunnel build at a low rate, cannot
    /// starve the queue forever; only the capped amount is charged.
    pub async fn acquire(&self, n: u64) {
        let reserved = self.reserve(n, SendClass::Local).await;
        reserved.commit();
    }


    /// Reserves `n` bytes of capacity and hands back a ticket that is either
    /// *committed*, the bytes having reached a transport, or *released*, the
    /// hand-off having failed so that the debit goes back.
    pub async fn reserve(&self, n: u64, class: SendClass) -> Reservation<'_> {
        let rate = self.rate.load(Ordering::Relaxed);
        if rate == 0 {
            self.total.fetch_add(n, Ordering::Relaxed);
            // Single write guard keeps `calls` and all `limiter_wait*` counters
            // strictly paired across window close / freeze boundaries.
            if let Some(_guard) =
                i2p_metrics::diag::DiagWriteGuard::try_enter(i2p_metrics::DiagGroup::Bandwidth)
            {
                self.note_call_unchecked(n);
                self.note_wait_us_unchecked(0, class);
            }
            return Reservation::new(self, n);
        }
        // The total time this request spends queued behind the turnstile and paced
        // by the bucket (captured together with `calls` and the continuous active
        // epoch only when Bandwidth profiling is enabled).
        let queued_at =
            i2p_metrics::diag::DiagWriteGuard::try_enter(i2p_metrics::DiagGroup::Bandwidth).map(
                |_guard| {
                    self.note_call_unchecked(n);
                    (
                        std::time::Instant::now(),
                        i2p_metrics::diag::active_epoch(i2p_metrics::DiagGroup::Bandwidth),
                    )
                },
            );
        // Transit is paced quantum by quantum along its own path: each lap charges
        // at most [`TRANSIT_QUANTUM_BYTES`] from the ordinary queue above the local
        // reserve, and never from the saved burst credit.
        if class == SendClass::Transit {
            return self.pace_transit(n, queued_at).await;
        }
        // A local or build request entering the paid path parks every transit
        // request until it has been served: without the counter, a stream of
        // forwarded cells would refill the reserve faster than a large local
        // request accumulates its target, and the local class would starve for
        // ever.
        let _priority = PriorityWaiterGuard::new(self);
        // Arrival-order service, in the manner of the reference limiter: the
        // turnstile is held across the wait, so requests behind a large message
        // queue up behind it instead of slipping past.
        //
        // The build class is the one exception: it first tries to be served *now*
        // or within one short slice, outside the FIFO, so that a build reply with a
        // 10 s deadline does not sit behind a backlog of cells. A build that would
        // need more than a slice joins the local turnstile like every other
        // request, so a stream of builds can never overtake the head for longer
        // than that slice.
        if class.is_priority() {
            let deadline =
                Instant::now() + std::time::Duration::from_millis(BUILD_BYPASS_SLICE_MS);
            if let Some(reserved) = self.pace(n, class, queued_at, Some(deadline)).await {
                return reserved;
            }
        }
        // One turnstile per class. Transit parks on its own quantized path; sharing
        // a single FIFO with the local class once let a sleeping transit cell hold
        // the lock the reserve exists, so that every local send queued behind the
        // transit workers. With split turnstiles a local request reaches the bucket
        // while transit sleeps and spends the reserve at once, and a build that
        // lost its bypass slice queues with the local class.
        let _turn = self.fair_local.lock().await;
        self.pace(n, class, queued_at, None)
            .await
            .expect("an unbounded pace cannot expire")
    }

    /// Paces `charge` bytes while holding the local-class FIFO turnstile.
    ///
    /// Only `Local` and `Build` requests run here, transit using
    /// [`Self::pace_transit`]: our own traffic may draw on the ordinary
    /// one-second queue **and** the saved burst credit, down to zero.
    ///
    /// With `deadline` set, the request gives up, returning `None`, as soon as
    /// the next slice of waiting would pass it; that is the bounded priority
    /// bypass the build class uses.
    async fn pace(
        &self,
        charge: u64,
        class: SendClass,
        queued_at: Option<(Instant, u64)>,
        deadline: Option<Instant>,
    ) -> Option<Reservation<'_>> {
        let mut revised = false;
        loop {
            // The request subscribes to rate changes *before* inspecting the
            // bucket, so that a `set_rates` landing between the check and the sleep
            // wakes it instead of being lost; a refund has the same effect, since
            // its bytes can close the gap the request is waiting.
            let notified = self.rate_changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let freed = self.tokens_freed.notified();
            tokio::pin!(freed);
            freed.as_mut().enable();
            let (available, rate_now, needed) = {
                let mut b = match self.state.lock() {
                    Ok(b) => b,
                    Err(e) => e.into_inner(),
                };
                let rate_now = self.rate.load(Ordering::Relaxed);
                if rate_now == 0 {
                    (0.0, 0, 0)
                } else {
                    // A request can never exceed the saved-burst ceiling, or it
                    // could never be satisfied; the charge itself is the full size,
                    // since the old `n.min(rate)` silently under-charged every
                    // message above one second of traffic. The ceiling is re-read
                    // on every pass, so a decrease between two finite rates revises
                    // the target instead of parking it for ever at the head of the
                    // FIFO. The uncapped size stays in `charge`, so a switch to
                    // unlimited mid-wait can still account the whole request.
                    let burst_now = self.burst_rate.load(Ordering::Relaxed).max(rate_now);
                    let ceiling = (burst_now * DEFAULT_BURST_SECONDS).max(1);
                    let target = charge.min(ceiling);
                    if target < charge && !revised {
                        revised = true;
                        if let Some(_guard) = i2p_metrics::diag::DiagWriteGuard::try_enter(
                            i2p_metrics::DiagGroup::Bandwidth,
                        ) {
                            i2p_metrics::METRICS.limiter_reserve_revised.inc();
                        }
                    }
                    let available = self.refill(&mut b, rate_now);
                    // Local and build requests drain the bucket freely, taking the queue first
                    // and the saved credit second, all the way down to zero.
                    if available >= target as f64 && Self::take(&mut b, target as f64) {
                        self.total.fetch_add(target, Ordering::Relaxed);
                        self.note_wait(queued_at, class);
                        return Some(Reservation::new(self, target));
                    }
                    (available, rate_now, target)
                }
            };
            if rate_now == 0 {
                // The direction was hot-switched to unlimited while this request
                // was queued: the bucket is unused, so the whole request is
                // accounted and the turnstile released instead of pacing at the old
                // `.max(1)` byte per second, which never finished and held the
                // FIFO.
                self.total.fetch_add(charge, Ordering::Relaxed);
                self.note_wait(queued_at, class);
                return Some(Reservation::new(self, charge));
            }
            let wait_secs = (needed as f64 - available) / rate_now as f64;
            if let Some(deadline) = deadline {
                let delay = std::time::Duration::from_secs_f64(wait_secs.max(0.0));
                if Instant::now() + delay > deadline {
                    return None;
                }
            }
            let sleep_ms = ((wait_secs * 1000.0).ceil() as u64).clamp(1, 100);
            tokio::select! {
                _ = pace_sleep(std::time::Duration::from_millis(sleep_ms)) => {}
                _ = notified => {}
                _ = freed => {}
            }
        }
    }

    /// Paces one transit request quantum by quantum.
    ///
    /// A forwarded message can be much larger than a cell, a relayed ~4.3 KiB
    /// tunnel build or a 20-62 KiB OBEP delivery being two such cases, while the
    /// ordinary queue holds only one second of the burst rate: demanding the
    /// whole charge at once either starved the message behind smaller cells or
    /// held the single transit turnstile for the entire fill. Every lap now
    /// charges at most [`TRANSIT_QUANTUM_BYTES`], enough for one cell, and only
    /// from the ordinary `b.tokens` queue **above** the local reserve, never
    /// from the saved burst credit; the turnstile is released between laps, so
    /// the cells queued behind a large message pass between its slices while the
    /// message itself progresses one quantum per FIFO round and can never
    /// deadlock, even when `charge` exceeds `burst_now`.
    ///
    /// While any `Local`/`Build` request is waiting (`priority_waiters > 0`) a
    /// transit request does not spend at all: the reserve is a floor our own sends
    /// may drain and transit may not.
    ///
    /// The bytes collected so far live in a zero-byte [`Reservation`], so a
    /// request cancelled mid-fill, for example by an outer timeout, refunds every
    /// quantum it already charged instead of leaking the tokens.
    async fn pace_transit(&self, charge: u64, queued_at: Option<(Instant, u64)>) -> Reservation<'_> {
        let mut reserved = Reservation::new(self, 0);
        loop {
            let rate_now = self.rate.load(Ordering::Relaxed);
            if rate_now == 0 {
                // The direction was hot-switched to unlimited, or configured so mid-wait:
                // the bucket is unused, so the remaining bytes are accounted at once and the
                // turnstile released.
                self.total
                    .fetch_add(charge.saturating_sub(reserved.bytes), Ordering::Relaxed);
                reserved.bytes = charge;
                self.note_wait(queued_at, SendClass::Transit);
                return reserved;
            }
            let _turn = self.fair_transit.lock().await;
            // This lap's quantum is charged from the ordinary one-second queue
            // only, leaving `b.burst` untouched. `burst_now`, `floor` and `step`
            // are re-derived on every pass under the bucket lock, because a hot
            // decrease via `set_rates` clamps `b.tokens <= new_burst`, and keeping
            // a pre-decrease `step + floor` would park the waiter forever whenever
            // `new_burst < old_step + old_floor`.
            loop {
                // Every wake-up is subscribed *before* the bucket and the priority counter
                // are inspected, so that a notification landing between the check and the
                // sleep cannot be lost.
                let changed = self.rate_changed.notified();
                tokio::pin!(changed);
                changed.as_mut().enable();
                let freed = self.tokens_freed.notified();
                tokio::pin!(freed);
                freed.as_mut().enable();
                let cleared = self.priority_cleared.notified();
                tokio::pin!(cleared);
                cleared.as_mut().enable();

                if self.priority_waiters.load(Ordering::Acquire) > 0 {
                    // A local or build request is waiting for the bucket, so
                    // transit must not spend. The local class runs on its own
                    // turnstile and reads this same bucket, draining the reserve
                    // while this request sleeps; the guard wakes this request when
                    // the last waiter leaves.
                    tokio::select! {
                        _ = cleared => {}
                        _ = changed => {}
                        _ = freed => {}
                    }
                    continue;
                }
                // The bucket guard must not be held across the sleep below (no
                // `std::sync::Mutex` across an await): the lap's outcome is decided inside
                // this block and acted upon once the guard has been dropped.
                let outcome = {
                    let mut b = match self.state.lock() {
                        Ok(b) => b,
                        Err(e) => e.into_inner(),
                    };
                    let rate_now = self.rate.load(Ordering::Relaxed);
                    if rate_now == 0 {
                        // The direction was hot-switched to unlimited while this request was queued,
                        // so the remaining bytes are accounted at once.
                        self.total
                            .fetch_add(charge.saturating_sub(reserved.bytes), Ordering::Relaxed);
                        reserved.bytes = charge;
                        self.note_wait(queued_at, SendClass::Transit);
                        return reserved;
                    }
                    let burst_now = self.burst_rate.load(Ordering::Relaxed).max(rate_now);
                    let floor = burst_now / 4;
                    let max_step =
                        TRANSIT_QUANTUM_BYTES.min(burst_now.saturating_sub(floor).max(1));
                    let step = charge.saturating_sub(reserved.bytes).min(max_step);
                    self.refill(&mut b, rate_now);
                    if b.tokens >= (step + floor) as f64 {
                        b.tokens -= step as f64;
                        Ok(step)
                    } else {
                        Err(((step + floor) as f64 - b.tokens) / rate_now as f64)
                    }
                };
                match outcome {
                    Ok(step) => {
                        self.total.fetch_add(step, Ordering::Relaxed);
                        reserved.bytes += step;
                        break;
                    }
                    Err(wait_secs) => {
                        let sleep_ms = ((wait_secs * 1000.0).ceil() as u64).clamp(1, 100);
                        tokio::select! {
                            _ = pace_sleep(std::time::Duration::from_millis(sleep_ms)) => {}
                            _ = changed => {}
                            _ = freed => {}
                            _ = cleared => {}
                        }
                    }
                }
            }
            drop(_turn);
            if reserved.bytes >= charge {
                self.note_wait(queued_at, SendClass::Transit);
                return reserved;
            }
            // The turnstile is released between laps and the request re-enters the
            // FIFO tail, so that the cells queued behind this message are served
            // between its quanta instead of waiting out the whole charge.
            tokio::task::yield_now().await;
        }
    }

    /// Gives `n` reserved bytes back: nothing was handed to a transport, so the
    /// shaper must not keep the debit. The bytes return to the ordinary queue and
    /// overflow into the saved burst credit exactly like a refill, so a refund
    /// never creates more capacity than the configured ceiling.
    fn refund(&self, n: u64) {
        if n == 0 {
            return;
        }
        self.total.fetch_sub(n, Ordering::Relaxed);
        if let Some(_guard) =
            i2p_metrics::diag::DiagWriteGuard::try_enter(i2p_metrics::DiagGroup::Bandwidth)
        {
            i2p_metrics::METRICS.limiter_refunds.inc();
            i2p_metrics::METRICS.limiter_refunded_bytes.add(n);
        }
        let rate = self.rate.load(Ordering::Relaxed);
        if rate == 0 {
            return;
        }
        let mut b = match self.state.lock() {
            Ok(b) => b,
            Err(e) => e.into_inner(),
        };
        let burst_rate = self.burst_rate.load(Ordering::Relaxed);
        let max = if burst_rate == 0 {
            rate as f64
        } else {
            burst_rate as f64
        };
        let peak = max * DEFAULT_BURST_SECONDS as f64;
        b.tokens += n as f64;
        if b.tokens > max {
            b.burst = (b.burst + (b.tokens - max)).min(peak);
            b.tokens = max;
        }
        drop(b);
        // The returned tokens may be exactly the ones a parked request is waiting,
        // so it is woken rather than left to sleep out its backoff slice. Because
        // `notify_waiters` runs on the caller's stack, the bucket guard is released
        // first.
        self.tokens_freed.notify_waiters();
    }
}

/// Sleeps for a short pacing interval inside `BandwidthLimiter`.
///
/// On Windows, `tokio::time::sleep` is backed by the default ~15.6 ms system
/// timer tick unless a high-resolution timer is used, which adds ~15-29 ms of
/// p95/p99 tail jitter to per-cell pacing without changing average
/// throughput. We use a single lazily-started background thread backed by a
/// per-timer `CREATE_WAITABLE_TIMER_HIGH_RESOLUTION` waitable timer (Windows
/// 10 1803 and later), so that pacing achieves ~1 ms precision with no
/// global `timeBeginPeriod` power-management impact and no wakeups when idle,
/// falling back automatically to `tokio::time::sleep` if the OS does not
/// support the flag.
async fn pace_sleep(dur: std::time::Duration) {
    #[cfg(windows)]
    {
        if !win_hires_timer::sleep_hires(dur).await {
            tokio::time::sleep(dur).await;
        }
    }
    #[cfg(not(windows))]
    {
        tokio::time::sleep(dur).await;
    }
}

#[cfg(windows)]
mod win_hires_timer {
    use std::cmp::Ordering;
    use std::collections::BinaryHeap;
    use std::ffi::c_void;
    #[cfg(test)]
    use std::sync::atomic::AtomicBool;
    use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
    use std::sync::{Arc, Mutex, OnceLock};
    use std::time::{Duration, Instant};
    use tokio::sync::oneshot;

    type Handle = *mut c_void;
    const CREATE_WAITABLE_TIMER_HIGH_RESOLUTION: u32 = 0x0000_0002;
    const TIMER_ALL_ACCESS: u32 = 0x001F_0003;
    const INFINITE: u32 = 0xFFFF_FFFF;

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateWaitableTimerExW(
            lp_timer_attributes: *const c_void,
            lp_timer_name: *const u16,
            dw_flags: u32,
            dw_desired_access: u32,
        ) -> Handle;
        fn SetWaitableTimer(
            h_timer: Handle,
            lp_due_time: *const i64,
            l_period: i32,
            pfn_completion_routine: *const c_void,
            lp_arg_to_completion_routine: *const c_void,
            f_resume: i32,
        ) -> i32;
        fn CreateEventW(
            lp_event_attributes: *const c_void,
            b_manual_reset: i32,
            b_initial_state: i32,
            lp_name: *const u16,
        ) -> Handle;
        fn SetEvent(h_event: Handle) -> i32;
        fn WaitForMultipleObjects(
            n_count: u32,
            lp_handles: *const Handle,
            b_wait_all: i32,
            dw_milliseconds: u32,
        ) -> u32;
        fn CloseHandle(h_object: Handle) -> i32;
    }

    struct TimerEntry {
        deadline: Instant,
        seq: u64,
        tx: oneshot::Sender<()>,
    }

    impl PartialEq for TimerEntry {
        fn eq(&self, other: &Self) -> bool {
            self.deadline == other.deadline && self.seq == other.seq
        }
    }
    impl Eq for TimerEntry {}
    impl PartialOrd for TimerEntry {
        fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
            Some(self.cmp(other))
        }
    }
    impl Ord for TimerEntry {
        fn cmp(&self, other: &Self) -> Ordering {
            // A min-heap ordered by `(deadline, seq)`.
            other
                .deadline
                .cmp(&self.deadline)
                .then_with(|| other.seq.cmp(&self.seq))
        }
    }

    /// A wrapper so that a Win32 `HANDLE` can be moved to the timer thread cleanly.
    #[derive(Clone, Copy)]
    struct SendHandle(usize);

    impl SendHandle {
        fn as_raw(self) -> Handle {
            self.0 as Handle
        }
    }

    struct TimerWheel {
        heap: Arc<Mutex<BinaryHeap<TimerEntry>>>,
        wake_event: SendHandle,
        next_seq: AtomicU64,
    }

    /// A test and benchmark hook that allows A/B comparison of standard
    /// `tokio::time::sleep` against `CREATE_WAITABLE_TIMER_HIGH_RESOLUTION` on the
    /// same machine.
    #[cfg(test)]
    static FORCE_STANDARD_SLEEP: AtomicBool = AtomicBool::new(false);
    #[cfg(test)]
    pub(super) static HIRES_WAKEUPS: AtomicU64 = AtomicU64::new(0);

    #[cfg(test)]
    pub(super) fn set_force_standard_sleep(standard: bool) {
        FORCE_STANDARD_SLEEP.store(standard, AtomicOrdering::Relaxed);
    }

    fn wheel() -> Option<&'static TimerWheel> {
        static WHEEL: OnceLock<Option<TimerWheel>> = OnceLock::new();
        WHEEL
            .get_or_init(|| {
                // SAFETY: A Win32 handle is created with null names and attributes.
                let timer = unsafe {
                    CreateWaitableTimerExW(
                        std::ptr::null(),
                        std::ptr::null(),
                        CREATE_WAITABLE_TIMER_HIGH_RESOLUTION,
                        TIMER_ALL_ACCESS,
                    )
                };
                if timer.is_null() {
                    return None;
                }
                let wake_event = unsafe { CreateEventW(std::ptr::null(), 0, 0, std::ptr::null()) };
                if wake_event.is_null() {
                    unsafe {
                        CloseHandle(timer);
                    }
                    return None;
                }
                let heap = Arc::new(Mutex::new(BinaryHeap::<TimerEntry>::new()));
                let heap_bg = Arc::clone(&heap);
                let timer_h = SendHandle(timer as usize);
                let wake_h = SendHandle(wake_event as usize);
                let spawned = std::thread::Builder::new()
                    .name("i2p-win-hires-timer".to_string())
                    .spawn(move || {
                        let handles = [wake_h.as_raw(), timer_h.as_raw()];
                        loop {
                            let next_deadline = {
                                let mut h = heap_bg.lock().unwrap_or_else(|e| e.into_inner());
                                let now = Instant::now();
                                while let Some(top) = h.peek() {
                                    if top.tx.is_closed() {
                                        h.pop();
                                        continue;
                                    }
                                    if top.deadline <= now {
                                        if let Some(entry) = h.pop() {
                                            let _ = entry.tx.send(());
                                        }
                                    } else {
                                        break;
                                    }
                                }
                                h.peek().map(|e| e.deadline)
                            };
                            match next_deadline {
                                Some(deadline) => {
                                    let rem = deadline.saturating_duration_since(Instant::now());
                                    if rem.is_zero() {
                                        continue;
                                    }
                                    // A negative value, counted in 100-ns units, requests a relative due time.
                                    let due_100ns = -((rem.as_nanos() / 100).max(1) as i64);
                                    unsafe {
                                        SetWaitableTimer(
                                            timer_h.as_raw(),
                                            &due_100ns,
                                            0,
                                            std::ptr::null(),
                                            std::ptr::null(),
                                            0,
                                        );
                                        WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE);
                                    }
                                    #[cfg(test)]
                                    HIRES_WAKEUPS.fetch_add(1, AtomicOrdering::Relaxed);
                                }
                                None => {
                                    // When idle, the thread parks solely on `wake_event`, with 0 timer wakeups.
                                    unsafe {
                                        WaitForMultipleObjects(1, handles.as_ptr(), 0, INFINITE);
                                    }
                                }
                            }
                        }
                    });
                if spawned.is_err() {
                    unsafe {
                        CloseHandle(timer);
                        CloseHandle(wake_event);
                    }
                    return None;
                }
                Some(TimerWheel {
                    heap,
                    wake_event: wake_h,
                    next_seq: AtomicU64::new(0),
                })
            })
            .as_ref()
    }

    /// Sleeps for `dur` on the Windows high-resolution waitable timer, returning
    /// `false` if that timer is unavailable or disabled so that the caller falls
    /// back to `tokio::time::sleep`.
    pub(super) async fn sleep_hires(dur: Duration) -> bool {
        #[cfg(test)]
        if FORCE_STANDARD_SLEEP.load(AtomicOrdering::Relaxed) {
            return false;
        }
        let Some(w) = wheel() else {
            return false;
        };
        let (tx, rx) = oneshot::channel();
        let deadline = Instant::now() + dur;
        let seq = w.next_seq.fetch_add(1, AtomicOrdering::Relaxed);
        let need_wake = {
            let mut h = w.heap.lock().unwrap_or_else(|e| e.into_inner());
            let earlier = h.peek().is_none_or(|top| deadline < top.deadline);
            h.push(TimerEntry { deadline, seq, tx });
            earlier
        };
        if need_wake {
            unsafe {
                SetEvent(w.wake_event.as_raw());
            }
        }
        let _ = rx.await;
        true
    }
}

/// Both directions of the router's bandwidth limiter, inbound and outbound.
pub struct BandwidthLimiter {
    inbound: Direction,
    outbound: Direction,
    /// Wire counters captured at creation, so that [`Self::wire_totals`] reports
    /// this limiter's traffic alone, the counters themselves being process-global
    /// and possibly holding traffic from earlier instances or tests.
    wire_base: i2p_metrics::WireSnapshot,
    /// The per-second and per-minute rings of physical socket bytes for both
    /// directions, sampled once per second off the hot path.
    wire_in: Mutex<SpeedWindow>,
    wire_out: Mutex<SpeedWindow>,
}

impl Default for BandwidthLimiter {
    fn default() -> Self {
        Self::new(0, 0)
    }
}

/// The published default for the inbound burst rate, expressed in KBytes/s.
pub const DEFAULT_INBOUND_BURST_KBPS: u32 = 300;
/// The published default for the outbound burst rate, likewise in KBytes/s.
pub const DEFAULT_OUTBOUND_BURST_KBPS: u32 = 60;

impl BandwidthLimiter {
    /// Takes `in_kbps` and `out_kbps` base rates in KBytes/s, where 0 means
    /// unlimited (the convention we have adopted, as the module docs explain).
    /// Burst rates default to the published 300/60 KBps values and are clamped
    /// to the base.
    pub fn new(in_kbps: u32, out_kbps: u32) -> Self {
        Self::with_burst(
            in_kbps,
            DEFAULT_INBOUND_BURST_KBPS,
            out_kbps,
            DEFAULT_OUTBOUND_BURST_KBPS,
        )
    }

    /// The full constructor, taking base and burst rates in KBytes/s in the style
    /// of `i2np.bandwidth.inboundBurstKBytesPerSecond`.
    pub fn with_burst(
        in_kbps: u32,
        in_burst_kbps: u32,
        out_kbps: u32,
        out_burst_kbps: u32,
    ) -> Self {
        let now = Instant::now();
        let wire_base = i2p_metrics::METRICS.wire_snapshot();
        Self {
            inbound: Direction::with_burst(in_kbps, in_burst_kbps, DirectionKind::Inbound),
            outbound: Direction::with_burst(out_kbps, out_burst_kbps, DirectionKind::Outbound),
            wire_base,
            wire_in: Mutex::new(SpeedWindow::new_with_base(now, wire_base.total_in_bytes())),
            wire_out: Mutex::new(SpeedWindow::new_with_base(now, wire_base.total_out_bytes())),
        }
    }

    pub fn inbound(&self) -> &Direction {
        &self.inbound
    }

    pub fn outbound(&self) -> &Direction {
        &self.outbound
    }

    /// Applies new limits, hot-appliably, keeping the burst rates clamped to the
    /// new base rates in the manner of the published update rules for burst rate
    /// and peak.
    #[allow(dead_code)] // Kept.
    pub fn set_limits(&self, in_kbps: u32, out_kbps: u32) {
        self.inbound.set_rate_kbps(in_kbps);
        self.outbound.set_rate_kbps(out_kbps);
    }

    /// Applies both the base and the burst rates in one hot-appliable step.
    pub fn set_limits_with_burst(
        &self,
        in_kbps: u32,
        in_burst_kbps: u32,
        out_kbps: u32,
        out_burst_kbps: u32,
    ) {
        self.inbound.set_rates(in_kbps, in_burst_kbps);
        self.outbound.set_rates(out_kbps, out_burst_kbps);
    }

    /// The current limits, returned as a pair of KBytes/s values.
    pub fn limits_kbps(&self) -> (u32, u32) {
        (self.inbound.rate_kbps(), self.outbound.rate_kbps())
    }

    /// Records one speed sample for both directions.
    ///
    /// The router calls this once per second, and the rings it feeds are read by
    /// `GET /api/bandwidth`, so that the console never computes rates itself.
    pub fn sample_speeds(&self) {
        self.sample_speeds_at(Instant::now());
    }

    /// The same as [`Self::sample_speeds`], with an explicit clock: tests drive
    /// synthetic time so that a whole minute of history is recorded instantly.
    pub(crate) fn sample_speeds_at(&self, now: Instant) {
        let wire = i2p_metrics::METRICS.wire_snapshot();
        self.sample_speeds_with_wire_at(now, wire.total_in_bytes(), wire.total_out_bytes());
    }

    /// The same as [`Self::sample_speeds_at`], with explicit wire totals so that
    /// unit tests stay independent of the process-global counters.
    pub(crate) fn sample_speeds_with_wire_at(
        &self,
        now: Instant,
        wire_in_total: u64,
        wire_out_total: u64,
    ) {
        self.inbound.sample_speed_at(now);
        self.outbound.sample_speed_at(now);
        record_into(&self.wire_in, wire_in_total, now);
        record_into(&self.wire_out, wire_out_total, now);
    }

    /// The recorded speed history for both directions, as `(inbound, outbound)`.
    pub fn speed_history(&self) -> (SpeedSeries, SpeedSeries) {
        (self.inbound.speed_history(), self.outbound.speed_history())
    }

    /// The recorded physical socket history for both directions, returned as
    /// `(wire_in, wire_out)`.
    pub fn wire_speed_history(&self) -> (SpeedSeries, SpeedSeries) {
        (
            window_series(&self.wire_in),
            window_series(&self.wire_out),
        )
    }

    /// Wire bytes and packets carried since this limiter was created, measured
    /// against the counters' values at construction.
    pub fn wire_totals(&self) -> i2p_metrics::WireSnapshot {
        let snap = i2p_metrics::METRICS.wire_snapshot();
        i2p_metrics::WireSnapshot {
            ssu2_in_bytes: snap.ssu2_in_bytes.saturating_sub(self.wire_base.ssu2_in_bytes),
            ssu2_out_bytes: snap.ssu2_out_bytes.saturating_sub(self.wire_base.ssu2_out_bytes),
            ssu2_in_packets: snap.ssu2_in_packets.saturating_sub(self.wire_base.ssu2_in_packets),
            ssu2_out_packets: snap.ssu2_out_packets.saturating_sub(self.wire_base.ssu2_out_packets),
            ntcp2_in_bytes: snap.ntcp2_in_bytes.saturating_sub(self.wire_base.ntcp2_in_bytes),
            ntcp2_out_bytes: snap.ntcp2_out_bytes.saturating_sub(self.wire_base.ntcp2_out_bytes),
            ntcp2_in_frames: snap.ntcp2_in_frames.saturating_sub(self.wire_base.ntcp2_in_frames),
            ntcp2_out_frames: snap
                .ntcp2_out_frames
                .saturating_sub(self.wire_base.ntcp2_out_frames),
        }
    }

    /// Paces an outbound message of the given size.
    pub async fn acquire_out(&self, n: usize) {
        self.outbound.acquire(n as u64).await;
    }


    /// Reserves outbound capacity and returns a ticket that the caller commits on a
    /// successful hand-off or releases when the transport refused it.
    pub async fn reserve_out(&self, n: usize, class: SendClass) -> Reservation<'_> {
        self.outbound.reserve(n as u64, class).await
    }

    /// Accounts an inbound message. The inbound direction only accounts and never
    /// blocks: another convention blocks the reader on a limited stream, whereas
    /// here backpressure comes from the transport sockets, and the limit still
    /// drives the advertised bandwidth class and the statistics.
    pub fn note_in(&self, n: usize) {
        self.inbound.note(n as u64);
    }
}

#[cfg(test)]
mod tests;
