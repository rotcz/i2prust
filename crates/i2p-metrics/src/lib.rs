//! Identifier-free runtime aggregates for the router's observability surfaces.
//!
//! The counters live in this dependency-free crate because the layers that see
//! the events are spread over several crates: the Streaming state machine keeps
//! the queues, `i2p-crypto` performs the ECIES ratchet decrypt, the HTTP proxy
//! measures its own time-to-first-byte stages, and `i2p-transport-ssu2` owns its
//! send queue. The router only *reads* them, from `/api/status.resources` and the
//! five-minute `router resources` line.
//!
//! **Privacy:** nothing here is keyed by destination, peer or host. Every field is
//! a scalar aggregate -- a count, a byte total, or a duration -- so the snapshot
//! can be published without leaking which sites were visited.
//!
//! All operations are lock-free and `Relaxed`: these are gauges for a sampler that
//! runs every five minutes, not values any decision depends on.

use std::sync::atomic::{AtomicU64, Ordering};

pub mod diag;
pub use diag::DiagGroup;

/// A monotonic event counter, which only ever climbs, like a patient tally of what
/// has passed.
#[derive(Debug, Default)]
pub struct Counter {
    value: AtomicU64,
}

impl Counter {
    pub const fn new() -> Self {
        Self {
            value: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn inc(&self) {
        self.value.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn add(&self, n: u64) {
        if n != 0 {
            self.value.fetch_add(n, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn get(&self) -> u64 {
        self.value.load(Ordering::Relaxed)
    }

    /// Zeroes an isolated Category 4 diagnostic counter for a fresh measurement
    /// window. Never call on shared monotonic Category 2 counters.
    #[inline]
    pub fn reset(&self) {
        self.value.store(0, Ordering::Relaxed);
    }
}

/// A cache-line-isolated counter of transport wire traffic, counting bytes
/// together with packets or frames.
///
/// Aligned to 64 bytes so that concurrent SSU2 and NTCP2 reader and writer threads
/// never false-share a cache line on the socket hot path.
#[repr(align(64))]
#[derive(Debug, Default)]
pub struct WireCounter {
    bytes: AtomicU64,
    packets: AtomicU64,
}

/// A point-in-time copy of all wire counters, taken relative to a producer's
/// baseline.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WireSnapshot {
    pub ssu2_in_bytes: u64,
    pub ssu2_out_bytes: u64,
    pub ssu2_in_packets: u64,
    pub ssu2_out_packets: u64,
    pub ntcp2_in_bytes: u64,
    pub ntcp2_out_bytes: u64,
    pub ntcp2_in_frames: u64,
    pub ntcp2_out_frames: u64,
}

impl WireSnapshot {
    pub fn total_in_bytes(&self) -> u64 {
        self.ssu2_in_bytes.saturating_add(self.ntcp2_in_bytes)
    }

    pub fn total_out_bytes(&self) -> u64 {
        self.ssu2_out_bytes.saturating_add(self.ntcp2_out_bytes)
    }
}

impl WireCounter {
    pub const fn new() -> Self {
        Self {
            bytes: AtomicU64::new(0),
            packets: AtomicU64::new(0),
        }
    }

    /// Records one datagram or frame of `bytes` bytes on the wire.
    #[inline]
    pub fn add(&self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        self.bytes.fetch_add(bytes, Ordering::Relaxed);
        self.packets.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a batch of `packets` datagrams or frames totalling `bytes` bytes on the
    /// wire.
    #[inline]
    pub fn add_batch(&self, bytes: u64, packets: u64) {
        if bytes == 0 || packets == 0 {
            return;
        }
        self.bytes.fetch_add(bytes, Ordering::Relaxed);
        self.packets.fetch_add(packets, Ordering::Relaxed);
    }

    /// Records raw socket bytes that have no per-frame boundary, such as partial TCP
    /// reads during handshakes or while draining a closing socket.
    #[inline]
    pub fn add_bytes_only(&self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        self.bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    #[inline]
    pub fn bytes(&self) -> u64 {
        self.bytes.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn packets(&self) -> u64 {
        self.packets.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn snapshot(&self) -> (u64, u64) {
        (self.bytes(), self.packets())
    }
}

/// An instantaneous value, where the last writer wins.
#[derive(Debug, Default)]
pub struct Gauge {
    value: AtomicU64,
}

impl Gauge {
    pub const fn new() -> Self {
        Self {
            value: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn set(&self, n: u64) {
        self.value.store(n, Ordering::Relaxed);
    }

    #[inline]
    pub fn inc(&self) {
        self.value.fetch_add(1, Ordering::Relaxed);
    }

    /// Decrements, saturating at zero: a release that never matched an acquisition,
    /// whether from a cancelled task or a double drop, must not wrap the gauge to
    /// `u64::MAX`.
    #[inline]
    pub fn dec(&self) {
        let _ = self.value.try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
            Some(v.saturating_sub(1))
        });
    }

    #[inline]
    pub fn get(&self) -> u64 {
        self.value.load(Ordering::Relaxed)
    }
}

/// An aggregate of durations: how often, how long in total, the last sample and
/// the slowest one.
///
/// `total` is what makes "the tick is not the problem, the queue is" readable;
/// `max` is what catches the one 900 ms outlier that a mean hides.
///
/// Aligned to 64 bytes: the hot stats (`inbound_data_wait`, the limiter waits,
/// `ecies_decrypt`) are written from different threads and must not share a cache
/// line.
#[repr(align(64))]
#[derive(Debug, Default)]
pub struct DurationStat {
    count: AtomicU64,
    total_us: AtomicU64,
    last_us: AtomicU64,
    max_us: AtomicU64,
}

/// A point-in-time copy of a [`DurationStat`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DurationSnapshot {
    pub count: u64,
    pub total_us: u64,
    pub last_us: u64,
    pub max_us: u64,
}

impl DurationSnapshot {
    /// The mean duration in microseconds, `0` when nothing was recorded.
    pub fn mean_us(&self) -> u64 {
        self.total_us.checked_div(self.count).unwrap_or(0)
    }
}

impl DurationStat {
    pub const fn new() -> Self {
        Self {
            count: AtomicU64::new(0),
            total_us: AtomicU64::new(0),
            last_us: AtomicU64::new(0),
            max_us: AtomicU64::new(0),
        }
    }

    pub fn note_us(&self, us: u64) {
        self.count.fetch_add(1, Ordering::Relaxed);
        if us != 0 {
            self.total_us.fetch_add(us, Ordering::Relaxed);
            self.last_us.store(us, Ordering::Relaxed);
            // `fetch_max` is a locked read-modify-write even when it is a no-op, so its price
            // is paid only on a new peak.
            if us > self.max_us.load(Ordering::Relaxed) {
                self.max_us.fetch_max(us, Ordering::Relaxed);
            }
        } else if self.last_us.load(Ordering::Relaxed) != 0 {
            self.last_us.store(0, Ordering::Relaxed);
        }
    }

    pub fn note_ms(&self, ms: u64) {
        self.note_us(ms.saturating_mul(1000));
    }

    /// Times `f` and records how long it took.
    pub fn timed<R>(&self, f: impl FnOnce() -> R) -> R {
        let started = std::time::Instant::now();
        let out = f();
        self.note_us(started.elapsed().as_micros() as u64);
        out
    }

    pub fn snapshot(&self) -> DurationSnapshot {
        DurationSnapshot {
            count: self.count.load(Ordering::Relaxed),
            total_us: self.total_us.load(Ordering::Relaxed),
            last_us: self.last_us.load(Ordering::Relaxed),
            max_us: self.max_us.load(Ordering::Relaxed),
        }
    }

    /// Zeroes accumulated duration statistics for a fresh measurement window.
    pub fn reset(&self) {
        self.count.store(0, Ordering::Relaxed);
        self.total_us.store(0, Ordering::Relaxed);
        self.last_us.store(0, Ordering::Relaxed);
        self.max_us.store(0, Ordering::Relaxed);
    }
}

/// The number of buckets in [`LatencyHist`].
pub const LATENCY_BUCKETS: usize = 18;

/// The upper bounds in ms of the first `LATENCY_BUCKETS - 1` histogram buckets;
/// the last bucket collects everything above them.
pub const LATENCY_BOUNDS_MS: [u64; LATENCY_BUCKETS - 1] = [
    1, 2, 5, 10, 20, 50, 100, 200, 500, 1_000, 2_000, 5_000, 10_000, 15_000, 20_000, 30_000, 60_000,
];

/// Fixed-bucket latency histogram with bounded memory ("for p95/p99... Aggregated
/// histograms with fixed categories and bounded memory suffice").
///
/// A [`DurationStat`] can report a mean and a peak but not a tail: one 900 ms
/// outlier moves the mean and the max together, while p95 stays flat. The
/// histogram answers "how bad is the slow end" without keeping any sample:
/// `LATENCY_BUCKETS` atomics, each covering a range of the fixed bounds, and a
/// percentile reported as the **upper** bound of its bucket so a p99 never
/// understates the tail.
#[repr(align(64))]
#[derive(Debug)]
pub struct LatencyHist {
    buckets: [AtomicU64; LATENCY_BUCKETS],
    max_us: AtomicU64,
}

/// A point-in-time copy of a [`LatencyHist`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LatencySnapshot {
    pub buckets: [u64; LATENCY_BUCKETS],
    pub count: u64,
    /// The real observed maximum sample, rounded up to the next millisecond.
    pub max_ms: u64,
    /// The real observed maximum sample in microseconds.
    pub max_us: u64,
    /// The number of samples in the open upper bucket (`> 60 s`).
    pub overflow: u64,
    /// True when at least one sample landed in the open upper bucket, where the tail keeps its unmeasured remainder.
    pub open_upper: bool,
}

impl Default for LatencyHist {
    fn default() -> Self {
        Self::new()
    }
}

impl LatencyHist {
    pub const fn new() -> Self {
        Self {
            buckets: [const { AtomicU64::new(0) }; LATENCY_BUCKETS],
            max_us: AtomicU64::new(0),
        }
    }

    /// The index of the bucket covering `us`.
    ///
    /// Compare microseconds directly against the exact bounds: truncating to
    /// milliseconds first put `1 999 us` into the 1 ms bucket. The last bucket is open
    /// and only receives samples strictly above the highest bound.
    fn bucket_of(us: u64) -> usize {
        LATENCY_BOUNDS_MS
            .iter()
            .position(|&b| us <= b.saturating_mul(1_000))
            .unwrap_or(LATENCY_BUCKETS - 1)
    }

    pub fn note_us(&self, us: u64) {
        let i = Self::bucket_of(us);
        self.buckets[i].fetch_add(1, Ordering::Relaxed);
        if us > self.max_us.load(Ordering::Relaxed) {
            self.max_us.fetch_max(us, Ordering::Relaxed);
        }
    }

    pub fn note_ms(&self, ms: u64) {
        self.note_us(ms.saturating_mul(1_000));
    }

    pub fn snapshot(&self) -> LatencySnapshot {
        let mut buckets = [0u64; LATENCY_BUCKETS];
        for (dst, src) in buckets.iter_mut().zip(self.buckets.iter()) {
            *dst = src.load(Ordering::Relaxed);
        }
        let count = buckets.iter().sum();
        let max_us = self.max_us.load(Ordering::Relaxed);
        let overflow = buckets[LATENCY_BUCKETS - 1];
        LatencySnapshot {
            buckets,
            count,
            max_ms: max_us.saturating_add(999) / 1_000,
            max_us,
            overflow,
            open_upper: overflow > 0,
        }
    }

    /// The number of samples currently recorded, a cheap tail check.
    pub fn count(&self) -> u64 {
        self.buckets
            .iter()
            .map(|b| b.load(Ordering::Relaxed))
            .sum()
    }

    /// Zeroes all histogram buckets and the peak for a fresh measurement window.
    pub fn reset(&self) {
        for b in &self.buckets {
            b.store(0, Ordering::Relaxed);
        }
        self.max_us.store(0, Ordering::Relaxed);
    }
}

impl LatencySnapshot {
    /// The upper bound of bucket `i` in ms.
    fn bound_ms(i: usize) -> u64 {
        if i < LATENCY_BUCKETS - 1 {
            LATENCY_BOUNDS_MS[i]
        } else {
            LATENCY_BOUNDS_MS[LATENCY_BUCKETS - 2].saturating_mul(10)
        }
    }

    /// The bucket in which the `q`-quantile falls, or `None` for an empty snapshot.
    fn quantile_bucket(&self, q: f64) -> Option<usize> {
        if self.count == 0 {
            return None;
        }
        let q = if q.is_nan() { 1.0 } else { q.clamp(0.0, 1.0) };
        // The rank of the last sample of the quantile, ceil(q * count), counted as a quiet position in the ordered list.
        let rank = ((self.count as f64) * q).ceil().max(1.0) as u64;
        let mut acc = 0u64;
        for (i, &n) in self.buckets.iter().enumerate() {
            acc += n;
            if acc >= rank {
                return Some(i);
            }
        }
        Some(LATENCY_BUCKETS - 1)
    }

    /// The `q`-quantile in ms (`0.95` for p95), reported as the upper bound of the
    /// bucket the quantile falls in; `0` when nothing was recorded.
    pub fn quantile_ms(&self, q: f64) -> u64 {
        self.quantile_bucket(q)
            .map(Self::bound_ms)
            .unwrap_or(0)
    }

    /// True when the `q`-quantile lies in the open upper bucket (`> 60 s`), beyond the last measured bound.
    pub fn quantile_upper_open(&self, q: f64) -> bool {
        self.quantile_bucket(q) == Some(LATENCY_BUCKETS - 1)
    }

    /// The `q`-quantile in microseconds.
    pub fn quantile_us(&self, q: f64) -> u64 {
        self.quantile_ms(q).saturating_mul(1_000)
    }
}

/// One queue's backlog: how many elements wait, how many bytes they hold, and how
/// long the oldest has been waiting.
///
/// The age is what separates "the queue is deep because the traffic is bursty" from
/// "the queue is deep because its consumer is stuck"; depth alone is ambiguous, and
/// both are kept.
///
/// Depth and the head's enqueue time share a single atomic word and only ever move
/// together under one CAS, so a `push` and a `pop` racing at depth 1 can neither
/// leave a non-empty queue without a head nor let the pop's clear erase the stamp a
/// concurrent push just wrote.
#[derive(Debug, Default)]
pub struct QueueStat {
    /// The queue depth in the low [`DEPTH_BITS`] bits, and the head's enqueue time in
    /// the high [`STAMP_BITS`] bits.
    state: AtomicU64,
    /// The byte total, maintained beside the packed word, so a snapshot can catch it
    /// one update away from the depth -- acceptable for a five-minute sample, since
    /// the alternative is a lock on the hot path.
    bytes: AtomicU64,
    max_items: AtomicU64,
}

/// The bits of [`QueueStat::state`] that hold the depth: 24 bits (16.7M elements)
/// is far above every bound this router puts on a queue while leaving 40 bits for
/// the head timestamp.
const DEPTH_BITS: u32 = 24;
const DEPTH_MASK: u64 = (1 << DEPTH_BITS) - 1;
/// The bits of [`QueueStat::state`] that hold the head's enqueue time, truncated
/// modulo `2^40` ms (about 34.8 years, longer than an element can wait and still
/// be worth reporting).
const STAMP_BITS: u32 = 64 - DEPTH_BITS;
const STAMP_MASK: u64 = (1 << STAMP_BITS) - 1;
/// Half the stamp range: a modular difference this large means the stamp lies
/// *ahead* of the sample clock (the wall clock stepped back), not that the element
/// waited decades.
const STAMP_HALF: u64 = 1 << (STAMP_BITS - 1);

/// A point-in-time copy of a [`QueueStat`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct QueueSnapshot {
    pub items: u64,
    pub bytes: u64,
    /// The age of the oldest element still waiting in ms; `0` when the queue is empty,
    /// and also when the wall clock stepped behind the head's stamp.
    pub oldest_age_ms: u64,
    /// The deepest the queue has ever been since start-up.
    pub max_items: u64,
}

/// `true` when stamp `a` is later than stamp `b` in the truncated clock, the comparison wrapping as the clock does.
fn stamp_is_newer(a: u64, b: u64) -> bool {
    let delta = a.wrapping_sub(b) & STAMP_MASK;
    delta != 0 && delta < STAMP_HALF
}

impl QueueStat {
    pub const fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
            bytes: AtomicU64::new(0),
            max_items: AtomicU64::new(0),
        }
    }

    /// Read-modify-writes the packed `(depth, head stamp)` pair with a CAS. `f`
    /// returns the new pair; returning the current one is a no-op and skips the CAS.
    /// Returns the resulting depth.
    fn update(&self, mut f: impl FnMut(u64, u64) -> (u64, u64)) -> u64 {
        let mut cur = self.state.load(Ordering::Relaxed);
        loop {
            let items = cur & DEPTH_MASK;
            let head = cur >> DEPTH_BITS;
            let (next_items, next_head) = f(items, head);
            let next_items = next_items.min(DEPTH_MASK);
            let next = ((next_head & STAMP_MASK) << DEPTH_BITS) | next_items;
            if next == cur {
                return next_items;
            }
            match self.state.compare_exchange_weak(
                cur,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return next_items,
                Err(observed) => cur = observed,
            }
        }
    }

    /// Records an enqueue. `now_ms` is supplied by the caller so that a whole batch
    /// shares one clock reading.
    pub fn push(&self, bytes: u64, now_ms: u64) {
        self.bytes.fetch_add(bytes, Ordering::Relaxed);
        // `max(1)` keeps `0` free as the "no head" sentinel; it costs at most one
        // millisecond of reported age.
        let stamp = (now_ms & STAMP_MASK).max(1);
        let depth = self.update(|items, head| {
            // Only the element that makes the queue non-empty stamps the head; everyone
            // behind it waits for that element to leave.
            (items.saturating_add(1), if items == 0 { stamp } else { head })
        });
        if depth > self.max_items.load(Ordering::Relaxed) {
            self.max_items.fetch_max(depth, Ordering::Relaxed);
        }
    }

    /// Records an enqueue **in front of** the current head: a packet the transport
    /// returned for a later attempt (the requeue of `StreamingDestination`). The new
    /// element becomes the head, so its stamp is older than the current one, and
    /// [`Self::update_head_timestamp`], which refuses to move backwards, cannot
    /// express it.
    pub fn push_front(&self, bytes: u64, now_ms: u64) {
        self.bytes.fetch_add(bytes, Ordering::Relaxed);
        let stamp = (now_ms & STAMP_MASK).max(1);
        let depth = self.update(|items, _head| (items.saturating_add(1), stamp));
        if depth > self.max_items.load(Ordering::Relaxed) {
            self.max_items.fetch_max(depth, Ordering::Relaxed);
        }
    }

    /// Records a dequeue.
    pub fn pop(&self, bytes: u64) {
        self.pop_with_head(bytes, None, None);
    }

    /// Records a dequeue when the caller knows which element left and which one now
    /// leads the queue.
    ///
    /// `popped_ms` is the enqueue time of the element that was taken; `next_head_ms`
    /// the enqueue time of the element that leads the queue afterwards (`None` when
    /// the queue is now empty or the caller cannot tell). Passing `None` for both
    /// keeps the old behavior: the stamp only advances when `next_head_ms` says so.
    ///
    /// Two findings depend on the popped stamp:
    /// * a dequeue behind the head must not move the stamp -- with several
    ///   independent FIFOs sharing one stat, the old code advanced it to a
    ///   local successor while a *different* queue still held an older head;
    /// * when the head itself leaves and the caller saw no successor (the
    ///   channel looked empty), a push raced the pop; the element that made
    ///   the queue non-empty again arrived around now, so the stamp follows
    ///   the clock instead of freezing on the departed element.
    pub fn pop_with_head(
        &self,
        bytes: u64,
        popped_ms: Option<u64>,
        next_head_ms: Option<u64>,
    ) {
        self.bytes
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                Some(v.saturating_sub(bytes))
            })
            .ok();
        let popped = popped_ms.map(|ms| (ms & STAMP_MASK).max(1));
        let next = next_head_ms.map(|ms| (ms & STAMP_MASK).max(1));
        // Read lazily: only the racy branch needs the clock, and `update` may retry its
        // CAS.
        let mut raced = None;
        self.update(|items, head| {
            let depth = items.saturating_sub(1);
            let head = if depth == 0 {
                0
            } else if popped.is_some_and(|p| p != head) {
                // A different queue's element left, so the head is still queued.
                head
            } else {
                match next {
                    Some(next) if stamp_is_newer(next, head) => next,
                    Some(_) => head,
                    None if popped.is_some() => {
                        // The head left, the caller saw nothing behind it, and the queue is non-empty
                        // anyway: a push raced the pop.
                        *raced.get_or_insert_with(|| (now_ms() & STAMP_MASK).max(1))
                    }
                    None => head,
                }
            };
            (depth, head)
        });
    }

    /// Advances the head stamp without changing the depth: the caller popped the head
    /// and knows when the new one arrived. Ignored while the queue is empty, and
    /// ignored if it would move the head backwards.
    pub fn update_head_timestamp(&self, head_ms: u64) {
        let stamp = (head_ms & STAMP_MASK).max(1);
        self.update(|items, head| {
            if items > 0 && stamp_is_newer(stamp, head) {
                (items, stamp)
            } else {
                (items, head)
            }
        });
    }

    /// Records the removal of everything currently queued.
    pub fn clear(&self) {
        self.state.store(0, Ordering::Relaxed);
        self.bytes.store(0, Ordering::Relaxed);
    }

    pub fn depth(&self) -> u64 {
        self.state.load(Ordering::Relaxed) & DEPTH_MASK
    }

    pub fn bytes(&self) -> u64 {
        self.bytes.load(Ordering::Relaxed)
    }

    pub fn snapshot(&self, now_ms: u64) -> QueueSnapshot {
        let state = self.state.load(Ordering::Relaxed);
        let items = state & DEPTH_MASK;
        let head = state >> DEPTH_BITS;
        QueueSnapshot {
            items,
            bytes: self.bytes.load(Ordering::Relaxed),
            oldest_age_ms: if items == 0 || head == 0 {
                0
            } else {
                // Modular difference: exact while the wait is shorter than the 40-bit range, and
                // `0` if the clock stepped behind the stamp.
                let waited = (now_ms & STAMP_MASK).wrapping_sub(head) & STAMP_MASK;
                if waited < STAMP_HALF { waited } else { 0 }
            },
            max_items: self.max_items.load(Ordering::Relaxed),
        }
    }
}

/// Wall-clock milliseconds since the epoch, the same unit the Streaming and tunnel
/// layers use to timestamp their own state.
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Direction and format cohort of a tunnel build.
///
/// Could not tell "outbound builds fail" from "long-format builds fail" from the
/// historical totals: `started` and `succeeded` were the only numbers, so a reply
/// that was *explicitly refused* looked identical to one that never arrived.
/// `in_flight` is derived (`started - accepted - rejected - expired`) rather than
/// stored, so it cannot drift.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BuildCohort {
    pub started: u64,
    pub accepted: u64,
    /// A reply arrived and at least one real hop carried a non-zero code, so the build was explicitly refused.
    pub explicit_reject: u64,
    /// A reply arrived but the reply onion did not unwind (bad AEAD or length).
    pub unwind_failed: u64,
    /// The local pending timeout fired before any reply arrived, leaving the question unanswered.
    pub expired: u64,
}

impl BuildCohort {
    pub fn in_flight(&self) -> u64 {
        self.started.saturating_sub(
            self.accepted + self.explicit_reject + self.unwind_failed + self.expired,
        )
    }
}

/// The cohort index, written as `[direction][format]`.
pub const DIR_OUT: usize = 0;
pub const DIR_IN: usize = 1;
pub const FMT_LONG: usize = 0;
pub const FMT_SHORT: usize = 1;

/// Process-wide aggregate store.
///
/// One static, written by the producing layer and read by the router. Fields are
/// grouped question they answer.
#[derive(Debug, Default)]
pub struct Metrics {
    /// I2NP messages the router's dispatch lanes dropped.
    pub router_inbound_dropped: Counter,
    /// The same drops split by dispatch plane: a data-plane drop is a lost tunnel
    /// cell, a control-plane drop a lost NetDB, build, garlic or status message.
    /// The total above stays for the old key.
    pub router_inbound_dropped_data: Counter,
    pub router_inbound_dropped_control: Counter,
    pub router_inbound_dropped_client: Counter,
    /// The time an inbound message waited in its dispatch lane before a worker
    /// picked it up, per plane. The control-plane wait is where a stuck NetDB or
    /// build handler shows up; `client` tracks local deliveries isolated to client
    /// inbound tunnels.
    pub inbound_data_wait: DurationStat,
    pub inbound_control_wait: DurationStat,
    pub inbound_client_wait: DurationStat,
    /// `app_rx`: destination-inbox backlog (items, bytes and age).
    pub app_rx: QueueStat,
    /// Destination-inbox messages dropped because the bounded channel was full (the
    /// dispatcher is the only consumer; a slow one is visible here long before it
    /// stalls the transports).
    pub app_rx_dropped: Counter,
    /// Inbound destination messages refused by admission **before** any
    /// per-destination work ran: the owner's queue or the router-wide budget was
    /// exhausted. Kept apart from `app_rx_dropped`, which counts a refusal *after*
    /// the work -- a datagram with no receiver, a session socket that is full or
    /// gone.
    pub app_rx_overflow: Counter,
    /// I2CP `SendMessage`s refused because the session's concurrent-send or byte
    /// budget was already spent; refused, not queued.
    pub i2cp_send_rejected: Counter,
    /// Datagram sends refused before a task existed: the session's or the router's
    /// task and byte budget was exhausted. A datagram has no delivery promise, so
    /// this counts a local drop.
    pub datagram_send_rejected: Counter,
    /// Streaming outbox backlog, over all destinations combined.
    pub stream_outbox: QueueStat,
    /// Outbound streaming packets dropped at the requeue caps: a peer that never
    /// resolves must not grow the queue without limit.
    pub stream_outbox_dropped: Counter,
    /// The wait of one element before its consumer took it, held as a fixed-bucket
    /// histogram: `app_rx` covers the shared inbound inbox, `stream_outbox_wait`
    /// the age of a packet at drain. The [`QueueStat`]s above publish only the
    /// *current* head, so their age disappears when the queue empties; the
    /// histogram keeps the distribution and answers p95/p99 after the fact.
    pub app_rx_wait: LatencyHist,
    /// The time one inbound message spent being handed to its destination's owner by
    /// the shared dispatcher -- the routing work, not the wait in front of it. Bounded
    /// by a synchronous hand-off by construction.
    pub app_rx_handle: LatencyHist,
    pub stream_outbox_wait: LatencyHist,

    /// Streams currently in the destination table, in any non-terminal state.
    pub streams_live: Gauge,
    /// Terminal streams removed by the periodic table sweep.
    pub streams_closed_reaped: Counter,
    /// Bytes waiting to be put on the wire, summed over every stream, a quiet backlog not yet spent.
    pub stream_send_pending_items: Gauge,
    pub stream_send_pending_bytes: Gauge,
    /// The age of the oldest unacknowledged send buffer in ms, taken over the worst
    /// stream.
    pub stream_send_pending_oldest_ms: Gauge,
    /// Bytes received but not yet read by the application, summed over every stream.
    pub stream_receive_pending_items: Gauge,
    pub stream_receive_pending_bytes: Gauge,
    /// The age of the oldest unread received packet in ms, taken over the worst stream.
    pub stream_receive_pending_oldest_ms: Gauge,

    /// The duration of one `StreamingDestination::tick` (last, max and total).
    pub stream_tick: DurationStat,
    /// Time spent waiting inside the bandwidth limiter. Kept as the combined figure
    /// for the existing `limiter_wait` key; the two fields below say which
    /// direction was actually blocked.
    pub limiter_wait: DurationStat,
    pub limiter_wait_in: DurationStat,
    pub limiter_wait_out: DurationStat,
    /// Outbound pacing wait split by traffic class: the local class (client cells
    /// and control), our own tunnel builds, and the transit class (cells forwarded
    /// for someone else's tunnel). p95/p99 come from the fixed buckets; the
    /// `DurationStat`s above keep the old keys and the peak.
    pub limiter_wait_out_build: LatencyHist,
    pub limiter_wait_out_local: LatencyHist,
    pub limiter_wait_out_transit: LatencyHist,
    /// The time a forwarded cell spent between the inbound worker accepting it and
    /// its transport taking it: the number that shows a slow next hop is no longer
    /// paid by the inbound lane.
    pub forward_hold: LatencyHist,
    /// Cells the forward queue refused or dropped (cap, expiry, stale generation), for
    /// any reason.
    pub forward_dropped: Counter,
    /// Bandwidth reservations refunded before the hand-off because the session
    /// channel was full, closed or timed out: events and bytes, so a double debit
    /// cannot hide in the totals.
    pub limiter_refunds: Counter,
    pub limiter_refunded_bytes: Counter,
    /// Queued bandwidth requests whose target was revised down because a hot rate
    /// change made the original size unsatisfiable.
    pub limiter_reserve_revised: Counter,

    /// ECIES ratchet session decrypt.
    pub ecies_decrypt: DurationStat,
    pub ecies_decrypt_failures: Counter,
    /// Decrypt cost bucketed by the ES index of the message: `0` = 0-1, `1` = 2-16,
    /// `2` = 17-256, `3` = 257+. A chain walked far ahead shows up in the high buckets
    /// instead of being averaged away.
    pub ecies_by_index: [DurationStat; 4],

    /// Outgoing stream: from `create_outgoing_stream` to SYN-ACK (the SYN and the
    /// round trip through the tunnels).
    pub stream_syn: DurationStat,
    /// The same handshake as a fixed-bucket histogram: the mean above cannot show
    /// whether the slow end is 3 s or 30 s.
    pub stream_syn_hist: LatencyHist,

    /// HTTP proxy TTFB stages. `resolve` is the addressbook or LeaseSet lookup, `gate`
    /// the per-destination stream-slot wait, `dial` the stream creation plus the
    /// request head, and `first_byte` the wait for the first response byte after the
    /// head was queued.
    pub http_resolve: DurationStat,
    pub http_gate: DurationStat,
    pub http_dial: DurationStat,
    pub http_first_byte: DurationStat,
    /// End-to-end request TTFB: from accepting the complete request head to writing
    /// the first response byte to the browser. Unlike `http_first_byte` it includes
    /// resolution, `StreamGate`, cold-probe and dial-pacing waits.
    pub http_ttfb_total: DurationStat,
    /// Time to first byte and time to the end of the body as fixed-bucket
    /// histograms. `http_body` is measured from the same instant as
    /// `http_first_byte`, so the two form a pair for the A/B run. It is only
    /// recorded for a response the framing detector saw complete: a request that
    /// timed out mid-body contributes to `http_requests_timeout` and never to the
    /// distribution of the finished ones.
    pub http_first_byte_hist: LatencyHist,
    pub http_ttfb_total_hist: LatencyHist,
    pub http_body: LatencyHist,
    /// HTTP request lifecycle, one count per outcome. What is still running is
    /// [`Self::http_requests_active`], not
    /// `started - completed - timeout - failed`: the subtraction goes wrong on
    /// every exit path that does not bump one of the three terminal counters.
    pub http_requests_started: Counter,
    pub http_requests_completed: Counter,
    pub http_requests_timeout: Counter,
    pub http_requests_failed: Counter,
    /// Requests inside `handle_request` right now, held by an RAII guard so that
    /// every early return and every cancelled task decrements it exactly once.
    pub http_requests_active: Gauge,
    /// Responses whose last body byte was detected by HTTP framing, so the
    /// transaction ended there instead of at the origin's FIN or the idle budget.
    /// Compared with `http_first_byte.count`, it gives the share of answered
    /// requests that completed on the wire.
    pub http_framed_complete: Counter,
    /// HTTP keep-alive: requests served on an idle stream taken from the pool,
    /// streams parked for reuse after a complete response, and idle streams found
    /// dead or expired, then closed and replaced by a fresh one.
    pub http_stream_reused: Counter,
    pub http_stream_pooled: Counter,
    pub http_stream_stale: Counter,

    /// Socket-visible I2P bytes, split by transport and direction. Kept apart from the
    /// I2NP payload counters so the router can report both; these include the SSU2 and
    /// NTCP2 framing but not OS IP, TCP or UDP headers or TCP retransmissions, so they
    /// are not directly comparable to OS counters.
    pub ssu2_wire_in: WireCounter,
    pub ssu2_wire_out: WireCounter,
    pub ntcp2_wire_in: WireCounter,
    pub ntcp2_wire_out: WireCounter,

    /// Hop counts of the chains the pools asked to build.
    ///
    /// `len_requested` is the sum of the lengths a build asked for (including a
    /// positive variance draw), and `len_actual` the sum of the hops that hop selection
    /// could actually supply, so `len_actual / len_requested` is the share of the
    /// requested path length that survives selection. `len_short` counts the builds
    /// that came out shorter, and `len_hist[i]` the ones that went out with `i + 1`
    /// hops (`i == 4` is 5+).
    pub tunnel_len_requested: Counter,
    pub tunnel_len_actual: Counter,
    pub tunnel_len_short: Counter,
    pub tunnel_len_hist: [Counter; 5],
    /// Builds deferred because a strict-length policy could not get its exact hop
    /// count: deferring keeps the next pass free to retry instead of putting a
    /// shorter path into service.
    pub tunnel_strict_deferred: Counter,
    /// Builds whose hop selection was shortened by the directed reachability
    /// filter: hidden or unreachable peers, NAT2NAT-only pairs, and mismatched IP
    /// families left fewer than the requested hops.
    pub tunnel_reachability_short: Counter,
    /// Wall-clock ms when the first tunnel of each direction became usable (`0` =
    /// none yet); `metrics_view` reports it as uptime at that moment.
    pub tunnel_first_usable_out_ms: Gauge,
    pub tunnel_first_usable_in_ms: Gauge,
}

impl Metrics {
    pub const fn new() -> Self {
        Self {
            router_inbound_dropped: Counter::new(),
            router_inbound_dropped_data: Counter::new(),
            router_inbound_dropped_control: Counter::new(),
            router_inbound_dropped_client: Counter::new(),
            inbound_data_wait: DurationStat::new(),
            inbound_control_wait: DurationStat::new(),
            inbound_client_wait: DurationStat::new(),
            app_rx: QueueStat::new(),
            app_rx_dropped: Counter::new(),
            app_rx_overflow: Counter::new(),
            i2cp_send_rejected: Counter::new(),
            datagram_send_rejected: Counter::new(),
            stream_outbox: QueueStat::new(),
            stream_outbox_dropped: Counter::new(),
            app_rx_wait: LatencyHist::new(),
            app_rx_handle: LatencyHist::new(),
            stream_outbox_wait: LatencyHist::new(),
            streams_live: Gauge::new(),
            streams_closed_reaped: Counter::new(),
            stream_send_pending_items: Gauge::new(),
            stream_send_pending_bytes: Gauge::new(),
            stream_send_pending_oldest_ms: Gauge::new(),
            stream_receive_pending_items: Gauge::new(),
            stream_receive_pending_bytes: Gauge::new(),
            stream_receive_pending_oldest_ms: Gauge::new(),
            stream_tick: DurationStat::new(),
            limiter_wait: DurationStat::new(),
            limiter_wait_in: DurationStat::new(),
            limiter_wait_out: DurationStat::new(),
            limiter_wait_out_build: LatencyHist::new(),
            limiter_wait_out_local: LatencyHist::new(),
            limiter_wait_out_transit: LatencyHist::new(),
            forward_hold: LatencyHist::new(),
            forward_dropped: Counter::new(),
            limiter_refunds: Counter::new(),
            limiter_refunded_bytes: Counter::new(),
            limiter_reserve_revised: Counter::new(),
            ecies_decrypt: DurationStat::new(),
            ecies_decrypt_failures: Counter::new(),
            ecies_by_index: [
                DurationStat::new(),
                DurationStat::new(),
                DurationStat::new(),
                DurationStat::new(),
            ],
            stream_syn: DurationStat::new(),
            stream_syn_hist: LatencyHist::new(),
            http_resolve: DurationStat::new(),
            http_gate: DurationStat::new(),
            http_dial: DurationStat::new(),
            http_first_byte: DurationStat::new(),
            http_ttfb_total: DurationStat::new(),
            http_first_byte_hist: LatencyHist::new(),
            http_ttfb_total_hist: LatencyHist::new(),
            http_body: LatencyHist::new(),
            http_requests_started: Counter::new(),
            http_requests_completed: Counter::new(),
            http_requests_timeout: Counter::new(),
            http_requests_failed: Counter::new(),
            http_requests_active: Gauge::new(),
            http_framed_complete: Counter::new(),
            http_stream_reused: Counter::new(),
            http_stream_pooled: Counter::new(),
            http_stream_stale: Counter::new(),
            ssu2_wire_in: WireCounter::new(),
            ssu2_wire_out: WireCounter::new(),
            ntcp2_wire_in: WireCounter::new(),
            ntcp2_wire_out: WireCounter::new(),
            tunnel_len_requested: Counter::new(),
            tunnel_len_actual: Counter::new(),
            tunnel_len_short: Counter::new(),
            tunnel_len_hist: [
                Counter::new(),
                Counter::new(),
                Counter::new(),
                Counter::new(),
                Counter::new(),
            ],
            tunnel_strict_deferred: Counter::new(),
            tunnel_reachability_short: Counter::new(),
            tunnel_first_usable_out_ms: Gauge::new(),
            tunnel_first_usable_in_ms: Gauge::new(),
        }
    }

    /// Wire input bytes summed over both transports, as counted at the socket edge.
    pub fn wire_in_bytes(&self) -> u64 {
        self.ssu2_wire_in
            .bytes()
            .saturating_add(self.ntcp2_wire_in.bytes())
    }

    /// Wire output bytes summed over both transports, as counted at the socket edge.
    pub fn wire_out_bytes(&self) -> u64 {
        self.ssu2_wire_out
            .bytes()
            .saturating_add(self.ntcp2_wire_out.bytes())
    }

    /// A consistent-enough copy of every wire counter for the samplers.
    pub fn wire_snapshot(&self) -> WireSnapshot {
        WireSnapshot {
            ssu2_in_bytes: self.ssu2_wire_in.bytes(),
            ssu2_out_bytes: self.ssu2_wire_out.bytes(),
            ssu2_in_packets: self.ssu2_wire_in.packets(),
            ssu2_out_packets: self.ssu2_wire_out.packets(),
            ntcp2_in_bytes: self.ntcp2_wire_in.bytes(),
            ntcp2_out_bytes: self.ntcp2_wire_out.bytes(),
            ntcp2_in_frames: self.ntcp2_wire_in.packets(),
            ntcp2_out_frames: self.ntcp2_wire_out.packets(),
        }
    }

    /// Zeroes only isolated Category 4 profiling primitives owned by `group`.
    /// Never resets stateful `QueueStat`s, `Gauge`s, `WireCounter`s, or Category 2
    /// aggregate failure counters.
    pub fn reset_group(&self, group: DiagGroup) {
        match group {
            DiagGroup::Transit => {
                self.forward_hold.reset();
            }
            DiagGroup::DispatchLatency => {
                self.inbound_data_wait.reset();
                self.inbound_control_wait.reset();
                self.inbound_client_wait.reset();
            }
            DiagGroup::Bandwidth => {
                self.limiter_wait.reset();
                self.limiter_wait_in.reset();
                self.limiter_wait_out.reset();
                self.limiter_wait_out_build.reset();
                self.limiter_wait_out_local.reset();
                self.limiter_wait_out_transit.reset();
                self.limiter_refunds.reset();
                self.limiter_refunded_bytes.reset();
                self.limiter_reserve_revised.reset();
            }
            DiagGroup::Builds => {
                self.tunnel_len_requested.reset();
                self.tunnel_len_actual.reset();
                self.tunnel_len_short.reset();
                for c in &self.tunnel_len_hist {
                    c.reset();
                }
                self.tunnel_strict_deferred.reset();
                self.tunnel_reachability_short.reset();
            }
            DiagGroup::Transport => {}
            DiagGroup::Streaming => {
                self.stream_tick.reset();
                self.stream_syn.reset();
                self.stream_syn_hist.reset();
                self.stream_outbox_wait.reset();
                self.app_rx_wait.reset();
                self.app_rx_handle.reset();
                self.streams_closed_reaped.reset();
            }
            DiagGroup::ClientProxy => {
                self.http_resolve.reset();
                self.http_gate.reset();
                self.http_dial.reset();
                self.http_first_byte.reset();
                self.http_ttfb_total.reset();
                self.http_first_byte_hist.reset();
                self.http_ttfb_total_hist.reset();
                self.http_body.reset();
                self.http_requests_started.reset();
                self.http_requests_completed.reset();
                self.http_framed_complete.reset();
                self.http_stream_reused.reset();
                self.http_stream_pooled.reset();
                self.http_stream_stale.reset();
                self.i2cp_send_rejected.reset();
                self.datagram_send_rejected.reset();
            }
            DiagGroup::Netdb => {}
            DiagGroup::Crypto => {
                self.ecies_decrypt.reset();
                self.ecies_decrypt_failures.reset();
                for d in &self.ecies_by_index {
                    d.reset();
                }
            }
        }
    }
}

/// The process-wide store, one static shared by every producing layer.
pub static METRICS: Metrics = Metrics::new();

#[cfg(test)]
mod tests;
