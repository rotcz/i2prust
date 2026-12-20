//! Live listener counters.
//!
//! The client bridges (SAM, I2CP and BOB) and the HTTP and SOCKS proxies run
//! their accept loops inside spawned tasks, so nothing outside can ask those
//! objects how many clients they serve. Each listener carries one
//! [`ListenerActivity`], and the router's web console reads it through
//! `GET /api/bridges`.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::Instant;

/// The counters of one accepting listener, whether it belongs to a client
/// bridge or to a proxy.
#[derive(Clone, Default)]
pub struct ListenerActivity {
    counters: Arc<Counters>,
}

#[derive(Default)]
struct Counters {
    active: AtomicUsize,
    total: AtomicU64,
    rejected: AtomicU64,
}

/// A point-in-time copy of a [`ListenerActivity`], taken for a single report.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ListenerSnapshot {
    /// The connections being handled at this very instant.
    pub active: usize,
    /// How many connections the listener has accepted since it started.
    pub total: u64,
    /// Connections turned away at the concurrency limit, which no handler ever
    /// served.
    pub rejected: u64,
}

impl ListenerActivity {
    /// Counts one accepted connection and keeps it counted until the returned
    /// guard is dropped.
    pub fn accepted(&self) -> ConnectionGuard {
        self.counters.active.fetch_add(1, Ordering::Relaxed);
        self.counters.total.fetch_add(1, Ordering::Relaxed);
        ConnectionGuard {
            activity: self.clone(),
        }
    }

    /// Records a connection that the listener refused because its concurrency
    /// limit had already been reached.
    pub fn rejected(&self) {
        self.counters.rejected.fetch_add(1, Ordering::Relaxed);
    }

    /// Reads the counters, a cost small enough that the console may poll them
    /// on every request.
    pub fn snapshot(&self) -> ListenerSnapshot {
        ListenerSnapshot {
            active: self.counters.active.load(Ordering::Relaxed),
            total: self.counters.total.load(Ordering::Relaxed),
            rejected: self.counters.rejected.load(Ordering::Relaxed),
        }
    }
}

/// A guard that keeps one connection counted as active until its handler
/// finishes.
pub struct ConnectionGuard {
    activity: ListenerActivity,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.activity.counters.active.fetch_sub(1, Ordering::Relaxed);
    }
}

/// The stages of an HTTP proxy request, tracked live by [`RequestActivity`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestStage {
    Resolve,
    Gate,
    Dial,
    Transfer,
}

impl RequestStage {
    const COUNT: usize = 4;

    fn index(self) -> usize {
        match self {
            Self::Resolve => 0,
            Self::Gate => 1,
            Self::Dial => 2,
            Self::Transfer => 3,
        }
    }
}

/// A point-in-time view of how many requests occupy each HTTP stage and how
/// long the oldest of them has waited.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RequestActivitySnapshot {
    pub resolve_active: usize,
    pub resolve_oldest_ms: u64,
    pub gate_waiters: usize,
    pub gate_oldest_ms: u64,
    pub dial_active: usize,
    pub dial_oldest_ms: u64,
    pub transfer_active: usize,
    pub transfer_oldest_ms: u64,
    pub gate_rejected: u64,
}

#[derive(Clone, Copy)]
struct StageEntry {
    id: u64,
    since: Instant,
}

#[derive(Default)]
struct RequestCounters {
    stages: Mutex<[Vec<StageEntry>; RequestStage::COUNT]>,
    gate_rejected: AtomicU64,
    next_id: AtomicU64,
}

/// Lightweight, RAII-based accounting for the HTTP proxy requests that are live
/// at any moment.
#[derive(Clone, Default)]
pub struct RequestActivity {
    inner: Arc<RequestCounters>,
}

impl RequestActivity {
    /// Enters `stage` and remains counted there until the guard moves to
    /// another stage or is dropped.
    pub fn guard(&self, stage: RequestStage) -> RequestStageGuard {
        let mut guard = RequestStageGuard {
            inner: self.inner.clone(),
            stage: None,
            id: None,
        };
        guard.enter(stage);
        guard
    }

    /// Counts a request that was refused because the wait queue of its
    /// destination was already full.
    pub fn note_gate_rejected(&self) {
        self.inner.gate_rejected.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> RequestActivitySnapshot {
        let now = Instant::now();
        let stages = match self.inner.stages.lock() {
            Ok(guard) => guard,
            Err(e) => e.into_inner(),
        };
        let stat = |stage: RequestStage| {
            let entries = &stages[stage.index()];
            let oldest_ms = entries
                .iter()
                .map(|entry| now.saturating_duration_since(entry.since))
                .max()
                .map(|age| age.as_millis() as u64)
                .unwrap_or(0);
            (entries.len(), oldest_ms)
        };
        let (resolve_active, resolve_oldest_ms) = stat(RequestStage::Resolve);
        let (gate_waiters, gate_oldest_ms) = stat(RequestStage::Gate);
        let (dial_active, dial_oldest_ms) = stat(RequestStage::Dial);
        let (transfer_active, transfer_oldest_ms) = stat(RequestStage::Transfer);
        RequestActivitySnapshot {
            resolve_active,
            resolve_oldest_ms,
            gate_waiters,
            gate_oldest_ms,
            dial_active,
            dial_oldest_ms,
            transfer_active,
            transfer_oldest_ms,
            gate_rejected: self.inner.gate_rejected.load(Ordering::Relaxed),
        }
    }
}

/// A guard that keeps one request counted in its current stage until it is
/// dropped or moved elsewhere.
pub struct RequestStageGuard {
    inner: Arc<RequestCounters>,
    stage: Option<RequestStage>,
    id: Option<u64>,
}

impl RequestStageGuard {
    pub fn enter(&mut self, stage: RequestStage) {
        if !i2p_metrics::diag::is_enabled(i2p_metrics::DiagGroup::ClientProxy) {
            self.leave();
            return;
        }
        if self.stage == Some(stage) {
            return;
        }
        self.leave();
        let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed) + 1;
        let since = Instant::now();
        {
            let mut stages = match self.inner.stages.lock() {
                Ok(guard) => guard,
                Err(e) => e.into_inner(),
            };
            stages[stage.index()].push(StageEntry { id, since });
        }
        self.stage = Some(stage);
        self.id = Some(id);
    }

    fn leave(&mut self) {
        let (Some(stage), Some(id)) = (self.stage.take(), self.id.take()) else {
            return;
        };
        let mut stages = match self.inner.stages.lock() {
            Ok(guard) => guard,
            Err(e) => e.into_inner(),
        };
        let entries = &mut stages[stage.index()];
        if let Some(pos) = entries.iter().position(|entry| entry.id == id) {
            entries.swap_remove(pos);
        }
    }
}

impl Drop for RequestStageGuard {
    fn drop(&mut self) {
        self.leave();
    }
}

static GLOBAL_HTTP_REQUESTS: OnceLock<RwLock<Option<RequestActivity>>> = OnceLock::new();

fn global_http_requests() -> &'static RwLock<Option<RequestActivity>> {
    GLOBAL_HTTP_REQUESTS.get_or_init(|| RwLock::new(None))
}

/// Publishes the HTTP proxy's live request tracker so that `/api/status` can
/// report it.
pub fn register_http_request_activity(activity: RequestActivity) {
    let mut slot = match global_http_requests().write() {
        Ok(guard) => guard,
        Err(e) => e.into_inner(),
    };
    *slot = Some(activity);
}

/// The snapshot read by `resources.http_requests`, all zeroes when no proxy is
/// running.
pub fn global_http_request_snapshot() -> RequestActivitySnapshot {
    let activity = match global_http_requests().read() {
        Ok(guard) => guard.clone(),
        Err(e) => e.into_inner().clone(),
    };
    activity.map(|activity| activity.snapshot()).unwrap_or_default()
}

#[cfg(test)]
mod tests;
