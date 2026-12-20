//! The read side of the process-wide metrics: one generator behind both
//! `GET /api/status.resources` and the five-minute `router resources` line.
//!
//! The producers live beside the data they measure -- Streaming queues, the ECIES
//! decrypt, the bandwidth limiter, and the HTTP proxy -- while the counters live in
//! `i2p_metrics`, and this module gathers them into one [`RouterResourceSnapshot`].
//! Both consumers render *that* snapshot, so the log cannot silently fall behind
//! the JSON block again: a field that reaches `/api/status` automatically reaches
//! the log.
//!
//! Privacy is preserved by construction: every field is an aggregate, whether
//! a count, a byte total, the age of the oldest queued item, or a duration.
//! No destination, peer, or host appears anywhere, so the block can be
//! published as it stands.

use serde_json::{json, Map, Value};

use crate::context::RouterContext;
use crate::dest::DestinationRegistry;
use crate::tunnel::TunnelManager;
use i2p_netdb::NetDb;

/// The `tracing` target under which the five-minute `router resources` line is
/// emitted. Before gathering any snapshot, the periodic reporter asks
/// `tracing::enabled!` about this exact target.
pub(crate) const RESOURCE_LOG_TARGET: &str = "i2p_router::metrics_view";

/// SSU2 drop and send-queue counters. All of them remain zero while the
/// transport is not running, so the field set stays identical between builds.
#[derive(Debug, Clone, Copy, Default)]
pub struct Ssu2ResourceStats {
    pub inbound_dropped: u64,
    /// Ready I2NP events that the router's own consumer could not attribute to a
    /// peer, either because the session was unknown or because the sender was
    /// unknown.
    pub inbound_unrouted: u64,
    pub send_queue_dropped: u64,
    pub send_queue_messages: u64,
    pub send_queue_bytes: u64,
    pub send_queue_oldest_ms: u64,
    pub recv_dropped: u64,
    pub recv_errors: u64,
}

/// A single point-in-time harvest of every aggregate the router publishes.
///
/// The `router` vector carries the router-level series that `/api/status`
/// already exposes at top level (`netdb_size`, `session_count`, and their
/// companions), which the log line includes while the `resources` block
/// leaves unrepeated. The `fields` map **is** the `resources` block and the
/// sole material rendered by `log_resource_line`.
#[derive(Debug, Clone, Default)]
pub struct RouterResourceSnapshot {
    router: Vec<(&'static str, u64)>,
    fields: Map<String, Value>,
}

impl RouterResourceSnapshot {
    /// Takes the snapshot, allowing any optional handle to remain absent: a
    /// test router has no SSU2 transport, and a console constructed before
    /// component wiring has no destination registry.
    pub async fn capture(
        ctx: Option<&RouterContext>,
        netdb: Option<&NetDb>,
        tunnels: Option<&TunnelManager>,
        pools: Option<&crate::tunnel_pool::TunnelPoolManager>,
        destinations: Option<&DestinationRegistry>,
        ssu2: Option<&crate::ssu2::Ssu2Handle>,
    ) -> Self {
        Self::capture_with_pools_snapshot(ctx, netdb, tunnels, pools, destinations, ssu2, None)
            .await
    }

    /// [`Self::capture`] supplied with an already-taken, consistent pool
    /// snapshot, so a caller such as the web console, which also renders
    /// `tunnel_pools[]`, walks the pools a single time.
    pub(crate) async fn capture_with_pools_snapshot(
        ctx: Option<&RouterContext>,
        netdb: Option<&NetDb>,
        tunnels: Option<&TunnelManager>,
        pools: Option<&crate::tunnel_pool::TunnelPoolManager>,
        destinations: Option<&DestinationRegistry>,
        ssu2: Option<&crate::ssu2::Ssu2Handle>,
        pools_snapshot: Option<&crate::tunnel_pool::TunnelPoolsSnapshot>,
    ) -> Self {
        Self::capture_with_cached_inputs(
            ctx,
            netdb,
            tunnels,
            pools,
            destinations,
            ssu2,
            None,
            pools_snapshot,
            None,
            None,
        )
        .await
    }

    /// [`Self::capture`] accepting component snapshots that were already
    /// captured or briefly cached, ensuring `/api/status` acquires each
    /// component lock no more than once.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn capture_with_cached_inputs(
        ctx: Option<&RouterContext>,
        netdb: Option<&NetDb>,
        tunnels: Option<&TunnelManager>,
        pools: Option<&crate::tunnel_pool::TunnelPoolManager>,
        destinations: Option<&DestinationRegistry>,
        ssu2: Option<&crate::ssu2::Ssu2Handle>,
        tunnel_snapshot: Option<&crate::tunnel::TunnelStatusSnapshot>,
        pools_snapshot: Option<&crate::tunnel_pool::TunnelPoolsSnapshot>,
        ssu2_stats: Option<Ssu2ResourceStats>,
        dest_snapshot: Option<&crate::dest::DestinationConsoleSnapshot>,
    ) -> Self {
        let mut snap = Self::default();
        if let Some(n) = netdb {
            snap.router.push(("netdb", n.count().await as u64));
        }
        if let Some(c) = ctx {
            snap.router.push(("sessions", c.session_count().await as u64));
            snap.router.push(("profiles", c.profiles().len().await as u64));
        }
        let (owned_dest, outbox_sampled) = match (dest_snapshot, destinations) {
            (Some(_), _) => (None, true),
            (None, Some(d)) => {
                if i2p_metrics::diag::is_enabled(i2p_metrics::DiagGroup::Streaming) {
                    (Some(d.console_status_snapshot().await), true)
                } else {
                    let (hosted, remotes) = d.hosted_and_remotes_counts().await;
                    (
                        Some(crate::dest::DestinationConsoleSnapshot {
                            hosted,
                            remotes,
                            ..Default::default()
                        }),
                        false,
                    )
                }
            }
            (None, None) => (None, false),
        };
        let dest_view = dest_snapshot.or(owned_dest.as_ref());
        let owned_tunnel = match (tunnel_snapshot, tunnels) {
            (Some(_), _) => None,
            (None, Some(t)) => Some(t.status_snapshot_light().await),
            (None, None) => None,
        };
        let tunnel_view = tunnel_snapshot.or(owned_tunnel.as_ref());
        if let Some(ts) = tunnel_view {
            snap.router.push(("tunnels_out", ts.active_out as u64));
            snap.router.push(("tunnels_in", ts.active_in as u64));
            snap.router.push(("transit", ts.transit_count as u64));
            snap.router.push(("pending", ts.pending_count as u64));
            snap.router.push(("unknown_inbound", ts.unknown_inbound_data));
            snap.router
                .push(("unknown_reply_lease", ts.unknown_reply_lease_hits));
        }
        let (ssu2, ssu2_queue_sampled) = match ssu2_stats {
            Some(stats) => (stats, true),
            None => match ssu2 {
                Some(h) => {
                    let sampled =
                        i2p_metrics::diag::is_enabled(i2p_metrics::DiagGroup::Transport);
                    let q = if sampled {
                        h.send_queue_stats().await
                    } else {
                        Default::default()
                    };
                    (
                        Ssu2ResourceStats {
                            inbound_dropped: h.inbound_dropped() as u64,
                            inbound_unrouted: h.inbound_unrouted() as u64,
                            send_queue_dropped: h.send_queue_dropped() as u64,
                            send_queue_messages: q.messages,
                            send_queue_bytes: q.bytes,
                            send_queue_oldest_ms: q.oldest_age_ms,
                            recv_dropped: h.recv_dropped() as u64,
                            recv_errors: h.recv_errors() as u64,
                        },
                        sampled,
                    )
                }
                None => (Ssu2ResourceStats::default(), false),
            },
        };
        snap.fields = collect_fields(tunnels, tunnel_view, pools, ssu2, pools_snapshot).await;
        snap.fields.insert(
            "ssu2_send_queue_sampled".into(),
            json!(ssu2_queue_sampled),
        );
        // The Streaming outbox is reported as queued, in flight, and awaiting
        // retry. `sampled` distinguishes a real per-destination walk from an
        // intentionally skipped walk when Streaming diagnostics are off.
        let outbox = dest_view.map(|d| d.outbox).unwrap_or_default();
        snap.fields.insert(
            "stream_outbox_state".into(),
            json!({
                "sampled": outbox_sampled,
                "destinations": outbox.destinations,
                "queued_packets": outbox.queued_packets,
                "queued_bytes": outbox.queued_bytes,
                "inflight_packets": outbox.inflight_packets,
                "inflight_bytes": outbox.inflight_bytes,
                "paused_packets": outbox.paused_packets,
                "paused_bytes": outbox.paused_bytes,
                "rejected_packets": outbox.rejected_packets,
                "rejected_bytes": outbox.rejected_bytes,
                "dropped_packets": outbox.dropped_packets,
                "dropped_bytes": outbox.dropped_bytes,
                "oldest_ms": outbox.oldest_age_ms,
            }),
        );
        // Override the process-wide `QueueStat` oldest age only when a real
        // per-destination walk ran; otherwise keep the live `QueueStat` reading
        // from `globals()` rather than clobbering it with `0`.
        if outbox_sampled {
            snap.fields.insert(
                "queue_stream_outbox_oldest_ms".into(),
                json!(outbox.oldest_age_ms),
            );
        }
        // The destination census lives in the `fields` block rather than the
        // `router` series, because the console's capture renders only `fields`,
        // while the five-minute line prints the same keys either way. The keys are
        // always present and zeroed without a registry, so the block's shape does
        // not depend on the build.
        let (hosted, remotes) = dest_view.map(|d| (d.hosted, d.remotes)).unwrap_or((0, 0));
        snap.fields.insert("hosted".into(), json!(hosted));
        snap.fields.insert("remotes".into(), json!(remotes));
        // The first usable tunnel of each direction is reported as uptime at that
        // moment, with `0` meaning none yet. A supplied context owns the
        // per-instance stamps, while the process-wide gauges remain the fallback
        // for callers without one.
        let started = ctx.map(|c| c.started_at_ms()).unwrap_or(0);
        let (first_out, first_in) = match ctx {
            Some(c) => (
                c.tunnel_first_usable_ms(false),
                c.tunnel_first_usable_ms(true),
            ),
            None => (
                i2p_metrics::METRICS.tunnel_first_usable_out_ms.get(),
                i2p_metrics::METRICS.tunnel_first_usable_in_ms.get(),
            ),
        };
        let uptime_at = |stamp: u64| {
            if stamp == 0 || started == 0 {
                0
            } else {
                stamp.saturating_sub(started)
            }
        };
        snap.fields
            .insert("tunnel_first_usable_out_ms".into(), json!(uptime_at(first_out)));
        snap.fields
            .insert("tunnel_first_usable_in_ms".into(), json!(uptime_at(first_in)));
        snap
    }

    /// The `resources` block served by `/api/status`. Every key that existed before
    /// keeps its name and shape, because the JSON contract must not change.
    pub fn to_json(&self) -> Value {
        Value::Object(self.fields.clone())
    }

    /// Emits the five-minute `router resources` line while returning its
    /// payload.
    ///
    /// The payload uses the same captured values that `to_json` serves, so by
    /// construction any field present in the JSON appears in the log, and the drift
    /// that uncovered cannot return. Arrays and nested blocks (`build_cohorts`,
    /// `ecies_decrypt_by_index`, `ttfb`) are serialized as compact JSON. The
    /// periodic caller checks [`RESOURCE_LOG_TARGET`] at INFO before taking the
    /// snapshot; this method nevertheless returns the payload when logging itself
    /// filters the line out.
    pub fn log_resource_line(&self) -> String {
        let mut out = String::new();
        for (k, v) in &self.router {
            out.push_str(k);
            out.push('=');
            out.push_str(&v.to_string());
            out.push(' ');
        }
        for (k, v) in &self.fields {
            out.push_str(k);
            out.push('=');
            out.push_str(&v.to_string());
            out.push(' ');
        }
        let out = out.trim_end().to_string();
        tracing::info!(target: RESOURCE_LOG_TARGET, "router resources {out}");
        out
    }
}

/// Gathers the observable aggregates that require no async lock.
fn globals() -> Map<String, Value> {
    let m = &i2p_metrics::METRICS;
    let now = i2p_metrics::now_ms();
    let app_rx = m.app_rx.snapshot(now);
    let outbox = m.stream_outbox.snapshot(now);
    let tick = m.stream_tick.snapshot();
    let limiter = m.limiter_wait.snapshot();
    let ecies = m.ecies_decrypt.snapshot();
    let syn = m.stream_syn.snapshot();

    let data_wait = m.inbound_data_wait.snapshot();
    let control_wait = m.inbound_control_wait.snapshot();
    let client_wait = m.inbound_client_wait.snapshot();

    let mut out = Map::new();
    // Socket-visible I2P traffic includes SSU2 and NTCP2 framing but not OS IP,
    // TCP, or UDP headers and not TCP retransmissions, so it cannot be compared
    // directly with OS interface counters. The payload totals live in the bandwidth
    // endpoint's own series.
    let wire = m.wire_snapshot();
    out.insert("wire_in_bytes".into(), json!(wire.total_in_bytes()));
    out.insert("wire_out_bytes".into(), json!(wire.total_out_bytes()));
    out.insert("wire_ssu2_in_bytes".into(), json!(wire.ssu2_in_bytes));
    out.insert("wire_ssu2_out_bytes".into(), json!(wire.ssu2_out_bytes));
    out.insert("wire_ssu2_in_packets".into(), json!(wire.ssu2_in_packets));
    out.insert(
        "wire_ssu2_out_packets".into(),
        json!(wire.ssu2_out_packets),
    );
    out.insert("wire_ntcp2_in_bytes".into(), json!(wire.ntcp2_in_bytes));
    out.insert("wire_ntcp2_out_bytes".into(), json!(wire.ntcp2_out_bytes));
    out.insert("wire_ntcp2_in_frames".into(), json!(wire.ntcp2_in_frames));
    out.insert(
        "wire_ntcp2_out_frames".into(),
        json!(wire.ntcp2_out_frames),
    );
    out.insert(
        "router_inbound_dropped".into(),
        json!(m.router_inbound_dropped.get()),
    );
    // The dispatch planes: a data-plane drop means a lost tunnel cell, a
    // control-plane drop means a lost NetDB, build, or garlic message, and a wait
    // records the queue age observed by a worker. Separating them turns the vague
    // alarm of saturated dispatch lanes into the concrete question of which handler
    // is stuck.
    out.insert(
        "inbound_dispatch".into(),
        json!({
            "data": {
                "dropped": m.router_inbound_dropped_data.get(),
                "wait_count": data_wait.count,
                "wait_mean_us": data_wait.mean_us(),
                "wait_max_us": data_wait.max_us,
            },
            "control": {
                "dropped": m.router_inbound_dropped_control.get(),
                "wait_count": control_wait.count,
                "wait_mean_us": control_wait.mean_us(),
                "wait_max_us": control_wait.max_us,
            },
            "client_local": {
                "dropped": m.router_inbound_dropped_client.get(),
                "wait_count": client_wait.count,
                "wait_mean_us": client_wait.mean_us(),
                "wait_max_us": client_wait.max_us,
            },
        }),
    );

    // Queue depth alone is ambiguous; the age of the oldest element is what reveals
    // whether the consumer is stuck.
    out.insert("queue_app_rx_items".into(), json!(app_rx.items));
    out.insert("queue_app_rx_bytes".into(), json!(app_rx.bytes));
    out.insert(
        "queue_app_rx_oldest_ms".into(),
        json!(app_rx.oldest_age_ms),
    );
    out.insert("queue_app_rx_max_items".into(), json!(app_rx.max_items));
    out.insert("app_rx_dropped".into(), json!(m.app_rx_dropped.get()));
    out.insert("app_rx_overflow".into(), json!(m.app_rx_overflow.get()));
    out.insert(
        "i2cp_send_rejected".into(),
        json!(m.i2cp_send_rejected.get()),
    );
    out.insert(
        "datagram_send_rejected".into(),
        json!(m.datagram_send_rejected.get()),
    );
    out.insert("queue_stream_outbox_items".into(), json!(outbox.items));
    out.insert("queue_stream_outbox_bytes".into(), json!(outbox.bytes));
    out.insert(
        "queue_stream_outbox_oldest_ms".into(),
        json!(outbox.oldest_age_ms),
    );
    out.insert(
        "queue_stream_outbox_max_items".into(),
        json!(outbox.max_items),
    );
    out.insert(
        "stream_outbox_dropped".into(),
        json!(m.stream_outbox_dropped.get()),
    );

    out.insert("streams_live".into(), json!(m.streams_live.get()));
    out.insert(
        "streams_closed_reaped".into(),
        json!(m.streams_closed_reaped.get()),
    );
    out.insert(
        "stream_send_pending_items".into(),
        json!(m.stream_send_pending_items.get()),
    );
    out.insert(
        "stream_send_pending_bytes".into(),
        json!(m.stream_send_pending_bytes.get()),
    );
    out.insert(
        "stream_send_pending_oldest_ms".into(),
        json!(m.stream_send_pending_oldest_ms.get()),
    );
    out.insert(
        "stream_receive_pending_items".into(),
        json!(m.stream_receive_pending_items.get()),
    );
    out.insert(
        "stream_receive_pending_bytes".into(),
        json!(m.stream_receive_pending_bytes.get()),
    );
    out.insert(
        "stream_receive_pending_oldest_ms".into(),
        json!(m.stream_receive_pending_oldest_ms.get()),
    );

    out.insert(
        "stream_tick".into(),
        json!({
            "count": tick.count,
            "last_us": tick.last_us,
            "max_us": tick.max_us,
            "total_us": tick.total_us,
        }),
    );
    out.insert(
        "limiter_wait".into(),
        json!({
            "count": limiter.count,
            "last_us": limiter.last_us,
            "max_us": limiter.max_us,
            "total_us": limiter.total_us,
            "mean_us": limiter.mean_us(),
        }),
    );
    // The combined figure above cannot tell which side was blocked, whereas the two
    // figures below can; the combined key remains for compatibility.
    out.insert(
        "limiter_wait_in".into(),
        stage(m.limiter_wait_in.snapshot()),
    );
    out.insert(
        "limiter_wait_out".into(),
        stage(m.limiter_wait_out.snapshot()),
    );
    // Outbound pacing is split into the three traffic classes, together with the
    // transit hold and refund counters that had been accumulating unseen.
    out.insert(
        "limiter_wait_out_build".into(),
        tail(m.limiter_wait_out_build.snapshot()),
    );
    out.insert(
        "limiter_wait_out_local".into(),
        tail(m.limiter_wait_out_local.snapshot()),
    );
    out.insert(
        "limiter_wait_out_transit".into(),
        tail(m.limiter_wait_out_transit.snapshot()),
    );
    out.insert("forward_hold".into(), tail(m.forward_hold.snapshot()));
    out.insert("limiter_refunds".into(), json!(m.limiter_refunds.get()));
    out.insert(
        "limiter_refunded_bytes".into(),
        json!(m.limiter_refunded_bytes.get()),
    );
    out.insert(
        "ecies_decrypt".into(),
        json!({
            "count": ecies.count,
            "last_us": ecies.last_us,
            "max_us": ecies.max_us,
            "total_us": ecies.total_us,
            "failures": m.ecies_decrypt_failures.get(),
        }),
    );
    let buckets: Vec<Value> = m
        .ecies_by_index
        .iter()
        .map(|d| {
            let s = d.snapshot();
            json!({
                "count": s.count,
                "last_us": s.last_us,
                "max_us": s.max_us,
                "total_us": s.total_us,
            })
        })
        .collect();
    out.insert("ecies_decrypt_by_index".into(), Value::Array(buckets));

    out.insert(
        "stream_syn".into(),
        json!({
            "count": syn.count,
            "last_ms": syn.last_us / 1000,
            "max_ms": syn.max_us / 1000,
            "mean_ms": syn.mean_us() / 1000,
        }),
    );

    // TTFB stages in the order a request traverses them, followed by the end-to-end
    // figure that also includes resolve, gate queueing, and cold-probe waits.
    out.insert(
        "ttfb".into(),
        json!({
            "resolve": stage(m.http_resolve.snapshot()),
            "gate": stage(m.http_gate.snapshot()),
            "dial": stage(m.http_dial.snapshot()),
            "first_byte": stage(m.http_first_byte.snapshot()),
            "total": stage(m.http_ttfb_total.snapshot()),
        }),
    );

    // Fixed-bucket tails: a mean cannot distinguish a 3-second p95 from a single
    // 30-second outlier, and a queue's age vanishes the moment it empties. The
    // older keys above retain their shape, while these keys are additive.
    out.insert(
        "latency".into(),
        json!({
            "ttfb_total": tail(m.http_ttfb_total_hist.snapshot()),
            "ttfb_first_byte": tail(m.http_first_byte_hist.snapshot()),
            "body_complete": tail(m.http_body.snapshot()),
            "handshake": tail(m.stream_syn_hist.snapshot()),
            "app_rx_wait": tail(m.app_rx_wait.snapshot()),
            "app_rx_handle": tail(m.app_rx_handle.snapshot()),
            "outbox_wait": tail(m.stream_outbox_wait.snapshot()),
        }),
    );
    // Request outcomes, separate from their durations. The `running` value is the
    // exact gauge of requests inside the proxy rather than a subtraction of the
    // three terminal counters, because early exits and cancelled tasks never
    // increment them. The stage fields are the live RAII counters of the active
    // HTTP proxy.
    let stages = i2p_client::activity::global_http_request_snapshot();
    out.insert(
        "http_requests".into(),
        json!({
            "started": m.http_requests_started.get(),
            "completed": m.http_requests_completed.get(),
            "timeout": m.http_requests_timeout.get(),
            "failed": m.http_requests_failed.get(),
            "running": m.http_requests_active.get(),
            "resolve_active": stages.resolve_active,
            "resolve_oldest_ms": stages.resolve_oldest_ms,
            "gate_waiters": stages.gate_waiters,
            "gate_oldest_ms": stages.gate_oldest_ms,
            "dial_active": stages.dial_active,
            "dial_oldest_ms": stages.dial_oldest_ms,
            "transfer_active": stages.transfer_active,
            "transfer_oldest_ms": stages.transfer_oldest_ms,
            "gate_rejected": stages.gate_rejected,
        }),
    );

    // Counts answered requests that ended at the framed end of the response body
    // rather than at the origin's FIN or the idle budget. Comparing this with
    // `answered` reveals what the early release spared from the per-destination
    // slot hold time.
    out.insert(
        "http_framing".into(),
        json!({
            "answered": m.http_first_byte.snapshot().count,
            "framed_complete": m.http_framed_complete.get(),
        }),
    );

    // HTTP keep-alive stream reuse: the ratio of `reused` to `answered` gives the
    // share of requests that avoided the SYN round trip.
    out.insert(
        "http_keepalive".into(),
        json!({
            "reused": m.http_stream_reused.get(),
            "pooled": m.http_stream_pooled.get(),
            "stale": m.http_stream_stale.get(),
        }),
    );

    // Requested and actually selected chain lengths. Summed hops give the mean,
    // `short_chains` gives the share of shortened builds, and `by_length[i]` gives
    // how many chains went out with `i + 1` hops, with `[4]` standing for 5 or
    // more.
    let by_length: Vec<u64> = m.tunnel_len_hist.iter().map(|c| c.get()).collect();
    out.insert(
        "tunnel_chains".into(),
        json!({
            "requested_hops": m.tunnel_len_requested.get(),
            "actual_hops": m.tunnel_len_actual.get(),
            "short_chains": m.tunnel_len_short.get(),
            "by_length": by_length,
            "strict_deferred": m.tunnel_strict_deferred.get(),
        }),
    );

    out
}

pub(crate) fn stage(s: i2p_metrics::DurationSnapshot) -> Value {
    json!({
        "count": s.count,
        "last_us": s.last_us,
        "max_us": s.max_us,
        "total_us": s.total_us,
        "mean_us": s.mean_us(),
    })
}

/// Fixed-bucket tail of one histogram: the quantiles that a
/// [`i2p_metrics::DurationStat`] cannot provide, accompanied by the sample count so
/// that an empty histogram reads as "no data" rather than "0 ms". The real observed
/// maximum and the open-upper-bucket marker keep a `> 60 s` value from looking like
/// an ordinary 600 s measurement.
pub(crate) fn tail(s: i2p_metrics::LatencySnapshot) -> Value {
    json!({
        "count": s.count,
        "p50_ms": s.quantile_ms(0.50),
        "p95_ms": s.quantile_ms(0.95),
        "p99_ms": s.quantile_ms(0.99),
        "max_ms": s.max_ms,
        "max_us": s.max_us,
        "overflow": s.overflow,
        "open_upper": s.open_upper,
        "p50_open_upper": s.quantile_upper_open(0.50),
        "p95_open_upper": s.quantile_upper_open(0.95),
        "p99_open_upper": s.quantile_upper_open(0.99),
    })
}

/// Build-reply matching and build cohorts.
fn build_fields(ts: &crate::tunnel::TunnelStatusSnapshot) -> Map<String, Value> {
    let mut out = Map::new();
    let mut rows = Vec::new();
    for (dir, inbound) in ts.build_cohorts.iter().zip([false, true]) {
        for (cohort, long_format) in dir.iter().zip([true, false]) {
            rows.push(json!({
                "direction": if inbound { "in" } else { "out" },
                "format": if long_format { "long" } else { "short" },
                "started": cohort.started,
                "accepted": cohort.accepted,
                "explicit_reject": cohort.explicit_reject,
                "unwind_failed": cohort.unwind_failed,
                "expired": cohort.expired,
                "in_flight": cohort.in_flight(),
            }));
        }
    }
    out.insert("build_cohorts".into(), Value::Array(rows));
    // The attempt lifecycle, so that "queued for a dial", "handed to a transport",
    // and "answered" no longer collapse into the same indistinct state.
    let life = ts.build_lifecycle;
    out.insert("build_reserved".into(), json!(life.reserved));
    out.insert("build_queued".into(), json!(life.queued));
    out.insert("build_handed_to_transport".into(), json!(life.handed_to_transport));
    out.insert("build_reply_received".into(), json!(life.reply_received));
    out.insert("build_expired".into(), json!(life.expired));
    out.insert("build_send_failed".into(), json!(life.send_failed));
    out.insert("build_match_by_id".into(), json!(ts.build_match_by_id));
    out.insert("build_match_by_aead".into(), json!(ts.build_match_by_aead));
    out
}

/// The aggregate of the "usable vs listed" tunnel split across all pools. A
/// caller that already holds a consistent pool snapshot, such as the web
/// console, supplies it so that the pools are traversed only once.
async fn pool_fields(
    tunnels: Option<&TunnelManager>,
    tunnel_snapshot: Option<&crate::tunnel::TunnelStatusSnapshot>,
    pools: &crate::tunnel_pool::TunnelPoolManager,
    pools_snapshot: Option<&crate::tunnel_pool::TunnelPoolsSnapshot>,
) -> Map<String, Value> {
    let computed;
    let snapshot = match pools_snapshot {
        Some(s) => s,
        None => {
            computed = if let Some(est) = tunnel_snapshot.and_then(|ts| ts.established.as_ref()) {
                pools
                    .usable_snapshot_from_established(Some(est), i2p_metrics::now_ms())
                    .await
            } else {
                pools.usable_snapshot(tunnels, i2p_metrics::now_ms()).await
            };
            &computed
        }
    };
    let mut out = Map::new();
    out.insert("tunnels_usable_out".into(), json!(snapshot.usable_out));
    out.insert("tunnels_usable_in".into(), json!(snapshot.usable_in));
    out
}

/// SSU2 drop counters together with the aggregate backlog of the send queue.
fn ssu2_fields(stats: Ssu2ResourceStats) -> Map<String, Value> {
    let mut out = Map::new();
    out.insert("ssu2_inbound_dropped".into(), json!(stats.inbound_dropped));
    out.insert("ssu2_inbound_unrouted".into(), json!(stats.inbound_unrouted));
    out.insert(
        "ssu2_send_queue_dropped".into(),
        json!(stats.send_queue_dropped),
    );
    out.insert(
        "ssu2_send_queue_messages".into(),
        json!(stats.send_queue_messages),
    );
    out.insert("ssu2_send_queue_bytes".into(), json!(stats.send_queue_bytes));
    out.insert(
        "ssu2_send_queue_oldest_ms".into(),
        json!(stats.send_queue_oldest_ms),
    );
    out.insert("ssu2_recv_dropped".into(), json!(stats.recv_dropped));
    out.insert("ssu2_recv_errors".into(), json!(stats.recv_errors));
    out
}

/// NTCP2 inbound drops and handshake or frame failures, placed beside the
/// hybrid-marker counters that were already published. Because the values come from
/// process-wide statics, the field set remains identical whether or not the
/// transport is running.
fn ntcp2_fields() -> Map<String, Value> {
    let (inbound_dropped, handshake_errors, framing_errors) =
        i2p_transport_ntcp2::error_counts();
    let mut out = Map::new();
    out.insert("ntcp2_inbound_dropped".into(), json!(inbound_dropped));
    out.insert("ntcp2_handshake_errors".into(), json!(handshake_errors));
    out.insert("ntcp2_framing_errors".into(), json!(framing_errors));
    out
}

/// The complete `resources` block, in which absent managers contribute only
/// zeros or nothing at all.
async fn collect_fields(
    tunnels: Option<&TunnelManager>,
    tunnel_snapshot: Option<&crate::tunnel::TunnelStatusSnapshot>,
    pools: Option<&crate::tunnel_pool::TunnelPoolManager>,
    ssu2: Ssu2ResourceStats,
    pools_snapshot: Option<&crate::tunnel_pool::TunnelPoolsSnapshot>,
) -> Map<String, Value> {
    let mut out = globals();

    // The comparison sets RSS beside the live heap to separate a leak from
    // allocator retention. The source and peak pair keeps platforms whose only
    // reading is a high-water mark (`getrusage.ru_maxrss`) from looking like
    // current RSS.
    let memory = crate::process_memory();
    let (big_live, big_peak) = crate::heap::big_bytes();
    out.insert(
        "rss_mb".into(),
        json!(memory.rss.map(|b| b / (1024 * 1024))),
    );
    out.insert(
        "commit_mb".into(),
        json!(memory.commit.map(|b| b / (1024 * 1024))),
    );
    out.insert("rss_is_peak".into(), json!(memory.rss_is_peak));
    out.insert("rss_source".into(), json!(memory.rss_source));
    out.insert("rss_source_unit".into(), json!(memory.rss_native_unit));
    out.insert(
        "heap_tracking_enabled".into(),
        json!(cfg!(feature = "heap-tracking")),
    );
    out.insert("heap_peak_sampled".into(), json!(true));
    out.insert(
        "heap_mb".into(),
        if cfg!(feature = "heap-tracking") {
            json!(crate::heap::live_bytes() as u64 / (1024 * 1024))
        } else {
            serde_json::Value::Null
        },
    );
    out.insert(
        "peak_mb".into(),
        if cfg!(feature = "heap-tracking") {
            json!(crate::heap::peak_bytes() as u64 / (1024 * 1024))
        } else {
            serde_json::Value::Null
        },
    );
    out.insert(
        "big_live_mb".into(),
        if cfg!(feature = "heap-tracking") {
            json!(big_live as u64 / (1024 * 1024))
        } else {
            serde_json::Value::Null
        },
    );
    out.insert(
        "big_peak_mb".into(),
        if cfg!(feature = "heap-tracking") {
            json!(big_peak as u64 / (1024 * 1024))
        } else {
            serde_json::Value::Null
        },
    );

    // The counters recognize that a falling pool depth may mean a repair problem or
    // a removal problem, and `tunnels_out` alone cannot say which; the counters
    // below split it by side and by reason.
    let loss = tunnel_snapshot.map(|ts| ts.loss).unwrap_or_default();
    out.insert("builds_started".into(), json!(loss.builds_started));
    out.insert("builds_succeeded".into(), json!(loss.builds_succeeded));
    out.insert("builds_ok_out".into(), json!(loss.builds_ok_out));
    out.insert(
        "builds_ok_in".into(),
        json!(loss.builds_succeeded.saturating_sub(loss.builds_ok_out)),
    );
    out.insert("out_expired".into(), json!(loss.out_expired));
    out.insert("out_test_failed".into(), json!(loss.out_test_failed));
    out.insert("out_suspect".into(), json!(loss.out_send_suspect));
    out.insert("in_expired".into(), json!(loss.in_expired));
    out.insert("in_dead".into(), json!(loss.in_dead));
    out.insert("in_test_failed".into(), json!(loss.in_test_failed));
    out.insert("skip_no_reply".into(), json!(loss.build_skipped_no_reply));
    out.insert("reply_borrowed".into(), json!(loss.build_reply_borrowed));
    out.insert("builds_wrapped".into(), json!(loss.builds_wrapped));
    out.insert("builds_no_wrapper".into(), json!(loss.builds_no_wrapper));
    out.insert(
        "transit_accepted".into(),
        json!(loss.transit_builds_accepted),
    );
    out.insert("transit_no_hop".into(), json!(loss.transit_builds_no_hop));
    out.insert(
        "transit_no_reply".into(),
        json!(loss.transit_builds_no_reply),
    );
    out.insert("pin_reuse".into(), json!(loss.out_pin_reuse));
    out.insert("pin_reselect".into(), json!(loss.out_pin_reselect));
    // Aggregate outbound short-build counters divided by reply path kind. These are
    // aggregate numbers only, with no pool hashes, tags, or keys.
    for (prefix, stats) in [
        ("short_reply_own_client", loss.short_reply_own_client),
        (
            "short_reply_borrowed_exploratory",
            loss.short_reply_borrowed_exploratory,
        ),
        ("short_reply_local_zero_hop", loss.short_reply_local_zero_hop),
    ] {
        out.insert(format!("{prefix}_started"), json!(stats.started));
        out.insert(format!("{prefix}_opened"), json!(stats.opened));
        out.insert(format!("{prefix}_accepted"), json!(stats.accepted));
        out.insert(format!("{prefix}_expired"), json!(stats.expired));
    }
    out.insert("suspects".into(), json!(loss.suspects));
    out.insert("pending_out".into(), json!(loss.pending_out));
    out.insert("pending_in".into(), json!(loss.pending_in));

    out.insert(
        "netdb_refresh_req".into(),
        json!(crate::NETDB_REFRESH_REQUESTS.load(std::sync::atomic::Ordering::Relaxed)),
    );
    out.insert(
        "netdb_refresh_stale".into(),
        json!(crate::NETDB_REFRESH_STALE_LAST.load(std::sync::atomic::Ordering::Relaxed)),
    );
    let (classic_after_marker, no_hypothesis) =
        i2p_transport_ntcp2::hybrid_marker_fallback_counts();
    out.insert(
        "ntcp2_classic_after_marker".into(),
        json!(classic_after_marker),
    );
    out.insert("ntcp2_no_hypothesis".into(), json!(no_hypothesis));
    for (k, v) in ntcp2_fields() {
        out.insert(k, v);
    }
    out.insert(
        "build_limit".into(),
        json!(crate::tunnel_pool::BUILD_CONCURRENCY_LIMIT
            .load(std::sync::atomic::Ordering::Relaxed)),
    );
    let age_buckets = [
        crate::NETDB_AGE_BUCKETS[0].load(std::sync::atomic::Ordering::Relaxed),
        crate::NETDB_AGE_BUCKETS[1].load(std::sync::atomic::Ordering::Relaxed),
        crate::NETDB_AGE_BUCKETS[2].load(std::sync::atomic::Ordering::Relaxed),
        crate::NETDB_AGE_BUCKETS[3].load(std::sync::atomic::Ordering::Relaxed),
    ];
    for (key, value) in ["netdb_age_lt1h", "netdb_age_1_2h", "netdb_age_2_6h", "netdb_age_gt6h"]
        .into_iter()
        .zip(age_buckets)
    {
        out.insert(key.into(), json!(value));
    }

    for (k, v) in ssu2_fields(ssu2) {
        out.insert(k, v);
    }
    out.insert(
        "diagnostics_flags".into(),
        json!(i2p_metrics::diag::flags()),
    );
    #[cfg(feature = "spec-tunnels")]
    if let Some(t) = tunnels {
        // Walking all 32 `ForwardQueue` shards is deferred to on-demand diagnostics
        // (`GET /api/diagnostics?include_state=forward_queue` or when `transit` is enabled);
        // the default `/api/status` path reads lock-free occupancy only.
        if i2p_metrics::diag::is_enabled(i2p_metrics::DiagGroup::Transit) {
            let fq = t.forward_queue_stats();
            out.insert(
                "forward_queue".into(),
                json!({
                    "peers": fq.peers,
                    "items": fq.items,
                    "bytes": fq.bytes,
                    "dropped": i2p_metrics::METRICS.forward_dropped.get(),
                    "oldest_age_ms": fq.oldest_age_ms,
                    "max_items": fq.max_items,
                    "max_bytes": fq.max_bytes,
                    "enqueued": fq.enqueued,
                    "forwarded": fq.forwarded,
                    "dial_queued": fq.dial_queued,
                    "refused_full": fq.refused_full,
                    "refused_full_peer": fq.refused_full_peer,
                    "refused_full_total": fq.refused_full_total,
                    "refused_full_bytes": fq.refused_full_bytes,
                    "refused_send": fq.refused_send,
                    "dropped_expired": fq.dropped_expired,
                    "dropped_stale": fq.dropped_stale,
                    "dropped_backlogged": fq.dropped_backlogged,
                    "dropped_backlogged_channel": fq.dropped_backlogged_channel,
                    "dropped_backlogged_probe": fq.dropped_backlogged_probe,
                    "dropped_backlogged_ntcp2_in": fq.dropped_backlogged_ntcp2_in,
                    "dropped_backlogged_ntcp2_out": fq.dropped_backlogged_ntcp2_out,
                    "dropped_backlogged_ssu2": fq.dropped_backlogged_ssu2,
                }),
            );
        } else {
            let (items, bytes) = t.forward_queue_level();
            out.insert(
                "forward_queue".into(),
                json!({
                    "items": items,
                    "bytes": bytes,
                    "dropped": i2p_metrics::METRICS.forward_dropped.get(),
                }),
            );
        }
    }
    if let Some(ts) = tunnel_snapshot {
        for (k, v) in build_fields(ts) {
            out.insert(k, v);
        }
    }
    if let Some(p) = pools {
        for (k, v) in pool_fields(tunnels, tunnel_snapshot, p, pools_snapshot).await {
            out.insert(k, v);
        }
    }
    out
}

#[cfg(test)]
mod tests;
