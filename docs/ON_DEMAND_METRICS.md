# Diagnostics Subsystem and HTTP API (`i2p-rust`)

This reference documents the diagnostics subsystem built into the `i2p-rust` router: its four-tier telemetry model, measurement-window semantics, web console HTTP API, the **On-Demand Diagnostics** interface, cross-platform behavior across **Windows, FreeBSD, and Linux**, and the underlying Rust module map.

---

## 1. Observability Model and Guarantees

Rather than forcing an all-or-nothing trade-off between silent production binaries and chatty profiling builds, `i2p-rust` divides its telemetry into four distinct categories. Steady-state hot paths pay no tax in clocks, mutexes, or contended atomics—costs that would otherwise compound at floodfill scale—yet operators retain both post-mortem visibility into past degradation and live, fine-grained profiling on demand, without restarting the router.

| Category | Mode | Purpose |
|---|---|---|
| **1. Operational state** | `always-on` | Fields and counters that govern router algorithms (timeouts, congestion control, queue TTLs, dead-tunnel detection, pool liveness). Never gated or reset. |
| **2. Baseline observability** | `always-on` | Core traffic counters, router status, OS memory readings, and **aggregated cold-path loss/error counters**. Always exposed through `/api/status`, SSE, and the 5-minute resource log, even while diagnostics remain dormant. |
| **3. Detailed state (pull on-demand)** | `GET`-only (no `POST enable`) | Snapshots that require lock acquisitions or table walks (`ForwardQueue`, `NetDb`, SSU2, Streaming, peer profiles, tunnel aggregates). Never touched on the hot path and deliberately kept out of the 3-second `/api/status` and SSE cadence. |
| **4. Profiling (opt-in)** | Enabled via `POST` + independent monotonic TTL | Timers (`Instant::now()`), latency histograms (`LatencyHist`, `DurationStat`), granular failure breakdowns, and high-frequency diagnostic counters. |

### Core Guarantees

1. **Zero steady-state overhead:** all nine Category 4 groups start disabled (`DIAG_FLAGS == 0`). Every hot-path probe reduces to a single `DIAG_FLAGS.load(Ordering::Relaxed)`—no clock reads, no locks, and no atomic writes that would otherwise dirty shared cache lines.
2. **Strict diagnostic anonymity:** `/api/diagnostics`, `/api/diagnostics/export`, and `/api/transit/diagnostics` emit aggregate numeric metrics alone. They **never** disclose IP addresses (`egress_ip`), network interface names (`interface_name`), peer or destination hashes, `tunnel_id` values, client pool identifiers (`pool`), `.i2p` hostnames, or private keys. Per-tunnel tables intended solely for local operator inspection live apart on `GET /api/tunnels`.
3. **Behavioral neutrality:** toggling, expiring, or resetting any diagnostic group will never alter a timeout, queue cap, congestion threshold, or I2P wire format.
4. **Category 1 invariants (permanently active):** `ForwardItem::enqueued` (`FORWARD_HOLD_MAX_MS`), `ForwardQueue::occupancy()`, `OutboundPacket::enqueued_ms` (`MAX_OUTBOX_TTL_MS`), `DestinationAppMessage::enqueued_ms` (`app_rx` head age), `InboundTunnel::delivered_msgs`, `OutboundTunnel::send_failed`, `Ssu2Transport::tick_count`, `streams_live`, balanced `QueueStat` trackers, and active-operation `Gauge`s.

---

## 2. Measurement Window Lifecycle

Every one of the nine profiling groups (`DiagGroup`) carries its own lifecycle state:

```json
{
  "enabled": true,
  "ttl_remaining_secs": 3540,
  "generation": 2,
  "window_started_ms": 1797600000000
}
```

- **`enabled`** — indicates whether the group is logically active.
- **`ttl_remaining_secs`** — seconds remaining before automatic shutdown, tracked against the process-local monotonic clock (`std::time::Instant`) so an NTP step could never truncate or extend a window; `0` signifies either a disabled group or an unbounded run (`ttl_secs: 0`).
- **`generation`** — monotonically increasing window number (`0` before the group has ever been enabled or reset; `1` upon its first activation; incremented by `1` on every `reset`).
- **`window_started_ms`** — wall-clock timestamp (ms since Unix epoch) marking the start of the current window.

### Lifecycle Semantics

- **Before first measurement (`generation == 0`):** explicitly querying a dormant group (`groups=all` or by name) yields `{"measured": false}` rather than presenting lifetime monotonic counters as though they belonged to a bounded window.
- **Automatic freeze on close:** whether a group closes through an explicit `disable` or expires via its TTL (driven by the 1 Hz background maintenance tick as well as every `GET`/`POST /api/diagnostics`), the router **freezes** its final snapshot (`frozen`). Traffic arriving after shutdown cannot perturb that snapshot, ensuring operators can always collect the completed measurement after the fact.
- **Resuming without `reset`:** re-enabling a previously closed group continues cleanly from its frozen totals while **excluding everything that transpired during the idle gap**, rebasing the underlying monotonic counters before reopening.
- **Reset (`reset`):**
  - Clears isolated Category 4 primitives (`DurationStat`, `LatencyHist`, `ForwardDiagCounters`, `TransitPendingStats`, `DialDispatcherStats`, breakdown counters) and re-anchors baselines for shared monotonic counters (`Direction::calls`, `TunnelManager` build/loss counters, `FloodfillStats`, `NETDB_REFRESH_REQUESTS`, `ntcp2`/`ssu2` error counters) so 5-minute periodic delta reporters remain undisturbed.
  - Resetting an already disabled group immediately commits a coherent zeroed frozen snapshot (while keeping lifetime high-water marks such as `out_max_msg_bytes_uptime` intact).
  - Resetting an active group preserves its remaining TTL.
- **Epoch isolation (`active_epoch` + `DiagWriteGuard`):**
  - An internal `active_epoch` advances on every `disable`, TTL expiry, and `reset`.
  - Brief synchronous writes execute under `DiagWriteGuard` (paired with Dekker `SeqCst` writer draining on close and pause), whereas long-lived operations and queue waits (`Bandwidth` rate-limited waits, `Streaming` `stream_outbox_wait` / `app_rx_wait` / `app_rx_handle` / `stream_tick` / `stream_syn`, `DispatchLatency`, `ClientProxy`, `Crypto`, `Builds`, `Transit`) check their starting epoch against the current one upon completion. Any wait or packet that began before a `reset`, spanned a `disable -> enable` hiatus, or entered a queue while diagnostics were off would otherwise skew the fresh window—and is cleanly discarded instead.
- **Two-phase cancel-safe transitions:** control transitions (`disable`, `reset`, TTL expiry) perform all `.await` steps under a reversible `DiagPauseGuard` (halting new hot-path writes without touching logical flags or TTLs), then commit every mutation synchronously with zero `.await` points. Should a caller cancel mid-flight, dropping the guard restores the prior state verbatim rather than leaving half-mutated counters behind.

---

## 3. HTTP API

Every mutating route (`POST`) enforces the `X-I2P-CSRF-Token` header (issued by `GET /api/csrf-token`) alongside same-origin checks (`Origin` / `Sec-Fetch-Site`). All `/api/*` responses are served with `Cache-Control: no-store`.

### 3.1. `GET /api/diagnostics`

Returns status metadata for all nine profiling groups, together with any requested Category 4 profiling sections and Category 3 pull-state slices.

**Query parameters (optional):**

| Parameter | Values | Default | Description |
|---|---|---|---|
| `groups` | `enabled`, `all`, `none`, or comma-separated group names (`transit,bandwidth`) | `enabled` | Selects which sections appear under `profiling`. For disabled groups requested via `groups=all` or by name, returns the frozen snapshot of the most recent window (or `{"measured": false}` when `generation == 0`). |
| `include_state` | `none`, `all`, or comma-separated section names (`netdb_age,ssu2_mtu`) | `none` | Selects which pull-state slices to gather under `state`. Leaving this at `none` guarantees that no heavy NetDB, shard, or profile locks are taken. |

**Valid `groups` names:** `transit`, `dispatch_latency`, `bandwidth`, `builds`, `transport`, `streaming`, `client_proxy`, `netdb`, `crypto`.

**Valid `include_state` names:** `forward_queue`, `netdb_age`, `netdb_memory`, `ssu2_send_queue`, `ssu2_mtu`, `streaming_outbox`, `streaming_mtu`, `profiling_summary`, `tunnels`, `dial_dispatcher`.

**Response (`200 OK`):**
```json
{
  "now_ms": 1797600000000,
  "groups": {
    "transit": {
      "enabled": true,
      "ttl_remaining_secs": 3540,
      "generation": 2,
      "window_started_ms": 1797599940000
    },
    "dispatch_latency": {
      "enabled": false,
      "ttl_remaining_secs": 0,
      "generation": 0,
      "window_started_ms": 0
    }
  },
  "state": {
    "netdb_age": { "lt1h": 1200, "1_2h": 850, "2_6h": 410, "gt6h": 95 }
  },
  "profiling": {
    "transit": {
      "forward_hold": { "count": 48210, "p50_ms": 1, "p95_ms": 5, "p99_ms": 20, "max_ms": 84, "max_us": 84120, "overflow": 0, "open_upper": false, "p50_open_upper": false, "p95_open_upper": false, "p99_open_upper": false },
      "forward_diagnostics": { "...": 0 },
      "transit_dial_queue": { "...": 0 },
      "dial_dispatcher": { "...": 0 }
    }
  }
}
```

**Errors (`400 Bad Request`):** an unrecognized group in `groups` or an unknown slice in `include_state` returns `{"ok": false, "error": "..."}`.

---

### 3.2. `POST /api/diagnostics`

Enables, disables, and resets Category 4 profiling groups, assigning independent TTLs to any groups being enabled.

**Request body (JSON object; at least one of `enable`, `disable`, or `reset` must be present):**
```json
{
  "enable": ["transit", "dispatch_latency"],
  "disable": ["crypto"],
  "reset": ["transit"],
  "ttl_secs": 3600
}
```

**Field and validation rules:**
- `enable`: array of group names or `"all"` (an empty array is a no-op).
- `disable`: array of group names or `"all"`. Specifying the same group in both `enable` and `disable` is rejected (`400 Bad Request`).
- `reset`:
  - `true` — resets every group listed in `enable`, or (when `enable` is omitted) every currently active group outside `disable`;
  - `false` — no reset;
  - array of group names or `"all"` — resets the named groups, even if they are currently disabled.
- `ttl_secs`: optional integer within `0..=86400` (defaults to `3600` s = 1 hour; `0` disables automatic expiration). Applies **exclusively** to groups in `enable`, leaving the remaining lifetimes of unrelated active groups undisturbed.
- **All-or-nothing validation:** the entire JSON payload, field types, group names, and `ttl_secs` bounds are checked before any flag, deadline, or counter is touched. Invalid input yields `400 Bad Request` (`{"ok": false, "error": "..."}`) with zero side effects.

**Response (`200 OK`):**
```json
{
  "ok": true,
  "now_ms": 1797600000000,
  "groups": {
    "transit": {
      "enabled": true,
      "ttl_remaining_secs": 3600,
      "generation": 2,
      "window_started_ms": 1797600000000
    }
  }
}
```

---

### 3.3. `GET /api/diagnostics/export`

Assembles a self-contained, anonymous diagnostic bundle for offline triage (offered in the web console as `i2p-router-diagnostics.json`).

**Response structure (`200 OK`):**
```json
{
  "bundle_version": 1,
  "generated_ms": 1797600000000,
  "router": { "version": "...", "status": "...", "...": "..." },
  "resources": { "...": "..." },
  "diagnostics": {
    "now_ms": 1797600000000,
    "groups": { "...": {} },
    "state": { "...": {} },
    "profiling": { "...": {} }
  },
  "tunnels": {
    "pools": [ { "...": "..." } ],
    "profiling": { "...": "..." }
  },
  "logs": {
    "capacity": 2000,
    "count": 200,
    "total_recorded": 5432,
    "records": [ { "...": "..." } ]
  }
}
```

- The `diagnostics` section is populated via `GET /api/diagnostics?groups=all&include_state=all` without activating any dormant group.
- Client destination hashes (`id`) are stripped from `tunnels.pools`; private keys, IP addresses, and tunnel IDs never enter the bundle.

---

### 3.4. Compatible Transit Diagnostics API (`/api/transit/diagnostics`)

`GET /api/transit/diagnostics` and `POST /api/transit/diagnostics` route through the same `diag_control_lock` controller and window store as `/api/diagnostics`, preserving full backwards compatibility as an alias for the `transit` group.

#### `POST /api/transit/diagnostics`
Request body (both fields are optional booleans; malformed JSON or wrong types return `400 Bad Request` with no partial state changes):
```json
{
  "enabled": true,
  "reset": true
}
```
Enabling through this alias configures `ttl_secs = 0` (no auto-disable). Response (`200 OK`):
```json
{
  "ok": true,
  "enabled": true
}
```

#### `GET /api/transit/diagnostics`
Returns the `transit` toggle state, a `forward_queue` snapshot, and the three transit diagnostic blocks (live while `enabled: true`, frozen while `enabled: false`):
```json
{
  "enabled": true,
  "now_ms": 1797600000000,
  "forward_queue": { "...": 0 },
  "forward_diagnostics": { "...": 0 },
  "transit_dial_queue": { "...": 0 },
  "dial_dispatcher": { "...": 0 }
}
```

---

### 3.5. Local Tunnels Endpoint (`GET /api/tunnels`)

Serves per-tunnel inbound and outbound rows owned by the local router for the web console's **Tunnels** tab:
```json
{
  "inbound_tunnels": [
    {
      "id": 12,
      "tunnel_id": 123456789,
      "pool": "<base64>",
      "age_secs": 180,
      "received_msgs": 42,
      "delivered_msgs": 42,
      "received_kb": 64,
      "suspect": false,
      "test_failures": 0,
      "allocated_bw_kbps": 128
    }
  ],
  "outbound_tunnels": [
    {
      "id": 13,
      "pool": "<base64>",
      "age_secs": 180,
      "sent_msgs": 39,
      "send_failed": 0,
      "suspect": false,
      "allocated_bw_kbps": 128
    }
  ]
}
```

Separating this route from `/api/diagnostics` and `/api/status` serves two ends at once: the **Tunnels** tab fetches rows lazily only when opened, while diagnostic snapshots remain strictly aggregate and identifier-free.

---

### 3.6. Steady-State `GET /api/status` and SSE (`/api/events`) Behavior

To keep the 3-second console heartbeat lean, `/api/status` bypasses expensive lock walks whenever the corresponding diagnostic groups are turned off:

- **Omitted detail blocks are signalled explicitly rather than masquerading as zeroes:**
  - `profiling_sampled: false` (while both `netdb` and `builds` are off) — `/api/status` reports only cheap `total_peers` and `connected_peers`; the **Profiling** tab populates full profile aggregates from `GET /api/peers` or `include_state=profiling_summary`.
  - `mtu.ssu2_engine.sampled: false` (while `transport` is off) and `mtu.streaming.sampled: false` (while `streaming` is off) — avoids walking the 8 SSU2 shards and `StreamingDestination`.
  - `resources.forward_queue` supplies fast aggregates without traversing 32 shards when `transit` is off; `resources.netdb` skips `NetDb::memory_stats()` when `netdb` is off.
  - `TunnelManager::status_snapshot_light()` retains `established` (keeping `tunnels_usable_in/out` accurate) without allocating per-tunnel `inbound_diag`/`outbound_diag` vectors.
  - Whenever no browser tab holds an open SSE stream (`receiver_count() == 0`), background status collection does not run at all.
- **Heap telemetry in `resources`:** always publishes `heap_tracking_enabled` (`bool`) and `heap_peak_sampled: true`, alongside `heap_mb`, `peak_mb`, `big_live_mb`, and `big_peak_mb` (`null` when compiled without the `heap-tracking` feature).

---

## 4. Profiling Groups Reference (`profiling.*`, Category 4)

Shared nested object formats:
- **Stage (`DurationStat`):** `{ "count", "last_us", "max_us", "total_us", "mean_us" }`.
- **Tail histogram (`LatencyHist`):** `{ "count", "p50_ms", "p95_ms", "p99_ms", "max_ms", "max_us", "overflow", "open_upper", "p50_open_upper", "p95_open_upper", "p99_open_upper" }`.

### 4.1. `transit` — Transit Pipeline and Dial Queue
- **`forward_hold`** (`LatencyHist`) — duration a transit message waited in `ForwardQueue` prior to dispatch.
- **`forward_diagnostics`** (`ForwardDiagSnapshot`):
  - `dropped_expired` by deadline origin: `expired_at_enqueue`, `expired_i2np_in_queue`, `expired_local_hold`;
  - by pipeline stage: `expired_stage_pop`, `expired_stage_drain`;
  - by tunnel role: `expired_role_participant`, `expired_role_gateway`, `expired_role_endpoint`, `expired_role_build_relay`;
  - `refused_send` by root cause: `refused_send_no_session_transit`, `refused_send_obep_netdb_miss`, `refused_send_peer_unreachable`, `refused_send_dial_backoff`, `refused_send_expired_before_queue`, `refused_send_dial_queue_full`, `refused_send_transport_err`, `refused_send_timeout`.
- **`transit_dial_queue`** (`TransitPendingSnapshot`, `pending_transit_sends` 128 peers × 8 messages):
  - instantaneous backlog: `pending_peers`, `pending_messages`, `in_flush`;
  - admission and eviction: `demand_total` (counted before `is_unreachable` pre-filtering), `queued`, `refused_expired`, `refused_per_peer_cap`, `evicted_peers`, `evicted_messages`, `expired_on_prune`, `expired_on_sweep`, `late_session_flushed`;
  - flush outcomes upon session establishment (`flush_pending`): `flushed_sent`, `flushed_expired_before_limiter`, `flushed_expired_in_limiter`, `flushed_requeued`, `flushed_requeue_dropped`, `flushed_closed_dropped`, `build_rollbacks` (accepted transit tunnels and Proposal 168 reservations rolled back when their `BuildRelay` dropped before reaching a transport channel).
- **`dial_dispatcher`** (`DialDispatcherSnapshot`, adaptive pool `12..=48` with separate SSU2 quota):
  - `active_dials`, `demand_enqueued`, `demand_deduped`, `demand_dropped_backlog`, `skipped_has_session`, `skipped_in_flight`, `skipped_unreachable`, `skipped_soft_backoff`, `skipped_already_connected`, `skipped_no_candidate`, `deferred_no_slot`, `local_waited_in_flight`, `dropped_expired_before_dial`, `dropped_low_slack`, `dial_started`, `dial_succeeded`, `dial_failed`, `dial_timeout`, `dial_budget_cancelled`, `dial_half_open_limited`, `half_open_hits`, `dial_ok_rtt_count`, `dial_ok_rtt_mean_ms`, `mode_switches_lifo`, `concurrency_inc`, `concurrency_dec`, `fallback_ntcp2_to_ssu2_ok`, `fallback_ssu2_to_ntcp2_ok`, `demand_wait_count`, `demand_wait_mean_ms`, `demand_wait_max_ms`, `demand_wait_local_count`, `demand_wait_local_mean_ms`, `demand_wait_local_max_ms`, `demand_wait_transit_count`, `demand_wait_transit_mean_ms`, `demand_wait_transit_max_ms`, `dial_connect_count`, `dial_connect_mean_ms`, `dial_connect_max_ms`.

### 4.2. `dispatch_latency` — Inbound I2NP Dispatcher Waits
- **`inbound_dispatch`**: three traffic classes (`data`, `control`, `client_local`), each exposing:
  - `dropped`, `wait_count`, `wait_mean_us`, `wait_max_us`.
  - The `data` consumer path samples `1/16` of traffic; producer timestamps (`enqueued_at`) and `active_epoch` checks are skipped altogether while the group is off.

### 4.3. `bandwidth` — Bandwidth Limiter
- `window_scope: "delta"`
- `limiter_wait`, `limiter_wait_in`, `limiter_wait_out` (`DurationStat`)
- `limiter_wait_out_build`, `limiter_wait_out_local`, `limiter_wait_out_transit` (`LatencyHist`)
- `limiter_refunds`, `limiter_refunded_bytes`, `limiter_reserve_revised`
- `out_calls`, `in_calls` (window deltas)
- `out_max_msg_bytes_uptime`, `in_max_msg_bytes_uptime` (lifetime maximum message sizes)

### 4.4. `builds` — Tunnel Builds, Pinning, and Lifecycle
- **`tunnel_chains`**: `requested_hops`, `actual_hops`, `short_chains`, `by_length` (hop-count histogram), `strict_deferred`, `reachability_short`.
- **`manager`** (`window_scope: "delta"`):
  - `build_cohorts`: four cohorts (`direction`: `"out"` / `"in"`, `format`: `"long"` / `"short"`) reporting `started`, `accepted`, `explicit_reject`, `unwind_failed`, `expired`, `in_flight`;
  - build lifecycle: `build_reserved`, `build_queued`, `build_handed_to_transport`, `build_reply_received`, `build_expired`, `build_send_failed`, `build_match_by_id`, `build_match_by_aead`;
  - pinning and loss breakdown: `pin_reuse`, `pin_reselect`, `out_expired`, `out_test_failed`, `out_suspect`, `in_expired`, `in_dead`, `in_test_failed`, `skip_no_reply`, `reply_borrowed`, `builds_wrapped`, `builds_no_wrapper`, `transit_accepted`, `transit_no_hop`, `transit_no_reply`.

### 4.5. `transport` — NTCP2 and SSU2 Diagnostics
- `window_scope: "delta"`
- `ntcp2_classic_after_marker`, `ntcp2_no_hypothesis`, `ntcp2_inbound_dropped`, `ntcp2_handshake_errors`, `ntcp2_framing_errors`, `ssu2_inbound_unrouted` (window deltas).
- Enabling this group also engages 11 detailed MTU, probe, and keepalive counters inside `Ssu2Transport` (surfaced through `state.ssu2_mtu` and `/api/status.mtu`).

### 4.6. `streaming` — Streams, Outbox, and App Dispatcher
- `stream_tick`: `{ "count", "last_us", "max_us", "total_us" }`
- `stream_syn`: `{ "count", "last_ms", "max_ms", "mean_ms" }`
- `stream_syn_hist`, `stream_outbox_wait`, `app_rx_wait`, `app_rx_handle` (`LatencyHist`; queue waits in `stream_outbox_wait` and `app_rx_wait` are recorded only when both enqueue and dequeue fall within the same uninterrupted active epoch)
- `streams_live`, `streams_closed_reaped`
- `stream_send_pending_items`, `stream_send_pending_bytes`, `stream_send_pending_oldest_ms`
- `stream_receive_pending_items`, `stream_receive_pending_bytes`, `stream_receive_pending_oldest_ms`

### 4.7. `client_proxy` — HTTP Proxy, I2CP, and Datagrams
- **`ttfb`**: `resolve`, `gate`, `dial`, `first_byte`, `total` (`DurationStat`)
- **`latency`**: `ttfb_total`, `ttfb_first_byte`, `body_complete` (`LatencyHist`)
- **`http_requests`**: `started`, `completed`, `timeout`, `failed`, `running`, `resolve_active`, `resolve_oldest_ms`, `gate_waiters`, `gate_oldest_ms`, `dial_active`, `dial_oldest_ms`, `transfer_active`, `transfer_oldest_ms`, `gate_rejected`
- **`http_framing`**: `answered`, `framed_complete`
- **`http_keepalive`**: `reused`, `pooled`, `stale`
- `i2cp_send_rejected`, `datagram_send_rejected`

### 4.8. `netdb` — NetDB Refresh and Floodfill Statistics
- `window_scope: "delta"`
- `netdb_refresh_req` (window delta), `netdb_refresh_stale_last` (stale entry count from the most recent refresh pass)
- **`floodfill`** (window deltas; `null` when `FloodfillStats` is not attached):
  - `lookups_received`, `lookups_answered_ri`, `lookups_answered_ls`, `lookups_dsr_sent`, `lookups_replies_sent`, `lookups_drop_encrypted_reply`;
  - `ri_stored`, `stores_reflooded`, `delivery_statuses_sent`, `delivery_statuses_received`;
  - `ls_store_arrived`, `ls_store_valid`, `ls_store_inserted`, `ls_store_replaced`, `ls_store_unchanged`, `ls_store_stored`, `ls_store_drop_tunnel`, `ls_store_drop_unrequested`, `ri_store_drop_client_tunnel`, `ls_store_drop_bad_type`, `ls_store_drop_rejected`.

### 4.9. `crypto` — ECIES-X25519-AEAD-Ratchet Decryption
- **`ecies_decrypt`**: `{ "count", "last_us", "max_us", "total_us", "failures" }`
- **`ecies_decrypt_by_index`**: four-element array of `{ "count", "last_us", "max_us", "total_us" }` partitioned by decryption classification path.

---

## 5. Pull-State Sections Reference (`state.*`, Category 3)

Fetched on demand via `GET /api/diagnostics?include_state=...` without enabling any profiling group via `POST`.

| `include_state` Section | Contents |
|---|---|
| **`forward_queue`** | Full `ForwardQueueSnapshot` across all 32 shards: current `peers`, `items`, `bytes`, `oldest_age_ms`, `max_items`, `max_bytes`; totals `enqueued`, `forwarded`, `dial_queued`, `refused_full`, `refused_send`, `dropped_expired`, `dropped_stale`, `dropped_backlogged`; breakdowns `refused_full_{peer,total,bytes}` and `dropped_backlogged_{channel,probe,ntcp2_in,ntcp2_out,ssu2}`. |
| **`netdb_age`** | Age distribution across NetDB entries: `{ "lt1h", "1_2h", "2_6h", "gt6h" }`. |
| **`netdb_memory`** | NetDB memory footprint and hot-cache counters (`NetDb::memory_stats()`, including `hot_cache_hits` and `misses`). |
| **`ssu2_send_queue`** | SSU2 outbound send-queue snapshot across 8 shards (with short server-side caching): `{ "messages", "bytes", "oldest_ms", "dropped" }`. |
| **`ssu2_mtu`** | Strictly anonymous local and SSU2 PMTU snapshot (`resolved_at_ms`, `local.{ipv4,ipv6}`, `ssu2_engine`) — **omits `egress_ip` and `interface_name`**. |
| **`streaming_outbox`** | Streaming outbound queue aggregates: `destinations`, `queued_{packets,bytes}`, `inflight_{packets,bytes}`, `paused_{packets,bytes}`, `rejected_{packets,bytes}`, `dropped_{packets,bytes}`, `oldest_ms`. |
| **`streaming_mtu`** | Active stream MTU aggregates: `destinations`, `local_{min,max}`, `open_streams`, `established_streams`, `pending_streams`, `terminating_streams`, `effective_{min,avg,max}`, `peer_limited_streams`, `remote_min`. |
| **`profiling_summary`** | Peer profile summary (`PeerProfiles::stats_with_active`): `total_peers`, `connected_peers`, `reliable_peers`, `avg_rtt_ms`, `total_tunnel_successes`, `total_tunnel_failures`. |
| **`tunnels`** | Strictly aggregate tunnel summary (**no `tunnel_id` or `pool`**): `active_in`, `active_out`, `pending`, `transit`, `inbound_suspect`, `outbound_suspect`, `inbound_received_msgs`, `inbound_delivered_msgs`, `inbound_received_kb`, `outbound_sent_msgs`, `outbound_send_failed`. |
| **`dial_dispatcher`** | Live Category 3 state of the adaptive dial pool and both pending queues: `target_concurrency`, `active_dials`, `active_ssu2_dials`, `ssu2_quota_limit`, `transit_queue_mode`, `pending_demand_{local,transit,warmup,unique_peers}`, `pending_local_{peers,messages,live_messages}`, `pending_transit_{peers,messages,live_messages}`, `transit_in_flush`, `ssu2_outbound_half_open`, `ssu2_half_open_limit`. |

---

## 6. Web Console (On-Demand Diagnostics Panel)

The **Logs** tab ([`web/index.html`](../crates/i2p-router/web/index.html), [`web/script.js`](../crates/i2p-router/web/script.js)) exposes:
- An **`/api/diagnostics/export`** button to download `i2p-router-diagnostics.json`.
- The **On-Demand Diagnostics** card:
  - **Auto-disable TTL** selector (`5 min`, `15 min`, `30 min`, `1 hour`, `6 hours`, `No TTL`).
  - **Apply Groups** — dispatches only the exact delta (enabling newly checked groups and disabling unchecked ones) so already-running groups never have their TTLs inadvertently extended.
  - **Renew TTL** — explicitly refreshes the TTL on every currently checked group.
  - **Reset Selected** — clears counters and re-anchors window baselines for checked groups.
  - **Disable All** — disables every group, freezing each one's final window snapshot.
  - **Refresh** and **Include closed/last windows** — switches between `groups=enabled` and `groups=all`, letting operators inspect frozen snapshots long after manual shutdown or automatic TTL expiry.
  - **Pull State (on-demand GET)** + **Fetch Snapshot** — selects any combination of `include_state` slices for an immediate one-shot JSON read.

---

## 7. CLI Usage Examples

### Linux / FreeBSD (`sh`)
```sh
# 1. Obtain a CSRF token
CSRF=$(curl -sS http://127.0.0.1:7650/api/csrf-token | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')

# 2. Enable transit and dispatch_latency with a fresh reset for 30 minutes
curl -sS -X POST -H "Content-Type: application/json" -H "X-I2P-CSRF-Token: $CSRF" \
  -d '{"enable":["transit","dispatch_latency"],"reset":true,"ttl_secs":1800}' \
  http://127.0.0.1:7650/api/diagnostics

# 3. Read profiling alongside one-shot NetDB age and SSU2 MTU pull slices
curl -sS "http://127.0.0.1:7650/api/diagnostics?groups=transit,dispatch_latency&include_state=netdb_age,ssu2_mtu"

# 4. Disable both groups (freezing their windows) and fetch the frozen results
curl -sS -X POST -H "Content-Type: application/json" -H "X-I2P-CSRF-Token: $CSRF" \
  -d '{"disable":["transit","dispatch_latency"]}' \
  http://127.0.0.1:7650/api/diagnostics
curl -sS "http://127.0.0.1:7650/api/diagnostics?groups=transit,dispatch_latency"

# 5. Download the complete anonymous diagnostic bundle
curl -sS -o i2p-router-diagnostics.json http://127.0.0.1:7650/api/diagnostics/export
```

### Windows (PowerShell 5.1 / 7)
```powershell
# 1. Obtain a CSRF token
$csrf = (Invoke-RestMethod http://127.0.0.1:7650/api/csrf-token).token

# 2. Enable transit and dispatch_latency with a fresh reset for 30 minutes
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:7650/api/diagnostics `
  -Headers @{ 'X-I2P-CSRF-Token' = $csrf } -ContentType 'application/json' `
  -Body '{"enable":["transit","dispatch_latency"],"reset":true,"ttl_secs":1800}'

# 3. Read profiling alongside one-shot NetDB age and SSU2 MTU pull slices
Invoke-RestMethod 'http://127.0.0.1:7650/api/diagnostics?groups=transit,dispatch_latency&include_state=netdb_age,ssu2_mtu' |
  ConvertTo-Json -Depth 6

# 4. Disable both groups (freezing their windows) and fetch the frozen results
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:7650/api/diagnostics `
  -Headers @{ 'X-I2P-CSRF-Token' = $csrf } -ContentType 'application/json' `
  -Body '{"disable":["transit","dispatch_latency"]}'
Invoke-RestMethod 'http://127.0.0.1:7650/api/diagnostics?groups=transit,dispatch_latency' |
  ConvertTo-Json -Depth 6

# 5. Download the complete anonymous diagnostic bundle
Invoke-WebRequest -Uri http://127.0.0.1:7650/api/diagnostics/export -OutFile i2p-router-diagnostics.json
```

### Compatible Alias `/api/transit/diagnostics`
```sh
CSRF=$(curl -sS http://127.0.0.1:7650/api/csrf-token | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')
curl -sS -X POST -H "Content-Type: application/json" -H "X-I2P-CSRF-Token: $CSRF" \
  -d '{"enabled":true,"reset":true}' http://127.0.0.1:7650/api/transit/diagnostics
curl -sS http://127.0.0.1:7650/api/transit/diagnostics
curl -sS -X POST -H "Content-Type: application/json" -H "X-I2P-CSRF-Token: $CSRF" \
  -d '{"enabled":false}' http://127.0.0.1:7650/api/transit/diagnostics
```

---

## 8. Cross-Platform Details and Memory Tracking (`Windows`, `FreeBSD`, `Linux`)

The HTTP contract, group names, and window semantics remain uniform across all three supported operating systems:

| Aspect | Linux | FreeBSD | Windows |
|---|---|---|---|
| **Global allocator** | `mimalloc::MiMalloc` ([`lib.rs`](../crates/i2p-router/src/lib.rs)) | `std::alloc::System` (jemalloc) | `std::alloc::System` (Windows Heap) |
| **OS memory (`process_memory`)** | `/proc/self/statm` (`rss_is_peak: false`, `commit_mb: null`) ([`linux.rs`](../crates/i2p-router/src/process_memory/linux.rs)) | `/proc/curproc/status` (when `procfs` is mounted) or `getrusage.ru_maxrss` fallback (`rss_is_peak: true`, `commit_mb: null`) ([`freebsd.rs`](../crates/i2p-router/src/process_memory/freebsd.rs)) | `GetProcessMemoryInfo` (`WorkingSetSize` + `PagefileUsage`, `rss_is_peak: false`) ([`windows.rs`](../crates/i2p-router/src/process_memory/windows.rs)) |
| **Monotonic TTL / timing clock** | `CLOCK_MONOTONIC` | `CLOCK_MONOTONIC` | `QueryPerformanceCounter` |

### Sharded `heap::Tracking` and the `heap-tracking` Cargo Feature

- The global allocator wrapper `heap::Tracking` in [`crates/i2p-router/src/lib.rs`](../crates/i2p-router/src/lib.rs) spreads updates across 64 cache-line-aligned shards (`LIVE_SHARDS: [AlignedAtomicIsize; 64]`), indexed by hashing a local stack address—avoiding thread-local storage, auxiliary allocations, and platform-specific FFI, where a single global atomic would otherwise bottleneck multi-threaded allocation traffic.
- **Peak-memory semantics:** overall `peak_mb` is sampled whenever `live_bytes()` is queried (`heap_peak_sampled: true`), meaning short-lived spikes between samples may go unrecorded in `peak_mb`; large allocations (`>= 4 MiB`), however, remain tracked precisely in `big_live_mb` and `big_peak_mb`.
- **Compile-time opt-out:** `heap-tracking` is enabled by default in [`crates/i2p-router/Cargo.toml`](../crates/i2p-router/Cargo.toml). Compiling without it (`--no-default-features --features spec-tunnels`) omits the allocator wrapper altogether, whereupon the API reports `heap_tracking_enabled: false` and `null` for `heap_mb`, `peak_mb`, `big_live_mb`, and `big_peak_mb`.

---

## 9. Implementation Map and Rust API

### Key Modules

| Component | File | Purpose |
|---|---|---|
| Switchboard, TTLs, epochs, guards | [`crates/i2p-metrics/src/diag.rs`](../crates/i2p-metrics/src/diag.rs) | `DiagGroup`, `DIAG_FLAGS` / `DIAG_ENABLED_FLAGS` / `DIAG_PAUSED_FLAGS`, `CONTROL_LOCK`, `DIAG_ACTIVE_EPOCH`, `DiagWriteGuard`, `DiagPauseGuard`, `pause_mask`, `drain_active_writers`, `due_groups_mask`, `test_support::{DiagScopeGuard, DiagDisabledGuard}`. |
| Metric registry and safe reset | [`crates/i2p-metrics/src/lib.rs`](../crates/i2p-metrics/src/lib.rs) | `METRICS`, `Counter` / `DurationStat` / `LatencyHist` (`reset()`), `Metrics::reset_group(DiagGroup)`. |
| HTTP API and window lifecycle | [`crates/i2p-router/src/web_console/mod.rs`](../crates/i2p-router/src/web_console/mod.rs) | `/api/diagnostics`, `/api/diagnostics/export`, `/api/transit/diagnostics`, `/api/tunnels`, lightened `/api/status` and SSE, `DiagWindowStore`, two-phase cancel-safe transitions. |
| Resource snapshot and 5-min log | [`crates/i2p-router/src/metrics_view/mod.rs`](../crates/i2p-router/src/metrics_view/mod.rs) | Single generator for `resources` (`stage`, `tail`, `heap_*`, `rss_*`). |
| Web console UI | [`crates/i2p-router/web/index.html`](../crates/i2p-router/web/index.html), [`crates/i2p-router/web/script.js`](../crates/i2p-router/web/script.js) | **On-Demand Diagnostics** panel, lazy **Tunnels** tab, explicit `sampled: false` rendering. |
| Subsystem profiling hooks | [`context/mod.rs`](../crates/i2p-router/src/context/mod.rs), [`tunnel/mod.rs`](../crates/i2p-router/src/tunnel/mod.rs), [`hooks/mod.rs`](../crates/i2p-router/src/hooks/mod.rs), [`bandwidth/mod.rs`](../crates/i2p-router/src/bandwidth/mod.rs), [`dest/mod.rs`](../crates/i2p-router/src/dest/mod.rs), [`streaming/mod.rs`](../crates/i2p-router/src/streaming/mod.rs), [`i2p-streaming`](../crates/i2p-streaming/src/stream/mod.rs), [`i2p-client`](../crates/i2p-client/src/http_proxy/mod.rs) ([`activity`](../crates/i2p-client/src/activity/mod.rs)), [`i2p-crypto`](../crates/i2p-crypto/src/ratchet_session/mod.rs), [`i2p-transport-ssu2`](../crates/i2p-transport-ssu2/src/transport/mod.rs), [`i2p-transport-ntcp2`](../crates/i2p-transport-ntcp2/src/session/mod.rs) | Hot-path gating via `DiagGroup`, `DiagWriteGuard`, and `active_epoch`. |

### Core `i2p_metrics::diag` Primitives for Developers

- `is_enabled(group)` / `any_enabled(mask)` — fast hot-path predicate (`DIAG_FLAGS.load(Ordering::Relaxed)`).
- `DiagWriteGuard::try_enter(group)` — short synchronous RAII guard wrapping linked counter updates (never to be held across an `.await` or blocking lock); collapses to a single `Relaxed` load while disabled.
- `active_epoch(group)` — continuous active-interval epoch used to discard long-running operations and queue waits that cross a `reset` or `disable -> enable` boundary.
- `test_support::DiagScopeGuard` / `test_support::DiagDisabledGuard` — thread-safe (`Send + Sync`) guards isolating parallel unit tests that assert enabled versus disabled diagnostic behavior.
