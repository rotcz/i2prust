# Dead code: policy and inventory

Opened 2026-11-26, replacing the previous arrangement in which **13 of 26
`i2p-router` modules began with a blanket `#![allow(dead_code)]`** whose comment
pointed at `AUDIT_FULL_2026-10-03.md` §14 — an audit now archived as closed. The
practical effect was that dead-code analysis was switched off for roughly half
of the core crate, and the exemption had no owner.

## Policy

1. **No module-level `allow(dead_code)`.** `#![allow(dead_code)]` at the top of
   a file is not allowed; it disables the check for everything that will ever be
   added to that file. The gate (`cargo clippy --workspace --all-targets -- -D
   warnings`) fails on any new unreachable item, so this is enforced, not
   requested.
2. **Delete first.** An item nothing calls is not API, it is ballast. The
   default verdict for a newly reported dead item is deletion.
3. **An exception must be an item, not a region**, and must carry a one-line
   reason on the same line: `#[allow(dead_code)] // <why it is kept>`. Prefer one
   attribute on the struct or `impl` over one per field or method.
4. **Unit-test-only items** get `#[cfg(test)]` when they exist purely as
   fixtures. If they are plausible future accessors, `#[allow(dead_code)] //
   unit-test API` is acceptable — the inventory below must then say so.
5. **A parsed-but-unread config field is a feature gap, not dead code.**
   Deleting it silently removes a knob, so it needs a decision, not a sweep.

## How to enumerate the current state

```powershell
Get-ChildItem crates -Recurse -File -Include *.rs |
  Where-Object { $_.FullName -notmatch '\\target\\' } |
  Select-String -Pattern '#\[allow\(dead_code\)\]' |
  ForEach-Object { "$($_.Path.Replace('E:\Dev\i2p_rust\crates\','')):$($_.LineNumber): $($_.Line.Trim())" }
```

## Result of the 2026-11-26 pass

| | Before | After |
|---|---|---|
| Module-level `#![allow(dead_code)]` | 13 files | **0** |
| Dead items reported by the compiler | 103 | **0** warnings |
| Item-level `#[allow(dead_code)]` | 0 | **80** |
| Items actually deleted | — | **22** |

The 81 remaining exceptions are in two classes, both reviewed and kept on
purpose. The other two classes from the first pass — the `WIRE` config gaps and
the `DELETE-ON-NEXT-TOUCH` ballast — were **deleted**; see "What was removed".

### Remaining class A — `TEST-ONLY` (56)

Reachable only from unit tests. Kept because each one either exercises a code
path the router uses through a different entry point, or is a plausible accessor
for `/api/status`. Marked `#[allow(dead_code)] // unit-test API`.

* `families.rs` (24): the whole `FamiliesManager` accessor set
  (`with_config`, `set_config`, `config`, `is_in_family`, `family_name`,
  `register_member`, `register_family`, `get_router_family`,
  `get_family_members`, `get_family_signing_key`, `is_our_family_member`,
  `are_in_same_family`, `extract_from_router_info`, `filter_same_family`,
  `all_families`, `remove_family`, …) plus the `FamilyConfig`/`RouterFamily`
  fields it reads. This is a complete API built ahead of its caller: `ROADMAP`
  W9 wants `extract_from_router_info` wired into hop selection. **Either it gets
  callers, or it and its tests go.**
* `tunnel_pool.rs` (19): `TunnelPool::{new, with_config, stats, outbound_count,
  inbound_count, promote_tunnel, remove_tunnel, rotation_needed, remove_pool,
  aggregate_stats}` and the pool/tunnel statistic fields they populate.
* `context.rs` (12): `RouterState::{is_running, is_active}` and their
  `RouterContext` wrappers, `clear_blinded_candidate`,
  `lease_set_lookup_excluded`, `remove_session`, `set_bandwidth_limits`,
  `pending_send_count`, `has_session`, `external_ip_v6`, `ssu2_last_observed`.
  `remove_session` is the test entry point for a path the router drives through
  `remove_session_if`.
* `profiles.rs` (5): `lookup_score`, `is_fast`, `is_high_capacity`,
  `is_well_integrated`, `stats`. The lookup-success EWMA **is** wired —
  `flood_avoid_snapshot()` reads `lookup_ewma` directly — these are unused
  accessors.
* `bandwidth.rs` (5): `Direction::{new, set_rate_kbps, burst_credit_bytes,
  available, try_consume}` and `BandwidthLimiter::set_limits`. Production
  hot-applies through `set_limits_with_burst` (`main.rs`, `update_config`); the
  base-rate-only setter is exercised only by tests.
* `reseed.rs` (3): `with_config`, `set_config`, `server_count`.
  (`last_reseed_ms` gained a real caller in `main.rs` when the start-up reseed
  guard landed, and `is_reseeding` in the Reseed Center — plan Step 3.2 —
  so neither is an exception any more.)
* `daemon.rs` (4): `Daemon::default` (kept for `clippy::new_without_default`),
  `Daemon::router_context`, `DaemonStatus::{is_active, is_stopped}`.
* `tunnel.rs` (3): `is_reply_lease_advertised`,
  `next_inbound_for_send`, `InboundDiag::promoted_ms`.
* `hooks.rs` (1): `FloodfillStats::local_hash_prefix16`.
* `b33.rs` (1): `set_auth_entries` (the ELS2 auth fixtures).

### Remaining class B — `DIAG` (counted inside the numbers above)

Counters and accessors whose value is already computed and whose only gap is a
console field: `FloodfillStats::local_hash_prefix16`,
`InboundDiag::promoted_ms`, the `TunnelPoolStats` family, `profiles::*`,
`Direction::{available, try_consume, burst_credit_bytes}`,
`context::{pending_send_count, has_session, ssu2_last_observed,
external_ip_v6}`. This is the cheapest class to finish: add them to
`GET /api/status` and the allows disappear.

## What was removed (22 items)

**Config and protocol state that nothing read.** Deleting these removes a
declared surface, so each is called out:

| Removed | Consequence |
|---|---|
| `DaemonConfig::{daemonize, redirect_logs, log_dir}` | `DaemonConfig.daemonize` was write-only; the `async_main(daemonize)` parameter is gone too. Log redirection is **not** lost — it lives in `daemonize_process(Some(&cfg.data_dir.join("logs")))`, which is what actually did the work. Removed was the duplicate, unread plumbing. |
| `TunnelPoolConfig::{use_variable_length, min_length, max_length, use_random_peers, prefer_reliable}` | Five pool knobs that were parsed and never consulted. Length comes from `tunnel_length` + `{outbound,inbound}_length_variance`; peer choice from `is_high_bandwidth` / `avoid_same_family`. If variable-length tunnels are ever wanted, the fields return with the code that reads them. |
| `ReseedServer::cert_hash`, `ReseedServer::with_cert_hash` | Certificate pinning was never implemented; `ReseedConfig::certs_dir` plus SU3 signature verification is the mechanism in use. |
| `ReseedConfig::cache_path` | Never read. |
| `TransitTunnel::{layer_key, layer_iv_key}` | Two unused copies of **secret material**, kept next to the `LayerCipher` that replaced them (audit P-04). The deletion with a security benefit. |
| SSU2 `PtState::{nonce, peer_conn}`, `IntroPending::bob_conn` | Peer-test/relay state recorded and never read back. |

**No semantic value:** `external_ip::Igd::location` (the resolved `control_url`
is what is used), `i2pcontrol::JsonRpcRequest::jsonrpc` (serde drops the member,
the response stamps `"2.0"` itself; the nine test fixtures lost the field),
`daemon::DaemonStatus::Failed` (never constructed — the health endpoint, the
console status string and `is_stopped` no longer mention it),
`core::RouterInfo::first_ip` (superseded by the `is_same_subnet` rewrite),
`ssu2::Ssu2Handle::local_addr`.

## What this did **not** change

`ROADMAP` W9's family-signature verification is still unwired, and the
`FamiliesManager` accessor set that implements it is still test-only. Deleting
that cluster would have removed the verification code, not just its callers, so
it stayed — class A above is where that decision is recorded.