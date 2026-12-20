# Roadmap

Status legend: **DONE** / **IN PROGRESS** / **TODO**.
Last reviewed: **2026-11-26**.

## Where we are

| Area | State | Evidence |
|---|---|---|
| Build | `cargo test --workspace` — **871 tests, 30 binaries + doctest, 0 failures**; `cargo clippy --workspace --all-targets -- -D warnings` — clean; `cargo check --all-targets` — 0 warnings | local gate 2026-11-26, see "Verification gate" below |
| NTCP2 | wire-interoperable with the C++ reference and the managed reference (classic + PQ 3/4/5) | `docs/TRANSPORT_STATUS.md` |
| SSU2 | spec engine interop-verified: handshake, Retry/token, fragments, relay roles, peer tests 1-7 | `docs/TRANSPORT_STATUS.md` |
| Live validation (2026-10-30) | first run with SSU2 actually establishing: 15 concurrent SSU2 sessions, 16/29 handshakes, 220/229 tunnel tests, all pools at target in 4 min | `task_progress.md` доп.36 |
| Live validation (2026-11-25, live152) | **15 h 14 min, 0 ERROR**: 1 311 353 lookups answered, 86.8 % tunnel tests, 855 656 sessions, 33 338 lease sets stored, RSS 505 → 1 357 MB | `docs/AUDIT_FULL_2026-11-26.md` §4 |
| Tunnels & garlic | long/short builds, transit hops, ECIES garlic, per-pool reply hops | same |
| Client stack | ECIES-X25519-AEAD-Ratchet, streaming, HTTP/SOCKS proxies, address book, LS2/offline/ELS2/meta | `docs/AUDIT_FULL_2026-10-09.md` |
| Security | 2026-10-28/29 audits closed (C-01…C-08, H-01…H-06, M-01…M-04; C-03/C-06a refuted by code) | `docs/AUDIT_FULL_2026-10-28.md` §13 |
| Performance | 2026-10-29/30 pass closed (P-01…P-09, A1…A5): batching, adaptive timers, **sharded SSU2 engine**, O(1) ratchet tag lookups, tier-ranked tunnel hops, per-pool tunnel tests, bounded inbound dispatch, buffered NTCP2 reader, binary NetDB dump | `docs/PERF_AUDIT_2026-10-29.md` |
| Third-party audit (10-30) | closed: 11 items fixed (per-session AEAD caches, datagram buffer pool, one-lock SSU2 send, sender-RouterHash flood exclusion, single-allocation transit cells, bounded SSU2/inbound channels, reseed TLS, release profile), 4 refuted (AES-NI, per-packet ACK, netId, `ct_modpow`) | `docs/AUDIT_TRIAGE_2026-10-30.md` |
| Third-party audit (11-16) | 16 findings fixed. The lease-set reply path was **partly** fixed on 2026-11-19 and re-measured on 2026-11-26: **answering** into a foreign reply tunnel delivers 805 680 answers with 157 lost (0.02 %), **receiving** our own answer still gives 11 for 233 252 lookups → A1.8 is the top open item | `docs/AUDIT_TRIAGE_2026-11-16.md`, `docs/AUDIT_FULL_2026-11-26.md` §5 |
| ELS2 resolution (A1.4) | **CLOSED 2026-11-25** — an encrypted lease set is resolved through the b33 route (1 168 canary attempts, `canary target not resolvable` 0). The remaining canary failures are *send*-side SYN, not resolution: see A1.6/A1.7 | `docs/PLAN_W1_W9.md` A1.4, `docs/AUDIT_FULL_2026-11-26.md` §6 |
| Live validation of the performance pass | **measured** in the W1 round of 2026-10-31 (live59: 82.4 % tunnel tests, client pools at target, 396 SSU2 sessions of 848) and re-checked on every run since; live152 improved tunnel tests to 86.8 % but shows the outbound pool decaying with uptime (§8) | → **W1**, **W9** |


## Milestone 0 — Scaffolding: DONE
- Workspace + crates (core, crypto, config, transports, I2NP, netdb, router),
  key generation, config, logging.

## Milestone 1 — NTCP2: DONE (wire-interop-verified against the C++ reference)
- Noise_XK (`Noise_XKaesobfse+hs2+hs3_25519_ChaChaPoly_SHA256`) per spec;
  session lifecycle (no periodic keepalive; idle → Termination(2)); framing;
  SipHash length obfuscation; RI exchange/refresh; wire regression tests.

## Milestone 2 — I2NP framing and routing: DONE
- I2NP encode/decode (9- and 16-byte headers), RouterInfo serialization,
  signatures and validation; netdb store/lookup/DSR; exploratory lookups,
  GC, floodfill mode.

## Milestone 3 — SSU2: DONE (spec engine, interop-verified)
- UDP transport per spec with Retry/token anti-DoS and fragmented
  SessionConfirmed.

## Milestone 3.1 — SSU2 advanced: DONE (interop-verified against the C++ reference; see
`docs/TRANSPORT_STATUS.md` for the milestone log and the symmetric-NAT
limitation)
- Noise XKchaobfse handshake (Retry/token anti-DoS, fragmented SessionConfirmed)
- Introducers, hole punch, peer tests (msgs 1-7); Alice-side introductions
  and the firewalled-target (RelayIntro) role
- Prompt ACKs + RTO retransmission with the C++ reference timings; idle/keepalive parity
- Live-tunable engine knobs (idle timeout / token age / half-open limit)
- Observability: peer-test reports, floodfill stats, web-console settings
- Creator-side short builds live-verified 2026-10-02 (live9/live10: 22-34
  initiated, both reply paths, 0 reply-unwind failures). Done since:
  path-MTU discovery (live-verified 2026-09-23) and the fuzzing/property
  suites (2026-09-25). No open items remain for this milestone.

## Milestone 4 — NetDB (Kademlia-inspired): DONE
- Stores/lookups, floodfills, LeaseSets, exploratory + GC.

### A1.23 (2026-11-28): a received RouterInfo must be stored as received

`verify_signature()` correctly verifies the *received* bytes (`raw_canonical`),
but the save path and the forwarding paths re-encoded the RouterInfo with
`serialize()`. That call is not byte-preserving for a foreign RouterInfo: it
writes address options and properties in **sorted key order** and drops
addresses whose transport style we do not implement (classic `SSU`). Publishers
that order their mapping differently — the C++ reference 0.9.51/0.9.54/0.9.57, the managed reference
0.9.61/0.9.62 — therefore produced entries that verified in memory and failed
after the next `netdb.dat` reload, plus lookup answers the asker rejects.

Measured on the live 46 652-entry database: **591 failures (1.27 %)**, all
Ed25519, `sig_len = 64`, `canon + 64 == data_len`, slot key and addresses
consistent, and `serialize()` reproduces the stored file byte-for-byte — the
parser is exact, the bytes themselves are wrong. A 4-minute instrumented run
logged 21 divergences; dumping those RouterInfos showed both causes (property
order changed: `iexp10` before `iexp2`; two `SSU` addresses dropped). Reseed was
ruled out: a live bundle yielded 100 RouterInfos with **0** failures.

`RouterInfo::wire_bytes()` now returns the received canonical bytes plus the
signature (falling back to `serialize()` for RouterInfos we build ourselves),
and the save path, the `DatabaseStore` answer and both SSU2 peer-test RI blocks
use it. This matches the C++ reference, which keeps the received buffer for the lifetime of
the `RouterInfo` and never re-serializes a foreign one — `ReadFromFile(false)`
does not even re-verify, because it only trusts the file it wrote. Test
`i2p-netdb::tests::binary_roundtrip_keeps_the_received_bytes` fails if the save
path goes back to `serialize()`.

### A1.27 (2026-11-29): expiry threshold — the references refresh, we did not

Both references treat 27 h as the **ceiling of a formula**, never as the gate
they work with. The C++ reference defines floodfill `1 h`, minimum
`1.5 h`, maximum `27 h`; the reference source picks the adaptive value only once the
table has more than 90 routers and uptime is past an hour. The managed reference's
`KademliaNetworkDatabaseFacade` uses the same literals (`ROUTER_INFO_EXPIRATION
= 27*60*60*1000`, `_FLOODFILL = 1 h`, `MIN_ROUTERS = 90`) and the same shape.

They get away with a one-hour threshold because their copies keep being
replaced: every router republishes its RouterInfo about every 39 min, which is
inside the C++ reference's window, and the managed reference adds `RefreshRoutersJob`, which walks the whole
table and re-fetches anything older than `EXPIRE = 2 h` — a job it runs again
every 2.5 s, one entry per pass. The managed reference also expires lazily: `lookupLocally()`
validates, and a failed `validate()` calls `fail(key)`, which drops the entry
and starts a lookup.

We had the deletion half with the wrong constant and no refresh at all. On
2026-11-29 a cohort crossed 27 h and was removed in a single pass
(37 500 → 5 718), which reproduced the `next hop unknown` storm in miniature
(2 353 over 105 min), and 7 137 entries (25 % of the table) were sitting past
the one-hour threshold because nothing ever replaced them. Exploratory lookups
cannot fix that: the C++ reference's cadence is `800 / routers` clamped to at least one, so
at 30 000 routers it is a single lookup every two minutes.

`spawn_netdb_refresh` is now our `RefreshRoutersJob` (~96 lookups/min instead of
The managed reference's ~24, because the table is an order of magnitude bigger), and`gc_unreachable_routers` deletes at the adaptive threshold **only** when a
refresh was requested for that exact RouterInfo timestamp and 10 min passed
without a newer copy. Entries nobody has asked for yet are kept. The 27 h
maximum stays as the unconditional memory bound.

Two details that the first cut got wrong and now have tests:

- the pass has no cursor, so a **retry clock per copy** (`NETDB_REFRESH_RETRY_MS`,
  equal to the grace) is what makes it skip what it already asked for. Without
  it the task would re-ask for the same eight oldest entries forever and never
  reach the rest of the table;
- the **give-up clock starts at the first attempt, not the last one**. Measured
  live: with both windows measured from the last attempt, the retry clock
  re-armed the record every time the sweep looked, `removed` stayed at 0 for
  70 minutes and the working threshold was inert again — the exact failure this
  work exists to remove. Two unanswered attempts against the same copy plus a
  window measured from the first one fixes it;
- `request_router_info_from` now reports whether the lookup reached the
  transport, and a refused send is not treated as an attempt — otherwise an
  entry could be deleted on the strength of a request that never happened.

`NetDb::age_histogram()` (younger than 1 h / 1–2 h / 2–6 h / older) is exposed
through `/api/status.resources` because it is the only honest measure here: a
request counter cannot tell a successful re-fetch from a no-op, while the
buckets can. Measured on 2026-11-29: **9 682 of 30 123 entries younger than an
hour (32 %)** at the start, **23 128 of 34 744 (67 %)** after two runs, with the
buckets moving ~290 entries per minute against 96 lookups sent (each lookup
also pulls the RouterInfos named in the search reply). When the one-hour gate
opened mid-run the sweep logged `timeout_secs=3600`, `stale=11 195`,
`removed=0` — the threshold has teeth and nothing was swept. Once deletions
were earned the picture was the intended one: `removed=849` in the first pass
(the backlog whose refresh had already failed twice while the gate was closed,
2.4 % of the table), a near-idle few minutes, then a settled **~60–70 per
minute** at 1 h 16 m uptime with ~14 000 stale entries kept — a continuous
drain of genuinely dead RouterInfos, against the 27 h gate's single 25 % sweep.

### A1.28 (2026-11-30): a peer that omits FROM — the stream reset before the SYN-ACK

The 12-hour soak (phase 2, started 03:46 after the session-teardown fix) spent
its first four hours fetching `i2p-projekt.i2p` normally: 302 on `/`, 200 on
`/en/` and `/ru/`, every tick from 04:06 to 07:47. From 08:07 the same three
URLs answered **504 Gateway Timeout in ~6 seconds** on four of the next five
ticks (09:07 was the exception), while `stormycloud.i2p` and `zzz.i2p` kept
their usual mixed results and the tunnel self-tests stayed at 86–88 %.

Six seconds is the tell: `RETRY_BUDGET_SECS = 300` and
`FIRST_RESPONSE_TIMEOUT_SECS = 120`, so a 504 that fast means **both proxy
attempts died instantly** — the stream was reset, not starved. The router log
agrees, and the counter that names the cause appeared 31 times in 5 h 45 m:

```
WARN i2p_streaming::stream: Streaming: signed packet without a known identity
WARN i2p_client::http_proxy: HTTP proxy: no response yet; retrying on a fresh stream attempt=1
```

21 of those 31 belonged to one peer. Decoding the `peer_dest` of the preceding
DataMessage against the address book gives
`udhdrtrcetjm5sxzskjyr5ztpeszydbh4dpl3pl4utgqqw2v4jna.b32.i2p` —
`i2p-projekt.i2p`, the destination that broke. (The other 10 are a hash with a
zero tail, i.e. an ELS2/blinded peer, and did not correlate with a failing
probe.)

The cause is a gap against both references. Peers include the FROM option only
in the connection's **first** packet: the C++ reference adds it to the SYN/SYN-ACK and, from
then on, signs its data and CLOSE packets without it (the reference source —
`flags |= PACKET_FLAG_SIGNATURE_INCLUDED` with FROM only for offline keys);
The managed reference's `ConnectionDataReceiver` calls `setOptionalFrom()` only `if (isFirst)`(so its SYN-ACK has one, its **retransmission does not**), and the RESET paths
(the reference modules, the reference source)
send `FLAG_SIGNATURE_INCLUDED` with the FROM call explicitly commented out
("As of 0.9.20 we do not require FROM"). A single lost SYN-ACK was therefore
enough to make a destination permanently unreachable through this path: every
retransmitted copy was signed but unverifiable, so the stream reset, the proxy
retried on a fresh stream, and the same loss repeated. That is why the failure
looked like a per-destination property that switched on at 08:07 — it tracks
the loss on that path, not the peer's code.

Both references seed the peer identity out of band: the C++ reference sets
`m_RemoteIdentity = remote->GetIdentity()` in the stream constructor
 and only falls back to parsing FROM when it has none
(`:530`); the managed reference falls back to `altSPK` in `Packet.verifySignature`. We had the
fail-closed branch (the reference source parity) but nothing to seed it with:
`Stream::new_outgoing` left `remote_identity: None` and the only writer was the
FROM parser, even though the streaming endpoint's owner *verifies and caches
the peer's full lease set* — the identity was already in memory, one lookup
away.

`DestinationContext` now publishes the `IdentityEx` of every verified lease set
it adopts into a shared map (`remote_identity_source()`), the streaming
endpoint takes that map (`StreamingDestination::set_remote_identity_source`) and
seeds each outgoing stream from it; `handle_data_message_payload` re-checks the
map for packets arriving from the authenticated destination, so a stream that
was opened before the lease set landed also recovers. The fail-closed branch is
kept for the case where nothing is known
(`signed_packet_without_from_is_dropped_without_a_lease_set_identity`), and the
warning now carries the destination hash so the next occurrence is one grep
away.

## Milestone 5 — Tunnels and Garlic: DONE
- Long/short build records, tunnel data plane, transit hops, ECIES garlic.
## Milestone 6 — Apps & services: IN PROGRESS
- DONE: reseed client (SU3, the C++ reference quirk); web console with full settings
  editor; client bridges for I2CP (7654), SAM (7656), BOB (2827) and the
  health endpoint (7657) start as local endpoints — with the ports compiled
  into `main.rs`, not read from the config. I2PControl (7651) is implemented
  (`i2pcontrol.rs`, 999 lines, plus tests) but **not started**: it requires a
  non-empty auth token that `i2p-config` cannot supply, so it is dead code in a
  live router (`docs/AUDIT_FULL_2026-11-26.md` §2.2).
- DONE: client crypto stack (ECIES-X25519-AEAD-Ratchet: NS/NSR/ES, DH
  ratchets, ack blocks, session manager), streaming (managed-runtime scheduler
  parity), HTTP proxy, SOCKS 4a/5, address book + subscriptions, and the
  full lease-set family: LS2, offline keys, ELS2 (b33 resolution, DH/PSK
  client auth, publication) and MetaLeaseSet2 (publication + following).
- Destination-specific tunnel pools and I2CP client-identity hosting (client
  keys applied, pre-signed LS2 adopted/published, rotation-gated requests)
  are DONE; ELS2 client-auth resolution for b33 is DONE (`b33_auth.json`,
  live-verified). Meta-LS2 upload via I2CP (store type 7, verified) and
  SAM persistent named `DESTINATION=` key files (the managed reference `sam.keys`) landed
  2026-10-03. Remaining: encrypted-LS2 (type 5) upload via I2CP — deferred
  upstream too (the managed reference TODO: the inner set needs a lease-refresh protocol).
- Live-verified 2026-09-25: ELS2 (standard and wrapped-meta) publication is
  accepted and served by real floodfills; b33 resolution is end-to-end
  (`tools/meta_live_test.ps1` — a SOCKS stream through a b33 meta address
  reaches the meta sub-destination and echoes).
- Live-verified 2026-10-09: real-site fetching through the HTTP proxy with
  reference parity — `stats.i2p` `200 OK` in 1.7 s, `i2p-projekt.i2p` `302`
  and a managed-runtime stand eepsite `200`; address-book subscription bootstrap and
  `.i2p` name resolution working. The 10-07..10-09 interop batches (delivery
  modes, legacy signatures, stream RTO/quick-ACK, proxy budgets,
  dial-on-demand tunnel sends) are documented in `CHANGELOG.md` and
  `docs/AUDIT_FULL_2026-10-09.md`.
- DONE (2026-10-22 data-plane audit, `docs/AUDIT_FULL_2026-10-22.md`):
  SSU2 prompt ACKs + 100 ms maintenance tick (loopback bulk probe
  122 KB/s → 12.2 MB/s), NTCP2 single-write framing, 50 ms streaming timers,
  tunnel expiry anchored to creation with the 60 s expiring window
  (tunnel-test success 36 % → ~79 %, `unknown_inbound_data` 0), full
  data-plane diagnostics in `GET /api/status`, and the destination-ratchet
  fixes needed by the hybrid echo peer (one ML-KEM encapsulation per
  handshake, NSR tag-chain look-ahead, retired sessions kept receivable,
  replayed New Session re-arms a lost reply) plus immediate New Session
  replies and the streaming RTO policy (ACK-pacing term capped at one RTT,
  `INITIAL_RTT` 900 ms). Measured through real 3-hop chains, byte-verified:
  256 B echo 2.3–2.5 s, 4 KB first byte 2.6 s (was 38 s).
  Open: per-packet ACKs and tail-loss recovery — the remaining variance
  comes from packet loss on third-party hops (tracked as **W3**).

## Milestone 7 — FreeBSD hardening: TODO
- rc.d service, capsicum, privilege separation, pledge-like patterns.
  Tracked as **W7**.

---

# What's next

Ordered by "what can bite us next", not by effort. Every item lists the
concrete first step and how it will be judged done.

## W1 — Live validation of the 2026-10-29/30 performance work (IN PROGRESS)

The performance pass was test- and clippy-verified but had never run against
the live network, so the *direction* of every change had to be measured. The transport,
session and pool criteria are measured (the round of 2026-10-31 below plus the long runs
live56-live115); the streaming criteria (4 KB / 200 KB / 1 MB) are the open part and are
tracked with **W3** — the 1 MB target still has no reachable source and the 200 KB
transfer stalls mid-stream.

Runs (each ≥ 60 min, one change class at a time when bisecting):

1. **Tunnel building / hops (P-03, A3).** Watch `tunnel pool maintenance`,
   `shortening tunnel chain` (must stay rare), tunnel-test success in
   `GET /api/status`, and the floodfill share of `exploration` replies.
   *Done when*: build success ≥ the 2026-10-22 baseline (~79 % tunnel tests),
   no increase in `shortening tunnel chain`, client pools hold their
   configured counts.
2. **Streaming (P-02, P-01).** `tools/stream_throughput_test.ps1` +
   `tools/socks_live_test.ps1`: 4 KB / 200 KB / 1 MB downloads.
   *Done when*: first-byte time ≤ 3 s, no stall at 28 672 B, `StreamMetrics`
   `window_size` grows past 64 on a long transfer.
3. **NTCP2 output path (P-08).** `ntcp2::wire` trace on one peer: one frame
   per batch (≤ 8 I2NP blocks), no `I2NP message too large for a frame` at
   normal sizes, no frame-desync symptoms (`data phase AEAD verification
   failed` must stay at the pre-change rate).
4. **SSU2 engine (P-05 sharding, A4 workers, P-02 watch).** Session churn,
   `ssu2_sessions`, `data packet not acked after 5 resends`, handshake
   timeouts; CPU per 1 000 sessions.
   *Done when*: no new RTO terminations, handshake p95 latency not worse,
   idle CPU not worse (the 1 s ownership poll and the per-1KB identity
   lookups used to dominate).
5. **Inbound dispatch (P-04) and garlic (P-07.2).** Under a busy floodfill
   or a `bob`-style echo load: no message loss, per-peer ordering preserved
   (stream data interleaved correctly), no `inbound lane closed`.
6. **NetDB dump (P-06).** `final netdb saved … elapsed_ms`, file size
   (binary `netdb.dat` ≈ 46 MB vs 200 MB JSON), RSS after 1 h.

Record results in `task_progress.md` and, if a change regresses, open a
follow-up with the measurement attached.

### Round 2026-10-31 (live59) — measured

| Criterion | Result |
|---|---|
| Tunnel build success ≥ 2026-10-22 baseline (~79 % tests) | **82.4 %** (197 ok / 42 fail) |
| Client pools hold their configured counts | **yes**: exploratory 4/4 + 4/4, client 10/10 in + 10/10 out, `pending=0` |
| No increase in `shortening tunnel chain` | none observed in the run |
| SSU2 sessions | **396** of 848 sessions (the dual-stack SSU2 address fix of the same day) |
| `send_failed` / `unknown_inbound_data` | 0 / 1, transit 182, suspect 0 |
| Round-trip | `rtt_avg` 627 ms over 848 peers, NetDB 8.7 k routers |
| Streaming 4 KB via SOCKS → local echo | **works** after the W3 fixes of the same day: `echo: 4096/4096 bytes` (two defects found: hosted lease set missing from the local NetDB, and data packets emitted with `sendStreamID = 0` before the SYN-ACK) |
| Streaming 200 KB / 1 MB | **partial**: the upload leg delivers 200 KB in 13 s (≈16 KB/s); the echo leg stalls after the first chunks → open item in **W3** |

Tooling: `tools/live_measure.ps1` (restart → warm-up → `/api/status` snapshot →
stream probe) with the echo destination address taken from the startup log.
Remaining W1 work is the SOCKS↔local-destination path and the large-transfer
numbers, tracked with **W3**.

## W2 — NetDB selection quality (DONE — 2026-10-31)

Delivered:

1. **Bad/unreachable peers are out of the selection.**
   `PeerProfiles::flood_avoid_snapshot` returns, in one lock, every peer that
   is unreachable, duplicated or has a poor lookup-success EWMA;
   `flood_select::select_floodfills` puts those in a *fallback tail* (distance
   order preserved) so a thin NetDB never starves a request.
2. **Lookup success is the tie-breaker.** `PeerProfiles::record_lookup`
   credits a peer when its `DatabaseStore` arrives and debits it when the send
   fails; the 0.75/0.25 EWMA is trusted after 3 samples and demotes below 50 %.
   It never reorders peers of different XOR distance.
3. **`FloodfillDb::find_closest` uses the bounded selection**
   (`floodfill::find_closest`) instead of collecting and sorting the whole
   store, and gained `find_closest_avoiding` / `iterative_lookup_avoiding`.

Wired into LeaseSet/ELS2/MetaLS2 publication, the lease-set lookup walk and
`DatabaseSearchReply` generation. Unit tests: `flood_select::tests`,
`profiles` EWMA, `floodfill` bounded/avoiding selection.

*Measuring the acceptance criteria* (lookups answered in the first round,
no bad peer in the first 3 hashes) needs the live `/api/status` shares and is
part of **W1**'s next measurement round.

## W3 — Streaming over real paths (PARTIAL — 2026-10-31)

Status: an ordinary SOCKS client can now open a stream to a hosted
destination and exchange bytes in both directions (4 KB round trip verified
end to end). Two blocking defects were found and fixed on the way:

- a hosted destination's lease set was published to the floodfills but never
  registered in the local NetDB, so a local sender could not address it at
  all (`dest::register_local_lease_set`);
- outgoing streams emitted data packets before the SYN-ACK, i.e. with
  `sendStreamID = 0`, which the peer cannot route (`send_buffer_flush`).

Remaining / open:

1. Re-measure the A1 window-growth fix live (stalls at 28 672 B, `window_size`
   stuck at 10/512 in live94/95 — see `docs/AUDIT_FULL_2026-10-28.md` §5).
   **Re-measured 2026-11-26 and re-characterised**: the remote-canary failures
   are not a window/ACK stall at all. Of 920 failures in a 15 h run, 895 carry
   `send_stream_id = 0` (no SYN-ACK ever arrived) and all 920 report
   `window = 10.0`, `nacked = 0`, with 908 ending at 99.3 s — ten retransmits
   and zero answers. The window never had a chance to grow, so the remaining
   question is SYN delivery plus ELS2 resolution, tracked as A1.8/A1.9/A1.10 in
   `docs/AUDIT_FULL_2026-11-26.md` §6. The 200 KB echo leg still needs its own
   measurement on a target that first reaches the data phase.
2. Per-packet ACK policy and tail-loss recovery (the 2026-10-22 open item):
   a lost tail currently costs a full RTO; the managed reference sends an ACK per packet for
   the first window. Also try resending several lost packets per RTO tick —
   The C++ reference resends only the first.
3. Revisit the ACK-pacing term if the live run shows latency spikes at
   high RTT.
4. First-byte latency is still poor for a warm stream (47 s for the 4 KB
   probe, versus 2 s for the SYN/SYN-ACK path alone): the buffered window is
   released only after the SYN-ACK and then paced, so the first data packet
   waits for a pacing slot. Measure and tune against the C++ reference's
   `m_PacingTime`/`INITIAL_WINDOW_SIZE`.

## W4 — SSU2 capacity and robustness (TODO)

1. **`half_open_limit = 64`** (audit A5): measure whether legitimate sessions
   are rejected after a reseed burst; raise to 256 if confirmed.
2. **`SHARDS` (8)** under load: if `tick()` or the datagram path shows
   contention, make the count adaptive/configurable.
3. **Symmetric NAT without port forwarding**: a proven endpoint is currently
   only reachable via introducers; verify the RelayRequest/hole-punch path
   end-to-end from a symmetric-NAT host and record the success rate.
4. Regression matrix for MTU/roaming: `ssu2_mtu4=1400`, PathChallenge
   migration, and a `1500` default run on the same build.
5. **SSU2 payload packing**: several I2NP messages per data datagram (NTCP2
   already batches up to 8 blocks per frame after P-08). Saves a header and
   an AEAD tag per small message; needs the Ack window and `unacked`
   bookkeeping to stay per-datagram.

## W5 — Address publication without UPnP (DONE — 2026-10-31)

Since audit C-01 the router never asks a clearnet service for its address.
With `advertise_direct = true` and no IGD the RouterInfo stayed unpublished
until a peer reported the endpoint, which produced the startup WARN pair
(`UPnP IGD discovery failed` + `publishing an UNPUBLISHED NTCP2 address`).

Delivered:

1. **`external_ip` / `external_ip6` config fields.** Validated as globally
   routable literals (`external_ip::parse_config_v4/v6`); a private, loopback,
   CGNAT, link-local or wildcard value is rejected with a warning and the
   peer-reported path stays in charge. Nothing is probed.
2. **Applied at startup and on change.** `main.rs` prefers the configured
   address over UPnP discovery; the web console applies an edited value
   immediately (`set_external_ip` republishes the RouterInfo) — no restart, so
   a typo can be corrected without dropping every session.
3. **Peer-reported endpoints stay authoritative for SSU2** — the manual
   address only seeds the publication decision.

Tests: `external_ip::tests::config_external_ip_validation`.

## W6 — Client-layer parity (TODO)

1. Encrypted LS2 (store type 5) publication via I2CP — blocked upstream too
   (the managed reference TODO: the inner set needs a lease-refresh protocol). Re-check every
   few months.
2. Align `tunnel_length_variance` defaults with the managed reference per pool
   (`TunnelPoolSettings`: client 0, inbound exploratory 1 on fast routers);
   our single default is 1 for every pool. — **DONE 2026-11-13**:
   `TunnelPoolConfig` carries `outbound_length_variance` /
   `inbound_length_variance`, the pool mappings copy the managed reference numbers, and
   the config field is a pure override (`None` = those defaults). Test
   `tunnel_pool::tests::variance_follows_reference_defaults_per_pool_and_direction`.
3. Re-run the 2026-10-09 interop set (`meta_live_test.ps1`,
   `b32_live_test.ps1`, `b33_live_test.ps1`, `addressbook_live_test.ps1`)
   against the current build and record the numbers in `task_progress.md`.

## W7 — Platform and operations (TODO)

1. Milestone 7: FreeBSD rc.d script, `capsicum`-based sandboxing, privilege
   separation after binding ports; the daemon path already does
   fork/setsid/umask.
2. systemd unit + tmpfiles for Linux; document `data_dir` permissions.
3. Packaging: refresh `dist/` (static-CRT Windows bundle) from the current
   tree, keep the reseed certs next to the binary.
4. Key-material hygiene (crypto audit **F7**) — **DONE**: `RouterKeys::save_to`
   writes through `i2p_crypto::secure_file::write_secret` (temp file + fsync +
   rename, mode `0600` on Unix; the Windows file lives under the per-user
   `data_dir` and inherits its ACL). Regression test:
   `keys::tests::router_keys_file_round_trips_and_is_owner_only`. The docs must
   still state that the file must not be backed up in the clear.

## W8 — Documentation and process (PARTIAL — 2026-10-31)

1. **DONE** — `docs/README.md` and this file are the audit entry points and are
   updated with every change (see the index tables).
2. **DECIDED** — the tree stays hand-formatted. `rustfmt.toml` now sets
   `disable_all_formatting = true`, so `cargo fmt` is a no-op and no editor
   hook can reflow the workspace; style is enforced by clippy in the gate.
3. **DECIDED** — dead code: `FloodfillDb::iterative_lookup` stays (it now has
   `iterative_lookup_avoiding` and unit tests; it is the Kademlia walk the
   floodfill path will use if lookups become iterative). `debug_run_bin/`
   stays as the reference-interop fixture directory referenced by
   `tools/*_live_test.ps1`.
4. **DONE** — `.github/workflows/ci.yml` runs the real gate on Linux and
   Windows: `cargo clippy --workspace --all-targets -- -D warnings`,
   `cargo test --workspace --locked`, plus a rustdoc build with
   `RUSTDOCFLAGS=-D warnings`. The Markdown link check is a **test**
   (`crates/i2p-router/tests/doc_links.rs`), so it also fails locally.
   The doc build is warning-clean: 33 rustdoc warnings were fixed (byte
   layouts such as `[a:256]` parsed as intra-doc links, three links to private
   or removed items, one stray code fence, two bare URLs). Verified with
   `cargo doc --workspace --no-deps` → `exit=0` under `-D warnings`.
5. **DONE** — the PQ banner is in the headers of
   `rfc_ntcp2_i2p_transport.md` and `rfc_ssu2_i2p_udp_transport.md`.

## W9 — Tunnel health and liveness ranking (PARTIAL — 2026-11-17)
Carry-over from `docs/AUDIT_FULL_2026-10-22.md` §7.2: ~21 % of tunnel tests
still time out, and part of those tunnels are dead before the test runs.

0. **Outbound selection is the managed reference's now** (2026-11-30): one pinned tunnel per
   destination (`RemoteDestination::out_tunnel`), validated by
   `TunnelManager::outbound_ready` and by `RouterContext::is_backlogged` on the
   first hop, plus a per-pool round-robin cursor instead of a random start in
   the lower half of the random build ids. Live: 33 reuses / 6 re-selections
   (85 %) over six proxied requests, `pin_reuse`/`pin_reselect` in
   `/api/status.resources`. Why it matters here: a stable path is what makes a
   stream's RTO meaningful, and abandoned handshakes are what a remote site's
   connection throttle counts.

1. **DONE** — `send_failed` is now counted per outbound tunnel
   (`OutboundTunnel::send_failed`) and three consecutive hand-off failures mark
   the build suspect through the same `test_failures` map the pool selection
   reads, so a tunnel that black-holes cells leaves the selection set before
   the next test cycle. Exposed in `/api/status` (`outbound_tunnels[].send_failed`).
   Test: `tunnel::tests::send_failures_mark_tunnel_suspect`.
   `unknown_inbound_data` stays a router-wide counter — the tunnel id is
   unknown by definition, so it cannot be attributed to a build.
2. **ALREADY PRESENT** — selection already weights latency:
   `TunnelManager::pick_established` skips tunnels whose test EWMA exceeds
   750 ms while alternatives exist, and `process_tunnel_test` maintains that
   EWMA (`(*l * 3 + dlt) / 4`).
3. **MEASUREMENT — live152 (2026-11-25, 15 h 14 min)**: 37 006 tunnel tests
   ok / 5 634 timeout = **86.8 %** (up from the 82.4 % of live59 and the ~79 %
   of the 2026-10-22 baseline), with 2 858 tunnels removed after repeated
   timeouts. The same run exposes the remaining half of the criterion: the
   outbound pool depth **decayed from ~30 to 9–17** over the run while the
   inbound pool held at 27–31, so "success rate stays above baseline" is met
   but "pools hold their configured counts" is not, at 15 h uptime. See
   `docs/AUDIT_FULL_2026-11-26.md` §8.
4. **DONE (2026-11-17)** — failure attribution: a timed-out test used to
   strike both legs of the pair, so one dead inbound gateway failed healthy
   outbound tunnels (live122: 1 909 timeouts, 1 170 removals in 6.7 h, client
   pools pinned at `out=0/10`, remote canary 6/35). The attribution is now
   directional: the **outbound** leg takes one strike per distinct partner and
   dies only with `TEST_FAILURES_TO_FAIL` (2) different inbounds, while the
   **inbound** leg keeps counting every strike (a gateway that fails a test
   must die fast — the first attempt, symmetric dedup, let bad inbounds
   survive and pushed `out` back to `3/10`, `1/10` on live123). An inbound
   with `received_msgs == 0` two minutes after a failed test is dropped
   (`DEAD_INBOUND_MIN_AGE_MS`). live124 (11 min): tests **461 ok / 76
   timeout** (86 %), both client pools back to `out=13/10` and `out=18/10`
   (`in=28`), 39 removals, `ERROR` 0 — the remote canary still reports
   `no response` for `stats.i2p`, which is the separate A1 reply-path bug.
   Test: `tunnel::tests::tunnel_test_sweep_marks_suspect_then_removes`.

---

# NetDB across a restart (why there is no startup purge)

The question comes up every time someone restarts the router onto an old
table, so it is recorded here: **the purge already happens, and making it
earlier or broader was measured to be harmful.**

- `netdb.load_binary` loads the whole table; `spawn_netdb_gc` then runs every
  60 s and deletes only entries past the **27 h hard expiry**
  (`MAX_EXPIRATION_TIMEOUT_SECS` in `gc_unreachable_routers`). Two guards delay
  it: no deletion in the first **10 minutes** of uptime, and none while the
  table is at or below **90 routers** (`MIN_ROUTERS`).
- Everything between the short timeout and 27 h is **marked unreachable, not
  deleted** (the C++ reference `NetDb::ExpireRouterInfos`). That is not caution for its own
  sake: deleting at the short timeout was measured — 851 371 RouterInfos pruned
  in 65 h (live65) alongside 80 865 builds rejected with
  `ShortTunnelBuild: next hop unknown` and 5 767 cells dropped with
  `tunnel delivery: next router not in NetDB`, because peers were still
  building tunnels through routers whose RouterInfo had just been evicted
  (see **W2**).
- **The restart-after-downtime case is the one that looks like it needs a
  purge, and it is exactly the one where a purge does not help.** On
  2026-11-13 a router restarted onto a table that was entirely older than 27 h;
  the first GC pass removed 47 431 of 47 536 entries and the router rebuilt
  from the ~100 RouterInfos the startup reseed brought. Doing that at t = 0
  instead of t = 10 min would not have saved a single useful entry — it would
  only have removed the window in which those entries still serve as next-hop
  targets and keep the floodfill count above `MIN_FLOODFILLS`.
- Freshness on a **running** router comes from traffic, not from the file: a
  15 h live run updated 608 217 peer RouterInfos and stored another 1 579 from
  `DatabaseStore` (`docs/AUDIT_FULL_2026-11-26.md` §4). A restarted table
  re-ages within minutes.

---

# Transit recovery after a reachability blackout (why transit is ~0 for the
# first eight minutes)

Symptom, seen 2026-11-26: the router starts with a dialable address, inbound
peers connect immediately, the NetDB is full (40 561 routers, 2 170
floodfills), **and transit tunnels stay at ~15 for the first minutes before
ramping to hundreds**. It looks like a floodfill regression. It is the
network's memory of us, not our code.

- Peers keep a `RouterProfile` per router. After any period in which we were
  not dialable — an `advertise_direct` router that had to publish an
  **UNPUBLISHED** address because UPnP failed, a NAT/ISP change, a long
  downtime — every peer that tried us records *unreachable*.
- That mark **removes us from hop selection**: the C++ reference's `NetDb` requires
  `!r->IsUnreachable() && !r->GetProfile()->IsUnreachable()`
  (the reference source, `:1325`, `:1340`), and floodfills are filtered on their
  profile specifically. The mark expires after
  `PEER_PROFILE_UNREACHABLE_INTERVAL = 480 s` and is
  cleared early by a successful connection.
- Measured ramp on the dev box (same identity, same config, NetDB loaded from
  disk; start 20:56):

  | wall clock | transit | transport sessions | SSU2 sessions |
  |---|---|---|---|
  | 21:00–21:05 | 14–20 | 250 | 48–90 |
  | 21:07 | 41 | 564 | 251 |
  | 21:13 | 110 | 809 | 343 |
  | 21:18 | 190 | 1153 | 523 |
  | 21:26 | 266 | 1382 | 633 |

  Growth starts at **21:04, i.e. exactly 480 s after the start** — the first
  peer profiles expire and we re-enter hop selection. For comparison live152
  (an identity that had been reachable for days) had `transit=542` after five
  minutes.
- **Do not restart during the ramp** and do not read transit as broken before
  ~10–15 minutes have passed. A restart does not shorten the window: the marks
  live on the peers, and each restart also tears down the transit tunnels that
  have already been built.
- Check dialability directly instead of transit: `inet 2048` established
  connections (peers dialling in) plus
  `UPnP port mapping added …` in the log and, with `RUST_LOG=debug`,
  `external IPv4 detected via UPnP ip=…` (the address is deliberately not
  logged at the default `INFO` level). `advertise_direct is enabled but no
  external IP was detected; publishing an UNPUBLISHED NTCP2 address` at WARN
  is the line that starts a blackout.

---

# Client tunnel settings vs the references, and how a site is opened

Measured 2026-11-27 against both reference configurations.

| | this router | the C++ reference | the managed reference |
|---|---|---|---|
| client (proxy destination) tunnels, **per direction** | **10** | 5 | 2 |
| client hop length out / in | 3 / 3 | 3 / 3 | 3 / 3 |
| client length variance out / in | 0 / 0 | 0 / 0 | 0 / 0 |
| exploratory tunnels, per direction | 4 | 3 | 2 |
| exploratory hops out / in | 3 / 2 | 2 / 2 | 3 / 2 |
| exploratory inbound variance | 1 | 0 | 1 |

**The tunnel settings are not the problem** — they are at or above both
references, so "not enough integration" is not a pool-size issue. Two real
integration defects were found instead and are fixed:

1. **The request leg did not reach the floodfills** (A1.14): every lease-set
   lookup rode an outbound tunnel and got zero answers from 630 attempts.
   Direct send fixed it (2 answers from 11 sends, `stormycloud.i2p` cold in
   2.1 s).
2. **We open one I2P stream per HTTP request** (A1.16), so one page load is
   10–30 simultaneous streams to the same eepsite, and the managed reference's server-side
   `ConnectionManager` throttles that per source destination and answers
   `429 Denied — "Denied due to excessive requests."` with `Retry-After: 900`.
   The proxy now caps 4 streams per destination and honours the cooldown.

How a request actually travels:
`browser → 127.0.0.1:4444` (HTTP proxy) → name resolution (address book, then
a b33 blinded lookup for `.b32.i2p` names, then a plain base32 hash) → our
client destination's pool (10 outbound / 10 inbound tunnels) → lease-set
resolution (`dest.rs`: cache → NetDB → lookup at the three closest floodfills)
→ `TunnelGateway` through an outbound tunnel → the eepsite's inbound tunnel.
One TCP connection in the browser is one I2P stream, and the stream is created
before the request head is forwarded, so a name that is not resolvable yet
costs a whole stream.

Remaining gap (A1.17): a name whose destination publishes an **encrypted**
lease set (`stats.i2p`, `zzz.i2p`) only enters the b33 path **after** a failed
send marked it a blinded candidate, and the background resolution takes ~60 s.
Until it lands, the address-book branch used to hand back `Identity(d)` — a
destination with no plain store — so the first page load failed. **Fixed:** the
callback now returns `ResolvedDest::Pending`, and the HTTP proxy polls for up
to 60 s instead of opening a doomed stream (SAM/BOB/I2CP keep their fast-fail
`hash() -> Option`). The first request of a *brand-new* ELS2 name still pays
the marking round, because the destination only becomes a candidate after one
failed send.

**A1.21 (2026-11-28): withholding the identity was too strong.** Reporting
`Pending` for an address-book name while the b33 lookup ran is only right when
the destination really publishes an encrypted set. `stats.i2p` publishes a plain
one, so the mark was a stale guess, no plain lookup was ever attempted, and the
name became unresolvable forever (`subscription host stats.i2p still
resolving`). The callback now starts the b33 lookup **and** returns the direct
identity, so the working path is never blocked; a resolved inner set still wins.
`Pending` is reported only for `.b32.i2p` names whose blinded lookup is running.

**A1.18 (fixed the same day): the candidate mark was permanent.** Nothing in
production called `clear_blinded_candidate`, so one transient lookup miss sent
**every later** request for that name down the ELS2 route — which cannot work
for a destination that publishes a plain set. `stats.i2p` publishes one, so
after an early miss it was unreachable for the rest of the run. The callback
now let a plain lease set under the destination's own hash win and drops the
mark; verified by the b33 path going silent for `stats.i2p`. Reference note:
the intended cross-check — running the C++ reference beside this router — was
blocked by Windows Defender flagging the downloaded reference executable (a
known false positive for I2P software); the defender report was left in place
rather than whitelisted.

**`stats.i2p` after the fix: solved — it was throttling our *destination*.**
The site keeps the managed reference's three per-peer streaming throttles (`ConnThrottler`
with 60 s / 1 h / **24 h** windows, keyed by the source destination hash) and
answers an over-limit source with `429 Denied` + `Retry-After: 900`. A day
bucket outlives that hint by hours, which is why an idle hour changed nothing
while `i2p-projekt.i2p` opened in 3.9 s on the same tunnels. **A fresh client
destination fixed it on the first try**: `stats.i2p` **200 in 2.05 s**,
`i2p-projekt.i2p` **302 in 0.71 s**. The old keys are kept
(`destination.keys.json.old-20261127-1540`), so the rotation is reversible —
and an older `destination.keys.json.bak-throttle-20261025` shows the same
medicine was used before. Rule of thumb for the future: a site that answers
`429` once and then stays silent for hours is throttling **this destination**;
wait for the day bucket or rotate the identity, but stop probing.

**Why no reference router was obtained (2026-11-27, for the next attempt).**
Three routes were tried and each was blocked by the environment, not by the
task:

1. A prebuilt Windows archive of the C++ reference from GitHub — Windows
   Defender quarantines the executable as a trojan/PUA. Whitelisting it is a
   security-policy change on the operator's machine and was deliberately
   **not** done.
2. Building the C++ reference source — no CMake, no compiler, no Boost/OpenSSL
   on this box.
3. The managed reference 2.14.1 — a managed runtime (version 21) was fetched
   and works, but neither installer is usable unattended: the native installer
   is blocked by SmartScreen in a non-interactive session, and the
   cross-platform installer's `-console` mode reads from a real console
   (jline ignores a redirected stdin), so it stops at the language prompt. On
   a desktop with the GUI available, the graphical installer finishes in a
   minute and the router then answers the same questions.

### Verified end to end, 2026-11-27 (after A1.14/A1.16/A1.17)
One run, one live name, both paths — the proxy and the router's own canary
reached the same site in the same minutes, which is what proves the proxy path
is sound:

| probe | result |
|---|---|
| **proxy** `GET http://i2p-projekt.i2p/` | **302 in 9.99 s** |
| **canary** `i2p-projekt.i2p` (same run) | 302 in 7.96 s |
| `stored LeaseSet from DatabaseStore` | **52** lease sets in ~2.5 min |
| `stormycloud.i2p`, warm lease set | 200 in 1.4–2.8 s |
| `stats.i2p` | 429 from the site (A1.16 gate now backs off); its ELS2 never arrives |

Cross-check worth remembering: five names taken from the local address book —
`identiguy.i2p`, `eepsites.i2p`, `redzara.i2p`, `i2pwiki.i2p`, `no.i2p` — all
failed 5/5. Those are stale subscription entries, not a router regression: the
same build opened `i2p-projekt.i2p` and `stormycloud.i2p` in the neighbouring
runs. **Test a suspect "the router is broken" claim against a canary name from
this table before trusting a batch of address-book names.**

---

# Client path: why the first request fails and a refresh works

Symptom, 2026-11-26: `http://stormycloud.i2p/i2p/` fails on the first try and
opens **almost instantly** on refresh; `stats.i2p` never opens. Measured on the
live router with `i2p_router::dest=debug,i2p_router::b33=debug`:

| request | result |
|---|---|
| stormycloud, lease set cached | 200 in **1.6 / 6.4 / 6.6 / 6.7 / 21 s** |
| stormycloud, lease set missing (3 tries) | no bytes at **150 s** each |
| identiguy.i2p, i2pwiki.i2p (cold, never resolved) | no bytes at 70 s |
| echelon.i2p, false.i2p, zzz.i2p, i2p-projekt.i2p via proxy | no bytes at 110 s |
| i2p-projekt.i2p **canary** (router's own destination, same run) | 302 in **3.6 s** |
| stats.i2p canary | Reset after **99.1 s**, `send_stream_id=0` |

- **The split is the lease set, not the site.** Every success had a cached set;
  every failure was a destination whose set had to be fetched. The router's own
  canary resolved `i2p-projekt.i2p` in 3.6 s in the same run in which the proxy
  timed out on it, so this is a per-attempt lottery, not a global outage.
- **The lease-set walk runs but is not answered.** 93 `initial=true/false`
  lookups for `stormycloud.i2p` (`e78bb561…`) over 7 minutes produced **zero**
  sets. `DatabaseSearchReply processed` does arrive and the walk hops
  (`netdb: lease set lookup hopped to the next floodfill`), so the requests
  leave the router and the floodfills answer "not found" — the A1 item.
- **The reply-tunnel leg is not the fix.** Re-running the same requests with
  `I2P_LOOKUP_PRIVATE_REPLY=1` (`dest.rs`, reference-style reply tunnel instead of a
  direct reply) left cold lookups just as unanswered: `identiguy.i2p` and
  `i2pwiki.i2p` still returned nothing. The two stormycloud successes in that
  run were served from the set cached minutes earlier, not by the new leg.
- **stats.i2p has a valid set and still fails.** `canary lease set state
  name=stats.i2p leases=2 valid=2 age_secs=319 expires=599` followed by
  `canary failed (no response) ms=99100 … send_stream_id=0 in_flight=1`: the
  SYN is sent to a live lease and no SYN-ACK comes back. That is A1.1 at
  destination granularity and it is independent of the lookup problem above.
- `I2P_LOOKUP_TUNNEL_DIRECT_REPLY` / `I2P_LOOKUP_PRIVATE_REPLY` are the
  diagnostic switches for this split; the HTTP proxy's 120 s first-byte
  timeout and 300 s retry budget sit *above* the streaming layer's own ~99 s
  reset on purpose (a shorter cap starts a second stream while the first is
  still retrying, which doubles SYNs into the same per-source counters).
- **A/B on the reply leg, 2026-11-26** (two 7-minute runs, identical scenario,
  new counters): direct reply stored **42** lease sets out of 66 arrivals, the
  reply-tunnel mode (`I2P_LOOKUP_PRIVATE_REPLY=1`, 8 tunnels picked) stored
  **29** out of 63. HTTP: `stormycloud.i2p` 200 in 17.1 s cold and
  **2.8 s** on the second visit (direct) versus 16.4 s / **1.4 s** (tunnel);
  `stats.i2p` and `zzz.i2p` failed 6/6 in both modes and the canary 3/3, so
  the residual is A1.5 (SYN sent against a valid lease, no SYN-ACK), not
  resolution. **Verdict: keep the direct default.** the managed reference's `LookupThrottler`
  (14 lookups / 2 min per `(from, replyTunnel)` from a floodfill) and the C++ reference's
  reply-tunnel+ECIES form argued for the tunnel, but the measurement on this
  box says the receive leg still loses more than the throttle costs — revisit
  only with a longer paired run.
- **The request leg was the dead one (2026-11-27, A1.14).** A 3.5-minute
  `i2p_router=debug` trace of one destination's whole dialogue: **630 lookups
  to 458 floodfills, 17 answers, and zero of them from a peer we had asked** —
  every stored lease set arrived as an unsolicited push, while we answered
  2 455 lookups ourselves. All of those lookups went through an outbound
  tunnel (`no direct session to the floodfill`); RouterInfo publication, which
  dials a session, does get confirmed. Sending the lookup **directly** fixed it:
  23 direct sends → 4 answers, 11 sends → 2 answers, and `stormycloud.i2p`
  loaded in **2.1 s** cold. Direct send is now the default whenever the reply
  is direct (the tunnel hid the request from our own OBEP and from nobody else,
  since the answer already goes to our router hash);
  `I2P_LOOKUP_TUNNEL_SEND=1` restores the old path.
- Reseed is a **bootstrap** trigger, not a refresh: it fires on
  `count < threshold` (default 25) and on a floodfill shortage
  (`< MIN_FLOODFILLS` = 5). The hourly `auto_reseed_interval_secs` refresh
  applies only after a process has reseeded at least once — a start that
  loaded a healthy `netdb.dat` skips it (`time_reseed_applies`), because
  `last_reseed_ms` is in-memory and every launch used to look like
  "never reseeded". Measured 2026-11-26: a start with **40 534 routers and
  2 167 floodfills** downloaded a full reseed bundle before that guard.

What *is* worth doing, if the concern is stale entries rather than expired
ones: make the reseed trigger look at **reachable/connected** peers instead of
`netdb.count()`, since a table of 48 k entries from yesterday passes the count
check. Not done yet — no measurement says it matters, and the hourly reseed
plus peer traffic already covers it.

---

# Verification gate (every change)

```
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

Notes that cost us time before:

- The incremental cache in `target/debug/incremental` can be corrupted by an
  interrupted build (`did not finalize incremental compilation session` /
  `LNK1120: unresolved externals`). Use `CARGO_INCREMENTAL=0` or
  `cargo clean -p <crate>`.
- On Windows the MSVC environment must be loaded first: `cargo` fails with
  "linker `link.exe` not found" when `vcvars64.bat` was never sourced.
- A full `cargo test --workspace` run is now ~40 s (871 tests). It used to be
  ~10 min because `daemon::tests::test_shutdown_request` waited the full 90 s
  production shutdown timeout; the test now uses 1 s.
- Live runs: keep the log in a file and analyse it with `tools/profile-log.ps1`
  (whole-log histogram) or `tools/analyze-log.ps1` (fixed counters) — a public
  port produces thousands of expected-outcome lines per minute, and at DEBUG a
  15 h run reaches 4 GB.

# Deliberate divergences (do not "fix" without re-reading)

Register of decisions that an audit will flag again; each one is a choice,
not an oversight.

| Divergence | Reference behaviour | Why we keep ours |
|---|---|---|
| NTCP2 PQ marker branch on `x[31] & 0x80` | the C++ reference does the same | removing it breaks PQ interop; timing effect ≈ µs |
| SSU2 `half_open_limit = 64` | the C++ reference bounds receive queues instead (`2500`/`500`) | our admission policy; measurement in W4 |
| Bandwidth defaults 300/60 KB/s | the managed reference `i2np.bandwidth.*` defaults | we previously ran unlimited; the pacer was inert |
| `max_transit_tunnels = 2000`, `session_dial_cap = 300` | the two reference implementations client-sized pools | a floodfill raises them via config |
| `tunnel_length_variance` only lengthens | the managed reference `getLengthVariance` | a negative variance is not exposed; shortening cut the anonymity set |
| Tag-first garlic dispatch | the C++ reference tries the destination keys in order | avoids one X25519 DH per hosted destination |
| No clearnet "what is my IP" probe | the two reference implementations never do it either | audit C-01: it leaked the router and let a MITM choose our address |
| SSU2 receive window refuses packets ≥ 256 above the base | the C++ reference keeps an out-of-sequence set and `HandleAckRange` skips unmapped ranges | advancing the ack base across such a gap would tell the peer those packets arrived and make it drop them from its resend queue (C-08); the RTO path closes the gap instead |
| An Ack block in **every** data packet | the C++ reference `SendData` does the same | not a divergence — recorded here because a review filed it as "ACK throttling missing" |
| RouterInfo without netId is unreachable | the C++ reference, the managed reference both require netId == 2 | recorded because a review asked us to tolerate it; neither reference does |
| Exploratory **RouterInfo** lookups go **direct** (dial when no session); lease-set lookups go through our outbound tunnel and ask for the answer in our inbound tunnel | The C++ reference routes both through a tunnel with a reply tunnel (`LeaseSetDestination::SendNextLeaseSetRequest`) | exploratory RI lookups: tunnel-routed requests were never answered by any floodfill (live79 sent 15 and got 0 `DatabaseSearchReply`, while direct requests did get replies and the NetDB grew ~1 RI/min), so the walk dials instead (the C++ reference `Transports::SendMessage` semantics). Lease-set lookups **do** use the tunnel path since 2026-11-16 — the difference was the reply tunnel, which is now requested explicitly (`reply_ident` = gateway, `reply_tunnel_id`); live112/live115 send every lookup that way with 0 direct fallbacks and the answers are accepted (`docs/AUDIT_TRIAGE_2026-11-16.md` row 10) |

# M1/M2 — measured and closed (2026-11-29)

Three sampled runs (`/api/status.resources` once a minute, plus the
`router resources` line) replaced the guesswork that the two rows in
`docs/PLAN_W1_W9.md` had been carrying.

**Instrumentation.** A tracked global allocator (`crate::heap`) reports live
heap, its high-water mark, and separately the bytes held by allocations of
4 MB or more. The process reports RSS **and** commit (commit on Windows;
Linux reads RSS from `/proc/self/statm` and macOS reports its peak RSS —
neither has a per-process commit charge). The tunnel manager reports
per-direction build results and per-reason removals (`out_expired`,
`out_test_failed`, `out_suspect`, `in_expired`, `in_dead`, `in_test_failed`,
`skip_no_reply`, `reply_borrowed`). All of it is on `/api/status.resources`.
NTCP2 publishes its inbound drops and handshake/frame failures
(`ntcp2_inbound_dropped`, `ntcp2_handshake_errors`, `ntcp2_framing_errors`),
and the whole snapshot is served by I2PControl's `RouterInfo` result too
(the `resources` block, plan Step 6), so a monitoring client can use either
protocol.

**M1 — RSS growth.** There is no leak in our collections. Live heap is flat
wherever the session table is flat (179 → 198 MB over 33 min, with NetDB,
profiles and tunnels all flat), while RSS sawtooths 330 → 410 → 328 MB in the
same run: the allocator is holding pages it cannot return. Where heap does
grow, it grows with the session table (~76 KB per session on top of a ~70 MB
base), and the table had reached **3 571 entries against a `session_max` of
900** because the idle reaper never fired — it stopped at the first peer with
traffic in the last 10 minutes, and on a busy floodfill every peer qualifies.
The population itself is in reference range: the managed reference's per-transport limit for an
unlimited-bandwidth floodfill is ≈1 785 NTCP + ≈2 975 SSU connections.
Two fixes: the reaper now walks the quietest 200 peers and makes up to 24 real
SSU2 closes per tick (verified live: `closed=24/15/17`,
`quietest_age_secs` 2 125–3 118 s), and `NetDb::save_binary` streams through a
`BufWriter` in 512-entry batches instead of building one 49 MB `Vec` every five
minutes. What remains is allocator retention, which is a long-run observation,
not a bug.

**M1 follow-up, measured 2026-11-29 on the fixed build.** The constant 53 MB
ig_live block that every run showed from the seventh second is **gone**:
a fresh process reports ig_live_mb 5 → 10 MB while ig_peak_mb stays at the
~100 MB startup transient (the 
etdb.dat load), and heap grows only with the
session table (47 MB at 20 s with 0 sessions, 167 MB at 5 min with 3 181). Nothing
structural is left to hunt there; the 4–8 h run is now only a confirmation that
RSS stops its old climb.
**Transit capacity, measured 2026-11-29.** "How many transit tunnels do we
carry" turned out to have no configured answer: max_transit_tunnels is 5 000
and congestion sat at 19 % (rejection starts at 70 %), with zero congestion
rejects in a 105-minute run. 	ransit_tunnels rose 13 → 997 over that run,
tracking NetDB recovery (6 017 → 29 682), so the ceiling is arithmetic:
active ≈ accepted × fraction that gets traffic × 660 s. Of 997 registered
tunnels, 528 had carried traffic and 469 had not — and those are younger than
2 minutes by construction, because an unused transit tunnel is dropped at
2*TUNNEL_EXPIRATION_THRESHOLD exactly as the C++ reference does
(reference source).

What we refuse, measured with new counters: **332 accepted, 14 next-hop-unknown,
2 reply-unknown out of 348 requests = 4.6 %**. Earlier log-only readings said
"80 %" and then "~10 %"; both were wrong, because accepted builds are silent
and only refusals are logged. The long-build handler also refused without
asking for the missing RouterInfo — the short handler already did — so both now
recover it.
**M2 — outbound pool depth.** The loss is **build replies that never arrive**,
not tunnel removals. Over 33 min: 631 builds started, 162 outbound and 153
inbound promoted (25 %/24 %), while 165 outbound and 129 inbound builds were
pruned as expired and 245 tunnel tests timed out — most of the loss happens
before a tunnel exists. On a warm 40-minute run the pools held their targets
the whole window (5/5 and 23/23 against 4 and 20) at 28 %/35 % build success.
The reply-hop coupling is real but secondary: `skip_no_reply` counted 36
refusals at startup only, and `reply_borrowed` was 0 on a warm run, so the new
fallback ladder is insurance against a stuck pool (the managed reference `BuildRequestor`'s
reason for having one), not the explanation. Path reuse on replacement is
**not** the lever: the C++ reference's `RecreateOutboundTunnel` deliberately rebuilds
exploratory tunnels with fresh peers (`if (IsExploratory() || tunnel->IsSlow())`),
and our code already matches that, so reusing the path for exploratory pools
would be a divergence rather than a fix. What is left is why so many build
requests never get a reply at all.

