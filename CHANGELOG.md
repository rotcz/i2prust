# Changelog

All notable changes to this project will be documented in this file.
Format: Keep entries brief. Unreleased section collects changes pending the next tag.

## [Unreleased]
### Added

- **Local release packaging scripts** (2026-12-20).
  `packaging/linux/build_release.sh`, `packaging/windows/build_release.ps1`, and
  `packaging/freebsd/build_release.sh` reproduce the installer and archive
  artifacts of `.github/workflows/release.yml` from the command line without
  GitHub Actions, writing them to `dist/` with `SHA256SUMS`; see
  `packaging/README.md`.

### Fixed

- **MTU hardening: RouterInfo deadlock, I2NP preservation and honest SSU2 MTU**
  (2026-12-12, plan `SSU2_MTU_HARDENING_PLAN_2026-12-12.md`, steps 1.1–3.3).
  A `RouterInfo` is built and signed outside the `local_ri_sync` mutex with a
  generation re-check and an `ri_publish_pending` flag, so a re-entered publish
  neither deadlocks nor loses the deferred upload inside the anti-debounce
  window. A local send refusal returns `SendError::MtuRefused` and re-fragments
  only the unsent remainder of the I2NP message, and the `unacked` entry
  survives until the RTO re-fragmentation is accepted. In SSU2 the outgoing
  ceiling is `proven_out_mtu`: ordinary acks and inbound handshake sizes no
  longer raise it, an inbound `SessionConfirmed` no longer clamps it, `1318`
  and `1338` bytes are the step boundaries, and `PeerTest`/`HolePunch` check
  the serialized datagram length. `EMSGSIZE` is never proof of delivery for
  `N - 1`: it only caps the ceiling, closes a path that refuses 1280 bytes and
  feeds no uplink sample; the empty `PmtuCache` starts at 1280, `SessionCreated`
  errors are accounted, and a probe carries an explicit `SendContext` instead
  of being guessed by length. The scanner runs on monotonic clocks, pauses on
  peer silence and resumes on traffic, drops the caps of the migrated path and
  shares one engine-wide ping budget. The `UplinkMtuEstimator` accepts only
  full-base scans with `DF` from an `Established` session (`allow_full_scan`),
  `set_mtu` hot-applies to live sessions, and `mtu_snapshot` has no side
  effects. A family below 1280 bytes is `usable = false`: it publishes no SSU2
  address and is never dialed, a physical MTU below 1280 cannot be masked by a
  larger manual value, and `/api/settings` rejects manual values outside
  1280–1500. ML-KEM stays available: `1280..1317` (IPv4) and `1280..1337`
  (IPv6) bytes publish `pq=3` and a `pq=4` dial falls back to ML-KEM-512
  instead of classic, a change of bind host or MTU resets the uplink consensus,
  and `Streaming::set_mtu` never goes below `MIN_DATA_PACKET_SIZE`.

  Validation (mode C): `cargo clippy --workspace --all-targets --offline
  --locked -- -D warnings` and `cargo doc --workspace --no-deps --offline
  --locked` with `RUSTDOCFLAGS=-D warnings` are clean; `cargo test
  --workspace --all-targets --offline --locked` passes 1650 tests with 0
  failures (4 ignored); the release `udp_bulk_throughput_probe` runs six
  series at 17.2 / 16.7 / 13.7 / 17.4 / 15.2 / 16.8 MB/s (median 16.8 MB/s,
  inside the plan's 16–21 MB/s band at the median; each probe measures about
  60 ms, so one scheduler hiccup moves a series by several MB/s).

- **In-band SSU2 path-MTU discovery and our own uplink consensus**
  (2026-12-12, plan `SSU2_INBAND_MTU_PLAN_2026-12-12.md`, steps 1.1–3.3).
  Datagrams outside a session or inside a handshake no longer pad themselves
  up to 1500 bytes: `PeerTest` 5–7 and `HolePunch` pad 0–31 bytes (at most
  1280), an IPv6 `SessionConfirmed` fragments on the 1280-byte floor for every
  version (ML-KEM-768 included) and `SessionCreated` pads moderately, which
  removes the `EMSGSIZE` (code 40 / 90 / 10040) avalanche on IPv6 tunnels.
  `EMSGSIZE` is a `debug!` event now and acts as the authority: it caps the
  ceiling immediately and records the proven size in `PmtuCache` (probes and
  handshakes included), and a ceiling proven below 1318 bytes (IPv4) / 1338
  (IPv6) abandons ML-KEM-768 and the doomed retries. Discovery is fully
  decoupled from content: an empty `Data` ping (`IMMEDIATE_ACK_REQUESTED`,
  `DateTime` when due + `Ack` + `Padding` sized so the IP packet is exactly
  the probed size) binary-searches the steps 1280…1500, finding PPPoE 1492,
  6in4 1480 and WireGuard 1420 in one to four pings, never shrinking the
  working MTU on silence and re-checking a completed scan 180 s later.
  Every completed scan feeds a per-family `UplinkMtuEstimator` over
  independent peer subnets (`/16` IPv4, `/32` IPv6; 16-entry window,
  30-minute TTL): one witness at the base MTU clears the ceiling, four
  subnets below it reveal the hidden uplink by their maximum, a peer's own
  `mtu` can never lower our estimate, and new sessions start at
  `min(configured, inferred)` except one full-range re-probe per 15 minutes.
  The router publishes the consensus: `mtu=<N>` and the `pq` decision follow
  the measured uplink (`ssu2-probed`), a family that cannot carry the hybrid
  handshake stops advertising `pq=4`, a change republishes at most once per
  3 minutes, and `/api/status.mtu` plus the Overview MTU card show the probed
  value and its witness subnets.

  Validation (mode C): `cargo clippy --workspace --all-targets --offline
  --locked -- -D warnings` and `cargo doc --workspace --no-deps --offline
  --locked` with `RUSTDOCFLAGS=-D warnings` are clean; `cargo test
  --workspace --all-targets --offline --locked` passes 1620 tests with 0
  failures (4 ignored); the release `udp_bulk_throughput_probe` runs
  17.5–21.3 MB/s over three series (median 20.5 MB/s, inside the recorded
  15.9–19.8 MB/s baseline band and above it at the median).

- **Follow-up remediation: SSU2 handshake edges, hot-path lock contention and
  allocation-free NetDB/streaming paths** (2026-12-12, plan
  `CODE_STATE_FOLLOWUP_PLAN_2026-12-11.md`, steps 1.1–3.3).
  SSU2 clamps `SessionRequest` padding against the MTU when the packet is
  re-sent after a `Retry` (the `RelayTagRequest` option included), so an
  ML-KEM-768 handshake no longer overflows the link, and a `NewToken` is spent
  only after the AEAD verifies. The spoofing path takes one `global` lock
  instead of three, half-open accounting is a single atomic update instead of
  a walk over all eight shards, and deferred ACKs are drained on the transport
  tick without a `tokio::spawn` per batch. The shaper gives
  `SendClass::Local` its own queue and turnstile, so local client traffic
  takes the 25 % `floor` reserve past a waiting transit backlog. The SAM/I2CP
  bridges wait for stream connect on a notification instead of a 200 Hz poll,
  `open_immediate()` removes the 20 ms pause, and `I2CP CreateSession` accepts
  RedDSA, ECDSA and DSA-SHA1 signatures. An unknown-router hit on `OBEP`
  triggers a rate-limited background `RouterInfo` refetch instead of a `WARN`
  avalanche, sessions and floodfill are protected at the 100 000-router cap,
  and `spawn_tunnel_builder` applies the full hop filters; `DSR` reads the
  peer timestamp without cloning `RouterInfo`, and the session establisher and
  tunnel builder batch profile/queue filtering before touching the NetDB.
  Outgoing `New Session` crypto (the ML-KEM encapsulation included) runs
  outside the `DestinationContext` mutex, `remote_by_static` updates in O(1)
  without `retain`, and `clove.payload` is moved instead of cloned.
  `InboundLanes` hands local delivery off the transit lane without `Box::pin`
  per message, and the replay filter hashes the IV with two 16-byte
  `SipHash-2-4` passes under a secret per-process shard salt. The streaming
  `Outbox` is per-peer FIFO queues with a round-robin `ready_order`: a 5 ms
  drain pass visits only the peers it can serve, no longer rebuilding the
  whole `VecDeque` with four temporary hash containers, requeue caps read the
  per-peer totals, and `outbox_stats` walks only paused peers.

  Validation (mode C): `cargo clippy --workspace --all-targets --offline
  --locked -- -D warnings` and `cargo doc --workspace --no-deps --offline
  --locked` with `RUSTDOCFLAGS=-D warnings` are clean;
  `cargo test --workspace --all-targets --offline --locked` passes 1603 tests
  with 0 failures; the release `udp_bulk_throughput_probe` runs 15.9–19.8 MB/s
  over six series (median 17.7 MB/s on a machine at 37 % background load —
  above the recorded ~15.4 MB/s baseline, though below the plan's 24–26 MB/s
  orientation); the P23 two-router stand (`-Stage prep`, `-Stage peer
  -Variants new`) peers A and B (1 session each, 13/3 active tunnels,
  0 pending), keeps `unknown_inbound_data = 0` on both nodes and returns the
  48-byte `small.txt` with a matching SHA-256.

- **Final gate: rustdoc links, the shaper's transit reserve and the test
  contracts it uncovered** (2026-12-11, remediation Step 5.4).
  `cargo doc --workspace --no-deps` with `-D warnings` is clean again: public
  documentation no longer links private items (`ratchet_manager` /
  `ratchet_handshake` internals, `is_directly_published`,
  `Stream::packet_limit`, the streaming sweep helpers, `bind_udp_raw`,
  `Self::send_to`, `pick_lease`, `last_success_secs` and the HTTP-proxy gate
  constants), and the bare `STREAMING_MTU_RATCHETS` links resolve through
  `crate::`. The TUN-07 transit reserve in the shaper is measured against the
  one-second token queue instead of 60 s of saved burst credit: the
  ceiling-sized floor parked every forwarded cell for tens of seconds on a
  link with no saved credit, so a 4 KB/s hop could not forward eight cells
  inside the 2 s hold limit. The SSU2 prompt-ACK test now expects the spec
  §5.1 deferred ack (audit SSU-11) instead of one ack per received datagram,
  and the forward-queue expiry test fills the budget in reserved-band-sized
  batches (TUN-07) before checking that expired cells are released on
  enqueue. `tools/cargo-vs.ps1` gained the `doc` task, keeps `--workspace`
  from conflicting with `-p`, and no longer appends a second
  `-- -D warnings` when `-Extra` already carries it.

  Validation (mode C): `cargo clippy --workspace --all-targets --offline
  --locked -- -D warnings` and `cargo doc --workspace --no-deps --offline
  --locked` with `RUSTDOCFLAGS=-D warnings` are clean;
  `cargo test --workspace --all-targets --offline --locked` passes 1592 tests
  with 0 failures; the P23 two-router stand (release build, `-Stage prep`,
  `-Stage peer -Variants new`) establishes 1 session and 13/3 active tunnels,
  passes 46 encrypted tunnel tests, keeps `unknown_inbound_data = 0` on both
  nodes and returns the 48-byte `small.txt` with a matching SHA-256 through
  the second router.

- **Honest queue, request and console metrics, and privacy of the working
  logs** (2026-12-11, observability audit OBS-01…10, DST-22, BRG-25,
  remediation Step 5.3). A `QueueStat` now receives the stamp of the departed
  element with every dequeue: only the element that actually carries the head
  stamp may move it, so a dequeue from one of several independent FIFOs can no
  longer advance the age of another queue's head, and when the head leaves
  while the caller sees no successor (a push raced the pop) the stamp follows
  the observation clock instead of freezing on the departed element
  (OBS-01/08). The Streaming outbox is no longer approximated by the shared
  gauge at all: `outbox_stats` reads its real head under the outbox lock, the
  registry aggregates the oldest age across hosted destinations, and
  `resources.queue_stream_outbox_oldest_ms` (plus the additive
  `stream_outbox_state.oldest_ms`) is that number. Destroying a
  `StreamingDestination` drains its still-queued packets and returns them to
  the process-wide gauge, so a removed session with a backlog no longer
  leaves them counted forever (OBS-02). HTTP proxy requests hold an RAII
  guard that decrements a new `http_requests_active` gauge on every exit —
  early returns, errors and cancelled tasks included — and
  `resources.http_requests.running` is that gauge instead of
  `started - completed - timeout - failed` (OBS-03). The I2CP session adapter
  stops accounting the shared `app_rx` gauge and `app_rx_wait` histogram
  again for its own internal channel: one message now takes one slot and one
  wait sample, recorded by the dispatcher (OBS-04). The 1 Hz status
  collector skips a tick while a collection is still running
  (`collecting: AtomicBool` + `CollectingGuard`), and snapshot freshness is
  measured from the moment the document is ready, so a sweep longer than the
  2.5 s freshness window is not stale the instant it is stored (OBS-05). A
  console bound to loopback now also requires a loopback *peer* (including an
  IPv4-mapped IPv6 one), and `GET /api/status` / `GET /api/events` refuse a
  foreign `Origin` or `Sec-Fetch-Site: cross-site`, so a `no-cors` GET from
  an arbitrary page can no longer start the collector (OBS-06).
  `mtu_blocked_resends` is displayed in the SSU2 MTU card (OBS-07). Basic
  authentication splits the credentials at the first `:`, so a password that
  contains one works (OBS-09), and `origin_is_local` parses the exact host
  between the scheme and the port/end instead of a prefix test, rejecting
  `http://127.0.0.1.attacker.example` (OBS-10).

  The working logs no longer carry identifiers chosen by the network: the
  48-byte payload hex dumps of the router's streaming bridge are gone (only
  the header stream ids, flags and length are logged at `DEBUG`), the
  per-clove "lease set stored" line moved from `INFO` to `DEBUG`, and
  malformed inbound datagrams log one throttled line per 5 s window with a
  suppressed count instead of one `WARN`/`ERROR` per packet — never with the
  sender-supplied destination hash (DST-22). Destination hashes, base64
  addresses and target host names were removed from `INFO`/`WARN`/`ERROR`
  lines in `dest.rs`, `i2cp_host.rs`, `sam.rs`, `http_proxy.rs` and
  `datagram.rs`; the corresponding `DEBUG` diagnostics are unchanged
  (BRG-25).

  Validation (mode B): `cargo clippy --offline --locked -p i2p-metrics
  -p i2p-streaming -p i2p-client -p i2p-router --all-targets -- -D warnings`
  and `cargo check --workspace --all-targets`. The behavioural regression of
  the changed counters, the throttled logs and the collector gate is covered
  by the full suite of Step 5.4.

- **SSU2 and destination hot paths: range-based ACKs, coalesced ACKs, fewer
  copies and locks, and a fair inbound dispatcher** (2026-12-11, SSU2 and
  destination audit SSU-10/11/12/13, DST-12/14/17/18/20/21, remediation
  Step 5.2). SSU2 ACK processing no longer expands an Ack block into single
  packet numbers and a `HashSet` per datagram: the block stays a list of
  `[low, high]` ranges, and the outstanding-datagram table indexes its
  entries by packet number in a `BTreeMap`, so an Ack is resolved by walking
  only the numbers `range(low..=high)` actually names. The old full-table
  `retain` and the 256-number Ack cap are gone (the history is bounded by
  range count instead), so a set of Ack ranges can no longer be truncated
  before its entry's RTO (SSU-10). Acks for received data are now delayed by
  `max(10, min(rtt / 6, 150))` ms — the same rule as the managed reference
  `PeerState2.ACKTimer.schedule()` and spec §5.1 — instead of sending an
  ack-only datagram for every received one: any data datagram sent in the
  window carries the same receive window, the flush task of a session skips
  itself when `last_ack_base` shows the ack already went out, the
  `Immediate ACK requested` flag and a burst of eight unacked datagrams
  still force one out at once (SSU-11). The receive path hands decoded I2NP
  messages straight to the router (fragments are decoded once, when the
  assembly completes) instead of re-framing every message through
  `encode_ntcp2`/`decode_ntcp2`, the session state watcher is published only
  on a real transition instead of taking the engine-wide mutex on every
  datagram, and the send path appends the Padding block to the built payload
  instead of copying the whole block set into an intermediate buffer
  (SSU-12). The 100 ms maintenance tick no longer sweeps the endpoint token
  tables on every pass (at most once a second), no longer allocates a
  per-shard `HashSet` of live connIDs or a per-shard copy of the connID list,
  prunes the keepalive set in place, and a discarded RTO rebuild no longer
  consumes the periodic DateTime slot: `last_datetime_sent_pn` is committed
  only where a payload really goes out (SSU-13).

  On the destination side, a pushed lease set is verified by SHA-256 digest
  against a small ring of recently verified byte strings, and the Ed25519
  check itself runs on a verifier handle *outside* the destination mutex —
  decryption and clove parsing stay under the lock, the map update takes it
  again for the adoption alone (DST-12). The inbound dispatcher inflates the
  I2CP envelope exactly once: it reads the protocol byte from the gzip
  header and hands the payload to streaming (protocol 6) or the datagram
  service (17/18/19/20), instead of having both services gunzip the same
  message (DST-17). `DataMessage` cloves of one garlic are queued to the
  application inbox *before* the awaited NetDB store of a lease-set clove,
  so a message can no longer be reordered behind a store that has to wait
  for the NetDB (DST-20). One destination may hold at most a quarter of the
  router-wide `ROUTER_APP_ITEMS` budget, and short control packets (a
  Streaming ACK is ~50 bytes) can still use a reserved eighth of the item
  budget once bulk data has filled the general one, so a flood to one
  destination can no longer silence its own ACKs or every other
  destination's messages (DST-14). Debug-only dumps (the 128-byte New
  Session hex, the attached lease-set summary, the inbound streaming packet
  header) are formatted only while `DEBUG` is enabled (DST-18). The SOCKS
  UDP receiver registry moved behind a short synchronous `RwLock` shared
  with the hooks: registration no longer spins 100 × `try_lock` +
  `yield_now` on a runtime thread, and the subscribe token runs from a
  `Drop` guard, so a cancelled or failing association always unregisters its
  receiver (DST-21).

  Validation (mode B): `cargo clippy --offline --locked -p
  i2p-transport-ssu2 -p i2p-client -p i2p-router --all-targets -- -D
  warnings` and `cargo check --workspace --all-targets`. Behavioural
  regression (in particular the delayed-ACK timing and the single-inflate
  dispatcher) is covered by the full suite of Step 5.4.

- **Lock- and queue-free hot paths in the tunnel router, the shaper and the
  NetDB maintenance loops** (2026-12-11, tunnel/NetDB audit
  TUN-06/07/10/11/20/21/23, NDB-04/08/09, remediation Step 5.1).
  The inbound lane of a peer is chosen by a keyed SipHash with a per-process
  random seed instead of the peer key's first byte, which a peer could steer
  to park its own traffic on one lane, and a `DatabaseSearchReply` no longer
  sleeps 360–900 ms per discovered hash inside that lane worker: the handler
  queues up to 256 deduplicated `(target, floodfill)` pairs and returns, and
  one background task sends them at the C++ reference's `DISCOVERED_REQUEST_INTERVAL`
  pace, so a 16-hash reply no longer freezes a quarter of the router's
  traffic for up to 14 s (NDB-04). The shaper class is now chosen by the
  sender rather than by the message type: only this router's own build
  requests carry the queue-skipping `Build` class, while a build it forwards
  or answers for another router's tunnel is transit traffic, and transit may
  never drain the last quarter of the token bucket, which keeps a local
  reserve (TUN-06, TUN-07). The `TunnelPool` outbound/inbound mutex is
  released before `initiate_build` — a build dials and hands the request to a
  transport for up to 10 s, and every pool reader used to queue behind it —
  and the handle is recorded with a short re-acquisition (TUN-10). The
  `TunnelManager` mutex is no longer held across
  `PeerProfiles::build_response`: the per-hop reply codes are collected under
  the lock and applied after it is dropped, for the long and the short build
  replies (TUN-11). The forward queue checks the hold limit on enqueue (a
  hop that stopped draining used to keep its stale cells charged to the
  router-wide budget), keeps the last quarter of both budgets for hops whose
  own queue is small, bounds its send with the 2 s hold limit instead of the
  10 s session timeout, refuses to route a forwarded cell into the 30 s
  dial-on-demand queue, counts `record_forward` only for a cell that really
  entered the queue, and no longer checks the next hop's backlog twice
  (TUN-21). A forwarded message is handed back instead of cloned when its
  send fails — `send_i2np_owned` takes a channel permit before moving the
  message, so the copy the transit path paid per hop is gone (TUN-20). Hop
  selection uses a hash index instead of a linear `find` per hop, build
  latency is recorded only for requests that left the router (a local refusal
  no longer drags the EWMA and the concurrency cap it feeds), and the live
  hop chains are read in one manager lock per direction instead of one per
  tunnel (TUN-23). The NetDB refresh pass takes the oldest entries through a
  bounded selection instead of sorting the whole table every 5 s, the two
  maintenance loops use the floodfill hash index instead of cloning every
  floodfill `RouterInfo`, the floodfill peer set is replaced instead of only
  grown, the router-key snapshot the periodic dialer walks is sorted so its
  rotating cursor is stable, and the live floodfill check no longer creates a
  profile for an unseen peer (which reset its idle clock and kept it from
  ever being pruned) (NDB-08, NDB-09).

  Validation (mode B): `cargo clippy --offline --locked -p i2p-netdb
  -p i2p-router --all-targets -- -D warnings`. The new unit coverage (the
  reserved band, the enqueue-time expiry, the read-only floodfill check and
  the bounded stale scan) is compiled by that gate; running the suite is
  deferred to the full gate of Step 5.4.

- **HTTP proxy: strict CRLF framing, client-identity headers, `Retry-After`
  and the cold-probe race** (2026-12-11, bridge audit
  BRG-18/20/21/22/23/24/34, remediation Step 4.6).
  A request head is now validated as a whole before it reaches the sanitizer:
  a bare `LF` line ending or a lone `CR` (which the lenient head reader
  accepts as a boundary but the origin and the filter may split differently —
  the smuggling primitive of the audit), an obsolete line fold, whitespace
  before a header colon, and a `Content-Length` that is not plain ASCII
  digits, is out of range or repeats with a different value are answered with
  `400 Bad Request` and the connection is closed (RFC 9112 §2.2, §5.1, §6.3;
  BRG-18); a forwarded request that carries both `Transfer-Encoding` and
  `Content-Length` loses the length field, so the origin cannot prefer the
  other framing (§6.3). An origin `Retry-After` is clamped to one hour and the
  cooldown deadline uses saturating arithmetic, so `Retry-After:
  18446744073709551615` can no longer wrap in release or park the
  destination indefinitely (BRG-20); a waiter of a cold-start probe subscribes
  to it while the gate lock is still held, so a probe that finishes in the
  old unlock/subscribe window no longer costs the waiter the full 20 s
  `COLD_START_WAIT` (BRG-21). A trailing `%XX` in a query value is decoded
  (the guard now states the three-byte requirement explicitly; BRG-22). For
  an absolute-URI target the forwarded `Host` is the URI's authority, and the
  `Referer`/`Origin` checks compare against that same canonical host, so a
  client cannot have the proxy dial one eepsite under another eepsite's name
  (BRG-23); an `HTTP/1.0` request is forwarded as 1.0, so a compliant origin
  does not answer it with `Transfer-Encoding: chunked` the client cannot
  parse. The sanitizer drops every `Sec-CH-*` (not only `Sec-CH-UA*`),
  `Priority`, `TE` and `Trailer`, an `Upgrade` that lacks the matching
  `Connection: upgrade`, every field the client itself listed in
  `Connection`/`Proxy-Connection`, and a cross-site `Origin` (BRG-24). A
  request that carries a body is never repeated and never rides a pooled
  stream: the body is read from the browser socket once, so the retry a dead
  pooled stream needs would reach the origin without it (BRG-34).

  Validation (mode A): `cargo test --offline --locked -p i2p-client --lib --
  http_proxy` (88 passed); `cargo clippy --offline --locked -p i2p-client
  --all-targets -- -D warnings`.

- **BOB, SOCKS and the shared stream pump: half-close window, table cleanup,
  IPv4-mapped SSRF and timeouts** (2026-12-11, bridge audit
  BRG-08/13/14/15/26/27/28/29/35, remediation Step 4.5).
  The pump now gives the peer the managed reference's 30 s (`I2PTunnelRunner`) to answer after
  the client closed its sending half instead of 3 s, and no longer sends the
  `FIN` on the EOF itself: `close()` on a stream still in `New` (its `SYN`
  held back by the 20 ms coalescing window) dropped that `SYN` together with
  the request, and on an unestablished stream it left the request to die in
  the first retransmission — the FIN waits for the stream to leave `New` and
  goes out once the handshake and the send queue have drained, so
  `printf request | nc` through SOCKS/`CONNECT`/SAM/BOB gets its answer
  (BRG-08). The 100 ms watchdog tick is gone: the pump sleeps until the
  earliest armed budget (client idle, first byte, body idle, drain deadline),
  so a slow browser no longer costs ten wake-ups a second per transfer
  (BRG-35). BOB removes a stopped, cleared or disconnected tunnel from the
  `tunnels` table (the leftover entry answered `setnick <nick>` with "tunnel
  is active" forever and the table only grew), and a `getnick` adoption is
  never unregistered by the connection that adopted it (BRG-13). `setkeys`
  and `newkeys` allocate the new destination before releasing the previous
  one, a destination already hosted elsewhere is refused with
  `ERROR destination is already active` instead of replacing and then
  destroying the live one, and `setkeys $(getkeys)` keeps the running
  destination untouched (BRG-11 for BOB). `BOB OUT` writes the peer's base64
  destination as the first line to the local server unless the tunnel is
  `quiet` (the C++ reference), so a server that reads the address first no
  longer takes the first payload line for it (BRG-14); `list` builds its
  whole answer under the `tunnels` lock and writes it after releasing it, with
  a write deadline, so a client that stops reading cannot block every other
  command (BRG-15). The BOB SSRF guard canonicalizes the target address:
  `::ffff:127.0.0.1:<router port>` was let through by the IPv6 arm and reached
  the console/bridges (BRG-29). Timeouts and limits: the `BOB IN` listener
  serves at most 256 concurrent local connections, a BOB control connection
  without a running tunnel times out after 10 minutes, an I2CP connection
  without a session after 60 s, the SAM/BOB forward acceptors wait on their
  semaphore instead of sleeping a fixed second after a slot frees (BRG-27),
  local dials in `STREAM FORWARD`/`BOB OUT` are bounded by 5 s and the payload
  of a SAM `DATAGRAM SEND`/`RAW SEND` by 10 s, so an announced `SIZE=` that
  never arrives cannot pin the session socket (BRG-28). SOCKS5 answers local
  throttling with `General failure` (0x01) and an exhausted stream budget with
  `Connection refused` (0x05) instead of the misleading `TTL expired` (0x06),
  and a handshake timeout no longer writes a 10-byte command reply before the
  method-selection reply has reached the client, where it desynchronized the
  negotiation (BRG-26).

  Validation (mode B, no test run): `cargo clippy --offline --locked
  -p i2p-client -p i2p-router --all-targets -- -D warnings`; the workspace
  suite runs in Step 5.4.

- **SAM v3 compatibility: `STREAM ACCEPT`, `STREAM FORWARD`, `STREAM CONNECT`,
  socket closing, `HELLO`, the key store and authentication** (2026-12-10,
  bridge audit BRG-01/02/03/07/09/10/11/12/31/32/33, remediation Step 4.4).
  `STREAM ACCEPT` answers `STREAM STATUS RESULT=OK` as soon as it is armed
  instead of waiting for a peer (standard clients timed out), keeps the bytes
  the client sent while waiting instead of reading them into a probe and
  dropping them, appends `FROM_PORT=` / `TO_PORT=` for sessions negotiated at
  SAM 3.2 or newer, and — like `STREAM CONNECT` — closes its TCP socket when
  the stream ends instead of returning to command mode, where the client's
  raw bytes were parsed as commands and answered with `INVALID_KEY`
  (BRG-01/02/33). The shared client pump now stops at the peer's `FIN`
  (`is_read_closed`) rather than at a terminal state, so a half-closed stream
  is EOF for the client at once. `STREAM FORWARD` works on a fresh socket
  after `HELLO` (the C++ reference dispatches it in every post-`HELLO` state), and
  `STREAM CONNECT` reports the real outcome: it waits for the `SYN-ACK` and
  answers `CANT_REACH_PEER`/`PEER_NOT_FOUND`/`TIMEOUT` instead of an `OK`
  followed by an immediate EOF (BRG-03/07). Only the wait for `HELLO` is
  bounded (60 s); a control socket that completed the handshake is no longer
  dropped after `session_timeout_secs` (an hour by default), which used to
  destroy the client's session and destination (BRG-09). `HELLO VERSION` is
  negotiated over `MIN=`/`MAX=` as `(major, minor)` pairs from
  `{3.0, 3.1, 3.2, 3.3}` — `MIN=3.1 MAX=3.3` answers `VERSION=3.3`, a
  disjoint range answers `NOVERSION`, and the reply always carries the
  decimal part (the old code ignored both bounds and printed `VERSION=3` for
  3.0) — and authentication accepts the SAM 3.2 `USER=`/`PASSWORD=` pair next
  to `TOKEN=`, parses `key=value` with `split_once('=')` so values may contain
  `=` (`PASSWORD="s3=a"`), and never accepts an empty credential (BRG-10/31).
  A second `SESSION CREATE` for a destination that is already hosted is
  refused with `DUPLICATED_DEST` through the new non-destructive
  `DestinationRegistry::try_insert_new`: the live destination keeps its
  generation, context and datagram admission, where `registry.add` used to
  replace it and the follow-up cleanup removed it for good (BRG-11). The
  destination key store refuses names containing `=`, whitespace or line
  breaks (they corrupted another `sam.keys` entry on reload) and writes the
  file on a blocking worker outside the creation lock; that lock is released
  before any reply is written, and the `SESSION CREATE` reply has a write
  deadline, so a client that stops reading cannot stall the router
  (BRG-12/32).

  Tests: `stream_accept_answers_immediately_and_closes_with_the_stream`,
  `stream_forward_on_a_fresh_socket_after_hello`,
  `stream_connect_reports_a_refused_peer`,
  `a_duplicate_destination_session_create_is_refused`,
  `hello_negotiates_the_requested_version_range`,
  `hello_accepts_user_password_and_token_only_when_configured`,
  `keystore_names_cannot_corrupt_other_entries`,
  `only_the_hello_wait_is_bounded`,
  `a_reply_write_gives_up_instead_of_hanging_on_a_client`,
  `a_duplicate_registration_leaves_the_live_destination_untouched`.

- **Client bridges off by default, I2CP wire compatibility and in-place
  lease-set rotation** (2026-12-10, bridge audit
  BRG-04/05/06/16/17/19/30/36 and DST-07, remediation Step 4.3).
  The SAM, I2CP and BOB listeners now start only when
  `sam_enabled` / `i2cp_enabled` / `bob_enabled` is true (all default
  **false**): each is an unauthenticated local control surface and BOB even
  hands out the destination's private keys, so a local process — or a
  cross-protocol POST from a browser to port 2827 — could drive it. Each one
  also takes its own `*_bind` / `*_port`, so a second router no longer logs
  `os error 10048` for 7656 next to a running the C++ reference; the console gained a
  "Client bridges" settings group and the services report them as absent when
  disabled (BRG-19). `SetDate` now writes the version as an I2P `String`
  (`[u8 len][utf8]`, `0.9.65`) instead of the crate version without a length
  byte, which broke the managed reference's first handshake message (BRG-04). `HostLookup`
  reads a type-1 name through the standard `String` parser (the length byte
  used to stay inside the name) and resolves type-0 hashes from the NetDB —
  hosted destinations, then lease sets, then a private lookup through the
  session's client pool — instead of always answering "not found" (BRG-05).
  `CreateSession` options are parsed as a canonical I2P `Mapping`
  (`[u16 total][<u8 klen>key=<u8 vlen>val;]`), the signature still covers the
  client's own bytes, `i2cp.dontPublishLeaseSet` is honoured with its `i2cp.`
  prefix (the prefix-less spelling stays as an alias — the old lookup missed
  every real client and published a hidden destination's lease set), and
  `inbound.length` / `outbound.length` / `inbound.quantity` /
  `outbound.quantity` configure the session's tunnel pool (BRG-06). A second
  `CreateSession` on a connection that already owns one is refused with the
  live session's id instead of leaking the destination and its slot (BRG-16);
  session ids and the `max_sessions`/duplicate checks are allocated under one
  write lock and skip live ids after the `u16` counter wraps (BRG-30); the
  I2CP listener sets `TCP_NODELAY` (BRG-36); and after `ACCEPTED` the router
  reports the message's final outcome as a second `MessageStatus` (4 success,
  5 failure, 15 local lease set missing, 16 no tunnels, 21 no lease set)
  instead of leaving a client that waits for a guaranteed status hanging
  (BRG-17). A rotated `CreateLeaseSet2` that keeps the client's X25519 key is
  now adopted **in place**: live ratchet sessions, the remote-lease cache,
  pins and backoff survive the rotation, and the context is rebuilt only for
  the first upload or a real key change (DST-07).

  Tests: `client_bridges_default_to_off`,
  `get_date_reports_a_length_prefixed_router_version`,
  `the_mapping_parser_reads_reference_properties`,
  `create_session_parses_the_canonical_mapping_and_verifies`,
  `host_lookup_answers_hash_and_host_types`,
  `a_second_create_session_is_refused_and_keeps_the_first`,
  `a_wrapped_session_id_skips_live_sessions`,
  `the_prefixed_dont_publish_option_is_honoured`,
  `session_tunnel_options_configure_the_destination_pool`,
  `a_rotated_leaseset_keeps_the_live_ratchet_session`,
  `a_new_x25519_key_rebuilds_the_destination_context`.

- **Streaming packet compatibility with the managed reference and the C++ reference: `sendStreamID=0`
  delivery, `RESET` with `seq == 0`, half-close, immediate-ACK requests, choke
  and stream/packet limits** (2026-12-10, Streaming audit
  STR-05/06/07/10/11/12/15/17/18/19, remediation Step 4.2). Packets a peer
  sends before it has learned its send id (`sendStreamID = 0`, the standard
  The managed reference behaviour after `connectDelay`, a POST body or large request headers)
  are now delivered to the stream its receive field names instead of being
  parked as "before the SYN" until the peer's RTO retried them — up to nine
  seconds with a one-packet window (STR-05). A `RESET` with `seq == 0`, which
  is what the managed reference always sends, is handled before the "plain ACK" shortcut,
  including its option verification, so a peer reset now ends an established
  stream; our own reset keeps its in-order sequence number, which both
  references accept (STR-06). A peer FIN closes the read direction only: the
  stream moves to `Closing`, keeps flushing and retransmitting its own data,
  and sends its FIN once everything is acknowledged (`is_read_closed()`
  exposes the EOF) instead of dropping the unacknowledged packets with a jump
  to `Closed` (STR-17).

  The SYN now carries `DELAY_REQUESTED = 0` and data packets request an
  immediate ACK once per `min(8, window/4)` packets, so a managed-runtime peer answers at
  once instead of holding every ACK for 500 ms; `open()` holds the empty SYN
  for a 20 ms coalescing window so the first client bytes ride inside it, and
  a repeated SYN-ACK is acknowledged immediately (STR-07, STR-11). A peer
  `MAX_PACKET_SIZE` below the managed reference's `MIN_MESSAGE_SIZE` is clamped to 512 bytes
  (STR-10), the out-of-order gap is computed in `i64` so `seqn = 0x7FFF_FFFF`
  on a connecting stream no longer panics a debug build (STR-12), and the
  out-of-order buffer is a `BTreeMap<u32, Packet>` with a 256 KiB byte cap
  instead of a `Vec` with `insert`/`remove(0)`; a drain that finds every
  queued packet held by a paused peer remembers the queue shape and skips the
  rebuild until the pause expires (STR-15). Peer chokes (a `DELAY_REQUESTED`
  above 60000) pause new data for a bounded two-second probe window, and our
  own choke advertises 60001 so the managed reference peers honour it (STR-18). A destination
  now enforces 64 streams per peer and 512 per destination, resets streams
  idle for ten minutes, and bounds out-of-order receive memory (STR-19).

  Tests: `packets_before_the_syn_ack_are_delivered_to_their_stream`,
  `a_reset_with_seq_zero_closes_an_established_stream`,
  `a_duplicate_syn_ack_is_acknowledged_at_once`,
  `a_remote_fin_keeps_our_unacknowledged_data_alive`,
  `the_peer_packet_size_option_is_clamped_from_below`,
  `a_far_future_sequence_number_does_not_overflow`,
  `the_syn_and_periodic_data_packets_request_immediate_acks`,
  `open_coalesces_the_first_write_into_the_syn`,
  `a_peer_choke_pauses_new_data`,
  `an_idle_stream_is_reset_by_the_cleanup_pass`,
  `a_fully_paused_outbox_is_skipped_until_the_pause_expires`,
  `the_effective_limit_is_clamped_to_the_peer_floor`,
  `pre_syn_and_pending_backlogs_are_bounded`.

- **Streaming loss recovery: NACK amplification, RTO backoff, outbox lifetime
  and backpressure** (2026-12-10, Streaming audit STR-02/03/04/08/09/13/14/16,
  remediation Step 4.1). A NACK list no longer drives retransmissions: a
  packet is repeated only after `FAST_RETRANSMIT_THRESHOLD` (3) NACKs or a
  full RTO since its last transmission, at most once per RTO, within the
  congestion window and a 64-packet response budget, and a NACK-triggered
  repeat no longer rotates the remote lease or strikes our outbound tunnel
  (STR-02). The resend timer backs off exponentially (`rto × 2^attempts`,
  capped at 45 s), collapses the window (`ssthresh = max(cwnd/2, 2)`, slow
  start back to it) and repeats every expired packet within half the flight
  up to 32, so a 10-second tunnel rebuild costs a few timers instead of
  resetting the stream; a stream whose packets are parked in our own outbox
  spends no attempts at all, and the SYN timer backs off too, stretching a
  dead-lease connect from 12 s to ~45 s (STR-03). The first data RTO is
  derived from the SYN sample itself (`srtt = s`, `rttvar = s/2`,
  `RTO = 3·s`), and a retransmitted SYN (no sample) starts at the 9 s
  reference ceiling instead of a guessed blend that sat below the real RTT
  (STR-08).

  Outbox packets now have a 60-second lifetime, a failed send may return at
  most 64 packets per peer, and the doubling backoff of an unreachable peer
  survives a drained pause for a minute, so a peer whose LeaseSet never
  resolves stops circulating packets, lookups and global budget; a SYN that
  the caps drop fails its connect immediately instead of freezing it for
  75 s (STR-04). A packet whose outbox reservation is refused is no longer
  registered as sent: the sequence number and the sent map stay untouched,
  `send_buffer_flush` puts the payload back at the head of the send buffer so
  the writer sees backpressure through `send_buffered_bytes`, and a `RESET`
  goes through the reserved emergency path so a full outbox cannot swallow it
  (STR-09). All interval timers (RTO, ACK delay, pacing, requeue pauses,
  reaping grace) run on a monotonic clock with saturating subtraction; wall
  time is used only for the outbox stamps that the process-wide queue gauges
  age against (STR-13). `SendTicket::drop` now releases the in-flight outbox
  reservation (packets and bytes) of a send that panicked before reporting,
  so a panicking flush no longer leaks up to 64 packets / 64 KiB forever
  (STR-14), and the flush pass rotates its starting hosted destination, so a
  busy first destination no longer takes the whole free worker budget on
  every pass (STR-16).

  Tests: `nack_retransmit_needs_the_threshold_and_is_rate_limited`,
  `a_255_nack_ack_stays_within_the_window`,
  `an_established_stream_survives_a_ten_second_local_outage`,
  `one_rto_fire_retransmits_the_expired_tail`,
  `a_syn_sample_seeds_srtt_and_the_rto_directly`,
  `a_retransmitted_syn_leaves_a_conservative_first_data_rto`,
  `a_stuck_peer_backs_off_and_expires_its_packets`,
  `a_refused_outbox_reservation_keeps_the_data_in_the_send_buffer`,
  `the_interval_clock_is_monotonic_and_not_the_wall_clock`,
  `a_panicking_send_returns_its_outbox_reservation`,
  `scheduler_passes_rotate_the_starting_destination`.

- **SSU2 path validation, handshake MTU and loss-recovery hardening**
  (2026-12-10, SSU2 audit SSU-01/05/08/09/14/15/16/18/19/21, remediation
  Step 3.2). Path validation now runs only for a `Data` packet that passed
  AEAD and was not a replay: a forged or replayed datagram with a live connID
  no longer shrinks the MTU/window, starts a challenge or reflects a QuickAck
  to the spoofed address, every other reply goes to the confirmed endpoint,
  and an unanswered `PathChallenge` is repeated on a doubling schedule; when
  the old path still carries authenticated traffic the validation is
  cancelled and the session returns to it (MTU and window restored) instead
  of killing a healthy session (SSU-01).

  `SessionConfirmed` no longer pads itself up to the local MTU: it carries
  only a 0–15-byte random Padding block, and the RouterInfo is fragmented at
  the protocol-safe 1280-byte size across up to 15 parts on both send and
  receive (spec §4.5), so PPPoE/VPN paths stop dropping every handshake and
  peers with large RouterInfos connect (SSU-05/19); `adjust_mtu` may shrink on
  an `EMSGSIZE` even before the first data packet was sent. The ML-KEM-768
  `SessionRequest` carries no random padding and fits the 1318-byte (IPv4) /
  1338-byte (IPv6) MTU floor its responder checks (SSU-16), and handshake
  retransmissions follow the spec §3.5 schedule (1.25/2.5/5 s initiator,
  1/2/4 s responder) instead of a fixed 1 s (SSU-18).

  A `Retry` is accepted only once per handshake, must address our connection
  ID, and the request that follows it always uses a fresh X25519 ephemeral
  (spec §4.3: the old code re-encrypted a new request under the previous key
  at nonce 0); handshake datagrams from an endpoint other than the dial
  target are dropped (SSU-15). A locally refused send is no longer registered
  as sent (the caller gets `NotSent` and retries), and a refused RTO resend
  now counts its attempt and backs off, so a broken socket closes the session
  instead of re-encrypting every 100 ms (SSU-08). The RTO includes the RTT
  dispersion (`srtt + max(G, 4*rttvar)`, 100–2500 ms), the window switches
  from slow start to linear growth at `ssthresh`, and at most 16 datagrams
  are resent per maintenance tick (SSU-09). A fragment stuck above the
  current MTU closes the session with a Termination after 5 s instead of
  silently dropping an acknowledged message (SSU-14), and data packet numbers
  stop 16 short of `2^32` — the session closes gracefully with a Termination
  from the reserved tail instead of wrapping the counter and reusing a nonce
  (SSU-21).

  Tests: `udp_forged_or_replayed_datagram_does_not_move_the_path`,
  `retry_is_accepted_once_and_rekeys_the_request`,
  `a_stale_token_still_gets_exactly_one_retry`,
  `confirm_padding_stays_small_and_large_ris_use_more_fragments`,
  `pq768_session_request_fits_the_hybrid_mtu_floor`,
  `rto_includes_the_rtt_variance`,
  `window_is_slow_start_then_congestion_avoidance`,
  `handshake_retry_schedule_matches_the_spec`,
  `packet_numbers_never_wrap_and_leave_room_for_the_termination`,
  `restore_data_mtu_only_raises`; the golden `SessionConfirmed` vectors were
  regenerated (small padding instead of a fill to the fragment budget).

- **SSU2 receive-path hardening: random connIDs, stateless tokens, half-open
  quotas, no pre-AEAD mutation and key wiping** (2026-12-10, SSU2 audit
  SSU-02/03/04/06/07/17/20/22/23, remediation Step 3.1). A datagram whose
  session was reaped between routing and handling no longer panics a receive
  worker (with `panic = "abort"` that killed the whole router, SSU-06).
  Connection IDs come from the OS CSPRNG instead of a fixed-step counter, so a
  peer we ever dialled can no longer predict past and future ids (SSU-02), and
  the receive worker and session shard are chosen by a keyed hash over a
  per-engine secret instead of `connID % n`, which a peer could aim at one
  queue (SSU-23). The congestion-window reservation and the window test now
  happen under one shard lock, so concurrent senders cannot overshoot it
  (SSU-23).

  Responder tokens are stateless: a `SessionRequest` token is read from the
  (unauthenticated) header and checked against a keyed hash of the peer's
  address over two rotating 5 s secrets, before any X25519, AEAD or session
  object — a request with an unknown token is answered with a Retry that costs
  one hash and no state, rate limited to one challenge per IP per second plus
  a global budget (SSU-03). The endpoint-keyed token table now only holds the
  long-lived Next Token promised to peers that completed a handshake, and
  overflow evicts the oldest created entry instead of the freshest challenge
  (SSU-07). Inbound and outbound half-open handshakes draw on separate pools
  with per-IP (2) and per-/24 and /48 (8) quotas, so an inbound flood can no
  longer block our own dials (SSU-04).

  `SessionCreated`/`SessionConfirmed` processing advances the Noise transcript
  on a clone and commits it only after every AEAD tag verified, so one forged
  fragment cannot break a pending handshake (SSU-17). The Next Token moved out
  of `SessionCreated` into the responder's first data-phase datagram (spec
  §4.4), data numbering follows §3.5 (Alice starts at 1 after her
  `SessionConfirmed` 0, Bob at 0 with the ACK-only QuickAck) and an ack can no
  longer claim a lost packet 0, and `PathChallenge` carries the challenged
  endpoint in an `Address` block (SSU-20). Session keys are shared with the
  send tickets through an `Arc` instead of being copied per datagram, and
  handshake ephemerals, static keys and data-phase keys are overwritten with
  volatile stores when they are dropped (SSU-22).

  Tests: `a_bad_token_buys_one_stateless_retry_and_nothing_else`,
  `inbound_quotas_never_block_our_own_dials`,
  `a_forged_session_created_does_not_break_the_handshake`,
  `a_forged_session_confirmed_does_not_break_the_handshake`,
  `a_missing_packet_zero_is_never_acknowledged`; the golden handshake vectors
  were regenerated (`tools/gen_ssu2_handshake_vectors.py`, no Next Token in
  `SessionCreated`).

- **NetDB integrity, table limits and floodfill DoS resistance** (2026-12-10,
  NTCP2/NetDB audit NDB-06/07/10/12/13/14/15/16/17/18, remediation Step 2.4).
  LeaseSet freshness is now judged by the monotonic `published` field of the
  LS2 family instead of the expiration, so a genuinely newer set with a
  shorter TTL replaces the old one and a replayed set with a longer TTL does
  not (NDB-06); the same comparison decides LS1, whose expiration is now the
  **latest** lease end date plus the 51 s threshold as in the C++ reference, and an LS1
  reaching further than 15 minutes ahead is rejected outright (NDB-10/14).
  Both NetDB tables have hard ceilings (`MAX_NETDB_ROUTERS = 10_000`, evicting
  the oldest entry, and `MAX_NETDB_LEASESETS = 2_048`, evicting the
  earliest-expiring one), and an NTCP2 data-phase `RouterInfo` block larger
  than 8 KiB is dropped before parsing (NDB-10).

  RouterInfo admission now compares the payload timestamp with the stored copy
  **before** the signature check and the unthrottled failure warning is rate
  limited to one line per minute (NDB-12). `NetDb::insert` and
  `FloodfillDb::store` accept only a `VerifiedRouterInfo` seal, on-disk
  snapshots are re-verified on load (an unloadable body is dropped with a
  warning), `VerifiedLeaseSet` moved into a private module whose only
  constructor performs the checks, and the floodfill store returns the real
  NetDB verdict so a `DatabaseStore` is re-flooded only when the table
  actually changed (NDB-13/16). A store offered under a foreign lease-set key
  is rejected from the header before a verification slot or a signature is
  spent, and local publications use a slot remote stores can never take
  (NDB-18). A `DatabaseLookup` exclusion list is resolved into a set once,
  and when the near floodfill pool is exhausted the search reply is ranked
  over the eligible floodfill index only — never a full NetDB sort, never a
  plain router (NDB-07). Floodfill eligibility now requires a directly
  published address with a host, a port and the transport's static keys
  (NDB-15). A failed local send no longer debits the target floodfill's
  lookup EWMA, and the penalty decays with a 30-minute half-life (NDB-17).

  Tests: `a_newer_published_set_wins_even_with_a_shorter_expiry`,
  `an_ls1_reaching_far_into_the_future_is_rejected`,
  `a_foreign_key_store_is_rejected_before_verification`,
  `the_tables_evict_instead_of_growing_without_bound`,
  `a_lookup_with_512_exclusions_answers_only_floodfills`.

- **Router identity keyed by `ident_hash()` everywhere, and a hardened
  NTCP2 `RouterInfo` path** (2026-12-10, NTCP2/NetDB audit NDB-01/11,
  remediation Step 2.3). Transport sessions, dials, peer profiles, floodfill
  selection, tunnel hop chains and the NetDB freshness comparison now use the
  RouterHash (SHA-256 of the whole signed identity) instead of the X25519
  encryption key, which nothing in the signature covers: a peer could copy a
  victim's `public_key` into its own validly signed `RouterIdentity` and take
  over the victim's session slot, its dial address and its on-disk profile
  (NDB-01). `public_key()` is now documented and used only where ECIES
  encrypts **to** a router — the one-time router garlic and the tunnel-build
  records — while diagnostics keep reporting it as the encryption key. The
  NetDB public-key index survives only as a search aid for the NetDB Explorer
  and its `get_by_pubkey*` routing accessors are gone; `RouterSummary` and
  `stale_router_keys` no longer carry the encryption key. The peer profile
  store gained a format version (`PROFILE_STORE_VERSION = 2`): a file written
  under the old, public-key-keyed format loads as empty and is rewritten, so
  stale penalties cannot attach to a stranger.

  In NTCP2, `SessionConfirmed` now requires a RouterInfo with `netId == 2`
  (missing counts as foreign, as in the C++ reference's `!isNetId`), compares the static
  key `s` against the NTCP2 address of the peer's IP family instead of any
  address in the list, and terminates the connection when the router side
  refuses the RouterInfo (`admit_peer_router_info` mirrors the C++ reference's
  `AddRouterInfo` null return). Data-phase `RouterInfo` blocks must describe
  the session's own peer, are bounded by the same admission gates the
  `DatabaseStore` path applies, and — when their flag bit 0 requests a flood
  and this router is a floodfill — are fed back through the regular
  `DatabaseStore` admission and re-flood pipeline instead of being dropped
  silently (NDB-11). `on_peer_router_info` now takes the peer hash and the
  flood flag, the data-phase hook channel carries both, and SSU2 resolves and
  registers sessions, introducers and relay peers by RouterHash as well.

  Tests: `a_copied_encryption_key_does_not_take_over_the_victim`,
  `session_confirmed_admission_follows_the_netdb_gates`,
  `session_confirmed_rejects_a_foreign_or_missing_netid`,
  `session_confirmed_s_must_match_the_address_of_the_peer_family`,
  `profile_store_is_versioned_and_round_trips`.

- **Remote lease-set binding, bounded destination caches, held first
  datagrams and local-only cloves** (2026-12-10, destination/datagram audit
  DST-04/05/09/10/19/24, remediation Step 2.2). A `LeaseSet2` pushed inside a
  garlic is now accepted only when it advertises the static key of the ratchet
  session that delivered it (the C++ reference), and a copy whose
  `published` time is not newer never replaces the cached one. The reverse
  static-key map cannot be stolen by a live destination's pushed set, stale
  mappings are dropped when a destination re-keys, and Datagram1/2/3
  authentication additionally requires the session key to match the lease
  set's advertised ratchet key (DST-04). `remote`, `remote_by_static` and the
  shared streaming identity map are capped at `MAX_REMOTE_LEASESETS = 2048`
  with least-recently-used eviction, swept on a 60 s timer and on the
  maintenance pass, and entries are removed from all three tables together
  (DST-05).

  Background lease-set lookups for datagrams now take a real
  `tokio::sync::Semaphore` permit per destination (32) plus a router-wide
  budget (64), both returned by RAII; a full admission table refuses new walks
  instead of evicting records whose tasks may still be running, and the
  cancellation release no longer depends on `try_lock` (DST-09). The first
  datagram to an unresolved destination is held (up to 4 per target, 32 KiB
  per target, 64 targets, 15 s TTL) and sent automatically when the walk
  resolves instead of being dropped (DST-10). On receive, cloves past their
  `expiration`, and local-garlic cloves addressed to a router, a tunnel or a
  foreign destination, are discarded; after a meta lease set is followed the
  outgoing clove now names the picked concrete destination instead of the meta
  hash (DST-19). The refresh throttle is armed only after the per-destination
  admission and the router-wide refresh budget accepted the job, and the
  "newer copy arrived" baseline is read before the task starts (DST-24).

  Tests: `a_pushed_lease_set_must_match_the_session_key`,
  `an_older_remote_leaseset_does_not_replace_a_newer_one`,
  `remote_leaseset_tables_are_capped_and_swept`,
  `expired_and_nonlocal_cloves_are_dropped_on_receive`,
  `background_lookup_slots_are_bounded_and_returned`,
  `held_datagrams_are_bounded_and_expire`,
  `an_unresolved_destination_is_held_without_blocking`,
  `datagrams_join_the_lookup_already_in_flight`,
  `the_first_datagram_leaves_when_the_lease_set_arrives`,
  `a_meta_addressed_clove_is_retargeted_to_the_picked_destination`,
  `the_datagram_lookup_budget_is_bounded_and_returned`.

- **Streaming sender binding, Datagram2 recipient-hash signatures and the full
  signing-type set** (2026-12-10, streaming/destination audit STR-01,
  DST-03/11/15/16/23, remediation Step 2.1). An incoming Streaming SYN must
  now carry `FROM`, and that identity must hash to the destination the ratchet
  session authenticated — a victim's identity in `FROM` no longer labels the
  stream, and a later packet cannot replace the established identity. A SYN
  without `FROM` is dropped, the first packet's destination-hash NACK guess is
  checked before a stream id is reserved, pre-SYN packets are replayed only for
  the peer that opened the stream, and `SAM STREAM ACCEPT`/`FORWARD` only ever
  write a full verified base64 destination to the application, never a
  32-byte hash (STR-01). Packet signatures are verified through
  `IdentityEx::verify`, so legacy DSA-SHA1, RedDSA and ECDSA P-256/P-384
  senders are accepted instead of only Ed25519.

  Datagram2 now signs over the **recipient** destination hash
  (`Datagram2` layout, the C++ reference) and verifies against the
  local hash, and the version nibble must be 2; a datagram for X therefore no
  longer verifies at Y. The offline block is parsed before the payload with its
  transient signature length taken from its key type — including on the
  ratchet-authenticated short path — and its expiry and identity signature are
  checked. Datagram1/2 verification covers DSA-SHA1 (with the I2P rule
  `SHA256(payload)` for datagram1), RedDSA and ECDSA P-256/P-384 (DST-03,
  DST-11, DST-15). The decompressed datagram envelope admits
  `MAX_DATAGRAM_SIZE + 1024`, so a maximum 32768-byte payload round-trips
  (DST-16), and `peer_versions` is capped at 4096 entries with O(log n)
  least-recently-used eviction and an incremental idle prune instead of an
  unbounded map and a full scan under the service lock (DST-23).

  Tests: `a_syn_must_come_from_the_authenticated_peer`,
  `datagram2_signs_over_the_recipient_hash`,
  `datagram2_rejects_a_wrong_version_nibble`,
  `legacy_dsa_datagram1_signs_sha256_of_the_payload`,
  `ecdsa_p256_datagram1_verifies`,
  `datagram2_offline_block_keeps_the_payload_offset`,
  `a_maximum_datagram_payload_round_trips`,
  `peer_versions_are_bounded_by_lru_eviction`.

- **ECIES-Ratchet: idempotent New Session Replies, a growing receive window,
  bounded tag indexes and wiped key material** (2026-12-10, ratchet audit
  RAT-01…RAT-10, remediation Step 1.5). A retransmitted New Session Reply of a
  handshake that already installed its session no longer builds a second
  session from the same ratchets (that repeated `(key, nonce)` pairs from send
  index 0 and re-opened consumed receive tags to replays), and the completed
  handshake state — with all of its reply tags — is dropped after 180 s or as
  soon as the peer's first authenticated Existing Session message arrives
  (RAT-01). A superseded reply now keeps a live session receival-capable
  instead of overwriting it (RAT-08); evicted peers and superseded handshakes
  give their tags back to the index (RAT-07); the per-handshake reply-tag
  window is capped at 16 tags with a hard chain-index ceiling of 256 instead
  of growing to tens of thousands of entries (RAT-06). The inbound tag window
  now grows from the number of authenticated messages (`min(32 + 2n, 320)`,
  full size right after a DH ratchet) instead of from a queue position that is
  always 0 on an ordered stream, so a burst loss of up to 320 messages no
  longer kills the receive direction (RAT-02). Existing Session frames are
  classified through one global `tag → peer` index maintained from the tag
  windows of every session (including sessions retained for late messages), so
  a receive no longer walks every peer twice, and the multi-destination
  dispatch checks tag ownership and decrypts under one destination lock
  (RAT-03/RAT-04); the late-NSR fallback runs only for handshakes that have not
  installed a session and only for messages long enough to be a reply to one
  of them. `NextKey` blocks with `key_id > 32767` are rejected (parse and
  handler) and the tag set id arithmetic is checked instead of overflowing
  `u16` (RAT-05). Key material is wiped: `kd`/`payload_key`/`tagset_key` and
  the DH temporaries of the handshake and its replies, the ML-KEM shared secret
  kept by `NsrResender`, the root keys of `RatchetSession`, and cached message
  keys in place before removal from the cache map (RAT-09); the window index
  makes late/old-set decryption O(1) and prunes the key cache only when the
  retained floor moves (RAT-10).

  Tests: `a_repeated_nsr_does_not_fork_the_session`,
  `a_burst_loss_of_eighty_messages_does_not_kill_the_receive_window`,
  `a_skipping_nsr_cannot_grow_the_tag_table`,
  `a_next_key_id_out_of_range_is_rejected`,
  `the_global_tag_index_follows_the_tag_windows`,
  `tag_window_grows_with_the_authenticated_index`,
  `receive_ratchet_ids_and_duplicates`.

- **Private, encrypted lease-set lookups; only published sets answer a
  floodfill** (2026-12-10, destination/NetDB audit DST-01/06, NDB-05,
  remediation Step 1.4). A client lease-set `DatabaseLookup` now leaves only
  through an outbound tunnel of the destination's **own** pool, always inside a
  one-time ECIES router garlic, and asks for its answer through an inbound
  tunnel of the same pool with a one-time `reply_key` + 8-byte `reply_tag`
  (`DatabaseLookup` reply-encryption trailer, flags `0x02`/`0x10`). The
  floodfill encrypts its `DatabaseStore`/`DatabaseSearchReply` under that key,
  so the inbound gateway of the reply tunnel no longer sees which destination
  was resolved (NDB-05); the answer is opened by the pool's destination and the
  tag is consumed once. The router hash never appears as `reply_ident` for a
  client lookup, and a step whose pool lacks either tunnel is deferred instead
  of falling back to the exploratory pool, a plain frame or the transport
  (DST-01) — `I2P_LOOKUP_PRIVATE_REPLY`, `I2P_LOOKUP_DIRECT_SEND` and
  `I2P_LOOKUP_TUNNEL_DIRECT_REPLY` are gone. NetDB lease-set entries now carry
  `received_as_published`: only a store received directly from the network is
  handed out on an external lookup; garlic cloves, search answers, decrypted
  inner ELS2 sets, `dontPublishLeaseSet` registrations and b33 inner sets stay
  local, and a private entry is upgraded if the same bytes later arrive as a
  published store (DST-06). `update_remote_leaseset` keeps its refresh
  throttle, so a peer cannot charge one lookup per incoming packet.

  Tests: `database_lookup_reply_encryption_roundtrip`,
  `an_encrypted_lookup_answer_is_wrapped_for_the_requester`,
  `a_floodfill_never_serves_a_privately_learned_lease_set`,
  `a_tunnelled_store_is_stored_as_privately_received`,
  `lookup_message_requests_an_encrypted_reply_through_our_tunnel`,
  `a_client_lookup_is_deferred_without_both_pool_tunnels`,
  `a_client_lookup_refuses_to_leave_without_its_own_tunnel`,
  `a_private_lease_set_is_not_served_and_a_published_store_upgrades_it`.

- **Inbound messages carry their delivery path; destination probes and store
  leaks are closed** (2026-12-10, destination/tunnel audit DST-02/08/13,
  NDB-02/03, remediation Step 1.3). A `Garlic` now reaches exactly one owner:
  a transport peer and our own exploratory tunnels reach only the router
  context, and a client-pool tunnel reaches only the destination that owns the
  pool (`MessageOrigin`, carried from `process_incoming_tunnel_data` through
  the local dispatcher). That closes the placement probe — a `New Session`
  sent directly, or through another service's tunnel, no longer gets a reply —
  and removes one X25519 per hosted destination per junk garlic (DST-02). A
  `DatabaseStore` that came out of one of our own tunnels no longer answers
  its `reply_token`: a `DeliveryStatus` from the router's own address told the
  sender which router hosts the service, and a `RouterInfo` store from a
  client tunnel is dropped outright (NDB-03). Unsolicited LeaseSets are judged
  by the delivery path instead of by a garlic wrapper, so the router garlic
  that the two reference implementations publishers wrap their store in is stored and confirmed
  instead of confirmed and then dropped (NDB-02). A `DatabaseSearchReply`
  advances a lease-set walk only when it comes from a floodfill that step
  actually asked — once per floodfill, with the transport identity
  cross-checked against the claimed sender — so a peer that merely knows the
  key can no longer drive our walk through all twelve floodfills (DST-13).
  The primary destination no longer echoes unknown `DataMessage`s back
  (`echo: …`), which had made the router a reflector and liveness oracle for
  anyone holding the service's public lease set; such a message is dropped and
  counted in `app_rx_dropped` (DST-08).

  Tests: `lease_set_store_is_judged_by_delivery_path_not_by_garlic`,
  `a_destination_garlic_is_read_only_by_its_own_pool`,
  `a_tunnelled_database_store_does_not_answer_its_reply_token`,
  `a_router_info_store_from_a_client_tunnel_is_dropped`,
  `only_an_asked_floodfill_can_advance_the_lease_set_walk`,
  `an_unclaimed_data_message_is_dropped_not_echoed`.

- **Inbound tunnels deliver: the endpoint is keyed by our receive id**
  (2026-12-10, tunnel audit TUN-01/08/09/12/15/16/17/22, remediation Step
  1.1). The established inbound row was installed under the gateway's tunnel
  id, while incoming `TunnelData` carries the endpoint id the last hop
  forwards with, so every cell for our own tunnels fell through to
  `unknown_inbound_data`; `InboundTunnelState` now carries and keys on
  `endpoint_tunnel_id`, keeps `gateway_tunnel_id` for the published lease,
  reply-hop and tunnel-test sends, and the reply-lease ring records both ids.
  The inbound lifetime anchors at the build request instead of the reply
  (`created_ms`, TUN-12), a pool with no inbound tunnel builds its inbound
  side first and the first inbound promotion wakes the maintenance loop
  (TUN-09), and hop selection applies the version/congestion filter to the
  first hop too, uses the pool's real client flag for `D` caps and falls back
  to temporarily penalized peers (declined recently / failed tests) when the
  strict filter would leave an empty chain, never to duplicated or
  unreachable ones (TUN-08/15/16). The tunnel builder's bootstrap polls every
  250–500 ms instead of 10 s and expired builds are pruned every 2 s, keeping
  the effective 10 s build timeout inside 10–12 s (TUN-17/22).

  Tests: `promoted_inbound_receives_cells_on_its_endpoint_id_only`,
  `a_pool_without_inbound_tunnels_builds_inbound_first`,
  `hop_selection_falls_back_to_a_temporarily_penalized_peer`,
  `selection_snapshot_matches_per_peer_queries` (soft-bad flag).

- **Build requests and tunnel tests stop leaking the router; stray gateways
  are dropped** (2026-12-10, tunnel audit TUN-02/03/04/05/13/14/18/19,
  remediation Step 1.2). An inbound tunnel's build request no longer reaches
  its future gateway from this router's address: it rides an established
  outbound tunnel of the pool (or a two-hop exploratory one), and only the
  exploratory pool's own bootstrap may send directly (TUN-02). Client data
  never uses the router's exploratory pool, and the bootstrap builder honors
  `exploratory_out_hops` instead of forcing one hop (TUN-03); a borrowed
  exploratory reply tunnel must be at least two hops (TUN-04). Tunnel tests
  carry a one-time ChaCha20-Poly1305 key, bind the tested inbound endpoint as
  AAD and are accepted only when they arrive through that tunnel (TUN-05);
  `TunnelGateway` messages for an id we are not the gateway of are dropped
  and counted instead of dispatching their contents locally (TUN-14). The
  long-record endpoint injects a reply addressed to this router into the
  local tunnel instead of sending it to our own key (TUN-19), and every build
  refusal keeps the C++ reference's single code 30 intentionally (TUN-18). The TunnelData
  IV filter is now a two-generation (10 min) keyed Bloom filter per shard, so
  a replayed cell is caught for the tunnel lifetime instead of being
  forgotten after ~1 s under load (TUN-13).

  Tests: `inbound_build_request_rides_an_outbound_tunnel`,
  `pick_outbound_any_never_uses_the_exploratory_tunnel`,
  `a_test_from_an_unexpected_path_is_rejected`,
  `stray_tunnel_gateway_is_dropped_not_dispatched`,
  `endpoint_reply_addressed_to_us_is_injected_locally`,
  `ivs_survive_a_full_generation_of_traffic`.

- **The client path stops paying for shared locks, unregistered work and
  cold-start round trips** (2026-12-08/09, network-client performance audit
  2026-12-07, remediation steps P01–P22; journal in
  `docs/NETWORK_CLIENT_PERF_REMEDIATION_PROGRESS_2026-12-08.md`). The ECIES
  inbound window is anchored to the highest **authenticated** tag instead of
  the number of tags ever generated, so sparse loss in one stretch no longer
  starves the session for the rest of its life, and a forged ciphertext never
  consumes a tag. Known tags are classified (exact ES, exact NSR) before the
  bounded late-NSR chain search, and a tag claimed by two handshakes is
  rejected instead of delivered. Transparent tunnels open the destination SYN
  before the local success reply (HTTP CONNECT, SOCKS4a/5, SAM, BOB), so the
  first client payload no longer waits for a cold LeaseSet round trip.
  Streaming gained a bounded per-peer/per-destination/per-router outbox
  ledger, the ACK/RTO timer no longer waits behind a slow flush, a degenerate
  advertised `MAX_PACKET_SIZE` is floored at one data byte
  (`MIN_DATA_PACKET_SIZE`), start-up pacing is 0 while the initial SYN RTO is
  3 s (the established ceiling is unchanged). Datagram sends admit through a
  bounded budget, verify outside the service mutex and dispatch through a
  bounded `app_rx` owner queue; tunnel builds register before the request is
  published; SSU2 registers a resend before sending it, keeps
  `SessionConfirmed` at the full IP size per family, refuses a silent PQ
  downgrade on a small path and classifies drops; transit queues and the
  shaper are bounded and accounted per class; NetDB verification runs outside
  the global lock and floodfill exclusion is re-checked live; NTCP2 hands the
  verified RouterInfo on as a sealed value; `/api/status` reports the queue
  depths, dispatcher drops and p95/p99 latencies that make these paths
  observable.

  Tests: `sparse_losses_do_not_starve_the_tag_window`,
  `forged_messages_do_not_grow_window_state`,
  `the_lowered_startup_rto_does_not_lower_the_established_ceiling`,
  `confirm_mtu_is_independent_per_family`,
  `two_concurrent_readers_share_one_status_collection`. The full workspace
  suite passes on Windows (rustc 1.100.1): 1472 passed, 0 failed, 4 ignored
  (the P22 and P23 measurement stands).
- **I2PControl serves the resource snapshot, NTCP2 reports its drops, and the
  metric path has an end-to-end test** (2026-12-02, observability audit §3.3
  BUG-11, §3.5, §5, plan Step 6). I2PControl's `RouterInfo` result now carries
  a `resources` block built from `metrics_view::RouterResourceSnapshot` — the
  same snapshot `/api/status` and the five-minute `router resources` line
  render — so a Prometheus/Grafana client using the standard protocol sees
  queues, latencies, drops and memory. NTCP2 gained `NTCP2_INBOUND_DROPPED`
  (expired or undecodable I2NP messages, dead inbound channel),
  `NTCP2_HANDSHAKE_ERRORS` (responder rejections and failed initiator
  handshakes) and `NTCP2_FRAMING_ERRORS` (short frame, AEAD mismatch,
  malformed block stream), published as
  `ntcp2_inbound_dropped`/`ntcp2_handshake_errors`/`ntcp2_framing_errors`
  next to the hybrid-marker counters. The router crate is now a library
  (`src/lib.rs` with `pub fn run`; `src/main.rs` is a wrapper), so the new
  `tests/observability_integration.rs` can link it, overflow a dispatch lane,
  seed `app_rx` and check that a real `GET /api/status` reports exactly those
  numbers.

  Tests: `test_i2pcontrol_router_info_includes_resources`,
  `dispatcher_drops_and_queue_depth_reach_api_status`,
  `short_data_frame_is_counted_as_framing_error`,
  `expired_inbound_i2np_is_counted_dropped`,
  `failed_responder_handshake_is_counted`.

- **Memory is visible on every server platform, and the keep-alive, limiter
  and floodfill counters mean what their names say** (2026-12-02,
  observability audit §2.7 BUG-09, §3.4 BUG-10, §3.6 BUG-14, §3.7 BUG-13,
  plan Step 5). `process_memory()` now fills `rss_mb` on Linux (resident
  pages from `/proc/self/statm` × page size) and macOS (`getrusage`,
  `ru_maxrss` = peak RSS), instead of returning `null`; `commit_mb` stays
  null there because neither platform has a per-process commit charge. The
  HTTP keep-alive pool books `http_stream_stale` for every stream the
  periodic `sweep()` closes (most stale streams leave through it, previously
  uncounted) and `http_stream_reused` only after a pooled stream delivers
  its first response byte, so a dead idle stream that forced a fresh dial no
  longer counts as a reuse. The bandwidth limiter keeps the combined
  `limiter_wait` and adds `limiter_wait_in`/`limiter_wait_out` (both exposed
  next to it in `/api/status`), so a stalled direction is identifiable.
  `floodfill stats` (5 min) now also fires when only `ls_store_*` changed,
  and `lookups_replies_sent` is incremented after the send succeeded rather
  than before it.

  Tests: `http_pool_sweep_increments_stale_counter`,
  `test_process_memory_returns_value_on_current_platform`,
  `limiter_wait_separated_by_direction`,
  `lookup_reply_not_counted_when_send_fails`.

- **The console's 401 challenges browsers, the default log stops naming
  peers, and the status poll cannot stack** (2026-12-02, observability audit
  §3.1 BUG-04, §3.2 BUG-05, §3.8 BUG-15, plan Step 4). `build_http_headers`
  now emits `WWW-Authenticate: Basic realm="I2P Web Console"` on every 401:
  without a challenge browsers show the bare "Unauthorized" body and a
  password-protected console is unreachable. The accept loop moved out of
  `run()` into `spawn_accept_loop(listener)`, so tests drive a real socket on
  an ephemeral port. At the default `INFO` level the router no longer
  discloses peer identifiers: outbound SSU2/NTCP2 dials, dial timeouts,
  handshake failures and the SSU2→NTCP2 fallback lost their `peer`/`addr`/
  `ident_hash` fields (the surviving `INFO`/`WARN` lines are anonymized, the
  identifiers moved to a `DEBUG` twin), the UPnP external address
  (detected/changed/CGNAT/IPv6) and the echo reply destination are `DEBUG`
  only, and `dial-on-demand: connecting to peer` no longer names the peer at
  `INFO`. `fetchStatus` in the console script keeps one `/api/status` request
  in flight at a time, so a slow reply (the handler walks every SSU2 shard
  queue under its mutex) can no longer let the five-second timer stack
  requests.

  Tests: `test_web_console_401_includes_www_authenticate`,
  `test_web_console_auth_success`, `test_status_poll_has_in_flight_guard`.

- **Build-reply matches are counted once, and the five-minute report is
  rendered by the `/api/status` generator** (2026-12-02, observability audit
  §2.4 BUG-06, §2.6 BUG-08, §2.8 BUG-12, plan Step 3). A reply recognised by
  unwinding its onion (a hop rewrote the message id) incremented
  `build_match_by_aead` and then re-entered the shared reply handler, which
  incremented `build_match_by_id` as well — every AEAD hit inflated the ID
  share. The handlers take a `matched_by_aead` flag and book exactly one of
  the two counters. `metrics_view` now owns `RouterResourceSnapshot`: the
  console's `resources` block and the periodic `router resources` line are
  two renderings of one capture, so the line carries everything the JSON
  serves — `stream_syn`, the ECIES decrypt buckets, build cohorts split by
  direction and format (with `unwind_failed` and `in_flight`),
  `http_framing.answered`, `http_keepalive.pooled/stale`,
  `ssu2_recv_dropped/errors`, `i2cp_send_rejected` — instead of a second,
  hand-written `METRICS` read that had fallen behind. The line keeps the
  JSON key vocabulary (the old flat aliases such as `tick_max_us` are gone)
  and is still a single `key=value` line. The allocator tracks `PEAK` and
  `PEAK_BIG` with `fetch_max`, so a concurrent allocation can no longer
  overwrite a higher peak with a lower one.

  Tests: `build_match_counters_are_mutually_exclusive`,
  `resource_snapshot_json_and_log_consistency`.

- **Streaming backlog gauges are the sum of every destination, and a dead
  I2CP session no longer leaves its inbox counted** (2026-12-02,
  observability audit §2.2 BUG-02, §2.5 BUG-07, plan Step 2).
  `StreamingDestination::tick` wrote the process-wide `METRICS` gauges
  itself, so with several hosted destinations (built-in, SAM, BOB, I2CP)
  `/api/status` showed whichever one the registry yielded last and the
  pending-buffer totals of the rest vanished; `tick` now returns a
  `StreamBacklogSnapshot` and the router's stream loop folds every
  destination of a pass into one `StreamBacklogTotals` (counters summed,
  ages the worst) before publishing, zeros included. When an I2CP session
  socket closed, the adapter task's `break` dropped the messages still
  queued for it — up to `APP_INBOX_DEPTH` — without popping them, freezing
  the shared `app_rx` backlog gauge at a depth nothing would ever drain;
  the adapter now closes and drains the inbox, and the silent drop paths
  (`TrySendError::Closed`, a message for a destination that is no longer
  hosted, and the message whose socket send failed) count into
  `app_rx_dropped`.

  Tests: `streaming_metrics_aggregate_across_multiple_destinations`,
  `i2cp_session_drop_cleans_app_rx_backlog`, `tick_reports_stream_backlog`.

- **The SSU2 send-queue age and the `QueueStat` gauges no longer lie**
  (2026-12-02, observability audit §2.1 BUG-01, §2.3 BUG-03, plan Step 1).
  `SpecUdp::send_queue_stats` remembered the age of the *first* message it
  met while walking the eight shards, so one fresh message in an early shard
  hid a queue that had been stalled for minutes in a later one; the walk now
  keeps the minimum `queued_ms` across every message of every session.
  `i2p_metrics::QueueStat` kept depth and head stamp in separate atomics: a
  `pop` that emptied the queue could zero the stamp a racing `push` had just
  written (a busy queue reported age 0 forever), and while the queue stayed
  non-empty the stamp was never refreshed, so the age grew from the first
  `push` of the process. Depth and the head timestamp now share one
  `AtomicU64` (24-bit depth, 40-bit truncated ms) moved by CAS, and
  `pop_with_head` / `update_head_timestamp` advance the head instead of
  freezing it. `QueueSnapshot` keeps its public shape.

  Tests: `send_queue_stats_shard_order_independent`,
  `queue_stat_concurrent_push_pop_never_drops_age`,
  `queue_stat_sliding_window_age`.

- **A public IP in a bind host is rejected up front, and startup lists the
  addresses that may be used** (2026-12-02). `ntcp2_bind_host` /
  `ssu2_bind_host` are the **local** listen addresses; an operator who put the
  forwarded public address there got `WSAEADDRNOTAVAIL` (Windows 10049) after
  the daemon, NetDB and every bridge had started, and the NTCP2 failure then
  aborted the process with a bare `Error:` — nothing pointed at the right
  field. `validate_bind_hosts` now runs before the PID file and any socket:
  a literal that is not assigned to an interface (wildcards and hostnames are
  exempt) stops startup with the offending field, the usable local addresses
  and a pointer to `external_ip` / `external_ip6` (+ `advertise_direct`).
  The startup summary gains a `local interface addresses` line (v4/v6, from
  the enumeration the MTU detection already performs); `external_ip` with
  `advertise_direct = false` now warns that the address is not published, and
  `advertise_direct = true` with no external address at all warns that the
  RouterInfo stays unpublished (the static-NAT-without-external_ip trap); and
  an NTCP2 task failure logs `NTCP2 transport failed` before the process
  exits instead of surfacing only as a bare task-set `Error:`. The console
  hints for `ntcp2_bind_host` / `ssu2_bind_host` / `external_ip` spell the
  distinction out, and the NTCP2 `transport listening` line brackets an IPv6
  wildcard (`[::]:2048`, it read `:::2048`).

  Tests: `bind_hosts_must_be_local_addresses`,
  `local_addresses_include_loopback`, extended `startup_summary_labels`.

- **Startup: real IPv6 detection, one address-source summary, a
  routability gate for UPnP, bind-aware publication, one MTU pass and a
  live address book** (2026-12-02, follow-up to the startup review).
  Six defects in the boot path meant the router either advertised endpoints
  nothing could answer or never advertised IPv6 at all — and the operator had
  to assemble the four deciding facts from four unrelated log lines.

  * **IPv6 was never learned.** `detect_startup` returned `v6 = None` while
    `on_observed_address` gated *both* families on the **IPv4** field, so with
    UPnP supplying IPv4 at startup (the default) an IPv6 observation was
    always dropped and no IPv6 address could ever be published. The address
    now comes from the host's global interface address (the OS's source
    address for an outbound datagram — the C++ reference `GetClearnetIPV6Address`; nothing
    leaves the machine, so audit C-01 is untouched), and peer adoption is
    checked per family (`external_ip_v6()` lost its `dead_code` mark).
  * **An IGD WAN address was published unvalidated.** Behind CGNAT the IGD
    reports `100.64/10` (or a private WAN) address; it was stored as our
    external IPv4 and — with `advertise_direct` — published with caps `R`,
    so every peer dialled a dead endpoint and marked us unreachable. The
    discovered address now goes through the same
    `is_globally_routable_host` gate as `external_ip`, in the startup path
    and in the 20-minute maintenance pass.
  * **A published family is now tied to the bind.** `build_signed_routerinfo`
    published an IPv6 SSU2 address whenever one was known, even with the
    default `ssu2_bind_host = "0.0.0.0"` — an IPv4-only UDP socket. Both
    transports publish a family only when `bind_families()` says the socket
    serves it (`::`/empty = dual-stack, `0.0.0.0` = v4, literal = its own
    family, hostname = historical v4); the same gate applies to the proven
    SSU2 endpoint and to the NTCP2 v4/v6 entries.
  * **The UPnP startup block now has one deadline** (`STARTUP_UPNP_BUDGET`,
    8 s). Five sequential HTTP/SOAP exchanges with a 4 s timeout *per phase*
    could hold the boot for ~50 s before the NetDB loaded, while the comment
    promised "≤ ~4 s"; mappings that miss the budget are added by the
    maintenance pass. `local_ipv4()` is resolved once, and a zero bind port
    skips the mapping instead of asking the IGD for port 0.
  * **One interface enumeration for both MTUs** (`mtu::effective_pair`):
    the startup path, the SSU2 engine and every RouterInfo build re-ran
    `GetAdaptersAddresses` per family (4–5 scans before the first packet).
    The 6in4 provider quirk now also applies to a wildcard bind, keyed on the
    OS's IPv6 source address. `Config::ssu2_mtu_for_host` (unused) is gone.
  * **Address book / daemon housekeeping.** The watcher compares the mtime
    of `deleted.txt` too (a console delete took effect only after a hosts.txt
    edit); subscription fetching is spawned unconditionally so
    `addressbook_enabled` really is live-togglable as documented; a corrupt
    `netdb.dat` is logged instead of silently yielding an empty database; the
    PID file follows the configured `data_dir`; and the health-check port
    steps aside when the console owns 7657. A host with the IPv6 stack
    disabled now falls back to a `0.0.0.0` NTCP2 listener instead of aborting
    the router, and a `*_bind_port = 0` is reported as an unreachable
    ephemeral bind.
  * **Startup summary.** Four `startup:` lines print the external addresses
    with their source (`config` / `upnp` / `local-interface` / `unknown`),
    the transport binds and the families each serves, the SSU2 path MTU (and
    what will be advertised), and the address-book directory / name count /
    subscription count. Verified live in an isolated data directory:
    `v4=93.184.216.7 (config) v6=2a01:620:19ed:da00::1 (config)
    advertise_direct=true`, `ntcp2=[::]:32148 ntcp2_families="v4+v6"`, and
    the PID file created in the configured directory.

  Tests: `upnp_address_uses_the_config_routability_gate`,
  `local_ipv6_is_global_or_absent`,
  `bind_families_follow_the_wildcard_rules`, `a_v4_only_ssu2_bind_does_not_publish_ipv6`
  (with `published_ri_advertises_ssu2_when_not_firewalled` moved to a
  dual-stack bind), `effective_pair_covers_both_families_in_one_pass`,
  `deleted_txt_edit_triggers_a_reload`, `startup_summary_labels`.

- **Lookup credit only for real answers, one lease time base, and the local
  OBEP→IBGW loopback** (2026-12-01, audit § 4.2, § 4.3, plan Step 5.7c).
  Three protocol-accuracy defects that made the router mis-score its peers and
  mis-state its own leases, and silently dropped an addressed message.
  `handle_database_store` credited `record_lookup(peer, true)` for **every**
  store from a non-zero peer — before the key check, before the signature,
  before the admission gates, and without asking whether the entry was
  requested at all — so a floodfill that periodically pushed a RouterInfo
  refresh (or any peer whose payload we then rejected) permanently improved the
  lookup EWMA that `flood_select` uses between equally distant floodfills. The
  lease end date was anchored to `promoted_ms` (the moment the build confirmed)
  and subtracted the margin from the *lease-set* lifetime, while the C++ reference anchors on
  the tunnel's creation time and subtracts `TUNNEL_EXPIRATION_THRESHOLD` from
  `TUNNEL_EXPIRATION_TIMEOUT`: with a build delay of `d`
  seconds a lease ended `d − 60` s earlier than the peer's own accounting, so
  for `d < 60` we stopped advertising a tunnel that still had life left. And a
  transit OBEP (outbound endpoint) that decrypted a `DELIVERY_TUNNEL`
  instruction addressed to this router's own hash dropped the message, although
  the local gateway path already existed.

  * `credit_lookup_answer` replaces the unconditional credit: a store counts
    only after its payload validated **and** while
    `router_request_pending(&ds.key)` holds with the matching request kind
    (RouterInfo vs LeaseSet). The zero peer hash — a store delivered through
    one of our own inbound tunnels — is still never credited.
  * `TunnelManager::inbound_leases` now returns the tunnel's **creation**
    seconds; `lease_end_secs(created_secs)` is
    `created + TUNNEL_EXPIRATION_TIMEOUT − TUNNEL_EXPIRATION_THRESHOLD` (600 s,
    saturating `u32`). `lease_candidates` lost its `lifetime_secs` parameter —
    the lease-set lifetime still drives the LS2 header `expires`, but the lease
    dates no longer derive from it. The publication filter (`tunnel_expiring`)
    and the published end date now cut at the same instant, `created + 600 s`.
  * `deliver_messages` hands a `DELIVERY_TUNNEL` addressed to `own_hash` to
    `process_transit_gateway` and appends the local deliveries a zero-hop
    inbound tunnel returns (one of our transit gateway tunnels encrypts and
    forwards it as usual). The `allow_remote == false` arm — our own inbound
    endpoints — still drops remote tunnel and router deliveries (possible
    leakage).

  Tests: `lookup_credit_requires_a_validated_answer_to_our_request`
  (unsolicited and unrelated-key stores leave `lookup_samples` at zero, a
  validated answer to our own request credits and completes it, a
  validation-rejected answer never credits);
  `inbound_leases_use_the_creation_time_base` (creation seconds, the expiring
  tunnel filtered at exactly `created + 600 s`, and `lease_candidates` ending
  at that same date);
  `lease_end_anchored_to_tunnel_creation_time` (renamed from
  `lease_end_anchored_to_tunnel_established_time`);
  `own_hash_tunnel_delivery_enters_the_local_gateway` (transit arm delivers
  through the zero-hop tunnel, the inbound endpoint still drops, an unknown id
  is dropped).
- **Streaming: one ordered map for sent packets, a pinned remote lease, and
  the ratchet MTU** (2026-12-01, audit § 2.2, plan Step 5.7b).
  `process_ack` located each acknowledged packet with a linear scan of a
  parallel `Vec` and removed it with `Vec::remove`, shifting every later
  descriptor — up to a quadratic number of moves for one cumulative ACK over a
  full window — and `resend_packet` paid the same scan. The remote lease was
  re-drawn on every garlic message (round-robin), so consecutive packets of
  one stream left through tunnels with different RTT, or through dead ones,
  while the stream's RTO and window are per stream. Every stream also ran at
  1730 bytes: the 1812-byte ratchet MTU was never selected, the peer's
  advertised maximum was stored but not enforced, and the payload budget was
  computed before the SYN options were added, so a signed SYN could exceed
  both limits. Measured `--release`, per call: `process_ack` with a cumulative
  ACK over a full 512-packet window 125 137.5 → 69 759.0 ns (−44.3 %), over a
  10-packet window 729.7 → 454.2 ns (−37.8 %); `resend_packet` 428.5 → 381.5 ns
  with 512 packets in flight and 245.9 → 184.3 ns with 10. No live-router bench
  was available in this environment; the numbers come from deterministic
  per-operation instruments.

  * `Stream::sent_packets` is a `BTreeMap<u32, Packet>` — one container
    instead of the `BTreeSet<u32>` + parallel `Vec<Packet>` pair. Key order is
    send order, so the RTO timer's "oldest in flight" and the ascending
    NACK-retransmit order are preserved (`resend_packet`,
    `run_resend_timer`).
  * A cumulative ACK without NACKs releases the whole acknowledged head with
    one `split_off`; an ACK that carries NACKs keeps the per-key path.
  * `RemoteDestination::pinned_lease`: `pick_lease` stays on the working lease
    until it is inside `LEASE_MIN_REMAINING_SECS` of expiry, it was marked
    suspect by `note_connect_failure`, a refreshed set no longer carries that
    tunnel, or the stream reports a duplicate / retransmission. A fresh
    selection still prefers the longest-lived lease and rotates on every
    subsequent selection, so a set whose newest tunnel is broken is still
    explored. The A/B arm is `I2P_LEASE_PIN=0` (default on) → the old rotating
    picker.
  * `Stream::update_current_remote_lease` is no longer a stub: a duplicate, a
    NACK-driven resend and an RTO resend set `remote_lease_change`;
    `StreamingDestination::take_remote_lease_changes` hands the destinations
    to the router's streaming tick, which calls
    `DestinationContext::rotate_remote_lease` (the C++ reference
    `Stream::UpdateCurrentRemoteLease`).
  * `StreamingDestination::set_mtu` / `Stream::set_mtu`; the router's endpoint
    runs at `STREAMING_MTU_RATCHETS` (1812). `send_buffer_flush` computes the
    payload budget from the `MIN_HEADER_SIZE + NACKs + options` of the packet
    it is about to emit and bounds it by `min(own MTU, peer's
    MAX_PACKET_SIZE)`, so the SYN (FROM + MTU + SIGNATURE + the
    destination-hash NACKs) and every data packet stay inside both limits.
    `max_ack_nacks` uses the same limit.

  Tests: `sent_map_keeps_resend_order_and_rtt_samples` (RTT sample from the
  oldest acknowledged packet; NACKed packets retransmitted in ascending
  order); `remote_lease_pin_holds_until_released` (the pin holds, a rotation
  request moves to the next lease, imminent expiry and a suspect mark move it
  by themselves; the `I2P_LEASE_PIN=0` arm still rotates);
  `lease_pin_parsing_default_and_off_switch`;
  `remote_lease_pin_survives_refresh_but_not_a_failed_connect`;
  `remote_lease_is_pinned_between_messages` (replaces
  `leases_rotate_between_messages`); `resend_and_duplicate_request_a_remote_lease_change`;
  `syn_options_and_payload_fit_the_peer_packet_limit` (nothing exceeds a
  1730-byte peer limit with a signed SYN at our 1812, and data packets fill
  the full 1790-byte payload when the peer also takes 1812).
- **NTCP2: `TCP_NODELAY` on outgoing sessions, one frame buffer per session,
  deeper read-ahead** (2026-12-01, audit § 3.4, plan Step 5.7a).
  Outbound dials were the only NTCP2 sockets without `TCP_NODELAY` (the
  listener and `session_task` already set it), so Nagle held a small frame
  until the previous one was acknowledged. The send path also allocated a
  ~64 KiB assembly buffer per send, grew it again for the AEAD tag, and let
  `write_frame_obfs` allocate a second full-size buffer and copy the whole
  encrypted frame into it; and the reader task was four frames ahead of the
  session loop, so a blocked `write_all` stopped inbound reads and frames
  queued up in the kernel instead. Measured `--release` per frame, one frame
  per iteration, `tokio::io::sink()` in place of the socket: 200 B
  1952.4 → 1697.9 ns (−13.0 %), 60 000 B 34 651.2 → 33 221.6 ns (−4.1 %) on a
  single thread; with four sessions in parallel (the production shape, one
  shared allocator) 200 B 597.6 → 430.5 ns/frame (−28.0 %) and 60 000 B
  11 915.0 → 8 485.0 ns/frame (−28.8 %). The removed copy alone: writing a
  60 KiB frame 3553.6 → 928.2 ns, and a 64 KiB `Vec::with_capacity`+drop,
  paid by the old path on every 200-byte frame, costs 645.0 ns. No live-router
  bench was available in this environment; the numbers come from deterministic
  per-operation instruments.

  * `open_session_with_incoming` sets `set_nodelay(true)` right after the TCP
    connect, like the accept path (`audit P-08` for the other two sockets).
  * `frame::FRAME_LEN_SLOT` (2 bytes) and `write_frame_obfs_in_place`: the
    caller reserves the obfuscated-length slot, `write_frame_obfs_in_place`
    fills it and writes the buffer with one `write_all` — no second buffer,
    no full-frame copy. `write_frame_obfs` stays for handshake/test callers.
  * `session::send_buffered_frame` pads, encrypts and writes one frame from a
    per-session `send_buf` that is truncated back to the length slot, so a
    whole batch of I2NP messages is split into frames without a single
    per-frame allocation; `send_router_info_frame` and `send_termination`
    use the same helper with their own small buffers (padding rooms 64 and 19
    unchanged), and the `ntcp2::wire` trace still logs the ciphertext+tag.
  * `READ_AHEAD_FRAMES = 32` replaces the four-slot `frame_rx`: the reader
    task keeps draining the socket while the loop is inside a `write_all`,
    so transient send backpressure no longer parks inbound frames in the
    kernel receive queue.

  Tests: `obfs_frame_in_place_matches_allocating_writer` (byte-identical wire
  output to the allocating writer for 0 … 60 000-byte frames over a buffer
  reused frame to frame, and the bytes still decode back to the inputs);
  `buffered_frames_reuse_one_buffer_and_roundtrip` (the buffer returns to the
  length slot after every frame and each frame decrypts with the peer key,
  nonce and length mask in order);
  `batched_large_messages_arrive_intact_and_in_order` (eight 20 KiB bodies in
  one batch span several frames and all arrive intact and in order).
- **Peer selection and NetDB peer sampling: one profile lock per batch and a
  buffered CSPRNG** (2026-12-01, audit § 3.3, plan Step 5.6).
  Hop selection took the profile mutex two to three times per candidate
  (`is_bad`, then `observe_caps`, then `get`) over every active session plus
  the NetDB sample on every pool build; `send_i2np` — the single per-cell
  outbound choke point — awaited `record_bytes_sent` behind whoever held that
  same mutex; and `NetDb::random_peers` issued one `OsRng` syscall per
  eligible entry once the reservoir filled, under the NetDB read lock.
  Measured `--release`, fixed config: hop selection over 512 candidates
  312.8 → 151.8 ns/candidate (three lock acquisitions per candidate → one per
  batch); `random_peers(4, 256 excluded)` over a 20 000-entry NetDB
  2 530 886 → 938 762 ns/call (−62.9 %). A probe that holds the profile lock
  for 20 ms returns from `record_bytes_sent().await` only after the holder
  lets go (16.5 ms) while `record_bytes_sent_try` returns in 6.4 µs. No
  live-router bench was available in this environment; the numbers come from
  deterministic per-operation instruments.

  * `PeerProfiles::record_bytes_sent_try` (mirrors
    `record_bytes_received_try`); `send_i2np` uses it — a contended sample is
    dropped and the next send refreshes `last_send_success_secs`.
  * `PeerProfiles::selection_snapshot(&[(pk, caps)])` learns the advertised
    caps and returns `SelectionFlags { bad, high_bandwidth }` for the whole
    batch under one lock; `learn_caps` is the extracted body of
    `observe_caps`.
  * `select_peers_for_tunnel` uses the snapshot for the active set and for the
    ranked candidates (reusing the batch verdict in the not-failing fallback),
    and the high-bandwidth filter is a `HashSet` probe instead of
    `Vec::contains` per candidate.
  * `NetDb::random_peers` draws from `rand::thread_rng()` (ChaCha12 CSPRNG
    seeded from the OS), scoped strictly between awaits because `ThreadRng` is
    `!Send`, with `gen_range` replacing the modulo draws; the exclude filters
    and the reservoir-sampling distribution are unchanged.

  Tests: `selection_snapshot_matches_per_peer_queries` (the snapshot equals
  the per-peer queries and learns caps for bad peers too);
  `record_bytes_and_caps` covers `record_bytes_sent_try`.
- **Tunnel data path: lock hold and per-hop copies off the encryption hot
  path** (2026-12-01, audit § 3.3, plan Step 5.5).
  `send_tunnel_data_with_delivery` held the global `TunnelManager` mutex
  through the whole fan-out — fragmentation, random padding and one AES pass
  per cell per hop — so every outbound send of every destination queued behind
  it. It now reads the gateway id and clones the tunnel's precomputed
  `Arc<Vec<LayerCipher>>` under the lock and layers the cells outside it;
  filling the tunnel's `sent_msgs` moved from one acquisition per cell to one
  per send. Measured on a 3-hop tunnel, `--release`, one 1 KiB message:
  2750.8 ns of lock hold and 2885.8 ns of CPU per send before, 33.5 ns and
  1684.2 ns after.

  * `OutboundTunnel` carries the per-hop `Arc<Vec<LayerCipher>>` (built once by
    `TunnelManager::layer_ciphers`), like `InboundTunnelState` and
    `TransitTunnel` already did. The duplicate `PendingHop`/`HopKeys` key copy
    that only this path read is gone.
  * `LayerCipher::decrypt_blocks` applies the creator transform in place, and
    both the outbound layering and `unwrap_inbound_region` use it: one buffer
    per cell instead of one per hop per cell. Byte equivalence with the
    allocating `decrypt` is asserted.
  * `process_transit_gateway` copies the `Arc` cipher handle and three scalars
    out of the transit map instead of cloning the whole `TransitTunnel`
    (`FragmentAssembler` included, always empty for a gateway).
  * `RatchetSession::encrypt` appends the automatic padding block to the
    encoded payload (`append_padding_block`) instead of cloning the block list
    and re-encoding it.
  * Streaming: `feed_incoming` parses the packet once and hands it to
    `StreamingDestination::handle_data_packet`; the state machine no longer
    re-parses the same bytes.
  * `send_blocks_to_destination` no longer holds the destination lock across
    the NetDB lease-set fetch, and the refresh decision, recency touch, lease
    pick and pinned-tunnel read share one acquisition: four acquisitions on the
    happy path became two.
  * Benches (`i2p-crypto/benches/tunnel_crypto.rs`): new `layer_decrypt_3hops`
    case 1304.6 → 974.9 ns; `layer_decrypt_1008B` 672.8 → 604.7 ns (in place);
    `layer_encrypt_1008B` unchanged within noise.

  Tests: `decrypt_blocks_matches_the_allocating_transform`,
  `append_padding_block_matches_a_full_re_encode`.
- **Router dispatch: typed inbound delivery and split data/control lanes**
  (2026-12-01, audit § 3.2, plan Step 5.4). Every inbound I2NP message was
  re-serialised into a full frame (`encode_full`: header plus SHA-256 of the
  payload) and parsed again just to hand the same message to the inbound
  broadcast (`deliver_inbound_raw` → `I2npEnvelope::decode`: a second
  SHA-256 and a second copy). Both passes are gone: the dispatch calls
  `RouterContext::deliver_inbound(peer, msg_id, exp, &msg)` with the message it
  already holds, keeps the expiration check and the global `msg_id` dedup
  window exactly where they were, and skips the broadcast when nobody
  subscribes. Measured on a 1 KiB `TunnelData`, `--release`: 1184.6 ns/msg for
  `encode_full` plus the old raw delivery against 82.6 ns/msg for the typed
  path.

  * The dispatch lanes are now two independent pools (4 × 128 each): data
    plane (`TunnelData`, `TunnelGateway`) and control plane (NetDB, builds,
    garlic, status). A control-plane handler parked in the NetDB or in a
    limiter used to hold up the same peer's tunnel cells behind it and could
    overflow the shared lane; the order inside each `(peer, plane)` is kept.
  * Drop counters are per plane (`router_inbound_dropped_data`,
    `router_inbound_dropped_control`; the old total is unchanged) and the lane
    wait is recorded per plane (`inbound_data_wait`, `inbound_control_wait`).
    Both are exposed as
    `inbound_dispatch.{data,control}.{dropped,wait_count,wait_mean_us,wait_max_us}`
    in `/api/status.resources` and in the five-minute resources log.
  * `spawn_inbound_logger` no longer ends on `RecvError::Lagged`: the first
    burst the trace subscriber could not follow used to stop every later
    inbound log line for the rest of the run.

  Tests: `a_stuck_control_handler_does_not_delay_tunnel_data` (against the
  single-pool baseline it fails after the 5 s deadline),
  `a_full_data_lane_counts_its_own_drops_only`,
  `typed_inbound_delivery_keeps_expiry_and_dedup`,
  `the_inbound_logger_survives_a_lagged_broadcast` (the old loop ends the
  task at the first lag).

- **SSU2: visible backpressure, a receive loop that never waits, Windows
  UDP tuning** (2026-12-01, audit § 3.1, plan Step 5.3).
  * The router's `is_backlogged` only looked at the session channel, and the
    SSU2 pump keeps emptying that channel into the session's own
    `send_queue`, so a peer that stopped acking looked idle. The transport now
    publishes a lock-free `SendBacklog` for each session: messages, bytes and
    the age of the head message, updated on every queue change (send, drain,
    requeue, reap). It reaches `RouterContext::is_backlogged` through a
    `BacklogProbe` tied to that session's sender, so a probe never speaks for
    a replacement session. A queue counts as backlogged when it is half full
    or its head has waited ≥ 2 initial RTOs. At three quarters full the
    session pump stops taking messages from the channel until the queue
    drains. The congestion therefore reaches the senders instead of the hard
    bound silently dropping messages. A refused message (`QueueFull`) no
    longer tears the session pump down.
  * `pick_outbound` now skips tunnels whose first hop is backlogged (up to 4
    candidates; if every one is backlogged, the first is used anyway). A
    backlogged pin is no longer handed straight back on re-selection.
  * `SpecUdp::run`: `tick()` runs in its own task, so maintenance no longer
    stops the socket read. Datagrams are handed to the workers with
    `try_send` (`DatagramDispatch`): a full worker queue drops that datagram
    (counted in `recv_dropped`) instead of stalling the read for the other
    three workers. `ConnectionReset`/`ConnectionRefused` read errors no longer
    cost a 10 ms sleep.
  * `bind_udp_for_bandwidth`: on Windows `SO_RCVBUF`/`SO_SNDBUF` are set to
    200 ms of the bandwidth limit, clamped to 128 KiB..= 4 MiB (the C++ reference
    `OpenSocket`). On every platform the buffer sizes granted by the OS are
    logged, with a warning when they differ from the request.
    `SIO_UDP_CONNRESET` is turned off on Windows, so an ICMP "port
    unreachable" no longer surfaces as `WSAECONNRESET` (10054) on the next
    read.
  * `/api/status.resources`: `ssu2_recv_dropped`, `ssu2_recv_errors`.
  * Quick-ACK timing and packing of small I2NP messages are deliberately
    unchanged (plan: measure first).

  Tests: `the_send_backlog_follows_the_queue`,
  `a_full_worker_queue_does_not_block_another_shard`,
  `socket_buffer_follows_the_bandwidth_within_reference_bounds`,
  `an_icmp_reset_does_not_surface_on_the_next_read` (Windows; a plain socket
  gets 10054 in the same scenario), and
  `a_full_ssu2_send_queue_backlogs_the_peer_and_moves_the_pick` in
  `i2p-router`. `udp_keepalive_and_idle_timeout` now waits for the aborted
  engine to actually stop before advancing the paused clock: maintenance
  lives in its own task.

- **The HTTP proxy reuses I2P streams across requests (keep-alive)**
  (2026-12-01, audit § 2.5, plan Step 5.2). Every proxied request used to open
  its own stream (a SYN round trip through the tunnels, plus one more
  connection counted by the origin's per-source throttler), and every browser
  connection carried one request only.

  * `IdleStreamPool`, keyed by destination and port: up to 4 idle streams per
    destination, 64 in total, 30 s idle timeout, with a background sweep every
    10 s. When a cap is hit, the oldest stream is closed with a FIN. A stream
    goes back to the pool only if the Step 5.1 framing found the exact end of
    the response, nothing came after it, the response is `HTTP/1.1` without
    `Connection: close`/`upgrade` or an `Upgrade` header, the request did not
    ask to close and its body went through in full, and the stream is still
    `Open` with no unread data;
  * safe methods take the newest live idle stream. If that stream turns out to
    be dead before the first response byte, the request is repeated at once on
    a fresh stream, without using up an attempt or waiting the 5 s retry
    pause. `POST`/`PUT`/`DELETE` always open a fresh stream, so they still
    reach the origin exactly once;
  * the browser socket is persistent: `handle_client` serves requests in a loop
    (60 s idle timeout between requests). `RequestBodyReader` passes the pump
    only the declared request body, so the next request stays in the socket
    buffer and an EOF from the browser is still noticed;
  * `/api/status.resources` gained `http_keepalive` (`reused`, `pooled`,
    `stale`), and `http_stream_reused` was added to the `router resources` line.

  Tests: `sequential_gets_share_one_i2p_stream` (3 GETs → 1
  `create_outgoing_stream`), `close_or_upgrade_never_returns_the_stream_to_the_pool`,
  `a_stale_idle_stream_is_replaced_for_get_and_post_is_not_duplicated`,
  `framing_reports_which_responses_keep_the_connection`,
  `request_framing_reads_body_and_persistence`,
  `the_request_body_reader_stops_at_the_declared_body`,
  `the_idle_pool_caps_evicts_and_skips_dead_streams`.

- **A proxied HTTP response now ends when its body ends, and the stream slot
  comes back at that moment** (2026-12-01, audit § 2.5, plan Step 5.1). The
  proxy used to forward bytes and wait for the origin's FIN: an origin that kept
  its half of the stream open after a complete body parked the request until the
  60 s `BODY_IDLE_TIMEOUT`, and the per-destination stream slot (four at a time)
  stayed taken for that whole window. The response is framed while it is
  delivered now:

  * a new incremental detector (`ResponseFraming`) parses the status line and
    the headers and then counts the body by `Content-Length`, by chunked
    framing (chunk sizes, chunk data and the trailer section, including a chunk
    split across reads) or as close-delimited; `HEAD`, `1xx`, `204`, `304` and
    `101` follow the protocol rules, and anything unparseable falls back to
    "until the stream closes" instead of guessing a boundary. Nothing but the
    head and one chunk/trailer line is buffered;
  * `pump::pump` takes an optional delivery hook that sees exactly the bytes
    written to the browser and stops the transfer on the last body byte;
    `pump_stream` then closes our half of the stream and returns, so
    `handle_client` releases its `GatePermit` immediately. `CONNECT`, SOCKS,
    SAM and BOB pass no hook and keep their transparent behaviour;
  * `/api/status.resources` gained `http_framing` — answered requests
    (`http_first_byte` count) against `framed_complete`, so the share of
    responses that ended on the wire is readable — and
    `http_framed_complete` joined the five-minute `router resources` line.

  Measured in `--release` against the in-process loopback origin holding every
  stream open after a complete body: one transaction took **60.10–60.21 s**
  before and **30.8–82.9 ms** after (the remainder is the mock's 1 ms
  hand-off loop). Tests:
  `framing_completes_exactly_on_the_last_byte_of_the_message` (one byte per
  feed), `a_content_length_body_ends_the_transaction_while_the_origin_holds_the_stream`,
  `a_chunked_body_split_across_reads_still_ends_the_transaction`,
  `a_head_response_ends_after_the_head`, `bodiless_statuses_end_after_the_head`,
  `a_close_marked_response_ends_on_its_declared_body`,
  `a_close_delimited_body_ends_when_the_origin_closes`,
  `a_completed_body_gives_the_stream_slot_back`, and the detector unit tests
  for interim responses and unparseable framing.

- **A cold start dials continuously, a small tunnel budget rotates between
  deficient pools, and a pool counts only the tunnels it can send through**
  (2026-12-01, audit §2.4). Four gaps in the same path:

  * `spawn_session_establisher` accepted `connect_rx` requests only between
    rounds and then waited on a 120 s barrier for the whole batch, while a
    queued I2NP message expires after 30 s. It is a continuous pool now: up to
    twelve parallel dials, a semaphore whose last six slots are reserved for
    dial-on-demand (so a request is dialed at once and never waits behind a
    scan), and a per-dial timeout instead of a batch barrier. A peer with a
    dial in flight is not dialed twice, and expired `pending_sends` entries are
    purged once per scan instead of waiting for the next send to that peer;
  * `TunnelPoolManager::ensure_all_pools` ran a fixed order and always
    outbound before inbound, so a budget of one or two builds kept feeding the
    first pools. Directions with **no usable tunnel** now come first (client
    pools before `exploratory`) and the deficient client pools rotate their
    start between passes, so a small budget cannot starve a pool forever;
  * `pick_outbound` decided its `STRICT_POOL_OUTBOUND_MIN` fallback from raw
    `established_counts`, so two expiring records made a destination pool look
    healthy and the send got no tunnel at all while a healthy tunnel of another
    pool was available. It uses the new `TunnelManager::usable_counts`, which
    excludes tunnels in their last minute and suspect ones;
  * `sweep_tunnel_tests` kept “the last tunnel” by the global map size, so a
    failed test could delete a client pool's only route out as long as another
    pool held a tunnel. The guard is per pool now.

  Tests: `expired_pending_sends_are_purged_without_a_peer_lookup`,
  `two_deficient_client_pools_take_turns_with_a_small_budget`,
  `zero_usable_directions_come_before_rotation_builds`,
  `expiring_own_pool_tunnels_fall_back_to_a_healthy_foreign_tunnel` and
  `tunnel_test_failure_keeps_the_last_tunnel_of_its_own_pool`.

- **An I2CP session has a bounded send queue, stops on `DestroySession` and
  never puts an expired clove on the wire** (2026-12-01, audit §2.3). Every
  `SendMessage` spawned a task unconditionally, with up to 25 attempts three
  seconds apart (72 s of waiting plus the operations themselves), nothing
  cancelled it when the session was destroyed, and the garlic clove was built
  once — with its 60 s deadline — before the retry loop, so a late attempt
  could hand the tunnels a clove that had already expired:

  * `I2cpHost` keeps a per-session `SessionSends`: a semaphore of eight
    concurrent sends plus a 1 MiB byte budget, both reserved synchronously by
    `try_reserve` before anything is spawned. A send that does not fit is
    refused at once, counted in the new `i2cp_send_rejected` counter of
    `/api/status.resources` and logged, instead of piling up one task, one
    clove buffer and one tunnel round trip per payload;
  * `destroy_session` fires a `tokio::sync::watch` cancellation: a pending
    retry returns immediately and an in-flight attempt is dropped, so the
    session's context is no longer held by sends that can never be delivered;
  * `send_with_retries` rebuilds the clove from `now_secs()` for **every**
    attempt and stops at the original `CLOVE_EXPIRATION_SECS` (60 s), so a
    late attempt can neither carry a stale deadline nor outlive the message's
    lifetime.

  Tests: `destroy_session_aborts_pending_retries` (a permanently stuck attempt
  is released at once), `a_session_rejects_sends_past_its_admission_budget`,
  `every_attempt_rebuilds_the_clove_with_a_fresh_deadline` (with a clock that
  jumps 40 s per attempt the third clove would have expired under the old
  single build, and is still valid now) and
  `retries_stop_at_the_original_clove_deadline`.

- **The client adapters move 64 KiB per wake-up instead of 8 KiB per 20 ms
  tick, and an upload can no longer outrun the stream** (2026-12-01, audit §2.3).
  The HTTP/SOCKS proxies, SAM and BOB each polled their stream every 20 ms and
  copied at most 8 KiB: a nominal 400 KiB/s ceiling per connection, up to 20 ms
  of added latency per burst, and a slow write to the local socket stalled the
  opposite direction of the same loop. `Stream::send` also copied application
  data with no byte feedback at all, so a destination that drained slowly made
  the router hold the client's upload for as long as it kept writing:

  * `Stream` has `read_notify` / `write_notify` (`Arc<tokio::sync::Notify>`),
    signalled when bytes land in `receive_queue`, when the stream reaches a
    terminal status and when `send_buffer` makes room, plus `read_notify()`,
    `write_notify()` and `send_buffered_bytes()`;
  * the three adapters now share one pump (`i2p_client::pump`): it wakes on
    `read_notify`, reads and delivers up to 64 KiB per wake-up, keeps a 100 ms
    watchdog tick only for the idle budgets and the post-EOF drain window, and
    writes towards the client from a pending buffer inside the `select!`, so a
    slow local socket no longer stops the upload direction;
  * reading the client socket pauses while `send_buffered_bytes()` is at
    `SEND_HIGH_WATERMARK` (256 KiB) and resumes on `write_notify`, so the
    backpressure reaches the client through TCP instead of growing the router;
    a socket that dies mid-transfer releases both queues at once
    (`Stream::abort`) instead of holding a couple of hundred KiB per aborted
    connection until the reaper runs;
  * `StreamGate::acquire` waits on a per-destination semaphore instead of
    polling a counter every 50 ms, with the bounded `GATE_MAX_WAIT` kept as a
    pass-through;
  * a stream rings the router's `outbox_notify` when it queues a packet
    (`StreamingDestination::set_outbox_notify`), so a chunk written by a client
    leaves at once instead of on the next flush tick and the 50 ms timer is the
    ACK/RTO granularity only.

  Tests: `a_mib_crosses_the_pump_well_under_the_old_ceiling` (1 MiB each way,
  byte-exact, well under the 2.5 s the old pump needed for one direction),
  `a_full_send_buffer_pauses_the_client_read_and_is_released_on_close`,
  `read_and_write_notifications_fire_on_the_events_the_pumps_wait_for`,
  `abort_releases_both_queues`,
  `a_destination_endpoint_wakes_the_outbox_loop_when_a_stream_sends`; the gate
  test now also checks that a released slot wakes a parked waiter.

- **One unreachable site no longer stalls the client's other sites, and the
  inbound dispatcher no longer sends inline** (2026-12-01, audit §2.1). The
  streaming bridge kept one requeue backoff for the whole destination: a send
  that failed for one peer paused the outbox for 1–8 s, so the data and the
  quick ACKs of every other peer of the same client waited with it, and their
  packets competed for one global queue cap. The pause, the caps and the
  reset on progress are per remote destination now:

  * `StreamingDestination::requeue` is a `HashMap<[u8; 32], RequeueState>`;
    `requeue_outbound` arms the doubling backoff (1 s doubling to 8 s) of the
    destination that failed only, `drain_outbound` hands over the packets of
    the destinations whose own pause has expired and leaves the rest queued in
    their original order inside each destination, and `note_outbound_sent(dest)`
    clears the backoff of the one that made progress;
  * the queue is bounded per addressee (256 packets / 256 KiB) and as a whole
    (1024 packets / 1 MiB); what does not fit is dropped and counted in the new
    `stream_outbox_dropped`, which `/api/status.resources` and the five-minute
    `router resources` line publish next to the existing backlog gauges;
  * batches of different remote destinations are sent concurrently (four per
    flush, eight local destinations in flight), so a peer whose path stalls
    delays its own queue only — the order inside a destination stays
    sequential, a SYN still leaves before the data that follows it;
  * `app_rx` is a bounded channel (`APP_INBOX_DEPTH` = 1024) fed with
    `try_send`: an overflow is counted in the new `app_rx_dropped` and logged
    at debug instead of growing memory without limit;
  * the inbound dispatcher no longer awaits `flush_outbound` in its receive
    loop: it rings `DestinationRegistry::notify_outbox()` (an
    `Arc<tokio::sync::Notify>`) and the flush loop wakes on it at once, so the
    next inbound message is not delayed by a send; a notification that arrives
    while the loop is inside a pass is kept, not lost;
  * `has_pending_outbound` ignores destinations inside their pause, so a
    running backoff no longer holds the flush loop at its 5 ms cadence.

  Tests: `requeue_pauses_only_the_failing_destination`,
  `requeue_caps_are_per_destination_and_total`,
  `requeue_outbound_preserves_order`, `outbox_notify_wakes_the_flush_loop`.

- **The router now reports what is queued, stuck and dropped, not just how much
  memory it uses** (2026-12-01, audit §4.4, §1.1). The `resources` block
  of `/api/status` and the five-minute `router resources` line carried RSS, heap
  and the tunnel loss counters; the counters that explain a slow or stalled
  session existed in the producing layers but were only reachable from a
  debugger. Both now publish them, all identifier-free (no destination, peer or
  host appears anywhere):

  * drops: `router_inbound_dropped` (saturated dispatch lanes) and the SSU2
    `ssu2_inbound_dropped` / `ssu2_send_queue_dropped`;
  * backlogs with depth, bytes **and the age of the oldest element**:
    `queue_app_rx_*`, `queue_stream_outbox_*`, `ssu2_send_queue_*`,
    `stream_send_pending_*`, `stream_receive_pending_*`. Depth alone cannot
    tell bursty traffic from a stuck consumer; the age can, and audit §2.1
    asks for exactly that distinction;
  * stream lifecycle: `streams_live`, and `streams_closed_reaped` — what the
    table sweep actually released (§1.8);
  * costs: `stream_tick` (last/max/total of `StreamingDestination::tick`),
    `limiter_wait` (how long requests queue inside the bandwidth limiter,
    §4.1), `ecies_decrypt` plus a per-index-range breakdown (§1.5), and
    the HTTP TTFB stages `ttfb.resolve` — `ttfb.gate` — `ttfb.dial` —
    `ttfb.first_byte` together with `stream_syn` (stream creation to SYN-ACK);
  * tunnels: `usable_out`/`usable_in` next to the listed depth in every pool row
    (a promoted tunnel that is expiring or suspect cannot carry a SYN), and
    build cohorts `[out|in] — [long|short]` with `started`, `accepted`,
    `explicit_reject`, `unwind_failed`, `expired` and a derived `in_flight`,
    plus `build_match_by_id` / `build_match_by_aead` — the split the audit
    needed, because the old totals could not tell "never answered" from
    "refused".

  The lock-free counters live in a new `i2p-metrics` crate: it has to sit below
  `i2p-crypto` (which records the ECIES cost) and below `i2p-streaming`, so
  `i2p-core` — which depends on `i2p-crypto` — could not host them.
  `i2p-router::metrics_view` is the single reader. Every pre-existing JSON key
  keeps its name and value; the block only grows. Tests:
  `build_cohort_derives_in_flight`, `queue_stat_tracks_depth_bytes_and_age`,
  `prune_expired_books_build_cohort_expiry`,
  `send_queue_stats_aggregate_across_sessions`,
  `send_buffer_reports_the_age_of_its_head`, `tick_reports_stream_backlog`,
  `test_status_resources_include_runtime_metrics`.

- **Per-message logging left the hot path, and the demo echo no longer caps
  every measurement at 16 KiB/s** (2026-12-01, audit §2.6, §4.5). The
  destination inbox wrote one INFO line per inbound `DataMessage` (ACKs
  included) and I2CP reported every successfully sent chunk at INFO; both are
  `debug!` now, so ordinary traffic no longer costs a log line per packet while
  the detail stays available when something needs explaining. The built-in echo
  demo read 4096 bytes per 250 ms tick, a nominal 16 KiB/s ceiling that hid
  every faster path behind it: it now drains 64 KiB per read until the receive
  queue is empty and waits 5 ms only when idle (the "received on incoming
  stream" marker stays once per stream at INFO, later chunks at TRACE).
  `tools/stream_throughput_test.ps1` measured the wrong things — the clock
  started after the SOCKS connect, every write ran before any read, and a
  partial response was reported as a rate after subtracting a fixed 16 KiB.
  It now starts the clock before the connect (`connect_ms`, `ttfb_ms`,
  `total_ms` printed separately), writes with an async `WriteAsync` while the
  read loop drains, compares the SHA-256 of the whole payload, reports
  steady-state throughput over the bytes actually received after the first
  chunk, and flags short/extra/corrupted/timed-out runs (non-zero exit). The
  payload is an incompressible LCG stream: the repeating `A..Z` pattern
  measured the I2CP envelope's deflate ratio instead of the transport. Tests:
  `echo_server_drains_a_burst_instead_of_one_chunk_per_tick`.

- **A message that fails to go out is no longer lost from the SSU2 send
  queue** (2026-12-01, audit §1.9). `drain_send_queue` popped the head of
  `send_queue` and broke out on any `send_now` error, dropping the message;
  the queue was also unbounded, so a peer that stopped acking made it grow
  with every message the router handed over. Sends now report a typed reason
  (`SendError`): a session that is gone (`Closing`/`Closed`, or no session at
  all) clears the whole queue for that conn — nothing can ever go out through
  it — a failure that never reached the wire puts the message back at the
  head and stops the drain until the next ack (order preserved, nothing
  duplicated), and a failure after some fragments were already sent is
  counted as lost instead of being resent as a duplicate. The queue is capped
  at 256 messages / 512 KiB per session; at the bound `send()` returns an
  error (the router sees the backpressure) and `send_queue_dropped()`
  accounts for it. Tests:
  `udp_send_queue_requeues_a_transient_failure`,
  `drain_clears_the_queue_of_a_vanished_session`,
  `send_queue_cap_refuses_new_messages`.

- **A hot switch to "unlimited" releases the bandwidth queue, and a message
  with no session is no longer charged twice** (2026-12-01, audit §1.7).
  `Direction::acquire` re-read the rate inside its wait loop with `.max(1)`, so
  a request parked behind a low limit kept pacing at one byte per second after
  the settings page set that direction to `0` (unlimited): it never finished
  and held the FIFO turnstile, blocking every later charge in that direction.
  `Direction` now carries a `rate_changed: Notify`, `set_rates` wakes the
  waiters, and the loop re-reads the rate — a waiter that finds the direction
  unlimited accounts the whole request and returns (the wake-up is subscribed
  before the bucket is inspected, so a concurrent change cannot be lost).
  `RouterContext::send_i2np` resolved the peer's session *after* pacing and
  `record_bytes_sent`; a message for a peer without a live session is queued
  for dial-on-demand and paced once by the `register_session` flush, so the
  same bytes were debited twice (and a failed send polluted the peer's
  profile). The session lookup now comes first and returns `no session for
  peer` without charging. Tests:
  `a_rate_change_to_unlimited_releases_a_parked_waiter`,
  `a_message_for_a_dialed_session_is_charged_once`.

- **`POST`/`PUT`/`DELETE` reach the origin, and a destination's failure streak
  no longer outlives its recovery** (2026-12-01, audit §1.6, §1.9). The
  absolute-URI request loop budgeted `0 s` for methods with side effects, so
  the first-byte timeout was zero too and the proxy answered `504` before it
  had created a single stream — `POST`, `PUT` and `DELETE` never reached an
  eepsite. The budget now comes from `absolute_uri_budget`: still exactly one
  attempt for a method that must not execute twice, but a full
  `FIRST_RESPONSE_TIMEOUT_SECS` window. `DestinationContext::note_connect_success`
  clears `connect_failures`/`blocked_until_secs` (and a pending row restored
  from the throttle snapshot); it is called by the HTTP proxy on the first
  delivered response byte and by the router bridge for every outgoing stream
  that got its SYN-ACK (`StreamingDestination::take_connect_successes`, new
  `Stream::connect_success_reported`). The `note_connect_failure` decay is now
  a real one — a full quiet window past `blocked_until_secs` restarts the
  series at 1 instead of `failures - 1`, which the following increment always
  undid (a destination that had been fine for hours sat on the 300 s step).
  `update_remote_leaseset` keeps the previous `last_used_secs`, so a lease-set
  refresh no longer drops the destination out of the proactive
  `hot_refresh_due` set until its next request. Tests:
  `a_post_with_an_absolute_uri_reaches_the_origin_exactly_once` (in-process
  streaming loopback + mock origin: one request, `200`),
  `a_post_that_the_origin_drops_is_not_retried` (one connection, `504`),
  `side_effect_methods_get_one_attempt_with_a_full_response_window`,
  `a_successful_connect_clears_the_failure_streak`,
  `a_quiet_window_restarts_the_backoff_series`,
  `a_lease_set_refresh_keeps_the_destination_hot`,
  `successful_connects_are_reported_once_and_only_for_outgoing_streams`.

- **Finished streaming connections leave the destination's tables**
  (2026-12-01, audit §1.8). `StreamingDestination` kept every closed/reset
  stream in `streams` and `incoming_streams` forever, and an inbound packet
  was routed by solving a linear scan that locked **every** stream mutex. The
  tables are now `HashMap`-keyed (`recv_stream_id` for `streams`, the SYN's
  send id for the `incoming_streams` duplicate check, both O(1) lookups), and
  `tick()` reaps terminal streams once the application dropped its handle and
  nothing is left to read or send (or after a 10 s grace window), while
  `take_connect_failures` still sees an established-less outgoing stream until
  it is booked. `Stream` gained `closed_at_ms`/`created_at_ms` (all state
  changes go through `set_status`), `pending_incoming` is capped at
  `MAX_PENDING_INCOMING_BACKLOG` with a `PENDING_INCOMING_TIMEOUT` TTL and
  holds `Weak` handles (a stream that died before `accept_incoming` is not
  handed out), and the pre-SYN `saved_packets` buffer is bounded in stream
  ids (`MAX_SAVED_PACKET_STREAMS`), packets per id
  (`MAX_SAVED_PACKETS_PER_STREAM`) and age (`MAX_RECEIVE_TIMEOUT`). Tests:
  `closed_streams_leave_the_destination_tables` (1000 streams → 0),
  `application_reads_the_tail_after_a_peer_fin`,
  `connect_failures_are_reported_before_the_stream_is_reaped`,
  `pre_syn_and_pending_backlogs_are_bounded`,
  `terminal_incoming_stream_frees_its_send_id`.

- **ECIES ratchet derives keys monotonically and keeps the previous tag set**
  (2026-12-01, audit §1.5). `InboundSession::key_at` cloned the key chain and
  replayed `0..=n` HKDF-SHA256 steps for every Existing Session message, so a
  tag set cost O(n²) — 33 558 528 steps (≈17.6 s at `opt-level = 3`) for 8192
  messages, all of it holding the destination mutex. The chain is now advanced
  in place with a `key_cursor` and the skipped keys live in a `BTreeMap`
  bounded by the tag window (a message can only use a tag that is still
  unconsumed, so ≤ `lookahead` entries). The tag and its key are dropped only
  after a successful AEAD check, so a forged ciphertext carrying a valid tag
  no longer burns either. `RatchetSession::decrypt` no longer `swap_remove`s
  the whole `old_recv` set on the **first** late message — the set is kept
  until its tag window is exhausted or the 180 s tag-set timeout expires in
  `tick()`, so every packet still in flight on the previous tag set stays
  decryptable. Tests: `es_keys_handle_gaps_reordering_and_duplicates`,
  `forged_packet_with_a_valid_tag_burns_no_keys`,
  `sequential_es_decryption_cost_does_not_grow_with_the_index` (8192
  messages), `old_tag_set_keeps_serving_late_messages_after_the_rekey`.

- **A long inbound build reply is no longer swallowed by the transit branch**
  (2026-12-01, audit §1.1). `handle_tunnel_build` scanned the records for our
  hash prefix before looking the message up among our pending inbound builds
  (the C++ reference `Tunnels::HandleVariableTunnelBuildMsg` looks the id up first). An
  inbound build with 1..=7 hops appends a phony record prefixed with our own
  hash, so a valid reply hit the scan, failed to decrypt the random filler and
  returned early — even with the exact reply id the tunnel never left
  `pending_inbound` and timed out. The pending-reply dispatch (id match, then
  the AEAD unwind fallback for hops that rewrite the id) now runs before the
  transit handling; genuine transit requests still return `false` from it and
  go on to be forwarded. Tests:
  `long_inbound_build_reply_is_dispatched_before_the_transit_scan` (1..=8
  hops), `long_inbound_build_reply_matches_by_aead_when_the_id_changed`,
  `long_inbound_build_reply_with_a_rejection_is_not_promoted`,
  `genuine_transit_build_is_forwarded_with_a_pending_inbound_build`.

- **I2NP `msg_id` and expiration survive both transport boundaries**
  (2026-12-01, audit §1.1). The NTCP2 receiver decoded `(msg, msg_id, exp)`
  but handed only the message up (`inbound_tx`), so `on_inbound` saw `(0, 0)`
  on accepted sessions and a random `next_message_id()` plus a fresh
  `default_expiration()` on outgoing ones; the outgoing SSU2 pump discarded
  the `I2npOutbound::Forced` header and `send_now` regenerated it as
  `now + 10 s`. Forwarded transit requests therefore lost their reply id and
  a message that arrived with `exp == 0` went out with zero, which the next
  NTCP2 hop dropped as expired. The NTCP2 inbound channel now carries an
  `InboundI2np { msg, msg_id, exp_ms }`, both NTCP2 ends pass the real header
  to `on_inbound`, `SpecUdp::send_with_header` keeps a caller-supplied
  `(msg_id, exp_ms)` (milliseconds → wire seconds, `0` → the 10 s default,
  sub-second deadlines clamped to `now + 1`), the SSU2 session pump forwards
  `Forced` metadata through it, and the transit build handlers substitute
  `default_expiration()` for an incoming `exp == 0`. Tests:
  `i2np_header_metadata_survives_both_ends`,
  `spec_send_with_header_preserves_metadata`,
  `wire_expiration_matches_the_sender`,
  `transit_build_without_expiration_forwards_a_valid_deadline`.

- **The SSU2 receive window no longer freezes on a lost packet**
  (2026-12-01, audit §1.2). `AckWindow256` advanced its base only when the
  contiguous prefix moved. SSU2 retransmits always carry a new packet number,
  so a lost number never arrives: with the order 3, 1, 4 the shifted bits
  dropped packet 4 as a duplicate and accepted a repeated 3, and one
  permanent hole stopped the window from accepting any new datagram after
  256 packets. The window now tracks the highest received number
  (`ackThrough`) plus a 256-bit mask of the packets below it, shifts on
  forward jumps (resets on jumps ≥ 256), and rejects only duplicates and
  numbers older than the window. `ack_from_window` still produces the C++ reference
  `CreateAckBlock`-compatible blocks and omits the bridge range to the
  contiguous prefix once the window no longer remembers it. Readers of
  `recv_window.base` (`send_termination`, `last_ack_base`) now use
  `highest_received`. Tests: `out_of_order_receives_advance_the_window`,
  `permanent_hole_does_not_freeze_the_window`,
  `late_datagrams_inside_and_outside_the_window`,
  `ack_window_survives_a_permanent_hole`,
  `ack_window_round_trips_with_multiple_holes`.

- **A long gap no longer silently drops a packet the peer believes is ACKed**
  (2026-12-01, audit §1.4). `send_quick_ack` raised `ackThrough` to the
  highest saved seqn and listed every hole, but `Packet::new_header`
  truncated the list to eight words — the count reserved for the destination
  hash trick of an initial SYN. With nine or more packets lost (only #10
  arrived), #9 sat below `ackThrough` without a NACK, the sender freed it as
  acknowledged, and the stream stalled for good. The serializer now writes up
  to the wire limit of 255 NACKs, and the ACK builder keeps `ackThrough`
  before the first hole it cannot describe (also bounded by the stream MTU)
  while advertising choking; `ackThrough` may still pass the last NACK when
  the packets after it were really received. Tests:
  `quick_ack_nacks_every_hole_up_to_ack_through`,
  `quick_ack_caps_nacks_and_never_acks_an_undescribed_hole`,
  `header_serializes_up_to_255_nacks`.

- **Partial reads no longer replay the head packet's prefix** (2026-12-01,
  audit §1.3). `concatenate_packets` copied only what fit into the caller's
  buffer and left the head packet untouched, so the next `read_some` replayed
  it from byte 0: six 1500-byte packets read through an 8192-byte buffer
  returned 9692 bytes instead of 9000, and a buffer smaller than one payload
  could loop on the same prefix forever. The read now advances the packet's
  `payload_offset` by the copied amount and pops it only once fully consumed.
  Tests: `read_some_resumes_partial_packet`,
  `read_some_partial_packet_in_four_byte_reads`,
  `read_some_one_byte_buffer_spans_packets`.

### Added

- **Web console restyled to the "damascus" theme** (2026-11-29). Ash text on
  near-black with a fixed fractal-noise steel texture (`baseFrequency 0.085`,
  the same filter the reference mock-up uses), translucent cards with blur and
  a 16 px radius, and exactly two accents: orange for the one target action on
  a card, emerald for safe/alternate ones. Applies to every tab — overview
  cards, the transit table, the settings form, the address book and the
  tooltips — without touching the DOM ids or the JS, so behaviour is unchanged.
  Destructive actions (the two shutdown buttons) are **outlined** rather than
  filled, so a filled orange button always means "do this". Added missing
  `.info-table th` styling (the header row used to fall back to the browser
  default) and a compact button size for buttons that live inside table rows;
  the 40 % label column of the key/value tables no longer applies to tables
  that have a header row.

### Fixed

- **Connect-backoff windows survive a restart** (2026-11-30). Both the backoff
  above and the proxy's `429` gate lived in memory, so a restart forgot that a
  destination had banned us for a day and immediately started knocking again —
  observed right after a restart against `stormycloud.i2p`, which had answered
  `Retry-After: 86400` minutes earlier. `DestinationContext` now exposes
  `throttle_snapshot`/`restore_throttle_snapshot`, rows for destinations whose
  lease set is not known yet wait in `pending_backoff` and are applied when the
  entry appears, and the router writes
  `<data_dir>/destination_throttle.json` from the destination tick every 60 s
  and loads it before the services start. Verified: the file holds
  `[["5430f325…", <blocked_until>, 1]]` after one failed connect, and a restart
  logs `destination: connect-backoff windows restored rows=1`. Test:
  `throttle_snapshot_round_trips_through_restore`.

- **A destination that keeps failing connections is now backed off instead of
  hammered** (2026-11-30). The remote site counts connections per source
  destination — the managed reference's `ConnectionManager` throttles them and, once
  overdone, answers `429 Retry-After: 86400`. We earned exactly that from
  `stormycloud.i2p` after a day of retries (proxy: two attempts per request;
  canary: every two minutes; the sampler: every ten), and each further attempt
  inside the window only extends the ban. `note_connect_failure` now also
  counts consecutive connect failures per destination and records
  `blocked_until_secs` with an exponential window (5, 10, 20, 40, 80 … capped
  at 300 s), decayed only after a quiet period of the maximum window so a
  streak spread over minutes still grows. The HTTP proxy consults
  `DestinationContext::blocked_secs` **before** opening a stream and answers
  `503` with `Retry-After` instead. Measured live: after the first recorded
  failure the next request is refused in **0.8 ms** with
  `Retry-After: 71` (window had grown through the streak), where it used to
  open another stream and wait 45–120 s. Tests:
  `connect_failures_back_off_per_destination`.

- **A failed connection now rotates the outbound tunnel, not just the lease**
  (2026-11-30). `note_connect_failure` marked the destination *lease* suspect
  (90 s) so the retransmit picked a different inbound path, but it kept the
  managed-reference-style tunnel affinity: the same outbound tunnel was reused for as long
  as `outbound_ready` still accepted it, so a destination pinned to a tunnel
  that had gone dead-in-flight stayed unreachable while its neighbours worked.
  Measured before the change: the same URL failed from the 10-minute probe and
  succeeded seconds later from a manual one, three canaries (`zzz.i2p`,
  `stats.i2p`, `i2p-projekt.i2p`) failed at `resent_all=3` with **zero**
  received packets against a fresh set (`leases=3 valid=3 age_secs=97`), and
  the 45-minute watch recorded **0 of 5** successful probes. The failure now
  drops the pin as well, so the next attempt explores a different tunnel/lease
  pair. Measured after: **12 of 14** once-a-minute probes of the same resource
  succeeded (2 s–19 s), every failure was followed by a success on the next
  attempt, and `pin_reselect` rose 0 → 11 while the destination recovered
  without a restart. Test: `connect_failure_drops_the_outbound_pin`.

- **The pool cannot be inflated by adoption** (2026-11-30). Adoption and
  rotation stack: with `target 4` the exploratory pool reached **9** outbound
  tunnels, because adoption had no ceiling while rotation stops at
  `target + 3`. `sync_with_manager` now applies the same ceiling to both
  directions and leaves anything above it to expire (the ensure path rebuilds
  from a fresh selection if it is really needed). Measured after: exploratory
  stays at `5/4`, destination pools at `13/10`.

- **A pool now adopts an established tunnel it had lost, instead of building a
  duplicate** (2026-11-30). A build reply can arrive after the pool dropped its
  pending entry (`DEFAULT_PENDING_TUNNEL_MAX_AGE_MS`, now 10 s) — the manager
  promotes the tunnel, the pool never learns about it, and the pool then counts
  one tunnel short: it builds a replacement while the real tunnel keeps
  carrying traffic until it expires. Measured live: `target 10` with **15**
  established inbound tunnels per destination pool. `TunnelManager` gained
  `established_outbound_in_pool`/`established_inbound_in_pool`, and
  `sync_with_manager` pushes any established tunnel of its own pool that it
  does not already track, with the manager's `created_ms` (so the rotation
  window stays honest) and `promoted_ms = now`, logging
  `adopted an established … tunnel the pool had lost`. Tunnels already inside
  their last minute are skipped: the pool never counts them as current, and
  the next prune would remove the entry again. First 40 s after deployment
  already adopted one outbound tunnel (`age_s=9`), which is the gap the
  measurement predicted.

- **A transfer that dies mid-body is now detected instead of hanging**
  (2026-11-30). Measured on `stormycloud.i2p/guides/`: a burst of 80 KB at
  27–40 KB/s followed by **75 s of complete silence** — no FIN, no reset, no
  retransmissions (`num_duplicate_packets` and `num_resent_packets` both 0,
  `num_received_packets` frozen) — while the client socket kept waiting until
  the *browser* timed out. The proxy only had a first-byte budget
  (`FIRST_RESPONSE_TIMEOUT_SECS`, 120 s) and no inactivity limit after the first
  byte, and the streaming layer has no idle timer of its own (the C++ reference does not
  reap idle established streams either). `pump_stream` now takes a second
  budget, `BODY_IDLE_TIMEOUT` (60 s), measured from the **last delivered
  byte**: a transfer that keeps producing bytes is never cut, one that goes
  silent closes its stream and logs `transfer stalled mid-body` with the byte
  count. The request/response budget still covers the phase before the first
  byte, where the caller retries on a fresh stream. SOCKS tunnels pass no stall
  budget (an idle SSH session is not a dead transfer). Test:
  `inactivity_picks_the_right_budget`.

  Checked against the refreshed the managed reference sources: 60 s is the reference's own
  client-side limit (`EepGet.INACTIVITY_TIMEOUT`, applied as an I2P socket read
  timeout via `I2PSocketOptions.PROP_READ_TIMEOUT`), while the browser-facing
  tunnel has *no* mid-body limit at all (streaming inactivity disabled with
  `i2p.streaming.inactivityTimeout = -1`, I2P read timeout `-1`, only a 4 h
  `BROWSER_READ_TIMEOUT` failsafe), so the proxy-level detector is our own
  extension of the reference's fetcher policy. Two details were aligned with
  it: the warning now reports the **measured** silence (`idle_secs`) next to
  the configured `budget_secs`, the way the managed reference's `SocketTimeout` reports "idle
  for Xms", and the request/response budget is fed by activity in **either**
  direction, so a large POST is not cut while it is still uploading (the managed reference keeps
  that read side untimed for exactly this reason). Test:
  `a_silent_body_is_cut_but_a_running_upload_is_not`. The end of every pump is
  now also logged at debug (`pump: finished`, `delivered` + `sent` + `stalled` +
  `client_idle`), the pair the managed reference prints when its two forwarders complete.

- **SSU2 path MTU: interface auto-detection, peer inference and the managed reference ramp**
  (2026-11-30). The MTU was a static configuration value (default 1500), so a
  router on a 1492-byte PPPoE, 1420-byte VPN or 1480-byte IPv6 link emitted
  full 1500-byte datagrams that the path silently dropped. Now:
  1. **Detection** ([mtu.rs](crates/i2p-router/src/mtu/mod.rs)) — an explicit
     `ssu2_mtu4` / `ssu2_mtu6` still wins; otherwise the bind address's
     interface MTU is read the way the managed reference's the reference source and the C++ reference's
     `util::net::GetMTU` do (Windows: `GetAdaptersAddresses`, up adapters only,
     loopback/link-local/unspecified filtered, the managed reference's he.net 1472 / route48
     1420 IPv6 tunnel quirks; Linux: `getifaddrs` + `/sys/class/net/*/mtu`);
     otherwise 1500. A wildcard bind uses the smallest interface of the family
     — the fallback loop the reference source uses when the address is not found — where
     The managed reference instead falls back to the 1280 protocol minimum and the C++ reference keeps 1500.     Per-family refinement uses `GetIpInterfaceEntry` (`NlMtu`) with the
     adapter field as fallback: on the development host this yields IPv4 1500 /
     IPv6 1480, where both references would report 1480 for both (on this
     host's adapter the single `Mtu` field is the IPv6 value).
  2. **Publishing** — the detected value goes into the SSU2 address's `mtu`
     option when it differs from 1500 (the managed reference `mtu != _defaultMTU`), and a
     configured value below the floor is published as the clamped 1280 (the managed reference
     warns and clamps) instead of being hidden. Dual-stack publishing now
     gives each address its own family's MTU (the v4/v6 values were crossed).
  3. **Peer inference** — the responder takes the peer's path MTU from the
     handshake datagram's own size (`len + IP+UDP`, the managed reference
     `InboundEstablishState2`), only counting evidence above the handshake
     floor (1280 classic, 1318/1338 for ML-KEM-768), because our handshake
     padding is reference-style. The advertised RouterInfo `mtu` stays
     authoritative and caps the ceiling as before.
  4. **Adaptive per-peer MTU** (the managed reference `PeerState.adjustMTU`) — every session
     starts its *data* path at 1280 and ramps by 64 bytes per qualifying ack
     (`maxPktSz` near the current MTU, retransmission ratio under 10 %, with
     the `nextInt(_mtuDecreases)` dampening), and backs off by 64 when such a
     datagram has to be resent. The datagram size is measured per session, the
     ceiling is `min(our path MTU, peer evidence)`. The C++ reference path-challenge
     drop to 1280 is now transient — the ramp restores it.
  Tests: `mtu::tests::*` (clamps, quirks, publish rule, detection),
  `session_spec::path_mtu_tests::*` (ramp/back-off, peer cap, probe floor,
  path-challenge recovery); the loopback handshake test now accepts the ramped
  session budget, and a bulk-transfer test proves the ramp lifts the payload
  budget inside a live session. A non-PQ IPv6 handshake now sizes
  SessionConfirmed at the protocol minimum (the managed reference
  `OutboundEstablishState2.getMTU`, "to avoid PMTU problems on brokered IPv6
  tunnels"), with the data path probing upward afterwards.

- **Client-tunnel timeouts now follow the managed reference's numbers** (2026-11-30).
  The i2ptunnel-equivalent layer was re-checked knob by knob against the
  refreshed sources and aligned where the reference's value is transferable:
  the request head gets **15 s** (`I2PTunnelHTTPClientBase.INITIAL_SO_TIMEOUT`,
  was 30 s) and the client-facing side gets the reference's **4 h failsafe**
  (`BROWSER_READ_TIMEOUT`, applied as `pump_stream`'s new `client_idle_timeout`
  on both the absolute-URI and `CONNECT` paths — the managed reference sets it as the browser
  socket's `setSoTimeout` after the head in `I2PTunnelHTTPClient` and
  `I2PTunnelConnectClient`). SOCKS negotiation is **15 s** too, matching
  `I2PSOCKSTunnel`, and its data phase stays untimed exactly like
  `setSoTimeout(0)` there. Deliberately *not* copied, with reasons: the
  mid-body stall budget (the reference reads with `DEFAULT_READ_TIMEOUT = -1`
  and hangs until the browser gives up), the 60 s connect limit (our streaming
  layer retries the SYN for ~90 s and a cold-start lease lookup alone takes
  tens of seconds), the 2 min `BROWSER_KEEPALIVE_TIMEOUT` (we send
  `Connection: close`), and the streaming inactivity keep-alive
  (`INACTIVITY_ACTION_SEND`, 90 s) because the C++ reference — our protocol reference — has
  none. The one structural difference left is the managed reference's **keep-alive** (both
  `DEFAULT_KEEPALIVE_BROWSER` and `DEFAULT_KEEPALIVE_I2P` default to true, so
  the reference reuses one `I2PSocket` for the sequential requests of a page):
  our proxy answers `Connection: close` and opens a fresh stream per request,
  because reuse needs HTTP body framing (`Content-Length`/chunked/204/304) that
  the raw pump does not do yet. Test:
  `a_client_that_goes_quiet_hits_the_browser_failsafe`.

- **Hybrid-marked NTCP2 requests that speak classic are classified by data, not
  by arrival timing** (2026-11-30). Peers on the live network set the hybrid
  marker in the obfuscated `X` and then send a **classic** options block: the
  measured distribution of bytes after `X` over 90 minutes is 32–95 (a 32-byte
  block plus 0–63 bytes of padding, ~880 samples) and **zero** complete ML-KEM
  ciphertexts (816/1200/1584). Both references are strictly marker-driven and
  drop such peers (the C++ reference reads a fixed ML-KEM length, the managed reference
  the reference source switches to `PQ_INT_VERSION`), so this
  is our own deviation — but it only worked when the options block happened to
  be buffered inside the 700 ms probe window. The reader now tests the classic
  hypothesis against the bytes themselves: as soon as 32 bytes are in, they are
  decrypted under `XK` at `n = 0`, and the same buffer keeps growing towards
  816/1200/1584 for the ML-KEM candidates. A wrong hypothesis cannot verify
  (AEAD tag), so the decision no longer depends on *when* the bytes arrive;
  padding that arrived in the same burst is carried to the padding step instead
  of being read twice. Two counters make the class measurable:
  `ntcp2_classic_after_marker` (rescued as classic) and `ntcp2_no_hypothesis`
  (neither hypothesis verified — sweeps/scanners), both in the five-minute
  `router resources` line and `/api/status.resources`. Test:
  `late_classic_options_after_hybrid_marker_are_accepted` (options arrive after
  900 ms and are still accepted).
  The measurement those counters produced decided the follow-up: over
  **473 hybrid stalls and zero classic rescues** (≈96 stalls/min) the live
  class is *not* "marked but classic" — the 32–95 bytes are undecryptable
  (stale peer RouterInfo / wrong IV) and the marker bit is a coin flip, which
  is why `hybrid e1` and `handshake read timeout` run almost 1:1. Both token
  reads are therefore bounded by an **inactivity** window (1 s) inside the
  existing totals (`HANDSHAKE_E1_TIMEOUT` 3 s, `HANDSHAKE_READ_TIMEOUT` 10 s),
  and the same window now also bounds the two inbound reads behind them — the
  padding block and `SessionConfirmed`, which together were the remaining
  ten-second stalls (`SessionConfirmed idle timeout` replaced 29 of them in
  under three minutes). A peer that stops mid-message is dropped after one
  silent second instead of holding the socket for the full budget, while a slow
  peer that keeps sending is unaffected. New messages `hybrid e1 idle timeout`,
  `handshake options idle timeout`, `handshake padding idle timeout` and
  `SessionConfirmed idle timeout` are classified into the same throttling
  classes as the totals, so log volume stays where it was.
- **Outgoing streams authenticate replies that carry no FROM option**
  (2026-11-30). Peers put the FROM option in the **first** packet of a
  connection only: the C++ reference sends it in the SYN/SYN-ACK and then signs data and
  CLOSE packets without it, the managed reference gates `setOptionalFrom()` on
  `ConnectionDataReceiver.isFirst` and never sends one on a RESET. A
  retransmitted SYN-ACK therefore carries a signature but no identity, and our
  stream — which only ever learned the identity by parsing FROM — dropped it as
  "signed packet without a known identity" and reset. One lost SYN-ACK made a
  destination unreachable for as long as the path stayed lossy. Both references
  seed the identity out of band instead: the C++ reference sets
  `m_RemoteIdentity = remote->GetIdentity()` in the stream constructor, the managed reference
  falls back to `altSPK` from the session. Ours now publishes the `IdentityEx`
  of every verified lease set into a shared map
  (`DestinationContext::remote_identity_source`), and the streaming endpoint
  (`StreamingDestination::set_remote_identity_source`) seeds each new outgoing
  stream from it and re-checks it for every packet that arrives from an
  authenticated destination. Measured on the 12-hour soak: **21 of 31**
  "signed packet without a known identity" warnings belonged to
  `i2p-projekt.i2p`, which answered 302/200/200 on every tick from 04:06 to
  07:47 and then **504 in ~6 s** on four of five ticks after 08:07 — 6 s being
  far below the proxy's 120 s / 300 s budgets, so both attempts died instantly.
  The fail-closed branch stays for destinations with no lease set
  (`signed_packet_without_from_is_dropped_without_a_lease_set_identity`), and
  the warning now names the destination hash.
- **Closing a transport session now also drops the peer's route, so the session
  registry can shrink** (2026-11-30). `SSU2Transport::close_peer_sessions`
  terminated the connection but left the peer's `I2npOutbound` sink registered
  in the router context. The pump's ownership check
  (`RouterContext::session_holds`) therefore kept passing, the pump never wound
  down, and the channel never closed — so `prune_closed_sessions` had nothing to
  collect. Measured on the 12-hour soak: the reaper closed **24 sessions every
  30 s** while `session_count` never fell (4 451 → 4 478 → 4 465) and
  `quietest_age_secs` grew by exactly one tick per pass (4 010 → 4 040 →
  4 070), i.e. the same dead peers were re-closed forever, each keeping a
  channel, a profile and a pump alive. The C++ reference's `SSU2Server::RemoveSession` erases
  the peer from `m_Peers` for the same reason; ours now does the equivalent via
  the new `RouterContext::session_sender` + the existing `remove_session_if`,
  which leaves a concurrent replacement untouched.

### Changed

- **Tunnel builds now respect the managed reference's router-wide concurrency budget, and client
  pools are served first** (2026-11-30). Three gaps against
  `BuildExecutor`/`TunnelPoolManager` are closed:
  - `allowed_concurrent_builds()` implements the managed reference's `allowed()` — at most
    `MAX_CONCURRENT_BUILDS = 13` builds in flight, one build per 6 KB/s of
    outbound bandwidth, throttled by the measured build latency
    (`75 * 13 / avg_ms`, an EWMA fed from pool promotions) and never below 2.
    A configured bandwidth of 0 (unlimited) contributes no cap — a deliberate
    deviation from the managed reference's floor-of-two for the unlimited case. Before this,
    every pool independently fired up to 3 builds per direction per 10 s
    cycle, so three pools meant up to 18 builds with nothing bounding them.
  - `ensure_all_pools` sorts pools **client-first** (`dest-*` before
    `exploratory`) instead of iterating a `HashMap` in arbitrary order, so a
    scarce budget always serves the destinations first.
  - the high-capacity tier of hop selection survives shuffling: the shuffle
    used to run over the concatenated (high, rest) vector, which erased
    exactly the preference the C++ reference's `SelectNextHop` →
    `GetHighBandwidthRandomRouter` exists for. The first hop is drawn from
    that list, so destination tunnels could start on a low-capacity peer.
  The limit is published as `build_limit` in the five-minute
  `router resources` line and `/api/status.resources`.

- **A pool now replaces every expiring tunnel in one pass, gives up on a dead
  build in 10 s instead of 30, and staggers its rotation window per pool**
  (2026-11-30). Three reasons why a pool could enter the rotation window with
  all of its tunnels at once and then lose them before the replacements
  arrived:
  - **Rotation counted nothing.** `rotation_build_due()` returned a bare bool
    and refused to rotate while *any* build was in flight, so the maximum was
    one replacement per 10 s cycle; a pool that reached the window as a pack
    (every pool is built in one burst, so this is the normal case, not the
    exception) needed up to five cycles and two of its tunnels expired
    unreplaced — which also shrank the published lease set. It is now
    `rotation_due_count() -> (nearing, pending)` and the caller builds
    `(nearing - pending).min(TUNNEL_POOL_MAX_NUM_BUILD_REQUESTS)`, the same
    shape as the managed reference's `countHowManyToBuild`, which weights `rv` by urgency and
    then subtracts `inProgress`. A successor coexists with the tunnel it
    replaces, so the burst is bounded by `rotation_build_slots()`: the pool
    never grows past `target + 3` (measured with the unbounded version:
    target 10, **17** established inbound tunnels, all of them spending the
    router-wide build budget on successors the expiry path would have built
    anyway).
  - **The build window was 30 s** (the C++ reference `TUNNEL_CREATION_TIMEOUT`; the managed reference's
    `BuildRequestor.REQUEST_TIMEOUT` is 5 s with an immediate retry). Now that
    every build shares one router-wide budget, a dead hop held a slot for 30 s:
    `DEFAULT_PENDING_TUNNEL_MAX_AGE_MS` is **10 s**, so the effective lifetime
    of a build is 10–20 s (timeout + the 10 s sweep) instead of 30–40.
  - **All pools rotated at the same moment.** the managed reference gives each pool
    `_expireSkew = random(0..90 s)` and subtracts it from the time left
    (`expireAfter = now + _expireSkew`). `TunnelPool::rotation_threshold` does
    the same: the percentage threshold is pulled `rotation_skew_ms` earlier,
    with a floor at half the lifetime so an unusual percentage cannot make a
    pool rotate for its entire life. The skew only ever moves the window
    earlier, so it can never let a tunnel expire before its successor is
    promoted. Tests: `test_rotation_due_count`, `test_rotation_threshold_skew`.


- **A UPnP `718 ConflictInMappingEntry` is no longer reported as a failure**
  (2026-11-30). On a gateway with a static port-forwarding rule (the rule is
  bound to a LAN address on purpose), every `AddPortMapping` for 2048/TCP and
  2082/UDP is refused with `718` even though the forwarding works — measured on
  this network: the healthy run of 00:32 logged `upnp_error=718` **106 times**
  while tunnel tests were 924/1 036 and inbound tunnels established normally.
  Treating it as an error also invited the wrong remedy: deleting the entry,
  which is the operator's own rule. The SOAP fault is now a typed
  `UpnpFault`/`MappingOutcome::AlreadyMapped`, so the condition is logged once at
  INFO as "port already forwarded by a static rule", the mapping state counts as
  forwarded, and nothing is ever deleted. The C++ reference reaches the same place
  structurally by checking for an existing mapping before adding
  (`UPnP::CheckMapping`); it likewise never takes a port over.

- **Outbound tunnel selection now follows the managed reference: per-destination affinity,
  round-robin over the whole pool, and a backlogged-first-hop skip**
  (2026-11-30). Measured before: our picker re-chose a tunnel for *every*
  garlic batch, and the choice was a random start inside the **lower half of
  the numerically sorted build ids** — and since build ids come from
  `next_message_id` (random), that confined every pick to an arbitrary but
  *fixed* half of the pool, so half the tunnels carried nothing for their whole
  ten-minute life.
  - **Affinity** (`RemoteDestination::out_tunnel`, the managed reference
    `OutboundClientMessageOneShotJob._cache.tunnelCache` keyed by the (from,to)
    hash pair): a destination keeps the outbound tunnel it used, and the next
    send reuses it. The point is a stable path — the streaming RTO and
    congestion window are per stream, and a stream whose packets hop between
    tunnels measured 0.2–3.3 s apart retransmits on the wrong timer and
    abandons handshakes it did not have to abandon; every abandoned handshake
    costs another connection, which is what a remote site's throttle counts.
    The pin survives lease-set refreshes (it is about *our* side of the path)
    and is dropped on send failure, so a dead tunnel cannot pin a destination.
  - **Validity** is one check, `TunnelManager::outbound_ready`: established,
    not in its last 60 s, not suspect — the same filters a fresh pick applies.
  - **Backlog** (`RouterContext::is_backlogged`, the managed reference
    `CommSystemFacade.isBacklogged` used by `TunnelPool.selectTunnel()`): a
    pinned tunnel whose **first hop** has a half-full transport queue is
    skipped and the destination re-selects. A tunnel test cannot see this — it
    measures a path that was fine when probed.
  - **Round-robin** (`TunnelManagerInner::out_rr`, the managed reference
    `TunnelPool._lastSelectedIdx`): a per-pool cursor walks every established
    tunnel in turn, so no tunnel is idle by construction. Callers without a
    cursor (build-reply hop, tunnel tests) use the uniform-random
    `pick_established_any`, which is also whole-pool now.
  - Live on 2026-11-30, six proxied requests to two destinations:
    **33 sends reused the pinned tunnel, 6 re-selected** (85 % reuse; the
    re-selections are the first send per destination, the retry after a `504`
    and one excluded tunnel), with the sites answering `200`/`302`.
  - Observed through `/api/status.resources` as `pin_reuse` / `pin_reselect`
    and the five-minute `router resources` line.

- **NetDB expiry now matches the references: the working threshold is
  adaptive, and an entry is only dropped after a refresh went unanswered**
  (2026-11-29). The 27 h figure in the reference source and the managed reference's
  `ROUTER_INFO_EXPIRATION = 27*60*60*1000` are both only the **ceiling** of a
  formula; the value both actually work with is `1 h` on a floodfill
  (the C++ reference, the managed reference `KademliaNetworkDatabaseFacade.validate()`).
  We used 27 h directly as the delete gate **and had no refresh**, which is why
  a cohort that crossed it was removed in one sweep (37 500 → 5 718 on
  2026-11-29) while 7 137 entries (25 % of the table) sat past the one-hour
  threshold. Neither reference has that failure mode because their copies keep
  being replaced: every router republishes its RouterInfo about every 39 min,
  and the managed reference adds `RefreshRoutersJob`, which re-fetches anything older than
  `EXPIRE = 2 h`.
  - New `spawn_netdb_refresh` is our `RefreshRoutersJob`: every 5 s it takes
    the 8 **oldest** entries at the same threshold the sweep uses and asks a
    connected floodfill for a fresh copy (rotating the target, falling back to
    any live peer when no floodfill has a session). ~96 lookups/min, which is
    deliberately more than the managed reference's ~24/min because our table is far bigger;
    exploratory lookups cannot cover this (`800 / routers` clamps to one lookup
    every two minutes at 30 000 routers).
  - `gc_unreachable_routers` keeps the adaptive threshold but deletes an entry
    there **only after** re-fetching that exact RouterInfo timestamp failed
    twice (two lookups that really reached the transport) and
    `NETDB_REFRESH_GRACE_MS` (10 min, measured from the **first** attempt)
    passed with no newer copy — i.e. only where the owner really stopped
    publishing. Entries not yet asked for are kept and counted (`stale`), so
    the table can never be swept again. The give-up clock has to start at the
    first attempt rather than the last: the retry clock re-arms on every
    attempt, so a window measured from the last one would never open while the
    entry stays at the front of the candidate window, and the working threshold
    would quietly become inert again.
  - The 27 h maximum stays as the unconditional memory bound.
  - New `NetDb::stale_router_keys()` (oldest-first, bounded, returns the
    timestamp so a successful refresh can be told from a repeat request) and
    `NetDb::age_histogram()` (younger than 1 h / 1–2 h / 2–6 h / older), which
    is the honest proof that re-fetching works — a request counter cannot tell
    a successful refresh from a no-op.
  - The refresh has no cursor (it always reads the oldest entries), so a
    per-copy retry clock (`NETDB_REFRESH_RETRY_MS`, equal to the grace) makes
    each pass skip what it already asked for and move on; without it the task
    would re-ask for the same eight entries forever. A request the transport
    refused does not count as an attempt.
  - Live on 2026-11-29 the table went from **9 682 of 30 123 entries younger
    than an hour (32 %)** to **23 128 of 34 744 (67 %)** across two runs, and
    the age buckets moved ~290 entries per minute against 96 requests — each
    lookup also pulls the RouterInfos named in the search reply. When the
    one-hour gate opened mid-run the sweep logged `timeout_secs=3600`,
    `stale=11 195` kept, `removed=0`: the threshold had teeth and no cohort was
    swept.
  - The final run shows what happens once deletions are earned: at the first
    pass after the one-hour gate opened (`timeout_secs=3600`) the sweep removed
    **849** RouterInfos — the backlog whose refresh had already failed twice
    during the closed hour, i.e. 5.9 % of the 14 320 stale entries and 2.4 % of
    the table — then dropped to a trickle for a few minutes and settled at
    **~60–70 per minute** (measured 70 and 60 at 1 h 16 m of uptime) with
    ~14 000 stale entries kept. That is 0.5 % of the stale set per minute —
    a continuous drain of RouterInfos whose owner really stopped publishing,
    versus the 27 h gate it replaces: one pass, 37 500 → 5 718, 25 % of the
    table at once.
  - Refreshing starts at startup rather than after the one-hour gate, capped
    at the managed reference's `EXPIRE = 2 h`, so a restart repairs whatever the previous run
    left behind.
  - Observed through `/api/status.resources` as `netdb_refresh_req`,
    `netdb_refresh_stale` and `netdb_age_lt1h` / `_1_2h` / `_2_6h` / `_gt6h`,
    plus the five-minute `router resources` line.

- **`stats.i2p` does not answer even after an idle hour — the remaining cause
  is site-side** (2026-11-27). With the permanent-mark bug fixed (A1.18) and
  the router left **completely idle for over an hour** so that no `Retry-After`
  could still apply, one request to `stats.i2p` still returned nothing in
  150 s, while the canary fetched `i2p-projekt.i2p` **302 in 3.9 s in the same
  run** over the same tunnels. Resolution, throttling and pool size are
  therefore ruled out for this destination; what remains is its own inbound
  tunnels not answering our SYN. A reference implementation's view of the same
  destination would settle it — see the note in `docs/ROADMAP.md` on why the C++ reference
  (Defender PUA flag) and the managed reference (no usable unattended installer in this
  environment) could not be run here.

- **Verified end to end after the lease-set and throttle fixes** (2026-11-27).
  One run, one live name, both code paths: the **HTTP proxy** fetched
  `http://i2p-projekt.i2p/` in **9.99 s** (302) while the router's own
  **canary** got 302 from the same site in 7.96 s in the same minutes, and
  **52** lease sets were stored from `DatabaseStore` in ~2.5 min — the direct
  lookup leg (A1.14) is doing its job. `stormycloud.i2p` answers in 1.4–2.8 s
  with a warm set; `stats.i2p` remains the outlier (the site throttles us with
  `429`, which the proxy now honours, and its ELS2 never arrives from the
  floodfills). Triage note: five names taken from the local address book
  (`identiguy.i2p`, `eepsites.i2p`, `redzara.i2p`, `i2pwiki.i2p`, `no.i2p`)
  failed 5/5 in one run — stale subscription entries, not a router regression —
  so a "nothing opens" claim must be re-checked against a canary name.

### Added

- **Lease-set answer accounting in the floodfill stats (A1.12)** (2026-11-26).
  The only lease-set counter sat *after* every gate, so a zero could not be
  told apart from "the floodfills never answered" — and the earlier conclusion
  for `stormycloud.i2p` ("93 lookups, 0 lease sets") was drawn from that blind
  spot. `FloodfillStats` now counts the stores that **reach the handler** plus
  the gate that dropped each one (`ls_store_arrived` / `ls_store_stored` /
  `drop_garlic` / `drop_unrequested` / `drop_bad_type` / `drop_rejected`),
  logged every five minutes as `lease-set store stats`. First measurement
  (5 min, default direct-reply mode, three canary destinations): **arrived 54,
  stored 17, drop_garlic 37** — answers do arrive and are stored. The garlic
  drops are reference parity (the C++ reference `NetDb::HandleDatabaseStoreMsg` ignores a
  lease-set store with `m->from` set) and a later run showed they are **not**
  recovered elsewhere: `drop_garlic=45` against `stored from garlic clove=1`,
  i.e. those stores are lease sets attached to garlic sessions for
  destinations we do not host, not the answers to our lookups (which arrive
  directly and are the 17/26/42 stored ones).

- **Recently used lease sets are refreshed before they go stale** (2026-11-26).
  The only refresh trigger was the send path inside a 90 s expiry margin, so a
  destination visited, left alone for a few minutes and visited again was cold
  on the second visit: the first HTTP request paid for a full lookup and the
  refresh was instant (measured 1.6–21 s warm vs 110–150 s cold, see
  `docs/ROADMAP.md`). `DestinationContext` now records `last_used_secs` on
  every send (`touch_remote`) and `hot_refresh_due` returns the destinations
  used within `LEASESET_HOT_WINDOW_SECS` (30 min) whose set is older than
  `LEASESET_HOT_REFRESH_SECS` (240 s); a 60 s maintenance pass
  (`spawn_hot_leaseset_refresh` → `dest::refresh_hot_remotes`) asks for a newer
  copy while the current one still has minutes of life. Bounded: at most 8 per
  destination per pass, the existing one-per-minute throttle, and sets inside
  the expiry margin are skipped (the send path owns those). The pass must
  **open** a cycle: the passive `request_lease_set` only advances one that is
  already open and answered `sent=0` when measured 258 s after the last visit,
  so `refresh_hot_remotes` calls `request_lease_set_now` — three closest
  floodfills per hot destination every four minutes. Test
  `hot_destinations_are_refreshed_before_they_go_stale`.

- **An arrival marker for the reply-tunnel receive path** (2026-11-26, A1.8).
  The top open item is that our own lookups ask for the answer in an inbound
  tunnel and get it 11 times per 233 252 lookups (0.017 % over three runs,
  522 374 lookups). The only marker that existed fired *after* the
  pending-request gate, so a live log could not separate "the answer never
  reached us" from "it arrived and was dropped". `dispatch_local_i2np` now logs
  `tunnel endpoint: DatabaseSearchReply delivered locally` **on arrival**, for
  that message type only (locally delivered messages are ~7/min on a 48 k-NetDB
  floodfill, so the volume is negligible). One grep on the next run decides
  where the loss is: present ⇒ the gateway forwards and the loss is ours
  (gate/parse); absent while `lookup: sent via outbound tunnel` is climbing ⇒
  the floodfill's answer never enters our tunnel.

- **Runtime log level control: `log_filter` config field + a dropdown in the web
  console** (2026-11-26). The router's own log volume was its dominant I/O cost
  and the only way to change it was `RUST_LOG` at startup — i.e. a restart that
  drops every session. `router_tracing::init_tracing` now installs the filter
  inside a `reload::Layer`, so `log_filter` applies **live** from the first
  settings group: `off` (nothing), `error`/`warn`/`info`/`debug`/`trace`, or a
  full `tracing` directive list such as `info,i2p_router::hooks=off` — the
  module that produced 8.46 M of the 10.8 M lines in a 15 h run. `None` (the
  default) keeps tracking `RUST_LOG`; a saved value overrides it on the next
  start. A malformed directive list is rejected *before* `config.json` is
  written, and an unparsable `RUST_LOG` now falls back to `info` with a note on
  stderr instead of taking the router's logs away. The value is persisted, so a
  router restarted during an incident comes back quiet.
  Tests: `router_tracing::tests` (presets, `off` ⇒ `max_level_hint() == OFF`,
  directive-list validation, and a scoped-subscriber test that reloads
  `off → info → off` and asserts the events really appear and disappear),
  `web_console::tests::every_config_field_appears_in_the_settings_schema` and
  `log_filter_is_a_log_level_control_and_round_trips`.

### Changed

- **The Windows build instructions now say how to get a linker** (2026-11-26).
  `README.md` told you to run `cargo build` / `cargo run`, which on a bare
  PowerShell fails with ``error: linker `link.exe` not found`` — the MSVC
  target needs `link.exe`, `LIB` and the Windows SDK, and the environment is
  per-process, so every new terminal loses it. The quick start now carries the
  `vcvars64.bat` line, the `vswhere` fallback, and the wrapper
  `tools/cargo-vs.ps1` (`-Task build|test|check|clippy|run`, `-Package`,
  `-Extra "--release"`, `-AllTargets`) — the wrapper gained `-Extra` and now
  prints which `vcvars64.bat` it loaded. `CONTRIBUTING.md` says the same at the
  top of its build section and its stale timing note (~6–8 min / 39 suites /
  848 tests) is corrected to ~40 s / 871 tests.

- **Dead-code analysis is switched back on for the whole workspace**
  (2026-11-26). 13 of the 26 `i2p-router` modules began with a blanket
  `#![allow(dead_code)]` whose comment pointed at `AUDIT_FULL_2026-10-03.md`
  §14 — an audit archived as closed — so the check was effectively off for half
  of the core crate and the exemption had no owner. All 13 are gone; the
  workspace now reports **0 warnings** under `cargo check --all-targets` and
  `clippy --all-targets -- -D warnings`, which means no new unreachable item
  can land. What the check then found — 103 items in 14 files — is enumerated
  with a verdict each in [`docs/DEAD_CODE.md`](docs/DEAD_CODE.md), split into
  `WIRE` (parsed config or protocol state nothing reads), `DIAG` (counters that
  should feed `/api/status`), `TEST-ONLY`, and `DELETE-ON-NEXT-TOUCH`.
  **22 of them were then deleted**: `DaemonConfig::{daemonize, redirect_logs,
  log_dir}` (write-only; the real log redirection lives in
  `daemonize_process`), five parsed-but-unconsulted `TunnelPoolConfig` knobs,
  `ReseedServer::cert_hash` + `with_cert_hash` + `ReseedConfig::cache_path`,
  `TransitTunnel::{layer_key, layer_iv_key}` (two unused copies of secret
  material next to the `LayerCipher` that replaced them),
  `SSU2 PtState::{nonce, peer_conn}` + `IntroPending::bob_conn`,
  `Igd::location`, `JsonRpcRequest::jsonrpc`, `DaemonStatus::Failed`,
  `RouterInfo::first_ip`, `Ssu2Handle::local_addr`. The remaining 81 are
  `TEST-ONLY` or `DIAG`, each with a reason and a verdict; the policy (no
  module-level allow, delete first, one reasoned attribute per struct/impl) is
  in `CONTRIBUTING.md`.

- **`config loaded` no longer writes the console password and the ELS2 PSK to
  the log** (2026-11-26). The startup line dumped the whole `Config` via
  `Debug`, so `web_console_password` and `els2_psk` landed in clear text in a
  file that a live run keeps for hours (and that `tools/` copies around). Both
  are now masked as `<redacted>` when set; empty values stay empty so the dump
  is still obvious about what is unset.

- **`tools/profile-log.ps1` and `tools/README.md`** (2026-11-26). The two
  existing scanners (`analyze-log.ps1`, `scan-log.ps1`) both count a
  hand-written pattern list, so neither could answer "what are these 57 843
  WARN lines saying" — the answer is not in any list yet. `profile-log.ps1`
  is the open-ended counterpart: one buffered pass, a histogram of every
  `(level, module)` pair and every *normalised* message, plus extraction of an
  arbitrary marker series for `res-buckets.ps1`. Normalisation collapses
  `peer=[246, 9, 203, …]` byte arrays to `<bytes>` (per-number normalisation
  leaves single digits alone and split one hash into thousands of buckets) and
  digit runs ≥ 2 to `<n>`. `tools/README.md` indexes all 125 scripts by
  purpose and marks which are one-off remnants and which are unrelated to the
  router. First use: `docs/AUDIT_FULL_2026-11-26.md` §3–8 over 13.6 GB of live
  logs.

### Changed

- **Documentation brought back in line with the code** (2026-11-26). Three
  documents disagreed about the project's top open defect: `README.md` said the
  lease-set reply path "still gets no answer" with a **20 s** grace (it is 6 s,
  `REPLY_TUNNEL_GRACE_MS`), `docs/ROADMAP.md` was last reviewed 2026-11-16 while
  the tree carried work through 11-26, and `docs/PLAN_W1_W9.md` had already
  closed A1.4 on 11-25. README now also states two things it claimed
  otherwise: **I2PControl (7651) can never start** (no config field for the auth
  token it requires) and the SAM/I2CP/BOB/health ports are literals in
  `main.rs`, not configuration. `docs/SPECS.md` no longer re-lists the whole
  audit corpus (it duplicated `docs/README.md` and had begun to drift);
  `docs/README.md` indexes the new report. Test counts corrected to the current
  **863 tests, 30 binaries** at the time (the gate note still said "39 suites /
  848 tests" and claimed a ~10 min run, which the 1 s `test_shutdown_request`
  fixed).

### Fixed

- **A dead lease no longer costs a whole connect attempt** (2026-11-29,
  A1.5 closure). The stream resent the SYN up to the session budget
  (`MAX_NUM_RESEND_ATTEMPTS = 10`) at the 9 s SYN timer, so one dead tunnel
  burned **99 s** before the caller learned anything: measured failures showed
  `sent_all=1 resent_all=10` with `send_stream_id=0` — eleven SYNs to one
  gateway, `lease_left_secs` 34–301 (the lease was valid when picked), nothing
  in return. A SYN is now retransmitted `MAX_SYN_RESENDS = 3` times while
  `send_stream_id == 0`, after which the attempt is abandoned (~27 s) and the
  existing path takes over: `take_connect_failures` →
  `note_connect_failure` marks that lease suspect, so the next attempt rotates
  onto a different one. An **established** stream keeps the full 10-resend
  budget — the cap is a handshake policy, not a session one. Tests
  `stream::tests::test_unacknowledged_syn_gives_up_after_three_transmissions`
  and `test_established_stream_keeps_the_full_resend_budget`.

- **A lease-set answer that arrived through a garlic session was discarded**
  (2026-11-29, A1.24 — A1.13 remainder). The `DatabaseStore` handler dropped
  every LeaseSet store with `from_garlic` set, on the reading that the C++ reference
  ignores garlic-arrived stores. The C++ reference's rule is
  `!m->from` — *unsolicited* stores must arrive directly — and the C++ reference itself
  answers a lookup that carries a reply tunnel by wrapping the reply in ECIES
  garlic (`WrapECIESX25519Message`, the reference source), storing it in
  `LeaseSetDestination::HandleDatabaseStoreMessage`. So the gate threw away
  exactly the answers to **our own** lookups on the encrypted-reply path; it
  showed up as `drop_garlic` ≈ 48 % of `ls_arrived`, and it made the earlier
  private-reply arm of the A1.13 comparison store fewer sets (29 vs 42) for a
  reason that had nothing to do with the transport. The gate now applies to
  unsolicited stores only. Test
  `hooks::tests::garlic_lease_set_store_is_accepted_only_when_requested`.

- **A client tunnel pool could not build outbound tunnels while its own
  inbound tunnels were unusable** (2026-11-29, M2). `reply_hop` refused the
  build when the pool had no live inbound tunnel, so the pool stopped growing
  in the outbound direction until an inbound build succeeded — the coupling
  that makes `tunnels_out` decay while `tunnels_in` (dominated by the router
  pool) still looks healthy. The C++ reference falls back to
  `tunnels.GetNextInboundTunnel()` and the managed reference's `BuildRequestor` does the same
  after its paired-tunnel lookup, with an explicit comment about not getting
  stuck. `reply_hop` now has the same ladder: same-pool inbound, then the
  **exploratory** pool's inbound (never another client destination's, which
  would re-open audit C-02), then the zero-hop path for exploratory builds
  only. New counter `reply_borrowed`; test
  `tunnel::tests::outbound_build_borrows_an_exploratory_inbound_when_its_pool_has_none`.
  Measured live: the fallback was never needed on a warm run
  (`reply_borrowed=0`, `skip_no_reply` 36 → 12, startup only), so it is
  insurance — not the explanation for the depth decline, which the new
  counters do explain (see below).
- **`session_max` was not enforced** (2026-11-29, M1). The idle reaper picked
  the 24 quietest peers and then stopped at the first one with traffic in the
  last 10 minutes; on a busy floodfill *every* peer has recent traffic, so it
  reaped nothing — a 45-minute run reached **2 565 sessions against a
  `session_max` of 900** and logged no close at all, and the next run passed
  3 100 with `closed=1` per 30 s tick. Even a matching candidate barely helped:
  the loop tried to close peers whose session is NTCP2, for which
  `close_peer_sessions` returns false. Now the quietest
  `SESSION_REAP_SCAN` (200) peers are walked and up to `SESSION_REAP_BATCH`
  (24) **actual** closes are made per tick, with a 15 s freshness guard so a
  session in use is never churned. Verified live: `closed=24 / 15 / 17` per
  pass, `quietest_age_secs` 2 125–3 118 s.
  Note on the size itself: the managed reference's per-transport limit for an unlimited
  bandwidth floodfill works out to ≈1 785 NTCP + ≈2 975 SSU connections, so
  the *population* is in reference range — the defect was that our own cap did
  nothing.

### Changed

- **Where the 27-hour RouterInfo expiry comes from, and why it is only a
  ceiling in both references** (2026-11-29). Our `MAX_EXPIRATION_TIMEOUT_SECS`
  is 27 h because the reference source says `NETDB_MAX_EXPIRATION_TIMEOUT =
  27*60*60`, and the managed reference has the identical constant
  (`KademliaNetworkDatabaseFacade.ROUTER_INFO_EXPIRATION = 27*60*60*1000`).
  But neither uses it as the working threshold:

  | | the C++ reference | the managed reference |
  |---|---|---|
  | floodfill | **1 h** (`NETDB_FLOODFILL_EXPIRATION_TIMEOUT`) | **1 h** (`ROUTER_INFO_EXPIRATION_FLOODFILL`) |
  | otherwise | 1.5 h + (27 h − 1.5 h)·90/total | min(27 h, 1 h + 26 h·90/(kb+1)) |

  Both only shorten once the table holds more than ~90 routers and the process
  has been up an hour; both reach ≈1 h at our table size. We compute the same
  adaptive value but deliberately do **not** delete on it: an earlier
  measurement showed deleting at the short threshold produced a
  `next hop unknown` storm (2 250/h in live94, 40 298 over 65 h in live65),
  and the C++ reference only marks such entries unreachable while keeping them resolvable.

  The cost of that choice is visible: on 2026-11-29 a whole cohort crossed
  27 h at once and was deleted in a single sweep (37 500 → 5 718), reproducing
  the same storm in one lump (2 353 rejections over 105 minutes), and the
  table carried **7 137 entries older than the 1-hour floodfill threshold**
  (25 % of it) until then. The references avoid both because their entries are
  *refreshed* — the C++ reference and the managed reference re-publish and re-fetch RouterInfos continuously.
  Converging on that rather than on a shorter delete threshold is the open
  item.

- **A "LeaseSet offered under a foreign key" rejection is reported once per
  key** (2026-11-29). One broken publisher repeated the same mismatched pair
  twelve times in 30 minutes; an unthrottled warning in that path is a
  log-flood vector for a hostile peer. The rejection itself is unchanged
  (matching the managed reference, which refuses the store at the door) — only the repeat
  logging is bounded (256 keys, then the set is reset).

- **`NetDb::save_binary` streams instead of building one file-sized `Vec`**
  (2026-11-29, M1). The save built the whole database in memory (49 MB on the
  live table) every five minutes; it now writes through a `BufWriter` in
  512-entry batches under short-lived read locks, still via a sibling temp file
  and an atomic rename, so audit A9 (a crash mid-write left a truncated
  database) is unaffected. A burst that large is exactly what a Windows heap
  cannot hand back, and the M1 series shows RSS sawtoothing 330–410 MB while
  the live heap stayed flat.

### Added

- **Transit build outcome counters, and the measured refusal rate is 4.6 %**
  (2026-11-29). Transit builds we *accept* are silent in the log, so a
  log-only reading of `ShortTunnelBuild: next hop unknown` looks like "almost
  everything is refused" — I read it as 80 % at first, then estimated ~10 %.
  Both were wrong. `transit_builds_accepted` / `transit_builds_no_hop` /
  `transit_builds_reply_unknown` are now counted in `TunnelManager`,
  reported in the five-minute `router resources` line, in
  `/api/status.resources` and on the console status tab. Live measurement on
  a fresh process: **332 accepted, 14 no-hop, 2 no-reply out of 348 requests
  = 4.6 % refused**. So the transit ceiling is not our admission policy;
  `transit_tunnels` grew 13 → 997 over a 105-minute run, tracking NetDB
  recovery (6 017 → 29 682) rather than any cap (`max_transit_tunnels`
  5 000, congestion 19 %, zero congestion rejects).

- **`request_router_info_from` on the long-build next-hop path** (2026-11-29).
  The short (`ShortTunnelBuild`) handler already asked the sender for a
  missing next-hop RouterInfo; the long (`VariableTunnelBuild`) handler
  refused the record and asked for nothing. Both now recover the entry, so a
  refused transit position costs one `DatabaseLookup` instead of staying lost
  until the next build.

- **The web console shows the resource block** (2026-11-29, M1/M2
  instrumentation). `/api/status.resources` was JSON-only; the status tab now
  renders RSS and commit against live heap and its peak, large allocations,
  per-direction build results, per-reason tunnel losses and builds without a
  reply hop — the same numbers as the `router resources` line.

- **`/api/status.resources` and a wider `router resources` line** (2026-11-29,
  M1/M2 instrumentation). A tracked global allocator (`crate::heap`) reports
  live heap and its high-water mark, plus the bytes held by allocations of
  4 MB or more; the process reports RSS **and** commit. Together with the
  per-direction build and per-reason tunnel-loss counters (`out_expired`,
  `out_test_failed`, `out_suspect`, `in_expired`, `in_dead`,
  `in_test_failed`, `skip_no_reply`, `reply_borrowed`, `builds_ok_out`,
  `builds_ok_in`) one line now separates "unaccounted collection" from
  "allocator retention" and names which side of the tunnel pool is losing
  tunnels. Exposed on `/api/status` because a redirected trace is not a
  reliable sampler.

- **The canary failure line carries the lease that swallowed the SYN**
  (2026-11-29, A1.5 instrumentation). `lease_tunnel`, `lease_gateway`,
  `lease_left_secs`, `sent_all` and `resent_all` join the existing stream
  state. First reading, which settles the open question: on a failure the four
  fields are `send_stream_id=0`, `sent_all=1`, `resent_all=10`,
  `lease_left_secs=34..301` — the SYN was retransmitted **eleven times to one
  gateway**, the lease was valid when picked, and nothing came back. So the
  loss is per-lease (one dead tunnel burns a whole 90–100 s attempt), not
  per-destination and not an expiry race.


  broke its signature** (2026-11-28, A1.23). `NetDb::save_binary`, the
  `DatabaseStore` RouterInfo answer and both SSU2 peer-test RI blocks called
  `RouterInfo::serialize()`, while verification uses the *received* bytes.
  `serialize()` re-encodes the address options and properties in **sorted key
  order** (`iexp10` before `iexp2`) and drops addresses whose transport style
  we do not implement (classic `SSU`), so for publishers that emit them
  differently — the C++ reference 0.9.51/0.9.54/0.9.57, the managed reference 0.9.61/0.9.62 — the stored
  bytes stopped matching the signature: the entry verified in memory and
  failed after the next `netdb.dat` reload, and a lookup answer carrying it
  was rejected by the asker (which verifies, like the C++ reference).
  Measured on the live 46 652-entry database: **591 entries (1.27 %) fail
  verification**, all Ed25519, all with `sig_len=64`, `canon+64 == data_len`,
  matching slot keys and valid addresses, and `serialize()` reproduces the
  file byte-for-byte — so nothing is lost in parsing, the bytes themselves are
  wrong. A 4-minute instrumented run logged 21 re-serializations that differed
  from the received bytes; dumping those RouterInfos showed exactly the two
  causes (property order, two dropped `SSU` addresses). Reseed bundles were
  cleared as a source: a live bundle yielded 100 RouterInfos, **0** signature
  failures.
  New `RouterInfo::wire_bytes()` returns the received canonical bytes plus the
  signature, and falls back to `serialize()` for RouterInfos we build
  ourselves; the save path, the lookup answer and the peer-test blocks use it.
  This mirrors the reference: the C++ reference's `RouterInfo` keeps its received buffer
  and never re-serializes a foreign RI, and `ReadFromFile(false)` trusts only
  its own file. Test `binary_roundtrip_keeps_the_received_bytes` (verified to
  fail when the save path re-serializes).

- **The status API reported `reseed_needed: true` on a healthy router**
  (2026-11-28, A1.22). Both `/api/status` and I2PControl answered the raw
  time-based trigger (`ReseedManager::needs_reseed`), which is "true" for any
  process that has not reseeded yet — so the console showed
  **Reseed needed: Yes** on a router holding 46 652 routers and 2 400
  floodfills, while the reseed task correctly skipped the bootstrap. A new
  `ReseedManager::reseed_due(known_routers, floodfills)` reports the decision
  the task actually takes (count trigger, floodfill shortage, or the time
  trigger once the process has reseeded). The task's own logic is untouched —
  its inline copy now carries a note pointing at the helper. Verified live:
  `reseed_needed=False` on a healthy table; test
  `reseed::tests::a_healthy_table_is_not_reported_as_needing_a_reseed` (and the
  existing `a_healthy_table_skips_the_start_up_reseed` still passes).

- **A destination marked as "ELS2" could never fall back to its plain lease
  set** (2026-11-28, A1.21 — corrects the A1.17 approach). Withholding the
  identity and reporting `ResolvedDest::Pending` while a b33 lookup ran was
  right only for destinations that *do* publish an encrypted set. For one that
  publishes a plain set — `stats.i2p` does — the mark is a stale guess, no
  plain lookup was ever attempted, and the name became unresolvable forever:
  `subscription host stats.i2p still resolving (encrypted lease set lookup in
  flight)` every round. The callback now **starts** the b33 lookup and hands
  back the direct identity at the same time, so the working path is never
  blocked; a resolved inner set still wins. `Pending` is now reported where it
  is literally true — a `.b32.i2p` (b33) name whose blinded lookup is running —
  so the bridges say "still resolving" instead of "not found".
  Verified live on a manual refresh: `stats.i2p` answered `not modified` in
  2.6 s (no "still resolving"), `i2p-projekt.i2p` hit
  `truncated HTTP response` after ~65 s and **succeeded on the retry**
  (56 862 bytes in 3 s), round summary `names=70 subs=2 attempted=2 failed=0`.

- **A manual subscription refresh no longer fails on a name that is still
  resolving, and survives a stream that dies mid-body** (2026-11-28, A1.20).
  Two independent defects in the address-book fetch path:
  1. `eepget` resolved the subscription host with
     `lookup(&host).and_then(|r| r.hash())` and failed on the spot when that
     returned nothing. After `ResolvedDest::Pending` existed, a destination
     whose **encrypted** lease set was still being fetched produced
     `cannot resolve subscription host stats.i2p` — while the same name
     resolved for the proxy seconds later. It now polls for up to 60 s
     (`resolve_subscription_host`) and only reports "cannot resolve" for a name
     the book genuinely does not know; a still-pending name gets its own
     message.
  2. A stream that ended before the body was complete (`truncated HTTP
     response`, measured after 63 s against `stats.i2p`) aborted the source for
     the whole round. A subscription download is idempotent, so the fetch is
     retried once on a fresh stream (`FETCH_ATTEMPTS = 2`, 3 s pacing);
     throttles and HTTP errors keep their existing cooldown path instead.
  The round summary now states `attempted` and `failed` alongside
  `names`/`subs`, and a round that produced nothing says so explicitly — the
  old line `subscriptions merged names=69 subs=1` made it look as if the router
  knew only one subscription, when in fact both were attempted and one failed.
  Verified live: manual refresh →
  `downloaded stats.i2p bytes=634` (3.3 s), `not modified i2p-projekt`,
  `merged names=70 subs=2 attempted=2 failed=0`. Tests
  `a_pending_subscription_host_is_waited_for`,
  `an_unknown_subscription_host_fails_fast`,
  `only_interrupted_transfers_are_retried`.

- **`stats.i2p` was blocking our client destination, not failing to resolve it**
  (2026-11-27, A1.19 — closes the ELS2/`stats.i2p` investigation). The managed reference's
  streaming `ConnectionManager` keeps **three** per-peer throttles —
  `ConnThrottler` with **60 s**, **1 h** and **24 h** windows, keyed by the
  source **destination hash** (`Map<Hash, Record> _peers`) — and answers an
  over-limit source with `HTTP/1.1 429 Denied` + `Retry-After: 900`. A day
  bucket therefore outlives the 15-minute hint by hours, which is exactly what
  the measurements showed: nothing after an hour of complete silence, while
  `i2p-projekt.i2p` opened in 3.9 s on the same tunnels. **Rotating the client
  destination fixed it instantly**: `stats.i2p` answered **200 in 2.05 s** and
  `i2p-projekt.i2p` **302 in 0.71 s** on the first try with a fresh identity.
  The new destination is active and the previous keys are kept as
  `destination.keys.json.old-20261127-1540` (an earlier
  `destination.keys.json.bak-throttle-20261025` shows this had happened
  before), so the rotation is reversible. Practical rule: a site that answers
  `429` and then stays silent for hours is throttling *that destination* —
  wait for the day bucket or rotate, and do not keep probing it.

- **A destination was marked "publishes an encrypted lease set" forever after
  one failed lookup** (2026-11-27, A1.18). `note_blinded_candidate` is set by
  the send path on any lease-set miss, and `clear_blinded_candidate` had no
  production caller — so a single transient miss (a site throttling us, one
  unlucky walk) sent **every later** request for that name down the ELS2 route,
  which can never succeed for a destination that does publish a plain set.
  That is why `stats.i2p` stayed unreachable: the mark was set early in a run
  and the plain store was never consulted again. The lookup callback now treats
  a plain lease set under the destination's own hash as authoritative and drops
  the stale mark when it finds one (`netdb.try_get_leaseset`, the synchronous
  read). Verified live: the b33 path stopped firing for `stats.i2p` after the
  change (one log line, the config dump).

- **"found candidate peers … valid=0" was a misleading log line**
  (2026-11-27). Once the session pool holds `session_dial_cap` sessions the
  periodic scan is skipped by design and only dial-on-demand is served, so
  `valid` and `filtered` are both 0 by construction — printed at INFO it read
  exactly like "all 39 773 peers were filtered out". That line now degrades to
  `session dial cap reached; only dial-on-demand peers are dialled` at DEBUG,
  and the INFO line only appears when the scan actually ran.

- **A name whose lease set is still being fetched no longer produces a doomed
  stream** (2026-11-27, A1.17). For a destination that publishes an
  **encrypted** lease set (`stats.i2p`, `zzz.i2p`) the address-book branch used
  to return `Identity(d)` while the b33 lookup was still running. That identity
  has no store under its own hash, so every stream towards it was wasted for
  the whole retry budget — the observed "first request fails, refresh works".
  `ResolvedDest` gained a `Pending` variant: the router reports it, the HTTP
  proxy polls until the blinded set lands (up to 60 s for a pending name, 10 s
  for a `.b32.i2p` name) instead of erroring, and SAM/BOB/I2CP keep their
  fast-fail contract (`hash()` now returns `Option`, so a pending name has no
  routing key). Test
  `http_proxy::tests::a_pending_name_is_polled_until_it_resolves`.

- **The proxy no longer trips a site's per-destination connection throttle**
  (2026-11-27, A1.16). The browser showed
  `429 Denied — "Denied due to excessive requests. Please try again later."`
  for `stats.i2p/home.html`; that string is verbatim the managed reference's streaming
  `ConnectionManager`, which throttles **per
  source destination** in minute/hour/day buckets and sends
  `Retry-After: 900`. So the eepsite was reachable all along — the router was
  opening one I2P stream per HTTP request, and a single page load turns into
  10–30 simultaneous streams towards one destination. The proxy now keeps at
  most `MAX_STREAMS_PER_DESTINATION = 4` streams open per destination (others
  wait, bounded at 120 s), watches the origin's status line, and on a `429`
  stops opening streams to that destination for `Retry-After` (≥30 s, 900 s
  when the header is missing). While in cooldown it answers the browser with
  its own `429` and `Retry-After` immediately instead of burning a 90-second
  stream. Tests `reference_429_is_detected_with_its_retry_after` and
  `the_gate_honours_a_429_cooldown_and_releases_slots`.

- **The ELS2 lookup stopped after its first burst** (2026-11-27, A1.15).
  `resolve_background` set `lookup_confirmed = sent > 0` and skipped every
  later round once a round managed to send anything, so one resolution attempt
  cost **one burst of three lookups** and then waited out the remaining ~55 s
  of the poll window. The plain lease-set path hops 4–8 times in the same
  window, which is why plain destinations resolve and ELS2 ones do not. The
  walk now keeps advancing while the store is missing
  (`MAX_LOOKUP_ROUNDS` 3 → 6, still bounded by the 60 s poll window and the
  hop pacing). Measured context: with the direct-send leg in place a plain
  lookup is answered (2/11), while `stats.i2p`'s encrypted set still did not
  arrive — its blinded store hash gets no answer from the floodfills at all,
  and its streams never answer a SYN, so the site itself looks down rather
  than our path being blocked.

- **Lease-set lookups are sent directly and are finally answered**
  (2026-11-27, A1.14). A 3.5-minute `i2p_router=debug` trace of the whole
  dialogue for one destination showed **630 lookups sent to 458 floodfills and
  17 answers, none of them from a peer we had asked** — every stored lease set
  came from an unsolicited push (`from_garlic=false, token=0`), so the
  lookup→answer leg was dead while we answered 2 455 lookups ourselves.
  Cause: every lookup went through an outbound tunnel
  (`no direct session to the floodfill`), and that leg does not reach the
  floodfill, while RouterInfo publication — which dials a session instead —
  does get confirmed. Sending the request **directly** (dialling if needed)
  answers: 23 direct sends produced 4 answers from asked peers, and with the
  new default 11 sends produced 2 answers and `stormycloud.i2p` loaded in
  **2.1 s** cold. This costs no privacy that the current default had: we ask
  for a *direct reply*, so the responder already learns which router asked.
  `I2P_LOOKUP_TUNNEL_SEND=1` restores the old path, and the private-reply leg
  (the C++ reference style) keeps sending through the tunnel.

- **Lease-set answers were never counted, so "the floodfills don't answer" was
  a measurement artefact** (2026-11-26, A1.12/A1.13). `stored LeaseSet from
  DatabaseStore` sits *after* every gate and on `debug`, so an info-level run
  reported zero and the conclusion "93 lookups, 0 lease sets" followed from it.
  `FloodfillStats` now counts arrivals and drop reasons before any gate, and
  the measurements read `arrived=66 stored=42` (7 min) and `arrived=71
  stored=26 drop_garlic=45` (7 min) — the answers arrive and are stored;
  `drop_garlic` is reference parity (`NetDb::HandleDatabaseStoreMsg` ignores a
  lease-set store with `m->from`) and those stores are **not** recovered
  elsewhere (`stored from garlic clove=1` against 45), because they are lease
  sets attached to garlic sessions for destinations we do not host, not the
  answers to our lookups.
  A paired 7-minute A/B settled the follow-up question the same day: a direct
  reply stores **42** sets against **29** through a reply tunnel, so the
  default stays direct (`I2P_LOOKUP_PRIVATE_REPLY` remains a diagnostic
  switch). Remaining failures on `stats.i2p`/`zzz.i2p` are A1.5 — a valid,
  fresh lease set and a SYN that is never answered.

- **The proactive lease-set refresh actually sends lookups now**
  (2026-11-26). The first version called the passive `request_lease_set`,
  which only advances a cycle that is already open: measured 258 s after the
  last visit it logged `proactive refresh … sent=0`, the set expired
  unrefreshed and the next visit failed exactly like before. It now uses
  `request_lease_set_now` (opens a cycle, skips the reply-tunnel grace) and
  the same line reads `sent=3`, i.e. the three closest floodfills are asked.
  Cost: three direct lookups per hot destination every four minutes.

- **A UPnP mapping failure now reports the UPnP error code, not an opaque
  HTTP 500** (2026-11-26). Actions fail as `HTTP/1.1 500` with the reason in a
  SOAP fault body; the log only carried the status line, so the case every
  operator with static port forwards hits — `718 ConflictInMappingEntry`, the
  IGD refusing to add a mapping that already exists — read as a broken IGD and
  buried the useful line above it (`external IPv4 detected via UPnP ip=…`).
  `soap_post` now appends `upnp_error=<code>`. Test
  `external_ip::tests::soap_fault_code_is_extracted`.

- **UPnP discovery no longer fails on a multi-homed host** (2026-11-26).
  `ssdp_search` bound its socket to `0.0.0.0:0`, leaving the multicast egress
  to the OS — which picks the **lowest-metric** interface, not the one with a
  gateway. Measured on the dev box: `Ethernet 2` (192.168.13.8, metric 15, no
  default route) swallowed the M-SEARCH and answered nothing, while the IGD at
  192.168.31.1 replied at once to the same datagram sent from 192.168.31.52.
  UPnP was enabled on that router and both ports were forwarded, yet the
  router logged `UPnP IGD discovery failed`, fell back to `advertise_direct`
  with an **UNPUBLISHED** NTCP2 address and therefore received almost no
  transit tunnel builds. The probe is now bound to the address the OS would
  use for the internet (`local_ipv4()`), with the old wildcard probe kept as a
  concurrent fallback so the 4 s startup budget is unchanged. Verified live:
  `SSDP answer bind=192.168.31.52 src=192.168.31.1:1900` → `external IPv4
  detected via UPnP ip=…` → `UPnP port mapping added proto="TCP" port=2048
  internal=192.168.31.52` (and UDP 2082), and the `UNPUBLISHED` warning is
  gone. Tests `external_ip::tests::msearch_request_shape` and
  `ssdp_probe_gives_up_on_an_interface_without_an_igd`.

- **Two rustdoc errors that made CI's `docs` job red** (2026-11-26). Found while
  adding `cargo doc` to the local gate: `pub const LEASE_MIN_REMAINING_SECS` and
  the `LEASE_SUSPECT_SECS` docs linked to **private** items (`pick_lease`,
  `Self::lease_suspect_secs`), which is `rustdoc::private_intra_doc_links` — an
  error under the job's `RUSTDOCFLAGS: -D warnings`. The lease-refresh work of
  2026-11-24 introduced them, and **no local command caught it**: `cargo test`
  and `cargo clippy` never run rustdoc, and the `doc_links` test only validates
  relative file links in Markdown. Both are now plain code spans. The gate in
  `docs/PLAN_W1_W9.md` and `CONTRIBUTING.md` now lists
  `RUSTDOCFLAGS=-D warnings cargo doc --workspace --no-deps` so the next one
  fails locally.

- **A healthy `netdb.dat` no longer triggers a full reseed download on every
  start** (2026-11-26). `ReseedManager::last_reseed_ms` lives in memory, so a
  freshly started process always reports "never reseeded" and the hourly
  `auto_reseed_interval_secs` trigger fired on **every launch**. Measured: a
  start with **40 534 routers and 2 167 floodfills** already on disk still
  logged `reseed needed, starting...` and fetched a bundle from
  `reseed.stormycloud.org`. Reseeding is a *bootstrap* action — a table that is
  already above `threshold` with enough floodfills has nothing to bootstrap —
  so the time trigger now applies only once a process has actually reseeded
  (`time_reseed_applies(time_due, ever_reseeded, healthy)`). The count and
  floodfill triggers are untouched, a weak table still reseeds, and the first
  reseed of a process behaves exactly as before. Verified on a live start: the
  log now shows only `initial reseed not needed, sufficient routers in NetDB
  known_routers=40534`. Test
  `netdb_gc_tests::a_healthy_table_skips_the_start_up_reseed`.

- **A dead lease no longer costs the whole lease set** (2026-11-26, A1.10).
  The remote canary dropped the cached lease set on every connect that never
  learned a send id, so one dead gateway discarded a set whose other leases
  were fine. Measured on live152: `stats.i2p` produced **339 failures and
  exactly 339 drops**, after which 325 of the following probes started with no
  set at all, re-ran the whole b33 chain from zero and failed again — a
  self-sustaining cold-start loop. A lease that swallowed a SYN is already
  skipped for 90 s by `suspect_until`
  (`i2p_client::destination::note_connect_failure`), which solves the original
  problem at lease granularity, so the set is now dropped only when it has **no
  valid lease left** (`dest::has_valid_lease`, made `pub(crate)` for this). The
  failure line gained `has_live_lease` next to `dropped`, so the two cases are
  distinguishable in the log.

- **A b33 lookup round that reaches nobody no longer burns the budget**
  (2026-11-26, A1.9). `b33.rs` polls a blinded store hash for 12 × 5 s and
  issues at most `MAX_LOOKUP_ROUNDS = 3` lookups; a round whose walk found no
  path to any floodfill (`sent = 0`) consumed one of the three and returned
  nothing. On live152 that was **701 of 1406 rounds (50 %)**, and it is why
  `stats.i2p`/`zzz.i2p` sat at 1.7 % / 8.7 % while the same code resolved
  `i2p-projekt.i2p` 45 % of the time. A `sent = 0` round now retries
  immediately through `request_lease_set_now`, which may fall back to a direct
  reply — the only reply path that currently works (A1.8). Applied to both the
  encrypted-set path and the meta sub-destination path, which had the same
  blind spot.

- **A busy port can no longer stop the router** (2026-11-26). `i2pcontrol.run()
 .await?` and `web_console.run().await?` sat in `async_main` *before* the
  transports were created, so a taken port (7650 for the console) aborted
  startup outright — while SAM/I2CP/BOB already logged the error and carried
  on. Both now run in a spawned task with an `ERROR` line, matching the client
  bridges; the console handle stays alive for the address-book setter.

- **`.gitignore` did not cover the router's own key material** (2026-11-26).
  `router.keys.dat` (the old key file), `keyBackup/privateSigning.key` and
  `keyBackup/privateEncryption.key` (32-byte raw private keys), `router.info`,
  `router.config`, `netDb/`, `peerProfiles/` and `logs/` all sat in the
  workspace root while nothing in `.gitignore` matched them, and the project is
  not yet a git repository — the first `git init && git add.` would have
  published the router's identity. The runtime state of a relative `data_dir`
  (`i2p-data/`), `keys.json`, `*.keys.json` and the analysis scratch directory
  (`tmp_extract/`) are covered as well.

- **Lease picking rotates over the set instead of hammering the newest lease**
  (2026-11-26). Newest-first was introduced from live142 (a set with several
  valid leases connected 1/6 times while a single-lease set connected on the
  first try), but it applied at *every* attempt: live158 caught `i2p-projekt.i2p`
  with **6** valid leases where all eleven SYNs of a 99 s attempt went to the
  same newest lease, so one dead newest lease consumed the whole resend budget.
  `choose_lease` now orders the usable leases newest-first and rotates through
  them (`cursor % len`), so the worst case is one attempt per lease, and
  `suspect_until` still removes a lease that already swallowed a SYN. Measured
  live: consecutive picks for `stats.i2p` now go to different `tunnel_id`s.
  Test `lease_pick_starts_with_the_newest_and_then_rotates` (client 69 + 1).

- **A remote lease set is refreshed before it expires, and a lease about to
  die is no longer picked** (2026-11-25). The resolution path only ever asked
  for a new set when the cached one had *no valid lease left*, so a destination
  was served from a set that was minutes from expiry: live154 logged the canary
  connecting through `lease set state... age_secs=592 expires=599` — seven
  seconds of life — and live152's pick log, recounted with the exact line
  timestamp, shows an average remaining life of ~270 s but a **minimum of 1–4 s**
  across 13 129 picks. A lease whose tunnel the gateway has already forgotten
  discards the `TunnelData` without a trace, which is exactly the "SYN sent,
  nothing came back" shape of those failures. Now a set inside
  `LEASESET_REFRESH_MARGIN_SECS` (90 s) of expiry triggers a paced background
  lookup while the old copy keeps serving (`destination: cached lease set near
  expiry; refresh requested`), and `pick_lease` skips leases with less than
  `LEASE_MIN_REMAINING_SECS` (30 s) left, failing open when every lease is that
  short so a dying set still gets tried. The pick log gained a `usable` count
  next to `valid`. Tests: `leases_that_are_about_to_expire_are_not_picked`,
  `cached_leaseset_asks_for_a_refresh_before_it_expires` (client 69 + 1).
  Also: `daemon::tests::test_shutdown_request` now uses a 1 s shutdown timeout
  instead of the 90 s production default — that one test was the entire runtime
  of the 224-test router suite and read as a hung run twice.

### Added

- **The resource report now counts profiles and cached remote lease sets**
  (2026-11-24). `router resources` already logged NetDB, sessions, tunnels and
  RSS every five minutes, but the two collections that could actually grow
  without a trace — `PeerProfiles` (one entry per peer ever seen) and the
  per-destination `remote` map — were missing, so a rising RSS could only be
  guessed at. live149 showed why that matters: RSS went 474 MB → 1 171 MB over
  11 h while NetDB stayed flat at ~47.5 k, and the series had nothing to point
  at.

- **Canary uses three targets instead of two** (2026-11-22). `stats.i2p` alone
  could not separate "every destination is unreachable from this router" from
  "this one destination does not answer us", and it answers rarely enough
  (8/356 in live145) to look like a total outage. `zzz.i2p` joins
  `i2p-projekt.i2p` and `stats.i2p`; the first result of live148 shows why the
  separation matters — `i2p-projekt.i2p` answered twice on a cold start while
  `stats.i2p` never even got a SYN-ACK (`send_stream_id=0`, 99 s).

- **Leases that swallow a SYN are remembered** (2026-11-22). Newest-first
  picking fixed the lottery over dead leases, but a *dead newest* lease still
  absorbed the retransmissions: with the reference 9 s RTO the first three
  SYNs (27 s) went to the same tunnel before the exploration pick ran.
  `StreamingEngine::take_connect_failures` reports every outgoing stream that
  ended without ever learning its send id, the router loop turns each into
  `DestinationContext::note_connect_failure`, and `pick_lease` skips a lease
  that produced no SYN-ACK for 90 s (failing open when every lease is suspect).
  Logs: `streaming: connect failed without SYN-ACK, lease marked suspect` and
  `destination: lease picked` now carries `gateway`/`suspects`. Test
  `suspect_leases_are_skipped_but_fail_open`.

- **`TunnelGateway` contents are no longer dropped** (2026-11-21). The handler
  recognised tunnel-build replies and silently discarded everything else
  (`tunnel gateway data not yet supported tid=… ty=Garlic`, seen in live144).
  That is exactly the shape a lookup answer or a garlic takes when the sender
  treats us as the tunnel's endpoint, so the message was lost even though it
  had arrived. Non-build-reply contents are now returned to the caller and
  routed through `dispatch_local_i2np`, i.e. the same path as a local tunnel
  delivery (`tunnel gateway content dispatched locally`).

- **Urgent lease-set lookup for blocking sends** (2026-11-20). A stream with a
  SYN to deliver and no usable lease set used to run the ordinary walk: reply
  tunnel first, direct reply only after `REPLY_TUNNEL_GRACE_MS`, then one hop
  per pacing interval. live142 measured the cost — a connect that began with a
  stale/expired set needed **~41 s** on average, a fresh set **815 ms**. The
  send path now calls `request_lease_set_now`, which asks for a direct reply
  over a direct send for the first round and leaves later refresh traffic on
  the private path (`lookup: urgent lease set request (direct reply, direct
  send)`).

- **Lease picker prefers the longest-lived lease** (2026-11-20,
  `i2p_client::destination`). Round-robin over every valid lease (the C++ reference
  `LeaseSet::GetNextLease`) turns a set with dead leases into a lottery:
  live142 connected **1/6** times (avg 82 797 ms) when a set carried 2+ valid
  leases against **1/1** (815 ms) with a single one. The picker now takes the
  lease with the greatest `end_secs` (the newest tunnel) and keeps every
  fourth pick round-robin, so a set whose newest tunnel is the broken one
  still explores the others. Test
  `lease_pick_prefers_the_newest_and_still_explores`. **Confirmed live** on
  live145 (~15 h, 573 canary attempts): the same bucket went from 1/6 (17 %,
  82.8 s) to **296/390 (76 %, 30.2 s)**, and the fix's `TunnelGateway`
  companion rescued **6 068** messages that the old code would have dropped.

- **`I2P_STREAM_INITIAL_RTO_MS`** (2026-11-21). The SYN resend timer re-arms
  with `INITIAL_RTO` (9 000 ms) until the first ACK, so a connect that walks
  several dead leases pays 9 s per attempt — live145 measured 26–56 s for
  *successful* canaries, i.e. 3–6 retries. The value can now be lowered for a
  measurement run (floor 1 s) without touching the reference default.

- **Multi-target remote canary** (2026-11-20). The probe used to test a single
  site (`stats.i2p`), so a silent target looked exactly like a broken router —
  live140 spent 53 consecutive attempts on it (`stream_status=Reset`,
  `send_stream_id=0`, `in_flight=1`) while the node itself was healthy
  (22 930 lease sets received, 7 608 lookups, no send errors). Targets are now
  a list with one task each and a 120 s stagger (`i2p-projekt.i2p`,
  `stats.i2p`). The first run on live141 settled it: `i2p-projekt.i2p` answered
  **409 bytes in 875 ms** (`HTTP/1.1 302 Moved Temporarily`) with a fresh
  lease set (3/3 valid, 18 s old), while `stats.i2p` failed again with a 577 s
  old set (1 valid lease) — the streaming/ECIES path works, that one site does
  not answer this router. `isitup.i2p` was dropped: it does not resolve here
  at all (`canary target not resolvable` each cycle).

- **Reply-tunnel id attribution** (2026-11-20, `TunnelManager`). Every reply
  tunnel advertised to a floodfill is remembered (`note_reply_lease`, a
  64-entry ring), and an inbound `TunnelData` cell whose id matches neither an
  inbound endpoint nor a transit tunnel is now checked against that ring. A
  hit is logged as `inbound data for an advertised reply-tunnel id that we no
  longer own` and counted in `unknown_reply_lease_hits`: it means the answer
  **did** come back and only our local bookkeeping lost the tunnel, while a
  miss keeps the fault on the responder's side. Without the ring the router
  could only report a flat `unknown_inbound_data` counter (492 in live139) and
  could not tell those two very different defects apart.

- **Canary lease-set state and cache invalidation** (2026-11-20). Each canary
  run logs `destination: canary lease set state` with the number of leases,
  how many are still valid, the publication age and the expiry — the datum a
  `send_stream_id = 0` failure needs. When a canary connect never learns its
  send id (no SYN-ACK) the cached remote lease set is dropped, so the next run
  resolves a fresh one: `has_valid_lease` only checks lease timestamps, so a
  set whose tunnels are all dead stays "valid" forever and every run failed on
  the same copy (live139: three consecutive failures, all `send_stream_id=0`,
  `in_flight=1`).

- **Reply-tunnel answers survive an unreachable gateway** (2026-11-20,
  `hooks::send_lookup_reply`). A `DatabaseLookup` that asks for its answer
  through a reply tunnel names a *gateway router*; when that router has no
  live session the `TunnelGateway` could not be sent and the answer was
  dropped. live138 measured the size of that hole: **285 of 433** reply-tunnel
  answers (66 %) never left the node, while 2 830 direct answers went out
  normally. The reply is now re-sent through one of our own outbound tunnels
  with delivery `ROUTER(gateway)`, exactly as the C++ reference does
  (the reference source, `outbound->SendTunnelDataMsgTo(replyIdent,
  replyTunnelID, replyMsg)`), and both outcomes are logged
  (`lookup reply sent through our outbound tunnel to the reply gateway` /
  `lookup reply dropped: reply gateway unreachable and no outbound tunnel`).
  live139 (first 5 min, few tunnels yet): 53 failed direct sends → 35 rescued
  through a tunnel, 18 dropped for lack of any outbound tunnel.

- **Canary stage counters** (2026-11-20). A failed canary used to print only
  `canary failed (no response)` with the elapsed time, which could not say
  whether the stream never left `Connecting`, the SYN was never acknowledged
  or the data arrived after the deadline. The failure line now carries
  `stream_status`, `send_stream_id` (0 = the remote destination never answered
  the SYN), `recv_stream_id`, `in_flight`, `nacked`, `buffered` and `window`.

- **Lookup-kind attribution in the NetDB reply path** (2026-11-20).
  `handle_database_search_reply` now tags every processed reply with
  `kind` (`leaseset` / `routerinfo`) and the `key` it answers, and the
  `unsolicited or late` branch carries the same kind plus the peer count.
  Without the tag a log-only measurement could not tell a lease-set answer
  from a router-info one: live135–live137 reported “0 lease-set answers”
  while the router was in fact receiving ~2 DSR/min, none of which could be
  attributed. `send_lookup_reply` likewise logs `sent` and `gateway_known`
  for reply-tunnel answers, because `send_to_ident` silently falls back to
  the asking peer when the reply gateway is unknown — a successful send and
  a mis-addressed one looked identical in the log.

- **Remote HTTP canary** (2026-11-15). `spawn_destination_canary` sends a real
  `GET /` through the primary destination to `stats.i2p` once every ten
  minutes and logs `destination: canary ok` with the HTTP status line, byte
  count, latency and rate (or `canary failed`). The loopback self-test cannot
  serve as a health metric: it runs between two destinations of this router
  and therefore inherits our own tunnel mortality — live85 measured 23 % SYN
  arrival and 9 % echoes over 37 h while the same router fetched `stats.i2p`
  4/4 times in about a second. The canary goes through the remote site's own
  lease set, which is the path a user actually gets.

- **Stall diagnostics in the streaming send path** (2026-11-15).
  `Stream::send_buffer_flush` logs `Streaming: send stalled` at most once
  every 5 s with the reason that blocked it — `no SYN-ACK yet: send stream id
  unknown`, `pacing slot exhausted` or `congestion window full` — together
  with status, both stream ids, buffered bytes, in-flight packets, window size
  and pacing time. A live 200 KB transfer that stopped after the first
  1708-byte chunk produced neither a resend nor a NACK nor a send, so the log
  could not distinguish "still waiting for the SYN-ACK" from "congestion
  window full"; this makes the next run self-diagnosing.

- **`external_ip` / `external_ip6` config fields** (roadmap W5). They publish a
  dialable address on a router without UPnP IGD — the case that produced the
  `UPnP IGD discovery failed` + `publishing an UNPUBLISHED NTCP2 address` WARN
  pair. The value is validated as a globally routable literal (private,
  loopback, CGNAT, link-local and wildcard values are rejected with a warning),
  nothing is probed (audit C-01), and an edit through the web console applies
  immediately without a restart.

- **Floodfill health filtering** (roadmap W2). `flood_select::select_floodfills`
  keeps XOR distance as the primary key and demotes unreachable, duplicated or
  chronically silent floodfills to a fallback tail; lookup success is tracked
  as a 0.75/0.25 EWMA per peer (`PeerProfiles::record_lookup`) and credited on
  `DatabaseStore`, debited when a send fails. Used for LeaseSet/ELS2/MetaLS2
  publication, the lease-set lookup walk and `DatabaseSearchReply` generation.

- **Documentation link check** (`crates/i2p-router/tests/doc_links.rs`): a
  relative link in the docs tree that points at a missing file now fails the
  test suite. CI (`.github/workflows/ci.yml`) runs clippy + tests on Linux and
  Windows plus a rustdoc build with `-D warnings`. Making that job pass meant
  cleaning up 33 rustdoc warnings — byte layouts written as `[a:256]`-style
  text were being read as intra-doc links, three links pointed at private or
  removed items, one stray code fence and two bare URLs remained. The doc
  build is now warning-clean across all ten crates.

- **`rustfmt.toml`** with `disable_all_formatting = true`: the tree stays
  hand-formatted on purpose (see `CONTRIBUTING.md`), so `cargo fmt` is a no-op.

- **Throttle-aware addressbook subscriptions**: a `429` (or `503`) answer from
  a subscription host is now surfaced as `FetchOutcome::RateLimited` instead of
  a generic error, and the URL is put on a **persisted cooldown** (6 h base,
  doubling per consecutive hit, capped at 24 h, `Retry-After` can only raise
  it — never below 1 h). A successful fetch/304 clears the history. Previously
  the fetch loop retried a throttled host every 20–47 min forever, which kept
  the per-destination penalty alive: live92 showed `stats.i2p/cgi-bin/
  newhosts.txt` answering `HTTP 429` for 16 h, and the browser sharing the same
  client destination saw the same `429 Denied` page. Cooldowns live in the
  per-URL `.meta` file, so a restart cannot bypass them.

- **NTCP2 inbound admission gate** (`i2p-transport-ntcp2/src/gate.rs`): at
  most 128 handshakes in flight and 6 attempts per source IP per 60 s, on top
  of the C++ reference's one-in-flight-per-IP rule. The slot is released at establishment,
  every error path releases it via `Drop`, and refusals are logged throttled.

- **Expected-outcome log throttling**
  (`i2p-transport-ntcp2/src/log_throttle.rs`): `hybrid e1 read timeout`,
  `SessionConfirmed rejected`, RouterInfo-gate refusals and gate refusals are
  emitted once per IP per 5 min and at most 10 times per class per minute,
  with `suppressed=<n>` on the next line; repeats remain at DEBUG. A public
  port's sweep of unique IPs no longer floods the log (live89: e1 stalls
  142 → 20, version rejections 159 → 26 in the same window).

- **`/api/status` `ssu2_sessions`** (`Ssu2Handle::registered_session_count`):
  the session registry holds one entry per peer for both transports, so this
  counter is what makes `session_count` comparable with the NTCP2 socket
  count (live89: sessions 1652, ssu2 693, inbound TCP 1120).

- **`NoiseXkState::try_decrypt`** — non-mutating AEAD decrypt with an explicit
  nonce counter and AD, used by the NTCP2 responder to fingerprint inbound
  dialects: for every hybrid-marked `SessionRequest` the responder now logs
  whether the 32 bytes after `X` authenticate as a classic options block, a
  hybrid (XKhfs) block, `n = 1`, empty-AD, or states built over the
  *uncleared* marker byte (`ntcp2::wire` debug, plus `peer=` on every m1).
  Live86/live87 finding: ~25 % of inbound peers set the hybrid marker but send
  only `32 + U[0,63]` bytes (a classic msg1 with managed-reference-style padding) and no
  ML-KEM material — none of the six derivations authenticates them. Root cause
  is upstream: `docs/UPSTREAM_NTCP2_PQ_MSG1_TRUNCATION.md`.

- **`i2p_crypto::ct_modpow`: constant-work modular exponentiation for secret
  exponents** (`modpow_ct` square-and-multiply-always ladder with branch-free
  multiplier selection, `modpow_blinded` with Fermat exponent blinding).
  **Every** modular exponentiation in ElGamal (`encrypt`, `decrypt`,
  `generate`) and DSA (`sign`, `verify`, modular inverse, `generate`) now uses
  it; no data-dependent `num-bigint` sliding window remains on those paths
  (crypto audit F2).

- **`x25519_agree_checked`** — DH that aborts on an all-zero shared secret
  (Noise "low-order point" rule). Wired into every site that mixes a
  **peer-supplied** key: SSU2 handshake (`HandshakeError::LowOrderPoint`),
  ECIES ratchet NS/NSR (13 sites), ratchet DH, garlic, tunnel-build records,
  ELS2 client auth, hybrid `pq_encapsulate`/`pq_decapsulate` (audit F3).

- **Web console: transit ("participating") tunnels table on the Tunnels
  tab, mirroring the managed reference console's "Participating tunnels" view
  (`TunnelRenderer`): per-tunnel receive ID, role (Inbound Gateway /
  Participant / Outbound Endpoint), previous hop, send ID, next hop,
  time-to-expiry, forwarded messages, bytes and lifetime rate, sorted by
  usage with idle tunnels counted separately (display capped at 200 like
  The managed reference's `DISPLAY_LIMIT`). Backed by `GET /api/transit`
  (`TunnelManager::transit_snapshot`); transit tunnels now remember their
  previous hop (`recv_from`, `None` for gateways like the managed reference
  `HopConfig.getReceiveFrom`). Regression test
  `transit_snapshot_reports_role_and_hops`.

- **Profiling tab now reports live "connected" peers and labels the
  build-record counters correctly.** `PeerProfiles::stats_with_active`
  counts "connected"/"reliable" only for peers with a live transport
  session (the C++ reference `Peer::IsConnected` = `!sessions.empty()`, the reference source)
  instead of every peer that was ever connected (live48 showed 10 533
  "connected" while ~1 700 sessions existed). Rows relabelled: "Build
  records accepted / declined+timeout (per hop)" — the numbers are per-hop
  build reply records, not whole tunnels. Diagnostics: declines log their
  ret code (`tunnel build record declined ret=…`), and expired pending
  builds log their hop prefixes (`pruned expired pending tunnel … hops=[…]`).

- **Diagnostics for the slow large-download investigation**: a scheduled
  quick ACK that fires more than 500 ms after `scheduled_ack_at` now logs
  `Streaming: scheduled ACK fired late` with `late_ms`/`rtt_ms` at DEBUG, and
  `StreamMetrics` gained `num_duplicate_packets` (peer retransmissions, the
  direct loss proxy) alongside `num_sent_acks`/`num_received_packets`.
  live94: a 200 KB HTTP body advanced ~1 packet per 6 s (34 packets in
  210 s, 5 ACKs, `window_size` stuck at 10 of a 512 cap, RTT 821 ms) and
  live95 stopped dead at exactly 28 672 bytes (16 × 1792).

- **Jump-service / address-helper support in the HTTP proxy + address-book
  management in the console (the C++ reference, the managed reference
  addressbook parity).** Unknown `.i2p` names now get the C++ reference "Host not
  found" page listing jump services instead of an empty `502`: default
  `reg.i2p`, `stats.i2p`, `identiguy.i2p`, `notbob.i2p` with pinned b32
  addresses, overridable via the new `jump_servers` config (`name=URL`
  entries). The full `?i2paddresshelper=` flow is implemented — value
  verified (base64 destination / 32-byte hash / `xxx.b32.i2p`), stripped
  from the URL, then registered in the local `addressbook/hosts.txt`
  behind confirm/update pages with the C++ reference referer and `update=true`
  protections (only a click from the host's own page writes the record;
  a hostile link merely offers an update); an already-matching record
  redirects straight through. `addresshelper_enabled` toggles the
  feature (the C++ reference `httpproxy.addresshelper`, default on). New
  `AddressBook::insert_address` / `record_matches` / `known` (the C++ reference
  `InsertAddress` / `RecordExists` / `FindAddress`), plus `remove_address`
  / `entries` / `subscription_status` — atomic `hosts.txt` writes with
  hot reload, accepting base64 and `.b32.i2p` targets. Console: a new
  "Names" tab (`GET/POST /api/addressbook`) lists every name with
  add/remove and a filter, shows subscription URLs with their last fetch
  time, and a "Refresh subscriptions" button wakes the fetcher
  immediately (`AddressBook::request_refresh`). Removing a name writes a
  `deleted.txt` ban (the managed reference `DeletedHosts` semantics: one name or glob per
  line, `*` matches any run, dots literal) so subscriptions cannot
  resurrect it; an explicit add lifts the ban.
  `addresshelper_enabled`/`jump_servers` live in the console "Address
  book & jump services" settings group (restart required).

- **Session-pool limits and tunnel-pool geometry are now config fields
  (live-tunable from the web console; defaults keep the previous
  behaviour).** New `Config` options: `session_max` (default 900; soft cap
  for the idle reaper, `0` disables it), `session_dial_cap` (default 700;
  pre-emptive dialing pauses above it, dial-on-demand always served, `0`
  unlimited), `exploratory_tunnels`/`exploratory_out_hops`/
  `exploratory_in_hops` (2/3/2), `client_tunnels`/`client_out_hops`/
  `client_in_hops` (2/3/3) and `tunnel_length_variance` (1). New
  `TunnelPoolConfig::exploratory_from` / `client_from` map the config onto
  pool settings; `ensure_destination_pool` takes the config so every new
  destination pool picks it up. The settings page gains live-apply for the
  whole set: `handle_config_update` merges the new geometry into the
  exploratory pool and every destination pool via the existing
  `TunnelPool::set_config` (the next sync builds replacements), while the
  reaper and the dial loop re-read the live config every cycle. The
  Bandwidth group now also exposes `bandwidth_in_burst_kbps` /
  `bandwidth_out_burst_kbps`, and the console shows the published
  bandwidth class (L/O/P/X) in the Network card
  (`/api/status → bandwidth_class`).

- **The published bandwidth class can be pinned explicitly
  (`bandwidth_class = L/O/P/X`, `auto`/empty by default) — the C++ reference
  `bandwidth = P` parity, editable live in the console "Bandwidth"
  group.** The explicit letter wins over the KB/s-derived class, the low
  The C++ reference classes `K`/`M`/`N` fold to `L`, invalid values fall back to
  `auto`, and floodfills are still published at least `O`
  (`fold_bandwidth_class` now lives in `i2p-core` and is shared by the
  RouterInfo builder and the console, so `/api/status` reports the class
  actually advertised in `caps` — for a floodfill `auto` at 0 KB/s shows
  `O`, not `L`).

- **Tunnel-build replay protection is wired (spec and the managed reference parity).**
  `replay.rs` (hourly Bloom ring covering the current and previous hour)
  now backs `TunnelManager::build_reply_key_is_replay`: both transit build
  handlers feed the record's 32-byte reply key (AES-256 for long builds,
  ChaCha20 for short ones) right after decrypt and drop duplicates without
  a reply — the managed reference `BuildMessageProcessor.decrypt` ("The spec says to feed
  the 32-byte AES-256 reply key into the Bloom filter", stat
  `tunnel.buildRequestDup`). The previous write-only `Hooks.replay`
  plumbing is gone. Tests: `replay` ring semantics (3) plus
  `build_reply_key_is_single_use` (`tunnel.rs`).

- **ECIES session interop hardening (live33–live42, 2026-10-08).** Four
  reference-parity fixes on the destination handshake path:
  * **LS2 key sections are always published and attached** —
    `build_signed_ls2` now emits the destination's own
    `(crypto_type, key)` section when the caller passes none (types
    4..=7). The managed reference rejects `numKeys <= 0` (`LeaseSet2.readBytes`, "Bad key
    count") and the C++ reference cannot ratchet to a key-less set; the LS clove
    attached to a New Session is exactly what the managed reference's
    `ECIESAEADEngine.setResponseTimerNS` validates before scheduling an
    answer (lease count > 0 / `isCurrent` / section key == NS static key
    / valid signature — all four must hold).
  * **Superseded New Session retention** (`ratchet_manager`): every sent
    NS keeps its NSR tag set registered for 180 s
    (`ECIESX25519_PREVIOUS_TAGSET_EXPIRATION_TIMEOUT`); the reply to an
    earlier attempt still completes the session ("first reply wins") and
    completed sessions of older generations stay receival-capable
    (`old_sessions`) — the managed reference's muxed key manager acknowledges every NS
    and may send SYN-ACKs under any of them (observed live38/39).
  * **NS retries resend the same message byte-for-byte** (one responder
    session per handshake on the peer): the local managed-runtime stand showed
    The managed reference binds the stream's SYN-ACK to the session that delivered the SYN    — forking a fresh ephemeral per retry (30 generations in 2.5 min,
    live38/39) desynchronized every SYNACK (all arrived under unknown
    tags); a materially different payload (lease-set clove appearing)
    still restarts with a fresh ephemeral. Superseded-tag retention keeps
    every earlier generation reply-capable.
  * `i2p_core::destination::LocalDestination` now carries its `IdentityEx`;
    `identity.crypto_key_type()` replaces the removed `crypto_type` field
    and `build_ls2` derives the key section from it.
  Live evidence: live33–39 produced the first REAL NSR/ES exchanges with
  remote sites (stats.i2p, i2p-projekt.i2p and two subscription targets;
  live37: 4 NSR + 7 ES with stats.i2p, 549-byte HTTP chunks delivered to
  the app layer, `section_ok=Some(true)` on the attached LS). live40–42
  re-runs saw zero remote replies in either LS-section configuration
  (A/B via the temporary `I2P_RS_NO_LS_SECTIONS` env knob), so the open
  item is delivery-side variance, not the handshake bytes.

- **Send-storm + GC-stuck diagnostics (live18 post-mortem).** The live18
  run confirmed the phantom-bandwidth anomaly is a call storm through the
  outbound counter: ~1.5–1.9 M `send_i2np` calls per second for ~2 hours
  (~10.4 B calls, ~10.1 TB counted) while message sizes stayed normal
  (≤2.8 KB), and from the moment the storm ended every NetDB GC pass hit
  the 300 s watchdog (138 timeouts, no panics). Both culprits are
  log-silent, so the router now carries targeted traps: a `StormProbe` on
  `send_i2np` and on the dial-on-demand flush logs a one-shot WARN with
  the caller backtrace when the sustained call rate exceeds 50 k/s
  (5-min cooldown), and `netdb_gc_pass` logs per-step timings (leasesets /
  prune_older_than / prune_floodfill / reachability) plus a ≥30 s
  slow-pass warning.

- **Web console: live tunnel pools block on the Settings page.** The
  settings tab now shows every pool type with its configuration and live
  counts: a table of pools (Exploratory / Client destination) with active
  out/in tunnels, configured target, hop counts per direction
  (`out/in ±variance`) and pending builds, plus a router-wide transit
  line (`transit / max (congestion %)`). Data comes from `/api/status`,
  which now returns `transit_tunnels`, `transit_max`,
  `congestion_percent` and a `tunnel_pools` array
  (id/kind/target/out_length/in_length/variance/active/pending) fed by
  `TunnelPoolManager` pool ids + per-pool config and tunnel lists; the
  Tunnels tab gained a Transit Tunnels row. New unit tests
  `test_pool_kind_and_rank`, `test_get_status_includes_tunnel_pools`
  (web_console 16/16, router bin 175/175).

- **Bandwidth accounting diagnostics (phantom-counter hunt).** The
  outbound byte counter was observed ballooning to terabytes while the
  wire carried kilobytes (live14: peak 13.4 TB; live16: 1.48 TB; live17:
  +339 GB counted between 05:31 and 06:01 UTC, stopping exactly in the
  live14 maintenance-wedge window). To catch the shape of the next
  occurrence, `Direction` now tracks the call count and the largest
  single request (`calls()` / `max_seen_bytes()`), the periodic
  `bandwidth stats (5 min)` log reports `out/in_5min_calls` and
  `out_max_msg_bytes`, and `send_i2np` logs one warning per process for
  any single charge above 256 KiB (I2NP messages are bounded ~64 KiB).

- **Web console: settings page polish + per-field hover hints.** The
  Settings tab got cleaner grouping (section separators, tighter grid,
  full-width inputs with hover/focus rings, styled checkboxes) and a
  hover description for every parameter (45 fields): a `?` badge next
  to each label shows a styled tooltip with what the setting does, its
  default and whether a restart is needed; the control itself carries
  the same text as a native `title`. No API changes; `cargo check` 0
  warnings, `web_console` tests 14/14, served and verified over HTTP on
  live16.

- **Dead-code audit (2026-10-03 §14): removed the router's blanket
  `#![allow(dead_code)]`** (the bin has no lib target, so it masked the
  entire router's unused surface — ~65 items). The write-only legacy
  `SendCb`/`set_send_callback` API (SAM + I2CP) was deleted along with
  the `SendCb` type and the ignored `_send_cb` connection parameter; the
  socks `_assert_types` lint hack and its unused imports are gone; the
  stale `#[allow(dead_code)]`s in `bob_host` and the bogus
  `allow(unused_variables)` on the SSU2 `Outbound` enum were dropped.
  Seventeen explicit module-level allowances with a pointer to the
  audit §14 inventory (and per-item keep/delete verdicts) replace the
  former crate-wide allowance. `cargo check -p i2p-router` → 0
  warnings; full workspace gate green.

- **Dead-code follow-up (2026-10-03 §14, fifth batch): delete-candidates
  removed.** `DestinationRegistry::{len,is_empty}` (registry test now on
  `entries().len()`), `detect_external_ip` (+ its leftover `warn`
  import), `ALWAYS_DECLINING_NUM`/`always_declining`,
  `Daemon::run_with_signals` (superseded by the main.rs loop;
  `initialize` stays — main/test use it), `streaming::new_shared` (test
  builds the `Arc<Mutex<..>>` directly), `IpBanList::is_empty` (ban-list
  test on `len()`), the duplicate `profiling::now_ms` (now imports
  `i2p_i2np::msg::now_ms`), and the tunnel rudiments:
  `TunnelDelivery::Local` + its `send_tunnel_data` wrapper + match arm,
  `HopKeys.{reply_key,reply_iv}`,
  `HopMeta.{next_ident,to_peer,is_gateway,is_endpoint}`,
  `OutboundTunnel.{records,reply_records}`,
  `TransitTunnel.{tunnel_id,is_active,prev_peer,prev_tunnel_id}` (+ctor
  parameter), `age_ms`, `PendingInbound.msg_id`,
  `InboundTunnelState.endpoint_tunnel_id`,
  `TunnelManager::{handle_build_reply,inject_reply_records,active_ids}`.
  The dead `TunnelPool::send_data` chain (the only `send_tunnel_data`
  caller) went with it. Module-level allowances dropped from `dest.rs`
  and `streaming.rs` (both now clean); test literals/helpers adapted.
  `cargo check` (incl. `--all-features` and test build) → 0 warnings;
  full workspace gate 38/38 suites, clippy 0 warnings.

- **Backlog batch (2026-10-03): Meta-LS2 upload via I2CP + SAM persistent
  `DESTINATION=`.** I2CP `CreateLeaseSet2` now accepts Meta LS2 (store
  type 7): no key container (the managed reference `CreateLeaseSet2Message`), the signature
  is verified against the session destination
  (`MetaLeaseSet2::parse_and_verify`), the backend adopts the delegation
  set keeping the client-applied encryption key and republishes it under
  the session hash via a store-type-7 DatabaseStore
  (`I2cpBackend::host_lease_set` gained a `store_type` parameter;
  `publish_external_lease_set` dispatches to
  `meta_lease_set_store_message`). Encrypted LS2 (5) stays unsupported —
  The managed reference's own message class marks it TODO. SAM named destinations (the managed reference
  `SAMBridge` `sam.keys` semantics): `SamConfig.destination_keys_file`
  (default `sam.keys`) backs a `SamKeyStore`; an unknown
  `DESTINATION=<name>` generates a destination and saves its keys on
  success, a known name re-uses them (the C++ reference SAM has no file form — this is
  The managed reference parity). Tests: meta parse/apply/reject + backend dispatch
  (i2p-client I2CP), persistence generate→file→reuse (SAM).

- **LOW batch L1–L12 (audit 2026-10-03 §13).** Short build records carry
  `LAYER_ENCRYPTION_TYPE` and the transit hop drops non-AES records without
  a reply (the C++ reference); inbound builds with fewer
  than 8 hops now append an reference-style phony record (our ident-hash prefix,
  fresh X25519 pubkey, random tail) and send 4/8 records exactly like the C++ reference
 ; the short-build endpoint's zero-hop reply inject is
  delivered locally instead of dropped; garlic padding follows the C++ reference
  (`CreateGarlicPayload`: block appended even when oversized, `pad %=
  delta-3` clamp only when `delta > 3`, both 956/900 wrappers); one-time
  reply keys live 180 s (the C++ reference `ECIESX25519_PREVIOUS_TAGSET_EXPIRATION_
  TIMEOUT`) and are skipped when the reply IBGW is the endpoint itself
 ; unknown next-hop / reply-route idents are
  dropped with a warning instead of falling back to the transport peer
  (long and short); `reply_hop` creates the zero-hop inbound tunnel on
  demand instead of using a `(us, 0)` reply the C++ reference never sends
  (the reference modules); SSU2 token threshold
  accepts equality (`exp >= now + 2 s`); the SSU2 host check and s-ban no
  longer exempt loopback sources (strict reference parity — test fixtures now
  publish `127.0.0.1`); a non-IP published host counts as unpublished,
  matching the C++ reference's typed hosts;
  `NETDB_MIN_SHORT_TUNNEL_BUILD_VERSION` is now a real constant. The
  sporadic `shutdown timed out after 30s` warning was root-caused: the
  completion signal was emitted *after* `daemon.shutdown()`, which is what
  waits for it — every stop took the full timeout. The signal now precedes
  `shutdown()` and the daemon checks an already-latched signal first.

- **Fix batch (audit 2026-10-03): H1/H2/H3/M1/M2.** Tunnel build reply
  unwind rejects `record_index >= num` and unrolls over the layout
  (the C++ reference) — fixes a remote panic on short/long
  replies carrying fewer records than the layout; SSU2 SessionConfirmed
  selects the SSU2 address by endpoint family (the C++ reference
  the reference source, v4-mapped endpoints canonicalized); NTCP2
  host-mismatch canonicalizes v4-mapped endpoints (dual-stack peers were
  rejected); SSU2 ingress drops new sessions from banned IPs (the C++ reference
  the reference source); the host-mismatch duplication mark now uses the C++ reference's
  `isOlder` NetDB comparison (2-min `NETDB_EXPIRATION_TIMEOUT_THRESHOLD`)
  in both SSU2 and NTCP2. Reseed archive walking now reports skipped
  (empty/malformed) entries once per archive instead of one warning per
  entry (live12 saw a signed stub archive with 100 empty entries — the
  loader skipped it and reseeded from the next server). See
  `docs/AUDIT_FULL_2026-10-03.md` §12.

- **Hardening batches 1–5 (audit 2026-10-01 remainders, 2026-10-01).**
  * Security/robustness: SSU2 `FragmentAssembler` dedups and caps buffered
    out-of-sequence fragments at the 63 usable numbers (the C++ reference
    `AddOutOfSequenceFragment`) and refreshes the cleanup timer; the SSU2
    RouterInfo gzip paths and the address-book subscriptions inflate under a
    hard cap (`gunzip_capped`, 2 MiB), so a small compressed bomb can no
    longer expand unbounded; `DatagramService` prunes peers idle for 10
    minutes (the C++ reference `DATAGRAM_SESSION_MAX_IDLE`) from the receive path; SAM
    sockets get the C++ reference 3600 s idle timeout and an 8192-byte line cap, BOB
    commands are capped at 1024 bytes; SAM removes *all* sessions on socket
    close (the C++ reference `SAMBridge::CloseSession`), checks the session ID before
    allocating anything (`DUPLICATED_ID`) and answers duplicate destinations
    with `DUPLICATED_DEST`; the destination registry logs replacement
    instead of silently dropping routing; SOCKS5 UDP pins the client sink
    only from a valid request; BOB validates `inhost`/`outhost` as IP
    literals (the C++ reference `StartCommandHandler`); I2CP `ReconfigureSession`
    verifies the destination identity and signature before answering
    `Updated` (the C++ reference); dead config knobs removed (SAM
    `max_sessions`, BOB `max_tunnels`).
  * §8 low items: LS2 parsing rejects more than 8 key sections / 16 leases
    (the managed reference `LeaseSet2.readBytes`), verification drops sets with a lease end
    date more than 12 minutes in the future (the C++ reference),
    and the DatabaseStore lease-set value cap is checked before copying.
  * I2CP client-identity hosting: the external (client-signed) lease-set
    request path is gated by the same rotation policy as the signing path
    (`external_publish_request_due`), so the 60 s maintenance loop no longer
    re-requests a set on every tick; `host_lease_set` records the adoption
    time (the C++ reference `SetLeaseSet`).
  * SSU2 residuals: the initiator reaches `Established` on the peer's first
    Ack (new `SpecState::ConfirmedSent`; the C++ reference `HandleAck`), a SessionConfirmed
    from a non-high-bandwidth peer below 0.9.58 is refused, the confirmed
    RouterInfo is stored via the regular no-token DatabaseStore path (the C++ reference
    `AddRouterInfo`), and token lifetimes now match the C++ reference (Retry 9 s,
    NewToken 52 min, 2 s expiry threshold).
  * Router garlic: every clove block is parsed and dispatched (the C++ reference
    `HandlePayload` iterates all garlic clove blocks); previously only the
    first clove was handled and the rest were silently dropped
    (`unwrap_router_garlic_all`, dispatch loop + parse test).
  * Tunnels (batch 4): tunnel-build handlers reject routers marked
    duplicated (probe-dedup parity with the C++ reference pool rejection), and the
    tunnel fragment cryptographer drains its out-of-sequence queue once a
    message completes instead of waiting for the next packet (the C++ reference
    `HandleOutOfSequenceFragments`).
  * Clients (batch 5): HTTP proxy transparent (origin-form) mode resolves
    the destination from the `Host` header, sanitizes request headers like
    The C++ reference `SanitizeHTTPRequest` (proxy/privacy headers dropped, UA fixed to    `MYOB/6.66 (AN/ON)`) and honours verified `i2paddresshelper` jump
    destinations; streaming drops the blind first-packet stream-ID learn
    (a first packet whose eight NACKs are not our identity hash is a
    misroute and is discarded) and bundles buffered payload into the SYN
    like the C++ reference.
  * Housekeeping (batch 6): `cargo clippy --workspace --all-targets` is
    warning-clean (machine-applicable fixes applied workspace-wide plus
    targeted refactors and documented `allow`s for protocol-shape APIs);
    the Noise, NTCP2 and SSU2 RFC documents gained the post-quantum
    hybrid sections (ML-KEM `XKhfs` patterns, `pq` address option,
    hybrid NS/NSR framing, version bytes 3/4/5).
  * SSU2 N2/N3 + IPv6 direct addressing (batch 7): SessionConfirmed
    rejects a published-host mismatch (stale RIs additionally mark the
    peer duplicated) and bans endpoints whose published `s` does not
    match the handshake key — engine events are drained by the transport
    and applied to the router ban list / profiles; `eRejectAll` peers get
    a halved termination timeout (82 s, floor 5 s). With
    `advertise_direct` the SSU2 addresses are published per family
    (proven endpoint > detected external v4/v6 > firewalled fallback with
    introducers), the UDP listener binds dual-stack and v4-mapped ingress
    is canonicalized to plain IPv4.
  * IPv6-direct live verification (2026-10-02): run on the real network
    with `advertise_direct` and the host firewall open (TCP 2048 / UDP
    2082). Outbound SSU2 sessions establish over the dual-stack socket
    (previously every dial died with WSAEINVAL 10014 / WSAEADDRNOTAVAIL
    10049 — the router now binds through `bind_udp` and maps plain-IPv4
    destinations to v4-mapped for sends), inbound NTCP2 sessions from
    IPv6 peers complete, peer test round-trips (msgs 1/4/5; error `70`
    "Alice unknown" only reflects NetDB propagation of a young router;
    `DIRECT probe received` confirms msg 5 reaches us over UDP, proving
    the published endpoint) and tunnels build/tests succeed. The NetDB
    self-RouterInfo is now kept in sync with the canonical build (at
    startup and after each floodfill publication), so the bootstrap copy
    with the firewalled-style SSU2 address no longer goes stale once the
    real addresses are known.
  * Short tunnel builds (2026-10-02): the router now initiates
    `ShortTunnelBuild` (type 25 / reply 26, 218-byte ECIES-X25519
    records — the C++ reference `IsShort()`, the managed reference `ShortTunnelBuildMessage`)
    whenever every hop is ECIES and its version is >= 0.9.51 (inline
    gate, `crates/i2p-router/src/tunnel.rs`). Per-hop layer /
    reply / garlic keys derive from the ECIES handshake (`SMTunnelReplyKey`,
    `SMTunnelLayerKey`, `TunnelLayerIVKey`, `RGarlicKeyAndTag`), the
    request onion is a ChaCha20 stack that each preceding hop's reply
    transform cancels exactly when needed, inbound replies come back as a
    forwarded `ShortTunnelBuild` (the "local reply endpoint"), and
    outbound replies as a tag-garlic-wrapped `ShortTunnelBuildReply`
    (one-time key registry, the C++ reference `SubmitECIESx25519Key`). The transit
    reply path also injects the reply into a local tunnel when we are its
    IBGW. Live run: 33 short builds initiated, 22 completed (16 outbound
    / 6 inbound), 0 reply-unwind failures against the real network;
    classic 528-byte builds remain as the fallback for older hops.

- **Parity batch J (parity diff pass, 2026-09-27..30) — J1–J6.**
  * J1: DatabaseLookup reply-tunnel flag fixed to the C++ reference value `0x01`
    (type mask `0x0C`, exploratory `0x0D`; golden tests); SSU2
    short-Termination block guarded (`len >= 9` — remote-panic class);
    incoming SSU2 v3 (ML-KEM-512) sessions accepted and served.
  * J2: ratchet NSR is re-sent on every send until the peer replies
    (`NsrResender` — a single lost NSR no longer black-holes the session
    for 120 s); a retransmitted SSU2 SessionConfirmed is answered with a
    fresh QuickAck.
  * J3: SAM STREAM CONNECT/ACCEPT work on a separate socket via `ID=`;
    SAM v3 datagram push model (`DATAGRAM RECEIVED` / `RAW RECEIVED`
    written asynchronously; the old RECEIVE commands are inert);
    `NAMING LOOKUP NAME=ME`.
  * J4: NTCP2 host mismatch terminates the session itself (reason 17,
    reference parity); `on_peer_router_info` stores RouterInfos from
    SessionConfirmed and data-phase RI blocks into the NetDB.
  * J5: BOB `getkeys`/`setkeys` round-trip the full the C++ reference `PrivateKeys`
    blob; dialect (`OK …`/`ERROR …`, `BOB 00.00.10` banner, `zap` =
    close) and a network `ping` (streaming ECHO round-trip).
  * J6: NetDB RI-admission gates; DatabaseSearchReply request registry
    (outstanding-request gate, self-skip, 5-attempt cap); reflood on token
    `0xFFFFFFFF`; excluded-peers parse/emit; reachability-aware GC;
    reseed when floodfills < 5; `netdb.*` stat properties.

- **Parity batch J7 (SSU2).** ACK ranges ported from the C++ reference `CreateAckBlock`
  (out-of-order ranges, golden vectors); session replacement terminates the
  superseded session with reason 22 and stale connIDs are tombstoned; path
  challenge: 72 s timeout → Termination (NORMAL_CLOSE), a valid response
  migrates the session (challenge-time budget `SSU2_MIN_PACKET_SIZE`,
  window 16); `FragmentAssembler` cleanup runs from the production tick
  (30 s); the send-side congestion window gates the send queue. Open
  residuals (Established-on-ack, SessionConfirmed version gate + RI →
  NetDB, token timings) are tracked in `docs/AUDIT_FULL_2026-10-01.md`.

- **Security audit `docs/AUDIT_FULL_2026-10-01.md` A1 closed:** the remote panic
  in `unwrap_router_garlic` is fixed — the self-framing `len` prefix is now
  validated before slicing (`len >= 32 + 16`, overflow-checked end) with
  regression tests for short length fields.

- **Security audit `docs/AUDIT_FULL_2026-10-01.md` A2 closed:** I2CP envelope
  gzip inflation is now capped at the protocol limit
  (`decode_i2cp_payload(buf, max_uncompressed)` — 3072 for streaming, 32768 for
  datagrams, matching the C++ reference `MAX_PACKET_SIZE`/`MAX_DATAGRAM_SIZE`), so a small
  compressed bomb can no longer expand into unbounded memory before the length
  check; covered by a real deflate-bomb test plus boundary tests.

- **Security audit `docs/AUDIT_FULL_2026-10-01.md` A3/A4 closed:** web console
  and I2PControl hardening — secrets are compared in constant time
  (`constant_time_eq`), the console rejects non-loopback `Host` headers with
  403 before auth and routing (DNS rebinding), `Access-Control-Allow-Origin: *`
  is no longer sent on `/api/*` or JSON-RPC responses, and I2PControl starts
  only with a non-empty auth token (the router config has no I2PControl fields
  yet, so the endpoint is off by default); covered by new unit tests.

- **SAM `STREAM FORWARD` implemented** (the C++ reference `SAMSocket::ProcessStreamForward` /
  The managed reference `SocketForwarder` parity): `ID=`, `HOST=` (numeric IP, defaults to the
  SAM client address), `PORT=` and `SILENT=` are honoured; every incoming I2P
  stream now opens a fresh TCP connection to the local receiver and the peer
  destination line is sent first unless `SILENT=true` — previously the command
  was an `STREAM STATUS RESULT=OK` stub that never forwarded.

- **I2CP client-identity hosting, step 1: `CreateLeaseSet2` intake.** A
  client-uploaded LS2 is parsed per the two reference implementations framing
  (`[sessionID:2][storeType:1][LS2][numKeys:1][(keyType:2, keyLen:2, key)*]`;
  The C++ reference, the managed reference) and
  accepted only when the LS2 signature verifies, its destination equals the
  session identity, the key count matches the lease set sections and every
  private key derives to the published section key (the C++ reference
  `SetECIESx25519EncryptionPrivateKey`, the reference source); the verified LS2
  and keys are then stored on the session. Rejections never mutate session
  state; LS1 uploads stay informational (legacy ElGamal container).
  Router-side hosting of the client keys is the next step (the router still
  hosts its own destination meanwhile — see the `i2cp.rs` comment).

- **NTCP2 ×4 (audit §3 closed, 2026-10-01).** Four the two reference implementations-parity fixes:
  a malformed block in the data phase no longer kills the session — valid
  blocks before it still process and the rest of the frame is skipped
  (`parse_blocks_lenient`; the C++ reference, the managed reference
  the reference source); a missing `router.version` counts as
  version 0 and is rejected with reason 17 for non-high-bandwidth peers
  (two reference sources); a missing NTCP2
  `s` option is S_MISMATCH(16) instead of the old identity-key fallback
  (the managed reference, the C++ reference);
  and a SessionCreated crypto failure marks the peer unreachable
  immediately via the new `TransportHooks::on_unreachable` (the C++ reference
  `SetUnreachable`, the reference source) instead of waiting for two
  consecutive dial failures.

- **I2P datagram transport** (the C++ reference parity): datagram1
  (proto 17, `[identity][signature][payload]`), datagram2 (proto 19,
  `[identity][flags][options][payload][signature]`, the C++ reference minimum 433),
  datagram3 (proto 20, ratchet-authenticated `[ident:32][flags][payload]`)
  and raw (proto 18) wire codecs plus a receiver registry (per-port +
  default receivers, raw kept separate) in `i2p-client::datagram`; router
  glue carries them in the I2CP envelope over the existing
  DataMessage/tunnel path and demuxes protocols 17/18/19/20 in the
  destination app loop. Enables:
  * **SAM DATAGRAM sessions** — `STYLE=DATAGRAM1/2/3` (+ `RAW`),
    DATAGRAM/RAW SEND over the router backend, DATAGRAM/RAW RECEIVE with
    The C++ reference reply formats (`DATAGRAM RECEIVED DESTINATION=… SIZE=…    FROM_PORT=… TO_PORT=…`, `RAW RECEIVED SIZE=…`); the previous
    `[dest_len:2][dest][data]` stub framing is gone.
  * **SOCKS5 UDP ASSOCIATE** — the managed reference `SOCKSUDPPort` parity: per-TCP
    relay UDP socket (BND reply), RFC 1928 datagram codec (FRAG ≠ 0 and
    non-domain addresses dropped), cached reply headers per
    `(destination, port)`, I2CP from-port = the relay port, association
    lifetime = the TCP control connection.

- Cleanup (duplication audit): removed the dead
  `i2p-crypto::pq_handshake` module and the dead `i2p-router::datagrams`
  `DatagramManager` stub; unified the protocol `MAX_DATAGRAM_SIZE`
  (32768, `i2p_client::datagram`) with SAM's client-facing
  `MAX_SAM_DATAGRAM_SIZE` documented against it.

- Parity fixes: the ratchet key rotation now fires at the C++ reference threshold
  (8192 tags, `ECIESX25519_TAGSET_MAX_NUM_TAGS`, was 4096) and the NetDB
  exploratory cadence below 2500 routers matches the C++ reference
  `HandleExploratoryTimer` (`(55 + rand%55)/2` = 27–54 s, was
  `(55 + rand%170)/2`).

- Parity batch G (NTCP2 / ratchet / NetDB / clients):
  * NTCP2 data-phase padding (`CreatePaddingBlock`: 6 %, 256-byte floor,
    randomized, always emitted) on I2NP/termination/RouterInfo frames; the
    responder now sends its RouterInfo right after establishment and both
    sides resend it every 25±25 min (piggybacked like the C++ reference
    `HandleNextFrameSent`; new `TransportHooks::local_router_info`). One
    shared accept loop with reserved-range refusal (loopback exempted) and
    one pending handshake per source IP; one dial in four uses the classic
    PQ downgrade.
  * Ratchet automatic payload padding per the C++ reference `GetNextPaddingSize`
    (1–16 B, none within 0–3 B of the 1912-byte optimum, 5 s-inactivity
    keep-alive).
  * NetDB: pending router-request cache (`REQUEST_CACHE_TIME` 49.5 s) with
    360–900 ms discovered-router pacing (no more 4-request cap); LeaseSet
    GC independent of the RouterInfo gates and 51 s early
    (`LEASE_ENDDATE_THRESHOLD`); NTCP2 address cost 3/14; **LS1 lease sets
    are now parsed and signature-verified** (`i2p-core::lease_set1`).
  * Clients: SOCKS5 unknown-ATYP replies with code 1 and UDP datagrams with
    non-zero RSV are dropped; `hosts.txt` duplicates are last-wins with the managed reference 516–616-char base64 gate.
  * `is_reserved_range` moved to `i2p-core::net` (shared by NTCP2/SSU2);
    `IdentityEx::verify` factors the signature dispatch shared by RouterInfo
  and LS1.

- Parity batch H (NTCP2 PQ variants / handshake bans / hop diversity):
  NTCP2 transport versions 3/4/5 = ML-KEM-512/768/1024 hybrid
  (`PqVariant`; config `ntcp2_version`, default 4, published as
  `pq=3|4|5` beside `v=2`; dials pick the strongest advertised variant
  with the C++ reference 1-in-4 classic downgrade; inbound selects the responder
  variant per `e1`/`ekem1` sizes and XKhfs name and rejects hybrid probes
  when classic). SessionConfirmed validation reworked to the C++ reference termination
  reasons (13 old/from-future, 15 signature/parse, 17 min-version
  < 0.9.58 for non-high-bandwidth) with a static-key-mismatch IP ban
  (`IpBanList`, TTL 1800 + rand(540) s, checked in the accept loop).
  Tunnel hop selection gained the C++ reference version gate, the first-hop
  subnet cap (3 per /24·/56) and the managed reference's /16 `DEFAULT_IP_RESTRICTION`
  mask plus port/family exclusion per chain; b33 RedDSA input covered by
  a regression test.

- Parity batch I (I2NP dedup alignment): removed the NTCP2 per-session
  256-entry dedup window (the C++ reference `NTCP2Session` has none — duplicates are
  filtered only at the router-level window, the managed reference `InNetMessagePool` /
  `MessageValidator` analogue) and added the missing the C++ reference SSU2
  per-session map (`SSU2_MAX_NUM_RECEIVED_I2NP_MSGIDS` 5000, 10 s entry
  cleanup, 20 s decay; `SpecSession::accept_i2np_msg_id` + transport
  drain gate, test `i2np_dedup_matches_reference`).

- Destinations: **MetaLeaseSet2 (store type 7)** — publication and client
  following.
  *Publishing*: config `meta_ls2_enabled` / `meta_ls2_targets` (comma
  separated destination addresses — full base64 identities, bare 32-byte
  hashes or `*.b32.i2p` names). When enabled, a hosted destination
  publishes a meta lease set whose entries point at those targets (cost
  30, entry expiry = publication lifetime) instead of a plain LS2; with
  `els2_enabled` the meta lease set is wrapped in an ELS2 (the managed reference
  `EncryptedLeaseSet` accepts a meta inner). Entries are signed by the
  publishing destination's real key; the plain LS2 stays in memory for
  local paths.
  *Following*: the send path follows plain meta stores from the NetDB —
  the best valid, non-revoked, lowest-cost entry is chosen
  (`MetaLeaseSet2::pick_target`, ≤ 3 hops) and the message is delivered to
  the sub-destination's lease set. Encrypted inner meta sets keep resolving
  through the b33 path. Entries pointing at the publishing destination
  itself are dropped (they would redirect clients in a loop), and the
  follow loop treats a self-referential store as a dead end. Meta entries
  must point at destinations that publish a classic lease set under their
  real hash — an ELS2-only sub-destination has no retrievable store there.

- Destinations: **Encrypted LeaseSet2 (ELS2)** — client resolution, DH/PSK
  client authorization, meta-LS2 inners, and publication for hosted
  destinations.
  *Resolution*: b33 names resolve end-to-end (`BlindedPublicKey` →
  store hash `SHA256(blinded sig type || blinded key)` → type-5
  DatabaseStore lookup → three-layer decrypt). The outer set is signed by
  the daily blinded key; the inner body is the **real** identity's LS2,
  self-signed by the real Ed25519 key (the C++ reference `LocalLeaseSet2::GetBuffer()`
  / the managed reference `EncryptedLeaseSet.sign()` parity) — both layers are verified.
  Meta (type 7) inners are supported: the resolver picks a valid,
  non-revoked sub-destination (lowest `(cost, hash)`) and follows its
  lease set.
  *Client authorization*: the managed reference `ClientAuthorizedLeaseSet` parity —
  DH mode (`ephemeral || subcredential`, cookie-bound per-client entries,
  `ELS2_XCA` HKDF) and PSK mode (`ELS2PSKA` HKDF). Keys come from
  `<data_dir>/b33_auth.json` (`None` / `dh` / `psk` forms, I2P or standard
  base64); the resolver only decrypts addresses it has keys for.
  *Publication*: `els2_enabled` / `els2_auth` / `els2_psk` /
  `els2_client_keys` config (restart required, web-console editable).
  With ELS2 enabled a hosted destination publishes a type-5 store to the
  floodfills closest to its store hash instead of a plain LS2 (the C++ reference
  `leaseSetType=5` semantics); the outer expiration is capped at the next
  midnight (blinding epoch), the inner LS2 carries
  `LS2_FLAG_PUBLISHED_ENCRYPTED`. The plain LS2 stays in memory so
  self-tests and in-process peers keep working. The log reports the b33
  address to hand out (`<b33>.b32.i2p`).

- Transports: **PQ hybrid handshakes (ML-KEM-768)** — the managed reference 0.9.69
  `ntcp2-hybrid` + 0.9.70 `ssu2-hybrid` parity, the C++ reference `SetVersion` semantics.
  *NTCP2*: `XKhfs` pattern
  (`Noise_XKhfsaesobfse+hs2+hs3_25519+MLKEM768_ChaChaPoly_SHA256`), MSB
  marker on plaintext X (Bob detects + clears it; the Noise hash and the
  `es` DH use the unmarked X), `e1` EK section (1184+16, n=0) in msg1,
  `ekem1` ciphertext (1088+16, n=0) before the msg2 options, address
  option `pq=4` (published addresses only), dialing gated on the peer's
  advertised `pq` (the managed reference `getNTCPVersion`).
  *SSU2*: long-header `ver` = 4 for SessionRequest/SessionCreated (Retry
  and TokenRequest echo the request version; HolePunch/PeerTest stay 2),
  `MixHash(bhash)` after the responder static key for PQ sessions, msg1
  payload `[X][e1 1200][blocks]` (n=0 → n=1), msg2 payload
  `[Y][ekem1 1104][blocks]` (n=0 → MixKey(ss) → n=0), address option
  `pq=4` with the MTU gate (>= 1318 IPv4 / >= 1338 IPv6), and a
  version-reason Retry (reason 20) with Alice falling back to classic
  when the path MTU is too small. New config `ntcp2_pq` / `ssu2_pq`
  (both default on, web-console editable).

- Streaming: **explicit connection states + per-state schedulers** (the managed reference
  `Scheduler*` parity, the C++ reference `eStreamStatus*` semantics). `StreamStatus` gains
  `Connecting` (outgoing SYN sent → first reply promotes to `Open`); graceful
  close now runs through `Closing`: the FIN goes out only after buffered data
  is flushed and acknowledged (immediate when idle), and the peer's FIN is
  answered in `Closed`. `tick()` is split into `scheduler_preconnect` /
  `scheduler_connecting` / `scheduler_connected_bulk` / `scheduler_closing` /
  `scheduler_closed` / `scheduler_dead` with shared ACK/resend timer helpers
  (deadline-based scheduled ACKs; unused `Closing` state is now live).
  ACK processing is a full the C++ reference `ProcessAck` port: NACKed packets stay in
  flight and are retransmitted immediately, RTT/jitter/slow/fast EWMA with RTO
  `rtt + 2·jitter + ack-interval`, delay-based window drop with
  drain-to-target, tail-loss RTO bump and choke clearing. Quick ACKs carry
  NACK lists (256 cap → choking), the `DELAY_REQUESTED` advertisement
  (60000 / 61000 / 65534 / 65535; 0 = immediate-ACK request, answered right
  away) and the receive-side pacing clamp. The send path enforces the
  congestion window (packets beyond it wait for ACKs; ACKs re-flush) and
  tracks the FIN for ACK/resend. New `StreamMetrics` snapshot (counters,
  window, RTTs, RTO, in-flight) logged on close completion.

- Client: **SOCKS proxy** (port of the C++ reference):
  SOCKS5 (no-auth, or the no-op user/password subnegotiation; CONNECT with
  domain-name destinations only — literal IPv4/IPv6 requests get REP 8, like
  The C++ reference without an upstream proxy) and SOCKS4a (`0.0.0.X` form; plain
  SOCKS4 with a real IPv4 is rejected with `0x5B`, hostnames capped at 255
  bytes). Replies follow the C++ reference: `0x5A` granted for 4a; v5 success for
  `.i2p` names is rewritten to the IPv4-zero form (`GenerateSOCKS5Response`
  "six HEX zeros"; oversized hosts clamped the same way). After the reply
  the connection is the same raw pump as the HTTP proxy's CONNECT path.
  Config `socks_proxy_enabled` / `socks_proxy_bind` / `socks_proxy_port`
  (default `127.0.0.1:4447`, off) + web console + restart list;
  `tools/socks_live_test.ps1` for the live rig.

- Router: **address book** — `hosts.txt` naming + subscriptions (the C++ reference
  `AddressBook` + the managed reference `HostsTxtNamingService`/addressbook-app subset).
  Files: `addressbook/hosts.txt` (authoritative) + `<data_dir>/hosts.txt`
  (the C++ reference layout) re-applied over `published.txt` (subscription merge output,
  regenerated on every refresh — local files are never baked in, so deleting
  a local name takes effect immediately); aliases (`name.i2p=other.i2p`,
  The managed reference "jump" links), `.i2p.alt` strip, `www.` fallback, `.b32.i2p` keys
  skipped (the C++ reference rule). Subscriptions: one URL per line in
  `addressbook/subscriptions.txt` or comma-separated config
  `addressbook_subscriptions`; fetched by a minimal eepget over the hosted
  destination's streaming stack (content-length / chunked / gzip decoding,
  ETag/Last-Modified conditional refresh, 120 s timeout, 2 MiB cap;
  newer-fetch-wins merge; 5-minute retry). Hot reload of local files
  (15 s watcher). Names resolve first in the shared lookup used by
  SAM / I2CP / BOB / HTTP proxy. Config `addressbook_enabled` (default
  true), `addressbook_update_hours` (12), `addressbook_subscriptions` —
  web console, live-tunable.

- Router: **bandwidth limiter + peer profile organizer**. `BandwidthLimiter`
  (the token-bucket kernel of the managed reference's `FIFOBandwidthLimiter`) paces every
  outbound message at the `send_i2np` choke point — sessions *and* tunnel
  cells — and accounts inbound traffic (config `bandwidth_in_kbps` /
  `bandwidth_out_kbps`, KBytes/s, 0 = unlimited, hot-appliable from the
  settings page; 5-minute stats log). `PeerProfiles` now tracks bytes both
  ways, a dial-RTT EWMA and RouterInfo `caps` (bandwidth class `K`..`X`,
  floodfill), and implements the managed reference `ProfileOrganizer` tiering: periodic
  `organize()` thresholds and the fast → high-capacity → not-failing
  `select_peers` fallback chain now order random tunnel hops.

- Crypto/Router: **hybrid ML-KEM-768 ratchet handshake** (proposal 169,
  Noise `IKhfselg2_25519+MLKEM768`): `ratchet_handshake` gains the hybrid
  New Session / New Session Reply forms (an ephemeral ML-KEM-768 EK/CT
  section between the `es` and `s` sections; the KEM secret is mixed after
  `MixHash(ct)` + `MixKey(ss)`, matching the managed reference's `MLKEMDHState`),
  `parse_new_session_auto` accepts both forms (hybrid first, classical
  fallback), and `SessionManager` tracks a per-peer hybrid flag
  (`set_peer_pq`). Destinations advertising crypto type 6 (identity key
  stays the plain 32-byte X25519 key — the managed reference `EncType` parity; the earlier
  32+1184 `crypto_key_len` was wrong) are marked automatically from their
  lease set; key files persist `crypto_type`; config `pq_ratchet` publishes
  the built-in echo peer as hybrid.

- SSU2 (spec): complete wire-compatible implementation — Noise_XKchaobfse
  handshake (Retry/token anti-DoS, fragmented SessionConfirmed), block-based
  data phase (I2NP + fragments), prompt ACKs, RTO retransmission (the C++ reference timings),
  out-of-session peer tests (msgs 1-7), relay tags/introducers, Charlie role
  and Alice-side introductions. Interop-verified live against the C++ reference.

- Router: built-in web console — status/tunnels/profiling plus a settings form
  that edits **all** config fields (`GET/POST /api/config`), persists to
  `config.json`, reports restart-required fields and hot-applies floodfill mode
  and the SSU2 engine knobs (`ssu2_idle_timeout_secs`,
  `ssu2_token_max_age_secs`, `ssu2_half_open_limit`).

- Router: floodfill metrics (`FloodfillStats`, 5-min report) and exploratory
  tuning (minimum batch 2 below 800 known routers); notify-driven RI
  republish.

- NetDB: RouterInfo introducer options round-trip (`ih{i}/itag{i}/iexp{i}`).

- SSU2 engine: immediate-ack request flag (on the 3rd+ transmission of a
  resend and on the last fragment of large messages) and random Padding
  blocks (the C++ reference `CreatePaddingBlock` bounds, repeated verbatim on resends).

- Crypto: ECIES-X25519-AEAD-Ratchet core (`i2p-crypto::ratchet`) —
  `DH_INITIALIZE`, session-tag and symmetric-key ratchets, Existing Session
  message encryption (tag + ChaCha20-Poly1305) with out-of-order delivery;
  plus `i2p-crypto::elligator` — Elligator2 encode/decode for Curve25519
  public keys (reference-compatible, random high-Y and top-bit masking).

- Crypto: ECIES-X25519-AEAD-Ratchet handshake (`i2p-crypto::ratchet_handshake`)
  — Noise `IKelg2+hs2` New Session / New Session Reply with bound and
  unbound sessions, `SessionReplyTags` reply tags, `Split()`-derived
  initial Existing Session ratchets (reference-compatible, protocol-name hash
  KAT; full NS→NSR→ES round-trip tested).

- Crypto: ECIES payload blocks + session layer (`ratchet_payload`,
  `ratchet_session`) — typed block framework (DateTime, NextKey, Ack, …)
  with ordering rules and wire KATs; DH (NextKey) ratchet with the spec's
  tag-set ID progression and the C++ reference block layout; Existing Session
  send/receive with automatic rekey at tag 4096 and previous-tag-set
  overlap.

- Crypto: ECIES session manager (`ratchet_manager`) — tag-first incoming
  classification (NSR / ES / New Session), per-peer sessions by static key,
  lazy New Session creation with DateTime, NSR pairing and unbound one-shot
  messages.

- Garlic: ECIES clove (type 11) delivery instructions — local / destination /
  router / tunnel with the C++ reference flag layout, clove build/parse with wire
  KATs, and ratchet message framing helpers for I2NP Garlic payloads
  (`[size:4 BE][NS/NSR/ES]`).

- Core: standard LeaseSet2 (`i2p-core::ls2`) — build/sign/parse/verify with
  properties, extra key sections and the C++ reference wire layout; `LocalDestination`
  (Ed25519 + X25519 keys, LS2 builder) and ECIES key extraction for remote
  destinations; signed LS2 verified through the gzipped DatabaseStore path.

- Client: destination lease rotation (`i2p-core::lease_manager`) and the
  destination context (`i2p-client::destination`) — outgoing tunnel-message
  planning with automatic lease-set attachment, inbound Garlic decryption
  with clove extraction and peer lease-set learning; end-to-end offline
  test (NS+LS2 → NSR → ES both ways).

- Router: hosted-destination wiring (`i2p-router::dest`) — framed-ratchet
  Garlic classification/decryption in both delivery paths, lease-set stores
  from DatabaseStore cloves into the NetDB, and outbound sends to remote
  leases through established tunnels; `destination_enabled` config (off by
  default).

- Client: persistent destination identity (JSON key file under the data
  dir) and app dispatch — DataMessage cloves reach a channel inbox;
  LS2 buffers fixed to exclude the leading store type byte (it lives in the
  DatabaseStore field and is prepended for signing), matching the NetDB
  and the C++ reference wire layout.

- Router: destination lease maintenance — leases from the router's inbound
  tunnels, signed-LS2 publication to the closest floodfills, and on-demand
  lease-set lookups (DatabaseLookup flag `0x04`) when sending to an
  unknown destination.

- Client: destination request/response API — peer reverse index (static key
  → destination hash), replies addressed via `peer_dest`, echo responder in
  the router and a periodic loopback self-test (`self-test ping sent` →
  `destination app message received` → `echo reply sent`).

- Router: external address detection now runs before the first RouterInfo and
  transport startup (UPnP, then v4/v6 public resolvers); a globally routable
  IPv6 address is published as a second NTCP2 address; late detection wakes
  the publisher for immediate republication.

- Router: introducer (Bob) relay role — per-session relay tags, RelayRequest
  → RelayIntro forwarding, RelayResponse relayed back to Alice (enabled when
  `advertise_direct` is set).

- Router: congestion-based tunnel-build rejection (the C++ reference retCode 30) driven by
  `max_transit_tunnels` (default 25000, editable in the web console);
  duplicate transit tunnel IDs are rejected instead of replacing the tunnel.

- Streaming: transport bridge over DataMessage cloves — `Outbox`-based
  packet path (streams queue raw packet bytes, the router drains and sends
  them through destination tunnels), incoming-stream creation on SYN with
  SYN-ACK replies, scheduled ACKs and a simplified RTO resend timer,
  app handles via `accept_incoming`/`create_outgoing_stream`. A loopback
  demo (stream ping → stream-level echo) verifies the bridge end-to-end.

- Crypto: ECIES session lifecycle — **Ack blocks** answer `AckRequest`
  blocks (the C++ reference pair format `(tag set ID, index)`, queued per received
  message and attached to the next outgoing payload after the garlic
  clove) with confirmation processing; outgoing `AckRequest`s follow the C++ reference policy (first eligible message, 33 s regular interval, 4 s retry,
  3 attempts). New Sessions are replay-filtered (identical bytes within
  60 s rejected; a fresh NS replaces a pending reply, but an established
  session ignores new New Sessions like the C++ reference). Session timers: 3 s New
  Session Reply response timer (`DestinationContext::due_session_responses`
  plus a 1 s router task), 15 s handshake/establish expiry, 90 s
  inactivity restart (120 s minimum age), 180 s previous-tag-set expiry,
  and unanswered-Ack-request cleanup (the C++ reference `CleanupUnconfirmedTags`).

- Client: lease selection is round-robin over the valid leases of a
  remote lease set (the C++ reference `LeaseSet::GetNextLease`) instead of always the
  latest-expiring one, so a single dead tunnel no longer pins every
  message to destinations.

- Router: dead-tunnel pruning (the C++ reference `TunnelPool::TestTunnels` semantics) — a
  failed tunnel liveness test marks both participant tunnels *suspect*
  (excluded from sends, lease candidates and paired builds until a test
  passes); the failed-test counter is no longer reset when removal is
  skipped (the reset had kept a dead "established" tunnel in service for an
  entire run). A second consecutive timeout removes the tunnel when another
  exists in that direction; the last tunnel is kept suspect and the pool
  builds a replacement (suspect builds are no longer counted as current). A
  successful test clears the suspect state. Tests:
  `suspect_tunnels_excluded_from_service`,
  `tunnel_test_sweep_marks_suspect_then_removes`,
  `tunnel_test_success_clears_suspect` (router 117 green); live-verified on
  a 2.5 h run — two-strike removals (8×) each followed by a replacement
  build, destination cycles regression-free.

- Router: SAM bridge now routes through the production destination pipeline
  — a new dynamic destination registry (`dest::DestinationRegistry`) is
  read by the transport hooks, the lease-set publisher, the session tick,
  the peer LS2 sync and the streaming flush loop
  (`spawn_streaming_loop`), so `SESSION CREATE` registers a live destination
  at runtime (inbound ratchet routing, LS2 publication, outbox flushing);
  `i2p_client::sam::SamBackend` + router `sam_host::SamHost` implement
  session allocation/destroy on connection close. `STREAM CONNECT` and
  `STREAM ACCEPT` switch to raw byte mode with bidirectional pumps (the C++ reference
  `ReceiveLine` semantics), `SESSION STATUS` returns the session
  destination, and `STREAM CONNECT` accepts full destinations or bare
  32-byte hash addresses. Verified live: SAM client → echo peer
  (`ECHO: sam ping`) and a two-session SAM↔SAM exchange
  (`accept ping` → `accept pong`).

- Client: I2CP bridge wired to the live destination pipeline. Fixed the
  framing (the server demanded a magic type byte and wrote one — real
  clients could never connect) to the C++ reference's `[type:1][length:4 BE][payload]`,
  added the real message types (SessionStatus 20, MessageStatus 22,
  MessagePayload 31) and the C++ reference-exact payload layouts (u16 session IDs,
  SendMessage `[sid:2][identity][len:4][data][nonce:4]`, SendMessageExpires
  trailing 8 bytes stripped, `RequestVariableLeaseSet` answered with the
  current LS2). New `I2cpBackend` trait + router `i2cp_host::I2cpHost`:
  sessions allocate a `LocalDestination`, register in the dynamic
  destination registry (inbound routing, LS2 publish, timers), get an
  immediate first publication, LS seeding from other hosted destinations
  and 25×3 s send retries with per-attempt lease-set refresh; inbound
  DataMessages are pushed as `MessagePayload` frames to the client socket.
  Verified live: `SESSION STATUS=1` → `MESSAGE STATUS=1` →
  `MESSAGE PAYLOAD: 'echo: i2cp ping'` → `DESTROY: status=0`.

- Client: BOB bridge wired to the live pipeline. New `BobBackend` trait +
  router `bob_host::BobHost`: `newkeys`/`setkeys` allocate a tunnel
  destination from the router (client key material round-trips through
  `getkeys` in BOB's `[x25519 secret][ed25519 secret]` layout), registered
  in the dynamic destination registry (routing, LS2 publish, seed, first
  publication immediately). `start` runs the C++ reference `BOBDestination` runtime:
  the IN side listens on `inhost:inport`, reads the destination address
  line per connection and bridges it to a new I2P stream; the OUT side
  forwards incoming I2P streams to `outhost:outport`. `stop`/`zap`/`quit`
  abort the runtime and unregister the destination. Verified live:
  `newkeys` → 524-char destination, `getkeys` → 88-char key blob,
  `start` → local TCP connection → address line → `ECHO: bob ping` from the
  remote stream echo. Full raw-byte pump shared with the SAM bridge.

- Client: plain HTTP proxy (`i2p_client::http_proxy`) — listens on
  `http_proxy_bind:http_proxy_port` (default 127.0.0.1:4444,
  `http_proxy_enabled`, web-console editable, restart required). `CONNECT
  host:port` answers `200 Connection established` and pumps raw bytes;
  absolute-URI `GET http://<dest>/path` rewrites the request line to origin
  form and forwards it inside a fresh I2P stream. Hosts resolve through the
  router name lookup, a full base64 destination or a bare 32-byte hash
  address. Cold-start streams can die before the SYN-ACK completes (observed
  live: `too many resend attempts, terminating stream sid=0`); the proxy
  retries absolute-URI requests up to 3 times on fresh streams while no
  response byte has been delivered (60 s first-response window per attempt);
  a reset stream also stops re-logging its termination every second
  (`i2p-streaming` tick guard). Unit tests: `split_host_port_variants`,
  `resolve_destination_accepts_full_destination_and_hash` (client 10 green).
  Live-verified — both modes passed end-to-end (204-byte python HTTP
  response through the I2P stream): absolute-URI `GET` (cold path ~57 s) and
  `CONNECT` → `200 Connection established` → `GET /` against a BOB HTTP
  tunnel (`HTTP PROXY TEST OK`).

- Core: lease-set family completion — **offline (transient) signing keys**
  (LS2 flag `0x0001`): section parse/verify with the expiry check, the
  two-step signature chain (destination key signs the transient key section,
  transient key signs the lease set) and `build_signed_ls2_offline`;
  **MetaLeaseSet2** (store type 7): entries (`hash/flags/cost/expires`),
  revocations and properties with parse/verify/build; **encrypted LeaseSet2**
  (`i2p-core::els2`, store type 5): blinded-key header, two ChaCha20 layers
  keyed by `ELS2_L1K`/`ELS2_L2K` HKDF outputs, DH (`ELS2_XCA`) and PSK
  (`ELS2PSKA`) per-client authorization with cookie matching, inner
  LS2/meta verification after decryption, and a full encrypt-and-sign build
  path (round-trip tested for no-auth, PSK and DH modes plus a meta inner).

- Core: blinded destination keys (`i2p-core::blinding`) — b33 address
  encode/decode (CRC-32 masked header, one- and two-byte signature-type
  forms), `credential`/`subcredential` derivation, date-based key blinding
  (the C++ reference `Ed25519::BlindPublicKey`/`BlindPrivateKey` math on
  curve25519-dalek), `store_hash` for the daily lease set, and RedDSA
  signing/verification with raw scalars (Ed25519-compatible verification).

- NetDB: LeaseSet stores (types 3/5/7) are now structurally parsed **and
  signature-verified** before insertion (the C++ reference `LeaseSet2` constructor
  semantics) — including the offline-key chain and the encrypted/meta
  layouts; tampered or malformed stores are skipped. LS1 handling unchanged.

- Router: destination-specific tunnel pools — every tunnel build now carries
  a pool identity (the hosted destination hash; the router's own pool uses
  the router ident hash, the C++ reference per-`LocalDestination` `TunnelPool`). Sends,
  lease candidates, established counts and preemptive rotation are
  pool-scoped: lease sets advertise **only the destination's own inbound
  tunnels** (never another destination's or the router's). Pools are
  registered and retained automatically for every registry entry (built-in
  destinations and runtime SAM/I2CP/BOB sessions); a fresh pool falls back
  to foreign-pool outbound tunnels for sending only until its own tunnels
  establish (leases never fall back), and lease-set publication is skipped
  while a pool has no inbound tunnels yet (avoids zero-lease withdrawals).
  Unit test `pools_are_isolated` (router 119); live-verified: three pools
  (exploratory + both hosted destinations) built their own 2+2 tunnels at
  startup, each destination publishes after its pool fills.

- SSU2: path MTU — `ssu2_mtu4`/`ssu2_mtu6` config (the C++ reference `ssu2.mtu4` /
  `ssu2.mtu6`, clamped to 1280..1500, web-console editable, restart
  required). Every session gets a per-datagram payload budget of
  `mtu − IP (20/40) − UDP (8) − 32` (the C++ reference
  `SSU2Session::AdjustMaxPayloadSize`), lowered to the peer's advertised
  `mtu` when the peer publishes a smaller one (dial path hint + the inbound
  SessionConfirmed RouterInfo; the `mtu` address option is parsed and
  published the same way the C++ reference does — only when below 1500). Fragmentation,
  padding, hole punches and peer-test datagrams all size by that budget;
  SessionConfirmed is capped to `min(mtu4, mtu6) − 64`. Verified live with
  `ssu2_mtu4=1400`: `payload4=1340`, sessions establish and ~1.5 KB tunnel
  builds fragment into 1340-byte datagrams and promote in under a second.

- Router: multi-destination hosting — hooks carry a list of hosted
  destinations and try each on inbound garlic (`handle_inbound_garlic_multi`);
  app messages carry their `local_dest`. With `destination_enabled` the
  router hosts a second "echo peer" destination (`echo.keys.json`) so the
  streaming demo runs a real two-destination exchange (distinct static keys
  → a full NS/NSR/ES ratchet both ways, which a single destination cannot do
  with itself); the two destinations exchange lease sets in-process.

- Streaming: packet header wire layout fixed to the two reference implementations format
  (**resend delay is 1 byte** of seconds, not 2 bytes) — all previous
  streaming packets were malformed on the wire; `Packet::as_bytes` added
  for exact-byte transport.

- Router: destination loopback self-test live-verified end-to-end through the
  real network (ping → own tunnels → NS decrypt in 0.8 s → DataMessage to the
  app inbox → echo reply delivered back as a New Session Reply). Publish/
  lookup now fall back to outbound-tunnel Router delivery when no live
  session to the floodfill exists (`send_i2np_to_router`). Destination-garlic
  decrypt failures are logged (`destination: inbound garlic handling
  failed`) instead of silently falling through; a skipped self-test ping
  retries after 30 s; echo replies are prefixed with `echo: ` and never
  re-answered, so the loopback exchange terminates after the NS/NSR rounds.

- Testing: parser property/mutation suites (deterministic, no external
  deps) — `i2p-core` (LS2 / meta-LS2 / ELS2+decrypt / RouterInfo / b33),
  `i2p-i2np` (I2NP decode + garlic clove), `i2p-streaming` (packet from_bytes)
  and `i2p-transport-ssu2` (header / data phase / SessionRequest), 12 tests
  total; libFuzzer targets added for `i2p-core` (ls2, meta_ls2, els2, b33,
  router_info) and `i2p-i2np` (msg_decode, garlic_clove), alongside the
  existing SSU2 fuzz crate.

- Router: dial-on-demand sessions (the C++ reference `Transports::SendMessage` →
  `Connect`) — `send_i2np_to_router` (lease-set publish/lookup to
  floodfills) requests an immediate dial when no live session exists; the
  session establisher wakes from its sleep (select on the request channel)
  and dials the peer ahead of the periodic scan and the batch limit. If the
  outbound-tunnel fallback is unavailable too, the message is queued per
  peer (30 s TTL, ≤8 per peer, the C++ reference send-queue semantics) and flushed into
  the session at registration.

- Core/Router: lease liveness hardening (fixes the live bug where the
  loopback self-test was stuck on `no valid lease for destination` for
  37+ minutes). Lease maintenance now advertises exactly the live pool
  tunnels (`LeaseManager::update_live`, the C++ reference
  `LeaseSetDestination::UpdateLeaseSet`): a failed inbound tunnel's lease
  disappears with the tunnel instead of lingering until its end date, and
  lease end dates are anchored to the tunnel's established time (the C++ reference
  `LocalLeaseSet2`: creation + `TUNNEL_EXPIRATION_TIMEOUT` −
  `TUNNEL_EXPIRATION_THRESHOLD`) so the set stays byte-stable between
  publications. Self-addressed sends re-adopt the latest published lease
  set instead of caching the first copy forever
  (`debug_tail1` evidence: leases expired, every self-test failed until
  restart).

- Client/Router: b33 (encrypted lease set) name resolution — `.b32.i2p`
  hostnames that carry a b33 blob are now resolved like the C++ reference
  (`LookupDest`): decode to a `BlindedPublicKey`, look up the daily store
  hash (`SHA256(sigtype || blinded key)`) at the floodfills, verify +
  decrypt the ELS2 and inject the inner standard LS2 into the NetDB under
  the inner destination hash, so every send path finds it as usual
  (`i2p-router::b33`, background resolution with 5 s NetDB polling, ≤3
  lookup rounds, 60 s window). Wired into all four client bridges through
  a shared lookup callback (`i2p_client::ResolvedDest`: full identity or
  bare hash — SAM / I2CP / BOB / HTTP proxy); plain `{52}.b32.i2p` hashes
  resolve synchronously. `BlindedPublicKey::from_b33` now strips the real
  `.b32.i2p` hostname suffix. Limits: client-authorized ELS2 (DH/PSK) and
  meta-LS2 inners are not resolvable yet (logged, documented); the first
  attempt on an unseen b33 name answers "not resolved" while the lookup
  runs (retry succeeds).

### Changed

- **Lease-set lookups ask for a direct reply by default** (2026-11-24). The
  reference-style reply tunnel delivered **30** local answers against 469 256 lookups
  over 11.8 h (0.006 %) and cost a 6 s grace wait on every cycle before the walk
  fell back to a direct reply anyway. Two paired comparisons — live149 vs
  live150 over the same 30-minute window (0 ok / 14 attempts vs **5 ok / 18**)
  and a paired 3-minute smoke run (0 ok, 3 failed sends vs **1 ok**, 1 failed
  send), each with `lookup: reply tunnel chosen` counting 1 vs 0 — point the
  same way, and the direct leg is strictly simpler. `I2P_LOOKUP_PRIVATE_REPLY=1`
  restores the old behaviour; a multi-hour unattended A/B is still the decisive
  test and is one command away (`tools/ab-lookup-reply.ps1`).

- **The stream RTO stays at the reference 9 s** (2026-11-22).
  `I2P_STREAM_INITIAL_RTO_MS` was added to test the opposite hypothesis (a
  shorter RTO retries sooner and should therefore win the race with a rotating
  lease) and the A/B rejected it outright: live147 with 4.5 s scored 0/17 with
  every failure at ~49.8 s, because the resend budget is 10 attempts — a 4.5 s
  RTO bounds the life of a connect at ~50 s and the late SYN-ACK no longer has
  time to arrive, while live145 with 9 s answered the very next attempt
  (818 ms). The variable stays as a diagnostic knob, with the general lesson
  recorded: raise the retransmission budget rather than cut the interval.

- **Manifests cleaned up with the Rust 1.100 Cargo lints** (2026-11-15). Cargo
  now reports dependencies that no target of a package uses, which exposed six
  dead entries — `bytes`/`thiserror` in `i2p-core`, `tokio`
  (`features = ["full"]`)/`i2p-i2np` in `i2p-streaming`, `i2p-config`/
  `i2p-netdb` in `i2p-client`, plus `thiserror` in `i2p-transport-ntcp2` and in
  `[workspace.dependencies]`. Removed; the whole workspace now checks and
  clippy-lints clean with no manifest warnings. `[workspace.package]`'s
  `edition`/`authors`/`license`/`repository` were also reported as unused
  because every crate wrote `edition = "2021"` literally — all ten crates now
  inherit them via `.workspace = true`, so the metadata has one source of
  truth.

- **Dependency cooldowns** (2026-11-15). `.cargo/config.toml` sets
  `global-min-publish-age = "3 days"`: a version published more recently than
  that is skipped during resolution, closing the window in which a
  compromised release is live but not yet reported. Override a single update
  with `CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE=allow`.

- **`tools/restart-live.ps1` takes a `-LogFilter` override** (2026-11-13). The
  quiet default (`info,i2p_router::profiles=debug,i2p_transport_ssu2=warn`)
  cannot show the ratchet/destination decisions, so every diagnosis meant
  editing the script. A run can now pass, for example,
  `-LogFilter 'info,i2p_router::dest=debug,i2p_crypto=debug,i2p_streaming=debug'`
  without touching the file; an empty value keeps the default.

- **The dial-on-demand queue holds 32 messages per peer instead of 8**
  (2026-11-13). Three producers share it — the RouterInfo publisher, the
  exploratory lookups and the tunnel pool's first-hop build requests — and the
  small cap made the last one fail with `tunnel build failed … first hop
  unreachable: no session and queue full` (live82, 13:22 onwards), each
  failure costing a pool slot. 32 × ~1.6 KB per peer is negligible, and the
  30 s TTL still bounds the queue.

- **Hop-count variance follows the reference per pool and direction** (W6.2,
  2026-11-13). One `tunnel_length_variance` value applied to all four cases,
  so client destination tunnels (the managed reference `DEFAULT_LENGTH_VARIANCE = 0`) and
  exploratory **outbound** tunnels (`DEFAULT_OB_EXPL_LENGTH_VARIANCE = 0`)
  were randomised by 1 hop while only the managed reference's exploratory inbound pool does
  that (`DEFAULT_IB_EXPL_LENGTH_VARIANCE = 1`). `TunnelPoolConfig` now carries
  `outbound_length_variance` and `inbound_length_variance`, the mappings
  default to the managed reference numbers, and the config field became a pure override
  (`None` = reference defaults; `Some(n)` still forces `n` everywhere, which
  is what an existing `config.json` with `"tunnel_length_variance": 1` keeps
  doing). The console shows `hops ±N` per direction and edits still apply
  live.

- **Data-phase AEAD objects are derived once per session** (audit triage
  2026-10-30, T1/T2). SSU2 `SpecSession` caches `send_cipher`/`recv_cipher`, and
  the send ticket carries a clone instead of the raw key, so the ChaCha20 key
  schedule no longer runs twice per datagram; NTCP2 builds both ciphers once in
  `run_session_io`. Hot paths use `data_phase::send_data_with_cipher` /
  `process_data_with_cipher`; the key-taking wrappers remain for tests.

- **SSU2 receive buffers are recycled** (T3): a bounded 64-entry pool returns
  each datagram `Vec<u8>` from the worker instead of allocating one per packet.

- **SSU2 send takes two shard locks instead of three, and no longer clones the
  plaintext** (T4): `max_payload`, padding, payload build and packet-number
  reservation happen under a single lock (the third lock — the RTO table — can
  only be taken after `send_to`); the plaintext then moves into the table after
  encryption.

- **Our RouterInfo is only copied for handshake datagrams** (T5):
  `own_ri_bytes().to_vec()` used to run for every inbound datagram, established
  data packets included.

- **SSU2 → router events and inbound dispatch are bounded** (T6/T7). The SSU2
  event channel is 256 deep with `try_send` + `inbound_dropped()` counting, and
  a full `Hooks` lane now drops the message instead of spawning a blocking
  sender task (which re-introduced the unbounded queue the lanes exist to
  prevent).

- **Transit tunnel cells are forwarded with one allocation** (T8):
  `LayerCipher::encrypt_prefixed` applies the layer and writes
  `[tunnel_id:4][block:1024]` in a single buffer; the former path transformed
  into one 1024-byte buffer and re-encoded `TunnelDataMsg` into a second
  1028-byte one.

- **Release profile tuned**: `opt-level = 3`, `lto = "thin"`,
  `codegen-units = 1`, `strip = "symbols"` (T11).

- **Floodfill per-message chatter is DEBUG now** (live94, 73 h): `updated
  RouterInfo from DatabaseStore` (478 k lines), `stored LeaseSet from
  DatabaseStore` (147 k), `ShortTunnelBuild unwrapped from router garlic`
  (302 k) and the second of the two `next hop unknown` lines. `/api/status`
  keeps the aggregate visible.

- **Default bandwidth limits now match the managed reference** (`i2np.bandwidth.inbound/
  outboundKBytesPerSecond` 300 / 60 KB/s instead of "unlimited"): the
  outbound pacer in `send_i2np` was inert at 0, which left
  `max_transit_tunnels` as the only limit. The published caps class does not
  change (`bandwidth_class(300, 60)` is still `L`; floodfills still fold to
  `O`). `bandwidth_in_kbps`/`bandwidth_out_kbps: 0` in the config still means
  unlimited. `max_transit_tunnels` default 5000 → 2000 and
  `session_dial_cap` 700 → 300 (a client-sized pool; raise them for a
  floodfill).

- **Bandwidth limiter serves requests in arrival order**: `Direction::acquire`
  now holds a FIFO turnstile across the wait (the managed reference `FIFOBandwidthLimiter`), so
  1 KB `TunnelData` charges no longer overtake queued multi-KB messages, and
  the charge is the full message size (the old `n.min(rate)` silently
  under-charged anything above one second of traffic).

- **Adaptive streaming wakeup** (perf audit P-02). The streaming loop wakes
  every 5 ms while the outbox is non-empty and every 50 ms when idle
  (`Stream::has_pending_outbound()` before and after each flush) instead of a
  flat 50 ms; the HTTP-proxy/SAM/BOB `pump_stream` loops use one fixed
  `interval(20 ms)` outside `select!` (the previous per-branch `sleep` restarted
  on every event and could starve its own timer) and exit as soon as the tunnel
  reaches a terminal state.

- **Tier-ranked tunnel hops** (perf audit P-03). `select_peers_for_tunnel` now
  builds hops 2..n from a single ranked pass over active sessions plus
  `random_peers(needed * 4)`, runs `ProfileManager::select_peers`
  (Fast/High-Capacity tiers) over the filtered candidates, and re-checks
  `hop_acceptable` per hop. Previously the tier logic was only consulted when
  there were fewer active peers than hops, and hops came from a shuffled list.

- **NTCP2 output batching and `TCP_NODELAY`** (perf audit P-08). The outbound
  loop packs up to 8 I2NP blocks per wakeup into `MAX_UNENCRYPTED_FRAME`-sized
  frames (one padding block and AEAD tag per frame), and `TCP_NODELAY` is set
  on every NTCP2 socket.

- Core: `is_globally_routable_host` hardened for IPv6 (rejects link-local,
  ULA, multicast and v4-mapped hosts) and made public; +2 tests.

- Windows: portable release builds with a static C runtime
  (`-C target-feature=+crt-static`) run without the VC++ Redistributable;
  `certs/reseed` must accompany the executable (documented in README).

- Config: removed 18 orphaned prototype SSU2 fields (`ssu2_nat_*`,
  `ssu2_path_*`, `ssu2_hs_amp_*`, `ssu2_pt_*`, `ssu2_bloom_*`); the live knobs
  are idle timeout / token age / half-open limit. Old `config.json` files load
  unchanged (`#[serde(default)]`; unknown fields are ignored).

- Cleanup: excised ~3.3k lines of disabled prototype code from the SSU2 crate
  (legacy modules and retired test suites), removed duplicated log/script
  artifacts, moved vector generators to `tools/`; all code comments are
  English-only.

### Removed

- SSU2 prototype pipeline: custom headers/streams/congestion control/path
  manager/bloom replay, plus their docs (`ACTIVE_PATH.md`, `PATH_MANAGER.md`,
  `BLOOM_TODO.md`).

### Fixed

- **Destinations that publish an encrypted lease set can now be resolved**
  (2026-11-24, live151 post-mortem). A destination with an encrypted lease set
  has nothing stored under its own hash: the set lives at the daily **blinded**
  store hash and has to be decrypted before use. The name resolver returned the
  plain identity, so every lookup ran against a key that cannot hold the set:
  `zzz.i2p` and `stats.i2p` never once had a lease set in a 2.7 h run (0/60 each,
  with `lease set lookup hopped` reaching the walk cap every cycle) while the
  plain-LS destination `i2p-projekt.i2p` resolved 53 %. The send path now marks a
  destination whose plain lookup missed (`RouterContext::note_blinded_candidate`,
  bounded), and the resolver uses that mark to try the existing b33 path —
  `BlindedPublicKey::from_identity` → `B33Resolver::resolve_cached`, which
  fetches, decrypts and injects the inner lease set. Plain destinations never
  pay the extra lookup. All the cryptography was already in place
  (`i2p_core::els2`, `i2p_core::blinding`); only the routing was missing. Test
  `blinded_candidates_are_marked_and_cleared`.

- **An exhausted lease-set walk no longer eats a blocking send's attempt**
  (2026-11-24). When a walk ages past `LS_REQUEST_MAX_AGE_MS` (45 s) or past
  `LS_MAX_FLOODFILLS` (12 hops), `lease_set_lookup_step` drops its record and
  answers `None`; the following call would open a fresh cycle, but the send
  path returned immediately with `lookup sent to 0 floodfills` and the SYN
  kept resending into nothing until its 99 s budget ran out. The send now asks
  once more in the same call, so an exhausted cycle hands off to a fresh one
  instead of costing a whole attempt. Pacing still returns 0. Test
  `exhausted_lease_set_walk_hands_off_to_a_fresh_cycle`.

- **One stuck stream could flood the log by itself** (2026-11-23, live148
  post-mortem). `send_quick_ack` logged "scheduled ACK fired late" *before* the
  early returns, and those returns (nothing received yet, pacing budget
  refused) left `is_ack_send_scheduled` armed with a deadline in the past. The
  50 ms tick loop then produced one line per tick, forever: **2 681 257** of the
  2 689 802 late-ACK lines in a 35 h run came from a single stream id, spread
  over 32 h. The flag is now consumed when the ACK path runs, and the
  diagnostic moved to the point where an ACK is really emitted, so it still
  measures a starved scheduler and no longer measures a stale bit. Test
  `a_stale_scheduled_ack_is_consumed_once`.

- **Database messages bundled in router garlic were dropped** (2026-11-23,
  live148). `handle_router_garlic` recognised only `ShortTunnelBuild` (25) and
  `ShortTunnelBuildReply` (26); every other clove type fell into the catch-all
  log line. Peers bundle DatabaseLookup/DatabaseStore/DatabaseSearchReply into
  a router garlic when they have more than one message for us, so in 35 h
  **968 145** cloves — mostly lookups addressed to this floodfill — were
  discarded without an answer or even a counter movement. Clove types 1/2/3 now
  go through the same handlers as a top-level message (the C++ reference `HandlePayload` →
  `HandleI2NPMessage` per clove); a lookup clove without a peer (delivered
  through one of our own tunnels) is dropped, matching the top-level rule. Test
  `database_lookup_garlic_clove_is_dispatched`.

- **A full system drive killed a 35 h run** (2026-11-23). Packet-level DEBUG
  wrote 7.3 GB into `%TEMP%`, C: reached 0 GB free and the router stopped
  logging at 16:51 with `inbound lane closed`. `tools/restart-live.ps1` now
  prunes any single stale log over 1 GB, refuses to start below 2 GB free, and
  starts `tools/log-watch.ps1` detached: it stops the router at
  `-MaxLogMB` (default 4 GB) or below 2 GB free and writes the reason into
  `<log>.guard`, so the next run has a clean stopping point instead of a dead
  disk.

- **Dead tunnel tests used to kill healthy tunnels** (2026-11-17, live122
  post-mortem). A timed-out test incremented the failure counter of **both**
  legs of the pair, so one unresponsive peer failed every tunnel it was tested
  with: 6.7 h of live traffic produced 1 909 timeouts, **1 170 tunnel
  removals** (24 per 10 min) and client pools stuck at `out=0/10` with 10
  builds pending, which is why the remote canary only worked 6 of 35 times.
  An **outbound** tunnel now takes only one strike per partner
  (`test_fail_partners`) and is failed after failing with
  `TEST_FAILURES_TO_FAIL` (2) different inbounds; the inbound leg keeps
  counting every strike, so a gateway that accepted a build and then stopped
  forwarding dies fast. An inbound with `received_msgs == 0` two minutes
  after a failed test is dropped as well (`DEAD_INBOUND_MIN_AGE_MS`).
  Covered by `tunnel_test_sweep_marks_suspect_then_removes`. Live check
  (live124, 11 min after restart): tests 461 ok / 76 timeout (86 %), client
  pools back to `out=13/10` and `out=18/10`, `in=28`, 39 removals, `ERROR` 0 —
  the remote canary still reports `no response` for `stats.i2p`, which is the
  separate A1 reply-path bug.

- **Lease-set lookups no longer reveal which router asks for which name**
  > **Live status (2026-11-16, live112–live118): regression.** The tunnel sends
  > are confirmed (live115: 62 cells, 0 fallbacks), but **no answer was ever
  > observed**: `stored LeaseSet` = 0, `DatabaseSearchReply processed` = 0, and
  > the remote canary failed 11/11 over the 2 h run — name resolution stopped
  > working with this change. The walk therefore switches to a direct reply
  > after a 20 s grace period (`REPLY_TUNNEL_GRACE_MS`), which restores
  > answers (`DatabaseSearchReply processed` on live120); the reply-path bug
  > itself is the top open item in `docs/PLAN_W1_W9.md` (A1).
  > **Root cause found and fixed (2026-11-19).** The floodfill *was* answering:
  > it wraps the answer in a `TunnelGateway` for our inbound tunnel's gateway,
  > so the reply reaches us as a **local** delivery at the tunnel endpoint —
  > and the local-delivery dispatcher (`dispatch_local_i2np`) dropped every
  > `DatabaseSearchReply` with a debug line ("no peer to re-query"). A miss
  > therefore never advanced the lease-set walk, every walk sat out its 20 s
  > grace and fell back to a direct reply, and the privacy feature never
  > worked in practice. The reply is now routed through
  > `handle_database_search_reply` like a direct one (the pending-request gate
  > is unchanged, so unsolicited or replayed replies stay harmless); locally
  > delivered `DatabaseStore` messages no longer credit an all-zero peer
  > profile. The reply tunnel is also taken from the **router pool only**
  > (`inbound_leases(own_hash)`, the C++ reference `m_Pools[0]->GetNextInboundTunnel()`)
  > instead of any pool, which is the C++ reference rule and avoids the
  > cross-destination linkability the outbound build already handles (C-02),
  > and a **floodfill gateway wins** over a newer tunnel
  > (`pick_reply_lease`): the responder must be able to route a
  > `TunnelGateway` to that hash, and every router knows the floodfills.
  > Test: `local_delivery_search_reply_drives_the_lease_set_walk`,
  > `reply_lease_prefers_a_floodfill_gateway`.
  > **Live check (2026-11-19):** live129 stored lease sets again on the direct
  > path (`stored LeaseSet` = 2) and shows a well-formed reply tuple, but a
  > 2.5 h live132 run (984 direct `DatabaseSearchReply`, 13/13 canary
  > timeouts at 99 s, tunnel tests 6 423 ok / 802 timeout = 89 %) produced
  > **0** `DatabaseSearchReply processed via local delivery` — the responder
  > still does not answer into our inbound tunnel, so the remaining work is on
  > the gateway/responder leg.
  > **Floodfill gateway tested (2026-11-20, live134, 4 h 33 min):**
  > `reply tunnel picked` = 2 227 with **floodfill=true in 1 996 (90 %)**,
  > yet still **0** local deliveries — neither `DatabaseSearchReply` nor
  > `DatabaseStore` (all 9 948 stores came from peers). A reachable,
  > well-known gateway is therefore not the missing piece. Diagnostic split
  > added: `I2P_LOOKUP_TUNNEL_DIRECT_REPLY=1` sends the lookup through our
  > outbound tunnel but asks for a **direct** reply, which separates "the
  > request never reaches the floodfill" from "the reply never comes back
  > through our tunnel".

  (2026-11-16, audit P0 privacy). `advance_lease_set_lookup` sent
  `DatabaseLookup` over a direct transport session and asked for the answer to
  come straight back to our router hash, so the floodfill — and anyone watching
  that session — learned which router was resolving which destination. The walk
  now picks one of our established **inbound** tunnels and asks for the reply
  through it (`reply_ident` = the tunnel's gateway, `reply_tunnel_id` set, the C++ reference
  `SendNextLeaseSetRequest` → `CreateRouterInfoDatabaseLookupMsg(key,
  replyTunnel->GetNextIdentHash(), replyTunnelID, …)`), and
  `send_i2np_to_router_via_tunnel` carries the request over an outbound tunnel
  with router delivery instead of a direct session. The answer arrives as a
  `TunnelGateway` in our own inbound tunnel. While no tunnel exists yet the
  direct path is used and the fact is logged at debug, so a fresh router can
  still resolve names.

- **A lookup reply is now accepted on non-floodfill routers**
  (2026-11-16). `handle_database_store` ignored *every* lease-set store unless
  this router was configured as a floodfill, which also threw away the answer
  to our own lookup — a plain router could never resolve a name. Pending
  lease-set requests are exempt (the C++ reference `HandleDatabaseStoreMsg` → `IsRequested`);
  the destination-key check still applies, so the exemption is not a poisoning
  channel (`lease_set_reply_to_own_lookup_accepted_without_floodfill`,
  `lease_set_reply_under_foreign_key_still_rejected`).

- **NetDB poisoning via a lease set under a foreign key** (2026-11-16, audit
  critical). `store_leaseset` verified the lease set's own signature but never
  compared the `DatabaseStore` key with the payload: any peer could send a
  validly signed LS2 for its *own* destination under a victim's hash, and a
  floodfill would store it and reflood it to the closest peers. The key is now
  derived from the document itself (`leaseset_meta`): `IdentHash` for
  LS1/LS2/MetaLS2 and `SHA256(blinded sig type || blinded key)` for ELS2
  (`i2p_core::blinding::store_hash_for`), matching the managed reference
  (`key.equals(leaseSet.getHash())`) and the C++ reference `AddLeaseSet`. A mismatch is
  rejected with a warning and is never reflooded. Covered by
  `leaseset_foreign_key_rejected`.

- **Exploratory lookups were answered twice** (2026-11-16). The
  `LT_EXPLORATORY` branch of `handle_database_lookup` sent its
  `DatabaseSearchReply` with the non-floodfill candidates and then fell through
  to the miss path, which sent a *second*, contradictory reply with the three
  closest floodfills for the same key — doubling the traffic and derailing the
  asker's Kademlia walk (the C++ reference returns right after the exploratory reply). The
  reply is now counted at the single send choke point
  (`FloodfillStats::lookups_replies_sent`, reported in the 5-minute floodfill
  stats), so "one lookup ⇒ one reply" is measurable on a live node
  (`exploratory_lookup_answered_exactly_once`,
  `exploratory_lookup_ignored_by_non_floodfill`).

- **Ratchet reverse key accepted low-order points** (2026-11-16). The forward
  path used `x25519_agree_checked` (rejecting the all-zero shared secret) while
  `handle_reverse_key` used the raw DH, so a peer could force the outgoing
  chain onto a publicly known root key by replying with a low-order point.

- **Transit deliveries were dropped when the next hop had no session**
  (2026-11-16). The OBEP path of `deliver_messages` called `send_i2np`
  directly, so a next-hop gateway without a live NTCP2/SSU2 session meant the
  cell was discarded (`no session for peer`). It now goes through
  `send_with_dial` (dial on demand + queue flushed on registration), and a
  delivery addressed to this router is delivered locally instead of looking for
  a session to ourselves. This is the same failure mode measured on the live
  path: 1 of 8 and 0 of 14 stream SYNs reaching a hosted destination.

- **Hop selection put the peers the ranking rejected straight back**
  (2026-11-16). `select_peers_for_tunnel` appended *every* unranked candidate
  after the ranked order, so peers that failed builds or were flagged bad came
  back into tunnels regardless of the profile ranking. Only non-bad candidates
  are appended now, so a thin profile set still cannot shorten the chain.

- **Unbounded tables reachable from the network** (2026-11-16). The SSU2
  retry-token table is capped (`MAX_INCOMING_TOKENS`, expired entries first,
  then the soonest-expiring one) and `FragmentAssembler::incomplete` is capped
  at 64 messages (`MAX_INCOMPLETE_MESSAGES`), matching the existing
  `out_of_sequence` bound; both were only pruned periodically, so a flood of
  first fragments or token-less datagrams grew them without limit.

- **I2PControl: partial reads and no browser-origin checks** (2026-11-16). The
  endpoint read the request with a single `read()` into a 4 KiB buffer, so a
  JSON-RPC body arriving in a second segment produced `Parse error`, and it
  accepted any origin. `read_http_request` now reads headers up to the blank
  line plus `Content-Length` body bytes (64 KiB cap, 10 s timeouts), and while
  the endpoint is bound to loopback it rejects a foreign `Host`
  (DNS rebinding), a cross-site `Origin`/`Sec-Fetch-Site`, and non-JSON bodies
  — the same checks the web console already applied. `RouterManager` can stop
  the router, and `auth_token` defaults to empty.

- **`Referer` leaked the previous site to the target eepsite**
  (2026-11-16). The C++ reference (PR i2p #1862) forwards a `Referer` only when it matches
  the requested schema/host/port; the proxy forwarded it unconditionally, so a
  destination learned which site (including clearnet pages) the user came
  from. Same-site referers are still forwarded (many sites need them).

- **Tunnel build requests were never checked for age** (2026-11-16). The
  528-byte ECIES `BuildRequestRecord` carries its creation time in minutes at
  offset 156, and both `handle_tunnel_build` and `handle_short_tunnel_build`
  decoded it without looking at it — a recorded request could be replayed days
  later and still create a hop. Requests older than 8 minutes or more than
  5 minutes in the future are now dropped with a warning (`request_time_minutes
  * 60`, the C++ reference `MAX_REQUEST_AGE_ECIES` / `MAX_REQUEST_FUTURE`), covered by
  `build_request_time_window_matches_reference`.

- **`TunnelData` accepted duplicate IVs** (2026-11-16). Tunnel-layer AES uses
  the 16-byte IV from the cell, so replaying a captured cell injected the same
  plaintext again. `process_incoming_tunnel_data` now checks every IV against
  a 30 s / 4096-entry window (`IvReplayWindow`) and drops the duplicate
  (`duplicate_iv_detected_within_window_only`, `iv_window_is_capped`).

- **Hop selection could put two routers of one family in a tunnel**
  (2026-11-16). `select_peers_for_tunnel` now tracks the normalised `family`
  option (`family_key`) of the chosen hops and skips peers from a family that
  is already in the chain, matching the managed reference `SelectionCollector`.

- **Peer profiles were lost on every restart** (2026-11-16). Reliability,
  latency, bandwidth class, lookup EWMA and the "bad peer" flags lived only in
  memory, so each restart reset the ranking and re-tried peers that had just
  timed out. `PeerProfiles::save_to`/`load_from` persist the peers with real
  history to `peerProfiles.json` (atomic tmp+rename), written every two
  minutes and read at startup; time-stamped penalties keep their absolute
  times, so `is_bad` still decays by elapsed time instead of pinning a peer.

- **SAM `STREAM FORWARD` accepted any host** (2026-11-16). The command opened a
  TCP connection to whatever `HOST`/`PORT` the session asked for, making the
  router a general-purpose proxy for the internet from the SAM port.
  `forward_target_allowed` now restricts the target to loopback, RFC1918,
  CGNAT, link-local and ULA addresses (IPv4-mapped forms included) unless
  `I2P_SAM_FORWARD_ALLOW_REMOTE` is set; a refused target answers `HOST must be
  a local or private address` (`stream_forward_targets_are_local_only`).

- **Streaming packets are requeued, not dropped, while the peer's lease set is
  being looked up** (2026-11-15). `flush_outbound` encoded the outbox into
  garlics and discarded a batch whenever `send_blocks_to_destination` returned
  `lease set unknown`; the stream's own resend budget (10 attempts) then paid
  for a lookup it cannot influence, so a cold stream died before the lease set
  arrived even though the destination was reachable. live107 lost three SYNs
  and about 20 s on *every* first fetch (`batched outbound send failed …
  lease set unknown`), and live106 failed a 1 MiB fetch after 14 sends and 0
  arrivals. Failed batches now go back to the front of the outbox
  (`StreamingDestination::requeue_outbound`) and are retried, capped at 256
  packets. Each retry issues a fresh `DatabaseLookup`, so retries back off
  (1 s doubling to 8 s, cleared by `note_outbound_sent` once a send really
  goes out): live108 hammered 196 lookups in a minute before the backoff,
  live109 makes 7–12.

- **W10.3 closed: a hosted destination's lease set is resolvable from another
  router** (2026-11-15). The two negative measurements in
  `docs/VERIFY_2026-11-15_W6_W10.md` §3a were tooling artifacts, not router
  defects. The second one was a hand-written b32 label of **51** characters:
  the generator grouped the 256 hash bits into five-bit symbols and dropped the
  final partial group instead of zero-padding it, so `parse_b32_name` rejected
  the name and the proxy answered `destination not resolvable` after 1 ms —
  no lookup was ever attempted. With the corrected 52-character label, a second
  router asks two of the three floodfills our publication targeted
  (`intersection=2`), sends streaming messages to the destination hash, and the
  echo destination answers (round trip observed on the other hosted
  destination). Each publication token now also draws three
  `DatabaseStore delivery confirmed` lines from three *distinct* peers within
  0.2–1.3 s, and a lease set the network accepted matches ours byte for byte in
  layout. `tools/w10_probe.ps1` now derives the label from `-Hash`, asserts the
  52-character length and prints the resolution evidence.

- **A SAM session no longer leaks when its control socket is reset**
  (2026-11-15). `handle_sam_connection` cleaned up only after its read loop
  ended normally: a hard I/O error took the `return Err` path and skipped
  `destroy_session`, so the destination stayed registered in the router. The
  next `SESSION CREATE` with the same `ID` was then rejected with
  `DUPLICATED_ID` for the lifetime of the router — observed when a test
  harness killed its SAM server with `Stop-Process` and the re-run could not
  recreate session `w34srv`. Both read-error arms now log, set `eof` and break
  out of the loop, which runs the same cleanup as a clean disconnect.

- **A b33 site is reachable on the first request** (2026-11-15). A
  `{52 chars}.b32.i2p` blinded name has no local mapping: the lookup callback
  starts the background resolution ([`crate::b33`]) and answers `None` until
  the encrypted lease set has been fetched and decrypted, so the HTTP proxy
  answered the client with `HTTP/1.1 500 Proxy Error` / "host not found" on
  the first attempt every time (live96: the resolution finished 0.4 s later
  and the second request would have worked). `resolve_destination_wait` now
  polls the callback for up to 10 s **only** for names the callback can
  resolve asynchronously (a plain unknown name still fails instantly), and
  both the HTTP proxy and the SOCKS handlers use it. Verified live: the first
  request now logs `b33: resolved … target=c37ad0c3…` and proceeds to the
  stream instead of erroring.

- **A UTF-8 BOM in `config.json` no longer aborts startup** (2026-11-15).
  `Config::load_or_create` parses the file as-is, and serde_json reports a
  leading BOM as `expected value at line 1 column 1`, so a config written by
  a Windows editor or by PowerShell 5.1 `Set-Content -Encoding utf8` killed
  the daemon before it logged anything but the banner (live89: a three-line
  log, `Error: expected value at line 1 column 1` on stderr). The loader now
  strips a single leading BOM before parsing; the file is left untouched.

- **`.b32.i2p` names resolve through the proxies** (2026-11-15). A b32 label
  *is* the destination hash in base32, so no address-book entry is needed
  (the C++ reference `ClientContext::ResolveI2PHost` → `Base32ToHash`), but
  `resolve_destination` only accepted an address-book hit, a base64
  destination or a bare 32-byte hash — a valid b32 address therefore had no
  way in and the proxies answered with the "Remote host not found in the
  router's addressbook" page and jump-service links. Both HTTP and SOCKS
  (and datagram addressing, which shares the resolver) now decode the label;
  a blinded (b33) label yields the blinded hash, which is the key its
  lease-set lookup uses. Verified live: `GET /` to our echo destination by
  `yn5nbq4v7qi4zduwpwrzjkel3win32bhha74enjxsz2eqfgnp3xa.b32.i2p` returns the
  echoed request through the tunnels (`tools/b32_live_test.ps1`, 105 bytes).

- **Exploratory lookups now reach the floodfills, so a cold NetDB grows**
  (2026-11-13). Every lookup was routed through the exploratory tunnel with a
  reply tunnel (the C++ reference `CreateRequestMessage(floodfill, inbound)`) and **not one
  was answered**: live79 sent 15 lookups and processed 0
  `DatabaseSearchReply`, while `RequestRouter` requests — which go out
  directly — did get replies. The NetDB therefore crawled at ~1 RouterInfo/min
  (124 → 135 in 12 min) and never snowballed after a purge. Lookups are now
  sent **directly**, and when there is no session with the chosen floodfill
  the message is queued and the establisher dials it (the C++ reference
  `Transports::SendMessage` dials on demand; our `send_i2np` returns
  "no session" instead, which is why the tunnel detour existed). The lookup
  goes first — the RouterInfo store that the C++ reference attaches to every exploratory
  send only follows when a session already exists, otherwise the failed store
  aborted the attempt before the queue was reached. Measured on live81: the
  first round queued 5 lookups (`sent=0 attempts=5 queued=5`), the first
  `DatabaseSearchReply` arrived within 83 s and the NetDB was 167 and
  climbing (from 134). The tunnel reply path itself remains an open question,
  recorded in `task_progress.md` доп.48.

- **Tunnel-test state changes no longer triple the warning count** (2026-11-13).
  One failed test logged up to three WARNs — `tunnel test timed out` plus a
  `first strike; marked suspect` line for each of the pair's two builds —
  where the C++ reference logs exactly one (`TunnelPool::TestTunnels` →
  `LogPrint(eLogWarning, "Tunnels: Test of tunnel N failed")`). live77
  produced 6 701 of those in 22.5 h, the largest single WARN source. The
  detailed line (with hop/version fields) stays at WARN; the per-build state
  transitions moved to `debug` (`first strike`) and `info` (`removed` /
  `remains suspect`).

- **The RouterInfo publisher delivers through a dial instead of dropping the
  store** (2026-11-11). `send_i2np` needs a live session; the publisher
  ignored its error and then waited the full 1600 ms confirmation timeout per
  target, so a floodfill we had no session with cost 1.6 s and was excluded
  anyway — live75 burned 15 × 1.6 s ≈ 24 s per cycle, excluded all 15, and
  never confirmed (`attempts=15 confirmed=false excluded=15` every ~25 s,
  which also kept the 10 s retry alive forever). A failed send now excludes
  the target immediately and, once per cycle, queues the store for the
  closest session-less floodfill and asks the establisher to dial it (the C++ reference
  `Transports::SendMessage` + `Connect`); `queue_i2np` is deduplicated by the
  new `RouterContext::has_pending_sends` so the retry sweep moves on instead
  of stacking copies. The reply token is also allocated once per publisher
  rather than per cycle: a store delivered after its dial completes is
  confirmed seconds later, and a per-cycle token threw every one of those
  `DeliveryStatus` acks away. Measured on live76: four 10 s cycles of failed
  direct sends (no session to any of the 18 closest floodfills), then the
  dialed peer acked the queued store at 05:09:21.75 and the next cycle
  confirmed in three attempts — after which the publisher returned to the
  39-minute schedule.

- **A recycled PID no longer blocks startup** (2026-11-11). The PID-file guard
  asked "does *some* process with this number exist" — on Windows by grepping
  the number out of `tasklist` output — so once the router died without
  removing its PID file and the OS handed that number to something else
  (`i2p-rust.pid` held 10796, which had become a `powershell.exe`), every
  launch aborted with `PID file … exists with running process … Is another
  instance already running?` and the router stayed down until the file was
  deleted by hand. `identify_pid` now matches the **image name** of the live
  process against our own (`QueryFullProcessImageNameW` on Windows,
  `/proc/<pid>/comm` / `/proc/<pid>/exe` on Linux): our instance still blocks
  a second start, a stale or recycled PID is overwritten with a warning, and
  a live process we may not inspect is treated as overwritable rather than
  wedging the router (a genuine second instance still fails on the console
  port). Four tests cover the three outcomes and the overwrite path.

- **A floodfill no longer republishes its RouterInfo every ten seconds**
  (2026-11-11). The publisher's `publish_due` had an unconditional `|| is_ff`
  term, so with the 10 s bootstrap tick a floodfill signed and flooded its own
  DatabaseStore ~8 600 times a day (live74: four publishes at 04:43:39,
  04:43:49, 04:43:59, 04:44:09). The C++ reference republishes on the same ~39 min schedule
  for every router and only wakes early when the RouterInfo actually changed
  (`ri_publish_notify`), which is what the loop already does for the
  introducer/endpoint updates.

- **Tunnel tests and hop selection follow the C++ reference 3.0.0 again** (2026-11-10).
  Three divergences amplified each other once the test-failure rate rose:
  (1) a tunnel was benched after **one** failed test — the C++ reference's
  `Tunnel::IsEstablished()` counts `eTunnelStateTestFailed` as established
, so only a second consecutive failure takes it out
  (`TEST_FAILURES_TO_FAIL = 2` is now one associated const used by both the
  sweeper and `is_suspect`); (2) the per-hop penalty for test timeouts was a
  lifetime counter, so one bad hour shadowed a peer for the whole run — it now
  decays one point per ten minutes of quiet (`decay_test_fails`); (3) an
  outbound build could pick a reply hop already inside
  `TUNNEL_EXPIRATION_THRESHOLD`, whose hops drop new traffic before the reply
  comes back — those tunnels are skipped. The C++ reference's global
  `tunnels.GetNextInboundTunnel()` fallback is deliberately **not** taken: a
  cross-pool reply hop would undo audit C-02. The W9 hand-off path
  (`note_send_failure`) keeps benching immediately — it now records the same
  threshold value instead of `1`, so three lost hand-offs still take a tunnel
  out of service. Tests:
  `tunnel::tests::one_failed_test_keeps_tunnel_in_service`,
  `profiles::tests::test_failure_penalty_decays_with_quiet_time`.

- **The `router resources` line now covers the transit table** (2026-11-08).
  A 3.3-day run grew from 416 MB to 1 572 MB while NetDB stayed flat at
  47.5 k, so the two biggest structures could not be told apart from the log:
  the report gained `transit` (tunnels we forward for others, 1 057 at that
  uptime) and `pending` (builds in flight), alongside `netdb`, `sessions`,
  `tunnels_out`, `tunnels_in`, `unknown_inbound` and `rss_mb`.

- **Stale inbound tunnels are pruned by age** (2026-11-04). `prune_expired`
  dropped pending, transit and active tunnels but never the inbound endpoints
  — the only removal path was a repeated test failure, so entries stayed in
  the map long after every hop had forgotten the id. A 13 h run listed
  endpoints aged **10.2 h** against a 660 s tunnel life, and their cells fed
  `unknown_inbound_data` (**43 109**). Expiry now uses the same age window as
  the outbound direction, keeps the newest endpoint (with zero inbound tunnels
  a lease-set reply has no path back) and removes the matching
  `inbound_by_build` / `test_failures` / `latency_us` entries; the prune pass
  reports `pruned_inbound=`.

- **The NTCP2 receive path decrypts in place** (2026-11-04). Every data frame
  copied the ciphertext with `ct.to_vec()` before `decrypt_in_place_detached`,
  a ~1 KiB allocation plus copy per frame on the hottest path. The framing
  buffer is now decrypted in place (`split_at_mut`, tag read from the tail);
  the `ntcp2::wire` hex dump moved ahead of the split so the borrow ends with
  the frame.

- **SSU2 ack coverage is hashed, not scanned** (2026-11-04). The retransmit
  check was `retransmit-table × ack-list` with a `Vec::contains` per entry
  (O(n×m) per datagram); the ack list is now collected into a `HashSet` once
  per datagram.

- **A periodic `router resources` line makes memory growth visible**
  (2026-11-04). RSS went 432 MB → 1.14 GB over 13 h while the logged counters
  (NetDB 37.8 k → 46.5 k, sessions 2.5 k → 3.1 k) grew only ~25 %, and nothing
  in the log could separate a structural leak from allocator fragmentation.
  Every five minutes the router now logs `netdb`, `sessions`, `tunnels_out`,
  `tunnels_in`, `unknown_inbound` and `rss_mb` (`GetProcessMemoryInfo` on
  Windows, absent elsewhere).

- **`peer host mismatch` lines are throttled** (2026-11-03). The check runs per
  inbound message and wrote an INFO line every time — live67 measured **709
  lines from 62 peers in 2 h**, five of them for one peer within the same
  millisecond. Both variants now go through the NTCP2 log throttle
  (`i2p_transport_ntcp2::{info,warn}_throttled`, classes `sc-host-fresh` /
  `sc-host-stale`): one line per IP per 5 minutes, at most ten per class per
  minute, repeats at DEBUG, and the next emitted line carries `suppressed=`.

- **The floodfill store no longer keeps a second copy of every RouterInfo**
  (2026-11-03). `FloodfillDb` held a full `RouterInfo` per entry *and* inserted
  the same value into the NetDB, so the floodfill kept the whole table twice
  (live67: 36 988 RIs, 910 MB RSS after 2 h). The store now keeps keys plus the
  RI timestamp and resolves bodies from the NetDB, which already owns them —
  the reference model the C++ reference uses with `m_RouterInfos`. Regression test:
  `floodfill::tests::floodfill_store_shares_the_netdb_body`.

- **The web console's shutdown button works again** (2026-11-02). Both buttons
  posted `fetch('/api/shutdown', {method: 'POST'})` with no body, and the CSRF
  guard (audit H-05) rejects any state-changing request that is not JSON, so
  the console got `403 Forbidden` and reported `Unexpected token 'F',
  "Forbidden" is not valid JSON`. The page now sends `{}` with
  `Content-Type: application/json` through one `postJson` helper that also
  turns a non-2xx answer into `HTTP <status> <reason>: <body>` instead of a
  parse error. Tests:
  `web_console::tests::test_console_state_changing_posts_send_json`,
  `web_console::tests::test_csrf_guard_rules`.

- **NetDB expiry marks routers unreachable instead of deleting them**
  (2026-11-02). The C++ reference `NetDb::ExpireRouterInfos` drops only the on-disk copy —
  the in-memory entry keeps answering next-hop lookups. We deleted the entry,
  and the live log shows what that costs over 65 h: **851 371** RouterInfos
  pruned, **80 865** tunnel builds rejected with `next hop unknown` (≈1 240/h)
  and **5 767** data cells dropped with `next router not in NetDB` — transit
  tunnels the router could have carried. The GC now marks the peer
  (`PeerProfiles::set_unreachable`) for the profile/version/future/half-expiry
  rules and deletes only past the 27 h hard expiry, which is what bounds
  memory.

- **SSU2 handshakes failed for IPv4 peers when the router had no published
  address** (live test 2026-10-30). A `ssu2_bind_host = "::"` bind is
  dual-stack, but the firewalled RouterInfo published a *single* SSU2 address
  entry, and — because the bind host is IPv6 — that entry carried only the
  `6` family flag. A peer resolves our address by **its own** family (the C++ reference
  `SSU2Session::ProcessSessionConfirmed` → `GetSSU2V4Address` /
  `GetSSU2V6Address`) and drops the SessionConfirmed when the family is
  missing, so every IPv4 dial timed out: 13 attempts, 1 SessionCreated, 0
  sessions, with no error on either side. A dual-stack bind now publishes both
  `0.0.0.0` (caps `4B`) and `::` (caps `6B`) unpublished entries, like the C++ reference's
  `eV4|eV6` single entry; the same run then established **7 SSU2 sessions in
  one second**. Regression test:
  `context::tests::dual_stack_bind_publishes_both_ssu2_families`.

- **A tunnel that keeps failing to hand cells to its first hop goes suspect
  early** (roadmap W9.1). `OutboundTunnel::send_failed` counts hand-off
  failures; three in a row mark the build suspect through the same
  `test_failures` map pool selection reads, so it leaves the selection set
  before the next test cycle instead of after two timeouts. Exposed as
  `outbound_tunnels[].send_failed` in `/api/status`.

- **A hosted destination's lease set is registered in the local NetDB**
  (roadmap W3). Publication sent the DatabaseStore to the floodfills but never
  kept a local copy, and the store we send never comes back to us, so a stream
  between two hosted destinations could not be addressed at all: the sender
  resolved through `NetDb::get_leaseset`, found nothing and retried "after the
  store arrives" forever. Live symptom: SOCKS `CONNECT` to the built-in echo
  destination succeeded, 4096 bytes were sent, and **zero** bytes came back
  while the router's own ping self-test kept passing (it resolves its own hash
  through `adopt_own_leaseset`). `dest::register_local_lease_set` now stores
  the set locally at publication time (the C++ reference `NetDb::AddLeaseSet`) for both the
  built-in and the client-signed (I2CP) paths. Regression test:
  `dest::tests::hosted_lease_set_is_registered_in_local_netdb`.

- **An outgoing stream holds its data until the SYN-ACK** (roadmap W3). The
  send path bundled the first window into the SYN and then kept emitting data
  packets while the peer's stream id was still unknown, so every one of them
  carried `sendStreamID = 0`. No receiver can route such a packet to the
  stream it just opened (the C++ reference parks it as "arrived before SYN"), so the first
  window was echoed and the rest was retransmitted until the transfer stalled.
  `send_buffer_flush` now keeps the buffer until the SYN-ACK names our id.
  Test: `stream::tests::outgoing_stream_holds_data_until_synack`.

- **Floodfill store exclusion used the wrong namespace** (T9). The exclusion
  list mixed the sender's X25519 static key with IdentHashes and was compared
  against `identity.public_key()` of each target, so `own_hash` and the store
  key were dead entries. `flood_store` now compares RouterHashes (the C++ reference
  `m_ExcludedPeers`) and the caller resolves the sender's RouterHash with
  `netdb.get_by_pubkey`.

- **Reseed TLS verification is never disabled** (T10).
  `danger_accept_invalid_certs(!use_tls)` silently dropped certificate checks
  for any HTTPS redirect an `http://` reseed entry could issue; the flag is
  gone and a plain-HTTP entry now logs a warning (SU3 signatures still
  authenticate the data).

- **NTCP2 reads on a dedicated buffered reader** (perf audit P-08). The socket
  is split; a reader task over `BufReader` (32 KiB) feeds frames to the session
  loop through a channel. This halves the syscalls per frame (length prefix +
  body in one read) and removes a latent desync: the old `read_frame_obfs` ran
  inside the `select!`, so whenever the outbound arm won the race mid-frame the
  partially consumed frame was dropped — and with it the SipHash length mask,
  silently shifting every following frame.

- **Bounded inbound dispatch instead of one task per message** (perf audit
  P-04). `Hooks::on_inbound` enqueues into 4 lanes of 128 slots keyed by peer
  (per-peer ordering, cross-peer parallelism); a full lane drops the message and
  counts it (`Hooks::inbound_dropped`) — see T7 below. Previously every inbound
  I2NP message — including every tunnel cell — spawned a task with no bound on
  in-flight handlers.

- **SSU2: AEAD moved out of the engine lock, event-driven dial, sharded session
  state** (perf audit P-02/P-05). Data sends reserve the packet number and keys
  under the lock (`Session::reserve_data_send`) and encrypt outside it
  (`encrypt_reserved_data`); dialers await a `watch` channel published from the
  datagram path and from `tick()` instead of polling `state()` every 100 ms.
  The former single engine mutex is now **8 shards keyed by `conn_id`** plus a
  small global lock for the endpoint-keyed tables, so unrelated sessions no
  longer serialize on one lock (lock order is always global → one shard, never
  two shards).

- **SSU2 receive loop no longer blocks on one datagram** (perf audit A4).
  Datagrams are queued to 4 workers sharded by `conn_id` (per-session order
  preserved), so a slow handshake or a pending UDP send cannot stall the
  socket.

- **Per-pool tunnel liveness tests** (perf audit P-03). The 3-test budget is
  now per `TunnelPool` (the C++ reference `TunnelPool::TestTunnels`) and out→in pairs are
  chosen within the pool, instead of one global budget shared by every client
  destination.

- **O(1) ECIES tag lookups and tag-first garlic dispatch** (perf audit
  P-07.2). `InboundSession` keeps a `HashSet` alongside its tag window, and
  the multi-destination garlic path resolves the owning destination by tag
  before attempting an unwrap — previously each hosted destination ran a full
  X25519 New-Session attempt on every inbound garlic message.

- **SSU2 session ownership is checked in the existing tick** (perf audit
  P-05). The per-session 1 s `route_check` task is gone; `session_holds()` runs
  in the 10 s maintenance tick, and the registry answers
  `registered_peer(conn_id)` so a frame no longer triggers a repeated
  `find_by_identity_hash` with a `RouterInfo` clone.

- **Router GC takes one profile snapshot** (perf audit A5).
  `ProfileManager::unreachable_snapshot()` returns all unreachable keys from a
  single `iter_mut()` pass (also clearing expired markers), and
  `NetworkDatabase::summaries()` feeds the loop, so the sweep no longer locks
  the profile table or clones a `RouterInfo` per NetDB entry.

- **No clear-net "what is my IP" probing** (external audit C-01). The startup
  path (and a 20×60 s retry loop that ran even with `advertise_direct =
  false`) queried `ifconfig.me`, `checkip.amazonaws.com` and `api.ipify.org`
  over **plain HTTP** with `User-Agent: i2p-rs/0.1`, announcing the router to
  any on-path observer and letting a MITM choose the address we publish in
  our own signed RouterInfo. Both references never do this. The resolvers
  (including the IPv6 trio) are gone: the address comes from UPnP IGD, and
  later from peers (NTCP2 `Address` block / SSU2 PeerTest). SSDP/SOAP reads
  are capped at 64 KiB.

- **Reply tunnels are scoped to their pool** (audit C-02).
  `TunnelManager::reply_hop` picked the newest inbound tunnel across *all*
  pools and fell back to a zero-hop tunnel whose reply hop is our own
  RouterHash — linking unrelated client destinations and the router itself
  to one observable reply hop. It now takes the pool id (the C++ reference
  `GetNextInboundTunnel`), refuses to build a client-pool outbound tunnel
  without its own inbound tunnel (the C++ reference), and only
  exploratory builds keep the zero-hop bootstrap path. `varied_length` also
  stopped *shortening* tunnels: a positive variance adds `U[0, variance]`
  like the managed reference, so the configured default of 1 can only lengthen a tunnel by a
  hop (it used to be `base ± variance`, which produced 2-hop client and
  1-hop exploratory tunnels a third of the time; the managed reference's client-pool default
  is 0 — aligning that is W6.2 in `docs/ROADMAP.md`).

- **DatabaseStore must carry the RouterInfo's own hash** (audit C-04). A
  store whose `key` differed from `SHA-256(identity)` was accepted, and the
  "erase the entry when a newer update is invalid" path removed
  `netdb.remove(&ds.key)` — i.e. any hash the peer named. The key is now
  verified against the payload, the erase uses the payload's own hash, and a
  `by_pubkey` collision no longer evicts the entry that owns the encryption
  key (a fresh signing key plus someone else's public key could flush any
  router from the NetDB).

- **Streaming packet identity, ordering and SYN handling** (audit C-03,
  C-07, C-08). Packets for an existing stream are now dropped unless they
  come from the destination that owns it (`remote_dest_key`), a SYN naming
  stream 0 is rejected (one packet used to poison the duplicate check and
  block every later connection), and the out-of-order save buffer keeps data
  ordered by sequence number — the old `BTreeSet<u32>` + `Vec<Packet>` pair
  delivered one packet in place of another after reordering.

- **SSU2 no longer acks packets it never received** (audit C-08) and the
  first data packet is tracked (audit H-03): a jump of 256+ packet numbers
  used to advance `ack_through` across the whole gap, and
  `packet_num == 0` was treated as new on every replay. `FragmentAssembler`
  is capped at 64 concurrent assemblies.

- **Random I2NP message IDs** (audit H-04): the global counter `1, 2, 3…`
  let every peer derive our uptime and message rate, and repeated the same
  values after a restart.

- **Console CSRF guard and secret masking** (audit H-05). State-changing
  requests must be `Content-Type: application/json` and must not carry a
  foreign `Origin` / `Sec-Fetch-Site: cross-site`, which blocks the
  `no-cors` drive-by POST that could rewrite tunnel lengths or `hosts.txt`.
  `GET /api/config` returns `***` for `web_console_password` and `els2_psk`,
  and the update path keeps the stored value when the sentinel comes back.

- **Subnet, family and routability checks** (audit H-06):
  `is_same_subnet` compares **all** address pairs (the old code compared only
  the first address and returned false across families, so a Sybil could
  dodge the `/24`·`/56` rule by ordering addresses differently),
  `is_globally_routable_host` is fail-closed for non-IP hosts and rejects
  CGNAT/benchmark/documentation/reserved ranges, and `family.sig` is verified
  over `lowercase(family) || ident_hash` like the C++ reference
  instead of `public_key || family`.

- **Outbound streaming is batched per destination** (performance audit
  P-01). Every streaming packet — including 80-byte ACKs — used to become its
  own ratchet message, its own garlic clove and its own 1028-byte
  `TunnelData` cell with ~850 bytes of random padding: a 30-packet send
  window cost 30 KB on the wire. `flush_outbound` now groups the outbox by
  destination and hands all blocks of a group to `plan_outgoing` in one call
  (one ratchet message, up to 32 KiB per batch), so the cells are filled by
  normal fragmentation instead of padding. The per-cell padding/IV also comes
  from the buffered `thread_rng` and is written in place, instead of an
  `OsRng` syscall plus a `Vec` allocation per cell.

- **NetDB reads no longer clone the whole table** (performance audit P-06 /
  A1): `random_peers` uses reservoir sampling (the live NetDB holds 23 801
  entries ≈ 50 MB of `RouterInfo` clones per tunnel build), floodfills are
  tracked in a maintained hash index (`floodfill_hashes()`,
  `closest_floodfills_for_key` ranks hashes and fetches only the winners),
  `find_closest` does a partial selection instead of materialising and
  sorting every distance, `summaries()` gives the GC a compact snapshot
  instead of one `get()` + clone per entry, and the session dial loop no
  longer walks the whole NetDB once `session_dial_cap` is reached.

- **NetDB dump is binary now** (`netdb.dat`): the JSON dump wrote every
  `Vec<u8>` as a decimal array (46 MB for the live table) and rebuilt string
  keys on load; the binary format already existed but was only used by a
  test. An existing `netdb.json` is migrated on the first save. `save_binary`
  also writes outside the read lock (in `spawn_blocking`) instead of holding
  it across the blocking write and rename.

- **Tunnel cell hot path no longer clones per-cell state** (audit P-04): an
  inbound tunnel keeps an `Arc` of its layer keys instead of cloning the
  whole `Vec<HopMeta>` (version strings included) for every cell, and the
  transit path copies `Arc`-shared state instead of `TransitTunnel::clone()`
  (which carried a `FragmentAssembler` with two maps). The AES-256 key
  schedule for a hop is now derived once per tunnel (`LayerCipher`) instead
  of three key expansions per cell, and CBC is applied block-wise in place —
  one allocation instead of two, and no re-keying on the forwarding path.

- **SSU2 resolves the peer identity once per session** (audit P-05) instead
  of cloning the peer's `RouterInfo` out of the NetDB for every inbound
  message; the host-mismatch re-check stays once per session. NTCP2 sets
  `TCP_NODELAY` on both accepted and dialed sockets (audit P-08).

- **DSA nonce sampling** (audit C-05): `k` (and the private exponent) are
  drawn by rejection sampling instead of `% q`, whose modular bias
  (`2^160/q ≈ 1.54`) is enough to recover the key from a few signatures, and
  `r = g^k mod p` uses the blinded exponent. The `ct_modpow` module doc no
  longer claims constant-cost behaviour it does not have.

- **Reseed must be signed** (audit C-06): with `verify_signatures` on (the
  default) a payload that is not an `I2Psu3` bundle is rejected instead of
  falling through to the unsigned JSON/binary parsers, and ZIP entries are
  decompressed through a 64 KiB cap (a crafted `uncompressed_size` drove
  `Vec::with_capacity` up to 4 GiB).

- **Ratchet replay window** (audit H-01): the single-slot `last_ns_hash`
  cache (defeated by replaying NS1, NS2, NS1…) is now a 16-entry window, and
  a bound New Session without the mandatory leading `DateTime` block is
  rejected instead of skipping the clock-skew check.

- **`ntcp2_iv` is persisted** (audit M-01): it used to be random on first
  generation and derived from the secret on every later load, so the
  published value changed after the first restart. `sam.keys` (named
  destination private keys) is written through
  `i2p_crypto::secure_file::write_secret` with mode 0600 (audit M-03).

- **NTCP2 request replay and abort timing** (audit H-02): a byte-identical
  `SessionRequest` `X` block is now recognised from a bounded replay cache
  (5 min TTL, ≤ 8192 entries) before the DH is computed, and a failed
  inbound handshake drains whatever the peer already sent and closes after a
  random 0–50 ms pause (drain window ≤ 250 ms), so the close no longer tells
  a prober which check failed. Both entry points keep a duplicated socket
  handle for the abort path only.

- **Lease-set parsing is length-exact** (audit M-02): the `offline` keys
  section used to read a hardcoded 64-byte signature, which desynchronises
  the whole buffer for a DSA (40) or P-384 (96) destination — the width now
  comes from the signer's key type (the managed reference `LeaseSet2.readOfflineBytes`).
  `LeaseSet2::parse`, `MetaLeaseSet2::parse` and
  `EncryptedLeaseSet2::parse` reject trailing bytes (`parse_with_len` stays
  for the I2CP `CreateLeaseSet2` framing), and a `b33` address with reserved
  flag bits or a non-RedDSA blinded type is rejected instead of silently
  coerced.

- **Proxy admission limits** (audit M-04): the HTTP proxy and SOCKS proxy
  now serve at most 256 concurrent connections (extra accepts are dropped
  instead of spawning an unbounded task per socket), the HTTP request head
  must arrive within 30 s (`408`), the whole SOCKS negotiation within 30 s
  (`TTL expired` / `fail` reply), and the HTTP proxy also strips
  `X-Real-IP`, `Client-IP`, `True-Client-IP`, `X-Originating-IP`,
  `CF-Connecting-IP` and friends so the local address cannot leak to the
  destination.

- **Congestion window grows multiplicatively again.** Growth required a full
  window of ACKs for `+1` packet (audit A1), i.e. ~502 RTT from 10 to the
  512-packet cap (~7.5 min at RTT 900 ms) — which is why live94 showed
  `window_size = 10` after 34 packets. Ported the C++ reference's rule
 : `inc·(1 − (1 − coeff)/window)` per
  acknowledged batch, capped at `MAX_WINDOW_SIZE_INC_PER_RTT = 512` per RTT
  (~6 RTT to the cap). Tests `window_grows_multiplicatively_like_reference`,
  `window_growth_is_capped_per_rtt`.

- **Floodfills are filtered by the C++ reference's eligibility rule** (audit A2):
  `floodfill_routers()` applies `IsEligibleFloodfill`
  — caps `f`, version ≥ 0.9.59, non-DSA signature, published NTCP2/SSU2
  address. Lookups could previously pick an obsolete DSA floodfill purely on
  XOR distance and then time out.

- **Secret files are owner-only and written atomically** (audit A8):
  `keys.json` and `destination.keys.json` now go through
  `i2p_crypto::secure_file::write_secret` (temp file + `fsync` + rename, mode
  0600 on Unix), and the daemon umask is `0027` like the C++ reference
  instead of `0022`, which had left router and
  destination keys group/world readable on a default Linux umask.

- **`netdb.json` is written atomically** (audit A9): temp file + rename
  instead of one 28 MB `fs::write`, so a crash can no longer truncate the
  whole database.

- **`elgamal_p()` parses the 2048-bit modulus once per process** (audit A3)
  instead of re-parsing 512 hex characters on every ElGamal operation.

- **Aged RouterInfos are no longer deleted from the NetDB.** The expiration
  pass used the timeout the C++ reference uses to *mark* a router unreachable (1 h on a
  floodfill, `5400 + 91800·90/total` s otherwise) as a **deletion** gate. On
  a ~15 k-entry floodfill NetDB that dropped ~330 RIs/min, and every transit
  build naming one of them as its next hop was then refused: live94 logged
  2 250 `ShortTunnelBuild: next hop unknown` per hour and 43 611
  `tunnel delivery: next router not in NetDB` in 73 h while those peers were
  still live. Deletion now happens only at the 27 h maximum expiration or for
  the real gates (future timestamp, banned version, profile unreachable,
  low-bandwidth half-expiry above 8 000 routers). Tests
  `gc_keeps_aged_routers_for_next_hop_resolution`,
  `gc_removes_routers_past_maximum_expiration`.

- **SessionConfirmed host mismatch is logged once per peer, not three
  times.** The responder warned about a published-vs-actual address mismatch
  and then returned an error the accept loop warned about again (live94:
  45 399 mismatch lines, mostly `127.0.0.1`/`::1`). The standalone warning is
  gone; the error carries `published`/`actual` and is classified `sc-host`,
  so it is throttled like the other expected outcomes (one line per IP per
  5 min, 10 per class per minute, repeats at DEBUG).

- **Shutdown no longer waits out its graceful timeout.** The completion
  signal was emitted with `watch::Sender::send`, which fails when nobody is
  subscribed — and `Daemon::shutdown()` subscribes only *after* the signal, so
  the `true` was dropped and every stop waited the full
  `shutdown_timeout_secs` (live95: request at 22:51:04.879, `final netdb
  saved routers=15599 elapsed_ms=290`, `shutdown timed out after 30s` at
  22:51:35.18). It now uses `send_replace`, and the final NetDB dump plus the
  two UPnP unmaps are timed (`elapsed_ms`) so the measurement is visible. The
  default budget stays 90 s.

- **Hybrid NTCP2 no longer stalls when the peer picks another ML-KEM size.**
  The `e1` token (Alice's encrypted encapsulation key) was read with a fixed
  `ek_size() + 16` taken from *our* configured `ntcp2.version`, so a peer that
  chose another member of the advertised `pq` family left us waiting for the
  full 10 s handshake timeout — 64 % of all inbound NTCP2 errors (live73:
  724 × `handshake read timeout (1200 bytes)`, 241 distinct peers incl.
  The C++ reference 0.9.70 advertising `pq=4`; the same IPs failed in every run). The
  responder now reads the token incrementally (816 → 1200 → 1584) and picks
  the variant whose **AEAD tag** verifies under that variant's protocol name,
  then uses it for the `ekem1` reply. The `e1` stage also got its own 3 s
  deadline instead of the 10 s handshake one: live80 showed 181 peers per
  2.5 min marking X as hybrid and then sending no `e1` at all, each pinning a
  task and socket for the full handshake timeout. Wrong candidates are
  cryptographically rejected, never adopted. Tests:
  `hybrid_e1_variant_is_detected_from_the_tag`,
  `hybrid_e1_stall_is_bounded_by_its_own_deadline`,
  `hybrid_e1_garbage_is_rejected` (unit) and
  `pq_server_accepts_other_family_members` (K768↔K512, K768↔K1024,
  K512↔K768, K1024↔K512 end-to-end).

- **A lost New Session Reply no longer deadlocks the handshake for a
  minute.** The initiator retransmits the New Session byte-for-byte (that is
  what the stream bridge does), and the responder's replay filter dropped
  those duplicates — so when its single reply was lost, nothing was ever
  re-sent until the 60 s replay window expired, while the initiator kept
  resending into the void (live72/73: one 4 KB echo never produced a first
  byte, another delivered its first packet in 2.6 s). A replayed New Session
  now re-arms the pending reply instead of being discarded: the cloves are
  not re-delivered, but the reply goes out again under the next reply tag.
  Tests `replayed_new_session_rearms_the_lost_reply` and the updated
  `ns_replay_filter_rejects_identical_messages`.

- **Retransmission timeout is no longer doubled by ACK pacing.**
  `ack_receive_interval` measures ACK *arrival spacing*, which on a slow
  tunnel path is just the packet cadence (≈ one RTT), not extra delay; adding
  it to `RTT + 2·jitter` produced RTO ≈ 2×RTT (live71: 2 844 ms, and
  5 841 ms on a sparser stream), so every lost packet stalled a transfer for
  seconds. It is now capped at one RTT, and `INITIAL_RTT` is back to the C++ reference's
  the reference source value of 900 ms. Measured end to end (3-hop chains, warm
  pools): the 4 KB echo's **first byte went from 37 917 ms to 2 606 ms**,
  3 416 of 4 096 bytes arriving within 23.5 s; the 256-byte echo stays at
  2.3–2.5 s. Test `rto_does_not_double_rtt_from_ack_pacing`.

- **New Session replies are no longer held for 3 s.** The responder queued
  the reply behind `NSR_REPLY_TIMEOUT_SECS` (the C++ reference's response window) even
  when the peer was already routable, and every stream SYN retransmission
  restarted the wait — a handshake could take tens of seconds. A reply is now
  due on the next 1 s destination tick whenever the peer's lease set is
  known; peers we cannot address stay queued, and the 15 s establish timeout
  still reaps answerless handshakes. Measured end to end through the real
  3-hop tunnel chains (256-byte echo, correct payload): **first byte 28 629 ms
  → 2 275 ms**, 4 KB echo completes in 38.9 s. Test
  `new_session_reply_is_immediate_once_routable`.

- **Hybrid ratchet: every New Session Reply retransmission now carries the
  same session keys.** The responder re-emits its reply for every outbound
  message until the initiator answers, and each re-emission used a **fresh
  ML-KEM-768 encapsulation** (the C++ reference `NextNewSessionReplyMessage` re-runs
  `m_PQKeys->Encaps`). The encapsulation secret is mixed into the handshake,
  so every retransmission derived *different* `k_ab`/`k_ba`: Bob's session
  came from the first reply while Alice — who may accept a later one, which
  the reply-tag chain look-ahead allows and which happens whenever the first
  reply is lost — established a different one. Result: NS and NSR classified
  fine, then **every** Existing Session message failed with
  `chachapoly decrypt failed` (live66/live67: the local echo peer is
  `ECIES_MLKEM768_X25519`, crypto type 6, 987 drops, zero bytes echoed).
  `NsrResender` now encapsulates once and reuses the ciphertext (re-encrypted
  under each message's hash) so one handshake yields one session. Tests:
  `hybrid_nsr_retransmissions_keep_the_same_session` (crypto) and
  `hybrid_peer_lost_replies_still_establish_usably` (manager level: NS →
  two replies lost → third reply → usable session in both directions).

- **End-to-end throughput harness no longer counts the SOCKS5 reply as
  data.** `tools/stream_throughput_test.ps1` read a fixed 10 bytes of the
  CONNECT reply, leaving the rest of `BND.ADDR:BND.PORT` in the socket —
  where it surfaced as an exact **41-byte "first chunk"** of application
  data (the tail of the 44-character base64 host plus the port). Every echo
  number measured with it was off by that chunk and the first-byte latency
  was really the proxy reply, not the peer's echo. The reply is now parsed
  by address type and read exactly, and the first chunk is dumped as
  hex/ascii so a header leak or an empty payload is visible at once.

- **Streaming ACK path covered end to end by a regression test.**
  `quick_ack_clears_sender_in_flight_queue` drives a real outgoing/incoming
  stream pair through SYN → SYN-ACK → data → quick ACK and asserts the
  sender's in-flight queue drains (the live metric that stayed at
  `num_sent_unacked: 2` while the stream died).

- **Ratchet: New Session Reply retransmissions are classified past the
  initial 12-tag window.** The responder re-emits a reply for *every*
  outbound message until the initiator answers (the C++ reference
  `NextNewSessionReplyMessage`), and each resend burns a fresh tag from the
  deterministic reply tag chain. The initiator matched against a fixed
  snapshot of `NSR_TAGSET_TAGS` (12) and only replenished it after a
  successful match, so a reply stream faster than the initiator's
  replenishment rate became permanently unclassifiable: a stalled stream
  retransmits, which produces more replies, which burn more unseen tags.
  `AliceHandshakeState::accept_nsr_tag` now advances its own chain (on a
  clone, so junk messages cannot burn tags) exactly like the C++ reference
  `m_ReplyTagset->HandleNextMessage`. Regression test
  `nsr_retransmissions_past_window_still_classify` (16 lost replies, then a
  late one must establish the session and carry ES in both directions).

- **Ratchet: a second New Session no longer drops the previous responder
  session.** When the initiator retried with a fresh ephemeral (e.g. the
  payload gained the lease-set clove after publication), the responder
  replaced `session` and discarded the old one, so every message the
  initiator had already encrypted under it became unclassifiable
  (`unknown session tag`) until it gave up. The retired session is now kept
  for receival via `push_old_session`, mirroring the initiator side.

- **Tunnels are no longer used or advertised after their real expiry.**
  Tunnel selection (sends, tests, leases) now skips tunnels in their last
  minute — the C++ reference `eTunnelStateExpiring`: creation + `TUNNEL_EXPIRATION_TIMEOUT`
  (660 s) − `TUNNEL_EXPIRATION_THRESHOLD` (60 s) — and pool pruning/rotation
  are anchored to **creation** instead of promotion. Previously a tunnel
  stayed in service for the build duration *plus* the full 660 s, i.e. up to
  1–2 minutes after every hop had already dropped it; sends into that window
  were silently lost and showed up as tunnel tests timing out.

- **Tunnel data-plane diagnostics in `GET /api/status`**: per inbound tunnel
  `received_msgs`/`delivered_msgs`/`received_kb`/`suspect`, per outbound
  tunnel `sent_msgs`, the global `unknown_inbound_data` counter (TunnelData
  addressed to an id we cannot route), `dial_queued`/`send_failed`, and the
  hop `router.version` list captured with every tunnel test (success and
  timeout) so dead tunnels can be correlated with peer implementations.

- **Data-plane throughput: prompt ACKs and faster transport/stream timers.**
  Three timers throttled the data plane far below what the reference
  implementations allow:
  * SSU2 prompt ACKs were sent only from the maintenance tick, and the
    tick reused the handshake-retransmit constant — **once per second**.
    Every sender's congestion window could therefore grow only once a
    second, and RTO recovery had 1 s granularity even though
    `SSU2_MIN_RTO_MS` is 100 ms. A 1000 × 1 KiB bulk transfer over a
    lossless loopback session took **7.99 s (122 KB/s)**, with the window
    ramping 16 → 50 → 115 → 256 in one-second steps. ACKs are now sent
    immediately on content receipt (the C++ reference `SendQuickAck` from
    `ProcessData`/`FlushData`), the maintenance tick runs at 100 ms
    (`MAINTENANCE_TICK_INTERVAL`), and handshake retransmission keeps its
    own 1 s gate. Same probe: **0.08 s (12.2 MB/s), window 256, RTO
    100 ms** — 100× on loopback; on real paths the gain is bounded by RTT
    and loss.
  * Hosted-destination streaming timers (`Stream::tick`: scheduled quick
    ACKs, resend timer) and the outbox drain ran once per second; now every
    50 ms (the C++ reference runs per-stream timers at RTT/10, capped by the 100 ms
    `ack_delay`). This also removes up to a second of latency before an
    application's first packet leaves the router.
  * NTCP2 frames are written in one syscall (length prefix + encrypted
    frame in one buffer) instead of two `write_all` calls, so the 2-byte
    length no longer goes out as its own small segment (the
    Nagle/delayed-ACK interaction; the C++ reference writes one scatter-gather frame).

- **Silent build timeouts now reduce a hop's selection share.**
  `TunnelNonReplied` (builds pruned after
  `TUNNEL_CREATION_TIMEOUT` without any reply) used to affect
  `is_bad_roll` only for peers with no build history at all, so a hop
  that agreed to some builds and silently dropped others kept an
  agreed-only ratio and was picked again and again — live51 pruned
  **35 022 outbound builds unanswered** (vs 875 inbound) and the outbound
  pools sat at 0-1/10 while inbound pools were full. The rounded
  non-replied weight now counts in the skip ratio
  (`agreed < roll % (agreed + declined + test_fails + non_replied)`);
  unit test `silent_build_timeouts_reduce_selection_share`.

- **NTCP2 host-mismatch check now compares IPv6 by /64 prefix (the C++ reference
  the reference source).** The full-address comparison rejected peers
  behind temporary (privacy) IPv6 interface identifiers with
  Termination(17, "banned") — live49 logged 17 581 host-mismatch
  terminations in 29 h. IPv4 keeps the exact comparison; v4-mapped v6
  endpoints are still canonicalised to IPv4 first.

- **Reseed request timeout raised from 30 s to 120 s.** The mirrors serve
  a 50-100 KB SU3 file and some stream at ~1 KB/s (`bybyh.de`); the old
  bound aborted mid-body and reqwest reported
  `error decoding response body`, so every reseed attempt failed
  (live50). Reseeds now complete (live51: `reseed completed count=100`).

- **Tunnel-test failure feedback no longer pollutes the build-decline
  counters.** `tunnel_test_failed` writes a dedicated
  `tunnel_test_fails` field used only by `is_bad_roll` for hop skipping;
  the Profiling tab keeps reporting real build declines
  (`tunnel_declined` + weighted `non_replied`) so the numbers stay
  interpretable (live51 showed 37 k "failures", ~18 k of which were the
  test-feedback charges).

- **Tunnel-test timeouts now feed hop selection (deliberate deviation
  from the C++ reference, which only penalizes failed builds).** A hop that accepts
  builds but drops test traffic kept an agreed-only history and was never
  skipped: in live49 (29 h) **one inbound gateway caused 8 111 of 13 255
  test timeouts (61 %)** and the router-wide test success sat at ~30 %.
  `PeerProfiles::tunnel_test_failed` records a decline for the outbound
  first hop and the inbound gateway on every timeout; `is_bad_roll` then
  skips them with `declined/(agreed+declined)` probability.

- **The router died of a full system disk (live49, 2026-10-19 16:16).**
  `RUST_LOG='info,i2p_transport_ssu2=debug,i2p_router=debug'` produced
  ~4 GB/day; 19 days of `live*.log` filled `C:` and the tracing writer
  failed with "There is not enough space on the disk" until the daemon
  exited. `tools/restart-live.ps1` now logs `info` with DEBUG only for
  `i2p_router::profiles` (hop-selection feedback) and WARN for the SSU2
  transport, deletes `live*.log` older than two days on every restart and
  warns below 5 GB free. Per-message floodfill INFO lines (DatabaseStore
  RI/LeaseSet replies, exploratory DSRs, RU store/update, toast replies)
  moved to debug: measured ~420 log lines/min vs ~5 300 before.

- **SSU2 keepalives are sent only to introducer sessions (the C++ reference
  `UpdateIntroducers` parity).** The engine used to keepalive **every**
  established session every 15 s ± 4 s, so no session ever idled out:
  live46 accumulated 18 906 SSU2 sessions (against `session_max` 900),
  1.5 GB RSS and ~1.2k keepalive datagrams/s of self-inflicted traffic
  (keepalive requests an immediate ack, so peers answer each one). The C++ reference
  calls `SendKeepAlive` only for the ≤3 sessions it publishes as
  introducers. `SpecUdp::set_keepalive_conn` marks
  sessions; the router's introducer maintenance marks/unmarks exactly the
  published set. All other sessions now terminate at the 165 s idle
  timeout (`SSU2_TERMINATION_TIMEOUT`), the pump notices within ≤10 s and
  removes the route. UDP test `udp_keepalive_and_idle_timeout` updated to
  mark the introducer session like the router does.

- **Session registry leaked closed entries (live45: 17 285 sessions after
  30.7 h against a `session_max` of 900; live43: 435 232 registrations vs
  413 893 removals in 17 h).** Every GC pass (30 s) now drops entries whose
  mpsc channel is closed (`RouterContext::prune_closed_sessions`; a closed
  channel can never deliver I2NP, so removal is always safe) and logs
  `session registry sessions=… pruned_sessions=…` at debug. The stale
  entries also fed `active_peer_set`, which the NetDB GC uses as a rescue
  gate. Regression test `prune_closed_sessions_drops_dead_channels`.

- **Log noise round 2, measured over 17 h / 18.0M lines / 5.3 GB
  (live43):** per-data-packet `transit tunnel data forwarded` (6.21M) and
  SSU2 `drop duplicate I2NP message` (1.94M) moved to trace; per-build
  `TunnelBuild`/`ShortTunnelBuild: our record` + `forwarded to next hop`
  (0.99M), `incoming NTCP2 connection` (613k) and `SSU2 session
  registered/removed` moved to debug. `transit endpoint: parsing inner
  messages` (211k) to trace. Expected >55 % fewer lines; measured
  5.1k lines/min in the first minutes of live46.

- **Published `router.version` switched from the product-style
  "2.60.0" to the netdb API-version line "0.9.70".** The property
  carries the protocol API version, not a product version: the managed reference
  2.13.0 publishes `PUBLISHED_VERSION` "0.9.70" (deliberately kept on
  0.9.x so Sybil analyzers accept it) and the C++ reference 2.60.0 publishes
  `I2P_VERSION` "0.9.69". The C++ reference parses the property by concatenating
  its digits, so a product-style number
  like "2.4.0" would read as 240 — below `NETDB_MIN_ALLOWED_VERSION`
  (958) — and get us filtered as obsolete; "2.60.0" (2600) only
  passed by accident. Our receiver-side gates (NTCP2/SSU2
  SessionConfirmed, hop selection, GC) were already reference parity and
  correctly reject genuinely obsolete 0.9.56/0.9.57 peers with
  "version too old".

- **Transit builds recover uncovered next hops instead of only dropping
  them.** When a build record's next hop has no NetDB copy (the "next hop
  unknown" drops — ~1.6k/h in a depleted live41), the router now asks the
  sender — who routed through that hop — for its RouterInfo via a
  `DatabaseLookup` gated by the shared request registry
  (`MAX_NUM_REQUEST_ATTEMPTS`); the reply lands through the usual
  DatabaseStore path and grows coverage for future builds. Tunnel-test
  timeouts now log the outbound first hop and inbound gateway (first 8
  hash bytes) for per-hop correlation, and lookup misses log their type
  (0/4/8/0xC) and key.

- **P2 follow-ups from the 17 h live41 watch (NetDB 753 → ~1 980 and
  still climbing; consume-gate drops 0 vs 12 462 in live37):** the session
  dialer no longer logs a WARN `no candidate peers... all peers filtered
  out` every scan round when periodic dialing is merely paused by
  `session_dial_cap` — that case logs `session dial cap reached` at debug
  (2.4k rounds in 17 h); transport-internal RouterInfo wraps (msg_id 0 /
  exp 0, SSU2 SessionConfirmed and data-phase blocks) skip
  `deliver_inbound_raw` entirely; internal exp-0 re-dispatches
  (garlic-unwrapped ShortTunnelBuild etc.) log `drop internal i2np` at
  trace instead of `drop expired i2np` at debug (was ~99 % of that noise).

- **Log noise trimmed (live37: 72 MB / 298k lines in 4 h 50 m, ~1 030
  lines/min).** Per-session `session registered` / `session removed`
  (9.9k info lines), lookup misses `DatabaseSearchReply (miss)` (8.9k
  info) and the per-message `inbound delivered to RouterContext` demo
  logger (15.5k info) moved to debug/trace; the per-build
  `skipping bad-profile peer` line (one per active peer per pool build,
  69 327 in live37) is now trace with a single per-build summary
  (`skipped_bad`/`kept`) at debug; `SSU2 inbound from peer not in NetDB`
  (12 462 in live37) to trace after the consume-gate fix.

- **SSU2 inbound messages of peers missing from the NetDB were dropped —
  including the SessionConfirmed RouterInfo that would admit them
  (live37: 12 462 `SSU2 inbound from peer not in NetDB` drops in 4 h 50 m
  while the NetDB cooled 6 257 → 736).** The engine wraps the
  SessionConfirmed RouterInfo (and data-phase RouterInfo blocks) as a
  no-token DatabaseStore, but the router's inbound consumer required the
  peer's RI to *already* be in the NetDB before accepting any message
  (the C++ reference stores it straight from the session, the reference source
  → `netdb.AddRouterInfo`). `consume` now falls back to
  `session_router_info_peer_pk`: a no-token RouterInfo store is accepted
  without a NetDB copy when the embedded RI is signature-valid and hashes
  to the session's authenticated peer identity; everything else stays
  dropped as before. Regression test
  `session_router_info_store_accepted_without_netdb_copy`.

- **NetDB age expiry now passes through the C++ reference rescue gates instead of
  the hard `prune_older_than` (live37: 8 170 deletions by age vs 519 by
  reachability; floodfill RI set cooled to ~800 with no way to recover).**
  The C++ reference treats `ts > timestamp + expirationTimeout` as `SetUnreachable(true)`
  — connected peers are resurrected and the NetDB-floodfill-starved gates
  stop deletions. `gc_unreachable_routers` now owns
  the age gate: a connected peer keeps its aged RI, the 90-router floor
  stops deletions, a floodfill shortage rescues floodfills. The floodfill
  replica store follows the NetDB (`FloodfillDb::prune_missing_from_netdb`,
  mirroring the C++ reference's `m_Floodfills` referencing `m_RouterInfos`) instead of
  aging out on its own. Regression test
  `gc_expires_old_routers_but_rescues_connected`.

- **Obsolete-peer rejects are now diagnosable and quiet.**
  `SessionConfirmed rejected: RouterInfo is too old` reports the peer and
  the exact age (`age N min, limit 90`, or `from the future (+N s)`), and
  the version gate logs at INFO like the C++ reference (the reference source uses
  `eLogInfo`). The accept wrapper no longer double-logs those rejections
  as `incoming conn error` (DEBUG instead). Context from a live floodfill
  run: 22.6k inbound NTCP2 conns from 6 988 IPs in 1.75 h (normal
  floodfill churn), but 3 790 version rejects from 948 obsolete 0.9.56/57
  peers and 286 age rejects from a handful of hosts publishing day-old
  RouterInfos dominated the log with thousands of WARN lines per hour.

- **Incoming NTCP2 handshake slots were held for the whole session
  lifetime, so every re-dial from an IP that had a live inbound session
  was rejected with `handshake already pending` (e.g. a peer that
  restarted its router could not reconnect until our old session idled
  out, ~2 min).** the C++ reference releases the slot at establishment —
  `NTCP2Server::AddNTCP2Session` erases `m_PendingIncomingSessions` for
  incoming sessions — while we removed it only
  when the session ended. The accept wrapper now passes the pending set
  into `handle_incoming_tracked`, which releases the slot right after
  the SessionConfirmed checks (before the data-phase loop); the wrapper
  keeps the removal as a fallback for handshake failures. The slot
  still serializes concurrent handshakes from one IP, but peers can
  re-dial at any time and the router layer replaces superseded sessions
  as before.

- **Session pool is now bounded and idle-rotated (live66: ~5.7k sessions
  ≈ the whole NetDB, ~571 MB RSS; every session has a pump task and the
  15 s SSU2 keepalive kept them all alive forever).** Pre-emptive dialing
  pauses at `SESSION_PREEMPTIVE_CAP` (700 sessions) and serves only
  dial-on-demand requests; `spawn_session_reaper` trims the quietest SSU2
  sessions every 30 s while the pool is above `SESSION_SOFT_TARGET` (900).
  A session becomes a reaping candidate only after 10 minutes without any
  I2NP sent to or received from the peer (new
  `PeerProfile::last_traffic_secs`, which ignores profile reads), it is
  terminated with the SSU2 idle reason (2) via the new
  `Ssu2Handle::close_peer_sessions`, and dial-on-demand
  (`request_connect` + `queue_i2np` on the send paths) brings it straight
  back whenever something actually needs the peer. NTCP2 sessions need no
  reaping: they self-close after 120 s of silence. Regression tests cover
  the quietest-first candidate selection.

- **Dual-stack IPv4 peers are normalized to plain IPv4 before address
  checks (logs showed `peer_id=[::ffff:82.64.41.82]:51149`).** The
  listeners bind `[::]`, so IPv4 peers arrive as v4-mapped IPv6; without
  unmapping, `is_reserved_range` fell through its IPv6 arm and the C++ reference-mirrored reserved table never matched — the whole filter was a
  no-op for IPv4 sources (private/CGNAT ranges sailed through). New
  `i2p_core::net::canonical_ip` / `canonical_sockaddr` are applied in the
  NTCP2 accept loop (all subsequent checks and logs see `a.b.c.d`) and
  inside `is_reserved_range` itself so every caller (SSU2 included) is
  covered; the IP ban list normalizes on store and lookup so a ban
  recorded from a dual-stack peer matches later connects. The NTCP2
  host-mismatch check already unmapped v4-mapped addresses and was
  unaffected. Regression tests `canonical_forms_unmap_v4_mapped` and the
  v4-mapped rows in `reserved_range_table_matches_reference`.

- **Router freeze post-mortem (live65): whole outbound path deadlocked on
  the session-map lock — no new sessions, transit fell to zero within
  seconds, web console hung, process kept logging for 8 h.** `send_i2np`
  took the global `sessions` mutex and then awaited `tx.send(msg)` into
  the peer's bounded transport sink (mpsc, 64/128 slots). Under
  backpressure that await parks until the session pump drains the
  channel — but the pump needs the *same* lock every second
  (`session_holds`) and on exit (`remove_session_if`), so one full channel
  turned into a cyclic deadlock: the parked send held the map, the pump
  stopped draining, every other `send_i2np`/`session_count`/dial
  `active_peers` queued behind it, and the session-establishment loop
  stalled forever on `join_next` of a hung dial task (last
  "found candidate peers" 00:37:25, last transit forward 00:37:44, then
  8 h of half-dead logging). Fix: clone the sender and drop the guard
  before the send, bound the wait with `SESSION_SEND_TIMEOUT` (10 s), give
  the dial round a 120 s deadline that abandons hung tasks instead of
  stalling the loop, and answer `/api/status` with `503` after 8 s
  instead of hanging the console request. Regression test
  `send_i2np_releases_session_lock_while_blocked`.

- **New Sessions now carry the live lease set, not only the published
  copy (live62: 15 unattached NS in one failed fetch).** The attach path
  used `published_ls2` — set only when the 60 s maintenance tick had
  stored the set in the NetDB — so every stream started in the window
  after a destination gained its first tunnels (but before its first
  publication) went out without our leases and the peer could not answer
  (observed: on a fresh router the first `stats.i2p` fetch died with
  repeated "no published lease set to attach to NS", while a fetch
  minutes later — after the first publication — answered `200`).
  `DestinationContext` now keeps a `current_ls2` built (and signed) on
  demand from the live leases, which is what the C++ reference attaches
  (`LeaseSetDestination::GetLeaseSet`); NetDB publication still follows
  the existing timer. Regression test
  `leaseset_built_on_demand_for_attach`.

- **Subscription fetching backs off like the C++ reference instead of hammering a
  down server (live62 burned `stats.i2p`'s per-source quota with a flat
  5-minute retry).** the C++ reference `AddressBook::DownloadComplete` parity: a
  fully failed round bumps a retry counter and the next round waits
  `retries × 5 min`, capped at 12 h after 10 consecutive failures; any
  successful round resets it. The first fetch also moved to 3 min after
  startup (the C++ reference `INITIAL_SUBSCRIPTION_UPDATE_TIMEOUT`), once the tunnel
  pools are up — the previous 60 s start burned a doomed request against
  `stats.i2p` at every boot.

- **Pending build timeout is 30 s like the C++ reference (`TUNNEL_CREATION_TIMEOUT`),
  swept every 10 s (was 60 s / 30 s).** A silent build previously held
  its pool slot for up to ~90 s before a replacement started (60 s
  prune + 30 s sweep lag); replacements now flow within 30-40 s.

- **Undersized destination pools no longer pin a whole stream series to
  one fresh outbound tunnel (live64: 17 SYN retries over a single
  just-built tunnel with zero answers; `i2p-projekt` 22/22 the same).**
  While a pool has fewer than 2 established outbound tunnels its traffic
  now alternates with the router's other (already proven) tunnels —
  `pick_shared`; at strength the pool stays exclusive (the C++ reference semantics).
  Regression test `pick_shared_alternates_and_falls_back`.

- **Suspect-path tunnel rebuilds no longer chase dead hop chains
  (live62: 135 of 139 build failures in one hour were
  `no RouterInfo for tunnel hop`).** A tunnel replaced on the "same
  path" (the C++ reference `RecreateInboundTunnel` semantics) referenced hops that
  had already dropped out of the NetDB — the path had died *because* a
  hop went away, and every recreate cycle then failed instantly
  (observed as `recreating … on the same path` immediately followed by
  `tunnel build failed`). Reusable chains are now validated against the
  NetDB (`chain_hops_present`); an unresolvable chain is dropped in
  favour of a fresh peer selection. A rejected build additionally gets
  one immediate fresh-peers fallback instead of burning the cycle
  (the C++ reference rebuilds a failed path from a new selection rather than
  retrying it). The missing-RouterInfo error now names the hop index
  and the peer prefix for forensics. Regression test
  `test_chain_hops_present`.

- **Build replay filter was undersized — legitimate builds were dropped
  as false "replays" (live57 + live58 monitoring).** The first wired
  version (4096 bits, single 2-byte index) dropped **37 of 571** short
  builds in 46 min as false duplicates (≈ N²/8192 — the exact Bloom
  law). A first resize to `1 << 17` bits held at that rate but fell
  over once the live load turned out 20× higher: live58 processed
  **11121 short-build records in 56 min (~200/min)** and logged **165**
  false drops (the first index window was capped at 2^16 and saturated
  first). Final sizing: `1 << 20` bits (128 KiB/bucket) with both
  indices taken from independent 32-bit key windows — expected false
  positives at the observed peak ≈ 1–2/hour. The drop WARN now carries
  the first 8 key bytes for forensics. Regression test
  `sizing_keeps_false_positives_at_bay` (20 000-key hour).

- **Garlic classification-miss WARN is now debug (removed ~4-5 log
  lines/s of pure noise).** Every router-level garlic (transit
  `ShortTunnelBuild` wraps etc.) shares the framing `is_destination_garlic`
  recognizes, so the destination classifier missed it and logged
  "inbound garlic handling failed" at WARN — before the router-garlic
  fallback processed the message successfully. The miss now logs at debug
  with the same fields; the fallback path is unchanged.

- **Tunnel sends dial on demand instead of black-holing (live53:
  `outbound packet send failed... "no session for peer"` bursts).**
  When a tunnel hop lost its transport session during network churn,
  every `TunnelData`/build send to it failed instantly — and no dial was
  attempted, so destination traffic (streaming SYNs included) sat in
  `Connect` until the peer reconnected on its own, blowing the HTTP
  proxy budget. The C++ reference's `Transports::SendMessage` instead queues the
  message for the dialed session and initiates a connect. Our tunnel
  send paths now do the same: on a missing session the router asks the
  session establisher to dial the hop and queues the message for the
  new session (30 s TTL, flushed on registration). Applied to tunnel
  data originator sends, transit forwards, gateway entry, and both
  long/short tunnel build requests.

- **SYN retransmission keeps the reference cadence; streams live long
  enough for a real round trip (live52).** The tail-loss heuristic
  collapsed the RTO of a stream that had received *nothing* (`MIN_RTO` is
  20 ms), so a `Connecting` stream resent its SYN every tick and burned
  all `MAX_NUM_RESEND_ATTEMPTS` in ~10 s — every real-site connection
  died long before its SYN-ACK could arrive, while the reference client
  fetched the same page in 3 s. Now the RTO only derives from RTT when
  the stream has actually received something, and the resend timer floors
  at `INITIAL_RTO` (~9 s, the C++ reference `HandleResendTimer`) until the first
  inbound packet; a `Connecting` stream lives ~90 s. Verified live:
  i2p-projekt.i2p answered with a complete `HTTP/1.1 302` (409 bytes) in
  29.5 s.

- **One connection per request (reference-parity budget), not a retry
  storm.** the managed reference destinations throttle **per source destination**
  (`ConnectionManager`: minute/hour/day `ConnThrottler`s, answering with
  `SYN|CLOSE` or `RST` packets — exactly the responses stats.i2p began
  sending after an earlier build's retry loop opened dozens of distinct
  connections; the reference proxy fetched stats.i2p in 3 s in the same
  minute our fetches were being rejected). `MAX_ATTEMPTS` is now 2 (one
  request + one browser-style retry), pacing 5 s, first-byte timeout
  120 s (above the stream's own ~90 s SYN budget so the stream's decisions
  drive the lifecycle).

- **Signature validation matches the references for session-authenticated
  packets (live50: real-site streams finally respond).** Two fail-closed
  checks in `process_options` (`i2p-streaming`) dropped every packet of a
  real site's stream even though the ratchet session had already
  authenticated the sender:
  * an incoming packet signed by a **legacy DSA-SHA1 identity** (type 0,
    i2p-projekt.i2p) was rejected by an EdDSA-only type check — the C++ reference
    never looks at the type when `verified` (session-authenticated) is
    already true, it skips `Verify` entirely;
  * a packet carrying an **offline (transient) signature block**
    (`PACKET_FLAG_OFFLINE_SIGNATURE`, stats.i2p) was dropped outright —
    the references parse the block (`timestamp:4 || key type:2 ||
    transient pubkey || identity signature`) and skip it without
    verification over an authenticated session.
  Now unauthenticated packets keep the EdDSA verification (fail-closed),
  authenticated ones are parsed by length and accepted whatever the
  signing type (`signing_pubkey_len` / `signing_sig_len` cover
  DSA/ECDSA/RSA/EdDSA). Live result: a complete `HTTP/1.1 302` nginx
  response from i2p-projekt.i2p through the proxy in ~1 second after the
  fix; before it every attempt died in ~1 s with "signature type 0
  unsupported" / "offline-signature packet dropped".

- **Streaming quick-ACK composition no longer underflows (killed the
  whole router mid-request).** A stale entry in `saved_packets` below the
  delivered window made `seqn - next_seqn` panic with "attempt to
  subtract with overflow" (`i2p-streaming/src/stream.rs`), taking the
  process down — live50: the router died exactly while serving
  stats.i2p fetches, which the HTTP client saw as a closed connection.
  Stale entries are now skipped; regression test
  `stale_saved_packet_below_window_does_not_panic_quick_ack`.

- **HTTP proxy retry budget is deadline-driven, with pacing.** The old
  3-attempt loop expired after ~13 s on a cold start (attempts die in
  ~1 s each while the lease-set lookup runs: "lease set unknown") —
  before the lookup (30-120 s) could finish — and closed the client
  connection with no response. Failed attempts are now paced, the budget
  for safe methods is 300 s, and an exhausted budget answers
  `504 Gateway Timeout` instead of a bare close.

- **Data-message garlic cloves now carry destination delivery
  instructions (2026-10-09; the reference router silently dropped our
  stream SYN).** `dest::data_message_block` takes the target hash and
  emits `EciesDelivery::Destination` (`1 << 5` + 32-byte hash) instead of
  `EciesDelivery::Local`, and every send path (streaming, datagrams,
  I2CP sessions, echo replies) passes the peer hash. The managed reference's
  `InboundMessageDistributor.handleClove` drops `DELIVERY_MODE_LOCAL`
  DataMessages on purpose — `data = null`, comment "a data message
  targetting the local router is how we send load tests (real data
  messages target destinations)" — with no log line at all, which is
  exactly the observed live48 symptom (clove decrypted, `Delivery mode:
  local`, nothing delivered to the eepsite client). The C++ reference builds the same
  layout: `ECIESX25519AEADRatchetSession::CreateGarlicClove` writes
  `eGarlicDeliveryTypeDestination << 5` whenever the session has a
  destination (`WrapSingleMessage`, `alwaysLocal=false`); only
  lease-set cloves are local (`CreateLeaseSetClove`). Live49 result: the
  eepsite stream opens end-to-end — `http://zpnkwf…b32.i2p/` through the
  router's HTTP proxy returns **STATUS=200 (998 bytes)** and the
  addressbook subscription path resolves real `.i2p` names
  (`host=stats.i2p → hash=[84,48,243,…]`).

- **Destination identities use the reference ElGamal-filler scheme
  (the managed reference `Send failed (cause: 17)`, STATUS_SEND_FAILURE_UNSUPPORTED_
  ENCRYPTION).** the managed reference `OutboundClientMessageOneShotJob:283` refuses to
  encrypt to a proposal-145-native key cert
  (`_to.getEncType() != EncType.ELGAMAL_2048`), blocking every NSR/ACK
  towards our destinations. `IdentityEx::new_ed25519_elgamal_filler`
  now builds the reference layout (EdDSA cert
  `[05 00 04 00 07 00 00 00]`, 256-byte crypto field = filler repeated;
  the real ECIES key travels in the LS2 encryption-key section), used by
  `LocalDestination::from_keys_with_crypto_type` and the SAM transient
  destinations. The managed reference now logs `Validated NS sender`, sends NSR/ACKs and
  stores our lease set.

- **Lease-set lookup walks no longer restart after 12 s.**
  `LS_REQUEST_MAX_AGE_MS` 12_000 → 45_000 (the managed reference's `LeaseSetQuery` budget
  is 3 × 15 s) and `LS_MAX_FLOODFILLS` 7 → 12: the old cycle expired
  after one hop and re-asked the same closest three floodfills forever,
  so remote lease sets were never found. With the longer budget the walk
  reaches the full reference chain (`stored LeaseSet … key=[203,218,
  171,…]` in live48).

- Client name resolution (live21): **legacy destinations resolve again —
  DSA-signed lease sets + reference floodfill walk**. Two parity gaps
  blocked every `.i2p` fetch whose destination predates modern crypto
  (the browser saw 502/timeout while floodfills answered each lookup in
  ~200 ms):
  * `LeaseSet2` verification accepted only Ed25519/RedDSA signatures, so
    every lease set of a DSA-SHA1 destination (e.g. `i2p-projekt.i2p`:
    387-byte NULL-certificate identity) was dropped at the NetDB store
    gate as "unsupported signing key type" — 70 consecutive rejections,
    streaming kept reporting "no valid lease". The final signature and
    the offline-section signature now go through the full
    `IdentityEx::verify` dispatch shared with RouterInfo (Ed25519,
    RedDSA, DSA-SHA1, ECDSA P-256/P-384; RSA/GOST/P-521 stay
    fail-closed), matching the C++ reference `IdentityEx::CreateVerifier`. Store
    failures log the exact parse/verify error instead of a generic
    "malformed or expired".
  * Lease-set lookups now walk the floodfills like the C++ reference
    `LeaseSetDestination::RequestLeaseSet`: a fresh cycle queries the 3
    closest floodfills, every `DatabaseSearchReply` immediately hops to
    the next closest one (`SendNextLeaseSetRequest`), timeout-driven
    hops are paced 1.6 s (`LEASESET_REQUEST_TIMEOUT`), and a cycle is
    bounded by 7 floodfills / 12 s before completing with failure
    (`MAX_NUM_FLOODFILLS_PER_REQUEST` /
    `MAX_LEASESET_REQUEST_TIMEOUT`). The request registry carries an
    explicit kind (`RouterInfo` / `LeaseSet`) so reply dispatch follows
    the right path; router-info semantics are unchanged. Tests:
    `dsa_signed_ls2_round_trip`,
    `legacy_dsa_destination_identity_parses` (real `i2p-projekt.i2p`
    destination bytes from the base address book),
    `dsr_walks_lease_set_lookup_over_floodfills`.
  * A cached remote lease set whose leases have all expired is flushed on
    the resolution path, so the refreshed DatabaseStore copy pushed by
    the network is adopted and a lookup re-issues when the NetDB has none
    either — previously the stale copy pinned the destination (stats.i2p,
    expired 06:40, stuck on "no valid lease" until restart even while
    fresh sets kept arriving). New
    `DestinationContext::drop_remote_leaseset`
    (test `expired_remote_leaseset_is_dropped`).
  * Key-section selection for legacy destinations now prefers the
    **classic X25519 section** over a hybrid (PQ) one: `i2p-projekt.i2p`
    advertises `[(6,32),(4,32)]` on an ElGamal identity, and the previous
    hybrid-first pick selects a PQ handshake that only PQ-enabled builds
    understand (test
    `classic_x25519_section_beats_hybrid_for_legacy_identity`). The
    selection (sections seen, key chosen, hybrid flag) is now logged for
    interop forensics.

- SSU2 session teardown: **the winding-down send-queue drain can no
  longer feed itself** (`ssu2.rs`, the C++ reference `MoveSendQueue`). When a session
  pump wound down while a buffered message was still queued, it forwarded
  the message via `ctx.send_i2np` while the peer's route still pointed at
  the dying pump's own channel — the message landed back in the very
  channel being drained: an infinite hot loop (~1.5 M `send_i2np` calls/s
  for hours; the phantom-bandwidth storm of live14/16/17/18/19, up to
  +10 TB counted with the wire quiet). The drain now unregisters the dead
  sender first, then hands buffered messages to the replacement session
  or parks them in the dial-on-demand queue for the next registration.
  Regression test `dead_pump_queue_is_not_self_feeding` never terminates
  on the old code; `I2npOutbound` gained `Clone`. Verified live20: the
  trigger occurred 8 min after start and parked one message instead of
  storming.

- NetDB integrity (live14 post-mortem): **persistence and maintenance
  loops made robust**. `netdb.json` was rewritten in full pretty JSON
  every 30 s (holding the NetDB read lock through serialization and a
  blocking write of a 76 MB file); the loop now tracks a `dirty` flag
  (set on successful insert/remove/prune), saves at most once per 5
  minutes, times out a wedged dump after 120 s and re-arms it on
  failure, with a final dump at shutdown. `save_to` snapshots under the
  read lock only and serializes compact JSON on a blocking thread. The
  periodic GC pass now runs under a 300 s watchdog: a wedged pass is
  cancelled (dropping its locks) and loudly reported instead of silently
  stopping all NetDB maintenance (observed live14: maintenance froze at
  ~16:29 while the table grew unbounded, 8k → 29k, until restart).
  Logging honors `RUST_LOG` again — the stray `with_max_level(TRACE)`
  leaked NTCP2 full-hex frames even with `RUST_LOG=info,...` (~3 GB per
  10 h of logs); the default filter is now `info`.

- Peer test publishing: **the msg 7 Address block is no longer adopted as
  our external SSU2 endpoint** (`ssu2.rs`). Live regression (2026-10-03,
  live14): one Charlie reported the source port of our msg 6 (a NAT
  mapping that differed from the proven claim) — the old code published
  it, poisoning the SSU2 address in the RouterInfo (port 1056 instead of
  2082), after which every later peer test probed the wrong port
  (`firewalled` forever). The endpoint published when the direct probe
  (msg 5) arrives now stands; a differing msg 7 value is only logged at
  debug level. Matches the C++ reference, which never publishes from msg 7 (it uses it
  for the symmetric-NAT check only). Verified live15: RI SSU2 v4+v6 =
  2082, peer test `claim 2082 → msg5 → publish → complete`.

- External IP detection: **IPv4 resolvers filter out IPv6 answers before
  the majority vote** (`external_ip.rs`). Live regression (2026-10-03,
  live13): the dual-stack host reached `ifconfig.me/ip` over IPv6 while
  `api.ipify.org` timed out — 1×v6 + 1×v4 + timeout has no consensus, so
  `advertise_direct` degraded to UNPUBLISHED NTCP2/SSU2 addresses.
  `detect_v4_via_resolvers` now keeps only v4 answers (`v4_only`), which
  restores the published v4 endpoints (verified live14: v4+v6
  NTCP2/SSU2 addresses with `OfR` caps); the now-unused generic
  `detect_via_resolvers` was dropped. Test:
  `v4_only_filters_v6_answers`.

- Data structures: **published LS2 sets now carry the destination's own
  encryption key section**. The builders previously emitted `numKeys=0`,
  which the managed reference rejects outright (`LeaseSet2.readBytes`, "Bad key count") and
  which leaves the C++ reference unable to ratchet (its ratchet needs the advertised
  key; a key-less set fails with a static-key mismatch). `build_signed_ls2`
  / `build_signed_ls2_with_flags` / the offline builder now insert one
  section `(crypto_type, identity key)` for X25519-based crypto types
  (4..=7) when the caller passes no extra keys; callers (destination
  publish, ELS2 inner set) need no changes.

- NetDB: **daily routing key for all DHT closeness decisions**. Floodfill
  selection previously used raw XOR over RouterHashes; both references
  compute `SHA256(ident || YYYYMMDD)` first (the C++ reference `CreateRoutingKey`,
  the reference source, applied inside `NetDb::GetClosestFloodfill(s)` and
  `GetExploratoryNonFloodfill`). All our target selection (publishes,
  store floods, lookup misses/search replies, exploratory answers) now
  matches the network's placement, so our stores land on the same
  floodfills real peers query for that key. Also: zero-key DatabaseLookup
  /DatabaseStore messages are dropped, and store floods exclude our own
  hash and the flooded ident (the C++ reference `NetDb::Flood`).

- I2NP: **type 20 (`DataMessage`) is decodable** in the full frame, NTCP2
  short frame and garlic clove parsers. It was previously accepted by the
  enum/encoder but rejected by every decoder, so any peer tunneled usage
  datagram addressed to us was dropped as "unknown I2NP type".

- SSU2: **HolePunch/PeerTest packets from PQ peers (version 3/4) are
  classified**, matching the C++ reference, which performs no version filter for
  out-of-session types; previously `ver == 2` made us unreachable as the
  Charlie of a v4 introduction. **Duplicate data packets are no longer
  dispatched twice** (the C++ reference `ProcessData` handles the payload only when the
  packet number is new; the immediate-ack flag still registers), and
  **gzip-compressed RouterInfo blocks are accepted and produced**:
  The C++ reference compresses when the raw RI does not fit the packet and only
  fragments if gzip does not fit either; we rejected the flag (`Gzip
  RouterInfo` was a guaranteed session failure with any peer whose
  RouterInfo is large) and always fragmented ourselves.

- Ratchet: **Termination blocks are honored** — the session is removed
  immediately (the C++ reference removes it inside the block handler and expires the
  tag set), instead of continuing to use a session the peer has closed.

- NetDB: **lease-set DatabaseStore values are sent raw** (the C++ reference
  `CreateDatabaseStoreMsg(LeaseSet)` / the managed reference `DatabaseStoreMessage` parity):
  no 2-byte size prefix and no gzip — only RouterInfo uses the
  `[size][gzip]` form. We previously compressed every store type, so
  foreign floodfills could not parse (and never stored) our LS2 / ELS2 /
  meta stores, and we could not decode their raw lease-set stores either:
  outbound publications vanished silently and b33 lookups were always
  answered with a `DatabaseSearchReply` miss. `DatabaseStore::encode` and
  `decode` are now store-type aware (RouterInfo keeps `[size][gzip]`,
  lease sets are raw with an the C++ reference `MAX_LS_BUFFER_SIZE` cap); regression
  test `database_store_lease_sets_are_sent_raw`. With this fix the whole
  encrypted-address chain is live-verified against the real network: ELS2
  publication is accepted and served by floodfills, b33 names resolve
  (`b33: resolved.b32.i2p name`), and a stream through an ELS2-wrapped
  meta lease set reaches its sub-destination and echoes.

- Destinations: **lease set publication delivery** — a publication that
  reached no peer (no live sessions to the closest floodfills at the first
  maintenance tick after startup) is now retried on the next tick instead
  of waiting for the next lease change (`LeaseManager::mark_unpublished`).

- Router: **router-directed messages are queued when no session exists**.
  `send_i2np_to_router` previously only launched a tunnel attempt (which
  drops router delivery unless the peer is the tunnel endpoint) and nudge
  a dial, so messages sent during a cold start were lost. The message is
  now also queued for the dialed session (the C++ reference `Transports::SendMessage`
  semantics) and flushed into the session once it establishes (observed
  live: `dial-on-demand: flushed queued messages into new session`).

- Router: **preemptive tunnel rotation for destination pools**. When a
  pool is at target strength and an established tunnel passes
  `tunnel_max_age_ms × preemptive_rotation_pct` (default 80 %), the
  successor build now starts immediately (both directions) so it is
  promoted before the old tunnel is pruned. Previously replacements only
  began after expiry, which left a destination without a valid lease for
  minutes while builds timed out during network churn (observed live).
  Skipped while another build is pending or the pool is over-strength, so
  the overlap is exactly one extra tunnel.

- Router: redirected logs no longer contain ANSI escape sequences —
  tracing styling is enabled only when stdout is a terminal
  (`I2P_LOG_ANSI=1`/`0` forces a choice). Field extraction from
  `*> debug.log` captures no longer needs escape stripping.

- Router: destination sends now retry over other outbound tunnels when the
  picked tunnel's gateway has no live session. During transport churn the
  send failed with `no session for peer`, which stalled destination traffic
  (observed live: every server→client SYN-ACK failed while the client→server
  direction worked). `dest::send_plan` now excludes the failed build id and
  retries up to three times, falling back to other tunnel pools.

- Streaming: the receive-side choke advertisement mapping was swapped
  relative to the C++ reference — `DELAY_REQUESTED = 65534` (peer receive queue full) now
  resets the window, `65535` (large receive gap) sets the choking2 state,
  matching `Stream::ProcessOptions` exactly.

#### Audit remediation run — plan stages 1–8

- Streaming (interop): **SYN/SYN-ACK/CLOSE are signed and verified**. The
  SYN/SYN-ACK builders emit FROM + MAX_PACKET_SIZE + SIGNATURE options
  (NO_ACK while no packet has been received; the C++ reference NACK-ident trick with
  the remote hash only for stream id 0), the CLOSE/FIN packet is signed over
  the whole packet with the signature bytes zeroed, and inbound packets are
  verified against the FROM identity (the C++ reference /
  The managed reference `Connection`). The offline-signature path now sets the verified flag
  after a successful check (it previously always rejected), unsigned
  CLOSE/RESET are rejected unless the session is bridge-authenticated, and
  `StreamingDestination::set_local_identity` applies the identity to live
  streams.

- SAM: `SESSION CREATE` replies `SESSION STATUS RESULT=OK DESTINATION=<b64>`
  (the PrivateKeys blob peers expect, accepted back later), `DUPLICATED_ID`
  on a live duplicate, case-insensitive `DESTINATION=TRANSIENT`,
  `DEST GENERATE` replies `DEST REPLY PUB=… PRIV=…`, `HELLO` answers
  `NOVERSION`, `PING` echoes the tag, `STREAM CONNECT` no longer swallows
  bytes buffered after the status line, `STREAM ACCEPT` reports the peer's
  full identity, `STREAM FORWARD` always answers `STREAM STATUS RESULT=OK`
  (PORT required, else `I2P_ERROR`), DATAGRAM/RAW received lines carry
  `SIZE=`, and NAMING failures reply `RESULT=INVALID_KEY`/`KEY_NOT_FOUND`.

- I2CP: framing fixed to `[length:4][type:1]` (length excludes the type
  byte); the client's first `0x2A` byte is consumed; `CreateSession` bodies
  are parsed (identity/options/date/signature) with Ed25519 verification and
  duplicate-session rejection; `MessageStatus` is only sent for non-zero
  nonces (accepted=1 / no-tunnels=16, unknown sessions warn+drop);
  GetDate/HostLookup/DestLookup/GetBandwidthLimits/ReconfigureSession reply
  bodies implemented.

- NetDB: flood reply-token confirmations (DeliveryStatus), own-hash store
  drops, LeaseSet admission rules (floodfill-only), token-gated floods with
  next-day (`and_next_day`) replication, expired lease sets are no longer
  served, and publications carry reply tokens.

- Ratchet: the C++ reference 120-second restart window — an established X25519 session
  that cannot be restarted is ignored (empty blocks, manager `unwrap`),
  a restartable one is dropped so the NS path proceeds; terminated sessions
  are pruned in `tick`; the inbound tag window grows towards 160.

- SSU2: `NewToken` is sent in `SessionCreated` (the C++ reference
  `SSU2_TOKEN_EXPIRATION_THRESHOLD` gating, `expires − threshold` on the
  wire) and stored for future sessions, including data-phase `NewToken`
  blocks; token lifetimes default to the C++ reference's 52 min / 9 min
  (`ssu2_token_max_age_secs` default `52*60`); `SessionConfirmed`
  fragmentation honors the session/path MTU (`min(confirm budget, session
  max payload)`, the C++ reference `AdjustMaxPayloadSize`); handshake clock skew is
  enforced (a skewed `SessionRequest` gets a Retry with reason 7 and is
  never admitted; a skewed `SessionCreated` is surfaced as a router clock
  error, handshake continues); `PathChallenge`/`PathResponse` implemented
  (endpoint migration challenged first, adopted on a matching response,
  The C++ reference reserved-range gate with `set_check_reserved`); PeerTest msgs 2/4
  and relay introductions carry the referenced peer's RouterInfo (gzip when
  smaller, separate datagram when needed), received RI blocks are fed into
  the NetDB store path, and Charlie tolerates the RI arriving alongside the
  probe.

- Router: **transit cap defaults to the C++ reference's 5 000** (`max_transit_tunnels`,
  congestion classes now engage); **RI caps use the right namespace** —
  bandwidth class (`L`/`O`/`P`/`X`), floodfill `f`, reachability `R`/`U`
  and congestion `D`/`E`/`G` assembled by
  `RouterInfo::update_caps_property` (bandwidth from the configured
  limits, `U` while firewalled, proven endpoints publish `R`), with a
  congestion recheck every 11 min (+0–130 s jitter) that republishes the
  RI when the state changes; **exploratory lookups go through the
  exploratory tunnels** (own RouterInfo attached, reply tunnel = inbound
  exploratory tunnel via the DatabaseLookup delivery flag) with a direct
  fallback for floodfills we are connected to; **UPnP leases are
  permanent and rechecked every 20 min** (the C++ reference
  `UPNP_PORT_FORWARDING_INTERVAL`), and the mappings are removed on
  shutdown.

- I2NP: **DatabaseLookup reply-tunnel support** in the two reference implementations wire
  layout (`[key][from][flags][replyTunnelId:4 if flag 0x04][numExcluded:2]
  [excluded…]`, `from` = reply-tunnel gateway when the flag is set) and
  replies are routed to `from` (resolved through the NetDB) instead of the
  transport source, or wrapped in a `TunnelGateway` for the reply tunnel.

**Changed (defaults):**

- Router: `max_transit_tunnels` default lowered 25 000 → 5 000 (the C++ reference
  `DEFAULT_MAX_NUM_TRANSIT_TUNNELS`); `ssu2_token_max_age_secs` default
  30 s → 52 min (the C++ reference `SSU2_TOKEN_EXPIRATION`); published RI `caps` no
  longer carry the address-level `B` flag (the C++ reference `UpdateCapsProperty`
  namespace).

#### P2 polish — batch A (I2NP/garlic)

- I2NP: legacy ElGamal garlic builds/decode the outer `[length:4]` prefix
  and the existing-session path uses the established session key;
  embedded garlic-clove I2NP headers carry a random msgID and an 8-second
  expiration instead of zeros; the non-I2P
  `build_ecies_garlic`/`decrypt_ecies_garlic` helpers were removed.

- I2NP: decoders (`decode_full`, RouterInfo `DatabaseStore`,
  `DatabaseSearchReply`, `VariableTunnelBuild(Reply)`,
  `ShortTunnelBuild`, `TunnelGatewayMsg`) now tolerate trailing bytes like
  both references; the RouterInfo inflate cap is the C++ reference-strict
  (`0 < size < 3072`); `DatabaseLookup` validates the excluded list
  (≤512, not truncated) and lookups are accepted only when received
  directly on a floodfill; the managed reference `FAKE_HASH` store key is dropped;
  encrypted garlic cloves (flag 0x80) consume their 32-byte session key;
  fixed-size encoders (`TunnelDataMsg`, `encode_full`,
  `TunnelGatewayMsg`) validate/clamp their length fields instead of
  emitting malformed frames.

#### P2 polish — batch B (SSU2)

- SSU2: Retries for protocol-version mismatch / clock skew no longer carry
  a stale NewToken; TokenRequest retries echo the client connID; the
  responder sends a QuickAck right after establishing; keepalives carry a
  Padding block (min 8) + immediate-ack request on a 15 s ± 4 s cadence;
  the DateTime block is sent only every 256 packets; idle timeout is 165 s
  (`SSU2_TERMINATION_TIMEOUT`) and a datagram arriving while Closing
  re-sends the Termination (reason 2); duplicate SessionConfirmed
  fragments are deduplicated instead of failing the handshake; PeerTest
  links expire after 60 s; the half-open cap documentation no longer
  cites a non-existent the C++ reference constant.

- SSU2: termination bookkeeping matches the C++ reference `m_TerminationReason` — the
  recorded reason is the one we sent (including the automatic
  `TerminationReceived` reply), `ClosingConfirmed` is exposed via
  `closing_confirmed()` and the router defaults were aligned to
  `ssu2_idle_timeout_secs = 165` / token lifetime 52 min / half-open 64.

#### P2 polish — batch C (router services)

- Tunnels: destination pools default to 3 hops; the router's own pool
  builds ≥ 3 one-hop outbound tunnels (plus the local zero-hop inbound)
  instead of 1–3-hop mixed builds; lifetime 660 s with 86 % rotation;
  failed tunnels are recreated on the same hop chain; pool maintenance and
  tunnel tests run on a 10 s cadence with up to 3 distinct pairs per tick
  and a one-cycle test timeout; at most 3 build requests per direction and
  cycle; hop selection skips high-congestion peers (`D`/`E`/`G` caps) and,
  with `avoid_same_family`, peers sharing the previous hop's `/24`・`/56`
  subnet or `family`.

- NetDB: RouterInfos older than 27 h are rejected at insert (the C++ reference
  `NETDB_MAX_EXPIRATION_TIMEOUT`, with the 1-minute startup grace).

- Peers: `IsBad` gained the C++ reference's `checkIsKnown` rule fed by new tunnel
  build counters; tier thresholds follow the managed reference
  capacity/speed/integration structure; idle profiles (22 min) are pruned.

- Publish: initial RouterInfo publish retries every 10 s until a floodfill
  store succeeds; the 39-min republish interval carries 0–105 s jitter.

#### P2 polish — batch D (remaining backlog)

- SSU2: Address blocks now surface the sender's observed endpoint
  (`PayloadHandler::on_address` → `take_observed_address` →
  `on_observed_address`), which records it (`set_ssu2_last_observed`) and
  adopts an external IP only when none is known (reserved ranges
  ignored); ack handling follows the C++ reference `HandleAckRange` (one RTT sample
  per range, EWMA α = 0.125, `rto = clamp(1.8·rtt, 100, 2500 ms)`,
  congestion window grows to 256 and halves on a resend sweep, resends
  repeat the stored plaintext payload verbatim with a fresh packet
  number); PQ hybrid **version 3** (ML-KEM-512,
  `Noise_XKhfschaobfse+hs1+hs2+hs3_25519+MLKEM512_ChaChaPoly_SHA256`) is
  implemented and offered when enabled (`enable_pq512` /
  `connect_with_mtu_and_version(..., 3)`), with the managed reference's '4'-then-'3' dial
  order; version 4 stays the default.

- Tunnels: the exploratory pool uses the C++ reference's O = 3±1 / I = 2±1 lengths
  (`outbound_length` / `inbound_length` / `length_variance`) and client
  pools prefer high-bandwidth peers (active list HB-first, random picks
  restricted to HB when enough exist).

- Peers: NTCP2/SSU2 handshakes report the verified peer
  (`TransportHooks::on_peer_verified(peer_key, ri, addr)`); a
  published-host/observed-address mismatch on a > 90 min-old RouterInfo
  marks the profile `duplicated` (rejected by `is_bad_roll`).

- Profiles: full the managed reference `CapacityCalculator` port (stale windows, stretch,
  attenuation, recent-decline halving, 0.4/0.5/0.1 blend, new-profile
  penalty, established bonus, unreachable/class-L/send-success
  adjustments) fed by recorded build outcomes
  (`BuildOutcome::{Accepted,Rejected,Failed}`).

- Publish: initial and periodic RouterInfo publishes walk the closest
  floodfills one at a time with a fresh store, our hash as reply router
  and a random odd `reply_token`; the DeliveryStatus arm records the
  token and the loop waits ≤ 1.6 s per target (30 s overall deadline).
  `published` (and `published_with_ip`) is only set on a confirmed store.

- Reseed: signer certificates are keyed by X509 **issuer CN**
  (`i2p_crypto::rsa::load_certificate_issuer_cn`); the
  `signer_at_domain` → `signer@domain` filename form and the bare stem
  stay as fallbacks, and the loader also probes the reference-style
  `certificates/reseed` directory.

- Bandwidth: the limiter implements the managed reference's `FIFOBandwidthRefiller` burst
  model — a normal queue capped at one second at the burst rate plus
  saved burst credit capped at 60 s of burst-rate traffic — with
  configurable burst rates (`bandwidth_in_burst_kbps` /
  `bandwidth_out_burst_kbps`, defaults 300/60 KBps, clamped up to the
  base rate, hot-appliable). `0 = unlimited` (the C++ reference semantics) and the
  inbound accounting-only + socket-backpressure model stay documented
  divergences.

- Daemon: `--daemonize` / `-d` background the router on Unix —
  fork, `setsid`, a second fork, `chdir("/")`, `umask(022)`, stdio to
  `/dev/null` or appended `<data_dir>/logs/router.{out,err}` — performed
  *before* the Tokio runtime exists (fork + threads are unsound), so
  `main` now launches `async_main(daemonize)` on an explicitly built
  runtime. Windows keeps the process in the foreground (services are the
  platform equivalent).

#### P2 polish — batch E (audit §3 notes)

- Streaming: resends use the plain measured RTO (no exponential growth;
  The C++ reference `HandleResendTimer` caps it back to `INITIAL_RTO`, and `resent`
  follows the 3×RTO rule); a NACK no longer shrinks the congestion window
  (the C++ reference compiles loss-based control out) while still triggering the
  immediate retransmission; the send path implements the C++ reference's pacing slots
  (one packet per `pacing_time`, remainder carried over;
  `test_pacing_limits_packets_per_slot`).

- Streaming/DataMessage interop (critical): destination `DataMessage`
  bodies now carry the I2CP envelope `[size:4][gzip]` with the ports and
  protocol in the gzip header (`i2p_i2np::i2cp`, the C++ reference
  `CreateDataMessage`/`ClientDestination::HandleDataMessage` parity,
  stored-deflate like `GzipNoCompression`), and the plain
  `[size:4][payload]` framing for I2CP session destinations. Previously
  the raw payload was sent, which no the two reference implementations destination can parse.

- HTTP proxy: the fresh-stream retry is limited to safe methods
  (GET/HEAD/OPTIONS/TRACE) — a POST can no longer execute twice.

- NTCP2: data-phase errors send a Termination block (reasons 4/9/10)
  before the session drops; clock skew is enforced (m1 answered with
  SessionCreated then closed; m2 fails the handshake; data-phase DateTime
  → Termination 7); oversized outbound I2NP messages are dropped, not
  fatal; the SessionCreated padding is bounded like the SessionRequest
  side; `connect_via_router_info` honors the address `pq` option.

- Ratchet: Alice keeps and replenishes her NSR tag set after
  establishment (late/duplicate NSRs accepted); New Session DateTime is
  validated (±60 s when present); established sessions expire at the C++ reference's
  8/10 minutes (`CheckExpired`: receive-idle 600 s **and** send-idle
  480 s) with a fresh New Session on the next send after >90 s idle;
  outgoing messages are capped at `I2NP_MAX_MESSAGE_SIZE` (62708).

- LS2/NetDB: clients honor LS2 key sections (section key wins over the
  identity key; ML-KEM sections mark the peer hybrid); LS2/MetaLeaseSet2
  parsing applies the C++ reference's 12-minute time sanity window (inner ELS2 sets
  validated at the outer published epoch); the signing key/signature
  length table matches the C++ reference for P-521 (132) and RSA (256/384/512) with a
  fail-closed key extraction; unknown address transport styles are
  skipped instead of rejecting the RouterInfo.

- SSU2 M1–M9 confirmed fixed (stage 6) and documented in the audit table;
  M22 (padding policy) documented as a deliberate divergence. Still open
  (documented): SOCKS5 UDP ASSOCIATE (needs the I2P datagram transport),
  the client/NetDB/NTCP2/ratchet notes listed in the audit's batch E
  section, and the live-network re-verification (now including the I2CP
  envelope).

---

## [0.2.0] - 2025-09-11
### Added
- NAT Introduction: HMAC16 auth (v1/v2), timestamp window, replay filters; per-version req/reply counters and RTT aggregates.
- PeerTest: scheduler with retries, progress stream + completion future, cancellation API; early-fail reasons (Disabled, NoIntroducerKey); per-reason counters and RTT aggregates.
- Active path selection (NAT): sliding vote window with quorum + dwell (hysteresis); IPv4/IPv6 support; metrics (switch_count, last_votes, active_v4/v6); ENV knobs `SSU2_NAT_ACTIVE_WINDOW_SIZE`, `SSU2_NAT_ACTIVE_DWELL_MS` and config fields `ssu2_nat_active_window_size`, `ssu2_nat_active_dwell_ms`.
- Tests: expanded suite incl. NAT Intro accept/reject, PeerTest flows, RTT/RTO adaptation, congestion behavior; ACK encode/decode unit test.

### Changed
- Docs: README updated with active path config/metrics. Minor clarifications in SSU2 sections.

### Fixed

- Assorted test flakiness and borrow/move issues in PeerTest scheduler.
