# Transport Protocol Status

## NTCP2 (TCP Transport) ✅ SPEC-COMPLIANT (wire compat 2026-09-04; session-lifecycle hardening 2026-09-15/18; PQ 3/4/5 + host-mismatch/RI-store 2026-09-24..28; admission gate + log throttling 2026-10-24; replay cache, buffered reader, frame batching 2026-10-28/30)

NTCP2 is the primary TCP-based transport for I2P, using the Noise_XK handshake pattern:
`Noise_XKaesobfse+hs2+hs3_25519_ChaChaPoly_SHA256`

Wire compatibility with the two reference implementations I2P was established after a crypto audit that fixed:
- Noise init: `ck = SHA256(protocol_name)`, `h = SHA256(ck)` (null prologue), then `MixHash(rs)`
- AEAD nonces are little-endian (`[0u8;4] || n.to_le_bytes()`), handshake and data phase
- Data-phase KDF: `Hkdf::new(Some(ck), &[])` (salt=ck, empty IKM — not the reverse)
- SipHash length masks come from `sipkeys_ab/ba` of the spec KDF (no custom labels)
- SessionConfirmed is sent RAW (`48 + m3p2Len` bytes, no length prefix) and carries the
  real signed RouterInfo in m3p2; `m3p2Len` is advertised in SessionRequest options
- I2NP messages in the data phase use block type 3 with the 9-byte NTCP2 short header
  (expiration in seconds); idle sessions close with Termination(2) (the C++ reference
  parity — no periodic keepalive)
- `RouterKeys::ident_hash()` matches `IdentityEx::ident_hash()` (KEY certificate [5,0,4])
- I2P base64 alphabet (`A-Za-z0-9-~`) is used for all wire-facing base64 (`s`, `i`,
  RouterHashes, destinations)

### Handshake Flow
```
Alice (initiator)                    Bob (responder)
     |                                     |
     |--- SessionRequest ----------------->|  [AES-CBC(X):32][AEAD(options):32][padding]   (raw)
     |                                     |
     |<-- SessionCreated ------------------|  [AES-CBC(Y):32][AEAD(options):32][padding]   (raw)
     |                                     |
     |--- SessionConfirmed --------------->|  [m3p1:48][m3p2:m3p2Len]   (raw, RI block inside m3p2)
     |                                     |
     |<===== Data Phase (AEAD) ===========>|  [obfs len:2][ChaChaPoly frame with blocks]
```

### Implementation Status
- ✅ Noise_XK handshake per spec (init / KDF order / nonce / MixHash verified against the C++ reference)
- ✅ AES-CBC obfuscation of ephemeral keys (key = peer IdentHash, chained IV)
- ✅ AEAD (ChaCha20-Poly1305) options encryption
- ✅ Data phase with spec SipHash length obfuscation (sipkeys_ab/ba)
- ✅ the C++ reference idle lifecycle (no periodic keepalive; idle ~120 s → Termination(2) with the received frame count)
- ✅ I2NP block framing (type 3, 9-byte short header); the per-session dedup window was removed in batch I (the C++ reference has none) — duplicates are filtered by the router-level window (the managed reference `InNetMessagePool` analogue)
- ✅ RouterInfo block in SessionConfirmed (built, signed, validated by Bob)
- ✅ Via RouterInfo connection (connect_via_router_info)
- ✅ Async session task with inbound message support
- ✅ IdentHash = SHA256(serialized IdentityEx) — consistent across crates
- ✅ TransportHooks for session events
- ✅ Wire-format regression tests against a hand-rolled spec Bob/Alice
  (`tests/ntcp2_wire_format.rs`)
- ✅ PQ-hybrid sessions 3/4/5 (`XKhfs` + `e1`/`ekem1`; `ntcp2_version`
  default 4, `pq` published/parsed, 1-in-4 classic downgrade — batch H)
- ✅ Hybrid `e1` **variant auto-detection** (2026-10-23): the responder no
  longer assumes its own `ntcp2.version` for the token length. It reads
  816 → 1200 → 1584 bytes incrementally and adopts the variant whose AEAD tag
  verifies (protocol name per size), then replies with `ekem1` in the same
  variant. The `e1` stage has its own 3 s deadline (peers that mark X hybrid
  and then send nothing no longer pin a task for 10 s) and logs
  `configured=`/`detected=`/`e1_len=`. Live80 (2.5 min): 177 hybrid
  handshakes negotiated (`K768->K768`), 181 peers marked hybrid and sent no
  `e1`. Tests: `hybrid_e1_variant_is_detected_from_the_tag`,
  `hybrid_e1_stall_is_bounded_by_its_own_deadline`,
  `hybrid_e1_garbage_is_rejected`, `pq_server_accepts_other_family_members`.
- 📊 Inbound traffic profile (2026-10-24, live86/live87 — diagnostic only,
  no behaviour change): the router takes ~660 inbound `SessionRequest`s per
  minute (~11/s) from a very wide set of peers (2280 distinct addresses in
  the first 4 min) and **none** of them fails the classic options AEAD —
  i.e. this is genuine router traffic, not scanning. Split: ~75 % classic
  (all accepted), ~25 % carry the hybrid marker, of which ~40 % negotiate
  `e1` and ~60 % stall. The stalled class sends exactly `32 + U[0,63]` bytes
  after `X` (jitter-free uniform histogram over 759 samples) — a classic
  msg1 plus random padding, matching the managed reference's `PADDING1_MAX = 64`
  — yet the marker is set and no ML-KEM
  material ever arrives. Six key derivations (XK/XKhfs × marker-cleared/
  marker-mixed × `n=1` × empty-AD) all fail to authenticate those bytes, so
  the peers are not speaking any dialect we can adopt: they announce PQ and
  then send a classic-sized message. They are now cut off after 3 s; the
  probe logs `classic_ok/hybrid_n0_ok/xk_u_n1/xk_u_noad/xk_mark_ok/
  hfs_mark_ok` plus `peer=` on every m1, so a future peer-side fix or a new
  dialect shows up in one run.
- 📊 SessionConfirmed validation is the second big filter (2026-10-24):
  521 of 2451 inbound m3s (21 %) are rejected in ~5 min, dominated by
  `router.version` 0.9.56 (449) / 0.9.57 (58) from 597 distinct peers — the C++ reference `NETDB_MIN_ALLOWED_VERSION` (0.9.58) ban of non-high-bandwidth old
  routers. Parity is intentional; the volume means a
  large slice of the dialing population is older than the network minimum.
- ✅ Inbound admission control (2026-10-24, `gate.rs`): every accepted
  connection takes a slot from `InboundGate` — at most
  `MAX_CONCURRENT_HANDSHAKES` (128) in flight and `IP_MAX_ATTEMPTS` (6)
  attempts per IP per `IP_ATTEMPT_WINDOW` (60 s), on top of the C++ reference's
  one-in-flight-per-IP rule (`m_PendingIncomingSessions`, the reference source).
  The slot is released at establishment (the C++ reference `AddNTCP2Session`,
  the reference source), not at termination, and every error path releases
  it through `Drop`. Refusals (duplicate / busy / over-budget) are logged
  throttled. The 3 s `e1` deadline is unchanged.
- ✅ Expected-outcome log throttling (2026-10-24, `log_throttle.rs`): a
  public port repeats `hybrid e1 read timeout`, `SessionConfirmed rejected`
  and gate refusals on every re-dial. Each class is now emitted once per IP
  per 5 min **and** at most 10 times per class per minute (the flood is a
  unique-IP sweep, so per-IP alone is not enough), with `suppressed=<n>` on
  the next line; repeats stay at DEBUG (`ntcp2::handshake=debug`). Measured
  in live89: e1 stalls 142 → 20 and version rejections 159 → 26 in the same
  wall-clock window, and the per-IP budget fired for a peer stuck in a
  re-dial loop. Repetitive per-event INFO chatter in the router
  (`replaced existing session for peer` ×387 / 2 min,
  `sent DatabaseSearchReply (exploratory)`, `RouterInfo not newer`) was moved
  to DEBUG — the C++ reference logs its equivalents at DEBUG too.
- ✅ Session-registry accounting (2026-10-24): `session_count` is the number
  of peers with a route (one entry per peer, NTCP2 **and** SSU2 share the
  map), so it cannot be compared with the TCP socket count directly.
  `/api/status` now reports `ssu2_sessions` (`Ssu2Handle::
  registered_session_count`), making the split observable: live89 reported
  `sessions=1652`, `ssu2=693`, `tcp_in=1120`. `prune_closed_sessions` still
  runs in the NetDB GC pass for entries whose channel died without a
  watcher.
- 📄 Upstream bug isolated and documented (2026-10-24): the "marker without
  KEM" peers are the managed reference PQ initiators — `OutboundNTCP2State` discards the
  length returned by `HandshakeState.writeMessage` and sends
  `MSG1_SIZE + padlen1` (64 + 0..63) instead of the PQ message, so the KEM
  public key and the encrypted options never leave the peer while the PQ
  marker is set. Two managed-runtime peers deadlock on PQ the same way. See
  `docs/UPSTREAM_NTCP2_PQ_MSG1_TRUNCATION.md` (report only — no adaptation
  on our side).
- ✅ Host mismatch terminates with reason 17 in-session; RouterInfos from
  SessionConfirmed / data-phase RI blocks go to the NetDB via
  `on_peer_router_info` (batch J4)

### Divergences closed (2026-10-01, see `docs/AUDIT_FULL_2026-10-01.md` §3)
- ✅ Data-phase malformed block: valid blocks before it still process and
  the rest of the frame is skipped, matching both references
  (`parse_blocks_lenient`).
- ✅ Missing `router.version` counts as version 0 → reason 17 for
  non-high-bandwidth peers.
- ✅ Missing `s` option → S_MISMATCH(16), identity-key fallback removed
  (the managed reference).
- ✅ SessionCreated crypto failure → the peer is marked unreachable
  immediately (`TransportHooks::on_unreachable`, the C++ reference).

### Key Files
- `crates/i2p-transport-ntcp2/src/session.rs` — Session lifecycle
- `crates/i2p-transport-ntcp2/src/frame.rs` — Length-prefixed framing
- `crates/i2p-transport-ntcp2/src/lib.rs` — Transport entry points
- `crates/i2p-crypto/src/noise.rs` — Noise_XK symmetric state

---

## SSU2 (UDP Transport) ✅ SPEC-COMPLIANT (interop-verified against the C++ reference; sharded engine + worker receive pool 2026-10-30)

The spec engine lives in `crates/i2p-transport-ssu2` (`transport::SpecUdp`):
16-byte obfuscated short headers (8-byte conn IDs in the C++ reference wire layout,
big-endian packet numbers, type/flags; long headers extend to 32 bytes),
`Noise_XKchaobfse+hs1+hs2+hs3_25519_ChaChaPoly_SHA256`, Retry/token
anti-DoS, fragmented SessionConfirmed, block-based data phase.

### Interop milestones (verified live against the C++ reference)
- Full handshake: SessionRequest → (Retry) → SessionCreated → SessionConfirmed
  (incl. fragmented confirmations) — established sessions with the C++ reference.
- Data phase: I2NP send/receive (incl. fragmentation of large messages),
  prompt ACKs, RTO retransmission with the C++ reference timings (`SSU2_INITIAL_RTO`
  540 ms, up to 6 transmits), keepalive / idle termination (reasons 2/14).
- Relay machinery: all three roles wired — introducer (per-session random
  tags issued by the engine, RelayRequest → RelayIntro forwarding, Charlie's
  RelayResponse relayed back to Alice verbatim; enabled with
  `advertise_direct`), firewalled target (accept RelayIntro → RelayResponse
  + HolePunch type 11, connIDs derived from the nonce) and connector
  (RelayRequest → forwarded RelayResponse → direct SessionRequest).
- Peer tests: all seven messages verified against the C++ reference (msg1→msg4
  accepted with code 0; msg6/msg7 with the observed external endpoint),
  out-of-session msgs 5-7 intake.
- Firewalled operation: the RouterInfo carries live introducers
  (`ih{i}`/`itag{i}`/`iexp{i}`) and is republished on change; peers then treat
  us as "reachable via introducers" for their peer tests.
- Alice-side introduction: after an accepted RelayResponse the direct session
  to Charlie opens with the pre-agreed connIDs + issued token
  (`connect_after_introduction`).
- 2026-09-30 hardening: ACK ranges (the C++ reference `CreateAckBlock` port, golden
  vectors), session replacement reason 22 + stale-connID tombstones,
  PathChallenge roaming (72 s timeout → Termination; a valid response
  migrates the session), `FragmentAssembler` cleanup from the tick (30 s),
  send-side congestion-window gate.

### Direct reachability (updated 2026-10-02)

Port forwarding is in place on the deployment box (UDP 2082 / TCP 2048):
`advertise_direct` proves and publishes v4+v6 endpoints (peer test msg5
received, direct address proven and republished; see `task_progress.md`
2026-10-02). Symmetric-NAT-only setups still cannot prove a direct SSU2
address without forwarding.

### Removed legacy (2026-09-18 audit)

A pre-spec custom UDP pipeline (own headers, AES-CBC handshake, streams,
congestion control, PathManager/bloom-replay/active-path machinery) lived
disabled in the crate and was excised together with its config fields
(`ssu2_nat_*`, `ssu2_path_*`, `ssu2_hs_amp_*`, `ssu2_pt_*`, `ssu2_bloom_*`).
Live-tunable knobs are `ssu2_idle_timeout_secs`, `ssu2_half_open_limit`
and `ssu2_token_max_age_secs` (`SpecUdp::set_tuning`; hot-applied from the
web console).

### Key Files
- `crates/i2p-transport-ssu2/src/handshake_spec.rs` — Noise_XK choreography
  (golden-vector tested)
- `crates/i2p-transport-ssu2/src/data_phase.rs` — data packets, payload
  blocks, fragmentation/reassembly
- `crates/i2p-transport-ssu2/src/wire.rs` — headers, masks, block codecs
- `crates/i2p-transport-ssu2/src/transport.rs` — `SpecUdp` engine (routing,
  RTO, introductions, peer-test links)
- `crates/i2p-router/src/ssu2.rs` — router wiring (dialing, introducers,
  peer tests, introductions)
- `crates/i2p-core/src/router_info.rs` — SSU2 address options (`s`/`i`/`v`,
  introducers)

---

## Data plane (2026-10-21/22 audit)

The reference implementations were several times faster at comparable tunnel
counts; the gap came from timers and lifecycle, not from the wire format.
Full write-up: `docs/AUDIT_FULL_2026-10-22.md`.

- **SSU2 ACKs are sent on receipt** (`send_payload_with_ack_flags` right after
  the session borrow ends, the C++ reference `SendQuickAck` from `ProcessData`/`FlushData`,
  with `last_ack_base` dedupe). Previously only the maintenance tick ACKed
  and that tick reused the 1 s handshake-retransmit constant, so every peer's
  congestion window could grow just once a second.
  `MAINTENANCE_TICK_INTERVAL` is now 100 ms while handshake retransmission
  keeps its own 1 s gate. Probe (`udp_bulk_throughput_probe`, 1000 × 1 KiB,
  lossless loopback): **7.99 s / 122 KB/s → 0.08 s / 12.2 MB/s** (window 256,
  RTO 100 ms). On real paths the gain is bounded by RTT and loss.
- **NTCP2 frames are written in one syscall** (length prefix + encrypted frame
  in one buffer) instead of two `write_all` calls, so the 2-byte length no
  longer goes out as its own small segment (Nagle / delayed-ACK interaction).
- **Streaming timers run at 50 ms** (`spawn_streaming_loop`: `Stream::tick`
  quick-ACK/resend timers plus the outbox drain; was 1 s). Removes up to a
  second of latency before an application's first packet leaves the router.
- **Tunnel expiry is anchored to creation** (`TUNNEL_EXPIRATION_TIMEOUT_MS` =
  660 s, `TUNNEL_EXPIRATION_THRESHOLD_MS` = 60 s). Selection (sends, tests,
  leases) skips tunnels in their last minute, pool pruning/rotation age from
  `created_ms`, and expiring tunnels stop counting as current. Previously a
  tunnel stayed in service for the build duration *plus* the full 660 s —
  sends into that window were lost. Effect: tunnel-test success 36 % → ~79 %
  (27 ok / 7 timeout), `unknown_inbound_data` = 0.
- **Diagnostics in `GET /api/status`**: per inbound tunnel
  `received_msgs`/`delivered_msgs`/`received_kb`/`suspect`, per outbound
  `sent_msgs`, and the global `unknown_inbound_data`, `dial_queued`,
  `send_failed`; every tunnel test logs the hop `router.version` list.
- **Measured end to end through real 3-hop chains** (byte-verified echo,
  warm pools): 256-byte round trip 2.3–2.5 s; 4 KB first byte 2.6 s with
  3 416/4 096 bytes inside 23.5 s (before the ratchet/timer fixes the same
  test either stalled at the first cell or took 38 s). Remaining variance is
  packet loss on third-party hops; see the audit's open items.

---

## Tunnel build handling (router)

- Congestion-based build rejection mirrors the C++ reference: the
  transit level is `100 * transit_count / max_transit_tunnels` (default
  **2000**, config / web console; audit A3 lowered it from 5000 — raise it
  for a floodfill); FULL rejects every
  build with retCode 30, MEDIUM..FULL rejects probabilistically. Duplicate
  transit tunnel ids are rejected with 30 instead of replacing the existing
  tunnel.
- Short builds (types 25/26) use the same policy in
  `handle_short_tunnel_build`.
- A timed-out test strikes the **outbound** leg once per partner
  (`test_fail_partners`) and the **inbound** leg on every strike: an outbound
  tunnel is failed only after failing with `TEST_FAILURES_TO_FAIL` (2)
  different peers, while a bad gateway still dies fast, and an inbound tunnel
  with `received_msgs == 0` two minutes after failing a test is dropped
  (`DEAD_INBOUND_MIN_AGE_MS`). Before this (live122) one dead gateway failed
  both legs of every pair it appeared in: 1 909 timeouts, 1 170 removals in
  6.7 h and client pools stuck at `out=0/10`; after it (live124, 11 min) the
  tests run 461 ok / 76 timeout and the client pools hold `out=13/10` and
  `out=18/10`.
- Tunnel liveness tests are scoped per pool (`MAX_ACTIVE_TESTS_PER_POOL = 3`,
  The C++ reference `TunnelPool::TestTunnels`): out→in pairs are chosen inside the pool,
  so a router hosting several client destinations no longer shares one
  global budget of three tests (audit P-03). Hops 2..n are selected in one
  ranked pass through `ProfileManager::select_peers` with a per-hop
  `hop_acceptable` re-check (audit P-03 as well).

---

## 2026-11-16 - third-party audit: transport and tunnel hardening

Details: `docs/AUDIT_TRIAGE_2026-11-16.md`. Transport-visible behaviour:

- **Tunnel builds**: request-time window - age <= 8 min (the C++ reference `MAX_REQUEST_AGE_ECIES`)
  and at most 5 min in the future (`MAX_REQUEST_FUTURE`), applied through
  `build_request_time_ok` to both record layouts (`request_time_minutes * 60`).
- **Tunnel data**: duplicate-IV filter (`IvReplayWindow`, 30 s / 4096 entries)
  before any decryption, i.e. The managed reference `BloomFilterIVValidator`.
- **SSU2**: the retry-token table is capped (`MAX_INCOMING_TOKENS = 4096`,
  expired entries first, then the soonest-expiring one) instead of only being
  pruned periodically.
- **I2NP fragmentation**: `FragmentAssembler::incomplete` is capped at 64
  messages (`MAX_INCOMPLETE_MESSAGES`).
- **Hop selection**: one hop per `family` (normalised case/whitespace) in both
  the first-hop and the ranked loop, matching the managed reference `SelectionCollector`; family
  certificate verification exists in `families.rs` but is not yet consulted
  (W9 in `docs/PLAN_W1_W9.md`).

---

## 2026-10-28/30 — security and performance audit follow-up

Details: `docs/AUDIT_FULL_2026-10-28.md` §13 (security) and
`docs/PERF_AUDIT_2026-10-29.md` (performance). Behavioural summary:

**NTCP2**
- Inbound `SessionRequest` replay cache (byte-identical `X` rejected before
  any DH) and an aborted handshake that drains the socket then closes with a
  0–50 ms random delay, so the refusal class is not readable from timing.
- The socket is split: frames are read by a dedicated task over a 32 KiB
  `BufReader` (one syscall per frame) instead of inside the send/idle
  `select!`, where a partially consumed frame used to be dropped together
  with its already-advanced length mask (silent stream desync).
- Outbound frames batch up to 8 I2NP blocks (`MAX_BATCH_MESSAGES`) with one
  padding block and one AEAD tag per frame (the C++ reference `SendI2NPMsgs`);
  `TCP_NODELAY` is set on both directions.

**SSU2**
- Engine state is sharded: 8 `Mutex<Sessions>` shards keyed by `conn_id`,
  plus one small `Mutex<GlobalState>` for the endpoint-keyed tables
  (`conn_of`, `tokens`, `outgoing_tokens`, `pending_token`,
  `peer_test_inbox`) and our own keys. Lock order is always global → one
  shard; never two shards. Session-state AEAD for sends runs outside the
  lock (`reserve_data_send` + `encrypt_reserved_data`).
- The receive loop hands datagrams to 4 workers sharded by `conn_id`
  (per-session order preserved), so a slow handshake or a pending UDP send
  cannot stall the socket.
- Handshake completion is event-driven: `watch_state`/`publish_state` feed
  `Ssu2Handle::dial` and the introduction path, replacing the 100 ms
  `state()` polls; the per-session 1 s ownership poll is gone (the check now
  rides the existing 10 s maintenance tick).
- A tag index in `InboundSession` makes ECIES receive-tag lookups O(1), and
  destination garlic is dispatched by tag owner first, so only the owning
  hosted destination performs an unwrap (previously every destination ran a
  full X25519 New-Session attempt).

**Data plane / NetDB**
- Streaming loop wakes every 5 ms while the outbox is non-empty, 50 ms when
  idle; HTTP-proxy/SAM/BOB pumps use one fixed 20 ms interval outside
  `select!` and exit immediately on a terminal stream state.
- NetDB production dump is binary (`netdb.dat`), written outside the lock;
  `random_peers` is reservoir-sampled; floodfill lookups use a hash index.

## Path MTU (SSU2)

- Config: `ssu2_mtu4` / `ssu2_mtu6` (the C++ reference `ssu2.mtu4`/`ssu2.mtu6`),
  clamped to 1280..1500, web-console editable and **applied immediately**
  (plan Step 2.1): the engine picks the new per-family value up, the
  `SessionConfirmed` cap follows, and the `RouterInfo` republish uses the
  same resolution. Existing sessions keep their own ramped budget, exactly
  as with a startup value. Unset means **auto-detect**
  (`crates/i2p-router/src/mtu.rs`, the managed reference: up adapters only,
  loopback/APIPA/IPv6 link-local filtered, he.net 1472 / route48 1420 IPv6
  quirks; Windows `GetIpInterfaceEntry` per-adapter `NlMtu` with an adapter
  fallback, Linux `getifaddrs` + sysfs `mtu`, macOS/BSD `AF_LINK`
  `if_data.ifi_mtu` with `IFF_UP`). A specific bind address selects its own
  adapter; a wildcard bind selects the adapter that owns the OS-chosen
  **egress address**, and only when no egress match exists the smallest
  interface of the family — the managed reference's fallback loop — and finally the 1500
  default. Detection is cached for 60 s and invalidated by a config change.
  `mtu::resolve()` returns every value with its provenance (config /
  interface-bind / interface-egress / interface-min / quirk / default), the
  interface name and the egress address; the same resolution feeds the
  RouterInfo and the console.
- Per-session data-path MTU (the managed reference `PeerState.adjustMTU`): every session
  starts at the 1280 floor and ramps by 64 bytes per acknowledged datagram
  that filled the current MTU (loss measured as an EWMA of retransmissions
  < 5 %, with the `nextInt(_mtuDecreases)` dampening), and backs off by 64
  when such a datagram is retransmitted. The ceiling is `min(our path MTU,
  peer evidence)`, where peer evidence is the advertised RouterInfo `mtu`
  option (authoritative, honoured down to 1280 — the C++ reference
  `AdjustMaxPayloadSize`) or the size of a received handshake datagram
  (`len + IP+UDP`, the managed reference `InboundEstablishState2`, only above the 1280 /
  1318 / 1338 floors).
- In-band MTU scan (plan Step 2.1): discovery is fully decoupled from
  content. Two seconds after a session is established the engine sends an
  empty `Data` ping (`DateTime` when due + `Ack` + `Padding`, padded so the
  IP packet is exactly the probed size, header flag
  `IMMEDIATE_ACK_REQUESTED`), one at a time, 500 ms apart. The first ping
  probes the ceiling (one datagram proves a clean 1500-byte path); a step
  that is not acked twice (timeout `max(2 * RTO, 600 ms)`) or that the local
  kernel refuses with `EMSGSIZE` narrows the upper bound, and the following
  pings take the median of the standard steps
  (`1280, 1320, 1360, 1400, 1420, 1440, 1452, 1472, 1480, 1492, 1500`), so
  PPPoE `1492`, 6in4 `1480` and WireGuard `1420` are found in a handful of
  pings instead of a `+64` ramp that stopped at 1472. An ACK lifts
  `data_mtu` to the proven step at once; a lost ping **never shrinks** the
  working MTU. Silence is not evidence: a ping that times out while the peer
  sent nothing is retried without touching the bounds, and a vanished peer
  abandons the scan instead of capping the ceiling. A completed scan is
  re-checked 180 s later while the working MTU is still below the ceiling.
  No `I2npMessage` is ever padded past `data_mtu` for probing, so a probe
  can no longer cost a message or an RTO.
- Uplink consensus (plan Step 3.1): every completed scan feeds a per-family
  `UplinkMtuEstimator` with `(peer IP, proven MTU)`, deduplicated by peer
  subnet (`/16` for IPv4, `/32` for IPv6; 16-entry window, 30-minute TTL).
  One fresh witness at or above the configured MTU proves the uplink is not
  the limiter; only when at least four independent subnets all stay below
  it does the engine infer a ceiling from their maximum (PPPoE `1492`,
  6in4 `1480`, VPN `1420`, RA `1280`). A scan whose result a peer capped
  (`peer_mtu` or a fragmentation budget) is rejected — one narrow peer must
  not lower our own estimate — while an authoritative local `EMSGSIZE`
  counts as a sample. New sessions start at `min(configured, inferred)`,
  except one full-range re-probe session per 15 minutes, so a removed
  tunnel lifts the cap automatically. The values are exposed as
  `probed_uplink4/6` and `uplink_samples4/6` in `Ssu2MtuSnapshot`.
- Uplink publication (plan Step 3.2): the consensus reaches the published
  `RouterInfo` through a callback installed at transport start. It narrows
  `FamilyMtuInfo::effective` (source `ssu2-probed`), so the `mtu=<N>` SSU2
  option, the displayed path MTU and the `pq` decision all follow the
  measured uplink — a manual `ssu2_mtu4/6` below the measurement still
  wins, and a wider re-probe simply returns to the detected value. A family
  whose effective MTU cannot carry the hybrid handshake (`< 1318` IPv4 /
  `< 1338` IPv6) stops advertising `pq=4`, so peers no longer dial a
  `ML-KEM-768` `SessionRequest` our uplink would drop. A real change
  invalidates the cached RouterInfo (generation-stamped, so a build that
  was in flight cannot resurface the old values) and requests a republish,
  debounced to one per 3 minutes while a re-probe oscillates.
  `update_config` drops the accumulated samples when `ssu2_bind_host` or
  `ssu2_mtu4/6` changes, and `/api/status.mtu` plus the Overview MTU card
  show the probed uplink and the number of witness subnets.
- Per-session payload budget: `mtu − IP header (20/40) − UDP (8) − 32`
  (16-byte SSU2 header + 16-byte AEAD tag) — the C++ reference
  `SSU2Session::AdjustMaxPayloadSize`, recomputed on every MTU change.
  `SessionConfirmed` is capped per address family by the whole-IP ceiling
  `confirm_mtu4 = mtu4` / `confirm_mtu6 = mtu6` (default
  `CONFIRM_MTU_DEFAULT = 1500`; the audit MTU-7 per-family split is kept) and
  by the session ceiling. Until the path MTU is confirmed the confirmation is
  built at the protocol-safe 1280 bytes per fragment and carries only a small
  random Padding block (0-15 bytes), never a fill up to the local MTU: a
  1500-byte DF confirmation was dropped on every PPPoE/tunnel/VPN path
  (2026-12-10, SSU2 audit SSU-05). The builder converts the ceiling into its
  payload budget with the family's IP/UDP headers, fragments the RouterInfo
  across up to 15 parts (spec §4.5) and checks every serialized fragment
  against the ceiling (2026-12-09, client-perf audit §10.2 — the former `− 64`
  cap fragmented confirmations one datagram earlier than necessary).
- The RouterInfo SSU2 address advertises `mtu` (decimal string, the C++ reference
  `WriteToStream`) only when it differs from 1500; a configured value below
  the floor is advertised as the clamped 1280 (the managed reference clamps and warns) rather
  than hidden. Each published address carries its own family's value (the
  dual-stack path used to swap them). The option is parsed on peers' RIs
  (`Address::ssu2_mtu`).
- `Don't Fragment` + `EMSGSIZE` (plan Step 2.2): the UDP socket sets DF
  where the platform supports it (Windows `IP_DONTFRAGMENT` /
  `IPV6_DONTFRAG`, Linux `IP_MTU_DISCOVER`/`PMTUDISC_DO`, macOS/iOS
  `IP_DONTFRAG`, FreeBSD 15.0+ `IP_DONTFRAG = 67` /
  `IPV6_DONTFRAG = 62`), per family, with a dual-stack socket carrying both.
  An `EMSGSIZE` from `send_to` shrinks that session's `data_mtu` immediately
  instead of waiting for the RTO blackhole. Every failure is best-effort: a
  socket without DF still binds and works.
- Socket buffers (plan Step 2.1): `bind_udp_for_bandwidth` sizes
  `SO_RCVBUF`/`SO_SNDBUF` from the bandwidth limit on every platform
  (128 KiB..= 4 MiB, 200 ms of traffic), halving the request down to the
  128 KiB floor when the kernel refuses it, and logs the granted sizes so a
  buffer the kernel capped (`rmem_max`, `kern.ipc.maxsockbuf`) is visible.
- Bounded peer PMTU cache (plan Step 2.2): up to 2048 per-IP entries with a
  20-minute TTL remember the confirmed `data_mtu` and a proven ceiling from
  a session that closed after real traffic (`packets_sent ≥ 5` and either a
  blackhole or `data_mtu > 1280`). A new session to the same IP starts at
  the cached MTU instead of the 1280 floor and honours the cached ceiling;
  hits are counted and exposed in `/api/status.mtu`.
- Zero-latency coalescing (plan Step 2.2): when several small I2NP messages
  are already queued for one session, `drain_send_queue` packs up to 8 whole
  blocks into one datagram under the current payload budget. A single queued
  message is sent immediately (no added latency); oversized messages still
  go through `send_fragmented`, and a deferred batch is requeued in order.
- MTU panel (`/api/status.mtu`, plan Steps 3.1/3.2): the Overview tab shows,
  at the moment of display, the local resolution per family (configured,
  OS-detected with interface/egress IP, quirk, effective + source badge, RI
  advertisement, PQ gate), the engine values (`mtu`, `max_payload`,
  `confirm_mtu`, socket DF), the live `Established` session aggregates
  (`data_mtu`/`large_mtu`/`max_payload` min/avg/max, distribution buckets,
  peer caps, probe evidence, dynamics counters, PMTU cache) and the
  streaming-layer MTU. The Profiling → Peers table carries a per-peer
  `data_mtu / large_mtu` column with `max_payload`, advertised MTU and probe
  in the tooltip.
- Out-of-session datagrams (hole punches, peer tests) pad to the
  family-specific budget instead of the fixed 1440.
- Live-verified 2026-09-23 (`debug_mtu1.*`): `ssu2_mtu4=1400` →
  `SSU2 path MTU configured mtu4=1400 mtu6=1500 payload4=1340
  payload6=1420`; sessions establish and tunnel builds (~1.5 KB messages
  fragmented into 1340-byte datagrams) promote within a second.
- Detection live-verified 2026-11-30 on the development host: adapters report
  IPv4 1500 / IPv6 1480, so the detector publishes `mtu=1480` for IPv6 only
  and leaves IPv4 at the 1500 default. The managed reference's `NetworkInterface.getMTU()` and
  The C++ reference's `IP_ADAPTER_ADDRESSES::Mtu` read the adapter-level field, which is the
  smaller of the two families (1480 here); we refine it per family with
  `GetIpInterfaceEntry` (`NlMtu`) and fall back to the adapter field.
- Roaming PathChallenge implemented (2026-09-30): a remote endpoint change
  triggers a challenge; while challenging, the payload budget drops to
  `SSU2_MIN_PACKET_SIZE` and the congestion window is 16 (the C++ reference
  `AdjustMaxPayloadSize(SSU2_MIN_PACKET_SIZE)` parity); the drop is now
  transient — the ramp restores the MTU after acks, as in the managed reference. A valid
  PathResponse migrates the session. Since the SSU2 audit (2026-12-10,
  SSU-01) only an authenticated, non-replayed `Data` packet may start a
  validation, the challenge is repeated on a spec §5.4 doubling schedule,
  and an unanswered challenge returns to the confirmed path (MTU and window
  restored) when it still carries authenticated traffic; only an old path
  that went silent too ends the session at the 72 s timeout (NORMAL_CLOSE).
  Tests: `udp_path_challenge_*` and
  `udp_forged_or_replayed_datagram_does_not_move_the_path` in
  `crates/i2p-transport-ssu2/tests/ssu2_transport_udp.rs`.

### Divergences closed (2026-10-01, hardening batch 3)

- ✅ The initiator reaches `Established` on the peer's first Ack (new
  `SpecState::ConfirmedSent`; the C++ reference `SSU2Session::HandleAck`), not when the
  SessionConfirmed is sent.
- ✅ A SessionConfirmed from a non-high-bandwidth peer below 0.9.58 is
  refused (the C++ reference); the confirmed RouterInfo is stored
  in the NetDB through the regular no-token DatabaseStore path
  (the C++ reference `AddRouterInfo`).
- ✅ Token lifetimes match the C++ reference: Retry token 9 s
  (`SSU2_TOKEN_EXPIRATION_TIMEOUT`), NewToken 52 min
  (`SSU2_NEXT_TOKEN_EXPIRATION_TIMEOUT`), 2 s expiry threshold.
- N1–N3 addressed 2026-10-01 (batch 7): by-router-hash registry covered
  (`SessionRegistry::add_by_router_hash`), host-mismatch reject + ban
  events wired end-to-end, `eRejectAll` half termination timeout.
  The 2026-10-03 audit caveats (unreachable `MarkDuplicated`, SSU2 ingress
  not consulting the ban list) are resolved in the fix batch: SSU2 ingress
  drops new sessions from banned IPs (the C++ reference) and the
  duplication mark now uses the C++ reference's `isOlder` NetDB comparison
  (`NETDB_EXPIRATION_TIMEOUT_THRESHOLD` = 2 min) — see
  `docs/AUDIT_FULL_2026-10-03.md` §12 (M1/M2).
- LOW batch (§13): the 2 s token threshold now accepts equality
  (`exp >= now + 2 s`, the C++ reference `FindOutgoingToken`); the host check and s-ban
  apply to every source — the loopback exemptions were removed for strict
  reference parity, and a non-IP published host
  counts as unpublished like the C++ reference's typed hosts.

### 2026-10-02 updates
- IPv6-direct: UDP listener bound via `socket2` with `only_v6=false`,
  v4-mapped ingress canonicalized, plain-v4 destinations mapped on send;
  SSU2 addresses published per family (v4+v6) under `advertise_direct`
  (live-verified against the real network). Since 2026-12-02 both NTCP2 and
  SSU2 publish a family only when the transport socket serves it (a
  `0.0.0.0` bind never advertises IPv6), and the IPv6 address itself comes
  from the host's global interface address rather than from a peer report.
- Short tunnel builds (types 25/26): the router initiates them when every
  hop supports ECIES + >= 0.9.51; replies arrive via a forwarded
  `ShortTunnelBuild` or tag-garlic; live runs show both reply paths and
  0 unwind failures (audit 2026-10-03 §1.2).

## 2026-12-09 — network-client performance remediation (audit 2026-12-07)

Remediation of `docs/NETWORK_CLIENT_PERF_AUDIT_2026-12-07.md` by steps P01–P22
of `docs/NETWORK_CLIENT_PERF_REMEDIATION_PLAN_2026-12-08.md`; the per-step
journal, tests and command results are in
`docs/NETWORK_CLIENT_PERF_REMEDIATION_PROGRESS_2026-12-08.md`. Transport- and
data-plane-visible behaviour:

- **SSU2 resend registration (P15).** A datagram enters the retransmit table
  before it is handed to the socket, so an ACK that arrives before the send
  returns is no longer lost; a failed send re-queues the entry with its
  original next-send time instead of dropping the attempt.
- **SSU2 PMTU lifecycle (P15).** `SessionConfirmed` stays at the protocol-safe
  1280 bytes per fragment with a small random Padding block until the path
  MTU is confirmed (see the Path MTU section; SSU2 audit SSU-05/19); a
  v4 `SessionRequest` that cannot carry the ML-KEM variant is answered with
  Retry reason 20 and Alice fails that handshake instead of silently
  downgrading to the classic mode; a stored fragment that no longer fits the
  shrunken path closes the session with a Termination after
  `MTU_STUCK_TIMEOUT` (5 s) and is counted as `mtu_blocked_resends`, so the
  acknowledged I2NP message is retried on another transport instead of being
  dropped silently (SSU-14).
- **SSU2 send ownership and drop classes (P17).** The router pump hands the
  I2NP message to the engine by ownership (no clone per datagram), and the
  refusal paths are separated so congestion, staleness and an oversized
  packet are distinguishable in the counters.
- **Transit queues and shaper (P16).** Per-peer and whole-router forward
  queues with packet/byte ceilings (`FORWARD_QUEUE_MAX_*`), a bounded hold of
  `FORWARD_HOLD_MAX_MS` (2 s) for a cell waiting behind a slow next hop, and
  shaper accounting that charges the class actually shaped.
- **NTCP2 verified signature seal (P19).** The RouterInfo whose signature was
  verified in SessionConfirmed continues as a sealed `VerifiedRouterInfo`, so
  the NetDB store path does not re-verify it under a lock.
- **NetDB (P18).** Verification runs outside the global NetDB lock, and the
  floodfill selection re-checks exclusion live (`flood_avoid_now`) instead of
  trusting a snapshot taken before the walk.
- **Queue metrics (P21).** `/api/status` and the console Resources tab expose
  queue depth/bytes/oldest, dispatcher drops and p95/p99 latency histograms
  (`latency`, `http_requests`, `stream_outbox_state`, `mtu_blocked_resends`).
  The documents carry counters and ages only — no request content, no
  destination or client identifiers.

Measured: `udp_bulk_throughput_probe` (release, five interleaved series)
median **15 419 KB/s** (14 120–15 756) against the pre-change tree's
**14 463 KB/s** (11 201–15 586) — +6.6 %, inside the run-to-run spread and not
a regression. The end-to-end two-router client A/B stand is blocked in the
current environment (two loopback routers cannot form a floodfill without a
globally routable address; journal P23), so the client-path latency gain is
**not** measured on a real path yet; per-crate suites, clippy and the release
probes above are green. The full-workspace suite is the closing step P25.
