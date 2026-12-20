# SSU2 Transport (spec engine)

The crate implements the SSU2 wire protocol and follows the reference wire
behaviour. Module map:

- `handshake_spec.rs` — Noise_XK chaobfse choreography: SessionRequest →
  (Retry) → SessionCreated → SessionConfirmed, hs1/hs2/hs3 MixHash order,
  ChaCha20 header/metadata obfuscation, self-referential header masks,
  SessionConfirmed fragmentation, data-phase KDF, Retry/TokenRequest.
- `data_phase.rs` — data datagrams (§2.8), payload blocks (DateTime, I2NP,
  FirstFragment/FollowOnFragment, Termination, Ack, Address, RouterInfo,
  Padding, PeerTest, Relay*), fragment assembler, ack-window adapter.
- `wire.rs` — headers (8-byte conn IDs in the C++ reference byte layout, big-endian
  packet numbers, type/flags; short = 16 bytes, long = 32), block codecs,
  message/block type constants.
- `transport.rs` — `SpecUdp`: UDP routing by connID, handshake retransmit,
  RTO retransmission of unacked data, prompt ACKs, keepalive/idle
  terminations, half-open cap, relay tags, introductions/hole punches,
  out-of-session peer-test links (msgs 5–7).
- `session_spec.rs` / `registry.rs` — per-session state machine and registry.
- `relay.rs` / `peer_test.rs` — validated relay/peer-test helpers shared with
  the router wiring (`crates/i2p-router/src/ssu2.rs`).
- `lib.rs` — thin `Ssu2Transport` wrapper (UDP dispatch → `SpecUdp`) plus the
  `TransportHooks` surface; used by integration tests.

## Golden vectors

`tools/gen_ssu2_vectors.py`, `tools/gen_ssu2_handshake_vectors.py` and
`tools/gen_ssu2_data_vectors.py` generate byte-exact fixtures (from-scratch
Python X25519/Poly1305/HKDF, self-checked against RFC 7748/8439/5869). The
Rust tests assert them in `tests/ssu2_wire_format.rs`,
`tests/ssu2_data_phase.rs` and `tests/wire_primitives.rs`.

## Live-tunable knobs

`SpecUdp::set_tuning(idle_timeout_secs, token_expiration_secs,
half_open_limit)` — wired to `ssu2_idle_timeout_secs`,
`ssu2_token_max_age_secs`, `ssu2_half_open_limit` in `i2p-config`; applied at
startup and hot-applied from the web console (the values are read on each
tick/datagram, no restart required).

## Status

Spec-compliant and interop-verified against the C++ reference: full handshake, data phase
with fragmentation, prompt ACKs + RTO, keepalive/idle, relay machinery,
peer tests (all seven messages) and Alice-side introductions. See
`docs/TRANSPORT_STATUS.md` for the milestone log and the known symmetric-NAT
limitation.

The pre-spec prototype (custom 54-byte headers, AES-CBC handshake, streams,
congestion control, path manager, bloom replay) was removed in the
2026-09-18 audit.
