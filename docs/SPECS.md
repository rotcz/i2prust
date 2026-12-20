# Specifications and references

## External (normative)

- NTCP2 transport: https://i2p.net/en/docs/specs/ntcp2
- SSU2 transport: https://i2p.net/en/docs/specs/ssu2
- I2NP: https://i2p.net/en/docs/specs/i2np
- ECIES-X25519-AEAD-Ratchet (destination crypto stack):
  https://i2p.net/en/docs/specs/ecies
- Encrypted LeaseSet (ELS2: blinding, encryption, DH/PSK client auth):
  https://i2p.net/en/docs/specs/encryptedleaseset
- Common structures (RouterInfo, addresses, identities):
  https://i2p.net/en/docs/specs/common-structures
- I2P proposals referenced by this project: 123 (new NetDB entries —
  LS2 / ELS2 / meta LS2 store types), 144 (ECIES-X25519 ratchet),
  149 (b32 addresses for encrypted LS2 — the `.b32.i2p` b33 format).
- Noise Protocol Framework: https://noiseprotocol.org/noise.html
- Cryptographic choices: Noise XK (25519 / ChaChaPoly / SHA256), X25519,
  Ed25519 / RedDSA / ECDSA / DSA, ChaCha20-Poly1305, SipHash-2-4 (NTCP2
  length masks), ChaCha20 (SSU2 header masks / key obfuscation).

The project aligns with the I2P specification set, not IETF RFCs; where the
I2P specs reference RFCs (RFC 7748, RFC 7539/8439, RFC 2104, RFC 5869,
FIPS-197, FIPS-180-4), the code comments cite them as well.

## Project documents

The full, maintained index is [`docs/README.md`](README.md) — it states the
status of every audit (open / closed / historical), the language of each
document and the order to read them in. It is the only place that list is kept;
this section names the entry points only, so the two cannot drift apart.

- `docs/ROADMAP.md` — **start here**: current state, next workstreams
  (W1–W9), verification gate, register of deliberate divergences.
- `docs/PLAN_W1_W9.md` — the W1–W9 workstreams with the criterion that closes
  each item; its open list doubles as the roadmap item register (A1.x, S1, …).
- `docs/TRANSPORT_STATUS.md` — current transport conformance and known
  limitations.
- `docs/AUDIT_FULL_2026-11-26.md` — the newest audit: documentation currency
  plus the first deep analysis of a running router from its own logs.
- `../tools/README.md` — which analysis script does what, and the pipeline for
  reading a multi-GB live log.
- `crates/i2p-transport-ssu2/docs/SSU2.md` — crate-level SSU2 module map,
  golden vectors, tuning knobs.
- `rfc_noise_protocol_framework.md`, `rfc_ntcp2_i2p_transport.md`,
  `rfc_ssu2_i2p_udp_transport.md`, `rfc_ecies_x25519_aead_ratchet.md` —
  protocol descriptions as implemented, each verified against the official
  spec **and** the code (see the verification-notes appendix in each; the
  NTCP2/SSU2 editions predate the 2026-09-24 PQ-hybrid additions).
- `README.md` — user-facing overview; `CHANGELOG.md` — release notes;
  `task_progress.md` — engineering log (Russian); `CONTRIBUTING.md` —
  build/test/style conventions.
