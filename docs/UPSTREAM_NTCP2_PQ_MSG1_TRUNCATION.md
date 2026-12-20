# Interoperability note: a companion implementation truncates the PQ (XKhfs) NTCP2 message 1

Status: **report upstream, do not adapt on our side** (2026-10-24).

## Symptom on our side

A public router measures ~660 inbound `SessionRequest`s per minute. About
25 % of them set the hybrid PQ marker (MSB of the last byte of the decrypted
`X`), and of those ~60 % never send an `e1` token:

```
WARN incoming conn error peer=[…] err=hybrid e1 read timeout (got 64 of 816 bytes)
```

Measured shape of the stalled class (759 samples, live84/live86): exactly
`32 + U[0,63]` bytes after `X`, a flat uniform histogram — i.e. a **classic**
message 1 (`X || AEAD(options, 32)`) followed by 0..63 random padding bytes,
while the marker bit claims PQ. The padding range is a fingerprint:
`PADDING1_MAX = 64`; the C++ reference's padding would be `rng() % 223` for a
classic request (`NTCP2_SESSION_HANDSHAKE_MAX_SIZE = 287`).

None of six independent key derivations authenticates those 32 bytes (XK and
XKhfs × marker-cleared / marker-mixed `X` × nonce 1 × empty AD), which rules
out "a dialect we are missing": the bytes are not an AEAD block of this
handshake at all.

## Root cause (the managed reference, PQ NTCP2 initiator)

The managed reference builds a message 1 whose length is fixed by `MSG1_SIZE`:

| Line | Code | Note |
|---|---|---|
| 56 | `MSG1_SIZE = KEY_SIZE + OPTIONS1_SIZE + MAC_SIZE` | 64 — the **classic** size |
| 118–140 | `len += MAC_SIZE + EncType.MLKEM{512,768,1024}_X25519_INT.getPubkeyLen();` | the buffer is sized for the KEM public key |
| 233 | `int padlen1 = _context.random().nextInt(PADDING1_MAX);` | 0..63 |
| 279 | `_handshakeState.writeMessage(_tmp, 0, _tmp, KEY_SIZE, OPTIONS1_SIZE);` | for `XKHFS_*` this writes `X \|\| KEM pub \|\| AEAD(options)` and **returns the real length**, which is discarded |
| 294 | `_context.random().nextBytes(_tmp, MSG1_SIZE, padlen1);` | padding placed at offset 64, i.e. on top of the KEM public key |
| 302 | `_con.wantsWrite(_tmp, 0, MSG1_SIZE + padlen1);` | **only `64 + padlen1` bytes are sent** |

So a PQ initiator sends `X` plus the first 32 bytes of its own **plaintext**
KEM public key — the ML-KEM material and the encrypted options are never
transmitted. The receiving side expects the extra block:

```text
case 4:
    extralen = MAC_SIZE + EncType.MLKEM768_X25519_INT.getPubkeyLen();
   ...
int sz = MSG1_SIZE + extralen;
if (remaining + _received < sz) { /* wait for more data */ }
```

The peer's parser confirms the intended layout:

```text
len = localHybrid.getPublicKeyLength();
...
localHybrid.getPublicKey(message, messagePosn);   // into message 1
```

The consequence is not specific to us: **two managed-runtime peers deadlock on
PQ the same way** (each side sends 64+padding bytes and waits for `MSG1_SIZE +
extralen`), and a managed-runtime initiator paired with the C++ reference fails
the same way. The marker is still set (`_tmp[KEY_SIZE - 1] |= 0x80` whenever
`_version != 2`, `:288`), which is why the peer *looks* PQ-capable on the wire.

## Suggested fix upstream

```text
int written = _handshakeState.writeMessage(_tmp, 0, _tmp, KEY_SIZE, OPTIONS1_SIZE);
int extra = written - MSG1_SIZE;                 // 0 for classic, MAC_SIZE + pubkeyLen for PQ
if (padlen1 > 0) {
    _context.random().nextBytes(_tmp, written, padlen1);
    _handshakeState.mixHash(_tmp, written, padlen1);
}
_con.wantsWrite(_tmp, 0, written + padlen1);
```

(i.e. use the length returned by `writeMessage` for both the padding offset
and the write length instead of the constant `MSG1_SIZE`).

## How to verify the fix from our side

With `RUST_LOG=info,ntcp2::wire=debug`, a managed-runtime peer that used to log

```
hybrid e1 read timeout (got 64 of 816 bytes)
```

must instead log

```
NTCP2: hybrid e1 variant negotiated configured=K768 detected=K768 e1_len=1200
```

The responder-side probe (`classic_ok / hybrid_n0_ok / xk_u_n1 / xk_u_noad /
xk_mark_ok / hfs_mark_ok`, `crates/i2p-transport-ntcp2/src/session.rs`) is
kept for exactly this kind of follow-up: if a *new* dialect appears, one run
shows which derivation authenticates.

## What we do meanwhile

Nothing protocol-wise. The stalled handshakes are cut at the 3 s `e1`
deadline (`HANDSHAKE_E1_TIMEOUT`), the per-IP attempt budget and the global
handshake cap (`crates/i2p-transport-ntcp2/src/gate.rs`) keep a sweep from
costing more than a handful of slots, and the log line is throttled
(`crates/i2p-transport-ntcp2/src/log_throttle.rs`).
