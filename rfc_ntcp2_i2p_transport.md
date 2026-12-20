Network Working Group                                          I2P Project
Request for Comments: NTCP2                                  September 2026
Category: Standards Track / Protocol Specification
Language: English

   NOTE (implementation record): the body of this document describes the
   classic NTCP2 handshake and predates the 2026-09-24 PQ-hybrid
   additions (proposal 169: ML-KEM variants carried as `pq=3|4|5` with an
   `XKhfs`-style message 1). The hybrid path is documented in
   `docs/TRANSPORT_STATUS.md` and `docs/UPSTREAM_NTCP2_PQ_MSG1_TRUNCATION.md`;
   this file is kept as the base-specification record.


                 Specification of the NTCP2 Protocol
      (NIO Transport Control Protocol Version 2 for I2P)

Abstract

   This document contains a formal specification of the NTCP2 transport
   protocol (NIO Transport Control Protocol v2) used by the anonymous
   I2P network (Invisible Internet Project). NTCP2 provides an
   authenticated, point-to-point (router-to-router) connection over TCP
   that resists deep packet inspection (DPI) and active probing. The
   protocol is built on the Noise Protocol Framework
   (Noise_XK_25519_ChaChaPoly_SHA256) with extensions for message-length
   obfuscation, ephemeral-key obfuscation and built-in padding.

Status of This Document

   This document is a protocol standard specification for the I2P
   community. Distribution is unlimited. It was verified against the
   official NTCP2 specification (https://i2p.net/en/docs/specs/ntcp2)
   and against the live i2p-rust implementation (see the verification
   notes at the end). The ML-KEM hybrid additions (address option
   `pq=3|4|5`, 2026-09-24) are covered in §8.

Table of Contents

   1. Introduction................................................ 2
      1.1. Purpose and Scope...................................... 2
      1.2. Terminology............................................ 2
   2. Cryptographic Primitives and Parameters..................... 2
      2.1. Base Noise Framework................................... 3
      2.2. Extended Protocol Identifier........................... 3
      2.3. Algorithms Used........................................ 3
   3. Handshake Phase............................................. 4
      3.1. Key Exchange Scheme (Noise XK)......................... 4
      3.2. Ephemeral Key Obfuscation.............................. 4
      3.3. Message 1: SessionRequest.............................. 5
      3.4. Message 2: SessionCreated.............................. 6
      3.5. Message 3: SessionConfirmed............................ 7
   4. Data Phase.................................................. 8
      4.1. Frame Format and Length Obfuscation (SipHash-2-4)...... 8
      4.2. AEAD Encryption (ChaCha20-Poly1305).................... 9
      4.3. Data-Phase Key Derivation.............................. 9
   5. Payload Block Format........................................ 10
      5.1. Block Header.......................................... 10
      5.2. Block Type Registry................................... 10
      5.3. DateTime Block (Type 0)............................... 11
      5.4. Options Block (Type 1)................................ 11
      5.5. RouterInfo Block (Type 2)............................. 11
      5.6. I2NP Message Block (Type 3)........................... 12
      5.7. Termination Block (Type 4)............................ 12
      5.8. Padding Block (Type 254).............................. 13
   6. NetDB Publication and Addressing........................... 13
   7. Security Considerations.................................... 14
      7.1. DPI and Traffic Classification Resistance............. 14
      7.2. Replay Protection and Clock Skew...................... 14
      7.3. AEAD Authentication Error Handling.................... 14
   8. Post-Quantum Hybrid Extension (ML-KEM).................... 15
   9. References................................................. 16


1. Introduction

1.1. Purpose and Scope

   NTCP2 (NIO Transport Control Protocol v2) provides secure transport
   of I2NP (I2P Network Protocol) messages between point-to-point nodes
   (routers) of the I2P network over TCP.

   NTCP2 replaces the legacy NTCP v1 protocol, removing its
   vulnerability to automated DPI-based identification and reducing
   computational load through modern elliptic-curve and symmetric
   ciphers.

1.2. Terminology

   The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT",
   "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY" and "OPTIONAL" in this
   document are to be interpreted as described in [RFC2119] and
   [RFC8174].

   The document uses the following party designations:
   * Alice (initiator): the node that opens the TCP connection and
     starts the handshake.
   * Bob (responder): the node that accepts an incoming TCP connection.
   * RH_A, RH_B: 32-byte SHA-256 hashes of Alice's and Bob's
     RouterIdentity.
   * s_a, s_b: Alice's and Bob's static X25519 keys.
   * e_a, e_b: Alice's and Bob's ephemeral X25519 keys.


2. Cryptographic Primitives and Parameters

2.1. Base Noise Framework

   NTCP2 is based on the Noise Protocol Framework [NOISE] and uses the
   `Noise_XK` key-exchange pattern:

     Alice (s_a, e_a)                  Bob (s_b, e_b)
     ------------------------------------------------
     <- s_b (known in advance from NetDB)
     e_a, es                           -> (SessionRequest)
     e_b, ee                           <- (SessionCreated)
     s_a, se                           -> (SessionConfirmed Part 1 & 2)

   MixHash()/MixKey() follow the Noise specification. The handshake
   hash h (all preceding handshake data hashed together) serves as the
   associated data (ad) for every handshake AEAD operation.

2.2. Extended Protocol Identifier

   The protocol name string used to initialize the KDF is:

     `Noise_XKaesobfse+hs2+hs3_25519_ChaChaPoly_SHA256`

   The string is 48 bytes in US-ASCII encoding without a trailing `\0`.
   `h` is initialized as `h = SHA256(protocol_name)` and `ck = h`.

2.3. Algorithms Used

   1. Diffie-Hellman (DH): Curve25519 (X25519) per [RFC7748].
      Key size — 32 bytes.
   2. AEAD encryption: ChaCha20-Poly1305 per [RFC7539]/[RFC8439].
      Nonce is 12 bytes: the first 4 bytes are zero, the last 8 bytes
      are a 64-bit frame counter in little-endian order. The value
      2^64-1 is never used; the connection must be restarted at 2^64-2.
   3. Hash function: SHA-256 per [FIPS-180-4]. Digest size — 32 bytes.
   4. Key derivation function (KDF): HMAC-SHA256 per [RFC2104].
   5. Length obfuscation: SipHash-2-4 [SIPHASH].
   6. Ephemeral-key obfuscation: AES-256-CBC [FIPS-197] with a chained
      IV (see section 3.2).


3. Handshake Phase

   The handshake consists of three consecutive messages. The length of
   any handshake message MUST NOT exceed 65537 bytes. Message 1 and
   message 2 AEAD frames are fixed-size; message 3 part 1 is
   fixed-size (48 bytes) and message 3 part 2 has the size advertised
   in message 1.

3.1. Ephemeral Key Obfuscation

   To prevent DPI systems from identifying the protocol by cleartext
   Curve25519 public keys, the 32-byte ephemeral public keys X and Y
   are obfuscated with AES-256-CBC.

   For SessionRequest (X):
     * AES key = `RH_B` (Bob's 32-byte router hash)
     * Initial IV = the `i` value published in Bob's NetDB entry
       (and only that: every other party knowing RH_B and `i` could
       decrypt X as well; this obfuscation is for DPI resistance only)
     * The last 16 bytes of the X ciphertext become the new AES-CBC IV
       ("AES state") carried into the next operation.

   For SessionCreated (Y):
     * AES key = `RH_B`
     * IV = the AES state from message 1 (the last ciphertext block
       of X)

   The X and Y plaintexts are little-endian X25519 public keys.

3.2. Message 1: SessionRequest

   Sent by Alice to Bob.

   SessionRequest frame format:

   +-------------------------------------------------------+
   | AES-256-CBC encrypted X (32 bytes)                    |
   +-------------------------------------------------------+
   | ChaChaPoly encrypted options (16 bytes)               |
   | k = k1 (from the es KDF), n = 0, ad = h               |
   +-------------------------------------------------------+
   | Poly1305 MAC (16 bytes)                               |
   +-------------------------------------------------------+
   | Random padding (0..N bytes, cleartext)                |
   +-------------------------------------------------------+

   KDF for message 1:
   1. `h = SHA256("Noise_XKaesobfse+hs2+hs3_25519_ChaChaPoly_SHA256")`
      then `h = SHA256(h)` (MixHash of the null prologue).
   2. `ck = h`
   3. `h = SHA256(h || s_b)` (MixHash of Bob's static key).
   4. Alice generates her ephemeral pair e_a; Alice's ephemeral public
      key is hashed in raw (unencrypted) form:
      `h = SHA256(h || e_a.pubkey)`.
      h is the associated data for the AEAD of message 1.
   5. `es`: `input_key_material = X25519(e_a, s_b)`;
      `temp_key = HMAC-SHA256(ck, input_key_material)`;
      `ck = HMAC-SHA256(temp_key, 0x01)`;
      `k1 = HMAC-SHA256(temp_key, ck || 0x02)`.
   6. The 16-byte options block is encrypted with `k1`, `n = 0`, `ad = h`
      (AEAD output: 16 bytes ciphertext + 16 bytes MAC).
   7. `h = SHA256(h || ciphertext_1)` (MixHash of the encrypted options).
   8. If padding is present: `h = SHA256(h || padding)`.

   Cleartext options block (16 bytes, all multi-byte fields big-endian):

   | Offset | Size | Field                                       |
   |--------|------|---------------------------------------------|
   | 0      | 1    | `id`: network ID (currently 2)              |
   | 1      | 1    | `ver`: protocol version (currently 2)       |
   | 2      | 2    | `padLen`: padding length                    |
   | 4      | 2    | `m3p2len`: size of message 3 part 2 frame,  |
   |        |      | including its 16-byte MAC                   |
   | 6      | 2    | reserved, set to 0                          |
   | 8      | 4    | `tsA`: Unix timestamp (unsigned seconds)    |
   | 12     | 4    | reserved, set to 0                          |

   Notes:
   * Padding is unencrypted but is included in the handshake hash, so
     tampering causes message 2 to fail authentication.
   * Total message length MUST be ≤ 65535 bytes; when Bob publishes his
     address as "NTCP" (version auto-detection on the same port), Alice
     MUST keep the total message length at 287 bytes or less.
   * `tsA` wraps in 2106.

3.3. Message 2: SessionCreated

   Sent by Bob to Alice.

   SessionCreated frame format:

   +-------------------------------------------------------+
   | AES-256-CBC encrypted Y (32 bytes)                    |
   +-------------------------------------------------------+
   | ChaChaPoly encrypted options (16 bytes)               |
   | k = k2 (from the ee KDF), n = 0, ad = h               |
   +-------------------------------------------------------+
   | Poly1305 MAC (16 bytes)                               |
   +-------------------------------------------------------+
   | Random padding (0..M bytes, cleartext)                |
   +-------------------------------------------------------+

   KDF for message 2:
   1. `h = SHA256(h || ciphertext_1)` (MixHash of message 1 options
      ciphertext; already done at the end of message 1 KDF).
   2. If message 1 padding was present: `h = SHA256(h || padding_1)`.
   3. Bob generates his ephemeral pair e_b; the raw public key is
      hashed: `h = SHA256(h || e_b.pubkey)`. h is the associated data
      for the AEAD of message 2.
   4. `ee`: `input_key_material = X25519(e_b, e_a)`;
      `temp_key = HMAC-SHA256(ck, input_key_material)`;
      `ck = HMAC-SHA256(temp_key, 0x01)`;
      `k2 = HMAC-SHA256(temp_key, ck || 0x02)`;
      `n` is reset to 0.
   5. The 16-byte options block is encrypted with `k2`, `n = 0`,
      `ad = h`.
   6. `h = SHA256(h || ciphertext_2)`; then
      `h = SHA256(h || padding_2)` if padding is present.

   Cleartext options block (16 bytes, big-endian; 10 bytes in total are
   reserved):

   | Offset | Size | Field                                       |
   |--------|------|---------------------------------------------|
   | 0      | 2    | reserved, set to 0                          |
   | 2      | 2    | `padLen`: padding length                    |
   | 4      | 4    | reserved, set to 0                          |
   | 8      | 4    | `tsB`: Unix timestamp (unsigned seconds)    |
   | 12     | 4    | reserved, set to 0                          |

   Notes:
   * The same key `k2` is reused for message 3 part 1 with `n = 1`
     (the nonce counter continues).
   * Padding is included in the handshake hash as above.

3.4. Message 3: SessionConfirmed

   Message 3 is sent by Alice and consists of two parts.

   Part 1 (fixed 48-byte AEAD frame):
   Contains Alice's encrypted static key `s_a`.
   1. `ciphertext = AEAD(k2, n = 1, ad = h, s_a.pubkey)` — 32 bytes of
      ciphertext + 16-byte Poly1305 MAC (the key k2 comes from the
      message-2 `ee` KDF, where `n` was reset to 0 and consumed by
      message 2).
   2. `h = SHA256(h || ciphertext)` (MixHash of message 3 part 1).

   Part 2 (variable length, frame size advertised as `m3p2len`):
   Contains the payload blocks (Alice's RouterInfo, optional Options,
   optional Padding).
   1. `se`: `input_key_material = X25519(s_a, e_b)`;
      `temp_key = HMAC-SHA256(ck, input_key_material)`;
      `ck = HMAC-SHA256(temp_key, 0x01)`;
      `k3 = HMAC-SHA256(temp_key, ck || 0x02)`; `n = 0`.
   2. The payload is encrypted with `k3`, `n = 0`, `ad = h`.
   3. `h = SHA256(h || ciphertext)` (MixHash of message 3 part 2).
   4. `h` and `ck` are then used to derive the data-phase keys
      (section 4.3).

   Part 2 MUST contain only the following blocks, in this order:
   1. Alice's RouterInfo block (type 2, required),
   2. Options block (type 1, optional),
   3. Padding block (type 254, optional).

   Size limits: the theoretical maximum of both message-3 frames
   combined is 65535 bytes (part 1 is 48 bytes, so the part-2 frame is
   at most 65487 bytes; its plaintext is at most 65471 bytes).
   Implementations commonly enforce much smaller limits — the managed reference
   limits the total to 4096 bytes — so excessive padding should not be
   added.

   When message 3 completes successfully, the handshake phase is over
   and the parties switch to the data phase. (Note: current spec
   guidance lets Bob reply with SessionCreated even if Alice's
   timestamp is slightly out of bounds — see section 7.2.)


4. Data Phase

   After the handshake, the symmetric session keys are split into two
   independent directions:
   * `k_ab` (Alice -> Bob)
   * `k_ba` (Bob -> Alice)
   * `sipk1/sipk2/sipiv` for each direction (SipHash length
     obfuscation keys, derived in section 4.3).

4.1. Frame Format and Length Obfuscation (SipHash-2-4)

   Each data-phase frame has the following structure:

   +-------------------------------------------------------+
   | Obfuscated length (2 bytes, big-endian)               |
   +-------------------------------------------------------+
   | ChaChaPoly encrypted data (N bytes)                   |
   +-------------------------------------------------------+
   | Poly1305 MAC (16 bytes)                               |
   +-------------------------------------------------------+

   The length field covers the encrypted frame including the 16-byte
   MAC (`16..65535`); the minimum frame inclusive of the length field
   is 18 bytes. Frames are prepended with the length starting with
   message 3 part 2.

   Length masking algorithm:
   1. The mask stream is keyed by `sipk1`, `sipk2` (each 8 bytes) and
      starts from the IV `sipiv` (8 bytes):
      `IV[n] = SipHash-2-4(sipk1, sipk2, IV[n-1])`
      — the first emitted length is XORed with IV[1].
   2. `Mask[n]` = the least-significant two bytes of the 64-bit
      SipHash output (interpret the SipHash result as a little-endian
      integer and take its low 16 bits).
   3. `Obfuscated_Length = L ^ Mask[n]`, where `L` is the real frame
      length (encrypted data + MAC).
   4. The receiver derives the same mask stream and recovers
      `L = Obfuscated_Length ^ Mask[n]`.

   The full 64-bit SipHash output becomes the next `IV` (interpreted as
   little-endian).

4.2. AEAD Encryption (ChaCha20-Poly1305)

   Each encrypted frame contains zero or more payload blocks
   (section 5). The maximum ChaChaPoly frame is 65535 bytes (including
   the 16-byte MAC), so the maximum plaintext is 65519 bytes. The
   nonce starts at 0 for each direction and is incremented by 1 for
   every frame sent in that direction. The AEAD associated data in the
   data phase is empty (zero bytes).

4.3. Data-Phase Key Derivation

   `ck` and `h` are taken from the end of the handshake (message 3
   part 2 KDF). `zerolen` is a zero-length byte array.

   ```
   temp_key = HMAC-SHA256(ck, zerolen)
   k_ab     = HMAC-SHA256(temp_key, 0x01)
   k_ba     = HMAC-SHA256(temp_key, k_ab || 0x02)

   ask_master = HMAC-SHA256(temp_key, "ask" || 0x01)

   temp_key2  = HMAC-SHA256(ask_master, h || "siphash")
   sip_master = HMAC-SHA256(temp_key2, 0x01)

   temp_key3  = HMAC-SHA256(sip_master, zerolen)
   sipkeys_ab = HMAC-SHA256(temp_key3, 0x01)
   sipkeys_ba = HMAC-SHA256(temp_key3, sipkeys_ab || 0x02)

   sipk1  = sipkeys[0..8]   (little-endian)
   sipk2  = sipkeys[8..16]  (little-endian)
   sipiv  = sipkeys[16..24] (little-endian)
   ```

   The `"ask"` string is 3 bytes US-ASCII; `"siphash"` is 7 bytes
   US-ASCII; both without trailing NULL.


5. Payload Block Format

   Data inside an encrypted AEAD frame is structured as a sequence of
   blocks. Every block has a standard three-byte header.

5.1. Block Header

    0                   1                   2                   3
    0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |   Block Type  |          Block Length (Big-Endian)            |
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |                       Block Data...                          |
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

   * Block Type (1 byte): block content type.
   * Block Length (2 bytes, big-endian): length of the block data
     (excluding the 3-byte header). Maximum block data size is 65516
     bytes.

   Unknown block types MUST be ignored (treated as padding), except in
   message 3 part 2, where only types 2, 1 and 254 are allowed.
   Ordering rules: in message 3 part 2 the order is RouterInfo,
   Options, Padding; in the data phase Padding, if present, MUST be
   the last block and Termination MUST be the last block except for
   Padding.

5.2. Block Type Registry

   +------+-------------------+------------------------------------+
   | ID   | Block name        | Description                        |
   +------+-------------------+------------------------------------+
   | 0    | DateTime          | Time synchronization               |
   | 1    | Options           | Session/padding parameters         |
   | 2    | RouterInfo        | Router profile transfer            |
   | 3    | I2NP Message      | I2NP protocol message              |
   | 4    | Termination       | Connection close signal            |
   | 224- | reserved          | Experimental features              |
   | 253  |                   |                                    |
   | 254  | Padding           | Size alignment (padding)           |
   | 255  | reserved          | Future extension                   |
   +------+-------------------+------------------------------------+

5.3. DateTime Block (Type 0)

   Used for clock synchronization between nodes.
   Block length: 4 bytes.
   Content: 32-bit Unix timestamp in seconds (big-endian). Timestamps
   should be rounded to the nearest second to avoid clock bias.

5.4. Options Block (Type 1)

   Carries updated session parameters (the format is partially
   specification-TBD; minimum size is 12 bytes).

   | Offset | Size | Field                                        |
   |--------|------|----------------------------------------------|
   | 0      | 1    | `tmin` — minimum transmit padding (4.4 fixed  |
   |        |      | point; value 0x10 means 100% padding)        |
   | 1      | 1    | `tmax` — maximum transmit padding            |
   | 2      | 1    | `rmin` — requested minimum receive padding   |
   | 3      | 1    | `rmax` — requested maximum receive padding   |
   | 4      | 2    | `tdmy` — max dummy traffic, bytes/sec (BE)   |
   | 6      | 2    | `rdmy` — requested dummy traffic (BE)        |
   | 8      | 2    | `tdelay` — max intra-message delay, ms (BE)  |
   | 10     | 2    | `rdelay` — requested delay (BE)              |
   | 12     |...  | `more_options` — format TBD                  |

5.5. RouterInfo Block (Type 2)

   Transfers the sender's (refreshed) RouterInfo. Sent in message 3
   part 2 and optionally in the data phase.

   | Offset | Size | Field                                        |
   |--------|------|----------------------------------------------|
   | 0      | 1    | `flg` — bit 0: 0 = local store, 1 = flood    |
   |        |      | request; bits 7-1 unused, set to 0           |
   | 1      |...  | binary RouterInfo (NOT gzip-compressed)      |

   On receipt the RouterInfo must be validated (signature, timestamp,
   address/`s` consistency). Flooding must only be requested and
   performed when the RouterInfo contains published RouterAddresses.

5.6. I2NP Message Block (Type 3)

   Transports one I2NP message. The block uses a shortened 9-byte
   header: the standard I2NP header drops the 2-byte length, the
   1-byte SHA-256 checksum, and the expiration is shortened from
   8 bytes to 4 bytes (seconds instead of milliseconds).

   | Offset | Size | Field                                        |
   |--------|------|----------------------------------------------|
   | 0      | 1    | I2NP message type                            |
   | 1      | 4    | I2NP message ID (big-endian)                 |
   | 5      | 4    | expiration, Unix seconds (big-endian)        |
   | 9      |...  | I2NP message body                            |

   The message body size is `size - 9`. I2NP messages MUST NOT be
   fragmented across blocks or frames.

5.7. Termination Block (Type 4)

   Used for correct session shutdown; MUST be the last non-padding
   block in the frame.

   | Offset | Size | Field                                        |
   |--------|------|----------------------------------------------|
   | 0      | 8    | `valid data frames received` — number of      |
   |        |      | valid AEAD data-phase frames received        |
   |        |      | (current receive nonce value); 0 if the      |
   |        |      | error occurred in the handshake phase        |
   |        |      | (big-endian)                                 |
   | 8      | 1    | `rsn` — reason code (see below)              |
   | 9      |...  | `addl data` — optional additional/           |
   |        |      | diagnostic data (format unspecified)         |

   Reason codes:
   * 0: normal close or unspecified
   * 1: termination received
   * 2: idle timeout
   * 3: router shutdown
   * 4: data-phase AEAD failure
   * 5: incompatible options
   * 6: incompatible signature type
   * 7: clock skew
   * 8: padding violation
   * 9: AEAD framing error
   * 10: payload format error
   * 11: message 1 error
   * 12: message 2 error
   * 13: message 3 error
   * 14: intra-frame read timeout
   * 15: RouterInfo signature verification failure
   * 16: `s` parameter missing, invalid or mismatched in RouterInfo
   * 17: banned

5.8. Padding Block (Type 254)

   Contains arbitrary bytes (random recommended); used against packet-
   size side-channel analysis. Size 0 is allowed; only one padding
   block per frame. Larger padding must be spread across multiple
   frames (Noise messages are limited to 64 KiB). Padding for messages
   1 and 2 is outside the AEAD frames; padding for message 3 and the
   data phase is inside the AEAD frames.


6. NetDB Publication and Addressing

   A router supporting NTCP2 publishes the transport address in its
   RouterInfo with protocol identifier "NTCP2" (or "NTCP" with
   version auto-detection on the same port; in that case Alice limits
   message 1 to 287 bytes, see section 3.2).

   Required published-address options:
   * `host`: node IP address (IPv4 or IPv6).
   * `port`: TCP port.
   * `s`: the 32-byte X25519 static public key (`s_b`) in the standard
     I2P Base64 encoding.
   * `i`: the 16-byte IV (AES-CBC initial state for message 1) in
     standard I2P Base64 (24 encoded characters, big-endian value).
   * `v`: protocol version — MUST be `"2"`.

   Alice MUST verify that `s`, `i` and `v` are present and valid
   before connecting.

   If a router does not publish a dialable NTCP2 address (firewalled,
   outbound-only), it MUST publish an NTCP2 address containing only
   `s` and `v` (no `host`, `port` or `i`), so that peers can validate
   its static key from the RouterInfo received in message 3 part 2.
   The suggested cost for such an unpublished address is 14 (for a
   published address, the cost is lower, e.g. 1).

   Capabilities (as of release 0.9.50 the `caps` option is supported
   in NTCP2 addresses):
   * `4`: outbound IPv4 capability;
   * `6`: outbound IPv6 capability.
   The recommended order is "46". These flags are not necessary when
   an IP address is present in `host`; they are needed for hidden or
   outbound-only routers, where `4` and `6` may be combined.

   Multiple NTCP2 addresses for the same port MUST contain identical
   `s` and `i` values.

   Key and IV rotation: routers MUST NOT rotate the static key or IV
   while running, and MUST persist them (and the last shutdown time)
   across restarts. Rotation rules depend on what is published:
   * published NTCP2 address — minimum downtime before rotation should
     be very long (e.g. one month);
   * published SSU address only — e.g. one day;
   * no published addresses — e.g. two hours.
   A Router Hash "rekey" implies generating a new Noise key and IV.


7. Security Considerations

7.1. DPI and Traffic Classification Resistance

   NTCP2 eliminates static signatures in the TCP stream:
   1. No cleartext magic numbers or headers.
   2. X25519 ephemeral keys in the handshake are obfuscated with
      AES-256-CBC (key = RH_B, IV = published `i`, then chained).
   3. Data-phase frame lengths are obfuscated with a SipHash-2-4 mask
      stream.
   4. Random padding removes fixed message sizes; AEAD padding is
      negotiated per direction via the Options block.

7.2. Replay Protection and Clock Skew

   Timestamps appear in the first two handshake messages. Let D be the
   maximum allowed delta (D = 60 seconds; a skew greater than ±60 s
   is generally fatal):
   * Bob MUST reject connections whose `tsA` is outside ±D of local
     time. To conserve resources and let Alice learn Bob's clock, the
     current specification recommends that Bob still answer with
     SessionCreated instead of silently closing, then terminate with
     reason code 7 (clock skew) as appropriate and optionally ban
     Alice's IP after repeated failures.
   * Bob MUST maintain a local cache of previously used handshake
     values (e.g. the 32-byte X or its encrypted equivalent) and
     reject duplicates. Cache entries MUST have a lifetime of at least
     2*D (≥ 120 seconds).
   * Alice MUST adjust the observed skew by subtracting half the RTT;
     if the adjusted skew exceeds the limit, Alice closes the
     connection (and may ban Bob).
   * Ephemeral keys MUST never be reused; reuse is treated as a replay
     attack.

7.3. AEAD Authentication Error Handling

   If Poly1305 MAC verification fails at any point:
   * Handshake phase: the node MUST halt processing and close the
     connection without responding (abnormal close, TCP RST). For
     probing resistance it is RECOMMENDED to wait a random timeout and
     read a random amount of data before closing; Bob should
     additionally maintain a blacklist of IPs with repeated failures.
     Bob may also perform a fast MSB check of the candidate X key
     before decryption.
   * Data phase: the node should wait a random timeout and read a
     random amount of data to avoid creating a decryption oracle,
     then send a Termination block with reason code `4` (data-phase
     AEAD failure) and close the connection. The same applies to an
     invalid obfuscated length field.

   On normal or abnormal session termination, routers should zero out
   in-memory ephemeral data (handshake ephemeral keys, symmetric keys
   and related material).


8. Post-Quantum Hybrid Extension (ML-KEM)

   A hybrid post-quantum handshake may be negotiated per NTCP2
   address. The extension (the managed reference 0.9.69, spec
   `/docs/specs/ntcp2-hybrid/`) combines X25519 with ML-KEM (FIPS 203)
   so that the handshake remains confidential unless BOTH X25519 and
   the selected ML-KEM parameter set are broken.

8.1. Negotiation

   * Published NTCP2 addresses carry the option `pq=3|4|5`:
     3 = ML-KEM-512, 4 = ML-KEM-768, 5 = ML-KEM-1024. Only values
     3..=5 are valid; a `v=2` address without `pq` remains classic.
     managed-runtime implementations may publish a comma-separated preference
     list; the connecting side picks the strongest valid entry (the C++ reference
     the reference source).
   * The selected variant is signalled on the wire by the transport
     version byte (`ver`): 2 = classic, 3/4/5 = hybrid with
     ML-KEM-512/768/1024 (the C++ reference `NTCP2Establisher::SetVersion`).
   * Anti-concentration: one dial in four deliberately uses the
     classic handshake even when `pq` is advertised (the C++ reference
     `ClientLogin`, `!(rng() & 0x03)`); the peer MUST always accept
     the classic variant.

8.2. Handshake Changes (XKhfs)

   The hybrid variant uses the modified pattern `XKhfs` (hybrid
   forward secrecy) with the protocol names:

     Noise_XKhfsaesobfse+hs2+hs3_25519+MLKEM512_ChaChaPoly_SHA256
     Noise_XKhfsaesobfse+hs2+hs3_25519+MLKEM768_ChaChaPoly_SHA256
     Noise_XKhfsaesobfse+hs2+hs3_25519+MLKEM1024_ChaChaPoly_SHA256

   Two tokens are added to the classic `XK` exchange:
   * `e1`: Alice's ML-KEM encapsulation key, AEAD-encrypted under the
     current handshake key (it travels inside the encrypted part of
     SessionRequest together with the X25519 ephemeral);
   * `ekem1`: Bob's ML-KEM ciphertext (encapsulation result), carried
     in SessionCreated.

   Sizes (FIPS 203): ML-KEM-512 encapsulation key 800 / ciphertext
   768 bytes; ML-KEM-768: 1184 / 1088; ML-KEM-1024: 1568 / 1568. The
   decapsulation secret enters the symmetric state through the
   standard MixKey path, so the rest of the handshake (hs2/hs3,
   obfuscation, payload framing) is unchanged and the transcript is
   fully bound to the hybrid secret.


9. References

9.1. Normative References

   [RFC2119]  Bradner, S., "Key words for use in RFCs to Indicate
              Requirement Levels", BCP 14, RFC 2119, March 1997.
   [RFC2104]  Krawczyk, H., Bellare, M., and R. Canetti, "HMAC:
              Keyed-Hashing for Message Authentication", RFC 2104,
              February 1997.
   [RFC7539]  Nir, Y. and A. Langley, "ChaCha20 and Poly1305 for IETF
              Protocols", RFC 7539, May 2015.
   [RFC7748]  Langley, A., Hamburg, M., and S. Turner, "Elliptic
              Curves for Security", RFC 7748, January 2016.
   [RFC8174]  Leiba, B., "Ambiguity of Uppercase vs Lowercase in
              RFC 2119 Key Words", BCP 14, RFC 8174, May 2017.
   [RFC8439]  Nir, Y. and A. Langley, "ChaCha20 and Poly1305 for IETF
              Protocols", RFC 8439, June 2018.
   [FIPS-197] NIST, "Advanced Encryption Standard (AES)", FIPS PUB
              197, November 2001.
   [FIPS-180-4] NIST, "Secure Hash Standard (SHS)", FIPS PUB 180-4,
              August 2015.
   [NOISE]    Perrin, T., "The Noise Protocol Framework",
              https://noiseprotocol.org/
   [SIPHASH]  Aumasson, J-P. and D. J. Bernstein, "SipHash: a fast
              short-input PRF", https://131002.net/siphash/

9.2. Informative References

   [I2P-NTCP2] I2P Project, "NTCP2 Transport",
               https://i2p.net/en/docs/specs/ntcp2
   [Prop111]   I2P Project, "Proposal 111: NTCP2",
               https://i2p.net/en/proposals/111-ntcp-2


Appendix A. Verification Notes (this English edition, 2026-09-22)

   This edition was translated from the Russian original and verified
   line by line against the official NTCP2 specification
   ([I2P-NTCP2]), the C++ reference implementation
   (the reference modules) and the live i2p-rust
   implementation (`crates/i2p-transport-ntcp2`,
   `crates/i2p-crypto/src/noise.rs`). Corrections applied to the
   original text:

   1. Ephemeral-key obfuscation is AES-256-CBC with a chained IV
      (key = RH_B; message 1 IV = the published `i`; message 2 IV =
      the AES state from message 1) — not AES-ECB.
   2. Message 1 and message 2 options blocks corrected to the real
      16-byte layouts (`id/ver/padLen/m3p2len/tsA` and
      `padLen/tsB` respectively).
   3. Handshake hashing uses the raw (unencrypted) ephemeral public
      keys in MixHash, not the obfuscated bytes.
   4. Message 3 part 1 is encrypted with the `ee` KDF key at nonce 1;
      part 2 uses a fresh `se` KDF key at nonce 0. No `ss` DH exists
      in NTCP2.
   5. Data-phase key derivation replaced with the real
      Split()/`ask`/`siphash` HMAC chain (k_ab, k_ba, sipkeys).
   6. Length obfuscation described as the chained SipHash IV stream
      (IV[n] = SipHash(k1, k2, IV[n-1]); mask = low two bytes of the
      64-bit output; first frame uses IV[1]).
   7. Termination block corrected to `[valid frames: 8 BE][rsn: 1]
      [addl]` with the full 0-17 reason table.
   8. Address publication corrected: required options are `s`, `i`,
      `v=2` (+`host`/`port` when published); the `caps` flags are
      `4`/`6` (family capabilities), not `B`.
   9. Clock skew window is ±60 seconds; Bob's replay cache lifetime is
      at least 2*D (≥120 s); the recommended Bob behavior on excessive
      skew is to answer with SessionCreated and terminate with
      reason 7, not to close silently.
