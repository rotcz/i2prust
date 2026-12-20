Network Working Group                                          I2P Project
Request for Comments: SSU2                                    September 2026
Category: Standards Track / Protocol Specification
Language: English
   NOTE (implementation record): the body of this document describes the
   classic SSU2 handshake and predates the 2026-09-24 PQ-hybrid additions
   (the `pq` address option and the ML-KEM SessionRequest variants). The
   hybrid path is documented in `docs/TRANSPORT_STATUS.md`; this file is
   kept as the base-specification record.
```
                 Specification of the SSU2 Protocol
      (Secure Semireliable UDP Version 2 for I2P)
```

Abstract

   This document contains a formal specification of the SSU2 transport
   protocol (Secure Semireliable UDP Version 2) used for router-to-router
   communication in the anonymous I2P network (Invisible Internet
   Project) over UDP datagrams. SSU2 replaces the legacy SSU protocol,
   providing high performance through X25519 and ChaCha20-Poly1305
   cryptography, resistance to deep packet inspection (DPI), protection
   against amplification attacks via address validation mechanisms, and
   built-in support for NAT traversal (Relay), reachability testing
   (Peer Test) and connection migration.

Status of This Document

   This document is a protocol standard specification for the I2P
   community. Distribution is unlimited. It was verified against the
   official SSU2 specification (https://i2p.net/en/docs/specs/ssu2) and
   the live i2p-rust implementation — see the verification notes at the
   end. The ML-KEM hybrid additions (long-header `ver` 3/4, address
   option `pq`, 2026-09-24) are covered in §8.

Table of Contents

   1. Introduction................................................ 2
      1.1. Purpose and Architectural Role........................ 2
      1.2. Terminology........................................... 2
   2. Cryptographic Primitives and KDF........................... 3
      2.1. Base Noise Pattern and Extension...................... 3
      2.2. Algorithms Used....................................... 3
      2.3. Header and Ephemeral Key Obfuscation.................. 3
   3. Packet Format and Header Protection........................ 4
      3.1. General SSU2 Packet Structure......................... 4
      3.2. Long and Short Headers................................ 4
      3.3. Header Protection Algorithm........................... 5
      3.4. Packet Type Registry.................................. 6
      3.5. Packet Numbering...................................... 6
   4. Handshake and Address Validation........................... 7
      4.1. Address Validation Tokens............................. 7
      4.2. Handshake KDF Summary................................. 7
      4.3. SessionRequest (Type 0)............................... 8
      4.4. SessionCreated (Type 1)............................... 9
      4.5. SessionConfirmed (Type 2)............................. 9
      4.6. TokenRequest (Type 10) and Retry (Type 9)............. 10
   5. Data Phase and Semi-Reliable Transport..................... 11
      5.1. Data Message Format (Type 6).......................... 11
      5.2. Block Type Registry................................... 11
      5.3. I2NP Fragmentation and ACKs........................... 12
      5.4. Connection Migration.................................. 13
   6. Auxiliary Sub-Protocols (Relay and Peer Test).............. 13
      6.1. NAT Traversal Relay................................... 13
      6.2. Reachability Testing (Peer Test)...................... 14
   7. Security Considerations.................................... 15
      7.1. DPI and Active Probing Resistance..................... 15
      7.2. Replay Protection..................................... 15
      7.3. UDP Amplification Limitation.......................... 15
   8. Post-Quantum Hybrid Extension (ML-KEM).................... 15
   9. References................................................. 16
   Appendix A. Verification Notes................................ 16


1. Introduction

1.1. Purpose and Architectural Role

   The SSU2 protocol (Secure Semireliable UDP v2) is a specialized
   low-level transport of the I2P network that operates over UDP. Its
   primary purpose is secure, high-performance, unclassifiable transfer
   of I2NP (I2P Network Protocol) messages between routers.

   In addition to data transport, SSU2 provides three auxiliary services
   for operation under complex network connectivity:

   1. Relay: assisted connection establishment for nodes behind
      symmetric or strict NAT/firewalls (NAT traversal).
   2. Peer Test: cooperative verification of the public reachability of
      inbound UDP ports.
   3. Connection Migration: preservation of a session when a peer's IP
      address or port changes (for example, a mobile network switch or
      NAT rebinding), using path validation.

1.2. Terminology

   The key words "MUST", "MUST NOT", "REQUIRED", "SHOULD", "SHOULD NOT",
   "RECOMMENDED" in this document are to be interpreted as described in
   [RFC2119] and [RFC8174].

   The specification uses the following designations:

   * Alice (initiator): the node that initiates the UDP handshake.
   * Bob (responder): the node that accepts incoming UDP packets. In the
     Relay sub-protocol the roles are named per the reference
     specification: Bob is the *introducer* and Charlie is the firewalled
     node that wants to be reached.
   * Charlie: in Peer Test, the second tester node; in Relay, the
     firewalled target node.
   * $RH_A, RH_B$: 32-byte SHA-256 hashes of Alice's and Bob's
     RouterIdentity.
   * $s_a, s_b$: Alice's and Bob's static X25519 key pairs.
   * $e_a, e_b$: Alice's and Bob's ephemeral X25519 key pairs.
   * $IntroKey$: the 32-byte introduction key published by a router in
     its NetDB address (the `i` option); used for header obfuscation and
     out-of-session message encryption.


2. Cryptographic Primitives and KDF

2.1. Base Noise Pattern and Extension

   SSU2 is built on the Noise Protocol Framework [NOISE] using the base
   `Noise_XK` scheme. The KDF identifier used to initialize the protocol
   hash state is:

   ```
   Noise_XKchaobfse+hs1+hs2+hs3_25519_ChaChaPoly_SHA256
   ```

   (52 bytes in US-ASCII, no NULL termination.) The `hs1+hs2+hs3`
   extension indicates that the headers of all three handshake messages
   are mixed into the handshake hash (`MixHash`) before encryption: this
   cryptographically binds each header to its message.

2.2. Algorithms Used

   1. Key exchange (DH): Curve25519 (X25519) [RFC7748]. Key length —
      32 bytes.
   2. AEAD encryption: ChaCha20-Poly1305 [RFC7539]. Authentication tag
      (MAC) length — 16 bytes. The nonce is 12 bytes: the first 4 bytes
      are zero, the last 8 bytes are a 64-bit counter in little-endian
      order. In the data phase the nonce equals the 4-byte packet number
      from the header (with the upper 4 bytes of the counter zero).
   3. Header masking and key obfuscation: the ChaCha20 stream cipher
      [RFC7539].
   4. Hash function and KDF: SHA-256 [FIPS-180-4] and HKDF-SHA256
      [RFC5869] (MixKey uses `HKDF(chainKey, ssh, "", 64)`, splitting
      the 64-byte output into the new chain key and the cipher key).

2.3. Header and Ephemeral Key Obfuscation

   To prevent protocol identification by DPI systems, all header bytes
   are masked with a ChaCha20 keystream, and the ephemeral public keys
   $e_a$ (X) and $e_b$ (Y) in the handshake messages are additionally
   encrypted with ChaCha20 using the responder's introduction key
   ($IntroKey_B$), which is published in the NetDB. The obfuscation is
   for DPI resistance only: any party knowing the introduction key may
   decrypt X, Y and the handshake headers.

   Header encryption keys per phase (k_header_1 / k_header_2):

   | Message                     | k_header_1        | k_header_2      |
   |-----------------------------|-------------------|-----------------|
   | Token Request (10)          | Bob Intro Key     | Bob Intro Key   |
   | Session Request (0)         | Bob Intro Key     | Bob Intro Key   |
   | Session Created (1)         | Bob Intro Key     | from SR KDF     |
   | Session Confirmed (2)       | Bob Intro Key     | from SC KDF     |
   | Retry (9)                   | Bob Intro Key     | Bob Intro Key   |
   | Data (6)                    | receiver's Intro  | from data KDF   |
   | Peer Test 5,7 (7)           | Alice Intro Key   | Alice Intro Key |
   | Peer Test 6 (7)             | Charlie Intro Key | Charlie Intro   |
   | Hole Punch (11)             | Alice Intro Key   | Alice Intro Key |


3. Packet Format and Header Protection

3.1. General SSU2 Packet Structure

   Each UDP datagram contains exactly one SSU2 message: an obfuscated
   header followed by an AEAD-encrypted payload. All messages are at
   least 40 bytes and at most 1472 bytes (IPv4) or 1452 bytes (IPv6).
   Padding is carried inside AEAD payloads (Padding block), and payloads
   are a minimum of 8 bytes so header encryption always has enough input
   (see 3.3).

   +-------------------------------------------------------+
   | Header (16 or 32 bytes, masked)                       |
   +-------------------------------------------------------+
   | AEAD Encrypted Payload (variable length)              |
   |   - Payload blocks (Noise payload)                    |
   |   - Poly1305 MAC (16 bytes) at the end                |
   +-------------------------------------------------------+

3.2. Long and Short Headers

   There are two header types. The first 13 bytes (Destination
   Connection ID, Packet Number, Type) are the same for all headers.

   Long header (32 bytes) — used before a session is created, for
   Token Request, Session Request, Session Created, Retry, and for
   out-of-session Peer Test and Hole Punch messages:

   ```
   +----+----+----+----+----+----+----+----+
   |      Destination Connection ID (8)    |
   +----+----+----+----+----+----+----+----+
   |   Packet Number (4)   |type| ver|id|fl|
   +----+----+----+----+----+----+----+----+
   |        Source Connection ID (8)       |
   +----+----+----+----+----+----+----+----+
   |                 Token (8)             |
   +----+----+----+----+----+----+----+----+
   ```

   * Destination Connection ID: 8 bytes, big-endian; randomly generated
     by the sender for the first packet (must NOT equal the Source
     Connection ID; never derived from a counter).
   * Packet Number: 4 bytes, big-endian; random and ignored for
     pre-handshake messages.
   * type: message type (see 3.4). For the first packet of a connection
     this field equals SessionRequest (0) / TokenRequest (10).
   * ver: protocol version, equal to 2.
   * id: 1 byte network ID (currently 2, except for test networks).
   * flag: 1 byte, set to 0 for future compatibility.
   * Source Connection ID: 8 bytes, big-endian.
   * Token: 8 bytes, big-endian; 0 if no token has been received yet.

   Short header (16 bytes) — used for Session Confirmed and Data
   messages:

   ```
   +----+----+----+----+----+----+----+----+
   |      Destination Connection ID (8)    |
   +----+----+----+----+----+----+----+----+
   |   Packet Number (4)   |type| X|  YY  |
   +----+----+----+----+----+----+----+----+
   ```

   * For Session Confirmed: Packet Number is 0; `X` = `frag` byte:
     bits 7-4 = fragment number 0-14, bits 3-0 = total fragments 1-15
     (big-endian); `YY` = 2 flag bytes, set to 0.
   * For Data: Packet Number is the real 4-byte number; `X` = flag byte:
     bit 0 = immediate-ack requested (all other bits 0); `YY` = 2 flag
     bytes, set to 0.

   Connection IDs remain constant for the whole session (including
   after Retry, path validation and migration) and are always
   header-encrypted.

3.3. Header Protection Algorithm

   Bytes 0-15 of every header are encrypted by XORing with a ChaCha20
   keystream. The IV for each of the two ChaCha20 operations is derived
   from the packet's own trailing bytes (which are random ciphertext),
   so no additional nonce is transmitted:

   ```
   // outgoing packet of length len:
   iv1 = packet[len-24 : len-13]     // next-to-last 12 bytes
   mask1 = ChaCha20(k_header_1, iv1, zeros(8))
   packet[0:8]  ^= mask1[0:8]

   iv2 = packet[len-12 : len-1]      // last 12 bytes
   mask2 = ChaCha20(k_header_2, iv2, zeros(8))
   packet[8:16] ^= mask2[0:8]

   // Session Request and Session Created only:
   // bytes 16-63 (header bytes 16-31 and the 32-byte X/Y key)
   packet[16:64] = ChaCha20(k_header_2, iv=0, packet[16:64])

   // Retry, Token Request, Peer Test, Hole Punch only:
   // header bytes 16-31
   packet[16:32] = ChaCha20(k_header_2, iv=0, packet[16:32])
   ```

   Because the last 24 bytes of the datagram are used as IVs, payloads
   must be at least 8 bytes; otherwise a Padding block MUST be added.

3.4. Packet Type Registry

   +------+-------------------+----------------------------------------+
   | Type | Packet name       | Description                            |
   +------+-------------------+----------------------------------------+
   | 0    | SessionRequest    | Session open request (handshake 1)     |
   | 1    | SessionCreated    | Session open response (handshake 2)    |
   | 2    | SessionConfirmed  | Session confirmation (handshake 3)     |
   | 6    | Data              | Data and I2NP transport                |
   | 7    | PeerTest          | Out-of-session port reachability test  |
   | 9    | Retry             | Rejection / new token requirement      |
   | 10   | TokenRequest      | Address-validation token request       |
   | 11   | HolePunch         | NAT hole-punch packet                  |
   +------+-------------------+----------------------------------------+

   Delivered lengths: SessionRequest/Created/Confirmed = 80 + payload;
   Data = 16-byte header + frame; PeerTest/Retry/TokenRequest/HolePunch =
   48 + payload. In-session Relay and Peer Test phases 1-4 travel inside
   Data messages, not as separate packet types.

3.5. Packet Numbering

   * Session Request, Session Created, Token Request, Retry, Peer Test
     and Hole Punch carry a random packet number that is ignored by the
     receiver.
   * Alice's outbound numbering starts at 0 with Session Confirmed;
     Bob's starts at 0 with his first Data packet (the ACK of the
     Session Confirmed), which he sends immediately.
   * Lost handshake packets are retransmitted whole with the SAME packet
     number and identical contents (the chained handshake hash would
     otherwise change). Recommended retransmission schedule: Session
     Request / Session Confirmed at 1.25, 2.5 and 5 s; Session Created
     at 1, 2 and 4 s; total handshake timeout 15 s (outbound) / 12 s
     (inbound), 20 s overall.
   * Data-phase packets are never retransmitted with the same number;
     information believed lost is sent again in new packets with new
     numbers (an exception: a Termination packet may be retransmitted
     as-is). Each packet number may only be used once; duplicates are
     detected by the receiver via a replay window.


4. Handshake and Address Validation

   Standard flow (Alice already has a valid token) and token flows:

   ```
   Alice                           Bob

   SessionRequest ------------------->
   <------------------- SessionCreated
   SessionConfirmed ----------------->

   (no token)  TokenRequest -------->            (Bob)
               <----------------------  Retry

   (stale token) SessionRequest ----->           (Bob)
                 <--------------------  Retry
   ```

4.1. Address Validation Tokens

   To protect against source-IP spoofing and amplification attacks, Bob
   MAY require Alice to present a valid 64-bit token (8 bytes). The
   token is a randomly generated 8-byte value that Bob stores together
   with the associated sender IP and port; it is single-use and expires
   quickly (a few seconds for Retry tokens; minutes to hours for tokens
   delivered in the New Token block of an established session, with the
   expiration published in the block). Tokens are bound to the
   source/destination IP-and-port combination (an IPv4 token cannot be
   used over IPv6) and are invalidated when an address changes.

   If Alice does not have a valid token, she SHOULD send a Token Request
   instead of a Session Request, avoiding the asymmetric-encryption cost
   of the latter. If Bob does not accept the token carried in a Session
   Request, he does not decrypt the message (no DH operation) and
   simply answers with a Retry carrying a fresh token.

4.2. Handshake KDF Summary

   All three handshake messages use the Noise XK pattern with
   `MixKey(d) = HKDF(chainKey, d, "", 64)` (the first 32 bytes become
   the new chain key, the next 32 bytes become the cipher key k), and
   each message header is mixed into the handshake hash before use.

   Initial chain (message-independent, precalculable):
   1. `h = SHA256(protocol_name)`; `ck = h`;
   2. `h = SHA256(h)` (null prologue);
   3. `h = SHA256(h || b_pk)` (Bob's static public key).

   SessionRequest (message 1):
   4. `h = SHA256(h || header)`;
   5. `h = SHA256(h || aepk)` (Alice's raw ephemeral public key);
   6. `es`: MixKey with `DH(aesk, bpk)`; `k1`; encrypt payload with
      `n = 0`, `ad = h`;
   7. next-message header keys: `k_header_1 = intro key of Bob`,
      `k_header_2 = HKDF(chainKey, ZEROLEN, "SessCreateHeader", 32)`.

   SessionCreated (message 2):
   8. `h = SHA256(h || ciphertext1)`; `h = SHA256(h || header)`;
   9. `h = SHA256(h || bepk)`;
   10. `ee`: MixKey with `DH(aesk, bepk)`; `k2`; encrypt with `n = 0`,
       `ad = h`;
   11. `k_header_2 = HKDF(chainKey, ZEROLEN, "SessionConfirmed", 32)`
       (used by Session Confirmed).

   SessionConfirmed (message 3):
   12. Part 1: `h = SHA256(h || ciphertext2)`; `h = SHA256(h || header)`;
       encrypt Alice's static public key with the message-2 key `k2` at
       `n = 1`, `ad = h` (fixed 48-byte frame: 32 + 16 MAC);
   13. Part 2: `se`: MixKey with `DH(ask, bepk)`; new key `k3`,
       `n = 0`, `ad = h`; encrypt the payload (RouterInfo first, then
       optional blocks).

   Data-phase keys are derived as described in section 5.1.

4.3. SessionRequest (Type 0)

   Sent by Alice to Bob (first message, or after a Retry). Size:
   80 + payload; minimum 88 bytes.

   Long header (with the token), followed by:

   +-------------------------------------------------------+
   | X — ChaCha20 encrypted e_a (32 bytes, n=1, intro key) |
   +-------------------------------------------------------+
   | ChaCha20-encrypted payload (k1, n=0, ad = header||X)  |
   |   - DateTime block (required)                         |
   |   - Options block (optional)                          |
   |   - Relay Tag Request block (optional)                |
   |   - Padding block (optional)                          |
   +-------------------------------------------------------+

   * The unique X value makes the ciphertext different for every
     session; X, Y and the header are encrypted with Bob's introduction
     key (n = 1 for the 48-byte header-extension + key sequence).
   * The minimum payload is 8 bytes; the DateTime block alone is
     7 bytes, so at least one more block is required.
   * Bob MUST NOT respond with a Retry unless the message type, version
     and network ID fields are valid (probing resistance).
   * Bob MUST verify the timestamp in the DateTime block: let D be the
     maximum allowed delta; the cache of previously used handshake
     values (e.g. X) must reject duplicates with a lifetime of at least
     2*D. Ephemeral keys MUST never be reused.
   * Bob MUST validate that Alice's ephemeral key is a valid curve
     point. On most errors (AEAD, DH, replay, key validation) Bob drops
     the message without responding.

4.4. SessionCreated (Type 1)

   Sent by Bob in response to a Session Request. Size: 80 + payload;
   minimum 88 bytes.

   Long header (token field unused), followed by:

   +-------------------------------------------------------+
   | Y — ChaCha20 encrypted e_b (32 bytes, n=1, derived key)|
   +-------------------------------------------------------+
   | ChaCha20-encrypted payload (k2, n=0, ad = header||Y)  |
   |   - DateTime block (required)                         |
   |   - Address block (required, Alice's observed address)|
   |   - Relay Tag block (optional, if requested)          |
   |   - First Packet Number block (optional)              |
   |   - Options block (optional)                          |
   |   - Padding block (optional)                          |
   +-------------------------------------------------------+

   * Alice MUST validate that Bob's ephemeral key is a valid curve
     point, that the source IP/port matches her Session Request's
     destination, and that the connection IDs match in reverse. She
     MUST also reject error/timeout/replay conditions per section 7.2.
   * The Address block reports the source IP and port Bob observed;
     for a directly reachable peer this equals the published endpoint.
   * Bob should not send a New Token block here; he should wait until
     the Session Confirmed has been validated.

4.5. SessionConfirmed (Type 2)

   Sent by Alice after Session Created; Bob responds immediately with a
   Data message containing an ACK of packet number 0. The message uses
   the 16-byte short header with packet number 0 and the `frag` field
   (fragment number / total fragments).

   * Part 1 (fixed 48-byte AEAD frame): Alice's static public key
     `s_a`, encrypted with the message-2 key `k2` at `n = 1`,
     `ad = h` (see 4.2 step 12).
   * Part 2 (variable length): a fresh `se` MixKey (`DH(s_a, e_b)`)
     provides key `k3`; the payload is encrypted with `n = 0`,
     `ad = h`. The payload MUST start with the RouterInfo block and may
     then contain (in order): Options block, New Token block, Relay
     Request block, Peer Test block, First Packet Number block,
     I2NP/First Fragment/Follow-on Fragment blocks, Padding block. No
     other block types are allowed.
   * Bob MUST validate the RouterInfo (signature, timestamp, static key
     `s` matching the handshake key, introduction key present).
   * Size: minimum about 500 bytes (the RouterInfo block alone is about
     420 bytes); maximum payload = MTU - 108 (IPv4) / MTU - 128 (IPv6).
   * Session Confirmed fragmentation: when the RouterInfo does not fit
     in one datagram, the whole Noise message (both parts) is split
     across up to 15 datagram fragments (this is the only SSU2 message
     that may be fragmented). All fragments use short headers with the
     same packet number 0 and type 2; the first fragment's unencrypted
     header is the AEAD associated data. Bob reassembles the "jumbo"
     payload and then decrypts. If no ACK of packet 0 arrives, Alice
     retransmits all fragments unchanged.

4.6. TokenRequest (Type 10) and Retry (Type 9)

   Both messages are generated with symmetric encryption only (key =
   intro key), so Bob needs no DH to answer them.

   * TokenRequest (Alice -> Bob): long header; payload contains a
     DateTime block (required) and a Padding block; used when Alice has
     no token yet.
   * Retry (Bob -> Alice): long header carrying a fresh nonzero 8-byte
     token; payload contains a DateTime block and an Address block,
     optionally an Options block and/or a Termination block ("don't
     retry", including a reason code, e.g. clock skew). A Retry is
     never retransmitted on a timer; it may be resent in response to a
     repeated Session/Token Request. It must not be large (amplification
     control: no more than about 3x the request size; a few dozen bytes
     of padding at most).
   * If Alice thinks she has a valid token but Bob rejects it (e.g.
     Bob restarted), the flow falls back to Retry and a second Session
     Request with the new token.


5. Data Phase and Semi-Reliable Transport

5.1. Data Message Format (Type 6)

   After the handshake, messages are sent in Data packets with the
   16-byte short header (type 6). The header — before encryption — is
   the AEAD associated data; the AEAD nonce equals the 4-byte packet
   number from the header (little-endian counter, top zero bytes).

   Data-phase key derivation (from the final chain key `ck` of the
   handshake):

   ```
   keydata = HKDF(ck, ZEROLEN, "", 64)
   k_ab = keydata[0:32]        // Alice -> Bob
   k_ba = keydata[32:64]       // Bob -> Alice

   keydata2     = HKDF(k_ab /* or k_ba */, ZEROLEN,
                       "HKDFSSU2DataKeys", 64)
   k_data       = keydata2[0:32]     // payload encryption key
   k_header_2   = keydata2[32:64]    // second header-protection key
   ```

   The first header key `k_header_1` is the *receiver's* introduction
   key, so inbound packets can be classified with a single ChaCha20
   operation and a connection-ID lookup — no heuristics, no trial DH.

   Header flag: bit 0 of the flag byte requests an immediate ACK
   (used on the last packets of a burst and on retransmitted
   fragments); a receiver should answer within a few milliseconds.
   Normal ACK delay is bounded by `max(10, min(rtt/6, 150))` ms.

5.2. Block Type Registry

   Data inside an AEAD frame is a sequence of Tag-Length-Value blocks
   (1-byte type, 2-byte big-endian length, data), identical in layout to
   NTCP2/ECIES. Unknown types MUST be ignored (treated as padding).
   Ordering: Padding, if present, is always last; Termination is last
   except for Padding; in the Session Confirmed the RouterInfo is first.
   Multiple Padding blocks are not allowed in one payload.

   +------+---------------------+--------------------------------------+
   | Type | Block               | Length / contents                    |
   +------+---------------------+--------------------------------------+
   | 0    | DateTime            | 7; Unix seconds (BE), 4.4-style      |
   | 1    | Options             | 15+; padding/dummy/delay params      |
   | 2    | RouterInfo          | varies; flags + frag + RI (opt. gzip)|
   | 3    | I2NP Message        | varies; 9-byte I2NP header + body    |
   | 4    | First Fragment      | varies; 9-byte header + partial body |
   | 5    | Follow-on Fragment  | varies; frag no./isLast + msg id     |
   | 6    | Termination         | 9+; valid packets:8, rsn:1, addl     |
   | 7    | Relay Request       | signed request (Alice -> introducer) |
   | 8    | Relay Response      | signed response + token              |
   | 9    | Relay Intro         | signed intro (introducer -> target)  |
   | 10   | Peer Test           | msg 1-7 + signed data                |
   | 11   | Next Nonce          | TBD (key rotation)                   |
   | 12   | ACK                 | ack through + count + ranges         |
   | 13   | Address             | 9 or 21; port + IP of one side       |
   | 15   | Relay Tag Request   | 3; no data                           |
   | 16   | Relay Tag           | 7; nonzero 4-byte tag (BE)           |
   | 17   | New Token           | 15; expires:4 + token:8              |
   | 18   | Path Challenge      | varies; arbitrary data (>= 8 rec.)   |
   | 19   | Path Response       | varies; echo of challenge data       |
   | 20   | First Packet Number | 7; first data-phase packet number    |
   | 21   | Congestion          | 4; flags (immediate-ack bit, ECN)    |
   | 254  | Padding             | varies; random bytes, last block     |
   +------+---------------------+--------------------------------------+

   The Options block (min 12 bytes) carries padding limits as 4.4
   fixed-point values (0x10 = 100%), plus dummy-traffic rates (bytes/s)
   and intra-message delays (ms), two bytes each. The RouterInfo block
   starts with a 1-byte flag field (bit 0: flood request, bit 1: gzip
   compressed) and a frag byte set to 0/1 (the RouterInfo block is never
   fragmented; Session Confirmed fragmentation happens at the packet
   level). The I2NP Message and First Fragment blocks use the same
   9-byte shortened I2NP header as NTCP2 (type, message ID:4,
   expiration:4 in seconds).

   Termination reason codes: 0 normal close / unspecified, 1 termination
   received, 2 idle timeout, 3 router shutdown, 4 data-phase AEAD
   failure, 5 incompatible options, 6 incompatible signature type,
   7 clock skew, 8 padding violation, 9 AEAD framing error, 10 payload
   format error, 11 Session Request error, 12 Session Created error,
   13 Session Confirmed error, 14 timeout, 15 RI signature verification
   failure, 16 `s` parameter missing/invalid/mismatched, 17 banned,
   18 bad token, 19 connection limits, 20 incompatible version,
   21 wrong network ID, 22 replaced by new session.

5.3. I2NP Fragmentation and ACKs

   SSU2 does not provide a byte-stream abstraction. An I2NP message that
   does not fit in one datagram is split into fragments:

   * First Fragment (type 4): starts with the 9-byte I2NP header and
     carries the first part of the message body; the total fragment
     count is not known in advance.
   * Follow-on Fragment (type 5): 1-byte fragment info (bits 7-1 =
     fragment number 1-127, bit 0 = isLast), 4-byte message ID, then
     the partial body.
   * It is recommended to send the LAST fragment first, so the receiver
     learns the total count early and can allocate buffers. Practical
     fragment limit is 63; a 64 KiB message fits in about 55 fragments
     at the 1280-byte minimum MTU.
   * Any retransmission of a fragment must preserve its length (and thus
     its implicit offset). Retransmitted fragments use new packet
     numbers.

   ACKs use the ACK block (type 12): 4-byte "ack through" (highest acked
   packet number, big-endian), 1-byte ack count (consecutive lower
   packets also acked), then zero or more ranges (1-byte nack count,
   1-byte ack count) encoding alternating gaps and runs. Block type 12 is
   the ACK block in the upstream SSU2 specification; type 0 is DateTime
   and type 14 is unassigned (the C++ reference handles
   type 12 as ACK). ACK blocks refer to data-phase packet numbers only;
   a session should ACK at least every second ack-eliciting packet
   (the C++ reference puts an ACK block in **every** data packet). Each ack block
   covers at most `SSU2_MAX_NUM_ACK_PACKETS` (511, the C++ reference
   the reference source) packet numbers; ranges that do not map to a packet
   still pending in the sender's queue are skipped rather than treated as
   an error. Data packets containing a
   Termination are acknowledged, and the receiver of a Termination with
   any reason other than "termination received" responds with a
   Termination with reason 1.

5.4. Connection Migration

   If a peer's IP or port changes during the data phase (IPv6 address
   rotation, ISP change, NAT rebinding, mobile handover), the session
   can be preserved without a re-handshake:

   1. On a packet from a new source address with a valid AEAD tag, the
      receiver enters path validation: it sends a Data message to the
      new address containing a Path Challenge block (type 18, at least
      8 bytes of unrepeatable data), an Address block with the new
      address, plus an ACK.
   2. While validating, the congestion window and PMTU are both reduced
      to the minimum (PMTU 1280) to prevent the flow from being abused
      as an amplifier; other traffic may continue.
   3. The peer replies with a Path Response block (type 19) echoing the
      challenge data, sent to the address the challenge came from.
   4. On success, all traffic migrates to the new path; on timeout
      (with retries), the session returns to the old path, optionally
      validating it; repeated failures terminate the session.

   Path Challenge/Response blocks may also be used at any time as
   ping/pong keep-alives. Connection IDs never change during migration.
   During the handshake, addresses MUST be stable (migration is a
   data-phase-only feature).


6. Auxiliary Sub-Protocols (Relay and Peer Test)

6.1. NAT Traversal Relay

   For nodes behind strict/symmetric NAT direct inbound connections are
   impossible. In SSU2 relay terminology (per the reference
   specification), the firewalled node is Charlie, the reachable
   introducer chosen from Charlie's RouterInfo is Bob, and the
   connecting node is Alice. Charlie's published address lists
   introducers (options `ih[i]`/`iexp[i]`/`itag[i]`); Alice picks an
   introducer she is (or can be) connected to, to minimize round trips.

   Flow (all Control blocks travel inside Data messages of existing
   sessions, except Hole Punches):

   ```
   Alice                      Bob (introducer)        Charlie (firewalled)
       existing session
   1. RelayRequest ------------>         Alice RI ---------->
   2.                                     RelayIntro -------->
   3.                                <------- RelayResponse
   4. <------- RelayResponse
   5. <--------------------------------------- HolePunch (Type 11)
   6. SessionRequest -------------------------------------------->
   7. <------------------------------------------- SessionCreated
   8. SessionConfirmed ------------------------------------------>
   ```

   * RelayRequest (block 7): sent by Alice in-session to Bob; contains
     a 4-byte nonce, Charlie's relay tag (4 bytes), a timestamp, the
     SSU version (2), Alice's port and IP, and Alice's signature over
     prologue `"RelayRequestData"`, Bob's hash, Charlie's hash and the
     fields above. Bob forwards it unmodified.
   * RelayIntro (block 9): Bob sends it to Charlie (in-session),
     preceded by Alice's RouterInfo (RI block or I2NP DatabaseStore).
   * RelayResponse (block 8): Charlie signs (`"RelayAgreementOK"`,
     Bob's hash, nonce, timestamp, version, Charlie's endpoint) and
     returns it to Bob, who forwards it to Alice together with a
     1-byte status code (0 = accept; 1-63 rejections by Bob; 64+ by
     Charlie, e.g. 70 = "Alice is unknown") and — on acceptance —
     a token for Alice's Session Request. Bob may also reject:
     the response then carries Bob's signature with an empty endpoint.
   * HolePunch (Type 11 out-of-session, long header): Charlie sends it
     to Alice; both connection IDs are derived from the 4-byte relay
     nonce (`(nonce << 32) | nonce` and its bitwise inverse); it
     carries DateTime + Address + RelayResponse + optional Padding and
     is encrypted with Alice's introduction key.
   * Alice may initiate the session to Charlie after receiving EITHER
     the HolePunch OR the RelayResponse (they may arrive in either
     order). If the HolePunch's UDP source port differs from the port
     reported inside (symmetric NAT), the actual source port is used.

6.2. Reachability Testing (Peer Test)

   Peer Test lets a node determine its apparent external address, NAT
   behavior (cone/symmetric) and inbound UDP reachability, using two
   cooperating peers: Alice (the tester), Bob (helper), Charlie
   (second tester).

   ```
   Alice                     Bob                  Charlie
   1. PeerTest (in-session) ------>
                              Alice RI ---->
   2.                          PeerTest(2) --->       (in-session)
   3.                             <---- PeerTest(3)   (in-session)
        <---- Charlie RI ----
   4.      <------ PeerTest(4)                        (in-session)

   5.      <---------------- PeerTest(5)              (out-of-session)
   6. PeerTest(6) -----------------------------------> (out-of-session)
   7.      <---------------- PeerTest(7)              (out-of-session)
   ```

   * Messages 1-4 are Peer Test blocks (type 10) inside Data messages
     of existing sessions; messages 5-7 are out-of-session Peer Test
     packets (Type 7) with the long header.
   * Alice's message 1 contains her claimed IP/port; Bob validates it
     (for IPv4 it must match Alice's source address). Bob forwards
     Alice's signed request data to Charlie in message 2; Charlie signs
     the agreement in message 3; Bob forwards it to Alice in message 4
     (with Charlie's RouterInfo). Signatures use prologue
     `"PeerTestValidate"` and Bob's hash (and Alice's hash in messages
     3/4). Signatures are optional in messages 5-7.
   * Out-of-session messages 5-7 derive both connection IDs from the
     4-byte test nonce exactly like Hole Punch; each direction is
     encrypted with the destination's introduction key. Address blocks:
     message 6 carries Charlie's address (from his RI), message 7
     carries Alice's actual observed address.
   * Result interpretation (messages 4/5/7): all three -> OK; 5 without
     4 -> OK (unless previously detected as symmetric NAT); 7 without 5
     (with 4) -> FIREWALLED or SYMNAT; neither 5 nor 7 -> UNKNOWN or
     FIREWALLED. If message 7's reported address differs from Alice's
     published endpoint (IP match but different port), Alice's NAT is
     symmetric (the port is not preserved) and direct reachability
     requires port forwarding; IP changes indicate address rotation.
   * Testing IPv6 works symmetrically; Bob must choose a Charlie that
     advertises an address of the same family Alice is testing, and
     Bob/Charlie advertise peer-testing support with the `B` address
     capability.


7. Security Considerations

7.1. DPI and Active Probing Resistance

   1. All SSU2 packet headers are fully masked with a ChaCha20
      keystream derived from known keys, leaving no static signatures,
      standard length fields or cleartext flags.
   2. The X25519 ephemeral keys X and Y are ChaCha20-encrypted with
      the responder's introduction key.
   3. The mandatory use of random padding, plus the minimum 8-byte
      payload (required by header encryption), defeats entropy- and
      size-based statistical analysis.
   4. Probing resistance: Bob does not send a Retry for headers that
      fail basic validation (type/version/network ID), and does not
      decrypt Session Requests with invalid tokens; error responses
      are indistinguishable without the introduction key.

7.2. Replay Protection

   * Token Request, Retry, Session Request, Session Created, Hole Punch
     and out-of-session Peer Test messages MUST contain a DateTime
     block; both sides validate that its timestamp is within an
     acceptable skew (recommended ±2 minutes) and must not respond to
     replays.
   * Tokens are single-use and expire quickly, so a replayed Session
     Request will not validate.
   * Duplicate Session Created/Confirmed messages fail Noise
     decryption because the handshake state has advanced.
   * Data-phase packets carry monotonically used packet numbers; nodes
     MUST maintain a replay window of accepted numbers and MUST drop
     duplicates. Handshake messages must be re-sent with identical
     packet numbers and contents (see 3.5), so duplicate detection must
     occur before the header is mixed into the handshake hash.

7.3. UDP Amplification Limitation

   Thanks to the mandatory address-validation token, a responder does
   NOT perform expensive DH computations or send large responses to
   unvalidated source addresses. The Retry message is small (no more
   than about three times the size of the request it answers, with
   minimal padding), and Session Request/Session Created payloads are
   bounded by the MTU. These rules prevent I2P routers from being used
   as reflectors in DDoS amplification attacks.


8. Post-Quantum Hybrid Extension (ML-KEM)

   SSU2 versions 3 and 4 add a hybrid post-quantum handshake that
   replaces X25519-only key establishment with X25519 + ML-KEM
   (ssu2-hybrid spec, the managed reference 0.9.70; `PQ_INT_VERSION`):

   * version 3 — ML-KEM-512;
   * version 4 — ML-KEM-768.

   The `ver` byte of the long header selects the variant. A peer that
   does not support the requested version answers with a Retry whose
   termination reason is 20 (incompatible version), and the initiator
   falls back to the classic version-2 handshake (the C++ reference `ProcessRetry`).
   Enabling the hybrid handshake is opt-in and per-router; classic
   sessions remain unaffected.

   Address option `pq` (shared with the NTCP2 extension) announces
   support: `pq=3` for ML-KEM-512, `pq=4` for ML-KEM-768. Version 4 is
   preferred and downgraded to version 3 when the path MTU cannot
   carry the larger ML-KEM-768 material (the managed reference
   the reference source).

   The hybrid handshake uses the same XK scheme as §4 with the
   modified Noise protocol names:

     Noise_XKhfschaobfse+hs1+hs2+hs3_25519+MLKEM512_ChaChaPoly_SHA256
     Noise_XKhfschaobfse+hs1+hs2+hs3_25519+MLKEM768_ChaChaPoly_SHA256

   The ML-KEM encapsulation key and ciphertext are exchanged inside
   the encrypted `e1`/`ekem1` fields of SessionRequest/SessionCreated.
   After the responder's static key the initiator mixes the responder
   router hash (`MixHash(bhash)`) into the handshake, binding the
   transcript to the intended peer. Packet formats, header protection,
   the token mechanism and the data phase are unchanged.


9. References

   [RFC2119]   Bradner, S., "Key words for use in RFCs to Indicate
               Requirement Levels", BCP 14, RFC 2119, March 1997.
   [RFC5869]   Krawczyk, H. and P. Eronen, "HMAC-based Extract-and-
               Expand Key Derivation Function (HKDF)", RFC 5869,
               May 2010.
   [RFC7539]   Nir, Y. and A. Langley, "ChaCha20 and Poly1305 for IETF
               Protocols", RFC 7539, May 2015.
   [RFC7748]   Langley, A., Hamburg, M., and S. Turner, "Elliptic
               Curves for Security", RFC 7748, January 2016.
   [RFC8174]   Leiba, B., "Ambiguity of Uppercase vs Lowercase in
               RFC 2119 Key Words", BCP 14, RFC 8174, May 2017.
   [NOISE]     Perrin, T., "The Noise Protocol Framework",
               https://noiseprotocol.org/
   [I2P-SSU2]  I2P Project, "SSU2 Specification",
               https://i2p.net/en/docs/specs/ssu2
   [Prop159]   I2P Project, "Proposal 159: SSU2",
               https://i2p.net/en/proposals/159-ssu2


Appendix A. Verification Notes (this English edition, 2026-09-22)

   This edition was translated from the Russian original and verified
   against the official SSU2 specification ([I2P-SSU2]) and the live
   i2p-rust implementation (`crates/i2p-transport-ssu2`). Corrections
   applied to the original text:

   1. Packet type registry corrected: 0 SessionRequest, 1 SessionCreated,
      2 SessionConfirmed, 6 Data, 7 PeerTest, 9 Retry, 10 TokenRequest,
      11 HolePunch. The original table used types 3/4/5/8 for
      TokenRequest/Retry/HolePunch/Relay messages, which do not exist in
      the specification; Relay blocks travel inside Data messages.
   2. Header layout corrected: the long header is 32 bytes
      (Destination/Source Connection IDs, packet number, type, version,
      network ID, flags, token) and the short header is 16 bytes; there
      is no nibble-packed "type/ver" byte. Header masking uses
      ChaCha20 with IVs taken from the last 24 bytes of the packet
      (not a fixed counter), plus a separate keystream pass over bytes
      16-31/16-63 for non-handshake messages.
   3. Key obfuscation corrected: X and Y are ChaCha20-encrypted with the
      responder's introduction key (n = 1), and header keys for
      Session Created/Confirmed are derived via the KDF labels
      `"SessCreateHeader"` and `"SessionConfirmed"`.
   4. Handshake KDF corrected: all three headers are mixed into the
      handshake hash (`hs1+hs2+hs3`); part 1 of SessionConfirmed uses
      the message-2 (`ee`) key at n = 1, and part 2 uses a fresh `se`
      key at n = 0 (there is no `ss` DH). Session Confirmed
      fragmentation (up to 15 datagrams) documented.
   5. Address-validation token corrected: it is a random single-use
      8-byte value bound to the sender's IP/port, not an HMAC of the
      IP address; it lives in the long header.
   6. Data-phase block registry replaced with the real types (0, 1, 2,
      3, 4, 5, 6, 7, 8, 9, 10, 12, 13, 15-21, 254); ACKs are type 12
      (ack-through + count + ranges), not type 0; the Termination block
      is type 6 with `[valid packets: 8][rsn: 1]` and the full 0-22
      reason table.
   7. I2NP fragmentation corrected: First Fragment (4) / Follow-on
      Fragment (5) block pair, with fragment number/isLast flags and
      the "last fragment first" recommendation; retransmissions use new
      packet numbers while handshake retransmissions keep the old one.
   8. Connection migration corrected to Path Challenge (18) / Path
      Response (19) blocks with the full validation procedure (the
      original document referred to a nonexistent "Address Challenge"
      block).
   9. Relay flow corrected: the firewalled target is Charlie, the
      introducer is Bob, and the request travels Alice -> Bob ->
      Charlie with the HolePunch sent by Charlie to Alice (the original
      document had the direction reversed). Independent verification
      against the C++ reference and the i2p-rust implementation confirmed the
      corrected flow.
   10. Peer Test structure corrected: messages 1-4 in-session,
      5-7 out-of-session; connection IDs derived from the test nonce;
       signatures optional in messages 5-7.
