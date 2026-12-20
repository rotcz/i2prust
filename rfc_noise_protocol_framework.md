Network Working Group                                      Noise Protocol Org
Request for Comments: NOISE                                  September 2026
Category: Standards Track / Protocol Architecture
Language: English


                Noise Protocol Framework Specification
                    (Noise Protocol Framework)

Abstract

   This document contains a formal specification of the Noise Protocol
   Framework — a framework for building cryptographic handshake
   protocols based on Diffie-Hellman key exchange. Noise provides a
   flexible set of abstractions, state objects and tokens that allow
   constructing rigorous, verifiable and secure authentication and
   encryption protocols with a wide range of security properties
   (including forward secrecy, identity hiding and forgery resistance).

Status of This Document

   This document is a formal description of the Noise framework
   architecture for developers of cryptographic protocols and secure
   systems. Distribution is unlimited. It was verified against the
   official Noise specification (revision 34) and against the
   implementation in `crates/i2p-crypto/src/noise.rs` — see the
   verification notes at the end. The hybrid ML-KEM patterns (`XKhfs`,
   2026-09-24) are specified in §7.

Table of Contents

   1. Introduction................................................ 2
      1.1. Purpose and Terminology............................... 2
   2. Cryptographic Primitives.................................... 2
      2.1. Diffie-Hellman Functions (DH)......................... 2
      2.2. Symmetric Encryption (Cipher).......................... 3
      2.3. Hash Functions (Hash and HKDF)......................... 3
   3. State Objects and State Machines............................ 4
      3.1. The CipherState Object................................. 4
      3.2. The SymmetricState Object.............................. 5
      3.3. The HandshakeState Object.............................. 6
   4. Handshake Patterns.......................................... 7
      4.1. Tokens and Pre-Messages................................ 7
      4.2. Protocol Naming........................................ 8
      4.3. Basic Interactive Patterns............................. 8
      4.4. One-Way Patterns....................................... 9
      4.5. Pre-Shared Key (PSK) Modifiers......................... 10
   5. Transport Phase............................................. 10
   6. Security Considerations..................................... 11
      6.1. Perfect Forward Secrecy (PFS).......................... 11
      6.2. Identity Hiding........................................ 11
      6.3. Replay Protection...................................... 11
   7. Post-Quantum Hybrid Patterns (ML-KEM)...................... 12
   8. References.................................................. 12
   Appendix A. Verification Notes................................. 12


1. Introduction

1.1. Purpose and Terminology

   The Noise Protocol Framework is a framework for building
   cryptographic handshake protocols. Protocols built on Noise perform
   key material exchange, participant authentication and derive
   symmetric keys for subsequent protection of communication channels.

   The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT",
   "SHOULD", "SHOULD NOT", "RECOMMENDED" in this document are to be
   interpreted as described in [RFC2119].

   The specification uses the following terms:

   * **Initiator:** the party that sends the first handshake message.
   * **Responder:** the party that receives the first handshake message.
   * **Ephemeral key:** a temporary DH key pair created for a single
     session.
   * **Static key:** a long-lived DH key pair that identifies a party.
   * **Prologue:** cleartext context data agreed upon by the parties
     before the handshake and bound to the hash state.


2. Cryptographic Primitives

   A Noise protocol is parameterized by three cryptographic primitives:
   `DH`, `Cipher` and `Hash`.

2.1. Diffie-Hellman Functions (DH)

   The DH primitive is defined by the following functions and
   constants:

   * `GenerateKeyPair()`: returns a new key pair (private key $priv$,
     public key $pub$).
   * `DH(pair, public_key)`: performs a Diffie-Hellman operation between
     the private key of $pair$ and the public key $public\_key$,
     returning a secret of fixed length `DHLEN`.
   * `DHLEN`: length of the DH secret in bytes (32 bytes for Curve25519,
     56 bytes for Curve448).

   Supported standard DH primitives: `25519` (X25519) and `448` (X448).

2.2. Symmetric Encryption (Cipher)

   The Cipher primitive provides authenticated encryption (AEAD)
   functions:

   * `Encrypt(k, n, ad, plaintext)`: encrypts $plaintext$ with
     authentication of the associated data $ad$, using key $k$ and the
     64-bit counter $n$. Returns $ciphertext$ with an appended 16-byte
     authentication tag.
   * `Decrypt(k, n, ad, ciphertext)`: verifies authentication and
     decrypts $ciphertext$. Returns $plaintext$ or an authentication
     error.
   * `Rekey(k)`: returns a new cipher key derived by encrypting a block
     of 32 zero bytes with key $k$:
     `Encrypt(k, max_nonce, zero_ad, zero_block)[0..31]`.

   Supported algorithms: `ChaChaPoly` (ChaCha20-Poly1305) and `AESGCM`
   (AES-256-GCM).

2.3. Hash Functions (Hash and HKDF)

   The Hash primitive defines a cryptographic hash function:

   * `HASH(data)`: returns a hash of the data, of length `HASHLEN`
     (32 or 64 bytes).
   * `BLOCKLEN`: the hash function block size (64 or 128 bytes).
   * `HKDF(chaining_key, input_key_material, num_outputs)`: computes
     2 to 3 HMAC-based outputs following the standard HKDF construction
     [RFC5869]. The first output overwrites the chaining key, the
     remaining outputs become cipher keys.

   Supported hash functions: `SHA256`, `SHA512`, `BLAKE2s`, `BLAKE2b`.


3. State Objects and State Machines

   The Noise architecture rests on three layers of state objects that
   encapsulate the cryptographic logic.

3.1. The CipherState Object

   Holds a symmetric key and a message counter for protected frame
   transmission.

   State variables:
   * `k`: symmetric key, 32 bytes (may be in the `empty` state).
   * `n`: 64-bit message counter (nonce), initialized to zero.

   Methods:
   * `InitializeKey(key)`: sets `k = key`, resets `n = 0`.
   * `HasKey()`: returns `true` if `k` is not `empty`.
   * `SetNonce(nonce)`: sets `n = nonce`.
   * `EncryptWithAd(ad, plaintext)`:
     If `k` is empty, returns $plaintext$.
     Otherwise returns `Encrypt(k, n, ad, plaintext)` and increments
     $n = n + 1$.
   * `DecryptWithAd(ad, ciphertext)`:
     If `k` is empty, returns $ciphertext$.
     Otherwise performs `Decrypt(k, n, ad, ciphertext)` and increments
     $n = n + 1$.
   * `Rekey()`: updates $k = \text{Rekey}(k)$.

3.2. The SymmetricState Object

   Holds an intermediate chaining key (`chaining_key`) and a rolling
   authentication hash of the whole session history (`h`).

   State variables:
   * `cipher_state`: a `CipherState` instance.
   * `ck`: chaining key of length `HASHLEN`.
   * `h`: session hash of length `HASHLEN`.

   Methods:
   * `InitializeSymmetric(protocol_name)`:
     If the length of `protocol_name` $\le \text{HASHLEN}$, then
     `h = protocol_name` zero-padded on the right to `HASHLEN`.
     Otherwise `h = HASH(protocol_name)`.
     Sets `ck = h`, calls `cipher_state.InitializeKey(empty)`.
   * `MixKey(input_key_material)`:
     Computes `(ck, temp_k) = HKDF(ck, input_key_material, 2)`.
     If `HASHLEN` is 64, the key is truncated to 32 bytes:
     `temp_k = temp_k[0..31]`.
     Calls `cipher_state.InitializeKey(temp_k)`.
   * `MixHash(data)`:
     Updates the session hash: `h = HASH(h || data)`.
   * `MixKeyAndHash(input_key_material)`:
     Computes `(ck, temp_h, temp_k) = HKDF(ck, input_key_material, 3)`.
     Updates `MixHash(temp_h)`, calls
     `cipher_state.InitializeKey(temp_k)`.
   * `EncryptAndHash(plaintext)`:
     Computes `ciphertext = cipher_state.EncryptWithAd(h, plaintext)`.
     Calls `MixHash(ciphertext)` and returns `ciphertext`.
   * `DecryptAndHash(ciphertext)`:
     Computes `plaintext = cipher_state.DecryptWithAd(h, ciphertext)`.
     Calls `MixHash(ciphertext)` and returns `plaintext`.
   * `Split()`:
     Computes `(temp_k1, temp_k2) = HKDF(ck, zero_length, 2)`.
     Returns two new `CipherState` objects initialized with `temp_k1`
     and `temp_k2`.

3.3. The HandshakeState Object

   Manages the progress of the handshake, holding local and remote
   public keys.

   State variables:
   * `symmetric_state`: a `SymmetricState` instance.
   * `s`, `e`: local static and ephemeral key pairs.
   * `rs`, `re`: remote static and ephemeral public keys.
   * `initiator`: boolean role flag (true for the Initiator).
   * `message_patterns`: list of consecutive message patterns.

   Methods:
   * `Initialize(handshake_pattern, initiator, prologue, s, e, rs, re)`:
     Initializes `symmetric_state` with the protocol name.
     Calls `MixHash(prologue)`.
     Sets the keys $s, e, rs, re$ according to the pattern's
     pre-messages (pre-messages containing public keys are validated
     and mixed into `h`).
   * `WriteMessage(payload, message_buffer)`:
     Processes the tokens of the current pattern message in sequence:
     * Token `e`: generates $e$, writes $e.pub$ to the buffer, calls
       `MixHash(e.pub)`.
     * Token `s`: writes `EncryptAndHash(s.pub)` to the buffer.
     * Tokens `ee`, `es`, `se`, `ss`: perform the DH exchange between
       the corresponding keys and call `MixKey(DH(...))`.
     * Token `psk`: calls `MixKeyAndHash(psk)`.
     Finally encrypts and appends the payload: `EncryptAndHash(payload)`.
   * `ReadMessage(message_buffer, payload_buffer)`:
     Reads and processes the tokens in the same sequence, decrypting
     data and updating the `symmetric_state`.


4. Handshake Patterns

4.1. Tokens and Pre-Messages

   Each handshake message is described by a token sequence:

   * `e`: transmission of an ephemeral public key.
   * `s`: transmission of a static public key (encrypted if the
     `cipher_state` key is initialized).
   * `ee`: computation of `DH(e_initiator, e_responder)`.
   * `es`: computation of `DH(e_initiator, s_responder)`.
   * `se`: computation of `DH(s_initiator, e_responder)`.
   * `ss`: computation of `DH(s_initiator, s_responder)`.
   * `psk`: injection of a pre-shared symmetric key.

   Pre-messages (`pre-messages`) describe the keys known to the parties
   before message exchange begins (for example, the responder's static
   key `<- s`).

4.2. Protocol Naming

   The full Noise protocol name has a strictly defined format:

   ```
   Noise_[Pattern]_[DH]_[Cipher]_[Hash]
   ```

   Example: `Noise_XX_25519_ChaChaPoly_SHA256`

4.3. Basic Interactive Patterns

   The basic interactive patterns are grouped by the level of prior
   knowledge of the static keys:

   1. **NN (neither party knows the other's static key):**
      ```
      NN:
        -> e
        <- e, ee
      ```

   2. **XK (the initiator knows the responder's static key):**
      ```
      XK:
        <- s
       ...
        -> e, es
        <- e, ee
        -> s, se
      ```

   3. **XX (neither party knows the other's key in advance; both
      transmit their static keys during the handshake):**
      ```
      XX:
        -> e
        <- e, ee, s, es
        -> s, se
      ```

   4. **IK (the initiator knows the responder's key and sends its own
      static key immediately):**
      ```
      IK:
        <- s
       ...
        -> e, es, s, ss
        <- e, ee, se
      ```

4.4. One-Way Patterns

   Used for one-way data transmission without confirmation (for
   example, UDP, mail, IoT):

   ```
   N:            K:            X:
     <- s          -> s          <- s
    ...          ...          ...
     -> e, es      -> e, es, ss  -> e, es, s, ss
   ```

   Note: in pattern K the initiator transmits its own static key in the
   pre-message (`-> s`); there is no pre-message from the responder.

4.5. Pre-Shared Key (PSK) Modifiers

   A `pskN` modifier specifies the message at the end of which a `psk`
   token is inserted (with `psk0` placing the token at the beginning of
   the first message).

   Example `Noise_XXpsk3_25519_ChaChaPoly_SHA256`:
   ```
   XXpsk3:
     -> e
     <- e, ee, s, es
     -> s, se, psk
   ```


5. Transport Phase

   Once all handshake messages have been processed successfully, the
   `symmetric_state.Split()` method is called, returning two independent
   `CipherState` objects:

   1. `c1`: used by the Initiator to encrypt outgoing messages (and by
      the Responder to decrypt them).
   2. `c2`: used by the Responder to encrypt outgoing messages (and by
      the Initiator to decrypt them).

   After switching to the transport phase the message counters $n$ are
   reset to $0$ (each `CipherState` is freshly initialized). The
   counter value $2^{64}-1$ is reserved and MUST never be used; a
   protocol must rekey (`Rekey()`) or re-handshake/terminate well
   before the counter reaches that value.


6. Security Considerations

6.1. Perfect Forward Secrecy (PFS)

   Protocols that include the `ee` token provide perfect forward
   secrecy: future compromise of the participants' static keys does not
   allow decrypting previously captured session traffic.

6.2. Identity Hiding

   In the `XX`, `IX` and `KX` patterns the participants' static public
   keys are transmitted encrypted (after the symmetric key is
   initialized via the `e` ephemeral exchange), which protects against
   passive and active unauthorized discovery of identities. In the
   `XK` and `IK` patterns the responder's static key is public (it is
   distributed out of band or in the network database), and only the
   initiator's static key is protected.

6.3. Replay Protection

   In patterns that lack a fresh ephemeral contribution from the
   responder — one-way patterns, and first messages that contain no
   `e` token from the other side — there is a replay risk. To protect
   applications, session identifier tracking or PSK modifiers MUST be
   used.


7. Post-Quantum Hybrid Patterns (ML-KEM)

   Hybrid post-quantum patterns extend the framework with ML-KEM
   (FIPS 203) so that a handshake stays confidential unless BOTH the
   X25519 Diffie-Hellman exchange and the selected ML-KEM parameter
   set are broken (hybrid failure tolerance).

7.1. Tokens

   Two tokens are added to the existing alphabet:

   * `e1` — the initiator's ML-KEM encapsulation key. It is treated
     like a "large ephemeral public key": in patterns where the
     corresponding classical ephemeral would be encrypted, `e1` is
     AEAD-encrypted under the current handshake key as well.
   * `ekem1` — the responder's ML-KEM ciphertext (the output of
     `Encap` on `e1`).

   Sizes per FIPS 203: ML-KEM-512 encapsulation key 800 /
   ciphertext 768 bytes; ML-KEM-768: 1184 / 1088; ML-KEM-1024:
   1568 / 1568.

7.2. KDF Integration

   The decapsulated shared secret enters the symmetric state through
   `MixKey` exactly like a DH result, so `h`/`ck` advance identically
   and the transcript remains bound to the hybrid secret. Patterns may
   additionally mix a public identity hash — for example, the SSU2
   hybrid variant calls `MixHash(bhash)` after the responder's static
   key so the handshake is bound to the intended peer.

7.3. Naming and I2P Usage

   The `hfs` modifier ("hybrid forward secrecy") marks the pattern
   variant, e.g. `XKhfs`. I2P protocols use the long form with an
   explicit ML-KEM component:

   * NTCP2:
     `Noise_XKhfsaesobfse+hs2+hs3_25519+MLKEM{512,768,1024}_ChaChaPoly_SHA256`
     (transport versions 3/4/5, address option `pq`).
   * SSU2:
     `Noise_XKhfschaobfse+hs1+hs2+hs3_25519+MLKEM{512,768}_ChaChaPoly_SHA256`
     (long-header `ver` 3/4).
   * ECIES-X25519-AEAD-Ratchet (proposal 169):
     `Noise_IKhfselg2_25519+MLKEM768_ChaChaPoly_SHA256`; the hybrid
     New Session wraps the encapsulation key with the X25519 ephemeral
     (`aepk(32) || enc(EK 1184) || enc(s 32) || enc(payload)`) and the
     reply carries `tag(8) || enc(bepk 32) || enc(CT 1088) || key
     section || payload`.

8. References

8.1. Normative References

   [RFC2119]  Bradner, S., "Key words for use in RFCs to Indicate
              Requirement Levels", BCP 14, RFC 2119, March 1997.
   [RFC5869]  Krawczyk, H. and P. Eronen, "HMAC-based Extract-and-Expand
              Key Derivation Function (HKDF)", RFC 5869, May 2010.
   [RFC7539]  Nir, Y. and A. Langley, "ChaCha20 and Poly1305 for IETF
              Protocols", RFC 7539, May 2015.
   [RFC7748]  Langley, A., Hamburg, M., and S. Turner, "Elliptic
              Curves for Security", RFC 7748, January 2016.
   [RFC8439]  Nir, Y. and A. Langley, "ChaCha20 and Poly1305 for IETF
              Protocols", RFC 8439, June 2018.
   [NOISE]    Perrin, T., "The Noise Protocol Framework",
              https://noiseprotocol.org/

8.2. Informative References

   [RFC8174]  Leiba, B., "Ambiguity of Uppercase vs Lowercase in
              RFC 2119 Key Words", BCP 14, RFC 8174, May 2017.


Appendix A. Verification Notes (this English edition, 2026-09-22)

   This edition was translated from the Russian original and verified
   against the official Noise specification (revision 34) and the live
   implementation (`crates/i2p-crypto/src/noise.rs`). Corrections
   applied to the original text:

   1. One-way pattern K corrected: its pre-message is `-> s` (the
      initiator sends its static key), not `<- s`.
   2. The PSK example was corrected from `XXpsk2` to `XXpsk3` to match
      the canonical example in the Noise specification (psk token at
      the end of message 3).
   3. The transport-phase counter rule was refined: the value
      $2^{64}-1$ is reserved and never used; the key must be rekeyed or
      the session re-handshaked/terminated before counter exhaustion.
   4. Identity-hiding wording clarified for XK/IK (the responder's
      static key is public in those patterns).
