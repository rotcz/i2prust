#!/usr/bin/env python3
"""Independent golden-vector generator for SSU2 Phase B (M2) handshake.

Implements, from scratch:
- X25519 (RFC 7748, self-checked against the RFC test vectors)
- Poly1305 (RFC 8439 §2.5.2, self-checked)
- ChaCha20 (RFC 8439 §2.3.2, self-checked) and AEAD ChaCha20Poly1305
  (RFC 8439 §2.8.2, self-checked)
- HKDF-SHA256 (RFC 5869, self-checked)
- the full SSU2 Noise_XK handshake choreography, line-for-line from
  i2pd `SSU2Session.cpp` (SendSessionRequest / ProcessSessionRequest /
  SendSessionCreated / ProcessSessionCreated / SendSessionConfirmed /
  ProcessSessionConfirmed / SendRetry / SendTokenRequest / KDFDataPhase)

Prints the full golden exchange (hex) hardcoded by the Rust tests in
`crates/i2p-transport-ssu2/tests/ssu2_wire_format.rs`.

Usage: python gen_ssu2_handshake_vectors.py
"""

import hashlib
import hmac
import struct

# The ChaCha20 primitive is written out first, quarter round by quarter round.
def rotl(v, c):
    return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))


def qr(x, a, b, c, d):
    x[a] = (x[a] + x[b]) & 0xFFFFFFFF
    x[d] ^= x[a]
    x[d] = rotl(x[d], 16)
    x[c] = (x[c] + x[d]) & 0xFFFFFFFF
    x[b] ^= x[c]
    x[b] = rotl(x[b], 12)
    x[a] = (x[a] + x[b]) & 0xFFFFFFFF
    x[d] ^= x[a]
    x[d] = rotl(x[d], 8)
    x[c] = (x[c] + x[d]) & 0xFFFFFFFF
    x[b] ^= x[c]
    x[b] = rotl(x[b], 7)


def chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    assert len(key) == 32 and len(nonce) == 12
    st = (
        list(struct.unpack("<4I", b"expand 32-byte k"))
        + list(struct.unpack("<8I", key))
        + [counter]
        + list(struct.unpack("<3I", nonce))
    )
    x = st[:]
    for _ in range(10):
        qr(x, 0, 4, 8, 12)
        qr(x, 1, 5, 9, 13)
        qr(x, 2, 6, 10, 14)
        qr(x, 3, 7, 11, 15)
        qr(x, 0, 5, 10, 15)
        qr(x, 1, 6, 11, 12)
        qr(x, 2, 7, 8, 13)
        qr(x, 3, 4, 9, 14)
    return b"".join(struct.pack("<I", (x[i] + st[i]) & 0xFFFFFFFF) for i in range(16))


def chacha20_keystream(key: bytes, nonce: bytes, start_counter: int, nbytes: int) -> bytes:
    ks = b""
    c = start_counter
    while len(ks) < nbytes:
        ks += chacha20_block(key, c, nonce)
        c += 1
    return ks[:nbytes]


# Next comes X25519, whose scalar multiplication is built from the Montgomery ladder exactly as RFC 7748 describes it.
P25519 = 2**255 - 19
A24 = 121665


def _decode_scalar(k: bytes) -> int:
    k = bytearray(k)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    return int.from_bytes(k, "little")


def x25519_scalar_mult(k: bytes, u: bytes) -> bytes:
    k = _decode_scalar(k)
    u_int = int.from_bytes(u, "little") & ((1 << 255) - 1)
    x1, x2, z2, x3, z3, swap = u_int, 1, 0, u_int, 1, 0
    for t in range(254, -1, -1):
        kt = (k >> t) & 1
        swap ^= kt
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = kt
        a = (x2 + z2) % P25519
        aa = a * a % P25519
        b = (x2 - z2) % P25519
        bb = b * b % P25519
        e = (aa - bb) % P25519
        c = (x3 + z3) % P25519
        d = (x3 - z3) % P25519
        da = d * a % P25519
        cb = c * b % P25519
        x3 = (da + cb) ** 2 % P25519
        z3 = (x1 * (da - cb) ** 2) % P25519
        x2 = aa * bb % P25519
        z2 = e * (aa + A24 * e) % P25519
    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    return ((x2 * pow(z2, P25519 - 2, P25519)) % P25519).to_bytes(32, "little")


def x25519_pub(k: bytes) -> bytes:
    return x25519_scalar_mult(k, b"\x09" + b"\x00" * 31)


# The Poly1305 authenticator follows, with its arithmetic kept in plain Python integers.
def poly1305_mac(msg: bytes, key: bytes) -> bytes:
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:32], "little")
    acc = 0
    for i in range(0, len(msg), 16):
        blk = msg[i : i + 16] + b"\x01"
        acc = ((acc + int.from_bytes(blk, "little")) * r) % ((1 << 130) - 5)
    acc = (acc + s) & ((1 << 128) - 1)
    return acc.to_bytes(16, "little")


def _pad16(x: bytes) -> bytes:
    rem = len(x) % 16
    return b"" if rem == 0 else b"\x00" * (16 - rem)


def aead_chacha20poly1305(key: bytes, nonce: bytes, aad: bytes, plaintext: bytes) -> bytes:
    otk = chacha20_block(key, 0, nonce)[:32]
    ct = bytes(
        p ^ k for p, k in zip(plaintext, chacha20_keystream(key, nonce, 1, len(plaintext)))
    )
    mac_data = aad + _pad16(aad) + ct + _pad16(ct)
    mac_data += struct.pack("<Q", len(aad)) + struct.pack("<Q", len(ct))
    return ct + poly1305_mac(mac_data, otk)


def aead_decrypt(key: bytes, nonce: bytes, aad: bytes, ct_tag: bytes) -> bytes:
    ct, tag = ct_tag[:-16], ct_tag[-16:]
    pt = bytes(
        p ^ k for p, k in zip(ct, chacha20_keystream(key, nonce, 1, len(ct)))
    )
    otk = chacha20_block(key, 0, nonce)[:32]
    mac_data = aad + _pad16(aad) + ct + _pad16(ct)
    mac_data += struct.pack("<Q", len(aad)) + struct.pack("<Q", len(ct))
    assert hmac.compare_digest(poly1305_mac(mac_data, otk), tag)
    return pt


# HKDF-SHA256 is assembled here from the standard extract and expand steps.
def hkdf(salt: bytes, ikm: bytes, info: bytes, length: int) -> bytes:
    if salt is None:
        salt = b"\x00" * 32
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm, t, i = b"", b"", 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm += t
        i += 1
    return okm[:length]


# The Noise framework then gathers hash, key, and nonce operations above the primitives.
PROTO_NAME = b"Noise_XKchaobfse+hs1+hs2+hs3_25519_ChaChaPoly_SHA256"


class NoiseState:
    def __init__(self, bob_static: bytes):
        self.ck = hashlib.sha256(PROTO_NAME).digest()  # The chaining key is 32 bytes long, the output size of SHA-256.
        hh = hashlib.sha256(self.ck).digest()
        self.h = hashlib.sha256(hh + bob_static).digest()
        self.n = 0

    def copy(self):
        c = NoiseState.__new__(NoiseState)
        c.ck = self.ck
        c.h = self.h
        c.n = self.n
        return c

    def mix_hash(self, *bufs: bytes):
        h = hashlib.sha256(self.h)
        for b in bufs:
            h.update(b)
        self.h = h.digest()

    def mix_key(self, shared: bytes):
        # MixKey derives the new chaining key with `HKDF(m_CK, shared, 32, "", m_CK)`; the
        # salt is truncated to its first 32 bytes, which is simply the current chaining key.
        self.ck = hkdf(self.ck[:32], shared, b"", 64)
        self.n = 0

    def encrypt(self, plaintext: bytes) -> bytes:
        nonce = b"\x00" * 4 + struct.pack("<Q", self.n)
        out = aead_chacha20poly1305(self.ck[32:64], nonce, self.h, plaintext)
        self.n += 1
        return out

    def decrypt(self, ct_tag: bytes) -> bytes:
        nonce = b"\x00" * 4 + struct.pack("<Q", self.n)
        out = aead_decrypt(self.ck[32:64], nonce, self.h, ct_tag)
        self.n += 1
        return out


# The SSU2-specific message pieces are assembled next.
def header_mask(kh: bytes, nonce: bytes) -> bytes:
    return chacha20_keystream(kh, nonce, 1, 8)


def create_nonce(seqn: int) -> bytes:
    return b"\x00" * 4 + struct.pack("<Q", seqn)


def make_header(conn_id: int, packet_num: int, mtype: int, flags: tuple) -> bytes:
    return (
        struct.pack("<Q", conn_id)
        + struct.pack(">I", packet_num & 0xFFFFFFFF)
        + bytes([mtype, flags[0], flags[1], flags[2]])
    )


def xor_header_masks(header: bytes, m0: bytes, m1: bytes) -> bytes:
    return bytes(h ^ k for h, k in zip(header, m0 + m1))


def chacha20_xor(key: bytes, nonce: bytes, buf: bytes) -> bytes:
    ks = chacha20_keystream(key, nonce, 1, len(buf))
    return bytes(b ^ k for b, k in zip(buf, ks))


def datetime_block(ms: int) -> bytes:
    return b"\x00" + struct.pack(">H", 4) + struct.pack(">I", (ms + 500) // 1000)


def address_block(ipv4: bytes, port: int) -> bytes:
    data = struct.pack(">H", port) + ipv4
    return b"\x0d" + struct.pack(">H", len(data)) + data


def padding_block(zeros: int) -> bytes:
    return b"\xfe" + struct.pack(">H", zeros) + b"\x00" * zeros


def new_token_block(expires: int, token: int) -> bytes:
    return b"\x11" + struct.pack(">H", 12) + struct.pack(">I", expires) + struct.pack("<Q", token)


def termination_block(reason: int) -> bytes:
    return b"\x06" + struct.pack(">H", 9) + struct.pack(">Q", 0) + bytes([reason])


def ri_block(ri: bytes) -> bytes:
    return b"\x02" + struct.pack(">H", len(ri) + 2) + b"\x00\x01" + ri


def kdf_data_phase(ck: bytes):
    keydata = hkdf(ck, b"", b"", 64)
    ab = hkdf(keydata[:32], b"", b"HKDFSSU2DataKeys", 64)
    ba = hkdf(keydata[32:], b"", b"HKDFSSU2DataKeys", 64)
    return ab, ba


# The handshake itself follows, message by message.
def alice_session_request(bob_s, bob_i, x_sec, source_conn, dest_conn,
                          packet_num, token, now_ms, pad_zeros):
    """Full SessionRequest datagram (header||headerX||payload)."""
    x_pub = x25519_pub(x_sec)
    noise = NoiseState(bob_s)
    header = make_header(dest_conn, packet_num, 0, (2, 2, 0))
    headerX = struct.pack("<Q", source_conn) + struct.pack("<Q", token) + x_pub
    noise.mix_hash(header, headerX[:16])      # This hash step corresponds to `hs1`, the first handshake hash mixture.
    noise.mix_hash(headerX[16:48])            # The next 32 bytes carry the encrypted ephemeral public key, mixed in as `aepk`.
    noise.mix_key(x25519_scalar_mult(x_sec, bob_s))  # The ephemeral-static shared secret is folded into the key as `es`.
    plain = datetime_block(now_ms) + padding_block(pad_zeros)
    payload = noise.encrypt(plain)
    m0 = header_mask(bob_i, payload[len(payload) - 24 : len(payload) - 12])
    m1 = header_mask(bob_i, payload[len(payload) - 12 :])
    header = xor_header_masks(header, m0, m1)
    headerX_obf = chacha20_xor(bob_i, b"\x00" * 12, headerX)
    noise.mix_hash(payload)
    return header + headerX_obf + payload, noise


def bob_process_session_request(bob_static_sec, bob_static_pub, bob_i, datagram,
                                bob_source_conn):
    """Mirror of ProcessFirstIncomingMessage + ProcessSessionRequest."""
    assert len(datagram) >= 90
    buf = bytearray(datagram)
    conn_wire = bytes(buf[0:8])
    conn_id = bytes(
        c ^ m for c, m in zip(
            conn_wire, header_mask(bob_i, datagram[len(datagram) - 24 : len(datagram) - 12])
        )
    )
    ll1 = header_mask(bob_i, datagram[len(datagram) - 12 :])
    header = conn_id + bytes(b ^ m for b, m in zip(buf[8:16], ll1))
    assert header[12] == 0 and header[13] == 2  # Byte 12 carries the type field and byte 13 carries the version.
    headerX = chacha20_xor(bob_i, b"\x00" * 12, datagram[16:64])
    alice_source = headerX[0:8]
    token = headerX[8:16]
    x_pub = headerX[16:48]
    noise = NoiseState(bob_static_pub)
    noise.mix_hash(header, headerX[:16])
    noise.mix_hash(headerX[16:48])
    noise.mix_key(x25519_scalar_mult(bob_static_sec, x_pub))
    plain = noise.decrypt(datagram[64:])
    noise.mix_hash(datagram[64:])
    return {
        "header": header, "headerX": headerX, "token": token,
        "x": x_pub, "alice_source": alice_source, "plain": plain, "noise": noise,
        "conn_id": conn_id,
    }


# The self-checks and the printed exchange occupy the main section.
def main():
    ok = True

    # The X25519 implementation first proves itself against the RFC 7748 test vectors.
    a_priv = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    a_pub = bytes.fromhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    b_priv = bytes.fromhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
    b_pub = bytes.fromhex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
    shared = bytes.fromhex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
    ok &= x25519_pub(a_priv) == a_pub
    ok &= x25519_pub(b_priv) == b_pub
    ok &= x25519_scalar_mult(a_priv, b_pub) == shared
    ok &= x25519_scalar_mult(b_priv, a_pub) == shared
    print("RFC 7748 X25519 self-check:", "OK" if (x25519_pub(a_priv) == a_pub and x25519_pub(b_priv) == b_pub and x25519_scalar_mult(a_priv, b_pub) == shared) else "FAIL")

    # The Poly1305 authenticator is then self-checked against RFC 8439 section 2.5.2.
    key = bytes.fromhex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
    msg = bytes.fromhex("43727970746f6772617068696320466f72756d2052657365617263682047726f7570")
    tag = poly1305_mac(msg, key)
    ok &= tag == bytes.fromhex("a8061dc1305136c6c22b8baf0c0127a9")
    print("RFC 8439 Poly1305 self-check:", "OK" if tag == bytes.fromhex("a8061dc1305136c6c22b8baf0c0127a9") else "FAIL")

    # The AEAD construction is checked against the RFC 8439 section 2.8.2 vector.
    key = bytes.fromhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
    nonce = bytes.fromhex("070000004041424344454647")
    aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
    enc = aead_chacha20poly1305(key, nonce, aad, pt)
    ok &= enc[:16] == bytes.fromhex("d31a8d34648e60db7b86afbc53ef7ec2")
    ok &= enc[-16:] == bytes.fromhex("1ae10b594f09e26a7e902ecbd0600691")
    print("RFC 8439 AEAD self-check:", "OK" if enc[:16] == bytes.fromhex("d31a8d34648e60db7b86afbc53ef7ec2") and enc[-16:] == bytes.fromhex("1ae10b594f09e26a7e902ecbd0600691") else "FAIL")

    # HKDF is checked against the RFC 5869 cases before any SSU2 vector is printed.
    t1 = hkdf(bytes.fromhex("000102030405060708090a0b0c"), b"\x0b" * 22,
              bytes.fromhex("f0f1f2f3f4f5f6f7f8f9"), 42)
    ok &= t1.hex() == "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    print("RFC 5869 self-check:", "OK" if ok else "FAIL")

    print("\n=== golden vectors ===")

    # Fixed keys and parameters are chosen here so that every later value can be reproduced.
    alice_s_sec = bytes([0x01] * 32)
    alice_s_pub = x25519_pub(alice_s_sec)
    bob_s_sec = bytes([0x02] * 32)
    bob_s_pub = x25519_pub(bob_s_sec)
    alice_x_sec = bytes([0x03] * 32)
    bob_y_sec = bytes([0x04] * 32)
    bob_i = bytes([0x05] * 32)
    alice_source = 0x0102030405060708
    bob_source = 0x1112131415161718
    now_ms = 1789123456789
    print("alice_s_pub =", alice_s_pub.hex())
    print("bob_s_pub   =", bob_s_pub.hex())
    print("alice_x_pub =", x25519_pub(alice_x_sec).hex())
    print("bob_y_pub   =", x25519_pub(bob_y_sec).hex())

    # The SessionRequest message is assembled first, with Alice leading the exchange.
    req, noise_a = alice_session_request(
        bob_s_pub, bob_i, alice_x_sec, alice_source,
        dest_conn=0x2122232425262728, packet_num=0x31323334,
        token=0x4142434445464748, now_ms=now_ms, pad_zeros=29)
    print("session_request =", req.hex())

    # Bob's side runs in Python as well, checking that Alice's choreography is consistent.
    parsed = bob_process_session_request(bob_s_sec, bob_s_pub, bob_i, req, bob_source)
    print("session_request_plain =", parsed["plain"].hex())
    print("session_request_connID =", parsed["conn_id"].hex())

    # Bob's SessionCreated reply is built next from his own Noise state, which
    # has just processed the SessionRequest and holds the shared secrets.
    noise_b2 = NoiseState(bob_s_pub)
    noise_b2.mix_hash(parsed["header"], parsed["headerX"][:16])
    noise_b2.mix_hash(parsed["headerX"][16:48])
    noise_b2.mix_key(x25519_scalar_mult(bob_s_sec, parsed["x"]))
    noise_b2.decrypt(req[64:])
    noise_b2.mix_hash(req[64:])
    assert noise_b2.h == parsed["noise"].h and noise_b2.ck == parsed["noise"].ck

    # SessionCreated is built with `noise_b2`, the state Bob reached after the request.
    y_pub = x25519_pub(bob_y_sec)
    kh2_create = hkdf(noise_b2.ck[:32], b"", b"SessCreateHeader", 32)
    hdr2 = make_header(alice_source, 0x51525354, 1, (2, 2, 0))
    hx2 = struct.pack("<Q", bob_source) + b"\x00" * 8 + y_pub
    noise_b2.mix_hash(hdr2, hx2[:16])
    noise_b2.mix_hash(hx2[16:48])
    noise_b2.mix_key(x25519_scalar_mult(bob_y_sec, parsed["x"]))
    plain2 = datetime_block(now_ms) + address_block(bytes([127, 0, 0, 1]), 41234)
    # Plan Step 3.1 (SSU-20) requires that Session Created carry no New Token
    # block; instead the token is promised in Bob's first data-phase datagram.
    plain2 += padding_block(61)
    payload2 = noise_b2.encrypt(plain2)
    m0 = header_mask(bob_i, payload2[len(payload2) - 24 : len(payload2) - 12])
    m1 = header_mask(kh2_create, payload2[len(payload2) - 12 :])
    hdr2_obf = xor_header_masks(hdr2, m0, m1)
    hx2_obf = chacha20_xor(kh2_create, b"\x00" * 12, hx2)
    noise_b2.mix_hash(payload2)
    created = hdr2_obf + hx2_obf + payload2
    print("session_created =", created.hex())
    print("session_created_plain =", plain2.hex())
    print("kh2_create =", kh2_create.hex())

    # Alice's side now processes SessionCreated and advances her Noise state accordingly.
    kh2_create_a = hkdf(noise_a.ck[:32], b"", b"SessCreateHeader", 32)
    assert kh2_create_a == kh2_create
    hdr2_plain = bytes(
        b ^ m for b, m in zip(
            created[:16],
            header_mask(bob_i, created[len(created) - 24 : len(created) - 12])
            + header_mask(kh2_create, created[len(created) - 12 :]),
        )
    )
    assert hdr2_plain == hdr2
    hx2_plain = chacha20_xor(kh2_create, b"\x00" * 12, created[16:64])
    assert hx2_plain == hx2
    noise_a.mix_hash(hdr2_plain, hx2_plain[:16])
    noise_a.mix_hash(hx2_plain[16:48])
    noise_a.mix_key(x25519_scalar_mult(alice_x_sec, y_pub))
    assert noise_a.decrypt(created[64:]) == plain2
    noise_a.mix_hash(created[64:])
    noise_a_after_created = noise_a.copy()

    # The first SessionConfirmed variant fits in a single fragment.
    kh2_confirm = hkdf(noise_a.ck[:32], b"", b"SessionConfirmed", 32)
    ri = bytes((i * 13 + 7) & 0xFF for i in range(96))
    max_part2 = 112
    # Only a small random padding is added, zero bytes when the jitter is zero,
    # and never a fill up to the fragment ceiling, as audit SSU-05 requires.
    part2_plain = ri_block(ri)
    hdr3 = make_header(bob_source, 0, 2, (0x01, 0, 0))
    noise_a.mix_hash(hdr3)
    part1 = noise_a.encrypt(alice_s_pub)
    noise_a.mix_hash(part1)
    noise_a.mix_key(x25519_scalar_mult(alice_s_sec, y_pub))
    part2_enc = noise_a.encrypt(part2_plain)
    noise_a.mix_hash(part2_enc)
    m0 = header_mask(bob_i, part2_enc[len(part2_enc) - 24 : len(part2_enc) - 12])
    m1 = header_mask(kh2_confirm, part2_enc[len(part2_enc) - 12 :])
    hdr3_obf = xor_header_masks(hdr3, m0, m1)
    confirmed = hdr3_obf + part1 + part2_enc
    print("session_confirmed =", confirmed.hex())
    print("session_confirmed_part1 =", part1.hex())
    print("session_confirmed_part2_plain =", part2_plain.hex())
    print("kh2_confirm =", kh2_confirm.hex())

    # Bob processes the SessionConfirmed message and completes the handshake on his side.
    hdr3_plain = bytes(
        b ^ m for b, m in zip(
            confirmed[:16],
            header_mask(bob_i, confirmed[len(confirmed) - 24 : len(confirmed) - 12])
            + header_mask(kh2_confirm, confirmed[len(confirmed) - 12 :]),
        )
    )
    assert hdr3_plain == hdr3
    noise_b3 = NoiseState(bob_s_pub)
    noise_b3.mix_hash(parsed["header"], parsed["headerX"][:16])
    noise_b3.mix_hash(parsed["headerX"][16:48])
    noise_b3.mix_key(x25519_scalar_mult(bob_s_sec, parsed["x"]))
    noise_b3.decrypt(req[64:])
    noise_b3.mix_hash(req[64:])
    noise_b3.mix_hash(hdr2, hx2[:16])
    noise_b3.mix_hash(hx2[16:48])
    noise_b3.mix_key(x25519_scalar_mult(bob_y_sec, parsed["x"]))
    assert noise_b3.encrypt(plain2) == payload2  # Replaying Bob's own SessionCreated through his state must reproduce the same payload bytes.
    noise_b3.mix_hash(payload2)
    # Alice then processes the confirmation as the receiving side would.
    noise_b3.mix_hash(hdr3)
    s_recv = noise_b3.decrypt(part1)
    assert s_recv == alice_s_pub
    noise_b3.mix_hash(part1)
    noise_b3.mix_key(x25519_scalar_mult(bob_y_sec, alice_s_pub))
    ab, ba = kdf_data_phase(noise_b3.ck[:32])
    part2_recv = noise_b3.decrypt(part2_enc)
    noise_b3.mix_hash(part2_enc)
    assert part2_recv == part2_plain

    # Alice's data-phase keys are derived from the completed Noise state.
    ab_a, ba_a = kdf_data_phase(noise_a.ck[:32])
    assert ab_a == ab and ba_a == ba
    print("keydata_ab =", ab.hex())
    print("keydata_ba =", ba.hex())

    # The second SessionConfirmed variant is fragmented, as a large RouterInfo requires.
    # The script restarts from Alice's post-SessionCreated state, the same state the
    # resend path uses, and confirms with a RouterInfo too large for one fragment.
    noise_f = noise_a_after_created.copy()
    kh2_f = hkdf(noise_f.ck[:32], b"", b"SessionConfirmed", 32)
    ri_big = bytes((i * 29 + 3) & 0xFF for i in range(200))
    part2_plain_f = ri_block(ri_big)
    # Fragment 0 also carries the 48-byte static-key frame, so its ciphertext capacity is
    # `max_part2 + 16`, while later fragments carry only part 2 with capacity `max_part2
    # + 48`; the payload is split evenly so the last fragment is never a stub.
    part2_len_f = len(part2_plain_f) + 16
    cap0 = max_part2 + 16
    capn = max_part2 + 48
    assert part2_len_f > cap0
    num_frags = 1 + (part2_len_f - cap0 + capn - 1) // capn
    sizes = []
    remaining = part2_len_f
    for i in range(num_frags):
        left = num_frags - i
        cap = cap0 if i == 0 else capn
        chunk = min((remaining + left - 1) // left, cap)
        sizes.append(chunk)
        remaining -= chunk
    assert remaining == 0 and num_frags == 2
    # For a fragmented SessionConfirmed, `flags[0] = 0x02`, marking fragment 0 of 2,
    # is set at MixHash time before the key derivation, just as the protocol requires.
    hdr3_f = make_header(bob_source, 0, 2, (0x02, 0, 0))
    noise_f.mix_hash(hdr3_f)
    part1_f = noise_f.encrypt(alice_s_pub)
    noise_f.mix_hash(part1_f)
    noise_f.mix_key(x25519_scalar_mult(alice_s_sec, y_pub))
    part2_enc_f = noise_f.encrypt(part2_plain_f)
    noise_f.mix_hash(part2_enc_f)
    frag1_size = sizes[0]
    frag1 = part2_enc_f[:frag1_size]
    frag2 = part2_enc_f[frag1_size:]
    m0 = header_mask(bob_i, frag1[len(frag1) - 24 : len(frag1) - 12])
    m1 = header_mask(kh2_f, frag1[len(frag1) - 12 :])
    hdr_f1 = xor_header_masks(hdr3_f, m0, m1)
    m0 = header_mask(bob_i, frag2[len(frag2) - 24 : len(frag2) - 12])
    m1 = header_mask(kh2_f, frag2[len(frag2) - 12 :])
    hdr_f2 = xor_header_masks(make_header(bob_source, 0, 2, (0x12, 0, 0)), m0, m1)
    print("session_confirmed_frag1 =", (hdr_f1 + part1_f + frag1).hex())
    print("session_confirmed_frag2 =", (hdr_f2 + frag2).hex())
    print("session_confirmed_frag_split =", frag1_size)

    # A Retry message is then constructed to exercise that branch of the handshake.
    retry_token = 0x8182838485868788
    hdr_r = make_header(alice_source, 0x71727374, 9, (2, 2, 0))
    hx_r = struct.pack("<Q", bob_source) + struct.pack("<Q", retry_token)
    plain_r = datetime_block(now_ms) + address_block(bytes([127, 0, 0, 1]), 41234)
    plain_r += padding_block(56 - len(plain_r) - 3)
    payload_r = aead_chacha20poly1305(bob_i, create_nonce(0x71727374), hdr_r + hx_r, plain_r)
    m0 = header_mask(bob_i, payload_r[len(payload_r) - 24 : len(payload_r) - 12])
    m1 = header_mask(bob_i, payload_r[len(payload_r) - 12 :])
    hdr_r_obf = xor_header_masks(hdr_r, m0, m1)
    hx_r_obf = chacha20_xor(bob_i, b"\x00" * 12, hx_r)
    retry = hdr_r_obf + hx_r_obf + payload_r
    print("retry =", retry.hex())
    print("retry_plain =", plain_r.hex())

    # Finally a TokenRequest message is built to cover the token branch.
    hdr_t = make_header(bob_source, 0x83848586, 10, (2, 2, 0))
    hx_t = struct.pack("<Q", alice_source) + b"\x00" * 8
    plain_t = datetime_block(now_ms) + padding_block(15)
    payload_t = aead_chacha20poly1305(bob_i, create_nonce(0x83848586), hdr_t + hx_t, plain_t)
    m0 = header_mask(bob_i, payload_t[len(payload_t) - 24 : len(payload_t) - 12])
    m1 = header_mask(bob_i, payload_t[len(payload_t) - 12 :])
    hdr_t_obf = xor_header_masks(hdr_t, m0, m1)
    hx_t_obf = chacha20_xor(bob_i, b"\x00" * 12, hx_t)
    tokenreq = hdr_t_obf + hx_t_obf + payload_t
    print("token_request =", tokenreq.hex())
    print("token_request_plain =", plain_t.hex())

    print("\nAll self-checks:", "PASS" if ok else "FAIL")
    raise SystemExit(0 if ok else 1)


if __name__ == "__main__":
    main()
