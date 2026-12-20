#!/usr/bin/env python3
"""Independent golden-vector generator for SSU2 Phase A (M0/M1).

Computes HKDF and ChaCha20 (counter=1) vectors with a from-scratch Python
implementation (RFC 5869 / RFC 8439), self-checks against the published RFC
vectors, then prints the vectors used by the Rust unit tests in
`crates/i2p-crypto/src/ssu2.rs` and `crates/i2p-transport-ssu2/src/wire.rs`.

Usage: python gen_ssu2_vectors.py
"""

import hashlib
import hmac
import struct


# ChaCha20 opens the file, with its quarter rounds written out in Python.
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
    out = b"".join(
        struct.pack("<I", (x[i] + st[i]) & 0xFFFFFFFF) for i in range(16)
    )
    return out


def chacha20_keystream(key: bytes, nonce: bytes, start_counter: int, nbytes: int) -> bytes:
    """Keystream starting at `start_counter` (i2pd/OpenSSL start at counter=1)."""
    ks = b""
    c = start_counter
    while len(ks) < nbytes:
        ks += chacha20_block(key, c, nonce)
        c += 1
    return ks[:nbytes]


# HKDF follows, its extract and expand steps built on `hmac` and `hashlib`.
def hkdf(salt: bytes, ikm: bytes, info: bytes, length: int) -> bytes:
    """RFC 5869 HKDF-SHA256. `salt=None` => HashLen zero bytes."""
    if salt is None:
        salt = b"\x00" * 32
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm = b""
    t = b""
    i = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm += t
        i += 1
    return okm[:length]


def main():
    ok = True

    # The script first checks itself against the published RFC vectors,
    # beginning with the RFC 8439 section 2.4.2 ChaCha20 block at counter=1.
    key = bytes(range(32))
    nonce = bytes.fromhex("000000090000004a00000000")
    blk = chacha20_block(key, 1, nonce)
    expect = bytes.fromhex(
        "10f1e7e4d13b5915500fdd1fa32071c4"
        "c7d1f4c733c068030422aa9ac3d46c4e"
        "d2826446079faa0914c2d705d98b02a2"
        "b5129cd1de164eb9cbd083e8a2503c4e"
    )
    ok &= blk == expect
    print("RFC 8439 2.4.2 counter=1 block self-check:", "OK" if blk == expect else "FAIL")

    # The first RFC 5869 case exercises a short salt.
    t1 = hkdf(bytes.fromhex("000102030405060708090a0b0c"),
              bytes([0x0B]) * 22,
              bytes.fromhex("f0f1f2f3f4f5f6f7f8f9"), 42)
    ok1 = t1.hex() == "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    ok &= ok1
    print("RFC 5869 test 1 self-check:", "OK" if ok1 else "FAIL")

    # The third RFC 5869 case uses a zero-length IKM, a zero-length salt, and zero-length info.
    t3 = hkdf(None, bytes([0x0B]) * 22, b"", 42)
    ok3 = t3.hex() == "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"
    ok &= ok3
    print("RFC 5869 test 3 self-check:", "OK" if ok3 else "FAIL")

    # With the self-checks behind it, the script moves to the SSU2 golden vectors themselves.
    print("\n=== i2p_crypto::ssu2 golden vectors ===")

    # The HKDF vectors use 32-byte salts, the fixed width the protocol convention uses, with a ZEROLEN IKM.
    ck = bytes(range(32))
    ikm_full = bytes(range(0x20, 0x40))
    v_kh2_create = hkdf(ck, b"", b"SessCreateHeader", 32)
    v_kh2_confirm = hkdf(ck, b"", b"SessionConfirmed", 32)
    v_keydata = hkdf(ck, b"", b"", 64)
    v_mixkey = hkdf(ck, ikm_full, b"", 64)
    print("hkdf_zerolen_sess_create =", v_kh2_create.hex())
    print("hkdf_zerolen_sess_confirm =", v_kh2_confirm.hex())
    print("hkdf_zerolen_empty_info =", v_keydata.hex())
    print("hkdf_full_ikm =", v_mixkey.hex())

    # The ChaCha20 counter=1 keystream with a zero nonce covers headerX obfuscation.
    v_hdrx = chacha20_keystream(ck, bytes(12), 1, 48)
    print("chacha20_xor_zero_nonce =", v_hdrx.hex())

    # The next pair of values gives the header_mask vectors, one for the mask and one for its nonce.
    nonce_mask = bytes(range(0x40, 0x4C))
    v_mask = chacha20_keystream(ck, nonce_mask, 1, 8)
    print("header_mask_vector =", v_mask.hex())
    print("header_mask_nonce  =", nonce_mask.hex())

    # The data-phase nonce is simply four zero bytes followed by the little-endian 64-bit sequence number: `[0;4] || LE64(seqn)`.
    seqn = 0x0102030405060708
    print("create_nonce(0x%x) =" % seqn, (b"\x00\x00\x00\x00" + struct.pack("<Q", seqn)).hex())

    # The Noise MixHash choreography starts at `hs1`, where `h = SHA256(h || header[0..16] || headerX[0..16])`.
    name = b"Noise_XKchaobfse+hs1+hs2+hs3_25519_ChaChaPoly_SHA256"
    bob_static = bytes(range(32))            # The `rs` role denotes Bob's static key in the handshake.
    hh = hashlib.sha256(hashlib.sha256(name).digest()).digest()
    h = hashlib.sha256(hh + bob_static).digest()
    print("mix_hash_init_h =", h.hex())
    header16 = bytes(range(0x20, 0x30))
    headerx16 = bytes(range(0x30, 0x40))
    h = hashlib.sha256(h + header16 + headerx16).digest()
    print("mix_hash2_hs1_h =", h.hex())
    x = bytes(range(0x40, 0x60))
    h = hashlib.sha256(h + x).digest()
    print("mix_hash_aepk_h =", h.hex())

    print("\nAll self-checks:", "PASS" if ok else "FAIL")
    raise SystemExit(0 if ok else 1)


if __name__ == "__main__":
    main()
