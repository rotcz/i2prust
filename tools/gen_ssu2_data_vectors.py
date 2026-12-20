#!/usr/bin/env python3
"""Independent golden-vector generator for SSU2 Phase C (M3) data phase.

Reuses the from-scratch primitives of `gen_ssu2_handshake_vectors.py`
(self-checked vs RFC 7748/8439/5869) to produce the exact wire bytes for:

- a full Data datagram (16-byte header + AEAD payload with self-referential
  masks, i2pd SendData/ProcessData, §2.8)
- Ack block, FirstFragment/FollowOnFragment blocks, Termination, DateTime

Usage: python gen_ssu2_data_vectors.py
"""

import struct

from gen_ssu2_handshake_vectors import (
    aead_chacha20poly1305,
    create_nonce,
    datetime_block,
    header_mask,
    make_header,
    padding_block,
    termination_block,
    xor_header_masks,
)

NOW_MS = 1789123456789  # This timestamp is the same one used by the handshake vectors.


def ack_block(ack_through: int, acnt: int, ranges) -> bytes:
    body = struct.pack(">I", ack_through) + bytes([acnt])
    for nacks, acks in ranges:
        body += bytes([nacks, acks])
    return b"\x0c" + struct.pack(">H", len(body)) + body


def i2np_block(short_frame: bytes) -> bytes:
    return b"\x03" + struct.pack(">H", len(short_frame)) + short_frame


def first_fragment_block(short_frame: bytes) -> bytes:
    return b"\x04" + struct.pack(">H", len(short_frame)) + short_frame


def follow_on_fragment_block(frag_num: int, is_last: bool, msg_id: int, data: bytes) -> bytes:
    body = bytes([(frag_num << 1) | (1 if is_last else 0)])
    body += struct.pack(">I", msg_id)
    body += data
    return b"\x05" + struct.pack(">H", len(body)) + body


def first_packet_number_block(packet_num: int) -> bytes:
    return b"\x14" + struct.pack(">H", 4) + struct.pack(">I", packet_num)


def next_nonce_block(nonce: int) -> bytes:
    return b"\x0b" + struct.pack(">H", 4) + struct.pack(">I", nonce)


def main():
    print("=== Phase C (M3) data-phase golden vectors ===")

    send_keys = bytes(range(64))          # Bytes [0..32] are the AEAD key and bytes [32..64] are the mask key.
    peer_intro = bytes([0x55] * 32)
    dest_conn = 0x0102030405060708
    packet_num = 42

    # The I2NP block content carries an NTCP2 short header, whose fields are type 18 for
    # TunnelData, the msgID, and the expiration in seconds, followed by the payload.
    ntcp2_frame = (
        bytes([0x12])
        + struct.pack(">I", 0xDEADBEEF)
        + struct.pack(">I", 0x6AA3DD9F)
        + b"hello i2p"
    )

    plain = (
        datetime_block(NOW_MS)
        + i2np_block(ntcp2_frame)
        + ack_block(0x12345678, 7, [(1, 2), (3, 4)])
        + padding_block(11)
    )
    print("data_plain =", plain.hex())

    header = make_header(dest_conn, packet_num, 6, (0, 0, 0))
    nonce = create_nonce(packet_num)
    enc = aead_chacha20poly1305(send_keys[:32], nonce, header, plain)
    # The SendData mask windows begin at `payload+(len-8)` for `ll[0]` and `payload+(len+4)`
    # for `ll[1]`, where `len` is the PLAINTEXT length and `enc = len + 16`.
    m0 = header_mask(peer_intro, enc[len(plain) - 8 : len(plain) + 4])
    m1 = header_mask(send_keys[32:], enc[len(plain) + 4 : len(plain) + 16])
    hdr = xor_header_masks(header, m0, m1)
    datagram = hdr + enc
    print("data_datagram =", datagram.hex())

    # This receiver-side unmask cross-check mirrors the receiver's data-phase path: `ll[0]` is never
    # unmasked, because the connID comes from server routing, while the `ll[1]` window begins at `len-12`.
    ll1 = header_mask(send_keys[32:], datagram[len(datagram) - 12 :])
    hdr2 = bytes(b ^ m for b, m in zip(datagram[:16], b"\x00" * 8 + ll1))
    assert hdr2[8:] == header[8:], "ll[1] unmask mismatch"
    print("data_header_plain =", header.hex())

    # The golden blocks are printed below, each in hexadecimal.
    print("ack_block =", ack_block(0x12345678, 7, [(1, 2), (3, 4)]).hex())
    print("first_fragment_block =", first_fragment_block(ntcp2_frame).hex())
    print(
        "follow_on_fragment_block =",
        follow_on_fragment_block(2, False, 0x0BADC0DE, b"frag data").hex(),
    )
    print(
        "follow_on_fragment_last =",
        follow_on_fragment_block(3, True, 0x0BADC0DE, b"tail").hex(),
    )
    print("termination_block =", termination_block(7).hex())
    print("datetime_block =", datetime_block(NOW_MS).hex())
    print("first_packet_number_block =", first_packet_number_block(0x11223344).hex())
    print("next_nonce_block =", next_nonce_block(0x55667788).hex())


if __name__ == "__main__":
    main()
