use std::io::Write;

use super::*;

/// The stored envelope is a real gzip member, so the reference decoder must accept
/// every block layout it writes, including the multi-block payloads that cross
/// `u16::MAX`.
#[test]
fn stored_envelope_matches_the_reference_gz_decoder() {
    for len in [0usize, 22, 1730, 65_535, 70_000] {
        let payload: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        let env = encode_i2cp_payload(&payload, 0x1111, 0x2222, PROTOCOL_TYPE_STREAMING)
            .expect("encode");
        let blob = &env[4..];
        assert_eq!(
            u32::from_be_bytes(env[0..4].try_into().expect("size")) as usize,
            blob.len()
        );
        let mut dec = flate2::read::GzDecoder::new(blob);
        let mut out = Vec::new();
        dec.read_to_end(&mut out)
            .expect("the reference decoder accepts the blob");
        assert_eq!(out, payload, "payload length {len}");
        assert_eq!(
            u32::from_le_bytes(blob[blob.len() - 4..].try_into().expect("isize")),
            len as u32
        );
    }
}

/// The fast path decodes exactly what the encoder wrote and rejects every framing
/// error it claims to check.
#[test]
fn stored_fast_path_decodes_and_rejects_corruption() {
    let payload: Vec<u8> = (0..1024u32).map(|i| (i % 251) as u8).collect();
    let env = encode_i2cp_payload(&payload, 7, 9, PROTOCOL_TYPE_DATAGRAM).expect("encode");
    let (from_port, to_port, protocol, decoded) =
        decode_i2cp_payload(&env, 4096).expect("decode");
    assert_eq!((from_port, to_port, protocol), (7, 9, PROTOCOL_TYPE_DATAGRAM));
    assert_eq!(decoded, payload);

    // A single flipped byte in the trailer's CRC32 must not pass.
    let mut bad = env.clone();
    let crc_at = bad.len() - 8;
    bad[crc_at] ^= 0xFF;
    assert!(decode_i2cp_payload(&bad, 4096).is_none(), "CRC32");

    // A corrupted `!NLEN` in the block header breaks the stored-block framing.
    let mut bad = env.clone();
    bad[4 + 10 + 3] ^= 0xFF;
    assert!(decode_i2cp_payload(&bad, 4096).is_none(), "!NLEN");

    // An ISIZE that disagrees with the stored byte count is refused.
    let mut bad = env.clone();
    let last = bad.len() - 1;
    bad[last] ^= 0x01;
    assert!(decode_i2cp_payload(&bad, 4096).is_none(), "ISIZE");

    // The output cap binds the stored path just as tightly as the fallback.
    assert!(decode_i2cp_payload(&env, payload.len() - 1).is_none());
    assert!(decode_i2cp_payload(&env, payload.len()).is_some());
}

/// A sender that compresses with real deflate exercises the fallback: the fast path
/// steps aside and the reference decoder takes over.
#[test]
fn compressed_java_blobs_use_the_inflate_fallback() {
    let payload = vec![0x5Au8; 4096];
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gz.write_all(&payload).expect("deflate");
    let mut blob = gz.finish().expect("finish");
    assert_ne!(blob[10] & 0b110, 0, "a compressed first block");
    blob[4..6].copy_from_slice(&3u16.to_be_bytes());
    blob[6..8].copy_from_slice(&4u16.to_be_bytes());
    blob[9] = PROTOCOL_TYPE_STREAMING;
    let mut env = Vec::with_capacity(4 + blob.len());
    env.extend_from_slice(&(blob.len() as u32).to_be_bytes());
    env.extend_from_slice(&blob);

    let (from_port, to_port, protocol, decoded) =
        decode_i2cp_payload(&env, 8192).expect("decode");
    assert_eq!((from_port, to_port, protocol), (3, 4, PROTOCOL_TYPE_STREAMING));
    assert_eq!(decoded, payload);
}

#[test]
fn envelope_roundtrip_carries_ports_and_protocol() {
    let payload = b"streaming packet bytes";
    let env = encode_i2cp_payload(payload, 0x1234, 0xABCD, PROTOCOL_TYPE_STREAMING)
        .expect("encode");
    // The fixed gzip header carries the magic bytes, CM=8, and FLG=0.
    assert_eq!(&env[4..6], &[0x1f, 0x8b]);
    assert_eq!(env[6], 8);
    assert_eq!(env[7], 0);
    // The ports live in the MTIME field and the protocol in the OS byte.
    assert_eq!(&env[8..10], &0x1234u16.to_be_bytes());
    assert_eq!(&env[10..12], &0xABCDu16.to_be_bytes());
    assert_eq!(env[13], PROTOCOL_TYPE_STREAMING);

    let (from_port, to_port, protocol, decoded) =
        decode_i2cp_payload(&env, 3072).expect("decode");
    assert_eq!((from_port, to_port, protocol), (0x1234, 0xABCD, 6));
    assert_eq!(decoded, payload);
}

#[test]
fn envelope_is_stored_not_compressed() {
    // With stored deflate blocks the payload bytes appear verbatim in the blob,
    // matching the wire convention of storing without compression.
    let payload = b"uncompressed payload copy";
    let env = encode_i2cp_payload(payload, 0, 0, PROTOCOL_TYPE_DATAGRAM3).unwrap();
    let blob = &env[4..];
    assert!(blob
        .windows(payload.len())
        .any(|w| w == payload.as_slice()));
}

#[test]
fn envelope_rejects_truncation_and_trailing_garbage() {
    let env = encode_i2cp_payload(b"x", 0, 0, 6).unwrap();
    assert!(decode_i2cp_payload(&env[..env.len() - 1], 3072).is_none());
    assert!(decode_i2cp_payload(&env[..8], 3072).is_none());
    assert!(decode_i2cp_payload(b"not an envelope", 3072).is_none());
    // A corrupted gzip trailer must fail the CRC check rather than slip through.
    let mut bad = env.clone();
    let last = bad.len() - 1;
    bad[last] ^= 0xFF;
    assert!(decode_i2cp_payload(&bad, 3072).is_none());
}

#[test]
fn gzip_bomb_is_rejected_by_the_inflate_cap() {
    // A real compression bomb: 64 KiB of zeros deflates to under a kilobyte, so the
    // input guard passes and only the output cap can stop the inflation. The writer
    // keeps the production header layout of `encode_i2cp_payload` but compresses
    // the body.
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    gz.write_all(&vec![0u8; 65_536]).expect("deflate");
    let mut blob = gz.finish().expect("finish");
    blob[4..6].copy_from_slice(&0u16.to_be_bytes());
    blob[6..8].copy_from_slice(&0u16.to_be_bytes());
    blob[9] = PROTOCOL_TYPE_DATAGRAM;
    let mut env = Vec::with_capacity(4 + blob.len());
    env.extend_from_slice(&(blob.len() as u32).to_be_bytes());
    env.extend_from_slice(&blob);

    assert!(env.len() < 4_096, "bomb should be tiny on the wire");
    assert!(decode_i2cp_payload(&env, 3072).is_none());
    assert!(decode_i2cp_payload(&env, 32_768).is_none());
    // The very same envelope decodes cleanly once the cap allows the full output.
    let (_, _, protocol, payload) =
        decode_i2cp_payload(&env, 65_536).expect("cap above the output size must decode");
    assert_eq!(protocol, PROTOCOL_TYPE_DATAGRAM);
    assert_eq!(payload.len(), 65_536);
}

#[test]
fn inflate_cap_boundary_is_inclusive() {
    for cap in [3072usize, 32_768] {
        let at_cap = encode_i2cp_payload(&vec![0u8; cap], 0, 0, PROTOCOL_TYPE_DATAGRAM)
            .expect("encode");
        let (_, _, _, payload) =
            decode_i2cp_payload(&at_cap, cap).expect("output exactly at the cap is valid");
        assert_eq!(payload.len(), cap);

        let over_cap = encode_i2cp_payload(&vec![0u8; cap + 1], 0, 0, PROTOCOL_TYPE_DATAGRAM)
            .expect("encode");
        assert!(decode_i2cp_payload(&over_cap, cap).is_none());
    }
}

#[test]
fn empty_payload_stays_framing_only() {
    // An empty I2CP message stays valid for callers that read "no body" as "no limit",
    // so the output cap must not reject an empty inflation.
    let env = encode_i2cp_payload(b"", 0, 0, PROTOCOL_TYPE_STREAMING).unwrap();
    assert_eq!(env.len(), 4 + GZIP_MIN + 5);
    let (from_port, to_port, protocol, payload) =
        decode_i2cp_payload(&env, 3072).expect("empty payload is valid");
    assert_eq!((from_port, to_port, protocol), (0, 0, PROTOCOL_TYPE_STREAMING));
    assert!(payload.is_empty());
}

#[test]
fn plain_framing_roundtrip() {
    let plain = wrap_i2cp_plain(b"i2cp payload");
    assert_eq!(&plain[0..4], &(12u32).to_be_bytes());
    assert_eq!(strip_i2cp_plain(&plain).unwrap(), b"i2cp payload");
    // Length mismatches are rejected as not being a session framing.
    assert!(strip_i2cp_plain(&plain[..6]).is_none());
    assert!(strip_i2cp_plain(b"\x00\x00\x00\x0Aabc").is_none());
}
