//! Destination `DataMessage` payload framings.
//!
//! An I2NP `DataMessage` (type 20) delivered to a destination carries one of two
//! payload framings, depending on who owns the destination.
//!
//! - **I2CP envelope** -- a destination hosted inside the router receives
//!   `[size:4][gzip blob]`, where the gzip header is overloaded to carry the I2CP
//!   ports and protocol: the two big-endian bytes at `[4..6]` are the from-port,
//!   `[6..8]` the to-port (both sitting inside the MTIME field), and byte `[9]` is
//!   the protocol (the OS byte). The receiving side reads the ports and protocol
//!   from those offsets and inflates the blob before dispatching on the protocol
//!   byte: 6 means streaming (`PROTOCOL_TYPE_STREAMING`), while 17 means datagram,
//!   18 raw, 19 datagram2, and 20 datagram3. Compression uses stored deflate
//!   blocks, so the blob is an RFC 1952 header and trailer around RFC 1951
//!   `BTYPE=00` blocks, assembled in one buffer with no compressor state; this is
//!   what [`encode_i2cp_payload`] writes.
//!
//! - **I2CP session framing** -- a destination owned by an external I2CP
//!   client receives `[size:4][raw payload]` with no gzip and no ports, and
//!   the payload is handed to the I2CP session as-is. This is
//!   [`wrap_i2cp_plain`] and [`strip_i2cp_plain`].
//!
//! The protocol byte uses the same values across implementations: 6 for streaming, 17
//! through 20 for the datagram family.

use std::io::Read;

/// This constant carries the streaming protocol number, 6, as the published constants
/// agree.
pub const PROTOCOL_TYPE_STREAMING: u8 = 6;
/// Number 17 names the repliable datagram protocol, datagram1.
pub const PROTOCOL_TYPE_DATAGRAM: u8 = 17;
/// Number 18 names the raw, unauthenticated datagram protocol.
pub const PROTOCOL_TYPE_RAW: u8 = 18;
/// Number 19 names the signed datagram protocol, datagram2.
pub const PROTOCOL_TYPE_DATAGRAM2: u8 = 19;
/// Number 20 names the ratchet-authenticated datagram protocol, datagram3.
pub const PROTOCOL_TYPE_DATAGRAM3: u8 = 20;

/// The smallest gzip blob that can be valid is a 10-byte header followed by an 8-byte
/// trailer.
const GZIP_MIN: usize = 18;

/// This constant holds the largest payload a single stored deflate block can carry, as
/// RFC 1951 section 3.2.4 sets it.
const MAX_STORED_BLOCK: usize = u16::MAX as usize;

/// Builds the I2CP envelope `[size:4][gzip]`, writing the ports and protocol into the
/// gzip header as the wire convention requires, with stored deflate blocks carrying the
/// payload verbatim.
///
/// The blob is assembled by hand in a single allocation: an RFC 1952 header, RFC
/// 1951 `BTYPE=00` blocks, and the CRC32 and ISIZE trailer. A per-packet
/// `GzEncoder` used to set aside tens of kilobytes of zlib state for blocks that
/// carry the payload unchanged, a cost the hand-built writer avoids.
pub fn encode_i2cp_payload(
    payload: &[u8],
    from_port: u16,
    to_port: u16,
    protocol: u8,
) -> Option<Vec<u8>> {
    // An empty payload still needs one final, empty stored block to close the stream.
    let blocks = payload.len().div_ceil(MAX_STORED_BLOCK).max(1);
    let blob_len = 10 + payload.len() + 5 * blocks + 8;
    let mut out = Vec::with_capacity(4 + blob_len);
    out.extend_from_slice(&(blob_len as u32).to_be_bytes());
    // The fixed gzip header names the magic bytes, CM=8 for deflate, and FLG=0 for no
    // extra fields, which keeps the MTIME and OS offsets below stable.
    out.extend_from_slice(&[0x1f, 0x8b, 8, 0]);
    // The ports ride in the MTIME field and the protocol in the OS byte, following the
    // header-overloading convention of this envelope.
    out.extend_from_slice(&from_port.to_be_bytes());
    out.extend_from_slice(&to_port.to_be_bytes());
    out.push(0); // The XFL byte stays zero.
    out.push(protocol); // The OS byte carries the protocol number.
    let mut rest = payload;
    loop {
        let take = rest.len().min(MAX_STORED_BLOCK);
        let last = take == rest.len();
        let len = take as u16;
        out.push(if last { 0x01 } else { 0x00 }); // BFINAL marks the last block, and BTYPE=00 selects a stored block.
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(&rest[..take]);
        rest = &rest[take..];
        if last {
            break;
        }
    }
    let mut crc = flate2::Crc::new();
    crc.update(payload);
    out.extend_from_slice(&crc.sum().to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    debug_assert_eq!(out.len(), 4 + blob_len);
    Some(out)
}

/// Reads the I2CP ports and protocol from the envelope header **without inflating** the
/// payload.
///
/// The inbound dispatcher routes on the protocol byte first (`6` for streaming,
/// `17..=20` for the datagram family), so a payload is inflated exactly once and
/// only by the service that will consume it. Anything that is not an envelope
/// header returns `None`.
pub fn envelope_ports_protocol(buf: &[u8]) -> Option<(u16, u16, u8)> {
    if buf.len() < 4 {
        return None;
    }
    let size = u32::from_be_bytes(buf[0..4].try_into().ok()?) as usize;
    if size < GZIP_MIN || size > buf.len() - 4 {
        return None;
    }
    let blob = &buf[4..4 + size];
    if blob[0] != 0x1f || blob[1] != 0x8b {
        return None;
    }
    let from_port = u16::from_be_bytes(blob[4..6].try_into().ok()?);
    let to_port = u16::from_be_bytes(blob[6..8].try_into().ok()?);
    Some((from_port, to_port, blob[9]))
}

/// Parses and inflates an I2CP envelope, returning
/// `(from_port, to_port, protocol, payload)`. The `max_uncompressed` argument bounds
/// the *output* of the inflation: the caller passes the protocol limit, which is
/// `MAX_PACKET_SIZE` for streaming and `MAX_DATAGRAM_SIZE` for datagrams.
pub fn decode_i2cp_payload(
    buf: &[u8],
    max_uncompressed: usize,
) -> Option<(u16, u16, u8, Vec<u8>)> {
    if buf.len() < 4 {
        return None;
    }
    let size = u32::from_be_bytes(buf[0..4].try_into().ok()?) as usize;
    if size < GZIP_MIN || size > buf.len() - 4 {
        return None;
    }
    let blob = &buf[4..4 + size];
    if blob[0] != 0x1f || blob[1] != 0x8b {
        return None;
    }
    // The ports ride in the gzip MTIME field and the protocol in the OS byte, the same
    // placement `encode_i2cp_payload` writes.
    let from_port = u16::from_be_bytes(blob[4..6].try_into().ok()?);
    let to_port = u16::from_be_bytes(blob[6..8].try_into().ok()?);
    let protocol = blob[9];
    let payload = inflate_any(blob, max_uncompressed)?;
    Some((from_port, to_port, protocol, payload))
}

/// This enum records the verdict of the stored-block scan.
enum StoredInflate {
    /// A compressed block was met, so this is not a stored stream and the reference
    /// decoder must take over.
    NotStored,
    /// This variant carries a stored stream with its payload, or `None` when its
    /// framing is corrupt.
    Stored(Option<Vec<u8>>),
}

/// Inflates a gzip blob: stored blocks are copied straight out of the envelope, while
/// everything else is handed to the reference `GzDecoder`.
fn inflate_any(blob: &[u8], max_uncompressed: usize) -> Option<Vec<u8>> {
    // CM=deflate with no optional header fields is the shape this crate writes; a blob
    // that sets any flag keeps the `GzDecoder` path.
    if blob[2] == 8 && blob[3] == 0 {
        match inflate_stored_blocks(blob, max_uncompressed) {
            StoredInflate::Stored(payload) => return payload,
            StoredInflate::NotStored => {}
        }
    }
    gzip_inflate(blob, max_uncompressed)
}

/// Copies the payload out of an RFC 1951 `BTYPE=00` blob in a single allocation.
///
/// Every check fails closed: a stream that begins with a stored block and then breaks
/// its own framing in LEN or NLEN, block bounds, ISIZE, or CRC32 is rejected here
/// rather than being read again by the inflater.
fn inflate_stored_blocks(blob: &[u8], max_uncompressed: usize) -> StoredInflate {
    use StoredInflate::{NotStored, Stored};
    let end = blob.len() - 8; // The CRC32 and ISIZE trailer begins at this offset.
    let trailer = &blob[end..];
    let crc_expected = u32::from_le_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
    let isize = u32::from_le_bytes([trailer[4], trailer[5], trailer[6], trailer[7]]) as usize;
    if isize > max_uncompressed {
        return Stored(None);
    }
    let mut out = Vec::with_capacity(isize.min(blob.len()));
    let mut pos = 10; // The fixed gzip header occupies the first ten bytes.
    loop {
        if pos + 5 > end {
            return Stored(None);
        }
        let header = blob[pos];
        if header & 0b110 != 0 {
            // A deflate-compressed block means the rest of the stream belongs to the
            // reference decoder, since a legal stream may mix block types.
            return NotStored;
        }
        let len = u16::from_le_bytes([blob[pos + 1], blob[pos + 2]]);
        let nlen = u16::from_le_bytes([blob[pos + 3], blob[pos + 4]]);
        if len != !nlen {
            return Stored(None);
        }
        let start = pos + 5;
        let stop = start + len as usize;
        if stop > end || out.len() + len as usize > max_uncompressed {
            return Stored(None);
        }
        out.extend_from_slice(&blob[start..stop]);
        pos = stop;
        if header & 0x01 != 0 {
            break; // BFINAL marks the final stored block.
        }
    }
    if pos != end || out.len() != isize {
        return Stored(None);
    }
    let mut crc = flate2::Crc::new();
    crc.update(&out);
    if crc.sum() != crc_expected {
        return Stored(None);
    }
    Stored(Some(out))
}

/// This function is the reference inflater, kept for real deflate streams and for
/// headers that set optional flags.
fn gzip_inflate(blob: &[u8], max_uncompressed: usize) -> Option<Vec<u8>> {
    let dec = flate2::read::GzDecoder::new(blob);
    let mut payload = Vec::new();
    // The inflation itself is capped by handing the destination size to the inflater.
    // `take` bounds the bytes read, so the `Vec` never grows past the cap plus one
    // sentinel byte, and `read_to_end` still enforces the gzip trailer (CRC32 and
    // ISIZE).
    let mut limited = dec.take(max_uncompressed.saturating_add(1) as u64);
    limited.read_to_end(&mut payload).ok()?;
    if payload.len() > max_uncompressed {
        return None;
    }
    Some(payload)
}

/// Prefixes a payload with its length, `[size:4][payload]`, which is the framing of
/// `DataMessage` bodies addressed to I2CP session destinations.
pub fn wrap_i2cp_plain(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Strips the `[size:4]` prefix from an I2CP session `DataMessage` body, returning
/// `None` when the declared length does not match the buffer.
pub fn strip_i2cp_plain(body: &[u8]) -> Option<&[u8]> {
    if body.len() < 4 {
        return None;
    }
    let size = u32::from_be_bytes(body[0..4].try_into().ok()?) as usize;
    if size != body.len() - 4 {
        return None;
    }
    Some(&body[4..])
}

#[cfg(test)]
mod tests;
