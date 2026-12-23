//! Encoding and decoding of NTCP2 blocks, following the NTCP2 specification:
//! inside every encrypted ChaChaPoly frame, beginning with handshake message 3
//! part 2, there waits a quiet sequence of zero or more blocks, each shaped as
//!
//! ```text
//! [blk:1][size:2 BE][data:size]
//! ```
//!
//! The block types are:
//! - 0: DateTime, a 4-byte big-endian Unix timestamp counted in seconds;
//! - 1: Options;
//! - 2: RouterInfo, carrying `[flag:1][routerinfo]`;
//! - 3: an I2NP message, its 9-byte short header followed by the payload;
//! - 4: Termination, carrying `[valid frames received:8 BE][reason:1][addl data]`;
//! - 254: Padding.
//!
//! A receiver ignores an unknown block type as though it were padding, except
//! in handshake message 3 part 2, where only RouterInfo, Options and Padding are
//! allowed, and only in that order.

use anyhow::{anyhow, Result};
use i2p_i2np::msg::I2npMessage;

/// The type byte of a DateTime block, whose four-byte big-endian body counts Unix seconds.
pub const BLOCK_DATETIME: u8 = 0;
/// The type byte that introduces an Options block.
pub const BLOCK_OPTIONS: u8 = 1;
/// The type byte of a RouterInfo block, a flag byte followed by a serialized RouterInfo.
pub const BLOCK_ROUTERINFO: u8 = 2;
/// The type byte of an I2NP message block, which carries a 9-byte short header and its payload.
pub const BLOCK_I2NP: u8 = 3;
/// The type byte of a Termination block, by which a sender states how many frames it received and why it leaves.
pub const BLOCK_TERMINATION: u8 = 4;
/// The type byte of a Padding block, whose only office is to occupy a little space without saying anything.
pub const BLOCK_PADDING: u8 = 254;

/// The largest frame that may be presented for encryption: the 65535-byte reach of the two-byte length field, less the 16-byte Poly1305 MAC that must still fit beside it.
pub const MAX_UNENCRYPTED_FRAME: usize = 65519;

/// The data-phase padding target, six percent of the message length, measured after the length has been raised to a floor of 256 bytes.
pub const MAX_PADDING_RATIO: usize = 6;

/// A small reservoir of randomized padding sizes: 16 random bytes are drawn at
/// a time and consumed against the current allowance, each byte taken modulo the
/// allowance plus one, so consecutive frames receive varied padding rather than
/// the same measured pause.
pub struct PaddingSizes {
    sizes: [u8; 16],
    next: usize,
}

impl Default for PaddingSizes {
    fn default() -> Self {
        Self::new()
    }
}

impl PaddingSizes {
    pub fn new() -> Self {
        // The cursor starts at 16, one step beyond the reservoir, so that the first request must draw a fresh handful of random bytes.
        Self {
            sizes: [0u8; 16],
            next: 16,
        }
    }

    /// Computes the randomized padding payload length for a message of `msg_len`
    /// bytes with `room` bytes available (including the 3-byte block header), or
    /// `None` when no padding block fits.
    fn next_padding_len(&mut self, msg_len: usize, room: usize) -> Option<usize> {
        if room < 3 {
            return None;
        }
        let room = room - 3;
        // A short message is measured as though it were at least 256 bytes long, so that padding does not fall to zero merely because the payload is modest.
        let msg_len = msg_len.max(256);
        let mut size = msg_len * MAX_PADDING_RATIO / 100;
        if msg_len + size + 3 > MAX_UNENCRYPTED_FRAME {
            let l = MAX_UNENCRYPTED_FRAME as isize - msg_len as isize - 3;
            if l <= 0 {
                return None;
            }
            size = l as usize;
        }
        if size > room {
            size = room;
        }
        if size > 0 {
            if self.next >= 16 {
                rand::TryRng::try_fill_bytes(&mut rand::rngs::SysRng, &mut self.sizes)
                    .expect("OS CSPRNG");
                self.next = 0;
            }
            size = self.sizes[self.next] as usize % (size + 1);
            self.next += 1;
        }
        Some(size)
    }

    /// Appends the trailing padding block directly onto `out` with zero
    /// intermediate allocation (`[254][size:2 BE][0u8; size]`).
    pub fn append_block(&mut self, out: &mut Vec<u8>, msg_len: usize, room: usize) {
        if let Some(size) = self.next_padding_len(msg_len, room) {
            push_block_header(out, BLOCK_PADDING, size);
            out.resize(out.len() + size, 0u8);
        }
    }

    /// Builds the trailing padding block for a message of `msg_len` bytes with `room`
    /// bytes available, the 3-byte block header included.
    ///
    /// An empty vector is returned only when there is no room for even the header;
    /// otherwise the result is a complete block, `[254][size:2]` followed by `size`
    /// zero bytes. A zero-size padding block is legal and is still emitted, a silence
    /// as brief as a single breath.
    pub fn block(&mut self, msg_len: usize, room: usize) -> Vec<u8> {
        match self.next_padding_len(msg_len, room) {
            Some(size) => build_padding_block(size),
            None => Vec::new(),
        }
    }
}

/// One block recovered from the plaintext of a data-phase frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Block {
    /// A DateTime block, carrying a Unix timestamp counted in seconds.
    DateTime(u32),
    /// An Options block, its raw option bytes kept exactly as they arrived.
    Options(Vec<u8>),
    /// A RouterInfo block, with the flag byte that arrived beside the serialized record.
    RouterInfo {
        /// The flag byte, whose lowest bit separates a local store (0) from a flood request (1).
        flag: u8,
        /// The serialized RouterInfo, sealed exactly as the sender wrote it.
        router_info: Vec<u8>,
    },
    /// An I2NP message block, holding the 9-byte NTCP2 short header and the payload that follows it.
    I2np(Vec<u8>),
    /// A Termination block, in which the sender accounts for the valid frames it received and names the reason it is leaving.
    Termination {
        /// The number of valid data-phase frames the sender had received when it decided to terminate.
        valid_frames: u64,
        /// The reason code for the termination.
        reason: u8,
    },
    /// A padding block, remembered only by its length; its contents are random and of no consequence.
    Padding(usize),
    /// A block whose type is not recognized, with its type byte and payload preserved; receivers are expected to pass over it without complaint.
    Unknown(u8, Vec<u8>),
}

/// Parses a decrypted frame into its blocks.
///
/// The specification expects every block to be well formed, so a malformed
/// length is a hard error here; callers that must tolerate a malformed frame in
/// the data phase, where the remainder of the frame may be abandoned while the
/// session lives on, use [`parse_blocks_lenient`] instead.
pub fn parse_blocks(data: &[u8]) -> Result<Vec<Block>> {
    let (blocks, err) = parse_blocks_lenient(data);
    match err {
        Some(e) => Err(e),
        None => Ok(blocks),
    }
}

/// A tolerant form of [`parse_blocks`]: the blocks read before the first
/// malformed one are returned alongside the error that stopped the reading.
/// Borrowed equivalent of [`Block`] for zero-copy data-phase frame parsing,
/// avoiding one full `to_vec()` copy of every inbound I2NP/RouterInfo block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockRef<'a> {
    DateTime(u32),
    Options(&'a [u8]),
    RouterInfo { flag: u8, router_info: &'a [u8] },
    I2np(&'a [u8]),
    Termination { valid_frames: u64, reason: u8 },
    Padding(usize),
    Unknown(u8, &'a [u8]),
}

/// Borrowed counterpart of [`parse_blocks_lenient`] that slices directly into
/// the decrypted frame buffer without cloning block payloads.
pub fn parse_blocks_lenient_ref<'a>(data: &'a [u8]) -> (Vec<BlockRef<'a>>, Option<anyhow::Error>) {
    let mut blocks = Vec::new();
    let mut offset = 0usize;
    while offset < data.len() {
        if offset + 3 > data.len() {
            return (blocks, Some(anyhow!("truncated block header")));
        }
        let blk = data[offset];
        let size = u16::from_be_bytes([data[offset + 1], data[offset + 2]]) as usize;
        offset += 3;
        if offset + size > data.len() {
            return (blocks, Some(anyhow!("block length {} overruns frame", size)));
        }
        let body = &data[offset..offset + size];
        let block = match blk {
            BLOCK_DATETIME => {
                if body.len() >= 4 {
                    BlockRef::DateTime(u32::from_be_bytes([body[0], body[1], body[2], body[3]]))
                } else {
                    BlockRef::Unknown(blk, body)
                }
            }
            BLOCK_OPTIONS => BlockRef::Options(body),
            BLOCK_ROUTERINFO => {
                if body.is_empty() {
                    return (blocks, Some(anyhow!("RouterInfo block missing flag")));
                }
                BlockRef::RouterInfo {
                    flag: body[0],
                    router_info: &body[1..],
                }
            }
            BLOCK_I2NP => BlockRef::I2np(body),
            BLOCK_TERMINATION => {
                if body.len() >= 9 {
                    let valid_frames = u64::from_be_bytes([
                        body[0], body[1], body[2], body[3], body[4], body[5], body[6], body[7],
                    ]);
                    BlockRef::Termination {
                        valid_frames,
                        reason: body[8],
                    }
                } else {
                    BlockRef::Unknown(blk, body)
                }
            }
            BLOCK_PADDING => BlockRef::Padding(size),
            other => BlockRef::Unknown(other, body),
        };
        blocks.push(block);
        offset += size;
    }
    (blocks, None)
}

/// During the data phase a malformed block does not end the session; the rest of
/// the frame is set aside, the unexpected length is recorded, and the connection
/// continues with whatever preceded the fault.
pub fn parse_blocks_lenient(data: &[u8]) -> (Vec<Block>, Option<anyhow::Error>) {
    let mut blocks = Vec::new();
    let mut offset = 0usize;
    while offset < data.len() {
        if offset + 3 > data.len() {
            return (blocks, Some(anyhow!("truncated block header")));
        }
        let blk = data[offset];
        let size = u16::from_be_bytes([data[offset + 1], data[offset + 2]]) as usize;
        offset += 3;
        if offset + size > data.len() {
            return (blocks, Some(anyhow!("block length {} overruns frame", size)));
        }
        let body = &data[offset..offset + size];
        let block = match blk {
            BLOCK_DATETIME => {
                if body.len() >= 4 {
                    Block::DateTime(u32::from_be_bytes([body[0], body[1], body[2], body[3]]))
                } else {
                    Block::Unknown(blk, body.to_vec())
                }
            }
            BLOCK_OPTIONS => Block::Options(body.to_vec()),
            BLOCK_ROUTERINFO => {
                if body.is_empty() {
                    return (blocks, Some(anyhow!("RouterInfo block missing flag")));
                }
                Block::RouterInfo {
                    flag: body[0],
                    router_info: body[1..].to_vec(),
                }
            }
            BLOCK_I2NP => Block::I2np(body.to_vec()),
            BLOCK_TERMINATION => {
                if body.len() >= 9 {
                    let valid_frames = u64::from_be_bytes([
                        body[0], body[1], body[2], body[3], body[4], body[5], body[6], body[7],
                    ]);
                    Block::Termination {
                        valid_frames,
                        reason: body[8],
                    }
                } else {
                    Block::Unknown(blk, body.to_vec())
                }
            }
            BLOCK_PADDING => Block::Padding(size),
            other => Block::Unknown(other, body.to_vec()),
        };
        blocks.push(block);
        offset += size;
    }
    (blocks, None)
}

/// Appends a block header to `out`: the type byte, then the size in big-endian order.
fn push_block_header(out: &mut Vec<u8>, blk: u8, size: usize) {
    debug_assert!(size <= u16::MAX as usize);
    out.push(blk);
    out.extend_from_slice(&(size as u16).to_be_bytes());
}

/// Builds an I2NP block (type 3) in a fresh vector: `[3][size:2 BE][9-byte NTCP2 header][payload]`.
pub fn build_i2np_block(msg: &I2npMessage, msg_id: u32, expiration_secs: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(3 + I2npMessage::NTCP2_HEADER_SIZE + msg.payload.len());
    append_i2np_block(&mut out, msg, msg_id, expiration_secs);
    out
}

/// Appends an I2NP block (type 3) directly to `out`, laid out as
/// `[3][size:2 BE][type:1][msg_id:4 BE][exp:4 BE][payload]`.
///
/// Building the block in a temporary vector and encoding it afterwards once made
/// two allocations of roughly 1040 bytes for every outbound message before the
/// payload was copied into the session frame; this writes the block straight
/// into the reused `send_buf`, so the bytes are not copied twice.
pub fn append_i2np_block(
    out: &mut Vec<u8>,
    msg: &I2npMessage,
    msg_id: u32,
    expiration_secs: u32,
) {
    let inner_len = I2npMessage::NTCP2_HEADER_SIZE + msg.payload.len();
    push_block_header(out, BLOCK_I2NP, inner_len);
    out.push(msg.msg_type.clone() as u8);
    out.extend_from_slice(&msg_id.to_be_bytes());
    out.extend_from_slice(&expiration_secs.to_be_bytes());
    out.extend_from_slice(&msg.payload);
}

/// Builds a RouterInfo block (type 2): `[2][size:2 BE][flag:1][routerinfo]`.
///
/// This is the block carried in handshake message 3 part 2, and it may also
/// appear in the data phase when a fresh RouterInfo is to be sent.
pub fn build_routerinfo_block(router_info: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + router_info.len());
    push_block_header(&mut out, BLOCK_ROUTERINFO, router_info.len() + 1);
    out.push(0); // The flag byte is zero, marking a local store rather than a flood request.
    out.extend_from_slice(router_info);
    out
}

/// Builds a DateTime block (type 0), `[0][4][timestamp:4 BE]`, whose four-byte body is the given timestamp in big-endian order.
pub fn build_datetime_block(now_secs: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(7);
    push_block_header(&mut out, BLOCK_DATETIME, 4);
    out.extend_from_slice(&now_secs.to_be_bytes());
    out
}

/// Builds a Padding block (type 254) whose payload is `size` zero bytes.
pub fn build_padding_block(size: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(3 + size);
    push_block_header(&mut out, BLOCK_PADDING, size);
    out.resize(3 + size, 0);
    out
}


/// Builds a Termination block (type 4) with the layout `[4][9+N][valid frames:8 BE][reason:1][addl]`, where `N` is the length of the additional data.
pub fn build_termination_block(valid_frames: u64, reason: u8, addl: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + addl.len());
    push_block_header(&mut out, BLOCK_TERMINATION, 9 + addl.len());
    out.extend_from_slice(&valid_frames.to_be_bytes());
    out.push(reason);
    out.extend_from_slice(addl);
    out
}

/// Returns a human-readable name for an NTCP2 termination reason code, with `unknown` kept for values the published table does not define.
pub fn termination_reason_name(reason: u8) -> &'static str {
    match reason {
        0 => "normal close",
        1 => "termination received",
        2 => "idle timeout",
        3 => "router shutdown",
        4 => "data phase AEAD failure",
        5 => "incompatible options",
        6 => "incompatible signature type",
        7 => "clock skew",
        8 => "padding violation",
        9 => "AEAD framing error",
        10 => "payload format error",
        11 => "message 1 error",
        12 => "message 2 error",
        13 => "message 3 error",
        14 => "intra frame read timeout",
        15 => "RouterInfo signature verification fail",
        16 => "incorrect S parameter",
        17 => "banned",
        _ => "unknown",
    }
}

#[cfg(test)]
mod tests;
