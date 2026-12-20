//! This module defines ECIES-X25519-AEAD-Ratchet payload blocks, as
//! section 5 of the specification defines them.
//!
//! The decrypted payload of an NS, NSR or ES message is a sequence of
//! blocks, each laid out as `[blk:1][size:2 BE][data:size]`. This module
//! offers a typed and tolerant parser, which preserves block types it
//! does not recognise, together with an encoder that enforces the
//! ordering rules of the specification: Padding must be last, a
//! Termination block must be the last non-padding block, only one
//! Padding block is allowed, and the size limits must hold.
//!
//! The block types and their layouts are:
//!
//! | type | block | layout |
//! |------|-------|--------|
//! | 0    | DateTime | `timestamp:4 BE` |
//! | 1    | Session ID (implementation-defined) | opaque |
//! | 4    | Termination | `rsn:1[extra]` |
//! | 5    | Options | `[21+]` (negotiation TBD, opaque here) |
//! | 6    | Previous Message Numbers | `PN:2 BE` |
//! | 7    | Next Key | `flag:1 keyID:2 BE [key:32]` (size 3 or 35) |
//! | 8    | Ack | `(tagsetID:2 BE, N:2 BE)*` |
//! | 9    | Ack Request | `flag:1` |
//! | 11   | Garlic Clove | delivery instructions + I2NP (opaque here) |
//! | 254  | Padding | opaque (zeros or random) |
//!
//! The contents of a garlic clove (delivery instructions plus the I2NP
//! header and body) are assembled one layer above; here they remain
//! opaque bytes.

use anyhow::{anyhow, Result};

use crate::ratchet::MAX_NEXT_KEY_ID;

/// This type number marks a DateTime block, whose body carries a 32-bit
/// timestamp.
pub const BLOCK_DATETIME: u8 = 0;
/// This type number marks an implementation-defined Session ID block.
pub const BLOCK_SESSION_ID: u8 = 1;
/// This type number marks a Termination block, which closes the session.
pub const BLOCK_TERMINATION: u8 = 4;
/// This type number marks an Options block, reserved for future
/// negotiation.
pub const BLOCK_OPTIONS: u8 = 5;
/// This type number marks a Previous Message Numbers block, which
/// reports the previous tag set's `PN`.
pub const BLOCK_PREV_MSG_NUMBERS: u8 = 6;
/// This type number marks a Next Key block, the vehicle of the DH
/// ratchet.
pub const BLOCK_NEXT_KEY: u8 = 7;
/// This type number marks an Ack block, a list of received message
/// numbers.
pub const BLOCK_ACK: u8 = 8;
/// This type number marks an Ack Request block.
pub const BLOCK_ACK_REQUEST: u8 = 9;
/// This type number marks a Garlic Clove block.
pub const BLOCK_GARLIC_CLOVE: u8 = 11;
/// This type number marks a Padding block, which trails the payload.
pub const BLOCK_PADDING: u8 = 254;

/// Next Key flag bit 0: when set, a public key follows in the block.
pub const NEXT_KEY_KEY_PRESENT: u8 = 0x01;
/// Next Key flag bit 1: the key is a reverse key, and bit 0 must be
/// set with it.
pub const NEXT_KEY_REVERSE: u8 = 0x02;
/// Next Key flag bit 2: asks the peer for a reverse key, valid only
/// when bit 1 is clear.
pub const NEXT_KEY_REQUEST_REVERSE: u8 = 0x04;

/// This is the largest data length a single block may declare.
pub const MAX_BLOCK_DATA: usize = 65516;
/// This is the largest total payload length: 65535 bytes minus the
/// 16-byte AEAD tag.
pub const MAX_PAYLOAD: usize = 65519;

/// This carries the payload of a Next Key block (type 7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NextKey {
    /// The identifier of this key lies in the range 0..=32767.
    pub key_id: u16,
    /// This holds the next X25519 public key when one is present, and its
    /// presence decides whether the body is 35 bytes rather than 3.
    pub key: Option<[u8; 32]>,
    /// True when this is a reverse key, the far end's next key, flag bit 1.
    pub reverse: bool,
    /// True when a reverse key is requested, flag bit 2, valid only when
    /// `reverse` is false.
    pub request_reverse: bool,
}

impl NextKey {
    /// Creates a forward key carrying fresh key bytes, optionally asking
    /// for a reverse key in return.
    pub fn forward(key_id: u16, key: [u8; 32], request_reverse: bool) -> Self {
        Self {
            key_id,
            key: Some(key),
            reverse: false,
            request_reverse,
        }
    }

    /// Creates a reverse key carrying fresh key bytes.
    pub fn reverse(key_id: u16, key: [u8; 32]) -> Self {
        Self {
            key_id,
            key: Some(key),
            reverse: true,
            request_reverse: false,
        }
    }

    /// Creates a forward reference to a key identifier already known to the
    /// peer, with no key bytes and no request.
    pub fn forward_old(key_id: u16) -> Self {
        Self {
            key_id,
            key: None,
            reverse: false,
            request_reverse: false,
        }
    }

    /// Creates a reverse acknowledgement of an existing key identifier,
    /// carrying no key bytes.
    pub fn reverse_old(key_id: u16) -> Self {
        Self {
            key_id,
            key: None,
            reverse: true,
            request_reverse: false,
        }
    }

    fn flags(&self) -> u8 {
        let mut f = 0u8;
        if self.key.is_some() {
            f |= NEXT_KEY_KEY_PRESENT;
        }
        if self.reverse {
            f |= NEXT_KEY_REVERSE;
        } else if self.request_reverse {
            f |= NEXT_KEY_REQUEST_REVERSE;
        }
        f
    }
}

/// This enum represents one payload block, tagged by its type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PayloadBlock {
    /// Type 0 carries a DateTime block holding Unix seconds in big-endian
    /// order.
    DateTime(u32),
    /// Type 1 carries a Session ID block of implementation-defined bytes.
    SessionId(Vec<u8>),
    /// Type 4 carries a Termination block with a reason byte and optional
    /// extra data.
    Termination { reason: u8, extra: Vec<u8> },
    /// Type 5 carries an Options block, kept opaque because negotiation is
    /// not implemented yet.
    Options(Vec<u8>),
    /// Type 6 carries the previous message numbers (`PN`) of the previous
    /// tag set.
    PrevMessageNumbers(u16),
    /// Type 7 carries a Next Key block.
    NextKey(NextKey),
    /// Type 8 carries an Ack block listing `(tag set ID, message number N)`
    /// pairs.
    Ack(Vec<(u16, u16)>),
    /// Type 9 carries an Ack Request block with its flag byte.
    AckRequest(u8),
    /// Type 11 carries a Garlic Clove block holding delivery instructions
    /// and an I2NP message.
    GarlicClove(Vec<u8>),
    /// Type 254 carries a Padding block of zeros or random data.
    Padding(Vec<u8>),
    /// Any other type is preserved verbatim so that a round trip loses
    /// nothing.
    Unknown { block_type: u8, data: Vec<u8> },
}

impl PayloadBlock {
    /// Returns the block type number of this block.
    pub fn block_type(&self) -> u8 {
        match self {
            PayloadBlock::DateTime(_) => BLOCK_DATETIME,
            PayloadBlock::SessionId(_) => BLOCK_SESSION_ID,
            PayloadBlock::Termination { .. } => BLOCK_TERMINATION,
            PayloadBlock::Options(_) => BLOCK_OPTIONS,
            PayloadBlock::PrevMessageNumbers(_) => BLOCK_PREV_MSG_NUMBERS,
            PayloadBlock::NextKey(_) => BLOCK_NEXT_KEY,
            PayloadBlock::Ack(_) => BLOCK_ACK,
            PayloadBlock::AckRequest(_) => BLOCK_ACK_REQUEST,
            PayloadBlock::GarlicClove(_) => BLOCK_GARLIC_CLOVE,
            PayloadBlock::Padding(_) => BLOCK_PADDING,
            PayloadBlock::Unknown { block_type, .. } => *block_type,
        }
    }

    fn body(&self) -> Vec<u8> {
        match self {
            PayloadBlock::DateTime(ts) => ts.to_be_bytes().to_vec(),
            PayloadBlock::SessionId(d) => d.clone(),
            PayloadBlock::Termination { reason, extra } => {
                let mut v = Vec::with_capacity(1 + extra.len());
                v.push(*reason);
                v.extend_from_slice(extra);
                v
            }
            PayloadBlock::Options(d) => d.clone(),
            PayloadBlock::PrevMessageNumbers(pn) => pn.to_be_bytes().to_vec(),
            PayloadBlock::NextKey(nk) => {
                let mut v = Vec::with_capacity(35);
                v.push(nk.flags());
                v.extend_from_slice(&nk.key_id.to_be_bytes());
                if let Some(k) = &nk.key {
                    v.extend_from_slice(k);
                }
                v
            }
            PayloadBlock::Ack(acks) => {
                let mut v = Vec::with_capacity(4 * acks.len());
                for (ts, n) in acks {
                    v.extend_from_slice(&ts.to_be_bytes());
                    v.extend_from_slice(&n.to_be_bytes());
                }
                v
            }
            PayloadBlock::AckRequest(f) => vec![*f],
            PayloadBlock::GarlicClove(d) => d.clone(),
            PayloadBlock::Padding(d) => d.clone(),
            PayloadBlock::Unknown { data, .. } => data.clone(),
        }
    }

    /// Encodes the complete block, three-byte header included.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let body = self.body();
        if body.len() > MAX_BLOCK_DATA {
            return Err(anyhow!(
                "block {} data too long: {}",
                self.block_type(),
                body.len()
            ));
        }
        let mut out = Vec::with_capacity(3 + body.len());
        out.push(self.block_type());
        out.extend_from_slice(&(body.len() as u16).to_be_bytes());
        out.extend_from_slice(&body);
        Ok(out)
    }
}

/// Encodes a sequence of blocks, enforcing the ordering rules of the
/// specification: at most one Padding block, which must come last; a
/// Termination block, which must be the last non-padding block; and a
/// total size that stays within `MAX_PAYLOAD`.
pub fn encode_blocks(blocks: &[PayloadBlock]) -> Result<Vec<u8>> {
    let paddings = blocks
        .iter()
        .filter(|b| matches!(b, PayloadBlock::Padding(_)))
        .count();
    if paddings > 1 {
        return Err(anyhow!("multiple padding blocks are not allowed"));
    }
    if paddings == 1 && !matches!(blocks.last(), Some(PayloadBlock::Padding(_))) {
        return Err(anyhow!("padding must be the last block"));
    }
    if let Some(pos) = blocks
        .iter()
        .rposition(|b| matches!(b, PayloadBlock::Termination { .. }))
    {
        if blocks[pos + 1..]
            .iter()
            .any(|b| !matches!(b, PayloadBlock::Padding(_)))
        {
            return Err(anyhow!("termination must be the last non-padding block"));
        }
    }

    let mut out = Vec::new();
    for b in blocks {
        out.extend_from_slice(&b.encode()?);
    }
    if out.len() > MAX_PAYLOAD {
        return Err(anyhow!("payload too long: {}", out.len()));
    }
    Ok(out)
}

/// Appends a Padding block of `size` zero bytes to an already-encoded
/// payload.
///
/// The result is incrementally identical to pushing
/// `PayloadBlock::Padding(vec![0u8; size])` onto the block list and encoding the
/// sequence again, save for the clone of every preceding block and the re-encoding
/// of the whole payload; the automatic padding used to re-encode the payload on
/// every message. Since Padding is the last block by the ordering rules, appending
/// its 3-byte header followed by the body keeps the payload valid.
pub fn append_padding_block(payload: &mut Vec<u8>, size: usize) -> Result<()> {
    if size > MAX_BLOCK_DATA {
        return Err(anyhow!("padding block too long: {}", size));
    }
    if payload.len() + 3 + size > MAX_PAYLOAD {
        return Err(anyhow!(
            "payload too long: {}",
            payload.len() + 3 + size
        ));
    }
    payload.reserve(3 + size);
    payload.push(BLOCK_PADDING);
    payload.extend_from_slice(&(size as u16).to_be_bytes());
    payload.resize(payload.len() + size, 0);
    Ok(())
}

/// Parses a block sequence. Unknown block types are preserved rather
/// than discarded, while malformed known blocks and size overruns are
/// errors and the caller drops the message.
pub fn parse_blocks(data: &[u8]) -> Result<Vec<PayloadBlock>> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < data.len() {
        if off + 3 > data.len() {
            return Err(anyhow!("truncated block header"));
        }
        let block_type = data[off];
        let size = u16::from_be_bytes([data[off + 1], data[off + 2]]) as usize;
        off += 3;
        if off + size > data.len() {
            return Err(anyhow!(
                "block {block_type} overruns payload ({} > {})",
                size,
                data.len() - off
            ));
        }
        let body = &data[off..off + size];
        off += size;
        out.push(parse_block(block_type, body)?);
    }
    Ok(out)
}

fn parse_block(block_type: u8, body: &[u8]) -> Result<PayloadBlock> {
    match block_type {
        BLOCK_DATETIME => {
            if body.len() < 4 {
                return Err(anyhow!("datetime block too short: {}", body.len()));
            }
            let ts = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
            Ok(PayloadBlock::DateTime(ts))
        }
        BLOCK_SESSION_ID => Ok(PayloadBlock::SessionId(body.to_vec())),
        BLOCK_TERMINATION => {
            let (reason, extra) = body
                .split_first()
                .ok_or_else(|| anyhow!("termination block is empty"))?;
            Ok(PayloadBlock::Termination {
                reason: *reason,
                extra: extra.to_vec(),
            })
        }
        BLOCK_OPTIONS => Ok(PayloadBlock::Options(body.to_vec())),
        BLOCK_PREV_MSG_NUMBERS => {
            if body.len() < 2 {
                return Err(anyhow!("previous message numbers block too short"));
            }
            Ok(PayloadBlock::PrevMessageNumbers(u16::from_be_bytes([
                body[0], body[1],
            ])))
        }
        BLOCK_NEXT_KEY => {
            if body.len() < 3 {
                return Err(anyhow!("next key block too short: {}", body.len()));
            }
            let flags = body[0];
            let key_id = u16::from_be_bytes([body[1], body[2]]);
            // The specification allows key ids only in 0..=32767, and a larger id
            // cannot be turned into a tag set id without overflowing `u16`; the
            // block is therefore rejected as malformed rather than quietly clamped.
            if key_id > MAX_NEXT_KEY_ID {
                return Err(anyhow!("next key id {key_id} out of range"));
            }
            let has_key = flags & NEXT_KEY_KEY_PRESENT != 0;
            let key = if has_key {
                if body.len() < 35 {
                    return Err(anyhow!("next key block missing key bytes"));
                }
                let mut k = [0u8; 32];
                k.copy_from_slice(&body[3..35]);
                Some(k)
            } else {
                None
            };
            Ok(PayloadBlock::NextKey(NextKey {
                key_id,
                key,
                reverse: flags & NEXT_KEY_REVERSE != 0,
                request_reverse: flags & NEXT_KEY_REQUEST_REVERSE != 0,
            }))
        }
        BLOCK_ACK => {
            if body.is_empty() || !body.len().is_multiple_of(4) {
                return Err(anyhow!("ack block has invalid size: {}", body.len()));
            }
            let mut acks = Vec::with_capacity(body.len() / 4);
            for pair in body.as_chunks::<4>().0 {
                acks.push((
                    u16::from_be_bytes([pair[0], pair[1]]),
                    u16::from_be_bytes([pair[2], pair[3]]),
                ));
            }
            Ok(PayloadBlock::Ack(acks))
        }
        BLOCK_ACK_REQUEST => body
            .first()
            .map(|f| PayloadBlock::AckRequest(*f))
            .ok_or_else(|| anyhow!("ack request block is empty")),
        BLOCK_GARLIC_CLOVE => Ok(PayloadBlock::GarlicClove(body.to_vec())),
        BLOCK_PADDING => Ok(PayloadBlock::Padding(body.to_vec())),
        other => Ok(PayloadBlock::Unknown {
            block_type: other,
            data: body.to_vec(),
        }),
    }
}

#[cfg(test)]
mod tests;
