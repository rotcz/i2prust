//! A small interoperability and PCAP helper that reads the 16-byte SSU2
//! specification header without attempting any decryption.
//!
//! On the wire the connID of a Data message, like that of a handshake
//! message, is masked with the peer's intro key, so `parse_frame` reports
//! the bytes exactly as they arrived; a caller holding the intro key may
//! unmask them through `registry::unmask_conn_id` on the server side, or
//! through `header_mask` on the initiator side, where SessionCreated and
//! Retry use the responder's intro key.

use crate::wire::{Header, MessageType};

/// The minimal header information recovered from a 16-byte SSU2 specification header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameInfo {
    /// The connID exactly as it appeared on the wire, still masked.
    pub conn_id: u64,
    pub packet_num: u32,
    pub ty: u8,
    pub flags: [u8; 3],
}

impl FrameInfo {
    pub fn is_data(&self) -> bool {
        self.ty == MessageType::Data as u8
    }

    /// SSU2 defines no standalone Ack packet type, since acknowledgements
    /// travel as blocks inside Data messages; this predicate is retained only
    /// for source compatibility.
    pub fn is_ack(&self) -> bool {
        false
    }

    pub fn msg_type(&self) -> Option<MessageType> {
        MessageType::from_u8(self.ty)
    }
}

/// Parses the 16-byte SSU2 specification header without decrypting it.
///
/// The layout places the connID in little-endian order at bytes 0..8, the
/// packet number in big-endian order at bytes 8..12, the message type at
/// byte 12, and the flags at bytes 13..16.
pub fn parse_frame(bytes: &[u8]) -> Option<FrameInfo> {
    let h = Header::decode(bytes)?;
    Some(FrameInfo {
        conn_id: h.conn_id,
        packet_num: h.packet_num,
        ty: h.ty,
        flags: h.flags,
    })
}
