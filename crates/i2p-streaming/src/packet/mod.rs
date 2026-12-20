//! I2P Streaming Protocol: packet format.
//!
//! ## Wire Format
//!
//! ```text
//! [sendStreamID:4]   -- sender's stream ID
//! [recvStreamID:4]   -- receiver's stream ID
//! [seqn:4]           -- sequence number
//! [ackThrough:4]     -- highest contiguous seqn acknowledged
//! [nackCount:1]      -- number of NACKs (0-8; 8 in the first SYN carries the sender identity hash)
//! [nacks:nackCount*4] -- NACKed sequence numbers
//! [resendDelay:1]    -- seconds until resend (the reader multiplies by 1000)
//! [flags:2]          -- packet flags
//! [optionsSize:2]    -- size of options block
//! [options...]       -- options (FROM, SIGNATURE, etc.)
//! [payload...]       -- application data
//! ```
//!
//! ## Flags
//!
//! | Bit  | Flag                    | Description                          |
//! |------|-------------------------|--------------------------------------|
//! | 0    | SYNCHRONIZE             | SYN packet (connection open)         |
//! | 1    | CLOSE                   | FIN packet (graceful close)          |
//! | 2    | RESET                   | RST packet (abort)                   |
//! | 3    | SIGNATURE_INCLUDED      | Packet has signature                 |
//! | 4    | SIGNATURE_REQUESTED     | Request signature in reply           |
//! | 5    | FROM_INCLUDED           | Sender identity included             |
//! | 6    | DELAY_REQUESTED        | Request ACK delay                    |
//! | 7    | MAX_PACKET_SIZE_INCLUDED | Max packet size option              |
//! | 8    | PROFILE_INTERACTIVE     | Interactive profile (low latency)    |
//! | 9    | ECHO                    | Echo packet                          |
//! | 10   | NO_ACK                  | Do not ACK this packet               |
//! | 11   | OFFLINE_SIGNATURE       | Offline signature (LeaseSet2)        |

use anyhow::Result;
use bytes::{BufMut, Bytes, BytesMut};
use i2p_core::ed25519_dalek;

// Constants: the fixed measures of the format, set down before any packet is built.

pub const PACKET_FLAG_SYNCHRONIZE: u16 = 0x0001;
pub const PACKET_FLAG_CLOSE: u16 = 0x0002;
pub const PACKET_FLAG_RESET: u16 = 0x0004;
pub const PACKET_FLAG_SIGNATURE_INCLUDED: u16 = 0x0008;
pub const PACKET_FLAG_SIGNATURE_REQUESTED: u16 = 0x0010;
pub const PACKET_FLAG_FROM_INCLUDED: u16 = 0x0020;
pub const PACKET_FLAG_DELAY_REQUESTED: u16 = 0x0040;
pub const PACKET_FLAG_MAX_PACKET_SIZE_INCLUDED: u16 = 0x0080;
pub const PACKET_FLAG_PROFILE_INTERACTIVE: u16 = 0x0100;
pub const PACKET_FLAG_ECHO: u16 = 0x0200;
pub const PACKET_FLAG_NO_ACK: u16 = 0x0400;
pub const PACKET_FLAG_OFFLINE_SIGNATURE: u16 = 0x0800;

/// The number of 32-bit words of the destination hash that an initial SYN
/// carries in its `nacks` field: eight words, a full hash folded into the slot
/// where ordinary NACKs would otherwise wait.
pub const SYN_DESTINATION_HASH_WORDS: usize = 8;

/// The maximum number of NACKs that one packet may carry: because the wire
/// `nackCount` field occupies a single byte, 255 is the protocol's limit.
pub const MAX_NACK_COUNT: usize = u8::MAX as usize;

/// The default streaming MTU when no ratchets are in play.
pub const STREAMING_MTU: usize = 1730;

/// The streaming MTU that applies once ECIES ratchets have added their layer.
pub const STREAMING_MTU_RATCHETS: usize = 1812;

/// The absolute maximum packet size, beyond which the format refuses to imagine a packet.
pub const MAX_PACKET_SIZE: usize = 3072;

/// The minimum header size, a sum that leaves nothing out except the options
/// themselves: sendID(4) + recvID(4) + seqn(4) + ackThrough(4) + nackCount(1)
/// + nacks(0..1020) + resendDelay(1) + flags(2) + optionsSize(2).
pub const MIN_HEADER_SIZE: usize = 4 + 4 + 4 + 4 + 1 + 1 + 2 + 2;

// Packet: the structure that carries both the parsed header fields and the payload's raw bytes.

/// One packet of the streaming protocol, a small envelope that knows its own
/// header and holds the payload's raw bytes close beside it.
///
/// The parsed header fields and the raw payload bytes live together here, and
/// the `offset` field keeps the quiet account of how much of the payload has
/// been consumed so far.
#[derive(Debug, Clone)]
pub struct Packet {
    /// The mutable construction buffer, holding header and payload together, which
    /// `Self::freeze` empties once the packet is ready to travel.
    pub buf: BytesMut,
    /// The frozen wire image shared with `sent_packets` and the outbox; once it is
    /// set, every read passes through it and cloning a packet costs only a refcount
    /// bump.
    wire: Option<Bytes>,
    /// The offset into `buf` at which the payload begins, just past the header.
    pub payload_offset: usize,
    /// The total length of the packet, header and payload counted together.
    pub len: usize,
    /// The timestamp of the last transmission, read on the stream's monotonic clock
    /// and kept for the RTT calculation and the resend timer.
    pub send_time: u64,
    /// Whether this packet has already been resent, a small fact the stream remembers.
    pub resent: bool,
    /// The NACKs received since this packet was last transmitted.
    ///
    /// A NACK list once caused every listed packet to be retransmitted at once, so
    /// ten quick ACKs carrying a single hole produced ten copies, and one hostile
    /// ACK with 255 NACKs amplified the traffic roughly 440x. A packet is
    /// retransmitted only when this count reaches
    /// [`crate::stream::FAST_RETRANSMIT_THRESHOLD`], and then at most once per RTO.
    pub nack_count: u8,
    /// The monotonic millisecond reading of the last NACK-driven retransmission
    /// (`0` when it has never happened), which serves as the rate limit of the
    /// fast retransmit.
    pub last_nack_resend_ms: u64,
}

impl Packet {
    /// Creates a new packet from raw bytes, taking them as the wire already shaped them.
    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        if data.len() < MIN_HEADER_SIZE {
            anyhow::bail!("packet too short: {} < {}", data.len(), MIN_HEADER_SIZE);
        }
        let nack_count = data[16] as usize;
        // The bytes are laid out in a fixed order: sendID(4) + recvID(4) + seqn(4) +
        // ackThrough(4) + nackCount(1) + nacks(n*4) + resendDelay(1) + flags(2) +
        // optionsSize(2) + options.
        let nacks_end = 17 + nack_count * 4;
        let resend_delay_end = nacks_end + 1;
        let flags_end = resend_delay_end + 2;
        let options_size_end = flags_end + 2;
        if data.len() < options_size_end {
            anyhow::bail!(
                "packet too short for header: {} < {}",
                data.len(),
                options_size_end
            );
        }
        let options_size = u16::from_be_bytes([data[flags_end], data[flags_end + 1]]) as usize;
        let total_header = options_size_end + options_size;
        if data.len() < total_header {
            anyhow::bail!(
                "packet too short for options: {} < {}",
                data.len(),
                total_header
            );
        }
        Ok(Self {
            buf: BytesMut::from(data),
            wire: None,
            payload_offset: total_header,
            len: data.len(),
            send_time: 0,
            resent: false,
            nack_count: 0,
            last_nack_resend_ms: 0,
        })
    }

    /// Builds a new empty packet around the given header fields, leaving its payload still to be written.
    #[allow(clippy::too_many_arguments)] // Each argument mirrors one protocol header field, a one-to-one map of the wire.
    pub fn new_header(
        send_stream_id: u32,
        recv_stream_id: u32,
        seqn: u32,
        ack_through: u32,
        nacks: &[u32],
        flags: u16,
        resend_delay: u16,
        options: &[u8],
    ) -> Self {
        let nack_count = nacks.len().min(MAX_NACK_COUNT);
        let header_size = 17 + nack_count * 4 + 1 + 2 + 2 + options.len();
        let mut buf = BytesMut::with_capacity(header_size);
        buf.put_u32(send_stream_id);
        buf.put_u32(recv_stream_id);
        buf.put_u32(seqn);
        buf.put_u32(ack_through);
        buf.put_u8(nack_count as u8);
        for &nack in &nacks[..nack_count] {
            buf.put_u32(nack);
        }
        // The resend delay is written into a single byte in seconds, so the
        // millisecond figure is divided by 1000 on its way to the wire.
        buf.put_u8((resend_delay / 1000).min(255) as u8);
        buf.put_u16(flags);
        buf.put_u16(options.len() as u16);
        buf.extend_from_slice(options);
        Self {
            buf,
            wire: None,
            payload_offset: header_size,
            len: header_size,
            send_time: 0,
            resent: false,
            nack_count: 0,
            last_nack_resend_ms: 0,
        }
    }

    /// The packet's bytes as they are currently stored, whether in the frozen image
    /// or in the mutable construction buffer.
    fn raw(&self) -> &[u8] {
        match &self.wire {
            Some(wire) => wire,
            None => &self.buf,
        }
    }

    /// Brings a frozen packet back into a mutable construction buffer. Only the
    /// control-plane builders sign or append to a packet after freezing, so the
    /// copy never falls on the data hot path.
    fn thaw(&mut self) {
        if let Some(wire) = self.wire.take() {
            self.buf = BytesMut::from(&wire[..self.len.min(wire.len())]);
        }
    }

    /// Reserves room for `additional` more bytes in the construction buffer, a quiet anticipation of what is to be appended.
    pub(crate) fn reserve(&mut self, additional: usize) {
        if self.wire.is_none() {
            self.buf.reserve(additional);
        }
    }

    /// Appends raw bytes to the construction buffer without passing through an
    /// intermediate copy slot (`SendBufferQueue::append_to_packet`).
    pub(crate) fn append_bytes(&mut self, data: &[u8]) {
        self.thaw();
        self.buf.extend_from_slice(data);
        self.len = self.buf.len();
    }

    /// Appends payload data to the packet, where it will wait until the packet travels.
    pub fn append_payload(&mut self, payload: &[u8]) {
        self.append_bytes(payload);
    }

    /// Freezes the construction buffer into a shared wire image.
    ///
    /// After this, cloning the packet only bumps a refcount: the stored copy in
    /// `sent_packets` and the bytes handed to the outbox share a single allocation.
    /// Retransmission changes only `send_time` and `resent`, never the wire bytes
    /// themselves.
    pub(crate) fn freeze(&mut self) {
        if self.wire.is_none() {
            let buf = std::mem::take(&mut self.buf);
            self.len = self.len.min(buf.len());
            self.wire = Some(buf.freeze());
        }
    }

    /// The shared wire bytes, header and payload together, handed to the outbox.
    pub(crate) fn wire_bytes(&self) -> Bytes {
        match &self.wire {
            Some(wire) => wire.slice(..self.len.min(wire.len())),
            None => Bytes::copy_from_slice(self.as_bytes()),
        }
    }

    // Header field accessors: each one reads its fixed place in the wire image.

    pub fn send_stream_id(&self) -> u32 {
        let b = self.raw();
        u32::from_be_bytes([b[0], b[1], b[2], b[3]])
    }

    pub fn recv_stream_id(&self) -> u32 {
        let b = self.raw();
        u32::from_be_bytes([b[4], b[5], b[6], b[7]])
    }

    pub fn seqn(&self) -> u32 {
        let b = self.raw();
        u32::from_be_bytes([b[8], b[9], b[10], b[11]])
    }

    pub fn ack_through(&self) -> u32 {
        let b = self.raw();
        u32::from_be_bytes([b[12], b[13], b[14], b[15]])
    }

    pub fn nack_count(&self) -> u8 {
        self.raw()[16]
    }

    pub fn nack(&self, i: usize) -> u32 {
        let b = self.raw();
        let off = 17 + i * 4;
        u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
    }

    pub fn nacks(&self) -> Vec<u32> {
        let count = self.nack_count() as usize;
        (0..count).map(|i| self.nack(i)).collect()
    }

    pub fn resend_delay(&self) -> u16 {
        let off = 17 + self.nack_count() as usize * 4;
        // One byte on the wire, expressed in seconds, so the reader multiplies by 1000 to recover milliseconds.
        self.raw()[off] as u16 * 1000
    }

    pub fn flags(&self) -> u16 {
        let b = self.raw();
        let off = 17 + self.nack_count() as usize * 4 + 1;
        u16::from_be_bytes([b[off], b[off + 1]])
    }

    pub fn options_size(&self) -> u16 {
        let b = self.raw();
        let off = 17 + self.nack_count() as usize * 4 + 3;
        u16::from_be_bytes([b[off], b[off + 1]])
    }

    pub fn options(&self) -> &[u8] {
        let off = 17 + self.nack_count() as usize * 4 + 5;
        let sz = self.options_size() as usize;
        &self.raw()[off..off + sz]
    }

    /// The raw wire bytes of the packet, header and payload as one continuous run.
    pub fn as_bytes(&self) -> &[u8] {
        let b = self.raw();
        &b[..self.len.min(b.len())]
    }

    pub fn payload(&self) -> &[u8] {
        let b = self.raw();
        let end = self.len.min(b.len());
        if self.payload_offset >= end {
            return &[];
        }
        &b[self.payload_offset..end]
    }

    pub fn payload_len(&self) -> usize {
        self.len.saturating_sub(self.payload_offset)
    }

    // Flag helpers: small questions asked of the flags word, each answered by its own bit.

    pub fn is_syn(&self) -> bool {
        self.flags() & PACKET_FLAG_SYNCHRONIZE != 0
    }

    pub fn is_close(&self) -> bool {
        self.flags() & PACKET_FLAG_CLOSE != 0
    }

    pub fn is_reset(&self) -> bool {
        self.flags() & PACKET_FLAG_RESET != 0
    }

    pub fn is_no_ack(&self) -> bool {
        self.flags() & PACKET_FLAG_NO_ACK != 0
    }

    pub fn is_echo(&self) -> bool {
        self.flags() & PACKET_FLAG_ECHO != 0
    }

    pub fn is_from_included(&self) -> bool {
        self.flags() & PACKET_FLAG_FROM_INCLUDED != 0
    }

    pub fn is_delay_requested(&self) -> bool {
        self.flags() & PACKET_FLAG_DELAY_REQUESTED != 0
    }

    pub fn is_signature_included(&self) -> bool {
        self.flags() & PACKET_FLAG_SIGNATURE_INCLUDED != 0
    }

    pub fn is_signature_requested(&self) -> bool {
        self.flags() & PACKET_FLAG_SIGNATURE_REQUESTED != 0
    }

    pub fn is_max_packet_size_included(&self) -> bool {
        self.flags() & PACKET_FLAG_MAX_PACKET_SIZE_INCLUDED != 0
    }

    pub fn is_profile_interactive(&self) -> bool {
        self.flags() & PACKET_FLAG_PROFILE_INTERACTIVE != 0
    }

    pub fn is_offline_signature(&self) -> bool {
        self.flags() & PACKET_FLAG_OFFLINE_SIGNATURE != 0
    }

    /// The offset of the options block within the packet buffer, counted from the packet's first byte.
    pub fn options_offset(&self) -> usize {
        17 + self.nack_count() as usize * 4 + 5
    }

    /// Signs the zeroed signature placeholder at `sig_offset`, counted from the
    /// start of the options block, in place.
    ///
    /// The signature covers the whole packet -- header, options and payload -- with
    /// the signature bytes themselves zeroed beforehand, so that the placeholder's
    /// old emptiness is part of what is attested.
    pub fn sign_at(&mut self, sig_offset: usize, signing_key: &ed25519_dalek::SigningKey) {
        self.thaw();
        let len = self.len.min(self.buf.len());
        let sig = i2p_crypto::sign::sign_bytes(signing_key, &self.buf[..len]);
        let off = self.options_offset() + sig_offset;
        if off + sig.len() <= len {
            self.buf[off..off + sig.len()].copy_from_slice(&sig);
        }
    }

    /// Verifies a 64-byte Ed25519 signature stored at `sig_offset`, counted from the
    /// start of the options block, over the whole packet with the signature bytes
    /// zeroed.
    pub fn verify_at(
        &self,
        sig_offset: usize,
        verifying_key: &ed25519_dalek::VerifyingKey,
    ) -> bool {
        let data = self.raw();
        let len = self.len.min(data.len());
        let off = self.options_offset() + sig_offset;
        if off + 64 > len {
            return false;
        }
        let sig = data[off..off + 64].to_vec();
        let mut copy = data[..len].to_vec();
        copy[off..off + 64].fill(0);
        i2p_crypto::sign::verify_bytes(verifying_key, &copy, &sig)
    }

    /// Verifies a signature of whatever length and type `identity` supports at
    /// `sig_offset`, counted from the start of the options block, over the whole
    /// packet with the signature bytes zeroed. Streaming signatures are not the
    /// preserve of Ed25519 alone: legacy destinations sign with DSA-SHA1, and
    /// RedDSA and ECDSA are legal as well (`IdentityEx::verify` dispatches on the
    /// signing key type).
    pub fn verify_at_identity(&self, sig_offset: usize, identity: &i2p_core::IdentityEx) -> bool {
        let sig_len = identity.signature_len();
        let data = self.raw();
        let len = self.len.min(data.len());
        let off = self.options_offset() + sig_offset;
        if sig_len == 0 || off + sig_len > len {
            return false;
        }
        let sig = data[off..off + sig_len].to_vec();
        let mut copy = data[..len].to_vec();
        copy[off..off + sig_len].fill(0);
        identity.verify(&copy, &sig)
    }
}

// Tests: small rehearsals of the format, kept beside the code they question.

#[cfg(test)]
mod tests;
