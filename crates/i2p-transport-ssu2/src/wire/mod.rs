//! SSU2 wire primitives, a self-contained pure module with no tokio dependency.
//!
//! It realizes the wire format of the specification, described in section 2:
//!
//! - the **16-byte obfuscated header**
//!   (`connID:8 || packetNum:4 BE || type:1 || flags:3`);
//! - the **block framing** used inside every AEAD payload
//!   (`[type:1][size:2 BE][data:size]`);
//! - the **message and block type** enums of the specification, with their size and
//!   timeout constants;
//! - re-exports of the protocol-compatible crypto primitives (`header_mask`,
//!   `create_nonce`, `chacha20_xor`, `hkdf_sha256`) from `i2p-crypto`.

pub use i2p_crypto::{chacha20_xor, create_nonce, header_mask, hkdf_sha256};

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

// The constants gathered here fix the sizes, timeouts and flags of the wire protocol.

/// Maximum datagram size, matching `SSU2_MAX_PACKET_SIZE` in the published constants.
pub const SSU2_MAX_PACKET_SIZE: usize = 1500;
/// Minimum datagram size we are willing to emit, the counterpart
/// `SSU2_MIN_PACKET_SIZE`.
pub const SSU2_MIN_PACKET_SIZE: usize = 1280;
/// IPv4 header size allowed for when computing the SSU2 payload budget.
pub const SSU2_IPV4_HEADER_SIZE: usize = 20;
/// IPv6 header size allowed for when computing the SSU2 payload budget.
pub const SSU2_IPV6_HEADER_SIZE: usize = 40;
/// UDP header size allowed for when computing the SSU2 payload budget.
pub const SSU2_UDP_HEADER_SIZE: usize = 8;
/// Per-datagram SSU2 framing overhead, namely the 16-byte header plus the 16-byte AEAD
/// tag.
pub const SSU2_DATA_OVERHEAD: usize = 32;

/// The step by which the per-peer data-path MTU moves for each qualifying ack or
/// retransmission, as in `PeerState.adjustMTU` (`MTU_STEP`).
pub const MTU_STEP: usize = 64;

/// Clamps a configured path MTU to the SSU2 bounds
/// (`SSU2_MIN_PACKET_SIZE`..`SSU2_MAX_PACKET_SIZE`); a value of `0` means "not
/// configured" and maps to the 1500-byte default.
pub fn clamp_mtu(mtu: usize) -> usize {
    if mtu == 0 {
        return SSU2_MAX_PACKET_SIZE;
    }
    mtu.clamp(SSU2_MIN_PACKET_SIZE, SSU2_MAX_PACKET_SIZE)
}

/// Maximum plaintext payload of one SSU2 data datagram for a given path MTU, following
/// `SSU2Session::AdjustMaxPayloadSize`: `mtu - IP - UDP - 32`, where 32 is the SSU2
/// header plus the AEAD tag.
pub fn data_payload_for_mtu(mtu: usize, ipv6: bool) -> usize {
    let ip = if ipv6 {
        SSU2_IPV6_HEADER_SIZE
    } else {
        SSU2_IPV4_HEADER_SIZE
    };
    clamp_mtu(mtu).saturating_sub(ip + SSU2_UDP_HEADER_SIZE + SSU2_DATA_OVERHEAD)
}

/// The extra bytes an **out-of-session** datagram (PeerTest, HolePunch) carries beyond
/// a Data packet, since the 16-byte headerX follows the 16-byte header before the
/// ciphertext.
pub const SSU2_HEADERX_SIZE: usize = 16;

/// Maximum plaintext payload of an out-of-session datagram for a given path MTU.
///
/// Such messages are never fragmented, so their builder must size them to the
/// protocol minimum for the remote address family; when the headerX was forgotten,
/// every full-budget PeerTest or HolePunch grew 16 bytes larger than the 1280-byte
/// packet it claimed to fit.
pub fn out_of_session_payload_for_mtu(mtu: usize, ipv6: bool) -> usize {
    let ip = if ipv6 {
        SSU2_IPV6_HEADER_SIZE
    } else {
        SSU2_IPV4_HEADER_SIZE
    };
    clamp_mtu(mtu)
        .saturating_sub(ip + SSU2_UDP_HEADER_SIZE + SSU2_DATA_OVERHEAD + SSU2_HEADERX_SIZE)
}
/// Minimum received datagram size, below which the server drops the datagram silently.
///
/// The reference processing path (`SSU2Server::ProcessNextPacket`) requires only
/// `len >= 24` for the header mask windows, while 40 is the conservative floor
/// chosen by the design.
pub const SSU2_MIN_RECEIVED_PACKET_SIZE: usize = 40;
/// A DateTime block is sent at most once every this many packets
/// (`SSU2_SEND_DATETIME_NUM_PACKETS`).
pub const SSU2_SEND_DATETIME_NUM_PACKETS: u32 = 256;

/// Allowed clock skew of a peer, in seconds (`SSU2_CLOCK_SKEW`).
pub const SSU2_CLOCK_SKEW_SECS: i64 = 60;
/// Clock offset beyond which we should adjust our reckoning (`SSU2_CLOCK_THRESHOLD`).
pub const SSU2_CLOCK_THRESHOLD_SECS: i64 = 15;
/// Lifetime of a Retry token, in seconds (`SSU2_TOKEN_EXPIRATION_TIMEOUT`).
pub const SSU2_TOKEN_EXPIRATION_SECS: u32 = 9;
/// Lifetime of a next token carried by a NewToken block, in seconds.
pub const SSU2_NEXT_TOKEN_EXPIRATION_SECS: u32 = 52 * 60;
/// SSU2 protocol version implemented here: version 2, without ML-KEM.
pub const SSU2_PROTOCOL_VERSION: u8 = 2;
/// Wire length of the obfuscated packet header.
pub const SSU2_HEADER_LEN: usize = 16;
/// Wire length of the `headerX` section carried by handshake packets.
pub const SSU2_HEADER_X_LEN: usize = 48;
/// Data-phase flag requesting an immediate ack (`SSU2_FLAG_IMMEDIATE_ACK_REQUESTED`).
pub const SSU2_FLAG_IMMEDIATE_ACK_REQUESTED: u8 = 0x01;

// The message types below carry the numeric values the specification assigns to each
// packet kind.

/// SSU2 packet (message) types, with the numeric values given by the specification
/// (`SSU2MessageType`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MessageType {
    SessionRequest = 0,
    SessionCreated = 1,
    SessionConfirmed = 2,
    Data = 6,
    PeerTest = 7,
    Retry = 9,
    TokenRequest = 10,
    HolePunch = 11,
}

impl MessageType {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::SessionRequest),
            1 => Some(Self::SessionCreated),
            2 => Some(Self::SessionConfirmed),
            6 => Some(Self::Data),
            7 => Some(Self::PeerTest),
            9 => Some(Self::Retry),
            10 => Some(Self::TokenRequest),
            11 => Some(Self::HolePunch),
            _ => None,
        }
    }
}

// The block types below carry the numeric values the specification assigns to each
// block kind.

/// SSU2 block types, with the numeric values given by the specification
/// (`SSU2BlockType`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockType {
    DateTime = 0,
    Options = 1,
    RouterInfo = 2,
    I2npMessage = 3,
    FirstFragment = 4,
    FollowOnFragment = 5,
    Termination = 6,
    RelayRequest = 7,
    RelayResponse = 8,
    RelayIntro = 9,
    PeerTest = 10,
    NextNonce = 11,
    Ack = 12,
    Address = 13,
    IntroKey = 14,
    RelayTagRequest = 15,
    RelayTag = 16,
    NewToken = 17,
    PathChallenge = 18,
    PathResponse = 19,
    FirstPacketNumber = 20,
    Padding = 254,
}

impl BlockType {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::DateTime),
            1 => Some(Self::Options),
            2 => Some(Self::RouterInfo),
            3 => Some(Self::I2npMessage),
            4 => Some(Self::FirstFragment),
            5 => Some(Self::FollowOnFragment),
            6 => Some(Self::Termination),
            7 => Some(Self::RelayRequest),
            8 => Some(Self::RelayResponse),
            9 => Some(Self::RelayIntro),
            10 => Some(Self::PeerTest),
            11 => Some(Self::NextNonce),
            12 => Some(Self::Ack),
            13 => Some(Self::Address),
            14 => Some(Self::IntroKey),
            15 => Some(Self::RelayTagRequest),
            16 => Some(Self::RelayTag),
            17 => Some(Self::NewToken),
            18 => Some(Self::PathChallenge),
            19 => Some(Self::PathResponse),
            20 => Some(Self::FirstPacketNumber),
            254 => Some(Self::Padding),
            _ => None,
        }
    }
}

// The header type and its masking helpers occupy the next section.

/// The 16-byte SSU2 packet header.
///
/// Before XOR obfuscation its wire layout is
/// `connID(8, little-endian -- an opaque cookie whose byte order is irrelevant
/// to interop) || packetNum(4, big-endian) || type(1) || flags(3)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub conn_id: u64,
    pub packet_num: u32,
    pub ty: u8,
    pub flags: [u8; 3],
}

impl Header {
    pub fn new(conn_id: u64, packet_num: u32, ty: MessageType, flags: [u8; 3]) -> Self {
        Self {
            conn_id,
            packet_num,
            ty: ty as u8,
            flags,
        }
    }

    /// Serializes the header into its 16 wire bytes.
    pub fn encode(&self) -> [u8; 16] {
        let mut buf = [0u8; 16];
        buf[0..8].copy_from_slice(&self.conn_id.to_le_bytes());
        buf[8..12].copy_from_slice(&self.packet_num.to_be_bytes());
        buf[12] = self.ty;
        buf[13..16].copy_from_slice(&self.flags);
        buf
    }

    /// Deserializes the header from 16 wire bytes, returning `None` when the buffer is
    /// too short.
    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() < SSU2_HEADER_LEN {
            return None;
        }
        Some(Self {
            conn_id: u64::from_le_bytes(buf[0..8].try_into().unwrap()),
            packet_num: u32::from_be_bytes(buf[8..12].try_into().unwrap()),
            ty: buf[12],
            flags: [buf[13], buf[14], buf[15]],
        })
    }

    /// Interprets the type byte as a specification message type, if it names one.
    pub fn msg_type(&self) -> Option<MessageType> {
        MessageType::from_u8(self.ty)
    }

    /// Returns a copy of this header with the two 8-byte masks XORed in, the wire state
    /// produced by `CreateHeaderMask` obfuscation.
    ///
    /// Because XOR is involutive, applying the same masks once more recovers the
    /// original header, and the masked header still round-trips through `encode` and
    /// `decode` byte for byte.
    pub fn masked(&self, mask_ll0: &[u8; 8], mask_ll1: &[u8; 8]) -> Self {
        let mut buf = self.encode();
        xor_header_masks(&mut buf, mask_ll0, mask_ll1);
        Self::decode(&buf).expect("16-byte buffer always decodes")
    }
}

/// XORs the two 8-byte header masks into a 16-byte header buffer in place.
///
/// Bytes 0..8 receive `mask_ll0`, the connID mask, and bytes 8..16 receive `mask_ll1`,
/// the packetNum, type and flags mask; the operation is involutive.
pub fn xor_header_masks(header: &mut [u8; 16], mask_ll0: &[u8; 8], mask_ll1: &[u8; 8]) {
    for i in 0..8 {
        header[i] ^= mask_ll0[i];
        header[8 + i] ^= mask_ll1[i];
    }
}

// The block layer begins here, with its error type, parser and writer.

/// Wire-format error reported by the block parser.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireError {
    /// The 3-byte block prefix (`type` and `size`) overruns the buffer.
    TruncatedPrefix { offset: usize },
    /// The block size declared in the prefix overruns the buffer.
    TruncatedData {
        offset: usize,
        ty: u8,
        size: usize,
        available: usize,
    },
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TruncatedPrefix { offset } => {
                write!(f, "SSU2 block prefix truncated at offset {}", offset)
            }
            Self::TruncatedData {
                offset,
                ty,
                size,
                available,
            } => write!(
                f,
                "SSU2 block type {} at offset {} declares {} bytes but only {} available",
                ty, offset, size, available
            ),
        }
    }
}

impl std::error::Error for WireError {}

/// A parsed block, carrying its raw type byte and a borrowed view of its data.
///
/// Unknown block types survive as raw bytes, while `block_type()` maps the type byte
/// onto the specification enum whenever it can.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Block<'a> {
    pub ty: u8,
    pub data: &'a [u8],
}

impl<'a> Block<'a> {
    pub fn new(ty: u8, data: &'a [u8]) -> Self {
        Self { ty, data }
    }

    pub fn block_type(&self) -> Option<BlockType> {
        BlockType::from_u8(self.ty)
    }

    /// Serializes this block as `[type:1][size:2 BE][data:size]`.
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(3 + self.data.len());
        encode_block_into(self.ty, self.data, &mut buf);
        buf
    }
}

fn encode_block_into(ty: u8, data: &[u8], out: &mut Vec<u8>) {
    debug_assert!(
        data.len() <= u16::MAX as usize,
        "SSU2 block size must fit u16"
    );
    out.push(ty);
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
}

/// A streaming writer that accumulates AEAD payload block sequences.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BlocksWriter {
    buf: Vec<u8>,
}

impl BlocksWriter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
        }
    }

    /// Appends a block of the given type with the supplied data.
    pub fn push(&mut self, ty: BlockType, data: &[u8]) {
        encode_block_into(ty as u8, data, &mut self.buf);
    }

    /// Appends a block whose type byte is raw and may lie outside the specification.
    pub fn push_raw(&mut self, ty: u8, data: &[u8]) {
        encode_block_into(ty, data, &mut self.buf);
    }

    /// Appends a DateTime block: size 4, carrying seconds since the epoch in big-endian
    /// order.
    pub fn push_datetime(&mut self, ts_secs: u32) {
        self.push(BlockType::DateTime, &ts_secs.to_be_bytes());
    }

    /// Appends a Padding block of exactly `len` data bytes, where `0 < len <= 65535`.
    pub fn push_padding(&mut self, len: usize) {
        debug_assert!(len > 0, "zero-length padding block is not representable");
        self.push(BlockType::Padding, &vec![0u8; len]);
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    pub fn into_inner(self) -> Vec<u8> {
        self.buf
    }
}

/// A streaming parser that walks a block sequence without copying it.
pub struct BlockParser<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> BlockParser<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
}

impl<'a> Iterator for BlockParser<'a> {
    type Item = Result<Block<'a>, WireError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.pos >= self.buf.len() {
            return None;
        }
        if self.buf.len() - self.pos < 3 {
            return Some(Err(WireError::TruncatedPrefix { offset: self.pos }));
        }
        let ty = self.buf[self.pos];
        let size = u16::from_be_bytes([self.buf[self.pos + 1], self.buf[self.pos + 2]]) as usize;
        let data_start = self.pos + 3;
        if self.buf.len() - data_start < size {
            return Some(Err(WireError::TruncatedData {
                offset: self.pos,
                ty,
                size,
                available: self.buf.len() - data_start,
            }));
        }
        let block = Block::new(ty, &self.buf[data_start..data_start + size]);
        self.pos = data_start + size;
        Some(Ok(block))
    }
}

/// Parses a complete block sequence, failing at the first framing error it meets.
pub fn parse_blocks(buf: &[u8]) -> Result<Vec<Block<'_>>, WireError> {
    BlockParser::new(buf).collect()
}

// The builders below produce the wire content of the specification-defined blocks, in
// the manner of the `Create*Block` helpers.

/// A DateTime block laid out as `[0][size=4][seconds since epoch BE]`.
pub fn datetime_block(now_ms: u64) -> [u8; 7] {
    let mut b = [0u8; 7];
    b[0] = BlockType::DateTime as u8;
    b[1..3].copy_from_slice(&4u16.to_be_bytes());
    let secs = ((now_ms + 500) / 1000) as u32;
    b[3..].copy_from_slice(&secs.to_be_bytes());
    b
}

/// Address block data laid out as `[port BE][ip 4|16]`, as `CreateEndpoint` builds it.
pub fn address_data(addr: SocketAddr) -> Vec<u8> {
    let mut d = Vec::with_capacity(18);
    d.extend_from_slice(&addr.port().to_be_bytes());
    match addr.ip() {
        IpAddr::V4(v4) => d.extend_from_slice(&v4.octets()),
        IpAddr::V6(v6) => d.extend_from_slice(&v6.octets()),
    }
    d
}

/// Parses Address block data, as `ExtractEndpoint` does.
pub fn parse_address_data(data: &[u8]) -> Option<SocketAddr> {
    let port = u16::from_be_bytes(data.get(0..2)?.try_into().unwrap());
    let ip = match data.len() {
        6 => IpAddr::V4(Ipv4Addr::new(data[2], data[3], data[4], data[5])),
        18 => {
            let octets: [u8; 16] = data[2..].try_into().ok()?;
            IpAddr::V6(Ipv6Addr::from(octets))
        }
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

/// A NewToken block laid out as `[17][size=12][expires BE][token LE]`, with the token
/// in the reference byte order.
pub fn new_token_block(expires_secs: u32, token: u64) -> [u8; 15] {
    let mut b = [0u8; 15];
    b[0] = BlockType::NewToken as u8;
    b[1..3].copy_from_slice(&12u16.to_be_bytes());
    b[3..7].copy_from_slice(&expires_secs.to_be_bytes());
    b[7..15].copy_from_slice(&token.to_le_bytes());
    b
}

/// A Termination block laid out as `[6][size=9][receivePacketNum BE][reason]`.
pub fn termination_block(reason: u8, receive_packet_num: u64) -> [u8; 12] {
    let mut b = [0u8; 12];
    b[0] = BlockType::Termination as u8;
    b[1..3].copy_from_slice(&9u16.to_be_bytes());
    b[3..11].copy_from_slice(&receive_packet_num.to_be_bytes());
    b[11] = reason;
    b
}

/// An uncompressed RouterInfo block laid out as `[2][size][flag=0][frag=1][data]`.
pub fn router_info_block(ri: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(ri.len() + 5);
    b.push(BlockType::RouterInfo as u8);
    b.extend_from_slice(&((ri.len() + 2) as u16).to_be_bytes());
    b.push(0); // The flag marks the payload as uncompressed and asks for no flood.
    b.push(1); // This byte is the fragment index.
    b.extend_from_slice(ri);
    b
}

/// A RouterInfo block whose payload is gzip-compressed (`flag=0x02`).
///
/// `CreateRouterInfoBlock` falls back to level-9 gzip when the raw RouterInfo does not
/// fit the packet, and splits into fragments only if the compressed form still does not
/// fit.
pub fn router_info_block_gzip(ri: &[u8]) -> Vec<u8> {
    use std::io::Write as _;
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::new(9));
    if enc.write_all(ri).is_err() {
        return router_info_block(ri); // Writing into a `Vec` cannot fail.
    }
    let Ok(compressed) = enc.finish() else {
        return router_info_block(ri);
    };
    let mut b = Vec::with_capacity(compressed.len() + 5);
    b.push(BlockType::RouterInfo as u8);
    b.extend_from_slice(&((compressed.len() + 2) as u16).to_be_bytes());
    b.push(0x02); // The flag announces a gzip-compressed payload.
    b.push(1); // This byte is the fragment index.
    b.extend_from_slice(&compressed);
    b
}

/// An I2NPMessage block laid out as `[3][size][NTCP2 short frame]`, where the frame
/// consists of the 9-byte short header (`type:1 msgID:4BE expiration:4BE seconds`) and
/// the payload, following `CreateI2NPBlock` and `I2NPMessage::ToNTCP2`.
pub fn i2np_block(ntcp2_frame: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(3 + ntcp2_frame.len());
    b.push(BlockType::I2npMessage as u8);
    b.extend_from_slice(&(ntcp2_frame.len() as u16).to_be_bytes());
    b.extend_from_slice(ntcp2_frame);
    b
}

/// A FirstFragment block laid out as `[4][size][NTCP2 short frame]`, carrying the
/// truncated head of an I2NP message, as `CreateFirstFragmentBlock` produces it.
pub fn first_fragment_block(ntcp2_frame: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(3 + ntcp2_frame.len());
    b.push(BlockType::FirstFragment as u8);
    b.extend_from_slice(&(ntcp2_frame.len() as u16).to_be_bytes());
    b.extend_from_slice(ntcp2_frame);
    b
}

/// A FollowOnFragment block laid out as `[5][size][fragNum<<1|isLast][msgID BE][data]`,
/// following `CreateFollowOnFragmentBlock`; fragment numbers start at 1.
pub fn follow_on_fragment_block(frag_num: u8, is_last: bool, msg_id: u32, data: &[u8]) -> Vec<u8> {
    debug_assert!(frag_num > 0, "fragment numbers start at 1");
    let mut b = Vec::with_capacity(8 + data.len());
    b.push(BlockType::FollowOnFragment as u8);
    b.extend_from_slice(&((data.len() + 5) as u16).to_be_bytes());
    b.push((frag_num << 1) | u8::from(is_last));
    b.extend_from_slice(&msg_id.to_be_bytes());
    b.extend_from_slice(data);
    b
}

/// A FirstPacketNumber block laid out as `[20][size=4][packetNum BE]`.
///
/// The reference implementation neither sends nor parses this block, which is built for
/// specification completeness only.
pub fn first_packet_number_block(packet_num: u32) -> [u8; 7] {
    let mut b = [0u8; 7];
    b[0] = BlockType::FirstPacketNumber as u8;
    b[1..3].copy_from_slice(&4u16.to_be_bytes());
    b[3..].copy_from_slice(&packet_num.to_be_bytes());
    b
}

/// A NextNonce block laid out as `[11][size=4][nonce BE]`.
///
/// The reference implementation neither sends nor parses this block, which is built for
/// specification completeness only.
pub fn next_nonce_block(nonce: u32) -> [u8; 7] {
    let mut b = [0u8; 7];
    b[0] = BlockType::NextNonce as u8;
    b[1..3].copy_from_slice(&4u16.to_be_bytes());
    b[3..].copy_from_slice(&nonce.to_be_bytes());
    b
}

/// A PeerTest block laid out as
/// `[10][size BE][msg][code][flag=0][routerHash? 32 (msg 2/4)][signedData]`, following
/// `CreatePeerTestBlock`; the router hash is present for messages 2 and 4 only.
pub fn peer_test_block(
    msg: u8,
    code: u8,
    router_hash: Option<&[u8; 32]>,
    signed_data: &[u8],
) -> Vec<u8> {
    let payload_len = 3 + signed_data.len() + if router_hash.is_some() { 32 } else { 0 };
    let mut b = Vec::with_capacity(3 + payload_len);
    b.push(BlockType::PeerTest as u8);
    b.extend_from_slice(&(payload_len as u16).to_be_bytes());
    b.push(msg);
    b.push(code);
    b.push(0); // This byte carries the flag.
    if let Some(h) = router_hash {
        b.extend_from_slice(h);
    }
    b.extend_from_slice(signed_data);
    b
}

// The relay, or introducer, section follows, with its prologues, codes and block
// builders.

/// Signature prologue for the RelayRequest and RelayIntro signed data.
pub const RELAY_REQUEST_DATA: &[u8; 16] = b"RelayRequestData";
/// Signature prologue for the RelayResponse signed data.
pub const RELAY_AGREEMENT_OK: &[u8; 16] = b"RelayAgreementOK";

/// Relay response codes (`eSSU2RelayResponseCode`).
pub const RELAY_RESPONSE_ACCEPT: u8 = 0;
pub const RELAY_RESPONSE_BOB_RELAY_TAG_NOT_FOUND: u8 = 5;
pub const RELAY_RESPONSE_CHARLIE_UNSUPPORTED_ADDRESS: u8 = 65;
pub const RELAY_RESPONSE_CHARLIE_SIGNATURE_FAILURE: u8 = 67;
pub const RELAY_RESPONSE_CHARLIE_ALICE_IS_UNKNOWN: u8 = 70;

/// The signed data covered by the RelayRequest signature:
/// `"RelayRequestData" || bhash || chash || nonce..endpoint`, as
/// `SSU2Session::Introduce` assembles it.
pub fn relay_request_signed_data(
    bhash: &[u8; 32],
    chash: &[u8; 32],
    nonce: u32,
    relay_tag: u32,
    ts_secs: u32,
    ver: u8,
    endpoint: &[u8],
) -> Vec<u8> {
    let mut d = Vec::with_capacity(16 + 32 + 32 + 14 + endpoint.len());
    d.extend_from_slice(RELAY_REQUEST_DATA);
    d.extend_from_slice(bhash);
    d.extend_from_slice(chash);
    d.extend_from_slice(&nonce.to_be_bytes());
    d.extend_from_slice(&relay_tag.to_be_bytes());
    d.extend_from_slice(&ts_secs.to_be_bytes());
    d.push(ver);
    d.push(endpoint.len() as u8);
    d.extend_from_slice(endpoint);
    d
}

/// A RelayRequest block, sent by `Introduce` towards Bob:
/// `[7][size BE][flag][nonce BE][relayTag BE][ts BE][ver][asz][endpoint][sig]`.
pub fn relay_request_block(
    nonce: u32,
    relay_tag: u32,
    ts_secs: u32,
    ver: u8,
    endpoint: &[u8],
    signature: &[u8],
) -> Vec<u8> {
    // Here payloadSize = asz + 18 and size = payloadSize - 3 = asz + 15.
    let payload_len = 15 + endpoint.len() + signature.len();
    let mut b = Vec::with_capacity(3 + payload_len);
    b.push(BlockType::RelayRequest as u8);
    b.extend_from_slice(&(payload_len as u16).to_be_bytes());
    b.push(0); // This byte carries the flag.
    b.extend_from_slice(&nonce.to_be_bytes());
    b.extend_from_slice(&relay_tag.to_be_bytes());
    b.extend_from_slice(&ts_secs.to_be_bytes());
    b.push(ver);
    b.push(endpoint.len() as u8);
    b.extend_from_slice(endpoint);
    b.extend_from_slice(signature);
    b
}

/// A RelayIntro block, sent from Bob to Charlie as `CreateRelayIntroBlock` builds it:
/// `[9][size BE][flag][alice hash:32][introData]`, where introData is the RelayRequest
/// data from `[nonce..sig]` without the flag byte.
pub fn relay_intro_block(alice_hash: &[u8; 32], intro_data: &[u8]) -> Vec<u8> {
    let payload_len = 1 + 32 + intro_data.len();
    let mut b = Vec::with_capacity(3 + payload_len);
    b.push(BlockType::RelayIntro as u8);
    b.extend_from_slice(&(payload_len as u16).to_be_bytes());
    b.push(0); // This byte carries the flag.
    b.extend_from_slice(alice_hash);
    b.extend_from_slice(intro_data);
    b
}

/// The signed data covered by the RelayResponse signature:
/// `"RelayAgreementOK" || bhash || nonce..endpoint`, as `CreateRelayResponseBlock`
/// assembles it.
pub fn relay_response_signed_data(
    bhash: &[u8; 32],
    nonce: u32,
    ts_secs: u32,
    ver: u8,
    endpoint: &[u8],
) -> Vec<u8> {
    let mut d = Vec::with_capacity(16 + 32 + 10 + endpoint.len());
    d.extend_from_slice(RELAY_AGREEMENT_OK);
    d.extend_from_slice(bhash);
    d.extend_from_slice(&nonce.to_be_bytes());
    d.extend_from_slice(&ts_secs.to_be_bytes());
    d.push(ver);
    d.push(endpoint.len() as u8);
    d.extend_from_slice(endpoint);
    d
}

/// A RelayResponse block, sent by Charlie or Bob towards Alice as
/// `CreateRelayResponseBlock` builds it:
/// `[8][size BE][flag][code][nonce BE][ts BE][ver][csz][endpoint][sig]`, followed by a
/// token of 8 bytes when `code == Accept`.
pub fn relay_response_block(
    code: u8,
    nonce: u32,
    ts_secs: u32,
    ver: u8,
    endpoint: &[u8],
    signature: &[u8],
    token: Option<u64>,
) -> Vec<u8> {
    let mut payload_len = 12 + endpoint.len() + signature.len();
    if code == RELAY_RESPONSE_ACCEPT && token.is_some() {
        payload_len += 8;
    }
    let mut b = Vec::with_capacity(3 + payload_len);
    b.push(BlockType::RelayResponse as u8);
    b.extend_from_slice(&(payload_len as u16).to_be_bytes());
    b.push(0); // This byte carries the flag.
    b.push(code);
    b.extend_from_slice(&nonce.to_be_bytes());
    b.extend_from_slice(&ts_secs.to_be_bytes());
    b.push(ver);
    b.push(endpoint.len() as u8);
    b.extend_from_slice(endpoint);
    b.extend_from_slice(signature);
    if code == RELAY_RESPONSE_ACCEPT {
        if let Some(t) = token {
            b.extend_from_slice(&t.to_le_bytes());
        }
    }
    b
}

/// A RelayTagRequest block, as `SendSessionRequest` appends it: `[15][size = 0]`. Alice
/// asks Bob to issue an introducer relay tag for later introductions.
pub fn relay_tag_request_block() -> [u8; 3] {
    [BlockType::RelayTagRequest as u8, 0, 0]
}

/// A RelayTag block, as `SendSessionCreated` appends it: `[16][size = 4][tag BE]`. Bob
/// hands the freshly issued introducer relay tag to Alice.
pub fn relay_tag_block(tag: u32) -> [u8; 7] {
    let mut b = [0u8; 7];
    b[0] = BlockType::RelayTag as u8;
    b[1..3].copy_from_slice(&4u16.to_be_bytes());
    b[3..7].copy_from_slice(&tag.to_be_bytes());
    b
}

/// A PathChallenge block, as `SendPathChallenge` builds it: 8 opaque bytes that the
/// peer echoes back as a PathResponse before an endpoint migration is adopted.
pub fn path_challenge_block(data: &[u8; 8]) -> [u8; 11] {
    let mut b = [0u8; 11];
    b[0] = BlockType::PathChallenge as u8;
    b[1..3].copy_from_slice(&8u16.to_be_bytes());
    b[3..11].copy_from_slice(data);
    b
}

/// A PathResponse block, as `SendPathResponse` builds it, echoing the challenge payload
/// verbatim.
pub fn path_response_block(data: &[u8; 8]) -> [u8; 11] {
    let mut b = [0u8; 11];
    b[0] = BlockType::PathResponse as u8;
    b[1..3].copy_from_slice(&8u16.to_be_bytes());
    b[3..11].copy_from_slice(data);
    b
}

/// The payload of an Ack block: `ackThrough BE || acnt || ranges[(nacks, acks)...]`, in
/// the manner of `CreateAckBlock` and `HandleAck`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ack {
    pub ack_through: u32,
    pub acnt: u8,
    pub ranges: Vec<(u8, u8)>, // The ranges are (nacks, acks) pairs listed in descending order.
}

/// Serializes an Ack block as `[12][size=5+2n][ackThrough][acnt][ranges]`.
pub fn ack_block(ack: &Ack) -> Vec<u8> {
    let mut b = Vec::with_capacity(8 + ack.ranges.len() * 2);
    b.push(BlockType::Ack as u8);
    b.extend_from_slice(&((5 + ack.ranges.len() * 2) as u16).to_be_bytes());
    b.extend_from_slice(&ack.ack_through.to_be_bytes());
    b.push(ack.acnt);
    for &(nacks, acks) in &ack.ranges {
        b.push(nacks);
        b.push(acks);
    }
    b
}

/// Parses an Ack block payload, returning `None` when the input is malformed.
pub fn parse_ack_block(data: &[u8]) -> Option<Ack> {
    if data.len() < 5 || !(data.len() - 5).is_multiple_of(2) {
        return None;
    }
    let ack_through = u32::from_be_bytes(data[0..4].try_into().unwrap());
    let acnt = data[4];
    let mut ranges = Vec::with_capacity((data.len() - 5) / 2);
    for pair in data[5..].as_chunks::<2>().0 {
        ranges.push((pair[0], pair[1]));
    }
    Some(Ack {
        ack_through,
        acnt,
        ranges,
    })
}

// The gzip helper closes the module, bounded so that a small compressed bomb cannot
// grow without limit.

/// The errors that [`gunzip_capped`] may return.
#[derive(Debug)]
pub(crate) enum GunzipError {
    /// The stream is not valid gzip, or it ends before its trailer.
    Invalid,
    /// Inflation halted because the output cap was reached.
    TooLong,
}

/// Gunzips with a hard output cap applied **during** decompression, so that a small
/// compressed bomb allocates at most `max_out + 1` bytes before being rejected; the
/// cap belongs inside `Inflate`, as in `ExtractRouterInfo` (10-01).
pub(crate) fn gunzip_capped(data: &[u8], max_out: usize) -> Result<Vec<u8>, GunzipError> {
    use std::io::Read as _;
    let mut out = Vec::new();
    let mut dec = flate2::read::GzDecoder::new(data).take(max_out as u64 + 1);
    dec.read_to_end(&mut out)
        .map_err(|_| GunzipError::Invalid)?;
    if out.len() > max_out {
        return Err(GunzipError::TooLong);
    }
    Ok(out)
}

#[cfg(test)]
mod tests;
