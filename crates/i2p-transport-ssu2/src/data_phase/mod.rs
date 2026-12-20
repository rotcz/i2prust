//! The specification SSU2 data phase, the core.
//!
//! It gathers the rules that govern datagrams after the handshake:
//!
//! - `send_data` and `process_data` (section 2.8) work over a 16-byte header
//!   with a big-endian packetNum, a `CreateNonce` nonce, AEAD with the
//!   plaintext header as AAD, and the self-referential header masks: `ll[0]`
//!   reads the window `payload+(len-8)` and `ll[1]` the window
//!   `payload+(len+4)`, while the receiver unmasks only `ll[1]` at `len-12`,
//!   since the connID arrives through server routing.
//! - `process_payload` and `PayloadHandler` dispatch the blocks of a
//!   decrypted payload (DateTime, I2NPMessage with the NTCP2 9-byte short
//!   header, FirstFragment and FollowOnFragment, Termination, Ack, Address,
//!   RouterInfo, and Padding), skipping unknown blocks.
//! - `FragmentAssembler` reassembles messages from out-of-order follow-on
//!   fragments, discards duplicates, and bounds the fragment count.
//! - The ack adapter builds on the existing `ack::AckWindow256`.
//!
//! The module stays pure, with no tokio and no randomness: the transport layer
//! supplies packet numbers and session keys.

use crate::wire::{
    ack_block as encode_ack_block, create_nonce, header_mask, parse_ack_block, parse_address_data,
    xor_header_masks, Ack, BlockParser, BlockType, Header, MessageType, SSU2_CLOCK_SKEW_SECS,
    SSU2_HEADER_LEN,
};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit};
use i2p_i2np::msg::I2npMessage;
use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;

/// Re-exports the receive-side acknowledgment window used by the ack adapter.
pub use crate::ack::AckWindow256;

/// The maximum follow-on fragment number, SSU2_MAX_NUM_FRAGMENTS.
pub const SSU2_MAX_NUM_FRAGMENTS: u8 = 64;
/// Bit 0 of header `flags[0]`, SSU2_FLAG_IMMEDIATE_ACK_REQUESTED: the sender
/// asks for an immediate ACK. It is set on the third and later transmissions
/// of unacked data and on the last fragment of large fragmented messages.
pub const SSU2_FLAG_IMMEDIATE_ACK_REQUESTED: u8 = 0x01;
/// The lifetime of an incomplete reassembling message, in seconds.
pub const SSU2_INCOMPLETE_MESSAGES_CLEANUP_TIMEOUT_SECS: u64 = 30;

// The errors that the data phase can return are defined next.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataPhaseError {
    TooShort,
    WrongType { got: u8 },
    BadAead,
    BlockFraming,
    InvalidFragment { frag_num: u8 },
    TruncatedBlock,
}

impl fmt::Display for DataPhaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort => write!(f, "SSU2 data message too short"),
            Self::WrongType { got } => write!(f, "SSU2 unexpected data message type {}", got),
            Self::BadAead => write!(f, "SSU2 data AEAD verification failed"),
            Self::BlockFraming => write!(f, "SSU2 malformed block framing"),
            Self::InvalidFragment { frag_num } => {
                write!(f, "SSU2 invalid follow-on fragment num {}", frag_num)
            }
            Self::TruncatedBlock => write!(f, "SSU2 truncated block"),
        }
    }
}

impl std::error::Error for DataPhaseError {}

// The datagram builders and parsers of section 2.8 begin here.

/// Builds a Data datagram.
///
/// The `send_keys` slice holds the AEAD key in `[0..32]` and the header-mask
/// key in `[32..64]`, the `keydata_ab` or `keydata_ba` derived by the
/// handshake.
///
/// This is a convenience wrapper that derives the AEAD object; hot paths call
/// [`send_data_with_cipher`] with the session's cached cipher instead of running
/// the ChaCha20 key schedule for every packet (perf #2).
pub fn send_data(
    dest_conn_id: u64,
    packet_num: u32,
    flags: u8,
    send_keys: &[u8; 64],
    peer_intro: &[u8; 32],
    plaintext: &[u8],
) -> Vec<u8> {
    let cipher = ChaCha20Poly1305::new_from_slice(&send_keys[..32]).expect("32-byte key");
    send_data_with_cipher(
        &cipher,
        dest_conn_id,
        packet_num,
        flags,
        send_keys[32..].try_into().expect("32-byte mask key"),
        peer_intro,
        plaintext,
    )
}

/// [`send_data`] with a pre-derived AEAD object, whose key must equal
/// `send_keys[..32]`.
///
/// Beyond the cipher, only the header-mask half of the key block is needed, so the
/// hot path passes 32 bytes of shared material instead of copying the whole 64-byte
/// block into every send ticket.
pub fn send_data_with_cipher(
    cipher: &ChaCha20Poly1305,
    dest_conn_id: u64,
    packet_num: u32,
    flags: u8,
    mask_key: &[u8; 32],
    peer_intro: &[u8; 32],
    plaintext: &[u8],
) -> Vec<u8> {
    assert!(plaintext.len() >= 8, "SSU2 data payload too short");
    let header = Header::new(dest_conn_id, packet_num, MessageType::Data, [flags, 0, 0]);
    let nonce = create_nonce(packet_num as u64);

    let enc = cipher
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: plaintext,
                aad: &header.encode(),
            },
        )
        .expect("valid ChaCha20Poly1305 input");

    // The header masks refer to themselves, drawing their windows from bytes inside the encrypted payload.
    let m0 = header_mask(
        peer_intro,
        &enc[plaintext.len() - 8..plaintext.len() + 4]
            .try_into()
            .unwrap(),
    );
    let m1 = header_mask(
        mask_key,
        &enc[plaintext.len() + 4..plaintext.len() + 16]
            .try_into()
            .unwrap(),
    );
    let masked = header.masked(&m0, &m1);

    let mut datagram = Vec::with_capacity(16 + enc.len());
    datagram.extend_from_slice(&masked.encode());
    datagram.extend_from_slice(&enc);
    datagram
}

/// A Data packet as it appears once decryption has succeeded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataPacket {
    pub packet_num: u32,
    pub flags: u8,
    pub plaintext: Vec<u8>,
}

/// Processes a Data datagram whose connID is already known from server
/// routing, passed in as `source_conn_id`.
///
/// The `recv_keys` slice holds the AEAD key in `[0..32]` and the header-mask
/// key in `[32..64]`.
pub fn process_data(
    source_conn_id: u64,
    recv_keys: &[u8; 64],
    datagram: &[u8],
) -> Result<DataPacket, DataPhaseError> {
    let cipher = ChaCha20Poly1305::new_from_slice(&recv_keys[..32]).expect("32-byte key");
    process_data_with_cipher(
        &cipher,
        source_conn_id,
        recv_keys[32..].try_into().expect("32-byte mask key"),
        datagram,
    )
}

/// [`process_data`] with a pre-derived AEAD object, whose key must equal
/// `recv_keys[..32]`. Hot paths cache that cipher on the session (perf #2) and pass
/// only the header-mask half.
pub fn process_data_with_cipher(
    cipher: &ChaCha20Poly1305,
    source_conn_id: u64,
    mask_key: &[u8; 32],
    datagram: &[u8],
) -> Result<DataPacket, DataPhaseError> {
    if datagram.len() < 32 {
        return Err(DataPhaseError::TooShort);
    }
    // The ll[0] mask is never undone here, because the server already routed the datagram by its connID.
    let m1 = header_mask(
        mask_key,
        &datagram[datagram.len() - 12..].try_into().unwrap(),
    );
    let mut header_bytes: [u8; SSU2_HEADER_LEN] = datagram[..SSU2_HEADER_LEN].try_into().unwrap();
    xor_header_masks(&mut header_bytes, &[0u8; 8], &m1);
    header_bytes[..8].copy_from_slice(&source_conn_id.to_le_bytes());
    let header = Header::decode(&header_bytes).expect("16-byte buffer always decodes");
    if header.ty != MessageType::Data as u8 {
        return Err(DataPhaseError::WrongType { got: header.ty });
    }

    // The AEAD input is the ciphertext followed by its 16-byte tag, passed as
    // one tail with msgLen = len - 32, since the tag sits right after the
    // ciphertext.
    let nonce = create_nonce(header.packet_num as u64);
    let plaintext = cipher
        .decrypt(
            (&nonce).into(),
            Payload {
                msg: &datagram[16..],
                aad: &header_bytes,
            },
        )
        .map_err(|_| DataPhaseError::BadAead)?;
    Ok(DataPacket {
        packet_num: header.packet_num,
        flags: header.flags[0],
        plaintext,
    })
}

// The payload walker and its handler callbacks follow from here.

/// A decoded PeerTest block, one of messages 1 through 4.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerTestEvent {
    /// The PeerTest message number, from 1 through 4.
    pub msg: u8,
    /// The PeerTest code carried by the block.
    pub code: u8,
    /// The router hash, present only in messages 2 and 4.
    pub router_hash: Option<[u8; 32]>,
    /// The signed data, laid out as ver, nonce, timestamp, endpoint, and signature.
    pub data: Vec<u8>,
}

/// A decoded RelayRequest block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayRequestEvent {
    pub flag: u8,
    pub nonce: u32,
    pub relay_tag: u32,
    pub ts_secs: u32,
    pub ver: u8,
    pub endpoint: Vec<u8>,
    pub signature: Vec<u8>,
}

/// A decoded RelayResponse block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayResponseEvent {
    pub flag: u8,
    pub code: u8,
    pub nonce: u32,
    pub ts_secs: u32,
    pub ver: u8,
    pub endpoint: Vec<u8>,
    pub signature: Vec<u8>,
    /// The token, present only when the code is 0, meaning Accept.
    pub token: Option<u64>,
}

/// A decoded RelayIntro block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayIntroEvent {
    pub flag: u8,
    pub alice_hash: [u8; 32],
    pub data: Vec<u8>,
}

/// Any of the introducer relay blocks, gathered under one type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelayEvent {
    Request(RelayRequestEvent),
    Response(RelayResponseEvent),
    Intro(RelayIntroEvent),
}

/// A sink for the blocks of a decrypted data payload. Every method does
/// nothing by default, so an implementor overrides only what it consumes.
pub trait PayloadHandler {
    fn on_datetime(&mut self, _secs: u32) {}
    fn on_i2np(&mut self, _msg: I2npMessage, _msg_id: u32, _expiration_secs: u32) {}
    fn on_first_fragment(&mut self, _frame: &[u8]) {}
    fn on_follow_on_fragment(&mut self, _frag_num: u8, _is_last: bool, _msg_id: u32, _data: &[u8]) {
    }
    fn on_termination(&mut self, _receive_packet_num: u64, _reason: u8) {}
    fn on_ack(&mut self, _ack: Ack) {}
    fn on_address(&mut self, _addr: SocketAddr) {}
    fn on_router_info(&mut self, _flag: u8, _frag: u8, _data: &[u8]) {}
    fn on_peer_test(&mut self, _event: &PeerTestEvent) {}
    fn on_relay(&mut self, _event: &RelayEvent) {}
    fn on_relay_tag_request(&mut self) {}
    fn on_relay_tag(&mut self, _tag: u32) {}
    /// A PathChallenge block, carrying 8 bytes that the receiver echoes back in
    /// a PathResponse.
    fn on_path_challenge(&mut self, _data: &[u8; 8]) {}
    /// A PathResponse block; the transport adopts the endpoint when the payload
    /// matches the challenge it still has outstanding.
    fn on_path_response(&mut self, _data: &[u8; 8]) {}
    /// A NewToken block received in the data phase, which updates the outgoing
    /// token and its expiry.
    fn on_new_token(&mut self, _token: u64, _expires_secs: u32) {}
}

/// Walks the block sequence and dispatches each block to the handler.
pub fn process_payload(
    payload: &[u8],
    handler: &mut impl PayloadHandler,
) -> Result<(), DataPhaseError> {
    for block in BlockParser::new(payload) {
        let block = block.map_err(|_| DataPhaseError::BlockFraming)?;
        match block.block_type() {
            Some(BlockType::DateTime) if block.data.len() == 4 => {
                let secs = u32::from_be_bytes(block.data.try_into().unwrap());
                handler.on_datetime(secs);
            }
            Some(BlockType::I2npMessage) => {
                if let Ok((msg, msg_id, expiration_secs)) = I2npMessage::decode_ntcp2(block.data) {
                    handler.on_i2np(msg, msg_id, expiration_secs);
                }
            }
            Some(BlockType::FirstFragment) => handler.on_first_fragment(block.data),
            Some(BlockType::FollowOnFragment) if block.data.len() >= 5 => {
                let frag_num = block.data[0] >> 1;
                let is_last = block.data[0] & 0x01 != 0;
                let msg_id = u32::from_be_bytes(block.data[1..5].try_into().unwrap());
                handler.on_follow_on_fragment(frag_num, is_last, msg_id, &block.data[5..]);
            }
            Some(BlockType::Termination) if block.data.len() >= 9 => {
                let receive_packet_num = u64::from_be_bytes(block.data[..8].try_into().unwrap());
                handler.on_termination(receive_packet_num, block.data[8]);
            }
            Some(BlockType::Ack) => {
                if let Some(ack) = parse_ack_block(block.data) {
                    handler.on_ack(ack);
                }
            }
            Some(BlockType::Address) => {
                if let Some(addr) = parse_address_data(block.data) {
                    handler.on_address(addr);
                }
            }
            Some(BlockType::RouterInfo) if block.data.len() >= 2 => {
                handler.on_router_info(block.data[0], block.data[1], &block.data[2..]);
            }
            Some(BlockType::PeerTest) if block.data.len() >= 3 => {
                // The PeerTest block keeps its message number in byte 0, its code in byte 1,
                // and its flag in byte 2, while the router hash appears only in messages 2
                // and 4.
                let msg = block.data[0];
                let code = block.data[1];
                let offset = 3 + if msg == 2 || msg == 4 { 32 } else { 0 };
                let event = PeerTestEvent {
                    msg,
                    code,
                    router_hash: if msg == 2 || msg == 4 {
                        block
                            .data
                            .get(3..35)
                            .map(|h| <[u8; 32]>::try_from(h).unwrap())
                    } else {
                        None
                    },
                    data: block.data.get(offset..).unwrap_or(&[]).to_vec(),
                };
                handler.on_peer_test(&event);
            }
            Some(BlockType::RelayRequest) if block.data.len() >= 18 => {
                // A RelayRequest block lays out its fields as flag[0], nonce[1..5],
                // tag[5..9], ts[9..13], ver[13], asz[14], endpoint[15..15+asz], and the
                // signature that follows.
                let asz = block.data[14] as usize;
                let sig_at = 15 + asz;
                if block.data.len() >= sig_at {
                    handler.on_relay(&RelayEvent::Request(RelayRequestEvent {
                        flag: block.data[0],
                        nonce: u32::from_be_bytes(block.data[1..5].try_into().unwrap()),
                        relay_tag: u32::from_be_bytes(block.data[5..9].try_into().unwrap()),
                        ts_secs: u32::from_be_bytes(block.data[9..13].try_into().unwrap()),
                        ver: block.data[13],
                        endpoint: block.data[15..sig_at].to_vec(),
                        signature: block.data[sig_at..].to_vec(),
                    }));
                }
            }
            Some(BlockType::RelayResponse) if block.data.len() >= 13 => {
                // A RelayResponse block lays out flag[0], code[1], nonce[2..6], ts[6..10],
                // ver[10], csz[11], endpoint[12..12+csz], the signature, and finally a token
                // of 8 bytes that is present only for code 0.
                let csz = block.data[11] as usize;
                let sig_at = 12 + csz;
                if block.data.len() >= sig_at {
                    let code = block.data[1];
                    let (sig, token) = if code == 0 && block.data.len() >= sig_at + 8 {
                        (
                            block.data[sig_at..block.data.len() - 8].to_vec(),
                            Some(u64::from_le_bytes(
                                block.data[block.data.len() - 8..].try_into().unwrap(),
                            )),
                        )
                    } else {
                        (block.data[sig_at..].to_vec(), None)
                    };
                    handler.on_relay(&RelayEvent::Response(RelayResponseEvent {
                        flag: block.data[0],
                        code,
                        nonce: u32::from_be_bytes(block.data[2..6].try_into().unwrap()),
                        ts_secs: u32::from_be_bytes(block.data[6..10].try_into().unwrap()),
                        ver: block.data[10],
                        endpoint: block.data[12..sig_at].to_vec(),
                        signature: sig,
                        token,
                    }));
                }
            }
            Some(BlockType::RelayIntro) if block.data.len() >= 33 => {
                // A RelayIntro block keeps a flag in byte 0, Alice's hash in bytes 1..33,
                // and the remaining fields after it.
                let mut alice_hash = [0u8; 32];
                alice_hash.copy_from_slice(&block.data[1..33]);
                handler.on_relay(&RelayEvent::Intro(RelayIntroEvent {
                    flag: block.data[0],
                    alice_hash,
                    data: block.data[33..].to_vec(),
                }));
            }
            Some(BlockType::RelayTagRequest) => {
                // The RelayTagRequest block is empty; Bob issues a tag when he accepts the
                // introducer role.
                handler.on_relay_tag_request();
            }
            Some(BlockType::RelayTag) if block.data.len() == 4 => {
                handler.on_relay_tag(u32::from_be_bytes(block.data.try_into().unwrap()));
            }
            Some(BlockType::PathChallenge) if block.data.len() == 8 => {
                handler.on_path_challenge(block.data.try_into().unwrap());
            }
            Some(BlockType::PathResponse) if block.data.len() == 8 => {
                handler.on_path_response(block.data.try_into().unwrap());
            }
            Some(BlockType::NewToken) if block.data.len() == 12 => {
                let expires = u32::from_be_bytes(block.data[..4].try_into().unwrap());
                let token = u64::from_le_bytes(block.data[4..12].try_into().unwrap());
                handler.on_new_token(token, expires);
            }
            Some(BlockType::Padding) | None => {} // Padding and unknown block types are passed over in silence.
            _ => {}
        }
    }
    Ok(())
}

/// The peer clock skew check, whose tolerance is `SSU2_CLOCK_SKEW`, or 60 seconds.
pub fn clock_skew_exceeded(peer_secs: u32, now_secs: u32) -> bool {
    (i64::from(peer_secs) - i64::from(now_secs)).abs() > SSU2_CLOCK_SKEW_SECS
}

// The ack adapter translates between the receive window and wire ack blocks.

/// Returns the packet numbers recorded in the window in ascending order. Bit
/// `i` of the bitmap corresponds to `highest_received - i`, so walking the
/// bits from the oldest at 255 down to the top at 0 yields ascending numbers.
fn received_within_window(window: &AckWindow256) -> Vec<u32> {
    let bits = window.encode_bits();
    let top = window.highest_received;
    let mut v = Vec::new();
    for i in (0..256u64).rev() {
        if bits[(i / 8) as usize] & (1 << (i % 8)) != 0 {
            if let Ok(n) = u32::try_from(top.saturating_sub(i)) {
                if n >= 1 {
                    v.push(n);
                }
            }
        }
    }
    v
}

/// Builds a specification Ack block from the receive window by the following
/// rules:
///
/// - `ackThrough` is the **highest received** packet number, which is the top
///   of the out-of-sequence set when gaps exist and otherwise the contiguous
///   counter, so packets above a gap are acknowledged at once instead of
///   being retransmitted by the peer.
/// - `acnt` counts the contiguous run below `ackThrough`, capped at
///   `SSU2_MAX_NUM_ACNT`, which is 255.
/// - The remaining gaps and acknowledgements are encoded as descending
///   `(nacks, acks)` ranges, at most `SSU2_MAX_NUM_ACK_RANGES` of 32 ranges
///   and `SSU2_MAX_NUM_ACK_PACKETS` of 511 packets, closing with the one
///   range that bridges the lowest out-of-sequence number down to the
///   contiguous prefix.
///
/// The `zero_received` flag records whether data packet 0 arrived. Since the window
/// starts at 1 and rejects 0, the contiguous prefix can be claimed only when packet
/// 0 was received; with numbering from 0 (spec section 3.5) a missing packet 0 is a
/// real gap that must never be acknowledged.
pub fn ack_from_window(window: &AckWindow256, zero_received: bool) -> Ack {
    /// The protocol cap `SSU2_MAX_NUM_ACNT`, set at 255.
    const MAX_ACNT: u32 = 255;
    /// The protocol cap `SSU2_MAX_NUM_ACK_PACKETS`, set at 511.
    const MAX_ACK_PACKETS: u32 = 511;
    /// The protocol cap `SSU2_MAX_NUM_ACK_RANGES`, set at 32.
    const MAX_RANGES: usize = 32;

    let top = u32::try_from(window.highest_received).unwrap_or(u32::MAX);
    if top == 0 {
        return Ack::default();
    }
    let low = top.saturating_sub(255).max(1);
    let received = received_within_window(window);

    // This marks the end of the contiguous prefix, corresponding to the receive
    // packet number. Below the window floor the prefix is unknown, and a
    // missing packet 0 leaves no contiguous prefix at all; in both cases the
    // lowest run is encoded as an ordinary range rather than claimed as
    // contiguous.
    let mut recv = 0u32;
    let mut bridge = zero_received;
    if received.first() == Some(&low) {
        let mut end = low;
        while end < top && window.contains(u64::from(end) + 1) {
            end += 1;
        }
        if zero_received && end == top {
            // Nothing inside the window is missing, so the whole contiguous run is
            // acknowledged in the simplest branch of the builder.
            return Ack {
                ack_through: top,
                acnt: top.min(MAX_ACNT) as u8,
                ranges: Vec::new(),
            };
        }
        if zero_received && low == 1 {
            recv = end;
        } else {
            bridge = false;
        }
    }
    let oos: Vec<u32> = received.into_iter().filter(|&n| n > recv).collect();

    // With no gaps at all, every contiguous packet is acknowledged at once.
    if oos.is_empty() {
        return Ack {
            ack_through: top,
            acnt: top.min(MAX_ACNT) as u8,
            ranges: Vec::new(),
        };
    }

    let ack_through = oos[oos.len() - 1];
    // Count the contiguous run just below ackThrough within the out-of-sequence
    // set, stepping down one number at a time from the element that precedes
    // the top.
    let mut acnt: u32 = 0;
    let mut idx = oos.len() - 1; // This index points at ackThrough itself.
    while idx > 0 && oos[idx - 1] == ack_through - acnt - 1 {
        acnt += 1;
        idx -= 1;
        if acnt >= MAX_ACK_PACKETS {
            break;
        }
    }

    let mut ranges: Vec<(u8, u8)> = Vec::new();
    let mut num_packets: u32;
    if acnt > MAX_ACNT {
        // The surplus beyond the cap is split into acknowledgements-only ranges of
        // (0, 255), quotient first and remainder after, since each range can carry
        // 255 acknowledgements.
        let mut surplus = acnt - MAX_ACNT;
        acnt = MAX_ACNT;
        let mut quot = surplus / MAX_ACNT;
        let rem = surplus % MAX_ACNT;
        if quot as usize > MAX_RANGES {
            quot = MAX_RANGES as u32;
            surplus = 0;
        } else {
            surplus = rem;
        }
        for _ in 0..quot {
            ranges.push((0, MAX_ACNT as u8));
        }
        if surplus > 0 && ranges.len() < MAX_RANGES {
            ranges.push((0, surplus as u8));
        }
        num_packets = acnt + (ranges.len() as u32) * MAX_ACNT;
    } else {
        num_packets = acnt;
    }

    // The remaining out-of-sequence numbers are walked in descending order, each
    // step emitting a `(nacks, acks)` range.
    let mut last_num = ack_through - acnt;
    while idx > 0 && ranges.len() < MAX_RANGES && num_packets < MAX_ACK_PACKETS {
        let cur = oos[idx - 1];
        if last_num - cur > MAX_ACNT {
            // A gap is bridged by NACK-only padding ranges of (255, 0), and the walk
            // gives up once even the remaining range budget cannot cover the distance.
            if last_num > cur + MAX_ACNT * (MAX_RANGES - ranges.len()) as u32 {
                break;
            }
            while last_num - cur > MAX_ACNT {
                ranges.push((MAX_ACNT as u8, 0));
                last_num -= MAX_ACNT;
                num_packets += MAX_ACNT;
            }
        }
        let nacks = last_num - cur - 1;
        num_packets += nacks;
        last_num = cur;
        idx -= 1;
        let mut num_acks: u32 = 1;
        while idx > 0 && last_num > 0 && oos[idx - 1] == last_num - 1 {
            num_acks += 1;
            last_num -= 1;
            idx -= 1;
        }
        // A long run of acknowledgements becomes a (nacks, 255) range followed by
        // (0, 255) ranges while the count exceeds 255.
        if num_acks > MAX_ACNT && ranges.len() < MAX_RANGES {
            ranges.push((nacks as u8, MAX_ACNT as u8));
            num_packets += MAX_ACNT;
            num_acks -= MAX_ACNT;
            while num_acks > MAX_ACNT && ranges.len() < MAX_RANGES {
                ranges.push((0, MAX_ACNT as u8));
                num_packets += MAX_ACNT;
                num_acks -= MAX_ACNT;
            }
            if ranges.len() < MAX_RANGES {
                ranges.push((0, num_acks as u8));
                num_packets += num_acks;
            }
        } else if ranges.len() < MAX_RANGES {
            ranges.push((nacks.min(MAX_ACNT) as u8, num_acks.min(MAX_ACNT) as u8));
            num_packets += num_acks;
        }
    }

    // One closing range spans the distance from the last out-of-sequence number
    // down to the contiguous prefix. The gap must fit the one-byte NACK count;
    // with the sliding window the prefix can sit arbitrarily far below, and
    // acknowledging it is then neither possible nor useful, for those numbers
    // are long gone.
    if bridge && idx == 0 && ranges.len() < MAX_RANGES && num_packets < MAX_ACK_PACKETS {
        let nacks = oos[0] - recv - 1;
        if nacks > 0 && nacks <= MAX_ACNT {
            ranges.push((nacks as u8, (recv + 1).min(MAX_ACNT) as u8));
        }
    }

    Ack {
        ack_through,
        acnt: acnt as u8,
        ranges,
    }
}

/// One inclusive range of acknowledged packet numbers.
///
/// The wire format is ranges all the way down, and expanding them into single
/// numbers, then hashing those into a set, would cost an allocation plus one entry
/// per acknowledged packet on every datagram that carries an Ack.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AckRange {
    pub low: u32,
    pub high: u32,
}

impl AckRange {
    pub fn contains(&self, num: u32) -> bool {
        num >= self.low && num <= self.high
    }

    /// The number of packet numbers contained in the range.
    pub fn len(self) -> u32 {
        self.high.saturating_sub(self.low).saturating_add(1)
    }

    pub fn is_empty(self) -> bool {
        false
    }
}

/// Expands an Ack into its ranges: first the unconditional
/// `[ackThrough-acnt, ackThrough]` range, clamped at zero when
/// `ackThrough <= acnt`, and then the descending `(nacks, acks)` ranges.
///
/// An `ackThrough` of 0 denotes the empty ack, `Ack::default()`: the handler only
/// proceeds when `ackThrough > 0`, so such an ack acknowledges nothing, and with
/// data numbering from 0 (spec section 3.5) claiming packet 0 there would silently
/// drop a packet the peer never received.
pub fn ack_ranges(ack: &Ack) -> Vec<AckRange> {
    const MAX_ACK_PACKETS: u32 = 511;
    let mut out: Vec<AckRange> = Vec::with_capacity(1 + ack.ranges.len());
    if ack.ack_through == 0 {
        return out;
    }
    let mut first = if ack.ack_through > u32::from(ack.acnt) {
        ack.ack_through - u32::from(ack.acnt)
    } else {
        0
    };
    out.push(AckRange {
        low: first,
        high: ack.ack_through,
    });
    for &(nacks, acks) in &ack.ranges {
        if first == 0 || ack.ack_through - first >= MAX_ACK_PACKETS {
            break;
        }
        let mut last = first - 1;
        if u32::from(nacks) > last {
            break;
        }
        last -= u32::from(nacks);
        if u32::from(acks) > last + 1 {
            break;
        }
        // Written as `last + 1 - acks` so that no underflow occurs when
        // `acks == last + 1`, a case in which `last - acks` would panic in debug
        // builds.
        first = last + 1 - u32::from(acks);
        out.push(AckRange { low: first, high: last });
    }
    out
}

/// Expands an Ack into the set of individually acknowledged packet numbers;
/// the transport resolves acknowledgements by range, so this helper serves
/// tests and diagnostics alone.
pub fn ack_packet_numbers(ack: &Ack) -> Vec<u32> {
    let mut out = Vec::new();
    for r in ack_ranges(ack) {
        out.extend(r.low..=r.high);
    }
    out
}

/// Serializes an Ack block as a convenience over `wire::ack_block`.
pub fn ack_block(ack: &Ack) -> Vec<u8> {
    encode_ack_block(ack)
}

// Reassembly of fragmented I2NP messages begins below.

struct PendingMessage {
    /// The NTCP2 short frame assembled so far, beginning with the first fragment.
    frame: Vec<u8>,
    next_fragment_num: u8,
    /// The buffered out-of-sequence follow-on fragments, each a triple of fragment number, last flag, and data.
    out_of_sequence: Vec<(u8, bool, Vec<u8>)>,
    /// The receive time of the last inserted fragment, in milliseconds since the
    /// epoch, which is the unit the live path feeds in as `now_ms`.
    last_fragment_insert_time: u64,
}

/// Reassembly of incomplete messages: rebuilds the full NTCP2-format I2NP
/// message from its FirstFragment and FollowOnFragment blocks.
#[derive(Default)]
pub struct FragmentAssembler {
    pending: HashMap<u32, PendingMessage>,
}

/// The upper bound on incomplete assemblies kept at once.
///
/// Every pending entry holds a full first fragment of up to roughly 1.4 KB, so an
/// attacker sending `FirstFragment` blocks with fresh `msg_id`s could grow this map
/// without limit until the 10 s `cleanup` timer ran; 64 concurrent messages is far
/// above what a real peer needs.
pub const SSU2_MAX_INCOMPLETE_MESSAGES: usize = 64;

impl FragmentAssembler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feeds a FirstFragment block, which carries the head of the NTCP2 short
    /// frame, returning `Some((msg_id, full_frame))` when reassembly completes at
    /// once because the out-of-sequence fragments were already waiting.
    pub fn on_first_fragment(
        &mut self,
        frame: &[u8],
        now_ms: u64,
    ) -> Result<Option<(u32, Vec<u8>)>, DataPhaseError> {
        if frame.len() < 5 {
            return Err(DataPhaseError::TruncatedBlock);
        }
        let msg_id = u32::from_be_bytes(frame[1..5].try_into().unwrap());
        let mut complete = false;
        match self.pending.get_mut(&msg_id) {
            Some(p) => {
                p.frame = frame.to_vec();
                p.next_fragment_num = 1;
                p.last_fragment_insert_time = now_ms;
                complete = concat_out_of_sequence(p);
            }
            None => {
                self.make_room();
                self.pending.insert(
                    msg_id,
                    PendingMessage {
                        frame: frame.to_vec(),
                        next_fragment_num: 1,
                        out_of_sequence: Vec::new(),
                        last_fragment_insert_time: now_ms,
                    },
                );
            }
        }
        if complete {
            let p = self.pending.remove(&msg_id).unwrap();
            Ok(Some((msg_id, p.frame)))
        } else {
            Ok(None)
        }
    }

    /// Feeds a FollowOnFragment block, whose fragment numbering begins at 1.
    pub fn on_follow_on_fragment(
        &mut self,
        frag_num: u8,
        is_last: bool,
        msg_id: u32,
        data: &[u8],
        now_ms: u64,
    ) -> Result<Option<(u32, Vec<u8>)>, DataPhaseError> {
        if frag_num == 0 || frag_num >= SSU2_MAX_NUM_FRAGMENTS {
            return Err(DataPhaseError::InvalidFragment { frag_num });
        }
        let complete = match self.pending.get_mut(&msg_id) {
            Some(p) if p.next_fragment_num > 0 && p.next_fragment_num == frag_num => {
                p.frame.extend_from_slice(data);
                p.next_fragment_num += 1;
                p.last_fragment_insert_time = now_ms;
                is_last || concat_out_of_sequence(p)
            }
            Some(p) if p.next_fragment_num > 0 && frag_num < p.next_fragment_num => {
                // This duplicate fragment is quietly ignored.
                return Ok(None);
            }
            Some(p) => {
                // The fragment arrived out of sequence and is buffered for later.
                add_out_of_sequence(p, frag_num, is_last, data, now_ms);
                return Ok(None);
            }
            None => {
                // A follow-on fragment observed before the first fragment opens a fresh, empty assembly.
                self.make_room();
                let mut p = PendingMessage {
                    frame: Vec::new(),
                    next_fragment_num: 0,
                    out_of_sequence: Vec::new(),
                    last_fragment_insert_time: now_ms,
                };
                add_out_of_sequence(&mut p, frag_num, is_last, data, now_ms);
                self.pending.insert(msg_id, p);
                return Ok(None);
            }
        };
        if complete {
            let p = self.pending.remove(&msg_id).unwrap();
            Ok(Some((msg_id, p.frame)))
        } else {
            Ok(None)
        }
    }

    /// Drops incomplete messages whose last fragment is older than `timeout_ms`,
    /// keeping those whose age is exactly equal to it; the live caller passes
    /// milliseconds.
    pub fn cleanup(&mut self, now_ms: u64, timeout_ms: u64) {
        self.pending
            .retain(|_, p| now_ms.saturating_sub(p.last_fragment_insert_time) <= timeout_ms);
    }

    /// Evicts the oldest incomplete assembly whenever the cap described by
    /// [`SSU2_MAX_INCOMPLETE_MESSAGES`] has been reached.
    fn make_room(&mut self) {
        if self.pending.len() < SSU2_MAX_INCOMPLETE_MESSAGES {
            return;
        }
        if let Some(oldest) = self
            .pending
            .iter()
            .min_by_key(|(_, p)| p.last_fragment_insert_time)
            .map(|(id, _)| *id)
        {
            self.pending.remove(&oldest);
            tracing::debug!(msg_id = oldest, "SSU2: evicted oldest incomplete message");
        }
    }

    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    /// The number of incomplete assemblies in flight, for transport diagnostics and tests.
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    /// The number of buffered out-of-sequence fragments held for one pending
    /// message, for transport diagnostics and tests.
    pub fn out_of_sequence_count(&self, msg_id: u32) -> usize {
        self.pending
            .get(&msg_id)
            .map(|p| p.out_of_sequence.len())
            .unwrap_or(0)
    }
}

/// Appends buffered out-of-sequence fragments that now follow the current
/// one, returning true when a fragment marked `is_last` completes the message.
fn concat_out_of_sequence(p: &mut PendingMessage) -> bool {
    loop {
        let idx = p
            .out_of_sequence
            .iter()
            .position(|(f, _, _)| *f == p.next_fragment_num);
        match idx {
            Some(i) => {
                let (_, is_last, data) = p.out_of_sequence.remove(i);
                p.frame.extend_from_slice(&data);
                p.next_fragment_num += 1;
                if is_last {
                    return true;
                }
            }
            None => return false,
        }
    }
}

/// Buffers one out-of-sequence follow-on fragment: duplicates of a number
/// already present are dropped, the buffer never exceeds the 63 usable
/// fragment numbers, and an accepted fragment refreshes the cleanup timer.
fn add_out_of_sequence(
    p: &mut PendingMessage,
    frag_num: u8,
    is_last: bool,
    data: &[u8],
    now_ms: u64,
) {
    // Because `frag_num` has already been validated to `1..SSU2_MAX_NUM_FRAGMENTS`,
    // there are exactly 63 distinct numbers that can ever be buffered.
    const MAX_BUFFERED_FRAGMENTS: usize = SSU2_MAX_NUM_FRAGMENTS as usize - 1;
    if p.out_of_sequence.len() >= MAX_BUFFERED_FRAGMENTS
        || p.out_of_sequence.iter().any(|(f, _, _)| *f == frag_num)
    {
        return;
    }
    p.out_of_sequence.push((frag_num, is_last, data.to_vec()));
    p.last_fragment_insert_time = now_ms;
}

#[cfg(test)]
mod tests;

    /// Because data packet numbering starts at 0, a lost packet 0 is a genuine gap
    /// that must never be acknowledged, lest the peer drop its only copy, while the
    /// empty ack stays empty.
    #[test]
    fn a_missing_packet_zero_is_never_acknowledged() {
        let mut w = AckWindow256::new();
        assert!(w.on_receive(1));
        assert!(w.on_receive(2));

        let ack = ack_from_window(&w, true);
        assert_eq!(ack_packet_numbers(&ack), vec![0, 1, 2]);

        let ack = ack_from_window(&w, false);
        assert_eq!(
            ack_packet_numbers(&ack),
            vec![1, 2],
            "packet 0 never arrived and must not be claimed"
        );

        // An `ackThrough` of 0 is ignored: the empty ack acknowledges nothing, so
        // packet 0 remains tracked until it really arrives or times out.
        assert!(ack_packet_numbers(&Ack::default()).is_empty());
    }