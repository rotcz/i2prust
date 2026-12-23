//! PeerTest orchestration: pure, deterministic helpers that walk the numbered
//! availability test without sockets or clocks of their own.
//!
//! The messages travel as follows:
//!
//! ```text
//! 1: Alice -> Bob      over the A<->B session, signed by Alice
//! 2: Bob  -> Charlie   over the B<->C session, Alice's signed data verbatim
//!                      and Alice's router hash in the hash field
//! 3: Charlie -> Bob    re-signed by Charlie over "PeerTestValidate" ||
//!                      bhash || ahash || ver..endpoint
//! 4: Bob -> Alice      Charlie's signed data verbatim plus Charlie's hash
//! 5: Charlie -> Alice  out-of-session PeerTest message (dest connID =
//!                      htobe64(nonce||nonce))
//! 6: Alice -> Charlie  out-of-session, with an Address block holding
//!                      Charlie's endpoint as Alice sees it
//! 7: Charlie -> Alice  out-of-session, with an Address block
//! ```
//!
//! The signatures bind the conversation tightly: Alice signs
//! `"PeerTestValidate" || bhash(Bob) || ver..endpoint` in message 1, while
//! Charlie signs `"PeerTestValidate" || bhash(Bob) || ahash(Alice) ||
//! ver..endpoint` in message 3, which Alice verifies when message 4 reaches
//! her.
//!
//! Out-of-session messages (5 through 7) are encrypted with the *receiver's*
//! intro key, their header is masked with that same key, and their headerX
//! is obfuscated with ChaCha20 under a zero nonce; each carries a small
//! random padding tail of 0 through 31 bytes, and the caller's budget is
//! only a ceiling.

use crate::data_phase::PeerTestEvent;
use crate::handshake_spec::SSU2_NET_ID;
use crate::relay::relay_conn_ids;
use crate::wire::{
    address_data, chacha20_xor, create_nonce, datetime_block, header_mask, parse_address_data,
    peer_test_block, xor_header_masks, BlockParser, BlockType, Header, MessageType,
    SSU2_HEADER_LEN,
};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit};
use i2p_crypto::sign::verify_bytes_raw;
use std::fmt;
use std::net::SocketAddr;

/// The signature prologue prefixed to every PeerTest signed-data blob.
pub const PEER_TEST_VALIDATE: &[u8; 16] = b"PeerTestValidate";

/// The PeerTest status codes defined by the protocol.
pub const PEER_TEST_CODE_ACCEPT: u8 = 0;
pub const PEER_TEST_CODE_BOB_NO_CHARLIE_AVAILABLE: u8 = 2;
pub const PEER_TEST_CODE_CHARLIE_REASON_UNSPECIFIED: u8 = 64;
pub const PEER_TEST_CODE_CHARLIE_UNSUPPORTED_ADDRESS: u8 = 65;
pub const PEER_TEST_CODE_CHARLIE_SIGNATURE_FAILURE: u8 = 67;
pub const PEER_TEST_CODE_CHARLIE_ALICE_IS_UNKNOWN: u8 = 70;

// What follows builds and parses the signed data carried by PeerTest messages.

/// Builds the signed-data prefix, `ver || nonce BE || ts BE || asz ||
/// endpoint`, before any signature is appended.
pub fn peer_test_prefix(ver: u8, nonce: u32, ts_secs: u32, endpoint: &[u8]) -> Vec<u8> {
    let mut d = Vec::with_capacity(10 + endpoint.len());
    d.push(ver);
    d.extend_from_slice(&nonce.to_be_bytes());
    d.extend_from_slice(&ts_secs.to_be_bytes());
    d.push(endpoint.len() as u8);
    d.extend_from_slice(endpoint);
    d
}

/// Parses a signed-data blob, splitting its prefix from the 64-byte signature.
pub struct ParsedPeerTestSigned<'a> {
    pub ver: u8,
    pub nonce: u32,
    pub ts_secs: u32,
    pub endpoint: &'a [u8],
    pub signature: &'a [u8],
}

pub fn parse_peer_test_signed(signed: &[u8]) -> Option<ParsedPeerTestSigned<'_>> {
    if signed.len() < 10 {
        return None;
    }
    let asz = signed[9] as usize;
    if signed.len() < 10 + asz + 64 {
        return None;
    }
    Some(ParsedPeerTestSigned {
        ver: signed[0],
        nonce: u32::from_be_bytes(signed[1..5].try_into().unwrap()),
        ts_secs: u32::from_be_bytes(signed[5..9].try_into().unwrap()),
        endpoint: &signed[10..10 + asz],
        signature: &signed[10 + asz..],
    })
}

/// The coverage of Alice's signature in message 1: prologue || bhash || prefix.
pub fn peer_test_validate_data1(bhash: &[u8; 32], prefix: &[u8]) -> Vec<u8> {
    let mut d = Vec::with_capacity(16 + 32 + prefix.len());
    d.extend_from_slice(PEER_TEST_VALIDATE);
    d.extend_from_slice(bhash);
    d.extend_from_slice(prefix);
    d
}

/// The coverage of Charlie's signature in message 3, verified by Alice when
/// message 4 arrives: prologue || bhash || ahash || prefix.
pub fn peer_test_validate_data34(bhash: &[u8; 32], ahash: &[u8; 32], prefix: &[u8]) -> Vec<u8> {
    let mut d = Vec::with_capacity(16 + 64 + prefix.len());
    d.extend_from_slice(PEER_TEST_VALIDATE);
    d.extend_from_slice(bhash);
    d.extend_from_slice(ahash);
    d.extend_from_slice(prefix);
    d
}

// The decisions taken for messages 1 through 4 are gathered below.

/// Bob's response to PeerTest message 1.
#[derive(Debug)]
pub enum BobMsg1Outcome {
    /// The request is forwarded to Charlie, with Alice's router hash and her
    /// signed data verbatim in message 2.
    Forward { msg2_block: Vec<u8> },
    /// No Charlie session is available, so an error message 4 with a zero hash
    /// travels straight back to Alice.
    Reject { msg4_block: Vec<u8> },
}

pub fn bob_decide_msg1(
    ev: &PeerTestEvent,
    alice_hash: &[u8; 32],
    has_charlie: bool,
) -> BobMsg1Outcome {
    if has_charlie {
        BobMsg1Outcome::Forward {
            msg2_block: peer_test_block(2, PEER_TEST_CODE_ACCEPT, Some(alice_hash), &ev.data),
        }
    } else {
        BobMsg1Outcome::Reject {
            msg4_block: peer_test_block(
                4,
                PEER_TEST_CODE_BOB_NO_CHARLIE_AVAILABLE,
                Some(&[0u8; 32]),
                &ev.data,
            ),
        }
    }
}

/// Charlie's decision on PeerTest message 2.
#[derive(Debug)]
pub struct Msg2Decision {
    pub code: u8,
    pub nonce: u32,
    /// The `ver..endpoint` portion extracted from Alice's signed data.
    pub prefix: Vec<u8>,
    /// Alice's claimed endpoint, present when the request is accepted.
    pub endpoint: Option<SocketAddr>,
}

pub fn charlie_decide_msg2(
    ev: &PeerTestEvent,
    bob_hash: &[u8; 32],
    alice_vk: Option<&[u8; 32]>,
    addr_supported: bool,
    already_connected: bool,
) -> Msg2Decision {
    charlie_decide_msg2_with_policy(
        ev,
        bob_hash,
        alice_vk,
        addr_supported,
        already_connected,
        true,
    )
}

/// Like [`charlie_decide_msg2`], with an explicit `check_reserved` toggle for
/// loopback-only transport integration tests. Production callers must use
/// [`charlie_decide_msg2`] (`check_reserved = true`).
pub fn charlie_decide_msg2_with_policy(
    ev: &PeerTestEvent,
    bob_hash: &[u8; 32],
    alice_vk: Option<&[u8; 32]>,
    addr_supported: bool,
    already_connected: bool,
    check_reserved: bool,
) -> Msg2Decision {
    // The event data is Alice's signed data, laid out as ver, nonce, ts, asz, endpoint, and signature.
    let Some(signed) = parse_peer_test_signed(&ev.data) else {
        return Msg2Decision {
            code: PEER_TEST_CODE_CHARLIE_REASON_UNSPECIFIED,
            nonce: 0,
            prefix: Vec::new(),
            endpoint: None,
        };
    };
    let prefix = ev.data[..10 + signed.endpoint.len()].to_vec();
    let Some(vk) = alice_vk else {
        return Msg2Decision {
            code: PEER_TEST_CODE_CHARLIE_ALICE_IS_UNKNOWN,
            nonce: signed.nonce,
            prefix,
            endpoint: None,
        };
    };
    // The signature covers prologue || bhash || (ver..endpoint), with no ahash included.
    let covered = peer_test_validate_data1(bob_hash, &prefix);
    if !verify_bytes_raw(vk, &covered, signed.signature) {
        return Msg2Decision {
            code: PEER_TEST_CODE_CHARLIE_SIGNATURE_FAILURE,
            nonce: signed.nonce,
            prefix,
            endpoint: None,
        };
    }
    if already_connected {
        return Msg2Decision {
            code: 68, // The code names the CharlieAliceIsAlreadyConnected condition.
            nonce: signed.nonce,
            prefix,
            endpoint: None,
        };
    }
    let Some(ep) = parse_address_data(signed.endpoint).map(i2p_core::net::canonical_sockaddr)
    else {
        return Msg2Decision {
            code: PEER_TEST_CODE_CHARLIE_UNSUPPORTED_ADDRESS,
            nonce: signed.nonce,
            prefix,
            endpoint: None,
        };
    };
    let reserved = check_reserved && i2p_core::net::is_reserved_range(&ep);
    if ep.ip().is_unspecified() || ep.port() == 0 || !addr_supported || reserved {
        return Msg2Decision {
            code: PEER_TEST_CODE_CHARLIE_UNSUPPORTED_ADDRESS,
            nonce: signed.nonce,
            prefix,
            endpoint: None,
        };
    }
    Msg2Decision {
        code: PEER_TEST_CODE_ACCEPT,
        nonce: signed.nonce,
        prefix,
        endpoint: Some(ep),
    }
}

/// Builds Charlie's message 3 block, the prefix followed by his signature
/// and carrying the decision code; the caller signs the coverage built by
/// [`peer_test_validate_data34`].
pub fn charlie_msg3_block(decision: &Msg2Decision, charlie_sig: &[u8]) -> Vec<u8> {
    let mut signed_data = decision.prefix.clone();
    signed_data.extend_from_slice(charlie_sig);
    peer_test_block(3, decision.code, None, &signed_data)
}

/// Bob forwards message 3 to Alice as message 4, adding Charlie's router
/// hash; `None` is returned when no live Alice session exists for the nonce.
pub fn bob_msg4_block(
    ev: &PeerTestEvent,
    charlie_hash: &[u8; 32],
    alice_alive: bool,
) -> Option<Vec<u8>> {
    if !alice_alive {
        return None;
    }
    Some(peer_test_block(4, ev.code, Some(charlie_hash), &ev.data))
}

/// Alice's decision on PeerTest message 4.
#[derive(Debug)]
pub struct Msg4Decision {
    /// A code of 0 means accepted; any other value is the error code from Bob or Charlie.
    pub code: u8,
    /// Alice's endpoint, echoed back when the response is accepted and well-formed.
    pub endpoint: Option<SocketAddr>,
}

pub fn alice_decide_msg4(
    ev: &PeerTestEvent,
    bob_hash: &[u8; 32],
    own_hash: &[u8; 32],
    charlie_vk: Option<&[u8; 32]>,
) -> Msg4Decision {
    if ev.code != PEER_TEST_CODE_ACCEPT {
        return Msg4Decision {
            code: ev.code,
            endpoint: None,
        };
    }
    let Some(signed) = parse_peer_test_signed(&ev.data) else {
        return Msg4Decision {
            code: PEER_TEST_CODE_CHARLIE_REASON_UNSPECIFIED,
            endpoint: None,
        };
    };
    let Some(vk) = charlie_vk else {
        return Msg4Decision {
            code: PEER_TEST_CODE_CHARLIE_ALICE_IS_UNKNOWN,
            endpoint: None,
        };
    };
    let prefix = ev.data[..10 + signed.endpoint.len()].to_vec();
    let covered = peer_test_validate_data34(bob_hash, own_hash, &prefix);
    if !verify_bytes_raw(vk, &covered, signed.signature) {
        return Msg4Decision {
            code: PEER_TEST_CODE_CHARLIE_SIGNATURE_FAILURE,
            endpoint: None,
        };
    }
    Msg4Decision {
        code: PEER_TEST_CODE_ACCEPT,
        endpoint: parse_address_data(signed.endpoint),
    }
}

// The out-of-session messages 5 through 7 are framed and parsed below.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerTestError {
    TooShort,
    WrongType,
    BadAead,
    BlockFraming,
    NoPeerTestBlock,
}

impl fmt::Display for PeerTestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort => write!(f, "SSU2 peer test message too short"),
            Self::WrongType => write!(f, "SSU2 unexpected peer test message type"),
            Self::BadAead => write!(f, "SSU2 peer test AEAD verification failed"),
            Self::BlockFraming => write!(f, "SSU2 peer test malformed block framing"),
            Self::NoPeerTestBlock => write!(f, "SSU2 peer test message without a PeerTest block"),
        }
    }
}

impl std::error::Error for PeerTestError {}

/// A decoded out-of-session PeerTest message, one of messages 5 through 7.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerTestWireMsg {
    pub source_conn: u64,
    pub packet_num: u32,
    pub now_secs: u32,
    /// The Address block, present in messages 6 and 7.
    pub address: Option<SocketAddr>,
    pub event: PeerTestEvent,
}

/// Builds an out-of-session PeerTest datagram, encrypted and header-masked
/// with the receiver's intro key, with the headerX source connID written in
/// host order. The `padding_to` argument is only the plaintext budget
/// ceiling: the actual Padding block is a small tail of 0 through 31 bytes
/// derived from `packet_num`, so an out-of-session datagram never fills the
/// path MTU.
#[allow(clippy::too_many_arguments)] // The parameters correspond one for one to the protocol call they mirror.
pub fn build_peer_test_message(
    peer_intro: &[u8; 32],
    dest_conn: u64,
    source_conn: u64,
    packet_num: u32,
    now_ms: u64,
    msg: u8,
    address: Option<SocketAddr>,
    signed_data: &[u8],
    padding_to: usize,
) -> Vec<u8> {
    let header = Header::new(
        dest_conn,
        packet_num,
        MessageType::PeerTest,
        [2, SSU2_NET_ID, 0],
    );
    let mut payload = Vec::new();
    payload.extend_from_slice(&datetime_block(now_ms));
    if let Some(addr) = address {
        let ad = address_data(addr);
        payload.push(BlockType::Address as u8);
        payload.extend_from_slice(&(ad.len() as u16).to_be_bytes());
        payload.extend_from_slice(&ad);
    }
    payload.extend_from_slice(&peer_test_block(
        msg,
        PEER_TEST_CODE_ACCEPT,
        None,
        signed_data,
    ));
    // The Padding block is only a small tail of 0 through 31 bytes, never a
    // fill to the full MTU; because `packet_num` is random in production, it
    // also supplies the padding length without another source of randomness.
    if payload.len() + 3 <= padding_to {
        let zeros = ((packet_num as usize) & 0x1F).min(padding_to - payload.len() - 3);
        payload.push(BlockType::Padding as u8);
        payload.extend_from_slice(&(zeros as u16).to_be_bytes());
        payload.extend(std::iter::repeat_n(0u8, zeros));
    }
    // A final size check: because this datagram carries an extra 16-byte headerX,
    // the caller's plaintext budget must already exclude it, and the serialized
    // packet must stay within what it promised.
    debug_assert!(
        payload.len() <= padding_to,
        "a PeerTest payload must fit the out-of-session budget"
    );
    // The header mask reads the last 24 ciphertext bytes, namely the 16-byte
    // AEAD tag and 8 payload bytes, so the plaintext must never be shorter than
    // 8 bytes.
    debug_assert!(payload.len() + 16 >= 24);

    let mut headerx = [0u8; 16];
    headerx[..8].copy_from_slice(&source_conn.to_le_bytes()); // The connID is written in host order, matching the htobuf64 convention.
    let nonce = create_nonce(packet_num as u64);
    let cipher = ChaCha20Poly1305::new((peer_intro).into());
    let mut aad = Vec::with_capacity(32);
    aad.extend_from_slice(&header.encode());
    aad.extend_from_slice(&headerx);
    let enc = cipher
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: &payload,
                aad: &aad,
            },
        )
        .expect("valid ChaCha20Poly1305 input");

    let m0 = header_mask(
        peer_intro,
        &enc[enc.len() - 24..enc.len() - 12].try_into().unwrap(),
    );
    let m1 = header_mask(peer_intro, &enc[enc.len() - 12..].try_into().unwrap());
    let masked = header.masked(&m0, &m1);
    let mut hx_out = headerx;
    chacha20_xor(peer_intro, &[0u8; 12], &mut hx_out);

    let mut datagram = Vec::with_capacity(16 + 16 + enc.len());
    datagram.extend_from_slice(&masked.encode());
    datagram.extend_from_slice(&hx_out);
    datagram.extend_from_slice(&enc);
    datagram
}

/// Decodes an out-of-session PeerTest datagram with our intro key.
pub fn parse_peer_test_message(
    own_intro: &[u8; 32],
    datagram: &[u8],
) -> Result<PeerTestWireMsg, PeerTestError> {
    if datagram.len() < 48 {
        return Err(PeerTestError::TooShort);
    }
    let m0 = header_mask(
        own_intro,
        &datagram[datagram.len() - 24..datagram.len() - 12]
            .try_into()
            .unwrap(),
    );
    let m1 = header_mask(
        own_intro,
        &datagram[datagram.len() - 12..].try_into().unwrap(),
    );
    let mut header_bytes = [0u8; SSU2_HEADER_LEN];
    header_bytes.copy_from_slice(&datagram[..SSU2_HEADER_LEN]);
    xor_header_masks(&mut header_bytes, &m0, &m1);
    let header = Header::decode(&header_bytes).ok_or(PeerTestError::WrongType)?;
    if header.ty != MessageType::PeerTest as u8 {
        return Err(PeerTestError::WrongType);
    }

    let mut headerx = [0u8; 16];
    headerx.copy_from_slice(&datagram[16..32]);
    chacha20_xor(own_intro, &[0u8; 12], &mut headerx);
    let source_conn = u64::from_le_bytes(headerx[..8].try_into().unwrap());

    let mut aad = Vec::with_capacity(32);
    aad.extend_from_slice(&header_bytes);
    aad.extend_from_slice(&headerx);
    let cipher = ChaCha20Poly1305::new((own_intro).into());
    let nonce = create_nonce(header.packet_num as u64);
    let plain = cipher
        .decrypt(
            (&nonce).into(),
            Payload {
                msg: &datagram[32..],
                aad: &aad,
            },
        )
        .map_err(|_| PeerTestError::BadAead)?;

    let mut now_secs = None;
    let mut address = None;
    let mut event = None;
    for block in BlockParser::new(&plain) {
        let block = block.map_err(|_| PeerTestError::BlockFraming)?;
        match block.block_type() {
            Some(BlockType::DateTime) if block.data.len() == 4 => {
                now_secs = Some(u32::from_be_bytes(block.data.try_into().unwrap()));
            }
            Some(BlockType::Address) => address = parse_address_data(block.data),
            Some(BlockType::PeerTest) if block.data.len() >= 3 => {
                // Messages 5 through 7 carry no router hash in their PeerTest block.
                event = Some(PeerTestEvent {
                    msg: block.data[0],
                    code: block.data[1],
                    router_hash: None,
                    data: block.data[3..].to_vec(),
                });
            }
            _ => {}
        }
    }
    Ok(PeerTestWireMsg {
        source_conn,
        packet_num: header.packet_num,
        now_secs: now_secs.unwrap_or(0),
        address,
        event: event.ok_or(PeerTestError::NoPeerTestBlock)?,
    })
}

/// A decoded HolePunch datagram sent from Charlie to Alice, whose
/// RelayResponse block carries the token Alice must present when she opens
/// the direct session to Charlie after an introduction.
#[derive(Clone, Debug)]
pub struct HolePunchWireMsg {
    /// The unmasked header connID, which is Alice's introduced link key and
    /// equals `relay_conn_ids(nonce).0`.
    pub conn_id: u64,
    /// Charlie's source connID, taken from the headerX field for diagnostics.
    pub source_conn: u64,
    pub packet_num: u32,
    pub now_secs: u32,
    /// The Address block when present, holding Alice's endpoint as Charlie sees it.
    pub address: Option<SocketAddr>,
    /// The RelayResponse block, carrying the code, nonce, Charlie's endpoint, and the token.
    pub response: crate::data_phase::RelayResponseEvent,
}

/// Decodes an out-of-session HolePunch datagram with our intro key, in the
/// same framing as the out-of-session PeerTest messages but carrying a
/// RelayResponse block.
pub fn parse_hole_punch(
    own_intro: &[u8; 32],
    datagram: &[u8],
) -> Result<HolePunchWireMsg, PeerTestError> {
    if datagram.len() < 48 {
        return Err(PeerTestError::TooShort);
    }
    let m0 = header_mask(
        own_intro,
        &datagram[datagram.len() - 24..datagram.len() - 12]
            .try_into()
            .unwrap(),
    );
    let m1 = header_mask(
        own_intro,
        &datagram[datagram.len() - 12..].try_into().unwrap(),
    );
    let mut header_bytes = [0u8; SSU2_HEADER_LEN];
    header_bytes.copy_from_slice(&datagram[..SSU2_HEADER_LEN]);
    xor_header_masks(&mut header_bytes, &m0, &m1);
    let header = Header::decode(&header_bytes).ok_or(PeerTestError::WrongType)?;
    if header.ty != MessageType::HolePunch as u8 {
        return Err(PeerTestError::WrongType);
    }
    let conn_id = u64::from_le_bytes(header_bytes[..8].try_into().unwrap());

    let mut headerx = [0u8; 16];
    headerx.copy_from_slice(&datagram[16..32]);
    chacha20_xor(own_intro, &[0u8; 12], &mut headerx);
    let source_conn = u64::from_le_bytes(headerx[..8].try_into().unwrap());

    let mut aad = Vec::with_capacity(32);
    aad.extend_from_slice(&header_bytes);
    aad.extend_from_slice(&headerx);
    let cipher = ChaCha20Poly1305::new((own_intro).into());
    let nonce = create_nonce(header.packet_num as u64);
    let plain = cipher
        .decrypt(
            (&nonce).into(),
            Payload {
                msg: &datagram[32..],
                aad: &aad,
            },
        )
        .map_err(|_| PeerTestError::BadAead)?;

    struct Handler {
        secs: Option<u32>,
        addr: Option<SocketAddr>,
        resp: Option<crate::data_phase::RelayResponseEvent>,
    }
    impl crate::data_phase::PayloadHandler for Handler {
        fn on_datetime(&mut self, secs: u32) {
            self.secs = Some(secs);
        }
        fn on_address(&mut self, addr: SocketAddr) {
            self.addr = Some(addr);
        }
        fn on_relay(&mut self, event: &crate::data_phase::RelayEvent) {
            if let crate::data_phase::RelayEvent::Response(r) = event {
                self.resp = Some(r.clone());
            }
        }
    }
    let mut h = Handler {
        secs: None,
        addr: None,
        resp: None,
    };
    crate::data_phase::process_payload(&plain, &mut h).map_err(|_| PeerTestError::BlockFraming)?;
    Ok(HolePunchWireMsg {
        conn_id,
        source_conn,
        packet_num: header.packet_num,
        now_secs: h.secs.unwrap_or(0),
        address: h.addr,
        response: h.resp.ok_or(PeerTestError::NoPeerTestBlock)?,
    })
}

/// One party's out-of-session PeerTest state for messages 5 through 7. All
/// randomness, such as packet numbers, is controlled by the caller, and
/// resend timers are policy and likewise left to the caller.
#[derive(Debug)]
pub struct PeerTestSession {
    pub source_conn: u64,
    pub dest_conn: u64,
    own_intro: [u8; 32],
    peer_intro: [u8; 32],
    signed_data: Vec<u8>,
    pub msg_received: u8,
    /// The endpoint taken from the peer's Address block in messages 6 and 7.
    pub our_endpoint: Option<SocketAddr>,
    /// Where the last message came from, used for the Address blocks in messages 6 and 7.
    pub remote_endpoint: Option<SocketAddr>,
    next_packet_num: u32,
}

impl PeerTestSession {
    /// The `is_alice` flag chooses the connIDs: Alice's source is
    /// htobe64(nonce||nonce) and her destination is its complement, while
    /// Charlie mirrors those values in message 2.
    pub fn new(
        nonce: u32,
        own_intro: [u8; 32],
        peer_intro: [u8; 32],
        signed_data: Vec<u8>,
        is_alice: bool,
    ) -> Self {
        let (a, b) = relay_conn_ids(nonce);
        let (source_conn, dest_conn) = if is_alice { (a, b) } else { (b, a) };
        Self {
            source_conn,
            dest_conn,
            own_intro,
            peer_intro,
            signed_data,
            msg_received: 0,
            our_endpoint: None,
            remote_endpoint: None,
            next_packet_num: 1,
        }
    }

    /// Builds the next out-of-session message: 5 for Charlie, and 6 or 7 for
    /// Alice, the latter two including an Address block that holds the remote
    /// endpoint as we see it.
    pub fn build(&mut self, msg: u8, now_ms: u64, padding_to: usize) -> Vec<u8> {
        let packet_num = self.next_packet_num;
        self.next_packet_num += 1;
        let address = if msg == 6 || msg == 7 {
            self.remote_endpoint
        } else {
            None
        };
        build_peer_test_message(
            &self.peer_intro,
            self.dest_conn,
            self.source_conn,
            packet_num,
            now_ms,
            msg,
            address,
            &self.signed_data,
            padding_to,
        )
    }

    /// Handles an incoming out-of-session message and returns the reply to
    /// send, if any. The `src` argument is the packet source endpoint, which is
    /// recorded as the remote endpoint.
    pub fn handle(
        &mut self,
        datagram: &[u8],
        src: SocketAddr,
        now_ms: u64,
        padding_to: usize,
    ) -> Result<Option<Vec<u8>>, PeerTestError> {
        let m = parse_peer_test_message(&self.own_intro, datagram)?;
        let ev = m.event;
        self.remote_endpoint = Some(src);
        self.our_endpoint = m.address;
        if ev.msg <= self.msg_received {
            return Ok(None); // A duplicate or out-of-order message is ignored here.
        }
        let reply = match ev.msg {
            5 => {
                // The source connID must equal htobe64((nonce << 32) | nonce).
                let Some(nonce) = ev.data.get(1..5) else {
                    return Ok(None);
                };
                let nonce = u32::from_be_bytes(nonce.try_into().unwrap());
                if relay_conn_ids(nonce).0 != self.source_conn {
                    return Ok(None); // A nonce mismatch ends the exchange quietly.
                }
                Some(self.build(6, now_ms, padding_to))
            }
            6 => Some(self.build(7, now_ms, padding_to)),
            7 => None,
            _ => return Ok(None),
        };
        self.msg_received = ev.msg;
        Ok(reply)
    }
}

#[cfg(test)]
mod tests;
