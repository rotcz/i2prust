//! This module implements an ECIES-X25519-AEAD-Ratchet session: Existing
//! Session messages and the DH (NextKey) ratchet laid over the NS and NSR
//! handshake.
//!
//! It gathers the building blocks: [`crate::ratchet_handshake`] for the
//! handshake, [`crate::ratchet`] chains for Existing Session messages and
//! [`crate::ratchet_payload`] for the payload blocks themselves.
//!
//! The send-side ratchet follows the reference behaviour closely:
//!
//! - A new DH ratchet begins when the outbound tag set reaches the published
//!   threshold of 8192 tags, [`RATCHET_TRIGGER_INDEX`], provided no forward
//!   key is already pending.
//! - `NextKey` blocks are attached to outgoing payloads, the reverse key
//!   first and the forward key after it, both ahead of any trailing padding;
//!   they are repeated on every message until the exchange completes.
//! - A forward key may carry a fresh key pair or stand alone as a request for
//!   a reverse key (`request_reverse` is set on the first key and on reused
//!   keys). A reverse key carries a key when one was generated for the
//!   response; otherwise it acknowledges with `key_id - 1`, as the wire
//!   convention prescribes.
//! - Once a ratchet completes, the previous inbound tag set stays active for
//!   a while, so that late messages sent on the old tag set can still arrive.
//!
//! Timers, retransmissions, session storage and garlic clove assembly live
//! one layer above this module.

use anyhow::{anyhow, Result};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

use crate::ratchet::{
    dh_ratchet, send_tag_set_id, DhRatchets, ForwardKeyOutcome, InboundSession, OutboundSession,
    ReceiveRatchet, SendRatchet, TagWindowEvent, MAX_NEXT_KEY_ID, RECV_LOOKAHEAD_AFTER_RATCHET,
    RECV_LOOKAHEAD_BASE,
};
use crate::ratchet_handshake::{EstablishedRatchets, NewSessionReply};
use crate::ratchet_payload::{
    append_padding_block, encode_blocks, parse_blocks, NextKey, PayloadBlock,
};

/// This is the receiver look-ahead window for the first tag set; it grows with the
/// authenticated index, while a set created by a DH ratchet begins at
/// [`RECV_LOOKAHEAD_AFTER_RATCHET`].
pub const RECV_LOOKAHEAD: usize = RECV_LOOKAHEAD_BASE;
/// This is the outbound tag index at which a DH ratchet begins: the
/// published value is 8192, the number of tags after which a new tag set
/// is requested. The earlier figure of 4096 was only the specification's
/// *suggested* minimum, not the reference behaviour.
pub const RATCHET_TRIGGER_INDEX: u32 = 8192;
/// This is the regular interval, in milliseconds, at which an Ack request
/// is sent.
pub const ACK_REQUEST_INTERVAL_MS: u64 = 33_000;
/// This is the delay, in milliseconds, before an unconfirmed Ack request
/// is retried; the lease set confirmation timeout serves as that
/// threshold.
pub const ACK_REQUEST_RETRY_MS: u64 = 4_000;
/// The number of unanswered Ack requests after which the caller should
/// restart the session; the published constant allows three attempts.
pub const ACK_REQUEST_MAX_NUM_ATTEMPTS: u32 = 3;
/// This is how long, in seconds, the previous inbound tag set remains
/// alive after a rekey.
pub const PREVIOUS_TAGSET_EXPIRATION_SECS: u64 = 180;
/// This is the inactivity, in seconds, after which a session may be
/// restarted.
pub const INACTIVITY_TIMEOUT_SECS: u64 = 90;
/// This is the minimum age, in seconds, a session must reach before a
/// restart is allowed.
pub const RESTART_TIMEOUT_SECS: u64 = 120;
/// This is the receive-idle time, in seconds, after which an established
/// session expires.
pub const RECEIVE_EXPIRATION_TIMEOUT_SECS: u64 = 600;
/// This is the send-idle time, in seconds, after which an established
/// session expires.
pub const SEND_EXPIRATION_TIMEOUT_SECS: u64 = 480;
/// This is the optimal payload size used for padding decisions: 1912
/// bytes, the width of two tunnel messages once their headers are set
/// aside. Payloads within 0 to 3 bytes of it receive no padding.
pub const OPTIMAL_PAYLOAD_SIZE: usize = 1912;
/// This is the send inactivity, in milliseconds, after which even an
/// empty payload may carry padding; the published value is 5 s.
pub const SEND_INACTIVITY_TIMEOUT_MS: u64 = 5_000;

/// The reference padding rule: `0` when the payload lies within 0 to 3 bytes
/// of [`OPTIMAL_PAYLOAD_SIZE`], and otherwise 1 to 16 random data bytes,
/// capped against the remaining head-room so that the payload, its 3-byte
/// block header and the padding do not overshoot the optimal size; payloads
/// already above the optimal size still receive 1 to 16 bytes.
fn next_padding_size(payload_len: usize, rng: &mut impl rand::Rng) -> usize {
    use rand::RngExt;
    let delta = OPTIMAL_PAYLOAD_SIZE as isize - payload_len as isize;
    if !(0..=3).contains(&delta) {
        let mut size = rng.random_range(0u32..16) as isize;
        if delta > 3 {
            let d = delta - 3;
            if size >= d {
                size %= d;
            }
        }
        (size + 1) as usize
    } else {
        0
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn new_keypair() -> (StaticSecret, [u8; 32]) {
    let secret = StaticSecret::random();
    let public = PublicKey::from(&secret).to_bytes();
    (secret, public)
}

/// Performs the Diffie-Hellman step for the reverse key of the NextKey
/// exchange.
///
/// The reverse key **comes from the peer**, so it may be a low-order
/// Curve25519 point whose "shared secret" is public knowledge; feeding such
/// a value into `dh_ratchet` would hand the peer our outgoing chain. The DH
/// therefore rejects the all-zero result exactly as the forward path does,
/// following the `DH()` semantics of Noise and
/// `crate::noise::x25519_agree_checked`.
fn reverse_key_shared(our_key: &StaticSecret, remote: &[u8; 32]) -> Result<[u8; 32]> {
    crate::noise::x25519_agree_checked(our_key, &PublicKey::from(*remote))
        .ok_or_else(|| anyhow!("reverse key yields a degenerate shared secret"))
}

/// Represents a live ECIES session with one peer, held after the
/// handshake.
pub struct RatchetSession {
    send: OutboundSession,
    recv: InboundSession,
    /// This is the `nextRootKey` of the current outbound tag set.
    send_root_next: [u8; 32],
    /// This is the `nextRootKey` of the current inbound tag set.
    recv_root_next: [u8; 32],
    /// This is the outbound tag set ID, which stays 0 until the first DH
    /// ratchet completes.
    send_tag_set_id: u16,
    /// This is the inbound tag set ID, which stays 0 until the first rekey is
    /// received.
    recv_tag_set_id: u16,

    /// This tracks the progress of the outbound ratchet while a NextKey
    /// exchange is in flight.
    send_ratchet: Option<SendRatchet>,
    send_ratchet_key: Option<StaticSecret>,
    send_ratchet_public: Option<[u8; 32]>,
    /// This is the far end's current ratchet key, retained across reuse
    /// rounds.
    send_ratchet_remote: [u8; 32],
    /// True when we still owe a forward-key block on outgoing messages.
    send_forward_key: bool,

    /// This holds the inbound ratchet state, including our key for the next
    /// reverse response.
    recv_ratchet: ReceiveRatchet,
    recv_ratchet_key: Option<StaticSecret>,
    recv_ratchet_remote: [u8; 32],
    /// True when we still owe a reverse-key block on outgoing messages.
    send_reverse_key: bool,

    /// This holds the previous inbound tag sets kept to overlap a rekey, each
    /// a `(tag set ID, session)` pair.
    old_recv: Vec<(u16, InboundSession)>,
    /// This records the time, in seconds, at which the previous inbound tag
    /// set was parked.
    old_recv_since: Option<u64>,

    /// This lists the inbound messages we owe an Ack for, recorded as
    /// `(receive tag set ID, index)`.
    pending_acks: Vec<(u16, u16)>,
    /// This is the outstanding Ack request, a message ID awaiting
    /// confirmation as `(tag set ID << 16) | index`; 0 means none.
    ack_request_msg_id: u32,
    /// This counts the Ack requests sent for the current exchange.
    ack_request_attempts: u32,
    /// This records the time of the last Ack request, in milliseconds,
    /// together with the interval override that governs the next one.
    ack_request_last_sent_ms: u64,
    ack_request_interval_ms: u64,
    /// This one-shot flag is set by callers, for instance when an ES
    /// LeaseSet2 update is pushed, so that the next `encrypt` attaches an
    /// `AckRequest` regardless of the regular interval.
    force_ack_request: bool,
    /// This records the last message ID confirmed by a peer Ack, for
    /// diagnostics and tests.
    last_confirmed_msg_id: Option<u32>,
    /// This records the ES index of the most recently decrypted message; the
    /// ratchet asks for decrypt cost *by index range*, so the value is kept for
    /// observation.
    last_decrypt_index: u16,
    /// This becomes true once the peer has sent a Termination block; the
    /// session is then dead, and the receive tag set expires with it.
    terminated: bool,
    /// This records the creation time and the last activity time of the
    /// session, in seconds.
    created_at: u64,
    last_activity: u64,
    /// This records the last time we sent on this session, for the send-idle
    /// expiration check.
    last_sent_at: u64,
    /// This collects tags of receive sets the session dropped on its own, as when a
    /// rekey retires the previous set; they are reported to the manager's global
    /// tag index on the next drain.
    retired_tags: Vec<[u8; 8]>,
}

impl Drop for RatchetSession {
    /// Wipes the root keys of both directions: the chain keys of the current tag
    /// sets are wiped by their own `Drop`, but the *next* root keys are held only
    /// here.
    fn drop(&mut self) {
        self.send_root_next.zeroize();
        self.recv_root_next.zeroize();
        self.send_ratchet_remote.zeroize();
        self.recv_ratchet_remote.zeroize();
    }
}

impl RatchetSession {
    /// Builds Alice's side after she has processed the New Session Reply.
    pub fn from_initiator(est: EstablishedRatchets) -> Self {
        Self::new(est.send, est.recv)
    }

    /// Builds Bob's side after he has sent the New Session Reply.
    pub fn from_responder(reply: NewSessionReply) -> Self {
        Self::new(reply.send, reply.recv)
    }

    /// Constructs a session from explicit per-direction ratchets, for advanced
    /// use.
    pub fn from_parts(send: DhRatchets, recv: DhRatchets) -> Self {
        Self::new(send, recv)
    }

    fn new(send: DhRatchets, recv: DhRatchets) -> Self {
        let send_root_next = send.next_root_key;
        let recv_root_next = recv.next_root_key;
        Self {
            send: send.outbound(),
            recv: recv.inbound(RECV_LOOKAHEAD),
            send_root_next,
            recv_root_next,
            send_tag_set_id: 0,
            recv_tag_set_id: 0,
            send_ratchet: None,
            send_ratchet_key: None,
            send_ratchet_public: None,
            send_ratchet_remote: [0u8; 32],
            send_forward_key: false,
            recv_ratchet: ReceiveRatchet::new(),
            recv_ratchet_key: None,
            recv_ratchet_remote: [0u8; 32],
            send_reverse_key: false,
            old_recv: Vec::new(),
            old_recv_since: None,
            pending_acks: Vec::new(),
            ack_request_msg_id: 0,
            ack_request_attempts: 0,
            ack_request_last_sent_ms: 0,
            ack_request_interval_ms: ACK_REQUEST_INTERVAL_MS,
            force_ack_request: false,
            last_confirmed_msg_id: None,
            last_decrypt_index: 0,
            terminated: false,
            created_at: now_secs(),
            last_activity: now_secs(),
            last_sent_at: now_secs(),
            retired_tags: Vec::new(),
        }
    }

    /// Returns whether the peer terminated the session by sending a
    /// Termination block.
    pub fn is_terminated(&self) -> bool {
        self.terminated
    }

    /// Returns the current outbound tag set ID, as used in ACK blocks and
    /// checked in tests.
    pub fn send_tag_set_id(&self) -> u16 {
        self.send_tag_set_id
    }

    /// Returns the current inbound tag set ID.
    pub fn recv_tag_set_id(&self) -> u16 {
        self.recv_tag_set_id
    }

    /// Returns the message number (N) that the next outgoing message will carry.
    pub fn send_index(&self) -> u32 {
        self.send.next_index()
    }

    /// Returns whether a NextKey exchange is currently in flight.
    pub fn ratcheting(&self) -> bool {
        self.send_forward_key || self.send_reverse_key
    }

    /// Returns whether the given tag belongs to an active inbound tag set of
    /// this session, current or previous.
    pub fn can_receive_tag(&self, tag: &[u8; 8]) -> bool {
        self.recv.has_tag(tag) || self.old_recv.iter().any(|(_, s)| s.has_tag(tag))
    }

    /// Returns the first tags of every active inbound tag set, offered for
    /// interop diagnostics: they are printed beside an inbound message whose
    /// tag is unknown, so the received tag can be compared with the expected
    /// sequence.
    pub fn expected_tags_sample(&self, limit_per_set: usize) -> Vec<[u8; 8]> {
        let mut out = self.recv.window_tags(limit_per_set);
        for (_, old) in &self.old_recv {
            out.extend(old.window_tags(limit_per_set));
        }
        out
    }

    /// Performs periodic maintenance at seconds resolution: a previous inbound
    /// tag set is expired 180 s after a rekey.
    pub fn tick(&mut self, now: u64) {
        if let Some(since) = self.old_recv_since {
            if now > since + PREVIOUS_TAGSET_EXPIRATION_SECS {
                self.retire_old_recv_sets();
                self.old_recv_since = None;
            }
        }
    }

    /// Drops every previous inbound tag set, remembering its still-receivable tags
    /// so that the manager's global index can forget them.
    fn retire_old_recv_sets(&mut self) {
        for (_, mut set) in std::mem::take(&mut self.old_recv) {
            let mut events = Vec::new();
            set.take_remaining_tags(&mut events);
            for ev in events {
                if let TagWindowEvent::Removed(tag) = ev {
                    self.retired_tags.push(tag);
                }
            }
        }
    }

    /// Moves the pending tag-window deltas of every receive set into `out`, so that
    /// the session manager can mirror them into its global tag index.
    pub(crate) fn drain_tag_events(&mut self, out: &mut Vec<TagWindowEvent>) {
        self.recv.drain_tag_events(out);
        for (_, set) in &mut self.old_recv {
            set.drain_tag_events(out);
        }
        for tag in self.retired_tags.drain(..) {
            out.push(TagWindowEvent::Removed(tag));
        }
    }

    /// Emits `Removed` for every tag this session can still receive: the session
    /// is going away, and the global index must forget all of them.
    pub(crate) fn take_remaining_tags(&mut self, out: &mut Vec<TagWindowEvent>) {
        self.recv.take_remaining_tags(out);
        for (_, set) in &mut self.old_recv {
            set.take_remaining_tags(out);
        }
        for tag in self.retired_tags.drain(..) {
            out.push(TagWindowEvent::Removed(tag));
        }
    }

    /// Returns whether the session may be restarted for inactivity: no
    /// activity for 90 s and a session at least 120 s old.
    pub fn is_inactive(&self, now: u64) -> bool {
        now > self.last_activity + INACTIVITY_TIMEOUT_SECS
            && now > self.created_at + RESTART_TIMEOUT_SECS
    }

    /// Returns whether the session has expired: it is dropped only when BOTH
    /// the receive side (600 s) and the send side (480 s) have gone idle, so
    /// it remains usable for up to 10 minutes. It used to be dropped after
    /// 90 s of inactivity, which orphaned the peer's still-running session.
    pub fn is_expired(&self, now: u64) -> bool {
        now > self.last_activity + RECEIVE_EXPIRATION_TIMEOUT_SECS
            && now > self.last_sent_at + SEND_EXPIRATION_TIMEOUT_SECS
    }

    /// This test hook ages the session by `secs` to simulate idle time.
    #[cfg(test)]
    pub(crate) fn test_age_by(&mut self, secs: u64) {
        self.created_at = self.created_at.saturating_sub(secs);
        self.last_activity = self.last_activity.saturating_sub(secs);
        self.last_sent_at = self.last_sent_at.saturating_sub(secs);
    }

    /// Returns whether the session is old enough that a fresh New Session
    /// from the peer replaces it: the current time must exceed the creation
    /// timestamp plus the restart timeout.
    pub fn can_be_restarted(&self, now: u64) -> bool {
        now > self.created_at + RESTART_TIMEOUT_SECS
    }

    /// Returns the number of unanswered Ack requests for the current
    /// exchange; once it passes [`ACK_REQUEST_MAX_NUM_ATTEMPTS`], the caller
    /// restarts the session.
    pub fn ack_request_attempts(&self) -> u32 {
        self.ack_request_attempts
    }

    /// Returns the message ID awaiting confirmation, when one is outstanding.
    pub fn ack_request_pending(&self) -> Option<u32> {
        (self.ack_request_msg_id != 0).then_some(self.ack_request_msg_id)
    }

    /// This records the last message ID confirmed by a peer Ack, for tests
    /// and diagnostics.
    pub fn last_confirmed_msg_id(&self) -> Option<u32> {
        self.last_confirmed_msg_id
    }

    /// Returns the message ID that the next outgoing `encrypt` call will
    /// carry, formed as `(send_tag_set_id << 16) | next_index`.
    pub fn next_send_msg_id(&self) -> u32 {
        ((self.send_tag_set_id as u32) << 16) | self.send.next_index()
    }

    /// Ensures that the next outgoing `encrypt` attaches an `AckRequest`, so
    /// the caller can confirm delivery; this is used when an updated LeaseSet2
    /// is pushed inside an Existing Session.
    pub fn force_next_ack_request(&mut self) {
        self.force_ack_request = true;
    }

    /// Overrides the Ack request interval, in milliseconds; 0 sends a request
    /// with every outgoing message, which is a convenience for tests.
    pub fn set_ack_request_interval(&mut self, ms: u64) {
        self.ack_request_interval_ms = ms;
    }

    /// This returns the pending NextKey blocks for outgoing payloads, in the
    /// wire order: reverse first, then forward, each repeated until the
    /// exchange completes.
    pub fn pending_next_key_blocks(&self) -> Vec<PayloadBlock> {
        let mut out = Vec::new();
        if self.send_reverse_key {
            out.push(PayloadBlock::NextKey(self.reverse_key_block()));
        }
        if self.send_forward_key {
            if let Some(block) = self.forward_key_block() {
                out.push(PayloadBlock::NextKey(block));
            }
        }
        out
    }

    fn forward_key_block(&self) -> Option<NextKey> {
        let sr = self.send_ratchet.as_ref()?;
        let key = if sr.new_key {
            Some(self.send_ratchet_public?)
        } else {
            None
        };
        // A reverse key is requested when no key is sent, and always on the very
        // first key.
        Some(NextKey {
            key_id: sr.key_id,
            key,
            reverse: false,
            request_reverse: !sr.new_key || sr.key_id == 0,
        })
    }

    fn reverse_key_block(&self) -> NextKey {
        let (key_id, key) = if self.recv_ratchet.new_key {
            // With a fresh key in hand, our own key id is offered and the key must be
            // available.
            match &self.recv_ratchet_key {
                Some(secret) => (
                    self.recv_ratchet.key_id,
                    Some(PublicKey::from(secret).to_bytes()),
                ),
                None => (self.recv_ratchet.key_id, None),
            }
        } else {
            // A reuse acknowledgement sends key_id - 1 with no key bytes, as the wire
            // convention prescribes.
            (self.recv_ratchet.key_id.saturating_sub(1), None)
        };
        NextKey {
            key_id,
            key,
            reverse: true,
            request_reverse: false,
        }
    }

    /// Starts a DH ratchet, unless one is already in progress. It is called
    /// automatically near tag set exhaustion, and may also be called
    /// explicitly, for instance to rekey eagerly or from a test.
    pub fn start_ratchet(&mut self) {
        if self.send_forward_key {
            return;
        }
        let mut sr = self.send_ratchet.take().unwrap_or_default();
        let fresh = sr.prepare_next();
        if fresh {
            let (secret, public) = new_keypair();
            self.send_ratchet_key = Some(secret);
            self.send_ratchet_public = Some(public);
        }
        self.send_ratchet = Some(sr);
        self.send_forward_key = true;
    }

    /// Encrypts payload blocks into an Existing Session message. Pending Acks
    /// and Ack requests are attached in the protocol's block order: DateTime,
    /// LeaseSet, AckRequest, message blocks, Ack, NextKey, Padding; pending
    /// NextKey blocks are inserted before a trailing Padding block. The DH
    /// ratchet is possibly started after sending, so its block travels with the
    /// next message, as the reference behaviour has it.
    pub fn encrypt(&mut self, blocks: &[PayloadBlock]) -> Result<Vec<u8>> {
        let prev_sent_ms = self.last_sent_at.saturating_mul(1000);
        let now_ms = now_ms();
        self.last_sent_at = now_secs();
        // The message ID for this message is built from the tag set ID and the
        // index N: (tag set ID << 16) | N.
        let msg_id = ((self.send_tag_set_id as u32) << 16) | self.send.next_index();

        // The Ack request policy: a regular request every `ack_request_interval`,
        // an earlier retry while the previous request is still unconfirmed, or an
        // explicit one-shot request such as the one accompanying an ES
        // LeaseSet2. Message ID 0 means "none".
        let force = self.ack_request_interval_ms == 0 || self.force_ack_request;
        let due_regular = self.ack_request_msg_id == 0
            && now_ms >= self.ack_request_last_sent_ms + self.ack_request_interval_ms;
        let due_retry = self.ack_request_msg_id != 0
            && now_ms >= self.ack_request_last_sent_ms + ACK_REQUEST_RETRY_MS;
        let mut send_ack_request = false;
        if (force || due_regular || due_retry) && msg_id != 0 {
            self.force_ack_request = false;
            self.ack_request_msg_id = msg_id;
            self.ack_request_attempts = self.ack_request_attempts.saturating_add(1);
            self.ack_request_last_sent_ms = now_ms;
            send_ack_request = true;
        }

        let mut all: Vec<PayloadBlock> = blocks.to_vec();
        // An AckRequest block goes before the first garlic clove, after DateTime
        // and LeaseSet, and never after a trailing Padding block.
        if send_ack_request {
            let hint = all
                .iter()
                .position(|b| matches!(b, PayloadBlock::GarlicClove(_)))
                .unwrap_or(all.len());
            let pos = match all
                .iter()
                .rposition(|b| matches!(b, PayloadBlock::Padding(_)))
            {
                Some(p) => hint.min(p),
                None => hint,
            };
            all.insert(pos, PayloadBlock::AckRequest(0));
        }
        // An Ack block goes after the last garlic clove and before NextKey and
        // Padding.
        if !self.pending_acks.is_empty() {
            let acks: Vec<(u16, u16)> = std::mem::take(&mut self.pending_acks);
            tracing::debug!(acks = ?acks, "ratchet: attaching Ack block to outgoing ES");
            let hint = all
                .iter()
                .rposition(|b| matches!(b, PayloadBlock::GarlicClove(_)))
                .map(|p| p + 1)
                .unwrap_or(all.len());
            let pos = match all
                .iter()
                .rposition(|b| matches!(b, PayloadBlock::Padding(_)))
            {
                Some(p) => hint.min(p),
                None => hint,
            };
            all.insert(pos, PayloadBlock::Ack(acks));
        }

        let next_keys = self.pending_next_key_blocks();
        let pad_at = all
            .iter()
            .rposition(|b| matches!(b, PayloadBlock::Padding(_)));
        match pad_at {
            Some(pos) => {
                let tail = all.split_off(pos);
                all.extend(next_keys);
                all.extend(tail);
            }
            None => {
                all.extend(next_keys);
            }
        }
        let mut payload = encode_blocks(&all)?;
        // Automatic padding is placed as the last block, zero-filled and 1 to 16
        // data bytes long; it is emitted when there is payload, or after 5 s of
        // send inactivity, since a padding-only keep-alive frame is legal. A
        // caller-supplied Padding block, used by tests or custom padding
        // strategies, replaces the automatic one, because `encode_blocks` allows
        // only a single Padding block.
        let has_explicit_padding = all.iter().any(|b| matches!(b, PayloadBlock::Padding(_)));
        if !has_explicit_padding
            && (!payload.is_empty() || now_ms > prev_sent_ms + SEND_INACTIVITY_TIMEOUT_MS)
        {
            let size = next_padding_size(payload.len(), &mut rand::rng());
            if size > 0 {
                // The padding is appended to the encoded tail rather than cloned
                // into the block list and re-encoded with it.
                append_padding_block(&mut payload, size)?;
            }
        }
        let msg = self.send.encrypt_es(&payload)?;
        self.last_activity = now_secs();

        if self.send_index() >= RATCHET_TRIGGER_INDEX {
            self.start_ratchet();
        }
        Ok(msg)
    }

    /// Decrypts an Existing Session message, trying the current tag set first
    /// and the previous ones after it, then parses the payload and processes
    /// the blocks it embeds: NextKey (a rekey), Ack (a confirmation) and
    /// AckRequest (which queues an Ack).
    ///
    /// The cost is recorded in the process-wide metrics: a receive chain walked far
    /// ahead shows up as decrypt time in the high index buckets, which is what
    /// exposes.
    pub fn decrypt(&mut self, msg: &[u8]) -> Result<Vec<PayloadBlock>> {
        if !i2p_metrics::diag::is_enabled(i2p_metrics::DiagGroup::Crypto) {
            return self.decrypt_inner(msg);
        }
        let epoch = i2p_metrics::diag::active_epoch(i2p_metrics::DiagGroup::Crypto);
        let started = std::time::Instant::now();
        let result = self.decrypt_inner(msg);
        if let Some(_g) =
            i2p_metrics::diag::DiagWriteGuard::try_enter(i2p_metrics::DiagGroup::Crypto)
        {
            if i2p_metrics::diag::active_epoch(i2p_metrics::DiagGroup::Crypto) == epoch {
                let us = started.elapsed().as_micros() as u64;
                let m = &i2p_metrics::METRICS;
                m.ecies_decrypt.note_us(us);
                if result.is_ok() {
                    let idx = self.last_decrypt_index as usize;
                    let bucket = if idx <= 1 {
                        0
                    } else if idx <= 16 {
                        1
                    } else if idx <= 256 {
                        2
                    } else {
                        3
                    };
                    m.ecies_by_index[bucket].note_us(us);
                } else {
                    m.ecies_decrypt_failures.inc();
                }
            }
        }
        result
    }

    /// Decrypts on the tag set that actually owns the tag, sparing the current set
    /// a miss on every late message, and retires a previous set once its window is
    /// exhausted.
    fn decrypt_on_the_owning_set(&mut self, msg: &[u8]) -> Result<(Vec<u8>, u16, u16, bool)> {
        let mut tag = [0u8; 8];
        let tagged = msg.len() >= 24;
        if tagged {
            tag.copy_from_slice(&msg[..8]);
        }
        if tagged && self.recv.has_tag(&tag) {
            let (pt, n) = self.recv.decrypt_es_indexed(msg)?;
            return Ok((pt, n, self.recv_tag_set_id, true));
        }
        if tagged {
            if let Some(idx) = self
                .old_recv
                .iter()
                .position(|(_, set)| set.has_tag(&tag))
            {
                let (pt, n) = self.old_recv[idx].1.decrypt_es_indexed(msg)?;
                let id = self.old_recv[idx].0;
                // The previous tag set is kept until its tag window is exhausted or
                // `tick` times it out; dropping it on the first late message left every
                // other packet still in flight on the old tag set undecryptable.
                if self.old_recv[idx].1.window_len() == 0 {
                    let (_, mut set) = self.old_recv.remove(idx);
                    let mut events = Vec::new();
                    set.take_remaining_tags(&mut events);
                    for ev in events {
                        if let TagWindowEvent::Removed(t) = ev {
                            self.retired_tags.push(t);
                        }
                    }
                    if self.old_recv.is_empty() {
                        self.old_recv_since = None;
                    }
                }
                return Ok((pt, n, id, false));
            }
        }
        // Neither set claims the tag, whether because the frame is short or the
        // tag is unknown; the current set supplies the canonical error.
        let (pt, n) = self.recv.decrypt_es_indexed(msg)?;
        Ok((pt, n, self.recv_tag_set_id, true))
    }

    fn decrypt_inner(&mut self, msg: &[u8]) -> Result<Vec<PayloadBlock>> {        let (plaintext, index, tag_set_id, on_current) = self.decrypt_on_the_owning_set(msg)?;
        if on_current && self.send_reverse_key {
            // A message has arrived on the new tag set, which confirms the rekey.
            self.send_reverse_key = false;
        }
        self.last_decrypt_index = index;
        tracing::debug!(
            n = index,
            tag_set = tag_set_id,
            current = on_current,
            tag = %hex::encode(&msg[..8]),
            blocks = ?self_block_kinds(&plaintext),
            "ratchet: ES decrypted"
        );
        self.last_activity = now_secs();
        let blocks = parse_blocks(&plaintext)?;
        for b in &blocks {
            match b {
                PayloadBlock::NextKey(nk) => self.handle_next_key(nk)?,
                PayloadBlock::AckRequest(_) => {
                    // An Ack is queued for exactly this message, as the pair (receive tag set
                    // ID, index).
                    self.pending_acks.push((tag_set_id, index));
                }
                PayloadBlock::Ack(pairs) => {
                    for (tsid, n) in pairs {
                        let id = ((*tsid as u32) << 16) | (*n as u32);
                        if self.ack_request_msg_id != 0 && self.ack_request_msg_id == id {
                            self.ack_request_msg_id = 0;
                            self.ack_request_attempts = 0;
                        }
                        self.last_confirmed_msg_id = Some(id);
                    }
                }
                PayloadBlock::Termination { .. } => {
                    // On a Termination block the session is marked dead, the receive tag set
                    // expires and the manager removes the entry.
                    self.terminated = true;
                }
                _ => {}
            }
        }
        Ok(blocks)
    }

    /// Processes an incoming NextKey block.
    pub fn handle_next_key(&mut self, nk: &NextKey) -> Result<()> {
        // The specification bounds key ids to 0..=32767, and a larger id would
        // overflow the `2 * key_id + 1` tag set id.
        if nk.key_id > MAX_NEXT_KEY_ID {
            return Err(anyhow!("next key id {} out of range", nk.key_id));
        }
        if nk.reverse {
            self.handle_reverse_key(nk)
        } else {
            self.handle_forward_key(nk)
        }
    }

    /// Handles their new forward key, or their request that we provide a
    /// reverse key.
    fn handle_forward_key(&mut self, nk: &NextKey) -> Result<()> {
        let want_new_key = nk.request_reverse;
        let tag_set_id = match self.recv_ratchet.apply_forward(nk.key_id, want_new_key) {
            ForwardKeyOutcome::Applied(id) => id,
            ForwardKeyOutcome::Duplicate => return Ok(()),
            ForwardKeyOutcome::Rejected => {
                // A replayed or skipped key id is ignored: the block is passed
                // over, while the message's payload and the session state are kept.
                tracing::debug!(
                    key_id = nk.key_id,
                    "ratchet: forward key out of sequence, block ignored"
                );
                return Ok(());
            }
        };

        if want_new_key {
            let (secret, _public) = new_keypair();
            self.recv_ratchet_key = Some(secret);
        } else if self.recv_ratchet_key.is_none() {
            return Err(anyhow!("next key without our ratchet key"));
        }
        if let Some(remote) = nk.key {
            self.recv_ratchet_remote = remote;
        }
        let our_key = self
            .recv_ratchet_key
            .as_ref()
            .ok_or_else(|| anyhow!("missing ratchet key"))?;
        let mut shared =
            crate::noise::x25519_agree_checked(our_key, &PublicKey::from(self.recv_ratchet_remote))
                .ok_or_else(|| anyhow!("X25519 shared secret is all-zero (low-order point)"))?;

        let next = dh_ratchet(&self.recv_root_next, &shared);
        shared.zeroize();
        // The previous inbound tag set stays active for late messages sent on the
        // old tag set; only the immediately previous one is kept.
        if !self.old_recv.is_empty() {
            let (_, mut dropped) = self.old_recv.remove(0);
            let mut events = Vec::new();
            dropped.take_remaining_tags(&mut events);
            for ev in events {
                if let TagWindowEvent::Removed(t) = ev {
                    self.retired_tags.push(t);
                }
            }
        }
        let old_id = self.recv_tag_set_id;
        self.old_recv.push((
            old_id,
            std::mem::replace(
                &mut self.recv,
                next.inbound(RECV_LOOKAHEAD_AFTER_RATCHET),
            ),
        ));
        self.old_recv_since = Some(now_secs());
        self.recv_root_next = next.next_root_key;
        self.recv_tag_set_id = tag_set_id;
        self.send_reverse_key = true;
        Ok(())
    }

    /// Handles their reverse key, the response to our forward key.
    fn handle_reverse_key(&mut self, nk: &NextKey) -> Result<()> {
        if !self.send_forward_key {
            return Ok(());
        }
        let sr = match &self.send_ratchet {
            Some(sr) => sr,
            None => return Ok(()),
        };
        if !sr.matches_reverse(nk.key_id) {
            return Ok(()); // A key id other than the expected one is ignored.
        }
        if let Some(k) = nk.key {
            self.send_ratchet_remote = k;
        } else if self.send_ratchet_remote == [0u8; 32] {
            return Err(anyhow!("reverse key without key bytes and no stored key"));
        }
        let remote = self.send_ratchet_remote;
        let our_key = self
            .send_ratchet_key
            .as_ref()
            .ok_or_else(|| anyhow!("missing send ratchet key"))?;
        let mut shared = reverse_key_shared(our_key, &remote)?;

        let next = dh_ratchet(&self.send_root_next, &shared);
        shared.zeroize();
        self.send = next.outbound();
        self.send_root_next = next.next_root_key;
        self.send_tag_set_id = send_tag_set_id(sr.key_id, nk.key_id)
            .ok_or_else(|| anyhow!("tag set id overflow for key id {}", nk.key_id))?;
        self.send_forward_key = false;
        Ok(())
    }
}

/// A compact list of block kinds for interop diagnostics, with the order
/// preserved.
fn self_block_kinds(plaintext: &[u8]) -> Vec<&'static str> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 3 <= plaintext.len() {
        let k = match plaintext[off] {
            0 => "DateTime",
            1 => "SessionId",
            4 => "Termination",
            5 => "Options",
            6 => "PN",
            7 => "NextKey",
            8 => "Ack",
            9 => "AckReq",
            11 => "Garlic",
            254 => "Padding",
            _ => "Other",
        };
        out.push(k);
        let len = u16::from_be_bytes([plaintext[off + 1], plaintext[off + 2]]) as usize;
        off += 3 + len;
    }
    out
}

/// Builds a Padding block holding 0 to 15 random bytes, the default
/// strategy of the specification.
pub fn random_padding() -> PayloadBlock {
    let n = (rand::random::<u8>() % 16) as usize;
    PayloadBlock::Padding(vec![0u8; n])
}

/// Builds a DateTime block carrying the current Unix time, as a
/// convenience.
pub fn datetime_now() -> PayloadBlock {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);
    PayloadBlock::DateTime(now)
}


#[cfg(test)]
mod tests;
