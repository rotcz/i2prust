//! The SSU2 UDP transport driver, where the pure preparation of the handshake and
//! data phases (`handshake_spec`, `data_phase`) and the state machine of
//! `session_spec` are finally joined to `registry` and a real tokio UDP socket.
//!
//! The sixteen-byte spec header is read as the wire convention prescribes, and
//! every message, handshake and data alike, routes its connection identifier by
//! folding in `headerMask(own_intro, buf + len - 24)` with `connID ^=`, so the
//! mask keeps its quiet appointment with the tail of the datagram.
//!
//! The responder, Bob, weighs a SessionRequest by its token before any X25519 or
//! AEAD work begins (spec): the token is verified from the still unauthenticated
//! header, and a Retry challenge carries a stateless token, a keyed hash of the
//! peer's address over two rotating secrets, so a forged request costs neither a
//! curve operation nor a table write. The SessionCreated or Retry that follows
//! answers the request, long-lived Next Tokens of fifty-two minutes are promised in
//! the first data packet and kept in the endpoint-keyed table, and the session is
//! registered under the connID from the SessionRequest.
//!
//! The initiator, Alice, begins with a SessionRequest whose token is zero,
//! answers a Retry with a fresh ephemeral and a new SessionRequest, waits for
//! SessionCreated, and completes the exchange with SessionConfirmed carrying her
//! own signed RouterInfo, fragmented if the path demands it; her session is
//! registered under its own connID.
//!
//! Once established, `send()` emits DateTime, Ack and I2NP blocks through
//! `data_phase::send_data`, while inbound packets are decrypted, their fragments
//! set out again toward completeness, their Acks fed into the receive window, and
//! each finished I2NP frame decoded and handed to an mpsc channel.
//!
//! Handshake retransmission follows the intervals of spec section 3.5 with at
//! most five attempts, clock skew brings the session to an early termination,
//! and the termination handshake answers reason 0 with reason 1.
//!
//! All randomness -- ephemerals, connIDs, packet numbers and tokens -- is
//! generated locally, and the module remains transport-agnostic apart from the
//! socket itself.

use crate::data_phase::{AckRange, SSU2_MAX_NUM_FRAGMENTS};
use crate::registry::{unmask_conn_id, SessionRegistry};
use crate::session_spec::{SpecSession, SpecState};
use crate::uplink_mtu::UplinkMtuEstimator;
use crate::wire::{
    address_data, chacha20_xor, create_nonce, datetime_block, first_fragment_block,
    follow_on_fragment_block, header_mask, i2np_block, BlockType, Header, MessageType,
    SSU2_MAX_PACKET_SIZE,
};
use anyhow::{anyhow, Result};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit};
use i2p_i2np::msg::I2npMessage;
use rand::{Rng, TryRng};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Mutex};
use tokio::time::Instant;
use tracing::{debug, info, trace, warn};
use x25519_dalek::{PublicKey, StaticSecret};

/// The intervals of spec section 3.5 pace the handshake's repeated attempts:
/// the initiator sends `SessionRequest` or `SessionConfirmed` again after 1.25,
/// 2.5 and then 5 seconds, the responder repeats `SessionCreated` after 1, 2
/// and 4 seconds, and each later attempt keeps the last interval, bringing the
/// totals to 18.75 seconds and 15 seconds, both within the 20-second handshake
/// timeout.
const HANDSHAKE_RETRY_MS_INITIATOR: [u64; 5] = [1250, 2500, 5000, 5000, 5000];
const HANDSHAKE_RETRY_MS_RESPONDER: [u64; 5] = [1000, 2000, 4000, 4000, 4000];

/// The first retransmission interval on the initiator side, as fixed by spec
/// section 3.5; it is the measure by which the opening request waits before it
/// is sent again.
pub const HANDSHAKE_RETRANSMIT_INTERVAL: Duration = Duration::from_millis(HANDSHAKE_RETRY_MS_INITIATOR[0]);
/// Five attempts are granted to a handshake before the session is abandoned,
/// as though patience had a fixed and modest allowance.
pub const HANDSHAKE_MAX_ATTEMPTS: u32 = 5;

/// Returns the delay that precedes retransmission number `attempts + 1`,
/// choosing from the responder's table or the initiator's according to
/// `inbound` and holding to the final interval once the table is exhausted
/// (spec section 3.5).
fn handshake_retry_delay(inbound: bool, attempts: u32) -> Duration {
    let table = if inbound {
        &HANDSHAKE_RETRY_MS_RESPONDER
    } else {
        &HANDSHAKE_RETRY_MS_INITIATOR
    };
    let idx = (attempts as usize).min(table.len() - 1);
    Duration::from_millis(table[idx])
}
/// A Retry token lives for nine seconds, the published retry-token lifetime:
/// handed out in a Retry, it is meant only for the peer's immediate follow-up
/// SessionRequest, and after that brief window it is as good as forgotten.
pub const RETRY_TOKEN_EXPIRATION: Duration = Duration::from_secs(9);

/// The lifetime of a Next Token carried in a NewToken block is fifty-two
/// minutes, the published value: the token is advertised in `SessionCreated`
/// and may serve future sessions, and the value is shared with the
/// configuration defaults (`i2p_config::defaults`).
pub const NEXT_TOKEN_EXPIRATION: Duration =
    Duration::from_secs(i2p_config::defaults::DEFAULT_SSU2_TOKEN_MAX_AGE_SECS);

/// A token whose remaining lifetime falls within two seconds of expiry is
/// counted as already expired, the threshold kept as the published two-second
/// margin.
pub const TOKEN_EXPIRATION_THRESHOLD: Duration = Duration::from_secs(2);
/// The same [`TOKEN_EXPIRATION_THRESHOLD`] expressed in whole seconds, for
/// the arithmetic that crosses the wire.
pub const TOKEN_EXPIRATION_THRESHOLD_SECS: u64 = 2;
/// The default ceiling of 1500 bytes for the whole `SessionConfirmed` IP packet
/// ([`SSU2_MAX_PACKET_SIZE`]): the builder subtracts the address family's IP and
/// UDP headers from it to find its payload budget, so a confirmation carried in one
/// fragment lands exactly on the ceiling.
pub const CONFIRM_MTU_DEFAULT: usize = 1500;
/// The largest SSU2 data-datagram plaintext payload, 1440 bytes: from an MTU
/// of 1500 one takes the 20-byte IPv4 header, the 8-byte UDP header and 32
/// bytes of framing (a 16-byte SSU2 header and a 16-byte AEAD tag), leaving
/// what is recorded here as the ceiling for a data packet.
pub const MAX_DATA_PAYLOAD: usize = 1440;
/// Fifteen seconds of established-session silence is the keepalive cadence,
/// the interval at which a quiet session reminds its peer that it is still
/// there.
pub const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);

/// The cadence of the maintenance tick, which looks after RTO retransmission,
/// keepalives and cleanup. Prompt ACKs leave immediately on receipt, as the
/// processing path sends its quick acknowledgement without waiting for a tick,
/// so the tick need only cover timers. It once ran once per second -- the same
/// constant as the handshake retransmit gate -- which left RTO recovery and
/// queue draining with one-second granularity although `SSU2_MIN_RTO_MS` is
/// 100 ms; the present 100 ms matches that floor, while handshake
/// retransmission keeps its own one-second gate inside `tick`.
pub const MAINTENANCE_TICK_INTERVAL: Duration = Duration::from_millis(100);

/// The starting retransmission timeout for a data packet is 540 ms, and the
/// effective RTO grows linearly as `(numResends + 1) * RTO`, so each resend
/// lengthens the patience demanded of the next.
pub const DATA_RTO: Duration = Duration::from_millis(540);

/// At most five resends are allowed before the session is terminated with
/// reason 14, the published ceiling on a data packet's stubborn repetitions.
pub const MAX_DATA_RESENDS: u8 = 5;
/// An established session that has been idle for 165 seconds is terminated,
/// the published idle timeout; the value is live-tunable through [`Tuning`]
/// and shared with the configuration defaults (`i2p_config::defaults`).
pub const IDLE_TIMEOUT: Duration =
    Duration::from_secs(i2p_config::defaults::DEFAULT_SSU2_IDLE_TIMEOUT_SECS);

/// The deadline for a path validation is 72 seconds: at its expiry the cleanup
/// tick terminates the session with `NormalClose`. Spec section 5.4 is honoured
/// first -- an unanswered challenge is repeated on a doubling schedule and,
/// should the old path still carry authenticated traffic, the validation is
/// cancelled and the session continues -- and the timeout is live-tunable
/// through [`SpecUdp::set_path_challenge_timeout`].
pub const PATH_CHALLENGE_TIMEOUT: Duration = Duration::from_secs(72);

/// The protocol's 1280-byte minimum packet size, to which a session is reduced
/// while a path challenge remains unconfirmed, so that a challenged path is
/// asked only for the smallest datagram the protocol allows.
pub const SSU2_MIN_PACKET_SIZE: usize = 1280;

/// The default cap of 64 on sessions with a handshake in progress, a policy of our
/// own admission rather than a copied constant; a queue-based bound of 2500 entries
/// with a stop threshold of 500 would constrain the wrong thing, whereas this cap
/// keeps the pending table bounded. Inbound and outbound handshakes each receive
/// this budget, so a flood from a peer can never block our own dials, and the
/// default is shared with the configuration (`i2p_config::defaults`).
pub const HALF_OPEN_LIMIT_DEFAULT: usize = i2p_config::defaults::DEFAULT_SSU2_HALF_OPEN_LIMIT;

/// Only two half-open inbound handshakes are allowed from a single source IP, so
/// that one address cannot hold the whole pending pool.
pub const INBOUND_HALF_OPEN_PER_IP: usize = 2;
/// Eight half-open inbound handshakes are allowed from one IPv4 `/24` or IPv6
/// `/48`, a slightly wider threshold for an address neighborhood that arrives
/// together.
pub const INBOUND_HALF_OPEN_PER_PREFIX: usize = 8;

/// Returned when an outbound SSU2 handshake cannot start because the local
/// outbound half-open handshake cap (`ssu2_half_open_limit`) is reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HalfOpenLimitReached {
    pub limit: usize,
}

impl std::fmt::Display for HalfOpenLimitReached {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SSU2 half-open session limit reached ({})", self.limit)
    }
}

impl std::error::Error for HalfOpenLimitReached {}

/// The engine knobs that may change while it runs -- `ssu2_idle_timeout_secs`,
/// `ssu2_token_max_age_secs` and `ssu2_half_open_limit` -- are applied from the
/// configuration at startup and hot-applied from the web console, with defaults
/// that mirror the constants above.
#[derive(Debug)]
pub struct Tuning {
    idle_timeout_secs: AtomicU64,
    token_expiration_secs: AtomicU64,
    half_open_limit: AtomicUsize,
    path_challenge_timeout_secs: AtomicU64,
    incomplete_cleanup_timeout_secs: AtomicU64,
}

impl Default for Tuning {
    fn default() -> Self {
        Self {
            idle_timeout_secs: AtomicU64::new(IDLE_TIMEOUT.as_secs()),
            token_expiration_secs: AtomicU64::new(NEXT_TOKEN_EXPIRATION.as_secs()),
            half_open_limit: AtomicUsize::new(HALF_OPEN_LIMIT_DEFAULT),
            path_challenge_timeout_secs: AtomicU64::new(PATH_CHALLENGE_TIMEOUT.as_secs()),
            incomplete_cleanup_timeout_secs: AtomicU64::new(
                crate::data_phase::SSU2_INCOMPLETE_MESSAGES_CLEANUP_TIMEOUT_SECS,
            ),
        }
    }
}

impl Tuning {
    /// Applies new values, each clamped to its shared minimum in
    /// `i2p_config::defaults::SSU2_MIN_*`: one second for the idle timeout, one
    /// second for the token age and four sessions for the half-open limit.
    pub fn set(&self, idle_timeout_secs: u64, token_expiration_secs: u64, half_open_limit: usize) {
        self.idle_timeout_secs.store(
            idle_timeout_secs.max(i2p_config::defaults::SSU2_MIN_IDLE_TIMEOUT_SECS),
            Ordering::Relaxed,
        );
        self.token_expiration_secs.store(
            token_expiration_secs.max(i2p_config::defaults::SSU2_MIN_TOKEN_MAX_AGE_SECS),
            Ordering::Relaxed,
        );
        self.half_open_limit.store(
            half_open_limit.max(i2p_config::defaults::SSU2_MIN_HALF_OPEN_LIMIT),
            Ordering::Relaxed,
        );
    }

    fn idle_timeout(&self) -> Duration {
        Duration::from_secs(self.idle_timeout_secs.load(Ordering::Relaxed))
    }

    fn token_expiration(&self) -> Duration {
        Duration::from_secs(self.token_expiration_secs.load(Ordering::Relaxed))
    }

    fn token_expiration_secs(&self) -> u64 {
        self.token_expiration_secs.load(Ordering::Relaxed)
    }

    fn half_open_limit(&self) -> usize {
        self.half_open_limit.load(Ordering::Relaxed)
    }

    fn path_challenge_timeout(&self) -> Duration {
        Duration::from_secs(self.path_challenge_timeout_secs.load(Ordering::Relaxed))
    }

    fn incomplete_cleanup_timeout_ms(&self) -> u64 {
        self.incomplete_cleanup_timeout_secs.load(Ordering::Relaxed) * 1000
    }
}

/// The termination reason codes of SSU2. Reason 0, `NormalClose`, is sent when
/// a path challenge has stayed unanswered and the cleanup path requests
/// termination; reasons 2 and 7 record an idle timeout and clock skew
/// respectively.
pub const TERMINATION_REASON_NORMAL_CLOSE: u8 = 0;
pub const TERMINATION_REASON_IDLE_TIMEOUT: u8 = 2;
pub const TERMINATION_REASON_CLOCK_SKEW: u8 = 7;
/// Reason 14 marks a timeout: a data packet was not acknowledged within its
/// RTO, and the session gives up on it.
pub const TERMINATION_REASON_TIMEOUT: u8 = 14;
/// Reason 22, `ReplacedByNewSession`, retires a session when a newer one to the
/// same router has taken its place.
pub const TERMINATION_REASON_REPLACED_BY_NEW_SESSION: u8 = 22;

/// A fully decoded inbound I2NP message, as it arrives from the reassembly and
/// decryption path.
#[derive(Debug)]
pub struct InboundMessage {
    pub conn_id: u64,
    pub msg: I2npMessage,
    pub msg_id: u32,
    pub exp: u32,
}

/// An out-of-session peer-test link, routed by the receiver's source connID
/// and carrying the peer's intro key so that replies can find their way back.
struct PeerTestLink {
    dest_conn: u64,
    remote: Option<SocketAddr>,
    peer_intro: [u8; 32],
    created: Instant,
}

/// An inbound out-of-session PeerTest message, one of messages 5 through 7.
#[derive(Clone, Debug)]
pub struct PeerTestInbound {
    /// The UDP source address of the datagram, which is the sender's observed
    /// endpoint.
    pub source: SocketAddr,
    /// The source connID of our link, the identifier to which the message was
    /// addressed.
    pub conn_id: u64,
    pub msg: u8,
    pub code: u8,
    pub router_hash: Option<[u8; 32]>,
    /// The signed data, with the layout `ver nonce ts asz endpoint sig` for
    /// messages 5 through 7.
    pub data: Vec<u8>,
    /// The nonce parsed from the signed data at bytes 1..5.
    pub nonce: u32,
    /// The address block, present only in messages 6 and 7.
    pub address: Option<SocketAddr>,
}

/// One I2NP message waiting for room in the congestion window, patient as only
/// a queue can be.
#[derive(Debug)]
struct QueuedI2np {
    msg: I2npMessage,
    /// Caller-supplied header metadata `(msg_id, exp_ms)`; when it is `None`, the
    /// wire encoder generates a fresh id and expiration.
    header: Option<(u32, u64)>,
    /// The moment, in milliseconds, when the message entered the queue; the age of
    /// the oldest entry distinguishes bursty traffic from a peer that has stopped
    /// acknowledging.
    queued_ms: u64,
}

/// The outcome of [`SpecUdp::send_with_header_or_return`].
///
/// Only a confirmed local refusal hands the message back: nothing was accepted into
/// a queue and nothing reached the wire, so a retry cannot duplicate anything (2).
/// Every other failure means the transport already took ownership -- possibly with
/// fragments on the wire -- and is reported as an error without the message, so the
/// caller cannot create a second, independent instance.
#[derive(Debug)]
pub enum SendAttempt {
    /// The message either went out at once or is waiting in the session's send
    /// queue, its fate now entrusted to the transport.
    Accepted,
    /// The message was refused before acceptance -- because the send queue reached
    /// its bound, or because the socket rejected the datagram with `EMSGSIZE` and
    /// nothing reached the wire -- and is handed back for a later attempt.
    Refused(I2npMessage, Option<(u32, u64)>),
}

/// A FIFO of messages waiting for congestion-window space that keeps its own byte
/// total.
///
/// [`SendBacklog::publish`] runs on every push, pop and drain and once summed
/// the whole queue (`q.iter().map(...).sum()`), which with 256 messages at the
/// bound meant an O(N) walk under the shard lock on every change; the total now
/// moves with the item, so publishing is O(1).
#[derive(Debug, Default)]
struct SendQueue {
    items: VecDeque<QueuedI2np>,
    /// The sum of `msg.payload.len()` over `items`, kept in step by the methods
    /// below; every mutation passes through them, and the total never has to be
    /// recounted.
    bytes: usize,
    /// The cached minimum of `queued_ms` over `items`, `None` when the queue is
    /// empty, so aggregate statistics can read the oldest age in O(1).
    min_queued_ms: Option<u64>,
}

impl SendQueue {
    fn len(&self) -> usize {
        self.items.len()
    }

    fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    fn front(&self) -> Option<&QueuedI2np> {
        self.items.front()
    }

    fn oldest_queued_ms(&self) -> Option<u64> {
        self.min_queued_ms
    }

    fn note_queued_ms(&mut self, queued_ms: u64) {
        self.min_queued_ms = Some(self.min_queued_ms.map_or(queued_ms, |min| min.min(queued_ms)));
    }

    fn push_back(&mut self, item: QueuedI2np) {
        self.bytes += item.msg.payload.len();
        self.note_queued_ms(item.queued_ms);
        self.items.push_back(item);
    }

    fn push_front(&mut self, item: QueuedI2np) {
        self.bytes += item.msg.payload.len();
        self.note_queued_ms(item.queued_ms);
        self.items.push_front(item);
    }

    fn pop_front(&mut self) -> Option<QueuedI2np> {
        let item = self.items.pop_front()?;
        self.bytes = self.bytes.saturating_sub(item.msg.payload.len());
        if self.min_queued_ms == Some(item.queued_ms) {
            match self.items.front() {
                // Another copy of the same minimum now stands at the head, so the cached
                // value still tells the truth.
                Some(next) if next.queued_ms == item.queued_ms => {}
                // The minimum has left, or a duplicate sits behind a larger stamp; this is
                // the uncommon branch in which the queue is rescanned.
                _ => {
                    self.min_queued_ms = self.items.iter().map(|i| i.queued_ms).min();
                }
            }
        }
        Some(item)
    }

    /// A test hook: the tests build a queue from a literal and shrink it from the
    /// back.
    #[cfg(test)]
    fn pop_back(&mut self) -> Option<QueuedI2np> {
        let item = self.items.pop_back()?;
        self.bytes = self.bytes.saturating_sub(item.msg.payload.len());
        if self.min_queued_ms == Some(item.queued_ms) {
            self.min_queued_ms = self.items.iter().map(|i| i.queued_ms).min();
        }
        Some(item)
    }
}

#[cfg(test)]
impl From<VecDeque<QueuedI2np>> for SendQueue {
    fn from(items: VecDeque<QueuedI2np>) -> Self {
        let bytes = items.iter().map(|m| m.msg.payload.len()).sum();
        let min_queued_ms = items.iter().map(|m| m.queued_ms).min();
        Self {
            items,
            bytes,
            min_queued_ms,
        }
    }
}

/// The aggregate backlog of the per-session SSU2 send queues.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SendQueueStats {
    pub messages: u64,
    pub bytes: u64,
    /// The age of the oldest queued message in milliseconds, or `0` when nothing
    /// is queued.
    pub oldest_age_ms: u64,
}

/// A queue whose oldest message has waited this long is no longer moving: the peer
/// has stopped acknowledging, or acknowledges more slowly than we produce, whatever
/// the queue depth may say. The threshold is two initial RTOs.
pub const SSU2_BACKLOG_AGE_MS: u64 = 2 * SSU2_INITIAL_RTO_MS;

/// The minimum, average and maximum of a live MTU value across a set of sessions;
/// every field is `0` when the set is empty.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MtuRangeStats {
    pub count: usize,
    pub min: usize,
    pub avg: usize,
    pub max: usize,
}

/// The running accumulator behind [`MtuRangeStats`].
#[derive(Default)]
struct MtuRangeAcc {
    count: usize,
    sum: u64,
    min: usize,
    max: usize,
}

impl MtuRangeAcc {
    fn push(&mut self, value: usize) {
        if self.count == 0 {
            self.min = value;
            self.max = value;
        } else {
            self.min = self.min.min(value);
            self.max = self.max.max(value);
        }
        self.count += 1;
        self.sum += value as u64;
    }

    fn finish(&self) -> MtuRangeStats {
        if self.count == 0 {
            return MtuRangeStats::default();
        }
        MtuRangeStats {
            count: self.count,
            min: self.min,
            avg: (self.sum / self.count as u64) as usize,
            max: self.max,
        }
    }
}

/// The distribution of the sessions' current `data_mtu`, in the four bands the
/// console renders as a compact bar.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MtuBuckets {
    /// Sessions with `data_mtu <= 1280`, the protocol minimum where stuck
    /// sessions dwell.
    pub at_1280: usize,
    /// Sessions in the ramp between `1281..=1407`, still finding their way
    /// upward.
    pub b_1281_1407: usize,
    /// Sessions between `1408..=1499`, nearly at the full path.
    pub b_1408_1499: usize,
    /// Sessions with `data_mtu >= 1500`, the full path attained.
    pub at_1500: usize,
}

/// The live MTU aggregate of one address family, or of both when the two are
/// merged.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionMtuGroupStats {
    pub sessions: usize,
    pub data_mtu: MtuRangeStats,
    pub large_mtu: MtuRangeStats,
    pub max_payload: MtuRangeStats,
    pub data_buckets: MtuBuckets,
    /// The number of sessions whose peer advertised an MTU below the protocol
    /// maximum.
    pub peer_capped_sessions: usize,
    pub peer_mtu_min: Option<usize>,
    /// The number of sessions with a proven outbound bound above the protocol
    /// minimum, where `proven_out_mtu > 1280`.
    pub probe_sessions: usize,
    pub probe_mtu_max: Option<usize>,
}

/// The accumulator behind [`SessionMtuGroupStats`].
#[derive(Default)]
struct SessionMtuGroupAcc {
    sessions: usize,
    data_mtu: MtuRangeAcc,
    large_mtu: MtuRangeAcc,
    max_payload: MtuRangeAcc,
    data_buckets: MtuBuckets,
    peer_capped_sessions: usize,
    peer_mtu_min: Option<usize>,
    probe_sessions: usize,
    probe_mtu_max: Option<usize>,
}

impl SessionMtuGroupAcc {
    fn push(&mut self, info: &PeerMtuInfo) {
        self.sessions += 1;
        self.data_mtu.push(info.data_mtu);
        self.large_mtu.push(info.large_mtu);
        self.max_payload.push(info.max_payload);
        match info.data_mtu {
            m if m <= 1280 => self.data_buckets.at_1280 += 1,
            m if m <= 1407 => self.data_buckets.b_1281_1407 += 1,
            m if m <= 1499 => self.data_buckets.b_1408_1499 += 1,
            _ => self.data_buckets.at_1500 += 1,
        }
        if let Some(peer) = info.peer_mtu {
            self.peer_capped_sessions += 1;
            self.peer_mtu_min = Some(self.peer_mtu_min.map_or(peer, |m| m.min(peer)));
        }
        if let Some(probe) = info.probe_mtu {
            self.probe_sessions += 1;
            self.probe_mtu_max = Some(self.probe_mtu_max.map_or(probe, |m| m.max(probe)));
        }
    }

    fn finish(&self) -> SessionMtuGroupStats {
        SessionMtuGroupStats {
            sessions: self.sessions,
            data_mtu: self.data_mtu.finish(),
            large_mtu: self.large_mtu.finish(),
            max_payload: self.max_payload.finish(),
            data_buckets: self.data_buckets,
            peer_capped_sessions: self.peer_capped_sessions,
            peer_mtu_min: self.peer_mtu_min,
            probe_sessions: self.probe_sessions,
            probe_mtu_max: self.probe_mtu_max,
        }
    }
}

/// Path-MTU dynamics counters across every session.
///
/// The `increases` and `decreases` fields follow the real `data_mtu` transitions in
/// both directions: a positive ACK can lower the working MTU while the smoothed
/// loss ratio is still high, and that decrease is counted too.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Ssu2MtuCounters {
    pub increases: u64,
    pub decreases: u64,
    pub rto_shrinks: u64,
    pub emsgsize_shrinks: u64,
    pub probes_sent: u64,
    pub probes_acked: u64,
    pub padding_stripped_resends: u64,
    pub refragmented_resends: u64,
    /// The count of stored fragments released without ever being delivered once the
    /// path shrank below them.
    pub mtu_blocked_resends: u64,
}

/// A snapshot of the peer PMTU cache.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PmtuCacheSnapshot {
    pub entries: usize,
    pub hits: u64,
    pub min_mtu: Option<usize>,
    pub max_mtu: Option<usize>,
}

/// One engine-wide MTU snapshot for `/api/status`: the configured and derived
/// engine values together with the live aggregates of every **established**
/// session, split by address family.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ssu2MtuSnapshot {
    /// The configured base MTU capped by the uplink consensus, which is the value a
    /// new session would start.
    pub engine_mtu4: usize,
    pub engine_mtu6: usize,
    /// The plaintext payload budget implied by `engine_mtu4` and `engine_mtu6`.
    pub max_payload4: usize,
    pub max_payload6: usize,
    pub confirm_mtu4: usize,
    pub confirm_mtu6: usize,
    pub df_v4: bool,
    pub df_v6: bool,
    pub all: SessionMtuGroupStats,
    pub v4: SessionMtuGroupStats,
    pub v6: SessionMtuGroupStats,
    pub counters: Ssu2MtuCounters,
    pub pmtu_cache: PmtuCacheSnapshot,
    /// The consensus ceiling of our own uplink: `Some(mtu)` when at least four
    /// independent peer subnets all failed above `mtu`, and `None` while the
    /// configured MTU is not capped by the uplink.
    pub probed_uplink4: Option<usize>,
    pub probed_uplink6: Option<usize>,
    /// The number of distinct peer subnets currently backing each estimate (the
    /// window holds at most 16, samples expire after 30 minutes).
    pub uplink_samples4: usize,
    pub uplink_samples6: usize,
}

/// Per-peer MTU information for the console's Peers page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerMtuInfo {
    pub ipv6: bool,
    pub data_mtu: usize,
    pub large_mtu: usize,
    pub max_payload: usize,
    pub peer_mtu: Option<usize>,
    pub probe_mtu: Option<usize>,
}

impl PeerMtuInfo {
    fn from_session(session: &SpecSession) -> Self {
        Self {
            ipv6: session.ipv6(),
            data_mtu: session.data_mtu,
            large_mtu: session.large_mtu,
            max_payload: session.max_payload,
            peer_mtu: session.peer_mtu(),
            probe_mtu: (session.proven_out_mtu() > SSU2_MIN_PACKET_SIZE)
                .then_some(session.proven_out_mtu()),
        }
    }
}

/// The largest number of I2NP messages that may be coalesced into one datagram: it
/// bounds the per-datagram block count, so a deep queue cannot produce jumbo
/// payloads.
const MAX_COALESCED_BLOCKS: usize = 8;

/// The live backlog of one session's send queue.
///
/// The router's session channel once served as the only backlog signal, yet the
/// session pump emptied that channel straight into this queue, so a peer that
/// stopped acknowledging looked idle to `is_backlogged`. The transport now
/// republishes these counters on every queue change, the router reads them
/// without any lock, and the session pump waits on [`Self::space`] instead of
/// feeding a queue already at its high watermark.
#[derive(Debug, Default)]
pub struct SendBacklog {
    messages: AtomicUsize,
    bytes: AtomicUsize,
    /// The `queued_ms` of the head of the queue, or `0` when the queue is empty.
    oldest_queued_ms: AtomicU64,
    space: tokio::sync::Notify,
}

impl SendBacklog {
    /// The count of messages waiting in the queue.
    pub fn messages(&self) -> usize {
        self.messages.load(Ordering::Relaxed)
    }

    /// The count of I2NP payload bytes waiting in the queue.
    pub fn bytes(&self) -> usize {
        self.bytes.load(Ordering::Relaxed)
    }

    /// The age, in milliseconds, of the oldest waiting message at `now_ms`, or `0`
    /// when the queue is empty.
    pub fn oldest_age_ms(&self, now_ms: u64) -> u64 {
        match self.oldest_queued_ms.load(Ordering::Relaxed) {
            0 => 0,
            at => now_ms.saturating_sub(at),
        }
    }

    /// The peer is not taking work at the rate it is handed over: the queue is at
    /// least half full in messages or in bytes, or its head has been still for
    /// [`SSU2_BACKLOG_AGE_MS`]. This is the signal `pick_outbound` uses to skip
    /// this first hop.
    pub fn is_backlogged(&self) -> bool {
        self.messages() * 2 >= SSU2_MAX_SEND_QUEUE_MESSAGES
            || self.bytes() * 2 >= SSU2_MAX_SEND_QUEUE_BYTES
            || self.oldest_age_ms(epoch_ms()) >= SSU2_BACKLOG_AGE_MS
    }

    /// The queue has reached its high watermark, three quarters of either bound:
    /// the session pump stops handing over messages until the queue drains, so
    /// backpressure reaches the router's channel instead of the hard bound refusing
    /// and losing the messages. The last quarter remains free for messages that
    /// bypass the pump.
    pub fn is_full(&self) -> bool {
        self.messages() * 4 >= SSU2_MAX_SEND_QUEUE_MESSAGES * 3
            || self.bytes() * 4 >= SSU2_MAX_SEND_QUEUE_BYTES * 3
    }

    /// Resolves once the queue has fallen below its high watermark. A wake-up that
    /// happens while nobody waits is kept (`Notify::notify_one`), so a waiter that
    /// checks [`Self::is_full`] first never misses it.
    pub async fn space(&self) {
        self.space.notified().await
    }

    fn publish(&self, queue: Option<&SendQueue>) {
        let (messages, bytes, oldest) = match queue {
            Some(q) => (
                q.len(),
                q.bytes,
                q.front().map(|m| m.queued_ms.max(1)).unwrap_or(0),
            ),
            None => (0, 0, 0),
        };
        self.messages.store(messages, Ordering::Relaxed);
        self.bytes.store(bytes, Ordering::Relaxed);
        self.oldest_queued_ms.store(oldest, Ordering::Relaxed);
        if !self.is_full() {
            self.space.notify_one();
        }
    }
}

/// Why an outbound send failed.
///
/// The send-queue drain must tell three cases apart: a session that can never
/// carry the message, a retryable hiccup in which nothing reached the wire, and
/// a message whose head is already on the wire, which if retried whole would
/// duplicate those fragments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SendError {
    /// No session exists for the connection, or the session is `Closing` or
    /// `Closed`.
    SessionGone,
    /// Nothing reached the wire, so the message may be retried verbatim.
    NotSent,
    /// Nothing reached the wire, and retrying cannot help: the block no longer
    /// fits the session's current payload budget.
    TooLarge,
    /// The local stack refused the datagram with `EMSGSIZE` and nothing reached the
    /// wire, so the caller may re-cut it under the shrunken budget.
    MtuRefused,
    /// `n` fragments of the message have already reached the wire.
    Partial(usize),
    /// The session's send queue is at its bound; the message was refused and
    /// counted, while the session itself remains sound.
    QueueFull,
}

/// `true` when a [`SpecUdp::send`] error means only that this session's queue is at
/// its bound: the message was refused but the session is still usable, so the
/// caller must not tear it down.
pub fn is_queue_full(err: &anyhow::Error) -> bool {
    err.downcast_ref::<SendError>() == Some(&SendError::QueueFull)
}

impl SendError {
    /// Re-labels a failure that happened after `fragments` fragments were already
    /// handed to the socket: retrying the message as a whole would duplicate them,
    /// so it must be counted as lost instead.
    fn after_fragments(self, fragments: usize) -> Self {
        match self {
            Self::SessionGone => Self::SessionGone,
            _ => Self::Partial(fragments),
        }
    }
}

impl std::fmt::Display for SendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SessionGone => write!(f, "session gone"),
            Self::NotSent => write!(f, "not sent"),
            Self::TooLarge => write!(f, "too large for the current MTU"),
            Self::MtuRefused => write!(f, "refused by the local stack (EMSGSIZE)"),
            Self::Partial(n) => write!(f, "partially sent ({n} fragments)"),
            Self::QueueFull => write!(f, "send queue full"),
        }
    }
}

impl std::error::Error for SendError {}

/// The outcome of sending one drained batch (coalescing).
#[derive(Debug, PartialEq, Eq)]
enum BatchOutcome {
    /// The whole batch left in a single datagram, every message of it.
    Sent(usize),
    /// Nothing reached the wire, and the batch has returned to the head of the
    /// queue.
    Deferred,
    /// The session has gone; the batch is lost with it, and the queue must be
    /// cleared.
    Gone(usize),
    /// The batch was taken off the queue and then dropped by a failure along the
    /// way.
    Lost(usize),
}

/// Session-scoped engine state.
///
/// Everything here is keyed by our connection id, so the transport keeps it in
/// [`SHARDS`] independent mutexes: datagrams of different sessions are processed
/// under different locks and no longer serialize behind one global engine mutex.
/// A datagram is always routed to the shard of its `conn_id`, so the per-session
/// tables of one session remain fully consistent.
struct Sessions {
    registry: SessionRegistry<SpecSession>,
    addr_of: HashMap<u64, SocketAddr>,
    /// The last receive-window base acknowledged on each session, a small
    /// bookkeeping for prompt ACKs: unacknowledged data is sent again, and a
    /// session that runs out of patience terminates on RTO.
    last_ack_base: HashMap<u64, u64>,
    /// Sessions whose last inbound datagram carried content blocks and therefore
    /// needs a prompt acknowledgment; ack-only datagrams must not acknowledge each
    /// other.
    data_pending_ack: HashSet<u64>,
    /// Deferred ACKs waiting for their `clamp(rtt / 6, 10 ms, 150 ms)` deadline
    /// (spec).
    pending_ack: HashMap<u64, PendingAck>,
    /// Unacknowledged content datagrams per session, keyed by connection and
    /// holding a packet-number index over the entries; `tick` retransmits them
    /// under the RTO rules published for SSU2.
    unacked: HashMap<u64, Unacked>,
    /// Messages waiting for congestion-window space, kept per connection as a FIFO
    /// of I2NP messages and drained once acks free the window. Each entry keeps the
    /// caller's header metadata so a queued `Forced` message goes out with the same
    /// id and expiration, and the queue tracks its own byte total, so publishing
    /// the backlog is O(1).
    send_queue: HashMap<u64, SendQueue>,
    /// The published backlog of `send_queue` per session, created on demand by
    /// [`SpecUdp::send_backlog`].
    backlog: HashMap<u64, Arc<SendBacklog>>,
    /// The latest endpoint a peer reported for us in an in-session Address block,
    /// drained by the embedding router into its NAT state.
    observed: HashMap<u64, SocketAddr>,
    /// Per-session RTT, RTO and congestion-window state.
    congestion: HashMap<u64, Congestion>,
    /// The last sent and last received instants for each connection, from which
    /// keepalive and idle decisions are drawn.
    activity: HashMap<u64, (Instant, Instant)>,
    /// The connIDs that must be kept alive with periodic keepalives.
    ///
    /// Only the introducer sessions that we publish receive them; every other
    /// established session is left to idle-terminate after its idle timeout.
    /// Blanket keepalives once kept every session we had ever established alive
    /// forever (18,906 sessions and 1.5 GB RSS, with roughly 1.2k keepalive
    /// datagrams per second of self-inflicted traffic), so the default is an empty
    /// set and the router marks only its introducers.
    keepalive_conns: HashSet<u64>,
    /// Pending handshake datagrams per connection (see [`PendingHandshake`]).
    pending: HashMap<u64, PendingHandshake>,
    /// Path-challenge state per session.
    path_challenge: HashMap<u64, PathChallenge>,
    /// Out-of-session peer-test links, held under the source connID that our
    /// side assigned them.
    peer_tests: HashMap<u64, PeerTestLink>,
    /// Alice-side introductions awaiting a RelayResponse or a hole punch, keyed by
    /// connID (which equals `relay_conn_ids(nonce).0`) and mapped to state.
    introductions: HashMap<u64, Introduction>,
}

impl Sessions {
    fn new() -> Self {
        Self {
            registry: SessionRegistry::new(),
            addr_of: HashMap::new(),
            last_ack_base: HashMap::new(),
            data_pending_ack: HashSet::new(),
            pending_ack: HashMap::new(),
            unacked: HashMap::new(),
            send_queue: HashMap::new(),
            backlog: HashMap::new(),
            observed: HashMap::new(),
            congestion: HashMap::new(),
            activity: HashMap::new(),
            keepalive_conns: HashSet::new(),
            pending: HashMap::new(),
            path_challenge: HashMap::new(),
            peer_tests: HashMap::new(),
            introductions: HashMap::new(),
        }
    }

    /// The I2NP payload bytes waiting in `send_queue` for `conn_id`, the queue
    /// being bounded by both messages and bytes. The read is O(1), since the queue
    /// keeps its own total.
    fn send_queue_bytes(&self, conn_id: u64) -> usize {
        self.send_queue.get(&conn_id).map_or(0, |q| q.bytes)
    }

    /// Republishes the backlog of `conn_id` after its queue changed, a no-op while
    /// nobody has asked for the backlog.
    fn publish_backlog(&self, conn_id: u64) {
        if let Some(b) = self.backlog.get(&conn_id) {
            b.publish(self.send_queue.get(&conn_id));
        }
    }
}

/// The time-to-live of a peer PMTU cache entry: a path that worked 20 minutes ago
/// is a good starting guess, not a fact.
const PMTU_CACHE_TTL: Duration = Duration::from_secs(20 * 60);

/// The upper bound of 2048 entries on the per-IP PMTU cache, which remembers paths
/// only while their welcome lasts.
const PMTU_CACHE_CAPACITY: usize = 2048;

/// The minimum spacing between `warn!` lines for send errors that are not
/// `EMSGSIZE`: a down interface fails every datagram, and one line per datagram
/// would drown the log.
const SEND_WARN_INTERVAL_MS: u64 = 5_000;

/// One half-open handshake, together with the datagrams it must send again
/// and the schedule that governs them.
struct PendingHandshake {
    /// The handshake datagrams (`SessionRequest` and `SessionCreated`) held for
    /// retransmission.
    datagrams: Vec<Vec<u8>>,
    /// The instant when they last went out.
    last: Instant,
    /// The number of retransmissions made so far.
    attempts: u32,
    /// `true` for sessions the peer opened, in which we play the responder.
    ///
    /// Inbound and outbound handshakes draw on separate pools: filling the inbound
    /// pool with half-finished peer requests must never block our own `connect()`.
    inbound: bool,
}

/// One pending path validation (spec).
///
/// Entering validation drops the working MTU and congestion window to the
/// minimum and sends a PathChallenge to the candidate endpoint, while data keeps
/// flowing over the **old** path until the candidate proves it owns the address.
/// A valid packet from the old path cancels the validation; an unanswered
/// challenge is retried on a doubling schedule and, at the deadline, ends the
/// session only when the old path is gone too.
struct PathChallenge {
    /// The random bytes the peer must echo in its PathResponse.
    data: [u8; 8],
    /// The endpoint that sent the authenticated Data packet now under validation.
    candidate: SocketAddr,
    /// The confirmed endpoint, the address recorded in `addr_of` when validation
    /// began.
    previous: SocketAddr,
    /// The instant when the current challenge went out.
    sent_at: Instant,
    /// The instant when the next repeat falls due.
    next_retry: Instant,
    /// The number of PathChallenge datagrams sent for this validation.
    attempts: u32,
    /// The working MTU that validation found when it began, before dropping to
    /// the minimum.
    prev_mtu: usize,
    /// The congestion window before validation dropped it to the minimum.
    prev_window: u32,
}

/// The repeat intervals for an unanswered PathChallenge (spec section 5.4:
/// "send another Path Challenge and double the Path Response timer"). The last
/// entry repeats until `PATH_CHALLENGE_TIMEOUT`.
const PATH_CHALLENGE_RETRY_MS: &[u64] = &[1250, 2500, 5000, 10_000, 20_000, 40_000];

impl PathChallenge {
    fn new(data: [u8; 8], candidate: SocketAddr, previous: SocketAddr, mtu: usize, window: u32, now: Instant) -> Self {
        Self {
            data,
            candidate,
            previous,
            sent_at: now,
            next_retry: now + Duration::from_millis(PATH_CHALLENGE_RETRY_MS[0]),
            attempts: 1,
            prev_mtu: mtu,
            prev_window: window,
        }
    }

    /// Schedules the next repeat after `attempts` challenges have gone out; the
    /// initial one counts as attempt 1, so the first repeat arms the successor of
    /// index 0: 1.25 s, 2.5 s, 5 s, 10 s, and so on.
    fn arm_retry(&mut self, now: Instant) {
        let idx = (self.attempts.saturating_sub(1) as usize).min(PATH_CHALLENGE_RETRY_MS.len() - 1);
        self.next_retry = now + Duration::from_millis(PATH_CHALLENGE_RETRY_MS[idx]);
    }
}

/// The cached path facts of one peer, kept briefly against the day of a reconnect.
#[derive(Debug, Clone, Copy)]
struct PmtuCacheEntry {
    /// The confirmed working MTU of the last session to this IP.
    data_mtu: usize,
    /// The upper bound proven by a blackhole, or `None` when there is no
    /// evidence of a cap.
    ceiling_cap: Option<usize>,
    updated: Instant,
}

/// A bounded, time-limited per-IP PMTU cache.
///
/// A router that has just lost its path to a peer at 1420 should not have to
/// learn that lesson again on every reconnect, with 20 s of ramp and possibly a
/// blackhole; the confirmed value and a proven ceiling carry over instead.
#[derive(Default)]
struct PmtuCache {
    entries: HashMap<std::net::IpAddr, PmtuCacheEntry>,
}

impl PmtuCache {
    fn insert(
        &mut self,
        ip: std::net::IpAddr,
        data_mtu: usize,
        ceiling_cap: Option<usize>,
        now: Instant,
    ) {
        self.prune(now);
        if !self.entries.contains_key(&ip) && self.entries.len() >= PMTU_CACHE_CAPACITY {
            // Evicts the oldest entry; a legitimate peer simply relearns, which is the
            // small cost of a bounded memory.
            if let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, e)| e.updated)
                .map(|(ip, _)| *ip)
            {
                self.entries.remove(&oldest);
            }
        }
        // A proven upper bound is never erased by a session that merely lacked
        // evidence of its own: only another proof may replace it, and the tighter
        // of two proofs wins.
        let ceiling_cap = match (
            ceiling_cap,
            self.entries.get(&ip).and_then(|e| e.ceiling_cap),
        ) {
            (None, existing) => existing,
            (Some(new), Some(old)) => Some(new.min(old)),
            (Some(new), None) => Some(new),
        };
        let data_mtu = ceiling_cap.map_or(data_mtu, |cap| data_mtu.min(cap));
        self.entries.insert(
            ip,
            PmtuCacheEntry {
                data_mtu,
                ceiling_cap,
                updated: now,
            },
        );
    }

    fn get(&self, ip: &std::net::IpAddr, now: Instant) -> Option<&PmtuCacheEntry> {
        self.entries
            .get(ip)
            .filter(|e| now.duration_since(e.updated) < PMTU_CACHE_TTL)
    }

    fn prune(&mut self, now: Instant) {
        self.entries
            .retain(|_, e| now.duration_since(e.updated) < PMTU_CACHE_TTL);
    }

    /// The tuple `(live entries, min MTU, max MTU)` over the unexpired entries.
    fn stats(&self, now: Instant) -> (usize, usize, usize) {
        let live: Vec<&PmtuCacheEntry> = self
            .entries
            .values()
            .filter(|e| now.duration_since(e.updated) < PMTU_CACHE_TTL)
            .collect();
        let min = live.iter().map(|e| e.data_mtu).min().unwrap_or(0);
        let max = live.iter().map(|e| e.data_mtu).max().unwrap_or(0);
        (live.len(), min, max)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }
}

/// Applies a cached path fact to a fresh session.
///
/// The proven ceiling narrows `large_mtu`, and the confirmed MTU raises the
/// starting `data_mtu`, never above that ceiling; the function returns `true`
/// when the cache held a usable entry.
fn apply_cached_pmtu(
    session: &mut SpecSession,
    cache: &PmtuCache,
    addr: SocketAddr,
    now: Instant,
) -> bool {
    let Some(entry) = cache.get(&addr.ip(), now) else {
        return false;
    };
    let (data_mtu, ceiling_cap) = (entry.data_mtu, entry.ceiling_cap);
    if let Some(cap) = ceiling_cap {
        session.cap_ceiling(cap);
    }
    session.note_cached_pmtu(data_mtu);
    true
}

/// Engine state that is **not** per-session: the endpoint-keyed token tables, the
/// endpoint-to-connID index, the out-of-session peer-test inbox and our own keys.
/// It is held under its own mutex with a fixed lock order, global first and then
/// one shard, and no path ever takes a shard and then the global lock.
struct GlobalState {
    /// The mapping from endpoint to our connID, used for handshake routing when
    /// the connID is not yet ours, since SessionCreated and Retry are routed by
    /// endpoint.
    conn_of: HashMap<SocketAddr, u64>,
    tokens: HashMap<SocketAddr, TokenEntry>,
    /// Outgoing tokens learned through a Retry.
    outgoing_tokens: HashMap<SocketAddr, (u64, std::time::Instant)>,
    /// Pending TokenRequests by endpoint: our source connID, the request's
    /// destination connID, the peer intro key and the creation instant; both
    /// connIDs are echoed by the Retry (spec).
    pending_token: HashMap<SocketAddr, (u64, u64, [u8; 32], Instant)>,
    /// Inbound out-of-session peer-test messages, the ones numbered 5 through 7.
    peer_test_inbox: VecDeque<PeerTestInbound>,
    /// The short-term per-peer PMTU cache.
    pmtu_cache: PmtuCache,
    /// The stateless Retry tokens and the Retry rate limit.
    retry_guard: RetryGuard,
    own_static: StaticSecret,
    own_intro: [u8; 32],
    own_ident_hash: [u8; 32],
    /// When the endpoint token tables were last pruned. The 100 ms maintenance tick
    /// once swept them on every pass, and the sweep now runs at most once a second.
    token_pruned_at: Option<Instant>,
}

/// The number of session shards, fixed so that a `conn_id` maps to the same lock
/// for its whole lifetime.
const SHARDS: usize = 8;

/// The upper bound of 4096 entries on the endpoint-keyed next-token table.
///
/// After the table only holds the long-lived `NewToken` values promised to peers
/// that completed a handshake, since Retry tokens are stateless and never stored. A
/// peer can still make us promise many tokens, one per handshake, so the map stays
/// bounded; on overflow the oldest created entry goes first (evicting the entry
/// closest to expiry deleted the freshest 9-second Retry tokens first).
const MAX_INCOMING_TOKENS: usize = 4096;

/// How often the maintenance tick sweeps the endpoint token tables: once a second.
const TOKEN_PRUNE_INTERVAL: Duration = Duration::from_secs(1);

/// One `NewToken` value promised to an endpoint, waiting for the peer to
/// bring it back.
struct TokenEntry {
    value: u64,
    expires: std::time::Instant,
    created: std::time::Instant,
}

/// Makes room in the next-token table before inserting `addr`: expired entries go
/// first, then the oldest created one, a FIFO and LRU by creation.
fn cap_incoming_tokens(tokens: &mut HashMap<SocketAddr, TokenEntry>) {
    if tokens.len() < MAX_INCOMING_TOKENS {
        return;
    }
    let now = std::time::Instant::now();
    tokens.retain(|_, e| e.expires > now);
    if tokens.len() >= MAX_INCOMING_TOKENS {
        let oldest = tokens
            .iter()
            .min_by_key(|(_, e)| e.created)
            .map(|(a, _)| *a);
        if let Some(a) = oldest {
            tokens.remove(&a);
        }
    }
}

/// The lifetime of one stateless Retry-token secret is five seconds. A
/// token is honoured in the window in which it was issued and in the following
/// one, so it lives 5 to 10 s, the same range as the 9 s table token it
/// replaces.
const RETRY_TOKEN_WINDOW: Duration = Duration::from_secs(5);
/// The per-IP Retry budget window: one challenge per second for each address.
const RETRY_PER_IP_INTERVAL: Duration = Duration::from_secs(1);
/// The global Retry budget, a bucket holding bursts of [`RETRY_BURST`] and
/// refilled at [`RETRY_RATE_PER_SEC`] challenges per second.
const RETRY_BURST: f64 = 100.0;
const RETRY_RATE_PER_SEC: f64 = 50.0;
/// The upper bound on the number of entries in the per-IP limiter map, which
/// spoofed source addresses would otherwise let swell without end.
const MAX_RETRY_LIMITER_ENTRIES: usize = 4096;

/// Stateless Retry tokens and the challenge rate limit.
///
/// The old design stored a token per endpoint in a bounded table: every forged
/// `SessionRequest` wrote an entry, and the eviction policy deleted the freshest
/// ones first. Now the token is a keyed hash of the peer's address under one of
/// two rotating secrets, so answering a Retry costs one hash and allocates
/// nothing, while the table holds only `NewToken` values for peers that
/// actually completed a handshake.
struct RetryGuard {
    /// The window index of `current` (see [`RETRY_TOKEN_WINDOW`]).
    window: u64,
    base: std::time::Instant,
    current: [u8; 32],
    previous: [u8; 32],
    /// The last challenge handed to each IP.
    per_ip: HashMap<std::net::IpAddr, std::time::Instant>,
    /// The global challenge budget, kept as a token bucket.
    budget: f64,
    last_refill: std::time::Instant,
}

impl RetryGuard {
    fn new(now: std::time::Instant) -> Self {
        Self {
            window: 0,
            base: now,
            current: random_lane_key(),
            previous: random_lane_key(),
            per_ip: HashMap::new(),
            budget: RETRY_BURST,
            last_refill: now,
        }
    }

    /// Rolls the token secrets forward to the window that contains `now`.
    fn advance(&mut self, now: std::time::Instant) {
        let window = now.duration_since(self.base).as_secs() / RETRY_TOKEN_WINDOW.as_secs();
        if window == self.window {
            return;
        }
        // Consecutive windows: the previous secret stays valid, so a token is
        // honoured for up to two windows; after an idle gap there is nothing left to
        // honour.
        self.previous = if window == self.window + 1 {
            self.current
        } else {
            random_lane_key()
        };
        self.current = random_lane_key();
        self.window = window;
    }

    /// The stateless token for `addr`, valid now.
    fn token_for(&mut self, addr: SocketAddr, now: std::time::Instant) -> u64 {
        self.advance(now);
        stateless_token(&self.current, addr)
    }

    /// Whether `token` is one of the stateless tokens issued to `addr` and still
    /// within its lifetime.
    fn accepts(&mut self, addr: SocketAddr, token: u64, now: std::time::Instant) -> bool {
        self.advance(now);
        token != 0
            && (token == stateless_token(&self.current, addr)
                || token == stateless_token(&self.previous, addr))
    }

    /// Charges one Retry against the per-IP and global budgets.
    fn allow(&mut self, ip: std::net::IpAddr, now: std::time::Instant) -> bool {
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        self.budget = (self.budget + elapsed * RETRY_RATE_PER_SEC).min(RETRY_BURST);
        self.last_refill = now;
        if self.budget < 1.0 {
            return false;
        }
        if let Some(last) = self.per_ip.get(&ip) {
            if now.duration_since(*last) < RETRY_PER_IP_INTERVAL {
                return false;
            }
        }
        if self.per_ip.len() >= MAX_RETRY_LIMITER_ENTRIES {
            self.per_ip
                .retain(|_, t| now.duration_since(*t) < RETRY_PER_IP_INTERVAL);
            if self.per_ip.len() >= MAX_RETRY_LIMITER_ENTRIES {
                self.per_ip.clear();
            }
        }
        self.per_ip.insert(ip, now);
        self.budget -= 1.0;
        true
    }
}

/// A stateless Retry token is a keyed hash of the peer's address. Zero is reserved
/// for "no token" on the wire, so a digest of zero (unlikely at 2^-64) is mapped to
/// 1.
fn stateless_token(secret: &[u8; 32], addr: SocketAddr) -> u64 {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(secret);
    match addr.ip() {
        std::net::IpAddr::V4(v4) => {
            h.update([4u8]);
            h.update(v4.octets());
        }
        std::net::IpAddr::V6(v6) => {
            h.update([6u8]);
            h.update(v6.octets());
        }
    }
    h.update(addr.port().to_le_bytes());
    let digest = h.finalize();
    let v = u64::from_le_bytes(digest[..8].try_into().unwrap());
    if v == 0 {
        1
    } else {
        v
    }
}

/// The depth of the transport-to-router event channel (perf #5): deep enough to
/// absorb a burst of completed handshakes, yet bounded so that a stalled consumer
/// cannot grow memory without limit.
const INBOUND_QUEUE_LEN: usize = 256;


/// The result of handing one datagram to the socket.
///
/// UDP has no partial writes, so an `Err` from `send_to` is a confirmed local
/// refusal: the datagram never left the host and no peer can acknowledge it. A
/// success and a fault-injection drop are both indeterminate, since the
/// datagram may or may not reach the peer, so the packet number stays bound to
/// its entry and only an ACK, or the RTO, resolves it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SendOutcome {
    /// Handed to the network stack, or swallowed by the test hook.
    Sent,
    /// The socket refused it locally, and nothing reached the wire.
    Refused,
    /// The socket refused it with `EMSGSIZE`: the route cannot carry this size.
    /// Nothing reached the wire here either, but unlike a generic refusal the send
    /// path may retry under the shrunken budget.
    MtuRefused,
}

impl SendOutcome {
    /// `true` when the kernel confirmed that nothing left the host.
    fn is_refused(self) -> bool {
        matches!(self, Self::Refused | Self::MtuRefused)
    }
}

/// What a datagram is, for the local-refusal handler.
///
/// `EMSGSIZE` arrives without the bytes that caused it, so the handler needs
/// the caller's intent instead of guessing from the address and the length: a
/// refused padding probe is a scan step, a refused handshake kills a half-open
/// dial, and a refused data packet only caps the route. The session generation
/// guards against a recycled connID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SendKind {
    /// Not tied to a live session, as in a peer test, hole punch or token
    /// request.
    OutOfSession,
    /// A handshake datagram: SessionRequest, SessionCreated or SessionConfirmed.
    Handshake { conn_id: u64, session_gen: u64 },
    /// A dedicated empty `Padding` probe, sent by the in-band MTU scan to ask the
    /// path how much it will carry.
    MtuPing {
        conn_id: u64,
        session_gen: u64,
        pkt_num: u32,
        target_mtu: usize,
    },
    /// Any other datagram of a session's data phase, outside the dedicated
    /// probes above.
    Data { conn_id: u64, session_gen: u64 },
}

/// One incarnation of an unacknowledged datagram.
///
/// The payload length belongs to the packet number, not to the entry: an RTO
/// rebuild drops padding, so an ACK of the original incarnation must be
/// credited with the size that actually went out, not with the smaller rebuilt
/// one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct UnackedPkt {
    num: u32,
    /// The plaintext payload length of this incarnation.
    len: usize,
}

/// One unacknowledged content datagram: the stored plaintext payload is sent
/// again verbatim, with a fresh packet number and encryption but the same
/// DateTime, Ack and content blocks, so the resend reuses `payload` as the
/// original did.
struct UnackedData {
    /// The plaintext payload as built for the original datagram (the output of
    /// `build_payload_with_ack`).
    payload: Vec<u8>,
    /// The caller's blocks without DateTime, Ack or Padding: when the MTU shrank
    /// below the stored datagram, the RTO path rebuilds a smaller payload with a
    /// fresh Ack and no padding, or re-fragments an oversized I2NP message, instead
    /// of sending bytes the path can no longer carry.
    content_blocks: Vec<u8>,
    /// The packet numbers of every incarnation, original and resends, oldest
    /// first, each carrying the payload length it went out with.
    pkts: Vec<UnackedPkt>,
    last_sent: Instant,
    attempts: u8,
    /// The [`SpecSession::generation`] of the session that created the entry: a
    /// resend must never bind its fresh number to another session's entry.
    session_gen: u64,
    /// The first RTO at which this entry could no longer be sent at all, because a
    /// stored `FirstFragment` or `FollowOnFragment` exceeded the current budget and
    /// cannot be re-cut under the same ID. The entry is released after
    /// [`MTU_STUCK_TIMEOUT`] instead of burning resend attempts.
    stuck_since: Option<Instant>,
}

/// Spec section 5.1 delayed ACK: the Ack for received data waits so that it can
/// ride on a data datagram going the other way, with
/// `delta = max(10, min(rtt / 6, ACK_FREQUENCY))` and `ACK_FREQUENCY = 150`.
const ACK_DELAY_MIN_MS: u64 = 10;
const ACK_DELAY_MAX_MS: u64 = 150;
/// Datagrams received since the last Ack we sent that force one out at once,
/// even without the `Immediate ACK requested` flag: eight of them are
/// enough.
const ACK_DELAY_PACKETS: u64 = 8;

/// One session's deferred Ack, holding its breath until the scheduled
/// moment.
struct PendingAck {
    /// The earliest instant at which the Ack must be on the wire.
    due: Instant,
}

/// The outstanding content datagrams of one session, indexed by packet
/// number.
///
/// The ACK path is the hot one: every inbound datagram may name up to 511 packet
/// numbers, and resolving them against a plain map once meant a full `retain` over
/// every outstanding entry plus a `HashSet` of acked numbers per datagram. This
/// index turns one ack range into a `BTreeMap::range(low..=high)` walk with no
/// per-datagram allocation and work proportional to what was acked, while the
/// entries stay keyed by their sequence number, so a resend's fresh packet number
/// still releases the original message.
#[derive(Default)]
struct Unacked {
    /// The mapping from packet number to the entry sequence and the payload
    /// length of that incarnation.
    by_num: std::collections::BTreeMap<u32, (u64, usize)>,
    by_seq: HashMap<u64, UnackedData>,
}

impl Unacked {
    fn insert(&mut self, seq: u64, data: UnackedData) {
        for p in &data.pkts {
            self.by_num.insert(p.num, (seq, p.len));
        }
        self.by_seq.insert(seq, data);
    }

    fn get(&self, seq: u64) -> Option<&UnackedData> {
        self.by_seq.get(&seq)
    }

    fn get_mut(&mut self, seq: u64) -> Option<&mut UnackedData> {
        self.by_seq.get_mut(&seq)
    }

    fn len(&self) -> usize {
        self.by_seq.len()
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.by_seq.is_empty()
    }

    fn values(&self) -> impl Iterator<Item = &UnackedData> {
        self.by_seq.values()
    }

    /// Binds another incarnation, such as an RTO resend, to an existing entry.
    fn bind_packet(&mut self, seq: u64, num: u32, len: usize) -> bool {
        let Some(data) = self.by_seq.get_mut(&seq) else {
            return false;
        };
        data.pkts.push(UnackedPkt { num, len });
        self.by_num.insert(num, (seq, len));
        true
    }

    /// Drops one incarnation that never reached the wire.
    fn unbind_packet(&mut self, seq: u64, num: u32) {
        if let Some(data) = self.by_seq.get_mut(&seq) {
            data.pkts.retain(|p| p.num != num);
        }
        self.by_num.remove(&num);
    }

    /// Drops the entry and every incarnation binding by sequence number.
    fn remove(&mut self, seq: u64) -> Option<UnackedData> {
        let data = self.by_seq.remove(&seq)?;
        for p in &data.pkts {
            self.by_num.remove(&p.num);
        }
        Some(data)
    }

    /// Keeps the entries that `f` accepts, the tick's window and backoff scan.
    fn retain<F: FnMut(&u64, &mut UnackedData) -> bool>(&mut self, mut f: F) {
        let mut removed: Vec<u32> = Vec::new();
        self.by_seq.retain(|seq, u| {
            let keep = f(seq, u);
            if !keep {
                removed.extend(u.pkts.iter().map(|p| p.num));
            }
            keep
        });
        if !removed.is_empty() {
            for num in removed {
                self.by_num.remove(&num);
            }
        }
    }

    /// Resolves one datagram's ack ranges, releasing every entry any of them
    /// names exactly once.
    fn resolve(&mut self, ranges: &[AckRange], now: Instant) -> AckResolution {
        let mut out = AckResolution::default();
        for range in ranges {
            out.highest_acked = Some(
                out.highest_acked
                    .map_or(range.high, |prev| prev.max(range.high)),
            );
            let mut cursor = range.low;
            while cursor <= range.high {
                let Some((&num, &(seq, len))) = self.by_num.range(cursor..=range.high).next()
                else {
                    break;
                };
                if let Some(u) = self.remove(seq) {
                    out.released = out.released.saturating_add(1);
                    // The acknowledged incarnation decides the MTU credit, since an RTO rebuild
                    // drops padding; when several incarnations of one entry are named, the
                    // largest one is credited, as the earlier `retain` did.
                    let mut credited = len;
                    for p in &u.pkts {
                        if ranges.iter().any(|r| r.contains(p.num)) {
                            credited = credited.max(p.len);
                        }
                    }
                    out.max_acked_len = out.max_acked_len.max(credited);
                    if out.rtt_age.is_none() && u.attempts == 0 && u.pkts.len() == 1 {
                        out.rtt_age = Some(now.saturating_duration_since(u.last_sent));
                    }
                }
                cursor = num.saturating_add(1);
            }
        }
        out
    }

    /// Selects up to `limit` unacknowledged sequence numbers eligible for
    /// RFC 5681 / QUIC-style SACK-gap Fast Retransmit: their latest incarnation
    /// sits at least [`FAST_RETRANSMIT_PKT_GAP`] packet numbers behind
    /// `highest_acked` and has been in flight for at least `min_age`.
    fn fast_retransmit_candidates(
        &self,
        highest_acked: u32,
        now: Instant,
        min_age: Duration,
        limit: usize,
    ) -> Vec<u64> {
        if limit == 0 || highest_acked < FAST_RETRANSMIT_PKT_GAP {
            return Vec::new();
        }
        let cutoff = highest_acked - FAST_RETRANSMIT_PKT_GAP;
        let mut out = Vec::with_capacity(limit);
        for (&_num, &(seq, _)) in self.by_num.range(..=cutoff) {
            if out.len() >= limit {
                break;
            }
            if out.contains(&seq) {
                continue;
            }
            let Some(u) = self.by_seq.get(&seq) else {
                continue;
            };
            if u.attempts >= MAX_DATA_RESENDS {
                continue;
            }
            let latest_num = u.pkts.last().map(|p| p.num).unwrap_or(u32::MAX);
            if latest_num <= cutoff && now.duration_since(u.last_sent) >= min_age {
                out.push(seq);
            }
        }
        out
    }
}

/// Packet-number threshold for SACK-gap Fast Retransmit (RFC 5681 / QUIC standard).
const FAST_RETRANSMIT_PKT_GAP: u32 = 3;
/// Maximum fast retransmits triggered by a single inbound ACK datagram.
const MAX_FAST_RESENDS_PER_ACK: usize = 4;

/// Per-session congestion state: smoothed RTT, RTO and window size.
#[derive(Clone, Copy, Debug)]
struct Congestion {
    /// The smoothed RTT in milliseconds, `None` when no sample has yet been taken
    /// (`SSU2_UNKNOWN_RTT`).
    rtt_ms: Option<f64>,
    /// The RTT variance (RFC 6298 `rttvar`) in milliseconds, which widens the RTO
    /// on jittery paths as `srtt + max(granularity, 4 * rttvar)`.
    rttvar_ms: f64,
    /// The current retransmission timeout: `SSU2_INITIAL_RTO` = 540 ms, clamped
    /// to [`SSU2_MIN_RTO_MS`]..[`SSU2_MAX_RTO_MS`].
    rto_ms: u64,
    /// The outstanding-packet window: `SSU2_MIN_WINDOW_SIZE` = 16, doubling with
    /// acknowledged packets up to [`SSU2_MAX_WINDOW_SIZE`] and halved on resends.
    window: u32,
    /// The slow-start threshold: below it acknowledged packets grow the window
    /// exponentially, above it the growth is linear in congestion avoidance, and a
    /// loss sets it to half the window (RFC 5681).
    ssthresh: u32,
    /// Packet numbers reserved but not yet registered in `unacked`. The reservation
    /// happens under the same shard lock as the window test, so a concurrent sender
    /// already sees it while the AEAD of the first sender runs unlocked.
    reserved: u32,
    /// End of the current fast-recovery flight (RFC 6582 / QUIC): prevents
    /// halving `window` more than once for multiple lost packets from the same RTT.
    recovery_end_pkt: u32,
}

impl Congestion {
    /// RFC 6298: folds one RTT sample into the smoothed value and its variance,
    /// then sizes the RTO as `srtt + max(G, 4 * rttvar)`. A jittery path receives a
    /// wider timeout instead of premature retransmissions; the old `1.8 * RTT`
    /// formula ignored dispersion.
    fn sample_rtt(&mut self, rtt: f64) {
        match self.rtt_ms {
            Some(cur) => {
                self.rttvar_ms = (1.0 - SSU2_RTTVAR_EWMA_BETA) * self.rttvar_ms
                    + SSU2_RTTVAR_EWMA_BETA * (cur - rtt).abs();
                self.rtt_ms = Some(SSU2_RTT_EWMA_ALPHA * rtt + (1.0 - SSU2_RTT_EWMA_ALPHA) * cur);
            }
            None => {
                self.rtt_ms = Some(rtt);
                self.rttvar_ms = rtt / 2.0;
            }
        }
        let floor = (4.0 * self.rttvar_ms).max(SSU2_RTO_GRANULARITY_MS);
        self.rto_ms = ((self.rtt_ms.unwrap_or(0.0) + floor) as u64)
            .clamp(SSU2_MIN_RTO_MS, SSU2_MAX_RTO_MS);
    }

    /// Grows the outstanding-packet window: slow start below `ssthresh`, congestion
    /// avoidance above it. The old code grew exponentially for the whole session
    /// and overshot on any long path.
    fn grow_window(&mut self, acked: u32) {
        let next = if self.window < self.ssthresh {
            self.window.saturating_add(acked)
        } else {
            // One extra packet per acknowledged datagram: growth that is linear by
            // design.
            self.window.saturating_add(1)
        };
        self.window = next.min(SSU2_MAX_WINDOW_SIZE);
    }

    /// The loss response: halves the window and enters congestion avoidance at
    /// the new level (RFC 5681 `ssthresh = max(cwnd / 2, 2)`).
    fn on_loss(&mut self) {
        let halved = (self.window / 2).max(SSU2_MIN_WINDOW_SIZE);
        self.ssthresh = halved;
        self.window = halved;
    }

    /// Fast-retransmit loss response bounded to at most one `cwnd` halving per
    /// in-flight recovery epoch (`highest_acked > recovery_end_pkt`).
    fn on_fast_loss(&mut self, highest_acked: u32, next_pkt_num: u32) -> bool {
        if highest_acked <= self.recovery_end_pkt {
            return false;
        }
        self.on_loss();
        self.recovery_end_pkt = next_pkt_num;
        true
    }
}

impl Default for Congestion {
    fn default() -> Self {
        Self {
            rtt_ms: None,
            rttvar_ms: 0.0,
            rto_ms: SSU2_INITIAL_RTO_MS,
            window: SSU2_MIN_WINDOW_SIZE,
            ssthresh: SSU2_MAX_WINDOW_SIZE,
            reserved: 0,
            recovery_end_pkt: 0,
        }
    }
}

/// The bounds and starting value of the RTO in milliseconds: 100 ms at the
/// floor, 2500 ms at the ceiling, and 540 ms for a fresh session.
pub const SSU2_MIN_RTO_MS: u64 = 100;
pub const SSU2_MAX_RTO_MS: u64 = 2500;
pub const SSU2_INITIAL_RTO_MS: u64 = 540;
/// The bounds of the packet window in packets: 16 at the floor and 256 at
/// the ceiling.
pub const SSU2_MIN_WINDOW_SIZE: u32 = 16;
pub const SSU2_MAX_WINDOW_SIZE: u32 = 256;
/// The RTT smoothing coefficient, 1/8; RFC 6298 uses the same weight, with a 1/4
/// weight for `rttvar`.
const SSU2_RTT_EWMA_ALPHA: f64 = 0.125;
/// RFC 6298 `beta` for the RTT variance estimate, one quarter.
const SSU2_RTTVAR_EWMA_BETA: f64 = 0.25;
/// RFC 6298 clock granularity `G`, used as the RTO floor term, in
/// milliseconds.
const SSU2_RTO_GRANULARITY_MS: f64 = 1.0;
/// The upper bound of 16 on RTO resends per maintenance tick: a burst of
/// expirations must not become a whole-window retransmission storm, and the rest
/// stays queued for the next 100 ms tick.
const MAX_RTO_RESENDS_PER_TICK: usize = 16;
/// The upper bound on dedicated MTU pings per maintenance tick **for the whole
/// engine**: with eight shards, a per-shard cap allowed 32 probes per 100 ms tick,
/// whereas the scan needs only a handful of datagrams, not a burst that competes
/// with real traffic.
const MAX_MTU_PINGS_PER_TICK: usize = 4;
/// The byte bound of the same global budget, measured in the full IP size of
/// the probes: `4 x 1500` keeps peak scan traffic at 60 KB/s per 100 ms
/// tick.
const MAX_MTU_PING_BYTES_PER_TICK: usize = 6_000;
/// The upper bound of 256 on one session's pending-I2NP queue, in messages.
///
/// Without a bound, a peer that stops acknowledging makes the queue grow with every
/// message the router hands over. At the bound the transport refuses the new
/// message instead of queueing it, so the backlog stays a backpressure signal the
/// router can see and act.
const SSU2_MAX_SEND_QUEUE_MESSAGES: usize = 256;
/// The byte bound, in I2NP payload bytes, for the same queue: 512 KiB.
const SSU2_MAX_SEND_QUEUE_BYTES: usize = 512 * 1024;

/// The number of receive workers fed by [`SpecUdp::run`]: four lanes that share the
/// socket's datagrams.
const RECV_WORKERS: usize = 4;
/// The depth of each receive worker's queue, in datagrams: 128 waiting
/// behind the one in hand.
const RECV_WORKER_QUEUE_LEN: usize = 128;

/// Aborts the wrapped task when dropped, ending the maintenance ticker
/// together with the receive loop that spawned it.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The fate [`DatagramDispatch::dispatch`] gave one datagram, queued,
/// dropped or returned.
#[derive(Debug)]
enum Dispatched {
    Queued,
    /// The worker's queue was full, so the datagram was dropped and counted.
    Dropped,
    /// The worker is gone, and the caller receives the datagram back.
    Closed(Vec<u8>),
}

/// Keyed SipHash-2-4 over a single 64-bit `conn_id`, providing fast (~5 ns)
/// DoS-resistant pseudorandom lane selection without a per-packet SHA-256.
#[inline]
fn siphash24_u64(k0: u64, k1: u64, m: u64) -> u64 {
    #[inline]
    fn sipround(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
        *v0 = v0.wrapping_add(*v1);
        *v1 = v1.rotate_left(13);
        *v1 ^= *v0;
        *v0 = v0.rotate_left(32);
        *v2 = v2.wrapping_add(*v3);
        *v3 = v3.rotate_left(16);
        *v3 ^= *v2;
        *v0 = v0.wrapping_add(*v3);
        *v3 = v3.rotate_left(21);
        *v3 ^= *v0;
        *v2 = v2.wrapping_add(*v1);
        *v1 = v1.rotate_left(17);
        *v1 ^= *v2;
        *v2 = v2.rotate_left(32);
    }
    let mut v0 = k0 ^ 0x736f6d6570736575;
    let mut v1 = k1 ^ 0x646f72616e646f6d;
    let mut v2 = k0 ^ 0x6c7967656e657261;
    let mut v3 = k1 ^ 0x7465646279746573;

    // 8-byte message block `m`, followed by the standard SipHash length block
    // `(8u64 << 56)`.
    v3 ^= m;
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= m;

    let b = 8u64 << 56;
    v3 ^= b;
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= b;

    v2 ^= 0xff;
    for _ in 0..4 {
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    }
    v0 ^ v1 ^ v2 ^ v3
}

/// The lane, receive worker or session shard, chosen for a connection id.
///
/// `conn_id % n` would be attacker-choosable: for an inbound session the peer
/// picks the connID, so a fixed modulus once let it aim every handshake at one
/// receive queue and one shard lock. The index uses keyed SipHash-2-4 over the
/// per-engine random key and the id instead, keeping the mapping uniform,
/// unpredictable, and cheap on the per-packet hot path.
#[inline]
fn lane_index(key: &[u8; 32], conn_id: u64, n: usize) -> usize {
    let k0 = u64::from_le_bytes(key[0..8].try_into().unwrap())
        ^ u64::from_le_bytes(key[16..24].try_into().unwrap());
    let k1 = u64::from_le_bytes(key[8..16].try_into().unwrap())
        ^ u64::from_le_bytes(key[24..32].try_into().unwrap());
    (siphash24_u64(k0, k1, conn_id) as usize) % n.max(1)
}

/// The per-engine random lane key (see [`lane_index`]).
fn random_lane_key() -> [u8; 32] {
    let mut key = [0u8; 32];
    rand::rngs::SysRng.try_fill_bytes(&mut key).expect("OS CSPRNG");
    key
}

/// Hands datagrams to the receive workers by connection id without ever waiting.
///
/// The receive loop once used `send().await` into the worker queue: a single
/// worker stuck behind a slow session stopped the socket read for all of them,
/// while the other queues ran dry and the kernel buffer overflowed. Now a full
/// queue costs only that datagram, which SSU2 retransmits, and the loss is
/// visible in [`SpecUdp::recv_dropped`].
struct DatagramDispatch {
    queues: Vec<mpsc::Sender<(u64, SocketAddr, Vec<u8>)>>,
    dropped: Arc<AtomicUsize>,
    lane_key: [u8; 32],
}

type WorkerRx = mpsc::Receiver<(u64, SocketAddr, Vec<u8>)>;

impl DatagramDispatch {
    fn new(
        workers: usize,
        depth: usize,
        dropped: Arc<AtomicUsize>,
        lane_key: [u8; 32],
    ) -> (Self, Vec<WorkerRx>) {
        let (queues, receivers) = (0..workers.max(1))
            .map(|_| mpsc::channel::<(u64, SocketAddr, Vec<u8>)>(depth.max(1)))
            .unzip();
        (
            Self {
                queues,
                dropped,
                lane_key,
            },
            receivers,
        )
    }

    /// The receive worker that owns `conn_id`.
    fn worker_of(&self, conn_id: u64) -> usize {
        lane_index(&self.lane_key, conn_id, self.queues.len())
    }

    /// Every datagram of one `conn_id` goes to the same worker, so a session
    /// still sees its datagrams in arrival order.
    fn dispatch(&self, conn_id: u64, addr: SocketAddr, datagram: Vec<u8>) -> Dispatched {
        let worker = self.worker_of(conn_id);
        match self.queues[worker].try_send((conn_id, addr, datagram)) {
            Ok(()) => Dispatched::Queued,
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
                trace!(worker, "spec ssu2: receive worker queue full, datagram dropped");
                Dispatched::Dropped
            }
            Err(mpsc::error::TrySendError::Closed((_, _, datagram))) => {
                Dispatched::Closed(datagram)
            }
        }
    }
}

/// An Alice-side introduction: after Bob forwards a RelayResponse or Charlie
/// hole-punches us, the direct session to Charlie uses the pre-agreed connIDs
/// derived from the nonce and the token Charlie issued.
struct Introduction {
    nonce: u32,
    charlie_static: PublicKey,
    charlie_intro: [u8; 32],
    charlie_ident: [u8; 32],
    charlie_addr: Option<SocketAddr>,
    token: Option<u64>,
    created: Instant,
}

/// A stateless Retry challenge already weighed against the rate limits
/// under the global guard.
struct RetryChallenge {
    allowed: bool,
    token: u64,
}

impl RetryChallenge {
    fn take(guard: &mut RetryGuard, addr: SocketAddr, now: std::time::Instant) -> Self {
        Self {
            allowed: guard.allow(addr.ip(), now),
            token: guard.token_for(addr, now),
        }
    }
}

/// Live half-open handshake accounting.
///
/// The inbound admission quotas and the dial-side cap once took the locks of all
/// eight session shards and scanned their `pending` tables on every `connect()` and
/// every accepted `SessionRequest`. The counts are now maintained exactly where a
/// `pending` entry appears or disappears, under one short synchronous lock that is
/// never held across an `await` and is always taken after a shard lock, so it
/// cannot deadlock with the engine locks.
#[derive(Default)]
struct HalfOpenTracker {
    /// The outbound, dialled half-open connIDs.
    outbound: HashSet<u64>,
    /// The inbound half-open connIDs, each mapped to its source IP and its IPv4
    /// `/24` or IPv6 `/48` prefix bytes.
    inbound: HashMap<u64, (std::net::IpAddr, [u8; 7])>,
    /// The count of inbound half-opens per source IP.
    per_ip: HashMap<std::net::IpAddr, u32>,
    /// The count of inbound half-opens per source prefix.
    per_prefix: HashMap<[u8; 7], u32>,
}

impl HalfOpenTracker {
    /// Records a newly inserted `pending` entry.
    fn open(&mut self, conn_id: u64, inbound: bool, addr: SocketAddr) {
        if !inbound {
            self.outbound.insert(conn_id);
            return;
        }
        let ip = addr.ip();
        let prefix = ipv4_24_or_v6_48(ip);
        if self.inbound.insert(conn_id, (ip, prefix)).is_some() {
            return;
        }
        *self.per_ip.entry(ip).or_insert(0) += 1;
        *self.per_prefix.entry(prefix).or_insert(0) += 1;
    }

    /// Records a `pending` entry that was removed, whether it was established,
    /// refused or abandoned.
    fn close(&mut self, conn_id: u64) {
        if self.outbound.remove(&conn_id) {
            return;
        }
        let Some((ip, prefix)) = self.inbound.remove(&conn_id) else {
            return;
        };
        Self::drop_one(&mut self.per_ip, ip);
        Self::drop_one(&mut self.per_prefix, prefix);
    }

    fn drop_one<K: Eq + std::hash::Hash>(map: &mut HashMap<K, u32>, key: K) {
        if let Some(n) = map.get_mut(&key) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                map.remove(&key);
            }
        }
    }

    /// Whether an inbound handshake from `addr` must be dropped: the inbound pool
    /// is full, or this IP or this prefix already has its share.
    fn inbound_blocked(&self, addr: SocketAddr, limit: usize) -> bool {
        let ip = addr.ip();
        self.inbound.len() >= limit
            || self.per_ip.get(&ip).copied().unwrap_or(0) as usize >= INBOUND_HALF_OPEN_PER_IP
            || self
                .per_prefix
                .get(&ipv4_24_or_v6_48(ip))
                .copied()
                .unwrap_or(0) as usize
                >= INBOUND_HALF_OPEN_PER_PREFIX
    }
}

/// Deferred-ACK scheduling.
///
/// A content datagram with an open Ack deadline once spawned a one-shot
/// `flush_deferred_ack` task, one task created and destroyed per burst of
/// received datagrams. One persistent worker now sleeps on the earliest
/// registered deadline and serves them all; registering a deadline only pokes
/// it when the new one falls before what it is already waiting for.
#[derive(Default)]
struct AckScheduler {
    state: std::sync::Mutex<AckScheduleState>,
    notify: tokio::sync::Notify,
}

#[derive(Default)]
struct AckScheduleState {
    /// The earliest Ack deadline registered for each connID.
    due: HashMap<u64, Instant>,
    /// Ordered index `(due, conn_id)` for `O(1)` earliest-deadline peek and
    /// `O(k log n)` ready-set extraction in `ack_worker`.
    by_due: std::collections::BTreeSet<(Instant, u64)>,
    /// The deadline the worker sleeps on, `None` while it drains or idles;
    /// registering a later deadline then needs no wakeup.
    watching: Option<Instant>,
    /// Whether a worker task is running. The flag is set and cleared under this
    /// lock, so a registration and the worker's idle exit cannot lose each
    /// other.
    worker_running: bool,
}

impl AckScheduleState {
    fn insert_earlier(&mut self, conn_id: u64, due: Instant) -> bool {
        if let Some(&cur) = self.due.get(&conn_id) {
            if cur <= due {
                return false;
            }
            self.by_due.remove(&(cur, conn_id));
        }
        self.due.insert(conn_id, due);
        self.by_due.insert((due, conn_id));
        true
    }

    fn remove(&mut self, conn_id: u64) {
        if let Some(prev) = self.due.remove(&conn_id) {
            self.by_due.remove(&(prev, conn_id));
        }
    }

    fn earliest(&self) -> Option<Instant> {
        self.by_due.first().map(|(due, _)| *due)
    }

    fn drain_ready(&mut self, now: Instant) -> Vec<u64> {
        let mut ready = Vec::new();
        while let Some(&(due, conn_id)) = self.by_due.first() {
            if due > now {
                break;
            }
            self.by_due.pop_first();
            self.due.remove(&conn_id);
            ready.push(conn_id);
        }
        ready
    }
}

/// How long the deferred-ACK worker may remain idle before it exits: a
/// transport gone quiet must not keep a clone of the engine and its socket
/// alive forever, and the next registration restarts it.
const ACK_WORKER_IDLE_EXIT: Duration = Duration::from_secs(300);

/// Notified with `(v4, v6)` whenever the inferred uplink ceiling changes, installed
/// through [`SpecUdp::set_uplink_probe_callback`].
type UplinkProbeCallback = Arc<dyn Fn(Option<usize>, Option<usize>) + Send + Sync>;

/// The spec SSU2 transport over one UDP socket. Clones share all state, so a
/// handle may be passed wherever the socket must accompany it.
#[derive(Clone)]
pub struct SpecUdp {
    sock: Arc<UdpSocket>,
    /// An optional separate IPv4 UDP socket, used on FreeBSD dual-stack binds so
    /// that IPv4 receives its native `IP_DONTFRAG`.
    sock_v4: Option<Arc<UdpSocket>>,
    /// The per-session engine state, distributed across shards by `conn_id`.
    shards: Arc<Vec<Mutex<Sessions>>>,
    /// The endpoint-keyed tables and our own keys, under their own lock (see
    /// [`GlobalState`]).
    global: Arc<Mutex<GlobalState>>,
    /// Our serialized RouterInfo, refreshed by the router, kept behind a
    /// synchronous lock so the session path can read it without touching the
    /// global engine lock.
    own_ri: Arc<std::sync::RwLock<Arc<Vec<u8>>>>,
    /// The monotonic source of `unacked` sequence numbers, per-process and
    /// atomic so the send path never needs the global lock.
    next_unacked_seq: Arc<AtomicU64>,
    own_intro: [u8; 32],
    /// The per-engine secret that maps a connID to a shard and a receive worker: a
    /// peer chooses the connID of its inbound session, so the mapping must not be
    /// derivable from the id alone.
    lane_key: [u8; 32],
    tx: mpsc::Sender<InboundMessage>,
    /// The count of datagrams and events dropped because the router did not drain
    /// the inbound channel in time (perf #5).
    inbound_dropped: Arc<AtomicUsize>,
    drop_next: Arc<AtomicUsize>,
    /// A test hook: the simulated route MTU in full IP size, together with the skip
    /// and refuse counters for injected `EMSGSIZE` refusals.
    #[cfg(test)]
    emsgsize_cap: Arc<AtomicUsize>,
    #[cfg(test)]
    emsgsize_skip: Arc<AtomicUsize>,
    #[cfg(test)]
    emsgsize_next: Arc<AtomicUsize>,
    /// The number of outbound sends that must be refused as though the session's
    /// send queue were at its bound, fault injection for the session pump's
    /// retained-message retry.
    refuse_next_send: Arc<AtomicUsize>,
    /// The number of content datagrams that must fail with a transient nothing-sent
    /// error, fault injection for the send-queue drain.
    fail_next_content_send: Arc<AtomicUsize>,
    /// The count of queued I2NP messages abandoned because the session went away,
    /// because the queue was already at its bound, or because a message could not
    /// be completed without duplicating fragments already on the wire.
    send_queue_dropped: Arc<AtomicUsize>,
    /// The count of datagrams dropped because their receive worker's queue was
    /// full.
    recv_dropped: Arc<AtomicUsize>,
    /// The count of UDP receive errors, from ICMP resets and from anything else.
    recv_errors: Arc<AtomicUsize>,
    /// The epoch milliseconds of the last non-`EMSGSIZE` send-error `warn!` line,
    /// zero when none has been written, together with the number of errors
    /// suppressed since then.
    send_warn_at_ms: Arc<AtomicU64>,
    send_warns_suppressed: Arc<AtomicU64>,
    /// MTU-observability counters: the session data-MTU steps upward and downward
    /// over a lifetime across all sessions, the RTO-driven MTU decreases actually
    /// applied, the RTO resends that dropped a Padding block because the path
    /// shrank, and the RTO resends that re-fragmented an oversized I2NP message.
    mtu_increases: Arc<AtomicU64>,
    mtu_decreases: Arc<AtomicU64>,
    rto_shrinks: Arc<AtomicU64>,
    padding_stripped_resends: Arc<AtomicU64>,
    refragmented_resends: Arc<AtomicU64>,
    /// The count of `EMSGSIZE` errors from the socket that actually lowered a
    /// session's MTU, possible only while `Don't Fragment` is set.
    emsgsize_shrinks: Arc<AtomicU64>,
    /// The counts of PLPMTUD probes sent and of those acknowledged.
    probes_sent: Arc<AtomicU64>,
    probes_acked: Arc<AtomicU64>,
    /// The maintenance-tick counter, which rotates the first shard of the tick so
    /// that the global MTU-ping budget does not always favour the same shard.
    tick_count: Arc<AtomicU64>,
    /// The count of stored fragments released without delivery because the path
    /// shrank below them and SSU2 forbids re-cutting an already-sent fragment under
    /// the same message ID.
    mtu_blocked_resends: Arc<AtomicU64>,
    /// The count of sessions whose starting MTU came from the peer PMTU cache.
    pmtu_cache_hits: Arc<AtomicU64>,
    /// Whether `Don't Fragment` was actually applied to the socket, per address
    /// family.
    df_v4: Arc<AtomicBool>,
    df_v6: Arc<AtomicBool>,
    /// The wire length of the last datagram handed to the socket, a test hook for
    /// PLPMTUD probe sizing.
    #[cfg(test)]
    last_wire_len: Arc<AtomicUsize>,
    /// The cap, in full IP packet size, used to build and fragment SessionConfirmed
    /// per address family: an IPv6 tunnel cap of 1280 or 1420 must not force IPv4
    /// confirmations into extra fragments, and the converse holds as well.
    confirm_mtu4: Arc<AtomicUsize>,
    confirm_mtu6: Arc<AtomicUsize>,
    /// The configured path MTU per address family (`ssu2.mtu4` and `ssu2.mtu6`,
    /// clamped to 1280..=1500, with 1500 as the default).
    mtu4: Arc<AtomicUsize>,
    mtu6: Arc<AtomicUsize>,
    /// The consensus of our own uplink MTU per family: samples of completed binary
    /// scans, deduplicated by peer subnet. A `std` lock suffices, since the
    /// critical sections touch only a handful of entries and never span an await.
    uplink4: Arc<std::sync::Mutex<UplinkMtuEstimator>>,
    uplink6: Arc<std::sync::Mutex<UplinkMtuEstimator>>,
    /// The inferred uplink ceiling per family, cached for the send path; zero
    /// means no cap below the configured MTU.
    probed_uplink4: Arc<AtomicUsize>,
    probed_uplink6: Arc<AtomicUsize>,
    /// Notified with `(v4, v6)` whenever the inferred uplink ceiling changes, so
    /// that can publish the new value in `RouterInfo`.
    uplink_cb: std::sync::OnceLock<UplinkProbeCallback>,
    keepalives_sent: Arc<AtomicUsize>,
    keepalive: Arc<AtomicBool>,
    /// As initiator, includes a RelayTagRequest block in the next SessionRequest.
    relay_tag_request: Arc<AtomicBool>,
    /// As responder, the introducer relay tag to issue when one is requested.
    relay_tag_to_issue: Arc<Mutex<Option<u32>>>,
    /// Whether the responder's introducer (Bob) role is enabled: a random relay
    /// tag is issued for each inbound session that requests one, the
    /// reachable-router relay behaviour.
    relay_enabled: Arc<AtomicBool>,
    /// Whether the PQ hybrid SSU2 of the ssu2-hybrid specification is enabled:
    /// version-4 SessionRequests are accepted, and the hybrid handshake is offered
    /// when dialing.
    pq_enabled: Arc<AtomicBool>,
    /// Whether path challenges are skipped for sources in reserved or private
    /// ranges, a check enabled by default as the `IsCheckReserved` policy.
    check_reserved: Arc<AtomicBool>,
    /// The live-tunable engine knobs (see [`Tuning`]).
    tuning: Arc<Tuning>,
    /// The ingress ban filter consulted before a new inbound session is answered,
    /// installed by the router from its ban list.
    ingress_ban: std::sync::OnceLock<Arc<dyn Fn(std::net::IpAddr) -> bool + Send + Sync>>,
    /// The per-session state broadcasts for dialect dialers: a dialer awaits
    /// `changed()` instead of polling `state()` every 100 ms.
    state_watch: Arc<Mutex<HashMap<u64, tokio::sync::watch::Sender<SpecState>>>>,
    /// The number of outstanding `pending_token` entries: the unknown-connID
    /// datagram path skips the global lock while no TokenRequest is in flight,
    /// which is the steady state.
    pending_token_count: Arc<AtomicUsize>,
    /// Live half-open handshake accounting: O(1) admission checks instead of
    /// locking and scanning all eight shards.
    half_open: Arc<std::sync::Mutex<HalfOpenTracker>>,
    /// Deferred-ACK deadlines served by one persistent worker instead of one
    /// `tokio::spawn` per burst of received data.
    ack_sched: Arc<AckScheduler>,
    /// A test hook: while no permit is available, [`Self::send_to`] waits here
    /// before the datagram reaches the socket, letting a test freeze a send in
    /// flight and assert what is already registered by then (the `unacked` insert
    /// must happen before the wire write). The `Arc` lets every clone of the
    /// engine, including the one the ticker task holds, share the gate; in
    /// production it is unset, where `OnceLock::get` is one relaxed load.
    send_gate: Arc<std::sync::OnceLock<Arc<tokio::sync::Semaphore>>>,
}

fn epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// The monotonic millisecond clock for internal timers: an NTP correction must not
/// distort probe pacing, scan re-checks or uplink sample ages. It starts at 1, so 0
/// always means "not armed"; only protocol `DateTime` blocks continue to use
/// [`epoch_ms`].
pub(crate) fn monotonic_ms() -> u64 {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    1 + START
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_millis() as u64
}

/// Whether an error from `send_to` is `EMSGSIZE`, meaning the datagram
/// exceeded the path MTU and `Don't Fragment` forbade fragmenting it
/// (`WSAEMSGSIZE` on Windows).
fn is_emsgsize(e: &std::io::Error) -> bool {
    #[cfg(windows)]
    const EMSGSIZE_CODE: i32 = 10040; // The Windows socket reports this error as `WSAEMSGSIZE`.
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    const EMSGSIZE_CODE: i32 = 40;
    #[cfg(not(any(
        windows,
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd"
    )))]
    const EMSGSIZE_CODE: i32 = 90; // Linux and Android share this error number.
    e.raw_os_error() == Some(EMSGSIZE_CODE)
}

/// Converts an I2NP expiration, in milliseconds since the epoch with `0`
/// meaning the sender published none, into the seconds the wire header
/// carries.
///
/// A value already in the past is clamped to `now + 1`: the millisecond API cannot
/// express "expires within this second", and a message forwarded by a transit hop
/// must not be born expired at the next decoder.
fn wire_expiration(exp_ms: u64, now_ms: u64) -> u32 {
    let now_secs = (now_ms / 1000).min(u32::MAX as u64) as u32;
    if exp_ms == 0 {
        return now_secs.saturating_add(10);
    }
    let secs = (exp_ms / 1000).min(u32::MAX as u64) as u32;
    secs.max(now_secs.saturating_add(1))
}

/// The reserved-range check shared in `i2p-core`, the same predicate NTCP2
/// uses for its incoming-connection gate.
pub use i2p_core::net::is_reserved_range;

fn rand_u64() -> u64 {
    let mut b = [0u8; 8];
    rand::rng().fill_bytes(&mut b);
    u64::from_le_bytes(b)
}

/// A random 64-bit value from the OS CSPRNG (connection ids must not be
/// predictable, so they do not come from the thread-local PRNG).
fn rand_u64_os() -> u64 {
    let mut b = [0u8; 8];
    rand::rngs::SysRng.try_fill_bytes(&mut b).expect("OS CSPRNG");
    u64::from_le_bytes(b)
}

fn rand_u32_nonzero() -> u32 {
    loop {
        let v = rand::rng().next_u32();
        if v != 0 {
            return v;
        }
    }
}

/// A fresh X25519 ephemeral secret from the OS CSPRNG (`getrandom`).
///
/// Key material must not come from the thread-local `ChaCha12` PRNG (`thread_rng`),
/// and `OsRng` is the source the rest of the crypto stack uses for long- and
/// short-term keys.
fn rand_secret() -> StaticSecret {
    let mut b = [0u8; 32];
    rand::rngs::SysRng.try_fill_bytes(&mut b).expect("OS CSPRNG");
    StaticSecret::from(b)
}

/// [`rand_secret`] for the session layer: a Retry must arrive with a fresh
/// ephemeral key (spec section 4.3), and the session builds it outside this
/// module.
pub(crate) fn rand_secret_for_retry() -> StaticSecret {
    rand_secret()
}

/// Builds a random-size Padding block with a default minimum size of zero:
/// 0 to 31 zero bytes behind a `type|size` header. `None` is returned when the
/// slack is below 3 bytes, since the header alone will not fit.
fn padding_block(slack: usize) -> Option<Vec<u8>> {
    padding_block_min(slack, 0)
}

/// Builds a Padding block with a random zero payload of
/// `minSize..=min(31, slack-3)` bytes, where the minimum size may be raised
/// above zero by the caller.
fn padding_block_min(slack: usize, min_size: usize) -> Option<Vec<u8>> {
    if slack < 3 + min_size {
        return None;
    }
    let max = (slack - 3).min(31);
    let size = min_size + ((rand::random::<u64>() as usize) % (max - min_size + 1));
    let mut out = Vec::with_capacity(3 + size);
    out.push(BlockType::Padding as u8);
    out.extend_from_slice(&(size as u16).to_be_bytes());
    out.extend(std::iter::repeat_n(0u8, size));
    Some(out)
}

/// The complete `I2npMessage` blocks of a payload (`[3][len:2][ntcp2 frame]` and so
/// on), each with its `msgID`: the shape of content that took the single-datagram
/// fast path, possibly coalesced. The RTO path uses it to re-fragment the messages
/// when the path MTU shrank below the stored datagram; the peer de-duplicates I2NP
/// messages by `msgID`, so a second, fragmented delivery is harmless.
fn i2np_message_frames(blocks: &[u8]) -> Option<Vec<(u32, Vec<u8>)>> {
    let mut out = Vec::new();
    let mut off = 0;
    while off < blocks.len() {
        if blocks.len() - off < 3 + 5 || blocks[off] != BlockType::I2npMessage as u8 {
            return None;
        }
        let len = u16::from_be_bytes([blocks[off + 1], blocks[off + 2]]) as usize;
        let start = off + 3;
        let end = start.checked_add(len)?;
        if end > blocks.len() {
            return None;
        }
        // The NTCP2 short header: `[type][msgID BE:4][expiration BE:4]...`.
        let frame = &blocks[start..end];
        let msg_id = u32::from_be_bytes(frame[1..5].try_into().ok()?);
        out.push((msg_id, frame.to_vec()));
        off = end;
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

/// The decision the RTO path reaches for one expired content datagram.
#[derive(Debug, PartialEq, Eq)]
enum RtoAction {
    /// The stored payload still fits, so it is sent again verbatim.
    Verbatim,
    /// The path shrank below the stored payload, and this rebuilt payload (a
    /// fresh budget-bounded Ack and no Padding) fits.
    Rebuilt(Vec<u8>),
    /// Even without padding the content does not fit, so every contained I2NP
    /// message is re-fragmented, each named by its `msgID` and NTCP2 frame, under
    /// the current budget.
    Refragment(Vec<(u32, Vec<u8>)>),
    /// Neither fits nor can be re-fragmented, so the entry is kept while no
    /// oversized datagram is put on the wire.
    Skip,
}

/// One RTO resend queued by the tick, to be applied after the shard lock is
/// released, since the socket write is asynchronous.
struct RtoResend {
    conn: u64,
    seq: u64,
    payload: Vec<u8>,
    flags: u8,
    /// `true` when `payload` is a rebuilt incarnation that must replace the
    /// entry's stored payload once it is on the wire; a refused send keeps the
    /// previous bytes.
    replaced_payload: bool,
}

/// One RTO re-fragmentation queued by the tick: the source `unacked` entry stays in
/// place until every frame is on the wire, and then it is released.
struct RtoRefragment {
    conn: u64,
    seq: u64,
    /// The `(msgID, NTCP2 frame)` pair of every I2NP message the stored datagram
    /// carried.
    frames: Vec<(u32, Vec<u8>)>,
}

/// How long an entry may sit in [`RtoAction::Skip`] before the attempt is released
/// without delivery.
///
/// The stored datagram already reached the wire at least once, and a
/// `FirstFragment` or `FollowOnFragment` may not be re-cut under the same
/// message ID, so once it no longer fits there is no protocol-legal resend;
/// waiting for `MAX_DATA_RESENDS` would keep the entry, and the congestion
/// accounting with it, alive for minutes while transmitting nothing.
const MTU_STUCK_TIMEOUT: Duration = Duration::from_secs(5);

/// The result of resolving one ACK set against a session's unacked entries.
#[derive(Debug, Default, PartialEq, Eq)]
struct AckResolution {
    /// The number of entries released by this ACK set, each counted once.
    released: u32,
    /// The largest payload length among the acknowledged incarnations, an input
    /// to the MTU ramp.
    max_acked_len: usize,
    /// The age of a single, never-resent incarnation, the only unambiguous RTT
    /// sample this ACK set can offer.
    rtt_age: Option<Duration>,
    /// The highest packet number acknowledged by this ACK set (used for
    /// SACK-gap Fast Retransmit detection).
    highest_acked: Option<u32>,
}

/// Decides how to retransmit one expired datagram (MTU-5b).
///
/// A verbatim resend of a datagram larger than the MTU the path now honours
/// only feeds the blackhole until the RTO timer terminates the session, and
/// the peer never sees the message; instead the padding is dropped first,
/// being pure overhead, and if that is not enough the contained I2NP messages
/// are re-fragmented under the current budget.
fn plan_rto_retransmit(session: &mut SpecSession, u: &UnackedData) -> RtoAction {
    if session.datagram_size(u.payload.len()) <= session.data_mtu {
        return RtoAction::Verbatim;
    }
    let due_before_build = session.datetime_due();
    let rebuilt = session.build_payload_with_ack_bounded(
        epoch_ms(),
        &u.content_blocks,
        session.max_payload,
    );
    if session.datagram_size(rebuilt.len()) <= session.data_mtu {
        // The rebuild may carry a DateTime block and is sent verbatim below, so the
        // periodic slot is committed here; the discarded builds, those that
        // re-fragment or skip, no longer consume it.
        if due_before_build {
            session.note_datetime_sent(session.next_data_packet_num());
        }
        return RtoAction::Rebuilt(rebuilt);
    }
    match i2np_message_frames(&u.content_blocks) {
        Some(frames) => RtoAction::Refragment(frames),
        None => RtoAction::Skip,
    }
}

/// The per-session keepalive jitter of plus or minus 4 s around the 15 s
/// base, derived deterministically from the connID, as the published
/// keepalive interval variance prescribes.
fn keepalive_jitter(cid: u64) -> Duration {
    let ms = (cid.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 33) % 8001; // The unsigned remainder spans 0..=8000.
    Duration::from_millis(ms).saturating_sub(Duration::from_millis(4000))
}

/// Charlie's `HolePunch` payload: DateTime, an Address block for Alice, the
/// RelayResponse block and a small random padding tail. Filling the whole
/// per-family MTU budget made every hole punch a 1500-byte DF datagram, which
/// IPv6, PPPoE and VPN paths drop with `EMSGSIZE`.
fn build_hole_punch_payload(target: SocketAddr, block: &[u8], rnd: u64) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&datetime_block(epoch_ms()));
    let ad = address_data(target);
    payload.push(BlockType::Address as u8);
    payload.extend_from_slice(&(ad.len() as u16).to_be_bytes());
    payload.extend_from_slice(&ad);
    payload.extend_from_slice(block);
    // `SSU2_MIN_PACKET_SIZE` is the conservative budget for every family: hole
    // punches are out-of-session probes and must not depend on the configured MTU,
    // which may be larger. The budget accounts for the extra 16-byte header these
    // messages carry, and the final check below keeps the whole IP packet inside
    // 1280 bytes even when the block data has already eaten most of it.
    let budget = crate::wire::out_of_session_payload_for_mtu(
        crate::wire::SSU2_MIN_PACKET_SIZE,
        target.is_ipv6(),
    );
    if payload.len() + 3 <= budget {
        let zeros = ((rnd as usize) & 0x1F).min(budget - payload.len() - 3);
        payload.push(BlockType::Padding as u8);
        payload.extend_from_slice(&(zeros as u16).to_be_bytes());
        payload.extend(std::iter::repeat_n(0u8, zeros));
    }
    debug_assert!(
        payload.len() <= budget,
        "the hole punch payload must fit its out-of-session budget"
    );
    payload
}

/// The full-IP ceiling for `SessionConfirmed` fragments: the configured confirm cap
/// and the session ceiling, floored at the protocol minimum. Every IPv6 handshake,
/// classic or ML-KEM-768, stays at the minimum because brokered tunnels can
/// silently cap the real path, while `SessionConfirmed` fragments into up to 15
/// parts instead.
fn session_confirmed_mtu(confirm_mtu: usize, large_mtu: usize, ipv6: bool) -> usize {
    let mut mtu = confirm_mtu
        .min(large_mtu)
        .max(crate::wire::SSU2_MIN_PACKET_SIZE);
    if ipv6 {
        mtu = mtu.min(crate::wire::SSU2_MIN_PACKET_SIZE);
    }
    mtu
}

/// Whether an IPv6 UDP socket refuses IPv4-mapped traffic (`IPV6_V6ONLY`). On
/// Windows, socket2's `only_v6()` debug-asserts over the one-byte length
/// Winsock reports after `set_only_v6`, so the option is read directly.
#[cfg(windows)]
fn socket_is_ipv6_only(sock: &UdpSocket) -> bool {
    use std::os::windows::io::AsRawSocket;
    const IPPROTO_IPV6: i32 = 41;
    const IPV6_V6ONLY: i32 = 27;
    #[link(name = "ws2_32")]
    extern "system" {
        fn getsockopt(
            s: usize,
            level: i32,
            optname: i32,
            optval: *mut u8,
            optlen: *mut i32,
        ) -> i32;
    }
    let mut value: u32 = 0;
    let mut len: i32 = std::mem::size_of::<u32>() as i32;
    // SAFETY: a valid socket handle owned by `sock`, a zeroed 4-byte buffer and
    // its length outlive the call; Winsock may write only the low byte.
    let rc = unsafe {
        getsockopt(
            sock.as_raw_socket() as usize,
            IPPROTO_IPV6,
            IPV6_V6ONLY,
            (&mut value as *mut u32).cast(),
            &mut len,
        )
    };
    rc != 0 || value != 0
}

#[cfg(not(windows))]
fn socket_is_ipv6_only(sock: &UdpSocket) -> bool {
    socket2::SockRef::from(sock)
        .only_v6()
        .unwrap_or(true)
}

impl SpecUdp {
    /// The shard that owns `conn_id` (per-session state is split across [`SHARDS`]
    /// mutexes, so unrelated sessions never contend).
    fn shard(&self, conn_id: u64) -> &Mutex<Sessions> {
        &self.shards[self.lane(conn_id, SHARDS)]
    }

    /// The shard index of `conn_id`, keyed as described in [`lane_index`].
    fn lane(&self, conn_id: u64, n: usize) -> usize {
        lane_index(&self.lane_key, conn_id, n)
    }

    /// The shard index of `conn_id`, for tests and diagnostics.
    #[cfg(test)]
    fn shard_index(&self, conn_id: u64) -> usize {
        self.lane(conn_id, SHARDS)
    }

    /// Our serialized RouterInfo, as a cheap `Arc` clone that needs no engine
    /// lock.
    fn own_ri_bytes(&self) -> Arc<Vec<u8>> {
        match self.own_ri.read() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    /// The next `unacked` sequence number, per-process and used for content
    /// datagrams only.
    fn next_unacked_seq(&self) -> u64 {
        self.next_unacked_seq.fetch_add(1, Ordering::Relaxed)
    }

    /// Creates a transport on the given socket.
    ///
    /// `own_ri` is the already-signed RouterInfo in serialized form, the payload
    /// that SessionConfirmed will carry.
    pub fn new(
        sock: Arc<UdpSocket>,
        own_static: StaticSecret,
        own_intro: [u8; 32],
        own_ident_hash: [u8; 32],
        own_ri: Vec<u8>,
    ) -> (Self, mpsc::Receiver<InboundMessage>) {
        Self::new_with_sockets(sock, None, own_static, own_intro, own_ident_hash, own_ri)
    }

    /// Constructs [`SpecUdp`] with an optional separate IPv4 socket, used on
    /// FreeBSD where a dual-stack `AF_INET6` socket cannot set `IP_DONTFRAG` for
    /// IPv4.
    pub fn new_with_sockets(
        sock: Arc<UdpSocket>,
        sock_v4: Option<Arc<UdpSocket>>,
        own_static: StaticSecret,
        own_intro: [u8; 32],
        own_ident_hash: [u8; 32],
        own_ri: Vec<u8>,
    ) -> (Self, mpsc::Receiver<InboundMessage>) {
        // Best-effort `Don't Fragment`: with DF set, the kernel reports oversized
        // datagrams as `EMSGSIZE` instead of fragmenting them silently, which is
        // what `on_emsgsize` reacts.
        let mut df = crate::enable_dont_fragment(&sock);
        if let Some(v4) = &sock_v4 {
            let df4 = crate::enable_dont_fragment(v4);
            df.v4 |= df4.v4;
        }
        debug!(
            v4 = df.v4,
            v6 = df.v6,
            separate_v4 = sock_v4.is_some(),
            "SSU2: IP Don't Fragment status"
        );
        // Bounded (perf #5): an unbounded queue turned a slow router consumer into
        // unbounded memory growth. Overflow is counted and logged instead; SSU2
        // tolerates loss and the router re-requests.
        let (tx, rx) = mpsc::channel(INBOUND_QUEUE_LEN);
        let global = GlobalState {
            conn_of: HashMap::new(),
            tokens: HashMap::new(),
            outgoing_tokens: HashMap::new(),
            pending_token: HashMap::new(),
            peer_test_inbox: VecDeque::new(),
            pmtu_cache: PmtuCache::default(),
            retry_guard: RetryGuard::new(std::time::Instant::now()),
            own_static,
            own_intro,
            own_ident_hash,
            token_pruned_at: None,
        };
        let mut shards = Vec::with_capacity(SHARDS);
        for _ in 0..SHARDS {
            shards.push(Mutex::new(Sessions::new()));
        }
        (
            Self {
                sock,
                sock_v4,
                shards: Arc::new(shards),
                global: Arc::new(Mutex::new(global)),
                own_ri: Arc::new(std::sync::RwLock::new(Arc::new(own_ri))),
                next_unacked_seq: Arc::new(AtomicU64::new(1)),
                own_intro,
                lane_key: random_lane_key(),
                tx,
                inbound_dropped: Arc::new(AtomicUsize::new(0)),
                drop_next: Arc::new(AtomicUsize::new(0)),
                #[cfg(test)]
                emsgsize_cap: Arc::new(AtomicUsize::new(0)),
                #[cfg(test)]
                emsgsize_skip: Arc::new(AtomicUsize::new(0)),
                #[cfg(test)]
                emsgsize_next: Arc::new(AtomicUsize::new(0)),
                refuse_next_send: Arc::new(AtomicUsize::new(0)),
                fail_next_content_send: Arc::new(AtomicUsize::new(0)),
                send_queue_dropped: Arc::new(AtomicUsize::new(0)),
                recv_dropped: Arc::new(AtomicUsize::new(0)),
                recv_errors: Arc::new(AtomicUsize::new(0)),
                send_warn_at_ms: Arc::new(AtomicU64::new(0)),
                send_warns_suppressed: Arc::new(AtomicU64::new(0)),
                mtu_increases: Arc::new(AtomicU64::new(0)),
                mtu_decreases: Arc::new(AtomicU64::new(0)),
                mtu_blocked_resends: Arc::new(AtomicU64::new(0)),
                rto_shrinks: Arc::new(AtomicU64::new(0)),
                padding_stripped_resends: Arc::new(AtomicU64::new(0)),
                refragmented_resends: Arc::new(AtomicU64::new(0)),
                emsgsize_shrinks: Arc::new(AtomicU64::new(0)),
                probes_sent: Arc::new(AtomicU64::new(0)),
                probes_acked: Arc::new(AtomicU64::new(0)),
                tick_count: Arc::new(AtomicU64::new(0)),
                pmtu_cache_hits: Arc::new(AtomicU64::new(0)),
                df_v4: Arc::new(AtomicBool::new(df.v4)),
                df_v6: Arc::new(AtomicBool::new(df.v6)),
                #[cfg(test)]
                last_wire_len: Arc::new(AtomicUsize::new(0)),
                confirm_mtu4: Arc::new(AtomicUsize::new(CONFIRM_MTU_DEFAULT)),
                confirm_mtu6: Arc::new(AtomicUsize::new(CONFIRM_MTU_DEFAULT)),
                mtu4: Arc::new(AtomicUsize::new(SSU2_MAX_PACKET_SIZE)),
                mtu6: Arc::new(AtomicUsize::new(SSU2_MAX_PACKET_SIZE)),
                uplink4: Arc::new(std::sync::Mutex::new(UplinkMtuEstimator::new(
                    SSU2_MAX_PACKET_SIZE,
                ))),
                uplink6: Arc::new(std::sync::Mutex::new(UplinkMtuEstimator::new(
                    SSU2_MAX_PACKET_SIZE,
                ))),
                probed_uplink4: Arc::new(AtomicUsize::new(0)),
                probed_uplink6: Arc::new(AtomicUsize::new(0)),
                uplink_cb: std::sync::OnceLock::new(),
                keepalives_sent: Arc::new(AtomicUsize::new(0)),
                keepalive: Arc::new(AtomicBool::new(true)),
                relay_tag_request: Arc::new(AtomicBool::new(false)),
                relay_tag_to_issue: Arc::new(Mutex::new(None)),
                relay_enabled: Arc::new(AtomicBool::new(false)),
                pq_enabled: Arc::new(AtomicBool::new(false)),
                check_reserved: Arc::new(AtomicBool::new(true)),
                tuning: Arc::new(Tuning::default()),
                ingress_ban: std::sync::OnceLock::new(),
                state_watch: Arc::new(Mutex::new(HashMap::new())),
                pending_token_count: Arc::new(AtomicUsize::new(0)),
                half_open: Arc::new(std::sync::Mutex::new(HalfOpenTracker::default())),
                ack_sched: Arc::new(AckScheduler::default()),
                send_gate: Arc::new(std::sync::OnceLock::new()),
            },
            rx,
        )
    }

    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.sock.local_addr()?)
    }

    /// Delivers one event to the router without ever blocking the engine (perf #5).
    ///
    /// The channel is bounded: if the consumer falls behind, the event is dropped
    /// and counted. Every message here is retransmittable or re-requestable at the
    /// protocol level, since I2NP frames ride the RTO path and RouterInfos and
    /// peer tests are repeated, so dropping beats stalling every session's
    /// datagram handling behind a slow consumer.
    fn emit(&self, msg: InboundMessage) {
        if self.tx.try_send(msg).is_ok() {
            return;
        }
        let dropped = self.inbound_dropped.fetch_add(1, Ordering::Relaxed) + 1;
        if dropped % 100 == 1 {
            warn!(
                dropped,
                "ssu2 inbound channel full: event dropped (router consumer is behind)"
            );
        }
    }

    /// The total number of events dropped because the inbound channel was full.
    pub fn inbound_dropped(&self) -> usize {
        self.inbound_dropped.load(Ordering::Relaxed)
    }

    /// Whether this transport's UDP socket can carry a given address family.
    ///
    /// The engine binds one socket: a dual-stack wildcard (`::` with `IPV6_V6ONLY`
    /// off) reaches both families, while a family-specific bind can only send to
    /// its own. Dial selection consults this instead of assuming IPv6 just because
    /// the peer published a native IPv6 SSU2 address.
    pub fn supports_family(&self, ipv6: bool) -> bool {
        if !ipv6 && self.sock_v4.is_some() {
            return true;
        }
        let Ok(local) = self.sock.local_addr() else {
            return false;
        };
        match (ipv6, local) {
            (true, SocketAddr::V6(_)) => true,
            (false, SocketAddr::V4(_)) => true,
            // A dual-stack wildcard socket reaches IPv4 through IPv4-mapped destinations
            // (`udp_dest`), while an IPv6-only or address-bound socket cannot.
            (false, SocketAddr::V6(local)) => {
                local.ip().is_unspecified() && !socket_is_ipv6_only(&self.sock)
            }
            _ => false,
        }
    }

    /// Replaces the serialized RouterInfo used in outbound SessionConfirmed
    /// messages. Callers must refresh it periodically, since peers reject
    /// RouterInfos older than roughly 90 minutes.
    pub async fn set_own_ri(&self, ri: Vec<u8>) {
        if let Ok(mut guard) = self.own_ri.write() {
            *guard = Arc::new(ri);
        }
    }

    /// Silently drops the next `n` outbound datagrams, a fault injection for
    /// retransmission tests.
    pub fn set_drop_next(&self, n: usize) {
        self.drop_next.store(n, Ordering::Relaxed);
    }

    /// A test hook reporting the number of entries in the next-token table, since
    /// Retry challenges must never allocate one.
    #[cfg(test)]
    pub(crate) async fn next_token_count(&self) -> usize {
        self.global.lock().await.tokens.len()
    }

    /// A test hook reporting the inbound half-open handshakes across all shards.
    #[cfg(test)]
    pub(crate) async fn inbound_pending_count(&self) -> usize {
        self.half_open
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .inbound
            .len()
    }

    /// Refuses the next `n` messages as though the session's send queue were at
    /// its bound, a confirmed local refusal before acceptance with the message
    /// handed back by [`Self::send_with_header_or_return`], as fault injection for
    /// the session pump's retained-message retry.
    pub fn set_refuse_next_send(&self, n: usize) {
        self.refuse_next_send.store(n, Ordering::Relaxed);
    }

    /// Makes the next `n` content datagrams fail before reaching the socket with
    /// a transient error, as fault injection for the send-queue drain.
    pub fn set_fail_next_content_send(&self, n: usize) {
        self.fail_next_content_send.store(n, Ordering::Relaxed);
    }

    /// Drops any remaining queued outbound messages for a reaped session and
    /// accounts them in `send_queue_dropped`: these are the I2NP messages the
    /// transport gave up, because the session closed before they could go out,
    /// because a message failed after part of its fragments were already on the
    /// wire, or because the queue was at its bound.
    fn drop_send_queue_for_reaped(&self, g: &mut Sessions, cid: u64) {
        if let Some(q) = g.send_queue.remove(&cid) {
            if !q.is_empty() {
                self.send_queue_dropped.fetch_add(q.len(), Ordering::Relaxed);
            }
        }
    }

    pub fn send_queue_dropped(&self) -> usize {
        self.send_queue_dropped.load(Ordering::Relaxed)
    }

    /// Fault injection: parks `count` messages of `payload_len` bytes in
    /// `conn_id`'s send queue as though the peer had stopped acknowledging, and
    /// republishes its backlog, letting the embedding router test its backlog
    /// handling against the real queue.
    pub async fn inject_send_queue(&self, conn_id: u64, count: usize, payload_len: usize) {
        let mut g = self.shard(conn_id).lock().await;
        let queue = g.send_queue.entry(conn_id).or_default();
        for _ in 0..count {
            queue.push_back(QueuedI2np {
                msg: I2npMessage {
                    msg_type: i2p_i2np::msg::I2npMessageType::DataMessage,
                    payload: vec![0u8; payload_len],
                },
                header: None,
                queued_ms: epoch_ms(),
            });
        }
        g.publish_backlog(conn_id);
    }

    /// The count of datagrams dropped because their receive worker's queue was
    /// full: the receive loop never waits for a busy worker.
    pub fn recv_dropped(&self) -> usize {
        self.recv_dropped.load(Ordering::Relaxed)
    }

    /// The count of UDP receive errors seen by the receive loop.
    pub fn recv_errors(&self) -> usize {
        self.recv_errors.load(Ordering::Relaxed)
    }

    /// The number of RTO-driven MTU decreases applied across all sessions, an
    /// observability counter that surfaces in `/api/status`.
    pub fn rto_shrinks(&self) -> u64 {
        self.rto_shrinks.load(Ordering::Relaxed)
    }

    /// The number of RTO resends that dropped a Padding block because the path
    /// shrank.
    pub fn padding_stripped_resends(&self) -> u64 {
        self.padding_stripped_resends.load(Ordering::Relaxed)
    }

    /// The number of RTO resends that re-fragmented an oversized I2NP message
    /// under the current, smaller MTU.
    pub fn refragmented_resends(&self) -> u64 {
        self.refragmented_resends.load(Ordering::Relaxed)
    }

    /// The number of stored fragments released without delivery after the path
    /// shrank below them.
    pub fn mtu_blocked_resends(&self) -> u64 {
        self.mtu_blocked_resends.load(Ordering::Relaxed)
    }

    /// Counts a real `data_mtu` transition: the observability counters must follow
    /// the value in both directions, including the decrease that a positive ACK can
    /// apply while the smoothed loss ratio is still high. Without this only the RTO
    /// and `EMSGSIZE` paths were visible, and the console could show a shrinking
    /// session with `decreases = 0`.
    fn note_mtu_transition(&self, before: usize, after: usize) {
        if !i2p_metrics::diag::is_enabled(i2p_metrics::DiagGroup::Transport) {
            return;
        }
        if after > before {
            self.mtu_increases.fetch_add(1, Ordering::Relaxed);
        } else if after < before {
            self.mtu_decreases.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// The number of `EMSGSIZE` socket errors that actually lowered a session's
    /// MTU, non-zero only when `Don't Fragment` is active.
    pub fn emsgsize_shrinks(&self) -> u64 {
        self.emsgsize_shrinks.load(Ordering::Relaxed)
    }

    /// The counts of PLPMTUD probes sent and acknowledged.
    pub fn probe_counters(&self) -> (u64, u64) {
        (
            self.probes_sent.load(Ordering::Relaxed),
            self.probes_acked.load(Ordering::Relaxed),
        )
    }

    /// The number of sessions whose starting MTU came from the peer PMTU cache.
    pub fn pmtu_cache_hits(&self) -> u64 {
        self.pmtu_cache_hits.load(Ordering::Relaxed)
    }

    /// The `Don't Fragment` status per family as applied to the socket,
    /// `(v4, v6)`.
    pub fn df_status(&self) -> (bool, bool) {
        (
            self.df_v4.load(Ordering::Relaxed),
            self.df_v6.load(Ordering::Relaxed),
        )
    }

    /// The peer PMTU cache as
    /// `(live entries, hits, min cached MTU, max cached MTU)`, used by the console
    /// and by tests.
    pub async fn pmtu_cache_stats(&self) -> (usize, u64, usize, usize) {
        let g = self.global.lock().await;
        let (entries, min_mtu, max_mtu) = g.pmtu_cache.stats(Instant::now());
        (
            entries,
            self.pmtu_cache_hits.load(Ordering::Relaxed),
            min_mtu,
            max_mtu,
        )
    }

    /// A live MTU snapshot of the whole engine.
    ///
    /// One pass over the shards, taking one shard lock at a time and counting only
    /// `Established` data-path sessions: handshake state carries the initial 1280
    /// regardless of the path and would skew every average. The PMTU cache is read
    /// after the walk, so the global lock is never held while a shard lock is
    /// taken.
    ///
    /// The same single pass captures both [`SendQueueStats`] and
    /// [`Ssu2MtuSnapshot`] for `/api/status`, locking each SSU2 shard once instead
    /// of walking all shards twice in a row.
    pub async fn status_snapshots(&self) -> (SendQueueStats, Ssu2MtuSnapshot) {
        let now = epoch_ms();
        let mut queue_stats = SendQueueStats::default();
        let mut oldest_queued_ms: Option<u64> = None;
        let mut all = SessionMtuGroupAcc::default();
        let mut v4 = SessionMtuGroupAcc::default();
        let mut v6 = SessionMtuGroupAcc::default();
        for shard in self.shards.iter() {
            let g = shard.lock().await;
            for q in g.send_queue.values() {
                if q.is_empty() {
                    continue;
                }
                queue_stats.messages += q.len() as u64;
                queue_stats.bytes += q.bytes as u64;
                if let Some(ts) = q.oldest_queued_ms() {
                    oldest_queued_ms = Some(oldest_queued_ms.map_or(ts, |min| min.min(ts)));
                }
            }
            for conn_id in g.registry.conn_ids() {
                let Some(session) = g.registry.by_conn(conn_id) else {
                    continue;
                };
                if session.state != SpecState::Established {
                    continue;
                }
                let info = PeerMtuInfo::from_session(session);
                all.push(&info);
                if info.ipv6 {
                    v6.push(&info);
                } else {
                    v4.push(&info);
                }
            }
        }
        queue_stats.oldest_age_ms = oldest_queued_ms.map_or(0, |ts| now.saturating_sub(ts));
        let mtu = self.finish_mtu_snapshot(all, v4, v6).await;
        (queue_stats, mtu)
    }

    async fn finish_mtu_snapshot(
        &self,
        all: SessionMtuGroupAcc,
        v4: SessionMtuGroupAcc,
        v6: SessionMtuGroupAcc,
    ) -> Ssu2MtuSnapshot {
        let (cache_entries, cache_hits, cache_min, cache_max) = self.pmtu_cache_stats().await;
        let (probes_sent, probes_acked) = self.probe_counters();
        let (df_v4, df_v6) = self.df_status();
        // Uplink sample ages are scanner timers. The snapshot is a pure read: it
        // never prunes a window nor fires the uplink callback while `/api/status`
        // is being rendered.
        let now_ms = monotonic_ms();
        let (probed_uplink4, uplink_samples4) = self.uplink_peek(false, now_ms);
        let (probed_uplink6, uplink_samples6) = self.uplink_peek(true, now_ms);
        // The engine values are the ones that actually apply to a new session,
        // namely the configured base capped by the consensus.
        let engine_mtu4 = self.mtu_for(false).min(probed_uplink4.unwrap_or(usize::MAX));
        let engine_mtu6 = self.mtu_for(true).min(probed_uplink6.unwrap_or(usize::MAX));
        Ssu2MtuSnapshot {
            engine_mtu4,
            engine_mtu6,
            max_payload4: crate::wire::data_payload_for_mtu(engine_mtu4, false),
            max_payload6: crate::wire::data_payload_for_mtu(engine_mtu6, true),
            confirm_mtu4: self.confirm_mtu_for(false),
            confirm_mtu6: self.confirm_mtu_for(true),
            df_v4,
            df_v6,
            all: all.finish(),
            v4: v4.finish(),
            v6: v6.finish(),
            counters: Ssu2MtuCounters {
                increases: self.mtu_increases.load(Ordering::Relaxed),
                decreases: self.mtu_decreases.load(Ordering::Relaxed),
                rto_shrinks: self.rto_shrinks.load(Ordering::Relaxed),
                emsgsize_shrinks: self.emsgsize_shrinks.load(Ordering::Relaxed),
                probes_sent,
                probes_acked,
                padding_stripped_resends: self.padding_stripped_resends.load(Ordering::Relaxed),
                refragmented_resends: self.refragmented_resends.load(Ordering::Relaxed),
                mtu_blocked_resends: self.mtu_blocked_resends.load(Ordering::Relaxed),
            },
            pmtu_cache: PmtuCacheSnapshot {
                entries: cache_entries,
                hits: cache_hits,
                min_mtu: (cache_entries > 0).then_some(cache_min),
                max_mtu: (cache_entries > 0).then_some(cache_max),
            },
            probed_uplink4,
            probed_uplink6,
            uplink_samples4,
            uplink_samples6,
        }
    }

    /// A pure read: the uplink windows are peeked, not aged, so rendering
    /// `/api/status` never mutates state nor fires the uplink callback.
    pub async fn mtu_snapshot(&self) -> Ssu2MtuSnapshot {
        let mut all = SessionMtuGroupAcc::default();
        let mut v4 = SessionMtuGroupAcc::default();
        let mut v6 = SessionMtuGroupAcc::default();
        for shard in self.shards.iter() {
            let g = shard.lock().await;
            for conn_id in g.registry.conn_ids() {
                let Some(session) = g.registry.by_conn(conn_id) else {
                    continue;
                };
                if session.state != SpecState::Established {
                    continue;
                }
                let info = PeerMtuInfo::from_session(session);
                all.push(&info);
                if info.ipv6 {
                    v6.push(&info);
                } else {
                    v4.push(&info);
                }
            }
        }
        self.finish_mtu_snapshot(all, v4, v6).await
    }

    /// The per-session MTU for a small set of connIDs, as one `/api/peers` page
    /// needs; it takes one shard lock per represented shard instead of walking the
    /// whole engine.
    pub async fn session_mtu_by_conn(&self, conn_ids: &[u64]) -> HashMap<u64, PeerMtuInfo> {
        let mut by_shard: Vec<Vec<u64>> = vec![Vec::new(); SHARDS];
        for &conn_id in conn_ids {
            by_shard[self.lane(conn_id, SHARDS)].push(conn_id);
        }
        let mut out = HashMap::new();
        for (index, ids) in by_shard.into_iter().enumerate() {
            if ids.is_empty() {
                continue;
            }
            let g = self.shards[index].lock().await;
            for conn_id in ids {
                if let Some(session) = g.registry.by_conn(conn_id) {
                    if session.state == SpecState::Established {
                        out.insert(conn_id, PeerMtuInfo::from_session(session));
                    }
                }
            }
        }
        out
    }

    /// The aggregate of every per-session send queue: how many I2NP messages are
    /// waiting, how many bytes they hold, and how long the oldest one has been
    /// waiting.
    ///
    /// Sampled by the resource report, it takes the shard locks in turn rather than
    /// one global lock, and each non-empty queue contributes its cached counters in
    /// O(1), so the walk is O(sessions).
    ///
    /// The age comes from the oldest message anywhere in the walk, not from the
    /// first one met: a fresh message in an early shard must not hide a queue
    /// stalled for minutes in a later one.
    pub async fn send_queue_stats(&self) -> SendQueueStats {
        self.send_queue_stats_at(epoch_ms()).await
    }

    async fn send_queue_stats_at(&self, now: u64) -> SendQueueStats {
        let mut stats = SendQueueStats::default();
        let mut oldest_queued_ms: Option<u64> = None;
        for shard in self.shards.iter() {
            let g = shard.lock().await;
            for q in g.send_queue.values() {
                if q.is_empty() {
                    continue;
                }
                stats.messages += q.len() as u64;
                stats.bytes += q.bytes as u64;
                if let Some(ts) = q.oldest_queued_ms() {
                    oldest_queued_ms = Some(oldest_queued_ms.map_or(ts, |min| min.min(ts)));
                }
            }
        }
        stats.oldest_age_ms = oldest_queued_ms.map_or(0, |ts| now.saturating_sub(ts));
        stats
    }

    /// Consumes one pending content-send fault.
    fn take_fail_next_content_send(&self) -> bool {
        self.fail_next_content_send
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
            .is_ok()
    }

    /// A test hook: simulates a route whose MTU is `cap` bytes in full IP size, so
    /// the next `count` oversized datagrams are refused with `EMSGSIZE` after
    /// `skip` of them are allowed to pass, letting a test target a later fragment
    /// deterministically.
    #[cfg(test)]
    pub(crate) fn set_injected_emsgsize(&self, cap: usize, skip: usize, count: usize) {
        self.emsgsize_cap.store(cap, Ordering::Relaxed);
        self.emsgsize_skip.store(skip, Ordering::Relaxed);
        self.emsgsize_next.store(count, Ordering::Relaxed);
    }

    /// Consumes one injected `EMSGSIZE` for a datagram of `wire_len` bytes.
    #[cfg(test)]
    fn take_injected_emsgsize(&self, addr: SocketAddr, wire_len: usize) -> bool {
        let cap = self.emsgsize_cap.load(Ordering::Relaxed);
        if cap == 0 {
            return false;
        }
        let ip_udp = if addr.is_ipv6() {
            crate::wire::SSU2_IPV6_HEADER_SIZE
        } else {
            crate::wire::SSU2_IPV4_HEADER_SIZE
        } + crate::wire::SSU2_UDP_HEADER_SIZE;
        if wire_len.saturating_add(ip_udp) <= cap {
            return false;
        }
        if self
            .emsgsize_skip
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
            .is_ok()
        {
            return false;
        }
        self.emsgsize_next
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
            .is_ok()
    }

    /// Consumes one pending send-queue refusal fault.
    fn take_refuse_next_send(&self) -> bool {
        self.refuse_next_send
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
            .is_ok()
    }

    /// Caps the full IP size used to build and fragment SessionConfirmed for both
    /// address families, kept for API compatibility.
    pub fn set_confirm_mtu(&self, mtu: usize) {
        self.set_confirm_mtu_pair(mtu, mtu);
    }

    /// Caps the `SessionConfirmed` full IP packet size per address family (see
    /// [`Self::confirm_mtu_for`]).
    pub fn set_confirm_mtu_pair(&self, mtu4: usize, mtu6: usize) {
        self.confirm_mtu4.store(mtu4.max(64), Ordering::Relaxed);
        self.confirm_mtu6.store(mtu6.max(64), Ordering::Relaxed);
    }

    /// The `SessionConfirmed` IP-size ceiling for one address family.
    ///
    /// The unit is the same as [`Self::mtu_for`], a full IP packet, so the two can
    /// be compared and capped together.
    pub fn confirm_mtu_for(&self, ipv6: bool) -> usize {
        if ipv6 {
            self.confirm_mtu6.load(Ordering::Relaxed)
        } else {
            self.confirm_mtu4.load(Ordering::Relaxed)
        }
    }

    /// Whether path challenges are skipped for sources in reserved or private
    /// ranges, the `IsCheckReserved` policy enabled by default, since such sources
    /// are never a public migration target.
    pub fn set_check_reserved(&self, on: bool) {
        self.check_reserved.store(on, Ordering::Relaxed);
    }

    fn check_reserved(&self) -> bool {
        self.check_reserved.load(Ordering::Relaxed)
    }

    /// Installs the ingress ban filter: datagrams that would open a new inbound
    /// session from a matching source are dropped without a reply. Established
    /// sessions are routed before this check and are unaffected.
    pub fn set_ingress_ban_check(
        &self,
        check: Arc<dyn Fn(std::net::IpAddr) -> bool + Send + Sync>,
    ) {
        let _ = self.ingress_ban.set(check);
    }

    /// A test hook: freezes every subsequent `Self::send_to` until a permit is
    /// added to `gate`. A permit is handed back when the send completes, so one
    /// `add_permits(1)` releases the frozen datagram and everything after it.
    pub fn set_send_gate(&self, gate: Arc<tokio::sync::Semaphore>) {
        let _ = self.send_gate.set(gate);
    }

    /// Sets the configured path MTU per address family (`ssu2.mtu4` and
    /// `ssu2.mtu6`), clamped to 1280..=1500 with 0 meaning the default of 1500. New
    /// sessions pick it up at creation, live sessions follow before their next
    /// datagram, and a raised ceiling re-arms their scan.
    pub fn set_mtu(&self, mtu4: usize, mtu6: usize) {
        let mtu4 = crate::wire::clamp_mtu(mtu4);
        let mtu6 = crate::wire::clamp_mtu(mtu6);
        let was4 = self.mtu4.swap(mtu4, Ordering::Relaxed);
        let was6 = self.mtu6.swap(mtu6, Ordering::Relaxed);
        // The uplink consensus is relative to the configured base, so both windows
        // are re-evaluated against the new ceiling; their sample ages use the
        // monotonic clock.
        let now_ms = monotonic_ms();
        for (ipv6, est, base) in [
            (false, &self.uplink4, mtu4),
            (true, &self.uplink6, mtu6),
        ] {
            let next = {
                let mut e = est.lock().unwrap_or_else(|p| p.into_inner());
                e.set_base_mtu(base);
                e.infer(now_ms)
            };
            self.store_inferred_uplink(ipv6, next);
        }
        // A new base re-frames the consensus even when its numeric value survives
        // the change, and the router must still re-read the pair it publishes.
        if was4 != mtu4 || was6 != mtu6 {
            if let Some(cb) = self.uplink_cb.get() {
                cb(self.probed_uplink(false), self.probed_uplink(true));
            }
        }
    }

    /// The configured path MTU as it applies to one address family.
    pub fn mtu_for(&self, ipv6: bool) -> usize {
        if ipv6 {
            self.mtu6.load(Ordering::Relaxed)
        } else {
            self.mtu4.load(Ordering::Relaxed)
        }
    }

    /// Refreshes one family's uplink consensus window and returns the inferred
    /// ceiling together with the number of distinct subnets backing it. It is
    /// called once a second from the maintenance tick, so stale witnesses expire in
    /// the background instead of on `/api/status`.
    fn uplink_window(&self, ipv6: bool, now_ms: u64) -> (Option<usize>, usize) {
        let est = if ipv6 { &self.uplink6 } else { &self.uplink4 };
        let (next, samples) = {
            let mut e = est.lock().unwrap_or_else(|p| p.into_inner());
            let next = e.infer(now_ms);
            (next, e.sample_count(now_ms))
        };
        self.store_inferred_uplink(ipv6, next);
        (next, samples)
    }

    /// A read-only consensus view for `/api/status`: nothing is pruned, stored or
    /// notified.
    fn uplink_peek(&self, ipv6: bool, now_ms: u64) -> (Option<usize>, usize) {
        let est = if ipv6 { &self.uplink6 } else { &self.uplink4 };
        let e = est.lock().unwrap_or_else(|p| p.into_inner());
        e.peek(now_ms)
    }

    /// Feeds one proven ceiling for a peer into the consensus window.
    fn observe_uplink_sample(&self, ipv6: bool, peer_ip: IpAddr, proven_mtu: usize, now_ms: u64) {
        let est = if ipv6 { &self.uplink6 } else { &self.uplink4 };
        let next = {
            let mut e = est.lock().unwrap_or_else(|p| p.into_inner());
            e.observe(peer_ip, proven_mtu, now_ms)
        };
        self.store_inferred_uplink(ipv6, next);
    }

    /// Feeds the result of a finished in-band scan into the uplink consensus.
    ///
    /// A scan proves something about our own uplink only when the kernel really
    /// enforced `Don't Fragment` for the family (with DF off it fragments silently,
    /// RFC 8899 section 3), when the peer did not cap the path itself, and when
    /// the session could probe the whole base. A session already capped by the
    /// consensus proves only that cap, so it must not refresh the very witness
    /// that capped it, unless it proves a size above the current ceiling, which is
    /// genuine growth and always valid.
    fn note_scan_sample(&self, session: &mut SpecSession) {
        // The transport-owned scan flags are first kept in sync with the live
        // ceiling: an administrative base change may have landed while the scan was
        // running.
        self.apply_session_mtu_cap(session);
        let Some(proven) = session.take_scan_sample() else {
            return;
        };
        let full_scan = session.is_full_base_scan();
        if session.has_reprobe_ticket() {
            session.set_reprobe_ticket(false);
        }
        let ipv6 = session.ipv6();
        let (df4, df6) = self.df_status();
        let df = if ipv6 { df6 } else { df4 };
        let base = self.mtu_for(ipv6);
        let peer_uncapped = session.peer_mtu().is_none_or(|m| m >= base);
        // A pre-capped scan (by consensus or by a cached per-peer ceiling) may only
        // report genuine growth above an already-inferred uplink ceiling, while a
        // full-base scan, including one narrowed mid-scan by local `EMSGSIZE`, always
        // reports its proven floor.
        let grows = self.probed_uplink(ipv6).is_some_and(|cur| proven > cur);
        if !df {
            debug!(
                proven_mtu = proven,
                ipv6,
                "SSU2 MTU scan sample ignored: Don't Fragment is off"
            );
        } else if peer_uncapped && (full_scan || grows) {
            if let Some(addr) = session.peer_addr() {
                self.observe_uplink_sample(ipv6, addr.ip(), proven, monotonic_ms());
            }
        }
        self.apply_session_mtu_cap(session);
    }

    fn store_inferred_uplink(&self, ipv6: bool, next: Option<usize>) {
        let slot = if ipv6 {
            &self.probed_uplink6
        } else {
            &self.probed_uplink4
        };
        let raw = next.unwrap_or(0);
        if slot.swap(raw, Ordering::Relaxed) == raw {
            return;
        }
        if let Some(cb) = self.uplink_cb.get() {
            cb(self.probed_uplink(false), self.probed_uplink(true));
        }
    }

    /// Whether enough independent subnets have completed an MTU scan to know our
    /// own uplink for `ipv6`, whether it is capped below `base_mtu` or the full
    /// `base_mtu` was proven, as on GCP where `1460 == base_mtu`.
    fn has_uplink_consensus(&self, ipv6: bool, now_ms: u64) -> bool {
        let est = if ipv6 { &self.uplink6 } else { &self.uplink4 };
        est.lock()
            .unwrap_or_else(|p| p.into_inner())
            .has_consensus(now_ms)
    }

    /// The consensus ceiling of our own uplink for one family, `None` when the
    /// configured MTU is not capped below the base.
    pub fn probed_uplink(&self, ipv6: bool) -> Option<usize> {
        let raw = if ipv6 {
            self.probed_uplink6.load(Ordering::Relaxed)
        } else {
            self.probed_uplink4.load(Ordering::Relaxed)
        };
        (raw != 0).then_some(raw)
    }

    /// Installs the uplink-ceiling callback, called with `(v4, v6)` whenever the
    /// inferred value changes. It runs on the datagram and tick paths, possibly
    /// while a shard lock is held, so it must not block nor call back into the
    /// engine.
    pub fn set_uplink_probe_callback(&self, cb: UplinkProbeCallback) {
        let _ = self.uplink_cb.set(cb);
    }

    /// Forgets everything inferred about our own uplink: a new network interface or
    /// socket invalidates every witness even when the configured base stays the
    /// same. The router is notified so that it re-reads the pair it publishes.
    pub fn reset_uplink_consensus(&self) {
        for est in [&self.uplink4, &self.uplink6] {
            let mut e = est.lock().unwrap_or_else(|p| p.into_inner());
            e.reset();
        }
        self.probed_uplink4.store(0, Ordering::Relaxed);
        self.probed_uplink6.store(0, Ordering::Relaxed);
        if let Some(cb) = self.uplink_cb.get() {
            cb(None, None);
        }
    }

    /// The path MTU for a new session: the configured base capped by the uplink
    /// consensus. The once-per-interval full-range ticket is not spent here, since
    /// a dial that never completes would burn it, but when the session reaches
    /// `Established` (see `note_established`).
    fn new_session_mtu(&self, ipv6: bool, now_ms: u64) -> usize {
        self.effective_mtu_for(ipv6, now_ms)
    }

    /// The path MTU for a session that must (re)derive its ceiling, for example
    /// after a migration. It is a pure read.
    fn effective_mtu_for(&self, ipv6: bool, now_ms: u64) -> usize {
        let base = self.mtu_for(ipv6);
        base.min(self.uplink_peek(ipv6, now_ms).0.unwrap_or(base))
    }

    /// The ceiling applied to new datagrams of a family right now: the configured
    /// base capped by the stored consensus. This uses pure atomic reads and is safe
    /// to call under a shard lock.
    fn effective_mtu_cap(&self, ipv6: bool) -> usize {
        let base = self.mtu_for(ipv6);
        base.min(self.probed_uplink(ipv6).unwrap_or(base))
    }

    /// Whether a session's scanner covers the whole configured base MTU. Only such
    /// a scan proves something about our own uplink: one capped below the base
    /// proves at most the cap that the engine, the peer or a local route fact
    /// already imposed.
    fn session_scans_full_base(&self, session: &SpecSession) -> bool {
        let base = self.mtu_for(session.ipv6());
        let origin_ok = if session.scan_origin_mtu() > 0 {
            session.scan_origin_mtu() >= base
        } else {
            session.path_mtu() >= base
                && session.route_ceiling_cap().is_none_or(|c| c >= base)
        };
        origin_ok && session.peer_mtu().is_none_or(|m| m >= base)
    }

    /// A session has just reached `Established`: the once-per-re-probe-interval
    /// full-range ticket is claimed here instead of at the dial, so a handshake
    /// that never completes does not burn it. When the peer and route allow the
    /// base, the ticket lifts a consensus-capped session back to it, and the
    /// session then scans the full range, whose result may lift the consensus
    /// itself.
    fn note_established(&self, session: &mut SpecSession, now_ms: u64) {
        let ipv6 = session.ipv6();
        let base = self.mtu_for(ipv6);
        let peer_ok = session.peer_mtu().is_none_or(|m| m >= base);
        let route_ok = session.route_ceiling_cap().is_none_or(|c| c >= base);
        if peer_ok && route_ok && session.path_mtu() < base {
            let est = if ipv6 { &self.uplink6 } else { &self.uplink4 };
            let (inferred, ticket) = {
                let mut e = est.lock().unwrap_or_else(|p| p.into_inner());
                // The consensus may have grown stale while the handshake was in progress.
                let inferred = e.infer(now_ms);
                let ticket = inferred.is_some() && e.allow_full_scan(now_ms);
                (inferred, ticket)
            };
            self.store_inferred_uplink(ipv6, inferred);
            if ticket {
                session.set_reprobe_ticket(true);
                session.set_path_mtu(base);
            }
        }
        let full = self.session_scans_full_base(session);
        session.set_full_base_scan(full);
    }

    /// Follows an engine ceiling change on a live session: a lowered cap applies
    /// before the next datagram is packed, and a raised one re-opens the scan
    /// range. A session holding the periodic re-probe ticket stays bounded only by
    /// the configured base until its scan ends.
    fn apply_session_mtu_cap(&self, session: &mut SpecSession) {
        let eff = if session.has_reprobe_ticket() {
            self.mtu_for(session.ipv6())
        } else {
            self.effective_mtu_cap(session.ipv6())
        };
        if eff != session.path_mtu() {
            session.set_path_mtu(eff);
        }
        let full = self.session_scans_full_base(session);
        session.set_full_base_scan(full);
    }

    /// The maximum plaintext data-datagram payload for a path MTU of the given
    /// family, adjusting the size to the IP and UDP headers of that family.
    pub fn max_payload_for(&self, ipv6: bool) -> usize {
        crate::wire::data_payload_for_mtu(self.mtu_for(ipv6), ipv6)
    }

    /// Enables or disables the PQ hybrid SSU2 handshake of the ssu2-hybrid
    /// specification. It is disabled by default, and the router sets it from its
    /// config; when enabled, version-4 inbound requests are processed where the
    /// MTU permits, and outbound sessions to `pq=4` peers can opt in through
    /// [`Self::connect_with_mtu_and_pq`].
    pub fn set_pq_enabled(&self, enabled: bool) {
        self.pq_enabled.store(enabled, Ordering::Relaxed);
    }

    /// Whether the hybrid handshake has been enabled (see
    /// [`Self::set_pq_enabled`]).
    pub fn pq_enabled(&self) -> bool {
        self.pq_enabled.load(Ordering::Relaxed)
    }

    /// Applies live engine tuning (`ssu2_idle_timeout_secs`,
    /// `ssu2_token_max_age_secs`, `ssu2_half_open_limit`). It takes effect on the
    /// next tick or datagram, with no restart required.
    pub fn set_tuning(
        &self,
        idle_timeout_secs: u64,
        token_expiration_secs: u64,
        half_open_limit: usize,
    ) {
        self.tuning
            .set(idle_timeout_secs, token_expiration_secs, half_open_limit);
    }

    /// Overrides the path-challenge timeout, whose default is
    /// [`PATH_CHALLENGE_TIMEOUT`], the 72 s cleanup tick. This is a test knob;
    /// production keeps the default.
    pub fn set_path_challenge_timeout(&self, secs: u64) {
        self.tuning
            .path_challenge_timeout_secs
            .store(secs.max(1), Ordering::Relaxed);
    }

    /// Overrides the incomplete-fragment cleanup timeout, whose default is 30 s,
    /// the published incomplete-messages cleanup timeout. This is a test knob;
    /// production keeps the default.
    pub fn set_incomplete_cleanup_timeout(&self, secs: u64) {
        self.tuning
            .incomplete_cleanup_timeout_secs
            .store(secs.max(1), Ordering::Relaxed);
    }

    /// The receive loop: dispatches incoming datagrams and runs the handshake
    /// retransmit timer, forever until the socket errors.
    ///
    /// Datagrams are handed to a small pool of worker tasks instead of being
    /// processed inline. The loop therefore keeps draining the socket while a
    /// worker sits inside the session state machine or awaits its UDP replies, so a
    /// burst of handshakes no longer stalls the receive path and its kernel buffer
    /// behind one slow datagram.
    ///
    /// Ordering is preserved per session, since every datagram of one `conn_id`
    /// maps to the same worker queue; SSU2 tolerates reordering on the wire, but a
    /// handshake state machine must see its own messages in the order they
    /// arrived.
    pub async fn run(&self) {
        /// Recycled datagram buffers (perf #3): a worker hands the `Vec<u8>` that
        /// carried a datagram back after processing it, so a steady stream needs no
        /// allocation per packet.
        const POOL_LEN: usize = 64;
        let (pool_tx, mut pool_rx) = mpsc::channel::<Vec<u8>>(POOL_LEN);
        let (dispatch, receivers) = DatagramDispatch::new(
            RECV_WORKERS,
            RECV_WORKER_QUEUE_LEN,
            self.recv_dropped.clone(),
            self.lane_key,
        );
        for mut rx in receivers {
            let me = self.clone();
            let pool_tx = pool_tx.clone();
            // Detached: the queues closing ends each worker, which happens as soon as
            // the receive loop, and thus `self`, is dropped.
            tokio::spawn(async move {
                while let Some((conn_id, addr, mut datagram)) = rx.recv().await {
                    me.handle_datagram_routed(addr, &datagram, conn_id).await;
                    datagram.clear();
                    // `try_send` keeps the pool bounded: a full pool just means the buffer is
                    // dropped and re-allocated later.
                    let _ = pool_tx.try_send(datagram);
                }
            });
        }
        // Maintenance runs in its own task: the tick walks every shard and awaits
        // its sends, and while it ran inside this `select!` the socket was not read
        // at all. The task is aborted when the receive loop ends or is dropped,
        // like the workers above.
        let _ticker = {
            let me = self.clone();
            AbortOnDrop(tokio::spawn(async move {
                let mut interval = tokio::time::interval(MAINTENANCE_TICK_INTERVAL);
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    interval.tick().await;
                    me.tick().await;
                }
            }))
        };
        let mut rx_batch: Vec<(Vec<u8>, SocketAddr)> =
            Vec::with_capacity(crate::batch_io::UDP_BATCH_SIZE);
        let mut rx_scratch = crate::batch_io::RecvBatchScratch::new();
        loop {
            rx_batch.clear();
            let recv_res = if let Some(v4) = &self.sock_v4 {
                let from_v4 = tokio::select! {
                    r = self.sock.readable() => {
                        match r {
                            Ok(()) => Ok(false),
                            Err(e) => Err(e),
                        }
                    }
                    r = v4.readable() => {
                        match r {
                            Ok(()) => Ok(true),
                            Err(e) => Err(e),
                        }
                    }
                };
                match from_v4 {
                    Ok(true) => crate::batch_io::try_recv_batch(
                        v4,
                        &mut rx_batch,
                        &mut pool_rx,
                        &mut rx_scratch,
                    ),
                    Ok(false) => crate::batch_io::try_recv_batch(
                        &self.sock,
                        &mut rx_batch,
                        &mut pool_rx,
                        &mut rx_scratch,
                    ),
                    Err(e) => Err(e),
                }
            } else {
                match self.sock.readable().await {
                    Ok(()) => crate::batch_io::try_recv_batch(
                        &self.sock,
                        &mut rx_batch,
                        &mut pool_rx,
                        &mut rx_scratch,
                    ),
                    Err(e) => Err(e),
                }
            };
            match recv_res {
                Ok(0) => continue,
                Ok(_) => {
                    let mut batch_bytes = 0u64;
                    let mut batch_pkts = 0u64;
                    for (mut datagram, raw_addr) in rx_batch.drain(..) {
                        batch_bytes += datagram.len() as u64;
                        batch_pkts += 1;
                        let addr = canonical_addr(raw_addr);
                        // Routes by connection id; a datagram whose header does not unmask is not
                        // one of ours and only needs a `false` answer, so it is handled here.
                        match unmask_conn_id(&self.own_intro, &datagram) {
                            Some(conn_id) => {
                                // Never waits: a full worker queue drops this datagram, counted, since SSU2
                                // retransmits, instead of stopping the socket for the other workers.
                                if let Dispatched::Closed(mut datagram) =
                                    dispatch.dispatch(conn_id, addr, datagram)
                                {
                                    // The worker pool is gone, so the datagram is served inline rather than
                                    // dropped.
                                    self.handle_datagram_routed(addr, &datagram, conn_id).await;
                                    datagram.clear();
                                    let _ = pool_tx.try_send(datagram);
                                }
                            }
                            None => {
                                self.handle_datagram(addr, &datagram).await;
                                datagram.clear();
                                let _ = pool_tx.try_send(datagram);
                            }
                        }
                    }
                    if batch_bytes > 0 {
                        i2p_metrics::METRICS
                            .ssu2_wire_in
                            .add_batch(batch_bytes, batch_pkts);
                    }
                }
                Err(e) => {
                    // UDP sockets surface ICMP errors, such as port unreachable from a previous
                    // send, as a transient receive error: Windows reports `WSAECONNRESET` (10054,
                    // suppressed at bind where the operating system allows it) and Linux reports
                    // `ECONNREFUSED`. They say nothing about the next datagram, so reading resumes
                    // immediately, and only an unexpected error backs off for 10 ms. The transport
                    // is never killed over either, since such errors are ignored by the reference
                    // behaviour.
                    self.recv_errors.fetch_add(1, Ordering::Relaxed);
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionRefused
                    ) {
                        trace!(?e, "spec ssu2 udp recv: ICMP error from an earlier send");
                    } else {
                        debug!(
                            ?e,
                            code = e.raw_os_error(),
                            "spec ssu2 udp recv error (transient, continuing)"
                        );
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                }
            }
        }
    }

    /// Initiator: sends a TokenRequest to learn a fresh outgoing token when no
    /// outgoing token is known. The responder answers with a Retry carrying the
    /// token, which is stored and used by the next `connect` call.
    pub async fn request_token(&self, addr: SocketAddr, peer_intro: [u8; 32]) -> Result<()> {
        let req = {
            let mut guard = self.global.lock().await;
            let g = &mut *guard;
            let source_conn = g.next_conn_id();
            let dest_conn = g.next_conn_id();
            let now_ms = epoch_ms();
            let req = crate::handshake_spec::build_token_request(
                &peer_intro,
                source_conn,
                dest_conn,
                rand_u32_nonzero(),
                crate::handshake_spec::SSU2_VERSION_CLASSIC,
                now_ms,
            );
            g.pending_token
                .insert(addr, (source_conn, dest_conn, peer_intro, Instant::now()));
            self.pending_token_count
                .store(g.pending_token.len(), Ordering::Relaxed);
            req
        };
        self.send_to(addr, &req).await;
        Ok(())
    }

    /// The outgoing token learned through a Retry for this endpoint, if it is
    /// still fresh.
    pub async fn outgoing_token_for(&self, addr: SocketAddr) -> Option<u64> {
        let g = self.global.lock().await;
        g.outgoing_tokens
            .get(&addr)
            .filter(|(_, exp)| *exp > std::time::Instant::now())
            .map(|(t, _)| *t)
    }

    /// The number of keepalive data packets sent, for metrics and tests.
    pub fn keepalives_sent(&self) -> usize {
        self.keepalives_sent.load(Ordering::Relaxed)
    }

    /// Enables or disables keepalive pings, enabled by default.
    pub fn set_keepalive(&self, enabled: bool) {
        self.keepalive.store(enabled, Ordering::Relaxed);
    }

    /// Marks or unmarks a session that must be kept alive with periodic
    /// keepalives; only introducer sessions are kept alive this way, while all
    /// others are left to expire quietly through the idle timeout.
    pub async fn set_keepalive_conn(&self, conn_id: u64, on: bool) {
        let mut g = self.shard(conn_id).lock().await;
        if on {
            g.keepalive_conns.insert(conn_id);
        } else {
            g.keepalive_conns.remove(&conn_id);
        }
    }

    /// As initiator, includes a RelayTagRequest block in the next SessionRequest,
    /// the firewalled introducer role.
    pub fn set_relay_tag_request(&self, request: bool) {
        self.relay_tag_request.store(request, Ordering::Relaxed);
    }

    /// As responder, the introducer relay tag to publish when a peer requests
    /// one.
    pub async fn set_relay_tag(&self, tag: Option<u32>) {
        let mut t = self.relay_tag_to_issue.lock().await;
        *t = tag;
    }

    /// As responder, enables the introducer (Bob) role: every inbound session
    /// that requests a relay tag receives its own random tag, which
    /// [`Self::find_relay_session`] maps back when forwarding incoming
    /// RelayRequests to the target session.
    pub fn set_relay_enabled(&self, enabled: bool) {
        self.relay_enabled.store(enabled, Ordering::Relaxed);
    }

    /// The incoming token for a remote endpoint, handed out in a relay response so
    /// that the peer's eventual SessionRequest passes our token check.
    ///
    /// The token is stateless, a keyed hash of the endpoint, so it never allocates
    /// table state and stays valid for the same 5 to 10 s a stored Retry token
    /// used.
    pub async fn incoming_token_for(&self, addr: SocketAddr) -> u64 {
        let mut g = self.global.lock().await;
        g.retry_guard.token_for(addr, std::time::Instant::now())
    }

    /// Charlie's direct hole punch to Alice: a `HolePunch` (type 11) datagram
    /// encrypted with Alice's intro key, carrying DateTime, the Address block with
    /// Alice's endpoint, the RelayResponse block with the token and a small random
    /// padding tail, so that Alice can open a session to us.
    ///
    /// `source_conn` and `dest_conn` are Charlie's connIDs derived from the relay
    /// nonce: `dest = htobe64((n << 32) | n)` and `source = ~dest`.
    pub async fn send_hole_punch(
        &self,
        target: SocketAddr,
        target_intro: &[u8; 32],
        source_conn: u64,
        dest_conn: u64,
        block: &[u8],
    ) -> Result<()> {
        let target = i2p_core::net::canonical_sockaddr(target);
        if target.port() == 0
            || target.ip().is_unspecified()
            || (self.check_reserved() && is_reserved_range(&target))
        {
            return Err(anyhow!("refused hole punch to non-routable endpoint {target}"));
        }
        let packet_num = rand_u32_nonzero();
        let header = Header::new(
            dest_conn,
            packet_num,
            MessageType::HolePunch,
            [2, crate::handshake_spec::SSU2_NET_ID, 0],
        );
        // The payload: DateTime, an Address block for Alice, the RelayResponse block
        // and a small random padding tail of 0..=31 bytes.
        let payload = build_hole_punch_payload(target, block, rand_u64());
        // The header extension: source connID and 8 random bytes, both ChaCha20-masked
        // with the target's intro key, with the connID written in host order.
        let mut headerx = [0u8; 16];
        headerx[..8].copy_from_slice(&source_conn.to_le_bytes());
        headerx[8..].copy_from_slice(&rand_u64().to_le_bytes());
        let nonce = create_nonce(packet_num as u64);
        let cipher = ChaCha20Poly1305::new(target_intro.into());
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
            target_intro,
            &enc[enc.len() - 24..enc.len() - 12].try_into().unwrap(),
        );
        let m1 = header_mask(target_intro, &enc[enc.len() - 12..].try_into().unwrap());
        let masked = header.masked(&m0, &m1);
        let mut hx = headerx;
        chacha20_xor(target_intro, &[0u8; 12], &mut hx);
        let mut datagram = Vec::with_capacity(32 + enc.len());
        datagram.extend_from_slice(&masked.encode());
        datagram.extend_from_slice(&hx);
        datagram.extend_from_slice(&enc);
        self.send_to(target, &datagram).await;
        Ok(())
    }

    /// Alice: reserves an out-of-session peer-test link for `nonce`, with source
    /// conn `htobe64((n << 32) | n)` and dest `~source`, returning the source
    /// connID used for `send_peer_test_msg`.
    pub async fn open_peer_test_link(&self, nonce: u32, peer_intro: [u8; 32]) -> u64 {
        let x = (u64::from(nonce) << 32) | u64::from(nonce);
        let source_conn = x.to_be();
        let mut g = self.shard(source_conn).lock().await;
        g.peer_tests.insert(
            source_conn,
            PeerTestLink {
                dest_conn: !source_conn,
                remote: None,
                peer_intro,
                created: Instant::now(),
            },
        );
        source_conn
    }

    /// Charlie: reserves a link for `nonce` aimed at Alice, in the hole-punch
    /// style, `dest = htobe64((n << 32) | n)` and `source = ~dest`, with the remote
    /// endpoint known.
    pub async fn open_peer_test_link_remote(
        &self,
        nonce: u32,
        remote: SocketAddr,
        peer_intro: [u8; 32],
    ) -> u64 {
        let x = (u64::from(nonce) << 32) | u64::from(nonce);
        let dest_conn = x.to_be();
        let source_conn = !dest_conn;
        let mut g = self.shard(source_conn).lock().await;
        g.peer_tests.insert(
            source_conn,
            PeerTestLink {
                dest_conn,
                remote: Some(remote),
                peer_intro,
                created: Instant::now(),
            },
        );
        source_conn
    }

    /// Sends an out-of-session PeerTest message (msgs 5-7) on a link created by
    /// `open_peer_test_link` or `open_peer_test_link_remote`: DateTime, an Address
    /// block for the receiver in messages 6 and 7, the PeerTest block and padding,
    /// all encrypted with the peer's intro key.
    pub async fn send_peer_test_msg(
        &self,
        source_conn: u64,
        msg: u8,
        address: Option<SocketAddr>,
        signed_data: &[u8],
    ) -> Result<()> {
        let (remote, peer_intro, dest_conn) = {
            let g = self.shard(source_conn).lock().await;
            let l = g
                .peer_tests
                .get(&source_conn)
                .ok_or_else(|| anyhow!("no peer test link {:#x}", source_conn))?;
            (
                l.remote
                    .ok_or_else(|| anyhow!("peer test link has no remote endpoint"))?,
                l.peer_intro,
                l.dest_conn,
            )
        };
        let remote = i2p_core::net::canonical_sockaddr(remote);
        if remote.port() == 0
            || remote.ip().is_unspecified()
            || (self.check_reserved() && is_reserved_range(&remote))
        {
            return Err(anyhow!("refused PeerTest send to non-routable endpoint {remote}"));
        }
        let datagram = crate::peer_test::build_peer_test_message(
            &peer_intro,
            dest_conn,
            source_conn,
            rand_u32_nonzero(),
            epoch_ms(),
            msg,
            address,
            signed_data,
            // Out-of-session messages must fit the 1280-byte protocol minimum for
            // the remote family, regardless of the configured path MTU, since they
            // are never fragmented; the budget includes the extra 16-byte header
            // extension.
            crate::wire::out_of_session_payload_for_mtu(
                crate::wire::SSU2_MIN_PACKET_SIZE,
                remote.is_ipv6(),
            ),
        );
        self.send_to(remote, &datagram).await;
        Ok(())
    }

    /// Sets the remote endpoint of an out-of-session peer-test link. Alice learns
    /// Charlie's endpoint from message 4, his RouterInfo, before sending message 6;
    /// Charlie's message 5 links receive theirs from the inbound datagram.
    pub async fn set_peer_test_remote(&self, source_conn: u64, remote: SocketAddr) {
        let mut g = self.shard(source_conn).lock().await;
        if let Some(l) = g.peer_tests.get_mut(&source_conn) {
            l.remote = Some(remote);
        }
    }

    /// The next inbound out-of-session peer-test message, one of messages 5
    /// through 7, if any is waiting.
    pub async fn poll_peer_test_message(&self) -> Option<PeerTestInbound> {
        let mut g = self.global.lock().await;
        g.peer_test_inbox.pop_front()
    }

    /// Alice: registers a pending introduction, with the source connID
    /// `htobe64((nonce << 32) | nonce)` on the Charlie session. The returned connID
    /// is the one under which Charlie's hole punch or direct SessionRequest will be
    /// routed.
    pub async fn register_introduction(
        &self,
        nonce: u32,
        charlie_static: PublicKey,
        charlie_intro: [u8; 32],
        charlie_ident: [u8; 32],
        charlie_addr: Option<SocketAddr>,
    ) -> u64 {
        // Only the source connID is stored: the destination connID for the direct
        // SessionRequest is recomputed from the nonce in
        // `connect_after_introduction` through `relay_conn_ids`.
        let (source_conn, _) = crate::relay::relay_conn_ids(nonce);
        let mut g = self.shard(source_conn).lock().await;
        g.introductions.insert(
            source_conn,
            Introduction {
                nonce,
                charlie_static,
                charlie_intro,
                charlie_ident,
                charlie_addr,
                token: None,
                created: Instant::now(),
            },
        );
        source_conn
    }

    /// A test and diagnostic helper: the token recorded for an introduction,
    /// learned from a hole punch or a RelayResponse.
    pub async fn introduction_token(&self, nonce: u32) -> Option<u64> {
        let conn = crate::relay::relay_conn_ids(nonce).0;
        let g = self.shard(conn).lock().await;
        g.introductions.get(&conn).and_then(|i| i.token)
    }

    /// Records Charlie's endpoint and token on a pending introduction, in the
    /// Alice branch of relay-response handling before the direct connection is
    /// attempted.
    pub async fn introduction_observe(
        &self,
        nonce: u32,
        endpoint: Option<SocketAddr>,
        token: Option<u64>,
    ) -> bool {
        let mut g = self.shard(crate::relay::relay_conn_ids(nonce).0).lock().await;
        let Some(i) = g
            .introductions
            .get_mut(&crate::relay::relay_conn_ids(nonce).0)
        else {
            return false;
        };
        if let Some(ep) = endpoint {
            i.charlie_addr = Some(ep);
        }
        if let Some(t) = token {
            i.token = Some(t);
        }
        true
    }

    /// Alice: opens the direct session to Charlie after an introduction. The
    /// session keeps the connIDs used for the introduction, since Charlie waits
    /// for a SessionRequest from them, and presents the token Charlie issued.
    pub async fn connect_after_introduction(&self, nonce: u32) -> Result<u64> {
        let (source_conn, dest_conn) = crate::relay::relay_conn_ids(nonce);
        let (addr, peer_static, peer_intro, peer_ident, token) = {
            let g = self.shard(source_conn).lock().await;
            let i = g
                .introductions
                .get(&source_conn)
                .ok_or_else(|| anyhow!("no introduction {nonce}"))?;
            (
                i.charlie_addr
                    .ok_or_else(|| anyhow!("introduction: no endpoint"))?,
                i.charlie_static,
                i.charlie_intro,
                i.charlie_ident,
                i.token.ok_or_else(|| anyhow!("introduction: no token"))?,
            )
        };
        let addr = i2p_core::net::canonical_sockaddr(addr);
        if addr.port() == 0
            || addr.ip().is_unspecified()
            || (self.check_reserved() && is_reserved_range(&addr))
        {
            return Err(anyhow!(
                "refused introduction connect to non-routable endpoint {addr}"
            ));
        }
        let (session, req) = {
            let gl = self.global.lock().await;
            let mut s = SpecSession::initiator(
                gl.own_static.clone(),
                gl.own_intro,
                gl.own_ident_hash,
                source_conn,
                peer_static,
                peer_intro,
                peer_ident,
                rand_secret(),
                rand_secret(),
            );
            s.set_peer_addr(addr);
            s.set_path_mtu(self.new_session_mtu(addr.is_ipv6(), monotonic_ms()));
            if apply_cached_pmtu(&mut s, &gl.pmtu_cache, addr, Instant::now())
                && i2p_metrics::diag::is_enabled(i2p_metrics::DiagGroup::Transport)
            {
                self.pmtu_cache_hits.fetch_add(1, Ordering::Relaxed);
            }
            let now_ms = epoch_ms();
            let req = s
                .start_request(dest_conn, rand_u32_nonzero(), token, now_ms, 29)
                .map_err(|e| anyhow!(e))?;
            drop(gl);
            (s, req)
        };
        let session_gen = session.generation();
        {
            let mut g = self.shard(source_conn).lock().await;
            g.registry.insert(source_conn, session);
            g.addr_of.insert(source_conn, addr);
            let now_i = Instant::now();
            g.activity.insert(source_conn, (now_i, now_i));
            // Congestion state exists from the first packet: an empty ack no longer
            // creates it.
            g.congestion.entry(source_conn).or_default();
            g.pending.insert(
                source_conn,
                PendingHandshake {
                    datagrams: vec![req.clone()],
                    last: Instant::now(),
                    attempts: 0,
                    inbound: false,
                },
            );
            self.half_open_open(source_conn, false, addr);
        }
        self.global.lock().await.conn_of.insert(addr, source_conn);
        self.send_to_kind(
            addr,
            &req,
            SendKind::Handshake {
                conn_id: source_conn,
                session_gen,
            },
        )
        .await;
        Ok(source_conn)
    }

    /// A test and diagnostic helper: the last receive-window base acknowledged
    /// on `conn_id`.
    pub async fn last_ack_base(&self, conn_id: u64) -> Option<u64> {
        let g = self.shard(conn_id).lock().await;
        g.last_ack_base.get(&conn_id).copied()
    }

    /// When the last inbound datagram of `conn_id` was processed, used to pick
    /// live sessions for peer tests.
    pub async fn last_received(&self, conn_id: u64) -> Option<Instant> {
        let g = self.shard(conn_id).lock().await;
        g.activity.get(&conn_id).map(|a| a.1)
    }

    /// A test and diagnostic helper: how many data packet numbers we have
    /// acknowledged on `conn_id`.
    pub async fn acked_packet_count(&self, conn_id: u64) -> usize {
        let g = self.shard(conn_id).lock().await;
        g.registry
            .by_conn(conn_id)
            .map(|s| s.acked_packet_count())
            .unwrap_or(0)
    }

    /// A diagnostic helper: the incomplete fragment assemblies in flight on
    /// `conn_id`.
    pub async fn incomplete_messages(&self, conn_id: u64) -> Option<usize> {
        let g = self.shard(conn_id).lock().await;
        g.registry
            .by_conn(conn_id)
            .map(|s| s.incomplete_message_count())
    }

    /// A test and diagnostic helper: the unacknowledged content datagrams in
    /// flight.
    pub async fn unacked_count(&self, conn_id: u64) -> usize {
        let g = self.shard(conn_id).lock().await;
        g.unacked.get(&conn_id).map(|m| m.len()).unwrap_or(0)
    }

    /// A test hook: every packet number currently bound to an `unacked` entry of
    /// `conn_id`, original and resends, oldest first.
    #[cfg(test)]
    pub(crate) async fn unacked_packet_numbers(&self, conn_id: u64) -> Vec<u32> {
        let g = self.shard(conn_id).lock().await;
        let mut out: Vec<u32> = g
            .unacked
            .get(&conn_id)
            .map(|m| m.values().flat_map(|u| u.pkts.iter().map(|p| p.num)).collect())
            .unwrap_or_default();
        out.sort_unstable();
        out
    }

    /// A test hook: replaces a session object under its connID while its `unacked`
    /// entries stay behind, the way a stale entry could meet a fresh session that
    /// reuses the id.
    #[cfg(test)]
    pub(crate) async fn test_replace_session_keeping_unacked(&self, conn_id: u64) {
        let mut g = self.shard(conn_id).lock().await;
        if g.registry.by_conn(conn_id).is_none() {
            return;
        }
        let mut fresh = SpecSession::responder(
            StaticSecret::from([0x5Au8; 32]),
            [0x5Bu8; 32],
            [0x5Cu8; 32],
            conn_id,
            StaticSecret::from([0x5Du8; 32]),
            None,
        );
        fresh.state = SpecState::Established;
        g.registry.insert(conn_id, fresh);
    }

    /// A test and diagnostic helper: the messages waiting for congestion-window
    /// space.
    pub async fn queued_send_messages(&self, conn_id: u64) -> usize {
        let g = self.shard(conn_id).lock().await;
        g.send_queue.get(&conn_id).map(|q| q.len()).unwrap_or(0)
    }

    /// The peer endpoint of a peer-test link, updated from inbound sources.
    pub async fn peer_test_remote(&self, source_conn: u64) -> Option<SocketAddr> {
        let g = self.shard(source_conn).lock().await;
        g.peer_tests.get(&source_conn).and_then(|l| l.remote)
    }

    /// Sets the peer's intro key for a peer-test link; Alice learns Charlie's
    /// address only after receiving message 4.
    pub async fn set_peer_test_intro(&self, source_conn: u64, peer_intro: [u8; 32]) {
        let mut g = self.shard(source_conn).lock().await;
        if let Some(l) = g.peer_tests.get_mut(&source_conn) {
            l.peer_intro = peer_intro;
        }
    }

    /// Drops a peer-test link once the test has finished or failed.
    pub async fn close_peer_test_link(&self, source_conn: u64) {
        let mut g = self.shard(source_conn).lock().await;
        g.peer_tests.remove(&source_conn);
    }

    /// Initiator: starts a session to `addr` with the peer's RouterInfo keys,
    /// returning our connID for the session, which is also the routing key on our
    /// side.
    pub async fn connect(
        &self,
        addr: SocketAddr,
        peer_static: PublicKey,
        peer_intro: [u8; 32],
        peer_ident_hash: [u8; 32],
    ) -> Result<u64> {
        self.connect_with_mtu(addr, peer_static, peer_intro, peer_ident_hash, None)
            .await
    }

    /// Calls [`Self::connect`] with the peer's advertised path MTU, the `mtu`
    /// option of its SSU2 address: the session's payload budget becomes
    /// `min(our MTU, peer MTU)`, the published adjustment rule with the address's
    /// MTU taken into account.
    pub async fn connect_with_mtu(
        &self,
        addr: SocketAddr,
        peer_static: PublicKey,
        peer_intro: [u8; 32],
        peer_ident_hash: [u8; 32],
        peer_mtu: Option<u16>,
    ) -> Result<u64> {
        self.connect_with_mtu_and_version(
            addr,
            peer_static,
            peer_intro,
            peer_ident_hash,
            peer_mtu,
            0,
        )
        .await
    }

    /// [`Self::connect_with_mtu`] with an explicit PQ hybrid version: `0` is
    /// classic, `3` is ML-KEM-512 and `4` is ML-KEM-768, following the version
    /// selection rule. The hybrid is additionally gated by the transport's
    /// `pq_enabled` switch and, for version 4 only, by both path MTUs (`>= 1318`
    /// IPv4 or `>= 1338` IPv6).
    #[allow(clippy::too_many_arguments)]
    pub async fn connect_with_mtu_and_version(
        &self,
        addr: SocketAddr,
        peer_static: PublicKey,
        peer_intro: [u8; 32],
        peer_ident_hash: [u8; 32],
        peer_mtu: Option<u16>,
        pq_version: u8,
    ) -> Result<u64> {
        self.connect_with_mtu_and_version_fallback(
            addr,
            peer_static,
            peer_intro,
            peer_ident_hash,
            peer_mtu,
            pq_version,
            false,
        )
        .await
    }

    /// [`Self::connect_with_mtu_and_version`] with the `pq=4,3` fallback: when the
    /// peer offers ML-KEM-512 as well and the 768-bit request does not fit the
    /// effective MTU, the peer's `mtu` or a proven route ceiling, the dial uses
    /// ML-KEM-512 (`3`) instead of degrading all the way to the classic handshake.
    #[allow(clippy::too_many_arguments)]
    pub async fn connect_with_mtu_and_version_fallback(
        &self,
        addr: SocketAddr,
        peer_static: PublicKey,
        peer_intro: [u8; 32],
        peer_ident_hash: [u8; 32],
        peer_mtu: Option<u16>,
        pq_version: u8,
        fallback_pq512: bool,
    ) -> Result<u64> {
        // Normalizes a v4-mapped IPv6 address (`::ffff:a.b.c.d`) to plain IPv4, so
        // that FreeBSD's separate `sock_v4` and `IPV6_V6ONLY` sockets never receive a
        // mapped address (`EINVAL`).
        let addr = canonical_addr(addr);
        // Prefers a fresh outgoing token learned through a Retry, as `connect()`
        // does. A token inside the 2 s threshold of its expiry is treated as
        // expired.
        let (token, cached_ceiling) = {
            let g = self.global.lock().await;
            // A token is still valid while `now + THRESHOLD <= exp`, equality
            // included.
            let token = match g.outgoing_tokens.get(&addr) {
                Some((t, exp))
                    if *exp >= std::time::Instant::now() + TOKEN_EXPIRATION_THRESHOLD =>
                {
                    *t
                }
                _ => 0,
            };
            // A ceiling proven by a previous `EMSGSIZE` to this IP.
            let ceiling = g
                .pmtu_cache
                .get(&addr.ip(), Instant::now())
                .and_then(|e| e.ceiling_cap);
            (token, ceiling)
        };
        let pq_version = {
            let ipv6 = addr.is_ipv6();
            let min768 = if ipv6 {
                crate::handshake_spec::MIN_MLKEM768_MTU_IPV6
            } else {
                crate::handshake_spec::MIN_MLKEM768_MTU_IPV4
            };
            let min512 = crate::wire::SSU2_MIN_PACKET_SIZE;
            // The effective MTU is the base capped by the uplink consensus; a peer
            // limit or a ceiling proven by `EMSGSIZE` bounds the handshake in the
            // same way.
            let engine_mtu = self.effective_mtu_for(ipv6, monotonic_ms());
            let peer_allows = |min: usize| peer_mtu.is_none_or(|m| m == 0 || (m as usize) >= min);
            let ceiling_allows = |min: usize| cached_ceiling.is_none_or(|cap| cap >= min);
            let fits_768 = engine_mtu >= min768 && peer_allows(min768) && ceiling_allows(min768);
            let fits_512 = engine_mtu >= min512 && peer_allows(min512) && ceiling_allows(min512);
            let fits = match pq_version {
                crate::handshake_spec::SSU2_VERSION_MLKEM512 => true,
                crate::handshake_spec::SSU2_VERSION_MLKEM768 => fits_768,
                _ => false,
            };
            let chosen = if fits {
                pq_version
            } else if fallback_pq512
                && pq_version == crate::handshake_spec::SSU2_VERSION_MLKEM768
                && fits_512
            {
                crate::handshake_spec::SSU2_VERSION_MLKEM512
            } else {
                0
            };
            if self.pq_enabled() {
                chosen
            } else {
                0
            }
        };
        // Bounds the concurrently half-open dials as a matter of local policy: once
        // the limit is reached, a new dial is refused. The count is spread across
        // shards and taken one lock at a time (lock discipline: never hold two
        // shards at once). Only *outbound* handshakes count, so a flood of inbound
        // requests cannot block our own dials.
        if self.outbound_half_open_count() >= self.tuning.half_open_limit() {
            return Err(anyhow::Error::new(HalfOpenLimitReached {
                limit: self.tuning.half_open_limit(),
            }));
        }
        // A consensus uplink ceiling caps new sessions. The full-range re-probe
        // ticket waits for `Established`, so a dial that never completes cannot
        // burn it.
        let engine_mtu = self.new_session_mtu(addr.is_ipv6(), monotonic_ms());
        let (source_conn, session, req) = {
            let mut guard = self.global.lock().await;
            let g = &mut *guard;
            let source_conn = g.next_conn_id();
            let dest_conn = g.next_conn_id();
            let mut s = SpecSession::initiator(
                g.own_static.clone(),
                g.own_intro,
                g.own_ident_hash,
                source_conn,
                peer_static,
                peer_intro,
                peer_ident_hash,
                rand_secret(),
                rand_secret(),
            );
            s.set_peer_addr(addr);
            s.set_path_mtu(engine_mtu);
            // A previous session to this peer may have proven a smaller path (PMTU
            // cache), so the new session starts there instead of re-learning it
            // through a blackhole.
            if apply_cached_pmtu(&mut s, &g.pmtu_cache, addr, Instant::now())
                && i2p_metrics::diag::is_enabled(i2p_metrics::DiagGroup::Transport)
            {
                self.pmtu_cache_hits.fetch_add(1, Ordering::Relaxed);
            }
            if let Some(m) = peer_mtu.filter(|m| *m > 0) {
                s.set_peer_mtu(m as usize);
            }
            match pq_version {
                crate::handshake_spec::SSU2_VERSION_MLKEM512 => {
                    s.enable_pq512(engine_mtu, addr.is_ipv6());
                }
                crate::handshake_spec::SSU2_VERSION_MLKEM768 => {
                    s.enable_pq768(engine_mtu, addr.is_ipv6());
                }
                _ => {}
            }
            if self.relay_tag_request.load(Ordering::Relaxed) {
                s.set_relay_tag_request();
            }
            let now_ms = epoch_ms();
            let req = s
                .start_request(dest_conn, rand_u32_nonzero(), token, now_ms, 29)
                .map_err(|e| anyhow!(e))?;
            if token != 0 {
                g.outgoing_tokens.remove(&addr); // a token serves a single request and is spent
            }
            g.conn_of.insert(addr, source_conn);
            (source_conn, s, req)
        };
        let session_gen = session.generation();
        {
            let mut sh = self.shard(source_conn).lock().await;
            sh.registry.insert(source_conn, session);
            sh.addr_of.insert(source_conn, addr);
            let now_i = Instant::now();
            sh.activity.insert(source_conn, (now_i, now_i));
            sh.congestion.entry(source_conn).or_default();
            sh.pending.insert(
                source_conn,
                PendingHandshake {
                    datagrams: vec![req.clone()],
                    last: Instant::now(),
                    attempts: 0,
                    inbound: false,
                },
            );
            self.half_open_open(source_conn, false, addr);
        }
        self.send_to_kind(
            addr,
            &req,
            SendKind::Handshake {
                conn_id: source_conn,
                session_gen,
            },
        )
        .await;
        // The request may have been refused locally as too large for the path
        // (ML-KEM-768 on a 1280-byte route): `on_emsgsize` has already abandoned
        // that handshake and recorded the proven ceiling, so the dial is reported as
        // failed instead of handing out a dead connID.
        if self.state(source_conn).await.is_none() {
            anyhow::bail!("SSU2 session request to {addr} refused locally (EMSGSIZE)");
        }
        Ok(source_conn)
    }

    /// Calls [`Self::connect_with_mtu_and_version`] with a boolean ML-KEM-768
    /// opt-in, kept for older call sites.
    #[allow(clippy::too_many_arguments)]
    pub async fn connect_with_mtu_and_pq(
        &self,
        addr: SocketAddr,
        peer_static: PublicKey,
        peer_intro: [u8; 32],
        peer_ident_hash: [u8; 32],
        peer_mtu: Option<u16>,
        want_pq: bool,
    ) -> Result<u64> {
        let version = if want_pq {
            crate::handshake_spec::SSU2_VERSION_MLKEM768
        } else {
            0
        };
        self.connect_with_mtu_and_version(
            addr,
            peer_static,
            peer_intro,
            peer_ident_hash,
            peer_mtu,
            version,
        )
        .await
    }

    /// Sends an I2NP message on an established session.
    ///
    /// While the congestion window is full (the test allows a send while the
    /// sent-packet count is at most the window size, equality included), the message
    /// waits in the send queue; it goes out once acknowledgements free the window
    /// and is never dropped.
    pub async fn send(&self, conn_id: u64, msg: I2npMessage) -> Result<()> {
        self.send_with_header(conn_id, msg, None).await
    }

    /// Sends an I2NP message while preserving the caller's header metadata: `msg_id`
    /// as-is and `exp_ms` (milliseconds since the epoch, `0` meaning unknown)
    /// converted to the wire's seconds.
    ///
    /// Transit messages are forwarded with the id and expiration they arrived;
    /// regenerating them here lost tunnel-build reply correlation and made a
    /// forwarded `exp == 0` message look expired on the next hop.
    ///
    /// This form consumes a refused message: use
    /// [`Self::send_with_header_or_return`] to get it back for a retry.
    pub async fn send_with_header(
        &self,
        conn_id: u64,
        msg: I2npMessage,
        header: Option<(u32, u64)>,
    ) -> Result<()> {
        match self.send_with_header_or_return(conn_id, msg, header).await? {
            SendAttempt::Accepted => Ok(()),
            SendAttempt::Refused(..) => {
                self.send_queue_dropped.fetch_add(1, Ordering::Relaxed);
                Err(SendError::QueueFull.into())
            }
        }
    }

    /// Calls [`Self::send_with_header`] with ownership accounting (2): the
    /// successful path hands the message over by value, never cloning it "just in
    /// case", and only a confirmed local refusal (the send queue is at its bound,
    /// nothing accepted, nothing on the wire) returns the original message for a
    /// retry.
    ///
    /// An `Err` means the transport took ownership: the session is gone, or part of
    /// the message may already be on the wire. The message is *not* handed back, so
    /// the caller cannot produce a second independent instance of it.
    pub async fn send_with_header_or_return(
        &self,
        conn_id: u64,
        msg: I2npMessage,
        header: Option<(u32, u64)>,
    ) -> Result<SendAttempt> {
        // Fault injection: refuses the send exactly as the queue bound does.
        if self.take_refuse_next_send() {
            return Ok(SendAttempt::Refused(msg, header));
        }
        {
            let mut guard = self.shard(conn_id).lock().await;
            let g = &mut *guard;
            let Some(session) = g.registry.by_conn(conn_id) else {
                return Err(anyhow!("no spec session {:#x}", conn_id));
            };
            // A closing session never carries another message; queueing it would
            // only postpone the failure until the queue is reaped.
            if matches!(session.state, SpecState::Closing | SpecState::Closed) {
                return Err(SendError::SessionGone.into());
            }
            if Self::send_gate_blocked(g, conn_id) {
                let queued_ms = epoch_ms();
                if let Some(item) = Self::queue_i2np(
                    g,
                    conn_id,
                    QueuedI2np {
                        msg,
                        header,
                        queued_ms,
                    },
                ) {
                    debug!(conn_id, "SSU2 send queue full, message refused");
                    return Ok(SendAttempt::Refused(item.msg, item.header));
                }
                return Ok(SendAttempt::Accepted);
            }
        }
        // The fast path borrows the message; only the queue bound above is a
        // confirmed refusal that hands it back. Anything `send_now` reports
        // (session gone, nothing sent, partially sent) is final: the caller must
        // wind the session down and never resend this message, except a size
        // refusal, which is a confirmed local refusal too and hands the message
        // back so the pump can retry it instead of dying.
        match self.send_now(conn_id, &msg, header).await {
            Ok(()) => Ok(SendAttempt::Accepted),
            Err(SendError::MtuRefused) => Ok(SendAttempt::Refused(msg, header)),
            Err(e) => Err(anyhow::Error::from(e)),
        }
    }

    /// Zero-latency fast-path coalescing for live bursts from the session pump:
    /// packs adjacent small I2NP messages that are already ready into a single
    /// MTU-sized SSU2 Data datagram (cutting UDP syscalls and AEAD overhead)
    /// whenever the congestion window is open, falling back to
    /// [`Self::send_with_header_or_return`] for oversized or gated messages.
    ///
    /// Returns any suffix of messages that were locally refused because the send
    /// queue hit its hard bound (empty `Vec` means all messages were accepted).
    pub async fn send_batch_with_headers_or_return(
        &self,
        conn_id: u64,
        mut items: Vec<(I2npMessage, Option<(u32, u64)>)>,
    ) -> Result<Vec<(I2npMessage, Option<(u32, u64)>)>> {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        if items.len() == 1 {
            let (msg, header) = items.pop().unwrap();
            return match self.send_with_header_or_return(conn_id, msg, header).await? {
                SendAttempt::Accepted => Ok(Vec::new()),
                SendAttempt::Refused(m, h) => Ok(vec![(m, h)]),
            };
        }

        let now_ms = epoch_ms();
        let (gate_blocked, avail) = {
            let mut guard = self.shard(conn_id).lock().await;
            let g = &mut *guard;
            let Some(session) = g.registry.by_conn_mut(conn_id) else {
                return Err(anyhow!("no spec session {:#x}", conn_id));
            };
            if matches!(session.state, SpecState::Closing | SpecState::Closed) {
                return Err(SendError::SessionGone.into());
            }
            self.apply_session_mtu_cap(session);
            let max_payload = session.max_payload;
            let header_len = session.header_overhead_for_budget(max_payload);
            (
                Self::send_gate_blocked(g, conn_id),
                max_payload.saturating_sub(header_len),
            )
        };

        let mut remaining = std::collections::VecDeque::from(items);
        if !gate_blocked && avail > 0 && !self.take_refuse_next_send() {
            let mut packed_blocks = Vec::with_capacity(avail.min(1500));
            let mut packed_items: Vec<(I2npMessage, Option<(u32, u64)>)> =
                Vec::with_capacity(MAX_COALESCED_BLOCKS);
            while packed_items.len() < MAX_COALESCED_BLOCKS {
                let Some((msg, header)) = remaining.pop_front() else {
                    break;
                };
                let (msg_id, exp) = match header {
                    Some((mid, exp_ms)) => (mid, wire_expiration(exp_ms, now_ms)),
                    None => (
                        rand_u32_nonzero(),
                        wire_expiration(now_ms + 10_000, now_ms),
                    ),
                };
                let blk = i2np_block(&msg.encode_ntcp2(msg_id, exp));
                if packed_blocks.len() + blk.len() > avail {
                    remaining.push_front((msg, header));
                    break;
                }
                packed_blocks.extend_from_slice(&blk);
                packed_items.push((msg, header));
            }
            if packed_items.len() >= 2 {
                match self
                    .send_blocks_flags(conn_id, &packed_blocks, true, 0)
                    .await
                {
                    Ok(()) => {}
                    Err(SendError::TooLarge | SendError::MtuRefused) => {
                        // Nothing reached the wire: put packed items back at the head
                        // in order so the regular per-message path handles them.
                        for item in packed_items.into_iter().rev() {
                            remaining.push_front(item);
                        }
                    }
                    Err(e) => return Err(anyhow::Error::from(e)),
                }
            } else {
                for item in packed_items.into_iter().rev() {
                    remaining.push_front(item);
                }
            }
        }

        while let Some((msg, header)) = remaining.pop_front() {
            match self.send_with_header_or_return(conn_id, msg, header).await? {
                SendAttempt::Accepted => {}
                SendAttempt::Refused(m, h) => {
                    let mut refused = Vec::with_capacity(remaining.len() + 1);
                    refused.push((m, h));
                    refused.extend(remaining);
                    return Ok(refused);
                }
            }
        }
        Ok(Vec::new())
    }

    /// Queues one message behind the congestion gate, enforcing the explicit bound:
    /// a peer that stops acking must not make the queue grow without limit. Returns
    /// the message when the bound is reached, so the caller can keep it for a
    /// retry.
    fn queue_i2np(g: &mut Sessions, conn_id: u64, item: QueuedI2np) -> Option<QueuedI2np> {
        let queued = g.send_queue.get(&conn_id);
        let too_many = queued.map(|q| q.len()).unwrap_or(0) >= SSU2_MAX_SEND_QUEUE_MESSAGES;
        let too_big =
            g.send_queue_bytes(conn_id) + item.msg.payload.len() > SSU2_MAX_SEND_QUEUE_BYTES;
        if too_many || too_big {
            return Some(item);
        }
        g.send_queue.entry(conn_id).or_default().push_back(item);
        g.publish_backlog(conn_id);
        None
    }

    /// Returns the live backlog of `conn_id`'s send queue, created on first use and
    /// kept current by every queue change until the session is reaped. The
    /// embedding router feeds it into its first-hop backlog check and pauses the
    /// session pump on it.
    pub async fn send_backlog(&self, conn_id: u64) -> Arc<SendBacklog> {
        let mut g = self.shard(conn_id).lock().await;
        let backlog = Arc::clone(g.backlog.entry(conn_id).or_default());
        backlog.publish(g.send_queue.get(&conn_id));
        backlog
    }

    /// The congestion-window part of the gate: the window is full when the
    /// sent-packet count exceeds the window size.
    ///
    /// Reserved-but-not-yet-sent packets count as in flight: the reservation is
    /// taken under the same shard lock as this test, so the window cannot be
    /// overshot by concurrent senders even though the encryption itself runs
    /// outside the lock.
    fn send_window_full(g: &Sessions, conn_id: u64) -> bool {
        let inflight = g.unacked.get(&conn_id).map(|m| m.len()).unwrap_or(0) as u32
            + g.congestion.get(&conn_id).map_or(0, |c| c.reserved);
        let window = g
            .congestion
            .get(&conn_id)
            .map(|c| c.window)
            .unwrap_or(SSU2_MIN_WINDOW_SIZE);
        inflight > window
    }

    /// The send gate for a new message: with the window full, or with messages
    /// already waiting in FIFO order, the message is queued instead of going out.
    fn send_gate_blocked(g: &Sessions, conn_id: u64) -> bool {
        if g.send_queue
            .get(&conn_id)
            .map(|q| !q.is_empty())
            .unwrap_or(false)
        {
            return true;
        }
        Self::send_window_full(g, conn_id)
    }

    /// Drains queued messages while the window allows: the loop runs while the queue
    /// is not empty and the sent-packet count is at most the window size, equality
    /// included. Each message takes the normal send path, so nothing is lost; a
    /// queue still blocked is left for the next acknowledgement.
    ///
    /// The old `pop_front` dropped the message whenever `send_now` failed. Now the
    /// failure reason decides what happens: when the session is gone (`Closing` or
    /// `Closed`), nothing queued for it can ever go out, so the whole queue is
    /// cleared; when nothing reached the wire, the message goes back to the head
    /// and the drain stops until the next acknowledgement; and when part of the
    /// fragments is already on the wire, resending would duplicate them, so the
    /// message is counted as lost and the next one is tried.
    async fn drain_send_queue(&self, conn_id: u64) {
        loop {
            let queued = {
                let mut guard = self.shard(conn_id).lock().await;
                let g = &mut *guard;
                if Self::send_window_full(g, conn_id) {
                    break;
                }
                let popped = g.send_queue.get_mut(&conn_id).and_then(|q| q.pop_front());
                if popped.is_none() {
                    g.send_queue.remove(&conn_id);
                }
                g.publish_backlog(conn_id);
                match popped {
                    Some(m) => m,
                    None => break,
                }
            };
            match self.send_batch(conn_id, queued).await {
                BatchOutcome::Sent(_) => {}
                BatchOutcome::Deferred => {
                    debug!(conn_id, "SSU2 send-queue drain deferred, message requeued");
                    break;
                }
                BatchOutcome::Gone(batch) => {
                    let mut guard = self.shard(conn_id).lock().await;
                    let rest = guard.send_queue.remove(&conn_id).map(|q| q.len()).unwrap_or(0);
                    guard.publish_backlog(conn_id);
                    drop(guard);
                    let dropped = rest + batch;
                    self.send_queue_dropped.fetch_add(dropped, Ordering::Relaxed);
                    debug!(conn_id, dropped, "SSU2 send queue cleared (session gone)");
                    break;
                }
                BatchOutcome::Lost(n) => {
                    self.send_queue_dropped.fetch_add(n, Ordering::Relaxed);
                    warn!(conn_id, messages = n, "SSU2 send-queue message dropped");
                }
            }
        }
    }

    /// Sends the already-popped `first` message, packing further messages that are
    /// **already waiting** into the same datagram when they fit (zero-latency
    /// coalescing).
    ///
    /// Only queued messages are merged, so a lone message never waits for a
    /// coalescing timer; an oversized message takes the regular fast path or
    /// fragmentation and does not block the small ones behind it.
    async fn send_batch(&self, conn_id: u64, first: QueuedI2np) -> BatchOutcome {
        let now_ms = epoch_ms();
        let header_of = |item: &QueuedI2np| match item.header {
            Some((msg_id, exp_ms)) => (msg_id, wire_expiration(exp_ms, now_ms)),
            None => (
                rand_u32_nonzero(),
                wire_expiration(now_ms + 10_000, now_ms),
            ),
        };
        let mut batch: Vec<QueuedI2np> = Vec::with_capacity(MAX_COALESCED_BLOCKS);
        let mut blocks: Vec<u8> = Vec::new();
        {
            let mut guard = self.shard(conn_id).lock().await;
            let g = &mut *guard;
            let Some(session) = g.registry.by_conn(conn_id) else {
                return BatchOutcome::Gone(1);
            };
            if matches!(session.state, SpecState::Closing | SpecState::Closed) {
                return BatchOutcome::Gone(1);
            }
            if session.state != SpecState::Established {
                drop(guard);
                self.requeue_batch(conn_id, vec![first]).await;
                return BatchOutcome::Deferred;
            }
            let max_payload = session.max_payload;
            let header_len = session.header_overhead_for_budget(max_payload);
            let avail = max_payload.saturating_sub(header_len);
            let (msg_id, exp) = header_of(&first);
            let first_block = i2np_block(&first.msg.encode_ntcp2(msg_id, exp));
            if first_block.len() > avail {
                // When it does not fit even beside an empty header, the regular path
                // decides between the fast path and fragmentation.
                drop(guard);
                return self.send_single(conn_id, first).await;
            }
            blocks.extend_from_slice(&first_block);
            batch.push(first);
            while batch.len() < MAX_COALESCED_BLOCKS {
                let Some(next) = g
                    .send_queue
                    .get_mut(&conn_id)
                    .and_then(|q| q.pop_front())
                else {
                    break;
                };
                let (msg_id, exp) = header_of(&next);
                let blk = i2np_block(&next.msg.encode_ntcp2(msg_id, exp));
                if blocks.len() + blk.len() > avail {
                    // When it does not fit this datagram, it stays at the head for
                    // the next round, preserving order.
                    g.send_queue.entry(conn_id).or_default().push_front(next);
                    break;
                }
                blocks.extend_from_slice(&blk);
                batch.push(next);
            }
            g.publish_backlog(conn_id);
        }
        match self.send_blocks_flags(conn_id, &blocks, true, 0).await {
            Ok(()) => BatchOutcome::Sent(batch.len()),
            Err(SendError::SessionGone) => BatchOutcome::Gone(batch.len()),
            // Nothing reached the wire: the whole batch is requeued in its original
            // order and waits for the next acknowledgement, like a single message.
            Err(SendError::NotSent)
            | Err(SendError::TooLarge)
            | Err(SendError::MtuRefused) => {
                let n = batch.len();
                self.requeue_batch(conn_id, batch).await;
                debug!(conn_id, messages = n, "SSU2 coalesced send deferred");
                BatchOutcome::Deferred
            }
            Err(e) => {
                warn!(conn_id, messages = batch.len(), ?e, "SSU2 coalesced send failed");
                BatchOutcome::Lost(batch.len())
            }
        }
    }

    /// Sends one queued message through the regular fast-path or fragmentation logic
    /// and maps the result for [`Self::drain_send_queue`].
    async fn send_single(&self, conn_id: u64, item: QueuedI2np) -> BatchOutcome {
        match self.send_now(conn_id, &item.msg, item.header).await {
            Ok(()) => BatchOutcome::Sent(1),
            Err(SendError::SessionGone) => BatchOutcome::Gone(1),
            Err(SendError::NotSent) | Err(SendError::MtuRefused) => {
                self.requeue_batch(conn_id, vec![item]).await;
                BatchOutcome::Deferred
            }
            Err(e) => {
                warn!(conn_id, ?e, "SSU2 send-queue message dropped");
                BatchOutcome::Lost(1)
            }
        }
    }

    /// Puts a batch back at the head of the queue in its original order.
    async fn requeue_batch(&self, conn_id: u64, batch: Vec<QueuedI2np>) {
        let mut guard = self.shard(conn_id).lock().await;
        let g = &mut *guard;
        {
            let queue = g.send_queue.entry(conn_id).or_default();
            for item in batch.into_iter().rev() {
                queue.push_front(item);
            }
        }
        g.publish_backlog(conn_id);
    }

    /// A test hook: forces one session's data-path MTU (see
    /// [`SpecSession::test_set_data_mtu`]).
    #[cfg(test)]
    pub(crate) async fn force_session_data_mtu(&self, conn_id: u64, mtu: usize) {
        let mut guard = self.shard(conn_id).lock().await;
        if let Some(s) = guard.registry.by_conn_mut(conn_id) {
            s.test_set_data_mtu(mtu);
        }
    }

    /// A test hook: installs an in-flight MTU ping without sending it.
    #[cfg(test)]
    pub(crate) async fn force_session_inflight_ping(
        &self,
        conn_id: u64,
        pkt_num: u32,
        target: usize,
    ) {
        let mut guard = self.shard(conn_id).lock().await;
        if let Some(s) = guard.registry.by_conn_mut(conn_id) {
            s.test_note_probe_sent(pkt_num, target);
        }
    }

    /// A test hook: returns `(in-flight ping, next ping time)` of a session.
    #[cfg(test)]
    pub(crate) async fn session_probe_state(
        &self,
        conn_id: u64,
    ) -> Option<(Option<(u32, usize)>, u64)> {
        let g = self.shard(conn_id).lock().await;
        g.registry
            .by_conn(conn_id)
            .map(|s| (s.inflight_probe(), s.next_probe_ms()))
    }

    /// A test hook: returns the scan bounds `(proven floor, upper bound)`.
    #[cfg(test)]
    pub(crate) async fn session_scan_bounds(&self, conn_id: u64) -> Option<(usize, usize)> {
        self.shard(conn_id)
            .lock()
            .await
            .registry
            .by_conn(conn_id)
            .map(|s| s.scan_bounds())
    }

    /// A test hook: returns the session's current data-path MTU.
    #[cfg(test)]
    pub(crate) async fn session_data_mtu(&self, conn_id: u64) -> Option<usize> {
        self.shard(conn_id)
            .lock()
            .await
            .registry
            .by_conn(conn_id)
            .map(|s| s.data_mtu)
    }

    /// A test hook: returns the session's current MTU ceiling (`large_mtu`).
    #[cfg(test)]
    pub(crate) async fn session_mtu_ceiling(&self, conn_id: u64) -> Option<usize> {
        self.shard(conn_id)
            .lock()
            .await
            .registry
            .by_conn(conn_id)
            .map(|s| s.large_mtu)
    }

    /// A test hook: returns the step the binary MTU scan would probe next.
    #[cfg(test)]
    pub(crate) async fn session_next_probe_target(&self, conn_id: u64) -> Option<usize> {
        let mut g = self.shard(conn_id).lock().await;
        g.registry
            .by_conn_mut(conn_id)
            .and_then(|s| s.test_scan_target())
    }

    /// A test hook: injects one uplink sample as if a scan to `peer` had proven
    /// `mtu`.
    #[cfg(test)]
    pub(crate) fn test_observe_uplink_sample(&self, ipv6: bool, peer: IpAddr, mtu: usize) {
        self.observe_uplink_sample(ipv6, peer, mtu, monotonic_ms());
    }

    /// A test hook: returns the engine MTU a new session of this family would get
    /// right now.
    #[cfg(test)]
    pub(crate) fn test_new_session_mtu(&self, ipv6: bool) -> usize {
        self.new_session_mtu(ipv6, monotonic_ms())
    }

    /// A test hook: returns the negotiated handshake version of a session.
    #[cfg(test)]
    pub(crate) async fn session_version(&self, conn_id: u64) -> Option<u8> {
        self.shard(conn_id)
            .lock()
            .await
            .registry
            .by_conn(conn_id)
            .map(|s| s.version())
    }

    /// A test hook: returns the cached `(data_mtu, proven ceiling)` for an IP.
    #[cfg(test)]
    pub(crate) async fn test_cached_pmtu(
        &self,
        ip: std::net::IpAddr,
    ) -> Option<(usize, Option<usize>)> {
        let g = self.global.lock().await;
        g.pmtu_cache
            .get(&ip, Instant::now())
            .map(|e| (e.data_mtu, e.ceiling_cap))
    }

    /// A test hook: simulates a kernel `EMSGSIZE` for a datagram of `wire_len`
    /// bytes addressed to `addr`. The [`SendKind`] is derived from the live session
    /// exactly as a real send would have carried it (removed the address/length
    /// guessing from the handler itself).
    #[cfg(test)]
    pub(crate) async fn test_on_emsgsize(&self, addr: SocketAddr, wire_len: usize) {
        let ip_udp = if addr.is_ipv6() {
            crate::wire::SSU2_IPV6_HEADER_SIZE
        } else {
            crate::wire::SSU2_IPV4_HEADER_SIZE
        } + crate::wire::SSU2_UDP_HEADER_SIZE;
        let failed_size = wire_len.saturating_add(ip_udp);
        let kind = {
            let conn = { self.global.lock().await.conn_of.get(&addr).copied() };
            match conn {
                Some(conn_id) => {
                    let g = self.shard(conn_id).lock().await;
                    match g.registry.by_conn(conn_id) {
                        Some(session) => {
                            let session_gen = session.generation();
                            match session.inflight_probe() {
                                Some((pkt_num, target_mtu)) if failed_size >= target_mtu => {
                                    SendKind::MtuPing {
                                        conn_id,
                                        session_gen,
                                        pkt_num,
                                        target_mtu,
                                    }
                                }
                                _ => SendKind::Data {
                                    conn_id,
                                    session_gen,
                                },
                            }
                        }
                        None => SendKind::OutOfSession,
                    }
                }
                None => SendKind::OutOfSession,
            }
        };
        self.on_emsgsize(addr, wire_len, kind).await;
    }

    /// A test hook: returns the wire length of the last datagram handed to the
    /// socket.
    #[cfg(test)]
    pub(crate) fn last_wire_len(&self) -> usize {
        self.last_wire_len.load(Ordering::Relaxed)
    }

    /// Counts the datagrams this session has sent, retransmissions included;
    /// coalescing shows up as fewer datagrams for the same messages.
    pub async fn session_packets_sent(&self, conn_id: u64) -> Option<u64> {
        self.shard(conn_id)
            .lock()
            .await
            .registry
            .by_conn(conn_id)
            .map(|s| s.packets_sent)
    }

    /// Runs the pre-gate send body, choosing the fast path or fragmentation.
    ///
    /// `header` carries the caller's `(msg_id, exp_ms)`; `None` keeps the historical
    /// behaviour of a fresh id and a `now + 10 s` expiration.
    ///
    /// The typed error lets [`Self::drain_send_queue`] tell a dead session from a
    /// retryable failure from a message that is already partially on the wire.
    async fn send_now(
        &self,
        conn_id: u64,
        msg: &I2npMessage,
        header: Option<(u32, u64)>,
    ) -> std::result::Result<(), SendError> {
        let now_ms = epoch_ms();
        let (msg_id, exp) = match header {
            Some((msg_id, exp_ms)) => (msg_id, wire_expiration(exp_ms, now_ms)),
            None => (
                rand_u32_nonzero(),
                wire_expiration(now_ms + 10_000, now_ms),
            ),
        };
        let frame = msg.encode_ntcp2(msg_id, exp);
        self.send_encoded_frame(conn_id, msg_id, &frame).await
    }

    /// Sends an already-encoded NTCP2 short frame: as a single `I2npMessage` block
    /// when it fits the session's current budget, or fragmented across
    /// `FirstFragment` + `FollowOnFragment` blocks otherwise.
    ///
    /// Shared by `send_now` and RTO recovery (`rto_refragment`) so coalesced
    /// messages recovered after an MTU shrink go out as whole blocks whenever each
    /// message individually fits, avoiding a lone `FirstFragment` with no follow-on
    /// `is_last` marker.
    async fn send_encoded_frame(
        &self,
        conn_id: u64,
        msg_id: u32,
        frame: &[u8],
    ) -> std::result::Result<(), SendError> {
        let block = i2np_block(frame);
        // A budget shrink (a concurrent `data_mtu` decrease, or the socket's own
        // `EMSGSIZE` feedback) can make the whole-block send fail without anything
        // reaching the wire. The budget is read again and the send retried before
        // falling back to fragmentation.
        let mut retries = 0u8;
        loop {
            let (max_payload, header_len) = self.send_budget(conn_id).await?;
            if header_len.saturating_add(block.len()) > max_payload {
                break;
            }
            match self.send_blocks_flags(conn_id, &block, true, 0).await {
                Ok(()) => return Ok(()),
                Err(SendError::TooLarge | SendError::MtuRefused) if retries < 2 => {
                    retries += 1;
                }
                Err(SendError::TooLarge | SendError::MtuRefused) => break,
                Err(e) => return Err(e),
            }
        }
        self.send_fragmented(conn_id, msg_id, frame).await
    }

    /// Returns the current `(max_payload, mandatory header bytes)` of a session,
    /// read under the shard lock. Fragmentation reads it again before every fragment
    /// so a concurrent `data_mtu` decrease cannot make a later fragment overflow;
    /// the old code cached the first budget for the whole message and then failed
    /// with `Partial` mid-message.
    async fn send_budget(&self, conn_id: u64) -> std::result::Result<(usize, usize), SendError> {
        let mut guard = self.shard(conn_id).lock().await;
        let session = guard
            .registry
            .by_conn_mut(conn_id)
            .ok_or(SendError::SessionGone)?;
        // An engine ceiling lowered since the session was created must apply to the
        // budget this datagram is cut.
        self.apply_session_mtu_cap(session);
        Ok((
            session.max_payload,
            session.header_overhead_for_budget(session.max_payload),
        ))
    }

    /// Sends an oversized I2NP frame as `FirstFragment` + `FollowOnFragment` blocks
    /// across consecutive datagrams.
    ///
    /// A failure after the first fragment is reported as [`SendError::Partial`]: the
    /// peer has already seen part of the message, so the caller must not resend it
    /// as a whole.
    async fn send_fragmented(
        &self,
        conn_id: u64,
        msg_id: u32,
        frame: &[u8],
    ) -> std::result::Result<(), SendError> {
        let mut sent = 0usize;
        let mut frag_num: u8 = 0;
        while sent < frame.len() {
            if frag_num as usize >= SSU2_MAX_NUM_FRAGMENTS as usize {
                return Err(SendError::Partial(frag_num as usize));
            }
            // The block framing adds 3 bytes for a first fragment and 8 bytes for a
            // follow-on fragment on top of the payload slice; everything else is the
            // live header.
            let block_overhead = if frag_num == 0 { 3 } else { 8 };
            let mut retries = 0u8;
            let chunk = loop {
                let (max_payload, header_len) = self.send_budget(conn_id).await?;
                let max_data = max_payload
                    .saturating_sub(header_len + block_overhead)
                    .max(1);
                let chunk = (frame.len() - sent).min(max_data);
                let is_last = sent + chunk >= frame.len();
                let blk = if frag_num == 0 {
                    first_fragment_block(&frame[sent..sent + chunk])
                } else {
                    follow_on_fragment_block(frag_num, is_last, msg_id, &frame[sent..sent + chunk])
                };
                // The last fragment of a large message (3 or more follow-on
                // fragments) requests an immediate ACK, so the assembly is
                // acknowledged without waiting for the next piggy-backed ack; the
                // send path adds a Padding block when the tail leaves room.
                let flags = if is_last && frag_num > 2 {
                    crate::data_phase::SSU2_FLAG_IMMEDIATE_ACK_REQUESTED
                } else {
                    0
                };
                match self.send_blocks_flags(conn_id, &blk, true, flags).await {
                    Ok(()) => break chunk,
                    // The MTU shrank between building the block and taking the send
                    // lock, or the socket itself refused it with `EMSGSIZE` under
                    // `DF`: this fragment is cut again under the new budget.
                    // Nothing of *this* fragment reached the wire, so the
                    // already-sent fragments are not duplicated.
                    Err(SendError::TooLarge | SendError::MtuRefused) if retries < 2 => {
                        retries += 1;
                        continue;
                    }
                    Err(e) if frag_num == 0 => return Err(e),
                    Err(e) => return Err(e.after_fragments(frag_num as usize)),
                }
            };
            sent += chunk;
            frag_num += 1;
        }
        debug!(
            conn_id,
            msg_id,
            bytes = frame.len(),
            fragments = frag_num,
            "sent fragmented SSU2 I2NP message"
        );
        Ok(())
    }

    /// Sends arbitrary block bytes on an established session; the session prepends
    /// `DateTime` and `Ack`.
    pub async fn send_blocks(&self, conn_id: u64, blocks: &[u8]) -> Result<()> {
        self.send_blocks_inner(conn_id, blocks, true)
            .await
            .map_err(Into::into)
    }

    /// Calls `send_blocks` with explicit header flags (bit 0 requests an immediate
    /// ACK), used by tests and diagnostics.
    pub async fn send_blocks_with_flags(
        &self,
        conn_id: u64,
        blocks: &[u8],
        flags: u8,
    ) -> Result<()> {
        self.send_blocks_flags(conn_id, blocks, true, flags)
            .await
            .map_err(Into::into)
    }

    /// Calls `send_blocks_flags` without header flags, the normal content send.
    async fn send_blocks_inner(
        &self,
        conn_id: u64,
        blocks: &[u8],
        track: bool,
    ) -> std::result::Result<(), SendError> {
        self.send_blocks_flags(conn_id, blocks, track, 0).await
    }

    /// Sends one data datagram with explicit header flags (bit 0 asks for an
    /// immediate ACK).
    ///
    /// `track` records the datagram for RTO retransmission; retransmissions, prompt
    /// ACKs and keepalives pass `false`. Content datagrams with spare room get a
    /// random-size Padding block appended, and the padding is stored with the entry
    /// so resends repeat the exact bytes.
    async fn send_blocks_flags(
        &self,
        conn_id: u64,
        blocks: &[u8],
        track: bool,
        flags: u8,
    ) -> std::result::Result<(), SendError> {
        // Fault injection for tests: a transient failure that never reaches the
        // socket, so the caller can exercise the retry path of the send-queue drain.
        // Ack-only datagrams are left alone.
        if track && !blocks.is_empty() && self.take_fail_next_content_send() {
            return Err(SendError::NotSent);
        }
        let (addr, ticket, plaintext, track_pkt, mtu_at_build, build_gen) = {
            let mut guard = self.shard(conn_id).lock().await;
            let g = &mut *guard;
            let session = g
                .registry
                .by_conn_mut(conn_id)
                .ok_or(SendError::SessionGone)?;
            // A ceiling lowered by `set_mtu` (or by a new consensus) applies to
            // this very datagram, before the budget is taken. A raised ceiling
            // re-arms the scanner.
            self.apply_session_mtu_cap(session);
            // `max_payload`, the padded payload and the send reservation are all
            // taken under a single shard lock instead of three.
            let max_payload = session.max_payload;
            // Exact per-datagram header cost: the DateTime block is only sent every
            // 256 packets, and the Ack block grows with the receive window. The old
            // fixed `7 + 8` under-counted a lossy Ack by up to 64 bytes and produced
            // datagrams above `data_mtu` exactly when the path was already dropping.
            let header_len = session.header_overhead_for_budget(max_payload);
            let now_ms = epoch_ms();
            // Content datagrams never probe. MTU discovery runs on dedicated empty
            // Padding-Ping datagrams driven by `tick()`, so a probe can no longer
            // stretch (and lose) a real `I2npMessage`, and a session without whole
            // messages can still measure its path.
            let budget = max_payload;
            if header_len.saturating_add(blocks.len()) > budget {
                return Err(SendError::TooLarge);
            }
            if session.state != SpecState::Established {
                return Err(match session.state {
                    SpecState::Closing | SpecState::Closed => SendError::SessionGone,
                    _ => SendError::NotSent,
                });
            }
            let datetime_due = session.datetime_due();
            // Padding is the last block, so it is appended to the built payload
            // instead of being copied into an intermediate buffer first (dropped
            // one full copy per datagram). The Ack truncation below keeps
            // `budget - padding` as its ceiling, exactly the budget the padded
            // `blocks` used to give it.
            let padding = if track && !blocks.is_empty() {
                let slack = max_payload.saturating_sub(header_len + blocks.len());
                padding_block(slack)
            } else {
                None
            };
            let pad_len = padding.as_ref().map_or(0, |p| p.len());
            // The plaintext payload is built here so the exact bytes can be re-sent
            // verbatim by the RTO path; the builder truncates the Ack to the
            // remaining budget, so the datagram can never exceed `data_mtu`.
            let mut built = session.build_payload_with_ack_bounded(
                now_ms,
                blocks,
                budget.saturating_sub(pad_len),
            );
            if let Some(p) = padding {
                built.extend_from_slice(&p);
            }
            // The packet number is reserved and the keys snapshotted under the
            // lock; the AEAD runs after it is released (encrypting a ~1 KB datagram
            // inside the global engine mutex serialized every other session's
            // traffic).
            let ticket = session
                .reserve_data_send()
                .map_err(|_| SendError::NotSent)?;
            if datetime_due {
                // The payload really goes out: the periodic DateTime slot is
                // committed now instead of while building.
                session.note_datetime_sent(ticket.packet_num);
            }
            // Every datagram carries our ack window: what we acked is remembered.
            let acked_base = session.recv_window.highest_received;
            g.last_ack_base.insert(conn_id, acked_base);
            // Content datagrams are tracked for RTO retransmission; ack-only and
            // keepalive datagrams are not.
            let track_pkt = if track && !blocks.is_empty() {
                session.last_data_packet_num()
            } else {
                None
            };
            if let Some(a) = g.activity.get_mut(&conn_id) {
                a.0 = Instant::now();
            }
            let addr = g.addr_of.get(&conn_id).copied().ok_or(SendError::NotSent)?;
            // The reservation is taken under the same shard lock as the window
            // test, so it counts as in flight from now; the registration below
            // moves it into `unacked`.
            if track_pkt.is_some() {
                g.congestion.entry(conn_id).or_default().reserved += 1;
            }
            (addr, ticket, built, track_pkt, session.data_mtu, session.generation())
        };
        let datagram = crate::session_spec::encrypt_reserved_data(&ticket, flags, &plaintext);
        // Registered before the datagram reaches the socket: a loopback or LAN peer
        // acks within microseconds, and an ack processed before this insert flew
        // straight past `unacked`, leaving the packet there until a false RTO
        // halved the window. A local refusal withdraws the entry again below.
        let mut registered: Option<(u64, u32)> = None;
        if let Some(pkt) = track_pkt {
            let seq = self.next_unacked_seq();
            let mut guard = self.shard(conn_id).lock().await;
            let g = &mut *guard;
            // The reservation becomes a real entry below; either way it must stop
            // counting as reserved.
            if let Some(c) = g.congestion.get_mut(&conn_id) {
                c.reserved = c.reserved.saturating_sub(1);
            }
            let session_gen = match g.registry.by_conn_mut(conn_id) {
                Some(s) => {
                    s.packets_sent = s.packets_sent.saturating_add(1);
                    s.generation()
                }
                None => 0,
            };
            if session_gen != 0 {
                let payload_len = plaintext.len();
                g.unacked.entry(conn_id).or_default().insert(
                    seq,
                    UnackedData {
                        // The plaintext is moved into the entry rather than cloned,
                        // perf #4 asks.
                        payload: plaintext,
                        content_blocks: blocks.to_vec(),
                        pkts: vec![UnackedPkt {
                            num: pkt,
                            len: payload_len,
                        }],
                        last_sent: Instant::now(),
                        attempts: 0,
                        session_gen,
                        stuck_since: None,
                    },
                );
                registered = Some((seq, pkt));
            }
        }
        let outcome = self
            .send_to_kind(
                addr,
                &datagram,
                SendKind::Data {
                    conn_id,
                    session_gen: build_gen,
                },
            )
            .await;
        if outcome.is_refused() {
            // The datagram never left the host. The entry is withdrawn instead of
            // leaving a phantom RTO resend, and the caller is told that nothing
            // went out so it can retry the message whole. The packet number stays
            // spent, since SSU2 derives the nonce from it. An `EMSGSIZE` is
            // reported apart so the caller re-cuts the block under the budget the
            // refusal just tightened.
            if let Some((seq, _)) = registered {
                let mut guard = self.shard(conn_id).lock().await;
                if let Some(map) = guard.unacked.get_mut(&conn_id) {
                    map.remove(seq);
                }
            }
            return Err(
                // A retry can only help while the session still has room to shrink.
                // At the minimum budget the path cannot carry SSU2 at all: the
                // generic failure is reported so the caller winds the session down
                // instead of re-cutting forever (closes such a path explicitly).
                if outcome == SendOutcome::MtuRefused
                    && mtu_at_build > crate::wire::SSU2_MIN_PACKET_SIZE
                {
                    SendError::MtuRefused
                } else {
                    SendError::NotSent
                },
            );
        }
        Ok(())
    }

    /// Re-sends a stored plaintext payload verbatim on a fresh packet number: the
    /// same DateTime, Ack and content blocks, with a new header and nonce.
    ///
    /// The fresh packet number is bound to the **original** `unacked` entry under
    /// the same lock that reserves it: the old code registered it only after the
    /// socket write returned, so a fast ACK of the resend reached `unacked` before
    /// the number was there, the entry looked lost and a false RTO halved the
    /// window. The number itself is spent even when the send fails locally, since
    /// SSU2 derives the AEAD nonce from it, so it must never be handed out twice
    /// under one key.
    ///
    /// Returns the outcome of the socket write; `None` when there is nothing to bind
    /// to (the entry was acked in the meantime, or it belongs to another session
    /// generation), in which case nothing is sent.
    async fn resend_payload(
        &self,
        conn_id: u64,
        seq: u64,
        payload: &[u8],
        flags: u8,
    ) -> Result<Option<(u32, SendOutcome)>> {
        let (addr, ticket, generation) = {
            let mut guard = self.shard(conn_id).lock().await;
            let g = &mut *guard;
            let session = g
                .registry
                .by_conn_mut(conn_id)
                .ok_or_else(|| anyhow!("no spec session {:#x}", conn_id))?;
            if session.state != SpecState::Established {
                return Err(anyhow!("session not established"));
            }
            // Protocol safety: a stored payload that no longer fits the now smaller
            // data MTU must not be put on the wire again; the next tick rebuilds it
            // without padding or re-fragments it.
            if session.datagram_size(payload.len()) > session.data_mtu {
                return Err(anyhow!("stored payload exceeds the current MTU"));
            }
            let generation = session.generation();
            let live = g
                .unacked
                .get(&conn_id)
                .and_then(|m| m.get(seq))
                .is_some_and(|u| u.session_gen == generation);
            if !live {
                // Acked (or replaced) between the RTO scan and this call: the packet
                // number is not even reserved.
                return Ok(None);
            }
            // The packet number is reserved and the keys snapshotted under the
            // lock, and encryption runs after it is released, the same split as
            // `send_blocks_flags`, so an RTO resend no longer serializes every
            // other session's traffic behind one ChaCha20-Poly1305.
            let ticket = session.reserve_data_send().map_err(|e| anyhow!(e))?;
            // Each retransmission is counted here, and the loss ratio it feeds damps
            // the MTU ramp.
            session.packets_sent = session.packets_sent.saturating_add(1);
            session.packets_resent = session.packets_resent.saturating_add(1);
            // The new incarnation is bound *before* the wire write.
            let live = g
                .unacked
                .get_mut(&conn_id)
                .map(|m| {
                    let bound = m.bind_packet(seq, ticket.packet_num, payload.len());
                    if bound {
                        if let Some(u) = m.get_mut(seq) {
                            u.stuck_since = None;
                        }
                    }
                    bound
                })
                .unwrap_or(false);
            if !live {
                return Ok(None);
            }
            if let Some(a) = g.activity.get_mut(&conn_id) {
                a.0 = Instant::now();
            }
            let addr = g
                .addr_of
                .get(&conn_id)
                .copied()
                .ok_or_else(|| anyhow!("no peer address"))?;
            (addr, ticket, generation)
        };
        let datagram = crate::session_spec::encrypt_reserved_data(&ticket, flags, payload);
        let outcome = self
            .send_to_kind(
                addr,
                &datagram,
                SendKind::Data {
                    conn_id,
                    session_gen: generation,
                },
            )
            .await;
        if outcome.is_refused() {
            // Confirmed local refusal: only this incarnation's binding is dropped;
            // the number stays spent, the entry and its other incarnations stay
            // untouched, and no RTT or MTU sample is taken from a datagram the peer
            // never saw.
            let mut guard = self.shard(conn_id).lock().await;
            if let Some(m) = guard.unacked.get_mut(&conn_id) {
                m.unbind_packet(seq, ticket.packet_num);
            }
        }
        Ok(Some((ticket.packet_num, outcome)))
    }

    /// Sends a PeerTest block on an established session. `router_hash` is only used
    /// for messages 2 and 4.
    pub async fn send_peer_test(
        &self,
        conn_id: u64,
        msg: u8,
        code: u8,
        router_hash: Option<[u8; 32]>,
        signed_data: &[u8],
    ) -> Result<()> {
        let block = crate::wire::peer_test_block(msg, code, router_hash.as_ref(), signed_data);
        self.send_blocks(conn_id, &block).await
    }

    /// Sends `send_peer_test` with the referenced peer's RouterInfo block first, as
    /// in messages 2 and 4 of the peer-test exchange: gzip wins when smaller, and a
    /// separate datagram is used when both do not fit the session's payload budget.
    pub async fn send_peer_test_with_ri(
        &self,
        conn_id: u64,
        msg: u8,
        code: u8,
        router_hash: Option<[u8; 32]>,
        signed_data: &[u8],
        ri: Option<&[u8]>,
    ) -> Result<()> {
        let block = crate::wire::peer_test_block(msg, code, router_hash.as_ref(), signed_data);
        let ri_block = ri.map(|bytes| {
            let plain = crate::wire::router_info_block(bytes);
            let gz = crate::wire::router_info_block_gzip(bytes);
            if gz.len() < plain.len() {
                gz
            } else {
                plain
            }
        });
        match ri_block {
            Some(ri_blk) => {
                let budget = {
                    let guard = self.shard(conn_id).lock().await;
                    guard
                        .registry
                        .by_conn(conn_id)
                        .map(|s| s.max_payload)
                        .unwrap_or(0)
                };
                if budget > 0 && ri_blk.len() + block.len() <= budget {
                    let mut payload = ri_blk;
                    payload.extend_from_slice(&block);
                    self.send_blocks(conn_id, &payload).await
                } else {
                    self.send_blocks(conn_id, &ri_blk).await?;
                    self.send_blocks(conn_id, &block).await
                }
            }
            None => self.send_blocks(conn_id, &block).await,
        }
    }

    /// Returns the next received PeerTest block for a session, if any.
    pub async fn poll_peer_test(&self, conn_id: u64) -> Option<crate::data_phase::PeerTestEvent> {
        let mut guard = self.shard(conn_id).lock().await;
        let g = &mut *guard;
        g.registry.by_conn_mut(conn_id)?.poll_peer_test()
    }

    /// Returns the next received introducer relay block for a session, if any.
    pub async fn poll_relay(&self, conn_id: u64) -> Option<crate::data_phase::RelayEvent> {
        let mut guard = self.shard(conn_id).lock().await;
        let g = &mut *guard;
        g.registry.by_conn_mut(conn_id)?.poll_relay()
    }

    /// Sends a RelayRequest block to an introducer.
    #[allow(clippy::too_many_arguments)]
    pub async fn send_relay_request(
        &self,
        conn_id: u64,
        nonce: u32,
        relay_tag: u32,
        ts_secs: u32,
        ver: u8,
        endpoint: &[u8],
        signature: &[u8],
    ) -> Result<()> {
        let block =
            crate::wire::relay_request_block(nonce, relay_tag, ts_secs, ver, endpoint, signature);
        self.send_blocks(conn_id, &block).await
    }

    /// Sends a RelayResponse block.
    #[allow(clippy::too_many_arguments)]
    pub async fn send_relay_response(
        &self,
        conn_id: u64,
        code: u8,
        nonce: u32,
        ts_secs: u32,
        ver: u8,
        endpoint: &[u8],
        signature: &[u8],
        token: Option<u64>,
    ) -> Result<()> {
        let block = crate::wire::relay_response_block(
            code, nonce, ts_secs, ver, endpoint, signature, token,
        );
        self.send_blocks(conn_id, &block).await
    }

    /// Sends a RelayIntro block forwarding Alice's request.
    pub async fn send_relay_intro(
        &self,
        conn_id: u64,
        alice_hash: &[u8; 32],
        intro_data: &[u8],
    ) -> Result<()> {
        let block = crate::wire::relay_intro_block(alice_hash, intro_data);
        self.send_blocks(conn_id, &block).await
    }

    /// Returns the introducer relay tag for a session: on the initiator it is the
    /// tag issued by the peer, and on the responder it is the tag we issued.
    pub async fn relay_tag(&self, conn_id: u64) -> Option<u32> {
        let g = self.shard(conn_id).lock().await;
        g.registry.by_conn(conn_id).and_then(|s| s.relay_tag)
    }

    /// Reports, from the responder's view, whether this session's peer requested a
    /// relay tag.
    pub async fn peer_relay_tag_request(&self, conn_id: u64) -> bool {
        let g = self.shard(conn_id).lock().await;
        g.registry
            .by_conn(conn_id)
            .map(|s| s.peer_relay_tag_request)
            .unwrap_or(false)
    }

    /// In the introducer role, finds the session that issued `tag` to its peer; an
    /// incoming RelayRequest is routed by it to the session with the target
    /// (Charlie).
    pub async fn find_relay_session(&self, tag: u32) -> Option<u64> {
        if tag == 0 {
            return None;
        }
        for shard in self.shards.iter() {
            let g = shard.lock().await;
            for conn in g.registry.conn_ids() {
                if let Some(s) = g.registry.by_conn(conn) {
                    if !s.is_initiator() && s.relay_tag == Some(tag) {
                        return Some(conn);
                    }
                }
            }
        }
        None
    }

    /// Asks for session termination (reason 0 is an idle-timeout style request).
    pub async fn close(&self, conn_id: u64, reason: u8) -> Result<()> {
        let (addr, datagram, session_gen) = {
            let mut g = self.shard(conn_id).lock().await;
            let session = g
                .registry
                .by_conn_mut(conn_id)
                .ok_or_else(|| anyhow!("no spec session {:#x}", conn_id))?;
            let datagram = session.send_termination(reason).map_err(|e| anyhow!(e))?;
            let session_gen = session.generation();
            if let Some(a) = g.activity.get_mut(&conn_id) {
                a.0 = Instant::now();
            }
            let addr = g
                .addr_of
                .get(&conn_id)
                .copied()
                .ok_or_else(|| anyhow!("no peer address"))?;
            (addr, datagram, session_gen)
        };
        self.send_to_kind(
            addr,
            &datagram,
            SendKind::Data {
                conn_id,
                session_gen,
            },
        )
        .await;
        Ok(())
    }

    /// Returns, for diagnostics, the session's current per-datagram payload budget
    /// (its path MTU minus the family headers).
    pub async fn session_max_payload(&self, conn_id: u64) -> Option<usize> {
        self.shard(conn_id)
            .lock()
            .await
            .registry
            .by_conn(conn_id)
            .map(|s| s.max_payload)
    }

    pub async fn state(&self, conn_id: u64) -> Option<SpecState> {
        let g = self.shard(conn_id).lock().await;
        g.registry.by_conn(conn_id).map(|s| s.state)
    }

    /// Returns `(outbound_half_open_count, effective_half_open_limit)` for live
    /// Category 3 state reporting.
    pub fn outbound_half_open_stats(&self) -> (usize, usize) {
        (
            self.outbound_half_open_count(),
            self.tuning.half_open_limit(),
        )
    }

    /// Subscribes to a session's state transitions.
    ///
    /// The returned receiver starts at the session's *current* state, and re-checks
    /// the shard after registering the watcher so a transition between reading the
    /// initial state and installing the sender can never be missed.
    ///
    /// Returns `None` when the session is unknown (it was already reaped); the
    /// caller should then re-check `state()` and give up or retry.
    pub async fn watch_state(&self, conn_id: u64) -> Option<tokio::sync::watch::Receiver<SpecState>> {
        let current = {
            let g = self.shard(conn_id).lock().await;
            g.registry.by_conn(conn_id)?.state
        };
        let (tx, rx) = tokio::sync::watch::channel(current);
        // Lock order: one shard, released, then `state_watch`; `publish_state` takes
        // only `state_watch`, so there is no cycle.
        self.state_watch.lock().await.insert(conn_id, tx);
        // Re-check after installing the watcher to close the transition window.
        let latest = {
            let g = self.shard(conn_id).lock().await;
            g.registry.by_conn(conn_id).map(|s| s.state)
        };
        match latest {
            Some(st) if st != current => {
                self.publish_state(conn_id, st).await;
            }
            None => {
                self.publish_state(conn_id, SpecState::Closed).await;
            }
            _ => {}
        }
        Some(rx)
    }

    /// Aborts a non-established outbound handshake cleanly: removes its watcher,
    /// stops pending handshake retransmissions, releases its half-open accounting
    /// exactly once, and cleans up `conn_of` only if it still points to `conn_id`.
    ///
    /// Returns `true` if the session had already raced to [`SpecState::Established`]
    /// (leaving it intact so the caller can register it); returns `false` otherwise.
    pub async fn abort_pending_handshake(&self, conn_id: u64) -> bool {
        self.state_watch.lock().await.remove(&conn_id);
        let removed_addr = {
            let mut g = self.shard(conn_id).lock().await;
            if g.registry
                .by_conn(conn_id)
                .is_some_and(|s| s.state == SpecState::Established)
            {
                return true;
            }
            if g.pending.remove(&conn_id).is_some() {
                self.half_open_close(conn_id);
            }
            g.registry.remove_by_conn(conn_id);
            g.activity.remove(&conn_id);
            g.congestion.remove(&conn_id);
            g.addr_of.remove(&conn_id)
        };
        if let Some(addr) = removed_addr {
            let mut global = self.global.lock().await;
            if global.conn_of.get(&addr) == Some(&conn_id) {
                global.conn_of.remove(&addr);
            }
        }
        false
    }

    /// Broadcasts a session state to its watcher, if any. Called after the transport
    /// lock is released.
    async fn publish_state(&self, conn_id: u64, st: SpecState) {
        let mut map = self.state_watch.lock().await;
        let stale = match map.get(&conn_id) {
            // `send` fails only when there are no receivers left; a sender whose
            // dialer already gave up is dropped so the table cannot accumulate
            // entries for failed handshakes.
            Some(tx) => tx.send(st).is_err() || tx.receiver_count() == 0,
            None => false,
        };
        if stale {
            map.remove(&conn_id);
        }
    }

    /// Drops the watcher of a finished dial, the leak guard for `watch_state`.
    pub async fn forget_state_watch(&self, conn_id: u64) {
        self.state_watch.lock().await.remove(&conn_id);
    }

    /// Registers a deferred-Ack deadline with the persistent worker, starting the
    /// worker on first use.
    fn schedule_deferred_ack(&self, conn_id: u64, due: Instant) {
        let (wake, spawn) = {
            let mut st = self
                .ack_sched
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let mut wake = false;
            if st.insert_earlier(conn_id, due) && st.watching.is_none_or(|w| due < w) {
                st.watching = Some(due);
                wake = true;
            }
            let spawn = !st.worker_running;
            if spawn {
                st.worker_running = true;
            }
            (wake, spawn)
        };
        if wake {
            self.ack_sched.notify.notify_one();
        }
        if spawn {
            let this = self.clone();
            tokio::spawn(async move { this.ack_worker().await });
        }
    }

    /// Runs the persistent deferred-ACK worker: it sleeps until the earliest
    /// registered deadline and flushes the sessions that reached it. A new deadline
    /// only wakes it when it falls before `watching`, and after every pass it
    /// re-reads the table, which is the source of truth.
    async fn ack_worker(&self) {
        loop {
            let next = {
                let st = self
                    .ack_sched
                    .state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                st.earliest()
            };
            let Some(next) = next else {
                {
                    let mut st = self
                        .ack_sched
                        .state
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    st.watching = None;
                }
                let notified = self.ack_sched.notify.notified();
                if tokio::time::timeout(ACK_WORKER_IDLE_EXIT, notified)
                    .await
                    .is_err()
                {
                    let mut st = self
                        .ack_sched
                        .state
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    if st.due.is_empty() {
                        // Nothing left to serve: the worker stops holding a clone of
                        // the engine, and the next registration spawns a fresh
                        // worker.
                        st.worker_running = false;
                        st.watching = None;
                        return;
                    }
                }
                continue;
            };
            let now = Instant::now();
            if next > now {
                {
                    let mut st = self
                        .ack_sched
                        .state
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    st.watching = Some(next);
                }
                let notified = self.ack_sched.notify.notified();
                tokio::select! {
                    _ = tokio::time::sleep_until(next) => {}
                    _ = notified => continue,
                }
            }
            let ready: Vec<u64> = {
                let mut st = self
                    .ack_sched
                    .state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                st.drain_ready(Instant::now())
            };
            for conn_id in ready {
                self.flush_deferred_ack(conn_id).await;
            }
        }
    }

    /// Sends the deferred ACK of `conn_id` once its deadline has passed (spec).
    ///
    /// Called by [`Self::ack_worker`], which owns the waiting: a later datagram
    /// moves `due` and registers the new deadline itself, so this pass simply
    /// returns. If a data datagram went out in the meantime, every payload carries
    /// the receive window's Ack and `last_ack_base` proves it, so the ack-only
    /// datagram is skipped.
    async fn flush_deferred_ack(&self, conn_id: u64) {
        let needed = {
            let g = self.shard(conn_id).lock().await;
            match g.pending_ack.get(&conn_id) {
                // Another datagram has pushed the deadline further out and already
                // registered it.
                Some(p) if p.due > Instant::now() => return,
                Some(_) => g
                    .registry
                    .by_conn(conn_id)
                    .filter(|s| s.state == SpecState::Established)
                    .is_some_and(|s| {
                        s.recv_window.highest_received
                            > g.last_ack_base.get(&conn_id).copied().unwrap_or(0)
                    }),
                None => return,
            }
        };
        let mut delivered = true;
        if needed {
            if let Err(e) = self.send_blocks(conn_id, &[]).await {
                debug!(conn_id, ?e, "spec ssu2 deferred ack not sent");
                delivered = false;
            }
        }
        let mut g = self.shard(conn_id).lock().await;
        if let Some(p) = g.pending_ack.get(&conn_id) {
            if p.due > Instant::now() {
                // A datagram that arrived while sending owns a newer deadline and
                // registered it with the scheduler.
                return;
            }
            g.pending_ack.remove(&conn_id);
            if needed && !delivered {
                // A local refusal must not lose the ACK: the maintenance tick
                // retries it.
                g.data_pending_ack.insert(conn_id);
            }
        }
    }

    pub async fn termination_reason(&self, conn_id: u64) -> Option<u8> {
        let g = self.shard(conn_id).lock().await;
        g.registry
            .by_conn(conn_id)
            .and_then(|s| s.last_termination_reason)
    }

    /// Returns `Some(true)` once the peer confirmed our Termination with a
    /// `TerminationReceived` reply.
    pub async fn closing_confirmed(&self, conn_id: u64) -> Option<bool> {
        let g = self.shard(conn_id).lock().await;
        g.registry.by_conn(conn_id).map(|s| s.closing_confirmed())
    }

    /// Takes the latest endpoint a peer reported for us in an in-session Address
    /// block. The embedding router drains this into its NAT or external-address
    /// state.
    pub async fn take_observed_address(&self, conn_id: u64) -> Option<SocketAddr> {
        let mut g = self.shard(conn_id).lock().await;
        g.observed.remove(&conn_id)
    }

    /// Returns the UDP endpoint of a session (the address its datagrams come from
    /// and are sent to).
    pub async fn peer_addr(&self, conn_id: u64) -> Option<SocketAddr> {
        let g = self.shard(conn_id).lock().await;
        g.addr_of.get(&conn_id).copied()
    }

    /// Drains engine events that need router-level state (endpoint bans after a
    /// published-`s` mismatch, duplicated profile marks after a host mismatch). They
    /// are applied here, in the embedding router, rather than at the moment the
    /// session is confirmed.
    pub async fn drain_session_events(&self) -> Vec<crate::session_spec::SessionEvent> {
        let mut out = Vec::new();
        for shard in self.shards.iter() {
            let mut g = shard.lock().await;
            let ids = g.registry.conn_ids();
            for id in ids {
                if let Some(s) = g.registry.by_conn_mut(id) {
                    out.extend(s.drain_session_events());
                }
            }
        }
        out
    }

    /// Returns the smoothed RTT in milliseconds, `None` until an acked packet
    /// provides a sample.
    pub async fn rtt_ms(&self, conn_id: u64) -> Option<f64> {
        let g = self.shard(conn_id).lock().await;
        g.congestion.get(&conn_id).and_then(|c| c.rtt_ms)
    }

    /// Returns the retransmission timeout in milliseconds:
    /// `clamp(1.8 * RTT, 100, 2500)`, initially 540.
    pub async fn rto_ms(&self, conn_id: u64) -> Option<u64> {
        let g = self.shard(conn_id).lock().await;
        g.congestion.get(&conn_id).map(|c| c.rto_ms)
    }

    /// Returns the outstanding-packet window size (16..256, grown by acks and halved
    /// on resends).
    pub async fn window_size(&self, conn_id: u64) -> Option<u32> {
        let g = self.shard(conn_id).lock().await;
        g.congestion.get(&conn_id).map(|c| c.window)
    }

    /// Returns our connID for the session that talks to the given peer address.
    pub async fn peer_conn_id(&self, addr: SocketAddr) -> Option<u64> {
        let g = self.global.lock().await;
        g.conn_of.get(&addr).copied()
    }

    /// Returns the peer IdentHash for an established session, if known.
    pub async fn peer_ident_hash(&self, conn_id: u64) -> Option<[u8; 32]> {
        let g = self.shard(conn_id).lock().await;
        g.registry.by_conn(conn_id).and_then(|s| s.peer_ident_hash)
    }

    // The private machinery below carries each datagram to the wire and keeps the
    // books.

    /// Sends one datagram and reports whether the *local* stack confirmed that
    /// nothing left.
    ///
    /// On a UDP socket `send_to` either hands the whole datagram to the network
    /// stack or fails locally (`EMSGSIZE`, `ENETUNREACH`, `EACCES`, and so on);
    /// there is no partial write. That distinction is the only place where
    /// "definitely not on the wire" is knowable: an `Err` lets the caller drop the
    /// refused incarnation from its `unacked` entry, while a success (and the
    /// fault-injection drop, which the peer simply never sees) keeps it bound.
    async fn send_to(&self, addr: SocketAddr, bytes: &[u8]) -> SendOutcome {
        self.send_to_kind(addr, bytes, SendKind::OutOfSession).await
    }

    /// Calls [`Self::send_to`] with the caller's [`SendKind`] attached, so a local
    /// `EMSGSIZE` lands on the right state instead of being guessed from the
    /// address and the datagram length.
    async fn send_to_kind(&self, addr: SocketAddr, bytes: &[u8], kind: SendKind) -> SendOutcome {
        let addr = canonical_addr(addr);
        if self.drop_next.load(Ordering::Relaxed) > 0 {
            self.drop_next.fetch_sub(1, Ordering::Relaxed);
            debug!(?addr, len = bytes.len(), "spec ssu2 drop (fault injection)");
            return SendOutcome::Sent;
        }
        let (sock, dest) = if addr.is_ipv4() {
            if let Some(v4) = &self.sock_v4 {
                (v4.as_ref(), addr)
            } else {
                (self.sock.as_ref(), udp_dest(&self.sock, addr))
            }
        } else {
            (self.sock.as_ref(), udp_dest(&self.sock, addr))
        };
        // Test hook: holds the datagram here so a test can prove that `unacked` was
        // populated before the wire write.
        if let Some(gate) = self.send_gate.get() {
            let _ = gate.acquire().await;
        }
        // Fault injection: a kernel whose route MTU is `emsgsize_cap` refuses this
        // datagram exactly as `EMSGSIZE` would.
        #[cfg(test)]
        if self.take_injected_emsgsize(addr, bytes.len()) {
            debug!(
                ?dest,
                len = bytes.len(),
                "spec ssu2 send refused (EMSGSIZE, fault injection)"
            );
            self.on_emsgsize(addr, bytes.len(), kind).await;
            return SendOutcome::MtuRefused;
        }
        match sock.send_to(bytes, dest).await {
            Ok(sent) => {
                i2p_metrics::METRICS.ssu2_wire_out.add(sent as u64);
                #[cfg(test)]
                self.last_wire_len.store(bytes.len(), Ordering::Relaxed);
                SendOutcome::Sent
            }
            Err(e) => {
                // With `Don't Fragment` the kernel answers an oversized datagram
                // with `EMSGSIZE` instead of fragmenting it: that is MTU feedback
                // from the local stack, not a transport fault, so it is logged at
                // `debug!` and the route ceiling is updated right away.
                if is_emsgsize(&e) {
                    debug!(?dest, len = bytes.len(), ?e, "spec ssu2 send refused (EMSGSIZE)");
                    self.on_emsgsize(addr, bytes.len(), kind).await;
                    SendOutcome::MtuRefused
                } else {
                    self.warn_send_error(dest, &e);
                    SendOutcome::Refused
                }
            }
        }
    }

    /// Sends a batch of `(addr, datagram, kind)` tuples using batched UDP I/O
    /// (`sendmmsg`, Linux GSO, a non-blocking burst drain), while preserving
    /// fault-injection hooks and per-datagram `EMSGSIZE` attribution.
    async fn send_batch_kinds(&self, items: &[(SocketAddr, Vec<u8>, SendKind)]) {
        if items.is_empty() {
            return;
        }
        if items.len() == 1
            || self.drop_next.load(Ordering::Relaxed) > 0
            || self.send_gate.get().is_some()
        {
            for (addr, d, kind) in items {
                self.send_to_kind(*addr, d, *kind).await;
            }
            return;
        }
        // The work is divided by socket (`sock_v4` against the primary `sock`), so
        // each `send_batch` works on a single file descriptor.
        let mut primary: Vec<(usize, SocketAddr, &[u8])> = Vec::with_capacity(items.len());
        let mut v4_items: Vec<(usize, SocketAddr, &[u8])> = Vec::new();
        for (idx, (addr, bytes, _kind)) in items.iter().enumerate() {
            let addr = canonical_addr(*addr);
            if addr.is_ipv4() && self.sock_v4.is_some() {
                v4_items.push((idx, addr, bytes.as_slice()));
            } else {
                primary.push((idx, udp_dest(&self.sock, addr), bytes.as_slice()));
            }
        }
        if !primary.is_empty() {
            let batch: Vec<(SocketAddr, &[u8])> =
                primary.iter().map(|&(_, dest, b)| (dest, b)).collect();
            let results = crate::batch_io::send_batch(&self.sock, &batch).await;
            let mut total_bytes = 0u64;
            let mut total_pkts = 0u64;
            for ((orig_idx, dest, bytes), res) in primary.into_iter().zip(results) {
                match res {
                    Ok(sent) => {
                        total_bytes += sent as u64;
                        total_pkts += 1;
                        #[cfg(test)]
                        self.last_wire_len.store(bytes.len(), Ordering::Relaxed);
                    }
                    Err(e) => {
                        let (addr, _, kind) = &items[orig_idx];
                        if is_emsgsize(&e) {
                            debug!(?dest, len = bytes.len(), ?e, "spec ssu2 batch send refused (EMSGSIZE)");
                            self.on_emsgsize(*addr, bytes.len(), *kind).await;
                        } else {
                            self.warn_send_error(dest, &e);
                        }
                    }
                }
            }
            if total_bytes > 0 {
                i2p_metrics::METRICS
                    .ssu2_wire_out
                    .add_batch(total_bytes, total_pkts);
            }
        }
        if let Some(v4) = &self.sock_v4 {
            if !v4_items.is_empty() {
                let batch: Vec<(SocketAddr, &[u8])> =
                    v4_items.iter().map(|&(_, dest, b)| (dest, b)).collect();
                let results = crate::batch_io::send_batch(v4, &batch).await;
                let mut total_bytes = 0u64;
                let mut total_pkts = 0u64;
                for ((orig_idx, dest, bytes), res) in v4_items.into_iter().zip(results) {
                    match res {
                        Ok(sent) => {
                            total_bytes += sent as u64;
                            total_pkts += 1;
                            #[cfg(test)]
                            self.last_wire_len.store(bytes.len(), Ordering::Relaxed);
                        }
                        Err(e) => {
                            let (addr, _, kind) = &items[orig_idx];
                            if is_emsgsize(&e) {
                                debug!(?dest, len = bytes.len(), ?e, "spec ssu2 batch send refused (EMSGSIZE)");
                                self.on_emsgsize(*addr, bytes.len(), *kind).await;
                            } else {
                                self.warn_send_error(dest, &e);
                            }
                        }
                    }
                }
                if total_bytes > 0 {
                    i2p_metrics::METRICS
                        .ssu2_wire_out
                        .add_batch(total_bytes, total_pkts);
                }
            }
        }
    }

    /// Emits a rate-limited `warn!` for send errors that are not MTU feedback: at
    /// most one line per [`SEND_WARN_INTERVAL_MS`], with the suppressed count
    /// reported alongside the next one.
    fn warn_send_error(&self, dest: SocketAddr, e: &std::io::Error) {
        let now_ms = epoch_ms();
        let last = self.send_warn_at_ms.load(Ordering::Relaxed);
        if last != 0 && now_ms.saturating_sub(last) < SEND_WARN_INTERVAL_MS {
            self.send_warns_suppressed.fetch_add(1, Ordering::Relaxed);
            return;
        }
        self.send_warn_at_ms.store(now_ms, Ordering::Relaxed);
        let suppressed = self.send_warns_suppressed.swap(0, Ordering::Relaxed);
        warn!(?dest, ?e, suppressed, "spec ssu2 send");
    }

    /// Reacts to `EMSGSIZE` for a datagram of `wire_len` bytes addressed to `addr`.
    ///
    /// With `Don't Fragment` the local kernel answers for the whole route: the
    /// refused datagram is an **upper bound** (`failed_size - 1`), never a proof
    /// that the next-smaller size works (rule 4). The bound is recorded in the PMTU
    /// cache even when no session owns the datagram, applied to the right state
    /// through the caller's [`SendKind`], and a route that refuses even the
    /// 1280-byte SSU2 minimum is abandoned instead of retried.
    async fn on_emsgsize(&self, addr: SocketAddr, wire_len: usize, kind: SendKind) {
        let ip_udp = if addr.is_ipv6() {
            crate::wire::SSU2_IPV6_HEADER_SIZE
        } else {
            crate::wire::SSU2_IPV4_HEADER_SIZE
        } + crate::wire::SSU2_UDP_HEADER_SIZE;
        let failed_size = wire_len.saturating_add(ip_udp);
        let conn = match kind {
            SendKind::OutOfSession => {
                let gl = self.global.lock().await;
                gl.conn_of.get(&addr).copied()
            }
            SendKind::Handshake {
                conn_id,
                session_gen,
            }
            | SendKind::Data {
                conn_id,
                session_gen,
            }
            | SendKind::MtuPing {
                conn_id,
                session_gen,
                ..
            } => self
                .session_of_generation(conn_id, session_gen)
                .await
                .then_some(conn_id),
        };
        // A route that refuses the smallest SSU2 packet can never carry a session:
        // it is remembered as unusable and the session is stopped now. Clamping to
        // 1280 used to recreate the very size the kernel just rejected.
        if failed_size <= crate::wire::SSU2_MIN_PACKET_SIZE {
            {
                let mut gl = self.global.lock().await;
                gl.pmtu_cache.insert(
                    addr.ip(),
                    crate::wire::SSU2_MIN_PACKET_SIZE,
                    Some(crate::wire::SSU2_MIN_PACKET_SIZE),
                    Instant::now(),
                );
            }
            debug!(
                ?addr,
                size = failed_size,
                "SSU2 EMSGSIZE: route unusable, it cannot carry the 1280-byte SSU2 minimum"
            );
            if let Some(conn) = conn {
                self.abandon_refused_session(conn, addr).await;
            }
            return;
        }
        let upper_bound = failed_size
            .saturating_sub(1)
            .min(crate::wire::SSU2_MAX_PACKET_SIZE);
        {
            let mut gl = self.global.lock().await;
            let now = Instant::now();
            let ip = addr.ip();
            // Whatever was already proven for this peer is kept and the new upper
            // bound added. An empty entry starts at the protocol minimum: the
            // refused size proves only `<= upper_bound`, so it must never become
            // the cached working MTU (rule 4).
            let (data_mtu, ceiling_cap) = match gl.pmtu_cache.get(&ip, now) {
                Some(e) => (
                    e.data_mtu.min(upper_bound),
                    Some(e.ceiling_cap.map_or(upper_bound, |c| c.min(upper_bound))),
                ),
                None => (crate::wire::SSU2_MIN_PACKET_SIZE, Some(upper_bound)),
            };
            gl.pmtu_cache.insert(ip, data_mtu, ceiling_cap, now);
        }
        let Some(conn) = conn else { return };
        let mut g = self.shard(conn).lock().await;
        let maybe_ping = match kind {
            SendKind::MtuPing {
                pkt_num,
                target_mtu,
                ..
            } => Some((pkt_num, target_mtu)),
            _ => None,
        };
        let refused_ping = {
            let Some(session) = g.registry.by_conn_mut(conn) else {
                return;
            };
            // An MTU ping intentionally exceeds the current working `data_mtu`: a
            // refusal proves the step unreachable without a retry, and the working
            // MTU keeps carrying traffic. The generation and packet number check
            // keeps a stale report from ending a probe that already succeeded.
            match maybe_ping {
                Some((pkt_num, target_mtu))
                    if session.inflight_probe() == Some((pkt_num, target_mtu)) =>
                {
                    session.probe_refused(pkt_num, monotonic_ms());
                    Some((pkt_num, target_mtu))
                }
                _ => None,
            }
        };
        let handshake_stage = {
            let before = g
                .registry
                .by_conn(conn)
                .map(|s| s.data_mtu)
                .unwrap_or_default();
            let (state, after) = {
                let Some(session) = g.registry.by_conn_mut(conn) else {
                    return;
                };
                // Kernel authority: neither the ceiling nor the working MTU may stay
                // above a size the local stack just refused, so the drop is done in
                // one step instead of a 64-byte `adjust_mtu` step.
                session.cap_ceiling(upper_bound);
                (session.state, session.data_mtu)
            };
            let Some(session) = g.registry.by_conn_mut(conn) else {
                return;
            };
            if after < before {
                if i2p_metrics::diag::is_enabled(i2p_metrics::DiagGroup::Transport) {
                    self.emsgsize_shrinks.fetch_add(1, Ordering::Relaxed);
                }
                self.note_mtu_transition(before, after);
                session.note_path_shrink();
                debug!(
                    conn_id = conn,
                    size = failed_size,
                    from = before,
                    to = after,
                    "SSU2 EMSGSIZE: path MTU shrunk"
                );
            } else {
                debug!(
                    conn_id = conn,
                    size = failed_size,
                    mtu = before,
                    ceiling = upper_bound,
                    "SSU2 EMSGSIZE: route ceiling capped"
                );
            }
            matches!(
                state,
                SpecState::RequestSent | SpecState::CreatedSent | SpecState::ConfirmedSent
            )
        };
        if let Some((probe_pkt, target)) = refused_ping {
            debug!(
                conn_id = conn,
                size = failed_size,
                probe_mtu = target,
                probe_pkt,
                ceiling = upper_bound,
                "SSU2 EMSGSIZE on MTU ping, step dropped"
            );
            if let Some(session) = g.registry.by_conn_mut(conn) {
                self.note_scan_sample(session);
            }
            return;
        }
        // A handshake cannot complete by re-sending bytes the kernel just refused:
        // it is abandoned now instead of after five pointless resends in `tick()`.
        let refused_handshake = handshake_stage
            && g.pending
                .get(&conn)
                .is_some_and(|p| p.datagrams.iter().any(|d| d.len() + ip_udp > upper_bound));
        if !refused_handshake {
            return;
        }
        drop(g);
        debug!(
            conn_id = conn,
            size = failed_size,
            "SSU2 EMSGSIZE: handshake abandoned (stored datagram exceeds the proven ceiling)"
        );
        self.abandon_refused_session(conn, addr).await;
    }

    /// Returns `true` when `conn_id` still names the session of generation
    /// `session_gen`, so a recycled connID never receives another session's refusal.
    async fn session_of_generation(&self, conn_id: u64, session_gen: u64) -> bool {
        let g = self.shard(conn_id).lock().await;
        g.registry
            .by_conn(conn_id)
            .is_some_and(|s| s.generation() == session_gen)
    }

    /// Drops a session a local `EMSGSIZE` proved unusable: no retransmission can
    /// fix a route that cannot carry SSU2 at all.
    async fn abandon_refused_session(&self, conn: u64, addr: SocketAddr) {
        {
            let mut g = self.shard(conn).lock().await;
            if g.pending.remove(&conn).is_some() {
                self.half_open_close(conn);
            }
            g.registry.remove_by_conn(conn);
            g.activity.remove(&conn);
            g.addr_of.remove(&conn);
            g.observed.remove(&conn);
        }
        {
            let mut st = self
                .ack_sched
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            st.remove(conn);
        }
        self.publish_state(conn, SpecState::Closed).await;
        let mut gl = self.global.lock().await;
        if gl.conn_of.get(&addr) == Some(&conn) {
            gl.conn_of.remove(&addr);
        }
    }

    /// Handles one received datagram. Returns `true` if it was recognized as a spec
    /// SSU2 message (and therefore must NOT be offered to any legacy decoder);
    /// `false` if it does not look like spec SSU2.
    pub async fn handle_datagram(&self, addr: SocketAddr, datagram: &[u8]) -> bool {
        if datagram.len() < 32 {
            return false;
        }
        let Some(conn_id) = unmask_conn_id(&self.own_intro, datagram) else {
            return false;
        };
        self.handle_datagram_routed(addr, datagram, conn_id).await
    }

    /// Internal fast path used by the receive workers after `run()` has already
    /// unmasked `conn_id`, avoiding duplicate ChaCha20 header unmasking and a
    /// redundant shard lock acquisition on established sessions.
    async fn handle_datagram_routed(
        &self,
        addr: SocketAddr,
        datagram: &[u8],
        conn_id: u64,
    ) -> bool {
        if datagram.len() < 32 {
            return false;
        }
        let now_ms = epoch_ms();
        // The scanner timers keep to the monotonic clock.
        let now_mono_ms = monotonic_ms();
        let mut outbound: Vec<Vec<u8>> = Vec::new();
        // Routing: the connID is unmasked with our own intro key. Before
        // establishment the initiator routes SessionCreated and Retry by remote
        // endpoint (pending outgoing sessions), because those messages are masked
        // with the *responder's* intro key.
        //
        // Fast path: keep the shard guard held when `conn_id` is already in this
        // shard so established data packets acquire the shard lock once instead of
        // twice. On a miss, release the shard guard BEFORE touching `global` to
        // preserve the strict lock order (`global` -> shard, never reversed).
        let mut direct_guard = Some(self.shard(conn_id).lock().await);
        let mut route: Option<u64> = if direct_guard
            .as_ref()
            .and_then(|g| g.registry.by_conn(conn_id))
            .is_some()
        {
            Some(conn_id)
        } else {
            direct_guard = None;
            None
        };
        if route.is_none() {
            let candidate = { self.global.lock().await.conn_of.get(&addr).copied() };
            if let Some(k) = candidate {
                // Only live handshakes fall back to endpoint routing: a Closing
                // session must never swallow a fresh inbound SessionRequest from the
                // same endpoint (the peer would be unable to reconnect after any
                // close).
                let g = self.shard(k).lock().await;
                let live = g
                    .registry
                    .by_conn(k)
                    .map(|s| matches!(s.state, SpecState::RequestSent | SpecState::CreatedSent))
                    .unwrap_or(false);
                if live {
                    route = Some(k);
                    direct_guard = Some(g);
                }
            }
        }
        if let Some(key) = route {
            // These are values that outlive the shard guard; requires global tables
            // to be touched only after the shard lock is released.
            let incoming_new_token: Option<(u64, u32)>;
            let mut conn_of_fix: Option<(Option<SocketAddr>, SocketAddr)> = None;
            // A session that confirmed a `PathChallenge` and moved to another
            // endpoint has its PMTU facts re-derived for the new path after the
            // shard lock is released.
            let mut migrated_to: Option<(u64, SocketAddr)> = None;
            let mut send_queue_woke = false;
            let mut fast_resends: Vec<RtoResend> = Vec::new();
            // The earliest deferred-ACK deadline this datagram registered with the
            // persistent scheduler is kept here.
            let mut deferred_ack_due: Option<Instant> = None;
            // PathChallenge datagrams go to the candidate endpoint; every other
            // reply goes to the still-confirmed endpoint, never to an address that
            // merely sent a spoofed datagram.
            let mut challenges: Vec<Vec<u8>> = Vec::new();
            let reply_addr;
            let st;
            // This keeps the state before this datagram, so the watcher is woken
            // only on a real transition instead of on every received datagram (an
            // engine-wide mutex per packet).
            let prev_state;
            {
                let mut guard = match direct_guard.take() {
                    Some(g) => g,
                    None => self.shard(key).lock().await,
                };
                let g = &mut *guard;
                {
                    let confirm_mtu = self.confirm_mtu_for(addr.is_ipv6());
                    let known_addr = g.addr_of.get(&key).copied();
                    // The routing lock was released before this one, so the
                    // maintenance tick may have reaped the session in between.
                    // Losing the race must not panic a receive worker; with
                    // `panic = "abort"` that killed the whole router.
                    let Some(session) = g.registry.by_conn_mut(key) else {
                        debug!(
                            conn_id = key,
                            "SSU2 session vanished between routing and handling, datagram dropped"
                        );
                        return true;
                    };
                    // Spec section 5.4 ("Migration is not permitted during the
                    // handshake. All handshake packets must be verified to be from
                    // the same IP and port"): a SessionCreated, Retry or
                    // SessionConfirmed from any other endpoint is spoofed or
                    // replayed and must not steer the exchange.
                    if matches!(
                        session.state,
                        SpecState::RequestSent | SpecState::CreatedSent
                    ) && known_addr.is_some_and(|a| a != addr)
                    {
                        debug!(
                            ?addr,
                            "SSU2 handshake datagram from an unexpected endpoint, dropped"
                        );
                        return true;
                    }
                    let prev = session.state;
                    let replies = match session.on_datagram(datagram, now_ms) {
                        Ok(r) => r,
                        Err(e) => {
                            debug!(?addr, ?e, "spec session datagram rejected");
                            return true;
                        }
                    };
                    st = session.state;
                    prev_state = prev;
                    // A session that just went live claims the full-range scan
                    // ticket; a failed handshake never burns it. It is consumed
                    // once, and the maintenance tick is the fallback for sessions
                    // it did not see.
                    if st == SpecState::Established && session.take_newly_established() {
                        self.note_established(session, now_mono_ms);
                    }
                    let role = session.role;
                    let peer_clock_skew = session.peer_clock_skew;
                    // NewToken events (a handshake NewToken block already consumed
                    // by `process_session_created`, data-phase blocks set during
                    // `on_datagram`) are advertised for future sessions to this
                    // endpoint.
                    incoming_new_token = session.take_received_new_token();
                    // Address block: the peer reported the endpoint it sees us from.
                    if let Some(ep) = session.take_received_address() {
                        g.observed.insert(key, ep);
                    }
                    // Whether this datagram may refresh the idle timer: an
                    // authenticated, non-replayed Data packet (spec). Handshake
                    // states keep the old behaviour.
                    let mut refresh_activity = true;
                    let mut pending_update: Option<PendingHandshake> = None;
                    // Acknowledgements may have freed congestion-window space (see
                    // the path tail).
                    match st {
                        SpecState::RequestSent => {
                            pending_update = Some(PendingHandshake {
                                datagrams: replies.clone(),
                                last: Instant::now(),
                                attempts: 0,
                                inbound: false,
                            });
                        }
                        SpecState::CreatedSent if role == crate::session_spec::Role::Initiator => {
                        // Ceiling for the whole SessionConfirmed datagram, in
                        // **full IP bytes**: the configured confirm cap and the
                        // session ceiling (our path MTU, the peer's advertised MTU,
                        // the authenticated fragment cap), floored at the protocol
                        // minimum. Every IPv6 handshake, classic and ML-KEM-768
                        // alike, stays at the protocol minimum because brokered
                        // tunnels can silently cap the real path.
                        // `build_session_confirmed` converts this to the builder's
                        // payload budget with the family's IP and UDP headers and
                        // checks every serialized fragment.
                        let mtu = session_confirmed_mtu(
                            confirm_mtu,
                            session.large_mtu,
                            addr.is_ipv6(),
                        );
                        // SessionCreated processed: build and send
                        // SessionConfirmed. Only handshake datagrams copy our
                        // RouterInfo; the established hot path no longer does.
                        // `rand_u64() % 16` is both the small random Padding block
                        // (0-15 bytes) and the fragment split choice (spec).
                        let own_ri = self.own_ri_bytes();
                        let jitter = (rand_u64() % 16) as usize;
                        let frags = session.build_session_confirmed(&own_ri, now_ms, mtu, jitter);
                        match frags {
                            Ok(frags) => {
                                pending_update = Some(PendingHandshake {
                                datagrams: frags.clone(),
                                last: Instant::now(),
                                attempts: 0,
                                inbound: false,
                            });
                                outbound.extend(frags);
                            }
                            Err(e) => {
                                warn!(?addr, ?e, "failed to build SessionConfirmed");
                                return true;
                            }
                        }
                    }
                    SpecState::Established | SpecState::ConfirmedSent => {
                        let now_i = Instant::now();
                        g.activity.entry(key).or_insert((now_i, now_i));
                        // Spec section 5.4: only a Data packet that passed AEAD and
                        // was not a replay may move path state, refresh the idle
                        // timer or trigger a QuickAck.
                        let valid_data = session.take_valid_data();
                        refresh_activity = valid_data;
                        if valid_data {
                            session.note_valid_data_from(addr);
                            // A peer that talks again ends the scan pause a
                            // previous silence streak armed.
                            session.note_peer_traffic(now_mono_ms);
                        }
                        let mut frames = Vec::new();
                        // Per-session msgID dedup: an I2NP message resent under a
                        // fresh packet number (`resend_payload`) is dropped even
                        // though the receive window accepts the packet.
                        let dedup_now_s = i2p_i2np::msg::now_ms() / 1000;
                        while let Some(recv) = session.poll_received() {
                            if !session.accept_i2np_msg_id(recv.msg_id, dedup_now_s) {
                                // Retransmissions resend the same msgID; in one 17 h
                                // run they produced 1.94M lines, so this is trace
                                // only.
                                trace!(
                                    msg_id = recv.msg_id,
                                    "spec ssu2 drop duplicate I2NP message"
                                );
                                continue;
                            }
                            frames.push(recv);
                        }
                        let content = session.take_content_received() && valid_data;
                        let immediate_ack = session.take_immediate_ack_request();
                        // A full window of datagrams received since the last Ack we
                        // sent also bypasses the delay: the peer's congestion window
                        // must not stall on our timer.
                        let burst_ack = session
                            .recv_window
                            .highest_received
                            .saturating_sub(g.last_ack_base.get(&key).copied().unwrap_or(0))
                            >= ACK_DELAY_PACKETS;
                        // Spec section 5.1: an ACK for received data waits
                        // `clamp(rtt / 6, 10 ms, 150 ms)` and rides along on any
                        // data datagram sent in the window (every payload carries
                        // the receive window's Ack). Sending an ack-only datagram
                        // per received datagram doubled the wire traffic in the
                        // reverse direction. An `Immediate ACK requested` flag or a
                        // full window of unacked datagrams bypasses the delay.
                        let quick_ack = if content && (immediate_ack || burst_ack) {
                            session
                                .send_payload_with_ack_flags(now_ms, &[], 0)
                                .ok()
                                .map(|d| (d, session.recv_window.highest_received))
                        } else {
                            None
                        };
                        // Deferred ACK: the earliest deadline is remembered and
                        // handed to the persistent scheduler. A data datagram sent
                        // before the deadline already carries the same window, and
                        // the flush then finds nothing left to ack.
                        if content && quick_ack.is_none() {
                            let rtt = g
                                .congestion
                                .get(&key)
                                .and_then(|c| c.rtt_ms)
                                .unwrap_or(SSU2_INITIAL_RTO_MS as f64);
                            let delay = ((rtt / 6.0) as u64)
                                .clamp(ACK_DELAY_MIN_MS, ACK_DELAY_MAX_MS);
                            let due = Instant::now() + Duration::from_millis(delay);
                            let entry = g.pending_ack.entry(key).or_insert(PendingAck { due });
                            entry.due = entry.due.min(due);
                            deferred_ack_due = Some(entry.due);
                        }
                        // The peer's Ack is kept as ranges, so resolving it walks
                        // only the acked numbers of a `BTreeMap` index, with no
                        // `HashSet` of expanded numbers and no `retain` over every
                        // outstanding entry per datagram. RTO and RTT bookkeeping:
                        // drop entries the peer acked, take ONE RTT sample per
                        // datagram from the first never-resent incarnation, and
                        // grow the window by the acked packet count.
                        let acks = session.take_recent_acks();
                        if !acks.is_empty() {
                            // In-band MTU scan: an ACK for the padding ping proves
                            // the probed size, so it becomes the working MTU and
                            // the scan moves. The generic ramp below is skipped in
                            // that case, since one datagram must not move the MTU
                            // twice.
                            let before_probe_mtu = session.data_mtu;
                            let before_probe_payload = session.max_payload;
                            let probe_fired = session
                                .inflight_probe()
                                .filter(|(probe_pkt, _)| {
                                    acks.iter().any(|r| r.contains(*probe_pkt))
                                })
                                .and_then(|(probe_pkt, _target)| {
                                    session.probe_acked(probe_pkt, now_mono_ms)
                                })
                                .map(|target| {
                                    if i2p_metrics::diag::is_enabled(
                                        i2p_metrics::DiagGroup::Transport,
                                    ) {
                                        self.probes_acked.fetch_add(1, Ordering::Relaxed);
                                    }
                                    self.note_mtu_transition(before_probe_mtu, session.data_mtu);
                                    debug!(
                                        conn_id = key,
                                        probe_mtu = target,
                                        "SSU2 MTU ping acknowledged"
                                    );
                                })
                                .is_some();
                            if probe_fired && session.max_payload > before_probe_payload {
                                // Now that the proven datagram size can carry
                                // content, the queue waiting on it is woken.
                                send_queue_woke = true;
                            }
                            // A finished scan feeds the uplink consensus.
                            self.note_scan_sample(session);
                            let mut acked = 0u32;
                            let mut rtt_sample: Option<f64> = None;
                            let mut max_acked_payload = 0usize;
                            let mut highest_acked: Option<u32> = None;
                            if let Some(table) = g.unacked.get_mut(&key) {
                                let resolution = table.resolve(&acks, now_i);
                                acked = resolution.released;
                                max_acked_payload = resolution.max_acked_len;
                                highest_acked = resolution.highest_acked;
                                // The entry had a single incarnation and was never
                                // resent, so its age is a clean RTT sample (skips
                                // ambiguous ones).
                                rtt_sample = resolution
                                    .rtt_age
                                    .map(|d| d.as_secs_f64() * 1000.0);
                            }
                            // A datagram that filled the current MTU and needed no
                            // resend lets the path MTU grow one step. The ack
                            // proves the size that actually went out, so it raises
                            // `proven_out_mtu` first (rule 2d).
                            if max_acked_payload > 0 && !probe_fired {
                                let before = session.data_mtu;
                                let size = session.datagram_size(max_acked_payload);
                                session.note_data_acked(size);
                                session.adjust_mtu(size, true);
                                self.note_mtu_transition(before, session.data_mtu);
                            }
                            let c = g.congestion.entry(key).or_default();
                            if let Some(rtt) = rtt_sample {
                                c.sample_rtt(rtt);
                            }
                            if acked > 0 {
                                c.grow_window(acked);
                                send_queue_woke = true;
                            }
                            // SACK-gap Fast Retransmit (RFC 5681 / QUIC): recover
                            // packets skipped by >= 3 newer acknowledged packets
                            // immediately instead of waiting for the 540..2500 ms RTO.
                            if let Some(hi) = highest_acked {
                                let srtt_ms = c.rtt_ms.unwrap_or(120.0);
                                let min_age = Duration::from_millis(
                                    ((srtt_ms / 8.0) as u64).clamp(15, 100),
                                );
                                let seqs = g
                                    .unacked
                                    .get(&key)
                                    .map(|t| {
                                        t.fast_retransmit_candidates(
                                            hi,
                                            now_i,
                                            min_age,
                                            MAX_FAST_RESENDS_PER_ACK,
                                        )
                                    })
                                    .unwrap_or_default();
                                if !seqs.is_empty() {
                                    for seq in seqs {
                                        let Some(u) =
                                            g.unacked.get(&key).and_then(|t| t.get(seq))
                                        else {
                                            continue;
                                        };
                                        let flags = if u.attempts >= 1 {
                                            crate::data_phase::SSU2_FLAG_IMMEDIATE_ACK_REQUESTED
                                        } else {
                                            0
                                        };
                                        match plan_rto_retransmit(session, u) {
                                            RtoAction::Verbatim => {
                                                fast_resends.push(RtoResend {
                                                    conn: key,
                                                    seq,
                                                    payload: u.payload.clone(),
                                                    flags,
                                                    replaced_payload: false,
                                                });
                                            }
                                            RtoAction::Rebuilt(rebuilt) => {
                                                fast_resends.push(RtoResend {
                                                    conn: key,
                                                    seq,
                                                    payload: rebuilt,
                                                    flags,
                                                    replaced_payload: true,
                                                });
                                            }
                                            RtoAction::Refragment(_) | RtoAction::Skip => {}
                                        }
                                    }
                                    if !fast_resends.is_empty() {
                                        let next_pkt = session.next_data_packet_num();
                                        g.congestion
                                            .entry(key)
                                            .or_default()
                                            .on_fast_loss(hi, next_pkt);
                                    }
                                }
                            }
                        }
                        if g.pending.remove(&key).is_some() {
                            self.half_open_close(key);
                        }
                        // Complete I2NP messages are delivered here; the block
                        // parser hands them over already decoded.
                        for recv in frames {
                            self.emit(InboundMessage {
                                conn_id: key,
                                msg: recv.msg,
                                msg_id: recv.msg_id,
                                exp: recv.exp,
                            });
                        }
                        // RouterInfo blocks (peer-test messages 2 and 4, relay
                        // intro) are wrapped as a no-token DatabaseStore so the
                        // router's usual verify-and-store path runs without
                        // flooding.
                        while let Some(ri_bytes) = session.poll_router_info() {
                            match i2p_core::router_info::RouterInfo::deserialize(&ri_bytes) {
                                Ok(ri) => {
                                    let store = i2p_i2np::msg::DatabaseStore {
                                        key: *ri.identity.ident_hash(),
                                        store_type: i2p_i2np::msg::STORE_TYPE_ROUTER_INFO,
                                        value: ri_bytes,
                                        ..Default::default()
                                    };
                                    self.emit(InboundMessage {
                                        conn_id: key,
                                        msg: I2npMessage {
                                            msg_type: i2p_i2np::msg::I2npMessageType::DatabaseStore,
                                            payload: store.encode(),
                                        },
                                        msg_id: 0,
                                        exp: 0,
                                    });
                                    debug!(?addr, "spec ssu2 RI block -> DatabaseStore");
                                }
                                Err(e) => debug!(?e, "spec ssu2 skip undecodable RI block"),
                            }
                        }
                        // Path migration: a matching PathResponse adopts the
                        // candidate endpoint; data from an unknown endpoint is
                        // challenged first.
                        //
                        // Spec section 5.4: both actions require an authenticated,
                        // non-replayed Data packet; a forged or replayed datagram
                        // with a valid connID must not move the path, shrink the
                        // MTU or window, or make us send anything to the spoofed
                        // address.
                        if let Some(resp) = session.take_path_response() {
                            if let Some(pc) = g.path_challenge.get(&key) {
                                if pc.data == resp {
                                    if let Some(pc) = g.path_challenge.remove(&key) {
                                        let new_addr = pc.candidate;
                                        let old = g.addr_of.insert(key, new_addr);
                                        let family_changed =
                                            old.is_some_and(|o| o.is_ipv6() != new_addr.is_ipv6());
                                        if let Some(s) = g.registry.by_conn_mut(key) {
                                            let before = s.data_mtu;
                                            // The session's address family is kept
                                            // in sync: `max_payload` depends on the
                                            // IP header size.
                                            s.set_peer_addr(new_addr);
                                            // The confirmed path is a new route, so
                                            // everything proven on the old one (probe,
                                            // route cap, peer MTU of the other family,
                                            // blackhole) is dropped first, and the
                                            // ceiling for the new family is
                                            // re-derived.
                                            s.note_path_migrated(family_changed);
                                            s.set_path_mtu(
                                                self.effective_mtu_for(
                                                    new_addr.is_ipv6(),
                                                    monotonic_ms(),
                                                ),
                                            );
                                            // The new path is a fresh scanner:
                                            // re-derive whether it covers the full
                                            // base.
                                            self.apply_session_mtu_cap(s);
                                            self.note_mtu_transition(before, s.data_mtu);
                                        }
                                        // Endpoint index lives in the global lock:
                                        // applied after the shard guard is released.
                                        conn_of_fix = Some((old, new_addr));
                                        migrated_to = Some((key, new_addr));
                                        info!(?new_addr, "SSU2 endpoint migration confirmed");
                                    }
                                }
                            }
                        } else if valid_data
                            && known_addr != Some(addr)
                            && !(self.check_reserved() && is_reserved_range(&addr))
                        {
                            // An endpoint not challenged yet is challenged now. A
                            // pending challenge for another candidate is replaced,
                            // keeping the originally confirmed endpoint and the
                            // pre-validation MTU and window.
                            let existing = g.path_challenge.get(&key).map(|c| {
                                (c.candidate, c.previous, c.prev_mtu, c.prev_window)
                            });
                            if !existing.map(|e| e.0 == addr).unwrap_or(false) {
                                let data: [u8; 8] = rand_u64().to_le_bytes();
                                match session.send_path_challenge(data, now_ms, addr) {
                                    Ok(d) => {
                                        // While the endpoint is unconfirmed the MTU
                                        // drops to the minimum and the congestion
                                        // window to its floor; the ramp in
                                        // `adjust_mtu` restores both once datagrams
                                        // are acked.
                                        let now_i = Instant::now();
                                        let (previous, prev_mtu, prev_window) = match existing {
                                            Some((_, prev, mtu, win)) => (prev, mtu, win),
                                            None => (
                                                known_addr.unwrap_or(addr),
                                                session.data_mtu,
                                                g.congestion
                                                    .get(&key)
                                                    .map(|c| c.window)
                                                    .unwrap_or(SSU2_MIN_WINDOW_SIZE),
                                            ),
                                        };
                                        session.force_data_mtu(SSU2_MIN_PACKET_SIZE);
                                        g.congestion.entry(key).or_default().window =
                                            SSU2_MIN_WINDOW_SIZE;
                                        g.path_challenge.insert(
                                            key,
                                            PathChallenge::new(
                                                data, addr, previous, prev_mtu, prev_window, now_i,
                                            ),
                                        );
                                        // It is sent to the *candidate*; every other
                                        // reply for this datagram goes to the
                                        // still-confirmed endpoint.
                                        challenges.push(d);
                                        info!(
                                            ?addr,
                                            "SSU2 path challenge sent (endpoint migration)"
                                        );
                                    }
                                    Err(e) => debug!(?e, "spec ssu2 path challenge failed"),
                                }
                            }
                        }
                        // The prompt ACK was built above (the session borrow has
                        // ended).
                        match quick_ack {
                            Some((d, base)) => {
                                g.last_ack_base.insert(key, base);
                                outbound.push(d);
                            }
                            // As a backstop, the maintenance tick will retry it. A
                            // deferred ACK is handled by its own timer.
                            None if content && !g.pending_ack.contains_key(&key) => {
                                g.data_pending_ack.insert(key);
                            }
                            None => {}
                        }
                    }
                    _ => {}
                }
                if let Some(p) = pending_update {
                    if g.pending.insert(key, p).is_none() {
                        if let Some(a) = g.addr_of.get(&key).copied() {
                            // A handshake without a `pending` entry (a re-inserted
                            // RequestSent step): it is accounted for only when the
                            // map really gained an entry.
                            self.half_open_open(key, false, a);
                        }
                    }
                }
                if st == SpecState::Closed {
                    // When a handshake fails (for example, because the peer refused
                    // the requested version), the request is no longer
                    // retransmitted.
                    if g.pending.remove(&key).is_some() {
                        self.half_open_close(key);
                    }
                }
                if peer_clock_skew {
                    // The peer's clock error is reported; the handshake continues.
                    warn!(?addr, "SSU2 handshake: peer clock skew exceeds 60s");
                }
                if refresh_activity {
                    if let Some(a) = g.activity.get_mut(&key) {
                        a.1 = Instant::now();
                    }
                }
                outbound.extend(replies);
                // Replies for a datagram that arrived on an unconfirmed endpoint go
                // to the confirmed one: only the PathChallenge itself is addressed
                // to the candidate.
                reply_addr = g.addr_of.get(&key).copied().unwrap_or(addr);
                }
                // Acks may have freed congestion-window space, so the send queue is
                // drained after the shard lock is released.
                drop(guard);
                if let Some(due) = deferred_ack_due {
                    // A single persistent worker sleeps until the earliest
                    // deadline, and registering one never spawns a task.
                    self.schedule_deferred_ack(key, due);
                }
                // NewToken and endpoint-migration bookkeeping touches the global
                // tables, so it runs after the shard lock is released (lock order:
                // global, then one shard).
                if let Some((tok, exp_secs)) = incoming_new_token {
                    let now_unix = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs() as u32;
                    if exp_secs > now_unix {
                        self.global.lock().await.outgoing_tokens.insert(
                            addr,
                            (
                                tok,
                                std::time::Instant::now()
                                    + Duration::from_secs((exp_secs - now_unix) as u64),
                            ),
                        );
                        debug!(?addr, "spec ssu2 stored NewToken for endpoint");
                    }
                }
                if let Some((old, new_addr)) = conn_of_fix {
                    let mut gl = self.global.lock().await;
                    if let Some(old) = old {
                        gl.conn_of.remove(&old);
                    }
                    gl.conn_of.insert(new_addr, key);
                }
                if let Some((cid, new_addr)) = migrated_to {
                    // A cached route fact belongs to the endpoint it was learned:
                    // the new path starts from its own entry instead of carrying
                    // the old route's facts over. Lock order is global, then one
                    // shard.
                    let gl = self.global.lock().await;
                    let mut guard = self.shard(cid).lock().await;
                    if let Some(s) = guard.registry.by_conn_mut(cid) {
                        let before = s.data_mtu;
                        if apply_cached_pmtu(s, &gl.pmtu_cache, new_addr, Instant::now()) {
                            self.note_mtu_transition(before, s.data_mtu);
                            if i2p_metrics::diag::is_enabled(i2p_metrics::DiagGroup::Transport) {
                                self.pmtu_cache_hits.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                }
                // A dialer waiting on establishment or closure is woken before the
                // slower I/O. Only a real transition wakes it: the engine-wide
                // `state_watch` mutex was taken on every received datagram.
                if prev_state != st {
                    self.publish_state(key, st).await;
                }
                self.send_outbound(reply_addr, outbound).await;
                if !challenges.is_empty() {
                    self.send_outbound(addr, challenges).await;
                }
                for resend in fast_resends {
                    let RtoResend {
                        conn: cid,
                        seq,
                        payload,
                        flags,
                        replaced_payload,
                        ..
                    } = resend;
                    if let Ok(Some((_, SendOutcome::Sent))) =
                        self.resend_payload(cid, seq, &payload, flags).await
                    {
                        let mut guard = self.shard(cid).lock().await;
                        if let Some(e) = guard.unacked.get_mut(&cid).and_then(|m| m.get_mut(seq)) {
                            e.attempts = e.attempts.saturating_add(1);
                            e.last_sent = Instant::now();
                            e.stuck_since = None;
                            if replaced_payload {
                                e.payload = payload;
                            }
                        }
                    }
                }
                if send_queue_woke {
                    self.drain_send_queue(key).await;
                }
                return true;
            }
        }
        // This is the answer to a pending TokenRequest (initiator side): the Retry
        // is masked with the *peer's* intro key, so it is classified by endpoint and
        // parsed with the stored peer intro.
        //
        // The table is empty in steady state, so the atomic gate keeps an
        // unknown-connID datagram (every new inbound `SessionRequest` under a spoof
        // flood) off the global lock.
        if self.pending_token_count.load(Ordering::Relaxed) > 0 {
            let mut gl = self.global.lock().await;
            let g = &mut *gl;
            if let Some((source_conn, dest, peer_intro, _)) = g.pending_token.get(&addr).copied() {
                match crate::handshake_spec::parse_retry(&peer_intro, datagram) {
                    // The Retry must address our TokenRequest's source connection
                    // ID (spec): a spoofed Retry for another connection must
                    // neither consume the pending entry nor install its token.
                    Ok(info)
                        if info.token != 0
                            && info.dest_conn_id == source_conn
                            && info.source_conn_id == dest =>
                    {
                        g.pending_token.remove(&addr);
                        self.pending_token_count
                            .store(g.pending_token.len(), Ordering::Relaxed);
                        // The token from a Retry is short-lived
                        // (`SSU2_TOKEN_EXPIRATION_TIMEOUT`).
                        g.outgoing_tokens.insert(
                            addr,
                            (
                                info.token,
                                std::time::Instant::now() + RETRY_TOKEN_EXPIRATION,
                            ),
                        );
                        debug!(?addr, "spec ssu2 outgoing token received");
                        return true;
                    }
                    Ok(_) => {
                        debug!(?addr, "spec ssu2 Retry without token or for another connID");
                        return true;
                    }
                    Err(e) => {
                        debug!(?addr, ?e, "spec ssu2 Retry parse failed");
                        return false;
                    }
                }
            }
        }
        {
            // On the responder side, classification uses the (own-intro-masked) type
            // byte plus the version and netID flags so legacy packets are never
            // claimed.
            if datagram.len() < 16 {
                return false;
            }
            let last12: [u8; 12] = datagram[datagram.len() - 12..].try_into().unwrap();
            let mask = header_mask(&self.own_intro, &last12);
            // The header layout is connID(0..8) | packetNum(8..12) | type(12) |
            // flags(13..16); the mask from `ll[1]` covers bytes 8..16.
            let ty = datagram[12] ^ mask[4];
            let ver = datagram[13] ^ mask[5];
            let netid = datagram[14] ^ mask[6];
            if ty == MessageType::PeerTest as u8
                && (2..=4).contains(&ver)
                && netid == crate::handshake_spec::SSU2_NET_ID
            {
                // An out-of-session peer test (messages 5-7) is masked with our own
                // intro key and routed by our link's source connID.
                {
                    let mut g = self.shard(conn_id).lock().await;
                    if !g.peer_tests.contains_key(&conn_id) {
                        debug!(?addr, conn_id, "spec ssu2 peer test for unknown link");
                        return true;
                    }
                    match crate::peer_test::parse_peer_test_message(&self.own_intro, datagram) {
                        Ok(w) => {
                            let nonce = if w.event.data.len() >= 5 {
                                u32::from_be_bytes(w.event.data[1..5].try_into().unwrap())
                            } else {
                                0
                            };
                            if let Some(l) = g.peer_tests.get_mut(&conn_id) {
                                l.remote = Some(addr);
                            }
                            drop(g);
                            self.global
                                .lock()
                                .await
                                .peer_test_inbox
                                .push_back(PeerTestInbound {
                                    source: addr,
                                    conn_id,
                                    msg: w.event.msg,
                                    code: w.event.code,
                                    router_hash: w.event.router_hash,
                                    data: w.event.data,
                                    nonce,
                                    address: w.address,
                                });
                            debug!(
                                ?addr,
                                msg = w.event.msg,
                                nonce,
                                "spec ssu2 peer test message received"
                            );
                        }
                        Err(e) => debug!(?addr, ?e, "spec ssu2 peer test parse failed"),
                    }
                }
                return true;
            }
            if ty == MessageType::HolePunch as u8
                && (2..=4).contains(&ver)
                && netid == crate::handshake_spec::SSU2_NET_ID
            {
                // Charlie's hole punch after an introduction: the RelayResponse
                // block carries the token for the direct session.
                match crate::peer_test::parse_hole_punch(&self.own_intro, datagram) {
                    Ok(p) => {
                        let mut g = self.shard(p.conn_id).lock().await;
                        match g.introductions.get_mut(&p.conn_id) {
                            Some(i) => {
                                if p.response.code == crate::wire::RELAY_RESPONSE_ACCEPT {
                                    if let Some(t) = p.response.token {
                                        i.token = Some(t);
                                    }
                                    if i.charlie_addr.is_none() {
                                        i.charlie_addr = Some(addr);
                                    }
                                    debug!(
                                        ?addr,
                                        nonce = i.nonce,
                                        "spec ssu2 hole punch received (introduction ready)"
                                    );
                                } else {
                                    debug!(
                                        ?addr,
                                        code = p.response.code,
                                        "spec ssu2 hole punch rejected"
                                    );
                                }
                            }
                            None => debug!(
                                ?addr,
                                conn_id = p.conn_id,
                                "spec ssu2 hole punch for unknown introduction"
                            ),
                        }
                    }
                    Err(e) => debug!(?addr, ?e, "spec ssu2 hole punch parse failed"),
                }
                return true;
            }
            let is_req =
                ty == MessageType::SessionRequest as u8 || ty == MessageType::TokenRequest as u8;
            // Versions 2 to 4 inclusive are accepted, and the responder picks the
            // KEM variant from the request's version byte; the ML-KEM-512 state is
            // shared with ML-KEM-768, so ML-KEM-512 (version 3) is served as well. A
            // dialer chooses version 3 whenever its path MTU rules out version 4.
            // Version 3 used to be dropped here even though the responder path
            // supports it.
            let ver_ok = (crate::handshake_spec::SSU2_VERSION_CLASSIC
                ..=crate::handshake_spec::SSU2_VERSION_MLKEM768)
                .contains(&ver);
            if !(is_req && ver_ok && netid == crate::handshake_spec::SSU2_NET_ID) {
                // This is visible for debugging: anything else that reached our UDP
                // port (for example, peer-test messages 5-7 that failed
                // classification).
                debug!(
                    ?addr,
                    len = datagram.len(),
                    ty,
                    ver,
                    netid,
                    conn_id,
                    "spec ssu2 unrecognized datagram"
                );
                return false;
            }
            // New inbound sessions from banned endpoints are dropped before any
            // state is created; traffic belonging to established sessions was
            // already routed above.
            if let Some(ban) = self.ingress_ban.get() {
                if ban(addr.ip()) {
                    debug!(?addr, "spec ssu2 new session from banned IP dropped");
                    return false;
                }
            }
            match ty {
                t if t == MessageType::SessionRequest as u8 => {
                    self.responder_new_session(addr, conn_id, datagram, now_ms)
                        .await
                }
                _ => self.responder_token_request(addr, conn_id, datagram, now_ms).await,
            }
            true
        }
    }

    async fn send_outbound(&self, addr: SocketAddr, outbound: Vec<Vec<u8>>) {
        for d in outbound {
            self.send_to(addr, &d).await;
        }
    }

    /// Returns the count of half-open handshakes we dialled (O(1), no shard locks).
    ///
    /// Outbound handshakes have their own pool: a flood of inbound
    /// `SessionRequest`s must never block our own `connect()`.
    fn outbound_half_open_count(&self) -> usize {
        self.half_open
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .outbound
            .len()
    }

    /// Reports whether an inbound handshake from `addr` must be dropped: the
    /// inbound pool is full, or this IP or this IPv4 `/24` (IPv6 `/48`) already has
    /// its share of half-open requests.
    ///
    /// Without the per-source quotas one address with valid tokens could hold every
    /// inbound slot with unconfirmed handshakes and shut SSU2 out completely. The
    /// quotas are read from the tracker instead of locking all eight shards and
    /// scanning their `pending` tables.
    fn inbound_half_open_blocked(&self, addr: SocketAddr) -> bool {
        self.half_open
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .inbound_blocked(addr, self.tuning.half_open_limit())
    }

    /// Records a `pending` entry that appeared.
    fn half_open_open(&self, conn_id: u64, inbound: bool, addr: SocketAddr) {
        self.half_open
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .open(conn_id, inbound, addr);
    }

    /// Records a `pending` entry that disappeared.
    fn half_open_close(&self, conn_id: u64) {
        self.half_open
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .close(conn_id);
    }

    async fn responder_new_session(
        &self,
        addr: SocketAddr,
        conn_id: u64,
        datagram: &[u8],
        now_ms: u64,
    ) {
        // Stateless token check first (spec): reading the headerX needs no DH and
        // no AEAD, so a forged request costs one ChaCha20 decrypt and one hash,
        // never a curve operation, a session object, a table write or a walk over
        // the session shards.
        let Some((peer_conn, token)) =
            crate::handshake_spec::request_conn_and_token(datagram, &self.own_intro)
        else {
            debug!(?addr, len = datagram.len(), "spec ssu2 short SessionRequest");
            return;
        };
        let (token_ok, long_lived_token, own_static, own_intro, own_ident_hash, cached_pmtu, retry) = {
            let mut gl = self.global.lock().await;
            let now = std::time::Instant::now();
            let stateless_ok = gl.retry_guard.accepts(addr, token, now);
            // A long-lived NewToken promised in an earlier session and used once
            // proves return routability just as well as the stateless challenge. It
            // is only *checked* here: burning it before the AEAD verified would let
            // a forged or corrupted packet with a valid token (the token travels in
            // the cleartext headerX) destroy the peer's next-session credential.
            let long_lived = !stateless_ok
                && gl.tokens.get(&addr).is_some_and(|e| {
                    e.value == token && e.expires >= now + TOKEN_EXPIRATION_THRESHOLD
                });
            let ok = stateless_ok || long_lived;
            // Cached path facts from a previous session to this peer are used here.
            let cached = gl.pmtu_cache.get(&addr.ip(), Instant::now()).copied();
            // A rejected token is answered with a stateless Retry, and the rate
            // limiter plus the token are taken under this same guard, so a forged
            // request never acquires the global lock twice on its way to the
            // challenge.
            let retry = (!ok).then(|| RetryChallenge::take(&mut gl.retry_guard, addr, now));
            (
                ok,
                long_lived,
                gl.own_static.clone(),
                gl.own_intro,
                gl.own_ident_hash,
                cached,
                retry,
            )
        };
        if !token_ok {
            // Without touching state or doing any DH, the reply is a challenge
            // carrying the stateless address token, rate-limited per IP and
            // globally.
            let challenge = retry.unwrap_or(RetryChallenge {
                allowed: false,
                token: 0,
            });
            self.responder_retry_with(
                addr, conn_id, peer_conn, datagram, now_ms, challenge,
            )
            .await;
            return;
        }
        // The request passed the token check: now the admission quotas apply. An
        // address can hold at most `INBOUND_HALF_OPEN_PER_IP` unconfirmed
        // handshakes, and its `/24` (IPv4) or `/48` (IPv6) at most
        // `INBOUND_HALF_OPEN_PER_PREFIX`.
        if self.inbound_half_open_blocked(addr) {
            debug!(
                ?addr,
                "spec ssu2 half-open session limit reached, dropping SessionRequest"
            );
            return;
        }
        // This decides the introducer relay tag we may issue if the peer requests
        // one. With the introducer role enabled, every inbound session gets its own
        // random tag, so the tag uniquely identifies the session for incoming
        // RelayRequests; an explicitly configured tag (used by tests) takes
        // precedence.
        let relay_tag_to_issue = {
            let rg = self.relay_tag_to_issue.lock().await;
            match *rg {
                Some(tag) => Some(tag),
                None if self.relay_enabled.load(Ordering::Relaxed) => Some(rand_u32_nonzero()),
                None => None,
            }
        };
        // This prepares the token Alice should use next time: `NewIncomingToken` +
        // `SSU2_TOKEN_EXPIRATION_THRESHOLD`. It is advertised in the first
        // data-phase datagram (spec) and stored here once the request is accepted.
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let new_token = rand_u64_os();
        let new_token_expires = now_unix + self.tuning.token_expiration_secs();
        // Only a token with more than the threshold lifetime left is advertised:
        // `expires - THRESHOLD` is what travels on the wire.
        let hand_out_new_token = new_token_expires > now_unix + TOKEN_EXPIRATION_THRESHOLD_SECS;
        // The responder's session connID IS the unmasked connID from the
        // SessionRequest.
        let server_conn = conn_id;
        let mut s = SpecSession::responder(
            own_static,
            own_intro,
            own_ident_hash,
            server_conn,
            rand_secret(),
            Some(token),
        );
        if hand_out_new_token {
            s.set_new_token(
                (new_token_expires - TOKEN_EXPIRATION_THRESHOLD_SECS) as u32,
                new_token,
            );
        }
        s.set_peer_addr(addr);
        let engine_mtu = self.new_session_mtu(addr.is_ipv6(), monotonic_ms());
        s.set_path_mtu(engine_mtu);
        // Cached path facts from a previous session to this peer are applied: a
        // smaller proven ceiling and a starting data MTU.
        if let Some(entry) = cached_pmtu {
            if let Some(cap) = entry.ceiling_cap {
                s.cap_ceiling(cap);
            }
            s.note_cached_pmtu(entry.data_mtu);
            if i2p_metrics::diag::is_enabled(i2p_metrics::DiagGroup::Transport) {
                self.pmtu_cache_hits.fetch_add(1, Ordering::Relaxed);
            }
        }
        if self.pq_enabled() {
            s.enable_pq768(engine_mtu, addr.is_ipv6());
        }
        if let Some(tag) = relay_tag_to_issue {
            s.set_relay_tag(tag);
        }
        match s.on_datagram(datagram, now_ms) {
            Ok(replies) => {
                let session_gen = s.generation();
                if s.state == SpecState::CreatedSent {
                    // The AEAD verified, so the presented token is retired and the
                    // advertised NewToken becomes the endpoint's next accepted
                    // token (retiring it earlier let a forged packet burn the
                    // peer's credential). A concurrent genuine handshake may
                    // already have installed a fresh token, so a long-lived token
                    // is replaced only while the entry still carries the one just
                    // presented; a stateless challenge token is never stored, so it
                    // never blocks the new entry.
                    {
                        let mut g = self.global.lock().await;
                        let still_current = !long_lived_token
                            || g.tokens.get(&addr).is_some_and(|e| e.value == token);
                        if still_current {
                            cap_incoming_tokens(&mut g.tokens);
                            let now = std::time::Instant::now();
                            g.tokens.insert(
                                addr,
                                TokenEntry {
                                    value: new_token,
                                    expires: now + self.tuning.token_expiration(),
                                    created: now,
                                },
                            );
                        }
                    }
                    {
                        let mut g = self.shard(conn_id).lock().await;
                        let now_i = Instant::now();
                        g.registry.insert(conn_id, s);
                        g.addr_of.insert(conn_id, addr);
                        g.activity.insert(conn_id, (now_i, now_i));
                        g.congestion.entry(conn_id).or_default();
                        g.pending.insert(
                            conn_id,
                            PendingHandshake {
                                datagrams: replies.clone(),
                                last: Instant::now(),
                                attempts: 0,
                                inbound: true,
                            },
                        );
                        self.half_open_open(conn_id, true, addr);
                    }
                    self.global.lock().await.conn_of.insert(addr, conn_id);
                }
                // SessionCreated or Retry is sent through the engine so a local
                // `EMSGSIZE` is handled instead of swallowed: the reply is already
                // stored in `pending`, so a refusal abandons the doomed handshake
                // with the proven ceiling.
                for d in &replies {
                    self.send_to_kind(
                        addr,
                        d,
                        SendKind::Handshake {
                            conn_id,
                            session_gen,
                        },
                    )
                    .await;
                }
            }
            Err(e) => debug!(?addr, ?e, "spec ssu2 SessionRequest rejected"),
        }
    }

    /// Answers a `SessionRequest` with a Retry carrying the stateless address
    /// token, without decrypting the payload or running any DH (spec). Rate limited
    /// per IP and globally so the answer cannot be turned into a reflector.
    async fn responder_retry(
        &self,
        addr: SocketAddr,
        dest_conn: u64,
        peer_conn: u64,
        datagram: &[u8],
        now_ms: u64,
    ) {
        let challenge = {
            let mut gl = self.global.lock().await;
            RetryChallenge::take(&mut gl.retry_guard, addr, std::time::Instant::now())
        };
        self.responder_retry_with(addr, dest_conn, peer_conn, datagram, now_ms, challenge)
            .await;
    }

    /// Calls [`Self::responder_retry`] with the challenge budget and token already
    /// taken under the caller's global guard (a rejected `SessionRequest` must not
    /// acquire `self.global` twice).
    async fn responder_retry_with(
        &self,
        addr: SocketAddr,
        dest_conn: u64,
        peer_conn: u64,
        datagram: &[u8],
        now_ms: u64,
        challenge: RetryChallenge,
    ) {
        if !challenge.allowed {
            trace!(?addr, "spec ssu2 Retry suppressed by the rate limiter");
            return;
        }
        let retry = crate::handshake_spec::build_retry(
            &self.own_intro,
            dest_conn,
            peer_conn,
            rand_u32_nonzero(),
            crate::handshake_spec::request_header_version(datagram, &self.own_intro)
                .unwrap_or(crate::handshake_spec::SSU2_VERSION_CLASSIC),
            now_ms,
            addr,
            None,
            Some(challenge.token),
            37,
        );
        self.send_to(addr, &retry).await;
        debug!(?addr, "spec ssu2 Retry with a stateless token");
    }

    async fn responder_token_request(
        &self,
        addr: SocketAddr,
        conn_id: u64,
        datagram: &[u8],
        now_ms: u64,
    ) {
        // For a TokenRequest, the answer is a Retry carrying the stateless address
        // token. The AEAD tag over headerX + payload must verify before a Retry is
        // drawn, so garbage packets cannot amplify traffic; the answer itself is
        // rate limited like any other challenge.
        let Ok(info) = crate::handshake_spec::parse_token_request(&self.own_intro, datagram) else {
            debug!(?addr, "spec ssu2 TokenRequest with bad AEAD dropped");
            return;
        };
        let now_secs = (now_ms / 1000) as u32;
        if info.now_secs != 0 && crate::data_phase::clock_skew_exceeded(info.now_secs, now_secs) {
            debug!(?addr, "spec ssu2 TokenRequest clock skew exceeded");
            return;
        }
        self.responder_retry(addr, conn_id, info.source_conn_id, datagram, now_ms)
            .await;
    }

    /// Performs periodic maintenance: handshake retransmission, token pruning,
    /// keepalive and idle timeout. Called by `run`, and callable by an embedding
    /// transport (for example, the timer task in `lib.rs`).
    pub async fn tick(&self) {
        let now = Instant::now();
        let mut to_send: Vec<(SocketAddr, Vec<u8>, SendKind)> = Vec::new();
        let mut ack_ids: Vec<u64> = Vec::new();
        // This collects RTO resends, each carrying
        // `(conn, seq, payload, flags, payload-replaced)`.
        let mut rto_resend: Vec<RtoResend> = Vec::new();
        // This collects oversized I2NP messages to re-fragment under the current
        // MTU. The source entry stays in `unacked` until every frame is on the
        // wire.
        let mut rto_refragment: Vec<RtoRefragment> = Vec::new();
        let mut rto_dead: Vec<u64> = Vec::new();
        // Sessions whose stored fragment can no longer be carried at all are closed
        // with a Termination so the message is retried elsewhere.
        let mut mtu_stuck_dead: Vec<u64> = Vec::new();
        // Established sessions whose packet numbers have reached the tail are
        // closed gracefully while a Termination still fits.
        let mut packet_num_exhausted: Vec<u64> = Vec::new();
        // Path challenges left unanswered past `PATH_CHALLENGE_TIMEOUT` are queued
        // here.
        let mut path_challenge_dead: Vec<u64> = Vec::new();
        // This records the sessions dropped by this tick, so their state watchers
        // get `Closed`; otherwise a dialer would wait for the timeout.
        let mut removed_ids: Vec<u64> = Vec::new();
        // Sessions with messages waiting for congestion-window space are queued here
        // for a drain.
        let mut drain_candidates: Vec<u64> = Vec::new();
        // Endpoints whose session this tick dropped: their `conn_of` entries are
        // pruned under the global lock after the shard loop.
        let mut addr_of_removed: Vec<SocketAddr> = Vec::new();
        // Path facts of dropped sessions are kept for the peer PMTU cache:
        // `(ip, data_mtu, proven ceiling)`.
        let mut pmtu_updates: Vec<(std::net::IpAddr, usize, Option<usize>)> = Vec::new();
        // One connID scratch buffer for the whole tick: the per-shard copy of a
        // 48k-entry session table was a measurable share of the idle maintenance
        // cost.
        let mut conn_ids_buf: Vec<u64> = Vec::new();
        // This is the global MTU-ping budget of this tick: four probes and at most
        // 6 kB of probe traffic across all eight shards.
        let mut mtu_pings = 0usize;
        let mut mtu_ping_bytes = 0usize;
        // The first shard rotates so the budget does not always serve the same shard
        // before the others.
        let tick_no = self.tick_count.fetch_add(1, Ordering::Relaxed) as usize;
        // The uplink consensus is aged once a second: expired witnesses must
        // disappear in the background here, not when the web console happens to
        // render `/api/status` (10 x 100 ms tick).
        if tick_no.is_multiple_of(10) {
            let now_ms = monotonic_ms();
            for ipv6 in [false, true] {
                self.uplink_window(ipv6, now_ms);
            }
        }
        for offset in 0..SHARDS {
            let shard = &self.shards[(tick_no + offset) % SHARDS];
            // Per-shard collectors (exactly one shard is locked at a time, so a
            // slow shard never blocks the others' timers).
            let mut to_abandon: Vec<u64> = Vec::new();
            let mut rto_halved: Vec<u64> = Vec::new();
            let mut guard = shard.lock().await;
            let g = &mut *guard;
            for (cid, p) in g.pending.iter_mut() {
                if now.duration_since(p.last) < handshake_retry_delay(p.inbound, p.attempts) {
                    continue;
                }
                p.attempts += 1;
                if p.attempts > HANDSHAKE_MAX_ATTEMPTS {
                    to_abandon.push(*cid);
                    continue;
                }
                p.last = now;
                if let Some(a) = g.addr_of.get(cid) {
                    let session_gen = g.registry.by_conn(*cid).map(|s| s.generation()).unwrap_or(0);
                    for d in p.datagrams.iter() {
                        to_send.push((
                            *a,
                            d.clone(),
                            SendKind::Handshake {
                                conn_id: *cid,
                                session_gen,
                            },
                        ));
                    }
                }
            }
            for cid in to_abandon {
                // An initiator becomes `Established` the moment it SENDS
                // SessionConfirmed; if no further inbound datagram arrives, the
                // pending entry lingers. A session that completed its handshake is
                // never abandoned, only its pending resends are dropped; established
                // sessions are kept alive by the idle timeout.
                let established = g
                    .registry
                    .by_conn(cid)
                    .map(|s| s.state == SpecState::Established)
                    .unwrap_or(false);
                if g.pending.remove(&cid).is_some() {
                    self.half_open_close(cid);
                }
                if established {
                    continue;
                }
                debug!(conn_id = cid, "spec ssu2 abandoning handshake");
                g.registry.remove_by_conn(cid);
                removed_ids.push(cid);
                g.activity.remove(&cid);
                if let Some(a) = g.addr_of.remove(&cid) {
                    addr_of_removed.push(a);
                }
                g.observed.remove(&cid);
            }
            // Stale peer-test links and inbox overflow are pruned here; a peer-test
            // link lives 60 s.
            g.peer_tests
                .retain(|_, l| now.duration_since(l.created) < Duration::from_secs(60));
            // Stale Alice-side introductions (no RelayResponse or hole punch) are
            // dropped here.
            g.introductions
                .retain(|_, i| now.duration_since(i.created) < Duration::from_secs(180));
            // Keepalive and idle timeout are handled here for established sessions.
            // Keepalives are only for sessions the router marked as introducers;
            // blanket keepalives would keep every session alive forever.
            //
            // Pruned in place: building a fresh `HashSet` every 100 ms for every
            // shard was an allocation proportional to the session table on an
            // otherwise idle tick.
            g.keepalive_conns.retain(|c| {
                g.registry
                    .by_conn(*c)
                    .map(|s| s.state == SpecState::Established)
                    .unwrap_or(false)
            });
            let mut ka_ids: Vec<u64> = Vec::new();
            let mut term_ids: Vec<u64> = Vec::new();
            for (cid, (ls, lr)) in g.activity.iter_mut() {
                // The keepalive interval is the 15 s base with a per-session jitter
                // of plus or minus 4 s.
                let ka_interval = KEEPALIVE_INTERVAL.saturating_add(keepalive_jitter(*cid));
                if now.duration_since(*ls) >= ka_interval && g.keepalive_conns.contains(cid) {
                    ka_ids.push(*cid);
                    *ls = now;
                }
                // A per-session termination timeout override (set for peers that
                // reject every request) falls back to the tuned default.
                let idle = g
                    .registry
                    .by_conn(*cid)
                    .and_then(|s| s.termination_timeout_secs())
                    .map(Duration::from_secs)
                    .unwrap_or_else(|| self.tuning.idle_timeout());
                if now.duration_since(*lr) >= idle {
                    term_ids.push(*cid);
                }
            }
            let mut ka_n = 0usize;
            if self.keepalive.load(Ordering::Relaxed) {
                for cid in ka_ids {
                    let d = g
                        .registry
                        .by_conn_mut(cid)
                        .filter(|s| s.state == SpecState::Established)
                        .and_then(|s| {
                            // This sends Padding (minimum 8 bytes) plus the
                            // immediate-ack flag, so the peer confirms liveness.
                            let pad = padding_block_min(20, 8);
                            s.send_payload_with_ack_flags(
                                epoch_ms(),
                                pad.as_deref().unwrap_or(&[]),
                                crate::data_phase::SSU2_FLAG_IMMEDIATE_ACK_REQUESTED,
                            )
                            .ok()
                        });
                    if d.is_some() {
                        if let Some(s) = g.registry.by_conn(cid) {
                            g.last_ack_base
                                .insert(cid, s.recv_window.highest_received);
                        }
                    }
                    if let (Some(d), Some(a)) = (d, g.addr_of.get(&cid).copied()) {
                        ka_n += 1;
                        let session_gen =
                            g.registry.by_conn(cid).map(|s| s.generation()).unwrap_or(0);
                        to_send.push((
                            a,
                            d,
                            SendKind::Data {
                                conn_id: cid,
                                session_gen,
                            },
                        ));
                    }
                }
            }
            for cid in term_ids {
                let d = g
                    .registry
                    .by_conn_mut(cid)
                    .filter(|s| s.state == SpecState::Established)
                    .and_then(|s| s.send_termination(TERMINATION_REASON_IDLE_TIMEOUT).ok());
                if let (Some(d), Some(a)) = (d, g.addr_of.get(&cid).copied()) {
                    let session_gen = g.registry.by_conn(cid).map(|s| s.generation()).unwrap_or(0);
                    to_send.push((
                        a,
                        d,
                        SendKind::Data {
                            conn_id: cid,
                            session_gen,
                        },
                    ));
                }
            }
            // Reap terminated sessions: every per-connection table is dropped. Once
            // the close is confirmed, or the session has been `Closing` for the
            // whole termination timeout, it leaves the registry; the router pump
            // then sees `state == None` and removes the peer's route
            // (`SSU2 session removed`). Without this reaping, idle-terminated and
            // replaced sessions lingered in `Closing` forever (one long run left
            // 15,515 sessions and 1.9 GB RSS after 10.9 h).
            let reap_after = self.tuning.idle_timeout();
            let mut reap_ids: Vec<u64> = Vec::new();
            // The activity keys are iterated in place: collecting them into a `Vec`
            // allocated the whole session table on every shard of every 100 ms
            // tick. `reap_ids` only grows for sessions that are actually leaving.
            for cid in g.activity.keys() {
                if let Some(s) = g.registry.by_conn_mut(*cid) {
                    if s.state != SpecState::Closing && s.state != SpecState::Closed {
                        continue;
                    }
                    let since = *s.closing_since.get_or_insert_with(Instant::now);
                    if s.state == SpecState::Closed
                        || s.closing_confirmed()
                        || since.elapsed() >= reap_after
                    {
                        reap_ids.push(*cid);
                    }
                }
            }
            for cid in reap_ids {
                // This remembers what this session proved about the path (PMTU
                // cache): a session that carried real traffic and either ramped
                // above the protocol minimum or hit a blackhole is a useful
                // starting point for the next one to the same peer.
                if let (Some(a), Some(s)) = (g.addr_of.get(&cid).copied(), g.registry.by_conn(cid)) {
                    let blackholed = s.was_mtu_blackholed();
                    if s.packets_sent >= 5 && (blackholed || s.data_mtu > SSU2_MIN_PACKET_SIZE) {
                        pmtu_updates.push((
                            a.ip(),
                            s.data_mtu,
                            blackholed.then_some(s.data_mtu),
                        ));
                    }
                }
                g.registry.remove_by_conn(cid);
                removed_ids.push(cid);
                g.activity.remove(&cid);
                if let Some(a) = g.addr_of.remove(&cid) {
                    addr_of_removed.push(a);
                }
                g.observed.remove(&cid);
                g.keepalive_conns.remove(&cid);
                g.unacked.remove(&cid);
                self.drop_send_queue_for_reaped(g, cid);
                // Whoever still holds the backlog sees an empty queue, and a waiting
                // pump wakes up to find the session gone.
                if let Some(b) = g.backlog.remove(&cid) {
                    b.publish(None);
                }
                g.congestion.remove(&cid);
                g.data_pending_ack.remove(&cid);
                g.pending_ack.remove(&cid);
                // A reaped session can never finish its handshake: any leftover
                // resend entry and its half-open accounting are dropped so neither
                // table can drift.
                if g.pending.remove(&cid).is_some() {
                    self.half_open_close(cid);
                }
                debug!(conn_id = cid, "spec ssu2 session reaped after termination");
            }
            // Prompt ACKs: data is acked promptly; a sender left without an ack
            // resends and eventually terminates the session (reason 14, timeout).
            // Only datagrams that carried content blocks trigger an ack; ack-only
            // and keepalive datagrams must not, or two peers would ack each other
            // forever and never idle out. A deferred ACK still waiting for its
            // deadline is not forced early here.
            ack_ids.extend(g.data_pending_ack.iter().copied().filter(|cid| {
                g.registry
                    .by_conn(*cid)
                    .map(|s| s.state == SpecState::Established)
                    .unwrap_or(false)
            }));
            g.data_pending_ack.clear();
            // The path MTU is lowered from the expired datagrams, but at most one
            // step per session and tick, and no more often than `max(RTT, 200 ms)`.
            // A single burst of loss used to apply one decrease per expired packet,
            // crashing from 1500 to 1280 and setting `mtu_decreases = 4`, which then
            // damped the ramp for a long time. The largest expired datagram decides,
            // and the shrink runs *before* the resend decisions below so they
            // already see the new budget.
            {
                // A `Vec` instead of a `HashMap`: this list is empty on every idle
                // tick, and the per-shard allocation showed up in the 100 ms
                // maintenance profile.
                let mut shrink_candidates: Vec<(u64, usize)> = Vec::new();
                for (cid, list) in g.unacked.iter() {
                    let rto = Duration::from_millis(
                        g.congestion
                            .get(cid)
                            .map(|c| c.rto_ms)
                            .unwrap_or(SSU2_INITIAL_RTO_MS),
                    );
                    // A lost MTU ping says nothing about the working MTU: it is not
                    // tracked in `unacked` at all, so only real content datagrams
                    // reach this check.
                    let mut max_expired = 0usize;
                    for u in list.values() {
                        if now.duration_since(u.last_sent) < rto * u32::from(u.attempts + 1) {
                            continue;
                        }
                        max_expired = max_expired.max(u.payload.len());
                    }
                    if max_expired > 0 {
                        shrink_candidates.push((*cid, max_expired));
                    }
                }
                for (cid, payload_len) in shrink_candidates {
                    let rtt_ms = g.congestion.get(&cid).and_then(|c| c.rtt_ms);
                    if let Some(s) = g.registry.by_conn_mut(cid) {
                        let before = s.data_mtu;
                        let size = s.datagram_size(payload_len);
                        if s.note_rto_shrink(size, now.into_std(), rtt_ms) {
                            if i2p_metrics::diag::is_enabled(i2p_metrics::DiagGroup::Transport) {
                                self.rto_shrinks.fetch_add(1, Ordering::Relaxed);
                            }
                            self.note_mtu_transition(before, s.data_mtu);
                        }
                    }
                }
            }
            // RTO retransmission: a content datagram is resent with linear backoff
            // `(attempts + 1) * RTO`; after `SSU2_MAX_NUM_RESENDS` the session is
            // terminated (reason 14).
            for (cid, list) in g.unacked.iter_mut() {
                if !g
                    .registry
                    .by_conn(*cid)
                    .map(|s| s.state == SpecState::Established)
                    .unwrap_or(false)
                {
                    continue;
                }                let Some(_addr) = g.addr_of.get(cid).copied() else {
                    continue;
                };
                // The retransmission timeout is the session's RTT-derived value
                // multiplied by one more than the resend count.
                let rto = Duration::from_millis(
                    g.congestion
                        .get(cid)
                        .map(|c| c.rto_ms)
                        .unwrap_or(SSU2_INITIAL_RTO_MS),
                );
                let mut rto_dead_here = false;
                let mut resent_here = false;
                list.retain(|seq, u| {
                    let backoff = rto * u32::from(u.attempts + 1);
                    if now.duration_since(u.last_sent) < backoff {
                        return true;
                    }
                    if u.attempts > MAX_DATA_RESENDS {
                        info!(
                            conn_id = *cid,
                            "spec ssu2 data packet not acked after {} resends, terminating (RTO)",
                            u.attempts
                        );
                        rto_dead_here = true;
                        return false;
                    }
                    // Rate limit: a burst of expirations is resent over several
                    // ticks instead of flooding the wire. The entry keeps its
                    // `last_sent`, so it comes first next tick; no attempt is
                    // counted for a deferred resend. Pending re-fragmentations
                    // count against the same budget.
                    if rto_resend.len() + rto_refragment.len() >= MAX_RTO_RESENDS_PER_TICK {
                        return true;
                    }
                    // Once a packet has been resent twice, further attempts carry
                    // the immediate-ack request.
                    let flags = if u.attempts > 1 {
                        crate::data_phase::SSU2_FLAG_IMMEDIATE_ACK_REQUESTED
                    } else {
                        0
                    };
                    // PMTU blackhole (MTU-5b): the stored datagram may no longer fit
                    // the path. Verbatim resends would keep feeding the blackhole
                    // until the session dies on the RTO timer, so the padding is
                    // dropped or the message is re-fragmented instead.
                    let action = match g.registry.by_conn_mut(*cid) {
                        Some(session) => plan_rto_retransmit(session, u),
                        None => return true,
                    };
                    match action {
                        RtoAction::Verbatim => {
                            rto_resend.push(RtoResend {
                                conn: *cid,
                                seq: *seq,
                                payload: u.payload.clone(),
                                flags,
                                replaced_payload: false,
                            });
                            resent_here = true;
                        }
                        RtoAction::Rebuilt(rebuilt) => {
                            if rebuilt.len() != u.payload.len()
                                && i2p_metrics::diag::is_enabled(i2p_metrics::DiagGroup::Transport)
                            {
                                self.padding_stripped_resends
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                            rto_resend.push(RtoResend {
                                conn: *cid,
                                seq: *seq,
                                payload: rebuilt,
                                flags,
                                replaced_payload: true,
                            });
                            resent_here = true;
                        }
                        RtoAction::Refragment(frames) => {
                            if i2p_metrics::diag::is_enabled(i2p_metrics::DiagGroup::Transport) {
                                self.refragmented_resends
                                    .fetch_add(frames.len() as u64, Ordering::Relaxed);
                            }
                            // The entry stays in `unacked` until every frame is on
                            // the wire: a failed re-fragmentation must not lose the
                            // message. The peer's I2NP msgID de-duplication makes a
                            // second, fragmented delivery harmless.
                            rto_refragment.push(RtoRefragment {
                                conn: *cid,
                                seq: *seq,
                                frames,
                            });
                            resent_here = true;
                        }
                        RtoAction::Skip => {
                            // The stored fragment is larger than the current budget
                            // and cannot be re-cut under the same ID. Nothing
                            // oversized is sent and no resend attempt is burned for
                            // it; after a bounded delay the session is closed with
                            // a Termination so the router retransmits the message
                            // over a live transport instead of silently dropping an
                            // acknowledged message.
                            let since = *u.stuck_since.get_or_insert(now);
                            if now.duration_since(since) >= MTU_STUCK_TIMEOUT {
                                if i2p_metrics::diag::is_enabled(i2p_metrics::DiagGroup::Transport) {
                                    self.mtu_blocked_resends.fetch_add(1, Ordering::Relaxed);
                                }
                                info!(
                                    conn_id = *cid,
                                    bytes = u.payload.len(),
                                    "spec ssu2 stored fragment no longer fits the path, closing \
                                     the session instead of dropping the message"
                                );
                                mtu_stuck_dead.push(*cid);
                                return false;
                            }
                            return true;
                        }
                    }
                    true
                });
                if resent_here {
                    // As the congestion response, when anything was resent the
                    // window is halved by a right shift, floored at the minimum.
                    rto_halved.push(*cid);
                }
                if rto_dead_here {
                    rto_dead.push(*cid);
                }
            }
            for cid in rto_halved {
                let c = g.congestion.entry(cid).or_default();
                c.on_loss();
            }
            // A path challenge left unanswered until the deadline terminates the
            // session with `NormalClose`, unless the old path is still alive, in
            // which case validation is cancelled and the confirmed path, with its
            // MTU and window, resumes (spec).
            let pc_timeout = self.tuning.path_challenge_timeout();
            let mut pc_retry: Vec<(u64, SocketAddr, [u8; 8])> = Vec::new();
            let mut pc_cancelled: Vec<(u64, usize, u32)> = Vec::new();
            g.path_challenge.retain(|cid, pc| {
                if pc.sent_at.elapsed() >= pc_timeout {
                    let old_alive = g
                        .registry
                        .by_conn(*cid)
                        .and_then(|s| s.last_valid_data())
                        .map(|(a, t)| a == pc.previous && t >= pc.sent_at)
                        .unwrap_or(false);
                    if old_alive {
                        pc_cancelled.push((*cid, pc.prev_mtu, pc.prev_window));
                    } else {
                        path_challenge_dead.push(*cid);
                    }
                    return false;
                }
                if now >= pc.next_retry {
                    pc.attempts = pc.attempts.saturating_add(1);
                    pc.arm_retry(now);
                    pc_retry.push((*cid, pc.candidate, pc.data));
                }
                true
            });
            for (cid, mtu, window) in pc_cancelled {
                if let Some(s) = g.registry.by_conn_mut(cid) {
                    s.restore_data_mtu(mtu);
                }
                if let Some(c) = g.congestion.get_mut(&cid) {
                    c.window = c.window.max(window);
                }
                info!(
                    conn_id = cid,
                    "SSU2 path challenge unanswered, keeping the confirmed path (spec §5.4)"
                );
            }
            for (cid, cand, data) in pc_retry {
                let Some(s) = g.registry.by_conn_mut(cid) else {
                    continue;
                };
                let session_gen = s.generation();
                match s.send_path_challenge(data, epoch_ms(), cand) {
                    Ok(d) => to_send.push((
                        cand,
                        d,
                        SendKind::Data {
                            conn_id: cid,
                            session_gen,
                        },
                    )),
                    Err(e) => debug!(conn_id = cid, ?e, "spec ssu2 path challenge retry failed"),
                }
            }
            // Incomplete fragment assemblies whose last fragment is older than
            // `SSU2_INCOMPLETE_MESSAGES_CLEANUP_TIMEOUT` (30 s) are dropped. The
            // transport owns the sessions, so the periodic tick runs this cleanup
            // rather than waiting on a 72 s server timer; the per-session maps are
            // tiny and usually empty.
            let ic_now_ms = epoch_ms();
            let ic_timeout_ms = self.tuning.incomplete_cleanup_timeout_ms();
            conn_ids_buf.clear();
            g.registry.conn_ids_into(&mut conn_ids_buf);
            // The scanner timers are read on the monotonic clock.
            let live_now_ms = monotonic_ms();
            for cid in conn_ids_buf.iter().copied() {
                if let Some(s) = g.registry.by_conn_mut(cid) {
                    s.cleanup_incomplete_messages(ic_now_ms, ic_timeout_ms);
                    // A session that reached `Established` claims the full-range
                    // scan ticket the moment it goes live. The datagram path
                    // handles the common case; this is the fallback for sessions it
                    // did not see.
                    if s.take_newly_established() {
                        self.note_established(s, live_now_ms);
                    }
                    if s.state == SpecState::Established {
                        // An engine ceiling change (`set_mtu`, a new consensus) is
                        // followed before the session packs its next datagram.
                        self.apply_session_mtu_cap(s);
                        // Spec section 3.5: a session must end well before `2^32`
                        // packets; `reserve_data_send` already refuses the tail,
                        // and this closes the session with a proper Termination.
                        if s.next_data_packet_num() >= u32::MAX - 16 {
                            packet_num_exhausted.push(cid);
                        }
                    }
                }
            }
            // In-band MTU scanning sends empty `Data` pings sized to the exact step
            // under test, one at a time per session, paced by the session's own
            // scanner. The probe budget is global to the engine and rotates its
            // first shard, so a busy tick never floods the wire or starves a shard.
            let ping_now_ms = monotonic_ms();
            let has_consensus_v4 = self.has_uplink_consensus(false, ping_now_ms);
            let has_consensus_v6 = self.has_uplink_consensus(true, ping_now_ms);
            // The ping's periodic `DateTime` block is protocol time, not a timer:
            // it must stay on the Unix clock.
            let ping_epoch_ms = epoch_ms();
            for cid in conn_ids_buf.iter().copied() {
                if mtu_pings >= MAX_MTU_PINGS_PER_TICK {
                    break;
                }
                let Some((_, last_recv_i)) = g.activity.get(&cid).copied() else {
                    continue;
                };
                let rto_ms = g
                    .congestion
                    .get(&cid)
                    .map(|c| c.rto_ms)
                    .unwrap_or(SSU2_INITIAL_RTO_MS);
                let timeout_ms = rto_ms
                    .saturating_mul(2)
                    .max(crate::session_spec::MTU_PING_MIN_TIMEOUT_MS);
                let expired = {
                    let Some(s) = g.registry.by_conn_mut(cid) else {
                        continue;
                    };
                    match s.inflight_ping() {
                        Some((pkt, _target, sent_ms))
                            if ping_now_ms.saturating_sub(sent_ms) >= timeout_ms =>
                        {
                            Some((pkt, sent_ms))
                        }
                        _ => None,
                    }
                };
                if let Some((pkt, sent_ms)) = expired {
                    // A ping timed out. Silence is not evidence about the path:
                    // only a peer heard from *since the probe went out* may narrow
                    // the scan. Activity from before the send says nothing about
                    // the datagram just lost, and treating it as proof lowered the
                    // MTU of a peer that merely went quiet.
                    let sent_at =
                        now - Duration::from_millis(ping_now_ms.saturating_sub(sent_ms));
                    let peer_alive = last_recv_i >= sent_at;
                    let outcome = {
                        let Some(s) = g.registry.by_conn_mut(cid) else {
                            continue;
                        };
                        if peer_alive {
                            Some(s.probe_lost(pkt, ping_now_ms))
                        } else {
                            s.ping_peer_silent(pkt, ping_now_ms);
                            None
                        }
                    };
                    match outcome {
                        Some(crate::session_spec::ProbeLoss::Retry) => debug!(
                            conn_id = cid,
                            "SSU2 MTU ping timed out, retrying the same step"
                        ),
                        Some(crate::session_spec::ProbeLoss::Unreachable(mtu)) => debug!(
                            conn_id = cid,
                            probe_mtu = mtu,
                            "SSU2 MTU ping unreachable, narrowing the scan"
                        ),
                        Some(crate::session_spec::ProbeLoss::Ignored) | None => {}
                    }
                }
                // Real traffic has priority over the scan: a session with queued
                // messages must not spend its turn on an empty probe. Once uplink
                // consensus is known for this family, probing idle sessions that
                // have not sent real outbound data is skipped (`packets_sent < 2`,
                // unless the session holds the periodic full-range re-probe
                // ticket); hundreds of idle background peers otherwise spend 10 to
                // 20 KB/s of empty padding pings for no outbound throughput gain.
                let queued_data = g
                    .send_queue
                    .get(&cid)
                    .is_some_and(|q| !q.is_empty());
                let target = {
                    let Some(s) = g.registry.by_conn_mut(cid) else {
                        continue;
                    };
                    let has_consensus = if s.ipv6() {
                        has_consensus_v6
                    } else {
                        has_consensus_v4
                    };
                    let idle_after_consensus =
                        s.packets_sent < 2 && !s.has_reprobe_ticket() && has_consensus;
                    if queued_data || idle_after_consensus {
                        None
                    } else {
                        s.next_mtu_ping_target(ping_now_ms)
                    }
                };
                // A scan that just completed (ack, loss or a collapsed ceiling)
                // feeds the uplink consensus.
                if let Some(s) = g.registry.by_conn_mut(cid) {
                    self.note_scan_sample(s);
                }
                let Some(target) = target else {
                    continue;
                };
                if mtu_ping_bytes.saturating_add(target) > MAX_MTU_PING_BYTES_PER_TICK {
                    break;
                }
                let ping = {
                    let Some(s) = g.registry.by_conn_mut(cid) else {
                        continue;
                    };
                    let session_gen = s.generation();
                    s.build_mtu_ping(target, ping_epoch_ms)
                        .map(|(pkt, datagram)| (pkt, datagram, session_gen))
                };
                let Ok((probe_pkt, datagram, session_gen)) = ping else {
                    continue;
                };
                let ack_base = g.registry.by_conn(cid).map(|s| s.recv_window.highest_received);
                if let Some(base) = ack_base {
                    g.last_ack_base.insert(cid, base);
                }
                if let Some(a) = g.addr_of.get(&cid).copied() {
                    mtu_pings += 1;
                    mtu_ping_bytes = mtu_ping_bytes.saturating_add(target);
                    if i2p_metrics::diag::is_enabled(i2p_metrics::DiagGroup::Transport) {
                        self.probes_sent.fetch_add(1, Ordering::Relaxed);
                    }
                    trace!(
                        conn_id = cid,
                        probe_mtu = target,
                        probe_pkt,
                        "SSU2 MTU ping sent"
                    );
                    to_send.push((
                        a,
                        datagram,
                        SendKind::MtuPing {
                            conn_id: cid,
                            session_gen,
                            pkt_num: probe_pkt,
                            target_mtu: target,
                        },
                    ));
                }
            }
            // RTO state is dropped for vanished sessions. This is checked against
            // the registry in place instead of materialising a `HashSet` of every
            // live connID per shard per tick.
            g.unacked.retain(|cid, _| g.registry.by_conn(*cid).is_some());
            // A finished session drops its send queue and the messages it held; live
            // sessions are re-checked after the lock as a safety net, since the ack
            // path normally wakes them.
            g.send_queue
                .retain(|cid, _| g.registry.by_conn(*cid).is_some());
            g.backlog.retain(|cid, b| {
                let keep = g.registry.by_conn(*cid).is_some();
                if !keep {
                    b.publish(None);
                }
                keep
            });
            drain_candidates.extend(g.send_queue.keys().copied());
            if ka_n > 0 && i2p_metrics::diag::is_enabled(i2p_metrics::DiagGroup::Transport) {
                self.keepalives_sent.fetch_add(ka_n, Ordering::Relaxed);
            }
        }
        // Tables keyed by endpoint belong to the global lock.
        {
            let mut gl = self.global.lock().await;
            // Expired tokens do not become valid again: sweeping the three token
            // tables once a second is enough, and the sweep walk was part of what
            // made every 100 ms tick O(table).
            let prune = gl
                .token_pruned_at
                .is_none_or(|at| at.elapsed() >= TOKEN_PRUNE_INTERVAL);
            if prune {
                gl.token_pruned_at = Some(Instant::now());
                let now_i = std::time::Instant::now();
                gl.tokens.retain(|_, e| e.expires > now_i);
                gl.outgoing_tokens.retain(|_, (_, exp)| *exp > now_i);
                gl.pending_token.retain(|_, (_, _, _, since)| {
                    now.duration_since(*since) < Duration::from_secs(10)
                });
                self.pending_token_count
                    .store(gl.pending_token.len(), Ordering::Relaxed);
            }
            for addr in &addr_of_removed {
                gl.conn_of.remove(addr);
            }
            while gl.peer_test_inbox.len() > 64 {
                gl.peer_test_inbox.pop_front();
            }
            // The per-peer PMTU cache is refreshed and entries whose TTL expired
            // are dropped.
            let cache_now = Instant::now();
            for (ip, data_mtu, ceiling_cap) in pmtu_updates.drain(..) {
                gl.pmtu_cache.insert(ip, data_mtu, ceiling_cap, cache_now);
            }
            gl.pmtu_cache.prune(cache_now);
        }
        // Dialers still waiting on sessions this tick dropped are woken; otherwise
        // they would sit until the handshake timeout.
        for cid in removed_ids {
            {
                // A reaped session has no deferred Ack left to flush; its slot is
                // dropped so the worker never wakes for it.
                let mut st = self
                    .ack_sched
                    .state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                st.remove(cid);
            }
            self.publish_state(cid, SpecState::Closed).await;
        }
        self.send_batch_kinds(&to_send).await;
        for cid in ack_ids {
            // An empty payload carries only the DateTime and Ack blocks.
            let _ = self.send_blocks(cid, &[]).await;
        }
        for resend in rto_resend {
            let RtoResend {
                conn: cid,
                seq,
                payload,
                flags,
                replaced_payload,
                ..
            } = resend;
            // The stored plaintext payload is re-sent verbatim (fresh packet
            // number, bound to the existing entry *inside* `resend_payload` before
            // the wire write) so any incarnation's ack clears it.
            match self.resend_payload(cid, seq, &payload, flags).await {
                Ok(Some((_, SendOutcome::Sent))) => {
                    let mut guard = self.shard(cid).lock().await;
                    if let Some(e) = guard.unacked.get_mut(&cid).and_then(|m| m.get_mut(seq)) {
                        e.attempts = e.attempts.saturating_add(1);
                        e.last_sent = Instant::now();
                        e.stuck_since = None;
                        if replaced_payload {
                            e.payload = payload;
                        }
                    }
                }
                // The socket refused it locally: nothing reached the wire. The
                // attempt still counts and backs the next try off, or a permanently
                // failing socket would re-encrypt every 100 ms forever and never
                // reach `MAX_DATA_RESENDS`. The number stays spent.
                Ok(Some((_, SendOutcome::Refused)))
                | Ok(Some((_, SendOutcome::MtuRefused))) => {
                    let mut guard = self.shard(cid).lock().await;
                    if let Some(e) = guard.unacked.get_mut(&cid).and_then(|m| m.get_mut(seq)) {
                        e.attempts = e.attempts.saturating_add(1);
                        e.last_sent = Instant::now();
                        e.stuck_since = None;
                        if replaced_payload {
                            e.payload = payload;
                        }
                    }
                    debug!(conn_id = cid, "spec ssu2 RTO resend refused locally, backing off");
                }
                Ok(None) => {
                    // Nothing to bind: the entry was acked in the meantime, or it
                    // belongs to another session generation. Either way it must not
                    // linger in `unacked` or be resent later.
                    let mut guard = self.shard(cid).lock().await;
                    if let Some(map) = guard.unacked.get_mut(&cid) {
                        map.remove(seq);
                    }
                }
                Err(e) => debug!(conn_id = cid, ?e, "spec ssu2 RTO resend failed"),
            }
        }
        // Messages the path can no longer carry together in one datagram go out
        // individually under the current budget (a whole block when a frame fits,
        // fragmented otherwise; MTU-5b plus the coalescing safety).
        //
        // The source `unacked` entry is released only once every frame is on the
        // wire: a failed send leaves the RTO path owning the message and retries it
        // on the next tick, instead of silently dropping the `I2npMessage`.
        for RtoRefragment { conn, seq, frames } in rto_refragment {
            let mut all_sent = true;
            for (msg_id, frame) in frames {
                if let Err(e) = self.send_encoded_frame(conn, msg_id, &frame).await {
                    debug!(
                        conn_id = conn,
                        msg_id, ?e, "spec ssu2 RTO re-fragmentation failed"
                    );
                    all_sent = false;
                }
            }
            let mut guard = self.shard(conn).lock().await;
            let Some(map) = guard.unacked.get_mut(&conn) else {
                continue;
            };
            if all_sent {
                map.remove(seq);
            } else if let Some(e) = map.get_mut(seq) {
                // Delivery responsibility stays with the RTO, which backs off and
                // retries the frames on a later tick.
                e.attempts = e.attempts.saturating_add(1);
                e.last_sent = Instant::now();
                e.stuck_since = None;
            }
        }
        for cid in rto_dead {
            info!(conn_id = cid, "spec ssu2 RTO timeout, closing session");
            let _ = self.close(cid, TERMINATION_REASON_TIMEOUT).await;
        }
        for cid in mtu_stuck_dead {
            info!(
                conn_id = cid,
                "spec ssu2 message cannot be carried at the current MTU, terminating so it is \
                 retried on another transport"
            );
            let _ = self.close(cid, TERMINATION_REASON_TIMEOUT).await;
        }
        // The session is closed gracefully while a Termination can still be sent
        // (the last 16 packet numbers are reserved for it). Without this the
        // session would die at `2^32` or reuse a nonce.
        for cid in packet_num_exhausted {
            info!(
                conn_id = cid,
                "spec ssu2 packet numbers nearly exhausted, closing gracefully (spec §3.5)"
            );
            let _ = self.close(cid, TERMINATION_REASON_NORMAL_CLOSE).await;
        }
        for cid in path_challenge_dead {
            info!(
                conn_id = cid,
                "SSU2 path challenge unanswered, terminating (i2pd CleanUp, NormalClose)"
            );
            let _ = self.close(cid, TERMINATION_REASON_NORMAL_CLOSE).await;
        }
        for cid in drain_candidates {
            self.drain_send_queue(cid).await;
        }
    }
}

impl Drop for GlobalState {
    fn drop(&mut self) {
        // Our router's static key is a long-term secret, wiped when the state falls
        // away.
        crate::secret::wipe_secret(&mut self.own_static);
    }
}

impl GlobalState {
    /// Draws a fresh connection id (spec).
    ///
    /// Every id comes from the OS CSPRNG: the old linear counter let any peer we
    /// ever dialled derive the ids of past and future sessions, which made off-path
    /// injection and handshake interference cheap. The draw is checked against the
    /// live endpoint index, and zero is never a valid id (it is the "no connection"
    /// value of the wire format).
    fn next_conn_id(&mut self) -> u64 {
        loop {
            let v = rand_u64_os();
            if v != 0 && !self.conn_of.values().any(|c| *c == v) {
                return v;
            }
        }
    }
}

/// Returns the prefix used by the inbound half-open quota: an IPv4 `/24` or an IPv6
/// `/48`, tagged with the address family.
fn ipv4_24_or_v6_48(ip: std::net::IpAddr) -> [u8; 7] {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            [4, o[0], o[1], o[2], 0, 0, 0]
        }
        std::net::IpAddr::V6(v6) => {
            let o = v6.octets();
            [6, o[0], o[1], o[2], o[3], o[4], o[5]]
        }
    }
}

/// Maps a v4-mapped IPv6 endpoint (`::ffff:a.b.c.d`) back to its IPv4 form; other
/// addresses pass through unchanged. A dual-stack socket reports IPv4 peers in the
/// mapped form, and normalizing keeps address comparisons (conn maps, published-host
/// checks) consistent with RouterInfos in the network database.
pub(crate) fn canonical_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(std::net::IpAddr::V4(v4), v6.port()),
            None => addr,
        },
        _ => addr,
    }
}

/// Computes the destination address for `UdpSocket::send_to`. Windows refuses a
/// plain IPv4 destination on a dual-stack IPv6 socket (`WSAEINVAL`, os error 10022;
/// 10014 is `WSAEFAULT`); such destinations must be sent in v4-mapped form. IPv4
/// sockets and IPv6 destinations pass through unchanged.
fn udp_dest(sock: &UdpSocket, addr: SocketAddr) -> SocketAddr {
    if let std::net::IpAddr::V4(v4) = addr.ip() {
        if sock.local_addr().map(|l| l.is_ipv6()).unwrap_or(false) {
            return SocketAddr::new(std::net::IpAddr::V6(v4.to_ipv6_mapped()), addr.port());
        }
    }
    addr
}

#[cfg(test)]
mod tests;
