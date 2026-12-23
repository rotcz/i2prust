//! The SSU2 session state machine, the core.
//!
//! This module gathers the pure and pieces into one coherent session that the UDP
//! layer can drive directly:
//!
//! - **Initiator** (Alice): SessionRequest -> (Retry -> SessionRequest) ->
//!   SessionCreated -> SessionConfirmed, with the data phase afterwards.
//! - **Responder** (Bob): SessionRequest (with token validation and a Retry
//!   answer) -> SessionCreated -> SessionConfirmed (with fragment buffering
//!   and RouterInfo signature, timestamp and `s`-key validation) ->
//!   established data phase.
//!
//! The data phase carries DateTime clock-skew detection, I2NP frames with
//! fragment reassembly, Ack blocks fed into `AckWindow256`, and Termination
//! handling that answers with the reply the specification requires.
//!
//! The engine is transport-agnostic: datagrams in and out are plain `Vec<u8>`,
//! and all randomness is supplied by the caller (ephemeral keys, packet
//! numbers, connIDs and tokens).

use crate::data_phase::{
    ack_from_window, ack_ranges, clock_skew_exceeded, process_data_with_cipher, process_payload,
    send_data_with_cipher, AckRange, AckWindow256, DataPhaseError, FragmentAssembler,
    PayloadHandler, PeerTestEvent, RelayEvent,
};
use crate::handshake_spec::{
    build_retry, request_header_version, HandshakeError, InitiatorHandshake, ResponderHandshake,
    SessionConfirmed, TERMINATION_REASON_CLOCK_SKEW, TERMINATION_REASON_VERSION,
};
use crate::registry::SendQueueOwner;
use crate::wire::{
    ack_block, address_data, datetime_block, new_token_block, path_challenge_block,
    path_response_block, relay_tag_block, termination_block, Ack, BlockType, MTU_STEP,
    SSU2_SEND_DATETIME_NUM_PACKETS, SSU2_MIN_PACKET_SIZE,
};
use chacha20poly1305::KeyInit;
use i2p_core::router_info::{RouterInfo, Transport};
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use x25519_dalek::{PublicKey, StaticSecret};

/// Key material for one direction, shared between the session and every in-flight
/// send ticket.
///
/// A ticket once carried its own copy of the 64-byte `[aead][mask]` block and
/// a cloned cipher for every datagram; now a single `Arc` stands in for both,
/// so a ticket only raises a reference count, and the material is wiped when
/// the last holder lets it go.
pub struct SendMaterial {
    /// The header-mask half of the key block, taken from `send_keys[32..64]`.
    mask_key: [u8; 32],
    /// The cached AEAD object, kept because deriving it runs the ChaCha20 key
    /// schedule.
    cipher: chacha20poly1305::ChaCha20Poly1305,
}

impl SendMaterial {
    fn new(keys: &[u8; 64]) -> Self {
        Self {
            mask_key: keys[32..].try_into().expect("32-byte mask key"),
            cipher: chacha20poly1305::ChaCha20Poly1305::new_from_slice(&keys[..32]).expect("32-byte key"),
        }
    }
}

impl Drop for SendMaterial {
    fn drop(&mut self) {
        crate::secret::wipe_bytes(&mut self.mask_key);
        crate::secret::wipe_cipher(&mut self.cipher);
    }
}

/// Receive-direction key material, borrowed under the engine lock so that no copy
/// is made for each datagram and wiped along with the session.
struct RecvMaterial {
    mask_key: [u8; 32],
    cipher: chacha20poly1305::ChaCha20Poly1305,
}

impl RecvMaterial {
    fn new(keys: &[u8; 64]) -> Self {
        Self {
            mask_key: keys[32..].try_into().expect("32-byte mask key"),
            cipher: chacha20poly1305::ChaCha20Poly1305::new_from_slice(&keys[..32]).expect("32-byte key"),
        }
    }
}

impl Drop for RecvMaterial {
    fn drop(&mut self) {
        crate::secret::wipe_bytes(&mut self.mask_key);
        crate::secret::wipe_cipher(&mut self.cipher);
    }
}

/// This snapshot holds everything needed to encrypt one data datagram, taken under
/// the engine lock by `Session::reserve_data_send`.
#[derive(Clone)]
pub struct DataSendTicket {
    pub dest_conn_id: u64,
    pub packet_num: u32,
    pub peer_intro: [u8; 32],
    /// This field holds the shared key material by raising a reference count rather
    /// than copying the key.
    pub material: std::sync::Arc<SendMaterial>,
}

// Because `ChaCha20Poly1305` has no `Debug` implementation, the formatter
// prints only the identifying fields.
impl std::fmt::Debug for DataSendTicket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DataSendTicket")
            .field("dest_conn_id", &self.dest_conn_id)
            .field("packet_num", &self.packet_num)
            .finish_non_exhaustive()
    }
}

/// Encrypts a reserved data datagram; the routine is pure and touches no
/// session state, so it runs outside the engine lock.
pub fn encrypt_reserved_data(ticket: &DataSendTicket, flags: u8, payload: &[u8]) -> Vec<u8> {
    send_data_with_cipher(
        &ticket.material.cipher,
        ticket.dest_conn_id,
        ticket.packet_num,
        flags,
        &ticket.material.mask_key,
        &ticket.peer_intro,
        payload,
    )
}

/// The published termination timeout, `SSU2_TERMINATION_TIMEOUT`, is 165 s.
const SSU2_TERMINATION_TIMEOUT_SECS: u64 = 165;/// `SSU2_CONNECT_TIMEOUT` is 5 s and floors the halved timeout.
/// That halved timeout is granted to a peer that publishes `eRejectAll`.
const SSU2_CONNECT_TIMEOUT_SECS: u64 = 5;

/// A peer that publishes `eRejectAll` in its `G` capabilities receives half of
/// the termination timeout, never less than `SSU2_CONNECT_TIMEOUT`.
fn reject_all_termination_timeout_secs() -> u64 {
    (SSU2_TERMINATION_TIMEOUT_SECS / 2).max(SSU2_CONNECT_TIMEOUT_SECS)
}

/// Selects the peer's SSU2 address to match the address family of the observed
/// endpoint, as the wire convention expects. A firewalled address carries no
/// host, and when the wanted family is missing the choice falls back to the
/// first SSU2 address, whose host check would be skipped anyway because it is
/// unpublished.
fn select_ssu2_address(
    ri: &RouterInfo,
    peer: Option<SocketAddr>,
) -> Option<&i2p_core::router_info::Address> {
    let want_v4 = peer
        .map(|a| !crate::transport::canonical_addr(a).is_ipv6())
        .unwrap_or(true);
    ri.ssu2_address(want_v4)
        .or_else(|| ri.addresses.iter().find(|a| a.transport == Transport::SSU2))
}

/// Events from the engine that require router-level state, such as peer
/// profiles and IP bans. The specification engine itself is state-free, so the
/// transport drains these events and the embedding router applies them,
/// banning through `Transports::AddBan` and marking duplicates through
/// `RouterProfile::Duplicated`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionEvent {
    /// Requests a ban on this endpoint address, because the published `s` in the
    /// peer's RouterInfo did not match the handshake static key.
    BanEndpoint(SocketAddr),
    /// Reports that the host of the published address does not match the observed
    /// endpoint, which rejects the session. The router additionally marks the
    /// profile as duplicated when the received RouterInfo is older than its NetDB
    /// copy, a comparison that needs NetDB state the engine does not hold.
    HostMismatch {
        peer: [u8; 32],
        /// The timestamp of the received RouterInfo in milliseconds, kept for the
        /// staleness comparison.
        ri_timestamp: u64,
    },
}

/// The age limits for the RouterInfo carried by a `SessionConfirmed`: one
/// bounds how old its timestamp may be, and the other how far into the future
/// it may lie.
pub const RI_MAX_AGE_MS: u64 = 90 * 60 * 1000;
pub const RI_MAX_FUTURE_MS: u64 = 2 * 60 * 1000;

/// `SSU2_MAX_NUM_RECEIVED_I2NP_MSGIDS` is the cap on the per-session I2NP
/// deduplication map that pairs each `msgID` with a timestamp; a map that
/// grows beyond it is cleared at the next cleanup check.
pub const SSU2_MAX_NUM_RECEIVED_I2NP_MSGIDS: usize = 5000;
/// `SSU2_RECEIVED_I2NP_MSGIDS_CLEANUP_TIMEOUT` is the age in seconds past
/// which a deduplication entry is pruned.
pub const SSU2_RECEIVED_I2NP_MSGIDS_CLEANUP_TIMEOUT: u64 = 10;
/// `SSU2_DECAY_INTERVAL` is the number of seconds without activity after which
/// the whole deduplication map is cleared.
pub const SSU2_DECAY_INTERVAL: u64 = 20;

/// The EWMA weight of a single MTU sample, one datagram acknowledged or
/// retransmitted. With `alpha = 0.05` the estimate remembers roughly twenty
/// datagrams, so a sudden burst of loss moves it within a handful of packets
/// instead of being diluted by a ratio taken over the whole lifetime.
const MTU_LOSS_EWMA_ALPHA: f32 = 0.05;
/// The retransmission ratio above which the MTU ramp stops growing, the
/// reference rule being `_packetsRetransmitted / _packetsTransmitted < 0.10`.
const MTU_LOSS_EWMA_THRESHOLD: f32 = 0.10;
/// The loss EWMA above which MTU pings pause, since a path that is already dropping
/// must not be pushed any harder.
const PLPMTUD_MAX_LOSS_EWMA: f32 = 0.05;
/// The internet path MTU steps that the binary scan probes: PPPoE at `1492`, 6in4
/// at `1480`, WireGuard at `1420`, the Ethernet ceiling, and the exact floors of
/// the hybrid handshake, `1318` for ML-KEM-768 on IPv4 and `1338` on IPv6, so that
/// a `1340`-byte IPv6 path does not look too small for `pq=4`.
pub const MTU_PROBE_STEPS: &[usize] = &[
    1280, 1318, 1320, 1338, 1360, 1400, 1420, 1440, 1452, 1472, 1480, 1492, 1500,
];
/// The delay between a session becoming established and its first MTU ping,
/// because the stream must have carried real traffic before a larger datagram
/// is tried.
pub const MTU_PING_INITIAL_DELAY_MS: u64 = 2_000;
/// The minimum spacing between two MTU ping steps of the binary scan.
pub const MTU_PING_STEP_INTERVAL_MS: u64 = 500;
/// The floor of a probe timeout, since `max(2 * RTO, this)` keeps a slow path
/// from losing steps to its own latency.
pub const MTU_PING_MIN_TIMEOUT_MS: u64 = 600;
/// The number of timeouts before a step is declared unreachable; two attempts
/// keep a single random UDP loss from lowering the path MTU.
pub const MTU_PING_MAX_TRIES: u8 = 2;
/// The number of unanswered probes that a silent peer is allowed before the scan
/// pauses, since a peer that has stopped talking says nothing about the path and
/// must never cap the ceiling. The next authenticated datagram from the peer
/// resumes the scan.
pub const MTU_PING_MAX_SILENT: u8 = 3;
/// The re-scan interval while the working MTU is still below the ceiling, so
/// that a path which has improved, a VPN switched off or a route changed, can
/// be discovered again; RFC 8899 names this `PMTU_RAISE_TIMER` and sets it to
/// 600 s.
pub const MTU_SCAN_RECHECK_MS: u64 = 600_000;
/// Upper bound on exponential backoff between repeat MTU re-scans when
/// consecutive completed scans fail to raise `data_mtu` (60 minutes).
pub const MTU_SCAN_RECHECK_MAX_MS: u64 = 3_600_000;
/// The wire size of a DateTime block, laid out as `[1][size = 4][ts BE]`.
const DATETIME_BLOCK_LEN: usize = 7;
/// The smallest Ack block, laid out as `[12][size = 5][ackThrough][acnt]`.
const ACK_BLOCK_HEADER_LEN: usize = 8;
/// One `(nacks, acks)` pair inside an Ack block.
const ACK_RANGE_LEN: usize = 2;
/// The bounds on the per-session Ack history count *ranges*, not packet numbers: an
/// Ack that names 511 numbers remains a single range, so nothing is truncated
/// before the RTO of its entry, as the old 256-number cap once could.
const MAX_RECENT_ACK_RANGES: usize = 64;
const MAX_ACKED_RANGES: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Initiator,
    Responder,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpecState {
    Idle,
    RequestSent,
    CreatedSent,
    /// The initiator has sent its `SessionConfirmed` and now waits for the peer's
    /// first Ack.
    ConfirmedSent,
    Established,
    Closing,
    Closed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SpecError {
    WrongRole,
    NotEstablished,
    NoPeerKeys,
    NoPeerAddress,
    NoRouterInfo,
    Handshake(HandshakeError),
    Data(DataPhaseError),
    RouterInfoInvalid(&'static str),
    /// A serialized `SessionConfirmed` fragment exceeded the full-IP ceiling it was
    /// built.
    ConfirmTooLarge,
    /// The data-phase packet number counter has reached the limit of `2^32 - 1` in
    /// the specification, so the session must be closed rather than reuse a nonce.
    PacketNumberExhausted,
}

impl fmt::Display for SpecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongRole => write!(f, "SSU2 session role mismatch"),
            Self::NotEstablished => write!(f, "SSU2 session not established"),
            Self::NoPeerKeys => write!(f, "SSU2 peer keys not known yet"),
            Self::NoPeerAddress => write!(f, "SSU2 peer address not set"),
            Self::NoRouterInfo => write!(f, "SSU2 own RouterInfo not set"),
            Self::Handshake(e) => write!(f, "SSU2 handshake: {}", e),
            Self::Data(e) => write!(f, "SSU2 data phase: {}", e),
            Self::RouterInfoInvalid(reason) => write!(f, "SSU2 RouterInfo invalid: {}", reason),
            Self::ConfirmTooLarge => write!(f, "SSU2 SessionConfirmed exceeds the path MTU"),
            Self::PacketNumberExhausted => {
                write!(f, "SSU2 data packet numbers exhausted, session must close")
            }
        }
    }
}

impl std::error::Error for SpecError {}

impl From<HandshakeError> for SpecError {
    fn from(e: HandshakeError) -> Self {
        Self::Handshake(e)
    }
}

impl From<DataPhaseError> for SpecError {
    fn from(e: DataPhaseError) -> Self {
        Self::Data(e)
    }
}

/// The outcome of an MTU ping that produced no ACK.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeLoss {
    /// The packet was not the in-flight ping of this session.
    Ignored,
    /// The same step will be probed again, because one lost datagram proves
    /// nothing.
    Retry,
    /// The step cannot carry traffic, and the bound of the scan has moved below
    /// it.
    Unreachable(usize),
}

/// One complete I2NP message received on a session, ready for the transport to hand
/// to the router.
#[derive(Debug)]
pub struct ReceivedI2np {
    pub msg_id: u32,
    pub msg: i2p_i2np::msg::I2npMessage,
    /// It carries the expiration from the NTCP2 short header that framed the
    /// block.
    pub exp: u32,
}

/// One complete session of the specification, whether initiator or responder.
pub struct SpecSession {
    pub role: Role,
    pub state: SpecState,
    pub source_conn_id: u64,
    /// The process-unique generation of this session object.
    ///
    /// The transport ties every unacknowledged datagram incarnation to this
    /// number, so a resend racing a session replacement can never attach its
    /// fresh packet number to an entry that another session created.
    generation: u64,
    pub own_ident_hash: [u8; 32],
    pub own_static_pub: PublicKey,
    own_intro: [u8; 32],
    pub peer_static: Option<PublicKey>,
    peer_intro: Option<[u8; 32]>,
    pub peer_ident_hash: Option<[u8; 32]>,
    peer_conn_id: Option<u64>,
    peer_addr: Option<SocketAddr>,
    /// The maximum plaintext payload per data datagram for the session's
    /// **current** data-path MTU, derived from [`Self::data_mtu`] and refreshed
    /// whenever that value moves.
    pub max_payload: usize,
    /// The current data-path MTU in bytes: it starts at the protocol minimum and
    /// ramps up in steps of [`MTU_STEP`] as datagrams near the current size are
    /// acknowledged (`adjust_mtu`), yet never rises above the proven outbound size
    /// [`Self::proven_out_mtu`].
    pub data_mtu: usize,
    /// The ceiling for [`Self::data_mtu`], the smallest of our configured path
    /// MTU, the peer's advertised MTU and the route cap proven by a local refusal
    /// or by the PMTU cache.
    pub large_mtu: usize,
    /// Our own path MTU for this session.
    pub path_mtu: usize,
    /// The peer's advertised `mtu` option, when it published one below 1500.
    peer_mtu: Option<usize>,
    /// The largest **outbound** IP datagram this path has demonstrably delivered,
    /// floored at [`SSU2_MIN_PACKET_SIZE`]. Only dedicated padding probes, a
    /// delivered `SessionRequest`, a cached PMTU entry and an acknowledged data
    /// packet raise it, and `adjust_mtu` never grows `data_mtu` past it, so a size
    /// the binary scan could not prove never returns through a single `+64` step.
    proven_out_mtu: usize,
    /// An upper bound on the **route**, learned from a local `EMSGSIZE` or from the
    /// peer PMTU cache. Unlike [`Self::proven_out_mtu`], this is evidence against
    /// the path, and so it lowers the ceiling.
    route_ceiling_cap: Option<usize>,
    /// The largest authenticated **inbound** handshake datagram, kept for
    /// information only: a small inbound packet on an asymmetric route says nothing
    /// about what our own direction carries, so it must never move an outbound
    /// bound.
    inbound_mtu_hint: Option<usize>,
    /// The full IP size of the last `SessionRequest` we sent, with `0` meaning
    /// none: an authenticated `SessionCreated` or `Retry` proves that it reached
    /// the peer (rule 2b).
    sent_request_ip_size: usize,
    /// The datagrams handed to the transport, and how many of those were
    /// retransmissions.
    pub packets_sent: u64,
    pub packets_resent: u64,
    /// An exponentially weighted retransmission ratio, a memoryless replacement
    /// for the lifetime `packets_resent / packets_sent` ratio, which could not
    /// react to a sudden loss burst late in a long session.
    loss_ewma: f32,
    /// The MTU increase and decrease counters: the decrease count damps the next
    /// increase, which happens only when `nextInt(_mtuDecreases) == 0`, and both
    /// reset whenever the ramp changes direction.
    pub mtu_increases: u32,
    pub mtu_decreases: u32,
    /// Monotonic counters kept for observability, which survive the direction
    /// resets of [`Self::mtu_increases`] and [`Self::mtu_decreases`].
    pub total_mtu_increases: u32,
    pub total_mtu_decreases: u32,
    /// The last RTO-driven MTU decrease, recorded so that a burst of expired
    /// packets in one tick shrinks the MTU once rather than once for each packet.
    last_rto_shrink: Option<Instant>,
    /// Set when the path proves smaller than the current MTU, through the RTO of a
    /// datagram that was accepted before or through an `EMSGSIZE`; the value is
    /// then worth remembering in the peer PMTU cache.
    mtu_blackholed: bool,
    /// The proven lower bound of the in-band binary MTU scan, with `0` meaning the
    /// scan has not been initialised yet.
    scan_low_mtu: usize,
    /// The upper bound that the scan is still narrowing, with `0` meaning it is
    /// not initialised.
    scan_high_mtu: usize,
    /// The step currently under test, with `0` meaning none, kept across a retry.
    scan_target: usize,
    /// Whether [`Self::scan_high_mtu`] is the declared ceiling, the optimistic
    /// fast-path step, rather than a bound derived from a failed probe.
    scan_high_declared: bool,
    /// The first ping of a scan probes the ceiling directly.
    scan_started: bool,
    /// The moment when the next ping may go out, on the monotonic clock in
    /// milliseconds, with `0` meaning the timer is not armed.
    next_probe_ms: u64,
    /// The in-flight ping, recorded as
    /// `(packet number, MTU it probed, sent at monotonic ms)`: its acknowledgement
    /// proves the step, while its loss retries or narrows the scan.
    inflight_probe: Option<(u32, usize, u64)>,
    /// The count of consecutive timeouts at [`Self::scan_target`].
    probe_tries: u8,
    /// The count of consecutive pings that timed out while the peer was silent.
    probe_silent: u8,
    /// The scan has paused because the peer stopped answering: a silent peer proves
    /// nothing about the path, so the scan neither ends nor narrows, and the next
    /// authenticated datagram from the peer resumes it.
    scan_paused_silent: bool,
    /// The MTU step that previously triggered a silent pause, with `0` meaning
    /// none. If the peer later sends authenticated traffic (`note_peer_traffic`,
    /// which proves liveness) and then fails to answer the exact same step again,
    /// that step is blackholed along the path or at the peer and must be marked
    /// unreachable instead of looping forever through `silent -> resume -> silent`.
    silent_paused_target: usize,
    /// The MTU step that previously timed out silently on this scan before a
    /// smaller probe succeeded, with `0` meaning none; re-probing it later
    /// therefore needs at most one confirmation attempt instead of another full
    /// streak of silence.
    prior_silent_fail: usize,
    /// Whether the binary scan has reached its end.
    scan_completed: bool,
    /// When the scan completed, on the monotonic clock in milliseconds, with `0`
    /// meaning unknown and no re-check.
    scan_done_ms: u64,
    /// `data_mtu` recorded at the start of the active scan pass so `finish_scan`
    /// can distinguish a scan that raised the working MTU from a fruitless repeat.
    scan_start_mtu: usize,
    /// Number of consecutive completed scans that failed to raise `data_mtu`;
    /// drives exponential backoff of `MTU_SCAN_RECHECK_MS` (10 -> 30 -> 60 min).
    scan_zero_gain_streak: u8,
    /// A completed scan holds a proven floor that its owner has not consumed yet
    /// (uplink consensus).
    scan_report: bool,
    /// The ceiling at which the current or just-completed scan was armed: a local
    /// `EMSGSIZE` during the scan lowers `route_ceiling_cap` rather than this
    /// origin, so the finished scan still counts as having tested the full base.
    scan_origin_mtu: usize,
    /// Whether this session's scanner covers the whole configured base MTU: its
    /// proven floor is then evidence about our own uplink, not merely about a
    /// ceiling that the engine or the peer had already imposed. The transport owns
    /// this flag and sets it when the session goes live and after any change to the
    /// ceiling.
    full_base_scan: bool,
    /// This flag holds the transport's ticket for a periodic full-range re-probe
    /// until the scan completes or pauses on peer silence, which keeps
    /// `apply_session_mtu_cap` from clamping `path_mtu` back to `probed_uplink`
    /// before the probe fires.
    reprobe_ticket: bool,
    /// The session has reached `Established` since the transport last looked: the
    /// full-range re-probe ticket is claimed there rather than when the dial
    /// starts, so a failed handshake never burns it.
    newly_established: bool,
    /// The responder's ephemeral secret, the Y of `SessionCreated`.
    y: Option<StaticSecret>,
    /// The initiator's ephemeral secrets: the primary one and the one used after
    /// a Retry.
    x: Option<StaticSecret>,
    retry_x: Option<StaticSecret>,
    pub token: Option<u64>,
    /// A Retry has already been accepted for this handshake, so a second one must
    /// be ignored. A stale token sent in the first request does not count, because
    /// the peer may legitimately reject it with a single Retry.
    retry_seen: bool,
    /// The token that the responder currently accepts, issued through a Retry.
    pub issued_token: Option<u64>,
    /// The NewToken to advertise in `SessionCreated`, recorded as
    /// `(expires_secs, token)`.
    pub new_token: Option<(u32, u64)>,
    /// The initiator's record of the NewToken received in `SessionCreated`,
    /// recorded as `(token, expires_secs)`.
    pub received_new_token: Option<(u64, u32)>,
    /// The initiator saw the peer's handshake DateTime deviate beyond
    /// `SSU2_CLOCK_SKEW`; the transport surfaces it as a router clock-skew error
    /// while the handshake continues.
    pub peer_clock_skew: bool,
    /// The echo of a received PathChallenge, answered once in the next datagram.
    pending_path_response: Option<[u8; 8]>,
    /// A PathResponse matching a challenge issued by the transport; when it
    /// matches, the transport adopts the endpoint.
    received_path_response: Option<[u8; 8]>,
    /// RouterInfo blocks received in the data phase, serialized and drained by the
    /// transport into the NetDB store path, since peer-test messages 2 and 4 and a
    /// relay introduction carry the peer's RouterInfo in this way.
    received_router_infos: VecDeque<Vec<u8>>,
    /// Events meant for the embedding router, such as bans and duplicated profile
    /// marks, drained through [`Self::drain_session_events`].
    session_events: VecDeque<SessionEvent>,
    /// The per-session termination timeout override, halved for a peer that
    /// publishes `eRejectAll`; `None` leaves the transport default,
    /// `ssu2_idle_timeout_secs`, in force.
    termination_timeout_secs: Option<u64>,
    dest_conn_id: Option<u64>,
    /// The last DateTime value seen, in seconds, kept for the clock-skew checks.
    last_skew_check: Option<u32>,
    /// The last data packet number that carried a DateTime block; a DateTime is
    /// sent at most once every `SSU2_SEND_DATETIME_NUM_PACKETS` packets, which is
    /// 256.
    last_datetime_sent_pn: u32,
    /// A Termination arrived while we were `Closing`, so we stop re-sending our
    /// own.
    closing_confirmed: bool,
    /// The instant when the session entered `Closing`. The transport reaps the
    /// session once the close is confirmed or the termination timeout has elapsed,
    /// so a half-closed session cannot linger in the registry forever.
    pub closing_since: Option<tokio::time::Instant>,
    next_packet_num: u32,
    /// The next data-phase packet number. Section 3.5 of the specification starts
    /// numbering at 0 with the `SessionConfirmed` for Alice, so her first data
    /// packet is 1, and at 0 with the first Data packet for Bob, whose first
    /// datagram is the acknowledgement-only QuickAck. Packet 0 is tracked
    /// separately on receive because the Ack window reserves it for "nothing
    /// received".
    next_data_packet_num: u32,
    handshake_i: Option<InitiatorHandshake>,
    handshake_r: Option<ResponderHandshake>,
    /// The cached AEAD objects for the data phase (perf #2): deriving them runs the
    /// ChaCha20 key schedule, which used to happen twice for every packet, once to
    /// send and once to receive.
    send_material: Option<std::sync::Arc<SendMaterial>>,
    recv_material: Option<RecvMaterial>,
    pub recv_window: AckWindow256,
    /// Whether data packet number 0 has already been accepted.
    ///
    /// `AckWindow256::on_receive(0)` returns false, because 0 means "nothing
    /// received", so the old `packet_num == 0 ||` test treated the first data
    /// packet as new on every arrival and let it be replayed forever.
    first_data_seen: bool,
    /// The buffered fragments of a `SessionConfirmed` on the responder.
    pending_confirmed: Vec<Vec<u8>>,
    assembler: FragmentAssembler,
    /// Payloads queued before establishment, moved over when the session is
    /// replaced.
    pub send_queue: VecDeque<Vec<u8>>,
    /// The complete I2NP messages received, kept in arrival order. The block parser
    /// hands each decoded message over directly, because re-framing it through
    /// `encode_ntcp2` only to `decode_ntcp2` it again in the transport cost a copy
    /// in each direction on every inbound datagram.
    pub received_frames: VecDeque<ReceivedI2np>,
    /// The per-session I2NP deduplication map, pairing each `msgID` with the second
    /// when it was last seen: an I2NP message resent under a fresh packet number
    /// (`resend_payload`) is dropped as a duplicate even though `recv_window`
    /// accepts the packet.
    received_i2np_msg_ids: HashMap<u32, u64>,
    /// The seconds value of the previous deduplication check, kept for lazy decay
    /// bookkeeping, since the reference rule keys the decay on the session
    /// activity timestamp.
    last_i2np_dedup_s: u64,
    /// The PeerTest blocks received.
    pub received_peer_tests: VecDeque<PeerTestEvent>,
    /// The introducer relay blocks received.
    pub received_relay: VecDeque<RelayEvent>,
    /// The introducer relay tag: on the initiator it is the tag issued by the peer
    /// in `SessionCreated`, and on the responder it is the tag we issued in answer
    /// to a RelayTagRequest.
    pub relay_tag: Option<u32>,
    /// On the responder, the peer asked for a relay tag in its `SessionRequest`.
    pub peer_relay_tag_request: bool,
    /// On the responder, the tag to issue when a RelayTagRequest arrives.
    own_relay_tag: Option<u32>,
    /// On the responder, a data-phase RelayTagRequest has arrived, so our RelayTag
    /// block is emitted in a reply datagram.
    pending_relay_tag_reply: Option<u32>,
    /// The ranges acknowledged by the peer, kept as ranges: an Ack names up to 511
    /// numbers, and expanding each one into an entry of a `Vec` or `HashSet` for
    /// every datagram was the cost that measured.
    pub acked_ranges: Vec<AckRange>,
    pub last_termination_reason: Option<u8>,
    /// A processed data payload carried content blocks, whether I2NP, fragments,
    /// peer test or relay, and therefore deserves an ACK.
    content_received: bool,
    /// The last data packet carried the `Immediate ACK requested` flag, so the ACK
    /// must go out at once rather than after the coalescing delay (spec section
    /// 5.1).
    immediate_ack_requested: bool,
    /// The last processed datagram was a `Data` packet that passed AEAD and was
    /// **not** a replay (spec).
    ///
    /// Only such a packet may start path validation, move the MTU or congestion
    /// estimate, or make the transport send a QuickAck to its source address.
    valid_data: bool,
    /// The endpoint of the last authenticated, non-replayed Data packet (spec
    /// section 5.4: traffic from the old path cancels a pending validation).
    last_valid_data: Option<(SocketAddr, tokio::time::Instant)>,
    /// A data-phase Ack block was processed, and on the first acknowledgement from
    /// the peer the initiator leaves `ConfirmedSent`.
    received_ack_block: bool,
    /// The packet number of the most recent data packet sent, kept for RTO
    /// tracking.
    last_data_packet_num: Option<u32>,
    /// The recent ranges of acknowledged packet numbers, drained by the transport
    /// to clear its table of unacknowledged packets. They are kept as ranges rather
    /// than numbers because the table is a `BTreeMap` and an ACK resolves by
    /// walking `low..=high`; the bound counts ranges, so no acknowledgement is ever
    /// truncated before the RTO of its entry, as the old 256-number cap could drop
    /// them.
    recent_acks: VecDeque<AckRange>,
    /// The hybrid post-quantum handshake enabled for this session: the initiator
    /// selects version 3, ML-KEM-512, or version 4, ML-KEM-768, through
    /// [`Self::enable_pq512`] or [`Self::enable_pq768`], while the responder
    /// accepts either version from the incoming request.
    pub pq_hybrid: bool,
    /// The endpoint a peer reported in an in-session Address block, drained by the
    /// transport into the router's NAT state as an observed endpoint or external
    /// address.
    received_address: Option<SocketAddr>,
}

impl Drop for SpecSession {
    fn drop(&mut self) {
        // The handshake ephemerals are single-use secrets, erased together with the
        // session rather than left in freed memory, while the data-phase keys live
        // in `SendMaterial` and `RecvMaterial`, which wipe themselves.
        for secret in [&mut self.x, &mut self.retry_x, &mut self.y]
            .into_iter()
            .flatten()
        {
            crate::secret::wipe_secret(secret);
        }
    }
}

impl SendQueueOwner for SpecSession {
    fn drain_send_queue(&mut self) -> VecDeque<Vec<u8>> {
        std::mem::take(&mut self.send_queue)
    }
    fn accept_send_queue(&mut self, queue: VecDeque<Vec<u8>>) {
        self.send_queue = queue;
    }
}

/// The source of [`SpecSession::generation`]: it increases monotonically for
/// the life of the process and is never reused, so that a stale entry can be
/// told apart from the state of a fresh session.
static NEXT_SESSION_GENERATION: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(1);

fn next_session_generation() -> u64 {
    NEXT_SESSION_GENERATION.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

/// The padding length for `SessionCreated`: the hybrid ML-KEM-768 response
/// already carries the 1104-byte `ekem1` section, so a 61-byte tail would push
/// it past a 1280-byte IPv6 packet. The hybrid response therefore uses a
/// compact tail of 1..=8 bytes, while classic messages keep their historical
/// range of 16..=61 bytes.
fn session_created_padding(version: u8) -> usize {
    if version == crate::handshake_spec::SSU2_VERSION_MLKEM768 {
        1 + (rand::random::<u64>() as usize) % 8
    } else {
        16 + (rand::random::<u64>() as usize) % 46
    }
}

impl SpecSession {
    /// The generation of this session; see [`Self::generation`].
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// An initiator session, whose peer keys come from the peer's RouterInfo.
    #[allow(clippy::too_many_arguments)]
    pub fn initiator(
        own_static: StaticSecret,
        own_intro: [u8; 32],
        own_ident_hash: [u8; 32],
        source_conn_id: u64,
        peer_static: PublicKey,
        peer_intro: [u8; 32],
        peer_ident_hash: [u8; 32],
        x: StaticSecret,
        retry_x: StaticSecret,
    ) -> Self {
        let own_static_pub = PublicKey::from(&own_static);
        let own_static_for_hs = own_static.clone();
        Self {
            role: Role::Initiator,
            state: SpecState::Idle,
            source_conn_id,
            generation: next_session_generation(),
            session_events: VecDeque::new(),
            termination_timeout_secs: None,
            own_ident_hash,
            own_static_pub,
            own_intro,
            peer_static: Some(peer_static),
            peer_intro: Some(peer_intro),
            peer_ident_hash: Some(peer_ident_hash),
            peer_conn_id: None,
            peer_addr: None,
            max_payload: crate::wire::data_payload_for_mtu(SSU2_MIN_PACKET_SIZE, false),
            data_mtu: SSU2_MIN_PACKET_SIZE,
            large_mtu: crate::wire::SSU2_MAX_PACKET_SIZE,
            path_mtu: crate::wire::SSU2_MAX_PACKET_SIZE,
            peer_mtu: None,
            proven_out_mtu: SSU2_MIN_PACKET_SIZE,
            route_ceiling_cap: None,
            inbound_mtu_hint: None,
            sent_request_ip_size: 0,
            packets_sent: 0,
            packets_resent: 0,
            loss_ewma: 0.0,
            mtu_increases: 0,
            mtu_decreases: 0,
            total_mtu_increases: 0,
            total_mtu_decreases: 0,
            last_rto_shrink: None,
            mtu_blackholed: false,
            scan_low_mtu: 0,
            scan_high_mtu: 0,
            scan_target: 0,
            scan_high_declared: false,
            scan_started: false,
            next_probe_ms: 0,
            inflight_probe: None,
            probe_tries: 0,
            probe_silent: 0,
            scan_paused_silent: false,
            silent_paused_target: 0,
            prior_silent_fail: 0,
            scan_completed: false,
            scan_done_ms: 0,
            scan_start_mtu: 0,
            scan_zero_gain_streak: 0,
            scan_report: false,
            scan_origin_mtu: 0,
            full_base_scan: false,
            reprobe_ticket: false,
            newly_established: false,
            y: None,
            x: Some(x),
            retry_x: Some(retry_x),
            token: None,
            retry_seen: false,
            issued_token: None,
            new_token: None,
            received_new_token: None,
            peer_clock_skew: false,
            pending_path_response: None,
            received_path_response: None,
            received_router_infos: VecDeque::new(),
            dest_conn_id: None,
            last_skew_check: None,
            last_datetime_sent_pn: 0,
            closing_confirmed: false,
            closing_since: None,
            next_packet_num: 1,
            next_data_packet_num: 1,
            handshake_i: Some(InitiatorHandshake::new(
                own_static_for_hs,
                own_static_pub,
                peer_static,
                peer_intro,
                source_conn_id,
            )),
            handshake_r: None,
            send_material: None,
            recv_material: None,
            recv_window: AckWindow256::new(),
            first_data_seen: false,
            pending_confirmed: Vec::new(),
            assembler: FragmentAssembler::new(),
            send_queue: VecDeque::new(),
            received_frames: VecDeque::new(),
            received_i2np_msg_ids: HashMap::new(),
            last_i2np_dedup_s: 0,
            received_peer_tests: VecDeque::new(),
            received_relay: VecDeque::new(),
            relay_tag: None,
            peer_relay_tag_request: false,
            own_relay_tag: None,
            pending_relay_tag_reply: None,
            acked_ranges: Vec::new(),
            last_termination_reason: None,
            content_received: false,
            immediate_ack_requested: false,
            valid_data: false,
            last_valid_data: None,
            received_ack_block: false,
            last_data_packet_num: None,
            recent_acks: VecDeque::new(),
            pq_hybrid: false,
            received_address: None,
        }
    }

    /// A responder session, in which the peer is discovered from the RouterInfo
    /// carried by the `SessionRequest` or the `SessionConfirmed`.
    pub fn responder(
        own_static: StaticSecret,
        own_intro: [u8; 32],
        own_ident_hash: [u8; 32],
        source_conn_id: u64,
        y: StaticSecret,
        issued_token: Option<u64>,
    ) -> Self {
        let own_static_pub = PublicKey::from(&own_static);
        let own_static_for_hs = own_static.clone();
        Self {
            role: Role::Responder,
            state: SpecState::Idle,
            source_conn_id,
            generation: next_session_generation(),
            session_events: VecDeque::new(),
            termination_timeout_secs: None,
            own_ident_hash,
            own_static_pub,
            own_intro,
            peer_static: None,
            peer_intro: None,
            peer_ident_hash: None,
            peer_conn_id: None,
            peer_addr: None,
            max_payload: crate::wire::data_payload_for_mtu(SSU2_MIN_PACKET_SIZE, false),
            data_mtu: SSU2_MIN_PACKET_SIZE,
            large_mtu: crate::wire::SSU2_MAX_PACKET_SIZE,
            path_mtu: crate::wire::SSU2_MAX_PACKET_SIZE,
            peer_mtu: None,
            proven_out_mtu: SSU2_MIN_PACKET_SIZE,
            route_ceiling_cap: None,
            inbound_mtu_hint: None,
            sent_request_ip_size: 0,
            packets_sent: 0,
            packets_resent: 0,
            loss_ewma: 0.0,
            mtu_increases: 0,
            mtu_decreases: 0,
            total_mtu_increases: 0,
            total_mtu_decreases: 0,
            last_rto_shrink: None,
            mtu_blackholed: false,
            scan_low_mtu: 0,
            scan_high_mtu: 0,
            scan_target: 0,
            scan_high_declared: false,
            scan_started: false,
            next_probe_ms: 0,
            inflight_probe: None,
            probe_tries: 0,
            probe_silent: 0,
            scan_paused_silent: false,
            silent_paused_target: 0,
            prior_silent_fail: 0,
            scan_completed: false,
            scan_done_ms: 0,
            scan_start_mtu: 0,
            scan_zero_gain_streak: 0,
            scan_report: false,
            scan_origin_mtu: 0,
            full_base_scan: false,
            reprobe_ticket: false,
            newly_established: false,
            y: Some(y),
            x: None,
            retry_x: None,
            token: None,
            retry_seen: false,
            issued_token,
            new_token: None,
            received_new_token: None,
            peer_clock_skew: false,
            pending_path_response: None,
            received_path_response: None,
            received_router_infos: VecDeque::new(),
            dest_conn_id: None,
            last_skew_check: None,
            last_datetime_sent_pn: 0,
            closing_confirmed: false,
            closing_since: None,
            next_packet_num: 1,
            next_data_packet_num: 0,
            handshake_i: None,
            handshake_r: Some(ResponderHandshake::new(
                own_static_for_hs,
                own_static_pub,
                own_intro,
                source_conn_id,
            )),
            send_material: None,
            recv_material: None,
            recv_window: AckWindow256::new(),
            first_data_seen: false,
            pending_confirmed: Vec::new(),
            assembler: FragmentAssembler::new(),
            send_queue: VecDeque::new(),
            received_frames: VecDeque::new(),
            received_i2np_msg_ids: HashMap::new(),
            last_i2np_dedup_s: 0,
            received_peer_tests: VecDeque::new(),
            received_relay: VecDeque::new(),
            relay_tag: None,
            peer_relay_tag_request: false,
            own_relay_tag: None,
            pending_relay_tag_reply: None,
            acked_ranges: Vec::new(),
            last_termination_reason: None,
            content_received: false,
            immediate_ack_requested: false,
            valid_data: false,
            last_valid_data: None,
            received_ack_block: false,
            last_data_packet_num: None,
            recent_acks: VecDeque::new(),
            pq_hybrid: false,
            received_address: None,
        }
    }

    pub fn set_peer_addr(&mut self, addr: SocketAddr) {
        self.peer_addr = Some(addr);
        // The IP header size, and with it the payload budget, depends on the address
        // family, so an IPv6 peer must not keep the IPv4-sized budget that was
        // computed before the address was known.
        self.refresh_payload();
    }

    /// Drains the router-level events produced by handshake processing, such as
    /// bans and duplicated profile marks; the embedding router drains them from
    /// its task loop.
    pub fn drain_session_events(&mut self) -> VecDeque<SessionEvent> {
        std::mem::take(&mut self.session_events)
    }

    /// The per-session termination timeout override; `None` leaves the transport's
    /// `ssu2_idle_timeout_secs` in force.
    pub fn termination_timeout_secs(&self) -> Option<u64> {
        self.termination_timeout_secs
    }

    /// Sets our own path MTU for this session. The data path starts at the
    /// protocol minimum and ramps towards the resulting ceiling.
    ///
    /// A *raised* ceiling opens a range that no probe has covered yet, so the scan
    /// restarts from the new floor instead of keeping a result measured against the
    /// old ceiling, whereas a lowered ceiling only narrows the scan through
    /// `normalize_scan`.
    pub fn set_path_mtu(&mut self, mtu: usize) {
        let mtu = crate::wire::clamp_mtu(mtu);
        let grew = mtu > self.path_mtu;
        self.path_mtu = mtu;
        self.recompute_ceiling();
        if grew {
            self.scan_origin_mtu = 0;
            self.scan_low_mtu = 0;
            self.scan_high_mtu = 0;
            self.scan_target = 0;
            self.scan_high_declared = false;
            self.scan_started = false;
            self.scan_completed = false;
            self.scan_done_ms = 0;
            self.scan_start_mtu = 0;
            self.scan_zero_gain_streak = 0;
            self.scan_report = false;
            self.probe_tries = 0;
            self.probe_silent = 0;
            self.scan_paused_silent = false;
            self.silent_paused_target = 0;
            self.prior_silent_fail = 0;
            self.inflight_probe = None;
            self.next_probe_ms = 0;
        } else if !self.scan_completed && self.scan_origin_mtu > self.large_mtu {
            self.scan_origin_mtu = self.large_mtu;
        }
    }

    /// The path MTU that this session's scanner may use.
    pub fn path_mtu(&self) -> usize {
        self.path_mtu
    }

    /// The ceiling at which the current or completed scan was armed, with `0`
    /// meaning it was not armed.
    pub fn scan_origin_mtu(&self) -> usize {
        self.scan_origin_mtu
    }

    /// Whether the scanner covers the whole configured base MTU. Only such a
    /// session may feed its proven floor into the uplink consensus, because a
    /// session capped below the base proves the cap rather than our uplink.
    pub fn is_full_base_scan(&self) -> bool {
        self.full_base_scan
    }

    /// Sets `full_base_scan`, a flag the transport owns.
    pub fn set_full_base_scan(&mut self, full: bool) {
        self.full_base_scan = full;
    }

    /// Whether this session currently holds the ticket for the periodic
    /// full-range re-probe, which exempts it from `probed_uplink` until its scan
    /// completes.
    pub fn has_reprobe_ticket(&self) -> bool {
        self.reprobe_ticket
    }

    /// Grants or clears the full-range re-probe ticket, which the transport owns.
    pub fn set_reprobe_ticket(&mut self, ticket: bool) {
        self.reprobe_ticket = ticket;
    }

    /// Whether the session has reached `Established` since the transport last
    /// asked; the answer is consumed once.
    pub fn take_newly_established(&mut self) -> bool {
        std::mem::take(&mut self.newly_established)
    }

    /// The peer's *advertised* path MTU, taken from the RouterInfo `mtu` option.
    /// Unlike the in-band probe this value is authoritative: a peer that publishes
    /// 1280 is honoured, as the reference payload adjustment does with the remote
    /// address MTU.
    pub fn set_peer_mtu(&mut self, mtu: usize) {
        let mtu = crate::wire::clamp_mtu(mtu);
        self.peer_mtu = Some(self.peer_mtu.map_or(mtu, |cur| cur.min(mtu)));
        self.recompute_ceiling();
    }

    /// The peer's advertised path MTU, taken from the RouterInfo `mtu` option,
    /// when it published one below the protocol maximum.
    pub fn peer_mtu(&self) -> Option<usize> {
        self.peer_mtu
    }

    /// The fragment-size cap proven for this route, by the peer PMTU cache or by a
    /// local `EMSGSIZE`, when it limited the ceiling. The uplink consensus rejects
    /// scan samples that a peer-side cap produced.
    pub fn route_ceiling_cap(&self) -> Option<usize> {
        self.route_ceiling_cap
    }

    /// The largest outbound datagram this path has demonstrably delivered, past
    /// which `adjust_mtu` never grows `data_mtu`.
    pub fn proven_out_mtu(&self) -> usize {
        self.proven_out_mtu
    }

    /// The largest authenticated inbound handshake datagram seen so far, measured
    /// by its full IP size; it is informational only and never bounds the outbound
    /// path.
    pub fn inbound_mtu_hint(&self) -> Option<usize> {
        self.inbound_mtu_hint
    }

    /// The peer's endpoint, once it is known.
    pub fn peer_addr(&self) -> Option<SocketAddr> {
        self.peer_addr
    }

    /// Recomputes the ceiling from our path MTU, the peer's advertised MTU and the
    /// route cap, then pulls the current MTU down if needed; as the reference
    /// update never raises its ceiling, ours cannot exceed [`Self::path_mtu`]
    /// either.
    ///
    /// [`Self::proven_out_mtu`] is a proved *lower* bound, since the path delivered
    /// that datagram, so it never touches the ceiling: it only lifts the working
    /// data MTU towards the ceiling and is itself clamped when the ceiling drops.
    fn recompute_ceiling(&mut self) {
        let mut ceiling = self.path_mtu;
        if let Some(peer) = self.peer_mtu {
            ceiling = ceiling.min(peer);
        }
        if let Some(cap) = self.route_ceiling_cap {
            ceiling = ceiling.min(cap);
        }
        self.large_mtu = ceiling.max(SSU2_MIN_PACKET_SIZE);
        if self.proven_out_mtu > self.large_mtu {
            self.proven_out_mtu = self.large_mtu;
        }
        if self.data_mtu > self.large_mtu {
            self.data_mtu = self.large_mtu;
            self.refresh_payload();
        } else if self.proven_out_mtu > self.data_mtu {
            self.data_mtu = self.proven_out_mtu.min(self.large_mtu);
            self.refresh_payload();
        }
    }

    /// Caps the data-path MTU at once without touching the ceiling, since the rule
    /// for a new endpoint drops to the minimum while the endpoint remains
    /// unconfirmed. Unlike the reference behaviour the cap is not permanent: the
    /// ramp in [`Self::adjust_mtu`] recovers it once datagrams are acknowledged.
    pub fn force_data_mtu(&mut self, mtu: usize) {
        let mtu = crate::wire::clamp_mtu(mtu).min(self.large_mtu);
        if mtu < self.data_mtu {
            self.data_mtu = mtu;
            self.refresh_payload();
        }
    }

    /// Removes the minimum-MTU restriction of a path validation that authenticated
    /// traffic from the old path has cancelled (spec section 5.4: "the restrictions
    /// on congestion window and PMTU are removed, or, optionally, restore the
    /// previous values"). It never lowers the working MTU, so a concurrent decrease
    /// stays in effect.
    pub fn restore_data_mtu(&mut self, mtu: usize) {
        let mtu = crate::wire::clamp_mtu(mtu).min(self.large_mtu);
        if mtu > self.data_mtu {
            self.data_mtu = mtu;
            self.refresh_payload();
        }
    }

    /// The next data-phase packet number.
    pub fn next_data_packet_num(&self) -> u32 {
        self.next_data_packet_num
    }

    /// Records the size of an **authenticated** inbound handshake datagram.
    ///
    /// A received packet proves only what the *peer's* direction carried, since
    /// routes can be asymmetric and our own handshake sender fragments at the
    /// protocol minimum anyway, so a small inbound datagram must never shrink, nor
    /// a large one raise, our outbound ceiling or data MTU. The value is kept for
    /// diagnostics alone.
    pub fn note_handshake_mtu(&mut self, datagram_len: usize, _version: Option<u8>) {
        let inferred = datagram_len + self.ip_udp_overhead();
        if inferred > self.inbound_mtu_hint.unwrap_or(0) {
            self.inbound_mtu_hint = Some(inferred);
        }
    }

    /// Records the size of an **authenticated** multi-fragment `SessionConfirmed`.
    /// The peer fragments at the protocol minimum as well, so this value is
    /// informational only and never caps our outbound ceiling; the old
    /// `confirmed_frag_cap` once locked the responder's reply direction at 1280 B
    /// on a clean 1500-byte path.
    ///
    /// The method must be called only for a confirmation whose AEAD has already
    /// verified, because an unauthenticated datagram may not move any MTU state.
    pub fn note_confirmed_fragment_mtu(
        &mut self,
        first_fragment_len: usize,
        is_first_of_multi: bool,
    ) {
        if !is_first_of_multi {
            return;
        }
        let inferred = first_fragment_len + self.ip_udp_overhead();
        if inferred > self.inbound_mtu_hint.unwrap_or(0) {
            self.inbound_mtu_hint = Some(inferred);
        }
    }

    /// On the initiator, an authenticated `SessionCreated` or `Retry` proves that
    /// the `SessionRequest` we sent, `sent_request_ip_size` bytes on the wire,
    /// reached the peer, so that size becomes a proven outbound floor (rule 2b). A
    /// hybrid handshake of `1318` or `1338` bytes therefore lifts the outbound
    /// bound without any padding probe.
    pub fn note_request_delivered(&mut self) {
        let size = self.sent_request_ip_size;
        if size > self.proven_out_mtu {
            self.proven_out_mtu = size.min(self.large_mtu);
            self.recompute_ceiling();
        }
    }

    /// An outbound data datagram of `datagram_size` bytes, measured by its full IP
    /// size, was acknowledged: the path delivered it, so it becomes a proven
    /// outbound floor (rule 2d). It never exceeds the ceiling, and since the sent
    /// size is itself bounded by `data_mtu`, it cannot lift the working MTU on its
    /// own.
    pub fn note_data_acked(&mut self, datagram_size: usize) {
        if datagram_size > self.proven_out_mtu {
            self.proven_out_mtu = datagram_size.min(self.large_mtu);
        }
    }

    /// The number of IP and UDP header bytes in front of one datagram for the
    /// peer's address family.
    fn ip_udp_overhead(&self) -> usize {
        let ip = if self.peer_addr.map(|a| a.is_ipv6()).unwrap_or(false) {
            crate::wire::SSU2_IPV6_HEADER_SIZE
        } else {
            crate::wire::SSU2_IPV4_HEADER_SIZE
        };
        ip + crate::wire::SSU2_UDP_HEADER_SIZE
    }

    /// The negotiated handshake version, 2 for classic, 3 for ML-KEM-512 and 4 for
    /// ML-KEM-768, once the handshake has picked one.
    pub fn version(&self) -> u8 {
        self.handshake_i
            .as_ref()
            .map(|h| h.version())
            .or_else(|| self.handshake_r.as_ref().map(|h| h.version()))
            .unwrap_or(crate::handshake_spec::SSU2_VERSION_CLASSIC)
    }

    /// Recomputes the per-datagram payload budget from [`Self::data_mtu`].
    fn refresh_payload(&mut self) {
        let ipv6 = self.peer_addr.map(|a| a.is_ipv6()).unwrap_or(false);
        self.max_payload = crate::wire::data_payload_for_mtu(self.data_mtu, ipv6).max(128);
    }

    /// The MTU adjustment of the reference behaviour: the data-path MTU rises by
    /// [`MTU_STEP`] when a datagram near the current size is acknowledged on a
    /// path whose EWMA retransmission ratio stays under 10 %, and falls by the
    /// same step when such a datagram had to be retransmitted. `max_pkt_sz` is the
    /// full datagram size including the IP and UDP headers, so it compares directly
    /// with the MTU.
    ///
    /// Growth needs positive evidence and so waits until a data packet has been
    /// sent, whereas a *decrease* is allowed even before that, so that an
    /// `EMSGSIZE` on the handshake itself still shrinks the path.
    pub fn adjust_mtu(&mut self, max_pkt_sz: usize, success: bool) {
        if success && self.packets_sent == 0 {
            return;
        }
        if success {
            self.loss_ewma *= 1.0 - MTU_LOSS_EWMA_ALPHA;
        } else {
            self.loss_ewma = self.loss_ewma * (1.0 - MTU_LOSS_EWMA_ALPHA) + MTU_LOSS_EWMA_ALPHA;
        }
        let want_large = success && self.loss_ewma < MTU_LOSS_EWMA_THRESHOLD;
        if want_large {
            // Growth only recovers within the size this path has already proved, so
            // an ACK can no longer lift `data_mtu` past the result of the binary
            // scan; a PPPoE path scanned to 1492 once was pushed back to 1500 by
            // the first large acknowledgement.
            let growth_cap = self.proven_out_mtu.min(self.large_mtu);
            let near_limit = max_pkt_sz + MTU_STEP * 2 > self.data_mtu;
            // The reference damping allows an increase outright when there has been at
            // most one decrease, and otherwise draws a random integer below the decrease
            // count and proceeds only when the draw is zero, the condition being
            // `_mtuDecreases <= 1 || nextInt(_mtuDecreases) <= 0`.
            let damped = self.mtu_decreases <= 1
                || rand::random::<u32>().is_multiple_of(self.mtu_decreases);
            if self.data_mtu < growth_cap && near_limit && damped {
                self.data_mtu = (self.data_mtu + MTU_STEP).min(growth_cap);
                self.mtu_increases = self.mtu_increases.saturating_add(1);
                self.total_mtu_increases = self.total_mtu_increases.saturating_add(1);
                self.mtu_decreases = 0;
                self.refresh_payload();
            }
        } else if self.data_mtu > SSU2_MIN_PACKET_SIZE
            && max_pkt_sz + MTU_STEP * 4 > self.data_mtu
        {
            self.data_mtu = self
                .data_mtu
                .saturating_sub(MTU_STEP)
                .max(SSU2_MIN_PACKET_SIZE);
            self.mtu_decreases = self.mtu_decreases.saturating_add(1);
            self.total_mtu_decreases = self.total_mtu_decreases.saturating_add(1);
            self.mtu_increases = 0;
            self.refresh_payload();
        }
    }

    /// Applies the reference decrease of the MTU adjustment for an RTO
    /// retransmission, rate limited to one decrease per `max(RTT, 200 ms)`.
    ///
    /// Without this throttle a single tick that expired four large packets, a burst
    /// loss, crashed `data_mtu` from 1500 to 1280 in one go and left
    /// `mtu_decreases = 4`, which then damped the ramp for a long while. It returns
    /// `true` when a decrease was actually applied.
    pub fn note_rto_shrink(
        &mut self,
        datagram_size: usize,
        now: Instant,
        rtt_ms: Option<f64>,
    ) -> bool {
        let min_gap = Duration::from_millis(
            rtt_ms
                .map(|r| r.max(200.0) as u64)
                .unwrap_or(200)
                .max(200),
        );
        if let Some(last) = self.last_rto_shrink {
            if now.duration_since(last) < min_gap {
                return false;
            }
        }
        self.last_rto_shrink = Some(now);
        let before = self.data_mtu;
        self.adjust_mtu(datagram_size, false);
        let shrank = self.data_mtu != before;
        if shrank {
            self.mtu_blackholed = true;
        }
        shrank
    }

    /// Records that the path is smaller than the current MTU, as an `EMSGSIZE`
    /// from the socket reveals: the working MTU has been lowered, and the value is
    /// worth remembering for the next session to the same peer.
    pub fn note_path_shrink(&mut self) {
        self.mtu_blackholed = true;
    }

    /// A confirmed `PathChallenge` has moved this session to another endpoint.
    /// Everything learned about the *old* path is dropped: the in-flight probe, the
    /// proven outbound floor, the inbound hint, the route ceiling and the blackhole
    /// flag all belong to that route, and carrying them over would either cap the
    /// new route or start it on evidence that never crossed it.
    ///
    /// The peer's advertised `mtu=` belongs to one address family, so a move to
    /// the other family drops it as well when `family_changed` is true, while a
    /// same-family move keeps it. The caller then sets the local path MTU anew for
    /// the new family and re-checks the PMTU cache for the new address.
    pub fn note_path_migrated(&mut self, family_changed: bool) {
        self.inflight_probe = None;
        // The next `next_mtu_ping_target` re-arms this on the new path.
        self.next_probe_ms = 0;
        self.route_ceiling_cap = None;
        if family_changed {
            self.peer_mtu = None;
        }
        self.proven_out_mtu = SSU2_MIN_PACKET_SIZE;
        self.data_mtu = SSU2_MIN_PACKET_SIZE;
        self.inbound_mtu_hint = None;
        self.mtu_blackholed = false;
        self.last_rto_shrink = None;
        self.scan_low_mtu = 0;
        self.scan_high_mtu = 0;
        self.scan_target = 0;
        self.scan_high_declared = false;
        self.scan_started = false;
        self.probe_tries = 0;
        self.probe_silent = 0;
        self.scan_paused_silent = false;
        self.silent_paused_target = 0;
        self.prior_silent_fail = 0;
        self.scan_completed = false;
        self.scan_done_ms = 0;
        self.scan_start_mtu = 0;
        self.scan_zero_gain_streak = 0;
        self.scan_report = false;
        self.scan_origin_mtu = 0;
        self.full_base_scan = false;
        self.reprobe_ticket = false;
        self.recompute_ceiling();
        self.refresh_payload();
    }

    /// Whether this session ever saw the path shrink below its MTU, through an RTO
    /// or an `EMSGSIZE`, which is the signal that the peer PMTU cache stores as a
    /// ceiling.
    pub fn was_mtu_blackholed(&self) -> bool {
        self.mtu_blackholed
    }

    /// Lazily initialises the binary scan from the proven floor and the ceiling:
    /// the floor is the size the path has already delivered, not the `data_mtu` of
    /// the ramp, which no longer moves on its own.
    fn ensure_scan(&mut self) {
        if self.scan_high_mtu != 0 {
            return;
        }
        self.scan_origin_mtu = self.large_mtu;
        self.scan_low_mtu = self.proven_out_mtu.max(SSU2_MIN_PACKET_SIZE);
        self.scan_high_mtu = self.large_mtu;
        self.scan_high_declared = true;
        self.scan_started = false;
        self.scan_completed = false;
        self.scan_done_ms = 0;
        self.scan_start_mtu = self.data_mtu;
        self.scan_report = false;
        self.scan_target = 0;
        self.probe_tries = 0;
        self.probe_silent = 0;
        self.scan_paused_silent = false;
        self.silent_paused_target = 0;
        self.prior_silent_fail = 0;
    }

    /// Keeps the scan bounds inside the possibly lowered ceiling and above the
    /// proven floor, because a size that has already carried traffic proves nothing
    /// left to probe. A collapsed ceiling reports its floor only when a probe has
    /// actually measured something.
    fn normalize_scan(&mut self) {
        if self.scan_high_mtu == 0 {
            return;
        }
        let proven = self.proven_out_mtu.max(SSU2_MIN_PACKET_SIZE);
        if proven > self.scan_low_mtu {
            self.scan_low_mtu = proven;
        }
        let ceiling = self.large_mtu.max(SSU2_MIN_PACKET_SIZE);
        if self.scan_high_mtu > ceiling {
            self.scan_high_mtu = ceiling;
            self.scan_high_declared = false;
        }
        if self.scan_low_mtu > self.scan_high_mtu {
            self.scan_low_mtu = self.scan_high_mtu;
            self.scan_completed = true;
            // The ceiling itself has collapsed because a local cap landed, and the proven
            // floor is worth reporting once to the uplink consensus, yet only when a probe
            // measured it and never as a bare `data_mtu` value.
            self.scan_report = self.scan_started && self.scan_low_mtu > SSU2_MIN_PACKET_SIZE;
        }
    }

    /// Restarts a completed scan once the re-check interval has elapsed and the
    /// working MTU still lies below the ceiling, since the path may have improved.
    ///
    /// Consecutive scans that yield zero MTU improvement back off exponentially
    /// (`600 s -> 1800 s -> 3600 s`) so 1280-only peers do not burn the global
    /// probe budget every ten minutes indefinitely.
    fn rearm_scan_if_due(&mut self, now_ms: u64) {
        if !self.scan_completed || self.scan_done_ms == 0 || self.data_mtu >= self.large_mtu {
            return;
        }
        let recheck_ms = match self.scan_zero_gain_streak {
            0 | 1 => MTU_SCAN_RECHECK_MS,
            2 => MTU_SCAN_RECHECK_MS
                .saturating_mul(3)
                .min(MTU_SCAN_RECHECK_MAX_MS),
            _ => MTU_SCAN_RECHECK_MAX_MS,
        };
        if now_ms.saturating_sub(self.scan_done_ms) < recheck_ms {
            return;
        }
        self.scan_origin_mtu = self.large_mtu;
        self.scan_low_mtu = self.proven_out_mtu.max(SSU2_MIN_PACKET_SIZE);
        self.scan_high_mtu = self.large_mtu;
        self.scan_high_declared = true;
        self.scan_started = false;
        self.scan_completed = false;
        self.scan_done_ms = 0;
        self.scan_start_mtu = self.data_mtu;
        self.scan_report = false;
        self.scan_target = 0;
        self.probe_tries = 0;
        self.probe_silent = 0;
        self.silent_paused_target = 0;
        self.prior_silent_fail = 0;
        self.next_probe_ms = now_ms;
    }

    /// Returns the next step of the binary MTU scan, if a ping may go out now.
    ///
    /// The first ping probes the ceiling directly, for a clean 1500-byte path is
    /// proven by a single datagram; a failed step narrows the upper bound, and the
    /// following pings take the median of [`MTU_PROBE_STEPS`] within the remaining
    /// range, so that `1492`, `1480` and `1420` are found in a handful of empty
    /// pings rather than by a `+64` ramp.
    pub fn next_mtu_ping_target(&mut self, now_ms: u64) -> Option<usize> {
        if self.state != SpecState::Established || self.scan_paused_silent {
            return None;
        }
        self.ensure_scan();
        self.normalize_scan();
        self.rearm_scan_if_due(now_ms);
        if self.scan_completed || self.inflight_probe.is_some() {
            return None;
        }
        if self.next_probe_ms == 0 {
            // The first ping is sent two seconds after the session goes live.
            self.next_probe_ms = now_ms.saturating_add(MTU_PING_INITIAL_DELAY_MS);
            return None;
        }
        if now_ms < self.next_probe_ms {
            return None;
        }
        if self.loss_ewma >= PLPMTUD_MAX_LOSS_EWMA {
            // A lossy path says nothing about its MTU, so the scan waits until the loss
            // subsides.
            self.next_probe_ms = now_ms.saturating_add(MTU_PING_STEP_INTERVAL_MS);
            return None;
        }
        self.pick_scan_target()
    }

    /// The step the scan would probe next, with `None` meaning the scan has
    /// finished.
    fn pick_scan_target(&self) -> Option<usize> {
        if self.scan_completed || self.scan_low_mtu >= self.scan_high_mtu {
            return None;
        }
        if self.probe_tries > 0
            && self.scan_target > self.scan_low_mtu
            && self.scan_target <= self.scan_high_mtu
        {
            return Some(self.scan_target);
        }
        if !self.scan_started {
            return Some(self.scan_high_mtu);
        }
        let first = MTU_PROBE_STEPS.partition_point(|m| *m <= self.scan_low_mtu);
        let end = MTU_PROBE_STEPS.partition_point(|m| *m <= self.scan_high_mtu);
        let declared = self.scan_high_declared
            && self.scan_high_mtu > self.scan_low_mtu
            && !MTU_PROBE_STEPS[..end].contains(&self.scan_high_mtu);
        let count = end.saturating_sub(first) + usize::from(declared);
        if count == 0 {
            return None;
        }
        let pos = count / 2;
        if first + pos < end {
            Some(MTU_PROBE_STEPS[first + pos])
        } else {
            Some(self.scan_high_mtu)
        }
    }

    /// Ends the scan: the caller keeps the bounds for observability, and the
    /// re-check timer is armed only when the timestamp is known.
    fn finish_scan(&mut self, now_ms: u64) {
        self.scan_completed = true;
        self.scan_done_ms = now_ms;
        self.scan_target = 0;
        self.probe_tries = 0;
        self.scan_paused_silent = false;
        self.silent_paused_target = 0;
        self.prior_silent_fail = 0;
        if now_ms != 0 && self.scan_started {
            if self.data_mtu > self.scan_start_mtu {
                self.scan_zero_gain_streak = 0;
            } else {
                self.scan_zero_gain_streak = self.scan_zero_gain_streak.saturating_add(1);
            }
        }
        // A scan that measured the path reports its proven floor once, whereas a
        // peer-silence abort (`now_ms == 0`) or a scan that never rose above the
        // protocol minimum proves nothing.
        self.scan_report = now_ms != 0
            && self.scan_started
            && self.scan_low_mtu > SSU2_MIN_PACKET_SIZE;
    }

    /// The step `target` was proven unreachable, so the upper bound narrows.
    fn mark_step_unreachable(&mut self, target: usize, now_ms: u64) {
        self.ensure_scan();
        self.scan_target = 0;
        self.probe_tries = 0;
        self.scan_high_declared = false;
        if target > self.scan_low_mtu {
            self.scan_high_mtu = (target - 1).min(self.scan_high_mtu);
        }
        self.normalize_scan();
        if self.pick_scan_target().is_none() {
            self.finish_scan(now_ms);
        }
    }

    /// Builds and encrypts one dedicated MTU ping: a `DateTime` block when one is
    /// due, an `Ack` block and a `Padding` block, sized so that the IP packet on
    /// the wire is exactly `target_mtu` bytes and sent with
    /// [`crate::data_phase::SSU2_FLAG_IMMEDIATE_ACK_REQUESTED`].
    ///
    /// `now_ms` is the Unix time for the periodic `DateTime` block, while the
    /// scanner timestamps come from the monotonic clock, so a step of `SystemTime`
    /// cannot make an in-flight probe look expired.
    ///
    /// The ping carries no `I2npMessage`, because a lost or refused probe can never
    /// cost a message nor wait for an RTO.
    pub fn build_mtu_ping(
        &mut self,
        target_mtu: usize,
        now_ms: u64,
    ) -> Result<(u32, Vec<u8>), SpecError> {
        if self.state != SpecState::Established {
            return Err(SpecError::NotEstablished);
        }
        let target = crate::wire::clamp_mtu(target_mtu);
        let target_payload = self.payload_for_mtu(target);
        // Room is left for the header of the Padding block, so that the datagram can
        // always be filled to exactly `target_payload`.
        let mut payload = self.build_payload_with_ack_bounded(now_ms, &[], target_payload - 3);
        let short = target_payload.saturating_sub(payload.len());
        if short >= 3 {
            payload.push(BlockType::Padding as u8);
            payload.extend_from_slice(&((short - 3) as u16).to_be_bytes());
            payload.resize(payload.len() + short - 3, 0);
        }
        let datetime_due = self.datetime_due();
        let ticket = self.reserve_data_send()?;
        if datetime_due {
            self.note_datetime_sent(ticket.packet_num);
        }
        self.ensure_scan();
        self.scan_started = true;
        self.scan_target = target;
        let now_mono_ms = crate::transport::monotonic_ms();
        self.inflight_probe = Some((ticket.packet_num, target, now_mono_ms));
        self.next_probe_ms = now_mono_ms.saturating_add(MTU_PING_STEP_INTERVAL_MS);
        Ok((
            ticket.packet_num,
            encrypt_reserved_data(
                &ticket,
                crate::data_phase::SSU2_FLAG_IMMEDIATE_ACK_REQUESTED,
                &payload,
            ),
        ))
    }

    /// The in-flight probe as `(packet number, target MTU)`, if one exists.
    pub fn inflight_probe(&self) -> Option<(u32, usize)> {
        self.inflight_probe.map(|(pkt, target, _)| (pkt, target))
    }

    /// The in-flight ping, recorded as
    /// `(packet number, target MTU, sent at monotonic ms)`.
    pub fn inflight_ping(&self) -> Option<(u32, usize, u64)> {
        self.inflight_probe
    }

    /// When the next MTU ping may go out, on the monotonic clock in milliseconds,
    /// with `0` meaning the timer is not armed.
    pub fn next_probe_ms(&self) -> u64 {
        self.next_probe_ms
    }

    /// Whether the scan has paused because the peer stopped answering; the next
    /// authenticated datagram from the peer resumes it.
    pub fn scan_paused_silent(&self) -> bool {
        self.scan_paused_silent
    }

    /// The scan bounds as `(proven floor, upper bound)`, with `(0, 0)` meaning the
    /// scan has not started.
    pub fn scan_bounds(&self) -> (usize, usize) {
        (self.scan_low_mtu, self.scan_high_mtu)
    }

    /// Takes the result of a finished MTU scan once, namely the proven floor, which
    /// is the largest datagram size this path carried. It returns `None` while the
    /// scan is still running, when the scan was aborted on peer silence, or after
    /// the result has already been reported.
    pub fn take_scan_sample(&mut self) -> Option<usize> {
        if !self.scan_report {
            return None;
        }
        self.scan_report = false;
        Some(self.scan_low_mtu)
    }

    /// A test hook returning the step the scan would probe now, without arming or
    /// consuming anything.
    #[cfg(test)]
    pub(crate) fn test_scan_target(&mut self) -> Option<usize> {
        if self.state != SpecState::Established || self.inflight_probe.is_some() {
            return None;
        }
        self.ensure_scan();
        self.normalize_scan();
        self.pick_scan_target()
    }

    /// A test hook that pretends the ping for `target_mtu` is in flight.
    #[cfg(test)]
    pub(crate) fn test_note_probe_sent(&mut self, pkt_num: u32, target_mtu: usize) {
        self.ensure_scan();
        self.scan_started = true;
        self.scan_target = target_mtu;
        self.inflight_probe = Some((pkt_num, target_mtu, 0));
    }

    /// Handles the acknowledgement of the ping datagram: the path has proved
    /// `target_mtu`, so it becomes the working MTU and the scan moves to the upper
    /// half. It returns the proven MTU when `pkt_num` was the ping.
    pub fn probe_acked(&mut self, pkt_num: u32, now_ms: u64) -> Option<usize> {
        let (probe, target, _) = self.inflight_probe?;
        if probe != pkt_num {
            return None;
        }
        self.inflight_probe = None;
        self.ensure_scan();
        self.probe_tries = 0;
        self.probe_silent = 0;
        self.silent_paused_target = 0;
        self.scan_target = 0;
        self.next_probe_ms = now_ms.saturating_add(MTU_PING_STEP_INTERVAL_MS);
        if target > self.scan_low_mtu {
            self.scan_low_mtu = target;
        }
        // The acknowledged ping proves that the path carried `target` outbound
        // (rule 2c).
        if target > self.proven_out_mtu {
            self.proven_out_mtu = target.min(self.large_mtu);
        }
        if target > self.data_mtu {
            self.data_mtu = target.min(self.large_mtu);
            self.total_mtu_increases = self.total_mtu_increases.saturating_add(1);
            self.refresh_payload();
        }
        if self.pick_scan_target().is_none() {
            self.finish_scan(now_ms);
        }
        Some(target)
    }

    /// Handles the timeout of the ping datagram: the same step is retried once and
    /// then treated as unreachable. The working MTU is never touched, since only
    /// the size the probe asked for failed.
    pub fn probe_lost(&mut self, pkt_num: u32, now_ms: u64) -> ProbeLoss {
        let Some((probe, target, _)) = self.inflight_probe else {
            return ProbeLoss::Ignored;
        };
        if probe != pkt_num {
            return ProbeLoss::Ignored;
        }
        self.inflight_probe = None;
        self.next_probe_ms = now_ms.saturating_add(MTU_PING_STEP_INTERVAL_MS);
        self.probe_tries = self.probe_tries.saturating_add(1);
        if self.probe_tries < MTU_PING_MAX_TRIES {
            return ProbeLoss::Retry;
        }
        self.mark_step_unreachable(target, now_ms);
        ProbeLoss::Unreachable(target)
    }

    /// The local kernel refused the ping with `EMSGSIZE`, so there is no retry and
    /// the step is proven unreachable at once.
    pub fn probe_refused(&mut self, pkt_num: u32, now_ms: u64) -> ProbeLoss {
        let Some((probe, target, _)) = self.inflight_probe else {
            return ProbeLoss::Ignored;
        };
        if probe != pkt_num {
            return ProbeLoss::Ignored;
        }
        self.inflight_probe = None;
        self.next_probe_ms = now_ms.saturating_add(MTU_PING_STEP_INTERVAL_MS);
        self.mark_step_unreachable(target, now_ms);
        ProbeLoss::Unreachable(target)
    }

    /// The ping timed out while the peer was silent. A dead or stalled peer proves
    /// nothing about the path, so on the first silent streak neither the step nor
    /// the ceiling moves, and the scan pauses until the peer is heard from again.
    /// If the peer later sends authenticated traffic (`note_peer_traffic`, which
    /// proves liveness) and then still never answers the exact same MTU step, that
    /// step is blackholed along the path or at the peer and is marked unreachable,
    /// so that idle peers at `data_mtu < ceiling` do not loop forever through
    /// `silent -> resume -> 3x probe -> silent`.
    pub fn ping_peer_silent(&mut self, pkt_num: u32, now_ms: u64) -> bool {
        let Some((probe, target, _)) = self.inflight_probe else {
            return false;
        };
        if probe != pkt_num {
            return false;
        }
        self.inflight_probe = None;
        self.next_probe_ms = now_ms.saturating_add(MTU_PING_STEP_INTERVAL_MS);
        self.probe_silent = self.probe_silent.saturating_add(1);
        // If this session has already proved that the peer answers smaller MTU pings
        // (`scan_low_mtu > 1280`), then a higher step timing out again means MTU loss
        // along the path or at the peer rather than a dead peer: it is marked
        // unreachable after `MTU_PING_MAX_TRIES` failures, or at once on a second
        // failure of the same step that had already failed before the smaller probe
        // succeeded.
        if self.scan_low_mtu > SSU2_MIN_PACKET_SIZE
            && (self.prior_silent_fail == target || self.probe_silent >= MTU_PING_MAX_TRIES)
        {
            self.probe_silent = 0;
            self.silent_paused_target = 0;
            if self.prior_silent_fail == target {
                self.prior_silent_fail = 0;
            }
            self.mark_step_unreachable(target, now_ms);
            return true;
        }
        if self.prior_silent_fail == 0 || target < self.prior_silent_fail {
            self.prior_silent_fail = target;
        }
        if self.silent_paused_target == target && self.probe_silent >= MTU_PING_MAX_TRIES {
            self.probe_silent = 0;
            self.silent_paused_target = 0;
            self.mark_step_unreachable(target, now_ms);
            return true;
        }
        if self.probe_silent >= MTU_PING_MAX_SILENT {
            // The scan pauses instead of ending, because a peer that has stopped
            // answering says nothing about the path, and a scan that ended could
            // never restart on this session. `note_peer_traffic` resumes it once
            // the peer is heard from again, and no result is reported in the
            // meantime.
            self.scan_paused_silent = true;
            self.silent_paused_target = target;
            self.reprobe_ticket = false;
            self.scan_target = 0;
            self.probe_tries = 0;
            self.scan_report = false;
        }
        true
    }

    /// A valid authenticated datagram has arrived from the peer, so the silence
    /// streak is cleared, if the scan paused on peer silence, the scan resumes one
    /// initial delay from now.
    pub fn note_peer_traffic(&mut self, now_mono_ms: u64) {
        self.probe_silent = 0;
        if self.scan_paused_silent {
            self.scan_paused_silent = false;
            self.next_probe_ms = now_mono_ms.saturating_add(MTU_PING_INITIAL_DELAY_MS);
        }
    }

    /// Whether the peer address is IPv6, which affects the IP header counted in the
    /// budget.
    pub fn ipv6(&self) -> bool {
        self.peer_addr.map(|a| a.is_ipv6()).unwrap_or(false)
    }

    /// The plaintext payload budget for an arbitrary path MTU of this session's
    /// address family.
    pub fn payload_for_mtu(&self, mtu: usize) -> usize {
        crate::wire::data_payload_for_mtu(mtu, self.ipv6())
    }

    /// Narrows the ceiling from a fact about the route (PMTU cache): an earlier
    /// session to this peer proved that the path carries no more, so the ramp and
    /// the scan must not exceed it.
    pub fn cap_ceiling(&mut self, cap: usize) {
        let cap = crate::wire::clamp_mtu(cap);
        self.route_ceiling_cap = Some(self.route_ceiling_cap.map_or(cap, |cur| cur.min(cap)));
        self.recompute_ceiling();
    }

    /// Starts the data MTU from a cached value confirmed earlier (PMTU cache). The
    /// entry is an outbound proof from an earlier session, so it raises
    /// [`Self::proven_out_mtu`], and the working MTU may start there.
    pub fn note_cached_pmtu(&mut self, mtu: usize) {
        let mtu = crate::wire::clamp_mtu(mtu);
        if mtu > self.proven_out_mtu {
            self.proven_out_mtu = mtu.min(self.large_mtu);
        }
        self.recompute_ceiling();
    }

    /// The datagram size of a stored payload, SSU2 framing plus the IP and UDP
    /// headers, which is the unit `adjust_mtu` compares against the MTU.
    pub fn datagram_size(&self, payload_len: usize) -> usize {
        payload_len + self.ip_udp_overhead() + crate::wire::SSU2_DATA_OVERHEAD
    }

    /// A test hook that forces the current data-path MTU, together with the derived
    /// payload budget, without waiting for the acknowledgement ramp or a loss
    /// event; the binary scan restarts from the forced value.
    #[cfg(test)]
    pub(crate) fn test_set_data_mtu(&mut self, mtu: usize) {
        self.data_mtu = crate::wire::clamp_mtu(mtu).min(self.large_mtu);
        self.refresh_payload();
        self.scan_origin_mtu = 0;
        self.scan_low_mtu = 0;
        self.scan_high_mtu = 0;
        self.scan_target = 0;
        self.scan_high_declared = false;
        self.scan_started = false;
        self.scan_completed = false;
        self.scan_done_ms = 0;
        self.scan_start_mtu = self.data_mtu;
        self.scan_zero_gain_streak = 0;
        self.scan_report = false;
        self.probe_tries = 0;
        self.probe_silent = 0;
        self.scan_paused_silent = false;
        self.silent_paused_target = 0;
        self.prior_silent_fail = 0;
        self.inflight_probe = None;
        self.next_probe_ms = 0;
    }

    /// A test hook that makes this session an established data-path peer for which
    /// the maintenance tick can build MTU pings.
    #[cfg(test)]
    pub(crate) fn test_make_established(&mut self, addr: SocketAddr) {
        self.set_peer_addr(addr);
        self.set_path_mtu(crate::wire::SSU2_MAX_PACKET_SIZE);
        self.state = SpecState::Established;
        self.send_material = Some(std::sync::Arc::new(SendMaterial::new(&[0x5A; 64])));
        self.peer_intro = Some([0x66; 32]);
        self.peer_conn_id = Some(0x1234);
        self.test_set_data_mtu(SSU2_MIN_PACKET_SIZE);
    }

    /// A test hook that arms the scan so the next [`Self::next_mtu_ping_target`]
    /// call returns a step at once.
    #[cfg(test)]
    pub(crate) fn test_force_probe_due(&mut self) {
        self.ensure_scan();
        self.next_probe_ms = 1;
    }

    /// On the initiator, asks for an introducer relay tag to be carried in the next
    /// `SessionRequest` as a RelayTagRequest block.
    pub fn set_relay_tag_request(&mut self) {
        if let Some(h) = self.handshake_i.as_mut() {
            h.set_relay_tag_request();
        }
    }

    /// On the responder, the introducer relay tag to issue when the peer requests
    /// one.
    pub fn set_relay_tag(&mut self, tag: u32) {
        self.own_relay_tag = Some(tag);
    }

    /// On the responder, advertises the Next Token in the first data-phase
    /// datagram, as `(expires_secs, token)`, because spec section 4.4 keeps the
    /// block out of `SessionCreated`.
    pub fn set_new_token(&mut self, expires_secs: u32, token: u64) {
        self.new_token = Some((expires_secs, token));
    }

    /// On the initiator, takes the NewToken advertised by the peer, once.
    pub fn take_received_new_token(&mut self) -> Option<(u64, u32)> {
        self.received_new_token.take()
    }

    /// Sends a PathChallenge, which the transport uses when data arrives from a new
    /// endpoint on an established session.
    ///
    /// The datagram also carries an `Address` block naming the endpoint under
    /// challenge (spec section 5.4), so the peer learns which of its addresses is
    /// being validated.
    pub fn send_path_challenge(
        &mut self,
        data: [u8; 8],
        now_ms: u64,
        remote: SocketAddr,
    ) -> Result<Vec<u8>, SpecError> {
        let mut blocks = path_challenge_block(&data).to_vec();
        let address = address_data(remote);
        blocks.push(BlockType::Address as u8);
        blocks.extend_from_slice(&(address.len() as u16).to_be_bytes());
        blocks.extend_from_slice(&address);
        self.send_payload_with_ack(now_ms, &blocks)
    }

    /// Takes a PathResponse received for our challenge, once.
    pub fn take_path_response(&mut self) -> Option<[u8; 8]> {
        self.received_path_response.take()
    }

    /// The next RouterInfo block received in the data phase, if any.
    pub fn poll_router_info(&mut self) -> Option<Vec<u8>> {
        self.received_router_infos.pop_front()
    }

    /// True for sessions we dialed ourselves, in the initiator role.
    pub fn is_initiator(&self) -> bool {
        matches!(self.role, Role::Initiator)
    }

    /// Queues a sequence of payload blocks for the data phase, to be flushed by the
    /// transport once the session is established.
    pub fn queue_payload(&mut self, blocks: Vec<u8>) {
        self.send_queue.push_back(blocks);
    }

    /// Decodes a reassembled I2NP frame once, at the point where fragment assembly
    /// completes.
    fn push_reassembled(&mut self, msg_id: u32, frame: Vec<u8>) {
        match i2p_i2np::msg::I2npMessage::decode_ntcp2(&frame) {
            Ok((msg, _mid, exp)) => self.received_frames.push_back(ReceivedI2np { msg_id, msg, exp }),
            Err(e) => tracing::debug!(?e, "spec ssu2 skip undecodable reassembled frame"),
        }
    }

    pub fn poll_received(&mut self) -> Option<ReceivedI2np> {
        self.received_frames.pop_front()
    }

    /// A test and loopback helper that leaves the next received message re-framed
    /// in the `NTCP2` short frame it once stored, so the session-level integration
    /// tests keep comparing byte-exact payloads.
    #[doc(hidden)]
    pub fn poll_received_frame(&mut self) -> Option<(u32, Vec<u8>)> {
        let r = self.received_frames.pop_front()?;
        let frame = r.msg.encode_ntcp2(r.msg_id, r.exp);
        Some((r.msg_id, frame))
    }

    /// Returns `true` when `msg_id` is new, meaning that the message should be
    /// delivered, and rejects duplicate IDs by dropping the message as the
    /// reference rule does.
    ///
    /// The periodic cleanup of the map is applied lazily on every check:
    /// - the whole map is cleared when it exceeds
    ///   [`SSU2_MAX_NUM_RECEIVED_I2NP_MSGIDS`] entries, or when more than
    ///   [`SSU2_DECAY_INTERVAL`] seconds have passed since the previous check
    ///   (the reference rule keys the decay on the session activity timestamp,
    ///   which for message traffic gives an identical result);
    /// - otherwise entries older than
    ///   [`SSU2_RECEIVED_I2NP_MSGIDS_CLEANUP_TIMEOUT`] seconds are pruned.
    ///
    /// The stored timestamp is the *first* sighting, as when inserting into an
    /// ordered map without overwriting an existing key: duplicates never extend an
    /// entry's lifetime.
    pub fn accept_i2np_msg_id(&mut self, msg_id: u32, now_s: u64) -> bool {
        if self.received_i2np_msg_ids.len() > SSU2_MAX_NUM_RECEIVED_I2NP_MSGIDS
            || now_s > self.last_i2np_dedup_s.saturating_add(SSU2_DECAY_INTERVAL)
        {
            self.received_i2np_msg_ids.clear();
        } else {
            self.received_i2np_msg_ids.retain(|_, ts| {
                now_s <= ts.saturating_add(SSU2_RECEIVED_I2NP_MSGIDS_CLEANUP_TIMEOUT)
            });
        }
        self.last_i2np_dedup_s = now_s;
        if let std::collections::hash_map::Entry::Vacant(e) =
            self.received_i2np_msg_ids.entry(msg_id)
        {
            e.insert(now_s);
            true
        } else {
            false
        }
    }

    /// The next received PeerTest block, if any.
    pub fn poll_peer_test(&mut self) -> Option<PeerTestEvent> {
        self.received_peer_tests.pop_front()
    }

    /// True once and then cleared when a processed data payload carried content
    /// blocks that deserve a prompt ACK: the reference rule acknowledges data at
    /// once, whereas an acknowledgement-only datagram must not trigger an
    /// acknowledgement in return, or two peers would acknowledge each other
    /// forever.
    pub fn take_content_received(&mut self) -> bool {
        std::mem::take(&mut self.content_received)
    }

    /// Takes and clears whether the last processed datagram was a `Data` packet
    /// that passed AEAD and was not a replay.
    ///
    /// Path validation, MTU and congestion updates, and QuickAck reflection are all
    /// gated on this (spec): a forged or replayed datagram with a valid connID must
    /// never move the path state or make us answer an address chosen by an
    /// attacker.
    pub fn take_valid_data(&mut self) -> bool {
        std::mem::take(&mut self.valid_data)
    }

    /// Records that an authenticated, non-replayed Data packet arrived from `addr`,
    /// which is path-validation evidence under spec section 5.4.
    pub fn note_valid_data_from(&mut self, addr: SocketAddr) {
        self.last_valid_data = Some((addr, tokio::time::Instant::now()));
    }

    /// The endpoint and time of the last authenticated, non-replayed Data packet.
    pub fn last_valid_data(&self) -> Option<(SocketAddr, tokio::time::Instant)> {
        self.last_valid_data
    }

    /// The packet number of the last data packet sent, kept for RTO tracking.
    pub fn last_data_packet_num(&self) -> Option<u32> {
        self.last_data_packet_num
    }

    /// Drains the ranges of packet numbers acknowledged since the previous call,
    /// for RTO tracking.
    pub fn take_recent_acks(&mut self) -> Vec<AckRange> {
        self.recent_acks.drain(..).collect()
    }

    /// True once and then cleared when the last accepted data packet asked for an
    /// immediate acknowledgement (spec section 5.1,
    /// `SSU2_FLAG_IMMEDIATE_ACK_REQUESTED`).
    pub fn take_immediate_ack_request(&mut self) -> bool {
        std::mem::take(&mut self.immediate_ack_requested)
    }

    /// The total number of packet numbers acknowledged by the peer, kept for
    /// diagnostics.
    pub fn acked_packet_count(&self) -> usize {
        self.acked_ranges
            .iter()
            .map(|r| r.len() as usize)
            .fold(0usize, |a, b| a.saturating_add(b))
    }

    /// Enables the ML-KEM-768 hybrid handshake, version 4 of the ssu2-hybrid
    /// specification. `path_mtu` is our configured MTU for the peer's address
    /// family, with `is_ipv6` selecting the threshold: the initiator applies the
    /// 1318 or 1338 gate before calling, and the responder answers a version-4
    /// request with a Retry carrying [`TERMINATION_REASON_VERSION`] when the path
    /// is too small.
    pub fn enable_pq768(&mut self, path_mtu: usize, is_ipv6: bool) {
        self.pq_hybrid = true;
        if let Some(h) = self.handshake_i.as_mut() {
            if let Some(bhash) = self.peer_ident_hash {
                h.set_pq768(bhash);
            }
        }
        if let Some(h) = self.handshake_r.as_mut() {
            // On the responder this enables post-quantum acceptance, since versions 3 and
            // 4 both arrive with their own version byte; the MTU minimum applies to
            // version 4 alone, which `set_pq768` records.
            h.set_pq768(self.own_ident_hash, path_mtu, is_ipv6);
        }
    }

    /// Enables the ML-KEM-512 hybrid handshake, version 3: the initiator sends it
    /// in the `SessionRequest`, and the responder accepts it from incoming
    /// requests. It carries no MTU minimum, since the gate applies to version 4
    /// alone.
    pub fn enable_pq512(&mut self, path_mtu: usize, is_ipv6: bool) {
        self.pq_hybrid = true;
        if let Some(h) = self.handshake_i.as_mut() {
            if let Some(bhash) = self.peer_ident_hash {
                h.set_pq512(bhash);
            }
        }
        if let Some(h) = self.handshake_r.as_mut() {
            h.set_pq512(self.own_ident_hash, path_mtu, is_ipv6);
        }
    }

    /// The next received introducer relay block, if any.
    pub fn poll_relay(&mut self) -> Option<RelayEvent> {
        self.received_relay.pop_front()
    }

    /// On the initiator, builds the `SessionRequest`.
    #[allow(clippy::too_many_arguments)]
    pub fn start_request(
        &mut self,
        dest_conn_id: u64,
        packet_num: u32,
        token: u64,
        now_ms: u64,
        padding_zeros: usize,
    ) -> Result<Vec<u8>, SpecError> {
        if self.role != Role::Initiator {
            return Err(SpecError::WrongRole);
        }
        // The hybrid ML-KEM-768 request must fit the 1318 or 1338-byte MTU floor
        // that the responder checks, so it carries no random padding.
        let padding_zeros =
            padding_zeros.min(crate::handshake_spec::session_request_max_padding(self.version()));
        let x = self.x.clone().ok_or(SpecError::NotEstablished)?;
        let req = self
            .handshake_i
            .as_mut()
            .ok_or(SpecError::NotEstablished)?
            .build_session_request(x, dest_conn_id, packet_num, token, now_ms, padding_zeros)
            .map_err(SpecError::from)?;
        self.token = Some(token);
        self.dest_conn_id = Some(dest_conn_id);
        self.next_packet_num = packet_num + 1;
        self.state = SpecState::RequestSent;
        // The size is remembered for `note_request_delivered` (rule 2b).
        self.sent_request_ip_size = req.len() + self.ip_udp_overhead();
        Ok(req)
    }

    /// On the initiator, builds the `SessionConfirmed` once `SessionCreated` has
    /// been processed. On success the session moves to `ConfirmedSent` and reaches
    /// `Established` with the peer's first Ack.
    ///
    /// `ip_mtu_ceiling` is a **full IP packet size**, the unit that
    /// [`Self::data_mtu`] and [`Self::large_mtu`] use, and not a payload budget.
    /// The argument given to the builder is derived from it with the IP and UDP
    /// headers of this family and the SSU2 data framing, and every serialized
    /// fragment is then checked against the ceiling (the old call passed
    /// `mtu - 64`, a full-IP number, into a payload-sized slot, so a peer
    /// advertising 1280 received 1340-byte confirmations).
    pub fn build_session_confirmed(
        &mut self,
        ri: &[u8],
        now_ms: u64,
        ip_mtu_ceiling: usize,
        frag_jitter: usize,
    ) -> Result<Vec<Vec<u8>>, SpecError> {
        if self.role != Role::Initiator {
            return Err(SpecError::WrongRole);
        }
        let ipv6 = self.ipv6();
        // Until the path MTU is confirmed, handshake fragments stay at the protocol
        // minimum, because a confirmation sized to the local interface MTU is
        // dropped on any PPPoE, tunnel or VPN path. The RouterInfo is fragmented
        // instead, into at most 15 parts.
        let ceiling = crate::wire::clamp_mtu(
            ip_mtu_ceiling
                .min(self.large_mtu)
                .min(SSU2_MIN_PACKET_SIZE),
        );
        let frags = self
            .handshake_i
            .as_mut()
            .ok_or(SpecError::NotEstablished)?
            .build_session_confirmed(
                ri,
                now_ms,
                crate::wire::data_payload_for_mtu(ceiling, ipv6),
                frag_jitter,
            )
            .map_err(SpecError::from)?;
        // A defence in depth: the builder was given a payload budget, yet only the
        // serialized datagram reveals the true size, and on a path with a hard MTU
        // and no IP fragmentation an oversized confirmation stalls or fails the
        // handshake.
        let ip_udp = self.ip_udp_overhead();
        if frags.iter().any(|d| d.len() + ip_udp > ceiling) {
            return Err(SpecError::ConfirmTooLarge);
        }
        let (send, recv) = self
            .handshake_i
            .as_ref()
            .and_then(|h| h.data_phase_keys())
            .ok_or(SpecError::NotEstablished)?;
        // The AEAD objects are derived once per session (perf #2), and the key
        // blocks are kept only for the material, which is wiped on drop.
        self.send_material = Some(std::sync::Arc::new(SendMaterial::new(&send)));
        self.recv_material = Some(RecvMaterial::new(&recv));
        self.state = SpecState::ConfirmedSent;
        Ok(frags)
    }

    /// Feeds one wire datagram to the session and returns the datagrams to send
    /// back.
    ///
    /// The responder moves from SessionRequest to SessionCreated or Retry, then
    /// from a SessionConfirmed with its fragments buffered to the established
    /// state, and then dispatches Data. The initiator handles a SessionCreated, a
    /// Retry that draws a fresh request, or a Data packet.
    pub fn on_datagram(&mut self, datagram: &[u8], now_ms: u64) -> Result<Vec<Vec<u8>>, SpecError> {
        match self.role {
            Role::Responder => self.responder_on_datagram(datagram, now_ms),
            Role::Initiator => self.initiator_on_datagram(datagram, now_ms),
        }
    }

    /// Sends a data packet carrying a DateTime block, an Ack from the receive
    /// window, and the caller's blocks.
    pub fn send_payload_with_ack(
        &mut self,
        now_ms: u64,
        blocks: &[u8],
    ) -> Result<Vec<u8>, SpecError> {
        self.send_payload_with_ack_flags(now_ms, blocks, 0)
    }

    /// `send_payload_with_ack` with explicit header flags, where bit 0 asks the
    /// peer for an immediate acknowledgment.
    pub fn send_payload_with_ack_flags(
        &mut self,
        now_ms: u64,
        blocks: &[u8],
        flags: u8,
    ) -> Result<Vec<u8>, SpecError> {
        let datetime = self.datetime_due();
        let pn = self.next_data_packet_num;
        let payload = self.build_payload_with_ack(now_ms, blocks);
        let out = self.send_data_payload_flags(&payload, flags)?;
        if datetime {
            self.note_datetime_sent(pn);
        }
        Ok(out)
    }

    /// Returns `true` when this data packet will carry a DateTime block; the
    /// reference rule sends one at most every [`SSU2_SEND_DATETIME_NUM_PACKETS`]
    /// packets, gating on `m_SendPacketNum > m_LastDatetimeSentPacketNum + 256`.
    pub fn datetime_due(&self) -> bool {
        self.next_data_packet_num > self.last_datetime_sent_pn + SSU2_SEND_DATETIME_NUM_PACKETS
    }

    /// The number of bytes that the mandatory header, a `DateTime` when one is due
    /// plus the largest Ack that fits, will occupy within a payload budget of
    /// `max_payload`.
    ///
    /// The old code assumed `7 + 8` for every datagram, yet an Ack block with
    /// `SSU2_MAX_NUM_ACK_RANGES` ranges, which is 32, takes 72 bytes; under loss
    /// the full datagrams then overshot `data_mtu` by up to 64 bytes and fed the
    /// drop spiral they were meant to avoid.
    pub fn header_overhead_for_budget(&self, max_payload: usize) -> usize {
        let dt = if self.datetime_due() {
            DATETIME_BLOCK_LEN
        } else {
            0
        };
        let ack = ack_from_window(&self.recv_window, self.first_data_seen);
        let ack_len = ACK_BLOCK_HEADER_LEN + ack.ranges.len() * ACK_RANGE_LEN;
        let available = max_payload.saturating_sub(dt);
        dt + ack_len.min(available.max(ACK_BLOCK_HEADER_LEN))
    }

    /// Builds the plaintext payload for a data packet: the periodic DateTime, an
    /// Ack from the receive window, and the caller's blocks. It is exposed so that
    /// the transport can store the payload for verbatim resends, which reuse the
    /// stored payload unchanged.
    ///
    /// Building does **not** advance `last_datetime_sent_pn`, because the same
    /// signal is also used to a resend, and an arrangement that is then discarded
    /// must not consume the periodic DateTime slot. The send path commits with
    /// [`Self::note_datetime_sent`] once the bytes really go out.
    pub fn build_payload_with_ack(&mut self, now_ms: u64, blocks: &[u8]) -> Vec<u8> {
        self.build_payload_with_ack_bounded(now_ms, blocks, usize::MAX)
    }

    /// Commits that the datagram with packet number `pn` carried a DateTime block.
    pub fn note_datetime_sent(&mut self, pn: u32) {
        self.last_datetime_sent_pn = pn;
    }

    /// A form of [`Self::build_payload_with_ack`] that never produces a payload
    /// larger than `max_payload`: the Ack block is truncated from its tail, the
    /// lowest and oldest ranges, while `ack_through` and `acnt` are kept with at
    /// least the 8-byte Ack header.
    ///
    /// A truncated Ack is protocol-safe: it acknowledges the newest packets, so
    /// the peer's RTO is content, and simply leaves the oldest gaps for a later,
    /// roomier datagram.
    pub fn build_payload_with_ack_bounded(
        &mut self,
        now_ms: u64,
        blocks: &[u8],
        max_payload: usize,
    ) -> Vec<u8> {
        let mut payload = Vec::with_capacity(7 + 8 + blocks.len());
        let mut header_len = 0usize;
        if self.datetime_due() {
            payload.extend_from_slice(&datetime_block(now_ms));
            header_len += DATETIME_BLOCK_LEN;
        }
        let mut ack = ack_from_window(&self.recv_window, self.first_data_seen);
        let budget = max_payload.saturating_sub(blocks.len());
        let mut ack_len = ACK_BLOCK_HEADER_LEN + ack.ranges.len() * ACK_RANGE_LEN;
        while ack_len > ACK_BLOCK_HEADER_LEN && header_len + ack_len > budget {
            ack.ranges.pop();
            ack_len -= ACK_RANGE_LEN;
        }
        payload.extend_from_slice(&ack_block(&ack));
        payload.extend_from_slice(blocks);
        payload
    }

    /// Sends an established data packet with an explicit payload.
    pub fn send_data_payload(&mut self, payload: &[u8]) -> Result<Vec<u8>, SpecError> {
        self.send_data_payload_flags(payload, 0)
    }

    /// `send_data_payload` with explicit header flags.
    pub fn send_data_payload_flags(
        &mut self,
        payload: &[u8],
        flags: u8,
    ) -> Result<Vec<u8>, SpecError> {
        let ticket = self.reserve_data_send()?;
        Ok(encrypt_reserved_data(&ticket, flags, payload))
    }

    /// Sends a Termination from the reserved packet-number tail, so that when the
    /// session runs out of numbers the graceful close can still go out.
    fn send_data_payload_tail(&mut self, payload: &[u8]) -> Result<Vec<u8>, SpecError> {
        let ticket = self.reserve_data_packet(true)?;
        Ok(encrypt_reserved_data(&ticket, 0, payload))
    }

    /// Reserves the outbound packet number and snapshots the data-phase keys
    /// without encrypting anything.
    ///
    /// The transport calls this under the engine lock and performs the AEAD in
    /// [`encrypt_reserved_data`] *after* releasing the lock, so that an encryption
    /// of roughly 1 KB with ChaCha20Poly1305 no longer serializes every other
    /// session's datagram handling. All shared state on which the ordering
    /// depends, the packet number and the session state, is still advanced under
    /// the lock.
    pub fn reserve_data_send(&mut self) -> Result<DataSendTicket, SpecError> {
        self.reserve_data_packet(false)
    }

    /// A form of [`Self::reserve_data_send`] that carries the packet-number guard.
    ///
    /// Spec section 3.5 caps a session at `2^32 - 1` packets: wrapping the counter
    /// would reuse an AEAD nonce under the same key, and a debug build would panic
    /// instead. Ordinary traffic stops 16 short of the limit so that the transport
    /// can still send a Termination, while the termination path itself passes
    /// `allow_exhaustion_tail = true`.
    fn reserve_data_packet(&mut self, allow_exhaustion_tail: bool) -> Result<DataSendTicket, SpecError> {
        // Closing sessions may still send, because a peer in `Closing` re-sends its
        // Termination; only states of the Idle, Closed or Retry flavour cannot.
        if !matches!(self.state, SpecState::Established | SpecState::Closing) {
            return Err(SpecError::NotEstablished);
        }
        let packet_num = self.next_data_packet_num;
        if !allow_exhaustion_tail && packet_num >= u32::MAX - 16 {
            return Err(SpecError::PacketNumberExhausted);
        }
        if packet_num == u32::MAX {
            return Err(SpecError::PacketNumberExhausted);
        }
        let material = self
            .send_material
            .clone()
            .ok_or(SpecError::NotEstablished)?;
        let peer_intro = self.peer_intro.ok_or(SpecError::NoPeerKeys)?;
        let dest_conn_id = self.peer_conn_id.ok_or(SpecError::NoPeerKeys)?;
        self.next_data_packet_num += 1;
        self.last_data_packet_num = Some(packet_num);
        Ok(DataSendTicket {
            dest_conn_id,
            packet_num,
            peer_intro,
            material,
        })
    }

    /// Sends a data packet carrying a Termination block.
    pub fn send_termination(&mut self, reason: u8) -> Result<Vec<u8>, SpecError> {
        if self.state == SpecState::Closed || self.state == SpecState::Closing {
            return Err(SpecError::NotEstablished);
        }
        let recv_num = self.recv_window.highest_received;
        let payload = termination_block(reason, recv_num).to_vec();
        let datagram = self.send_data_payload_tail(&payload)?;
        self.state = SpecState::Closing;
        self.closing_since = Some(tokio::time::Instant::now());
        // The termination reason field tracks the reason *we* asked for, and any later
        // termination request overwrites it, including the `TerminationReceived`
        // reply.
        self.last_termination_reason = Some(reason);
        Ok(datagram)
    }

    /// Re-sends our Termination while the session is already `Closing`, with the
    /// reason `IdleTimeout`, so that a half-closed peer stops retrying.
    pub fn resend_termination(&mut self, reason: u8) -> Result<Vec<u8>, SpecError> {
        let recv_num = self.recv_window.highest_received;
        let payload = termination_block(reason, recv_num).to_vec();
        self.last_termination_reason = Some(reason);
        self.send_data_payload_tail(&payload)
    }

    /// The peer, having received our `TimeOut` Termination while `Closing`, has
    /// confirmed the close with its own `TerminationReceived` and reason 1.
    pub fn closing_confirmed(&self) -> bool {
        self.closing_confirmed
    }

    /// The endpoint that a peer saw us from, taken from a data-phase Address block
    /// and drained by the transport.
    pub fn take_received_address(&mut self) -> Option<SocketAddr> {
        self.received_address.take()
    }

    /// Cleans up incomplete fragment assemblies, and is called from the transport's
    /// periodic tick, because the assembler belongs to the session while the
    /// transport owns the sessions.
    pub fn cleanup_incomplete_messages(&mut self, now_ms: u64, timeout_ms: u64) {
        self.assembler.cleanup(now_ms, timeout_ms);
    }

    /// The number of incomplete fragment assemblies in flight, kept as a transport
    /// diagnostic.
    pub fn incomplete_message_count(&self) -> usize {
        self.assembler.pending_count()
    }

    /// Sends the QuickAck right after the responder establishes: an
    /// acknowledgement-only datagram that lets the initiator leave
    /// `SessionConfirmedSent` without waiting for our first keepalive.
    ///
    /// This first data-phase datagram is also where the Next Token promised for our
    /// next session travels (spec: `SessionCreated` carries no token block).
    pub fn send_quick_ack(&mut self, now_ms: u64) -> Result<Vec<u8>, SpecError> {
        let mut blocks = Vec::new();
        if let Some((expires_secs, token)) = self.new_token.take() {
            blocks.extend_from_slice(&new_token_block(expires_secs, token));
        }
        self.send_payload_with_ack(now_ms, &blocks)
    }

    // The two roles part ways here: the responder answers an arriving request,
    // while the initiator waits for an answer of its own.

    fn responder_on_datagram(
        &mut self,
        datagram: &[u8],
        now_ms: u64,
    ) -> Result<Vec<Vec<u8>>, SpecError> {
        match self.state {
            SpecState::Idle => {
                let peer_conn = self
                    .handshake_r
                    .as_ref()
                    .and_then(|h| h.peer_conn_id_from_request(datagram))
                    .ok_or(SpecError::Handshake(HandshakeError::TooShort))?;
                let result = self
                    .handshake_r
                    .as_mut()
                    .unwrap()
                    .process_session_request(datagram, |t| self.issued_token == Some(t));
                match result {
                    Ok(parsed) => {
                        // A clock skew beyond 60 s terminates the handshake: Bob
                        // answers with a Retry carrying the clock-skew reason and
                        // never admits the session.
                        let now_secs = (now_ms / 1000) as u32;
                        if parsed.now_secs != 0 && clock_skew_exceeded(parsed.now_secs, now_secs) {
                            self.last_termination_reason = Some(TERMINATION_REASON_CLOCK_SKEW);
                            let retry = build_retry(
                                &self.own_intro,
                                self.source_conn_id,
                                peer_conn,
                                self.next_packet_num,
                                request_header_version(datagram, &self.own_intro)
                                    .unwrap_or(crate::handshake_spec::SSU2_VERSION_CLASSIC),
                                now_ms,
                                self.peer_addr.ok_or(SpecError::NoPeerAddress)?,
                                Some(TERMINATION_REASON_CLOCK_SKEW),
                                // A Retry carries no token unless its reason is the normal one.
                                None,
                                37,
                            );
                            self.next_packet_num += 1;
                            self.state = SpecState::Closing;
                            return Ok(vec![retry]);
                        }
                        self.peer_conn_id = Some(parsed.source_conn_id);
                        self.token = Some(parsed.token);
                        self.peer_relay_tag_request = parsed.relay_tag_request;
                        // The size of the `SessionRequest` itself is the peer's
                        // path-MTU probe: `_mtu = max(MIN_MTU, len + IP+UDP)`,
                        // with the ML-KEM-768 floor for version 4, whose request
                        // is already that large. `process_session_request` has
                        // verified the AEAD, so the size is authenticated.
                        self.note_handshake_mtu(datagram.len(), request_header_version(
                            datagram,
                            &self.own_intro,
                        ));
                        if parsed.relay_tag_request {
                            if let Some(tag) = self.own_relay_tag {
                                self.handshake_r.as_mut().unwrap().set_relay_tag(tag);
                                self.relay_tag = Some(tag);
                            }
                        }
                        // A compact tail for ML-KEM-768 keeps the hybrid
                        // `SessionCreated` within a 1280-byte IPv6 packet,
                        // whereas a 61-byte pad would grow it to roughly 1331
                        // bytes and every such response would be dropped with
                        // `EMSGSIZE`.
                        let padding_zeros = session_created_padding(self.version());
                        let created = self
                            .handshake_r
                            .as_mut()
                            .unwrap()
                            .build_session_created(
                                self.y.clone().unwrap(),
                                self.next_packet_num,
                                now_ms,
                                self.peer_addr.ok_or(SpecError::NoPeerAddress)?,
                                padding_zeros,
                            )
                            .map_err(SpecError::from)?;
                        self.next_packet_num += 1;
                        self.state = SpecState::CreatedSent;
                        Ok(vec![created])
                    }
                    Err(HandshakeError::TokenRejected) => {
                        // The request is answered with a Retry carrying the accepted token.
                        let retry = build_retry(
                            &self.own_intro,
                            self.source_conn_id,
                            peer_conn,
                            self.next_packet_num,
                            request_header_version(datagram, &self.own_intro)
                                .unwrap_or(crate::handshake_spec::SSU2_VERSION_CLASSIC),
                            now_ms,
                            self.peer_addr.ok_or(SpecError::NoPeerAddress)?,
                            None,
                            self.issued_token,
                            37,
                        );
                        self.next_packet_num += 1;
                        Ok(vec![retry])
                    }
                    Err(HandshakeError::VersionMtuTooSmall { version }) => {
                        // A post-quantum session was requested but our path MTU
                        // is too small, so the answer is a Retry carrying
                        // `TERMINATION_REASON_VERSION`, which lets Alice fall
                        // back to the classic handshake.
                        let retry = build_retry(
                            &self.own_intro,
                            self.source_conn_id,
                            peer_conn,
                            self.next_packet_num,
                            version,
                            now_ms,
                            self.peer_addr.ok_or(SpecError::NoPeerAddress)?,
                            Some(TERMINATION_REASON_VERSION),
                            // The token is zero unless the termination reason is `NormalClose`.
                            None,
                            37,
                        );
                        self.next_packet_num += 1;
                        Ok(vec![retry])
                    }
                    Err(e) => Err(SpecError::Handshake(e)),
                }
            }
            SpecState::CreatedSent => {
                // This is a `SessionConfirmed`, possibly fragmented. The fragment layout is
                // read from the still unauthenticated header only to buffer and order the
                // pieces, and MTU state is updated strictly after `finish_session_confirmed`
                // has verified the AEAD.
                let info = self
                    .handshake_r
                    .as_ref()
                    .and_then(|h| h.confirmed_fragment_info(datagram))
                    .ok_or(SpecError::Handshake(HandshakeError::TooShort))?;
                let (idx, total) = info;
                let version = self.handshake_r.as_ref().map(|h| h.version());
                if total > 1 {
                    // A repeated fragment is tolerated: any buffered copy of this index is dropped
                    // instead of failing the whole reassembly.
                    let hr = self.handshake_r.as_ref().unwrap();
                    self.pending_confirmed.retain(|f| {
                        hr.confirmed_fragment_info(f)
                            .map(|(i, _)| i != idx)
                            .unwrap_or(true)
                    });
                    if self.pending_confirmed.len() + 1 < total as usize {
                        self.pending_confirmed.push(datagram.to_vec());
                        return Ok(Vec::new());
                    }
                    self.pending_confirmed.push(datagram.to_vec());
                    // The fragments are ordered by index, with fragment 0 first.
                    let mut frags: Vec<Vec<u8>> = std::mem::take(&mut self.pending_confirmed);
                    frags.sort_by_key(|f| {
                        self.handshake_r
                            .as_ref()
                            .and_then(|h| h.confirmed_fragment_info(f))
                            .map(|(idx, _)| idx)
                            .unwrap_or(0)
                    });
                    let first_len = frags.first().map(|f| f.len()).unwrap_or(0);
                    let refs: Vec<&[u8]> = frags.iter().map(|v| v.as_slice()).collect();
                    self.finish_session_confirmed(&refs, now_ms)?;
                    // The datagram is now authenticated: every fragment length is proved, and the
                    // first fragment shows the peer's fragmentation budget.
                    for f in &frags {
                        self.note_handshake_mtu(f.len(), version);
                    }
                    self.note_confirmed_fragment_mtu(first_len, true);
                } else {
                    self.finish_session_confirmed(&[datagram], now_ms)?;
                    // A single authenticated packet proves a lower bound only, so it must not cap
                    // the ceiling, since the peer may simply have had little to say in this
                    // datagram.
                    self.note_handshake_mtu(datagram.len(), version);
                }
                // The responder sends the QuickAck right after it becomes established, so that
                // Alice leaves `SessionConfirmedSent` without waiting for a keepalive.
                let ack = self.send_quick_ack(now_ms)?;
                Ok(vec![ack])
            }
            SpecState::Established | SpecState::Closing => {
                self.process_data_datagram(datagram, now_ms)
            }
            _ => Err(SpecError::NotEstablished),
        }
    }

    fn initiator_on_datagram(
        &mut self,
        datagram: &[u8],
        now_ms: u64,
    ) -> Result<Vec<Vec<u8>>, SpecError> {
        match self.state {
            SpecState::RequestSent => {
                match self
                    .handshake_i
                    .as_mut()
                    .unwrap()
                    .process_session_created(datagram)
                {
                    Ok(sc) => {
                        // The handshake continues, but the transport surfaces the skew as a router
                        // clock error.
                        if sc.now_secs != 0
                            && clock_skew_exceeded(sc.now_secs, (now_ms / 1000) as u32)
                        {
                            self.peer_clock_skew = true;
                        }
                        self.peer_conn_id = Some(sc.source_conn_id);
                        self.relay_tag = sc.relay_tag;
                        self.received_new_token = sc.new_token;
                        // SessionCreated is AEAD-authenticated with Bob's static key and
                        // carries the Address block reporting our external endpoint.
                        if let Some(addr) = sc.address {
                            self.received_address = Some(addr);
                        }
                        // An authenticated `SessionCreated` proves that our request
                        // reached the peer (rule 2b).
                        self.note_request_delivered();
                        self.state = SpecState::CreatedSent;
                        Ok(Vec::new()) // The caller builds the `SessionConfirmed` from here.
                    }
                    Err(handshake_err) => {
                        // The datagram may instead be a Retry.
                        let peer_intro = self.peer_intro.ok_or(SpecError::NoPeerKeys)?;
                        match crate::handshake_spec::parse_retry(&peer_intro, datagram) {
                            // A Retry for another connection ID is not ours, since
                            // spec section 4.4 requires the destination connID to
                            // match the one we sent, so it is dropped without touching
                            // the handshake.
                            Ok(info) if info.dest_conn_id != self.source_conn_id => Ok(Vec::new()),
                            // Bob has refused the hybrid version selected for this
                            // dial, his path MTU lying below the ML-KEM-768
                            // minimum. The handshake fails rather than silently
                            // re-requesting classic mode, because the version came
                            // from the peer's advertised capabilities and our
                            // thresholds, and a smaller path must not weaken the
                            // cryptography. The dialer sees `Closed` and falls back
                            // to another transport.
                            Ok(info)
                                if info.termination_reason == Some(TERMINATION_REASON_VERSION) =>
                            {
                                if info.now_secs != 0
                                    && clock_skew_exceeded(info.now_secs, (now_ms / 1000) as u32)
                                {
                                    self.peer_clock_skew = true;
                                }
                                self.state = SpecState::Closed;
                                Ok(Vec::new())
                            }
                            // At most one valid Retry belongs to a handshake: a second
                            // one with a different token must not restart the exchange,
                            // and a replayed identical one is answered by the
                            // pending-handshake retransmission of our request. `token`
                            // is `Some(0)` after a first request that carried none, so
                            // only a real, non-zero token counts as "already retried".
                            Ok(_) if self.retry_seen => Ok(Vec::new()),
                            Ok(info) if info.token != 0 => {
                                if info.now_secs != 0
                                    && clock_skew_exceeded(info.now_secs, (now_ms / 1000) as u32)
                                {
                                    self.peer_clock_skew = true;
                                }
                                self.token = Some(info.token);
                                self.retry_seen = true;
                                // Spec section 4.3 requires that ephemeral keys
                                // MUST never be reused. The pre-generated second
                                // key is spent here and immediately replaced, so a
                                // further `SessionRequest` after another Retry can
                                // never encrypt new plaintext under the old key at
                                // nonce 0.
                                let x = self.retry_x.take().unwrap_or_else(crate::transport::rand_secret_for_retry);
                                self.retry_x = Some(crate::transport::rand_secret_for_retry());
                                let dest = self.dest_conn_id.ok_or(SpecError::NoPeerKeys)?;
                                // The retried request obeys the same MTU floor as
                                // the first: the hybrid ML-KEM-768 handshake
                                // receives no random padding, or the rebuilt
                                // request would overshoot the 1318 or 1338-byte
                                // limit that the Retry was meant to recover.
                                let padding = crate::handshake_spec::session_request_max_padding(
                                    self.version(),
                                );
                                let req = self
                                    .handshake_i
                                    .as_mut()
                                    .unwrap()
                                    .build_session_request(
                                        x,
                                        dest,
                                        self.next_packet_num,
                                        info.token,
                                        now_ms,
                                        padding,
                                    )
                                    .map_err(SpecError::from)?;
                                self.next_packet_num += 1;
                                self.sent_request_ip_size =
                                    req.len() + self.ip_udp_overhead();
                                // The Retry itself was authenticated, so the request it
                                // answers reached the peer.
                                self.note_request_delivered();
                                Ok(vec![req])
                            }
                            _ => Err(SpecError::Handshake(handshake_err)),
                        }
                    }
                }
            }
            SpecState::CreatedSent => Err(SpecError::NotEstablished), // The session waits here for the caller to confirm.
            SpecState::ConfirmedSent => {
                // The first Ack from the peer proves that it processed our `SessionConfirmed`,
                // because the QuickAck is sent right after the responder establishes.
                let replies = self.process_data_datagram(datagram, now_ms)?;
                if self.received_ack_block {
                    self.received_ack_block = false;
                    self.state = SpecState::Established;
                    self.newly_established = true;
                }
                Ok(replies)
            }
            SpecState::Established | SpecState::Closing => {
                self.process_data_datagram(datagram, now_ms)
            }
            _ => Err(SpecError::NotEstablished),
        }
    }

    fn finish_session_confirmed(
        &mut self,
        fragments: &[&[u8]],
        now_ms: u64,
    ) -> Result<(), SpecError> {
        let confirmed: SessionConfirmed = self
            .handshake_r
            .as_mut()
            .unwrap()
            .process_session_confirmed(fragments)
            .map_err(SpecError::from)?;

        // The RouterInfo is validated here: its signature, its timestamp window and
        // the match of its `s` key.
        let ri = RouterInfo::deserialize(&confirmed.router_info)
            .map_err(|_| SpecError::RouterInfoInvalid("deserialize"))?;
        if !ri.verify_signature() {
            return Err(SpecError::RouterInfoInvalid("signature"));
        }
        if now_ms > ri.timestamp + RI_MAX_AGE_MS {
            return Err(SpecError::RouterInfoInvalid("too old"));
        }
        if now_ms + RI_MAX_FUTURE_MS < ri.timestamp {
            return Err(SpecError::RouterInfoInvalid("from future"));
        }
        // Peers below `NETDB_MIN_ALLOWED_VERSION`, which is 0.9.58, that are not
        // high-bandwidth are refused; an absent `router.version` counts as 0 and so
        // always falls below the minimum.
        if ri.version_tuple().unwrap_or((0, 0, 0)) < (0, 9, 58) && !ri.is_high_bandwidth() {
            return Err(SpecError::RouterInfoInvalid("version too old"));
        }
        // The SSU2 address is chosen according to the family of the endpoint; picking
        // the first address once rejected dual-address peers reached over the other
        // family as a host mismatch.
        let addr = select_ssu2_address(&ri, self.peer_addr)
            .ok_or(SpecError::RouterInfoInvalid("no SSU2 address"))?;
        let ident_hash = *ri.identity.ident_hash();
        let published_host = addr.host().and_then(|h| h.parse::<std::net::IpAddr>().ok());
        // The host is typed as an address when it is parsed: a non-IP host never
        // counts as a published address, so neither the host check nor the `s`-key
        // ban applies. The `published` flag records whether the address carried
        // such an IP host (parity).
        let published = published_host.is_some();
        // A published address that does not match the endpoint the peer actually
        // connected from rejects the handshake, and the router additionally marks the
        // peer duplicated when the received RouterInfo is stale (see
        // `SessionEvent::HostMismatch`). IPv6 temporary addresses are tolerated on
        // their first 8 bytes.
        if let (Some(pub_ip), Some(actual)) = (published_host, self.peer_addr) {
            let same = if actual.is_ipv6() && pub_ip.is_ipv6() {
                match (actual.ip(), pub_ip) {
                    (std::net::IpAddr::V6(a), std::net::IpAddr::V6(p)) => {
                        a.octets()[..8] == p.octets()[..8]
                    }
                    _ => false,
                }
            } else {
                actual.ip() == pub_ip
            };
            // There is no loopback exemption: every source is checked, and because
            // test harnesses publish loopback hosts, a matching endpoint still
            // passes the check.
            if !same {
                // The profile is marked as duplicated only when the received RouterInfo is
                // older than the NetDB copy, and since the NetDB lives in the router, the
                // event carries the timestamp instead.
                self.session_events.push_back(SessionEvent::HostMismatch {
                    peer: ident_hash,
                    ri_timestamp: ri.timestamp,
                });
                return Err(SpecError::RouterInfoInvalid("host mismatch"));
            }
        }
        let s_bytes = addr
            .ssu2_static_key()
            .ok_or(SpecError::RouterInfoInvalid("no s"))?;
        if s_bytes != *confirmed.s.as_bytes() {
            // A published static key that does not match the handshake key gets the
            // endpoint banned, whatever its source (parity: no loopback exemption).
            if published {
                if let Some(ep) = self.peer_addr {
                    self.session_events.push_back(SessionEvent::BanEndpoint(ep));
                }
            }
            return Err(SpecError::RouterInfoInvalid("s mismatch"));
        }
        let intro = addr
            .ssu2_intro_key()
            .ok_or(SpecError::RouterInfoInvalid("no i"))?;
        // The peer's advertised path MTU lowers this session's ceiling when the peer
        // published a smaller one, as the reference payload adjustment does with the
        // remote address `mtu`.
        if let Some(peer_mtu) = addr.ssu2_mtu() {
            self.set_peer_mtu(peer_mtu as usize);
        }

        let (send, recv) = self
            .handshake_r
            .as_ref()
            .and_then(|h| h.data_phase_keys())
            .ok_or(SpecError::NotEstablished)?;
        self.peer_static = Some(confirmed.s);
        self.peer_intro = Some(intro);
        self.peer_ident_hash = Some(ident_hash);
        // Both AEAD objects are derived here, once for the lifetime of the session
        // (perf #2), while the key blocks are retained only for the material that
        // is wiped when the session drops.
        self.send_material = Some(std::sync::Arc::new(SendMaterial::new(&send)));
        self.recv_material = Some(RecvMaterial::new(&recv));
        // The validated RouterInfo goes to the NetDB through the regular store path:
        // the transport drains `poll_router_info` and wraps it as a no-token
        // DatabaseStore.
        self.received_router_infos.push_back(confirmed.router_info);
        self.state = SpecState::Established;
        self.newly_established = true;
        // A peer that publishes `eRejectAll` in its `G` capabilities receives half of
        // the termination timeout, with `SSU2_CONNECT_TIMEOUT` as the floor.
        if ri.capabilities().contains('G') {
            self.termination_timeout_secs = Some(reject_all_termination_timeout_secs());
        }
        Ok(())
    }

    fn process_data_datagram(
        &mut self,
        datagram: &[u8],
        now_ms: u64,
    ) -> Result<Vec<Vec<u8>>, SpecError> {
        let material = self
            .recv_material
            .as_ref()
            .ok_or(SpecError::NotEstablished)?;
        let packet = match process_data_with_cipher(
            &material.cipher,
            self.source_conn_id,
            &material.mask_key,
            datagram,
        ) {
            Ok(p) => p,
            Err(DataPhaseError::WrongType { got }) => {
                // A message whose unmasked type is not Data on an established session is
                // treated as a retransmitted `SessionConfirmed`, the case of a QuickAck that
                // never arrived, and is answered with a fresh QuickAck instead of being
                // dropped. Batch J: these once vanished silently, so a single lost QuickAck
                // killed Alice's handshake when her connect timer expired.
                if self.state != SpecState::Established {
                    return Err(SpecError::Data(DataPhaseError::WrongType { got }));
                }
                let ack = self.send_quick_ack(now_ms)?;
                return Ok(vec![ack]);
            }
            Err(e) => return Err(e.into()),
        };
        // The immediate-ack flag is recorded even for duplicates, whereas the
        // payload, whether I2NP blocks, a Termination or fragments, is handled only
        // when the packet number is new, as the guard
        // `if (!packetNum || UpdateReceivePacketNum (packetNum))` directs before
        // `HandlePayload (...)`.
        let is_new = {
            // Packet 0 is the first data packet of the session and never enters
            // `recv_window`, which rejects 0, so it is tracked separately;
            // otherwise every replay of it looked new.
            if packet.packet_num == 0 {
                if self.first_data_seen {
                    false
                } else {
                    self.first_data_seen = true;
                    true
                }
            } else {
                self.recv_window.on_receive(packet.packet_num as u64)
            }
        };
        // An immediate-ack request forces a prompt ACK regardless of the datagram
        // content (`m_IsDataReceived = true`), yet only for a *fresh* packet, since
        // answering a replayed datagram would reflect an ACK to whatever address
        // the replay came.
        if !is_new {
            // A duplicate packet never has its content dispatched twice.
            return Ok(Vec::new());
        }
        self.valid_data = true;
        if packet.flags & crate::data_phase::SSU2_FLAG_IMMEDIATE_ACK_REQUESTED != 0 {
            self.content_received = true;
            self.immediate_ack_requested = true;
        }
        let mut term_reason = None;
        let mut skew = false;
        let mut reply = Vec::new();
        {
            struct Handler<'a> {
                session: &'a mut SpecSession,
                term_reason: &'a mut Option<u8>,
                /// The receive time of the datagram, which drives fragment assembly
                /// now that DateTime blocks arrive only periodically (parity).
                now_ms: u64,
            }
            impl PayloadHandler for Handler<'_> {
                fn on_datetime(&mut self, secs: u32) {
                    self.session.last_skew_check = Some(secs);
                }
                fn on_address(&mut self, addr: SocketAddr) {
                    // The peer reports the endpoint it sees us from in a 4 or 6-byte Address
                    // block, which the transport consumes for its NAT state.
                    self.session.received_address = Some(addr);
                }
                fn on_i2np(&mut self, msg: i2p_i2np::msg::I2npMessage, msg_id: u32, exp: u32) {
                    self.session.content_received = true;
                    // The decoded message is handed over directly, because
                    // re-framing it only to decode it again in the transport copied
                    // the whole payload twice for every datagram.
                    self.session.received_frames.push_back(ReceivedI2np {
                        msg_id,
                        msg,
                        exp,
                    });
                }
                fn on_first_fragment(&mut self, frame: &[u8]) {
                    self.session.content_received = true;
                    let now = self.now_ms;
                    if let Ok(Some((msg_id, full))) =
                        self.session.assembler.on_first_fragment(frame, now)
                    {
                        self.session.push_reassembled(msg_id, full);
                    }
                }
                fn on_follow_on_fragment(
                    &mut self,
                    frag: u8,
                    last: bool,
                    msg_id: u32,
                    data: &[u8],
                ) {
                    self.session.content_received = true;
                    let now = self.now_ms;
                    if let Ok(Some((msg_id, full))) = self
                        .session
                        .assembler
                        .on_follow_on_fragment(frag, last, msg_id, data, now)
                    {
                        self.session.push_reassembled(msg_id, full);
                    }
                }
                fn on_termination(&mut self, _num: u64, reason: u8) {
                    *self.term_reason = Some(reason);
                }
                fn on_ack(&mut self, ack: Ack) {
                    // Every acknowledgement from the peer sets this flag, which the initiator
                    // consumes in `ConfirmedSent`.
                    self.session.received_ack_block = true;
                    // The ranges are kept as they came off the wire: an Ack names
                    // up to 511 numbers, and expanding them for every datagram was
                    // the allocation that measured. The oldest ranges are dropped
                    // only when the *range* list grows past the bound, never while
                    // a matching entry may still be awaiting its RTO.
                    let ranges = ack_ranges(&ack);
                    for range in &ranges {
                        if self.session.recent_acks.len() >= MAX_RECENT_ACK_RANGES {
                            self.session.recent_acks.pop_front();
                        }
                        self.session.recent_acks.push_back(*range);
                    }
                    // A cumulative history kept for diagnostics, bounded by its range count.
                    if self.session.acked_ranges.len() + ranges.len() > MAX_ACKED_RANGES {
                        let excess = self.session.acked_ranges.len() + ranges.len() - MAX_ACKED_RANGES;
                        let drop = excess.min(self.session.acked_ranges.len());
                        self.session.acked_ranges.drain(..drop);
                    }
                    self.session.acked_ranges.extend(ranges);
                }
                fn on_peer_test(&mut self, event: &PeerTestEvent) {
                    self.session.content_received = true;
                    self.session.received_peer_tests.push_back(event.clone());
                }
                fn on_relay(&mut self, event: &RelayEvent) {
                    self.session.content_received = true;
                    self.session.received_relay.push_back(event.clone());
                }
                fn on_relay_tag_request(&mut self) {
                    // A peer asked for an introducer tag in the data phase; a request carried in
                    // the `SessionRequest` belongs to the handshake path instead.
                    if self.session.is_initiator() {
                        return;
                    }
                    let Some(tag) = self.session.own_relay_tag else {
                        return;
                    };
                    self.session.content_received = true;
                    self.session.relay_tag = Some(tag);
                    self.session.pending_relay_tag_reply = Some(tag);
                }
                fn on_relay_tag(&mut self, tag: u32) {
                    // The peer issued us a relay tag.
                    self.session.content_received = true;
                    self.session.relay_tag = Some(tag);
                }
                fn on_path_challenge(&mut self, data: &[u8; 8]) {
                    // A received PathChallenge is echoed back as a PathResponse.
                    self.session.content_received = true;
                    self.session.pending_path_response = Some(*data);
                }
                fn on_path_response(&mut self, data: &[u8; 8]) {
                    // The transport adopts the endpoint if this PathResponse matches its
                    // outstanding challenge.
                    self.session.content_received = true;
                    self.session.received_path_response = Some(*data);
                }
                fn on_new_token(&mut self, token: u64, expires_secs: u32) {
                    // A NewToken block from the peer updates the outgoing token.
                    self.session.received_new_token = Some((token, expires_secs));
                }
                fn on_router_info(&mut self, flag: u8, frag: u8, data: &[u8]) {
                    // A RouterInfo block goes to the NetDB insert without flooding; fragment
                    // reassembly of RouterInfo blocks is out of scope, since peers gzip the block
                    // instead when that helps.
                    if frag != 0 {
                        return;
                    }
                    self.session.content_received = true;
                    let ri = if flag & 0x02 != 0 {
                        // Decompressed RouterInfos are capped at
                        // `MAX_RI_BUFFER_SIZE` while inflating.
                        match crate::wire::gunzip_capped(data, 65_535) {
                            Ok(out) => out,
                            Err(_) => return,
                        }
                    } else {
                        data.to_vec()
                    };
                    self.session.received_router_infos.push_back(ri);
                }
            }
            let mut handler = Handler {
                session: self,
                term_reason: &mut term_reason,
                now_ms,
            };
            process_payload(&packet.plaintext, &mut handler)?;
            // The clock-skew check compares against the true "now".
            if let Some(secs) = handler.session.last_skew_check {
                if clock_skew_exceeded(secs, (now_ms / 1000) as u32) {
                    skew = true;
                }
            }
        }
        // A data-phase RelayTagRequest is answered with our tag; a request inside the
        // `SessionRequest` belongs to the handshake path instead.
        if let Some(tag) = self.pending_relay_tag_reply.take() {
            if let Ok(d) = self.send_payload_with_ack(now_ms, &relay_tag_block(tag)) {
                reply.push(d);
            }
        }
        // A PathChallenge is echoed back as a PathResponse.
        if let Some(data) = self.pending_path_response.take() {
            if let Ok(d) = self.send_payload_with_ack(now_ms, &path_response_block(&data)) {
                reply.push(d);
            }
        }
        if skew {
            // This is deliberately stricter than the reference snapshot: the reference
            // only records the termination reason as a clock skew at this point, whereas
            // we terminate at once. The stricter behaviour stays and is not a divergence
            // to "fix".
            self.last_termination_reason = Some(7);
            if self.state == SpecState::Established {
                reply.push(self.send_termination(7)?);
            }
        } else if let Some(reason) = term_reason {
            // The received termination reason is not copied into our stored reason: when
            // the session is `Established` we answer with `TerminationReceived`, whose own
            // termination request overwrites the stored field, while a Termination of
            // reason 1 arriving in `Closing` merely confirms the close.
            if self.state == SpecState::Established && reason != 1 {
                reply.push(self.send_termination(1)?);
            } else {
                self.state = SpecState::Closing;
                self.closing_since
                    .get_or_insert_with(tokio::time::Instant::now);
                self.closing_confirmed = true;
            }
        }
        // Any other datagram that arrives while `Closing` makes us re-send our
        // Termination with the reason `IdleTimeout`, so that a half-closed peer stops
        // retrying.
        if self.state == SpecState::Closing
            && !self.closing_confirmed
            && !skew
            && term_reason.is_none()
        {
            reply.push(self.resend_termination(crate::transport::TERMINATION_REASON_IDLE_TIMEOUT)?);
        }
        Ok(reply)
    }
}

#[cfg(test)]
mod tests;
