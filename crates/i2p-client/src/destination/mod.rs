//! The destination context gathers, for one local destination, everything
//! that must be remembered between the arrival of a packet and the answer it
//! calls for: the ECIES sessions, the assembly of garlic messages and the quiet
//! bookkeeping of leases.
//!
//! It is pure orchestration glue, free of I/O, between the crypto and session layer
//! and the router's tunnel transport:
//!
//! - [`DestinationContext::plan_outgoing`] turns payload blocks into one tunnel
//!   message, choosing a lease of the remote destination, wrapping the blocks in
//!   the ECIES session (creating a New Session when none exists and attaching our
//!   lease set so that a reply can find us), framing the ratchet message (`[size:4
//!   BE][NS/NSR/ES]`) and returning the gateway and tunnel id through which the
//!   router must deliver it while sending through one of *our* outbound tunnels
//!   towards the remote lease gateway. [`DestinationContext::begin_outgoing`] and
//!   [`DestinationContext::finish_outgoing`] divide that work so that the New
//!   Session key agreement happens outside the destination lock.
//! - [`DestinationContext::handle_incoming`] classifies an inbound I2NP
//!   Garlic payload delivered by the tunnel endpoint, decrypts the session
//!   message, extracts the garlic cloves and learns the peer's lease set from
//!   any DatabaseStore clove.
//!
//! Timers, retransmission and the tunnel and database plumbing live in the
//! router wiring, leaving this module deterministic and open to unit tests.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Result};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use i2p_core::destination::{ecies_encryption_key, LocalDestination};
use i2p_core::identity::CRYPTO_KEY_TYPE_ECIES_X25519_AEAD;
use i2p_core::lease_manager::{LeaseManager, PUBLISH_BEFORE_EXPIRY_SECS};
use i2p_core::ls2::{Lease2, LeaseSet2};
use i2p_crypto::ratchet_handshake::{RatchetPqVariant, StaticKeypair};
use i2p_crypto::ratchet_manager::{
    BuiltNewSession, IncomingKind, NewSessionDraft, SessionManager, WrapPlan,
    NSR_REPLY_TIMEOUT_SECS,
};
use i2p_crypto::ratchet_payload::PayloadBlock;
use i2p_i2np::garlic::{
    build_ecies_clove_body, parse_ecies_clove, unwrap_ratchet_message, wrap_ratchet_message,
    EciesDelivery, RouterGarlicClove,
};
use i2p_i2np::msg::{DatabaseStore, I2npMessageType, STORE_TYPE_STANDARD_LEASESET2};

use crate::cancel::SendCancel;

/// The default lifetime of a garlic clove is the I2NP default of 60 seconds,
/// a modest span after which the network prefers to forget.
pub const CLOVE_EXPIRATION_SECS: u32 = 60;

/// A lease must still have this much life left before `pick_lease` will choose
/// it; a tunnel with less is one whose gateway is already preparing to forget it,
/// so any message sent there would vanish without a trace.
pub const LEASE_MIN_REMAINING_SECS: u64 = 30;

/// A lease that has already carried a SYN-ACK must retain this much life before a
/// fresh selection will prefer it; the margin is longer than
/// [`LEASE_MIN_REMAINING_SECS`] because the preference would be worth nothing if
/// the tunnel died while the handshake was still in flight.
pub const CONFIRMED_LEASE_MIN_REMAINING_SECS: u64 = 45;

/// A cached remote lease set may draw this close to expiry before the router
/// asks the floodfills for a newer copy; without such a margin the set would be
/// kept until its final lease died, and every send in the last minutes of its
/// life would aim at tunnels that had already fallen silent, as the canary lines
/// `lease set state ... age_secs=592 expires=599` (seven seconds left) in
/// live154 and the `no valid lease` and `lease marked suspect` pattern in live21
/// attest. The refresh is requested while the old set is still usable, the
/// patient habit that the protocol convention prescribes.
pub const LEASESET_REFRESH_MARGIN_SECS: u64 = 90;

/// A destination's two refresh requests are kept at least this far apart,
/// because the refresh sits on the send path and a bulk transfer would otherwise
/// launch a lookup for every single message once its set entered the margin;
/// since the set remains flagged as "needs refresh" until a newer copy arrives,
/// one request per minute is both sufficient and quietly bounded.
pub const LEASESET_REFRESH_RETRY_SECS: u64 = 60;

/// A destination is considered recently used for this many seconds when the
/// proactive refresh of [`DestinationContext::hot_refresh_due`] is asked; a
/// browser that returns within the window still finds the lease set waiting in
/// the cache, as though the address had never been put away.
pub const LEASESET_HOT_WINDOW_SECS: u64 = 1_800;

/// Once a hot destination's set has aged this far, it is requested again; since
/// lease sets live roughly ten minutes, a four-minute cadence keeps a browsed site
/// permanently warm. Without it, the only refresh trigger would be our own send
/// path, inside the 90 s expiry margin, which by definition never runs while the
/// user is idle, leaving the measured complaint that the first request fails and
/// the refresh is instant.
pub const LEASESET_HOT_REFRESH_SECS: u64 = 240;

/// This is the hard cap on cached remote lease sets: a server destination caches
/// one entry for every client it has ever heard, each a parsed `LeaseSet2` with the
/// whole peer identity beside it, and nothing used to take them away, so an
/// attacker holding a session could push cloves for throwaway destinations and let
/// the map swell without end (the code comment once measured an increase of
/// `+30 MB/h`). When a new entry would carry the table past the cap, the oldest
/// least-recently-used one is dropped.
pub const MAX_REMOTE_LEASESETS: usize = 2_048;

/// The expired-entry sweep over the table bounded by [`MAX_REMOTE_LEASESETS`]
/// runs at this spacing; the send path already flushes the set of the destination
/// it is sending to, and this interval keeps the rest from lingering.
const REMOTE_LEASESET_SWEEP_SECS: u64 = 60;

/// This is the number of background lease-set walks one destination may run at once
/// for datagrams; a SAM or SOCKS client spraying datagrams at unknown destinations
/// used to spawn one 45-second task per message, and while per-destination
/// admission coalesced duplicates it never bounded the number of distinct targets.
/// A slot is held for the whole walk and returned by RAII, so a cancelled session
/// cannot leak it.
pub const MAX_CONCURRENT_DG_LOOKUPS: usize = 32;

/// This is how many distinct targets may have datagrams waiting for their lease set
/// at once; beyond it the payload is dropped as before, because the first packet to
/// a peer is worth holding while a broadcast to hundreds of unknown peers is not.
pub const MAX_PENDING_DATAGRAM_TARGETS: usize = 64;

/// At most this many datagrams are held for one unresolved target;
/// request and response protocols need the first packet rather than a stream of
/// them, and four is enough to cover a handshake.
pub const MAX_PENDING_DATAGRAMS_PER_TARGET: usize = 4;

/// This is the byte budget for datagrams held for one target, capping the
/// memory a single unresolved destination can pin while its lookup runs.
pub const MAX_PENDING_DATAGRAM_BYTES_PER_TARGET: usize = 32 * 1024;

/// A datagram may wait this long for its target's lease set; past this point the
/// lookup has either failed or stalled, and the fire-and-forget promise of the
/// datagram protocols would be broken by holding it any longer.
pub const PENDING_DATAGRAM_TTL_SECS: u64 = 15;

/// A single datagram held in patience until its destination's lease set resolves.
#[derive(Debug, Clone)]
pub struct PendingDatagram {
    /// The destination hash the sender addressed, which may name a meta lease set;
    /// before the clove leaves, it is retargeted from this hash to the concrete
    /// destination hash.
    pub addressed: [u8; 32],
    /// The sending destination's pool, so that the held send keeps the same routing
    /// context from which it was queued.
    pub pool: [u8; 32],
    /// The payload blocks of the original DataMessage clove, preserved exactly as
    /// they were handed over.
    pub blocks: Vec<PayloadBlock>,
    /// The second, on the Unix clock, at which the datagram was accepted for
    /// holding.
    pub queued_at_secs: u64,
    /// The encoded size of `blocks`, counted against the per-target byte budget.
    pub bytes: usize,
    /// The lifetime of the session, or of the SOCKS association, that issued the
    /// original send.
    pub cancel: SendCancel,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// A remote destination's verified lease set, together with the second at which
/// it was learned.
#[derive(Debug, Clone)]
pub struct RemoteDestination {
    pub ls2: LeaseSet2,
    pub received_at_secs: u64,
    /// A rotation cursor for fresh lease selections, after the manner of the
    /// established round-robin rule: every unpinned pick advances it, so the leases
    /// of a set are tried one per attempt instead of letting the same, possibly dead,
    /// tunnel absorb every retry, while a pinned pick ([`Self::pinned_lease`]) leaves
    /// the cursor where it stands.
    pub lease_cursor: usize,
    /// The tunnel id of the lease to which the most recent send went, so that a
    /// connect that never received a SYN-ACK can be attributed to it
    /// (`note_connect_failure`).
    pub last_picked: Option<u32>,
    /// The leases that produced no SYN-ACK, each with the second until which it is
    /// skipped; where a single retransmission per RTO would spend 27 s on three
    /// patient waits at the same dead lease before the picker explored elsewhere,
    /// remembering the failure turns that wait into an immediate move to the next
    /// lease.
    pub suspect_until: Vec<(u32, u64)>,
    /// The tunnel id of the pinned remote lease, the one the previous send used, so
    /// that one stream keeps one path much as a per-stream lease is meant to do.
    ///
    /// D that the picker rotated on every send, which could scatter the consecutive
    /// garlics of a single stream across tunnels with wildly different round-trip
    /// times, or across a dead one, while the streaming layer's RTO, window and RTT
    /// estimate all belong to the stream; the pin therefore holds a working lease
    /// until it is about to expire ([`LEASE_MIN_REMAINING_SECS`]), turns suspect
    /// ([`DestinationContext::note_connect_failure`]) or the stream itself asks for
    /// another (a duplicate or RTO retransmit,
    /// [`DestinationContext::rotate_remote_lease`]).
    pub pinned_lease: Option<u32>,
    /// The second at which the last refresh request for this set was made, with 0
    /// meaning never; the set is re-requested at most once per
    /// [`LEASESET_REFRESH_RETRY_SECS`] while it lies within
    /// [`LEASESET_REFRESH_MARGIN_SECS`] of expiry.
    pub refresh_requested_secs: u64,
    /// The tunnel ids of this set that have already carried a SYN-ACK back to us.
    ///
    /// A fresh selection used to regard a lease that had just proved itself exactly as
    /// it regarded an untested one, so a rotation could move a working stream onto a
    /// dead tunnel; the confirmed ids survive a lease-set refresh, filtered to those
    /// still present, and are dropped when the lease fails or the stream reports
    /// packet loss, while a fresh pick prefers them for as long as they keep
    /// [`CONFIRMED_LEASE_MIN_REMAINING_SECS`] of life.
    pub confirmed_leases: Vec<u32>,
    /// The last second at which this destination carried a send, with 0 meaning
    /// never.
    ///
    /// Since the refresh path runs only when *we* send, a destination visited, left
    /// alone for a few minutes and visited again is always cold on that second
    /// visit: its lease set has expired in the meantime, and the browser's first
    /// request must pay for a whole lookup, the behaviour measured on 2026-11-26 as
    /// the first request failing while the refresh is instant. Recency allows a
    /// maintenance task to keep recently used sets warm, as
    /// [`DestinationContext::hot_refresh_due`] describes.
    pub last_used_secs: u64,
    /// **Our** outbound tunnel pinned for this destination, keyed by the pair of
    /// source and target hashes.
    ///
    /// The protocol convention keeps one outbound tunnel for each destination pair and
    /// selects again only when that tunnel is no longer valid or its first hop has
    /// become backlogged, for the point is a *stable* path: the streaming layer's RTO
    /// and congestion window belong to the stream, and a stream whose messages hop
    /// between tunnels of wildly different latency, measured between 0.2 and 3.3 s
    /// across one pool, retransmits on the wrong timer and abandons handshakes it need
    /// not have abandoned; every abandoned handshake costs another connection, which
    /// is what the remote site counts.
    ///
    /// The pin is cleared on a send failure
    /// ([`DestinationContext::unpin_out_tunnel`]) so that a dead tunnel cannot hold a
    /// destination forever.
    pub out_tunnel: Option<u32>,
    /// The number of consecutive connections that died without a SYN-ACK, feeding
    /// the per-destination backoff below.
    connect_failures: u32,
    /// The Unix second before which no further stream is opened to this
    /// destination, and within which [`DestinationContext::blocked_secs`] reports the
    /// remaining wait.
    blocked_until_secs: u64,
    /// The Unix second of the last confirmed connect towards this destination, with
    /// 0 meaning never; a page that is loading *now* must not be cut short by one
    /// parallel SYN that failed, as [`DestinationContext::should_refuse_connect`]
    /// explains.
    last_success_secs: u64,
    /// The static keys that the cached set bound to this destination in
    /// [`DestinationContext::remote_by_static`]; a refresh drops these mappings and
    /// no others, sparing itself a scan of the whole reverse index.
    bound_static_keys: Vec<[u8; 32]>,
}

/// A prepared tunnel message, ready for the router to send on its way.
#[derive(Debug, Clone)]
pub struct OutgoingTunnelMessage {
    /// The router hash of the remote lease gateway that will carry the message
    /// onward.
    pub gateway: [u8; 32],
    /// The tunnel id within that gateway, which the message's first hop must
    /// name.
    pub tunnel_id: u32,
    /// The I2NP Garlic payload, a framed ratchet message, to be carried through
    /// the tunnel.
    pub garlic_payload: Vec<u8>,
}

/// What [`DestinationContext::begin_outgoing`] resolved while holding its lock.
///
/// A fresh New Session requires Elligator2 key generation together with X25519 (or
/// ML-KEM-768) agreement, millisecond-scale work that once ran beneath the
/// destination mutex and stalled every other flow of that destination; the router
/// now builds the [`OutgoingNewSession`] **without** the lock and applies it
/// through [`DestinationContext::finish_outgoing`].
pub enum OutgoingPlan {
    /// The message is already prepared, whether because a session exists, a New
    /// Session Reply is being kept alive or a retransmission is being framed.
    Ready(OutgoingTunnelMessage),
    /// A New Session whose key agreement waits to run outside the lock, like a
    /// letter prepared but not yet sealed.
    NewSession(OutgoingNewSession),
}

/// A New Session drafted under the lock and built beyond its reach.
pub struct OutgoingNewSession {
    dest: [u8; 32],
    enc_key: [u8; 32],
    gateway: [u8; 32],
    tunnel_id: u32,
    established: bool,
    draft: NewSessionDraft,
}

impl OutgoingNewSession {
    /// Runs the key agreement without any destination lock held, so that the quiet
    /// arithmetic of the handshake cannot delay another flow.
    pub fn build(self) -> Result<BuiltOutgoing> {
        Ok(BuiltOutgoing {
            dest: self.dest,
            enc_key: self.enc_key,
            gateway: self.gateway,
            tunnel_id: self.tunnel_id,
            established: self.established,
            built: self.draft.build()?,
        })
    }
}

/// A New Session that has completed its out-of-lock key agreement and waits
/// only to be committed.
pub struct BuiltOutgoing {
    dest: [u8; 32],
    enc_key: [u8; 32],
    gateway: [u8; 32],
    tunnel_id: u32,
    established: bool,
    built: BuiltNewSession,
}

/// Forensic tracing for a send made without an established session: the marker ties
/// an NS or NSR emitted to destination X on key K to the remote answer that never
/// arrived, and a hex dump of the leading bytes permits a byte-for-byte comparison
/// with the published wire convention for the New Session message. The 128-byte hex
/// is formatted only at the moment the event is emitted.
fn trace_session_message(
    dest: &[u8; 32],
    enc_key: &[u8; 32],
    payload: &[PayloadBlock],
    session_message: &[u8],
) {
    if !tracing::enabled!(tracing::Level::DEBUG) {
        return;
    }
    use std::fmt::Write as _;
    let dump: String = session_message
        .iter()
        .take(128)
        .fold(String::new(), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        });
    tracing::debug!(
        dest = ?dest,
        key_prefix = ?&enc_key[..4],
        blocks = payload.len(),
        kinds = ?payload.iter().map(|b| b.block_type()).collect::<Vec<_>>(),
        len = session_message.len(),
        dump,
        "destination: ratchet NS/NSR message emitted"
    );
}

/// A decrypted inbound garlic message, with its cloves laid out for
/// inspection.
#[derive(Debug)]
pub struct IncomingGarlic {
    /// The remote static key, its ECIES identity, when the delivering session has
    /// made it known.
    pub peer: Option<[u8; 32]>,
    /// The kind of message received: NewSession, NewSessionReply or Existing.
    pub kind: IncomingKind,
    /// The payload blocks recovered from the decrypted message.
    pub blocks: Vec<PayloadBlock>,
    /// The garlic cloves extracted from that payload, each holding its own small
    /// errand.
    pub cloves: Vec<RouterGarlicClove>,
}

/// The minimum interval, in seconds, between two Existing Session resends of an
/// unconfirmed, updated local LeaseSet2 to the same peer.
const ES_LEASESET_RESEND_SECS: u64 = 15;
/// The maximum number of Existing Session messages that may carry the same
/// updated local LeaseSet2 version before the sender backs off until the next
/// rotation.
const ES_LEASESET_MAX_SENDS: u8 = 3;

/// Per-peer delivery state for attaching our updated local LeaseSet2 inside an
/// active Existing Session.
#[derive(Clone, Copy, Debug, Default)]
struct LeaseSetDelivery {
    /// The local `current_ls2_version` last attached for this peer, a small mark of
    /// what it has already seen.
    version: u64,
    /// The `RatchetSession` message id, `(tag_set_id << 16) | index`, that carried
    /// the Existing Session LeaseSet2 clove, kept so that confirmation can be
    /// recognised through an ES `Ack`.
    sent_msg_id: Option<u32>,
    /// The Unix second at which `version` was last attached to a message.
    last_sent_secs: u64,
    /// The number of Existing Session sends that have carried `version` so far.
    sends: u8,
    /// True once `version` has been confirmed by an ES `Ack` or carried in an NS or
    /// NSR message.
    confirmed: bool,
}

/// Compares two ratchet message ids of the form `(tag_set_id << 16) | index`,
/// returning true when `confirmed` acknowledges `sent`, that is, when it names the
/// same tag set with an index at least as large as the one sent, or a newer tag
/// set altogether.
fn es_msg_id_confirmed(confirmed: u32, sent: u32) -> bool {
    let conf_ts = (confirmed >> 16) as u16;
    let sent_ts = (sent >> 16) as u16;
    let conf_idx = (confirmed & 0xFFFF) as u16;
    let sent_idx = (sent & 0xFFFF) as u16;
    if conf_ts == sent_ts {
        conf_idx >= sent_idx
    } else {
        conf_ts.wrapping_sub(sent_ts) < 0x8000
    }
}

/// The per-destination context, keeping together the keys, the sessions, the
/// cache of remote leases and our own leases.
pub struct DestinationContext {
    /// Our keys and public identity, the anchor from which every outgoing message is
    /// signed and sealed.
    pub local: LocalDestination,
    /// The ECIES sessions, keyed by the remote static keys they have learned.
    pub sessions: SessionManager,
    /// The remote lease sets, kept by destination hash.
    remote: HashMap<[u8; 32], RemoteDestination>,
    /// Connect-backoff rows loaded from disk before that destination's lease set was
    /// known (`restore_throttle_snapshot`), applied at the moment the entry is created
    /// so that a restart does not forget a waiting window the way a fresh process
    /// otherwise would.
    pending_backoff: HashMap<[u8; 32], (u64, u32)>,
    /// A reverse index from a remote ECIES static key to its destination hash,
    /// learned from the destination identity that sits inside verified lease sets.
    remote_by_static: HashMap<[u8; 32], [u8; 32]>,
    /// Our own lease rotation policy, which decides when a fresh set should be
    /// published.
    pub leases: LeaseManager,
    /// The bytes of the last published lease set, kept for attaching to outgoing
    /// New Sessions.
    published_ls2: Option<Vec<u8>>,
    /// The current signed lease set, for attaching to New Sessions even before its
    /// first NetDB publication: the live set is attached as soon as it exists, and
    /// publication to the NetDB follows on the maintenance timer.
    current_ls2: Option<Vec<u8>>,
    /// The live leases from which `current_ls2` was built; the cached set is
    /// rebuilt whenever that live list changes, so that a New Session never
    /// attaches the leases of a tunnel that has since died.
    current_ls2_leases: Vec<Lease2>,
    /// The build time of `current_ls2` in Unix seconds, with 0 meaning none; since
    /// a non-publishing destination never runs `publish_lease_set`, this cache is also
    /// rotated by [`Self::ensure_leaseset_for_attach`] before it expires.
    current_ls2_built_at: u64,
    /// A monotonic revision of `current_ls2`, increased whenever our attachable
    /// LeaseSet2 is rebuilt or adopted so that active Existing Sessions may carry the
    /// refreshed leases in band; this is essential for `dontPublishLeaseSet` proxies
    /// whose transfers outlive a single tunnel lifetime.
    current_ls2_version: u64,
    /// Per-peer tracking, keyed by `enc_key`, of which `current_ls2_version` has
    /// been sent and confirmed on the ratchet session.
    ls2_delivery: HashMap<[u8; 32], LeaseSetDelivery>,
    /// Whether the identity is externally owned, as when an I2CP client hosts it:
    /// its lease sets arrive already signed through
    /// [`Self::adopt_external_leaseset`], and we must never sign for it, holding as
    /// we do no signing key (see `LocalDestination::from_identity_external`).
    external: bool,
    /// The lease the most recent outgoing send used, as
    /// `(tunnel_id, gateway, end_secs)`; it is kept on the context rather than in
    /// the remote entry because a refreshed lease set replaces that entry and would
    /// erase the only attribution that a SYN sent with nothing coming back can
    /// possess.
    last_send_lease: Option<(u32, [u8; 32], u64)>,
    /// Remote identities learned from the verified lease sets above, keyed by
    /// destination hash and shared with the streaming endpoint
    /// ([`i2p_streaming::stream::RemoteIdentityMap`]); the streaming layer needs the
    /// peer's `IdentityEx` to check a packet whose options carry a signature but no
    /// FROM, because peers send FROM only in the first packet of a connection, so a
    /// retransmitted SYN-ACK or a RESET would otherwise be unverifiable and would
    /// kill the stream.
    remote_ids: i2p_streaming::stream::RemoteIdentityMap,
    /// The background lease-set walk steps this context has admitted, keyed by
    /// `(target, pool)` with the admission time in milliseconds.
    ///
    /// A series of datagrams for one unknown destination must start **one** walk
    /// rather than one per message, so the datagram path answers that the
    /// destination is unknown and the lookup is in flight instead of awaiting, or
    /// duplicating, the network round trip; keeping this table on the context
    /// rather than on the router is what forbids the merging of two client
    /// contexts, since each hosted session owns exactly one context.
    pending_lookups: HashMap<([u8; 32], [u8; 32]), u64>,
    /// The admission counters for those walks, as
    /// [`Self::lookup_admission_stats`] reports them.
    lookup_admissions: LookupAdmissionStats,
    /// The last second at which the expired-entry sweep passed over the remote
    /// lease-set tables ([`REMOTE_LEASESET_SWEEP_SECS`]).
    remote_swept_at_secs: u64,
    /// The datagrams held until their destination resolves, keyed by target and
    /// gathered into a queue per target to honour the budgets above.
    pending_datagrams: HashMap<[u8; 32], VecDeque<PendingDatagram>>,
    /// The background-walk slots of this destination
    /// ([`MAX_CONCURRENT_DG_LOOKUPS`]), whose permits are owned by the tasks that
    /// hold them.
    lookup_slots: Arc<Semaphore>,
    /// A ring of SHA-256 digests of lease-set bytes whose signatures this context
    /// has already verified, so that a peer pushing the same set again, as every
    /// garlic of a session may, skips the Ed25519 check; the ring is held behind
    /// its own `Arc` so that the check itself can run without the destination lock.
    verifier: Arc<LeaseSetVerifier>,
    /// The Proposal 167 LS2 options (for instance `_smtp._tcp=0 86400 25`) to be
    /// included in every locally signed LS2 that this destination publishes or
    /// attaches.
    leaseset_options: Vec<(String, String)>,
    /// The lock-free schedule of the next due Ratchet timer for
    /// `spawn_destination_tick`.
    tick_schedule: Arc<TickSchedule>,
}

/// A lock-free, wakeable schedule that tracks the earliest Unix second at which a
/// destination's Ratchet session timers or pending NSR replies fall due.
///
/// An explicit `epoch` kept beside `next_due_secs` prevents a session woken
/// concurrently during a tick from being overwritten by `u64::MAX`, as though a
/// knock at the door were erased by the hand that had just closed it.
#[derive(Debug)]
pub struct TickSchedule {
    next_due_secs: std::sync::atomic::AtomicU64,
    epoch: std::sync::atomic::AtomicU64,
}

impl Default for TickSchedule {
    fn default() -> Self {
        Self {
            next_due_secs: std::sync::atomic::AtomicU64::new(0),
            epoch: std::sync::atomic::AtomicU64::new(0),
        }
    }
}

impl TickSchedule {
    /// Marks this destination as needing a tick on the next pass of the one-second
    /// timer.
    pub fn wake(&self) {
        self.epoch
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        self.next_due_secs
            .store(0, std::sync::atomic::Ordering::Release);
    }

    /// Whether a tick is due at the Unix second `now`.
    pub fn is_due(&self, now: u64) -> bool {
        now >= self
            .next_due_secs
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// The currently scheduled wake second, or `u64::MAX` when the schedule rests
    /// idle.
    pub fn next_due_secs(&self) -> u64 {
        self.next_due_secs
            .load(std::sync::atomic::Ordering::Acquire)
    }

    fn epoch(&self) -> u64 {
        self.epoch.load(std::sync::atomic::Ordering::Acquire)
    }

    fn set_next_due_if_unchanged(&self, expected_epoch: u64, next_due: u64) {
        if self.epoch.load(std::sync::atomic::Ordering::Acquire) == expected_epoch {
            self.next_due_secs
                .store(next_due, std::sync::atomic::Ordering::Release);
        }
    }
}

/// Verifies lease sets pushed to one destination, outside that destination's mutex.
#[derive(Default)]
pub struct LeaseSetVerifier {
    cache: std::sync::Mutex<Ls2VerifyCache>,
}

impl LeaseSetVerifier {
    /// Parses and verifies a pushed lease set; a byte-identical copy of a set this
    /// destination has already verified skips the Ed25519 check, since the signature
    /// covers exactly these bytes and the same digest therefore means the same
    /// already-verified set.
    pub fn verify(
        &self,
        ls2_bytes: &[u8],
        now: u64,
        authenticated_peer_static_key: Option<[u8; 32]>,
    ) -> Result<LeaseSet2> {
        let digest = i2p_crypto::sha256(ls2_bytes);
        let cached = self
            .cache
            .lock()
            .map(|c| c.contains(&digest))
            .unwrap_or(false);
        if cached {
            // The signature covers exactly these bytes and therefore stays valid,
            // while the clock-dependent checks and the binding to the peer do not.
            let ls2 = LeaseSet2::parse(ls2_bytes)?;
            ls2.validate_at(now)?;
            // The signature over the offline section was verified together with the
            // bytes, so only its expiry can have moved since; an expired transient key is
            // refused as soon as it is parsed.
            if let Some(keys) = &ls2.offline {
                if keys.is_expired_at(now) {
                    return Err(anyhow!("lease set offline signing key expired"));
                }
            }
            Self::check_peer_key(&ls2, authenticated_peer_static_key)?;
            return Ok(ls2);
        }
        let ls2 = LeaseSet2::parse_and_verify_at(ls2_bytes, now)?;
        Self::check_peer_key(&ls2, authenticated_peer_static_key)?;
        if let Ok(mut cache) = self.cache.lock() {
            cache.insert(digest);
        }
        Ok(ls2)
    }

    /// It is required that the set advertise the static key belonging to the
    /// session that delivered it.
    fn check_peer_key(ls2: &LeaseSet2, peer_key: Option<[u8; 32]>) -> Result<()> {
        if let Some(peer_key) = peer_key {
            if !ls2_advertises_key(ls2, &peer_key) {
                return Err(anyhow!(
                    "remote lease set static key mismatch for {}",
                    i2p_core::i2p_base64::encode(*ls2.destination.ident_hash())
                ));
            }
        }
        Ok(())
    }
}

/// The capacity of the verified-lease-set ring, large enough to remember the sets
/// of every peer a destination speaks with during one session.
const LS2_VERIFY_CACHE: usize = 64;

/// A fixed-size ring of hashes of verified lease sets, in which older entries
/// quietly give way to newer ones.
#[derive(Default)]
struct Ls2VerifyCache {
    order: std::collections::VecDeque<[u8; 32]>,
    seen: std::collections::HashSet<[u8; 32]>,
}

impl Ls2VerifyCache {
    fn contains(&self, digest: &[u8; 32]) -> bool {
        self.seen.contains(digest)
    }

    fn insert(&mut self, digest: [u8; 32]) {
        if !self.seen.insert(digest) {
            return;
        }
        self.order.push_back(digest);
        while self.order.len() > LS2_VERIFY_CACHE {
            if let Some(old) = self.order.pop_front() {
                self.seen.remove(&old);
            }
        }
    }
}

/// Admission counters for the coalesced background lease-set lookups:
/// `started + coalesced` counts the datagrams that found their destination
/// unresolved, while only `started` became a walk.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LookupAdmissionStats {
    /// The walk steps this context has started.
    pub started: u64,
    /// Requests that found a walk for the same `(target, pool)` already admitted
    /// inside its window, asking for no new network work.
    pub coalesced: u64,
}

/// The upper bound of the pending-lookup table, so that one client context
/// cannot grow it without limit; the oldest entry is evicted when a new one
/// arrives.
pub const MAX_PENDING_LOOKUPS: usize = 64;


/// Selects the ratchet key and Proposal 169 ML-KEM variant for a remote lease
/// set, honouring the key sections: a section matching the identity's own crypto
/// type wins, then classical X25519 (type 4) for legacy-certificate destinations,
/// then any X25519-based section (4..=7, whose first 32 bytes are the X25519
/// part), and finally the identity key itself. Types 5, 6 and 7 select
/// `MlKem512`, `MlKem768` and `MlKem1024` respectively.
fn remote_ratchet_key(ls2: &LeaseSet2) -> Option<([u8; 32], Option<RatchetPqVariant>)> {
    let identity_type = ls2.destination.crypto_key_type();
    let identity_pq = RatchetPqVariant::from_crypto_type(identity_type);
    let sections = || {
        ls2.encryption_keys
            .iter()
            .map(|(t, k)| (*t, k.len()))
            .collect::<Vec<_>>()
    };
    // 1. A section matching the identity's own crypto type is authoritative and
    //    settles the question at once.
    if let Some(key) = ls2.encryption_key_section(identity_type) {
        tracing::debug!(
            identity_type,
            chosen = identity_type,
            pq = ?identity_pq,
            sections = ?sections(),
            "destination: ratchet key from identity-type section"
        );
        return Some((key, identity_pq));
    }
    // 2. Legacy destinations, those with ElGamal or DSA-era identities, advertise
    //    several sections of newer types, and the CLASSICAL X25519 one is
    //    preferred: every current peer can decrypt an IK handshake to it, whereas
    //    the hybrid handshake is understood only by PQ-enabled builds; in live
    //    interoperability testing, taking the first hybrid section from a site
    //    that advertised `[(6,32),(4,32)]` produced total silence.
    if identity_type != CRYPTO_KEY_TYPE_ECIES_X25519_AEAD {
        if let Some(key) = ls2.encryption_key_section(CRYPTO_KEY_TYPE_ECIES_X25519_AEAD) {
            tracing::debug!(
                identity_type,
                chosen = CRYPTO_KEY_TYPE_ECIES_X25519_AEAD,
                pq = ?Option::<RatchetPqVariant>::None,
                sections = ?sections(),
                "destination: ratchet key from classic X25519 section"
            );
            return Some((key, None));
        }
    }
    // 3. Any X25519-based section (4..=7) will serve: its first 32 bytes are the
    //    X25519 part, and types 5..=7 select the matching ML-KEM hybrid
    //    handshake.
    if let Some((key_type, key)) = ls2.ratchet_key_section() {
        let pq = RatchetPqVariant::from_crypto_type(key_type);
        tracing::debug!(
            identity_type,
            chosen = key_type,
            pq = ?pq,
            sections = ?sections(),
            "destination: ratchet key from first X25519-based section"
        );
        return Some((key, pq));
    }
    let key = ecies_encryption_key(&ls2.destination)?;
    let fallback_pq = identity_pq.or_else(|| {
        ls2.encryption_keys
            .iter()
            .find_map(|(t, _)| RatchetPqVariant::from_crypto_type(*t))
    });
    tracing::debug!(
        identity_type,
        chosen = "identity",
        pq = ?fallback_pq,
        sections = ?sections(),
        "destination: ratchet key from identity (no usable section)"
    );
    Some((key, fallback_pq))
}

/// Whether `ls2` advertises `key` as one of its X25519 encryption keys, either as
/// the identity key or within a key section; this is the binding the protocol
/// checks by encrypting to the set and comparing the resulting session's remote
/// static key.
fn ls2_advertises_key(ls2: &LeaseSet2, key: &[u8; 32]) -> bool {
    let identity_type = ls2.destination.crypto_key_type();
    if (4..=7).contains(&identity_type) && ls2.destination.public_key() == key {
        return true;
    }
    ls2.encryption_keys
        .iter()
        .any(|(t, k)| (4..=7).contains(t) && k.len() >= 32 && &k[..32] == key)
}

impl DestinationContext {
    pub fn new(local: LocalDestination) -> Self {
        Self {
            sessions: SessionManager::new(StaticKeypair::from_secret(
                local.encryption_secret.clone(),
            )),
            local,
            remote: HashMap::new(),
            pending_backoff: HashMap::new(),
            remote_by_static: HashMap::new(),
            leases: LeaseManager::new(i2p_core::lease_manager::DEFAULT_LEASE_LIFETIME_SECS),
            published_ls2: None,
            current_ls2: None,
            current_ls2_leases: Vec::new(),
            current_ls2_built_at: 0,
            current_ls2_version: 0,
            ls2_delivery: HashMap::new(),
            last_send_lease: None,
            external: false,
            remote_ids: Default::default(),
            pending_lookups: HashMap::new(),
            lookup_admissions: LookupAdmissionStats::default(),
            remote_swept_at_secs: 0,
            pending_datagrams: HashMap::new(),
            lookup_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_DG_LOOKUPS)),
            verifier: Arc::new(LeaseSetVerifier::default()),
            leaseset_options: Vec::new(),
            tick_schedule: Arc::new(TickSchedule::default()),
        }
    }

    /// A shared, lock-free handle to the tick schedule used by
    /// `spawn_destination_tick`.
    pub fn tick_schedule(&self) -> Arc<TickSchedule> {
        Arc::clone(&self.tick_schedule)
    }

    /// Sets the Proposal 167 LS2 options, such as service records supplied through
    /// `i2cp.leaseSetOption.nnn`, to be included in locally built LeaseSet2s.
    pub fn set_leaseset_options(&mut self, options: Vec<(String, String)>) {
        if self.leaseset_options != options {
            self.leaseset_options = options;
            // The cached attachable LS2 is invalidated so that the updated options take
            // effect on the next build.
            self.current_ls2 = None;
            self.current_ls2_built_at = 0;
        }
    }

    /// The configured Proposal 167 LS2 options for this destination, as they will
    /// appear in a signed set.
    pub fn leaseset_options(&self) -> &[(String, String)] {
        &self.leaseset_options
    }

    /// A variant of [`Self::new`] for an externally owned identity, as when an I2CP
    /// client hosts it: the context is marked external at once so that the send path
    /// can wait for an adopted lease set and signing is never attempted, since the
    /// signing key would be only the placeholder that
    /// `LocalDestination::from_identity_external` installs.
    pub fn new_external(local: LocalDestination) -> Self {
        let mut s = Self::new(local);
        s.external = true;
        s
    }

    /// A variant of [`Self::new`] that accepts a caller-provided remote identity
    /// map: synchronous callers who must build their streaming endpoint before the
    /// context is locked create the shared map first and hand it to both sides.
    pub fn new_with_remote_identity_source(
        local: LocalDestination,
        ids: i2p_streaming::stream::RemoteIdentityMap,
    ) -> Self {
        let mut s = Self::new(local);
        s.remote_ids = ids;
        s
    }

    /// Whether the identity is externally owned and hosted by a client.
    pub fn is_external(&self) -> bool {
        self.external
    }

    /// The destination's X25519 public key, which serves as the static ratchet key
    /// and which a client-hosted `CreateLeaseSet2` must keep so that its rotated
    /// lease set can be adopted in place.
    pub fn local_encryption_public(&self) -> [u8; 32] {
        self.local.encryption_public()
    }

    /// Rotates an ephemeral destination's identity in place, replacing the
    /// `LocalDestination` together with the ECIES ratchet `SessionManager` so that
    /// later traffic carries a brand-new `FROM` identity unlinkable to earlier
    /// sessions, while the public remote LeaseSet cache and the 429 connect-backoff
    /// state are preserved.
    pub fn rotate_identity(&mut self, new_local: LocalDestination) {
        self.sessions =
            SessionManager::new(StaticKeypair::from_secret(new_local.encryption_secret.clone()));
        self.local = new_local;
        self.leases = LeaseManager::new(i2p_core::lease_manager::DEFAULT_LEASE_LIFETIME_SECS);
        self.published_ls2 = None;
        self.current_ls2 = None;
        self.current_ls2_leases.clear();
        self.current_ls2_built_at = 0;
        self.current_ls2_version = 0;
        self.ls2_delivery.clear();
        self.last_send_lease = None;
        self.pending_lookups.clear();
        self.pending_datagrams.clear();
        for remote in self.remote.values_mut() {
            remote.out_tunnel = None;
        }
    }

    /// Our destination hash, the address by which peers know us.
    pub fn ident_hash(&self) -> &[u8; 32] {
        self.local.ident_hash()
    }

    /// The shared map of remote identities learned from verified lease sets, which
    /// the streaming endpoint reads to authenticate packets arriving without a FROM
    /// option.
    pub fn remote_identity_source(&self) -> i2p_streaming::stream::RemoteIdentityMap {
        std::sync::Arc::clone(&self.remote_ids)
    }

    /// Caches a verified remote lease set and returns its destination hash.
    ///
    /// Validation runs at the caller's `now`, covering the sanity checks on time and
    /// the expiry of the offline key, so that callers carrying an explicit clock
    /// receive consistent results.
    pub fn update_remote_leaseset(&mut self, ls2_bytes: &[u8], now: u64) -> Result<[u8; 32]> {
        self.update_remote_leaseset_from_peer(ls2_bytes, now, None)
    }

    /// The counterpart of [`Self::update_remote_leaseset`] for a set pushed by a
    /// ratchet session: the set is accepted only when it advertises the static key
    /// of the session that carried it.
    ///
    /// Without that binding any peer could embed a signed lease set of an unrelated
    /// destination, rewrite the reverse static-key map, or press a stale copy over a
    /// newer one; `authenticated_peer_static_key` is the session key that carried the
    /// clove, while `None` denotes the NetDB path, where the signature over the store
    /// hash is the only binding available.
    pub fn update_remote_leaseset_from_peer(
        &mut self,
        ls2_bytes: &[u8],
        now: u64,
        authenticated_peer_static_key: Option<[u8; 32]>,
    ) -> Result<[u8; 32]> {
        let ls2 = self.verify_remote_leaseset(ls2_bytes, now, authenticated_peer_static_key)?;
        Ok(self.adopt_remote_leaseset(ls2, now, authenticated_peer_static_key))
    }

    /// Parses and verifies a pushed lease set, cached by content digest.
    ///
    /// The router obtains [`Self::verifier`] and runs the check *outside* the
    /// destination lock, while this wrapper keeps callers that already hold the
    /// lock uncluttered; a byte-identical copy of a set that this context has
    /// already verified skips the Ed25519 check, because the signature covers
    /// exactly these bytes.
    pub fn verify_remote_leaseset(
        &self,
        ls2_bytes: &[u8],
        now: u64,
        authenticated_peer_static_key: Option<[u8; 32]>,
    ) -> Result<LeaseSet2> {
        self.verifier
            .verify(ls2_bytes, now, authenticated_peer_static_key)
    }

    /// A handle to the lease-set verifier that runs outside the lock.
    pub fn verifier(&self) -> Arc<LeaseSetVerifier> {
        Arc::clone(&self.verifier)
    }

    /// Adopts a lease set that has already been verified; the critical section is
    /// the map update alone, so a caller that verified the bytes outside the lock
    /// holds it only for this call.
    pub fn adopt_remote_leaseset(
        &mut self,
        ls2: LeaseSet2,
        now: u64,
        authenticated_peer_static_key: Option<[u8; 32]>,
    ) -> [u8; 32] {
        let hash = *ls2.destination.ident_hash();
        // A lease-set refresh is a new publication rather than a new order, so an
        // older or equal copy must never replace the cached one.
        if let Some(existing) = self.remote.get(&hash) {
            if ls2.published_secs <= existing.ls2.published_secs {
                return hash;
            }
        }
        // The walk is over, and a later send must be allowed to start a fresh one
        // even while the admission window has not yet run out.
        self.pending_lookups.retain(|(target, _), _| *target != hash);
        // Before the new entry can swell the remote tables they are bounded:
        // expired sets are swept away on the timer, and the cap evicts the least
        // recently used entry when the table is still too full.
        if !self.remote.contains_key(&hash) {
            if now.saturating_sub(self.remote_swept_at_secs) >= REMOTE_LEASESET_SWEEP_SECS {
                self.remote_swept_at_secs = now;
                self.prune_remote_leasesets(now);
            }
            self.enforce_remote_leaseset_cap(MAX_REMOTE_LEASESETS.saturating_sub(1));
        }
        // The peer's identity is published to the streaming layer, for this is the only
        // way to check a packet that carries a signature but no FROM option, an identity
        // that is seeded from the remote lease set when the stream is constructed.
        let identity = ls2.destination.to_bytes();
        if let Ok(mut ids) = self.remote_ids.lock() {
            ids.insert(hash, identity);
        }
        // Both the key that the set selects for ratcheting and the key whose
        // possession the delivering session actually proved are mapped back to this
        // destination; the two may differ when the set re-keys or advertises further
        // sections.
        let mut peer_keys: Vec<[u8; 32]> = Vec::with_capacity(2);
        if let Some((static_key, pq_variant)) = remote_ratchet_key(&ls2) {
            peer_keys.push(static_key);
            // Destinations with a hybrid key (ML-KEM-512, ML-KEM-768 or ML-KEM-1024)
            // receive matching hybrid New Sessions, a fact detected from the identity type or
            // from a key section.
            self.sessions.set_peer_pq_variant(&static_key, pq_variant);
        }
        if let Some(key) = authenticated_peer_static_key {
            if !peer_keys.contains(&key) {
                peer_keys.push(key);
            }
        }
        // A re-keyed set supersedes the old reverse mapping, for leaving that
        // mapping in place would let `peer_destination` resolve a key the
        // destination no longer advertises; dropping exactly the previous bindings
        // keeps the refresh away from a whole-table `retain`, a scan that once cost
        // O(n) per update when thousands of destinations were cached.
        let stale_keys: Vec<[u8; 32]> = self
            .remote
            .get(&hash)
            .map(|existing| existing.bound_static_keys.clone())
            .unwrap_or_default();
        for key in stale_keys {
            if self.remote_by_static.get(&key) == Some(&hash) {
                self.remote_by_static.remove(&key);
            }
        }
        let bound_static_keys = peer_keys.clone();
        for key in peer_keys {
            // A live destination that already owns this static key keeps the
            // mapping, since a pushed lease set must not be allowed to steal it.
            if let Some(existing) = self.remote_by_static.get(&key).copied() {
                if existing != hash && self.remote.contains_key(&existing) {
                    continue;
                }
            }
            self.remote_by_static.insert(key, hash);
        }
        // A refreshed lease set must not discard the pinned outbound tunnel: the set
        // changes every few minutes, while the affinity concerns *our* path and not the
        // remote leases, so the two are kept in separate caches.
        let pinned = self.remote.get(&hash).and_then(|r| r.out_tunnel);
        // The pinned remote lease also survives, provided that its tunnel still belongs
        // to the refreshed set, since a new set ordinarily means new tunnels.
        let pinned_lease = self
            .remote
            .get(&hash)
            .and_then(|r| r.pinned_lease)
            .filter(|tid| ls2.leases.iter().any(|l| l.tunnel_id == *tid));
        // The confirmed leases survive as well, for the ids that the refreshed set
        // still carries: a new publication over the same tunnels is no reason to forget
        // which of them once answered a SYN.
        let confirmed_leases: Vec<u32> = self
            .remote
            .get(&hash)
            .map(|r| {
                r.confirmed_leases
                    .iter()
                    .copied()
                    .filter(|tid| ls2.leases.iter().any(|l| l.tunnel_id == *tid))
                    .collect()
            })
            .unwrap_or_default();
        // Nor is a refresh a *use*: recency drives the proactive refresh
        // (`hot_refresh_due`), so zeroing it here would drop a browsed destination out of
        // the warm set until the next request, and that next request is precisely the one
        // the warm set exists to protect.
        let last_used_secs = self.remote.get(&hash).map_or(0, |r| r.last_used_secs);
        // Nor is it a connect: the grace that a recent success grants to a page
        // still loading must survive the periodic refresh as well.
        let last_success_secs = self
            .remote
            .get(&hash)
            .map_or(0, |r| r.last_success_secs);
        // A lease-set refresh is not a connection, so the failure streak and the
        // backoff window are kept, lest a destination that keeps failing be reset by its
        // own periodic lease-set updates.
        let (connect_failures, blocked_until_secs) = self
            .remote
            .get(&hash)
            .map(|r| (r.connect_failures, r.blocked_until_secs))
            .or_else(|| {
                self.pending_backoff
                    .remove(&hash)
                    .map(|(until, failures)| (failures, until))
            })
            .unwrap_or((0, 0));
        // Nor is it permission to refresh again: `take_refresh_request` throttles
        // by this stamp, and without the throttle a peer that embedded a
        // near-expiry lease set in every message would charge one `DatabaseLookup`
        // per incoming packet (amplification).
        let refresh_requested_secs = self
            .remote
            .get(&hash)
            .map_or(0, |r| r.refresh_requested_secs);
        self.remote.insert(
            hash,
            RemoteDestination {
                ls2,
                received_at_secs: now,
                lease_cursor: 0,
                last_picked: None,
                suspect_until: Vec::new(),
                pinned_lease,
                refresh_requested_secs,
                confirmed_leases,
                last_used_secs,
                out_tunnel: pinned,
                connect_failures,
                blocked_until_secs,
                last_success_secs,
                bound_static_keys,
            },
        );
        hash
    }

    /// Our outbound tunnel pinned for `dest`, if one is held.
    pub fn pinned_out_tunnel(&self, dest: &[u8; 32]) -> Option<u32> {
        self.remote.get(dest).and_then(|r| r.out_tunnel)
    }

    /// Pins the outbound tunnel that the next send to `dest` used, so that the
    /// stream may keep to one path (see [`RemoteDestination::out_tunnel`]).
    pub fn pin_out_tunnel(&mut self, dest: &[u8; 32], tunnel: u32) {
        if let Some(remote) = self.remote.get_mut(dest) {
            remote.out_tunnel = Some(tunnel);
        }
    }

    /// Drops the pin because the tunnel is gone, expiring, suspect or backlogged,
    /// or because the send through it failed; the next send selects again and pins its
    /// choice in turn.
    pub fn unpin_out_tunnel(&mut self, dest: &[u8; 32]) {
        if let Some(remote) = self.remote.get_mut(dest) {
            remote.out_tunnel = None;
        }
    }

    /// The tunnel id of the pinned remote lease, if one is held.
    pub fn pinned_remote_lease(&self, dest: &[u8; 32]) -> Option<u32> {
        self.remote.get(dest).and_then(|r| r.pinned_lease)
    }

    /// Releases the pinned remote lease so that the next `pick_lease` rotates to
    /// another tunnel of the set; it is called when the streaming layer reports a
    /// duplicate or a retransmission, for the path in use is losing packets, and it is
    /// a cheap no-op for an unknown destination.
    ///
    /// The lease that lost those packets also leaves
    /// [`RemoteDestination::confirmed_leases`], because whatever it proved earlier,
    /// it is no longer a healthy path.
    pub fn rotate_remote_lease(&mut self, dest: &[u8; 32]) {
        if let Some(remote) = self.remote.get_mut(dest) {
            if let Some(tid) = remote.pinned_lease.take() {
                remote.confirmed_leases.retain(|t| *t != tid);
            }
        }
    }

    /// The destination hash of a peer identified by its ECIES static key, a
    /// correspondence known once one of its lease sets has been verified.
    pub fn peer_destination(&self, static_key: &[u8; 32]) -> Option<[u8; 32]> {
        self.remote_by_static.get(static_key).copied()
    }

    /// Makes our own published lease set usable as a remote target, for
    /// self-addressing such as loopback self-tests, and returns false when nothing has
    /// been published yet.
    pub fn adopt_own_leaseset(&mut self, now: u64) -> bool {
        match self.published_ls2.clone() {
            Some(ls2) => self.update_remote_leaseset(&ls2, now).is_ok(),
            None => false,
        }
    }

    /// The cached lease set of a remote destination, if this context has learned
    /// one.
    pub fn remote_leaseset(&self, dest: &[u8; 32]) -> Option<&LeaseSet2> {
        self.remote.get(dest).map(|r| &r.ls2)
    }

    /// The second, counted from the Unix epoch, at which the cached lease set of
    /// `dest` was learned, or `None` when nothing is cached.
    ///
    /// The background refresh uses this as its signal of arrival: a copy learned
    /// after the job began means that the walk may stop, whereas the mere presence
    /// of *some* copy says nothing, since a refresh always starts with one in hand.
    pub fn remote_received_at(&self, dest: &[u8; 32]) -> Option<u64> {
        self.remote.get(dest).map(|r| r.received_at_secs)
    }

    /// The lease that the last send for `dest` used, as
    /// `(tunnel_id, gateway, seconds left)`.
    ///
    /// Without it, a SYN sent with nothing coming back cannot be told apart from a
    /// lease that had already expired when the SYN left, since the pick is the only
    /// place that knows which gateway actually received the cell.
    pub fn remote_last_pick(&self, dest: &[u8; 32], now: u64) -> Option<(u32, [u8; 32], u64)> {
        let from_remote = self.remote.get(dest).and_then(|remote| {
            let tid = remote.last_picked?;
            let lease = remote.ls2.leases.iter().find(|l| l.tunnel_id == tid)?;
            Some((tid, lease.gateway, lease.end_secs as u64))
        });
        from_remote
            .or(self.last_send_lease)
            .map(|(tid, gateway, end_secs)| (tid, gateway, end_secs.saturating_sub(now)))
    }

    /// Whether the cached set of `dest` has drawn close enough to expiry that a
    /// newer copy should be requested from the floodfills, with `None` reserved for
    /// the case when nothing is cached, which the ordinary lookup path handles.
    ///
    /// The cached copy stays in place while the request is in flight, since dropping
    /// it first would leave the destination unresolvable for the whole walk.
    pub fn remote_leaseset_needs_refresh(&self, dest: &[u8; 32], now: u64) -> bool {
        self.remote
            .get(dest)
            .is_some_and(|r| r.ls2.expiration_secs() <= now + LEASESET_REFRESH_MARGIN_SECS)
    }

    /// Whether a refresh request for `dest` is due now, much like
    /// [`Self::take_refresh_request`] but without consuming the throttle: the send
    /// path arms it only when the admission and the router-wide budget have truly
    /// accepted the job.
    pub fn refresh_request_due(&self, dest: &[u8; 32], now: u64) -> bool {
        let Some(remote) = self.remote.get(dest) else {
            return false;
        };
        if remote.ls2.expiration_secs() > now + LEASESET_REFRESH_MARGIN_SECS {
            return false;
        }
        now.saturating_sub(remote.refresh_requested_secs) >= LEASESET_REFRESH_RETRY_SECS
    }

    /// Arms the refresh throttle for `dest` at the given second.
    pub fn mark_refresh_requested(&mut self, dest: &[u8; 32], now: u64) {
        if let Some(remote) = self.remote.get_mut(dest) {
            remote.refresh_requested_secs = now;
        }
    }

    /// Asks whether a refresh request should be sent now and records it if so.
    ///
    /// The answer is true at most once per [`LEASESET_REFRESH_RETRY_SECS`] while the
    /// cached set lies inside the expiry margin; the throttle belongs here rather than
    /// at the call site, because the send path may run many times in a second.
    pub fn take_refresh_request(&mut self, dest: &[u8; 32], now: u64) -> bool {
        if !self.refresh_request_due(dest, now) {
            return false;
        }
        self.mark_refresh_requested(dest, now);
        true
    }

    /// Records that `dest` has carried a send at this second, feeding
    /// [`Self::hot_refresh_due`]; for an unknown destination it is a cheap no-op.
    pub fn touch_remote(&mut self, dest: &[u8; 32], now: u64) {
        if let Some(remote) = self.remote.get_mut(dest) {
            remote.last_used_secs = now;
        }
    }

    /// Collects recently used destinations whose cached set deserves a request
    /// ahead of expiry, at most `max` in one call.
    ///
    /// The send-path refresh fires only inside [`LEASESET_REFRESH_MARGIN_SECS`] of
    /// expiry, that is, only while we are sending, so a destination visited, left
    /// alone for a few minutes and visited again is always cold on the second visit,
    /// the measured complaint that the first request fails while the refresh is
    /// instant. The method returns destinations used within
    /// [`LEASESET_HOT_WINDOW_SECS`] whose set is older than `refresh_after_secs`,
    /// marking them requested so that a caller running every minute cannot fall into
    /// a loop.
    pub fn hot_refresh_due(
        &mut self,
        now: u64,
        refresh_after_secs: u64,
        max: usize,
    ) -> Vec<[u8; 32]> {
        let mut out = Vec::new();
        for (hash, remote) in self.remote.iter_mut() {
            if out.len() >= max {
                break;
            }
            if remote.last_used_secs == 0
                || now.saturating_sub(remote.last_used_secs) > LEASESET_HOT_WINDOW_SECS
            {
                continue;
            }
            if now.saturating_sub(remote.received_at_secs) < refresh_after_secs {
                continue;
            }
            // Inside the expiry margin the send path already asks, and to ask again here
            // would simply double the lookups for the same set.
            if remote.ls2.expiration_secs() <= now + LEASESET_REFRESH_MARGIN_SECS {
                continue;
            }
            if now.saturating_sub(remote.refresh_requested_secs) < LEASESET_REFRESH_RETRY_SECS {
                continue;
            }
            remote.refresh_requested_secs = now;
            out.push(*hash);
        }
        out
    }

    /// The number of remote destinations for which this context holds a cached
    /// lease set; the memory census logs it so that growth in the router's RSS can be
    /// pinned on a particular collection rather than guessed at, as in live149, with
    /// `+30 MB/h` while the NetDB and the session count remained flat.
    pub fn remote_count(&self) -> usize {
        self.remote.len()
    }

    /// The ratchet static key advertised by the cached lease set of `dest`, which
    /// is the key a session to that destination must have proved possession.
    pub fn peer_ratchet_key(&self, dest: &[u8; 32]) -> Option<[u8; 32]> {
        self.remote
            .get(dest)
            .and_then(|remote| remote_ratchet_key(&remote.ls2))
            .map(|(key, _)| key)
    }

    /// Drops cached sets whose leases are all gone and returns how many were
    /// removed.
    ///
    /// Without such a sweep a context would accumulate one parsed `LeaseSet2` and a
    /// full peer identity for every destination it had ever spoken.
    pub fn prune_remote_leasesets(&mut self, now: u64) -> usize {
        let stale: Vec<[u8; 32]> = self
            .remote
            .iter()
            .filter(|(_, remote)| {
                remote.ls2.is_expired_at(now)
                    || !remote.ls2.leases.iter().any(|l| l.is_valid_at(now))
            })
            .map(|(hash, _)| *hash)
            .collect();
        for hash in &stale {
            self.drop_remote_leaseset(hash);
        }
        stale.len()
    }

    /// Evicts least-recently-used entries until at most `cap` remain, with
    /// `cap == 0` clearing the table entirely.
    fn enforce_remote_leaseset_cap(&mut self, cap: usize) {
        while self.remote.len() > cap {
            if !self.evict_least_recent_remote() {
                break;
            }
        }
    }

    /// Removes the entry with the oldest recency stamp, namely `last_used_secs` or,
    /// when that is absent, the second at which the set was learned, and returns
    /// whether an entry was actually removed.
    fn evict_least_recent_remote(&mut self) -> bool {
        let victim = self
            .remote
            .iter()
            .min_by_key(|(_, remote)| {
                (
                    remote.last_used_secs.max(remote.received_at_secs),
                    remote.received_at_secs,
                )
            })
            .map(|(hash, _)| *hash);
        match victim {
            Some(hash) => self.drop_remote_leaseset(&hash),
            None => false,
        }
    }

    /// Drops the cached lease set of `dest` because all its leases have expired or
    /// the set has been superseded; the static-key reverse mapping and the streaming
    /// identity are removed with it, so the next adoption re-registers the current
    /// key, and the method returns whether an entry was present.
    ///
    /// Without this, a set whose leases had run out would pin the destination forever:
    /// a fresh DatabaseStore copy pushed by the floodfills was never adopted, since
    /// the resolution path fetches only when no copy exists, and every send failed
    /// with `no valid lease`, as observed in live21, where a destination expired at
    /// 06:40 and remained stuck until restart.
    pub fn drop_remote_leaseset(&mut self, dest: &[u8; 32]) -> bool {
        let Some(removed) = self.remote.remove(dest) else {
            return false;
        };
        for key in &removed.bound_static_keys {
            self.ls2_delivery.remove(key);
        }
        self.remote_by_static.retain(|_, mapped| *mapped != *dest);
        if let Ok(mut ids) = self.remote_ids.lock() {
            ids.remove(dest);
        }
        true
    }

    /// Claims one background lease-set walk step for `(target, pool)`, returning
    /// `true` when the caller must start it and `false` when a step for the same
    /// destination and pool was admitted less than `window_ms` ago; in the latter
    /// case the walk is still pending, so another request would merely duplicate
    /// it. The key includes the pool because the reply tunnel of a walk is drawn
    /// from it, and two pools are two distinct routing contexts that must keep
    /// their own walks.
    ///
    /// The send path applies the same admission to the background *refresh* of a
    /// set that is still usable, allowing one job per `(session, pool, target)`
    /// whatever triggered it: a datagram that found no set, a stream's send inside
    /// the expiry margin, or another stream to the same destination.
    ///
    /// Since `DestinationContext` is per hosted session, two client contexts can never
    /// share an admission.
    pub fn begin_background_lookup(
        &mut self,
        target: &[u8; 32],
        pool: &[u8; 32],
        now_ms: u64,
        window_ms: u64,
    ) -> bool {
        let key = (*target, *pool);
        if let Some(started) = self.pending_lookups.get(&key).copied() {
            if now_ms.saturating_sub(started) < window_ms {
                self.lookup_admissions.coalesced = self.lookup_admissions.coalesced.saturating_add(1);
                return false;
            }
        }
        if self.pending_lookups.len() >= MAX_PENDING_LOOKUPS {
            // A client spraying datagrams at many unknown destinations must not be
            // allowed to grow this table; entries whose window has passed own no
            // running work, their task having ended or being about to end, whereas
            // entries still inside the window may yet be alive, and evicting one
            // would silently orphan its walk. In that case the new admission is
            // refused: the datagram may be held or dropped, but no task loses its
            // record.
            self.pending_lookups
                .retain(|_, started| now_ms.saturating_sub(*started) < window_ms);
            if self.pending_lookups.len() >= MAX_PENDING_LOOKUPS {
                return false;
            }
        }
        self.pending_lookups.insert(key, now_ms);
        self.lookup_admissions.started = self.lookup_admissions.started.saturating_add(1);
        true
    }

    /// Finishes a background step that [`Self::begin_background_lookup`] admitted.
    ///
    /// A step that could not reach even one floodfill (`sent == 0`) frees its
    /// admission at once, because nothing is in flight and the next datagram may retry
    /// as soon as the router has a candidate, so a lookup that found no floodfill at
    /// startup does not silence the destination for the whole window; a step that did
    /// reach the network keeps its admission until the store arrives or the window
    /// expires.
    pub fn end_background_lookup(&mut self, target: &[u8; 32], pool: &[u8; 32], sent: usize) {
        if sent == 0 {
            self.pending_lookups.remove(&(*target, *pool));
        }
    }

    /// Whether a background walk for `(target, pool)` is still admitted within
    /// `window_ms`, a question asked for observability and for tests.
    pub fn background_lookup_pending(
        &self,
        target: &[u8; 32],
        pool: &[u8; 32],
        now_ms: u64,
        window_ms: u64,
    ) -> bool {
        self.pending_lookups
            .get(&(*target, *pool))
            .is_some_and(|started| now_ms.saturating_sub(*started) < window_ms)
    }

    /// The admission counters of the coalesced background lookups.
    pub fn lookup_admission_stats(&self) -> LookupAdmissionStats {
        self.lookup_admissions
    }

    /// The number of entries in the pending-lookup table, bounded by
    /// [`MAX_PENDING_LOOKUPS`].
    pub fn pending_lookups_len(&self) -> usize {
        self.pending_lookups.len()
    }

    /// Takes one of this destination's background-walk slots
    /// ([`MAX_CONCURRENT_DG_LOOKUPS`]).
    ///
    /// The permit is owned by the task that drives the walk and returned by RAII
    /// however that task ends, whether in completion, at a deadline, by
    /// cancellation or by panic, a guarantee that an earlier release built on
    /// `try_lock` could not offer.
    pub fn try_acquire_lookup_slot(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.lookup_slots).try_acquire_owned().ok()
    }

    /// The number of this destination's background-walk slots currently in use.
    pub fn active_lookup_slots(&self) -> usize {
        MAX_CONCURRENT_DG_LOOKUPS.saturating_sub(self.lookup_slots.available_permits())
    }

    /// Holds a datagram until `target` resolves.
    ///
    /// Here `target` is the concrete destination for which the walk runs, while
    /// `addressed` is the hash the sender named, the two differing when a meta lease
    /// set was followed; the method returns `false` when the per-target bucket or the
    /// target table is full, in which case the caller reports the datagram as dropped,
    /// and expired held datagrams are swept away before anything else.
    pub fn queue_datagram(
        &mut self,
        target: &[u8; 32],
        addressed: &[u8; 32],
        pool: &[u8; 32],
        blocks: &[PayloadBlock],
        now: u64,
        cancel: &SendCancel,
    ) -> bool {
        self.prune_pending_datagrams(now);
        if !self.pending_datagrams.contains_key(target)
            && self.pending_datagrams.len() >= MAX_PENDING_DATAGRAM_TARGETS
        {
            return false;
        }
        let bytes: usize = blocks
            .iter()
            .map(|block| block.encode().map(|encoded| encoded.len()).unwrap_or(0))
            .sum();
        if !self.pending_datagrams.contains_key(target) {
            self.pending_datagrams.insert(*target, VecDeque::new());
        }
        let (reject, empty) = {
            let queue = self
                .pending_datagrams
                .get(target)
                .expect("queue present after insert");
            let queued_bytes: usize = queue.iter().map(|held| held.bytes).sum();
            (
                queue.len() >= MAX_PENDING_DATAGRAMS_PER_TARGET
                    || queued_bytes + bytes > MAX_PENDING_DATAGRAM_BYTES_PER_TARGET,
                queue.is_empty(),
            )
        };
        if reject {
            if empty {
                self.pending_datagrams.remove(target);
            }
            return false;
        }
        self.pending_datagrams
            .get_mut(target)
            .expect("queue present after insert")
            .push_back(PendingDatagram {
                addressed: *addressed,
                pool: *pool,
                blocks: blocks.to_vec(),
                queued_at_secs: now,
                bytes,
                cancel: cancel.clone(),
            });
        true
    }

    /// Removes and returns the datagrams held for `target`, dropping any that have
    /// outlived [`PENDING_DATAGRAM_TTL_SECS`].
    pub fn take_pending_datagrams(
        &mut self,
        target: &[u8; 32],
        now: u64,
    ) -> Vec<PendingDatagram> {
        self.prune_pending_datagrams(now);
        self.pending_datagrams
            .remove(target)
            .map(|queue| queue.into_iter().collect())
            .unwrap_or_default()
    }

    /// Puts datagrams back after a flush that found the destination still
    /// unresolved; those that have expired are not resurrected.
    pub fn requeue_pending_datagrams(
        &mut self,
        target: &[u8; 32],
        datagrams: Vec<PendingDatagram>,
        now: u64,
    ) {
        self.prune_pending_datagrams(now);
        let mut queue = self.pending_datagrams.remove(target).unwrap_or_default();
        for held in datagrams {
            if now.saturating_sub(held.queued_at_secs) <= PENDING_DATAGRAM_TTL_SECS {
                queue.push_back(held);
            }
        }
        if !queue.is_empty() {
            self.pending_datagrams.insert(*target, queue);
        }
    }

    /// Drops held datagrams whose lease set has taken longer than
    /// [`PENDING_DATAGRAM_TTL_SECS`] to arrive, returning how many were dropped.
    pub fn prune_pending_datagrams(&mut self, now: u64) -> usize {
        let before = self.pending_datagram_count();
        self.pending_datagrams.retain(|_, queue| {
            queue.retain(|held| {
                now.saturating_sub(held.queued_at_secs) <= PENDING_DATAGRAM_TTL_SECS
            });
            !queue.is_empty()
        });
        before - self.pending_datagram_count()
    }

    /// The number of datagrams currently held for unresolved destinations.
    pub fn pending_datagram_count(&self) -> usize {
        self.pending_datagrams.values().map(VecDeque::len).sum()
    }

    /// The targets for which datagrams are currently held.
    pub fn pending_datagram_targets(&self) -> Vec<[u8; 32]> {
        self.pending_datagrams.keys().copied().collect()
    }

    /// Marks the lease to which the last send went as suspect after a connect that
    /// never received a SYN-ACK.
    ///
    /// The picker keeps choosing the newest lease until the exploration pick runs, so
    /// a dead newest lease used to absorb every retransmission: with the reference RTO
    /// of 9 s, the first three attempts, 27 s in all, went to the same tunnel.
    /// Skipping a lease that has just produced no answer moves the next attempt to a
    /// different tunnel, the cheapest remedy for the residual 24 to 32 percent of
    /// failures measured on live145 and live146 (`valid>=2`, fresh set, 11 SYNs, no
    /// SYN-ACK).
    ///
    /// The mark expires after `Self::lease_suspect_secs`, so that a transient loss
    /// does not remove a healthy lease for the whole life of the set.
    pub const LEASE_SUSPECT_SECS: u64 = 90;

    /// The shortest wait after a connection to a destination has died without a
    /// SYN-ACK (`note_connect_failure`).
    pub const CONNECT_BACKOFF_MIN_SECS: u64 = 5;

    /// The longest wait, five minutes of silence after five consecutive failures; a
    /// destination that throttles us for a day calls for a hard stop, yet the client
    /// should not go dark for hours over a transient run of losses.
    pub const CONNECT_BACKOFF_MAX_SECS: u64 = 300;

    /// How long a confirmed connect keeps a destination "interactive": within this
    /// window a single failed parallel handshake does not cut short a page that is
    /// already loading ([`Self::should_refuse_connect`]). It is long enough for the
    /// resources of one page and short enough that a site which has truly gone away
    /// still meets the backoff.
    pub const RECENT_SUCCESS_GRACE_SECS: u64 = 30;

    /// The exponential per-destination backoff, `5, 10, 20, 40, 80, ...`, capped at
    /// [`Self::CONNECT_BACKOFF_MAX_SECS`].
    fn connect_backoff_secs(failures: u32) -> u64 {
        let shift = failures.saturating_sub(1).min(6);
        Self::CONNECT_BACKOFF_MIN_SECS
            .saturating_mul(1u64 << shift)
            .min(Self::CONNECT_BACKOFF_MAX_SECS)
    }

    /// The seconds remaining on this destination's connect backoff, or `None` when a
    /// stream may be opened now.
    pub fn blocked_secs(&self, dest: &[u8; 32]) -> Option<u64> {
        let now = now_secs();
        let remote = self.remote.get(dest)?;
        (remote.blocked_until_secs > now).then(|| remote.blocked_until_secs - now)
    }

    /// The seconds left before new connections to `dest` must be refused, or `None`
    /// when one may be opened.
    ///
    /// [`Self::blocked_secs`] answers from the failure window alone, and that once
    /// cut short a page that was *loading fine*: of ten parallel requests, nine may
    /// be delivering data while a single handshake fails, and refusing the next
    /// resource would punish a live site. A connect that succeeded within
    /// [`Self::RECENT_SUCCESS_GRACE_SECS`] therefore wins over the window, while a
    /// destination with no such success keeps the hard stop that protects us from
    /// the 24-hour `429` ban.
    pub fn should_refuse_connect(&self, dest: &[u8; 32], now: u64) -> Option<u64> {
        let remote = self.remote.get(dest)?;
        if remote.blocked_until_secs <= now {
            return None;
        }
        let recently_reached = remote.last_success_secs > 0
            && now.saturating_sub(remote.last_success_secs) < Self::RECENT_SUCCESS_GRACE_SECS;
        if recently_reached {
            return None;
        }
        Some(remote.blocked_until_secs - now)
    }

    /// The per-destination failure windows as `(dest hex, blocked_until, streak)`,
    /// so that a restart does not forget a destination that has just refused us; the
    /// 24-hour `429` ban we earned is exactly the state a fresh process would throw
    /// away before knocking on the same door again.
    pub fn throttle_snapshot(&self) -> Vec<(String, u64, u32)> {
        let now = now_secs();
        let mut rows: Vec<(String, u64, u32)> = self
            .remote
            .iter()
            .filter(|(_, r)| r.blocked_until_secs > now || r.connect_failures > 0)
            .map(|(h, r)| (hex::encode(h), r.blocked_until_secs, r.connect_failures))
            .collect();
        for (h, (until, failures)) in &self.pending_backoff {
            if !rows.iter().any(|(k, _, _)| k == &hex::encode(h)) {
                rows.push((hex::encode(h), *until, *failures));
            }
        }
        rows
    }

    /// Restores what [`Self::throttle_snapshot`] saved; entries that have already
    /// expired are kept only for their streak count, and unknown destinations are
    /// ignored, their remote entry appearing with the first lease set.
    pub fn restore_throttle_snapshot(&mut self, rows: &[(String, u64, u32)]) {
        for (hex_dest, blocked_until, failures) in rows {
            let Ok(bytes) = hex::decode(hex_dest) else {
                continue;
            };
            let Ok(dest) = <[u8; 32]>::try_from(bytes.as_slice()) else {
                continue;
            };
            match self.remote.get_mut(&dest) {
                Some(remote) => {
                    remote.blocked_until_secs = *blocked_until;
                    remote.connect_failures = *failures;
                }
                None => {
                    self.pending_backoff.insert(dest, (*blocked_until, *failures));
                }
            }
        }
    }

    /// The window above, overridable for a live A/B experiment through
    /// `I2P_LEASE_SUSPECT_SECS`: a value of `0` disables the memory entirely, an arm
    /// needed to answer whether skipping a lease that swallowed a SYN truly helps,
    /// since live145, with no memory, resolved 68 percent of attempts to
    /// `i2p-projekt.i2p` while live148, with the 90 s memory, resolved only 40
    /// percent, and such a difference must be attributed before the mechanism can be
    /// trusted.
    fn lease_suspect_secs() -> u64 {
        Self::parse_suspect_window(std::env::var("I2P_LEASE_SUSPECT_SECS").ok().as_deref())
    }

    /// The pure part of [`Self::lease_suspect_secs`]: `None` keeps the default,
    /// `0` disables the memory, and anything unparsable also keeps the default, so
    /// that a typo in a long run cannot silently turn the mechanism off.
    fn parse_suspect_window(raw: Option<&str>) -> u64 {
        match raw.and_then(|v| v.trim().parse::<u64>().ok()) {
            Some(0) => 0,
            Some(v) => v,
            None => Self::LEASE_SUSPECT_SECS,
        }
    }

    /// The pure part of [`Self::lease_pin_enabled`]: pinning is on by default and
    /// the A/B arm must be an explicit `0`, `off` or `false`, for a typo must not
    /// change the picker's behaviour.
    fn parse_lease_pin(raw: Option<&str>) -> bool {
        !matches!(raw.map(str::trim), Some("0") | Some("off") | Some("false"))
    }

    /// Whether the remote-lease pin is active (`I2P_LEASE_PIN`), read once because
    /// this sits on the send path of every message.
    ///
    /// The round-robin picker, represented by the `0` arm, against pinning a
    /// working lease and switching only on expiry, connect failure, duplicates or
    /// retransmissions.
    fn lease_pin_enabled() -> bool {
        static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *ENABLED.get_or_init(|| {
            Self::parse_lease_pin(std::env::var("I2P_LEASE_PIN").ok().as_deref())
        })
    }

    /// A stream that died without a SYN-ACK says that something is wrong with the
    /// path, though not *which* leg is at fault, whether the destination lease we
    /// chose or the outbound tunnel we pinned; both are therefore rotated so that the
    /// retry explores a different pair. A lease-only rotation kept reusing a dead
    /// outbound tunnel for as long as it looked healthy to `outbound_ready`, as
    /// measured when the same URL failed from a ten-minute probe and succeeded seconds
    /// later from a manual one while neighbouring destinations were unaffected.
    ///
    /// The lease mark is bounded by the suspect window (90 s by default, see
    /// `LEASE_SUSPECT_SECS`), while the pin is simply dropped and the next send
    /// selects anew, an event the router counts as a pin re-selection.
    pub fn note_connect_failure(&mut self, dest: &[u8; 32]) -> bool {
        self.note_connect_failure_with_window(dest, Self::lease_suspect_secs(), now_secs())
    }

    /// [`Self::note_connect_failure`] with the suspect window and the clock given
    /// explicitly, so that the A/B arms can be tested without touching the process
    /// environment.
    ///
    /// A `window == 0` disables only the lease memory, for the tunnel and pin
    /// rotation and the connect backoff must still run; an earlier early return
    /// skipped all of it, so `I2P_LEASE_SUSPECT_SECS=0` silently switched the whole
    /// of the failure handling off.
    fn note_connect_failure_with_window(&mut self, dest: &[u8; 32], window: u64, now: u64) -> bool {
        let Some(remote) = self.remote.get_mut(dest) else {
            return false;
        };
        // A failed connection always drops the affinity, because the tunnel is the leg
        // we cannot verify in any other way, and selecting again costs only one
        // choice.
        remote.out_tunnel = None;
        // The remote lease that swallowed the SYNs rotates with it: the next pick
        // may not land on the same tunnel, since the suspect mark below excludes it
        // until the window passes, and a lease that has just failed loses its
        // confirmation.
        let failed = remote.pinned_lease.take();
        for tid in [failed, remote.last_picked].into_iter().flatten() {
            remote.confirmed_leases.retain(|t| *t != tid);
        }
        // Backoff is applied per destination as well: a destination that keeps failing
        // counts our connections and answers `429 Retry-After: 86400` once we overdo it,
        // as measured on `stormycloud.i2p` after a day of retry storms, where every
        // further attempt inside that window was wasted and merely extended the ban. The
        // wait grows from 5 through 10 and so on to 300 s and decays once a window passes
        // without another failure, so that a healed destination is not punished for a
        // past streak.
        //
        // Decay comes only after a *quiet* period, not merely when the window expires: a
        // destination that keeps failing every few minutes must keep backing off, while
        // one that has been fine for [`Self::CONNECT_BACKOFF_MAX_SECS`] begins again from
        // the minimum. Subtracting one level, from 5 to 10 and so on, never actually
        // decayed, because the next increment restored the previous level and a healed
        // destination stayed at the 300 s step for good; a full quiet window now restarts
        // the series.
        let streak = if now > remote.blocked_until_secs + Self::CONNECT_BACKOFF_MAX_SECS {
            0
        } else {
            remote.connect_failures
        };
        remote.connect_failures = streak.saturating_add(1);
        remote.blocked_until_secs = now + Self::connect_backoff_secs(remote.connect_failures);
        if window == 0 {
            return false;
        }
        let Some(tid) = remote.last_picked else {
            return false;
        };
        let until = now + window;
        match remote.suspect_until.iter_mut().find(|(t, _)| *t == tid) {
            Some(entry) => entry.1 = until,
            None => remote.suspect_until.push((tid, until)),
        }
        // Expired marks are dropped so that the list cannot grow with the churn of
        // the set.
        remote.suspect_until.retain(|(_, u)| *u > now);
        true
    }

    /// A stream has reached the peer, which proves the destination reachable, so
    /// the failure streak and its backoff window are cleared.
    ///
    /// The success is also remembered in `RemoteDestination::last_success_secs`:
    /// for [`Self::RECENT_SUCCESS_GRACE_SECS`] afterwards a failed parallel
    /// handshake no longer refuses new connections, so one unlucky `SYN` does not
    /// cut short a page whose other resources are loading fine.
    ///
    /// Only a *successful* connect proves the path healthy again; without this the
    /// streak survived recovery and the destination kept paying a wait of up to
    /// [`Self::CONNECT_BACKOFF_MAX_SECS`] for failures it had already made good. A
    /// pending row from the throttle snapshot is dropped with the streak, so that a
    /// restart cannot re-apply a healed history, and for an unknown destination the
    /// call is a cheap no-op.
    pub fn note_connect_success(&mut self, dest: &[u8; 32]) {
        self.pending_backoff.remove(dest);
        let now = now_secs();
        if let Some(remote) = self.remote.get_mut(dest) {
            remote.connect_failures = 0;
            remote.blocked_until_secs = 0;
            // Remembered so that a failure hard on the heels of this one cannot cut short
            // the page that is loading (`should_refuse_connect`).
            remote.last_success_secs = now;
            // The lease that has just carried a SYN-ACK is a proven path, unless an
            // earlier failure has already marked it suspect, and a fresh selection
            // will therefore try it first.
            if let Some(tid) = remote.last_picked {
                let fresh = !remote
                    .suspect_until
                    .iter()
                    .any(|(t, until)| *t == tid && *until > now);
                if fresh && !remote.confirmed_leases.contains(&tid) {
                    remote.confirmed_leases.push(tid);
                }
            }
        }
    }

    /// Updates our lease candidates; publication happens when
    /// [`Self::publish_lease_set`] is called and [`LeaseManager::should_publish`] so
    /// allows.
    pub fn update_our_leases(&mut self, candidates: &[Lease2], now: u64) -> bool {
        self.leases.update(candidates, now)
    }

    /// A liveness-pruning lease update: the active set becomes exactly the live
    /// candidates, so that the leases of failed or removed inbound tunnels disappear
    /// at once rather than lingering until their end date. The router's
    /// lease-maintenance loop uses this method, while `update_our_leases`, which
    /// merges, remains for callers that must keep still-valid old leases.
    pub fn update_our_live_leases(&mut self, candidates: &[Lease2], now: u64) -> bool {
        self.leases.update_live(candidates, now)
    }

    /// Builds and remembers a signed LS2 when a publication is due.
    pub fn publish_lease_set(&mut self, now: u64) -> Result<Option<Vec<u8>>> {
        // No signature is ever made for an externally owned identity, since we hold no
        // signing key for it and its lease set arrives already signed, the adopted set
        // remaining in place.
        if self.external {
            return Ok(None);
        }
        // Expired leases are pruned before the decision of what to publish is
        // taken.
        self.leases.update(&[], now);
        if !self.leases.should_publish(now) {
            return Ok(None);
        }
        let bytes = self.local.build_ls2_with_options(
            self.leases.leases(),
            now as u32,
            self.leases.lifetime_secs() as u16,
            &self.leaseset_options,
        )?;
        self.leases.mark_published(now as u32);
        self.current_ls2 = Some(bytes.clone());
        self.current_ls2_leases = self.leases.leases().to_vec();
        self.current_ls2_built_at = now;
        self.current_ls2_version = self.current_ls2_version.wrapping_add(1).max(1);
        self.published_ls2 = Some(bytes.clone());
        Ok(Some(bytes))
    }

    /// Makes sure that a signed lease set is available for attaching to outgoing
    /// New Sessions, building one on demand from the live leases when the maintenance
    /// tick has not yet produced it; the return value says whether a set is available.
    /// The live set exists as soon as there is something to sign, while publication to
    /// the NetDB follows on its own timer, and attaching only the *published* copy
    /// once left every New Session of the first minutes after a destination gained its
    /// first tunnels without our leases, so that the peer could not answer (live62
    /// counted 15 unattached NS in a single failed fetch).
    pub fn ensure_leaseset_for_attach(&mut self, now: u64) -> bool {
        if self.external {
            // The owner-signed set arrives through `adopt_external_leaseset`, and no
            // signing is possible here (see `from_identity_external`).
            return self.current_ls2.is_some() || self.published_ls2.is_some();
        }
        self.leases.update(&[], now);
        if !self.leases.has_leases() {
            // When nothing live remains to build from, the last set is kept, for an empty
            // set cannot be published and would only withdraw our leases.
            return self.current_ls2.is_some();
        }
        // The cached set is valid only for the live leases from which it was built:
        // `update_our_live_leases` replaces that list whenever a tunnel dies or a
        // new one is promoted, and attaching a stale set would send the peer's
        // answers into a dead gateway. The set must also be rotated before its own
        // expiry, since without a `publish_lease_set` call nothing else would ever
        // refresh it.
        let expiring = self.current_ls2_built_at
            + self.leases.lifetime_secs().saturating_sub(PUBLISH_BEFORE_EXPIRY_SECS) as u64
            <= now;
        if self.current_ls2.is_some()
            && self.current_ls2_leases == self.leases.leases()
            && !expiring
        {
            return true;
        }
        match self.local.build_ls2_with_options(
            self.leases.leases(),
            now as u32,
            self.leases.lifetime_secs() as u16,
            &self.leaseset_options,
        ) {
            Ok(bytes) => {
                self.current_ls2 = Some(bytes);
                self.current_ls2_leases = self.leases.leases().to_vec();
                self.current_ls2_built_at = now;
                self.current_ls2_version = self.current_ls2_version.wrapping_add(1).max(1);
                true
            }
            Err(e) => {
                tracing::warn!(error = %e, "destination: on-demand lease set build failed");
                false
            }
        }
    }

    /// The attachable signed lease set, as refreshed by
    /// [`Self::ensure_leaseset_for_attach`], provided even when this destination never
    /// publishes it to the NetDB (`dontPublishLeaseSet`).
    pub fn current_lease_set(&self) -> Option<&[u8]> {
        self.current_ls2.as_deref()
    }

    /// Adopts a lease set signed by an external owner (I2CP `CreateLeaseSet2`),
    /// storing it as our published set to be attached to New Sessions and served to
    /// peers without any signing of our own; it also turns the context to external
    /// mode so that [`Self::publish_lease_set`] can never sign for this identity.
    pub fn adopt_external_leaseset(&mut self, ls2_bytes: Vec<u8>) {
        self.external = true;
        if self.current_ls2.as_deref() != Some(ls2_bytes.as_slice()) {
            self.current_ls2_version = self.current_ls2_version.wrapping_add(1).max(1);
        }
        self.current_ls2 = Some(ls2_bytes.clone());
        self.published_ls2 = Some(ls2_bytes);
    }

    /// The publication gate for an external owner (I2CP client-identity hosting):
    /// it updates the live lease set from `candidates` and reports whether a fresh
    /// client-signed set must be requested (`RequestVariableLeaseSet`), on the first
    /// publication, a change of the live set or the approach of expiry, following the
    /// same rotation policy as the signing path and never signing itself.
    pub fn external_publish_request_due(&mut self, candidates: &[Lease2], now: u64) -> bool {
        self.leases.update_live(candidates, now);
        self.leases.should_publish(now)
    }

    /// Records that the client-signed lease set was published, or republished, at
    /// `now`, so that the maintenance loop does not ask for another until the rotation
    /// policy fires again.
    pub fn mark_external_published(&mut self, now: u64) {
        self.leases.mark_published(now as u32);
    }

    /// The bytes of the last published lease set, if one has been published.
    pub fn published_lease_set(&self) -> Option<&[u8]> {
        self.published_ls2.as_deref()
    }

    /// Wraps payload blocks towards `dest` and arranges their delivery through a
    /// tunnel.
    ///
    /// While no session towards `dest` has been established, our published lease set,
    /// if there is one, is attached as a DatabaseStore garlic clove so that the peer
    /// can reply.
    ///
    /// The whole procedure runs in one call, which remains convenient for callers
    /// outside the hot delivery path; the router instead uses the two-phase split
    /// of [`Self::begin_outgoing`], [`OutgoingNewSession::build`] and
    /// [`Self::finish_outgoing`], so that a New Session key agreement never runs
    /// under the destination lock.
    pub fn plan_outgoing(
        &mut self,
        dest: &[u8; 32],
        blocks: &[PayloadBlock],
        now: u64,
    ) -> Result<OutgoingTunnelMessage> {
        match self.begin_outgoing(dest, blocks, now)? {
            OutgoingPlan::Ready(message) => Ok(message),
            OutgoingPlan::NewSession(plan) => self.finish_outgoing(plan.build()?, now),
        }
    }

    /// The in-lock half of [`Self::plan_outgoing`]: it picks the lease, attaches
    /// our lease set when a New Session is needed, and resolves every cheap branch of
    /// the session logic.
    ///
    /// A fresh New Session returns as a draft whose key agreement must wait until
    /// this lock has been released.
    pub fn begin_outgoing(
        &mut self,
        dest: &[u8; 32],
        blocks: &[PayloadBlock],
        now: u64,
    ) -> Result<OutgoingPlan> {
        let (lease, enc_key) = {
            let remote = self
                .remote
                .get_mut(dest)
                .ok_or_else(|| anyhow!("no lease set for destination"))?;
            let lease = pick_lease(remote, now)
                .ok_or_else(|| anyhow!("no valid lease for destination"))?;
            // Key sections take precedence over the identity key, since a set may re-key or
            // advertise ML-KEM or authorized keys in its sections.
            let enc_key = remote_ratchet_key(&remote.ls2)
                .map(|(key, _)| key)
                .ok_or_else(|| anyhow!("destination does not support ECIES"))?;
            (lease, enc_key)
        };
        self.last_send_lease = Some((lease.tunnel_id, lease.gateway, lease.end_secs as u64));

        let mut payload: Vec<PayloadBlock> = Vec::with_capacity(blocks.len() + 1);
        // `is_established` ignores session inactivity (90 s), so a session idle for
        // 90 to 600 s still counted as established while `wrap` was in fact
        // restarting it with a bare New Session, leaving our lease set unattached
        // and the peer unable to answer until the ten-minute expiry;
        // `has_active_session` mirrors the branch that `wrap_at` will truly take at
        // this `now`.
        let established = self.sessions.has_active_session(&enc_key, now);
        // `current_ls2` is kept aligned with the live inbound tunnels at all times, even
        // for established Existing Sessions, because `ensure_leaseset_for_attach` is O(1)
        // when nothing has changed and bumps `current_ls2_version` whenever the tunnels
        // rotate or the set draws near expiry.
        self.ensure_leaseset_for_attach(now);

        let mut es_ls_update = false;
        if established && self.current_ls2_version > 0 {
            let ack_state = self.sessions.active_session_ack_state(&enc_key);
            if let Some(entry) = self.ls2_delivery.get_mut(&enc_key) {
                if entry.version == self.current_ls2_version && !entry.confirmed {
                    if let (Some(sent_id), Some((_, Some(confirmed_id)))) =
                        (entry.sent_msg_id, ack_state)
                    {
                        if es_msg_id_confirmed(confirmed_id, sent_id) {
                            entry.confirmed = true;
                        }
                    }
                }
                if entry.version != self.current_ls2_version
                    || (!entry.confirmed
                        && entry.sends < ES_LEASESET_MAX_SENDS
                        && now.saturating_sub(entry.last_sent_secs) >= ES_LEASESET_RESEND_SECS)
                {
                    es_ls_update = true;
                }
            } else if ack_state.is_some() {
                // An active Existing Session with no delivery recorded yet has our current
                // LeaseSet2 pushed once, so that non-publishing destinations stay reachable
                // through long transfers.
                es_ls_update = true;
            }
        }

        let attach_ls = !established || es_ls_update;
        let mut attached_ls_version: Option<u64> = None;
        let mut es_sent_msg_id: Option<u32> = None;
        if attach_ls {
            if let Some(ls2) = self.current_ls2.as_deref().or(self.published_ls2.as_deref()) {
                payload.push(lease_set_clove(ls2, now)?);
                attached_ls_version = Some(self.current_ls2_version);
                if es_ls_update {
                    es_sent_msg_id = self
                        .sessions
                        .active_session_ack_state(&enc_key)
                        .map(|(next_id, _)| next_id);
                    self.sessions.request_session_ack(&enc_key);
                }
                if tracing::enabled!(tracing::Level::DEBUG) {
                    match LeaseSet2::parse(ls2) {
                        Ok(parsed) => {
                            let section_ok = parsed.ratchet_key_section().map(|(t, k)| {
                                t == self.local.crypto_type
                                    && k == self.local.encryption_public()
                            });
                            tracing::debug!(
                                dest = ?dest,
                                established,
                                ls_version = self.current_ls2_version,
                                ls_leases = parsed.leases.len(),
                                published = parsed.published_secs,
                                age_secs = now.saturating_sub(parsed.published_secs as u64),
                                expires_secs = parsed.expires_secs,
                                section_ok = ?section_ok,
                                "destination: attaching LS clove"
                            );
                        }
                        Err(e) => tracing::warn!(error = %e, "destination: attached LS clove does not parse"),
                    }
                }
            } else if !established {
                tracing::debug!(
                    dest = ?dest,
                    "destination: no lease set to attach to NS (no live leases)"
                );
            }
        }
        payload.extend_from_slice(blocks);

        let wrap_plan = self.sessions.begin_wrap(&enc_key, &payload, now)?;
        self.tick_schedule.wake();
        if let Some(ver) = attached_ls_version {
            if self.ls2_delivery.len() >= MAX_REMOTE_LEASESETS
                && !self.ls2_delivery.contains_key(&enc_key)
            {
                self.ls2_delivery
                    .retain(|k, _| self.remote_by_static.contains_key(k));
            }
            if !established {
                self.ls2_delivery.insert(
                    enc_key,
                    LeaseSetDelivery {
                        version: ver,
                        sent_msg_id: None,
                        last_sent_secs: now,
                        sends: 1,
                        confirmed: true,
                    },
                );
            } else if es_ls_update {
                let sends = self
                    .ls2_delivery
                    .get(&enc_key)
                    .filter(|e| e.version == ver)
                    .map(|e| e.sends.saturating_add(1))
                    .unwrap_or(1);
                self.ls2_delivery.insert(
                    enc_key,
                    LeaseSetDelivery {
                        version: ver,
                        sent_msg_id: es_sent_msg_id,
                        last_sent_secs: now,
                        sends,
                        confirmed: false,
                    },
                );
            }
        }
        match wrap_plan {
            WrapPlan::Ready(session_message) => {
                if !established {
                    trace_session_message(dest, &enc_key, &payload, &session_message);
                }
                Ok(OutgoingPlan::Ready(OutgoingTunnelMessage {
                    gateway: lease.gateway,
                    tunnel_id: lease.tunnel_id,
                    garlic_payload: wrap_ratchet_message(&session_message),
                }))
            }
            WrapPlan::NewSession(draft) => Ok(OutgoingPlan::NewSession(OutgoingNewSession {
                dest: *dest,
                enc_key,
                gateway: lease.gateway,
                tunnel_id: lease.tunnel_id,
                established,
                draft,
            })),
        }
    }

    /// The in-lock half of the New Session path: it installs the handshake built
    /// outside the lock, or keeps the one a concurrent send has already installed in
    /// its place, and then frames the message.
    pub fn finish_outgoing(
        &mut self,
        plan: BuiltOutgoing,
        now: u64,
    ) -> Result<OutgoingTunnelMessage> {
        let BuiltOutgoing {
            dest,
            enc_key,
            gateway,
            tunnel_id,
            established,
            built,
        } = plan;
        let trace_payload = if !established && tracing::enabled!(tracing::Level::DEBUG) {
            Some(built.payload().to_vec())
        } else {
            None
        };
        let session_message = self.sessions.finish_new_session(built, now)?;
        self.tick_schedule.wake();
        if let Some(payload) = trace_payload {
            trace_session_message(&dest, &enc_key, &payload, &session_message);
        }
        Ok(OutgoingTunnelMessage {
            gateway,
            tunnel_id,
            garlic_payload: wrap_ratchet_message(&session_message),
        })
    }

    /// The session maintenance tick, which advances the handshake and session
    /// timers, restarts inactive sessions and clears unanswered Ack requests (see
    /// [`SessionManager::tick`]).
    pub fn tick(&mut self) {
        self.sessions.tick();
    }

    /// The earliest Unix second at which `tick` or `due_session_responses` has work
    /// to do, or `u64::MAX` when both are idle.
    pub fn next_tick_due_secs(&self, now: u64) -> u64 {
        self.sessions.next_tick_due_secs(now)
    }

    /// Runs [`Self::tick`] together with [`Self::due_session_responses`] and hands
    /// the exact next Ratchet timer deadline to the lock-free [`TickSchedule`].
    pub fn tick_and_due_responses(&mut self, now: u64) -> Vec<OutgoingTunnelMessage> {
        let epoch = self.tick_schedule.epoch();
        self.tick();
        let due = self.due_session_responses(now);
        let next_due = self.sessions.next_tick_due_secs(now);
        self.tick_schedule
            .set_next_due_if_unchanged(epoch, next_due);
        due
    }

    /// Whether this destination owns the 8-byte tag at the head of a framed ratchet
    /// message.
    ///
    /// The question serves as a cheap pre-classification before the multi-destination
    /// dispatch attempts a full unwrap: a New Session frame carries no tag, so every
    /// hosted destination must try its own Diffie-Hellman, whereas an Existing Session
    /// or New Session Reply frame belongs to exactly one destination, which a tag
    /// lookup finds without any cryptography at all.
    pub fn knows_ratchet_tag(&self, tag: &[u8; 8]) -> bool {
        self.sessions.knows_session_tag(tag)
    }

    /// Outgoing messages that owe a reply regardless of the application: New
    /// Sessions received more than 3 s ago whose New Session Reply has not yet been
    /// sent, the same duty the protocol's response timer imposes. Sending them also
    /// completes the paired session.
    pub fn due_session_responses(&mut self, now: u64) -> Vec<OutgoingTunnelMessage> {
        // Answers are sent on the very next tick when the peer's lease set is known.
        //
        // The 3 s response window batches a reply together with application data, but a
        // stream SYN has nothing to batch with, so the window merely added 3 s to every
        // handshake, and each SYN retransmission restarted the wait, as in live70, where
        // 28 s passed before the first echoed byte of a 256-byte request. Passing `now`
        // plus the window makes every pending handshake due at once; peers we cannot yet
        // address are still skipped below, and the 15 s establish timeout still reaps
        // answerless handshakes during `tick`.
        let peers = self.sessions.due_reply_peers(now + NSR_REPLY_TIMEOUT_SECS);
        let mut out = Vec::new();
        for static_key in peers {
            let Some(dest) = self.remote_by_static.get(&static_key).copied() else {
                // When the peer's lease set is unknown, the reply leaves with the next
                // application send instead.
                continue;
            };
            if let Ok(plan) = self.plan_outgoing(&dest, &[], now) {
                out.push(plan);
            }
        }
        out
    }

    /// Processes an inbound I2NP Garlic payload delivered to this destination by the
    /// tunnel endpoint, decrypting it, extracting its cloves and learning the peer's
    /// lease set from any DatabaseStore clove.
    pub fn handle_incoming(&mut self, garlic_payload: &[u8], now: u64) -> Result<IncomingGarlic> {
        let ratchet = unwrap_ratchet_message(garlic_payload)
            .ok_or_else(|| anyhow!("not a framed ratchet message"))?;
        self.handle_incoming_frame(ratchet, now)
    }

    /// The counterpart of [`Self::handle_incoming`] for an already unwrapped ratchet
    /// frame.
    ///
    /// It is kept separate so that a caller which must also check tag ownership, as
    /// the multi-destination dispatch does, can perform both under ONE destination
    /// lock rather than taking the lock twice.
    pub fn handle_incoming_frame(&mut self, ratchet: &[u8], now: u64) -> Result<IncomingGarlic> {
        let (incoming, pushed) = self.decrypt_frame(ratchet, now)?;
        // The peer's lease set is learned from DatabaseStore cloves, and a set is
        // accepted only when it advertises the static key of the session that
        // delivered it.
        for value in pushed {
            if let Err(e) = self.update_remote_leaseset_from_peer(&value, now, incoming.peer) {
                tracing::debug!(
                    error = %e,
                    "destination: rejected a pushed lease set"
                );
            }
        }
        Ok(incoming)
    }

    /// Decrypts a ratchet frame and parses its cloves **without adopting the lease
    /// sets** that the garlic pushes along, returning the pushed `LS2` byte strings
    /// so that the caller may verify and adopt them outside the destination lock
    /// (the signature check is the costly part of an inbound garlic).
    pub fn decrypt_frame(
        &mut self,
        ratchet: &[u8],
        now: u64,
    ) -> Result<(IncomingGarlic, Vec<Vec<u8>>)> {
        let incoming = self.sessions.unwrap(ratchet)?;
        self.tick_schedule.wake();
        Ok(self.finish_incoming(incoming, now))
    }

    /// The fast-path decryption of an ES or NSR frame under the destination lock,
    /// returning `Ok(None)` when `ratchet` matched no known session or handshake
    /// tag, which allows the caller to run `parse_new_session_auto` outside the
    /// lock.
    pub fn try_decrypt_existing_frame(
        &mut self,
        ratchet: &[u8],
        now: u64,
    ) -> Result<Option<(IncomingGarlic, Vec<Vec<u8>>)>> {
        match self.sessions.try_unwrap_existing_at(ratchet, now)? {
            Some(incoming) => {
                self.tick_schedule.wake();
                Ok(Some(self.finish_incoming(incoming, now)))
            }
            None => Ok(None),
        }
    }

    /// A clone of the local X25519 static secret, taken so that New Session
    /// decryption may run outside the lock.
    pub fn ns_decrypt_secret(&self) -> x25519_dalek::StaticSecret {
        self.sessions.local_secret_clone()
    }

    /// Adopts a `ParsedNewSession` that was decrypted off-lock, re-checking the
    /// `recent_ns` and `recent_unbound_ns` anti-replay filters beneath the lock.
    pub fn adopt_decrypted_new_session(
        &mut self,
        parsed: i2p_crypto::ratchet_handshake::ParsedNewSession,
        msg_hash: [u8; 32],
        now: u64,
    ) -> Result<(IncomingGarlic, Vec<Vec<u8>>)> {
        let incoming = self
            .sessions
            .adopt_parsed_new_session_at(parsed, msg_hash, now)?;
        self.tick_schedule.wake();
        Ok(self.finish_incoming(incoming, now))
    }

    /// Records the classification-failure statistics and diagnostics after an
    /// off-lock New Session decryption attempt has failed.
    pub fn note_unowned_ns_failure(&mut self, ratchet: &[u8], err: anyhow::Error) -> anyhow::Error {
        self.sessions.note_unowned_ns_failure(ratchet, err)
    }

    fn finish_incoming(
        &mut self,
        incoming: i2p_crypto::ratchet_manager::Incoming,
        now: u64,
    ) -> (IncomingGarlic, Vec<Vec<u8>>) {
        // When a peer starts a New Session towards us, it has just reached us through
        // our current LeaseSet2; that version is recorded as delivered so that we do not
        // redundantly re-attach it on the very first ES reply, while any *subsequent*
        // tunnel rotation is still pushed in band.
        if incoming.kind == IncomingKind::NewSession {
            if let Some(peer) = incoming.peer {
                self.ls2_delivery.insert(
                    peer,
                    LeaseSetDelivery {
                        version: self.current_ls2_version,
                        sent_msg_id: None,
                        last_sent_secs: now,
                        sends: 1,
                        confirmed: true,
                    },
                );
            }
        }

        let local_hash = *self.local.ident_hash();
        let mut cloves = Vec::new();
        for block in &incoming.blocks {
            if let PayloadBlock::GarlicClove(body) = block {
                if let Some(clove) = parse_ecies_clove(body) {
                    // A clove older than its own deadline, or one addressed to a
                    // router, a tunnel or a foreign destination, is not ours to
                    // process, for the client garlic handler dispatches only local
                    // cloves.
                    if u64::from(clove.expiration_secs) <= now {
                        tracing::debug!(
                            msg_id = clove.msg_id,
                            "destination: dropping an expired garlic clove"
                        );
                        continue;
                    }
                    let deliverable = match &clove.delivery {
                        EciesDelivery::Local => true,
                        EciesDelivery::Destination(hash) => *hash == local_hash,
                        EciesDelivery::Router(_) | EciesDelivery::Tunnel { .. } => false,
                    };
                    if !deliverable {
                        tracing::debug!(
                            msg_id = clove.msg_id,
                            "destination: dropping a garlic clove with non-local delivery"
                        );
                        continue;
                    }
                    cloves.push(clove);
                }
            }
        }
        let mut pushed = Vec::new();
        for clove in &cloves {
            if clove.msg_type == I2npMessageType::DatabaseStore as u8 {
                if let Ok(store) = DatabaseStore::decode(&clove.payload) {
                    if store.store_type == STORE_TYPE_STANDARD_LEASESET2 {
                        pushed.push(store.value);
                    }
                }
            }
        }
        (
            IncomingGarlic {
                peer: incoming.peer,
                kind: incoming.kind,
                blocks: incoming.blocks,
                cloves,
            },
            pushed,
        )
    }
}

/// Picks the next valid lease.
///
/// Spreading messages round-robin over every valid lease has long been the
/// protocol's habit and was once the habit here, until live142 measured what that
/// costs when some leases in a set are dead, as happens whenever a destination
/// rebuilds a tunnel after publishing: a set with **2+** valid leases connected
/// **1/6** of the time (an average of 82 797 ms), while a set with a single valid
/// lease connected **1/1** (815 ms), because round-robin turns one live lease
/// among N into a lottery whose prizes never arrive on the dead entries.
///
/// The policy now prefers the lease that lives longest (`end_secs`, the newest
/// tunnel, since a freshly published lease belongs to the tunnel created last),
/// rotates through the others whenever a fresh selection is needed so that a set
/// whose newest tunnel is broken still explores,, unless the `I2P_LEASE_PIN=0` A/B
/// arm is set, stays on the chosen lease ([`RemoteDestination::pinned_lease`])
/// until it is about to expire, turns suspect or the stream asks for a change; a
/// lease that has already carried a SYN-ACK
/// ([`RemoteDestination::confirmed_leases`]) outranks the rotation on a fresh
/// selection while it still has life left.
fn pick_lease(remote: &mut RemoteDestination, now: u64) -> Option<Lease2> {
    pick_lease_with(remote, now, DestinationContext::lease_pin_enabled())
}

/// The same choice as [`pick_lease`], with the pinning policy given
/// explicitly so that the A/B arms can be tested without touching the process
/// environment.
///
/// Works over fixed stack index arrays for standard LeaseSet2 sets (<= 16
/// leases) instead of allocating 4–5 `Vec<Lease2>` copies per outbound batch
/// while holding `destination.lock()`.
fn pick_lease_with(remote: &mut RemoteDestination, now: u64, pin: bool) -> Option<Lease2> {
    let leases = &remote.ls2.leases;
    remote.suspect_until.retain(|(_, until)| *until > now);

    // Small stack-backed index list (I2P LeaseSet2 caps at 16 leases; spills to
    // heap only if a synthetic set carries more than 16).
    const STACK_CAP: usize = 16;
    let mut valid_count = 0usize;
    let mut usable_stack = [0usize; STACK_CAP];
    let mut usable_len = 0usize;
    let mut usable_heap: Vec<usize> = Vec::new();
    let mut valid_stack = [0usize; STACK_CAP];
    let mut valid_len = 0usize;
    let mut valid_heap: Vec<usize> = Vec::new();

    for (idx, l) in leases.iter().enumerate() {
        if !l.is_valid_at(now) {
            continue;
        }
        valid_count += 1;
        if valid_len < STACK_CAP {
            valid_stack[valid_len] = idx;
            valid_len += 1;
        } else {
            if valid_heap.is_empty() {
                valid_heap.extend_from_slice(&valid_stack);
            }
            valid_heap.push(idx);
        }
        if l.end_secs as u64 > now + LEASE_MIN_REMAINING_SECS {
            if usable_len < STACK_CAP {
                usable_stack[usable_len] = idx;
                usable_len += 1;
            } else {
                if usable_heap.is_empty() {
                    usable_heap.extend_from_slice(&usable_stack);
                }
                usable_heap.push(idx);
            }
        }
    }
    if valid_count == 0 {
        return None;
    }

    let usable_indices: &[usize] = if !usable_heap.is_empty() {
        &usable_heap
    } else if usable_len > 0 {
        &usable_stack[..usable_len]
    } else if !valid_heap.is_empty() {
        &valid_heap
    } else {
        &valid_stack[..valid_len]
    };

    // Filter out suspect leases, failing open to `usable_indices` when every
    // candidate is suspect.
    let mut healthy_stack = [0usize; STACK_CAP];
    let mut healthy_len = 0usize;
    let mut healthy_heap: Vec<usize> = Vec::new();
    for &idx in usable_indices {
        let tid = leases[idx].tunnel_id;
        if !remote.suspect_until.iter().any(|(t, _)| *t == tid) {
            if healthy_len < STACK_CAP {
                healthy_stack[healthy_len] = idx;
                healthy_len += 1;
            } else {
                if healthy_heap.is_empty() {
                    healthy_heap.extend_from_slice(&healthy_stack);
                }
                healthy_heap.push(idx);
            }
        }
    }
    let cand_indices: &[usize] = if !healthy_heap.is_empty() {
        &healthy_heap
    } else if healthy_len > 0 {
        &healthy_stack[..healthy_len]
    } else {
        usable_indices
    };

    let pinned = if pin {
        remote.pinned_lease.and_then(|tid| {
            cand_indices
                .iter()
                .map(|&i| leases[i])
                .find(|l| l.tunnel_id == tid)
        })
    } else {
        None
    };

    let picked = match pinned {
        Some(lease) => Some(lease),
        None => {
            // Longest-lived confirmed lease with enough remaining lifetime first.
            let confirmed = cand_indices
                .iter()
                .map(|&i| leases[i])
                .filter(|l| remote.confirmed_leases.contains(&l.tunnel_id))
                .filter(|l| l.end_secs as u64 > now + CONFIRMED_LEASE_MIN_REMAINING_SECS)
                .max_by_key(|l| l.end_secs);
            confirmed.or_else(|| {
                // Stable newest-first sort over indices (stack array for <= 16).
                if cand_indices.len() <= STACK_CAP {
                    let mut ord = [0usize; STACK_CAP];
                    let n = cand_indices.len();
                    ord[..n].copy_from_slice(cand_indices);
                    ord[..n].sort_by_key(|&i| std::cmp::Reverse(leases[i].end_secs));
                    Some(leases[ord[remote.lease_cursor % n]])
                } else {
                    let mut ord = cand_indices.to_vec();
                    ord.sort_by_key(|&i| std::cmp::Reverse(leases[i].end_secs));
                    Some(leases[ord[remote.lease_cursor % ord.len()]])
                }
            })
        }
    };

    if let Some(lease) = picked {
        remote.last_picked = Some(lease.tunnel_id);
        tracing::debug!(
            tunnel_id = lease.tunnel_id,
            end_secs = lease.end_secs,
            gateway = ?&lease.gateway[..6],
            valid = valid_count,
            usable = usable_indices.len(),
            suspects = remote.suspect_until.len(),
            confirmed = remote.confirmed_leases.len(),
            cursor = remote.lease_cursor,
            pinned = pinned.is_some(),
            "destination: lease picked"
        );
        if pinned.is_none() {
            remote.lease_cursor = remote.lease_cursor.wrapping_add(1);
        }
        if pin {
            remote.pinned_lease = Some(lease.tunnel_id);
        }
    }
    picked
}

/// The leases that may be used for the next send: every valid lease except
/// those that have recently produced no SYN-ACK.
///
/// The rule fails open, for when every candidate is suspect the marks carry no
/// information, the whole set looking dead, and the caller keeps trying, which is
/// better than refusing to send at all.
#[cfg(test)]
fn selectable_leases(leases: &[Lease2], suspect: &[(u32, u64)]) -> Vec<Lease2> {
    let healthy: Vec<Lease2> = leases
        .iter()
        .copied()
        .filter(|l| !suspect.iter().any(|(t, _)| *t == l.tunnel_id))
        .collect();
    if healthy.is_empty() {
        leases.to_vec()
    } else {
        healthy
    }
}

/// The longest-lived lease among `leases` that has already carried a SYN-ACK
/// back to us and still has more than [`CONFIRMED_LEASE_MIN_REMAINING_SECS`] of
/// life.
///
/// Returning `None` lets the caller fall back to the newest-first rotation, so
/// that a set whose confirmed tunnels have all died keeps exploring.
#[cfg(test)]
fn confirmed_candidate(leases: &[Lease2], confirmed: &[u32], now: u64) -> Option<Lease2> {
    leases
        .iter()
        .filter(|l| confirmed.contains(&l.tunnel_id))
        .filter(|l| l.end_secs as u64 > now + CONFIRMED_LEASE_MIN_REMAINING_SECS)
        .max_by_key(|l| l.end_secs)
        .copied()
}

/// The selection rule behind [`pick_lease`], split out so that it can be tested
/// without a signed lease set: it orders the usable leases newest-first and
/// rotates through them on every pick.
#[cfg(test)]
fn choose_lease(leases: &[Lease2], cursor: usize) -> Option<&Lease2> {
    if leases.is_empty() {
        return None;
    }
    let mut ordered: Vec<&Lease2> = leases.iter().collect();
    // A stable sort is used, so that leases sharing an end date keep the order in
    // which the set placed them.
    ordered.sort_by_key(|l| std::cmp::Reverse(l.end_secs));
    ordered.get(cursor % ordered.len()).copied()
}

/// Builds a garlic clove whose DatabaseStore carries our lease set.
///
/// The delivery instructions are LOCAL, the instruction byte written as zero just
/// as the wire convention sets it, for with Destination and hash instructions a
/// client-side distributor would NOT store the DatabaseStore in the client netdb
/// and the reply to our New Session would die with
/// `STATUS_SEND_FAILURE_NO_LEASESET` (live30: cause 21).
fn lease_set_clove(ls2_bytes: &[u8], now: u64) -> Result<PayloadBlock> {
    let store = DatabaseStore {
        key: {
            // The store key is the destination being advertised; it is parsed from the
            // payload so that it stays consistent with the signed data.
            let parsed = LeaseSet2::parse(ls2_bytes)?;
            *parsed.destination.ident_hash()
        },
        store_type: STORE_TYPE_STANDARD_LEASESET2,
        value: ls2_bytes.to_vec(),
        ..Default::default()
    };
    let body = build_ecies_clove_body(
        &EciesDelivery::Local,
        I2npMessageType::DatabaseStore as u8,
        rand::random::<u32>(),
        (now + CLOVE_EXPIRATION_SECS as u64) as u32,
        &store.encode(),
    );
    Ok(PayloadBlock::GarlicClove(body))
}

/// A convenience returning the current Unix time in seconds.
pub fn current_time_secs() -> u64 {
    now_secs()
}

#[cfg(test)]
mod tests;

