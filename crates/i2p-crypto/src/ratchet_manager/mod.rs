//! This module holds the ECIES-X25519-AEAD-Ratchet session manager, which
//! handles peer lookup, message classification, and NS, NSR, and ES routing
//! for one local static key, whether that key belongs to a destination
//! context or to the router itself.
//!
//! At the cryptographic layer it keeps the peer and tag tables that the
//! protocol requires of a destination:
//!
//! - Messages are classified first by exact tag lookup, against the
//!   Existing Session tags of current and previous tag sets and against the
//!   NSR tags held in the `nsr_tags` index. Only when both lookups miss does
//!   a bounded reply-chain search look for a late New Session Reply;
//!   everything else is parsed as a New Session, and a tag claimed by two
//!   owners is rejected.
//! - A `wrap()` with no established session creates a New Session, always
//!   with a mandatory leading DateTime block, and records the handshake
//!   state that the reply will need; a New Session Reply arriving later
//!   establishes the paired bidirectional session.
//! - While a peer's New Session is waiting for a reply, a `wrap()` toward
//!   that peer produces the New Session Reply instead, pairing both
//!   directions at once.
//!
//! Timers, retransmission scheduling, replay filters, and garlic clove
//! assembly live one layer above.

use anyhow::{anyhow, Result};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

use crate::ratchet_handshake::{
    create_new_session, create_new_session_hfs, parse_new_session_auto, verify_new_session_reply,
    AliceHandshakeState, EstablishedRatchets, NsrResender, NsrTagMatch, ParsedNewSession,
    RatchetPqVariant, StaticKeypair, NSR_MIN_LEN, NSR_TAGSET_TAGS,
};
use crate::ratchet::TagWindowEvent;
use crate::ratchet_payload::{encode_blocks, parse_blocks, PayloadBlock};
use crate::ratchet_session::{datetime_now, RatchetSession};

/// This constant fixes the time within which an NSR must be sent after a New
/// Session is received: three seconds, after which the pending reply is
/// overdue.
pub const NSR_REPLY_TIMEOUT_SECS: u64 = 3;
/// This constant fixes how long an unestablished session may remain
/// incomplete before it expires: fifteen seconds from the moment the New
/// Session arrived.
pub const SESSION_ESTABLISH_TIMEOUT_SECS: u64 = 15;
/// This constant defines the 60-second window in which an identical New
/// Session message is treated as a replay.
pub const NS_REPLAY_WINDOW_SECS: u64 = 60;
/// This constant sets the clock skew tolerated in the New Session DateTime
/// block when one is present: 60 seconds either way.
pub const NS_DATETIME_SKEW_SECS: u64 = 60;
/// This constant sets the window in which an identical *unbound* New Session is
/// rejected as a replay.
///
/// It spans twice the DateTime skew, so a datagram that still passes the
/// freshness check always lies inside the filter window and cannot be
/// delivered a second time.
const UNBOUND_NS_REPLAY_WINDOW_SECS: u64 = 2 * NS_DATETIME_SKEW_SECS;
/// This constant sets the ceiling on tracked unbound New Session keys: when
/// 4096 entries are held, the oldest is evicted so the filter cannot grow
/// without bound.
const MAX_UNBOUND_NS_TRACKED: usize = 4096;
/// This constant sets the hard cap on the peers tracked by one manager.
///
/// Existing Session classification may walk the whole peer table, so
/// thousands of phantom entries both hold memory and slow every receive; the
/// cap holds even while handshakes arrive faster than they can expire.
const MAX_TRACKED_PEERS: usize = 4096;
/// This constant sets how long a superseded outbound handshake, one replaced
/// by a newer New Session, keeps its NSR receive tags alive: 180 seconds.
///
/// While a stream's SYN retries every few seconds, each send replaces the
/// pending New Session with a fresh ephemeral key, and through real tunnels
/// the reply to an *earlier* attempt routinely arrives only after a newer New
/// Session has gone out. Every sent New Session therefore keeps its tag set
/// registered for 180 seconds, and the first reply that arrives completes the
/// session, later duplicates being discarded as "already exists". Dropping
/// the old tags too soon once turned every such reply into an unclassifiable
/// `chachapoly decrypt failed`, as a live run showed with 33,000 drops and no
/// session to any remote site.
pub const NSR_TAG_LIFETIME_SECS: u64 = 180;
/// This constant sets the cap on superseded handshakes retained beyond the
/// pending one; the oldest is dropped first, together with its tags.
const MAX_SUPERSEDED_HANDSHAKES: usize = 16;
/// This constant sets how many reply tags the receiver may advance its own
/// chain past the registered window while classifying a New Session Reply:
/// 256.
///
/// The responder burns one tag per NSR and re-emits an NSR on *every*
/// outbound message until Alice's first reply arrives. With a fast
/// retransmit timer, a 50 ms streaming tick, that is roughly 20 NSRs per
/// second, so a fixed snapshot of 12 tags is exhausted in well under a
/// second; a live run once classified a single NSR and then recorded 1131
/// consecutive `unknown session tag` drops while the session refused to
/// establish and the echo stalled at 41 of 256 bytes. Advancing the reply tag
/// chain itself, as the reference behaviour does, is what this look-ahead
/// mirrors.
const NSR_TAG_LOOKAHEAD: usize = 256;
/// This constant sets the maximum number of pending and superseded
/// handshakes considered by the late-NSR chain search for one message,
/// sixteen in all. Exact registered tags are routed through the `nsr_tags`
/// index and never pay for this scan.
const NSR_FALLBACK_MAX_HANDSHAKES: usize = 16;
/// This constant bounds the maximum number of future NSR tags that one
/// message's fallback search may derive across all handshakes it considers,
/// enough to cover the full [`NSR_TAG_LOOKAHEAD`] window of every one of
/// [`NSR_FALLBACK_MAX_HANDSHAKES`] handshakes.
const NSR_FALLBACK_MAX_TAG_STEPS: usize = NSR_FALLBACK_MAX_HANDSHAKES * NSR_TAG_LOOKAHEAD;
/// This constant sets the per-destination rate limit for fallback NSR tag
/// derivation, counted in derived tags per second and set to 8192. Once the
/// allowance is exhausted, tag-bearing messages skip the chain search, though
/// they still reach the New Session parser, until the second turns over.
const NSR_FALLBACK_STEPS_PER_SEC: u64 = 8192;

/// This struct holds the aggregated classification counters of one
/// [`SessionManager`], or one local destination: exact tag hits, bounded fallback
/// passes, and drops. No destination, peer, tag, or payload identifier is recorded
/// here.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClassifyStats {
    /// Counts ES messages routed by an exact tag hit in a live or old tag set.
    pub exact_es_hits: u64,
    /// Counts NSR messages routed through the exact `nsr_tags` index.
    pub exact_nsr_hits: u64,
    /// Counts fallback chain searches started because the tag was in neither
    /// exact index.
    pub fallback_scans: u64,
    /// Counts unique NSR candidates found by the fallback chain search.
    pub fallback_nsr_hits: u64,
    /// Counts future NSR tags derived during fallback searches.
    pub fallback_tag_steps: u64,
    /// Counts fallback searches skipped because the per-second budget had
    /// already been spent.
    pub fallback_skipped: u64,
    /// Counts tags that matched more than one owner and were therefore rejected.
    pub ambiguous_tag_drops: u64,
    /// Counts tag-bearing messages that matched no owner and then failed New
    /// Session parsing.
    pub unowned_tag_drops: u64,
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Names the kind of a decrypted incoming message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IncomingKind {
    /// This variant is a New Session, bound or unbound; `peer` is `None` when it
    /// is unbound.
    NewSession,
    /// This variant is a New Session Reply, after which the session is
    /// established.
    NewSessionReply,
    /// This variant is an Existing Session message.
    Existing,
}

/// This holds a decrypted incoming message: its peer, its payload blocks, and
/// the kind of message it proved to be.
#[derive(Debug)]
pub struct Incoming {
    /// This holds the remote static key that identifies the peer, when it is
    /// known.
    pub peer: Option<[u8; 32]>,
    /// This holds the decrypted payload blocks carried by the message.
    pub blocks: Vec<PayloadBlock>,
    /// This records the kind of message that was decrypted.
    pub kind: IncomingKind,
}

#[derive(Default)]
struct Peer {
    /// In the Alice role, this holds the handshake state of the last New Session
    /// sent.
    pending_ns: Option<AliceHandshakeState>,
    /// This records the generation of `pending_ns`, which ties the corresponding
    /// `nsr_tags` entries back to this handshake.
    pending_ns_gen: u64,
    /// This holds the NSR tags of `pending_ns`, kept so they can be cleaned up
    /// when the handshake is replaced.
    pending_ns_tags: Vec<[u8; 8]>,
    /// This records the time in seconds when the pending New Session was sent.
    pending_ns_since: Option<u64>,
    /// This holds the wire bytes of the pending New Session, retransmitted
    /// unchanged while the reply is awaited: a byte-identical resend keeps the
    /// peer attached to one responder session rather than forking a new one on
    /// every retry. The peer binds a stream's SYN-ACK to the session that
    /// delivered the SYN, usually the first or an early New Session, and opens a
    /// fresh responder session for every new ephemeral, so forking on each retry
    /// pulls the peer's responder sessions out of step with our receive state; a
    /// live trace once showed every SYNACK arriving under a superseded
    /// generation's tags or under a tag unknown to us, and being dropped.
    pending_ns_message: Option<Vec<u8>>,
    /// This stores the SHA-256 of the caller's payload blocks, without the
    /// automatic leading DateTime, behind `pending_ns_message`. Only a
    /// byte-identical retransmission reuses the cached New Session; a materially
    /// different payload, such as the lease-set clove appearing after publication
    /// or a parallel stream's SYN of equal length but different bytes, rebuilds the
    /// New Session with a fresh ephemeral instead. A length-only check once let the
    /// second of two equal-length requests silently take the first one's New
    /// Session, so its own SYN never went out.
    pending_ns_blocks_digest: Option<[u8; 32]>,
    /// In the Bob role, this holds the parsed New Session that awaits our reply.
    pending_reply: Option<ParsedNewSession>,
    /// This records the time in seconds when the pending New Session was
    /// received.
    pending_reply_since: Option<u64>,
    /// This holds the established session, whichever role created it.
    session: Option<RatchetSession>,
    /// This list holds completed sessions of earlier handshake generations, kept
    /// so that their inbound traffic can still be received. The peer may
    /// acknowledge every New Session we send and keep one ratchet session per
    /// acknowledgement, so outbound messages can be encrypted under the tag set
    /// of any of them; a live trace once showed a site's streaming SYNACKs
    /// arriving on a superseded generation's tags. Although the first completed
    /// reply wins and replaces the current map entry, a retired session object
    /// should outlive that moment only for its NSR tag lifetime; in practice the
    /// receive side must classify against every recent generation until it
    /// expires (`is_expired`, 8 or 10 minutes).
    old_sessions: Vec<RatchetSession>,
    /// In the Bob role, this holds the NSR builder kept while we await Alice's
    /// first message, so every outbound message can re-emit the reply under the
    /// next tag.
    nsr_resender: Option<NsrResender>,
    /// This queue holds the hashes of the last accepted New Session messages
    /// together with their receive times, retained within [`NS_REPLAY_WINDOW_SECS`]
    /// as a replay filter.
    recent_ns: std::collections::VecDeque<([u8; 32], u64)>,
    /// When the peer publishes a hybrid crypto type for ML-KEM-512, ML-KEM-768,
    /// or ML-KEM-1024, new outbound sessions use the matching `IKhfselg2`
    /// handshake of Proposal 169.
    pq: Option<RatchetPqVariant>,
}

impl Peer {
    /// Reports whether there is no state worth keeping: no live session, no pending
    /// handshake, no resender, and no unexpired replay window. `tick_at` drops such
    /// entries, which before accumulated forever, one for every `apk` ever seen.
    ///
    /// A remembered PQ capability is kept, because it is what selects the hybrid
    /// handshake on the next send, and dropping it would silently downgrade the
    /// peer to the classical New Session.
    fn is_idle(&self) -> bool {
        self.pq.is_none()
            && self.session.is_none()
            && self.old_sessions.is_empty()
            && self.pending_ns.is_none()
            && self.pending_reply.is_none()
            && self.nsr_resender.is_none()
            && self.recent_ns.is_empty()
    }

    /// This returns a recency stamp used only for oldest-first eviction when the
    /// peer table grows beyond [`MAX_TRACKED_PEERS`]; live sessions rank newest
    /// so that real peers are evicted last.
    fn activity_stamp(&self) -> u64 {
        if self.session.is_some() {
            return u64::MAX;
        }
        let mut stamp = 0u64;
        if let Some(since) = self.pending_ns_since {
            stamp = stamp.max(since);
        }
        if let Some(since) = self.pending_reply_since {
            stamp = stamp.max(since);
        }
        for (_, ts) in &self.recent_ns {
            stamp = stamp.max(*ts);
        }
        stamp
    }
}

/// This struct represents an outbound handshake replaced by a newer New
/// Session, kept until [`NSR_TAG_LIFETIME_SECS`] has passed so that a slow
/// reply can still complete it, much as the registered NSR tags keep the
/// session alive.
struct SupersededHandshake {
    peer: [u8; 32],
    gen: u64,
    state: AliceHandshakeState,
    tags: Vec<[u8; 8]>,
    since: u64,
}

/// This constant sets the cap on completed sessions retained beyond the
/// current one, with the oldest dropped first. It bounds the window of
/// receive classification, where the reference behaviour instead keeps such
/// sessions until ratchet expiry.
const MAX_OLD_SESSIONS: usize = 8;

/// Keeps a completed session able to receive incoming messages and returns the
/// session evicted by the cap, whose tags the caller must remove from the index.
fn push_old_session(peer: &mut Peer, session: RatchetSession) -> Option<RatchetSession> {
    let evicted = if peer.old_sessions.len() >= MAX_OLD_SESSIONS {
        Some(peer.old_sessions.remove(0))
    } else {
        None
    };
    peer.old_sessions.push(session);
    evicted
}

/// Mirrors the tag-window changes of one session into the manager's global index. A
/// `Removed` event for a tag that another session has claimed in the meantime is
/// ignored, leaving the claim of the session that still owns it intact.
fn apply_tag_events(
    es_tags: &mut HashMap<[u8; 8], [u8; 32]>,
    peer: [u8; 32],
    events: Vec<TagWindowEvent>,
) {
    for event in events {
        match event {
            TagWindowEvent::Added(tag) => {
                es_tags.insert(tag, peer);
            }
            TagWindowEvent::Removed(tag) => {
                if es_tags.get(&tag) == Some(&peer) {
                    es_tags.remove(&tag);
                }
            }
        }
    }
}

/// Drops the completed NSR state of a peer together with its tags, once the
/// handshake no longer needs to accept late reply retransmissions.
fn clear_completed_nsr(
    peer: &mut Peer,
    nsr_tags: &mut HashMap<[u8; 8], ([u8; 32], u64)>,
) {    if !peer
        .pending_ns
        .as_ref()
        .is_some_and(|hs| hs.session_installed())
    {
        return;
    }
    peer.pending_ns = None;
    for tag in peer.pending_ns_tags.drain(..) {
        nsr_tags.remove(&tag);
    }
    peer.pending_ns_since = None;
    peer.pending_ns_message = None;
    peer.pending_ns_blocks_digest = None;
}

/// This computes the identity of a block sequence for New Session
/// retransmission.
///
/// The retransmission check decides whether a resend may reuse the pending
/// ephemeral key. The encoded payload cannot be hashed as it stands, because the
/// automatic DateTime is regenerated on every call and an ECIES garlic clove
/// carries a random message identifier and a per-send expiration. Both are excluded
/// here, so a retransmitted SYN, or the same lease-set clove, compares equal, while
/// a materially different payload still forks a new session.
fn retransmission_digest(blocks: &[PayloadBlock]) -> Result<[u8; 32]> {
    let mut hasher = Sha256::new();
    // A leading DateTime is added on each call by `wrap_at`, and the caller may
    // also supply one; either way it never takes part in the identity.
    let skip = usize::from(matches!(blocks.first(), Some(PayloadBlock::DateTime(_))));
    for block in &blocks[skip..] {
        hasher.update([block.block_type()]);
        match block {
            PayloadBlock::GarlicClove(body) => {
                let (head, tail) = clove_identity_parts(body);
                hasher.update((head.len() as u32).to_be_bytes());
                hasher.update(head);
                hasher.update((tail.len() as u32).to_be_bytes());
                hasher.update(tail);
            }
            _ => hasher.update(block.encode()?),
        }
    }
    Ok(hasher.finalize().into())
}

/// Splits a garlic clove body into the bytes that identify it and the bytes
/// regenerated on every send. The body is laid out as
/// `[delivery:1..37][i2np_type:1][msg_id:4][expiration:4][payload]`, and the
/// message identifier and expiration are dropped. A body too short to parse
/// falls back to `(whole, empty)`, so malformed cloves can match only
/// themselves.
fn clove_identity_parts(body: &[u8]) -> (&[u8], &[u8]) {
    let Some(&flag) = body.first() else {
        return (body, &[]);
    };
    let addr_len = match (flag >> 5) & 0x03 {
        0 => 0,
        1 | 2 => 32,
        _ => 36,
    };
    let head_len = 1 + addr_len + 1;
    let tail_off = head_len + 8;
    if body.len() < tail_off {
        return (body, &[]);
    }
    (&body[..head_len], &body[tail_off..])
}

/// This enum names the owner of an NSR tag inside one manager: either a
/// pending outbound handshake or one retained superseded generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NsrOwner {
    Pending([u8; 32]),
    Superseded(usize),
}

/// This struct is the session manager that serves one local static key.
pub struct SessionManager {
    local: StaticKeypair,
    peers: HashMap<[u8; 32], Peer>,
    /// This map is the exact NSR tag index for this local destination, mapping
    /// each tag to a peer static key and a handshake generation. The generation
    /// ties the tag to exactly one pending or superseded handshake and its NSR
    /// set; a tag outside this index is considered only by the bounded
    /// reply-chain fallback.
    nsr_tags: HashMap<[u8; 8], ([u8; 32], u64)>,
    /// This map is the global Existing Session tag index for this local
    /// destination, mapping each tag to its owning peer. It mirrors the tag windows
    /// of every live and retained session, across current and previous tag sets,
    /// through [`TagWindowEvent`]s, so classification is one hash lookup instead of
    /// a walk over all peers.
    es_tags: HashMap<[u8; 8], [u8; 32]>,
    /// This list holds the handshakes replaced by a newer New Session, retained
    /// for the NSR tag lifetime.
    superseded: Vec<SupersededHandshake>,
    /// This counter issues monotonic generation numbers for outbound handshakes.
    next_handshake_gen: u64,
    /// This map holds the ephemeral keys of recently accepted *unbound* New
    /// Sessions, serving as a replay filter. An unbound New Session keeps no
    /// session state, so without this record the same captured datagram could be
    /// delivered forever.
    recent_unbound_ns: HashMap<[u8; 32], u64>,
    /// This holds the aggregated classification counters, which carry no client
    /// identifiers.
    classify_stats: ClassifyStats,
    /// These fields record the second and the count of fallback tag steps
    /// already used, kept for the per-destination rate limit.
    nsr_fallback_sec: u64,
    nsr_fallback_steps: u64,
}

/// This enum describes how [`SessionManager::begin_wrap`] resolved one send.
///
/// `Ready` covers every cheap branch: a reply resender, an existing session, or a
/// New Session Reply. `NewSession` hands back a draft whose key agreement the
/// caller runs *outside* the destination lock and then applies with
/// [`SessionManager::finish_new_session`].
pub enum WrapPlan {
    Ready(Vec<u8>),
    NewSession(NewSessionDraft),
}

/// This struct represents a New Session awaiting its key agreement.
///
/// Building the message is the expensive half of `wrap`: an Elligator2 ephemeral
/// key drawn through its rejection loop, two X25519 Diffie-Hellman operations, and
/// for hybrid peers an ML-KEM-768 encapsulation, all of which used to run inside
/// the destination mutex before this split. The draft owns everything those
/// operations read, so the caller can drop the lock first.
pub struct NewSessionDraft {
    peer: [u8; 32],
    local: StaticKeypair,
    /// This holds the payload blocks exactly as `wrap_at` passes them to the
    /// handshake builder, with a leading automatic DateTime already inserted.
    payload: Vec<PayloadBlock>,
    digest: [u8; 32],
    pq: Option<RatchetPqVariant>,
}

impl NewSessionDraft {
    /// This stores the peer static key that this handshake addresses.
    pub fn peer(&self) -> &[u8; 32] {
        &self.peer
    }

    /// Runs the key agreement, touching no manager state.
    pub fn build(self) -> Result<BuiltNewSession> {
        let payload = encode_blocks(&self.payload)?;
        let (message, handshake) = match self.pq {
            Some(variant) => create_new_session_hfs(variant, &self.peer, &self.local, &payload)?,
            None => create_new_session(&self.peer, Some(&self.local), &payload)?,
        };
        Ok(BuiltNewSession {
            peer: self.peer,
            message,
            handshake,
            payload: self.payload,
            digest: self.digest,
        })
    }
}

/// This struct holds a drafted New Session after its key agreement has
/// completed, ready to be installed in the manager.
pub struct BuiltNewSession {
    peer: [u8; 32],
    message: Vec<u8>,
    handshake: AliceHandshakeState,
    payload: Vec<PayloadBlock>,
    digest: [u8; 32],
}

impl BuiltNewSession {
    /// This stores the payload blocks from which the handshake was built; see
    /// [`SessionManager::finish_new_session`], which re-runs the cheap branch
    /// decision on them.
    pub fn payload(&self) -> &[PayloadBlock] {
        &self.payload
    }
}

impl SessionManager {
    pub fn new(local: StaticKeypair) -> Self {
        Self {
            local,
            peers: HashMap::new(),
            nsr_tags: HashMap::new(),
            es_tags: HashMap::new(),
            superseded: Vec::new(),
            next_handshake_gen: 1,
            recent_unbound_ns: HashMap::new(),
            classify_stats: ClassifyStats::default(),
            nsr_fallback_sec: 0,
            nsr_fallback_steps: 0,
        }
    }

    /// Returns the aggregated classification counters for this destination.
    pub fn classify_stats(&self) -> ClassifyStats {
        self.classify_stats
    }

    /// Returns the local static public key, the key announced to peers.
    pub fn static_public(&self) -> [u8; 32] {
        self.local.public
    }

    /// Reports whether an established session exists for the peer.
    pub fn is_established(&self, peer: &[u8; 32]) -> bool {
        self.peers
            .get(peer)
            .map(|p| p.session.is_some())
            .unwrap_or(false)
    }

    /// Reports whether [`Self::wrap_at`] at `now` would reuse the peer's existing
    /// state, whether a New Session Reply resender, a pending inbound New Session
    /// awaiting our reply, or an established session that is not inactive,
    /// instead of starting a fresh New Session.
    ///
    /// [`Self::is_established`] ignores [`RatchetSession::is_inactive`], so a
    /// session idle for 90-600 seconds could still report itself "established"
    /// while `wrap` had already decided to restart it with a bare New Session; that
    /// New Session went out without our lease-set clove and left the destination
    /// unreachable until the 10-minute expiry.
    pub fn has_active_session(&self, peer: &[u8; 32], now: u64) -> bool {
        self.peers.get(peer).is_some_and(|p| {
            p.nsr_resender.is_some()
                || p.pending_reply.is_some()
                || p.session.as_ref().is_some_and(|s| !s.is_inactive(now))
        })
    }

    /// Returns the number of sessions able to receive Existing Session messages,
    /// whether established or paired.
    pub fn established_peers(&self) -> usize {
        self.peers.values().filter(|p| p.session.is_some()).count()
    }

    /// Returns `(next_send_msg_id, last_confirmed_msg_id)` for the active
    /// Existing Session toward `peer`, when one exists.
    pub fn active_session_ack_state(&self, peer: &[u8; 32]) -> Option<(u32, Option<u32>)> {
        let s = self.peers.get(peer)?.session.as_ref()?;
        Some((s.next_send_msg_id(), s.last_confirmed_msg_id()))
    }

    /// Asks the active Existing Session toward `peer` to include an `AckRequest`
    /// on its next encrypted message, as happens when an updated LeaseSet2 is
    /// attached inside an Existing Session.
    pub fn request_session_ack(&mut self, peer: &[u8; 32]) {
        if let Some(s) = self.peers.get_mut(peer).and_then(|p| p.session.as_mut()) {
            s.force_next_ack_request();
        }
    }

    /// Reports whether any live session, established or retained from an older
    /// generation, or any pending New Session Reply of this manager owns the given
    /// receive tag.
    ///
    /// This is the cheap pre-classification used when several hosted destinations
    /// share one inbound path: a tag-bearing frame belongs to exactly one
    /// destination, and the lookup is a single hash probe per index.
    pub fn knows_session_tag(&self, tag: &[u8; 8]) -> bool {
        self.nsr_tags.contains_key(tag) || self.es_tags.contains_key(tag)
    }

    /// Marks a peer as a hybrid ML-KEM-768 destination under Proposal 169, so
    /// subsequent New Sessions to it use the `IKhfselg2` handshake.
    pub fn set_peer_pq(&mut self, peer: &[u8; 32], pq: bool) {
        self.set_peer_pq_variant(peer, pq.then_some(RatchetPqVariant::MlKem768));
    }

    /// Sets the exact Proposal 169 ML-KEM variant, 512, 768, or 1024, or `None`
    /// for classical X25519, used by outbound New Sessions toward `peer`.
    pub fn set_peer_pq_variant(&mut self, peer: &[u8; 32], variant: Option<RatchetPqVariant>) {
        self.peers.entry(*peer).or_default().pq = variant;
    }

    /// Reports whether new outbound sessions to this peer use a hybrid PQ
    /// handshake at all.
    pub fn is_peer_pq(&self, peer: &[u8; 32]) -> bool {
        self.peer_pq_variant(peer).is_some()
    }

    /// Returns the exact Proposal 169 ML-KEM variant configured for `peer`, if one
    /// is set.
    pub fn peer_pq_variant(&self, peer: &[u8; 32]) -> Option<RatchetPqVariant> {
        self.peers.get(peer).and_then(|p| p.pq)
    }

    /// Encrypts blocks toward `peer`, choosing among four branches in order:
    ///
    /// 0. If our New Session Reply was sent and Alice has not answered, the NSR
    ///    is re-emitted under the next reply tag.
    /// 1. If a session is established and active, the blocks travel as an
    ///    Existing Session message.
    /// 2. If a New Session from that peer is pending, a New Session Reply is
    ///    produced and the paired session becomes established.
    /// 3. Otherwise a new New Session message is prepared, with a leading
    ///    DateTime block added; an identical retransmission resends the pending
    ///    message byte-for-byte, while a changed payload replaces the previous
    ///    pending handshake with a fresh ephemeral key.
    pub fn wrap(&mut self, peer: &[u8; 32], blocks: &[PayloadBlock]) -> Result<Vec<u8>> {
        self.wrap_at(peer, blocks, now_secs())
    }

    /// This performs [`Self::wrap`] with an explicit clock.
    ///
    /// A caller that first asks [`Self::has_active_session`] must pass the same
    /// `now` here, so that the two decisions cannot disagree across the
    /// inactivity boundary, as would happen if it decided that there was no
    /// active session, attached its lease set, and then wrapped into the
    /// existing-session branch.
    ///
    /// A caller that must not hold its own lock during the key agreement uses
    /// [`Self::begin_wrap`] together with [`NewSessionDraft::build`] and
    /// [`Self::finish_new_session`] instead.
    pub fn wrap_at(
        &mut self,
        peer: &[u8; 32],
        blocks: &[PayloadBlock],
        now: u64,
    ) -> Result<Vec<u8>> {
        match self.begin_wrap(peer, blocks, now)? {
            WrapPlan::Ready(message) => Ok(message),
            WrapPlan::NewSession(draft) => {
                let built = draft.build()?;
                self.finish_new_session(built, now)
            }
        }
    }

    /// This is the cheap half of [`Self::wrap_at`], deciding which branch this
    /// send takes.
    ///
    /// Every branch except a fresh New Session is resolved here with only symmetric
    /// cryptography; a New Session is returned as a [`NewSessionDraft`] so that the
    /// caller can run its key agreement after dropping its own lock.
    pub fn begin_wrap(
        &mut self,
        peer: &[u8; 32],
        blocks: &[PayloadBlock],
        now: u64,
    ) -> Result<WrapPlan> {
        // 0. While we await Alice's first message after our New Session Reply, the
        // NSR is re-sent under a fresh tag until she answers. Without this, a single
        // lost NSR left the peer in darkness until the 120-second restart timeout.
        if let Some(resender) = self
            .peers
            .get_mut(peer)
            .and_then(|p| p.nsr_resender.as_mut())
        {
            let payload = encode_blocks(blocks)?;
            return Ok(WrapPlan::Ready(resender.next_message(&payload)?.message));
        }

        // 1. For an established session, an idle session, inactive for more than 90
        // seconds and older than 120 seconds, is restarted with a fresh New Session;
        // the old session object remains available for receipt until `is_expired`
        // turns true after 8 or 10 minutes.
        if let Some(peer_entry) = self.peers.get_mut(peer) {
            if let Some(session) = peer_entry.session.as_mut() {
                if !session.is_inactive(now) {
                    let msg = session.encrypt(blocks)?;
                    if msg.len() >= 8 {
                        let mut t = [0u8; 8];
                        t.copy_from_slice(&msg[..8]);
                        tracing::debug!(tag = %Self::tag_hex(&t), "ratchet: ES sent");
                    }
                    return Ok(WrapPlan::Ready(msg));
                }
            }
        }

        // 2. The pending New Session from that peer receives its reply here.
        let pending_reply = self
            .peers
            .get_mut(peer)
            .and_then(|p| p.pending_reply.take());
        if let Some(ns) = pending_reply {
            let payload = encode_blocks(blocks)?;
            let mut resender = NsrResender::new(&ns)?;
            let reply = resender.next_message(&payload)?;
            let session = RatchetSession::from_parts(reply.send, reply.recv);
            let mut evicted = None;
            {
                let entry = self.peers.entry(*peer).or_default();
                // A second New Session from the same peer, a retry with a fresh ephemeral
                // because the payload gained the lease-set clove for instance, once dropped
                // the previous responder session, so every message the peer had already
                // encrypted under it became unclassifiable; a live run showed roughly 500
                // `unknown session tag` garlics of 192 to 834 bytes per echo test and a
                // stream that never completed. The previous session is kept for receipt
                // while the new generation takes over sending, just as the initiator side
                // does through `push_old_session`.
                if let Some(prev) = entry.session.replace(session) {
                    tracing::debug!(
                        peer = ?peer,
                        "ratchet: responder session replaced (previous kept for receival)"
                    );
                    evicted = push_old_session(entry, prev);
                }
                // The resender is kept so that further sends re-emit the NSR until Alice's
                // first message confirms the handshake.
                entry.nsr_resender = Some(resender);
                entry.pending_reply_since = None;
            }
            if let Some(old) = evicted {
                self.retire_session(*peer, old);
            }
            self.index_peer_sessions(*peer);
            return Ok(WrapPlan::Ready(reply.message));
        }

        // 3. For a bound New Session, while the previous New Session is still within
        // its reply window, the same payload shape is retransmitted byte-for-byte
        // with the same ephemeral key, so that the peer keeps one responder session:
        // the peer binds a stream's SYN-ACK to the session that delivered the SYN,
        // and forking a fresh ephemeral on every retry, as a live run once saw
        // happen 30 times in 2.5 minutes, desynchronizes every SYNACK. A materially
        // different payload, such as the lease-set clove appearing after
        // publication, restarts below with a fresh ephemeral key. The handshake is
        // hybrid when the peer published a PQ crypto type, and classical otherwise.
        let mut with_datetime = blocks.to_vec();
        let auto_datetime = !matches!(with_datetime.first(), Some(PayloadBlock::DateTime(_)));
        if auto_datetime {
            with_datetime.insert(0, datetime_now());
        }
        // The automatic DateTime is generated on every call, and an ECIES garlic
        // clove embeds a random message identifier and a per-send expiration, so
        // neither can take part in the retransmission identity: only what the
        // caller asked to send is digested. Two parallel streams whose requests
        // have equal length but different bytes must each receive their own New
        // Session.
        let digest = retransmission_digest(blocks)?;
        let entry = self.peers.entry(*peer).or_default();
        if let (Some(since), Some(msg), Some(pending_digest)) = (
            entry.pending_ns_since,
            entry.pending_ns_message.as_ref(),
            entry.pending_ns_blocks_digest,
        ) {
            if now <= since + NSR_TAG_LIFETIME_SECS && digest == pending_digest {
                tracing::debug!(
                    len = msg.len(),
                    "ratchet: retransmitting pending New Session (same ephemeral)"
                );
                return Ok(WrapPlan::Ready(msg.clone()));
            }
        }
        let pq = self.peers.get(peer).and_then(|p| p.pq);
        Ok(WrapPlan::NewSession(NewSessionDraft {
            peer: *peer,
            local: self.local.clone(),
            payload: with_datetime,
            digest,
            pq,
        }))
    }

    /// Installs a New Session built by [`NewSessionDraft::build`].
    ///
    /// The manager state may have moved while the key agreement ran without the
    /// lock: the peer may have started its own New Session, a session may have
    /// become established, or a concurrent send may already have installed an
    /// identical handshake. Re-running [`Self::begin_wrap`] resolves all of those
    /// just as the in-lock path would, and only a still-wanted fresh New Session
    /// replaces the pending handshake; a completed race returns the earlier message
    /// byte-for-byte rather than forking a second ephemeral key that the reply
    /// might bind.
    pub fn finish_new_session(&mut self, built: BuiltNewSession, now: u64) -> Result<Vec<u8>> {
        if let WrapPlan::Ready(message) = self.begin_wrap(&built.peer, &built.payload, now)? {
            return Ok(message);
        }

        // The previous pending handshake is replaced, but its NSR tags stay
        // registered for 180 seconds: a reply to an earlier attempt can still
        // complete the session, and the first completed reply wins. Old states are
        // retired into `superseded`, and their tags are dropped only when they age
        // out or the retention cap evicts them.
        let BuiltNewSession {
            peer,
            message,
            handshake,
            digest,
            ..
        } = built;
        let retired = {
            let entry = self.peers.entry(peer).or_default();
            if let Some(old) = entry.pending_ns.take() {
                let old_gen = entry.pending_ns_gen;
                let old_tags = std::mem::take(&mut entry.pending_ns_tags);
                entry.pending_ns_since = None;
                entry.pending_ns_message = None;
                entry.pending_ns_blocks_digest = None;
                Some((old_gen, old, old_tags))
            } else {
                None
            }
        };
        if let Some((old_gen, old, old_tags)) = retired {
            self.retire_handshake(peer, old_gen, old, old_tags, now);
        }
        let gen = self.next_handshake_gen;
        self.next_handshake_gen += 1;
        let entry = self.peers.entry(peer).or_default();
        entry.pending_ns = Some(handshake);
        entry.pending_ns_gen = gen;
        let tags = entry
            .pending_ns
            .as_ref()
            .expect("handshake state just stored")
            .nsr_tag_list();
        entry.pending_ns_tags = tags.clone();
        entry.pending_ns_message = Some(message.clone());
        entry.pending_ns_blocks_digest = Some(digest);
        for t in tags {
            self.nsr_tags.insert(t, (peer, gen));
        }
        entry.pending_ns_since = Some(now);
        Ok(message)
    }

    /// Retires a replaced handshake into `superseded`, keeping its NSR tags
    /// registered until [`NSR_TAG_LIFETIME_SECS`] has passed; the reference
    /// behaviour keeps the tag set of every sent New Session for 180 seconds.
    fn retire_handshake(
        &mut self,
        peer: [u8; 32],
        gen: u64,
        state: AliceHandshakeState,
        tags: Vec<[u8; 8]>,
        now: u64,
    ) {
        self.prune_superseded(now);
        while self.superseded.len() >= MAX_SUPERSEDED_HANDSHAKES {
            let oldest = self.superseded.remove(0);
            for t in &oldest.tags {
                self.nsr_tags.remove(t);
            }
        }
        self.superseded.push(SupersededHandshake {
            peer,
            gen,
            state,
            tags,
            since: now,
        });
    }

    /// Drops superseded handshakes older than [`NSR_TAG_LIFETIME_SECS`] together
    /// with their tags, as the reference behaviour drops the NSR tag set when it
    /// expires.
    fn prune_superseded(&mut self, now: u64) {
        let mut i = 0;
        while i < self.superseded.len() {
            if now > self.superseded[i].since + NSR_TAG_LIFETIME_SECS {
                let stale = self.superseded.remove(i);
                for t in &stale.tags {
                    self.nsr_tags.remove(t);
                }
            } else {
                i += 1;
            }
        }
    }

    /// Forgets every tag that a session leaving the peer can still receive.
    fn retire_session(&mut self, peer: [u8; 32], mut session: RatchetSession) {
        let mut events = Vec::new();
        session.take_remaining_tags(&mut events);
        apply_tag_events(&mut self.es_tags, peer, events);
    }

    /// Mirrors the pending tag-window changes of a peer's sessions into the
    /// global index.
    fn index_peer_sessions(&mut self, peer: [u8; 32]) {
        let mut events = Vec::new();
        if let Some(entry) = self.peers.get_mut(&peer) {
            if let Some(session) = entry.session.as_mut() {
                session.drain_tag_events(&mut events);
            }
            for session in &mut entry.old_sessions {
                session.drain_tag_events(&mut events);
            }
        }
        apply_tag_events(&mut self.es_tags, peer, events);
    }

    /// Mirrors the pending tag-window changes of every peer into the global index
    /// during periodic maintenance.
    fn sync_all_tags(&mut self) {
        let mut drained: Vec<([u8; 32], Vec<TagWindowEvent>)> = Vec::new();
        for (key, peer) in self.peers.iter_mut() {
            let mut events = Vec::new();
            if let Some(session) = peer.session.as_mut() {
                session.drain_tag_events(&mut events);
            }
            for session in &mut peer.old_sessions {
                session.drain_tag_events(&mut events);
            }
            if !events.is_empty() {
                drained.push((*key, events));
            }
        }
        for (key, events) in drained {
            apply_tag_events(&mut self.es_tags, key, events);
        }
    }

    /// Returns the peer that owns an Existing Session tag according to the global
    /// index.
    ///
    /// A stale entry, one whose session no longer holds the tag, is dropped and
    /// reported as a miss, so classification falls back to the peer walk instead of
    /// failing on a stale index.
    fn es_tag_owner(&mut self, tag: &[u8; 8]) -> Option<[u8; 32]> {
        let peer_key = *self.es_tags.get(tag)?;
        let holds = self.peers.get(&peer_key).is_some_and(|peer| {
            peer.session
                .as_ref()
                .is_some_and(|s| s.can_receive_tag(tag))
                || peer.old_sessions.iter().any(|s| s.can_receive_tag(tag))
        });
        if holds {
            return Some(peer_key);
        }
        self.es_tags.remove(tag);
        None
    }

    /// Returns the peer whose live or retained session holds the tag, repairing the
    /// global index as it does. It runs only when the index has no valid entry, so
    /// steady-state classification never walks the peer table.
    fn locate_es_owner(&mut self, tag: &[u8; 8]) -> Option<[u8; 32]> {
        let found = self.peers.iter().find_map(|(key, peer)| {
            let holds = peer
                .session
                .as_ref()
                .is_some_and(|s| s.can_receive_tag(tag))
                || peer.old_sessions.iter().any(|s| s.can_receive_tag(tag));
            holds.then_some(*key)
        })?;
        self.es_tags.insert(*tag, found);
        Some(found)
    }

    /// Decrypts an Existing Session message on the peer that owns its tag and
    /// mirrors the resulting tag-window changes into the global index.
    fn decrypt_es_from(
        &mut self,
        peer_key: [u8; 32],
        tag: &[u8; 8],
        msg: &[u8],
    ) -> Result<Incoming> {
        let mut events: Vec<TagWindowEvent> = Vec::new();
        let result = self.decrypt_es_locked(peer_key, tag, msg, &mut events);
        apply_tag_events(&mut self.es_tags, peer_key, events);
        result
    }

    fn decrypt_es_locked(
        &mut self,
        peer_key: [u8; 32],
        tag: &[u8; 8],
        msg: &[u8],
        events: &mut Vec<TagWindowEvent>,
    ) -> Result<Incoming> {
        let Some(peer) = self.peers.get_mut(&peer_key) else {
            return Err(anyhow!("ES tag owner peer missing"));
        };
        if let Some(session) = peer.session.as_mut() {
            if session.can_receive_tag(tag) {
                self.classify_stats.exact_es_hits += 1;
                tracing::debug!(
                    tag = %Self::tag_hex(tag),
                    ?peer_key,
                    "ratchet: ES tag matched"
                );
                // The tag is known, so a decryption failure is an error and the message is
                // dropped; it never falls through to New Session parsing.
                let blocks = match session.decrypt(msg) {
                    Ok(blocks) => blocks,
                    Err(e) => {
                        session.drain_tag_events(events);
                        return Err(e);
                    }
                };
                let terminated = session.is_terminated();
                session.drain_tag_events(events);
                if terminated {
                    session.take_remaining_tags(events);
                }
                // Alice's first message ends the NSR retransmit phase, and a
                // completed handshake no longer needs its late-NSR state.
                peer.nsr_resender = None;
                clear_completed_nsr(peer, &mut self.nsr_tags);
                // A Termination block kills the session at once, and dropping the session
                // also removes all of its tags from the routing index.
                if terminated {
                    peer.session = None;
                }
                return Ok(Incoming {
                    peer: Some(peer_key),
                    blocks,
                    kind: IncomingKind::Existing,
                });
            }
        }
        if let Some(idx) = peer
            .old_sessions
            .iter()
            .position(|s| s.can_receive_tag(tag))
        {
            self.classify_stats.exact_es_hits += 1;
            tracing::debug!(
                tag = %Self::tag_hex(tag),
                ?peer_key,
                old = true,
                "ratchet: ES tag matched"
            );
            let session = &mut peer.old_sessions[idx];
            let blocks = match session.decrypt(msg) {
                Ok(blocks) => blocks,
                Err(e) => {
                    session.drain_tag_events(events);
                    return Err(e);
                }
            };
            let terminated = session.is_terminated();
            session.drain_tag_events(events);
            if terminated {
                session.take_remaining_tags(events);
            }
            if terminated {
                peer.old_sessions.remove(idx);
            }
            return Ok(Incoming {
                peer: Some(peer_key),
                blocks,
                kind: IncomingKind::Existing,
            });
        }
        Err(anyhow!("unknown session tag"))
    }

    /// Renders a session tag in hexadecimal for interoperability diagnostics.
    fn tag_hex(tag: &[u8; 8]) -> String {        tag.iter().fold(String::new(), |mut s, b| {
            use std::fmt::Write as _;
            let _ = write!(s, "{b:02x}");
            s
        })
    }

    /// Locates the handshake state that owns the pair `(peer, gen)`.
    fn nsr_owner(&self, peer: &[u8; 32], gen: u64) -> Option<NsrOwner> {
        if let Some(p) = self.peers.get(peer) {
            if p.pending_ns.is_some() && p.pending_ns_gen == gen {
                return Some(NsrOwner::Pending(*peer));
            }
        }
        self.superseded
            .iter()
            .position(|s| s.peer == *peer && s.gen == gen)
            .map(NsrOwner::Superseded)
    }

    fn nsr_state(&self, owner: NsrOwner) -> Option<&AliceHandshakeState> {
        match owner {
            NsrOwner::Pending(peer) => self.peers.get(&peer)?.pending_ns.as_ref(),
            NsrOwner::Superseded(idx) => self.superseded.get(idx).map(|s| &s.state),
        }
    }

    /// Returns the exact NSR candidate from the `nsr_tags` index without mutating
    /// any state.
    fn exact_nsr_match(&self, tag: &[u8; 8]) -> Option<(NsrOwner, NsrTagMatch)> {
        let (peer, gen) = *self.nsr_tags.get(tag)?;
        let owner = self.nsr_owner(&peer, gen)?;
        let mut budget = 0usize;
        let matched = self
            .nsr_state(owner)?
            .find_nsr_tag(tag, 0, &mut budget)?;
        Some((owner, matched))
    }

    /// Returns the per-destination fallback budget for the current second: at
    /// most [`NSR_FALLBACK_MAX_TAG_STEPS`] for one message and
    /// [`NSR_FALLBACK_STEPS_PER_SEC`] over the second.
    fn take_fallback_budget(&mut self, now: u64) -> usize {
        if self.nsr_fallback_sec != now {
            self.nsr_fallback_sec = now;
            self.nsr_fallback_steps = 0;
        }
        let left = NSR_FALLBACK_STEPS_PER_SEC.saturating_sub(self.nsr_fallback_steps) as usize;
        left.min(NSR_FALLBACK_MAX_TAG_STEPS)
    }

    /// Searches pending and retained superseded handshakes, within a bound, for a
    /// tag beyond the registered NSR window. Newest handshakes are examined
    /// first, and exact registered tags never reach this scan. Every candidate is
    /// returned so that a tag matching two owners is rejected rather than
    /// delivered.
    ///
    /// Only handshakes that have not installed their session are considered, since
    /// a completed handshake is served by the exact index, and only messages long
    /// enough to be a reply to one of them are examined, so a plain Existing
    /// Session message or a small router garlic no longer burns the budget.
    fn scan_nsr_fallback(
        &self,
        tag: &[u8; 8],
        msg_len: usize,
        budget: &mut usize,
    ) -> Vec<(NsrOwner, NsrTagMatch)> {
        let mut owners: Vec<(u64, NsrOwner)> = Vec::new();
        for (peer_key, peer) in &self.peers {
            if let Some(hs) = peer.pending_ns.as_ref() {
                if hs.session_installed() || msg_len < hs.min_reply_len() {
                    continue;
                }
                owners.push((
                    peer.pending_ns_since.unwrap_or(0),
                    NsrOwner::Pending(*peer_key),
                ));
            }
        }
        for (idx, sup) in self.superseded.iter().enumerate() {
            if sup.state.session_installed() || msg_len < sup.state.min_reply_len() {
                continue;
            }
            owners.push((sup.since, NsrOwner::Superseded(idx)));
        }
        if owners.is_empty() {
            return Vec::new();
        }
        owners.sort_by_key(|(since, _)| std::cmp::Reverse(*since));
        let mut found = Vec::new();
        for (_, owner) in owners.into_iter().take(NSR_FALLBACK_MAX_HANDSHAKES) {
            if *budget == 0 {
                break;
            }
            let Some(hs) = self.nsr_state(owner) else {
                continue;
            };
            if let Some(matched) = hs.find_nsr_tag(tag, NSR_TAG_LOOKAHEAD, budget) {
                found.push((owner, matched));
            }
        }
        found
    }

    /// Verifies an NSR candidate first against the immutable handshake state; only
    /// after the reply has authenticated is its tag consumed and the handshake
    /// transition committed.
    fn complete_nsr(
        &mut self,
        owner: NsrOwner,
        matched: NsrTagMatch,
        msg: &[u8],
        now: u64,
    ) -> Result<Incoming> {
        let (payload, est) = {
            let hs = self
                .nsr_state(owner)
                .ok_or_else(|| anyhow!("NSR tag owner state missing"))?;
            verify_new_session_reply(hs, msg)?
        };
        let tag = matched.tag;
        match owner {
            NsrOwner::Pending(peer_key) => {
                self.finish_pending_nsr(peer_key, matched, payload, est, tag, now)
            }
            NsrOwner::Superseded(idx) => {
                self.finish_superseded_nsr(idx, matched, payload, est, tag, now)
            }
        }
    }

    fn finish_pending_nsr(
        &mut self,
        peer_key: [u8; 32],
        matched: NsrTagMatch,
        payload: Vec<u8>,
        est: EstablishedRatchets,
        tag: [u8; 8],
        now: u64,
    ) -> Result<Incoming> {
        let mut evicted = None;
        {
            let peer = self
                .peers
                .get_mut(&peer_key)
                .ok_or_else(|| anyhow!("NSR tag owner peer missing"))?;
            let hs = peer
                .pending_ns
                .as_mut()
                .ok_or_else(|| anyhow!("NSR tag owner handshake missing"))?;
            // A retransmitted reply to a handshake that has already installed its
            // session must not build a second session from the same ratchets: that
            // would repeat (key, nonce) pairs on send and reopen consumed receive
            // tags to replays. The payload is still delivered, because the peer
            // re-emits its NSR until it sees our first message, and dropping the
            // reply would lose that message.
            if hs.session_installed() {
                hs.commit_nsr_tag(matched);
                hs.ensure_nsr_tags(NSR_TAGSET_TAGS as usize);
                for old in peer.pending_ns_tags.drain(..) {
                    self.nsr_tags.remove(&old);
                }
                peer.pending_ns_tags = hs.nsr_tag_list();
                let gen = peer.pending_ns_gen;
                let tags = peer.pending_ns_tags.clone();
                self.nsr_tags.remove(&tag);
                for t in tags {
                    self.nsr_tags.insert(t, (peer_key, gen));
                }
                let blocks = parse_blocks(&payload)?;
                return Ok(Incoming {
                    peer: Some(peer_key),
                    blocks,
                    kind: IncomingKind::NewSessionReply,
                });
            }
            hs.commit_nsr_tag(matched);
            hs.mark_completed(now);
            // Once the handshake is established, or re-established, its state is kept
            // so that out-of-sequence or retransmitted NSRs are still accepted, and the
            // NSR tag set is replenished to 12 tags, as the protocol recommends.
            hs.ensure_nsr_tags(NSR_TAGSET_TAGS as usize);
            let gen = peer.pending_ns_gen;
            peer.pending_ns_since = None;
            peer.pending_ns_message = None;
            peer.pending_ns_blocks_digest = None;
            // The refreshed window is re-registered exactly, because the state may
            // have dropped tags behind the confirmed index.
            for old in peer.pending_ns_tags.drain(..) {
                self.nsr_tags.remove(&old);
            }
            peer.pending_ns_tags = hs.nsr_tag_list();
            // The first completed reply wins: a live session is kept over this reply,
            // and the duplicate is discarded as "already exists". A newer completed
            // generation nevertheless remains capable of receiving, because the peer may
            // still route messages on it.
            let replace = peer
                .session
                .as_ref()
                .map(|s| s.can_be_restarted(now))
                .unwrap_or(true);
            let fresh = RatchetSession::from_initiator(est);
            if replace {
                if let Some(prev) = peer.session.replace(fresh) {
                    evicted = push_old_session(peer, prev);
                }
            } else {
                evicted = push_old_session(peer, fresh);
            }
            let tags = peer.pending_ns_tags.clone();
            self.nsr_tags.remove(&tag);
            for t in tags {
                self.nsr_tags.insert(t, (peer_key, gen));
            }
        }
        if let Some(old) = evicted {
            self.retire_session(peer_key, old);
        }
        self.index_peer_sessions(peer_key);
        let blocks = parse_blocks(&payload)?;
        Ok(Incoming {
            peer: Some(peer_key),
            blocks,
            kind: IncomingKind::NewSessionReply,
        })
    }

    fn finish_superseded_nsr(
        &mut self,
        idx: usize,
        matched: NsrTagMatch,
        payload: Vec<u8>,
        est: EstablishedRatchets,
        tag: [u8; 8],
        now: u64,
    ) -> Result<Incoming> {
        // This branch handles a reply to a superseded New Session, the common case
        // over real tunnels, where the site answers an earlier attempt only after a
        // newer retry has been sent.
        let mut sup = self.superseded.remove(idx);
        sup.state.commit_nsr_tag(matched);
        let peer_key = sup.peer;
        let gen = sup.gen;
        // A retransmitted reply to a generation that has already installed its
        // session must not fork the session again.
        if sup.state.session_installed() {
            sup.state.ensure_nsr_tags(NSR_TAGSET_TAGS as usize);
            for old in std::mem::take(&mut sup.tags) {
                self.nsr_tags.remove(&old);
            }
            let tags = sup.state.nsr_tag_list();
            for t in tags {
                self.nsr_tags.insert(t, (peer_key, gen));
            }
            self.nsr_tags.remove(&tag);
            let blocks = parse_blocks(&payload)?;
            return Ok(Incoming {
                peer: Some(peer_key),
                blocks,
                kind: IncomingKind::NewSessionReply,
            });
        }
        let existing_live = self
            .peers
            .get(&peer_key)
            .and_then(|p| p.session.as_ref())
            .map(|s| !s.can_be_restarted(now))
            .unwrap_or(false);
        // The younger pending attempt is retired first, so that its own late reply
        // also remains consumable.
        let retired = if let Some(p) = self.peers.get_mut(&peer_key) {
            p.pending_ns.take().map(|prev| {
                let prev_gen = p.pending_ns_gen;
                let prev_tags = std::mem::take(&mut p.pending_ns_tags);
                p.pending_ns_since = None;
                (prev_gen, prev, prev_tags)
            })
        } else {
            None
        };
        if let Some((prev_gen, prev, prev_tags)) = retired {
            self.retire_handshake(peer_key, prev_gen, prev, prev_tags, now);
        }
        // The winning state is kept for late NSR retransmissions, with its tag
        // window refreshed.
        sup.state.ensure_nsr_tags(NSR_TAGSET_TAGS as usize);
        sup.state.mark_completed(now);
        let tags = sup.state.nsr_tag_list();
        let mut evicted = None;
        {
            let entry = self.peers.entry(peer_key).or_default();
            let fresh = RatchetSession::from_initiator(est);
            if !existing_live {
                // A live session that cannot yet be restarted represents the peer's
                // current generation, so it is kept capable of receiving rather
                // than overwritten, exactly as the pending path does.
                if let Some(prev) = entry.session.replace(fresh) {
                    evicted = push_old_session(entry, prev);
                }
            } else {
                evicted = push_old_session(entry, fresh);
            }
            entry.pending_ns = Some(sup.state);
            entry.pending_ns_gen = gen;
            entry.pending_ns_tags = tags.clone();
            entry.pending_ns_since = None;
        }
        if let Some(old) = evicted {
            self.retire_session(peer_key, old);
        }
        // The refreshed window of the winning state is re-registered exactly.
        for old in std::mem::take(&mut sup.tags) {
            self.nsr_tags.remove(&old);
        }
        self.nsr_tags.remove(&tag);
        for t in tags {
            self.nsr_tags.insert(t, (peer_key, gen));
        }
        self.index_peer_sessions(peer_key);
        let blocks = parse_blocks(&payload)?;
        Ok(Incoming {
            peer: Some(peer_key),
            blocks,
            kind: IncomingKind::NewSessionReply,
        })
    }

    /// Sends a one-shot unbound New Session for raw datagrams: no static key is
    /// included, no reply is expected, and no session state is kept.
    pub fn wrap_unbound(&mut self, peer: &[u8; 32], blocks: &[PayloadBlock]) -> Result<Vec<u8>> {
        let mut with_datetime = blocks.to_vec();
        if !matches!(with_datetime.first(), Some(PayloadBlock::DateTime(_))) {
            with_datetime.insert(0, datetime_now());
        }
        let payload = encode_blocks(&with_datetime)?;
        let (message, _hs) = create_new_session(peer, None, &payload)?;
        Ok(message)
    }

    /// Classifies and decrypts an incoming message.
    ///
    /// The classification order checks exact ES tags and the exact NSR tag index
    /// before the bounded reply-chain fallback, so an established session does not
    /// pay for the late-NSR search while other handshakes are open. A tag that
    /// matches two owners is rejected.
    pub fn unwrap(&mut self, msg: &[u8]) -> Result<Incoming> {
        self.unwrap_at(msg, now_secs())
    }

    /// This performs [`Self::unwrap`] with an explicit clock, so tests can drive
    /// the handshake timers without sleeping.
    pub fn unwrap_at(&mut self, msg: &[u8], now: u64) -> Result<Incoming> {
        if let Some(incoming) = self.try_unwrap_existing_at(msg, now)? {
            return Ok(incoming);
        }
        // 4. A New Session, classical or hybrid, is detected automatically by its
        // length.
        match parse_new_session_auto(&self.local.secret, msg) {
            Ok(parsed) => {
                let mut hasher = Sha256::new();
                hasher.update(msg);
                let hash: [u8; 32] = hasher.finalize().into();
                self.adopt_parsed_new_session_at(parsed, hash, now)
            }
            Err(e) => Err(self.note_unowned_ns_failure(msg, e)),
        }
    }

    /// This performs steps 1 through 3 of [`Self::unwrap_at`]: the Existing Session
    /// tag, the exact NSR tag, and the bounded NSR chain-fallback scan. Returns
    /// `Ok(None)` when `msg` matched no known session or pending handshake, so the
    /// caller may offload `parse_new_session_auto` outside the destination lock.
    pub fn try_unwrap_existing_at(&mut self, msg: &[u8], now: u64) -> Result<Option<Incoming>> {
        let tag = if msg.len() >= 8 {
            let mut tag = [0u8; 8];
            tag.copy_from_slice(&msg[..8]);
            Some(tag)
        } else {
            None
        };
        // In the exact NSR index, superseded handshake tags remain registered for
        // [`NSR_TAG_LIFETIME_SECS`], allowing a reply to an earlier New Session to
        // resolve here.
        let nsr_exact = if msg.len() >= NSR_MIN_LEN {
            tag.and_then(|t| self.nsr_tags.get(&t).copied())
        } else {
            None
        };

        // 1. The Existing Session check uses a tag of the current or a retained
        //    older inbound tag set. The global tag index names the peer in one
        //    lookup, and only a tag unknown to the index pays for a walk over the
        //    peer table. This cheap check runs before any NSR chain search, because
        //    a live stream should not pay for unrelated handshakes.
        if msg.len() >= 24 {
            let tag = tag.expect("length checked above");
            let owner = self
                .es_tag_owner(&tag)
                .or_else(|| self.locate_es_owner(&tag));
            if let Some(peer_key) = owner {
                if nsr_exact.is_some() {
                    self.classify_stats.ambiguous_tag_drops += 1;
                    return Err(anyhow!("ambiguous session tag (ES and NSR owners)"));
                }
                return self.decrypt_es_from(peer_key, &tag, msg).map(Some);
            }
        }

        // 2. A New Session Reply is routed through the exact `nsr_tags` index. A tag
        // present there is known, so a failure is an error and never falls through
        // to New Session parsing.
        if let Some((_peer_key, gen)) = nsr_exact {
            let tag = tag.expect("length checked above");
            match self.exact_nsr_match(&tag) {
                Some((owner, matched)) => {
                    self.classify_stats.exact_nsr_hits += 1;
                    tracing::debug!(gen, "ratchet: NSR tag matched (exact)");
                    return self.complete_nsr(owner, matched, msg, now).map(Some);
                }
                None => {
                    // The index entry has no owning handshake, either because the
                    // state trimmed the tag or because its owner was evicted; the
                    // stale entry is dropped and the bounded fallback decides.
                    self.nsr_tags.remove(&tag);
                }
            }
        }

        // 3. A late NSR is sought through a bounded deterministic-chain fallback,
        // attempted only after the exact ES and NSR lookups have missed. Work per
        // message and per second is capped, and a candidate is still verified on
        // immutable state and committed only when it succeeds.
        if msg.len() >= NSR_MIN_LEN {
            let tag = tag.expect("length checked above");
            let mut budget = self.take_fallback_budget(now);
            if budget == 0 {
                self.classify_stats.fallback_skipped += 1;
            } else {
                self.classify_stats.fallback_scans += 1;
                let start = budget;
                let mut candidates = self.scan_nsr_fallback(&tag, msg.len(), &mut budget);
                let used = (start - budget) as u64;
                self.classify_stats.fallback_tag_steps += used;
                self.nsr_fallback_steps += used;
                match candidates.len() {
                    0 => {}
                    1 => {
                        let (owner, matched) = candidates.pop().expect("length checked");
                        self.classify_stats.fallback_nsr_hits += 1;
                        tracing::debug!("ratchet: NSR tag matched (chain look-ahead)");
                        return self.complete_nsr(owner, matched, msg, now).map(Some);
                    }
                    _ => {
                        self.classify_stats.ambiguous_tag_drops += 1;
                        return Err(anyhow!("ambiguous session tag (multiple NSR owners)"));
                    }
                }
            }
        }
        Ok(None)
    }

    /// Returns a clone of the local X25519 static secret so that
    /// `parse_new_session_auto` can decrypt outside the lock.
    pub fn local_secret_clone(&self) -> x25519_dalek::StaticSecret {
        self.local.secret.clone()
    }

    /// Adopts a `ParsedNewSession` that was decrypted outside the destination lock.
    /// It validates the mandatory leading `DateTime` skew window, enforces unbound
    /// and bound `recent_ns` anti-replay protection under the lock, preventing
    /// TOCTOU races when duplicate New Sessions decrypt concurrently, and installs
    /// `pending_reply`.
    pub fn adopt_parsed_new_session_at(
        &mut self,
        parsed: ParsedNewSession,
        hash: [u8; 32],
        now: u64,
    ) -> Result<Incoming> {
        let peer = parsed.apk;
        let blocks = parse_blocks(&parsed.payload)?;
        match blocks.first() {
            Some(PayloadBlock::DateTime(ts)) => {
                if (*ts as u64).abs_diff(now) > NS_DATETIME_SKEW_SECS {
                    return Err(anyhow!(
                        "new session DateTime {} outside the {} s skew window",
                        ts,
                        NS_DATETIME_SKEW_SECS
                    ));
                }
            }
            _ => {
                return Err(anyhow!(
                    "new session without the mandatory leading DateTime block"
                ));
            }
        }
        let Some(apk) = peer else {
            // An unbound New Session keeps no session state, but its ephemeral key is
            // unique to that New Session, so seeing the same key again inside the window
            // means the datagram has been replayed.
            self.recent_unbound_ns
                .retain(|_, seen| now < *seen + UNBOUND_NS_REPLAY_WINDOW_SECS);
            if self.recent_unbound_ns.contains_key(&parsed.aepk) {
                return Err(anyhow!("replayed unbound new session message"));
            }
            if self.recent_unbound_ns.len() >= MAX_UNBOUND_NS_TRACKED {
                if let Some(oldest) = self
                    .recent_unbound_ns
                    .iter()
                    .min_by_key(|(_, seen)| **seen)
                    .map(|(aepk, _)| *aepk)
                {
                    self.recent_unbound_ns.remove(&oldest);
                }
            }
            self.recent_unbound_ns.insert(parsed.aepk, now);
            return Ok(Incoming {
                peer: None,
                blocks,
                kind: IncomingKind::NewSession,
            });
        };
        let mut evicted = None;
        {
            let entry = self.peers.entry(apk).or_default();
            // An established session ignores new New Session messages until it may be
            // restarted: the session is replaced only once it is old enough to restart,
            // after 120 seconds, which is the restart timeout.
            if let Some(session) = entry.session.as_ref() {
                if !session.can_be_restarted(now) {
                    return Ok(Incoming {
                        peer,
                        blocks: Vec::new(),
                        kind: IncomingKind::NewSession,
                    });
                }
                // Once the session is restartable, it is retired while remaining capable of
                // receiving, and the fresh New Session continues through the New Session
                // path.
                if let Some(old) = entry.session.take() {
                    evicted = push_old_session(entry, old);
                }
                entry.nsr_resender = None;
            }
        }
        if let Some(old) = evicted {
            self.retire_session(apk, old);
        }
        // The replay filter rejects an identical New Session within the window,
        // because the first instance has already queued the reply. The check runs
        // under the destination lock after off-lock decryption, so concurrent
        // duplicate New Sessions cannot both win.
        {
            let entry = self.peers.entry(apk).or_default();
            entry
                .recent_ns
                .retain(|(_, ts)| now < ts + NS_REPLAY_WINDOW_SECS);
            if entry.recent_ns.iter().any(|(h, _)| *h == hash) {
                if entry.pending_reply.is_some() {
                    entry.pending_reply_since = Some(0);
                    tracing::debug!(
                        peer = ?apk,
                        "ratchet: replayed New Session - re-arming the reply"
                    );
                    return Ok(Incoming {
                        peer,
                        blocks: Vec::new(),
                        kind: IncomingKind::NewSession,
                    });
                }
                return Err(anyhow!("replayed new session message"));
            }
            entry.recent_ns.push_back((hash, now));
            const NS_REPLAY_SLOTS: usize = 16;
            while entry.recent_ns.len() > NS_REPLAY_SLOTS {
                entry.recent_ns.pop_front();
            }
            entry.pending_reply = Some(parsed);
            entry.pending_reply_since = Some(now);
        }
        Ok(Incoming {
            peer,
            blocks,
            kind: IncomingKind::NewSession,
        })
    }

    /// Records classification telemetry and forensics when off-lock
    /// `parse_new_session_auto` failed for `msg`.
    pub fn note_unowned_ns_failure(&mut self, msg: &[u8], e: anyhow::Error) -> anyhow::Error {
        if msg.len() >= 24 {
            self.classify_stats.unowned_tag_drops += 1;
        }
        if tracing::enabled!(tracing::Level::DEBUG) {
            let tag_hex: String = msg.iter().take(8).fold(String::new(), |mut s, b| {
                use std::fmt::Write as _;
                let _ = write!(s, "{b:02x}");
                s
            });
            tracing::debug!(
                tag = %tag_hex,
                len = msg.len(),
                "ratchet: unknown session tag (all classifiers)"
            );
            let mut expected = String::new();
            for (peer_key, peer) in &self.peers {
                use std::fmt::Write as _;
                if let Some(session) = &peer.session {
                    let _ = write!(expected, "sess({:02x}{:02x}): ", peer_key[0], peer_key[1]);
                    for t in session.expected_tags_sample(16) {
                        for b in t {
                            let _ = write!(expected, "{b:02x}");
                        }
                        expected.push(' ');
                    }
                }
                if let Some(hs) = &peer.pending_ns {
                    let _ = write!(
                        expected,
                        "nsr_gen={} n={} first: ",
                        peer.pending_ns_gen,
                        hs.nsr_tags_remaining()
                    );
                    for t in peer.pending_ns_tags.iter().take(8) {
                        for b in t {
                            let _ = write!(expected, "{b:02x}");
                        }
                        expected.push(' ');
                    }
                }
            }
            return anyhow!(
                "unclassifiable message: {e} (tag={tag_hex} len={} {})",
                msg.len(),
                expected.trim_end()
            );
        }
        anyhow!("unclassifiable message: {e}")
    }

    /// This performs periodic maintenance, covering the session timers and the
    /// cleanup of unconfirmed tags:
    ///
    /// - Established sessions expire the previous inbound tag set 180 seconds
    ///   after a rekey and are dropped when they are **expired**, meaning no
    ///   receive for 600 seconds and no send for 480 seconds, or when Ack
    ///   requests remain unanswered past their limit, after which the next `wrap`
    ///   starts a fresh New Session. Inactivity alone, at 90 seconds, no longer
    ///   drops a session; it only makes the next send restart it.
    /// - Outgoing handshakes awaiting a reply keep their NSR tags for
    ///   [`NSR_TAG_LIFETIME_SECS`]. A **completed** handshake keeps its state and
    ///   reply tags for
    ///   [`NSR_STATE_TTL_SECS`](crate::ratchet_handshake::NSR_STATE_TTL_SECS) so
    ///   delayed retransmissions are still delivered, and these are invalidated
    ///   once the peer sends an Existing Session message. Unanswered incoming New
    ///   Sessions are dropped after 15 seconds (`SESSION_ESTABLISH_TIMEOUT`).
    /// - Peers left with no session, handshake, or replay window are removed, and
    ///   the table is held under `MAX_TRACKED_PEERS`. Unbound-NS replay entries
    ///   expire after `UNBOUND_NS_REPLAY_WINDOW_SECS`.
    pub fn tick(&mut self) {
        self.tick_at(now_secs());
    }

    /// This performs [`Self::tick`] with an explicit clock, used by tests.
    pub fn tick_at(&mut self, now: u64) {
        let mut stale_nsr_tags: Vec<[u8; 8]> = Vec::new();
        for (peer_key, peer) in self.peers.iter_mut() {
            if let Some(session) = peer.session.as_mut() {
                session.tick(now);
                let restart = session.is_expired(now)
                    || session.is_terminated()
                    || session.ack_request_attempts()
                        > crate::ratchet_session::ACK_REQUEST_MAX_NUM_ATTEMPTS;
                if restart {
                    if let Some(mut gone) = peer.session.take() {
                        let mut events = Vec::new();
                        gone.take_remaining_tags(&mut events);
                        apply_tag_events(&mut self.es_tags, *peer_key, events);
                    }
                    peer.nsr_resender = None;
                }
            }
            // Retained older generations remain capable of receiving until the ratchet
            // expiry horizon arrives, and are dropped then.
            let mut dropped_old: Vec<RatchetSession> = Vec::new();
            let mut kept: Vec<RatchetSession> = Vec::with_capacity(peer.old_sessions.len());
            for session in peer.old_sessions.drain(..) {
                if session.is_expired(now) || session.is_terminated() {
                    dropped_old.push(session);
                } else {
                    kept.push(session);
                }
            }
            peer.old_sessions = kept;
            for mut gone in dropped_old {
                let mut events = Vec::new();
                gone.take_remaining_tags(&mut events);
                apply_tag_events(&mut self.es_tags, *peer_key, events);
            }
            // The replay window is the only thing that can keep a peer with no session
            // alive; it is expired here so that the entry may be dropped.
            peer.recent_ns
                .retain(|(_, ts)| now < ts + NS_REPLAY_WINDOW_SECS);
            if peer.pending_ns.is_some() {
                // Completed handshakes have outlived their purpose after
                // [`NSR_STATE_TTL_SECS`], while uncompleted ones are dropped once
                // the NSR tag lifetime has passed.
                let stale = peer
                    .pending_ns
                    .as_ref()
                    .is_some_and(|hs| hs.is_stale(now))
                    || peer
                        .pending_ns_since
                        .is_some_and(|since| now > since + NSR_TAG_LIFETIME_SECS);
                if stale {
                    peer.pending_ns = None;
                    stale_nsr_tags.append(&mut peer.pending_ns_tags);
                    peer.pending_ns_since = None;
                    peer.pending_ns_message = None;
                    peer.pending_ns_blocks_digest = None;
                }
            }
            if peer.pending_reply.is_some() {
                if let Some(since) = peer.pending_reply_since {
                    if now > since + SESSION_ESTABLISH_TIMEOUT_SECS {
                        peer.pending_reply = None;
                        peer.pending_reply_since = None;
                    }
                }
            }
        }
        for t in stale_nsr_tags {
            self.nsr_tags.remove(&t);
        }
        // `session.tick` may have retired a previous tag set, so the global index must
        // now be brought back into step.
        self.sync_all_tags();
        self.prune_superseded(now);
        self.recent_unbound_ns
            .retain(|_, seen| now < *seen + UNBOUND_NS_REPLAY_WINDOW_SECS);
        // Peers with nothing left to keep are dropped rather than lingering
        // forever, and the table is held under its cap.
        self.peers.retain(|_, peer| !peer.is_idle());
        self.enforce_peer_cap();
    }

    /// Evicts the least recently active peers while the table is over
    /// [`MAX_TRACKED_PEERS`].
    ///
    /// Peers with a live session rank newest, so eviction removes abandoned
    /// handshakes and replay windows first.
    fn enforce_peer_cap(&mut self) {
        if self.peers.len() <= MAX_TRACKED_PEERS {
            return;
        }
        let mut staleness: Vec<([u8; 32], u64)> = self
            .peers
            .iter()
            .map(|(key, peer)| (*key, peer.activity_stamp()))
            .collect();
        staleness.sort_by_key(|(_, stamp)| *stamp);
        let excess = self.peers.len() - MAX_TRACKED_PEERS;
        for (key, _) in staleness.into_iter().take(excess) {
            if let Some(mut evicted) = self.peers.remove(&key) {
                for tag in &evicted.pending_ns_tags {
                    self.nsr_tags.remove(tag);
                }
                if let Some(mut session) = evicted.session.take() {
                    let mut events = Vec::new();
                    session.take_remaining_tags(&mut events);
                    apply_tag_events(&mut self.es_tags, key, events);
                }
                for mut session in evicted.old_sessions.drain(..) {
                    let mut events = Vec::new();
                    session.take_remaining_tags(&mut events);
                    apply_tag_events(&mut self.es_tags, key, events);
                }
            }
            // A superseded handshake belonging to an evicted peer would keep no
            // owner, so its tags must go with it; otherwise a later NSR would meet
            // the error "tag owner state missing".
            let mut i = 0;
            while i < self.superseded.len() {
                if self.superseded[i].peer == key {
                    let stale = self.superseded.remove(i);
                    for tag in &stale.tags {
                        self.nsr_tags.remove(tag);
                    }
                } else {
                    i += 1;
                }
            }
        }
    }

    /// Returns the peers whose New Session we received and still owe a reply to,
    /// past the reply window of 3 seconds.
    pub fn due_reply_peers(&self, now: u64) -> Vec<[u8; 32]> {
        self.peers
            .iter()
            .filter(|(_, p)| {
                p.pending_reply.is_some()
                    && p.pending_reply_since
                        .map(|t| now >= t + NSR_REPLY_TIMEOUT_SECS)
                        .unwrap_or(false)
            })
            .map(|(k, _)| *k)
            .collect()
    }

    /// Returns the earliest Unix timestamp in seconds at which `tick_at` or
    /// `due_reply_peers` has mandatory protocol work to perform, or `u64::MAX`
    /// when this destination has no sessions, handshakes, or replay windows.
    ///
    /// `spawn_destination_tick` uses this to skip locking completely idle
    /// destinations every second without ever missing a Ratchet timer.
    pub fn next_tick_due_secs(&self, now: u64) -> u64 {
        if self.peers.is_empty() && self.superseded.is_empty() && self.recent_unbound_ns.is_empty() {
            return u64::MAX;
        }
        let mut earliest = u64::MAX;
        if !self.superseded.is_empty() {
            return now.saturating_add(1);
        }
        for peer in self.peers.values() {
            if peer.pending_reply.is_some()
                || peer.session.is_some()
                || !peer.old_sessions.is_empty()
                || peer.pending_ns.is_some()
            {
                return now.saturating_add(1);
            }
            for &(_, ts) in &peer.recent_ns {
                earliest = earliest.min(ts.saturating_add(NS_REPLAY_WINDOW_SECS));
            }
        }
        for &seen in self.recent_unbound_ns.values() {
            earliest = earliest.min(seen.saturating_add(UNBOUND_NS_REPLAY_WINDOW_SECS));
        }
        if earliest == u64::MAX {
            u64::MAX
        } else {
            earliest.max(now.saturating_add(1))
        }
    }
}

#[cfg(test)]
mod tests;
