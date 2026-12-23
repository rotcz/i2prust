//! I2P Streaming Protocol: the stream state machine, where every connection
//! begins in silence and is guided, tick by patient tick, from `New` through
//! `Connecting` and `Open` towards `Closing` and `Closed`, with `Reset` and
//! `Terminated` as the abrupt exits.
//!
//! The module gathers the core streaming behaviour in one place: a state
//! machine whose phases follow the published scheduler tradition (preconnect,
//! connecting, connected bulk, closing, closed and dead) and the status
//! conventions of the reference implementation; per-state tick functions
//! sharing the ACK and resend timers; ACK and NACK processing, in which a
//! NACKed packet is fast-retransmitted once a threshold is met and at most
//! once per RTO; window-based congestion control whose delay-based drop
//! matches the reference behaviour; RTT and jitter estimation by EWMA together
//! with RTO backoff; receive-side pacing and the choking delay advertised in
//! quick ACKs (`DELAY_REQUESTED` values 0, 60000, 61000, 65534 and 65535);
//! and a per-stream snapshot of metrics through `StreamMetrics`.

use crate::packet::{
    Packet, MAX_NACK_COUNT, MAX_PACKET_SIZE, MIN_HEADER_SIZE, PACKET_FLAG_CLOSE,
    PACKET_FLAG_DELAY_REQUESTED, PACKET_FLAG_ECHO, PACKET_FLAG_FROM_INCLUDED,
    PACKET_FLAG_MAX_PACKET_SIZE_INCLUDED, PACKET_FLAG_NO_ACK, PACKET_FLAG_OFFLINE_SIGNATURE,
    PACKET_FLAG_RESET, PACKET_FLAG_SIGNATURE_INCLUDED, PACKET_FLAG_SYNCHRONIZE,
    STREAMING_MTU, SYN_DESTINATION_HASH_WORDS,
};
use bytes::Bytes;
use std::cmp;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, Weak};
use tracing::{debug, info, warn};

/// Proposal 171 sets ten seconds as the least interval that may separate two
/// `SWITCH_OUTBOUND_TUNNEL` assertions on one streaming connection, a bound
/// drawn from its Triggers and Anonymity considerations, so that a client
/// cannot ask the router to wander from tunnel to tunnel faster than the
/// anonymity of the path can bear.
pub const SWITCH_OUTBOUND_TUNNEL_COOLDOWN_MS: u64 = 10_000;

/// Proposal 171 also caps the uniform jitter drawn before a
/// `SWITCH_OUTBOUND_TUNNEL` assertion: the delay is chosen uniformly from
/// `[0, min(T/4, 2000 ms)]`, where `T` is the cooldown interval, so that
/// simultaneous connections do not all switch in step.
pub const SWITCH_OUTBOUND_TUNNEL_MAX_JITTER_MS: u64 = 2_000;

/// One outbound streaming packet waiting in the queue for the transport to
/// carry it.
#[derive(Debug, Clone)]
pub struct OutboundPacket {
    /// The hash of the destination to which this packet must be routed.
    pub dest: [u8; 32],
    /// The remote destination port, which the I2CP envelope header carries on
    /// the wire.
    pub port: u16,
    /// The raw bytes of the streaming packet, shared with the stream's resend
    /// buffer rather than copied for the sake of the outbox.
    pub bytes: Bytes,
    /// The wall-clock millisecond at which the packet entered the outbox, so the
    /// age of the queue's head can follow the element that is really waiting; `0`
    /// means the packet was never stamped, as happens with a direct outbox writer
    /// in a test, and is never reported as a wait.
    pub enqueued_ms: u64,
    /// Active `DiagGroup::Streaming` epoch captured when the packet entered the
    /// outbox, or `None` if Streaming diagnostics were disabled at enqueue time.
    /// `stream_outbox_wait` only records waits that began and ended within the
    /// same uninterrupted active epoch.
    pub enqueued_epoch: Option<u64>,
    /// When set, this flag carries Proposal 171's `SWITCH_OUTBOUND_TUNNEL`
    /// request (I2CP SendMessageExpires bit 15), asking the router to choose
    /// a different outbound tunnel for this destination, uniformly at random,
    /// before the packet is sent.
    pub switch_outbound_tunnel: bool,
}

/// Captures the active `DiagGroup::Streaming` epoch while holding a short write
/// guard so enqueue stamping cannot race with a concurrent disable or reset.
/// When Streaming diagnostics are disabled, performs a single relaxed load and
/// returns `None`.
#[inline]
fn current_streaming_diag_epoch() -> Option<u64> {
    i2p_metrics::diag::DiagWriteGuard::try_enter(i2p_metrics::DiagGroup::Streaming)
        .map(|_g| i2p_metrics::diag::active_epoch(i2p_metrics::DiagGroup::Streaming))
}

/// The outbound packet queue shared between the streams and the transport
/// bridge.
///
/// A single flat queue obliged every 5 ms drain pass to pop, re-check and push back
/// every queued packet, including those of peers whose ordered send was already in
/// flight or paused. Here the peers keep their own FIFOs instead (see
/// [`OutboxInner`]): each pass walks the round-robin of the peers it may serve, and
/// never disturbs a packet it cannot take.
pub type Outbox = Arc<Mutex<OutboxInner>>;

/// The per-peer FIFO queues behind an [`Outbox`].
///
/// Every remote destination keeps its strict queueing order, while `ready_order` is
/// the fair round-robin over the peers holding packets, so that a stalled peer
/// delays nobody else and a single drain pass is bounded by the peers it visits
/// rather than by the packets it holds. A peer that a pass served returns behind
/// the peers it could not serve, so the budget never leaves the same few heads at
/// the front of the rotation.
#[derive(Debug, Default)]
pub struct OutboxInner {
    /// The queued packets of every remote destination, each queue kept
    /// strictly FIFO.
    by_peer: HashMap<[u8; 32], VecDeque<OutboundPacket>>,
    /// The peers with queued packets, held in round-robin order so that a
    /// drain gives each one a turn and returns those with leftovers to the
    /// tail.
    ready_order: VecDeque<[u8; 32]>,
    /// Membership of `ready_order`, which lets a push register its peer in
    /// O(1) time without scanning the rotation.
    in_ready: HashSet<[u8; 32]>,
    /// The number of packets held across every peer queue.
    total_packets: usize,
    /// The number of bytes held across every peer queue, which the requeue
    /// caps consult.
    total_bytes: usize,
}

impl OutboxInner {
    /// Creates an empty outbox, its rotation empty and its counters at zero.
    pub fn new() -> Self {
        Self::default()
    }

    /// The number of packets waiting across every peer queue.
    pub fn len(&self) -> usize {
        self.total_packets
    }

    /// Reports whether no peer holds a packet.
    pub fn is_empty(&self) -> bool {
        self.total_packets == 0
    }

    /// The number of bytes waiting across every peer queue.
    pub fn len_bytes(&self) -> usize {
        self.total_bytes
    }

    /// The remote destinations that have queued packets, in round-robin order.
    pub fn peers(&self) -> impl Iterator<Item = &[u8; 32]> + '_ {
        self.ready_order.iter()
    }

    /// The queued packets and bytes of one remote destination.
    ///
    /// The byte count walks that peer's own queue, so this is a control-path
    /// query, used by the requeue caps and console statistics, and not
    /// something to call for every packet.
    pub fn peer_usage(&self, dest: &[u8; 32]) -> (usize, usize) {
        match self.by_peer.get(dest) {
            Some(queue) => (queue.len(), queue.iter().map(|p| p.bytes.len()).sum()),
            None => (0, 0),
        }
    }

    /// Appends a packet to its peer's queue, registering the peer for a turn
    /// in the rotation if it had none before.
    pub fn push_back(&mut self, packet: OutboundPacket) {
        self.total_packets += 1;
        self.total_bytes += packet.bytes.len();
        let dest = packet.dest;
        if self.in_ready.insert(dest) {
            self.ready_order.push_back(dest);
        }
        self.by_peer.entry(dest).or_default().push_back(packet);
    }

    /// Puts a packet back at the front of its peer's queue; a peer that had no
    /// queue takes the front of the round-robin, since these packets were
    /// drained before anything still queued, exactly as a flat queue would
    /// have ordered them.
    pub fn push_front(&mut self, packet: OutboundPacket) {
        self.total_packets += 1;
        self.total_bytes += packet.bytes.len();
        let dest = packet.dest;
        if self.in_ready.insert(dest) {
            self.ready_order.push_front(dest);
        }
        self.by_peer.entry(dest).or_default().push_front(packet);
    }

    /// Pops the head of the first peer's FIFO in round-robin order.
    pub fn pop_front(&mut self) -> Option<OutboundPacket> {
        let dest = *self.ready_order.front()?;
        let packet = self.pop_peer_head(&dest)?;
        if self.peer_head(&dest).is_none() {
            self.remove_peer(&dest);
        }
        Some(packet)
    }

    /// Visits every queued packet, with peers in round-robin order and each
    /// peer's own queue in FIFO order.
    pub fn iter(&self) -> impl Iterator<Item = &OutboundPacket> + '_ {
        self.ready_order
            .iter()
            .filter_map(move |dest| self.by_peer.get(dest))
            .flat_map(|queue| queue.iter())
    }

    /// A mutable walk over every queued packet, in no particular order; since
    /// the queue counters keep packet and byte totals, a caller must not
    /// replace `bytes` with a value of a different length.
    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut OutboundPacket> + '_ {
        self.by_peer.values_mut().flat_map(|queue| queue.iter_mut())
    }

    /// Takes every queued packet in [`Self::iter`] order; the `RangeFull`
    /// argument exists so that the `VecDeque::drain(..)` call sites need no
    /// change.
    pub fn drain(&mut self, _: std::ops::RangeFull) -> std::vec::IntoIter<OutboundPacket> {
        let mut all = Vec::with_capacity(self.total_packets);
        for dest in self.ready_order.drain(..) {
            if let Some(queue) = self.by_peer.remove(&dest) {
                all.extend(queue);
            }
        }
        self.in_ready.clear();
        self.total_packets = 0;
        self.total_bytes = 0;
        all.into_iter()
    }

    /// The head of one peer's queue, if that peer has any packets.
    fn peer_head(&self, dest: &[u8; 32]) -> Option<&OutboundPacket> {
        self.by_peer.get(dest).and_then(|queue| queue.front())
    }

    /// Pops the head of one peer's queue without disturbing the round-robin
    /// order.
    fn pop_peer_head(&mut self, dest: &[u8; 32]) -> Option<OutboundPacket> {
        let packet = self.by_peer.get_mut(dest)?.pop_front()?;
        self.total_packets = self.total_packets.saturating_sub(1);
        self.total_bytes = self.total_bytes.saturating_sub(packet.bytes.len());
        Some(packet)
    }

    /// Forgets a peer once its queue is empty, removing both its queue and
    /// its place in the rotation.
    fn remove_peer(&mut self, dest: &[u8; 32]) {
        self.by_peer.remove(dest);
        self.in_ready.remove(dest);
        if let Some(pos) = self.ready_order.iter().position(|d| d == dest) {
            self.ready_order.remove(pos);
        }
    }

    /// The oldest stamp among the per-peer heads, the leading element whose wait an
    /// [`i2p_metrics::QueueStat`] reports; it is `None` when the outbox is empty or
    /// every head is unstamped.
    fn head_stamp(&self) -> Option<u64> {
        self.peers()
            .filter_map(|dest| self.by_peer.get(dest))
            .filter_map(StreamingDestination::next_head_stamp)
            .min()
    }
}

/// Creates an empty outbox, ready to receive its first packet.
pub fn new_outbox() -> Outbox {
    Arc::new(Mutex::new(OutboxInner::new()))
}

/// A lightweight header view of one queued outbox packet (A).
///
/// It is read in place from the wire bytes: the drain walks every queued
/// packet of an active peer, and `Packet::from_bytes` copies the body, so
/// parsing through that helper under the outbox lock would allocate once per
/// packet per pass.
#[derive(Clone, Copy)]
struct OutboxPacketMeta {
    /// A destination-local stream key; `recv_stream_id` stays constant for
    /// every packet of one stream in both directions, while `0` serves as the
    /// fallback for control packets that belong to no stream.
    stream_key: u32,
    is_short_control: bool,
}

fn outbox_packet_meta(bytes: &[u8]) -> Option<OutboxPacketMeta> {
    let nack_count = *bytes.get(16)? as usize;
    let flags_off = 17 + nack_count * 4 + 1;
    let flags_end = flags_off + 2;
    let options_size =
        u16::from_be_bytes([*bytes.get(flags_end)?, *bytes.get(flags_end + 1)?]) as usize;
    let header_len = flags_end + 2 + options_size;
    if bytes.len() < header_len {
        return None;
    }
    let recv_stream_id = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let flags = u16::from_be_bytes([bytes[flags_off], bytes[flags_off + 1]]);
    let payload_len = bytes.len() - header_len;
    let is_syn = flags & PACKET_FLAG_SYNCHRONIZE != 0;
    let is_pure_ack = payload_len == 0
        && flags
            & (PACKET_FLAG_SYNCHRONIZE
                | PACKET_FLAG_CLOSE
                | PACKET_FLAG_RESET
                | PACKET_FLAG_ECHO)
            == 0;
    Some(OutboxPacketMeta {
        stream_key: recv_stream_id,
        is_short_control: is_syn || is_pure_ack,
    })
}

// The outbox reservation ledger.

/// The limits on the packets and bytes that one accounting stage may keep
/// reserved.
///
/// A packet becomes reserved when a stream, or the destination itself, queues
/// it, and it stays reserved until the transport reports it delivered; the
/// bound therefore covers the outbox and the work in flight, from the local
/// drain groups through the per-target flush tasks to the garlic batches
/// built from them. The `send_buffer` high-water mark frees application bytes
/// at packet formation and does not release this reservation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutboxLimits {
    /// The greatest number of packets that may be reserved at once.
    pub max_packets: usize,
    /// The greatest number of wire bytes that may be reserved at once, header
    /// included.
    pub max_bytes: usize,
}

impl OutboxLimits {
    /// Builds limits from an explicit ceiling on packets and on bytes.
    pub const fn new(max_packets: usize, max_bytes: usize) -> Self {
        Self {
            max_packets,
            max_bytes,
        }
    }

    /// A bound with no limit at all, for stand-alone tests and for callers
    /// that enforce their own accounting.
    pub const fn unlimited() -> Self {
        Self::new(usize::MAX, usize::MAX)
    }

    /// Reports whether one more packet of `len` bytes fits, given the
    /// `packets` and `bytes` already counted.
    fn allows(&self, packets: usize, bytes: usize, len: usize) -> bool {
        packets < self.max_packets && bytes.saturating_add(len) <= self.max_bytes
    }
}

/// A snapshot of an outbox reservation ledger.
///
/// The `queued_*` counters describe what still waits in the outbox, the
/// `inflight_*` counters what a drain handed to the transport bridge and no
/// result has yet released, and the `reserved_*` counters their sum, which is
/// the number the limits bound; a zero `queued_bytes` therefore says nothing
/// about pending work while `inflight_bytes` is non-zero.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OutboxQueueStats {
    /// The number of packets waiting in the outbox.
    pub queued_packets: usize,
    /// The number of bytes waiting in the outbox.
    pub queued_bytes: usize,
    /// The number of packets a drain has handed over, for which no success or
    /// requeue result has arrived yet.
    pub inflight_packets: usize,
    /// The number of bytes in flight.
    pub inflight_bytes: usize,
    /// The number of packets queued and in flight together.
    pub reserved_packets: usize,
    /// The number of bytes queued and in flight together.
    pub reserved_bytes: usize,
    /// The number of packets refused at queueing time because some limit was
    /// reached.
    pub rejected_packets: u64,
    /// The number of bytes belonging to the refused packets.
    pub rejected_bytes: u64,
    /// The number of packets dropped by the requeue caps or by the
    /// destruction of a destination.
    pub dropped_packets: u64,
    /// The number of bytes belonging to the dropped packets.
    pub dropped_bytes: u64,
    /// The queued packets held back by their peer's requeue pause: they sit in the
    /// outbox, but a drain skips them until the backoff elapses (the "awaiting
    /// retry" state beside "queued" and "in flight").
    pub paused_packets: usize,
    /// The number of bytes belonging to the paused packets.
    pub paused_bytes: usize,
    /// The age in milliseconds of this outbox's real head, `0` when the
    /// outbox is empty or that head is unstamped.
    ///
    /// The process-wide [`i2p_metrics::QueueStat`] spans every hosted destination's
    /// outbox at once and can only approximate the oldest head, whereas this value
    /// is read under the same lock as `paused_*` and aggregated by the console.
    pub oldest_age_ms: u64,
}

/// The whole-router reservation shared by every hosted destination.
///
/// A destination created through
/// [`StreamingDestination::with_router_budget`] shares one of these with
/// every other hosted destination of the router, so SAM, BOB and I2CP
/// sessions cannot multiply the per-destination ceilings by their count. A
/// refused reservation is a dropped packet: the stream keeps its copy in
/// `sent_packets`, and the normal RTO and close path owns the outcome, just
/// as it does for a packet lost in a tunnel.
#[derive(Debug)]
pub struct RouterOutboxBudget {
    limits: OutboxLimits,
    state: Mutex<RouterOutboxState>,
}

#[derive(Debug, Default, Clone, Copy)]
struct RouterOutboxState {
    packets: usize,
    bytes: usize,
    rejected_packets: u64,
    rejected_bytes: u64,
}

impl Default for RouterOutboxBudget {
    fn default() -> Self {
        Self::new(OutboxLimits::new(
            MAX_OUTBOX_PACKETS_PER_ROUTER,
            MAX_OUTBOX_BYTES_PER_ROUTER,
        ))
    }
}

impl RouterOutboxBudget {
    /// Builds a budget with explicit limits for the packets and bytes it may
    /// reserve.
    pub fn new(limits: OutboxLimits) -> Self {
        Self {
            limits,
            state: Mutex::new(RouterOutboxState::default()),
        }
    }

    fn try_reserve(&self, len: usize) -> bool {
        let Ok(mut st) = self.state.lock() else {
            return false;
        };
        if self.limits.allows(st.packets, st.bytes, len) {
            st.packets += 1;
            st.bytes += len;
            true
        } else {
            st.rejected_packets += 1;
            st.rejected_bytes += len as u64;
            false
        }
    }

    /// Reports whether a packet of `len` bytes would fit at this moment
    /// without reserving it; the answer is advisory only, since a concurrent
    /// reservation may still claim the room first.
    fn has_room(&self, len: usize) -> bool {
        match self.state.lock() {
            Ok(st) => self.limits.allows(st.packets, st.bytes, len),
            Err(_) => false,
        }
    }

    fn release(&self, packets: usize, bytes: usize) {
        if packets == 0 && bytes == 0 {
            return;
        }
        if let Ok(mut st) = self.state.lock() {
            st.packets = st.packets.saturating_sub(packets);
            st.bytes = st.bytes.saturating_sub(bytes);
        }
    }

    /// A snapshot of the packets and bytes reserved across the router,
    /// together with the refusals it has seen.
    pub fn stats(&self) -> OutboxQueueStats {
        let Ok(st) = self.state.lock() else {
            return OutboxQueueStats::default();
        };
        OutboxQueueStats {
            reserved_packets: st.packets,
            reserved_bytes: st.bytes,
            rejected_packets: st.rejected_packets,
            rejected_bytes: st.rejected_bytes,
            ..OutboxQueueStats::default()
        }
    }
}

/// The per-destination reservation ledger for the outbound path.
///
/// One [`StreamingDestination`] owns one ledger and shares `Arc` clones with
/// its streams, so every emit, whether data, quick ACK, ping or RTO copy, is
/// accounted before it reaches the [`Outbox`] and released exactly once when
/// the bridge reports it delivered, or when the requeue caps drop it; a
/// retransmission is a separate packet and takes its own reservation.
///
/// A packet's life runs from emit to queued, from drain to in flight while
/// the reservation remains, from delivery to release, from requeue back to
/// the queue, and from a requeue cap to release as dropped. Destroying the
/// destination releases whatever remains and refuses new work, so a lingering
/// stream handle cannot grow an undrained queue.
#[derive(Debug)]
pub struct OutboxLedger {
    per_peer: OutboxLimits,
    per_destination: OutboxLimits,
    router: Option<Arc<RouterOutboxBudget>>,
    state: Mutex<OutboxLedgerState>,
}

#[derive(Debug, Default)]
struct OutboxLedgerState {
    peers: HashMap<[u8; 32], PeerOutboxUsage>,
    packets: usize,
    bytes: usize,
    inflight_packets: usize,
    inflight_bytes: usize,
    rejected_packets: u64,
    rejected_bytes: u64,
    dropped_packets: u64,
    dropped_bytes: u64,
    /// Set when the destination has been destroyed, after which new work is
    /// refused.
    closed: bool,
}

#[derive(Debug, Default, Clone, Copy)]
struct PeerOutboxUsage {
    packets: usize,
    bytes: usize,
    inflight_packets: usize,
    inflight_bytes: usize,
}

impl OutboxLedger {
    /// Builds a ledger with the given per-peer and per-destination limits and
    /// an optional whole-router budget.
    pub fn new(
        per_peer: OutboxLimits,
        per_destination: OutboxLimits,
        router: Option<Arc<RouterOutboxBudget>>,
    ) -> Self {
        Self {
            per_peer,
            per_destination,
            router,
            state: Mutex::new(OutboxLedgerState::default()),
        }
    }

    /// Reports whether a packet of `len` bytes for `dest` would be accepted
    /// at this moment.
    ///
    /// The answer is advisory, since another stream may take the slot before
    /// [`Self::queue`] runs, which is why the data path still rolls a refused
    /// packet back; the check exists so that the common refusal is decided before a
    /// sequence number is spent and the payload is copied into a packet.
    fn has_room(&self, dest: [u8; 32], len: usize) -> bool {
        let Ok(st) = self.state.lock() else {
            return false;
        };
        if st.closed {
            return false;
        }
        let peer = st.peers.get(&dest).copied().unwrap_or_default();
        self.per_peer.allows(peer.packets, peer.bytes, len)
            && self.per_destination.allows(st.packets, st.bytes, len)
            && self
                .router
                .as_ref()
                .is_none_or(|router| router.has_room(len))
    }

    /// Reserves one packet of `len` bytes for `dest`, provided every
    /// accounting stage allows it.
    fn try_reserve(&self, dest: [u8; 32], len: usize) -> bool {
        let Ok(mut st) = self.state.lock() else {
            return false;
        };
        if st.closed {
            st.rejected_packets += 1;
            st.rejected_bytes += len as u64;
            return false;
        }
        let peer = st.peers.entry(dest).or_default();
        let peer_ok = self.per_peer.allows(peer.packets, peer.bytes, len);
        let dest_ok = self
            .per_destination
            .allows(st.packets, st.bytes, len);
        if !peer_ok || !dest_ok {
            st.rejected_packets += 1;
            st.rejected_bytes += len as u64;
            return false;
        }
        let router_ok = self
            .router
            .as_ref()
            .is_none_or(|router| router.try_reserve(len));
        if !router_ok {
            st.rejected_packets += 1;
            st.rejected_bytes += len as u64;
            return false;
        }
        let peer = st.peers.entry(dest).or_default();
        peer.packets += 1;
        peer.bytes += len;
        st.packets += 1;
        st.bytes += len;
        true
    }

    /// Reserves and queues one packet, returning `false` when the reservoir
    /// is full, in which case the packet is dropped and counted, or when the
    /// outbox is poisoned.
    ///
    /// The outbox lock is taken first and the ledger lock second, an order
    /// that every other path observes as well.
    pub fn queue(&self, outbox: &Outbox, dest: [u8; 32], port: u16, bytes: Bytes) -> bool {
        self.queue_with_switch(outbox, dest, port, bytes, false)
    }

    /// Does what [`Self::queue`] does, with the option of tagging the packet
    /// with Proposal 171's `SWITCH_OUTBOUND_TUNNEL` hint.
    pub fn queue_with_switch(
        &self,
        outbox: &Outbox,
        dest: [u8; 32],
        port: u16,
        bytes: Bytes,
        switch_outbound_tunnel: bool,
    ) -> bool {
        let len = bytes.len();
        let Ok(mut q) = outbox.lock() else {
            return false;
        };
        if !self.try_reserve(dest, len) {
            i2p_metrics::METRICS.stream_outbox_dropped.add(1);
            return false;
        }
        let enqueued_ms = wall_ms();
        let enqueued_epoch = current_streaming_diag_epoch();
        i2p_metrics::METRICS
            .stream_outbox
            .push(len as u64, enqueued_ms);
        q.push_back(OutboundPacket {
            dest,
            port,
            bytes,
            enqueued_ms,
            enqueued_epoch,
            switch_outbound_tunnel,
        });
        true
    }

    /// Moves `packets` and `bytes` of `dest`'s reservation from queued to in
    /// flight: a drain has taken them, and the transport now owns them until
    /// it reports a result, so nothing leaves the reservoir at this step.
    fn note_drained(&self, dest: [u8; 32], packets: usize, bytes: usize) {
        let Ok(mut st) = self.state.lock() else {
            return;
        };
        let Some(peer) = st.peers.get_mut(&dest) else {
            return;
        };
        let p = peer.inflight_packets.saturating_add(packets).min(peer.packets);
        let b = peer.inflight_bytes.saturating_add(bytes).min(peer.bytes);
        let dp = p - peer.inflight_packets;
        let db = b - peer.inflight_bytes;
        peer.inflight_packets = p;
        peer.inflight_bytes = b;
        st.inflight_packets = st.inflight_packets.saturating_add(dp).min(st.packets);
        st.inflight_bytes = st.inflight_bytes.saturating_add(db).min(st.bytes);
    }

    /// Moves `packets` and `bytes` of `dest`'s in-flight reservation back to
    /// the queue, because the bridge returned them for a later attempt.
    fn note_requeued(&self, dest: [u8; 32], packets: usize, bytes: usize) {
        let Ok(mut st) = self.state.lock() else {
            return;
        };
        let Some(peer) = st.peers.get_mut(&dest) else {
            return;
        };
        let p = packets.min(peer.inflight_packets);
        let b = bytes.min(peer.inflight_bytes);
        peer.inflight_packets -= p;
        peer.inflight_bytes -= b;
        st.inflight_packets = st.inflight_packets.saturating_sub(p);
        st.inflight_bytes = st.inflight_bytes.saturating_sub(b);
    }

    /// Releases `packets` and `bytes` of `dest`'s in-flight reservation,
    /// either because the bridge reported them delivered (`dropped = false`)
    /// or because the requeue caps discarded them (`dropped = true`). Each
    /// reservation is released exactly once, and packets that carry no
    /// reservation, as in tests or direct outbox writes, saturate to a no-op.
    fn note_resolved(&self, dest: [u8; 32], packets: usize, bytes: usize, dropped: bool) {
        let Ok(mut st) = self.state.lock() else {
            return;
        };
        let Some(peer) = st.peers.get_mut(&dest) else {
            return;
        };
        let p = packets.min(peer.inflight_packets);
        let b = bytes.min(peer.inflight_bytes);
        peer.inflight_packets -= p;
        peer.inflight_bytes -= b;
        let tp = p.min(peer.packets);
        let tb = b.min(peer.bytes);
        peer.packets -= tp;
        peer.bytes -= tb;
        let (total_p, total_b) = (peer.packets, peer.bytes);
        st.inflight_packets = st.inflight_packets.saturating_sub(p);
        st.inflight_bytes = st.inflight_bytes.saturating_sub(b);
        st.packets = st.packets.saturating_sub(tp);
        st.bytes = st.bytes.saturating_sub(tb);
        if dropped {
            st.dropped_packets += tp as u64;
            st.dropped_bytes += tb as u64;
        }
        if total_p == 0 && total_b == 0 {
            st.peers.remove(&dest);
        }
        if let Some(router) = &self.router {
            router.release(tp, tb);
        }
    }

    /// Releases `packets` and `bytes` of `dest`'s queued reservation, still
    /// undrained and not in flight, after it has expired in the outbox beyond
    /// [`MAX_OUTBOX_TTL_MS`]. Calling [`Self::note_resolved`] here would clamp
    /// against `peer.inflight_packets`, which is zero for queued packets, and
    /// so would permanently leak reservations across the per-peer,
    /// destination and router budgets.
    fn note_expired_queued(&self, dest: [u8; 32], packets: usize, bytes: usize) {
        let Ok(mut st) = self.state.lock() else {
            return;
        };
        let Some(peer) = st.peers.get_mut(&dest) else {
            return;
        };
        let queued_p = peer.packets.saturating_sub(peer.inflight_packets);
        let queued_b = peer.bytes.saturating_sub(peer.inflight_bytes);
        let tp = packets.min(queued_p);
        let tb = bytes.min(queued_b);
        peer.packets -= tp;
        peer.bytes -= tb;
        let (total_p, total_b) = (peer.packets, peer.bytes);
        st.packets = st.packets.saturating_sub(tp);
        st.bytes = st.bytes.saturating_sub(tb);
        st.dropped_packets += tp as u64;
        st.dropped_bytes += tb as u64;
        if total_p == 0 && total_b == 0 {
            st.peers.remove(&dest);
        }
        if let Some(router) = &self.router {
            router.release(tp, tb);
        }
    }

    /// Releases everything and refuses new reservations, since the
    /// destination is gone and nothing remains to deliver what is still
    /// reserved.
    pub fn release_all(&self) {
        let Ok(mut st) = self.state.lock() else {
            return;
        };
        let packets = st.packets;
        let bytes = st.bytes;
        st.peers.clear();
        st.packets = 0;
        st.bytes = 0;
        st.inflight_packets = 0;
        st.inflight_bytes = 0;
        st.dropped_packets += packets as u64;
        st.dropped_bytes += bytes as u64;
        st.closed = true;
        if let Some(router) = &self.router {
            router.release(packets, bytes);
        }
    }

    /// A snapshot of the ledger's counters.
    pub fn stats(&self) -> OutboxQueueStats {
        let Ok(st) = self.state.lock() else {
            return OutboxQueueStats::default();
        };
        OutboxQueueStats {
            queued_packets: st.packets.saturating_sub(st.inflight_packets),
            queued_bytes: st.bytes.saturating_sub(st.inflight_bytes),
            inflight_packets: st.inflight_packets,
            inflight_bytes: st.inflight_bytes,
            reserved_packets: st.packets,
            reserved_bytes: st.bytes,
            rejected_packets: st.rejected_packets,
            rejected_bytes: st.rejected_bytes,
            dropped_packets: st.dropped_packets,
            dropped_bytes: st.dropped_bytes,
            ..OutboxQueueStats::default()
        }
    }
}

impl Drop for OutboxLedger {
    fn drop(&mut self) {
        self.release_all();
    }
}

/// The requeue backoff of one remote destination.
///
/// The pause lives on the addressee and not on the whole
/// [`StreamingDestination`]: a site whose lease set cannot be resolved holds
/// back only its own packets, while every other site of the same client keeps
/// draining, quick ACKs included.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RequeueState {
    /// The current backoff step in milliseconds, zero while no pause has yet
    /// been armed.
    pub backoff_ms: u64,
    /// The monotonic clock reading in milliseconds before which this
    /// destination's packets remain queued.
    pub paused_until_ms: u64,
    /// The monotonic clock reading in milliseconds of the last failure, kept
    /// for [`REQUEUE_STATE_IDLE_MS`].
    ///
    /// The entry, together with the step it has accumulated, survives a pause whose
    /// queue has already been drained; dropping it at that point made `arm()`
    /// restart at 1 s forever, so a peer that kept failing never reached the 8 s
    /// ceiling and every retry issued another lookup.
    pub last_arm_ms: u64,
}

impl RequeueState {
    /// Reports whether the destination is still inside its pause at `now`.
    pub fn is_paused(&self, now: u64) -> bool {
        self.paused_until_ms > now
    }

    /// Arms the next step of the doubling backoff, clamped to
    /// [`MAX_REQUEUE_BACKOFF_MS`], and returns the chosen delay.
    pub fn arm(&mut self, now: u64) -> u64 {
        self.backoff_ms = if self.backoff_ms == 0 {
            MIN_REQUEUE_BACKOFF_MS
        } else {
            (self.backoff_ms * 2).min(MAX_REQUEUE_BACKOFF_MS)
        };
        self.paused_until_ms = now.saturating_add(self.backoff_ms);
        self.last_arm_ms = now;
        self.backoff_ms
    }
}

// The constants of the streaming protocol, each stated once for the whole
// module.

/// The compression threshold in bytes: a packet smaller than this is sent
/// uncompressed.
pub const COMPRESSION_THRESHOLD_SIZE: usize = 66;

/// The greatest number of resend attempts a stream may spend before it gives
/// up and closes.
pub const MAX_NUM_RESEND_ATTEMPTS: i32 = 10;

/// The exponential backoff of the resend interval while transmissions remain
/// unacknowledged.
///
/// The timer once re-armed with the measured RTO on every fire, so a five-second
/// local outage, whether a tunnel rebuild, a lease-set update or "no outbound
/// tunnel" on our own side, burned the whole ten-attempt budget in about 4.4 s and
/// reset the stream. Each fire now doubles the interval, following
/// `rto * 2^attempts` and capping at [`MAX_RESEND_DELAY_MS`], in the manner of the
/// published RTO ceiling.
pub const MAX_RESEND_DELAY_MS: u64 = 45_000;

/// The number of packets one resend-timer fire may retransmit.
///
/// Only the head used to be repeated, so a lost tail took one RTT for every
/// packet to recover, and a 32 KiB garlic, some 17 packets, paid that price
/// seventeen times; the reference behaviour repeats up to half of what is in
/// flight, and this ceiling keeps a single fire bounded on a 512-packet
/// window.
pub const MAX_RESENDS_PER_RTO: usize = 32;

/// The number of retransmissions one ACK may trigger through its NACK list.
///
/// The NACK list is bounded by the wire format, yet the response it draws must be
/// bounded by the congestion window rather than by the length of an attacker's
/// list.
pub const MAX_NACK_RESENDS_PER_ACK: usize = 64;

/// The number of NACKs, counted across ACKs, that a packet must collect
/// before it is retransmitted between RTOs, known as the fast-retransmit
/// threshold.
///
/// A packet's first fast retransmit is allowed as soon as this many NACKs
/// have arrived; every later one waits a full RTO, so a peer that repeats the
/// same NACK cannot pull copies out of us.
pub const FAST_RETRANSMIT_THRESHOLD: u8 = 3;

/// The number of resend attempts allowed while the SYN is still
/// unacknowledged, that is, while `send_stream_id == 0`.
///
/// The general resend limit above keeps a session alive; it is not a lease policy.
/// A handshake that has not been ACKed after three transmits has shown that the
/// tunnel at the far end of the chosen lease is not delivering, and the only thing
/// that can make progress is a different lease, which the caller chooses on the
/// next attempt, as `take_connect_failures` leads into `note_connect_failure`.
/// Measured before this cap, failures showed `sent_all=1 resent_all=10`: eleven
/// SYNs to one gateway, ninety-nine seconds per attempt, and every one of them
/// unanswered.
///
/// The SYN timer backs off like any other resend timer
/// ([`MAX_RESEND_DELAY_MS`]), so the three retries and the final timeout
/// stretch over about 45 s: a destination whose first answer takes longer
/// than the old 12 s is now reachable, while a dead lease still rotates four
/// times a minute instead of once every ninety-nine seconds.
pub const MAX_SYN_RESENDS: i32 = 3;

/// How long a connect may wait for its destination's lease set before it is
/// abandoned.
///
/// A SYN that returns through [`StreamingDestination::requeue_outbound`] never
/// reached the network, so its RTO must not run. This cap still ends a connect
/// whose site never appears in the DHT, and it ends it without
/// `handshake_failed_by_network`: the lease the retry would rotate is healthy, and
/// the remote destination simply is not there.
pub const CONNECT_NO_LEASESET_TIMEOUT_MS: u64 = 75_000;

/// The first pause after a packet could not be sent because the peer's lease
/// set was unknown; since each retry issues a fresh lookup, this must not run
/// at the 50 ms flush cadence.
pub const MIN_REQUEUE_BACKOFF_MS: u64 = 1_000;

/// The upper bound for the requeue backoff: a lease-set lookup together with
/// its floodfill store normally completes well inside this window.
pub const MAX_REQUEUE_BACKOFF_MS: u64 = 8_000;

/// The number of packets held for one remote destination while its sends
/// keep failing.
///
/// The pause and this cap belong to each addressee separately: one unreachable site
/// used to stop every other site of the same client for as long as 8 s, and its
/// backlog competed for a single global cap.
pub const MAX_REQUEUE_PACKETS_PER_DEST: usize = 256;

/// The number of bytes held for one remote destination at the requeue caps.
pub const MAX_REQUEUE_BYTES_PER_DEST: usize = 256 * 1024;

/// The number of packets held across all destinations: a requeue never
/// pushes the outbox past this count, into which the packets that streams
/// emit themselves are also reckoned, so a destination that talks to many
/// unresolvable peers cannot grow memory without bound.
pub const MAX_REQUEUE_PACKETS_TOTAL: usize = 1024;

/// The number of bytes held across all destinations, the memory ceiling that
/// the requeue path enforces on the outbox.
pub const MAX_REQUEUE_BYTES_TOTAL: usize = 1024 * 1024;

/// The number of packets that one failed send may put back into the outbox
/// for one peer.
///
/// The per-destination cap above bounds what a peer may hold, while this bounds
/// what a single failed drain may return. A whole congestion window, up to
/// [`MAX_WINDOW_SIZE`] packets, can fail at once while the peer's lease set is
/// being looked up, and returning all of it pushed every other peer out of the
/// global budget; the remainder is dropped here and recovered by the stream's
/// resend timer, which now backs off.
pub const MAX_REQUEUE_PACKETS_PER_PEER: usize = 64;

/// How long a [`RequeueState`] keeps its accumulated backoff step without a
/// new failure.
///
/// The step must survive a drained pause, or it would never grow past 1 s, yet a
/// destination that has been healthy for this window starts over: the next
/// unrelated failure is a fresh one, not the continuation of an outage that ended a
/// minute ago.
pub const REQUEUE_STATE_IDLE_MS: u64 = 60_000;

/// The lifetime of a packet in the outbox, measured from its first queueing.
///
/// A packet for a peer whose lease set never resolves used to circulate forever
/// through add, drain and return, each round issuing another lookup and holding its
/// slot of the global budget; past this age the packet is dropped and its
/// reservation released, and the stream's own resend timer owns the data.
pub const MAX_OUTBOX_TTL_MS: u64 = 60_000;

/// The number of packets one remote addressee may keep reserved across the outbox
/// and the work in flight.
///
/// A reservation lives from `emit` until the transport reports the packet
/// delivered, so this bound covers the queue, the local drain groups, the
/// per-target flush tasks and the garlic batches built from them, and not
/// merely the `VecDeque`. The value stands above one stream's full congestion
/// window ([`MAX_WINDOW_SIZE`] packets), so a healthy fast stream is never
/// refused.
pub const MAX_OUTBOX_PACKETS_PER_PEER: usize = 1024;

/// The number of bytes one remote addressee may keep reserved (see
/// [`MAX_OUTBOX_PACKETS_PER_PEER`]), which amounts to two windows in the
/// worst case for bytes.
pub const MAX_OUTBOX_BYTES_PER_PEER: usize = 2 * 1024 * 1024;

/// The number of packets one hosted destination may keep reserved across all of its
/// remote addressees.
pub const MAX_OUTBOX_PACKETS_PER_DESTINATION: usize = 4096;

/// The number of bytes one hosted destination may keep reserved across all of
/// its peers.
pub const MAX_OUTBOX_BYTES_PER_DESTINATION: usize = 8 * 1024 * 1024;

/// The number of packets that every hosted destination of a router may keep
/// reserved together, so that SAM, BOB and I2CP sessions cannot multiply the
/// per-destination ceiling by their count.
pub const MAX_OUTBOX_PACKETS_PER_ROUTER: usize = 16 * 1024;

/// The number of bytes that every hosted destination of a router may keep
/// reserved together.
pub const MAX_OUTBOX_BYTES_PER_ROUTER: usize = 32 * 1024 * 1024;

/// The number of packets one `drain_outbound` pass of a destination may hand to the
/// transport bridge.
///
/// The drain used to take the whole queue at once, so a blocked transport
/// turned the outbox into memory held by local groups and flush tasks that no
/// limit could see; a pass now takes only a bounded prefix, and the next 5 ms
/// tick continues where it stopped.
pub const MAX_DRAIN_PACKETS_PER_PASS: usize = 256;

/// The number of bytes one drain pass may hand over.
pub const MAX_DRAIN_BYTES_PER_PASS: usize = 256 * 1024;

/// The number of packets one drain pass may take for a single remote
/// addressee, so that a burst towards one peer cannot fill the whole pass and
/// starve the others.
pub const MAX_DRAIN_PACKETS_PER_PEER: usize = 64;

/// The number of bytes one drain pass may take for a single remote addressee.
pub const MAX_DRAIN_BYTES_PER_PEER: usize = 64 * 1024;

/// The bounded share of one drain pass that short control packets, namely SYN
/// packets and pure ACKs without payload, may take ahead of another stream's queued
/// data towards the same remote destination (A).
///
/// Only the head of a different stream's FIFO can be promoted, so a stream's
/// own packet order is never changed. The caps also guarantee that long
/// transfers keep receiving data in every pass: a flood of packets cannot
/// spend more than an eighth of the pass's packet budget, and a large SYN
/// cannot spend more than a thirty-second of its byte budget.
pub const MAX_PRIORITY_CONTROL_PACKETS_PER_PASS: usize = MAX_DRAIN_PACKETS_PER_PASS / 8;
pub const MAX_PRIORITY_CONTROL_BYTES_PER_PASS: usize = MAX_DRAIN_BYTES_PER_PASS / 32;

/// The number of bytes the application may queue in `send_buffer` before the
/// client-side pump stops reading from its socket.
///
/// `Stream::send` copies application data into `send_buffer` without any byte
/// feedback, so an uploading client used to grow our memory for as long as
/// the destination drained slowly, or not at all. A pump that waits for
/// [`Stream::write_notify`] once this mark is passed hands the backpressure
/// to TCP instead, overshooting by at most one read chunk.
pub const SEND_HIGH_WATERMARK: usize = 256 * 1024;

/// The initial congestion window, counted in packets, with which a stream
/// begins.
pub const INITIAL_WINDOW_SIZE: f32 = 10.0;

/// The smallest congestion window a stream may hold, in packets.
pub const MIN_WINDOW_SIZE: f32 = 3.0;

/// The largest congestion window a stream may grow to, in packets.
pub const MAX_WINDOW_SIZE: f32 = 512.0;

/// The upper bound, in packets, on how much the congestion window may grow
/// within one RTT.
pub const MAX_WINDOW_SIZE_INC_PER_RTT: f32 = 512.0;

/// The coefficient by which a previous window drop damps the next growth,
/// keeping the memory of the loss alive for a while.
pub const PREV_SPEED_KEEP_TIME_COEFF: f32 = 0.2;

/// The EWMA smoothing factor alpha used to estimate the RTT.
pub const RTT_EWMA_ALPHA: f64 = 0.1;

/// The EWMA smoothing factor alpha for the slow, low-pass RTT estimate.
pub const SLOWRTT_EWMA_ALPHA: f64 = 0.03;

/// The minimum retransmission timeout in milliseconds.
pub const MIN_RTO: i32 = 20;

/// The initial RTT estimate in milliseconds, set at 900.
///
/// It seeds `rtt`, `min_rtt` and `slow_rtt` together with the window-drop
/// thresholds until the first reliable sample arrives, while the first
/// retransmission timer is armed by [`INITIAL_SYN_RTO`] rather than by this
/// estimate.
pub const INITIAL_RTT: f64 = 900.0;

/// The RTO ceiling for a stream, in milliseconds.
///
/// Once a stream has real RTT samples, its RTO is capped back to this value on
/// every resend-timer fire, and a mid-stream window reset restores it; the
/// handshake timer uses [`INITIAL_SYN_RTO`] instead, until the first inbound packet
/// arrives.
pub const INITIAL_RTO: i32 = 9000;

/// The RTO, in milliseconds, that arms the SYN timer and the first resend
/// timer of a new stream.
///
/// The timer re-arms with this value, doubling on each retry as
/// [`MAX_RESEND_DELAY_MS`] describes, until the first inbound packet arrives.
/// On live paths a six-second SYN-ACK RTT once connected after three SYNs
/// under the earlier schedule, and a fast path never sent a second SYN; the
/// 2 s variant was rejected because it burns all four transmissions and
/// abandons anything above 8 s. With the backoff the same three retries now
/// cover a first answer up to about 21 s and abandon the lease at about 45 s,
/// so the reference connect window of 60 s is nearly reached without paying
/// ninety-nine seconds for every dead lease.
///
/// After the first inbound packet the measured RTO takes over, with
/// [`INITIAL_RTO`] remaining the ceiling, so established streams are
/// unchanged.
pub const INITIAL_SYN_RTO: i32 = 3000;

/// The start-up RTO with which a new stream begins (see
/// [`INITIAL_SYN_RTO`]).
///
/// It is read once per process, because the timer calls this on every ACK and
/// several times per stream tick, and `std::env::var` is a global-lock lookup
/// followed by a UTF-16 to UTF-8 allocation on Windows. A measurement run can
/// override the value through `I2P_STREAM_INITIAL_RTO_MS`, clamped to at least 1 s.
pub fn initial_syn_rto_ms() -> i32 {
    static RTO: std::sync::OnceLock<i32> = std::sync::OnceLock::new();
    *RTO.get_or_init(|| {
        parse_initial_rto_ms(std::env::var("I2P_STREAM_INITIAL_RTO_MS").ok().as_deref())
    })
}

/// Parses the `I2P_STREAM_INITIAL_RTO_MS` override: an absent or malformed
/// value falls back to [`INITIAL_SYN_RTO`], and anything below 1 s is
/// ignored, so that a measurement run cannot arm the SYN timer with an RTO
/// short enough to burn the resend budget in a few seconds.
fn parse_initial_rto_ms(raw: Option<&str>) -> i32 {
    raw.and_then(|v| v.parse::<i32>().ok())
        .filter(|v| *v >= 1000)
        .unwrap_or(INITIAL_SYN_RTO)
}

/// A diagnostic switch for measurement runs: with `I2P_STREAM_PACING=0` every
/// stream keeps `pacing_time` at zero, so a single stand can compare the normal
/// start-up ramp against an unpaced one, while an absent or different value leaves
/// pacing. It is read once per process, like [`initial_syn_rto_ms`], and is not a
/// configuration knob for deployments.
fn pacing_disabled() -> bool {
    static OFF: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *OFF.get_or_init(|| parse_pacing_disabled(std::env::var("I2P_STREAM_PACING").ok().as_deref()))
}

fn parse_pacing_disabled(raw: Option<&str>) -> bool {
    raw == Some("0")
}

/// The initial pacing time in microseconds, given by `INITIAL_RTT /
/// INITIAL_WINDOW`.
///
/// This is the reference start-up value, kept here for documentation: the stand
/// showed that deriving slots from the 900 ms RTT guess throttled the first eleven
/// packets of a new stream to one every 90 ms, so that 32 KiB took 1.25 s instead
/// of 0.30 s on a 100 ms RTT path, without any extra loss or resends. The start-up
/// phase now uses [`STARTUP_PACING_TIME`], and the measured formula takes over
/// after the first reliable RTT sample.
pub const INITIAL_PACING_TIME: u64 = 1000 * INITIAL_RTT as u64 / INITIAL_WINDOW_SIZE as u64;

/// The pacing used from stream creation until the first reliable RTT sample.
///
/// Zero is safe here because the start of a stream is already bounded by the
/// initial congestion window: the first flush sends the whole window unpaced, the
/// window does not grow before its packets are acknowledged (`is_win_dropped`), and
/// a retransmission is emitted by its own timer. The arrangement ends at the first
/// reliable sample, so congestion control after start-up is unchanged.
pub const STARTUP_PACING_TIME: u64 = 0;

/// The smallest effective packet limit that still leaves one payload byte for an
/// ordinary DATA packet.
///
/// `Stream::packet_limit` never falls below this value, so a peer that
/// advertises a degenerate `MAX_PACKET_SIZE` cannot wedge a stream into
/// forever-empty DATA packets; the signed handshake is larger than this and
/// is never shortened to fit.
pub const MIN_DATA_PACKET_SIZE: usize = MIN_HEADER_SIZE + 1;

/// The smallest peer-advertised `MAX_PACKET_SIZE` that we honour, set at 512 bytes.
///
/// A peer that advertises 1 byte once made every DATA packet carry a single
/// byte of payload, so that a 512-byte answer turned into 512 gzip-wrapped
/// I2NP messages in flight. The published conventions bound the value in two
/// ways: one ignores the option entirely, while the other clamps it from
/// below.
pub const MIN_PEER_MAX_PACKET_SIZE: usize = 512;

/// The number of live streams that one remote destination may hold towards us.
///
/// The reference implementation caps its per-peer stream table in the same
/// way, for without a cap a single authenticated peer could open connections
/// until the host ran out of memory.
pub const MAX_STREAMS_PER_PEER: usize = 64;

/// The total number of live streams that one local destination may host.
pub const MAX_STREAMS_PER_DESTINATION: usize = 512;

/// The idle timeout of a stream that has seen no traffic in either direction.
///
/// A peer that vanishes without a FIN or RST used to leave its stream and buffers
/// in the tables forever; the reference closes such streams after its
/// `MAX_RECEIVE_TIMEOUT` cycle. Ten minutes keeps long-lived tunnels carried by
/// keep-alive traffic alive while still reaping the abandoned ones.
pub const STREAM_IDLE_TIMEOUT_MS: u64 = 10 * 60 * 1000;

/// The number of bytes of out-of-order packets that one stream may hold.
///
/// `saved_packets` was bounded only by the congestion window, up to three
/// windows of `MAX_PACKET_SIZE` packets, so a peer that sent a far-future
/// sequence number could pin that much memory per stream.
pub const MAX_SAVED_PACKETS_BYTES: usize = 256 * 1024;

/// The number of unread payload bytes that one stream's `receive_queue` may
/// hold before advertising choke (`DELAY_CHOKING_3`).
///
/// Bounding only by packet count (`3 * max_window_size = 1 536` packets)
/// allowed a slow reader to pin ~2.7 MiB per stream (~175 MiB per peer across
/// `MAX_STREAMS_PER_PEER`). 1 MiB comfortably accommodates a full 512-packet
/// congestion window (~906 KiB at 1812 B MTU) without choking high-throughput
/// transfers while strictly capping worst-case per-stream memory.
pub const MAX_RECEIVE_QUEUE_BYTES: usize = 1024 * 1024;

/// The minimum ACK send timeout, in milliseconds.
pub const MIN_SEND_ACK_TIMEOUT: i32 = 2;

/// The SYN timeout in milliseconds, the time we wait for a SYN after its
/// follow-on packets.
pub const SYN_TIMEOUT: i32 = 200;

/// The greatest number of incoming streams that may wait unclaimed at once.
pub const MAX_PENDING_INCOMING_BACKLOG: usize = 1024;

/// The pending incoming timeout in seconds, after which an unclaimed incoming
/// stream is forgotten.
pub const PENDING_INCOMING_TIMEOUT: i32 = 10;

/// The maximum receive timeout in seconds.
pub const MAX_RECEIVE_TIMEOUT: i32 = 20;

/// How long a stream that has reached a terminal state (`Closed`, `Reset` or
/// `Terminated`) stays in the destination's tables while the application
/// still holds a handle, so that it may drain the last bytes it was sent.
pub const STREAM_TERMINAL_GRACE_MS: u64 = 10_000;

/// How long a terminal outgoing stream that never connected stays listed so
/// that [`StreamingDestination::take_connect_failures`] can book it. The
/// router polls on every tick, at most 50 ms apart, so the bound matters only
/// for contexts that never poll (SAM, BOB, SOCKS), which must not leak the
/// entry forever.
pub const CONNECT_FAILURE_RETENTION_MS: u64 = 60_000;

/// The maximum number of stream ids whose follow-on packets may be buffered
/// before their SYN arrives.
pub const MAX_SAVED_PACKET_STREAMS: usize = 64;

/// The maximum number of pre-SYN packets buffered for each stream id.
pub const MAX_SAVED_PACKETS_PER_STREAM: usize = 32;

/// The lifetime of a pre-SYN packet buffer, equal to `MAX_RECEIVE_TIMEOUT`
/// seconds.
pub const SAVED_PACKETS_TTL_MS: u64 = MAX_RECEIVE_TIMEOUT as u64 * 1000;

/// How long an accepted but unclaimed incoming stream waits in
/// `pending_incoming`, namely `PENDING_INCOMING_TIMEOUT` seconds.
pub const PENDING_INCOMING_TIMEOUT_MS: u64 = PENDING_INCOMING_TIMEOUT as u64 * 1000;

/// The number of payload bytes that all unclaimed incoming streams may hold
/// together.
///
/// [`MAX_PENDING_INCOMING_BACKLOG`] bounds the number of connections waiting for an
/// application, while this bounds what they pin in total. A peer may send data for
/// a stream that nobody has accepted yet, and without this cap a burst of SYNs
/// multiplied the per-stream receive queue by the backlog limit. The cap is
/// enforced oldest-first.
pub const MAX_PENDING_INCOMING_BYTES: usize = 256 * 1024;

/// The send interval in microseconds.
pub const SEND_INTERVAL: u64 = 5000;

/// The send interval variance in microseconds.
pub const SEND_INTERVAL_VARIANCE: u64 = 1000;

/// The interval in milliseconds at which an immediate ACK is requested.
pub const REQUEST_IMMEDIATE_ACK_INTERVAL: u64 = 7500;

/// The variance in milliseconds of the immediate-ACK request interval.
pub const REQUEST_IMMEDIATE_ACK_INTERVAL_VARIANCE: u64 = 3200;

/// The lowest advertised delay that the stricter reference convention treats as a
/// choke (`MIN_DELAY_CHOKE`).
///
/// One published convention compares against 60001, so the older value of
/// 60000 never chokes a peer that follows it; both conventions accept the
/// value chosen here, since one treats everything at or above 60000 as a
/// choke and the other everything at or above 60001.
pub const MIN_DELAY_CHOKE: u16 = 60001;

/// The advertised delay that marks the stream as choked, kept at
/// [`MIN_DELAY_CHOKE`] so that peers following either published convention
/// honour it.
pub const DELAY_CHOKING: u16 = MIN_DELAY_CHOKE;

/// The longest pause applied to new data after the peer chokes us.
///
/// The advertised delay counts how deep the peer's receive queue is, not how long
/// we may stay silent, and both published conventions keep the choke until a later
/// packet lifts it. A stream that stopped for the full 60 s could never see that
/// lift, because with nothing in flight there is nothing to be acknowledged; the
/// stream therefore pauses for a bounded probe window, sends a single packet, since
/// the choked window is [`MIN_WINDOW_SIZE`], and pauses again if the peer is still
/// choked.
pub const MAX_CHOKE_PAUSE_MS: u64 = 2_000;

/// The delay between `open()` and the empty `SYN` when the client writes
/// nothing.
///
/// A transparent bridge cannot wait for its client to speak, since a server-first
/// service stays silent until the stream exists, yet the client's first bytes
/// usually arrive within one scheduling round; holding the empty `SYN` for this
/// window lets an HTTP request or a TLS ClientHello ride inside it instead of
/// paying an extra round trip (the reference `connectDelay`).
pub const SYN_COALESCE_MS: u64 = 20;

/// The upper bound on the spacing, in data packets, of immediate-ACK
/// requests.
///
/// Every data packet that carries `DELAY_REQUESTED = 0` makes the peer answer at
/// once instead of after its 500 ms ACK delay, the default initial delay, but
/// asking on every packet doubles the ACK traffic; one request for every
/// `min(8, window/4)` packets keeps the ACK clock fresh without that cost.
pub const MAX_ACK_REQUEST_PACKETS: usize = 8;

/// The advertised delay of 61000 that peers following the newer convention
/// understand as a choke.
pub const DELAY_CHOKING_JAVA: u16 = 61000;

/// The advertised delay that reports a large receive gap on the peer
/// (`DELAY_CHOKING_2`).
pub const DELAY_CHOKING_2: u16 = 65535;

/// The advertised delay that reports a full receive queue on the peer
/// (`DELAY_CHOKING_3`).
pub const DELAY_CHOKING_3: u16 = 65534;

// The stream status values and the phases they name.

/// The connection state of a stream.
///
/// Its phases correspond to the published streaming schedulers: `New` and
/// `Connecting` to the preconnect and connecting schedulers, `Open` to the
/// connected bulk scheduler, `Closing` to the closing scheduler, `Closed`
/// to the closed scheduler, and `Reset` and `Terminated` to the dead
/// scheduler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamStatus {
    /// A new stream that has not yet sent a packet, the preconnect phase.
    New,
    /// An outgoing stream whose SYN has gone out and which awaits the first
    /// reply from the peer, the connecting phase. One reference marks the
    /// stream `Open` at the very emission of the SYN; the explicit state is
    /// kept here for scheduler parity and observability, with identical
    /// behaviour on the wire.
    Connecting,
    /// The stream is open and established, the connected bulk phase.
    Open,
    /// The stream was reset, an RST having arrived from the peer.
    Reset,
    /// The stream is closing: a CLOSE has been requested and the remaining
    /// data and the FIN are draining, the closing phase.
    Closing,
    /// The stream is closed, its FIN sent or received, though final ACKs are
    /// still processed, the closed phase.
    Closed,
    /// The stream is terminated and its resources are freed, the dead phase.
    Terminated,
}

impl StreamStatus {
    /// The terminal states, in which the stream exchanges no more packets and
    /// has only to be read out, if anything is left, and then reaped.
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            StreamStatus::Reset | StreamStatus::Closed | StreamStatus::Terminated
        )
    }
}

/// A snapshot of the metrics of one stream, taken through `Stream::metrics()`.
#[derive(Debug, Clone, Copy)]
pub struct StreamMetrics {
    /// The current status of the stream.
    pub status: StreamStatus,
    /// The stream id that we use when sending.
    pub send_stream_id: u32,
    /// The stream id on which we receive.
    pub recv_stream_id: u32,
    /// The number of payload bytes sent.
    pub num_sent_bytes: usize,
    /// The number of payload bytes received.
    pub num_received_bytes: usize,
    /// The number of data, SYN and FIN packets sent.
    pub num_sent_packets: u64,
    /// The number of quick ACK packets sent.
    pub num_sent_acks: u64,
    /// The number of packets received, duplicates included.
    pub num_received_packets: u64,
    /// The number of duplicate packets received, each a peer retransmission
    /// and so a proxy for loss.
    pub num_duplicate_packets: u64,
    /// The number of packets retransmitted, whether by timer or by NACK.
    pub num_resent_packets: u64,
    /// The number of congestion window drops, whether from NACK loss or from
    /// delay.
    pub num_window_drops: u64,
    /// The current congestion window size in packets.
    pub window_size: f32,
    /// The maximum congestion window size, in packets.
    pub max_window_size: f32,
    /// The smoothed RTT in milliseconds.
    pub rtt: f64,
    /// The minimum observed RTT in milliseconds.
    pub min_rtt: f64,
    /// The slow, low-pass RTT estimate in milliseconds.
    pub slow_rtt: f64,
    /// The fast, high-pass RTT estimate in milliseconds.
    pub fast_rtt: f64,
    /// The RTT jitter in milliseconds.
    pub jitter: f64,
    /// The current retransmission timeout in milliseconds.
    pub rto: i32,
    /// The number of outstanding resend attempts for the oldest
    /// unacknowledged packet.
    pub num_resend_attempts: i32,
    /// The number of unacknowledged packets currently in flight.
    pub num_sent_unacked: usize,
}

/// The outcome of one resend-timer run (`Stream::run_resend_timer`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResendOutcome {
    /// No packet was yet due for retransmission.
    Idle,
    /// The oldest unacknowledged packet was retransmitted on this run.
    Sent,
    /// The `max_num_resend_attempts` budget was reached without any ACK
    /// arriving.
    Exhausted,
}

// The send buffer and the bytes it holds for the stream.

/// A buffer of data waiting to be sent on a stream.
#[derive(Debug, Clone)]
pub struct SendBuffer {
    /// The data still to be sent.
    pub data: Vec<u8>,
    /// The number of bytes already sent from the start of the buffer.
    pub offset: usize,
    /// The timestamp in milliseconds at which the application handed these bytes
    /// over: the age of the oldest entry is the sign that the application has
    /// written while the network is stuck.
    pub queued_ms: u64,
}

impl SendBuffer {
    pub fn new(data: Vec<u8>) -> Self {
        Self {
            data,
            offset: 0,
            queued_ms: now_ms(),
        }
    }

    pub fn remaining(&self) -> &[u8] {
        &self.data[self.offset..]
    }

    pub fn remaining_len(&self) -> usize {
        self.data.len() - self.offset
    }

    pub fn advance(&mut self, n: usize) {
        self.offset += n;
    }

    pub fn is_consumed(&self) -> bool {
        self.offset >= self.data.len()
    }
}

// The queue of send buffers waiting their turn.

/// A queue of send buffers, kept in the order in which the application wrote
/// them.
#[derive(Debug, Default)]
pub struct SendBufferQueue {
    buffers: VecDeque<SendBuffer>,
    total_size: usize,
}

impl SendBufferQueue {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&mut self, buf: SendBuffer) {
        self.total_size += buf.data.len();
        self.buffers.push_back(buf);
    }

    /// Puts bytes back at the head of the queue.
    ///
    /// `send_buffer_flush` consumes payload into a packet before the outbox accepts
    /// it, so when the outbox refuses, those bytes have not been sent and must be
    /// neither lost nor counted as sent; requeueing them here is what turns a
    /// refused reservation into backpressure for the writer.
    pub fn push_front(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        self.total_size += data.len();
        self.buffers.push_front(SendBuffer::new(data.to_vec()));
    }

    /// The number of buffers waiting, kept for observability.
    pub fn len(&self) -> usize {
        self.buffers.len()
    }

    /// Copies up to `len` bytes from the head of the queue into `buf` and
    /// returns the number of bytes copied.
    pub fn get(&mut self, buf: &mut [u8]) -> usize {
        if self.total_size == 0 {
            return 0;
        }
        let mut offset = 0;
        let len = buf.len();
        if len >= self.total_size {
            // Every buffer fits, so the whole queue is drained at once.
            for b in &self.buffers {
                let rem = b.remaining();
                buf[offset..offset + rem.len()].copy_from_slice(rem);
                offset += rem.len();
            }
            self.buffers.clear();
            self.total_size = 0;
            return offset;
        }
        // Only part of the requested length is available, so the head buffer
        // is read in part.
        while !self.buffers.is_empty() && offset < len {
            let b = &mut self.buffers[0];
            let rem = b.remaining();
            let to_copy = cmp::min(rem.len(), len - offset);
            buf[offset..offset + to_copy].copy_from_slice(&rem[..to_copy]);
            offset += to_copy;
            b.advance(to_copy);
            if b.is_consumed() {
                self.buffers.pop_front();
            }
        }
        self.total_size -= offset;
        offset
    }

    /// Appends up to `cap` bytes from the head of the queue directly into `packet`,
    /// without the intermediate `vec![0u8; mtu]` slot that `get` would need, and
    /// returns the number of bytes appended.
    pub fn append_to_packet(&mut self, packet: &mut Packet, cap: usize) -> usize {
        let to_take = cmp::min(cap, self.total_size);
        if to_take == 0 {
            return 0;
        }
        packet.reserve(to_take);
        let mut copied = 0;
        while copied < to_take {
            let (n, consumed) = match self.buffers.front_mut() {
                Some(head) => {
                    let n = cmp::min(head.remaining_len(), to_take - copied);
                    packet.append_bytes(&head.remaining()[..n]);
                    head.advance(n);
                    (n, head.is_consumed())
                }
                None => break,
            };
            copied += n;
            if consumed {
                self.buffers.pop_front();
            }
        }
        self.total_size -= copied;
        copied
    }

    pub fn is_empty(&self) -> bool {
        self.buffers.is_empty()
    }

    pub fn size(&self) -> usize {
        self.total_size
    }

    /// The age in milliseconds of the bytes at the head of the queue, or `0`
    /// when the queue is empty.
    pub fn oldest_age_ms(&self, now: u64) -> u64 {
        match self.buffers.front() {
            Some(b) => now.saturating_sub(b.queued_ms),
            None => 0,
        }
    }

    pub fn clean_up(&mut self) {
        self.buffers.clear();
        self.total_size = 0;
    }
}

// The stream itself: its identity, its phases and the state it carries.

/// An I2P streaming connection.
///
/// It holds the state machine, the packet send and receive queues, window
/// control, RTT estimation and resend logic for a single stream, all the
/// small clocks and counters that one conversation needs to keep its
/// promises.
pub struct Stream {
    // Identity and addressing of the stream.
    /// The shared outbound packet queue, which the transport bridge drains.
    pub outbox: Outbox,
    /// The reservation ledger of the destination to which this stream belongs:
    /// every emit reserves a slot here, and the router releases it once the packet
    /// is delivered. It is `None` on stand-alone streams built in tests and client
    /// harnesses, which keep an unbounded outbox.
    pub outbox_ledger: Option<Arc<OutboxLedger>>,
    /// The remote destination key, 32 bytes long.
    pub remote_dest_key: Option<[u8; 32]>,
    /// Set once an outgoing stream that never learned its send id, having
    /// received no SYN-ACK, has ended, so that the router can attribute the
    /// failure to the lease that carried the SYNs and skip that lease on the
    /// next attempt.
    pub connect_failure_reported: bool,
    /// Set when the handshake ended because the peer or the network failed
    /// it: a `PACKET_FLAG_RESET` arrived while the stream was `Connecting`,
    /// or the SYN retransmission budget ran out. A local `abort()` or
    /// `close()` before the SYN-ACK does not set it, since the remote site
    /// must not be penalised for the local client hanging up.
    pub handshake_failed_by_network: bool,
    /// Set once an outgoing stream has learned its send id, the SYN-ACK
    /// having come back, so that the router clears the destination's
    /// connect-backoff streak exactly once for each successful connect.
    pub connect_success_reported: bool,
    /// Set when the stream wants a different remote lease, because a
    /// duplicate arrived or a packet had to be retransmitted; the flag is
    /// consumed once by [`StreamingDestination::take_remote_lease_changes`].
    pub remote_lease_change: bool,
    /// The receiver-side duplicate stall stage of Proposal 171: 0 is normal,
    /// 1 means a duplicate has been received, and 2 means an ACK has been
    /// emitted after that duplicate, so the next duplicate arms
    /// `SWITCH_OUTBOUND_TUNNEL`.
    dup_recv_stage: u8,
    /// The timestamp in milliseconds at which `SWITCH_OUTBOUND_TUNNEL` was
    /// last asserted on this connection, from which Proposal 171's ten-second
    /// rate limit is enforced.
    last_tunnel_switch_ms: u64,
    /// The earliest timestamp in milliseconds at which a pending
    /// `SWITCH_OUTBOUND_TUNNEL` flag may be stamped on the next outbound
    /// packet, once the uniform `[0, min(T/4, 2000 ms)]` jitter delay has
    /// elapsed.
    pending_tunnel_switch_due_ms: Option<u64>,

    // The stream identifiers carried on the wire.
    /// Our send stream id, which the remote side calls `recvStreamID`.
    pub send_stream_id: u32,
    /// Our receive stream id, which the remote side calls `sendStreamID`.
    pub recv_stream_id: u32,

    // Sequence numbers, kept in the order the stream has spoken.
    /// The next sequence number to be sent on this stream.
    pub sequence_number: u32,
    /// The sequence number of the last packet received from the peer.
    pub last_received_seqn: i32,
    /// The sequence number received before the last one, kept for duplicate
    /// detection.
    pub previous_received_seqn: i32,
    /// The last sequence number confirmed to the peer in an ACK, which the
    /// receive-side pacing clamp consults.
    pub last_confirmed_received_seqn: i32,

    // The stream's current status and lifecycle timestamps.
    pub status: StreamStatus,
    pub is_incoming: bool,
    /// The creation time in milliseconds, the reference point for the
    /// unclaimed-incoming timeout.
    pub created_at_ms: u64,
    /// The time at which the stream entered a terminal state (`Closed`,
    /// `Reset` or `Terminated`), and `0` while it is live; it starts the
    /// reaping grace window.
    pub closed_at_ms: u64,
    /// Set once the closing FIN has been emitted and now waits for its ACK.
    ///
    /// The close once jumped to `Closed` before the FIN was sent, so
    /// `scheduler_closed` never retransmitted it and a single lost FIN left the
    /// peer believing that the stream was still open; the stream now stays in
    /// `Closing` for as long as the FIN remains in `sent_packets`.
    pub fin_sent: bool,

    // The flags that record the stream's small persistent states.
    pub is_ack_send_scheduled: bool,
    pub is_nacked: bool,
    pub is_first_ack: bool,
    pub is_resend_needed: bool,
    pub is_first_rtt_sample: bool,
    pub is_send_time: bool,
    pub is_win_dropped: bool,
    /// Set while the stream is still in its start-up phase, with no reliable RTT
    /// sample yet, so that pacing is [`STARTUP_PACING_TIME`] rather than a value
    /// derived from the 900 ms RTT guess. The first-sample branch of
    /// `update_rtt_sample` clears it, and a mid-stream window reset never arms it
    /// again.
    pub startup_pacing: bool,
    pub is_choking2: bool,
    pub is_choking3: bool,
    pub is_client_choked: bool,
    pub is_client_choked2: bool,
    pub is_timeout_resend: bool,
    /// Set when we have asked the peer for an immediate ACK and an RTT sample
    /// is pending.
    pub is_immediate_ack_requested: bool,
    /// Set when the peer has asked us for an immediate ACK by sending
    /// `DELAY_REQUESTED = 0`.
    pub is_peer_immediate_ack_requested: bool,
    pub is_buffer_empty: bool,
    pub dont_sign: bool,

    // Signing keys and identities, which carry the stream-level
    // authentication.
    /// Our serialized IdentityEx, sent in the FROM option of SYN and SYN-ACK. It is
    /// shared with the destination, so adopting it is a refcount bump rather than a
    /// copy of about 391 bytes for every incoming packet.
    pub local_identity: Option<std::sync::Arc<[u8]>>,
    /// Our Ed25519 signing key for packet signatures, derived once from the
    /// destination's seed rather than anew for every signed packet.
    pub local_signing_key: Option<std::sync::Arc<i2p_core::ed25519_dalek::SigningKey>>,
    /// The peer's identity, as parsed from a FROM option.
    pub remote_identity: Option<i2p_core::IdentityEx>,
    /// Set by the bridge when the packet arrived through an authenticated
    /// ratchet session: an unsigned packet from an established session may be
    /// trusted, in keeping with the static-key check that binds the packet to
    /// its FROM identity.
    pub session_authenticated: bool,
    /// The maximum packet size advertised by the peer through the
    /// `MAX_PACKET_SIZE` option.
    pub remote_max_packet_size: usize,

    // The queues that hold packets and bytes between the wire and the
    // application.
    /// Packets received from the peer but not yet read by the application.
    pub receive_queue: VecDeque<Packet>,
    /// The unread payload bytes in `receive_queue`, maintained in O(1) time by
    /// every push, pop and partial read so that the backlog gauge need not walk the
    /// queue.
    pub receive_queue_bytes: usize,
    /// The time at which `receive_queue` last passed from empty to non-empty, from
    /// which the age of the oldest unread packet is taken.
    pub receive_queue_since_ms: u64,
    /// Out-of-order packets waiting for the gaps ahead of them to be filled,
    /// keyed by sequence number.
    ///
    /// A `BTreeMap` takes the place of a `BTreeSet<u32>` beside a parallel
    /// `Vec<Packet>`, since a hole filled out of order used to shift every later
    /// descriptor through `Vec::insert` and `Vec::remove(0)`, which is quadratic
    /// over a whole window. The map preserves the ordered iteration that the NACK
    /// list needs and offers O(log n) insertion and extraction.
    pub saved_packets: BTreeMap<u32, Packet>,
    /// The wire bytes held in [`Self::saved_packets`], bounded by
    /// [`MAX_SAVED_PACKETS_BYTES`].
    saved_packets_bytes: usize,
    /// The monotonic millisecond at which the last packet was received or sent,
    /// from which the idle timeout reaps streams that a vanished peer never closed.
    pub last_activity_ms: u64,
    /// Set when the peer has sent its FIN: no more payload will arrive, though our
    /// own data and FIN may still be draining, a half-close.
    pub peer_closed: bool,
    /// New data stays buffered until this instant after the peer has choked us, a
    /// pause bounded by [`MAX_CHOKE_PAUSE_MS`].
    choked_until_ms: u64,
    /// The instant until which `open()` defers the empty SYN so that the first
    /// client bytes can ride inside it ([`SYN_COALESCE_MS`]).
    syn_delay_until_ms: u64,
    /// The number of data packets sent since the last immediate-ACK request
    /// (`DELAY_REQUESTED = 0`).
    data_packets_since_ack_request: usize,
    /// Sent packets waiting for an ACK, in the order they were sent, each
    /// sequence number leading to its packet.
    ///
    /// One ordered map stands in place of a `BTreeSet<u32>` and a parallel
    /// `Vec<Packet>`: `process_ack` once located each acknowledged packet with a
    /// linear `position` scan and removed it with `Vec::remove`, shifting every
    /// later descriptor, which cost up to a quadratic number of moves per
    /// cumulative ACK over a full window. The map also keeps the oldest packet
    /// first, as the RTO timer needs it.
    pub sent_packets: BTreeMap<u32, Packet>,
    /// The NACKed packets waiting to be resent.
    pub nacked_packets: BTreeSet<u32>,

    // The send buffer, which holds application bytes until a packet can carry
    // them.
    pub send_buffer: SendBufferQueue,

    // The notifications that wake the application when the stream changes.
    /// Wakes the application reader when bytes land in `receive_queue` or the
    /// stream reaches a terminal status, so that the client pumps wait here rather
    /// than polling the queue every 20 ms.
    pub read_notify: Arc<tokio::sync::Notify>,
    /// Wakes the application writer when `send_buffer` has made room, so that
    /// a pump paused on [`SEND_HIGH_WATERMARK`] resumes as soon as the
    /// network takes the queued bytes.
    pub write_notify: Arc<tokio::sync::Notify>,
    /// Wakes a protocol bridge that waits on the stream's status rather than on its
    /// bytes: SAM `STREAM CONNECT` reports success only after the SYN-ACK, and so
    /// must learn of the step from `Connecting` to `Open` and of a terminal
    /// transition without polling `tick()`. It fires on every status change, and
    /// since `notify_waiters` stores no permit, a waiter has to register with
    /// `.enable()` before it checks the status.
    pub status_notify: Arc<tokio::sync::Notify>,
    /// Wakes the router's outbound flush loop when this stream queues a
    /// packet; it is `None` on endpoints that the loop does not drive, such
    /// as stand-alone tests and clients.
    pub outbox_notify: Option<Arc<tokio::sync::Notify>>,

    // Timing and RTT state, the clocks by which retransmission is judged.
    pub rtt: f64,
    pub min_rtt: f64,
    pub slow_rtt: f64,
    pub fast_rtt: f64,
    pub window_size: f32,
    pub max_window_size: f32,
    pub last_window_drop_size: f32,
    pub window_drop_target_size: f32,
    pub window_inc_counter: i32,
    pub rto: i32,
    pub ack_delay: i32,
    pub prev_rtt_sample: i32,
    pub jitter: f64,
    pub jitter_accum: f64,
    pub jitter_div: u32,
    pub min_pacing_time: u64,
    pub pacing_time: u64,
    pub pacing_time_rem: u64,
    pub last_send_time: u64,
    pub last_ack_receive_time: u64,
    pub ack_receive_interval: u64,
    pub last_window_inc_time: u64,
    pub last_ack_request_time: u64,
    pub last_ack_send_time: u64,
    /// The deadline in milliseconds of the scheduled quick ACK set by
    /// `schedule_ack`.
    pub scheduled_ack_at: u64,
    pub packet_ack_interval: u64,
    pub packet_ack_interval_rem: u64,

    // Resend state and the timers that govern retransmission.
    pub max_num_resend_attempts: i32,
    pub num_resend_attempts: i32,
    pub num_packets_to_send: i32,
    /// The time at which the handshake's SYN was last requeued because the
    /// transport could not deliver it, the remote lease set still being looked up,
    /// or `0` when the emitted packet was handed to the transport. While it is set,
    /// the resend timer neither retransmits nor spends [`MAX_SYN_RESENDS`], since
    /// nothing has reached the network yet and duplicates would only queue up for a
    /// lease set that has not arrived.
    pub syn_requeued_since_ms: u64,
    /// The same freeze for an established stream whose packets came back through
    /// the requeue path; while it is set, the resend timer stays idle, because
    /// retransmitting would only add duplicates to a queue that is already blocked
    /// locally.
    pub outbox_requeued_since_ms: u64,
    /// The slow-start threshold: below it the window grows by the
    /// acknowledged count on each ACK, and above it by the damped growth
    /// formula. An RTO fire lowers it to half the window through
    /// `ssthresh = max(cwnd / 2, 2)`.
    pub ssthresh: f32,
    /// Set when the SYN has been retransmitted at least once: no RTT sample can be
    /// taken from it any more, so the first data RTO starts conservatively at
    /// [`INITIAL_RTO`] instead of being derived from a guessed sample.
    pub syn_resent: bool,

    // Statistics, the quiet ledger of what the stream has sent and seen.
    pub num_sent_bytes: usize,
    pub num_received_bytes: usize,
    /// The number of data, SYN and FIN packets emitted.
    pub num_sent_packets: u64,
    /// The number of quick ACK packets emitted.
    pub num_sent_acks: u64,
    /// The number of packets received, duplicates included.
    pub num_received_packets: u64,
    /// The number of duplicate packets received, which means the peer resent
    /// because our ACK or its data did not survive the tunnels, a direct
    /// proxy for loss.
    pub num_duplicate_packets: u64,
    /// The number of packets retransmitted, whether by timer or by NACK.
    pub num_resent_packets: u64,
    /// The number of congestion window drops, whether loss-based or
    /// delay-based.
    pub num_window_drops: u64,
    pub port: u16,
    pub mtu: usize,
}

/// Derives the packet-signing key from the destination's private seed,
/// returning `None` when the seed is not a 32-byte Ed25519 seed.
fn signing_key_from_seed(seed: &[u8]) -> Option<i2p_core::ed25519_dalek::SigningKey> {
    let seed: [u8; 32] = seed.try_into().ok()?;
    Some(i2p_core::ed25519_dalek::SigningKey::from_bytes(&seed))
}

impl Stream {
    /// Creates a new outgoing stream towards `remote_dest`, given as a
    /// destination hash.
    pub fn new_outgoing(outbox: Outbox, remote_dest: [u8; 32], port: u16) -> Self {
        let recv_id = rand::random::<u32>();
        let mut s = Self::new_base(outbox, port);
        s.recv_stream_id = recv_id;
        s.remote_dest_key = Some(remote_dest);
        s
    }

    /// Creates a new incoming stream whose send id will be adopted from the
    /// receive field of the SYN packet, as the protocol's packet handling
    /// prescribes.
    pub fn new_incoming(outbox: Outbox) -> Self {
        let recv_id = rand::random::<u32>();
        let mut s = Self::new_base(outbox, 0);
        s.recv_stream_id = recv_id;
        s.is_incoming = true;
        s
    }

    /// Adopts this destination's identity for packet signing: the FROM option
    /// on SYN and SYN-ACK packets, and the signatures on SYN, SYN-ACK and FIN
    /// packets.
    pub fn set_local_identity(&mut self, identity: Vec<u8>, signing_key_seed: Vec<u8>) {
        self.adopt_identity(
            std::sync::Arc::from(identity),
            signing_key_from_seed(&signing_key_seed).map(std::sync::Arc::new),
        );
    }

    /// Adopts an identity and signing key that are already parsed, since the
    /// destination computes both once and every stream of it shares them.
    fn adopt_identity(
        &mut self,
        identity: std::sync::Arc<[u8]>,
        signing_key: Option<std::sync::Arc<i2p_core::ed25519_dalek::SigningKey>>,
    ) {
        self.local_identity = Some(identity);
        self.local_signing_key = signing_key;
    }

    /// Sets the stream MTU, the full packet size with the header included.
    ///
    /// The router's streams ride inside ECIES ratchet garlic messages, so
    /// they use [`crate::STREAMING_MTU_RATCHETS`] rather than the plain 1730.
    /// The payload budget is computed from the header actually emitted, SYN
    /// options included, and capped by the peer's advertised maximum, so
    /// raising the MTU cannot produce a packet above either limit.
    ///
    /// The floor is [`MIN_DATA_PACKET_SIZE`] rather than the bare header size,
    /// because an MTU that leaves no payload room would stall every send forever.
    pub fn set_mtu(&mut self, mtu: usize) {
        self.mtu = mtu.clamp(MIN_DATA_PACKET_SIZE, MAX_PACKET_SIZE);
    }

    /// The MTU at which this stream actually transmits: our endpoint MTU tightened
    /// to the peer's advertised `MAX_PACKET_SIZE`, shows in the console's MTU
    /// panel.
    pub fn effective_mtu(&self) -> usize {
        self.packet_limit()
    }

    /// The packet size limit for emitted packets: our MTU, tightened to the
    /// peer's advertised `MAX_PACKET_SIZE` when it sent one, and never above
    /// the protocol's absolute maximum; the reference convention keeps the
    /// peer's value and bounds every send by it.
    ///
    /// The lower clamp is the peer's floor, [`MIN_PEER_MAX_PACKET_SIZE`]: a peer
    /// that advertises a degenerate `MAX_PACKET_SIZE` of 1 to 511 bytes once made
    /// every DATA packet carry a single byte, turning a 512-byte answer into 512
    /// gzip-wrapped I2NP messages in flight. The floor never exceeds our own MTU,
    /// and the signature of a signed SYN is never trimmed to fit such a value,
    /// since an unusable advertisement must not weaken the handshake.
    fn packet_limit(&self) -> usize {
        let limit = match self.remote_max_packet_size {
            0 => self.mtu,
            peer => self.mtu.min(peer),
        };
        limit.clamp(
            MIN_PEER_MAX_PACKET_SIZE.min(self.mtu.max(MIN_DATA_PACKET_SIZE)),
            MAX_PACKET_SIZE,
        )
    }

    /// Our Ed25519 signing key, when one has been configured.
    fn signing_key(&self) -> Option<std::sync::Arc<i2p_core::ed25519_dalek::SigningKey>> {
        self.local_signing_key.clone()
    }

    fn new_base(outbox: Outbox, port: u16) -> Self {
        Self {
            outbox,
            outbox_ledger: None,
            remote_dest_key: None,
            connect_failure_reported: false,
            handshake_failed_by_network: false,
            connect_success_reported: false,
            remote_lease_change: false,
            dup_recv_stage: 0,
            last_tunnel_switch_ms: 0,
            pending_tunnel_switch_due_ms: None,
            send_stream_id: 0,
            recv_stream_id: 0,
            sequence_number: 0,
            last_received_seqn: -1,
            previous_received_seqn: -1,
            last_confirmed_received_seqn: 0,
            status: StreamStatus::New,
            fin_sent: false,
            is_incoming: false,
            created_at_ms: now_ms(),
            closed_at_ms: 0,
            is_ack_send_scheduled: false,
            is_nacked: false,
            is_first_ack: false,
            is_resend_needed: false,
            is_first_rtt_sample: false,
            is_send_time: true,
            is_win_dropped: true,
            startup_pacing: true,
            is_choking2: false,
            is_choking3: false,
            is_client_choked: false,
            is_client_choked2: false,
            is_timeout_resend: false,
            is_immediate_ack_requested: false,
            is_peer_immediate_ack_requested: false,
            is_buffer_empty: false,
            dont_sign: false,
            local_identity: None,
            local_signing_key: None,
            remote_identity: None,
            session_authenticated: false,
            remote_max_packet_size: 0,
            receive_queue: VecDeque::new(),
            receive_queue_bytes: 0,
            receive_queue_since_ms: 0,
            saved_packets: BTreeMap::new(),
            saved_packets_bytes: 0,
            last_activity_ms: now_ms(),
            peer_closed: false,
            choked_until_ms: 0,
            syn_delay_until_ms: 0,
            data_packets_since_ack_request: 0,
            sent_packets: BTreeMap::new(),
            nacked_packets: BTreeSet::new(),
            send_buffer: SendBufferQueue::new(),
            read_notify: Arc::new(tokio::sync::Notify::new()),
            write_notify: Arc::new(tokio::sync::Notify::new()),
            status_notify: Arc::new(tokio::sync::Notify::new()),
            outbox_notify: None,
            rtt: INITIAL_RTT,
            min_rtt: INITIAL_RTT,
            slow_rtt: INITIAL_RTT,
            fast_rtt: INITIAL_RTT,
            window_size: INITIAL_WINDOW_SIZE,
            max_window_size: MAX_WINDOW_SIZE,
            last_window_drop_size: 0.0,
            window_drop_target_size: 0.0,
            window_inc_counter: 0,
            rto: initial_syn_rto_ms(),
            ack_delay: 100, // The default acknowledgement delay, until measurements refine it.
            prev_rtt_sample: INITIAL_RTT as i32,
            jitter: 0.0,
            jitter_accum: 0.0,
            jitter_div: 1,
            min_pacing_time: 0,
            pacing_time: if pacing_disabled() {
                0
            } else {
                STARTUP_PACING_TIME
            },
            pacing_time_rem: 0,
            last_send_time: 0,
            last_ack_receive_time: 0,
            ack_receive_interval: 100,
            last_window_inc_time: 0,
            last_ack_request_time: 0,
            last_ack_send_time: 0,
            scheduled_ack_at: 0,
            packet_ack_interval: 1,
            packet_ack_interval_rem: 0,
            max_num_resend_attempts: MAX_NUM_RESEND_ATTEMPTS,
            num_resend_attempts: 0,
            num_packets_to_send: 0,
            syn_requeued_since_ms: 0,
            outbox_requeued_since_ms: 0,
            ssthresh: MAX_WINDOW_SIZE,
            syn_resent: false,
            num_sent_bytes: 0,
            num_received_bytes: 0,
            num_sent_packets: 0,
            num_sent_acks: 0,
            num_received_packets: 0,
            num_duplicate_packets: 0,
            num_resent_packets: 0,
            num_window_drops: 0,
            port,
            mtu: STREAMING_MTU,
        }
    }

    /// Moves to `status`, timestamping the first entry into a terminal state
    /// so that [`StreamingDestination`] knows when the reaping grace window
    /// began.
    pub fn set_status(&mut self, status: StreamStatus) {
        if self.status == status {
            return;
        }
        // The step from `Connecting` to `Open` on an outgoing stream marks the
        // SYN-ACK, the handshake leg of time to first byte. Incoming streams are
        // created already open and never pass through here.
        if status == StreamStatus::Open
            && self.status == StreamStatus::Connecting
            && self.send_stream_id != 0
        {
            if let Some(_g) =
                i2p_metrics::diag::DiagWriteGuard::try_enter(i2p_metrics::DiagGroup::Streaming)
            {
                let now = now_ms();
                let handshake_ms = now.saturating_sub(self.created_at_ms);
                i2p_metrics::METRICS.stream_syn.note_ms(handshake_ms);
                i2p_metrics::METRICS
                    .stream_syn_hist
                    .note_ms(handshake_ms);
            }
        }
        self.status = status;
        if status.is_terminal() && self.closed_at_ms == 0 {
            self.closed_at_ms = now_ms();
        }
        // Every transition, `Open` and `Closing` included, wakes the waiters that
        // follow the status itself, such as a SAM `STREAM CONNECT` parked here
        // until a SYN-ACK or a RESET arrives.
        self.status_notify.notify_waiters();
        if status.is_terminal() {
            // A pump waiting for readable bytes must learn that none will ever
            // arrive, and one paused at the send watermark that the queued data is
            // gone.
            self.read_notify.notify_one();
            self.write_notify.notify_one();
        }
    }

    // Packet handling, where the wire's bytes become state.

    /// Reports whether the destination-hash NACK guess in the first packet
    /// matches our own identity: the very first packet's eight NACKs carry
    /// the peer's guess of our destination hash, and on a mismatch the packet
    /// was misrouted and is dropped before we adopt its stream id. The answer
    /// is `true` when the packet carries no guess or when our identity is not
    /// configured.
    fn syn_destination_matches(&self, packet: &Packet) -> bool {
        if self.remote_identity.is_some()
            || packet.nack_count() as usize != SYN_DESTINATION_HASH_WORDS
        {
            return true;
        }
        let Some(own) = self
            .local_identity
            .as_ref()
            .and_then(|id| i2p_core::IdentityEx::from_bytes(id))
            .map(|id| *id.ident_hash())
        else {
            return true;
        };
        let guessed: Vec<u8> = packet
            .nacks()
            .iter()
            .flat_map(|n| n.to_be_bytes())
            .collect();
        guessed.len() >= 32 && guessed[..32] == own
    }

    /// Handles one incoming packet, folding it into the stream's state.
    pub fn handle_next_packet(&mut self, packet: Packet) {
        if self.status == StreamStatus::Terminated {
            return;
        }

        self.num_received_packets += 1;
        self.num_received_bytes += packet.payload_len();
        self.last_activity_ms = now_ms();

        // When our sendStreamID is not yet known, it is learned from the
        // packet.
        if self.send_stream_id == 0 {
            if !self.syn_destination_matches(&packet) {
                debug!(
                    sid = packet.recv_stream_id(),
                    "Streaming: destination mismatch on first packet; dropped"
                );
                return;
            }
            self.send_stream_id = packet.recv_stream_id();
        }

        // An ACK is processed only when the packet is not marked NO_ACK.
        if !packet.is_no_ack() {
            self.process_ack(&packet);
        }

        let received_seqn = packet.seqn() as i32;

        // After data has arrived, a sequence number of zero marks a plain ACK.
        if received_seqn == 0 && self.last_received_seqn >= 0 {
            let flags = packet.flags();
            if flags != 0 && !self.process_options(flags, &packet) {
                // An option block that cannot be verified, whether through a
                // FROM mismatch or a bad signature on a RESET or FIN, must not
                // be acted upon here either; the old shortcut dropped the
                // verdict and left the stream open.
                self.set_status(StreamStatus::Terminated);
                return;
            }
            if flags & PACKET_FLAG_RESET != 0 {
                // Resets from the reference peer always carry `seq == 0`, and the
                // reset is handled before any sequence check, so the plain-ACK
                // shortcut above once swallowed every reset after the first data
                // packet and left the stream `Open` forever.
                if self.status == StreamStatus::Connecting {
                    self.handshake_failed_by_network = true;
                }
                info!(
                    sid = self.send_stream_id,
                    "Streaming: reset flag received in a seq-0 packet"
                );
                self.set_status(StreamStatus::Reset);
                self.close();
                return;
            }
            if flags & PACKET_FLAG_SYNCHRONIZE != 0 && !self.is_ack_send_scheduled {
                // A repeated SYN-ACK on an established stream means that the peer
                // did not see our first ACK, or has retransmitted its SYN-ACK;
                // acknowledging it at once rather than waiting for the ACK timer
                // keeps the peer's SYN timer from firing on until it resets the
                // stream.
                self.send_quick_ack();
            }
            if flags == 0 {
                debug!("Streaming: Plain ACK received");
                if self.is_immediate_ack_requested {
                    let now = now_ms();
                    if self.is_first_rtt_sample {
                        self.rtt = (now - self.last_send_time) as f64;
                        self.is_first_rtt_sample = false;
                    } else {
                        self.rtt = (self.rtt + (now - self.last_send_time) as f64) / 2.0;
                    }
                    self.is_immediate_ack_requested = false;
                }
            }
            // A plain ACK that carries `DELAY_REQUESTED = 0` asks for an
            // immediate reply.
            if self.is_peer_immediate_ack_requested {
                self.is_peer_immediate_ack_requested = false;
                self.send_quick_ack();
            }
            return;
        }

        debug!(
            "Streaming: Received seqn={} on sSID={}",
            received_seqn, self.send_stream_id
        );

        // The receive queue is checked for both packet-count and byte overflow
        // before another data packet is accepted (zero-payload control packets
        // such as CLOSE still pass so the peer can finish gracefully).
        let byte_overflow = packet.payload_len() > 0
            && self
                .receive_queue_bytes
                .saturating_add(packet.payload_len())
                > MAX_RECEIVE_QUEUE_BYTES;
        if self.receive_queue.len() > self.max_window_size as usize * 3 || byte_overflow {
            debug!(
                items = self.receive_queue.len(),
                bytes = self.receive_queue_bytes,
                "Streaming: ReceiveQueue is full, choking peer and dropping packet"
            );
            self.is_choking3 = true;
            if !self.is_ack_send_scheduled {
                self.send_quick_ack();
                let ack_timeout = self.ack_timeout_ms();
                self.schedule_ack(ack_timeout);
            }
            return;
        }

        if received_seqn as i64 == self.last_received_seqn as i64 + 1 {
            // The packet arrived in order and can be delivered at once.
            let is_syn = packet.is_syn();
            self.process_packet(packet);
            if self.status == StreamStatus::Terminated {
                return;
            }

            // Saved packets that have now become ordered are delivered in turn; the
            // next expected number is widened to `i64`, since at `i32::MAX` the
            // signed `+ 1` panicked in a debug build.
            self.dup_recv_stage = 0;
            loop {
                let next_seqn = self.last_received_seqn as i64 + 1;
                let Some((&saved_seq, _)) = self.saved_packets.first_key_value() else {
                    break;
                };
                if saved_seq as i64 != next_seqn {
                    break;
                }
                let Some(saved) = self.saved_packets.remove(&saved_seq) else {
                    break;
                };
                self.saved_packets_bytes = self
                    .saved_packets_bytes
                    .saturating_sub(saved.len);
                self.process_packet(saved);
                if self.status == StreamStatus::Terminated {
                    return;
                }
            }

            // Established streams, and those already tearing down, ACK the
            // incoming data; a half-closed stream keeps acknowledging the
            // peer until the peer closes as well.
            if matches!(
                self.status,
                StreamStatus::Open | StreamStatus::Closing | StreamStatus::Closed
            ) {
                if is_syn && self.status == StreamStatus::Open {
                    // With the SYN-ACK received on an outgoing stream, our
                    // send id is known at last, and any queued data can go
                    // out.
                    self.send_buffer_flush();
                }
                if !self.is_ack_send_scheduled {
                    let ack_timeout = self.ack_timeout_ms();
                    self.schedule_ack(ack_timeout);
                }
            } else if is_syn {
                // The incoming connection answers with its own SYN.
                self.send_buffer_flush();
            }
        } else if received_seqn <= self.last_received_seqn {
            // The packet repeats a sequence number already seen, so it is a
            // duplicate.
            self.num_duplicate_packets += 1;
            debug!(
                "Streaming: Duplicate message {} on sSID={}",
                received_seqn, self.send_stream_id
            );
            // This is the receiver trigger of Proposal 171: first a duplicate
            // arrives, then at least one ACK is emitted, and then the remote
            // retransmits again.
            if self.dup_recv_stage == 0 {
                self.dup_recv_stage = 1;
            } else if self.dup_recv_stage >= 2 {
                self.schedule_outbound_tunnel_switch(now_ms());
                self.dup_recv_stage = 0;
            }
            if received_seqn <= self.previous_received_seqn
                || received_seqn == self.last_received_seqn
            {
                // A duplicate asks for a tunnel and lease change.
                self.update_current_remote_lease();
            }
            self.previous_received_seqn = received_seqn;
            if !self.is_ack_send_scheduled {
                self.send_quick_ack();
                let ack_timeout = self.ack_timeout_ms();
                self.schedule_ack(ack_timeout);
            }
        } else {
            // The packet is out of order, with a gap detected; the distance is
            // computed in `i64`, because a packet with `seqn = 0x7FFF_FFFF` on a
            // `Connecting` stream once made the signed subtraction overflow and
            // panicked the inbound worker in a debug build.
            let gap = received_seqn as i64 - self.last_received_seqn as i64;
            debug!(
                "Streaming: Missing messages on sSID={}: from {} to {}",
                self.send_stream_id,
                self.last_received_seqn as i64 + 1,
                received_seqn as i64 - 1
            );

            // A gap of three windows chokes, as does a gap of 256 or more
            // when no packets are saved, since keeping the packet would gain
            // nothing; otherwise it is saved for a later retransmit.
            if gap >= self.max_window_size as i64 * 3
                || (self.saved_packets.is_empty() && gap >= 256)
            {
                self.is_choking2 = true;
            } else {
                // The packet is saved until the missing packets arrive.
                self.save_packet(packet);
            }

            if self.last_received_seqn >= 0 {
                if !self.is_ack_send_scheduled {
                    self.send_quick_ack();
                    let ack_timeout = self.ack_timeout_ms();
                    self.schedule_ack(ack_timeout);
                }
            } else {
                // The follow-on packet waits for the SYN to arrive.
                self.schedule_ack(SYN_TIMEOUT);
            }
        }
    }

    fn save_packet(&mut self, packet: Packet) {
        let seqn = packet.seqn();
        if self.saved_packets.contains_key(&seqn) {
            return;
        }
        // Out-of-order payload is memory that an unreachable peer can hold against
        // us: the old bound was only the three-window choking threshold, megabytes
        // per stream at `MAX_PACKET_SIZE`. Past the byte cap the packet is dropped
        // and the stream advertises a choke, just as it does under the gap rule
        // above.
        if self.saved_packets_bytes.saturating_add(packet.len) > MAX_SAVED_PACKETS_BYTES {
            debug!(
                seqn,
                held = self.saved_packets_bytes,
                "Streaming: out-of-order buffer full, packet dropped"
            );
            self.is_choking2 = true;
            return;
        }
        self.saved_packets_bytes += packet.len;
        // The map keeps the packets ordered by `seqn`, as the delivery loop and the
        // NACK list require; a `Vec` kept in arrival order once silently
        // substituted one saved packet for another.
        self.saved_packets.insert(seqn, packet);
    }

    fn process_packet(&mut self, packet: Packet) {
        let received_seqn = packet.seqn() as i32;
        let flags = packet.flags();
        // The transition below, in which any reply establishes the stream,
        // runs before the RESET branch, so the state before this packet
        // decides whether the reset ended a handshake, a network failure to
        // book, or an established session.
        let was_connecting = self.status == StreamStatus::Connecting;

        debug!(
            "Streaming: Process seqn={}, flags={:#x}",
            received_seqn, flags
        );

        if !self.process_options(flags, &packet) {
            self.set_status(StreamStatus::Terminated);
            return;
        }

        if packet.payload_len() > 0 {
            if self.receive_queue.is_empty() {
                self.receive_queue_since_ms = now_ms();
            }
            self.receive_queue_bytes += packet.payload_len();
            self.receive_queue.push_back(packet);
            self.read_notify.notify_one();
        }

        self.last_received_seqn = received_seqn;

        // Any packet from the peer that is processed successfully establishes
        // an outgoing stream still in `Connecting`, whether it is the SYN-ACK
        // or the first data packet, completing the step from the connecting
        // scheduler to the connected bulk scheduler; the reference marks
        // outgoing streams `Open` at SYN emission, and our explicit state is
        // equivalent on the wire.
        if self.status == StreamStatus::Connecting {
            debug!(
                "Streaming: stream established sSID={}, rSID={}",
                self.send_stream_id, self.recv_stream_id
            );
            self.set_status(StreamStatus::Open);
        }

        if flags & PACKET_FLAG_RESET != 0 {
            if was_connecting {
                // The peer, or the network on its behalf, has refused the
                // handshake, which is a real connect failure unlike a local
                // abort or close before the SYN-ACK.
                self.handshake_failed_by_network = true;
            }
            info!(
                "Streaming: closing stream sSID={}, rSID={}: reset flag received in packet #{}",
                self.send_stream_id, self.recv_stream_id, received_seqn
            );
            self.set_status(StreamStatus::Reset);
            self.close();
        } else if flags & PACKET_FLAG_CLOSE != 0 {
            // The peer has sent its FIN, closing its direction while ours remains
            // open. The old code answered with a FIN and jumped to `Closed` at
            // once, dropping the stream out of every scheduler that sends or
            // retransmits, so data the application had already written and packets
            // the peer had not acknowledged yet were lost. The stream half-closes
            // instead, keeps draining its own side, and lets `check_close_complete`
            // emit our FIN once everything is acknowledged.
            self.peer_closed = true;
            self.read_notify.notify_one();
            if self.status != StreamStatus::Closed && self.status != StreamStatus::Reset {
                if self.send_buffer.is_empty() && self.sent_packets.is_empty() {
                    // Nothing of ours remains to be sent, so the FIN is
                    // answered at once.
                    self.send_close();
                    self.set_status(StreamStatus::Closed);
                } else {
                    self.set_status(StreamStatus::Closing);
                    self.check_close_complete();
                }
            }
            debug!(
                "Streaming: stream closed by peer sSID={}, rSID={}",
                self.send_stream_id, self.recv_stream_id
            );
        }

        // A `DELAY_REQUESTED = 0` option asks for an immediate ACK, which is
        // sent now that this packet has been fully accounted for.
        if self.is_peer_immediate_ack_requested {
            self.is_peer_immediate_ack_requested = false;
            self.send_quick_ack();
        }
    }

    fn process_options(&mut self, flags: u16, packet: &Packet) -> bool {
        let options = packet.options();
        let option_size = packet.options_size() as usize;

        if option_size > packet.len {
            warn!("Streaming: Invalid option size {}, discarded", option_size);
            return false;
        }

        if flags == 0 {
            return true;
        }

        let mut opt_offset = 0;

        // The nested guard follows the reference option parser, in which the
        // flag check encloses the bounds check, and is kept nested to
        // preserve that order of checks.
        #[allow(clippy::collapsible_if)]
        if flags & PACKET_FLAG_DELAY_REQUESTED != 0 {
            if opt_offset + 2 <= options.len() {
                let delay_requested =
                    u16::from_be_bytes([options[opt_offset], options[opt_offset + 1]]);
                opt_offset += 2;

                if delay_requested == 0 {
                    // The peer wants an immediate ACK, which is sent right after
                    // this packet has been fully processed. A SYN or SYN-ACK is
                    // answered by the handshake reply itself, and the very first
                    // packet even carries NO_ACK, so the request applies only to
                    // data and ACK packets.
                    if flags & PACKET_FLAG_SYNCHRONIZE == 0 {
                        self.is_peer_immediate_ack_requested = true;
                    }
                } else if !self.is_ack_send_scheduled {
                    if (delay_requested as i32) < self.rtt as i32 {
                        self.schedule_ack(delay_requested as i32);
                    }
                    // The choking delays are handled here: 65534 means the peer's
                    // receive queue is full, the choking3 signal that resets our
                    // window; 65535 means a large receive gap on the peer, the
                    // choking2 signal; 61000 marks a peer of the newer convention;
                    // and any other value at or above `MIN_DELAY_CHOKE` is a
                    // generic choke. Since the newer convention compares at 60001,
                    // the older 60000 is not a choke for it.
                    if delay_requested >= MIN_DELAY_CHOKE {
                        self.choked_until_ms = now_ms().saturating_add(MAX_CHOKE_PAUSE_MS);
                        if delay_requested == DELAY_CHOKING_3 {
                            // With the peer's receive queue full, the stream
                            // backs off entirely, dropping to the minimum
                            // window from scratch.
                            self.num_resend_attempts = 0;
                            self.window_drop_target_size = MIN_WINDOW_SIZE;
                            self.is_client_choked = true;
                            self.reset_window_size();
                        } else if delay_requested == DELAY_CHOKING_2 {
                            // The peer reports a large gap in its incoming
                            // stream.
                            self.is_client_choked2 = true;
                        } else if !self.is_client_choked {
                            debug!("Streaming: Client choked, set min. window size");
                            if delay_requested == DELAY_CHOKING_JAVA {
                                // The 61000 advertisement reveals a peer of the
                                // newer convention.
                                self.max_window_size = 64.0;
                            }
                            self.window_drop_target_size = MIN_WINDOW_SIZE;
                            self.last_window_drop_size = 0.0;
                            self.window_inc_counter = 0;
                            self.is_client_choked = true;
                            self.is_win_dropped = false;
                            self.is_first_rtt_sample = true;
                            self.update_pacing_time();
                        }
                    }
                }
            }
        }

        // The FROM identity is trusted only when it belongs to the sender that
        // the transport has already authenticated: the ratchet session's
        // remote static key resolves to `remote_dest_key`, so any other hash
        // is a spoofed FROM and is dropped, and the lease-set static key must
        // match the destination. Nor may a packet replace an identity that
        // has already been established for the stream.
        let mut from_authenticated = false;
        if flags & PACKET_FLAG_FROM_INCLUDED != 0 {
            // The remote identity travels as raw IdentityEx bytes directly
            // after the previous option, its length implied by the encoding
            // itself.
            let Some(identity) = i2p_core::IdentityEx::from_bytes(&options[opt_offset..])
            else {
                warn!("Streaming: unparseable FROM identity");
                return false;
            };
            let consumed = identity.full_len();
            if opt_offset + consumed > options.len() {
                warn!("Streaming: truncated FROM identity");
                return false;
            }
            let identity_hash = *identity.ident_hash();
            if self.session_authenticated {
                if let Some(expected) = self.remote_dest_key {
                    if identity_hash != expected {
                        warn!(
                            dest = ?self.remote_dest_key.map(|d| hex::encode(&d[..8])),
                            "Streaming: FROM identity does not match the authenticated sender"
                        );
                        return false;
                    }
                    from_authenticated = true;
                }
            }
            // Whatever the transport may have said, a packet never replaces an
            // identity already established for the stream.
            if let Some(known) = self.remote_identity.as_ref() {
                if *known.ident_hash() != identity_hash {
                    warn!("Streaming: FROM identity changed mid-stream");
                    return false;
                }
            }
            opt_offset += consumed;
            self.remote_identity = Some(identity);
        }

        if flags & PACKET_FLAG_MAX_PACKET_SIZE_INCLUDED != 0 {
            if opt_offset + 2 > options.len() {
                warn!("Streaming: truncated MAX_PACKET_SIZE option");
                return false;
            }
            self.remote_max_packet_size =
                u16::from_be_bytes([options[opt_offset], options[opt_offset + 1]]) as usize;
            // A peer may advertise any 16-bit value, and both published conventions
            // keep it from degenerating the packet size; `0` means "not advertised"
            // and stays untouched.
            if self.remote_max_packet_size != 0 {
                self.remote_max_packet_size = self
                    .remote_max_packet_size
                    .max(MIN_PEER_MAX_PACKET_SIZE);
            }
            opt_offset += 2;
        }

        // The verification gate follows the option-processing rules: FROM
        // clears `verified` unless the packet arrived through an
        // authenticated ratchet session with a matching static key; CLOSE and
        // RESET likewise require a signature unless the session is
        // authenticated; and a SIGNATURE that is present on a packet not yet
        // verified is checked against the remote identity.
        let mut verified = true;
        if flags & PACKET_FLAG_FROM_INCLUDED != 0 {
            verified = from_authenticated;
            if verified && flags & PACKET_FLAG_SIGNATURE_INCLUDED == 0 {
                // The remote does not sign its packets, so we do not sign
                // towards it either, and `dont_sign` is set to true.
                self.dont_sign = true;
            }
        }
        if flags & (PACKET_FLAG_CLOSE | PACKET_FLAG_RESET) != 0 {
            verified = self.session_authenticated;
        }

        // Offline, or transient, signing keys occupy the section between the
        // CLOSE and RESET gate and the signature block: a destination that
        // uses such a key signs every packet of a stream with it, and a
        // SYN-ACK carrying `PACKET_FLAG_OFFLINE_SIGNATURE` was once dropped by
        // the old fail-closed branch so that the stream never established.
        // When the packet arrived through an authenticated ratchet session,
        // the block, laid out as a four-byte timestamp, a two-byte key type,
        // the transient public key and the identity signature, is parsed and
        // skipped without verification; for unauthenticated packets the
        // fail-closed deviation remains, since offline key verification is
        // not implemented.
        let mut transient_sig_len: Option<usize> = None;
        if flags & PACKET_FLAG_OFFLINE_SIGNATURE != 0 {
            let Some(identity) = self.remote_identity.as_ref() else {
                warn!("Streaming: offline signature without identity");
                return false;
            };
            if !verified {
                warn!("Streaming: offline-signature packet dropped (unsupported)");
                return false;
            }
            if opt_offset + 6 > options.len() {
                warn!("Streaming: truncated offline signature block");
                return false;
            }
            let key_type =
                u16::from_be_bytes([options[opt_offset + 4], options[opt_offset + 5]]);
            let Some(pub_key_len) = signing_pubkey_len(key_type) else {
                warn!(key_type, "Streaming: unknown offline signature key type");
                return false;
            };
            let Some(identity_sig_len) = signing_sig_len(identity.signing_key_type()) else {
                warn!(
                    "Streaming: offline signature over an unsupported identity type {}",
                    identity.signing_key_type()
                );
                return false;
            };
            let block_len = 4 + 2 + pub_key_len + identity_sig_len;
            if opt_offset + block_len > options.len() {
                warn!("Streaming: truncated offline signature block");
                return false;
            }
            opt_offset += block_len;
            transient_sig_len = signing_sig_len(key_type);
        }

        if flags & PACKET_FLAG_SIGNATURE_INCLUDED != 0 {
            let Some(identity) = self.remote_identity.as_ref() else {
                warn!(
                    dest = ?self.remote_dest_key.map(|d| hex::encode(&d[..8])),
                    "Streaming: signed packet without a known identity"
                );
                return false;
            };
            // Session-authenticated packets are not verified: the ratchet
            // static-key match has already authenticated the sender, so the
            // signature block is parsed by its length and skipped whatever
            // its type; legacy destinations sign with DSA-SHA1 (type 0), and
            // any EdDSA-only requirement would drop every packet of such a
            // stream.
            let signature_len = transient_sig_len
                .or_else(|| signing_sig_len(identity.signing_key_type()));
            let Some(signature_len) = signature_len else {
                warn!(
                    "Streaming: signature type {} unsupported",
                    identity.signing_key_type()
                );
                return false;
            };
            if opt_offset + signature_len > options.len() {
                warn!("Streaming: truncated signature");
                return false;
            }
            if !verified {
                // Every signing type that `IdentityEx::verify` supports
                // (Ed25519, RedDSA, DSA-SHA1, ECDSA P-256 and P-384) is
                // accepted, while the unsupported types fail closed inside
                // `verify`.
                if !packet.verify_at_identity(opt_offset, identity) {
                    warn!("Streaming: packet signature verification failed");
                    return false;
                }
                verified = true;
            }
            // The signature is the last option, and since nothing is parsed
            // after it, the offset is left where it stands.
        }

        if !verified {
            warn!("Streaming: missing signature on an unauthenticated packet");
            return false;
        }

        true
    }

    /// Processes an ACK or NACK packet.
    ///
    /// NACKed packets, those at or below `ackThrough` that the NACK list names,
    /// stay in flight, and the ones that pass the fast-retransmit gate are
    /// repeated, at most a window's worth per ACK; ACKed packets are removed and
    /// feed the RTT and jitter estimator; ACKs drive the congestion window through
    /// Reno-style growth, delay-based drops and choke handling, and they drive the
    /// RTO as well; and the end of the method checks whether a graceful close, the
    /// step from `Closing` to `Closed`, can now finish.
    fn process_ack(&mut self, packet: &Packet) {
        let ack_through = packet.ack_through();
        if ack_through > self.sequence_number {
            warn!(
                sid = self.send_stream_id,
                ack_through,
                seqn = self.sequence_number,
                "Streaming: unexpected ackThrough > seqn, ignored"
            );
            return;
        }
        let now = now_ms();
        let nacks = packet.nacks();

        // The NACK table belongs to a single ACK packet, so it is cleared
        // before the new list is folded in.
        self.nacked_packets.clear();
        self.is_nacked = false;
        self.is_resend_needed = false;

        let mut acknowledged = false;
        let mut ack_packets_counter: i32 = 0;
        let mut rtt_sample: Option<i32> = None;
        let mut resend_now: Vec<u32> = Vec::new();
        // The first inbound packet of an outgoing stream acknowledges its SYN, and
        // that sample seeds SRTT and RTO directly. The stream is still `Connecting`
        // at this point, since the SYN-ACK promotes it after the ACK has been
        // processed.
        let handshake_ack =
            self.last_received_seqn < 0 && self.status == StreamStatus::Connecting;
        let rto = self.base_resend_interval_ms();

        match ack_through.checked_add(1) {
            // A plain cumulative ACK, the dominant case, takes the fast path and
            // releases the whole acknowledged head of the map in a single split
            // rather than one removal per packet; the split-off map holds exactly
            // the newly acknowledged packets, oldest first.
            Some(cut) if nacks.is_empty() => {
                let acked = {
                    let tail = self.sent_packets.split_off(&cut);
                    std::mem::replace(&mut self.sent_packets, tail)
                };
                // The RTT sample comes from the oldest packet that was not
                // resent, since a resent packet would blur the measurement
                // with retransmission ambiguity.
                if let Some((_, sent)) = acked.iter().find(|(_, p)| !p.resent && p.send_time > 0)
                {
                    rtt_sample = Some(now.saturating_sub(sent.send_time) as i32);
                }
                acknowledged = !acked.is_empty();
                ack_packets_counter = acked.len() as i32;
            }
            // A NACK list holds some packets at or below `ackThrough` in
            // flight, so the head of the map cannot be released wholesale.
            // Sort the NACK list once and split the head off `sent_packets` so
            // lookups run in O(log nacks) instead of O(window * nacks) and
            // without allocating an intermediate `acked_seqns` Vec.
            _ => {
                let mut sorted_nacks = nacks;
                sorted_nacks.sort_unstable();
                sorted_nacks.dedup();
                let head = match ack_through.checked_add(1) {
                    Some(cut) => {
                        let tail = self.sent_packets.split_off(&cut);
                        std::mem::replace(&mut self.sent_packets, tail)
                    }
                    None => std::mem::take(&mut self.sent_packets),
                };
                for (seqn, mut sent) in head {
                    if sorted_nacks.binary_search(&seqn).is_ok() {
                        // The packet stays in flight; a fast retransmit is a
                        // decision rather than a reflex, since it requires the NACK
                        // threshold, or a full RTO since the last transmission, and
                        // is limited to one per RTO.
                        self.nacked_packets.insert(seqn);
                        self.is_nacked = true;
                        sent.nack_count = sent.nack_count.saturating_add(1);
                        let since_send = now.saturating_sub(sent.send_time);
                        let due = sent.nack_count >= FAST_RETRANSMIT_THRESHOLD
                            || since_send >= rto;
                        let rate_ok = sent.last_nack_resend_ms == 0
                            || now.saturating_sub(sent.last_nack_resend_ms) >= rto;
                        if due && rate_ok {
                            resend_now.push(seqn);
                        }
                        self.sent_packets.insert(seqn, sent);
                        debug!(sid = self.send_stream_id, seqn, "Streaming: Packet NACK");
                        continue;
                    }
                    if rtt_sample.is_none() && !sent.resent && sent.send_time > 0 {
                        rtt_sample = Some(now.saturating_sub(sent.send_time) as i32);
                    }
                    acknowledged = true;
                    ack_packets_counter += 1;
                }
            }
        }

        if acknowledged {
            self.num_resend_attempts = 0;
            self.is_timeout_resend = false;
        }

        // This maintains an EWMA of the interval between ACK arrivals, from
        // which the acknowledgement contribution to the RTO is taken.
        if self.last_ack_receive_time > 0 {
            let interval = now.saturating_sub(self.last_ack_receive_time);
            if self.ack_receive_interval > 0 {
                self.ack_receive_interval = (self.ack_receive_interval + interval) / 2;
            } else {
                self.ack_receive_interval = interval;
            }
        }
        self.last_ack_receive_time = now;

        // The NACKed packets that passed the gate above are fast-retransmitted
        // under the bound of the congestion window: the peer writes the NACK list,
        // so its length must never decide how much we send.
        let nack_budget = (self.window_size.ceil() as usize)
            .clamp(1, MAX_NACK_RESENDS_PER_ACK);
        for seqn in resend_now.into_iter().take(nack_budget) {
            self.resend_packet(seqn, false);
        }

        // The RTT, jitter and RTO estimates are updated and the window
        // accounting is settled.
        let inc_counter =
            if acknowledged && !self.is_first_ack && !self.is_win_dropped {
                ack_packets_counter
            } else {
                0
            };
        if let Some(sample) = rtt_sample {
            self.update_rtt_sample(sample, inc_counter, handshake_ack);
            self.syn_resent = false;
        } else if handshake_ack && self.syn_resent {
            // The SYN had to be retransmitted, so its acknowledgement yields no
            // usable sample; a path that needed more than one SYN is slow enough
            // that the old 3 s start-up RTO would fire under a real RTT, so the
            // data phase begins at the conservative reference ceiling.
            self.rto = self.rto.max(INITIAL_RTO);
            self.is_resend_needed = true;
        }

        // The congestion window grows multiplicatively: the credit from this ACK
        // batch is scaled by `(window - (1 - coeff)) / window`, so the window
        // roughly doubles per RTT, capped at `MAX_WINDOW_SIZE_INC_PER_RTT` per RTT.
        // The rule records that the previous rule required a full window of ACKs
        // for `+1` packet, about 502 RTT from 10 to 512 at an RTT of 900 ms.
        self.grow_window(now);

        // NACKs do not shrink the congestion window: loss-based control is
        // compiled out (`LOSS_BASED_CONTROL_ENABLED = 0`), and only the
        // delay-based path in `update_rtt_sample` drops the window; the
        // NACKed packets were already retransmitted above.
        self.is_nacked = false;

        // The choke states are cleared once everything we sent has been
        // accounted for, when the queue is empty or the drop-window sequence
        // has passed.
        if (self.is_client_choked || self.is_client_choked2) && self.sent_packets.is_empty() {
            self.is_client_choked = false;
            self.is_client_choked2 = false;
        }

        // The initial window-drop suppression ends here, once the first
        // `INITIAL_WINDOW_SIZE` packets have been acknowledged.
        if self.is_win_dropped
            && self.window_drop_target_size <= 0.0
            && ack_through > INITIAL_WINDOW_SIZE as u32
        {
            self.is_first_rtt_sample = true;
            self.is_win_dropped = false;
        }

        // A pending window drop is applied once enough in-flight packets have
        // drained below its target.
        if self.window_drop_target_size > 0.0
            && (self.sent_packets.len() as f32) <= self.window_drop_target_size
        {
            self.window_size = self.window_drop_target_size;
            self.window_drop_target_size = 0.0;
            self.is_first_rtt_sample = true;
            self.is_win_dropped = false;
            self.update_pacing_time();
        }

        // Tail loss: everything has been sent, yet the tail remains
        // unacknowledged. The resend timer is armed and the RTO raised a
        // little to avoid spurious retransmits, the tail-loss heuristic.
        // This is meaningful only for a stream that has actually received
        // something, since before the first inbound packet, a connecting SYN,
        // there is no RTT or jitter from which to derive an RTO, and
        // collapsing it made the SYN resend on every tick and exhaust its ten
        // attempts in about ten seconds, so every real connection died long
        // before its SYN-ACK could arrive.
        if self.send_buffer.is_empty()
            && !self.sent_packets.is_empty()
            && self.last_received_seqn >= 0
        {
            self.is_resend_needed = true;
            self.rto = cmp::max(
                MIN_RTO,
                (self.rtt * 1.5 + self.jitter + self.ack_interval_term()) as i32,
            );
        }

        // The stream is idle, with nothing in flight and nothing left to
        // send.
        if self.sent_packets.is_empty() && self.send_buffer.is_empty() {
            self.last_ack_receive_time = 0;
            self.ack_receive_interval = self.ack_delay.max(0) as u64;
        }

        if acknowledged && self.is_first_ack {
            self.is_first_ack = false;
        }

        // The ACK has freed room in the window, so buffered data keeps
        // flushing.
        if acknowledged && !self.send_buffer.is_empty() {
            self.send_buffer_flush();
        }

        // A graceful close advances as far as the acknowledged packets allow.
        if self.status == StreamStatus::Closing {
            self.check_close_complete();
        }
    }

    /// Retransmits the stored copy of `seqn`.
    ///
    /// Only the resend timer sets `rotate_lease`, because a NACK-triggered
    /// retransmission must not abandon the remote lease or penalise our outbound
    /// tunnel; a single gap during ordinary reordering once caused exactly that,
    /// and so produced the next gap.
    fn resend_packet(&mut self, seqn: u32, rotate_lease: bool) -> bool {
        let now = now_ms();
        let p = {
            let Some(stored) = self.sent_packets.get_mut(&seqn) else {
                return false;
            };
            stored.send_time = now;
            stored.resent = true;
            stored.nack_count = 0;
            stored.last_nack_resend_ms = now;
            stored.clone()
        };
        self.num_resent_packets += 1;
        if rotate_lease {
            self.update_current_remote_lease();
        }
        self.emit(&p);
        debug!(sid = self.send_stream_id, seqn, "Streaming: packet resent");
        true
    }

    /// Updates RTT, jitter and RTO from a fresh sample and accounts
    /// acknowledged packets towards the congestion window, in the manner of
    /// the acknowledgement-processing RTT block; this function returns the
    /// ACK-interval contribution to the RTO.
    ///
    /// `ack_receive_interval` estimates how much of an RTT sample was spent
    /// waiting for the peer's ACK, so it belongs in the timeout, yet it is
    /// measured from the arrival spacing of ACKs, which on a slow path equals
    /// the packet pacing, roughly one ACK per RTT, rather than any added
    /// delay. Adding it unconditionally doubled the timeout (an RTT of
    /// 1341 ms became an RTO of 2844 ms, and 5841 ms on a sparser stream),
    /// so every lost packet cost 3 to 6 s and a 4 KB echo took 39 s. The
    /// contribution is therefore capped at one RTT, since a delayed ACK can
    /// add at most a round trip.
    fn ack_interval_term(&self) -> f64 {
        (self.ack_receive_interval as f64).min(self.rtt)
    }

    fn update_rtt_sample(&mut self, rtt_sample: i32, inc_counter: i32, handshake: bool) {
        let mut rto_floor = MIN_RTO;
        if handshake && rtt_sample > 0 {
            // This is the first real measurement of a new stream, taken from an
            // un-resent SYN, and it is SRTT itself. Blending it with the 900 ms
            // guess made the first data RTO `(900 + s)/2 + 100`, which is shorter
            // than the path RTT for any `s > 1100 ms` and pulled a spurious
            // retransmission out of us on every slow start.
            self.rtt = rtt_sample as f64;
            self.min_rtt = self.rtt;
            self.slow_rtt = self.rtt;
            self.fast_rtt = self.rtt;
            self.prev_rtt_sample = rtt_sample;
            self.jitter = rtt_sample as f64 / 5.0 + 5.0; // The jitter starts at twenty percent of the sample plus 5 ms.
            self.jitter_accum = self.jitter;
            self.jitter_div = 1;
            self.is_first_rtt_sample = false;
            self.startup_pacing = false;
            // With RFC 6298 and a single sample, rttvar is srtt / 2, so the
            // initial RTO is `srtt + 4 * rttvar = 3 * srtt`.
            rto_floor = (rtt_sample as i64 * 3).clamp(MIN_RTO as i64, MAX_RESEND_DELAY_MS as i64)
                as i32;
        } else if self.is_first_rtt_sample && !self.is_first_ack {
            self.rtt = rtt_sample as f64;
            self.min_rtt = self.rtt;
            self.slow_rtt = self.rtt;
            self.fast_rtt = self.rtt;
            self.prev_rtt_sample = rtt_sample;
            self.jitter = rtt_sample as f64 / 5.0 + 5.0; // Jitter begins at a fifth of the sample, with 5 ms added.
            self.jitter_accum = self.jitter;
            self.jitter_div = 1;
            self.is_first_rtt_sample = false;
            // The first reliable estimate has arrived: from here pacing is measured
            // rather than guessed.
            self.startup_pacing = false;
        } else {
            self.rtt = (self.prev_rtt_sample as f64 + rtt_sample as f64) / 2.0;
        }

        if !self.is_win_dropped {
            self.slow_rtt =
                SLOWRTT_EWMA_ALPHA * self.rtt + (1.0 - SLOWRTT_EWMA_ALPHA) * self.slow_rtt;
            self.fast_rtt = RTT_EWMA_ALPHA * self.rtt + (1.0 - RTT_EWMA_ALPHA) * self.fast_rtt;

            // Jitter is the running average of the RTT deltas, with 5 ms
            // added for low-latency connections.
            let jitter = if rtt_sample > self.prev_rtt_sample {
                (rtt_sample - self.prev_rtt_sample) as f64
            } else if rtt_sample < self.prev_rtt_sample {
                (self.prev_rtt_sample - rtt_sample) as f64
            } else {
                0.0
            };
            if jitter != 0.0 {
                self.jitter_accum += jitter + 5.0;
                self.jitter = self.jitter_accum / self.jitter_div as f64;
                self.jitter_div += 1;
            }

            if self.min_rtt > self.rtt {
                self.min_rtt = self.rtt;
                self.fast_rtt = self.min_rtt + self.jitter;
                self.slow_rtt = self.min_rtt + self.jitter;
            }
        }

        // Window growth is suspended while the RTT tracks above the jitter
        // floor, which betrays queueing delay, and otherwise this batch of
        // ACKs is banked as credit.
        if self.is_buffer_empty
            || self.fast_rtt >= self.min_rtt + self.jitter * 4.0
            || self.rtt >= self.min_rtt + self.jitter * 4.0
            || self.slow_rtt >= self.min_rtt + self.jitter * 4.0
            || self.rtt > self.fast_rtt
        {
            self.window_inc_counter = 0;
        } else {
            self.window_inc_counter += inc_counter;
        }

        // Delay-based congestion control drops the window when the RTT grows
        // far above its minimum.
        if self.rtt > self.slow_rtt
            && self.slow_rtt >= self.fast_rtt
            && self.fast_rtt > self.min_rtt + self.jitter * 8.0
            && self.slow_rtt > self.min_rtt + self.jitter * 8.0
            && !self.is_win_dropped
            && !self.is_client_choked
        {
            debug!("Streaming: congestion detected, reduce window size");
            self.process_window_drop();
        }

        self.update_pacing_time();
        self.prev_rtt_sample = rtt_sample;

        let was_initial = self.rto == initial_syn_rto_ms();
        self.rto = cmp::max(
            rto_floor,
            cmp::max(
                MIN_RTO,
                (self.rtt + self.jitter * 2.0 + self.ack_interval_term()) as i32,
            ),
        );
        if was_initial {
            // With the first RTT estimate in hand, the resend timer is set to
            // pick up promptly.
            self.is_resend_needed = true;
        }
    }

    /// Advances a graceful close: once the buffered data has drained and every sent
    /// packet is acknowledged, the FIN is emitted and the stream stays in
    /// `Closing`, so that the FIN is retransmitted like any other packet; only its
    /// ACK moves the stream to `Closed`.
    fn check_close_complete(&mut self) {
        if self.status != StreamStatus::Closing {
            return;
        }
        if self.fin_sent {
            if self.sent_packets.is_empty() {
                self.set_status(StreamStatus::Closed);
                info!(
                    sid = self.send_stream_id,
                    metrics = ?self.metrics(),
                    "Streaming: stream closing complete"
                );
            }
            return;
        }
        if !self.send_buffer.is_empty() {
            return;
        }
        if self.send_stream_id == 0 {
            // Without a SYN-ACK the peer has no send id of ours to route a
            // FIN to, so no FIN is emitted. A SYN still in flight is
            // retransmitted by `scheduler_closing`, which books the failed
            // handshake once the budget runs out; with nothing in flight the
            // close is purely local, since a client that hung up is not a
            // network failure.
            if self.sent_packets.is_empty() {
                self.set_status(StreamStatus::Closed);
                info!(
                    sid = self.send_stream_id,
                    metrics = ?self.metrics(),
                    "Streaming: stream closing complete (never established)"
                );
            }
            return;
        }
        if self.sent_packets.is_empty() {
            self.fin_sent = true;
            self.send_close();
            info!(
                sid = self.send_stream_id,
                metrics = ?self.metrics(),
                "Streaming: FIN sent; waiting for its acknowledgement"
            );
        }
    }

    /// Takes a snapshot of the metrics of this stream.
    pub fn metrics(&self) -> StreamMetrics {
        StreamMetrics {
            status: self.status,
            send_stream_id: self.send_stream_id,
            recv_stream_id: self.recv_stream_id,
            num_sent_bytes: self.num_sent_bytes,
            num_received_bytes: self.num_received_bytes,
            num_sent_packets: self.num_sent_packets,
            num_sent_acks: self.num_sent_acks,
            num_received_packets: self.num_received_packets,
            num_duplicate_packets: self.num_duplicate_packets,
            num_resent_packets: self.num_resent_packets,
            num_window_drops: self.num_window_drops,
            window_size: self.window_size,
            max_window_size: self.max_window_size,
            rtt: self.rtt,
            min_rtt: self.min_rtt,
            slow_rtt: self.slow_rtt,
            fast_rtt: self.fast_rtt,
            jitter: self.jitter,
            rto: self.rto,
            num_resend_attempts: self.num_resend_attempts,
            num_sent_unacked: self.sent_packets.len(),
        }
    }

    // Sending and receiving, the stream's two directions of travel.

    /// Queues data to be sent on this stream.
    ///
    /// The first call on a `New` stream emits the `SYN` with the data bundled
    /// into it, so that an ordinary HTTP request costs one handshake packet
    /// rather than an empty `SYN` followed by a data packet.
    ///
    /// Bytes that the network cannot take yet stay in the send buffer
    /// ([`Self::send_buffered_bytes`]), including when the outbox refuses a
    /// reservation, so the caller's backpressure is the queue itself rather than a
    /// packet that was registered as sent and never left.
    pub fn send(&mut self, data: &[u8]) -> usize {
        self.send_buffer.add(SendBuffer::new(data.to_vec()));
        self.send_buffer_flush();
        data.len()
    }

    /// Starts the handshake without waiting for payload.
    ///
    /// A transparent bridge (HTTP `CONNECT`, SOCKS, SAM `STREAM CONNECT`, BOB
    /// `OUT`) cannot wait for its client to speak, since a server-first service
    /// stays silent until the peer has a stream to accept. This schedules the empty
    /// `SYN` through the normal `send_buffer_flush` path but holds it for a short
    /// coalescing window ([`SYN_COALESCE_MS`]), so that the first bytes the client
    /// writes can ride inside it; a later [`Self::send`] therefore finds the stream
    /// `New` and emits one `SYN` with the payload (the reference `connectDelay`).
    /// The stream's own tick emits the empty `SYN` when the window closes with
    /// nothing written.
    ///
    /// The call is idempotent and inert on streams that are already open, incoming
    /// (their `SYN-ACK` answers the peer and never starts one) or terminal. A late
    /// call on a stream that a cancelled attempt ended is therefore a no-op and
    /// cannot resurrect it or touch the stream that the same client opened
    /// afterwards.
    pub fn open(&mut self) {
        if self.status == StreamStatus::New
            && !self.is_incoming
            && self.syn_delay_until_ms == 0
            && self.sequence_number == 0
        {
            self.syn_delay_until_ms = now_ms().saturating_add(SYN_COALESCE_MS);
        }
    }

    /// Starts the handshake at once, without the coalescing window of
    /// [`Self::open`], so that the empty `SYN` leaves on this call.
    ///
    /// SAM `STREAM CONNECT` is the case for which the window does not fit: the
    /// client sends nothing until the `STREAM STATUS` line, which is written only
    /// after the SYN-ACK, so there are no first bytes for the `SYN` to carry and
    /// the wait is pure added latency. The call is guarded like [`Self::open`] but
    /// without the window, and is inert unless this is a fresh outgoing stream, so
    /// a late call cannot resurrect a cancelled attempt.
    pub fn open_immediate(&mut self) {
        if self.status == StreamStatus::New && !self.is_incoming && self.sequence_number == 0 {
            self.send_buffer_flush();
        }
    }

    /// Reports that the peer has closed its own direction with a `FIN`: everything
    /// it sent is already in the receive queue or has been read out, and nothing
    /// more will arrive, while our direction keeps working until we close too, so
    /// the stream is not yet [`StreamStatus::is_terminal`].
    pub fn is_read_closed(&self) -> bool {
        self.peer_closed
    }

    /// Reads whatever data is available from the receive queue.
    pub fn read_some(&mut self, buf: &mut [u8]) -> usize {
        self.concatenate_packets(buf)
    }

    /// Returns the wake-up handle for the application reader.
    pub fn read_notify(&self) -> Arc<tokio::sync::Notify> {
        Arc::clone(&self.read_notify)
    }

    /// Returns the wake-up handle for the application writer.
    pub fn write_notify(&self) -> Arc<tokio::sync::Notify> {
        Arc::clone(&self.write_notify)
    }

    /// Returns the wake-up handle for a bridge waiting on a status transition.
    pub fn status_notify(&self) -> Arc<tokio::sync::Notify> {
        Arc::clone(&self.status_notify)
    }

    /// The number of bytes the application has handed over that the network
    /// has not yet taken, the measure at which the client pumps stop reading
    /// their socket, at [`SEND_HIGH_WATERMARK`].
    pub fn send_buffered_bytes(&self) -> usize {
        self.send_buffer.size()
    }

    /// Drops both queues and terminates the stream: the local socket is gone, so
    /// neither direction can be delivered any more. Releasing the buffers here
    /// keeps an aborted upload from holding a couple of hundred KiB per connection
    /// until the reaper runs.
    pub fn abort(&mut self) {
        self.receive_queue.clear();
        self.receive_queue_bytes = 0;
        self.receive_queue_since_ms = 0;
        self.send_buffer.clean_up();
        self.saved_packets.clear();
        self.saved_packets_bytes = 0;
        self.set_status(StreamStatus::Terminated);
        self.write_notify.notify_one();
    }

    /// Aborts the stream and tells the peer with a reset.
    ///
    /// [`Self::abort`] only drops the local state, so a peer keeps retransmitting
    /// into a stream that this router no longer has, up to its whole resend budget,
    /// some ninety seconds of dead packets. A single `PACKET_FLAG_RESET` ends that
    /// at the source.
    ///
    /// A handshake that never received its SYN-ACK has no send id to which the peer
    /// could route a reset, so nothing is sent and the stream simply goes away; a
    /// cancelled connect then neither retransmits its SYN for the rest of the
    /// budget nor later flushes the abandoned request.
    pub fn reset(&mut self) {
        if self.status.is_terminal() {
            return;
        }
        self.receive_queue.clear();
        self.receive_queue_bytes = 0;
        self.receive_queue_since_ms = 0;
        self.send_buffer.clean_up();
        self.sent_packets.clear();
        self.nacked_packets.clear();
        self.saved_packets.clear();
        self.saved_packets_bytes = 0;
        self.syn_requeued_since_ms = 0;
        self.outbox_requeued_since_ms = 0;
        self.syn_delay_until_ms = 0;
        self.choked_until_ms = 0;
        if self.send_stream_id != 0 {
            self.send_reset();
        }
        // The stream is terminal: the dead scheduler runs no timers, and
        // `set_status` wakes the application's reader and writer.
        self.set_status(StreamStatus::Terminated);
    }

    /// Closes the stream gracefully.
    ///
    /// A `New` stream moves to `Closed` without a FIN, since nothing was ever sent.
    /// An `Open` or `Connecting` stream moves to `Closing`, and its FIN goes out
    /// once all buffered data has been flushed and acknowledged by
    /// `check_close_complete`, or immediately when nothing is pending; the stream
    /// then stays in `Closing` until the peer acknowledges the FIN or the
    /// retransmission budget runs out, since a FIN lost in a tunnel would otherwise
    /// never be resent. A `Closing` stream advances the close if everything has
    /// drained, while `Reset`, `Closed` and `Terminated` streams are left as they
    /// are for the bridge to reap; an immediate, signalled abort is
    /// [`Self::reset`].
    pub fn close(&mut self) {
        match self.status {
            StreamStatus::Open | StreamStatus::Connecting => {
                self.set_status(StreamStatus::Closing);
                self.check_close_complete();
                if self.status == StreamStatus::Closing {
                    debug!(
                        sid = self.send_stream_id,
                        "Streaming: closing: waiting for outstanding data to drain"
                    );
                }
            }
            StreamStatus::Closing => self.check_close_complete(),
            StreamStatus::New => {
                // The SYN was never sent, so there is nothing to signal to
                // the peer.
                self.set_status(StreamStatus::Closed);
            }
            StreamStatus::Reset | StreamStatus::Closed | StreamStatus::Terminated => {}
        }
    }

    // Internal sending helpers, shared by the packet-emitting methods.

    /// Schedules Proposal 171's `SWITCH_OUTBOUND_TUNNEL` hint after a uniform
    /// jitter in `[0, min(T/4, 2000 ms)]`, at most once every 10 seconds per
    /// connection; the hint rides on a packet emitted into the shared outbox.
    ///
    /// That emission drops packets while the remote destination is still unknown.
    /// With an [`OutboxLedger`] (a stream of a [`StreamingDestination`]) the packet
    /// first takes a reservation covering the outbox and the work in flight; a
    /// refused reservation drops the packet, and the copy in `sent_packets` keeps
    /// the normal RTO and close path, so the data is retried like a packet lost in
    /// a tunnel instead of growing memory.
    ///
    /// The data path checks whether the outbox took the packet before registering
    /// it as sent (`send_buffer_flush`), so a refused reservation becomes
    /// backpressure to the writer rather than a lost transmission.
    fn schedule_outbound_tunnel_switch(&mut self, now: u64) {
        if self.pending_tunnel_switch_due_ms.is_some() {
            return;
        }
        if self.last_tunnel_switch_ms != 0
            && now.saturating_sub(self.last_tunnel_switch_ms) < SWITCH_OUTBOUND_TUNNEL_COOLDOWN_MS
        {
            return;
        }
        let max_jitter = ((self.rto.max(0) as u64) / 4).min(SWITCH_OUTBOUND_TUNNEL_MAX_JITTER_MS);
        let jitter = if max_jitter > 0 {
            use rand::RngExt;
            rand::rng().random_range(0..=max_jitter)
        } else {
            0
        };
        self.pending_tunnel_switch_due_ms = Some(now.saturating_add(jitter));
    }

    fn outbound_tunnel_switch_due(&self, now: u64) -> bool {
        let Some(due) = self.pending_tunnel_switch_due_ms else {
            return false;
        };
        if now < due {
            return false;
        }
        self.last_tunnel_switch_ms == 0
            || now.saturating_sub(self.last_tunnel_switch_ms) >= SWITCH_OUTBOUND_TUNNEL_COOLDOWN_MS
    }

    fn emit(&mut self, packet: &Packet) -> bool {
        let Some(dest) = self.remote_dest_key else {
            debug!("Streaming: dropping packet, remote destination unknown");
            return false;
        };
        let now = now_ms();
        let switch_outbound_tunnel = self.outbound_tunnel_switch_due(now);
        let bytes = packet.wire_bytes();
        match &self.outbox_ledger {
            Some(ledger) => {
                if !ledger.queue_with_switch(
                    &self.outbox,
                    dest,
                    self.port,
                    bytes,
                    switch_outbound_tunnel,
                ) {
                    debug!(
                        dest = ?dest,
                        "Streaming: outbox reservation refused; packet dropped (RTO will retry)"
                    );
                    return false;
                }
            }
            None => {
                if let Ok(mut q) = self.outbox.lock() {
                    let enqueued_ms = wall_ms();
                    let enqueued_epoch = current_streaming_diag_epoch();
                    i2p_metrics::METRICS
                        .stream_outbox
                        .push(bytes.len() as u64, enqueued_ms);
                    q.push_back(OutboundPacket {
                        dest,
                        port: self.port,
                        bytes,
                        enqueued_ms,
                        enqueued_epoch,
                        switch_outbound_tunnel,
                    });
                }
            }
        }
        if switch_outbound_tunnel {
            self.last_tunnel_switch_ms = now;
            self.pending_tunnel_switch_due_ms = None;
        }
        // Proposal 171's receiver step (2): once the first duplicate has been
        // observed, the departure of a single ACK is enough to mark the stage
        // complete.
        if (packet.flags() & PACKET_FLAG_NO_ACK) == 0 && self.dup_recv_stage == 1 {
            self.dup_recv_stage = 2;
        }
        if let Some(notify) = &self.outbox_notify {
            // The router's flush loop sleeps between its passes, so a packet queued
            // by an application write must be roused at once rather than left for
            // the next tick.
            notify.notify_one();
        }
        true
    }

    /// Emits a control packet (`RESET`) through the reserved emergency budget
    /// of the outbox.
    ///
    /// A reset is small, sent once and never retransmitted, and a full outbox must
    /// not be allowed to swallow it, lest the peer keep retransmitting into a
    /// stream already abandoned. The packet therefore bypasses the reservation
    /// ledger: it is bounded by one reset per terminated stream and never grows a
    /// queue, which is exactly the guarantee a reserved budget would have offered.
    fn emit_control(&self, packet: &Packet) {
        let Some(dest) = self.remote_dest_key else {
            return;
        };
        let bytes = packet.wire_bytes();
        if let Ok(mut q) = self.outbox.lock() {
            let enqueued_ms = wall_ms();
            let enqueued_epoch = current_streaming_diag_epoch();
            i2p_metrics::METRICS
                .stream_outbox
                .push(bytes.len() as u64, enqueued_ms);
            q.push_back(OutboundPacket {
                dest,
                port: self.port,
                bytes,
                enqueued_ms,
                enqueued_epoch,
                switch_outbound_tunnel: false,
            });
        }
        if let Some(notify) = &self.outbox_notify {
            notify.notify_one();
        }
    }

    /// A rate-limited diagnostic for a stalled `send_buffer_flush`.
    ///
    /// A transfer that stopped after its first chunk used to leave no trace at
    /// all, neither a resend nor a NACK nor a send, so "waiting for the
    /// SYN-ACK", "pacing slot exhausted" and "congestion window full" were
    /// indistinguishable in a live log. The blocking reason is recorded at most
    /// once every 5 s.
    fn log_flush_stall(&self, reason: &'static str) {
        use std::sync::atomic::{AtomicU64, Ordering};
        static LAST: AtomicU64 = AtomicU64::new(0);
        let now = now_ms();
        if now.saturating_sub(LAST.load(Ordering::Relaxed)) < 5_000 {
            return;
        }
        LAST.store(now, Ordering::Relaxed);
        debug!(
            reason,
            status = ?self.status,
            send_stream_id = self.send_stream_id,
            recv_stream_id = self.recv_stream_id,
            buffered = self.send_buffer.size(),
            in_flight = self.sent_packets.len(),
            window = self.window_size,
            pacing_us = self.pacing_time,
            "Streaming: send stalled"
        );
    }

    fn send_buffer_flush(&mut self) {
        // At the first call on a new stream the reference behaviour sends the
        // SYN (or SYN-ACK) flag with an empty payload, and only later calls
        // carry buffered data; nothing is released until our own send id is
        // known.
        match self.status {
            StreamStatus::New => {
                // This first packet will carry the SYN flag below, and the
                // state it leaves behind depends on whether we are the outgoing
                // or the answering side.
            }
            StreamStatus::Connecting | StreamStatus::Open | StreamStatus::Closing => {
                if self.send_stream_id == 0 {
                    // The SYN has gone out, and the SYN-ACK that will teach us
                    // our send id is still awaited.
                    if !self.send_buffer.is_empty() {
                        self.log_flush_stall("no SYN-ACK yet: send stream id unknown");
                    }
                    return;
                }
                if self.send_buffer.is_empty() {
                    // With nothing buffered, a Closing stream may still owe its
                    // FIN once every packet has drained, a possibility the
                    // reference behaviour keeps open.
                    if self.status == StreamStatus::Closing {
                        self.check_close_complete();
                    }
                    return;
                }
            }
            _ => return,
        }

        // Pacing is measured in slots: each packet consumes `pacing_time`
        // microseconds and the unspent remainder carries over to the next pass,
        // so buffered data is spread across the ticks instead of leaving in one
        // breath. The first send of a stream, and any send with
        // `pacing_time == 0`, goes unpaced.
        let now = now_ms();
        // The branch condition guarantees `pacing_time > 0`, and the explicit
        // division is the remainder arithmetic that preserves
        // `pacing_time_rem`.
        #[allow(clippy::manual_checked_ops)]
        let mut budget = if self.pacing_time > 0 {
            let elapsed_us = now.saturating_sub(self.last_send_time) * 1000 + self.pacing_time_rem;
            let n = (elapsed_us / self.pacing_time) as usize;
            self.pacing_time_rem = elapsed_us % self.pacing_time;
            n
        } else {
            usize::MAX
        };
        if budget == 0 {
            // The next send slot has not yet arrived, so the data stays
            // buffered, as the reference behaviour also leaves it, until
            // another packet may go.
            self.last_send_time = now;
            if !self.send_buffer.is_empty() {
                self.log_flush_stall("pacing slot exhausted");
            }
            return;
        }

        // The fixed overhead is 22 bytes: 17 header fields, plus `resendDelay` (1),
        // `flags` (2) and `optionsSize` (2). NACKs and options are added per packet
        // below, and the payload budget accounts for both. The limit used is the
        // effective one, which keeps a degenerate local MTU at the one-byte floor.
        let payload_max = self.packet_limit().saturating_sub(MIN_HEADER_SIZE);
        let buffered_before = self.send_buffer.size();

        loop {
            let syn_now = self.status == StreamStatus::New;
            if syn_now {
                // The SYN is leaving now, so any deferred `open()` window has
                // run out.
                self.syn_delay_until_ms = 0;
            }
            if !syn_now && self.send_stream_id == 0 {
                // Our stream id is known only once the SYN-ACK arrives, when
                // the receive stream id of that reply is adopted as our own. A
                // data packet emitted before then carries `sendStreamID = 0`,
                // and no receiver can route it back to the stream it just
                // opened: at id 0 the protocol accepts only SYNs and pongs,
                // while anything else is parked as having arrived before the
                // SYN and eventually dropped. The live symptom, seen on a SOCKS
                // connection to the built-in echo, was that the first window
                // bundled with the SYN was echoed and every later packet was
                // ignored by the peer and retransmitted until the transfer
                // stalled. The data therefore waits in the buffer until the
                // SYN-ACK lands.
                break;
            }
            if !syn_now && self.sent_packets.len() >= self.window_size as usize {
                // The congestion window is full, so the stream waits for
                // acknowledgements, which re-enter this function through
                // `process_ack` as the reference behaviour does.
                self.log_flush_stall("congestion window full");
                break;
            }
            if !syn_now && self.choked_until_ms != 0 && now < self.choked_until_ms {
                // The peer has asked us to stop: new data is held back for the
                // bounded probe window and then re-checked with a single packet,
                // the window being at most `MIN_WINDOW_SIZE` after a choke.
                self.log_flush_stall("peer choked");
                break;
            }
            if budget == 0 {
                // The pacing slot for this tick is exhausted.
                break;
            }

            let mut flags: u16 = 0;
            let mut nacks: Vec<u32> = Vec::new();
            let mut options: Vec<u8> = Vec::new();
            let mut sig_offset: Option<usize> = None;
            // By convention every ACK is held for the default initial ACK delay
            // (500 ms) unless a packet carries `DELAY_REQUESTED = 0`, a request
            // that otherwise costs the stream a whole round trip per ACK and
            // inflates its RTT samples. The SYN always asks; data packets ask once
            // per `min(8, window/4)` packets. The option is written first, because
            // `process_options` reads the options in wire order.
            let request_ack = if syn_now {
                true
            } else {
                self.data_packets_since_ack_request + 1 >= self.ack_request_interval()
            };
            if request_ack {
                flags |= PACKET_FLAG_DELAY_REQUESTED;
                options.extend_from_slice(&0u16.to_be_bytes());
                self.data_packets_since_ack_request = 0;
            }
            if syn_now {
                flags |= PACKET_FLAG_SYNCHRONIZE;
                // The very first packet carries `NO_ACK`, following the rule
                // that no acknowledgement is due while the last received
                // sequence number is still below 0.
                if self.last_received_seqn < 0 {
                    flags |= PACKET_FLAG_NO_ACK;
                }
                if let (Some(identity), Some(_)) =
                    (self.local_identity.clone(), self.local_signing_key.clone())
                {
                    if !self.dont_sign {
                        // For the first outgoing packet, while the send id is
                        // unknown, the 8 NACKs carry the destination hash we
                        // believe we are connecting to, so that a misrouted SYN
                        // is dropped by the wrong destination when it checks
                        // the destination against its own.
                        if self.send_stream_id == 0 {
                            if let Some(remote) = self.remote_dest_key {
                                let (chunks, _rest) = remote.as_chunks::<4>();
                                nacks = chunks.iter().map(|c| u32::from_be_bytes(*c)).collect();
                                debug_assert_eq!(nacks.len(), SYN_DESTINATION_HASH_WORDS);
                            }
                        }
                        flags |= PACKET_FLAG_FROM_INCLUDED
                            | PACKET_FLAG_MAX_PACKET_SIZE_INCLUDED
                            | PACKET_FLAG_SIGNATURE_INCLUDED;
                        options.extend_from_slice(&identity);
                        options.extend_from_slice(&(self.mtu as u16).to_be_bytes());
                        sig_offset = Some(options.len());
                        options.extend(std::iter::repeat_n(0u8, 64));
                    }
                }
            }

            // The payload budget is what remains of the whole-packet limit once the
            // header this packet actually carries is accounted: the SYN adds the
            // destination-hash NACKs together with the, MTU and SIGNATURE options,
            // and a budget computed before them overran both our own MTU and the
            // peer's advertised maximum.
            let mut overhead = MIN_HEADER_SIZE + nacks.len() * 4 + options.len();
            let mut cap = self.packet_limit().saturating_sub(overhead).min(payload_max);
            if cap == 0 && !syn_now && payload_max > 0 && request_ack {
                // At the one-payload-byte floor the 2-byte immediate-ACK request no
                // longer fits, and dropping it keeps the tail of the buffer moving
                // instead of stalling forever on a packet that could never be
                // built.
                flags &= !PACKET_FLAG_DELAY_REQUESTED;
                options.clear();
                overhead = MIN_HEADER_SIZE + nacks.len() * 4;
                cap = self.packet_limit().saturating_sub(overhead).min(payload_max);
            }
            if !syn_now && self.send_buffer.is_empty() {
                break;
            }
            // The common refusal is decided before a sequence number is spent and
            // the payload copied into a packet; a reservation lost to a concurrent
            // stream after this check is rolled back below.
            if let (Some(ledger), Some(dest)) = (&self.outbox_ledger, self.remote_dest_key) {
                let planned = overhead + cmp::min(cap, self.send_buffer.size());
                if !ledger.has_room(dest, planned) {
                    self.log_flush_stall("outbox full");
                    break;
                }
            }

            let seqn = self.sequence_number;
            let mut p = Packet::new_header(
                self.send_stream_id,
                self.recv_stream_id,
                seqn,
                self.last_received_seqn.max(0) as u32,
                &nacks,
                flags,
                self.rto.max(0) as u16, // The resend delay, written out as seconds.
                &options,
            );
            // Data may be bundled with the SYN itself, since the reference
            // behaviour fills the first packet from the send buffer. The payload
            // goes straight into the packet buffer instead of an intermediate
            // `vec![0u8; mtu]` slot.
            let n = self.send_buffer.append_to_packet(&mut p, cap);
            if n == 0 && !syn_now {
                break;
            }
            self.sequence_number += 1;
            if n > 0 {
                self.num_sent_bytes += n;
            }
            if let (Some(off), Some(sk)) = (sig_offset, self.signing_key()) {
                p.sign_at(off, &sk);
            }
            p.send_time = now_ms();
            // Freezing comes before storing: the `sent_packets` copy and the
            // outbox then share a single wire allocation, and later resends
            // stay copy-free.
            p.freeze();

            // The packet enters `sent_packets`, where ACK tracking and resends
            // will find it.
            self.sent_packets.insert(seqn, p.clone());
            self.num_sent_packets += 1;
            if !self.emit(&p) {
                // The outbox refused the packet, so as far as the stream is
                // concerned it never existed: the sequence advance and the
                // registration are undone, the payload returns to the head of the
                // send buffer, and the flush stops here. The writer then sees
                // backpressure through `send_buffered_bytes` instead of the window
                // being spent on packets that were never sent.
                self.sent_packets.remove(&seqn);
                self.sequence_number -= 1;
                self.num_sent_packets -= 1;
                self.num_sent_bytes = self.num_sent_bytes.saturating_sub(n);
                if n > 0 {
                    self.send_buffer.push_front(p.payload());
                }
                self.log_flush_stall("outbox full");
                break;
            }
            self.num_resend_attempts = 0;
            self.last_send_time = now_ms();
            self.last_activity_ms = self.last_send_time;
            if !syn_now {
                self.data_packets_since_ack_request += 1;
            }
            budget = budget.saturating_sub(1);

            if syn_now {
                // An outgoing SYN leaves the stream in `Connecting` until the
                // peer answers, whereupon `process_packet` promotes it to
                // `Open`. For an incoming stream this SYN-ACK answers a peer's
                // SYN, and the stream becomes `Open` at once, as the reference
                // behaviour also opens on the first send.
                self.status = if self.is_incoming {
                    StreamStatus::Open
                } else {
                    StreamStatus::Connecting
                };
            }
            if n == 0 || self.send_buffer.is_empty() {
                break;
            }
        }
        self.is_buffer_empty = self.send_buffer.is_empty();
        if self.send_buffer.size() < buffered_before {
            // There is room again, and a writer paused on the watermark may read.
            self.write_notify.notify_one();
        }

        // With a Closing stream's buffer fully flushed, the FIN is due once
        // nothing remains in flight either: the reference behaviour closes on
        // an empty buffer, and the ACK path re-checks through
        // `check_close_complete`.
        if self.status == StreamStatus::Closing && self.send_buffer.is_empty() {
            self.check_close_complete();
        }
    }

    /// The number of NACKs one ACK can carry: the count occupies a single byte
    /// on the wire (`nackCount`), and the stream MTU bounds it further after
    /// the fixed header and the options are set aside.
    fn max_ack_nacks(&self, options_len: usize) -> usize {
        let packet_limit = self.packet_limit();
        let nack_bytes = packet_limit.saturating_sub(MIN_HEADER_SIZE + options_len);
        (nack_bytes / 4).min(MAX_NACK_COUNT)
    }

    /// The number of data packets between two immediate-ACK requests, one per
    /// `min(8, window/4)` packets, so that even a small window asks often enough to
    /// keep the peer's ACK clock running.
    fn ack_request_interval(&self) -> usize {
        ((self.window_size / 4.0).ceil() as usize).clamp(1, MAX_ACK_REQUEST_PACKETS)
    }

    /// Sends a quick ACK, following the reference behaviour.
    ///
    /// It carries NACKs for the gaps in the receive queue, is subject to the
    /// receive-side pacing clamp (`packet_ack_interval`), and through the
    /// `DELAY_REQUESTED` option either advertises choking or requests an
    /// immediate ACK (the values 60000, 61000, 65534 and 65535, or 0 for an
    /// immediate-ACK request).
    fn send_quick_ack(&mut self) {
        if self.send_stream_id == 0 {
            return;
        }
        let ts = now_ms();

        // The age of a late ACK is noted only when one is really sent, and at
        // INFO it costs nothing; live94 once saw a 200 KB HTTP download advance
        // at roughly one packet every 6 s with only 5 ACKs for 34 received
        // packets, and this record shows how late the firing was when a coarse
        // driver tick starved the ACK scheduler (`tick` calling
        // `run_ack_timer`).
        //
        // The flag must also be consumed here, as live148 showed. A scheduled
        // ACK that ended in one of the early returns below, whether nothing had
        // been received yet or the pacing budget refused a packet, used to
        // leave `is_ack_send_scheduled` armed with a deadline already in the
        // past, so every following 50 ms tick logged another late firing: one
        // idle stream produced 2 681 257 of the 2 689 802 such lines over 32 h.
        // Whether or not a packet departs now, the pending deadline is being
        // handled, and the send path re-arms it when pacing demands another
        // ACK.
        let was_scheduled = self.is_ack_send_scheduled;
        let late_ms = if was_scheduled {
            ts.saturating_sub(self.scheduled_ack_at)
        } else {
            0
        };
        self.is_ack_send_scheduled = false;

        // Receive-side pacing never confirms more packets than the configured
        // inbound speed allows; the default interval, one microsecond, imposes
        // no limit at all.
        let interval = self.packet_ack_interval.max(1);
        let passed_time_us = if self.last_ack_send_time == 0 {
            interval * INITIAL_WINDOW_SIZE as u64
        } else {
            ts.saturating_sub(self.last_ack_send_time).saturating_mul(1000)
        };
        let total = passed_time_us + self.packet_ack_interval_rem;
        let num_packets = total / interval;
        self.packet_ack_interval_rem = total - num_packets * interval;

        // Pacing bounds how much can be confirmed now; the rest is scheduled
        // for later.
        let confirmed_budget = (self.last_confirmed_received_seqn as u64) + num_packets;
        let mut ack_through = self.last_received_seqn;
        if ack_through >= 0 && confirmed_budget < ack_through as u64 {
            ack_through = self.last_confirmed_received_seqn + num_packets as i32;
            if !self.is_ack_send_scheduled {
                let ack_timeout = self.ack_timeout_ms();
                self.schedule_ack(ack_timeout);
            }
        }

        if ack_through < 0 {
            // Nothing has been received yet, so the peer has produced nothing
            // to acknowledge.
            if self.sequence_number == 0 {
                if self.num_resend_attempts > 1 {
                    warn!(
                        sid = self.send_stream_id,
                        "Streaming: no packets received, resetting stream"
                    );
                    self.set_status(StreamStatus::Reset);
                } else {
                    self.num_resend_attempts += 1;
                }
            }
            return;
        }
        if num_packets == 0 {
            return;
        }

        // `ackThrough` is raised across the saved out-of-order packets as far as
        // the pacing budget allows, and every gap in
        // `(last_received_seqn, ackThrough]` is described as a NACK. The sender
        // frees everything `<= ackThrough` that the NACKs do not list, so a hole
        // left undescribed is lost for good. When a run of holes exceeds the 1-byte
        // NACK counter or the packet MTU, `ackThrough` stops before the first
        // undescribed hole and the ACK advertises choking instead.
        let mut nacks: Vec<u32> = Vec::new();
        let mut choking = self.is_choking2 || self.is_choking3;
        let max_nacks = self.max_ack_nacks(2); // The worst case once a 2-byte `DELAY_REQUESTED` option is included.
        let mut next_seqn = self.last_received_seqn as u32 + 1;
        let mut blocked_by_pacing = false;
        for &seqn in self.saved_packets.keys() {
            // Stale entries below the delivered window are skipped as a
            // precaution. A well-formed peer never leaves any, but one stale
            // sequence number once made `seqn - next_seqn` underflow and
            // panicked the whole router (live50, "attempt to subtract with
            // overflow"): the process died mid-request, which the HTTP client
            // saw only as a closed connection.
            if seqn < next_seqn {
                continue;
            }
            if confirmed_budget < seqn as u64 {
                blocked_by_pacing = true;
                break;
            }
            let holes = (seqn - next_seqn) as usize;
            if holes > max_nacks - nacks.len() {
                warn!(
                    sid = self.send_stream_id,
                    seqn, next_seqn, max_nacks, "Streaming: NACK list limit reached"
                );
                choking = true;
                break;
            }
            nacks.extend(next_seqn..seqn);
            next_seqn = seqn + 1;
            ack_through = seqn as i32;
        }
        if blocked_by_pacing && !self.is_ack_send_scheduled {
            let ack_timeout = self.ack_timeout_ms();
            self.schedule_ack(ack_timeout);
        }

        // The option either advertises choking or, at intervals around
        // `REQUEST_IMMEDIATE_ACK_INTERVAL` and with a little variance, requests
        // an immediate ACK.
        let request_immediate_ack = !choking
            && self.last_send_time > 0
            && ts > self.last_send_time + REQUEST_IMMEDIATE_ACK_INTERVAL
            && ts
                > self.last_send_time
                    + REQUEST_IMMEDIATE_ACK_INTERVAL
                    + rand::random::<u64>() % REQUEST_IMMEDIATE_ACK_INTERVAL_VARIANCE;

        let mut flags: u16 = 0;
        let mut options: Vec<u8> = Vec::new();
        if choking || request_immediate_ack {
            flags |= PACKET_FLAG_DELAY_REQUESTED;
            let delay: u16 = if self.is_choking3 {
                DELAY_CHOKING_3
            } else if self.is_choking2 {
                DELAY_CHOKING_2
            } else if choking {
                DELAY_CHOKING
            } else {
                0 // A delay of zero requests an immediate ACK.
            };
            options.extend_from_slice(&delay.to_be_bytes());
        }

        let mut p = Packet::new_header(
            self.send_stream_id,
            self.recv_stream_id,
            0, // Sequence number 0 marks this packet as a pure ACK.
            ack_through.max(0) as u32,
            &nacks,
            flags,
            0, // A pure ACK carries no resend delay.
            &options,
        );
        p.freeze();
        // The diagnostic belongs here, where an ACK is really going out late.
        // Logging it at entry, before the early returns, turned one stuck
        // stream into 2.7 M lines in live148 without a single ACK being sent.
        if was_scheduled && late_ms > 500 {
            debug!(
                sid = self.send_stream_id,
                late_ms,
                rtt_ms = self.rtt as u64,
                "Streaming: scheduled ACK fired late"
            );
        }
        self.emit(&p);
        self.num_sent_acks += 1;
        if request_immediate_ack {
            self.last_send_time = ts;
            self.is_immediate_ack_requested = true;
        }
        self.last_ack_send_time = ts;
        self.last_activity_ms = ts;
        self.last_confirmed_received_seqn = ack_through;
        self.is_choking2 = false;
        self.is_choking3 = false;
        // `is_ack_send_scheduled` was cleared at entry, and a pacing clamp
        // above may have re-armed it for the next ACK; that new arm must
        // survive this return.
        debug!(
            sid = self.send_stream_id,
            nacks = nacks.len(),
            ack_through,
            "Streaming: Quick Ack sent"
        );
    }

    /// The periodic tick, dispatching to the scheduler of the stream's current
    /// state. Each phase mirrors the published scheduler tradition, where a
    /// state owns its own pair of ACK and resend timers.
    pub fn tick(&mut self) {
        match self.status {
            StreamStatus::New => self.scheduler_preconnect(),
            StreamStatus::Connecting => self.scheduler_connecting(),
            StreamStatus::Open => self.scheduler_connected_bulk(),
            StreamStatus::Closing => self.scheduler_closing(),
            StreamStatus::Closed => self.scheduler_closed(),
            StreamStatus::Reset | StreamStatus::Terminated => self.scheduler_dead(),
        }
    }

    /// The preconnect phase: nothing is sent or scheduled yet, save for the empty
    /// `SYN` that a bridge asked for with [`Stream::open`] once its coalescing
    /// window ([`SYN_COALESCE_MS`]) has closed with no client bytes to carry.
    fn scheduler_preconnect(&mut self) {
        if self.syn_delay_until_ms != 0 && now_ms() >= self.syn_delay_until_ms {
            self.send_buffer_flush();
        }
    }

    /// The connecting phase: the SYN is retransmitted with RTO backoff until
    /// the peer answers, while the ACK timer keeps watch over early replies.
    fn scheduler_connecting(&mut self) {
        self.run_ack_timer();
        if self.run_resend_timer() == ResendOutcome::Exhausted {
            // The lease that carried the SYN does not deliver, so the stream
            // reports a connect failure (`take_connect_failures`), whereupon the
            // router marks the lease suspect, rather than holding the request for
            // the full 10-resend budget: at the 9 s SYN timer that meant 99 s per
            // dead lease, and the failures showed all eleven SYNs going to a single
            // gateway.
            warn!(
                sid = self.send_stream_id,
                resends = self.num_resend_attempts,
                dest = %self
                    .remote_dest_key
                    .map(|d| hex::encode(&d[..8]))
                    .unwrap_or_default(),
                metrics = ?self.metrics(),
                "Streaming: SYN unacknowledged after {MAX_SYN_RESENDS} transmissions, abandoning this lease"
            );
            self.handshake_failed_by_network = true;
            self.set_status(StreamStatus::Reset);
        }
    }

    /// The connected bulk phase: the ACK timer and the resend timer run, and
    /// buffered data that the congestion window blocked is flushed again.
    fn scheduler_connected_bulk(&mut self) {
        self.run_ack_timer();
        if !self.send_buffer.is_empty() {
            self.send_buffer_flush();
        }
        if self.run_resend_timer() == ResendOutcome::Exhausted {
            warn!(
                sid = self.send_stream_id,
                metrics = ?self.metrics(),
                "Streaming: too many resend attempts, terminating stream"
            );
            self.set_status(StreamStatus::Reset);
        }
    }

    /// The closing phase: remaining data is drained and then the FIN sent,
    /// retransmitted with backoff until the peer acknowledges it, or given up
    /// on and left in `Closed` for the bridge to reap.
    fn scheduler_closing(&mut self) {
        self.run_ack_timer();
        if !self.send_buffer.is_empty() {
            self.send_buffer_flush();
        }
        if self.status != StreamStatus::Closing {
            return; // The close completed while the buffer was flushing.
        }
        if self.run_resend_timer() == ResendOutcome::Exhausted {
            // A FIN that nobody acknowledges ends the stream quietly. A close
            // issued before the SYN-ACK, however, could never have been delivered
            // at all, and that is a failed handshake for the router to book rather
            // than a silent success.
            if self.send_stream_id == 0 && !self.is_incoming {
                warn!(
                    sid = self.send_stream_id,
                    metrics = ?self.metrics(),
                    "Streaming: close before the SYN-ACK, no transmission was ever answered"
                );
                self.handshake_failed_by_network = true;
                self.set_status(StreamStatus::Reset);
            } else {
                info!(
                    sid = self.send_stream_id,
                    metrics = ?self.metrics(),
                    "Streaming: close not acknowledged, giving up resends"
                );
                self.set_status(StreamStatus::Closed);
            }
        }
    }

    /// The closed phase: whatever the peer still sends before observing our FIN
    /// continues to be acknowledged, and no resends are made, the reference
    /// behaviour likewise ending the stream here.
    fn scheduler_closed(&mut self) {
        self.run_ack_timer();
    }

    /// The dead phase: the stream is gone, and no timer runs.
    fn scheduler_dead(&mut self) {}

    /// Fires the scheduled quick ACK once its deadline has passed, as the
    /// reference behaviour's ACK timer does.
    fn run_ack_timer(&mut self) {
        if self.is_ack_send_scheduled && now_ms() >= self.scheduled_ack_at {
            self.send_quick_ack();
        }
    }

    /// The RTO, in milliseconds, with which the resend timer is armed before
    /// any backoff.
    ///
    /// A stream that has received nothing yet is still doing its handshake, and
    /// the references keep the start-up RTO (one SYN retry every
    /// [`INITIAL_SYN_RTO`]) until the first inbound packet supplies real RTT
    /// samples. Letting a stray small RTO through, `MIN_RTO` being 20 ms, would
    /// burn the resend budget in a few seconds.
    fn base_resend_interval_ms(&self) -> u64 {
        if self.last_received_seqn < 0 {
            self.rto.max(initial_syn_rto_ms()) as u64
        } else {
            self.rto.max(MIN_RTO) as u64
        }
    }

    /// The interval the next timer fire waits after the exponential backoff,
    /// `rto * 2^attempts`, capped at [`MAX_RESEND_DELAY_MS`].
    ///
    /// Re-arming with the measured RTO on every fire spent the whole 10-attempt
    /// budget in about 4.4 s at an RTT of 300 ms, so a 5-second tunnel rebuild
    /// killed the stream without a single packet leaving the router. The SYN keeps
    /// its own 3 s base and now backs off as well, which stretches a dead-lease
    /// connect to about 45 s, inside the reference's 60 s connect window instead of
    /// the 12 s it once received.
    fn backed_off_resend_interval_ms(&self) -> u64 {
        let shift = self.num_resend_attempts.clamp(0, 6) as u32;
        self.base_resend_interval_ms()
            .saturating_mul(1u64 << shift)
            .min(MAX_RESEND_DELAY_MS)
    }

    /// Collapses the congestion window after a resend timeout.
    ///
    /// `ssthresh` becomes half the old window, the slow-start ceiling, and the
    /// window returns to at most [`INITIAL_WINDOW_SIZE`], the reference rule
    /// rather than a full TCP collapse to one packet: a 900 ms path would need
    /// many round trips to climb back from a single packet.
    fn reset_window_after_rto(&mut self) {
        let old = self.window_size.max(MIN_WINDOW_SIZE);
        self.ssthresh = (old / 2.0).max(MIN_WINDOW_SIZE);
        self.window_size = self.window_size.min(INITIAL_WINDOW_SIZE);
        self.window_drop_target_size = 0.0;
        self.last_window_drop_size = old;
        self.is_win_dropped = true; // The window is not dropped twice for the same loss.
        self.is_first_ack = true; // The first RTT sample after the drop is ignored.
        self.window_inc_counter = 0;
        self.num_window_drops += 1;
        self.update_pacing_time();
    }

    /// Retransmits every packet whose RTO has expired, once per RTO, following
    /// the reference resend timer.
    ///
    /// Only the head used to be repeated, so a lost tail, 17 packets for one 32 KiB
    /// garlic, took one round trip per packet to recover. Each fire now repeats
    /// every expired packet within half the flight, at most [`MAX_RESENDS_PER_RTO`]
    /// of them. The interval doubles with each consecutive fire and the window
    /// collapses, so a real outage costs time instead of the stream itself.
    fn run_resend_timer(&mut self) -> ResendOutcome {
        // The SYN came back unsent because no lease set was known yet, and an RTO
        // running now would measure only the time the packet spent in our own
        // outbox. The timer stays frozen until the transport takes the packet, and
        // the connect ends at the cap without blaming any tunnel.
        if self.status == StreamStatus::Connecting
            && self.send_stream_id == 0
            && self.syn_requeued_since_ms != 0
        {
            let now = now_ms();
            if now.saturating_sub(self.syn_requeued_since_ms) < CONNECT_NO_LEASESET_TIMEOUT_MS {
                return ResendOutcome::Idle;
            }
            warn!(
                sid = self.send_stream_id,
                dest = %self
                    .remote_dest_key
                    .map(|d| hex::encode(&d[..8]))
                    .unwrap_or_default(),
                waited_ms = now.saturating_sub(self.syn_requeued_since_ms),
                "Streaming: no lease set arrived for the SYN, abandoning the connect"
            );
            self.syn_requeued_since_ms = 0;
            self.set_status(StreamStatus::Reset);
            return ResendOutcome::Idle;
        }
        // An established stream whose packets sit in our own outbox measures local
        // queue time, not the path, so retransmitting would merely add duplicates
        // to a queue already blocked. The freeze is lifted by
        // `StreamingDestination::note_outbound_sent`, which also restamps the
        // packets; a peer left unreachable at the transport layer for the whole
        // connect window is given up on instead of hanging the stream forever.
        if self.outbox_requeued_since_ms != 0 && self.last_received_seqn >= 0 {
            let now = now_ms();
            if now.saturating_sub(self.outbox_requeued_since_ms) < CONNECT_NO_LEASESET_TIMEOUT_MS {
                return ResendOutcome::Idle;
            }
            warn!(
                sid = self.send_stream_id,
                waited_ms = now.saturating_sub(self.outbox_requeued_since_ms),
                "Streaming: packets stayed in the outbox for the whole window, giving up"
            );
            self.outbox_requeued_since_ms = 0;
            return ResendOutcome::Exhausted;
        }
        // The head of `sent_packets` is read without copying it: a packet not yet
        // due is by far the common case, and cloning about 1.8 KB per tick for
        // nothing was once the hot path.
        let Some((&seqn, first)) = self.sent_packets.first_key_value() else {
            return ResendOutcome::Idle;
        };
        let first_send_time = first.send_time;
        let now = now_ms();
        if self.rto > INITIAL_RTO {
            self.rto = INITIAL_RTO;
        }
        let base_rto = self.base_resend_interval_ms();
        let interval = self.backed_off_resend_interval_ms();
        if now < first_send_time.saturating_add(interval) {
            return ResendOutcome::Idle;
        }
        // A handshake that is still unacknowledged gets a much smaller budget
        // than an established session: nothing more on the same lease can help,
        // and the caller rotates to another lease on the next attempt
        // (`MAX_SYN_RESENDS`).
        let limit = if self.send_stream_id == 0 {
            MAX_SYN_RESENDS
        } else {
            self.max_num_resend_attempts
        };
        if self.num_resend_attempts >= limit {
            return ResendOutcome::Exhausted;
        }
        self.num_resend_attempts += 1;
        if self.send_stream_id == 0 {
            // This SYN will yield no further RTT sample, so the first data RTO
            // starts out conservative.
            self.syn_resent = true;
        }
        // The reference behaviour alternates between a new outbound tunnel and
        // a new remote lease on every resend, since a packet was lost and the
        // path it used is not trustworthy. The outbound tunnel is the
        // destination's pin; the remote lease is `pick_lease`.
        self.update_current_remote_lease();
        // Proposal 171's sender trigger: no ACK arrived within the RTO.
        self.schedule_outbound_tunnel_switch(now);
        self.reset_window_after_rto();
        let burst = (self.sent_packets.len() / 2)
            .clamp(1, MAX_RESENDS_PER_RTO);
        let expired: Vec<u32> = self
            .sent_packets
            .iter()
            .filter(|(_, p)| now.saturating_sub(p.send_time) >= base_rto)
            .map(|(&s, _)| s)
            .take(burst)
            .collect();
        // The head always goes, being the packet for which the timer fired.
        let expired = if expired.contains(&seqn) {
            expired
        } else {
            let mut with_head = vec![seqn];
            with_head.extend(expired.into_iter().take(burst - 1));
            with_head
        };
        for s in expired {
            let Some(p) = self.sent_packets.get_mut(&s) else {
                continue;
            };
            // A resend is marked `resent` only when it fires within 3 RTO of
            // the previous transmission, as the reference behaviour does; later
            // resends stay eligible for RTT sampling.
            p.resent = now < p.send_time.saturating_add(base_rto * 3);
            p.send_time = now;
            p.nack_count = 0;
            let p = p.clone();
            self.num_resent_packets += 1;
            self.emit(&p);
            debug!(sid = self.send_stream_id, seqn = p.seqn(), "Streaming: packet resent (timer)");
        }
        ResendOutcome::Sent
    }

    fn send_close(&mut self) {
        // The FIN carries `SIGNATURE_INCLUDED`, and its options are the bare
        // signature alone, so `optionsSize` equals the signature length; the
        // destination key signs the whole packet with the signature field
        // zeroed.
        let sig_kp = if !self.dont_sign {
            self.signing_key()
        } else {
            None
        };
        let mut flags = PACKET_FLAG_CLOSE;
        let mut options: Vec<u8> = Vec::new();
        if sig_kp.is_some() {
            flags |= PACKET_FLAG_SIGNATURE_INCLUDED;
            options.extend(std::iter::repeat_n(0u8, 64));
        }
        let mut p = Packet::new_header(
            self.send_stream_id,
            self.recv_stream_id,
            self.sequence_number,
            self.last_received_seqn.max(0) as u32,
            &[],
            flags,
            0,
            &options,
        );
        self.sequence_number += 1;
        if let Some(sk) = sig_kp {
            p.sign_at(0, &sk);
        }
        p.send_time = now_ms();
        p.freeze();
        // The FIN is tracked like any sent packet: the receive side
        // acknowledges it, and the reference behaviour retransmits it from its
        // table of sent packets.
        self.sent_packets.insert(p.seqn(), p.clone());
        self.num_sent_packets += 1;
        self.last_activity_ms = p.send_time;
        self.emit(&p);
        debug!(
            sid = self.send_stream_id,
            seqn = p.seqn(),
            "Streaming: FIN sent"
        );
    }

    /// Emits a single `PACKET_FLAG_RESET`, signed by the destination key.
    ///
    /// The reset is not tracked in `sent_packets` and is never retransmitted:
    /// the peer either receives it and drops the stream, or the stream is dead
    /// on both sides by the time a retransmission would help.
    ///
    /// It carries our next sequence number, because one reference convention acts
    /// on a reset only when it arrives in order while another handles the flag
    /// before checking the sequence. Sending the in-order number therefore
    /// satisfies both, whereas a reset with `seq == 0` would be parked by the
    /// in-order rule.
    fn send_reset(&mut self) {
        let sig_kp = if !self.dont_sign {
            self.signing_key()
        } else {
            None
        };
        let mut flags = PACKET_FLAG_RESET;
        let mut options: Vec<u8> = Vec::new();
        let mut sig_offset = None;
        if !self.dont_sign {
            if let Some(identity) = &self.local_identity {
                if sig_kp.is_some() {
                    flags |= PACKET_FLAG_FROM_INCLUDED | PACKET_FLAG_SIGNATURE_INCLUDED;
                    options.extend_from_slice(identity);
                    sig_offset = Some(options.len());
                    options.extend(std::iter::repeat_n(0u8, 64));
                }
            }
        }
        let mut p = Packet::new_header(
            self.send_stream_id,
            self.recv_stream_id,
            self.sequence_number,
            self.last_received_seqn.max(0) as u32,
            &[],
            flags,
            0,
            &options,
        );
        self.sequence_number += 1;
        if let (Some(off), Some(sk)) = (sig_offset, sig_kp) {
            p.sign_at(off, &sk);
        }
        p.send_time = now_ms();
        p.freeze();
        self.num_sent_packets += 1;
        self.last_activity_ms = p.send_time;
        self.emit_control(&p);
        debug!(
            sid = self.send_stream_id,
            seqn = p.seqn(),
            "Streaming: RST sent"
        );
    }

    fn schedule_ack(&mut self, timeout_ms: i32) {
        self.is_ack_send_scheduled = true;
        self.scheduled_ack_at = now_ms() + timeout_ms.max(0) as u64;
    }

    /// The scheduled quick-ACK timeout: `min(RTT/10, ack_delay)`, clamped up to
    /// `MIN_SEND_ACK_TIMEOUT`. The reference behaviour computes the ACK timeout
    /// as one tenth of the RTT, caps it at the ACK delay, and then raises it to
    /// this minimum before scheduling.
    fn ack_timeout_ms(&self) -> i32 {
        cmp::max(
            cmp::min((self.rtt / 10.0) as i32, self.ack_delay),
            MIN_SEND_ACK_TIMEOUT,
        )
    }

    // --- Window and congestion control ---------------------------------------

    /// Grows the congestion window from the ACK credit accumulated by
    /// [`Stream::process_ack`], following the reference growth rule.
    ///
    /// The reference consumes only as much of the credit as the send tick could
    /// use, bounded by its increment counter; consuming the whole batch per ACK
    /// yields the same growth curve and keeps the accounting in one place. Two
    /// deviations are deliberate: the credit is zeroed instead of carried over,
    /// and `last_window_inc_time` is stamped only when the window actually
    /// grows, whereas the reference stamps it on every tick, which makes the
    /// per-RTT cap looser after an idle period but never tighter.
    fn grow_window(&mut self, now_ms: u64) {
        if self.window_inc_counter <= 0 {
            return;
        }
        if self.window_size >= self.max_window_size && self.window_drop_target_size <= 0.0 {
            self.window_inc_counter = 0;
            return;
        }
        let win = if self.window_drop_target_size > 0.0 {
            self.window_drop_target_size
        } else {
            self.window_size
        };
        if win <= 0.0 {
            self.window_inc_counter = 0;
            return;
        }
        let inc = self.window_inc_counter as f32;
        // Below `ssthresh` the window is in slow start: an RTO fire lowers
        // `ssthresh` to half the window and resets the window to one packet, and
        // recovery must then be quick, one packet per acknowledged packet, doubling
        // the window each round trip. Above `ssthresh` the damping formula below is
        // unchanged, and the steady state keeps its behaviour.
        if self.window_drop_target_size <= 0.0
            && self.ssthresh < self.max_window_size
            && win < self.ssthresh
        {
            let grown = (win + inc).min(self.ssthresh).min(self.max_window_size);
            self.window_inc_counter = 0;
            if grown > win {
                self.window_size = grown;
                self.last_window_inc_time = now_ms;
                self.update_pacing_time();
            }
            return;
        }
        let delta = if self.last_window_drop_size > 0.0 && self.last_window_drop_size >= win {
            inc * (1.0 - (1.0 / ((self.last_window_drop_size + PREV_SPEED_KEEP_TIME_COEFF) / win)))
        } else if self.last_window_drop_size > 0.0 && self.last_window_drop_size < win {
            inc * ((win - (self.last_window_drop_size - PREV_SPEED_KEEP_TIME_COEFF)) / win)
        } else {
            inc * ((win - (1.0 - PREV_SPEED_KEEP_TIME_COEFF)) / win)
        };
        // Growth is bounded at `MAX_WINDOW_SIZE_INC_PER_RTT` packets per round
        // trip, the reference ceiling.
        let rtt = (self.rtt as f32).max(1.0);
        let elapsed = if self.last_window_inc_time > 0 {
            now_ms.saturating_sub(self.last_window_inc_time) as f32
        } else {
            rtt
        };
        let max_win = elapsed / (rtt / MAX_WINDOW_SIZE_INC_PER_RTT) + win;
        let new_window = (win + delta).min(max_win).min(self.max_window_size);
        self.window_inc_counter = 0;
        if new_window > win {
            self.window_size = new_window;
            self.last_window_inc_time = now_ms;
            self.update_pacing_time();
        }
    }

    /// Lowers the congestion window towards a target derived from the RTT
    /// ratio, following the reference window-drop rule. The actual resize waits
    /// until in-flight packets drain below that target.
    fn process_window_drop(&mut self) {
        let slow = self.slow_rtt.max(1.0);
        if self.window_drop_target_size > 0.0 {
            self.last_window_drop_size = (self.window_drop_target_size as f64
                * ((self.min_rtt + self.jitter * 6.0) / slow)) as f32;
            // A smaller RTT raises the target, so the stream begins sending
            // faster when the RTT decreases.
            self.window_drop_target_size =
                (self.last_window_drop_size as f64 * self.min_rtt / slow) as f32;
        } else {
            self.last_window_drop_size =
                (self.window_size as f64 * ((self.min_rtt + self.jitter * 6.0) / slow)) as f32;
            self.window_drop_target_size =
                (self.window_size as f64 * self.min_rtt / slow) as f32;
        }
        if self.window_drop_target_size < MIN_WINDOW_SIZE {
            self.window_drop_target_size = MIN_WINDOW_SIZE;
        }
        self.window_inc_counter = 0; // Window growth is disabled for now.
        self.is_first_ack = true; // The first RTT sample is ignored.
        self.is_win_dropped = true; // The window is not dropped twice for the same loss.
        self.num_window_drops += 1;
        self.update_pacing_time();
    }

    /// Resets the window to its initial size, as the reference behaviour does
    /// when the peer chokes.
    fn reset_window_size(&mut self) {
        self.rto = INITIAL_RTO;
        if !self.is_client_choked {
            if self.window_size > INITIAL_WINDOW_SIZE {
                self.window_drop_target_size = INITIAL_WINDOW_SIZE;
                self.is_win_dropped = true;
            } else {
                self.window_size = INITIAL_WINDOW_SIZE;
            }
        }
        self.last_window_drop_size = 0.0;
        self.is_first_rtt_sample = true;
        self.is_first_ack = true;
        self.window_inc_counter = 0; // Window growth is disabled for now.
        self.is_win_dropped = true; // The window is not dropped twice for the same loss.
        self.update_pacing_time();
    }

    /// Recomputes the per-packet pacing time from the RTT and the window size,
    /// following the reference pacing rule.
    ///
    /// Before the first reliable RTT sample there is nothing from which to derive a
    /// rate, so the start-up phase uses [`STARTUP_PACING_TIME`].
    fn update_pacing_time(&mut self) {
        if pacing_disabled() {
            self.pacing_time = 0;
            return;
        }
        if self.startup_pacing {
            self.pacing_time = STARTUP_PACING_TIME;
            if self.pacing_time < self.min_pacing_time {
                self.pacing_time = self.min_pacing_time;
            }
            return;
        }
        let mut rtt = self.min_rtt;
        if self.is_win_dropped {
            rtt = self.slow_rtt;
        }
        let div = if self.window_drop_target_size > 0.0 {
            self.window_drop_target_size
        } else {
            self.window_size
        };
        if div > 0.0 {
            self.pacing_time = (rtt * 1000.0 / div as f64).round() as u64;
            if self.min_pacing_time > 0 && self.pacing_time < self.min_pacing_time {
                self.pacing_time = self.min_pacing_time;
            }
        }
    }

    /// Asks the router to move this stream off its current remote lease, a
    /// request made when a duplicate arrives or a packet must be retransmitted,
    /// since the path in use is losing packets. The destination context owns
    /// lease selection, so the stream merely records the request and the
    /// streaming bridge consumes it
    /// ([`StreamingDestination::take_remote_lease_changes`]).
    fn update_current_remote_lease(&mut self) {
        self.remote_lease_change = true;
    }

    // --- Receive helpers -----------------------------------------------------

    fn concatenate_packets(&mut self, buf: &mut [u8]) -> usize {
        let mut offset = 0;
        while offset < buf.len() {
            let Some(p) = self.receive_queue.front_mut() else {
                break;
            };
            let payload_len = p.payload_len();
            if payload_len == 0 {
                self.receive_queue.pop_front();
                continue;
            }
            let to_copy = cmp::min(payload_len, buf.len() - offset);
            buf[offset..offset + to_copy].copy_from_slice(&p.payload()[..to_copy]);
            offset += to_copy;
            self.receive_queue_bytes -= to_copy;
            if to_copy == payload_len {
                self.receive_queue.pop_front();
            } else {
                // A short caller buffer must not cause the head packet to be
                // replayed from its start on the next read, so the consumption
                // cursor advances into the payload.
                p.payload_offset += to_copy;
                break;
            }
        }
        offset
    }
}

// --- StreamingDestination ----------------------------------------------------

/// Follow-on packets kept in the interval before their SYN arrives, bounded as
/// [`MAX_SAVED_PACKET_STREAMS`] and [`SAVED_PACKETS_TTL_MS`] describe.
#[derive(Debug)]
pub struct SavedPreSyn {
    /// The arrival time, in milliseconds, of the first packet, from which the
    /// TTL is measured.
    pub at_ms: u64,
    /// Buffered packets paired with the authenticated sender that delivered
    /// them, since a packet may be replayed only into a stream opened by the
    /// same peer.
    pub packets: Vec<(Packet, [u8; 32])>,
}

/// One destination's stream backlog at the end of a
/// [`StreamingDestination::tick`].
///
/// A router hosts several destinations at once, the built-in ones, SAM, BOB and
/// I2CP among them, all sharing the process-wide gauges; `tick` therefore reports
/// its numbers instead of publishing them, and whoever ticks every destination
/// folds the snapshots together and writes the gauges once.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StreamBacklogSnapshot {
    /// Streams in the destination's table, counting every non-terminal state.
    pub live_streams: u64,
    /// Send buffers still waiting to be put on the wire, summed across the
    /// streams.
    pub send_items: u64,
    /// The bytes those waiting send buffers hold.
    pub send_bytes: u64,
    /// The age, in milliseconds, of the oldest unacknowledged send buffer,
    /// taken over the worst stream.
    pub send_oldest_ms: u64,
    /// Packets that have been received but not yet read by the application.
    pub recv_items: u64,
    /// The bytes those unread packets hold.
    pub recv_bytes: u64,
    /// The age, in milliseconds, of the oldest unread received packet, taken
    /// over the worst stream.
    pub recv_oldest_ms: u64,
}

/// Everything a single [`StreamingDestination::tick_and_collect`] pass has
/// produced: the backlog snapshot together with the connect and lease events
/// the router acts upon.
#[derive(Debug, Default)]
pub struct TickReport {
    /// This destination's backlog as observed in the pass.
    pub backlog: StreamBacklogSnapshot,
    /// The destinations whose outgoing handshake failed for a network reason,
    /// as [`StreamingDestination::take_connect_failures`] describes them.
    pub failed: Vec<[u8; 32]>,
    /// The destinations whose outgoing stream received its SYN-ACK, as
    /// [`StreamingDestination::take_connect_successes`] describes them.
    pub connected: Vec<[u8; 32]>,
    /// The destinations asking for another remote lease, as
    /// [`StreamingDestination::take_remote_lease_changes`] describes them.
    pub lease_changes: Vec<[u8; 32]>,
}

/// Records a network-reason handshake failure of `st`, once.
fn collect_connect_failure(st: &mut Stream, out: &mut Vec<[u8; 32]>) {
    if st.connect_failure_reported || st.send_stream_id != 0 || !st.handshake_failed_by_network {
        return;
    }
    let Some(dest) = st.remote_dest_key else {
        return;
    };
    if matches!(
        st.status,
        StreamStatus::Reset | StreamStatus::Terminated | StreamStatus::Closed
    ) {
        st.connect_failure_reported = true;
        out.push(dest);
    }
}

/// Records, once, that `st` reached the peer.
fn collect_connect_success(st: &mut Stream, out: &mut Vec<[u8; 32]>) {
    if st.connect_success_reported || st.is_incoming || st.send_stream_id == 0 {
        return;
    }
    st.connect_success_reported = true;
    if let Some(dest) = st.remote_dest_key {
        out.push(dest);
    }
}

/// Records that `st` wants another remote lease, once for each destination.
fn collect_lease_change(st: &mut Stream, out: &mut Vec<[u8; 32]>) {
    if !st.remote_lease_change {
        return;
    }
    st.remote_lease_change = false;
    if let Some(dest) = st.remote_dest_key {
        if !out.contains(&dest) {
            out.push(dest);
        }
    }
}

/// The live streaming-layer MTU of one hosted destination.
///
/// `local_mtu` is the endpoint MTU handed to every stream, while the
/// `effective_*` values are `min(local_mtu, peer MAX_PACKET_SIZE)` taken per
/// open stream, so that a peer-limited destination becomes visible without
/// reading each stream in turn.
///
/// `open_streams` counts table entries, which is not the number of connections the
/// application can use: a stream still waiting for its SYN-ACK occupies the table,
/// and so does one that has already reached a terminal state and waits for the
/// sweep to reap it. `established_streams` is the first number, and
/// `pending_streams` and `terminating_streams` split the difference.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StreamingMtuStats {
    pub local_mtu: usize,
    /// Streams in the table, in whatever state they stand.
    pub open_streams: usize,
    /// Streams in [`StreamStatus::Open`], the ones carrying data now.
    pub established_streams: usize,
    /// Streams that have not completed their handshake yet, whether in
    /// [`StreamStatus::New`] or [`StreamStatus::Connecting`].
    pub pending_streams: usize,
    /// Streams already in a terminal state, whether [`StreamStatus::Reset`],
    /// [`StreamStatus::Closed`] or [`StreamStatus::Terminated`], that the sweep
    /// has not yet removed.
    pub terminating_streams: usize,
    pub effective_min: usize,
    pub effective_avg: usize,
    pub effective_max: usize,
    pub peer_limited_streams: usize,
    /// The smallest peer-advertised `MAX_PACKET_SIZE` that falls below our own
    /// MTU.
    pub remote_min: Option<usize>,
}

/// One incoming stream waiting in [`StreamingDestination::pending_incoming`],
/// in arrival order.
///
/// Every entry is handed to at most one acceptor:
/// [`StreamingDestination::accept_incoming`] pops from the front and refuses any
/// entry whose stream died or ended while it waited, so a late acceptor never
/// receives a closed connection and a burst cannot starve the oldest stream.
#[derive(Debug)]
pub struct PendingIncoming {
    /// A `Weak` reference, because `streams` owns the stream: a stream that
    /// died before the application claimed it simply disappears from the queue.
    stream: Weak<Mutex<Stream>>,
    /// The stream's key in [`StreamingDestination::streams`], which is our send
    /// id.
    stream_key: u32,
    /// The peer's send id from its SYN, the key in
    /// [`StreamingDestination::incoming_streams`]; it is released when the
    /// entry is dropped, so the peer may use it again.
    peer_id: u32,
    /// The payload bytes held by the stream when it was last measured.
    bytes: usize,
}

impl PendingIncoming {
    /// The stream, provided it is still alive.
    pub fn stream(&self) -> Option<Arc<Mutex<Stream>>> {
        self.stream.upgrade()
    }

    /// The payload bytes measured when the entry was queued or most recently
    /// swept.
    pub fn bytes(&self) -> usize {
        self.bytes
    }
}

/// Manages a collection of streams belonging to one local destination,
/// receiving Garlic-encapsulated streaming data and dispatching it to the
/// appropriate stream.
pub struct StreamingDestination {
    /// All live streams, keyed by the peer's send id, which is our
    /// `recv_stream_id`. The key is unique within a destination, so an inbound
    /// packet costs one hash lookup instead of a linear scan that locked every
    /// stream in turn.
    pub streams: HashMap<u32, Arc<Mutex<Stream>>>,
    /// Incoming streams indexed by the receive field of the SYN, which is our
    /// send id, so that a duplicate SYN is detected in O(1). The reference is
    /// `Weak`, since `streams` owns the stream and a reaped stream therefore
    /// leaves no stale index entry behind.
    pub incoming_streams: HashMap<u32, Weak<Mutex<Stream>>>,
    /// Accepted incoming streams waiting for the application, oldest first: the
    /// accept queue is FIFO, so a burst of arrivals cannot make an old connection
    /// wait behind the newest ones.
    pub pending_incoming: VecDeque<PendingIncoming>,
    /// A counter incremented once per queued incoming stream, which the SAM and BOB
    /// acceptors watch instead of polling every 200 ms. A counter was chosen rather
    /// than `Notify` because a burst must wake every waiting acceptor, whereas
    /// `Notify` may store only a single permit.
    incoming_wake: tokio::sync::watch::Sender<u64>,
    /// The payload bytes of `pending_incoming` as measured at queue time and by
    /// the last `Self::sweep_pending_incoming` pass: the enqueue path checks
    /// this lower bound cheaply, and the per-tick sweep keeps it exact.
    pending_bytes: usize,
    /// Follow-on packets that arrived before their SYN, keyed by the receive
    /// stream id.
    pub saved_packets: HashMap<u32, SavedPreSyn>,
    /// The shared queue of outbound packets.
    pub outbox: Outbox,
    /// Our serialized `IdentityEx`, the FROM option of SYN and SYN-ACK, shared with
    /// every stream through an `Arc`.
    pub local_identity: Option<std::sync::Arc<[u8]>>,
    /// Our Ed25519 signing key, derived once from the seed that
    /// [`Self::set_local_identity`] receives and then shared with every stream.
    pub local_signing_key: Option<std::sync::Arc<i2p_core::ed25519_dalek::SigningKey>>,
    /// Pending ECHO pings sent from this destination, as `(peer, sent_at_ms)`
    /// pairs. The BOB `ping` command polls the result through
    /// [`Self::take_pong`].
    pub pending_pings: Vec<([u8; 32], u64)>,
    /// Completed pongs, as `(peer, round-trip ms)` pairs.
    pub pong_results: Vec<([u8; 32], u64)>,
    /// The requeue backoff of each remote destination. A destination whose send
    /// failed holds its packets back until its own pause expires, while the
    /// client's other peers remain unaffected.
    pub requeue: HashMap<[u8; 32], RequeueState>,
    /// Remote destinations whose ordered outbound work a flush worker owns at this
    /// moment.
    ///
    /// While a peer is claimed, its packets stay in the outbox instead of being
    /// drained into a second task, so at most one ordered send per
    /// `(local destination, remote destination)` is ever in flight. The claim
    /// lives in this endpoint instance, the session generation that drained the
    /// packets, so a late completion from an old owner can only requeue into
    /// its own queue.
    sending: std::collections::HashSet<[u8; 32]>,
    /// Remote identities learned from verified lease sets, keyed by destination
    /// hash and seeded into each stream as it is constructed. A peer signs its
    /// packets without the FROM option once it knows we hold its identity: the
    /// reference behaviour sends FROM on the SYN only, and the reset paths send
    /// none at all, so a stream that never saw a FROM option cannot verify the
    /// first reply and resets.
    pub remote_ids: Option<RemoteIdentityMap>,
    /// The number of live, non-terminal streams per remote destination, from which
    /// the per-peer ceiling [`MAX_STREAMS_PER_PEER`] keeps one authenticated peer
    /// from filling the table. The counts are recomputed by [`Self::cleanup_at`],
    /// which also removes streams.
    peer_streams: HashMap<[u8; 32], usize>,
    /// A drain pass that could take nothing because every queued packet belonged to
    /// a paused peer, remembered as the packet count it observed and the instant
    /// the earliest pause ends. While both still hold, the 5 ms pass returns
    /// without visiting a single peer queue.
    drain_idle: Option<(usize, u64)>,
    /// Wakes the router's outbound flush loop whenever a stream of this destination
    /// queues a packet; every stream receives a copy of the handle.
    outbox_notify: Option<Arc<tokio::sync::Notify>>,
    /// The ledger of outbox and in-flight reservations, shared with every stream
    /// belonging to this destination.
    ledger: Arc<OutboxLedger>,
    /// The MTU handed to every stream of this destination (see
    /// [`Stream::set_mtu`]). The router sets [`crate::STREAMING_MTU_RATCHETS`],
    /// since its streams ride inside ECIES ratchet messages, while unit tests
    /// keep the plain [`STREAMING_MTU`].
    pub mtu: usize,
    /// When [`Self::tick`] last ran, kept for [`Self::tick_if_due`]: bridges
    /// waiting on a handshake share the destination with the router's flush loop
    /// and with one another, and none of them may multiply the full stream walk.
    /// The value is `None` until the first tick.
    last_tick_at: Option<std::time::Instant>,
}

/// Remote destination identities keyed by hash, held as `IdentityEx` bytes and
/// filled from the verified lease sets the destination context adopts.
pub type RemoteIdentityMap = std::sync::Arc<std::sync::Mutex<std::collections::HashMap<[u8; 32], Vec<u8>>>>;

impl Default for StreamingDestination {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for StreamingDestination {
    fn drop(&mut self) {
        // Once the destination is gone nothing can deliver what is still reserved,
        // so the whole remainder returns to the router budget and new work is
        // refused, lest a stream handle outliving us grow an undrained queue.
        self.ledger.release_all();
        // The outbox gauge is process-wide and only a drain decrements it, so a
        // destination removed with packets still queued used to leave them counted
        // forever. Taking them here empties the shared queue as well, leaving a
        // flush task that outlives the destination nothing to double-count.
        if let Ok(mut q) = self.outbox.lock() {
            for p in q.drain(..) {
                i2p_metrics::METRICS
                    .stream_outbox
                    .pop(p.bytes.len() as u64);
            }
        }
    }
}

/// Verifies an ECHO ping that is not bound to any stream: the FROM and
/// SIGNATURE options must both be present, and the signature must be valid for
/// the packet's identity, as the reference option processing requires; the
/// sender's destination hash is returned.
fn verify_unbound_packet(packet: &Packet) -> Option<[u8; 32]> {
    if !packet.is_from_included() || !packet.is_signature_included() || packet.is_offline_signature()
    {
        return None;
    }
    let opts = packet.options_offset();
    let identity = i2p_core::IdentityEx::from_bytes(&packet.buf[opts..packet.payload_offset])?;
    let consumed = identity.full_len();
    let sig_len = identity.signature_len();
    if opts + consumed + sig_len != packet.payload_offset {
        return None; // The option layout is unexpected.
    }
    if !packet.verify_at_identity(consumed, &identity) {
        return None;
    }
    Some(*identity.ident_hash())
}

impl StreamingDestination {
    pub fn new() -> Self {
        Self {
            streams: HashMap::new(),
            incoming_streams: HashMap::new(),
            pending_incoming: VecDeque::new(),
            incoming_wake: tokio::sync::watch::channel(0u64).0,
            pending_bytes: 0,
            saved_packets: HashMap::new(),
            outbox: new_outbox(),
            local_identity: None,
            local_signing_key: None,
            pending_pings: Vec::new(),
            pong_results: Vec::new(),
            requeue: HashMap::new(),
            sending: std::collections::HashSet::new(),
            peer_streams: HashMap::new(),
            drain_idle: None,
            remote_ids: None,
            outbox_notify: None,
            ledger: Arc::new(OutboxLedger::new(
                OutboxLimits::new(MAX_OUTBOX_PACKETS_PER_PEER, MAX_OUTBOX_BYTES_PER_PEER),
                OutboxLimits::new(
                    MAX_OUTBOX_PACKETS_PER_DESTINATION,
                    MAX_OUTBOX_BYTES_PER_DESTINATION,
                ),
                None,
            )),
            mtu: STREAMING_MTU,
            last_tick_at: None,
        }
    }

    /// An endpoint whose outbox reservations also draw on a shared whole-router
    /// budget. The router creates that budget once and hands it to every hosted
    /// destination, so the count of sessions cannot multiply the per-destination
    /// ceilings.
    pub fn with_router_budget(router: Arc<RouterOutboxBudget>) -> Self {
        let mut endpoint = Self::new();
        endpoint.ledger = Arc::new(OutboxLedger::new(
            OutboxLimits::new(MAX_OUTBOX_PACKETS_PER_PEER, MAX_OUTBOX_BYTES_PER_PEER),
            OutboxLimits::new(
                MAX_OUTBOX_PACKETS_PER_DESTINATION,
                MAX_OUTBOX_BYTES_PER_DESTINATION,
            ),
            Some(router),
        ));
        endpoint
    }

    /// An endpoint carrying an explicitly built ledger, for tests and custom
    /// wiring.
    pub fn with_outbox_ledger(ledger: Arc<OutboxLedger>) -> Self {
        let mut endpoint = Self::new();
        endpoint.ledger = ledger;
        endpoint
    }

    /// A snapshot of this destination's outbox reservations: what waits in the
    /// queue, what a drain handed to the transport, what a peer's backoff holds
    /// back, and what was refused. A `queued_bytes` of zero does not mean "nothing
    /// pending" while `inflight_bytes` is non-zero, and `paused_bytes` is part of
    /// `queued_bytes` rather than a fourth stage.
    ///
    /// The paused portion walks only the queues of paused peers, bounded by
    /// [`MAX_OUTBOX_PACKETS_PER_DESTINATION`], so this remains a console-rate
    /// call and never a per-packet one.
    pub fn outbox_stats(&self) -> OutboxQueueStats {
        let mut stats = self.ledger.stats();
        let now = now_ms();
        if let Ok(q) = self.outbox.lock() {
            if let Some(stamp) = q.head_stamp() {
                stats.oldest_age_ms = now.saturating_sub(stamp);
            }
            for dest in q.peers() {
                if self.requeue.get(dest).is_some_and(|s| s.is_paused(now)) {
                    let (packets, bytes) = q.peer_usage(dest);
                    stats.paused_packets += packets;
                    stats.paused_bytes += bytes;
                }
            }
        }
        stats
    }

    /// Sets the MTU of every stream of this destination, live streams included
    /// ([`Stream::set_mtu`]). The router uses
    /// [`crate::STREAMING_MTU_RATCHETS`], since its streaming packets travel
    /// inside ECIES ratchet garlic messages.
    pub fn set_mtu(&mut self, mtu: usize) {
        self.mtu = mtu.clamp(MIN_DATA_PACKET_SIZE, MAX_PACKET_SIZE);
        for s in self.streams.values() {
            if let Ok(mut st) = s.lock() {
                st.set_mtu(self.mtu);
            }
        }
    }

    /// A live MTU snapshot of this destination.
    ///
    /// Each stream is locked only briefly to read its two MTU values, and no
    /// stream lock is ever held across an await; the caller may hold the
    /// destination lock, the only asynchronous lock in the pair.
    pub fn mtu_stats(&self) -> StreamingMtuStats {
        let mut stats = StreamingMtuStats {
            local_mtu: self.mtu,
            ..Default::default()
        };
        let mut sum: u64 = 0;
        let mut counted: usize = 0;
        for stream in self.streams.values() {
            let Ok(st) = stream.lock() else { continue };
            match st.status {
                StreamStatus::Open => stats.established_streams += 1,
                s if s.is_terminal() => stats.terminating_streams += 1,
                _ => stats.pending_streams += 1,
            }
            let effective = st.effective_mtu();
            if counted == 0 {
                stats.effective_min = effective;
                stats.effective_max = effective;
            } else {
                stats.effective_min = stats.effective_min.min(effective);
                stats.effective_max = stats.effective_max.max(effective);
            }
            sum += effective as u64;
            counted += 1;
            let remote = st.remote_max_packet_size;
            if remote > 0 && remote < st.mtu {
                stats.peer_limited_streams += 1;
                stats.remote_min = Some(stats.remote_min.map_or(remote, |m| m.min(remote)));
            }
        }
        stats.open_streams = counted;
        stats.effective_avg = if counted == 0 {
            0
        } else {
            (sum / counted as u64) as usize
        };
        stats
    }

    /// Attaches the remote identity source derived from lease sets (see
    /// [`StreamingDestination::remote_ids`]). Existing streams that have not
    /// yet learned a peer identity adopt it on their next packet.
    pub fn set_remote_identity_source(&mut self, ids: RemoteIdentityMap) {
        self.remote_ids = Some(ids);
    }

    /// Seeds `st.remote_identity` from the identity source when the stream has
    /// not yet learned it from a FROM option.
    fn apply_remote_identity(&self, st: &mut Stream, dest: &[u8; 32]) {
        if st.remote_identity.is_some() {
            return;
        }
        let Some(ids) = self.remote_ids.as_ref() else {
            return;
        };
        let identity = ids
            .lock()
            .ok()
            .and_then(|m| m.get(dest).cloned());
        if let Some(bytes) = identity {
            if let Some(identity) = i2p_core::IdentityEx::from_bytes(&bytes) {
                // The lease-set map is keyed by the remote static key of the
                // ratchet session, and an identity that does not hash to the
                // stream's destination must not be adopted.
                if identity.ident_hash() == dest {
                    st.remote_identity = Some(identity);
                }
            }
        }
    }

    /// Sets the destination's identity, used to sign outgoing first packets (SYN,
    /// SYN-ACK and FIN) and to advertise the FROM option. Every stream created
    /// afterwards, as well as every live stream, adopts it. The signing key is
    /// derived here once and shared through an `Arc`.
    pub fn set_local_identity(&mut self, identity: Vec<u8>, signing_key_seed: Vec<u8>) {
        let identity: std::sync::Arc<[u8]> = std::sync::Arc::from(identity);
        let signing_key = signing_key_from_seed(&signing_key_seed).map(std::sync::Arc::new);
        self.local_identity = Some(std::sync::Arc::clone(&identity));
        self.local_signing_key = signing_key.clone();
        for s in self.streams.values() {
            if let Ok(mut st) = s.lock() {
                if st.local_identity.is_none() {
                    st.adopt_identity(
                        std::sync::Arc::clone(&identity),
                        signing_key.clone(),
                    );
                }
            }
        }
    }

    /// Applies the destination identity to a freshly created stream, and only when
    /// the stream has none yet, so that the per-packet call on an established
    /// stream costs one branch instead of two copies.
    fn apply_identity(&self, st: &mut Stream) {
        if st.local_identity.is_none() {
            if let Some(identity) = &self.local_identity {
                st.adopt_identity(
                    std::sync::Arc::clone(identity),
                    self.local_signing_key.clone(),
                );
            }
        }
        st.outbox_notify = self.outbox_notify.clone();
        if st.outbox_ledger.is_none() {
            st.outbox_ledger = Some(Arc::clone(&self.ledger));
        }
        st.mtu = self.mtu;
    }

    /// Queues one destination-originated packet, a pong or an ECHO ping, through
    /// the reservation ledger. A refusal drops it like a lost datagram: the peer
    /// will retry its ping, and nothing grows in memory.
    fn queue_outbound(&self, dest: [u8; 32], port: u16, bytes: Bytes) -> bool {
        if self.ledger.queue(&self.outbox, dest, port, bytes) {
            true
        } else {
            debug!(
                dest = ?dest,
                "Streaming: outbox reservation refused; destination packet dropped"
            );
            false
        }
    }

    /// Wakes the router's outbound flush loop whenever a stream of this destination
    /// queues a packet, so that a SYN or a chunk written by a client leaves at once
    /// rather than on the next periodic pass. Live streams adopt it as well, so it
    /// may be set after the endpoint was built.
    pub fn set_outbox_notify(&mut self, notify: Arc<tokio::sync::Notify>) {
        for s in self.streams.values() {
            if let Ok(mut st) = s.lock() {
                st.outbox_notify = Some(Arc::clone(&notify));
            }
        }
        self.outbox_notify = Some(notify);
    }

    /// The outbox shared with the transport bridge.
    pub fn outbox(&self) -> Outbox {
        Arc::clone(&self.outbox)
    }

    /// Handles a `DataMessage` payload arriving through Garlic routing; `from`
    /// is the sender's destination hash, used for replies such as a SYN-ACK.
    pub fn handle_data_message_payload(&mut self, data: &[u8], from: &[u8; 32]) {
        let Ok(packet) = Packet::from_bytes(data) else {
            debug!(len = data.len(), "Streaming: undecodable packet");
            return;
        };
        self.handle_data_packet(packet, from);
    }

    /// [`handle_data_message_payload`](Self::handle_data_message_payload) for a
    /// caller that has already parsed the packet: the router's inbound path parses
    /// once to reject and log undecodable payloads, and previously the same bytes
    /// were parsed a second time here.
    pub fn handle_data_packet(&mut self, packet: Packet, from: &[u8; 32]) {
        let send_id = packet.send_stream_id();
        if send_id != 0 {
            let found = self.streams.get(&send_id).cloned();
            match found {
                Some(stream) => {
                    if let Ok(mut st) = stream.lock() {
                        // The transport has authenticated `from`, deriving the
                        // destination hash from the ratchet session's static key,
                        // yet the stream must still belong to that peer: the only
                        // other discriminator is the 32-bit stream id, which any
                        // other authenticated destination could guess.
                        match st.remote_dest_key {
                            None => st.remote_dest_key = Some(*from),
                            Some(owner) if owner == *from => {}
                            Some(_) => {
                                debug!(
                                    send_id,
                                    "Streaming: packet from a different destination dropped"
                                );
                                return;
                            }
                        }
                        st.session_authenticated = true;
                        self.apply_identity(&mut st);
                        self.apply_remote_identity(&mut st, from);
                        st.handle_next_packet(packet);
                    }
                }
                None => {
                    if packet.is_echo() {
                        // An ECHO ping naming an unknown stream is answered
                        // with a pong: send id 0, the ping's send id in the
                        // receive field, and the ECHO flag, as the reference
                        // behaviour replies. The sender must be authentic,
                        // which means the FROM option and a valid signature,
                        // and bound to the peer the transport authenticated.
                        if let Some(peer) = verify_unbound_packet(&packet) {
                            if peer != *from {
                                debug!("Streaming: ping identity does not match the sender");
                                return;
                            }
                            let mut pong = Packet::new_header(
                                0,
                                packet.send_stream_id(),
                                0,
                                0,
                                &[],
                                PACKET_FLAG_ECHO,
                                0,
                                &[],
                            );
                            if !packet.payload().is_empty() {
                                pong.append_payload(packet.payload());
                            }
                            pong.freeze();
                            debug!("Streaming: ping answered with pong");
                            self.queue_outbound(peer, 0, pong.wire_bytes());
                        } else {
                            debug!("Streaming: unauthenticated ping dropped");
                        }
                    } else {
                        debug!(send_id, "Streaming: packet for unknown stream");
                    }
                }
            }
            return;
        }

        if packet.is_echo() {
            // A pong completes a pending ping from this peer and records its
            // round-trip time, as the reference destination does.
            if let Some(pos) = self.pending_pings.iter().position(|(d, _)| d == from) {
                let (_, sent) = self.pending_pings.remove(pos);
                let rtt = now_ms().saturating_sub(sent);
                debug!(rtt, "Streaming: pong received");
                self.pong_results.push((*from, rtt));
            } else {
                debug!("Streaming: pong received");
            }
            return;
        }

        if packet.is_syn() && packet.seqn() == 0 {
            // A new incoming stream is being opened.
            if !packet.is_from_included() {
                // A SYN without FROM carries no authenticated peer identity,
                // and the reference behaviour rejects it.
                debug!("Streaming: SYN without FROM dropped");
                return;
            }
            let recv_id = packet.recv_stream_id();
            if recv_id == 0 {
                // A SYN naming stream 0 is malformed. Accepting it once created a
                // stream with `send_stream_id == 0`, after which the duplicate
                // check below (`st.send_stream_id == 0`) matched every later SYN,
                // so a single packet silently shut out every incoming connection.
                debug!("Streaming: SYN with recv_stream_id 0 dropped");
                return;
            }
            let already = self.incoming_streams.get(&recv_id).is_some_and(|w| {
                w.upgrade()
                    .map(|s| {
                        s.try_lock()
                            .map(|st| !st.status.is_terminal())
                            .unwrap_or(true)
                    })
                    .unwrap_or(false)
            });
            if already {
                // A retransmitted SYN suggests the SYN-ACK was lost; the
                // stream, if one exists, will send again on its own timer.
                debug!(recv_id, "Streaming: duplicate SYN dropped");
                return;
            }
            // These are the stream-table ceilings: without them a single
            // authenticated peer could open connections until the host ran out of
            // memory. Both counts are conservative, since a stream that has already
            // ended but has not been reaped still occupies its slot.
            if self.streams.len() >= MAX_STREAMS_PER_DESTINATION {
                debug!(
                    streams = self.streams.len(),
                    recv_id, "Streaming: destination stream limit reached, SYN dropped"
                );
                return;
            }
            if self
                .peer_streams
                .get(from)
                .copied()
                .unwrap_or(0)
                >= MAX_STREAMS_PER_PEER
            {
                debug!(
                    peer = ?from,
                    recv_id, "Streaming: peer stream limit reached, SYN dropped"
                );
                return;
            }
            let stream = Arc::new(Mutex::new(Stream::new_incoming(self.outbox())));
            let recv_stream_id;
            {
                let Ok(mut st) = stream.lock() else { return };
                // `recv_stream_id` is the key into `streams`, so it must be
                // unique; a collision would route the peer's packets to another
                // stream.
                st.recv_stream_id = self.fresh_recv_stream_id();
                st.remote_dest_key = Some(*from);
                st.session_authenticated = true;
                self.apply_identity(&mut st);
                // The destination-hash NACK guess is checked while the stream
                // still has no send id, exactly as on the outgoing path;
                // checking it first keeps a misrouted SYN from reserving a
                // stream.
                if !st.syn_destination_matches(&packet) {
                    debug!(recv_id, "Streaming: SYN for another destination dropped");
                    return;
                }
                st.send_stream_id = recv_id;
                st.handle_next_packet(packet);
                if st.status == StreamStatus::Terminated {
                    debug!(recv_id, "Streaming: incoming SYN rejected");
                    return;
                }
                recv_stream_id = st.recv_stream_id;
            }
            if let Some(saved) = self.saved_packets.remove(&recv_id) {
                if now_ms().saturating_sub(saved.at_ms) < SAVED_PACKETS_TTL_MS {
                    if let Ok(mut st) = stream.lock() {
                        // A pre-SYN packet is replayed only for the peer that
                        // opened the stream, because another authenticated
                        // sender may have guessed the same stream id.
                        for (p, saved_from) in saved.packets {
                            if saved_from == *from {
                                st.handle_next_packet(p);
                            }
                        }
                    }
                }
            }
            debug!(recv_id, "Streaming: new incoming stream");
            self.streams.insert(recv_stream_id, Arc::clone(&stream));
            *self.peer_streams.entry(*from).or_insert(0) += 1;
            self.incoming_streams
                .insert(recv_id, Arc::downgrade(&stream));
            let bytes = stream
                .lock()
                .map(|st| st.receive_queue_bytes)
                .unwrap_or_default();
            self.pending_incoming.push_back(PendingIncoming {
                stream: Arc::downgrade(&stream),
                stream_key: recv_stream_id,
                peer_id: recv_id,
                bytes,
            });
            self.pending_bytes += bytes;
            // The wakeup is broadcast: every waiting acceptor looks at the queue
            // again, and whoever arrives first owns the stream.
            self.incoming_wake.send_modify(|n| *n = n.wrapping_add(1));
            if self.pending_incoming.len() > MAX_PENDING_INCOMING_BACKLOG
                || self.pending_bytes > MAX_PENDING_INCOMING_BYTES
            {
                // The queue is bounded at its source rather than at the next
                // tick: the excess is closed from the head and leaves both
                // tables.
                self.sweep_pending_incoming(now_ms());
            }
            return;
        }

        // A peer that has not yet learned its own send id addresses its packets
        // with `sendStreamID = 0` and our id in the receive field. Peers in the
        // field do this whenever they write before the SYN-ACK arrived, whether
        // through `connectDelay`, a POST body or large request headers: the packets
        // used to be parked as having arrived before the SYN and were only
        // delivered after the peer's RTO retransmitted them, up to nine seconds
        // later with a one-packet window. Such packets are delivered to the stream
        // the receive field names, while the pre-SYN buffer stays for packets whose
        // SYN truly has not arrived yet.
        let recv_id = packet.recv_stream_id();
        if recv_id != 0 {
            let early = self
                .incoming_streams
                .get(&recv_id)
                .and_then(std::sync::Weak::upgrade);
            if let Some(stream) = early {
                let Ok(mut st) = stream.lock() else {
                    debug!(recv_id, "Streaming: early packet dropped, stream busy");
                    return;
                };
                // The same sender binding applies as on the `send_id != 0`
                // path, since any authenticated destination can guess a 32-bit
                // stream id.
                match st.remote_dest_key {
                    None => st.remote_dest_key = Some(*from),
                    Some(owner) if owner == *from => {}
                    Some(_) => {
                        debug!(
                            recv_id,
                            "Streaming: early packet from a different destination dropped"
                        );
                        return;
                    }
                }
                st.session_authenticated = true;
                self.apply_identity(&mut st);
                self.apply_remote_identity(&mut st, from);
                st.handle_next_packet(packet);
                return;
            }
        }

        // A follow-on packet arriving before its SYN is saved for the stream to
        // come, bounded in stream ids, in packets per id and in age, so that an
        // unknown peer cannot grow this map without limit.
        debug!(
            recv_id, "Streaming: saving packet that arrived before SYN"
        );
        if !self.saved_packets.contains_key(&recv_id)
            && self.saved_packets.len() >= MAX_SAVED_PACKET_STREAMS
        {
            if let Some(oldest) = self
                .saved_packets
                .iter()
                .min_by_key(|(_, e)| e.at_ms)
                .map(|(k, _)| *k)
            {
                self.saved_packets.remove(&oldest);
            }
        }
        let entry = self.saved_packets.entry(recv_id).or_insert_with(|| SavedPreSyn {
            at_ms: now_ms(),
            packets: Vec::new(),
        });
        if entry.packets.len() < MAX_SAVED_PACKETS_PER_STREAM {
            entry.packets.push((packet, *from));
        }
    }

    /// A `recv_stream_id` that does not yet appear as a key in `streams`.
    fn fresh_recv_stream_id(&self) -> u32 {
        loop {
            let id: u32 = rand::random();
            if id != 0 && !self.streams.contains_key(&id) {
                return id;
            }
        }
    }

    /// Opens a new outgoing stream towards `remote_dest`, returning a handle on
    /// which the application can send and read.
    pub fn create_outgoing_stream(
        &mut self,
        remote_dest: [u8; 32],
        port: u16,
    ) -> Arc<Mutex<Stream>> {
        let mut stream = Stream::new_outgoing(self.outbox(), remote_dest, port);
        stream.recv_stream_id = self.fresh_recv_stream_id();
        self.apply_identity(&mut stream);
        self.apply_remote_identity(&mut stream, &remote_dest);
        stream.session_authenticated = true;
        let key = stream.recv_stream_id;
        let stream = Arc::new(Mutex::new(stream));
        self.streams.insert(key, Arc::clone(&stream));
        *self.peer_streams.entry(remote_dest).or_insert(0) += 1;
        stream
    }

    /// Accepts the oldest pending incoming stream, if there is one.
    ///
    /// The queue is FIFO and each entry has a single owner: the entry is popped
    /// from the front, so every queued stream is handed out exactly once, and an
    /// entry whose stream died or reached a terminal state while it waited is
    /// dropped rather than returned.
    pub fn accept_incoming(&mut self) -> Option<Arc<Mutex<Stream>>> {
        while let Some(entry) = self.pending_incoming.pop_front() {
            self.pending_bytes = self.pending_bytes.saturating_sub(entry.bytes);
            let Some(stream) = entry.stream() else {
                // The stream died, or was reaped, before the application
                // claimed it.
                self.drop_pending_index(&entry);
                continue;
            };
            // A stream that ended while it waited is never handed out, since
            // the application would otherwise report success over a closed
            // connection.
            let open = stream
                .lock()
                .map(|st| !st.status.is_terminal())
                .unwrap_or(false);
            if !open {
                self.drop_pending_index(&entry);
                continue;
            }
            return Some(stream);
        }
        None
    }

    /// A wake-up handle for the inbound-stream acceptors.
    ///
    /// The returned receiver completes
    /// [`tokio::sync::watch::Receiver::changed`] whenever a stream is queued,
    /// including when several streams are queued while the acceptor is busy;
    /// the acceptor re-reads the queue, so a coalesced wakeup is exactly right.
    pub fn incoming_wake(&self) -> tokio::sync::watch::Receiver<u64> {
        self.incoming_wake.subscribe()
    }

    /// Releases a queued stream's duplicate-SYN index entry.
    ///
    /// The `streams` entry remains: a terminal stream is reaped by
    /// [`Self::cleanup_at`] after the usual grace, and the queue no longer
    /// references it. The index entry is removed only while it still points at
    /// the same stream, since a peer may have opened a new one under a send id
    /// it used before.
    fn drop_pending_index(&mut self, entry: &PendingIncoming) {
        let ours = entry.stream.upgrade();
        let indexed = self
            .incoming_streams
            .get(&entry.peer_id)
            .and_then(|w| w.upgrade());
        if let (Some(ours), Some(indexed)) = (ours, indexed) {
            if Arc::ptr_eq(&ours, &indexed) {
                self.incoming_streams.remove(&entry.peer_id);
            }
        }
    }

    /// Ends an unclaimed stream and removes it from both tables.
    ///
    /// Only a stream the application has not received may be cleaned up, and the
    /// peer is told with a reset instead of being left with a silently open
    /// connection, as the old weak-reference drop did.
    fn close_pending(&mut self, entry: &PendingIncoming, stream: &Arc<Mutex<Stream>>) {
        if let Ok(mut st) = stream.lock() {
            if !st.status.is_terminal() {
                st.reset();
            }
        }
        self.streams.remove(&entry.stream_key);
        self.drop_pending_index(entry);
    }

    /// Enforces the age and budget limits of [`Self::pending_incoming`].
    ///
    /// Unclaimed streams that have waited longer than [`PENDING_INCOMING_TIMEOUT`]
    /// are ended and removed from both tables; they used to lose their queue entry
    /// while remaining open in `streams` forever. The item and byte budgets then
    /// drop the oldest entries, so a burst closes the head of its own queue instead
    /// of letting it expire unnoticed.
    fn sweep_pending_incoming(&mut self, now: u64) {
        let horizon = now.saturating_sub(PENDING_INCOMING_TIMEOUT_MS);
        let mut live: VecDeque<(PendingIncoming, Arc<Mutex<Stream>>)> =
            VecDeque::with_capacity(self.pending_incoming.len());
        let mut bytes = 0usize;
        while let Some(mut entry) = self.pending_incoming.pop_front() {
            let Some(stream) = entry.stream() else {
                self.drop_pending_index(&entry);
                continue;
            };
            let mut expired = false;
            // A failed `try_lock` means the application already holds the
            // stream, so the last estimate is kept and checked again on the
            // next tick.
            if let Ok(st) = stream.try_lock() {
                if st.status.is_terminal() {
                    self.drop_pending_index(&entry);
                    continue;
                }
                if st.created_at_ms < horizon {
                    expired = true;
                } else {
                    // Late data can grow the queue after the entry was
                    // measured, and the tick refreshes the accounting.
                    entry.bytes = st.receive_queue_bytes;
                }
            }
            if expired {
                self.close_pending(&entry, &stream);
                debug!(
                    peer_id = entry.peer_id,
                    "Streaming: unclaimed incoming stream expired"
                );
                continue;
            }
            bytes += entry.bytes;
            live.push_back((entry, stream));
        }
        while live.len() > MAX_PENDING_INCOMING_BACKLOG || bytes > MAX_PENDING_INCOMING_BYTES {
            let Some((entry, stream)) = live.pop_front() else {
                break;
            };
            bytes = bytes.saturating_sub(entry.bytes);
            self.close_pending(&entry, &stream);
            debug!(
                peer_id = entry.peer_id,
                pending = live.len(),
                "Streaming: unclaimed incoming stream dropped, backlog full"
            );
        }
        self.pending_bytes = bytes;
        self.pending_incoming = live.into_iter().map(|(entry, _)| entry).collect();
    }

    /// Destinations whose outgoing stream ended without ever learning its send
    /// id, so that no SYN-ACK came back at all, and whose handshake failed for
    /// a network reason (`handshake_failed_by_network`).
    ///
    /// The router turns each of these into a lease-suspect mark, so the next
    /// attempt leaves out the tunnel that just swallowed the SYNs instead of
    /// waiting out two more retransmission timeouts on it. A local `abort()` or
    /// `close()` before the SYN-ACK is the client's decision, not the site's
    /// fault, and is never reported. Every stream is reported once.
    pub fn take_connect_failures(&mut self) -> Vec<[u8; 32]> {
        let mut out = Vec::new();
        for s in self.streams.values() {
            let Ok(mut st) = s.lock() else { continue };
            collect_connect_failure(&mut st, &mut out);
        }
        out
    }

    /// Destinations whose outgoing stream reached the peer, the SYN-ACK having
    /// come back and the stream holding its send id. Every stream is reported
    /// once.
    ///
    /// The router clears the destination's connect-backoff streak with this, so
    /// a streak, and the 5 to 300 s wait it implies, cannot outlive the
    /// recovery it is meant to measure. Incoming streams are not reported,
    /// since the peer reaching us says nothing about our own path out.
    pub fn take_connect_successes(&mut self) -> Vec<[u8; 32]> {
        let mut out = Vec::new();
        for s in self.streams.values() {
            let Ok(mut st) = s.lock() else { continue };
            collect_connect_success(&mut st, &mut out);
        }
        out
    }

    /// Destinations whose stream wants a different remote lease: a duplicate
    /// arrived or a packet had to be retransmitted, so the leg the stream uses
    /// is losing packets. The router unpins the lease for each returned
    /// destination, and the next `pick_lease` rotates to another one. Each
    /// request is reported once.
    pub fn take_remote_lease_changes(&mut self) -> Vec<[u8; 32]> {
        let mut out: Vec<[u8; 32]> = Vec::new();
        for s in self.streams.values() {
            let Ok(mut st) = s.lock() else { continue };
            collect_lease_change(&mut st, &mut out);
        }
        out
    }

    /// Sends a streaming ECHO ping to `remote`: a packet with a fresh send id
    /// and the ECHO flag, carrying our signed FROM, queued as a DataMessage for
    /// the peer's lease set. The peer answers with a pong packet, send id 0,
    /// ECHO set and our ping id in the receive field; the round-trip time is
    /// then polled with [`Self::take_pong`].
    pub fn send_ping(&mut self, remote: [u8; 32]) -> u32 {
        let ping_id: u32 = rand::random();
        let mut flags = PACKET_FLAG_ECHO;
        let mut options: Vec<u8> = Vec::new();
        let mut sig_offset: Option<usize> = None;
        if let (Some(identity), Some(_)) = (&self.local_identity, &self.local_signing_key) {
            flags |= PACKET_FLAG_FROM_INCLUDED | PACKET_FLAG_SIGNATURE_INCLUDED;
            options.extend_from_slice(identity);
            sig_offset = Some(options.len());
            options.extend(std::iter::repeat_n(0u8, 64));
        }
        let mut p = Packet::new_header(ping_id, 0, 0, 0, &[], flags, 0, &options);
        if let Some(off) = sig_offset {
            if let Some(sk) = self.ping_signing_key() {
                p.sign_at(off, &sk);
            }
        }
        p.send_time = now_ms();
        p.freeze();
        self.queue_outbound(remote, 0, p.wire_bytes());
        self.pending_pings.push((remote, now_ms()));
        ping_id
    }

    /// The round-trip time of a completed ping towards `remote`, if its pong
    /// has already arrived.
    pub fn take_pong(&mut self, remote: &[u8; 32]) -> Option<u64> {
        let pos = self.pong_results.iter().position(|(d, _)| d == remote)?;
        Some(self.pong_results.swap_remove(pos).1)
    }

    /// Our Ed25519 signing key for ECHO packets, derived once from the seed
    /// configured through [`Self::set_local_identity`].
    fn ping_signing_key(&self) -> Option<std::sync::Arc<i2p_core::ed25519_dalek::SigningKey>> {
        self.local_signing_key.clone()
    }

    /// Drains queued outbound packets, which the bridge sends through tunnels.
    ///
    /// Only destinations whose requeue pause has expired are taken, since a peer
    /// that has just failed must hold back neither its own packets nor anybody
    /// else's. The relative order within each destination is preserved: a stream's
    /// SYN still leaves before its data.
    ///
    /// One pass is bounded by [`MAX_DRAIN_PACKETS_PER_PASS`],
    /// [`MAX_DRAIN_BYTES_PER_PASS`], per remote addressee,
    /// [`MAX_DRAIN_PACKETS_PER_PEER`] and [`MAX_DRAIN_BYTES_PER_PEER`], so that a
    /// blocked transport cannot take the whole queue into local groups and flush
    /// tasks at once; the next tick continues where this one stopped. An addressee
    /// served in this pass goes behind the ones that could not be served, so a
    /// short request never waits for a long transfer's queue to drain. Every taken
    /// packet keeps its reservation and moves to the in-flight part of the ledger.
    pub fn drain_outbound(&mut self) -> Vec<OutboundPacket> {
        self.drain_outbound_at(now_ms())
    }

    /// [`Self::drain_outbound`] with a clock supplied by the caller.
    pub fn drain_outbound_at(&mut self, now: u64) -> Vec<OutboundPacket> {
        self.drain_outbound_inner(now, usize::MAX, false)
    }

    /// Drains the work a flush worker may own at this moment and claims its remote
    /// destinations.
    ///
    /// Up to `max_targets` remote destinations are taken in queue order and
    /// marked as sending: only their own packets are handed out for them, and
    /// every later packet they queue waits until
    /// [`Self::release_outbound_claim`]. This keeps one ordered send per
    /// `(local destination, remote destination)` while different peers still
    /// flush concurrently, each within the bounded per-peer drain.
    pub fn drain_outbound_claimed(&mut self, max_targets: usize) -> Vec<OutboundPacket> {
        self.drain_outbound_inner(now_ms(), max_targets, true)
    }

    /// Returns `dest` to the scheduler: its ordered send has finished, whether
    /// sent, requeued or dropped, so its queued packets may leave again.
    pub fn release_outbound_claim(&mut self, dest: &[u8; 32]) {
        self.sending.remove(dest);
        self.drain_idle = None;
    }

    /// Remote destinations whose ordered send is currently in flight.
    pub fn sending_targets(&self) -> usize {
        self.sending.len()
    }

    /// Whether an ordered send for `dest` is in flight.
    pub fn is_sending(&self, dest: &[u8; 32]) -> bool {
        self.sending.contains(dest)
    }

    fn drain_outbound_inner(
        &mut self,
        now: u64,
        max_targets: usize,
        claim: bool,
    ) -> Vec<OutboundPacket> {
        let mut drained: Vec<OutboundPacket> = Vec::new();
        let mut taken_packets = 0usize;
        let mut taken_bytes = 0usize;
        let mut priority_packets = 0usize;
        let mut priority_bytes = 0usize;
        // The addressees this pass takes from, together with the packets and
        // bytes taken from each of them; the ledger moves those reservations to
        // in flight.
        let mut taken: Vec<([u8; 32], usize, usize)> = Vec::new();
        // Addressees that keep a packet for a later pass, split by whether this
        // pass served them. Those it served go back behind the ones it could not
        // reach, so a short request at the tail of the round-robin is not starved
        // by peers that keep consuming the whole per-pass budget.
        let mut waiting: Vec<[u8; 32]> = Vec::new();
        let mut served: Vec<[u8; 32]> = Vec::new();
        let mut expired_entries: Vec<(usize, u64)> = Vec::new();
        let mut expired_dests: Vec<[u8; 32]> = Vec::new();
        let mut walked = false;
        // The enqueue time of the element that will lead the queue once this drain
        // is done: the `QueueStat` head stamp follows it instead of freezing on the
        // packet that just left.
        let mut next_head: Option<u64> = None;
        // Whether anything besides a peer pause kept a packet in the queue: only a
        // queue that is fully paused may be skipped by the next pass.
        let mut held_by_more_than_pause = false;
        if let Ok(mut q) = self.outbox.lock() {
            // Nothing about the queue's shape can have changed since the last pass:
            // the same packets wait for the same peer pauses, so the walk returns
            // before visiting a single peer that a 5 ms tick would otherwise
            // revisit.
            if let Some((len, resume_at)) = self.drain_idle {
                if q.len() == len && now < resume_at {
                    return drained;
                }
                self.drain_idle = None;
            }
            walked = true;
            let wall = wall_ms();
            // Each peer that has packets takes one turn. A peer whose ordered send
            // is claimed, or whose pause has not yet expired, is skipped in O(1)
            // without touching any of its packets, and a peer with leftovers moves
            // to the tail of the round-robin, so active peers share the flush
            // bandwidth fairly.
            let turns = q.ready_order.len();
            for _ in 0..turns {
                let Some(dest) = q.ready_order.pop_front() else {
                    break;
                };
                q.in_ready.remove(&dest);
                // A packet that has outlived its TTL is dropped here even while its
                // peer is paused, since it would otherwise wait in the queue for a
                // lease set that is not coming.
                let mut expired = 0usize;
                let mut expired_bytes = 0usize;
                while let Some(p) = q.peer_head(&dest) {
                    if p.enqueued_ms == 0
                        || wall.saturating_sub(p.enqueued_ms) < MAX_OUTBOX_TTL_MS
                    {
                        break;
                    }
                    let Some(p) = q.pop_peer_head(&dest) else {
                        break;
                    };
                    expired += 1;
                    expired_bytes += p.bytes.len();
                    expired_entries.push((p.bytes.len(), p.enqueued_ms));
                    i2p_metrics::METRICS.stream_outbox_dropped.add(1);
                    debug!(dest = ?p.dest, len = p.bytes.len(), "streaming: outbound packet expired in the outbox");
                }
                if expired > 0 {
                    self.ledger
                        .note_expired_queued(dest, expired, expired_bytes);
                    expired_dests.push(dest);
                }
                let paused = self.requeue.get(&dest).is_some_and(|s| s.is_paused(now));
                // A claimed addressee has an ordered send in flight; taking
                // newer packets would let them overtake it, and taking the same
                // ones again would send them twice.
                let busy = self.sending.contains(&dest);
                // The rule is one ordered send per addressee, bounded by the
                // worker budget advertised by the caller.
                let over_targets = claim && taken.len() >= max_targets;
                let mut peer_packets = 0usize;
                let mut peer_bytes = 0usize;
                if !paused && !busy && !over_targets {
                    // -A allows the head packet of a different stream to jump ahead
                    // when it is a short SYN or a pure ACK without payload, within
                    // a bounded per-pass share. The stream key confines the
                    // promotion to cross-stream moves: the first queued packet seen
                    // for a stream is its head, so nothing belonging to that stream
                    // can overtake an earlier packet of its own. The rest of the
                    // pass still goes to data.
                    if priority_packets < MAX_PRIORITY_CONTROL_PACKETS_PER_PASS
                        && priority_bytes < MAX_PRIORITY_CONTROL_BYTES_PER_PASS
                    {
                        let mut selected_indices: Vec<usize> = Vec::new();
                        let mut added_packets = 0usize;
                        let mut added_bytes = 0usize;
                        let mut added_priority_packets = 0usize;
                        let mut added_priority_bytes = 0usize;
                        if let Some(queue) = q.by_peer.get(&dest) {
                            let mut seen_streams: HashSet<u32> = HashSet::new();
                            for (idx, p) in queue.iter().enumerate() {
                                // Unparseable packets and non-stream control
                                // packets share stream key 0 and keep their
                                // FIFO order.
                                let meta = outbox_packet_meta(&p.bytes).unwrap_or(
                                    OutboxPacketMeta {
                                        stream_key: 0,
                                        is_short_control: false,
                                    },
                                );
                                if !seen_streams.insert(meta.stream_key) {
                                    continue;
                                }
                                if !meta.is_short_control {
                                    continue;
                                }
                                // A packet already expired must be dropped by a
                                // later drain, not promoted out of its turn.
                                if p.enqueued_ms != 0
                                    && wall.saturating_sub(p.enqueued_ms) >= MAX_OUTBOX_TTL_MS
                                {
                                    continue;
                                }
                                if priority_packets + added_priority_packets
                                    >= MAX_PRIORITY_CONTROL_PACKETS_PER_PASS
                                {
                                    break;
                                }
                                let len = p.bytes.len();
                                if priority_bytes + added_priority_bytes + len
                                    > MAX_PRIORITY_CONTROL_BYTES_PER_PASS
                                {
                                    continue;
                                }
                                let fits = taken_packets + added_packets
                                    < MAX_DRAIN_PACKETS_PER_PASS
                                    && (taken_bytes + added_bytes == 0
                                        || taken_bytes + added_bytes + len
                                            <= MAX_DRAIN_BYTES_PER_PASS)
                                    && peer_packets + added_packets
                                        < MAX_DRAIN_PACKETS_PER_PEER
                                    && (peer_bytes + added_bytes == 0
                                        || peer_bytes + added_bytes + len
                                            <= MAX_DRAIN_BYTES_PER_PEER);
                                if !fits {
                                    continue;
                                }
                                selected_indices.push(idx);
                                added_packets += 1;
                                added_bytes += len;
                                added_priority_packets += 1;
                                added_priority_bytes += len;
                            }
                        }
                        if !selected_indices.is_empty() {
                            let mut selected_packets: Vec<OutboundPacket> =
                                Vec::with_capacity(selected_indices.len());
                            if let Some(queue) = q.by_peer.get_mut(&dest) {
                                for idx in selected_indices.into_iter().rev() {
                                    if let Some(p) = queue.remove(idx) {
                                        selected_packets.push(p);
                                    }
                                }
                            }
                            selected_packets.reverse();
                            for p in selected_packets {
                                q.total_packets = q.total_packets.saturating_sub(1);
                                q.total_bytes = q.total_bytes.saturating_sub(p.bytes.len());
                                drained.push(p);
                            }
                            taken_packets += added_packets;
                            taken_bytes += added_bytes;
                            peer_packets += added_packets;
                            peer_bytes += added_bytes;
                            priority_packets += added_priority_packets;
                            priority_bytes += added_priority_bytes;
                        }
                    }
                    // A bounded prefix of this peer's FIFO. A single packet
                    // larger than the per-peer or per-pass byte budget still
                    // drains when it is the first one, since an indivisible
                    // packet must not starve its destination forever.
                    while let Some(p) = q.peer_head(&dest) {
                        let len = p.bytes.len();
                        let fits = taken_packets < MAX_DRAIN_PACKETS_PER_PASS
                            && (taken_bytes == 0
                                || taken_bytes.saturating_add(len) <= MAX_DRAIN_BYTES_PER_PASS)
                            && peer_packets < MAX_DRAIN_PACKETS_PER_PEER
                            && (peer_bytes == 0
                                || peer_bytes.saturating_add(len) <= MAX_DRAIN_BYTES_PER_PEER);
                        if !fits {
                            break;
                        }
                        let Some(p) = q.pop_peer_head(&dest) else {
                            break;
                        };
                        taken_packets += 1;
                        taken_bytes += len;
                        peer_packets += 1;
                        peer_bytes += len;
                        drained.push(p);
                    }
                }
                if peer_packets > 0 {
                    taken.push((dest, peer_packets, peer_bytes));
                }
                if q.peer_head(&dest).is_some() {
                    if !paused {
                        held_by_more_than_pause = true;
                    }
                    if peer_packets > 0 {
                        served.push(dest);
                    } else {
                        waiting.push(dest);
                    }
                } else {
                    q.by_peer.remove(&dest);
                }
            }
            // Peers this pass did not serve take the front of the round-robin, and
            // the ones it did serve follow them: the next pass begins with the work
            // that has waited longest rather than with the peers that just spent
            // the budget.
            for dest in waiting.iter().chain(served.iter()) {
                q.ready_order.push_back(*dest);
                q.in_ready.insert(*dest);
            }
            next_head = q.head_stamp();
            // Every packet waits for a peer pause to expire, so the queue shape and
            // the earliest expiry are remembered, letting the next 5 ms pass skip
            // the walk entirely.
            if taken_packets == 0 && !held_by_more_than_pause && !q.is_empty() {
                let resume_at = q
                    .peers()
                    .filter_map(|dest| self.requeue.get(dest))
                    .filter(|s| s.is_paused(now))
                    .map(|s| s.paused_until_ms)
                    .min()
                    .unwrap_or(0);
                if resume_at > now {
                    self.drain_idle = Some((q.len(), resume_at));
                }
            }
        }
        if claim {
            for (dest, _, _) in &taken {
                self.sending.insert(*dest);
            }
        }
        let wall = wall_ms();
        for (len, enqueued_ms) in expired_entries {
            i2p_metrics::METRICS.stream_outbox.pop_with_head(
                len as u64,
                (enqueued_ms != 0).then_some(enqueued_ms),
                next_head,
            );
        }
        for dest in expired_dests {
            self.fail_dropped_handshakes(&dest);
        }
        for p in &drained {
            // The wait of a packet is its own age at drain, and `0` marks a
            // packet written straight into the outbox without a stamp. The
            // stamp is wall-clock, since the queue gauges age against
            // `i2p_metrics`, so the age is measured on that clock and never on
            // the monotonic one.
            if p.enqueued_ms != 0 {
                if let Some(enq_epoch) = p.enqueued_epoch {
                    if let Some(_g) = i2p_metrics::diag::DiagWriteGuard::try_enter(
                        i2p_metrics::DiagGroup::Streaming,
                    ) {
                        if i2p_metrics::diag::active_epoch(i2p_metrics::DiagGroup::Streaming)
                            == enq_epoch
                        {
                            i2p_metrics::METRICS
                                .stream_outbox_wait
                                .note_ms(wall.saturating_sub(p.enqueued_ms));
                        }
                    }
                }
            }
            i2p_metrics::METRICS.stream_outbox.pop_with_head(
                p.bytes.len() as u64,
                (p.enqueued_ms != 0).then_some(p.enqueued_ms),
                next_head,
            );
        }
        if !drained.is_empty() {
            // The reservation does not vanish on drain: it moves from the queue
            // to in flight, where it remains until the bridge reports a result.
            for (dest, packets, bytes) in taken {
                self.ledger.note_drained(dest, packets, bytes);
            }
        }
        if walked && !self.requeue.is_empty() {
            let mut queued = waiting;
            queued.extend(served);
            self.prune_requeue(now, &queued);
        }
        drained
    }

    /// The enqueue time of the element a drain leaves at the head of the outbox, so
    /// [`i2p_metrics::QueueStat::pop_with_head`] follows it rather than keeping the
    /// stamp of the packet that just left. The value is `None` when the drain
    /// emptied the queue or the survivor carries no stamp. The helper stands free
    /// so the two-element case can be tested without the process-wide gauge.
    fn next_head_stamp(kept: &VecDeque<OutboundPacket>) -> Option<u64> {
        kept.front().map(|p| p.enqueued_ms).filter(|ms| *ms != 0)
    }

    /// Forgets pause state that is both over and idle, so a long-lived
    /// destination cannot grow one map entry per peer it has ever addressed.
    ///
    /// `queued` names the addressees the draining walk has just seen still in the
    /// outbox, so no second pass over the queue is needed. An entry whose pause
    /// expired and whose queue drained stays until [`REQUEUE_STATE_IDLE_MS`]:
    /// dropping it there reset the doubling to 1 s on the next failure, so a peer
    /// that kept failing never backed off beyond the first step. Only genuine
    /// progress, through [`Self::note_outbound_sent`] or
    /// [`Self::note_leaseset_arrived`], resets the step earlier.
    fn prune_requeue(&mut self, now: u64, queued: &[[u8; 32]]) {
        if self.requeue.is_empty() {
            return;
        }
        self.requeue.retain(|dest, state| {
            state.is_paused(now)
                || queued.contains(dest)
                || now.saturating_sub(state.last_arm_ms) < REQUEUE_STATE_IDLE_MS
        });
    }

    /// Puts packets back at the front of the outbox after the transport could
    /// not send them.
    ///
    /// The bridge drops a packet while the peer's lease set is unknown:
    /// `send_blocks_to_destination` starts a lookup and returns
    /// `lease set unknown`. Counting that as a lost transmission burns the
    /// stream's resend budget of 10 attempts before the lookup completes, so a
    /// cold stream died even though the destination was reachable; live107 lost
    /// 3 SYNs and 20 s to it on every first fetch, and live106 failed a 1 MiB
    /// fetch after 14 SYNs and 0 arrivals. Requeueing lets a later flush try
    /// again once the lease set lands.
    ///
    /// Backoff and caps are per remote destination: every retry issues a fresh
    /// `DatabaseLookup`, so retries to a peer whose lease set is unknown pace
    /// themselves, 1 s doubling up to [`MAX_REQUEUE_BACKOFF_MS`], without pausing
    /// the client's other peers, and one stalled peer cannot consume the whole
    /// queue budget ([`MAX_REQUEUE_PACKETS_PER_DEST`] and
    /// [`MAX_REQUEUE_BYTES_PER_DEST`], with [`MAX_REQUEUE_PACKETS_TOTAL`] and
    /// [`MAX_REQUEUE_BYTES_TOTAL`] as the ceiling of the outbox as a whole).
    /// [`Self::note_outbound_sent`] clears the backoff of the destination that made
    /// progress.
    ///
    /// Returns how many packets were kept; the rest are dropped.
    pub fn requeue_outbound(&mut self, packets: Vec<OutboundPacket>) -> usize {
        self.requeue_outbound_at(packets, now_ms())
    }

    /// [`Self::requeue_outbound`] with a clock supplied by the caller.
    pub fn requeue_outbound_at(&mut self, packets: Vec<OutboundPacket>, now: u64) -> usize {
        if packets.is_empty() {
            return 0;
        }
        self.drain_idle = None;
        // The packets are grouped by destination, preserving their order within
        // each group.
        let mut order: Vec<[u8; 32]> = Vec::new();
        let mut groups: HashMap<[u8; 32], Vec<OutboundPacket>> = HashMap::new();
        for p in packets {
            let group = groups.entry(p.dest).or_default();
            if group.is_empty() {
                order.push(p.dest);
            }
            group.push(p);
        }
        // A packet that has returned here never reached the transport, so the RTO
        // of the streams waiting on this peer is frozen until a real send.
        for dest in &order {
            self.defer_blocked_streams(dest, now);
        }
        let mut kept = 0usize;
        let mut dropped = 0usize;
        // Handshakes whose SYN was dropped by the caps are failed after the
        // outbox lock is released, since a stream lock must never be taken
        // beneath it.
        let mut failed_handshakes: Vec<[u8; 32]> = Vec::new();
        if let Ok(mut q) = self.outbox.lock() {
            // The per-peer queues already hold the per-destination totals the caps
            // below require, so one failed send costs no walk over the whole
            // outbox.
            let wall = wall_ms();
            let mut total_packets = q.len();
            let mut total_bytes = q.len_bytes();
            for dest in order {
                // The next attempt at this destination is paced. The pause is
                // armed even when nothing fits, or the flush loop would retry
                // the lookup on every pass.
                let backoff = self.requeue.entry(dest).or_default().arm(now);
                let (mut owned_packets, mut owned_bytes) = q.peer_usage(&dest);
                let Some(group) = groups.remove(&dest) else {
                    continue;
                };
                let mut prepend: Vec<OutboundPacket> = Vec::new();
                let mut kept_bytes = 0usize;
                let mut dropped_here = 0usize;
                let mut dropped_bytes = 0usize;
                for p in group {
                    let len = p.bytes.len();
                    // An expired packet is not retried: its peer has been
                    // unresolvable for the whole TTL, and the stream's resend timer
                    // owns the data now.
                    if p.enqueued_ms != 0
                        && wall.saturating_sub(p.enqueued_ms) >= MAX_OUTBOX_TTL_MS
                    {
                        dropped += 1;
                        dropped_here += 1;
                        dropped_bytes += len;
                        continue;
                    }
                    if prepend.len() >= MAX_REQUEUE_PACKETS_PER_PEER
                        || owned_packets >= MAX_REQUEUE_PACKETS_PER_DEST
                        || owned_bytes + len > MAX_REQUEUE_BYTES_PER_DEST
                        || total_packets >= MAX_REQUEUE_PACKETS_TOTAL
                        || total_bytes + len > MAX_REQUEUE_BYTES_TOTAL
                    {
                        dropped += 1;
                        dropped_here += 1;
                        dropped_bytes += len;
                        continue;
                    }
                    owned_packets += 1;
                    owned_bytes += len;
                    total_packets += 1;
                    total_bytes += len;
                    kept += 1;
                    kept_bytes += len;
                    prepend.push(p);
                }
                let kept_here = prepend.len();
                // Oldest first: these packets were drained before anything still in
                // the queue, so they return in front of it, carrying the stamp they
                // received when first queued, so that the reported head age is the
                // packet's own wait and not the moment the transport returned it.
                for p in prepend.into_iter().rev() {
                    let enqueued_ms = if p.enqueued_ms == 0 { wall } else { p.enqueued_ms };
                    i2p_metrics::METRICS
                        .stream_outbox
                        .push_front(p.bytes.len() as u64, enqueued_ms);
                    q.push_front(p);
                }
                // The reservation of a requeued packet moves back to queued; a
                // packet refused by the caps releases its own reservation once and
                // is counted as dropped.
                if kept_here > 0 {
                    self.ledger.note_requeued(dest, kept_here, kept_bytes);
                }
                if dropped_here > 0 {
                    self.ledger
                        .note_resolved(dest, dropped_here, dropped_bytes, true);
                    // The SYN of a connect is gone from the queue: freezing its
                    // timer, as the lookup deferral above would do, would leave the
                    // stream waiting for a transmission that will never happen. It
                    // is failed now instead of at the 75 s cap.
                    failed_handshakes.push(dest);
                }
                tracing::debug!(
                    dest = ?dest,
                    backoff,
                    queued = owned_packets,
                    "streaming: destination paused after a failed send"
                );
            }
        }
        if dropped > 0 {
            i2p_metrics::METRICS
                .stream_outbox_dropped
                .add(dropped as u64);
            tracing::debug!(
                kept,
                dropped,
                "streaming: outbox requeue caps reached, packets dropped"
            );
        }
        for dest in failed_handshakes {
            self.fail_dropped_handshakes(&dest);
        }
        kept
    }

    /// Records a flush that delivered `delivered_packets` packets and
    /// `delivered_bytes` bytes to `dest`: exactly those in-flight reservations are
    /// released once, the destination's requeue backoff is cleared, and the
    /// handshake timer of any stream that was waiting for the lease set is
    /// restarted, because the RTO has to measure a packet that is really in flight.
    pub fn note_outbound_sent(
        &mut self,
        dest: &[u8; 32],
        delivered_packets: usize,
        delivered_bytes: usize,
    ) {
        self.ledger
            .note_resolved(*dest, delivered_packets, delivered_bytes, false);
        self.requeue.remove(dest);
        self.drain_idle = None;
        let now = now_ms();
        for s in self.streams.values() {
            let Ok(mut st) = s.lock() else {
                continue;
            };
            if st.remote_dest_key.as_ref() != Some(dest) {
                continue;
            }
            // A send that has really left restarts the timers of the streams that
            // were parked locally, since the RTO must measure the network and not
            // the time the packets spent in our own outbox.
            let was_parked = st.outbox_requeued_since_ms != 0;
            st.outbox_requeued_since_ms = 0;
            if st.send_stream_id == 0 {
                if st.syn_requeued_since_ms == 0 {
                    continue;
                }
                st.syn_requeued_since_ms = 0;
            } else if !was_parked {
                continue;
            }
            st.num_resend_attempts = 0;
            for p in st.sent_packets.values_mut() {
                p.send_time = now;
            }
        }
    }

    /// Releases the reservation of drained packets that the transport will never
    /// see, as on an encoding failure. They count as dropped rather than delivered,
    /// and the stream side keeps its normal RTO and close path.
    pub fn note_outbound_dropped(&mut self, dest: &[u8; 32], packets: usize, bytes: usize) {
        self.ledger.note_resolved(*dest, packets, bytes, true);
    }

    /// Lifts the requeue pause of `dest`: its lease set has just arrived, so the
    /// next drain sends the parked packets instead of waiting out the backoff.
    pub fn note_leaseset_arrived(&mut self, dest: &[u8; 32]) {
        self.drain_idle = None;
        if self.requeue.remove(dest).is_some() {
            tracing::debug!(
                dest = ?dest,
                "streaming: lease set arrived; requeue pause lifted"
            );
        }
    }

    /// Freezes the resend timers of the streams sending to `dest`: packets returned
    /// through [`Self::requeue_outbound`] never reached the transport, so their RTO
    /// would measure time spent in our own outbox.
    ///
    /// A handshake is parked through `syn_requeued_since_ms`, with
    /// [`CONNECT_NO_LEASESET_TIMEOUT_MS`] as its connect cap; an established
    /// stream is parked through `outbox_requeued_since_ms`, which lets the
    /// resend timer idle without spending the session budget. Both are cleared
    /// by [`Self::note_outbound_sent`].
    fn defer_blocked_streams(&mut self, dest: &[u8; 32], now: u64) {
        for s in self.streams.values() {
            let Ok(mut st) = s.lock() else {
                continue;
            };
            if st.remote_dest_key.as_ref() != Some(dest) {
                continue;
            }
            if st.status == StreamStatus::Connecting && st.send_stream_id == 0 {
                if st.syn_requeued_since_ms == 0 {
                    st.syn_requeued_since_ms = now;
                }
            } else if st.outbox_requeued_since_ms == 0 {
                st.outbox_requeued_since_ms = now;
            }
        }
    }

    /// A handshake whose SYN was dropped by the requeue caps has nothing left in
    /// the outbox and no way to make progress, so it is failed now rather than kept
    /// with a frozen timer for the full connect cap.
    fn fail_dropped_handshakes(&mut self, dest: &[u8; 32]) {
        for s in self.streams.values() {
            let Ok(mut st) = s.lock() else {
                continue;
            };
            if st.status != StreamStatus::Connecting
                || st.send_stream_id != 0
                || st.remote_dest_key.as_ref() != Some(dest)
            {
                continue;
            }
            warn!(
                dest = ?dest,
                "Streaming: SYN dropped by the outbox caps; failing the connect"
            );
            st.syn_requeued_since_ms = 0;
            st.set_status(StreamStatus::Reset);
        }
    }

    /// Whether any packet waits in the outbox (the bridge keeps a short tick while
    /// data is queued and a long one when idle).
    ///
    /// A destination inside its requeue pause does not count: its packets are
    /// queued, yet they must not hold the flush loop at the short cadence.
    pub fn has_pending_outbound(&self) -> bool {
        self.has_pending_outbound_at(now_ms())
    }

    /// [`Self::has_pending_outbound`] with a clock supplied by the caller.
    pub fn has_pending_outbound_at(&self, now: u64) -> bool {
        match self.outbox.lock() {
            Ok(q) => q
                .peers()
                .any(|dest| !self.requeue.get(dest).is_some_and(|s| s.is_paused(now))),
            Err(_) => false,
        }
    }

    /// The periodic tick for all streams, covering scheduled ACKs and resends
    /// together with the table maintenance described in [`Self::cleanup_at`].
    ///
    /// The tick returns this destination's backlog instead of publishing it:
    /// several destinations share the process-wide gauges, so the caller aggregates
    /// every snapshot of a pass before writing them (where a per-destination `set`
    /// left only the last ticked destination visible).
    pub fn tick(&mut self) -> StreamBacklogSnapshot {
        self.tick_and_collect().backlog
    }

    /// [`Self::tick`] with a rate limit shared by every caller: it returns
    /// `false` without doing any work when another caller, the router's flush
    /// loop among them, has ticked this destination within `min_interval`.
    ///
    /// A protocol bridge waiting on a handshake needs a timer of its own when it
    /// runs without the router's loop, yet a timer per waiter multiplied the
    /// destination lock and the full stream walk by the number of pending connects.
    pub fn tick_if_due(&mut self, min_interval: std::time::Duration) -> bool {
        let now = std::time::Instant::now();
        if self
            .last_tick_at
            .is_some_and(|last| now.duration_since(last) < min_interval)
        {
            return false;
        }
        self.tick();
        true
    }

    /// One pass over every stream: its timers are run, its backlog snapshotted,
    /// and the connect and lease events the router acts on are collected.
    ///
    /// The four separate walks this replaces, `tick` plus three `take_*` calls,
    /// locked every `Stream` four times per pass, which accounted for most of the 9
    /// ms `stream_tick` spike. The `take_*` methods remain for callers that want
    /// only one class of event.
    pub fn tick_and_collect(&mut self) -> TickReport {
        self.last_tick_at = Some(std::time::Instant::now());
        let now = now_ms();
        self.cleanup_at(now);
        let streams: Vec<_> = self.streams.values().cloned().collect();
        let mut report = TickReport {
            backlog: StreamBacklogSnapshot {
                live_streams: self.streams.len() as u64,
                ..StreamBacklogSnapshot::default()
            },
            ..TickReport::default()
        };
        let collect_backlog = i2p_metrics::diag::is_enabled(i2p_metrics::DiagGroup::Streaming);
        for s in streams {
            let Ok(mut st) = s.lock() else { continue };
            st.tick();
            if collect_backlog {
                // The per-stream buffers are the memory a stuck application leaves
                // behind, and nothing outside this loop can see them. They are summed
                // on every tick, and the ages are taken from the worst stream, so one
                // stuck transfer shows beside twenty idle ones.
                report.backlog.send_items += st.send_buffer.len() as u64;
                report.backlog.send_bytes += st.send_buffer.size() as u64;
                report.backlog.send_oldest_ms = report
                    .backlog
                    .send_oldest_ms
                    .max(st.send_buffer.oldest_age_ms(now));
                report.backlog.recv_items += st.receive_queue.len() as u64;
                report.backlog.recv_bytes += st.receive_queue_bytes as u64;
                if !st.receive_queue.is_empty() && st.receive_queue_since_ms != 0 {
                    report.backlog.recv_oldest_ms = report
                        .backlog
                        .recv_oldest_ms
                        .max(now.saturating_sub(st.receive_queue_since_ms));
                }
            }
            collect_connect_failure(&mut st, &mut report.failed);
            collect_connect_success(&mut st, &mut report.connected);
            collect_lease_change(&mut st, &mut report.lease_changes);
        }
        report
    }

    /// Table maintenance with a clock supplied by the caller (`tick()` runs it
    /// with the wall clock):
    ///
    /// - it expires the pre-SYN packet buffers after their TTL,
    ///   `MAX_RECEIVE_TIMEOUT`;
    /// - it sweeps the unclaimed incoming queue: streams older than
    ///   `PENDING_INCOMING_TIMEOUT` are ended and removed from both tables, and
    ///   the item and byte budgets drop the oldest entries (see
    ///   `Self::sweep_pending_incoming`);
    /// - it reaps streams that have reached a terminal state once the
    ///   application can no longer need them (see `stream_reapable`).
    pub fn cleanup_at(&mut self, now: u64) {
        let saved_horizon = now.saturating_sub(SAVED_PACKETS_TTL_MS);
        self.saved_packets.retain(|_, e| e.at_ms >= saved_horizon);

        self.sweep_pending_incoming(now);

        // A peer that vanished without a FIN or RST would leave its stream, and its
        // buffers, behind forever, since no timer reaps a live stream. After
        // [`STREAM_IDLE_TIMEOUT_MS`] with no traffic in either direction it is
        // closed with a reset, so the peer ends it at the source instead of
        // retransmitting into a stream we no longer serve.
        for s in self.streams.values() {
            let Ok(mut st) = s.try_lock() else { continue };
            if !st.status.is_terminal()
                && now.saturating_sub(st.last_activity_ms) >= STREAM_IDLE_TIMEOUT_MS
            {
                info!(
                    sid = st.send_stream_id,
                    idle_ms = now.saturating_sub(st.last_activity_ms),
                    "Streaming: stream idle timeout, resetting"
                );
                st.reset();
            }
        }

        let before = self.streams.len();
        self.streams.retain(|_, s| !stream_reapable(s, now));
        // The sweep is what keeps a closed stream from pinning its buffers forever,
        // so what it actually released is counted.
        let reaped = before - self.streams.len();
        if reaped > 0 && i2p_metrics::diag::is_enabled(i2p_metrics::DiagGroup::Streaming) {
            i2p_metrics::METRICS
                .streams_closed_reaped
                .add(reaped as u64);
        }
        // The per-peer counts feed the stream-table ceilings, and they are
        // recomputed from the live table so that a stream ending anywhere gives its
        // slot back.
        self.peer_streams.clear();
        for s in self.streams.values() {
            let Ok(st) = s.try_lock() else { continue };
            if st.status.is_terminal() {
                continue;
            }
            if let Some(peer) = st.remote_dest_key {
                *self.peer_streams.entry(peer).or_insert(0) += 1;
            }
        }
        // The incoming index exists only to drop duplicate SYNs, so entries
        // whose stream is gone or already terminal are forgotten, allowing a
        // peer to open a new stream under the same send id.
        self.incoming_streams.retain(|_, w| match w.upgrade() {
            Some(s) => match s.try_lock() {
                Ok(st) => !st.status.is_terminal(),
                Err(_) => true,
            },
            None => false,
        });
    }
}

/// Whether a terminal stream may leave the destination's tables.
///
/// A stream is kept while `take_connect_failures` still owes its peer a report;
/// otherwise it is reaped once the application has dropped its handle and
/// nothing remains to read or acknowledge, or unconditionally after
/// [`STREAM_TERMINAL_GRACE_MS`], so a handle the application forgot cannot pin
/// the entry forever.
fn stream_reapable(s: &Arc<Mutex<Stream>>, now: u64) -> bool {
    let Ok(st) = s.try_lock() else { return false };
    if !st.status.is_terminal() {
        return false;
    }
    let age = if st.closed_at_ms == 0 {
        0
    } else {
        now.saturating_sub(st.closed_at_ms)
    };
    // An outgoing stream that never learned its send id because the network
    // failed the handshake is a connect failure the router must still record
    // (`take_connect_failures`). A handshake aborted or closed locally owes no
    // report and may be reaped at once. Contexts without such a poller must not
    // leak the entry, hence the retention bound.
    let booked = st.send_stream_id != 0
        || !st.handshake_failed_by_network
        || st.connect_failure_reported
        || age >= CONNECT_FAILURE_RETENTION_MS;
    if !booked {
        return false;
    }
    if age >= STREAM_TERMINAL_GRACE_MS {
        return true;
    }
    // The application has dropped its handle and nothing remains to hand to it
    // or to send: only then may the entry go. Packets still awaiting an ACK do
    // not pin it, since a terminal stream never retransmits, running only the
    // ACK timer in its dead or closed phase.
    Arc::strong_count(s) == 1 && st.receive_queue.is_empty() && st.send_buffer.is_empty()
}

/// Milliseconds on the stream's monotonic clock, used for every interval
/// measurement: RTO, ACK delay, pacing, requeue pauses and reaping grace.
///
/// Every local timer used to read `SystemTime`, so a backward clock step, whether
/// from NTP, a manual change or a VM snapshot, froze the RTO, the ACK timer and
/// pacing until wall time caught up again. The base is the process start offset by
/// [`MONOTONIC_BASE_MS`], so that `0` keeps meaning "never" and a timestamp moved
/// into the past stays positive.
fn now_ms() -> u64 {
    /// An arbitrary origin of the monotonic clock, about 16 minutes of run
    /// time: diagnostics and tests subtract up to a minute from "now", and a
    /// timestamp of `0` must still mean "never sent" without ambiguity.
    const MONOTONIC_BASE_MS: u64 = 1_000_000;
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    let start = START.get_or_init(std::time::Instant::now);
    start.elapsed().as_millis() as u64 + MONOTONIC_BASE_MS
}

/// Wall-clock milliseconds since the epoch.
///
/// It serves only values that cross the process boundary, namely the outbox stamp
/// against which the process-wide queue gauges measure age, since `i2p_metrics`
/// uses wall time too. No interval is ever measured with it.
fn wall_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Public-key length by I2P signing key type, following the `Signature types`
/// registry, used to skip offline-signature option blocks. `None` means a type
/// our parser does not support, such as an exotic one.
fn signing_pubkey_len(key_type: u16) -> Option<usize> {
    use i2p_core::identity::*;
    match key_type {
        SIGNING_KEY_TYPE_DSA_SHA1 => Some(128),
        SIGNING_KEY_TYPE_ECDSA_SHA256_P256 => Some(64),
        SIGNING_KEY_TYPE_ECDSA_SHA384_P384 => Some(96),
        SIGNING_KEY_TYPE_ECDSA_SHA512_P521 => Some(132),
        SIGNING_KEY_TYPE_RSA_SHA256_2048 => Some(256),
        SIGNING_KEY_TYPE_RSA_SHA384_3072 => Some(384),
        SIGNING_KEY_TYPE_RSA_SHA512_4096 => Some(512),
        SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519
        | SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519PH
        | SIGNING_KEY_TYPE_REDDSA_SHA512_ED25519 => Some(32),
        _ => None,
    }
}

/// Signature length by I2P signing key type. `None` marks a type that is not
/// supported.
fn signing_sig_len(key_type: u16) -> Option<usize> {
    use i2p_core::identity::*;
    match key_type {
        SIGNING_KEY_TYPE_DSA_SHA1 => Some(40),
        SIGNING_KEY_TYPE_ECDSA_SHA256_P256 => Some(64),
        SIGNING_KEY_TYPE_ECDSA_SHA384_P384 => Some(96),
        SIGNING_KEY_TYPE_ECDSA_SHA512_P521 => Some(132),
        SIGNING_KEY_TYPE_RSA_SHA256_2048 => Some(256),
        SIGNING_KEY_TYPE_RSA_SHA384_3072 => Some(384),
        SIGNING_KEY_TYPE_RSA_SHA512_4096 => Some(512),
        SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519
        | SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519PH
        | SIGNING_KEY_TYPE_REDDSA_SHA512_ED25519 => Some(64),
        _ => None,
    }
}

// --- Tests -------------------------------------------------------------------

#[cfg(test)]
mod tests;
