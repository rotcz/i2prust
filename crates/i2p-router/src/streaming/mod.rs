//! Streaming bridge: carries I2P Streaming Protocol packets inside
//! `DataMessage` garlic cloves through the hosted destination.
//!
//! On the outbound side, `StreamingDestination` queues raw packet bytes in its
//! outbox (see `i2p-streaming`); the periodic [`spawn_streaming_loop`] drains
//! that queue, and [`StreamFlush`] sends each remote destination's packets as
//! `DataMessage` cloves through [`crate::dest::send_blocks_to_destination`],
//! over tunnels and the ratchet session, in a task of its own.
//!
//! On the inbound side, the router's destination inbox passes decrypted
//! `DataMessage` payloads to [`feed_incoming`], which routes them into the stream
//! state machine and creates incoming streams on SYN. `spawn_streaming_tick`
//! drives the stream timers for scheduled ACKs and resends once per second.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Mutex;
use tokio::task::JoinSet;

use i2p_streaming::{StreamBacklogSnapshot, StreamStatus, StreamingDestination};

use crate::context::RouterContext;
use crate::dest::{self, SharedDestination};
use i2p_netdb::NetDb;

use crate::tunnel::TunnelManager;

/// The streaming endpoint shared by every stream of the hosted destination.
pub type SharedStreaming = Arc<Mutex<StreamingDestination>>;

/// Creates a shared streaming endpoint that signs its packets with the given
/// destination identity (the FROM option plus SYN, SYN-ACK and FIN signatures,
/// because the protocol rejects unsigned SYN and FIN packets), that wakes
/// `outbox_notify` when it queues a packet so the router's flush loop can start
/// immediately, and whose outbox reservations count against the router-wide budget
/// shared by every hosted destination.
pub fn new_shared_with_identity(
    identity: Vec<u8>,
    signing_key_seed: Vec<u8>,
    remote_ids: i2p_streaming::stream::RemoteIdentityMap,
    outbox_notify: Arc<tokio::sync::Notify>,
    router_outbox: Arc<i2p_streaming::RouterOutboxBudget>,
) -> SharedStreaming {
    let mut endpoint = StreamingDestination::with_router_budget(router_outbox);
    endpoint.set_local_identity(identity, signing_key_seed);
    // Streams of the router ride inside ECIES ratchet garlic messages, whose path
    // uses the larger MTU held by `STREAMING_MTU_RATCHETS`, and `send_buffer_flush`
    // bounds every packet both by the header it actually carries and by the peer's
    // advertised maximum.
    endpoint.set_mtu(i2p_streaming::STREAMING_MTU_RATCHETS);
    endpoint.set_remote_identity_source(remote_ids);
    endpoint.set_outbox_notify(outbox_notify);
    Arc::new(Mutex::new(endpoint))
}

/// Feeds a decrypted `DataMessage` body into the stream state machine and
/// returns `true` when the payload was a streaming packet that was handled.
///
/// In-router streaming destinations ride in the **I2CP envelope** (`[size:4][gzip]`,
/// with ports and protocol in the gzip header), and that envelope is inflated
/// before parsing.
///
/// This is the test and loopback convenience for callers holding the raw body: the
/// router dispatcher inflates the envelope once and routes it by protocol, then
/// calls [`feed_payload`].
#[cfg(test)]
pub async fn feed_incoming(streaming: &SharedStreaming, body: &[u8], peer_dest: &[u8; 32]) -> bool {
    // Every `false` here is silent: the dispatcher then tries the datagram service
    // and the I2CP fallback, while the peer waits for a SYN that will never be
    // answered. Logging why the payload was rejected, at `debug` and with at most
    // three lines per inbound packet, lets a stream that never establishes be told
    // apart from one whose packets are lost in the tunnels.
    let Some((_from_port, _to_port, protocol, payload)) =
        i2p_i2np::i2cp::decode_i2cp_payload(body, i2p_streaming::MAX_PACKET_SIZE)
    else {
        if tracing::enabled!(tracing::Level::DEBUG) {
            tracing::debug!(
                peer = %hex::encode(peer_dest),
                len = body.len(),
                "streaming: inbound payload is not an I2CP envelope"
            );
        }
        return false;
    };
    if protocol != i2p_i2np::i2cp::PROTOCOL_TYPE_STREAMING {
        tracing::debug!(
            peer = %hex::encode(peer_dest),
            protocol,
            len = payload.len(),
            "streaming: inbound envelope is not a streaming protocol"
        );
        return false;
    }
    feed_payload(streaming, &payload, peer_dest).await
}

/// The [`feed_incoming`] path for an envelope already inflated and routed by
/// protocol by the dispatcher (one gunzip per inbound message).
pub async fn feed_payload(
    streaming: &SharedStreaming,
    payload: &[u8],
    peer_dest: &[u8; 32],
) -> bool {
    // Parsing once here serves the reject path with a reason and spares the state
    // machine a second parse of the same bytes.
    let packet = match i2p_streaming::Packet::from_bytes(payload) {
        Ok(p) => p,
        Err(_) => {
            if tracing::enabled!(tracing::Level::DEBUG) {
                tracing::debug!(
                    peer = %hex::encode(peer_dest),
                    len = payload.len(),
                    "streaming: inbound packet failed to parse"
                );
            }
            return false;
        }
    };
    // Interop forensics for the canary `no response`: the decrypted packet reaches
    // the state machine yet the stream never acknowledges it, so the header of
    // every inbound packet is recorded, since the send and receive stream ids and
    // the flag word decide whether it can be matched to a stream at all. Only the
    // header is logged, never the payload, because those bytes are the user's
    // traffic, and the `enabled!` gate keeps the formatting off the hot path.
    if tracing::enabled!(tracing::Level::DEBUG) {
        tracing::debug!(
            peer = %hex::encode(peer_dest),
            len = payload.len(),
            send_stream_id = packet.send_stream_id(),
            recv_stream_id = packet.recv_stream_id(),
            flags = packet.flags(),
            "streaming: inbound packet header"
        );
    }
    let mut endpoint = streaming.lock().await;
    endpoint.handle_data_packet(packet, peer_dest);
    true
}

/// One garlic handed to the transport: the payload blocks of a single remote
/// destination, already encoded and grouped.
pub(crate) struct SendBatch {
    destination: SharedDestination,
    pool: crate::tunnel::PoolId,
    target: [u8; 32],
    blocks: Vec<i2p_crypto::ratchet_payload::PayloadBlock>,
    /// Proposal 171: at least one packet in this batch requested an outbound tunnel
    /// switch before transmission.
    switch_outbound_tunnel: bool,
}

/// The future returned by a [`BatchSender`].
type SendFuture =
    std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<()>> + Send>>;

/// Sends one garlic to one remote destination.
///
/// It is injected into [`StreamFlush`] so the scheduler's ordering, admission and
/// decoupling from the timers can be tested without tunnels: a test sender can hold
/// a batch until released and observe which peer is served first.
pub(crate) type BatchSender = Arc<dyn Fn(SendBatch) -> SendFuture + Send + Sync>;

/// The real transport: one ratchet garlic through the destination's own tunnel
/// pool, with a blocking lease-set lookup like the previous inline flush had.
fn router_batch_sender(ctx: RouterContext, tunnels: TunnelManager, netdb: NetDb) -> BatchSender {
    Arc::new(move |batch: SendBatch| {
        let ctx = ctx.clone();
        let tunnels = tunnels.clone();
        let netdb = netdb.clone();
        Box::pin(async move {
            if batch.switch_outbound_tunnel {
                dest::switch_outbound_tunnel(&tunnels, &batch.destination, &batch.target, &batch.pool)
                    .await;
            }
            dest::send_blocks_to_destination(
                &ctx,
                &tunnels,
                &netdb,
                &batch.destination,
                &batch.target,
                &batch.blocks,
                &batch.pool,
                &dest::LookupPolicy::Blocking,
            )
            .await
        })
    })
}

/// How many `(local destination, remote destination)` pairs may have a send in
/// flight at once across the router.
///
/// The per-peer drain bounds what one send holds
/// (`i2p_streaming::MAX_DRAIN_PACKETS_PER_PEER` and
/// `i2p_streaming::MAX_DRAIN_BYTES_PER_PEER`), so this number also bounds the
/// memory the workers retain. It replaces the previous inline concurrency of 8
/// destinations with 4 peers each by one shared, bounded pool.
const MAX_FLUSH_TARGETS_IN_FLIGHT: usize = 32;

/// Streaming flush scheduler: takes due packets from one hosted destination and
/// hands every remote destination's ordered work to a task of its own.
///
/// The periodic loop used to await every destination's flush, and one destination
/// awaited every peer, so a stalled transport held back the next ACK and RTO pass
/// and every other client. Now the loop only schedules: sends run concurrently, a
/// second send to the same peer waits for the first
/// ([`i2p_streaming::StreamingDestination::drain_outbound_claimed`]), peers of one
/// destination and different destinations proceed in parallel within one
/// router-wide budget, and each result is applied to the endpoint instance that
/// drained the packets.
#[derive(Clone)]
pub(crate) struct StreamFlush {
    pools: crate::tunnel_pool::TunnelPoolManager,
    notify: Arc<tokio::sync::Notify>,
    send: BatchSender,
    inflight: Arc<std::sync::atomic::AtomicUsize>,
    max_inflight: usize,
}

impl StreamFlush {
    pub(crate) fn new(
        ctx: RouterContext,
        tunnels: TunnelManager,
        netdb: NetDb,
        pools: crate::tunnel_pool::TunnelPoolManager,
        notify: Arc<tokio::sync::Notify>,
    ) -> Self {
        Self::with_sender(
            pools,
            notify,
            router_batch_sender(ctx, tunnels, netdb),
            MAX_FLUSH_TARGETS_IN_FLIGHT,
        )
    }

    fn with_sender(
        pools: crate::tunnel_pool::TunnelPoolManager,
        notify: Arc<tokio::sync::Notify>,
        send: BatchSender,
        max_inflight: usize,
    ) -> Self {
        Self {
            pools,
            notify,
            send,
            inflight: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            max_inflight,
        }
    }

    /// The pairs whose send may still start now.
    fn capacity(&self) -> usize {
        self.max_inflight
            .saturating_sub(self.inflight.load(std::sync::atomic::Ordering::Relaxed))
    }

    /// The pairs currently being sent; the loop keeps its active cadence while any
    /// is in flight so ACK and RTO keep their granularity.
    fn inflight(&self) -> usize {
        self.inflight.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Starts one ordered send per remote destination of `queued`, the packets
    /// `drain_outbound_claimed` has just taken, and returns whether any send
    /// started.
    fn start(
        &self,
        pool: crate::tunnel::PoolId,
        destination: &SharedDestination,
        streaming: &SharedStreaming,
        queued: Vec<i2p_streaming::OutboundPacket>,
    ) -> bool {
        if queued.is_empty() {
            return false;
        }
        // Grouping follows queue order, because the order within a peer is what the
        // stream produced while the groups themselves are independent.
        let mut order: Vec<[u8; 32]> = Vec::new();
        let mut groups: std::collections::HashMap<
            [u8; 32],
            Vec<i2p_streaming::OutboundPacket>,
        > = std::collections::HashMap::new();
        for packet in queued {
            let group = groups.entry(packet.dest).or_default();
            if group.is_empty() {
                order.push(packet.dest);
            }
            group.push(packet);
        }
        let mut started = false;
        for target in order {
            let Some(packets) = groups.remove(&target) else {
                continue;
            };
            // The drain took whole addressees in queue order and claimed them, so a group
            // is never empty and a peer never appears twice.
            self.spawn_target(pool, destination, streaming, target, packets);
            started = true;
        }
        started
    }

    fn spawn_target(
        &self,
        pool: crate::tunnel::PoolId,
        destination: &SharedDestination,
        streaming: &SharedStreaming,
        target: [u8; 32],
        packets: Vec<i2p_streaming::OutboundPacket>,
    ) {
        self.inflight
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let reserved_bytes: usize = packets.iter().map(|p| p.bytes.len()).sum();
        let mut ticket = SendTicket {
            endpoint: Arc::clone(streaming),
            target,
            inflight: Arc::clone(&self.inflight),
            reserved_packets: packets.len(),
            reserved_bytes,
            committed: false,
        };
        let flush = self.clone();
        let destination = destination.clone();
        let streaming = Arc::clone(streaming);
        // The task is detached on purpose: the loop must be free to run the next pass,
        // for timers, other destinations and other peers, while this send runs.
        tokio::spawn(async move {
            let more = flush
                .send_target(pool, &destination, &streaming, target, packets)
                .await;
            // The results, and with them the reservations, were applied by `send_target`;
            // only an unwind from here on can still owe them.
            ticket.commit();
            // This returns the worker slot, and after a panic below it also returns the
            // claim.
            drop(ticket);
            if more {
                // Work that arrived while this send was in flight is now due, and the loop
                // drains it rather than waiting for its idle tick.
                flush.notify.notify_one();
            }
        });
    }

    /// Sends one remote destination's packets in order, applies the outcome to the
    /// endpoint that drained them, and reports whether more of its work is due.
    async fn send_target(
        &self,
        pool: crate::tunnel::PoolId,
        destination: &SharedDestination,
        streaming: &SharedStreaming,
        target: [u8; 32],
        packets: Vec<i2p_streaming::OutboundPacket>,
    ) -> bool {
        // Real client traffic: a pool that was hibernating resumes its full tunnel
        // count and wakes the maintenance loop.
        self.pools.touch_activity(&pool).await;
        let result = send_target_batches(&self.send, pool, destination, target, packets).await;
        apply_flush_results(streaming, vec![result]).await
    }
}

/// Owns one claimed `(local destination, remote destination)` send.
///
/// Dropping it always returns the worker slot, when the task ended without
/// reporting because of a panic, the claim itself together with the **outbox
/// reservations** of the packets it owned, so a stuck peer cannot outlive the task
/// that owns it and a panicking send cannot leak its slice of the in-flight budget
/// (every panic used to lose up to 64 packets or 64 KiB per attempt). The normal
/// path releases the claim in [`apply_flush_results`] and commits the ticket, after
/// which the drop no longer touches the endpoint at all.
struct SendTicket {
    endpoint: SharedStreaming,
    target: [u8; 32],
    inflight: Arc<std::sync::atomic::AtomicUsize>,
    /// The packets for which the drained send owned reservations.
    reserved_packets: usize,
    /// The number of wire bytes those packets represent.
    reserved_bytes: usize,
    /// Whether the send has reported its outcome and released the reservations.
    committed: bool,
}

impl SendTicket {
    /// The send has applied its results, leaving nothing owed any more.
    fn commit(&mut self) {
        self.committed = true;
    }
}

impl Drop for SendTicket {
    fn drop(&mut self) {
        self.inflight
            .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        // A committed send has already released its claim in
        // [`apply_flush_results`]. Releasing it here a second time, either directly
        // or from a cleanup task spawned because the periodic loop holds the
        // endpoint right now, would drop the claim of the **next** batch to this
        // peer, and a third batch could then leave while the second is still in
        // flight.
        if self.committed {
            return;
        }
        let packets = self.reserved_packets;
        let bytes = self.reserved_bytes;
        match self.endpoint.try_lock() {
            Ok(mut endpoint) => {
                endpoint.release_outbound_claim(&self.target);
                // The transport never reported these packets, so the stream side
                // keeps its normal RTO path and the reservation is released as
                // dropped.
                endpoint.note_outbound_dropped(&self.target, packets, bytes);
            }
            Err(_) => {
                // The periodic loop owns the endpoint right now, so the claim and the
                // reservations are released as soon as it lets go.
                let endpoint = Arc::clone(&self.endpoint);
                let target = self.target;
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    handle.spawn(async move {
                        let mut endpoint = endpoint.lock().await;
                        endpoint.release_outbound_claim(&target);
                        endpoint.note_outbound_dropped(&target, packets, bytes);
                    });
                }
            }
        }
    }
}

/// One remote destination's flush outcome: what the transport took, what must
/// wait for a later attempt, and what could not even be encoded.
struct FlushResult {
    target: [u8; 32],
    sent: Vec<i2p_streaming::OutboundPacket>,
    unsent: Vec<i2p_streaming::OutboundPacket>,
    dropped_packets: usize,
    dropped_bytes: usize,
}

/// Applies a flush pass's outcome to the endpoint that produced it: releases the
/// reservations of the delivered and dropped packets exactly once, requeues the
/// rest in order and gives the remote destination back to the scheduler.
///
/// A target that accepted at least one packet has its requeue backoff cleared,
/// while the targets that failed re-arm theirs in `requeue_outbound`. The return
/// value says whether the endpoint still has due packets, so the caller can wake
/// the loop instead of letting them wait for the idle tick.
async fn apply_flush_results(streaming: &SharedStreaming, results: Vec<FlushResult>) -> bool {
    let mut endpoint = streaming.lock().await;
    for result in results {
        // A packet this pass could not encode is resolved as dropped, so its
        // reservation is released instead of remaining in flight forever.
        if result.dropped_packets > 0 {
            endpoint.note_outbound_dropped(
                &result.target,
                result.dropped_packets,
                result.dropped_bytes,
            );
            tracing::debug!(
                dropped = result.dropped_packets,
                "streaming: outbound packets dropped before the transport"
            );
        }
        if !result.sent.is_empty() {
            let bytes: usize = result.sent.iter().map(|p| p.bytes.len()).sum();
            endpoint.note_outbound_sent(&result.target, result.sent.len(), bytes);
        }
        if !result.unsent.is_empty() {
            let queued_count = result.unsent.len();
            let kept = endpoint.requeue_outbound(result.unsent);
            tracing::debug!(
                queued = queued_count,
                kept,
                "streaming: outbound packets requeued for a later attempt"
            );
        }
        endpoint.release_outbound_claim(&result.target);
    }
    endpoint.has_pending_outbound()
}

/// Sends one remote destination's packets in order and reports which ones the
/// transport accepted, which ones it did not, and which could not be encoded.
///
/// The first failing batch stops the sequence: packets of later batches must not
/// overtake the ones that just failed, so the whole tail returns and is requeued in
/// front of newer packets.
///
/// The queue is packed **per destination** into a single ratchet message, one
/// garlic carrying several `DataMessage` cloves, following the reference batching
/// behaviour. Sending one garlic per packet meant one 1028-byte `TunnelData` cell
/// per packet with 850 or more bytes of random padding each; a window of ACKs now
/// shares one cell stream instead of filling one cell per packet.
async fn send_target_batches(
    send: &BatchSender,
    pool: crate::tunnel::PoolId,
    destination: &SharedDestination,
    target: [u8; 32],
    packets: Vec<i2p_streaming::OutboundPacket>,
) -> FlushResult {
    // Each garlic stays well below the I2NP maximum: a single message above
    // roughly 32 KiB is split into several cells anyway, and a smaller batch bounds
    // the latency of a lost or retried cell series.
    const BATCH_MAX_BYTES: usize = 32 * 1024;
    // The I2CP envelope is encoded once per packet, and the destination's packets
    // are packed into batches in the order the streams produced them.
    let mut batches: Vec<
        Vec<(
            i2p_streaming::OutboundPacket,
            i2p_crypto::ratchet_payload::PayloadBlock,
        )>,
    > = Vec::new();
    let mut current: Vec<(
        i2p_streaming::OutboundPacket,
        i2p_crypto::ratchet_payload::PayloadBlock,
    )> = Vec::new();
    let mut current_bytes = 0usize;
    let mut dropped_packets = 0usize;
    let mut dropped_bytes = 0usize;
    let now = dest::now_secs();
    for packet in packets {
        // Protocol forensics: the first packets of a process are dumped with their
        // headers and options, so an interop failure can be disassembled byte by byte
        // against the reference parsers instead of guessed at. The dump is capped to a
        // handful of packets to stay cheap and quiet.
        {
            static DUMPED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let n = DUMPED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if n < 12 {
                let head = &packet.bytes[..packet.bytes.len().min(96)];
                tracing::debug!(
                    dest = ?packet.dest,
                    port = packet.port,
                    len = packet.bytes.len(),
                    dump = %hex::encode(head),
                    "streaming: outbound packet dump"
                );
            }
        }
        let Some(payload) = i2p_i2np::i2cp::encode_i2cp_payload(
            &packet.bytes,
            0,
            packet.port,
            i2p_i2np::i2cp::PROTOCOL_TYPE_STREAMING,
        ) else {
            tracing::warn!(dest = ?packet.dest, "streaming: envelope encode failed");
            dropped_packets += 1;
            dropped_bytes += packet.bytes.len();
            continue;
        };
        // The 62708-byte maximum in `I2NP_MAX_MESSAGE_SIZE` bounds the reassembled
        // I2NP message, meaning the `DataMessage` body plus its 9-byte header.
        if payload.len() > i2p_i2np::msg::I2NP_MAX_MESSAGE_SIZE - 9 {
            tracing::warn!(
                dest = ?packet.dest,
                len = payload.len(),
                "streaming: DataMessage exceeds I2NP max size, dropped"
            );
            dropped_packets += 1;
            dropped_bytes += packet.bytes.len();
            continue;
        }
        let size = payload.len();
        let block = dest::data_message_block(&packet.dest, &payload, now);
        if !current.is_empty() && current_bytes + size > BATCH_MAX_BYTES {
            batches.push(std::mem::take(&mut current));
            current_bytes = 0;
        }
        current_bytes += size;
        current.push((packet, block));
    }
    if !current.is_empty() {
        batches.push(current);
    }

    let mut sent: Vec<i2p_streaming::OutboundPacket> = Vec::new();
    let mut unsent: Vec<i2p_streaming::OutboundPacket> = Vec::new();
    let mut batch_iter = batches.into_iter();
    while let Some(batch) = batch_iter.next() {
        let mut payloads: Vec<i2p_crypto::ratchet_payload::PayloadBlock> =
            Vec::with_capacity(batch.len());
        let mut batch_packets: Vec<i2p_streaming::OutboundPacket> =
            Vec::with_capacity(batch.len());
        let mut switch_outbound_tunnel = false;
        for (packet, block) in batch {
            switch_outbound_tunnel |= packet.switch_outbound_tunnel;
            payloads.push(block);
            batch_packets.push(packet);
        }
        let request = SendBatch {
            destination: destination.clone(),
            pool,
            target,
            blocks: payloads,
            switch_outbound_tunnel,
        };
        match send(request).await {
            Ok(()) => sent.append(&mut batch_packets),
            Err(e) => {
                tracing::debug!(
                    dest = ?target,
                    blocks = batch_packets.len(),
                    error = %e,
                    "streaming: batched outbound send failed; the rest of the order waits"
                );
                unsent.append(&mut batch_packets);
                for rest in batch_iter {
                    unsent.extend(rest.into_iter().map(|(packet, _)| packet));
                }
                break;
            }
        }
    }
    FlushResult {
        target,
        sent,
        unsent,
        dropped_packets,
        dropped_bytes,
    }
}

/// Aggregated backlog of every hosted destination, published once per pass.
///
/// The gauges in [`i2p_metrics::METRICS`] are process-wide, yet a router hosts
/// several destinations at once, including built-in ones, SAM, BOB and I2CP. A
/// `set` from each destination's tick left `/api/status` showing whichever
/// destination the `HashMap` happened to yield last; folding the snapshots here
/// keeps the totals and the worst age.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct StreamBacklogTotals {
    live_streams: u64,
    send_items: u64,
    send_bytes: u64,
    send_oldest_ms: u64,
    recv_items: u64,
    recv_bytes: u64,
    recv_oldest_ms: u64,
}

impl StreamBacklogTotals {
    /// Counters add up, while ages keep the worst destination, so one stuck stream
    /// stays visible beside idle ones.
    pub(crate) fn add(&mut self, snap: StreamBacklogSnapshot) {
        self.live_streams += snap.live_streams;
        self.send_items += snap.send_items;
        self.send_bytes += snap.send_bytes;
        self.send_oldest_ms = self.send_oldest_ms.max(snap.send_oldest_ms);
        self.recv_items += snap.recv_items;
        self.recv_bytes += snap.recv_bytes;
        self.recv_oldest_ms = self.recv_oldest_ms.max(snap.recv_oldest_ms);
    }

    /// Writes the totals to the shared gauges. `streams_live` is always published
    /// (Category 2), while per-stream send/receive buffer aggregates are updated
    /// when `Streaming` profiling is active (or via explicit `publish()` in tests).
    pub(crate) fn publish(&self) {
        let m = &i2p_metrics::METRICS;
        m.streams_live.set(self.live_streams);
        m.stream_send_pending_items.set(self.send_items);
        m.stream_send_pending_bytes.set(self.send_bytes);
        m.stream_send_pending_oldest_ms.set(self.send_oldest_ms);
        m.stream_receive_pending_items.set(self.recv_items);
        m.stream_receive_pending_bytes.set(self.recv_bytes);
        m.stream_receive_pending_oldest_ms.set(self.recv_oldest_ms);
    }

    /// Publishes only the always-on `streams_live` gauge.
    pub(crate) fn publish_live_only(&self) {
        i2p_metrics::METRICS.streams_live.set(self.live_streams);
    }
}

/// Failures from one streaming pass that remain real once liveness wins: a
/// destination that also completed a handshake in the same pass is reachable, and
/// booking the failure would immediately re-block it for 5 to 300 s. Four parallel
/// streams of one page fail together, so the destination is booked **once**; four
/// failures in one tick used to push `connect_failures` from 0 to 4 and straight
/// into a 40 to 300 s block. The filter lives outside the loop so these rules stay
/// unit-testable.
fn actionable_connect_failures(
    failed: Vec<[u8; 32]>,
    connected: &[[u8; 32]],
) -> Vec<[u8; 32]> {
    let successful: std::collections::HashSet<[u8; 32]> = connected.iter().copied().collect();
    let mut seen = std::collections::HashSet::new();
    failed
        .into_iter()
        .filter(|dest| {
            if successful.contains(dest) {
                tracing::debug!(
                    dest = ?dest,
                    "streaming: single connect failure ignored; a parallel connect to the \
                     same destination succeeded"
                );
                return false;
            }
            seen.insert(*dest)
        })
        .collect()
}

/// What the tunnel manager must be told after one streaming pass.
#[derive(Debug, Default)]
struct StreamEventEffects {
    /// Outbound tunnels through which a SYN-ACK returned.
    confirmed_out: Vec<u32>,
    /// Outbound tunnels whose streams reported duplicates or RTO
    /// retransmissions.
    struck_out: Vec<u32>,
}

/// Applies one pass of streaming events to a destination's context.
///
/// Connect outcomes come first, so a parallel success is not undone by a failure
/// in the same pass, and the packet-loss rotations follow. A loss report rotates
/// **both** legs in use: the remote lease and our own outbound pin, which used to
/// remain on the tunnel losing the retransmissions.
///
/// The tunnel manager is told about the confirmed and struck outbound tunnels by
/// the caller, *outside* the destination lock, so the two locks are never
/// nested.
fn apply_stream_events(
    dcx: &mut i2p_client::destination::DestinationContext,
    failed: Vec<[u8; 32]>,
    connected: Vec<[u8; 32]>,
    lease_changes: Vec<[u8; 32]>,
) -> StreamEventEffects {
    let mut effects = StreamEventEffects::default();
    // A parallel connect to the same destination proves it is alive, so a failure
    // recorded in this pass must not block it, since the success below would
    // otherwise be undone at once.
    let real_failures = actionable_connect_failures(failed, &connected);
    // A stream that received its SYN-ACK proves the path works: it drops the
    // failure streak before a new failure can extend it, and confirms the outbound
    // tunnel that carried the reply.
    for dest in connected {
        dcx.note_connect_success(&dest);
        if let Some(bid) = dcx.pinned_out_tunnel(&dest) {
            effects.confirmed_out.push(bid);
        }
        tracing::debug!(
            dest = ?dest,
            "streaming: connect succeeded; backoff streak cleared"
        );
    }
    // A stream that never received its SYN-ACK points at the lease that carried
    // the SYNs, so that lease is marked suspect and the retransmit after this run
    // picks a different tunnel instead of spending two more RTOs on the same dead
    // one.
    for dest in real_failures {
        // Which tunnel swallowed the SYNs: the pin is cleared by the failure, so it
        // must be read first. A cluster of failures on one build id points to a dead
        // tunnel, while a spread points to the destination's side.
        let pinned = dcx.pinned_out_tunnel(&dest);
        let marked = dcx.note_connect_failure(&dest);
        tracing::debug!(
            dest = ?dest,
            pinned,
            marked,
            "streaming: connect failed without SYN-ACK; pin and lease rotated"
        );
    }
    // A retransmission or a duplicate says the paths in use are losing packets,
    // so the remote lease rotates, our outbound pin drops, and the tunnel that
    // carried them takes a strike so selection and the test scheduler both see
    // it.
    for dest in lease_changes {
        let old_out = dcx.pinned_out_tunnel(&dest);
        let before = dcx.pinned_remote_lease(&dest);
        dcx.rotate_remote_lease(&dest);
        dcx.unpin_out_tunnel(&dest);
        if let Some(bid) = old_out {
            effects.struck_out.push(bid);
        }
        tracing::debug!(
            dest = ?dest,
            lease = before,
            out = old_out,
            "streaming: duplicate/resend; remote lease and outbound pin rotated"
        );
    }
    effects
}

/// Per-destination stream loop: runs stream timers and flushes the outbox of
/// every hosted destination, including built-in ones and SAM sessions created at
/// runtime.
///
/// Cadence: the outbox drain runs every 5 ms while any destination has queued
/// packets and every 50 ms when everything is idle, while the streams' own ACK and
/// resend timers (`StreamingDestination::tick_and_collect`) run at most every
/// 25 ms. At one second per pass a scheduled quick ACK could sit for a whole
/// second, inflating the peer's RTT estimate, which directly sets its pacing time,
/// and delaying retransmissions; the reference behaviour runs those timers per
/// stream at RTT/10 granularity, capped by the 100 ms `ack_delay`, so 25 to 50 ms
/// keeps that bound without busy-looping.
///
/// The pass is also cut short by
/// [`crate::dest::DestinationRegistry::notify_outbox`]: the inbound dispatcher
/// rings it as soon as it has fed a packet into a stream state machine, and every
/// stream rings it when it queues a packet (`Stream::outbox_notify`), so a SYN-ACK,
/// a quick ACK or a chunk written by a client leaves immediately instead of waiting
/// for the tick. The timer below is only the ACK and RTO granularity.
///
/// This loop only schedules sends. It drains each destination's due packets and
/// hands every remote destination's ordered work to a task of its own
/// ([`StreamFlush`]), so a send waiting on a shaper, a lease-set lookup or a dead
/// peer no longer holds the next ACK and RTO pass or another client's data.
/// Endpoints without due packets start no task at all, and the timers keep running
/// while every outbox is empty.
pub fn spawn_streaming_loop(
    tasks: &mut JoinSet<anyhow::Result<()>>,
    ctx: &RouterContext,
    netdb: &NetDb,
    tunnels: &TunnelManager,
    pools: &crate::tunnel_pool::TunnelPoolManager,
    registry: crate::dest::DestinationRegistry,
) {
    let pools = pools.clone();
    let outbox_notify = registry.outbox_notify();
    let flush = StreamFlush::new(
        ctx.clone(),
        tunnels.clone(),
        netdb.clone(),
        pools.clone(),
        Arc::clone(&outbox_notify),
    );
    let tunnels = tunnels.clone();
    tasks.spawn(async move {
        // A packet appearing in an outbox used to wait for the next 50 ms tick,
        // adding up to 50 ms to every burst. The loop keeps a 5 ms cadence while
        // any destination has queued data and falls back to 50 ms, the ACK and RTO
        // timer granularity, when everything is idle, so the latency gain costs
        // nothing on a quiet router.
        const ACTIVE_TICK: Duration = Duration::from_millis(5);
        const IDLE_TICK: Duration = Duration::from_millis(50);
        // The stream state machines, their ACK and resend timers, backlog gauges
        // and table sweep, do not need the flush cadence: running them on every 5
        // ms wake-up meant four full passes over every stream per tick and the 9 ms
        // `stream_tick` spike. The outbox is still drained as often as before.
        const STREAM_TICK_INTERVAL: Duration = Duration::from_millis(25);
        let mut last_stream_tick: Option<std::time::Instant> = None;
        // A round-robin cursor over the hosted destinations.
        let mut next_destination = 0usize;
        loop {
            let stream_tick_due = last_stream_tick
                .is_none_or(|at| at.elapsed() >= STREAM_TICK_INTERVAL);
            if stream_tick_due {
                last_stream_tick = Some(std::time::Instant::now());
            }
            let mut busy = streaming_pass(
                &flush,
                &registry,
                &pools,
                &tunnels,
                stream_tick_due,
                &mut next_destination,
            )
            .await;
            // A send in flight means live traffic, so the short cadence stays: the
            // ACK and RTO timers of its streams are not halved by a slow transport.
            busy |= flush.inflight() > 0;
            // The inbound dispatcher rings this as soon as it has fed a packet into
            // a stream state machine, so a reply it produced, whether SYN-ACK,
            // quick ACK or data, leaves at once instead of on the next tick.
            // `notify_one` stores a permit while we are inside the pass, so a
            // wake-up is never lost.
            let tick = tokio::time::sleep(if busy { ACTIVE_TICK } else { IDLE_TICK });
            tokio::select! {
                _ = outbox_notify.notified() => {}
                _ = tick => {}
            }
        }
    });
}

/// Rotates `entries` so that consecutive scheduler passes start with a different
/// hosted destination.
///
/// The registry hands its entries out in hash order, and the first destination of
/// a pass takes the whole free worker budget, so a busy destination that sorts
/// first once starved every other one. The cursor advances by one per pass;
/// `entries` is rebuilt from the registry each time, so the rotation is always
/// measured against that stable order.
fn rotate_destination_start<T>(entries: &mut [T], cursor: &mut usize) {
    if entries.is_empty() {
        return;
    }
    let len = entries.len();
    entries.rotate_left(*cursor % len);
    *cursor = (*cursor + 1) % len;
}

/// One pass of the streaming loop: runs the timers of every hosted destination,
/// applies their events, and hands the due outbound work to the send tasks.
///
/// It returns whether the pass left work behind, whether queued packets or a
/// started send, which the loop turns into its short cadence. The pass never
/// awaits a transport, because [`StreamFlush::start`] only spawns the tasks.
async fn streaming_pass(
    flush: &StreamFlush,
    registry: &crate::dest::DestinationRegistry,
    pools: &crate::tunnel_pool::TunnelPoolManager,
    tunnels: &TunnelManager,
    stream_tick_due: bool,
    next_destination: &mut usize,
) -> bool {
    let mut busy = false;
    // Every hosted destination contributes to one set of gauges, so the pass
    // collects all backlogs first and publishes afterwards.
    let mut backlog = StreamBacklogTotals::default();
    // The registry hands its entries out in hash order, so the first destination
    // always received the whole free worker budget while the rest found it
    // exhausted. Rotating the starting point gives the nearest destination first
    // claim on the free slots in each pass instead.
    let mut entries = registry.entries();
    rotate_destination_start(&mut entries, next_destination);
    for (pool, entry) in entries {
        let Some(streaming) = entry.streaming else {
            continue;
        };
        // One lock per destination per pass covers the timers and the drain that hands
        // packets over, so neither waits for a send.
        let (report, queued) = {
            let mut endpoint = streaming.lock().await;
            let report = stream_tick_due.then(|| {
                // One walk takes one `Stream` lock per stream, collecting the
                // timers and the three event sets together.
                if i2p_metrics::diag::is_enabled(i2p_metrics::DiagGroup::Streaming) {
                    let epoch = i2p_metrics::diag::active_epoch(i2p_metrics::DiagGroup::Streaming);
                    let started = std::time::Instant::now();
                    let out = endpoint.tick_and_collect();
                    if let Some(_g) = i2p_metrics::diag::DiagWriteGuard::try_enter(
                        i2p_metrics::DiagGroup::Streaming,
                    ) {
                        if i2p_metrics::diag::active_epoch(i2p_metrics::DiagGroup::Streaming)
                            == epoch
                        {
                            i2p_metrics::METRICS
                                .stream_tick
                                .note_us(started.elapsed().as_micros() as u64);
                        }
                    }
                    out
                } else {
                    endpoint.tick_and_collect()
                }
            });
            // Only the peers a worker may own right now are drained: peers with a
            // send in flight keep their packets, so their order survives and their
            // queue keeps its reservation.
            let capacity = flush.capacity();
            let queued = if capacity == 0 {
                Vec::new()
            } else {
                endpoint.drain_outbound_claimed(capacity)
            };
            (report, queued)
        };
        if let Some(report) = report {
            // An open stream is client activity even when its queue is empty, for
            // an idle proxy pool must not hibernate under a live connection.
            if report.backlog.live_streams > 0 {
                pools.touch_activity(&pool).await;
            }
            backlog.add(report.backlog);
            if !report.failed.is_empty()
                || !report.connected.is_empty()
                || !report.lease_changes.is_empty()
            {
                let effects = {
                    let mut dcx = entry.ctx.lock().await;
                    apply_stream_events(
                        &mut dcx,
                        report.failed,
                        report.connected,
                        report.lease_changes,
                    )
                };
                // This runs outside the destination lock because the tunnel manager holds a
                // lock of its own, and streaming must never order the two.
                for bid in effects.confirmed_out {
                    tunnels.note_outbound_confirmed(bid).await;
                }
                for bid in effects.struck_out {
                    tunnels.note_stream_loss(bid).await;
                }
            }
        }
        if !queued.is_empty() {
            // The sends run in their own tasks; this only schedules them.
            busy |= flush.start(pool, &entry.ctx, &streaming, queued);
        }
    }
    if stream_tick_due {
        // `streams_live` is always-on; detailed send/receive buffer gauges are
        // published only while Streaming profiling is enabled.
        if i2p_metrics::diag::is_enabled(i2p_metrics::DiagGroup::Streaming) {
            backlog.publish();
        } else {
            backlog.publish_live_only();
        }
    }
    busy
}

/// Demo service built on the bridge to verify it live end to end, using two
/// hosted destinations: the client opens a stream through the tunnels to the echo
/// peer, which accepts and echoes at the stream level.
///
/// - `server` accepts incoming streams and echoes their data back;
/// - `client` periodically opens a stream to `target_hash`, sends
///   `stream ping`, and logs when the echo comes back.
///
/// Markers: `streaming: stream ping sent` -> `streaming: incoming stream
/// accepted` -> `streaming: received on incoming stream` ->
/// `streaming: echo received`.
///
/// Diagnostic only: the router starts it when `I2P_ENABLE_STREAMING_DEMO=1` is set,
/// because it spends the user's `primary` destination on streams nobody asked.
pub fn streaming_demo_enabled() -> bool {
    std::env::var("I2P_ENABLE_STREAMING_DEMO")
        .map(|v| matches!(v.trim(), "1" | "true" | "yes"))
        .unwrap_or(false)
}

pub fn spawn_streaming_demo(
    tasks: &mut JoinSet<anyhow::Result<()>>,
    client: SharedStreaming,
    target_hash: [u8; 32],
    server: SharedStreaming,
) {
    // The accept-and-echo server.
    {
        let server = server.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_millis(250));
            loop {
                interval.tick().await;
                let accepted = { server.lock().await.accept_incoming() };
                let Some(stream) = accepted else { continue };
                tracing::info!("streaming: incoming stream accepted");
                tokio::spawn(run_echo_server(stream));
            }
        });
    }

    // The loopback client waits for the destinations to become reachable, then
    // opens one stream and verifies the echo.
    tasks.spawn(async move {
        tokio::time::sleep(Duration::from_secs(180)).await;
        loop {
            let stream = {
                let mut endpoint = client.lock().await;
                endpoint.create_outgoing_stream(target_hash, 7777)
            };
            if let Ok(mut s) = stream.lock() {
                s.send(b"stream ping");
            }
            tracing::info!("streaming: stream ping sent");
            // The client waits up to 30 s for the echo.
            let mut got = 0usize;
            let mut buf = vec![0u8; 4096];
            for _ in 0..120 {
                tokio::time::sleep(Duration::from_millis(250)).await;
                let n = match stream.lock() {
                    Ok(mut s) => s.read_some(&mut buf),
                    Err(_) => 0,
                };
                if n > 0 {
                    got += n;
                    tracing::info!(len = n, bytes = ?&buf[..n.min(32)], "streaming: echo received");
                    // A graceful close exercises the Closing to Closed state machine and logs the
                    // stream metrics snapshot.
                    if let Ok(mut s) = stream.lock() {
                        s.close();
                        tracing::info!(
                            metrics = ?s.metrics(),
                            "streaming: client close complete"
                        );
                    }
                    break;
                }
            }
            if got == 0 {
                // A ping that receives no echo must not leave the stream `Open`:
                // `stream_reapable` collects only terminal statuses, so every retry
                // here would add another pair of eternal streams on the `primary`
                // destination.
                if let Ok(mut s) = stream.lock() {
                    s.reset();
                }
                tracing::debug!("streaming: no echo yet, retrying in 300s");
            }
            tokio::time::sleep(Duration::from_secs(300)).await;
        }
    });
}

/// Echoes everything a demo client sends back to it.
///
/// One 4096-byte read per 250 ms tick capped the demo at a nominal 16 KiB/s, so
/// every faster path looked equally slow. The loop now drains up to 64 KiB per read
/// until the receive queue is empty and only then waits a short tick, which lets
/// the echo follow whatever rate the sender achieves.
async fn run_echo_server(stream: Arc<std::sync::Mutex<i2p_streaming::Stream>>) {
    const ECHO_CHUNK: usize = 64 * 1024;
    // The loop parks on `read_notify`, which a data packet, a FIN and a reset all
    // ring, so this tick only re-checks a peer that never opens or closes the
    // stream at all and can stay coarse without adding echo latency.
    const IDLE_TICK: Duration = Duration::from_millis(250);
    let read_notify = match stream.lock() {
        Ok(s) => s.read_notify(),
        Err(_) => return,
    };
    let mut buf = vec![0u8; ECHO_CHUNK];
    let mut echoed = 0usize;
    let mut announced = false;
    loop {
        // The receive queue is drained, with each chunk echoed before the next read so
        // the peer's window keeps moving.
        loop {
            let n = {
                let Ok(mut s) = stream.lock() else {
                    return;
                };
                s.read_some(&mut buf)
            };
            if n == 0 {
                break;
            }
            if !announced {
                // The demo marker stays at INFO once per stream, because per-chunk detail would
                // print one line per 64 KiB of a bulk transfer.
                announced = true;
                tracing::info!(len = n, "streaming: received on incoming stream");
            } else {
                tracing::trace!(len = n, "streaming: echo chunk");
            }
            let Ok(mut s) = stream.lock() else {
                return;
            };
            s.send(&buf[..n]);
            echoed += n;
        }
        // The loop exits once the peer has closed, with FIN answered, and the queue has
        // drained; it then logs the server-side metrics snapshot.
        let closed = {
            let Ok(s) = stream.lock() else {
                return;
            };
            let closed = matches!(
                s.status,
                StreamStatus::Closed | StreamStatus::Reset | StreamStatus::Terminated
            );
            if closed {
                tracing::info!(
                    bytes_echoed = echoed,
                    metrics = ?s.metrics(),
                    "streaming: incoming stream closed"
                );
            }
            closed
        };
        if closed {
            return;
        }
        tokio::select! {
            _ = read_notify.notified() => {}
            _ = tokio::time::sleep(IDLE_TICK) => {}
        }
    }
}

#[cfg(test)]
mod tests;
