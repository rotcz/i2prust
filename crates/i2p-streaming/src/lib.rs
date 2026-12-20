//! I2P Streaming Protocol: reliable stream transport over I2P tunnels.
//!
//! This crate implements the I2P Streaming Protocol, which provides reliable,
//! ordered delivery of data over I2P tunnels; in the network stack it occupies
//! the place that TCP holds in an ordinary host, though the tunnels beneath it
//! owe nothing to an ordinary wire.
//!
//! ## Architecture
//!
//! - [`packet`]: wire format of streaming packets (header, flags, options, payload)
//! - [`stream`]: stream state machine (connection, ACK/NACK, window control, RTT)
//!
//! ## Key Features
//!
//! - Connection-oriented: a SYN/SYN-ACK handshake opens a stream, CLOSE ends it
//!   gracefully, and RST aborts it.
//! - Explicit connection states following the reference scheduler
//!   (`New`/`Connecting` -> `Open` -> `Closing` -> `Closed`, plus
//!   `Reset`/`Terminated`), each with its own scheduler ticks.
//! - Reliable delivery: ACK/NACK, with immediate NACK retransmission and
//!   resends driven by the RTO timer.
//! - Flow control: window-based congestion control in the published reference
//!   manner (Reno-like growth, delay-based drops, and choke handling for
//!   60000/61000/65534/65535).
//! - RTT estimation: EWMA-based round-trip time tracking with jitter, using
//!   slow and fast filters that drive the RTO and pacing.
//! - Out-of-order buffering: packets are reordered before delivery.
//! - Choking detection and advertisement: backpressure signals from the
//!   receiver, reported to the peer in quick ACK `DELAY_REQUESTED` options.
//! - Per-stream metrics: [`StreamMetrics`] snapshots via `Stream::metrics`.

pub mod packet;
pub mod stream;

pub use packet::{
    Packet, MAX_PACKET_SIZE, PACKET_FLAG_CLOSE, PACKET_FLAG_DELAY_REQUESTED, PACKET_FLAG_ECHO,
    PACKET_FLAG_FROM_INCLUDED, PACKET_FLAG_MAX_PACKET_SIZE_INCLUDED, PACKET_FLAG_NO_ACK,
    PACKET_FLAG_OFFLINE_SIGNATURE, PACKET_FLAG_PROFILE_INTERACTIVE, PACKET_FLAG_RESET,
    PACKET_FLAG_SIGNATURE_INCLUDED, PACKET_FLAG_SIGNATURE_REQUESTED, PACKET_FLAG_SYNCHRONIZE,
    STREAMING_MTU, STREAMING_MTU_RATCHETS,
};
pub use stream::{
    new_outbox, OutboundPacket, Outbox, OutboxInner, OutboxLedger, OutboxLimits, OutboxQueueStats,
    RouterOutboxBudget, SendBuffer, SendBufferQueue, Stream, StreamBacklogSnapshot, StreamMetrics,
    StreamStatus, StreamingDestination, StreamingMtuStats, TickReport,
    COMPRESSION_THRESHOLD_SIZE,
    DELAY_CHOKING, DELAY_CHOKING_2, DELAY_CHOKING_3, DELAY_CHOKING_JAVA, INITIAL_RTO,
    INITIAL_RTT, INITIAL_SYN_RTO,
    INITIAL_WINDOW_SIZE, MAX_DRAIN_BYTES_PER_PASS, MAX_DRAIN_BYTES_PER_PEER,
    MAX_DRAIN_PACKETS_PER_PASS, MAX_DRAIN_PACKETS_PER_PEER, MAX_NUM_RESEND_ATTEMPTS,
    MAX_OUTBOX_BYTES_PER_DESTINATION, MAX_OUTBOX_BYTES_PER_PEER, MAX_OUTBOX_BYTES_PER_ROUTER,
    MAX_OUTBOX_PACKETS_PER_DESTINATION, MAX_OUTBOX_PACKETS_PER_PEER, MAX_OUTBOX_PACKETS_PER_ROUTER,
    MAX_RECEIVE_TIMEOUT, MAX_WINDOW_SIZE, MIN_RTO, MIN_WINDOW_SIZE, PENDING_INCOMING_TIMEOUT,
    RTT_EWMA_ALPHA, SLOWRTT_EWMA_ALPHA, SYN_TIMEOUT,
};
