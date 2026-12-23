use crate::bandwidth::SendClass;
use crate::context::RouterContext;
use anyhow::Result;
use i2p_i2np::msg::{
    default_expiration, next_message_id, now_ms, I2npMessage, I2npMessageType, ShortTunnelBuildMsg,
    TunnelBuildRecord, TunnelDataMsg, TunnelGatewayMsg, VariableTunnelBuildMsg,
};
use i2p_i2np::tunnel_build::{
    apply_request_onion, apply_short_request_onion, encrypt_request_record_with_options,
    encrypt_short_request_record_with_options, process_build_response_with_options,
    process_short_build_response_with_options, BuildHop, BuildReplyRecord, EncryptedHop,
    ShortHopKeys, TunnelBandwidthRequest,
};
use i2p_netdb::NetDb;
use i2p_transport_ntcp2::I2npOutbound;
use std::{
    collections::{HashMap, HashSet},
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex as StdMutex,
    },
};
use tokio::sync::Mutex;
use tracing::{debug, info, trace};

/// This is per-hop metadata for a standard build, where each record describes one hop of the path that will carry the tunnel.
#[cfg(feature = "spec-tunnels")]
#[derive(Debug, Clone)]
pub struct HopMeta {
    pub tunnel_id: u32,
    pub next_tunnel_id: u32,
    /// The hop's RouterHash, which serves both as its NetDB key and as the key of
    /// its transport session, is the only peer identifier kept here; the build
    /// record itself is encrypted separately to the hop's X25519 key
    /// (`BuildHop::encryption_pub`), so the identity that names the peer and the
    /// key that guards the record remain distinct.
    pub peer_key: [u8; 32],
    pub layer_key: [u8; 32],
    pub layer_iv_key: [u8; 32],
    /// The `router.version` that the hop advertised when the build was assembled, kept for diagnostics, where it helps correlate a dead tunnel with the implementation that stood at its far end.
    pub version: String,
}

/// The pool's identity is the identity hash of the local destination to which the pool belongs, while the router's own pool uses the router identity hash; every tunnel is built for exactly one pool, and this value keeps that belonging unambiguous.
pub type PoolId = [u8; 32];

/// This is integrity and O(1) lookup metadata for the inbound tunnel build's own
/// `phony` record (+), which lets a returning reply be recognized without scanning
/// every slot.
#[cfg(feature = "spec-tunnels")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhonyCheck {
    /// The slot index of our phony record within the build message, a small coordinate by which the returning reply can name it.
    pub slot: usize,
    /// This holds bytes `[48..64]` of the cleartext phony record, sixteen uniform CSPRNG bytes placed after `own_hash[..16]` and the thirty-two-byte ephemeral X25519 key; when a hop rewrites `msg_id`, this value serves only as an O(1) lookup hint and never as proof of authenticity.
    pub hint: [u8; 16],
    /// The SHA-256 digest of the full cleartext phony record, whether it spans 528 bytes in the long format or 218 bytes in the short one, kept so the returned copy can be checked without trusting its hint.
    pub sha256: [u8; 32],
}

#[cfg(feature = "spec-tunnels")]
impl PhonyCheck {
    pub fn from_record(slot: usize, record: &[u8]) -> Self {
        use sha2::{Digest, Sha256};
        let mut hint = [0u8; 16];
        hint.copy_from_slice(&record[48..64]);
        let digest = Sha256::digest(record);
        let mut sha256 = [0u8; 32];
        sha256.copy_from_slice(&digest);
        Self { slot, hint, sha256 }
    }

    /// This is a verification of the returned phony record by SHA-256 comparison in constant time, so the digest confirms the record while revealing nothing through timing.
    pub fn verify(&self, record: &[u8]) -> bool {
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(record);
        crate::constant_time::constant_time_eq(digest.as_slice(), &self.sha256)
    }
}

/// This record describes a pending inbound build that waits for the reply forwarded back by the last hop; the reply arrives as a forwarded `VariableTunnelBuild` whose message ID equals the reply message ID, and until then the tunnel exists only as an expectation.
#[cfg(feature = "spec-tunnels")]
#[derive(Debug, Clone)]
pub struct PendingInbound {
    /// The pool for which this inbound tunnel is being built, the destination that will later draw leases from its endpoint.
    pub pool: PoolId,
    /// This is the gateway hop, the first hop of the path, where outbound data enters the tunnel and begins its wrapped journey.
    pub gateway_ident: [u8; 32],
    /// The gateway's receive tunnel ID, which is published as the tunnel's entry ID so senders know where the first hop listens.
    pub gateway_tunnel_id: u32,
    /// This is our own receive tunnel ID, the random identifier assigned as the next ident when the inbound configuration is created; the last hop forwards `TunnelData` to us under this ID, and it is the endpoint's private address rather than the published entry.
    pub endpoint_tunnel_id: u32,
    pub hop_onions: Arc<Vec<EncryptedHop>>,
    pub record_hop_of: Arc<Vec<usize>>,
    pub hop_meta: Vec<HopMeta>,
    pub created_ms: u64,
    /// This holds the per-hop keys derived for a short build, in hop order, or `None` for the classic builds with 528-byte records; in the latter case completion arrives as a forwarded `ShortTunnelBuild` at the local reply endpoint.
    pub short_keys: Option<Arc<Vec<ShortHopKeys>>>,
    /// This is the mandatory integrity digest and O(1) lookup hint for the phony
    /// record, kept together because a hint saves time and the digest keeps that
    /// speed honest.
    pub phony_check: Option<PhonyCheck>,
}

/// A router-wide `Vec::capacity()` budget shared across our own inbound tunnel endpoints and kept separate from [`i2p_crypto::tunnel_crypto::TRANSIT_FRAGMENT_BUDGET_BYTES`], so the fragments of foreign transit traffic can never starve the reassembly of client data.
#[cfg(feature = "spec-tunnels")]
const INBOUND_FRAGMENT_BUDGET_BYTES: usize = 16 * 1024 * 1024;

#[cfg(feature = "spec-tunnels")]
#[derive(Clone)]
struct InboundFragmentBudget(Arc<i2p_crypto::tunnel_crypto::FragmentBudget>);

#[cfg(feature = "spec-tunnels")]
impl Default for InboundFragmentBudget {
    fn default() -> Self {
        Self(i2p_crypto::tunnel_crypto::FragmentBudget::new(
            INBOUND_FRAGMENT_BUDGET_BYTES,
        ))
    }
}

/// This is the hot data-plane state for one established inbound endpoint.
///
/// This state is stored outside `TunnelManager::inner` under a synchronous `RwLock`, so an incoming client cell can decrypt, reassemble its fragments under a per-tunnel mutex, and update counters and liveness without ever touching `TunnelManager::inner`.
#[cfg(feature = "spec-tunnels")]
#[derive(Debug)]
pub(crate) struct InboundRuntime {
    pub build_id: u32,
    pub pool: PoolId,
    /// The last hop's RouterHash, or `None` when the inbound tunnel is a local zero-hop path and has no distant endpoint to name.
    pub last_hop_peer: Option<[u8; 32]>,
    pub layer_keys: Arc<Vec<i2p_crypto::tunnel_crypto::LayerCipher>>,
    pub received_bytes: AtomicU64,
    pub received_msgs: AtomicU64,
    pub delivered_msgs: AtomicU64,
    /// The timestamp in milliseconds of the last cell whose checksum verified and which decrypted here, a quiet pulse by which the endpoint's liveness is read.
    pub last_ok_ms: AtomicU64,
    /// This flag is set when the endpoint is removed or replaced, so an in-flight decryption belonging to an older generation can never feed its fragments into a retired endpoint.
    pub closed: AtomicBool,
    /// The persistent fragment assembler for this tunnel, wired to the client `FragmentBudget` so its patience for incomplete messages is bounded.
    pub assembler: StdMutex<i2p_crypto::tunnel_crypto::FragmentAssembler>,
}

/// This is the hot data-plane state for one established outbound tunnel.
///
/// This state is stored outside `TunnelManager::inner` under a synchronous `RwLock`, so outbound client sends never acquire `TunnelManager::inner` on the fast path and the lock is not asked to remember more than the cell before it.
#[derive(Debug)]
pub(crate) struct OutboundRuntime {
    pub build_id: u32,
    pub pool: PoolId,
    pub generation: u64,
    pub gateway_tunnel_id: u32,
    #[cfg(feature = "spec-tunnels")]
    pub layer_keys: Arc<Vec<i2p_crypto::tunnel_crypto::LayerCipher>>,
    pub sent_msgs: AtomicU64,
    pub send_failed: AtomicU64,
    pub closed: AtomicBool,
}

/// An established inbound tunnel for which our router is the endpoint, the far end of a path whose layers have already been unwound.
#[cfg(feature = "spec-tunnels")]
#[derive(Debug, Clone)]
pub struct InboundTunnelState {
    pub build_id: u32,
    /// The pool to which this inbound tunnel belongs, which is also the lease source from which its entry may be published.
    pub pool: PoolId,
    pub gateway_ident: [u8; 32],
    /// The first hop's receive ID, which the published lease and the tunnel-test sender address; this is **not** the ID on which our endpoint listens, for the two ends of the path keep separate doors.
    pub gateway_tunnel_id: u32,
    /// This is our own receive ID, under which the last hop forwards `TunnelData`
    /// to us (`PendingInbound::endpoint_tunnel_id`) and under which `inbound`
    /// stores the endpoint; the entry ID and the endpoint ID always differ.
    pub endpoint_tunnel_id: u32,
    pub hops: Vec<HopMeta>,
    /// The per-hop layer ciphers in gateway-to-endpoint order, with their AES-256
    /// key schedules already computed; `unwrap_inbound_region` needs only these
    /// ciphers, and cloning the full `hops` list, version strings and all, for
    /// every cell was pure overhead.
    pub layer_keys: std::sync::Arc<Vec<i2p_crypto::tunnel_crypto::LayerCipher>>,
    pub created_ms: u64,
    pub promoted_ms: Option<u64>,
    /// The row generation, taken from `next_tunnel_generation()` when the row is
    /// installed; a tunnel test records the generations it measured and writes its
    /// result only to the same row, so a late reply or timeout can neither
    /// resurrect a removed route nor charge a successor that reused the build ID.
    pub generation: u64,
    pub received_bytes: u64,
    /// This counts the cells that arrived from the registered last hop and matched this tunnel ID, each of them an attempt at delivery.
    pub received_msgs: u64,
    /// This counts the cells whose layers unwrapped cleanly and whose inner payload passed checksum verification, the quiet successes behind the attempts.
    pub delivered_msgs: u64,
}

/// These are per-outbound-tunnel send diagnostics as the web console reports them at `/api/status`, where each tunnel keeps its own small account of what it tried to send and what became of those sends.
#[derive(Debug, Clone)]
pub struct OutboundDiag {
    pub build_id: u32,
    pub pool: PoolId,
    pub created_ms: u64,
    pub sent_msgs: u64,
    /// The count of cells this tunnel could not hand to its first hop, each one a
    /// small failure recorded at the edge of the path.
    pub send_failed: u64,
    pub suspect: bool,
    /// The minimum available bandwidth `b` in KBps across the hops, as Proposal 168 defines it when the value is negotiated.
    pub allocated_bw_kbps: Option<u32>,
}

/// These are per-inbound-tunnel delivery diagnostics for the web console at `/api/status`, setting what peers targeted against what actually decrypted at the endpoint.
#[cfg(feature = "spec-tunnels")]
#[derive(Debug, Clone)]
pub struct InboundDiag {
    pub build_id: u32,
    /// This is our endpoint receive ID, the key under which `inbound` stores this tunnel.
    pub tunnel_id: u32,
    /// The first hop's receive ID, which is the identifier the published lease advertises.
    pub gateway_tunnel_id: u32,
    pub pool: PoolId,
    pub created_ms: u64,
    #[allow(dead_code)] // The item is kept for now.
    pub promoted_ms: Option<u64>,
    pub received_msgs: u64,
    pub delivered_msgs: u64,
    pub received_bytes: u64,
    pub suspect: bool,
    pub test_failures: u32,
    /// The minimum available bandwidth `b` in KBps across the hops, when Proposal 168 has negotiated a value for this inbound path.
    pub allocated_bw_kbps: Option<u32>,
}

/// One tunnel liveness test in flight, held while the round trip is pending and released once its answer or its silence has been recorded.
#[cfg(feature = "spec-tunnels")]
#[derive(Debug, Clone)]
pub struct TunnelTestEntry {
    pub out_id: u32,
    pub in_id: u32,
    /// This is the receive, or endpoint, ID of the inbound tunnel under test, bound into the one-time key's AAD so the payload verifies for that tunnel alone.
    pub in_endpoint_tid: u32,
    /// The generation of the outbound row when the test was registered, so the
    /// result belongs to that row alone and to no successor that later takes its
    /// place.
    pub out_generation: u64,
    /// The generation of the inbound row at the moment the test was registered, recorded alongside the outbound generation for the same test.
    pub in_generation: u64,
    /// The pool to which the tested outbound tunnel belongs, kept so the test can be charged to that pool's own budget.
    pub pool: PoolId,
    /// The one-time ChaCha20-Poly1305 key of this test, under which the payload is
    /// unreadable and unforgeable for every hop along the path; a response counts
    /// only when it decrypts with this key.
    pub key: [u8; 32],
    pub sent_ms: u64,
    /// This holds the `router.version` advertised by each outbound hop, gathered in path order for diagnostics.
    pub out_versions: Vec<String>,
    /// The `router.version` advertised by each inbound hop, kept in path order so a later diagnosis can compare the peers at both ends.
    pub in_versions: Vec<String>,
}

/// This records how [`TunnelManager::send_with_dial`] disposed of a message, whether it was accepted, queued, or refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DialOutcome {
    /// A live session accepted the message into its transport queue, so the message has left the router's care.
    Sent,
    /// No live session was present, so the message waits in the dial-on-demand queue; a permitted path may still deliver it within `PENDING_SEND_TTL_MS`.
    Queued,
    /// The message was neither sent nor queued because no permitted path remained for it, and its short account closes here.
    Refused,
}

/// Sends one message to `peer` with dial-on-demand recovery, so a cold peer is given a chance to answer before the message is abandoned.
///
/// The function is free rather than a method so the forward queue's drain task can
/// call it without holding a `TunnelManager`; all it needs are the context and the
/// two send counters. The `class` parameter names the shaper class to which the
/// message belongs, so a forwarded cell's wait is booked to the transit histogram
/// rather than the local one. When `allow_transit_dial` is true, the isolated
/// transit dial queue opens for `Endpoint` and `BuildRelay` messages, while
/// participant and gateway cells remain refused.
#[allow(clippy::too_many_arguments)]
async fn send_with_dial_counted(
    ctx: &RouterContext,
    peer: &[u8; 32],
    msg: I2npOutbound,
    dial_queued: &AtomicU64,
    send_failed: &AtomicU64,
    local_send_failed: Option<&AtomicU64>,
    class: SendClass,
    allow_transit_dial: bool,
) -> DialOutcome {
    // The message is handed back on failure rather than cloned up front, sparing a
    // transit cell the roughly 1 KB copy it would otherwise pay at every hop.
    match ctx.send_i2np_owned(peer, msg, class).await {
        Ok(()) => DialOutcome::Sent,
        Err((msg, e)) => {
            if class == SendClass::Transit {
                if allow_transit_dial {
                    // A single endpoint delivery or a relayed build message may
                    // wait for a dialed session, but it waits in the isolated
                    // short-TTL transit queue, never in the local queue and never
                    // as a stream of cells.
                    ctx.note_transit_dial_demand();
                    let queued = ctx.queue_transit_i2np(*peer, msg);
                    if queued {
                        if !ctx.flush_transit_pending_if_session_ready(peer).await {
                            ctx.request_connect_class(peer, crate::context::DialClass::Transit);
                        }
                        dial_queued.fetch_add(1, Ordering::Relaxed);
                    } else {
                        send_failed.fetch_add(1, Ordering::Relaxed);
                    }
                    tracing::debug!(
                        peer = %hex::encode(&peer[..8]),
                        queued,
                        error = %e,
                        "transit delivery dialed and queued (endpoint/build relay)"
                    );
                    return if queued {
                        DialOutcome::Queued
                    } else {
                        DialOutcome::Refused
                    };
                }
                // A forwarded cell must never enter the 30 s dial-on-demand queue.
                // That queue exists for our own traffic, such as a build with a 10
                // s deadline or a store we want delivered; by the time a transit
                // cell could be flushed, its 2 s hold limit has long passed, so it
                // would only occupy a slot that a live send could use, and it would
                // bypass the generation and backlog checks of the forward path. The
                // dial itself is still requested as low-priority warmup.
                ctx.request_connect_class(peer, crate::context::DialClass::Warmup);
                send_failed.fetch_add(1, Ordering::Relaxed);
                tracing::debug!(
                    peer = %hex::encode(&peer[..8]),
                    error = %e,
                    "transit send refused (no live session)"
                );
                return DialOutcome::Refused;
            }
            let queued = ctx.queue_i2np(*peer, msg);
            if queued {
                if !ctx.flush_pending_if_session_ready(peer).await {
                    ctx.request_connect_class(peer, crate::context::DialClass::Local);
                }
                dial_queued.fetch_add(1, Ordering::Relaxed);
            } else {
                send_failed.fetch_add(1, Ordering::Relaxed);
                if let Some(local_fail) = local_send_failed {
                    local_fail.fetch_add(1, Ordering::Relaxed);
                }
            }
            // These counters can be read together: a rising `send_failed` with a flat `dial_queued` means the dial-on-demand queue is full, as happens in a burst toward many cold peers, while a rising `dial_queued` alone means the peers are simply not there; without the error class, the two conditions look identical at `/api/status`.
            tracing::debug!(
                peer = %hex::encode(&peer[..8]),
                queued,
                error = %e,
                "tunnel send failed: dial-on-demand fallback"
            );
            if queued {
                DialOutcome::Queued
            } else {
                DialOutcome::Refused
            }
        }
    }
}

/// Where the request of one of our own build attempts currently rests, a small
/// state traced from its reservation until it reaches a path or is turned back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuildStage {
    /// The pending state is reserved before the request has reached any permitted path, a place held while the attempt is still only an intention.
    Reserved,
    /// The request waits in the dial-on-demand queue, where a permitted path may still deliver it before `PENDING_SEND_TTL_MS` elapses.
    Queued,
    /// The request has been handed to a live session's transport queue, and its fate now belongs to the transport.
    HandedToTransport,
}

/// One reserved build attempt, holding both the state a fast reply must find and
/// the identity a rollback must prove before it removes anything.
#[derive(Debug, Clone, Copy)]
pub struct BuildAttempt {
    /// A token unique to each attempt; a rollback removes only the reservation carrying its own token and never a successor that has reused the same message ID.
    pub token: u64,
    pub stage: BuildStage,
    pub is_inbound: bool,
    /// This records whether the attempt is a short-format build, a distinction that changes which cohort slot it may occupy.
    pub short: bool,
    pub created_ms: u64,
    /// The absolute deadline, aligned with the path the request actually took, so a queued request remains valid for as long as the dial queue still holds it.
    pub deadline_ms: u64,
    /// This is the one-time tag-garlic key registered for this build's reply, released together with the reservation when the request never left the router.
    pub garlic_tag: Option<[u8; 8]>,
    /// This is the reply path chosen for an outbound short build, or `None` for inbound and long-format builds; the value feeds the aggregate reply-path counters.
    pub reply_kind: Option<ReplyPathKind>,
}

/// The kind of reply path an outbound build uses for its reply, named so the route
/// can be counted without retaining its details.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReplyPathKind {
    /// This is an established inbound tunnel belonging to the build's own pool, ready to carry the reply back along a path the pool already knows.
    OwnClient,
    /// An inbound tunnel of the router's exploratory pool lent to a client pool,
    /// which keeps at least two hops unless the configuration is building one-hop
    /// tunnels for a test stand.
    BorrowedExploratory,
    /// The local zero-hop inbound tunnel of the exploratory pool, whose endpoint is the router itself and whose path has no other hop to ask.
    LocalZeroHop,
}

impl ReplyPathKind {
    pub const fn index(self) -> usize {
        match self {
            Self::OwnClient => 0,
            Self::BorrowedExploratory => 1,
            Self::LocalZeroHop => 2,
        }
    }
}

/// These are aggregate outbound short-build counters for one [`ReplyPathKind`], gathered so the paths can be compared without reading each attempt's private history.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReplyPathStats {
    /// This counts the outbound short builds initiated with this reply path, each one a request sent out with a chosen way home.
    pub started: u64,
    /// This counts replies whose one-time tag-garlic opened, together with raw type-26 replies received without a garlic wrapper, since either form proves that an answer came back.
    pub opened: u64,
    /// This counts replies accepted by every hop and promoted to active, the point at which the tunnel stops being a hope and starts carrying traffic.
    pub accepted: u64,
    /// This counts attempts that expired without a usable reply, closing quietly when their deadline passed.
    pub expired: u64,
}

/// The chosen reply route of an outbound build, naming the inbound gateway that will carry the reply, the pool that owns that gateway, and the manner in which the route was obtained.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplyHop {
    pub reply_ident: [u8; 32],
    pub reply_tunnel_id: u32,
    pub reply_pool: PoolId,
    pub path_kind: ReplyPathKind,
}

/// This is the one-time tag-garlic key of a short-build reply, bound both to the pool whose inbound tunnel carries the reply and to the attempt that registered it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShortReplyKeyEntry {
    pub key: [u8; 32],
    pub expires_ms: u64,
    pub reply_pool: PoolId,
    pub build_id: u32,
    pub token: u64,
    pub path_kind: ReplyPathKind,
}

/// These are the build lifecycle counters; every attempt is counted once in
/// [`Self::reserved`], then in exactly one of [`Self::handed_to_transport`],
/// [`Self::queued`], or [`Self::send_failed`], and finally in exactly one of
/// [`Self::reply_received`] or [`Self::expired`], so the books balance at every
/// stage.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BuildLifecycle {
    pub reserved: u64,
    pub queued: u64,
    pub handed_to_transport: u64,
    pub reply_received: u64,
    pub expired: u64,
    pub send_failed: u64,
}

/// This is the rolling quality of one established tunnel, sampled by tunnel tests,
/// where patience is measured rather than assumed.
///
/// A test round trip covers six hops, half of the path in each direction, so charging the whole total to both legs allowed one slow inbound tunnel to poison a good outbound one. Keeping the **best** sample across the recent partner combinations isolates a fast leg from a slow partner; `ewma_rtt_us` keeps the trend, and `samples` counts the confirmations.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TunnelQuality {
    pub ewma_rtt_us: u64,
    /// This is the rolling best RTT across recent partner combinations, which isolates a fast leg from the slowness of its partner rather than blending the two into one discouraging number.
    pub min_rtt_us: u64,
    pub samples: u32,
    pub last_ok_ms: u64,
    /// The number of consecutive losses confirmed by streaming feedback; any
    /// non-zero value raises the tunnel's rank so it is tested again.
    pub stream_loss_strikes: u8,
}

/// A pair whose delivery a tunnel test confirmed this recently needs no new
/// periodic test ("confirmed delivery within 15 s"), so its freshness is left
/// undisturbed.
const TUNNEL_TEST_FRESH_OK_MS: u64 = 15_000;

/// Ranks the tunnels of one pool direction for the next tunnel test: never-tested
/// tunnels (`samples == 0`) first, then tunnels carrying test failures or
/// streaming-loss strikes, then the rest in ascending latency order.
///
/// When `drop_fresh` is true, a tunnel whose last confirmed delivery is younger than [`TUNNEL_TEST_FRESH_OK_MS`] and which carries no strikes is left out entirely, because an actively used pair must not spend a test slot; if nothing remains, the caller sends no test for that cycle.
fn order_test_candidates(
    ids: &[u32],
    quality: &HashMap<u32, TunnelQuality>,
    test_failures: &HashMap<u32, u32>,
    now: u64,
    drop_fresh: bool,
) -> Vec<u32> {
    let mut ranked: Vec<(u8, u64, u32)> = ids
        .iter()
        .filter_map(|&id| {
            let q = quality.get(&id).copied().unwrap_or_default();
            let suspect = test_failures.get(&id).copied().unwrap_or(0) > 0
                || q.stream_loss_strikes > 0;
            let bucket = if suspect {
                1
            } else if q.samples == 0 {
                0
            } else if drop_fresh && now.saturating_sub(q.last_ok_ms) < TUNNEL_TEST_FRESH_OK_MS {
                return None;
            } else {
                2
            };
            let latency = if q.ewma_rtt_us > 0 {
                q.ewma_rtt_us
            } else {
                u64::MAX
            };
            Some((bucket, latency, id))
        })
        .collect();
    ranked.sort_by_key(|(bucket, latency, id)| (*bucket, *latency, *id));
    ranked.into_iter().map(|(_, _, id)| id).collect()
}

/// Ranks both arms of one tunnel test together, holding the freshness rule over the
/// pair rather than over either arm alone.
///
/// The freshness rule is a **pair** rule, but applying it arm by arm used to starve the whole test: during live traffic every inbound tunnel refreshes `last_ok_ms` on each delivered cell, so the inbound arm always came back empty, and a freshly promoted outbound, or one under a loss strike, never received its first sample and remained in `Tier B` for as long as traffic flowed. A test is suppressed only when **both** arms have nothing left to verify; when just one arm is fresh, it still serves as the partner for the arm that needs the test, with `drop_fresh = false` for that arm alone.
#[cfg(feature = "spec-tunnels")]
fn rank_test_pair_arms(
    out_ids: Vec<u32>,
    in_builds: Vec<u32>,
    quality: &HashMap<u32, TunnelQuality>,
    test_failures: &HashMap<u32, u32>,
    now: u64,
) -> (Vec<u32>, Vec<u32>) {
    let fresh_out = order_test_candidates(&out_ids, quality, test_failures, now, true);
    let fresh_in = order_test_candidates(&in_builds, quality, test_failures, now, true);
    match (fresh_out.is_empty(), fresh_in.is_empty()) {
        // Both arms are already confirmed, so there is nothing here worth spending a test slot on.
        (true, true) => (Vec::new(), Vec::new()),
        (false, false) => (fresh_out, fresh_in),
        // Only the outbound arm needs a test, and any fresh inbound tunnel may still serve as its partner.
        (false, true) => (
            fresh_out,
            order_test_candidates(&in_builds, quality, test_failures, now, false),
        ),
        // Only the inbound arm needs a test, and the same rule holds with the roles mirrored.
        (true, false) => (
            order_test_candidates(&out_ids, quality, test_failures, now, false),
            fresh_in,
        ),
    }
}

/// This is the test-sampled fitness of one established tunnel for the relative
/// `Tier A/B/C` ranking, combined where available with the Proposal 168 bottleneck
/// bandwidth `b` (`allocated_bw_kbps`).
#[cfg(feature = "spec-tunnels")]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct TunnelFitness {
    /// This is the number of tunnel tests behind the estimate, with zero meaning never tested.
    samples: u32,
    /// This is the average `(min_rtt_us + ewma_rtt_us) / 2` of the tunnel's last samples, blending the partner-scrubbed best with the current trend.
    eff_rtt_us: u64,
    /// This marks a failed test, a failed hand-off, or a streaming-confirmed loss, any of which leaves a strike on the tunnel's fitness.
    struck: bool,
    /// The optional Proposal 168 bottleneck available bandwidth `b` in KBps, when one has been negotiated.
    allocated_bw_kbps: Option<u32>,
}

#[cfg(feature = "spec-tunnels")]
impl TunnelFitness {
    fn of(
        q: Option<&TunnelQuality>,
        test_failures: u32,
        send_failed: u64,
        allocated_bw_kbps: Option<u32>,
    ) -> Self {
        let q = q.copied().unwrap_or_default();
        Self {
            samples: q.samples,
            eff_rtt_us: effective_rtt_us(&q),
            struck: test_failures > 0 || send_failed > 0 || q.stream_loss_strikes > 0,
            allocated_bw_kbps,
        }
    }
}

/// This is the effective latency of a test sample, blending the partner-scrubbed
/// best sample with the current trend so that one slow partner neither hides a fast
/// leg nor freezes an ageing one.
#[cfg(feature = "spec-tunnels")]
fn effective_rtt_us(q: &TunnelQuality) -> u64 {
    q.min_rtt_us.saturating_add(q.ewma_rtt_us) / 2
}

/// This describes the delivery target for messages sent through a tunnel, following the delivery instructions a tunnel message carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelDelivery {
    /// Sends the raw message directly to `hash`, the router-addressed delivery type.
    Router { hash: [u8; 32] },
    /// Enters the message into tunnel `tunnel_id` at gateway `hash`, the tunnel-addressed delivery type.
    Tunnel { hash: [u8; 32], tunnel_id: u32 },
}

/// This holds the locally delivered messages of one inbound `TunnelData` cell and, when one of our endpoints decrypted the cell, that tunnel's build ID and pool.
///
/// A tunnel test may complete only on a response that arrived through the tested
/// inbound tunnel, so the provenance travels with the messages to the local
/// dispatcher. The pool decides who may read the messages: router traffic for our
/// own exploratory tunnels, and the pool's destination for a client tunnel.
#[derive(Debug, Default)]
pub struct InboundCellOutcome {
    /// This is the build ID of the inbound endpoint that decrypted the cell, or `None` for transit cells and unknown tunnel IDs.
    pub via_build: Option<u32>,
    /// This is the pool of the inbound endpoint that decrypted the cell, or `None` for transit cells, unknown IDs, and transit endpoint deliveries, where a foreign outbound tunnel ends here and the message is handed to the router context with no originating endpoint.
    pub pool: Option<PoolId>,
    /// This holds the I2NP messages that the cell delivered locally.
    pub messages: Vec<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct OutboundTunnel {
    pub id: u32,
    /// This is the pool to which this outbound tunnel belongs, the send path for that pool.
    pub pool: PoolId,
    pub statuses: Vec<u8>,
    pub created_ms: u64,
    pub promoted_ms: Option<u64>,
    /// The row generation, taken from `next_tunnel_generation()` when the row is
    /// created; a tunnel test records the generations it measured and writes its
    /// result only to the same row, so a late reply or timeout can neither
    /// resurrect a removed route nor charge a successor that reused the build ID.
    pub generation: u64,
    /// This counts data messages handed to this tunnel, kept for diagnostics that compare attempts with what the far end actually delivers on the paired inbound tunnel.
    pub sent_msgs: u64,
    /// This counts cells this tunnel could not hand to its first hop at all, as
    /// when `send_with_dial` failed because no session existed and the dial queue
    /// was full; feeding this count into [`TunnelManager::is_suspect`] lets a
    /// tunnel that keeps black-holing cells leave the selection set before the next
    /// test cycle instead of after two timeouts.
    pub send_failed: u64,
    /// This holds standard ECIES per-hop onion state in hop order.
    #[cfg(feature = "spec-tunnels")]
    pub hop_onions: Vec<EncryptedHop>,
    /// This is a mapping from record index to hop index, with `usize::MAX` marking filler records.
    #[cfg(feature = "spec-tunnels")]
    pub record_hop_of: Vec<usize>,
    /// This holds per-hop tunnel metadata in hop order.
    #[cfg(feature = "spec-tunnels")]
    pub hop_meta: Vec<HopMeta>,
    /// This holds per-hop keys derived for a short build, in hop order, or `None` for the classic builds with 528-byte records, whose reply is unwound through `hop_onions`.
    #[cfg(feature = "spec-tunnels")]
    pub short_keys: Option<Vec<ShortHopKeys>>,
    /// This holds per-hop layer ciphers in hop order, from gateway to endpoint,
    /// with their AES-256 key schedules already expanded;
    /// `send_tunnel_data_with_delivery` clones this handle and layers the cells
    /// **outside** the manager lock, whereas the schedules used to be rebuilt for
    /// every cell while the mutex was held, serializing every outbound send behind
    /// one AES pass.
    #[cfg(feature = "spec-tunnels")]
    pub layer_keys: Arc<Vec<i2p_crypto::tunnel_crypto::LayerCipher>>,
}

/// This holds usage counters of one transit tunnel: forwarded messages and bytes
/// held as atomics inside an `Arc`, so the hot forwarding path updates them without
/// taking the tunnel's shard lock a second time, unlike the old `record_forward`,
/// which re-locked the very shard the cell had just been read.
#[cfg(feature = "spec-tunnels")]
#[derive(Debug, Default)]
pub struct TransitCounters {
    messages: AtomicU64,
    bytes: AtomicU64,
}

#[cfg(feature = "spec-tunnels")]
impl TransitCounters {
    /// Counts one forwarded message of `bytes` bytes, adding it to the tunnel's quiet account.
    fn record(&self, bytes: usize) {
        self.messages.fetch_add(1, Ordering::Relaxed);
        self.bytes.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    /// This is the number of messages forwarded through the tunnel, kept for diagnostics.
    pub fn messages(&self) -> u64 {
        self.messages.load(Ordering::Relaxed)
    }

    /// This is the number of bytes forwarded through the tunnel, kept for diagnostics.
    pub fn bytes(&self) -> u64 {
        self.bytes.load(Ordering::Relaxed)
    }
}

/// This token bucket is lock-free and monotonic, a per-tunnel guard for Proposal 168 inbound gateway bandwidth limits (`l`, in KBps), where time and traffic are accounted without a lock and without asking the wall clock.
///
/// The bucket is driven solely by [`monotonic_ms`] (`std::time::Instant`: `QPC` on Windows, `CLOCK_MONOTONIC` on Linux/FreeBSD, `mach_absolute_time` on macOS), so NTP steps or wall-clock jumps never stall or burst a tunnel. Its policing is purely non-blocking, dropping on overflow with no `sleep` and no timers, so a throttled tunnel never triggers Windows 15.6 ms timer jitter or head-of-line blocks other tunnels sharing the same data-plane lane. Millibyte precision (`tokens * 1000` in the lower 40 bits, relative milliseconds since creation in the upper 24 bits) removes sub-millisecond truncation drift even at `l = 1 KBps` on fast Linux/FreeBSD NICs.
#[cfg(feature = "spec-tunnels")]
#[derive(Debug)]
pub struct TunnelRateLimiter {
    limit_kbps: u32,
    rate_bps: u64,
    burst_mbytes: u64,
    base_mono_ms: u64,
    /// This is the packed state, arranged as `(rel_ms_24 << 40) | tokens_mbytes_40`, keeping time and tokens in one atomic word.
    state: AtomicU64,
    dropped: AtomicU64,
}

#[cfg(feature = "spec-tunnels")]
impl TunnelRateLimiter {
    const TOKENS_BITS: u32 = 40;
    const TOKENS_MASK: u64 = (1u64 << Self::TOKENS_BITS) - 1;
    const REL_MS_MASK: u64 = (1u64 << (64 - Self::TOKENS_BITS)) - 1;
    /// The effective rate is capped near 1 GB/s so that `burst_mbytes` stays inside 40 bits.
    const MAX_EFFECTIVE_LIMIT_KBPS: u32 = 1_000_000;

    /// Creates a token bucket enforcing `limit_kbps` KBps with a 1-second burst of at least 2 cells, or 2048 bytes, so that a two-cell fragmented message fits even at `l = 1`.
    pub(crate) fn new_at(limit_kbps: u32, base_mono_ms: u64) -> Self {
        let eff_kbps = limit_kbps.clamp(1, Self::MAX_EFFECTIVE_LIMIT_KBPS);
        let rate_bps = (eff_kbps as u64) * 1024;
        let burst_bytes = rate_bps.max(2048);
        let burst_mbytes = burst_bytes.saturating_mul(1000).min(Self::TOKENS_MASK);
        Self {
            limit_kbps,
            rate_bps,
            burst_mbytes,
            base_mono_ms,
            state: AtomicU64::new(burst_mbytes),
            dropped: AtomicU64::new(0),
        }
    }

    /// This is the configured limit `l` in KBps, kept for reporting and accounting.
    pub fn limit_kbps(&self) -> u32 {
        self.limit_kbps
    }

    /// This is the number of batches dropped because they exceeded `l`, a patient count of refused traffic.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// This attempts to consume `bytes` at `now_mono_ms` without blocking, returning `true` when the batch is admitted and `false` when it exceeds `l` and must be dropped.
    pub fn try_consume(&self, bytes: usize, now_mono_ms: u64) -> bool {
        let cost_mbytes = (bytes as u64).saturating_mul(1000);
        if cost_mbytes == 0 {
            return true;
        }
        if cost_mbytes > self.burst_mbytes {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let now_rel = now_mono_ms
            .saturating_sub(self.base_mono_ms)
            .min(Self::REL_MS_MASK);
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let prev_ms = cur >> Self::TOKENS_BITS;
            let prev_tokens = cur & Self::TOKENS_MASK;
            let eff_ms = now_rel.max(prev_ms);
            let delta_ms = eff_ms - prev_ms;
            // A rate in bytes per second has the same numeric value as a rate in millibytes per millisecond, which is why `rate_bps` carries over unchanged.
            let refill = delta_ms.saturating_mul(self.rate_bps);
            let avail = prev_tokens.saturating_add(refill).min(self.burst_mbytes);
            if avail < cost_mbytes {
                self.dropped.fetch_add(1, Ordering::Relaxed);
                return false;
            }
            let next = (eff_ms << Self::TOKENS_BITS) | (avail - cost_mbytes);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }
}

/// This is the Proposal 168 admission context, evaluated atomically during transit tunnel registration so that concurrent build workers cannot overbook `share_kbps`.
#[cfg(feature = "spec-tunnels")]
#[derive(Debug, Clone, Copy)]
pub struct Prop168TransitAdmission {
    pub request: i2p_i2np::tunnel_build::TunnelBandwidthRequest,
    /// This is the effective router bandwidth budget in KBps, aligned with the live limits and the published `bandwidth_class`.
    pub share_kbps: u32,
    /// The live router throughput `max(in_kbps, out_kbps)` sampled at admission, so the current load is weighed with the standing budget.
    pub used_kbps: u32,
}

#[cfg(feature = "spec-tunnels")]
#[derive(Debug, Clone)]
pub struct TransitTunnel {
    /// The peer that sent us the build, which is the previous hop; for inbound gateways this is `None`, because their data arrives from arbitrary leaseholders rather than from one fixed previous hop.
    pub recv_from: Option<[u8; 32]>,
    /// This is the next peer to which the tunnel forwards, the hop that waits on the far side of this layer.
    pub next_peer: [u8; 32],
    /// This is the tunnel ID expected on the next hop, by which the forwarded cell names its destination.
    pub next_tunnel_id: u32,
    /// This holds precomputed AES-256 schedules for this layer, where the per-cell
    /// transform once re-derived three key expansions; this is the only copy of the
    /// layer keys retained, since the raw `layer_key` and `layer_iv_key` pair from
    /// which they were derived was stored here too and never read.
    pub cipher: std::sync::Arc<i2p_crypto::tunnel_crypto::LayerCipher>,
    /// This is the wall-clock creation time of this transit tunnel in milliseconds since the epoch, kept for the web console and diagnostics display.
    pub created_ms: u64,
    /// The monotonic creation timestamp in milliseconds, used for TTL and
    /// inactivity pruning, because it is immune to wall-clock jumps.
    pub created_mono_ms: u64,
    /// This holds forwarded messages and bytes in shared atomics as described for [`TransitCounters`].
    pub counters: std::sync::Arc<TransitCounters>,
    /// This records whether we are the gateway of this tunnel, the first hop that accepts `TunnelGateway` messages and builds the inner payload.
    pub is_gateway: bool,
    /// This records whether we are the far end of this tunnel, the last hop marked by the `0x40` flag, which decrypts and delivers the inner messages.
    pub is_endpoint: bool,
    /// The persistent fragment assembler for the endpoint case alone, since
    /// fragment streams may span multiple `TunnelData` cells; it is `None` for
    /// participants and gateways.
    pub assembler: Option<Box<i2p_crypto::tunnel_crypto::FragmentAssembler>>,
    /// The optional packing buffer for buffered gateway batching, allocated lazily
    /// only when `is_gateway` is true; it lives inside `TransitTunnel` so that
    /// removal or rotation discards it automatically.
    pub gateway_buf: Option<Box<i2p_crypto::tunnel_crypto::TunnelGatewayBuffer>>,
    /// This is the Proposal 168 minimum bandwidth `m` in KBps reserved by this tunnel, subtracted automatically on removal or expiry to prevent overbooking.
    pub reserved_bw_kbps: u32,
    /// This is the Proposal 168 per-tunnel inbound gateway rate limiter `l`, present for IBGW tunnels only.
    pub gw_limiter: Option<std::sync::Arc<TunnelRateLimiter>>,
    /// The incarnation of this tunnel ID; because tunnel IDs are reused, a cell
    /// that waited in the forward queue must not be injected into a *new* tunnel
    /// that received the same number, so the queued item carries the generation for
    /// which it was accepted and is dropped when that generation no longer matches.
    pub generation: u64,
}

/// These are monotonic milliseconds for internal TTLs, replay windows, and rate
/// limiters, immune to wall-clock jumps such as `SystemTime` NTP steps or manual
/// clock adjustments; the clock starts at a non-zero base so epoch divisions like
/// `monotonic_ms() / IV_REPLAY_BUCKET_MS` never collide with the uninitialized
/// epoch `0`.
pub(crate) fn monotonic_ms() -> u64 {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    const MONO_BASE_MS: u64 = 1_000_000_000;
    let elapsed = START
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_millis() as u64;
    MONO_BASE_MS.saturating_add(elapsed)
}

/// This is the source of transit-tunnel generations, unique per process so that a removed and later re-registered ID never repeats a value.
static NEXT_TRANSIT_GENERATION: AtomicU64 = AtomicU64::new(1);

impl TransitTunnel {
    /// Creates a new transit tunnel with an optional Proposal 168 minimum bandwidth reservation (`m`) and an IBGW rate limit (`l`).
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_prop168(
        recv_from: Option<[u8; 32]>,
        next_peer: [u8; 32],
        next_tunnel_id: u32,
        layer_key: [u8; 32],
        layer_iv_key: [u8; 32],
        is_gateway: bool,
        is_endpoint: bool,
        fragment_budget: std::sync::Arc<i2p_crypto::tunnel_crypto::FragmentBudget>,
        reserved_bw_kbps: u32,
        gw_limit_kbps: Option<u32>,
    ) -> Self {
        let created_mono_ms = monotonic_ms();
        let gw_limiter = if is_gateway {
            gw_limit_kbps
                .filter(|&l| l > 0)
                .map(|l| std::sync::Arc::new(TunnelRateLimiter::new_at(l, created_mono_ms)))
        } else {
            None
        };
        Self {
            recv_from,
            next_peer,
            next_tunnel_id,
            cipher: std::sync::Arc::new(i2p_crypto::tunnel_crypto::LayerCipher::new(
                &layer_key,
                &layer_iv_key,
            )),
            created_ms: now_ms(),
            created_mono_ms,
            counters: std::sync::Arc::new(TransitCounters::default()),
            assembler: is_endpoint.then(|| {
                Box::new(
                    i2p_crypto::tunnel_crypto::FragmentAssembler::with_budget_and_cap(
                        fragment_budget,
                        i2p_crypto::tunnel_crypto::TRANSIT_MAX_INCOMPLETE_MESSAGES,
                    ),
                )
            }),
            gateway_buf: None,
            reserved_bw_kbps,
            gw_limiter,
            is_gateway,
            is_endpoint,
            generation: NEXT_TRANSIT_GENERATION.fetch_add(1, Ordering::Relaxed),
        }
    }
}

/// This is one row of the web console "transit tunnels" table, carrying the columns of the participating-tunnels view: receive ID and source, send ID and destination, role, expiry, and the usage counters.
#[cfg(feature = "spec-tunnels")]
#[derive(Debug, Clone)]
pub struct TransitTunnelInfo {
    /// This is our receive tunnel ID on this hop, the local door through which this tunnel's data arrives.
    pub tunnel_id: u32,
    /// This is the previous hop, the peer that sent us the build, or `None` for inbound gateways.
    pub recv_from: Option<[u8; 32]>,
    /// This is the next hop to which we forward, or `None` for endpoints, which forward no data.
    pub next_peer: Option<[u8; 32]>,
    /// This is the tunnel ID on the next hop, or zero for endpoints.
    pub next_tunnel_id: u32,
    /// The build time in milliseconds since the epoch, recorded when the transit tunnel was created.
    pub created_ms: u64,
    /// This is the expiry time, formed as creation plus `TRANSIT_TUNNEL_MAX_AGE_MS`.
    pub expires_ms: u64,
    /// This is the number of messages forwarded through this tunnel.
    pub messages: u64,
    /// This is the number of bytes forwarded through this tunnel.
    pub bytes: u64,
    /// This records whether we are the first hop, the gateway where data enters the tunnel.
    pub is_gateway: bool,
    /// This records whether we are the last hop, the endpoint where the layers end.
    pub is_endpoint: bool,
    /// This is the Proposal 168 reserved minimum bandwidth `m` in KBps, or 0 when unset.
    pub reserved_bw_kbps: u32,
    /// This is the Proposal 168 inbound gateway rate limit `l` in KBps, meaningful for IBGW tunnels only.
    pub gw_limit_kbps: Option<u32>,
    /// This is the number of batches dropped on this IBGW because they exceeded `l`, an account of traffic held back rather than passed on.
    pub gw_rate_limited: u64,
}

/// The number of shards into which the foreign-transit hot path is split, chosen as
/// a power of two so that the index is a mask or rotate rather than a modulo.
#[cfg(feature = "spec-tunnels")]
const TRANSIT_SHARDS: usize = 32;

/// This is the shard of a transit tunnel ID, where a multiplicative mix spreads even a narrow band of sequential IDs evenly across all 32 shards.
#[cfg(feature = "spec-tunnels")]
fn transit_shard_index(tunnel_id: u32) -> usize {
    (tunnel_id.wrapping_mul(0x9E37_79B9) >> 27) as usize
}

/// This holds everything one forwarding step needs from a transit tunnel, copied out of its shard so that the guard is released before any `.await`.
#[cfg(feature = "spec-tunnels")]
#[derive(Debug, Clone)]
pub struct TransitHop {
    pub cipher: std::sync::Arc<i2p_crypto::tunnel_crypto::LayerCipher>,
    pub is_gateway: bool,
    pub is_endpoint: bool,
    /// The peer that sent us the build, or `None` for gateways; only a `TunnelData`
    /// cell from this peer may enter the hop.
    pub recv_from: Option<[u8; 32]>,
    pub next_peer: [u8; 32],
    pub next_tunnel_id: u32,
    /// This holds shared usage counters, updated atomically on a successful forward
    /// without taking the tunnel's shard lock again, so the fast path leaves the
    /// lock behind.
    pub counters: std::sync::Arc<TransitCounters>,
    /// This is the optional Proposal 168 per-tunnel IBGW rate limiter (`l`, KBps), which holds back a gateway's traffic when its rate exceeds the allowance.
    pub gw_limiter: Option<std::sync::Arc<TunnelRateLimiter>>,
    /// The incarnation of the tunnel ID from which this hop was copied, a stamp
    /// that lets a delayed cell know whether its tunnel still exists.
    pub generation: u64,
}

/// Transit tunnels are held in 32 synchronous shards, a quiet division of labour for the busiest path in an integrated router.
///
/// Forwarding a foreign `TunnelData` cell can mean thousands of cells per second,
/// and this work once serialized on the same `TunnelManagerInner` mutex as every
/// client-path query (`next_outbound_for_send`, `outbound_ready`,
/// `inbound_leases`). Sharding keeps a cell's lookup, layer transform, fragment
/// assembly, and counters off that mutex entirely. The guards are
/// `std::sync::Mutex` and are never held across an `.await`.
#[cfg(feature = "spec-tunnels")]
pub struct ShardedTransit {
    shards: [std::sync::Mutex<HashMap<u32, TransitTunnel>>; TRANSIT_SHARDS],
    count: AtomicUsize,
    /// This is the sum of Proposal 168 `reserved_bw_kbps` (`m`) across all live transit tunnels, maintained atomically on `insert`, `remove`, and `prune_expired`.
    reserved_bw_kbps: AtomicU64,
    /// The router-wide `Vec::capacity()` cap shared across all transit OBEP
    /// fragment assemblers, a common limit on how much unfinished fragment state
    /// the router will keep.
    fragment_budget: std::sync::Arc<i2p_crypto::tunnel_crypto::FragmentBudget>,
}

#[cfg(feature = "spec-tunnels")]
impl Default for ShardedTransit {
    fn default() -> Self {
        Self {
            shards: std::array::from_fn(|_| std::sync::Mutex::new(HashMap::new())),
            count: AtomicUsize::new(0),
            reserved_bw_kbps: AtomicU64::new(0),
            fragment_budget: i2p_crypto::tunnel_crypto::FragmentBudget::new(
                i2p_crypto::tunnel_crypto::TRANSIT_FRAGMENT_BUDGET_BYTES,
            ),
        }
    }
}

/// Bounded top-N snapshot of active transit tunnels plus router-wide aggregates,
/// avoiding cloning all 3k-10k tunnels on every `/api/transit` poll.
#[cfg(feature = "spec-tunnels")]
#[derive(Debug, Clone, Default)]
pub struct TransitTopSnapshot {
    pub active_top: Vec<TransitTunnelInfo>,
    pub total_active: usize,
    pub inactive: usize,
    pub total_reserved_bw_kbps: u64,
}

#[cfg(feature = "spec-tunnels")]
impl ShardedTransit {
    /// This is the shared fragment memory budget for transit OBEP assemblers, which
    /// the assemblers draw from together.
    pub fn fragment_budget(&self) -> std::sync::Arc<i2p_crypto::tunnel_crypto::FragmentBudget> {
        std::sync::Arc::clone(&self.fragment_budget)
    }

    /// This is the total Proposal 168 minimum bandwidth `m` in KBps currently reserved across all live transit tunnels, readable in O(1) without a lock.
    pub fn reserved_bw_kbps(&self) -> u64 {
        self.reserved_bw_kbps.load(Ordering::Relaxed)
    }

    /// The shard guard for `tunnel_id`, recovering a poisoned shard rather than passing the panic onward: the map remains structurally valid because no write was torn, and letting one bad cell bring down the whole forwarding path would kill every other transit tunnel as well.
    fn shard(&self, tunnel_id: u32) -> std::sync::MutexGuard<'_, HashMap<u32, TransitTunnel>> {
        self.shards[transit_shard_index(tunnel_id)]
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// The fields of the transit tunnel `tunnel_id`, when we are a hop of that tunnel.
    pub fn get(&self, tunnel_id: u32) -> Option<TransitHop> {
        self.shard(tunnel_id).get(&tunnel_id).map(|tr| TransitHop {
            cipher: std::sync::Arc::clone(&tr.cipher),
            is_gateway: tr.is_gateway,
            is_endpoint: tr.is_endpoint,
            recv_from: tr.recv_from,
            next_peer: tr.next_peer,
            next_tunnel_id: tr.next_tunnel_id,
            counters: std::sync::Arc::clone(&tr.counters),
            gw_limiter: tr.gw_limiter.as_ref().map(std::sync::Arc::clone),
            generation: tr.generation,
        })
    }

    /// This is true while `tunnel_id` is still the incarnation for which a deferred
    /// cell was accepted; a tunnel that was removed and rebuilt carries a new
    /// generation, so a stale cell can never be injected into it.
    pub fn same_incarnation(&self, tunnel_id: u32, generation: u64) -> bool {
        self.shard(tunnel_id)
            .get(&tunnel_id)
            .is_some_and(|tr| tr.generation == generation)
    }

    /// Inserts a new transit tunnel, returning `false` when the ID is already taken and leaving the existing tunnel untouched.
    pub fn insert(&self, tunnel_id: u32, tunnel: TransitTunnel) -> bool {
        use std::collections::hash_map::Entry;
        let reserved = tunnel.reserved_bw_kbps as u64;
        let mut shard = self.shard(tunnel_id);
        match shard.entry(tunnel_id) {
            Entry::Occupied(_) => false,
            Entry::Vacant(v) => {
                v.insert(tunnel);
                self.count.fetch_add(1, Ordering::Relaxed);
                if reserved > 0 {
                    self.reserved_bw_kbps.fetch_add(reserved, Ordering::Relaxed);
                }
                true
            }
        }
    }

    /// Removes a transit tunnel, returning `true` when it was present and has now been taken away.
    pub fn remove(&self, tunnel_id: u32) -> bool {
        let removed = self.shard(tunnel_id).remove(&tunnel_id);
        if let Some(tr) = removed {
            self.count.fetch_sub(1, Ordering::Relaxed);
            if tr.reserved_bw_kbps > 0 {
                self.reserved_bw_kbps
                    .fetch_sub(tr.reserved_bw_kbps as u64, Ordering::Relaxed);
            }
            true
        } else {
            false
        }
    }

    /// Removes `tunnel_id` only if its incarnation still matches `generation`,
    /// releasing its Proposal 168 `reserved_bw_kbps` atomically without risking
    /// deletion of a newer tunnel that reused `tunnel_id`.
    pub fn remove_if_generation(&self, tunnel_id: u32, generation: u64) -> bool {
        let mut shard = self.shard(tunnel_id);
        if shard.get(&tunnel_id).map(|t| t.generation) != Some(generation) {
            return false;
        }
        if let Some(tr) = shard.remove(&tunnel_id) {
            self.count.fetch_sub(1, Ordering::Relaxed);
            if tr.reserved_bw_kbps > 0 {
                self.reserved_bw_kbps
                    .fetch_sub(tr.reserved_bw_kbps as u64, Ordering::Relaxed);
            }
            true
        } else {
            false
        }
    }

    /// This returns the number of transit tunnels in O(1), ready for the count that diagnostics ask of the router.
    pub fn len(&self) -> usize {
        self.count.load(Ordering::Relaxed)
    }

    /// Packs one local-delivery message into a transit gateway's persistent
    /// [`i2p_crypto::tunnel_crypto::TunnelGatewayBuffer`] and returns the hop
    /// handle together with any already-complete 1003-byte regions, or `None` when
    /// `tunnel_id` is absent or is not a gateway hop.
    pub fn put_gateway_message(
        &self,
        tunnel_id: u32,
        msg_id: u32,
        contents: &[u8],
    ) -> Option<(TransitHop, Vec<Vec<u8>>)> {
        let mut shard = self.shard(tunnel_id);
        let tr = shard.get_mut(&tunnel_id)?;
        if !tr.is_gateway {
            return None;
        }
        let buf = tr
            .gateway_buf
            .get_or_insert_with(|| Box::new(i2p_crypto::tunnel_crypto::TunnelGatewayBuffer::new()));
        buf.put_local(msg_id, contents);
        let ready = buf.take_ready();
        let hop = TransitHop {
            cipher: std::sync::Arc::clone(&tr.cipher),
            is_gateway: tr.is_gateway,
            is_endpoint: tr.is_endpoint,
            recv_from: tr.recv_from,
            next_peer: tr.next_peer,
            next_tunnel_id: tr.next_tunnel_id,
            counters: std::sync::Arc::clone(&tr.counters),
            gw_limiter: tr.gw_limiter.as_ref().map(std::sync::Arc::clone),
            generation: tr.generation,
        };
        Some((hop, ready))
    }

    /// Flushes any buffered fragment regions from a transit gateway's packing
    /// buffer, so nothing waits beyond the moment it can be sent.
    pub fn flush_gateway_buffer(&self, tunnel_id: u32) -> Option<(TransitHop, Vec<Vec<u8>>)> {
        let mut shard = self.shard(tunnel_id);
        let tr = shard.get_mut(&tunnel_id)?;
        if !tr.is_gateway {
            return None;
        }
        let regions = tr
            .gateway_buf
            .as_mut()
            .map(|b| b.flush())
            .unwrap_or_default();
        let hop = TransitHop {
            cipher: std::sync::Arc::clone(&tr.cipher),
            is_gateway: tr.is_gateway,
            is_endpoint: tr.is_endpoint,
            recv_from: tr.recv_from,
            next_peer: tr.next_peer,
            next_tunnel_id: tr.next_tunnel_id,
            counters: std::sync::Arc::clone(&tr.counters),
            gw_limiter: tr.gw_limiter.as_ref().map(std::sync::Arc::clone),
            generation: tr.generation,
        };
        Some((hop, regions))
    }

    /// Feeds the persistent endpoint fragment assembler, returning the messages that its patience has completed.
    pub fn assemble(
        &self,
        tunnel_id: u32,
        fragments: &[u8],
    ) -> Vec<i2p_crypto::tunnel_crypto::TunnelMessage> {
        match self
            .shard(tunnel_id)
            .get_mut(&tunnel_id)
            .and_then(|tr| tr.assembler.as_deref_mut())
        {
            Some(asm) => assemble_fragments(asm, fragments),
            None => Vec::new(),
        }
    }

    /// Takes a snapshot for the web console, one shard at a time so the whole table never rests under one lock.
    #[allow(dead_code)]
    pub fn snapshot(&self) -> Vec<TransitTunnelInfo> {
        let mut out = Vec::with_capacity(self.len());
        for shard in &self.shards {
            let shard = shard.lock().unwrap_or_else(|e| e.into_inner());
            out.extend(shard.iter().map(|(id, t)| Self::info_of(*id, t)));
        }
        out
    }

    fn info_of(id: u32, t: &TransitTunnel) -> TransitTunnelInfo {
        let (next_peer, next_tunnel_id) = if t.is_endpoint {
            (None, 0)
        } else {
            (Some(t.next_peer), t.next_tunnel_id)
        };
        TransitTunnelInfo {
            tunnel_id: id,
            recv_from: t.recv_from,
            next_peer,
            next_tunnel_id,
            created_ms: t.created_ms,
            expires_ms: t.created_ms + TRANSIT_TUNNEL_MAX_AGE_MS,
            messages: t.counters.messages(),
            bytes: t.counters.bytes(),
            is_gateway: t.is_gateway,
            is_endpoint: t.is_endpoint,
            reserved_bw_kbps: t.reserved_bw_kbps,
            gw_limit_kbps: t.gw_limiter.as_ref().map(|l| l.limit_kbps()),
            gw_rate_limited: t.gw_limiter.as_ref().map(|l| l.dropped()).unwrap_or(0),
        }
    }

    /// Collects the top `limit` active transit tunnels (by `messages` descending)
    /// plus exact aggregate counts across all 32 shards without allocating a
    /// `TransitTunnelInfo` for every inactive or low-volume tunnel.
    pub fn snapshot_top(&self, limit: usize) -> TransitTopSnapshot {
        let mut top: Vec<TransitTunnelInfo> = Vec::with_capacity(limit.saturating_add(1));
        let mut min_pos: Option<(usize, u64)> = None;
        let mut total_active = 0usize;
        let mut inactive = 0usize;
        let mut total_reserved_bw_kbps = 0u64;

        for shard in &self.shards {
            let shard = shard.lock().unwrap_or_else(|e| e.into_inner());
            for (&id, t) in shard.iter() {
                total_reserved_bw_kbps =
                    total_reserved_bw_kbps.saturating_add(t.reserved_bw_kbps as u64);
                let msgs = t.counters.messages();
                if msgs == 0 {
                    inactive += 1;
                    continue;
                }
                total_active += 1;
                if limit == 0 {
                    continue;
                }
                if top.len() < limit {
                    top.push(Self::info_of(id, t));
                    if top.len() == limit {
                        min_pos = top
                            .iter()
                            .enumerate()
                            .min_by_key(|(_, x)| x.messages)
                            .map(|(i, x)| (i, x.messages));
                    }
                } else if let Some((idx, cur_min)) = min_pos {
                    if msgs > cur_min {
                        top[idx] = Self::info_of(id, t);
                        min_pos = top
                            .iter()
                            .enumerate()
                            .min_by_key(|(_, x)| x.messages)
                            .map(|(i, x)| (i, x.messages));
                    }
                }
            }
        }
        top.sort_by_key(|info| std::cmp::Reverse(info.messages));
        TransitTopSnapshot {
            active_top: top,
            total_active,
            inactive,
            total_reserved_bw_kbps,
        }
    }

    /// Drops tunnels past their life of 660 s, or earlier when they never carried a
    /// cell; each shard is processed under its own lock alone, so a prune never
    /// blocks the other 31 shards. The value `now_mono` comes from
    /// [`monotonic_ms`], so wall-clock jumps never prematurely drop transit
    /// tunnels.
    pub fn prune_expired(&self, now_mono: u64) -> usize {
        let mut removed = 0usize;
        let mut freed_bw = 0u64;
        for shard in &self.shards {
            let mut shard = shard.lock().unwrap_or_else(|e| e.into_inner());
            let before = shard.len();
            shard.retain(|id, t| {
                let age = now_mono.saturating_sub(t.created_mono_ms);
                let expired = age > TRANSIT_TUNNEL_MAX_AGE_MS
                    || (t.counters.messages() == 0 && age > TRANSIT_TUNNEL_INACTIVE_MS);
                if expired {
                    freed_bw = freed_bw.saturating_add(t.reserved_bw_kbps as u64);
                    debug!(id = *id, "pruned expired transit tunnel");
                }
                !expired
            });
            removed += before - shard.len();
        }
        if removed > 0 {
            self.count.fetch_sub(removed, Ordering::Relaxed);
        }
        if freed_bw > 0 {
            self.reserved_bw_kbps.fetch_sub(freed_bw, Ordering::Relaxed);
        }
        removed
    }

    /// Expires stale fragment-assembly state, keeping the memory of unfinished messages from outliving their usefulness.
    pub fn cleanup_fragments(&self, expiry_ms: u64) {
        for shard in &self.shards {
            let mut shard = shard.lock().unwrap_or_else(|e| e.into_inner());
            for t in shard.values_mut() {
                if let Some(asm) = t.assembler.as_deref_mut() {
                    asm.cleanup(expiry_ms);
                }
            }
        }
    }

    /// Collects per-peer transit tunnel counts and Proposal 168 pinned peers
    /// (`reserved_bw_kbps > 0`) in one short synchronous scan across the 32
    /// shards, without holding any shard lock across an `.await`.
    pub fn collect_reaper_peers(
        &self,
        pinned: &mut std::collections::HashSet<[u8; 32]>,
        transit_counts: &mut HashMap<[u8; 32], u32>,
    ) {
        for shard in &self.shards {
            let shard = shard.lock().unwrap_or_else(|e| e.into_inner());
            for t in shard.values() {
                let has_next = !t.is_endpoint && t.next_peer != [0u8; 32];
                if has_next {
                    *transit_counts.entry(t.next_peer).or_insert(0) += 1;
                    if t.reserved_bw_kbps > 0 {
                        pinned.insert(t.next_peer);
                    }
                }
                if let Some(prev) = t.recv_from {
                    if !has_next || prev != t.next_peer {
                        *transit_counts.entry(prev).or_insert(0) += 1;
                    }
                    if t.reserved_bw_kbps > 0 {
                        pinned.insert(prev);
                    }
                }
            }
        }
    }
}

/// Parses a fragment stream, feeds a persistent per-tunnel assembler, and returns the completed messages, so fragments that span cells can be joined into whole I2NP messages.
#[cfg(feature = "spec-tunnels")]
fn assemble_fragments(
    assembler: &mut i2p_crypto::tunnel_crypto::FragmentAssembler,
    fragments: &[u8],
) -> Vec<i2p_crypto::tunnel_crypto::TunnelMessage> {
    let mut out = Vec::new();
    for frag in i2p_crypto::tunnel_crypto::parse_fragments(fragments) {
        if let Some(m) = assembler.push(frag) {
            out.push(m);
        }
    }
    out
}

// This is the deferred forward queue, where cells may wait a short while for a next
// hop that is not yet ready to receive them.

/// The number of items one next hop may have waiting in the forward queue.
pub const FORWARD_QUEUE_MAX_PER_PEER: usize = 96;
/// The number of bytes one next hop may have waiting in the forward queue.
pub const FORWARD_QUEUE_MAX_BYTES_PER_PEER: usize = 128 * 1024;
/// This is the number of items waiting in the forward queue summed over all next hops.
pub const FORWARD_QUEUE_MAX_TOTAL: usize = 512;
/// This is the number of bytes waiting in the forward queue summed over all next hops.
pub const FORWARD_QUEUE_MAX_BYTES_TOTAL: usize = 512 * 1024;
/// This is part of the router-wide item budget kept out of reach of a hop that is
/// already backed up, so congestion at one peer does not close the door on every
/// other.
///
/// Six slow next hops at `FORWARD_QUEUE_MAX_PER_PEER` used to fill the whole 512-item budget, after which every other hop's transit was refused. The last quarter now accepts only hops whose own queue is small ([`FORWARD_QUEUE_FAIR_SHARE`] items or fewer), so an unrelated next hop keeps getting its cells through.
pub const FORWARD_QUEUE_RESERVED_TOTAL: usize = FORWARD_QUEUE_MAX_TOTAL / 4;
/// This is the byte counterpart of [`FORWARD_QUEUE_RESERVED_TOTAL`], guarding the same fair share in terms of memory rather than item count.
pub const FORWARD_QUEUE_RESERVED_BYTES: usize = FORWARD_QUEUE_MAX_BYTES_TOTAL / 4;
/// The number of items a single hop may hold before the reserved band closes for it, a threshold that keeps one busy queue from claiming the common reserve.
pub const FORWARD_QUEUE_FAIR_SHARE: usize = FORWARD_QUEUE_MAX_TOTAL / 16;
/// This is how long a forwarded cell may wait in the queue before it is dropped, measured as a short patience rather than an indefinite hold.
///
/// A transit cell has to reach the next hop quickly to be useful; holding it for the I2NP expiration of 10 s would only keep memory busy behind a hop that is not draining.
pub const FORWARD_HOLD_MAX_MS: u64 = 2_000;

/// Where a queued forward item came, because the queue keeps the role of the tunnel
/// to which the item belongs.
#[cfg(feature = "spec-tunnels")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardRole {
    /// This is a middle hop of a foreign tunnel, where `TunnelData` arrives and `TunnelData` leaves again.
    Participant,
    /// This is the first hop of a foreign inbound tunnel, where `TunnelGateway` arrives and tunnel cells leave.
    Gateway,
    /// The last hop of a foreign outbound tunnel, where a delivery is addressed to another router or another tunnel.
    Endpoint,
    /// A relayed foreign tunnel build request or reply; like
    /// [`ForwardRole::Endpoint`], it dials a missing session and queues the message
    /// in the isolated transit dial queue instead of dropping it, but it never
    /// buffers a stream of participant or gateway cells.
    BuildRelay,
}

/// The result of queueing one forwarded message, which says whether the queue has taken charge of it.
#[cfg(feature = "spec-tunnels")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardOutcome {
    /// The message was accepted, and a drain task will hand it to the transport.
    Queued,
    /// The message was refused because this hop's queue or the router-wide queue is full.
    Full,
}

/// This is the source of the active deadline ceiling of a [`ForwardItem`], one byte that fits inside the existing padding beside `role`.
#[cfg(feature = "spec-tunnels")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeadlineSource {
    /// The I2NP `Forced { exp }` was already `<= now` when the item was accepted into the queue.
    AlreadyExpiredAtEnqueue,
    /// The I2NP `Forced { exp }` was strictly earlier than `now + FORWARD_HOLD_MAX_MS`, leaving the message's own expiration to close the wait.
    I2npExp,
    /// The local `FORWARD_HOLD_MAX_MS` budget of 2 000 ms is the active ceiling.
    LocalHold,
}

/// The exact cause of a `refused_send` outcome in `ForwardQueue::drain`, kept for diagnostics that would otherwise see only a refusal.
#[cfg(feature = "spec-tunnels")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RefusedSendCause {
    NoSessionTransit,
    ObepNetdbMiss,
    PeerUnreachable,
    DialBackoff,
    ExpiredBeforeQueue,
    DialQueueFull,
    TransportErr,
    Timeout,
}

/// These are on-demand diagnostic counters for `ForwardQueue`, covering `dropped_expired` and the breakdowns of `refused_send`; they are updated only when [`crate::context::transit_diagnostics_enabled`] is `true`.
#[cfg(feature = "spec-tunnels")]
#[derive(Default)]
struct ForwardDiagCounters {
    expired_at_enqueue: AtomicU64,
    expired_i2np_in_queue: AtomicU64,
    expired_local_hold: AtomicU64,
    expired_stage_pop: AtomicU64,
    expired_stage_drain: AtomicU64,
    expired_role_participant: AtomicU64,
    expired_role_gateway: AtomicU64,
    expired_role_endpoint: AtomicU64,
    expired_role_build_relay: AtomicU64,
    refused_send_no_session_transit: AtomicU64,
    refused_send_obep_netdb_miss: AtomicU64,
    refused_send_peer_unreachable: AtomicU64,
    refused_send_dial_backoff: AtomicU64,
    refused_send_expired_before_queue: AtomicU64,
    refused_send_dial_queue_full: AtomicU64,
    refused_send_transport_err: AtomicU64,
    refused_send_timeout: AtomicU64,
}

/// This is a snapshot of the on-demand `ForwardQueue` diagnostics served at `GET /api/transit/diagnostics`.
#[cfg(feature = "spec-tunnels")]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ForwardDiagSnapshot {
    pub expired_at_enqueue: u64,
    pub expired_i2np_in_queue: u64,
    pub expired_local_hold: u64,
    pub expired_stage_pop: u64,
    pub expired_stage_drain: u64,
    pub expired_role_participant: u64,
    pub expired_role_gateway: u64,
    pub expired_role_endpoint: u64,
    pub expired_role_build_relay: u64,
    pub refused_send_no_session_transit: u64,
    pub refused_send_obep_netdb_miss: u64,
    pub refused_send_peer_unreachable: u64,
    pub refused_send_dial_backoff: u64,
    pub refused_send_expired_before_queue: u64,
    pub refused_send_dial_queue_full: u64,
    pub refused_send_transport_err: u64,
    pub refused_send_timeout: u64,
}

#[cfg(feature = "spec-tunnels")]
impl ForwardDiagCounters {
    #[inline]
    fn record_expired(&self, item: &ForwardItem, stage_drain: bool) {
        let Some(_g) =
            i2p_metrics::diag::DiagWriteGuard::try_enter(i2p_metrics::DiagGroup::Transit)
        else {
            return;
        };
        match item.deadline_source {
            DeadlineSource::AlreadyExpiredAtEnqueue => {
                self.expired_at_enqueue.fetch_add(1, Ordering::Relaxed);
            }
            DeadlineSource::I2npExp => {
                self.expired_i2np_in_queue.fetch_add(1, Ordering::Relaxed);
            }
            DeadlineSource::LocalHold => {
                self.expired_local_hold.fetch_add(1, Ordering::Relaxed);
            }
        }
        if stage_drain {
            self.expired_stage_drain.fetch_add(1, Ordering::Relaxed);
        } else {
            self.expired_stage_pop.fetch_add(1, Ordering::Relaxed);
        }
        match item.role {
            ForwardRole::Participant => {
                self.expired_role_participant.fetch_add(1, Ordering::Relaxed);
            }
            ForwardRole::Gateway => {
                self.expired_role_gateway.fetch_add(1, Ordering::Relaxed);
            }
            ForwardRole::Endpoint => {
                self.expired_role_endpoint.fetch_add(1, Ordering::Relaxed);
            }
            ForwardRole::BuildRelay => {
                self.expired_role_build_relay.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    #[inline]
    fn record_refused_send(&self, cause: RefusedSendCause) {
        let Some(_g) =
            i2p_metrics::diag::DiagWriteGuard::try_enter(i2p_metrics::DiagGroup::Transit)
        else {
            return;
        };
        match cause {
            RefusedSendCause::NoSessionTransit => {
                self.refused_send_no_session_transit
                    .fetch_add(1, Ordering::Relaxed);
            }
            RefusedSendCause::ObepNetdbMiss => {
                self.refused_send_obep_netdb_miss
                    .fetch_add(1, Ordering::Relaxed);
            }
            RefusedSendCause::PeerUnreachable => {
                self.refused_send_peer_unreachable
                    .fetch_add(1, Ordering::Relaxed);
            }
            RefusedSendCause::DialBackoff => {
                self.refused_send_dial_backoff
                    .fetch_add(1, Ordering::Relaxed);
            }
            RefusedSendCause::ExpiredBeforeQueue => {
                self.refused_send_expired_before_queue
                    .fetch_add(1, Ordering::Relaxed);
            }
            RefusedSendCause::DialQueueFull => {
                self.refused_send_dial_queue_full
                    .fetch_add(1, Ordering::Relaxed);
            }
            RefusedSendCause::TransportErr => {
                self.refused_send_transport_err
                    .fetch_add(1, Ordering::Relaxed);
            }
            RefusedSendCause::Timeout => {
                self.refused_send_timeout.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn snapshot(&self) -> ForwardDiagSnapshot {
        ForwardDiagSnapshot {
            expired_at_enqueue: self.expired_at_enqueue.load(Ordering::Relaxed),
            expired_i2np_in_queue: self.expired_i2np_in_queue.load(Ordering::Relaxed),
            expired_local_hold: self.expired_local_hold.load(Ordering::Relaxed),
            expired_stage_pop: self.expired_stage_pop.load(Ordering::Relaxed),
            expired_stage_drain: self.expired_stage_drain.load(Ordering::Relaxed),
            expired_role_participant: self.expired_role_participant.load(Ordering::Relaxed),
            expired_role_gateway: self.expired_role_gateway.load(Ordering::Relaxed),
            expired_role_endpoint: self.expired_role_endpoint.load(Ordering::Relaxed),
            expired_role_build_relay: self.expired_role_build_relay.load(Ordering::Relaxed),
            refused_send_no_session_transit: self
                .refused_send_no_session_transit
                .load(Ordering::Relaxed),
            refused_send_obep_netdb_miss: self
                .refused_send_obep_netdb_miss
                .load(Ordering::Relaxed),
            refused_send_peer_unreachable: self
                .refused_send_peer_unreachable
                .load(Ordering::Relaxed),
            refused_send_dial_backoff: self
                .refused_send_dial_backoff
                .load(Ordering::Relaxed),
            refused_send_expired_before_queue: self
                .refused_send_expired_before_queue
                .load(Ordering::Relaxed),
            refused_send_dial_queue_full: self
                .refused_send_dial_queue_full
                .load(Ordering::Relaxed),
            refused_send_transport_err: self.refused_send_transport_err.load(Ordering::Relaxed),
            refused_send_timeout: self.refused_send_timeout.load(Ordering::Relaxed),
        }
    }

    fn reset(&self) {
        self.expired_at_enqueue.store(0, Ordering::Relaxed);
        self.expired_i2np_in_queue.store(0, Ordering::Relaxed);
        self.expired_local_hold.store(0, Ordering::Relaxed);
        self.expired_stage_pop.store(0, Ordering::Relaxed);
        self.expired_stage_drain.store(0, Ordering::Relaxed);
        self.expired_role_participant.store(0, Ordering::Relaxed);
        self.expired_role_gateway.store(0, Ordering::Relaxed);
        self.expired_role_endpoint.store(0, Ordering::Relaxed);
        self.expired_role_build_relay.store(0, Ordering::Relaxed);
        self.refused_send_no_session_transit
            .store(0, Ordering::Relaxed);
        self.refused_send_obep_netdb_miss
            .store(0, Ordering::Relaxed);
        self.refused_send_peer_unreachable
            .store(0, Ordering::Relaxed);
        self.refused_send_dial_backoff
            .store(0, Ordering::Relaxed);
        self.refused_send_expired_before_queue
            .store(0, Ordering::Relaxed);
        self.refused_send_dial_queue_full
            .store(0, Ordering::Relaxed);
        self.refused_send_transport_err.store(0, Ordering::Relaxed);
        self.refused_send_timeout.store(0, Ordering::Relaxed);
    }
}

/// One message waiting for its next hop, with everything the drain task needs to send it.
#[cfg(feature = "spec-tunnels")]
struct ForwardItem {
    /// This is the peer to which the message goes, the next hop in its path.
    peer: [u8; 32],
    /// The fully built I2NP message holds the cell's layer and next ID already applied, so that nothing else must be recomputed later.
    msg: I2npOutbound,
    /// The item and byte amounts charged against the queue budgets, kept so that removal can subtract them faithfully.
    bytes: usize,
    /// This is the role of the tunnel to which the message belongs.
    role: ForwardRole,
    /// This is the active deadline source, used for on-demand expiry diagnostics.
    deadline_source: DeadlineSource,
    /// The receive ID of that tunnel and the incarnation for which the item was
    /// accepted; a rotated tunnel must never receive it.
    tunnel_id: u32,
    generation: u64,
    /// This is the wall-clock deadline, set to the message expiration and capped by the hold limit.
    deadline_ms: u64,
    /// This is the instant when the inbound worker accepted the message, kept as the item's birth time in the queue.
    enqueued: std::time::Instant,
    /// Optional RAII rollback guard for an accepted transit `BuildRelay`,
    /// disarmed when handed to a transport channel and firing if dropped early.
    rollback: Option<crate::context::TransitRollback>,
}

/// This describes what one forward queue looks like at this moment, for tests and diagnostics.
#[cfg(feature = "spec-tunnels")]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ForwardQueueSnapshot {
    /// The next hops that currently have something queued.
    pub peers: usize,
    pub items: usize,
    pub bytes: usize,
    /// This is the age in milliseconds of the oldest waiting item.
    pub oldest_age_ms: u64,
    /// The deepest and largest the queue has ever been, a memory of its worst moment.
    pub max_items: usize,
    pub max_bytes: usize,
    /// These are the totals accumulated since start-up.
    pub enqueued: u64,
    pub forwarded: u64,
    pub dial_queued: u64,
    pub refused_full: u64,
    pub refused_full_peer: u64,
    pub refused_full_total: u64,
    pub refused_full_bytes: u64,
    pub refused_send: u64,
    pub dropped_expired: u64,
    pub dropped_stale: u64,
    pub dropped_backlogged: u64,
    pub dropped_backlogged_channel: u64,
    pub dropped_backlogged_probe: u64,
    pub dropped_backlogged_ntcp2_in: u64,
    pub dropped_backlogged_ntcp2_out: u64,
    pub dropped_backlogged_ssu2: u64,
}

#[cfg(feature = "spec-tunnels")]
#[derive(Default)]
struct PeerForwardQueue {
    items: std::collections::VecDeque<ForwardItem>,
    /// The bytes this hop has waiting, kept beside the deque so that the cap check never walks the queue.
    bytes: usize,
}

/// Records which budget refused an enqueue: the hop's own budget, which expires
/// that hop's stale prefix, or the router-wide budget, which expires everywhere.
#[cfg(all(feature = "spec-tunnels", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    PerHop,
    RouterWide,
}

/// This is how long an idle per-peer `ForwardQueue::drain` task stays parked
/// waiting for the next cell before exiting, avoiding repeated `tokio::spawn` churn
/// on active transit hops.
#[cfg(feature = "spec-tunnels")]
const FORWARD_DRAIN_IDLE_KEEPALIVE_MS: u64 = 2_000;

/// This is the hard ceiling on simultaneously parked idle `ForwardQueue::drain`
/// tasks across the whole router; beyond this cap empty drains exit immediately, so
/// a scan across thousands of distinct next hops cannot pin unbounded idle tasks.
#[cfg(feature = "spec-tunnels")]
const FORWARD_DRAIN_MAX_IDLE_TASKS: usize = 128;

#[cfg(feature = "spec-tunnels")]
#[derive(Default)]
struct ForwardQueueInner {
    peers: HashMap<[u8; 32], PeerForwardQueue>,
    items: usize,
    bytes: usize,
    /// This maps the next hops with a drain task running or parked in idle keep-alive to the `Notify` that wakes a parked drain when new arrivals come.
    draining: HashMap<[u8; 32], Arc<tokio::sync::Notify>>,
    max_items: usize,
    max_bytes: usize,
    enqueued: u64,
    refused_full: u64,
    refused_full_peer: u64,
    refused_full_total: u64,
    refused_full_bytes: u64,
    dropped_expired: u64,
    dropped_stale: u64,
    dropped_backlogged: u64,
    dropped_backlogged_channel: u64,
    dropped_backlogged_probe: u64,
    dropped_backlogged_ntcp2_in: u64,
    dropped_backlogged_ntcp2_out: u64,
    dropped_backlogged_ssu2: u64,
}

impl ForwardQueueInner {
    /// Pops the oldest live item for `peer`, leaving its `draining` entry intact so
    /// the caller can decide whether to park in idle keep-alive or retire under the
    /// same shard lock.
    fn pop_keep_draining(
        &mut self,
        peer: &[u8; 32],
        now_ms: u64,
        counters: &ForwardCounters,
    ) -> Option<ForwardItem> {
        loop {
            let Some(item) = self.peers.get_mut(peer).and_then(|q| q.items.pop_front()) else {
                self.peers.remove(peer);
                return None;
            };
            let now_empty = {
                let q = self
                    .peers
                    .get_mut(peer)
                    .expect("a popped item came from a live queue");
                q.bytes = q.bytes.saturating_sub(item.bytes);
                q.items.is_empty()
            };
            if now_empty {
                self.peers.remove(peer);
            }
            self.items = self.items.saturating_sub(1);
            self.bytes = self.bytes.saturating_sub(item.bytes);
            counters.sub(1, item.bytes);
            if item.deadline_ms <= now_ms {
                self.dropped_expired += 1;
                counters.diag.record_expired(&item, false);
                note_forward_drop();
                continue;
            }
            return Some(item);
        }
    }

    /// Pops the oldest live item for `peer` and clears its `draining` entry when the peer's queue empties.
    #[cfg(test)]
    fn pop(
        &mut self,
        peer: &[u8; 32],
        now_ms: u64,
        counters: &ForwardCounters,
    ) -> Option<ForwardItem> {
        let item = self.pop_keep_draining(peer, now_ms, counters);
        if item.is_none() {
            self.draining.remove(peer);
        }
        item
    }

    /// Ensures `peer` has a drain entry, returning `(notify, spawned)`: `spawned == true` means the caller must spawn the new drain task, while `spawned == false` means the caller should wake the existing task.
    fn acquire_drain(&mut self, peer: [u8; 32]) -> (Arc<tokio::sync::Notify>, bool) {
        if let Some(existing) = self.draining.get(&peer) {
            (Arc::clone(existing), false)
        } else {
            let notify = Arc::new(tokio::sync::Notify::new());
            self.draining.insert(peer, Arc::clone(&notify));
            (notify, true)
        }
    }

    #[cfg(test)]
    fn push(&mut self, item: ForwardItem, now_ms: u64, counters: &ForwardCounters) -> ForwardOutcome {
        // The deadline used to be checked only when an item was popped, so a hop
        // that stopped draining kept its stale cells charged to the budget and
        // everyone else was refused. Expire what is already past its hold limit and
        // retry once before refusing the new item: the hop's own stale prefix for a
        // per-hop refusal, or the whole queue for a router-wide one.
        if let Some(why) = self.refusal(&item, counters) {
            match why {
                Refusal::PerHop => {
                    self.expire_peer(&item.peer, now_ms, counters);
                }
                Refusal::RouterWide => {
                    self.expire(now_ms, counters);
                }
            }
        }
        if self.refusal(&item, counters).is_some() {
            self.refused_full += 1;
            note_forward_drop();
            return ForwardOutcome::Full;
        }
        self.commit_push(item, counters);
        ForwardOutcome::Queued
    }

    /// A sharded push used by [`ForwardQueue`] (/): it atomically reserves the
    /// router-wide cap across all 32 shards before committing, so concurrent pushes
    /// cannot breach `FORWARD_QUEUE_MAX_TOTAL` or `FORWARD_QUEUE_MAX_BYTES_TOTAL`.
    /// On a per-hop refusal it expires this peer locally; on a router-wide refusal
    /// it returns `Err(item)` so the caller can release the shard lock, expire
    /// across all shards, and retry once without holding two locks at once.
    // Returns `item` by value on the hot retry path to avoid a heap allocation.
    #[allow(clippy::result_large_err)]
    fn push_sharded(
        &mut self,
        item: ForwardItem,
        now_ms: u64,
        counters: &ForwardCounters,
        allow_router_wide_retry: bool,
    ) -> Result<ForwardOutcome, ForwardItem> {
        let mut expired_peer = false;
        let peer = item.peer;
        let bytes = item.bytes;
        // The per-hop cap check comes first, cheap and local to this shard.
        if self.per_hop_exceeded(&peer, 1, bytes) {
            self.expire_peer(&peer, now_ms, counters);
            expired_peer = true;
            if self.per_hop_exceeded(&peer, 1, bytes) {
                self.refused_full += 1;
                self.refused_full_peer += 1;
                note_forward_drop();
                return Ok(ForwardOutcome::Full);
            }
        }
        // The atomic router-wide reservation comes next, preventing a cross-shard TOCTOU race.
        let reserved = match counters.try_reserve(1, bytes) {
            Ok(prev) => Ok(prev),
            Err(_) if allow_router_wide_retry => return Err(item),
            Err(_) => {
                self.expire(now_ms, counters);
                counters.try_reserve(1, bytes)
            }
        };
        let (prev_items, prev_bytes) = match reserved {
            Ok(prev) => prev,
            Err(why) => {
                self.refused_full += 1;
                match why {
                    ReserveRefusal::TotalItems => self.refused_full_total += 1,
                    ReserveRefusal::TotalBytes => self.refused_full_bytes += 1,
                }
                note_forward_drop();
                return Ok(ForwardOutcome::Full);
            }
        };
        // Finally, the reserved-band fair-share rule is applied.
        let in_reserved_band = prev_items >= FORWARD_QUEUE_MAX_TOTAL - FORWARD_QUEUE_RESERVED_TOTAL
            || prev_bytes >= FORWARD_QUEUE_MAX_BYTES_TOTAL - FORWARD_QUEUE_RESERVED_BYTES;
        if in_reserved_band {
            let waiters = self.peers.get(&peer).map_or(0, |q| q.items.len());
            if waiters >= FORWARD_QUEUE_FAIR_SHARE {
                if !expired_peer {
                    self.expire_peer(&peer, now_ms, counters);
                }
                let waiters_after = self.peers.get(&peer).map_or(0, |q| q.items.len());
                if waiters_after >= FORWARD_QUEUE_FAIR_SHARE {
                    counters.sub(1, bytes);
                    self.refused_full += 1;
                    self.refused_full_peer += 1;
                    note_forward_drop();
                    return Ok(ForwardOutcome::Full);
                }
            }
        }
        self.commit_push_reserved(item);
        Ok(ForwardOutcome::Queued)
    }

    fn per_hop_exceeded(&self, peer: &[u8; 32], count: usize, total_bytes: usize) -> bool {
        let (waiters, waiting_bytes) = self
            .peers
            .get(peer)
            .map_or((0, 0), |q| (q.items.len(), q.bytes));
        waiters.saturating_add(count) > FORWARD_QUEUE_MAX_PER_PEER
            || waiting_bytes.saturating_add(total_bytes) > FORWARD_QUEUE_MAX_BYTES_PER_PEER
    }

    fn commit_push_reserved(&mut self, item: ForwardItem) {
        self.items += 1;
        self.bytes += item.bytes;
        self.enqueued += 1;
        self.max_items = self.max_items.max(self.items);
        self.max_bytes = self.max_bytes.max(self.bytes);
        let queue = self.peers.entry(item.peer).or_default();
        queue.bytes += item.bytes;
        queue.items.push_back(item);
    }

    #[cfg(test)]
    fn commit_push(&mut self, item: ForwardItem, counters: &ForwardCounters) {
        counters.add(1, item.bytes);
        self.commit_push_reserved(item);
    }

    /// This explains why `item` would be refused: the per-hop caps, the closed
    /// reserved band, the router-wide caps, or `None` when it would be accepted.
    #[cfg(test)]
    fn refusal(&self, item: &ForwardItem, counters: &ForwardCounters) -> Option<Refusal> {
        let (waiters, waiting_bytes) = self
            .peers
            .get(&item.peer)
            .map_or((0, 0), |q| (q.items.len(), q.bytes));
        if waiters >= FORWARD_QUEUE_MAX_PER_PEER
            || waiting_bytes.saturating_add(item.bytes) > FORWARD_QUEUE_MAX_BYTES_PER_PEER
        {
            return Some(Refusal::PerHop);
        }
        let total_items = counters.items();
        let total_bytes = counters.bytes();
        if total_items >= FORWARD_QUEUE_MAX_TOTAL
            || total_bytes.saturating_add(item.bytes) > FORWARD_QUEUE_MAX_BYTES_TOTAL
        {
            return Some(Refusal::RouterWide);
        }
        let in_reserved_band =
            total_items >= FORWARD_QUEUE_MAX_TOTAL - FORWARD_QUEUE_RESERVED_TOTAL
                || total_bytes
                    >= FORWARD_QUEUE_MAX_BYTES_TOTAL - FORWARD_QUEUE_RESERVED_BYTES;
        (in_reserved_band && waiters >= FORWARD_QUEUE_FAIR_SHARE).then_some(Refusal::PerHop)
    }

    /// This answers whether a `bytes`-sized item for `peer` would be accepted right
    /// now. The check is conservative: unlike [`Self::push`] it does not expire
    /// stale prefixes first, so a caller may reject a build that the queue might
    /// have squeezed, but never the other way round.
    fn can_accept(&self, peer: &[u8; 32], bytes: usize, counters: &ForwardCounters) -> bool {
        let (waiters, waiting_bytes) = self
            .peers
            .get(peer)
            .map_or((0, 0), |q| (q.items.len(), q.bytes));
        if waiters >= FORWARD_QUEUE_MAX_PER_PEER
            || waiting_bytes.saturating_add(bytes) > FORWARD_QUEUE_MAX_BYTES_PER_PEER
        {
            return false;
        }
        let total_items = counters.items();
        let total_bytes = counters.bytes();
        if total_items >= FORWARD_QUEUE_MAX_TOTAL
            || total_bytes.saturating_add(bytes) > FORWARD_QUEUE_MAX_BYTES_TOTAL
        {
            return false;
        }
        let in_reserved_band =
            total_items >= FORWARD_QUEUE_MAX_TOTAL - FORWARD_QUEUE_RESERVED_TOTAL
                || total_bytes
                    >= FORWARD_QUEUE_MAX_BYTES_TOTAL - FORWARD_QUEUE_RESERVED_BYTES;
        !(in_reserved_band && waiters >= FORWARD_QUEUE_FAIR_SHARE)
    }

    /// Pushes a whole batch of items for one peer atomically: either every cell of
    /// the message enters the queue or none does, so a fragmented gateway message
    /// never leaves a torn prefix in the network. The budget check mirrors
    /// [`Self::push`], with one `expire_peer` or `expire` retry when the queue
    /// looks full, followed by an all-or-nothing refusal.
    #[allow(dead_code)]
    fn push_batch(
        &mut self,
        items: Vec<ForwardItem>,
        now_ms: u64,
        counters: &ForwardCounters,
    ) -> ForwardOutcome {
        match self.push_batch_sharded(items, now_ms, counters, false) {
            Ok(outcome) => outcome,
            Err(_) => unreachable!("allow_router_wide_retry is false"),
        }
    }

    fn push_batch_sharded(
        &mut self,
        items: Vec<ForwardItem>,
        now_ms: u64,
        counters: &ForwardCounters,
        allow_router_wide_retry: bool,
    ) -> Result<ForwardOutcome, Vec<ForwardItem>> {
        let count = items.len();
        if count == 0 {
            return Ok(ForwardOutcome::Queued);
        }
        let peer = items[0].peer;
        let total_bytes = items.iter().map(|i| i.bytes).sum::<usize>();
        let mut expired_peer = false;
        if self.per_hop_exceeded(&peer, count, total_bytes) {
            self.expire_peer(&peer, now_ms, counters);
            expired_peer = true;
            if self.per_hop_exceeded(&peer, count, total_bytes) {
                self.refused_full += count as u64;
                self.refused_full_peer += count as u64;
                for _ in 0..count {
                    note_forward_drop();
                }
                return Ok(ForwardOutcome::Full);
            }
        }
        let reserved = match counters.try_reserve(count, total_bytes) {
            Ok(prev) => Ok(prev),
            Err(_) if allow_router_wide_retry => return Err(items),
            Err(_) => {
                self.expire(now_ms, counters);
                counters.try_reserve(count, total_bytes)
            }
        };
        let (prev_items, prev_bytes) = match reserved {
            Ok(prev) => prev,
            Err(why) => {
                self.refused_full += count as u64;
                match why {
                    ReserveRefusal::TotalItems => self.refused_full_total += count as u64,
                    ReserveRefusal::TotalBytes => self.refused_full_bytes += count as u64,
                }
                for _ in 0..count {
                    note_forward_drop();
                }
                return Ok(ForwardOutcome::Full);
            }
        };
        let in_reserved_band = prev_items >= FORWARD_QUEUE_MAX_TOTAL - FORWARD_QUEUE_RESERVED_TOTAL
            || prev_bytes >= FORWARD_QUEUE_MAX_BYTES_TOTAL - FORWARD_QUEUE_RESERVED_BYTES;
        if in_reserved_band {
            let waiters = self.peers.get(&peer).map_or(0, |q| q.items.len());
            if waiters.saturating_add(count) > FORWARD_QUEUE_FAIR_SHARE {
                if !expired_peer {
                    self.expire_peer(&peer, now_ms, counters);
                }
                let waiters_after = self.peers.get(&peer).map_or(0, |q| q.items.len());
                if waiters_after.saturating_add(count) > FORWARD_QUEUE_FAIR_SHARE {
                    counters.sub(count, total_bytes);
                    self.refused_full += count as u64;
                    self.refused_full_peer += count as u64;
                    for _ in 0..count {
                        note_forward_drop();
                    }
                    return Ok(ForwardOutcome::Full);
                }
            }
        }
        self.items += count;
        self.bytes += total_bytes;
        self.enqueued += count as u64;
        self.max_items = self.max_items.max(self.items);
        self.max_bytes = self.max_bytes.max(self.bytes);
        let queue = self.peers.entry(peer).or_default();
        queue.bytes += total_bytes;
        queue.items.extend(items);
        Ok(ForwardOutcome::Queued)
    }

    /// Drops the stale prefix of one hop's queue and returns how many items left.
    ///
    /// The queue is kept in insertion order, and every item's deadline is `now` plus the hold limit, or the message expiration when that is nearer, so the expired items are exactly the front run.
    fn expire_peer(
        &mut self,
        peer: &[u8; 32],
        now_ms: u64,
        counters: &ForwardCounters,
    ) -> usize {
        let (removed, bytes, empty) = {
            let Some(q) = self.peers.get_mut(peer) else {
                return 0;
            };
            let mut removed = 0usize;
            let mut bytes = 0usize;
            while let Some(front) = q.items.front() {
                if front.deadline_ms > now_ms {
                    break;
                }
                let item = q.items.pop_front().expect("front checked above");
                counters.diag.record_expired(&item, false);
                q.bytes = q.bytes.saturating_sub(item.bytes);
                bytes += item.bytes;
                removed += 1;
            }
            (removed, bytes, q.items.is_empty())
        };
        if empty {
            self.peers.remove(peer);
        }
        self.items = self.items.saturating_sub(removed);
        self.bytes = self.bytes.saturating_sub(bytes);
        counters.sub(removed, bytes);
        self.dropped_expired += removed as u64;
        for _ in 0..removed {
            note_forward_drop();
        }
        removed
    }

    /// Drops every item already past its hold limit and returns how many left, a
    /// sweep that lets the queue forget what can no longer be sent.
    fn expire(&mut self, now_ms: u64, counters: &ForwardCounters) -> usize {
        let mut removed = 0usize;
        let mut bytes = 0usize;
        self.peers.retain(|_, q| {
            while let Some(front) = q.items.front() {
                if front.deadline_ms > now_ms {
                    break;
                }
                let item = q.items.pop_front().expect("front checked above");
                counters.diag.record_expired(&item, false);
                q.bytes = q.bytes.saturating_sub(item.bytes);
                bytes += item.bytes;
                removed += 1;
            }
            !q.items.is_empty()
        });
        self.items = self.items.saturating_sub(removed);
        self.bytes = self.bytes.saturating_sub(bytes);
        counters.sub(removed, bytes);
        self.dropped_expired += removed as u64;
        for _ in 0..removed {
            note_forward_drop();
        }
        removed
    }

    /// Returns `true` when `peer` still has something queued, the check used by [`DrainFlag`] to decide whether a drain must be restarted.
    fn peer_has_items(&self, peer: &[u8; 32]) -> bool {
        self.peers
            .get(peer)
            .is_some_and(|q| !q.items.is_empty())
    }

    fn count_stale(&mut self) {
        self.dropped_stale += 1;
        note_forward_drop();
    }

    fn count_backlogged(
        &mut self,
        cause: crate::context::BacklogCause,
        kind: crate::context::SessionRouteKind,
    ) {
        self.dropped_backlogged += 1;
        match cause {
            crate::context::BacklogCause::ChannelHalfFull => self.dropped_backlogged_channel += 1,
            crate::context::BacklogCause::TransportProbe => self.dropped_backlogged_probe += 1,
        }
        match kind {
            crate::context::SessionRouteKind::Ntcp2In => self.dropped_backlogged_ntcp2_in += 1,
            crate::context::SessionRouteKind::Ntcp2Out => self.dropped_backlogged_ntcp2_out += 1,
            crate::context::SessionRouteKind::Ssu2 => self.dropped_backlogged_ssu2 += 1,
            crate::context::SessionRouteKind::Unknown => {}
        }
        note_forward_drop();
    }

    fn snapshot(&self) -> ForwardQueueSnapshot {
        let oldest = self
            .peers
            .values()
            .filter_map(|q| q.items.front())
            .map(|i| i.enqueued)
            .min();
        ForwardQueueSnapshot {
            peers: self.peers.len(),
            items: self.items,
            bytes: self.bytes,
            oldest_age_ms: oldest.map_or(0, |since| since.elapsed().as_millis() as u64),
            max_items: self.max_items,
            max_bytes: self.max_bytes,
            enqueued: self.enqueued,
            // These fields are filled from the queue's own atomics by
            // [`ForwardQueue::snapshot`], so the counters no longer live under the
            // lock.
            forwarded: 0,
            dial_queued: 0,
            refused_full: self.refused_full,
            refused_full_peer: self.refused_full_peer,
            refused_full_total: self.refused_full_total,
            refused_full_bytes: self.refused_full_bytes,
            refused_send: 0,
            dropped_expired: self.dropped_expired,
            dropped_stale: self.dropped_stale,
            dropped_backlogged: self.dropped_backlogged,
            dropped_backlogged_channel: self.dropped_backlogged_channel,
            dropped_backlogged_probe: self.dropped_backlogged_probe,
            dropped_backlogged_ntcp2_in: self.dropped_backlogged_ntcp2_in,
            dropped_backlogged_ntcp2_out: self.dropped_backlogged_ntcp2_out,
            dropped_backlogged_ssu2: self.dropped_backlogged_ssu2,
        }
    }
}
#[cfg(feature = "spec-tunnels")]
fn note_forward_drop() {
    i2p_metrics::METRICS.forward_dropped.inc();
}

/// Handles an OBEP cell whose next hop is missing from the local NetDB, a miss
/// noticed at the last hop of an outbound tunnel.
///
/// The function is called from the forward queue's drain task, since the check used
/// to run inside the `InboundClass::Data` worker. It counts the miss, logs it at
/// most once a minute,, within the published cap of [`MAX_ROUTERS_PER_PERIOD`] new
/// routers per 10 s, starts a deduplicated background lookup through the closest
/// **connected** floodfill. The `DatabaseLookup` itself is sent by the context's
/// paced requester outside the inbound lane; once the `RouterInfo` arrives, the
/// following cells of the same transit tunnel are forwarded normally instead of
/// dropped.
#[cfg(feature = "spec-tunnels")]
async fn note_obep_router_miss(
    ctx: &RouterContext,
    netdb: &NetDb,
    book: &ObepMissBook,
    hash: [u8; 32],
    kind: &'static str,
) {
    let total = book.misses.fetch_add(1, Ordering::Relaxed) + 1;
    // Aggregates the "next router not in NetDB" line into one WARN per [`OBEP_MISS_LOG_INTERVAL_MS`] carrying the number of cells it suppressed, because a per-cell WARN had become a log avalanche.
    {
        let now = now_ms();
        let mut pacer = book.pacer.lock().unwrap_or_else(|e| e.into_inner());
        if now.saturating_sub(pacer.last_log_ms) < OBEP_MISS_LOG_INTERVAL_MS {
            pacer.suppressed += 1;
        } else {
            let suppressed = std::mem::take(&mut pacer.suppressed);
            pacer.last_log_ms = now;
            drop(pacer);
            tracing::warn!(
                ?hash,
                kind,
                total,
                suppressed,
                "OBEP: next router not in NetDB; asking a floodfill for its RouterInfo"
            );
        }
    }
    // Takes one lookup slot from the current [`ROUTER_REQUEST_PERIOD_MS`] window when that window still has room.
    let admitted = {
        let now = now_ms();
        let mut pacer = book.pacer.lock().unwrap_or_else(|e| e.into_inner());
        if now.saturating_sub(pacer.window_started_ms) >= ROUTER_REQUEST_PERIOD_MS {
            pacer.window_started_ms = now;
            pacer.issued = 0;
        }
        if pacer.issued >= MAX_ROUTERS_PER_PERIOD {
            false
        } else {
            pacer.issued += 1;
            true
        }
    };
    if !admitted {
        return;
    }
    if !ctx.begin_router_request(hash) {
        // Returns the slot when the hash already had a request in flight, because the cap counts **new** routers, and a duplicate of a pending lookup must not starve another hash.
        let mut pacer = book.pacer.lock().unwrap_or_else(|e| e.into_inner());
        pacer.issued = pacer.issued.saturating_sub(1);
        return;
    }
    let active = ctx.active_peer_set().await;
    let peer = netdb
        .closest_floodfills(&hash, 8)
        .await
        .into_iter()
        .map(|ri| *ri.identity.ident_hash())
        .find(|candidate| active.contains(candidate));
    let Some(peer) = peer else {
        // The request record stays in place: its window keeps the next burst of cells for this hash from spinning, and it expires on its own when no floodfill is reachable during bootstrap.
        debug!(?hash, "OBEP: no connected floodfill to ask for the RouterInfo");
        return;
    };
    if !ctx.request_discovered_router(hash, peer) {
        ctx.complete_router_request(&hash);
    }
}

/// This holds what a drain task needs that is not part of the queue itself, carried in so the task can resolve peers and record misses.
#[cfg(feature = "spec-tunnels")]
struct ForwardSink {
    ctx: crate::context::RouterContext,
    transit: std::sync::Arc<ShardedTransit>,
    dial_queued: std::sync::Arc<AtomicU64>,
    send_failed: std::sync::Arc<AtomicU64>,
    /// The NetDB wired by the first endpoint enqueue, now that OBEP next-hop
    /// resolution has moved off the data line and into the drain task.
    netdb: std::sync::OnceLock<NetDb>,
    /// This is the OBEP miss bookkeeping shared with the tunnel manager.
    obep: std::sync::Arc<ObepMissBook>,
}

/// The number of independent mutex shards in [`ForwardQueue`]; different next-hop
/// peers hash into different shards through a per-process keyed SipHash, so
/// concurrent enqueues and drain pops do not contend on one global mutex.
#[cfg(feature = "spec-tunnels")]
const FORWARD_QUEUE_SHARDS: usize = 32;

/// This is a bounded per-next-hop forward queue, sharded by `peer_hash`.
///
/// The inbound worker used to forward a transit cell inline: it checked the next
/// hop, waited for outbound bandwidth, and then waited up to `SESSION_SEND_TIMEOUT`
/// for the session channel. Every other message behind it in the same dispatch
/// lane, including local traffic, paid that wait even when its own path was free.
/// The queue turns forwarding into an enqueue the worker can complete at once, and
/// one drain task per next hop carries the waits outside the lanes.
#[cfg(feature = "spec-tunnels")]
pub struct ForwardQueue {
    shards: [std::sync::Mutex<ForwardQueueInner>; FORWARD_QUEUE_SHARDS],
    shard_hash: std::collections::hash_map::RandomState,
    /// These are router-wide level and outcome counters mirrored as atomics (/):
    /// the congestion probe reads queue pressure without taking any lock, shards
    /// enforce router-wide caps through these atomics, and drain tasks record
    /// outcomes with bare `fetch_add` operations.
    counters: ForwardCounters,
    /// This is the number of drain tasks currently parked in idle keep-alive,
    /// capped at `max_idle_drains`.
    idle_drains: AtomicUsize,
    idle_keepalive: std::time::Duration,
    max_idle_drains: usize,
    /// This is the total number of drain tasks spawned, kept for diagnostics and tests.
    drain_spawns: AtomicU64,
    /// This sink is created on the first enqueue, where the router context and counters are known; one manager belongs to one router, so the cached sink is shared by every drain task of this queue.
    sink: std::sync::OnceLock<std::sync::Arc<ForwardSink>>,
}

#[cfg(feature = "spec-tunnels")]
struct IdleDrainGuard<'a>(&'a AtomicUsize);

#[cfg(feature = "spec-tunnels")]
impl Drop for IdleDrainGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(feature = "spec-tunnels")]
impl Default for ForwardQueue {
    fn default() -> Self {
        Self::with_idle_policy(
            std::time::Duration::from_millis(FORWARD_DRAIN_IDLE_KEEPALIVE_MS),
            FORWARD_DRAIN_MAX_IDLE_TASKS,
        )
    }
}

#[cfg(feature = "spec-tunnels")]
impl ForwardQueue {
    fn with_idle_policy(idle_keepalive: std::time::Duration, max_idle_drains: usize) -> Self {
        Self {
            shards: std::array::from_fn(|_| std::sync::Mutex::new(ForwardQueueInner::default())),
            shard_hash: std::collections::hash_map::RandomState::new(),
            counters: ForwardCounters::default(),
            idle_drains: AtomicUsize::new(0),
            idle_keepalive,
            max_idle_drains,
            drain_spawns: AtomicU64::new(0),
            sink: std::sync::OnceLock::new(),
        }
    }
}

/// These are the live occupancy counters, isolated on their own cache lines so one
/// busy shard does not drag the others into contention.
#[cfg(feature = "spec-tunnels")]
#[repr(align(64))]
#[derive(Default)]
struct ForwardOccupancy {
    items: AtomicUsize,
    bytes: AtomicUsize,
}

/// These are the peak watermarks, isolated on their own cache lines because they
/// are rarely written once the queue has warmed.
#[cfg(feature = "spec-tunnels")]
#[repr(align(64))]
#[derive(Default)]
struct ForwardPeaks {
    max_items: AtomicUsize,
    max_bytes: AtomicUsize,
}

/// These are the drain outcome counters, each set on its own cache line so the
/// quiet accounting does not disturb neighbouring state.
#[cfg(feature = "spec-tunnels")]
#[repr(align(64))]
#[derive(Default)]
struct ForwardOutcomes {
    forwarded: AtomicU64,
    dial_queued: AtomicU64,
    refused_send: AtomicU64,
}

/// These are atomic mirrors of the queue's router-wide level and outcome counters
/// (/ /), passed into [`ForwardQueueInner`] mutations that adjust router-wide
/// occupancy atomically across all shards.
#[cfg(feature = "spec-tunnels")]
#[derive(Default)]
struct ForwardCounters {
    occupancy: ForwardOccupancy,
    peaks: ForwardPeaks,
    outcomes: ForwardOutcomes,
    diag: ForwardDiagCounters,
}

#[cfg(feature = "spec-tunnels")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReserveRefusal {
    TotalItems,
    TotalBytes,
}

#[cfg(feature = "spec-tunnels")]
impl ForwardCounters {
    #[inline]
    fn items(&self) -> usize {
        self.occupancy.items.load(Ordering::Relaxed)
    }

    #[inline]
    fn bytes(&self) -> usize {
        self.occupancy.bytes.load(Ordering::Relaxed)
    }

    #[inline]
    fn note_peaks(&self, next_items: usize, next_bytes: usize) {
        // Avoids a locked read-modify-write `fetch_max` on every cell when the
        // peaks have not moved, using the same pattern as
        // `i2p_metrics::DurationStat`.
        if next_items > self.peaks.max_items.load(Ordering::Relaxed) {
            self.peaks
                .max_items
                .fetch_max(next_items, Ordering::Relaxed);
        }
        if next_bytes > self.peaks.max_bytes.load(Ordering::Relaxed) {
            self.peaks
                .max_bytes
                .fetch_max(next_bytes, Ordering::Relaxed);
        }
    }

    /// Atomically reserves `(items, bytes)` against the router-wide ceilings across
    /// all 32 shards, returning `Ok((prev_items, prev_bytes))` on success and
    /// rolling back cleanly when the byte cap fails.
    fn try_reserve(&self, items: usize, bytes: usize) -> Result<(usize, usize), ReserveRefusal> {
        let prev_items = self
            .occupancy
            .items
            .try_update(Ordering::AcqRel, Ordering::Relaxed, |cur| {
                let next = cur.checked_add(items)?;
                (next <= FORWARD_QUEUE_MAX_TOTAL).then_some(next)
            })
            .map_err(|_| ReserveRefusal::TotalItems)?;
        let prev_bytes = match self.occupancy.bytes.try_update(
            Ordering::AcqRel,
            Ordering::Relaxed,
            |cur| {
                let next = cur.checked_add(bytes)?;
                (next <= FORWARD_QUEUE_MAX_BYTES_TOTAL).then_some(next)
            },
        ) {
            Ok(prev) => prev,
            Err(_) => {
                self.sub(items, 0);
                return Err(ReserveRefusal::TotalBytes);
            }
        };
        self.note_peaks(prev_items + items, prev_bytes + bytes);
        Ok((prev_items, prev_bytes))
    }

    #[cfg(test)]
    fn add(&self, items: usize, bytes: usize) {
        let next_items = if items > 0 {
            self.occupancy.items.fetch_add(items, Ordering::Relaxed) + items
        } else {
            self.items()
        };
        let next_bytes = if bytes > 0 {
            self.occupancy.bytes.fetch_add(bytes, Ordering::Relaxed) + bytes
        } else {
            self.bytes()
        };
        self.note_peaks(next_items, next_bytes);
    }

    fn sub(&self, items: usize, bytes: usize) {
        // A saturating compare-and-swap (`try_update`) is kept here to guarantee that underflow is impossible.
        if items > 0 {
            let _ = self
                .occupancy
                .items
                .try_update(Ordering::Release, Ordering::Relaxed, |cur| {
                    Some(cur.saturating_sub(items))
                });
        }
        if bytes > 0 {
            let _ = self
                .occupancy
                .bytes
                .try_update(Ordering::Release, Ordering::Relaxed, |cur| {
                    Some(cur.saturating_sub(bytes))
                });
        }
    }
}

#[cfg(feature = "spec-tunnels")]
impl ForwardQueue {
    fn shard_index(&self, peer: &[u8; 32]) -> usize {
        use std::hash::{BuildHasher, Hasher};
        let mut h = self.shard_hash.build_hasher();
        h.write(peer);
        (h.finish() as usize) % FORWARD_QUEUE_SHARDS
    }

    fn shard(&self, peer: &[u8; 32]) -> &std::sync::Mutex<ForwardQueueInner> {
        &self.shards[self.shard_index(peer)]
    }

    fn expire_all_shards(&self, now_ms: u64) -> usize {
        let mut total = 0usize;
        for shard in &self.shards {
            let mut g = shard.lock().unwrap_or_else(|e| e.into_inner());
            total += g.expire(now_ms, &self.counters);
        }
        total
    }

    fn sink(
        &self,
        ctx: &crate::context::RouterContext,
        transit: &std::sync::Arc<ShardedTransit>,
        dial_queued: &std::sync::Arc<AtomicU64>,
        send_failed: &std::sync::Arc<AtomicU64>,
        obep: &std::sync::Arc<ObepMissBook>,
    ) -> std::sync::Arc<ForwardSink> {
        self.sink
            .get_or_init(|| {
                std::sync::Arc::new(ForwardSink {
                    ctx: ctx.clone(),
                    transit: std::sync::Arc::clone(transit),
                    dial_queued: std::sync::Arc::clone(dial_queued),
                    send_failed: std::sync::Arc::clone(send_failed),
                    netdb: std::sync::OnceLock::new(),
                    obep: std::sync::Arc::clone(obep),
                })
            })
            .clone()
    }

    /// Queues `msg` for `peer` and returns as soon as the item is in the queue,
    /// starting a drain task when this hop had none; OBEP next-hop resolution reads
    /// the sink's NetDB, wired by [`TunnelManager::wire_forward_netdb`].
    fn enqueue(
        self: &std::sync::Arc<Self>,
        sink: std::sync::Arc<ForwardSink>,
        peer: [u8; 32],
        msg: I2npOutbound,
        role: ForwardRole,
        tunnel_id: u32,
        generation: u64,
    ) -> ForwardOutcome {
        self.enqueue_with_rollback(sink, peer, msg, role, tunnel_id, generation, None)
    }

    #[allow(clippy::too_many_arguments)]
    fn enqueue_with_rollback(
        self: &std::sync::Arc<Self>,
        sink: std::sync::Arc<ForwardSink>,
        peer: [u8; 32],
        msg: I2npOutbound,
        role: ForwardRole,
        tunnel_id: u32,
        generation: u64,
        rollback: Option<crate::context::TransitRollback>,
    ) -> ForwardOutcome {
        let bytes = msg.approx_size();
        let now = now_ms();
        let (deadline, deadline_source) = match &msg {
            I2npOutbound::Forced { exp, .. } if *exp != 0 => {
                let hold = now + FORWARD_HOLD_MAX_MS;
                let src = if *exp <= now {
                    DeadlineSource::AlreadyExpiredAtEnqueue
                } else if *exp < hold {
                    DeadlineSource::I2npExp
                } else {
                    DeadlineSource::LocalHold
                };
                ((*exp).min(hold), src)
            }
            _ => (now + FORWARD_HOLD_MAX_MS, DeadlineSource::LocalHold),
        };
        let item = ForwardItem {
            peer,
            msg,
            bytes,
            role,
            deadline_source,
            tunnel_id,
            generation,
            deadline_ms: deadline,
            enqueued: std::time::Instant::now(),
            rollback,
        };
        let shard = self.shard(&peer);
        let first_attempt = {
            let mut g = shard.lock().unwrap_or_else(|e| e.into_inner());
            match g.push_sharded(item, now, &self.counters, true) {
                Ok(ForwardOutcome::Full) => return ForwardOutcome::Full,
                Ok(ForwardOutcome::Queued) => Ok(g.acquire_drain(peer)),
                Err(item) => Err(item),
            }
        };
        let (notify, spawn) = match first_attempt {
            Ok(res) => res,
            Err(item) => {
                // The router-wide cap was reached, so expire across all shards one lock at a time and retry once on the peer's shard.
                let retry_now = now_ms();
                self.expire_all_shards(retry_now);
                let mut g = shard.lock().unwrap_or_else(|e| e.into_inner());
                match g.push_sharded(item, retry_now, &self.counters, false) {
                    Ok(ForwardOutcome::Queued) => g.acquire_drain(peer),
                    Ok(ForwardOutcome::Full) | Err(_) => return ForwardOutcome::Full,
                }
            }
        };
        if spawn {
            self.drain_spawns.fetch_add(1, Ordering::Relaxed);
            let queue = std::sync::Arc::clone(self);
            tokio::spawn(async move { queue.drain(sink, peer, notify).await });
        } else {
            notify.notify_one();
        }
        ForwardOutcome::Queued
    }

    /// Queues a whole batch of messages for `peer` atomically, so all cells of one
    /// fragmented message enter together or none does.
    fn enqueue_batch(
        self: &std::sync::Arc<Self>,
        sink: std::sync::Arc<ForwardSink>,
        peer: [u8; 32],
        msgs: Vec<I2npOutbound>,
        role: ForwardRole,
        tunnel_id: u32,
        generation: u64,
    ) -> ForwardOutcome {
        if msgs.is_empty() {
            return ForwardOutcome::Queued;
        }
        let now = now_ms();
        let items: Vec<ForwardItem> = msgs
            .into_iter()
            .map(|msg| {
                let bytes = msg.approx_size();
                let (deadline, deadline_source) = match &msg {
                    I2npOutbound::Forced { exp, .. } if *exp != 0 => {
                        let hold = now + FORWARD_HOLD_MAX_MS;
                        let src = if *exp <= now {
                            DeadlineSource::AlreadyExpiredAtEnqueue
                        } else if *exp < hold {
                            DeadlineSource::I2npExp
                        } else {
                            DeadlineSource::LocalHold
                        };
                        ((*exp).min(hold), src)
                    }
                    _ => (now + FORWARD_HOLD_MAX_MS, DeadlineSource::LocalHold),
                };
                ForwardItem {
                    peer,
                    msg,
                    bytes,
                    role,
                    deadline_source,
                    tunnel_id,
                    generation,
                    deadline_ms: deadline,
                    enqueued: std::time::Instant::now(),
                    rollback: None,
                }
            })
            .collect();
        let shard = self.shard(&peer);
        let first_attempt = {
            let mut g = shard.lock().unwrap_or_else(|e| e.into_inner());
            match g.push_batch_sharded(items, now, &self.counters, true) {
                Ok(ForwardOutcome::Full) => return ForwardOutcome::Full,
                Ok(ForwardOutcome::Queued) => Ok(g.acquire_drain(peer)),
                Err(items) => Err(items),
            }
        };
        let (notify, spawn) = match first_attempt {
            Ok(res) => res,
            Err(items) => {
                let retry_now = now_ms();
                self.expire_all_shards(retry_now);
                let mut g = shard.lock().unwrap_or_else(|e| e.into_inner());
                match g.push_batch_sharded(items, retry_now, &self.counters, false) {
                    Ok(ForwardOutcome::Queued) => g.acquire_drain(peer),
                    Ok(ForwardOutcome::Full) | Err(_) => return ForwardOutcome::Full,
                }
            }
        };
        if spawn {
            self.drain_spawns.fetch_add(1, Ordering::Relaxed);
            let queue = std::sync::Arc::clone(self);
            tokio::spawn(async move { queue.drain(sink, peer, notify).await });
        } else {
            notify.notify_one();
        }
        ForwardOutcome::Queued
    }

    /// This answers whether an item of `bytes` for `peer` would be accepted right
    /// now; the pre-registration gate of a transit build checks this together with
    /// the isolated transit dial queue before the tunnel is registered.
    fn can_accept(&self, peer: &[u8; 32], bytes: usize) -> bool {
        self.shard(peer)
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .can_accept(peer, bytes, &self.counters)
    }

    /// Hands this hop's queue to its transport one item at a time, then waits
    /// briefly in bounded idle keep-alive (`idle_keepalive`, capped at
    /// `max_idle_drains` router-wide), so active transit hops avoid repeated task
    /// spawns.
    async fn drain(
        self: std::sync::Arc<Self>,
        sink: std::sync::Arc<ForwardSink>,
        peer: [u8; 32],
        notify: Arc<tokio::sync::Notify>,
    ) {
        // The guard clears the drain flag if this task is cancelled, as during
        // runtime shutdown or through a dropped future, or if it panics, and
        // restarts the drain when items were left behind; otherwise a hop would
        // stay queued for ever with nobody to hand it. Normal retirement disarms
        // the guard under the same shard lock that removes `draining`, so a
        // retiring task can never interfere with a successor spawned right after
        // `drop(g)`.
        let mut flag = DrainFlag {
            queue: std::sync::Arc::clone(&self),
            sink: std::sync::Arc::clone(&sink),
            peer,
            notify: Arc::clone(&notify),
            disarmed: false,
        };
        let shard = self.shard(&peer);
        enum DrainStep {
            Item(ForwardItem),
            Continue,
            Park,
            Exit,
        }
        loop {
            let notified = notify.notified();
            tokio::pin!(notified);
            let step = {
                let mut g = shard.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(item) = g.pop_keep_draining(&peer, now_ms(), &self.counters) {
                    // Endpoint deliveries address remote tunnel IDs, and relays
                    // travel under their own hop state; only participant and
                    // gateway cells are tied to our incarnation.
                    if item.role != ForwardRole::Endpoint
                        && item.role != ForwardRole::BuildRelay
                        && !sink.transit.same_incarnation(item.tunnel_id, item.generation)
                    {
                        // The tunnel was rotated, so the layered cell belongs to an
                        // ID that now names a different tunnel.
                        g.count_stale();
                        DrainStep::Continue
                    } else {
                        DrainStep::Item(item)
                    }
                } else {
                    // The queue for `peer` is empty: park in idle keep-alive if the router-wide idle budget allows, otherwise retire under this same lock so that no concurrent push is stranded.
                    let can_park = !self.idle_keepalive.is_zero()
                        && self
                            .idle_drains
                            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                                (n < self.max_idle_drains).then_some(n + 1)
                            })
                            .is_ok();
                    if !can_park {
                        g.draining.remove(&peer);
                        flag.disarmed = true;
                        DrainStep::Exit
                    } else {
                        // The waiter is registered while the shard lock is held, so any subsequent `enqueue` calling `notify.notify_one()` is guaranteed to wake us.
                        notified.as_mut().enable();
                        DrainStep::Park
                    }
                }
            };
            let item = match step {
                DrainStep::Item(item) => item,
                DrainStep::Continue => continue,
                DrainStep::Exit => return,
                DrainStep::Park => {
                    let _idle_guard = IdleDrainGuard(&self.idle_drains);
                    let woke = tokio::time::timeout(self.idle_keepalive, &mut notified)
                        .await
                        .is_ok();
                    drop(_idle_guard);
                    if woke {
                        continue;
                    }
                    // The keep-alive expired: re-check under the shard lock before clearing `draining` and disarming `flag`, so an item pushed on the timeout boundary is never stranded and a successor is never doubled.
                    let mut g = shard.lock().unwrap_or_else(|e| e.into_inner());
                    if g.peer_has_items(&peer) {
                        continue;
                    }
                    g.draining.remove(&peer);
                    flag.disarmed = true;
                    return;
                }
            };
            // One unified deadline is enforced across queueing, transport hand-off,
            // and any transit dial queue fallback (/), never extending the I2NP
            // `exp` or the local 2000 ms budget.
            let now = now_ms();
            let mono_remaining = std::time::Duration::from_millis(FORWARD_HOLD_MAX_MS)
                .saturating_sub(item.enqueued.elapsed());
            let wall_remaining =
                std::time::Duration::from_millis(item.deadline_ms.saturating_sub(now));
            let remaining = mono_remaining.min(wall_remaining);
            if remaining.is_zero() {
                sink.send_failed.fetch_add(1, Ordering::Relaxed);
                let mut g = shard.lock().unwrap_or_else(|e| e.into_inner());
                g.dropped_expired += 1;
                drop(g);
                self.counters.diag.record_expired(&item, true);
                note_forward_drop();
                continue;
            }
            let effective_deadline_ms =
                now.saturating_add(remaining.as_millis() as u64).min(item.deadline_ms);
            // Only endpoint deliveries and relayed builds may enter the isolated
            // transit dial queue when the session is missing.
            let allow_transit_dial =
                item.role == ForwardRole::Endpoint || item.role == ForwardRole::BuildRelay;
            // A single `sessions_read()` lookup combines the backlog check, the
            // session existence check, and the transport hand-off.
            let mut rollback = item.rollback;
            let outcome = match tokio::time::timeout(
                remaining,
                sink.ctx.send_i2np_owned_if_not_backlogged(
                    &item.peer,
                    item.msg,
                    SendClass::Transit,
                ),
            )
            .await
            {
                Ok(Ok(())) => {
                    if let Some(rb) = rollback.as_mut() {
                        rb.disarm();
                    }
                    DialOutcome::Sent
                }
                Ok(Err(crate::context::TransitSendError::Backlogged(_, cause, kind))) => {
                    sink.send_failed.fetch_add(1, Ordering::Relaxed);
                    let mut g = shard.lock().unwrap_or_else(|e| e.into_inner());
                    g.count_backlogged(cause, kind);
                    drop(g);
                    drop(rollback);
                    continue;
                }
                Ok(Err(crate::context::TransitSendError::NoSession(msg))) => {
                    // OBEP next-hop NetDB resolution runs only when no live session
                    // exists.
                    if item.role == ForwardRole::Endpoint {
                        if let Some(netdb) = sink.netdb.get() {
                            if !netdb.contains_router(&item.peer).await {
                                note_obep_router_miss(
                                    &sink.ctx,
                                    netdb,
                                    &sink.obep,
                                    item.peer,
                                    "endpoint",
                                )
                                .await;
                                sink.send_failed.fetch_add(1, Ordering::Relaxed);
                                self.counters
                                    .outcomes
                                    .refused_send
                                    .fetch_add(1, Ordering::Relaxed);
                                self.counters
                                    .diag
                                    .record_refused_send(RefusedSendCause::ObepNetdbMiss);
                                note_forward_drop();
                                drop(rollback);
                                continue;
                            }
                        }
                    }
                    if allow_transit_dial {
                        self.handle_transit_dial_fallback(
                            &sink,
                            item.peer,
                            msg,
                            effective_deadline_ms,
                            rollback.take(),
                        )
                        .await
                    } else {
                        // A live Participant/Gateway hop lost its session (e.g. remote TCP
                        // reset): drop this cell cleanly (preserving `NoSessionTransit`
                        // semantics) and fire a single coalesced `Warmup`-class re-dial so
                        // subsequent cells of the 10-minute tunnel heal without contending
                        // with `Local`/`BuildRelay` dials (and without tripping the
                        // pending-buffer deadline check required by `DialClass::Transit`).
                        if sink.netdb.get().is_some()
                            && !sink.ctx.is_transit_dial_backed_off(&item.peer)
                            && !sink.ctx.profiles().is_unreachable(&item.peer).await
                        {
                            sink.ctx.request_connect_class(
                                &item.peer,
                                crate::context::DialClass::Warmup,
                            );
                        }
                        sink.send_failed.fetch_add(1, Ordering::Relaxed);
                        self.counters
                            .diag
                            .record_refused_send(RefusedSendCause::NoSessionTransit);
                        DialOutcome::Refused
                    }
                }
                Ok(Err(crate::context::TransitSendError::Failed(msg, _e))) => {
                    if allow_transit_dial {
                        self.handle_transit_dial_fallback(
                            &sink,
                            item.peer,
                            msg,
                            effective_deadline_ms,
                            rollback.take(),
                        )
                        .await
                    } else {
                        sink.send_failed.fetch_add(1, Ordering::Relaxed);
                        self.counters
                            .diag
                            .record_refused_send(RefusedSendCause::TransportErr);
                        DialOutcome::Refused
                    }
                }
                Err(_) => {
                    sink.send_failed.fetch_add(1, Ordering::Relaxed);
                    self.counters
                        .diag
                        .record_refused_send(RefusedSendCause::Timeout);
                    DialOutcome::Refused
                }
            };
            if let Some(_g) =
                i2p_metrics::diag::DiagWriteGuard::try_enter(i2p_metrics::DiagGroup::Transit)
            {
                i2p_metrics::METRICS
                    .forward_hold
                    .note_us(item.enqueued.elapsed().as_micros() as u64);
            }
            // One `fetch_add` is made per outcome, keeping dial-queued deliveries
            // distinct from cells actually handed to a transport.
            match outcome {
                DialOutcome::Sent => {
                    self.counters
                        .outcomes
                        .forwarded
                        .fetch_add(1, Ordering::Relaxed);
                }
                DialOutcome::Queued => {
                    self.counters
                        .outcomes
                        .dial_queued
                        .fetch_add(1, Ordering::Relaxed);
                }
                DialOutcome::Refused => {
                    self.counters
                        .outcomes
                        .refused_send
                        .fetch_add(1, Ordering::Relaxed);
                    note_forward_drop();
                }
            }
        }
    }

    async fn handle_transit_dial_fallback(
        &self,
        sink: &ForwardSink,
        peer: [u8; 32],
        mut msg: I2npOutbound,
        effective_deadline_ms: u64,
        mut rollback: Option<crate::context::TransitRollback>,
    ) -> DialOutcome {
        // Count every transit message needing a session *before* backoff/unreachable
        // filtering so A/B delivery fractions share one common denominator.
        sink.ctx.note_transit_dial_demand();

        let soft_backed_off = sink.ctx.is_transit_dial_backed_off(&peer);
        let unreachable = if soft_backed_off {
            false
        } else {
            sink.ctx.profiles().is_unreachable(&peer).await
        };
        if soft_backed_off || unreachable {
            let now = now_ms();
            if now >= effective_deadline_ms {
                sink.send_failed.fetch_add(1, Ordering::Relaxed);
                self.counters
                    .diag
                    .record_refused_send(RefusedSendCause::ExpiredBeforeQueue);
                return DialOutcome::Refused;
            }
            let refuse_cause = if soft_backed_off {
                RefusedSendCause::DialBackoff
            } else {
                RefusedSendCause::PeerUnreachable
            };
            // A session may have appeared while awaiting the profile lock;
            // re-check the live route before refusing.
            if sink.ctx.has_session(&peer).await {
                let rem = std::time::Duration::from_millis(effective_deadline_ms - now);
                match tokio::time::timeout(
                    rem,
                    sink.ctx
                        .send_i2np_owned_if_not_backlogged(&peer, msg, SendClass::Transit),
                )
                .await
                {
                    Ok(Ok(())) => {
                        if let Some(rb) = rollback.as_mut() {
                            rb.disarm();
                        }
                        return DialOutcome::Sent;
                    }
                    Ok(Err(crate::context::TransitSendError::NoSession(returned)))
                    | Ok(Err(crate::context::TransitSendError::Failed(returned, _))) => {
                        msg = returned;
                    }
                    Ok(Err(crate::context::TransitSendError::Backlogged(..))) => {
                        sink.send_failed.fetch_add(1, Ordering::Relaxed);
                        self.counters.diag.record_refused_send(refuse_cause);
                        return DialOutcome::Refused;
                    }
                    Err(_) => {
                        sink.send_failed.fetch_add(1, Ordering::Relaxed);
                        self.counters
                            .diag
                            .record_refused_send(RefusedSendCause::Timeout);
                        return DialOutcome::Refused;
                    }
                }
            }
            drop(msg);
            sink.send_failed.fetch_add(1, Ordering::Relaxed);
            self.counters.diag.record_refused_send(refuse_cause);
            return DialOutcome::Refused;
        }

        match sink.ctx.queue_transit_i2np_with_deadline_and_rollback(
            peer,
            msg,
            effective_deadline_ms,
            rollback.take(),
        ) {
            crate::context::TransitQueueInsert::Queued => {
                // Closes the TOCTOU window between NoSession, register_session, and queue:
                // if a session appeared in between, drain immediately; otherwise request a dial.
                if !sink.ctx.flush_transit_pending_if_session_ready(&peer).await {
                    sink.ctx
                        .request_connect_class(&peer, crate::context::DialClass::Transit);
                }
                sink.dial_queued.fetch_add(1, Ordering::Relaxed);
                DialOutcome::Queued
            }
            crate::context::TransitQueueInsert::RefusedExpired => {
                sink.send_failed.fetch_add(1, Ordering::Relaxed);
                self.counters
                    .diag
                    .record_refused_send(RefusedSendCause::ExpiredBeforeQueue);
                DialOutcome::Refused
            }
            crate::context::TransitQueueInsert::RefusedPerPeerCap => {
                sink.send_failed.fetch_add(1, Ordering::Relaxed);
                self.counters
                    .diag
                    .record_refused_send(RefusedSendCause::DialQueueFull);
                DialOutcome::Refused
            }
        }
    }

    fn snapshot(&self) -> ForwardQueueSnapshot {
        let mut snap = ForwardQueueSnapshot::default();
        for shard in &self.shards {
            let s = shard.lock().unwrap_or_else(|e| e.into_inner()).snapshot();
            snap.peers += s.peers;
            snap.oldest_age_ms = snap.oldest_age_ms.max(s.oldest_age_ms);
            snap.enqueued += s.enqueued;
            snap.refused_full += s.refused_full;
            snap.refused_full_peer += s.refused_full_peer;
            snap.refused_full_total += s.refused_full_total;
            snap.refused_full_bytes += s.refused_full_bytes;
            snap.dropped_expired += s.dropped_expired;
            snap.dropped_stale += s.dropped_stale;
            snap.dropped_backlogged += s.dropped_backlogged;
            snap.dropped_backlogged_channel += s.dropped_backlogged_channel;
            snap.dropped_backlogged_probe += s.dropped_backlogged_probe;
            snap.dropped_backlogged_ntcp2_in += s.dropped_backlogged_ntcp2_in;
            snap.dropped_backlogged_ntcp2_out += s.dropped_backlogged_ntcp2_out;
            snap.dropped_backlogged_ssu2 += s.dropped_backlogged_ssu2;
        }
        snap.items = self.counters.items();
        snap.bytes = self.counters.bytes();
        snap.max_items = self.counters.peaks.max_items.load(Ordering::Relaxed);
        snap.max_bytes = self.counters.peaks.max_bytes.load(Ordering::Relaxed);
        snap.forwarded = self.counters.outcomes.forwarded.load(Ordering::Relaxed);
        snap.dial_queued = self.counters.outcomes.dial_queued.load(Ordering::Relaxed);
        snap.refused_send = self.counters.outcomes.refused_send.load(Ordering::Relaxed);
        snap
    }

    /// The `(items, bytes)` waiting, read without taking any shard lock, which is
    /// the congestion probe's view of queue pressure.
    fn occupancy(&self) -> (usize, usize) {
        (self.counters.items(), self.counters.bytes())
    }
}

/// This guard clears a hop's drain flag when its drain task ends without emptying the queue, and it starts a new task when items have been left behind.
#[cfg(feature = "spec-tunnels")]
struct DrainFlag {
    queue: std::sync::Arc<ForwardQueue>,
    sink: std::sync::Arc<ForwardSink>,
    peer: [u8; 32],
    notify: Arc<tokio::sync::Notify>,
    /// This flag is set under the shard lock on normal retirement so that `Drop`
    /// becomes a no-op and can never race a successor spawned after `drop(g)`.
    disarmed: bool,
}

#[cfg(feature = "spec-tunnels")]
impl Drop for DrainFlag {
    fn drop(&mut self) {
        if self.disarmed {
            return;
        }
        let restart = {
            let mut g = self
                .queue
                .shard(&self.peer)
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            // Only acts if this guard still owns the `draining` entry, identified by an identity match on `Arc<Notify>`, so a successor task is never disturbed.
            let owns = g
                .draining
                .get(&self.peer)
                .is_some_and(|cur| Arc::ptr_eq(cur, &self.notify));
            if !owns {
                None
            } else if g.peer_has_items(&self.peer) {
                Some(Arc::clone(&self.notify))
            } else {
                g.draining.remove(&self.peer);
                None
            }
        };
        if let Some(notify) = restart {
            self.queue.drain_spawns.fetch_add(1, Ordering::Relaxed);
            let queue = std::sync::Arc::clone(&self.queue);
            let sink = std::sync::Arc::clone(&self.sink);
            let peer = self.peer;
            tokio::spawn(async move { queue.drain(sink, peer, notify).await });
        }
    }
}

/// This is a duplicate `TunnelData` IV filter in 32 shards, keyed by a salted mix of the whole IV.
///
/// Each shard is a two-generation Bloom filter with 10-minute generations of
/// `IV_REPLAY_BUCKET_BITS` bits per generation: a repeat is remembered for the
/// tunnel lifetime instead of being evicted after roughly 1 s of traffic, and the
/// per-shard rate keeps false positives low.
///
/// The shard choice is keyed by a random per-instance secret; the old open
/// `iv[0] & 31` let a peer aim every cell at one shard and saturate its Bloom
/// filter with 1/32 of the traffic needed for the whole filter.
pub struct ShardedIvReplay {
    shards: [std::sync::Mutex<crate::replay::IvReplayWindow>; TRANSIT_SHARDS],
    /// The random per-instance shard salt, without which the shard would be computable from the IV the peer chose.
    shard_secret: u64,
}

impl Default for ShardedIvReplay {
    fn default() -> Self {
        use rand::Rng;
        Self {
            shards: std::array::from_fn(|_| {
                std::sync::Mutex::new(crate::replay::IvReplayWindow::new())
            }),
            shard_secret: rand::rng().next_u64(),
        }
    }
}

impl ShardedIvReplay {
    /// The shard of `iv`: all 16 IV bytes are mixed with the per-instance secret, and the high bits of a multiplicative mix, shaped like [`transit_shard_index`], pick one of the 32 shards.
    fn shard_index(&self, iv: &[u8; 16]) -> usize {
        let mut lo = [0u8; 8];
        lo.copy_from_slice(&iv[..8]);
        let mut hi = [0u8; 8];
        hi.copy_from_slice(&iv[8..]);
        let mixed = u64::from_le_bytes(lo)
            ^ u64::from_le_bytes(hi).rotate_left(19)
            ^ self.shard_secret;
        (mixed.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 59) as usize
    }

    /// Returns `(first sighting, entries remembered by that shard)`, where the first value is `false` when the cell is a replay inside the window.
    pub fn first_seen(&self, iv: [u8; 16], now_ms: u64) -> (bool, usize) {
        let mut window = self.shards[self.shard_index(&iv)]
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let first = window.first_seen(iv, now_ms);
        (first, window.len())
    }
}

#[derive(Default)]
pub struct TunnelManagerInner {
    pub pending: HashMap<u32, OutboundTunnel>, // The map is keyed by the msg_id of the build request.
    /// This counts the transit build records we accepted as a hop of someone else's tunnel, for diagnostics.
    pub transit_builds_accepted: u64,
    /// The number of transit builds refused because the next hop's RouterInfo was missing.
    pub transit_builds_no_hop: u64,
    /// The number of transit builds refused because the reply route's RouterInfo was missing.
    pub transit_builds_no_reply: u64,
    pub active: HashMap<u32, OutboundTunnel>,  // The map is keyed by tunnel id, reusing msg_id for now.
    /// This maps pending inbound builds by the reply message ID, so a returning reply can find the expectation it answers.
    #[cfg(feature = "spec-tunnels")]
    pub pending_inbound: HashMap<u32, PendingInbound>,
    /// This is an O(1) phony-hint index mapping `phony[48..64]` to build IDs for
    /// pending long inbound builds.
    #[cfg(feature = "spec-tunnels")]
    pending_inbound_phony_long: HashMap<[u8; 16], Vec<u32>>,
    /// This is an O(1) phony-hint index mapping `phony[48..64]` to build IDs for
    /// pending short inbound builds.
    #[cfg(feature = "spec-tunnels")]
    pending_inbound_phony_short: HashMap<[u8; 16], Vec<u32>>,
    /// These are pending long inbound builds without a phony record, kept as a legacy and test fallback.
    #[cfg(feature = "spec-tunnels")]
    pending_inbound_no_phony_long: Vec<u32>,
    /// These are pending short inbound builds without a phony record, kept as a legacy and test fallback.
    #[cfg(feature = "spec-tunnels")]
    pending_inbound_no_phony_short: Vec<u32>,
    /// This is the shared lock-free count of pending long inbound builds.
    #[cfg(feature = "spec-tunnels")]
    pending_inbound_long_count: Arc<AtomicUsize>,
    /// This is the shared lock-free count of pending short inbound builds.
    #[cfg(feature = "spec-tunnels")]
    pending_inbound_short_count: Arc<AtomicUsize>,
    /// This maps established inbound tunnels by our own receive, or endpoint, tunnel ID.
    #[cfg(feature = "spec-tunnels")]
    pub inbound: HashMap<u32, InboundTunnelState>,
    /// This is the hot data-plane inbound endpoint table shared with
    /// `TunnelManager` and kept in sync by `install_inbound` and `remove_inbound`.
    #[cfg(feature = "spec-tunnels")]
    inbound_rt: Arc<std::sync::RwLock<HashMap<u32, Arc<InboundRuntime>>>>,
    /// This is the isolated fragment memory budget shared across our own inbound endpoints.
    #[cfg(feature = "spec-tunnels")]
    inbound_fragment_budget: InboundFragmentBudget,
    /// This is the hot data-plane outbound tunnel table shared with `TunnelManager`
    /// and kept in sync by `install_outbound` and `remove_outbound`.
    outbound_rt: Arc<std::sync::RwLock<HashMap<u32, Arc<OutboundRuntime>>>>,
    /// This holds destination pools whose owning destination was removed or rotated; `prune_expired` stops exempting their newest inbound endpoint so stale endpoints from retired pools do not linger indefinitely.
    #[cfg(feature = "spec-tunnels")]
    pub retired_pools: HashSet<PoolId>,
    /// This maps build ID to endpoint receive ID for established inbound tunnels.
    #[cfg(feature = "spec-tunnels")]
    pub inbound_by_build: HashMap<u32, u32>,
    /// The ID of the local zero-hop inbound tunnel, which provides an always-available reply path so outbound builds can be replied into a tunnel instead of using a raw direct message.
    #[cfg(feature = "spec-tunnels")]
    pub zero_hop_inbound: Option<u32>,
    /// The monotonic timestamp in milliseconds when `zero_hop_inbound` was
    /// allocated, so it rotates periodically while idle instead of staying fixed
    /// for the whole router uptime (/).
    pub zero_hop_inbound_created_mono_ms: u64,
    /// This is the optional Proposal 168 minimum bandwidth `m` in KBps requested for each pending build, indexed by build ID and checked against each hop's reply `b`.
    #[cfg(feature = "spec-tunnels")]
    pub requested_min_bw_kbps: HashMap<u32, u32>,
    /// This is the minimum Proposal 168 available bandwidth `b` in KBps reported across the hops of each established tunnel, indexed by build ID.
    #[cfg(feature = "spec-tunnels")]
    pub allocated_bw_kbps: HashMap<u32, u32>,
    /// This holds test-sampled quality per established tunnel: the EWMA, the
    /// partner-scrubbed best sample, the confirmation time, and the streaming-loss
    /// strikes; it drives the relative `Tier A/B/C` selection and the inbound lease
    /// filter.
    #[cfg(feature = "spec-tunnels")]
    pub quality: HashMap<u32, TunnelQuality>,
    /// This holds recently tested `(outbound, inbound)` combinations, newest last
    /// and capped at 128, so the next cycle prefers an untried partner combination.
    #[cfg(feature = "spec-tunnels")]
    pub tested_pairs: std::collections::VecDeque<(u32, u32)>,
    /// This is a round-robin cursor per pool for outbound selection, with `None` keying the "any pool" case.
    ///
    /// The previous rule picked a random start inside the **lower half of the IDs sorted numerically**; build IDs are random (`next_message_id`), so that was an arbitrary but *fixed* half of the pool, and the other half carried no traffic for its whole ten-minute life. A cursor walks every tunnel in turn, which keeps the pool honest and gives each tunnel its season.
    pub out_rr: HashMap<Option<PoolId>, u64>,
    /// This is the single most recently failed outbound tunnel per pool (Proposal 171), excluded alongside the current session tunnel during uniform-random `SWITCH_OUTBOUND_TUNNEL` selection.
    #[cfg(feature = "spec-tunnels")]
    pub last_failed_outbound: HashMap<PoolId, u32>,
    /// This counts tunnel builds initiated, treating abandoned builds as failures; this is the numerator and denominator of the tunnel creation success rate.
    pub builds_started: u64,
    /// This counts tunnel builds that completed and were promoted to active or inbound.
    pub builds_succeeded: u64,
    /// This is the outbound subset of [`Self::builds_succeeded`]; the remainder
    /// were inbound, and the resource report needs both because the pool-depth
    /// question concerns one direction only.
    pub builds_ok_out: u64,
    /// This counts outbound tunnels removed because they reached `DEFAULT_ACTIVE_TUNNEL_MAX_AGE_MS` in normal rotation.
    pub out_expired: u64,
    /// This counts outbound tunnels removed after repeated failed tunnel tests against `TEST_FAILURES_TO_FAIL` distinct partners.
    pub out_test_failed: u64,
    /// This counts outbound tunnels marked suspect by consecutive data-plane hand-off failures (`SEND_FAILURES_TO_SUSPECT`), which leave the pool's usable set without being removed by a test.
    pub out_send_suspect: u64,
    /// This counts inbound tunnels removed by the age rule.
    pub in_expired: u64,
    /// This counts inbound tunnels removed by the "dead inbound" rule, meaning they never delivered a message and had already failed a test.
    pub in_dead: u64,
    /// This is the number of inbound tunnels removed after repeated failed tunnel tests.
    pub in_test_failed: u64,
    /// This counts outbound builds refused because the pool had no live inbound
    /// tunnel to carry the build reply (`reply_hop`); this is the coupling that can
    /// starve outbound depth while `tunnels_in`, dominated by the router pool,
    /// still looks healthy.
    pub build_skipped_no_reply: u64,
    /// This counts outbound builds that borrowed the exploratory pool's inbound
    /// tunnel as their reply hop because their own pool had none (the build
    /// requestor fallback).
    pub build_reply_borrowed: u64,
    /// This counts inbound builds whose request was carried by an outbound tunnel
    /// instead of the router's own transport session.
    pub builds_wrapped: u64,
    /// This counts inbound builds refused because no outbound tunnel could carry
    /// the request anonymously.
    pub builds_no_wrapper: u64,
    /// This maps tunnel tests in flight by test message ID to the test's entry.
    #[cfg(feature = "spec-tunnels")]
    pub tests: HashMap<u32, TunnelTestEntry>,
    /// This is the number of consecutive failed tests per tunnel, keyed by build ID.
    #[cfg(feature = "spec-tunnels")]
    pub test_failures: HashMap<u32, u32>,
    /// This tracks partner build IDs that have already failed a test with a tunnel, mapped by tunnel; a tunnel is failed only when it fails with at least [`TunnelManager::TEST_FAILURES_TO_FAIL`] **different** partners, because one dead peer used to fail both legs of every pair it appeared in, killing healthy outbound tunnels and leaving client pools with `out=0/10` (live122 post-mortem: 1 170 removals, 24 per 10 min).
    #[cfg(feature = "spec-tunnels")]
    pub test_fail_partners: HashMap<u32, std::collections::HashSet<u32>>,
    /// These are one-time tag-garlic keys for short-build replies, with each `RGarlicKeyAndTag` pointing to an entry bound to the reply pool and build attempt.
    #[cfg(feature = "spec-tunnels")]
    pub short_reply_keys: HashMap<[u8; 8], ShortReplyKeyEntry>,
    /// These are aggregate outbound short-build counters per reply path kind, so each route can be compared in quiet summary.
    pub short_reply_stats: [ReplyPathStats; 3],
    /// `TunnelData` cells whose tunnel ID matched neither an inbound endpoint nor a transit tunnel, kept for diagnostics: a published lease that the far end targets but we cannot route is silently dropped, as the protocol allows.
    pub unknown_inbound_data: u64,
    /// `TunnelGateway` messages for an ID of which we are not the gateway, dropped
    /// instead of dispatching their contents locally.
    pub unknown_tunnel_gateway: u64,
    /// This records tunnel IDs recently advertised as a **reply tunnel** to a floodfill, stored newest last as `(gateway tunnel ID as advertised, endpoint tunnel ID the answer arrives with, ms)`.
    ///
    /// The lease names the *gateway* ID, but the answer reaches us as `TunnelData`
    /// for our *endpoint* ID, so both are kept. When a cell arrives for an ID we do
    /// not own, comparing it against this ring tells the two possible defects
    /// apart: a match means the responder addressed the reply correctly but our
    /// local state lost the tunnel, as in a build or install race; no match at all
    /// means nobody answers through our reply tunnel and the fault is on the
    /// responder's side.
    pub reply_lease_ids: std::collections::VecDeque<(u32, u32, u64)>,
    /// This is the number of unknown-inbound cells whose ID matched an advertised reply tunnel, a count that points to local loss rather than a confused responder.
    pub unknown_reply_lease_hits: u64,
    /// These are build cohorts by `[direction][format]`, because the historical
    /// totals could not tell an outbound failure from a long-format one.
    pub build_cohorts: [[i2p_metrics::BuildCohort; 2]; 2],
    /// This counts replies matched to a pending build by its message ID, the direct and expected road home.
    pub build_match_by_id: u64,
    /// This counts replies matched by AEAD-record scanning of a same-format candidate, the fallback when message IDs do not line up.
    pub build_match_by_aead: u64,
    /// This maps reserved build attempts by message ID: the lifecycle stage
    /// (`Reserved`, `Queued`, or `HandedToTransport`) together with the token that
    /// scopes a rollback to its own reservation.
    pub builds_in_flight: HashMap<u32, BuildAttempt>,
    /// These are the lifecycle counters of build attempts.
    pub build_lifecycle: BuildLifecycle,
}

/// These helpers govern the row lifecycle of the established-tunnel tables.
///
/// Every install and every removal goes through these helpers, so a build ID and the auxiliary state keyed by it (`quality`, `test_failures`, `test_fail_partners`) can never outlive each other in one direction while being forgotten in the other. Installs also clear leftovers of a previous row with the same ID, and removals drop the whole group.
impl TunnelManagerInner {
    /// Inserts a pending inbound build and keeps the lock-free format counters and
    /// O(1) phony-hint indexes synchronized.
    #[cfg(feature = "spec-tunnels")]
    fn insert_pending_inbound(&mut self, msg_id: u32, entry: PendingInbound) {
        if self.pending_inbound.contains_key(&msg_id) {
            let _ = self.remove_pending_inbound(msg_id);
        }
        let is_short = entry.short_keys.is_some();
        if let Some(pc) = entry.phony_check {
            let idx = if is_short {
                &mut self.pending_inbound_phony_short
            } else {
                &mut self.pending_inbound_phony_long
            };
            idx.entry(pc.hint).or_default().push(msg_id);
        } else if is_short {
            self.pending_inbound_no_phony_short.push(msg_id);
        } else {
            self.pending_inbound_no_phony_long.push(msg_id);
        }
        if is_short {
            self.pending_inbound_short_count
                .fetch_add(1, Ordering::Release);
        } else {
            self.pending_inbound_long_count
                .fetch_add(1, Ordering::Release);
        }
        self.pending_inbound.insert(msg_id, entry);
    }

    /// Removes a pending inbound build and cleans up its lock-free counter and
    /// phony-hint index.
    #[cfg(feature = "spec-tunnels")]
    fn remove_pending_inbound(&mut self, msg_id: u32) -> Option<PendingInbound> {
        let entry = self.pending_inbound.remove(&msg_id)?;
        let is_short = entry.short_keys.is_some();
        if let Some(pc) = entry.phony_check {
            let idx = if is_short {
                &mut self.pending_inbound_phony_short
            } else {
                &mut self.pending_inbound_phony_long
            };
            if let Some(ids) = idx.get_mut(&pc.hint) {
                ids.retain(|&id| id != msg_id);
                if ids.is_empty() {
                    idx.remove(&pc.hint);
                }
            }
        } else if is_short {
            self.pending_inbound_no_phony_short
                .retain(|&id| id != msg_id);
        } else {
            self.pending_inbound_no_phony_long
                .retain(|&id| id != msg_id);
        }
        if is_short {
            let _ = self.pending_inbound_short_count.try_update(
                Ordering::Release,
                Ordering::Relaxed,
                |v| Some(v.saturating_sub(1)),
            );
        } else {
            let _ = self.pending_inbound_long_count.try_update(
                Ordering::Release,
                Ordering::Relaxed,
                |v| Some(v.saturating_sub(1)),
            );
        }
        Some(entry)
    }

    /// The live outbound row that `row` names, if it is still installed.
    fn outbound_tunnel(&self, row: TunnelRow) -> Option<&OutboundTunnel> {
        self.active
            .get(&row.build)
            .filter(|t| t.generation == row.generation)
    }

    /// The live inbound row that `row` names, if it is still installed.
    #[cfg(feature = "spec-tunnels")]
    fn inbound_tunnel(&self, row: TunnelRow) -> Option<&InboundTunnelState> {
        self.inbound_by_build
            .get(&row.build)
            .and_then(|tid| self.inbound.get(tid))
            .filter(|t| t.generation == row.generation)
    }

    /// This answers whether `row` is still the live tunnel it names; a result measured on a row that has since been rotated out, or on a successor that reused the build ID, fails this check and must be dropped.
    fn row_is_live(&self, row: TunnelRow) -> bool {
        if self.outbound_tunnel(row).is_some() {
            return true;
        }
        #[cfg(feature = "spec-tunnels")]
        {
            self.inbound_tunnel(row).is_some()
        }
        #[cfg(not(feature = "spec-tunnels"))]
        {
            false
        }
    }

    /// Drops every auxiliary row keyed by `build`: sampled quality, test failures, and the tested partner set.
    fn forget_tunnel_state(&mut self, build: u32) {
        #[cfg(feature = "spec-tunnels")]
        {
            self.test_failures.remove(&build);
            self.test_fail_partners.remove(&build);
            self.quality.remove(&build);
            self.requested_min_bw_kbps.remove(&build);
            self.allocated_bw_kbps.remove(&build);
        }
        #[cfg(not(feature = "spec-tunnels"))]
        {
            let _ = build;
        }
    }

    /// Installs an established outbound row into the live tables.
    fn install_outbound(&mut self, t: OutboundTunnel) {
        self.forget_tunnel_state(t.id);
        #[cfg(feature = "spec-tunnels")]
        let gateway_tunnel_id = t.hop_meta.first().map(|h| h.tunnel_id).unwrap_or(t.id);
        #[cfg(not(feature = "spec-tunnels"))]
        let gateway_tunnel_id = t.id;
        let rt = Arc::new(OutboundRuntime {
            build_id: t.id,
            pool: t.pool,
            generation: t.generation,
            gateway_tunnel_id,
            #[cfg(feature = "spec-tunnels")]
            layer_keys: Arc::clone(&t.layer_keys),
            sent_msgs: AtomicU64::new(t.sent_msgs),
            send_failed: AtomicU64::new(t.send_failed),
            closed: AtomicBool::new(false),
        });
        if let Some(prev) = self
            .outbound_rt
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(t.id, rt)
        {
            prev.closed.store(true, Ordering::Release);
        }
        self.active.insert(t.id, t);
    }

    /// Installs an established inbound row, mapping the build ID to the endpoint tunnel ID.
    #[cfg(feature = "spec-tunnels")]
    fn install_inbound(&mut self, t: InboundTunnelState) {
        self.forget_tunnel_state(t.build_id);
        self.retired_pools.remove(&t.pool);
        let rt = Arc::new(InboundRuntime {
            build_id: t.build_id,
            pool: t.pool,
            last_hop_peer: t.hops.last().map(|h| h.peer_key),
            layer_keys: Arc::clone(&t.layer_keys),
            received_bytes: AtomicU64::new(t.received_bytes),
            received_msgs: AtomicU64::new(t.received_msgs),
            delivered_msgs: AtomicU64::new(t.delivered_msgs),
            last_ok_ms: AtomicU64::new(0),
            closed: AtomicBool::new(false),
            assembler: StdMutex::new(
                i2p_crypto::tunnel_crypto::FragmentAssembler::with_budget_and_cap(
                    Arc::clone(&self.inbound_fragment_budget.0),
                    i2p_crypto::tunnel_crypto::MAX_INCOMPLETE_MESSAGES,
                ),
            ),
        });
        if let Some(prev) = self
            .inbound_rt
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(t.endpoint_tunnel_id, rt)
        {
            prev.closed.store(true, Ordering::Release);
            *prev.assembler.lock().unwrap_or_else(|e| e.into_inner()) =
                i2p_crypto::tunnel_crypto::FragmentAssembler::new();
        }
        self.inbound_by_build.insert(t.build_id, t.endpoint_tunnel_id);
        self.inbound.insert(t.endpoint_tunnel_id, t);
    }

    /// Removes one outbound row together with its auxiliary state.
    fn remove_outbound(&mut self, build: u32) -> Option<OutboundTunnel> {
        if let Some(rt) = self
            .outbound_rt
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&build)
        {
            rt.closed.store(true, Ordering::Release);
        }
        let t = self.active.remove(&build)?;
        self.forget_tunnel_state(build);
        Some(t)
    }

    /// Removes one inbound row by our endpoint tunnel ID, together with its build-ID mapping and auxiliary state.
    #[cfg(feature = "spec-tunnels")]
    fn remove_inbound(&mut self, tunnel_id: u32) -> Option<InboundTunnelState> {
        if let Some(rt) = self
            .inbound_rt
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&tunnel_id)
        {
            rt.closed.store(true, Ordering::Release);
            // Drops the budgeted assembler immediately so its accounted bytes return to `inbound_fragment_budget` even if a reader still holds an `Arc<InboundRuntime>` clone for an in-flight cell.
            *rt.assembler.lock().unwrap_or_else(|e| e.into_inner()) =
                i2p_crypto::tunnel_crypto::FragmentAssembler::new();
        }
        let t = self.inbound.remove(&tunnel_id)?;
        self.inbound_by_build.remove(&t.build_id);
        self.forget_tunnel_state(t.build_id);
        Some(t)
    }

    /// This returns live `(received_bytes, received_msgs, delivered_msgs)` counts for an inbound endpoint, read from `inbound_rt` without a lock.
    #[cfg(feature = "spec-tunnels")]
    fn inbound_live_counts(&self, tunnel_id: u32, fallback: &InboundTunnelState) -> (u64, u64, u64) {
        if let Some(rt) = self
            .inbound_rt
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&tunnel_id)
        {
            (
                rt.received_bytes.load(Ordering::Relaxed),
                rt.received_msgs.load(Ordering::Relaxed),
                rt.delivered_msgs.load(Ordering::Relaxed),
            )
        } else {
            (
                fallback.received_bytes,
                fallback.received_msgs,
                fallback.delivered_msgs,
            )
        }
    }

    /// This returns live `(sent_msgs, send_failed)` counts for an outbound tunnel.
    fn outbound_live_counts(&self, build_id: u32, fallback: &OutboundTunnel) -> (u64, u64) {
        if let Some(rt) = self
            .outbound_rt
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&build_id)
        {
            (
                rt.sent_msgs.load(Ordering::Relaxed).max(fallback.sent_msgs),
                rt.send_failed
                    .load(Ordering::Relaxed)
                    .max(fallback.send_failed),
            )
        } else {
            (fallback.sent_msgs, fallback.send_failed)
        }
    }

    /// Synchronizes hot-path `last_ok_ms` stamps from `inbound_rt` into `quality` before test-pair scheduling or quality reads, so freshness is never read from a stale copy.
    #[cfg(feature = "spec-tunnels")]
    fn sync_inbound_liveness_into_quality(&mut self) {
        let stamps: Vec<(u32, u64)> = {
            let map = self.inbound_rt.read().unwrap_or_else(|e| e.into_inner());
            map.values()
                .filter_map(|rt| {
                    let ok = rt.last_ok_ms.load(Ordering::Relaxed);
                    (rt.build_id != 0 && ok > 0).then_some((rt.build_id, ok))
                })
                .collect()
        };
        for (build, ok_ms) in stamps {
            let q = self.quality.entry(build).or_default();
            if ok_ms > q.last_ok_ms {
                q.last_ok_ms = ok_ms;
            }
        }
    }

    /// Removes the established inbound row of one build ID.
    #[cfg(feature = "spec-tunnels")]
    fn remove_inbound_build(&mut self, build: u32) -> Option<InboundTunnelState> {
        let tid = self.inbound_by_build.get(&build).copied()?;
        self.remove_inbound(tid)
    }

    /// Counts the suspects that still exist: a failed tunnel keeps its entry only
    /// while it is installed, so the diagnostic counts the pool's suspects instead
    /// of every tunnel that ever failed.
    #[cfg(feature = "spec-tunnels")]
    fn live_suspect_count(&self) -> usize {
        self.test_failures
            .keys()
            .filter(|build| {
                self.active.contains_key(*build) || self.inbound_by_build.contains_key(*build)
            })
            .count()
    }
}

/// This explains why a transit build we were asked to take part in was refused.
///
/// Both reasons mean the same thing operationally, since a RouterInfo we needed is missing from our NetDB, but they are counted separately because they point at different peers: `NextHopUnknown` is the *far* side of the tunnel, while `ReplyRouteUnknown` is the *near* side.
#[derive(Debug, Clone, Copy)]
pub enum TransitReject {
    /// The next hop's RouterInfo was not found in our NetDB.
    NextHopUnknown,
    /// The reply route, the hop that asked us, was not found in our NetDB.
    ReplyRouteUnknown,
}

/// This is the cohort slot for a build, indexed by `[direction][format]`.
fn build_cohort_mut(
    g: &mut TunnelManagerInner,
    inbound: bool,
    long_format: bool,
) -> &mut i2p_metrics::BuildCohort {
    let dir = if inbound {
        i2p_metrics::DIR_IN
    } else {
        i2p_metrics::DIR_OUT
    };
    let fmt = if long_format {
        i2p_metrics::FMT_LONG
    } else {
        i2p_metrics::FMT_SHORT
    };
    &mut g.build_cohorts[dir][fmt]
}

/// Judges the per-hop ret codes of a build reply: a tunnel is ready only when the
/// reply covers **every** real hop and all of them accepted, because a reply that
/// does not map every hop leaves those hops unverified and is treated as a failed
/// unwind rather than as success.
fn judge_build_rets(real: &[u8], hops: usize) -> Result<(), (usize, u8, Vec<u8>)> {
    if real.len() != hops {
        return Err((real.len(), 0xFF, Vec::new()));
    }
    match real.iter().enumerate().find(|(_, &s)| s != 0) {
        Some((idx, &code)) => Err((idx, code, real.to_vec())),
        None => Ok(()),
    }
}

/// This is the token of the next build reservation, unique per process run.
fn next_build_token() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// The generation of the next tunnel row, the identity that tells two rows with the
/// same build ID apart, such as a successor built after the previous tunnel with
/// that ID was rotated out.
pub(crate) fn next_tunnel_generation() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// This is the identity of one installed tunnel row: the build ID that keys the
/// tables together with the generation the row carried when a test measured it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TunnelRow {
    build: u32,
    generation: u64,
}

/// Reserves the pending state of a build attempt and returns its token.
///
/// The reservation runs **before** the request can reach a transport, so a reply that arrives while the local send is still in progress finds this state and is verified by the normal onion unwinding instead of being dropped as unknown.
fn reserve_build(
    g: &mut TunnelManagerInner,
    msg_id: u32,
    is_inbound: bool,
    short: bool,
    garlic_tag: Option<[u8; 8]>,
) -> u64 {
    let token = next_build_token();
    let now = now_ms();
    g.build_lifecycle.reserved += 1;
    g.builds_in_flight.insert(
        msg_id,
        BuildAttempt {
            token,
            stage: BuildStage::Reserved,
            is_inbound,
            short,
            created_ms: now,
            deadline_ms: now.saturating_add(BUILD_REPLY_TIMEOUT_MS),
            garlic_tag,
            reply_kind: None,
        },
    );
    token
}

/// Releases the one-time reply key of a concluded build attempt; the garlic path removes it on use, so this only fires for an attempt that never received an answer, pruned or refused locally before the key could be used.
fn release_attempt_keys(g: &mut TunnelManagerInner, attempt: &BuildAttempt) {
    #[cfg(feature = "spec-tunnels")]
    if let Some(tag) = attempt.garlic_tag {
        if g.short_reply_keys
            .get(&tag)
            .is_some_and(|e| e.token == attempt.token)
        {
            g.short_reply_keys.remove(&tag);
        }
    }
    #[cfg(not(feature = "spec-tunnels"))]
    {
        let _ = (g, attempt);
    }
}

/// Books a build reply and drops its reservation, counting only attempts that were reserved here.
fn note_build_reply(g: &mut TunnelManagerInner, msg_id: u32) {
    if let Some(attempt) = g.builds_in_flight.remove(&msg_id) {
        g.build_lifecycle.reply_received += 1;
        release_attempt_keys(g, &attempt);
    }
}

/// This is the absolute deadline of a pending build: the reservation records the
/// path the request actually took, so a request still sitting in the dial queue
/// keeps its attempt alive, while entries without a reservation, such as fixtures
/// and non-build callers, keep the plain age rule.
fn build_deadline(
    g: &TunnelManagerInner,
    msg_id: u32,
    created_ms: u64,
    default_age_ms: u64,
) -> u64 {
    g.builds_in_flight
        .get(&msg_id)
        .map_or_else(
            || created_ms.saturating_add(default_age_ms),
            |a| a.deadline_ms,
        )
}

/// This is a point-in-time copy of the tunnel loss counters for the periodic
/// resource report.
///
/// A falling pool depth may mean repairs are failing on one side or removals are outrunning them on the other; a single `tunnels_out` gauge cannot tell the two apart, so the report carries both.
#[derive(Debug, Clone, Copy, Default)]
pub struct TunnelLossSnapshot {
    pub builds_started: u64,
    pub builds_succeeded: u64,
    /// The outbound subset of [`Self::builds_succeeded`], kept so the report can separate direction.
    pub builds_ok_out: u64,
    pub out_expired: u64,
    pub out_test_failed: u64,
    pub out_send_suspect: u64,
    pub in_expired: u64,
    pub in_dead: u64,
    pub in_test_failed: u64,
    pub build_skipped_no_reply: u64,
    pub build_reply_borrowed: u64,
    /// These are the numbers of inbound build requests carried by an outbound
    /// tunnel and of those refused because no such tunnel existed.
    pub builds_wrapped: u64,
    pub builds_no_wrapper: u64,
    /// This counts the accepted outbound builds that passed through this router as a hop.
    pub transit_builds_accepted: u64,
    /// The number of transit builds refused because the next hop's RouterInfo was missing.
    pub transit_builds_no_hop: u64,
    /// The number of transit builds refused because the reply route's RouterInfo was missing.
    pub transit_builds_no_reply: u64,
    /// This counts destination sends that reused the pinned outbound tunnel and those that had to re-select, a hit and miss count; their ratio is the live measure of whether the affinity actually holds.
    pub out_pin_reuse: u64,
    pub out_pin_reselect: u64,
    /// These count outbound short builds split by reply path kind, kept as
    /// aggregate counters only: no pool hashes, tags, or keys.
    pub short_reply_own_client: ReplyPathStats,
    pub short_reply_borrowed_exploratory: ReplyPathStats,
    pub short_reply_local_zero_hop: ReplyPathStats,
    /// This is the number of tunnels currently marked out of service by a failed test.
    pub suspects: usize,
    pub pending_out: usize,
    pub pending_in: usize,
}

/// The cap `MAX_ROUTERS_PER_PERIOD`: a burst of forwarded cells for unknown next hops may start at most this many `RouterInfo` lookups in one [`ROUTER_REQUEST_PERIOD_MS`] window.
pub const MAX_ROUTERS_PER_PERIOD: usize = 48;

/// The window of [`MAX_ROUTERS_PER_PERIOD`], matching the 10 s period on which the request queue is paced.
pub const ROUTER_REQUEST_PERIOD_MS: u64 = 10_000;

/// This is the aggregate `next router not in NetDB` WARN cadence, since the old
/// per-cell message flooded the log during a transit tunnel to an unknown peer.
const OBEP_MISS_LOG_INTERVAL_MS: u64 = 60_000;

/// This is the rate limiter of OBEP miss lookups and the throttle of their
/// aggregate log.
///
/// The window is fixed rather than sliding, because the reference request pacing also refills its `MAX_ROUTERS_PER_PERIOD` tokens once per period, and a missed hash only costs a cell that its own pending-request window would drop anyway.
#[derive(Default)]
struct ObepMissPacer {
    /// This is the start of the current [`ROUTER_REQUEST_PERIOD_MS`] window.
    window_started_ms: u64,
    /// This is the number of lookups admitted in this window.
    issued: usize,
    /// This is the timestamp of the last aggregate WARN in milliseconds since the epoch.
    last_log_ms: u64,
    /// This is the number of cells dropped since that WARN.
    suppressed: u64,
}

/// This is OBEP miss bookkeeping shared between the tunnel manager and the forward
/// queue's drain tasks: the counter and the rate limiter that the drain updates
/// when a sessionless endpoint delivery targets a router missing from the local
/// NetDB.
#[cfg(feature = "spec-tunnels")]
#[derive(Default)]
pub(crate) struct ObepMissBook {
    /// The number of cells dropped because the next router was absent from the
    /// local NetDB (OBEP diagnostics).
    misses: AtomicU64,
    /// This is the rate limiter and log throttle of that path, documented at [`ObepMissPacer`].
    pacer: StdMutex<ObepMissPacer>,
}

/// This is the per-peer burst allowance for inbound transit tunnel build records
/// before X25519 decryption runs, a small barrier at the door of the expensive
/// operation.
pub const TRANSIT_BUILD_PEER_BURST: u32 = 32;

/// This is the sustained per-peer transit build admission rate in requests per
/// second.
pub const TRANSIT_BUILD_PEER_RATE_PER_SEC: u32 = 16;

/// This is the upper bound on tracked peer buckets in [`TransitBuildLimiter`], so a spray of spoofed peer keys cannot grow the table without end.
const TRANSIT_BUILD_LIMITER_MAX_PEERS: usize = 2048;

/// This is a token-bucket per-peer rate limiter guarding transit build X25519
/// decryption, living outside `TunnelManagerInner` so rejected bursts never contend
/// with client tunnel operations.
#[cfg(feature = "spec-tunnels")]
#[derive(Default)]
struct TransitBuildLimiter {
    /// This is a map from `peer_hash` to `(tokens_milli, last_refill_ms)`, where `1_000` milli-tokens equals one permitted build record.
    peers: HashMap<[u8; 32], (u32, u64)>,
}

#[cfg(feature = "spec-tunnels")]
impl TransitBuildLimiter {
    const BURST_MILLI: u32 = TRANSIT_BUILD_PEER_BURST * 1_000;
    const COST_MILLI: u32 = 1_000;
    /// This is the number of milliseconds required to refill the bucket from empty to full burst.
    const FULL_REFILL_MS: u64 =
        (Self::BURST_MILLI as u64).div_ceil(TRANSIT_BUILD_PEER_RATE_PER_SEC as u64);

    fn allow(&mut self, peer: &[u8; 32], now: u64) -> bool {
        if !self.peers.contains_key(peer) && self.peers.len() >= TRANSIT_BUILD_LIMITER_MAX_PEERS {
            // Reclaims peers whose buckets have refilled back to full capacity, letting the table forget those who have been quiet long enough.
            self.peers
                .retain(|_, (_, last_ms)| now.saturating_sub(*last_ms) < Self::FULL_REFILL_MS);
            if self.peers.len() >= TRANSIT_BUILD_LIMITER_MAX_PEERS {
                if let Some(oldest) = self
                    .peers
                    .iter()
                    .min_by_key(|(_, (_, last_ms))| *last_ms)
                    .map(|(k, _)| *k)
                {
                    self.peers.remove(&oldest);
                }
            }
        }
        let entry = self.peers.entry(*peer).or_insert((Self::BURST_MILLI, now));
        let elapsed_ms = now.saturating_sub(entry.1);
        if elapsed_ms > 0 {
            let add = elapsed_ms
                .saturating_mul(TRANSIT_BUILD_PEER_RATE_PER_SEC as u64)
                .min(Self::BURST_MILLI as u64) as u32;
            entry.0 = entry.0.saturating_add(add).min(Self::BURST_MILLI);
            entry.1 = now;
        }
        if entry.0 >= Self::COST_MILLI {
            entry.0 -= Self::COST_MILLI;
            true
        } else {
            false
        }
    }
}

#[derive(Clone)]
pub struct TunnelManager {
    inner: Arc<Mutex<TunnelManagerInner>>,
    /// This is the lock-free count of pending long inbound builds shared with
    /// `inner`, which lets foreign transit builds skip `inner.lock()` in O(1).
    #[cfg(feature = "spec-tunnels")]
    pending_inbound_long_count: Arc<AtomicUsize>,
    /// This is the lock-free count of pending short inbound builds shared with `inner`.
    #[cfg(feature = "spec-tunnels")]
    pending_inbound_short_count: Arc<AtomicUsize>,
    /// This holds the hot data-plane inbound endpoints outside `inner`.
    #[cfg(feature = "spec-tunnels")]
    inbound_rt: Arc<std::sync::RwLock<HashMap<u32, Arc<InboundRuntime>>>>,
    /// This holds the hot data-plane outbound tunnels outside `inner`.
    outbound_rt: Arc<std::sync::RwLock<HashMap<u32, Arc<OutboundRuntime>>>>,
    /// The wake-up of the pool maintenance loop, because a tunnel that became
    /// suspect or was removed needs a replacement now rather than on the next timer
    /// tick; it is shared with [`crate::tunnel_pool::TunnelPoolManager`].
    deficit_notify: Arc<tokio::sync::Notify>,
    /// This holds foreign transit tunnels in 32 synchronous shards, so a forwarded
    /// cell never touches `inner`.
    #[cfg(feature = "spec-tunnels")]
    transit: Arc<ShardedTransit>,
    /// The spec hourly replay filter for transit tunnel build reply keys, kept
    /// under its own synchronous mutex outside `inner` so transit builds do not
    /// contend with client tunnel operations (/).
    #[cfg(feature = "spec-tunnels")]
    build_replay: Arc<StdMutex<crate::replay::ReplayFilter>>,
    /// This is the per-peer rate limiter checked before X25519 record decryption on
    /// transit builds.
    #[cfg(feature = "spec-tunnels")]
    build_limiter: Arc<StdMutex<TransitBuildLimiter>>,
    /// The per-outbound-tunnel packing buffers, keyed by `(build_id, generation)`
    /// so different tunnels or rotated incarnations are never mixed; they are kept
    /// outside `inner` so packing does not contend on the manager lock.
    #[cfg(feature = "spec-tunnels")]
    outbound_buffers: Arc<StdMutex<HashMap<(u32, u64), i2p_crypto::tunnel_crypto::TunnelGatewayBuffer>>>,
    /// This catches duplicate `TunnelData` IVs inside a short window using
    /// [`crate::replay::IvReplayWindow`]: a replayed cell would otherwise be fed
    /// into the endpoint's fragment assembler twice and corrupt a multi-cell
    /// message. The filter is sharded by IV prefix and lives outside `inner`.
    iv_replay: Arc<ShardedIvReplay>,
    /// This counts tunnel-data sends that had no live session and were queued for a dial, held in atomics so the forwarding path's failure branch does not queue behind the client-path lock either.
    dial_queued: Arc<AtomicU64>,
    /// This counts tunnel-data sends that could neither be sent nor queued and were therefore dropped.
    send_failed: Arc<AtomicU64>,
    /// Subset of `send_failed` strictly attributable to our own local first-hop
    /// tunnel sends (`send_with_dial` / `send_with_dial_batch`), excluding transit
    /// `ForwardQueue` refusals.
    local_send_failed: Arc<AtomicU64>,
    /// This counts transit IBGW message batches dropped because they exceeded the Proposal 168 per-tunnel rate limit (`l`).
    gw_rate_limited: Arc<AtomicU64>,
    /// The OBEP miss counter and rate limiter shared with the forward queue's drain
    /// tasks, kept outside `inner` because a burst of transit cells must not queue
    /// behind the client-path lock.
    obep: Arc<ObepMissBook>,
    /// This counts destination sends that reused the pinned outbound tunnel and
    /// those that re-selected, a hit and miss count; the counters are atomic
    /// because they are bumped on every outbound message, which must not queue on
    /// `inner` for two integers.
    out_pin_reuse: Arc<AtomicU64>,
    out_pin_reselect: Arc<AtomicU64>,
    /// This is a bounded per-next-hop forward queue: the inbound worker only
    /// enqueues, while one drain task per next hop carries the waits.
    #[cfg(feature = "spec-tunnels")]
    forward: Arc<ForwardQueue>,
}

impl Default for TunnelManager {
    fn default() -> Self {
        let inner = TunnelManagerInner::default();
        #[cfg(feature = "spec-tunnels")]
        let pending_inbound_long_count = Arc::clone(&inner.pending_inbound_long_count);
        #[cfg(feature = "spec-tunnels")]
        let pending_inbound_short_count = Arc::clone(&inner.pending_inbound_short_count);
        #[cfg(feature = "spec-tunnels")]
        let inbound_rt = Arc::clone(&inner.inbound_rt);
        let outbound_rt = Arc::clone(&inner.outbound_rt);
        Self {
            inner: Arc::new(Mutex::new(inner)),
            #[cfg(feature = "spec-tunnels")]
            pending_inbound_long_count,
            #[cfg(feature = "spec-tunnels")]
            pending_inbound_short_count,
            #[cfg(feature = "spec-tunnels")]
            inbound_rt,
            outbound_rt,
            deficit_notify: Arc::new(tokio::sync::Notify::new()),
            #[cfg(feature = "spec-tunnels")]
            transit: Arc::new(ShardedTransit::default()),
            #[cfg(feature = "spec-tunnels")]
            build_replay: Arc::new(StdMutex::new(crate::replay::ReplayFilter::default())),
            #[cfg(feature = "spec-tunnels")]
            build_limiter: Arc::new(StdMutex::new(TransitBuildLimiter::default())),
            #[cfg(feature = "spec-tunnels")]
            outbound_buffers: Arc::new(StdMutex::new(HashMap::new())),
            iv_replay: Arc::new(ShardedIvReplay::default()),
            dial_queued: Arc::new(AtomicU64::new(0)),
            send_failed: Arc::new(AtomicU64::new(0)),
            local_send_failed: Arc::new(AtomicU64::new(0)),
            gw_rate_limited: Arc::new(AtomicU64::new(0)),
            obep: Arc::new(ObepMissBook::default()),
            out_pin_reuse: Arc::new(AtomicU64::new(0)),
            out_pin_reselect: Arc::new(AtomicU64::new(0)),
            #[cfg(feature = "spec-tunnels")]
            forward: Arc::new(ForwardQueue::default()),
        }
    }
}

/// This is the handle returned by a successful build initiation.
#[derive(Debug, Clone, Copy)]
pub struct TunnelBuildHandle {
    /// The I2NP message ID of the build request is also the manager's lookup key in `pending` and `active`.
    pub msg_id: u32,
    /// The gateway receive tunnel ID of the first hop, the value that must be placed in `TunnelData.tunnelID` when sending data through the tunnel, since it is the first hop's own ID.
    pub gateway_tunnel_id: u32,
}

/// This is shared row metadata of an established tunnel, used by the pool snapshot and pool sync so that the manager's usability rules are applied in one place.
#[derive(Debug, Clone, Copy)]
pub(crate) struct EstablishedTunnelMeta {
    pub pool: PoolId,
    pub created_ms: u64,
    pub generation: u64,
    pub suspect: bool,
}

/// This is one established outbound row, including the fields the pool needs to
/// adopt it after a lost pending entry.
#[derive(Debug, Clone)]
pub(crate) struct EstablishedOutboundRow {
    pub build_id: u32,
    pub meta: EstablishedTunnelMeta,
    pub gateway_tunnel_id: u32,
    pub first_hop: [u8; 32],
}

/// This is one established inbound row, shaped as described for [`EstablishedOutboundRow`].
#[derive(Debug, Clone)]
pub(crate) struct EstablishedInboundRow {
    pub build_id: u32,
    pub meta: EstablishedTunnelMeta,
    pub gateway: [u8; 32],
}

/// This is a consistent view of the manager's established rows and in-flight builds, taken under one lock for pool sync and status snapshots.
#[derive(Debug, Clone, Default)]
pub(crate) struct EstablishedTunnelSnapshot {
    pub outbound: Vec<EstablishedOutboundRow>,
    pub inbound: Vec<EstablishedInboundRow>,
    pub in_flight: HashSet<u32>,
}

/// This is a complete single-lock snapshot of tunnel manager counters and diagnostics for `/api/status` and periodic `router resources` reporting.
#[derive(Debug, Clone)]
pub(crate) struct TunnelStatusSnapshot {
    pub active_out: usize,
    pub active_in: usize,
    pub pending_count: usize,
    pub transit_count: usize,
    pub forward_queued_items: usize,
    pub unknown_inbound_data: u64,
    pub unknown_reply_lease_hits: u64,
    pub dial_queued: u64,
    pub send_failed: u64,
    pub local_send_failed: u64,
    pub transit_reserved_bw_kbps: u64,
    pub transit_gw_rate_limited: u64,
    pub loss: TunnelLossSnapshot,
    pub build_cohorts: [[i2p_metrics::BuildCohort; 2]; 2],
    pub build_lifecycle: BuildLifecycle,
    pub build_match_by_id: u64,
    pub build_match_by_aead: u64,
    #[cfg(feature = "spec-tunnels")]
    pub inbound_diag: Vec<InboundDiag>,
    pub outbound_diag: Vec<OutboundDiag>,
    pub established: Option<EstablishedTunnelSnapshot>,
}

/// This answers whether a tunnel created at `created_ms` is still inside its usable life, strictly before `TUNNEL_EXPIRATION_TIMEOUT_MS - TUNNEL_EXPIRATION_THRESHOLD_MS` from creation; this is the single age rule shared by manager selection, pool snapshots, and lease publication.
pub(crate) fn tunnel_age_usable(created_ms: u64, now: u64) -> bool {
    now.saturating_sub(created_ms)
        < TUNNEL_EXPIRATION_TIMEOUT_MS - TUNNEL_EXPIRATION_THRESHOLD_MS
}

/// One place for the pool-entry half of the usability rule: a pool entry is usable only when it is promoted, bound to the live manager row's generation for the same pool, not suspect, and neither the entry nor the row is expiring.
pub(crate) fn pool_entry_is_usable(
    pool_id: &PoolId,
    entry_created_ms: u64,
    entry_promoted: bool,
    entry_generation: u64,
    row: &EstablishedTunnelMeta,
    now: u64,
) -> bool {
    entry_promoted
        && entry_generation != 0
        && entry_generation == row.generation
        && row.pool == *pool_id
        && !row.suspect
        && tunnel_age_usable(entry_created_ms, now)
        && tunnel_age_usable(row.created_ms, now)
}

impl TunnelManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// This is the wake-up handle on which the pool maintenance loop selects.
    pub fn deficit_notify(&self) -> Arc<tokio::sync::Notify> {
        self.deficit_notify.clone()
    }

    /// Tells the pool maintenance loop that a tunnel has just left service and a replacement build is due now rather than on the next timer tick.
    fn notify_pool_deficit(&self) {
        self.deficit_notify.notify_one();
    }

    /// Queues a message for its next hop instead of sending it inside the inbound
    /// worker.
    ///
    /// Returns `Queued` once the item is in the bounded queue; `Full` means neither this hop's budget nor the router-wide one had room, and the caller drops the message as the inline path once did.
    #[cfg(feature = "spec-tunnels")]
    fn enqueue_forward(
        &self,
        ctx: &RouterContext,
        peer: [u8; 32],
        msg: I2npOutbound,
        role: ForwardRole,
        tunnel_id: u32,
        generation: u64,
    ) -> ForwardOutcome {
        let sink = self.forward.sink(
            ctx,
            &self.transit,
            &self.dial_queued,
            &self.send_failed,
            &self.obep,
        );
        self.forward
            .enqueue(sink, peer, msg, role, tunnel_id, generation)
    }

    /// Queues all cells of one fragmented gateway message for its next hop in a
    /// single all-or-nothing batch.
    #[cfg(feature = "spec-tunnels")]
    fn enqueue_batch_forward(
        &self,
        ctx: &RouterContext,
        peer: [u8; 32],
        msgs: Vec<I2npOutbound>,
        role: ForwardRole,
        tunnel_id: u32,
        generation: u64,
    ) -> ForwardOutcome {
        let sink = self.forward.sink(
            ctx,
            &self.transit,
            &self.dial_queued,
            &self.send_failed,
            &self.obep,
        );
        self.forward
            .enqueue_batch(sink, peer, msgs, role, tunnel_id, generation)
    }

    /// Wires the NetDB that OBEP next-hop resolution needs into the forward queue's
    /// sink; the call is idempotent, the first provider wins, and it runs before
    /// any endpoint item is enqueued so a drain task never races its own NetDB.
    #[cfg(feature = "spec-tunnels")]
    fn wire_forward_netdb(&self, ctx: &RouterContext, netdb: &NetDb) {
        let sink = self.forward.sink(
            ctx,
            &self.transit,
            &self.dial_queued,
            &self.send_failed,
            &self.obep,
        );
        let _ = sink.netdb.set(netdb.clone());
    }

    /// Queues a relayed foreign build request or reply for its next hop. The caller
    /// never waits for a shaper or a session here: the drain task sends the
    /// message, and a missing session dials the peer and queues the message in the
    /// isolated transit dial queue. `Full` means the relay could not even be
    /// queued, in which case the caller must roll its registration back with
    /// [`Self::remove_transit`].
    #[cfg(feature = "spec-tunnels")]
    pub fn enqueue_transit_build(
        &self,
        ctx: &RouterContext,
        peer: [u8; 32],
        msg: I2npOutbound,
    ) -> ForwardOutcome {
        self.enqueue_forward(ctx, peer, msg, ForwardRole::BuildRelay, 0, 0)
    }

    /// Like [`Self::enqueue_transit_build`], binding an accepted transit tunnel's
    /// `(tunnel_id, generation)` to an RAII [`crate::context::TransitRollback`]
    /// guard. If the build relay fails, expires, or is evicted anywhere in
    /// `ForwardQueue`, `pending_transit_sends`, or `flush_pending` before reaching
    /// a transport channel, the tunnel and its Proposal 168 `reserved_bw_kbps`
    /// are rolled back automatically.
    #[cfg(feature = "spec-tunnels")]
    pub fn enqueue_transit_build_registered(
        &self,
        ctx: &RouterContext,
        peer: [u8; 32],
        msg: I2npOutbound,
        tunnel_id: u32,
        generation: u64,
    ) -> ForwardOutcome {
        let sink = self.forward.sink(
            ctx,
            &self.transit,
            &self.dial_queued,
            &self.send_failed,
            &self.obep,
        );
        let transit = Arc::clone(&self.transit);
        let ctx_rb = ctx.clone();
        let rollback = crate::context::TransitRollback::new(move || {
            if transit.remove_if_generation(tunnel_id, generation) {
                ctx_rb.note_transit_build_rollback();
                tracing::debug!(
                    tid = tunnel_id,
                    generation,
                    "rolled back transit tunnel and Proposal 168 reservation after BuildRelay drop"
                );
            }
        });
        self.forward.enqueue_with_rollback(
            sink,
            peer,
            msg,
            ForwardRole::BuildRelay,
            tunnel_id,
            generation,
            Some(rollback),
        )
    }

    /// This answers whether the forward queue can still take a `bytes`-sized relay
    /// for `peer` right now; together with the transit dial queue's capacity, this
    /// decides whether a transit build is registered when its next hop has no live
    /// session.
    #[cfg(feature = "spec-tunnels")]
    pub fn forward_can_accept(&self, peer: &[u8; 32], bytes: usize) -> bool {
        self.forward.can_accept(peer, bytes)
    }

    /// Removes a registered transit tunnel immediately: when the relay of its build
    /// request or reply cannot even be queued, the tunnel must not linger as a 120
    /// s zombie in `ShardedTransit`.
    #[cfg(feature = "spec-tunnels")]
    pub fn remove_transit(&self, tunnel_id: u32) -> bool {
        self.transit.remove(tunnel_id)
    }

    /// This is what the forward queue holds right now: depth, bytes, oldest item,
    /// and the drop reasons (tests and diagnostics).
    #[cfg(feature = "spec-tunnels")]
    pub fn forward_queue_stats(&self) -> ForwardQueueSnapshot {
        self.forward.snapshot()
    }

    /// This is a snapshot of all tunnels still alive during graceful shutdown: `(transit, own_out, own_in, pending, forward_queued)`.
    pub async fn remaining_tunnels_for_shutdown(&self) -> (usize, usize, usize, usize, usize) {
        #[cfg(feature = "spec-tunnels")]
        let transit = self.transit.len();
        #[cfg(not(feature = "spec-tunnels"))]
        let transit = 0usize;
        let (forward_queued, _) = self.forward_queue_level();
        let g = self.inner.lock().await;
        let own_out = g.active.len();
        #[cfg(feature = "spec-tunnels")]
        let own_in = g.inbound.len();
        #[cfg(not(feature = "spec-tunnels"))]
        let own_in = 0usize;
        #[cfg(feature = "spec-tunnels")]
        let pending = g.pending.len() + g.pending_inbound.len();
        #[cfg(not(feature = "spec-tunnels"))]
        let pending = g.pending.len();
        (transit, own_out, own_in, pending, forward_queued)
    }

    /// This is an on-demand breakdown of `ForwardQueue` expiry and `refused_send` causes.
    #[cfg(feature = "spec-tunnels")]
    pub fn forward_queue_diagnostics(&self) -> ForwardDiagSnapshot {
        self.forward.counters.diag.snapshot()
    }

    /// Zeroes all on-demand `ForwardQueue` diagnostic counters, returning the account to silence.
    #[cfg(feature = "spec-tunnels")]
    pub fn reset_forward_queue_diagnostics(&self) {
        self.forward.counters.diag.reset();
    }

    /// This is the `(items, bytes)` waiting in the forward queue, read lock-free
    /// from the queue's atomics as the congestion probe's view of pressure.
    #[cfg(feature = "spec-tunnels")]
    pub fn forward_queue_level(&self) -> (usize, usize) {
        self.forward.occupancy()
    }

    /// The spec replay filter for tunnel build requests: feed it the 32-byte AES-256 reply key of a build record and learn whether it was already seen, which is the stat `tunnel.buildRequestDup`; callers drop duplicates without a reply.
    ///
    /// /, it is guarded by its own synchronous mutex outside `TunnelManagerInner`,
    /// so transit builds never block client paths.
    pub async fn build_reply_key_is_replay(&self, key: &[u8; 32]) -> bool {
        #[cfg(feature = "spec-tunnels")]
        {
            // A monotonic hour avoids filter resets on NTP steps.
            let hour = (monotonic_ms() / 3_600_000) as u32;
            self.build_replay
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .check_then_insert(hour, key)
        }
        #[cfg(not(feature = "spec-tunnels"))]
        {
            let _ = key;
            false
        }
    }

    /// The per-peer transit build admission check before X25519 decryption,
    /// returning `false` when `peer` has exceeded its token bucket and the build
    /// record should be dropped before key agreement.
    pub fn allow_transit_build(&self, peer: &[u8; 32]) -> bool {
        #[cfg(feature = "spec-tunnels")]
        {
            self.allow_transit_build_at(peer, monotonic_ms())
        }
        #[cfg(not(feature = "spec-tunnels"))]
        {
            let _ = peer;
            true
        }
    }

    #[cfg(feature = "spec-tunnels")]
    pub(crate) fn allow_transit_build_at(&self, peer: &[u8; 32], now: u64) -> bool {
        self.build_limiter
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .allow(peer, now)
    }

    /// Registers a one-time tag-garlic key for a short-build reply: the endpoint wraps the `ShortTunnelBuildReply` with the `RGarlicKeyAndTag` derived from the ECIES handshake, and the key is looked up here when the garlic arrives. The entry is bound to the pool whose inbound tunnel carries the reply, the build ID, and the attempt token, and its keys expire after a generous build window.
    #[allow(clippy::too_many_arguments)] // This protocol registration carries the tag and key together with the pool and attempt.
    pub async fn submit_short_reply_key(
        &self,
        tag: [u8; 8],
        key: [u8; 32],
        reply_pool: PoolId,
        build_id: u32,
        token: u64,
        path_kind: ReplyPathKind,
    ) {
        #[cfg(feature = "spec-tunnels")]
        {
            if tag == [0u8; 8] || key == [0u8; 32] {
                return; // Non-endpoint hops carry no derived garlic keys at all.
            }
            let mut g = self.inner.lock().await;
            let now = now_ms();
            g.short_reply_keys.retain(|_, e| e.expires_ms > now);
            // One-time keys expire after `ECIESX25519_PREVIOUS_TAGSET_EXPIRATION_TIMEOUT` = 180 s, the published window that lets a slow reply arrive without keeping the key alive for ever.
            g.short_reply_keys.insert(
                tag,
                ShortReplyKeyEntry {
                    key,
                    expires_ms: now + 180_000,
                    reply_pool,
                    build_id,
                    token,
                    path_kind,
                },
            );
        }
        #[cfg(not(feature = "spec-tunnels"))]
        {
            let _ = (tag, key, reply_pool, build_id, token, path_kind);
        }
    }

    /// Opens a one-time tag-garlic reply to a short build that arrived through
    /// `arrival_pool`.
    ///
    /// The key is looked up by the cleartext 8-byte tag, checked against the arrival pool and the live attempt token, and the frame is authenticated and decoded **before** the entry is consumed; a packet from another path, a corrupted AEAD frame, or a frame without a decodable `ShortTunnelBuildReply` clove therefore leaves the waiting build's key alive. The function returns `(clove msg id, clove payload)` of the opened type-26 cloves, and the entry is removed atomically, re-checking the token, only after a successful open.
    pub async fn open_short_build_reply_garlic(
        &self,
        arrival_pool: &PoolId,
        payload: &[u8],
    ) -> Option<Vec<(u32, Vec<u8>)>> {
        #[cfg(feature = "spec-tunnels")]
        {
            if payload.len() < 12 {
                return None;
            }
            let tag: [u8; 8] = payload[4..12].try_into().ok()?;
            let (key, build_id, token, kind) = {
                let mut g = self.inner.lock().await;
                let now = now_ms();
                g.short_reply_keys.retain(|_, e| e.expires_ms > now);
                let entry = g.short_reply_keys.get(&tag)?;
                if entry.reply_pool != *arrival_pool {
                    return None;
                }
                if entry.token != 0
                    && g.builds_in_flight
                        .get(&entry.build_id)
                        .is_none_or(|a| a.token != entry.token)
                {
                    return None;
                }
                (entry.key, entry.build_id, entry.token, entry.path_kind)
            };
            let cloves = i2p_i2np::garlic::unwrap_tag_garlic(payload, &key)?;
            let mut opened = Vec::new();
            for clove in cloves {
                if clove.msg_type != I2npMessageType::ShortTunnelBuildReply as u8
                    || clove.msg_id != build_id
                {
                    continue;
                }
                if ShortTunnelBuildMsg::decode(&clove.payload).is_ok() {
                    opened.push((clove.msg_id, clove.payload));
                }
            }
            if opened.is_empty() {
                return None;
            }
            let mut g = self.inner.lock().await;
            let same_attempt = g.short_reply_keys.get(&tag).is_some_and(|e| {
                e.build_id == build_id
                    && e.token == token
                    && e.reply_pool == *arrival_pool
                    && e.expires_ms > now_ms()
            });
            if !same_attempt {
                return None;
            }
            g.short_reply_keys.remove(&tag);
            g.short_reply_stats[kind.index()].opened += 1;
            Some(opened)
        }
        #[cfg(not(feature = "spec-tunnels"))]
        {
            let _ = (arrival_pool, payload);
            None
        }
    }

    /// Initiates a standard ECIES tunnel build.
    ///
    /// `is_inbound` selects inbound-tunnel semantics: the first hop is the gateway with the GATEWAY flag set in its record, the endpoint (last hop) receives a random next tunnel ID and delivers data to us through `TunnelGateway`. Outbound builds carry no gateway flag, and their endpoint replies directly on the transport.
    pub async fn initiate_build(
        &self,
        ctx: &RouterContext,
        netdb: &NetDb,
        first_hop: [u8; 32],
        peer_chain: Vec<[u8; 32]>,
        is_inbound: bool,
        pool: PoolId,
    ) -> Result<TunnelBuildHandle> {
        self.initiate_build_with_bandwidth(ctx, netdb, first_hop, peer_chain, is_inbound, pool, None)
            .await
    }

    /// Initiates a tunnel build with optional Proposal 168 bandwidth parameters (`m`, `r`, and `l` on the inbound gateway hop).
    #[allow(clippy::too_many_arguments)]
    pub async fn initiate_build_with_bandwidth(
        &self,
        ctx: &RouterContext,
        netdb: &NetDb,
        first_hop: [u8; 32],
        peer_chain: Vec<[u8; 32]>,
        is_inbound: bool,
        pool: PoolId,
        bandwidth_request: Option<TunnelBandwidthRequest>,
    ) -> Result<TunnelBuildHandle> {
        // One of the `MAX_NUM_RECORDS` (8) build slots is reserved for our
        // mandatory inbound phony record under the Tunnel Creation ECIES spec,
        // which caps our own created inbound tunnels at 7 real hops while still
        // accepting incoming foreign 8-record transit builds.
        let max_hops = if is_inbound {
            MAX_NUM_RECORDS - 1
        } else {
            MAX_NUM_RECORDS
        };
        if peer_chain.is_empty() || peer_chain.len() > max_hops {
            anyhow::bail!("invalid hop count");
        }
        if let Some(req) = bandwidth_request {
            if let Err(reason) = req.validate(true) {
                anyhow::bail!("invalid Proposal 168 bandwidth request: {reason}");
            }
        }
        self.initiate_standard_build(
            ctx,
            netdb,
            first_hop,
            peer_chain,
            is_inbound,
            pool,
            bandwidth_request,
        )
        .await
    }

    /// Chooses the reply hop for an outbound build: an established inbound tunnel of the **same pool** is preferred, since the build reply travels back through it; failing that, one is borrowed from the exploratory pool; and for exploratory builds themselves the last fallback is the local zero-hop tunnel.
    ///
    /// The middle rung is what was missing. The reference behavior falls back to
    /// any inbound tunnel, and the published build request ladder has the same
    /// shape, with the explicit warning that without it a client pool with "exactly
    /// one tunnel in the other direction and it's bad" is *stuck*. We used to
    /// refuse the build instead, so a client pool whose own inbound tunnels were
    /// all expiring or suspect stopped growing outbound for as long as that lasted
    /// (`skip_no_reply`).
    ///
    /// Borrowing from the **exploratory** pool, not from another client
    /// destination, keeps property: the reply hop belongs to the router's own
    /// generic path, so no two client destinations are tied together through one
    /// reply tunnel.
    ///
    /// The reference behavior refuses the outbound build when no reply route exists at all ("Can't create outbound tunnel, no inbound tunnels found"), so the last rung, the zero-hop path, is taken only for exploratory builds; otherwise a reply addressed to `(us, 0)` that no endpoint could ever inject would still be sent.
    #[cfg(feature = "spec-tunnels")]
    async fn reply_hop(
        &self,
        ctx: &RouterContext,
        pool: PoolId,
    ) -> Option<ReplyHop> {
        let now = now_ms();
        let own = *ctx.identity().ident_hash();
        // The first rung is a healthy inbound tunnel of the pool itself.
        if let Some((reply_ident, reply_tunnel_id)) =
            self.newest_live_inbound_of(pool, now, 0, false).await
        {
            return Some(ReplyHop {
                reply_ident,
                reply_tunnel_id,
                reply_pool: pool,
                path_kind: ReplyPathKind::OwnClient,
            });
        }
        // A short borrowed path would tie the client outbound's endpoint to the
        // exploratory gateway, so at least two hops are required, except when the
        // configuration itself sets one-hop client tunnels for a test stand.
        let min_hops = if ctx.config().client_in_hops.unwrap_or(3) <= 1 {
            1
        } else {
            2
        };
        // The second rung is the exploratory pool's healthy inbound tunnels; the reference behavior also reaches for a tunnel outside the pool at this point, and restricting the choice to the router's own pool keeps client destinations apart.
        if pool != own {
            if let Some((reply_ident, reply_tunnel_id)) =
                self.newest_live_inbound_of(own, now, min_hops, false).await
            {
                self.inner.lock().await.build_reply_borrowed += 1;
                tracing::debug!(
                    pool = %hex::encode(&pool[..8]),
                    gateway = %hex::encode(&reply_ident[..8]),
                    "outbound build uses an exploratory inbound tunnel for its reply (pool has none)"
                );
                return Some(ReplyHop {
                    reply_ident,
                    reply_tunnel_id,
                    reply_pool: own,
                    path_kind: ReplyPathKind::BorrowedExploratory,
                });
            }
        }
        // Before giving up, the last resort is a non-expiring suspect inbound tunnel of the pool itself, then of the exploratory pool for client pools only; a suspect tunnel still beats no reply route at all.
        if let Some((reply_ident, reply_tunnel_id)) =
            self.newest_live_inbound_of(pool, now, 0, true).await
        {
            return Some(ReplyHop {
                reply_ident,
                reply_tunnel_id,
                reply_pool: pool,
                path_kind: ReplyPathKind::OwnClient,
            });
        }
        if pool != own {
            if let Some((reply_ident, reply_tunnel_id)) =
                self.newest_live_inbound_of(own, now, min_hops, true).await
            {
                self.inner.lock().await.build_reply_borrowed += 1;
                return Some(ReplyHop {
                    reply_ident,
                    reply_tunnel_id,
                    reply_pool: own,
                    path_kind: ReplyPathKind::BorrowedExploratory,
                });
            }
        }
        // No usable inbound tunnel exists anywhere. Exploratory builds bootstrap the pools, so they keep the local zero-hop inbound path.
        if pool != own {
            self.inner.lock().await.build_skipped_no_reply += 1;
            tracing::debug!(
                pool = %hex::encode(&pool[..8]),
                "outbound build skipped: no inbound tunnel in this pool"
            );
            return None;
        }
        let tid = self.create_zero_hop_inbound().await;
        Some(ReplyHop {
            reply_ident: own,
            reply_tunnel_id: tid,
            reply_pool: own,
            path_kind: ReplyPathKind::LocalZeroHop,
        })
    }

    /// The newest established inbound tunnel of `pool` that can still carry new traffic and has at least `min_hops` hops, returned as `(gateway RouterHash, gateway tunnel id)`; suspect tunnels are skipped unless `allow_suspect` asks for the last-resort pool.
    #[cfg(feature = "spec-tunnels")]
    async fn newest_live_inbound_of(
        &self,
        pool: PoolId,
        now: u64,
        min_hops: usize,
        allow_suspect: bool,
    ) -> Option<([u8; 32], u32)> {
        let g = self.inner.lock().await;
        let mut best: Option<&InboundTunnelState> = None;
        for t in g.inbound.values() {
            if t.pool != pool || t.hops.len() < min_hops {
                continue;
            }
            // A tunnel past `TUNNEL_EXPIRATION_THRESHOLD` no longer takes new traffic at its hops, so a build reply routed through it can be dropped mid-flight; the reference selection also hands out only live tunnels here.
            if Self::tunnel_expiring(t.created_ms, now) {
                continue;
            }
            if !allow_suspect && Self::is_suspect(&g, t.build_id) {
                continue;
            }
            match best {
                Some(b) if b.created_ms >= t.created_ms => {}
                _ => best = Some(t),
            }
        }
        best.map(|t| (t.gateway_ident, t.gateway_tunnel_id))
    }

    /// This is the RouterHash of the last hop, or OBEP, of an established outbound tunnel.
    #[cfg(feature = "spec-tunnels")]
    async fn outbound_endpoint_ident(&self, build_id: u32) -> Option<[u8; 32]> {
        let g = self.inner.lock().await;
        g.active
            .get(&build_id)
            .and_then(|t| t.hop_meta.last())
            .map(|h| h.peer_key)
    }

    /// Chooses the outbound tunnel that carries an inbound build request. The
    /// pool's own outbound comes first; otherwise the router's exploratory pool may
    /// lend a path, but only one long enough to hide the request's origin, which
    /// means two hops unless the configuration itself builds a one-hop test stand.
    ///
    /// Returns the ID, the first hop, the pool to which the chosen tunnel belongs, and the last hop's OBEP RouterHash, which the send path cross-checks.
    #[cfg(feature = "spec-tunnels")]
    async fn pick_build_wrapper(
        &self,
        ctx: &RouterContext,
        pool: PoolId,
    ) -> Option<(u32, [u8; 32], PoolId, [u8; 32])> {
        if let Some((id, first)) = self.next_outbound_for_send(Some(&pool), &[]).await {
            let endpoint = self.outbound_endpoint_ident(id).await?;
            return Some((id, first, pool, endpoint));
        }
        let own = *ctx.identity().ident_hash();
        if pool == own {
            return None;
        }
        let cfg = ctx.config();
        let client_out = cfg.client_out_hops.unwrap_or(3).max(1);
        let exploratory_out = cfg.exploratory_out_hops.unwrap_or(3).max(1);
        let min_hops = if client_out <= 1 && exploratory_out <= 1 {
            1
        } else {
            2
        };
        let (id, first) = self
            .next_outbound_of_hops(Some(&own), &[], min_hops)
            .await?;
        let endpoint = self.outbound_endpoint_ident(id).await?;
        Some((id, first, own, endpoint))
    }

    /// Returns the RouterHash of the OBEP of an available wrapper outbound tunnel
    /// for an inbound build, without advancing the round-robin send cursor. The
    /// pool preference mirrors [`Self::pick_build_wrapper`], so inbound hop
    /// selection can check the `wrapper_OBEP` to `IBGW` transition. It returns
    /// `None` for a cold exploratory pool with no outbound wrapper, as in direct
    /// bootstrap, or when no healthy non-expiring wrapper exists.
    pub(crate) async fn build_wrapper_obep_ident(
        &self,
        ctx: &RouterContext,
        pool: &PoolId,
    ) -> Option<[u8; 32]> {
        #[cfg(feature = "spec-tunnels")]
        {
            let now = now_ms();
            let own = *ctx.identity().ident_hash();
            let cfg = ctx.config();
            let client_out = cfg.client_out_hops.unwrap_or(3).max(1);
            let exploratory_out = cfg.exploratory_out_hops.unwrap_or(3).max(1);
            let borrowed_min_hops = if client_out <= 1 && exploratory_out <= 1 {
                1
            } else {
                2
            };
            let g = self.inner.lock().await;
            let endpoint_of = |pool_filter: &PoolId, min_hops: usize| -> Option<[u8; 32]> {
                let mut best_healthy: Option<&OutboundTunnel> = None;
                let mut best_any: Option<&OutboundTunnel> = None;
                for t in g.active.values() {
                    if &t.pool != pool_filter
                        || t.hop_meta.len() < min_hops
                        || Self::tunnel_expiring(t.created_ms, now)
                    {
                        continue;
                    }
                    match best_any {
                        Some(b) if b.created_ms >= t.created_ms => {}
                        _ => best_any = Some(t),
                    }
                    if !Self::is_suspect(&g, t.id) {
                        match best_healthy {
                            Some(b) if b.created_ms >= t.created_ms => {}
                            _ => best_healthy = Some(t),
                        }
                    }
                }
                best_healthy
                    .or(best_any)
                    .and_then(|t| t.hop_meta.last())
                    .map(|h| h.peer_key)
            };
            if let Some(obep) = endpoint_of(pool, 1) {
                return Some(obep);
            }
            if *pool != own {
                return endpoint_of(&own, borrowed_min_hops);
            }
            None
        }
        #[cfg(not(feature = "spec-tunnels"))]
        {
            let _ = (ctx, pool);
            None
        }
    }

    /// Returns the RouterHash of the existing inbound gateway that carries an
    /// outbound build's reply, without creating the local zero-hop fallback (`OBEP`
    /// to `reply_IBGW` compatibility). It returns `None` when only the local
    /// zero-hop route or no reply path is available.
    pub(crate) async fn reply_gateway_ident(
        &self,
        ctx: &RouterContext,
        pool: PoolId,
    ) -> Option<[u8; 32]> {
        #[cfg(feature = "spec-tunnels")]
        {
            let now = now_ms();
            let own = *ctx.identity().ident_hash();
            if let Some((ident, _)) = self.newest_live_inbound_of(pool, now, 0, false).await {
                return Some(ident);
            }
            let min_hops = if ctx.config().client_in_hops.unwrap_or(3) <= 1 {
                1
            } else {
                2
            };
            if pool != own {
                if let Some((ident, _)) =
                    self.newest_live_inbound_of(own, now, min_hops, false).await
                {
                    return Some(ident);
                }
            }
            if let Some((ident, _)) = self.newest_live_inbound_of(pool, now, 0, true).await {
                return Some(ident);
            }
            if pool != own {
                if let Some((ident, _)) =
                    self.newest_live_inbound_of(own, now, min_hops, true).await
                {
                    return Some(ident);
                }
            }
            None
        }
        #[cfg(not(feature = "spec-tunnels"))]
        {
            let _ = (ctx, pool);
            None
        }
    }

    /// A fast check whether an outbound build of `pool` has a reply path: a
    /// non-expiring inbound tunnel of the pool itself, or for a client pool a
    /// long-enough exploratory inbound tunnel, or the local zero-hop fallback for
    /// the exploratory pool. It mirrors [`Self::reply_hop`] without counters or
    /// creating the zero-hop row.
    pub(crate) async fn can_build_outbound(&self, ctx: &RouterContext, pool: PoolId) -> bool {
        #[cfg(feature = "spec-tunnels")]
        {
            let own = *ctx.identity().ident_hash();
            if pool == own {
                return true;
            }
            let now = now_ms();
            let min_hops = if ctx.config().client_in_hops.unwrap_or(3) <= 1 {
                1
            } else {
                2
            };
            let g = self.inner.lock().await;
            g.inbound.values().any(|t| {
                if Self::tunnel_expiring(t.created_ms, now) {
                    return false;
                }
                t.pool == pool || (t.pool == own && t.hops.len() >= min_hops)
            })
        }
        #[cfg(not(feature = "spec-tunnels"))]
        {
            let _ = (ctx, pool);
            true
        }
    }

    /// A fast check whether an inbound build of `pool` has an anonymous wrapper
    /// path: the exploratory pool can bootstrap directly, while a client pool needs
    /// a non-expiring outbound tunnel of its own or a long-enough exploratory
    /// wrapper. It mirrors [`Self::pick_build_wrapper`] without advancing its
    /// round-robin cursor.
    pub(crate) async fn can_build_inbound(&self, ctx: &RouterContext, pool: PoolId) -> bool {
        #[cfg(feature = "spec-tunnels")]
        {
            let own = *ctx.identity().ident_hash();
            if pool == own {
                return true;
            }
            let now = now_ms();
            let cfg = ctx.config();
            let client_out = cfg.client_out_hops.unwrap_or(3).max(1);
            let exploratory_out = cfg.exploratory_out_hops.unwrap_or(3).max(1);
            let min_hops = if client_out <= 1 && exploratory_out <= 1 {
                1
            } else {
                2
            };
            let g = self.inner.lock().await;
            g.active.values().any(|t| {
                if Self::tunnel_expiring(t.created_ms, now) {
                    return false;
                }
                (t.pool == pool && !t.hop_meta.is_empty())
                    || (t.pool == own && t.hop_meta.len() >= min_hops)
            })
        }
        #[cfg(not(feature = "spec-tunnels"))]
        {
            let _ = (ctx, pool);
            true
        }
    }

    /// Counts an outbound build skipped because no reply inbound tunnel exists yet
    /// (once per deferred direction, not per retry).
    pub(crate) async fn note_build_skipped_no_reply(&self) {
        self.inner.lock().await.build_skipped_no_reply += 1;
    }

    /// Counts an inbound build skipped because no outbound wrapper exists yet (once
    /// per deferred direction, not per retry).
    pub(crate) async fn note_build_no_wrapper(&self) {
        self.inner.lock().await.builds_no_wrapper += 1;
    }

    /// Sends one build request, anonymously when it is an inbound one.
    ///
    /// An inbound tunnel's gateway is published in every lease, so a request that reaches it directly from this router's address links the destination to the router. The reference behavior sends the request through an established outbound tunnel, and the other published path uses a paired or exploratory outbound tunnel; the direct transport stays only for the exploratory pool's own bootstrap, when no outbound tunnel exists yet. A client-pool request with no anonymous path is refused instead of leaking.
    #[allow(clippy::too_many_arguments)] // One call shape serves both record formats.
    async fn send_build_request(
        &self,
        ctx: &RouterContext,
        pool: PoolId,
        is_inbound: bool,
        gateway_ident: [u8; 32],
        first_hop: &[u8; 32],
        msg: I2npMessage,
        msg_id: u32,
        exp: u64,
        gateway_encryption_pub: Option<[u8; 32]>,
    ) -> Result<DialOutcome> {
        #[cfg(feature = "spec-tunnels")]
        if is_inbound {
            if let Some((wrapper_id, wrapper_first, wrapper_pool, wrapper_endpoint_ident)) =
                self.pick_build_wrapper(ctx, pool).await
            {
                let bytes = if msg.msg_type == I2npMessageType::ShortTunnelBuild
                    && gateway_ident != wrapper_endpoint_ident
                {
                    match gateway_encryption_pub {
                        Some(enc_pub) => {
                            let exp_secs = (exp / 1000).min(u32::MAX as u64) as u32;
                            let payload = i2p_i2np::garlic::wrap_router_garlic(
                                &enc_pub,
                                I2npMessageType::ShortTunnelBuild as u8,
                                msg_id,
                                exp_secs,
                                &msg.payload,
                                &mut rand::rng(),
                            );
                            let garlic = I2npMessage {
                                msg_type: I2npMessageType::Garlic,
                                payload,
                            };
                            garlic.encode_full(next_message_id(), exp).to_vec()
                        }
                        None => msg.encode_full(msg_id, exp).to_vec(),
                    }
                } else {
                    // A classic `VariableTunnelBuild` is not garlic-wrapped, and when the wrapper OBEP is also the IBGW the gateway receives the request as it is.
                    msg.encode_full(msg_id, exp).to_vec()
                };
                self.send_tunnel_data_with_delivery(
                    ctx,
                    wrapper_first,
                    wrapper_id,
                    &wrapper_pool,
                    TunnelDelivery::Router {
                        hash: gateway_ident,
                    },
                    bytes,
                )
                .await?;
                self.inner.lock().await.builds_wrapped += 1;
                return Ok(DialOutcome::Sent);
            }
            if pool != *ctx.identity().ident_hash() {
                self.inner.lock().await.builds_no_wrapper += 1;
                anyhow::bail!(
                    "inbound build has no outbound tunnel to hide its origin (TUN-02)"
                );
            }
        }
        #[cfg(not(feature = "spec-tunnels"))]
        let _ = (pool, is_inbound, gateway_ident, gateway_encryption_pub);
        Ok(self
            .send_with_dial_class(
                ctx,
                first_hop,
                I2npOutbound::Forced { msg, msg_id, exp },
                SendClass::Build,
            )
            .await)
    }

    /// Precomputes the per-hop layer ciphers of an outbound tunnel, with `hop_meta` in gateway-to-endpoint order; they are built once per tunnel and shared by every send through it.
    #[cfg(feature = "spec-tunnels")]
    fn layer_ciphers(hop_meta: &[HopMeta]) -> Arc<Vec<i2p_crypto::tunnel_crypto::LayerCipher>> {
        Arc::new(
            hop_meta
                .iter()
                .map(|h| i2p_crypto::tunnel_crypto::LayerCipher::new(&h.layer_key, &h.layer_iv_key))
                .collect(),
        )
    }

    /// Chains hop tunnel IDs in the manner of the standard hop configuration: every hop forwards using the next hop's own receive ID (`nextTunnelID = next->tunnelID`), and this value is what each build record carries as `NextTunnelID`, while the inbound last hop is not a forwarder to another hop at all.
    ///
    /// That inbound last hop instead delivers to the creator, which is us, on a fresh random ID that we listen on, the same identity that a fresh `SetNextIdent` gives it; the outbound last hop keeps its reply-hop values, already set by the reply-hop semantics before this call.
    fn chain_hop_tunnel_ids(hops: &mut [BuildHop], is_inbound: bool, rng: &mut impl rand::Rng) {
        for i in 0..hops.len().saturating_sub(1) {
            hops[i].next_tunnel_id = hops[i + 1].tunnel_id;
        }
        if is_inbound {
            if let Some(last) = hops.last_mut() {
                last.next_tunnel_id = rng.next_u32().max(1);
            }
        }
    }

    /// This initiates a standard I2P tunnel build using ECIES-X25519-AEAD-Ratchet request records with the reply onion, with every record laid out as the Tunnel Creation ECIES specification requires.
    #[allow(clippy::too_many_arguments)]
    async fn initiate_standard_build(
        &self,
        ctx: &RouterContext,
        netdb: &NetDb,
        first_hop: [u8; 32],
        peer_chain: Vec<[u8; 32]>,
        is_inbound: bool,
        pool: PoolId,
        bandwidth_request: Option<TunnelBandwidthRequest>,
    ) -> Result<TunnelBuildHandle> {
        use rand::Rng;
        let n = peer_chain.len();
        let own_hash = *ctx.identity().ident_hash();
        // Resolves each hop's ident hash through its RouterInfo; `peer_chain` holds transport peer keys, which are public keys rather than NetDB RouterHashes, so they are looked up through the secondary index.
        let mut hops: Vec<BuildHop> = Vec::with_capacity(n);
        let mut hop_versions: Vec<String> = Vec::with_capacity(n);
        // Short-record builds are used when every hop supports them: a key type of ECIES and a version of at least 0.9.51.
        #[cfg(feature = "spec-tunnels")]
        let mut short_ok = true;
        for i in 0..n {
            let ri = netdb.get(&peer_chain[i]).await.ok_or_else(|| {
                anyhow::anyhow!(
                    "no RouterInfo for tunnel hop {i} (peer {})",
                    hex::encode(&peer_chain[i][..8])
                )
            })?;
            if ri.identity.crypto_key_type()
                != i2p_core::identity::CRYPTO_KEY_TYPE_ECIES_X25519_AEAD
            {
                anyhow::bail!("tunnel hop is not ECIES-X25519 (ElGamal unsupported)");
            }
            #[cfg(feature = "spec-tunnels")]
            if !ri
                .version_tuple()
                .is_some_and(|v| v >= NETDB_MIN_SHORT_TUNNEL_BUILD_VERSION)
            {
                short_ok = false;
            }
            // The record is AEAD-encrypted to the hop's X25519 static key, not to the NetDB key.
            let mut encryption_pub = [0u8; 32];
            encryption_pub.copy_from_slice(ri.identity.crypto_key());
            let next_ident = if i + 1 < n {
                netdb
                    .get(&peer_chain[i + 1])
                    .await
                    .map(|r| *r.identity.ident_hash())
                    .unwrap_or([0u8; 32])
            } else {
                // The endpoint replies to the creator, which is us, by sending the response wrapped in `TunnelGateway` directly to this ident hash, following the `SetReplyHop` and `SetNextIdent` semantics.
                *ctx.identity().ident_hash()
            };
            let is_endpoint = !is_inbound && i + 1 == n;
            hops.push(BuildHop {
                to_peer: *ri.identity.ident_hash(),
                encryption_pub,
                tunnel_id: 0,
                next_tunnel_id: 0,
                next_ident,
                // Only inbound tunnels mark the first hop as gateway; outbound builds enter the tunnel directly from the creator. Only outbound last hops carry the ENDPOINT flag, and inbound last hops remain participants that forward `TunnelData` to the creator.
                is_gateway: is_inbound && i == 0,
                is_endpoint,
            });
            hop_versions.push(
                ri.properties
                    .get("router.version")
                    .cloned()
                    .unwrap_or_default(),
            );
        }
        // The reply hop for outbound builds is an established inbound tunnel when one exists, otherwise the local zero-hop tunnel; the endpoint, marked `0x40`, sends the build reply wrapped in `TunnelGateway` to this hop.
        #[cfg(feature = "spec-tunnels")]
        let mut reply_path: Option<ReplyHop> = None;
        if !is_inbound {
            let Some(reply) = self.reply_hop(ctx, pool).await else {
                anyhow::bail!("no inbound tunnel in this pool to carry the build reply");
            };
            if let Some(last) = hops.last_mut() {
                last.next_ident = reply.reply_ident;
                last.next_tunnel_id = reply.reply_tunnel_id;
            }
            #[cfg(feature = "spec-tunnels")]
            {
                reply_path = Some(reply);
            }
        }
        {
            let mut rng = rand::rng();
            // Each hop's own receive ID, drawn at random when the hop configuration is constructed.
            for h in hops.iter_mut() {
                h.tunnel_id = rng.next_u32().max(1);
            }
            // Chains the hops by the `SetNext` and `SetNextIdent` semantics; the invariant is documented on `chain_hop_tunnel_ids`.
            Self::chain_hop_tunnel_ids(&mut hops, is_inbound, &mut rng);
        }
        let msg_id = next_message_id();
        let now_minutes = (now_ms() / 1000 / 60) as u32;
        // A short build uses 218-byte records whose layer, reply, and garlic keys derive from each hop's ECIES handshake, with a local reply for inbound builds and a tag-garlic reply for outbound builds.
        #[cfg(feature = "spec-tunnels")]
        if short_ok {
            return self
                .initiate_short_build(
                    ctx,
                    &hops,
                    &peer_chain,
                    &hop_versions,
                    &first_hop,
                    is_inbound,
                    pool,
                    msg_id,
                    now_minutes,
                    reply_path,
                    bandwidth_request,
                )
                .await;
        }
        let hops_owned = hops.clone();
        let (hop_onions, record_hop_of, records, phony_check, send_ids) =
            crate::context::run_crypto_blocking(move || {
                use rand::seq::SliceRandom;
                use rand::Rng;
                let mut rng = rand::rng();
                let mut hop_onions: Vec<EncryptedHop> = Vec::with_capacity(n);
                let mut send_ids: Vec<u32> = Vec::with_capacity(n);
                for (i, h) in hops_owned.iter().enumerate() {
                    // The last real hop, in both directions, sets the reply message ID, which is how the creator's pending build is matched; every other hop randomizes it.
                    let send_msg_id = if i + 1 == n {
                        msg_id
                    } else {
                        rng.next_u32().max(1)
                    };
                    send_ids.push(send_msg_id);
                    // Under Proposal 168, `l` applies only to the IBGW, where `is_gateway == true`.
                    let hop_bw = bandwidth_request
                        .map(|r| TunnelBandwidthRequest {
                            min_kbps: r.min_kbps,
                            req_kbps: r.req_kbps,
                            limit_kbps: if h.is_gateway { r.limit_kbps } else { None },
                        })
                        .unwrap_or_default();
                    hop_onions.push(encrypt_request_record_with_options(
                        h,
                        send_msg_id,
                        now_minutes,
                        hop_bw,
                        &mut rng,
                    ));
                }
                // An inbound build with fewer than `MAX_NUM_RECORDS` hops gets one phony hop; the message then carries 4 records up to 4 hops including the phony one, or 8 beyond that (`STANDARD_NUM_RECORDS` / `MAX_NUM_RECORDS`).
                let insert_phony = is_inbound && n < MAX_NUM_RECORDS;
                let num_records = if n + usize::from(insert_phony) <= STANDARD_NUM_RECORDS {
                    STANDARD_NUM_RECORDS
                } else {
                    MAX_NUM_RECORDS
                };
                let mut indices: Vec<usize> = (0..num_records).collect();
                indices.shuffle(&mut rng);
                let mut record_hop_of = vec![usize::MAX; num_records];
                for (hop_i, &rec_idx) in indices.iter().enumerate().take(n) {
                    record_hop_of[rec_idx] = hop_i;
                }
                let mut records: Vec<[u8; 528]> = vec![[0u8; 528]; num_records];
                for (hop_i, &rec_idx) in indices.iter().enumerate().take(n) {
                    records[rec_idx] = hop_onions[hop_i].record;
                }
                let mut phony_check = None;
                if insert_phony {
                    let rec_idx = indices[n];
                    record_hop_of[rec_idx] = n;
                    records[rec_idx] =
                        i2p_i2np::tunnel_build::create_phony_long_record(&own_hash, &mut rng);
                    phony_check = Some(PhonyCheck::from_record(rec_idx, &records[rec_idx]));
                }
                for j in 0..num_records {
                    if record_hop_of[j] == usize::MAX {
                        rng.fill_bytes(&mut records[j]);
                    }
                }
                apply_request_onion(&mut records, num_records, &record_hop_of, &hop_onions);
                (hop_onions, record_hop_of, records, phony_check, send_ids)
            })
            .await;
        debug!(
            id = msg_id,
            is_inbound,
            ?send_ids,
            "build record send msg ids"
        );

        for (hop_i, e) in hop_onions.iter().enumerate() {
            tracing::debug!(
                target: "ntcp2::wire",
                hop = hop_i,
                to_peer = %hex::encode(&e.record[..16]),
                sepk = %hex::encode(&e.record[16..48]),
                "tunnel build record (head)"
            );
            tracing::trace!(
                target: "ntcp2::wire",
                hop = hop_i,
                record = %hex::encode(e.record),
                "tunnel build record (full hex)"
            );
        }

        let build = VariableTunnelBuildMsg {
            records: records.iter().map(|r| TunnelBuildRecord(*r)).collect(),
        };
        let i2np = I2npMessage {
            msg_type: I2npMessageType::VariableTunnelBuild,
            payload: build.encode(),
        };
        let exp = default_expiration();

        let hop_meta: Vec<HopMeta> = hops
            .iter()
            .zip(hop_onions.iter())
            .zip(peer_chain.iter())
            .zip(hop_versions.iter())
            .map(|(((h, e), pk), v)| HopMeta {
                tunnel_id: h.tunnel_id,
                next_tunnel_id: h.next_tunnel_id,
                peer_key: *pk,
                layer_key: e.layer_key,
                layer_iv_key: e.layer_iv_key,
                version: v.clone(),
            })
            .collect();
        let ot = OutboundTunnel {
            id: msg_id,
            pool,
            statuses: Vec::new(),
            created_ms: now_ms(),
            promoted_ms: None,
            generation: next_tunnel_generation(),
            sent_msgs: 0,
            send_failed: 0,
            hop_onions: hop_onions.clone(),
            record_hop_of: record_hop_of.clone(),
            layer_keys: Self::layer_ciphers(&hop_meta),
            hop_meta: hop_meta.clone(),
            short_keys: None,
        };
        let mut g = self.inner.lock().await;
        g.builds_started += 1;
        build_cohort_mut(&mut g, is_inbound, true).started += 1;
        #[cfg(feature = "spec-tunnels")]
        if is_inbound {
            // Inbound builds are tracked separately because their completion signal is the reply forwarded back by the last hop, not a `VariableTunnelBuildReply`.
            let last = hop_meta.last().expect("hops non-empty");
            g.insert_pending_inbound(
                msg_id,
                PendingInbound {
                    pool,
                    gateway_ident: hops[0].to_peer,
                    gateway_tunnel_id: hops[0].tunnel_id,
                    endpoint_tunnel_id: last.next_tunnel_id,
                    hop_onions: Arc::new(hop_onions),
                    record_hop_of: Arc::new(record_hop_of),
                    hop_meta,
                    created_ms: now_ms(),
                    short_keys: None,
                    phony_check,
                },
            );
        }
        #[cfg(feature = "spec-tunnels")]
        if !is_inbound {
            g.pending.insert(msg_id, ot);
        }
        #[cfg(not(feature = "spec-tunnels"))]
        {
            g.pending.insert(msg_id, ot);
        }
        if let Some(min_bw) = bandwidth_request.and_then(|r| r.min_kbps) {
            g.requested_min_bw_kbps.insert(msg_id, min_bw);
        }
        // The pending state is reserved *before* the request can reach a transport,
        // so a reply processed while `send_with_dial` is still in progress, as with
        // a slow session pump and a fast hop, finds this state and is verified by
        // the normal onion unwinding instead of being dropped as unknown.
        let token = reserve_build(&mut g, msg_id, is_inbound, false, None);
        drop(g);

        let outcome = match self
            .send_build_request(
                ctx,
                pool,
                is_inbound,
                hops[0].to_peer,
                &first_hop,
                i2np,
                msg_id,
                exp,
                None,
            )
            .await
        {
            Ok(outcome) => outcome,
            Err(e) => {
                // The request never reached a hop, so only this reservation is
                // released.
                self.rollback_build(msg_id, token).await;
                return Err(e);
            }
        };
        if outcome == DialOutcome::Refused {
            // Only this reservation is released; the request never reached a hop,
            // so the refusal is local rather than remote.
            self.rollback_build(msg_id, token).await;
            anyhow::bail!("tunnel build first hop unreachable: no session and queue full");
        }
        self.note_build_sent(msg_id, token, outcome).await;
        info!(
            id = msg_id,
            hops = peer_chain.len(),
            is_inbound,
            "initiated tunnel build (standard ECIES records)"
        );
        debug!(
            id = msg_id,
            first_hop = ?first_hop,
            chain = ?peer_chain,
            "standard build request sent to gateway"
        );
        Ok(TunnelBuildHandle {
            msg_id,
            gateway_tunnel_id: hops[0].tunnel_id,
        })
    }

    /// A short-record build whose records are 218 bytes and carry no per-hop key material: the layer, reply, and garlic keys are derived from each hop's ECIES handshake (`SMTunnelReplyKey`, `SMTunnelLayerKey`, `TunnelLayerIVKey`, and `RGarlicKeyAndTag`). Reply routing follows the published convention: in an inbound build, the last hop has no endpoint flag and forwards the reply onion back to us as a `ShortTunnelBuild` whose message ID is the reply ID, the local reply endpoint; in an outbound build, the endpoint marked `0x40` sends a `ShortTunnelBuildReply` wrapped in a tag garlic, with the key and tag registered here through `submit_short_reply_key`, to the reply route chosen by `reply_hop`.
    #[allow(clippy::too_many_arguments)] // This protocol plumbing is kept in one-to-one correspondence with the published call.
    #[cfg(feature = "spec-tunnels")]
    async fn initiate_short_build(
        &self,
        ctx: &RouterContext,
        hops: &[BuildHop],
        peer_chain: &[[u8; 32]],
        hop_versions: &[String],
        first_hop: &[u8; 32],
        is_inbound: bool,
        pool: PoolId,
        msg_id: u32,
        now_minutes: u32,
        reply_path: Option<ReplyHop>,
        bandwidth_request: Option<TunnelBandwidthRequest>,
    ) -> Result<TunnelBuildHandle> {
        let n = hops.len();
        let own_hash = *ctx.identity().ident_hash();
        let hops_owned = hops.to_vec();
        let (short_keys, onions, record_hop_of, records, phony_check, send_ids) =
            crate::context::run_crypto_blocking(move || {
                use rand::seq::SliceRandom;
                use rand::Rng;
                let mut rng = rand::rng();
                let mut short_keys: Vec<ShortHopKeys> = Vec::with_capacity(n);
                let mut onions: Vec<[u8; i2p_i2np::msg::SHORT_TUNNEL_BUILD_RECORD_SIZE]> =
                    Vec::with_capacity(n);
                let mut send_ids: Vec<u32> = Vec::with_capacity(n);
                for (i, h) in hops_owned.iter().enumerate() {
                    // The last real hop, in both directions, sets the reply message ID; every other hop randomizes it.
                    let send_msg_id = if i + 1 == n {
                        msg_id
                    } else {
                        rng.next_u32().max(1)
                    };
                    send_ids.push(send_msg_id);
                    let hop_bw = bandwidth_request
                        .map(|r| TunnelBandwidthRequest {
                            min_kbps: r.min_kbps,
                            req_kbps: r.req_kbps,
                            limit_kbps: if h.is_gateway { r.limit_kbps } else { None },
                        })
                        .unwrap_or_default();
                    let (rec, keys) = encrypt_short_request_record_with_options(
                        h,
                        send_msg_id,
                        now_minutes,
                        hop_bw,
                        &mut rng,
                    );
                    onions.push(rec);
                    short_keys.push(keys);
                }
                let insert_phony = is_inbound && n < MAX_NUM_RECORDS;
                let num_records = if n + usize::from(insert_phony) <= STANDARD_NUM_RECORDS {
                    STANDARD_NUM_RECORDS
                } else {
                    MAX_NUM_RECORDS
                };
                let mut indices: Vec<usize> = (0..num_records).collect();
                indices.shuffle(&mut rng);
                let mut record_hop_of = vec![usize::MAX; num_records];
                let mut records: Vec<[u8; i2p_i2np::msg::SHORT_TUNNEL_BUILD_RECORD_SIZE]> =
                    vec![[0u8; i2p_i2np::msg::SHORT_TUNNEL_BUILD_RECORD_SIZE]; num_records];
                for (hop_i, &rec_idx) in indices.iter().enumerate().take(n) {
                    record_hop_of[rec_idx] = hop_i;
                    records[rec_idx] = onions[hop_i];
                }
                let mut phony_check = None;
                if insert_phony {
                    let rec_idx = indices[n];
                    record_hop_of[rec_idx] = n;
                    records[rec_idx] =
                        i2p_i2np::tunnel_build::create_phony_short_record(&own_hash, &mut rng);
                    phony_check = Some(PhonyCheck::from_record(rec_idx, &records[rec_idx]));
                }
                for j in 0..num_records {
                    if record_hop_of[j] == usize::MAX {
                        rng.fill_bytes(&mut records[j]);
                    }
                }
                apply_short_request_onion(&mut records, num_records, &record_hop_of, &short_keys);
                (short_keys, onions, record_hop_of, records, phony_check, send_ids)
            })
            .await;
        debug!(
            id = msg_id,
            is_inbound,
            ?send_ids,
            "short build record send msg ids"
        );
        for (hop_i, rec) in onions.iter().enumerate() {
            tracing::trace!(
                target: "ntcp2::wire",
                hop = hop_i,
                record = %hex::encode(rec),
                "short tunnel build record (full hex)"
            );
        }
        // Outbound replies arrive tag-garlic wrapped, so the endpoint garlic key
        // must be registered before the reply can be decrypted. The registration is
        // skipped when the reply IBGW is itself the last hop: the endpoint then
        // injects the raw reply into the local reply tunnel instead of wrapping it
        // in a tag garlic, so no one-time key is expected. The one-time reply key
        // is registered before the request can leave, and the reservation keeps its
        // tag so a local refusal releases exactly this key; the entry is also bound
        // to the reply pool and the attempt token.
        let mut garlic_tag = None;
        if !is_inbound {
            if let Some(last) = hops.last() {
                if last.to_peer != last.next_ident {
                    if let Some(k) = short_keys.last() {
                        garlic_tag = Some(k.garlic_tag);
                    }
                } else {
                    debug!(
                        id = msg_id,
                        "short outbound: reply IBGW is the endpoint — garlic key not registered"
                    );
                }
            }
        }
        let pending_reply_key = if garlic_tag.is_some() {
            short_keys.last().map(|k| (k.garlic_tag, k.garlic_key))
        } else {
            None
        };
        let build = ShortTunnelBuildMsg { records };
        let i2np = I2npMessage {
            msg_type: I2npMessageType::ShortTunnelBuild,
            payload: build.encode(),
        };
        let exp = default_expiration();

        let hop_meta: Vec<HopMeta> = hops
            .iter()
            .zip(short_keys.iter())
            .zip(peer_chain.iter())
            .zip(hop_versions.iter())
            .map(|(((h, k), pk), v)| HopMeta {
                tunnel_id: h.tunnel_id,
                next_tunnel_id: h.next_tunnel_id,
                peer_key: *pk,
                layer_key: k.layer_key,
                layer_iv_key: k.iv_key,
                version: v.clone(),
            })
            .collect();
        // Tunnel-data layers use the derived AES keys, since short records carry `LAYER_ENCRYPTION_TYPE = 0`.
        let ot = OutboundTunnel {
            id: msg_id,
            pool,
            statuses: Vec::new(),
            created_ms: now_ms(),
            promoted_ms: None,
            generation: next_tunnel_generation(),
            sent_msgs: 0,
            send_failed: 0,
            hop_onions: Vec::new(),
            record_hop_of: record_hop_of.clone(),
            layer_keys: Self::layer_ciphers(&hop_meta),
            hop_meta: hop_meta.clone(),
            short_keys: Some(short_keys.clone()),
        };
        let mut g = self.inner.lock().await;
        g.builds_started += 1;
        build_cohort_mut(&mut g, is_inbound, false).started += 1;
        if let Some(hop) = reply_path {
            if !is_inbound {
                g.short_reply_stats[hop.path_kind.index()].started += 1;
            }
        }
        if is_inbound {
            let last = hop_meta.last().expect("hops non-empty");
            g.insert_pending_inbound(
                msg_id,
                PendingInbound {
                    pool,
                    gateway_ident: hops[0].to_peer,
                    gateway_tunnel_id: hops[0].tunnel_id,
                    endpoint_tunnel_id: last.next_tunnel_id,
                    hop_onions: Arc::new(Vec::new()),
                    record_hop_of: Arc::new(record_hop_of),
                    hop_meta,
                    created_ms: now_ms(),
                    short_keys: Some(Arc::new(short_keys)),
                    phony_check,
                },
            );
        } else {
            g.pending.insert(msg_id, ot);
        }
        if let Some(min_bw) = bandwidth_request.and_then(|r| r.min_kbps) {
            g.requested_min_bw_kbps.insert(msg_id, min_bw);
        }
        // As in `initiate_standard_build`, the pending state is published before
        // the request can reach a transport.
        let token = reserve_build(&mut g, msg_id, is_inbound, true, garlic_tag);
        if let Some(attempt) = g.builds_in_flight.get_mut(&msg_id) {
            attempt.reply_kind = reply_path.map(|hop| hop.path_kind);
        }
        drop(g);
        if let (Some(hop), Some((tag, key))) = (reply_path, pending_reply_key) {
            if !is_inbound {
                self.submit_short_reply_key(tag, key, hop.reply_pool, msg_id, token, hop.path_kind)
                    .await;
            }
        }

        let outcome = match self
            .send_build_request(
                ctx,
                pool,
                is_inbound,
                hops[0].to_peer,
                first_hop,
                i2np,
                msg_id,
                exp,
                hops.first().map(|h| h.encryption_pub),
            )
            .await
        {
            Ok(outcome) => outcome,
            Err(e) => {
                self.rollback_build(msg_id, token).await;
                return Err(e);
            }
        };
        if outcome == DialOutcome::Refused {
            self.rollback_build(msg_id, token).await;
            anyhow::bail!("short tunnel build first hop unreachable: no session and queue full");
        }
        self.note_build_sent(msg_id, token, outcome).await;
        info!(
            id = msg_id,
            hops = n,
            is_inbound,
            "initiated tunnel build (short ECIES records)"
        );
        Ok(TunnelBuildHandle {
            msg_id,
            gateway_tunnel_id: hops[0].tunnel_id,
        })
    }

    /// Handles a build reply by unwinding the reply onion and promoting the pending tunnel when every hop accepted. It covers both outbound builds, whose direct `VariableTunnelBuildReply` or gateway-routed reply is sent by endpoint `0x40` and tracked in `pending`, and inbound builds, where the last hop forwards the reply onion back as a `VariableTunnelBuild` whose message ID equals the reply message ID and which are tracked in `pending_inbound`.
    ///
    /// The `matched_by_aead` flag marks a reply recognized by unwinding its onion
    /// because the message ID was not ours, as when a hop rewrote it; the two match
    /// counters are mutually exclusive, and `build_match_by_id` counts direct ID
    /// hits only.
    ///
    /// An outbound build reply (`TunnelBuildReply`, `VariableTunnelBuildReply`, or
    /// `ShortTunnelBuildReply`) may be accepted directly from a transport peer
    /// (`DirectPeer`, not through a tunnel) only when its reply path is not a
    /// tunnel and it expects no one-time tag-garlic reply: builds whose reply path
    /// is a tunnel (`OwnClient` or `BorrowedExploratory`) or that expect a one-time
    /// tag-garlic reply must never be completed or disturbed by a direct transport
    /// message, so only a `LocalZeroHop` build without a tag-garlic key, or an
    /// unreserved test fixture, may accept a direct reply.
    pub async fn accepts_direct_build_reply(&self, msg_id: u32) -> bool {
        let g = self.inner.lock().await;
        if !g.pending.contains_key(&msg_id) {
            return false;
        }
        match g.builds_in_flight.get(&msg_id) {
            Some(attempt) => {
                attempt.reply_kind == Some(ReplyPathKind::LocalZeroHop)
                    && attempt.garlic_tag.is_none()
            }
            None => true,
        }
    }

    /// Handles build reply records in the standard 528-byte onion form: unwinds all
    /// hop layers and promotes the pending tunnel when every real hop accepted,
    /// returning the pool of the tunnel promoted by this reply so the caller can
    /// give a fresh client tunnel its first quality sample right away.
    pub async fn handle_build_reply_records(
        &self,
        msg_id: u32,
        records: Vec<TunnelBuildRecord>,
        profiles: &crate::profiles::PeerProfiles,
        matched_by_aead: bool,
    ) -> Option<PoolId> {
        self.handle_build_reply_records_checked(msg_id, records, profiles, matched_by_aead)
            .await
            .1
    }

    /// Records a Proposal 168 requested minimum bandwidth `m` in KBps for an in-flight build so that reply verification enforces `b >= m`.
    #[cfg(feature = "spec-tunnels")]
    pub async fn set_pending_min_bw(&self, build_id: u32, min_kbps: u32) {
        if min_kbps > 0 {
            self.inner
                .lock()
                .await
                .requested_min_bw_kbps
                .insert(build_id, min_kbps);
        }
    }

    /// This is the estimated available bandwidth `b` in KBps, the bottleneck minimum across hops, reported through Proposal 168 for an established tunnel when any hop advertised `b`.
    #[cfg(feature = "spec-tunnels")]
    pub async fn allocated_bandwidth_kbps(&self, build_id: u32) -> Option<u32> {
        self.inner
            .lock()
            .await
            .allocated_bw_kbps
            .get(&build_id)
            .copied()
    }

    /// Evaluates Proposal 168 reply bandwidth estimates across real hops, returning `Err(hop_index)` when a hop returned `b < requested_min_bw` and `Ok(min_allocated_b)` otherwise.
    #[cfg(feature = "spec-tunnels")]
    fn check_prop168_reply_bw(
        record_hop_of: &[usize],
        hop_count: usize,
        replies: &[BuildReplyRecord],
        min_bw_kbps: Option<u32>,
    ) -> std::result::Result<Option<u32>, usize> {
        let mut allocated: Option<u32> = None;
        for (rec_idx, &hop_idx) in record_hop_of.iter().enumerate() {
            if hop_idx >= hop_count {
                continue;
            }
            let Some(rep) = replies.get(rec_idx) else {
                continue;
            };
            if let Some(avail) = rep.avail_bw_kbps {
                if let Some(min_req) = min_bw_kbps {
                    if avail < min_req {
                        return Err(hop_idx);
                    }
                }
                allocated = Some(allocated.map_or(avail, |cur| cur.min(avail)));
            }
        }
        Ok(allocated)
    }

    /// This is the internal form of [`Self::handle_build_reply_records`] that returns `(authenticated_and_consumed, promoted_pool)`.
    async fn handle_build_reply_records_checked(
        &self,
        msg_id: u32,
        records: Vec<TunnelBuildRecord>,
        profiles: &crate::profiles::PeerProfiles,
        matched_by_aead: bool,
    ) -> (bool, Option<PoolId>) {
        #[cfg(feature = "spec-tunnels")]
        {
            // Snapshots only the cryptographic unwind material under one short
            // lock; short builds complete through
            // `handle_short_build_reply_records`.
            type ReplyCandidate = (bool, Arc<Vec<usize>>, Arc<Vec<EncryptedHop>>, Option<PhonyCheck>);
            let candidate: Option<ReplyCandidate> = {
                let g = self.inner.lock().await;
                if let Some(t) = g.pending.get(&msg_id) {
                    if t.short_keys.is_some() {
                        return (false, None);
                    }
                    Some((false, Arc::new(t.record_hop_of.clone()), Arc::new(t.hop_onions.clone()), None))
                } else if let Some(t) = g.pending_inbound.get(&msg_id) {
                    if t.short_keys.is_some() {
                        return (false, None);
                    }
                    Some((true, Arc::clone(&t.record_hop_of), Arc::clone(&t.hop_onions), t.phony_check))
                } else {
                    None
                }
            };
            let Some((is_inbound, record_hop_of, hop_onions, phony_check)) = candidate else {
                return (false, None);
            };
            // The mandatory inbound phony record integrity is verified before the
            // reply is accepted.
            if let Some(pc) = phony_check {
                if !records.get(pc.slot).is_some_and(|r| pc.verify(&r.0)) {
                    tracing::warn!(
                        id = msg_id,
                        slot = pc.slot,
                        "tunnel build reply phony record corrupted; ignoring reply"
                    );
                    return (false, None);
                }
            }
            let mut recs: Vec<[u8; 528]> = records.iter().map(|r| r.0).collect();
            let num = recs.len();
            let replies =
                match process_build_response_with_options(&mut recs, num, &record_hop_of, &hop_onions)
                {
                    Ok(replies) => replies,
                    Err(e) => {
                        // An unauthenticated packet must not retire the waiting
                        // build or consume its reservation.
                        tracing::warn!(
                            id = msg_id,
                            inbound = is_inbound,
                            error = e,
                            "tunnel build reply onion unwind failed; ignoring unauthenticated reply"
                        );
                        return (false, None);
                    }
                };
            self.apply_unwound_build_reply(
                msg_id,
                is_inbound,
                &records,
                replies,
                profiles,
                matched_by_aead,
            )
            .await
        }
        #[cfg(not(feature = "spec-tunnels"))]
        {
            let _ = (msg_id, records, profiles, matched_by_aead);
            (false, None)
        }
    }

    /// Applies already-authenticated long-build reply return codes under one
    /// `TunnelManagerInner` lock, then updates peer profiles outside the lock (/
    /// Proposal 168).
    #[cfg(feature = "spec-tunnels")]
    async fn apply_unwound_build_reply(
        &self,
        msg_id: u32,
        is_inbound: bool,
        records: &[TunnelBuildRecord],
        replies: Vec<BuildReplyRecord>,
        profiles: &crate::profiles::PeerProfiles,
        matched_by_aead: bool,
    ) -> (bool, Option<PoolId>) {
        let mut promoted_pool: Option<PoolId> = None;
        let mut first_inbound_promotion = false;
        let mut profile_rets: Vec<([u8; 32], u8)> = Vec::new();
        {
            let mut g = self.inner.lock().await;
            let requested_min_bw = g.requested_min_bw_kbps.remove(&msg_id);
            if !is_inbound {
                let Some(t) = g.pending.get(&msg_id) else {
                    // A concurrent reply has already settled this build.
                    return (false, None);
                };
                let real: Vec<u8> = t
                    .record_hop_of
                    .iter()
                    .enumerate()
                    .filter(|(_, &h)| h < t.hop_meta.len())
                    .map(|(rec_idx, _)| replies[rec_idx].ret)
                    .collect();
                info!(id = msg_id, rets = ?real, "tunnel build reply received (standard onion)");
                for (rec_idx, hop_idx) in t.record_hop_of.iter().enumerate() {
                    if *hop_idx == usize::MAX {
                        continue;
                    }
                    if let Some(hop) = t.hop_meta.get(*hop_idx) {
                        profile_rets.push((hop.peer_key, replies[rec_idx].ret));
                    }
                }
                for (j, rec) in records.iter().enumerate() {
                    tracing::debug!(
                        target: "ntcp2::wire",
                        id = msg_id,
                        record_index = j,
                        head = %hex::encode(&rec.0[..48]),
                        "tunnel build reply record (head)"
                    );
                    tracing::trace!(
                        target: "ntcp2::wire",
                        id = msg_id,
                        record_index = j,
                        record = %hex::encode(rec.0),
                        "tunnel build reply record (full hex)"
                    );
                }
                let bw_check = Self::check_prop168_reply_bw(
                    &t.record_hop_of,
                    t.hop_meta.len(),
                    &replies,
                    requested_min_bw,
                );
                let verdict = match judge_build_rets(&real, t.hop_meta.len()) {
                    Ok(()) => match bw_check {
                        Ok(alloc) => Ok(alloc),
                        Err(bad_hop) => {
                            if let Some(hop) = t.hop_meta.get(bad_hop) {
                                if let Some(entry) =
                                    profile_rets.iter_mut().find(|(pk, _)| *pk == hop.peer_key)
                                {
                                    entry.1 = i2p_i2np::tunnel_build::BUILD_RET_REJECTED;
                                }
                            }
                            Err((bad_hop, 30u8, real.clone()))
                        }
                    },
                    Err(f) => Err(f),
                };
                if matched_by_aead {
                    g.build_match_by_aead += 1;
                } else {
                    g.build_match_by_id += 1;
                }
                note_build_reply(&mut g, msg_id);
                match verdict {
                    Ok(allocated_bw) => {
                        if let Some(mut t) = g.pending.remove(&msg_id) {
                            t.statuses = real;
                            promoted_pool = Some(t.pool);
                            t.promoted_ms = Some(now_ms());
                            g.install_outbound(t);
                            if let Some(bw) = allocated_bw {
                                g.allocated_bw_kbps.insert(msg_id, bw);
                            }
                            g.builds_succeeded += 1;
                            g.builds_ok_out += 1;
                            build_cohort_mut(&mut g, false, true).accepted += 1;
                            info!(
                                id = msg_id,
                                allocated_bw_kbps = ?allocated_bw,
                                "tunnel promoted to active (standard build)"
                            );
                        }
                    }
                    Err((idx, code, st)) => {
                        let removed = g.pending.remove(&msg_id).is_some();
                        if removed {
                            let cohort = build_cohort_mut(&mut g, false, true);
                            if st.is_empty() {
                                cohort.unwind_failed += 1;
                            } else {
                                cohort.explicit_reject += 1;
                            }
                        }
                        info!(id=msg_id, fail_index=idx, code, statuses=?st, removed, "tunnel build failed; removed from pending");
                    }
                }
            } else {
                let Some(t) = g.pending_inbound.get(&msg_id) else {
                    return (false, None);
                };
                let real: Vec<u8> = t
                    .record_hop_of
                    .iter()
                    .enumerate()
                    .filter(|(_, &h)| h < t.hop_meta.len())
                    .map(|(rec_idx, _)| replies[rec_idx].ret)
                    .collect();
                info!(id = msg_id, rets = ?real, "inbound build reply received (forwarded)");
                for (rec_idx, hop_idx) in t.record_hop_of.iter().enumerate() {
                    if *hop_idx == usize::MAX {
                        continue;
                    }
                    if let Some(hop) = t.hop_meta.get(*hop_idx) {
                        profile_rets.push((hop.peer_key, replies[rec_idx].ret));
                    }
                }
                let bw_check = Self::check_prop168_reply_bw(
                    &t.record_hop_of,
                    t.hop_meta.len(),
                    &replies,
                    requested_min_bw,
                );
                let verdict = match judge_build_rets(&real, t.hop_meta.len()) {
                    Ok(()) => match bw_check {
                        Ok(alloc) => Ok(alloc),
                        Err(bad_hop) => {
                            if let Some(hop) = t.hop_meta.get(bad_hop) {
                                if let Some(entry) =
                                    profile_rets.iter_mut().find(|(pk, _)| *pk == hop.peer_key)
                                {
                                    entry.1 = i2p_i2np::tunnel_build::BUILD_RET_REJECTED;
                                }
                            }
                            Err((bad_hop, 30u8, real.clone()))
                        }
                    },
                    Err(f) => Err(f),
                };
                if matched_by_aead {
                    g.build_match_by_aead += 1;
                } else {
                    g.build_match_by_id += 1;
                }
                note_build_reply(&mut g, msg_id);
                match verdict {
                    Ok(allocated_bw) => {
                        if let Some(t) = g.remove_pending_inbound(msg_id) {
                            promoted_pool = Some(t.pool);
                            // The pool's first inbound tunnel unblocks its outbound
                            // builds, which need a reply path, so the caller wakes
                            // the maintenance loop instead of waiting for the next
                            // timer tick.
                            first_inbound_promotion = !g.inbound.values().any(|s| s.pool == t.pool);
                            let state = InboundTunnelState {
                                build_id: msg_id,
                                pool: t.pool,
                                gateway_ident: t.gateway_ident,
                                gateway_tunnel_id: t.gateway_tunnel_id,
                                endpoint_tunnel_id: t.endpoint_tunnel_id,
                                layer_keys: std::sync::Arc::new(
                                    t.hop_meta
                                        .iter()
                                        .map(|h| {
                                            i2p_crypto::tunnel_crypto::LayerCipher::new(
                                                &h.layer_key,
                                                &h.layer_iv_key,
                                            )
                                        })
                                        .collect(),
                                ),
                                hops: t.hop_meta,
                                // The hops began their ten-minute life when the
                                // build request was sent, not when the reply
                                // arrived.
                                created_ms: t.created_ms,
                                promoted_ms: Some(now_ms()),
                                generation: next_tunnel_generation(),
                                received_bytes: 0,
                                received_msgs: 0,
                                delivered_msgs: 0,
                            };
                            // An ID already held as a foreign transit hop would
                            // shadow this endpoint on the data path, so our own
                            // endpoint wins.
                            if self.transit.remove(t.endpoint_tunnel_id) {
                                tracing::warn!(
                                    tid = t.endpoint_tunnel_id,
                                    "inbound endpoint id collided with a transit tunnel; transit entry dropped"
                                );
                            }
                            g.install_inbound(state);
                            if let Some(bw) = allocated_bw {
                                g.allocated_bw_kbps.insert(msg_id, bw);
                            }
                            g.builds_succeeded += 1;
                            build_cohort_mut(&mut g, true, true).accepted += 1;
                            info!(
                                id = msg_id,
                                endpoint_tid = t.endpoint_tunnel_id,
                                gateway_tid = t.gateway_tunnel_id,
                                allocated_bw_kbps = ?allocated_bw,
                                "inbound tunnel established (forwarded build reply)"
                            );
                        }
                    }
                    Err((idx, code, st)) => {
                        let removed = g.remove_pending_inbound(msg_id).is_some();
                        if removed {
                            let cohort = build_cohort_mut(&mut g, true, true);
                            if st.is_empty() {
                                cohort.unwind_failed += 1;
                            } else {
                                cohort.explicit_reject += 1;
                            }
                        }
                        info!(id=msg_id, fail_index=idx, code, statuses=?st, removed, "tunnel build failed; removed from pending");
                    }
                }
            }
        }
        if first_inbound_promotion {
            // A pool that has just received its first inbound tunnel can now get
            // build replies, so the maintenance loop is woken to start its outbound
            // builds now instead of on the next timer tick.
            self.notify_pool_deficit();
        }
        // /, per-hop profile bookkeeping is applied outside the tunnel-manager
        // mutex.
        for (peer_key, ret) in profile_rets {
            profiles.build_response(&peer_key, ret).await;
        }
        (true, promoted_pool)
    }

    /// Tries to process a forwarded `VariableTunnelBuild` as the completion of one
    /// of our pending inbound builds, returning whether the message was consumed
    /// together with the pool of a tunnel it promoted (first-probe kick).
    ///
    /// +, the path takes a lock-free O(1) fast exit when no long inbound builds are
    /// pending, accepts a zero-copy slice input, uses an O(1) `phony`-hint index
    /// lookup for a rewritten `msg_id` with a fallback for phony-less builds,
    /// verifies the phony record by SHA-256 in constant time before the hop unwind,
    /// and keeps all cryptographic unwinds outside `TunnelManagerInner`.
    pub async fn handle_forwarded_inbound_reply(
        &self,
        msg_id: u32,
        records: &[TunnelBuildRecord],
        profiles: &crate::profiles::PeerProfiles,
    ) -> (bool, Option<PoolId>) {
        #[cfg(feature = "spec-tunnels")]
        {
            if self.pending_inbound_long_count.load(Ordering::Acquire) == 0 {
                return (false, None);
            }
            type LongCand = (u32, Arc<Vec<usize>>, Arc<Vec<EncryptedHop>>, Option<PhonyCheck>);
            let (exact, candidates): (Option<LongCand>, Vec<LongCand>) = {
                let g = self.inner.lock().await;
                if g.pending_inbound.is_empty() {
                    return (false, None);
                }
                let exact = g
                    .pending_inbound
                    .get(&msg_id)
                    .filter(|t| t.short_keys.is_none())
                    .map(|t| {
                        (
                            msg_id,
                            Arc::clone(&t.record_hop_of),
                            Arc::clone(&t.hop_onions),
                            t.phony_check,
                        )
                    });
                let mut candidates = Vec::new();
                // O(1) phony-hint probes handle a rewritten msg_id.
                if !g.pending_inbound_phony_long.is_empty() {
                    let mut seen: Vec<u32> = Vec::new();
                    for rec in records {
                        let mut hint = [0u8; 16];
                        hint.copy_from_slice(&rec.0[48..64]);
                        if let Some(ids) = g.pending_inbound_phony_long.get(&hint) {
                            for &id in ids {
                                if id == msg_id || seen.contains(&id) {
                                    continue;
                                }
                                seen.push(id);
                                if let Some(t) = g.pending_inbound.get(&id) {
                                    if t.short_keys.is_none() {
                                        candidates.push((
                                            id,
                                            Arc::clone(&t.record_hop_of),
                                            Arc::clone(&t.hop_onions),
                                            t.phony_check,
                                        ));
                                    }
                                }
                            }
                        }
                    }
                }
                // The fallback serves phony-less pending long builds, such as unit tests.
                for &id in &g.pending_inbound_no_phony_long {
                    if id == msg_id {
                        continue;
                    }
                    if let Some(t) = g.pending_inbound.get(&id) {
                        if t.short_keys.is_none() {
                            candidates.push((
                                id,
                                Arc::clone(&t.record_hop_of),
                                Arc::clone(&t.hop_onions),
                                t.phony_check,
                            ));
                        }
                    }
                }
                (exact, candidates)
            };
            debug!(
                id = msg_id,
                known = exact.is_some(),
                candidates = candidates.len(),
                "forwarded inbound build reply check"
            );
            if let Some((_, record_hop_of, hop_onions, phony_check)) = exact {
                let phony_ok = phony_check.is_none_or(|pc| {
                    records.get(pc.slot).is_some_and(|r| pc.verify(&r.0))
                });
                if !phony_ok {
                    tracing::warn!(
                        id = msg_id,
                        "forwarded inbound build reply phony record corrupted; ignoring reply"
                    );
                } else {
                    let mut recs: Vec<[u8; 528]> = records.iter().map(|r| r.0).collect();
                    let num = recs.len();
                    if let Ok(replies) = process_build_response_with_options(
                        &mut recs,
                        num,
                        &record_hop_of,
                        &hop_onions,
                    ) {
                        let (consumed, promoted) = self
                            .apply_unwound_build_reply(
                                msg_id, true, records, replies, profiles, false,
                            )
                            .await;
                        if consumed {
                            return (true, promoted);
                        }
                    }
                }
            }
            for (build_id, record_hop_of, hop_onions, phony_check) in candidates {
                if let Some(pc) = phony_check {
                    if !records.get(pc.slot).is_some_and(|r| pc.verify(&r.0)) {
                        continue;
                    }
                }
                let mut recs: Vec<[u8; 528]> = records.iter().map(|r| r.0).collect();
                let num = recs.len();
                if let Ok(replies) = process_build_response_with_options(
                    &mut recs,
                    num,
                    &record_hop_of,
                    &hop_onions,
                ) {
                    info!(
                        incoming = msg_id,
                        matched = build_id,
                        "forwarded inbound build reply matched by onion unwind"
                    );
                    return self
                        .apply_unwound_build_reply(build_id, true, records, replies, profiles, true)
                        .await;
                }
            }
            (false, None)
        }
        #[cfg(not(feature = "spec-tunnels"))]
        {
            let _ = (msg_id, records, profiles);
            (false, None)
        }
    }

    /// Processes a short-build reply by unwinding the per-hop reply chain and
    /// promoting or collecting the pending build. It is called for outbound replies
    /// (`ShortTunnelBuildReply` through a reply tunnel or tag garlic) and for the
    /// inbound reply that the last hop forwards back as a `ShortTunnelBuild`,
    /// returning whether the message belonged to one of our builds together with
    /// the pool of a tunnel it promoted (first-probe kick).
    ///
    /// /, phony integrity and the cryptographic AEAD unwind run outside the
    /// `TunnelManagerInner` mutex, so an unauthenticated or tampered packet leaves
    /// the pending build and its one-time garlic key intact.
    pub async fn handle_short_build_reply_records(
        &self,
        msg_id: u32,
        records: Vec<[u8; i2p_i2np::msg::SHORT_TUNNEL_BUILD_RECORD_SIZE]>,
        profiles: &crate::profiles::PeerProfiles,
        matched_by_aead: bool,
    ) -> (bool, Option<PoolId>) {
        #[cfg(feature = "spec-tunnels")]
        {
            type ShortReplyCandidate = (bool, Arc<Vec<usize>>, Arc<Vec<ShortHopKeys>>, Option<PhonyCheck>);
            let candidate: Option<ShortReplyCandidate> = {
                let g = self.inner.lock().await;
                if let Some(t) = g.pending.get(&msg_id) {
                    t.short_keys
                        .as_ref()
                        .map(|keys| (false, Arc::new(t.record_hop_of.clone()), Arc::new(keys.clone()), None))
                } else if let Some(t) = g.pending_inbound.get(&msg_id) {
                    t.short_keys
                        .as_ref()
                        .map(|keys| (true, Arc::clone(&t.record_hop_of), Arc::clone(keys), t.phony_check))
                } else {
                    None
                }
            };
            let Some((is_inbound, record_hop_of, keys, phony_check)) = candidate else {
                return (false, None);
            };
            if let Some(pc) = phony_check {
                if !records.get(pc.slot).is_some_and(|r| pc.verify(r)) {
                    tracing::warn!(
                        id = msg_id,
                        slot = pc.slot,
                        "short build reply phony record corrupted; ignoring reply"
                    );
                    return (false, None);
                }
            }
            let mut recs = records;
            let num = recs.len();
            let replies = match process_short_build_response_with_options(
                &mut recs,
                num,
                &record_hop_of,
                &keys,
            ) {
                Ok(replies) => replies,
                Err(e) => {
                    // An unauthenticated reply must leave the pending build and its
                    // one-time garlic key intact.
                    tracing::warn!(
                        id = msg_id,
                        inbound = is_inbound,
                        error = e,
                        "short build reply onion unwind failed; ignoring unauthenticated reply"
                    );
                    return (false, None);
                }
            };
            self.apply_unwound_short_build_reply(
                msg_id,
                is_inbound,
                replies,
                profiles,
                matched_by_aead,
            )
            .await
        }
        #[cfg(not(feature = "spec-tunnels"))]
        {
            let _ = (msg_id, records, profiles, matched_by_aead);
            (false, None)
        }
    }

    /// Applies already-authenticated short-build reply return codes under one
    /// `TunnelManagerInner` lock, then updates peer profiles outside the lock (/
    /// Proposal 168).
    #[cfg(feature = "spec-tunnels")]
    async fn apply_unwound_short_build_reply(
        &self,
        msg_id: u32,
        is_inbound: bool,
        replies: Vec<BuildReplyRecord>,
        profiles: &crate::profiles::PeerProfiles,
        matched_by_aead: bool,
    ) -> (bool, Option<PoolId>) {
        let mut promoted_pool: Option<PoolId> = None;
        let mut first_inbound_promotion = false;
        let mut profile_rets: Vec<([u8; 32], u8)> = Vec::new();
        {
            let mut g = self.inner.lock().await;
            let requested_min_bw = g.requested_min_bw_kbps.remove(&msg_id);
            if !is_inbound {
                let Some(t) = g.pending.get(&msg_id) else {
                    return (false, None);
                };
                if t.short_keys.is_none() {
                    return (false, None);
                }
                let real: Vec<u8> = t
                    .record_hop_of
                    .iter()
                    .enumerate()
                    .filter(|(_, &h)| h < t.hop_meta.len())
                    .map(|(rec_idx, _)| replies[rec_idx].ret)
                    .collect();
                info!(id = msg_id, rets = ?real, "tunnel build reply received (short build)");
                for (rec_idx, hop_idx) in t.record_hop_of.iter().enumerate() {
                    if *hop_idx == usize::MAX {
                        continue;
                    }
                    if let Some(hop) = t.hop_meta.get(*hop_idx) {
                        profile_rets.push((hop.peer_key, replies[rec_idx].ret));
                    }
                }
                let bw_check = Self::check_prop168_reply_bw(
                    &t.record_hop_of,
                    t.hop_meta.len(),
                    &replies,
                    requested_min_bw,
                );
                let verdict = match judge_build_rets(&real, t.hop_meta.len()) {
                    Ok(()) => match bw_check {
                        Ok(alloc) => Ok(alloc),
                        Err(bad_hop) => {
                            if let Some(hop) = t.hop_meta.get(bad_hop) {
                                if let Some(entry) =
                                    profile_rets.iter_mut().find(|(pk, _)| *pk == hop.peer_key)
                                {
                                    entry.1 = i2p_i2np::tunnel_build::BUILD_RET_REJECTED;
                                }
                            }
                            Err((bad_hop, 30u8, real.clone()))
                        }
                    },
                    Err(f) => Err(f),
                };
                if matched_by_aead {
                    g.build_match_by_aead += 1;
                } else {
                    g.build_match_by_id += 1;
                }
                // A raw type-26 reply, when the OBEP is also the reply IBGW or along the zero-hop service path, carries no tag-garlic and is booked as received here only after AEAD authentication has succeeded.
                let raw_reply_kind = g
                    .builds_in_flight
                    .get(&msg_id)
                    .filter(|a| a.garlic_tag.is_none())
                    .and_then(|a| a.reply_kind);
                if let Some(kind) = raw_reply_kind {
                    g.short_reply_stats[kind.index()].opened += 1;
                }
                let reply_kind = g.builds_in_flight.get(&msg_id).and_then(|a| a.reply_kind);
                note_build_reply(&mut g, msg_id);
                match verdict {
                    Ok(allocated_bw) => {
                        if let Some(mut t) = g.pending.remove(&msg_id) {
                            t.statuses = real;
                            promoted_pool = Some(t.pool);
                            t.promoted_ms = Some(now_ms());
                            g.install_outbound(t);
                            if let Some(bw) = allocated_bw {
                                g.allocated_bw_kbps.insert(msg_id, bw);
                            }
                            g.builds_succeeded += 1;
                            g.builds_ok_out += 1;
                            build_cohort_mut(&mut g, false, false).accepted += 1;
                            if let Some(kind) = reply_kind {
                                g.short_reply_stats[kind.index()].accepted += 1;
                            }
                            info!(
                                id = msg_id,
                                allocated_bw_kbps = ?allocated_bw,
                                "tunnel promoted to active (short build)"
                            );
                        }
                    }
                    Err((idx, code, st)) => {
                        let removed = g.pending.remove(&msg_id).is_some();
                        if removed {
                            let cohort = build_cohort_mut(&mut g, false, false);
                            if st.is_empty() {
                                cohort.unwind_failed += 1;
                            } else {
                                cohort.explicit_reject += 1;
                            }
                        }
                        info!(id=msg_id, fail_index=idx, code, statuses=?st, removed, "short tunnel build failed; removed from pending");
                    }
                }
            } else {
                let Some(t) = g.pending_inbound.get(&msg_id) else {
                    return (false, None);
                };
                if t.short_keys.is_none() {
                    return (false, None);
                }
                let real: Vec<u8> = t
                    .record_hop_of
                    .iter()
                    .enumerate()
                    .filter(|(_, &h)| h < t.hop_meta.len())
                    .map(|(rec_idx, _)| replies[rec_idx].ret)
                    .collect();
                info!(id = msg_id, rets = ?real, "inbound build reply received (short, forwarded)");
                for (rec_idx, hop_idx) in t.record_hop_of.iter().enumerate() {
                    if *hop_idx == usize::MAX {
                        continue;
                    }
                    if let Some(hop) = t.hop_meta.get(*hop_idx) {
                        profile_rets.push((hop.peer_key, replies[rec_idx].ret));
                    }
                }
                let bw_check = Self::check_prop168_reply_bw(
                    &t.record_hop_of,
                    t.hop_meta.len(),
                    &replies,
                    requested_min_bw,
                );
                let verdict = match judge_build_rets(&real, t.hop_meta.len()) {
                    Ok(()) => match bw_check {
                        Ok(alloc) => Ok(alloc),
                        Err(bad_hop) => {
                            if let Some(hop) = t.hop_meta.get(bad_hop) {
                                if let Some(entry) =
                                    profile_rets.iter_mut().find(|(pk, _)| *pk == hop.peer_key)
                                {
                                    entry.1 = i2p_i2np::tunnel_build::BUILD_RET_REJECTED;
                                }
                            }
                            Err((bad_hop, 30u8, real.clone()))
                        }
                    },
                    Err(f) => Err(f),
                };
                if matched_by_aead {
                    g.build_match_by_aead += 1;
                } else {
                    g.build_match_by_id += 1;
                }
                note_build_reply(&mut g, msg_id);
                match verdict {
                    Ok(allocated_bw) => {
                        if let Some(t) = g.remove_pending_inbound(msg_id) {
                            promoted_pool = Some(t.pool);
                            // The same wake-up applies as in the forwarded-reply
                            // promotion above.
                            first_inbound_promotion = !g.inbound.values().any(|s| s.pool == t.pool);
                            let state = InboundTunnelState {
                                build_id: msg_id,
                                pool: t.pool,
                                gateway_ident: t.gateway_ident,
                                gateway_tunnel_id: t.gateway_tunnel_id,
                                endpoint_tunnel_id: t.endpoint_tunnel_id,
                                layer_keys: std::sync::Arc::new(
                                    t.hop_meta
                                        .iter()
                                        .map(|h| {
                                            i2p_crypto::tunnel_crypto::LayerCipher::new(
                                                &h.layer_key,
                                                &h.layer_iv_key,
                                            )
                                        })
                                        .collect(),
                                ),
                                hops: t.hop_meta,
                                // The lifetime is anchored at the build request
                                // rather than at the reply.
                                created_ms: t.created_ms,
                                promoted_ms: Some(now_ms()),
                                generation: next_tunnel_generation(),
                                received_bytes: 0,
                                received_msgs: 0,
                                delivered_msgs: 0,
                            };
                            // The same collision rule applies as in the
                            // forwarded-reply promotion above.
                            if self.transit.remove(t.endpoint_tunnel_id) {
                                tracing::warn!(
                                    tid = t.endpoint_tunnel_id,
                                    "inbound endpoint id collided with a transit tunnel; transit entry dropped"
                                );
                            }
                            g.install_inbound(state);
                            if let Some(bw) = allocated_bw {
                                g.allocated_bw_kbps.insert(msg_id, bw);
                            }
                            g.builds_succeeded += 1;
                            build_cohort_mut(&mut g, true, false).accepted += 1;
                            info!(
                                id = msg_id,
                                endpoint_tid = t.endpoint_tunnel_id,
                                gateway_tid = t.gateway_tunnel_id,
                                allocated_bw_kbps = ?allocated_bw,
                                "inbound tunnel established (short build)"
                            );
                        }
                    }
                    Err((idx, code, st)) => {
                        let removed = g.remove_pending_inbound(msg_id).is_some();
                        if removed {
                            let cohort = build_cohort_mut(&mut g, true, false);
                            if st.is_empty() {
                                cohort.unwind_failed += 1;
                            } else {
                                cohort.explicit_reject += 1;
                            }
                        }
                        info!(id=msg_id, fail_index=idx, code, statuses=?st, removed, "short tunnel build failed; removed from pending");
                    }
                }
            }
        }
        if first_inbound_promotion {
            // The same wake-up applies as described for
            // `handle_build_reply_records`.
            self.notify_pool_deficit();
        }
        // /, per-hop profile bookkeeping is applied outside the tunnel-manager
        // mutex.
        for (peer_key, ret) in profile_rets {
            profiles.build_response(&peer_key, ret).await;
        }
        (true, promoted_pool)
    }

    /// Tries to process a forwarded `ShortTunnelBuild` as the completion of one of
    /// our pending inbound builds, returning whether the message was consumed
    /// together with the pool of a tunnel it promoted (first-probe kick).
    ///
    /// +, the path takes a lock-free O(1) fast exit when no short inbound builds
    /// are pending, accepts a zero-copy slice input, uses an O(1) `phony`-hint
    /// index lookup for a rewritten `msg_id` with a fallback for phony-less builds,
    /// verifies the phony record by SHA-256 in constant time before the AEAD
    /// unwind, and keeps all cryptographic unwinds outside `TunnelManagerInner`.
    pub async fn handle_forwarded_short_inbound_reply(
        &self,
        msg_id: u32,
        records: &[[u8; i2p_i2np::msg::SHORT_TUNNEL_BUILD_RECORD_SIZE]],
        profiles: &crate::profiles::PeerProfiles,
    ) -> (bool, Option<PoolId>) {
        #[cfg(feature = "spec-tunnels")]
        {
            if self.pending_inbound_short_count.load(Ordering::Acquire) == 0 {
                return (false, None);
            }
            type ShortCand = (u32, Arc<Vec<usize>>, Arc<Vec<ShortHopKeys>>, Option<PhonyCheck>);
            let (exact, candidates): (Option<ShortCand>, Vec<ShortCand>) = {
                let g = self.inner.lock().await;
                if g.pending_inbound.is_empty() {
                    return (false, None);
                }
                let exact = g.pending_inbound.get(&msg_id).and_then(|t| {
                    t.short_keys.as_ref().map(|k| {
                        (
                            msg_id,
                            Arc::clone(&t.record_hop_of),
                            Arc::clone(k),
                            t.phony_check,
                        )
                    })
                });
                let mut candidates = Vec::new();
                // O(1) phony-hint probes handle a rewritten msg_id.
                if !g.pending_inbound_phony_short.is_empty() {
                    let mut seen: Vec<u32> = Vec::new();
                    for rec in records {
                        let mut hint = [0u8; 16];
                        hint.copy_from_slice(&rec[48..64]);
                        if let Some(ids) = g.pending_inbound_phony_short.get(&hint) {
                            for &id in ids {
                                if id == msg_id || seen.contains(&id) {
                                    continue;
                                }
                                seen.push(id);
                                if let Some(t) = g.pending_inbound.get(&id) {
                                    if let Some(k) = t.short_keys.as_ref() {
                                        candidates.push((
                                            id,
                                            Arc::clone(&t.record_hop_of),
                                            Arc::clone(k),
                                            t.phony_check,
                                        ));
                                    }
                                }
                            }
                        }
                    }
                }
                // The fallback serves phony-less pending short builds, if any exist.
                for &id in &g.pending_inbound_no_phony_short {
                    if id == msg_id {
                        continue;
                    }
                    if let Some(t) = g.pending_inbound.get(&id) {
                        if let Some(k) = t.short_keys.as_ref() {
                            candidates.push((
                                id,
                                Arc::clone(&t.record_hop_of),
                                Arc::clone(k),
                                t.phony_check,
                            ));
                        }
                    }
                }
                (exact, candidates)
            };
            debug!(
                id = msg_id,
                known = exact.is_some(),
                candidates = candidates.len(),
                "forwarded inbound short build reply check"
            );
            if let Some((_, record_hop_of, keys, phony_check)) = exact {
                let phony_ok = phony_check.is_none_or(|pc| {
                    records.get(pc.slot).is_some_and(|r| pc.verify(r))
                });
                if !phony_ok {
                    tracing::warn!(
                        id = msg_id,
                        "forwarded inbound short build reply phony record corrupted; ignoring reply"
                    );
                } else {
                    let mut recs = records.to_vec();
                    let num = recs.len();
                    if let Ok(replies) = process_short_build_response_with_options(
                        &mut recs,
                        num,
                        &record_hop_of,
                        &keys,
                    ) {
                        let (matched, promoted) = self
                            .apply_unwound_short_build_reply(msg_id, true, replies, profiles, false)
                            .await;
                        if matched {
                            return (true, promoted);
                        }
                    }
                }
            }
            for (build_id, record_hop_of, keys, phony_check) in candidates {
                if let Some(pc) = phony_check {
                    if !records.get(pc.slot).is_some_and(|r| pc.verify(r)) {
                        continue;
                    }
                }
                let mut recs = records.to_vec();
                let num = recs.len();
                if let Ok(replies) = process_short_build_response_with_options(
                    &mut recs,
                    num,
                    &record_hop_of,
                    &keys,
                ) {
                    info!(
                        incoming = msg_id,
                        matched = build_id,
                        "forwarded inbound short build reply matched by AEAD unwind"
                    );
                    return self
                        .apply_unwound_short_build_reply(build_id, true, replies, profiles, true)
                        .await;
                }
            }
            (false, None)
        }
        #[cfg(not(feature = "spec-tunnels"))]
        {
            let _ = (msg_id, records, profiles);
            (false, None)
        }
    }

    /// Sends a message through an established tunnel with explicit delivery instructions.
    ///
    /// The `expected_pool` is checked against the tunnel before its keys are read:
    /// the ID came from a selection that already filtered by pool, and this guard
    /// makes a stale or foreign binding a hard error instead of a data send through
    /// another pool's path.
    ///
    /// The manager mutex is held only to read the gateway ID and to clone the
    /// tunnel's precomputed cipher handle; fragmentation, padding, and the rest of
    /// the work happen outside it. Path delegates to
    /// [`Self::send_tunnel_data_batch`] so every multi-cell fragmented message is
    /// delivered atomically, with every cell accepted by the session sink or dial
    /// queue, or none sent.
    #[allow(clippy::too_many_arguments)] // The delivery shape is one call for every sender.
    pub async fn send_tunnel_data_with_delivery(
        &self,
        ctx: &RouterContext,
        first_hop: [u8; 32],
        build_id: u32,
        expected_pool: &PoolId,
        delivery: TunnelDelivery,
        payload: Vec<u8>,
    ) -> Result<()> {
        self.send_tunnel_data_batch(
            ctx,
            first_hop,
            build_id,
            expected_pool,
            &[(delivery, payload)],
        )
        .await
        .map(|_| ())
    }

    /// Looks up the hot runtime state of an established outbound tunnel outside
    /// `TunnelManager::inner`, the fast-path access used by sends. The batched
    /// sender that uses this runtime packs messages through
    /// [`i2p_crypto::tunnel_crypto::TunnelGatewayBuffer`] and takes `items` by
    /// slice so callers that retry across multiple outbound tunnels
    /// (`dest::send_plans_batch`) never clone the garlic buffers (/).
    fn lookup_outbound_runtime(
        &self,
        build_id: u32,
        expected_pool: &PoolId,
    ) -> Result<Arc<OutboundRuntime>> {
        let rt = self
            .outbound_rt
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&build_id)
            .cloned();
        let Some(rt) = rt else {
            anyhow::bail!("tunnel not active");
        };
        if rt.closed.load(Ordering::Acquire) {
            anyhow::bail!("tunnel not active");
        }
        if &rt.pool != expected_pool {
            anyhow::bail!("tunnel belongs to another pool");
        }
        Ok(rt)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn send_tunnel_data_batch(
        &self,
        ctx: &RouterContext,
        first_hop: [u8; 32],
        build_id: u32,
        expected_pool: &PoolId,
        items: &[(TunnelDelivery, Vec<u8>)],
    ) -> Result<usize> {
        if items.is_empty() {
            return Ok(0);
        }
        let rt = self.lookup_outbound_runtime(build_id, expected_pool)?;
        #[cfg(feature = "spec-tunnels")]
        let regions: Vec<Vec<u8>> = {
            let mut buf = i2p_crypto::tunnel_crypto::TunnelGatewayBuffer::new();
            for (delivery, payload) in items {
                let (dtype, dhash, dtid) = match delivery {
                    TunnelDelivery::Router { hash } => {
                        (i2p_crypto::tunnel_crypto::DELIVERY_ROUTER, Some(*hash), 0)
                    }
                    TunnelDelivery::Tunnel { hash, tunnel_id } => (
                        i2p_crypto::tunnel_crypto::DELIVERY_TUNNEL,
                        Some(*hash),
                        *tunnel_id,
                    ),
                };
                let msg_id = if payload.len() >= 5 {
                    u32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]])
                } else {
                    next_message_id()
                };
                buf.put_message(dtype, dhash, dtid, msg_id, payload);
            }
            buf.flush()
        };
        #[cfg(feature = "spec-tunnels")]
        {
            self.send_outbound_regions(ctx, first_hop, &rt, regions)
                .await
        }
        #[cfg(not(feature = "spec-tunnels"))]
        {
            let gateway_tid = rt.gateway_tunnel_id;
            let exp = default_expiration();
            let msgs: Vec<I2npOutbound> = items
                .iter()
                .map(|(_, data)| I2npOutbound::Forced {
                    msg: I2npMessage {
                        msg_type: I2npMessageType::TunnelData,
                        payload: TunnelDataMsg::new(gateway_tid, data.clone()).into_payload(),
                    },
                    msg_id: next_message_id(),
                    exp,
                })
                .collect();
            let count = msgs.len();
            if self.send_with_dial_batch(ctx, &first_hop, msgs).await == DialOutcome::Refused {
                self.note_send_failure_for_generation(build_id, Some(rt.generation))
                    .await;
                anyhow::bail!("tunnel hop unreachable: no session and queue full");
            }
            rt.sent_msgs.fetch_add(count as u64, Ordering::Relaxed);
            Ok(count)
        }
    }

    /// Buffers one outbound message into this tunnel's `(build_id, generation)`
    /// [`i2p_crypto::tunnel_crypto::TunnelGatewayBuffer`] and immediately sends any
    /// complete 1024-byte cells; callers follow up with
    /// [`Self::flush_outbound_tunnel_data`] to emit any remaining partial cell.
    /// Buffers are keyed by `(build_id, generation)` so different tunnels or
    /// rotated incarnations are never mixed.
    #[cfg(feature = "spec-tunnels")]
    #[allow(clippy::too_many_arguments)]
    pub async fn queue_outbound_tunnel_data(
        &self,
        ctx: &RouterContext,
        first_hop: [u8; 32],
        build_id: u32,
        expected_pool: &PoolId,
        delivery: TunnelDelivery,
        payload: &[u8],
    ) -> Result<usize> {
        let rt = self.lookup_outbound_runtime(build_id, expected_pool)?;
        let generation = rt.generation;
        let (dtype, dhash, dtid) = match &delivery {
            TunnelDelivery::Router { hash } => {
                (i2p_crypto::tunnel_crypto::DELIVERY_ROUTER, Some(*hash), 0)
            }
            TunnelDelivery::Tunnel { hash, tunnel_id } => (
                i2p_crypto::tunnel_crypto::DELIVERY_TUNNEL,
                Some(*hash),
                *tunnel_id,
            ),
        };
        let msg_id = if payload.len() >= 5 {
            u32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]])
        } else {
            next_message_id()
        };
        let ready = {
            let mut map = self
                .outbound_buffers
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let buf = map.entry((build_id, generation)).or_default();
            buf.put_message(dtype, dhash, dtid, msg_id, payload);
            let ready = buf.take_ready();
            if buf.is_empty() {
                map.remove(&(build_id, generation));
            }
            ready
        };
        if ready.is_empty() {
            return Ok(0);
        }
        self.send_outbound_regions(ctx, first_hop, &rt, ready).await
    }

    /// Flushes any partially filled cell buffered for `(build_id, generation)`
    /// through [`Self::queue_outbound_tunnel_data`], returning the number of cells
    /// sent.
    #[cfg(feature = "spec-tunnels")]
    pub async fn flush_outbound_tunnel_data(
        &self,
        ctx: &RouterContext,
        first_hop: [u8; 32],
        build_id: u32,
        expected_pool: &PoolId,
    ) -> Result<usize> {
        let rt = self.lookup_outbound_runtime(build_id, expected_pool)?;
        let generation = rt.generation;
        let regions = {
            let mut map = self
                .outbound_buffers
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            map.remove(&(build_id, generation))
                .map(|mut b| b.flush())
                .unwrap_or_default()
        };
        if regions.is_empty() {
            return Ok(0);
        }
        self.send_outbound_regions(ctx, first_hop, &rt, regions)
            .await
    }

    /// Layers `regions` outside `TunnelManagerInner` and sends them as one atomic
    /// batch to `first_hop` (/ /).
    ///
    /// Small batches of fewer than 4 cells are layered inline to avoid thread-switch overhead on single-cell ACKs, while multi-cell bursts of 4 or more cells offload multi-hop AES layering through [`crate::context::run_crypto_blocking`] so large packets cannot stall Tokio network I/O workers.
    #[cfg(feature = "spec-tunnels")]
    async fn send_outbound_regions(
        &self,
        ctx: &RouterContext,
        first_hop: [u8; 32],
        rt: &OutboundRuntime,
        regions: Vec<Vec<u8>>,
    ) -> Result<usize> {
        const OUTBOUND_CRYPTO_OFFLOAD_THRESHOLD: usize = 4;
        if regions.is_empty() {
            return Ok(0);
        }
        let build_id = rt.build_id;
        let gateway_tid = rt.gateway_tunnel_id;
        let ciphers = Arc::clone(&rt.layer_keys);
        fn layer_regions(
            ciphers: &[i2p_crypto::tunnel_crypto::LayerCipher],
            regions: &[Vec<u8>],
        ) -> Vec<Vec<u8>> {
            let mut cells: Vec<Vec<u8>> = Vec::with_capacity(regions.len());
            let mut rng = rand::rng();
            for frag in regions {
                let mut cur =
                    i2p_crypto::tunnel_crypto::build_tunnel_inner_payload(frag, &mut rng).to_vec();
                // Hops are in gateway-to-endpoint order, so the endpoint is applied
                // first; the transform runs in place with one buffer per cell
                // instead of one per hop per cell.
                for cipher in ciphers.iter().rev() {
                    if let Err(e) = cipher.decrypt_blocks(&mut cur) {
                        tracing::warn!(?e, "tunnel layer build failed");
                        break;
                    }
                }
                cells.push(cur);
            }
            cells
        }
        let hops = ciphers.len();
        let layered: Vec<Vec<u8>> = if regions.len() >= OUTBOUND_CRYPTO_OFFLOAD_THRESHOLD {
            crate::context::run_crypto_blocking(move || layer_regions(&ciphers, &regions)).await
        } else {
            layer_regions(&ciphers, &regions)
        };
        debug!(
            build_id,
            gateway_tid,
            hops,
            cells = layered.len(),
            "outbound tunnel data layered"
        );
        let exp = default_expiration();
        let count = layered.len();
        let msgs: Vec<I2npOutbound> = layered
            .into_iter()
            .map(|data| {
                let msg = I2npMessage {
                    msg_type: I2npMessageType::TunnelData,
                    payload: TunnelDataMsg::new(gateway_tid, data).into_payload(),
                };
                I2npOutbound::Forced {
                    msg,
                    msg_id: next_message_id(),
                    exp,
                }
            })
            .collect();
        if self.send_with_dial_batch(ctx, &first_hop, msgs).await == DialOutcome::Refused {
            // /, the failure is charged to this exact tunnel generation so a late
            // error never penalizes a rotated successor reusing `build_id`.
            self.note_send_failure_for_generation(build_id, Some(rt.generation))
                .await;
            anyhow::bail!("tunnel hop unreachable: no session and queue full");
        }
        rt.sent_msgs.fetch_add(count as u64, Ordering::Relaxed);
        Ok(count)
    }

    /// Atomically sends a batch of client messages to `peer` with dial-on-demand
    /// recovery: either every message in `msgs` is accepted by the session sink or
    /// dial queue, or none is sent and [`DialOutcome::Refused`] is returned.
    async fn send_with_dial_batch(
        &self,
        ctx: &RouterContext,
        peer: &[u8; 32],
        msgs: Vec<I2npOutbound>,
    ) -> DialOutcome {
        if msgs.len() <= 1 {
            return match msgs.into_iter().next() {
                Some(single) => self.send_with_dial(ctx, peer, single).await,
                None => DialOutcome::Sent,
            };
        }
        let count = msgs.len() as u64;
        match ctx.send_i2np_batch_owned(peer, msgs, SendClass::Local).await {
            Ok(()) => DialOutcome::Sent,
            Err((msgs, e)) => {
                let queued = ctx.queue_i2np_batch(*peer, msgs);
                if queued {
                    if !ctx.flush_pending_if_session_ready(peer).await {
                        ctx.request_connect_class(peer, crate::context::DialClass::Local);
                    }
                    self.dial_queued.fetch_add(count, Ordering::Relaxed);
                } else {
                    self.send_failed.fetch_add(count, Ordering::Relaxed);
                    self.local_send_failed.fetch_add(count, Ordering::Relaxed);
                }
                tracing::debug!(
                    peer = %hex::encode(&peer[..8]),
                    count,
                    queued,
                    error = %e,
                    "client tunnel batch dialed and queued atomically"
                );
                if queued {
                    DialOutcome::Queued
                } else {
                    DialOutcome::Refused
                }
            }
        }
    }

    /// Sends a tunnel message, whether `TunnelData` or a build request, to `peer` with dial-on-demand recovery: when the hop has no live session, observed live during network churn as `no session for peer`, the session establisher is asked to dial the peer and the message is queued for the new session, flushed on registration with a 30 s TTL. Without this the send would hard-fail and tunnel traffic would be black-holed until the peer reconnected on its own.
    ///
    /// The outcome distinguishes the three states a build attempt has to keep
    /// apart: handed to a transport, still queued for a dial, or refused.
    async fn send_with_dial(
        &self,
        ctx: &RouterContext,
        peer: &[u8; 32],
        msg: I2npOutbound,
    ) -> DialOutcome {
        self.send_with_dial_class(ctx, peer, msg, SendClass::Local)
            .await
    }

    /// This is [`Self::send_with_dial`] with an explicit shaper class: our own
    /// build requests are the only traffic that takes the queue-skipping
    /// [`SendClass::Build`], and nothing is promoted by message type alone any
    /// more.
    async fn send_with_dial_class(
        &self,
        ctx: &RouterContext,
        peer: &[u8; 32],
        msg: I2npOutbound,
        class: SendClass,
    ) -> DialOutcome {
        // This is the path of our own messages, such as builds, stores, and cells,
        // so the transit dial queue is never involved here.
        send_with_dial_counted(
            ctx,
            peer,
            msg,
            &self.dial_queued,
            &self.send_failed,
            Some(&self.local_send_failed),
            class,
            false,
        )
        .await
    }

    /// Books where the request of a reserved build attempt ended up: the deadline
    /// follows the path the request took, so a queued attempt outlives the plain
    /// pending window.
    ///
    /// The call is a no-op when the attempt is already gone, as when a fast reply has promoted it or a refusal has withdrawn it while the send was in progress.
    async fn note_build_sent(&self, msg_id: u32, token: u64, outcome: DialOutcome) {
        let mut g = self.inner.lock().await;
        // The event is booked even when the attempt is already gone, because a reply that beat the send still means the request reached a transport.
        match outcome {
            DialOutcome::Sent => g.build_lifecycle.handed_to_transport += 1,
            DialOutcome::Queued => g.build_lifecycle.queued += 1,
            DialOutcome::Refused => return,
        }
        let Some(attempt) = g.builds_in_flight.get_mut(&msg_id) else {
            return;
        };
        if attempt.token != token {
            return;
        }
        let now = now_ms();
        match outcome {
            DialOutcome::Sent => {
                attempt.stage = BuildStage::HandedToTransport;
                attempt.deadline_ms = now.saturating_add(BUILD_REPLY_TIMEOUT_MS);
            }
            DialOutcome::Queued => {
                attempt.stage = BuildStage::Queued;
                attempt.deadline_ms = now.saturating_add(BUILD_QUEUED_TIMEOUT_MS);
            }
            DialOutcome::Refused => {}
        }
    }

    /// Withdraws a reservation whose request never left the router, touching only
    /// the pending state, the one-time reply key, and the attempt itself.
    ///
    /// The token check is what keeps the rollback off a successor: a build that reused this message ID carries a different token, and a promoted tunnel is no longer in the pending maps at all.
    async fn rollback_build(&self, msg_id: u32, token: u64) -> bool {
        let mut g = self.inner.lock().await;
        let ours = g
            .builds_in_flight
            .get(&msg_id)
            .is_some_and(|a| a.token == token);
        if !ours {
            return false;
        }
        let Some(attempt) = g.builds_in_flight.remove(&msg_id) else {
            return false;
        };
        let removed = {
            #[cfg(feature = "spec-tunnels")]
            if attempt.is_inbound {
                g.remove_pending_inbound(msg_id).is_some()
            } else {
                g.pending.remove(&msg_id).is_some()
            }
            #[cfg(not(feature = "spec-tunnels"))]
            {
                g.pending.remove(&msg_id).is_some()
            }
        };
        release_attempt_keys(&mut g, &attempt);
        g.build_lifecycle.send_failed += 1;
        // The attempt never reached an allowed path, so its "started" booking is undone to keep the cohort and the success rate measuring only what left the router.
        g.builds_started = g.builds_started.saturating_sub(1);
        let cohort = build_cohort_mut(&mut g, attempt.is_inbound, !attempt.short);
        cohort.started = cohort.started.saturating_sub(1);
        if let Some(kind) = attempt.reply_kind {
            let stats = &mut g.short_reply_stats[kind.index()];
            stats.started = stats.started.saturating_sub(1);
        }
        tracing::debug!(
            id = msg_id,
            inbound = attempt.is_inbound,
            short = attempt.short,
            stage = ?attempt.stage,
            age_ms = now_ms().saturating_sub(attempt.created_ms),
            removed,
            "build request refused locally; reservation withdrawn"
        );
        removed
    }

    /// These are the build lifecycle counters.
    pub async fn build_lifecycle(&self) -> BuildLifecycle {
        self.inner.lock().await.build_lifecycle
    }

    pub async fn active_count(&self) -> usize {
        self.inner.lock().await.active.len()
    }

    /// Registers a transit tunnel, returning `false` and leaving any existing tunnel untouched when the ID is already in use; the reference behavior rejects such builds with retCode 30 instead of overwriting.
    #[cfg(feature = "spec-tunnels")]
    #[allow(clippy::too_many_arguments)] // This protocol plumbing is kept in one-to-one correspondence with the published call.
    pub async fn register_transit(
        &self,
        tunnel_id: u32,
        recv_from: Option<[u8; 32]>,
        next_peer: [u8; 32],
        next_tunnel_id: u32,
        layer_key: [u8; 32],
        layer_iv_key: [u8; 32],
        is_gateway: bool,
        is_endpoint: bool,
    ) -> bool {
        self.register_transit_with_prop168(
            tunnel_id,
            recv_from,
            next_peer,
            next_tunnel_id,
            layer_key,
            layer_iv_key,
            is_gateway,
            is_endpoint,
            None,
        )
        .await
        .is_ok()
    }

    /// Registers a transit tunnel with atomic Proposal 168 bandwidth admission, reservation accounting (`m`), and an optional IBGW per-tunnel rate limit (`l`).
    ///
    /// Returns `Ok(reply_b_kbps)` when registered, with `Some(b)` if `m` or `r` was requested, or `Err(())` if the tunnel ID is invalid or colliding or the unreserved headroom `share_kbps - max(used, reserved)` is insufficient. Checking and committing the reservation under `self.inner` serializes concurrent build workers, so parallel builds cannot overbook `share_kbps`.
    #[cfg(feature = "spec-tunnels")]
    #[allow(clippy::too_many_arguments)]
    pub async fn register_transit_with_prop168(
        &self,
        tunnel_id: u32,
        recv_from: Option<[u8; 32]>,
        next_peer: [u8; 32],
        next_tunnel_id: u32,
        layer_key: [u8; 32],
        layer_iv_key: [u8; 32],
        is_gateway: bool,
        is_endpoint: bool,
        prop168: Option<Prop168TransitAdmission>,
    ) -> std::result::Result<Option<u32>, ()> {
        self.register_transit_with_prop168_gen(
            tunnel_id,
            recv_from,
            next_peer,
            next_tunnel_id,
            layer_key,
            layer_iv_key,
            is_gateway,
            is_endpoint,
            prop168,
        )
        .await
        .map(|(avail, _gen)| avail)
    }

    /// Like [`Self::register_transit_with_prop168`], also returning the unique
    /// incarnation `generation` so the caller can bind an RAII `BuildRelay`
    /// rollback to `(tunnel_id, generation)`.
    #[cfg(feature = "spec-tunnels")]
    #[allow(clippy::too_many_arguments)]
    pub async fn register_transit_with_prop168_gen(
        &self,
        tunnel_id: u32,
        recv_from: Option<[u8; 32]>,
        next_peer: [u8; 32],
        next_tunnel_id: u32,
        layer_key: [u8; 32],
        layer_iv_key: [u8; 32],
        is_gateway: bool,
        is_endpoint: bool,
        prop168: Option<Prop168TransitAdmission>,
    ) -> std::result::Result<(Option<u32>, u64), ()> {
        // tunnel_id 0 is reserved in I2P, a hop cannot be both gateway and endpoint
        // (`flags & 0xC0 == 0xC0`), and non-endpoint hops must carry a non-zero
        // next_tunnel_id.
        if tunnel_id == 0 || (is_gateway && is_endpoint) || (!is_endpoint && next_tunnel_id == 0) {
            return Err(());
        }
        let mut g = self.inner.lock().await;
        // Transit IDs and our own inbound endpoint IDs share one on-the-wire tunnel-ID space, so the same ID must never exist on both sides: the data path resolves a transit hop first, which would make a colliding inbound endpoint silently unreachable, and the zero-hop reply tunnel counts as ours too. Both maps are checked and the shard written under the `inner` lock, so a concurrent inbound promotion cannot slip in between; the shard guard is released before the lock is dropped and never held across an `.await`.
        if g.inbound.contains_key(&tunnel_id) || g.zero_hop_inbound == Some(tunnel_id) {
            return Err(());
        }

        let mut reserved_bw_kbps = 0u32;
        let mut gw_limit_kbps: Option<u32> = None;
        let mut reply_b_kbps: Option<u32> = None;
        if let Some(adm) = prop168 {
            if !adm.request.is_empty() {
                if adm.request.validate(is_gateway).is_err() {
                    return Err(());
                }
                let reserved_now = self.transit.reserved_bw_kbps().min(u32::MAX as u64) as u32;
                let committed = adm.used_kbps.max(reserved_now);
                let avail_kbps = adm.share_kbps.saturating_sub(committed);
                if let Some(min_kbps) = adm.request.min_kbps {
                    if min_kbps > avail_kbps {
                        return Err(());
                    }
                    reserved_bw_kbps = min_kbps;
                }
                let mut est = avail_kbps;
                if let Some(req_kbps) = adm.request.req_kbps {
                    est = est.min(req_kbps);
                }
                if is_gateway {
                    if let Some(limit_kbps) = adm.request.limit_kbps {
                        est = est.min(limit_kbps);
                        gw_limit_kbps = Some(limit_kbps);
                    }
                }
                if adm.request.expects_reply_bandwidth() {
                    if est == 0 || adm.request.min_kbps.is_some_and(|m| est < m) {
                        return Err(());
                    }
                    reply_b_kbps = Some(est);
                }
            }
        }

        let tunnel = TransitTunnel::new_with_prop168(
            recv_from,
            next_peer,
            next_tunnel_id,
            layer_key,
            layer_iv_key,
            is_gateway,
            is_endpoint,
            self.transit.fragment_budget(),
            reserved_bw_kbps,
            gw_limit_kbps,
        );
        let generation = tunnel.generation;
        let fresh = self.transit.insert(tunnel_id, tunnel);
        if !fresh {
            return Err(());
        }
        g.transit_builds_accepted = g.transit_builds_accepted.saturating_add(1);
        Ok((reply_b_kbps, generation))
    }

    /// This is the total Proposal 168 minimum bandwidth `m` in KBps reserved across live transit tunnels, available in O(1) and lock-free.
    #[cfg(feature = "spec-tunnels")]
    pub fn transit_reserved_bw_kbps(&self) -> u64 {
        self.transit.reserved_bw_kbps()
    }

    /// This is the total number of transit IBGW message batches dropped due to Proposal 168 `l` rate limiting, available in O(1) and lock-free.
    pub fn transit_gw_rate_limited(&self) -> u64 {
        self.gw_rate_limited.load(Ordering::Relaxed)
    }

    /// Counts a transit build we refused and records why (see [`TransitReject`]).
    pub async fn note_transit_reject(&self, reason: TransitReject) {
        let mut g = self.inner.lock().await;
        match reason {
            TransitReject::NextHopUnknown => {
                g.transit_builds_no_hop = g.transit_builds_no_hop.saturating_add(1);
            }
            TransitReject::ReplyRouteUnknown => {
                g.transit_builds_no_reply = g.transit_builds_no_reply.saturating_add(1);
            }
        }
    }

    /// These are per-inbound-tunnel delivery diagnostics, setting what peers targeted against what actually decrypted and was delivered at the endpoint.
    #[cfg(feature = "spec-tunnels")]
    pub async fn inbound_diag(&self) -> Vec<InboundDiag> {
        let g = self.inner.lock().await;
        g.inbound
            .iter()
            .map(|(tid, s)| {
                let (received_bytes, received_msgs, delivered_msgs) =
                    g.inbound_live_counts(*tid, s);
                InboundDiag {
                    build_id: s.build_id,
                    tunnel_id: *tid,
                    gateway_tunnel_id: s.gateway_tunnel_id,
                    pool: s.pool,
                    created_ms: s.created_ms,
                    promoted_ms: s.promoted_ms,
                    received_msgs,
                    delivered_msgs,
                    received_bytes,
                    suspect: Self::is_suspect(&g, s.build_id),
                    test_failures: g.test_failures.get(&s.build_id).copied().unwrap_or(0),
                    allocated_bw_kbps: g.allocated_bw_kbps.get(&s.build_id).copied(),
                }
            })
            .collect()
    }

    /// This counts the `TunnelData` cells that matched no inbound or transit tunnel.
    pub async fn unknown_inbound_data(&self) -> u64 {
        self.inner.lock().await.unknown_inbound_data
    }

    /// Records a reply-tunnel ID that we are advertising to a floodfill, so an
    /// inbound cell for an ID we do not own can be attributed to this leg (see
    /// [`TunnelManagerInner::reply_lease_ids`]). Both the advertised gateway ID and
    /// the endpoint ID that the answer will actually carry are stored, and the ring
    /// keeps the newest [`Self::REPLY_LEASE_MEMORY`] entries, since a reply tunnel
    /// lives about 10 min and a lookup makes at most a few per cycle.
    pub async fn note_reply_lease(&self, gateway_tunnel_id: u32) {
        let mut g = self.inner.lock().await;
        let endpoint_tid = g
            .inbound
            .values()
            .find(|t| t.gateway_tunnel_id == gateway_tunnel_id)
            .map(|t| t.endpoint_tunnel_id)
            .unwrap_or(gateway_tunnel_id);
        g.reply_lease_ids
            .push_back((gateway_tunnel_id, endpoint_tid, now_ms()));
        while g.reply_lease_ids.len() > Self::REPLY_LEASE_MEMORY {
            g.reply_lease_ids.pop_front();
        }
    }

    /// This counts the unknown-inbound cells whose ID matched an advertised reply tunnel.
    #[allow(dead_code)] // The item is kept for now.
    pub async fn unknown_reply_lease_hits(&self) -> u64 {
        self.inner.lock().await.unknown_reply_lease_hits
    }

    /// Counts one `TunnelGateway` addressed to an ID of which we are not the
    /// gateway.
    pub async fn note_unknown_tunnel_gateway(&self) {
        self.inner.lock().await.unknown_tunnel_gateway += 1;
    }

    /// This is the number of dropped `TunnelGateway` messages, kept for diagnostics and as a test hook.
    #[cfg(test)]
    pub(crate) async fn unknown_tunnel_gateway_count(&self) -> u64 {
        self.inner.lock().await.unknown_tunnel_gateway
    }

    /// Installs an established inbound tunnel fixture for sibling-module tests, since `hooks.rs` needs a reply path to route a short-build reply.
    #[cfg(all(test, feature = "spec-tunnels"))]
    pub(crate) async fn install_test_inbound(
        &self,
        build_id: u32,
        pool: PoolId,
        gateway_ident: [u8; 32],
        gateway_tunnel_id: u32,
        hops: usize,
        created_ms: u64,
    ) {
        let mut g = self.inner.lock().await;
        let hops: Vec<HopMeta> = (0..hops)
            .map(|i| HopMeta {
                tunnel_id: 0x1000 + i as u32,
                next_tunnel_id: 0x2000 + i as u32,
                peer_key: [0x50 + i as u8; 32],
                layer_key: [0u8; 32],
                layer_iv_key: [0u8; 32],
                version: String::new(),
            })
            .collect();
        g.install_inbound(InboundTunnelState {
            build_id,
            pool,
            gateway_ident,
            gateway_tunnel_id,
            endpoint_tunnel_id: gateway_tunnel_id ^ 0x8000_0000,
            hops,
            layer_keys: std::sync::Arc::new(Vec::new()),
            created_ms,
            promoted_ms: Some(created_ms),
            generation: next_tunnel_generation(),
            received_bytes: 0,
            received_msgs: 0,
            delivered_msgs: 0,
        });
    }

    /// This is the number of pending one-time short-build reply keys, kept as a test hook.
    #[cfg(all(test, feature = "spec-tunnels"))]
    pub(crate) async fn short_reply_key_count(&self) -> usize {
        self.inner.lock().await.short_reply_keys.len()
    }

    /// Registers an outbound build attempt whose reply route is the local zero-hop
    /// tunnel, a test hook for the gate in `process_transit_gateway`.
    #[cfg(all(test, feature = "spec-tunnels"))]
    pub(crate) async fn add_zero_hop_build_attempt_for_test(&self, build_id: u32) {
        let mut g = self.inner.lock().await;
        g.builds_in_flight.insert(
            build_id,
            BuildAttempt {
                token: 1,
                stage: BuildStage::HandedToTransport,
                is_inbound: false,
                short: false,
                created_ms: now_ms(),
                deadline_ms: now_ms() + 60_000,
                garlic_tag: None,
                reply_kind: Some(ReplyPathKind::LocalZeroHop),
            },
        );
    }

    /// This answers whether `tunnel_id` is currently one of the reply tunnels we advertised; the ring keeps the newest [`Self::REPLY_LEASE_MEMORY`] entries.
    #[allow(dead_code)] // The item is kept for now.
    pub async fn is_reply_lease_advertised(&self, tunnel_id: u32) -> bool {
        let g = self.inner.lock().await;
        g.reply_lease_ids
            .iter()
            .any(|(gateway, endpoint, _)| *gateway == tunnel_id || *endpoint == tunnel_id)
    }

    /// This is the number of advertised reply-tunnel IDs remembered.
    const REPLY_LEASE_MEMORY: usize = 64;

    /// These are per-outbound-tunnel send diagnostics, recording the cells handed to each tunnel.
    pub async fn outbound_diag(&self) -> Vec<OutboundDiag> {
        let g = self.inner.lock().await;
        g.active
            .iter()
            .map(|(id, t)| {
                let (sent_msgs, send_failed) = g.outbound_live_counts(*id, t);
                OutboundDiag {
                    build_id: *id,
                    pool: t.pool,
                    created_ms: t.created_ms,
                    sent_msgs,
                    send_failed,
                    suspect: Self::is_suspect(&g, *id),
                    #[cfg(feature = "spec-tunnels")]
                    allocated_bw_kbps: g.allocated_bw_kbps.get(id).copied(),
                    #[cfg(not(feature = "spec-tunnels"))]
                    allocated_bw_kbps: None,
                }
            })
            .collect()
    }

    /// This is the number of tunnel-data sends that needed a dial or were dropped, kept for diagnostics.
    pub async fn send_counters(&self) -> (u64, u64) {
        (
            self.dial_queued.load(Ordering::Relaxed),
            self.send_failed.load(Ordering::Relaxed),
        )
    }

    /// This is the number of cells dropped on a transit endpoint because the next
    /// router was absent from the local NetDB (diagnostics).
    pub fn obep_netdb_misses(&self) -> u64 {
        self.obep.misses.load(Ordering::Relaxed)
    }

    /// The number of active transit tunnels is available in O(1) for diagnostics.
    #[cfg(feature = "spec-tunnels")]
    pub async fn transit_count(&self) -> usize {
        self.transit.len()
    }

    /// Returns a snapshot of every transit tunnel for the web console, leaving sorting and filtering to the caller and carrying the same participating-tunnels fields as the console view.
    #[cfg(feature = "spec-tunnels")]
    #[allow(dead_code)]
    pub async fn transit_snapshot(&self) -> Vec<TransitTunnelInfo> {
        self.transit.snapshot()
    }

    /// Returns only the top `limit` active transit tunnels plus aggregate totals
    /// across all 32 shards for `GET /api/transit`.
    #[cfg(feature = "spec-tunnels")]
    pub async fn transit_snapshot_top(&self, limit: usize) -> TransitTopSnapshot {
        self.transit.snapshot_top(limit)
    }

    /// Collects peer sets needed by the unified session reaper:
    /// - `pinned`: first hops of local active/pending outbound tunnels, last
    ///   hops of local inbound tunnels, and both sides of Proposal 168
    ///   bandwidth-reserved transit tunnels (`reserved_bw_kbps > 0`).
    /// - `transit_counts`: active transit tunnel count per peer (both next hop
    ///   and previous hop) used to compute `Utility / Cost`.
    pub async fn reaper_tunnel_peers(
        &self,
    ) -> (std::collections::HashSet<[u8; 32]>, HashMap<[u8; 32], u32>) {
        let mut pinned = std::collections::HashSet::new();
        let mut transit_counts = HashMap::new();
        #[cfg(feature = "spec-tunnels")]
        {
            // Local inbound endpoints' direct senders (last hops).
            {
                let inbound = self
                    .inbound_rt
                    .read()
                    .unwrap_or_else(|e| e.into_inner());
                for rt in inbound.values() {
                    if !rt.closed.load(Ordering::Relaxed) {
                        if let Some(peer) = rt.last_hop_peer {
                            pinned.insert(peer);
                        }
                    }
                }
            }
            // Local outbound active & pending tunnels' direct first hops.
            {
                let g = self.inner.lock().await;
                for t in g.active.values().chain(g.pending.values()) {
                    if let Some(first) = t.hop_meta.first() {
                        pinned.insert(first.peer_key);
                    }
                }
            }
            // Transit tunnels + Proposal 168 reserved peers across 32 shards.
            self.transit
                .collect_reaper_peers(&mut pinned, &mut transit_counts);
        }
        (pinned, transit_counts)
    }

    /// Creates, or rotates once it is past [`DEFAULT_ACTIVE_TUNNEL_MAX_AGE_MS`] and
    /// idle, the local zero-hop inbound tunnel, the always-available reply path for
    /// outbound builds when no established inbound tunnels exist yet.
    #[cfg(feature = "spec-tunnels")]
    pub async fn create_zero_hop_inbound(&self) -> u32 {
        use rand::Rng;
        let now_mono = monotonic_ms();
        let mut g = self.inner.lock().await;
        let has_inflight_zero_hop = g
            .builds_in_flight
            .values()
            .any(|a| a.reply_kind == Some(ReplyPathKind::LocalZeroHop))
            || g.short_reply_keys
                .values()
                .any(|e| e.path_kind == ReplyPathKind::LocalZeroHop);
        if let Some(t) = g.zero_hop_inbound {
            let expired = now_mono.saturating_sub(g.zero_hop_inbound_created_mono_ms)
                >= DEFAULT_ACTIVE_TUNNEL_MAX_AGE_MS;
            if !expired || has_inflight_zero_hop {
                return t;
            }
        }
        let prev = g.zero_hop_inbound;
        let mut tid = rand::rng().next_u32().max(1);
        for _ in 0..16 {
            if Some(tid) != prev
                && !g.inbound.contains_key(&tid)
                && self.transit.get(tid).is_none()
            {
                break;
            }
            tid = rand::rng().next_u32().max(1);
        }
        g.zero_hop_inbound = Some(tid);
        g.zero_hop_inbound_created_mono_ms = now_mono;
        info!(tid, rotated = prev.is_some(), "created zero-hop inbound tunnel");
        tid
    }

    /// Records `data[0..16] XOR data[16..32]`, the IV XORed with the first
    /// ciphertext block, in the sharded replay filter under the I2P Tunnel
    /// Implementation Participant Processing rule, returning `false` when the value
    /// was already seen in the current or previous generation.
    ///
    /// The call is made only after the tunnel ID, role, and previous hop have been
    /// validated, since stray or spoofed `TunnelData` cells must never pollute the
    /// global Bloom filter. It uses monotonic time, so backward wall-clock jumps
    /// cannot wipe the filter.
    #[cfg(feature = "spec-tunnels")]
    fn check_iv_replay(&self, from_peer: [u8; 32], tid: u32, data: &[u8]) -> bool {
        if data.len() < 32 {
            return true;
        }
        let mut iv_xor_block = [0u8; 16];
        for i in 0..16 {
            iv_xor_block[i] = data[i] ^ data[16 + i];
        }
        // The path is synchronous and sharded outside `inner`, so the forwarding
        // hot path never queues behind a client-path lock.
        let (first, remembered) = self.iv_replay.first_seen(iv_xor_block, monotonic_ms());
        if !first {
            debug!(
                from = ?from_peer,
                tid,
                remembered,
                "tunnel data: duplicate IV^block1 within the replay window, dropped"
            );
        }
        first
    }

    /// Handles `TunnelData` for a receive ID we own, returning `(handled, locally-delivered I2NP messages with their provenance)`.
    ///
    /// Three cases are resolved in this order so that the busiest one stays off the client-path lock: first, we are a transit participant, so our layer is applied and the cell forwarded with only the `ShardedTransit` shard and no `TunnelManagerInner`; second, we are the transit endpoint, the far end of someone else's outbound tunnel, so our layer is applied, the fragments parsed, and the messages delivered by their delivery instructions, again with the shard only; third, we are the endpoint of our own inbound tunnel, so every hop layer is removed with the last hop first and the fragments are delivered.
    #[cfg(feature = "spec-tunnels")]
    pub async fn process_incoming_tunnel_data(
        &self,
        ctx: &RouterContext,
        netdb: &NetDb,
        from_peer: [u8; 32],
        td: TunnelDataMsg,
    ) -> (bool, InboundCellOutcome) {
        // The transit hop check comes first because 95 % or more of the cells a
        // router handles belong to someone else's tunnel, and this path touches no
        // `TunnelManagerInner` at all; role, previous hop, and IV replay are
        // validated inside `forward_transit_cell`.
        if let Some(hop) = self.transit.get(td.tunnel_id()) {
            let (handled, messages) =
                self.forward_transit_cell(ctx, netdb, from_peer, td, hop).await;
            return (
                handled,
                InboundCellOutcome {
                    via_build: None,
                    pool: None,
                    messages,
                },
            );
        }
        // For the endpoint of our own inbound tunnel, a fast-path lock-free lookup
        // in `inbound_rt` stays outside `TunnelManager::inner`, and only unknown
        // tunnel IDs, the cold misses, touch `inner`.
        let rt_opt = self
            .inbound_rt
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&td.tunnel_id())
            .cloned();
        let Some(rt) = rt_opt else {
            let mut g = self.inner.lock().await;
            // This is neither a transit hop nor one of our inbound endpoints: a peer delivered to an ID we do not know, perhaps because of a stale lease or a build that never installed. The reference behavior drops such cells silently, while the counter makes the leak visible.
            g.unknown_inbound_data = g.unknown_inbound_data.saturating_add(1);
            let advertised = g.reply_lease_ids.iter().any(|(gateway, endpoint, _)| {
                *gateway == td.tunnel_id() || *endpoint == td.tunnel_id()
            });
            if advertised {
                g.unknown_reply_lease_hits = g.unknown_reply_lease_hits.saturating_add(1);
                tracing::warn!(
                    tid = td.tunnel_id(),
                    from = ?from_peer,
                    "inbound data for an advertised reply-tunnel id that we no longer own"
                );
            }
            return (false, InboundCellOutcome::default());
        };
        if rt.closed.load(Ordering::Acquire) {
            return (false, InboundCellOutcome::default());
        }
        // Our own inbound endpoints accept cells only from their registered last
        // hop, the same rule as transit participants and endpoints; a rejected cell
        // is stopped before counters or IV replay are touched.
        if rt.last_hop_peer.is_some_and(|p| p != from_peer) {
            debug!(
                from = ?from_peer,
                tid = td.tunnel_id(),
                "inbound endpoint: TunnelData from a non-last hop dropped"
            );
            return (true, InboundCellOutcome::default());
        }
        rt.received_bytes
            .fetch_add(td.data().len() as u64, Ordering::Relaxed);
        rt.received_msgs.fetch_add(1, Ordering::Relaxed);
        // The duplicate-cell filter is checked after validating the tunnel ID and
        // previous hop and before any layer decryption.
        if !self.check_iv_replay(from_peer, td.tunnel_id(), td.data()) {
            return (true, InboundCellOutcome::default());
        }
        let Some(fragments) = Self::unwrap_inbound_region(&rt.layer_keys, td.data()) else {
            tracing::warn!(
                tid = td.tunnel_id(),
                "inbound endpoint: layer removal or checksum failed"
            );
            return (true, InboundCellOutcome::default());
        };
        debug!(
            from = ?from_peer,
            tid = td.tunnel_id(),
            hops = rt.layer_keys.len(),
            "inbound tunnel data delivered to endpoint"
        );
        // The persistent per-tunnel assembler rests under its own synchronous
        // mutex, so it never contends with `TunnelManager::inner` or sibling
        // tunnels; `closed` is re-checked after decryption so a retired generation
        // never re-populates its assembler.
        let messages = {
            let mut asm = rt.assembler.lock().unwrap_or_else(|e| e.into_inner());
            if rt.closed.load(Ordering::Acquire) {
                return (true, InboundCellOutcome::default());
            }
            rt.delivered_msgs.fetch_add(1, Ordering::Relaxed);
            if rt.build_id != 0 {
                rt.last_ok_ms.store(now_ms(), Ordering::Relaxed);
            }
            assemble_fragments(&mut asm, &fragments)
        };
        let messages = self.deliver_messages(ctx, netdb, messages, false).await;
        (
            true,
            InboundCellOutcome {
                via_build: (rt.build_id != 0).then_some(rt.build_id),
                pool: Some(rt.pool),
                messages,
            },
        )
    }

    /// Forwards one foreign cell through a transit tunnel: the hop's fields were
    /// copied out of its shard, so the shard lock is already released and the send
    /// below runs without any transit or `inner` guard held.
    #[cfg(feature = "spec-tunnels")]
    async fn forward_transit_cell(
        &self,
        ctx: &RouterContext,
        netdb: &NetDb,
        from_peer: [u8; 32],
        td: TunnelDataMsg,
        hop: TransitHop,
    ) -> (bool, Vec<Vec<u8>>) {
        let TransitHop {
            cipher,
            is_gateway,
            is_endpoint,
            recv_from,
            next_peer,
            next_tunnel_id: next_tid,
            counters,
            gw_limiter: _,
            generation,
        } = hop;
        // A gateway hop accepts only `TunnelGateway` messages, and every other hop
        // accepts only `TunnelData` from its registered previous hop; anything else
        // is dropped before IV replay recording, before any layer transform, and
        // without counting as forwarded, so a collaborating or guessing peer cannot
        // poison the IV filter, inject cells into a foreign tunnel, fill its
        // next-hop queue, or keep an inactive tunnel alive.
        if is_gateway {
            debug!(
                from = ?from_peer,
                tid = td.tunnel_id(),
                "raw TunnelData for a gateway hop dropped"
            );
            return (true, Vec::new());
        }
        if let Some(expected) = recv_from {
            if expected != from_peer {
                debug!(
                    from = ?from_peer,
                    expected = ?expected,
                    tid = td.tunnel_id(),
                    "TunnelData from a non-previous hop dropped"
                );
                return (true, Vec::new());
            }
        }
        // The duplicate-cell filter runs after verifying tunnel ID, role, and
        // previous hop, and before any layer transform.
        if !self.check_iv_replay(from_peer, td.tunnel_id(), td.data()) {
            return (true, Vec::new());
        }
        if is_endpoint {
            let tid = td.tunnel_id();
            let cell_len = td.data().len();
            // In-place layer transform reuses the received 1028-byte cell buffer
            // directly, matching the participant zero-allocation path.
            let mut payload = td.payload;
            if let Err(e) = cipher.encrypt_in_place(&mut payload[4..]) {
                tracing::warn!(?e, "transit tunnel layer transform failed");
                return (true, Vec::new());
            }
            // OBEP activity is accounted so active endpoints appear in `/api/transit` and are not prematurely pruned after `TRANSIT_TUNNEL_INACTIVE_MS`.
            counters.record(cell_len);
            // As the far end of someone else's outbound tunnel, the endpoint delivers by delivery instructions, returning local messages to the caller.
            trace!(from = ?from_peer, tid, "transit endpoint: parsing inner messages");
            let local = self
                .deliver_plaintext_region(ctx, netdb, tid, &payload[4..])
                .await;
            return (true, local);
        }
        // As a participant, the cell is forwarded to the next hop. Transit cells
        // have a hard latency budget, and a next hop whose session channel or
        // transport queue is already half full would block this inbound lane for up
        // to `SESSION_SEND_TIMEOUT` (10 s), stalling every local cell sharing the
        // lane. The forward queue owns that decision now, and its drain drops the
        // cell when the hop is backlogged.
        {
            // For a zero-allocation forward, the cell's own 1028-byte buffer is
            // reused: the tunnel ID is rewritten in place and our layer is applied
            // on `payload[4..]` with the precomputed schedule. The previous code
            // transformed the block into one fresh buffer and rebuilt the message
            // into a second 1028-byte one for every transit cell (perf #7).
            let in_tid = td.tunnel_id();
            let cell_len = td.data().len();
            let mut payload = td.payload;
            payload[..4].copy_from_slice(&next_tid.to_be_bytes());
            if let Err(e) = cipher.encrypt_in_place(&mut payload[4..]) {
                tracing::warn!(?e, "transit tunnel layer transform failed");
                return (true, Vec::new());
            }
            let msg = I2npMessage {
                msg_type: I2npMessageType::TunnelData,
                payload,
            };
            let exp = default_expiration();
            // The cell is queued instead of sent, so the wait for outbound
            // bandwidth and for the next hop's channel belongs to the drain task
            // rather than to the inbound lane every local cell shares.
            let outcome = self.enqueue_forward(
                ctx,
                next_peer,
                I2npOutbound::Forced {
                    msg,
                    msg_id: next_message_id(),
                    exp,
                },
                ForwardRole::Participant,
                in_tid,
                generation,
            );
            if outcome == ForwardOutcome::Full {
                self.send_failed.fetch_add(1, Ordering::Relaxed);
                trace!(
                    from=?from_peer,
                    to=?next_peer,
                    "transit tunnel cell dropped: forward queue full"
                );
            } else {
                // Only a cell that really entered the queue counts as forwarded;
                // the overflow used to be recorded too, which made a congested
                // tunnel look busy and kept it alive past its inactivity timeout.
                // The counters are the hop's own shared atomics, so no second
                // capture of the shard is needed.
                counters.record(cell_len);
            }
            // This runs per data packet, 6.2M lines in a 17 h run, so it stays at trace level only.
            trace!(from=?from_peer, to=?next_peer, in_tid=in_tid, out_tid=next_tid, "transit tunnel data forwarded");
        }
        (true, Vec::new())
    }

    /// Handles a received `TunnelGateway` message, returning `(handled, locally-delivered I2NP messages)`.
    ///
    /// Two cases arise: when the tunnel ID is the zero-hop inbound tunnel, the message is for us and is delivered locally; when we are the gateway hop of someone else's inbound tunnel, the inner payload is built with local delivery and forwarded.
    #[cfg(feature = "spec-tunnels")]
    pub async fn process_transit_gateway(
        &self,
        ctx: &RouterContext,
        tunnel_id: u32,
        contents: &[u8],
    ) -> (bool, Vec<Vec<u8>>) {
        self.process_transit_gateway_batch(ctx, tunnel_id, &[contents])
            .await
    }

    /// Packs and forwards a batch of messages into a transit gateway tunnel using
    /// [`i2p_crypto::tunnel_crypto::TunnelGatewayBuffer`], or delivers build
    /// replies locally when `tunnel_id` is our zero-hop inbound tunnel.
    #[cfg(feature = "spec-tunnels")]
    pub async fn process_transit_gateway_batch(
        &self,
        ctx: &RouterContext,
        tunnel_id: u32,
        messages: &[&[u8]],
    ) -> (bool, Vec<Vec<u8>>) {
        if messages.is_empty() {
            return (false, Vec::new());
        }
        // The transit gateway check comes first, and because the shard is
        // synchronous, entering a message into a foreign tunnel needs no
        // `TunnelManagerInner` at all. A transit ID can never collide with the
        // zero-hop reply tunnel, since `register_transit` refuses it.
        let gw = self.transit.get(tunnel_id);
        if let Some(hop) = gw {
            if !hop.is_gateway {
                return (false, Vec::new());
            }
            let mut buf = i2p_crypto::tunnel_crypto::TunnelGatewayBuffer::new();
            let mut total_bytes = 0usize;
            for contents in messages {
                total_bytes = total_bytes.saturating_add(contents.len());
                let msg_id = if contents.len() >= 5 {
                    u32::from_be_bytes([contents[1], contents[2], contents[3], contents[4]])
                } else {
                    next_message_id()
                };
                buf.put_local(msg_id, contents);
            }
            let regions = buf.flush();
            self.enqueue_transit_gateway_regions(ctx, tunnel_id, &hop, regions, total_bytes);
            return (true, Vec::new());
        }
        // When the tunnel ID is the zero-hop inbound tunnel, the message is for us.
        // An external peer must not turn the ID into a permanent local-dispatch
        // privilege: it is honored only while an outbound build whose reply route
        // is the zero-hop tunnel is in flight, and only a build reply passes. A tag
        // garlic additionally needs a registered `LocalZeroHop` one-time key for
        // short builds, and any other I2NP type falls through to the stray-gateway
        // verdict below.
        let delivered: Vec<Vec<u8>> = {
            let g = self.inner.lock().await;
            if g.zero_hop_inbound != Some(tunnel_id)
                || !g
                    .builds_in_flight
                    .values()
                    .any(|a| a.reply_kind == Some(ReplyPathKind::LocalZeroHop))
            {
                Vec::new()
            } else {
                let has_zero_hop_garlic = g
                    .short_reply_keys
                    .values()
                    .any(|e| e.path_kind == ReplyPathKind::LocalZeroHop);
                messages
                    .iter()
                    .filter(|contents| {
                        match contents.first().copied().and_then(I2npMessageType::from_wire) {
                            Some(I2npMessageType::TunnelBuildReply)
                            | Some(I2npMessageType::VariableTunnelBuildReply)
                            | Some(I2npMessageType::ShortTunnelBuildReply) => true,
                            Some(I2npMessageType::Garlic) => has_zero_hop_garlic,
                            _ => false,
                        }
                    })
                    .map(|c| c.to_vec())
                    .collect()
            }
        };
        if !delivered.is_empty() {
            return (true, delivered);
        }
        (false, Vec::new())
    }

    /// Buffers one message in a transit gateway's persistent
    /// [`i2p_crypto::tunnel_crypto::TunnelGatewayBuffer`] and enqueues any complete
    /// 1024-byte cells immediately; pair it with [`Self::flush_transit_gateway`] to
    /// emit any remaining partial cell.
    #[cfg(feature = "spec-tunnels")]
    pub fn queue_transit_gateway(
        &self,
        ctx: &RouterContext,
        tunnel_id: u32,
        contents: &[u8],
    ) -> bool {
        let msg_id = if contents.len() >= 5 {
            u32::from_be_bytes([contents[1], contents[2], contents[3], contents[4]])
        } else {
            next_message_id()
        };
        let Some((hop, ready)) = self.transit.put_gateway_message(tunnel_id, msg_id, contents)
        else {
            return false;
        };
        if !ready.is_empty() {
            let total_bytes: usize = ready.iter().map(|r| r.len()).sum();
            self.enqueue_transit_gateway_regions(ctx, tunnel_id, &hop, ready, total_bytes);
        }
        true
    }

    /// Flushes any partially filled cell buffered in a transit gateway's packing
    /// buffer, returning the number of cells enqueued.
    #[cfg(feature = "spec-tunnels")]
    pub fn flush_transit_gateway(&self, ctx: &RouterContext, tunnel_id: u32) -> usize {
        let Some((hop, regions)) = self.transit.flush_gateway_buffer(tunnel_id) else {
            return 0;
        };
        if regions.is_empty() {
            return 0;
        }
        let count = regions.len();
        let total_bytes: usize = regions.iter().map(|r| r.len()).sum();
        self.enqueue_transit_gateway_regions(ctx, tunnel_id, &hop, regions, total_bytes);
        count
    }

    /// Encrypts `regions` with the gateway's layer cipher and enqueues them as one
    /// atomic batch on [`ForwardQueue`] (/).
    #[cfg(feature = "spec-tunnels")]
    fn enqueue_transit_gateway_regions(
        &self,
        ctx: &RouterContext,
        tunnel_id: u32,
        hop: &TransitHop,
        regions: Vec<Vec<u8>>,
        accounted_bytes: usize,
    ) {
        if regions.is_empty() {
            return;
        }
        // Proposal 168 IBGW policing (`l`) checks the lock-free monotonic token bucket before AES layer encryption, so rate-limited bursts never burn CPU or `ForwardQueue` slots.
        if let Some(limiter) = hop.gw_limiter.as_ref() {
            let wire_bytes = regions.len().saturating_mul(1024);
            if !limiter.try_consume(wire_bytes, monotonic_ms()) {
                self.gw_rate_limited.fetch_add(1, Ordering::Relaxed);
                tracing::debug!(
                    in_tid = tunnel_id,
                    limit_kbps = limiter.limit_kbps(),
                    cells = regions.len(),
                    "tunnel gateway: dropped batch exceeding Proposal 168 limit l"
                );
                return;
            }
        }
        let next_tid = hop.next_tunnel_id;
        let next_peer = hop.next_peer;
        let num_cells = regions.len();
        let cells: Vec<Vec<u8>> = {
            let mut rng = rand::rng();
            let mut cells = Vec::with_capacity(regions.len());
            for frag in &regions {
                let region = i2p_crypto::tunnel_crypto::build_tunnel_inner_payload(frag, &mut rng);
                match hop.cipher.encrypt(&region) {
                    Ok(v) => cells.push(v),
                    Err(e) => {
                        tracing::warn!(?e, "tunnel gateway layer transform failed");
                        return;
                    }
                }
            }
            cells
        };
        let msgs: Vec<I2npOutbound> = cells
            .into_iter()
            .map(|layered| {
                let msg = I2npMessage {
                    msg_type: I2npMessageType::TunnelData,
                    payload: TunnelDataMsg::new(next_tid, layered).into_payload(),
                };
                let exp = default_expiration();
                I2npOutbound::Forced {
                    msg,
                    msg_id: next_message_id(),
                    exp,
                }
            })
            .collect();
        let outcome = self.enqueue_batch_forward(
            ctx,
            next_peer,
            msgs,
            ForwardRole::Gateway,
            tunnel_id,
            hop.generation,
        );
        tracing::debug!(
            in_tid = tunnel_id,
            out_tid = next_tid,
            cells = num_cells,
            "tunnel gateway: entered message(s) into tunnel"
        );
        if outcome == ForwardOutcome::Full {
            self.send_failed.fetch_add(1, Ordering::Relaxed);
        } else {
            hop.counters.record(accounted_bytes);
        }
    }

    /// Removes all hop layers from an inbound tunnel region, last hop first, and verifies and parses the inner payload, returning the fragment stream.
    #[cfg(feature = "spec-tunnels")]
    fn unwrap_inbound_region(
        layer_keys: &[i2p_crypto::tunnel_crypto::LayerCipher],
        region: &[u8],
    ) -> Option<Vec<u8>> {
        // One buffer serves the whole multi-layer unwrap, with each layer transform
        // applied in place.
        let mut cur = region.to_vec();
        for cipher in layer_keys.iter().rev() {
            if let Err(e) = cipher.decrypt_blocks(&mut cur) {
                tracing::warn!(?e, "inbound endpoint layer removal failed");
                return None;
            }
        }
        i2p_crypto::tunnel_crypto::parse_tunnel_inner_payload(&cur)
    }

    /// Parses a decrypted block in the transit endpoint case, feeds the persistent per-tunnel assembler, and delivers the completed messages.
    async fn deliver_plaintext_region(
        &self,
        ctx: &RouterContext,
        netdb: &NetDb,
        tunnel_id: u32,
        region: &[u8],
    ) -> Vec<Vec<u8>> {
        let Some(fragments) = i2p_crypto::tunnel_crypto::parse_tunnel_inner_payload(region) else {
            if region.iter().any(|&b| b != 0) {
                tracing::warn!("tunnel endpoint: inner payload checksum verification failed");
            }
            return Vec::new();
        };
        // The assembler lives in the transit shard, so the shard lock is taken and
        // released inside this call and never held across an `.await`.
        let messages = self.transit.assemble(tunnel_id, &fragments);
        self.deliver_messages(ctx, netdb, messages, true).await
    }

    /// Delivers assembled tunnel messages by delivery instructions, returning **locally** delivered messages to the caller while tunnel or router deliveries are sent out directly only when `allow_remote` is set. At our own inbound endpoints, non-local deliveries are dropped as possible traffic leakage, following the protocol's rule against leakage from an inbound endpoint.
    async fn deliver_messages(
        &self,
        ctx: &RouterContext,
        netdb: &NetDb,
        messages: Vec<i2p_crypto::tunnel_crypto::TunnelMessage>,
        allow_remote: bool,
    ) -> Vec<Vec<u8>> {
        use i2p_crypto::tunnel_crypto::{DELIVERY_LOCAL, DELIVERY_ROUTER, DELIVERY_TUNNEL};
        let own_hash = *ctx.identity().ident_hash();
        let mut local = Vec::new();
        // Local-gateway deliveries are collected per target tunnel ID so that
        // multiple small messages exiting an OBEP into the same local IBGW are
        // packed into shared 1024-byte cells.
        let mut local_gw_batches: HashMap<u32, Vec<Vec<u8>>> = HashMap::new();
        let mut local_gw_order: Vec<u32> = Vec::new();
        // The drain task resolves sessionless endpoint deliveries against the
        // NetDB, so the NetDB is wired once before any item can be enqueued.
        self.wire_forward_netdb(ctx, netdb);
        for msg in messages {
            match msg.delivery_type {
                DELIVERY_LOCAL => {
                    local.push(msg.data);
                }
                DELIVERY_TUNNEL => {
                    if !allow_remote {
                        tracing::warn!(
                            "inbound endpoint: dropping Tunnel delivery (possible leakage)"
                        );
                        continue;
                    }
                    let Some(hash) = msg.dest_hash else { continue };
                    if hash == own_hash {
                        let entry = local_gw_batches.entry(msg.dest_tunnel_id).or_insert_with(|| {
                            local_gw_order.push(msg.dest_tunnel_id);
                            Vec::new()
                        });
                        entry.push(msg.data);
                        continue;
                    }
                    let data_len = msg.data.len();
                    let gw = I2npMessage {
                        msg_type: I2npMessageType::TunnelGateway,
                        payload: TunnelGatewayMsg {
                            tunnel_id: msg.dest_tunnel_id,
                            msg: msg.data,
                        }
                        .encode(),
                    };
                    // The cell goes through the forward queue: an OBEP hop without
                    // a live session to the next gateway used to drop the cell with
                    // `no session for peer`, a silent transit loss. Now the peer is
                    // dialed and the message is queued for the new session, exactly
                    // like our own outbound tunnel traffic, and the wait happens in
                    // the drain task. The NetDB next-hop check also moved into the
                    // drain, so the data line no longer awaits `contains_router`
                    // and only a sessionless delivery resolves the hop at all.
                    if self.enqueue_forward(
                        ctx,
                        hash,
                        I2npOutbound::Auto(gw),
                        ForwardRole::Endpoint,
                        msg.dest_tunnel_id,
                        0,
                    ) == ForwardOutcome::Full
                    {
                        tracing::warn!(
                            ?hash,
                            tid = msg.dest_tunnel_id,
                            "tunnel delivery: forward queue full"
                        );
                        continue;
                    }
                    debug!(
                        tid = msg.dest_tunnel_id,
                        len = data_len,
                        "tunnel delivery: forwarded via TunnelGateway"
                    );
                }
                DELIVERY_ROUTER => {
                    if !allow_remote {
                        tracing::warn!(
                            "inbound endpoint: dropping Router delivery (possible leakage)"
                        );
                        continue;
                    }
                    let Some(hash) = msg.dest_hash else { continue };
                    let Ok((m, id, exp)) = I2npMessage::decode_full(&msg.data) else {
                        tracing::warn!("router delivery: bad I2NP message");
                        continue;
                    };
                    let data_len = msg.data.len();
                    if hash == own_hash {
                        // A router-directed message that ends at us, as when another router answers through a tunnel, is delivered locally rather than looking for a session to ourselves, which never exists.
                        local.push(msg.data);
                        debug!(
                            len = data_len,
                            "router delivery: addressed to this router; delivered locally"
                        );
                        continue;
                    }
                    // NetDB resolution happens in the drain task and only when no
                    // live session exists.
                    if self.enqueue_forward(
                        ctx,
                        hash,
                        I2npOutbound::Forced {
                            msg: m,
                            msg_id: id,
                            exp,
                        },
                        ForwardRole::Endpoint,
                        0,
                        0,
                    ) == ForwardOutcome::Full
                    {
                        tracing::warn!(?hash, "router delivery: forward queue full");
                        continue;
                    }
                    debug!(len = data_len, "router delivery: sent to router");
                }
                other => {
                    tracing::warn!(delivery_type = other, "unknown tunnel delivery type");
                }
            }
        }
        // Locally addressed `DELIVERY_TUNNEL` messages are flushed grouped by
        // target tunnel ID so that multiple small messages pack into shared gateway
        // cells (/).
        for dest_tid in local_gw_order {
            let Some(batch) = local_gw_batches.remove(&dest_tid) else {
                continue;
            };
            let slices: Vec<&[u8]> = batch.iter().map(|b| b.as_slice()).collect();
            let (handled, delivered) = self
                .process_transit_gateway_batch(ctx, dest_tid, &slices)
                .await;
            if handled {
                debug!(
                    tid = dest_tid,
                    count = batch.len(),
                    "tunnel delivery: addressed to this router's own tunnel; entered batch locally"
                );
            } else {
                debug!(
                    tid = dest_tid,
                    count = batch.len(),
                    "tunnel delivery: addressed to this router, no local transit gateway"
                );
            }
            local.extend(delivered);
        }
        local
    }

    /// Picks a tunnel from the **whole** pool in the manner of a round-robin
    /// cursor, using the relative `Tier A/B/C` ranking.
    ///
    /// The model is a `_lastSelectedIdx++` walk over the whole pool rather than a random pick from half of it, and an outbound tunnel whose **first hop is backlogged** is skipped there because that current-load signal is invisible to a past tunnel test; the check lives in [`Self::outbound_ready`], so a pinned tunnel is validated in the same way.
    ///
    /// The retired rule had a fixed 750 ms cut-off over a round trip spanning six hops: a pool whose two tunnels measured 900 ms and 3400 ms failed the first pass for both, so the slow one took half the traffic, and an untested newcomer with `unwrap_or(true)` displaced a proven 850 ms route. Tiers are now relative to the pool's own best tested tunnel. **Tier A** holds tested tunnels with `samples > 0`, no strikes, and `eff_rtt_us` inside `best * 135 %` or `best + 250 ms`, whichever is wider. **Tier B** holds every other tunnel without a strike, both newcomers with `samples == 0` and proven-but-slower tunnels. **Tier C** holds the struck tunnels, those with a failed test, a failed hand-off, or a streaming-confirmed loss, still preferred over the excluded IDs. Each tier is walked from `start` in pool order, so equal tunnels keep the deterministic round-robin.
    ///
    /// The `excluded` set holds every ID the caller already looked at in this
    /// attempt, the retry's failed tunnel and every overloaded candidate, so the
    /// walk cannot hand the same overloaded leader back a second time.
    ///
    /// The function returns the chosen ID and its position in `ids`, so the caller can move the cursor past it.
    #[cfg(feature = "spec-tunnels")]
    fn pick_established(
        ids: &[u32],
        fit: &HashMap<u32, TunnelFitness>,
        excluded: &[u32],
        start: usize,
    ) -> Option<(u32, usize)> {
        if ids.is_empty() {
            return None;
        }
        let n = ids.len();
        let of = |id: u32| fit.get(&id).copied().unwrap_or_default();
        let walk = |accept: &dyn Fn(&TunnelFitness) -> bool| {
            (0..n)
                .map(|k| (start + k) % n)
                .find(|&idx| !excluded.contains(&ids[idx]) && accept(&of(ids[idx])))
                .map(|idx| (ids[idx], idx))
        };
        // In Tier A, the pool's own fast leaders are considered; with no tested tunnel the pass is empty and the honest round-robin over every newcomer in Tier B follows. When Proposal 168 `allocated_bw_kbps` estimates exist in the tier, tunnels with at least 50% of the tier's best `b` are preferred, while `None` remains neutral for legacy hops without `b`.
        let best = ids
            .iter()
            .copied()
            .filter(|id| !excluded.contains(id))
            .map(of)
            .filter(|f| f.samples > 0 && !f.struck)
            .map(|f| f.eff_rtt_us)
            .min();
        if let Some(best) = best {
            let ceiling = (best.saturating_mul(135) / 100).max(best.saturating_add(250_000));
            let in_tier_a = |f: &TunnelFitness| f.samples > 0 && !f.struck && f.eff_rtt_us <= ceiling;
            let max_bw = ids
                .iter()
                .copied()
                .filter(|id| !excluded.contains(id))
                .map(of)
                .filter(|f| in_tier_a(f))
                .filter_map(|f| f.allocated_bw_kbps)
                .max();
            if let Some(max_bw) = max_bw {
                let bw_floor = max_bw / 2;
                if let Some(pick) = walk(&|f| {
                    in_tier_a(f) && f.allocated_bw_kbps.is_none_or(|bw| bw >= bw_floor)
                }) {
                    return Some(pick);
                }
            }
            if let Some(pick) = walk(&in_tier_a) {
                return Some(pick);
            }
        }
        // In Tier B, newcomers and proven-but-slower tunnels are considered, likewise preferring tunnels within 50% of the tier's best Proposal 168 `b`.
        let max_bw_b = ids
            .iter()
            .copied()
            .filter(|id| !excluded.contains(id))
            .map(of)
            .filter(|f| !f.struck)
            .filter_map(|f| f.allocated_bw_kbps)
            .max();
        if let Some(max_bw) = max_bw_b {
            let bw_floor = max_bw / 2;
            if let Some(pick) = walk(&|f| {
                !f.struck && f.allocated_bw_kbps.is_none_or(|bw| bw >= bw_floor)
            }) {
                return Some(pick);
            }
        }
        if let Some(pick) = walk(&|f| !f.struck) {
            return Some(pick);
        }
        // In Tier C, a struck tunnel still beats the caller's excluded ones.
        if let Some(pick) = walk(&|_| true) {
            return Some(pick);
        }
        // When everything is `excluded`, a choice is made anyway because something is better than nothing.
        let idx = ids.iter().position(|id| excluded.contains(id))?;
        Some((ids[idx], idx))
    }

    /// A uniform-random pick over the **whole** pool for callers that have no cursor of their own, such as choosing a reply hop or running tests.
    ///
    /// The uniformity is deliberate: the retired rule drew a random start inside the lower half of the ID range, which confined every pick to that half for the pool's lifetime.
    #[cfg(feature = "spec-tunnels")]
    fn pick_established_any(
        ids: &[u32],
        fit: &HashMap<u32, TunnelFitness>,
        excluded: &[u32],
    ) -> Option<u32> {
        if ids.is_empty() {
            return None;
        }
        let start = (rand::random::<u64>() % ids.len() as u64) as usize;
        Self::pick_established(ids, fit, excluded, start).map(|(id, _)| id)
    }

    /// This answers whether a tunnel created at `created_ms` is past its usable life, following the `TUNNEL_EXPIRATION_THRESHOLD` rule: the hops drop it at `TUNNEL_EXPIRATION_TIMEOUT` (660 s) after creation, so the last 60 s must not carry new traffic.
    #[cfg(feature = "spec-tunnels")]
    fn tunnel_expiring(created_ms: u64, now: u64) -> bool {
        !tunnel_age_usable(created_ms, now)
    }

    /// Returns the established outbound and inbound tunnel counts.
    pub async fn established_counts(&self, pool: Option<&PoolId>) -> (usize, usize) {
        let g = self.inner.lock().await;
        let matches = |t: &PoolId| pool.map(|p| t == p).unwrap_or(true);
        #[cfg(feature = "spec-tunnels")]
        {
            let out = g.active.values().filter(|t| matches(&t.pool)).count();
            let inn = g.inbound.values().filter(|t| matches(&t.pool)).count();
            (out, inn)
        }
        #[cfg(not(feature = "spec-tunnels"))]
        {
            let out = g.active.values().filter(|t| matches(&t.pool)).count();
            (out, 0)
        }
    }

    /// The usable established outbound and inbound tunnel counts, meaning what the pool can actually still send or receive through.
    ///
    /// [`Self::established_counts`] counts every listed tunnel, including those in
    /// their last minute and the suspect ones, which have failed a liveness test or
    /// suffered repeated hand-off failures. A destination pool holding two expiring
    /// records therefore *looks* healthy while it has nothing to send through; the
    /// pool-sharing decision must use this count, not the raw one.
    pub async fn usable_counts(&self, pool: Option<&PoolId>) -> (usize, usize) {
        let g = self.inner.lock().await;
        let matches = |t: &PoolId| pool.map(|p| t == p).unwrap_or(true);
        #[cfg(feature = "spec-tunnels")]
        {
            let now = now_ms();
            let out = g
                .active
                .values()
                .filter(|t| matches(&t.pool))
                .filter(|t| {
                    tunnel_age_usable(t.created_ms, now) && !Self::is_suspect(&g, t.id)
                })
                .count();
            let inn = g
                .inbound
                .values()
                .filter(|s| matches(&s.pool))
                .filter(|s| {
                    tunnel_age_usable(s.created_ms, now) && !Self::is_suspect(&g, s.build_id)
                })
                .count();
            (out, inn)
        }
        #[cfg(not(feature = "spec-tunnels"))]
        {
            let out = g.active.values().filter(|t| matches(&t.pool)).count();
            (out, 0)
        }
    }

    /// This returns a single-lock usable `(outbound, inbound)` count for a list of pools, used by `TunnelPoolManager::ensure_all_pools` instead of taking `inner` once per pool.
    pub(crate) async fn usable_counts_for_pools(&self, pools: &[PoolId]) -> Vec<(usize, usize)> {
        let g = self.inner.lock().await;
        let now = now_ms();
        let mut out_by_pool: HashMap<PoolId, usize> = HashMap::new();
        for t in g.active.values() {
            #[cfg(feature = "spec-tunnels")]
            let usable = tunnel_age_usable(t.created_ms, now) && !Self::is_suspect(&g, t.id);
            #[cfg(not(feature = "spec-tunnels"))]
            let usable = true;
            if usable {
                *out_by_pool.entry(t.pool).or_insert(0) += 1;
            }
        }
        #[cfg(feature = "spec-tunnels")]
        let mut in_by_pool: HashMap<PoolId, usize> = HashMap::new();
        #[cfg(feature = "spec-tunnels")]
        for s in g.inbound.values() {
            if tunnel_age_usable(s.created_ms, now) && !Self::is_suspect(&g, s.build_id) {
                *in_by_pool.entry(s.pool).or_insert(0) += 1;
            }
        }
        pools
            .iter()
            .map(|p| {
                let out = out_by_pool.get(p).copied().unwrap_or(0);
                #[cfg(feature = "spec-tunnels")]
                let inn = in_by_pool.get(p).copied().unwrap_or(0);
                #[cfg(not(feature = "spec-tunnels"))]
                let inn = 0usize;
                (out, inn)
            })
            .collect()
    }

    fn build_loss_snapshot(&self, g: &TunnelManagerInner) -> TunnelLossSnapshot {
        let own_client_reply = g.short_reply_stats[ReplyPathKind::OwnClient.index()];
        let borrowed_reply = g.short_reply_stats[ReplyPathKind::BorrowedExploratory.index()];
        let zero_hop_reply = g.short_reply_stats[ReplyPathKind::LocalZeroHop.index()];
        TunnelLossSnapshot {
            builds_started: g.builds_started,
            builds_succeeded: g.builds_succeeded,
            builds_ok_out: g.builds_ok_out,
            out_expired: g.out_expired,
            out_test_failed: g.out_test_failed,
            out_send_suspect: g.out_send_suspect,
            in_expired: g.in_expired,
            in_dead: g.in_dead,
            in_test_failed: g.in_test_failed,
            build_skipped_no_reply: g.build_skipped_no_reply,
            build_reply_borrowed: g.build_reply_borrowed,
            builds_wrapped: g.builds_wrapped,
            builds_no_wrapper: g.builds_no_wrapper,
            transit_builds_accepted: g.transit_builds_accepted,
            transit_builds_no_hop: g.transit_builds_no_hop,
            transit_builds_no_reply: g.transit_builds_no_reply,
            suspects: g.live_suspect_count(),
            pending_out: g.pending.len(),
            #[cfg(feature = "spec-tunnels")]
            pending_in: g.pending_inbound.len(),
            #[cfg(not(feature = "spec-tunnels"))]
            pending_in: 0,
            out_pin_reuse: self.out_pin_reuse.load(Ordering::Relaxed),
            out_pin_reselect: self.out_pin_reselect.load(Ordering::Relaxed),
            short_reply_own_client: own_client_reply,
            short_reply_borrowed_exploratory: borrowed_reply,
            short_reply_local_zero_hop: zero_hop_reply,
        }
    }

    fn build_established_snapshot(g: &TunnelManagerInner) -> EstablishedTunnelSnapshot {
        #[cfg(feature = "spec-tunnels")]
        let outbound = g
            .active
            .values()
            .map(|t| {
                let first = t.hop_meta.first();
                EstablishedOutboundRow {
                    build_id: t.id,
                    meta: EstablishedTunnelMeta {
                        pool: t.pool,
                        created_ms: t.created_ms,
                        generation: t.generation,
                        suspect: Self::is_suspect(g, t.id),
                    },
                    gateway_tunnel_id: first.map(|h| h.tunnel_id).unwrap_or(0),
                    first_hop: first.map(|h| h.peer_key).unwrap_or([0u8; 32]),
                }
            })
            .collect();
        #[cfg(not(feature = "spec-tunnels"))]
        let outbound = g
            .active
            .values()
            .map(|t| EstablishedOutboundRow {
                build_id: t.id,
                meta: EstablishedTunnelMeta {
                    pool: t.pool,
                    created_ms: t.created_ms,
                    generation: t.generation,
                    suspect: Self::is_suspect(g, t.id),
                },
                gateway_tunnel_id: 0,
                first_hop: [0u8; 32],
            })
            .collect();
        #[cfg(feature = "spec-tunnels")]
        let inbound = g
            .inbound
            .values()
            .map(|s| EstablishedInboundRow {
                build_id: s.build_id,
                meta: EstablishedTunnelMeta {
                    pool: s.pool,
                    created_ms: s.created_ms,
                    generation: s.generation,
                    suspect: Self::is_suspect(g, s.build_id),
                },
                gateway: s.hops.first().map(|h| h.peer_key).unwrap_or([0u8; 32]),
            })
            .collect();
        #[cfg(not(feature = "spec-tunnels"))]
        let inbound = Vec::new();
        let mut in_flight: HashSet<u32> = g.pending.keys().copied().collect();
        #[cfg(feature = "spec-tunnels")]
        in_flight.extend(g.pending_inbound.keys().copied());
        EstablishedTunnelSnapshot {
            outbound,
            inbound,
            in_flight,
        }
    }

    async fn collect_status_snapshot(
        &self,
        include_established: bool,
        include_per_tunnel_diag: bool,
    ) -> TunnelStatusSnapshot {
        #[cfg(feature = "spec-tunnels")]
        let (transit_count, forward_queued_items, transit_reserved_bw_kbps) = (
            self.transit.len(),
            self.forward_queue_level().0,
            self.transit_reserved_bw_kbps(),
        );
        #[cfg(not(feature = "spec-tunnels"))]
        let (transit_count, forward_queued_items, transit_reserved_bw_kbps) = (0usize, 0usize, 0u64);
        let dial_queued = self.dial_queued.load(Ordering::Relaxed);
        let send_failed = self.send_failed.load(Ordering::Relaxed);
        let local_send_failed = self.local_send_failed.load(Ordering::Relaxed);
        let transit_gw_rate_limited = self.transit_gw_rate_limited();

        let g = self.inner.lock().await;
        let active_out = g.active.len();
        #[cfg(feature = "spec-tunnels")]
        let active_in = g.inbound.len();
        #[cfg(not(feature = "spec-tunnels"))]
        let active_in = 0usize;
        let mut pending_count = g.pending.len();
        #[cfg(feature = "spec-tunnels")]
        {
            pending_count += g.pending_inbound.len();
        }
        let loss = self.build_loss_snapshot(&g);
        let build_cohorts = g.build_cohorts;
        let build_lifecycle = g.build_lifecycle;
        let build_match_by_id = g.build_match_by_id;
        let build_match_by_aead = g.build_match_by_aead;
        let unknown_inbound_data = g.unknown_inbound_data;
        let unknown_reply_lease_hits = g.unknown_reply_lease_hits;

        #[cfg(feature = "spec-tunnels")]
        let inbound_diag = if include_per_tunnel_diag {
            g.inbound
                .iter()
                .map(|(tid, s)| {
                    let (received_bytes, received_msgs, delivered_msgs) =
                        g.inbound_live_counts(*tid, s);
                    InboundDiag {
                        build_id: s.build_id,
                        tunnel_id: *tid,
                        gateway_tunnel_id: s.gateway_tunnel_id,
                        pool: s.pool,
                        created_ms: s.created_ms,
                        promoted_ms: s.promoted_ms,
                        received_msgs,
                        delivered_msgs,
                        received_bytes,
                        suspect: Self::is_suspect(&g, s.build_id),
                        test_failures: g.test_failures.get(&s.build_id).copied().unwrap_or(0),
                        allocated_bw_kbps: g.allocated_bw_kbps.get(&s.build_id).copied(),
                    }
                })
                .collect()
        } else {
            Vec::new()
        };
        let outbound_diag = if include_per_tunnel_diag {
            g.active
                .iter()
                .map(|(id, t)| {
                    let (sent_msgs, send_failed) = g.outbound_live_counts(*id, t);
                    OutboundDiag {
                        build_id: *id,
                        pool: t.pool,
                        created_ms: t.created_ms,
                        sent_msgs,
                        send_failed,
                        suspect: Self::is_suspect(&g, *id),
                        #[cfg(feature = "spec-tunnels")]
                        allocated_bw_kbps: g.allocated_bw_kbps.get(id).copied(),
                        #[cfg(not(feature = "spec-tunnels"))]
                        allocated_bw_kbps: None,
                    }
                })
                .collect()
        } else {
            Vec::new()
        };
        let established = if include_established {
            Some(Self::build_established_snapshot(&g))
        } else {
            None
        };

        TunnelStatusSnapshot {
            active_out,
            active_in,
            pending_count,
            transit_count,
            forward_queued_items,
            unknown_inbound_data,
            unknown_reply_lease_hits,
            dial_queued,
            send_failed,
            local_send_failed,
            transit_reserved_bw_kbps,
            transit_gw_rate_limited,
            loss,
            build_cohorts,
            build_lifecycle,
            build_match_by_id,
            build_match_by_aead,
            #[cfg(feature = "spec-tunnels")]
            inbound_diag,
            outbound_diag,
            established,
        }
    }

    /// This returns a single-lock snapshot of all tunnel counters, per-tunnel diagnostics, and established rows for `/api/status`.
    pub(crate) async fn status_snapshot(&self) -> TunnelStatusSnapshot {
        self.collect_status_snapshot(true, true).await
    }

    /// This returns a single-lock snapshot keeping `established` rows (needed for `tunnels_usable_*`) while skipping per-tunnel diagnostic vectors.
    pub(crate) async fn status_snapshot_light(&self) -> TunnelStatusSnapshot {
        self.collect_status_snapshot(true, false).await
    }

    /// This returns a single-lock snapshot of aggregate tunnel counters for resource metrics, skipping the per-tunnel diagnostic vectors and established rows.
    pub(crate) async fn metrics_snapshot(&self) -> TunnelStatusSnapshot {
        self.collect_status_snapshot(false, false).await
    }

    /// This snapshot holds the cumulative loss counters, build totals, and
    /// in-flight counts.
    pub async fn loss_snapshot(&self) -> TunnelLossSnapshot {
        let g = self.inner.lock().await;
        self.build_loss_snapshot(&g)
    }

    /// These are build cohorts by `[direction][format]`, holding `started`,
    /// `accepted`, `explicit_reject`, `unwind_failed`, and `expired`, with
    /// `in_flight` derived; each slot is indexed with [`i2p_metrics::DIR_OUT`] or
    /// [`i2p_metrics::DIR_IN`] and [`i2p_metrics::FMT_LONG`] or
    /// [`i2p_metrics::FMT_SHORT`].
    pub async fn build_cohorts(&self) -> [[i2p_metrics::BuildCohort; 2]; 2] {
        self.inner.lock().await.build_cohorts
    }

    /// Returns the `(usable_out, usable_in)` counts summed over every pool of
    /// `pools`, taken from the same consistent pool snapshot that the web console
    /// renders; the plain pool depth counts tunnels that can no longer carry a SYN.
    pub async fn usable_tunnel_totals(
        &self,
        pools: &crate::tunnel_pool::TunnelPoolManager,
    ) -> (usize, usize) {
        let snapshot = pools.usable_snapshot(Some(self), now_ms()).await;
        (snapshot.usable_out, snapshot.usable_in)
    }

    /// Takes one locked view of every established row and in-flight build for pool sync and status accounting.
    pub(crate) async fn established_snapshot(&self) -> EstablishedTunnelSnapshot {
        let g = self.inner.lock().await;
        Self::build_established_snapshot(&g)
    }

    /// This reports how build replies found their pending build, as `(by_id, by_aead)`; a rising `by_aead` means some hop rewrites the build message ID and the reply lands only through the record scan.
    pub async fn build_match_counts(&self) -> (u64, u64) {
        let g = self.inner.lock().await;
        (g.build_match_by_id, g.build_match_by_aead)
    }

    /// Accounts for one destination send: whether it reused the pinned tunnel or re-selected, as described at [`TunnelLossSnapshot::out_pin_reuse`].
    ///
    /// The call is synchronous and lock-free on purpose, because selection runs on
    /// every outbound message and the bump used to take the manager's global mutex
    /// for one of two counters.
    pub fn note_pin_outcome(&self, reused: bool) {
        if !i2p_metrics::diag::is_enabled(i2p_metrics::DiagGroup::Builds) {
            return;
        }
        if reused {
            self.out_pin_reuse.fetch_add(1, Ordering::Relaxed);
        } else {
            self.out_pin_reselect.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Returns the build IDs of established tunnels in both directions, which the pool uses to mark its entries as promoted.
    pub async fn established_build_ids(&self) -> HashSet<u32> {
        let g = self.inner.lock().await;
        let mut s: HashSet<u32> = g.active.keys().copied().collect();
        #[cfg(feature = "spec-tunnels")]
        {
            s.extend(g.inbound_by_build.keys().copied());
        }
        s
    }

    /// Returns the build IDs currently in flight, meaning pending outbound plus pending inbound.
    pub async fn in_flight_build_ids(&self) -> HashSet<u32> {
        let g = self.inner.lock().await;
        let mut s: HashSet<u32> = g.pending.keys().copied().collect();
        #[cfg(feature = "spec-tunnels")]
        {
            s.extend(g.pending_inbound.keys().copied());
        }
        s
    }

    /// This returns the established outbound tunnels of one pool, as `(build id, created_ms, gateway tunnel id, first hop)`.
    ///
    /// The pool uses this list to **adopt** tunnels it no longer tracks: a build reply can outlive `DEFAULT_PENDING_TUNNEL_MAX_AGE_MS` on a slow path, so the manager promotes a tunnel whose pending entry the pool already dropped. Without adoption the pool counts one tunnel short, builds a duplicate while the established one keeps carrying traffic, and its rotation window sees a pool that is "missing" tunnels, measured live at a target of 10 and 15 established inbound.
    pub async fn established_outbound_in_pool(
        &self,
        pool: &PoolId,
    ) -> Vec<(u32, u64, u32, [u8; 32])> {
        let g = self.inner.lock().await;
        #[cfg(feature = "spec-tunnels")]
        {
            g.active
                .values()
                .filter(|t| &t.pool == pool)
                .filter_map(|t| {
                    // The first hop's own receive ID is what `TunnelData` must carry, and the build handle calls it `gateway_tunnel_id`.
                    let first = t.hop_meta.first()?;
                    Some((t.id, t.created_ms, first.tunnel_id, first.peer_key))
                })
                .collect()
        }
        #[cfg(not(feature = "spec-tunnels"))]
        {
            let _ = pool;
            Vec::new()
        }
    }

    /// This returns the established inbound tunnels of one pool, as `(build id, created_ms, gateway tunnel id, gateway peer key)`, following the shape described at [`Self::established_outbound_in_pool`].
    pub async fn established_inbound_in_pool(
        &self,
        pool: &PoolId,
    ) -> Vec<(u32, u64, u32, [u8; 32])> {
        let g = self.inner.lock().await;
        #[cfg(feature = "spec-tunnels")]
        {
            g.inbound
                .values()
                .filter(|t| &t.pool == pool)
                .map(|t| {
                    let gateway = t.hops.first().map(|h| h.peer_key).unwrap_or([0u8; 32]);
                    (t.build_id, t.created_ms, t.gateway_tunnel_id, gateway)
                })
                .collect()
        }
        #[cfg(not(feature = "spec-tunnels"))]
        {
            let _ = pool;
            Vec::new()
        }
    }

    /// This answers whether a tunnel build ID is currently suspect and therefore excluded from service until a test passes.
    ///
    /// The rule matches the published behavior: a tunnel that failed its test **once** keeps carrying traffic, and only a second consecutive failure removes it. Benching it after the first timeout removed half of the pool whenever the test failure rate rose, which fed the rebuild storm that rate measured.
    #[cfg(feature = "spec-tunnels")]
    fn is_suspect(g: &TunnelManagerInner, build: u32) -> bool {
        g.test_failures
            .get(&build)
            .map(|c| *c >= Self::TEST_FAILURES_TO_FAIL)
            .unwrap_or(false)
    }

    #[cfg(not(feature = "spec-tunnels"))]
    fn is_suspect(_g: &TunnelManagerInner, _build: u32) -> bool {
        false
    }

    /// This answers whether an established outbound tunnel has any failure signal,
    /// such as a failed test, a failed hand-off, or a streaming-confirmed loss.
    ///
    /// A single strike is below the suspect bar, since a tunnel that failed one test stays in service, but it is enough to prefer a healthy neighbour and enough to drop a pin.
    #[cfg(feature = "spec-tunnels")]
    fn outbound_struck(g: &TunnelManagerInner, build: u32) -> bool {
        g.test_failures.get(&build).copied().unwrap_or(0) > 0
            || g.active.get(&build).map(|t| t.send_failed).unwrap_or(0) > 0
            || g.quality
                .get(&build)
                .map(|q| q.stream_loss_strikes > 0)
                .unwrap_or(false)
    }

    /// This is how many consecutive cells a tunnel may fail to hand to its first
    /// hop before it is marked suspect.
    ///
    /// One failure is a transient, since `send_with_dial` also queues for a re-dial; three in a row on the same build ID means the tunnel is not carrying traffic and the pool should stop offering it. The tunnel test would find that out too, but only after two timeouts.
    const SEND_FAILURES_TO_SUSPECT: u64 = 3;

    /// The first failed test only marks a tunnel as test-failed while it stays established and keeps carrying traffic; the second consecutive failure removes it and asks the pool for a replacement.
    pub const TEST_FAILURES_TO_FAIL: u32 = 2;

    /// This is the number of tests in flight per pool, because each pool runs its test pass once.
    const MAX_ACTIVE_TESTS_PER_POOL: usize = 3;

    /// This is the cap on [`TunnelManagerInner::tested_pairs`].
    const TESTED_PAIRS_CAP: usize = 128;

    /// An inbound tunnel slower than this **and** more than twice the pool's best
    /// effective RTT is an anomalous outlier that must not sit in our `LeaseSet2`
    /// while two clean tunnels exist.
    const INBOUND_OUTLIER_RTT_US: u64 = 2_000_000;

    /// Records one failed hand-off for `build_id` and marks the tunnel suspect once
    /// [`Self::SEND_FAILURES_TO_SUSPECT`] is reached.
    #[cfg_attr(not(test), allow(dead_code))]
    async fn note_send_failure(&self, build_id: u32) {
        self.note_send_failure_for_generation(build_id, None).await;
    }

    /// A generation-checked variant of [`Self::note_send_failure`] that ignores the
    /// failure if the tunnel under `build_id` was already replaced by a newer
    /// generation.
    async fn note_send_failure_for_generation(
        &self,
        build_id: u32,
        expected_generation: Option<u64>,
    ) {
        let mut became_suspect = false;
        {
            let mut g = self.inner.lock().await;
            let Some(t) = g.active.get_mut(&build_id) else {
                return;
            };
            if expected_generation.is_some_and(|gen| t.generation != gen) {
                return;
            }
            let pool = t.pool;
            t.send_failed = t.send_failed.saturating_add(1);
            let send_failed = t.send_failed;
            if let Some(rt) = g
                .outbound_rt
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .get(&build_id)
            {
                rt.send_failed.store(send_failed, Ordering::Relaxed);
            }
            #[cfg(feature = "spec-tunnels")]
            g.last_failed_outbound.insert(pool, build_id);
            if send_failed >= Self::SEND_FAILURES_TO_SUSPECT {
                // `is_suspect` reads this map, so a value is stored at its own
                // threshold: the hand-off counter has already reached its limit,
                // and unlike a single failed tunnel test, which keeps a tunnel in
                // service, this tunnel is not carrying traffic at all.
                let was_suspect = g
                    .test_failures
                    .get(&build_id)
                    .is_some_and(|c| *c >= Self::TEST_FAILURES_TO_FAIL);
                g.test_failures
                    .insert(build_id, Self::TEST_FAILURES_TO_FAIL);
                if !was_suspect {
                    g.out_send_suspect += 1;
                    became_suspect = true;
                }
            }
        }
        // The pool has to build a replacement, so the maintenance loop is woken now
        // rather than letting the client sit on a dead tunnel until the next tick.
        if became_suspect {
            self.notify_pool_deficit();
        }
    }

    /// Returns the mutable quality row of an **established** tunnel, whether outbound by build ID or inbound by build ID, or `None` once the tunnel is gone, so a stale streaming pin cannot resurrect a row that has no cleanup owner.
    #[cfg(feature = "spec-tunnels")]
    fn live_quality_mut(
        g: &mut TunnelManagerInner,
        build: u32,
    ) -> Option<&mut TunnelQuality> {
        if !g.active.contains_key(&build) && !g.inbound_by_build.contains_key(&build) {
            return None;
        }
        Some(g.quality.entry(build).or_default())
    }

    /// Records streaming feedback: the stream that used `build_id` lost packets,
    /// seen as a duplicate or an RTO retransmission, so the tunnel ranks for a test
    /// again and drops out of the fast tier for selection until one passes.
    pub async fn note_stream_loss(&self, build_id: u32) {
        #[cfg(feature = "spec-tunnels")]
        {
            let mut g = self.inner.lock().await;
            if let Some(q) = Self::live_quality_mut(&mut g, build_id) {
                q.stream_loss_strikes = q.stream_loss_strikes.saturating_add(1);
            }
        }
        #[cfg(not(feature = "spec-tunnels"))]
        {
            let _ = build_id;
        }
    }

    /// Records streaming feedback: a SYN-ACK came back through `build_id`, so the
    /// path is proven and the loss strikes are cleared.
    pub async fn note_outbound_confirmed(&self, build_id: u32) {
        #[cfg(feature = "spec-tunnels")]
        {
            let mut g = self.inner.lock().await;
            if let Some(q) = Self::live_quality_mut(&mut g, build_id) {
                q.last_ok_ms = now_ms();
                q.stream_loss_strikes = 0;
            }
        }
        #[cfg(not(feature = "spec-tunnels"))]
        {
            let _ = build_id;
        }
    }

    /// Healthy entries are preferred, and suspects are used only when nothing else is available, which avoids a total stall when every tunnel is suspect.
    #[cfg(feature = "spec-tunnels")]
    fn prefer_healthy<T: Copy>(healthy: Vec<T>, all: Vec<T>) -> Vec<T> {
        if healthy.is_empty() {
            all
        } else {
            healthy
        }
    }

    /// The build IDs of suspect established outbound tunnels, used for pool counting because a replacement must be built even though the dead tunnel is still listed.
    pub async fn suspect_outbound_build_ids(&self) -> HashSet<u32> {
        #[cfg(feature = "spec-tunnels")]
        {
            let g = self.inner.lock().await;
            g.test_failures
                .iter()
                .filter(|(id, cnt)| **cnt >= 1 && g.active.contains_key(id))
                .map(|(id, _)| *id)
                .collect()
        }
        #[cfg(not(feature = "spec-tunnels"))]
        {
            HashSet::new()
        }
    }

    /// The build IDs of suspect established inbound tunnels, since `PoolInboundTunnel::tunnel_id` is the build ID and matches the keys of `inbound_by_build`.
    pub async fn suspect_inbound_build_ids(&self) -> HashSet<u32> {
        #[cfg(feature = "spec-tunnels")]
        {
            let g = self.inner.lock().await;
            g.test_failures
                .iter()
                .filter(|(id, cnt)| **cnt >= 1 && g.inbound_by_build.contains_key(id))
                .map(|(id, _)| *id)
                .collect()
        }
        #[cfg(not(feature = "spec-tunnels"))]
        {
            HashSet::new()
        }
    }

    /// These are the pending inbound build IDs, kept for diagnostics.
    pub async fn pending_inbound_ids(&self) -> Vec<u32> {
        let g = self.inner.lock().await;
        #[cfg(feature = "spec-tunnels")]
        {
            g.pending_inbound.keys().copied().collect()
        }
        #[cfg(not(feature = "spec-tunnels"))]
        {
            Vec::new()
        }
    }

    /// The hop chain of an established outbound tunnel, in order, so that a replacement can be recreated on the same path; exploratory pools rebuild from scratch instead.
    #[cfg(feature = "spec-tunnels")]
    pub async fn outbound_chain(&self, build_id: u32) -> Option<Vec<[u8; 32]>> {
        let g = self.inner.lock().await;
        g.active
            .get(&build_id)
            .map(|t| t.hop_meta.iter().map(|h| h.peer_key).collect())
    }

    /// This is the hop chain of an established inbound tunnel, gateway first, for same-path replacement.
    #[cfg(feature = "spec-tunnels")]
    pub async fn inbound_chain(&self, build_id: u32) -> Option<Vec<[u8; 32]>> {
        let g = self.inner.lock().await;
        let tid = g.inbound_by_build.get(&build_id)?;
        g.inbound
            .get(tid)
            .map(|s| s.hops.iter().map(|h| h.peer_key).collect())
    }

    /// This returns the same information as [`Self::outbound_chain`] for many
    /// tunnels under **one** lock acquisition.
    ///
    /// The pool walks every live tunnel of its direction on each build pass, and one lock per tunnel used to queue that whole read ahead of inbound cells that need the same mutex; missing IDs are skipped.
    #[cfg(feature = "spec-tunnels")]
    pub async fn outbound_chains(&self, build_ids: &[u32]) -> Vec<Vec<[u8; 32]>> {
        let g = self.inner.lock().await;
        build_ids
            .iter()
            .filter_map(|id| {
                g.active
                    .get(id)
                    .map(|t| t.hop_meta.iter().map(|h| h.peer_key).collect())
            })
            .collect()
    }

    /// This returns the same information as [`Self::inbound_chain`] for many
    /// tunnels under one lock acquisition.
    #[cfg(feature = "spec-tunnels")]
    pub async fn inbound_chains(&self, build_ids: &[u32]) -> Vec<Vec<[u8; 32]>> {
        let g = self.inner.lock().await;
        build_ids
            .iter()
            .filter_map(|id| {
                let tid = g.inbound_by_build.get(id)?;
                g.inbound
                    .get(tid)
                    .map(|s| s.hops.iter().map(|h| h.peer_key).collect())
            })
            .collect()
    }

    /// These are the established outbound chains, each as `(build id, peer PUBLIC KEY chain in hop order)`, ready to feed into `initiate_build` for a paired inbound tunnel that uses the outbound's inverted peers; `pool` filters to one pool, with `None` meaning any pool.
    #[cfg(feature = "spec-tunnels")]
    pub async fn established_outbound_chains(
        &self,
        pool: Option<&PoolId>,
    ) -> Vec<(u32, Vec<[u8; 32]>)> {
        let g = self.inner.lock().await;
        let now = now_ms();
        g.active
            .values()
            .filter(|t| !Self::is_suspect(&g, t.id))
            .filter(|t| !Self::tunnel_expiring(t.created_ms, now))
            .filter(|t| pool.map(|p| &t.pool == p).unwrap_or(true))
            .map(|t| {
                (
                    t.id,
                    t.hop_meta.iter().map(|h| h.peer_key).collect::<Vec<_>>(),
                )
            })
            .collect()
    }

    /// Picks an established outbound tunnel for sending, returning `(build id, first hop public key)`; `pool` restricts the search to one tunnel pool, with `None` meaning any pool, and `excluded` lists the IDs this attempt must not return, the retry's failed tunnel and every candidate already rejected.
    pub async fn next_outbound_for_send(
        &self,
        pool: Option<&PoolId>,
        excluded: &[u32],
    ) -> Option<(u32, [u8; 32])> {
        self.next_outbound_of_hops(pool, excluded, 0).await
    }

    /// Under Proposal 171 (`SWITCH_OUTBOUND_TUNNEL`), selects a tunnel **uniformly at random** from `pool`'s established non-expiring outbound tunnels, excluding only `current_tunnel`, the tunnel currently in use for this session, and the single most recently failed outbound tunnel in `pool`, if any.
    ///
    /// Health metrics, build times, and selection history deliberately do **not** influence the choice, for Sybil resistance; the function returns `None` if no alternate tunnel is eligible and never closes or retires `current_tunnel`.
    pub async fn select_uniform_random_outbound(
        &self,
        pool: &PoolId,
        current_tunnel: Option<u32>,
    ) -> Option<(u32, [u8; 32])> {
        let g = self.inner.lock().await;
        #[cfg(feature = "spec-tunnels")]
        {
            let now = now_ms();
            let last_failed = g.last_failed_outbound.get(pool).copied();
            let eligible: Vec<(u32, [u8; 32])> = g
                .active
                .values()
                .filter(|t| &t.pool == pool)
                .filter(|t| !Self::tunnel_expiring(t.created_ms, now))
                .filter(|t| Some(t.id) != current_tunnel && Some(t.id) != last_failed)
                .filter_map(|t| t.hop_meta.first().map(|h| (t.id, h.peer_key)))
                .collect();
            if eligible.is_empty() {
                return None;
            }
            use rand::RngExt;
            let idx = rand::rng().random_range(0..eligible.len());
            Some(eligible[idx])
        }
        #[cfg(not(feature = "spec-tunnels"))]
        {
            let _ = (pool, current_tunnel);
            None
        }
    }

    /// This is [`Self::next_outbound_for_send`] restricted to tunnels with at least
    /// `min_hops` hops, because an inbound build request borrows only a path long
    /// enough to hide the origin of the request.
    async fn next_outbound_of_hops(
        &self,
        pool: Option<&PoolId>,
        excluded: &[u32],
        min_hops: usize,
    ) -> Option<(u32, [u8; 32])> {
        let mut g = self.inner.lock().await;
        #[cfg(feature = "spec-tunnels")]
        {
            let now = now_ms();
            let mut all: Vec<u32> = g
                .active
                .values()
                .filter(|t| pool.map(|p| &t.pool == p).unwrap_or(true))
                .filter(|t| t.hop_meta.len() >= min_hops)
                // A tunnel is not used for new messages in its last `TUNNEL_EXPIRATION_THRESHOLD` (60 s): the hops drop it at creation + `TUNNEL_EXPIRATION_TIMEOUT` (660 s), so anything past creation + 600 s is a black hole.
                .filter(|t| !Self::tunnel_expiring(t.created_ms, now))
                .map(|t| t.id)
                .collect();
            // The IDs are sorted so that the cursor position means the same thing between calls, even though `active` is a HashMap with its own iteration order.
            all.sort_unstable();
            let healthy: Vec<u32> = all
                .iter()
                .copied()
                .filter(|id| !Self::is_suspect(&g, *id))
                .collect();
            let ids = Self::prefer_healthy(healthy, all);
            let fit: HashMap<u32, TunnelFitness> = ids
                .iter()
                .map(|&id| {
                    let send_failed = g.active.get(&id).map(|t| t.send_failed).unwrap_or(0);
                    let failures = g.test_failures.get(&id).copied().unwrap_or(0);
                    let alloc_bw = g.allocated_bw_kbps.get(&id).copied();
                    (
                        id,
                        TunnelFitness::of(g.quality.get(&id), failures, send_failed, alloc_bw),
                    )
                })
                .collect();
            let key = pool.copied();
            let start = (*g.out_rr.get(&key).unwrap_or(&0) as usize) % ids.len().max(1);
            let (id, idx) = Self::pick_established(&ids, &fit, excluded, start)?;
            g.out_rr.insert(key, (idx + 1) as u64);
            let first = g
                .active
                .get(&id)
                .and_then(|t| t.hop_meta.first())
                .map(|h| h.peer_key)?;
            Some((id, first))
        }
        #[cfg(not(feature = "spec-tunnels"))]
        {
            let _ = (pool, excluded, min_hops);
            let id = *g.active.keys().next()?;
            Some((id, [0u8; 32]))
        }
    }

    /// This test-only helper installs an established outbound tunnel without running a build, so selection and affinity can be exercised against the real manager.
    #[cfg(all(test, feature = "spec-tunnels"))]
    pub(crate) async fn insert_established_outbound(&self, t: OutboundTunnel) {
        self.inner.lock().await.install_outbound(t);
    }

    /// This test-only helper installs an established inbound tunnel, both lease source and reply target, without running a build.
    #[cfg(all(test, feature = "spec-tunnels"))]
    pub(crate) async fn insert_established_inbound(&self, t: InboundTunnelState) {
        self.inner.lock().await.install_inbound(t);
    }

    /// This test-only helper returns the quality row of one tunnel.
    #[cfg(all(test, feature = "spec-tunnels"))]
    pub(crate) async fn quality_row(&self, build_id: u32) -> Option<TunnelQuality> {
        let mut g = self.inner.lock().await;
        g.sync_inbound_liveness_into_quality();
        g.quality.get(&build_id).copied()
    }

    /// This test-only helper gives an established outbound tunnel a measured round trip so that the relative tiers can be exercised from another module.
    #[cfg(all(test, feature = "spec-tunnels"))]
    pub(crate) async fn insert_test_quality(&self, build_id: u32, rtt_us: u64) {
        self.inner.lock().await.quality.insert(
            build_id,
            TunnelQuality {
                ewma_rtt_us: rtt_us,
                min_rtt_us: rtt_us,
                samples: 2,
                last_ok_ms: now_ms(),
                stream_loss_strikes: 0,
            },
        );
    }

    /// This test-only helper installs an established one-hop outbound tunnel so that another module's tests can drive streaming feedback without a build.
    #[cfg(all(test, feature = "spec-tunnels"))]
    pub(crate) async fn insert_test_outbound(&self, build_id: u32, peer: [u8; 32]) {
        let t = OutboundTunnel {
            id: build_id,
            pool: [0u8; 32],
            statuses: Vec::new(),
            created_ms: now_ms(),
            promoted_ms: Some(now_ms()),
            generation: next_tunnel_generation(),
            sent_msgs: 0,
            send_failed: 0,
            hop_onions: Vec::new(),
            record_hop_of: Vec::new(),
            hop_meta: vec![HopMeta {
                tunnel_id: 1,
                next_tunnel_id: 2,
                peer_key: peer,
                layer_key: [0u8; 32],
                layer_iv_key: [0u8; 32],
                version: String::new(),
            }],
            layer_keys: Default::default(),
            short_keys: None,
        };
        self.inner.lock().await.install_outbound(t);
    }

    /// Answers whether an outbound tunnel is still fit to carry a message and, when it is, what its first hop is.
    ///
    /// This is the pinned-tunnel check: it repeats the filters of [`Self::next_outbound_for_send`] without picking anything and also rejects a first hop that is backlogged, so a cached tunnel is judged by exactly the same rules as a fresh pick.
    ///
    /// The `expected_pool` argument rejects a stale or foreign affinity: a pin
    /// recorded before the destination's pool changed, or a build ID reused by
    /// another pool, must not send the destination's data through a tunnel of a
    /// different pool.
    ///
    /// A struck pin is dropped while the same pool has a healthy alternative, so
    /// the caller keeps the affinity only while the tunnel is the pool's best
    /// available path and a stream does not stay on a retransmitting tunnel for as
    /// long as `outbound_ready` used to say "established". When the struck tunnel
    /// is the last one in its pool, it keeps serving, because a degraded tunnel
    /// beats no tunnel.
    pub async fn outbound_ready(&self, build_id: u32, expected_pool: &PoolId) -> Option<[u8; 32]> {
        #[cfg(feature = "spec-tunnels")]
        {
            let g = self.inner.lock().await;
            let t = g.active.get(&build_id)?;
            if &t.pool != expected_pool {
                return None;
            }
            let now = now_ms();
            if Self::tunnel_expiring(t.created_ms, now) || Self::is_suspect(&g, build_id) {
                return None;
            }
            if Self::outbound_struck(&g, build_id) {
                let pool = t.pool;
                let healthy_neighbour = g.active.values().any(|o| {
                    o.id != build_id
                        && o.pool == pool
                        && !Self::tunnel_expiring(o.created_ms, now)
                        && !Self::is_suspect(&g, o.id)
                        && !Self::outbound_struck(&g, o.id)
                });
                if healthy_neighbour {
                    return None;
                }
            }
            t.hop_meta.first().map(|h| h.peer_key)
        }
        #[cfg(not(feature = "spec-tunnels"))]
        {
            let g = self.inner.lock().await;
            let t = g.active.get(&build_id)?;
            if &t.pool != expected_pool {
                return None;
            }
            Some([0u8; 32])
        }
    }

    /// Picks an established inbound tunnel for tests or replies, returning `(build id, gateway ident, gateway tunnel id)`; `pool` restricts the search to one tunnel pool, with `None` meaning any pool, and `excluded` lists the IDs this attempt must not return.
    #[cfg(feature = "spec-tunnels")]
    #[allow(dead_code)] // The item is kept for now.
    pub async fn next_inbound_for_send(
        &self,
        pool: Option<&PoolId>,
        excluded: &[u32],
    ) -> Option<(u32, [u8; 32], u32)> {
        let g = self.inner.lock().await;
        let now = now_ms();
        let all: Vec<u32> = g
            .inbound
            .values()
            .filter(|t| pool.map(|p| &t.pool == p).unwrap_or(true))
            .filter(|t| !Self::tunnel_expiring(t.created_ms, now))
            .map(|t| t.build_id)
            .collect();
        let healthy: Vec<u32> = all
            .iter()
            .copied()
            .filter(|b| !Self::is_suspect(&g, *b))
            .collect();
        let builds = Self::prefer_healthy(healthy, all);
        let fit: HashMap<u32, TunnelFitness> = builds
            .iter()
            .map(|&b| {
                let failures = g.test_failures.get(&b).copied().unwrap_or(0);
                let alloc_bw = g.allocated_bw_kbps.get(&b).copied();
                (b, TunnelFitness::of(g.quality.get(&b), failures, 0, alloc_bw))
            })
            .collect();
        let build = Self::pick_established_any(&builds, &fit, excluded)?;
        let tid = g.inbound_by_build.get(&build)?;
        let s = g.inbound.get(tid)?;
        Some((s.build_id, s.gateway_ident, s.gateway_tunnel_id))
    }

    /// All established inbound tunnels of `pool` as `(gateway ident, gateway tunnel id, creation unix seconds)` pairs, the lease candidates for that pool's destination; the filter is strict, since leases never leak across pools.
    ///
    /// The **creation** time anchors the lease end date, which is creation plus
    /// `TUNNEL_EXPIRATION_TIMEOUT` minus `TUNNEL_EXPIRATION_THRESHOLD`, so a live
    /// tunnel's lease remains stable across publications while a failed tunnel's
    /// lease disappears with the tunnel itself. Anchoring to the confirmation time
    /// (`promoted_ms`) instead put our leases on a different time base and ended
    /// them `d - 60` s early for a build delay of `d` s; the publication filter
    /// below and the end date now cut at the same instant, `created + 600 s`.
    ///
    /// Under strong filtering, when at least two **clean** tunnels are live,
    /// meaning no failed test, no streaming-loss strike, and no anomalous outlier
    /// whose `eff_rtt` is above `INBOUND_OUTLIER_RTT_US` and above twice the pool's
    /// best, only those are published. A struck tunnel or a crawling gateway then
    /// stops absorbing a share of every inbound connection; fewer than two clean
    /// tunnels falls back to the previous healthy and all order, because a thin
    /// pool publishes what it has.
    pub async fn inbound_leases(&self, pool: &PoolId) -> Vec<([u8; 32], u32, u64)> {
        let g = self.inner.lock().await;
        #[cfg(feature = "spec-tunnels")]
        {
            let matching = |t: &InboundTunnelState| &t.pool == pool;
            let now = now_ms();
            let entry = |s: &InboundTunnelState| {
                (
                    s.gateway_ident,
                    s.gateway_tunnel_id,
                    s.created_ms / 1000,
                )
            };
            let live: Vec<&InboundTunnelState> = g
                .inbound
                .values()
                .filter(|s| matching(s))
                // A lease is never published for a tunnel in its last minute: the hops drop it at creation + 660 s, when it reaches the expiring threshold.
                .filter(|s| !Self::tunnel_expiring(s.created_ms, now))
                .collect();
            let sort_by_prop168 = |rows: &mut Vec<(&InboundTunnelState, Option<u32>)>| {
                if rows.iter().any(|(_, bw)| bw.is_some()) {
                    rows.sort_by_key(|row| std::cmp::Reverse(row.1.unwrap_or(0)));
                }
            };
            let mut all_rows: Vec<(&InboundTunnelState, Option<u32>)> = live
                .iter()
                .map(|s| (*s, g.allocated_bw_kbps.get(&s.build_id).copied()))
                .collect();
            sort_by_prop168(&mut all_rows);
            let all: Vec<([u8; 32], u32, u64)> = all_rows.iter().map(|(s, _)| entry(s)).collect();
            let mut healthy_rows: Vec<(&InboundTunnelState, Option<u32>)> = g
                .inbound_by_build
                .iter()
                .filter(|(b, _)| !Self::is_suspect(&g, **b))
                .filter_map(|(_, tid)| g.inbound.get(tid))
                .filter(|s| matching(s))
                .filter(|s| !Self::tunnel_expiring(s.created_ms, now))
                .map(|s| (s, g.allocated_bw_kbps.get(&s.build_id).copied()))
                .collect();
            sort_by_prop168(&mut healthy_rows);
            let healthy: Vec<([u8; 32], u32, u64)> =
                healthy_rows.iter().map(|(s, _)| entry(s)).collect();
            let best = live
                .iter()
                .filter_map(|s| Self::inbound_eff_rtt(&g, s.build_id))
                .min();
            let mut clean_rows: Vec<(&InboundTunnelState, Option<u32>)> = live
                .iter()
                .filter(|s| g.test_failures.get(&s.build_id).copied().unwrap_or(0) == 0)
                .filter(|s| {
                    g.quality
                        .get(&s.build_id)
                        .map(|q| q.stream_loss_strikes)
                        .unwrap_or(0)
                        == 0
                })
                .filter(|s| match (Self::inbound_eff_rtt(&g, s.build_id), best) {
                    (Some(eff), Some(best)) => {
                        !(eff > Self::INBOUND_OUTLIER_RTT_US
                            && eff > best.saturating_mul(2))
                    }
                    _ => true,
                })
                .map(|s| (*s, g.allocated_bw_kbps.get(&s.build_id).copied()))
                .collect();
            sort_by_prop168(&mut clean_rows);
            let clean: Vec<([u8; 32], u32, u64)> =
                clean_rows.iter().map(|(s, _)| entry(s)).collect();
            if clean.len() >= 2 {
                return clean;
            }
            Self::prefer_healthy(healthy, all)
        }
        #[cfg(not(feature = "spec-tunnels"))]
        {
            let _ = pool;
            Vec::new()
        }
    }

    /// The test-sampled latency estimate of an inbound tunnel, or `None` until the
    /// tunnel has a sample.
    #[cfg(feature = "spec-tunnels")]
    fn inbound_eff_rtt(g: &TunnelManagerInner, build: u32) -> Option<u64> {
        let q = g.quality.get(&build)?;
        if q.samples == 0 {
            return None;
        }
        Some(effective_rtt_us(q))
    }

    /// Runs the tunnel test state machine: sweeps timed-out tests, failing a tunnel after 2 consecutive failures but never the last one, then sends new tests through an outbound-to-inbound pair. In the sweep, the first timeout marks a tunnel suspect and excludes it from service, while a second consecutive timeout removes it when other tunnels remain in that direction of the same pool; the last tunnel of a pool is kept as suspect and replaced instead of being removed.
    #[cfg(feature = "spec-tunnels")]
    pub async fn sweep_tunnel_tests(&self, now: u64, profiles: &crate::profiles::PeerProfiles) {
        // In the test pass, a test still pending at the next manage tick (~10 s) is counted failed, because the timeout is one cycle rather than a fixed 30 s.
        const TEST_TIMEOUT_MS: u64 = 10_000;
        let expired: Vec<TunnelTestEntry> = {
            let mut g = self.inner.lock().await;
            let ids: Vec<u32> = g
                .tests
                .iter()
                .filter(|(_, t)| now.saturating_sub(t.sent_ms) > TEST_TIMEOUT_MS)
                .map(|(k, _)| *k)
                .collect();
            ids.into_iter()
                .filter_map(|id| g.tests.remove(&id))
                .collect()
        };
        for entry in expired {
            // Any failed test leaves a pool short of a tunnel, whether the tunnel
            // is removed or stays out of service as suspect, so the maintenance
            // loop is woken once the sweep is done.
            let mut deficit = false;
            // This records hop context for correlation: the outbound first hop and the inbound gateway, taken as the first 8 bytes of each RouterHash; failures tied to one hop point at a bad peer, while spread failures point at path quality.
            let (out_first, in_gw, out_first_pk, in_gw_pk) = {
                let g = self.inner.lock().await;
                let out_first_pk = g
                    .active
                    .get(&entry.out_id)
                    .and_then(|t| t.hop_meta.first())
                    .map(|h| h.peer_key);
                let in_gw_pk = g
                    .inbound_by_build
                    .get(&entry.in_id)
                    .copied()
                    .and_then(|tid| g.inbound.get(&tid))
                    .and_then(|s| s.hops.first())
                    .map(|h| h.peer_key);
                (
                    out_first_pk.map(|k| hex::encode(&k[..8])),
                    in_gw_pk.map(|k| hex::encode(&k[..8])),
                    out_first_pk,
                    in_gw_pk,
                )
            };
            tracing::warn!(
                out = entry.out_id,
                inbound = entry.in_id,
                out_first = ?out_first,
                in_gw = ?in_gw,
                out_versions = ?entry.out_versions,
                in_versions = ?entry.in_versions,
                "tunnel test timed out"
            );
            // This is selection feedback, a deliberate departure from penalizing only failed builds: a hop that accepts builds but drops test traffic would otherwise keep an agreed-only history and never be skipped. In live49, one inbound gateway caused 8 111 of 13 255 timeouts (61 %).
            match (out_first_pk, in_gw_pk) {
                (Some(a), Some(b)) if a == b => profiles.tunnel_test_failed(&a).await,
                (a, b) => {
                    if let Some(pk) = a {
                        profiles.tunnel_test_failed(&pk).await;
                    }
                    if let Some(pk) = b {
                        profiles.tunnel_test_failed(&pk).await;
                    }
                }
            }
            let mut g = self.inner.lock().await;
            let out_row = TunnelRow {
                build: entry.out_id,
                generation: entry.out_generation,
            };
            let in_row = TunnelRow {
                build: entry.in_id,
                generation: entry.in_generation,
            };
            for (row, partner_row) in [(out_row, in_row), (in_row, out_row)] {
                // A test whose tunnel was removed while the probe was in flight,
                // through rotation or an earlier failure, has no row left to
                // charge; a successor that reused the build ID is a different
                // tunnel and must not inherit the strike.
                if !g.row_is_live(row) {
                    tracing::debug!(
                        build = row.build,
                        generation = row.generation,
                        "tunnel test timed out for a route that is gone; result dropped"
                    );
                    continue;
                }
                let bid = row.build;
                let partner = partner_row.build;
                // This is partner-aware attribution from the live122 post-mortem: a single dead peer appears in many pairs at once, and counting each pair against **both** legs killed healthy outbound tunnels (1 170 removals in 6.7 h, client pools stuck at `out=0/10`), so a failure counts only once per distinct partner and a tunnel is failed only after failing with different peers.
                let failed = {
                    // Partners are deduplicated only for the OUTBOUND leg: a bad inbound is the common case, since its gateway accepted the build but stopped forwarding, and must die fast, while an outbound must not be condemned by one dead partner (live122: healthy outbounds were removed and client pools sat at `out=0/10`). A genuinely bad outbound still fails with several different inbounds and is removed as before.
                    let dedup = bid == entry.out_id;
                    let is_new_partner = {
                        let seen = g.test_fail_partners.entry(bid).or_default();
                        seen.insert(partner)
                    };
                    if is_new_partner || !dedup {
                        let cnt = g.test_failures.entry(bid).or_insert(0);
                        *cnt += 1;
                    }
                    g.test_failures.get(&bid).copied().unwrap_or(0)
                        >= Self::TEST_FAILURES_TO_FAIL
                };
                if failed {
                    deficit = true;
                    let mut removed = false;
                    if let Some(own_pool) = g.active.get(&bid).map(|t| t.pool) {
                        // Under Proposal 171, the single most recently failed outbound tunnel in this pool is tracked.
                        g.last_failed_outbound.insert(own_pool, bid);
                        // The last tunnel of **its own pool** is not failed, since
                        // it is kept as test-failed and a replacement is built; the
                        // guard is per pool, and a live tunnel of another pool
                        // cannot stand in for this one.
                        let siblings = g.active.values().filter(|t| t.pool == own_pool).count();
                        if siblings > 1 && g.remove_outbound(bid).is_some() {
                            g.out_test_failed += 1;
                            removed = true;
                        }
                    } else if let Some(tid) = g.inbound_by_build.get(&bid).copied() {
                        let siblings = g
                            .inbound
                            .get(&tid)
                            .map(|s| {
                                let own_pool = s.pool;
                                g.inbound.values().filter(|s| s.pool == own_pool).count()
                            })
                            .unwrap_or(0);
                        if siblings > 1 && g.remove_inbound_build(bid).is_some() {
                            g.in_test_failed += 1;
                            removed = true;
                        }
                    }
                    if removed {
                        // `remove_outbound` and `remove_inbound` already dropped
                        // the failure and quality rows with the tunnel.
                        tracing::info!(
                            build = bid,
                            "tunnel failed after repeated test timeouts; removed"
                        );
                    } else {
                        // The last tunnel in its direction is kept as test-failed and a replacement is built instead of removing it; the count stays at the threshold so the tunnel remains out of service until it recovers or a later sweep removes it once a replacement exists.
                        g.test_failures.insert(bid, Self::TEST_FAILURES_TO_FAIL);
                        tracing::info!(
                            build = bid,
                            "tunnel remains suspect (no replacement yet); kept out of service"
                        );
                    }
                } else {
                    // The detailed `tunnel test timed out` WARN above is the warning for a failed test; per-tunnel state changes stay at debug so a 5 %/min failure rate does not triple the warning count (live77: 6 701 of these in 22.5 h).
                    tracing::debug!(
                        build = bid,
                        "tunnel test failed (first strike); marked suspect, excluded from service"
                    );
                }
            }
            if deficit {
                self.notify_pool_deficit();
            }
        }
    }

    /// Runs the tunnel test state machine: sweeps timed-out tests, then tests as many established outbound-to-inbound pairs as the concurrency bound allows.
    ///
    /// The budget is **per pool**, because each pool runs its own test pass: a router hosting several client destinations used to share a single global limit of 3 in-flight tests, so all but one pool were starved and their dead tunnels were detected only after the 10 s timeout swept an unrelated pool's slots.
    #[cfg(feature = "spec-tunnels")]
    pub async fn run_tunnel_tests(&self, ctx: &RouterContext) {
        let now = now_ms();
        // The first step sweeps timed-out tests.
        self.sweep_tunnel_tests(now, ctx.profiles()).await;
        // The second step selects pools that have at least one outbound and one inbound tunnel.
        let pools: Vec<PoolId> = {
            let g = self.inner.lock().await;
            let mut v: Vec<PoolId> = g.active.values().map(|t| t.pool).collect();
            v.sort_unstable();
            v.dedup();
            v.retain(|pool| {
                g.inbound_by_build
                    .values()
                    .any(|tid| g.inbound.get(tid).map(|s| &s.pool) == Some(pool))
            });
            v
        };
        // The third step sends new tests per pool under bounded concurrency.
        for pool in pools {
            for _ in 0..Self::MAX_ACTIVE_TESTS_PER_POOL {
                if !self.send_one_tunnel_test(ctx, &pool).await {
                    break;
                }
            }
        }
    }

    /// Gives one freshly promoted client tunnel its first quality sample without
    /// waiting for the next periodic cycle.
    ///
    /// The regular `run_tunnel_tests` pass runs every ~10 s, so a new gateway would otherwise stay unmeasured for that long. The same [`Self::MAX_ACTIVE_TESTS_PER_POOL`] bound applies: when the pool is saturated the probe is skipped and the periodic pass picks the newcomer up, where untested tunnels rank first.
    #[cfg(feature = "spec-tunnels")]
    pub async fn probe_single_pool(&self, ctx: &RouterContext, pool: PoolId) {
        let _ = self.send_one_tunnel_test(ctx, &pool).await;
    }

    /// Records the first usable tunnel of each direction for `pool` on this router instance, as wall-clock milliseconds written once.
    #[cfg(feature = "spec-tunnels")]
    async fn note_first_usable_for_pool(&self, ctx: &RouterContext, pool: PoolId) {
        let now = now_ms();
        let g = self.inner.lock().await;
        let out = g.active.values().any(|t| {
            t.pool == pool
                && !Self::tunnel_expiring(t.created_ms, now)
                && !Self::is_suspect(&g, t.id)
        });
        let inn = g.inbound.values().any(|s| {
            s.pool == pool
                && !Self::tunnel_expiring(s.created_ms, now)
                && !Self::is_suspect(&g, s.build_id)
        });
        drop(g);
        if out {
            ctx.note_first_usable_tunnel(false, now);
        }
        if inn {
            ctx.note_first_usable_tunnel(true, now);
        }
    }

    /// Spawns the first-probe task of a freshly promoted tunnel.
    ///
    /// Only client pools are probed: the router's own exploratory pool is serviced by the periodic pass and its tunnels never pin a customer's traffic. The probe runs detached so a build reply is never delayed, and the same completion path stamps the instance's first usable tunnel of each direction once a row is actually usable.
    pub fn spawn_client_probe(&self, ctx: &RouterContext, promoted: Option<PoolId>) {
        #[cfg(feature = "spec-tunnels")]
        {
            let Some(pool) = promoted else {
                return;
            };
            let own = *ctx.identity().ident_hash();
            let needs_stamp = ctx.tunnel_first_usable_ms(false) == 0
                || ctx.tunnel_first_usable_ms(true) == 0;
            if pool == own && !needs_stamp {
                return;
            }
            let manager = self.clone();
            let ctx = ctx.clone();
            tokio::spawn(async move {
                if needs_stamp {
                    manager.note_first_usable_for_pool(&ctx, pool).await;
                }
                if pool != own {
                    manager.probe_single_pool(&ctx, pool).await;
                }
            });
        }
        #[cfg(not(feature = "spec-tunnels"))]
        {
            let _ = (ctx, promoted);
        }
    }

    /// Picks and sends one tunnel test for `pool`, returning `false` when no test could be sent because the budget was exhausted, no usable pair existed, or the send failed.
    #[cfg(feature = "spec-tunnels")]
    async fn send_one_tunnel_test(&self, ctx: &RouterContext, pool: &PoolId) -> bool {
        use rand::Rng;

        let now = now_ms();
        let active_peers: HashSet<[u8; 32]> =
            ctx.active_peer_set().await.into_iter().collect();
        let pick = {
            let mut g = self.inner.lock().await;
            let in_flight = g.tests.values().filter(|t| &t.pool == pool).count();
            if in_flight >= Self::MAX_ACTIVE_TESTS_PER_POOL
                || g.active.is_empty()
                || g.inbound_by_build.is_empty()
            {
                None
            } else {
                // Pairs that are already under test are skipped.
                let used_out: HashSet<u32> = g.tests.values().map(|t| t.out_id).collect();
                let used_in: HashSet<u32> = g.tests.values().map(|t| t.in_id).collect();
                // Outbound tunnels whose first hop currently has an active session are preferred, since otherwise the send fails with "no session for peer".
                let all_out: Vec<(u32, [u8; 32])> = g
                    .active
                    .values()
                    .filter(|t| &t.pool == pool)
                    .filter_map(|t| t.hop_meta.first().map(|h| (t.id, h.peer_key)))
                    .collect();
                let sendable: Vec<u32> = all_out
                    .iter()
                    .filter(|(_, fh)| active_peers.contains(fh))
                    .map(|(id, _)| *id)
                    .collect();
                let out_ids: Vec<u32> = if sendable.is_empty() {
                    all_out
                        .iter()
                        .map(|(id, _)| *id)
                        .filter(|id| !used_out.contains(id))
                        .collect()
                } else {
                    sendable
                        .into_iter()
                        .filter(|id| !used_out.contains(id))
                        .collect()
                };
                let in_builds: Vec<u32> = g
                    .inbound_by_build
                    .iter()
                    .filter(|(_, tid)| g.inbound.get(tid).map(|s| &s.pool) == Some(pool))
                    .map(|(b, _)| *b)
                    .filter(|b| !used_in.contains(b))
                    .collect();
                // Untested tunnels come first and then suspects, while a pair with
                // fresh confirmation does not spend a slot; the freshness filter is
                // applied per *pair*, not per arm, so a live inbound never blocks a
                // newcomer's first test.
                g.sync_inbound_liveness_into_quality();
                let (out_ids, in_builds) =
                    rank_test_pair_arms(out_ids, in_builds, &g.quality, &g.test_failures, now);
                // A partner combination this pool has not tried recently is preferred, so `min_rtt_us` sees several pairings; once every combination is on the list, the first pair is used as a fallback.
                let mut pair = None;
                'pair: for &out_id in &out_ids {
                    for &in_build in &in_builds {
                        if !g.tested_pairs.contains(&(out_id, in_build)) {
                            pair = Some((out_id, in_build));
                            break 'pair;
                        }
                    }
                }
                let pair = pair.or(match (out_ids.first(), in_builds.first()) {
                    (Some(a), Some(b)) => Some((*a, *b)),
                    _ => None,
                });
                match pair {
                    Some((out_id, in_build)) => {
                        let first = g
                            .active
                            .get(&out_id)
                            .and_then(|t| t.hop_meta.first())
                            .map(|h| h.peer_key);
                        let inb = g
                            .inbound_by_build
                            .get(&in_build)
                            .and_then(|tid| g.inbound.get(tid))
                            .map(|s| {
                                (
                                    s.build_id,
                                    s.gateway_ident,
                                    s.gateway_tunnel_id,
                                    s.endpoint_tunnel_id,
                                )
                            });
                        match (first, inb) {
                            (Some(f), Some(i)) => Some((out_id, f, i.0, i.1, i.2, i.3)),
                            _ => None,
                        }
                    }
                    None => None,
                }
            }
        };
        let Some((out_id, out_first, in_build, in_gw, in_tid, in_endpoint_tid)) = pick else {
            return false;
        };
        let test_id = next_message_id();
        let ts = monotonic_us();
        // One one-time key is used per test: the payload is sealed before the
        // request leaves and the same key verifies the response.
        let mut key = [0u8; 32];
        rand::rng().fill_bytes(&mut key);
        let payload = seal_tunnel_test(&key, test_id, in_endpoint_tid, ts);
        let m = I2npMessage {
            msg_type: I2npMessageType::TunnelTest,
            payload,
        };
        let bytes = m.encode_full(test_id, default_expiration()).to_vec();
        let delivery = TunnelDelivery::Tunnel {
            hash: in_gw,
            tunnel_id: in_tid,
        };
        // The test is registered before the probe can be answered; a reply that
        // comes back while the local send is still in progress, as with a fast pair
        // and a slow first hop, would otherwise be dropped as an unknown test and
        // the round trip would stay unsampled.
        let sent_ms = now_ms();
        let out_versions: Vec<String>;
        let in_versions: Vec<String>;
        let out_generation: u64;
        let in_generation: u64;
        {
            let mut g = self.inner.lock().await;
            out_versions = g
                .active
                .get(&out_id)
                .map(|t| t.hop_meta.iter().map(|h| h.version.clone()).collect())
                .unwrap_or_default();
            in_versions = g
                .inbound_by_build
                .get(&in_build)
                .and_then(|tid| g.inbound.get(tid))
                .map(|s| s.hops.iter().map(|h| h.version.clone()).collect())
                .unwrap_or_default();
            // The result is pinned to the rows that were measured; the pair was
            // selected under this same lock, so both rows are installed.
            out_generation = g.active.get(&out_id).map_or(0, |t| t.generation);
            in_generation = g
                .inbound_by_build
                .get(&in_build)
                .and_then(|tid| g.inbound.get(tid))
                .map_or(0, |s| s.generation);
            g.tests.insert(
                test_id,
                TunnelTestEntry {
                    out_id,
                    in_id: in_build,
                    in_endpoint_tid,
                    out_generation,
                    in_generation,
                    pool: *pool,
                    key,
                    sent_ms,
                    out_versions,
                    in_versions,
                },
            );
        }
        match self
            .send_tunnel_data_with_delivery(ctx, out_first, out_id, pool, delivery, bytes)
            .await
        {
            Ok(()) => {
                let mut g = self.inner.lock().await;
                g.tested_pairs.push_back((out_id, in_build));
                while g.tested_pairs.len() > Self::TESTED_PAIRS_CAP {
                    g.tested_pairs.pop_front();
                }
                debug!(
                    test = test_id,
                    out = out_id,
                    inbound = in_build,
                    "tunnel test sent"
                );
                true
            }
            Err(e) => {
                // Only this registration is withdrawn, since a fast reply may already have consumed it and booked the round trip.
                let mut g = self.inner.lock().await;
                if g.tests.get(&test_id).is_some_and(|t| t.sent_ms == sent_ms) {
                    g.tests.remove(&test_id);
                }
                tracing::warn!(?e, "tunnel test could not be sent");
                false
            }
        }
    }

    /// Charges one successful round trip to both legs of the tested pair.
    ///
    /// The `quality` row keeps the EWMA used for selection, the rolling **best**
    /// sample so that a fast leg is not dragged down by a slow partner, and the
    /// confirmation time that lets the periodic pass skip a pair which is
    /// demonstrably working. Both legs are addressed by [`TunnelRow`] and written
    /// only while that exact row is installed.
    #[cfg(feature = "spec-tunnels")]
    fn record_pair_quality(
        g: &mut TunnelManagerInner,
        out: TunnelRow,
        inn: TunnelRow,
        dlt: u64,
        now: u64,
    ) {
        for row in [out, inn] {
            // A reply that arrives after its tunnel was removed, through routine
            // rotation or a test failure, must not re-create the state the removal
            // already dropped and must never charge a successor that reused the
            // build ID.
            if !g.row_is_live(row) {
                continue;
            }
            let bid = row.build;
            let q = g.quality.entry(bid).or_default();
            q.ewma_rtt_us = if q.samples == 0 {
                dlt
            } else {
                (q.ewma_rtt_us * 3 + dlt) / 4
            };
            // A single lucky ping must not freeze the estimate, so the best sample is pulled back up slowly once the leg degrades.
            q.min_rtt_us = if q.samples == 0 || dlt < q.min_rtt_us {
                dlt
            } else {
                (q.min_rtt_us * 15 + dlt) / 16
            };
            q.samples = q.samples.saturating_add(1);
            q.last_ok_ms = now;
            q.stream_loss_strikes = 0;
            g.test_failures.remove(&bid);
            g.test_fail_partners.remove(&bid);
        }
    }

    /// Processes a received tunnel test response: authenticates the one-time key,
    /// requires arrival through the tested inbound tunnel, and then updates latency
    /// and quality, clears failure counters, and attributes the round-trip share of
    /// every hop to the peer profiles.
    ///
    /// The `arrived_via_build_id` is the build ID of the inbound endpoint that decrypted the cell. A test that arrives any other way, through a direct `TunnelGateway`, a transit endpoint, or another tunnel, is discarded without touching the pending entry, so an outbound endpoint cannot shortcut the inbound leg and an observer cannot forge or cancel the probe. The `profiles` argument is optional so tests and callers without a router context keep the manager-only behavior.
    pub async fn process_tunnel_test(
        &self,
        payload: &[u8],
        arrived_via_build_id: Option<u32>,
        profiles: Option<&crate::profiles::PeerProfiles>,
    ) -> bool {
        if payload.len() < 4 {
            return false;
        }
        let test_id = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
        let hops: Vec<[u8; 32]>;
        let (entry, dlt) = {
            let mut g = self.inner.lock().await;
            // The entry stays pending until the payload authenticates, because a forged or misrouted copy must not cancel the real probe.
            let Some(entry) = g.tests.get(&test_id).cloned() else {
                debug!(test = test_id, "tunnel test response for unknown test");
                return false;
            };
            if arrived_via_build_id != Some(entry.in_id) {
                debug!(
                    test = test_id,
                    arrived_via = ?arrived_via_build_id,
                    expected = entry.in_id,
                    "tunnel test did not arrive through the tested inbound tunnel, dropped"
                );
                return false;
            }
            let Some(ts) = open_tunnel_test(&entry.key, test_id, entry.in_endpoint_tid, payload)
            else {
                debug!(
                    test = test_id,
                    "tunnel test failed one-time-key verification, dropped"
                );
                return false;
            };
            g.tests.remove(&test_id);
            let dlt = monotonic_us().saturating_sub(ts);
            let out_row = TunnelRow {
                build: entry.out_id,
                generation: entry.out_generation,
            };
            let in_row = TunnelRow {
                build: entry.in_id,
                generation: entry.in_generation,
            };
            hops = {
                let mut v: Vec<[u8; 32]> = g
                    .outbound_tunnel(out_row)
                    .map(|t| t.hop_meta.iter().map(|h| h.peer_key).collect())
                    .unwrap_or_default();
                if let Some(inb) = g.inbound_tunnel(in_row) {
                    v.extend(inb.hops.iter().map(|h| h.peer_key));
                }
                v
            };
            let now = now_ms();
            Self::record_pair_quality(&mut g, out_row, in_row, dlt, now);
            (entry, dlt)
        };
        // Each hop of the pair is charged its share of the round trip, the
        // forwarding signal by which the profile organizer ranks gateways.
        if let Some(profiles) = profiles {
            if !hops.is_empty() {
                let per_hop_ms = (dlt as f32 / 1000.0) / hops.len() as f32;
                profiles.record_tunnel_hop_rtt(&hops, per_hop_ms).await;
            }
        }
        info!(
            test = test_id,
            dlt_us = dlt,
            out = entry.out_id,
            inbound = entry.in_id,
            out_versions = ?entry.out_versions,
            in_versions = ?entry.in_versions,
            "tunnel test succeeded"
        );
        true
    }

    pub async fn pending_count(&self) -> usize {
        let g = self.inner.lock().await;
        let mut n = g.pending.len();
        #[cfg(feature = "spec-tunnels")]
        {
            n += g.pending_inbound.len();
        }
        n
    }

    /// Returns the precise tunnel creation success rate as a percentage: promoted builds over initiated ones, or 100 % until the first build concludes, when nothing is treated as unknown.
    pub async fn creation_success_rate_percent(&self) -> f64 {
        let g = self.inner.lock().await;
        if g.builds_started == 0 {
            100.0
        } else {
            100.0 * g.builds_succeeded as f64 / g.builds_started as f64
        }
    }

    /// Counts active tunnels of `pool` whose age has exceeded the preemptive rotation percentage of `max_age_ms`.
    pub async fn rotation_needed(&self, pool: &PoolId, max_age_ms: u64, preempt_pct: u8) -> usize {
        if preempt_pct == 0 {
            return 0;
        }
        let threshold = (max_age_ms.saturating_mul(preempt_pct as u64)) / 100;
        let now = now_ms();
        let g = self.inner.lock().await;
        g.active
            .values()
            .filter(|t| &t.pool == pool)
            .filter(|t| {
                let base = t.promoted_ms.unwrap_or(t.created_ms);
                let age = now.saturating_sub(base);
                age >= threshold && age < max_age_ms
            })
            .count()
    }

    /// Marks one destination pool as retired, its destination having been removed or rotated; `prune_expired` then drops all of its inbound endpoints once past expiry instead of preserving the newest one indefinitely.
    pub async fn retire_pool(&self, pool: PoolId) {
        #[cfg(feature = "spec-tunnels")]
        {
            self.inner.lock().await.retired_pools.insert(pool);
        }
        #[cfg(not(feature = "spec-tunnels"))]
        let _ = pool;
    }

    /// Marks several removed destination pools as retired (see [`Self::retire_pool`]).
    pub async fn retire_pools(&self, pools: &[PoolId]) {
        #[cfg(feature = "spec-tunnels")]
        if !pools.is_empty() {
            let mut g = self.inner.lock().await;
            for &pool in pools {
                g.retired_pools.insert(pool);
            }
        }
        #[cfg(not(feature = "spec-tunnels"))]
        let _ = pools;
    }

    /// Drops tunnels past their life: pending builds older than
    /// `pending_max_age_ms`, transit tunnels according to their constants, active
    /// tunnels past `active_max_age_ms`, and inbound endpoints past the same
    /// window. A removal takes the auxiliary state keyed by the tunnel's build ID
    /// (`quality`, test failures, and tested partners) with it through the same
    /// helpers a failure removal uses.
    ///
    /// Returns `(pruned_pending, pruned_active, pruned_inbound)`. The newest inbound endpoint per active pool survives even when it is stale, because a router with no inbound tunnel has no path for a lease-set reply.
    pub async fn prune_expired(
        &self,
        pending_max_age_ms: u64,
        active_max_age_ms: u64,
        profiles: &crate::profiles::PeerProfiles,
    ) -> (usize, usize, usize) {
        self.prune_expired_with_shutdown(pending_max_age_ms, active_max_age_ms, profiles, false)
            .await
    }

    /// This works like [`Self::prune_expired`], except that when `shutting_down` is `true` the newest inbound endpoint per pool is no longer exempted from expiration and drops at `active_max_age_ms` without the extra grace tail, so a graceful shutdown drains all of our own inbound tunnels down to zero.
    pub async fn prune_expired_with_shutdown(
        &self,
        pending_max_age_ms: u64,
        active_max_age_ms: u64,
        profiles: &crate::profiles::PeerProfiles,
        shutting_down: bool,
    ) -> (usize, usize, usize) {
        let now = now_ms();
        let now_mono = monotonic_ms();
        // Transit tunnels expire at `TUNNEL_EXPIRATION_TIMEOUT` (660 s), and
        // tunnels that never carried traffic expire earlier. Each shard is pruned
        // under its own lock before `inner` is even taken, so a sweep never stalls
        // the forwarding path, and monotonic time is used so wall-clock jumps never
        // drop transit tunnels prematurely.
        #[cfg(feature = "spec-tunnels")]
        {
            self.transit.prune_expired(now_mono);
            self.transit
                .cleanup_fragments(i2p_crypto::tunnel_crypto::FRAGMENT_EXPIRY_MS);
        }
        let mut g = self.inner.lock().await;
        let mut removed_pending = 0usize;
        let mut removed_active = 0usize;
        let mut removed_inbound = 0usize;
        // Expired build hops are collected under the manager lock and
        // `profiles.non_replied(...).await` is charged only after `drop(g)`, so
        // `TunnelManagerInner` is never held across an `.await`.
        let mut non_replied_hops: Vec<([u8; 32], usize)> = Vec::new();
        // Keys are collected first to avoid borrow conflicts. The deadline comes
        // from the reservation, so a request still sitting in the dial queue keeps
        // its attempt alive and is not deleted behind a path that can still deliver
        // it.
        let pending_keys: Vec<u32> = g
            .pending
            .iter()
            .filter(|(k, t)| now > build_deadline(&g, **k, t.created_ms, pending_max_age_ms))
            .map(|(k, _)| *k)
            .collect();
        for k in pending_keys {
            if let Some(t) = g.pending.remove(&k) {
                removed_pending += 1;
                #[cfg(feature = "spec-tunnels")]
                g.requested_min_bw_kbps.remove(&k);
                if let Some(attempt) = g.builds_in_flight.remove(&k) {
                    g.build_lifecycle.expired += 1;
                    if let Some(kind) = attempt.reply_kind {
                        g.short_reply_stats[kind.index()].expired += 1;
                    }
                    release_attempt_keys(&mut g, &attempt);
                }
                build_cohort_mut(&mut g, false, t.short_keys.is_none()).expired += 1;
                let len = t.hop_meta.len();
                let hops: Vec<String> = t
                    .hop_meta
                    .iter()
                    .map(|h| hex::encode(&h.peer_key[..8]))
                    .collect();
                info!(id = k, len, hops = ?hops, "pruned expired pending tunnel");
                // As in the `TunnelNonReplied` accounting, the build never completed, so every hop is charged, weighted by tunnel length.
                for hop in &t.hop_meta {
                    non_replied_hops.push((hop.peer_key, len));
                }
            }
        }
        #[cfg(feature = "spec-tunnels")]
        {
            let pi_keys: Vec<u32> = g
                .pending_inbound
                .iter()
                .filter(|(k, t)| now > build_deadline(&g, **k, t.created_ms, pending_max_age_ms))
                .map(|(k, _)| *k)
                .collect();
            for k in pi_keys {
                if let Some(t) = g.remove_pending_inbound(k) {
                    removed_pending += 1;
                    g.requested_min_bw_kbps.remove(&k);
                    if let Some(attempt) = g.builds_in_flight.remove(&k) {
                        g.build_lifecycle.expired += 1;
                        if let Some(kind) = attempt.reply_kind {
                            g.short_reply_stats[kind.index()].expired += 1;
                        }
                        release_attempt_keys(&mut g, &attempt);
                    }
                    build_cohort_mut(&mut g, true, t.short_keys.is_none()).expired += 1;
                    let len = t.hop_meta.len();
                    let hops: Vec<String> = t
                        .hop_meta
                        .iter()
                        .map(|h| hex::encode(&h.peer_key[..8]))
                        .collect();
                    info!(id = k, len, hops = ?hops, "pruned expired pending inbound tunnel");
                    for hop in &t.hop_meta {
                        non_replied_hops.push((hop.peer_key, len));
                    }
                }
            }
            // Stale fragment-assembly state is expired outside
            // `TunnelManager::inner` through the per-tunnel assembler mutexes.
            let runtimes: Vec<Arc<InboundRuntime>> = g
                .inbound_rt
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .values()
                .cloned()
                .collect();
            for rt in runtimes {
                rt.assembler
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .cleanup(i2p_crypto::tunnel_crypto::FRAGMENT_EXPIRY_MS);
            }
        }
        // The inbound endpoint rule comes from the live69 post-mortem: nothing used to remove them, so tunnel IDs lived on long after every hop had forgotten them, with `/api/status` showing endpoints aged 10 h against a 660 s tunnel life and their cells falling through to `unknown_inbound_data` (43 k in that run). The local endpoint is now kept alive for `INBOUND_ENDPOINT_GRACE_MS` (60 s) past `active_max_age_ms`, while `inbound_leases` already stops advertising it at 600 s, so trailing in-flight cells arriving during a proxy or stream LeaseSet2 hand-off are still decrypted cleanly instead of dropped with WARN. The newest endpoint is preserved **per live pool**, so one healthy pool never lets another active pool drop its last reply path, while retired or rotated pools drain cleanly once past expiry instead of leaking a zombie endpoint for ever.
        #[cfg(feature = "spec-tunnels")]
        {
            let mut newest_by_pool: HashMap<PoolId, (u32, u64)> = HashMap::new();
            if !shutting_down {
                for (&k, t) in &g.inbound {
                    if g.retired_pools.contains(&t.pool) {
                        continue;
                    }
                    newest_by_pool
                        .entry(t.pool)
                        .and_modify(|cur| {
                            if t.created_ms > cur.1 {
                                *cur = (k, t.created_ms);
                            }
                        })
                        .or_insert((k, t.created_ms));
                }
            }
            let inbound_prune_age_ms = if shutting_down {
                active_max_age_ms
            } else {
                active_max_age_ms.saturating_add(INBOUND_ENDPOINT_GRACE_MS)
            };
            let stale: Vec<(u32, bool)> = g
                .inbound
                .iter()
                .filter_map(|(k, t)| {
                    if newest_by_pool.get(&t.pool).is_some_and(|(id, _)| id == k) {
                        return None;
                    }
                    let age = now.saturating_sub(t.created_ms);
                    // The endpoint expired by age, with the grace window covering trailing cells.
                    if age > inbound_prune_age_ms {
                        return Some((*k, false));
                    }
                    // A dead inbound, from the live122 post-mortem: it failed at
                    // least one test and has never delivered a single
                    // checksum-verified cell (`delivered_msgs == 0`, not
                    // `received_msgs == 0`, which also counts corrupt attempts).
                    // Valid cells carrying only the first fragment of an incomplete
                    // message still increment `delivered_msgs`, so they keep the
                    // tunnel alive.
                    let delivered_msgs = g.inbound_live_counts(*k, t).2;
                    let dead = age > DEAD_INBOUND_MIN_AGE_MS
                        && delivered_msgs == 0
                        && g.test_failures
                            .get(&t.build_id)
                            .copied()
                            .unwrap_or(0)
                            > 0;
                    if dead {
                        Some((*k, true))
                    } else {
                        None
                    }
                })
                .collect();
            for (k, dead) in stale {
                // There is one removal path, and the endpoint, its build-ID
                // mapping, and every auxiliary row keyed by that build ID go
                // together.
                let Some(t) = g.remove_inbound(k) else {
                    continue;
                };
                removed_inbound += 1;
                if dead {
                    g.in_dead += 1;
                } else {
                    g.in_expired += 1;
                }
                // The IDs are remembered because peers keep sending into the tunnel for as long as their cached lease set lists it, and those cells show up as "unknown inbound data"; matching them here tells a lease we published and then dropped apart from plain transit noise. The value `k` is the endpoint ID a cell will carry, while the lease advertised `t.gateway_tunnel_id`.
                g.reply_lease_ids
                    .push_back((t.gateway_tunnel_id, k, now));
                while g.reply_lease_ids.len() > Self::REPLY_LEASE_MEMORY {
                    g.reply_lease_ids.pop_front();
                }
                debug!(
                    id = k,
                    build = t.build_id,
                    dead,
                    age_s = now.saturating_sub(t.created_ms) / 1000,
                    "pruned expired inbound tunnel"
                );
            }
            if !g.retired_pools.is_empty() {
                let remaining_pools: HashSet<PoolId> =
                    g.inbound.values().map(|t| t.pool).collect();
                g.retired_pools.retain(|p| remaining_pools.contains(p));
            }
        }
        let active_keys: Vec<u32> = g
            .active
            .iter()
            .filter(|(_, t)| {
                let base = t.promoted_ms.unwrap_or(t.created_ms);
                now.saturating_sub(base) > active_max_age_ms
            })
            .map(|(k, _)| *k)
            .collect();
        for k in active_keys {
            // The normal rotation used to drop only the `active` entry, so
            // `quality`, `test_failures`, and `test_fail_partners` accumulated one
            // dead row per rotated tunnel for the whole run.
            if g.remove_outbound(k).is_some() {
                removed_active += 1;
                g.out_expired += 1;
                info!(id = k, "pruned expired active tunnel");
            }
        }
        // A stale zero-hop inbound ID is retired once idle so it does not act as an
        // uptime-long fingerprint.
        #[cfg(feature = "spec-tunnels")]
        if g.zero_hop_inbound.is_some()
            && now_mono.saturating_sub(g.zero_hop_inbound_created_mono_ms)
                >= DEFAULT_ACTIVE_TUNNEL_MAX_AGE_MS
        {
            let has_inflight_zero_hop = g
                .builds_in_flight
                .values()
                .any(|a| a.reply_kind == Some(ReplyPathKind::LocalZeroHop))
                || g.short_reply_keys
                    .values()
                    .any(|e| e.path_kind == ReplyPathKind::LocalZeroHop);
            if !has_inflight_zero_hop {
                g.zero_hop_inbound = None;
            }
        }
        #[cfg(feature = "spec-tunnels")]
        let live_outbound: std::collections::HashSet<(u32, u64)> = g
            .active
            .iter()
            .map(|(&id, t)| (id, t.generation))
            .collect();
        drop(g);
        #[cfg(feature = "spec-tunnels")]
        {
            self.outbound_buffers
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .retain(|key, _| live_outbound.contains(key));
        }
        for (peer_key, len) in non_replied_hops {
            profiles.non_replied(&peer_key, len).await;
        }
        (removed_pending, removed_active, removed_inbound)
    }
}

// These are the default rotation windows, kept at development values for now and to be refined later.
/// The standard record counts are `STANDARD_NUM_RECORDS` (4) and `MAX_NUM_RECORDS` (8), so a build message carries 4 records up to 4 hops including a phony hop, and 8 records beyond that, for short and long records alike.
pub const STANDARD_NUM_RECORDS: usize = 4;
pub const MAX_NUM_RECORDS: usize = 8;

/// The minimum router version supporting short tunnel build messages, following `NETDB_MIN_SHORT_TUNNEL_BUILD_VERSION`: the requirement is an ECIES key type and a version of at least 0.9.51.
pub const NETDB_MIN_SHORT_TUNNEL_BUILD_VERSION: (u64, u64, u64) = (0, 9, 51);

/// This is how long a build stays pending before the pool and the manager give up on it. The reference request timeout is 5 s with an immediate retry, while the reference tunnel creation timeout is 30 s; we sit in between, so a dead hop holds a build slot for 10 s instead of 30. That matters now that every build shares one router-wide budget (`allowed_concurrent_builds`), while slow but alive networks still have room for a reply.
pub const DEFAULT_PENDING_TUNNEL_MAX_AGE_MS: u64 = 10_000;
/// This is how long a build reply may take once the request was handed to a live session's transport queue, which is the plain pending window above.
pub const BUILD_REPLY_TIMEOUT_MS: u64 = DEFAULT_PENDING_TUNNEL_MAX_AGE_MS;
/// This is how long a build attempt stays alive while its request still sits in the dial-on-demand queue. The queue holds it for [`crate::context::PENDING_SEND_TTL_MS`] (30 s), so a request may be delivered long after the plain pending window, and pruning the attempt first would throw away a build that is still on an allowed path.
pub const BUILD_QUEUED_TIMEOUT_MS: u64 =
    crate::context::PENDING_SEND_TTL_MS + BUILD_REPLY_TIMEOUT_MS;
/// Our own tunnels expire after 11 minutes, following `TUNNEL_EXPIRATION_TIMEOUT` of 660 s, and are replaced about 90 s earlier under `TUNNEL_RECREATION_THRESHOLD`.
pub const DEFAULT_ACTIVE_TUNNEL_MAX_AGE_MS: u64 = 660_000;
/// The 60 s grace period retains local inbound endpoints past `DEFAULT_ACTIVE_TUNNEL_MAX_AGE_MS`, so trailing cells already past the last hop during a LeaseSet2 rotation are decrypted instead of dropped as unknown; the tunnel already stopped being advertised in leases at 600 s.
pub const INBOUND_ENDPOINT_GRACE_MS: u64 = 60_000;
/// Transit tunnels expire after 11 minutes, following `TUNNEL_EXPIRATION_TIMEOUT`.
pub const TRANSIT_TUNNEL_MAX_AGE_MS: u64 = 660_000;
/// This is the age after which an inbound tunnel that has never delivered a message and has already failed a tunnel test is dropped instead of being kept in the pool: its gateway accepted the build but does not forward, so every test pair it joined timed out (live122: 1 909 timeouts, 1 170 removals, client pools stuck at `out=0/10`).
pub const DEAD_INBOUND_MIN_AGE_MS: u64 = 120_000;

/// A tunnel lives 660 s from creation, the published `TUNNEL_EXPIRATION_TIMEOUT`.
pub const TUNNEL_EXPIRATION_TIMEOUT_MS: u64 = 660_000;
/// This is the interval for which a tunnel stops carrying new traffic before it dies, the published `TUNNEL_EXPIRATION_THRESHOLD` at which it enters the expiring state.
pub const TUNNEL_EXPIRATION_THRESHOLD_MS: u64 = 60_000;/// Transit tunnels with no traffic expire after 2 minutes of inactivity.
/// That two-minute window equals twice `TUNNEL_EXPIRATION_THRESHOLD`, following the published convention for an idle transit tunnel.
pub const TRANSIT_TUNNEL_INACTIVE_MS: u64 = 120_000;

/// The medium congestion level is where probabilistic tunnel-build rejection starts, and once it is exceeded the router publishes the cap `'D'`.
pub const CONGESTION_LEVEL_MEDIUM: u32 = 70;
/// The high congestion threshold is the point above which the router publishes the cap `'E'`.
pub const CONGESTION_LEVEL_HIGH: u32 = 90;
/// At the full congestion threshold every build is rejected with retCode 30.
pub const CONGESTION_LEVEL_FULL: u32 = 100;

/// The transit-tunnel congestion level is computed as `100 * transit / max`, and is treated as full when the limit is disabled or zero.
pub fn congestion_level(transit_count: usize, max_transit_tunnels: u32) -> u32 {
    if max_transit_tunnels == 0 {
        CONGESTION_LEVEL_FULL
    } else {
        ((CONGESTION_LEVEL_FULL as u64 * transit_count as u64) / max_transit_tunnels as u64) as u32
    }
}

/// This is the congestion level that also accounts for forward queue pressure: the
/// maximum of the classic transit-tunnel ratio ([`congestion_level`]) and the queue
/// fill `100 * forward_items / forward_max`, clamped to [`CONGESTION_LEVEL_FULL`].
///
/// A forward queue at its item budget refuses transit cells even when only a handful of transit tunnels are registered, so build acceptance must throttle with it; accepting 100 % of transit builds while the queue is already dropping cells only feeds the congestion.
pub fn effective_congestion_level(
    transit_count: usize,
    max_transit_tunnels: u32,
    forward_items: usize,
    forward_max: usize,
) -> u32 {
    let queue_level = if forward_max == 0 {
        0
    } else {
        ((CONGESTION_LEVEL_FULL as u64 * forward_items as u64) / forward_max as u64) as u32
    };
    congestion_level(transit_count, max_transit_tunnels)
        .max(queue_level)
        .min(CONGESTION_LEVEL_FULL)
}

/// This is the build-accept decision at a given congestion level: at or above full, always reject; between medium and full, reject when the level exceeds a random draw in `[MEDIUM, FULL)`; below medium, always accept. The `roll` argument is the caller's random sample.
pub fn congestion_rejects(level: u32, roll: u32) -> bool {
    if level >= CONGESTION_LEVEL_FULL {
        true
    } else if level >= CONGESTION_LEVEL_MEDIUM {
        let draw =
            CONGESTION_LEVEL_MEDIUM + roll % (CONGESTION_LEVEL_FULL - CONGESTION_LEVEL_MEDIUM);
        level > draw
    } else {
        false
    }
}


/// This is a monotonic microsecond clock local to the process, used to measure tunnel test latency.
fn monotonic_us() -> u64 {
    use std::sync::OnceLock;
    use std::time::Instant;
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_micros() as u64
}

/// This is the one-time-key wrapper of a `TunnelTest` payload:
/// `[test_id:4][nonce:12][ciphertext+tag]`.
///
/// The test ID stays outside the AEAD so the pending entry is found in O(1); the plaintext repeats it together with the timestamp, and the associated data binds both the ID and the expected inbound endpoint ID. A hop that sees the cell can read the ID but can neither forge a success nor re-target the payload to another tunnel.
#[cfg(feature = "spec-tunnels")]
fn seal_tunnel_test(key: &[u8; 32], test_id: u32, endpoint_tid: u32, ts: u64) -> Vec<u8> {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use chacha20poly1305::{ChaCha20Poly1305, Nonce};
    use rand::Rng;

    let mut nonce = [0u8; 12];
    rand::rng().fill_bytes(&mut nonce);
    let mut plain = Vec::with_capacity(12);
    plain.extend_from_slice(&test_id.to_be_bytes());
    plain.extend_from_slice(&ts.to_be_bytes());
    let mut aad = [0u8; 8];
    aad[..4].copy_from_slice(&test_id.to_be_bytes());
    aad[4..].copy_from_slice(&endpoint_tid.to_be_bytes());
    let cipher = ChaCha20Poly1305::new_from_slice(key).expect("32-byte ChaCha20 key");
    let sealed = cipher
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: &plain,
                aad: &aad,
            },
        )
        .expect("in-memory encryption");
    let mut out = Vec::with_capacity(4 + nonce.len() + sealed.len());
    out.extend_from_slice(&test_id.to_be_bytes());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&sealed);
    out
}

/// Verifies and unpacks [`seal_tunnel_test`], returning `None` on a malformed payload, a wrong key, or a mismatched test ID.
#[cfg(feature = "spec-tunnels")]
fn open_tunnel_test(key: &[u8; 32], test_id: u32, endpoint_tid: u32, payload: &[u8]) -> Option<u64> {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use chacha20poly1305::{ChaCha20Poly1305, Nonce};

    // The layout uses 4 bytes for the id, 12 for the nonce, 12 for the plaintext, and 16 for the tag.
    if payload.len() != 44 || payload[..4] != test_id.to_be_bytes() {
        return None;
    }
    let mut aad = [0u8; 8];
    aad[..4].copy_from_slice(&test_id.to_be_bytes());
    aad[4..].copy_from_slice(&endpoint_tid.to_be_bytes());
    let nonce: [u8; 12] = payload[4..16].try_into().ok()?;
    let cipher = ChaCha20Poly1305::new_from_slice(key).ok()?;
    let plain = cipher
        .decrypt(
            &Nonce::from(nonce),
            Payload {
                msg: &payload[16..],
                aad: &aad,
            },
        )
        .ok()?;
    if plain.len() != 12 || plain[..4] != test_id.to_be_bytes() {
        return None;
    }
    let mut ts = [0u8; 8];
    ts.copy_from_slice(&plain[4..]);
    Some(u64::from_be_bytes(ts))
}

#[cfg(test)]
mod tests;
